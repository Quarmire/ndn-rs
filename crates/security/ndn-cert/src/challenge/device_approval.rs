//! The `device-approval` challenge: a key is certified once an admin
//! approved it — a local operator of the CA host, or a current admin device
//! through its signed decision (see [`crate::approval`]). The challenge
//! opens or resumes the key's durable [`ApprovalRecord`]
//! in the CA's [`ApprovalStore`] and answers pending (with the request id and
//! verification code), approved (with the approval as attestation) or
//! denied / expired (with the reason and what to do).

use std::{future::Future, pin::Pin, sync::Arc};

use base64::Engine as _;
use ndn_packet::Name;

use crate::{
    approval::{
        ApprovalRecord, ApprovalState, ApprovalStore, Approver, CODE_PARAM, DEVICE_APPROVAL,
        EXPIRES_PARAM, InviteClaim, IssueClaim, KEY_PROVEN_PARAM, LINK_PARAM, OpenRefusal,
        POLL_SESSION_SECS, REQUEST_PARAM, TOKEN_PARAM,
    },
    asked_again::{AskedAgain, CA_NUMBER_PARAM},
    attestation::{AttestationSet, ChallengeAttestation},
    challenge::{
        ChallengeHandler, ChallengeOutcome, ChallengeState,
        token::{TokenCheck, TokenStore},
    },
    error::CertError,
    invites::TokenDenial,
    node_endpoints,
    protocol::CertRequest,
    roles::Role,
};

/// Attestation evidence: the approver kind (`local-operator` | `admin-key`).
pub const APPROVER_KIND_EVIDENCE: &str = "approver_kind";
/// Attestation evidence: who approved (operator or admin key name).
pub const APPROVED_BY_EVIDENCE: &str = "approved_by";
/// Attestation evidence: an invite token was redeemed with the request.
pub const INVITE_EVIDENCE: &str = "invite";
/// That a former certificate stood in place of the invite ([`crate::asked_again`]).
pub const ASKED_AGAIN_EVIDENCE: &str = "asked-again";

pub struct DeviceApprovalChallenge {
    store: ApprovalStore,
    invite: Option<InviteRequirement>,
    asked_again: Option<Arc<AskedAgain>>,
}

/// Roles whose requests must also redeem an invite token.
struct InviteRequirement {
    namespace: Name,
    roles: Vec<Role>,
    tokens: TokenStore,
}

impl DeviceApprovalChallenge {
    pub fn new(store: ApprovalStore) -> Self {
        Self {
            store,
            invite: None,
            asked_again: None,
        }
    }

    /// A request for a role in `roles` (keys `/<namespace>/<role>/…`) must
    /// also redeem one of `tokens`: an invite of this CA for that very role
    /// (the key must be under the invite's `/<namespace>/<role>` scope).
    /// The token is redeemed once, when the request is opened, and recorded
    /// with it (its id and suggested device).
    pub fn requiring_invite(
        mut self,
        namespace: Name,
        roles: Vec<Role>,
        tokens: TokenStore,
    ) -> Self {
        self.invite = Some(InviteRequirement {
            namespace,
            roles,
            tokens,
        });
        self
    }

    /// After a recovery, a device asks with its former certificate in place of an invite, as
    /// `asked_again` lets it.
    pub fn asked_again(mut self, asked_again: Arc<AskedAgain>) -> Self {
        self.asked_again = Some(asked_again);
        self
    }

    pub fn store(&self) -> &ApprovalStore {
        &self.store
    }

    /// The invite a new request for `key` needs, if it needs one: checked
    /// now (live, and `key` under its scope), consumed by the returned
    /// claim once the request is saved.
    fn redeem_invite<'a>(
        &'a self,
        key: &'a Name,
        params: &'a serde_json::Map<String, serde_json::Value>,
    ) -> Result<Option<InviteClaim<'a>>, String> {
        let Some(req) = &self.invite else {
            return Ok(None);
        };
        let Some(device) = crate::roles::parse_device_key(&req.namespace, key) else {
            return Ok(None);
        };
        if !req.roles.contains(&device.role) {
            return Ok(None);
        }
        let role = device.role;
        let Some(token) = params.get(TOKEN_PARAM).and_then(|v| v.as_str()) else {
            return Err(format!(
                "this CA approves a {role} device only together with an invite: ask as {role} \
                 with a {role} invite of this namespace"
            ));
        };
        // The denial leads the text (`invite-redeemed: …`), as the token challenge's does, so a
        // client tells a spent invite from an unknown one (`TokenDenial::of_reason`).
        let refused = move |check: TokenCheck| match check {
            TokenCheck::OutOfScope(scope) => TokenDenial::OutOfScope.reason(&format!(
                "the invite is for {scope}, not for {key}: a {role} device needs a {role} \
                 invite beside an admin's approval; ask for a {role} invite, or ask under the \
                 role the invite is for"
            )),
            TokenCheck::NotRecorded(e) => format!(
                "the CA could not record the invite's redemption durably ({e}); nothing is \
                 pending and the invite was not used: ask again once the CA operator has fixed \
                 its storage"
            ),
            other => {
                let denial = match other {
                    TokenCheck::Redeemed => TokenDenial::Redeemed,
                    TokenCheck::Withdrawn => TokenDenial::Withdrawn,
                    TokenCheck::Expired => TokenDenial::Expired,
                    _ => TokenDenial::Unknown,
                };
                denial.reason(&format!(
                    "the invite token was not accepted (already redeemed, withdrawn, expired, \
                     or not this CA's); a {role} device needs a valid {role} invite beside an \
                     admin's approval: ask for a new invite"
                ))
            }
        };
        match req.tokens.check_for(token, key) {
            TokenCheck::Ok => {}
            other => return Err(refused(other)),
        }
        let entry = req
            .tokens
            .get(token)
            .ok_or_else(|| refused(TokenCheck::NotFound))?;
        Ok(Some(InviteClaim {
            id: entry.id,
            suggested_device: entry.info.device,
            code_until: entry.info.pairing.as_ref().and(entry.info.expires_secs),
            redeem: Box::new(move || match req.tokens.redeem_for(token, key) {
                TokenCheck::Ok => Ok(()),
                other => Err(refused(other)),
            }),
        }))
    }

    /// Why `key` is not a key this CA approves, if it is not: a namespace
    /// CA approves device keys `/<ns>/<role>/<device>/KEY/<id>` only.
    fn off_layout(&self, key: &Name) -> Option<String> {
        let namespace = self
            .invite
            .as_ref()
            .map(|req| &req.namespace)
            .or(self.store.namespace())?;
        if crate::roles::parse_device_key(namespace, key).is_some() {
            return None;
        }
        Some(format!(
            "{key} is not a device key {namespace}/<role>/<device>/KEY/<id> (role admin, \
             member, node or guest): this CA approves device keys only; nothing is pending: \
             ask again as {namespace}/<role>/<device>"
        ))
    }

    /// The endpoints a node's pairing join carried ([`node_endpoints::PARAM`]), verified: only a
    /// node's key of this CA's namespace advertises them, signed by that key.
    fn node_endpoints(
        &self,
        key: &Name,
        public_key: &[u8],
        value: &serde_json::Value,
    ) -> Result<Vec<std::net::SocketAddr>, node_endpoints::Refused> {
        let refused = |cause, why: String| node_endpoints::Refused { cause, why };
        let Some(namespace) = self
            .invite
            .as_ref()
            .map(|req| &req.namespace)
            .or(self.store.namespace())
        else {
            return Err(refused(
                node_endpoints::Cause::NoNamespace,
                "this CA is no namespace's CA: it records no node's endpoints; pair with the \
                 namespace's own CA"
                    .into(),
            ));
        };
        if crate::roles::parse_device_key(namespace, key).is_none_or(|d| d.role != Role::Node) {
            return Err(refused(
                node_endpoints::Cause::NotANode,
                format!(
                    "{key} is not a node's key: only a node pairing as {namespace}/node/<device> \
                     by a node code advertises the endpoints it takes links at"
                ),
            ));
        }
        let Some(value) = value.as_str() else {
            return Err(refused(
                node_endpoints::Cause::Invalid,
                format!("the {} parameter is not a string", node_endpoints::PARAM),
            ));
        };
        node_endpoints::verify(value, key, public_key)
            .map_err(|why| refused(node_endpoints::Cause::Invalid, why))
    }
}

fn state_of(key: &str, public_key: &str, request: Option<&str>) -> ChallengeState {
    let mut data = serde_json::json!({ "key": key, "public_key": public_key });
    if let Some(id) = request {
        data["request"] = id.into();
    }
    ChallengeState {
        challenge_type: DEVICE_APPROVAL.to_string(),
        data,
    }
}

impl ChallengeHandler for DeviceApprovalChallenge {
    fn challenge_type(&self) -> &'static str {
        DEVICE_APPROVAL
    }

    fn approvals(&self, attestation: &AttestationSet) -> Vec<IssueClaim> {
        (attestation.leaves.iter())
            .filter(|leaf| leaf.kind == DEVICE_APPROVAL)
            .filter_map(|leaf| leaf.evidence.get("request_id")?.as_str())
            .map(|id| IssueClaim::new(&self.store, id))
            .collect()
    }

    fn begin<'a>(
        &'a self,
        req: &'a CertRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ChallengeState, CertError>> + Send + 'a>> {
        Box::pin(async move { Ok(state_of(&req.name, &req.public_key, None)) })
    }

    fn verify<'a>(
        &'a self,
        state: &'a ChallengeState,
        parameters: &'a serde_json::Map<String, serde_json::Value>,
    ) -> Pin<Box<dyn Future<Output = Result<ChallengeOutcome, CertError>> + Send + 'a>> {
        Box::pin(async move {
            let field = |k: &str| state.data.get(k).and_then(|v| v.as_str());
            let (Some(key_uri), Some(public_b64)) = (field("key"), field("public_key")) else {
                return Ok(ChallengeOutcome::Denied(
                    "the request carries no key to approve".into(),
                ));
            };
            let key: Name = key_uri
                .parse()
                .map_err(|_| CertError::Name(key_uri.to_string()))?;
            let public_key = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(public_b64)
                .map_err(|_| CertError::InvalidRequest("invalid public key base64".into()))?;
            if let Some(reason) = self.off_layout(&key) {
                return Ok(ChallengeOutcome::Denied(reason));
            }
            if let Some(asked) = crate::asked_again::read(parameters) {
                let proven = parameters.get(KEY_PROVEN_PARAM) == Some(&true.into());
                let opened = match (&self.asked_again, asked) {
                    (_, Err(why)) => Err(why),
                    (None, _) => {
                        Err("this CA certifies no device again: ask with an invite".into())
                    }
                    (_, _) if !proven => Err("the key that asks didn't sign the CHALLENGE".into()),
                    (Some(again), Ok(asked)) => {
                        let own = crate::approval::hex(&asked.ca_number);
                        let opened = again.ask(&key, &public_key, asked).await;
                        opened.map(|record| (record, own))
                    }
                };
                return Ok(match opened {
                    Ok((record, own)) => {
                        let mut next_state =
                            state_of(key_uri, public_b64, Some(&record.request_id));
                        next_state.data[CA_NUMBER_PARAM] = own.into();
                        ChallengeOutcome::Pending {
                            status_message:
                                "type the digits this device shows on the recovered computer".into(),
                            remaining_tries: 1,
                            remaining_time_secs: POLL_SESSION_SECS,
                            next_state,
                        }
                    }
                    Err(why) => ChallengeOutcome::Denied(why),
                });
            }
            let resume = parameters
                .get(REQUEST_PARAM)
                .and_then(|v| v.as_str())
                .or_else(|| field("request"));
            let link = match parameters.get(LINK_PARAM) {
                None => None,
                Some(v) => match v.as_str() {
                    Some(s)
                        if s.len() == 64
                            && s.bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
                    {
                        Some(s.to_owned())
                    }
                    _ => {
                        return Ok(ChallengeOutcome::Denied(format!(
                            "the {LINK_PARAM} parameter is not 64 lowercase hex digits (a key \
                             fingerprint): nothing is pending and no invite was used; ask again"
                        )));
                    }
                },
            };
            // Read only when a new request is opened (a resumed or current one keeps what it
            // recorded): a refusal then means nothing was opened and no invite was used.
            let endpoints = || match parameters.get(node_endpoints::PARAM) {
                None => Ok(Vec::new()),
                Some(v) => self.node_endpoints(&key, &public_key, v),
            };
            let proven = parameters.get(KEY_PROVEN_PARAM) == Some(&true.into());
            let invite = || self.redeem_invite(&key, parameters);
            let record = match self.store.open_request(
                &key,
                &public_key,
                proven,
                resume,
                link,
                endpoints,
                invite,
            ) {
                Ok(record) => record,
                Err(OpenRefusal::Expired(reason)) => {
                    return Ok(ChallengeOutcome::Expired(reason));
                }
                Err(OpenRefusal::Refused(reason)) => {
                    return Ok(ChallengeOutcome::Denied(reason));
                }
                Err(OpenRefusal::Endpoints(refused)) => {
                    return Ok(ChallengeOutcome::Refused {
                        reason: format!("{refused}; no request was opened and no invite was used"),
                        parameters: refused.parameters(),
                    });
                }
            };
            Ok(match &record.state {
                ApprovalState::Pending => ChallengeOutcome::Pending {
                    status_message: format!(
                        "waiting for an admin's approval of request {} (verification code {}); \
                         on an admin device, check it shows the same code, then approve it",
                        record.request_id, record.code
                    ),
                    remaining_tries: 1,
                    remaining_time_secs: POLL_SESSION_SECS,
                    next_state: state_of(key_uri, public_b64, Some(&record.request_id)),
                },
                ApprovalState::Approved { by, .. } => ChallengeOutcome::Approved {
                    attestation: Some(attestation(&record, by)),
                },
                ApprovalState::Denied { by, reason, .. } => ChallengeOutcome::Denied(
                    crate::approval::denial_reason(&record.request_id, by, reason),
                ),
            })
        })
    }

    fn pending_parameters(
        &self,
        state: &ChallengeState,
    ) -> serde_json::Map<String, serde_json::Value> {
        let mut out = serde_json::Map::new();
        let Some(record) = state
            .data
            .get("request")
            .and_then(|v| v.as_str())
            .and_then(|id| self.store.get(id))
        else {
            return out;
        };
        out.insert(REQUEST_PARAM.into(), record.request_id.into());
        // Told only now that the request is counted.
        if let Some(own) = state.data.get(CA_NUMBER_PARAM) {
            out.insert(CA_NUMBER_PARAM.into(), own.clone());
        }
        // One that asks again makes its digits itself: this CA tells them to nobody.
        if record.asked_again.is_none() {
            out.insert(CODE_PARAM.into(), record.code.into());
        }
        out.insert(EXPIRES_PARAM.into(), record.expires_secs.to_string().into());
        out
    }
}

/// The attestation of an approved request: who approved it and how. An
/// admin key's approval carries its signed decision Data as the leaf's
/// signature; a local operator's carries none (none exists).
fn attestation(record: &ApprovalRecord, by: &Approver) -> AttestationSet {
    let mut leaf = ChallengeAttestation::of_kind(DEVICE_APPROVAL)
        .with_evidence("request_id", serde_json::json!(record.request_id))
        .with_evidence("code", serde_json::json!(record.code))
        .with_evidence(APPROVER_KIND_EVIDENCE, serde_json::json!(by.kind()));
    leaf.handler_name = Some(DEVICE_APPROVAL.to_string());
    leaf = match by {
        Approver::LocalOperator { who } => {
            leaf.with_evidence(APPROVED_BY_EVIDENCE, serde_json::json!(who))
        }
        Approver::AdminKey { key, evidence } => {
            let mut leaf = leaf.with_evidence(APPROVED_BY_EVIDENCE, serde_json::json!(key));
            leaf.signature = Some(evidence.clone());
            leaf
        }
    };
    if record.asked_again.is_some() {
        leaf = leaf.with_evidence(ASKED_AGAIN_EVIDENCE, serde_json::json!(true));
    }
    if record.invite_id.is_some() {
        leaf = leaf.with_evidence(INVITE_EVIDENCE, serde_json::json!(true));
    }
    AttestationSet::single(leaf)
}
