//! Running a namespace's CA on the device that holds it, as a library any
//! engine embeds: a forwarder daemon, an agent, a test.
//!
//! The protocol is `ndn-cert`'s and `ndn-identity`'s; this module is the
//! composition a CA host needs. [`PreparedCa::prepare`] does everything that
//! can refuse — the prefix, the lifetimes, the signing identity, the durable
//! store, the stated policy against the namespace's newest stored trust
//! context — before anything serves, so a host that refuses to start serves
//! nothing. [`PreparedCa::start`] adds the CA's own in-process face and the
//! route for its prefix to a running engine and serves
//! `<prefix>/CA/{INFO,NEW,CHALLENGE,REVOKE}`, the certificates it issued and,
//! with approvals, `<prefix>/CA/{APPROVAL,PENDING,STATUS}`.
//! [`CaHost::stop`] withdraws both and waits for the CA to end.
//!
//! - **Signing key** ([`CaKey`]): the identity `/<ns>/CA` from a PIB, its
//!   certificate `ca-cert.data` issued by the namespace root in the CA's
//!   directory ([`ndn_cert::ca_dir_of`]); or a throwaway self-signed key
//!   (`Ephemeral`, demo only: nothing is kept).
//! - **Durable state** ([`ndn_cert::CaStore`]): issued certificates,
//!   revocations, invites (the token's hash only) and approval requests. A
//!   PIB-backed CA keeps them in a [`ndn_cert::FileCaStore`] in its
//!   directory unless the host passes its own store.
//! - **Policy in data**: what needs an admin's approval is what the
//!   namespace's trust context advertises (its enrollment hint);
//!   [`CaHostConfig::approval`] may only state it again. A version adopted
//!   while the CA runs that advertises another approval policy stops new
//!   requests (`ca-policy-disagrees`) while renewals and request status
//!   continue, until the host starts the CA again with a configuration that
//!   agrees.
//! - **Hooks**: the host observes the invites and approval requests
//!   (`TokenStore::set_observer`, `ApprovalStore::set_observer`) and the
//!   issued certificates (`CaState::set_issued_observer`); nothing it
//!   provides decides.
//!
//! Every refusal is a [`TrustRefusal`] with a `ca-*` code of
//! [`ndn_cert::report::code`] (documented in `docs/specs/mgmt-trust.md`).

mod gate;
mod identity;
#[cfg(test)]
pub(crate) mod tests;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ndn_app::Producer;
use ndn_cert::asked_again::AskedAgain;
use ndn_cert::challenge::device_approval::DeviceApprovalChallenge;
use ndn_cert::roles::Role;
use ndn_cert::{
    AllIssuance, ApprovalPolicy, ApprovalService, ApprovalStore, CaInvites, CaState, CaStore,
    ChallengeHandler, ChallengeSlot, EmailChallenge, EmailSender, FileCaStore, InviteIssuer,
    IssuancePolicy, NopChallenge, PinChallenge, PolicyError, PolicyInput, PossessionChallenge,
    RequireAttestationKind, RolePolicy, TokenChallenge, TokenStore, YubikeyHotpChallenge,
};
use ndn_engine::ForwarderEngine;
use ndn_face::local::{InProcFace, InProcHandle};
use ndn_identity::NdncertCa;
use ndn_packet::Name;
use ndn_security::{CertCache, Certificate, KeyChain, Keyring, SignedTrustContext};
use ndn_transport::FaceId;
use tokio_util::sync::CancellationToken;

use crate::pair::ca::{CaSide, PairLimited, Pairing, PairingPolicy};
use crate::{ContextStore, TrustRefusal, code};

use gate::{Gated, PolicyGate};

/// What a CA host runs: see the [module docs](self).
#[derive(Clone)]
pub struct CaHostConfig {
    /// The CA's identity: `/<ns>/CA` for a namespace's CA (or any identity,
    /// for a demo CA).
    pub identity: Name,
    /// The CA namespace: NDNCERT names are `<prefix>/CA/...`, issued
    /// certificates live under it. Refused when it ends in `/CA`.
    pub prefix: Name,
    /// Where the signing key is.
    pub key: CaKey,
    /// How long each role's certificates last; every lifetime above 0.
    pub lifetimes: RoleLifetimes,
    /// The roles whose current certificate renews without an invite.
    pub renewable: Vec<Role>,
    /// The policy the host states (approval roles, link policy, relays):
    /// each stated key must agree with the namespace's trust context.
    pub approval: PolicyInput,
    /// How long a request for an admin's approval waits for a decision;
    /// above 0.
    pub approval_request_ttl: Duration,
    /// The challenges offered besides `token` (the CA's invites) and
    /// `device-approval` (when the namespace certifies roles on an admin's
    /// approval), which are always the library's own.
    pub challenges: Vec<ChallengeSpec>,
    /// Issue only when the satisfied challenge carries this attestation.
    pub require_attestation: Option<RequireAttestation>,
    /// Embed the challenge attestation in issued certificates.
    pub emit_attestations: bool,
    /// What the CA's pairing codes allow ([`CaHost::pairing`]).
    pub pairing: PairingPolicy,
    /// The CA's INFO text.
    pub info: String,
}

/// Where a CA's signing key is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaKey {
    /// The identity's key and certificate in the PIB at `pib_root`; the CA's
    /// state is kept in its directory there unless the host passes a store.
    Pib { pib_root: PathBuf },
    /// A throwaway self-signed key minted at every start: every restart
    /// makes a new anchor, nothing is kept. Demo only.
    Ephemeral,
}

/// How long each role's certificates last: `default` for a role without its
/// own lifetime, and for a CA without the role layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleLifetimes {
    pub default: Duration,
    pub admin: Option<Duration>,
    pub member: Option<Duration>,
    pub node: Option<Duration>,
    pub guest: Option<Duration>,
    pub service: Option<Duration>,
}

impl RoleLifetimes {
    /// `lifetime` for every role.
    pub const fn uniform(lifetime: Duration) -> Self {
        Self {
            default: lifetime,
            admin: None,
            member: None,
            node: None,
            guest: None,
            service: None,
        }
    }

    /// The lifetime of `role`'s certificates.
    pub fn for_role(&self, role: Role) -> Duration {
        match role {
            Role::Admin => self.admin,
            Role::Member => self.member,
            Role::Node => self.node,
            Role::Guest => self.guest,
            Role::Service => self.service,
        }
        .unwrap_or(self.default)
    }

    /// The longest lifetime of any role (the default's included): the most
    /// INFO advertises.
    pub fn longest(&self) -> Duration {
        Role::ALL
            .iter()
            .map(|&r| self.for_role(r))
            .fold(self.default, Duration::max)
    }
}

/// Issue only certificates under `prefix` whose satisfied challenge
/// carries an attestation leaf of `kind` ([`RequireAttestationKind`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequireAttestation {
    pub prefix: Name,
    pub kind: String,
    /// The leaf must be independently signed (an admin device's approval).
    pub require_signed: bool,
    /// With `require_signed`, also accept the CA host's local operator's
    /// approval (it names the operator, and claims no signature).
    pub accept_local_operator: bool,
}

/// One challenge a CA offers. `token` is always the CA's own (its invites); `device-approval`
/// is offered by a namespace CA whose trust context names approval roles, last unless an entry
/// lists it ([`ChallengeSpec::DeviceApproval`]).
#[derive(Clone)]
pub enum ChallengeSpec {
    /// Every request approved without authentication. Demo only.
    Nop,
    /// A shared PIN.
    Pin { pin: String, max_tries: Option<u8> },
    /// A code mailed through the host's `sender` (its SMTP transport).
    Email {
        sender: Arc<dyn EmailSender>,
        ttl_secs: Option<u32>,
        max_tries: Option<u8>,
    },
    /// The request nonce signed by the key of one of `trusted` certificates.
    Possession { trusted: Vec<Certificate> },
    /// A YubiKey HOTP code from `seed`, counting from `counter`.
    Yubikey {
        seed: Vec<u8>,
        counter: u64,
        window: Option<u64>,
        max_tries: Option<u8>,
    },
    /// The entry lists `device-approval`: offered at its place in the list. Only a namespace
    /// CA whose trust context names approval roles can offer it; any other CA refuses to
    /// start (`ca-config-invalid`, `why`), never drops it in silence.
    DeviceApproval,
}

impl ChallengeSpec {
    /// The challenge type it offers.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Nop => "nop",
            Self::Pin { .. } => "pin",
            Self::Email { .. } => "email",
            Self::Possession { .. } => "possession",
            Self::Yubikey { .. } => "yubikey-hotp",
            Self::DeviceApproval => ndn_cert::approval::DEVICE_APPROVAL,
        }
    }

    /// Its handler; `None` for `device-approval`, which the CA builds over its approval store.
    fn build(self) -> Option<Box<dyn ChallengeHandler>> {
        let handler: Box<dyn ChallengeHandler> = match self {
            Self::Nop => {
                tracing::warn!(
                    target: "ca",
                    "the `nop` challenge is offered: every enrollment request is approved \
                     without authentication. Demo only.",
                );
                Box::new(NopChallenge::new())
            }
            Self::Pin { pin, max_tries } => Box::new(match max_tries {
                Some(m) => PinChallenge::new_with_max_tries(&pin, m),
                None => PinChallenge::new(&pin),
            }),
            Self::Email {
                sender,
                ttl_secs,
                max_tries,
            } => {
                let mut handler = EmailChallenge::new(sender);
                if let Some(ttl) = ttl_secs {
                    handler = handler.with_ttl(ttl);
                }
                if let Some(m) = max_tries {
                    handler = handler.with_max_tries(m);
                }
                Box::new(handler)
            }
            Self::Possession { trusted } => Box::new(PossessionChallenge::new(trusted)),
            Self::DeviceApproval => return None,
            Self::Yubikey {
                seed,
                counter,
                window,
                max_tries,
            } => {
                let mut handler = YubikeyHotpChallenge::new(seed, counter);
                if let Some(w) = window {
                    handler = handler.with_window(w);
                }
                if let Some(m) = max_tries {
                    handler = handler.with_max_tries(m);
                }
                Box::new(handler)
            }
        };
        Some(handler)
    }
}

/// A CA ready to serve: identity loaded, store opened, policy checked.
pub struct PreparedCa {
    prefix: Name,
    info: String,
    lifetimes: RoleLifetimes,
    emit_attestations: bool,
    require_attestation: Option<RequireAttestation>,
    keychain: KeyChain,
    /// The namespace root (PIB) or the CA's own self-signed certificate
    /// (ephemeral).
    anchor: Certificate,
    /// The namespace this CA serves (`/<ns>` of a PIB-backed `/<ns>/CA`
    /// identity certified by its root): issuance follows its role layout.
    /// `None` for a demo CA.
    namespace: Option<Name>,
    /// What needs an admin's approval: what the namespace's trust context
    /// advertises (a namespace CA only).
    approval_policy: Option<ApprovalPolicy>,
    role_policy: Option<RolePolicy>,
    gate: Option<Arc<PolicyGate>>,
    challenges: Vec<Box<dyn ChallengeHandler>>,
    approvals: Option<ApprovalStore>,
    asked_again: Option<Arc<AskedAgain>>,
    invites: CaInvites,
    store: Option<Arc<dyn CaStore>>,
    pairing: Pairing,
    membership: Option<CaMembership>,
    /// The PIB of a PIB-backed CA (its root device's), opened with the
    /// process's keeper: where the person encryption duties keep their
    /// state and keys ([`CaHost::run_enc`]).
    pib: Option<ndn_security::FilePib>,
}

/// The CA namespace `prefix` must not end in `/CA`: the CA appends `/CA`
/// itself (as do clients), so it would serve `<prefix>/CA/CA/INFO`.
fn check_prefix(prefix: &Name, identity: &Name) -> Result<(), TrustRefusal> {
    let comps = prefix.components();
    if comps.last().is_some_and(|c| c.value.as_ref() == b"CA") {
        let parent = Name::from_components(comps[..comps.len() - 1].iter().cloned());
        return Err(TrustRefusal::new(
            code::CA_PREFIX_ENDS_IN_CA,
            format!(
                "[ca] prefix '{prefix}' ends in /CA, but the CA appends /CA itself and would \
                 serve '{prefix}/CA/INFO'; set prefix = \"{parent}\" (the CA identity stays \
                 identity = \"{identity}\")"
            ),
        )
        .with("prefix", prefix)
        .with("parent", parent));
    }
    Ok(())
}

/// Every lifetime above 0.
fn check_lifetimes(cfg: &CaHostConfig) -> Result<(), TrustRefusal> {
    let zero = |role: Option<Role>| {
        let what = role.map_or_else(|| "the default".to_string(), |r| r.to_string());
        let refusal = TrustRefusal::new(
            code::CA_LIFETIME_ZERO,
            format!(
                "a certificate lifetime of 0 ({what}) would issue certificates that are already \
                 expired: give every role a lifetime above 0"
            ),
        )
        .with("what", "cert-validity");
        match role {
            Some(r) => refusal.with("role", r),
            None => refusal,
        }
    };
    if cfg.lifetimes.default.is_zero() {
        return Err(zero(None));
    }
    if let Some(&role) = Role::ALL
        .iter()
        .find(|&&r| cfg.lifetimes.for_role(r).is_zero())
    {
        return Err(zero(Some(role)));
    }
    if cfg.approval_request_ttl.is_zero() {
        return Err(TrustRefusal::new(
            code::CA_LIFETIME_ZERO,
            "an approval request lifetime of 0 would expire every request for an admin's \
             approval at once: give requests a lifetime above 0",
        )
        .with("what", "approval-request-ttl"));
    }
    Ok(())
}

/// The namespace a CA identity `/<ns>/CA` serves: `/<ns>`.
fn namespace_of(identity: &Name) -> Option<Name> {
    let comps = identity.components();
    let (last, parent) = comps.split_last()?;
    (last.value.as_ref() == b"CA" && !parent.is_empty())
        .then(|| Name::from_components(parent.iter().cloned()))
}

/// The newest stored trust context of `namespace`; `None` when none is
/// stored. A newest version that is stored but cannot be read is refused,
/// never passed over for an older one: the CA would judge its policy, and a
/// pairing hint would carry a context, the namespace has moved past.
pub(crate) fn newest_context(
    contexts: &dyn ContextStore,
    namespace: &Name,
) -> Result<Option<(SignedTrustContext, ndn_packet::Data)>, TrustRefusal> {
    let unreadable = |location: String, e: String| {
        TrustRefusal::new(
            code::CA_STORE_UNREADABLE,
            format!(
                "the newest stored trust context of {namespace} cannot be read ({e}): restore \
                 it from the root device (`ndn-fwd adopt` its newest version again) or remove \
                 the damaged file"
            ),
        )
        .with("what", "context")
        .with("namespace", namespace)
        .with("location", location)
        .with("error", e)
    };
    let newest = contexts
        .newest_stored(namespace)
        .map_err(|e| unreadable(contexts.location(), e))?;
    match newest {
        None => Ok(None),
        Some(stored) => match stored.read {
            Ok(read) => Ok(Some(read)),
            Err(e) => Err(unreadable(stored.location, e)),
        },
    }
}

/// A stated policy refused under the held context `held` of `namespace`.
fn policy_refusal(
    e: &PolicyError,
    namespace: &Name,
    held: Option<&SignedTrustContext>,
) -> TrustRefusal {
    match e {
        PolicyError::LinkDisagrees { version, .. }
        | PolicyError::RelaysDisagree { version, .. }
        | PolicyError::ApprovalDisagrees { version, .. } => {
            let advertised = held.map_or_else(
                || ApprovalPolicy::default().describe(),
                |ctx| ApprovalPolicy::of_context(ctx).describe(),
            );
            TrustRefusal::new(code::CA_POLICY_DISAGREES, e.to_string())
                .with("namespace", namespace)
                .with("version", version)
                .with("advertised", advertised)
        }
        _ => TrustRefusal::new(code::NAMESPACE_POLICY_REFUSED, e.to_string()).with("error", e),
    }
}

/// The namespace CA's issuance by role: each role's lifetime, the
/// renewable roles, the approval policy.
fn role_policy(
    namespace: Name,
    lifetimes: &RoleLifetimes,
    renewable: &[Role],
    approval: ApprovalPolicy,
) -> RolePolicy {
    Role::ALL
        .into_iter()
        .fold(RolePolicy::new(namespace), |policy, role| {
            policy
                .with_validity(role, lifetimes.for_role(role))
                .with_renewable(role, renewable.contains(&role))
        })
        .with_approval(approval)
}

fn unreadable(what: &str, e: impl std::fmt::Display) -> TrustRefusal {
    TrustRefusal::new(
        code::CA_STORE_UNREADABLE,
        format!("[ca] loading the {what}: {e}"),
    )
    .with("what", what)
    .with("error", e)
}

impl PreparedCa {
    /// Check `cfg`, load (or, with [`CaKey::Ephemeral`], mint) the CA
    /// identity, open its store — `store`, or for a PIB-backed CA without
    /// one a [`FileCaStore`] in its directory; an ephemeral CA takes none —
    /// and check the stated policy against the namespace's newest trust
    /// context in `contexts`. A PIB-backed CA's key opens with the
    /// process's `keeper`. Nothing serves yet.
    ///
    /// Refusals: `ca-prefix-ends-in-ca`, `ca-lifetime-zero`,
    /// `ca-config-invalid`, `ca-identity-missing`, `ca-identity-invalid`,
    /// the key store's (`keychain-locked`, `key-store-not-built`, …, with
    /// param `identity`), `ca-store-unreadable`, `ca-policy-disagrees`,
    /// `namespace-policy-refused`, `ca-not-started`.
    pub async fn prepare(
        cfg: CaHostConfig,
        contexts: Arc<dyn ContextStore>,
        store: Option<Arc<dyn CaStore>>,
        keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
    ) -> Result<Self, TrustRefusal> {
        check_prefix(&cfg.prefix, &cfg.identity)?;
        check_lifetimes(&cfg)?;
        cfg.pairing.check()?;
        let identity = &cfg.identity;

        let (keychain, anchor, store, namespace, ca_cert_wire, pib) = match &cfg.key {
            CaKey::Ephemeral => {
                if store.is_some() {
                    return Err(TrustRefusal::new(
                        code::CA_CONFIG_INVALID,
                        format!(
                            "the CA {identity} is ephemeral and keeps nothing, but a store was \
                             given: give it a key in a PIB to keep its state"
                        ),
                    )
                    .with("key", "store")
                    .with("error", "an ephemeral CA takes no store"));
                }
                tracing::warn!(
                    target: "ca",
                    identity = %identity,
                    "the CA signs with a throwaway self-signed key minted at startup; every \
                     restart creates a new anchor and the certs issued before it stop verifying. \
                     Demo only.",
                );
                let (keychain, anchor) = identity::ephemeral(identity)?;
                (keychain, anchor, None, None, None, None)
            }
            CaKey::Pib { pib_root } => {
                let (keychain, anchor, ca_cert_wire, pib) =
                    identity::load_pib(identity, pib_root, keeper).await?;
                let ca_dir = ndn_cert::ca_dir_of(pib_root, identity);
                let store = match store {
                    Some(store) => store,
                    None => Arc::new(FileCaStore::open(&ca_dir).map_err(|e| {
                        TrustRefusal::new(
                            code::CA_STORE_UNREADABLE,
                            format!("[ca] CA state dir {}: {e}", ca_dir.display()),
                        )
                        .with("what", "ca-store")
                        .with("location", ca_dir.display())
                        .with("error", e)
                    })?) as Arc<dyn CaStore>,
                };
                // A namespace CA: identity `/<ns>/CA` certified by the
                // namespace root `/<ns>/KEY/…`.
                let namespace = namespace_of(identity)
                    .filter(|ns| anchor.name.has_prefix(&ns.clone().append("KEY")));
                tracing::info!(
                    target: "ca",
                    key = %keychain.key_name(),
                    root = %anchor.name,
                    state = %ca_dir.display(),
                    namespace = ?namespace.as_ref().map(Name::to_string),
                    "CA identity loaded from PIB",
                );
                (
                    keychain,
                    anchor,
                    Some(store),
                    namespace,
                    Some(ca_cert_wire),
                    Some(pib),
                )
            }
        };

        // Invite links name the CA, the namespace and, on a namespace CA,
        // the fingerprint of its root anchor (the invitee adopts that
        // context).
        let tokens = match &store {
            Some(store) => {
                TokenStore::with_store(Arc::clone(store)).map_err(|e| unreadable("invites", e))?
            }
            None => TokenStore::new(),
        };
        let invites = CaInvites::new(
            tokens,
            InviteIssuer {
                ca_prefix: cfg.prefix.clone(),
                namespace: namespace.clone().unwrap_or_else(|| cfg.prefix.clone()),
                expected_fingerprint: namespace
                    .is_some()
                    .then(|| ndn_security::anchor_fingerprint(&anchor)),
            },
        );

        let (approval_policy, gate) = match &namespace {
            Some(ns) => {
                let held = newest_context(contexts.as_ref(), ns)?.map(|(held, _)| held);
                let policy = cfg
                    .approval
                    .enforced_policy(held.as_ref())
                    .map_err(|e| policy_refusal(&e, ns, held.as_ref()))?;
                let gate = PolicyGate::new(
                    ns.clone(),
                    cfg.approval.clone(),
                    policy.clone(),
                    held.as_ref().map(SignedTrustContext::version),
                );
                (Some(policy), Some(Arc::new(gate)))
            }
            None => (None, None),
        };

        // Pairing codes: a namespace CA signs their records with its own key,
        // and shows that key on the host's links as a membership of its
        // namespace (the CA certificate, then the root that issued it).
        let (ca_side, membership) = match (&namespace, ca_cert_wire) {
            (Some(ns), Some(ca_cert)) => {
                let signer = keychain.signer().map_err(|e| {
                    TrustRefusal::new(
                        code::CA_IDENTITY_MISSING,
                        format!("[ca] the CA key {} cannot sign: {e}", keychain.key_name()),
                    )
                    .with("identity", identity)
                    .with("location", keychain.key_name())
                    .with("error", e)
                })?;
                let membership = CaMembership {
                    namespace: ns.clone(),
                    chain: std::iter::once(ca_cert.clone())
                        .chain(anchor.data_wire())
                        .collect(),
                    signer: Arc::clone(&signer),
                };
                let side = CaSide {
                    namespace: ns.clone(),
                    ca_prefix: cfg.prefix.clone().append("CA"),
                    anchor: ndn_security::anchor_fingerprint(&anchor),
                    ca_cert,
                    signer,
                };
                (Some(side), Some(membership))
            }
            _ => (None, None),
        };
        let pairing = Pairing::new(cfg.pairing.clone(), invites.clone(), ca_side, contexts);

        let role_policy = namespace.as_ref().map(|ns| {
            role_policy(
                ns.clone(),
                &cfg.lifetimes,
                &cfg.renewable,
                approval_policy.clone().unwrap_or_default(),
            )
        });

        let after_recovery = pib.as_ref().zip(namespace.as_ref());
        let (challenges, approvals, asked_again) = build_challenges(
            cfg.challenges,
            invites.tokens(),
            namespace.as_ref().zip(approval_policy.as_ref()),
            || match &store {
                Some(store) => ApprovalStore::with_store(
                    cfg.prefix.clone(),
                    namespace.clone(),
                    cfg.approval_request_ttl,
                    Arc::clone(store),
                )
                .map_err(|e| unreadable("approvals", e)),
                None => Ok(ApprovalStore::new(
                    cfg.prefix.clone(),
                    namespace.clone(),
                    cfg.approval_request_ttl,
                )),
            },
            gate.as_ref(),
            pairing.hint_prefix().is_some().then_some(&pairing),
            |requests| {
                let Some((pib, ns)) = after_recovery else {
                    return Ok(None);
                };
                let seen = crate::suspect_store::PibSuspectStore::new(pib.root());
                AskedAgain::load(pib.root(), ns, requests, Arc::new(seen))
                    .map(|again| Some(Arc::new(again)))
                    .map_err(|e| unreadable("asked-again", e))
            },
        )?;
        if let Some(approvals) = &approvals {
            if let Some(life) = cfg.pairing.approval_life {
                approvals.set_invited_approval_life(life);
            }
            pairing.hold_approvals(approvals.clone());
        }
        if let Some(again) = &asked_again {
            pairing.hold_asked_again(Arc::clone(again));
        }

        Ok(Self {
            prefix: cfg.prefix,
            info: cfg.info,
            lifetimes: cfg.lifetimes,
            emit_attestations: cfg.emit_attestations,
            require_attestation: cfg.require_attestation,
            keychain,
            anchor,
            namespace,
            approval_policy,
            role_policy,
            gate,
            challenges,
            approvals,
            asked_again,
            invites,
            store,
            pairing,
            membership,
            pib,
        })
    }

    /// The CA prefix.
    pub fn prefix(&self) -> &Name {
        &self.prefix
    }

    /// The trust anchor a host installs where certificates this CA issues
    /// must verify (a forwarder's `/localhop` validator): the namespace
    /// root, or the ephemeral CA's own certificate.
    pub fn anchor(&self) -> &Certificate {
        &self.anchor
    }

    /// The CA's own certificate: the link between the anchor and what it
    /// issues.
    pub fn certificate(&self) -> Option<Certificate> {
        self.cert_cache()
            .get(&Arc::new(self.keychain.key_name().clone()))
    }

    /// The certificate cache of the CA's signing identity, which a host may
    /// share with a validator so certificates of the chain are found
    /// without a fetch.
    pub fn cert_cache(&self) -> Arc<CertCache> {
        self.keychain.manager_arc().cert_cache_arc()
    }

    /// The CA's invites, for the host's observers and verbs before it
    /// starts.
    pub fn invites(&self) -> &CaInvites {
        &self.invites
    }

    /// The approval requests, when the CA offers `device-approval`.
    pub fn approvals(&self) -> Option<&ApprovalStore> {
        self.approvals.as_ref()
    }

    /// The CA's pairing codes, for the host before it starts.
    pub fn pairing(&self) -> &Pairing {
        &self.pairing
    }

    /// Serve on `engine`: add the CA's own in-process face and the route for
    /// its prefix, follow the engine's trust contexts and spawn the CA,
    /// until [`CaHost::stop`] or `cancel`. Call after the engine has a
    /// security manager when the CA offers `device-approval`
    /// (`ca-needs-trust-contexts`); nothing is added on a refusal
    /// (`ca-not-started`).
    pub fn start(
        self,
        engine: &ForwarderEngine,
        cancel: CancellationToken,
    ) -> Result<CaHost, TrustRefusal> {
        let Self {
            prefix,
            info,
            lifetimes,
            emit_attestations,
            require_attestation,
            keychain,
            anchor: _,
            namespace,
            approval_policy,
            role_policy,
            gate,
            challenges,
            approvals,
            asked_again,
            invites,
            store,
            pairing,
            membership,
            pib,
        } = self;
        // The node's trust contexts: the CA stops serving what the held
        // version of its namespace's context revokes, renewals of
        // certificates an earlier CA of this identity issued are verified
        // under them, and so are the decisions admin devices push.
        let keyring: Option<Arc<Keyring>> = engine
            .validator()
            .map(|v| Arc::clone(v.keyring()))
            .or_else(|| engine.security().map(|mgr| Arc::clone(mgr.keyring())));
        if approvals.is_some() && keyring.is_none() {
            return Err(TrustRefusal::new(
                code::CA_NEEDS_TRUST_CONTEXTS,
                "[ca] device-approval needs the node's trust contexts to validate the decisions \
                 admin devices push, but the engine has no security manager",
            )
            .with("prefix", &prefix));
        }
        let not_started = |e: String| {
            TrustRefusal::new(code::CA_NOT_STARTED, format!("[ca] CA build failed: {e}"))
                .with("prefix", &prefix)
                .with("error", e)
        };

        tracing::info!(
            target: "ca",
            challenges = ?challenges.iter().map(|c| c.challenge_type()).collect::<Vec<_>>(),
            "NDNCERT challenge set",
        );
        // A request that names no lifetime gets its role's lifetime (the
        // default for a CA without the role layout); INFO advertises the
        // longest as the maximum.
        let identity = ndn_identity::Identity::from_keychain_public(keychain);
        let mut builder = NdncertCa::builder()
            .name(prefix.to_string())
            .map_err(|e| not_started(e.to_string()))?
            .info(info)
            .signing_identity(&identity)
            .emit_attestations(emit_attestations)
            .cert_lifetime(lifetimes.default)
            .max_cert_lifetime(lifetimes.longest());
        if let Some(store) = store {
            builder = builder.store(store);
        }
        for challenge in challenges {
            builder = builder.challenge_box(challenge);
        }
        let mut issuance: Vec<Box<dyn IssuancePolicy>> = Vec::new();
        // What `ca/issued-list` and the devices list read: the CA's record,
        // and which roles it renews (none outside a role layout).
        let issued_in = namespace.clone().unwrap_or_else(|| prefix.clone());
        let issued_roles = role_policy.clone().unwrap_or_else(|| {
            Role::ALL
                .into_iter()
                .fold(RolePolicy::new(issued_in.clone()), |p, role| {
                    p.with_renewable(role, false)
                })
        });
        if let (Some(namespace), Some(policy)) = (&namespace, role_policy) {
            let approval = approval_policy.unwrap_or_default();
            let terms: Vec<String> = Role::ALL
                .iter()
                .map(|&role| {
                    let t = policy.terms(role);
                    let days = t.validity.map_or(0, |v| v.as_secs() / 86_400);
                    let renew = if t.renewable {
                        "renewable"
                    } else {
                        "not renewable"
                    };
                    format!("{role} {days}d {renew}")
                })
                .collect();
            tracing::info!(
                target: "ca",
                namespace = %namespace,
                roles = %terms.join(", "),
                enrollment = %approval.describe(),
                "issuance follows the role layout: <namespace>/<role>/<device>/KEY/...; a \
                 current certificate of a renewable role renews without an invite",
            );
            // Only names the role policy could issue reach a challenge.
            builder = builder.policy(ndn_cert::RoleLayoutPolicy::new(namespace.clone()));
            issuance.push(Box::new(policy));
        }
        if let Some(ra) = require_attestation {
            tracing::info!(
                target: "ca",
                prefix = %ra.prefix, kind = %ra.kind, signed = ra.require_signed,
                local_operator = ra.accept_local_operator,
                "issuance gated on challenge attestation",
            );
            issuance.push(Box::new(
                RequireAttestationKind::new(ra.prefix, ra.kind)
                    .require_signed(ra.require_signed)
                    .accept_local_operator(ra.accept_local_operator),
            ));
        }
        match issuance.len() {
            0 => {}
            1 => builder = builder.issuance(issuance.remove(0)),
            _ => builder = builder.issuance(Box::new(AllIssuance::new(issuance))),
        }
        let mut ca = builder.build().map_err(|e| not_started(e.to_string()))?;

        let state = ca.state();
        // This device's validator finds what its own CA made without asking: whoever else is asked
        // for the certificate of a device that a recovery certified again may still have the old
        // one, by which its packets would be refused until the next look.
        if let Some(validator) = engine.validator() {
            for cert in state.certificates() {
                validator.cert_cache().insert_unverified(cert);
            }
        }
        let issued =
            ndn_cert::CaIssued::new(Arc::clone(&state), prefix.clone(), issued_in, issued_roles);
        match &keyring {
            Some(keyring) => {
                state.follow_held(keyring);
                state.accept_earlier_ca_certificates(Arc::clone(keyring));
                if let Some(gate) = &gate {
                    gate.follow(Arc::clone(keyring));
                }
            }
            None => tracing::debug!(
                target: "ca",
                "no trust contexts on this node: the CA renews only the certificates it issued"
            ),
        }
        if let (Some(store), Some(keyring)) = (&approvals, keyring) {
            ca = ca.approvals(store.clone(), keyring);
        }
        let status = ca.approval_service();

        let cancel = cancel.child_token();
        let face_id = engine.faces().alloc_id();
        let (face, handle) = InProcFace::new(face_id, 64);
        engine.add_face(face, cancel.clone());
        // `<prefix>` covers issued certificates under it; `<prefix>/CA` ensures
        // local NDNCERT requests win LPM over any `/<ns>` relay link (e.g. a
        // Hub link in the RIB at cost 0). More-specific registrations still win.
        let ca_prefix = prefix.clone().append("CA");
        engine.fib().add_nexthop(&prefix, face_id, 0);
        engine.fib().add_nexthop(&ca_prefix, face_id, 0);
        let task = tokio::spawn(serve(ca, handle, prefix.clone(), approvals.is_some()));

        // A namespace CA answers its pairing codes' records under
        // `<prefix>/CA/32=hint` from a face of its own (the longer route wins).
        let hints = pairing.hint_prefix().map(|hint_prefix| {
            let hint_face = engine.faces().alloc_id();
            let (face, handle) = InProcFace::new(hint_face, 64);
            engine.add_face(face, cancel.clone());
            engine.fib().add_nexthop(&hint_prefix, hint_face, 0);
            let task = tokio::spawn(serve_hints(pairing.clone(), handle, hint_prefix.clone()));
            HintFace {
                prefix: hint_prefix,
                face_id: hint_face,
                task,
            }
        });

        Ok(CaHost {
            prefix,
            face_id,
            engine: engine.clone(),
            cancel,
            task,
            state,
            invites,
            approvals,
            asked_again,
            status,
            pairing,
            hints,
            issued,
            membership,
            namespace,
            pib,
        })
    }
}

async fn serve(ca: NdncertCa, handle: InProcHandle, prefix: Name, approvals: bool) {
    tracing::info!(
        target: "ca",
        prefix = %prefix,
        approvals,
        "NDNCERT CA serving{}",
        if approvals { " (and CA/APPROVAL, CA/PENDING, CA/STATUS)" } else { "" }
    );
    let producer = Producer::from_handle(handle, prefix);
    if let Err(e) = ca.serve(producer).await {
        tracing::error!(target: "ca", error = %e, "NDNCERT CA exited");
    }
}

/// Answer `<prefix>/CA/32=hint/<T>` with the CA-signed pairing record; nothing for a `T` the CA
/// holds no code of (no oracle).
async fn serve_hints(pairing: Pairing, handle: InProcHandle, prefix: Name) {
    let producer = Producer::from_handle(handle, prefix);
    let served = producer
        .serve(move |interest, responder| {
            let pairing = pairing.clone();
            async move {
                if let Some(wire) = pairing.answer(&interest.name).await {
                    responder.respond_bytes(wire).await.ok();
                }
            }
        })
        .await;
    if let Err(e) = served {
        tracing::error!(target: "ca", error = %e, "pairing records: serving ended");
    }
}

/// A CA's challenge handlers in offer order, and the approval store its
/// `device-approval` challenge reads (when it offers one).
type Challenges = (
    Vec<Box<dyn ChallengeHandler>>,
    Option<ApprovalStore>,
    Option<Arc<AskedAgain>>,
);

/// By this device's own record.
impl ndn_cert::asked_again::SeenHere for crate::suspect_store::PibSuspectStore {
    fn before(&self, key: &Name, public_key: &[u8; 32], lost_at: u64) -> bool {
        let mut records = self.records().into_iter();
        records.any(|(of, r)| of == *key && r.key_digest == *public_key && r.at_ms < lost_at)
    }

    fn any_before(&self, namespace: &Name, lost_at: u64) -> bool {
        let mut records = self.records().into_iter();
        records.any(|(of, r)| of.has_prefix(namespace) && r.at_ms < lost_at)
    }

    fn marked(&self, key: &Name, public_key: &[u8; 32]) -> bool {
        // One that can't be read may name it.
        let is_it =
            |m: &ndn_security::MarkEntry| m.key == *key || m.public_keys.contains(public_key);
        self.marks().map_or(true, |marks| marks.iter().any(is_it))
    }
}

/// A CA's challenge set in offer order ([`ndn_cert::challenge_order`]): the
/// `specs`, then `token` over `tokens`, then — on a namespace CA whose
/// policy names approval roles — `device-approval` on the store
/// `approval_store` opens, with the invite it requires redeemed from the
/// same tokens. The two that take a token are bounded by `pairing`'s limits
/// ([`PairLimited`]) on a namespace CA; every challenge there is [`Gated`].
fn build_challenges(
    specs: Vec<ChallengeSpec>,
    tokens: &TokenStore,
    approval: Option<(&Name, &ApprovalPolicy)>,
    approval_store: impl FnOnce() -> Result<ApprovalStore, TrustRefusal>,
    gate: Option<&Arc<PolicyGate>>,
    pairing: Option<&Pairing>,
    asked_again: impl FnOnce(ApprovalStore) -> Result<Option<Arc<AskedAgain>>, TrustRefusal>,
) -> Result<Challenges, TrustRefusal> {
    // Every namespace CA holds approvals (a trust context naming no approval roles means admins
    // and nodes by approval, `ApprovalPolicy::of_context`); a CA of no namespace holds none.
    if approval.is_none()
        && specs
            .iter()
            .any(|s| matches!(s, ChallengeSpec::DeviceApproval))
    {
        return Err(TrustRefusal::new(
            code::CA_CONFIG_INVALID,
            "[ca] lists the device-approval challenge, but this CA is not a namespace's CA (it \
             runs ephemeral, or its key is not /<ns>/CA certified by the namespace's root), so \
             it holds no approvals: remove the entry from [[ca.challenge]]",
        )
        .with("challenge", ndn_cert::approval::DEVICE_APPROVAL)
        .with("why", "not-a-namespace-ca"));
    }
    let order = ndn_cert::challenge_order(
        specs.iter().map(ChallengeSpec::kind),
        approval.map(|(_, policy)| policy),
    );
    if order.approval_unlisted
        && let Some((namespace, policy)) = approval
    {
        tracing::info!(
            target: "ca",
            namespace = %namespace,
            "offering the device-approval challenge: the namespace's trust context advertises {}",
            policy.describe()
        );
    }
    let mut built: Vec<Option<Box<dyn ChallengeHandler>>> =
        specs.into_iter().map(ChallengeSpec::build).collect();
    let mut approvals = None;
    let mut again = None;
    let mut approval_store = Some((approval_store, asked_again));
    let mut handlers: Vec<Box<dyn ChallengeHandler>> = Vec::with_capacity(order.slots.len());
    for slot in order.slots {
        let handler: Box<dyn ChallengeHandler> = match slot {
            ChallengeSlot::Configured(i) => built[i].take().expect("each spec once"),
            ChallengeSlot::Token => limited(Box::new(TokenChallenge::new(tokens.clone())), pairing),
            ChallengeSlot::DeviceApproval => {
                let (open, asked_again) =
                    (approval_store.take()).expect("one device-approval slot");
                let store = open()?;
                again = asked_again(store.clone())?;
                let mut challenge = DeviceApprovalChallenge::new(store.clone());
                if let Some((namespace, policy)) = approval
                    && policy.needs_invite()
                {
                    challenge = challenge.requiring_invite(
                        namespace.clone(),
                        policy.roles.clone(),
                        tokens.clone(),
                    );
                }
                if let Some(again) = &again {
                    challenge = challenge.asked_again(Arc::clone(again));
                }
                approvals = Some(store);
                limited(Box::new(challenge), pairing)
            }
        };
        handlers.push(match gate {
            Some(gate) => Box::new(Gated {
                inner: handler,
                gate: Arc::clone(gate),
            }),
            None => handler,
        });
    }
    Ok((handlers, approvals, again))
}

/// `handler`, bounded by `pairing`'s limits when given.
fn limited(
    handler: Box<dyn ChallengeHandler>,
    pairing: Option<&Pairing>,
) -> Box<dyn ChallengeHandler> {
    match pairing {
        Some(pairing) => Box::new(PairLimited {
            inner: handler,
            pairing: pairing.clone(),
        }),
        None => handler,
    }
}

/// The face answering a namespace CA's pairing records.
struct HintFace {
    prefix: Name,
    face_id: FaceId,
    task: tokio::task::JoinHandle<()>,
}

/// A namespace CA's key as a membership of its namespace: what a host shows
/// on its links so a peer of the namespace knows it reached the CA.
#[derive(Clone)]
pub struct CaMembership {
    /// The namespace the CA serves, e.g. `/home`.
    pub namespace: Name,
    /// The CA certificate, then the namespace root that issued it
    /// (wire-encoded Data).
    pub chain: Vec<bytes::Bytes>,
    /// The CA key.
    pub signer: Arc<dyn ndn_security::Signer>,
}

impl std::fmt::Debug for CaMembership {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaMembership")
            .field("namespace", &self.namespace)
            .field("chain", &self.chain.len())
            .field("key", self.signer.key_name())
            .finish()
    }
}

/// A CA serving on an engine ([`PreparedCa::start`]).
pub struct CaHost {
    prefix: Name,
    face_id: FaceId,
    engine: ForwarderEngine,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    state: Arc<CaState>,
    invites: CaInvites,
    approvals: Option<ApprovalStore>,
    asked_again: Option<Arc<AskedAgain>>,
    status: Option<ApprovalService>,
    pairing: Pairing,
    hints: Option<HintFace>,
    membership: Option<CaMembership>,
    /// The namespace and PIB of a namespace CA on its root device.
    namespace: Option<Name>,
    pib: Option<ndn_security::FilePib>,
    issued: ndn_cert::CaIssued,
}

impl CaHost {
    /// The CA prefix.
    pub fn prefix(&self) -> &Name {
        &self.prefix
    }

    /// The CA's state: issued certificates and revocations, which the host
    /// administers directly (`CaState::revoke_issued_under`) and hands to
    /// what follows its namespace's trust context.
    pub fn state(&self) -> &Arc<CaState> {
        &self.state
    }

    /// The CA's invites, which its `token` challenge redeems.
    pub fn invites(&self) -> &CaInvites {
        &self.invites
    }

    /// The approval requests, when the CA offers `device-approval`: the
    /// local operator decides them here.
    pub fn approvals(&self) -> Option<&ApprovalStore> {
        self.approvals.as_ref()
    }

    /// The devices that ask to be let in again after a recovery made on this device: who
    /// asks, the digits the person types, opening it again and closing it.
    pub fn asked_again(&self) -> Option<&Arc<AskedAgain>> {
        self.asked_again.as_ref()
    }

    /// The approval service answering `<prefix>/CA/STATUS`, whose held
    /// status Interests a host releases when it stops
    /// ([`ApprovalService::release_held`]).
    pub fn status(&self) -> Option<&ApprovalService> {
        self.status.as_ref()
    }

    /// The CA's pairing codes: make, list, withdraw.
    pub fn pairing(&self) -> &Pairing {
        &self.pairing
    }

    /// The keys the CA certified, as `ca/issued-list` and the devices list
    /// read them.
    pub fn issued(&self) -> &ndn_cert::CaIssued {
        &self.issued
    }

    /// The CA key as a membership of the namespace it serves, which the
    /// host shows on its links; `None` for a demo CA.
    pub fn own_membership(&self) -> Option<&CaMembership> {
        self.membership.as_ref()
    }

    /// Run the person encryption duties of the root device this namespace
    /// CA runs on ([`crate::root::enc::RootEnc`]), publishing through
    /// `published` (the running device's publisher), until [`stop`](Self::stop):
    /// from now on the CA seals the current key to each admin or member
    /// joiner at SUCCESS. A demo CA, or one without a PIB, has none.
    pub fn run_enc(
        &self,
        published: crate::publish::PublishedContexts,
    ) -> crate::root::enc::RootEnc {
        match (&self.pib, &self.namespace) {
            (Some(pib), Some(namespace)) => crate::root::enc::RootEnc::spawn(
                pib.clone(),
                namespace.clone(),
                self.engine.clone(),
                published,
                Arc::clone(&self.state),
                self.cancel.clone(),
            ),
            _ => crate::root::enc::RootEnc::none(),
        }
    }

    /// Stop serving: release held status Interests (devices then ask a
    /// restarted CA), withdraw the routes, remove the faces and wait for the
    /// CA to end.
    pub async fn stop(self) {
        if let Some(status) = &self.status {
            status.release_held(Duration::from_secs(1)).await;
        }
        self.cancel.cancel();
        self.engine.fib().remove_nexthop(&self.prefix, self.face_id);
        self.engine
            .fib()
            .remove_nexthop(&self.prefix.clone().append("CA"), self.face_id);
        self.engine.remove_face(self.face_id);
        if let Some(hints) = self.hints {
            self.engine
                .fib()
                .remove_nexthop(&hints.prefix, hints.face_id);
            self.engine.remove_face(hints.face_id);
            if let Err(e) = hints.task.await {
                tracing::warn!(target: "ca", prefix = %hints.prefix, error = %e, "the pairing records task ended abnormally");
            }
        }
        if let Err(e) = self.task.await {
            tracing::warn!(target: "ca", prefix = %self.prefix, error = %e, "the CA task ended abnormally");
        }
        tracing::info!(target: "ca", prefix = %self.prefix, "NDNCERT CA stopped");
    }
}
