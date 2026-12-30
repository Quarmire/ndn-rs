//! Fail closed on a narrowing: a running namespace CA takes no new request
//! once the trust context version this device holds advertises another
//! approval policy than the one the CA runs with.
//!
//! The CA's approval policy (which roles need an admin's approval, whether
//! an invite too) is fixed when it starts: its challenge set and issuance
//! policy are built from it. A newer version adopted while it runs may
//! advertise another one; devices then follow the new version, so the CA
//! must not keep admitting by the old one. Every challenge a new request
//! runs is gated: while the held version disagrees, it is refused with
//! `ca-policy-disagrees` before the challenge begins, so no invite is
//! redeemed and no approval request recorded. Renewals (the CA's built-in
//! challenge, not in the challenge set) and request status are not gated.
//! The host starts the CA again with a configuration that agrees.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use ndn_cert::approval::IssueClaim;
use ndn_cert::challenge::{ChallengeOutcome, ChallengeState};
use ndn_cert::protocol::CertRequest;
use ndn_cert::{ApprovalPolicy, AttestationSet, CertError, ChallengeHandler, PolicyInput};
use ndn_packet::Name;
use ndn_security::Keyring;

use crate::{TrustRefusal, code};

/// The state key a refused request's challenge state carries.
const REFUSED: &str = "ca-policy-disagrees";

/// What the CA runs with, checked against the held trust context.
pub(super) struct PolicyGate {
    namespace: Name,
    stated: PolicyInput,
    running: ApprovalPolicy,
    /// The version the CA started under (`None`: none was stored).
    started_under: Option<u64>,
    /// The engine's keyring, set when the CA starts.
    keyring: OnceLock<Arc<Keyring>>,
}

fn same(a: &ApprovalPolicy, b: &ApprovalPolicy) -> bool {
    let sorted = |p: &ApprovalPolicy| {
        let mut roles: Vec<&str> = p.roles.iter().map(|r| r.as_str()).collect();
        roles.sort_unstable();
        roles.dedup();
        roles
    };
    a.invite_also == b.invite_also && sorted(a) == sorted(b)
}

impl PolicyGate {
    pub(super) fn new(
        namespace: Name,
        stated: PolicyInput,
        running: ApprovalPolicy,
        started_under: Option<u64>,
    ) -> Self {
        Self {
            namespace,
            stated,
            running,
            started_under,
            keyring: OnceLock::new(),
        }
    }

    pub(super) fn follow(&self, keyring: Arc<Keyring>) {
        let _ = self.keyring.set(keyring);
    }

    /// Why new requests are refused now; `None` while the held version is
    /// the one the CA started under, or advertises the policy it runs.
    pub(super) fn refusal(&self) -> Option<TrustRefusal> {
        let keyring = self.keyring.get()?;
        let ctx = keyring
            .contexts()
            .into_iter()
            .find(|c| c.namespace() == &self.namespace)?;
        if self.started_under.is_some_and(|v| ctx.version() <= v) {
            return None;
        }
        let advertised = ctx
            .enrollment_hint()
            .and_then(ApprovalPolicy::from_hint)
            .map(|p| (ctx.version(), p));
        let described = advertised.as_ref().map_or_else(
            || ApprovalPolicy::default().describe(),
            |(_, p)| p.describe(),
        );
        let disagreement = match ApprovalPolicy::reconcile(&self.stated, advertised) {
            Err(e) => e.to_string(),
            Ok(policy) if !same(&policy, &self.running) => format!(
                "the namespace's trust context (v{}) advertises {}, but this CA runs with {}",
                ctx.version(),
                policy.describe(),
                self.running.describe()
            ),
            Ok(_) => return None,
        };
        Some(
            TrustRefusal::new(
                code::CA_POLICY_DISAGREES,
                format!(
                    "ca-policy-disagrees: {disagreement}. The CA takes no new request until it is \
                     started again with a configuration that agrees; renewals and request status \
                     continue"
                ),
            )
            .with("namespace", &self.namespace)
            .with("version", ctx.version())
            .with("advertised", described)
            .with("running", self.running.describe()),
        )
    }
}

/// A challenge of the CA, run only while the gate lets new requests in.
pub(super) struct Gated {
    pub(super) inner: Box<dyn ChallengeHandler>,
    pub(super) gate: Arc<PolicyGate>,
}

impl Gated {
    fn refused(&self) -> Option<String> {
        let refusal = self.gate.refusal()?;
        tracing::warn!(
            target: "ca",
            namespace = %self.gate.namespace,
            challenge = self.inner.challenge_type(),
            reason = %refusal.reason,
            "refusing a new request: the held trust context advertises another approval policy"
        );
        Some(refusal.reason)
    }
}

impl ChallengeHandler for Gated {
    fn challenge_type(&self) -> &'static str {
        self.inner.challenge_type()
    }

    fn begin<'a>(
        &'a self,
        req: &'a CertRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ChallengeState, CertError>> + Send + 'a>> {
        match self.refused() {
            // The inner challenge never begins: nothing is redeemed or
            // recorded; `verify` answers the refusal.
            Some(reason) => {
                let state = ChallengeState {
                    challenge_type: self.inner.challenge_type().to_owned(),
                    data: serde_json::json!({ REFUSED: reason }),
                };
                Box::pin(async move { Ok(state) })
            }
            None => self.inner.begin(req),
        }
    }

    fn verify<'a>(
        &'a self,
        state: &'a ChallengeState,
        parameters: &'a serde_json::Map<String, serde_json::Value>,
    ) -> Pin<Box<dyn Future<Output = Result<ChallengeOutcome, CertError>> + Send + 'a>> {
        let refused = state
            .data
            .get(REFUSED)
            .and_then(|r| r.as_str())
            .map(str::to_owned)
            .or_else(|| self.refused());
        match refused {
            Some(reason) => Box::pin(async move { Ok(ChallengeOutcome::Denied(reason)) }),
            None => self.inner.verify(state, parameters),
        }
    }

    fn pending_parameters(
        &self,
        state: &ChallengeState,
    ) -> serde_json::Map<String, serde_json::Value> {
        self.inner.pending_parameters(state)
    }

    fn approvals(&self, attestation: &AttestationSet) -> Vec<IssueClaim> {
        self.inner.approvals(attestation)
    }
}
