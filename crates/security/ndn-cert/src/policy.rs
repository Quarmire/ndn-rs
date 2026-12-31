//! Issuance policy seam for NDNCERT.
//!
//! Three independent stages gate every issued certificate:
//!
//! 1. [`NamespacePolicy`] — pre-challenge: is the requested name in scope?
//! 2. [`crate::challenge::ChallengeHandler`] — interactive proof of control.
//! 3. [`IssuancePolicy`] — post-challenge: issue (with what validity) or deny.
//!
//! [`AcceptAllIssuance`] is the default for stage 3.

use std::time::Duration;

use ndn_packet::Name;
use ndn_security::Certificate;

use crate::attestation::AttestationSet;
use crate::protocol::CertRequest;

#[derive(Debug, Clone)]
pub enum PolicyDecision {
    Allow,
    Deny(String),
}

pub trait NamespacePolicy: Send + Sync {
    /// `requester_cert` is `None` for first enrollment.
    fn evaluate(
        &self,
        requested_name: &Name,
        requester_cert: Option<&Certificate>,
        ca_prefix: &Name,
    ) -> PolicyDecision;
}

/// Allow requests strictly under the requester's own identity prefix
/// (or anywhere under the CA's identity prefix for first enrollment).
pub struct HierarchicalPolicy;

impl NamespacePolicy for HierarchicalPolicy {
    fn evaluate(
        &self,
        requested_name: &Name,
        requester_cert: Option<&Certificate>,
        ca_prefix: &Name,
    ) -> PolicyDecision {
        let ca_identity = strip_ca_suffix(ca_prefix);
        let requester_prefix = match requester_cert {
            None => ca_identity.clone(),
            Some(cert) => strip_key_suffix(cert.name.as_ref()),
        };

        if requested_name.has_prefix(&requester_prefix) {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny(format!(
                "{} is not under requester prefix {}",
                requested_name, requester_prefix
            ))
        }
    }
}

/// A namespace CA's NEW-time policy: only names its [`RolePolicy`] could
/// ever issue — device keys `/<ns>/<role>/<device>/KEY/<id>` — reach a
/// challenge, so a stranger cannot open requests (or hold the CA's
/// approval budget) under made-up names.
pub struct RoleLayoutPolicy {
    namespace: Name,
}

impl RoleLayoutPolicy {
    pub fn new(namespace: Name) -> Self {
        Self { namespace }
    }
}

impl NamespacePolicy for RoleLayoutPolicy {
    fn evaluate(
        &self,
        requested_name: &Name,
        _requester_cert: Option<&Certificate>,
        _ca_prefix: &Name,
    ) -> PolicyDecision {
        if crate::roles::parse_device_key(&self.namespace, requested_name).is_some() {
            return PolicyDecision::Allow;
        }
        let ns = &self.namespace;
        PolicyDecision::Deny(format!(
            "{requested_name} is not a device key {ns}/<role>/<device>/KEY/<id> (role admin, \
             member, node or guest): this CA certifies device keys only; ask again as \
             {ns}/<role>/<device>"
        ))
    }
}

/// Explicit (requester_prefix → allowed_prefix) delegation rules.
pub struct DelegationPolicy {
    pub rules: Vec<(Name, Name)>,
    /// If true, requesters without a cert may request under any allowed prefix.
    pub allow_new_devices: bool,
}

impl DelegationPolicy {
    pub fn new() -> Self {
        Self {
            rules: Vec::new(),
            allow_new_devices: true,
        }
    }

    pub fn allow(mut self, requester_prefix: Name, allowed_prefix: Name) -> Self {
        self.rules.push((requester_prefix, allowed_prefix));
        self
    }
}

impl Default for DelegationPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl NamespacePolicy for DelegationPolicy {
    fn evaluate(
        &self,
        requested_name: &Name,
        requester_cert: Option<&Certificate>,
        _ca_prefix: &Name,
    ) -> PolicyDecision {
        match requester_cert {
            None => {
                if self.allow_new_devices {
                    for (_, allowed) in &self.rules {
                        if requested_name.has_prefix(allowed) {
                            return PolicyDecision::Allow;
                        }
                    }
                    PolicyDecision::Deny("no matching rule for new device".to_string())
                } else {
                    PolicyDecision::Deny("new devices not allowed".to_string())
                }
            }
            Some(cert) => {
                let requester_identity = strip_key_suffix(cert.name.as_ref());
                for (req_prefix, allowed_prefix) in &self.rules {
                    if requester_identity.has_prefix(req_prefix)
                        && requested_name.has_prefix(allowed_prefix)
                    {
                        return PolicyDecision::Allow;
                    }
                }
                PolicyDecision::Deny("no matching delegation rule".to_string())
            }
        }
    }
}

pub struct IssuanceContext<'a> {
    pub cert_request: &'a CertRequest,
    pub challenge_type: &'a str,
    /// The attestation the satisfied challenge produced (a kind-only leaf
    /// when the handler supplied none). Lets a policy gate on *how* the
    /// challenge was met — e.g. require a signed `device-approval` leaf —
    /// beyond what `challenge_type` alone conveys. Always `Some` from the CA.
    pub attestation: Option<&'a AttestationSet>,
    pub ca_prefix: &'a Name,
    pub default_validity: Duration,
    pub max_validity: Duration,
}

#[derive(Debug, Clone)]
pub enum IssuanceDecision {
    /// Validity is clamped to `IssuanceContext::max_validity` before signing.
    Issue { validity: Duration },
    /// Surfaced to the requester via `error_info`.
    Deny(String),
}

/// Post-challenge issuance gate. Invoked once per request after the
/// challenge reaches [`crate::challenge::ChallengeOutcome::Approved`] and
/// before the CA mints the cert.
pub trait IssuancePolicy: Send + Sync {
    fn decide(&self, ctx: &IssuanceContext<'_>) -> IssuanceDecision;

    /// The identity the key `key_name` would be certified under, when this
    /// policy holds that identity to one certified key at a time. The CA
    /// then refuses to certify a new key under an identity that already
    /// holds a valid certificate it issued for another key, until that
    /// certificate is revoked — whatever the challenge proves, an admin's
    /// approval included (nothing expresses a re-key). `None` (the
    /// default): an identity may hold any number of certified keys.
    fn single_key_identity(&self, _key_name: &Name) -> Option<SingleKeyIdentity> {
        None
    }

    /// Whether this policy ever issues on the CA's built-in
    /// [`RENEWAL_CHALLENGE`](crate::renewal::RENEWAL_CHALLENGE): the CA
    /// offers renewal only then. A renewal reaches [`decide`](Self::decide)
    /// with a `renewal` attestation leaf once the CA has checked that the
    /// requester holds a current, unrevoked certificate it issued (or an
    /// earlier CA of its identity issued, see [`crate::renewal`]) for the
    /// same key; the policy then decides whether that certificate's role is
    /// renewable and for how long. Default `false`: no renewal.
    fn offers_renewal(&self) -> bool {
        false
    }
}

/// An identity that may hold one certified key at a time (see
/// [`IssuancePolicy::single_key_identity`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleKeyIdentity {
    pub identity: Name,
}

/// Issues every challenge-passing request at `default_validity`.
pub struct AcceptAllIssuance;

impl IssuancePolicy for AcceptAllIssuance {
    fn decide(&self, ctx: &IssuanceContext<'_>) -> IssuanceDecision {
        IssuanceDecision::Issue {
            validity: ctx.default_validity,
        }
    }
}

/// Issues only when every policy issues, at the shortest validity offered;
/// an identity is held to one key when any policy holds it so, and renewal
/// is offered when any policy offers it.
pub struct AllIssuance(Vec<Box<dyn IssuancePolicy>>);

impl AllIssuance {
    pub fn new(policies: Vec<Box<dyn IssuancePolicy>>) -> Self {
        Self(policies)
    }
}

impl IssuancePolicy for AllIssuance {
    fn decide(&self, ctx: &IssuanceContext<'_>) -> IssuanceDecision {
        let mut validity = ctx.max_validity;
        for policy in &self.0 {
            match policy.decide(ctx) {
                IssuanceDecision::Issue { validity: v } => validity = validity.min(v),
                deny @ IssuanceDecision::Deny(_) => return deny,
            }
        }
        IssuanceDecision::Issue { validity }
    }

    fn single_key_identity(&self, key_name: &Name) -> Option<SingleKeyIdentity> {
        self.0.iter().find_map(|p| p.single_key_identity(key_name))
    }

    fn offers_renewal(&self) -> bool {
        self.0.iter().any(|p| p.offers_renewal())
    }
}

/// Under `prefix`, require the satisfied challenge's attestation to carry a
/// leaf of `required_kind` (e.g. names under `/high-trust` must have been met
/// with a `device-approval` challenge). Requests outside `prefix` issue
/// normally. With `require_signed`, the matching leaf must additionally carry
/// an independent signature — an admin device's signed approval — so the
/// gate distinguishes a *signed* approval from a local operator's, which
/// carries none. With `accept_local_operator` as well, the CA's policy also
/// takes a local operator's approval (`approver_kind = local-operator`
/// evidence) in place of a signature.
pub struct RequireAttestationKind {
    pub prefix: Name,
    pub required_kind: String,
    pub require_signed: bool,
    pub accept_local_operator: bool,
}

impl RequireAttestationKind {
    pub fn new(prefix: Name, required_kind: impl Into<String>) -> Self {
        Self {
            prefix,
            required_kind: required_kind.into(),
            require_signed: false,
            accept_local_operator: false,
        }
    }

    pub fn require_signed(mut self, yes: bool) -> Self {
        self.require_signed = yes;
        self
    }

    /// Under `require_signed`, also accept a local operator's approval
    /// (builder).
    pub fn accept_local_operator(mut self, yes: bool) -> Self {
        self.accept_local_operator = yes;
        self
    }

    fn leaf_counts(&self, leaf: &crate::attestation::ChallengeAttestation) -> bool {
        use crate::challenge::device_approval::APPROVER_KIND_EVIDENCE;
        let by_local_operator = || {
            leaf.evidence
                .get(APPROVER_KIND_EVIDENCE)
                .and_then(|v| v.as_str())
                == Some("local-operator")
        };
        leaf.kind == self.required_kind
            && (!self.require_signed
                || leaf.signature.is_some()
                || (self.accept_local_operator && by_local_operator()))
    }
}

impl IssuancePolicy for RequireAttestationKind {
    fn decide(&self, ctx: &IssuanceContext<'_>) -> IssuanceDecision {
        let Ok(name) = ctx.cert_request.name.parse::<Name>() else {
            return IssuanceDecision::Deny(format!(
                "unparsable subject name: {}",
                ctx.cert_request.name
            ));
        };
        if !name.has_prefix(&self.prefix) {
            return IssuanceDecision::Issue {
                validity: ctx.default_validity,
            };
        }
        let satisfied = ctx
            .attestation
            .is_some_and(|set| set.leaves.iter().any(|leaf| self.leaf_counts(leaf)));
        if satisfied {
            IssuanceDecision::Issue {
                validity: ctx.default_validity,
            }
        } else if self.require_signed {
            let local = if self.accept_local_operator {
                " or the CA host's local operator's"
            } else {
                " (this CA does not count a local operator's approval, which carries no \
                 signature)"
            };
            IssuanceDecision::Deny(format!(
                "names under {} require a `{}` challenge attestation signed by an admin \
                 device{local}: approve it from an admin device",
                self.prefix, self.required_kind
            ))
        } else {
            IssuanceDecision::Deny(format!(
                "names under {} require a `{}` challenge attestation",
                self.prefix, self.required_kind
            ))
        }
    }
}

/// Evidence key under which [`crate::TokenChallenge`] records a scoped
/// token's scope in its attestation leaf.
pub const TOKEN_SCOPE_EVIDENCE: &str = "scope";

/// Role-enforcing issuance for a namespace rooted at `namespace`
/// (`docs/specs/personal-namespace.md` §2, §8). Issues only for device
/// keys `/<ns>/<role>/<device>/KEY/<id>…` ([`crate::roles`]), and only when
/// the satisfied challenge is strong enough for the role:
///
/// - an admin's **device approval** (`device-approval`) admits any role;
///   the roles of [`ApprovalPolicy::roles`] (default `admin`, `node`) are
///   admitted *only* so, and — with [`ApprovalPolicy::invite_also`] — only
///   when an invite token was redeemed with the request as well;
/// - an invite **token** admits a `member` when it is unscoped or scoped
///   inside `/<ns>/member`, and a `guest` only when scoped inside
///   `/<ns>/guest` (a guest invite), unless the role
///   needs an approval;
/// - a **renewal** (the CA's built-in [`RENEWAL_CHALLENGE`](crate::renewal::RENEWAL_CHALLENGE):
///   the requester proved it holds a current, unrevoked certificate this CA
///   — or an earlier CA of its identity — issued for the same key) admits
///   the role of that certificate when the role is renewable
///   ([`RoleTerms::renewable`]; every role but `guest` by default, so guest
///   access simply ends);
/// - other challenges (pin, email, nop, …) admit no role;
/// - a device identity `/<ns>/<role>/<device>` holds one certified key at a
///   time ([`single_key_identity`](IssuancePolicy::single_key_identity)):
///   neither a token nor an admin's approval certifies a new key under a
///   name already certified to another key, so neither can take over an
///   enrolled device's name; that needs the old certificate revoked first.
///
/// Each role's certificates last [`RoleTerms::validity`] (the CA's default
/// validity when unset).
#[derive(Clone)]
pub struct RolePolicy {
    namespace: Name,
    terms: [RoleTerms; crate::roles::Role::ALL.len()],
    approval: ApprovalPolicy,
}

/// What enrollment needs an admin's approval for — policy in data: the
/// namespace's trust context advertises it
/// ([`EnrollmentHint`](ndn_security::EnrollmentHint)), and a namespace CA
/// enforces exactly what its context advertises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPolicy {
    /// Roles whose certificates are issued only on an admin's approval.
    pub roles: Vec<crate::roles::Role>,
    /// Whether a request for one of those roles must also redeem an invite
    /// token (`token AND device-approval`).
    pub invite_also: bool,
}

impl Default for ApprovalPolicy {
    /// Admins and nodes by an admin's approval alone: what a context made
    /// before its enrollment hint carried roles means.
    fn default() -> Self {
        Self {
            roles: vec![crate::roles::Role::Admin, crate::roles::Role::Node],
            invite_also: false,
        }
    }
}

impl ApprovalPolicy {
    /// What a new namespace's first context advertises unless told
    /// otherwise ([`ndn_security::EnrollmentHint::namespace_default`]):
    /// admins, nodes and members by an invite AND an admin's approval, so
    /// every pairing is confirmed at the CA's device (SHAPES-R2R3 §7 Q1);
    /// guests by invite.
    pub fn new_namespace() -> Self {
        Self {
            roles: vec![
                crate::roles::Role::Admin,
                crate::roles::Role::Node,
                crate::roles::Role::Member,
            ],
            invite_also: true,
        }
    }

    /// What enrollment in `ctx`'s namespace needs an admin's approval for:
    /// what its enrollment hint advertises, the default for a context made
    /// before the hint carried it.
    pub fn of_context(ctx: &ndn_security::SignedTrustContext) -> Self {
        ctx.enrollment_hint()
            .and_then(Self::from_hint)
            .unwrap_or_default()
    }

    /// The policy a context's enrollment hint advertises; `None` for a hint
    /// that names no approval roles (contexts made before the hint carried
    /// them).
    pub fn from_hint(hint: &ndn_security::EnrollmentHint) -> Option<Self> {
        if hint.approval_roles.is_empty() {
            return None;
        }
        let roles = hint
            .approval_roles
            .iter()
            .filter_map(|r| r.parse().ok())
            .collect();
        Some(Self {
            roles,
            invite_also: hint.require_all,
        })
    }

    /// The enrollment hint advertising this policy: invite tokens and
    /// admins' approvals, both required for the approval roles when
    /// `invite_also`.
    pub fn to_hint(&self) -> ndn_security::EnrollmentHint {
        ndn_security::EnrollmentHint {
            challenges: vec!["token".into(), DEVICE_APPROVAL.into()],
            require_all: self.invite_also,
            approval_roles: self.roles.iter().map(|r| r.to_string()).collect(),
        }
    }

    /// In words, for messages and `ndn-fwd init`: `admin, node by an
    /// admin's approval; member, guest by invite`.
    pub fn describe(&self) -> String {
        let list = |roles: Vec<&str>| roles.join(", ");
        let approved: Vec<&str> = self.roles.iter().map(|r| r.as_str()).collect();
        let invited: Vec<&str> = crate::roles::Role::ALL
            .iter()
            .filter(|r| !self.roles.contains(r))
            .map(|r| r.as_str())
            .collect();
        let how = if self.invite_also {
            "by an invite AND an admin's approval"
        } else {
            "by an admin's approval"
        };
        match (approved.is_empty(), invited.is_empty()) {
            (true, _) => format!("{} by invite (or an admin's approval)", list(invited)),
            (false, true) => format!("{} {how}", list(approved)),
            (false, false) => format!("{} {how}; {} by invite", list(approved), list(invited)),
        }
    }
}

/// What a [`RolePolicy`] grants one role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleTerms {
    /// Lifetime of the role's certificates; `None`: the CA's default
    /// validity ([`IssuanceContext::default_validity`]).
    pub validity: Option<Duration>,
    /// Whether a certificate of this role may be renewed.
    pub renewable: bool,
}

impl RolePolicy {
    /// Every role at the CA's default validity; every role but `guest`
    /// renewable.
    pub fn new(namespace: Name) -> Self {
        let terms = |role| RoleTerms {
            validity: None,
            renewable: role != crate::roles::Role::Guest,
        };
        Self {
            namespace,
            terms: crate::roles::Role::ALL.map(terms),
            approval: ApprovalPolicy::default(),
        }
    }

    /// Which roles need an admin's approval, and whether an invite too
    /// (builder; default [`ApprovalPolicy::default`]).
    pub fn with_approval(mut self, approval: ApprovalPolicy) -> Self {
        self.approval = approval;
        self
    }

    pub fn approval(&self) -> &ApprovalPolicy {
        &self.approval
    }

    pub fn namespace(&self) -> &Name {
        &self.namespace
    }

    /// Issue `role`'s certificates for `validity` (builder).
    pub fn with_validity(mut self, role: crate::roles::Role, validity: Duration) -> Self {
        self.terms[role_index(role)].validity = Some(validity);
        self
    }

    /// Whether `role`'s certificates may be renewed (builder).
    pub fn with_renewable(mut self, role: crate::roles::Role, renewable: bool) -> Self {
        self.terms[role_index(role)].renewable = renewable;
        self
    }

    /// What this policy grants `role`.
    pub fn terms(&self, role: crate::roles::Role) -> RoleTerms {
        self.terms[role_index(role)]
    }
}

fn role_index(role: crate::roles::Role) -> usize {
    crate::roles::Role::ALL
        .iter()
        .position(|r| *r == role)
        .expect("Role::ALL lists every role")
}

/// The challenge kind through which an admin approves a device.
const DEVICE_APPROVAL: &str = "device-approval";

/// The satisfied leaves of kind `kind`. A single-challenge set is only
/// believed when the CA ran that very challenge.
fn satisfied<'a>(
    ctx: &'a IssuanceContext<'_>,
    kind: &'a str,
) -> impl Iterator<Item = &'a crate::attestation::ChallengeAttestation> + 'a {
    let leaves = ctx.attestation.map(|s| s.leaves.as_slice()).unwrap_or(&[]);
    let single = ctx
        .attestation
        .is_some_and(|s| s.combinator == crate::attestation::Combinator::Single);
    leaves
        .iter()
        .filter(move |l| l.kind == kind && (!single || ctx.challenge_type == kind))
}

/// Whether the satisfied challenge carries a believed leaf of `kind`.
pub(crate) fn attested(ctx: &IssuanceContext<'_>, kind: &str) -> bool {
    satisfied(ctx, kind).next().is_some()
}

impl IssuancePolicy for RolePolicy {
    fn decide(&self, ctx: &IssuanceContext<'_>) -> IssuanceDecision {
        use crate::roles::{Role, parse_device_key, role_prefix};

        let Some(device) = ctx
            .cert_request
            .name
            .parse::<Name>()
            .ok()
            .and_then(|name| parse_device_key(&self.namespace, &name))
        else {
            return IssuanceDecision::Deny(format!(
                "{} is not a device key {}/<role>/<device>/KEY/<id> \
                 (role admin, member, node or guest)",
                ctx.cert_request.name, self.namespace
            ));
        };
        let role = device.role;
        let terms = self.terms(role);
        let issue = IssuanceDecision::Issue {
            validity: terms.validity.unwrap_or(ctx.default_validity),
        };
        let needs_approval = self.approval.roles.contains(&role);
        if attested(ctx, DEVICE_APPROVAL) {
            let invited = || {
                use crate::challenge::device_approval::{ASKED_AGAIN_EVIDENCE, INVITE_EVIDENCE};
                satisfied(ctx, DEVICE_APPROVAL).any(|leaf| {
                    [INVITE_EVIDENCE, ASKED_AGAIN_EVIDENCE]
                        .iter()
                        .any(|e| leaf.evidence.get(*e).and_then(|v| v.as_bool()) == Some(true))
                })
            };
            if needs_approval && self.approval.invite_also && !invited() {
                return IssuanceDecision::Deny(format!(
                    "this CA certifies a {role} device only on an invite AND an admin's \
                     approval, and the approved request redeemed no invite: ask again as {role} \
                     with an invite link"
                ));
            }
            return issue;
        }
        if attested(ctx, crate::renewal::RENEWAL_CHALLENGE) {
            if terms.renewable {
                return issue;
            }
            return IssuanceDecision::Deny(format!(
                "{role} certificates are not renewable at this CA: the certificate ends at its \
                 expiry; for access after that, ask for a new invite"
            ));
        }
        if needs_approval {
            return IssuanceDecision::Deny(format!(
                "{role} certificates need an admin's approval: ask as {role} with the \
                 namespace's anchor link and have an admin approve the request on an admin \
                 device; a token alone never issues one"
            ));
        }
        let role_scope = role_prefix(&self.namespace, role);
        let token_admits = satisfied(ctx, "token").any(|leaf| {
            let scope = leaf
                .evidence
                .get(TOKEN_SCOPE_EVIDENCE)
                .and_then(|v| v.as_str())
                .map(|s| s.parse::<Name>());
            match scope {
                None => role == Role::Member,
                Some(Ok(scope)) => scope.has_prefix(&role_scope),
                Some(Err(_)) => false,
            }
        });
        if token_admits {
            return issue;
        }
        IssuanceDecision::Deny(match role {
            Role::Guest => format!(
                "guest certificates need a guest-scoped invite token (scoped to {role_scope}) \
                 or an admin's device approval"
            ),
            Role::Service => format!(
                "service certificates need a service-scoped invite token (scoped to {role_scope}) \
                 or an admin's device approval"
            ),
            _ => format!(
                "member certificates need a member invite token or an admin's device approval \
                 (challenge {} admits no role)",
                ctx.challenge_type
            ),
        })
    }

    fn single_key_identity(&self, key_name: &Name) -> Option<SingleKeyIdentity> {
        crate::roles::parse_device_key(&self.namespace, key_name)?;
        let identity_len = self.namespace.len() + 2;
        Some(SingleKeyIdentity {
            identity: Name::from_components(key_name.components()[..identity_len].iter().cloned()),
        })
    }

    fn offers_renewal(&self) -> bool {
        self.terms.iter().any(|t| t.renewable)
    }
}

fn strip_key_suffix(name: &Name) -> Name {
    let comps = name.components();
    let key_pos = comps
        .iter()
        .rposition(|c| c.typ == 0x08 && c.value.as_ref() == b"KEY");
    match key_pos {
        Some(pos) if pos > 0 => Name::from_components(comps[..pos].iter().cloned()),
        _ => name.clone(),
    }
}

fn strip_ca_suffix(name: &Name) -> Name {
    let comps = name.components();
    if let Some(last) = comps.last()
        && last.typ == 0x08
        && last.value.as_ref() == b"CA"
    {
        return Name::from_components(comps[..comps.len() - 1].iter().cloned());
    }
    name.clone()
}

#[cfg(test)]
mod issuance_tests {
    use super::*;
    use crate::protocol::CertRequest;

    fn ctx<'a>(
        req: &'a CertRequest,
        challenge_type: &'a str,
        ca_prefix: &'a Name,
    ) -> IssuanceContext<'a> {
        ctx_att(req, challenge_type, ca_prefix, None)
    }

    fn ctx_att<'a>(
        req: &'a CertRequest,
        challenge_type: &'a str,
        ca_prefix: &'a Name,
        attestation: Option<&'a AttestationSet>,
    ) -> IssuanceContext<'a> {
        IssuanceContext {
            cert_request: req,
            challenge_type,
            attestation,
            ca_prefix,
            default_validity: Duration::from_secs(86_400),
            max_validity: Duration::from_secs(7 * 86_400),
        }
    }

    fn req(name: &str) -> CertRequest {
        CertRequest {
            name: name.to_string(),
            public_key: String::new(),
            not_before: 0,
            not_after: 0,
        }
    }

    #[test]
    fn accept_all_issues_at_default_validity() {
        let policy = AcceptAllIssuance;
        let r = req("/registry/zone-a/device/x");
        let ca = "/registry/CA".parse::<Name>().unwrap();
        match policy.decide(&ctx(&r, "token", &ca)) {
            IssuanceDecision::Issue { validity } => {
                assert_eq!(validity, Duration::from_secs(86_400));
            }
            IssuanceDecision::Deny(r) => panic!("default policy should accept, got deny: {r}"),
        }
    }

    struct RegistryIssuance {
        allowed_zone: Name,
    }

    impl IssuancePolicy for RegistryIssuance {
        fn decide(&self, ctx: &IssuanceContext<'_>) -> IssuanceDecision {
            if ctx.challenge_type != "token" {
                return IssuanceDecision::Deny(format!(
                    "registry requires `token` challenge, got `{}`",
                    ctx.challenge_type
                ));
            }
            let Ok(name) = ctx.cert_request.name.parse::<Name>() else {
                return IssuanceDecision::Deny(format!(
                    "unparsable subject name: {}",
                    ctx.cert_request.name
                ));
            };
            if !name.has_prefix(&self.allowed_zone) {
                return IssuanceDecision::Deny(format!(
                    "{} is outside registry zone {}",
                    name, self.allowed_zone
                ));
            }
            IssuanceDecision::Issue {
                validity: Duration::from_secs(7 * 86_400),
            }
        }
    }

    /// All policies must issue; the shortest validity wins; the first
    /// denial is the answer.
    #[test]
    fn all_issuance_is_the_conjunction_at_the_shortest_validity() {
        let ca = "/registry/CA".parse::<Name>().unwrap();
        let both = AllIssuance::new(vec![
            Box::new(AcceptAllIssuance),
            Box::new(RegistryIssuance {
                allowed_zone: "/registry/zone-a".parse().unwrap(),
            }),
        ]);
        let r = req("/registry/zone-a/device/x");
        assert!(matches!(
            both.decide(&ctx(&r, "token", &ca)),
            IssuanceDecision::Issue { validity } if validity == Duration::from_secs(86_400)
        ));
        let outside = req("/registry/zone-b/device/x");
        assert!(matches!(
            both.decide(&ctx(&outside, "token", &ca)),
            IssuanceDecision::Deny(r) if r.contains("outside registry zone")
        ));
        assert!(!both.offers_renewal());
        let none = AllIssuance::new(Vec::new());
        assert!(matches!(
            none.decide(&ctx(&r, "pin", &ca)),
            IssuanceDecision::Issue { validity } if validity == Duration::from_secs(7 * 86_400)
        ));
    }

    #[test]
    fn registry_policy_allows_in_zone_token_request() {
        let zone: Name = "/registry/zone-a".parse().unwrap();
        let policy = RegistryIssuance { allowed_zone: zone };
        let r = req("/registry/zone-a/device/x");
        let ca = "/registry/CA".parse::<Name>().unwrap();
        match policy.decide(&ctx(&r, "token", &ca)) {
            IssuanceDecision::Issue { validity } => {
                assert_eq!(validity, Duration::from_secs(7 * 86_400));
            }
            IssuanceDecision::Deny(r) => panic!("expected accept, got deny: {r}"),
        }
    }

    #[test]
    fn registry_policy_denies_wrong_challenge() {
        let zone: Name = "/registry/zone-a".parse().unwrap();
        let policy = RegistryIssuance { allowed_zone: zone };
        let r = req("/registry/zone-a/device/x");
        let ca = "/registry/CA".parse::<Name>().unwrap();
        match policy.decide(&ctx(&r, "pin", &ca)) {
            IssuanceDecision::Deny(reason) => {
                assert!(
                    reason.contains("token"),
                    "deny reason should mention required challenge: {reason}"
                );
            }
            IssuanceDecision::Issue { .. } => panic!("expected deny on wrong challenge"),
        }
    }

    #[test]
    fn registry_policy_denies_out_of_zone() {
        let zone: Name = "/registry/zone-a".parse().unwrap();
        let policy = RegistryIssuance { allowed_zone: zone };
        let r = req("/registry/zone-b/device/x");
        let ca = "/registry/CA".parse::<Name>().unwrap();
        match policy.decide(&ctx(&r, "token", &ca)) {
            IssuanceDecision::Deny(reason) => {
                assert!(reason.contains("outside"), "reason: {reason}");
            }
            IssuanceDecision::Issue { .. } => panic!("expected deny on out-of-zone name"),
        }
    }

    use crate::attestation::{AttestationSet, ChallengeAttestation};

    fn signed_device_approval() -> AttestationSet {
        let mut leaf = ChallengeAttestation::of_kind("device-approval");
        leaf.signature = Some("c2ln".to_string()); // base64-ish placeholder
        AttestationSet::single(leaf)
    }

    #[test]
    fn require_attestation_allows_outside_gated_prefix() {
        let policy = RequireAttestationKind::new("/high-trust".parse().unwrap(), "device-approval");
        let r = req("/registry/zone-a/device/x");
        let ca = "/registry/CA".parse::<Name>().unwrap();
        // No attestation, but name is outside /high-trust → issue.
        assert!(matches!(
            policy.decide(&ctx(&r, "token", &ca)),
            IssuanceDecision::Issue { .. }
        ));
    }

    #[test]
    fn require_attestation_gates_inside_prefix() {
        let policy = RequireAttestationKind::new("/high-trust".parse().unwrap(), "device-approval");
        let r = req("/high-trust/device/x");
        let ca = "/high-trust/CA".parse::<Name>().unwrap();

        // token challenge → no device-approval leaf → deny.
        let token_att = AttestationSet::single(ChallengeAttestation::of_kind("token"));
        match policy.decide(&ctx_att(&r, "token", &ca, Some(&token_att))) {
            IssuanceDecision::Deny(reason) => assert!(reason.contains("device-approval")),
            IssuanceDecision::Issue { .. } => panic!("expected deny without device-approval leaf"),
        }

        // device-approval leaf present → issue.
        let da = signed_device_approval();
        assert!(matches!(
            policy.decide(&ctx_att(&r, "device-approval", &ca, Some(&da))),
            IssuanceDecision::Issue { .. }
        ));
    }

    #[test]
    fn require_signed_rejects_unsigned_leaf() {
        let policy = RequireAttestationKind::new("/high-trust".parse().unwrap(), "device-approval")
            .require_signed(true);
        let r = req("/high-trust/device/x");
        let ca = "/high-trust/CA".parse::<Name>().unwrap();

        // Unsigned (in-process) device-approval leaf → deny under require_signed.
        let unsigned = AttestationSet::single(ChallengeAttestation::of_kind("device-approval"));
        match policy.decide(&ctx_att(&r, "device-approval", &ca, Some(&unsigned))) {
            IssuanceDecision::Deny(reason) => assert!(reason.contains("signed")),
            IssuanceDecision::Issue { .. } => panic!("expected deny on unsigned leaf"),
        }

        // Signed leaf → issue.
        let signed = signed_device_approval();
        assert!(matches!(
            policy.decide(&ctx_att(&r, "device-approval", &ca, Some(&signed))),
            IssuanceDecision::Issue { .. }
        ));
    }

    fn issued(policy: &RolePolicy, name: &str, kind: &str, att: Option<&AttestationSet>) -> bool {
        let r = req(name);
        let ca = "/home/bob".parse::<Name>().unwrap();
        matches!(
            policy.decide(&ctx_att(&r, kind, &ca, att)),
            IssuanceDecision::Issue { .. }
        )
    }

    fn token_leaf(scope: Option<&str>) -> ChallengeAttestation {
        let leaf = ChallengeAttestation::of_kind("token");
        match scope {
            Some(s) => leaf.with_evidence(TOKEN_SCOPE_EVIDENCE, serde_json::json!(s)),
            None => leaf,
        }
    }

    /// Admin (and node) certificates need a device approval — alone or as a
    /// leaf of `token AND device-approval` — never a token alone.
    #[test]
    fn role_policy_admin_and_node_need_device_approval() {
        let policy = RolePolicy::new("/home/bob".parse().unwrap());
        let approval = AttestationSet::single(ChallengeAttestation::of_kind("device-approval"));
        let token = AttestationSet::single(token_leaf(None));
        let both = AttestationSet::new(
            crate::attestation::Combinator::AllOf,
            vec![
                token_leaf(None),
                ChallengeAttestation::of_kind("device-approval"),
            ],
        );
        for who in ["/home/bob/admin/desk/KEY/k1", "/home/bob/node/vps/KEY/k1"] {
            assert!(
                !issued(&policy, who, "token", Some(&token)),
                "{who} by token"
            );
            assert!(
                issued(&policy, who, "device-approval", Some(&approval)),
                "{who}"
            );
            assert!(
                issued(&policy, who, "all-of", Some(&both)),
                "{who} by token+approval"
            );
            // A single-challenge leaf the CA did not run is not believed.
            assert!(
                !issued(&policy, who, "token", Some(&approval)),
                "{who}: forged leaf"
            );
            // Approval-less composites do not qualify either.
            let tokens_only = AttestationSet::new(
                crate::attestation::Combinator::AllOf,
                vec![token_leaf(None), ChallengeAttestation::of_kind("pin")],
            );
            assert!(!issued(&policy, who, "all-of", Some(&tokens_only)), "{who}");
        }
    }

    /// Tokens admit members (unscoped or member-scoped) and guests only when
    /// guest-scoped; other challenges admit no role.
    #[test]
    fn role_policy_tokens_admit_members_and_scoped_guests() {
        let policy = RolePolicy::new("/home/bob".parse().unwrap());
        let member = "/home/bob/member/phone/KEY/k1";
        let guest = "/home/bob/guest/alice/KEY/k1";
        let unscoped = AttestationSet::single(token_leaf(None));
        let member_scoped = AttestationSet::single(token_leaf(Some("/home/bob/member")));
        let guest_scoped = AttestationSet::single(token_leaf(Some("/home/bob/guest")));

        assert!(issued(&policy, member, "token", Some(&unscoped)));
        assert!(issued(&policy, member, "token", Some(&member_scoped)));
        assert!(!issued(&policy, member, "token", Some(&guest_scoped)));
        assert!(!issued(&policy, guest, "token", Some(&unscoped)));
        assert!(!issued(&policy, guest, "token", Some(&member_scoped)));
        assert!(issued(&policy, guest, "token", Some(&guest_scoped)));
        let approval = AttestationSet::single(ChallengeAttestation::of_kind("device-approval"));
        assert!(issued(&policy, guest, "device-approval", Some(&approval)));

        let pin = AttestationSet::single(ChallengeAttestation::of_kind("pin"));
        assert!(!issued(&policy, member, "pin", Some(&pin)));
        assert!(!issued(&policy, member, "nop", None));
    }

    #[test]
    fn role_policy_issues_only_role_layout_device_keys() {
        let policy = RolePolicy::new("/home/bob".parse().unwrap());
        let approval = AttestationSet::single(ChallengeAttestation::of_kind("device-approval"));
        for name in [
            "/home/bob/laptop/KEY/k1",
            "/home/bob/CA/KEY/ca2",
            "/home/bob/KEY/root2",
            "/home/bob/member/phone",
            "/home/bob/member/admin/KEY/k1",
            "/home/alice/member/phone/KEY/k1",
            "not a name",
        ] {
            assert!(
                !issued(&policy, name, "device-approval", Some(&approval)),
                "{name} must not be issued"
            );
        }
    }

    /// A namespace CA takes at NEW only names its role policy could ever
    /// issue: device keys `/<ns>/<role>/<device>/KEY/<id>`.
    #[test]
    fn role_layout_policy_admits_only_device_keys_at_new() {
        let policy = RoleLayoutPolicy::new("/home/bob".parse().unwrap());
        let ca: Name = "/home/bob/CA".parse().unwrap();
        let admits = |name: &str| {
            matches!(
                policy.evaluate(&name.parse().unwrap(), None, &ca),
                PolicyDecision::Allow
            )
        };
        for name in ["/home/bob/member/phone/KEY/k1", "/home/bob/guest/tv/KEY/k1"] {
            assert!(admits(name), "{name}");
        }
        for name in [
            "/home/bob/laptop/KEY/k1",
            "/home/bob/g0/d0/KEY/k1",
            "/home/bob/CA/KEY/ca2",
            "/home/bob/member/phone",
            "/home/alice/member/phone/KEY/k1",
        ] {
            assert!(!admits(name), "{name}");
        }
    }
}
