//! Command authentication, `SignatureTime` replay protection, and the
//! NFD-vs-extended-module signing gate.

use std::sync::Arc;

use ndn_engine::ForwarderEngine;
#[cfg(unix)]
use ndn_face::local::operators;
use ndn_transport::{FaceId, FaceRights, PeerCredentials};

use ndn_cert::report::{TrustRefusal, code};

use crate::module::MgmtConfig;

#[cfg(test)]
use crate::wire::build_mgmt_response_wire;
use ndn_mgmt_wire::ControlParameters;
#[cfg(test)]
use ndn_packet::Name;

/// Resolve a command's `ControlParameters` slot per NFD spec: CP appears
/// either in the Name's 5th component or in `ApplicationParameters`, never
/// both. Returns the resolved slot, `None` when absent, or an `Err`
/// describing why a malformed shape was rejected.
pub(crate) fn resolve_control_parameters(
    in_name: Option<ControlParameters>,
    in_app_params: Option<ControlParameters>,
) -> Result<Option<ControlParameters>, &'static str> {
    match (in_name, in_app_params) {
        (Some(_), Some(_)) => Err("ControlParameters present in both Name and AppParameters"),
        (Some(p), None) | (None, Some(p)) => Ok(Some(p)),
        (None, None) => Ok(None),
    }
}

/// Sliding `SignatureTime` window for signed-command replay defence
/// (mirrors ndn-cxx `ValidationPolicyCommandInterest`).
pub const COMMAND_SIG_TIME_TOLERANCE_MS: u64 = 120_000;

/// Per-signer last-accepted `SignatureTime`, keyed by the signer's
/// certificate `Name`.
pub type CommandReplayCache =
    Arc<std::sync::Mutex<std::collections::HashMap<ndn_packet::Name, u64>>>;

/// Decide whether `sig_time_ms` is acceptable given `now_ms` and the last
/// accepted timestamp for the same signer. Rejects missing values,
/// timestamps outside `±tolerance_ms`, and any `sig_time <= last_seen`
/// (replay or reorder).
pub(crate) fn check_sig_time(
    sig_time_ms: Option<u64>,
    now_ms: u64,
    last_seen: Option<u64>,
    tolerance_ms: u64,
) -> Result<u64, String> {
    let Some(sig_time) = sig_time_ms else {
        return Err("signed command missing SignatureTime header".to_string());
    };
    let delta = now_ms.abs_diff(sig_time);
    if delta > tolerance_ms {
        return Err(format!(
            "command SignatureTime {sig_time} ms is outside ±{tolerance_ms} ms window of now={now_ms}"
        ));
    }
    if let Some(last) = last_seen
        && sig_time <= last
    {
        return Err(format!(
            "command SignatureTime {sig_time} ms <= last accepted {last} ms (replay or reorder)"
        ));
    }
    Ok(sig_time)
}

/// `true` when `module` is an ndn-rs extension beyond NFD's canonical
/// set (`faces`, `fib`, `rib`, `cs`, `strategy-choice`, `status`).
/// Extensions expose privileged surface (key generation, schema edits,
/// route changes) and unconditionally require signed commands.
pub(crate) fn is_extended_module(module: &[u8]) -> bool {
    use ndn_mgmt_wire::nfd_command::module as m;
    let standard: [&[u8]; 6] = [m::FACES, m::FIB, m::RIB, m::CS, m::STRATEGY, m::STATUS];
    !standard.contains(&module)
}

/// Whether a command for `module`/`verb` may arrive over `/localhop`. The path exists for a
/// neighbour's route registration, as NFD's rib-manager serves it (`rib/register`,
/// `rib/unregister`), against the localhop trust anchors; those anchors authorise nothing else.
/// Every other command (bar a link, list channel routes, create a face, edit the FIB, …) is
/// the local operator's, on `/localhost`.
pub(crate) fn localhop_allows(module: &[u8], verb: &[u8]) -> bool {
    use ndn_mgmt_wire::nfd_command::{module as m, verb as v};
    module == m::RIB && (verb == v::REGISTER || verb == v::UNREGISTER)
}

/// Effective auth gate: extended modules always require signed commands;
/// standard modules follow the operator's `require_signed_commands` flag.
pub(crate) fn effective_require_signed(module: &[u8], require_signed_global: bool) -> bool {
    require_signed_global || is_extended_module(module)
}

/// Per NFD `daemon/mgmt/dispatcher.cpp`, `*/list` dataset verbs on the
/// canonical modules are public read-only queries; ndn-rs additionally
/// exposes the security read-only inspection surface (trust posture,
/// validation stats, trust-path tracing) so the dashboard can render
/// posture before any signing identity is configured. Writes
/// (`policy-set`, etc.) stay gated.
pub(crate) fn is_public_dataset_verb(module: &[u8], verb: &[u8]) -> bool {
    use ndn_mgmt_wire::nfd_command::{module as m, verb as v};
    let standard: [&[u8]; 6] = [m::FACES, m::FIB, m::RIB, m::CS, m::STRATEGY, m::STATUS];
    if standard.contains(&module) && verb == v::LIST {
        return true;
    }
    // NFD's ForwarderStatus dataset (`status/general`) is an unsigned public
    // read, like the `*/list` datasets — but its verb is `general`, not
    // `list`, so the check above never matched it. Without this, a
    // secure-by-default forwarder (`require_signed_commands = true`) rejects
    // the unsigned status read with UNAUTHORIZED, and the client decodes that
    // error response as a GeneralStatus → "malformed management response",
    // leaving every client (ndn-ctl, the dashboard) unable to read basic
    // status. `status/explain` and `status/diagnostics` stay gated — they
    // expose held trust-context fingerprints, transit marks, and prefix
    // announcements. `status/shutdown` stays gated — it is a command.
    if module == m::STATUS && verb == b"general" {
        return true;
    }
    // NFD also serves the CS info dataset (`cs/info`) unsigned — read-only
    // Content Store statistics (capacity, entries, hit rate), no secrets.
    if module == m::CS && verb == v::INFO {
        return true;
    }
    // ndn-rs-local read-only telemetry dataset (cross-layer link signals).
    if module == m::FACES && verb == v::LINK_QUALITY {
        return true;
    }
    // Read-only security *inspection* datasets — trust posture an operator
    // (or the dashboard) must see *before* a signing identity is configured,
    // so they're served unsigned like the canonical `*/list` datasets. These
    // expose only public material: anchor/cert/identity *names*, schema
    // rules, validation counters, trust-path traces — never private keys or
    // secrets. Mutations (`anchor-add`, `identity-generate`, `schema-set`,
    // `policy-set`, …) stay signed.
    if module == m::SECURITY
        && (verb == v::POLICY_GET
            || verb == v::VALIDATION_STATS
            || verb == v::VALIDATE
            || verb == v::ANCHOR_LIST
            || verb == v::IDENTITY_LIST
            || verb == v::IDENTITY_STATUS
            || verb == v::SCHEMA_LIST)
    {
        return true;
    }
    // `compute/list` is read-only capability introspection (the in-network
    // function table) with no secrets — symmetric with the canonical `*/list`
    // datasets and NFD's unsigned status reads, and useful for discovering
    // which named functions a node offers (invocation is separately gated).
    // NOTE: `coding/list` and `rate-limit/list` stay signed — those are
    // operational/defensive policy config (e.g. per-prefix rate thresholds),
    // not discovery, and disclosing them aids an attacker.
    if module == m::COMPUTE && verb == v::LIST {
        return true;
    }
    // `ext/list` renders the generic `ControlSurface` introspection datasets
    // (caps/options/stats) of loaded out-of-core subsystems — e.g. the
    // named-radio cognition telemetry (decided channel/rate/power/fec). It is
    // read-only discovery with no secrets, symmetric with `compute/list` and the
    // canonical `*/list` reads, so a dashboard can observe cognition before any
    // signing identity exists. `ext/set` (option mutation) stays gated.
    if module == b"ext" && verb == v::LIST {
        return true;
    }
    false
}

/// Authorise a command Interest (mirrors NFD
/// `daemon/mgmt/command-authenticator.cpp`).
///
/// - `require_signed = false` — every Interest is permitted; unsigned
///   commands log a warning at the call site.
/// - `require_signed = true`, `validator = None` — every Interest is
///   rejected (the operator opted in but wired no trust anchors).
/// - `require_signed = true`, `validator = Some(v)` — the Interest
///   must be signed and `v.validate_interest` must return `Valid`.
/// - When `replay_cache` is `Some(_)`, the `SignatureTime` window is
///   enforced after the signature passes.
pub(crate) async fn authorize_command(
    interest: &ndn_packet::Interest,
    validator: Option<&ndn_security::Validator>,
    require_signed: bool,
    replay_cache: Option<&CommandReplayCache>,
) -> Result<(), TrustRefusal> {
    if !require_signed {
        if interest.sig_info().is_none() {
            tracing::warn!(
                target: "mgmt.security",
                name = %interest.name,
                "nfd-mgmt: unsigned command accepted (require_signed_commands=false; \
                 enable in config to enforce NFD command-authenticator parity)"
            );
        }
        return Ok(());
    }
    let Some(validator) = validator else {
        return Err(TrustRefusal::new(
            code::COMMAND_NO_ANCHOR,
            "refused: this command must be signed by a key a command trust anchor of this \
             node vouches for, and none is configured. Send it over this node's local \
             management socket as the daemon's user, root, or a member of one of its \
             trust-admin groups, or configure a command trust anchor.",
        ));
    };
    // DigestSha256 verifies byte integrity but carries no key identity.
    // Per NFD command-authenticator.cpp, only key-backed signature types
    // (Ed25519, ECDSA, RSA) are accepted when a key validator is present;
    // the validator refuses a MAC (HMAC, BLAKE3-keyed), which no public key
    // verifies. DigestSha256-only Interests are treated as unsigned here.
    if !is_key_signed(interest) {
        return Err(TrustRefusal::new(
            code::COMMAND_UNSIGNED,
            "command rejected: key-backed signature required (DigestSha256 does not establish \
             key identity)",
        ));
    }
    use ndn_security::InterestValidationOutcome::*;
    // A validator with a cert fetcher (e.g. the localhop validator) walks the
    // chain to an anchor, fetching the signer's cert over NDN — so a remote node
    // (an operator that enrolled against a CA the gateway trusts but whose cert
    // isn't cached locally) can be authorised. Cache-only validators keep the
    // backward-compatible path.
    let outcome = if validator.has_cert_fetcher() {
        validator.validate_interest_chain(interest).await
    } else {
        validator.validate_interest(interest).await
    };
    match outcome {
        Valid => {}
        Invalid(e) => {
            return Err(signature_refused(format!("invalid command signature: {e}")));
        }
        Pending => {
            return Err(TrustRefusal::new(
                code::COMMAND_SIGNER_PENDING,
                "signing certificate not yet resolved",
            ));
        }
    }

    // Replay protection requires a stable signer identity; reject any
    // signed command without a Name-shaped KeyLocator.
    if let Some(cache) = replay_cache {
        let sig_info = interest.sig_info().ok_or_else(|| {
            signature_refused("signed command missing SignatureInfo for replay check".into())
        })?;
        let signer = sig_info
            .key_locator_name()
            .ok_or_else(|| {
                signature_refused("signed command missing KeyLocator name for replay check".into())
            })
            .map(|arc_name| arc_name.as_ref().clone())?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let last_seen = cache
            .lock()
            .map_err(|_| signature_refused("command replay cache poisoned".into()))?
            .get(&signer)
            .copied();
        let accepted = check_sig_time(
            sig_info.sig_time,
            now_ms,
            last_seen,
            COMMAND_SIG_TIME_TOLERANCE_MS,
        )
        .map_err(signature_refused)?;
        cache
            .lock()
            .map_err(|_| signature_refused("command replay cache poisoned".into()))?
            .insert(signer, accepted);
    }

    Ok(())
}

/// A refused command signature (`command-signature-refused`), `error` its
/// sentence.
fn signature_refused(error: String) -> TrustRefusal {
    TrustRefusal::new(code::COMMAND_SIGNATURE_REFUSED, error.clone()).with("error", error)
}

/// `(module, verb)` pairs that change this node's trust or signing identity
/// (adopting, refreshing or updating a trust context, enrolling, renewing,
/// deciding who joins).
/// Instead of the signed-command gate they require the caller to be a local
/// trust administrator — see [`authorize_trust_change`] — and they are
/// refused over `/localhop`. Add every future trust-mutating verb here.
/// `security/transit` is a trust change with a narrower gate of its own
/// ([`TrustChange::Transit`]).
const TRUST_ADMIN_VERBS: &[(&[u8], &[u8])] = &[
    (
        ndn_mgmt_wire::nfd_command::module::SECURITY,
        ndn_mgmt_wire::nfd_command::verb::CONTEXT_ADOPT,
    ),
    // A recovery's first-contact links route a namespace's trust context
    // (only a recovery, itself a trust change, dials them).
    (
        ndn_mgmt_wire::nfd_command::module::LINKS,
        ndn_mgmt_wire::nfd_command::verb::DIAL_RECOVERY,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::LINKS,
        ndn_mgmt_wire::nfd_command::verb::UNDIAL_RECOVERY,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::SECURITY,
        ndn_mgmt_wire::nfd_command::verb::ENROLL,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::SECURITY,
        ndn_mgmt_wire::nfd_command::verb::PAIR,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::SECURITY,
        ndn_mgmt_wire::nfd_command::verb::CONTEXT_REFRESH,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::SECURITY,
        ndn_mgmt_wire::nfd_command::verb::CONTEXT_UPDATE,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::SECURITY,
        ndn_mgmt_wire::nfd_command::verb::CONTEXT_FORGET,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::SECURITY,
        ndn_mgmt_wire::nfd_command::verb::RENEW,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::SECURITY,
        ndn_mgmt_wire::nfd_command::verb::ENROLL_STATUS,
    ),
    // Pairing codes: who may join the namespace, and the codes' text once.
    (
        ndn_mgmt_wire::nfd_command::module::CA,
        ndn_mgmt_wire::nfd_command::verb::PAIR_MAKE,
    ),
    // Deciding who joins the namespace is a trust change too, and the
    // pending requests (keys, devices, codes) stay with local operators.
    (
        ndn_mgmt_wire::nfd_command::module::CA,
        ndn_mgmt_wire::nfd_command::verb::LIST_APPROVALS,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::CA,
        ndn_mgmt_wire::nfd_command::verb::APPROVE,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::CA,
        ndn_mgmt_wire::nfd_command::verb::DENY,
    ),
    // Who may join by invite, and the invites themselves (ids, makers).
    (
        ndn_mgmt_wire::nfd_command::module::CA,
        ndn_mgmt_wire::nfd_command::verb::INVITE_CREATE,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::CA,
        ndn_mgmt_wire::nfd_command::verb::INVITE_LIST,
    ),
    (
        ndn_mgmt_wire::nfd_command::module::CA,
        ndn_mgmt_wire::nfd_command::verb::INVITE_WITHDRAW,
    ),
    // Who the namespace's CAs certified: the members, local operators only.
    (
        ndn_mgmt_wire::nfd_command::module::CA,
        ndn_mgmt_wire::nfd_command::verb::ISSUED_LIST,
    ),
];

/// `true` when `module/verb` changes this node's trust and needs a local
/// operator ([`TrustChange::Admin`]).
pub(crate) fn is_trust_admin_verb(module: &[u8], verb: &[u8]) -> bool {
    TRUST_ADMIN_VERBS
        .iter()
        .any(|&(m, v)| m == module && v == verb)
}

/// Who a trust-changing verb accepts on the local management socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrustChange {
    /// A local operator: the daemon's user, root, or a member of a group
    /// in `[security] trust_admin_groups`.
    Admin,
    /// `security/transit`: a local operator, or a member of a group in
    /// `[security] transit_groups` — the narrow capability a data host runs
    /// with, which enrolls, adopts, renews and approves nothing.
    Transit,
}

/// The gate `module/verb` passes as a trust change, `None` for any other
/// command. Every trust change is refused over `/localhop`.
pub(crate) fn trust_change(module: &[u8], verb: &[u8]) -> Option<TrustChange> {
    if module == ndn_mgmt_wire::nfd_command::module::SECURITY
        && verb == ndn_mgmt_wire::nfd_command::verb::TRANSIT
    {
        return Some(TrustChange::Transit);
    }
    is_trust_admin_verb(module, verb).then_some(TrustChange::Admin)
}

/// Who the kernel says is on the other end of the face a command arrived on.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Caller {
    /// The face carries no kernel-attested identity: anything but the local
    /// management socket.
    Unidentified,
    /// A local operator: the daemon's effective user, root, or a member of a
    /// group in `[security] trust_admin_groups`.
    Operator,
    /// Another local user.
    OtherUser { uid: u32 },
}

/// The local-operator credential set and how it is configured, for a
/// refusal's params: who the daemon accepts.
struct OperatorSet {
    daemon_uid: u32,
    /// The trust-admin groups configured, `, `-separated (empty: none).
    groups: String,
    /// The transit groups configured, likewise.
    transit_groups: String,
}

impl OperatorSet {
    fn new(daemon_uid: u32, groups: &[String]) -> Self {
        Self {
            daemon_uid,
            groups: groups.join(", "),
            transit_groups: String::new(),
        }
    }

    fn with_transit(mut self, groups: &[String]) -> Self {
        self.transit_groups = groups.join(", ");
        self
    }

    /// The groups as a refusal's sentence quotes them.
    fn configured(&self) -> String {
        quoted(&self.groups)
    }
}

/// Configured groups as a refusal's sentence quotes them.
fn quoted(groups: &str) -> String {
    if groups.is_empty() {
        "none configured".to_owned()
    } else {
        format!("currently: {groups}")
    }
}

/// Pure classification behind [`identify_caller`]. `in_allowed_group` is consulted
/// only when `groups` is non-empty, so an empty list grants nothing beyond
/// the daemon's user and root.
fn classify_caller(
    peer: Option<PeerCredentials>,
    daemon_uid: u32,
    in_allowed_group: impl Fn(&PeerCredentials) -> bool,
    groups: &[String],
) -> Caller {
    let Some(peer) = peer else {
        return Caller::Unidentified;
    };
    if peer.uid == daemon_uid || peer.uid == 0 || (!groups.is_empty() && in_allowed_group(&peer)) {
        Caller::Operator
    } else {
        Caller::OtherUser { uid: peer.uid }
    }
}

/// Classify the caller behind `fid` by its local-socket peer credentials,
/// alongside the operator set used to explain a refusal.
fn identify_caller(
    fid: FaceId,
    engine: &ForwarderEngine,
    config: &dyn MgmtConfig,
) -> (Caller, OperatorSet) {
    let groups = config.trust_admin_groups();
    #[cfg(unix)]
    {
        let peer = engine
            .faces()
            .get(fid)
            .and_then(|face| face.peer_credentials());
        let daemon_uid = operators::daemon_euid();
        (
            classify_caller(
                peer,
                daemon_uid,
                |p| operators::peer_in_any_group(p, groups, "trust_admin_groups"),
                groups,
            ),
            OperatorSet::new(daemon_uid, groups).with_transit(config.transit_groups()),
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (fid, engine);
        (
            Caller::Unidentified,
            OperatorSet::new(0, groups).with_transit(config.transit_groups()),
        )
    }
}

/// Authorise a trust-changing verb by the kernel-attested credentials of the
/// process connected to the management socket. Internally generated
/// commands (`source_face == None`) pass. Otherwise the caller must be a
/// local operator ([`Caller::Operator`]) — or, for [`TrustChange::Transit`],
/// a member of a transit group; a face without peer credentials (not the
/// local socket) is refused (`trust-change-unidentified`), another user
/// `trust-change-not-operator` (`transit-not-permitted` for transit).
pub(crate) fn authorize_trust_change(
    source_face: Option<FaceId>,
    engine: &ForwarderEngine,
    config: &dyn MgmtConfig,
    change: TrustChange,
) -> Result<(), TrustRefusal> {
    let Some(fid) = source_face else {
        return Ok(());
    };
    let (caller, set) = identify_caller(fid, engine, config);
    trust_change_decision(&caller, &set, change, || {
        in_transit_group(fid, engine, config)
    })
}

/// Whether the caller behind `fid` is in a `[security] transit_groups`
/// group, by its local-socket peer credentials.
fn in_transit_group(fid: FaceId, engine: &ForwarderEngine, config: &dyn MgmtConfig) -> bool {
    let groups = config.transit_groups();
    #[cfg(unix)]
    {
        !groups.is_empty()
            && engine
                .faces()
                .get(fid)
                .and_then(|face| face.peer_credentials())
                .is_some_and(|p| operators::peer_in_any_group(&p, groups, "transit_groups"))
    }
    #[cfg(not(unix))]
    {
        let _ = (fid, engine, groups);
        false
    }
}

/// The gate's decision for `change`; `in_transit_group` says whether the
/// caller (another local user) is in a `[security] transit_groups` group,
/// asked only for transit from such a user.
fn trust_change_decision(
    caller: &Caller,
    set: &OperatorSet,
    change: TrustChange,
    in_transit_group: impl FnOnce() -> bool,
) -> Result<(), TrustRefusal> {
    match (change, caller) {
        (TrustChange::Admin, _) | (TrustChange::Transit, Caller::Operator) => {
            trust_admin_decision(caller, set)
        }
        (TrustChange::Transit, Caller::OtherUser { uid }) => {
            if in_transit_group() {
                return Ok(());
            }
            let daemon_uid = set.daemon_uid;
            let (admins, transit) = (set.configured(), quoted(&set.transit_groups));
            Err(TrustRefusal::new(
                code::TRANSIT_NOT_PERMITTED,
                format!(
                    "refused: carrying a namespace in transit for an app is permitted to the \
                     daemon's user (uid {daemon_uid}), root, members of the trust-admin groups of \
                     its configuration ({admins}) and members of its transit groups ({transit}); \
                     this request came from uid {uid}. Run the app as one of them — best, add a \
                     group it belongs to to the transit groups in the daemon's configuration and \
                     restart it: that group may carry namespaces in transit and change nothing \
                     else of this node's trust."
                ),
            )
            .with("uid", uid)
            .with("daemon_uid", daemon_uid)
            .with("groups", &set.groups)
            .with("transit_groups", &set.transit_groups))
        }
        (TrustChange::Transit, Caller::Unidentified) => {
            let daemon_uid = set.daemon_uid;
            let (admins, transit) = (set.configured(), quoted(&set.transit_groups));
            Err(TrustRefusal::new(
                code::TRUST_CHANGE_UNIDENTIFIED,
                format!(
                    "refused: carrying a namespace in transit must be requested over the \
                     forwarder's local management socket, where the kernel reports who is \
                     asking; this request arrived on a face that carries no caller identity. \
                     Ask on this node over that socket, as the daemon's user (uid {daemon_uid}), \
                     root, or a member of the trust-admin groups ({admins}) or the transit \
                     groups ({transit}) of its configuration."
                ),
            )
            .with("daemon_uid", daemon_uid)
            .with("groups", &set.groups)
            .with("transit_groups", &set.transit_groups))
        }
    }
}

/// Who the kernel says sent a command on `source_face`, in words, for the
/// record of who decided an approval request: `uid 1000 (alice)`. An
/// internally generated command (`None`) is this node's own.
pub(crate) fn caller_label(source_face: Option<FaceId>, engine: &ForwarderEngine) -> String {
    let Some(fid) = source_face else {
        return "this node".to_owned();
    };
    #[cfg(unix)]
    {
        match engine
            .faces()
            .get(fid)
            .and_then(|face| face.peer_credentials())
        {
            Some(peer) => match operators::user_name(peer.uid) {
                Some(user) => format!("uid {} ({user})", peer.uid),
                None => format!("uid {}", peer.uid),
            },
            None => "an unidentified caller".to_owned(),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (fid, engine);
        "an unidentified caller".to_owned()
    }
}

fn trust_admin_decision(caller: &Caller, set: &OperatorSet) -> Result<(), TrustRefusal> {
    let daemon_uid = set.daemon_uid;
    let configured = set.configured();
    match caller {
        Caller::Operator => Ok(()),
        Caller::Unidentified => Err(TrustRefusal::new(
            code::TRUST_CHANGE_UNIDENTIFIED,
            format!(
                "refused: changing this node's trust must be requested over the forwarder's \
                 local management socket, where the kernel reports who is asking; this request \
                 arrived on a face that carries no caller identity. Ask on this node over that \
                 socket, as the daemon's user (uid {daemon_uid}), root, or a member of one of \
                 the trust-admin groups of its configuration ({configured})."
            ),
        )
        .with("daemon_uid", daemon_uid)
        .with("groups", &set.groups)),
        Caller::OtherUser { uid } => Err(TrustRefusal::new(
            code::TRUST_CHANGE_NOT_OPERATOR,
            format!(
                "refused: only the daemon's user (uid {daemon_uid}), root, or members of the \
                 trust-admin groups of its configuration ({configured}) may change this node's \
                 trust; this request came from uid {uid}. Ask as the daemon's user or root, or \
                 add a group you belong to to those groups in the daemon's configuration and \
                 restart it."
            ),
        )
        .with("uid", uid)
        .with("daemon_uid", daemon_uid)
        .with("groups", &set.groups)),
    }
}

/// What a face's rights say of a command, checked before anything else.
#[derive(Debug)]
pub(crate) enum RightsCheck {
    /// The face carries no rights, or may manage: decided as before.
    Unrestricted,
    /// A registration on itself of a name its rights allow: accepted with
    /// no signature, as the face's rights are its authentication.
    Registers,
    /// A public dataset read, by a face that may read: served as to anyone.
    Reads,
    /// Refused (`face-not-allowed`).
    Refused(TrustRefusal),
}

/// The rights of the face a request arrived on (read now), `None` for one
/// that carries none or for this node's own requests. A face gone by now can
/// no longer show its rights, and nothing is granted on them (it may have
/// been a restricted face): `face-gone`.
fn rights_of(
    source_face: Option<FaceId>,
    engine: &ForwarderEngine,
) -> Result<Option<(FaceId, FaceRights)>, TrustRefusal> {
    let Some(fid) = source_face else {
        return Ok(None);
    };
    let Some(face) = engine.faces().get(fid) else {
        return Err(TrustRefusal::new(
            code::FACE_GONE,
            format!(
                "refused: the face this command arrived on (face {}) closed before the \
                 command was handled, so what it may do can no longer be checked. \
                 Connect again and send the command again.",
                fid.0
            ),
        )
        .with("face", fid.0));
    };
    Ok(face.rights().map(|rights| (fid, rights.clone())))
}

/// Whether the face a request arrived on may read `what` (a dataset or a
/// notification stream) of this forwarder: any face but one whose rights say
/// it may not (`FaceRights::reads`).
pub(crate) fn face_may_read(
    source_face: Option<FaceId>,
    engine: &ForwarderEngine,
    what: &str,
) -> Result<(), TrustRefusal> {
    match rights_of(source_face, engine)? {
        Some((_, rights)) if !rights.reads => Err(may_not_read(what, &rights)),
        _ => Ok(()),
    }
}

fn may_not_read(what: &str, rights: &FaceRights) -> TrustRefusal {
    TrustRefusal::new(
        code::FACE_NOT_ALLOWED,
        format!(
            "refused: this face was opened for another program, which may not read this \
             forwarder's own state: `{what}` tells of other programs' and devices' faces, routes \
             or identities. It may still register the routes its rights allow to itself; ask the \
             program that opened this face for anything more."
        ),
    )
    .with("operation", what)
    .with("name", "")
    .with("local", local_of(rights))
}

/// The face's local namespace as a refusal's `local` parameter (empty: none).
fn local_of(rights: &FaceRights) -> String {
    rights
        .local
        .as_ref()
        .map(|l| l.to_string())
        .unwrap_or_default()
}

/// Check a command against the rights of the face it arrived on
/// (`ndn_transport::FaceRights`, read now). A face without the right to read
/// is refused every public dataset; one without the management right may only
/// register or unregister, over `/localhost`, a name its rights allow on
/// itself (no `FaceId`, or its own). Everything else, trust verbs included,
/// is refused here, before the trust-change gate and command authentication.
/// `params` resolves the command's ControlParameters (asked only for a
/// restricted face).
pub(crate) fn face_rights_check(
    source_face: Option<FaceId>,
    engine: &ForwarderEngine,
    module: &[u8],
    verb: &[u8],
    is_localhop: bool,
    params: impl FnOnce() -> Option<ControlParameters>,
) -> RightsCheck {
    use ndn_mgmt_wire::nfd_command::{module as m, verb as v};
    let (fid, rights) = match rights_of(source_face, engine) {
        Ok(Some(held)) => held,
        Ok(None) => return RightsCheck::Unrestricted,
        Err(gone) => return RightsCheck::Refused(gone),
    };
    let operation = format!(
        "{}/{}",
        String::from_utf8_lossy(module),
        String::from_utf8_lossy(verb)
    );
    if !is_localhop && is_public_dataset_verb(module, verb) {
        return if rights.reads {
            RightsCheck::Reads
        } else {
            RightsCheck::Refused(may_not_read(&operation, &rights))
        };
    }
    if rights.manage {
        return RightsCheck::Unrestricted;
    }
    let params = params();
    let name = params.as_ref().and_then(|p| p.name.as_ref());
    let registers = !is_localhop
        && module == m::RIB
        && (verb == v::REGISTER || verb == v::UNREGISTER)
        && params
            .as_ref()
            .is_none_or(|p| p.face_id.is_none_or(|f| f == fid.0))
        && name.is_some_and(|n| rights.may_register(n));
    if registers {
        return RightsCheck::Registers;
    }
    let local = local_of(&rights);
    let own = if local.is_empty() {
        String::new()
    } else {
        format!(" under its own namespace {local} or")
    };
    let what = match name {
        Some(n) => format!("`{operation}` of {n}"),
        None => format!("`{operation}`"),
    };
    let reads = if rights.reads {
        ", and read the public datasets"
    } else {
        ""
    };
    RightsCheck::Refused(
        TrustRefusal::new(
            code::FACE_NOT_ALLOWED,
            format!(
                "refused: this face was opened for another program, which may only register \
                 routes to itself{own} under the prefixes it is granted, over /localhost{reads}; \
                 {what} is not that. Register a name it may register, or have the person grant \
                 it that prefix first."
            ),
        )
        .with("operation", operation)
        .with("name", name.map(|n| n.to_string()).unwrap_or_default())
        .with("local", local),
    )
}

/// How a command that is not a trust-changing verb is authenticated.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CommandAuth {
    /// The kernel attests the caller is a local operator and the command
    /// claims no signer: the socket's peer credentials authenticate it.
    LocalOperator,
    /// Decided by the command signature ([`authorize_command`]).
    Signature,
    /// Refused (`command-not-operator`, `command-signer-unverifiable`).
    Refused(TrustRefusal),
}

/// Authenticate a non-trust-admin, non-`/localhop` command by who sent it.
/// On the local management socket the peer credentials authenticate the
/// caller exactly as for trust-changing verbs, so a local operator's
/// unsigned (or DigestSha256) command needs no signature; a key-signed one
/// names a signer, and that claim is verified like any other. Any other
/// local user must sign the command (with a key under `[security.mgmt]
/// trust_anchor_pib`) when signatures are required. Every other face, and
/// internally generated commands, are decided by the signature.
pub(crate) fn local_command_auth(
    source_face: Option<FaceId>,
    engine: &ForwarderEngine,
    config: &dyn MgmtConfig,
    interest: &ndn_packet::Interest,
    require_signed: bool,
    has_validator: bool,
) -> CommandAuth {
    let Some(fid) = source_face else {
        return CommandAuth::Signature;
    };
    let (caller, set) = identify_caller(fid, engine, config);
    local_command_decision(
        &caller,
        &set,
        is_key_signed(interest),
        require_signed,
        has_validator,
    )
}

fn local_command_decision(
    caller: &Caller,
    set: &OperatorSet,
    key_signed: bool,
    require_signed: bool,
    has_validator: bool,
) -> CommandAuth {
    match caller {
        Caller::Operator if !key_signed => CommandAuth::LocalOperator,
        Caller::Operator if require_signed && !has_validator => {
            CommandAuth::Refused(TrustRefusal::new(
                code::COMMAND_SIGNER_UNVERIFIABLE,
                "refused: this command is signed by a key, but no command trust anchor is \
                 configured to verify that key. You are a local operator on this socket, so \
                 send the command unsigned, or configure a command trust anchor and restart.",
            ))
        }
        Caller::Operator | Caller::Unidentified => CommandAuth::Signature,
        Caller::OtherUser { .. } if !require_signed || (key_signed && has_validator) => {
            CommandAuth::Signature
        }
        Caller::OtherUser { uid } => {
            let daemon_uid = set.daemon_uid;
            let configured = set.configured();
            let anchor = if has_validator {
                ""
            } else {
                " (none is configured yet)"
            };
            CommandAuth::Refused(
                TrustRefusal::new(
                    code::COMMAND_NOT_OPERATOR,
                    format!(
                        "refused: unsigned management commands are accepted on the local \
                         socket only from the daemon's user (uid {daemon_uid}), root, or \
                         members of its trust-admin groups ({configured}); this request came \
                         from uid {uid}. Ask as the daemon's user or root, add a group you \
                         belong to to those groups in the daemon's configuration and restart \
                         it, or sign the command with a key a command trust anchor vouches \
                         for{anchor}."
                    ),
                )
                .with("uid", uid)
                .with("daemon_uid", daemon_uid)
                .with("groups", &set.groups)
                .with("anchor_configured", has_validator),
            )
        }
    }
}

/// `true` when the Interest carries a key-backed signature (DigestSha256
/// proves integrity only, not who signed).
fn is_key_signed(interest: &ndn_packet::Interest) -> bool {
    !matches!(
        interest.sig_info().map(|s| s.sig_type),
        None | Some(ndn_packet::SignatureType::DigestSha256)
    )
}

#[cfg(test)]
mod trust_admin_tests {
    use super::*;

    const DAEMON: u32 = 990;

    /// A command whose face is gone by the time it is handled is refused:
    /// its rights can no longer be read, so nothing is granted on them.
    #[tokio::test]
    async fn a_command_from_a_gone_face_is_refused() {
        let (engine, shutdown) =
            ndn_engine::EngineBuilder::new(ndn_engine::EngineConfig::default())
                .build()
                .await
                .expect("engine build");
        let check = face_rights_check(
            Some(FaceId(9_999)),
            &engine,
            b"rib",
            b"register",
            false,
            || None,
        );
        assert!(
            matches!(&check, RightsCheck::Refused(r) if r.is(code::FACE_GONE)),
            "{check:?}"
        );
        shutdown.shutdown().await;
    }

    fn peer(uid: u32, gid: u32) -> Option<PeerCredentials> {
        Some(PeerCredentials {
            uid,
            gid,
            pid: None,
        })
    }

    fn groups(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn trust_admin_verb_table() {
        assert!(!is_public_dataset_verb(b"status", b"explain"));
        assert!(!is_public_dataset_verb(b"status", b"diagnostics"));
        assert!(!is_public_dataset_verb(b"status", b"shutdown"));
        assert!(is_trust_admin_verb(b"security", b"context-adopt"));
        assert!(is_trust_admin_verb(b"security", b"enroll"));
        assert!(is_trust_admin_verb(b"security", b"context-refresh"));
        assert!(is_trust_admin_verb(b"security", b"context-update"));
        assert!(is_trust_admin_verb(b"security", b"context-forget"));
        // A recovery's first-contact links route a namespace's trust
        // context: as much a trust change as the adoption they serve.
        assert!(is_trust_admin_verb(b"links", b"dial-recovery"));
        assert!(is_trust_admin_verb(b"links", b"undial-recovery"));
        assert!(!is_trust_admin_verb(b"links", b"connect"));
        assert!(is_trust_admin_verb(b"security", b"renew"));
        assert!(!is_trust_admin_verb(b"security", b"transit"));
        assert_eq!(
            trust_change(b"security", b"transit"),
            Some(TrustChange::Transit)
        );
        assert_eq!(
            trust_change(b"security", b"context-adopt"),
            Some(TrustChange::Admin)
        );
        assert_eq!(trust_change(b"security", b"anchor-list"), None);
        for verb in [
            b"invite-create" as &[u8],
            b"invite-list",
            b"invite-withdraw",
            b"issued-list",
            b"pair-make",
        ] {
            assert!(is_trust_admin_verb(b"ca", verb));
        }
        assert!(is_trust_admin_verb(b"security", b"pair"));
        assert!(!is_trust_admin_verb(b"security", b"ca-token-add"));
        assert!(!is_trust_admin_verb(b"security", b"ca-enroll"));
        assert!(!is_trust_admin_verb(b"security", b"anchor-list"));
        assert!(!is_trust_admin_verb(b"faces", b"context-adopt"));
    }

    /// Trust decision for a peer, as `authorize_trust_change` makes it for
    /// a trust-admin verb.
    fn trust(
        peer: Option<PeerCredentials>,
        in_group: impl Fn(&PeerCredentials) -> bool,
        g: &[String],
    ) -> Result<(), TrustRefusal> {
        trust_admin_decision(
            &classify_caller(peer, DAEMON, in_group, g),
            &OperatorSet::new(DAEMON, g),
        )
    }

    /// `security/transit` has its own capability: a member of a transit
    /// group marks, and that enrolls, adopts or approves nothing; a user in
    /// no group is refused for transit saying who may and how to become
    /// one; operators mark as before; a face with no caller identity never.
    #[test]
    fn the_transit_capability_marks_and_nothing_else() {
        let admins = groups(&["ndnadmin"]);
        let set = OperatorSet::new(DAEMON, &admins).with_transit(&groups(&["ndndata"]));
        let host = classify_caller(peer(1000, 1000), DAEMON, |_| false, &admins);
        assert!(
            trust_change_decision(&host, &set, TrustChange::Transit, || true).is_ok(),
            "a transit group's member marks"
        );
        for (module, verb) in [
            (&b"security"[..], &b"enroll"[..]),
            (b"security", b"context-adopt"),
            (b"ca", b"approve"),
        ] {
            let change = trust_change(module, verb).expect("a trust change");
            let refused = trust_change_decision(&host, &set, change, || true).unwrap_err();
            assert!(refused.is(code::TRUST_CHANGE_NOT_OPERATOR), "{refused:?}");
        }

        let refused =
            trust_change_decision(&host, &set, TrustChange::Transit, || false).unwrap_err();
        assert!(refused.is(code::TRANSIT_NOT_PERMITTED), "{refused:?}");
        assert_eq!(
            (refused.param("uid"), refused.param("transit_groups")),
            (Some("1000"), Some("ndndata"))
        );
        assert!(
            refused.reason.contains("transit groups") && refused.reason.contains("restart"),
            "the refusal says how to be given the capability: {}",
            refused.reason
        );

        let operator = classify_caller(peer(DAEMON, 5), DAEMON, |_| false, &admins);
        assert!(trust_change_decision(&operator, &set, TrustChange::Transit, || false).is_ok());
        let refused =
            trust_change_decision(&Caller::Unidentified, &set, TrustChange::Transit, || true)
                .unwrap_err();
        assert!(refused.is(code::TRUST_CHANGE_UNIDENTIFIED), "{refused:?}");
    }

    #[test]
    fn foreign_uid_outside_allowed_groups_is_refused() {
        let g = groups(&["ndnadmin"]);
        let refused = trust(peer(1000, 1000), |_| false, &g).unwrap_err();
        assert!(refused.is(code::TRUST_CHANGE_NOT_OPERATOR), "{refused:?}");
        assert_eq!(
            (refused.param("uid"), refused.param("groups")),
            (Some("1000"), Some("ndnadmin"))
        );
    }

    #[test]
    fn missing_peer_credentials_are_refused() {
        let g = groups(&["ndnadmin"]);
        for g in [g.as_slice(), &[]] {
            let refused = trust(None, |_| true, g).unwrap_err();
            assert!(refused.is(code::TRUST_CHANGE_UNIDENTIFIED), "{refused:?}");
        }
    }

    #[test]
    fn daemon_user_root_and_group_member_are_allowed() {
        assert!(trust(peer(DAEMON, 5), |_| false, &[]).is_ok());
        assert!(trust(peer(0, 0), |_| false, &[]).is_ok());
        let g = groups(&["ndnadmin"]);
        assert!(trust(peer(1000, 1000), |p| p.uid == 1000, &g).is_ok());
    }

    #[test]
    fn empty_group_list_grants_nothing() {
        assert!(trust(peer(1000, 1000), |_| true, &[]).is_err());
    }

    /// Ordinary-command decision for a peer, signatures required.
    fn command(
        peer: Option<PeerCredentials>,
        key_signed: bool,
        has_validator: bool,
    ) -> CommandAuth {
        local_command_decision(
            &classify_caller(peer, DAEMON, |_| false, &[]),
            &OperatorSet::new(DAEMON, &[]),
            key_signed,
            true,
            has_validator,
        )
    }

    /// The local-socket peer credentials that authorise trust changes also
    /// authenticate ordinary commands: a local operator needs no signature,
    /// with or without a command trust anchor configured.
    #[test]
    fn local_operator_commands_need_no_signature() {
        for has_validator in [false, true] {
            assert_eq!(
                command(peer(DAEMON, 5), false, has_validator),
                CommandAuth::LocalOperator
            );
            assert_eq!(
                command(peer(0, 0), false, has_validator),
                CommandAuth::LocalOperator
            );
        }
    }

    /// A key-signed command names a signer; a local operator's claim is
    /// verified like anyone's, never waved through on credentials.
    #[test]
    fn local_operator_key_signature_is_still_verified() {
        assert_eq!(command(peer(DAEMON, 5), true, true), CommandAuth::Signature);
        assert!(matches!(
            command(peer(DAEMON, 5), true, false),
            CommandAuth::Refused(r) if r.is(code::COMMAND_SIGNER_UNVERIFIABLE)
        ));
    }

    /// Another local user's unsigned command is refused; a key-signed one goes
    /// to signature verification when there is a validator to verify it.
    #[test]
    fn other_local_user_must_sign() {
        for has_validator in [false, true] {
            let CommandAuth::Refused(r) = command(peer(1000, 1000), false, has_validator) else {
                panic!("an unsigned command of another user is refused");
            };
            assert!(r.is(code::COMMAND_NOT_OPERATOR), "{r:?}");
            assert_eq!(
                (r.param("uid"), r.param("anchor_configured")),
                (Some("1000"), Some(has_validator.to_string().as_str()))
            );
        }
        assert!(matches!(
            command(peer(1000, 1000), true, false),
            CommandAuth::Refused(_)
        ));
        assert_eq!(
            command(peer(1000, 1000), true, true),
            CommandAuth::Signature
        );
    }

    /// A face without peer credentials (every non-local face) is never
    /// authenticated by credentials: the signature decides.
    #[test]
    fn faces_without_credentials_are_decided_by_signature() {
        assert_eq!(command(None, false, false), CommandAuth::Signature);
        assert_eq!(command(None, false, true), CommandAuth::Signature);
    }

    /// With signatures not required, credentials never refuse a command.
    #[test]
    fn signatures_not_required_refuses_nothing() {
        let decision = local_command_decision(
            &classify_caller(peer(1000, 1000), DAEMON, |_| false, &[]),
            &OperatorSet::new(DAEMON, &[]),
            false,
            false,
            false,
        );
        assert_eq!(decision, CommandAuth::Signature);
    }
}

#[cfg(test)]
mod e01_tests {
    use super::*;
    use ndn_packet::Interest;
    use ndn_packet::encode::{InterestBuilder, encode_interest};
    use ndn_security::Validator;
    use ndn_security::trust_schema::{NamePattern, PatternComponent, SchemaRule, TrustSchema};

    fn open_schema() -> TrustSchema {
        let mut schema = TrustSchema::new();
        schema.add_rule(SchemaRule {
            data_pattern: NamePattern(vec![PatternComponent::MultiCapture("_".into())]),
            key_pattern: NamePattern(vec![PatternComponent::MultiCapture("_".into())]),
        });
        schema
    }

    /// With `require_signed_commands = false`, every Interest dispatches
    /// even when unsigned.
    #[tokio::test]
    async fn e01_unsigned_command_passes_when_require_signed_false() {
        let cmd_name: Name = "/localhost/nfd/rib/register".parse().unwrap();
        let interest = Interest::decode(encode_interest(&cmd_name, None)).unwrap();
        assert!(
            authorize_command(&interest, None, false, None)
                .await
                .is_ok()
        );
    }

    /// `require_signed_commands = true` with no validator wired rejects
    /// every command.
    #[tokio::test]
    async fn e01_unsigned_command_rejected_when_require_signed_true_no_validator() {
        let cmd_name: Name = "/localhost/nfd/rib/register".parse().unwrap();
        let interest = Interest::decode(encode_interest(&cmd_name, None)).unwrap();
        assert!(
            authorize_command(&interest, None, true, None)
                .await
                .is_err()
        );
    }

    /// With a validator wired and `require_signed_commands = true`, an
    /// unsigned command is rejected.
    #[tokio::test]
    async fn e01_unsigned_command_rejected_when_validator_wired() {
        let cmd_name: Name = "/localhost/nfd/rib/register".parse().unwrap();
        let interest = Interest::decode(encode_interest(&cmd_name, None)).unwrap();
        let validator = Validator::new(open_schema());
        assert!(
            authorize_command(&interest, Some(&validator), true, None)
                .await
                .is_err()
        );
    }

    /// DigestSha256-signed command is rejected when a key validator is
    /// wired; DigestSha256 establishes integrity only, not key identity.
    #[tokio::test]
    async fn e01_digest_sha256_rejected_when_validator_wired() {
        let cmd_name: Name = "/localhost/nfd/rib/register".parse().unwrap();
        let wire = InterestBuilder::new(cmd_name)
            .app_parameters(bytes::Bytes::from_static(b"params"))
            .sign_digest_sha256();
        let interest = Interest::decode(wire).unwrap();
        let validator = Validator::new(open_schema());
        let result = authorize_command(&interest, Some(&validator), true, None).await;
        assert!(
            result.is_err(),
            "DigestSha256 must be rejected with a key validator"
        );
        assert!(result.unwrap_err().is(code::COMMAND_UNSIGNED));
    }

    /// A properly-signed command Interest dispatches when the validator's
    /// cert cache holds the signer's key.
    #[tokio::test]
    async fn e01_signed_command_passes_when_validator_wired() {
        use ndn_security::cert_cache::Certificate;
        use ndn_security::signer::{Ed25519Signer, Signer as _};

        let seed = [9u8; 32];
        let key_name: Name = "/operators/alice/KEY/k1".parse().unwrap();
        let signer = Ed25519Signer::from_seed(&seed, key_name.clone());
        let pubkey = signer.public_key_bytes();

        let cmd_name: Name = "/localhost/nfd/rib/register".parse().unwrap();
        let wire = InterestBuilder::new(cmd_name)
            .app_parameters(bytes::Bytes::from_static(b"params"))
            .sign_sync(
                ndn_packet::SignatureType::SignatureEd25519,
                Some(&key_name),
                |region| signer.sign_sync(region).expect("ed25519 sign"),
            );
        let interest = Interest::decode(wire).unwrap();

        let validator = Validator::new(open_schema());
        validator.cert_cache().insert(Certificate {
            name: Arc::new(key_name),
            public_key: bytes::Bytes::copy_from_slice(&pubkey),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        });

        assert!(
            authorize_command(&interest, Some(&validator), true, None)
                .await
                .is_ok()
        );
    }

    /// A command "signed" with a symmetric MAC keyed by the operator's
    /// *public* key (HmacWithSha256, BLAKE3-keyed; KeyLocator the operator's
    /// key) is a forgery anyone could make: refused, as no public-key
    /// signature.
    #[tokio::test]
    async fn e01_mac_keyed_with_signer_public_key_rejected() {
        use ndn_security::cert_cache::Certificate;
        use ndn_security::signer::{Blake3KeyedSigner, Ed25519Signer, HmacSha256Signer, Signer};

        let key_name: Name = "/operators/alice/KEY/k1".parse().unwrap();
        let pubkey = Ed25519Signer::from_seed(&[9u8; 32], key_name.clone()).public_key_bytes();
        let validator = Validator::new(open_schema());
        validator.cert_cache().insert(Certificate {
            name: Arc::new(key_name.clone()),
            public_key: bytes::Bytes::copy_from_slice(&pubkey),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        });

        let forgers: [Box<dyn Signer>; 2] = [
            Box::new(HmacSha256Signer::new(&pubkey, key_name.clone())),
            Box::new(Blake3KeyedSigner::new(pubkey, key_name.clone())),
        ];
        for forger in forgers {
            let cmd_name: Name = "/localhost/nfd/rib/register".parse().unwrap();
            let wire = InterestBuilder::new(cmd_name)
                .app_parameters(bytes::Bytes::from_static(b"params"))
                .sign_sync(forger.sig_type(), Some(&key_name), |region| {
                    forger.sign_sync(region).expect("MAC")
                });
            let interest = Interest::decode(wire).unwrap();
            let result = authorize_command(&interest, Some(&validator), true, None).await;
            let err = result.expect_err("a MAC keyed with a public key must not authorize");
            assert!(err.is(code::COMMAND_SIGNATURE_REFUSED), "{err:?}");
        }
    }

    // `/localhop/nfd/...` registration: mirrors NFD
    // `daemon/mgmt/rib-manager.cpp:340-355`. Each test pins one branch of
    // the localhop gate (unsigned reject, signed-with-cached-cert accept,
    // no-validator reject) at the gating-function level so the witness
    // runs under `cargo test` without a docker-compose harness.

    /// Unsigned `/localhop/nfd/...` Interests are rejected when a localhop
    /// validator is wired.
    #[tokio::test]
    async fn d01_localhop_unsigned_rejected() {
        let cmd_name: Name = "/localhop/nfd/rib/register".parse().unwrap();
        let interest = Interest::decode(encode_interest(&cmd_name, None)).unwrap();
        let validator = Validator::new(open_schema());
        // `/localhop` always requires signing in `run_ndn_mgmt_handler`.
        let result = authorize_command(&interest, Some(&validator), true, None).await;
        assert!(
            result.is_err(),
            "unsigned /localhop command must not authorize"
        );
    }

    /// `/localhop/nfd/...` signed by a key whose cert sits in the
    /// validator's `cert_cache` passes authorisation.
    #[tokio::test]
    async fn d02_localhop_signed_accepted() {
        use ndn_security::cert_cache::Certificate;
        use ndn_security::signer::{Ed25519Signer, Signer as _};

        let seed = [7u8; 32];
        let key_name: Name = "/demo/browser/d02/KEY/k1".parse().unwrap();
        let signer = Ed25519Signer::from_seed(&seed, key_name.clone());
        let pubkey = signer.public_key_bytes();

        let cmd_name: Name = "/localhop/nfd/rib/register".parse().unwrap();
        let wire = InterestBuilder::new(cmd_name)
            .app_parameters(bytes::Bytes::from_static(b"params"))
            .sign_sync(
                ndn_packet::SignatureType::SignatureEd25519,
                Some(&key_name),
                |region| signer.sign_sync(region).expect("ed25519 sign"),
            );
        let interest = Interest::decode(wire).unwrap();

        let validator = Validator::new(open_schema());
        validator.cert_cache().insert(Certificate {
            name: Arc::new(key_name),
            public_key: bytes::Bytes::copy_from_slice(&pubkey),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        });

        let result = authorize_command(&interest, Some(&validator), true, None).await;
        assert!(
            result.is_ok(),
            "signed /localhop command with cached cert must authorize, got: {result:?}"
        );
    }

    /// No localhop validator wired → every `/localhop/nfd/...` command is
    /// rejected; the wire path returns `STATUS_UNAUTHORIZED`.
    #[tokio::test]
    async fn d03_localhop_disabled_without_anchor() {
        let cmd_name: Name = "/localhop/nfd/rib/register".parse().unwrap();
        let interest = Interest::decode(encode_interest(&cmd_name, None)).unwrap();
        let result = authorize_command(&interest, None, true, None).await;
        assert!(result.is_err(), "no validator must reject the command");
    }

    /// End-to-end replay protection: decoding the same signed Interest
    /// twice through a `CommandReplayCache` accepts on first dispatch and
    /// rejects on the second via the strictly-greater rule.
    #[tokio::test]
    async fn n10_replay_rejected_when_cache_enabled() {
        use ndn_security::cert_cache::Certificate;
        use ndn_security::signer::{Ed25519Signer, Signer as _};

        let seed = [13u8; 32];
        let key_name: Name = "/operators/n10/KEY/k0".parse().unwrap();
        let signer = Ed25519Signer::from_seed(&seed, key_name.clone());
        let pubkey = signer.public_key_bytes();

        // Both decoded Interests share one SigTime, so the second
        // dispatch is a true replay.
        let cmd_name: Name = "/localhost/nfd/rib/register".parse().unwrap();
        let wire = InterestBuilder::new(cmd_name)
            .app_parameters(bytes::Bytes::from_static(b"params"))
            .sign_sync(
                ndn_packet::SignatureType::SignatureEd25519,
                Some(&key_name),
                |region| signer.sign_sync(region).expect("ed25519 sign"),
            );
        let interest = Interest::decode(wire.clone()).unwrap();
        let interest_replay = Interest::decode(wire).unwrap();

        let validator = Validator::new(open_schema());
        validator.cert_cache().insert(Certificate {
            name: Arc::new(key_name.clone()),
            public_key: bytes::Bytes::copy_from_slice(&pubkey),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: ndn_packet::SignatureType::SignatureEd25519,
        });

        let cache: CommandReplayCache =
            Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));

        assert!(
            authorize_command(&interest, Some(&validator), true, Some(&cache))
                .await
                .is_ok(),
            "first signed command must be accepted"
        );

        let err = authorize_command(&interest_replay, Some(&validator), true, Some(&cache))
            .await
            .expect_err("replayed signed command must be rejected");
        assert!(err.is(code::COMMAND_SIGNATURE_REFUSED), "{err:?}");
    }

    /// `build_mgmt_response_wire` falls back to `DigestSha256` when no
    /// signer is wired.
    #[test]
    fn n12_response_falls_back_to_digest_sha256_when_no_signer() {
        use ndn_packet::Data;
        let name: Name = "/localhost/nfd/status".parse().unwrap();
        let wire = build_mgmt_response_wire(&name, b"ok", None);
        let data = Data::decode(wire).expect("response Data must decode");
        let si = data.sig_info().expect("sig_info present");
        assert_eq!(
            si.sig_type,
            ndn_packet::SignatureType::DigestSha256,
            "no-signer path must fall back to DigestSha256"
        );
        assert!(
            si.key_locator.is_none(),
            "DigestSha256 must not carry KeyLocator"
        );
    }

    /// When a signer is wired, the response Data is signed with that
    /// signer's `sig_type()` and the SignatureInfo carries a KeyLocator
    /// naming the signer's cert (or key) name.
    #[tokio::test]
    async fn n12_response_uses_signer_when_wired() {
        use ndn_packet::Data;
        use ndn_security::signer::Ed25519Signer;

        let seed = [21u8; 32];
        let key_name: Name = "/operators/n12/KEY/k0".parse().unwrap();
        let signer = Ed25519Signer::from_seed(&seed, key_name.clone());

        let name: Name = "/localhost/nfd/status".parse().unwrap();
        let wire = build_mgmt_response_wire(&name, b"ok", Some(&signer));
        let data = Data::decode(wire).expect("response Data must decode");
        let si = data.sig_info().expect("sig_info present");
        assert_eq!(
            si.sig_type,
            ndn_packet::SignatureType::SignatureEd25519,
            "signed response must label SignatureEd25519, not DigestSha256"
        );
        let kl = si.key_locator.as_ref().expect("KeyLocator must be set");
        assert_eq!(
            kl.to_string(),
            key_name.to_string(),
            "KeyLocator falls through to signer's key_name when no cert wired"
        );
    }

    /// `resolve_control_parameters` rejects CP in both locations, accepts
    /// either single location, and returns `None` when neither is present.
    #[test]
    fn status_general_is_a_public_unsigned_read() {
        use ndn_mgmt_wire::nfd_command::module as m;
        // The ForwarderStatus dataset must be readable without signing, like
        // NFD — otherwise a secure-by-default forwarder rejects every client's
        // status read and the response decodes as "malformed".
        assert!(is_public_dataset_verb(m::STATUS, b"general"));
        // The shutdown *command* must stay gated.
        assert!(!is_public_dataset_verb(m::STATUS, b"shutdown"));
        // CS info is an unsigned read like the other NFD status datasets.
        assert!(is_public_dataset_verb(m::CS, b"info"));
        // CS config (capacity/erase) is a command and stays gated.
        assert!(!is_public_dataset_verb(m::CS, b"config"));
        // CS list (the cached names) is a read like `cs/info`; erase is not.
        assert!(is_public_dataset_verb(m::CS, b"list"));
        assert!(!is_public_dataset_verb(m::CS, b"erase"));
    }

    #[test]
    fn n11_resolve_control_parameters_rejects_both_locations() {
        let cp1 = ControlParameters::default();
        let cp2 = ControlParameters::default();
        let err = resolve_control_parameters(Some(cp1), Some(cp2))
            .expect_err("CP in both locations must be rejected");
        assert!(err.contains("both"), "{err}");
    }

    #[test]
    fn n11_resolve_control_parameters_accepts_name_only() {
        let cp = ControlParameters::default();
        let out =
            resolve_control_parameters(Some(cp.clone()), None).expect("Name-only CP must accept");
        assert_eq!(out, Some(cp));
    }

    #[test]
    fn n11_resolve_control_parameters_accepts_app_params_only() {
        let cp = ControlParameters::default();
        let out = resolve_control_parameters(None, Some(cp.clone()))
            .expect("AppParams-only CP must accept");
        assert_eq!(out, Some(cp));
    }

    #[test]
    fn n11_resolve_control_parameters_no_cp_returns_none() {
        let out =
            resolve_control_parameters(None, None).expect("absent CP must produce None, not Err");
        assert_eq!(out, None);
    }

    /// Missing SignatureTime always rejected.
    #[test]
    fn n10_check_sig_time_rejects_missing() {
        let err = check_sig_time(None, 1_000, None, COMMAND_SIG_TIME_TOLERANCE_MS)
            .expect_err("missing SignatureTime must reject");
        assert!(err.contains("SignatureTime"), "{err}");
    }

    /// SignatureTime outside the ±tolerance window rejected.
    #[test]
    fn n10_check_sig_time_rejects_out_of_window() {
        let now = 10_000_000u64;
        let stale = now - (COMMAND_SIG_TIME_TOLERANCE_MS + 1);
        let future = now + (COMMAND_SIG_TIME_TOLERANCE_MS + 1);
        assert!(check_sig_time(Some(stale), now, None, COMMAND_SIG_TIME_TOLERANCE_MS).is_err());
        assert!(check_sig_time(Some(future), now, None, COMMAND_SIG_TIME_TOLERANCE_MS).is_err());
    }

    /// Fresh SignatureTime within window with no prior observation is
    /// accepted.
    #[test]
    fn n10_check_sig_time_accepts_fresh_in_window() {
        let now = 10_000_000u64;
        let sig = now - 1_000;
        let accepted = check_sig_time(Some(sig), now, None, COMMAND_SIG_TIME_TOLERANCE_MS)
            .expect("fresh in-window SignatureTime must accept");
        assert_eq!(accepted, sig);
    }

    /// Replay (same SignatureTime as last accepted) rejected per
    /// ndn-cxx `ValidationPolicyCommandInterest`'s strict-greater rule.
    #[test]
    fn n10_check_sig_time_rejects_replay() {
        let now = 10_000_000u64;
        let sig = now - 5_000;
        let _ = check_sig_time(Some(sig), now, None, COMMAND_SIG_TIME_TOLERANCE_MS).unwrap();
        let err = check_sig_time(Some(sig), now, Some(sig), COMMAND_SIG_TIME_TOLERANCE_MS)
            .expect_err("replay must reject");
        assert!(err.contains("replay") || err.contains("reorder"), "{err}");

        let stale_but_in_window = sig - 1;
        let err2 = check_sig_time(
            Some(stale_but_in_window),
            now,
            Some(sig),
            COMMAND_SIG_TIME_TOLERANCE_MS,
        )
        .expect_err("non-strictly-increasing must reject");
        assert!(
            err2.contains("replay") || err2.contains("reorder"),
            "{err2}"
        );
    }

    /// Strictly-greater SignatureTime within window accepted even when a
    /// prior observation exists for the same signer.
    #[test]
    fn n10_check_sig_time_accepts_strictly_greater() {
        let now = 10_000_000u64;
        let last = now - 5_000;
        let sig = last + 1;
        let accepted =
            check_sig_time(Some(sig), now, Some(last), COMMAND_SIG_TIME_TOLERANCE_MS).unwrap();
        assert_eq!(accepted, sig);
    }

    /// `is_extended_module` recognises the NFD-canonical set; everything
    /// else is an ndn-rs extension.
    #[test]
    fn e03_is_extended_module_classifies_correctly() {
        use ndn_mgmt_wire::nfd_command::module as m;
        for std_mod in [m::FACES, m::FIB, m::RIB, m::CS, m::STRATEGY, m::STATUS] {
            assert!(
                !is_extended_module(std_mod),
                "{} must NOT be extended",
                String::from_utf8_lossy(std_mod)
            );
        }
        for ext_mod in [
            m::SECURITY,
            m::ROUTING,
            m::DISCOVERY,
            m::NEIGHBORS,
            m::SERVICE,
            m::MEASUREMENTS,
            m::CONFIG,
            m::LOG,
        ] {
            assert!(
                is_extended_module(ext_mod),
                "{} MUST be extended",
                String::from_utf8_lossy(ext_mod)
            );
        }
    }

    /// `compute/list` is a public read-only introspection dataset (no secrets,
    /// useful for function discovery), but the operational/defensive policy
    /// lists `coding/list` and `rate-limit/list` stay signed — disclosing rate
    /// thresholds aids an attacker and is not discovery info.
    #[test]
    fn compute_list_public_but_policy_lists_signed() {
        use ndn_mgmt_wire::nfd_command::{module as m, verb as v};
        assert!(
            is_public_dataset_verb(m::COMPUTE, v::LIST),
            "compute/list must be a public read"
        );
        assert!(
            !is_public_dataset_verb(m::RATE_LIMIT, v::LIST),
            "rate-limit/list must stay signed (defensive-config disclosure)"
        );
        assert!(
            !is_public_dataset_verb(m::CODING, v::LIST),
            "coding/list must stay signed (operational policy, not discovery)"
        );
        // And a write verb on compute is never a public read.
        assert!(!is_public_dataset_verb(m::COMPUTE, v::REGISTER));
    }

    #[test]
    fn ext_list_public_but_ext_set_signed() {
        use ndn_mgmt_wire::nfd_command::verb as v;
        // ext/list renders read-only ControlSurface introspection (e.g. radio
        // cognition telemetry) — public so a dashboard can observe it unsigned.
        assert!(
            is_public_dataset_verb(b"ext", v::LIST),
            "ext/list must be a public read (generic subsystem introspection)"
        );
        // ext/set mutates a subsystem option — must stay gated.
        assert!(
            !is_public_dataset_verb(b"ext", b"set"),
            "ext/set must stay signed (option mutation)"
        );
    }

    /// Extended modules always require signed commands even when the
    /// operator left `require_signed_commands = false`.
    #[test]
    fn e03_effective_require_signed_forces_extended_modules() {
        use ndn_mgmt_wire::nfd_command::module as m;
        assert!(!effective_require_signed(m::RIB, false));
        assert!(effective_require_signed(m::RIB, true));
        assert!(effective_require_signed(m::SECURITY, false));
        assert!(effective_require_signed(m::ROUTING, false));
        assert!(effective_require_signed(m::CONFIG, false));
    }

    /// Unsigned `/localhost/nfd/security/...` Interest rejected even when
    /// the global `require_signed_commands` flag is `false`.
    #[tokio::test]
    async fn e03_unsigned_security_command_rejected_by_default() {
        use ndn_mgmt_wire::nfd_command::module as m;
        let cmd_name: Name = "/localhost/nfd/security/identity-generate".parse().unwrap();
        let interest = Interest::decode(encode_interest(&cmd_name, None)).unwrap();
        let global_flag = false;
        let effective = effective_require_signed(m::SECURITY, global_flag);
        assert!(effective, "extended module must escalate `require_signed`");
        assert!(
            authorize_command(&interest, None, effective, None)
                .await
                .is_err()
        );
    }
}
