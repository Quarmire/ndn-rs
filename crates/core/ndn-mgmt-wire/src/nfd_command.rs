//! NFD management command name shape:
//! `/{localhost|localhop}/nfd/<module>/<verb>/<ControlParameters>`,
//! where `<ControlParameters>` is the full 0x68 TLV block embedded as
//! a generic name component.
use bytes::Bytes;
use ndn_foundation_types::{Name, NameComponent};

use crate::control_parameters::ControlParameters;

/// `/localhost/nfd`.
pub const NFD_PREFIX: &[&[u8]] = &[b"localhost", b"nfd"];

pub mod module {
    pub const FACES: &[u8] = b"faces";
    pub const FIB: &[u8] = b"fib";
    pub const RIB: &[u8] = b"rib";
    pub const ROUTING: &[u8] = b"routing";
    pub const DISCOVERY: &[u8] = b"discovery";
    pub const CS: &[u8] = b"cs";
    pub const STRATEGY: &[u8] = b"strategy-choice";
    pub const STATUS: &[u8] = b"status";
    pub const NEIGHBORS: &[u8] = b"neighbors";
    pub const SERVICE: &[u8] = b"service";
    pub const MEASUREMENTS: &[u8] = b"measurements";
    pub const CONFIG: &[u8] = b"config";
    pub const SECURITY: &[u8] = b"security";
    pub const LOG: &[u8] = b"log";
    /// `crates/ndn-coding`.
    pub const CODING: &[u8] = b"coding";
    /// `crates/ndn-ratelimit`.
    pub const RATE_LIMIT: &[u8] = b"rate-limit";
    /// `crates/ndn-compute` — read-only function introspection.
    pub const COMPUTE: &[u8] = b"compute";
    /// BLE peripheral listener control + status (`ndn-face` bluetooth).
    pub const BLE: &[u8] = b"ble";
    /// Enrollment by an admin's approval: list, approve and deny requests.
    pub const CA: &[u8] = b"ca";
    /// WebTransport listener introspection — read-only TLS cert status.
    pub const WEBTRANSPORT: &[u8] = b"webtransport";
    /// This device's QUIC links and their paths (`ndn-link`, served by the
    /// host daemon as an extra module), local operators only: `list`, and
    /// the link commands `connect`, `disconnect` and `mode`.
    pub const LINKS: &[u8] = b"links";
    /// The fan-out table for side (channel) frames (`ndn-engine` `side`):
    /// `list` (routes and counters, read-only) and `quarantine` (ndn-rs
    /// extension, not an NFD module).
    pub const SIDE: &[u8] = b"side";
}

pub mod verb {
    pub const GET: &[u8] = b"get";

    pub const CREATE: &[u8] = b"create";
    pub const UPDATE: &[u8] = b"update";
    pub const DESTROY: &[u8] = b"destroy";
    /// Start the BLE peripheral listener (begin advertising).
    pub const START: &[u8] = b"start";
    /// Stop the BLE peripheral listener.
    pub const STOP: &[u8] = b"stop";
    pub const LIST: &[u8] = b"list";
    /// `ca` module — the requests for an admin's approval this node can
    /// decide (its own CA's, or its namespaces' CAs' as an admin device).
    pub const LIST_APPROVALS: &[u8] = b"list-approvals";
    /// `ca/approve` — approve the pending request whose request id or
    /// verification code is in `ControlParameters.uri`. Authorized like a
    /// trust change: only a local operator on the node's management socket
    /// (never over `/localhop`), recorded as the approver on a CA host; on an
    /// admin device the node signs the decision with its admin key and
    /// pushes it to the namespace's CA.
    pub const APPROVE: &[u8] = b"approve";
    /// `ca/deny` — deny a pending request (`<id or code>[:<reason>]` in
    /// `uri`). Same authorization as `approve`.
    pub const DENY: &[u8] = b"deny";
    /// `ca/invite-create` — make an invite at this node's CA: a JSON
    /// `ndn_cert::InviteRequest` (`role`, optional `ttl_secs`, optional
    /// `device`) in `ControlParameters.uri`; the answer's status text is the
    /// JSON `ndn_cert::CreatedInvite` (id, token, `ndn-trust://invite` link,
    /// …) — the only time the token is shown. Authorized like `approve`.
    pub const INVITE_CREATE: &[u8] = b"invite-create";
    /// `ca/invite-list` — this node's CA's invites (no tokens), as a JSON
    /// list of `ndn_cert::InviteEntry` in the status text. Authorized like
    /// `approve`.
    pub const INVITE_LIST: &[u8] = b"invite-list";
    /// `ca/invite-withdraw` — withdraw the invite whose id is in `uri`; the
    /// answer is the withdrawn `ndn_cert::InviteEntry` as JSON. Authorized
    /// like `approve`.
    pub const INVITE_WITHDRAW: &[u8] = b"invite-withdraw";
    /// `ca/pair-make` — make a pairing code at this node's CA (the one
    /// `ControlParameters.name` names, by namespace or prefix; absent: the
    /// only one): a JSON `ndn_cert::PairCodeRequest` (`role`, `device`,
    /// `ttl_secs`, each optional) in `uri`, or none; the answer is the JSON
    /// `ndn_cert::MadePairCode` (the code, its contact, expiry and
    /// warnings) — the only time the code is shown. Authorized like
    /// `approve`.
    pub const PAIR_MAKE: &[u8] = b"pair-make";
    /// `ca/issued-list` — the certificates this node's CAs issued (the one
    /// `ControlParameters.name` names, by namespace or prefix; absent: every
    /// CA), as a JSON list of `ndn_cert::CaIssuedListing` in the status
    /// text. Authorized like `approve`.
    pub const ISSUED_LIST: &[u8] = b"issued-list";
    /// `links/connect` — link now to the configured device whose label is in
    /// `ControlParameters.uri`, whatever its mode, until it is disconnected.
    pub const CONNECT: &[u8] = b"connect";
    /// `links/disconnect` — stop asking for the link labelled in `uri`: an
    /// `off` link closes now, an `on-demand` one once idle; an `always` link
    /// stays up.
    pub const DISCONNECT: &[u8] = b"disconnect";
    /// `links/mode` — set the mode of the link labelled in `uri` to the
    /// [`LinkModeArg`](crate::LinkModeArg) in `local_uri`, until restart.
    pub const MODE: &[u8] = b"mode";
    /// `links/dial-recovery` — dial the Hub endpoint in `ControlParameters.uri`
    /// (`<ip>:<port>`, a recovery kit's `Endpoints`) as a first contact (no
    /// key to expect, an empty hello) and route only the RDR prefix of the
    /// namespace in `ControlParameters.name` over that link: what a recovery
    /// fetches there verifies on its own.
    pub const DIAL_RECOVERY: &[u8] = b"dial-recovery";
    /// `links/undial-recovery` — take down the first-contact link a
    /// `dial-recovery` made, named by the key its handshake proved
    /// (`ControlParameters.uri`, 64 hex digits, as `dial-recovery`'s answer
    /// gave it), unless it has shown a certificate this node holds since:
    /// once a recovery knows its newest version, whoever answered keeps no
    /// route of the namespace.
    pub const UNDIAL_RECOVERY: &[u8] = b"undial-recovery";

    pub const ADD_NEXTHOP: &[u8] = b"add-nexthop";
    pub const REMOVE_NEXTHOP: &[u8] = b"remove-nexthop";
    pub const REGISTER: &[u8] = b"register";
    pub const UNREGISTER: &[u8] = b"unregister";
    pub const SET: &[u8] = b"set";
    pub const UNSET: &[u8] = b"unset";
    pub const CONFIG: &[u8] = b"config";
    pub const INFO: &[u8] = b"info";
    pub const ERASE: &[u8] = b"erase";
    pub const ANNOUNCE: &[u8] = b"announce";
    pub const WITHDRAW: &[u8] = b"withdraw";
    pub const BROWSE: &[u8] = b"browse";
    pub const COUNTERS: &[u8] = b"counters";
    /// ndn-rs-local read dataset: per-face cross-layer link signals
    /// (RSSI/SNR/congestion). Not an NFD verb — observability only.
    pub const LINK_QUALITY: &[u8] = b"link-quality";
    /// `side/quarantine` (ndn-rs extension, signed-command gated): bar a face's
    /// side (channel) frames for a time, or lift the bar.
    pub const QUARANTINE: &[u8] = b"quarantine";
    /// `side/ring-attach` (ndn-rs extension, signed-command gated): the forwarder reads a ring
    /// pair as a face and binds it to a route id (`RingName`, `Secret`, `RelaySecret`,
    /// `RouteId`, optional `MaxBytesPerSec`); answers the new face id.
    pub const RING_ATTACH: &[u8] = b"ring-attach";
    /// `side/ring-detach` (ndn-rs extension, signed-command gated): end the binding of a
    /// `RouteId` and remove its ring face.
    pub const RING_DETACH: &[u8] = b"ring-detach";
    pub const IDENTITY_LIST: &[u8] = b"identity-list";
    pub const IDENTITY_GENERATE: &[u8] = b"identity-generate";
    pub const IDENTITY_DID: &[u8] = b"identity-did";
    pub const IDENTITY_STATUS: &[u8] = b"identity-status";
    pub const ANCHOR_LIST: &[u8] = b"anchor-list";
    pub const NLSR_STATUS: &[u8] = b"nlsr-status";
    pub const NLSR_NEIGHBORS: &[u8] = b"nlsr-neighbors";
    pub const NLSR_LSDB: &[u8] = b"nlsr-lsdb";
    /// Runtime trust-anchor install (signed-command gated).
    pub const ANCHOR_ADD: &[u8] = b"anchor-add";
    pub const ANCHOR_REMOVE: &[u8] = b"anchor-remove";
    /// Install an ndn-cxx-compatible identity export (TLV 0x80 wrapping
    /// cert Data + EncryptedKey) into the PIB.
    pub const SAFEBAG_IMPORT: &[u8] = b"safebag-import";
    pub const KEY_DELETE: &[u8] = b"key-delete";
    pub const CA_INFO: &[u8] = b"ca-info";
    pub const CA_ENROLL: &[u8] = b"ca-enroll";
    pub const YUBIKEY_DETECT: &[u8] = b"yubikey-detect";
    pub const YUBIKEY_GENERATE: &[u8] = b"yubikey-generate";
    pub const SCHEMA_RULE_ADD: &[u8] = b"schema-rule-add";
    pub const SCHEMA_RULE_REMOVE: &[u8] = b"schema-rule-remove";
    pub const SCHEMA_LIST: &[u8] = b"schema-list";
    pub const SCHEMA_SET: &[u8] = b"schema-set";
    pub const GET_FILTER: &[u8] = b"get-filter";
    pub const SET_FILTER: &[u8] = b"set-filter";
    pub const GET_RECENT: &[u8] = b"get-recent";
    pub const MODULES: &[u8] = b"modules";
    pub const DVR_STATUS: &[u8] = b"dvr-status";
    pub const DVR_CONFIG: &[u8] = b"dvr-config";
    /// `policy-set` body is free-form JSON in `ControlParameters.uri`;
    /// the dashboard bridges policy mutations into its local
    /// `AuditLogChain` so policy history stays reconstructable.
    pub const POLICY_GET: &[u8] = b"policy-get";
    pub const POLICY_SET: &[u8] = b"policy-set";
    pub const VALIDATION_STATS: &[u8] = b"validation-stats";
    pub const VALIDATE: &[u8] = b"validate";
    /// `security/context-adopt` — adopt a namespace's trust context from an
    /// `ndn-trust://anchor` link carried in `ControlParameters.uri` (inline
    /// context, or fetched by name when the link carries only the expected
    /// fingerprint). Authorized by the peer credentials of the local
    /// management socket.
    pub const CONTEXT_ADOPT: &[u8] = b"context-adopt";
    /// `security/context-forget` — stop trusting the namespace in
    /// `ControlParameters.name`, for good (`ndn_namespace::keep::forget`): a
    /// recovery that adopted it and is then refused leaves the device as
    /// empty as it was. Authorized like [`CONTEXT_ADOPT`].
    pub const CONTEXT_FORGET: &[u8] = b"context-forget";
    /// `security/enroll` — enroll this node with the CA an `ndn-trust://invite`
    /// or `ndn-trust://anchor` link (in `ControlParameters.uri`) names: the
    /// daemon generates the key for the identity in `ControlParameters.name`
    /// (`/<ns>/<role>/<device>`) in its own PIB, adopts the namespace's trust
    /// context if needed, and either redeems the invite's token or — for a
    /// role the namespace certifies only on an admin's approval — opens a
    /// request and answers `pending` with its verification code, finishing
    /// on its own once an admin approves. [`ENROLL_FORCE`] in `Flags` enrolls
    /// a new key although the node already holds a certificate in that
    /// namespace. Authorized like [`CONTEXT_ADOPT`].
    pub const ENROLL: &[u8] = b"enroll";
    /// `security/enroll` flag bit: enroll although already enrolled.
    pub const ENROLL_FORCE: u64 = 1;
    /// `security/enroll-status` — the requests for an admin's approval this
    /// node made and where each stands. Authorized like [`CONTEXT_ADOPT`].
    pub const ENROLL_STATUS: &[u8] = b"enroll-status";
    /// `security/pair` — pair this node by a pairing code: a JSON
    /// `ndn_cert::PairJoinRequest` (`code`, optional `device`) in
    /// `ControlParameters.uri`. The answer comes once the CA's device shows
    /// the request (`pending`, with the six-digit code to compare) or the
    /// join ended (`enrolled`, or a refusal): the JSON `PairOutcome`; the
    /// node finishes a pending one on its own once the person approves
    /// (`security/enroll-status` tells where it stands). Authorized like
    /// [`CONTEXT_ADOPT`].
    pub const PAIR: &[u8] = b"pair";
    /// `security/context-refresh` — check the held trust context of the
    /// namespace in `ControlParameters.name` (every held one when absent) for
    /// a newer version and adopt it if the held version's root signed it.
    /// Authorized like [`CONTEXT_ADOPT`].
    pub const CONTEXT_REFRESH: &[u8] = b"context-refresh";
    /// `security/context-update` — adopt the signed trust-context Data in
    /// `ControlParameters.context_data` (in ApplicationParameters) as the
    /// next version of a held context, under the same continuity rule a
    /// refresh applies (signed by an anchor of the held version, strictly
    /// newer), then store and publish it: how `ndn-fwd revoke`, `ndn-fwd
    /// recovery-kit` and `ndn-fwd recover` hand the version they signed to
    /// the running daemon. A namespace CA on the node then stops serving every
    /// certificate the adopted version revokes. Authorized like
    /// [`CONTEXT_ADOPT`].
    pub const CONTEXT_UPDATE: &[u8] = b"context-update";
    /// `security/renew` — renew, now, every certificate a namespace CA issued
    /// to this node's keys: each is re-certified for the same key by the CA
    /// that issued it, on proof of the current certificate (no invite), then
    /// stored, served and kept signing with. Authorized like
    /// [`CONTEXT_ADOPT`].
    pub const RENEW: &[u8] = b"renew";
    /// `security/transit` — carry the self-certifying namespace in
    /// `ControlParameters.name` (`/user/<0xA1: …>`) in transit for a local
    /// app that adopted it for one scope of its own alone: this forwarder,
    /// which does not hold the namespace, forwards its Data unvalidated to
    /// the Interests pending for it, caches none of it, and runs its sync
    /// group with the multicast strategy. The keyring is never touched. Each
    /// command is one mark; [`TRANSIT_RELEASE`] in `Flags` takes one back,
    /// and the namespace leaves transit with its last mark. A name with the
    /// keyword `32=sync` is a followed space's sync group
    /// (`<owner>/32=sync/<space>`): its mark carries nothing in transit and
    /// has the daemon tell the relays it uses that the app follows the space
    /// (ndn-link.md §5.10). Authorized like [`CONTEXT_ADOPT`].
    pub const TRANSIT: &[u8] = b"transit";
    /// `security/transit` flag bit: take one mark back instead of adding one.
    pub const TRANSIT_RELEASE: u64 = 1;
    /// `security/memberships` — how this node takes part in each namespace
    /// (trusted prefix) it holds: following, member (with its role and the
    /// identity it signs the namespace's Data as) or owner; a JSON list of
    /// `ndn_cert::report::MembershipInfo`. Read only; changes are published
    /// at `/localhost/nfd/security/notifications`.
    pub const MEMBERSHIPS: &[u8] = b"memberships";
    /// `security/data-inspect` — fetch the Data under the name in
    /// `ControlParameters.name` (CanBePrefix: from the content store or the
    /// network, through this node's forwarder), validate it, and answer
    /// `ndn_cert::report::DataInspection` as JSON. `ExpirationPeriod`: how
    /// long to wait for the Data and its certificates, in milliseconds.
    /// Read only; through the command gate (local operators).
    pub const DATA_INSPECT: &[u8] = b"data-inspect";
}

/// `/localhost/nfd/<module>/<verb>/<full-0x68-TLV>`.
pub fn command_name(module: &[u8], verb: &[u8], params: &ControlParameters) -> Name {
    let params_tlv = params.encode();
    Name::from_components([
        NameComponent::generic(Bytes::from_static(b"localhost")),
        NameComponent::generic(Bytes::from_static(b"nfd")),
        NameComponent::generic(Bytes::copy_from_slice(module)),
        NameComponent::generic(Bytes::copy_from_slice(verb)),
        NameComponent::generic(params_tlv),
    ])
}

/// `/localhost/nfd/<module>/<verb>` (no parameter component).
pub fn dataset_name(module: &[u8], verb: &[u8]) -> Name {
    Name::from_components([
        NameComponent::generic(Bytes::from_static(b"localhost")),
        NameComponent::generic(Bytes::from_static(b"nfd")),
        NameComponent::generic(Bytes::copy_from_slice(module)),
        NameComponent::generic(Bytes::copy_from_slice(verb)),
    ])
}

#[derive(Debug)]
pub struct ParsedCommand {
    pub module: Bytes,
    pub verb: Bytes,
    pub params: Option<ControlParameters>,
}

/// Accepts both `/localhost/nfd/...` (loopback) and `/localhop/nfd/...`
/// (cert-authenticated remote management, NFD
/// `daemon/mgmt/rib-manager.cpp:60-89`). Shape-only; callers select
/// the validator based on the top component before dispatch.
pub fn parse_command_name(name: &Name) -> Option<ParsedCommand> {
    let comps = name.components();
    if comps.len() < 4 {
        return None;
    }

    let top = comps[0].value.as_ref();
    if (top != b"localhost" && top != b"localhop") || comps[1].value.as_ref() != b"nfd" {
        return None;
    }

    let module = comps[2].value.clone();
    let verb = comps[3].value.clone();

    let params = if comps.len() >= 5 {
        ControlParameters::decode(comps[4].value.clone()).ok()
    } else {
        None
    };

    Some(ParsedCommand {
        module,
        verb,
        params,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::borrow::ToOwned;

    #[test]
    fn command_name_structure() {
        let params = ControlParameters {
            name: Some(Name::from_components([NameComponent::generic(
                Bytes::from_static(b"test"),
            )])),
            cost: Some(10),
            ..Default::default()
        };
        let name = command_name(module::RIB, verb::REGISTER, &params);
        let comps = name.components();
        assert_eq!(comps.len(), 5);
        assert_eq!(comps[0].value.as_ref(), b"localhost");
        assert_eq!(comps[1].value.as_ref(), b"nfd");
        assert_eq!(comps[2].value.as_ref(), b"rib");
        assert_eq!(comps[3].value.as_ref(), b"register");
        let decoded = ControlParameters::decode(comps[4].value.clone()).unwrap();
        assert_eq!(decoded.cost, Some(10));
    }

    #[test]
    fn dataset_name_structure() {
        let name = dataset_name(module::FACES, verb::LIST);
        let comps = name.components();
        assert_eq!(comps.len(), 4);
        assert_eq!(comps[2].value.as_ref(), b"faces");
        assert_eq!(comps[3].value.as_ref(), b"list");
    }

    #[test]
    fn parse_command_roundtrip() {
        let params = ControlParameters {
            uri: Some("shm://myapp".to_owned()),
            ..Default::default()
        };
        let name = command_name(module::FACES, verb::CREATE, &params);
        let parsed = parse_command_name(&name).unwrap();
        assert_eq!(parsed.module.as_ref(), b"faces");
        assert_eq!(parsed.verb.as_ref(), b"create");
        let p = parsed.params.unwrap();
        assert_eq!(p.uri.as_deref(), Some("shm://myapp"));
    }

    #[test]
    fn parse_command_too_short() {
        let name = Name::from_components([
            NameComponent::generic(Bytes::from_static(b"localhost")),
            NameComponent::generic(Bytes::from_static(b"nfd")),
        ]);
        assert!(parse_command_name(&name).is_none());
    }

    #[test]
    fn parse_command_wrong_prefix() {
        let name = Name::from_components([
            NameComponent::generic(Bytes::from_static(b"ndn")),
            NameComponent::generic(Bytes::from_static(b"nfd")),
            NameComponent::generic(Bytes::from_static(b"rib")),
            NameComponent::generic(Bytes::from_static(b"register")),
        ]);
        assert!(parse_command_name(&name).is_none());
    }

    #[test]
    fn parse_command_localhop_accepted() {
        let name = Name::from_components([
            NameComponent::generic(Bytes::from_static(b"localhop")),
            NameComponent::generic(Bytes::from_static(b"nfd")),
            NameComponent::generic(Bytes::from_static(b"rib")),
            NameComponent::generic(Bytes::from_static(b"register")),
        ]);
        let parsed = parse_command_name(&name).expect("/localhop/nfd is a valid mgmt top");
        assert_eq!(parsed.module.as_ref(), b"rib");
        assert_eq!(parsed.verb.as_ref(), b"register");
    }

    #[test]
    fn parse_command_no_params() {
        let name = dataset_name(module::FACES, verb::LIST);
        let parsed = parse_command_name(&name).unwrap();
        assert_eq!(parsed.module.as_ref(), b"faces");
        assert_eq!(parsed.verb.as_ref(), b"list");
        assert!(parsed.params.is_none());
    }
}
