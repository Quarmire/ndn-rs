//! The joiner side of pairing (SHAPES-R2R3 §2.3–§2.5, `docs/specs/pairing.md` §6): a new device
//! enrols by a pairing code read off a device running the namespace's CA.
//!
//! [`join`] composes what exists: [`ShortCode::parse`] ([`read_code`]), the host's first contact
//! ([`PairLinks::dial_first`]), the record's checks 1–7 in order ([`verify`]),
//! [`crate::keep::adopt_introduced`] with the verified fingerprint and the record's lineage (no
//! network: a self-certifying namespace is checked against its name offline), the redial of the relay **by the
//! key the verified context lists** as an enrollment link (never trust on first use; made
//! holding the namespace, so the relay is identified on it at once and the link is not made
//! again while NDNCERT runs), then NDNCERT as the record's mode says:
//! [`crate::enroll::enroll_by_approval`] with the code's token `K` (`device-approval` redeeming
//! `K` once) and [`crate::approval_wait::wait_for_decision`], or an enrollment with `K` as an
//! invite's token. All steps until the CA has answered share one [`Asking`]. The verification
//! code the person compares on both screens is handed to the caller's `on_code` the moment the CA
//! answers pending: no timer.
//!
//! Nothing is dialled past the first contact, adopted, generated or asked until the record has
//! passed every check; every refusal is a [`TrustRefusal`] with its [`NextStep`](ndn_cert::report::NextStep).

use std::net::SocketAddr;
use std::pin::Pin;
use std::time::{Duration, Instant};

use ndn_app::{EngineAppExt as _, ForwarderEngine};
use ndn_cert::approval::PairJoin;
use ndn_cert::report::{EnrollOutcome, EnrolledInfo, PendingEnrollInfo, TrustRefusal, code};
use ndn_cert::roles::Role;
use ndn_cert::roles::parse_device_identity;
use ndn_cert::{AnchorLink, InviteLink, OutgoingState, TokenDenial};
use ndn_identity::Asking;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Data, Name};
use ndn_pair_code::{Contact, ShortCode};
use ndn_security::{
    Certificate, SignedTrustContext, VerifyOutcome, anchor_fingerprint, cert_name::key_name_of,
    verifier::verify_by_sig_type,
};
use tokio_util::sync::CancellationToken;

use super::ca::Resolver;
use super::wire::{PairGoneReason, PairHint, PairMode, PairRecord};
use super::{enrolment_token, hint_record_name, pairing_namespace};
use crate::approval_wait::{Waited, wait_for_decision};
use crate::enroll::{Enrolling, ask_for_approval, certified_in, enroll_by_invite, pending_info};
use crate::{AdoptedContextInfo, KeyVault, Participant, hex};

/// How many times ndn-agent's own fetch of the record asks. A pairing asks as long as its
/// [`Asking`] lasts ([`fetch_record`]).
pub const HINT_TRIES: u32 = 8;
/// The lifetime of each ask for the record.
pub const HINT_TRY_LIFETIME: Duration = Duration::from_secs(2);
/// How long the first contact's handshake may take.
pub const FIRST_CONTACT_WITHIN: Duration = Duration::from_secs(10);
/// How long the redial of the relay may take.
pub const RELAY_WITHIN: Duration = Duration::from_secs(10);

/// The future of [`PairLinks::dial_first`]: the 32 octets of the key the handshake proved.
pub type FirstDialing<'a> = Pin<Box<dyn Future<Output = Result<[u8; 32], String>> + Send + 'a>>;
/// The future of [`PairLinks::dial_enrollment`].
pub type Dialing<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

/// What step 6 dials: the relay check 6 chose, by the key the verified record vouches for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayDial {
    /// The namespace the link is an enrollment link for (ndn-link §8.2): `/<ns>` is routed over
    /// it, nothing else.
    pub namespace: Name,
    /// The relay's device name as the trust context lists it; `None` for the CA's own device (a
    /// code made on one network), known by the key its CA-signed record names.
    pub device: Option<Name>,
    /// The key the link must prove: the relay's `RelayKey` in the context, or the CA device's
    /// `LinkHint` key in the record. Never the key a first contact proved.
    pub key: [u8; 32],
    /// Where to dial it: the code's first contact.
    pub addrs: Vec<SocketAddr>,
}

/// What [`join`] asks of the host's links (over ndn-link: `LinkHints::dial_first`/`undial`,
/// `Links::dial_by_key`).
pub trait PairLinks: Send + Sync {
    /// Dial `addr` as a first contact (§6.1 step 2): an empty hello, no key to expect; until this
    /// device holds the namespace the link routes only the introduction prefixes of `ca_prefix`
    /// (`ndn_pair_code::introduction_prefixes`). `Ok(key)`: the key the handshake proved.
    fn dial_first<'a>(
        &'a self,
        ca_prefix: &'a Name,
        addr: SocketAddr,
        within: Duration,
    ) -> FirstDialing<'a>;

    /// Take down the first contact's link to `key` (§6.1 step 5): it proved nothing.
    fn undial_first(&self, ca_prefix: &Name, key: [u8; 32]);

    /// Dial `relay` by its expected key as an enrollment link for `relay.namespace` (§6.1 step 6,
    /// ndn-link §8.2): only a party proving `relay.key` is linked.
    fn dial_enrollment<'a>(&'a self, relay: &'a RelayDial, within: Duration) -> Dialing<'a>;

    /// The device enrolled (§6.1 step 8): close the enrollment link and link to `relay` again
    /// with the new certificate, a full link.
    fn relink(&self, relay: &RelayDial);

    /// The join failed after [`dial_enrollment`](Self::dial_enrollment): take that link down.
    fn undial_enrollment(&self, relay: &RelayDial);

    /// The fingerprint (SHA-256 of the public key) of the key this device's links prove — the
    /// key [`dial_enrollment`](Self::dial_enrollment)'s link proves (ndn-link
    /// `Links::key_fingerprint`). Sent in the `device-approval` CHALLENGE (encrypted to the
    /// NDNCERT session that redeems the code, not signed by the request key) so the CA's
    /// device binds the enrolment link to the request (`ndn_cert::approval::LINK_PARAM`).
    /// `None` while this device links with no key (then nothing binds a link, and the join is
    /// refused `pair-unreachable` before any request).
    fn link_fingerprint(&self) -> Option<[u8; 32]>;

    /// Where this device's links take links: concrete addresses, a wildcard bind already
    /// resolved to this host's interface addresses on its port (ndn-link `HostCandidates`).
    /// Sent, signed by the request key, when the device joins as a node
    /// ([`ndn_cert::node_endpoints`]); empty when it does not listen. A join that would
    /// advertise a wildcard or another address no device can dial is refused
    /// `pair-endpoint-invalid` before any request.
    fn endpoints(&self) -> Vec<SocketAddr>;
}

/// A pairing code as read (§6.1 step 1).
#[derive(Clone, Debug)]
pub struct PairCode {
    /// The code: its device slot is the CA prefix `/<ns>/CA`.
    pub code: ShortCode,
    /// `/<ns>`.
    pub namespace: Name,
    /// The first contact.
    pub contact: SocketAddr,
}

/// Read `text` as a pairing code: refused before anything is dialled when it does not read
/// (`pair-code-unreadable`), names a device rather than a CA (`pair-not-a-pairing-code`: an
/// invitation to a space), names a CA under `/localhost` or `/localhop` (its record is asked for
/// before anything is verified, and that would be asked of this host's own management), or names
/// no address to dial first.
pub fn read_code(text: &str) -> Result<PairCode, TrustRefusal> {
    let code = ShortCode::parse(text, true).map_err(|e| {
        TrustRefusal::new(
            code::PAIR_CODE_UNREADABLE,
            format!("the pairing code does not read: {e}"),
        )
        .with("error", e)
    })?;
    if code.device.is_host_scoped() {
        let error = format!(
            "it names its CA as {}, and a name under /localhost or /localhop is each host's own, \
             never another device's",
            code.device
        );
        return Err(TrustRefusal::new(
            code::PAIR_CODE_UNREADABLE,
            format!(
                "the pairing code is not usable: {error}; ask for a new code made on the \
                 namespace's CA device"
            ),
        )
        .with("error", error));
    }
    let Some(namespace) = pairing_namespace(&code.device) else {
        return Err(TrustRefusal::new(
            code::PAIR_NOT_A_PAIRING_CODE,
            format!(
                "this code names the device {}, not a namespace's CA: it is an invitation to a \
                 space, for join, not a pairing code",
                code.device
            ),
        )
        .with("device", &code.device));
    };
    let contact = match &code.contact {
        Some(Contact::Address(addr)) => *addr,
        other => {
            let error = match other {
                Some(Contact::Relay(name)) => format!("its first contact is the name {name}"),
                _ => "it names no first contact".to_owned(),
            };
            return Err(TrustRefusal::new(
                code::PAIR_CODE_UNREADABLE,
                format!(
                    "a pairing code's first contact is an address, and {error}: make a new code \
                     on the CA's device"
                ),
            )
            .with("error", error));
        }
    };
    Ok(PairCode {
        code,
        namespace,
        contact,
    })
}

/// What check 7 judges against: the namespaces this device holds, each with the fingerprint of
/// an anchor it holds them under, and the identities it is certified as.
#[derive(Clone, Debug, Default)]
pub struct Held {
    /// `(namespace, anchor fingerprint)`, one entry per anchor.
    pub contexts: Vec<(Name, [u8; 32])>,
    /// `(namespace, identity)` for each currently valid, unrevoked certificate.
    pub members: Vec<(Name, Name)>,
}

impl Held {
    /// What `p` holds and `vault` is certified as now.
    pub fn of(p: &Participant, vault: &dyn KeyVault) -> Self {
        let mut held = Held::default();
        for ctx in p.keyring().contexts() {
            let ns = ctx.namespace().clone();
            for anchor in ctx.anchors().iter() {
                held.contexts
                    .push((ns.clone(), anchor_fingerprint(anchor.value())));
            }
            for c in certified_in(p, vault, &ns) {
                if c.revoked.is_none() {
                    let key = c.key.components();
                    let identity =
                        Name::from_components(key[..key.len().saturating_sub(2)].iter().cloned());
                    held.members.push((ns.clone(), identity));
                }
            }
        }
        held
    }
}

/// A record that passed checks 1–7.
#[derive(Debug)]
pub struct Verified {
    pub namespace: Name,
    /// `/<ns>/CA`.
    pub ca_prefix: Name,
    /// The anchor's fingerprint, judged against the code (the expected fingerprint).
    pub anchor: [u8; 32],
    /// `PairContext`, the namespace's trust-context Data.
    pub context: Data,
    /// `PairCaCert`.
    pub ca_cert: Certificate,
    pub hint: PairHint,
    /// Whom step 6 dials.
    pub relay: RelayDial,
}

/// The first check (1–7, §6.2) a record failed, and what that says.
#[derive(Clone, Debug)]
pub struct Refused {
    pub check: u8,
    pub refusal: TrustRefusal,
}

fn refused(check: u8, refusal: TrustRefusal) -> Refused {
    Refused { check, refusal }
}

/// Checks 1, 2 and 5: damage in flight or an impostor (retryable).
fn damaged(check: u8, which: &str, error: impl std::fmt::Display) -> Refused {
    refused(
        check,
        TrustRefusal::new(
            code::PAIR_HINT_DAMAGED,
            format!(
                "the pairing record fails its {which} check ({error}): damaged on the way or not \
                 the CA's; try again"
            ),
        )
        .with("check", which)
        .with("error", error),
    )
}

fn not_certified(cert: &Name, why: &str, text: String) -> Refused {
    refused(
        4,
        TrustRefusal::new(code::PAIR_CA_NOT_CERTIFIED, text)
            .with("certificate", cert)
            .with("why", why),
    )
}

/// Whether two equal-length octet strings are equal, in time independent of where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether `signature` over `data` verifies by `public_key`.
async fn signed_by(data: &Data, public_key: &[u8]) -> bool {
    let Some(sig) = data.sig_info() else {
        return false;
    };
    matches!(
        verify_by_sig_type(
            sig.sig_type,
            data.signed_region(),
            data.sig_value(),
            public_key
        )
        .await,
        Ok(VerifyOutcome::Valid)
    )
}

/// Whether `cert` is signed by `public_key`.
async fn issued_by(cert: &Certificate, public_key: &[u8]) -> bool {
    let (Some(region), Some(value)) = (&cert.signed_region, &cert.sig_value) else {
        return false;
    };
    matches!(
        verify_by_sig_type(cert.sig_type, region, value, public_key).await,
        Ok(VerifyOutcome::Valid)
    )
}

/// Verify the answer `data` to the code's record name, in the order of §6.2, stopping at the
/// first failure:
///
/// 1. named exactly as asked;
/// 2. the content reads, and its context (a `PairHint`'s or a `PairGone`'s: both carry one) is
///    signed by an anchor of its own;
/// 3. that anchor's fingerprint is the code's (keyed under `S`, compared in constant time; all
///    32 octets for a self-certifying namespace), and the context is the code's namespace's;
/// 4. the CA certificate is named `/<ns>/CA/KEY/…`, valid now, issued by that anchor and not
///    revoked by the context;
/// 5. the record's signature verifies under the CA certificate;
/// 6. a `PairGone` is reported as the fact its reason states; a `PairHint`'s `U` is after
///    `now` (Unix seconds), and the code's first contact is a relay the context lists with its
///    key, or the CA device's own address the record's link hint names;
/// 7. this device is not already a member of the namespace, and holds no overlapping
///    namespace under another anchor.
pub async fn verify(
    code: &ShortCode,
    data: &Data,
    held: &Held,
    resolver: &dyn Resolver,
    now: u64,
) -> Result<Verified, Refused> {
    let ca_prefix = &code.device;
    let Some(namespace) = pairing_namespace(ca_prefix) else {
        return Err(damaged(1, "name", format!("{ca_prefix} is no CA prefix")));
    };
    // 1.
    let asked = hint_record_name(ca_prefix, &code.secret);
    if *data.name != asked {
        return Err(damaged(
            1,
            "name",
            format!("it is named {}, not {asked}", data.name),
        ));
    }
    // 2.
    let record = PairRecord::decode(data.content().cloned().unwrap_or_default())
        .map_err(|e| damaged(2, "parse", e))?;
    let (context_wire, ca_cert_wire) = match &record {
        PairRecord::Hint(hint) => (&hint.context, &hint.ca_cert),
        PairRecord::Gone(gone) => (&gone.context, &gone.ca_cert),
    };
    let context = Data::decode(context_wire.clone()).map_err(|e| damaged(2, "context", e))?;
    let (ctx, anchor) = SignedTrustContext::open_received(&context)
        .await
        .map_err(|e| damaged(2, "context", e))?;
    // 3.
    let anchor_fp = anchor_fingerprint(&anchor);
    let matches = match code.fingerprint.len() {
        ndn_pair_code::SHORT_FINGERPRINT_LEN => {
            ndn_pair_code::keyed_fingerprint_matches(&code.secret, &anchor_fp, &code.fingerprint)
        }
        _ => same(&code.fingerprint, &anchor_fp),
    };
    if !matches || *ctx.namespace() != namespace {
        return Err(refused(
            3,
            TrustRefusal::new(
                code::PAIR_ANCHOR_MISMATCH,
                format!(
                    "the device that answered does not hold the trusted prefix {namespace} the \
                     code names (its anchor is not the code's): a wrong code, or not the device \
                     that made it; make a new code on the CA's device and compare it"
                ),
            )
            .with("namespace", &namespace),
        ));
    }
    // 4.
    let ca_data = Data::decode(ca_cert_wire.clone()).map_err(|e| damaged(2, "parse", e))?;
    let ca_cert = Certificate::decode(&ca_data).map_err(|e| {
        not_certified(
            &ca_data.name,
            "name",
            format!("the record's CA certificate does not read: {e}"),
        )
    })?;
    let ca_key = key_name_of(&ca_cert.name);
    let ca_keys = ca_prefix.clone().append("KEY");
    if !(ca_key.has_prefix(&ca_keys) && ca_key.len() == ca_keys.len() + 1) {
        return Err(not_certified(
            &ca_cert.name,
            "name",
            format!(
                "the record's certificate {} is not a key of {ca_prefix}",
                ca_cert.name
            ),
        ));
    }
    if !ca_cert.is_valid_now() {
        return Err(not_certified(
            &ca_cert.name,
            "expired",
            format!(
                "the CA certificate {} is not valid now: the CA must be renewed on the root \
                 device",
                ca_cert.name
            ),
        ));
    }
    if !issued_by(&ca_cert, &anchor.public_key).await {
        return Err(not_certified(
            &ca_cert.name,
            "issuer",
            format!(
                "the CA certificate {} is not issued by the anchor of {namespace}",
                ca_cert.name
            ),
        ));
    }
    if ctx.is_revoked(&ca_cert.name) || ctx.is_revoked(&ca_key) {
        return Err(not_certified(
            &ca_cert.name,
            "revoked",
            format!(
                "the trust context of {namespace} revokes the CA certificate {}: the CA must be \
                 certified again on the root device",
                ca_cert.name
            ),
        ));
    }
    // 5.
    if !signed_by(data, &ca_cert.public_key).await {
        return Err(damaged(
            5,
            "signature",
            format!("the record is not signed by {}", ca_cert.name),
        ));
    }
    // 6.
    let hint = match &record {
        PairRecord::Hint(hint) => hint,
        PairRecord::Gone(gone) => return Err(refused(6, gone_refusal(gone.reason))),
    };
    let anchor = anchor_fp;
    if hint.until <= now {
        return Err(refused(
            6,
            TrustRefusal::new(
                code::PAIR_EXPIRED,
                format!(
                    "the pairing code expired at {} (Unix seconds): make a new code on the CA's \
                     device",
                    hint.until
                ),
            )
            .with("until", hint.until),
        ));
    }
    let contact = match &code.contact {
        Some(Contact::Address(addr)) => Some(*addr),
        _ => None,
    };
    let relay = match contact {
        Some(contact) => relay_for(&namespace, &ctx, hint, contact, resolver).await,
        None => None,
    };
    let Some(relay) = relay else {
        let contact = contact.map(|c| c.to_string()).unwrap_or_default();
        return Err(refused(
            6,
            TrustRefusal::new(
                code::PAIR_CONTACT_UNKNOWN,
                format!(
                    "the code's first contact {contact} is neither a relay the trust context of \
                     {namespace} lists with its key nor the CA device's own address: this device \
                     has nothing to dial by an expected key; make a new code on the CA's device"
                ),
            )
            .with("contact", contact)
            .with("namespace", &namespace),
        ));
    };
    // 7.
    if let Some((_, identity)) = held.members.iter().find(|(ns, _)| *ns == namespace) {
        return Err(refused(
            7,
            TrustRefusal::new(
                code::PAIR_ALREADY_MEMBER,
                format!("this device is already in {namespace}, as {identity}"),
            )
            .with("namespace", &namespace)
            .with("identity", identity),
        ));
    }
    let overlapping = |ns: &Name| ns.has_prefix(&namespace) || namespace.has_prefix(ns);
    for (ns, held_fp) in &held.contexts {
        let held_here = held
            .contexts
            .iter()
            .any(|(other, fp)| other == ns && *fp == anchor);
        if overlapping(ns) && !held_here {
            return Err(refused(
                7,
                TrustRefusal::new(
                    code::PAIR_NAMESPACE_CONFLICT,
                    format!(
                        "this device trusts {ns} under another anchor ({}) than the code's ({}): \
                         check which {namespace} this device follows",
                        hex(held_fp),
                        hex(&anchor)
                    ),
                )
                .with("namespace", ns)
                .with("held_fingerprint", hex(held_fp))
                .with("code_fingerprint", hex(&anchor)),
            ));
        }
    }
    Ok(Verified {
        namespace,
        ca_prefix: ca_prefix.clone(),
        anchor,
        context,
        ca_cert,
        hint: hint.clone(),
        relay,
    })
}

/// What a signed gone mark says.
fn gone_refusal(reason: PairGoneReason) -> TrustRefusal {
    match reason {
        PairGoneReason::Used => TrustRefusal::new(
            code::PAIR_USED,
            "the pairing code was used already: make a new code on the CA's device",
        ),
        PairGoneReason::Withdrawn => TrustRefusal::new(
            code::PAIR_WITHDRAWN,
            "the pairing code was withdrawn on the CA's device: make a new code there",
        ),
        PairGoneReason::Expired => TrustRefusal::new(
            code::PAIR_EXPIRED,
            "the pairing code expired: make a new code on the CA's device",
        ),
    }
}

/// The relay `contact` reaches, by the key the verified record vouches for: a relay the context
/// lists with its `RelayKey` and an endpoint that is (or resolves to) `contact`, in preference
/// order; else the CA device itself when the record's link hint names `contact`.
async fn relay_for(
    namespace: &Name,
    ctx: &SignedTrustContext,
    hint: &PairHint,
    contact: SocketAddr,
    resolver: &dyn Resolver,
) -> Option<RelayDial> {
    let mut relays: Vec<_> = ctx.relays().iter().collect();
    relays.sort_by_key(|r| r.preference);
    for relay in relays {
        let Some(key) = relay.key else { continue };
        for endpoint in &relay.endpoints {
            let reaches = match endpoint.parse::<SocketAddr>() {
                Ok(addr) => addr == contact,
                Err(_) => resolver
                    .resolve(endpoint)
                    .await
                    .is_ok_and(|addrs| addrs.contains(&contact)),
            };
            if reaches {
                return Some(RelayDial {
                    namespace: namespace.clone(),
                    device: Some(relay.device.clone()),
                    key,
                    addrs: vec![contact],
                });
            }
        }
    }
    let link = hint.link.as_ref()?;
    link.candidates
        .iter()
        .any(|c| c.addr == contact)
        .then(|| RelayDial {
            namespace: namespace.clone(),
            device: None,
            key: link.key,
            addrs: vec![contact],
        })
}

/// What [`join`] is asked. Its `Debug` prints the code redacted (a secret until it is used).
#[derive(Clone, Default)]
pub struct JoinRequest {
    /// The code as read off the CA's device.
    pub code: String,
    /// The device name to enrol as; absent: the one the record suggests.
    pub device: Option<String>,
}

impl std::fmt::Debug for JoinRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinRequest")
            .field("code", &"<secret>")
            .field("device", &self.device)
            .finish()
    }
}

/// What [`join`] ended with.
#[derive(Clone, Debug)]
pub enum Joined {
    /// The device holds a certificate of `identity`, its key installed.
    Enrolled {
        namespace: Name,
        identity: Name,
        key: Name,
        certificate: Name,
        /// The trust context adopted on the way (`None`: it was held).
        adopted: Option<AdoptedContextInfo>,
    },
    /// `cancel` ended the wait for the person's approval: the request stays recorded, and a
    /// host's status watch ([`crate::approval_wait::spawn_status_watch`]) finishes it.
    Pending(PendingEnrollInfo),
}

/// The request's token denial as the pairing refusal it is, else `refusal` as it is (a refusal
/// of a node's endpoints already carries its own code, from the CA's answer's parameters).
pub(super) fn as_pairing(refusal: TrustRefusal) -> TrustRefusal {
    let said = refusal.param("error").unwrap_or(&refusal.reason);
    match TokenDenial::of_reason(said) {
        Some(TokenDenial::Redeemed) => TrustRefusal::new(
            code::PAIR_USED,
            "the pairing code was used already: make a new code on the CA's device",
        ),
        Some(TokenDenial::Withdrawn) => TrustRefusal::new(
            code::PAIR_WITHDRAWN,
            "the pairing code was withdrawn on the CA's device: make a new code there",
        ),
        Some(TokenDenial::Expired) => TrustRefusal::new(
            code::PAIR_EXPIRED,
            "the pairing code expired: make a new code on the CA's device",
        ),
        _ => refusal,
    }
}

/// Fetch the record named `asked` over whatever routes it (the first contact), as long as
/// `asking` lasts: a relay just started says "no route" at once until the CA's device has
/// linked to it. `Err`: how many times it was asked for in vain.
pub async fn fetch_record(
    engine: &ForwarderEngine,
    asked: &Name,
    asking: &Asking,
) -> Result<Data, u32> {
    let cancel = CancellationToken::new();
    let _face = cancel.clone().drop_guard();
    let mut consumer = engine.app_consumer(cancel);
    let mut tries = 0;
    loop {
        tries += 1;
        let began = Instant::now();
        let interest = InterestBuilder::new(asked.clone())
            .must_be_fresh()
            .lifetime(HINT_TRY_LIFETIME);
        match consumer.fetch_with(interest).await {
            Ok(data) => return Ok(data),
            Err(_) if asking.again(began).await => {}
            Err(_) => return Err(tries),
        }
    }
}

/// What `dial` comes to, dialled again as long as `asking` lasts: the device there may refuse
/// links for a moment, or not listen yet.
async fn dialled<T, F: Future<Output = Result<T, String>>>(
    asking: &Asking,
    mut dial: impl FnMut() -> F,
) -> Result<T, String> {
    loop {
        let began = Instant::now();
        match dial().await {
            Err(_) if asking.again(began).await => {}
            done => return done,
        }
    }
}

fn name_of(s: &str) -> Result<Name, TrustRefusal> {
    s.parse().map_err(|e| {
        TrustRefusal::new(
            code::REQUESTS_UNREADABLE,
            format!("this node's request record names {s:?}, which is no name: {e}"),
        )
        .with("error", e)
    })
}

fn enrolled(info: EnrolledInfo, namespace: Name) -> Result<Joined, TrustRefusal> {
    Ok(Joined::Enrolled {
        namespace,
        identity: name_of(&info.identity)?,
        key: name_of(&info.key)?,
        certificate: name_of(&info.certificate)?,
        adopted: info.adopted_context,
    })
}

/// Pair this device by `request.code` (`docs/specs/pairing.md` §6.1): read the code, dial its
/// first contact, fetch and [`verify`] the CA's record, take the first contact down, dial the
/// relay by its expected key as an enrollment link, adopt the context with the verified
/// fingerprint, enrol per the record's mode (the code's token `K` redeemed once), then link to
/// the relay again with the new certificate.
///
/// Works into an empty PIB (no identity, no held context): `p` is the caller's engine and
/// stores, `vault` its keys. In `TokenThenApproval` mode `on_code` is called once with the
/// pending request (its `code` is the six-digit verification code the CA's device shows beside
/// it) and the join waits for the person's decision until `cancel` ([`Joined::Pending`]). One
/// join (or enrollment) at a time per namespace.
pub async fn join(
    p: &Participant,
    vault: &dyn KeyVault,
    links: &dyn PairLinks,
    resolver: &dyn Resolver,
    request: &JoinRequest,
    on_code: &(dyn Fn(&PendingEnrollInfo) + Send + Sync),
    cancel: &CancellationToken,
) -> Result<Joined, TrustRefusal> {
    let PairCode {
        code,
        namespace,
        contact,
    } = read_code(&request.code)?;
    let lock = p.enroll_lock(&namespace);
    let Ok(one_at_a_time) = lock.try_lock() else {
        return Err(TrustRefusal::new(
            code::ENROLL_BUSY,
            format!(
                "another enrollment in {namespace} is running on this node; wait for it to finish"
            ),
        )
        .with("namespace", &namespace));
    };
    let ca_prefix = code.device.clone();
    // One time of asking for all that follows until the CA answered.
    let asking = Asking::default();

    // 2–4: the first contact, the record, its checks.
    let first = dialled(&asking, || {
        links.dial_first(&ca_prefix, contact, FIRST_CONTACT_WITHIN)
    });
    let first = first.await.map_err(|e| {
        TrustRefusal::new(
            code::PAIR_UNREACHABLE,
            format!(
                "the first contact {contact} did not answer ({e}): is the CA's device on and \
                 online? Try again"
            ),
        )
        .with("contact", contact)
        .with("error", e)
    })?;
    let asked = hint_record_name(&ca_prefix, &code.secret);
    let verified = match fetch_record(p.engine(), &asked, &asking).await {
        Err(tries) => Err(TrustRefusal::new(
            code::PAIR_UNREACHABLE,
            format!(
                "no pairing record came from {contact} after {tries} tries: is the CA's \
                 device on and online? Try again"
            ),
        )
        .with("contact", contact)
        .with("tries", tries)),
        Ok(data) => verify(
            &code,
            &data,
            &Held::of(p, vault),
            resolver,
            crate::now_secs(),
        )
        .await
        .map_err(|r| r.refusal),
    };
    // The first contact proved nothing: it goes whatever the record said.
    links.undial_first(&ca_prefix, first);
    let verified = verified?;

    let role = verified.hint.role.role();
    let device = request
        .device
        .clone()
        .or_else(|| {
            verified
                .hint
                .device
                .as_ref()
                .and_then(|d| std::str::from_utf8(&d.value).ok().map(str::to_owned))
        })
        .unwrap_or_default();
    let identity = namespace.clone().append(role.as_str()).append(&device);
    if parse_device_identity(&namespace, &identity).is_none_or(|d| d.role != role) {
        return Err(TrustRefusal::new(
            code::DEVICE_NAME_INVALID,
            format!(
                "{device:?} is no device name (letters, digits, '-', '_', '.'): name the device \
                 to pair"
            ),
        )
        .with("device", device));
    }
    // A node says where it takes links, signed with its request key: never a wildcard, which no
    // other device can dial. Refused before anything is adopted, dialled or asked.
    let endpoints = if role == Role::Node {
        links.endpoints()
    } else {
        Vec::new()
    };
    if !endpoints.is_empty()
        && let Err(why) = ndn_cert::node_endpoints::check(&endpoints)
    {
        let listed = endpoints
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(TrustRefusal::new(
            code::PAIR_ENDPOINT_INVALID,
            format!("this node's links take links at {listed}, which it cannot advertise: {why}"),
        )
        .with("endpoints", listed)
        .with("error", why));
    }

    // 6: adopt the verified context, then 7: the relay, by the key the verified record vouches
    // for. Holding the namespace when it is dialled, this device identifies the relay on the
    // link it makes, which is then not made again (taking its route down) mid-enrolment.
    let Verified {
        anchor,
        context,
        ca_cert,
        hint,
        relay,
        ..
    } = verified;
    let adopted_context = adopt(p, &namespace, anchor, context, &hint.lineage).await?;
    let linked = dialled(&asking, || links.dial_enrollment(&relay, RELAY_WITHIN));
    linked.await.map_err(|e| {
        TrustRefusal::new(
            code::PAIR_UNREACHABLE,
            format!(
                "the relay at {contact} did not link by the key its trusted prefix lists ({e}): \
                 try again"
            ),
        )
        .with("contact", contact)
        .with("error", e)
    })?;
    let Some(link_fingerprint) = links.link_fingerprint() else {
        links.undial_enrollment(&relay);
        return Err(TrustRefusal::new(
            code::PAIR_UNREACHABLE,
            "this device's links have no key yet, so the CA's device could not tell its \
             enrolment link from a stranger's: try again once this device's links are up",
        )
        .with("contact", contact));
    };
    let enrolled = enrol(
        p,
        vault,
        Granted {
            namespace,
            anchor,
            ca_cert,
            hint,
            link_fingerprint,
            endpoints,
        },
        adopted_context,
        identity,
        one_at_a_time,
        &code.secret,
        on_code,
        cancel,
        &asking,
    )
    .await;
    match &enrolled {
        Ok(Joined::Enrolled { .. }) => links.relink(&relay),
        Ok(Joined::Pending(_)) => {}
        Err(_) => links.undial_enrollment(&relay),
    }
    enrolled
}

/// Step 6 of §6.1: adopt `context`, the verified context of `namespace` whose anchor's
/// fingerprint is `anchor`, unless the namespace is held already (`None` then), with no
/// network: R11's path for what an introduction presents ([`crate::keep::adopt_introduced`]).
/// A self-certifying namespace is checked against its name by `lineage`, the record's
/// shortest lineage, and marked offline durably until its first fetch by name confirms every
/// version taken or finds a fork ([`crate::refresh`]); any other is adopted from `context`
/// alone. Nothing routes `/<ns>` yet: the enrolment link is dialled after.
async fn adopt(
    p: &Participant,
    namespace: &Name,
    anchor: [u8; 32],
    context: Data,
    lineage: &[bytes::Bytes],
) -> Result<Option<AdoptedContextInfo>, TrustRefusal> {
    if p.held_context(namespace).is_some() {
        return Ok(None);
    }
    crate::keep::adopt_introduced(
        p,
        &AnchorLink {
            namespace: namespace.clone(),
            expected_fingerprint: anchor,
            min_version: None,
            context_data: Some(context),
        },
        lineage,
    )
    .await
    .map(Some)
}

/// What a verified record grants the enrolment: the namespace, its anchor's fingerprint, the
/// CA's certificate and the hint; and the key this device's enrolment link proves, which the
/// request names so the CA's device binds that link to it.
struct Granted {
    namespace: Name,
    anchor: [u8; 32],
    ca_cert: Certificate,
    hint: PairHint,
    link_fingerprint: [u8; 32],
    /// Where this device takes links, when it joins as a node ([`PairLinks::endpoints`],
    /// checked); empty for any other role.
    endpoints: Vec<SocketAddr>,
}

/// Step 8 of §6.1: enrol `identity` as the record's mode says, letting `one_at_a_time` go once a
/// request for approval is recorded.
#[allow(clippy::too_many_arguments)]
async fn enrol(
    p: &Participant,
    vault: &dyn KeyVault,
    granted: Granted,
    adopted_context: Option<AdoptedContextInfo>,
    identity: Name,
    one_at_a_time: tokio::sync::MutexGuard<'_, ()>,
    secret: &[u8; ndn_pair_code::SECRET_LEN],
    on_code: &(dyn Fn(&PendingEnrollInfo) + Send + Sync),
    cancel: &CancellationToken,
    asking: &Asking,
) -> Result<Joined, TrustRefusal> {
    let Granted {
        namespace,
        anchor,
        ca_cert,
        hint,
        link_fingerprint,
        endpoints,
    } = granted;
    // The CA's certificate, verified under the anchor: its answers validate without a fetch.
    if let Some(mgr) = p.engine().security() {
        mgr.cert_cache().insert(ca_cert);
    }
    let ca = p
        .held_context(&namespace)
        .map(|ctx| ndn_cert::approval::ca_prefix_of(&ctx))
        .unwrap_or_else(|| namespace.clone());
    let hint = &hint;
    let role = hint.role;
    let token = enrolment_token(secret, role, hint.until);
    let previous_identity = vault
        .default_identity()
        .map_err(|e| TrustRefusal::new(code::KEYS_UNREADABLE, e.clone()).with("error", e))?;
    let enrolling = Enrolling {
        namespace: namespace.clone(),
        identity: identity.clone(),
        previous_identity,
        adopted_context: adopted_context.clone(),
        context_check: None,
    };
    let outcome = match hint.mode {
        PairMode::Token => {
            let invite = InviteLink {
                ca_prefix: ca,
                namespace: namespace.clone(),
                role: role.role(),
                identity_prefix: namespace.clone().append(role.role().as_str()),
                token,
                expected_fingerprint: Some(anchor),
                expires_at_secs: Some(hint.until),
                device_hint: None,
            };
            enroll_by_invite(p, vault, &invite, enrolling, asking).await
        }
        PairMode::TokenThenApproval => {
            ask_for_approval(
                p,
                vault,
                &ca,
                role.role(),
                Some(token),
                Some(PairJoin {
                    link_fingerprint,
                    endpoints,
                }),
                enrolling,
                asking,
            )
            .await
        }
    }
    .map_err(as_pairing)?;
    let pending = match outcome {
        EnrollOutcome::Enrolled(info) => return enrolled(info, namespace),
        EnrollOutcome::Pending(pending) => pending,
    };
    // The request is recorded: the wait finishes it under the same lock another enrollment's
    // install takes, so it is let go first.
    drop(one_at_a_time);
    on_code(&pending);
    match wait_for_decision(p, vault, &pending.key, None, cancel).await {
        Waited::Ended(request) => match request.state {
            OutgoingState::Issued { certificate } => Ok(Joined::Enrolled {
                namespace,
                identity: name_of(&request.identity)?,
                key: name_of(&request.key_name)?,
                certificate: name_of(&certificate)?,
                adopted: adopted_context,
            }),
            OutgoingState::Denied { reason } => {
                Err(TrustRefusal::new(code::REQUEST_DENIED, reason.text.clone())
                    .with("request", &request.request_id)
                    .with("error", reason.text))
            }
            OutgoingState::Expired { reason } => Err(TrustRefusal::new(
                code::REQUEST_EXPIRED,
                reason.text.clone(),
            )
            .with("request", &request.request_id)
            .with("error", reason.text)),
            OutgoingState::Failed { reason } => Err(as_pairing(
                TrustRefusal::new(code::CA_REFUSED, reason.text.clone())
                    .with("request", &request.request_id)
                    .with("error", reason.text),
            )),
            OutgoingState::Pending => Ok(Joined::Pending(pending_info(&request, adopted_context))),
        },
        Waited::Pending { request, .. } => {
            Ok(Joined::Pending(pending_info(&request, adopted_context)))
        }
        Waited::NotRecorded => Err(TrustRefusal::new(
            code::REQUESTS_UNREADABLE,
            format!("the request for {} is no longer recorded", pending.key),
        )
        .with("key", &pending.key)),
        Waited::Unreadable(e) => Err(TrustRefusal::new(
            code::REQUESTS_UNREADABLE,
            format!("cannot read this node's request records: {e}"),
        )
        .with("error", e)),
    }
}
