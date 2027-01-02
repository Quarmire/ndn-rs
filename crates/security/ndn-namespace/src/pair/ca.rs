//! The CA side of pairing (SHAPES-R2R3 §2.2–§2.7): making a code, answering `<ca>/32=hint/<T>`
//! and bounding what codes let in. Open codes are listed and withdrawn as the invites they are
//! (`ca/invite-list`, `ca/invite-withdraw`, marked by their `pairing`).
//!
//! - [`Pairing::make`] draws the code's secret `S`, picks the first contact (§2.6), records an
//!   ordinary invite holding the hash of the enrolment token `K` with the hint token `T`, the
//!   expiry `U`, the mode and the suggested device ([`ndn_cert::InvitePairing`]), returns the
//!   code's text once and forgets `S`. A read of the CA's store yields neither the code nor `K`.
//! - The mode is what the namespace's newest trust context dictates (policy in data, §7 Q1):
//!   every pairing is confirmed at the CA's device, so a context that does not put the role in
//!   its approval roles with an invite required makes no code (`pair-needs-confirmation`).
//! - [`Pairing::answer`] answers a known `T` with the CA-signed [`PairHint`] while the code is
//!   open, and a [`PairGone`] once it is used, withdrawn or past `U` (judged from the stored `U`,
//!   the value the record and the token carry, against the clock now; no timer ends a code). An
//!   unknown `T` is answered nothing. The hint carries the namespace's newest context the
//!   device holds when it answers, read from its context store (signed durable data): a
//!   version that revokes the CA's certificate after the code was made is what the joiner
//!   judges, and its check 4 refuses (`pair-ca-not-certified`). With no stored context
//!   readable, nothing is answered.
//! - Limits against load, not guessing: at most [`PairingPolicy::open_max`] open codes, at most
//!   [`PairingPolicy::new_per_minute`] requests presenting a code's token per minute across the
//!   CA, and at most [`PairingPolicy::sessions_per_code`] requesting keys per code (`pair-busy`).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ndn_cert::approval::{ApprovalRecord, Decision, IssueClaim};
use ndn_cert::asked_again::AskedAgain;
use ndn_cert::challenge::{ChallengeOutcome, ChallengeState};
use ndn_cert::protocol::CertRequest;
use ndn_cert::roles::token_expired;
use ndn_cert::{
    ApprovalPolicy, ApprovalState, ApprovalStore, AttestationSet, CaInvites, CertError,
    ChallengeHandler, InviteEntry, InvitePairing, InviteState, Role,
};
use ndn_packet::{Name, NameComponent};
use ndn_pair_code::{Contact, HintKind, LinkHint, SECRET_LEN, ShortCode};
use ndn_security::{SignedTrustContext, Signer};
use parking_lot::Mutex;
use zeroize::Zeroizing;

use super::wire::{
    PairGone, PairGoneReason, PairHint, PairMode, PairRecord, PairRole, sign_record,
};
use super::{
    DEFAULT_TTL, TTL_MAX, TTL_MIN, code_fingerprint, enrolment_token, hint_token, pairing_code,
};
use crate::ca_host::newest_context;
use crate::{ContextStore, TrustRefusal, code};

/// How long a signed record is reused for the same answer (as ndn-invite keeps its hint).
const HINT_CACHE: Duration = Duration::from_secs(5);

/// The window [`PairingPolicy::new_per_minute`] counts in.
const MINUTE: Duration = Duration::from_secs(60);

/// What the CA's pairing allows (SHAPES-R2R3 §2.2, §2.6, §3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingPolicy {
    /// How long a code lives unless its maker asks otherwise; within
    /// [`TTL_MIN`]..=[`TTL_MAX`].
    pub ttl: Duration,
    /// The most codes open at once.
    pub open_max: usize,
    /// The most requests presenting a code's token per minute, across all codes.
    pub new_per_minute: usize,
    /// The most requesting keys one code is tried with.
    pub sessions_per_code: usize,
    /// The most characters a code's text may have. The device name and a
    /// self-certifying person's fingerprint are the same in every code of a
    /// device: a bound near a usual code's length denies some people every code.
    pub short_width: usize,
    /// Within what time of a person's yes the device that came with a code, or
    /// another invite, fetches its certificate: after that it needs a new one.
    /// `None`: as long as the CA keeps any decision
    /// ([`approval_request_ttl`](crate::ca_host::CaHostConfig::approval_request_ttl)).
    pub approval_life: Option<Duration>,
}

impl Default for PairingPolicy {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_TTL,
            open_max: 4,
            new_per_minute: 30,
            sessions_per_code: 3,
            short_width: 1024,
            approval_life: None,
        }
    }
}

impl PairingPolicy {
    /// Refuses a lifetime outside [`TTL_MIN`]..=[`TTL_MAX`] and a bound of 0
    /// (`ca-config-invalid`, `key` = `pairing.<field>`).
    pub fn check(&self) -> Result<(), TrustRefusal> {
        let invalid = |key: &str, error: String| {
            TrustRefusal::new(
                code::CA_CONFIG_INVALID,
                format!("[ca] pairing {key}: {error}"),
            )
            .with("key", format!("pairing.{key}"))
            .with("error", error)
        };
        if !(TTL_MIN..=TTL_MAX).contains(&self.ttl) {
            return Err(invalid(
                "ttl",
                format!(
                    "a code lives 1 to 60 minutes, not {} seconds",
                    self.ttl.as_secs()
                ),
            ));
        }
        for (key, value) in [
            ("open_max", self.open_max),
            ("new_per_minute", self.new_per_minute),
            ("sessions_per_code", self.sessions_per_code),
            ("short_width", self.short_width),
        ] {
            if value == 0 {
                return Err(invalid(key, "must be above 0".into()));
            }
        }
        if self.approval_life.is_some_and(|life| life.as_secs() == 0) {
            return Err(invalid("approval_life", "must be a second or more".into()));
        }
        Ok(())
    }
}

/// What [`Resolver::resolve`] returns.
pub type ResolveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, String>> + Send + 'a>>;

/// Resolves a relay endpoint `host:port` that is not an address when a code is made (§7 Q3).
pub trait Resolver: Send + Sync {
    fn resolve<'a>(&'a self, endpoint: &'a str) -> ResolveFuture<'a>;
}

/// The system's resolver.
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(&'a self, endpoint: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            tokio::net::lookup_host(endpoint)
                .await
                .map(Iterator::collect)
                .map_err(|e| e.to_string())
        })
    }
}

/// What [`Pairing::make`] is asked for.
#[derive(Clone, Debug, Default)]
pub struct PairRequest {
    /// `member`, `guest` or `node` (a node only where the context confirms node, like every
    /// code); admin is never paired by code.
    pub role: Option<Role>,
    /// The device name to suggest (`phone`).
    pub device: Option<String>,
    /// The code's life; absent: [`PairingPolicy::ttl`].
    pub ttl: Option<Duration>,
    /// Who asked (the local operator), as invites record it.
    pub created_by: String,
    /// This device's own link hint (its key and candidates): carried in the record for a later
    /// direct path, and a first contact when no relay is advertised.
    pub own: Option<LinkHint>,
}

/// A code just made: the only time its text exists. Its `Debug` prints the code redacted.
#[derive(Clone)]
pub struct MadeCode {
    /// The invite's id (to list and withdraw it).
    pub id: String,
    /// The code: `/<ns>/CA <contact> <20 or 36 words>`. A QR code carries this same text.
    pub code: String,
    /// The first contact the code carries.
    pub contact: SocketAddr,
    /// The code's expiry `U`, Unix seconds.
    pub until: u64,
    /// The role it enrols.
    pub role: Role,
    /// What the joiner runs (always the context's; today [`PairMode::TokenThenApproval`]).
    pub mode: PairMode,
    /// The name of the CA's record for the code.
    pub hint_name: Name,
    /// The recorded invite, as listed.
    pub entry: InviteEntry,
    /// What the person should know (`pair-lan-only`); never a refusal.
    pub warnings: Vec<TrustRefusal>,
}

impl std::fmt::Debug for MadeCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MadeCode")
            .field("id", &self.id)
            .field("code", &"<secret>")
            .field("contact", &self.contact)
            .field("until", &self.until)
            .field("role", &self.role)
            .field("mode", &self.mode)
            .field("hint_name", &self.hint_name)
            .field("entry", &self.entry)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// How long past its offer's end a server that was let in may take to get its certificate.
const CERTIFIED_WITHIN: Duration = Duration::from_secs(15);

/// A pure-NDN pairing code with no IP first contact ([`Pairing::make_local`]): works over
/// L2 Ethernet, Wi-Fi Aware, `ndn-radio` MANETs, or any mounted NDN face. Its `Debug` prints the
/// code redacted.
#[derive(Clone)]
pub struct LocalCode {
    /// The invite's id (to list and withdraw it).
    pub id: String,
    /// The code: `/<ns>/CA <20 or 36 words>` (no IP address).
    pub code: String,
    /// The code's expiry `U`, Unix seconds.
    pub until: u64,
    /// The role it enrols.
    pub role: Role,
    /// What the joiner runs (today [`PairMode::TokenThenApproval`]).
    pub mode: PairMode,
    /// The name of the CA's record for the code.
    pub hint_name: Name,
    /// The recorded invite, as listed.
    pub entry: InviteEntry,
}

impl std::fmt::Debug for LocalCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCode")
            .field("id", &self.id)
            .field("code", &"<secret>")
            .field("until", &self.until)
            .field("role", &self.role)
            .field("mode", &self.mode)
            .field("hint_name", &self.hint_name)
            .field("entry", &self.entry)
            .finish()
    }
}

/// A code given to a server over the link both proved its code on ([`Pairing::offer`]). Its
/// `Debug` prints the code redacted.
#[derive(Clone)]
pub struct HubOffer {
    /// The invite's id.
    pub id: String,
    /// What the server is told: the code, for [`join_offered`](super::join::join_offered).
    pub code: String,
    /// Its expiry, Unix seconds.
    pub until: u64,
    /// The node it enrols, `/<ns>/node/<device>`.
    pub identity: Name,
    /// The fingerprint of the server's link key.
    server: [u8; 32],
}

impl std::fmt::Debug for HubOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubOffer")
            .field("id", &self.id)
            .field("code", &"<secret>")
            .field("until", &self.until)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// A code between [`Pairing::begin`] and [`Pairing::record`]: nothing of it is kept yet.
struct Making<'a> {
    ca: &'a CaSide,
    ctx: SignedTrustContext,
    role: Role,
    pair_role: PairRole,
    mode: PairMode,
    ttl: Duration,
    secret: Zeroizing<[u8; SECRET_LEN]>,
    /// One at a time, so the bound on open codes holds.
    _alone: tokio::sync::MutexGuard<'a, ()>,
}

/// What a request a pairing code made lets its requester's enrolment link reach at the CA's
/// device once the code itself ended ([`Pairing::code_requests_for`]): its status, and unless
/// it was denied the NDNCERT exchange its polls run and its own key's names ([`CodePoll`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeRequest {
    /// `<ns>/CA/STATUS/<request id>`: the held status Interest that tells the outcome.
    pub status: Name,
    /// What its polls and its certificate fetch reach: `None` once it is denied (its status
    /// alone tells the joiner; nothing is issued).
    pub poll: Option<CodePoll>,
}

/// The names a pending or approved code request's polls and certificate fetch use.
///
/// Every poll of a request (the one that opens it, each resume, the issuing one) is a fresh
/// NEW then CHALLENGE, under an NDNCERT request id the CA draws at that NEW: no name fixed by
/// the approval record covers a later round, so the exchange is named by its two prefixes. What
/// it lets through is judged by the CA: a NEW opens a request only with a live code's token,
/// an approval for its key, or for a role the CA's policy takes uninvited requests for
/// (`docs/specs/pairing.md` §9), and a resume names its own request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodePoll {
    /// `<ns>/CA/NEW`: where each poll of the request starts.
    pub new: Name,
    /// `<ns>/CA/CHALLENGE`: the prefix every CHALLENGE round of those polls is under
    /// (`<ns>/CA/CHALLENGE/<NDNCERT request id>`).
    pub challenge: Name,
    /// The key the request asks to have certified, `/<ns>/<role>/<device>/KEY/<id>`: its
    /// issued certificate's names are under it (fetched with a hint toward `/<ns>/CA`).
    pub key: Name,
}

/// What the CA signs pairing records with.
pub(crate) struct CaSide {
    pub(crate) namespace: Name,
    /// `/<ns>/CA`: the code's device slot.
    pub(crate) ca_prefix: Name,
    pub(crate) anchor: [u8; 32],
    pub(crate) ca_cert: Bytes,
    pub(crate) signer: Arc<dyn Signer>,
}

/// The requests codes let in, for `pair-busy`.
#[derive(Default)]
struct Limits {
    recent: VecDeque<Instant>,
    /// The keys that requested by each open code; a code that ended is forgotten.
    keys: HashMap<String, HashSet<String>>,
}

impl Limits {
    /// Count a request presenting a pairing token for `key`: against the CA's per-minute bound
    /// always, and against `code_id`'s per-code bound when the token is that open code's.
    /// `is_open` says whether a code is still open; the sets of those that ended are dropped.
    fn admit(
        &mut self,
        policy: &PairingPolicy,
        code_id: Option<&str>,
        key: &str,
        now: Instant,
        is_open: impl Fn(&str) -> bool,
    ) -> Result<(), TrustRefusal> {
        self.keys.retain(|id, _| is_open(id));
        while self
            .recent
            .front()
            .is_some_and(|at| now.duration_since(*at) >= MINUTE)
        {
            self.recent.pop_front();
        }
        if self.recent.len() >= policy.new_per_minute {
            let oldest = self.recent.front().copied().unwrap_or(now);
            let after = MINUTE.saturating_sub(now.duration_since(oldest)).as_secs() + 1;
            return Err(TrustRefusal::new(
                code::PAIR_BUSY,
                format!(
                    "the CA takes at most {} requests by pairing code a minute: try again in \
                     {after} seconds",
                    policy.new_per_minute
                ),
            )
            .with("limit", "per-minute")
            .with("max", policy.new_per_minute)
            .with("retry_after_secs", after));
        }
        if let Some(code_id) = code_id {
            let keys = self.keys.entry(code_id.to_owned()).or_default();
            if !keys.contains(key) && keys.len() >= policy.sessions_per_code {
                return Err(TrustRefusal::new(
                    code::PAIR_BUSY,
                    format!(
                        "this code was tried by {} devices already: make a new code on the CA's \
                         device, or try again from the device that tried first",
                        policy.sessions_per_code
                    ),
                )
                .with("limit", "per-code")
                .with("max", policy.sessions_per_code));
            }
            keys.insert(key.to_owned());
        }
        self.recent.push_back(now);
        Ok(())
    }
}

struct Inner {
    policy: PairingPolicy,
    invites: CaInvites,
    ca: Option<CaSide>,
    /// Where the namespace's trust contexts are kept: [`Pairing::make`] and every answer read
    /// its newest version there.
    contexts: Arc<dyn ContextStore>,
    /// Every code the CA holds (open, and ended ones still listed), by hint token: its invite
    /// id. An answer for a `T` not here reads nothing.
    codes: Mutex<HashMap<String, String>>,
    /// The codes that may still be open, by invite id: their `U`. One that is found ended
    /// leaves.
    open: Mutex<HashMap<String, u64>>,
    /// The approval requests, once the CA holds them ([`Pairing::hold_approvals`]): which keys
    /// have a pending request made from a code.
    approvals: std::sync::OnceLock<ApprovalStore>,
    /// Held alike ([`Pairing::hold_asked_again`]).
    asked_again: std::sync::OnceLock<Arc<AskedAgain>>,
    /// The shortest lineage last given, by the newest context's Data it reaches: a record is
    /// answered with it until the namespace moves on.
    lineage: Mutex<Option<(Bytes, Vec<Bytes>)>>,
    limits: Mutex<Limits>,
    /// One make at a time, so the open-code bound holds.
    making: tokio::sync::Mutex<()>,
    /// Signed answers by hint token: when, which record, the Data.
    served: Mutex<HashMap<String, (Instant, PairRecord, Bytes)>>,
}

/// A CA's pairing codes ([`crate::ca_host::CaHost::pairing`]). Cloning shares it.
#[derive(Clone)]
pub struct Pairing {
    inner: Arc<Inner>,
}

/// Whether the code `entry` is still kept at `now`: outstanding and not past `U`, or ended (its
/// `U`, or when it was used or withdrawn) within the retention of ended invites
/// ([`ENDED_INVITE_RETENTION_SECS`](ndn_cert::invites::ENDED_INVITE_RETENTION_SECS)): its record
/// name is listed and its record answered for exactly as long.
fn kept_at(entry: &InviteEntry, now: u64) -> bool {
    let ended = entry.info.ended_secs.or(entry.info.expires_secs);
    ended.is_none_or(|at| now <= at.saturating_add(ndn_cert::invites::ENDED_INVITE_RETENTION_SECS))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The octets lowercase hex `s` spells; `None` when it spells none.
fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Pairing {
    pub(crate) fn new(
        policy: PairingPolicy,
        invites: CaInvites,
        ca: Option<CaSide>,
        contexts: Arc<dyn ContextStore>,
    ) -> Self {
        let (mut codes, mut open) = (HashMap::new(), HashMap::new());
        for entry in invites.list() {
            let Some(pairing) = &entry.info.pairing else {
                continue;
            };
            codes.insert(pairing.hint.clone(), entry.id.clone());
            if let (InviteState::Outstanding, Some(until)) =
                (entry.info.state, entry.info.expires_secs)
            {
                open.insert(entry.id.clone(), until);
            }
        }
        Self {
            inner: Arc::new(Inner {
                policy,
                invites,
                ca,
                contexts,
                codes: Mutex::new(codes),
                open: Mutex::new(open),
                approvals: std::sync::OnceLock::new(),
                asked_again: std::sync::OnceLock::new(),
                lineage: Mutex::default(),
                limits: Mutex::default(),
                making: tokio::sync::Mutex::new(()),
                served: Mutex::default(),
            }),
        }
    }

    /// The policy it runs with.
    pub fn policy(&self) -> &PairingPolicy {
        &self.inner.policy
    }

    /// The prefix the CA's records are under: `<ns>/CA/32=hint`; `None` on a demo CA.
    pub fn hint_prefix(&self) -> Option<Name> {
        self.inner
            .ca
            .as_ref()
            .map(|ca| ndn_pair_code::hint_prefix(&ca.ca_prefix))
    }

    /// [`hint_prefix`](Self::hint_prefix) while a code is open (neither used, withdrawn nor
    /// past its `U`), else `None`: what keeps this device's first-contact admission open for a
    /// code made on its own network (`docs/specs/pairing.md` §5, ndn-link §8.6). Asked per
    /// packet on an introduction link: it looks only at the codes that may still be open.
    pub fn open_hint_prefix(&self) -> Option<Name> {
        let now = now_secs();
        let mut open = self.inner.open.lock();
        open.retain(|id, until| !token_expired(*until, now) && self.is_open(id, now));
        let any = !open.is_empty();
        drop(open);
        any.then(|| self.hint_prefix()).flatten()
    }

    /// Whether a code of `namespace` — this CA's own namespace, compared for equality, never a
    /// prefix — is open now (the codes [`open_hint_prefix`](Self::open_hint_prefix) looks at):
    /// what admits an enrolment link to this CA's device on a code's strength (ndn-link §8.1).
    pub fn code_open_for(&self, namespace: &Name) -> bool {
        self.is_of(namespace) && self.open_hint_prefix().is_some()
    }

    /// Whether a recovery of `namespace` made here lets its devices ask to be let in again now
    /// ([`ndn_cert::asked_again`]): an enrolment link to this CA's device is admitted for that
    /// too, and a request then keeps the link of its own key.
    pub fn asks_again_for(&self, namespace: &Name) -> bool {
        self.is_of(namespace)
            && (self.inner.asked_again.get()).is_some_and(|a| a.open_until().is_some())
    }

    fn is_of(&self, namespace: &Name) -> bool {
        (self.inner.ca.as_ref()).is_some_and(|ca| ca.namespace == *namespace)
    }

    /// Whether `name` is exactly the record name `<ns>/CA/32=hint/<T>` of a code the CA still
    /// lists, open or ended (used, withdrawn, expired), within the invite store's retention of
    /// ended invites ([`ENDED_INVITE_RETENTION_SECS`](ndn_cert::invites::ENDED_INVITE_RETENTION_SECS)),
    /// judged now: the only names a first contact to this device may ask (`docs/specs/pairing.md`
    /// §5, ndn-link §8.6), so the signed record saying a code ended reaches the joiner. `T`
    /// derives one-way from the code's secret: only who holds the code can name its record.
    pub fn lists_hint(&self, name: &Name) -> bool {
        self.lists_hint_at(name, now_secs())
    }

    pub(crate) fn lists_hint_at(&self, name: &Name, now: u64) -> bool {
        let Some(ca) = self.inner.ca.as_ref() else {
            return false;
        };
        let Some((device, t)) = ndn_pair_code::parse_hint_name(name) else {
            return false;
        };
        if device != ca.ca_prefix || ndn_pair_code::hint_name(&ca.ca_prefix, &t) != *name {
            return false;
        }
        let id = self.inner.codes.lock().get(&hex(&t)).cloned();
        id.is_some_and(|id| self.listed(&id, now))
    }

    /// Whether any code is listed now ([`lists_hint`](Self::lists_hint)): whether the
    /// first-contact surface for listed codes is open at all.
    pub fn any_listed(&self) -> bool {
        self.any_listed_at(now_secs())
    }

    pub(crate) fn any_listed_at(&self, now: u64) -> bool {
        if self.inner.ca.is_none() {
            return false;
        }
        let ids: Vec<String> = self.inner.codes.lock().values().cloned().collect();
        ids.iter().any(|id| self.listed(id, now))
    }

    /// Whether the code `id` is listed at `now` ([`kept_at`]).
    fn listed(&self, id: &str, now: u64) -> bool {
        self.inner
            .invites
            .tokens()
            .find(|r| r.id == id)
            .is_some_and(|e| kept_at(&e, now))
    }

    /// Hold the CA's approval requests, so [`code_requests_for`](Self::code_requests_for) reads
    /// them. Set once, when the CA is assembled.
    pub(crate) fn hold_approvals(&self, approvals: ApprovalStore) {
        let _ = self.inner.approvals.set(approvals);
    }

    /// Hold what lets devices ask again after a recovery, whose links
    /// [`asks_again_for`](Self::asks_again_for) admits. Set once, as the approvals.
    pub(crate) fn hold_asked_again(&self, asked_again: Arc<AskedAgain>) {
        let _ = self.inner.asked_again.set(asked_again);
    }

    /// Every request a pairing code made at this CA whose requester's enrolment link proves the
    /// key of fingerprint `link_fingerprint` — the fingerprint the requester sent in its
    /// CHALLENGE and the CA recorded, never the request's own key — for `namespace`, this CA's
    /// own (compared for equality): while it is pending (until the code's `U`) or decided and
    /// the CA still keeps the decision for it to learn (by the approval store's clock). What
    /// keeps that link admitted after the code ended, to exactly the names they name (ndn-link
    /// §8.1): a device that paired again holds several, and the link carries what any allows.
    /// Empty with no approval requests held.
    pub fn code_requests_for(
        &self,
        namespace: &Name,
        link_fingerprint: &[u8; 32],
    ) -> Vec<CodeRequest> {
        let Some(ca) = self.inner.ca.as_ref() else {
            return Vec::new();
        };
        if ca.namespace != *namespace {
            return Vec::new();
        }
        let Some(approvals) = self.inner.approvals.get() else {
            return Vec::new();
        };
        let ca = namespace.clone().append("CA");
        approvals
            .code_requests_by_link(link_fingerprint)
            .into_iter()
            .map(|record| CodeRequest {
                status: ndn_cert::approval::status_name(namespace, &record.request_id),
                poll: match record.state {
                    ApprovalState::Denied { .. } => None,
                    _ => record.key_name.parse().ok().map(|key| CodePoll {
                        new: ca.clone().append("NEW"),
                        challenge: ca.clone().append("CHALLENGE"),
                        key,
                    }),
                },
            })
            .collect()
    }

    fn ca(&self) -> Result<&CaSide, TrustRefusal> {
        self.inner.ca.as_ref().ok_or_else(|| {
            let prefix = self.inner.invites.issuer().ca_prefix.clone();
            TrustRefusal::new(
                code::PAIR_NO_NAMESPACE,
                format!(
                    "the CA {prefix} is not a namespace's CA (its key is not /<ns>/CA certified \
                     by the namespace's root), so it makes no pairing codes"
                ),
            )
            .with("prefix", prefix)
        })
    }

    /// Make a code: see the [module docs](self). Reads the namespace's newest trust context in
    /// the CA's context store (the mode, the relays); resolves a relay endpoint that is a DNS
    /// name with `resolver`.
    ///
    /// Refusals: `pair-no-namespace`, `ca-needs-trust-contexts`, `ca-store-unreadable`,
    /// `invite-role-needs-approval` (admin), `invite-role-unknown`,
    /// `pair-needs-confirmation`, `invite-expiry-invalid`, `invite-device-invalid`,
    /// `pair-too-many-open`, `pair-no-contact`, `invite-not-recorded`, `invite-not-made`.
    pub async fn make(
        &self,
        request: &PairRequest,
        resolver: &dyn Resolver,
    ) -> Result<MadeCode, TrustRefusal> {
        let making = self.begin(request).await?;
        let (own, secret) = (request.own.as_ref(), &making.secret);
        let reached = self
            .contact(making.ca, &making.ctx, own, secret, resolver)
            .await?;
        let (contact, code, warnings) = reached;
        let (role, mode) = (making.role, making.mode);
        let (entry, until, hint_name) = self.record(&making, request)?;
        Ok(MadeCode {
            id: entry.id.clone(),
            code,
            contact,
            until,
            role,
            mode,
            hint_name,
            entry,
            warnings,
        })
    }

    /// Make a pairing code with no IP first contact (`contact: None`), for pure-NDN L2/MANET
    /// faces (Ethernet `0x8624`, Wi-Fi Aware, `ndn-radio`) where devices route directly by name.
    pub async fn make_local(&self, request: &PairRequest) -> Result<LocalCode, TrustRefusal> {
        let making = self.begin(request).await?;
        let ca = making.ca;
        let short = ShortCode {
            device: ca.ca_prefix.clone(),
            contact: None,
            secret: *making.secret,
            fingerprint: code_fingerprint(&ca.ca_prefix, &making.secret, &ca.anchor),
        };
        let code = short.encode().map_err(|e| {
            TrustRefusal::new(
                code::INVITE_NOT_MADE,
                format!("the pairing code could not be written ({e}); none was made"),
            )
            .with("error", e)
        })?;
        let (role, mode) = (making.role, making.mode);
        let (entry, until, hint_name) = self.record(&making, request)?;
        Ok(LocalCode {
            id: entry.id.clone(),
            code,
            until,
            role,
            mode,
            hint_name,
            entry,
        })
    }

    /// An ordinary code for the node `device`, for a server whose link proved the key of
    /// fingerprint `server` and is given the code over that link (`docs/specs/pairing.md` §6.4): it
    /// names no first contact, and its record names this device by `own`, the key its links prove.
    /// Lives as long as [`PairingPolicy::ttl`] says; withdraw it
    /// ([`CaInvites::withdraw`]) when the server isn't reached, [`let_in`](Self::let_in) the server by it when it is.
    pub async fn offer(
        &self,
        device: &str,
        server: [u8; 32],
        own: [u8; 32],
        created_by: &str,
    ) -> Result<HubOffer, TrustRefusal> {
        let request = PairRequest {
            role: Some(Role::Node),
            device: Some(device.to_owned()),
            ttl: None,
            created_by: created_by.to_owned(),
            own: Some(LinkHint {
                key: own,
                candidates: Vec::new(),
            }),
        };
        let making = self.begin(&request).await?;
        let ca = making.ca;
        let code = ShortCode {
            device: ca.ca_prefix.clone(),
            contact: None,
            secret: *making.secret,
            fingerprint: code_fingerprint(&ca.ca_prefix, &making.secret, &ca.anchor),
        };
        let text = code.encode().map_err(|e| {
            TrustRefusal::new(
                code::INVITE_NOT_MADE,
                format!("the server's code could not be written ({e}); none was made"),
            )
            .with("error", e)
        })?;
        let (entry, until, _) = self.record(&making, &request)?;
        Ok(HubOffer {
            id: entry.id,
            code: text,
            until,
            identity: ca
                .namespace
                .clone()
                .append(Role::Node.as_str())
                .append(device),
            server,
        })
    }

    /// Let in the server `offer` was made for, for `operator`, who wanted it before it was asked:
    /// wait for the request that redeems the offer, and approve it when it is of the node the
    /// offer is for and names the link key the server proved, else deny it. `ended` lasts until
    /// the link to the server ends, and says whether the server closed it because it has its
    /// certificate. Ok only then, with the request it was certified by: this one, or that of a
    /// former try, of which the server kept the key and only the certificate was missing. An
    /// error says that it isn't this person's node, and both begin anew by another code. A server
    /// that holds the link open and goes no further is waited for until the offer's end, and
    /// 15 s longer once it is approved. The offer is over in every case.
    pub async fn let_in(
        &self,
        offer: &HubOffer,
        operator: &str,
        ended: impl Future<Output = bool>,
    ) -> Result<ApprovalRecord, TrustRefusal> {
        self.let_in_with(offer, operator, ended, |_| Ok(())).await
    }

    /// [`let_in`](Self::let_in), calling `before_approve` with the matching pending request right
    /// before approving it (never for a mismatching request, which is denied). If `before_approve`
    /// returns `Err`, the request is left unapproved, the offer is withdrawn, and that error is
    /// returned.
    pub async fn let_in_with(
        &self,
        offer: &HubOffer,
        operator: &str,
        ended: impl Future<Output = bool>,
        before_approve: impl FnMut(&ApprovalRecord) -> Result<(), TrustRefusal>,
    ) -> Result<ApprovalRecord, TrustRefusal> {
        let let_in = self.let_in_by(offer, operator, ended, before_approve).await;
        // Used already, unless nobody asked by it.
        let _ = self.inner.invites.withdraw(&offer.id);
        let_in
    }

    async fn let_in_by(
        &self,
        offer: &HubOffer,
        operator: &str,
        ended: impl Future<Output = bool>,
        mut before_approve: impl FnMut(&ApprovalRecord) -> Result<(), TrustRefusal>,
    ) -> Result<ApprovalRecord, TrustRefusal> {
        let not_in = || {
            TrustRefusal::new(
                code::PAIR_UNREACHABLE,
                format!(
                    "the link to the server ended before it was {}: make a new code on the server",
                    offer.identity
                ),
            )
            .with("identity", &offer.identity)
        };
        let approvals = self.inner.approvals.get().ok_or_else(not_in)?;
        let its_keys = offer.identity.clone().append("KEY");
        // Its name alone would be that of an older node too.
        let server = hex(&offer.server);
        let of_it = |r: &ApprovalRecord| {
            let key: Option<Name> = r.key_name.parse().ok();
            key.is_some_and(|key| key.has_prefix(&its_keys))
                && r.link_fingerprint.as_ref() == Some(&server)
        };
        let left = Duration::from_secs(offer.until.saturating_sub(now_secs()));
        let until = tokio::time::Instant::now() + left;
        tokio::pin!(ended);
        let mut changes = approvals.changes();
        let asked = |r: &ApprovalRecord| r.invite_id.as_ref() == Some(&offer.id);
        let has_it = loop {
            if let Some(asked) = approvals.records().into_iter().find(asked) {
                let is_it = of_it(&asked);
                let decision = match is_it {
                    true => {
                        before_approve(&asked)?;
                        Decision::Approve
                    }
                    false => Decision::Deny {
                        reason: "not the server this was offered to".to_owned(),
                    },
                };
                approvals.decide_locally(&asked.request_id, decision, operator)?;
                if !is_it {
                    return Err(TrustRefusal::new(
                        code::PAIR_REQUEST_EXPIRED,
                        format!(
                            "another than the server asked to be let in as {} and was denied: \
                             make a new code on the server",
                            offer.identity
                        ),
                    )
                    .with("identity", &offer.identity)
                    .with("key", asked.key_name));
                }
                let ended = tokio::time::timeout_at(until + CERTIFIED_WITHIN, ended);
                break ended.await.unwrap_or(false);
            }
            tokio::select! {
                changed = changes.changed() => if changed.is_err() { return Err(not_in()) },
                has_it = &mut ended => break has_it,
                () = tokio::time::sleep_until(until) => break false,
            }
        };
        let certified = |r: &ApprovalRecord| {
            let issued = matches!(
                r.state,
                ApprovalState::Approved {
                    issued: Some(_),
                    ..
                }
            );
            issued && of_it(r)
        };
        let certified = approvals.records().into_iter().rfind(certified);
        certified.filter(|_| has_it).ok_or_else(not_in)
    }

    /// What every code begins with: what it is for is judged, and its secret drawn.
    async fn begin(&self, request: &PairRequest) -> Result<Making<'_>, TrustRefusal> {
        let ca = self.ca()?;
        let namespace = &ca.namespace;
        let role = request.role.unwrap_or(Role::Member);
        let Some(pair_role) = PairRole::from_role(role) else {
            return Err(TrustRefusal::new(
                code::INVITE_ROLE_NEEDS_APPROVAL,
                format!(
                    "a pairing code never enrols an admin of {namespace}: an admin can decide \
                     every request, so make an admin invite instead, have the device ask for \
                     the admin role with it, and approve it on an admin device"
                ),
            )
            .with("role", role)
            .with("namespace", namespace));
        };
        let ttl = request.ttl.unwrap_or(self.inner.policy.ttl);
        if !(TTL_MIN..=TTL_MAX).contains(&ttl) {
            return Err(TrustRefusal::new(
                code::INVITE_EXPIRY_INVALID,
                "a pairing code lives 1 to 60 minutes",
            )
            .with("ttl_secs", ttl.as_secs()));
        }

        let (ctx, newest) =
            newest_context(self.inner.contexts.as_ref(), namespace)?.ok_or_else(|| {
                TrustRefusal::new(
                    code::CA_NEEDS_TRUST_CONTEXTS,
                    format!(
                        "no trust context of {namespace} is stored on this device, so a code could \
                     carry none: adopt the namespace's context here first"
                    ),
                )
                .with("prefix", &ca.ca_prefix)
            })?;
        let mode = confirmed_mode(&ctx, role)?;
        // A joiner of a self-certifying namespace checks its context against the name with what
        // the record carries: a code that could not carry it is not made.
        let lineage = self.lineage(namespace, &newest, ctx.version())?;
        lineage_within_bounds(namespace, &lineage)?;

        let alone = self.inner.making.lock().await;
        let open = self
            .inner
            .invites
            .list()
            .iter()
            .filter(|e| e.info.pairing.is_some() && e.info.state == InviteState::Outstanding)
            .count();
        if open >= self.inner.policy.open_max {
            return Err(TrustRefusal::new(
                code::PAIR_TOO_MANY_OPEN,
                format!(
                    "{open} pairing codes are open, the most this CA keeps: withdraw one or let \
                     it expire"
                ),
            )
            .with("open", open)
            .with("max", self.inner.policy.open_max));
        }

        // `S` and `K` are overwritten when they go, on every path: only the code's text leaves.
        let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
        ndn_cert::ecdh::fill_random(&mut secret[..]).map_err(|e| {
            TrustRefusal::new(
                code::INVITE_NOT_MADE,
                format!("no random secret could be drawn ({e}); no code was made"),
            )
            .with("error", &e)
        })?;
        Ok(Making {
            ca,
            ctx,
            role,
            pair_role,
            mode,
            ttl,
            secret,
            _alone: alone,
        })
    }

    /// Record the invite `making` is for: it is open from now on, until the `U` returned with it
    /// and with the name of its record.
    fn record(
        &self,
        making: &Making<'_>,
        request: &PairRequest,
    ) -> Result<(InviteEntry, u64, Name), TrustRefusal> {
        let (secret, mode) = (&making.secret, making.mode);
        let until = now_secs().saturating_add(making.ttl.as_secs());
        let token = Zeroizing::new(enrolment_token(secret, making.pair_role, until));
        let t = hint_token(secret);
        let hint = hex(&t);
        let entry = self.inner.invites.create_pairing(
            &token,
            making.role,
            until,
            request.device.as_deref(),
            &request.created_by,
            InvitePairing {
                hint: hint.clone(),
                mode: mode.as_str().to_owned(),
                link: request.own.as_ref().map(|own| hex(&own.encode())),
            },
        )?;
        self.inner.codes.lock().insert(hint, entry.id.clone());
        self.inner.open.lock().insert(entry.id.clone(), until);
        let hint_name = ndn_pair_code::hint_name(&making.ca.ca_prefix, &t);
        Ok((entry, until, hint_name))
    }

    /// The first contact (§2.6) and the code's text with it: each advertised relay's endpoints
    /// in preference order (a DNS name resolved now), then this device's own candidates
    /// (reflexive, mapped, advertised, then host) with a `pair-lan-only` warning; the first
    /// whose code fits [`PairingPolicy::short_width`].
    async fn contact(
        &self,
        ca: &CaSide,
        ctx: &SignedTrustContext,
        own: Option<&LinkHint>,
        secret: &[u8; SECRET_LEN],
        resolver: &dyn Resolver,
    ) -> Result<(SocketAddr, String, Vec<TrustRefusal>), TrustRefusal> {
        let fits = |addr: SocketAddr| {
            pairing_code(
                ca.ca_prefix.clone(),
                Contact::Address(addr),
                *secret,
                &ca.anchor,
            )
            .encode()
            .ok()
            .filter(|text| text.chars().count() <= self.inner.policy.short_width)
        };
        let mut unresolved = Vec::new();
        for relay in ctx.relays() {
            for endpoint in &relay.endpoints {
                let addrs = match endpoint.parse::<SocketAddr>() {
                    Ok(addr) => vec![addr],
                    Err(_) => match resolver.resolve(endpoint).await {
                        Ok(addrs) => addrs,
                        Err(e) => {
                            unresolved.push(format!("{endpoint}: {e}"));
                            continue;
                        }
                    },
                };
                if let Some((addr, text)) = addrs.into_iter().find_map(|a| fits(a).map(|t| (a, t)))
                {
                    return Ok((addr, text, Vec::new()));
                }
            }
        }
        let rank = |kind: HintKind| match kind {
            HintKind::Reflexive => 0,
            HintKind::Mapped => 1,
            HintKind::Advertised => 2,
            HintKind::Host => 3,
        };
        let mut candidates: Vec<_> = own.map(|h| h.candidates.clone()).unwrap_or_default();
        candidates.sort_by_key(|c| rank(c.kind));
        for candidate in candidates {
            if let Some(text) = fits(candidate.addr) {
                let warning = TrustRefusal::new(
                    code::PAIR_LAN_ONLY,
                    format!(
                        "{} advertises no relay, so this code reaches this device directly at \
                         {}: it works only on this device's network; add a relay ([[ca.relay]]) \
                         to pair from anywhere",
                        ca.namespace, candidate.addr
                    ),
                )
                .with("namespace", &ca.namespace)
                .with("contact", candidate.addr);
                return Ok((candidate.addr, text, vec![warning]));
            }
        }
        let mut refusal = TrustRefusal::new(
            code::PAIR_NO_CONTACT,
            format!(
                "no relay of {} can be reached by address and this device has no address another \
                 network can reach: add a relay ([[ca.relay]]), or pair on the same network",
                ca.namespace
            ),
        )
        .with("namespace", &ca.namespace);
        if !unresolved.is_empty() {
            refusal = refusal.with("error", unresolved.join("; "));
        }
        Err(refusal)
    }

    /// The CA-signed answer to `name` (`<ns>/CA/32=hint/<T>`); `None` for a `T` the CA holds no
    /// code of or whose code ended past the retention of ended invites, or any other name, and
    /// while the namespace's newest stored context cannot be
    /// read (never an older one in its place).
    pub async fn answer(&self, name: &Name) -> Option<Bytes> {
        self.answer_at(name, now_secs()).await
    }

    pub(crate) async fn answer_at(&self, name: &Name, now: u64) -> Option<Bytes> {
        let ca = self.inner.ca.as_ref()?;
        let record = match self.record_at(name, now) {
            Ok(record) => record?,
            Err(refusal) => {
                tracing::warn!(target: "ca", code = refusal.code, reason = %refusal.reason, "pairing: no record answered");
                return None;
            }
        };
        let hint = name.components().last().map(|c| hex(&c.value))?;
        if let Some((at, served, wire)) = self.inner.served.lock().get(&hint)
            && *served == record
            && at.elapsed() < HINT_CACHE
        {
            return Some(wire.clone());
        }
        let wire = match sign_record(name.clone(), &record, ca.signer.as_ref()).await {
            Ok(wire) => wire,
            Err(e) => {
                tracing::warn!(target: "ca", error = %e, "pairing: the record could not be signed");
                return None;
            }
        };
        let mut served = self.inner.served.lock();
        served.retain(|_, (at, _, _)| at.elapsed() < HINT_CACHE);
        served.insert(hint, (Instant::now(), record, wire.clone()));
        Some(wire)
    }

    /// The record `name` (`<ns>/CA/32=hint/<T>`) would be answered with at `now`: `Ok(None)` for
    /// any other name or a `T` the CA holds no code of (one map lookup, no store read); refused
    /// (`ca-store-unreadable`, with what to do) when the stored code or context cannot be read
    /// into a record — answered with nothing then, never a record missing what it carries.
    pub(crate) fn record_at(
        &self,
        name: &Name,
        now: u64,
    ) -> Result<Option<PairRecord>, TrustRefusal> {
        let Some(ca) = self.inner.ca.as_ref() else {
            return Ok(None);
        };
        let Some((device, t)) = ndn_pair_code::parse_hint_name(name) else {
            return Ok(None);
        };
        if device != ca.ca_prefix || &ndn_pair_code::hint_name(&ca.ca_prefix, &t) != name {
            return Ok(None);
        }
        let hint = hex(&t);
        let Some(id) = self.inner.codes.lock().get(&hint).cloned() else {
            return Ok(None);
        };
        self.record_of(&hint, &id, now)
    }

    /// The record of the code `id` whose hint token is `hint` (hex), at `now`: its invite found
    /// without listing the store, and the namespace's newest context read alone.
    fn record_of(
        &self,
        hint: &str,
        id: &str,
        now: u64,
    ) -> Result<Option<PairRecord>, TrustRefusal> {
        let Some(ca) = self.inner.ca.as_ref() else {
            return Ok(None);
        };
        let Some(entry) = self.inner.invites.tokens().find(|r| r.id == id) else {
            // Forgotten (ended long ago): no longer held.
            self.inner.codes.lock().remove(hint);
            return Ok(None);
        };
        if !kept_at(&entry, now) {
            // Ended past the retention: neither listed nor answered.
            return Ok(None);
        }
        let info = &entry.info;
        let Some(until) = info.expires_secs else {
            return Ok(None);
        };
        let Some((ctx, newest)) = newest_context(self.inner.contexts.as_ref(), &ca.namespace)?
        else {
            return Ok(None);
        };
        let version = ctx.version();
        let context = newest.raw().clone();
        let gone = |reason| {
            Ok(Some(PairRecord::Gone(PairGone {
                reason,
                context: context.clone(),
                ca_cert: ca.ca_cert.clone(),
            })))
        };
        match info.state {
            InviteState::Redeemed => return gone(PairGoneReason::Used),
            InviteState::Withdrawn => return gone(PairGoneReason::Withdrawn),
            InviteState::Outstanding | InviteState::Expired => {}
        }
        if token_expired(until, now) {
            return gone(PairGoneReason::Expired);
        }
        let Some(role) = info
            .role
            .as_deref()
            .and_then(|r| r.parse::<Role>().ok())
            .and_then(PairRole::from_role)
        else {
            return Ok(None);
        };
        let Some(mode) = info
            .pairing
            .as_ref()
            .and_then(|p| PairMode::from_name(&p.mode))
        else {
            return Ok(None);
        };
        // Over its bounds it is carried still: the joiner refuses it with its own code and what
        // to do (`lineage-too-long`), not as a CA that did not answer.
        let lineage = self.lineage(&ca.namespace, &newest, version)?;
        let link = match info.pairing.as_ref().and_then(|p| p.link.as_deref()) {
            None => None,
            Some(stored) => Some(
                unhex(stored)
                    .and_then(|value| LinkHint::decode(&value, true).ok())
                    .ok_or_else(|| {
                        TrustRefusal::new(
                            code::CA_STORE_UNREADABLE,
                            format!(
                                "the pairing code {id}'s stored link hint does not read, so its \
                                 record could not name the CA device's own address: withdraw \
                                 the code (ca/invite-withdraw) and make a new one"
                            ),
                        )
                        .with("what", "invites")
                        .with("error", format!("code {id}: link hint unreadable"))
                    })?,
            ),
        };
        Ok(Some(PairRecord::Hint(PairHint {
            until,
            role,
            mode,
            device: info
                .device
                .as_ref()
                .map(|d| NameComponent::generic(Bytes::copy_from_slice(d.as_bytes()))),
            context,
            ca_cert: ca.ca_cert.clone(),
            link,
            lineage,
        })))
    }

    /// The shortest lineage of `namespace` up to `newest`, its newest stored context (at
    /// `version`), when the namespace is self-certifying ([`ndn_cert::shortest_lineage`] of the
    /// versions stored before it, version 1 first, then `newest`); empty for any other
    /// namespace, or at version 1. Read once per newest version. Refused
    /// (`ca-store-unreadable`) when a stored version does not read or version 1 is not stored:
    /// the record could not be checked against the name.
    fn lineage(
        &self,
        namespace: &Name,
        newest: &ndn_packet::Data,
        version: u64,
    ) -> Result<Vec<Bytes>, TrustRefusal> {
        let self_certifying = matches!(
            ndn_security::self_certifying::self_certifying_digest(namespace),
            Ok(Some(_))
        );
        // Carry lineage when the namespace is self-certifying (v1 genesis proof) OR when `newest`
        // was signed by a delegated admin (so a joiner can verify continuity from the last
        // root-signed ancestor even on named org namespaces).
        let signed_by_delegated = newest
            .sig_info()
            .and_then(|s| s.key_locator_name())
            .and_then(|signer| {
                newest
                    .content()
                    .and_then(|c| ndn_security::SignedTrustContext::decode_content(c, version).ok())
                    .map(|ctx| {
                        ctx.anchor_for(&signer).is_none()
                            && ctx.delegated_admin_for(&signer).is_some()
                    })
            })
            .unwrap_or(false);
        if version <= 1 || (!self_certifying && !signed_by_delegated) {
            return Ok(Vec::new());
        }
        if let Some((at, lineage)) = &*self.inner.lineage.lock()
            && at == newest.raw()
        {
            return Ok(lineage.clone());
        }
        let contexts = self.inner.contexts.as_ref();
        let unreadable = |location: String, error: String| {
            TrustRefusal::new(
                code::CA_STORE_UNREADABLE,
                format!(
                    "the stored versions of {namespace}'s trust context cannot be read ({error}), \
                     so a pairing record could not carry the lineage that checks it against its \
                     name: restore them from the root device"
                ),
            )
            .with("what", "contexts")
            .with("location", location)
            .with("error", error)
        };
        let stored = contexts
            .stored_versions(namespace)
            .map_err(|e| unreadable(contexts.location(), e))?;
        let mut versions = Vec::with_capacity(stored.len());
        for s in stored {
            match s.read {
                Ok((ctx, data)) if ctx.version() < version => versions.push(data),
                Ok(_) => {}
                Err(e) => return Err(unreadable(s.location, e)),
            }
        }
        if versions
            .first()
            .and_then(|v| v.name.components().last()?.as_version())
            != Some(1)
        {
            return Err(unreadable(
                contexts.location(),
                format!("version 1 of {namespace} is not stored"),
            ));
        }
        versions.push(
            ndn_packet::Data::decode(newest.raw().clone())
                .map_err(|e| unreadable(contexts.location(), e.to_string()))?,
        );
        let lineage: Vec<Bytes> = ndn_cert::shortest_lineage(&versions)
            .into_iter()
            .map(|d| d.raw().clone())
            .collect();
        *self.inner.lineage.lock() = Some((newest.raw().clone(), lineage.clone()));
        Ok(lineage)
    }

    /// Whether the code `id` is open now (neither used, withdrawn nor past its `U`).
    fn is_open(&self, id: &str, now: u64) -> bool {
        self.inner
            .invites
            .tokens()
            .find(|r| r.id == id)
            .is_some_and(|e| {
                e.info.state == InviteState::Outstanding
                    && e.info.expires_secs.is_some_and(|u| !token_expired(u, now))
            })
    }

    /// Count a request presenting a code's token for `key`: `code_id` when it is an open code's.
    fn admit(&self, code_id: Option<&str>, key: &str, now: Instant) -> Result<(), TrustRefusal> {
        let secs = now_secs();
        self.inner
            .limits
            .lock()
            .admit(&self.inner.policy, code_id, key, now, |id| {
                self.is_open(id, secs)
            })
    }
}

/// Refuses (`lineage-too-long`) a lineage over what a joiner reads offline
/// ([`LINEAGE_VERSIONS_MAX`](ndn_security::self_certifying::LINEAGE_VERSIONS_MAX) versions,
/// [`LINEAGE_OCTETS_MAX`](ndn_security::self_certifying::LINEAGE_OCTETS_MAX) octets): no
/// code is made whose record could not be checked against the namespace's name.
fn lineage_within_bounds(namespace: &Name, lineage: &[Bytes]) -> Result<(), TrustRefusal> {
    use ndn_security::self_certifying::{LINEAGE_OCTETS_MAX, LINEAGE_VERSIONS_MAX};
    let octets: usize = lineage.iter().map(Bytes::len).sum();
    if lineage.len() <= LINEAGE_VERSIONS_MAX && octets <= LINEAGE_OCTETS_MAX {
        return Ok(());
    }
    let error = format!(
        "its shortest lineage is {} versions and {octets} octets, over the {LINEAGE_VERSIONS_MAX} \
         versions and {LINEAGE_OCTETS_MAX} octets a joiner reads offline",
        lineage.len()
    );
    Err(TrustRefusal::new(
        code::LINEAGE_TOO_LONG,
        format!(
            "{namespace} has changed authority too many times for a pairing code to carry its \
             history ({error}): adopt {namespace} by its link on the new device, on a network \
             that reaches its devices, then pair it with a code"
        ),
    )
    .with("namespace", namespace)
    .with("error", error))
}

/// The mode the context dictates for a code of `role`: confirmed at the CA's device
/// (`TokenThenApproval`) when its enrollment hint puts `role` in the approval roles with an
/// invite required; otherwise no code is made (§7 Q1: never a code alone).
fn confirmed_mode(ctx: &SignedTrustContext, role: Role) -> Result<PairMode, TrustRefusal> {
    let policy = ApprovalPolicy::of_context(ctx);
    if policy.invite_also && policy.roles.contains(&role) {
        return Ok(PairMode::TokenThenApproval);
    }
    Err(TrustRefusal::new(
        code::PAIR_NEEDS_CONFIRMATION,
        format!(
            "{}'s trust context (v{}) enrols {role} devices {}, so a pairing code alone would \
             enrol one: every pairing is confirmed on this device, so no code is made. Put \
             {role} in approval_roles with approval_requires_invite = true in [ca] and publish \
             a new version of the trust context",
            ctx.namespace(),
            ctx.version(),
            policy.describe()
        ),
    )
    .with("namespace", ctx.namespace())
    .with("version", ctx.version())
    .with("advertised", policy.describe()))
}

/// A challenge whose requests may present a pairing code's token, bounded by
/// [`PairingPolicy::new_per_minute`] and [`PairingPolicy::sessions_per_code`]: a request over a
/// bound is denied `pair-busy: …` before the inner challenge sees the token, so nothing is
/// redeemed.
pub(crate) struct PairLimited {
    pub(crate) inner: Box<dyn ChallengeHandler>,
    pub(crate) pairing: Pairing,
}

impl ChallengeHandler for PairLimited {
    fn challenge_type(&self) -> &'static str {
        self.inner.challenge_type()
    }

    fn begin<'a>(
        &'a self,
        req: &'a CertRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ChallengeState, CertError>> + Send + 'a>> {
        self.inner.begin(req)
    }

    fn verify<'a>(
        &'a self,
        state: &'a ChallengeState,
        parameters: &'a serde_json::Map<String, serde_json::Value>,
    ) -> Pin<Box<dyn Future<Output = Result<ChallengeOutcome, CertError>> + Send + 'a>> {
        if let Some(token) = parameters.get("token").and_then(|v| v.as_str()) {
            let entry = self.pairing.inner.invites.tokens().get(token);
            // A token of an invite link is no pairing request; any other token (an open code's,
            // a spent code's, or one this CA never made, a guess) counts against the CA's
            // per-minute bound, and an open code's against its own.
            if entry.as_ref().is_none_or(|e| e.info.pairing.is_some()) {
                let open = entry
                    .filter(|e| {
                        e.info.pairing.is_some() && e.info.state == InviteState::Outstanding
                    })
                    .map(|e| e.id);
                let key = ["request_name", "key"]
                    .iter()
                    .find_map(|k| state.data.get(*k).and_then(|v| v.as_str()))
                    .unwrap_or_default();
                if let Err(refusal) = self.pairing.admit(open.as_deref(), key, Instant::now()) {
                    tracing::warn!(target: "ca", code = ?open, reason = %refusal.reason, "pairing: request refused");
                    let denial = format!("{}: {}", refusal.code, refusal.reason);
                    return Box::pin(async move { Ok(ChallengeOutcome::Denied(denial)) });
                }
            }
        }
        self.inner.verify(state, parameters)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_busy_limits_per_minute_and_per_code() {
        let policy = PairingPolicy::default();
        let mut limits = Limits::default();
        let t0 = Instant::now();
        let open = |_: &str| true;
        // Per code: three requesting keys; the same key again is the same session.
        for key in ["k1", "k2", "k3", "k1"] {
            limits.admit(&policy, Some("c1"), key, t0, open).unwrap();
        }
        let busy = limits
            .admit(&policy, Some("c1"), "k4", t0, open)
            .unwrap_err();
        assert_eq!(busy.code, code::PAIR_BUSY.code);
        assert_eq!(busy.next, ndn_cert::report::NextStep::RetryLater);
        assert_eq!(
            busy.params.get("limit").map(String::as_str),
            Some("per-code")
        );
        // Per CA: 30 a minute across codes (4 counted above), a token no open code holds
        // counted with them.
        for i in 0..20 {
            limits
                .admit(&policy, Some(&format!("c{}", 2 + i)), "k", t0, open)
                .unwrap();
        }
        for _ in 0..6 {
            limits.admit(&policy, None, "k", t0, open).unwrap();
        }
        let busy = limits.admit(&policy, None, "k", t0, open).unwrap_err();
        assert_eq!(
            busy.params.get("limit").map(String::as_str),
            Some("per-minute")
        );
        // A minute on, the CA takes requests again.
        limits
            .admit(&policy, Some("c99"), "k", t0 + MINUTE, open)
            .unwrap();
    }

    /// The per-code sets are kept only for open codes: one that ended is forgotten at the next
    /// request.
    #[test]
    fn pair_limits_forget_ended_codes() {
        let policy = PairingPolicy::default();
        let mut limits = Limits::default();
        let t0 = Instant::now();
        limits
            .admit(&policy, Some("c1"), "k1", t0, |_| true)
            .unwrap();
        limits
            .admit(&policy, Some("c2"), "k1", t0, |_| true)
            .unwrap();
        limits
            .admit(&policy, Some("c2"), "k2", t0, |id: &str| id == "c2")
            .unwrap();
        assert_eq!(limits.keys.keys().collect::<Vec<_>>(), vec!["c2"]);
    }

    #[test]
    fn policy_bounds() {
        PairingPolicy::default().check().unwrap();
        assert_eq!(PairingPolicy::default().ttl, Duration::from_secs(300));
        for bad in [
            PairingPolicy {
                ttl: Duration::from_secs(59),
                ..Default::default()
            },
            PairingPolicy {
                ttl: Duration::from_secs(3601),
                ..Default::default()
            },
            PairingPolicy {
                open_max: 0,
                ..Default::default()
            },
        ] {
            assert_eq!(bad.check().unwrap_err().code, code::CA_CONFIG_INVALID.code);
        }
    }

    /// Build a `Pairing` with one live hub offer and one seeded pending approval record in
    /// `approvals`, backed by a temporary `FileCaStore`.
    fn setup_let_in(
        dir: &std::path::Path,
        server: [u8; 32],
        req_key: &str,
        req_link_fp: [u8; 32],
    ) -> (Pairing, CaInvites, ApprovalStore, HubOffer, String) {
        use ndn_cert::challenge::token::TokenStore;
        use ndn_cert::invites::InviteIssuer;
        use ndn_cert::store::{CaStore, FileCaStore};

        let ns: Name = "/home/bob".parse().unwrap();
        let ca_prefix = ns.clone().append("CA");
        let invites = CaInvites::new(
            TokenStore::new(),
            InviteIssuer {
                ca_prefix: ca_prefix.clone(),
                namespace: ns.clone(),
                expected_fingerprint: None,
            },
        );
        let until = now_secs() + 300;
        let entry = invites
            .create_pairing(
                "tok-test",
                Role::Node,
                until,
                Some("hub"),
                "bob",
                InvitePairing {
                    hint: "00".repeat(16),
                    mode: PairMode::TokenThenApproval.as_str().to_owned(),
                    link: None,
                },
            )
            .unwrap();
        let offer = HubOffer {
            id: entry.id.clone(),
            code: "code".to_owned(),
            until,
            identity: ns.clone().append("node").append("hub"),
            server,
        };
        let store = Arc::new(FileCaStore::open(dir.join("ca")).unwrap());
        let request_id = "0123456789abcdef".to_owned();
        let record = ApprovalRecord {
            request_id: request_id.clone(),
            ca_prefix: ns.to_string(),
            key_name: req_key.to_owned(),
            public_key_sha256: "11".repeat(32),
            role: Some("node".to_owned()),
            device: Some("hub".to_owned()),
            code: "123 456".to_owned(),
            created_secs: now_secs(),
            expires_secs: until,
            code_until: Some(until),
            link_fingerprint: Some(hex(&req_link_fp)),
            endpoints: Vec::new(),
            invite_id: Some(offer.id.clone()),
            suggested_device: Some("hub".to_owned()),
            asked_again: None,
            state: ApprovalState::Pending,
        };
        store.record_approval(&record).unwrap();
        let approvals =
            ApprovalStore::with_store(ns.clone(), Some(ns), Duration::from_secs(3600), store)
                .unwrap();
        let contexts = Arc::new(crate::PibContextStore::new(dir.join("pib")));
        let pairing = Pairing::new(PairingPolicy::default(), invites.clone(), None, contexts);
        pairing.hold_approvals(approvals.clone());
        (pairing, invites, approvals, offer, request_id)
    }

    /// `before_approve` runs before `decide_locally` for a matching request (`is_it == true`),
    /// and never runs for a mismatching request that gets denied.
    #[tokio::test]
    async fn let_in_with_calls_before_approve_only_for_matching_request_and_before_deciding() {
        let server = [0xAA; 32];
        // 1. Matching request: hook runs while the record is still Pending, then it is Approved.
        let dir = tempfile::tempdir().unwrap();
        let (pairing, _invites, approvals, offer, req_id) =
            setup_let_in(dir.path(), server, "/home/bob/node/hub/KEY/k1", server);
        let mut seen = Vec::new();
        let mut saw_pending = false;
        let _ = pairing
            .let_in_with(&offer, "bob", async { false }, |asked| {
                seen.push(asked.request_id.clone());
                saw_pending = approvals
                    .get(&asked.request_id)
                    .is_some_and(|r| r.is_pending());
                Ok(())
            })
            .await;
        assert_eq!(seen, vec![req_id.clone()]);
        assert!(saw_pending, "before_approve must run before decide_locally");
        assert!(
            matches!(
                approvals.get(&req_id).unwrap().state,
                ApprovalState::Approved { .. }
            ),
            "request should be approved after before_approve returned Ok(())"
        );

        // 2. Mismatching request (different link fingerprint): hook never runs, request is Denied.
        let dir = tempfile::tempdir().unwrap();
        let (pairing, _invites, approvals, offer, req_id) =
            setup_let_in(dir.path(), server, "/home/bob/node/hub/KEY/k1", [0xBB; 32]);
        let mut called = 0usize;
        let err = pairing
            .let_in_with(&offer, "bob", async { false }, |_| {
                called += 1;
                Ok(())
            })
            .await
            .unwrap_err();
        assert_eq!(called, 0, "before_approve must not run for a mismatch");
        assert_eq!(err.code, code::PAIR_REQUEST_EXPIRED.code);
        assert!(
            matches!(
                approvals.get(&req_id).unwrap().state,
                ApprovalState::Denied { .. }
            ),
            "mismatching request must still be denied"
        );
    }

    /// When `before_approve` returns `Err(e)`, `let_in_with` propagates `Err(e)`, leaves the
    /// request unapproved (`Pending`), and withdraws the invite cleanly.
    #[tokio::test]
    async fn let_in_with_error_from_before_approve_leaves_request_unapproved_and_withdraws_invite()
    {
        let server = [0xAA; 32];
        let dir = tempfile::tempdir().unwrap();
        let (pairing, invites, approvals, offer, req_id) =
            setup_let_in(dir.path(), server, "/home/bob/node/hub/KEY/k1", server);
        let err = pairing
            .let_in_with(&offer, "bob", async { false }, |_| {
                Err(TrustRefusal::new(
                    code::CA_STORE_UNREADABLE,
                    "durable marker failed",
                ))
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, code::CA_STORE_UNREADABLE.code);
        assert_eq!(err.reason, "durable marker failed");
        assert!(
            approvals.get(&req_id).unwrap().is_pending(),
            "request must remain unapproved when before_approve fails"
        );
        let entry = invites
            .list()
            .into_iter()
            .find(|e| e.id == offer.id)
            .expect("invite listed");
        assert_eq!(
            entry.info.state,
            InviteState::Withdrawn,
            "invite must be withdrawn when before_approve fails"
        );
    }
}
