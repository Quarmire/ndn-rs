//! The CA side of pairing (SHAPES-R2R3 §2.2–§2.7): making a code, listing and withdrawing the
//! open ones, answering `<ca>/32=hint/<T>` and bounding what codes let in.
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
use ndn_cert::challenge::{ChallengeOutcome, ChallengeState};
use ndn_cert::protocol::CertRequest;
use ndn_cert::roles::token_expired;
use ndn_cert::{
    ApprovalPolicy, CaInvites, CertError, ChallengeHandler, InviteEntry, InvitePairing,
    InviteState, Role,
};
use ndn_invite::{Contact, HintKind, LinkHint, SECRET_LEN};
use ndn_packet::{Data, Name, NameComponent};
use ndn_security::{SignedTrustContext, Signer};
use parking_lot::Mutex;

use super::wire::{
    PairGone, PairGoneReason, PairHint, PairMode, PairRecord, PairRole, sign_record,
};
use super::{DEFAULT_TTL, TTL_MAX, TTL_MIN, enrolment_token, hint_token, pairing_code};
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
    /// The most characters a code's text may have (three lines of 98).
    pub short_width: usize,
}

impl Default for PairingPolicy {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_TTL,
            open_max: 4,
            new_per_minute: 30,
            sessions_per_code: 3,
            short_width: 294,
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
    /// `member` or `guest`; admin and node are never paired by code.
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

/// A code just made: the only time its text exists.
#[derive(Clone, Debug)]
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
    keys: HashMap<String, HashSet<String>>,
}

impl Limits {
    fn admit(
        &mut self,
        policy: &PairingPolicy,
        code_id: &str,
        key: &str,
        now: Instant,
    ) -> Result<(), TrustRefusal> {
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
    /// Each open code's own link hint, by hint token (in memory: it only helps reach).
    links: Mutex<HashMap<String, LinkHint>>,
    limits: Mutex<Limits>,
    /// One make at a time, so the open-code bound holds.
    making: tokio::sync::Mutex<()>,
    /// Signed answers by hint token: when, which record, the Data.
    served: Mutex<HashMap<String, (Instant, PairAnswerKind, Bytes)>>,
}

#[derive(Clone, PartialEq, Eq)]
enum PairAnswerKind {
    /// Open, carrying this context Data.
    Open(Bytes),
    Gone(PairGoneReason),
}

/// A CA's pairing codes ([`crate::ca_host::CaHost::pairing`]). Cloning shares it.
#[derive(Clone)]
pub struct Pairing {
    inner: Arc<Inner>,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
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
        Self {
            inner: Arc::new(Inner {
                policy,
                invites,
                ca,
                contexts,
                links: Mutex::default(),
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
            .map(|ca| ndn_invite::hint_prefix(&ca.ca_prefix))
    }

    /// [`hint_prefix`](Self::hint_prefix) while a code is open (neither used, withdrawn nor
    /// past its `U`), else `None`: what keeps this device's first-contact admission open for a
    /// code made on its own network (`docs/specs/pairing.md` §5, ndn-link §8.6).
    pub fn open_hint_prefix(&self) -> Option<Name> {
        let now = now_secs();
        let open = self.list().iter().any(|e| {
            e.info.state == InviteState::Outstanding
                && e.info.expires_secs.is_some_and(|u| !token_expired(u, now))
        });
        open.then(|| self.hint_prefix()).flatten()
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
    /// `invite-role-needs-approval` (admin, node), `invite-role-unknown`,
    /// `pair-needs-confirmation`, `invite-expiry-invalid`, `invite-device-invalid`,
    /// `pair-too-many-open`, `pair-no-contact`, `invite-not-recorded`, `invite-not-made`.
    pub async fn make(
        &self,
        request: &PairRequest,
        resolver: &dyn Resolver,
    ) -> Result<MadeCode, TrustRefusal> {
        let ca = self.ca()?;
        let namespace = &ca.namespace;
        let role = request.role.unwrap_or(Role::Member);
        let Some(pair_role) = PairRole::from_role(role) else {
            return Err(TrustRefusal::new(
                code::INVITE_ROLE_NEEDS_APPROVAL,
                format!(
                    "{namespace} certifies {role} devices only on an admin's approval, never by \
                     a pairing code: have the device ask for the {role} role, and approve it on \
                     an admin device"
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

        let (ctx, _) = newest(self.inner.contexts.as_ref(), namespace)?.ok_or_else(|| {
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

        let _making = self.inner.making.lock().await;
        let open = self
            .list()
            .iter()
            .filter(|e| e.info.state == InviteState::Outstanding)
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

        let mut secret = [0u8; SECRET_LEN];
        ndn_cert::ecdh::fill_random(&mut secret).map_err(|e| {
            TrustRefusal::new(
                code::INVITE_NOT_MADE,
                format!("no random secret could be drawn ({e}); no code was made"),
            )
            .with("error", &e)
        })?;
        let (contact, code_text, warnings) = self
            .contact(ca, &ctx, request.own.as_ref(), &secret, resolver)
            .await?;

        let until = now_secs().saturating_add(ttl.as_secs());
        let token = enrolment_token(&secret, pair_role, until);
        let t = hint_token(&secret);
        let hint = hex(&t);
        let entry = self.inner.invites.create_pairing(
            &token,
            role,
            until,
            request.device.as_deref(),
            &request.created_by,
            InvitePairing {
                hint: hint.clone(),
                mode: mode.as_str().to_owned(),
            },
        )?;
        if let Some(own) = &request.own {
            self.inner.links.lock().insert(hint, own.clone());
        }
        Ok(MadeCode {
            id: entry.id.clone(),
            code: code_text,
            contact,
            until,
            role,
            mode,
            hint_name: ndn_invite::hint_name(&ca.ca_prefix, &t),
            entry,
            warnings,
        })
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

    /// Every pairing code the CA holds (open, and ended ones still listed), oldest first.
    pub fn list(&self) -> Vec<InviteEntry> {
        self.inner
            .invites
            .list()
            .into_iter()
            .filter(|e| e.info.pairing.is_some())
            .collect()
    }

    /// Withdraw the code `id`: its record answers a gone mark from now on. Recorded first.
    /// Refusals: `pair-unknown`, `invite-already-redeemed`, `invite-already-withdrawn`,
    /// `invite-not-recorded`.
    pub fn withdraw(&self, id: &str) -> Result<InviteEntry, TrustRefusal> {
        let id = id.trim();
        if !self.list().iter().any(|e| e.id == id) {
            return Err(TrustRefusal::new(
                code::PAIR_UNKNOWN,
                format!("the CA holds no pairing code {id:?}"),
            )
            .with("id", id));
        }
        self.inner.invites.withdraw(id)
    }

    /// The CA-signed answer to `name` (`<ns>/CA/32=hint/<T>`); `None` for a `T` the CA holds no
    /// code of, or any other name.
    pub async fn answer(&self, name: &Name) -> Option<Bytes> {
        self.answer_at(name, now_secs()).await
    }

    pub(crate) async fn answer_at(&self, name: &Name, now: u64) -> Option<Bytes> {
        let ca = self.inner.ca.as_ref()?;
        let (device, t) = ndn_invite::parse_hint_name(name)?;
        if device != ca.ca_prefix || &ndn_invite::hint_name(&ca.ca_prefix, &t) != name {
            return None;
        }
        let hint = hex(&t);
        let record = self.record_of(&hint, now)?;
        let kind = match &record {
            PairRecord::Hint(h) => PairAnswerKind::Open(h.context.clone()),
            PairRecord::Gone(g) => PairAnswerKind::Gone(g.reason),
        };
        if let Some((at, served, wire)) = self.inner.served.lock().get(&hint)
            && *served == kind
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
        served.insert(hint, (Instant::now(), kind, wire.clone()));
        Some(wire)
    }

    /// The record of the code whose hint token is `hint` (hex), at `now`.
    fn record_of(&self, hint: &str, now: u64) -> Option<PairRecord> {
        let ca = self.inner.ca.as_ref()?;
        let entry = self
            .inner
            .invites
            .list()
            .into_iter()
            .find(|e| e.info.pairing.as_ref().is_some_and(|p| p.hint == hint))?;
        let info = &entry.info;
        let until = info.expires_secs?;
        let gone = |reason| {
            Some(PairRecord::Gone(PairGone {
                reason,
                ca_cert: ca.ca_cert.clone(),
            }))
        };
        match info.state {
            InviteState::Redeemed => return gone(PairGoneReason::Used),
            InviteState::Withdrawn => return gone(PairGoneReason::Withdrawn),
            InviteState::Outstanding | InviteState::Expired => {}
        }
        if token_expired(until, now) {
            return gone(PairGoneReason::Expired);
        }
        let role = info
            .role
            .as_deref()
            .and_then(|r| r.parse::<Role>().ok())
            .and_then(PairRole::from_role)?;
        let mode = info
            .pairing
            .as_ref()
            .and_then(|p| PairMode::from_name(&p.mode))?;
        let context = match newest(self.inner.contexts.as_ref(), &ca.namespace) {
            Ok(Some((_, data))) => data,
            Ok(None) => return None,
            Err(refusal) => {
                tracing::warn!(target: "ca", ?refusal, "pairing: no trust context to answer with");
                return None;
            }
        };
        Some(PairRecord::Hint(PairHint {
            until,
            role,
            mode,
            device: info
                .device
                .as_ref()
                .map(|d| NameComponent::generic(Bytes::copy_from_slice(d.as_bytes()))),
            context,
            ca_cert: ca.ca_cert.clone(),
            link: self.inner.links.lock().get(hint).cloned(),
        }))
    }

    /// Count a request presenting the token of the open code `code_id` for `key`.
    fn admit(&self, code_id: &str, key: &str, now: Instant) -> Result<(), TrustRefusal> {
        self.inner
            .limits
            .lock()
            .admit(&self.inner.policy, code_id, key, now)
    }
}

/// The newest stored trust context of `namespace` with its Data.
fn newest(
    contexts: &dyn ContextStore,
    namespace: &Name,
) -> Result<Option<(SignedTrustContext, Bytes)>, TrustRefusal> {
    let stored = contexts.stored_contexts().map_err(|e| {
        TrustRefusal::new(
            code::CA_STORE_UNREADABLE,
            format!("reading the stored trust contexts: {e}"),
        )
        .with("what", "contexts")
        .with("location", contexts.location())
        .with("error", e)
    })?;
    Ok(stored
        .into_iter()
        .filter_map(|s| s.read.ok())
        .filter(|(ctx, _)| ctx.namespace() == namespace)
        .max_by_key(|(ctx, _)| ctx.version())
        .map(|(ctx, data): (SignedTrustContext, Data)| (ctx, data.raw().clone())))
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
        let open_code = parameters
            .get("token")
            .and_then(|v| v.as_str())
            .and_then(|t| self.pairing.inner.invites.tokens().get(t))
            .filter(|e| e.info.pairing.is_some() && e.info.state == InviteState::Outstanding);
        if let Some(entry) = open_code {
            let key = ["request_name", "key"]
                .iter()
                .find_map(|k| state.data.get(*k).and_then(|v| v.as_str()))
                .unwrap_or_default();
            if let Err(refusal) = self.pairing.admit(&entry.id, key, Instant::now()) {
                tracing::warn!(target: "ca", code = %entry.id, reason = %refusal.reason, "pairing: request refused");
                let denial = format!("{}: {}", refusal.code, refusal.reason);
                return Box::pin(async move { Ok(ChallengeOutcome::Denied(denial)) });
            }
        }
        self.inner.verify(state, parameters)
    }

    fn can_attest(&self, kind: &str) -> bool {
        self.inner.can_attest(kind)
    }

    fn pending_parameters(
        &self,
        state: &ChallengeState,
    ) -> serde_json::Map<String, serde_json::Value> {
        self.inner.pending_parameters(state)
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
        // Per code: three requesting keys; the same key again is the same session.
        for key in ["k1", "k2", "k3", "k1"] {
            limits.admit(&policy, "c1", key, t0).unwrap();
        }
        let busy = limits.admit(&policy, "c1", "k4", t0).unwrap_err();
        assert_eq!(busy.code, code::PAIR_BUSY.code);
        assert_eq!(busy.next, ndn_cert::report::NextStep::RetryLater);
        assert_eq!(
            busy.params.get("limit").map(String::as_str),
            Some("per-code")
        );
        // Per CA: 30 a minute across codes (4 counted above).
        for i in 0..26 {
            limits
                .admit(&policy, &format!("c{}", 2 + i), "k", t0)
                .unwrap();
        }
        let busy = limits.admit(&policy, "c99", "k", t0).unwrap_err();
        assert_eq!(
            busy.params.get("limit").map(String::as_str),
            Some("per-minute")
        );
        // A minute on, the CA takes requests again.
        limits.admit(&policy, "c99", "k", t0 + MINUTE).unwrap();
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
}
