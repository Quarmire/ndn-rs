//! Following other devices (`docs/specs/notice.md`, Following): a number heard in the group is a
//! reason to look; what is held says what is owed; and every answer is checked before it is
//! kept.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::future::Either;
use ndn_object::{Value, VersionName, envelope};
use ndn_packet::{Data, Name, NameComponent, tlv_type};
use ndn_policy::{Admitted, MayAnnounce, PolicyId, Signer, is_final};
use ndn_refusal::{NextStep, Refused};
use ndn_security::cert_name::{is_cert_name, is_key_name, key_name_of};
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;
use ndn_security::{Certificate, check_fetchable};
use tokio_util::sync::CancellationToken;

use crate::log::{self, digest_of};
use crate::owed::{Owe, Queue, Rank, doubled};
use crate::rt::{self, Instant};
use crate::wire::{DEVICE_MAX, Notice, version_of};
use crate::{Group, Inner, NoticeAlert, record, refusal};

/// Asks in flight on this device, all groups together: for looks, and for owed names.
const LOOKS_MAX: usize = 64;
const OWED_MAX: usize = 64;
/// Of the latter, those for one person's notices.
const PER_PERSON_MAX: usize = 32;
/// Looks at once in one group at devices no accepted notice vouches for.
const STRANGERS_MAX: usize = 4;
/// The devices beside the announcer asked for a held copy.
pub(crate) const OTHERS_MAX: usize = 8;
/// The issuers fetched for one certificate.
const ISSUERS_MAX: usize = 4;
/// The pause after a look that brought nothing, doubling up to the longest.
const LOOK: Duration = Duration::from_secs(1);
const LOOK_MAX: Duration = Duration::from_secs(16);
/// When a copy of news is asked for: everybody hears of it at once, and who is asked may be
/// fetching it just then, and says nothing, or never have it.
const COPY_AT: [Duration; 4] = [
    Duration::ZERO,
    Duration::from_millis(250),
    Duration::from_millis(750),
    Duration::from_millis(1_750),
];
/// Claims kept per group: as many as the sync driver tracks devices.
const CLAIMS_MAX: usize = crate::PRODUCERS_MAX + 1;

/// What the group says of one device.
#[derive(Clone, Debug, Default)]
pub(crate) struct Claim {
    /// The number last heard. Nothing but a reason to look.
    high: u64,
    /// Looks in vain since its last accepted notice.
    tries: u32,
    pub until: Option<Instant>,
    asking: bool,
    /// When it was last looked at (a count).
    turn: u64,
    /// Ends the look under way.
    over: CancellationToken,
    /// Something changed during the look under way: no pause after it.
    eased: bool,
    /// The members asked for a copy already, until all were.
    asked: BTreeSet<Name>,
    /// Who gave a notice that couldn't be checked yet.
    giver: Option<Name>,
    /// Who gave notices that are none of its: asked last.
    false_ones: BTreeSet<Name>,
    /// Who gave the notices, by number and digest, that wait for a certificate since the last
    /// look began.
    waits: Vec<(Name, u64, [u8; 32])>,
}

impl Claim {
    /// What the looks in vain lacked is here: the next one waits for nothing.
    pub(crate) fn again(&mut self) {
        self.tries = 0;
        self.until = None;
    }

    /// The pause ends, and there is none after the look under way. Whether that is new.
    pub(crate) fn ease(&mut self) -> bool {
        let under_way = self.asking && !self.eased;
        self.eased = self.asking;
        self.until.take().is_some() || under_way
    }

    /// The same for the look under way: it goes on without it, whoever it still waits for.
    pub(crate) fn afresh(&mut self) {
        self.again();
        self.over.cancel();
    }
}

/// The asks in flight and whose turn is next.
#[derive(Debug, Default)]
pub(crate) struct Asks {
    looks: usize,
    turn: u64,
    owed: usize,
    per: HashMap<Name, usize>,
    /// The group last looked in, the person last served, and of each person the queue.
    group: Option<PolicyId>,
    person: Option<Name>,
    device: HashMap<Name, (PolicyId, Name)>,
    /// One search per certificate at a time.
    searches: HashMap<Name, Arc<tokio::sync::Mutex<()>>>,
}

#[cfg(test)]
impl Asks {
    /// Nothing is searched for or remembered as asked.
    pub(crate) fn idle(&self) -> bool {
        self.searches.is_empty() && self.owed == 0
    }

    /// The asks in flight for what is owed of `person`.
    pub(crate) fn of(&self, person: &Name) -> usize {
        self.per.get(person).copied().unwrap_or(0)
    }
}

/// Where something is asked: by its own name, or as this device's held copy.
type Source = Option<Name>;

/// Whether one of `of` ends well; the others are given up then.
async fn first_yes<F: Future<Output = Result<(), ()>> + Unpin>(of: Vec<F>) -> bool {
    !of.is_empty() && futures::future::select_ok(of).await.is_ok()
}

/// The next `n` of `members`, in their order and as they weren't `asked` yet; all over again once
/// every one was.
fn next_members(asked: &mut BTreeSet<Name>, members: &[Name], n: usize) -> Vec<Name> {
    let mut out = Vec::with_capacity(n);
    while out.len() < n && !members.is_empty() {
        let next = members.iter().find(|m| !asked.contains(*m));
        match next {
            Some(m) => {
                asked.insert(m.clone());
                out.push(m.clone());
            }
            None => asked.clear(),
        }
    }
    out
}

/// `of` with the device that just gave something first: it is within reach, and has it.
fn from_first(from: &Source, mut of: Vec<Source>) -> Vec<Source> {
    if from.is_some() {
        of.retain(|s| s != from);
        of.insert(0, from.clone());
    }
    of
}

/// What became of a received notice.
pub(crate) enum Took {
    /// Accepted, or held already.
    Yes,
    /// Its signer's certificate is missing, or another one may mend its refusal.
    Certificate(Name),
}

/// What became of one round for an owed name.
enum Round {
    Done,
    /// Still owed, after a pause.
    Again,
    /// Still owed once something happened.
    Park,
}

/// The first Name at or under which `n` is one of a trust context.
fn is_context(n: &Name) -> bool {
    n.components()
        .iter()
        .any(|c| c.typ == tlv_type::KEYWORD && c.value.as_ref() == TRUST_CONTEXT_KEYWORD)
}

/// The device of the key `key`.
fn device_of(key: &Name) -> Name {
    let c = key.components();
    let at = c
        .iter()
        .rposition(|c| c.typ == tlv_type::NAME_COMPONENT && c.value.as_ref() == b"KEY")
        .unwrap_or(c.len());
    Name::from_components(c[..at].iter().cloned())
}

impl Group {
    /// `device`'s notices that are owed: those missing below its highest.
    fn owes(&self, device: &Name) -> Vec<(Owe, Rank)> {
        let Some(log) = self.logs.get(device) else {
            return Vec::new();
        };
        log.missing(|k| self.may(k))
            .into_iter()
            .map(|(seq, d)| (Owe::Notice(seq, d), Rank(0, Reverse(seq), 0)))
            .collect()
    }

    /// Where something of `announcer` is asked, in turn: what last served it, its name, its own
    /// held copy, then other announcing devices', the owner's first.
    fn sources(&self, announcer: Option<&Name>, me: &Name) -> Vec<Source> {
        let mut out: Vec<Source> = vec![None];
        out.extend(announcer.filter(|d| *d != me).map(|d| Some(d.clone())));
        let (mut owners, mut others): (Vec<Name>, Vec<Name>) = (self.devices().into_iter())
            .filter(|d| d != me && Some(d) != announcer)
            .partition(|d| self.person_of(d).as_ref() == Some(&self.p.owner));
        fastrand::shuffle(&mut others);
        owners.append(&mut others);
        owners.truncate(OTHERS_MAX);
        out.extend(owners.into_iter().map(Some));
        if let Some(b) = announcer.and_then(|d| self.best.get(d))
            && let Some(at) = out.iter().position(|s| s == b)
        {
            let b = out.remove(at);
            out.insert(0, b);
        }
        out
    }
}

impl Inner {
    /// An entry of the group's vector: `device` may have a notice `high`.
    pub(crate) fn claimed(&self, p: &PolicyId, device: &Name, high: u64) {
        let mut st = self.st.lock();
        let Some(g) = st.groups.get_mut(p) else {
            return;
        };
        let Some(w) = g.person_of(device) else {
            return;
        };
        let below = &device.components()[w.len()..];
        if !(1..=3).contains(&below.len())
            || below.iter().any(|c| c.typ == tlv_type::KEYWORD)
            || device.is_host_scoped()
            || device.encode_to_tlv().len() > DEVICE_MAX
        {
            return;
        }
        if !g.claims.contains_key(device) && g.claims.len() >= CLAIMS_MAX {
            let vouched = g.vouched.lock().clone();
            // The one that brought nothing most often: a new device keeps its turn.
            let gone = (g.claims.iter())
                .filter(|(d, c)| !c.asking && !vouched.contains(*d))
                .max_by_key(|(_, c)| c.tries)
                .map(|(d, _)| d.clone());
            let Some(gone) = gone else {
                return;
            };
            g.claims.remove(&gone);
        }
        g.claims.entry(device.clone()).or_default().high = high;
        drop(st);
        self.wake.notify_one();
    }

    /// Draw anew what is owed in `p`: what held notices lack, what held versions wait for, what
    /// the host wants, and the values that judging or giving needs.
    pub(crate) async fn requeue(&self, p: &PolicyId) {
        let mut wanted = self.policy.wanted(p);
        // The lists in force are held whole, for members who come while the owner is away.
        for h in self.policy.policy_heads(p).await.unwrap_or_default() {
            wanted.extend(self.policy.acl_of(&h).map(|a| (a, None)));
        }
        let asked: Vec<Name> = {
            let st = self.st.lock();
            let Some(g) = st.groups.get(p) else {
                return;
            };
            g.asked.keys().cloned().collect()
        };
        let judging = wanted.len();
        wanted.extend(asked.iter().cloned().map(|n| (n, None)));
        let mut by: BTreeMap<Name, Vec<(Owe, Rank)>> = BTreeMap::new();
        let mut contexts = Vec::new();
        let mut had = Vec::new();
        for (at, (name, writer)) in wanted.into_iter().enumerate() {
            let w = writer.unwrap_or_else(|| p.owner.clone());
            if name.is_host_scoped() {
                continue;
            }
            // Senders write what their versions wait for: a writer's own, and the owner's, or
            // they could make every follower ask for any name.
            if !name.has_prefix(&w) && !name.has_prefix(&p.owner) && !asked.contains(&name) {
                continue;
            }
            let what = if is_context(&name) {
                contexts.push(name.clone());
                had.push(name);
                continue;
            } else if let Ok(v) = VersionName::parse(name.clone()) {
                match self.lacks(&v, at < judging).await {
                    Some(o) => o,
                    None => {
                        had.push(name);
                        continue;
                    }
                }
            } else if name.has_prefix(&w) && (is_key_name(&name) || is_cert_name(&name)) {
                Owe::Cert(name)
            } else {
                had.push(name);
                continue;
            };
            by.entry(w)
                .or_default()
                .push((what, Rank(1, Reverse(u64::MAX), at)));
        }
        let mut st = self.st.lock();
        let Some(g) = st.groups.get_mut(p) else {
            return;
        };
        // Told of by a device: it is asked too, and first.
        let told: HashMap<Name, Name> = (contexts.iter())
            .filter_map(|c| Some((c.clone(), g.asked.get(c)?.clone()?)))
            .collect();
        g.asked.retain(|n, _| !had.contains(n));
        // Each queue once: what is still wanted keeps its pause, or the ask in flight.
        for ((w, _), q) in g.owed.iter_mut().filter(|((w, d), _)| w == d) {
            q.reset(|_| true, by.remove(w).unwrap_or_default());
        }
        for (w, of) in by {
            g.owed
                .entry((w.clone(), w))
                .or_default()
                .reset(|_| true, of);
        }
        self.fill(g);
        for d in g.logs.keys().cloned().collect::<Vec<_>>() {
            let Some(w) = g.person_of(&d) else { continue };
            let of = g.owes(&d);
            g.owed
                .entry((w, d))
                .or_default()
                .reset(|o| matches!(o, Owe::Notice(..)), of);
        }
        let sources: Vec<Name> = g
            .sources(None, &self.device)
            .into_iter()
            .flatten()
            .collect();
        // Once, and again when there are other devices to ask.
        let n = g.devices().len();
        let news: Vec<Name> = (contexts.into_iter())
            .filter(|c| g.contexts.insert(c.clone(), n) != Some(n) || told.contains_key(c))
            .collect();
        drop(st);
        for n in news {
            let mut of = sources.clone();
            if let Some(d) = told.get(&n) {
                of.retain(|x| x != d);
                of.insert(0, d.clone());
            }
            self.contexts.want(&n, of);
        }
    }

    /// What is missing of the version `v` here: itself, or its value. `judging`: the policy
    /// waits for it.
    async fn lacks(&self, v: &VersionName, judging: bool) -> Option<Owe> {
        match self.objects.store().fetch(v.name()) {
            Ok(None) => Some(Owe::Version(v.name().clone())),
            // Forgotten by the person: not fetched back. A list that went with its key is, once
            // something names it.
            Err(_) => {
                let again = self.policy.takes_again(v.name()).await;
                again.then(|| Owe::Version(v.name().clone()))
            }
            Ok(Some(_)) => match self.objects.value(v, None).await {
                Ok(_) if v.keyword() != b"pol" => None,
                Ok(_) if !judging && !self.policy.is_unread(v.name()) => None,
                // Held whole and not read: its body is at another admission.
                _ => Some(Owe::Value(v.name().clone())),
            },
        }
    }

    /// Start what may be asked now.
    pub(crate) fn ask(self: &Arc<Self>) {
        let now = Instant::now();
        self.look_for_own();
        {
            let mut st = self.st.lock();
            for g in st.groups.values_mut() {
                g.ends_pauses(now);
                for c in g.claims.values_mut() {
                    if c.until.is_some_and(|u| u <= now) {
                        c.until = None;
                    }
                }
                g.owed.values_mut().for_each(|q| q.wake(now));
            }
        }
        while let Some((p, look)) = self.next_look() {
            let i = Arc::clone(self);
            rt::spawn(async move { i.run_look(p, look).await });
        }
        while let Some((p, person, d, (what, news))) = self.next_owed() {
            let i = Arc::clone(self);
            rt::spawn(async move { i.run_owed(p, person, d, what, news).await });
        }
    }

    /// A vector that names this device above what it holds: notices it lost, which members may
    /// have. A device that only reads ignores it.
    fn look_for_own(&self) {
        let mut st = self.st.lock();
        for g in st.groups.values_mut() {
            let high = g.observed.as_ref().and_then(|o| o.seq_for(&self.device));
            if g.own == MayAnnounce::Yes
                && let Some(high) = high
                && high > g.publish.announced
            {
                g.claims.entry(self.device.clone()).or_default().high = high;
            }
        }
    }
}

/// One look at a device.
struct Look {
    device: Name,
    next: u64,
    /// The claimed number, when it is asked too.
    high: Option<u64>,
    /// Whom a held copy is asked of, one after the other: announcing devices, or the device
    /// itself.
    others: Vec<Name>,
    /// What it lacks came: the next look begins at once.
    over: CancellationToken,
}

impl Inner {
    /// The next look, groups in turn.
    fn next_look(&self) -> Option<(PolicyId, Look)> {
        let mut st = self.st.lock();
        let st = &mut *st;
        if st.asks.looks >= LOOKS_MAX {
            return None;
        }
        let last = st.asks.group.clone();
        let mut order: Vec<PolicyId> = st.groups.keys().cloned().collect();
        let split = order.partition_point(|p| last.as_ref().is_some_and(|l| p <= l));
        order.rotate_left(split);
        for p in order {
            let g = st.groups.get_mut(&p)?;
            let vouched = g.vouched.lock().clone();
            let strangers = (g.claims.iter())
                .filter(|(d, c)| c.asking && !vouched.contains(*d))
                .count();
            // The one not looked at for longest: invented names take one turn each.
            let due = (g.claims.iter())
                .filter(|(d, c)| {
                    !c.asking
                        && c.until.is_none()
                        && (vouched.contains(*d) || strangers < STRANGERS_MAX)
                        && g.person_of(d).is_some()
                        && c.high > g.highest(d)
                })
                .min_by_key(|(_, c)| c.turn);
            let Some(device) = due.map(|(d, _)| d.clone()) else {
                continue;
            };
            // After a new key none of the old one's counts, and the device goes on above them.
            // This one may lack some or all, so it asks for the claimed number at every look too.
            let counts = g.highest(&device) > 0;
            let next = g.end(&device) + 1;
            let mut others: Vec<Name> = (g.devices().into_iter())
                .filter(|d| *d != device && *d != self.device)
                .collect();
            // Invented names are all new: no one member is asked for them all.
            if !vouched.contains(&device) {
                fastrand::shuffle(&mut others);
            }
            st.asks.turn += 1;
            let c = g.claims.get_mut(&device)?;
            c.false_ones.retain(|d| others.contains(d));
            others.sort_by_key(|d| c.false_ones.contains(d));
            c.asking = true;
            c.turn = st.asks.turn;
            c.over = CancellationToken::new();
            c.waits.clear();
            let first = c.tries == 0 || !counts;
            let look = Look {
                next,
                high: (first && c.high != next).then_some(c.high),
                // Every second look the device itself: its name may bring nothing for good, when
                // a relay keeps a forgery there that every forwarder behind it drops.
                others: if c.tries % 2 == 1 && device != self.device {
                    vec![device.clone()]
                } else {
                    if let Some(d) = c.giver.take().filter(|d| !c.false_ones.contains(d)) {
                        others.retain(|x| *x != d);
                        c.asked.remove(&d);
                        others.insert(0, d);
                    }
                    let asks = if c.tries == 0 { COPY_AT.len() } else { 1 };
                    next_members(&mut c.asked, &others, asks)
                },
                over: c.over.clone(),
                device,
            };
            st.asks.group = Some(p.clone());
            st.asks.looks += 1;
            return Some((p, look));
        }
        None
    }

    async fn run_look(self: Arc<Self>, p: PolicyId, look: Look) {
        let had = tokio::select! {
            had = self.look_at(&p, &look) => had,
            () = look.over.cancelled() => false,
        };
        {
            let mut st = self.st.lock();
            st.asks.looks -= 1;
            if let Some(g) = st.groups.get_mut(&p)
                && let Some(x) = g.claims.get_mut(&look.device)
            {
                x.asking = false;
                if had {
                    x.again();
                } else if !look.over.is_cancelled() {
                    let eased = std::mem::take(&mut x.eased);
                    x.until = (!eased).then(|| Instant::now() + doubled(LOOK, x.tries, LOOK_MAX));
                    x.tries += 1;
                }
            }
        }
        self.wake.notify_one();
    }

    /// Whether a look brings a notice that is accepted.
    async fn look_at(&self, p: &PolicyId, look: &Look) -> bool {
        let own = look.device == self.device;
        let gid = crate::wire::gid_of(p);
        // One ask: whether it brought a notice that is accepted, and one that waits for a
        // certificate.
        let judged = |from: Source, seq: u64, got: Option<Bytes>| {
            let (i, device) = (self, &look.device);
            async move {
                let Some(w) = got else {
                    return (false, None, false);
                };
                match i.accept(p, device, &w, &from).await {
                    Ok(Took::Yes) => (true, None, true),
                    Ok(Took::Certificate(key)) => (false, Some((key, w, from)), true),
                    Err(e) => {
                        tracing::debug!(%device, seq, why = %e.why, "notice refused");
                        // What this device lacks is nobody's fault.
                        if !matches!(e.reason.next(), NextStep::FixLocal | NextStep::RetryLater) {
                            i.gave_a_false_one(p, device, &from);
                        }
                        (false, None, true)
                    }
                }
            }
        };
        let one = |from: Source, seq: u64| {
            let at = Notice::name_of(&look.device, &gid, seq);
            let judged = &judged;
            async move {
                let got = self.brought(p, &from, &at, None).await;
                judged(from, seq, got).await
            }
        };
        let of = |seq: u64| {
            let one = &one;
            async move {
                if own {
                    // Only members have what this device lost.
                    return match look.others.first().cloned() {
                        Some(h) => vec![one(Some(h), seq).await],
                        None => Vec::new(),
                    };
                }
                let first = one(None, seq).await;
                if first.0 || !first.2 {
                    return vec![first];
                }
                // Something came that does not count: past the caches, from the device itself.
                vec![first, one(Some(look.device.clone()), seq).await]
            }
        };
        let claimed = async {
            match look.high {
                Some(h) => of(h).await,
                None => Vec::new(),
            }
        };
        // Whether one that waits for a certificate is accepted once that was looked for.
        let sought = |(key, w, from): (Name, Bytes, Source)| {
            let (i, device) = (self, &look.device);
            async move {
                let yes = i.seek(p, device, key, w, &from).await;
                if !yes && !look.over.is_cancelled() {
                    i.gave_a_false_one(p, device, &from);
                }
                yes
            }
        };
        // Each is judged for itself as it comes, and only an accepted one ends the look: one
        // that is false, or names a key nobody has, delays nothing. At most one certificate is
        // looked for per ask.
        let copies = async {
            let mut asks = Vec::new();
            for (after, holder) in COPY_AT.into_iter().zip(look.others.clone()) {
                let (one, sought) = (&one, &sought);
                asks.push(Box::pin(async move {
                    if !after.is_zero() {
                        rt::sleep(after).await;
                    }
                    let (yes, waits, _) = one(Some(holder), look.next).await;
                    let yes = match waits {
                        Some(w) => sought(w).await,
                        None => yes,
                    };
                    yes.then_some(()).ok_or(())
                }));
            }
            !own && first_yes(asks).await
        };
        let names = async {
            let (a, b) = futures::join!(of(look.next), claimed);
            let came: Vec<_> = a.into_iter().chain(b).collect();
            if came.iter().any(|x| x.0) {
                return true;
            }
            let mut searches = Vec::new();
            for w in came.into_iter().filter_map(|x| x.1) {
                let sought = &sought;
                searches.push(Box::pin(
                    async move { sought(w).await.then_some(()).ok_or(()) },
                ));
            }
            first_yes(searches).await
        };
        // Either way is enough: a source that says nothing holds up no notice that came.
        futures::pin_mut!(names, copies);
        match futures::future::select(names, copies).await {
            Either::Left((yes, rest)) => yes || rest.await,
            Either::Right((yes, rest)) => yes || rest.await,
        }
    }

    /// `from` gave a notice of `device` that is none: it is asked last for that device's.
    fn gave_a_false_one(&self, p: &PolicyId, device: &Name, from: &Source) {
        let mut st = self.st.lock();
        if let Some(d) = from
            && let Some(c) = st.groups.get_mut(p).and_then(|g| g.claims.get_mut(device))
        {
            c.false_ones.insert(d.clone());
        }
    }

    /// The packet `name` as `from` gives it.
    async fn brought(
        &self,
        p: &PolicyId,
        from: &Source,
        name: &Name,
        digest: Option<[u8; 32]>,
    ) -> Option<Bytes> {
        let left = self.st.lock().groups.get(p)?.left.clone();
        let ask = async {
            match from {
                None => self.net.fetch(name, digest).await,
                Some(h) => self.net.fetch_held(h, name, digest).await,
            }
        };
        let began = Instant::now();
        let got = tokio::select! {
            r = ask => r.ok(),
            () = left.cancelled() => None,
        };
        tracing::trace!(
            me = %self.device,
            of = %from.as_ref().unwrap_or(&Name::root()),
            %name,
            after = ?began.elapsed(),
            came = got.is_some(),
            "asked"
        );
        got
    }

    /// The held copy of these octets, just heard of, that `holder` gives: asked for a few times,
    /// as it may have it a moment later only. No ask is given up for the next.
    async fn copy_of_news(
        &self,
        p: &PolicyId,
        holder: &Source,
        name: &Name,
        digest: [u8; 32],
    ) -> Option<Bytes> {
        let asks = COPY_AT.map(|after| {
            Box::pin(async move {
                if !after.is_zero() {
                    rt::sleep(after).await;
                }
                let got = self.brought(p, holder, name, Some(digest)).await;
                got.ok_or(())
            })
        });
        let got = futures::future::select_ok(asks).await;
        got.ok().map(|(w, _)| w)
    }

    /// Whether `from` brought the notice `name` of `device`, and it is accepted.
    async fn notice_from(
        &self,
        p: &PolicyId,
        device: &Name,
        from: &Source,
        name: &Name,
        digest: Option<[u8; 32]>,
    ) -> bool {
        match self.brought(p, from, name, digest).await {
            Some(w) => self.accept_or_seek(p, device, w, from).await,
            None => false,
        }
    }

    /// Accept the notice `wire`, looking for its signer's certificate over one round of sources
    /// when that is what it lacks.
    pub(crate) async fn accept_or_seek(
        &self,
        p: &PolicyId,
        device: &Name,
        wire: Bytes,
        from: &Source,
    ) -> bool {
        match self.accept(p, device, &wire, from).await {
            Ok(Took::Yes) => true,
            Ok(Took::Certificate(key)) => self.seek(p, device, key, wire, from).await,
            Err(e) => {
                tracing::debug!(%device, why = %e.why, "notice refused");
                false
            }
        }
    }

    /// Look for the certificate `key` over one round of sources, for the waiting notice `wire`
    /// that `giver` gave. Whether that is accepted then. The giver is asked at once; the others
    /// by one search for all that wait for the key, so that no false notice naming it keeps a
    /// true one waiting.
    async fn seek(
        &self,
        p: &PolicyId,
        device: &Name,
        key: Name,
        wire: Bytes,
        giver: &Source,
    ) -> bool {
        let person = {
            let st = self.st.lock();
            st.groups.get(p).and_then(|g| g.person_of(device))
        };
        let Some(person) = person else { return false };
        // Whether it is accepted by what `from` has; `None` while another one may do.
        let by = |from: Source| {
            let (person, key, wire) = (&person, &key, &wire);
            async move {
                let brought = self.certificates_from(p, &from, person, key).await;
                if brought.is_empty() {
                    return None;
                }
                let again = self.accept(p, device, wire, giver).await;
                self.sort(p, key, brought).await;
                match again {
                    Ok(Took::Yes) => Some(true),
                    Ok(Took::Certificate(_)) => None,
                    Err(_) => Some(false),
                }
            }
        };
        if giver.is_some()
            && let Some(took) = by(giver.clone()).await
        {
            return took;
        }
        let search = {
            let mut st = self.st.lock();
            Arc::clone(st.asks.searches.entry(key.clone()).or_default())
        };
        let one = search.lock().await;
        // Another packet's search may have ended meanwhile.
        let mut took = matches!(self.accept(p, device, &wire, giver).await, Ok(Took::Yes));
        for from in self.sources_of(p, Some(device)) {
            if took {
                break;
            }
            if from.is_some() && from == *giver {
                continue;
            }
            match by(from).await {
                Some(yes) => {
                    took = yes;
                    break;
                }
                None => continue,
            }
        }
        drop(one);
        self.searched(&key, search);
        took
    }

    /// Check a notice of `device` that `from` gave and keep it: the shape, the signature, who may
    /// announce, then the Names. Nothing of a refused one stays. Who gave it counts for nothing
    /// but whom to ask first for the rest.
    pub(crate) async fn accept(
        &self,
        p: &PolicyId,
        device: &Name,
        wire: &Bytes,
        from: &Source,
    ) -> Result<Took, Refused> {
        let (n, h) = log::read(wire)?;
        if n.device != *device || n.gid != crate::wire::gid_of(p) || !h.key.has_prefix(device) {
            return Err(refusal::malformed(format_args!(
                "it is no notice of {device} in this group, or its key is not that device's"
            )));
        }
        let person = {
            let st = self.st.lock();
            let g = st
                .groups
                .get(p)
                .ok_or_else(|| refusal::local("the collection is not joined"))?;
            // Held already; of a key in doubt it is checked again, and is no answer until its
            // certificate is.
            let held = (g.logs.get(device)).is_some_and(|l| l.holds(n.seq, &h.digest));
            if held && g.may(&h.key) == MayAnnounce::Yes {
                return Ok(Took::Yes);
            }
            if !held && (g.logs.get(device)).is_some_and(|l| l.full_at(n.seq, |k| g.may(k))) {
                return Err(refusal::malformed(
                    "enough other notices of this number are held to show that they differ",
                ));
            }
            g.person_of(device)
                .ok_or_else(|| refusal::not_announcer(device))?
        };
        // Before any certificate is asked for: a key that may not announce whatever certifies it.
        let Some(context) = self.validator.keyring().held(&person) else {
            let sources = from_first(from, self.sources_of(p, Some(device)));
            let of = person.append_component(NameComponent::keyword(Bytes::from_static(
                TRUST_CONTEXT_KEYWORD,
            )));
            self.contexts
                .want(&of, sources.into_iter().flatten().collect());
            if let Some(c) = (self.st.lock().groups.get_mut(p))
                .and_then(|g| g.claims.get_mut(device))
                .filter(|c| c.giver.is_none())
            {
                c.giver.clone_from(from);
            }
            return Err(refusal::local(format_args!(
                "the trust context {of} is not held; it is asked for"
            )));
        };
        let revoked = context.is_revoked(&h.key);
        let named = Signer {
            key: h.key.clone(),
            device: device.clone(),
            person,
            key_digest: [0; 32],
        };
        if revoked || self.policy.may_announce(p, &named).await? == MayAnnounce::No {
            return Err(refusal::not_announcer(device));
        }
        let signer = match self.policy.authenticate_packet(wire).await {
            Ok(s) => s,
            // Missing, not the right one, lapsed, or of a revoked issuer.
            Err(e)
                if (e.reason.next() == NextStep::RetryLater)
                    || (e.reason.next() == NextStep::AskOwner
                        && matches!(e.reason.n(), 33 | 34 | 38)) =>
            {
                if let Some(d) = from
                    && let Some(c) =
                        (self.st.lock().groups.get_mut(p)).and_then(|g| g.claims.get_mut(device))
                {
                    let one = (d.clone(), n.seq, h.digest);
                    if !c.waits.contains(&one) {
                        c.waits.push(one);
                    }
                }
                return Ok(Took::Certificate(h.key));
            }
            Err(e) => return Err(e),
        };
        if signer.device != *device
            || self.policy.may_announce(p, &signer).await? != MayAnnounce::Yes
        {
            return Err(refusal::not_announcer(device));
        }
        n.check_names(&signer.person, &p.owner)?;
        let count = {
            let mut st = self.st.lock();
            st.count += 1;
            st.count
        };
        // Before the notice, which a restart finds by its device's record only.
        self.records.insert(
            record("dev", &n.gid, Some(device)),
            Bytes::copy_from_slice(&count.to_be_bytes()),
        );
        self.objects.store().insert(wire.clone())?;
        self.keep_signer(&h.key);
        let owed = self.unsettled(n.seq, &n.names);
        let mut st = self.st.lock();
        let Some(g) = st.groups.get_mut(p) else {
            return Ok(Took::Yes);
        };
        // One more who may have what the others don't.
        g.ease |= !g.knows(&signer.person);
        g.may.insert(h.key.clone(), MayAnnounce::Yes);
        let may = &g.may;
        let of = |k: &Name| may.get(k).copied().unwrap_or(MayAnnounce::NotYet);
        let taken = h.digest;
        let log = g.logs.entry(device.clone()).or_default();
        let whole = log.live(of).whole;
        let forked = log.insert(n.seq, h, of);
        g.accepted.insert(device.clone(), count);
        if from.is_some() {
            g.best.insert(device.clone(), from.clone());
        }
        g.vouch();
        // A fork or its last missing notice may leave names on a branch cut off.
        let may = &g.may;
        let of = |k: &Name| may.get(k).copied().unwrap_or(MayAnnounce::NotYet);
        let now = g.logs.entry(device.clone()).or_default().live(of).whole;
        g.publish.check_all |= forked || (now && !whole);
        if let Some((top, _)) = g.logs.get(device).and_then(|l| l.highest(|k| g.may(k))) {
            let _ = g.acks.send((device.clone(), top));
        }
        if let Some(c) = g.claims.get_mut(device) {
            c.again();
            c.asked.clear();
            c.giver = None;
            // Others gave something else instead of this one.
            let (same, rest) = (std::mem::take(&mut c.waits).into_iter())
                .partition::<Vec<_>, _>(|(_, seq, _)| *seq == n.seq);
            c.waits = rest;
            let other = same.into_iter().filter(|(_, _, digest)| *digest != taken);
            c.false_ones.extend(other.map(|(d, _, _)| d));
        }
        if *device == self.device {
            // This device's own, lost and given back: the count goes on above it.
            g.publish.announced = g.publish.announced.max(n.seq);
        }
        self.fill(g);
        let settled = &g.settled;
        let q = g.owed.entry((signer.person, device.clone())).or_default();
        for (o, r) in owed {
            if !matches!(&o, Owe::Version(v) if digest_of(v).is_some_and(|d| settled.contains(&d)))
            {
                q.add(o, r);
            }
        }
        let missing = g.owes(device);
        if let Some(w) = g.person_of(device) {
            g.owed
                .entry((w, device.clone()))
                .or_default()
                .reset(|o| matches!(o, Owe::Notice(..)), missing);
        }
        if forked {
            let (device, seq) = (device.clone(), n.seq);
            Self::alert(&mut st, NoticeAlert::Forked { device, seq });
        }
        drop(st);
        self.wake.notify_one();
        Ok(Took::Yes)
    }

    /// Owe what the held notices of each device list and nobody owed yet: after a restart, and
    /// when its person may announce again.
    pub(crate) fn fill(&self, g: &mut Group) {
        for (d, log) in &g.logs {
            let Some(w) = g.person_of(d) else { continue };
            let at = (w, d.clone());
            if g.owed.contains_key(&at) {
                continue;
            }
            let mut q = Queue::default();
            for (seq, h) in log.iter() {
                for (o, r) in self.unsettled(seq, &h.names) {
                    q.add(o, r);
                }
            }
            g.owed.insert(at, q);
        }
    }

    /// Of the versions `names` that the notice `seq` lists, those not settled, with their places.
    fn unsettled(&self, seq: u64, names: &[Name]) -> Vec<(Owe, Rank)> {
        names
            .iter()
            .enumerate()
            .filter_map(|(at, full)| {
                let (v, digest) = version_of(full)?;
                // Nearly all of them, at an opening: known in memory, so the store isn't read.
                if self.policy.holds(full) {
                    return None;
                }
                let copies = self.objects.store().copies(v.name()).unwrap_or_default();
                let gone = matches!(self.objects.store().forgotten(full), Ok(Some(_)) | Err(_));
                // Known and no copy held: kept as a tombstone or by its Name.
                let reduced = copies.is_empty() && self.policy.known(&v);
                if copies.contains(&digest) || gone || reduced {
                    return None;
                }
                let class = if v.keyword() == b"obj" { 2 } else { 1 };
                Some((Owe::Version(full.clone()), Rank(class, Reverse(seq), at)))
            })
            .collect()
    }
}

impl Group {
    /// The highest number held of a notice of `device` that may count.
    pub(crate) fn highest(&self, device: &Name) -> u64 {
        self.logs
            .get(device)
            .and_then(|l| l.highest(|k| self.may(k)))
            .map_or(0, |(s, _)| s)
    }

    /// The number `device`'s next notice follows, as far as is held.
    fn end(&self, device: &Name) -> u64 {
        (self.logs.get(device))
            .and_then(|l| l.end(|k| self.may(k)))
            .map_or(0, |(s, _)| s)
    }
}

impl Inner {
    /// The next owed name to ask for, and whether for the first time: persons in turn, and a
    /// person's devices in turn.
    fn next_owed(&self) -> Option<(PolicyId, Name, Name, (Owe, bool))> {
        let mut st = self.st.lock();
        let st = &mut *st;
        if st.asks.owed >= OWED_MAX {
            return None;
        }
        let mut open: BTreeMap<Name, Vec<(PolicyId, Name)>> = BTreeMap::new();
        for (p, g) in &st.groups {
            for ((w, d), q) in &g.owed {
                if g.asks_for(w, d)
                    && q.has_ready()
                    && st.asks.per.get(w).copied().unwrap_or(0) < PER_PERSON_MAX
                {
                    let of = open.entry(w.clone()).or_default();
                    of.push((p.clone(), d.clone()));
                }
            }
        }
        let after = |last: Option<&Name>, w: &Name| last.is_none_or(|l| w > l);
        let person = open
            .keys()
            .find(|w| after(st.asks.person.as_ref(), w))
            .or_else(|| open.keys().next())?
            .clone();
        let of = open.remove(&person)?;
        let last = st.asks.device.get(&person);
        let (p, d) = of
            .iter()
            .find(|x| last.is_none_or(|l| *x > l))
            .or(of.first())?
            .clone();
        let q = (st.groups.get_mut(&p)?.owed).get_mut(&(person.clone(), d.clone()))?;
        let what = q.start()?;
        st.asks.owed += 1;
        *st.asks.per.entry(person.clone()).or_default() += 1;
        st.asks.person = Some(person.clone());
        st.asks
            .device
            .insert(person.clone(), (p.clone(), d.clone()));
        Some((p, person, d, what))
    }

    async fn run_owed(self: Arc<Self>, p: PolicyId, person: Name, d: Name, what: Owe, news: bool) {
        let round = match &what {
            Owe::Notice(seq, digest) => self.fetch_notice(&p, &d, *seq, *digest).await,
            Owe::Version(name) => self.fetch_version(&p, &person, &d, name, news).await,
            Owe::Value(name) => self.fetch_value(&p, name).await,
            Owe::Cert(key) => self.fetch_certificate(&p, &person, key).await,
        };
        {
            let mut st = self.st.lock();
            st.asks.owed -= 1;
            if let Some(n) = st.asks.per.get_mut(&person) {
                *n -= 1;
                if *n == 0 {
                    st.asks.per.remove(&person);
                }
            }
            if let Some(q) = (st.groups.get_mut(&p)).and_then(|g| g.owed.get_mut(&(person, d))) {
                match round {
                    Round::Done => q.remove(&what),
                    Round::Again => q.missed(&what, Instant::now()),
                    Round::Park => q.park(&what),
                }
            }
        }
        self.wake.notify_one();
    }

    fn sources_of(&self, p: &PolicyId, announcer: Option<&Name>) -> Vec<Source> {
        let st = self.st.lock();
        (st.groups.get(p)).map_or_else(Vec::new, |g| g.sources(announcer, &self.device))
    }

    /// Where the owed `name` is asked: of the device that told the host of it first.
    fn sources_for(&self, p: &PolicyId, announcer: Option<&Name>, name: &Name) -> Vec<Source> {
        let st = self.st.lock();
        let Some(g) = st.groups.get(p) else {
            return Vec::new();
        };
        let mut out = g.sources(announcer, &self.device);
        if let Some(by @ Some(_)) = g.asked.get(name) {
            out.retain(|s| s != by);
            out.insert(0, by.clone());
        }
        out
    }

    /// `from` served something of `announcer`: it goes first next time.
    fn served(&self, p: &PolicyId, announcer: &Name, from: Source) {
        if let Some(g) = self.st.lock().groups.get_mut(p) {
            g.best.insert(announcer.clone(), from);
        }
    }

    async fn fetch_notice(
        &self,
        p: &PolicyId,
        d: &Name,
        seq: u64,
        digest: Option<[u8; 32]>,
    ) -> Round {
        let at = Notice::name_of(d, &crate::wire::gid_of(p), seq);
        for from in self.sources_of(p, Some(d)) {
            // Its own name leads back to this device: only members have what it lost.
            if from.is_none() && *d == self.device {
                continue;
            }
            if self.notice_from(p, d, &from, &at, digest).await {
                self.served(p, d, from);
                return Round::Done;
            }
        }
        Round::Again
    }

    /// Fetch the version `name`: a full name of `announcer`'s notice, or a version's own Name;
    /// `news`: it wasn't asked for before.
    async fn fetch_version(
        &self,
        p: &PolicyId,
        person: &Name,
        announcer: &Name,
        name: &Name,
        news: bool,
    ) -> Round {
        let (at, digest) = match version_of(name) {
            Some((v, d)) => (v.name().clone(), Some(d)),
            None => (name.clone(), None),
        };
        if let Some(d) = digest
            && let Some((v, _)) = version_of(name)
        {
            // A copy that waited may have been taken in since.
            let copies = self.objects.store().copies(v.name()).unwrap_or_default();
            if copies.contains(&d)
                || self.policy.holds(name)
                || (copies.is_empty() && self.policy.known(&v))
            {
                return Round::Done;
            }
        }
        // What a held version waits for is charged to its writer, who is no device.
        let from = Some(announcer).filter(|d| *d != person);
        let mut round = Round::Again;
        for (turn, source) in (self.sources_for(p, from, name).into_iter()).enumerate() {
            let got = match digest {
                // Who gave the notice may still be fetching what it names.
                Some(d) if news && turn == 0 && source.is_some() => {
                    self.copy_of_news(p, &source, &at, d).await
                }
                _ => self.brought(p, &source, &at, digest).await,
            };
            let Some(wire) = got else {
                continue;
            };
            match self.take(p, wire).await {
                Ok(true) => {
                    self.settle(p, digest);
                    if let Some(d) = from {
                        self.served(p, d, source);
                    }
                    // A bare name is owed until nothing waits for it ([`Inner::requeue`]).
                    return if digest.is_some() {
                        Round::Done
                    } else {
                        Round::Again
                    };
                }
                // Kept for later: another copy of these octets says no more, but at a bare name
                // the next source may hold others.
                Ok(false) if digest.is_some() => return Round::Again,
                Ok(false) => {}
                Err(e) => {
                    tracing::debug!(%name, why = %e.why, "version refused");
                    if is_final(&e)
                        || e.reason == ndn_refusal::Reason::new(NextStep::FixRequest, 97)
                    {
                        if digest.is_some() {
                            self.settle(p, digest);
                            return Round::Done;
                        }
                        // A forgery at a bare name: these octets, not the name.
                        continue;
                    }
                    if e.reason == ndn_refusal::Reason::new(NextStep::AskOwner, 38) {
                        round = Round::Park;
                    }
                    if digest.is_some() {
                        return round;
                    }
                }
            }
        }
        round
    }

    fn settle(&self, p: &PolicyId, digest: Option<[u8; 32]>) {
        if let (Some(d), Some(g)) = (digest, self.st.lock().groups.get_mut(p)) {
            g.settled.insert(d);
        }
    }

    /// Admit a version of `p`. Whether it needs no more fetching.
    async fn take(&self, p: &PolicyId, wire: Bytes) -> Result<bool, Refused> {
        let env = envelope(&wire)?;
        let of = match &env.policy {
            None => PolicyId::of(&env.name),
            Some(pv) => PolicyId::of(&VersionName::parse(pv.clone())?),
        };
        if of != *p {
            return Err(refusal::not_listable(
                env.name.name(),
                "it is a version of another collection",
            ));
        }
        let key = log::locator(&wire);
        let r = self.policy.admit(wire).await;
        self.st.lock().judge = true;
        let taken = !matches!(r?, Admitted::Pending { .. });
        if let Some(key) = key.filter(|_| taken) {
            self.keep_signer(&key);
        }
        Ok(taken)
    }

    /// Fetch the pieces of the held version `name`, then let the policy read it.
    async fn fetch_value(&self, p: &PolicyId, name: &Name) -> Round {
        let Ok(v) = VersionName::parse(name.clone()) else {
            return Round::Done;
        };
        let Some(left) = self.st.lock().groups.get(p).map(|g| g.left.clone()) else {
            return Round::Done;
        };
        let holders = (self.sources_for(p, None, name).into_iter().flatten()).collect();
        let net = self.net.with_sources(holders);
        let value = tokio::select! {
            v = self.objects.value(&v, Some(&net)) => v,
            () = left.cancelled() => return Round::Done,
        };
        match value {
            Ok(Value::Plain(_) | Value::Sealed { .. }) => {}
            Err(e) if e.reason.next() == NextStep::RetryLater => return Round::Again,
            // It never joins: its admission says what it is.
            Err(_) => {}
        }
        if v.keyword() == b"pol"
            && let Ok(Some(w)) = self.objects.store().fetch(name)
        {
            let _ = self.policy.admit(w).await;
        }
        self.st.lock().judge = true;
        // Owed until the policy has read it ([`Inner::requeue`]).
        Round::Again
    }

    /// One round for the certificate `key` that held or waiting versions name: a source at a
    /// time, the policy judging what waits for it after each, until a good one is held.
    async fn fetch_certificate(&self, p: &PolicyId, person: &Name, key: &Name) -> Round {
        let search = {
            let mut st = self.st.lock();
            Arc::clone(st.asks.searches.entry(key.clone()).or_default())
        };
        let one = search.lock().await;
        for from in self.sources_for(p, Some(&device_of(key)), key) {
            // What a good one cannot mend no other one can.
            if self.has_good(key) {
                break;
            }
            let brought = self.certificates_from(p, &from, person, key).await;
            if !brought.is_empty() {
                self.policy.fetched(key).await;
                self.sort(p, key, brought).await;
            }
        }
        drop(one);
        self.searched(key, search);
        // Owed until nothing waits for it ([`Inner::requeue`]).
        Round::Again
    }

    /// A search ended: nobody else's, and its lock is forgotten.
    fn searched(&self, key: &Name, search: Arc<tokio::sync::Mutex<()>>) {
        let mut st = self.st.lock();
        drop(search);
        if (st.asks.searches.get(key)).is_some_and(|s| Arc::strong_count(s) == 1) {
            st.asks.searches.remove(key);
        }
    }

    /// Whether a genuine certificate of `key` is held that is valid now and of an issuer nobody
    /// revoked, which is an anchor or has a good one itself: no other one changes what waits.
    pub(crate) fn has_good(&self, key: &Name) -> bool {
        self.has_good_within(key, ISSUERS_MAX)
    }

    fn has_good_within(&self, key: &Name, issuers: usize) -> bool {
        let ctx = self.validator.keyring().held_for(key);
        let certs = self.validator.cert_cache().all(&key_name_of(key));
        certs.iter().any(|c| {
            let by_good = c.issuer.as_ref().is_some_and(|i| {
                let of = |x: &Arc<ndn_security::SignedTrustContext>| x.anchor_for(i).is_some();
                !ctx.as_ref().is_some_and(|x| x.is_revoked(i))
                    && (ctx.as_ref().is_some_and(of)
                        || (issuers > 0 && self.has_good_within(i, issuers - 1)))
            });
            c.is_valid_now() && by_good && self.validator.is_genuine(c)
        })
    }

    /// The certificate `key` stands for and the issuers then missing, from one source, put in
    /// the validator's cache unverified.
    async fn certificates_from(
        &self,
        p: &PolicyId,
        from: &Source,
        person: &Name,
        key: &Name,
    ) -> Vec<Certificate> {
        let mut out: Vec<Certificate> = Vec::new();
        let mut next = key.clone();
        while out.len() <= ISSUERS_MAX {
            // A key's own Name is no packet's: only a holder says which certificate it has.
            if check_fetchable(&next).is_err()
                || !next.has_prefix(person)
                || (from.is_none() && !is_cert_name(&next))
            {
                break;
            }
            let Some(wire) = self.brought(p, from, &next, None).await else {
                break;
            };
            let Some(c) = (Data::decode(wire).ok()).and_then(|d| Certificate::decode(&d).ok())
            else {
                break;
            };
            if c.key_name() != key_name_of(&next) {
                break;
            }
            self.validator.cert_cache().insert_unverified(c.clone());
            let issuer = c.issuer.as_ref().map(|i| (**i).clone());
            out.push(c);
            let Some(issuer) = issuer else { break };
            let held = (self.validator.keyring().held_for(&issuer))
                .is_some_and(|x| x.anchor_for(&issuer).is_some())
                || self.has_good(&issuer);
            if held {
                break;
            }
            next = issuer;
        }
        out
    }

    /// Of the certificates a source brought, the genuine ones are kept and given to others from
    /// here on, with their person's trust context; the others are dropped.
    async fn sort(&self, p: &PolicyId, key: &Name, brought: Vec<Certificate>) {
        let mut any = false;
        // From the top: one below is genuine only while those above are held.
        for c in brought.into_iter().rev() {
            if !self.validator.is_genuine(&c) {
                self.validator.cert_cache().drop_unverified(&c);
                continue;
            }
            // One known already changes nothing that waits.
            any |= self.keep_for_others(&c);
        }
        if any {
            self.policy.fetched(key).await;
            let mut st = self.st.lock();
            st.judge = true;
            st.weigh = true;
            if let Some(g) = st.groups.get_mut(p) {
                g.owed.values_mut().for_each(Queue::unpark);
            }
        }
    }
}
