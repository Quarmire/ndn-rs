//! What an owner's device does for its collections by itself: everyone's trust context is fetched
//! anew in time, readers who lack a key get one, and a list that nobody may write under any more
//! is made anew. A split it can't mend alone is a person's to settle.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::time::Duration;

use ndn_access::{KeyAnswer, Opening, REFRESH, Reader, lid_of};
use ndn_data_client::Split;
use ndn_object::{Oid, VersionName};
use ndn_packet::{Name, NameComponent};
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use tokio::sync::watch;
use tokio::time::Instant;

use crate::index::is_index;
use crate::refusal;
use crate::service::Parts;
use crate::store::{self, record};

/// How often everyone's trust context is fetched anew.
const ROUND: Duration = Duration::from_millis(REFRESH);
/// How often old records are looked for, unless there are many.
const DAY: Duration = Duration::from_secs(24 * 3_600);
/// How long the device that signed a list has to make it anew, before another one does.
const OTHERS_AFTER: Duration = Duration::from_secs(600);
/// How long one person's revocations wait for each other in one collection: after the first, and
/// at most.
const AGAIN: Duration = Duration::from_secs(3_600);
const AGAIN_MAX: Duration = Duration::from_secs(24 * 3_600);
/// How long after a list could not be made it is tried again: at first, and at most.
const RETRY: Duration = Duration::from_secs(5);
const RETRY_MAX: Duration = Duration::from_secs(600);
/// How long a save waits for the rest of what other devices did before a list is made of theirs
/// and this one's, and how often it looks.
const COMES_WITHIN: Duration = Duration::from_secs(1);
const LOOK_AGAIN: Duration = Duration::from_millis(100);

/// Whom the current lists of a collection name; nobody who was let go.
struct Lists {
    /// How many there are.
    count: usize,
    everywhere: Vec<Reader>,
    apart: Vec<Reader>,
}

/// What a list is to be made anew for.
#[derive(Default)]
struct Wanting {
    /// Lists made apart that name the same people.
    torn: bool,
    /// Who revoked a key it was made with, or has a key only since.
    by: BTreeSet<Name>,
}

/// When something may be done next, and how long after that.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pace {
    pub(crate) next: Instant,
    pause: Duration,
}

impl Pace {
    /// It may be done now, and `pause` after that.
    pub(crate) fn first(pause: Duration) -> Pace {
        Pace {
            next: Instant::now(),
            pause,
        }
    }

    pub(crate) fn later(self, max: Duration) -> Pace {
        Pace {
            next: Instant::now() + self.pause,
            pause: (self.pause * 2).min(max),
        }
    }
}

/// `/localhost/ndn-data/heeded/<collection>/<person>`: when that person's revocations count
/// again (ms), and how long the wait after that is (ms).
fn heeded(p: &PolicyId, person: &Name) -> Name {
    let part = |n: &Name| NameComponent::generic(n.encode_to_tlv());
    record("heeded")
        .append_component(part(&p.prefix()))
        .append_component(part(person))
}

/// What [`heeded`] keeps at `at`, at `now_ms`; `None` when it is long over.
fn paced(at: &Name, kept: &[u8], now_ms: u64) -> Option<((PolicyId, Name), Pace)> {
    let [.., p, person] = at.components() else {
        return None;
    };
    let name = |c: &NameComponent| Name::decode_from_tlv(c.value.clone()).ok();
    let (times, []) = kept.as_chunks::<8>() else {
        return None;
    };
    let [next, pause] = *times else { return None };
    let pause = u64::from_be_bytes(pause).min(AGAIN_MAX.as_millis() as u64);
    let next = u64::from_be_bytes(next);
    if now_ms >= next.saturating_add(pause) {
        return None;
    }
    // However far the clock was set back: no longer than the wait after it.
    let left = next.saturating_sub(now_ms).min(pause);
    let pace = Pace {
        next: Instant::now() + Duration::from_millis(left),
        pause: Duration::from_millis(pause),
    };
    Some(((PolicyId::of_prefix(&name(p)?)?, name(person)?), pace))
}

/// The asking for what those lack whom a list gives nothing.
struct Asked {
    /// Whose key was here already.
    known: BTreeSet<Name>,
    pace: Pace,
}

/// What one run of the service remembers of its duties.
#[derive(Default)]
struct Duties {
    /// The policy's authority and the keyring's generation at which nothing was to be done.
    quiet: BTreeMap<PolicyId, (u64, u64)>,
    /// The lists that don't open here, and what decided it.
    shut: BTreeMap<PolicyId, Opening>,
    /// Since when a list is to be made anew.
    since: BTreeMap<PolicyId, Instant>,
    /// The asking for what those in a list still lack.
    asked: BTreeMap<PolicyId, Asked>,
    /// The next try at a list, until nothing is left to do.
    tried: BTreeMap<PolicyId, Pace>,
    /// The next time a person's revocation counts in a collection.
    limits: BTreeMap<(PolicyId, Name), Pace>,
    /// The versions of the trust contexts looked at.
    seen: BTreeMap<Name, u64>,
}

impl Parts {
    /// The collections of this person's own that are held here.
    pub(crate) fn own(&self) -> Vec<PolicyId> {
        let mut all = self.policy.policies();
        all.retain(|p| p.owner == self.me.person);
        all
    }

    /// Fetch everyone's context anew who is listed in some collection, and give a key to who
    /// lacks one; for ever.
    pub(crate) async fn rounds(me: Weak<Parts>) {
        let mut looked: Option<Instant> = None;
        loop {
            {
                let Some(me) = me.upgrade() else { return };
                me.end_what_waits().await;
                me.round().await;
                me.tell_shut(true).await;
                me.tell_too_old().await;
                if me.records_fill() || looked.is_none_or(|at| at.elapsed() >= DAY) {
                    me.drop_old_records();
                    looked = Some(Instant::now());
                }
            }
            tokio::time::sleep(ROUND).await;
        }
    }

    async fn round(&self) {
        self.follow_waiting().await;
        // The agent may have refused it when they changed.
        self.carry_people().await;
        let mut whom = vec![self.me.person.clone()];
        let mut listed = self.access.refresh_targets().await.unwrap_or_default();
        // Not of those in what is here and not kept any more.
        let mut with = BTreeSet::new();
        for p in self.followed() {
            with.extend(self.people(&p).await);
        }
        listed.retain(|x| with.contains(x));
        whom.extend(listed);
        // Who wrote nothing yet and is unknown here: the links let nobody in for them.
        let keyring = self.validator.keyring();
        whom.extend(with.into_iter().filter(|x| keyring.held(x).is_none()));
        let own = self.own();
        for p in &own {
            whom.extend(self.access.keyless(p).await.unwrap_or_default());
        }
        for person in &whom {
            self.meet(person).await;
        }
        self.tell_unknown_members(&own).await;
        for p in &own {
            self.wrap(p).await;
        }
        self.rounds.send_modify(|n| *n += 1);
    }

    /// Tell the person once for each member named in the rules in force of their own collections
    /// whose trust context is still missing here after a look; clear any that arrived or left.
    pub(crate) async fn tell_unknown_members(&self, own: &[PolicyId]) {
        let keyring = self.validator.keyring();
        let mut missing: BTreeMap<Name, Name> = BTreeMap::new();
        for p in own {
            if is_index(p) {
                continue;
            }
            if self
                .policy
                .policy_heads(p)
                .await
                .is_ok_and(|h| h.is_empty())
            {
                continue;
            }
            for person in self.listed(p).await {
                if person != self.me.person && keyring.held(&person).is_none() {
                    missing.entry(person).or_insert_with(|| p.prefix());
                }
            }
        }
        for (person, collection) in &missing {
            self.alerts.unknown_member(collection, person);
        }
        self.alerts
            .clear_unknown_members(|person| missing.contains_key(person));
    }

    /// Give the readers of `p` the keys they lack.
    async fn wrap(&self, p: &PolicyId) {
        if let Err(e) = self.access.wrap_pending(p).await {
            tracing::debug!(collection = %p.prefix(), why = %e.why, "nobody is given a key");
        }
    }

    /// See to the lists of this person's own collections, at each change; for ever.
    pub(crate) async fn attend(me: Weak<Parts>) {
        let mut duties = Duties::default();
        if let Some(me) = me.upgrade() {
            duties.limits = me.limits();
        }
        let (mut ticks, mut moved, mut rounds) = {
            let Some(me) = me.upgrade() else { return };
            duties.meet(&me);
            (me.ticks(), me.persons.moved(), me.rounds.subscribe())
        };
        loop {
            let due = {
                let Some(me) = me.upgrade() else { return };
                ticks.borrow_and_update();
                moved.borrow_and_update();
                duties.see_persons(&me).await;
                me.alerts
                    .clear_unknown_members(|p| me.validator.keyring().held(p).is_none());
                me.tell_shut(false).await;
                duties.see_lists(&me).await
            };
            let due = async {
                match due {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                r = ticks.changed() => if r.is_err() { return },
                r = moved.changed() => if r.is_err() { return },
                // Somebody's key may have come.
                r = rounds.changed() => match r {
                    Ok(()) => {
                        duties.quiet.clear();
                        duties.shut.clear();
                    }
                    Err(_) => return,
                },
                () = due => {}
            }
        }
    }

    /// Whose revocations have to wait since an earlier run.
    fn limits(&self) -> BTreeMap<(PolicyId, Name), Pace> {
        let now_ms = (self.clock)();
        let mut out = BTreeMap::new();
        for (at, kept) in self.ds.scan_under(&record("heeded"), 0) {
            match paced(&at, &kept, now_ms) {
                Some((of, pace)) => {
                    out.insert(of, pace);
                }
                None => self.ds.remove(&at),
            }
        }
        out
    }

    /// Keep what [`limits`](Self::limits) reads.
    async fn keep_limit(&self, p: &PolicyId, person: &Name, pace: &Pace) -> Result<(), Refused> {
        let ms = |d: Duration| d.as_millis() as u64;
        let next = (self.clock)().saturating_add(ms(pace.next - Instant::now()));
        let kept = [next.to_be_bytes(), ms(pace.pause).to_be_bytes()].concat();
        self.ds.insert(heeded(p, person), kept.into());
        store::sync(&self.ds).await
    }

    async fn lists(&self, p: &PolicyId) -> Result<Lists, Refused> {
        let heads = self.policy.policy_heads(p).await?;
        let named: BTreeSet<Name> = heads.iter().filter_map(|v| self.policy.acl_of(v)).collect();
        let readers = self.access.readers(p).await?;
        if is_index(p) {
            // It is for the person alone: one that names somebody else is made anew without.
            let named_any = [&readers.agreed, &readers.confirm, &readers.elsewhere];
            let alone = named_any.iter().all(|of| of.is_empty());
            return Ok(Lists {
                count: if alone { named.len() } else { 2 },
                everywhere: Vec::new(),
                apart: Vec::new(),
            });
        }
        let gone = self.policy.removed(p).await?;
        let stay = |of: Vec<Reader>| {
            let of = of.into_iter().filter(|r| !gone.contains(&r.person));
            of.collect::<Vec<_>>()
        };
        let mut apart = stay(readers.confirm);
        apart.extend(stay(readers.elsewhere));
        Ok(Lists {
            count: named.len(),
            everywhere: stay(readers.agreed),
            apart,
        })
    }

    /// Whether one list of `p` is to be made of several, whoever signed them.
    pub(crate) async fn is_torn(&self, p: &PolicyId) -> bool {
        self.wanting(p).await.is_ok_and(|w| w.torn)
    }

    /// The split of `p` a person has to settle, if there is one.
    pub(crate) async fn split(&self, p: &PolicyId) -> Result<Option<Split>, Refused> {
        let lists = self.lists(p).await?;
        let names = |of: Vec<Reader>| of.into_iter().map(|r| r.person).collect();
        if lists.apart.is_empty() {
            return Ok(None);
        }
        let heads = self.policy.policy_heads(p).await?;
        let named: BTreeSet<Name> = heads.iter().filter_map(|v| self.policy.acl_of(v)).collect();
        let signed = self.lists_signed(p);
        let devices: BTreeSet<Name> = (signed.into_iter())
            .filter(|(v, _)| named.contains(v.name()))
            .map(|(_, signer)| signer.device)
            .collect();
        let (everywhere, apart) = (names(lists.everywhere), names(lists.apart));
        let devices = devices.into_iter().collect();
        Ok(Some(Split::new(everywhere, apart, devices)))
    }

    /// The versions of the list of `p` held here, and who signed each.
    fn lists_signed(&self, p: &PolicyId) -> Vec<(VersionName, Signer)> {
        let list = Oid {
            root: lid_of(p),
            readable: Vec::new(),
        };
        self.policy.versions(p, Some(&list.pid()))
    }

    /// `people`, and nobody else, are in `p` beside its writers: one list for all its lists.
    pub(crate) async fn settle(&self, p: &PolicyId, people: &[Name]) -> Result<(), Refused> {
        self.refresh(&self.me.person).await?;
        let lists = self.lists(p).await?;
        let wanted: BTreeSet<&Name> = people.iter().collect();
        if lists.apart.is_empty() {
            let now: BTreeSet<&Name> = lists.everywhere.iter().map(|r| &r.person).collect();
            return match now == wanted {
                true => Ok(()),
                false => Err(refusal::settled_otherwise()),
            };
        }
        let mut readers = lists.everywhere;
        readers.extend(lists.apart);
        readers.retain(|r| wanted.contains(&r.person));
        if let Some(who) = people
            .iter()
            .find(|x| !readers.iter().any(|r| r.person == **x))
        {
            return Err(refusal::in_no_list(who));
        }
        self.make_list(p, readers, true).await?;
        self.signed_so_far(p).await;
        Ok(())
    }

    /// A list of `p` with these readers in place of all there are.
    /// `fetches`: a key that isn't here is asked for first.
    async fn make_list(
        &self,
        p: &PolicyId,
        readers: Vec<Reader>,
        fetches: bool,
    ) -> Result<(), Refused> {
        for r in readers.iter().filter(|_| fetches) {
            if !matches!(self.keys.current(&r.person).await, KeyAnswer::Key(_)) {
                self.fetch_key(&r.person).await;
            }
        }
        let made = self.access.change_list(p, readers).await?;
        for (person, why) in made.pending {
            tracing::info!(%person, why = %why.why, "they are in, and read once their key is known");
        }
        Ok(())
    }

    /// What the list of `p` is to be made anew for.
    async fn wanting(&self, p: &PolicyId) -> Result<Wanting, Refused> {
        let mut by = self.access.stale_by(p).await?;
        by.extend(self.served_late(p).await?);
        let lists = self.lists(p).await?;
        if !lists.apart.is_empty() {
            return Ok(Wanting::default());
        }
        Ok(Wanting {
            torn: lists.count > 1,
            by,
        })
    }

    /// Who has a key only since `p`'s list was made. Nobody while the key of somebody else it
    /// names isn't known here: a new list would take theirs away.
    async fn served_late(&self, p: &PolicyId) -> Result<BTreeSet<Name>, Refused> {
        let keyless = self.access.keyless(p).await?;
        let mut late = BTreeSet::new();
        if keyless.is_empty() {
            return Ok(late);
        }
        for r in self.access.readers(p).await?.agreed {
            let had_none = keyless.contains(&r.person);
            match self.keys.current(&r.person).await {
                KeyAnswer::Key(_) if had_none => {
                    late.insert(r.person);
                }
                KeyAnswer::Key(_) => {}
                _ if had_none => {}
                _ => return Ok(BTreeSet::new()),
            }
        }
        Ok(late)
    }

    /// Whether this device signed the list of `p`; of several, that of the lowest-named head, or
    /// one that says nothing beside the others: who made that is here, and the others' may be gone.
    async fn signed_list(&self, p: &PolicyId) -> Result<bool, Refused> {
        let mut heads = self.policy.policy_heads(p).await?;
        heads.sort();
        let own = self.objects.key_digest();
        let mut signed = self.lists_signed(p);
        signed.retain(|(_, s)| s.key_digest == own);
        let named: Vec<Name> = heads.iter().filter_map(|v| self.policy.acl_of(v)).collect();
        for (i, a) in named.iter().enumerate() {
            let here = signed.iter().any(|(v, _)| v.name() == a);
            if here && (i == 0 || self.access.is_first(a).await?) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Make the list of `p` anew with who is in it.
    async fn list_anew(&self, p: &PolicyId, by: &BTreeSet<Name>) -> Result<(), Refused> {
        self.refresh(&self.me.person).await?;
        self.refresh_all(by).await;
        let lists = self.lists(p).await?;
        if !lists.apart.is_empty() {
            return Ok(());
        }
        self.make_list(p, lists.everywhere, true).await
    }

    /// Make the list of `p` anew, for which a save waits: whoever's turn it is and however often
    /// it was made, by the trust contexts held. What is newer is asked for after it, also when no
    /// list could be made: rules that came since the last time aren't built on before.
    pub(crate) async fn mend_list(self: Arc<Self>, p: &PolicyId) -> Result<(), Refused> {
        let mut whom = self.wanting(p).await?.by;
        // As above, but the save waits.
        let until = Instant::now() + COMES_WITHIN;
        while self.is_torn(p).await && self.lacks_some(p) && Instant::now() < until {
            tokio::time::sleep(LOOK_AGAIN).await;
        }
        let lists = self.lists(p).await?;
        if !lists.apart.is_empty() {
            return Err(refusal::lists_disagree(&p.owner, true));
        }
        let made = self.make_list(p, lists.everywhere, false).await;
        whom.insert(self.me.person.clone());
        let me = Arc::clone(&self);
        self.run(async move { me.refresh_all(&whom).await });
        made
    }

    /// Whether something of `p` is named here that hasn't come yet.
    fn lacks_some(&self, p: &PolicyId) -> bool {
        let now = self.notices.status(p);
        now.owed > 0 || now.policy_missing > 0
    }

    async fn refresh_all(&self, whom: &BTreeSet<Name>) {
        for person in whom {
            if let Err(e) = self.refresh(person).await {
                tracing::debug!(%person, why = %e.why, "not refreshed");
            }
        }
    }
}

impl Duties {
    /// Everybody whose context is held now, as far as the first round goes.
    fn meet(&mut self, me: &Parts) {
        for c in me.validator.keyring().contexts() {
            self.seen.insert(c.namespace().clone(), c.version());
        }
    }

    /// Give a key to whoever is listed and has another context than before.
    async fn see_persons(&mut self, me: &Arc<Parts>) {
        let mut news = BTreeSet::new();
        for c in me.validator.keyring().contexts() {
            let (person, version) = (c.namespace(), c.version());
            if self.seen.get(person) != Some(&version) {
                self.seen.insert(person.clone(), version);
                news.insert(person.clone());
            }
        }
        news.remove(&me.me.person);
        if news.is_empty() {
            return;
        }
        for p in me.own() {
            let listed = me.access.agreed(&p).await.unwrap_or_default();
            let mut any = false;
            for person in listed.iter().filter(|x| news.contains(*x)) {
                any |= me.refresh(person).await.is_ok();
            }
            if any {
                me.wrap(&p).await;
            }
        }
    }

    /// Make anew the lists that are due, and say which are split. When to look again.
    async fn see_lists(&mut self, me: &Arc<Parts>) -> Option<Instant> {
        let mut due: Option<Instant> = None;
        let mut splits = BTreeSet::new();
        for p in me.own() {
            let at = (
                me.policy.authority(&p).load(Ordering::Acquire),
                me.validator.keyring().generation(),
            );
            if self.quiet.get(&p) == Some(&at) {
                continue;
            }
            let Ok(opening) = me.access.opening(&p).await else {
                continue;
            };
            if self.shut.get(&p) == Some(&opening) {
                continue;
            }
            match self.see_list(me, &p).await {
                Ok(None) => {
                    if matches!(me.split(&p).await, Ok(Some(_))) {
                        splits.insert(p);
                    } else {
                        self.quiet.insert(p, at);
                    }
                }
                Ok(Some(next)) => due = Some(due.map_or(next, |d| d.min(next))),
                Err(e) => {
                    tracing::info!(collection = %p.prefix(), why = %e.why, "its list does not open");
                    self.shut.insert(p, opening);
                }
            }
        }
        me.splits.send_if_modified(|now| {
            let other = **now != splits;
            if other {
                *now = Arc::new(splits);
            }
            other
        });
        due
    }

    /// Make the list of `p` anew if that is due. When it is to be looked at again, if anything
    /// is left to do.
    async fn see_list(
        &mut self,
        me: &Arc<Parts>,
        p: &PolicyId,
    ) -> Result<Option<Instant>, Refused> {
        let want = me.wanting(p).await?;
        if !want.torn && want.by.is_empty() {
            self.since.remove(p);
            self.tried.remove(p);
            return self.serve(me, p).await;
        }
        let now = Instant::now();
        let mut at = *self.since.entry(p.clone()).or_insert(now);
        if !me.signed_list(p).await? {
            at += OTHERS_AFTER;
        }
        // What this person's own devices do counts at once.
        if !want.torn && !want.by.contains(&me.me.person) {
            let of = |x: &Name| self.limits.get(&(p.clone(), x.clone())).map(|l| l.next);
            at = at.max(
                want.by
                    .iter()
                    .map(|x| of(x).unwrap_or(now))
                    .min()
                    .unwrap_or(now),
            );
        }
        if let Some(t) = self.tried.get(p) {
            at = at.max(t.next);
        }
        // One made of only a part of what another device did would be apart from the rest.
        if want.torn && me.lacks_some(p) {
            let since = self.since.get(p).copied().unwrap_or(now);
            at = at.max((now + RETRY).min(since + OTHERS_AFTER));
        }
        if now < at {
            return Ok(Some(at));
        }
        let first = Pace {
            next: now,
            pause: RETRY,
        };
        let next = self.tried.get(p).copied().unwrap_or(first).later(RETRY_MAX);
        self.tried.insert(p.clone(), next);
        if let Err(e) = me.list_anew(p, &want.by).await {
            tracing::info!(collection = %p.prefix(), why = %e.why, "its list is not made anew yet");
            return Ok(Some(next.next));
        }
        self.since.remove(p);
        for person in want.by {
            let first = Pace {
                next: now,
                pause: AGAIN,
            };
            let last = self.limits.get(&(p.clone(), person.clone())).copied();
            // Quiet for as long as it would have to wait next: it begins anew.
            let last = last.filter(|l| now < l.next + l.pause).unwrap_or(first);
            let pace = last.later(AGAIN_MAX);
            self.limits.insert((p.clone(), person.clone()), pace);
            // The list is made: that this isn't kept over a restart is no reason to look at it
            // no more.
            if person != me.me.person
                && let Err(e) = me.keep_limit(p, &person, &pace).await
            {
                tracing::warn!(%person, why = %e.why, "when they count again is not kept");
            }
        }
        Ok(Some(next.next))
    }

    /// Ask for what those lack whom the list of `p` names and gives nothing yet, and give it to
    /// them: they can neither read nor write until then. At once when their key is here, else
    /// less and less often. When next; `None` if nobody lacks anything.
    async fn serve(&mut self, me: &Arc<Parts>, p: &PolicyId) -> Result<Option<Instant>, Refused> {
        let unserved = me.access.unserved(p).await?;
        if unserved.is_empty() {
            self.asked.remove(p);
            return Ok(None);
        }
        let mut known = BTreeSet::new();
        for person in &unserved {
            if matches!(me.keys.current(person).await, KeyAnswer::Key(_)) {
                known.insert(person.clone());
            }
        }
        let now = Instant::now();
        let first = || Asked {
            known: BTreeSet::new(),
            pace: Pace::first(RETRY),
        };
        let asked = self.asked.entry(p.clone()).or_insert_with(first);
        if now < asked.pace.next && known.is_subset(&asked.known) {
            return Ok(Some(asked.pace.next));
        }
        asked.known = known;
        asked.pace = asked.pace.later(RETRY_MAX);
        let next = asked.pace.next;
        let (parts, p) = (Arc::clone(me), p.clone());
        me.run(async move {
            for person in &unserved {
                if let Err(e) = parts.refresh(person).await {
                    tracing::debug!(%person, why = %e.why, "not refreshed");
                    parts.fetch_key(person).await;
                }
            }
            parts.wrap(&p).await;
            // Who had none when the list was made needs another list.
            if parts
                .served_late(&p)
                .await
                .is_ok_and(|late| !late.is_empty())
            {
                parts.rounds.send_modify(|n| *n += 1);
            }
        });
        Ok(Some(next))
    }
}

/// The collections whose split a person has to settle.
pub(crate) type Splits = watch::Sender<Arc<BTreeSet<PolicyId>>>;
