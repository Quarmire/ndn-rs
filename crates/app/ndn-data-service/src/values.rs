//! What stands in the collections is here before anybody reads it: a value too long to come with
//! its version is fetched by itself, up to [`BY_ITSELF_MAX`], while the disk has room. So it can
//! be read offline, and another device holds it when one is lost.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Weak};
use std::time::Duration;

use futures::StreamExt;
use futures::future::BoxFuture;
use futures::stream::FuturesUnordered;
use ndn_notice::Changed;
use ndn_object::{KIND_SAID_AGAIN, VersionName, envelope, is_value};
use ndn_packet::Name;
use ndn_policy::PolicyId;
use tokio::time::Instant;

use crate::feed::Changes;
use crate::service::Parts;

/// The most octets of a value nobody asked for.
pub(crate) const BY_ITSELF_MAX: u64 = 4 << 20;
/// How many are fetched at once: few, so that they hold up nothing else.
const AT_ONCE: usize = 2;
/// How long after a fetch that failed the next is made: at first, and at most.
const PAUSE: Duration = Duration::from_secs(5);
const PAUSE_MAX: Duration = Duration::from_secs(600);
/// How long after the disk had no room it is looked at again.
const LOOK: Duration = Duration::from_secs(60);
/// After how many objects something else has its turn.
const BREATH: usize = 64;

/// With less free than this the disk is as good as full: the store needs room for its own files.
const FULL: u64 = 64 << 20;

/// The disk that holds the store.
pub(crate) struct Disk {
    /// How many octets are free, and how many there are.
    pub(crate) measure: Box<dyn Fn() -> std::io::Result<(u64, u64)> + Send + Sync>,
    /// How many stay free; `None`: a twentieth, but at least 2 GiB and at most 10.
    pub(crate) keep_free: Option<u64>,
}

impl Disk {
    pub(crate) fn is_full(&self) -> bool {
        (self.measure)().is_ok_and(|(free, _)| free < FULL)
    }

    /// Whether `more` octets leave enough free; else how many are free.
    pub(crate) fn room(&self, more: u64) -> Result<(), Option<u64>> {
        let (free, all) = (self.measure)().map_err(|e| {
            tracing::warn!(%e, "how much of the disk is free cannot be told");
            None
        })?;
        let keep = self
            .keep_free
            .unwrap_or((all / 20).clamp(2 << 30, 10 << 30));
        match free.checked_sub(more).is_some_and(|left| left >= keep) {
            true => Ok(()),
            false => Err(Some(free)),
        }
    }
}

/// A value that is to be fetched.
struct Owed {
    size: u64,
    /// The later it came, the higher.
    came: u64,
    next: Instant,
    pause: Duration,
    /// It is said again by what stands: only with it can be seen that the values are the same.
    beneath: bool,
}

/// An object of a collection.
type At = (PolicyId, Name);
type Fetched = (At, VersionName, bool);

#[derive(Default)]
struct Values {
    /// Of what stands only: what is replaced before its turn is fetched by nobody.
    owed: BTreeMap<At, HashMap<VersionName, Owed>>,
    came: u64,
    running: HashMap<VersionName, u64>,
    /// How many were begun, and which was the last of each collection and of each person in it.
    begun: u64,
    last: HashMap<PolicyId, u64>,
    last_of: HashMap<(PolicyId, Name), u64>,
    /// The disk had no room, and a person was told.
    low: bool,
    /// The collections kept, when what nobody asked for was last forgotten of the others.
    kept: Option<HashSet<PolicyId>>,
    /// Something came of one that had been left meanwhile.
    late: bool,
}

/// What comes of looking for something to fetch.
#[derive(Default)]
struct Begun {
    /// When there may be more to do, unless something moves before.
    again: Option<Instant>,
    /// The disk has no room since now, and how many octets are free.
    low: Option<Option<u64>>,
}

impl Parts {
    /// Fetch what stands and isn't here, for ever.
    pub(crate) async fn fetch_values(me: Weak<Parts>, changes: Changes) {
        let mut values = Values::default();
        let mut fetches: FuturesUnordered<BoxFuture<'static, Fetched>> = FuturesUnordered::new();
        let mut ticks = changes.ticks();
        if let Some(me) = me.upgrade()
            && me.disk.is_full()
        {
            values.low = true;
            me.alerts.disk_full();
        }
        loop {
            let due = {
                let Some(me) = me.upgrade() else { return };
                ticks.borrow_and_update();
                values.see(&me, changes.take()).await;
                values.forget(&me).await;
                let begun = values.begin(&me, &mut fetches);
                if let Some(free) = begun.low {
                    let most = me.most_values().await;
                    let most = most.as_ref().map(|((p, who), n)| (who, p.prefix(), *n));
                    let most = most.as_ref().map(|(who, p, n)| (*who, p, *n));
                    me.alerts.disk_low(free, most);
                }
                begun.again
            };
            let due = async {
                match due {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                r = ticks.changed() => if r.is_err() { return },
                Some(done) = fetches.next() => values.done(done),
                () = due => {}
            }
        }
    }
}

impl Parts {
    /// The version of `p` that `v` says again, if it is one that says another again.
    fn repeated(&self, p: &PolicyId, v: &VersionName) -> Option<VersionName> {
        let wire = self.objects.store().fetch(v.name()).ok()??;
        let envelope = envelope(&wire).ok()?;
        let of = (envelope.kind == KIND_SAID_AGAIN).then(|| envelope.parents.into_iter().next());
        let of = of.flatten().filter(|of| self.policy.is_of(p, of))?;
        VersionName::parse(of).ok()
    }

    /// Of which other person's values there is most here, by collection, and how many octets.
    async fn most_values(&self) -> Option<((PolicyId, Name), u64)> {
        let mut of: HashMap<(PolicyId, Name), u64> = HashMap::new();
        for p in self.policy.policies() {
            let held = self.policy.held_data(&p).await.unwrap_or_default();
            for (i, v) in held.iter().enumerate() {
                if v.writer() != self.me.person
                    && let Ok(Some(wire)) = self.objects.store().fetch(v.name())
                    && let Ok(Some((size, _))) =
                        envelope(&wire).map(|e| e.blob.filter(|_| is_value(e.kind)))
                    && let Ok(None) = self.objects.lacks(v)
                {
                    *of.entry((p.clone(), v.writer())).or_default() += size;
                }
                if i % BREATH == BREATH - 1 {
                    tokio::task::yield_now().await;
                }
            }
        }
        of.into_iter().max_by_key(|(_, octets)| *octets)
    }
}

impl Values {
    /// Forget what was fetched of the collections that were left: it may be a thief's, and
    /// takes the room of what the person has.
    async fn forget(&mut self, me: &Parts) {
        let kept: HashSet<PolicyId> = me.kept().into_iter().collect();
        if !std::mem::take(&mut self.late) && self.kept.as_ref() == Some(&kept) {
            return;
        }
        self.owed.retain(|(p, _), _| kept.contains(p));
        let store = me.objects.store();
        for p in me.policy.policies() {
            if !kept.contains(&p) {
                me.unasked.forget(&p, &me.me.person, store).await;
            }
        }
        // What came back, and whose changes were passed over meanwhile.
        if let Some(before) = self.kept.replace(kept.clone()) {
            for p in kept.difference(&before) {
                self.look_at_all(me, p).await;
            }
        }
    }

    /// What of `p` stands and isn't here.
    async fn look_at_all(&mut self, me: &Parts, p: &PolicyId) {
        self.owed.retain(|(q, _), _| q != p);
        let held = me.policy.held_data(p).await.unwrap_or_default();
        let oids: HashSet<Name> = held.iter().map(VersionName::pid).collect();
        let these = oids.into_iter().map(|oid| (p.clone(), oid));
        self.look_at(me, these).await;
    }

    async fn look_at(&mut self, me: &Parts, these: impl IntoIterator<Item = At>) {
        for (i, at) in these.into_iter().enumerate() {
            self.look(me, at).await;
            if i % BREATH == BREATH - 1 {
                tokio::task::yield_now().await;
            }
        }
    }

    /// Look at what changed.
    async fn see(&mut self, me: &Parts, changed: Changed) {
        let (mut whole, mut these) = (HashSet::new(), Vec::new());
        match changed {
            Changed::All => whole.extend(me.policy.policies()),
            Changed::These(of) => {
                for (p, oid) in of {
                    // Another policy may let others' versions count.
                    if oid == p.pid {
                        whole.insert(p);
                    } else {
                        these.push((p, oid));
                    }
                }
            }
        }
        // Who told of something there may hold more of it.
        let soon = Instant::now() + PAUSE;
        for ((p, _), of) in &mut self.owed {
            if whole.contains(p) || these.iter().any(|(q, _)| q == p) {
                of.values_mut().for_each(|o| o.next = o.next.min(soon));
            }
        }
        these.retain(|(p, _)| !whole.contains(p));
        for p in &whole {
            self.look_at_all(me, p).await;
        }
        self.look_at(me, these).await;
    }

    /// What of the object `at` stands and isn't here.
    async fn look(&mut self, me: &Parts, at: At) {
        let heads = match me.policy.heads(&at.0, &at.1).await {
            Ok(heads) => heads.all,
            Err(e) => {
                tracing::debug!(object = %at.1, why = %e.why, "what stands is not known");
                return;
            }
        };
        let mut before = self.owed.remove(&at).unwrap_or_default();
        let mut now = HashMap::new();
        let mut wanted = Vec::new();
        for v in heads.into_iter().filter(|v| v.keyword() == b"obj") {
            let of = me.repeated(&at.0, &v);
            wanted.push((v, false));
            wanted.extend(of.map(|of| (of, true)));
        }
        for (v, beneath) in wanted {
            if let Some(owed) = before.remove(&v) {
                now.insert(v, owed);
                continue;
            }
            let mut lacks = me.objects.lacks(&v);
            if matches!(lacks, Ok(None)) && me.unasked.is_forgotten(&at.0, &v) {
                let wire = me.objects.store().fetch(v.name());
                lacks = wire
                    .and_then(|w| w.map(|w| envelope(&w)).transpose())
                    .map(|e| e.and_then(|e| e.blob).map(|(size, _)| size));
            }
            match lacks {
                Ok(Some(size)) if size <= BY_ITSELF_MAX => {
                    self.came += 1;
                    let owed = Owed {
                        size,
                        came: self.came,
                        next: Instant::now(),
                        pause: PAUSE,
                        beneath,
                    };
                    now.insert(v, owed);
                }
                Ok(_) => {}
                Err(e) => tracing::debug!(version = %v.name(), why = %e.why, "not looked at"),
            }
        }
        if !now.is_empty() {
            self.owed.insert(at, now);
        }
    }

    /// The value whose turn it is at `now`: of the collection that had one longest ago, of the
    /// person in it who had one longest ago, the one that came last.
    fn next(&self, now: Instant) -> Option<(At, VersionName, u64)> {
        type Turn = (u64, u64, std::cmp::Reverse<u64>);
        let mut best: Option<(Turn, &At, &VersionName, u64)> = None;
        for (at, of) in &self.owed {
            for (v, o) in of {
                if o.next > now || self.running.contains_key(v) {
                    continue;
                }
                let writer = (at.0.clone(), v.writer());
                let last = self.last.get(&at.0).copied().unwrap_or(0);
                let last_of = self.last_of.get(&writer).copied().unwrap_or(0);
                let turn = (last, last_of, std::cmp::Reverse(o.came));
                if best.as_ref().is_none_or(|(first, ..)| turn < *first) {
                    best = Some((turn, at, v, o.size));
                }
            }
        }
        best.map(|(_, at, v, size)| (at.clone(), v.clone(), size))
    }

    /// `v` is fetched from now on: that was a turn of its collection's and its writer's.
    fn takes(&mut self, at: &At, v: &VersionName, size: u64) {
        self.begun += 1;
        self.last.insert(at.0.clone(), self.begun);
        self.last_of.insert((at.0.clone(), v.writer()), self.begun);
        self.running.insert(v.clone(), size);
    }

    /// Fetch what is next.
    fn begin(
        &mut self,
        me: &Parts,
        fetches: &mut FuturesUnordered<BoxFuture<'static, Fetched>>,
    ) -> Begun {
        let now = Instant::now();
        let mut begun = Begun::default();
        let mut waits = false;
        while self.running.len() < AT_ONCE
            && let Some((at, v, size)) = self.next(now)
        {
            waits = true;
            let more = self.running.values().sum::<u64>() + size;
            if let Err(free) = me.disk.room(more) {
                if !std::mem::replace(&mut self.low, true) {
                    begun.low = Some(free);
                }
                break;
            }
            if std::mem::take(&mut self.low) {
                me.alerts.disk_has_room();
            }
            self.takes(&at, &v, size);
            me.unasked.fetches(&at.0, &v);
            let beneath = self.owed[&at].get(&v).is_some_and(|o| o.beneath);
            let policy = beneath.then(|| Arc::clone(&me.policy));
            let (objects, net) = (Arc::clone(&me.objects), me.notices.net(&at.0));
            fetches.push(Box::pin(async move {
                let got = objects.value(&v, Some(&net)).await;
                match (&got, policy) {
                    (Ok(_), Some(policy)) => policy.touched(&at.0, &at.1),
                    (Ok(_), None) => {}
                    (Err(e), _) => {
                        let why = &e.why;
                        tracing::debug!(version = %v.name(), %why, "its value is not here yet");
                    }
                }
                (at, v, got.is_ok())
            }));
        }
        // Whether there is room again is to be seen, though nothing waits any more.
        if self.low && !waits && me.disk.room(0).is_ok() {
            self.low = false;
            me.alerts.disk_has_room();
        }
        let all = self.owed.values().flat_map(HashMap::values);
        let later = all.map(|o| o.next).filter(|t| *t > now).min();
        let look = self.low.then(|| now + LOOK);
        begun.again = later.into_iter().chain(look).min();
        begun
    }

    fn done(&mut self, (at, v, got): Fetched) {
        self.running.remove(&v);
        self.late |= (self.kept.as_ref()).is_some_and(|kept| !kept.contains(&at.0));
        let Some(of) = self.owed.get_mut(&at) else {
            return;
        };
        if got {
            of.remove(&v);
            if of.is_empty() {
                self.owed.remove(&at);
            }
        } else if let Some(owed) = of.get_mut(&v) {
            owed.next = Instant::now() + owed.pause;
            owed.pause = (owed.pause * 2).min(PAUSE_MAX);
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use ndn_packet::NameComponent;

    use super::*;

    /// A twentieth of the disk stays free, but on a small one 2 GiB and on a large one no more
    /// than 10.
    #[test]
    fn what_stays_free_of_a_disk() {
        const GIB: u64 = 1 << 30;
        for (all, keep) in [(16, 2), (100, 5), (3_600, 10)] {
            let with = |free: u64| Disk {
                measure: Box::new(move || Ok((free, all * GIB))),
                keep_free: None,
            };
            assert_eq!(with(keep * GIB + 1).room(1), Ok(()), "{all} GiB");
            assert_eq!(with(keep * GIB).room(1), Err(Some(keep * GIB)), "{all} GiB");
        }
    }

    /// A collection many write in has every second turn beside one of a single writer's, and in
    /// it each of them has theirs.
    #[tokio::test]
    async fn collections_take_turns_and_then_who_writes_there() {
        let of = |o: &str| PolicyId {
            owner: o.parse().unwrap(),
            pid: "/x".parse().unwrap(),
        };
        let (many, one) = (of("/m"), of("/o"));
        let mut values = Values::default();
        for (p, writer, n) in [
            (&many, "a", 2),
            (&many, "b", 9),
            (&many, "c", 1),
            (&one, "d", 3),
        ] {
            for i in 0..n {
                let word = NameComponent::keyword(Bytes::from_static(b"obj"));
                let digest = NameComponent::new(162, Bytes::from(vec![i; 32]));
                let at = Name::root().append(writer).append_component(word);
                let at = at.append([i; 16]).append_component(digest);
                let v = VersionName::parse(at).unwrap();
                values.came += 1;
                let owed = Owed {
                    size: 1,
                    came: values.came,
                    next: Instant::now(),
                    pause: PAUSE,
                    beneath: false,
                };
                let of = values.owed.entry((p.clone(), v.pid())).or_default();
                of.insert(v, owed);
            }
        }
        let mut turns = Vec::new();
        for _ in 0..8 {
            let (at, v, size) = values.next(Instant::now()).unwrap();
            values.takes(&at, &v, size);
            turns.push(v.writer().to_string());
        }
        // The newest of all first, then each in turn.
        assert_eq!(turns.join(""), "/d/c/d/b/d/a/b/a");
    }
}
