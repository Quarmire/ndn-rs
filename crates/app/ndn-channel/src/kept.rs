//! What is kept in the collections somebody here reads: which object lies at which path and what
//! stands there, one table in memory per collection, and what each stream is still to be told of it.
//!
//! A stream holds the **set of paths** that changed since it was told of them, never the changes
//! themselves: it is as long as the collection has paths at most, and a path is read when the stream
//! comes to it, so what is given is the newest there is.
//!
//! Locks are taken in this order: the table of shelves, a shelf's state, a stream's state.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::{Changed, PolicyId};
use ndn_refusal::{NextStep, Refused};
use parking_lot::Mutex;
use tokio::sync::Notify;

use super::api::{Kept, Select};
use super::core::{Core, Epoch, Object, Standing};
use super::local::ReaderWaker;
use super::rt::{self, Instant, Tasks};
use super::task::UNDECIDED_EVERY;

/// The most values of one collection fetched at once, and the most of them one person wrote: what she
/// wrote and nobody has does not take the places of what others did.
const FETCHES: usize = 8;
const FETCHES_OF_ONE: usize = 4;

/// How long after a fetch that came to nothing the next is made: twice as long each time, up to the
/// second. So is it with a path that couldn't be read: that the key to it came moves nothing.
const FETCH_AGAIN: Duration = Duration::from_secs(2);
const FETCH_AGAIN_MAX: Duration = Duration::from_secs(60);

/// The shelves of the collections somebody here reads.
#[derive(Default)]
pub(crate) struct Shelves {
    all: Mutex<HashMap<PolicyId, Arc<Shelf>>>,
    /// Told when a shelf is to be looked at again though nothing moved.
    pub(crate) kick: Arc<Notify>,
}

impl Shelves {
    /// A stream of what lies under `what` in `policy`, which wakes `waker`; it is registered from
    /// here on.
    pub(crate) fn join(
        &self,
        core: &Arc<dyn Core>,
        policy: &PolicyId,
        what: Select,
        waker: Arc<ReaderWaker>,
    ) -> (Arc<Shelf>, Arc<Reader>) {
        let reader = Arc::new(Reader::new(what, waker));
        let mut all = self.all.lock();
        let shelf = all
            .entry(policy.clone())
            .or_insert_with(|| Arc::new(Shelf::new(Arc::clone(core), policy)));
        shelf.join(&reader);
        (Arc::clone(shelf), reader)
    }

    /// The stream `reader` is gone; a shelf nobody reads is let go.
    pub(crate) fn leave(&self, shelf: &Arc<Shelf>, reader: &Arc<Reader>) {
        let mut all = self.all.lock();
        let mut st = shelf.st.lock();
        st.readers.retain(|r| !Arc::ptr_eq(r, reader));
        if st.readers.is_empty()
            && all
                .get(&shelf.policy)
                .is_some_and(|held| Arc::ptr_eq(held, shelf))
        {
            all.remove(&shelf.policy);
        }
    }

    /// Bring every shelf up to date with what changed since the last call. When one is to be
    /// looked at again though nothing moves.
    pub(crate) async fn follow(&self, core: &Arc<dyn Core>) -> Option<Instant> {
        // Taken whoever reads: a shelf made after this reads its collection whole.
        let mut changed: HashMap<PolicyId, Owed> = HashMap::new();
        let everything = match core.take_changed() {
            Changed::All => true,
            Changed::These(these) => {
                for (policy, oid) in these {
                    let rules = oid == policy.pid;
                    let owed = changed.entry(policy).or_default();
                    // Other rules may give this person what wasn't theirs.
                    match rules {
                        true => *owed = Owed::All,
                        false => owed.add(oid),
                    }
                }
                false
            }
        };
        let shelves: Vec<Arc<Shelf>> = self.all.lock().values().cloned().collect();
        let mut again = None;
        for shelf in shelves {
            let owed = if everything {
                Owed::All
            } else {
                changed.remove(&shelf.policy).unwrap_or_default()
            };
            again = again.into_iter().chain(shelf.look(owed).await).min();
        }
        again
    }

    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.all.lock().len()
    }
}

/// The objects a shelf is still to read.
pub(crate) enum Owed {
    All,
    These(BTreeSet<Name>),
}

impl Default for Owed {
    fn default() -> Self {
        Owed::These(BTreeSet::new())
    }
}

impl Owed {
    fn add(&mut self, oid: Name) {
        if let Owed::These(these) = self {
            these.insert(oid);
        }
    }

    fn join(&mut self, other: Owed) {
        match other {
            Owed::All => *self = Owed::All,
            Owed::These(these) => these.into_iter().for_each(|oid| self.add(oid)),
        }
    }

    fn is_none(&self) -> bool {
        matches!(self, Owed::These(these) if these.is_empty())
    }
}

/// A path at which objects lie.
#[derive(Default)]
struct Place {
    /// Each once; usually one.
    oids: Vec<Name>,
    /// `None` until it is known which of several objects stands.
    stands: Option<Arc<Standing>>,
}

struct ShelfState {
    /// The table is true: false until it was read once, and while the collection is on hold.
    open: bool,
    owed: Owed,
    /// The objects of which the path could not be read, though they stand: what is missing moves the
    /// epoch when it comes.
    later: BTreeSet<Name>,
    /// When those are read again though nothing moves, and how long after the time before.
    reread: Option<(Instant, Duration)>,
    /// The paths of several objects of which it is not known which stands.
    unranked: BTreeSet<Name>,
    /// The epoch at which this person's right to read was last known.
    looked: Option<u64>,
    objects: HashMap<Name, Object>,
    at: BTreeMap<Name, Place>,
    readers: Vec<Arc<Reader>>,
    /// The versions whose value is to be fetched, and those the fetching task was not told of yet.
    fetching: HashSet<Name>,
    fetch: Vec<Want>,
    /// The fetching task runs: it does while there is any.
    fetches: bool,
}

/// A value that is not here.
struct Want {
    path: Name,
    version: VersionName,
    /// How long after the next failure it is fetched again, unless something moves before.
    pause: Duration,
    /// When it is fetched; `None`: now.
    at: Option<Instant>,
}

/// The values one person wrote that are to be fetched.
struct Writer {
    person: Name,
    running: usize,
    waits: VecDeque<Want>,
}

/// What is to be fetched, by who wrote it: each has a turn.
#[derive(Default)]
struct Fetches(VecDeque<Writer>);

impl Fetches {
    fn add(&mut self, want: Want) {
        let person = want.version.writer();
        match self.0.iter_mut().find(|w| w.person == person) {
            Some(writer) => writer.waits.push_back(want),
            None => self.0.push_back(Writer {
                person,
                running: 0,
                waits: VecDeque::from([want]),
            }),
        }
    }

    /// The next to be fetched at `now`; [`Self::done`] gives its place back.
    fn take(&mut self, now: Instant) -> Option<Want> {
        for _ in 0..self.0.len() {
            let mut writer = self.0.pop_front()?;
            let due = |want: &Want| want.at.is_none_or(|at| at <= now);
            let next = (writer.running < FETCHES_OF_ONE)
                .then(|| writer.waits.iter().position(due))
                .flatten()
                .and_then(|at| writer.waits.remove(at));
            writer.running += usize::from(next.is_some());
            self.0.push_back(writer);
            if next.is_some() {
                return next;
            }
        }
        None
    }

    fn done(&mut self, of: &VersionName) {
        let person = of.writer();
        if let Some(at) = self.0.iter().position(|w| w.person == person) {
            self.0[at].running -= 1;
            if self.0[at].running == 0 && self.0[at].waits.is_empty() {
                self.0.remove(at);
            }
        }
    }

    fn all(&mut self) -> impl Iterator<Item = &mut Want> {
        self.0.iter_mut().flat_map(|w| &mut w.waits)
    }
}

/// What is kept in one collection.
pub(crate) struct Shelf {
    core: Arc<dyn Core>,
    policy: PolicyId,
    epoch: Epoch,
    /// Held while the table is brought up to date: one after the other.
    turn: tokio::sync::Mutex<()>,
    st: Mutex<ShelfState>,
    /// Told when something is to be fetched.
    wanting: Notify,
}

impl Shelf {
    fn new(core: Arc<dyn Core>, policy: &PolicyId) -> Shelf {
        Shelf {
            epoch: core.epoch_of(policy),
            core,
            policy: policy.clone(),
            turn: tokio::sync::Mutex::default(),
            st: Mutex::new(ShelfState {
                open: false,
                owed: Owed::All,
                later: BTreeSet::new(),
                reread: None,
                unranked: BTreeSet::new(),
                looked: None,
                objects: HashMap::new(),
                at: BTreeMap::new(),
                readers: Vec::new(),
                fetching: HashSet::new(),
                fetch: Vec::new(),
                fetches: false,
            }),
            wanting: Notify::new(),
        }
    }

    fn join(&self, reader: &Arc<Reader>) {
        let mut st = self.st.lock();
        st.readers.push(Arc::clone(reader));
        if st.open {
            reader.begin(&st.at);
        }
    }

    /// Read what is owed and `changed`, and tell the streams. When to look again though nothing
    /// moves: something is not known yet.
    pub(crate) async fn look(&self, changed: Owed) -> Option<Instant> {
        let _turn = self.turn.lock().await;
        let again = self.bring(changed).await;
        let now = Instant::now();
        let again = again.then(|| now + UNDECIDED_EVERY);
        let mut st = self.st.lock();
        st.reread = match st.reread {
            _ if st.later.is_empty() => None,
            Some((at, pause)) if at > now => Some((at, pause)),
            last => {
                let pause = last.map_or(FETCH_AGAIN, |(_, p)| (p * 2).min(FETCH_AGAIN_MAX));
                Some((now + pause, pause))
            }
        };
        again.into_iter().chain(st.reread.map(|(at, _)| at)).min()
    }

    async fn bring(&self, changed: Owed) -> bool {
        let epoch = (self.epoch)();
        let moved = {
            let mut st = self.st.lock();
            st.owed.join(changed);
            let moved = st.looked != Some(epoch);
            let due = |(at, _): (Instant, Duration)| at <= Instant::now();
            if moved || st.reread.is_some_and(due) {
                let later = std::mem::take(&mut st.later);
                st.owed.join(Owed::These(later));
            } else if st.owed.is_none() && st.unranked.is_empty() {
                return false;
            }
            moved
        };
        let mut again = false;
        if moved {
            match self.core.may_read(&self.policy).await {
                Ok(()) => self.st.lock().looked = Some(epoch),
                Err(why) if why.reason.next() == NextStep::AskOwner => {
                    let mut st = self.st.lock();
                    for reader in std::mem::take(&mut st.readers) {
                        reader.end(why.clone());
                    }
                    return false;
                }
                Err(_) => again = true,
            }
        }
        // Nothing owed still asks whether the collection is on hold.
        let owed = std::mem::take(&mut self.st.lock().owed);
        let of: Option<Vec<Name>> = match owed {
            Owed::All => None,
            Owed::These(these) => Some(these.into_iter().collect()),
        };
        match self.core.objects(&self.policy, of.as_deref()).await {
            Ok(Some(found)) => {
                let mut paths = self.place(of, found.objects, found.later);
                paths.append(&mut self.st.lock().unranked);
                again |= self.settle(paths).await;
                again |= self.unplaced(epoch).await;
                let mut st = self.st.lock();
                // One that came while it was open began at once.
                if !std::mem::replace(&mut st.open, true) {
                    for reader in &st.readers {
                        reader.begin(&st.at);
                    }
                }
                again
            }
            Ok(None) => {
                let mut st = self.st.lock();
                st.open = false;
                // What changed in the meantime is not told: at the end everything is looked at.
                st.owed = Owed::All;
                again
            }
            Err(why) => {
                tracing::debug!(policy = %self.policy.pid, "what is kept cannot be read: {}", why.why);
                self.st.lock().owed.join(match of {
                    None => Owed::All,
                    Some(these) => Owed::These(these.into_iter().collect()),
                });
                true
            }
        }
    }

    /// The objects asked for (`of`; `None`: all) are now `objects`, but for those in `later`, which
    /// stay where they are. Returns the paths this concerns.
    fn place(
        &self,
        of: Option<Vec<Name>>,
        objects: Vec<Object>,
        later: Vec<Name>,
    ) -> BTreeSet<Name> {
        let mut st = self.st.lock();
        let st = &mut *st;
        let mut gone: HashSet<Name> = match of {
            Some(of) => of.into_iter().collect(),
            None => st.objects.keys().cloned().collect(),
        };
        let mut paths = BTreeSet::new();
        for oid in later {
            gone.remove(&oid);
            st.later.insert(oid);
        }
        for object in objects {
            gone.remove(&object.oid);
            match st.objects.get(&object.oid) {
                Some(old) if *old == object => continue,
                Some(old) if old.path != object.path => {
                    take_from(&mut st.at, &old.path, &old.oid);
                    paths.insert(old.path.clone());
                }
                _ => {}
            }
            let place = st.at.entry(object.path.clone()).or_default();
            if !place.oids.contains(&object.oid) {
                place.oids.push(object.oid.clone());
            }
            paths.insert(object.path.clone());
            st.objects.insert(object.oid.clone(), object);
        }
        for oid in gone {
            if let Some(old) = st.objects.remove(&oid) {
                take_from(&mut st.at, &old.path, &oid);
                paths.insert(old.path);
            }
        }
        paths
    }

    /// Find what stands at each of `paths` and tell the streams where it is something else. Whether
    /// some of it is not known yet.
    async fn settle(&self, paths: BTreeSet<Name>) -> bool {
        let mut again = false;
        for path in paths {
            let of: Vec<(Name, Arc<Standing>)> = {
                let st = self.st.lock();
                let oids = st.at.get(&path).into_iter().flat_map(|place| &place.oids);
                let all: Vec<&Object> = oids.filter_map(|oid| st.objects.get(oid)).collect();
                // A removed object counts only where every one is.
                let removed = all.iter().all(|o| o.removed);
                let count = |o: &&&Object| removed || !o.removed;
                (all.iter().filter(count))
                    .map(|o| (o.oid.clone(), Arc::clone(&o.stands)))
                    .collect()
            };
            let stands = match of.as_slice() {
                [] => None,
                [(_, one)] => Some(Arc::clone(one)),
                _ => {
                    let oids: Vec<Name> = of.into_iter().map(|(oid, _)| oid).collect();
                    match self.core.together(&self.policy, &oids).await {
                        Ok(Some(stands)) => Some(Arc::new(stands)),
                        // They moved meanwhile, or could not be read.
                        Ok(None) | Err(_) => {
                            self.st.lock().unranked.insert(path);
                            again = true;
                            continue;
                        }
                    }
                }
            };
            let mut st = self.st.lock();
            let st = &mut *st;
            if let (Some(place), Some(stands)) = (st.at.get_mut(&path), stands) {
                if (place.stands.as_deref()).is_some_and(|old| *old == *stands) {
                    continue;
                }
                place.stands = Some(stands);
            }
            for reader in &st.readers {
                reader.changed(&path);
            }
        }
        again
    }

    /// Say at the empty path, where nothing can lie, whether there is something whose path can't be
    /// read: one of `later`, the same for as long as it is. Only while it is known at `epoch` that
    /// this person may read. Whether that isn't known yet.
    async fn unplaced(&self, epoch: u64) -> bool {
        let root = Name::root();
        let later: Vec<Name> = {
            let st = self.st.lock();
            let told = st.at.get(&root);
            let still = |place: &Place| place.oids.iter().any(|oid| st.later.contains(oid));
            if st.looked != Some(epoch) || told.is_some_and(still) {
                return false;
            }
            if told.is_none() && st.later.is_empty() {
                return false;
            }
            st.later.iter().cloned().collect()
        };
        let mut found = None;
        for oid in later {
            let one = std::slice::from_ref(&oid);
            match self.core.together(&self.policy, one).await {
                Ok(Some(stands)) => {
                    found = Some(Place {
                        stands: Some(Arc::new(stands)),
                        oids: vec![oid],
                    });
                    break;
                }
                Ok(None) => {}
                Err(_) => return true,
            }
        }
        let mut st = self.st.lock();
        match found {
            Some(place) => st.at.insert(root.clone(), place),
            None => st.at.remove(&root),
        };
        for reader in &st.readers {
            reader.changed(&root);
        }
        false
    }

    /// What the stream `reader` is to be told next.
    pub(crate) fn next(&self, reader: &Reader) -> Next {
        let st = self.st.lock();
        let mut r = reader.st.lock();
        if let Some(why) = r.ended.take() {
            return Next::Ended(why);
        }
        while st.open
            && let Some(path) = r.turn(reader)
        {
            let stands = st.at.get(&path).and_then(|place| place.stands.as_ref());
            match (stands, r.told.get(&path)) {
                (Some(stands), Some(told)) if stands == told => {}
                (Some(stands), _) if path.is_empty() => {
                    r.told.insert(path, Arc::clone(stands));
                    return Next::Unplaced(Arc::clone(stands));
                }
                (Some(stands), _) => return Next::Read(path, Arc::clone(stands)),
                (None, Some(_)) => {
                    r.told.remove(&path);
                    return Next::Gone(path);
                }
                (None, None) => {}
            }
        }
        reader.due.store(false, Ordering::Release);
        Next::Nothing
    }

    /// The value of `path`, which `stands`, was read for `reader`: what to give of it. `None` on a
    /// hold that began meanwhile: it is read again after it.
    pub(crate) fn give(
        &self,
        reader: &Reader,
        path: Name,
        stands: &Arc<Standing>,
        value: Bytes,
    ) -> Option<Kept> {
        let st = self.st.lock();
        let mut r = reader.st.lock();
        if !st.open {
            r.changed.insert(path);
            if matches!(r.first, First::Until(_)) {
                // What was told of the first values is no longer in `changed`.
                r.after = None;
            }
            return None;
        }
        r.told.insert(path.clone(), Arc::clone(stands));
        Some(of(path, stands, Some(value)))
    }

    pub(crate) fn read(
        &self,
        v: VersionName,
    ) -> impl Future<Output = Result<Bytes, Refused>> + use<> {
        let (core, policy) = (Arc::clone(&self.core), self.policy.clone());
        async move { core.value(&policy, &v, false).await }
    }

    /// Whether `v` stands at `path` still and some stream is to be told of it.
    fn wanted(&self, path: &Name, v: &VersionName) -> bool {
        let st = self.st.lock();
        let Some(stands) = st.at.get(path).and_then(|place| place.stands.as_ref()) else {
            return false;
        };
        let untold = |r: &Reader| (r.st.lock().told.get(path)).is_none_or(|told| *told != *stands);
        stands.version == *v && (st.readers.iter()).any(|r| r.what.matches(path) && untold(r))
    }

    /// The value of `version`, which stands at `path`, is not here: fetch it, again and again for as
    /// long as somebody is to be told of it, and then tell them. One task fetches all of a shelf's.
    pub(crate) fn fetch(self: &Arc<Self>, tasks: &Arc<Tasks>, path: Name, version: VersionName) {
        {
            let mut st = self.st.lock();
            if !st.fetching.insert(version.name().clone()) {
                return;
            }
            st.fetch.push(Want {
                path,
                version,
                pause: FETCH_AGAIN,
                at: None,
            });
            if std::mem::replace(&mut st.fetches, true) {
                self.wanting.notify_one();
                return;
            }
        }
        tasks.spawn(Arc::clone(self).fetches());
    }

    async fn fetches(self: Arc<Self>) {
        let mut moved = self.core.moved();
        let (mut waits, mut running) = (Fetches::default(), FuturesUnordered::new());
        // How often something moved: what failed while it did is fetched again at once.
        let mut moves = 0u64;
        // A core that is gone tells nothing more: only the time counts then.
        let mut gone = false;
        loop {
            let now = Instant::now();
            for want in std::mem::take(&mut self.st.lock().fetch) {
                waits.add(want);
            }
            while running.len() < FETCHES
                && let Some(want) = waits.take(now)
            {
                if self.wanted(&want.path, &want.version) {
                    let (shelf, began) = (&self, moves);
                    running.push(async move {
                        let value = shelf.core.value(&shelf.policy, &want.version, true);
                        let got = value.await.map(drop);
                        (want, got, began)
                    });
                } else {
                    waits.done(&want.version);
                    self.fetched(&want, true);
                }
            }
            // One that is due already waits for a place.
            let next = waits
                .all()
                .filter_map(|want| want.at)
                .filter(|at| *at > now)
                .min();
            {
                let mut st = self.st.lock();
                if st.fetching.is_empty() {
                    st.fetches = false;
                    return;
                }
            }
            let time = async {
                match next {
                    Some(at) => rt::sleep(at.saturating_duration_since(now)).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                Some((mut want, got, began)) = running.next() => {
                    waits.done(&want.version);
                    match got {
                        Err(why) if why.reason.next() == NextStep::RetryLater => {
                            want.at = (began == moves).then(|| Instant::now() + want.pause);
                            want.pause = (want.pause * 2).min(FETCH_AGAIN_MAX);
                            waits.add(want);
                        }
                        Err(why) => {
                            unreadable(&want.path, &want.version, &why);
                            self.fetched(&want, false);
                        }
                        Ok(()) => self.fetched(&want, true),
                    }
                }
                came = moved.changed(), if !gone => {
                    gone = came.is_err();
                    if !gone {
                        moves += 1;
                        waits.all().for_each(|want| want.at = None);
                    }
                }
                () = self.wanting.notified() => {}
                () = time => {}
            }
        }
    }

    /// Nothing more is done for `want`; `tell`: who reads its path looks again.
    fn fetched(&self, want: &Want, tell: bool) {
        let mut st = self.st.lock();
        st.fetching.remove(want.version.name());
        for reader in st.readers.iter().filter(|_| tell) {
            reader.changed(&want.path);
        }
    }
}

/// What `stands` at `path`, with its value.
pub(crate) fn of(path: Name, stands: &Standing, value: Option<Bytes>) -> Kept {
    Kept {
        path,
        value,
        version: Some(stands.version.clone()),
        by: stands.by.clone(),
        device: stands.device.clone(),
        said_again_by: stands.said_again_by.clone(),
        heads: stands.heads.clone(),
        omitted: stands.omitted,
    }
}

/// The value of `v` can never be given.
pub(crate) fn unreadable(path: &Name, v: &VersionName, why: &Refused) {
    tracing::warn!(%path, version = %v.name(), "a value cannot be read: {}", why.why);
}

fn take_from(at: &mut BTreeMap<Name, Place>, path: &Name, oid: &Name) {
    if let Some(place) = at.get_mut(path) {
        place.oids.retain(|held| held != oid);
        if place.oids.is_empty() {
            at.remove(path);
        }
    }
}

/// What a stream is told next of what is kept.
pub(crate) enum Next {
    /// This stands here, and its value is to be read.
    Read(Name, Arc<Standing>),
    /// This stands, and where it lies can't be read.
    Unplaced(Arc<Standing>),
    /// Nothing stands here any more.
    Gone(Name),
    /// This person may no longer read.
    Ended(Refused),
    Nothing,
}

/// How far a stream is with what was kept when it began.
enum First {
    /// The shelf was not read yet.
    Waits,
    /// Everything up to this path.
    Until(Name),
    Over,
}

struct ReaderState {
    /// The paths to be looked at.
    changed: BTreeSet<Name>,
    /// The path looked at last: the turn goes round.
    after: Option<Name>,
    first: First,
    /// What was told of each path at which something stands.
    told: HashMap<Name, Arc<Standing>>,
    ended: Option<Refused>,
}

impl ReaderState {
    /// The next path whose turn it is.
    fn turn(&mut self, reader: &Reader) -> Option<Name> {
        let from = match &self.after {
            Some(after) => Bound::Excluded(after.clone()),
            None => Bound::Unbounded,
        };
        let next = self.changed.range((from, Bound::Unbounded)).next();
        let path = match &self.first {
            First::Waits => return None,
            First::Until(last) => match next.filter(|path| *path <= last) {
                Some(path) => path.clone(),
                None => {
                    self.first = First::Over;
                    reader.begun.store(true, Ordering::Release);
                    return self.turn(reader);
                }
            },
            First::Over => next.or_else(|| self.changed.first())?.clone(),
        };
        self.changed.remove(&path);
        self.after = Some(path.clone());
        Some(path)
    }
}

/// One stream's part of a shelf.
pub(crate) struct Reader {
    what: Select,
    waker: Arc<ReaderWaker>,
    /// Something may be to tell: looked at without a lock.
    due: AtomicBool,
    /// What was kept at the beginning was given.
    begun: AtomicBool,
    st: Mutex<ReaderState>,
}

impl Reader {
    fn new(what: Select, waker: Arc<ReaderWaker>) -> Reader {
        Reader {
            what,
            waker,
            due: AtomicBool::new(false),
            begun: AtomicBool::new(false),
            st: Mutex::new(ReaderState {
                changed: BTreeSet::new(),
                after: None,
                first: First::Waits,
                told: HashMap::new(),
                ended: None,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn sizes(&self) -> (usize, usize) {
        let st = self.st.lock();
        (st.changed.len(), st.told.len())
    }

    pub(crate) fn is_due(&self) -> bool {
        self.due.load(Ordering::Acquire)
    }

    pub(crate) fn has_begun(&self) -> bool {
        self.begun.load(Ordering::Acquire)
    }

    /// The table `at` is true from now on: a stream that waited for it begins with what stands there.
    fn begin(&self, at: &BTreeMap<Name, Place>) {
        let mut st = self.st.lock();
        if matches!(st.first, First::Waits) {
            st.changed = match &self.what {
                Select::Path(path) => at
                    .get_key_value(path)
                    .map(|(k, _)| k.clone())
                    .into_iter()
                    .collect(),
                // What begins with the same components is one run in the order of names.
                Select::Prefix(prefix) => (at.range(prefix.clone()..))
                    .map(|(path, _)| path)
                    .take_while(|path| path.has_prefix(prefix))
                    .cloned()
                    .collect(),
            };
            // It may be what is asked for.
            st.changed
                .extend(at.contains_key(&Name::root()).then(Name::root));
            // With nothing there it is over at the first look.
            st.first = First::Until(st.changed.last().cloned().unwrap_or_else(Name::root));
        }
        self.tell(st);
    }

    fn changed(&self, path: &Name) {
        if path.is_empty() || self.what.matches(path) {
            let mut st = self.st.lock();
            st.changed.insert(path.clone());
            self.tell(st);
        }
    }

    fn end(&self, why: Refused) {
        let mut st = self.st.lock();
        st.ended = Some(why);
        self.tell(st);
    }

    /// Something of `st` is to be looked at. The flag is set under its lock, as it is cleared.
    fn tell(&self, st: parking_lot::MutexGuard<'_, ReaderState>) {
        self.due.store(true, Ordering::Release);
        drop(st);
        self.waker.wake();
    }
}
