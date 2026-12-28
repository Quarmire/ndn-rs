//! What is kept in the collections somebody here reads: which object lies at which path and what
//! stands there, one table in memory per collection, and what each stream is still to be told of it.
//!
//! A stream holds the **set of paths** that changed since it was told of them, never the changes
//! themselves: it is as long as the collection has paths at most, and a path is read when the stream
//! comes to it, so what is given is the newest there is.
//!
//! Locks are taken in this order: the table of shelves, a shelf's state, a stream's state.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::{Changed, PolicyId};
use ndn_refusal::{NextStep, Refused};
use parking_lot::Mutex;
use tokio::sync::{Notify, Semaphore};

use super::api::{Kept, Select};
use super::core::{Core, Epoch, Object, Standing};
use super::local::ReaderWaker;
use super::rt::{self, Tasks};

/// The most values of one collection fetched at once.
const FETCHES: usize = 8;

/// How long after a fetch that came to nothing the next is made: twice as long each time, up to the
/// second.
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

    /// Bring every shelf up to date with what changed since the last call. Whether one is to be
    /// looked at again soon.
    pub(crate) async fn follow(&self, core: &Arc<dyn Core>) -> bool {
        // Taken whoever reads: a shelf made after this reads its collection whole.
        let mut changed: HashMap<PolicyId, Owed> = HashMap::new();
        let everything = match core.take_changed() {
            Changed::All => true,
            Changed::These(these) => {
                for (policy, oid) in these {
                    changed.entry(policy).or_default().add(oid);
                }
                false
            }
        };
        let shelves: Vec<Arc<Shelf>> = self.all.lock().values().cloned().collect();
        let mut again = false;
        for shelf in shelves {
            let owed = if everything {
                Owed::All
            } else {
                changed.remove(&shelf.policy).unwrap_or_default()
            };
            again |= shelf.look(owed).await;
        }
        again
    }

    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.all.lock().len()
    }
}

/// The objects a shelf is still to read.
#[derive(Clone)]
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
    oids: BTreeSet<Name>,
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
    /// The epoch at which this person's right to read was last known.
    looked: Option<u64>,
    objects: HashMap<Name, Object>,
    at: BTreeMap<Name, Place>,
    readers: Vec<Arc<Reader>>,
    /// The versions whose value is being fetched.
    fetching: HashSet<Name>,
}

/// What is kept in one collection.
pub(crate) struct Shelf {
    core: Arc<dyn Core>,
    policy: PolicyId,
    epoch: Epoch,
    /// Held while the table is brought up to date: one after the other.
    turn: tokio::sync::Mutex<()>,
    st: Mutex<ShelfState>,
    fetches: Semaphore,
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
                looked: None,
                objects: HashMap::new(),
                at: BTreeMap::new(),
                readers: Vec::new(),
                fetching: HashSet::new(),
            }),
            fetches: Semaphore::new(FETCHES),
        }
    }

    fn join(&self, reader: &Arc<Reader>) {
        let mut st = self.st.lock();
        st.readers.push(Arc::clone(reader));
        if st.open {
            reader.begin(&st.at);
        }
    }

    /// Read what is owed and `changed`, and tell the streams. Whether to look again soon though
    /// nothing moves: something is not known yet.
    pub(crate) async fn look(&self, changed: Owed) -> bool {
        let _turn = self.turn.lock().await;
        let epoch = (self.epoch)();
        let moved = {
            let mut st = self.st.lock();
            st.owed.join(changed);
            let moved = st.looked != Some(epoch);
            if moved {
                let later = std::mem::take(&mut st.later);
                st.owed.join(Owed::These(later));
            } else if st.owed.is_none() {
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
        let of: Option<Vec<Name>> = match &owed {
            Owed::All => None,
            Owed::These(these) => Some(these.iter().cloned().collect()),
        };
        match self.core.objects(&self.policy, of.as_deref()).await {
            Ok(Some(found)) => {
                let paths = self.place(of, found.objects, found.later);
                self.settle(paths).await;
                let mut st = self.st.lock();
                st.open = true;
                for reader in &st.readers {
                    reader.begin(&st.at);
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
                self.st.lock().owed.join(owed);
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
            place.oids.insert(object.oid.clone());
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

    /// Find what stands at each of `paths` and tell the streams where it is something else.
    async fn settle(&self, paths: BTreeSet<Name>) {
        for path in paths {
            let of: Vec<Object> = {
                let st = self.st.lock();
                let oids = st.at.get(&path).into_iter().flat_map(|place| &place.oids);
                let all: Vec<&Object> = oids.filter_map(|oid| st.objects.get(oid)).collect();
                // A removed object counts only where every one is.
                let removed = all.iter().all(|o| o.removed);
                let count = |o: &&&Object| removed || !o.removed;
                all.iter().filter(count).map(|o| (*o).clone()).collect()
            };
            let stands = match of.as_slice() {
                [] => None,
                [one] => Some(one.stands.clone()),
                several => {
                    let oids: Vec<Name> = several.iter().map(|o| o.oid.clone()).collect();
                    match self.core.together(&self.policy, &oids).await {
                        Ok(Some(stands)) => Some(stands),
                        // They moved meanwhile: the change that says so is on its way.
                        Ok(None) | Err(_) => {
                            let mut st = self.st.lock();
                            oids.into_iter().for_each(|oid| st.owed.add(oid));
                            continue;
                        }
                    }
                }
            };
            let mut st = self.st.lock();
            let st = &mut *st;
            if let (Some(place), Some(stands)) = (st.at.get_mut(&path), stands) {
                if (place.stands.as_deref()).is_some_and(|old| old.heads == stands.heads) {
                    continue;
                }
                place.stands = Some(Arc::new(stands));
            }
            for reader in &st.readers {
                reader.changed(&path);
            }
        }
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
                (Some(stands), Some(told)) if stands.heads == *told => {}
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
        stands: &Standing,
        value: Bytes,
    ) -> Option<Kept> {
        let st = self.st.lock();
        let mut r = reader.st.lock();
        if !st.open {
            r.changed.insert(path);
            return None;
        }
        r.told.insert(path.clone(), stands.heads.clone());
        Some(Kept {
            path,
            value: Some(value),
            version: Some(stands.version.clone()),
            by: stands.by.clone(),
            device: stands.device.clone(),
            heads: stands.heads.clone(),
            omitted: stands.omitted,
        })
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
        stands.version == *v
            && (st.readers.iter())
                .any(|r| r.what.matches(path) && r.st.lock().told.get(path) != Some(&stands.heads))
    }

    /// The value of `v`, which stands at `path`, is not here: fetch it, again and again for as long as
    /// somebody is to be told of it, and then tell them.
    pub(crate) fn fetch(self: &Arc<Self>, tasks: &Arc<Tasks>, path: Name, v: VersionName) {
        if !self.st.lock().fetching.insert(v.name().clone()) {
            return;
        }
        let shelf = Arc::clone(self);
        tasks.spawn(async move {
            let (mut moved, mut pause) = (shelf.core.moved(), FETCH_AGAIN);
            let mut never = false;
            while shelf.wanted(&path, &v) {
                let got = {
                    let Ok(_place) = shelf.fetches.acquire().await else {
                        return;
                    };
                    if !shelf.wanted(&path, &v) {
                        break;
                    }
                    moved.borrow_and_update();
                    shelf.core.value(&shelf.policy, &v, true).await
                };
                match got {
                    Err(why) if why.reason.next() == NextStep::RetryLater => {
                        // A core that is gone tells nothing more: only the time counts then.
                        let ticked = async {
                            if moved.changed().await.is_err() {
                                std::future::pending::<()>().await;
                            }
                        };
                        let _ = rt::timeout(pause, ticked).await;
                        pause = (pause * 2).min(FETCH_AGAIN_MAX);
                    }
                    Err(why) => {
                        unreadable(&path, &v, &why);
                        never = true;
                        break;
                    }
                    Ok(_) => break,
                }
            }
            let mut st = shelf.st.lock();
            st.fetching.remove(v.name());
            if never {
                return;
            }
            for reader in &st.readers {
                reader.changed(&path);
            }
        });
    }
}

/// The value of `v` can never be given.
pub(crate) fn unreadable(path: &Name, v: &VersionName, why: &Refused) {
    tracing::warn!(%path, version = %v.name(), "a value cannot be read: {}", why.why);
}

fn take_from(at: &mut BTreeMap<Name, Place>, path: &Name, oid: &Name) {
    if let Some(place) = at.get_mut(path) {
        place.oids.remove(oid);
        if place.oids.is_empty() {
            at.remove(path);
        }
    }
}

/// What a stream is told next of what is kept.
pub(crate) enum Next {
    /// This stands here, and its value is to be read.
    Read(Name, Arc<Standing>),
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
    /// The heads told of each path at which something stands.
    told: HashMap<Name, Vec<VersionName>>,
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
            st.changed = (at.keys().filter(|path| self.what.matches(path)).cloned()).collect();
            // With nothing there it is over at the first look.
            st.first = First::Until(st.changed.last().cloned().unwrap_or_else(Name::root));
        }
        self.tell(st);
    }

    fn changed(&self, path: &Name) {
        if self.what.matches(path) {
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
