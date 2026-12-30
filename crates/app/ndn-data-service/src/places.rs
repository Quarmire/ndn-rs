//! Which objects lie at which path of a collection. A sealed object's name doesn't say, so it is
//! read once and then kept up with what changes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_channel::{Core as _, LocalCore, Object};
use ndn_notice::Changed;
use ndn_packet::{Name, NameComponent};
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_sync::DataStore;
use parking_lot::Mutex;
use tokio::time::Instant;

use crate::feed::Changes;
use crate::{refusal, store};

/// How long what couldn't be read of where it lies isn't read again when somebody asks, though
/// nothing moved: that this person's key came moves nothing. Twice as long each time, up to the
/// second.
const AGAIN: Duration = Duration::from_secs(2);
const AGAIN_MAX: Duration = Duration::from_secs(60);

/// For how long after this device first met something it can't open nobody is told that there is
/// nothing at a path. Its key comes within that or for good not, and a save loses nothing.
pub(crate) const WAITS: Duration = Duration::from_secs(600);

/// How many collections are remembered; the one used longest ago goes first.
const KEPT: usize = 32;

/// What is to be read again.
enum Due {
    Everything,
    These(BTreeSet<Name>),
}

impl Due {
    fn add(&mut self, oid: Name) {
        if let Due::These(these) = self {
            these.insert(oid);
        }
    }
}

#[derive(Default)]
struct Index {
    at: BTreeMap<Name, BTreeSet<Name>>,
    of: HashMap<Name, Name>,
    /// Those of which it couldn't be read yet: they are read again when the epoch moved, or from
    /// `again` on.
    later: BTreeSet<Name>,
    again: Option<(Instant, Duration)>,
    /// Since when there is any such (ms), as it is on the disk; looked up once.
    since: Option<Option<u64>>,
    epoch: Option<u64>,
}

impl Index {
    fn remove(&mut self, oid: &Name) {
        if let Some(path) = self.of.remove(oid)
            && let Some(there) = self.at.get_mut(&path)
        {
            there.remove(oid);
            if there.is_empty() {
                self.at.remove(&path);
            }
        }
    }

    fn set(&mut self, oid: Name, path: Name) {
        self.remove(&oid);
        self.at.entry(path.clone()).or_default().insert(oid.clone());
        self.of.insert(oid, path);
    }
}

/// What [`Places::at`] found.
pub(crate) struct There {
    pub(crate) objects: Vec<Object>,
    /// Something else is in the collection of which it can't be read where it lies: maybe here.
    pub(crate) hides: bool,
    /// That was met not long ago, or it lay here before.
    pub(crate) waits: bool,
}

/// One collection written or read here in this run.
pub(crate) struct Place {
    due: Mutex<Due>,
    index: tokio::sync::Mutex<Index>,
    /// Held by whoever writes: one after the other.
    pub(crate) turn: tokio::sync::Mutex<()>,
    /// Held from the last look at the collection's rules until what is written under them is
    /// signed.
    pub(crate) signing: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct Used {
    of: BTreeMap<PolicyId, (u64, Arc<Place>)>,
    last: u64,
}

pub(crate) struct Places {
    core: Arc<LocalCore>,
    changes: Changes,
    of: Mutex<Used>,
    ds: Arc<dyn DataStore>,
    clock: fn() -> u64,
}

/// Where it says since when something in `p` can't be opened here.
fn shut_at(p: &PolicyId) -> Name {
    store::record("shut").append_component(NameComponent::generic(p.prefix().encode_to_tlv()))
}

impl Places {
    pub(crate) fn new(
        core: Arc<LocalCore>,
        changes: Changes,
        ds: Arc<dyn DataStore>,
        clock: fn() -> u64,
    ) -> Places {
        Places {
            core,
            changes,
            of: Mutex::default(),
            ds,
            clock,
        }
    }

    /// Whether something in `p` can't be opened (`hides`) and that was met not longer ago than
    /// [`WAITS`]. What else comes meanwhile that can't be opened starts nothing anew, nor does a
    /// restart: only once there was none.
    async fn waits(
        &self,
        p: &PolicyId,
        since: &mut Option<Option<u64>>,
        hides: bool,
    ) -> Result<bool, Refused> {
        let at = shut_at(p);
        let known = *since.get_or_insert_with(|| {
            let kept = self.ds.get(&at)?;
            Some(u64::from_be_bytes(kept[..].try_into().ok()?))
        });
        if !hides {
            if known.is_some() {
                self.ds.remove(&at);
                *since = Some(None);
            }
            return Ok(false);
        }
        let now = (self.clock)();
        // One of a time to come was written by a clock that went wrong.
        let from = match known.filter(|met| *met <= now) {
            Some(met) => met,
            None => {
                self.ds
                    .insert(at, Bytes::copy_from_slice(&now.to_be_bytes()));
                store::sync(&self.ds).await?;
                *since = Some(Some(now));
                now
            }
        };
        Ok(now - from < WAITS.as_millis() as u64)
    }

    pub(crate) fn of(&self, p: &PolicyId) -> Arc<Place> {
        let mut all = self.of.lock();
        all.last += 1;
        let now = all.last;
        if let Some((used, place)) = all.of.get_mut(p) {
            *used = now;
            return Arc::clone(place);
        }
        let place = Arc::new(Place {
            due: Mutex::new(Due::Everything),
            index: tokio::sync::Mutex::default(),
            turn: tokio::sync::Mutex::default(),
            signing: tokio::sync::Mutex::default(),
        });
        all.of.insert(p.clone(), (now, Arc::clone(&place)));
        // Somebody who has one takes a turn there: another one would be another turn.
        let idle = all
            .of
            .iter()
            .filter(|(_, (_, at))| Arc::strong_count(at) == 1);
        let oldest = idle
            .min_by_key(|(_, (used, _))| *used)
            .map(|(p, _)| p.clone());
        if all.of.len() > KEPT
            && let Some(oldest) = oldest
        {
            all.of.remove(&oldest);
        }
        place
    }

    #[cfg(test)]
    pub(crate) fn kept(&self) -> BTreeSet<PolicyId> {
        self.of.lock().of.keys().cloned().collect()
    }

    /// `oid` of `p` changed, and nobody was told yet.
    pub(crate) fn changed(&self, p: &PolicyId, oid: Name) {
        self.of(p).due.lock().add(oid);
    }

    /// Tell each collection what changed in it.
    fn hear(&self) {
        let all = self.of.lock();
        match self.changes.take() {
            Changed::All => {
                for (_, place) in all.of.values() {
                    *place.due.lock() = Due::Everything;
                }
            }
            Changed::These(these) => {
                for (p, oid) in these {
                    if let Some((_, place)) = all.of.get(&p) {
                        // Another policy may let others' versions count.
                        let mut due = place.due.lock();
                        match oid == p.pid {
                            true => *due = Due::Everything,
                            false => due.add(oid),
                        }
                    }
                }
            }
        }
    }

    /// The objects of `p` at `path` as they stand now. `RetryLater` 128 on a hold.
    pub(crate) async fn at(&self, p: &PolicyId, path: &Name) -> Result<There, Refused> {
        self.hear();
        let place = self.of(p);
        let mut index = place.index.lock().await;
        let epoch = Some(self.core.epoch_of(p)());
        let now = Instant::now();
        if index.epoch != epoch || index.again.is_some_and(|(at, _)| at <= now) {
            let later = std::mem::take(&mut index.later);
            let mut due = place.due.lock();
            later.into_iter().for_each(|oid| due.add(oid));
        }
        index.epoch = epoch;
        let due = std::mem::replace(&mut *place.due.lock(), Due::These(BTreeSet::new()));
        if let Err(e) = self.catch_up(p, &mut index, &due).await {
            // It is due still.
            let mut again = place.due.lock();
            match due {
                Due::Everything => *again = Due::Everything,
                Due::These(these) => these.into_iter().for_each(|oid| again.add(oid)),
            }
            return Err(e);
        }
        let hides = !index.later.is_empty();
        index.again = match index.again {
            _ if !hides => None,
            Some((at, pause)) if at > now => Some((at, pause)),
            last => {
                let pause = last.map_or(AGAIN, |(_, pause)| (pause * 2).min(AGAIN_MAX));
                Some((now + pause, pause))
            }
        };
        let waits = self.waits(p, &mut index.since, hides).await?;
        let mut oids: Vec<Name> = index.at.get(path).into_iter().flatten().cloned().collect();
        drop(index);
        let plain = p.pid.components().iter().chain(path.components()).cloned();
        let plain = Name::from_components(plain);
        if !oids.contains(&plain) {
            oids.push(plain);
        }
        let mut found = self.objects(p, Some(&oids)).await?;
        found.objects.retain(|o| o.path == *path);
        // Those lay at this path: that nothing is here is wrong, however long it takes.
        let lay_here = !found.later.is_empty();
        Ok(There {
            hides: hides || lay_here,
            waits: waits || lay_here,
            objects: found.objects,
        })
    }

    async fn objects(
        &self,
        p: &PolicyId,
        of: Option<&[Name]>,
    ) -> Result<ndn_channel::Found, Refused> {
        let found = self.core.objects(p, of).await?;
        found.ok_or_else(refusal::on_hold)
    }

    async fn catch_up(&self, p: &PolicyId, index: &mut Index, due: &Due) -> Result<(), Refused> {
        let found = match due {
            Due::Everything => {
                let found = self.objects(p, None).await?;
                *index = Index {
                    epoch: index.epoch,
                    again: index.again,
                    since: index.since,
                    ..Index::default()
                };
                found
            }
            Due::These(these) if these.is_empty() => return Ok(()),
            Due::These(these) => {
                let of: Vec<Name> = these.iter().cloned().collect();
                let found = self.objects(p, Some(&of)).await?;
                // What can't be read now lies where it did, as far as anybody can tell.
                let shut = |oid: &&Name| found.later.contains(oid);
                (these.iter().filter(|oid| !shut(oid))).for_each(|oid| index.remove(oid));
                found
            }
        };
        for o in found.objects {
            index.set(o.oid, o.path);
        }
        index.later.extend(found.later);
        Ok(())
    }
}
