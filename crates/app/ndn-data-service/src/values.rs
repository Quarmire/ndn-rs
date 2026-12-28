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
use ndn_object::VersionName;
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

/// The disk that holds the store.
pub(crate) struct Disk {
    /// How many octets are free, and how many there are.
    pub(crate) measure: Box<dyn Fn() -> std::io::Result<(u64, u64)> + Send + Sync>,
    /// How many stay free; `None`: the larger of 2 GiB and a twentieth.
    pub(crate) keep_free: Option<u64>,
}

impl Disk {
    /// Whether `more` octets leave enough free; else how many are free.
    fn room(&self, more: u64) -> Result<(), Option<u64>> {
        let (free, all) = (self.measure)().map_err(|e| {
            tracing::warn!(%e, "how much of the disk is free cannot be told");
            None
        })?;
        let keep = self.keep_free.unwrap_or((2 << 30).max(all / 20));
        match free.checked_sub(more).is_some_and(|left| left >= keep) {
            true => Ok(()),
            false => Err(Some(free)),
        }
    }
}

/// A value that is to be fetched.
struct Owed {
    size: u64,
    /// The later it came, the higher, and the sooner it is fetched.
    turn: u64,
    next: Instant,
    pause: Duration,
}

/// An object of a collection.
type At = (PolicyId, Name);
type Fetched = (At, VersionName, bool);

#[derive(Default)]
struct Values {
    /// Of what stands only: what is replaced before its turn is fetched by nobody.
    owed: BTreeMap<At, HashMap<VersionName, Owed>>,
    turn: u64,
    running: HashMap<VersionName, u64>,
    /// The disk had no room, and a person was told.
    low: bool,
}

impl Parts {
    /// Fetch what stands and isn't here, for ever.
    pub(crate) async fn fetch_values(me: Weak<Parts>, changes: Changes) {
        let mut values = Values::default();
        let mut fetches: FuturesUnordered<BoxFuture<'static, Fetched>> = FuturesUnordered::new();
        let mut ticks = changes.ticks();
        loop {
            let due = {
                let Some(me) = me.upgrade() else { return };
                ticks.borrow_and_update();
                values.see(&me, changes.take()).await;
                values.begin(&me, &mut fetches)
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

impl Values {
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
        for p in whole {
            self.owed.retain(|(q, _), _| *q != p);
            let held = me.policy.held_data(&p).await.unwrap_or_default();
            let oids: HashSet<Name> = held.iter().map(VersionName::pid).collect();
            these.extend(oids.into_iter().map(|oid| (p.clone(), oid)));
        }
        for (i, at) in these.into_iter().enumerate() {
            self.look(me, at).await;
            if i % BREATH == BREATH - 1 {
                tokio::task::yield_now().await;
            }
        }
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
        for v in heads.into_iter().filter(|v| v.keyword() == b"obj") {
            if let Some(owed) = before.remove(&v) {
                now.insert(v, owed);
                continue;
            }
            match me.objects.lacks(&v) {
                Ok(Some(size)) if size <= BY_ITSELF_MAX => {
                    self.turn += 1;
                    let owed = Owed {
                        size,
                        turn: self.turn,
                        next: Instant::now(),
                        pause: PAUSE,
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

    /// Fetch what is next. When there may be more to do, unless something moves before.
    fn begin(
        &mut self,
        me: &Parts,
        fetches: &mut FuturesUnordered<BoxFuture<'static, Fetched>>,
    ) -> Option<Instant> {
        let now = Instant::now();
        let mut waiting = Vec::new();
        for (at, of) in &self.owed {
            let of = of.iter().filter(|(v, _)| !self.running.contains_key(*v));
            waiting.extend(of.map(|(v, o)| (o.turn, o.next, o.size, at, v)));
        }
        let later = waiting.iter().map(|w| w.1).filter(|t| *t > now).min();
        waiting.retain(|w| w.1 <= now);
        waiting.sort_unstable_by_key(|w| std::cmp::Reverse(w.0));
        // Whether there is room again is to be seen, though nothing waits any more.
        if self.low && waiting.is_empty() && me.disk.room(0).is_ok() {
            self.low = false;
            me.alerts.disk_has_room();
        }
        for (_, _, size, at, v) in waiting {
            if self.running.len() >= AT_ONCE {
                break;
            }
            let more = self.running.values().sum::<u64>() + size;
            if let Err(free) = me.disk.room(more) {
                if !self.low {
                    self.low = true;
                    me.alerts.disk_low(free);
                }
                break;
            }
            if std::mem::take(&mut self.low) {
                me.alerts.disk_has_room();
            }
            self.running.insert(v.clone(), size);
            let (objects, net) = (Arc::clone(&me.objects), me.notices.net(&at.0));
            let (at, v) = (at.clone(), v.clone());
            fetches.push(Box::pin(async move {
                let got = objects.value(&v, Some(&net)).await;
                if let Err(e) = &got {
                    tracing::debug!(version = %v.name(), why = %e.why, "its value is not here yet");
                }
                (at, v, got.is_ok())
            }));
        }
        let look = self.low.then(|| now + LOOK);
        later.into_iter().chain(look).min()
    }

    fn done(&mut self, (at, v, got): Fetched) {
        self.running.remove(&v);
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
