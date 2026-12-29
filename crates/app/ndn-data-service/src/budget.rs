//! How much the programs that are connected take up: connections, memory, and what waits for it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use ndn_refusal::Refused;
use parking_lot::Mutex;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, SemaphorePermit, watch};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::apps::Caller;
use crate::peer::Whose;
use crate::refusal;

/// The sessions at once, and those of one app in a sandbox.
const SESSIONS_MAX: usize = 64;
const SESSIONS_OF_ONE: usize = 8;
/// The connections at once that have not said who they are, in all and of one program.
const GREETING_MAX: usize = 16;
const GREETING_OF_ONE: usize = 2;
/// The requests of one program that wait for room.
const WAITING_MAX: usize = 32;
/// The octets a permit stands for.
const UNIT: u64 = 1024;
/// How long something has the place for large ones: this, and a second for so many octets.
pub(crate) const LARGE_WITHIN: Duration = Duration::from_secs(10);
const LARGE_RATE: u64 = 1 << 20;
/// The octets of messages of one app that wait to be sent.
const EMITS_MAX: u64 = 1 << 20;

fn units(octets: u64) -> u32 {
    u32::try_from(octets.div_ceil(UNIT)).unwrap_or(u32::MAX)
}

/// Whose memory it is.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Of {
    Process(u32),
    App(Arc<str>),
}

impl Of {
    pub(crate) fn new(who: &Caller, pid: u32) -> Of {
        match who {
            Caller::Service | Caller::Person => Of::Process(pid),
            Caller::App(id) => Of::App(Arc::clone(id)),
        }
    }
}

/// What the programs take up.
pub(crate) struct Budgets {
    sessions: Arc<Semaphore>,
    /// How many sessions there are.
    open: watch::Sender<usize>,
    /// How many of whose haven't said who they are.
    greeting: Mutex<HashMap<Whose, usize>>,
    programs: Mutex<HashMap<Of, Weak<Program>>>,
    /// The one value at a time that is larger than a program's room.
    large: Arc<Semaphore>,
    of_program: u32,
    of_app: u32,
}

/// The room of one program, over all its sessions, and while anything of it is still there.
pub(crate) struct Program {
    room: Arc<Semaphore>,
    #[cfg(test)]
    units: u32,
    /// How much of it one request waits for at most. Streams take none of that, so what is
    /// asked for never waits for them.
    asks: u32,
    waiting: AtomicUsize,
    sessions: Arc<Semaphore>,
    emits: Semaphore,
}

/// Room taken, until this is dropped.
pub(crate) struct Room {
    of: Arc<Program>,
    units: OwnedSemaphorePermit,
    large: Option<Large>,
}

/// The one place for what is larger than a program's room.
struct Large {
    _place: OwnedSemaphorePermit,
    /// Waits for its time to be over, until this is dropped.
    hurries: Option<DropGuard>,
}

/// A session's place, until this is dropped.
pub(crate) struct Place<'a> {
    of: &'a Budgets,
    _all: OwnedSemaphorePermit,
    _own: OwnedSemaphorePermit,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.of.open.send_modify(|n| *n -= 1);
    }
}

impl Budgets {
    /// How many octets the values on their way to and from one program may have together, and one
    /// app in a sandbox.
    pub(crate) fn new(of_program: u64, of_app: u64) -> Budgets {
        Budgets {
            sessions: Arc::new(Semaphore::new(SESSIONS_MAX)),
            open: watch::Sender::new(0),
            greeting: Mutex::default(),
            programs: Mutex::default(),
            large: Arc::new(Semaphore::new(1)),
            of_program: units(of_program),
            of_app: units(of_app),
        }
    }

    /// How many sessions there are, now and at each change.
    pub(crate) fn open(&self) -> watch::Receiver<usize> {
        self.open.subscribe()
    }

    /// A place for one more that hasn't said who it is, if there is one.
    pub(crate) fn greets(&self, whose: Whose) -> Option<Greets<'_>> {
        let mut all = self.greeting.lock();
        let of_one = all.get(&whose).copied().unwrap_or(0);
        if of_one >= GREETING_OF_ONE || all.values().sum::<usize>() >= GREETING_MAX {
            return None;
        }
        all.insert(whose.clone(), of_one + 1);
        Some(Greets(self, whose))
    }

    /// A place for a session of `of`.
    pub(crate) fn enters(&self, of: &Program) -> Result<Place<'_>, Refused> {
        let place = |of: &Arc<Semaphore>| {
            let one = Arc::clone(of).try_acquire_owned();
            one.map_err(|_| refusal::too_many_sessions())
        };
        let place = Place {
            _own: place(&of.sessions)?,
            _all: place(&self.sessions)?,
            of: self,
        };
        self.open.send_modify(|n| *n += 1);
        Ok(place)
    }

    pub(crate) fn program(&self, of: Of) -> Arc<Program> {
        let mut all = self.programs.lock();
        all.retain(|_, p| p.strong_count() > 0);
        if let Some(known) = all.get(&of).and_then(Weak::upgrade) {
            return known;
        }
        let (units, asks, sessions) = match of {
            Of::Process(_) => (self.of_program, self.of_program, SESSIONS_MAX),
            Of::App(_) => (self.of_app, self.of_app.div_ceil(2), SESSIONS_OF_ONE),
        };
        let new = Arc::new(Program {
            room: Arc::new(Semaphore::new(units as usize)),
            #[cfg(test)]
            units,
            asks,
            waiting: AtomicUsize::new(0),
            sessions: Arc::new(Semaphore::new(sessions)),
            emits: Semaphore::new((EMITS_MAX / UNIT) as usize),
        });
        all.insert(of, Arc::downgrade(&new));
        new
    }

    /// How many octets of room `of` takes up.
    #[cfg(test)]
    pub(crate) fn taken(&self, of: &Of) -> u64 {
        let of = self.programs.lock().get(of).and_then(Weak::upgrade);
        of.map_or(0, |p| {
            (p.units as usize - p.room.available_permits()) as u64 * UNIT
        })
    }

    /// Room for `octets` of `of`, once there is some. What is larger than one request waits for
    /// takes that much, and gets in when nobody's else that is so large is on its way.
    pub(crate) async fn take(&self, of: &Arc<Program>, octets: u64) -> Result<Room, Refused> {
        let units = units(octets);
        let waits = Waits::new(&of.waiting)?;
        let ended = |_| refusal::ended();
        // Its own first: who holds the place for large ones waits for nothing of its own.
        let own = Arc::clone(&of.room).acquire_many_owned(units.min(of.asks));
        let own = own.await.map_err(ended)?;
        let large = match units > of.asks {
            true => {
                let one = Arc::clone(&self.large).acquire_owned().await;
                Some(Large {
                    _place: one.map_err(ended)?,
                    hurries: None,
                })
            }
            false => None,
        };
        drop(waits);
        Ok(Room {
            of: Arc::clone(of),
            units: own,
            large,
        })
    }
}

impl Program {
    /// Room for `octets` now, if there is, beside what one request may wait for: so streams
    /// nobody reads keep no answer from coming.
    pub(crate) fn spare(self: &Arc<Self>, octets: u64) -> Option<Room> {
        let units = units(octets);
        let left = self.room.available_permits();
        if left < units as usize + self.asks as usize {
            return None;
        }
        let units = Arc::clone(&self.room).try_acquire_many_owned(units).ok()?;
        Some(Room {
            of: Arc::clone(self),
            units,
            large: None,
        })
    }

    /// Return once messages of `octets` more may wait to be sent, until this is dropped.
    pub(crate) async fn may_queue(&self, octets: usize) -> Result<SemaphorePermit<'_>, Refused> {
        let units = units(octets as u64).clamp(1, units(EMITS_MAX));
        self.emits
            .acquire_many(units)
            .await
            .map_err(|_| refusal::ended())
    }
}

impl Room {
    /// Whether it is the one place for what is larger than a program's room: whoever has it goes
    /// on, or gives it back.
    pub(crate) fn is_large(&self) -> bool {
        self.large.is_some()
    }

    /// If it is the place for large ones: tell `late` when `octets` could have come or gone long
    /// ago and this is still there.
    pub(crate) fn hurry(&mut self, octets: u64, late: &Arc<Notify>) {
        let Some(large) = &mut self.large else { return };
        let (stop, late) = (CancellationToken::new(), Arc::clone(late));
        let within = LARGE_WITHIN + Duration::from_secs(octets.div_ceil(LARGE_RATE));
        large.hurries = Some(stop.clone().drop_guard());
        tokio::spawn(stop.run_until_cancelled_owned(async move {
            tokio::time::sleep(within).await;
            late.notify_one();
        }));
    }

    /// What was to come came; the rest is this program's to do.
    pub(crate) fn has_come(&mut self) {
        if let Some(large) = &mut self.large {
            large.hurries = None;
        }
    }

    /// It is `octets` after all.
    pub(crate) fn shrink(&mut self, octets: u64) {
        drop(self.split(octets));
    }

    /// Keep room for `octets`, and give the rest, if it is a whole unit.
    pub(crate) fn split(&mut self, octets: u64) -> Option<Room> {
        let more = self
            .units
            .num_permits()
            .checked_sub(units(octets) as usize)?;
        if self.large.is_some() || more == 0 {
            return None;
        }
        let units = self.units.split(more)?;
        Some(Room {
            of: Arc::clone(&self.of),
            units,
            large: None,
        })
    }

    /// Both together.
    pub(crate) fn join(&mut self, more: Room) {
        self.units.merge(more.units);
    }

    pub(crate) fn octets(&self) -> u64 {
        self.units.num_permits() as u64 * UNIT
    }
}

/// A connection that hasn't said who it is, until this is dropped.
pub(crate) struct Greets<'a>(&'a Budgets, Whose);

impl Drop for Greets<'_> {
    fn drop(&mut self) {
        let mut all = self.0.greeting.lock();
        if let Some(n) = all.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                all.remove(&self.1);
            }
        }
    }
}

/// One of the requests that wait.
struct Waits<'a>(&'a AtomicUsize);

impl<'a> Waits<'a> {
    fn new(of: &'a AtomicUsize) -> Result<Waits<'a>, Refused> {
        let me = Waits(of);
        match of.fetch_add(1, Ordering::SeqCst) < WAITING_MAX {
            true => Ok(me),
            false => Err(refusal::no_room()),
        }
    }
}

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
