//! What a process that has the links but no collections answers them from.
//!
//! It is told by commands, each numbered one higher than the last. Whatever breaks that order or
//! a command's shape, and the end of whoever tells it, leaves a table that carries nothing until
//! it is told everything again. The links' own entries and paths stay meanwhile: nobody is cut
//! off for a restart.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use ndn_packet::Name;
use ndn_refusal::Refused;
use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;

use crate::rows::{Mark, Row, departure_carries, mark_of, stranger_may_ask};
use crate::wire::{self, RESET};
use crate::{
    Collection, Entry, LinkChange, Routes, Shared, Shares, Surfaced, Taking, refusal, shares,
};

/// The most octets of changes applied together.
const BODY_MAX: usize = 16 << 20;

/// Whom a [`Table`] asks to take a departure told by a peer: the device that tells it, the
/// folder and the version.
pub type Sink = Box<dyn for<'a> Fn(&'a Name, &'a Name, &'a Name) -> Taking<'a> + Send + Sync>;

/// The table of what links may carry, told by commands ([`encode`](crate::encode)).
pub struct Table {
    device: Name,
    person: Name,
    clock: fn() -> u64,
    sink: Sink,
    /// What the links read, replaced whole at each change.
    now: ArcSwap<Now>,
    told: Mutex<Told>,
    changes: watch::Sender<u64>,
}

#[derive(Clone, Default)]
struct Now {
    collections: BTreeMap<Name, Held>,
    /// What `collections` come to.
    shares: Arc<Shares>,
    routes: Arc<Routes>,
    open_until: u64,
    /// By version: its payload, and until when.
    departures: BTreeMap<Name, (Option<[u8; 32]>, u64)>,
}

#[derive(Clone)]
struct Held {
    of: Arc<Collection>,
    /// It only grows, so it isn't replaced with the rest.
    marks: Arc<RwLock<HashSet<Mark>>>,
}

#[derive(Default)]
struct Told {
    /// The number of the next command; `None` while only a reset will do.
    next: Option<u64>,
    /// The octets of a command that aren't all here.
    part: BytesMut,
    /// The grants the links have.
    grants: BTreeSet<([u8; 32], Name)>,
}

impl Table {
    /// One of `device`, a device of `person`, that carries nothing yet. `clock` gives
    /// milliseconds since the Unix epoch.
    pub fn new(device: Name, person: Name, clock: fn() -> u64, sink: Sink) -> Table {
        Table {
            device,
            person,
            clock,
            sink,
            now: ArcSwap::default(),
            told: Mutex::default(),
            changes: watch::channel(0).0,
        }
    }

    /// Take one command. What the links' own entries have to follow is returned, in order, and
    /// is the caller's to give them before anything else.
    ///
    /// Refused, and nothing carried until a [`Reset`](LinkChange::Reset): one out of order
    /// (`FixRequest` 224), one of another shape (225), one of a newer version (`Upgrade` 224).
    pub fn apply(&self, command: &Bytes) -> Result<Vec<Entry>, Refused> {
        let mut told = self.told.lock();
        let r = self.take(&mut told, command);
        if r.is_err() {
            self.close(&mut told);
        }
        r
    }

    /// Whoever told it is gone.
    pub fn end(&self) {
        self.close(&mut self.told.lock());
    }

    fn close(&self, told: &mut Told) {
        told.next = None;
        told.part.clear();
        let before = self.now.load();
        // Who may link stays with the links' own entries.
        self.now.store(Arc::new(Now {
            routes: Arc::clone(&before.routes),
            shares: Arc::clone(&before.shares),
            ..Now::default()
        }));
        self.tick();
    }

    fn tick(&self) {
        self.changes.send_modify(|n| *n += 1);
    }

    fn take(&self, told: &mut Told, command: &Bytes) -> Result<Vec<Entry>, Refused> {
        let part = wire::command(command)?;
        let resets = u64::from(part.octets[0]) == RESET;
        if told.next != Some(part.number) {
            if !resets {
                return Err(refusal::gap(part.number, told.next));
            }
            told.part.clear();
        }
        told.next = part.number.checked_add(1);
        if told.part.len() + part.octets.len() > BODY_MAX {
            return Err(refusal::malformed("too much is told at once"));
        }
        told.part.extend_from_slice(&part.octets);
        if !part.last {
            return Ok(Vec::new());
        }
        let changes = wire::changes(std::mem::take(&mut told.part).freeze())?;
        self.change(&mut told.grants, changes)
    }

    fn change(
        &self,
        grants: &mut BTreeSet<([u8; 32], Name)>,
        changes: Vec<LinkChange>,
    ) -> Result<Vec<Entry>, Refused> {
        let before = self.now.load();
        let resets = matches!(changes.first(), Some(LinkChange::Reset));
        let mut now = match resets {
            true => Cow::Owned(Now::default()),
            false => Cow::Borrowed(&**before),
        };
        let mut known = Vec::new();
        let mut entries = Vec::new();
        let mut moved = resets;
        let mut others = resets;
        for change in changes.into_iter().skip(usize::from(resets)) {
            match change {
                LinkChange::Reset => {
                    return Err(refusal::malformed("a reset comes after other changes"));
                }
                LinkChange::Collection(c) => {
                    let of = &mut now.to_mut().collections;
                    let marks = of.get(&c.folder).map(|h| Arc::clone(&h.marks));
                    let held = Held {
                        marks: marks.unwrap_or_default(),
                        of: Arc::new(c),
                    };
                    of.insert(held.of.folder.clone(), held);
                    (moved, others) = (true, true);
                }
                LinkChange::Gone(folder) => {
                    now.to_mut().collections.remove(&folder);
                    (moved, others) = (true, true);
                }
                LinkChange::Known { folder, marks } => {
                    let of = now.collections.get(&folder);
                    let of = of.ok_or_else(|| {
                        refusal::malformed(format_args!("{folder} was never told of"))
                    })?;
                    known.push((Arc::clone(&of.marks), marks));
                }
                LinkChange::Routes(r) => {
                    now.to_mut().routes = Arc::new(r);
                    moved = true;
                }
                LinkChange::OpenUntil(ms) => now.to_mut().open_until = ms,
                LinkChange::Entry(e) => {
                    if let Entry::Departure(d) = &e {
                        let at = (self.clock)();
                        let of = &mut now.to_mut().departures;
                        of.retain(|_, (_, until)| *until > at);
                        of.insert(d.version.clone(), (d.payload, d.until_ms));
                    }
                    entries.push(e);
                }
            }
        }
        for (of, marks) in known {
            of.write().extend(marks);
        }
        if let Cow::Owned(mut now) = now {
            if others {
                let of = now.collections.values().map(|h| &*h.of);
                now.shares = Arc::new(shares(of, &self.person, &before.shares));
            }
            self.now.store(Arc::new(now));
        }
        let mut stale = match resets {
            true => std::mem::take(grants),
            false => BTreeSet::new(),
        };
        for e in &entries {
            match e {
                Entry::Grant(g) => {
                    let at = (g.key, g.folder.clone());
                    stale.remove(&at);
                    grants.insert(at);
                }
                Entry::Revoke { key, folder } => {
                    grants.remove(&(*key, folder.clone()));
                }
                Entry::Departure(_) => {}
            }
        }
        let stale = stale.into_iter();
        entries.extend(stale.map(|(key, folder)| Entry::Revoke { key, folder }));
        if moved {
            self.tick();
        }
        Ok(entries)
    }

    fn row(&self, folder: &Name, name: &Name, peer: bool) -> Option<Row> {
        let now = self.now.load();
        let held = now.collections.get(folder)?;
        let known = |n: &Name| !peer || mark_of(n).is_some_and(|m| held.marks.read().contains(&m));
        held.of.row(&self.device, name, &known)
    }
}

impl Surfaced for Table {
    fn person(&self) -> Option<Name> {
        Some(self.person.clone())
    }

    fn open(&self) -> bool {
        (self.clock)() < self.now.load().open_until
    }

    fn carries(&self, name: &Name) -> bool {
        stranger_may_ask(&self.device, &self.person, name) && self.open()
    }

    fn grant_carries(&self, folder: &Name, name: &Name) -> bool {
        self.row(folder, name, false).is_some()
    }

    fn peer_may_ask(&self, folder: &Name, name: &Name) -> bool {
        self.row(folder, name, true).is_some()
    }

    fn peer_may_answer(&self, folder: &Name, person: &Name, name: &Name) -> bool {
        let now = self.now.load();
        let of = now.collections.get(folder).map(|h| &h.of);
        of.is_some_and(|c| c.may_answer(&self.device, &self.person, person, name))
    }

    fn departure_carries(&self, version: &Name, name: &Name) -> bool {
        let now = self.now.load();
        let of = now.departures.get(version);
        of.is_some_and(|(payload, until)| {
            (self.clock)() < *until && departure_carries(version, name, |_| *payload)
        })
    }

    fn collection(&self, folder: &Name) -> Option<Collection> {
        let now = self.now.load();
        now.collections.get(folder).map(|h| (*h.of).clone())
    }

    fn shared_with(&self, person: &Name) -> Arc<[Shared]> {
        self.now
            .load()
            .shares
            .get(person)
            .cloned()
            .unwrap_or_default()
    }

    fn routes(&self) -> Routes {
        (*self.now.load().routes).clone()
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn take_departure<'a>(
        &'a self,
        from: &'a Name,
        folder: &'a Name,
        version: &'a Name,
    ) -> Taking<'a> {
        if !self.now.load().collections.contains_key(folder) {
            return Box::pin(std::future::ready(Err(refusal::unknown(folder))));
        }
        (self.sink)(from, folder, version)
    }
}
