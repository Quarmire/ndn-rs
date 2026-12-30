//! What the channels ask of the data core: who may take part, and when that may have changed.

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::Bytes;
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_policy::{Changed, PolicyId, Signer};
use ndn_refusal::Refused;
use ndn_signer::OpenFuture;
use tokio::sync::watch;

/// The persons who may take part in a collection's live data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parties {
    /// Who may send, and listen.
    pub writers: BTreeSet<Name>,
    /// Who may only listen.
    pub readers: BTreeSet<Name>,
}

/// What stands at a path or of an object: its version of highest rank, and every head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    /// The version whose value is shown.
    pub version: VersionName,
    /// The person who signed it.
    pub by: Name,
    /// The device they signed it on.
    pub device: Name,
    /// The device that said it again for them, when that is who signed `version`.
    pub said_again_by: Option<Name>,
    /// The heads in rank order, `version` first.
    pub heads: Vec<VersionName>,
    /// Heads left out of `heads`.
    pub omitted: u32,
}

/// An object of a collection that has a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    /// Its id.
    pub oid: Name,
    /// Where in the collection it lies, as its winning head says.
    pub path: Name,
    /// What stands of it.
    pub stands: Arc<Standing>,
    /// Each of its heads removes it.
    pub removed: bool,
}

/// What [`Core::objects`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// The objects that have a path.
    pub objects: Vec<Object>,
    /// Those that hold a value and of which the path cannot be read yet: something is still to
    /// come. Whether one lies at some path nobody can say.
    pub later: Vec<Name>,
}

/// What an answer is awaited as: it can be sent to another thread, but in a browser, which has one
/// and whose keys stay on it.
pub type CoreFuture<'a, T> = OpenFuture<'a, T>;

/// The epoch of one policy, read without a lookup.
pub type Epoch = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The data core, as the channels need it.
pub trait Core: Send + Sync {
    /// The epoch of `p`: a sum of counters that only rise. It has moved when anything that may
    /// change an answer about `p` has. Each channel and session keeps the closure and calls it
    /// for every message.
    fn epoch_of(&self, p: &PolicyId) -> Epoch;

    /// Ticks when a policy moved. A key marked as suspected does not tick: that is seen by
    /// comparing the epoch.
    fn moved(&self) -> watch::Receiver<u64>;

    /// Who may take part, and the epoch of `p` it is true for. `RetryLater` 128 while that is
    /// not decided.
    fn parties<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(Parties, u64), Refused>>;

    /// This device's own key, as the others know it: whose device it is decides whether it may
    /// send.
    fn me(&self) -> Result<Signer, Refused>;

    /// The key may act now, and until when (ms).
    fn stands(&self, s: &Signer) -> Result<u64, Refused>;

    /// The signer of an ask or a session, from certificates held and the ones carried; fetches
    /// nothing.
    fn authenticate<'a>(
        &'a self,
        wire: &'a Bytes,
        carried: &'a [Bytes],
    ) -> CoreFuture<'a, Result<Signer, Refused>>;

    /// This device's certificate and its issuers, at most 4 and 6,144 octets, to carry.
    fn chain(&self) -> Vec<Bytes>;

    /// Whether this device's person may read what is kept in `p`. `AskOwner` 129: not, for certain;
    /// `RetryLater` 128: that is not known yet. A collection on hold can be read: nothing is found
    /// in it until the hold ends.
    fn may_read<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(), Refused>>;

    /// The objects that changed since the last call. It empties the queue, so only one program part
    /// calls it.
    fn take_changed(&self) -> Changed;

    /// The objects of `p`, or those of them that `of` names, with what stands of each. `None` while
    /// `p` is on hold: nothing is known of any.
    fn objects<'a>(
        &'a self,
        p: &'a PolicyId,
        of: Option<&'a [Name]>,
    ) -> CoreFuture<'a, Result<Option<Found>, Refused>>;

    /// What stands where the objects `oids` of `p` lie together: their heads ranked as one object's.
    /// `None` when nothing does, or on hold.
    fn together<'a>(
        &'a self,
        p: &'a PolicyId,
        oids: &'a [Name],
    ) -> CoreFuture<'a, Result<Option<Standing>, Refused>>;

    /// The value of the version `v`, opened; with `fetch`, from the members too. `RetryLater` when it
    /// is not here whole.
    fn value<'a>(
        &'a self,
        p: &'a PolicyId,
        v: &'a VersionName,
        fetch: bool,
    ) -> CoreFuture<'a, Result<Bytes, Refused>>;
}

#[cfg(test)]
pub(crate) mod table {
    //! A `Core` that is a table in memory: a case about a removal needs no certificates.

    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::{AtomicU64, Ordering};

    use ndn_packet::NameComponent;

    use parking_lot::Mutex;

    use super::*;
    use crate::refusal;

    #[derive(Default)]
    struct Row {
        /// `None` while undecided.
        parties: Option<Parties>,
        epoch: Arc<AtomicU64>,
        /// Nothing is known of what is kept.
        hold: bool,
        /// Why this person may not read, if so.
        barred: Option<Refused>,
        objects: BTreeMap<Name, Object>,
        later: Vec<Name>,
    }

    /// What a value costs to have.
    struct Held {
        bytes: Bytes,
        /// So many fetches come to nothing before it is here.
        fails: Option<u32>,
    }

    /// A version of `path` in `p` by `device`, told apart by `nth`.
    pub(crate) fn version(p: &PolicyId, path: &str, device: &str, nth: u8) -> VersionName {
        let device: Name = device.parse().unwrap();
        let path: Name = path.parse().unwrap();
        let mut name = Name::from_components(device.components()[..1].iter().cloned())
            .append_component(NameComponent::keyword(Bytes::from_static(b"obj")))
            .append([p.pid.len() as u8; 16]);
        for c in path.components() {
            name = name.append_component(c.clone());
        }
        let digest = Bytes::copy_from_slice(&[nth; 32]);
        VersionName::parse(name.append_component(NameComponent::new(162, digest))).unwrap()
    }

    pub(crate) type Signatures = Arc<Mutex<HashMap<Bytes, Signer>>>;
    pub(crate) type Hook = Box<dyn FnMut(&Table) + Send>;

    /// The table: who takes part in each policy, which keys stand, and who signed what.
    pub(crate) struct Table {
        rows: Mutex<HashMap<PolicyId, Row>>,
        keys: Mutex<HashMap<Name, u64>>,
        /// Who signed what, shared by the tables of one world.
        signed: Mutex<Signatures>,
        me: Mutex<Option<Signer>>,
        /// How often a signature was checked.
        pub(crate) checks: AtomicU64,
        /// How often the parties were read.
        pub(crate) looks: AtomicU64,
        /// Runs while the next signature is checked.
        pub(crate) during_check: Mutex<Option<Hook>>,
        /// Runs after the parties were read, before the caller has them.
        pub(crate) after_look: Mutex<Option<Hook>>,
        /// The keyring's and the marks' part of every policy's epoch.
        shared: Arc<AtomicU64>,
        ticks: watch::Sender<u64>,
        values: Mutex<HashMap<Name, Held>>,
        /// The values opened without a fetch, and the fetches begun, by path.
        pub(crate) opened: Mutex<Vec<String>>,
        pub(crate) fetched: Mutex<Vec<String>>,
        /// A fetch of this person's values takes 4 s.
        pub(crate) slow: Mutex<Option<Name>>,
        /// While set, a value is read when it lets one.
        pub(crate) opens: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
        /// While set, the question what stands where several objects lie comes to nothing.
        pub(crate) fails: std::sync::atomic::AtomicBool,
        /// The most fetches at once, and how many there are.
        pub(crate) at_once: Mutex<(usize, usize)>,
        changed: Mutex<Option<Vec<(PolicyId, Name)>>>,
    }

    impl Default for Table {
        fn default() -> Self {
            Self {
                rows: Mutex::default(),
                keys: Mutex::default(),
                signed: Mutex::default(),
                me: Mutex::default(),
                checks: AtomicU64::new(0),
                looks: AtomicU64::new(0),
                during_check: Mutex::default(),
                after_look: Mutex::default(),
                shared: Arc::default(),
                ticks: watch::Sender::new(0),
                values: Mutex::default(),
                opened: Mutex::default(),
                fetched: Mutex::default(),
                slow: Mutex::default(),
                opens: Mutex::default(),
                fails: std::sync::atomic::AtomicBool::new(false),
                at_once: Mutex::default(),
                changed: Mutex::new(None),
            }
        }
    }

    impl Table {
        /// `p` is decided now: `parties` take part (`None`: it is undecided). The epoch of `p`
        /// moves before anything ticks.
        pub(crate) fn set(&self, p: &PolicyId, parties: Option<Parties>) {
            {
                let mut rows = self.rows.lock();
                let row = rows.entry(p.clone()).or_default();
                row.parties = parties;
                row.epoch.fetch_add(1, Ordering::AcqRel);
            }
            self.ticks.send_modify(|n| *n += 1);
        }

        /// The key `s` stands until `until` (ms), or not at all. Moves every policy's epoch and
        /// ticks nothing, as a mark does.
        pub(crate) fn key(&self, s: &Signer, until: Option<u64>) {
            let mut keys = self.keys.lock();
            match until {
                Some(until) => keys.insert(s.key.clone(), until),
                None => keys.remove(&s.key),
            };
            self.shared.fetch_add(1, Ordering::AcqRel);
        }

        /// The certificate of `s` ran out: nothing moves for it.
        pub(crate) fn ran_out(&self, s: &Signer) {
            self.keys.lock().remove(&s.key);
        }

        /// This device signs as `s`.
        pub(crate) fn i_am(&self, s: &Signer) {
            *self.me.lock() = Some(s.clone());
        }

        /// `wire` was signed by `s`.
        pub(crate) fn signed(&self, wire: Bytes, s: Signer) {
            self.signed.lock().lock().insert(wire, s);
        }

        /// This table knows who signed what `all` says from now on.
        pub(crate) fn reads(&self, all: &Signatures) {
            *self.signed.lock() = Arc::clone(all);
        }

        /// The versions `heads` stand of the object `oid`, which lies at `path`; each head is
        /// (device, number, value), the first wins. No head: the object stands no more.
        pub(crate) fn stand(
            &self,
            p: &PolicyId,
            oid: &str,
            path: &str,
            heads: &[(&str, u8, &str)],
        ) {
            let name: Name = oid.parse().unwrap();
            let all: Vec<VersionName> = (heads.iter())
                .map(|(device, nth, _)| version(p, oid, device, *nth))
                .collect();
            let object = heads.first().map(|(device, _, _)| {
                let device: Name = device.parse().unwrap();
                Object {
                    oid: name.clone(),
                    path: path.parse().unwrap(),
                    stands: Arc::new(Standing {
                        version: all[0].clone(),
                        by: Name::from_components(device.components()[..1].iter().cloned()),
                        device,
                        said_again_by: None,
                        heads: all.clone(),
                        omitted: 0,
                    }),
                    removed: heads.iter().all(|(_, _, value)| value.is_empty()),
                }
            });
            for (v, (_, _, value)) in all.iter().zip(heads) {
                let mut values = self.values.lock();
                values.entry(v.name().clone()).or_insert_with(|| Held {
                    bytes: Bytes::copy_from_slice(value.as_bytes()),
                    fails: None,
                });
            }
            {
                let mut rows = self.rows.lock();
                let row = rows.entry(p.clone()).or_default();
                match object {
                    Some(object) => row.objects.insert(name.clone(), object),
                    None => row.objects.remove(&name),
                };
            }
            if let Some(changed) = &mut *self.changed.lock() {
                changed.push((p.clone(), name));
            }
            self.ticks.send_modify(|n| *n += 1);
        }

        /// The usual case: `value` of Alice's laptop stands at `path`, which is the object's id too.
        pub(crate) fn put(&self, p: &PolicyId, path: &str, nth: u8, value: &str) {
            self.stand(p, path, path, &[("/alice/laptop", nth, value)]);
        }

        /// The value of this version of `path` is not here: `fails` fetches come to nothing.
        pub(crate) fn away(&self, p: &PolicyId, path: &str, nth: u8, fails: u32) {
            self.away_of(p, path, "/alice/laptop", nth, fails);
        }

        /// The same of a version `device` wrote.
        pub(crate) fn away_of(&self, p: &PolicyId, path: &str, device: &str, nth: u8, fails: u32) {
            let v = version(p, path, device, nth);
            let mut values = self.values.lock();
            let held = values.entry(v.name().clone()).or_insert_with(|| Held {
                bytes: Bytes::copy_from_slice(format!("v{nth}").as_bytes()),
                fails: None,
            });
            held.fails = Some(fails);
        }

        /// What the members give for this version of `path` is not its value.
        pub(crate) fn damage(&self, p: &PolicyId, path: &str, nth: u8) {
            self.away(p, path, nth, u32::MAX);
        }

        /// Too much changed to be told one by one.
        pub(crate) fn all_changed(&self) {
            *self.changed.lock() = None;
            self.ticks.send_modify(|n| *n += 1);
        }

        fn moved_on(&self, p: &PolicyId, change: impl FnOnce(&mut Row)) {
            {
                let mut rows = self.rows.lock();
                let row = rows.entry(p.clone()).or_default();
                change(row);
                row.epoch.fetch_add(1, Ordering::AcqRel);
            }
            self.ticks.send_modify(|n| *n += 1);
        }

        /// `p` is on hold, or no longer.
        pub(crate) fn hold(&self, p: &PolicyId, on: bool) {
            self.moved_on(p, |row| row.hold = on);
        }

        /// This person may not read `p` because of `why`, or may.
        pub(crate) fn bar(&self, p: &PolicyId, why: Option<Refused>) {
            self.moved_on(p, |row| row.barred = why);
        }

        /// The path of these objects cannot be read yet.
        pub(crate) fn hide(&self, p: &PolicyId, oids: &[&str]) {
            let later = oids.iter().map(|o| o.parse().unwrap()).collect();
            self.moved_on(p, |row| row.later = later);
        }

        fn run(&self, hook: &Mutex<Option<Hook>>) {
            let taken = hook.lock().take();
            if let Some(mut run) = taken {
                run(self);
                hook.lock().get_or_insert(run);
            }
        }
    }

    impl Core for Table {
        fn epoch_of(&self, p: &PolicyId) -> Epoch {
            let own = Arc::clone(&self.rows.lock().entry(p.clone()).or_default().epoch);
            let shared = Arc::clone(&self.shared);
            Arc::new(move || own.load(Ordering::Acquire) + shared.load(Ordering::Acquire))
        }

        fn moved(&self) -> watch::Receiver<u64> {
            self.ticks.subscribe()
        }

        fn parties<'a>(
            &'a self,
            p: &'a PolicyId,
        ) -> CoreFuture<'a, Result<(Parties, u64), Refused>> {
            Box::pin(async move {
                self.looks.fetch_add(1, Ordering::AcqRel);
                let (parties, epoch) = {
                    let rows = self.rows.lock();
                    let row = rows.get(p);
                    let parties = row.and_then(|r| r.parties.clone());
                    let own = row.map_or(0, |r| r.epoch.load(Ordering::Acquire));
                    (parties, own + self.shared.load(Ordering::Acquire))
                };
                self.run(&self.after_look);
                match parties {
                    Some(parties) => Ok((parties, epoch)),
                    None => Err(refusal::undecided(format_args!(
                        "the table has no row for {p:?}"
                    ))),
                }
            })
        }

        fn me(&self) -> Result<Signer, Refused> {
            let me = self.me.lock().clone();
            me.ok_or_else(|| refusal::unknown_device("this device has no certificate"))
        }

        fn stands(&self, s: &Signer) -> Result<u64, Refused> {
            match self.keys.lock().get(&s.key) {
                Some(until) => Ok(*until),
                None => Err(refusal::sender_lost(format_args!(
                    "{} does not stand",
                    s.key
                ))),
            }
        }

        fn authenticate<'a>(
            &'a self,
            wire: &'a Bytes,
            _carried: &'a [Bytes],
        ) -> CoreFuture<'a, Result<Signer, Refused>> {
            Box::pin(async move {
                self.checks.fetch_add(1, Ordering::AcqRel);
                self.run(&self.during_check);
                let signer = self.signed.lock().lock().get(wire).cloned();
                signer.ok_or_else(|| refusal::unknown_device("nobody signed these octets"))
            })
        }

        fn chain(&self) -> Vec<Bytes> {
            Vec::new()
        }

        fn may_read<'a>(&'a self, p: &'a PolicyId) -> CoreFuture<'a, Result<(), Refused>> {
            let why = self.rows.lock().get(p).and_then(|r| r.barred.clone());
            Box::pin(async move { why.map_or(Ok(()), Err) })
        }

        fn take_changed(&self) -> Changed {
            match self.changed.lock().replace(Vec::new()) {
                Some(these) => Changed::These(these),
                None => Changed::All,
            }
        }

        fn objects<'a>(
            &'a self,
            p: &'a PolicyId,
            of: Option<&'a [Name]>,
        ) -> CoreFuture<'a, Result<Option<Found>, Refused>> {
            Box::pin(async move {
                let rows = self.rows.lock();
                let Some(row) = rows.get(p) else {
                    return Ok(Some(Found::default()));
                };
                if row.hold {
                    return Ok(None);
                }
                let asked = |oid: &Name| of.is_none_or(|of| of.contains(oid));
                let objects = row.objects.values().filter(|o| asked(&o.oid));
                Ok(Some(Found {
                    objects: (objects.filter(|o| !row.later.contains(&o.oid)).cloned()).collect(),
                    later: (row.later.iter().filter(|o| asked(o)).cloned()).collect(),
                }))
            })
        }

        /// The highest digest of a winner wins.
        fn together<'a>(
            &'a self,
            p: &'a PolicyId,
            oids: &'a [Name],
        ) -> CoreFuture<'a, Result<Option<Standing>, Refused>> {
            Box::pin(async move {
                if self.fails.load(Ordering::Acquire) {
                    return Err(refusal::undecided("the store is busy"));
                }
                let rows = self.rows.lock();
                let Some(row) = rows.get(p).filter(|r| !r.hold) else {
                    return Ok(None);
                };
                let mut of: Vec<&Standing> = (oids.iter())
                    .filter_map(|oid| row.objects.get(oid))
                    .map(|o| &*o.stands)
                    .collect();
                of.sort_by_key(|s| std::cmp::Reverse(s.version.digest()));
                Ok(of.first().map(|first| Standing {
                    heads: of.iter().flat_map(|s| s.heads.iter().cloned()).collect(),
                    ..(*first).clone()
                }))
            })
        }

        fn value<'a>(
            &'a self,
            _: &'a PolicyId,
            v: &'a VersionName,
            fetch: bool,
        ) -> CoreFuture<'a, Result<Bytes, Refused>> {
            Box::pin(async move {
                let path = Name::from_components(v.readable().iter().cloned()).to_string();
                if fetch {
                    self.fetched.lock().push(path);
                    {
                        let mut at_once = self.at_once.lock();
                        at_once.1 += 1;
                        at_once.0 = at_once.0.max(at_once.1);
                    }
                    let slow = self.slow.lock().as_ref() == Some(&v.writer());
                    let takes = if slow { 4_000 } else { 10 };
                    crate::rt::sleep(std::time::Duration::from_millis(takes)).await;
                    self.at_once.lock().1 -= 1;
                } else {
                    let opens = self.opens.lock().clone();
                    if let Some(opens) = opens {
                        opens.acquire().await.unwrap().forget();
                    }
                    self.opened.lock().push(path);
                }
                let mut values = self.values.lock();
                let held = values.get_mut(v.name()).expect("a version that was put");
                match (&mut held.fails, fetch) {
                    (None, _) => {}
                    (Some(0), true) => held.fails = None,
                    (Some(u32::MAX), true) => return Err(refusal::too_large("piece", 2, 1)),
                    (Some(left), fetch) => {
                        *left -= u32::from(fetch);
                        return Err(refusal::undecided(format_args!("{} is not here", v.name())));
                    }
                }
                Ok(held.bytes.clone())
            })
        }
    }

    fn policy(pid: &str) -> PolicyId {
        PolicyId {
            owner: "/alice".parse().unwrap(),
            pid: pid.parse().unwrap(),
        }
    }

    /// A change of one policy moves its epoch, ticks, and leaves the others' alone; a key moves
    /// every epoch and ticks nothing. What `parties` answers is true for the epoch it names.
    #[tokio::test]
    async fn an_epoch_moves_with_its_own_policy_and_with_any_key() {
        let core = Table::default();
        let (a, b) = (policy("/a"), policy("/b"));
        let (of_a, of_b, moved) = (core.epoch_of(&a), core.epoch_of(&b), core.moved());
        let before = (of_a(), of_b());
        assert!(core.parties(&a).await.is_err(), "undecided");
        core.set(&a, Some(Parties::default()));
        assert_eq!((of_a(), of_b()), (before.0 + 1, before.1));
        assert!(moved.has_changed().unwrap());
        let ticks = *moved.borrow();
        let signer = Signer {
            key: "/alice/phone/KEY/1".parse().unwrap(),
            key_digest: [0; 32],
            device: "/alice/phone".parse().unwrap(),
            person: "/alice".parse().unwrap(),
        };
        assert!(core.stands(&signer).is_err());
        core.key(&signer, Some(7));
        assert_eq!(core.stands(&signer), Ok(7));
        assert_eq!((of_a(), of_b()), (before.0 + 2, before.1 + 1));
        assert_eq!(*moved.borrow(), ticks, "a key ticks nothing");
        let (_, epoch) = core.parties(&a).await.unwrap();
        assert_eq!(epoch, of_a());
        let wire = Bytes::from_static(b"wire");
        core.signed(wire.clone(), signer.clone());
        assert_eq!(core.authenticate(&wire, &[]).await, Ok(signer));
        assert!(core.authenticate(&Bytes::new(), &[]).await.is_err());
    }
}
