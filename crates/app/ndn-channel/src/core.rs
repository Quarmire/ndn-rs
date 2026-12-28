//! What the channels ask of the data core: who may take part, and when that may have changed.

use std::collections::BTreeSet;
use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_policy::{PolicyId, Signer};
use ndn_refusal::Refused;
use ndn_signer::BoxFuture;
use tokio::sync::watch;

/// The persons who may take part in a collection's live data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parties {
    /// Who may send, and listen.
    pub writers: BTreeSet<Name>,
    /// Who may only listen.
    pub readers: BTreeSet<Name>,
}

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
    fn parties<'a>(&'a self, p: &'a PolicyId) -> BoxFuture<'a, Result<(Parties, u64), Refused>>;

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
    ) -> BoxFuture<'a, Result<Signer, Refused>>;

    /// This device's certificate and its issuers, at most 4 and 6,144 octets, to carry.
    fn chain(&self) -> Vec<Bytes>;
}

#[cfg(test)]
pub(crate) mod table {
    //! A `Core` that is a table in memory: a case about a removal needs no certificates.

    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    use parking_lot::Mutex;

    use super::*;
    use crate::refusal;

    #[derive(Default)]
    struct Row {
        /// `None` while undecided.
        parties: Option<Parties>,
        epoch: Arc<AtomicU64>,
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
        ) -> BoxFuture<'a, Result<(Parties, u64), Refused>> {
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
        ) -> BoxFuture<'a, Result<Signer, Refused>> {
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
