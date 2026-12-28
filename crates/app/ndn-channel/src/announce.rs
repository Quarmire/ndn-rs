//! The announce: a sender says in a collection's sync group that it sends there, and in which modes.
//! It is unsigned and decides nothing: a listener that hears one asks, and judges the answer.
//!
//! Who begins to listen says so too, with an announce that names nobody, and every sender that hears
//! it announces again: otherwise the listener would wait up to 30 s for the next.
//!
//! Anybody can write one, so what it can make a listener do is bounded ([`Hearing`]): one ask of one
//! instance for one mode it has no session of; every [`KNOWN_EVERY`] for an instance that answered
//! before, and from one budget of the collection for all the others together.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_packet::encode::InterestBuilder;
use ndn_packet::{Interest, Name};
use ndn_policy::PolicyId;
use ndn_refusal::{Reason, Refused};
use ndn_transport::FaceId;

use super::channels::Bucket;
use super::names;
use super::refusal;
use super::task::Hub;
use super::wire::{ANNOUNCE_MAX, Announce, ChannelMode};
use crate::rt::{self, Instant};

/// How long an announce lives.
const ANNOUNCE_LIFETIME: Duration = Duration::from_secs(1);

/// How many forwarders an announce passes at most.
const ANNOUNCE_HOPS: u8 = 8;

/// How often an instance that answered before is asked for the same mode because of an announce.
const KNOWN_EVERY: Duration = Duration::from_secs(10);

/// The asks a collection's announces of other instances may cause: at once, then a second.
const OTHERS_BURST: f64 = 8.0;
const OTHERS_PER_SEC: f64 = 1.0;

/// How long after it began to listen a process asks a second time who sends: the first may have come
/// before a forwarder knew the group. Longer than an announce lives, for two of one name within that
/// time are one to a forwarder.
const WHO_AGAIN: Duration = Duration::from_secs(2);

/// How long a sender that is asked waits at most, so that not all answer at once, and how often it
/// says so in a collection.
const SAID_WITHIN_MS: u32 = 100;
const SAID_EVERY: Duration = Duration::from_secs(1);

/// The most asks of one collection's senders that wait at a time.
const WAITING_MAX: usize = 32;

/// The most instances that answered that are remembered.
const KNOWN_MAX: usize = 1_024;

/// How long after the ask before it a sender that was lost is asked again, from the second ask on; the
/// first is made at once.
const LOST_PAUSES: [Duration; 4] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];

/// A sender whose session ended though it did not say so.
struct Lost {
    /// How many asks were made for it.
    asks: usize,
    asked: Option<Instant>,
    /// When the next is due, if one is.
    due: Option<Instant>,
}

/// One sender's channel as it is asked for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Wanted {
    pub(crate) policy: PolicyId,
    pub(crate) sender: Name,
    pub(crate) mode: ChannelMode,
}

/// What a listener remembers of the senders it asks.
#[derive(Default)]
pub(crate) struct Hearing {
    /// The asks that wait for an answer, or for their time to be made again.
    asking: HashSet<Wanted>,
    /// The channels an instance answered well for, and when it was last asked because of an
    /// announce.
    known: HashMap<Wanted, Instant>,
    /// By collection, what its other announces may still cause.
    others: HashMap<PolicyId, Bucket>,
    /// By collection, when this process last announced because it was asked who sends.
    said: HashMap<PolicyId, Instant>,
    /// Why an instance cannot be heard, as its readers were told.
    told: HashMap<(PolicyId, Name), Reason>,
    /// The senders that were lost, until a session of theirs runs again.
    lost: HashMap<Wanted, Lost>,
}

impl Hearing {
    fn known_sender(&self, wanted: &Wanted) -> bool {
        self.known
            .keys()
            .any(|k| k.sender == wanted.sender && k.policy == wanted.policy)
    }

    /// Whether an announce of `wanted` at `now` is a reason to ask, which counts as asked.
    fn may_ask(&mut self, wanted: &Wanted, now: Instant) -> bool {
        let waiting = self.asking.iter().filter(|a| a.policy == wanted.policy);
        if self.asking.contains(wanted) || waiting.count() >= WAITING_MAX {
            return false;
        }
        if self.known_sender(wanted) {
            let recent = |at: &Instant| now.saturating_duration_since(*at) < KNOWN_EVERY;
            if !self.known.get(wanted).is_some_and(recent) {
                self.known.insert(wanted.clone(), now);
                return true;
            }
        }
        self.others
            .entry(wanted.policy.clone())
            .or_insert_with(|| Bucket::full(OTHERS_BURST, now))
            .take(OTHERS_PER_SEC, OTHERS_BURST, now)
    }

    /// An ask of `wanted` begins, unless one waits.
    pub(crate) fn begin(&mut self, wanted: &Wanted) -> bool {
        self.asking.insert(wanted.clone())
    }

    pub(crate) fn is_asking(&self, wanted: &Wanted) -> bool {
        self.asking.contains(wanted)
    }

    pub(crate) fn done(&mut self, wanted: &Wanted) {
        self.asking.remove(wanted);
    }

    /// A session of `wanted` ended at `now` and its sender did not say so: it is asked again at once,
    /// then after each of [`LOST_PAUSES`], then its announces are waited for. Only a session that
    /// `ran` begins this anew, so one that ends as soon as it is given costs its sender no more.
    pub(crate) fn lost(&mut self, wanted: &Wanted, ran: bool, now: Instant) {
        if ran {
            self.lost.remove(wanted);
        }
        if self.lost.len() >= KNOWN_MAX && !self.lost.contains_key(wanted) {
            let oldest = self.lost.iter().min_by_key(|(_, lost)| lost.asked);
            if let Some(oldest) = oldest.map(|(k, _)| k.clone()) {
                self.lost.remove(&oldest);
            }
        }
        self.lost.entry(wanted.clone()).or_insert(Lost {
            asks: 0,
            asked: None,
            due: None,
        });
        self.nobody_there(wanted, now);
    }

    /// Nobody answered for `wanted`, or somebody who did not sign it said that nobody is there: if it
    /// was lost, the next of its asks is due.
    pub(crate) fn nobody_there(&mut self, wanted: &Wanted, now: Instant) {
        let Some(lost) = self.lost.get_mut(wanted) else {
            return;
        };
        if lost.due.is_none() {
            lost.due = match lost.asks.checked_sub(1) {
                None => Some(now),
                Some(nth) => LOST_PAUSES
                    .get(nth)
                    .map(|pause| lost.asked.map_or(now, |at| now.max(at + *pause))),
            };
        }
    }

    /// `wanted` said, signed, that it gives no session, or something of no use: it is not asked again
    /// for having been lost.
    pub(crate) fn refused(&mut self, wanted: &Wanted) {
        if let Some(lost) = self.lost.get_mut(wanted) {
            lost.asks = LOST_PAUSES.len() + 1;
            lost.due = None;
        }
    }

    /// The lost senders to ask at `now`, which counts as asked, and when the next is due.
    pub(crate) fn take_lost(&mut self, now: Instant) -> (Vec<Wanted>, Option<Instant>) {
        let (mut asks, mut next) = (Vec::new(), None);
        for (wanted, lost) in &mut self.lost {
            match lost.due {
                // The ask that waits says when it is over.
                Some(_) if self.asking.contains(wanted) => {}
                Some(at) if at <= now => {
                    lost.due = None;
                    lost.asked = Some(now);
                    lost.asks += 1;
                    asks.push(wanted.clone());
                }
                Some(at) => next = Some(next.map_or(at, |n: Instant| n.min(at))),
                None => {}
            }
        }
        (asks, next)
    }

    /// `wanted` was asked at `at` and gave a session.
    pub(crate) fn answered(&mut self, wanted: &Wanted, at: Instant) {
        self.told
            .remove(&(wanted.policy.clone(), wanted.sender.clone()));
        if let Some(lost) = self.lost.get_mut(wanted) {
            lost.due = None;
        }
        if self.known.len() >= KNOWN_MAX && !self.known.contains_key(wanted) {
            let oldest = self.known.iter().min_by_key(|(_, at)| **at);
            if let Some(oldest) = oldest.map(|(k, _)| k.clone()) {
                self.known.remove(&oldest);
            }
        }
        self.known.insert(wanted.clone(), at);
    }

    /// Whether the readers are yet to be told that `wanted.sender` cannot be heard for `why`.
    pub(crate) fn tell(&mut self, wanted: &Wanted, why: Reason) -> bool {
        let of = (wanted.policy.clone(), wanted.sender.clone());
        if self.told.len() >= KNOWN_MAX && !self.told.contains_key(&of) {
            self.told.clear();
        }
        self.told.insert(of, why) != Some(why)
    }

    /// Whether to announce in `policy` at `now` because somebody asks who sends, which counts as
    /// announced.
    fn may_say(&mut self, policy: &PolicyId, now: Instant) -> bool {
        let last = self.said.get(policy);
        if last.is_some_and(|at| now.saturating_duration_since(*at) < SAID_EVERY) {
            return false;
        }
        self.said.insert(policy.clone(), now);
        true
    }

    /// Somebody begins to listen in `policy`: he was told nothing yet.
    pub(crate) fn listens(&mut self, policy: &PolicyId) {
        self.told.retain(|(p, _), _| p != policy);
    }
}

/// The Interest that says `record` in `policy`'s sync group.
fn written(policy: &PolicyId, record: &Announce) -> Bytes {
    InterestBuilder::new(names::announce_in(ndn_notice::group_of(policy)))
        .lifetime(ANNOUNCE_LIFETIME)
        .hop_limit(ANNOUNCE_HOPS)
        .app_parameters(record.encode())
        .build()
}

impl Hub {
    /// This process takes part in `policy`: what the others say in its sync group comes here from
    /// now on.
    pub(crate) async fn joins(&self, policy: &PolicyId) -> Result<(), Refused> {
        if policy.owner.is_host_scoped() {
            return Err(refusal::host_scoped(&policy.owner));
        }
        self.register(names::sync_prefix(&policy.owner)).await?;
        let group = ndn_notice::group_of(policy);
        self.groups.lock().entry(group).or_insert(policy.clone());
        Ok(())
    }

    /// Have the Interests under `prefix` come here, once.
    pub(crate) async fn register(&self, prefix: Name) -> Result<(), Refused> {
        let mut registered = self.registered.lock().await;
        if !registered.contains(&prefix) {
            let done = self.conn.register_prefix(&prefix).await;
            done.map_err(|why| refusal::not_registered(&prefix, why))?;
            registered.insert(prefix);
        }
        Ok(())
    }

    /// Say in `policy`'s sync group which channels this process has of it.
    pub(crate) fn announce(&self, policy: &PolicyId) {
        let modes = self.channels.modes(policy);
        if modes.is_empty() {
            return;
        }
        let record = Announce::Sender {
            sender: self.me.clone(),
            modes,
        };
        let wire = written(policy, &record);
        // The connection may have no room: the task waits for nothing.
        let conn = Arc::clone(&self.conn);
        self.tasks.spawn(async move {
            let _ = conn.send(wire).await;
        });
    }

    /// This process begins to listen in `policy`: ask who sends there.
    pub(crate) fn who_sends(self: &Arc<Self>, policy: &PolicyId) {
        let (hub, policy) = (Arc::clone(self), policy.clone());
        self.tasks.spawn(async move {
            let _ = hub.conn.send(written(&policy, &Announce::Who)).await;
            rt::sleep(WHO_AGAIN).await;
            if hub.rx.wanted(&policy) {
                let _ = hub.conn.send(written(&policy, &Announce::Who)).await;
            }
        });
    }

    /// Somebody asks who sends in `policy`.
    fn who(self: &Arc<Self>, policy: PolicyId) {
        if !self.channels.sends_in(&policy) || !self.hearing.lock().may_say(&policy, Instant::now())
        {
            return;
        }
        let mut random = [0u8; 4];
        getrandom::getrandom(&mut random).expect("the operating system's randomness");
        let ms = u32::from_be_bytes(random) % (SAID_WITHIN_MS + 1);
        let hub = Arc::clone(self);
        self.tasks.spawn(async move {
            rt::sleep(Duration::from_millis(ms.into())).await;
            hub.announce(&policy);
        });
    }

    /// An Interest came over the forwarder's face `ingress`: an ask of this program, an announce, or
    /// another protocol's of the same group, which is none of this one's business.
    pub(crate) async fn interest(self: &Arc<Self>, interest: Interest, ingress: Option<FaceId>) {
        if interest.name.has_prefix(&self.me) {
            return self.asked(interest, ingress).await;
        }
        let Some(group) = names::announced_in(&interest.name) else {
            return;
        };
        let Some(policy) = self.groups.lock().get(&group).cloned() else {
            return;
        };
        let Some(params) = interest.app_parameters() else {
            return;
        };
        if params.len() > ANNOUNCE_MAX || !names::digest_holds(&interest) {
            return;
        }
        match Announce::decode(params.clone()) {
            Ok(Announce::Sender { sender, modes }) => self.heard(policy, sender, modes, ingress),
            Ok(Announce::Who) => self.who(policy),
            Err(_) => {}
        }
    }

    /// Somebody said that `sender` sends in `policy`: ask it for what this process has no session
    /// of, if somebody listens here and the device is a writer's.
    fn heard(
        self: &Arc<Self>,
        policy: PolicyId,
        sender: Name,
        modes: Vec<ChannelMode>,
        ingress: Option<FaceId>,
    ) {
        let Some(device) = names::device_of(&sender) else {
            return;
        };
        let now = Instant::now();
        if sender == self.me || !self.rx.wanted(&policy) {
            return;
        }
        let held = self.sessions.all();
        let mut missing: Vec<Wanted> = modes
            .into_iter()
            .map(|mode| Wanted {
                policy: policy.clone(),
                sender: sender.clone(),
                mode,
            })
            .collect();
        missing.retain(|w| !held.iter().any(|s| s.covers(now) && s.is_of(w)));
        if missing.is_empty() || !self.gates.lookup(ingress, now) {
            return;
        }
        let hub = Arc::clone(self);
        self.tasks.spawn(async move {
            let Ok((parties, _)) = hub.core.parties(&policy).await else {
                return;
            };
            if !parties.writers.iter().any(|p| device.has_prefix(p)) {
                return;
            }
            for wanted in missing {
                let may = hub.hearing.lock().may_ask(&wanted, Instant::now());
                if may {
                    hub.ask(wanted, None, false);
                }
            }
        });
    }
}
