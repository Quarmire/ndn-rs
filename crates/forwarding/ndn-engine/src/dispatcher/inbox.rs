//! The packets that wait to be forwarded, by the face they came over.
//!
//! The faces take **turns**: whoever sends much waits behind what he sent, and nobody else does. When
//! as many wait as may, the face with the most loses its newest, so one that floods loses its own
//! packets and never another's. One face alone may use all the room.
//!
//! What a gone face leaves unanswered waits here too, to be asked of another, and takes its turns
//! as one face does.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::Ordering;

use ndn_store::PitToken;
use ndn_transport::FaceId;
use tokio::sync::Notify;
use tracing::debug;

use super::InboundPacket;
use crate::engine::FaceState;
use crate::observability::targets as t;

/// The most packets of one face taken in one turn.
const TURN: usize = 8;

/// Empty queues kept to be used again, so that a packet that finds nothing waiting allocates none.
const SPARE: usize = 16;

/// What there is to do for the forwarder.
pub(crate) enum Work {
    /// A packet to forward.
    Packet(InboundPacket),
    /// The PIT entry `entry` was sent to the face `lost` alone, which is gone: to be sent again.
    AskAgain { entry: PitToken, lost: FaceId },
}

/// Whose turn it is in [`Waiting::turns`] when it is that of [`Waiting::stranded`].
const STRANDED: FaceId = FaceId::INVALID;

pub(crate) struct Inbox {
    st: Mutex<Waiting>,
    /// The most packets that wait, of all faces.
    cap: usize,
    /// Told when packets wait.
    came: Notify,
}

#[derive(Default)]
struct Waiting {
    /// The packets of each face that has any.
    of: HashMap<FaceId, VecDeque<InboundPacket>>,
    /// PIT entries to be sent again, each with the face it had been sent to. No more than the PIT
    /// has, and nothing but their keys.
    stranded: VecDeque<(PitToken, FaceId)>,
    /// Those faces, the next one first; and [`STRANDED`] while `stranded` has any.
    turns: VecDeque<FaceId>,
    /// All packets.
    len: usize,
    spare: Vec<VecDeque<InboundPacket>>,
    /// The face found to have the most when a packet was lost last.
    had_most: Option<FaceId>,
    closed: bool,
}

/// What became of a packet put in an [`Inbox`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Put {
    Waits,
    /// There was no room: this face lost a packet, the one just put or its newest.
    Lost(FaceId),
    /// Nothing is forwarded any more.
    Closed,
}

impl Inbox {
    pub(crate) fn new(cap: usize) -> Inbox {
        Inbox {
            st: Mutex::default(),
            cap: cap.max(1),
            came: Notify::new(),
        }
    }

    /// `packet` waits to be forwarded. Never waits for room.
    pub(crate) fn put(&self, packet: InboundPacket) -> Put {
        let mut st = self.st.lock().unwrap();
        if st.closed {
            return Put::Closed;
        }
        let mut lost = None;
        if st.len >= self.cap {
            let face = st.has_most(packet.face_id);
            if face == packet.face_id {
                return Put::Lost(face);
            }
            st.drop_newest(face);
            lost = Some(face);
        }
        st.push(packet);
        drop(st);
        self.came.notify_one();
        lost.map_or(Put::Waits, Put::Lost)
    }

    /// [`put`](Self::put) `packet`, and count what is lost for it. Whether packets are forwarded
    /// still.
    pub(crate) fn bring(
        &self,
        packet: InboundPacket,
        states: &dashmap::DashMap<FaceId, FaceState>,
    ) -> bool {
        match self.put(packet) {
            Put::Waits => true,
            Put::Lost(face) => {
                if let Some(state) = states.get(&face) {
                    state.counters.in_drops.fetch_add(1, Ordering::Relaxed);
                }
                debug!(target: t::FWD_PIPELINE, %face, "as many packets wait as may: it lost one");
                true
            }
            Put::Closed => false,
        }
    }

    /// The PIT entries `entries`, sent to the face `lost` alone, wait to be sent again.
    pub(crate) fn ask_again(&self, entries: Vec<PitToken>, lost: FaceId) {
        if entries.is_empty() {
            return;
        }
        let mut st = self.st.lock().unwrap();
        if st.closed {
            return;
        }
        if st.stranded.is_empty() {
            st.turns.push_back(STRANDED);
        }
        st.stranded.extend(entries.into_iter().map(|e| (e, lost)));
        drop(st);
        self.came.notify_one();
    }

    /// Wait for work and take at most `max` into `batch`, by turns. Whether more waits; `None`:
    /// nothing is forwarded any more.
    pub(crate) async fn take(&self, batch: &mut Vec<Work>, max: usize) -> Option<bool> {
        loop {
            {
                let mut st = self.st.lock().unwrap();
                if st.closed {
                    return None;
                }
                st.take(batch, max);
                let more = !st.turns.is_empty();
                drop(st);
                if !batch.is_empty() {
                    if more {
                        // One call may stand for many packets: another worker takes these.
                        self.came.notify_one();
                    }
                    return Some(more);
                }
            }
            self.came.notified().await;
        }
    }

    /// Nothing is forwarded any more.
    pub(crate) fn close(&self) {
        let mut st = self.st.lock().unwrap();
        *st = Waiting {
            closed: true,
            ..Waiting::default()
        };
        drop(st);
        self.came.notify_waiters();
    }
}

impl Waiting {
    fn push(&mut self, packet: InboundPacket) {
        let face = packet.face_id;
        let spare = &mut self.spare;
        let queue = self
            .of
            .entry(face)
            .or_insert_with(|| spare.pop().unwrap_or_default());
        if queue.is_empty() {
            self.turns.push_back(face);
        }
        queue.push_back(packet);
        self.len += 1;
    }

    /// The face that has the most packets here; `me`, which brings another, if none has more than
    /// it would.
    fn has_most(&mut self, me: FaceId) -> FaceId {
        let mine = self.of.get(&me).map_or(0, VecDeque::len) + 1;
        let part = self.len / self.of.len().max(1);
        // Over its part of all: somebody else may have more, but it is not `me` who lacks room.
        if mine > part + 1 {
            return me;
        }
        // Who had the most and is still over its part loses again: a flood costs others no search.
        if let Some(face) = self.had_most
            && let Some(queue) = self.of.get(&face)
            && queue.len() > mine.max(part)
        {
            return face;
        }
        let most = (self.of.iter())
            .map(|(face, queue)| (queue.len(), *face))
            .filter(|(len, _)| *len > mine)
            .max_by_key(|(len, _)| *len);
        self.had_most = most.map(|(_, face)| face);
        self.had_most.unwrap_or(me)
    }

    /// The newest packet of `face`, which has more than one, is lost.
    fn drop_newest(&mut self, face: FaceId) {
        if let Some(queue) = self.of.get_mut(&face)
            && queue.pop_back().is_some()
        {
            self.len -= 1;
        }
    }

    fn take(&mut self, batch: &mut Vec<Work>, max: usize) {
        while batch.len() < max
            && let Some(face) = self.turns.pop_front()
        {
            let room = max - batch.len();
            // Who is alone gives way to nobody.
            let turn = if self.turns.is_empty() {
                room
            } else {
                TURN.min(room)
            };
            if face == STRANDED {
                let n = turn.min(self.stranded.len());
                let entries = self.stranded.drain(..n);
                batch.extend(entries.map(|(entry, lost)| Work::AskAgain { entry, lost }));
                if self.stranded.is_empty() {
                    self.stranded = VecDeque::new();
                } else {
                    self.turns.push_back(face);
                }
                continue;
            }
            let Some(queue) = self.of.get_mut(&face) else {
                continue;
            };
            let n = turn.min(queue.len());
            batch.extend(queue.drain(..n).map(Work::Packet));
            self.len -= n;
            if queue.is_empty() {
                if let Some(queue) = self.of.remove(&face)
                    && self.spare.len() < SPARE
                {
                    self.spare.push(queue);
                }
            } else {
                self.turns.push_back(face);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use ndn_discovery_core::InboundMeta;

    use super::*;

    fn packet(face: u64, n: u64) -> InboundPacket {
        InboundPacket {
            raw: Bytes::copy_from_slice(&n.to_be_bytes()),
            face_id: FaceId(face),
            arrival: n,
            meta: InboundMeta::none(),
        }
    }

    /// The face and number of what is taken, at most `max`; of a PIT entry its key.
    async fn taken(inbox: &Inbox, max: usize) -> Vec<(u64, u64)> {
        let mut batch = Vec::new();
        inbox.take(&mut batch, max).await;
        let which = |w: &Work| match w {
            Work::Packet(p) => (p.face_id.0, p.arrival),
            Work::AskAgain { entry, .. } => (STRANDED.0, entry.0),
        };
        batch.iter().map(which).collect()
    }

    #[tokio::test]
    async fn what_a_gone_face_left_takes_turns_with_the_faces_and_no_room_of_theirs() {
        let inbox = Inbox::new(10);
        inbox.ask_again((0..100).map(PitToken).collect(), FaceId(7));
        for n in 0..10 {
            assert_eq!(inbox.put(packet(1, n)), Put::Waits);
        }
        let first = taken(&inbox, 2 * TURN).await;
        let of = |who: &[(u64, u64)], f: u64| who.iter().filter(|(x, _)| *x == f).count();
        assert_eq!(of(&first, 1), TURN, "{first:?}");
        let rest = taken(&inbox, 200).await;
        assert_eq!(of(&first, STRANDED.0) + of(&rest, STRANDED.0), 100);
        assert_eq!(of(&rest, 1), 10 - TURN);
    }

    #[tokio::test]
    async fn a_face_that_floods_loses_its_own_and_keeps_nobody_waiting() {
        let inbox = Inbox::new(100);
        for n in 0..100 {
            assert_eq!(inbox.put(packet(1, n)), Put::Waits);
        }
        assert_eq!(inbox.put(packet(1, 100)), Put::Lost(FaceId(1)));
        // Another's finds room at the flood's cost, and is taken after one turn of it.
        assert_eq!(inbox.put(packet(2, 0)), Put::Lost(FaceId(1)));
        assert_eq!(inbox.put(packet(2, 1)), Put::Lost(FaceId(1)));
        let first = taken(&inbox, TURN + 2).await;
        assert_eq!(first[TURN..], [(2, 0), (2, 1)]);
        // What is left of the flood is its oldest, in order.
        let rest: Vec<_> = (0..98).map(|n| (1, n)).collect();
        assert_eq!([&first[..TURN], &taken(&inbox, 200).await].concat(), rest);
    }

    #[tokio::test]
    async fn a_flood_over_many_faces_does_not_take_a_quiet_one_s_place() {
        let inbox = Inbox::new(64);
        for n in 0..32 {
            for face in 1..=8 {
                inbox.put(packet(face, n));
            }
        }
        assert!(matches!(inbox.put(packet(9, 0)), Put::Lost(face) if face != FaceId(9)));
        let all = taken(&inbox, 64).await;
        assert_eq!(all.len(), 64);
        assert!(all.contains(&(9, 0)));
    }

    /// Having had the most once is not held against a face that has little now.
    #[tokio::test]
    async fn who_had_the_most_loses_no_more_once_it_has_little() {
        let inbox = Inbox::new(16);
        let put = |face, times| (0..times).map(|n| inbox.put(packet(face, n))).last();
        put(1, 10);
        put(2, 6);
        assert_eq!(put(3, 1), Some(Put::Lost(FaceId(1))));
        // 1 has one left, and 2 fills the room.
        taken(&inbox, TURN).await;
        put(2, TURN as u64);
        assert_eq!(put(4, 1), Some(Put::Lost(FaceId(2))));
    }

    #[tokio::test]
    async fn closing_wakes_who_waits() {
        let inbox = std::sync::Arc::new(Inbox::new(4));
        let waits = tokio::spawn({
            let inbox = inbox.clone();
            async move { inbox.take(&mut Vec::new(), 4).await }
        });
        tokio::task::yield_now().await;
        inbox.close();
        assert_eq!(waits.await.unwrap(), None);
        assert_eq!(inbox.put(packet(1, 0)), Put::Closed);
    }
}
