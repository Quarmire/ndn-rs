//! How long programs of this device hold up others' stream frames.
//!
//! A face's stream lane waits, before it hands on a frame, until every sink of the frame's route has
//! room. A link is waited for up to [`STREAM_HOLD_MAX`](super::STREAM_HOLD_MAX) a frame. A program of
//! this device is not: while a lane waits, the sender's other listeners hear nothing, its proofs
//! among it, and give it up after 3 s. So the time a program was waited for is **counted across
//! frames**, and at [`LOCAL_HOLD_MAX`] the lane stops waiting for it as for any sink that held it for
//! too long.
//!
//! * *Booked:* at each look of a waiting lane, the time since its last look, to each program that had
//!   no room then. Two lanes that wait for one program at once count its time once.
//! * *Given back:* a little for each frame it takes, so that one that keeps taking them is waited
//!   for however long; and the time in which nobody waited for it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ndn_transport::face::ScopePolicy;
use ndn_transport::{FaceId, FaceTable};
use tracing::warn;

use super::{FaceEntry, SideTable, bump, ns};

/// How long a program of this device may hold up others, in all, before the lanes that feed it stop
/// waiting for it ([`STREAM_LOSSY_BASE`](super::STREAM_LOSSY_BASE) says for how long). Below the 3 s
/// after which a listener gives up a sender whose proofs do not come.
pub const LOCAL_HOLD_MAX: Duration = Duration::from_secs(2);

/// What a program is given back for a frame it takes: with this, one that takes 16 a second is
/// waited for as long as it likes.
const CREDIT: Duration = LOCAL_HOLD_MAX.checked_div(32).expect("not by zero");

/// The most that one look books: who was not run itself blames nobody for it.
const LOOK_MAX: Duration = Duration::from_millis(250);

/// What a program held up.
#[derive(Default)]
pub(super) struct Account(Mutex<Held>);

#[derive(Default)]
struct Held {
    /// In all, less what it was given back (ns).
    waited: u64,
    /// Until when that is booked (the table's clock).
    until: u64,
}

/// One frame's wait, at the lane that waits.
pub(crate) struct Hold {
    /// The programs that had no room at the last look.
    waited_for: Vec<(FaceId, Arc<FaceEntry>)>,
    /// When that was.
    looked: u64,
}

impl Held {
    fn book(&mut self, since: u64, now: u64) {
        let waited = now.saturating_sub(since.max(self.until));
        self.waited += waited.min(ns(LOOK_MAX));
        self.until = self.until.max(now);
    }

    fn give_back(&mut self, time: u64) {
        self.waited = self.waited.saturating_sub(time);
    }
}

impl SideTable {
    /// `frame`, which came over `from`'s channel stream, begins to wait for room.
    pub(crate) fn hold(&self, from: FaceId, frame: &Bytes, faces: &FaceTable) -> Hold {
        let mut hold = Hold {
            waited_for: Vec::new(),
            looked: self.now(),
        };
        self.look(&mut hold, from, frame, faces);
        hold
    }

    /// `frame` waited since the last look of `hold`: book that, and stop waiting for each program
    /// that held up others for too long.
    pub(crate) fn look(&self, hold: &mut Hold, from: FaceId, frame: &Bytes, faces: &FaceTable) {
        let now = self.now();
        let waited_for = self.full_programs(from, frame, faces, now);
        let still = |face: &FaceId| waited_for.iter().any(|(id, _)| id == face);
        for (face, entry) in &hold.waited_for {
            let mut held = entry.account.0.lock().unwrap();
            held.book(hold.looked, now);
            if !still(face) {
                held.give_back(ns(CREDIT));
            } else if held.waited >= ns(LOCAL_HOLD_MAX) {
                held.waited = 0;
                drop(held);
                let penalty = entry.demote_stream(now);
                bump(&self.counters.stream_demoted);
                warn!(
                    target: "ndn_engine::side",
                    source = %from,
                    sink = %face,
                    penalty_s = penalty.as_secs(),
                    "a program of this device held up the stream frames of others for {} s in all: \
                     it loses those it has no room for, without anybody waiting for it, for {} s",
                    LOCAL_HOLD_MAX.as_secs(),
                    penalty.as_secs()
                );
            }
        }
        for (face, entry) in &waited_for {
            if !hold.waited_for.iter().any(|(id, _)| id == face) {
                let mut held = entry.account.0.lock().unwrap();
                let nobody_waited = now.saturating_sub(held.until);
                held.give_back(nobody_waited);
                held.until = held.until.max(now);
            }
        }
        hold.waited_for = waited_for;
        hold.looked = now;
    }

    /// The programs of this device `frame` has to wait for now.
    fn full_programs(
        &self,
        from: FaceId,
        frame: &Bytes,
        faces: &FaceTable,
        now: u64,
    ) -> Vec<(FaceId, Arc<FaceEntry>)> {
        let Some((route, class, _)) = self.stream_route(from, frame) else {
            return Vec::new();
        };
        let local = |face| {
            faces
                .get(face)
                .is_some_and(|f| f.kind().scope_policy() == ScopePolicy::AlwaysLocal)
        };
        let sinks = route.sinks.load();
        (sinks.iter())
            .filter(|s| local(s.face) && Self::stream_blocks(s, frame, class, faces, now))
            .map(|s| (s.face, Arc::clone(&s.entry)))
            .collect()
    }
}
