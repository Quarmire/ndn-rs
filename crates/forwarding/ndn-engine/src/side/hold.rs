//! How long programs of this device hold up others' stream frames.
//!
//! A face's stream lane waits, before it hands on a frame, until every sink of the frame's route has
//! room. A link is waited for up to [`STREAM_HOLD_MAX`](super::STREAM_HOLD_MAX) a frame. A program of
//! this device is not: while a lane waits, the sender's other listeners hear nothing, its proofs
//! among it, and give it up after 3 s. So each lane **counts across frames** how long it waited for
//! each program, and at [`LOCAL_HOLD_MAX`] stops waiting for it as for any sink that held it for too
//! long.
//!
//! * *Counted:* at each look, the time since the last one, to each program that had no room then.
//! * *Given back:* when the frame has gone on, a little to each program it waited for, so that one
//!   that keeps taking them is waited for however long; and the time between two frames that waited.
//!
//! What a lane counts is its own: whatever the program takes from others, and whoever sends to it,
//! changes nothing of it.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_transport::face::ScopePolicy;
use ndn_transport::{FaceId, FaceTable};
use tracing::warn;

use super::{FaceEntry, SideTable, bump, ns};

/// How long a program of this device may hold up a sender's other listeners, in all, before nobody
/// waits for it ([`STREAM_LOSSY_BASE`](super::STREAM_LOSSY_BASE) says for how long). Below the 3 s
/// after which a listener gives up a sender whose proofs do not come.
pub const LOCAL_HOLD_MAX: Duration = Duration::from_secs(2);

/// The most a program is given back for a frame it takes: with this, one that takes 16 a second of
/// a lane is waited for as long as it likes.
const CREDIT: Duration = LOCAL_HOLD_MAX.checked_div(32).expect("not by zero");

/// The most that one look counts: who was not run itself blames nobody for it.
const LOOK_MAX: Duration = Duration::from_millis(250);

/// How long one lane waited for programs of this device (times in ns, of the table's clock).
#[derive(Default)]
pub(crate) struct Waits {
    programs: Vec<Waited>,
    /// The last look, or when the last frame that waited went on.
    looked: u64,
}

/// How long it waited for one program.
struct Waited {
    face: FaceId,
    entry: Arc<FaceEntry>,
    /// In all, less what was given back.
    all: u64,
    /// For the frame that waits now.
    frame: u64,
    /// It had no room at the last look.
    full: bool,
}

impl Waits {
    /// The frame that waited goes on.
    pub(crate) fn over(&mut self) {
        for program in &mut self.programs {
            program.all -= std::mem::take(&mut program.frame).min(ns(CREDIT));
            program.full = false;
        }
    }
}

impl SideTable {
    /// A frame begins to wait for room: [`look`](Self::look) follows.
    pub(crate) fn wait(&self, waits: &mut Waits) {
        let now = self.now();
        let between = now.saturating_sub(waits.looked);
        waits.programs.retain_mut(|program| {
            program.all = program.all.saturating_sub(between);
            program.all > 0
        });
        waits.looked = now;
    }

    /// `frame`, which came over `from`'s channel stream, waits: count the time since the last look,
    /// and give up each program that held it up for too long.
    pub(crate) fn look(&self, waits: &mut Waits, from: FaceId, frame: &Bytes, faces: &FaceTable) {
        let now = self.now();
        let waited = now.saturating_sub(waits.looked).min(ns(LOOK_MAX));
        waits.looked = now;
        for program in &mut waits.programs {
            if std::mem::take(&mut program.full) {
                program.all += waited;
                program.frame += waited;
            }
        }
        for (face, entry) in self.full_programs(from, frame, faces, now) {
            let at = waits.programs.iter().position(|p| p.face == face);
            let at = at.unwrap_or_else(|| {
                waits.programs.push(Waited {
                    face,
                    entry,
                    all: 0,
                    frame: 0,
                    full: true,
                });
                waits.programs.len() - 1
            });
            let program = &mut waits.programs[at];
            if program.all < ns(LOCAL_HOLD_MAX) {
                program.full = true;
                continue;
            }
            (program.all, program.frame, program.full) = (0, 0, false);
            let penalty = program.entry.demote_stream(now);
            bump(&self.counters.stream_demoted);
            warn!(
                target: "ndn_engine::side",
                source = %from,
                sink = %face,
                penalty_s = penalty.as_secs(),
                "a program of this device held up the stream frames of others for {} s in all: it \
                 loses those it has no room for, without anybody waiting for it, for {} s",
                LOCAL_HOLD_MAX.as_secs(),
                penalty.as_secs()
            );
        }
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
