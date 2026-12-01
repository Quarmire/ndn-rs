//! Witness mode (`SHAPES-RING.md` §6.5): the holder reads the frames of an app's channel from the
//! app's ring itself, hashes them as the receivers do, and signs a checkpoint only when the
//! app's list is exactly what it read.
//!
//! The holder is an **audience reader** of the ring ([`CarrierHost::attach_ring`] with the ring
//! secret) and reads both lanes: one task for the datagram lane, one for the stream lane. Each
//! frame is hashed as it came ([`frame_hash`]: the first 16 octets of SHA-256, or BLAKE3 above
//! 2,048 octets, of header, ciphertext and tag), and remembered under its `seq0`; the checkpoint
//! frames the app seals are not remembered (the receivers' list holds none either,
//! `channel.md` §15.3), and a frame of another channel is not the ring's.
//!
//! **What the reader cannot say.** A [`RingItem::Gap`] tells that frames of a lane were lost (the
//! reader was lapped or demoted) and how many, **not which sequences**: the ring reader API gives
//! no range. The holder therefore treats a gap as blinding the lane from the last `seq0` it read
//! on it to the next it reads; a range that overlaps that is not signed
//! (`ListDiffers`, naming the frames the holder could not witness), and the app starts its next
//! range past it. That is the cut of §6.5 ("`hi` is cut below the first such sequence, the next
//! `lo` jumps past it") done by the app on being told, since the holder cannot name the first
//! lost sequence itself.
//!
//! **What it waits for.** The app writes a frame before it lists it, but the holder's own reader
//! may not have taken it yet: a listed frame the holder has not read is waited for, for at most
//! [`DelegateLimits::witness_wait`]. A frame the holder has read in the range that the list
//! lacks is a difference at once. A frame the app wrote and the holder has not read yet, and the
//! list also lacks, is not seen: the framing attack has no frame to hide only once the reader has
//! caught up, which the wait does not prove (a residual, named in `heap.md` §16).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::chan::carrier::{RingItem, RingReader};
use crate::chan::frame::Header;
use crate::chan::ring::{HASH_LEN, frame_hash};
use ndn_transport::SideKind;

/// How many gaps are remembered at once: the oldest are merged into the blind floor.
const BLIND_MAX: usize = 64;

/// How many signed ranges are remembered: a frame below the oldest is not looked at (a lane
/// would have to lag by 64 checkpoints).
const SIGNED_KEPT: usize = 64;

/// A stretch of one lane's sequences the holder may have lost frames in.
#[derive(Clone, Copy, Debug)]
struct Blind {
    lane: &'static str,
    /// The last `seq0` read on the lane before the gap.
    after: u64,
    /// The first `seq0` read on the lane after it; `None` while none has been.
    until: Option<u64>,
}

#[derive(Default)]
struct State {
    /// What was read, by `seq0`: the hashes of the frames at it (more than one only for a sealer
    /// that sealed two frames at a sequence).
    frames: BTreeMap<u64, Vec<[u8; HASH_LEN]>>,
    count: usize,
    /// No frame below it is held: it was signed over, or it was given up for want of room.
    floor: u64,
    /// The last `seq0` read on each lane (datagram, stream).
    last: [u64; 2],
    blind: Vec<Blind>,
    /// Sequences below this were blind and are forgotten as a stretch (past [`BLIND_MAX`] gaps).
    blind_floor: u64,
    ended: bool,
    /// The ranges `[lo, hi)` the holder signed, by `lo` (the last [`SIGNED_KEPT`]): the compare
    /// returned the list, every frame of it had been read, and a frame read now with a sequence
    /// inside one is a frame the app wrote after the list was compared (or a second at a
    /// sequence). A sequence in no range was skipped or refused, and a frame there is unchecked,
    /// as receivers read it: a lagging lane may read it late.
    signed: BTreeMap<u64, u64>,
    /// The app was caught: what was said of it (it is said once).
    lied: Option<String>,
}

/// What is done when the app is caught writing inside a range already signed: the reader says
/// so once, with the words, from its own task.
pub(crate) type Lied = Box<dyn Fn(String) + Send + Sync>;

/// What the reader holds of one channel.
pub(crate) struct Shared {
    id: u64,
    kept: usize,
    state: Mutex<State>,
    wake: Notify,
    lied: Lied,
}

/// Why a range is not the one the holder read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Differs(pub(crate) String);

enum Verdict {
    Same,
    /// Not yet: a frame the list names has not been read.
    Waiting(String),
    Differs(String),
}

impl Shared {
    fn on_frame(&self, lane: usize, frame: &[u8]) {
        let Ok(header) = Header::decode(frame) else {
            tracing::debug!("a witnessed ring carried octets that are no frame");
            return;
        };
        if header.channel != self.id {
            tracing::debug!("a witnessed ring carried a frame of another channel");
            return;
        }
        let seq0 = header.seq0;
        let hashed = (header.kind != SideKind::Checkpoint).then(|| frame_hash(frame));
        {
            let mut st = self.state.lock();
            st.last[lane] = st.last[lane].max(seq0);
            for blind in st
                .blind
                .iter_mut()
                .filter(|b| b.until.is_none() && b.lane == lane_name(lane))
            {
                blind.until = Some(seq0);
            }
            let Some(hash) = hashed else {
                drop(st);
                self.wake.notify_waiters();
                return;
            };
            let inside = st
                .signed
                .range(..=seq0)
                .next_back()
                .map(|(lo, hi)| (*lo, *hi))
                .filter(|(_, hi)| seq0 < *hi);
            if let Some((lo, hi)) = inside {
                // A frame inside a range the holder has signed: the signature covers the range
                // whole, and every frame the holder read in it was listed, so this one was
                // written after the comparison (or is a second at a sequence).
                // The app lied (SHAPES-RING §6.5).
                if st.lied.is_none() {
                    let words = format!(
                        "the holder read, from this channel's ring, a frame at sequence {seq0} \
                         inside the range [{lo}, {hi}) that it had signed: the checkpoint it \
                         signed lists every frame the holder had read there, so the app wrote a \
                         frame after the list was compared; the channel is ended and nothing \
                         more is signed for it"
                    );
                    st.lied = Some(words.clone());
                    drop(st);
                    (self.lied)(words);
                    self.wake.notify_waiters();
                }
                return;
            }
            if seq0 < st.floor {
                return;
            }
            st.frames.entry(seq0).or_default().push(hash);
            st.count += 1;
            while st.count > self.kept {
                let Some((lowest, hashes)) = st.frames.pop_first() else {
                    break;
                };
                st.count -= hashes.len();
                // What was given up is as good as lost: no range below it is witnessed.
                st.floor = st.floor.max(lowest.saturating_add(1));
            }
        }
        self.wake.notify_waiters();
    }

    fn on_gap(&self, lane: usize) {
        {
            let mut st = self.state.lock();
            let after = st.last[lane];
            st.blind.push(Blind {
                lane: lane_name(lane),
                after,
                until: None,
            });
            while st.blind.len() > BLIND_MAX {
                let oldest = st.blind.remove(0);
                let upto = oldest.until.unwrap_or(u64::MAX);
                st.blind_floor = st.blind_floor.max(upto);
            }
        }
        self.wake.notify_waiters();
    }

    fn on_end(&self) {
        self.state.lock().ended = true;
        self.wake.notify_waiters();
    }

    /// Whether `list` (rising, within `[lo, hi)`) is what was read in `[lo, hi)`.
    fn verdict(&self, lo: u64, hi: u64, list: &[(u64, [u8; HASH_LEN])]) -> Verdict {
        let st = self.state.lock();
        if let Some(words) = &st.lied {
            return Verdict::Differs(words.clone());
        }
        if lo < st.floor.max(st.blind_floor) {
            return Verdict::Differs(format!(
                "the holder could not witness frames below {} of this range [{lo}, {hi}): it \
                 gave up what it had read there (its reader fell behind or the ring was lapped); \
                 start the next range at {} or above",
                st.floor.max(st.blind_floor),
                st.floor.max(st.blind_floor)
            ));
        }
        for blind in &st.blind {
            let from = blind.after.saturating_add(1);
            let overlaps = from < hi && blind.until.is_none_or(|until| until > lo);
            if !overlaps {
                continue;
            }
            return match blind.until {
                Some(until) => Verdict::Differs(format!(
                    "the holder could not witness frames {from}..{} of this range [{lo}, {hi}): \
                     its reader of the {} lane was lapped there and lost frames; start the next \
                     range at {until} or above",
                    until - 1,
                    blind.lane
                )),
                None => {
                    if st.ended {
                        Verdict::Differs(format!(
                            "the holder could not witness frames {from}.. of this range [{lo}, \
                             {hi}): its reader of the {} lane lost frames there and the ring \
                             has ended",
                            blind.lane
                        ))
                    } else {
                        Verdict::Waiting(format!(
                            "the holder could not witness frames {from}.. of this range [{lo}, \
                             {hi}): its reader of the {} lane lost frames there and has read no \
                             frame of the lane since; start the next range past the next frame \
                             of that lane",
                            blind.lane
                        ))
                    }
                }
            };
        }
        let mut read: Vec<(u64, [u8; HASH_LEN])> = Vec::new();
        for (seq0, hashes) in st.frames.range(lo..hi) {
            let mut hashes = hashes.clone();
            hashes.sort_unstable();
            read.extend(hashes.into_iter().map(|h| (*seq0, h)));
        }
        let mut named = list.to_vec();
        named.sort_unstable();
        if read == named {
            return Verdict::Same;
        }
        // The first difference, in the order of the sequences.
        let (mut r, mut n) = (read.iter().peekable(), named.iter().peekable());
        loop {
            match (r.peek(), n.peek()) {
                (Some(a), Some(b)) if a == b => {
                    r.next();
                    n.next();
                }
                (Some((rs, rh)), Some((ns, nh))) if rs == ns && rh != nh => {
                    return Verdict::Differs(format!(
                        "the frame at {rs} that the holder read in this range [{lo}, {hi}) is not \
                         the one the list names (a different hash): list the frames as they were \
                         written to the ring"
                    ));
                }
                (Some((rs, _)), Some((ns, _))) if rs < ns => {
                    return Verdict::Differs(format!(
                        "the holder read a frame at {rs} in this range [{lo}, {hi}) that the \
                         list lacks: list every frame written to the ring in the range (not the \
                         checkpoints), or end the range below it"
                    ));
                }
                (Some((rs, _)), None) => {
                    return Verdict::Differs(format!(
                        "the holder read a frame at {rs} in this range [{lo}, {hi}) that the \
                         list lacks: list every frame written to the ring in the range (not the \
                         checkpoints), or end the range below it"
                    ));
                }
                (_, Some((ns, _))) => {
                    return Verdict::Waiting(format!(
                        "the list names a frame at {ns} in this range [{lo}, {hi}) that the \
                         holder did not read from the ring: only frames written to the ring are \
                         listed"
                    ));
                }
                (None, None) => return Verdict::Same,
            }
        }
    }

    /// Whether `list` is what the holder read in `[lo, hi)`, waiting up to `wait` for frames it
    /// has not read yet. `Err` says what differs, in the words a `CKPT_REFUSED` carries.
    pub(crate) async fn compare(
        &self,
        lo: u64,
        hi: u64,
        list: &[(u64, [u8; HASH_LEN])],
        wait: Duration,
    ) -> Result<(), Differs> {
        let deadline = Instant::now() + wait;
        loop {
            let woken = self.wake.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            match self.verdict(lo, hi, list) {
                Verdict::Same => return Ok(()),
                Verdict::Differs(text) => return Err(Differs(text)),
                Verdict::Waiting(text) => {
                    if tokio::time::timeout_at(deadline, woken).await.is_err() {
                        return match self.verdict(lo, hi, list) {
                            Verdict::Same => Ok(()),
                            Verdict::Waiting(text) | Verdict::Differs(text) => Err(Differs(text)),
                        };
                    }
                    let _ = text;
                }
            }
        }
    }
    /// The range `[lo, hi)` was signed for the list that was compared: it is remembered (the
    /// last [`SIGNED_KEPT`]), and what is below `hi` is forgotten (the next range starts at `hi`
    /// or above).
    pub(crate) fn settled(&self, lo: u64, hi: u64) {
        let mut st = self.state.lock();
        st.signed.insert(lo, hi);
        while st.signed.len() > SIGNED_KEPT {
            st.signed.pop_first();
        }
        st.floor = st.floor.max(hi);
        let keep = st.frames.split_off(&hi);
        st.frames = keep;
        st.count = st.frames.values().map(Vec::len).sum();
        st.blind.retain(|b| b.until.is_none_or(|until| until > hi));
    }
}

fn lane_name(lane: usize) -> &'static str {
    if lane == 0 { "datagram" } else { "stream" }
}

/// The holder's reader of one channel's ring: two tasks that end with it (or with the ring).
pub(crate) struct Witness {
    shared: Arc<Shared>,
    tasks: Vec<JoinHandle<()>>,
}

impl Witness {
    /// Read both lanes of the ring `reader` is attached to, for the channel `id`, holding at most
    /// `kept` frames.
    pub(crate) fn start(reader: Box<dyn RingReader>, id: u64, kept: usize, lied: Lied) -> Witness {
        let shared = Arc::new(Shared {
            id,
            kept: kept.max(1),
            state: Mutex::new(State::default()),
            wake: Notify::new(),
            lied,
        });
        let reader: Arc<dyn RingReader> = Arc::from(reader);
        let tasks = [0usize, 1]
            .into_iter()
            .map(|lane| {
                let (shared, reader) = (Arc::clone(&shared), Arc::clone(&reader));
                tokio::spawn(async move {
                    loop {
                        let item = if lane == 0 {
                            reader.recv_datagram().await
                        } else {
                            reader.recv_stream().await
                        };
                        match item {
                            RingItem::Frame(frame) => shared.on_frame(lane, &frame),
                            RingItem::Gap { .. } => shared.on_gap(lane),
                            RingItem::End { .. } => {
                                shared.on_end();
                                return;
                            }
                        }
                    }
                })
            })
            .collect();
        Witness { shared, tasks }
    }

    /// What the reader holds: shared with a request that is comparing.
    pub(crate) fn shared(&self) -> Arc<Shared> {
        Arc::clone(&self.shared)
    }
}

impl Drop for Witness {
    /// The channel is gone: the reader leaves the ring.
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
