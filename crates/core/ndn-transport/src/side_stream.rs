//! Side frames on a byte stream: the record form, its decoder, and the lane that writes it.
//!
//! A [`StreamFace`](crate::StreamFace) over [`TlvCodec`] frames what it carries as NDN TLV
//! elements, and a side frame ([`crate::side`]) is not one: its first octets read as a TLV header
//! would put the reader out of step. A stream that is to carry them says so by its codec,
//! [`SideTlvCodec`], and a side frame travels on it as a **record**:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 1 | `0x00`, the marker ([`SIDE_MARKER`]) |
//! | 1 | 8 | ingress: the id of the face the frame arrived over at the forwarder, big-endian; `u64::MAX` when none (what an app sends: the forwarder knows which face it came over and never reads this); without a frame, a grant (below) |
//! | 9 | 4 | length of the frame, big-endian |
//! | 13 | length | the frame, which starts with its own marker octet |
//!
//! A TLV element never starts with `0x00` (TLV-TYPE 0 is not assigned, and a longer type number
//! starts `0xFD`/`0xFE`/`0xFF`), so the decoder tells a record from an NDN packet by its first
//! octet and a stream's ordinary traffic is byte-for-byte what [`TlvCodec`] carries. The decoder
//! fails closed: a record whose length is over [`RECORD_MAX`], or whose frame does not
//! start with the marker, is an error that closes the face with its reason; so is a stream that
//! ends inside a record. Nothing is skipped or guessed at.
//!
//! **Hello.** The first record whose length is zero ([`put_grant`]) says that its writer reads
//! records. A client that only wants NDN packets reads its stream as TLV elements and a record
//! would put it out of step for good, so a face writes a record only to a peer that said so:
//! the app end writes the hello first when it opts in (`StreamFace::open_side`), the forwarder's
//! end opens its lane when it reads it, and until then both ends refuse every frame
//! [`NotCarried`](SideRefused::NotCarried) and report [`side_frame_max`](crate::Transport) 0. A
//! record that arrives before the hello is an error that closes the face.
//!
//! **Credit.** The octets of a socket cannot be left unread for the sake of the ordered stream
//! without holding up the packets behind them. So each end says how much of the stream it has room
//! for: the ingress of a record without a frame is a **grant**, how much of the stream may come in
//! all since the face was made. A frame of the stream counts as its record's length, and as
//! [`FRAME_COST_MIN`] at least, so a grant bounds frames and octets. The hello grants
//! [`STREAM_WINDOW`], and so does the end that reads it; more is granted as frames are taken. Nothing
//! of the stream goes before a grant came, and a frame past it closes the face. A grant takes nothing
//! back: one that is less than the last changes nothing. A peer that grants more than it takes holds
//! what it is sent, or leaves it in the socket; one that grants nothing is sent nothing. A program
//! built before the grants says `u64::MAX` in its hello and knows of none: it is sent everything, and
//! what it sends past its grant is dropped. A forwarder built before them does not answer the hello
//! at all: its first frame that comes before any grant shows it, and it is treated the same.
//!
//! A face's side frames go through a bounded `SideLane` written by a [`SidePump`] the owner of the
//! face runs as a task (this crate spawns nothing): `send_side` waits for room in it,
//! `forward_side` never waits and refuses [`SideRefused::Full`]. It has two queues, each in order:
//! the ordered stream, which goes as far as the peer has room, and everything else. The pump
//! writes each record whole under the face's writer lock, so a record is never split by an NDN
//! packet.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::SinkExt;
use tokio::io::AsyncWrite;
use tokio::sync::{Mutex, Notify};
use tokio_util::codec::{Decoder, Encoder, FramedWrite};

use crate::side_header::{STREAM_FRAME_GRANT, SideHeader};
use crate::{FaceId, SIDE_MARKER, SideClass, SideRefused, TlvCodec};

/// Octets before the frame in a record: marker, ingress, length.
pub const RECORD_HEADER_LEN: usize = 13;

/// The longest frame a record carries: what a face grants its peer on a side stream.
pub const RECORD_MAX: usize = STREAM_FRAME_GRANT;

/// How many frames each queue of a lane holds for its pump before `forward_side` refuses more.
pub const LANE_FRAMES: usize = 1024;

/// How many octets (frames and their record headers) both queues of a lane hold in all.
pub const LANE_OCTETS: usize = 4 * 1024 * 1024;

/// How many of them may be the ordered stream's: a peer that takes none of it is still sent the
/// rest.
const LANE_STREAM_OCTETS: usize = LANE_OCTETS / 4 * 3;

/// How much of the peer's stream an end holds that nobody has taken yet.
pub const STREAM_WINDOW: u64 = 4 * 1024 * 1024;

/// The least a frame of the stream counts for: a window is 1,024 frames at most.
pub const FRAME_COST_MIN: u64 = STREAM_WINDOW / 1024;

/// Whether `frame` is one of the ordered stream.
fn of_stream(frame: &[u8]) -> bool {
    SideHeader::parse(frame).is_ok_and(|h| h.class() == SideClass::Stream)
}

/// What a frame of the stream counts for in a grant.
fn cost(frame: &[u8]) -> u64 {
    ((frame.len() + RECORD_HEADER_LEN) as u64).max(FRAME_COST_MIN)
}

/// What the wire says of a frame's ingress when it has none.
const NO_INGRESS: u64 = u64::MAX;

/// One thing read from a stream: an NDN packet, or the frame of a side record with the face it
/// arrived over at the forwarder (the peer's own word, which only an app end reads: a forwarder
/// knows the face a frame came over).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inbound {
    /// The NDN packet's wire, or the side frame (which starts with [`SIDE_MARKER`]).
    pub wire: Bytes,
    /// For a side frame, the face it arrived over at the forwarder, if the record said.
    pub ingress: Option<FaceId>,
}

impl From<Bytes> for Inbound {
    fn from(wire: Bytes) -> Self {
        Self {
            wire,
            ingress: None,
        }
    }
}

impl Inbound {
    /// How much of the stream may go in all, if this is a record without a frame ([`put_grant`]),
    /// which the face takes itself.
    pub fn grant(&self) -> Option<u64> {
        self.ingress.filter(|_| self.wire.is_empty()).map(|f| f.0)
    }
}

/// [`TlvCodec`] that also reads and writes the side record (see the module docs). `Item` is
/// [`Inbound`]; writing is as is, so a face frames a side frame with [`put_record`] (the
/// [`SidePump`] does) and an NDN packet with nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct SideTlvCodec;

fn invalid(what: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what)
}

impl Decoder for SideTlvCodec {
    type Item = Inbound;
    type Error = std::io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Inbound>, Self::Error> {
        match src.first() {
            None => return Ok(None),
            Some(&SIDE_MARKER) => {}
            Some(_) => return Ok(TlvCodec.decode(src)?.map(Inbound::from)),
        }
        if src.len() < RECORD_HEADER_LEN {
            return Ok(None);
        }
        let ingress = u64::from_be_bytes(src[1..9].try_into().expect("8 octets"));
        let len = u32::from_be_bytes(src[9..13].try_into().expect("4 octets")) as usize;
        if len > RECORD_MAX {
            return Err(invalid(format!(
                "side record of {len} octets: a frame is 1 to {RECORD_MAX} octets; the peer is \
                 not speaking the side-record framing, so the stream is closed"
            )));
        }
        if len == 0 {
            src.advance(RECORD_HEADER_LEN);
            return Ok(Some(Inbound {
                wire: Bytes::new(),
                ingress: Some(FaceId(ingress)),
            }));
        }
        if src.len() > RECORD_HEADER_LEN && src[RECORD_HEADER_LEN] != SIDE_MARKER {
            return Err(invalid(format!(
                "side record whose frame starts with {:#04x}, not the marker 0x00; the peer is \
                 not speaking the side-record framing, so the stream is closed",
                src[RECORD_HEADER_LEN]
            )));
        }
        let total = RECORD_HEADER_LEN + len;
        if src.len() < total {
            src.reserve(total - src.len());
            return Ok(None);
        }
        let mut record = src.split_to(total);
        record.advance(RECORD_HEADER_LEN);
        Ok(Some(Inbound {
            wire: record.freeze(),
            ingress: (ingress != NO_INGRESS).then_some(FaceId(ingress)),
        }))
    }
}

impl Encoder<Bytes> for SideTlvCodec {
    type Error = std::io::Error;

    fn encode(&mut self, item: Bytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
        dst.extend_from_slice(&item);
        Ok(())
    }
}

/// Append the record of `frame` (which starts with [`SIDE_MARKER`] and is at most
/// [`RECORD_MAX`] long, as a lane checks before it takes the frame) to `dst`.
pub fn put_record(dst: &mut BytesMut, frame: &[u8], ingress: Option<FaceId>) {
    debug_assert!(frame.first() == Some(&SIDE_MARKER) && frame.len() <= RECORD_MAX);
    dst.reserve(RECORD_HEADER_LEN + frame.len());
    dst.put_u8(SIDE_MARKER);
    dst.put_u64(ingress.map_or(NO_INGRESS, |f| f.0));
    dst.put_u32(frame.len() as u32);
    dst.extend_from_slice(frame);
}

/// Append a grant to `dst`: its writer has room for `limit` of the stream in all. The first is the
/// hello, which says that its writer reads side records.
pub fn put_grant(dst: &mut BytesMut, limit: u64) {
    dst.reserve(RECORD_HEADER_LEN);
    dst.put_u8(SIDE_MARKER);
    dst.put_u64(limit);
    dst.put_u32(0);
}

/// Frames in order, each with the face it arrived over.
#[derive(Default)]
struct Frames {
    frames: VecDeque<(Bytes, Option<FaceId>)>,
    /// With their record headers.
    octets: usize,
}

impl Frames {
    fn push(&mut self, frame: Bytes, ingress: Option<FaceId>) {
        self.octets += frame.len() + RECORD_HEADER_LEN;
        self.frames.push_back((frame, ingress));
    }

    fn pop(&mut self) -> Option<(Bytes, Option<FaceId>)> {
        let next = self.frames.pop_front()?;
        self.octets -= next.0.len() + RECORD_HEADER_LEN;
        Some(next)
    }
}

#[derive(Default)]
struct LaneState {
    /// Everything but the ordered stream.
    others: Frames,
    stream: Frames,
    /// How much of the stream was written, and the peer has room for in all.
    sent: u64,
    limit: u64,
    /// The peer granted something, or it is known that it knows of no grants.
    heard: bool,
    closed: bool,
}

impl LaneState {
    /// Whether a frame, of the ordered stream or not, whose record is `octets` long is under every
    /// bound: the one test of a push and of every look for room.
    fn fits(&self, stream: bool, octets: usize) -> bool {
        let queue = if stream { &self.stream } else { &self.others };
        queue.frames.len() < LANE_FRAMES
            && self.stream.octets + self.others.octets + octets <= LANE_OCTETS
            && (!stream || self.stream.octets + octets <= LANE_STREAM_OCTETS)
    }

    /// What may be written now: everything else, then of the stream what the peer has room for.
    fn take(&mut self) -> VecDeque<(Bytes, Option<FaceId>)> {
        let mut batch = std::mem::take(&mut self.others).frames;
        while let Some((frame, _)) = self.stream.frames.front()
            && self.sent + cost(frame) <= self.limit
        {
            self.sent += cost(frame);
            batch.extend(self.stream.pop());
        }
        batch
    }
}

/// The peer's stream as it came, until somebody takes it.
#[derive(Default)]
struct Arrived {
    frames: VecDeque<Inbound>,
    /// How much of it came, was taken, and may come in all.
    came: u64,
    taken: u64,
    granted: u64,
    /// Nothing more comes.
    ended: bool,
}

/// The bounded queues between a face's `send_side`/`forward_side` and the [`SidePump`] that writes
/// its records, and the peer's stream.
pub(crate) struct SideLane {
    state: StdMutex<LaneState>,
    /// Wakes the pump: a frame was queued, the hello is due, or the lane closed.
    wake: Notify,
    /// Wakes the senders waiting for room: the pump took what was queued, or the lane closed.
    room: Notify,
    /// The peer reads side records: it said so (a daemon's end reads the client's hello) or this
    /// end did (a client's end writes it). A lane that is not open refuses every frame
    /// [`NotCarried`](SideRefused::NotCarried): a peer built before the record reads its stream
    /// as TLV elements and a record would put it out of step for good.
    open: AtomicBool,
    /// A grant, or the hello, is yet to be written; 0: none.
    grant_due: AtomicU64,
    arrived: StdMutex<Arrived>,
    /// Something of the peer's stream came, or its end.
    came: Notify,
}

impl SideLane {
    fn new() -> Self {
        Self {
            state: StdMutex::new(LaneState::default()),
            wake: Notify::new(),
            room: Notify::new(),
            open: AtomicBool::new(false),
            grant_due: AtomicU64::new(0),
            arrived: StdMutex::default(),
            came: Notify::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LaneState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `frame` may be queued at all: it starts with the marker and fits a record.
    fn check(frame: &[u8]) -> Result<(), SideRefused> {
        if frame.first() != Some(&SIDE_MARKER) {
            return Err(SideRefused::Malformed);
        }
        if frame.len() > RECORD_MAX {
            return Err(SideRefused::TooLarge {
                size: frame.len(),
                max: RECORD_MAX,
            });
        }
        Ok(())
    }

    /// Queue `frame` if there is room: [`Full`](SideRefused::Full) if not, and
    /// [`Closed`](SideRefused::Closed) if the lane is closed.
    pub(crate) fn try_push(
        &self,
        frame: &Bytes,
        ingress: Option<FaceId>,
    ) -> Result<(), SideRefused> {
        Self::check(frame)?;
        if !self.is_open() {
            return Err(SideRefused::NotCarried);
        }
        let stream = of_stream(frame);
        let mut state = self.lock();
        if state.closed {
            return Err(SideRefused::Closed);
        }
        if !state.fits(stream, frame.len() + RECORD_HEADER_LEN) {
            return Err(SideRefused::Full);
        }
        let queue = match stream {
            true => &mut state.stream,
            false => &mut state.others,
        };
        queue.push(frame.clone(), ingress);
        drop(state);
        self.wake.notify_one();
        Ok(())
    }

    /// Whether [`try_push`](Self::try_push) may take a frame of `class` now and not refuse it
    /// [`Full`](SideRefused::Full): fewer frames and octets wait than the bounds, or the lane is
    /// closed (which refuses another way). The read `try_push` makes first, without the frame
    /// (a frame of one octet: any frame needs at least that); room is not reserved.
    pub(crate) fn has_room(&self, class: SideClass) -> bool {
        let state = self.lock();
        state.closed || state.fits(class == SideClass::Stream, RECORD_HEADER_LEN + 1)
    }

    /// [`has_room`](Self::has_room) for `frame`: what `try_push` would answer for it without
    /// taking it. A frame the lane refuses another way (not a side frame, over a record, a lane
    /// the peer has not opened or that is closed) is no frame to wait for room for, as waiting
    /// would end in the same refusal, later.
    pub(crate) fn has_room_for(&self, frame: &[u8]) -> bool {
        if Self::check(frame).is_err() || !self.is_open() {
            return true;
        }
        let state = self.lock();
        state.closed || state.fits(of_stream(frame), frame.len() + RECORD_HEADER_LEN)
    }

    /// Queue `frame`, waiting for room.
    pub(crate) async fn push(
        &self,
        frame: Bytes,
        ingress: Option<FaceId>,
    ) -> Result<(), SideRefused> {
        loop {
            let room = self.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            match self.try_push(&frame, ingress) {
                Err(SideRefused::Full) => room.await,
                other => return other,
            }
        }
    }

    /// Completes when [`try_push`](Self::try_push) may take a datagram frame again (at once if it
    /// may).
    pub(crate) async fn ready(&self) {
        self.ready_for(SideClass::Datagram, 1).await;
    }

    /// Completes when [`try_push`](Self::try_push) may take a frame of `needed` octets in `class`
    /// again (at once if it fits, the lane is closed/unopened, or `needed` exceeds `RECORD_MAX`).
    pub(crate) async fn ready_for(&self, class: SideClass, needed: usize) {
        let stream = class == SideClass::Stream;
        let octets = needed.saturating_add(RECORD_HEADER_LEN);
        loop {
            let room = self.room.notified();
            tokio::pin!(room);
            room.as_mut().enable();
            if needed > RECORD_MAX || !self.is_open() {
                return;
            }
            let fits = {
                let state = self.lock();
                state.closed || state.fits(stream, octets)
            };
            if fits {
                return;
            }
            room.await;
        }
    }

    pub(crate) fn close(&self) {
        self.lock().closed = true;
        self.wake.notify_one();
        self.room.notify_waiters();
    }

    /// Whether side frames may go over this stream: the peer has said it reads them.
    pub(crate) fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    /// This end says it reads side records: the hello is written before anything else this end
    /// writes from now on, and its frames may be queued.
    pub(crate) fn open_here(&self) {
        let mut arrived = self.arrived();
        if arrived.granted == 0 {
            arrived.granted = STREAM_WINDOW;
            self.grant_due.store(STREAM_WINDOW, Ordering::Release);
        }
        drop(arrived);
        self.open.store(true, Ordering::Release);
        self.wake.notify_one();
    }

    /// The peer has room for `limit` of the stream in all. The first time this is its hello: this
    /// end's frames may be queued, and it is told what this end has room for.
    pub(crate) fn may_send(&self, limit: u64) {
        let mut state = self.lock();
        state.limit = state.limit.max(limit);
        state.heard = true;
        drop(state);
        self.open_here();
    }

    fn is_due(&self) -> bool {
        self.grant_due.load(Ordering::Acquire) != 0
    }

    /// Append the grant that is still to be written. Called under the writer lock by whoever writes
    /// next: the hello goes before any record, and before any packet.
    pub(crate) fn put_due(&self, dst: &mut BytesMut) {
        if self.is_due() {
            put_grant(dst, self.grant_due.swap(0, Ordering::AcqRel));
        }
    }

    fn arrived(&self) -> std::sync::MutexGuard<'_, Arrived> {
        self.arrived.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep `inbound` until it is [taken](Self::next) if it is of the ordered stream; else it is
    /// given back, for the reader of everything. With no room granted for it it is an error, or
    /// dropped if the peer knows of no grants.
    pub(crate) fn keep(&self, inbound: Inbound) -> std::io::Result<Option<Inbound>> {
        if inbound.wire.first() != Some(&SIDE_MARKER) {
            return Ok(Some(inbound));
        }
        let mut state = self.lock();
        if !state.heard {
            // Whoever knows of grants says one before its first frame.
            (state.heard, state.limit) = (true, u64::MAX);
            self.wake.notify_one();
        }
        let knows_grants = state.limit != u64::MAX;
        drop(state);
        if !of_stream(&inbound.wire) {
            return Ok(Some(inbound));
        }
        let mut arrived = self.arrived();
        let came = arrived.came + cost(&inbound.wire);
        if came > arrived.granted {
            if !knows_grants {
                return Ok(None);
            }
            return Err(invalid(format!(
                "the peer sent {came} of the ordered channel stream and was granted {}: it does \
                 not speak the side-record framing, so the stream is closed",
                arrived.granted
            )));
        }
        arrived.came = came;
        arrived.frames.push_back(inbound);
        drop(arrived);
        self.came.notify_one();
        Ok(None)
    }

    /// Nothing more of the peer's stream comes.
    pub(crate) fn no_more(&self) {
        self.arrived().ended = true;
        self.came.notify_one();
    }

    /// The next frame of the peer's stream; `None` once it has ended. One reader. Not taking it
    /// is what holds the peer back.
    pub(crate) async fn next(&self) -> Option<Inbound> {
        loop {
            if let Some(next) = self.try_next() {
                return Some(next);
            }
            if self.arrived().ended {
                // It may have come between the two looks.
                return self.try_next();
            }
            self.came.notified().await;
        }
    }

    /// The next frame of the peer's stream if it is here.
    pub(crate) fn try_next(&self) -> Option<Inbound> {
        let mut arrived = self.arrived();
        let next = arrived.frames.pop_front()?;
        arrived.taken += cost(&next.wire);
        // Told in halves while the peer has room, and at once when it may be waiting.
        if arrived.granted - arrived.came < STREAM_WINDOW / 2 {
            arrived.granted = arrived.taken + STREAM_WINDOW;
            self.grant_due.store(arrived.granted, Ordering::Release);
            drop(arrived);
            self.wake.notify_one();
        }
        Some(next)
    }
}

/// Writes a face's queued side records. [`StreamFace::with_side_lane`](crate::StreamFace) makes
/// one and the owner of the face runs it as a task; it ends when the face is dropped or a write
/// fails (and the lane then refuses [`Closed`](SideRefused::Closed)).
pub struct SidePump<W> {
    lane: Arc<SideLane>,
    writer: Arc<Mutex<FramedWrite<W, SideTlvCodec>>>,
}

pub(crate) fn lane_and_pump<W>(
    writer: Arc<Mutex<FramedWrite<W, SideTlvCodec>>>,
) -> (Arc<SideLane>, SidePump<W>) {
    let lane = Arc::new(SideLane::new());
    let pump = SidePump {
        lane: Arc::clone(&lane),
        writer,
    };
    (lane, pump)
}

impl<W: AsyncWrite + Unpin + Send + 'static> SidePump<W> {
    /// Write queued records, in order, until the lane closes or a write fails.
    pub async fn run(self) {
        loop {
            let wake = self.lane.wake.notified();
            tokio::pin!(wake);
            wake.as_mut().enable();
            let (batch, closed) = {
                let mut state = self.lane.lock();
                (state.take(), state.closed)
            };
            if batch.is_empty() && !self.lane.is_due() {
                if closed {
                    return;
                }
                wake.await;
                continue;
            }
            self.lane.room.notify_waiters();
            let mut writer = self.writer.lock().await;
            self.lane.put_due(writer.write_buffer_mut());
            for (frame, ingress) in &batch {
                put_record(writer.write_buffer_mut(), frame, *ingress);
            }
            if SinkExt::<Bytes>::flush(&mut *writer).await.is_err() {
                drop(writer);
                self.lane.close();
                return;
            }
        }
    }
}

impl<W> Drop for SidePump<W> {
    fn drop(&mut self) {
        // A lane nobody writes would hold frames for ever: it refuses instead.
        self.lane.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(frame: &[u8], ingress: Option<FaceId>) -> BytesMut {
        let mut b = BytesMut::new();
        put_record(&mut b, frame, ingress);
        b
    }

    fn frame(len: usize) -> Bytes {
        let mut v = vec![0xA5; len];
        v[0] = SIDE_MARKER;
        Bytes::from(v)
    }

    /// A record is the marker, the ingress, the length and the frame, in that order.
    #[test]
    fn a_record_is_marker_ingress_length_frame() {
        let f = frame(5);
        let r = record(&f, Some(FaceId(7)));
        assert_eq!(r[0], 0x00);
        assert_eq!(&r[1..9], &7u64.to_be_bytes());
        assert_eq!(&r[9..13], &5u32.to_be_bytes());
        assert_eq!(&r[13..], &f[..]);
        let none = record(&f, None);
        assert_eq!(&none[1..9], &u64::MAX.to_be_bytes());
    }

    #[test]
    fn a_record_decodes_to_its_frame_and_ingress_and_leaves_what_follows() {
        let f = frame(46);
        let mut src = record(&f, Some(FaceId(9)));
        src.extend_from_slice(&[0x05, 0x01, 0xAB]);
        let got = SideTlvCodec.decode(&mut src).unwrap().unwrap();
        assert_eq!(got.wire, f);
        assert_eq!(got.ingress, Some(FaceId(9)));
        let next = SideTlvCodec.decode(&mut src).unwrap().unwrap();
        assert_eq!(&next.wire[..], &[0x05, 0x01, 0xAB]);
        assert_eq!(next.ingress, None);
        assert!(src.is_empty());
        // No ingress on the wire is no ingress.
        let mut src = record(&f, None);
        assert_eq!(
            SideTlvCodec.decode(&mut src).unwrap().unwrap().ingress,
            None
        );
    }

    /// Ordinary NDN traffic is what `TlvCodec` carries, byte for byte: every element decodes to the
    /// same bytes, whole or fed a byte at a time, and the encoder appends as is.
    #[test]
    fn ndn_traffic_is_what_tlv_codec_carries() {
        let elements: Vec<Bytes> = vec![
            Bytes::from_static(&[0x05, 0x03, 1, 2, 3]),
            Bytes::from_static(&[0x06, 0x00]),
            Bytes::from_static(&[0x64, 0x02, 9, 9]),
            Bytes::from([&[0x15u8, 0xFD, 0x01, 0x2C][..], &[7u8; 300][..]].concat()),
        ];
        let mut wire = BytesMut::new();
        for e in &elements {
            SideTlvCodec.encode(e.clone(), &mut wire).unwrap();
        }
        let mut plain = wire.clone();
        let mut whole = wire.clone();
        for e in &elements {
            assert_eq!(&TlvCodec.decode(&mut plain).unwrap().unwrap(), e);
            assert_eq!(&SideTlvCodec.decode(&mut whole).unwrap().unwrap().wire, e);
        }
        let mut drip = BytesMut::new();
        let mut out = Vec::new();
        for b in wire.iter() {
            drip.put_u8(*b);
            while let Some(i) = SideTlvCodec.decode(&mut drip).unwrap() {
                assert_eq!(i.ingress, None);
                out.push(i.wire);
            }
        }
        assert_eq!(out, elements);
    }

    #[test]
    fn a_record_split_anywhere_decodes_once_whole() {
        let f = frame(100);
        let wire = record(&f, Some(FaceId(3)));
        for cut in 0..wire.len() {
            let mut src = BytesMut::from(&wire[..cut]);
            assert_eq!(SideTlvCodec.decode(&mut src).unwrap(), None, "cut {cut}");
        }
        let mut src = wire;
        assert_eq!(SideTlvCodec.decode(&mut src).unwrap().unwrap().wire, f);
    }

    /// A frame the record's length does not allow, or that is not a side frame, closes the stream
    /// with a reason; nothing is consumed as if it were an NDN packet.
    #[test]
    fn a_bad_record_fails_closed_with_a_reason() {
        let bad = |mut src: BytesMut| SideTlvCodec.decode(&mut src).unwrap_err();
        // (A record of length zero is a grant, not an error.)
        // Length over the limit, announced by the header alone.
        let mut over = BytesMut::new();
        over.put_u8(SIDE_MARKER);
        over.put_u64(0);
        over.put_u32((RECORD_MAX + 1) as u32);
        assert!(
            bad(over)
                .to_string()
                .contains("side record of 1048577 octets")
        );
        let mut huge = BytesMut::new();
        huge.put_u8(SIDE_MARKER);
        huge.put_u64(0);
        huge.put_u32(u32::MAX);
        assert!(bad(huge).to_string().contains("1 to"));
        // A frame that does not start with the marker, seen as soon as its first octet is.
        let mut unmarked = BytesMut::new();
        unmarked.put_u8(SIDE_MARKER);
        unmarked.put_u64(0);
        unmarked.put_u32(40);
        unmarked.put_u8(0x05);
        assert!(bad(unmarked).to_string().contains("not the marker"));
        // The limit itself is fine (the frame is awaited, not refused).
        let mut at = BytesMut::new();
        at.put_u8(SIDE_MARKER);
        at.put_u64(0);
        at.put_u32(RECORD_MAX as u32);
        assert_eq!(SideTlvCodec.decode(&mut at).unwrap(), None);
    }

    /// A stream that ends inside a record is an error, not a silent end.
    #[tokio::test]
    async fn a_truncated_record_is_an_error_at_the_end_of_the_stream() {
        use futures::StreamExt;
        use tokio_util::codec::FramedRead;
        let mut wire = record(&frame(100), None).to_vec();
        wire.truncate(60);
        let mut read = FramedRead::new(&wire[..], SideTlvCodec);
        let err = read.next().await.unwrap().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::Other);
        assert!(read.next().await.is_none());
    }

    /// A lane takes no frame until its peer said it reads records, and then takes them: a peer
    /// that predates the record would be put out of step by the first.
    #[test]
    fn a_lane_refuses_every_frame_until_it_is_open() {
        let lane = SideLane::new();
        assert!(!lane.is_open());
        assert_eq!(
            lane.try_push(&frame(46), None),
            Err(SideRefused::NotCarried)
        );
        lane.may_send(STREAM_WINDOW);
        assert_eq!(lane.try_push(&frame(46), None), Ok(()));
        // Opening here is saying what there is room for: once, before anything else.
        let here = SideLane::new();
        here.open_here();
        assert!(here.is_open());
        let (mut said, mut want) = (BytesMut::new(), BytesMut::new());
        here.put_due(&mut said);
        put_grant(&mut want, STREAM_WINDOW);
        assert_eq!(said, want);
        here.put_due(&mut said);
        assert_eq!(said, want);
    }

    fn stream(len: usize) -> Bytes {
        let kind = crate::side_header::SideKind::Data;
        let header = SideHeader::new(SideClass::Stream, kind, 7).unwrap();
        let mut frame = header.encode().to_vec();
        frame.resize(len, 0);
        frame.into()
    }

    /// The stream goes as far as the peer has room, small frames and large ones, and what else
    /// there is passes it. One that has room for nothing is sent nothing, and one that promises room
    /// without end no more than there is.
    #[test]
    fn the_stream_goes_as_far_as_the_peer_has_room() {
        for (len, window, queue) in [(20, 1024, 1024), (RECORD_MAX, 3, 2)] {
            let lane = SideLane::new();
            lane.may_send(0);
            let fills = |lane: &SideLane| {
                while lane.try_push(&stream(len), None).is_ok() {}
                assert!(!lane.has_room_for(&stream(len)));
            };
            fills(&lane);
            assert!(lane.lock().take().is_empty());
            lane.may_send(STREAM_WINDOW);
            let mut went = 0;
            loop {
                let next = lane.lock().take().len();
                if next == 0 {
                    break;
                }
                went += next;
                fills(&lane);
            }
            assert_eq!(went, window);
            lane.try_push(&frame(46), None).unwrap();
            let next = lane.lock().take();
            assert_eq!((next.len(), &next[0].0), (1, &frame(46)));
            lane.may_send(STREAM_WINDOW + cost(&stream(len)));
            // A grant that came late takes nothing back.
            lane.may_send(STREAM_WINDOW);
            assert_eq!(lane.lock().take().len(), 1);
            lane.may_send(u64::MAX);
            fills(&lane);
            assert_eq!(lane.lock().take().len(), queue);
            assert!(lane.lock().take().is_empty());
        }
    }

    /// What is taken is granted again: at once when the peer may be waiting, else in halves. A frame
    /// past the grant is an error.
    #[test]
    fn what_is_taken_is_granted_again() {
        let lane = SideLane::new();
        let came = || {
            lane.keep(Inbound {
                wire: stream(20),
                ingress: None,
            })
        };
        let granted = || lane.grant_due.swap(0, Ordering::AcqRel);
        lane.may_send(STREAM_WINDOW);
        assert_eq!(granted(), STREAM_WINDOW);
        for n in 1..=512 {
            assert!(came().unwrap().is_none());
            assert!(lane.try_next().is_some());
            assert_eq!(granted(), 0, "{n}");
        }
        assert!(came().unwrap().is_none() && lane.try_next().is_some());
        assert_eq!(granted(), STREAM_WINDOW + 513 * FRAME_COST_MIN);
        for _ in 0..1024 {
            assert!(came().unwrap().is_none());
        }
        for n in 1..=3 {
            assert!(lane.try_next().is_some());
            let taken = (513 + n) * FRAME_COST_MIN;
            assert_eq!(granted(), STREAM_WINDOW + taken);
            assert!(came().unwrap().is_none());
        }
        let past = came().unwrap_err().to_string();
        assert!(past.contains("was granted"), "{past}");
    }

    /// A program built before the grants says in its hello that everything may come, and sends
    /// without waiting: what there is no room for is lost, as it was, and the next is taken when there
    /// is room again.
    #[test]
    fn what_an_older_program_sends_past_the_grant_is_dropped() {
        let lane = SideLane::new();
        let came = || {
            let wire = stream(20);
            lane.keep(Inbound {
                wire,
                ingress: None,
            })
        };
        lane.may_send(u64::MAX);
        for _ in 0..1_500 {
            assert!(came().unwrap().is_none());
        }
        for _ in 0..1_024 {
            assert!(lane.try_next().is_some());
        }
        assert!(lane.try_next().is_none());
        assert!(came().unwrap().is_none() && lane.try_next().is_some());
        assert_eq!(lane.arrived().came, 1_025 * FRAME_COST_MIN);
    }

    /// Both queues of a lane hold no more than one bound together, and the ordered stream leaves
    /// room for the rest: a reader that takes none of it still gets packets' worth of the others.
    #[test]
    fn both_queues_share_one_bound() {
        let lane = SideLane::new();
        lane.may_send(0);
        while lane.try_push(&stream(100_000), None).is_ok() {}
        assert!(!lane.has_room_for(&stream(100_000)));
        let mut others = 0;
        while lane.try_push(&frame(8_900), None).is_ok() {
            others += 1;
        }
        assert!(others > 100, "{others}");
        let st = lane.lock();
        assert!(st.stream.octets + st.others.octets <= LANE_OCTETS);
        drop(st);
        // Without the stream the others have all of it.
        let lane = SideLane::new();
        lane.may_send(0);
        while lane.try_push(&frame(100_000), None).is_ok() {}
        assert!(lane.lock().others.octets > LANE_OCTETS - 200_000);
        assert!(!lane.has_room_for(&stream(100_000)));
    }

    /// A grant is a record of no frame: 13 octets, marker, how much, length 0; what follows it
    /// decodes as before.
    #[test]
    fn a_grant_is_a_record_of_no_frame() {
        for limit in [0, STREAM_WINDOW, u64::MAX] {
            let mut src = BytesMut::new();
            put_grant(&mut src, limit);
            assert_eq!(src.len(), RECORD_HEADER_LEN);
            assert_eq!(src[0], SIDE_MARKER);
            assert_eq!(&src[1..9], &limit.to_be_bytes());
            assert_eq!(&src[9..13], &0u32.to_be_bytes());
            src.extend_from_slice(&[0x05, 0x01, 0xAB]);
            let grant = SideTlvCodec.decode(&mut src).unwrap().unwrap();
            assert_eq!(grant.grant(), Some(limit));
            let next = SideTlvCodec.decode(&mut src).unwrap().unwrap();
            assert_eq!(next.grant(), None);
            assert_eq!(&next.wire[..], &[0x05, 0x01, 0xAB]);
        }
    }
    #[test]
    fn a_lane_refuses_what_is_not_a_side_frame_and_what_does_not_fit() {
        let lane = SideLane::new();
        lane.open_here();
        assert_eq!(
            lane.try_push(&Bytes::from_static(&[0x05, 0x00]), None),
            Err(SideRefused::Malformed)
        );
        assert_eq!(
            lane.try_push(&Bytes::new(), None),
            Err(SideRefused::Malformed)
        );
        assert_eq!(
            lane.try_push(&frame(RECORD_MAX + 1), None),
            Err(SideRefused::TooLarge {
                size: RECORD_MAX + 1,
                max: RECORD_MAX
            })
        );
        assert_eq!(lane.try_push(&frame(RECORD_MAX), None), Ok(()));
    }

    #[test]
    fn a_lane_is_bounded_in_frames_and_in_octets() {
        let lane = SideLane::new();
        lane.open_here();
        for _ in 0..LANE_FRAMES {
            lane.try_push(&frame(46), None).unwrap();
        }
        assert_eq!(lane.try_push(&frame(46), None), Err(SideRefused::Full));

        let lane = SideLane::new();
        lane.open_here();
        let mut n = 0;
        while lane.try_push(&frame(RECORD_MAX), None).is_ok() {
            n += 1;
        }
        assert!(n >= 1 && n * (RECORD_MAX + RECORD_HEADER_LEN) <= LANE_OCTETS);
        lane.close();
        assert_eq!(lane.try_push(&frame(46), None), Err(SideRefused::Closed));
    }
}
