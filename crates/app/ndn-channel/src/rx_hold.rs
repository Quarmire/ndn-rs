//! The hold of stream frames this device cannot open **yet** (docs/specs/channel.md, The
//! receiver): frames whose channel id it holds no session of, and frames of a session under a key
//! it was not given yet.
//!
//! A sender queues `HELLO`, its binds and a `Window`'s replay when it builds
//! the session Data, and the stream carries them on a path of its own: they can reach the receiver
//! before it has judged the Data and installed the session. A sender that changes its key goes on
//! sending while the others ask for the new one. A stream frame cannot be asked for
//! again, so the receiver keeps such frames, **copied** (a frame is kept in an allocation of its
//! own, not as a slice of the host's read buffer), and takes them in arrival order when the answer
//! that opens them is installed. Only the stream's frames are held: a datagram that is early is
//! lost, as a datagram may be (the caller decides, by the frame's class).
//!
//! **Bounds, and who they are shared with.** A frame is not authenticated, so any face can fill
//! the hold with frames of channel ids it makes up. The hold is therefore bounded in octets **per
//! face** ([`INGRESS_BYTES`]: a frame that does not fit its own
//! face's share is refused, so the earliest frames of a face, the `HELLO` and the binds, are the
//! ones kept) and **in all** ([`BYTES`]). A frame counts [`FRAME_CHARGE`] octets beyond its
//! length, so small ones are bounded too. When the bound of all is reached, the oldest frame of
//! the face that holds the most is pushed out for a frame of a face that holds less; if the
//! arriving frame's own
//! face holds the most, the arriving frame is refused. A face that floods the hold can therefore
//! never keep another face's early frames out. A frame is held at most [`FOR`].
//!
//! The sums are kept per face, so holding a frame costs the same however many are held.
//!
//! A held frame is not decrypted and decides nothing: it is bytes with a header that passed the
//! checks that need no key. The hold is pure state; every operation takes the instant it happens at
//! (a monotonic clock the caller reads, so a test moves it by hand), and nothing runs on a timer: a
//! frame, a session's install, an `Items` poll and the task sweep it.

use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use bytes::Bytes;
use ndn_transport::side_header::STREAM_FRAME_GRANT;

use crate::rt::Instant;

/// The most octets one face's held frames take, each with its [`FRAME_CHARGE`]: 2 MiB.
pub(crate) const INGRESS_BYTES: usize = 2 * STREAM_FRAME_GRANT;

/// The most octets held in all, each frame with its [`FRAME_CHARGE`]: 4 MiB.
pub(crate) const BYTES: usize = 4 * STREAM_FRAME_GRANT;

/// What a held frame counts beyond its length: the allocation and the entry it takes.
pub(crate) const FRAME_CHARGE: usize = 256;

const _: () = assert!(
    INGRESS_BYTES >= STREAM_FRAME_GRANT + FRAME_CHARGE && BYTES >= 2 * INGRESS_BYTES,
    "a frame of the grant must fit a face's share, and the hold must keep more than one face's"
);

/// How long a frame is held.
pub(crate) const FOR: Duration = Duration::from_secs(2);

/// A frame the hold gives back.
pub(crate) struct Held {
    pub(crate) frame: Bytes,
    /// The face it came over.
    pub(crate) ingress: u64,
}

struct Entry {
    /// Its place in the order of arrival.
    nth: u64,
    channel: u64,
    frame: Bytes,
}

impl Entry {
    fn charge(&self) -> usize {
        self.frame.len() + FRAME_CHARGE
    }
}

/// Why a frame was not held. Nothing was changed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The frame is longer than a face's share ([`INGRESS_BYTES`]).
    TooLarge,
    /// The face that sent it holds its share already ([`INGRESS_BYTES`] octets).
    Ingress,
    /// The hold is full and the face that sent it holds the most of it.
    Largest,
}

impl Refused {
    /// What happened and what to do, for a log.
    pub(crate) fn why(&self) -> &'static str {
        match self {
            Refused::TooLarge => {
                "the frame is larger than one face's share of the hold, so it can only be delivered \
                 once a session of its channel is installed: have the sender make the session \
                 known before it sends frames this large"
            }
            Refused::Ingress => {
                "this face holds its whole share of early frames already: the frames it sent \
                 first are kept, and the sender's later ones are lost until its session is installed"
            }
            Refused::Largest => {
                "the hold is full and this face holds the most of it: a face that sends fewer \
                 early frames is served first, so ask the sender again once the session is \
                 installed"
            }
        }
    }
}

/// What one face holds: its frames, oldest first, and what they are charged.
#[derive(Default)]
struct Face {
    entries: VecDeque<Entry>,
    bytes: usize,
}

/// The frames that cannot be opened yet.
#[derive(Default)]
pub(crate) struct Hold {
    /// Only faces that hold something.
    faces: HashMap<u64, Face>,
    /// Every frame held in the order of arrival, `(nth, face, when)`; an entry whose frame was
    /// taken or pushed out is stale and skipped.
    order: VecDeque<(u64, u64, Instant)>,
    frames: usize,
    bytes: usize,
    next: u64,
}

impl Hold {
    /// Drop what has been held [`FOR`] or more at `now`; returns how many.
    pub(crate) fn sweep(&mut self, now: Instant) -> usize {
        let mut dropped = 0;
        while let Some(&(nth, ingress, at)) = self.order.front() {
            if now.saturating_duration_since(at) < FOR {
                break;
            }
            self.order.pop_front();
            // The oldest frame of all is the oldest of its face, if it is still held.
            if self.front_of(ingress) == Some(nth) {
                self.pop_oldest(ingress);
                dropped += 1;
            }
        }
        dropped
    }

    fn front_of(&self, ingress: u64) -> Option<u64> {
        Some(self.faces.get(&ingress)?.entries.front()?.nth)
    }

    fn pop_oldest(&mut self, ingress: u64) {
        let Some(face) = self.faces.get_mut(&ingress) else {
            return;
        };
        if let Some(gone) = face.entries.pop_front() {
            face.bytes -= gone.charge();
            self.bytes -= gone.charge();
            self.frames -= 1;
        }
        if face.entries.is_empty() {
            self.faces.remove(&ingress);
        }
    }

    /// Keep a copy of `frame`, which belongs to channel `channel` and came over face `ingress`.
    /// The caller sweeps first. Returns how many frames of other faces were pushed out to make
    /// room: when the bound of all is reached, the oldest frame of the face that holds the most
    /// goes, and the arriving frame is refused instead if its own face holds the most (nothing
    /// is pushed out then).
    pub(crate) fn hold(
        &mut self,
        channel: u64,
        frame: &[u8],
        ingress: u64,
        now: Instant,
    ) -> Result<usize, Refused> {
        let charge = frame.len() + FRAME_CHARGE;
        if charge > INGRESS_BYTES {
            return Err(Refused::TooLarge);
        }
        if self.share_of(ingress).1 + charge > INGRESS_BYTES {
            return Err(Refused::Ingress);
        }
        let evict = self.room_for(ingress, charge)?;
        for &from in &evict {
            self.pop_oldest(from);
        }
        let nth = self.next;
        self.next += 1;
        self.frames += 1;
        self.bytes += charge;
        let face = self.faces.entry(ingress).or_default();
        face.bytes += charge;
        face.entries.push_back(Entry {
            nth,
            channel,
            frame: Bytes::copy_from_slice(frame),
        });
        self.order.push_back((nth, ingress, now));
        if self.order.len() > 2 * self.frames + 64 {
            self.compact();
        }
        Ok(evict.len())
    }

    /// Forget the stale places of the order.
    fn compact(&mut self) {
        let faces = &self.faces;
        self.order.retain(|(nth, ingress, _)| {
            faces
                .get(ingress)
                .is_some_and(|f| f.entries.binary_search_by_key(nth, |e| e.nth).is_ok())
        });
    }

    /// The faces to push the oldest frame out of, in turn, so that a frame charged `charge` from
    /// face `ingress` fits the bound of all; none when it fits. `Largest` when, after pushing
    /// out what the larger faces hold, the arriving frame's own face is the one that holds the
    /// most: nothing is changed by this.
    fn room_for(&self, ingress: u64, charge: usize) -> Result<Vec<u64>, Refused> {
        let mut bytes = self.bytes;
        if bytes + charge <= BYTES {
            return Ok(Vec::new());
        }
        // What each face would hold, and how many of its oldest frames went: the arriving face is
        // among them.
        let mut faces: Vec<(u64, usize, usize)> = self
            .faces
            .iter()
            .map(|(&face, f)| (face, f.bytes, 0))
            .collect();
        if !self.faces.contains_key(&ingress) {
            faces.push((ingress, 0, 0));
        }
        let mut evict = Vec::new();
        while bytes + charge > BYTES {
            let oldest = |face: u64, gone: usize| {
                let entry = self.faces.get(&face).and_then(|f| f.entries.get(gone));
                entry.map_or(u64::MAX, |e| e.nth)
            };
            // The largest share; a tie goes to the arriving face (its frame is refused rather
            // than pushing out an equal's), then to the face whose frame has waited longest.
            let largest = faces
                .iter_mut()
                .max_by_key(|(f, share, gone)| (*share, *f == ingress, Reverse(oldest(*f, *gone))))
                .expect("the arriving face is among them");
            if largest.0 == ingress {
                return Err(Refused::Largest);
            }
            let octets = self.faces[&largest.0].entries[largest.2].charge();
            evict.push(largest.0);
            largest.1 -= octets;
            largest.2 += 1;
            bytes -= octets;
        }
        Ok(evict)
    }

    /// Take the frames held for `channel`, in the order they arrived; the others stay.
    pub(crate) fn take(&mut self, channel: u64) -> Vec<Held> {
        let mut taken = Vec::new();
        self.faces.retain(|&ingress, face| {
            for _ in 0..face.entries.len() {
                let Some(entry) = face.entries.pop_front() else {
                    break;
                };
                if entry.channel == channel {
                    face.bytes -= entry.charge();
                    self.bytes -= entry.charge();
                    self.frames -= 1;
                    taken.push((
                        entry.nth,
                        Held {
                            frame: entry.frame,
                            ingress,
                        },
                    ));
                } else {
                    face.entries.push_back(entry);
                }
            }
            !face.entries.is_empty()
        });
        taken.sort_unstable_by_key(|(nth, _)| *nth);
        taken.into_iter().map(|(_, held)| held).collect()
    }

    /// How many frames are held, and what they are charged.
    pub(crate) fn size(&self) -> (usize, usize) {
        (self.frames, self.bytes)
    }

    /// How many frames face `ingress` has held, and what they are charged.
    pub(crate) fn share_of(&self, ingress: u64) -> (usize, usize) {
        self.faces
            .get(&ingress)
            .map_or((0, 0), |f| (f.entries.len(), f.bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(first: u8, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        v[0] = first;
        v
    }

    /// A frame that is charged `octets`.
    fn charged(octets: usize) -> Vec<u8> {
        frame(0, octets - FRAME_CHARGE)
    }

    #[test]
    fn a_face_holds_two_grants_each_frame_with_its_charge_and_no_number_of_frames() {
        let (mut hold, t0) = (Hold::default(), Instant::now());
        let small = 50 + FRAME_CHARGE;
        let fit = INGRESS_BYTES / small;
        for i in 0..fit as u64 {
            assert_eq!(hold.hold(i, &frame(0, 50), 1, t0), Ok(0));
        }
        assert!(fit > 6_000, "{fit} small frames");
        assert_eq!(hold.hold(99, &frame(0, 50), 1, t0), Err(Refused::Ingress));
        assert_eq!(hold.share_of(1), (fit, fit * small));

        let mut hold = Hold::default();
        assert_eq!(hold.hold(1, &charged(INGRESS_BYTES - 1_000), 1, t0), Ok(0));
        assert_eq!(hold.hold(2, &charged(1_001), 1, t0), Err(Refused::Ingress));
        assert_eq!(hold.hold(2, &charged(1_000), 1, t0), Ok(0));
        assert_eq!(hold.share_of(1), (2, INGRESS_BYTES));
        assert_eq!(hold.hold(3, &frame(0, 1), 1, t0), Err(Refused::Ingress));
        // Another face is not held back by it.
        assert_eq!(hold.hold(3, &frame(0, 1), 2, t0), Ok(0));
    }

    #[test]
    fn a_frame_larger_than_a_faces_share_is_refused_and_one_of_the_grant_fits() {
        let (mut hold, t0) = (Hold::default(), Instant::now());
        assert_eq!(
            hold.hold(1, &charged(INGRESS_BYTES + 1), 1, t0),
            Err(Refused::TooLarge)
        );
        assert_eq!(hold.size(), (0, 0));
        assert_eq!(
            hold.hold(1, &frame(0, STREAM_FRAME_GRANT), 1, t0),
            Ok(0),
            "the frame a face grants fits"
        );
    }

    #[test]
    fn the_hold_keeps_at_most_4_grants_in_all() {
        let (mut hold, t0) = (Hold::default(), Instant::now());
        for face in 1..=2u64 {
            for i in 0..2u64 {
                assert_eq!(
                    hold.hold(face * 100 + i, &charged(STREAM_FRAME_GRANT), face, t0),
                    Ok(0)
                );
            }
        }
        assert_eq!(hold.size(), (4, BYTES));
        assert_eq!(hold.hold(1, &frame(0, 1), 3, t0), Ok(1));
    }

    #[test]
    fn when_full_the_oldest_frame_of_the_largest_face_goes_and_the_octets_are_kept_true() {
        let (mut hold, t0) = (Hold::default(), Instant::now());
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        // Four faces hold a quarter each in 16 frames, face 1's the oldest.
        let mut tag = 0u8;
        for face in 1..=4u64 {
            for _ in 0..16 {
                tag += 1;
                hold.hold(u64::from(tag), &charged(BYTES / 64), face, at(face))
                    .unwrap();
            }
        }
        assert_eq!(hold.size(), (64, BYTES));
        // All four hold as much: the tie goes to the face whose frame has waited longest, face 1;
        // its oldest frame (channel 1) is pushed out for face 5's.
        assert_eq!(hold.hold(500, &frame(0, 10), 5, at(10)), Ok(1));
        assert!(
            hold.take(1).is_empty(),
            "channel 1 was face 1's oldest frame"
        );
        assert_eq!(hold.share_of(1).0, 15);
        assert_eq!(hold.share_of(5), (1, 10 + FRAME_CHARGE));
        let octets: usize = (1..=5).map(|face| hold.share_of(face).1).sum();
        assert_eq!(hold.size(), (64, octets), "the octets count what is held");
    }

    #[test]
    fn a_frame_from_the_face_that_holds_the_most_is_refused_and_nothing_is_pushed_out() {
        let (mut hold, t0) = (Hold::default(), Instant::now());
        let mut channel = 0;
        for (face, frames) in [(1u64, 15), (2, 15), (3, 15), (4, 15), (5, 4)] {
            for _ in 0..frames {
                channel += 1;
                hold.hold(channel, &charged(BYTES / 64), face, t0).unwrap();
            }
        }
        let before = hold.size();
        // Face 1 ties with the largest: it is its own frame that is refused.
        assert_eq!(hold.hold(900, &frame(0, 50), 1, t0), Err(Refused::Largest));
        assert_eq!(hold.size(), before);
        assert_eq!(hold.share_of(1).0, 15);
        // A face that holds less pushes one out instead.
        assert_eq!(hold.hold(901, &frame(0, 50), 5, t0), Ok(1));
    }

    #[test]
    fn a_frame_is_held_two_seconds_and_no_longer() {
        let (mut hold, t0) = (Hold::default(), Instant::now());
        hold.hold(1, &frame(0, 50), 1, t0).unwrap();
        hold.hold(2, &frame(0, 50), 1, t0 + Duration::from_millis(1500))
            .unwrap();
        assert_eq!(hold.sweep(t0 + Duration::from_millis(1999)), 0);
        assert_eq!(hold.sweep(t0 + Duration::from_secs(2)), 1);
        assert_eq!(hold.size(), (1, 50 + FRAME_CHARGE));
        assert_eq!(hold.sweep(t0 + Duration::from_millis(3500)), 1);
        assert_eq!(hold.size(), (0, 0));
    }

    #[test]
    fn the_frames_of_a_channel_come_back_in_arrival_order_and_the_others_stay() {
        let (mut hold, t0) = (Hold::default(), Instant::now());
        for (channel, tag) in [(7, 1), (8, 2), (7, 3), (9, 4), (7, 5)] {
            hold.hold(channel, &frame(tag, 60), tag.into(), t0).unwrap();
        }
        let taken = hold.take(7);
        assert_eq!(
            taken.iter().map(|h| h.frame[0]).collect::<Vec<_>>(),
            [1, 3, 5]
        );
        assert_eq!(
            taken.iter().map(|h| h.ingress).collect::<Vec<_>>(),
            [1, 3, 5],
            "with the face each came over"
        );
        assert_eq!(hold.size(), (2, 2 * (60 + FRAME_CHARGE)));
        assert!(hold.take(7).is_empty());
        assert_eq!(hold.take(9).len(), 1);
    }

    /// What was taken leaves its place in the order of arrival: the sweep passes over it, counts
    /// only what it dropped, and the order does not grow with what was held and taken.
    #[test]
    fn a_taken_frame_is_not_swept_and_the_order_of_arrival_stays_bounded() {
        let (mut hold, t0) = (Hold::default(), Instant::now());
        for round in 0..1_000u64 {
            hold.hold(7, &frame(1, 60), 1, t0).unwrap();
            assert_eq!(hold.take(7).len(), 1);
            assert!(hold.order.len() <= 66, "{round}: {}", hold.order.len());
        }
        hold.hold(8, &frame(1, 60), 1, t0).unwrap();
        assert_eq!(hold.sweep(t0 + FOR), 1, "only the one that was held");
        assert!(hold.order.is_empty() && hold.faces.is_empty());
    }

    #[test]
    fn a_held_frame_is_a_copy() {
        let (mut hold, t0) = (Hold::default(), Instant::now());
        let big = Bytes::from(vec![5u8; 4096]);
        hold.hold(1, &big[..60], 1, t0).unwrap();
        drop(big);
        let held = hold.take(1);
        assert_eq!(held[0].frame.len(), 60);
        assert_eq!(held[0].frame[0], 5);
    }
}
