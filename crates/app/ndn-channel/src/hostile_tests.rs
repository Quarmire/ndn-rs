//! A listener behind a member who holds the channel's key and relays the sender's frames: he drops,
//! replaces, inserts, repeats and withholds them as a random number says. The case knows what the
//! sender really sent and holds the reader's stream to it.

use std::collections::BTreeMap;

use bytes::Bytes;
use futures::{FutureExt, StreamExt};
use ndn_transport::{SideClass, SideKind};

use crate::api::{Got, Notice};
use crate::control::Control;
use crate::kit::*;
use crate::message::OutMessage;
use crate::rt::Instant;
use crate::rx::Delivery;
use crate::wire::{Bind, ChannelMode};

const HONEST: u64 = 7;
const HOLDER: u64 = 9;

/// A small generator, so that a seed says everything.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

fn path(id: u64) -> u8 {
    b'a' + id as u8 - 1
}

/// What a true message of `id` whose first frame is at `seq` says.
fn truth(seq: u64, id: u64) -> String {
    format!("T{seq}/{}.......", path(id) as char)
}

/// What the reader has: every message that stands, and the sequences taken back.
#[derive(Default)]
struct Reader {
    stands: BTreeMap<u64, (String, String)>,
    taken: Vec<(u64, u64)>,
    /// What a checkpoint proved while nothing false was read and not judged: for good.
    proven: Vec<u64>,
    ended: bool,
    log: Vec<String>,
}

impl Reader {
    fn read(&mut self, fx: &mut Fx, seed: u64) {
        while let Some(Some(next)) = fx.items.next().now_or_never() {
            self.log.push(format!("{next:?}"));
            match next {
                Ok(Got::Live(m)) => {
                    let taken = self.taken.iter().any(|(a, b)| (*a..=*b).contains(&m.seq));
                    assert!(
                        !taken,
                        "seed {seed}: {} was given after it was taken back\n{}",
                        m.seq,
                        self.log.join("\n")
                    );
                    let says = String::from_utf8_lossy(&m.bytes).into_owned();
                    self.stands.insert(m.seq, (m.path.to_string(), says));
                }
                Err(Notice::Retracted { from, to, .. }) => {
                    let proven = self.proven.iter().find(|seq| (from..=to).contains(*seq));
                    assert!(
                        proven.is_none(),
                        "seed {seed}: {proven:?} was proven and is taken back with {from}-{to}\n{}",
                        self.log.join("\n")
                    );
                    self.stands.retain(|seq, _| !(from..=to).contains(seq));
                    self.taken.push((from, to));
                }
                Ok(Got::Kept(kept)) => panic!("seed {seed}: {kept:?}"),
                Err(Notice::SenderEnded { .. }) => self.ended = true,
                Err(_) => {}
            }
        }
    }

    /// Every message that stands is one the sender sent, at its path.
    fn check(&self, seed: u64, mode: ChannelMode) {
        for (seq, (at, says)) in &self.stands {
            let id = (1..=4).find(|id| *at == format!("/{}", path(*id) as char));
            // A message in pieces is known by one of their sequences.
            let true_one = id.is_some_and(|id| {
                (seq.saturating_sub(2)..=seq + 2).any(|first| *says == truth(first, id))
            });
            assert!(
                true_one,
                "seed {seed}, {mode:?}: {says} stands at {at}@{seq}\n{}",
                self.log.join("\n")
            );
        }
    }
}

/// The sender: what it sends next, and what no checkpoint of it lists yet.
struct Alice {
    seq: u64,
    lo: u64,
    unlisted: Vec<Bytes>,
}

impl Alice {
    /// Her next frames, each with its class.
    fn next(&mut self, ch: &Forge, dice: &mut Dice) -> Vec<Bytes> {
        let id = 1 + dice.below(4);
        let name = letter(path(id));
        let class = match ch.mode {
            ChannelMode::Latest => SideClass::Datagram,
            _ => SideClass::Stream,
        };
        let seq = self.seq;
        let says = truth(seq, id);
        let frames = match dice.below(10) {
            0 => vec![ch.bind(seq, id, &name)],
            1 | 2 => vec![ch.data(class, seq, &[named(id, &name, says.as_bytes())])],
            3 => {
                let whole = says.as_bytes();
                let cut = |at: usize, to: usize, n: u64| {
                    let piece = OutMessage {
                        frag: Some((at as u64, whole.len() as u64)),
                        ..named(id, &name, &whole[at..to])
                    };
                    ch.data(SideClass::Stream, seq + n, &[piece])
                };
                vec![cut(0, 3, 0), cut(3, 6, 1), cut(6, whole.len(), 2)]
            }
            4 => {
                let second = truth(seq + 1, id);
                let both = [bare(id, says.as_bytes()), bare(id, second.as_bytes())];
                self.seq += 1;
                vec![ch.data(class, seq, &both)]
            }
            _ => vec![ch.data(class, seq, &[bare(id, says.as_bytes())])],
        };
        self.seq += frames.len() as u64;
        self.unlisted.extend(frames.iter().cloned());
        frames
    }

    fn checkpoint(&mut self, ch: &Forge) -> Bytes {
        let seq = self.seq;
        let listed: Vec<&Bytes> = self.unlisted.iter().collect();
        let frame = ch.checkpoint(seq, self.lo, seq, &listed);
        self.unlisted.clear();
        self.lo = seq;
        self.seq += 1;
        frame
    }
}

/// A frame of the relay's own at `seq`.
fn forged(ch: &Forge, dice: &mut Dice, seq: u64) -> Bytes {
    let (id, wrong) = (1 + dice.below(6), letter(path(1 + dice.below(4))));
    let class = match ch.mode {
        ChannelMode::Latest => SideClass::Datagram,
        _ => SideClass::Stream,
    };
    // Only a sender in `Window` replays: elsewhere such a frame ends the session at once.
    let replays = seq > 1 && ch.mode == ChannelMode::Window;
    let kinds = if replays { 9 } else { 7 };
    match dice.below(kinds) {
        0 | 1 => ch.data(class, seq, &[bare(id, b"false")]),
        2 => ch.data(class, seq, &[named(id, &wrong, b"false")]),
        3 | 4 => ch.bind(seq, id, &wrong),
        5 => ch.control(seq, Control::Unbind { id }),
        6 => {
            let piece = OutMessage {
                frag: Some((3, truth(seq, 1).len() as u64)),
                ..named(id, &wrong, b"***")
            };
            ch.data(SideClass::Stream, seq, &[piece])
        }
        _ => {
            let replays: Vec<_> = (0..1 + dice.below(3))
                .map(|_| OutMessage {
                    origin: Some(1 + dice.below(seq - 1)),
                    ..bare(id, b"false")
                })
                .collect();
            ch.data(class, seq, &replays)
        }
    }
}

async fn run(seed: u64, mode: ChannelMode) {
    let mut dice = Dice(seed);
    let mut fx = Fx::new(mode).await;
    let names = |ids: std::ops::RangeInclusive<u64>| {
        let name = |id| format!("/{}", path(id) as char).parse().unwrap();
        ids.map(|id| Bind { id, name: name(id) }).collect()
    };
    fx.ch.table = names(1..=2);
    fx.ch.join(&fx.world, 1).await.unwrap();
    fx.ch.table = names(1..=4);
    let mut alice = Alice {
        seq: 1,
        lo: 1,
        unlisted: Vec::new(),
    };
    let mut reader = Reader::default();
    let mut old_checkpoint: Option<(Bytes, u64)> = None;
    // The false frames no checkpoint reached.
    let mut open: Vec<u64> = Vec::new();
    let calm = 2 + dice.below(12);
    for _ in 0..150 {
        let mut frames = Vec::new();
        if dice.one_in(6) {
            let frame = alice.checkpoint(&fx.ch);
            if !dice.one_in(3) {
                frames.push((frame, HONEST));
            }
        } else {
            for frame in alice.next(&fx.ch, &mut dice) {
                let seq = crate::frame::Header::decode(&frame).unwrap().seq0;
                if !dice.one_in(calm) {
                    frames.push((frame, HONEST));
                } else if dice.one_in(2) {
                    frames.push((forged(&fx.ch, &mut dice, seq), HOLDER));
                }
            }
        }
        if dice.one_in(calm) {
            let ahead = match dice.below(4) {
                0 => 0,
                1 => 60,
                2 => 5_000,
                _ => 5,
            };
            let seq = alice.seq.saturating_sub(3).max(1) + dice.below(ahead + 3);
            frames.push((forged(&fx.ch, &mut dice, seq), HOLDER));
        }
        if let Some((again, at)) = &old_checkpoint
            && dice.one_in(20)
        {
            // The sender's own, sealed again somewhere else.
            let opened = crate::frame::open(&fx.ch.cipher(), again.clone(), 1 << 20).unwrap();
            let plain = opened.plaintext().to_vec();
            let class = SideClass::Stream;
            let seq = at + dice.below(10_000);
            let frame = fx.ch.sealed(SideKind::Checkpoint, class, seq, &plain);
            frames.push((frame, HOLDER));
        }
        if dice.one_in(calm) && frames.len() > 1 {
            frames.swap(0, 1);
        }
        for (frame, face) in frames {
            let of = crate::frame::Header::decode(&frame).unwrap();
            if of.kind == SideKind::Checkpoint && face == HONEST {
                old_checkpoint = Some((frame.clone(), of.seq0));
            }
            let verified = || fx.world.hub.stats.rx.checkpoints_verified.get();
            let before = verified();
            let done = fx.deliver_from(&frame, face).await;
            let proves = face == HONEST && verified() > before;
            reader.read(&mut fx, seed);
            if face == HOLDER && of.kind != SideKind::Checkpoint {
                open.push(of.seq0);
            }
            if proves {
                if open.is_empty() {
                    let below = reader.stands.keys().filter(|seq| **seq < of.seq0);
                    reader.proven.extend(below);
                }
                open.retain(|seq| *seq >= of.seq0);
            }
            if matches!(done, Delivery::Ended(_)) {
                break;
            }
        }
        if reader.ended {
            break;
        }
        for ask in fx.world.hub.take_asks() {
            let _ = ask;
            if dice.one_in(2) {
                fx.ch.join(&fx.world, alice.seq).await.unwrap();
                reader.read(&mut fx, seed);
            }
        }
        after([0, 1, 5, 20, 60][dice.below(5) as usize]).await;
    }
    // Nothing more is proven: what no checkpoint reached is taken back at 3 s.
    after(3_000).await;
    let hub = &fx.world.hub;
    hub.rx.look(&hub.rx_node(), Instant::now());
    reader.read(&mut fx, seed);
    reader.check(seed, mode);
}

/// At the end no false message stands, no true one stands at a wrong path, and nothing was given
/// after it was taken back. (The sender gives an id one name for good: it gives a second one only to
/// an id that was idle for a minute, in a channel of thousands.)
#[tokio::test(start_paused = true)]
async fn whatever_a_relay_does_only_the_senders_messages_stand_at_their_paths() {
    for seed in 0..60 {
        let mode = [
            ChannelMode::Latest,
            ChannelMode::Reliable,
            ChannelMode::Window,
        ][seed as usize % 3];
        run(seed, mode).await;
    }
}
