//! What somebody who holds a channel's key can make: frames and checkpoints that open, and a session
//! in another device's name. For tests that play such a member (feature `test-kit`); no product turns
//! it on.

use bytes::Bytes;
use ndn_packet::{Interest, Name};
use ndn_policy::PolicyId;
use ndn_transport::{SideClass, SideKind};

use crate::api::{Channels, Mode};
use crate::checkpoint::{self, CheckpointKey};
use crate::frame::{Header, seal};
use crate::key::{ChannelKey, FrameKey};
use crate::limits::{MESSAGE_DEFAULT, STREAM_FRAME_DEFAULT};
use crate::message::{MessageWriter, OutMessage};
use crate::names;
use crate::ring::frame_hash;
use crate::rt::Instant;
use crate::sessions::KeyFor;
use crate::table::name_octets;
use crate::wire::{SessionRecord, carrier, channel_id};

/// The name id the forged messages bind their path under: a sender counts its own from 1.
const NAME_ID: u64 = 4_000;

/// The key of a channel this process listens to, as one who means harm uses it.
pub struct Holder {
    /// The channel's id.
    pub channel: u64,
    /// Who sends on it.
    pub sender: Name,
    policy: PolicyId,
    mode: Mode,
    key: FrameKey,
    epoch: u32,
    aead: crate::aead::Aead,
}

impl Channels {
    /// The channel in `mode` that `device` sends on in `p`, if this process holds a session of it.
    pub fn holder(&self, p: &PolicyId, device: &Name, mode: Mode) -> Option<Holder> {
        let all = self.hub.sessions.all();
        let session = all.iter().find(|s| {
            s.policy() == p && s.mode() == mode.channel() && s.signer().device == *device
        })?;
        let epoch = session.key_epoch();
        let KeyFor::Held { key, .. } =
            session.key_for(epoch as u8, SideClass::Datagram, Instant::now())
        else {
            return None;
        };
        Some(Holder {
            channel: session.id(),
            sender: session.sender().clone(),
            policy: p.clone(),
            mode,
            key,
            epoch,
            aead: session.terms().aead,
        })
    }
}

impl Holder {
    /// The message `bytes` at `path` as the frame at `seq`.
    pub fn message(&self, seq: u64, path: &Name, bytes: &[u8]) -> Bytes {
        let class = match self.mode {
            Mode::Latest => SideClass::Datagram,
            _ => SideClass::Stream,
        };
        let mut w = MessageWriter::new(
            class,
            self.channel,
            self.epoch as u8,
            seq,
            STREAM_FRAME_DEFAULT,
            256,
            MESSAGE_DEFAULT,
        )
        .expect("a frame of one message");
        let name = name_octets(path);
        let message = OutMessage {
            name_id: NAME_ID,
            name: Some(&name),
            origin: None,
            frag: None,
            payload: bytes,
        };
        w.push(&message).expect("it fits");
        w.seal(&self.cipher()).expect("it is sealed")
    }

    /// A checkpoint at `seq` that covers `lo` to `hi`, not included, and lists `frames`. The key it
    /// is signed with is not the channel's: nobody but the sender has that.
    pub fn checkpoint(&self, seq: u64, lo: u64, hi: u64, frames: &[Bytes]) -> Bytes {
        let listed: Vec<_> = (frames.iter())
            .filter_map(|f| Some((Header::decode(f).ok()?.seq0, frame_hash(f))))
            .collect();
        let key = CheckpointKey::random();
        let record = checkpoint::sign(&key, self.channel, self.epoch, lo, hi, &listed)
            .expect("few frames are listed");
        let kind = SideKind::Checkpoint;
        let header = Header::new(
            SideClass::Stream,
            kind,
            self.channel,
            self.epoch as u8,
            seq,
            0,
        )
        .expect("a checkpoint's header");
        seal(&self.cipher(), &header, &record).expect("it is sealed")
    }

    /// The content of an answer to `ask` in the sender's name, with a key of the forger's own.
    pub fn session(&self, _ask: &Interest) -> Bytes {
        let (key, ckpt) = (ChannelKey::random(), CheckpointKey::random().public());
        let policy = names::collection(&self.policy);
        let mode = self.mode.channel();
        let record = SessionRecord {
            id: channel_id(&self.sender, &policy, mode, &ckpt),
            sender: self.sender.clone(),
            policy,
            mode,
            key_epoch: 0,
            key_id: key.id(),
            // As long as a wrapped key is.
            wrap: vec![7; 92].into(),
            aead: self.aead,
            ckpt_key: ckpt,
            carriers: vec![carrier::DATAGRAM, carrier::STREAM],
            table: Vec::new(),
            ckpt_ms: 20,
            window: None,
            lifetime: 3_600,
            frame_max: 1_200,
            seq: 1,
            certs: Vec::new(),
        };
        record.encode().expect("a small record")
    }

    fn cipher(&self) -> crate::aead::FrameCipher {
        crate::aead::FrameCipher::new(&self.key, self.aead)
    }
}

/// The channel `frame` is of and the first sequence it takes, if it is a channel frame.
pub fn read_header(frame: &Bytes) -> Option<(u64, u64)> {
    let header = Header::decode(frame).ok()?;
    Some((header.channel, header.seq0))
}
