//! The checkpoint record (docs/specs/channel.md, Checkpoints): what a sender signs about the frames
//! it sent, and what a receiver reads back.
//!
//! A `CHECKPOINT` frame is sealed under the channel key (stream class, kind `0x31`, `count` 0, one
//! sequence) and its plaintext is
//!
//! ```text
//! lo (varint) | hi (varint)             the sequences it covers: [lo, hi)
//! n (varint)                            the frames in the list, at most 4,096
//! n x ( seq0 delta (varint) | h (16) )  the frames sent with lo <= seq0 < hi, in order of seq0
//! signature (64)                        Ed25519 by the device key the session Data was signed with
//! ```
//!
//! then any padding of the form the frame layer defines (a short frame is padded inside the
//! plaintext). The first `seq0 delta` counts from `lo`, each later one from the entry before it,
//! so the entries rise (a delta of 0 would list a `seq0` twice, which no sender does and a
//! receiver accepts only as one frame's second hash). `h` is the first 16 octets of
//! [`frame_hash`](super::ring::frame_hash) of the frame's octets as they went on the wire: header,
//! ciphertext and tag.
//!
//! The signature is over `"ndn-channel/checkpoint/1" || channel id (8, big-endian) || key epoch
//! (4, big-endian: the whole epoch, the header carries only its low octet) || lo (8) || hi (8) ||
//! n (8) || SHA-256(entries)`, each of `lo`, `hi` and `n` as 8 octets big-endian, and `entries`
//! the octets of the list exactly as written (every varint is minimal: the reader refuses a
//! longer form, so the digest a receiver computes is the one the sender signed). The channel id
//! and the key epoch bind a checkpoint to its channel and its key, so a replay of a checkpoint
//! into another channel, or into the same channel under another epoch, fails to verify (and fails
//! to open, since the frame key differs).
//!
//! The range is **what the sender can vouch is complete**: a frame with `lo <= seq0 < hi` that a
//! receiver accepted and the list lacks (or lists with another hash) was not sent by the sender.
//! A frame the sender sent after the checkpoint was built has `seq0 >= hi` (the sender's `hi` is
//! below the first sequence still waiting to be sent), so a receiver that holds it has nothing to
//! say yet. If the sender's ring forgot a frame (over 4,096 frames or 4 MiB between two
//! checkpoints) `lo` is raised past it, so a forgotten frame is never a mismatch.

use bytes::{BufMut, Bytes, BytesMut};
use ndn_security::{Ed25519PublicKey, Signer, VerifyOutcome};
use sha2::{Digest, Sha256};

use super::message::{MessageError, check_padding};
use super::ring::{HASH_LEN, RING_FRAMES};
use super::varint;

/// The domain label of a checkpoint's signature.
pub(crate) const LABEL: &[u8] = b"ndn-channel/checkpoint/1";

/// Octets of the signature.
pub(crate) const SIG_LEN: usize = 64;

/// The most frames one checkpoint lists: what the sender's ring holds.
pub(crate) const MAX_ENTRIES: usize = RING_FRAMES;

/// Why a checkpoint is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CheckpointError {
    /// The record ends inside a field.
    #[error("the checkpoint ends inside its {what}: drop the frame")]
    Truncated { what: &'static str },
    /// A varint longer than its value needs: the digest of the list would not be canonical.
    #[error("the checkpoint's {what} is not in its shortest form: drop the frame")]
    NotMinimal { what: &'static str },
    /// `hi` below `lo`.
    #[error("the checkpoint covers [{lo}, {hi}), which ends before it begins: drop the frame")]
    Range { lo: u64, hi: u64 },
    /// More frames than a sender's ring holds.
    #[error("the checkpoint lists {n} frames, over the {MAX_ENTRIES} a ring holds: drop the frame")]
    TooMany { n: u64 },
    /// A listed `seq0` outside `[lo, hi)`.
    #[error(
        "the checkpoint lists a frame at {seq0}, outside its range [{lo}, {hi}): drop the frame"
    )]
    Outside { seq0: u64, lo: u64, hi: u64 },
    /// What follows the record is not padding.
    #[error(transparent)]
    Padding(#[from] MessageError),
    /// A value no varint holds, or a signer that did not sign.
    #[error("the checkpoint cannot be written: {why}")]
    Unwritable { why: &'static str },
}

/// A decoded checkpoint: the range, the list and the signature, with the digest the signature
/// covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    /// First sequence covered.
    pub(crate) lo: u64,
    /// One past the last sequence covered.
    pub(crate) hi: u64,
    /// `(seq0, hash)` of the frames listed, rising in `seq0`.
    pub(crate) entries: Vec<(u64, [u8; HASH_LEN])>,
    /// The signature.
    pub(crate) signature: [u8; SIG_LEN],
    /// SHA-256 of the list's octets as read.
    digest: [u8; 32],
}

/// The octets the signature covers.
pub(crate) fn signed_message(
    channel: u64,
    epoch: u32,
    lo: u64,
    hi: u64,
    n: u64,
    digest: &[u8; 32],
) -> [u8; MESSAGE_LEN] {
    let mut out = [0u8; MESSAGE_LEN];
    let mut at = 0;
    let mut put = |bytes: &[u8]| {
        out[at..at + bytes.len()].copy_from_slice(bytes);
        at += bytes.len();
    };
    put(LABEL);
    put(&channel.to_be_bytes());
    put(&epoch.to_be_bytes());
    put(&lo.to_be_bytes());
    put(&hi.to_be_bytes());
    put(&n.to_be_bytes());
    put(digest);
    out
}

/// The octets of a checkpoint's signed message: the label, the channel id, the key epoch, `lo`,
/// `hi`, `n` and the list's digest (channel.md 15.2).
pub(crate) const MESSAGE_LEN: usize = LABEL.len() + 8 + 4 + 8 + 8 + 8 + 32;

/// What a signed message says, read back: the one parser of the 92 octets, which a holder uses
/// to judge a request to sign one for an app (`H_MESSAGE`) before anything is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(feature = "attach"), allow(dead_code))]
pub(crate) struct Message {
    /// The channel id.
    pub(crate) channel: u64,
    /// The whole key epoch.
    pub(crate) epoch: u32,
    /// First sequence covered.
    pub(crate) lo: u64,
    /// One past the last sequence covered.
    pub(crate) hi: u64,
    /// The frames listed.
    pub(crate) n: u64,
    /// SHA-256 of the list's octets.
    pub(crate) digest: [u8; 32],
}

/// Why octets are not a checkpoint's signed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[cfg_attr(not(feature = "attach"), allow(dead_code))]
pub(crate) enum MessageForm {
    /// Not 92 octets.
    #[error(
        "a checkpoint's message is {MESSAGE_LEN} octets and this one is {have}: build it with the checkpoint code"
    )]
    Length { have: usize },
    /// The label is not `ndn-channel/checkpoint/1`.
    #[error(
        "a checkpoint's message begins with the label ndn-channel/checkpoint/1 and this one does not: it is not a checkpoint"
    )]
    Label,
}

#[cfg_attr(not(feature = "attach"), allow(dead_code))]
impl Message {
    /// Read `octets` as the message [`signed_message`] writes.
    pub(crate) fn parse(octets: &[u8]) -> Result<Message, MessageForm> {
        if octets.len() != MESSAGE_LEN {
            return Err(MessageForm::Length { have: octets.len() });
        }
        let (label, rest) = octets.split_at(LABEL.len());
        if label != LABEL {
            return Err(MessageForm::Label);
        }
        let u64_at = |at: usize| u64::from_be_bytes(rest[at..at + 8].try_into().expect("8 octets"));
        Ok(Message {
            channel: u64_at(0),
            epoch: u32::from_be_bytes(rest[8..12].try_into().expect("4 octets")),
            lo: u64_at(12),
            hi: u64_at(20),
            n: u64_at(28),
            digest: rest[36..68].try_into().expect("32 octets"),
        })
    }
}

/// The list's octets: each `seq0` as a delta from the one before (the first from `lo`), then its
/// hash. `entries` rise (a repeated `seq0` is a delta of 0).
fn entries_octets(lo: u64, entries: &[(u64, [u8; HASH_LEN])]) -> Result<BytesMut, CheckpointError> {
    let mut out = BytesMut::with_capacity(entries.len() * (HASH_LEN + 2));
    let mut previous = lo;
    for (seq0, hash) in entries {
        let delta = seq0
            .checked_sub(previous)
            .ok_or(CheckpointError::Unwritable {
                why: "the list does not rise",
            })?;
        varint::write(&mut out, delta).map_err(|_| CheckpointError::Unwritable {
            why: "a sequence no varint holds",
        })?;
        out.put_slice(hash);
        previous = *seq0;
    }
    Ok(out)
}

/// Writes and signs the checkpoint of `entries` over `[lo, hi)` for `channel` at `epoch`: the
/// plaintext to seal (no padding: sealing pads a short frame). `signer` must sign synchronously
/// with Ed25519.
pub(crate) fn sign(
    signer: &dyn Signer,
    channel: u64,
    epoch: u32,
    lo: u64,
    hi: u64,
    entries: &[(u64, [u8; HASH_LEN])],
) -> Result<Bytes, CheckpointError> {
    sign_with(
        |message| sign_message(signer, message),
        channel,
        epoch,
        lo,
        hi,
        entries,
    )
}

/// The device key's signature of `message`, the one path every checkpoint signature takes, a
/// sender's own (through [`sign`]) and a holder's for an attached app's channel
/// (`NodeInner::chan_sign_message`): `None` when the key did not sign (it is not Ed25519).
pub(crate) fn sign_message(signer: &dyn Signer, message: &[u8]) -> Option<[u8; SIG_LEN]> {
    signer
        .sign_sync(message)
        .ok()
        .and_then(|sig| <[u8; SIG_LEN]>::try_from(&sig[..]).ok())
}

/// SHA-256 of the list's octets exactly as a checkpoint writes them: the digest the signed message
/// carries (the hash of nothing for an empty list). `entries` rise in `seq0`.
#[cfg_attr(not(feature = "attach"), allow(dead_code))]
pub(crate) fn list_digest(
    lo: u64,
    entries: &[(u64, [u8; HASH_LEN])],
) -> Result<[u8; 32], CheckpointError> {
    Ok(Sha256::digest(&entries_octets(lo, entries)?).into())
}

/// A checkpoint written up to its signature: the range, the list's octets and the 92-octet message
/// the signature is over.
struct Draft {
    lo: u64,
    hi: u64,
    n: u64,
    list: BytesMut,
    message: [u8; MESSAGE_LEN],
}

impl Draft {
    /// The checks every checkpoint passes before anything is signed, the list and the message.
    fn new(
        channel: u64,
        epoch: u32,
        lo: u64,
        hi: u64,
        entries: &[(u64, [u8; HASH_LEN])],
    ) -> Result<Draft, CheckpointError> {
        if hi < lo {
            return Err(CheckpointError::Range { lo, hi });
        }
        if entries.len() > MAX_ENTRIES {
            return Err(CheckpointError::TooMany {
                n: entries.len() as u64,
            });
        }
        if let Some((seq0, _)) = entries.iter().find(|(s, _)| *s < lo || *s >= hi) {
            return Err(CheckpointError::Outside {
                seq0: *seq0,
                lo,
                hi,
            });
        }
        let list = entries_octets(lo, entries)?;
        let digest: [u8; 32] = Sha256::digest(&list).into();
        let n = entries.len() as u64;
        Ok(Draft {
            lo,
            hi,
            n,
            list,
            message: signed_message(channel, epoch, lo, hi, n, &digest),
        })
    }

    /// The record's plaintext with `signature` (`None`: the key did not sign).
    fn finish(self, signature: Option<[u8; SIG_LEN]>) -> Result<Bytes, CheckpointError> {
        let signature = signature.ok_or(CheckpointError::Unwritable {
            why: "the device key did not sign",
        })?;
        let mut out = BytesMut::with_capacity(self.list.len() + SIG_LEN + 24);
        let overflow = |_| CheckpointError::Unwritable {
            why: "a sequence no varint holds",
        };
        varint::write(&mut out, self.lo).map_err(overflow)?;
        varint::write(&mut out, self.hi).map_err(overflow)?;
        varint::write(&mut out, self.n).map_err(overflow)?;
        out.put_slice(&self.list);
        out.put_slice(&signature);
        Ok(out.freeze())
    }
}

/// [`sign`] with the signature made by `sign_message` (`None`: it did not sign).
pub(crate) fn sign_with(
    sign_message: impl FnOnce(&[u8]) -> Option<[u8; SIG_LEN]>,
    channel: u64,
    epoch: u32,
    lo: u64,
    hi: u64,
    entries: &[(u64, [u8; HASH_LEN])],
) -> Result<Bytes, CheckpointError> {
    let draft = Draft::new(channel, epoch, lo, hi, entries)?;
    let signature = sign_message(&draft.message);
    draft.finish(signature)
}

/// [`sign_with`] where the signature is **awaited**: the signer is another process's (the holder
/// signs for an attached app's channel, SHAPES-RING §6.3) and answers later. Everything but the
/// wait is `sign_with`'s: the same checks first (a range that is refused is never asked
/// about), the same octets for the same signature. `sign_message` is given the 92 octets of the
/// message and answers `None` when no signature came.
pub(crate) async fn sign_with_async<F, Fut>(
    sign_message: F,
    channel: u64,
    epoch: u32,
    lo: u64,
    hi: u64,
    entries: &[(u64, [u8; HASH_LEN])],
) -> Result<Bytes, CheckpointError>
where
    F: FnOnce([u8; MESSAGE_LEN]) -> Fut,
    Fut: Future<Output = Option<[u8; SIG_LEN]>>,
{
    let draft = Draft::new(channel, epoch, lo, hi, entries)?;
    let signature = sign_message(draft.message).await;
    draft.finish(signature)
}

impl Record {
    /// Reads one checkpoint from an opened `CHECKPOINT` frame's plaintext, then requires nothing
    /// but padding to its end. Nothing is verified: see [`Record::verify`].
    pub(crate) fn decode(plaintext: &[u8]) -> Result<Record, CheckpointError> {
        let mut at = 0usize;
        let read = |what: &'static str, at: &mut usize| -> Result<u64, CheckpointError> {
            let (value, n) =
                varint::read(&plaintext[*at..]).ok_or(CheckpointError::Truncated { what })?;
            if varint::len(value) != Some(n) {
                return Err(CheckpointError::NotMinimal { what });
            }
            *at += n;
            Ok(value)
        };
        let lo = read("first sequence", &mut at)?;
        let hi = read("last sequence", &mut at)?;
        if hi < lo {
            return Err(CheckpointError::Range { lo, hi });
        }
        let n = read("frame count", &mut at)?;
        if n > MAX_ENTRIES as u64 {
            return Err(CheckpointError::TooMany { n });
        }
        let list_start = at;
        let mut entries = Vec::with_capacity(n as usize);
        let mut previous = lo;
        for _ in 0..n {
            let delta = read("sequence delta", &mut at)?;
            let seq0 = previous.checked_add(delta).filter(|s| *s < hi).ok_or(
                CheckpointError::Outside {
                    seq0: previous.saturating_add(delta),
                    lo,
                    hi,
                },
            )?;
            let hash: [u8; HASH_LEN] = plaintext
                .get(at..at + HASH_LEN)
                .and_then(|h| h.try_into().ok())
                .ok_or(CheckpointError::Truncated { what: "hash" })?;
            at += HASH_LEN;
            entries.push((seq0, hash));
            previous = seq0;
        }
        let digest: [u8; 32] = Sha256::digest(&plaintext[list_start..at]).into();
        let signature: [u8; SIG_LEN] = plaintext
            .get(at..at + SIG_LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or(CheckpointError::Truncated { what: "signature" })?;
        at += SIG_LEN;
        check_padding(&plaintext[at..])?;
        Ok(Record {
            lo,
            hi,
            entries,
            signature,
            digest,
        })
    }

    /// Whether the signature verifies under `public_key` (an Ed25519 key, decoded once by the
    /// caller) for the channel `channel` at the full key epoch `epoch`.
    pub(crate) fn verify(&self, channel: u64, epoch: u32, public_key: &Ed25519PublicKey) -> bool {
        let message = signed_message(
            channel,
            epoch,
            self.lo,
            self.hi,
            self.entries.len() as u64,
            &self.digest,
        );
        matches!(
            public_key.verify(&message, &self.signature),
            VerifyOutcome::Valid
        )
    }

    /// The hashes listed at `seq0` (one for any honest sender).
    pub(crate) fn listed(&self, seq0: u64) -> impl Iterator<Item = &[u8; HASH_LEN]> + '_ {
        let start = self.entries.partition_point(|(s, _)| *s < seq0);
        self.entries[start..]
            .iter()
            .take_while(move |(s, _)| *s == seq0)
            .map(|(_, h)| h)
    }
}

#[cfg(test)]
#[path = "checkpoint_tests.rs"]
mod tests;
