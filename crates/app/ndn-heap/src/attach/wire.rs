//! The codec of the attach records (`SHAPES-ATTACH.md` §7, with §11 applied): every record that
//! crosses an [`AttachLink`](super::link::AttachLink), as a Rust type, with the limits that bound
//! it before anything is allocated.
//!
//! **Numbers.** The block `0x0700-0x07FF` is heap.md's. R6's (the attached `Heap`) records are
//! `0x0781-0x07C5` (and `PUT_MANY`, `KEPT_ENTRY`, `EARLIER`, `FORGET`, `FORGOTTEN` at `0x075B`,
//! `0x075D`, `0x075F`, `0x0761`, `0x0763`, in R9's block: R6's had no odd number left) and
//! its fields `0x07C7-0x07FF`; R9's (delegated channels) records are `0x0701-0x071F` and
//! `READ_CLOSE` `0x0755`, its fields `0x0721-0x0753`. The person's verbs are
//! ndn-agent's, `0x0800-0x083F`. Odd is critical, even skippable. Of the numbers the design left
//! unused, `0x0791`, `0x07AF`, `0x07B1`, `0x07B3` (the dropped `REMOVE`, `MEMBERS`,
//! `MEMBERS_ARE`, `LET_GO`) and `0x07D1` (`A_INSTANCE`, gone with the idempotence record of §11
//! item 4) stay free: they decode as unknown critical and are never to be reused.
//!
//! **Shapes.** A record is one TLV of a record type whose fields are TLVs. A parameter that
//! belongs to one record lives in its `A_BODY`, whose inner types are one octet (`0x81-0xFC`,
//! odd critical, even skippable) and local to that record; a group (`A_GRANT`, `A_HOLDER`,
//! `A_ITEM`, `A_ANSWER`, `A_DETAIL`) has local inner types too, except where it names a global
//! one. A name-valued field holds the *components* of the name (as heap.md's `PATH`); an
//! `A_ENTRY` holds an `ENTRY_REF`'s value (`Name`, `SEQ`, `DIGEST`, heap.md §3.3); a number is a
//! NonNegativeInteger of 1, 2, 4 or 8 octets (the shortest when written); a **flag** is a field
//! with no value, true when present; text is UTF-8.
//!
//! **Canonical form.** A field the writer leaves out means its default: a flag false, a list
//! empty, `heads` the winner, `rollbacks` 0. A reader accepts a default written out.
//!
//! **Rules** (each tested):
//! * A record is at most [`RECORD_MAX`] octets, `A_VALUE` at most
//!   [`INLINE_MAX`] (a larger value is a blob, named by `A_BLOB`), `A_PATH` at most [`PATH_MAX`]
//!   octets; every length is checked **before** the octets are copied, allocated or mapped.
//! * Groups nest at most [`NESTING_MAX`] deep.
//! * A field the record's schema does not list is malformed if it is odd, even when its number is
//!   registered (a field of another record); an unregistered odd number is
//!   [`WireError::UnknownCritical`]. An even one is skipped.
//! * `H_REQ` 0 means a notice: only a notice record may carry it (`SPACE_STATE`); a request or
//!   an answer with it is malformed.
//! * `A_NOTICE` 6, "the holder changed", never travels: the attached side makes it.
//! * A record names at most one blob; [`open`] pairs a record with the blob the link returned.
//!
//! **R9's records** (`0x0701-0x071F`, `READ_CLOSE` `0x0755`) are decoded here as typed records
//! ([`ChanOpen`], [`CkptSign`], [`ReadOpened`], ...; `SHAPES-RING.md` §7 with `SHAPES-ATTACH.md`
//! §7.2 and §11 applied), and their fields are `0x0721-0x0757`. What this layer fixed where the
//! documents were silent is listed in `docs/specs/heap.md` and in each type's docs. A request
//! or an answer carries `H_REQ` (the requester's, never 0: one namespace per connection and
//! direction, for R6 and R9); a **notice** (`RECEIVER_ADDED`, `REKEY`, `CHAN_CLOSE`, `CHAN_END`,
//! `READ_REKEY`, `EVIDENCE`) leaves it out, or writes 0. `K` and the ring secrets cross the link
//! in the clear of the record: they are [`Secret`]s, which no `Debug` prints.

use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use ndn_foundation_types::Name;
use ndn_tlv::TlvReader;
use ndn_tlv::TlvWriter;
use ndn_tlv::writer::tlv_size;
use zeroize::Zeroize;

use super::auth::{AppGrant, InviteRole, KnownBy, OfferRequest, Right};
use super::error_map::{CkptReason, EndReason};
use super::link::{Blob, PAYLOAD_MAX, RECORD_MAX, Received};
use crate::chan::aead::Aead;
use crate::chan::evidence::ChannelEvidence;
use crate::chan::verbs::{Modes, Trust};
use crate::chan::wire::{self as chan_wire, Bind, ChannelMode, RingOwner, Window};
use crate::error::NextStep;
use crate::space::FORGET_MAX;
use crate::wire::EpochId;
use crate::{
    ANSWER_MAX_CHANNEL, AppRefusal, Ask, DEADLINE_MAX, EntryId, Heads, Members, MembersChange,
    ProvenAnswer, PutOne, QUERY_MAX, QueryId, QueryPath, REFUSAL_TEXT_MAX, Readers,
    Reply as AppReply, TARGETS_MAX, Targets, Timestamp, VerifiedAnswer, Via,
};

// -- The registry ------------------------------------------------------------------------------

/// Record `HELLO` (A to H): the app's first record.
pub const HELLO: u64 = 0x0781;
/// Record `WELCOME` (H to A).
pub const WELCOME: u64 = 0x0783;
/// Record `REFUSED` (H to A): answers any request that fails.
pub const REFUSED: u64 = 0x0785;
/// Record `DONE` (H to A): success, and the end of a stream the holder ends.
pub const DONE: u64 = 0x0787;
/// Record `GRANT_CHANGED` (H to A, notice).
pub const GRANT_CHANGED: u64 = 0x0789;
/// Record `HOLDER_LEAVING` (H to A, notice): reattach at once.
pub const HOLDER_LEAVING: u64 = 0x078B;
/// Record `BYE` (A to H).
pub const BYE: u64 = 0x078D;
/// Record `PUT` (A to H).
pub const PUT: u64 = 0x078F;
/// Record `PUT_MANY` (A to H): R6's kind, numbered in R9's block (`0x075B`), since R6's block
/// has no odd record number left.
pub const PUT_MANY: u64 = 0x075B;
/// Record `KEPT_ENTRY` (A to H): `kept_entry`, a read of history; R6's kind, in R9's block as
/// `PUT_MANY`. Answered `KEPT_IS` with one item.
pub const KEPT_ENTRY: u64 = 0x075D;
/// Record `EARLIER` (A to H): `earlier`, one step back in a path's history; R6's kind, in R9's
/// block as `PUT_MANY`. Answered `DONE` whose body lists the refs.
pub const EARLIER: u64 = 0x075F;
/// Record `FORGET` (A to H): `forget`, the pieces of superseded values dropped at the holder;
/// R6's kind, in R9's block as `PUT_MANY`. Answered `FORGOTTEN`.
pub const FORGET: u64 = 0x0761;
/// Record `FORGOTTEN` (H to A): what a `FORGET` dropped; numbered as `FORGET`.
pub const FORGOTTEN: u64 = 0x0763;
/// Record `KEPT` (A to H).
pub const KEPT: u64 = 0x0793;
/// Record `KEPT_IS` (H to A).
pub const KEPT_IS: u64 = 0x0795;
/// Record `WATCH` (A to H): opens a stream.
pub const WATCH: u64 = 0x0797;
/// Record `ITEM` (H to A, stream).
pub const ITEM: u64 = 0x0799;
/// Record `NOTICE` (H to A, stream).
pub const NOTICE: u64 = 0x079B;
/// Record `UNWATCH` (A to H).
pub const UNWATCH: u64 = 0x079D;
/// Record `SERVE` (A to H).
pub const SERVE: u64 = 0x079F;
/// Record `QUESTION` (H to A, stream).
pub const QUESTION: u64 = 0x07A1;
/// Record `REPLY` (A to H).
pub const REPLY: u64 = 0x07A3;
/// Record `CREATE` (A to H).
pub const CREATE: u64 = 0x07A5;
/// Record `SPACE_IS` (H to A).
pub const SPACE_IS: u64 = 0x07A7;
/// Record `INVITE` (A to H).
pub const INVITE: u64 = 0x07A9;
/// Record `CODE_IS` (H to A).
pub const CODE_IS: u64 = 0x07AB;
/// Record `JOIN` (A to H).
pub const JOIN: u64 = 0x07AD;
/// Record `SPACES` (A to H).
pub const SPACES: u64 = 0x07B5;
/// Record `SPACES_ARE` (H to A).
pub const SPACES_ARE: u64 = 0x07B7;
/// Record `OPEN` (A to H).
pub const OPEN: u64 = 0x07B9;
/// Record `SPACE_STATE` (H to A, notice).
pub const SPACE_STATE: u64 = 0x07BB;
/// Record `CHANGE` (A to H).
pub const CHANGE: u64 = 0x07BD;
/// Record `RELEASE` (A to H).
pub const RELEASE: u64 = 0x07BF;
/// Record `UNSERVE` (A to H).
pub const UNSERVE: u64 = 0x07C1;
/// Record `VERIFY` (A to H).
pub const VERIFY: u64 = 0x07C3;
/// Record `VERIFIED` (H to A).
pub const VERIFIED: u64 = 0x07C5;

/// Field `A_APP`: the name the app claims, 1 to 64 octets of UTF-8.
pub const A_APP: u64 = 0x07C7;
/// Field `A_VERSION`: the version of this protocol, 1.
pub const A_VERSION: u64 = 0x07C9;
/// Field `A_PERSON`: a name.
pub const A_PERSON: u64 = 0x07CB;
/// Field `A_DEVICE`: a name.
pub const A_DEVICE: u64 = 0x07CD;
/// Field `A_HOLDER`: a group (kind, pid, grace).
pub const A_HOLDER: u64 = 0x07CF;
/// Field `A_GRANT`: a group, the app's grant.
pub const A_GRANT: u64 = 0x07D3;
/// Field `A_BODY`: the record's own parameters, local inner types.
pub const A_BODY: u64 = 0x07D5;
/// Field `A_DETAIL`: a group of the typed fields of an error or a notice.
pub const A_DETAIL: u64 = 0x07D7;
/// Field `A_MORE`: a flag, more records of this reply follow under the same `H_REQ`.
pub const A_MORE: u64 = 0x07D9;
/// Field `A_NEXT`: a `NextStep` by position, 0 to 6.
pub const A_NEXT: u64 = 0x07DB;
/// Field `A_ENTRY`: an `EntryId`, as heap.md §3.3 encodes an `ENTRY_REF`.
pub const A_ENTRY: u64 = 0x07DD;
/// Field `A_PATH`: a name relative to the space, at most [`PATH_MAX`] octets.
pub const A_PATH: u64 = 0x07DF;
/// Field `A_VALUE`: octets, at most [`INLINE_MAX`] (at most the field's own bound where lower).
pub const A_VALUE: u64 = 0x07E1;
/// Field `A_BLOB`: the length of the blob that came with the record, a number.
pub const A_BLOB: u64 = 0x07E3;
/// Field `A_ITEM`: a group, a kept value.
pub const A_ITEM: u64 = 0x07E5;
/// Field `A_BY`: a name, the writer's person.
pub const A_BY: u64 = 0x07E7;
/// Field `A_WRITER`: a name, a device.
pub const A_WRITER: u64 = 0x07E9;
/// Field `A_ANSWER`: a group, the answer of a query.
pub const A_ANSWER: u64 = 0x07EB;
/// Field `A_NOTICE`: which notice, 1 to 10 (6 is local only).
pub const A_NOTICE: u64 = 0x07ED;
/// Field `A_QUERY`: the holder's ticket of a question, a number.
pub const A_QUERY: u64 = 0x07EF;
/// Field `A_SHARING`: 1 private, 2 shared, 3 public.
pub const A_SHARING: u64 = 0x07F1;
/// Field `A_INVITE_CODE`: an invitation code, at most 1,024 octets of UTF-8.
pub const A_INVITE_CODE: u64 = 0x07F3;

/// Shared field `H_REQ` (R9's number): the requester's id of a request, a number; 0 is a notice.
pub const H_REQ: u64 = 0x0721;
/// Shared field `H_ID` (R9's number): the id of a channel, 8 octets, big-endian.
pub const H_ID: u64 = 0x0723;
/// Shared field `H_SPACE` (R9's number): a space name.
pub const H_SPACE: u64 = 0x0727;
/// Shared field `H_SENDER` (R9's number): a sender's device name.
pub const H_SENDER: u64 = 0x0729;
/// Shared field `H_PREFIX` (R9's number): the path prefix a read wants, relative to the space.
pub const H_PREFIX: u64 = 0x072B;
/// Shared field `H_MODE` (R9's number): a channel mode, 1 `Latest`, 2 `Reliable`, 3 `Window`.
pub const H_MODE: u64 = 0x072D;
/// Shared field `H_REASON` (R9's number): the refusal registry of `error_map`, a number up to
/// 65,535. In a `REPLY` it is the app's own refusal code.
pub const H_REASON: u64 = 0x0749;
/// Shared field `H_TEXT` (R9's number, even): words for a person.
pub const H_TEXT: u64 = 0x0728;
/// Shared field `H_RETRY` (R9's number, even): milliseconds before asking again is of use.
pub const H_RETRY: u64 = 0x072A;
/// Shared field `H_TRUST` (R9's number, even): a read's trust, 1 `Prompt`, 2 `Verified`; absent
/// is `Prompt`.
pub const H_TRUST: u64 = 0x072E;

/// Record `CHAN_OPEN` (A to H): the app opens a delegated channel.
pub const CHAN_OPEN: u64 = 0x0701;
/// Record `CHAN_OPENED` (H to A): the answer to `CHAN_OPEN`.
pub const CHAN_OPENED: u64 = 0x0703;
/// Record `CHAN_STATE_ASK` (H to A): the holder asks for the values of a session.
pub const CHAN_STATE_ASK: u64 = 0x0705;
/// Record `CHAN_STATE` (A to H): the app's answer to `CHAN_STATE_ASK`.
pub const CHAN_STATE: u64 = 0x0707;
/// Record `CKPT_SIGN` (A to H): the app asks for a checkpoint's signature.
pub const CKPT_SIGN: u64 = 0x0709;
/// Record `CKPT_SIGNED` (H to A): the signature.
pub const CKPT_SIGNED: u64 = 0x070B;
/// Record `CKPT_REFUSED` (H to A): the holder signs nothing, and says why.
pub const CKPT_REFUSED: u64 = 0x070D;
/// Record `RECEIVER_ADDED` (H to A, a notice): a receiver joined and is owed a welcome.
pub const RECEIVER_ADDED: u64 = 0x070F;
/// Record `REKEY` (H to A, a notice): the channel's new key.
pub const REKEY: u64 = 0x0711;
/// Record `CHAN_CLOSE` (A to H): the app closes its channel.
pub const CHAN_CLOSE: u64 = 0x0713;
/// Record `CHAN_END` (H to A, a notice): the holder ends the channel.
pub const CHAN_END: u64 = 0x0715;
/// Record `READ_OPEN` (A to H): the app reads a space, or one sender of it.
pub const READ_OPEN: u64 = 0x0717;
/// Record `READ_OPENED` (H to A): a session the app may read (also pushed).
pub const READ_OPENED: u64 = 0x0719;
/// Record `READ_REKEY` (H to A, a notice): the key of a session the app reads.
pub const READ_REKEY: u64 = 0x071B;
/// Record `READ_END` (H to A): a session, or a whole read, ended.
pub const READ_END: u64 = 0x071D;
/// Record `EVIDENCE` (A to H, a notice): a frame the app's reader found not to be the sender's.
pub const EVIDENCE: u64 = 0x071F;
/// Record `READ_CLOSE` (A to H): the app ends a `READ_OPEN`, by its `H_REQ`.
pub const READ_CLOSE: u64 = 0x0755;

/// Field `H_SLOT`: an author slot, a number of at most 65,535.
pub const H_SLOT: u64 = 0x0725;
/// Field `H_RING_NAME`: a ring's name, as the components of a name.
pub const H_RING_NAME: u64 = 0x072F;
/// Field `H_RING_SECRET`: 32 octets, the secret that gates the attach of an audience reader.
pub const H_RING_SECRET: u64 = 0x0731;
/// Field `H_RELAY_SECRET`: 32 octets, the secret of the ring's relay slot.
pub const H_RELAY_SECRET: u64 = 0x0733;
/// Field `H_FRAME_MAX`: the most octets of a datagram frame, a 32-bit number.
pub const H_FRAME_MAX: u64 = 0x0735;
/// Field `H_KEY`: 32 octets, a channel key `K`.
pub const H_KEY: u64 = 0x0737;
/// Field `H_KEY_EPOCH`: how many times the channel was re-keyed, a 32-bit number.
pub const H_KEY_EPOCH: u64 = 0x0739;
/// Field `H_AEAD`: 1 AES-256-GCM, 2 ChaCha20-Poly1305.
pub const H_AEAD: u64 = 0x073B;
/// Field `H_CKPT_MS`: the checkpoint period in milliseconds.
pub const H_CKPT_MS: u64 = 0x073D;
/// Field `H_MESSAGE`: the 92 octets a checkpoint signs.
pub const H_MESSAGE: u64 = 0x073F;
/// Field `H_SIGNATURE`: 64 octets, an Ed25519 signature.
pub const H_SIGNATURE: u64 = 0x0741;
/// Field `H_OCTETS`: the octets a checkpoint's frames claim, a number.
pub const H_OCTETS: u64 = 0x0743;
/// Field `H_SEQ`: a sequence, a number.
pub const H_SEQ: u64 = 0x0745;
/// Field `H_TABLE`: the first name binds of a session, as channel.md's `S_TABLE`.
pub const H_TABLE: u64 = 0x0747;
/// Field `H_SENDER_KEY`: 32 octets, the sender device's public key, the holder's verdict.
pub const H_SENDER_KEY: u64 = 0x074B;
/// Field `H_RING`: a group, a ring to attach to: name, secret, owner and tag.
pub const H_RING: u64 = 0x074D;
/// Field `H_LIFETIME`: seconds a session lasts, 60 to 86,400.
pub const H_LIFETIME: u64 = 0x074F;
/// Field `H_LIMITS`: a group, the limits the holder holds the channel to.
pub const H_LIMITS: u64 = 0x0751;
/// Field `H_WELCOME`: what a new receiver is owed, 1 fresh, 2 claim, 3 since.
pub const H_WELCOME: u64 = 0x0753;
/// Field `H_EVIDENCE`: channel.md §15.5's evidence record, version 2, as
/// [`ChannelEvidence::encode`] writes it (`0x0757`, the first number after `READ_CLOSE`).
pub const H_EVIDENCE: u64 = 0x0757;
/// Field `H_PERSON`: the person of the sender's device as the holder judged it (`Author::by` of
/// the items the session delivers); a name. `READ_OPENED` carries it, since an app has no keyring
/// to derive it from.
pub const H_PERSON: u64 = 0x0759;
/// Field `H_WINDOW` (even): what a `Window` channel replays, as channel.md's `S_WINDOW`.
pub const H_WINDOW: u64 = 0x0722;
/// Field `H_LIST` (even): the frames of a checkpoint, 24 octets each, `seq0` then hash (witness
/// mode).
pub const H_LIST: u64 = 0x0724;
/// Field `H_WITNESS` (even): a flag, the holder witnesses the channel (`AppGrant::witness`).
pub const H_WITNESS: u64 = 0x0726;
/// Field `H_SINCE` (even): the first sequence a `since` welcome replays, a number.
pub const H_SINCE: u64 = 0x072C;
/// Field `H_SLOTS` (even): the live slots of a session's space and mode, `u16` big-endian each.
pub const H_SLOTS: u64 = 0x0730;

/// R6's records numbered outside its block: `PUT_MANY` at `0x075B`, `KEPT_ENTRY` at `0x075D`,
/// `EARLIER` at `0x075F`, `FORGET` at `0x0761` and `FORGOTTEN` at `0x0763`.
pub const R6_LATE_RECORDS: [u64; 5] = [PUT_MANY, KEPT_ENTRY, EARLIER, FORGET, FORGOTTEN];

/// The records of R6, in number order: the attach block `0x0781-0x07C5`.
pub const R6_RECORDS: [u64; 31] = [
    HELLO,
    WELCOME,
    REFUSED,
    DONE,
    GRANT_CHANGED,
    HOLDER_LEAVING,
    BYE,
    PUT,
    KEPT,
    KEPT_IS,
    WATCH,
    ITEM,
    NOTICE,
    UNWATCH,
    SERVE,
    QUESTION,
    REPLY,
    CREATE,
    SPACE_IS,
    INVITE,
    CODE_IS,
    JOIN,
    SPACES,
    SPACES_ARE,
    OPEN,
    SPACE_STATE,
    CHANGE,
    RELEASE,
    UNSERVE,
    VERIFY,
    VERIFIED,
];

/// The fields R6 owns, in number order: `0x07C7-0x07FF`.
pub const R6_FIELDS: [u64; 22] = [
    A_APP,
    A_VERSION,
    A_PERSON,
    A_DEVICE,
    A_HOLDER,
    A_GRANT,
    A_BODY,
    A_DETAIL,
    A_MORE,
    A_NEXT,
    A_ENTRY,
    A_PATH,
    A_VALUE,
    A_BLOB,
    A_ITEM,
    A_BY,
    A_WRITER,
    A_ANSWER,
    A_NOTICE,
    A_QUERY,
    A_SHARING,
    A_INVITE_CODE,
];

/// The fields R6 shares with R9, with R9's numbers.
pub const SHARED_FIELDS: [u64; 10] = [
    H_REQ, H_ID, H_SPACE, H_SENDER, H_PREFIX, H_MODE, H_REASON, H_TEXT, H_RETRY, H_TRUST,
];

/// The records of R9, in number order: `0x0701-0x071F` and `READ_CLOSE` at `0x0755`.
pub const R9_RECORDS: [u64; 17] = [
    CHAN_OPEN,
    CHAN_OPENED,
    CHAN_STATE_ASK,
    CHAN_STATE,
    CKPT_SIGN,
    CKPT_SIGNED,
    CKPT_REFUSED,
    RECEIVER_ADDED,
    REKEY,
    CHAN_CLOSE,
    CHAN_END,
    READ_OPEN,
    READ_OPENED,
    READ_REKEY,
    READ_END,
    EVIDENCE,
    READ_CLOSE,
];

/// The fields R9 owns and R6 does not use, in number order within each parity.
pub const R9_FIELDS: [u64; 26] = [
    H_SLOT,
    H_RING_NAME,
    H_RING_SECRET,
    H_RELAY_SECRET,
    H_FRAME_MAX,
    H_KEY,
    H_KEY_EPOCH,
    H_AEAD,
    H_CKPT_MS,
    H_MESSAGE,
    H_SIGNATURE,
    H_OCTETS,
    H_SEQ,
    H_TABLE,
    H_SENDER_KEY,
    H_RING,
    H_LIFETIME,
    H_LIMITS,
    H_WELCOME,
    H_EVIDENCE,
    H_PERSON,
    H_WINDOW,
    H_LIST,
    H_WITNESS,
    H_SINCE,
    H_SLOTS,
];

/// Record numbers the design dropped and left unused: `REMOVE`, `MEMBERS`, `MEMBERS_ARE`,
/// `LET_GO`. They decode as unknown critical and are never reused.
pub const RETIRED_RECORDS: [u64; 4] = [0x0791, 0x07AF, 0x07B1, 0x07B3];

/// Field numbers left unused: `A_INSTANCE` (§11 item 4). Decodes as unknown critical; never
/// reused.
pub const RETIRED_FIELDS: [u64; 1] = [0x07D1];

/// Whether `ty` is a number this version has assigned to a record or to a field.
fn is_assigned(ty: u64) -> bool {
    R6_FIELDS.contains(&ty)
        || R9_FIELDS.contains(&ty)
        || SHARED_FIELDS.contains(&ty)
        || R6_RECORDS.contains(&ty)
        || R6_LATE_RECORDS.contains(&ty)
        || R9_RECORDS.contains(&ty)
}

// -- Limits ------------------------------------------------------------------------------------

/// The most octets of a `PUT_MANY` put's `A_VALUE`: the entry's inline limit (never a blob).
pub const PUT_MANY_VALUE_MAX: usize = crate::wire::INLINE_MAX;
/// The most octets of an inline `A_VALUE`: 112 KiB. A larger value crosses as a blob.
pub const INLINE_MAX: usize = 114_688;
/// The most octets of an `A_PATH` (the value of its name).
pub const PATH_MAX: usize = 255;
/// The most octets of any other name (the value of its name).
pub const NAME_MAX: usize = 1024;
/// The deepest nesting of groups.
pub const NESTING_MAX: usize = 4;
/// The most octets of the app's name.
pub const APP_MAX: usize = 64;
/// The most octets of an invitation code.
pub const INVITE_CODE_MAX: usize = 1024;
/// The most octets of a text (`H_TEXT`, and the strings of a detail).
pub const TEXT_MAX: usize = 4096;
/// The most octets of the query a `QUESTION` or an ask carries.
pub const QUERY_BYTES_MAX: usize = QUERY_MAX;
/// The most octets of an answer (the channel path's limit).
pub const ANSWER_MAX: usize = ANSWER_MAX_CHANNEL;
/// The most octets of a proof.
pub const PROOF_MAX: usize = 32 * 1024;
/// The most items of any repeated field.
pub const LIST_MAX: usize = 1024;
/// The octets of a checkpoint's message (`H_MESSAGE`): `checkpoint::signed_message`.
pub const MESSAGE_LEN: usize = 92;
/// The octets of a signature (`H_SIGNATURE`).
pub const SIGNATURE_LEN: usize = 64;
/// The octets of a key or a secret.
pub const SECRET_LEN: usize = 32;
/// The most items of a witnessed checkpoint's list (`n <= 4,096`, SHAPES-RING §6.3). An item is
/// 24 octets, so a full list is 98,304 octets and fits one record ([`RECORD_MAX`]).
pub const WITNESS_LIST_MAX: usize = 4096;
/// The most a checkpoint's `hi` may be past the last signed `hi`: 2^24 (SHAPES-RING §6.3).
pub const CKPT_SPAN_MAX: u64 = 1 << 24;
/// The most heads one entry supersedes, and one merge names.
const SUPERSEDES_MAX: usize = crate::HEADS_MAX;

// -- Errors ------------------------------------------------------------------------------------

/// Why octets are not a record of this layer, or a record cannot be written. Every refusal says
/// what is wrong and what to do about it; the holder answers a malformed record with `REFUSED`
/// (reason 135), eight in a row close the link, a [`WireError::Protocol`] closes it at once.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    /// Something is over its size.
    #[error(
        "{what} is {size} octets, over the limit of {max}; send less (a value over 112 KiB \
         crosses as a blob, a long list is split across records with A_MORE)"
    )]
    TooLarge {
        /// What is too large.
        what: &'static str,
        /// Its size.
        size: usize,
        /// The limit.
        max: usize,
    },
    /// A list is over the number of items allowed.
    #[error("{what} lists {count} items, over the limit of {max}; split it across records")]
    TooMany {
        /// What lists too many.
        what: &'static str,
        /// How many it lists.
        count: usize,
        /// The limit.
        max: usize,
    },
    /// The octets are not well-formed TLV.
    #[error(
        "the octets are not well-formed TLV ({0}); the record is truncated or damaged: discard it"
    )]
    NotTlv(&'static str),
    /// An odd (critical) number this version does not know.
    #[error(
        "TLV-TYPE {0:#x} is critical (odd) and this version does not know it: the writer is \
         newer than this reader, or the number was retired; upgrade ndn-heap, or stop sending it"
    )]
    UnknownCritical(u64),
    /// A registered, critical field in a record that does not list it.
    #[error(
        "{record} has no field {field:#06x}: it belongs to another record; the writer breaks \
         the schema (a field a record does not list is refused, never skipped)"
    )]
    NotInSchema {
        /// The record or group.
        record: &'static str,
        /// The field's number.
        field: u64,
    },
    /// A required field is absent.
    #[error("{record} is missing its {field}; the record is incomplete: discard it")]
    Missing {
        /// The record or group.
        record: &'static str,
        /// The field.
        field: &'static str,
    },
    /// A field that appears once appears again.
    #[error("{record} has {field} twice; the record is ambiguous: discard it")]
    Duplicate {
        /// The record or group.
        record: &'static str,
        /// The field.
        field: &'static str,
    },
    /// Groups nested deeper than allowed.
    #[error("groups are nested deeper than {max}; no record of this layer is: discard it")]
    TooDeep {
        /// The deepest nesting.
        max: usize,
    },
    /// A value that breaks the format.
    #[error("{what}")]
    Malformed {
        /// What is wrong, and what to do.
        what: &'static str,
    },
    /// The link and the record disagree about a blob: the link is out of step and must close.
    #[error("{0}; the link is out of step with its peer and is closed")]
    Protocol(&'static str),
}

impl WireError {
    /// Whether the fault is the link's, not one record's: the holder closes the link.
    pub fn is_protocol(&self) -> bool {
        matches!(self, WireError::Protocol(_))
    }
}

const fn bad(what: &'static str) -> WireError {
    WireError::Malformed { what }
}

// -- Types -------------------------------------------------------------------------------------

/// A value as a record carries it: inline, or a blob that came with the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// The octets, at most [`INLINE_MAX`]; empty is a removal.
    Inline(Bytes),
    /// A blob of this many octets (`A_BLOB`), at most 64 MiB, came with the record.
    Blob(u64),
}

/// What kind of program holds the node: `A_HOLDER`'s `kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HolderKind {
    /// The agent program.
    Agent = 1,
    /// An app that took the node.
    App = 2,
}

/// The holder, as `WELCOME` describes it (`A_HOLDER`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holder {
    /// What the holder is.
    pub kind: HolderKind,
    /// Its process id, 0 when it does not say.
    pub pid: u32,
    /// How long a holder that is leaving waits before an attached process may take over, in
    /// milliseconds; 0 when it says nothing.
    pub grace_ms: u32,
}

/// `HELLO`: the app's first record. `agent` is the body's `holder_kind` 1: the sender is the
/// agent program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// The request id.
    pub req: u64,
    /// The name the app claims.
    pub app: String,
    /// The protocol version (1).
    pub version: u64,
    /// Whether the sender is the agent program.
    pub agent: bool,
}

/// `WELCOME`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Welcome {
    /// The `HELLO`'s request id.
    pub req: u64,
    /// The person whose device this is.
    pub person: Name,
    /// The device.
    pub device: Name,
    /// The holder.
    pub holder: Holder,
    /// The app's grant now.
    pub grant: AppGrant,
}

/// The typed fields of an error or a notice (`A_DETAIL`): what the variant carries, so the other
/// side can rebuild it. Every field is optional on the wire.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Detail {
    /// `name`.
    pub name: Option<Name>,
    /// `space`.
    pub space: Option<Name>,
    /// `limit`.
    pub limit: Option<u64>,
    /// `size`.
    pub size: Option<u64>,
    /// `max`.
    pub max: Option<u64>,
    /// `what`: an interned `&'static str` of the error enums, as text.
    pub what: Option<String>,
    /// `retry_after_ms`.
    pub retry_after_ms: Option<u64>,
    /// `verdict`: a `Refusal`'s number and its fields.
    pub verdict: Option<Verdict>,
    /// `missed`.
    pub missed: Option<u64>,
    /// `hidden`.
    pub hidden: Option<u64>,
    /// `counts`: asked, answered, refused, failed, silent, not asked.
    pub counts: Option<[u32; 6]>,
    /// `A_PATH`.
    pub path: Option<Name>,
    /// `A_ENTRY*`.
    pub entries: Vec<EntryId>,
    /// `A_WRITER`.
    pub writer: Option<Name>,
    /// `H_TEXT`: the free text of the variant (`why`, `reason`).
    pub text: Option<String>,
}

/// A `Refusal` as the wire carries it: its number and the fields that number uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// Which refusal (1 to 12, `error_map`).
    pub number: u8,
    /// `device` (`Cut`).
    pub device: Option<Name>,
    /// `keeps_to` (`Cut`).
    pub keeps_to: Option<u64>,
    /// `not_after` (`Lapsed`), milliseconds since the Unix epoch.
    pub not_after: Option<u64>,
    /// `now` (`Lapsed`), milliseconds since the Unix epoch.
    pub now: Option<u64>,
    /// `key` (`Suspected`).
    pub key: Option<Name>,
    /// `since` (`Suspected`), milliseconds since the Unix epoch.
    pub since: Option<u64>,
    /// `why` (`Untrusted`).
    pub why: Option<String>,
}

/// `REFUSED`: any request that fails is answered with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The request it answers.
    pub req: u64,
    /// The `H_REASON` registry's number (`error_map`).
    pub reason: u16,
    /// What to do about it.
    pub next: NextStep,
    /// Words for a person: the error's own text.
    pub text: Option<String>,
    /// Milliseconds before asking again is of use.
    pub retry_ms: Option<u64>,
    /// The typed fields of the variant.
    pub detail: Option<Box<Detail>>,
}

/// `DONE`: success, and the end of a stream the holder ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Done {
    /// The request it answers.
    pub req: u64,
    /// The entry a write made.
    pub entry: Option<EntryId>,
    /// `Merged::open` of a `put_merged`: present, possibly empty, for a merge.
    pub open: Option<Vec<EntryId>>,
}

/// `GRANT_CHANGED`: the app's grant is now this one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantChanged {
    /// The grant.
    pub grant: AppGrant,
}

/// `PUT`: a write; empty inline bytes remove the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Put {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The path, relative to the space.
    pub path: Name,
    /// The value.
    pub value: Value,
    /// `PutOptions::durable`: `None` is resolved at the holder.
    pub durable: Option<bool>,
    /// The heads a `put_merged` names: present, possibly empty, for a merge.
    pub merged: Option<Vec<EntryId>>,
    /// `PutOptions::pieces`: a value of the band written in pieces.
    pub pieces: bool,
}

/// `PUT_MANY`: 2 to 32 distinct paths written as one Puts entry, in the caller's order. Each
/// value is carried in the entry (at most 6,144 octets, never a blob); empty removes its path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutMany {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The puts; `merged` present, even empty, names exactly those heads.
    pub puts: Vec<PutOne>,
}

/// `KEPT`: read one path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The path.
    pub path: Name,
    /// Every head, not only the winner (`kept_all`).
    pub all: bool,
}

/// `KEPT_ENTRY`: read the value an applied write entry wrote at one path, head or not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptEntry {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The path (for a Puts entry, the put's).
    pub path: Name,
    /// The entry.
    pub id: EntryId,
}

/// `EARLIER`: the heads of one path an applied write entry superseded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Earlier {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The path (for a Puts entry, the put's).
    pub path: Name,
    /// The entry.
    pub id: EntryId,
}

/// `FORGET`: forget the pieces of superseded values at the holder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forget {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// Which values: the entries named (`A_ENTRY{1..64}`), or the paths under a prefix
    /// (`A_PATH?`, absent for every path, and `A_BODY{below, keep_last?}`).
    pub which: crate::space::Forget,
    /// The caller accepts forgetting what may be the last copy of a value this device wrote
    /// (`A_BODY{allow_last_copy}`, a flag).
    pub allow_last_copy: bool,
}

/// `FORGOTTEN`: what a `FORGET` dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forgotten {
    /// The request it answers.
    pub req: u64,
    /// What was dropped: the entries (`A_ENTRY{0..64}`), and `A_BODY{pieces?, risk?, more?}`.
    pub forgotten: crate::space::Forgotten,
}

/// One kept value (`A_ITEM`): a `Got` of kind `Kept`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireItem {
    /// The path, relative to the space.
    pub path: Name,
    /// The value; empty inline is a removal.
    pub value: Value,
    /// The writer's person.
    pub by: Name,
    /// The device that signed the entry.
    pub writer: Name,
    /// The entry.
    pub id: EntryId,
    /// Whether this head is the winner (`Heads::All`).
    pub winner: bool,
    /// The heads it supersedes (`Heads::All`).
    pub supersedes: Vec<EntryId>,
    /// How many heads the path had when this was read (`0x87`, absent 1): more than 1 says
    /// writers wrote concurrently and this value is one of them (`Item::heads`).
    pub heads: usize,
}

/// `KEPT_IS`: the answer to `KEPT`, the winner first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptIs {
    /// The request it answers.
    pub req: u64,
    /// The items.
    pub items: Vec<WireItem>,
    /// More records of this reply follow.
    pub more: bool,
}

/// `WATCH`: a holder-run `get`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Watch {
    /// The request id of the stream.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The path or prefix.
    pub path: Name,
    /// `Select::Prefix`: the path and everything below it.
    pub below: bool,
    /// Which heads the kept values are.
    pub heads: Heads,
    /// The question to ask the servers of the space.
    pub ask: Option<Ask>,
    /// `GetOptions::kept == false`.
    pub no_kept: bool,
}

/// One answer of a query (`A_ANSWER`): a `Got` of kind `Answered`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireAnswer {
    /// The asked path.
    pub path: Name,
    /// The answer octets; empty when the server refused.
    pub value: Bytes,
    /// The server's person.
    pub by: Name,
    /// The server's device.
    pub writer: Name,
    /// The query.
    pub query: QueryId,
    /// Which path it came by.
    pub via: Via,
    /// The handler's own refusal.
    pub refusal: Option<AppRefusal>,
    /// The proof, when asked for.
    pub proof: Option<Bytes>,
}

/// What an `ITEM` carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemBody {
    /// A kept value.
    Kept(WireItem),
    /// A query's answer.
    Answered(WireAnswer),
}

/// `ITEM`: one item of a stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemRecord {
    /// The stream's request id.
    pub req: u64,
    /// The item.
    pub item: ItemBody,
}

/// What a `NOTICE` says (`A_NOTICE` 1 to 10; 6, "the holder changed", is local only and has no
/// variant).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoticeBody {
    /// 1: the listing is read.
    CaughtUp,
    /// 2: an applied entry was refused after the fact (told whether or not this stream gave it).
    Withdrawn {
        /// The entry.
        id: EntryId,
        /// Why: a `Refusal` by number and fields.
        why: Verdict,
    },
    /// 3: this many answers were missed.
    Lagged {
        /// How many.
        missed: u64,
    },
    /// 4: heads this stream told left the head set of `path`.
    HeadsEnded {
        /// The path.
        path: Name,
        /// The heads.
        ids: Vec<EntryId>,
    },
    /// 5: the kept part ended.
    KeptEnded {
        /// Why, and what to do.
        why: String,
    },
    /// 7: `path` has more heads than are told.
    HeadsCapped {
        /// The path.
        path: Name,
        /// How many are not told.
        hidden: u32,
    },
    /// 8: a query to one server failed (a `QueryError`, class 48 to 63).
    QueryFailed {
        /// The server's device, or the space's name when no server is known.
        server: Name,
        /// The `H_REASON` of the `QueryError`.
        reason: u16,
        /// What to do.
        next: NextStep,
        /// The typed fields of the variant.
        detail: Box<Detail>,
    },
    /// 9: every server asked has resolved.
    AnswersDone {
        /// Asked, answered, refused, failed, silent, not asked.
        counts: [u32; 6],
    },
    /// 10: the stream's queue dropped this many withdrawals (notice 2).
    WithdrawalsMissed {
        /// How many.
        missed: u64,
    },
}

/// `NOTICE`: something about a stream that is not an item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoticeRecord {
    /// The stream's request id.
    pub req: u64,
    /// What it says.
    pub notice: NoticeBody,
}

/// `UNWATCH`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unwatch {
    /// The stream's request id.
    pub req: u64,
}

/// `SERVE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Serve {
    /// The request id; the stream of `QUESTION`s carries it.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The prefix served.
    pub prefix: Name,
}

/// `QUESTION`: a query for a served prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// The `SERVE`'s request id.
    pub req: u64,
    /// The holder's ticket.
    pub ticket: u64,
    /// The asked path.
    pub path: Name,
    /// The query octets, at most 2,048.
    pub query: Bytes,
    /// The asker's person.
    pub by: Name,
    /// The asker's device.
    pub writer: Name,
    /// The asker's id of the query.
    pub id: QueryId,
    /// Which path it came by.
    pub via: Via,
    /// Milliseconds the asker still waits.
    pub deadline_ms: u32,
}

/// `REPLY`: the app's answer to a `QUESTION`; `H_REASON` here is the app's own code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The `SERVE`'s request id.
    pub req: u64,
    /// The ticket.
    pub ticket: u64,
    /// The answer, the refusal or nothing.
    pub answer: AppReply,
}

/// `CREATE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Create {
    /// The request id.
    pub req: u64,
    /// 1 private, 2 shared, 3 public.
    pub sharing: u8,
}

/// `SPACE_IS`: the answer to `OPEN`, `CREATE` and `JOIN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceIs {
    /// The request it answers.
    pub req: u64,
    /// The space.
    pub space: Name,
}

/// `INVITE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// What the invitation asks.
    pub offer: OfferRequest,
}

/// `CODE_IS`: the answer to `INVITE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeIs {
    /// The request it answers.
    pub req: u64,
    /// The invitation code.
    pub code: String,
}

/// `JOIN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Join {
    /// The request id.
    pub req: u64,
    /// The invitation code.
    pub code: String,
}

/// `SPACES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spaces {
    /// The request id.
    pub req: u64,
}

/// `SPACES_ARE`: the spaces open at the holder that the grant names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpacesAre {
    /// The request it answers.
    pub req: u64,
    /// The spaces.
    pub spaces: Vec<Name>,
    /// More records of this reply follow.
    pub more: bool,
}

/// `OPEN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
}

/// What a space's synchronous reads answer from (`SPACE_STATE`'s body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceStateBody {
    /// Owner, writers and readers: `Heap::members`.
    pub members: Members,
    /// `Heap::members_known`.
    pub members_known: bool,
    /// `Heap::ready`.
    pub ready: bool,
    /// `Heap::holds_epoch_key`.
    pub holds_epoch_key: bool,
    /// `Heap::epoch`.
    pub epoch: Option<(EpochId, bool)>,
    /// `Heap::owner_device`: ok, or the words of the refusal.
    pub owner_device: Result<(), String>,
    /// `Heap::started_unclean`.
    pub started_unclean: bool,
    /// `Heap::rolled_back`.
    pub rolled_back: bool,
    /// `Heap::rollbacks`.
    pub rollbacks: u64,
    /// Whether this device is a writer of the space.
    pub writer: bool,
    /// The app's own right on the space.
    pub right: Right,
}

/// `SPACE_STATE`: the holder's push of a space's state (a notice: no request id).
#[derive(Clone, Debug, PartialEq)]
pub struct SpaceState {
    /// The space.
    pub space: Name,
    /// Its state.
    pub state: SpaceStateBody,
}

/// `CHANGE`.
#[derive(Clone, Debug, PartialEq)]
pub struct Change {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The change.
    pub change: MembersChange,
}

/// `RELEASE`: the last handle on the space in the app is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    /// The space.
    pub space: Name,
}

/// `UNSERVE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unserve {
    /// The `SERVE`'s request id.
    pub req: u64,
}

/// `VERIFY`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verify {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The proof, at most 32 KiB.
    pub proof: Bytes,
}

/// `VERIFIED`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The request it answers.
    pub req: u64,
    /// What the proof shows.
    pub answer: VerifiedAnswer,
}

/// A key or a secret of R9: 32 octets that no `Debug` prints and that are zeroed when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub [u8; SECRET_LEN]);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The limits the holder holds a delegated channel to (`H_LIMITS`, a group of six numbers, all
/// written, local inner types `0x81-0x8B`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChanLimits {
    /// `0x81`: the largest datagram frame the holder offers in the channel's sessions (a
    /// clamp of `CHAN_OPEN`'s `H_FRAME_MAX`, at most 9,000), a 32-bit number above 0.
    pub frame_max: u32,
    /// `0x83`: `CKPT_SIGN` requests the app may have outstanding on the channel (4), above 0.
    pub outstanding: u32,
    /// `0x85`: milliseconds a `CKPT_SIGN` is answered within (250), above 0.
    pub sign_ms: u32,
    /// `0x87`: the most frames one checkpoint lists (`n`, at most 4,096), above 0.
    pub list_max: u32,
    /// `0x89`: the most `hi` may rise past the last signed one (at most 2^24), above 0.
    pub span_max: u64,
    /// `0x8B`: milliseconds of holder silence after which the app ends the channel (1,000),
    /// above 0.
    pub silent_ms: u32,
}

/// A ring to attach to (`H_RING`, a group): its name and secret (`H_RING_NAME`, `H_RING_SECRET`,
/// the global numbers), then local `0x81 owner` (1 origin, 2 relay) and `0x83 tag` (8 octets;
/// zeros for an origin ring). All four are written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingAddress {
    /// The ring's name.
    pub name: Name,
    /// The secret that gates the attach.
    pub secret: Secret,
    /// Whose ring.
    pub owner: RingOwner,
    /// A relay ring's random tag; zeros for an origin ring.
    pub tag: [u8; 8],
}

/// What a receiver that was added is owed (`H_WELCOME`, with `H_SINCE` for the third).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiverWelcome {
    /// 1: a first ask: the whole welcome (`HELLO`, binds, standing values, the window's replay).
    Fresh,
    /// 2: a renewal that claims what it has: the welcome without a replay.
    Claim,
    /// 3: replay from this sequence (`Window` mode); written with `H_SINCE`.
    Since(u64),
}

/// `CHAN_OPEN` (A to H): the app opens a channel it will write itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChanOpen {
    /// The request id.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The mode: 1 to 3, and 4 (`Ask`) so that the holder can refuse it as `OpenRefused`.
    pub mode: ChannelMode,
    /// The name of the ring pair the app made.
    pub ring_name: Name,
    /// The audience secret of the ring.
    pub ring_secret: Secret,
    /// The relay secret of the ring: never the audience's.
    pub relay_secret: Secret,
    /// The largest datagram frame the app writes; the holder clamps it.
    pub frame_max: u32,
}

/// `CHAN_OPENED` (H to A): the answer to `CHAN_OPEN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChanOpened {
    /// The `CHAN_OPEN`'s request id.
    pub req: u64,
    /// The channel id the holder made.
    pub id: u64,
    /// The author slot, 1 and up (0 is the holder's own).
    pub slot: u16,
    /// The channel key `K`.
    pub key: Secret,
    /// The key epoch, 0 at the start.
    pub key_epoch: u32,
    /// The AEAD of the frames.
    pub aead: Aead,
    /// The checkpoint period in milliseconds.
    pub ckpt_ms: u64,
    /// The limits of the channel.
    pub limits: ChanLimits,
    /// The holder witnesses the channel (`AppGrant::witness`): every `CKPT_SIGN` carries its
    /// list.
    pub witness: bool,
}

/// `CHAN_STATE_ASK` (H to A): the holder asks the app for what a session needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChanStateAsk {
    /// The holder's request id.
    pub req: u64,
    /// The channel.
    pub id: u64,
}

/// `CHAN_STATE` (A to H): the app's answer to `CHAN_STATE_ASK`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChanState {
    /// The ask's request id.
    pub req: u64,
    /// The channel.
    pub id: u64,
    /// The next sequence the app will use.
    pub seq: u64,
    /// The first name binds, in the order of the ids: at most 64 and 4 KiB (channel.md `S_TABLE`).
    /// Empty is left out.
    pub table: Vec<Bind>,
    /// `Window` mode: what is replayed (each of 1 to 4,096 messages, 16 MiB, 5 minutes).
    pub window: Option<Window>,
}

/// `CKPT_SIGN` (A to H): the app asks for a checkpoint's signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CkptSign {
    /// The request id.
    pub req: u64,
    /// The channel.
    pub id: u64,
    /// The key epoch the message was built under.
    pub key_epoch: u32,
    /// `checkpoint::signed_message`'s 92 octets.
    pub message: [u8; MESSAGE_LEN],
    /// The octets the checkpoint's frames claim.
    pub octets: u64,
    /// Witness mode: the frames of the checkpoint, one 24-octet item each (the frame's `seq0`, 8
    /// octets big-endian, then its 16-octet hash), at most [`WITNESS_LIST_MAX`] and rising in
    /// `seq0`: item `i` is `list[24 * i..24 * i + 24]`. Present, even when empty, means a list.
    pub list: Option<Bytes>,
}

/// `CKPT_SIGNED` (H to A): the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CkptSigned {
    /// The `CKPT_SIGN`'s request id.
    pub req: u64,
    /// The channel.
    pub id: u64,
    /// The device key's signature of the message.
    pub signature: [u8; SIGNATURE_LEN],
}

/// `CKPT_REFUSED` (H to A): nothing was signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CkptRefused {
    /// The `CKPT_SIGN`'s request id.
    pub req: u64,
    /// The channel.
    pub id: u64,
    /// Why.
    pub reason: CkptReason,
    /// Words for a person.
    pub text: Option<String>,
    /// Milliseconds before asking again is of use (a `Rate` refusal).
    pub retry_ms: Option<u64>,
}

/// `RECEIVER_ADDED` (H to A, a notice): a receiver joined; the app queues its welcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiverAdded {
    /// The channel.
    pub id: u64,
    /// What it is owed.
    pub welcome: ReceiverWelcome,
}

/// `REKEY` (H to A, a notice): the channel's new key; the app switches at the next frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rekey {
    /// The channel.
    pub id: u64,
    /// The new key `K'`.
    pub key: Secret,
    /// The new key epoch.
    pub key_epoch: u32,
}

/// `CHAN_CLOSE` (A to H): the app closes its channel (after its `END` and the checkpoint that
/// lists it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChanClose {
    /// The channel.
    pub id: u64,
}

/// `CHAN_END` (H to A, a notice): the holder ends the channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChanEnd {
    /// The channel.
    pub id: u64,
    /// Why: a reason [`EndReason::in_chan_end`].
    pub reason: EndReason,
    /// Words for a person.
    pub text: Option<String>,
}

/// `READ_OPEN` (A to H): the app reads a space (no sender: it listens, SHAPES-ATTACH §4.4.1) or
/// one sender of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadOpen {
    /// The request id; the holder's `READ_OPENED` and `READ_END` carry it, and `READ_CLOSE` names
    /// it.
    pub req: u64,
    /// The space.
    pub space: Name,
    /// The sender's device: absent is "listen to the space".
    pub sender: Option<Name>,
    /// The modes read: a non-empty set of `Latest`, `Reliable`, `Window`; one `H_MODE` each,
    /// ascending.
    pub modes: Modes,
    /// The path prefix wanted, relative to the space; empty (left out) is everything.
    pub prefix: Name,
    /// How far frames are trusted before a checkpoint; `Prompt` (left out) or `Verified`.
    pub trust: Trust,
    /// One author slot of the sender.
    pub slot: Option<u16>,
}

/// `READ_OPENED` (H to A, also pushed): a session the app may read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadOpened {
    /// The `READ_OPEN`'s request id (a pushed one carries the read's own).
    pub req: u64,
    /// The sender's channel id of this slot.
    pub id: u64,
    /// The slot.
    pub slot: u16,
    /// The slots the sender has live, this one among them: at most 8, none twice. `[slot]` is
    /// left out.
    pub slots: Vec<u16>,
    /// The sender's device.
    pub sender: Name,
    /// The person of the sender's device as the holder judged it: what `Author::by` of the items
    /// of this session names.
    pub person: Name,
    /// The mode: 1 to 3.
    pub mode: ChannelMode,
    /// The key `K`.
    pub key: Secret,
    /// The key epoch.
    pub key_epoch: u32,
    /// The AEAD.
    pub aead: Aead,
    /// The checkpoint period in milliseconds.
    pub ckpt_ms: u64,
    /// The sender device's key: the holder's verdict, which the app verifies checkpoints with.
    pub sender_key: [u8; SECRET_LEN],
    /// The ring to attach to.
    pub ring: RingAddress,
    /// The next sequence the sender will use.
    pub seq: u64,
    /// The first name binds (as [`ChanState::table`]).
    pub table: Vec<Bind>,
    /// `Window` mode: what is replayed.
    pub window: Option<Window>,
    /// The largest datagram frame.
    pub frame_max: u32,
    /// Seconds the session lasts, 60 to 86,400.
    pub lifetime: u64,
}

/// `READ_REKEY` (H to A, a notice): the key of a session the app reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadRekey {
    /// The channel.
    pub id: u64,
    /// The new key.
    pub key: Secret,
    /// The new key epoch.
    pub key_epoch: u32,
}

/// `READ_END` (H to A): a session ended, or the whole read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadEnd {
    /// The `READ_OPEN`'s request id.
    pub req: u64,
    /// The channel that ended; absent is the whole read named by `req` (a withdrawn grant, a
    /// holder that closes).
    pub id: Option<u64>,
    /// The slot of that channel, redundantly (only with `id`).
    pub slot: Option<u16>,
    /// Why: a reason [`EndReason::in_read_end`].
    pub reason: EndReason,
    /// Words for a person.
    pub text: Option<String>,
}

/// `EVIDENCE` (A to H, a notice): a frame the app's reader found not to be the sender's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    /// The channel (the read's `READ_OPENED` id).
    pub id: u64,
    /// Channel.md §15.5's record, version 2, as `H_EVIDENCE` carries it: the codec of
    /// [`ChannelEvidence`] reads and writes it.
    pub evidence: ChannelEvidence,
}

/// `READ_CLOSE` (A to H): the app ends the `READ_OPEN` whose request id this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadClose {
    /// The `READ_OPEN`'s request id.
    pub req: u64,
}

/// A record of an attach link.
#[derive(Clone, Debug, PartialEq)]
pub enum Record {
    /// `HELLO`.
    Hello(Hello),
    /// `WELCOME`.
    Welcome(Welcome),
    /// `REFUSED`.
    Refused(Refused),
    /// `DONE`.
    Done(Done),
    /// `GRANT_CHANGED`.
    GrantChanged(GrantChanged),
    /// `HOLDER_LEAVING`.
    HolderLeaving,
    /// `BYE`.
    Bye,
    /// `PUT`.
    Put(Put),
    /// `PUT_MANY`.
    PutMany(PutMany),
    /// `KEPT`.
    Kept(Kept),
    /// `KEPT_ENTRY`.
    KeptEntry(KeptEntry),
    /// `EARLIER`.
    Earlier(Earlier),
    /// `FORGET`.
    Forget(Forget),
    /// `FORGOTTEN`.
    Forgotten(Forgotten),
    /// `KEPT_IS`.
    KeptIs(KeptIs),
    /// `WATCH`.
    Watch(Watch),
    /// `ITEM`.
    Item(ItemRecord),
    /// `NOTICE`.
    Notice(NoticeRecord),
    /// `UNWATCH`.
    Unwatch(Unwatch),
    /// `SERVE`.
    Serve(Serve),
    /// `QUESTION`.
    Question(Question),
    /// `REPLY`.
    Reply(Reply),
    /// `CREATE`.
    Create(Create),
    /// `SPACE_IS`.
    SpaceIs(SpaceIs),
    /// `INVITE`.
    Invite(Invite),
    /// `CODE_IS`.
    CodeIs(CodeIs),
    /// `JOIN`.
    Join(Join),
    /// `SPACES`.
    Spaces(Spaces),
    /// `SPACES_ARE`.
    SpacesAre(SpacesAre),
    /// `OPEN`.
    Open(Open),
    /// `SPACE_STATE`.
    SpaceState(SpaceState),
    /// `CHANGE`.
    Change(Change),
    /// `RELEASE`.
    Release(Release),
    /// `UNSERVE`.
    Unserve(Unserve),
    /// `VERIFY`.
    Verify(Verify),
    /// `VERIFIED`.
    Verified(Verified),
    /// `CHAN_OPEN`.
    ChanOpen(ChanOpen),
    /// `CHAN_OPENED`.
    ChanOpened(ChanOpened),
    /// `CHAN_STATE_ASK`.
    ChanStateAsk(ChanStateAsk),
    /// `CHAN_STATE`.
    ChanState(ChanState),
    /// `CKPT_SIGN`.
    CkptSign(CkptSign),
    /// `CKPT_SIGNED`.
    CkptSigned(CkptSigned),
    /// `CKPT_REFUSED`.
    CkptRefused(CkptRefused),
    /// `RECEIVER_ADDED`.
    ReceiverAdded(ReceiverAdded),
    /// `REKEY`.
    Rekey(Rekey),
    /// `CHAN_CLOSE`.
    ChanClose(ChanClose),
    /// `CHAN_END`.
    ChanEnd(ChanEnd),
    /// `READ_OPEN`.
    ReadOpen(ReadOpen),
    /// `READ_OPENED`.
    ReadOpened(ReadOpened),
    /// `READ_REKEY`.
    ReadRekey(ReadRekey),
    /// `READ_END`.
    ReadEnd(ReadEnd),
    /// `EVIDENCE`.
    Evidence(Evidence),
    /// `READ_CLOSE`.
    ReadClose(ReadClose),
}

impl Record {
    /// The record's type number.
    pub fn record_type(&self) -> u64 {
        match self {
            Record::Hello(_) => HELLO,
            Record::Welcome(_) => WELCOME,
            Record::Refused(_) => REFUSED,
            Record::Done(_) => DONE,
            Record::GrantChanged(_) => GRANT_CHANGED,
            Record::HolderLeaving => HOLDER_LEAVING,
            Record::Bye => BYE,
            Record::Put(_) => PUT,
            Record::PutMany(_) => PUT_MANY,
            Record::Kept(_) => KEPT,
            Record::KeptEntry(_) => KEPT_ENTRY,
            Record::Earlier(_) => EARLIER,
            Record::Forget(_) => FORGET,
            Record::Forgotten(_) => FORGOTTEN,
            Record::KeptIs(_) => KEPT_IS,
            Record::Watch(_) => WATCH,
            Record::Item(_) => ITEM,
            Record::Notice(_) => NOTICE,
            Record::Unwatch(_) => UNWATCH,
            Record::Serve(_) => SERVE,
            Record::Question(_) => QUESTION,
            Record::Reply(_) => REPLY,
            Record::Create(_) => CREATE,
            Record::SpaceIs(_) => SPACE_IS,
            Record::Invite(_) => INVITE,
            Record::CodeIs(_) => CODE_IS,
            Record::Join(_) => JOIN,
            Record::Spaces(_) => SPACES,
            Record::SpacesAre(_) => SPACES_ARE,
            Record::Open(_) => OPEN,
            Record::SpaceState(_) => SPACE_STATE,
            Record::Change(_) => CHANGE,
            Record::Release(_) => RELEASE,
            Record::Unserve(_) => UNSERVE,
            Record::Verify(_) => VERIFY,
            Record::Verified(_) => VERIFIED,
            Record::ChanOpen(_) => CHAN_OPEN,
            Record::ChanOpened(_) => CHAN_OPENED,
            Record::ChanStateAsk(_) => CHAN_STATE_ASK,
            Record::ChanState(_) => CHAN_STATE,
            Record::CkptSign(_) => CKPT_SIGN,
            Record::CkptSigned(_) => CKPT_SIGNED,
            Record::CkptRefused(_) => CKPT_REFUSED,
            Record::ReceiverAdded(_) => RECEIVER_ADDED,
            Record::Rekey(_) => REKEY,
            Record::ChanClose(_) => CHAN_CLOSE,
            Record::ChanEnd(_) => CHAN_END,
            Record::ReadOpen(_) => READ_OPEN,
            Record::ReadOpened(_) => READ_OPENED,
            Record::ReadRekey(_) => READ_REKEY,
            Record::ReadEnd(_) => READ_END,
            Record::Evidence(_) => EVIDENCE,
            Record::ReadClose(_) => READ_CLOSE,
        }
    }

    /// The request id the record carries; `None` for a notice and a record with none.
    pub fn req(&self) -> Option<u64> {
        match self {
            Record::Hello(r) => Some(r.req),
            Record::Welcome(r) => Some(r.req),
            Record::Refused(r) => Some(r.req),
            Record::Done(r) => Some(r.req),
            Record::Put(r) => Some(r.req),
            Record::PutMany(r) => Some(r.req),
            Record::Kept(r) => Some(r.req),
            Record::KeptEntry(r) => Some(r.req),
            Record::Earlier(r) => Some(r.req),
            Record::Forget(r) => Some(r.req),
            Record::Forgotten(r) => Some(r.req),
            Record::KeptIs(r) => Some(r.req),
            Record::Watch(r) => Some(r.req),
            Record::Item(r) => Some(r.req),
            Record::Notice(r) => Some(r.req),
            Record::Unwatch(r) => Some(r.req),
            Record::Serve(r) => Some(r.req),
            Record::Question(r) => Some(r.req),
            Record::Reply(r) => Some(r.req),
            Record::Create(r) => Some(r.req),
            Record::SpaceIs(r) => Some(r.req),
            Record::Invite(r) => Some(r.req),
            Record::CodeIs(r) => Some(r.req),
            Record::Join(r) => Some(r.req),
            Record::Spaces(r) => Some(r.req),
            Record::SpacesAre(r) => Some(r.req),
            Record::Open(r) => Some(r.req),
            Record::Change(r) => Some(r.req),
            Record::Unserve(r) => Some(r.req),
            Record::Verify(r) => Some(r.req),
            Record::Verified(r) => Some(r.req),
            Record::ChanOpen(r) => Some(r.req),
            Record::ChanOpened(r) => Some(r.req),
            Record::ChanStateAsk(r) => Some(r.req),
            Record::ChanState(r) => Some(r.req),
            Record::CkptSign(r) => Some(r.req),
            Record::CkptSigned(r) => Some(r.req),
            Record::CkptRefused(r) => Some(r.req),
            Record::ReadOpen(r) => Some(r.req),
            Record::ReadOpened(r) => Some(r.req),
            Record::ReadEnd(r) => Some(r.req),
            Record::ReadClose(r) => Some(r.req),
            Record::GrantChanged(_)
            | Record::HolderLeaving
            | Record::Bye
            | Record::SpaceState(_)
            | Record::Release(_)
            | Record::ReceiverAdded(_)
            | Record::Rekey(_)
            | Record::ChanClose(_)
            | Record::ChanEnd(_)
            | Record::ReadRekey(_)
            | Record::Evidence(_) => None,
        }
    }

    /// The length of the blob the record names (`A_BLOB`), when it names one. A record names at
    /// most one.
    pub fn blob_len(&self) -> Option<u64> {
        let of = |value: &Value| match value {
            Value::Blob(n) => Some(*n),
            Value::Inline(_) => None,
        };
        match self {
            Record::Put(p) => of(&p.value),
            Record::KeptIs(k) => k.items.iter().find_map(|i| of(&i.value)),
            Record::Item(ItemRecord {
                item: ItemBody::Kept(i),
                ..
            }) => of(&i.value),
            _ => None,
        }
    }

    /// The record's name for diagnostics (the schema's `what`).
    pub fn name(&self) -> &'static str {
        schema_of(self.record_type()).map_or("a record", |s| s.what)
    }
}

// -- Schemas -----------------------------------------------------------------------------------

/// How many times a field may appear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Card {
    /// Exactly once.
    One,
    /// Once or not at all.
    Opt,
    /// Any number of times, at most [`LIST_MAX`].
    Many,
}

/// One field a schema lists.
#[derive(Clone, Copy, Debug)]
pub(super) struct Field {
    pub(super) ty: u64,
    pub(super) name: &'static str,
    pub(super) card: Card,
}

/// The fields of a record or a group.
#[derive(Debug)]
pub(super) struct Schema {
    pub(super) what: &'static str,
    pub(super) fields: &'static [Field],
}

const fn one(ty: u64, name: &'static str) -> Field {
    Field {
        ty,
        name,
        card: Card::One,
    }
}
const fn opt(ty: u64, name: &'static str) -> Field {
    Field {
        ty,
        name,
        card: Card::Opt,
    }
}
const fn many(ty: u64, name: &'static str) -> Field {
    Field {
        ty,
        name,
        card: Card::Many,
    }
}

const F_REQ: Field = one(H_REQ, "H_REQ");
const F_SPACE: Field = one(H_SPACE, "H_SPACE");
const F_PATH: Field = one(A_PATH, "A_PATH");
const F_BODY: Field = opt(A_BODY, "A_BODY");
const F_BODY1: Field = one(A_BODY, "A_BODY");

static S_HELLO: Schema = Schema {
    what: "HELLO",
    fields: &[
        F_REQ,
        one(A_APP, "A_APP"),
        one(A_VERSION, "A_VERSION"),
        F_BODY,
    ],
};
static S_HELLO_BODY: Schema = Schema {
    what: "HELLO's body",
    fields: &[opt(0x81, "holder_kind")],
};
static S_WELCOME: Schema = Schema {
    what: "WELCOME",
    fields: &[
        F_REQ,
        one(A_PERSON, "A_PERSON"),
        one(A_DEVICE, "A_DEVICE"),
        one(A_HOLDER, "A_HOLDER"),
        one(A_GRANT, "A_GRANT"),
    ],
};
static S_HOLDER: Schema = Schema {
    what: "A_HOLDER",
    fields: &[one(0x81, "kind"), opt(0x82, "pid"), opt(0x84, "grace_ms")],
};
static S_GRANT: Schema = Schema {
    what: "A_GRANT",
    fields: &[
        one(0x81, "app"),
        one(0x83, "known_by"),
        many(0x85, "space_right"),
        opt(0x87, "witness"),
        one(0x89, "generation"),
        many(0x8B, "prefix_right"),
    ],
};
static S_SPACE_RIGHT: Schema = Schema {
    what: "a space right",
    fields: &[F_SPACE, one(0x81, "right")],
};
static S_PREFIX_RIGHT: Schema = Schema {
    what: "a prefix right",
    fields: &[one(0x81, "right"), one(0x83, "prefix")],
};
static S_REFUSED: Schema = Schema {
    what: "REFUSED",
    fields: &[
        F_REQ,
        one(H_REASON, "H_REASON"),
        one(A_NEXT, "A_NEXT"),
        opt(H_TEXT, "H_TEXT"),
        opt(H_RETRY, "H_RETRY"),
        opt(A_DETAIL, "A_DETAIL"),
    ],
};
static S_DONE: Schema = Schema {
    what: "DONE",
    fields: &[F_REQ, opt(A_ENTRY, "A_ENTRY"), F_BODY],
};
static S_DONE_BODY: Schema = Schema {
    what: "DONE's body",
    fields: &[opt(0x81, "open")],
};
static S_ENTRIES: Schema = Schema {
    what: "a list of entries",
    fields: &[many(A_ENTRY, "A_ENTRY")],
};
static S_PERSONS: Schema = Schema {
    what: "a list of persons",
    fields: &[many(A_PERSON, "A_PERSON")],
};
static S_ENTRY: Schema = Schema {
    what: "A_ENTRY",
    fields: &[
        one(ndn_foundation_types::tlv_type::NAME, "the device"),
        one(crate::wire::tlv::SEQ, "SEQ"),
        one(crate::wire::tlv::DIGEST, "DIGEST"),
    ],
};
static S_GRANT_CHANGED: Schema = Schema {
    what: "GRANT_CHANGED",
    fields: &[one(A_GRANT, "A_GRANT")],
};
static S_NONE: Schema = Schema {
    what: "a record with no field",
    fields: &[],
};
static S_PUT: Schema = Schema {
    what: "PUT",
    fields: &[
        F_REQ,
        F_SPACE,
        F_PATH,
        opt(A_VALUE, "A_VALUE"),
        opt(A_BLOB, "A_BLOB"),
        F_BODY,
    ],
};
static S_PUT_BODY: Schema = Schema {
    what: "PUT's body",
    // 0x85 was `resent`, retired with the idempotence record: never reused.
    fields: &[
        opt(0x81, "durable"),
        opt(0x83, "merged"),
        opt(0x87, "pieces"),
    ],
};
static S_PUT_MANY: Schema = Schema {
    what: "PUT_MANY",
    fields: &[F_REQ, F_SPACE, F_BODY1],
};
static S_PUT_MANY_BODY: Schema = Schema {
    what: "PUT_MANY's body",
    fields: &[many(0x81, "put")],
};
static S_PUT_MANY_PUT: Schema = Schema {
    what: "a put of a PUT_MANY",
    fields: &[
        F_PATH,
        one(A_VALUE, "A_VALUE"),
        opt(0x81, "merged"),
        many(A_ENTRY, "A_ENTRY"),
    ],
};
static S_KEPT: Schema = Schema {
    what: "KEPT",
    fields: &[F_REQ, F_SPACE, F_PATH, F_BODY],
};
static S_KEPT_ENTRY: Schema = Schema {
    what: "KEPT_ENTRY or EARLIER",
    fields: &[F_REQ, F_SPACE, F_PATH, one(A_ENTRY, "A_ENTRY")],
};
static S_FORGET: Schema = Schema {
    what: "FORGET",
    fields: &[
        F_REQ,
        F_SPACE,
        many(A_ENTRY, "A_ENTRY"),
        opt(A_PATH, "A_PATH"),
        F_BODY,
    ],
};
static S_FORGET_BODY: Schema = Schema {
    what: "FORGET's body",
    fields: &[
        opt(0x81, "below"),
        opt(0x83, "keep_last"),
        opt(0x85, "allow_last_copy"),
    ],
};
static S_FORGOTTEN: Schema = Schema {
    what: "FORGOTTEN",
    fields: &[F_REQ, many(A_ENTRY, "A_ENTRY"), F_BODY],
};
static S_FORGOTTEN_BODY: Schema = Schema {
    what: "FORGOTTEN's body",
    fields: &[opt(0x81, "pieces"), opt(0x83, "risk"), opt(0x85, "more")],
};
static S_KEPT_BODY: Schema = Schema {
    what: "KEPT's body",
    fields: &[opt(0x81, "all")],
};
static S_KEPT_IS: Schema = Schema {
    what: "KEPT_IS",
    fields: &[F_REQ, many(A_ITEM, "A_ITEM"), opt(A_MORE, "A_MORE")],
};
static S_ITEM_GROUP: Schema = Schema {
    what: "A_ITEM",
    fields: &[
        F_PATH,
        opt(A_VALUE, "A_VALUE"),
        opt(A_BLOB, "A_BLOB"),
        one(A_BY, "A_BY"),
        one(A_WRITER, "A_WRITER"),
        one(A_ENTRY, "A_ENTRY"),
        opt(0x81, "removed"),
        opt(0x83, "winner"),
        opt(0x85, "supersedes"),
        opt(0x87, "heads"),
    ],
};
static S_WATCH: Schema = Schema {
    what: "WATCH",
    fields: &[F_REQ, F_SPACE, F_PATH, F_BODY],
};
static S_WATCH_BODY: Schema = Schema {
    what: "WATCH's body",
    fields: &[
        opt(0x81, "below"),
        opt(0x83, "heads"),
        opt(0x85, "ask"),
        opt(0x87, "no_kept"),
    ],
};
static S_ASK: Schema = Schema {
    what: "WATCH's ask",
    fields: &[
        one(0x81, "targets"),
        many(0x83, "target"),
        one(0x85, "via"),
        one(0x87, "deadline_ms"),
        one(0x89, "answer_max"),
        opt(0x8B, "proof"),
        one(A_VALUE, "the query"),
    ],
};
static S_ITEM: Schema = Schema {
    what: "ITEM",
    fields: &[F_REQ, opt(A_ITEM, "A_ITEM"), opt(A_ANSWER, "A_ANSWER")],
};
static S_ANSWER: Schema = Schema {
    what: "A_ANSWER",
    fields: &[
        F_PATH,
        one(A_VALUE, "A_VALUE"),
        one(A_BY, "A_BY"),
        one(A_WRITER, "A_WRITER"),
        one(0x81, "query_id"),
        one(0x83, "via"),
        opt(0x85, "refusal"),
        opt(0x87, "proof"),
    ],
};
static S_REFUSAL: Schema = Schema {
    what: "an answer's refusal",
    fields: &[one(0x81, "code"), opt(0x83, "text")],
};
static S_NOTICE: Schema = Schema {
    what: "NOTICE",
    fields: &[F_REQ, one(A_NOTICE, "A_NOTICE"), opt(A_DETAIL, "A_DETAIL")],
};
static S_DETAIL: Schema = Schema {
    what: "A_DETAIL",
    fields: &[
        opt(0x81, "name"),
        opt(0x83, "space"),
        opt(0x85, "limit"),
        opt(0x87, "size"),
        opt(0x89, "max"),
        opt(0x8B, "what"),
        opt(0x8D, "retry_after_ms"),
        opt(0x8F, "verdict"),
        opt(0x91, "missed"),
        opt(0x93, "hidden"),
        opt(0x95, "counts"),
        opt(A_PATH, "A_PATH"),
        many(A_ENTRY, "A_ENTRY"),
        opt(A_WRITER, "A_WRITER"),
        opt(H_TEXT, "H_TEXT"),
        opt(H_REASON, "H_REASON"),
        opt(A_NEXT, "A_NEXT"),
    ],
};
static S_VERDICT: Schema = Schema {
    what: "a verdict",
    fields: &[
        one(0x81, "number"),
        opt(0x83, "device"),
        opt(0x85, "keeps_to"),
        opt(0x87, "not_after"),
        opt(0x89, "now"),
        opt(0x8B, "key"),
        opt(0x8D, "since"),
        opt(0x8F, "why"),
    ],
};
static S_UNWATCH: Schema = Schema {
    what: "UNWATCH",
    fields: &[F_REQ],
};
static S_SERVE: Schema = Schema {
    what: "SERVE",
    fields: &[F_REQ, F_SPACE, F_PATH],
};
static S_QUESTION: Schema = Schema {
    what: "QUESTION",
    fields: &[
        F_REQ,
        one(A_QUERY, "A_QUERY"),
        F_PATH,
        one(A_VALUE, "A_VALUE"),
        one(A_BY, "A_BY"),
        one(A_WRITER, "A_WRITER"),
        F_BODY1,
    ],
};
static S_QUESTION_BODY: Schema = Schema {
    what: "QUESTION's body",
    fields: &[one(0x81, "id"), one(0x83, "via"), one(0x85, "deadline_ms")],
};
static S_REPLY: Schema = Schema {
    what: "REPLY",
    fields: &[
        F_REQ,
        one(A_QUERY, "A_QUERY"),
        opt(A_VALUE, "A_VALUE"),
        opt(H_REASON, "H_REASON"),
        opt(H_TEXT, "H_TEXT"),
    ],
};
static S_CREATE: Schema = Schema {
    what: "CREATE",
    fields: &[F_REQ, one(A_SHARING, "A_SHARING")],
};
static S_REQ_SPACE: Schema = Schema {
    what: "a request for a space",
    fields: &[F_REQ, F_SPACE],
};
static S_INVITE: Schema = Schema {
    what: "INVITE",
    fields: &[F_REQ, F_SPACE, F_BODY],
};
static S_INVITE_BODY: Schema = Schema {
    what: "INVITE's body",
    fields: &[opt(0x81, "role"), opt(0x83, "for_s"), opt(0x85, "tries")],
};
static S_CODE: Schema = Schema {
    what: "an invitation code",
    fields: &[F_REQ, one(A_INVITE_CODE, "A_INVITE_CODE")],
};
static S_SPACES_ARE: Schema = Schema {
    what: "SPACES_ARE",
    fields: &[F_REQ, many(H_SPACE, "H_SPACE"), opt(A_MORE, "A_MORE")],
};
static S_SPACE_STATE: Schema = Schema {
    what: "SPACE_STATE",
    fields: &[opt(H_REQ, "H_REQ"), F_SPACE, F_BODY1],
};
static S_STATE_BODY: Schema = Schema {
    what: "SPACE_STATE's body",
    fields: &[
        one(0x81, "owner"),
        opt(0x83, "writers"),
        opt(0x85, "readers"),
        opt(0x87, "anyone"),
        opt(0x89, "known"),
        opt(0x8B, "ready"),
        opt(0x8D, "holds_key"),
        opt(0x8F, "epoch"),
        opt(0x91, "owner_device_ok"),
        opt(0x92, "owner_device_why"),
        opt(0x95, "unclean"),
        opt(0x97, "rolled_back"),
        opt(0x99, "rollbacks"),
        opt(0x9B, "writer"),
        one(0x9D, "right"),
    ],
};
static S_EPOCH: Schema = Schema {
    what: "an epoch",
    fields: &[one(0x81, "device"), one(0x83, "seq"), opt(0x85, "complete")],
};
static S_CHANGE: Schema = Schema {
    what: "CHANGE",
    fields: &[F_REQ, F_SPACE, F_BODY],
};
static S_CHANGE_BODY: Schema = Schema {
    what: "CHANGE's body",
    fields: &[
        opt(0x81, "add_writers"),
        opt(0x83, "add_readers"),
        opt(0x85, "remove"),
    ],
};
static S_RELEASE: Schema = Schema {
    what: "RELEASE",
    fields: &[F_SPACE],
};
static S_VERIFY: Schema = Schema {
    what: "VERIFY",
    fields: &[F_REQ, F_SPACE, one(A_VALUE, "A_VALUE")],
};
static S_VERIFIED: Schema = Schema {
    what: "VERIFIED",
    fields: &[F_REQ, F_BODY1],
};
static S_VERIFIED_BODY: Schema = Schema {
    what: "VERIFIED's body",
    fields: &[
        one(0x81, "space"),
        one(0x83, "query_id"),
        one(0x85, "asker"),
        one(0x87, "asker_device"),
        one(0x89, "server_person"),
        one(0x8B, "server"),
        opt(0x8D, "path"),
        opt(0x8F, "query"),
        one(0x91, "signed_at"),
        one(0x93, "answer"),
    ],
};
static S_PROVEN: Schema = Schema {
    what: "a proven answer",
    fields: &[
        one(0x81, "kind"),
        opt(0x83, "bytes"),
        opt(0x85, "code"),
        opt(0x87, "text"),
        opt(0x89, "max"),
    ],
};

// -- R9's schemas ------------------------------------------------------------------------------

const F_ID: Field = one(H_ID, "H_ID");
/// A notice, or a one-way record: `H_REQ` may be there, and only as 0.
const F_NOTICE_REQ: Field = opt(H_REQ, "H_REQ");
const F_TEXT: Field = opt(H_TEXT, "H_TEXT");
const F_KEY: Field = one(H_KEY, "H_KEY");
const F_KEY_EPOCH: Field = one(H_KEY_EPOCH, "H_KEY_EPOCH");
const F_REASON: Field = one(H_REASON, "H_REASON");

static S_CHAN_OPEN: Schema = Schema {
    what: "CHAN_OPEN",
    fields: &[
        F_REQ,
        F_SPACE,
        one(H_MODE, "H_MODE"),
        one(H_RING_NAME, "H_RING_NAME"),
        one(H_RING_SECRET, "H_RING_SECRET"),
        one(H_RELAY_SECRET, "H_RELAY_SECRET"),
        one(H_FRAME_MAX, "H_FRAME_MAX"),
    ],
};
static S_CHAN_OPENED: Schema = Schema {
    what: "CHAN_OPENED",
    fields: &[
        F_REQ,
        F_ID,
        one(H_SLOT, "H_SLOT"),
        F_KEY,
        F_KEY_EPOCH,
        one(H_AEAD, "H_AEAD"),
        one(H_CKPT_MS, "H_CKPT_MS"),
        one(H_LIMITS, "H_LIMITS"),
        opt(H_WITNESS, "H_WITNESS"),
    ],
};
static S_LIMITS: Schema = Schema {
    what: "H_LIMITS",
    fields: &[
        one(0x81, "frame_max"),
        one(0x83, "outstanding"),
        one(0x85, "sign_ms"),
        one(0x87, "list_max"),
        one(0x89, "span_max"),
        one(0x8B, "silent_ms"),
    ],
};
static S_CHAN_STATE_ASK: Schema = Schema {
    what: "CHAN_STATE_ASK",
    fields: &[F_REQ, F_ID],
};
static S_CHAN_STATE: Schema = Schema {
    what: "CHAN_STATE",
    fields: &[
        F_REQ,
        F_ID,
        one(H_SEQ, "H_SEQ"),
        opt(H_TABLE, "H_TABLE"),
        opt(H_WINDOW, "H_WINDOW"),
    ],
};
static S_TABLE_GROUP: Schema = Schema {
    what: "H_TABLE",
    fields: &[many(chan_wire::S_BIND, "S_BIND")],
};
static S_BIND_GROUP: Schema = Schema {
    what: "a bind",
    fields: &[
        one(chan_wire::B_ID, "B_ID"),
        one(chan_wire::B_NAME, "B_NAME"),
    ],
};
static S_WINDOW_GROUP: Schema = Schema {
    what: "H_WINDOW",
    fields: &[
        one(chan_wire::W_MESSAGES, "W_MESSAGES"),
        one(chan_wire::W_BYTES, "W_BYTES"),
        one(chan_wire::W_MS, "W_MS"),
    ],
};
static S_CKPT_SIGN: Schema = Schema {
    what: "CKPT_SIGN",
    fields: &[
        F_REQ,
        F_ID,
        F_KEY_EPOCH,
        one(H_MESSAGE, "H_MESSAGE"),
        one(H_OCTETS, "H_OCTETS"),
        opt(H_LIST, "H_LIST"),
    ],
};
static S_CKPT_SIGNED: Schema = Schema {
    what: "CKPT_SIGNED",
    fields: &[F_REQ, F_ID, one(H_SIGNATURE, "H_SIGNATURE")],
};
static S_CKPT_REFUSED: Schema = Schema {
    what: "CKPT_REFUSED",
    fields: &[F_REQ, F_ID, F_REASON, F_TEXT, opt(H_RETRY, "H_RETRY")],
};
static S_RECEIVER_ADDED: Schema = Schema {
    what: "RECEIVER_ADDED",
    fields: &[
        F_NOTICE_REQ,
        F_ID,
        one(H_WELCOME, "H_WELCOME"),
        opt(H_SINCE, "H_SINCE"),
    ],
};
static S_REKEY: Schema = Schema {
    what: "REKEY",
    fields: &[F_NOTICE_REQ, F_ID, F_KEY, F_KEY_EPOCH],
};
static S_READ_REKEY: Schema = Schema {
    what: "READ_REKEY",
    fields: &[F_NOTICE_REQ, F_ID, F_KEY, F_KEY_EPOCH],
};
static S_CHAN_CLOSE: Schema = Schema {
    what: "CHAN_CLOSE",
    fields: &[F_NOTICE_REQ, F_ID],
};
static S_CHAN_END: Schema = Schema {
    what: "CHAN_END",
    fields: &[F_NOTICE_REQ, F_ID, F_REASON, F_TEXT],
};
static S_READ_OPEN: Schema = Schema {
    what: "READ_OPEN",
    fields: &[
        F_REQ,
        F_SPACE,
        opt(H_SENDER, "H_SENDER"),
        many(H_MODE, "H_MODE"),
        opt(H_PREFIX, "H_PREFIX"),
        opt(H_TRUST, "H_TRUST"),
        opt(H_SLOT, "H_SLOT"),
    ],
};
static S_READ_OPENED: Schema = Schema {
    what: "READ_OPENED",
    fields: &[
        F_REQ,
        F_ID,
        one(H_SLOT, "H_SLOT"),
        opt(H_SLOTS, "H_SLOTS"),
        one(H_SENDER, "H_SENDER"),
        one(H_PERSON, "H_PERSON"),
        one(H_MODE, "H_MODE"),
        F_KEY,
        F_KEY_EPOCH,
        one(H_AEAD, "H_AEAD"),
        one(H_CKPT_MS, "H_CKPT_MS"),
        one(H_SENDER_KEY, "H_SENDER_KEY"),
        one(H_RING, "H_RING"),
        one(H_SEQ, "H_SEQ"),
        opt(H_TABLE, "H_TABLE"),
        opt(H_WINDOW, "H_WINDOW"),
        one(H_FRAME_MAX, "H_FRAME_MAX"),
        one(H_LIFETIME, "H_LIFETIME"),
    ],
};
static S_RING: Schema = Schema {
    what: "H_RING",
    fields: &[
        one(H_RING_NAME, "H_RING_NAME"),
        one(H_RING_SECRET, "H_RING_SECRET"),
        one(0x81, "owner"),
        one(0x83, "tag"),
    ],
};
static S_READ_END: Schema = Schema {
    what: "READ_END",
    fields: &[
        F_REQ,
        opt(H_ID, "H_ID"),
        opt(H_SLOT, "H_SLOT"),
        F_REASON,
        F_TEXT,
    ],
};
static S_EVIDENCE: Schema = Schema {
    what: "EVIDENCE",
    fields: &[F_NOTICE_REQ, F_ID, one(H_EVIDENCE, "H_EVIDENCE")],
};
static S_READ_CLOSE: Schema = Schema {
    what: "READ_CLOSE",
    fields: &[F_REQ],
};

/// The schema of a record type of R6 or R9.
fn schema_of(ty: u64) -> Option<&'static Schema> {
    Some(match ty {
        HELLO => &S_HELLO,
        WELCOME => &S_WELCOME,
        REFUSED => &S_REFUSED,
        DONE => &S_DONE,
        GRANT_CHANGED => &S_GRANT_CHANGED,
        HOLDER_LEAVING | BYE => &S_NONE,
        PUT => &S_PUT,
        PUT_MANY => &S_PUT_MANY,
        KEPT => &S_KEPT,
        KEPT_ENTRY | EARLIER => &S_KEPT_ENTRY,
        FORGET => &S_FORGET,
        FORGOTTEN => &S_FORGOTTEN,
        KEPT_IS => &S_KEPT_IS,
        WATCH => &S_WATCH,
        ITEM => &S_ITEM,
        NOTICE => &S_NOTICE,
        UNWATCH | UNSERVE | SPACES => &S_UNWATCH,
        SERVE => &S_SERVE,
        QUESTION => &S_QUESTION,
        REPLY => &S_REPLY,
        CREATE => &S_CREATE,
        SPACE_IS | OPEN => &S_REQ_SPACE,
        INVITE => &S_INVITE,
        CODE_IS | JOIN => &S_CODE,
        SPACES_ARE => &S_SPACES_ARE,
        SPACE_STATE => &S_SPACE_STATE,
        CHANGE => &S_CHANGE,
        RELEASE => &S_RELEASE,
        VERIFY => &S_VERIFY,
        VERIFIED => &S_VERIFIED,
        CHAN_OPEN => &S_CHAN_OPEN,
        CHAN_OPENED => &S_CHAN_OPENED,
        CHAN_STATE_ASK => &S_CHAN_STATE_ASK,
        CHAN_STATE => &S_CHAN_STATE,
        CKPT_SIGN => &S_CKPT_SIGN,
        CKPT_SIGNED => &S_CKPT_SIGNED,
        CKPT_REFUSED => &S_CKPT_REFUSED,
        RECEIVER_ADDED => &S_RECEIVER_ADDED,
        REKEY => &S_REKEY,
        CHAN_CLOSE => &S_CHAN_CLOSE,
        CHAN_END => &S_CHAN_END,
        READ_OPEN => &S_READ_OPEN,
        READ_OPENED => &S_READ_OPENED,
        READ_REKEY => &S_READ_REKEY,
        READ_END => &S_READ_END,
        EVIDENCE => &S_EVIDENCE,
        READ_CLOSE => &S_READ_CLOSE,
        _ => return None,
    })
}

/// The fields of one level, checked against its schema.
pub(super) struct Found {
    items: Vec<(u64, Bytes)>,
}

impl Found {
    /// The first field of type `ty`.
    pub(super) fn one(&self, ty: u64) -> Option<&Bytes> {
        self.items.iter().find(|(t, _)| *t == ty).map(|(_, v)| v)
    }

    /// Every field of type `ty`, in order.
    fn all(&self, ty: u64) -> impl Iterator<Item = &Bytes> {
        self.items
            .iter()
            .filter(move |(t, _)| *t == ty)
            .map(|(_, v)| v)
    }

    /// The field of type `ty`, which the schema made `One`.
    fn must(&self, ty: u64) -> Result<&Bytes, WireError> {
        self.one(ty).ok_or(bad("a required field is missing"))
    }
}

/// Read the fields of `value` against `schema`: a field it lists is kept (once, or up to
/// [`LIST_MAX`] times), an even one it does not list is skipped, an odd one is refused. `depth`
/// is the nesting of the group: 1 for the fields of a record.
pub(super) fn scan(
    value: Bytes,
    schema: &'static Schema,
    depth: usize,
) -> Result<Found, WireError> {
    if depth > NESTING_MAX {
        return Err(WireError::TooDeep { max: NESTING_MAX });
    }
    let mut seen = [0usize; 32];
    debug_assert!(schema.fields.len() <= seen.len());
    let mut items = Vec::new();
    let mut r = TlvReader::new(value);
    while !r.is_empty() {
        let (ty, v) = r.read_tlv().map_err(|_| {
            WireError::NotTlv("a field is cut short, or its type or length is not minimal")
        })?;
        match schema.fields.iter().position(|f| f.ty == ty) {
            Some(i) => {
                let field = &schema.fields[i];
                seen[i] += 1;
                match field.card {
                    Card::One | Card::Opt if seen[i] > 1 => {
                        return Err(WireError::Duplicate {
                            record: schema.what,
                            field: field.name,
                        });
                    }
                    Card::Many if seen[i] > LIST_MAX => {
                        return Err(WireError::TooMany {
                            what: field.name,
                            count: seen[i],
                            max: LIST_MAX,
                        });
                    }
                    _ => {}
                }
                items.push((ty, v));
            }
            None if ty % 2 == 0 => {}
            None if is_assigned(ty) => {
                return Err(WireError::NotInSchema {
                    record: schema.what,
                    field: ty,
                });
            }
            None => return Err(WireError::UnknownCritical(ty)),
        }
    }
    for (i, field) in schema.fields.iter().enumerate() {
        if field.card == Card::One && seen[i] == 0 {
            return Err(WireError::Missing {
                record: schema.what,
                field: field.name,
            });
        }
    }
    Ok(Found { items })
}

// -- Reading values ----------------------------------------------------------------------------

fn nni(v: &Bytes) -> Result<u64, WireError> {
    if !matches!(v.len(), 1 | 2 | 4 | 8) {
        return Err(bad("a number is 1, 2, 4 or 8 octets"));
    }
    Ok(v.iter().fold(0u64, |n, &b| n << 8 | u64::from(b)))
}

fn nni_max(v: &Bytes, max: u64, what: &'static str) -> Result<u64, WireError> {
    let n = nni(v)?;
    if n > max {
        return Err(bad(what));
    }
    Ok(n)
}

fn nni_u32(v: &Bytes) -> Result<u32, WireError> {
    nni_max(
        v,
        u64::from(u32::MAX),
        "a number over 4,294,967,295 where 32 bits are the limit",
    )
    .map(|n| n as u32)
}

fn flag(v: &Bytes) -> Result<(), WireError> {
    if v.is_empty() {
        Ok(())
    } else {
        Err(bad("a flag has no value"))
    }
}

fn text(v: &Bytes, min: usize, max: usize, what: &'static str) -> Result<String, WireError> {
    if v.len() > max {
        return Err(WireError::TooLarge {
            what,
            size: v.len(),
            max,
        });
    }
    if v.len() < min {
        return Err(bad("a text is shorter than its field allows"));
    }
    String::from_utf8(v.to_vec()).map_err(|_| bad("a text is not UTF-8"))
}

fn name_of(v: &Bytes, max: usize, what: &'static str) -> Result<Name, WireError> {
    if v.len() > max {
        return Err(WireError::TooLarge {
            what,
            size: v.len(),
            max,
        });
    }
    Name::decode(v.clone()).map_err(|_| bad("a name is a run of well-formed components"))
}

fn req_of(f: &Found) -> Result<u64, WireError> {
    let req = nni(f.must(H_REQ)?)?;
    if req == 0 {
        return Err(bad(
            "H_REQ 0 means a notice: a request or an answer names a request id other than 0",
        ));
    }
    Ok(req)
}

fn space_of(f: &Found) -> Result<Name, WireError> {
    name_of(f.must(H_SPACE)?, NAME_MAX, "a space name")
}

fn path_of(f: &Found) -> Result<Name, WireError> {
    name_of(f.must(A_PATH)?, PATH_MAX, "A_PATH")
}

fn bytes_of(v: &Bytes, max: usize, what: &'static str) -> Result<Bytes, WireError> {
    if v.len() > max {
        return Err(WireError::TooLarge {
            what,
            size: v.len(),
            max,
        });
    }
    Ok(v.clone())
}

fn entry_of(v: &Bytes, depth: usize) -> Result<EntryId, WireError> {
    let f = scan(v.clone(), &S_ENTRY, depth)?;
    let seq = nni(f.must(crate::wire::tlv::SEQ)?)?;
    let digest: [u8; 32] = f
        .must(crate::wire::tlv::DIGEST)?
        .as_ref()
        .try_into()
        .map_err(|_| bad("a digest is 32 octets"))?;
    let device = name_of(
        f.must(ndn_foundation_types::tlv_type::NAME)?,
        NAME_MAX,
        "an entry's device name",
    )?;
    Ok(EntryId {
        device,
        seq,
        digest,
    })
}

/// A list of `A_ENTRY`: the value of a group made of nothing else. `depth` is the group's.
fn entries_of(
    v: &Bytes,
    depth: usize,
    max: usize,
    what: &'static str,
) -> Result<Vec<EntryId>, WireError> {
    let f = scan(v.clone(), &S_ENTRIES, depth)?;
    list_of(&f, A_ENTRY, depth, max, what, entry_of)
}

fn list_of<T>(
    f: &Found,
    ty: u64,
    depth: usize,
    max: usize,
    what: &'static str,
    read: impl Fn(&Bytes, usize) -> Result<T, WireError>,
) -> Result<Vec<T>, WireError> {
    let count = f.all(ty).count();
    if count > max {
        return Err(WireError::TooMany { what, count, max });
    }
    f.all(ty).map(|v| read(v, depth + 1)).collect()
}

fn persons_of(v: &Bytes, depth: usize, what: &'static str) -> Result<Vec<Name>, WireError> {
    let f = scan(v.clone(), &S_PERSONS, depth)?;
    list_of(&f, A_PERSON, depth, LIST_MAX, what, |v, _| {
        name_of(v, NAME_MAX, "a person's name")
    })
}

fn blob_len_of(v: &Bytes) -> Result<u64, WireError> {
    let n = nni(v)?;
    if n == 0 || n > PAYLOAD_MAX {
        return Err(bad(
            "A_BLOB is the length of a blob: more than 0 and at most 64 MiB (a removal is an \
             empty A_VALUE)",
        ));
    }
    Ok(n)
}

fn value_of(f: &Found, inline_max: usize) -> Result<Value, WireError> {
    match (f.one(A_VALUE), f.one(A_BLOB)) {
        (Some(v), None) => Ok(Value::Inline(bytes_of(v, inline_max, "A_VALUE")?)),
        (None, Some(b)) => Ok(Value::Blob(blob_len_of(b)?)),
        (None, None) => Err(bad("a value is A_VALUE or A_BLOB, and this has neither")),
        (Some(_), Some(_)) => Err(bad("a value is A_VALUE or A_BLOB, not both")),
    }
}

fn one_blob(count: usize) -> Result<(), WireError> {
    if count > 1 {
        return Err(WireError::TooMany {
            what: "blobs in one record",
            count,
            max: 1,
        });
    }
    Ok(())
}

fn next_of(v: &Bytes) -> Result<NextStep, WireError> {
    Ok(match nni(v)? {
        0 => NextStep::None,
        1 => NextStep::RetryLater,
        2 => NextStep::AskOwner,
        3 => NextStep::UseOwnerDevice,
        4 => NextStep::FixLocal,
        5 => NextStep::FixName,
        6 => NextStep::FixRequest,
        _ => return Err(bad("A_NEXT is a NextStep by position, 0 to 6")),
    })
}

fn next_number(next: NextStep) -> u64 {
    match next {
        NextStep::None => 0,
        NextStep::RetryLater => 1,
        NextStep::AskOwner => 2,
        NextStep::UseOwnerDevice => 3,
        NextStep::FixLocal => 4,
        NextStep::FixName => 5,
        NextStep::FixRequest => 6,
    }
}

fn grant_of(v: &Bytes, depth: usize) -> Result<AppGrant, WireError> {
    let f = scan(v.clone(), &S_GRANT, depth)?;
    let known_by = KnownBy::from_number(nni(f.must(0x83)?)?)
        .ok_or(bad("known_by is 1 (the claimed name) or 2 (a Flatpak id)"))?;
    let spaces = list_of(
        &f,
        0x85,
        depth,
        LIST_MAX,
        "the spaces of a grant",
        |v, depth| {
            let g = scan(v.clone(), &S_SPACE_RIGHT, depth)?;
            let right = Right::from_number(nni(g.must(0x81)?)?)
                .ok_or(bad("a right is 1 (read), 2 (write) or 3 (own)"))?;
            Ok((space_of(&g)?, right))
        },
    )?;
    let prefixes = list_of(
        &f,
        0x8B,
        depth,
        LIST_MAX,
        "the prefixes of a grant",
        |v, depth| {
            let g = scan(v.clone(), &S_PREFIX_RIGHT, depth)?;
            let right = Right::from_number(nni(g.must(0x81)?)?)
                .ok_or(bad("a right is 1 (read), 2 (write) or 3 (own)"))?;
            Ok((
                name_of(g.must(0x83)?, NAME_MAX, "a prefix of a grant")?,
                right,
            ))
        },
    )?;
    Ok(AppGrant {
        app: text(f.must(0x81)?, 1, APP_MAX, "the app's name")?,
        known_by,
        spaces,
        prefixes,
        witness: match f.one(0x87) {
            Some(v) => flag(v).map(|()| true)?,
            None => false,
        },
        generation: nni(f.must(0x89)?)?,
    })
}

fn item_of(v: &Bytes, depth: usize) -> Result<WireItem, WireError> {
    let f = scan(v.clone(), &S_ITEM_GROUP, depth)?;
    let value = value_of(&f, INLINE_MAX)?;
    let removed = f.one(0x81).map(flag).transpose()?.is_some();
    if removed != matches!(&value, Value::Inline(b) if b.is_empty()) {
        return Err(bad(
            "an item is `removed` exactly when its value is empty inline",
        ));
    }
    Ok(WireItem {
        path: path_of(&f)?,
        value,
        by: name_of(f.must(A_BY)?, NAME_MAX, "A_BY")?,
        writer: name_of(f.must(A_WRITER)?, NAME_MAX, "A_WRITER")?,
        id: entry_of(f.must(A_ENTRY)?, depth + 1)?,
        winner: f.one(0x83).map(flag).transpose()?.is_some(),
        supersedes: match f.one(0x85) {
            Some(v) => entries_of(v, depth + 1, SUPERSEDES_MAX, "the heads an item supersedes")?,
            None => Vec::new(),
        },
        heads: match f.one(0x87) {
            Some(v) => {
                usize::try_from(nni(v)?).map_err(|_| bad("an item's heads is a count of heads"))?
            }
            None => 1,
        },
    })
}

fn via_of(v: &Bytes) -> Result<Via, WireError> {
    match nni(v)? {
        1 => Ok(Via::Signed),
        2 => Ok(Via::Sealed),
        _ => Err(bad("via is 1 (signed) or 2 (sealed)")),
    }
}

fn via_number(via: Via) -> u64 {
    match via {
        Via::Signed => 1,
        Via::Sealed => 2,
    }
}

fn refusal_of(v: &Bytes, depth: usize) -> Result<AppRefusal, WireError> {
    let f = scan(v.clone(), &S_REFUSAL, depth)?;
    Ok(AppRefusal {
        code: nni_max(
            f.must(0x81)?,
            u64::from(u16::MAX),
            "an app's refusal code is at most 65,535",
        )? as u16,
        text: match f.one(0x83) {
            Some(v) => text(v, 0, REFUSAL_TEXT_MAX, "an app's refusal text")?,
            None => String::new(),
        },
    })
}

fn answer_of(v: &Bytes, depth: usize) -> Result<WireAnswer, WireError> {
    let f = scan(v.clone(), &S_ANSWER, depth)?;
    Ok(WireAnswer {
        path: path_of(&f)?,
        value: bytes_of(f.must(A_VALUE)?, ANSWER_MAX, "an answer")?,
        by: name_of(f.must(A_BY)?, NAME_MAX, "A_BY")?,
        writer: name_of(f.must(A_WRITER)?, NAME_MAX, "A_WRITER")?,
        query: QueryId(nni(f.must(0x81)?)?),
        via: via_of(f.must(0x83)?)?,
        refusal: f.one(0x85).map(|v| refusal_of(v, depth + 1)).transpose()?,
        proof: f
            .one(0x87)
            .map(|v| bytes_of(v, PROOF_MAX, "a proof"))
            .transpose()?,
    })
}

fn verdict_of(v: &Bytes, depth: usize) -> Result<Verdict, WireError> {
    let f = scan(v.clone(), &S_VERDICT, depth)?;
    let name = |ty| {
        f.one(ty)
            .map(|v| name_of(v, NAME_MAX, "a verdict's name"))
            .transpose()
    };
    let number = |ty| f.one(ty).map(nni).transpose();
    Ok(Verdict {
        number: nni_max(f.must(0x81)?, 255, "a verdict's number is at most 255")? as u8,
        device: name(0x83)?,
        keeps_to: number(0x85)?,
        not_after: number(0x87)?,
        now: number(0x89)?,
        key: name(0x8B)?,
        since: number(0x8D)?,
        why: f
            .one(0x8F)
            .map(|v| text(v, 0, TEXT_MAX, "a verdict's why"))
            .transpose()?,
    })
}

// -- R9's values -------------------------------------------------------------------------------
//
// Each value is fixed by a golden vector in `r9_wire_tests.rs`. A reader and a writer share the
// `check` of what they bound, so that whatever the decoder accepts the encoder writes.

/// The octets of one item of a checkpoint's list: the frame's `seq0` (8, big-endian) and its
/// 16-octet hash, the pair a checkpoint's list holds (channel.md §15.2).
const LIST_ITEM_LEN: usize = 24;

fn array_of<const N: usize>(v: &Bytes, what: &'static str) -> Result<[u8; N], WireError> {
    v.as_ref().try_into().map_err(|_| bad(what))
}

/// `H_ID`: the 8 octets of a channel id, big-endian (as the session's `S_ID`).
fn id_of(f: &Found, ty: u64) -> Result<u64, WireError> {
    let id: [u8; 8] = array_of(f.must(ty)?, "H_ID is 8 octets: a channel id")?;
    Ok(u64::from_be_bytes(id))
}

fn secret_of(v: &Bytes) -> Result<Secret, WireError> {
    array_of(v, "a key or a secret is 32 octets").map(Secret)
}

/// A slot: a number of at most 65,535 (as the session's `S_SLOT`).
fn slot_of(v: &Bytes) -> Result<u16, WireError> {
    nni_max(
        v,
        u64::from(u16::MAX),
        "a slot is a number of at most 65,535",
    )
    .map(|n| n as u16)
}

fn reason_of(f: &Found) -> Result<u16, WireError> {
    nni_max(
        f.must(H_REASON)?,
        u64::from(u16::MAX),
        "H_REASON is at most 65,535",
    )
    .map(|n| n as u16)
}

/// `H_MODE`: 1 `Latest`, 2 `Reliable`, 3 `Window`; 4 (`Ask`) only where `ask` says a request may
/// carry it, so that the holder can refuse it by name.
fn mode_of(v: &Bytes, ask: bool) -> Result<ChannelMode, WireError> {
    match (nni(v)?, ask) {
        (1, _) => Ok(ChannelMode::Latest),
        (2, _) => Ok(ChannelMode::Reliable),
        (3, _) => Ok(ChannelMode::Window),
        (4, true) => Ok(ChannelMode::Ask),
        _ => Err(bad(
            "H_MODE is 1 (Latest), 2 (Reliable) or 3 (Window), and 4 (Ask) only in CHAN_OPEN",
        )),
    }
}

/// The modes of a `READ_OPEN`: a set of 1 to 3, one `H_MODE` each, strictly ascending so that a
/// set has one encoding.
fn modes_of(f: &Found) -> Result<Modes, WireError> {
    let mut modes = Modes {
        latest: false,
        reliable: false,
        window: false,
    };
    let mut last = 0;
    for v in f.all(H_MODE) {
        let m = nni(v)?;
        if m <= last || m > 3 {
            return Err(bad(
                "the modes of a READ_OPEN are Latest (1), Reliable (2) and Window (3), each at \
                 most once and in ascending order",
            ));
        }
        last = m;
        match m {
            1 => modes.latest = true,
            2 => modes.reliable = true,
            _ => modes.window = true,
        }
    }
    if last == 0 {
        return Err(bad("a READ_OPEN names at least one mode in H_MODE"));
    }
    Ok(modes)
}

fn aead_of(v: &Bytes) -> Result<Aead, WireError> {
    u8::try_from(nni(v)?)
        .ok()
        .and_then(Aead::from_code)
        .ok_or(bad("H_AEAD is 1 (AES-256-GCM) or 2 (ChaCha20-Poly1305)"))
}

fn trust_of(v: &Bytes) -> Result<Trust, WireError> {
    match nni(v)? {
        1 => Ok(Trust::Prompt),
        2 => Ok(Trust::Verified),
        _ => Err(bad("H_TRUST is 1 (Prompt) or 2 (Verified)")),
    }
}

fn flag_of(f: &Found, ty: u64) -> Result<bool, WireError> {
    Ok(f.one(ty).map(flag).transpose()?.is_some())
}

fn opt_text_of(f: &Found) -> Result<Option<String>, WireError> {
    f.one(H_TEXT)
        .map(|v| text(v, 0, TEXT_MAX, "H_TEXT").map(|s| crate::text::words(&s)))
        .transpose()
}

/// A notice, or a one-way record, names no request: `H_REQ` is absent or 0.
fn notice_req(f: &Found) -> Result<(), WireError> {
    if let Some(req) = f.one(H_REQ)
        && nni(req)? != 0
    {
        return Err(bad(
            "a notice names no request: H_REQ is 0 or absent (an H_REQ names the request a \
             record answers or makes)",
        ));
    }
    Ok(())
}

/// The items of a checkpoint's list: whole items, at most [`WITNESS_LIST_MAX`].
fn check_list(list: &[u8]) -> Result<(), WireError> {
    if !list.len().is_multiple_of(LIST_ITEM_LEN) {
        return Err(bad(
            "H_LIST is whole items of 24 octets each: the frame's seq0 (8, big-endian) and its \
             16-octet hash",
        ));
    }
    let count = list.len() / LIST_ITEM_LEN;
    if count > WITNESS_LIST_MAX {
        return Err(WireError::TooMany {
            what: "the items of a checkpoint's list",
            count,
            max: WITNESS_LIST_MAX,
        });
    }
    Ok(())
}

/// The live slots of a session: one to [`SLOTS_MAX`](chan_wire::SLOTS_MAX), none twice, the
/// session's own among them.
fn check_slots(slot: u16, slots: &[u16]) -> Result<(), WireError> {
    if slots.len() > chan_wire::SLOTS_MAX {
        return Err(WireError::TooMany {
            what: "the live slots of a session",
            count: slots.len(),
            max: chan_wire::SLOTS_MAX,
        });
    }
    if slots.is_empty()
        || !slots.contains(&slot)
        || slots
            .iter()
            .enumerate()
            .any(|(i, s)| slots[..i].contains(s))
    {
        return Err(bad(
            "a session's live slots are one to eight, none twice, with its own among them",
        ));
    }
    Ok(())
}

fn slots_of(v: &Bytes) -> Result<Vec<u16>, WireError> {
    if v.is_empty() || !v.len().is_multiple_of(2) {
        return Err(bad(
            "a list of slots is two octets for each slot, and at least one",
        ));
    }
    if v.len() / 2 > chan_wire::SLOTS_MAX {
        return Err(WireError::TooMany {
            what: "the live slots of a session",
            count: v.len() / 2,
            max: chan_wire::SLOTS_MAX,
        });
    }
    Ok(v.chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

/// A session's lifetime in seconds: 60 to 86,400, what a sender gives its asker.
fn check_lifetime(seconds: u64) -> Result<(), WireError> {
    if !(chan_wire::LIFETIME_MIN..=chan_wire::LIFETIME_MAX).contains(&seconds) {
        return Err(bad(
            "a session's lifetime is 60 to 86,400 seconds: a holder gives its asker's lifetime \
             clamped to that",
        ));
    }
    Ok(())
}

/// What a channel keeps for a window: each of 1 to what a channel may be asked to keep (the
/// `Window::MAX` of `chan::verbs`: 4,096 messages, 16 MiB, 5 minutes).
fn check_window(w: &Window) -> Result<(), WireError> {
    let max = crate::chan::verbs::Window::MAX;
    if (1..=max.messages as u64).contains(&w.messages)
        && (1..=max.bytes as u64).contains(&w.bytes)
        && (1..=max.age.as_millis() as u64).contains(&w.ms)
    {
        return Ok(());
    }
    Err(bad(
        "a window keeps 1 to 4,096 messages, 1 octet to 16 MiB and 1 ms to 5 minutes (a channel \
         clamps a larger one)",
    ))
}

fn window_of(v: &Bytes, depth: usize) -> Result<Window, WireError> {
    let g = scan(v.clone(), &S_WINDOW_GROUP, depth)?;
    let window = Window {
        messages: nni(g.must(chan_wire::W_MESSAGES)?)?,
        bytes: nni(g.must(chan_wire::W_BYTES)?)?,
        ms: nni(g.must(chan_wire::W_MS)?)?,
    };
    check_window(&window)?;
    Ok(window)
}

fn put_window(w: &mut W, window: &Window) -> Result<(), WireError> {
    check_window(window)?;
    group(w, H_WINDOW, |w| {
        put_nni(w, chan_wire::W_MESSAGES, window.messages);
        put_nni(w, chan_wire::W_BYTES, window.bytes);
        put_nni(w, chan_wire::W_MS, window.ms);
        Ok(())
    })
}

/// The binds of a name table: at most 64, each id once.
fn check_table(binds: &[Bind]) -> Result<(), WireError> {
    if binds.len() > chan_wire::TABLE_BINDS_MAX {
        return Err(WireError::TooMany {
            what: "a name table",
            count: binds.len(),
            max: chan_wire::TABLE_BINDS_MAX,
        });
    }
    if binds
        .iter()
        .enumerate()
        .any(|(i, b)| binds[..i].iter().any(|o| o.id == b.id))
    {
        return Err(bad("a name table binds each id once"));
    }
    Ok(())
}

/// `H_TABLE`'s value is `S_TABLE`'s: `S_BIND*` of `{ B_ID, B_NAME }`, at most 64 binds and 4 KiB.
fn table_of(v: &Bytes, depth: usize) -> Result<Vec<Bind>, WireError> {
    check_len(v.len(), chan_wire::TABLE_OCTETS_MAX, "a name table")?;
    let f = scan(v.clone(), &S_TABLE_GROUP, depth)?;
    let binds = list_of(
        &f,
        chan_wire::S_BIND,
        depth,
        chan_wire::TABLE_BINDS_MAX,
        "a name table",
        |b, depth| {
            let g = scan(b.clone(), &S_BIND_GROUP, depth)?;
            Ok(Bind {
                id: nni(g.must(chan_wire::B_ID)?)?,
                name: name_of(g.must(chan_wire::B_NAME)?, NAME_MAX, "a bind's name")?,
            })
        },
    )?;
    check_table(&binds)?;
    Ok(binds)
}

/// Write `H_TABLE`; an empty table is left out.
fn put_table(w: &mut W, binds: &[Bind]) -> Result<(), WireError> {
    check_table(binds)?;
    if binds.is_empty() {
        return Ok(());
    }
    let mut inner = TlvWriter::new();
    for bind in binds {
        group(&mut inner, chan_wire::S_BIND, |w| {
            put_nni(w, chan_wire::B_ID, bind.id);
            put_name(w, chan_wire::B_NAME, &bind.name, NAME_MAX, "a bind's name")
        })?;
    }
    let octets = inner.finish();
    put_bytes(
        w,
        H_TABLE,
        &octets,
        chan_wire::TABLE_OCTETS_MAX,
        "a name table",
    )
}

impl ChanLimits {
    fn check(&self) -> Result<(), WireError> {
        if self.frame_max == 0 || self.outstanding == 0 || self.sign_ms == 0 || self.silent_ms == 0
        {
            return Err(bad("a limit of a channel is above 0"));
        }
        if self.list_max == 0 || self.list_max as usize > WITNESS_LIST_MAX {
            return Err(bad(
                "the most frames of a checkpoint is 1 to 4,096 (SHAPES-RING §6.3)",
            ));
        }
        if self.span_max == 0 || self.span_max > CKPT_SPAN_MAX {
            return Err(bad(
                "the most a checkpoint's range may rise is 1 to 2^24 (SHAPES-RING §6.3)",
            ));
        }
        Ok(())
    }
}

fn limits_of(v: &Bytes, depth: usize) -> Result<ChanLimits, WireError> {
    let g = scan(v.clone(), &S_LIMITS, depth)?;
    let limits = ChanLimits {
        frame_max: nni_u32(g.must(0x81)?)?,
        outstanding: nni_u32(g.must(0x83)?)?,
        sign_ms: nni_u32(g.must(0x85)?)?,
        list_max: nni_u32(g.must(0x87)?)?,
        span_max: nni(g.must(0x89)?)?,
        silent_ms: nni_u32(g.must(0x8B)?)?,
    };
    limits.check()?;
    Ok(limits)
}

fn put_limits(w: &mut W, limits: &ChanLimits) -> Result<(), WireError> {
    limits.check()?;
    group(w, H_LIMITS, |w| {
        put_nni(w, 0x81, u64::from(limits.frame_max));
        put_nni(w, 0x83, u64::from(limits.outstanding));
        put_nni(w, 0x85, u64::from(limits.sign_ms));
        put_nni(w, 0x87, u64::from(limits.list_max));
        put_nni(w, 0x89, limits.span_max);
        put_nni(w, 0x8B, u64::from(limits.silent_ms));
        Ok(())
    })
}

fn ring_of(v: &Bytes, depth: usize) -> Result<RingAddress, WireError> {
    let g = scan(v.clone(), &S_RING, depth)?;
    let owner = match nni(g.must(0x81)?)? {
        1 => RingOwner::Origin,
        2 => RingOwner::Relay,
        _ => return Err(bad("a ring's owner is 1 (origin) or 2 (relay)")),
    };
    Ok(RingAddress {
        name: name_of(g.must(H_RING_NAME)?, NAME_MAX, "a ring's name")?,
        secret: secret_of(g.must(H_RING_SECRET)?)?,
        owner,
        tag: array_of(g.must(0x83)?, "a ring's tag is 8 octets")?,
    })
}

fn put_ring(w: &mut W, ring: &RingAddress) -> Result<(), WireError> {
    group(w, H_RING, |w| {
        put_name(w, H_RING_NAME, &ring.name, NAME_MAX, "a ring's name")?;
        w.write_tlv(H_RING_SECRET, &ring.secret.0);
        put_nni(
            w,
            0x81,
            match ring.owner {
                RingOwner::Origin => 1,
                RingOwner::Relay => 2,
            },
        );
        w.write_tlv(0x83, &ring.tag);
        Ok(())
    })
}

fn put_id(w: &mut W, id: u64) {
    w.write_tlv(H_ID, &id.to_be_bytes());
}

fn put_opt_text(w: &mut W, text: Option<&String>) -> Result<(), WireError> {
    match text {
        Some(t) => put_text(w, H_TEXT, t, 0, TEXT_MAX, "H_TEXT"),
        None => Ok(()),
    }
}

fn put_modes(w: &mut W, modes: &Modes) -> Result<(), WireError> {
    if !(modes.latest || modes.reliable || modes.window) {
        return Err(bad("a READ_OPEN names at least one mode in H_MODE"));
    }
    for (on, code) in [(modes.latest, 1), (modes.reliable, 2), (modes.window, 3)] {
        if on {
            put_nni(w, H_MODE, code);
        }
    }
    Ok(())
}

impl ChanOpen {
    fn check(&self) -> Result<(), WireError> {
        if self.ring_secret == self.relay_secret {
            return Err(bad(
                "the audience secret and the relay secret of a ring differ: the relay slot's \
                 secret opens the ring as the forwarder",
            ));
        }
        Ok(())
    }
}

impl ChanOpened {
    fn check(&self) -> Result<(), WireError> {
        if self.slot == 0 {
            return Err(bad(
                "the slot of a delegated channel is 1 or more: slot 0 is the holder's own",
            ));
        }
        self.limits.check()
    }
}

impl ChanState {
    fn check(&self) -> Result<(), WireError> {
        check_table(&self.table)?;
        self.window.as_ref().map_or(Ok(()), check_window)
    }
}

impl CkptSign {
    fn check(&self) -> Result<(), WireError> {
        self.list.as_deref().map_or(Ok(()), check_list)
    }
}

impl ChanEnd {
    fn check(&self) -> Result<(), WireError> {
        if !self.reason.in_chan_end() {
            return Err(bad(
                "that is not a reason a CHAN_END gives (143, 144, 160, 161)",
            ));
        }
        Ok(())
    }
}

impl ReadOpened {
    fn check(&self) -> Result<(), WireError> {
        if self.mode == ChannelMode::Ask {
            return Err(bad("a session carries Latest, Reliable or Window, not Ask"));
        }
        check_slots(self.slot, &self.slots)?;
        check_table(&self.table)?;
        self.window.as_ref().map_or(Ok(()), check_window)?;
        check_lifetime(self.lifetime)
    }
}

impl ReadEnd {
    fn check(&self) -> Result<(), WireError> {
        if !self.reason.in_read_end() {
            return Err(bad(
                "that is not a reason a READ_END gives (143, 144, 160, 162, 163, 164)",
            ));
        }
        if self.slot.is_some() && self.id.is_none() {
            return Err(bad("a READ_END names a slot of a channel: with its H_ID"));
        }
        Ok(())
    }
}

/// Which fields a [`Detail`] has, as bits.
mod has {
    pub(super) const NAME: u32 = 1;
    pub(super) const SPACE: u32 = 2;
    pub(super) const LIMIT: u32 = 4;
    pub(super) const SIZE: u32 = 8;
    pub(super) const MAX: u32 = 16;
    pub(super) const WHAT: u32 = 32;
    pub(super) const RETRY: u32 = 64;
    pub(super) const VERDICT: u32 = 128;
    pub(super) const MISSED: u32 = 256;
    pub(super) const HIDDEN: u32 = 512;
    pub(super) const COUNTS: u32 = 1024;
    pub(super) const PATH: u32 = 2048;
    pub(super) const ENTRIES: u32 = 4096;
    pub(super) const WRITER: u32 = 8192;
    pub(super) const TEXT: u32 = 16384;
}

impl Detail {
    /// The fields present, as bits of [`has`].
    fn present(&self) -> u32 {
        let bit = |present: bool, b: u32| if present { b } else { 0 };
        bit(self.name.is_some(), has::NAME)
            | bit(self.space.is_some(), has::SPACE)
            | bit(self.limit.is_some(), has::LIMIT)
            | bit(self.size.is_some(), has::SIZE)
            | bit(self.max.is_some(), has::MAX)
            | bit(self.what.is_some(), has::WHAT)
            | bit(self.retry_after_ms.is_some(), has::RETRY)
            | bit(self.verdict.is_some(), has::VERDICT)
            | bit(self.missed.is_some(), has::MISSED)
            | bit(self.hidden.is_some(), has::HIDDEN)
            | bit(self.counts.is_some(), has::COUNTS)
            | bit(self.path.is_some(), has::PATH)
            | bit(!self.entries.is_empty(), has::ENTRIES)
            | bit(self.writer.is_some(), has::WRITER)
            | bit(self.text.is_some(), has::TEXT)
    }

    /// Refuse a field the notice does not use.
    fn only(&self, allowed: u32) -> Result<(), WireError> {
        if self.present() & !allowed != 0 {
            return Err(bad("a notice carries a detail field it does not use"));
        }
        Ok(())
    }
}

/// An `A_DETAIL` and, for a notice 8, the `H_REASON` and `A_NEXT` inside it.
fn detail_of(
    v: &Bytes,
    depth: usize,
) -> Result<(Detail, Option<u64>, Option<NextStep>), WireError> {
    let f = scan(v.clone(), &S_DETAIL, depth)?;
    let name = |ty, what| f.one(ty).map(|v| name_of(v, NAME_MAX, what)).transpose();
    let number = |ty| f.one(ty).map(nni).transpose();
    let counts = match f.one(0x95) {
        None => None,
        Some(v) if v.len() == 24 => {
            let mut c = [0u32; 6];
            for (slot, chunk) in c.iter_mut().zip(v.chunks_exact(4)) {
                *slot = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            }
            Some(c)
        }
        Some(_) => return Err(bad("counts are six numbers of 4 octets")),
    };
    let detail = Detail {
        name: name(0x81, "a detail's name")?,
        space: name(0x83, "a detail's space")?,
        limit: number(0x85)?,
        size: number(0x87)?,
        max: number(0x89)?,
        what: f
            .one(0x8B)
            .map(|v| text(v, 0, TEXT_MAX, "a detail's what"))
            .transpose()?,
        retry_after_ms: number(0x8D)?,
        verdict: f.one(0x8F).map(|v| verdict_of(v, depth + 1)).transpose()?,
        missed: number(0x91)?,
        hidden: number(0x93)?,
        counts,
        path: f
            .one(A_PATH)
            .map(|v| name_of(v, PATH_MAX, "A_PATH"))
            .transpose()?,
        entries: list_of(
            &f,
            A_ENTRY,
            depth,
            LIST_MAX,
            "the entries of a detail",
            entry_of,
        )?,
        writer: name(A_WRITER, "A_WRITER")?,
        text: f
            .one(H_TEXT)
            .map(|v| text(v, 0, TEXT_MAX, "H_TEXT").map(|s| crate::text::words(&s)))
            .transpose()?,
    };
    let reason = number(H_REASON)?;
    let next = f.one(A_NEXT).map(next_of).transpose()?;
    Ok((detail, reason, next))
}

fn counts_u32(c: &[u32; 6]) -> [u8; 24] {
    let mut out = [0u8; 24];
    for (chunk, n) in out.chunks_exact_mut(4).zip(c) {
        chunk.copy_from_slice(&n.to_be_bytes());
    }
    out
}

// -- Writing values ----------------------------------------------------------------------------

type W = TlvWriter;

fn put_nni(w: &mut W, ty: u64, v: u64) {
    crate::wire::write_nni(w, ty, v);
}

fn put_flag(w: &mut W, ty: u64) {
    w.write_tlv(ty, &[]);
}

fn name_octets(name: &Name) -> usize {
    name.components()
        .iter()
        .map(|c| tlv_size(c.typ, c.value.len()))
        .sum()
}

fn check_len(size: usize, max: usize, what: &'static str) -> Result<(), WireError> {
    if size > max {
        return Err(WireError::TooLarge { what, size, max });
    }
    Ok(())
}

fn put_name(
    w: &mut W,
    ty: u64,
    name: &Name,
    max: usize,
    what: &'static str,
) -> Result<(), WireError> {
    check_len(name_octets(name), max, what)?;
    w.write_nested(ty, |w| {
        for c in name.components() {
            w.write_tlv(c.typ, &c.value);
        }
    });
    Ok(())
}

fn put_text(
    w: &mut W,
    ty: u64,
    s: &str,
    min: usize,
    max: usize,
    what: &'static str,
) -> Result<(), WireError> {
    check_len(s.len(), max, what)?;
    if s.len() < min {
        return Err(bad("a text is shorter than its field allows"));
    }
    w.write_tlv(ty, s.as_bytes());
    Ok(())
}

fn put_bytes(
    w: &mut W,
    ty: u64,
    b: &[u8],
    max: usize,
    what: &'static str,
) -> Result<(), WireError> {
    check_len(b.len(), max, what)?;
    w.write_tlv(ty, b);
    Ok(())
}

fn put_req(w: &mut W, req: u64) -> Result<(), WireError> {
    if req == 0 {
        return Err(bad(
            "H_REQ 0 means a notice: a request or an answer names a request id other than 0",
        ));
    }
    put_nni(w, H_REQ, req);
    Ok(())
}

/// Write a group, keeping the error of its body.
fn group(
    w: &mut W,
    ty: u64,
    body: impl FnOnce(&mut W) -> Result<(), WireError>,
) -> Result<(), WireError> {
    let mut result = Ok(());
    w.write_nested(ty, |w| result = body(w));
    result
}

fn put_entry(w: &mut W, ty: u64, id: &EntryId) -> Result<(), WireError> {
    group(w, ty, |w| {
        put_name(
            w,
            ndn_foundation_types::tlv_type::NAME,
            &id.device,
            NAME_MAX,
            "an entry's device name",
        )?;
        put_nni(w, crate::wire::tlv::SEQ, id.seq);
        w.write_tlv(crate::wire::tlv::DIGEST, &id.digest);
        Ok(())
    })
}

fn put_entries(
    w: &mut W,
    ty: u64,
    ids: &[EntryId],
    max: usize,
    what: &'static str,
) -> Result<(), WireError> {
    if ids.len() > max {
        return Err(WireError::TooMany {
            what,
            count: ids.len(),
            max,
        });
    }
    group(w, ty, |w| {
        ids.iter().try_for_each(|id| put_entry(w, A_ENTRY, id))
    })
}

fn put_persons(w: &mut W, ty: u64, persons: &[Name], what: &'static str) -> Result<(), WireError> {
    if persons.len() > LIST_MAX {
        return Err(WireError::TooMany {
            what,
            count: persons.len(),
            max: LIST_MAX,
        });
    }
    group(w, ty, |w| {
        persons
            .iter()
            .try_for_each(|p| put_name(w, A_PERSON, p, NAME_MAX, "a person's name"))
    })
}

fn put_value(w: &mut W, value: &Value, inline_max: usize) -> Result<(), WireError> {
    match value {
        Value::Inline(b) => put_bytes(w, A_VALUE, b, inline_max, "A_VALUE"),
        Value::Blob(n) => {
            if *n == 0 || *n > PAYLOAD_MAX {
                return Err(bad(
                    "A_BLOB is the length of a blob: more than 0 and at most 64 MiB (a removal \
                     is an empty A_VALUE)",
                ));
            }
            put_nni(w, A_BLOB, *n);
            Ok(())
        }
    }
}

fn put_grant(w: &mut W, grant: &AppGrant) -> Result<(), WireError> {
    for (list, what) in [
        (&grant.spaces, "the spaces of a grant"),
        (&grant.prefixes, "the prefixes of a grant"),
    ] {
        if list.len() > LIST_MAX {
            return Err(WireError::TooMany {
                what,
                count: list.len(),
                max: LIST_MAX,
            });
        }
    }
    group(w, A_GRANT, |w| {
        put_text(w, 0x81, &grant.app, 1, APP_MAX, "the app's name")?;
        put_nni(w, 0x83, u64::from(grant.known_by.number()));
        for (space, right) in &grant.spaces {
            group(w, 0x85, |w| {
                put_name(w, H_SPACE, space, NAME_MAX, "a space name")?;
                put_nni(w, 0x81, u64::from(right.number()));
                Ok(())
            })?;
        }
        for (prefix, right) in &grant.prefixes {
            group(w, 0x8B, |w| {
                put_nni(w, 0x81, u64::from(right.number()));
                put_name(w, 0x83, prefix, NAME_MAX, "a prefix of a grant")?;
                Ok(())
            })?;
        }
        if grant.witness {
            put_flag(w, 0x87);
        }
        put_nni(w, 0x89, grant.generation);
        Ok(())
    })
}

fn put_item(w: &mut W, item: &WireItem) -> Result<(), WireError> {
    group(w, A_ITEM, |w| {
        put_name(w, A_PATH, &item.path, PATH_MAX, "A_PATH")?;
        put_value(w, &item.value, INLINE_MAX)?;
        put_name(w, A_BY, &item.by, NAME_MAX, "A_BY")?;
        put_name(w, A_WRITER, &item.writer, NAME_MAX, "A_WRITER")?;
        put_entry(w, A_ENTRY, &item.id)?;
        if matches!(&item.value, Value::Inline(b) if b.is_empty()) {
            put_flag(w, 0x81);
        }
        if item.winner {
            put_flag(w, 0x83);
        }
        if !item.supersedes.is_empty() {
            put_entries(
                w,
                0x85,
                &item.supersedes,
                SUPERSEDES_MAX,
                "the heads an item supersedes",
            )?;
        }
        if item.heads != 1 {
            put_nni(w, 0x87, item.heads as u64);
        }
        Ok(())
    })
}

fn put_answer(w: &mut W, a: &WireAnswer) -> Result<(), WireError> {
    group(w, A_ANSWER, |w| {
        put_name(w, A_PATH, &a.path, PATH_MAX, "A_PATH")?;
        put_bytes(w, A_VALUE, &a.value, ANSWER_MAX, "an answer")?;
        put_name(w, A_BY, &a.by, NAME_MAX, "A_BY")?;
        put_name(w, A_WRITER, &a.writer, NAME_MAX, "A_WRITER")?;
        put_nni(w, 0x81, a.query.0);
        put_nni(w, 0x83, via_number(a.via));
        if let Some(r) = &a.refusal {
            group(w, 0x85, |w| {
                put_nni(w, 0x81, u64::from(r.code));
                if !r.text.is_empty() {
                    put_text(
                        w,
                        0x83,
                        &r.text,
                        0,
                        REFUSAL_TEXT_MAX,
                        "an app's refusal text",
                    )?;
                }
                Ok(())
            })?;
        }
        if let Some(p) = &a.proof {
            put_bytes(w, 0x87, p, PROOF_MAX, "a proof")?;
        }
        Ok(())
    })
}

fn put_verdict(w: &mut W, v: &Verdict) -> Result<(), WireError> {
    group(w, 0x8F, |w| {
        put_nni(w, 0x81, u64::from(v.number));
        if let Some(d) = &v.device {
            put_name(w, 0x83, d, NAME_MAX, "a verdict's name")?;
        }
        for (ty, n) in [(0x85, v.keeps_to), (0x87, v.not_after), (0x89, v.now)] {
            if let Some(n) = n {
                put_nni(w, ty, n);
            }
        }
        if let Some(k) = &v.key {
            put_name(w, 0x8B, k, NAME_MAX, "a verdict's name")?;
        }
        if let Some(n) = v.since {
            put_nni(w, 0x8D, n);
        }
        if let Some(why) = &v.why {
            put_text(w, 0x8F, why, 0, TEXT_MAX, "a verdict's why")?;
        }
        Ok(())
    })
}

/// An `A_DETAIL`, with the `H_REASON` and `A_NEXT` of a notice 8 at its end when given.
fn put_detail(w: &mut W, d: &Detail, error: Option<(u16, NextStep)>) -> Result<(), WireError> {
    group(w, A_DETAIL, |w| {
        if let Some(n) = &d.name {
            put_name(w, 0x81, n, NAME_MAX, "a detail's name")?;
        }
        if let Some(n) = &d.space {
            put_name(w, 0x83, n, NAME_MAX, "a detail's space")?;
        }
        for (ty, n) in [(0x85, d.limit), (0x87, d.size), (0x89, d.max)] {
            if let Some(n) = n {
                put_nni(w, ty, n);
            }
        }
        if let Some(s) = &d.what {
            put_text(w, 0x8B, s, 0, TEXT_MAX, "a detail's what")?;
        }
        if let Some(n) = d.retry_after_ms {
            put_nni(w, 0x8D, n);
        }
        if let Some(v) = &d.verdict {
            put_verdict(w, v)?;
        }
        for (ty, n) in [(0x91, d.missed), (0x93, d.hidden)] {
            if let Some(n) = n {
                put_nni(w, ty, n);
            }
        }
        if let Some(c) = &d.counts {
            w.write_tlv(0x95, &counts_u32(c));
        }
        if let Some(p) = &d.path {
            put_name(w, A_PATH, p, PATH_MAX, "A_PATH")?;
        }
        if d.entries.len() > LIST_MAX {
            return Err(WireError::TooMany {
                what: "the entries of a detail",
                count: d.entries.len(),
                max: LIST_MAX,
            });
        }
        for id in &d.entries {
            put_entry(w, A_ENTRY, id)?;
        }
        if let Some(n) = &d.writer {
            put_name(w, A_WRITER, n, NAME_MAX, "A_WRITER")?;
        }
        if let Some(t) = &d.text {
            put_text(w, H_TEXT, t, 0, TEXT_MAX, "H_TEXT")?;
        }
        if let Some((reason, next)) = error {
            put_nni(w, H_REASON, u64::from(reason));
            put_nni(w, A_NEXT, next_number(next));
        }
        Ok(())
    })
}

// -- Encoding a record -------------------------------------------------------------------------

impl Record {
    /// The record's octets: one TLV, at most [`RECORD_MAX`]. Every limit is checked, so what
    /// this returns decodes to the same record.
    pub fn encode(&self) -> Result<Bytes, WireError> {
        if let Record::KeptIs(k) = self {
            one_blob(
                k.items
                    .iter()
                    .filter(|i| matches!(i.value, Value::Blob(_)))
                    .count(),
            )?;
            // The sum of the values is checked before any is copied: 1,024 items of 112 KiB
            // would otherwise be built before the record's own limit refuses them.
            let inline: usize = k
                .items
                .iter()
                .map(|i| match &i.value {
                    Value::Inline(b) => b.len(),
                    Value::Blob(_) => 0,
                })
                .sum();
            check_len(inline, RECORD_MAX, "a record")?;
        }
        let ty = self.record_type();
        let mut w = TlvWriter::new();
        let mut result = Ok(());
        w.write_nested(ty, |w| result = self.write_fields(w));
        result?;
        let out = w.finish();
        check_len(out.len(), RECORD_MAX, "a record")?;
        Ok(out)
    }

    fn write_fields(&self, w: &mut W) -> Result<(), WireError> {
        match self {
            Record::Hello(r) => {
                put_req(w, r.req)?;
                put_text(w, A_APP, &r.app, 1, APP_MAX, "the app's name")?;
                put_nni(w, A_VERSION, r.version);
                if r.agent {
                    group(w, A_BODY, |w| {
                        put_nni(w, 0x81, 1);
                        Ok(())
                    })?;
                }
            }
            Record::Welcome(r) => {
                put_req(w, r.req)?;
                put_name(w, A_PERSON, &r.person, NAME_MAX, "A_PERSON")?;
                put_name(w, A_DEVICE, &r.device, NAME_MAX, "A_DEVICE")?;
                group(w, A_HOLDER, |w| {
                    put_nni(w, 0x81, r.holder.kind as u64);
                    if r.holder.pid != 0 {
                        put_nni(w, 0x82, u64::from(r.holder.pid));
                    }
                    if r.holder.grace_ms != 0 {
                        put_nni(w, 0x84, u64::from(r.holder.grace_ms));
                    }
                    Ok(())
                })?;
                put_grant(w, &r.grant)?;
            }
            Record::Refused(r) => {
                put_req(w, r.req)?;
                put_nni(w, H_REASON, u64::from(r.reason));
                put_nni(w, A_NEXT, next_number(r.next));
                if let Some(t) = &r.text {
                    put_text(w, H_TEXT, t, 0, TEXT_MAX, "H_TEXT")?;
                }
                if let Some(ms) = r.retry_ms {
                    put_nni(w, H_RETRY, ms);
                }
                if let Some(d) = &r.detail {
                    put_detail(w, d, None)?;
                }
            }
            Record::Done(r) => {
                put_req(w, r.req)?;
                if let Some(id) = &r.entry {
                    put_entry(w, A_ENTRY, id)?;
                }
                if let Some(open) = &r.open {
                    group(w, A_BODY, |w| {
                        put_entries(w, 0x81, open, SUPERSEDES_MAX, "the open heads")
                    })?;
                }
            }
            Record::GrantChanged(r) => put_grant(w, &r.grant)?,
            Record::HolderLeaving | Record::Bye => {}
            Record::Put(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                put_name(w, A_PATH, &r.path, PATH_MAX, "A_PATH")?;
                put_value(w, &r.value, INLINE_MAX)?;
                if r.durable.is_some() || r.merged.is_some() || r.pieces {
                    group(w, A_BODY, |w| {
                        if let Some(durable) = r.durable {
                            put_nni(w, 0x81, if durable { 1 } else { 2 });
                        }
                        if let Some(merged) = &r.merged {
                            put_entries(
                                w,
                                0x83,
                                merged,
                                crate::MERGED_MAX,
                                "the heads a merge names",
                            )?;
                        }
                        if r.pieces {
                            put_flag(w, 0x87);
                        }
                        Ok(())
                    })?;
                }
            }
            Record::PutMany(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                if !(2..=crate::PUTS_MAX).contains(&r.puts.len()) {
                    return Err(WireError::TooMany {
                        what: "the puts of a PUT_MANY (2 at least)",
                        count: r.puts.len(),
                        max: crate::PUTS_MAX,
                    });
                }
                group(w, A_BODY, |w| {
                    r.puts.iter().try_for_each(|p| {
                        group(w, 0x81, |w| {
                            put_name(w, A_PATH, &p.path, PATH_MAX, "A_PATH")?;
                            put_bytes(w, A_VALUE, &p.bytes, PUT_MANY_VALUE_MAX, "A_VALUE")?;
                            // A flag, then the heads as `A_ENTRY`s beside it: a list group here
                            // would nest one deeper than `NESTING_MAX`.
                            if let Some(merged) = &p.merged {
                                if merged.len() > crate::MERGED_MAX {
                                    return Err(WireError::TooMany {
                                        what: "the heads a merge names",
                                        count: merged.len(),
                                        max: crate::MERGED_MAX,
                                    });
                                }
                                put_flag(w, 0x81);
                                merged.iter().try_for_each(|id| put_entry(w, A_ENTRY, id))?;
                            }
                            Ok(())
                        })
                    })
                })?;
            }
            Record::Kept(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                put_name(w, A_PATH, &r.path, PATH_MAX, "A_PATH")?;
                if r.all {
                    group(w, A_BODY, |w| {
                        put_flag(w, 0x81);
                        Ok(())
                    })?;
                }
            }
            Record::KeptEntry(KeptEntry {
                req,
                space,
                path,
                id,
            })
            | Record::Earlier(Earlier {
                req,
                space,
                path,
                id,
            }) => {
                put_req(w, *req)?;
                put_name(w, H_SPACE, space, NAME_MAX, "a space name")?;
                put_name(w, A_PATH, path, PATH_MAX, "A_PATH")?;
                put_entry(w, A_ENTRY, id)?;
            }
            Record::Forget(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                let below = match &r.which {
                    crate::space::Forget::Entries(ids) => {
                        if ids.is_empty() || ids.len() > FORGET_MAX {
                            return Err(WireError::TooMany {
                                what: "the entries a FORGET names (1 to 64)",
                                count: ids.len(),
                                max: FORGET_MAX,
                            });
                        }
                        ids.iter().try_for_each(|id| put_entry(w, A_ENTRY, id))?;
                        None
                    }
                    crate::space::Forget::Below {
                        path_prefix,
                        keep_last,
                    } => {
                        if !path_prefix.is_empty() {
                            put_name(w, A_PATH, path_prefix, PATH_MAX, "A_PATH")?;
                        }
                        Some(*keep_last)
                    }
                };
                if below.is_some() || r.allow_last_copy {
                    group(w, A_BODY, |w| {
                        if let Some(keep_last) = below {
                            put_flag(w, 0x81);
                            if keep_last > 0 {
                                put_nni(w, 0x83, u64::from(keep_last));
                            }
                        }
                        if r.allow_last_copy {
                            put_flag(w, 0x85);
                        }
                        Ok(())
                    })?;
                }
            }
            Record::Forgotten(r) => {
                put_req(w, r.req)?;
                let f = &r.forgotten;
                if f.entries.len() > FORGET_MAX {
                    return Err(WireError::TooMany {
                        what: "the entries a FORGOTTEN lists",
                        count: f.entries.len(),
                        max: FORGET_MAX,
                    });
                }
                f.entries
                    .iter()
                    .try_for_each(|id| put_entry(w, A_ENTRY, id))?;
                if f.pieces > 0 || f.last_copy_risk || f.more {
                    group(w, A_BODY, |w| {
                        if f.pieces > 0 {
                            put_nni(w, 0x81, f.pieces);
                        }
                        if f.last_copy_risk {
                            put_flag(w, 0x83);
                        }
                        if f.more {
                            put_flag(w, 0x85);
                        }
                        Ok(())
                    })?;
                }
            }
            Record::KeptIs(r) => {
                put_req(w, r.req)?;
                if r.items.len() > LIST_MAX {
                    return Err(WireError::TooMany {
                        what: "the items of a KEPT_IS",
                        count: r.items.len(),
                        max: LIST_MAX,
                    });
                }
                for item in &r.items {
                    put_item(w, item)?;
                }
                if r.more {
                    put_flag(w, A_MORE);
                }
            }
            Record::Watch(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                put_name(w, A_PATH, &r.path, PATH_MAX, "A_PATH")?;
                if r.below || r.heads != Heads::Winner || r.ask.is_some() || r.no_kept {
                    group(w, A_BODY, |w| {
                        if r.below {
                            put_flag(w, 0x81);
                        }
                        if r.heads == Heads::All {
                            put_nni(w, 0x83, 2);
                        }
                        if let Some(ask) = &r.ask {
                            put_ask(w, ask)?;
                        }
                        if r.no_kept {
                            put_flag(w, 0x87);
                        }
                        Ok(())
                    })?;
                }
            }
            Record::Item(r) => {
                put_req(w, r.req)?;
                match &r.item {
                    ItemBody::Kept(item) => put_item(w, item)?,
                    ItemBody::Answered(answer) => put_answer(w, answer)?,
                }
            }
            Record::Notice(r) => {
                put_req(w, r.req)?;
                put_notice(w, &r.notice)?;
            }
            Record::Unwatch(r) => put_req(w, r.req)?,
            Record::Serve(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                put_name(w, A_PATH, &r.prefix, PATH_MAX, "A_PATH")?;
            }
            Record::Question(r) => {
                put_req(w, r.req)?;
                put_nni(w, A_QUERY, r.ticket);
                put_name(w, A_PATH, &r.path, PATH_MAX, "A_PATH")?;
                put_bytes(w, A_VALUE, &r.query, QUERY_BYTES_MAX, "a query")?;
                put_name(w, A_BY, &r.by, NAME_MAX, "A_BY")?;
                put_name(w, A_WRITER, &r.writer, NAME_MAX, "A_WRITER")?;
                group(w, A_BODY, |w| {
                    put_nni(w, 0x81, r.id.0);
                    put_nni(w, 0x83, via_number(r.via));
                    put_nni(w, 0x85, u64::from(r.deadline_ms));
                    Ok(())
                })?;
            }
            Record::Reply(r) => {
                put_req(w, r.req)?;
                put_nni(w, A_QUERY, r.ticket);
                match &r.answer {
                    AppReply::Answer(b) => put_bytes(w, A_VALUE, b, ANSWER_MAX, "an answer")?,
                    AppReply::Refuse(refusal) => {
                        put_nni(w, H_REASON, u64::from(refusal.code));
                        if !refusal.text.is_empty() {
                            put_text(
                                w,
                                H_TEXT,
                                &refusal.text,
                                0,
                                REFUSAL_TEXT_MAX,
                                "an app's refusal text",
                            )?;
                        }
                    }
                    AppReply::Pass => {}
                }
            }
            Record::Create(r) => {
                put_req(w, r.req)?;
                if !(1..=3).contains(&r.sharing) {
                    return Err(bad("A_SHARING is 1 (private), 2 (shared) or 3 (public)"));
                }
                put_nni(w, A_SHARING, u64::from(r.sharing));
            }
            Record::SpaceIs(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
            }
            Record::Invite(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                let o = &r.offer;
                if o.role.is_some() || o.for_s.is_some() || o.tries.is_some() {
                    group(w, A_BODY, |w| {
                        if let Some(role) = o.role {
                            put_nni(w, 0x81, u64::from(role.number()));
                        }
                        if let Some(n) = o.for_s {
                            put_nni(w, 0x83, u64::from(n));
                        }
                        if let Some(n) = o.tries {
                            put_nni(w, 0x85, u64::from(n));
                        }
                        Ok(())
                    })?;
                }
            }
            Record::CodeIs(r) => {
                put_req(w, r.req)?;
                put_text(
                    w,
                    A_INVITE_CODE,
                    &r.code,
                    0,
                    INVITE_CODE_MAX,
                    "an invitation code",
                )?;
            }
            Record::Join(r) => {
                put_req(w, r.req)?;
                put_text(
                    w,
                    A_INVITE_CODE,
                    &r.code,
                    0,
                    INVITE_CODE_MAX,
                    "an invitation code",
                )?;
            }
            Record::Spaces(r) => put_req(w, r.req)?,
            Record::SpacesAre(r) => {
                put_req(w, r.req)?;
                if r.spaces.len() > LIST_MAX {
                    return Err(WireError::TooMany {
                        what: "the spaces of a SPACES_ARE",
                        count: r.spaces.len(),
                        max: LIST_MAX,
                    });
                }
                for space in &r.spaces {
                    put_name(w, H_SPACE, space, NAME_MAX, "a space name")?;
                }
                if r.more {
                    put_flag(w, A_MORE);
                }
            }
            Record::Open(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
            }
            Record::SpaceState(r) => {
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                put_state(w, &r.state)?;
            }
            Record::Change(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                let c = &r.change;
                if !(c.add_writers.is_empty() && c.add_readers.is_empty() && c.remove.is_empty()) {
                    group(w, A_BODY, |w| {
                        for (ty, list) in [
                            (0x81, &c.add_writers),
                            (0x83, &c.add_readers),
                            (0x85, &c.remove),
                        ] {
                            if !list.is_empty() {
                                put_persons(w, ty, list, "the persons of a change")?;
                            }
                        }
                        Ok(())
                    })?;
                }
            }
            Record::Release(r) => put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?,
            Record::Unserve(r) => put_req(w, r.req)?,
            Record::Verify(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                put_bytes(w, A_VALUE, &r.proof, PROOF_MAX, "a proof")?;
            }
            Record::Verified(r) => {
                put_req(w, r.req)?;
                put_verified(w, &r.answer)?;
            }
            Record::ChanOpen(r) => {
                r.check()?;
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                put_nni(w, H_MODE, r.mode.code());
                put_name(w, H_RING_NAME, &r.ring_name, NAME_MAX, "a ring's name")?;
                w.write_tlv(H_RING_SECRET, &r.ring_secret.0);
                w.write_tlv(H_RELAY_SECRET, &r.relay_secret.0);
                put_nni(w, H_FRAME_MAX, u64::from(r.frame_max));
            }
            Record::ChanOpened(r) => {
                r.check()?;
                put_req(w, r.req)?;
                put_id(w, r.id);
                put_nni(w, H_SLOT, u64::from(r.slot));
                w.write_tlv(H_KEY, &r.key.0);
                put_nni(w, H_KEY_EPOCH, u64::from(r.key_epoch));
                put_nni(w, H_AEAD, u64::from(r.aead.code()));
                put_nni(w, H_CKPT_MS, r.ckpt_ms);
                put_limits(w, &r.limits)?;
                if r.witness {
                    put_flag(w, H_WITNESS);
                }
            }
            Record::ChanStateAsk(r) => {
                put_req(w, r.req)?;
                put_id(w, r.id);
            }
            Record::ChanState(r) => {
                r.check()?;
                put_req(w, r.req)?;
                put_id(w, r.id);
                put_nni(w, H_SEQ, r.seq);
                put_table(w, &r.table)?;
                if let Some(window) = &r.window {
                    put_window(w, window)?;
                }
            }
            Record::CkptSign(r) => {
                r.check()?;
                put_req(w, r.req)?;
                put_id(w, r.id);
                put_nni(w, H_KEY_EPOCH, u64::from(r.key_epoch));
                w.write_tlv(H_MESSAGE, &r.message);
                put_nni(w, H_OCTETS, r.octets);
                if let Some(list) = &r.list {
                    w.write_tlv(H_LIST, list);
                }
            }
            Record::CkptSigned(r) => {
                put_req(w, r.req)?;
                put_id(w, r.id);
                w.write_tlv(H_SIGNATURE, &r.signature);
            }
            Record::CkptRefused(r) => {
                put_req(w, r.req)?;
                put_id(w, r.id);
                put_nni(w, H_REASON, u64::from(r.reason.number()));
                put_opt_text(w, r.text.as_ref())?;
                if let Some(ms) = r.retry_ms {
                    put_nni(w, H_RETRY, ms);
                }
            }
            Record::ReceiverAdded(r) => {
                put_id(w, r.id);
                let (code, since) = match r.welcome {
                    ReceiverWelcome::Fresh => (1, None),
                    ReceiverWelcome::Claim => (2, None),
                    ReceiverWelcome::Since(seq) => (3, Some(seq)),
                };
                put_nni(w, H_WELCOME, code);
                if let Some(seq) = since {
                    put_nni(w, H_SINCE, seq);
                }
            }
            Record::Rekey(r) => {
                put_id(w, r.id);
                w.write_tlv(H_KEY, &r.key.0);
                put_nni(w, H_KEY_EPOCH, u64::from(r.key_epoch));
            }
            Record::ChanClose(r) => put_id(w, r.id),
            Record::ChanEnd(r) => {
                r.check()?;
                put_id(w, r.id);
                put_nni(w, H_REASON, u64::from(r.reason.number()));
                put_opt_text(w, r.text.as_ref())?;
            }
            Record::ReadOpen(r) => {
                put_req(w, r.req)?;
                put_name(w, H_SPACE, &r.space, NAME_MAX, "a space name")?;
                if let Some(sender) = &r.sender {
                    put_name(w, H_SENDER, sender, NAME_MAX, "a sender's name")?;
                }
                put_modes(w, &r.modes)?;
                if !r.prefix.is_empty() {
                    put_name(w, H_PREFIX, &r.prefix, PATH_MAX, "H_PREFIX")?;
                }
                if r.trust == Trust::Verified {
                    put_nni(w, H_TRUST, 2);
                }
                if let Some(slot) = r.slot {
                    put_nni(w, H_SLOT, u64::from(slot));
                }
            }
            Record::ReadOpened(r) => {
                r.check()?;
                put_req(w, r.req)?;
                put_id(w, r.id);
                put_nni(w, H_SLOT, u64::from(r.slot));
                if r.slots != [r.slot] {
                    let octets: Vec<u8> = r.slots.iter().flat_map(|s| s.to_be_bytes()).collect();
                    w.write_tlv(H_SLOTS, &octets);
                }
                put_name(w, H_SENDER, &r.sender, NAME_MAX, "a sender's name")?;
                put_name(w, H_PERSON, &r.person, NAME_MAX, "a sender's person")?;
                put_nni(w, H_MODE, r.mode.code());
                w.write_tlv(H_KEY, &r.key.0);
                put_nni(w, H_KEY_EPOCH, u64::from(r.key_epoch));
                put_nni(w, H_AEAD, u64::from(r.aead.code()));
                put_nni(w, H_CKPT_MS, r.ckpt_ms);
                w.write_tlv(H_SENDER_KEY, &r.sender_key);
                put_ring(w, &r.ring)?;
                put_nni(w, H_SEQ, r.seq);
                put_table(w, &r.table)?;
                if let Some(window) = &r.window {
                    put_window(w, window)?;
                }
                put_nni(w, H_FRAME_MAX, u64::from(r.frame_max));
                put_nni(w, H_LIFETIME, r.lifetime);
            }
            Record::ReadRekey(r) => {
                put_id(w, r.id);
                w.write_tlv(H_KEY, &r.key.0);
                put_nni(w, H_KEY_EPOCH, u64::from(r.key_epoch));
            }
            Record::ReadEnd(r) => {
                r.check()?;
                put_req(w, r.req)?;
                if let Some(id) = r.id {
                    put_id(w, id);
                }
                if let Some(slot) = r.slot {
                    put_nni(w, H_SLOT, u64::from(slot));
                }
                put_nni(w, H_REASON, u64::from(r.reason.number()));
                put_opt_text(w, r.text.as_ref())?;
            }
            Record::Evidence(r) => {
                put_id(w, r.id);
                put_bytes(
                    w,
                    H_EVIDENCE,
                    &r.evidence.encode(),
                    RECORD_MAX,
                    "the evidence",
                )?;
            }
            Record::ReadClose(r) => put_req(w, r.req)?,
        }
        Ok(())
    }
}

fn put_ask(w: &mut W, ask: &Ask) -> Result<(), WireError> {
    let deadline_ms = ask.deadline.as_millis();
    if deadline_ms == 0 || deadline_ms > DEADLINE_MAX.as_millis() {
        return Err(bad("an ask's deadline is 1 ms to 10 s"));
    }
    if ask.answer_max > ANSWER_MAX {
        return Err(WireError::TooLarge {
            what: "an ask's answer_max",
            size: ask.answer_max,
            max: ANSWER_MAX,
        });
    }
    group(w, 0x85, |w| {
        match &ask.targets {
            Targets::Serving => put_nni(w, 0x81, 1),
            Targets::Devices(devices) => {
                if devices.is_empty() || devices.len() > TARGETS_MAX {
                    return Err(WireError::TooMany {
                        what: "the devices of an ask",
                        count: devices.len(),
                        max: TARGETS_MAX,
                    });
                }
                put_nni(w, 0x81, 2);
                for d in devices {
                    put_name(w, 0x83, d, NAME_MAX, "a target's name")?;
                }
            }
            Targets::Person(p) => {
                put_nni(w, 0x81, 3);
                put_name(w, 0x83, p, NAME_MAX, "a target's name")?;
            }
        }
        put_nni(
            w,
            0x85,
            match ask.via {
                QueryPath::Auto => 1,
                QueryPath::Signed => 2,
                QueryPath::Channel => 3,
            },
        );
        put_nni(w, 0x87, deadline_ms as u64);
        put_nni(w, 0x89, ask.answer_max as u64);
        if ask.proof {
            put_flag(w, 0x8B);
        }
        put_bytes(w, A_VALUE, &ask.query, QUERY_BYTES_MAX, "a query")
    })
}

fn put_notice(w: &mut W, notice: &NoticeBody) -> Result<(), WireError> {
    let kind = |w: &mut W, n: u64| put_nni(w, A_NOTICE, n);
    match notice {
        NoticeBody::CaughtUp => kind(w, 1),
        NoticeBody::Withdrawn { id, why } => {
            kind(w, 2);
            put_detail(
                w,
                &Detail {
                    verdict: Some(why.clone()),
                    entries: vec![id.clone()],
                    ..Detail::default()
                },
                None,
            )?;
        }
        NoticeBody::Lagged { missed } => {
            kind(w, 3);
            put_detail(
                w,
                &Detail {
                    missed: Some(*missed),
                    ..Detail::default()
                },
                None,
            )?;
        }
        NoticeBody::HeadsEnded { path, ids } => {
            kind(w, 4);
            put_detail(
                w,
                &Detail {
                    path: Some(path.clone()),
                    entries: ids.clone(),
                    ..Detail::default()
                },
                None,
            )?;
        }
        NoticeBody::KeptEnded { why } => {
            kind(w, 5);
            put_detail(
                w,
                &Detail {
                    text: Some(why.clone()),
                    ..Detail::default()
                },
                None,
            )?;
        }
        NoticeBody::HeadsCapped { path, hidden } => {
            kind(w, 7);
            put_detail(
                w,
                &Detail {
                    path: Some(path.clone()),
                    hidden: Some(u64::from(*hidden)),
                    ..Detail::default()
                },
                None,
            )?;
        }
        NoticeBody::QueryFailed {
            server,
            reason,
            next,
            detail,
        } => {
            kind(w, 8);
            let detail = Detail {
                writer: Some(server.clone()),
                ..(**detail).clone()
            };
            put_detail(w, &detail, Some((*reason, *next)))?;
        }
        NoticeBody::AnswersDone { counts } => {
            kind(w, 9);
            put_detail(
                w,
                &Detail {
                    counts: Some(*counts),
                    ..Detail::default()
                },
                None,
            )?;
        }
        NoticeBody::WithdrawalsMissed { missed } => {
            kind(w, 10);
            put_detail(
                w,
                &Detail {
                    missed: Some(*missed),
                    ..Detail::default()
                },
                None,
            )?;
        }
    }
    Ok(())
}

fn put_state(w: &mut W, s: &SpaceStateBody) -> Result<(), WireError> {
    group(w, A_BODY, |w| {
        put_name(w, 0x81, &s.members.owner, NAME_MAX, "the owner")?;
        if !s.members.writers.is_empty() {
            put_persons(w, 0x83, &s.members.writers, "the writers")?;
        }
        match &s.members.readers {
            Readers::Anyone => put_flag(w, 0x87),
            Readers::Persons(readers) if !readers.is_empty() => {
                put_persons(w, 0x85, readers, "the readers")?;
            }
            Readers::Persons(_) => {}
        }
        for (ty, on) in [
            (0x89, s.members_known),
            (0x8B, s.ready),
            (0x8D, s.holds_epoch_key),
        ] {
            if on {
                put_flag(w, ty);
            }
        }
        if let Some((id, complete)) = &s.epoch {
            group(w, 0x8F, |w| {
                put_name(w, 0x81, &id.creator, NAME_MAX, "an epoch's device")?;
                put_nni(w, 0x83, id.seq);
                if *complete {
                    put_flag(w, 0x85);
                }
                Ok(())
            })?;
        }
        match &s.owner_device {
            Ok(()) => put_flag(w, 0x91),
            Err(why) => put_text(w, 0x92, why, 0, TEXT_MAX, "the owner_device text")?,
        }
        for (ty, on) in [(0x95, s.started_unclean), (0x97, s.rolled_back)] {
            if on {
                put_flag(w, ty);
            }
        }
        if s.rollbacks != 0 {
            put_nni(w, 0x99, s.rollbacks);
        }
        if s.writer {
            put_flag(w, 0x9B);
        }
        put_nni(w, 0x9D, u64::from(s.right.number()));
        Ok(())
    })
}

fn put_verified(w: &mut W, v: &VerifiedAnswer) -> Result<(), WireError> {
    group(w, A_BODY, |w| {
        put_name(w, 0x81, &v.space, NAME_MAX, "a verified answer's space")?;
        put_nni(w, 0x83, v.query.0);
        put_name(w, 0x85, &v.asker, NAME_MAX, "the asker")?;
        put_name(w, 0x87, &v.asker_device, NAME_MAX, "the asker's device")?;
        put_name(w, 0x89, &v.server_person, NAME_MAX, "the server's person")?;
        put_name(w, 0x8B, &v.server, NAME_MAX, "the server")?;
        if let Some(p) = &v.path {
            put_name(w, 0x8D, p, PATH_MAX, "A_PATH")?;
        }
        if let Some(q) = &v.query_bytes {
            put_bytes(w, 0x8F, q, QUERY_BYTES_MAX, "a query")?;
        }
        put_nni(w, 0x91, v.signed_at.0);
        group(w, 0x93, |w| {
            match &v.answer {
                ProvenAnswer::Answered(b) => {
                    put_nni(w, 0x81, 1);
                    put_bytes(w, 0x83, b, ANSWER_MAX, "an answer")?;
                }
                ProvenAnswer::Refused(r) => {
                    put_nni(w, 0x81, 2);
                    put_nni(w, 0x85, u64::from(r.code));
                    put_text(
                        w,
                        0x87,
                        &r.text,
                        0,
                        REFUSAL_TEXT_MAX,
                        "an app's refusal text",
                    )?;
                }
                ProvenAnswer::NotServed => put_nni(w, 0x81, 3),
                ProvenAnswer::TooLarge { max } => {
                    put_nni(w, 0x81, 4);
                    put_nni(w, 0x89, *max);
                }
                ProvenAnswer::Sealed { ciphertext } => {
                    put_nni(w, 0x81, 5);
                    put_bytes(w, 0x83, ciphertext, ANSWER_MAX, "a sealed answer")?;
                }
            }
            Ok(())
        })
    })
}

// -- Decoding a record -------------------------------------------------------------------------

/// Decode one record. `Ok(None)` is a record of an even type this version does not know: skipped.
///
/// The size is checked before anything is read, so a hostile length costs nothing; the record
/// must fill `octets` exactly. A type of R6 or R9 is decoded against its schema; any other odd
/// type is [`WireError::UnknownCritical`] and any other even one is skipped.
pub fn decode(octets: Bytes) -> Result<Option<Record>, WireError> {
    check_len(octets.len(), RECORD_MAX, "a record")?;
    let mut r = TlvReader::new(octets);
    let (ty, value) = r.read_tlv().map_err(|_| {
        WireError::NotTlv("the record is cut short, or its type or length is not minimal")
    })?;
    if !r.is_empty() {
        return Err(bad("octets follow the record: one record is one TLV"));
    }
    if R6_RECORDS.contains(&ty) || R6_LATE_RECORDS.contains(&ty) || R9_RECORDS.contains(&ty) {
        decode_attach(ty, value).map(Some)
    } else if ty % 2 == 0 {
        Ok(None)
    } else {
        Err(WireError::UnknownCritical(ty))
    }
}

fn decode_attach(ty: u64, value: Bytes) -> Result<Record, WireError> {
    let schema = schema_of(ty).ok_or(WireError::UnknownCritical(ty))?;
    let f = scan(value, schema, 1)?;
    let body = |schema: &'static Schema| -> Result<Option<Found>, WireError> {
        f.one(A_BODY)
            .map(|b| scan(b.clone(), schema, 2))
            .transpose()
    };
    Ok(match ty {
        HELLO => {
            let agent = match body(&S_HELLO_BODY)?.as_ref().and_then(|b| b.one(0x81)) {
                Some(kind) if nni(kind)? == 1 => true,
                Some(_) => return Err(bad("holder_kind is 1: the sender is the agent program")),
                None => false,
            };
            Record::Hello(Hello {
                req: req_of(&f)?,
                app: text(f.must(A_APP)?, 1, APP_MAX, "the app's name")?,
                version: nni(f.must(A_VERSION)?)?,
                agent,
            })
        }
        WELCOME => {
            let h = scan(f.must(A_HOLDER)?.clone(), &S_HOLDER, 2)?;
            let kind = match nni(h.must(0x81)?)? {
                1 => HolderKind::Agent,
                2 => HolderKind::App,
                _ => return Err(bad("a holder's kind is 1 (the agent) or 2 (an app)")),
            };
            Record::Welcome(Welcome {
                req: req_of(&f)?,
                person: name_of(f.must(A_PERSON)?, NAME_MAX, "A_PERSON")?,
                device: name_of(f.must(A_DEVICE)?, NAME_MAX, "A_DEVICE")?,
                holder: Holder {
                    kind,
                    pid: h.one(0x82).map(nni_u32).transpose()?.unwrap_or(0),
                    grace_ms: h.one(0x84).map(nni_u32).transpose()?.unwrap_or(0),
                },
                grant: grant_of(f.must(A_GRANT)?, 2)?,
            })
        }
        REFUSED => {
            let detail = match f.one(A_DETAIL) {
                None => None,
                Some(v) => {
                    let (detail, reason, next) = detail_of(v, 2)?;
                    if reason.is_some() || next.is_some() {
                        return Err(bad(
                            "a REFUSED carries its reason and next step itself, not in its detail",
                        ));
                    }
                    Some(Box::new(detail))
                }
            };
            let reason = nni_max(
                f.must(H_REASON)?,
                u64::from(u16::MAX),
                "H_REASON is at most 65,535",
            )? as u16;
            let next = next_of(f.must(A_NEXT)?)?;
            if reason == super::error_map::INTRODUCTION {
                super::error_map::check_introduction(next, detail.as_deref())?;
            }
            Record::Refused(Refused {
                req: req_of(&f)?,
                reason,
                next,
                text: f
                    .one(H_TEXT)
                    .map(|v| text(v, 0, TEXT_MAX, "H_TEXT").map(|s| crate::text::words(&s)))
                    .transpose()?,
                retry_ms: f.one(H_RETRY).map(nni).transpose()?,
                detail,
            })
        }
        DONE => {
            let open = match body(&S_DONE_BODY)?.as_ref().and_then(|b| b.one(0x81)) {
                Some(v) => Some(entries_of(v, 3, SUPERSEDES_MAX, "the open heads")?),
                None => None,
            };
            Record::Done(Done {
                req: req_of(&f)?,
                entry: f.one(A_ENTRY).map(|v| entry_of(v, 2)).transpose()?,
                open,
            })
        }
        GRANT_CHANGED => Record::GrantChanged(GrantChanged {
            grant: grant_of(f.must(A_GRANT)?, 2)?,
        }),
        HOLDER_LEAVING => Record::HolderLeaving,
        BYE => Record::Bye,
        PUT => {
            let b = body(&S_PUT_BODY)?;
            let durable = match b.as_ref().and_then(|b| b.one(0x81)) {
                None => None,
                Some(v) => match nni(v)? {
                    1 => Some(true),
                    2 => Some(false),
                    _ => return Err(bad("durable is 1 (true) or 2 (false)")),
                },
            };
            let merged = match b.as_ref().and_then(|b| b.one(0x83)) {
                Some(v) => Some(entries_of(
                    v,
                    3,
                    crate::MERGED_MAX,
                    "the heads a merge names",
                )?),
                None => None,
            };
            Record::Put(Put {
                req: req_of(&f)?,
                space: space_of(&f)?,
                path: path_of(&f)?,
                value: value_of(&f, INLINE_MAX)?,
                durable,
                merged,
                pieces: match b.as_ref().and_then(|b| b.one(0x87)) {
                    Some(v) => flag(v).map(|()| true)?,
                    None => false,
                },
            })
        }
        PUT_MANY => {
            let b = scan(f.must(A_BODY)?.clone(), &S_PUT_MANY_BODY, 2)?;
            let count = b.all(0x81).count();
            if !(2..=crate::PUTS_MAX).contains(&count) {
                return Err(WireError::TooMany {
                    what: "the puts of a PUT_MANY (2 at least)",
                    count,
                    max: crate::PUTS_MAX,
                });
            }
            let puts = b
                .all(0x81)
                .map(|v| {
                    let p = scan(v.clone(), &S_PUT_MANY_PUT, 3)?;
                    let merged = match p.one(0x81) {
                        Some(v) => {
                            flag(v)?;
                            Some(list_of(
                                &p,
                                A_ENTRY,
                                3,
                                crate::MERGED_MAX,
                                "the heads a merge names",
                                entry_of,
                            )?)
                        }
                        None if p.all(A_ENTRY).next().is_some() => {
                            return Err(bad("a put names heads (A_ENTRY) with no merged flag"));
                        }
                        None => None,
                    };
                    Ok(PutOne {
                        path: path_of(&p)?,
                        bytes: bytes_of(p.must(A_VALUE)?, PUT_MANY_VALUE_MAX, "A_VALUE")?,
                        merged,
                    })
                })
                .collect::<Result<Vec<_>, WireError>>()?;
            Record::PutMany(PutMany {
                req: req_of(&f)?,
                space: space_of(&f)?,
                puts,
            })
        }
        KEPT => Record::Kept(Kept {
            req: req_of(&f)?,
            space: space_of(&f)?,
            path: path_of(&f)?,
            all: match body(&S_KEPT_BODY)?.as_ref().and_then(|b| b.one(0x81)) {
                Some(v) => flag(v).map(|()| true)?,
                None => false,
            },
        }),
        KEPT_ENTRY => Record::KeptEntry(KeptEntry {
            req: req_of(&f)?,
            space: space_of(&f)?,
            path: path_of(&f)?,
            id: entry_of(f.must(A_ENTRY)?, 2)?,
        }),
        EARLIER => Record::Earlier(Earlier {
            req: req_of(&f)?,
            space: space_of(&f)?,
            path: path_of(&f)?,
            id: entry_of(f.must(A_ENTRY)?, 2)?,
        }),
        FORGET => {
            let entries = list_of(
                &f,
                A_ENTRY,
                1,
                FORGET_MAX,
                "the entries of a FORGET",
                entry_of,
            )?;
            let b = body(&S_FORGET_BODY)?;
            let below = match b.as_ref().and_then(|b| b.one(0x81)) {
                Some(v) => flag(v).map(|()| true)?,
                None => false,
            };
            let keep_last = b.as_ref().and_then(|b| b.one(0x83));
            let path = f.one(A_PATH);
            let which = match (below, entries.is_empty()) {
                (true, true) => crate::space::Forget::Below {
                    path_prefix: path
                        .map(|v| name_of(v, PATH_MAX, "A_PATH"))
                        .transpose()?
                        .unwrap_or_else(Name::root),
                    keep_last: keep_last.map(nni_u32).transpose()?.unwrap_or(0),
                },
                (false, false) if path.is_none() && keep_last.is_none() => {
                    crate::space::Forget::Entries(entries)
                }
                _ => {
                    return Err(bad(
                        "a FORGET names 1 to 64 entries, or (with its body's below) a prefix \
                         and keep_last: exactly one form",
                    ));
                }
            };
            Record::Forget(Forget {
                req: req_of(&f)?,
                space: space_of(&f)?,
                which,
                allow_last_copy: match b.as_ref().and_then(|b| b.one(0x85)) {
                    Some(v) => flag(v).map(|()| true)?,
                    None => false,
                },
            })
        }
        FORGOTTEN => {
            let entries = list_of(
                &f,
                A_ENTRY,
                1,
                FORGET_MAX,
                "the entries of a FORGOTTEN",
                entry_of,
            )?;
            let b = body(&S_FORGOTTEN_BODY)?;
            Record::Forgotten(Forgotten {
                req: req_of(&f)?,
                forgotten: crate::space::Forgotten {
                    entries,
                    pieces: b
                        .as_ref()
                        .and_then(|b| b.one(0x81))
                        .map(nni)
                        .transpose()?
                        .unwrap_or(0),
                    last_copy_risk: match b.as_ref().and_then(|b| b.one(0x83)) {
                        Some(v) => flag(v).map(|()| true)?,
                        None => false,
                    },
                    more: match b.as_ref().and_then(|b| b.one(0x85)) {
                        Some(v) => flag(v).map(|()| true)?,
                        None => false,
                    },
                },
            })
        }
        KEPT_IS => {
            let items = list_of(&f, A_ITEM, 1, LIST_MAX, "the items of a KEPT_IS", item_of)?;
            one_blob(
                items
                    .iter()
                    .filter(|i| matches!(i.value, Value::Blob(_)))
                    .count(),
            )?;
            Record::KeptIs(KeptIs {
                req: req_of(&f)?,
                items,
                more: f.one(A_MORE).map(flag).transpose()?.is_some(),
            })
        }
        WATCH => {
            let b = body(&S_WATCH_BODY)?;
            let at = |ty| b.as_ref().and_then(|b| b.one(ty));
            let heads = match at(0x83) {
                None => Heads::Winner,
                Some(v) => match nni(v)? {
                    1 => Heads::Winner,
                    2 => Heads::All,
                    _ => return Err(bad("heads is 1 (the winner) or 2 (all)")),
                },
            };
            Record::Watch(Watch {
                req: req_of(&f)?,
                space: space_of(&f)?,
                path: path_of(&f)?,
                below: at(0x81).map(flag).transpose()?.is_some(),
                heads,
                ask: at(0x85).map(|v| ask_of(v, 3)).transpose()?,
                no_kept: at(0x87).map(flag).transpose()?.is_some(),
            })
        }
        ITEM => {
            let item = match (f.one(A_ITEM), f.one(A_ANSWER)) {
                (Some(v), None) => ItemBody::Kept(item_of(v, 2)?),
                (None, Some(v)) => ItemBody::Answered(answer_of(v, 2)?),
                _ => return Err(bad("an ITEM carries A_ITEM or A_ANSWER, one of them")),
            };
            Record::Item(ItemRecord {
                req: req_of(&f)?,
                item,
            })
        }
        NOTICE => Record::Notice(NoticeRecord {
            req: req_of(&f)?,
            notice: notice_of(&f)?,
        }),
        UNWATCH => Record::Unwatch(Unwatch { req: req_of(&f)? }),
        SERVE => Record::Serve(Serve {
            req: req_of(&f)?,
            space: space_of(&f)?,
            prefix: path_of(&f)?,
        }),
        QUESTION => {
            let b = scan(f.must(A_BODY)?.clone(), &S_QUESTION_BODY, 2)?;
            Record::Question(Question {
                req: req_of(&f)?,
                ticket: nni(f.must(A_QUERY)?)?,
                path: path_of(&f)?,
                query: bytes_of(f.must(A_VALUE)?, QUERY_BYTES_MAX, "a query")?,
                by: name_of(f.must(A_BY)?, NAME_MAX, "A_BY")?,
                writer: name_of(f.must(A_WRITER)?, NAME_MAX, "A_WRITER")?,
                id: QueryId(nni(b.must(0x81)?)?),
                via: via_of(b.must(0x83)?)?,
                deadline_ms: nni_u32(b.must(0x85)?)?,
            })
        }
        REPLY => {
            let answer = match (f.one(A_VALUE), f.one(H_REASON), f.one(H_TEXT)) {
                (Some(v), None, None) => AppReply::Answer(bytes_of(v, ANSWER_MAX, "an answer")?),
                (None, Some(code), text_field) => AppReply::Refuse(AppRefusal {
                    code: nni_max(
                        code,
                        u64::from(u16::MAX),
                        "an app's refusal code is at most 65,535",
                    )? as u16,
                    text: match text_field {
                        Some(v) => text(v, 0, REFUSAL_TEXT_MAX, "an app's refusal text")?,
                        None => String::new(),
                    },
                }),
                (None, None, None) => AppReply::Pass,
                _ => {
                    return Err(bad(
                        "a REPLY is A_VALUE, or H_REASON with its H_TEXT, or neither: not a mixture",
                    ));
                }
            };
            Record::Reply(Reply {
                req: req_of(&f)?,
                ticket: nni(f.must(A_QUERY)?)?,
                answer,
            })
        }
        CREATE => Record::Create(Create {
            req: req_of(&f)?,
            sharing: nni_max(f.must(A_SHARING)?, 3, "A_SHARING is 1, 2 or 3").and_then(|n| {
                if n == 0 {
                    Err(bad("A_SHARING is 1, 2 or 3"))
                } else {
                    Ok(n as u8)
                }
            })?,
        }),
        SPACE_IS => Record::SpaceIs(SpaceIs {
            req: req_of(&f)?,
            space: space_of(&f)?,
        }),
        INVITE => {
            let b = body(&S_INVITE_BODY)?;
            let at = |ty| b.as_ref().and_then(|b| b.one(ty));
            let role = at(0x81)
                .map(|v| {
                    InviteRole::from_number(nni(v)?).ok_or(bad("role is 0 (reader) or 1 (writer)"))
                })
                .transpose()?;
            Record::Invite(Invite {
                req: req_of(&f)?,
                space: space_of(&f)?,
                offer: OfferRequest {
                    role,
                    for_s: at(0x83).map(nni_u32).transpose()?,
                    tries: at(0x85).map(nni_u32).transpose()?,
                },
            })
        }
        CODE_IS => Record::CodeIs(CodeIs {
            req: req_of(&f)?,
            code: text(
                f.must(A_INVITE_CODE)?,
                0,
                INVITE_CODE_MAX,
                "an invitation code",
            )?,
        }),
        JOIN => Record::Join(Join {
            req: req_of(&f)?,
            code: text(
                f.must(A_INVITE_CODE)?,
                0,
                INVITE_CODE_MAX,
                "an invitation code",
            )?,
        }),
        SPACES => Record::Spaces(Spaces { req: req_of(&f)? }),
        SPACES_ARE => Record::SpacesAre(SpacesAre {
            req: req_of(&f)?,
            spaces: list_of(
                &f,
                H_SPACE,
                1,
                LIST_MAX,
                "the spaces of a SPACES_ARE",
                |v, _| name_of(v, NAME_MAX, "a space name"),
            )?,
            more: f.one(A_MORE).map(flag).transpose()?.is_some(),
        }),
        OPEN => Record::Open(Open {
            req: req_of(&f)?,
            space: space_of(&f)?,
        }),
        SPACE_STATE => {
            if let Some(req) = f.one(H_REQ)
                && nni(req)? != 0
            {
                return Err(bad(
                    "SPACE_STATE is a notice: it names no request, H_REQ is 0 or absent",
                ));
            }
            Record::SpaceState(SpaceState {
                space: space_of(&f)?,
                state: state_of(f.must(A_BODY)?, 2)?,
            })
        }
        CHANGE => {
            let b = body(&S_CHANGE_BODY)?;
            let persons = |ty, what| match b.as_ref().and_then(|b| b.one(ty)) {
                Some(v) => persons_of(v, 3, what),
                None => Ok(Vec::new()),
            };
            Record::Change(Change {
                req: req_of(&f)?,
                space: space_of(&f)?,
                change: MembersChange {
                    add_writers: persons(0x81, "the writers a change adds")?,
                    add_readers: persons(0x83, "the readers a change adds")?,
                    remove: persons(0x85, "the persons a change removes")?,
                },
            })
        }
        RELEASE => Record::Release(Release {
            space: space_of(&f)?,
        }),
        UNSERVE => Record::Unserve(Unserve { req: req_of(&f)? }),
        VERIFY => Record::Verify(Verify {
            req: req_of(&f)?,
            space: space_of(&f)?,
            proof: bytes_of(f.must(A_VALUE)?, PROOF_MAX, "a proof")?,
        }),
        VERIFIED => Record::Verified(Verified {
            req: req_of(&f)?,
            answer: verified_of(f.must(A_BODY)?, 2)?,
        }),
        CHAN_OPEN => {
            let r = ChanOpen {
                req: req_of(&f)?,
                space: space_of(&f)?,
                mode: mode_of(f.must(H_MODE)?, true)?,
                ring_name: name_of(f.must(H_RING_NAME)?, NAME_MAX, "a ring's name")?,
                ring_secret: secret_of(f.must(H_RING_SECRET)?)?,
                relay_secret: secret_of(f.must(H_RELAY_SECRET)?)?,
                frame_max: nni_u32(f.must(H_FRAME_MAX)?)?,
            };
            r.check()?;
            Record::ChanOpen(r)
        }
        CHAN_OPENED => {
            let r = ChanOpened {
                req: req_of(&f)?,
                id: id_of(&f, H_ID)?,
                slot: slot_of(f.must(H_SLOT)?)?,
                key: secret_of(f.must(H_KEY)?)?,
                key_epoch: nni_u32(f.must(H_KEY_EPOCH)?)?,
                aead: aead_of(f.must(H_AEAD)?)?,
                ckpt_ms: nni(f.must(H_CKPT_MS)?)?,
                limits: limits_of(f.must(H_LIMITS)?, 2)?,
                witness: flag_of(&f, H_WITNESS)?,
            };
            r.check()?;
            Record::ChanOpened(r)
        }
        CHAN_STATE_ASK => Record::ChanStateAsk(ChanStateAsk {
            req: req_of(&f)?,
            id: id_of(&f, H_ID)?,
        }),
        CHAN_STATE => Record::ChanState(ChanState {
            req: req_of(&f)?,
            id: id_of(&f, H_ID)?,
            seq: nni(f.must(H_SEQ)?)?,
            table: f
                .one(H_TABLE)
                .map(|v| table_of(v, 2))
                .transpose()?
                .unwrap_or_default(),
            window: f.one(H_WINDOW).map(|v| window_of(v, 2)).transpose()?,
        }),
        CKPT_SIGN => {
            let r = CkptSign {
                req: req_of(&f)?,
                id: id_of(&f, H_ID)?,
                key_epoch: nni_u32(f.must(H_KEY_EPOCH)?)?,
                message: array_of(
                    f.must(H_MESSAGE)?,
                    "H_MESSAGE is the 92 octets of a checkpoint",
                )?,
                octets: nni(f.must(H_OCTETS)?)?,
                list: f.one(H_LIST).cloned(),
            };
            r.check()?;
            Record::CkptSign(r)
        }
        CKPT_SIGNED => Record::CkptSigned(CkptSigned {
            req: req_of(&f)?,
            id: id_of(&f, H_ID)?,
            signature: array_of(f.must(H_SIGNATURE)?, "H_SIGNATURE is 64 octets")?,
        }),
        CKPT_REFUSED => Record::CkptRefused(CkptRefused {
            req: req_of(&f)?,
            id: id_of(&f, H_ID)?,
            reason: CkptReason::from_number(reason_of(&f)?).ok_or(bad(
                "that is not a reason of a checkpoint's refusal (132, 134 to 141)",
            ))?,
            text: opt_text_of(&f)?,
            retry_ms: f.one(H_RETRY).map(nni).transpose()?,
        }),
        RECEIVER_ADDED => {
            notice_req(&f)?;
            let since = f.one(H_SINCE).map(nni).transpose()?;
            let welcome = match (nni(f.must(H_WELCOME)?)?, since) {
                (1, None) => ReceiverWelcome::Fresh,
                (2, None) => ReceiverWelcome::Claim,
                (3, Some(seq)) => ReceiverWelcome::Since(seq),
                (1 | 2, Some(_)) => {
                    return Err(bad("H_SINCE goes with welcome 3 (since) only"));
                }
                (3, None) => {
                    return Err(bad("welcome 3 (since) names its sequence in H_SINCE"));
                }
                _ => {
                    return Err(bad("H_WELCOME is 1 (fresh), 2 (claim) or 3 (since)"));
                }
            };
            Record::ReceiverAdded(ReceiverAdded {
                id: id_of(&f, H_ID)?,
                welcome,
            })
        }
        REKEY => {
            notice_req(&f)?;
            Record::Rekey(Rekey {
                id: id_of(&f, H_ID)?,
                key: secret_of(f.must(H_KEY)?)?,
                key_epoch: nni_u32(f.must(H_KEY_EPOCH)?)?,
            })
        }
        CHAN_CLOSE => {
            notice_req(&f)?;
            Record::ChanClose(ChanClose {
                id: id_of(&f, H_ID)?,
            })
        }
        CHAN_END => {
            notice_req(&f)?;
            let r = ChanEnd {
                id: id_of(&f, H_ID)?,
                reason: EndReason::from_number(reason_of(&f)?)
                    .ok_or(bad("that is not an end reason (143, 144, 160 to 164)"))?,
                text: opt_text_of(&f)?,
            };
            r.check()?;
            Record::ChanEnd(r)
        }
        READ_OPEN => Record::ReadOpen(ReadOpen {
            req: req_of(&f)?,
            space: space_of(&f)?,
            sender: f
                .one(H_SENDER)
                .map(|v| name_of(v, NAME_MAX, "a sender's name"))
                .transpose()?,
            modes: modes_of(&f)?,
            prefix: f
                .one(H_PREFIX)
                .map(|v| name_of(v, PATH_MAX, "H_PREFIX"))
                .transpose()?
                .unwrap_or_else(Name::root),
            trust: f
                .one(H_TRUST)
                .map(trust_of)
                .transpose()?
                .unwrap_or(Trust::Prompt),
            slot: f.one(H_SLOT).map(slot_of).transpose()?,
        }),
        READ_OPENED => {
            let slot = slot_of(f.must(H_SLOT)?)?;
            let r = ReadOpened {
                req: req_of(&f)?,
                id: id_of(&f, H_ID)?,
                slot,
                slots: f
                    .one(H_SLOTS)
                    .map(slots_of)
                    .transpose()?
                    .unwrap_or_else(|| vec![slot]),
                sender: name_of(f.must(H_SENDER)?, NAME_MAX, "a sender's name")?,
                person: name_of(f.must(H_PERSON)?, NAME_MAX, "a sender's person")?,
                mode: mode_of(f.must(H_MODE)?, false)?,
                key: secret_of(f.must(H_KEY)?)?,
                key_epoch: nni_u32(f.must(H_KEY_EPOCH)?)?,
                aead: aead_of(f.must(H_AEAD)?)?,
                ckpt_ms: nni(f.must(H_CKPT_MS)?)?,
                sender_key: array_of(f.must(H_SENDER_KEY)?, "H_SENDER_KEY is 32 octets")?,
                ring: ring_of(f.must(H_RING)?, 2)?,
                seq: nni(f.must(H_SEQ)?)?,
                table: f
                    .one(H_TABLE)
                    .map(|v| table_of(v, 2))
                    .transpose()?
                    .unwrap_or_default(),
                window: f.one(H_WINDOW).map(|v| window_of(v, 2)).transpose()?,
                frame_max: nni_u32(f.must(H_FRAME_MAX)?)?,
                lifetime: nni(f.must(H_LIFETIME)?)?,
            };
            r.check()?;
            Record::ReadOpened(r)
        }
        READ_REKEY => {
            notice_req(&f)?;
            Record::ReadRekey(ReadRekey {
                id: id_of(&f, H_ID)?,
                key: secret_of(f.must(H_KEY)?)?,
                key_epoch: nni_u32(f.must(H_KEY_EPOCH)?)?,
            })
        }
        READ_END => {
            let r = ReadEnd {
                req: req_of(&f)?,
                id: f.one(H_ID).map(|_| id_of(&f, H_ID)).transpose()?,
                slot: f.one(H_SLOT).map(slot_of).transpose()?,
                reason: EndReason::from_number(reason_of(&f)?)
                    .ok_or(bad("that is not an end reason (143, 144, 160 to 164)"))?,
                text: opt_text_of(&f)?,
            };
            r.check()?;
            Record::ReadEnd(r)
        }
        EVIDENCE => {
            notice_req(&f)?;
            Record::Evidence(Evidence {
                id: id_of(&f, H_ID)?,
                evidence: ChannelEvidence::decode(f.must(H_EVIDENCE)?).map_err(|_| {
                    bad(
                        "H_EVIDENCE is channel.md's evidence record, version 2, and this is \
                         not: it is cut, of another version or has octets left over",
                    )
                })?,
            })
        }
        READ_CLOSE => Record::ReadClose(ReadClose { req: req_of(&f)? }),
        _ => return Err(WireError::UnknownCritical(ty)),
    })
}

fn ask_of(v: &Bytes, depth: usize) -> Result<Ask, WireError> {
    let f = scan(v.clone(), &S_ASK, depth)?;
    let targets = {
        let names = list_of(
            &f,
            0x83,
            depth,
            TARGETS_MAX,
            "the devices of an ask",
            |v, _| name_of(v, NAME_MAX, "a target's name"),
        )?;
        match (nni(f.must(0x81)?)?, names) {
            (1, names) if names.is_empty() => Targets::Serving,
            (2, names) if !names.is_empty() => Targets::Devices(names),
            (3, mut names) if names.len() == 1 => Targets::Person(names.remove(0)),
            _ => {
                return Err(bad(
                    "an ask names no target for 1 (serving), devices for 2, one person for 3",
                ));
            }
        }
    };
    let via = match nni(f.must(0x85)?)? {
        1 => QueryPath::Auto,
        2 => QueryPath::Signed,
        3 => QueryPath::Channel,
        _ => return Err(bad("via is 1 (auto), 2 (signed) or 3 (channel)")),
    };
    let deadline_ms = nni_max(
        f.must(0x87)?,
        DEADLINE_MAX.as_millis() as u64,
        "an ask's deadline is 1 ms to 10 s",
    )?;
    if deadline_ms == 0 {
        return Err(bad("an ask's deadline is 1 ms to 10 s"));
    }
    let answer_max = nni_max(
        f.must(0x89)?,
        ANSWER_MAX as u64,
        "an ask's answer_max is at most 65,536",
    )?;
    Ok(Ask {
        query: bytes_of(f.must(A_VALUE)?, QUERY_BYTES_MAX, "a query")?,
        targets,
        via,
        deadline: Duration::from_millis(deadline_ms),
        answer_max: answer_max as usize,
        proof: f.one(0x8B).map(flag).transpose()?.is_some(),
    })
}

type ReadDetail = (Detail, Option<u64>, Option<NextStep>);

/// The detail a notice needs, refused if it carries a field the notice does not use.
fn need_detail(
    detail: &Option<ReadDetail>,
    allowed: u32,
) -> Result<(&Detail, Option<u64>, Option<NextStep>), WireError> {
    let (d, reason, next) = detail.as_ref().ok_or(bad("this notice needs its detail"))?;
    d.only(allowed)?;
    Ok((d, *reason, *next))
}

fn notice_of(f: &Found) -> Result<NoticeBody, WireError> {
    let kind = nni(f.must(A_NOTICE)?)?;
    let detail = match f.one(A_DETAIL) {
        Some(v) => Some(detail_of(v, 2)?),
        None => None,
    };
    let need = |allowed: u32| need_detail(&detail, allowed);
    let no_error = |reason: Option<u64>, next: Option<NextStep>| {
        if reason.is_some() || next.is_some() {
            return Err(bad("only a notice 8 carries a reason and a next step"));
        }
        Ok(())
    };
    Ok(match kind {
        1 => {
            if detail.is_some() {
                return Err(bad("notice 1 has no detail"));
            }
            NoticeBody::CaughtUp
        }
        2 => {
            let (d, r, n) = need(has::VERDICT | has::ENTRIES)?;
            no_error(r, n)?;
            let [id] = d.entries.as_slice() else {
                return Err(bad("notice 2 names exactly one entry"));
            };
            NoticeBody::Withdrawn {
                id: id.clone(),
                why: d.verdict.clone().ok_or(bad("notice 2 carries a verdict"))?,
            }
        }
        3 => {
            let (d, r, n) = need(has::MISSED)?;
            no_error(r, n)?;
            NoticeBody::Lagged {
                missed: d.missed.ok_or(bad("notice 3 carries `missed`"))?,
            }
        }
        4 => {
            let (d, r, n) = need(has::PATH | has::ENTRIES)?;
            no_error(r, n)?;
            NoticeBody::HeadsEnded {
                path: d.path.clone().ok_or(bad("notice 4 carries a path"))?,
                ids: d.entries.clone(),
            }
        }
        5 => {
            let (d, r, n) = need(has::TEXT)?;
            no_error(r, n)?;
            NoticeBody::KeptEnded {
                why: d.text.clone().ok_or(bad("notice 5 carries its text"))?,
            }
        }
        6 => {
            return Err(bad(
                "A_NOTICE 6 (the holder changed) is local only: the attached side makes it, a \
                 holder never writes it",
            ));
        }
        7 => {
            let (d, r, n) = need(has::PATH | has::HIDDEN)?;
            no_error(r, n)?;
            NoticeBody::HeadsCapped {
                path: d.path.clone().ok_or(bad("notice 7 carries a path"))?,
                hidden: u32::try_from(d.hidden.ok_or(bad("notice 7 carries `hidden`"))?)
                    .map_err(|_| bad("hidden is at most 4,294,967,295"))?,
            }
        }
        8 => {
            let allowed = has::NAME
                | has::SPACE
                | has::LIMIT
                | has::SIZE
                | has::MAX
                | has::WHAT
                | has::RETRY
                | has::VERDICT
                | has::PATH
                | has::TEXT
                | has::WRITER;
            let (d, reason, next) = need(allowed)?;
            let mut error = d.clone();
            let server = error
                .writer
                .take()
                .ok_or(bad("notice 8 names the server in A_WRITER"))?;
            NoticeBody::QueryFailed {
                server,
                reason: u16::try_from(reason.ok_or(bad("notice 8 carries H_REASON"))?)
                    .map_err(|_| bad("H_REASON is at most 65,535"))?,
                next: next.ok_or(bad("notice 8 carries A_NEXT"))?,
                detail: Box::new(error),
            }
        }
        9 => {
            let (d, r, n) = need(has::COUNTS)?;
            no_error(r, n)?;
            NoticeBody::AnswersDone {
                counts: d.counts.ok_or(bad("notice 9 carries its counts"))?,
            }
        }
        10 => {
            let (d, r, n) = need(has::MISSED)?;
            no_error(r, n)?;
            NoticeBody::WithdrawalsMissed {
                missed: d.missed.ok_or(bad("notice 10 carries `missed`"))?,
            }
        }
        _ => return Err(bad("A_NOTICE is 1 to 10 (6 never travels)")),
    })
}

fn state_of(v: &Bytes, depth: usize) -> Result<SpaceStateBody, WireError> {
    let f = scan(v.clone(), &S_STATE_BODY, depth)?;
    let flag_at = |ty| f.one(ty).map(flag).transpose().map(|o| o.is_some());
    let persons = |ty, what| match f.one(ty) {
        Some(v) => persons_of(v, depth + 1, what),
        None => Ok(Vec::new()),
    };
    let readers = match (flag_at(0x87)?, f.one(0x85)) {
        (true, None) => Readers::Anyone,
        (false, _) => Readers::Persons(persons(0x85, "the readers")?),
        (true, Some(_)) => return Err(bad("a space is read by anyone or by a list, not both")),
    };
    let epoch = match f.one(0x8F) {
        None => None,
        Some(v) => {
            let e = scan(v.clone(), &S_EPOCH, depth + 1)?;
            Some((
                EpochId {
                    creator: name_of(e.must(0x81)?, NAME_MAX, "an epoch's device")?,
                    seq: nni(e.must(0x83)?)?,
                },
                e.one(0x85).map(flag).transpose()?.is_some(),
            ))
        }
    };
    let owner_device = match (flag_at(0x91)?, f.one(0x92)) {
        (true, None) => Ok(()),
        (false, Some(why)) => Err(text(why, 0, TEXT_MAX, "the owner_device text")?),
        _ => {
            return Err(bad(
                "owner_device is ok (a flag) or refused (its text): one of them",
            ));
        }
    };
    Ok(SpaceStateBody {
        members: Members {
            owner: name_of(f.must(0x81)?, NAME_MAX, "the owner")?,
            writers: persons(0x83, "the writers")?,
            readers,
        },
        members_known: flag_at(0x89)?,
        ready: flag_at(0x8B)?,
        holds_epoch_key: flag_at(0x8D)?,
        epoch,
        owner_device,
        started_unclean: flag_at(0x95)?,
        rolled_back: flag_at(0x97)?,
        rollbacks: f.one(0x99).map(nni).transpose()?.unwrap_or(0),
        writer: flag_at(0x9B)?,
        right: Right::from_number(nni(f.must(0x9D)?)?)
            .ok_or(bad("a right is 1 (read), 2 (write) or 3 (own)"))?,
    })
}

fn verified_of(v: &Bytes, depth: usize) -> Result<VerifiedAnswer, WireError> {
    let f = scan(v.clone(), &S_VERIFIED_BODY, depth)?;
    let name = |ty, what| name_of(f.must(ty)?, NAME_MAX, what);
    let a = scan(f.must(0x93)?.clone(), &S_PROVEN, depth + 1)?;
    let answer = match nni(a.must(0x81)?)? {
        1 => ProvenAnswer::Answered(bytes_of(
            a.one(0x83)
                .ok_or(bad("an answered proof carries the answer's bytes"))?,
            ANSWER_MAX,
            "an answer",
        )?),
        2 => ProvenAnswer::Refused(AppRefusal {
            code: nni_max(
                a.one(0x85).ok_or(bad("a refused proof carries the code"))?,
                u64::from(u16::MAX),
                "an app's refusal code is at most 65,535",
            )? as u16,
            text: text(
                a.one(0x87).ok_or(bad("a refused proof carries the text"))?,
                0,
                REFUSAL_TEXT_MAX,
                "an app's refusal text",
            )?,
        }),
        3 => ProvenAnswer::NotServed,
        4 => ProvenAnswer::TooLarge {
            max: nni(a
                .one(0x89)
                .ok_or(bad("a too-large proof carries the limit"))?)?,
        },
        5 => ProvenAnswer::Sealed {
            ciphertext: bytes_of(
                a.one(0x83)
                    .ok_or(bad("a sealed proof carries the ciphertext"))?,
                ANSWER_MAX,
                "a sealed answer",
            )?,
        },
        _ => return Err(bad("a proven answer's kind is 1 to 5")),
    };
    Ok(VerifiedAnswer {
        space: name(0x81, "a verified answer's space")?,
        query: QueryId(nni(f.must(0x83)?)?),
        asker: name(0x85, "the asker")?,
        asker_device: name(0x87, "the asker's device")?,
        server_person: name(0x89, "the server's person")?,
        server: name(0x8B, "the server")?,
        path: f
            .one(0x8D)
            .map(|v| name_of(v, PATH_MAX, "A_PATH"))
            .transpose()?,
        query_bytes: f
            .one(0x8F)
            .map(|v| bytes_of(v, QUERY_BYTES_MAX, "a query"))
            .transpose()?,
        signed_at: Timestamp(nni(f.must(0x91)?)?),
        answer,
    })
}

// -- Pairing a record with its blob ------------------------------------------------------------

/// A record the link returned, decoded, with the blob it names.
#[derive(Debug)]
pub struct Opened {
    /// The record.
    pub record: Record,
    /// The blob, present iff the record names one (`A_BLOB`); its length is `A_BLOB`'s.
    pub blob: Option<Blob>,
}

/// Decode what [`AttachLink::recv`](super::link::AttachLink::recv) returned and pair the record
/// with its blob.
///
/// * `Ok(None)`: a record of an even type this version does not know, skipped (its blob, if any,
///   is dropped).
/// * [`WireError::Protocol`]: the record names a blob and none came, a blob came with a record
///   that names none, or the blob is not as long as `A_BLOB` says (`SHAPES-ATTACH.md` §3.5:
///   every failed check of a blob closes the link). The link is out of step with its peer;
///   close it.
pub fn open(received: Received) -> Result<Option<Opened>, WireError> {
    let Some(record) = decode(received.record)? else {
        return Ok(None);
    };
    match (record.blob_len(), received.blob) {
        (Some(len), Some(blob)) => {
            if blob.len() as u64 != len {
                return Err(WireError::Protocol(
                    "the blob is not as long as A_BLOB says: the sender is broken",
                ));
            }
            Ok(Some(Opened {
                record,
                blob: Some(blob),
            }))
        }
        (Some(_), None) => Err(WireError::Protocol(
            "the record names a blob (A_BLOB) and none came with it",
        )),
        (None, Some(_)) => Err(WireError::Protocol(
            "a blob came with a record that names none",
        )),
        (None, None) => Ok(Some(Opened { record, blob: None })),
    }
}
