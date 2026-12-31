//! The records between the program that keeps the collections and those that use them
//! (`docs/specs/data-service.md`, The records). A record is its length (u32) of what follows, its
//! type (u8), the number of the request it belongs to (u32) and its body, whose fields
//! `ndn_packet::fields` reads.
//!
//! **What comes later.** The two programs are updated each by itself, so within one [`VERSION`]
//! either may be the newer one. A number is never used for something else. What the other side can
//! do without is a field of an even type, and passed over; whatever isn't known otherwise is
//! refused alone, for its request, or left out and said ([`What::Newer`], [`Item::Newer`]), and
//! ends neither a list nor a stream nor the session. What is told without being asked and isn't
//! known is left out: what a person must hear is an alert. Another [`VERSION`] is for what can't be
//! done so.
//!
//! **A new kind or record may only add something.** Whatever takes something away is said with the
//! kinds and records there are: an [`Item::Kept`] without a value, a `KeptEnded`, [`Push::Ended`],
//! [`Push::Stands`], [`Push::Epoch`]. An older program would leave out a new one, and go on
//! believing in what is gone. So where one of these says more that isn't known and has to be, it
//! isn't left out either: the stream ends, or the session.

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use ndn_channel::{Found, Mode, Object, Parties, Select, Standing};
use ndn_join::Offer;
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_packet::fields::{
    FieldError, Fields, array, read_name, write_flag, write_name, write_names, write_number,
};
use ndn_policy::{Changed, PolicyId, Signer};
use ndn_refusal::{Reason, Refused};
use ndn_tlv::TlvWriter;
use tokio::io::{AsyncRead, AsyncReadExt};

mod apps;

pub use apps::*;
use apps::{role, sharing, syncing, write_role, write_sharing, write_small, write_syncing};

use crate::types::{Alert, KeepSyncing, Lost, Sharing, What};

/// Another one isn't spoken.
pub const VERSION: u64 = 1;
/// The most octets of a record behind its length.
pub const RECORD_MAX: usize = 1024 * 1024;
/// The same of a [`HELLO`], which anybody may send.
pub const HELLO_MAX: usize = 4 * 1024;
/// The most octets of an answer, a value or a message that go in one record; a longer one goes in
/// parts of this size, so that nothing else waits for it.
pub const PART_MAX: usize = 256 * 1024;
/// The requests on the way in one session.
pub const ASKS_MAX: usize = 32;
/// The octets of a stream's items that may be on the way before the program takes some.
pub const WINDOW: u64 = 256 * 1024;
/// The most octets of a value that a stream gives by itself.
pub const KEPT_MAX: u64 = 64 * 1024;

/// The most octets of an answer: the longest value, and as much again for a long list.
pub const ANSWER_MAX: u64 = 128 << 20;

pub const HELLO: u8 = 1;
/// The program is taken in: [`Welcome`].
pub const WELCOME: u8 = 2;
/// The answer to a request.
pub const DONE: u8 = 3;
pub const REFUSED: u8 = 4;
/// Octets of a request, an answer or an item that are more than [`PART_MAX`]; an empty one ends
/// them.
pub const PART: u8 = 5;
/// The request or stream of this number is given up.
pub const STOP: u8 = 6;
/// So many octets more may be sent: of a request in parts, when there is room for them; of a
/// stream, when that many were taken.
pub const MORE: u8 = 7;
/// The program uses these collections no more, and is told of them no more; no answer.
pub const CLOSE: u8 = 20;
/// The collections one session hears of at once.
pub const OPEN_MAX: usize = 256;
const CREATE: u8 = 16;
const JOIN: u8 = 17;
const COLLECTIONS: u8 = 18;
const OPEN: u8 = 19;
const PUT: u8 = 24;
const READ: u8 = 25;
const VALUE: u8 = 26;
const MEMBERS: u8 = 27;
const LET_GO: u8 = 28;
const INVITE: u8 = 29;
const CODES: u8 = 30;
const CLOSE_CODE: u8 = 31;
const SPLIT: u8 = 32;
const SETTLE: u8 = 33;
const KEEP_SYNCING: u8 = 34;
const LEAVE: u8 = 35;
const PARTIES: u8 = 40;
const MAY_READ: u8 = 41;
const AUTHENTICATE: u8 = 42;
const OBJECTS: u8 = 43;
const TOGETHER: u8 = 44;
const EMIT: u8 = 48;
const GET: u8 = 49;
const EPOCH: u8 = 64;
const CHANGED: u8 = 65;
const STANDS: u8 = 66;
const MINE: u8 = 67;
/// What a stream gives, with the number of the request that began it: [`Item`].
pub const ITEM: u8 = 68;
const ENDED: u8 = 69;
const NEEDS: u8 = 70;
const ALERT: u8 = 72;

/// A collection, by [`PolicyId::prefix`].
const COLLECTION: u64 = 0x81;
const OID: u64 = 0x83;
const PACKET: u64 = 0x85;
const CERT: u64 = 0x87;
/// An epoch, or a time in ms: what the record says.
const NUMBER: u64 = 0x89;
const WRITER: u64 = 0x8B;
const READER: u64 = 0x8D;
const KEY: u64 = 0x8F;
const DIGEST: u64 = 0x91;
const DEVICE: u64 = 0x93;
const PERSON: u64 = 0x95;
const VERSION_NAME: u64 = 0x97;
const PATH: u64 = 0x99;
const OMITTED: u64 = 0x9B;
const FLAG: u64 = 0x9D;
const OBJECT: u64 = 0x9F;
const LATER: u64 = 0xA1;
const REASON: u64 = 0xA3;
const WHY: u64 = 0xA5;
const RETRY: u64 = 0xA7;
const PASS: u64 = 0xA9;
const LABEL: u64 = 0xAB;
const OCTETS: u64 = 0xAD;
const SIZE: u64 = 0xAF;
const AGAIN_BY: u64 = 0xB1;
/// Of a write, a root or a code.
const ID: u64 = 0xB3;
const SHARING: u64 = 0xB5;
const CODE: u64 = 0xB7;
const ROLE: u64 = 0xB9;
const STATE: u64 = 0xBB;
/// Of an item, or of an alert.
const KIND: u64 = 0xBD;
const MODE: u64 = 0xBF;
const ENTRY: u64 = 0xC1;
const EVERYWHERE: u64 = 0xC3;
const APART: u64 = 0xC5;
const SYNCING: u64 = 0xC7;
const CHANNEL: u64 = 0xC9;
const EVERY: std::ops::RangeInclusive<u64> = COLLECTION..=CHANNEL;

/// The octets before a body: length, type, request.
const HEAD: usize = 9;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub typ: u8,
    /// 0 for one that belongs to none.
    pub request: u32,
    pub body: Bytes,
}

/// The octets of one record. `body` is at most [`RECORD_MAX`] less its head.
pub fn record(typ: u8, request: u32, body: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(HEAD + body.len());
    out.put_u32((HEAD - 4 + body.len()) as u32);
    out.put_u8(typ);
    out.put_u32(request);
    out.put_slice(body);
    out.freeze()
}

/// The next record, of at most `max` octets behind its length; `None` where the other side ended
/// between two. A length no record can have is an error.
pub async fn read_record(
    from: &mut (impl AsyncRead + Unpin),
    max: usize,
) -> io::Result<Option<Record>> {
    let mut head = [0; HEAD];
    if from.read(&mut head[..1]).await? == 0 {
        return Ok(None);
    }
    from.read_exact(&mut head[1..]).await?;
    let [a, b, c, d, typ, e, f, g, h] = head;
    let len = u32::from_be_bytes([a, b, c, d]) as usize;
    if !(HEAD - 4..=max).contains(&len) {
        return Err(broken(format_args!("a record of {len} octets")));
    }
    let mut body = BytesMut::zeroed(len + 4 - HEAD);
    from.read_exact(&mut body).await?;
    Ok(Some(Record {
        typ,
        request: u32::from_be_bytes([e, f, g, h]),
        body: body.freeze(),
    }))
}

/// The other side doesn't keep to the records.
pub fn broken(why: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why.to_string())
}

fn shape(why: impl std::fmt::Display) -> FieldError {
    FieldError::Shape(why.to_string())
}

fn body(write: impl FnOnce(&mut TlvWriter)) -> Bytes {
    let mut w = TlvWriter::new();
    write(&mut w);
    w.finish()
}

fn read<T>(
    body: &Bytes,
    fields: impl FnOnce(&mut Fields) -> Result<T, FieldError>,
) -> Result<T, FieldError> {
    let mut f = Fields::read(body.clone())?;
    let out = fields(&mut f).and_then(|out| f.end(EVERY).map(|()| out));
    out.or_else(|e| Err(newer_in(body)?.unwrap_or(e)))
}

/// The first field of `body` that has to be known and isn't, wherever it is.
fn newer_in(body: &Bytes) -> Result<Option<FieldError>, FieldError> {
    let mut f = Fields::read(body.clone())?;
    let mut all = std::iter::from_fn(|| f.any());
    let newer = all.find(|(typ, _)| !EVERY.contains(typ));
    Ok(newer.map(|(typ, _)| FieldError::Unknown(typ)))
}

/// Fields that repeat: each value of `typ`, read by `one`.
fn each<T>(
    f: &mut Fields,
    typ: u64,
    one: impl Fn(Bytes) -> Result<T, FieldError>,
) -> Result<Vec<T>, FieldError> {
    std::iter::from_fn(|| f.maybe(typ)).map(one).collect()
}

fn write_collection(w: &mut TlvWriter, p: &PolicyId) {
    write_name(w, COLLECTION, &p.prefix());
}

fn collection(f: &mut Fields) -> Result<PolicyId, FieldError> {
    collection_of(f.one(COLLECTION)?)
}

fn collection_of(value: Bytes) -> Result<PolicyId, FieldError> {
    let name = read_name(COLLECTION, value)?;
    PolicyId::of_prefix(&name).ok_or_else(|| shape(format_args!("{name} is no collection's name")))
}

fn version(typ: u64, v: Bytes) -> Result<VersionName, FieldError> {
    let name = read_name(typ, v)?;
    VersionName::parse(name.clone()).map_err(|_| shape(format_args!("{name} is no version's name")))
}

/// What a program says first: the pass its agent gave it, and what it calls itself.
#[derive(Clone, PartialEq, Eq)]
pub struct Hello {
    pub version: u64,
    pub pass: [u8; 16],
    /// For logs and screens; it proves nothing.
    pub label: String,
}

impl Hello {
    pub fn encode(&self) -> Bytes {
        body(|w| {
            write_number(w, NUMBER, self.version);
            w.write_tlv(PASS, &self.pass);
            w.write_tlv(LABEL, self.label.as_bytes());
        })
    }

    /// Of a `Hello` of another version only the version is sure to be read.
    pub fn decode(b: &Bytes) -> Result<Hello, FieldError> {
        let version = Fields::read(b.clone())?.number(NUMBER)?;
        if version != VERSION {
            return Ok(Hello {
                version,
                pass: [0; 16],
                label: String::new(),
            });
        }
        read(b, |f| {
            Ok(Hello {
                version: f.number(NUMBER)?,
                pass: f.array(PASS)?,
                label: text(LABEL, &f.one(LABEL)?)?,
            })
        })
    }
}

fn count(f: &mut Fields) -> Result<usize, FieldError> {
    let n = f.number(NUMBER)?;
    usize::try_from(n).map_err(|_| shape(format_args!("{n} are too many")))
}

/// `value`, one octet, stands for something this program doesn't know: field `typ` is of a newer
/// version.
fn newer<T>(typ: u64) -> Result<T, FieldError> {
    Err(FieldError::Unknown(typ))
}

fn text(typ: u64, v: &Bytes) -> Result<String, FieldError> {
    let read = std::str::from_utf8(v).map(str::to_owned);
    read.map_err(|_| shape(format_args!("field {typ:#04x} is no text")))
}

/// What a program asks. From the first one that names a collection on, what changes in it is told
/// to one that isn't in a sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Make a collection: 16 random octets, so that asking again gives the same one.
    Create {
        root: [u8; 16],
        sharing: Sharing,
    },
    /// Join by this code.
    Join(Secret),
    Collections,
    /// Who it is for, if it may be used.
    Open(PolicyId),
    /// Save a value; one of no octets removes what stands there.
    Put {
        of: PolicyId,
        path: Name,
        /// 16 random octets of this write's own.
        id: [u8; 16],
        /// It was asked for before, and nobody heard the answer.
        again: bool,
        value: Load,
    },
    Read {
        of: PolicyId,
        path: Name,
    },
    Members(PolicyId),
    LetGo {
        of: PolicyId,
        person: Name,
        /// The version of the rules that had them in, as it was shown.
        seen: Option<Name>,
        agreed: Option<Lost>,
    },
    Invite {
        of: PolicyId,
        offer: Offer,
    },
    Codes(PolicyId),
    CloseCode {
        of: PolicyId,
        id: [u8; 16],
    },
    Split(PolicyId),
    Settle {
        of: PolicyId,
        people: Vec<Name>,
    },
    KeepSyncing(Option<bool>),
    /// Forget somebody else's collection on every device of the person.
    Leave(PolicyId),
    /// Send a message; only of an app in a sandbox.
    Emit {
        of: PolicyId,
        path: Name,
        mode: Mode,
        message: Load,
    },
    /// Begin a stream of [`Item`]s; only of an app in a sandbox.
    Get {
        of: PolicyId,
        what: Select,
    },
    Parties(PolicyId),
    MayRead(PolicyId),
    Authenticate {
        packet: Bytes,
        carried: Vec<Bytes>,
    },
    Objects {
        of: PolicyId,
        /// Those of these ids, else all.
        oids: Option<Vec<Name>>,
    },
    Together {
        of: PolicyId,
        oids: Vec<Name>,
    },
    Value {
        of: PolicyId,
        version: VersionName,
        fetch: bool,
    },
}

impl Ask {
    /// The type and the body of its record.
    pub fn encode(&self) -> (u8, Bytes) {
        let of_one = |typ, p| (typ, body(|w| write_collection(w, p)));
        match self {
            Ask::Create { root, sharing } => {
                let b = body(|w| {
                    w.write_tlv(ID, root);
                    write_sharing(w, *sharing);
                });
                (CREATE, b)
            }
            Ask::Join(code) => (JOIN, body(|w| w.write_tlv(CODE, code.0.as_bytes()))),
            Ask::Collections => (COLLECTIONS, Bytes::new()),
            Ask::Open(p) => of_one(OPEN, p),
            Ask::Put {
                of,
                path,
                id,
                again,
                value,
            } => {
                let b = body(|w| {
                    write_collection(w, of);
                    write_name(w, PATH, path);
                    w.write_tlv(ID, id);
                    write_flag(w, FLAG, *again);
                    value.write(w);
                });
                (PUT, b)
            }
            Ask::Read { of, path } => {
                let b = body(|w| {
                    write_collection(w, of);
                    write_name(w, PATH, path);
                });
                (READ, b)
            }
            Ask::Members(p) => of_one(MEMBERS, p),
            Ask::LetGo {
                of,
                person,
                seen,
                agreed,
            } => {
                let b = body(|w| {
                    write_collection(w, of);
                    write_name(w, PERSON, person);
                    write_names(w, VERSION_NAME, seen);
                    if let Some(lost) = agreed {
                        w.write_tlv(DIGEST, &lost.0);
                    }
                });
                (LET_GO, b)
            }
            Ask::Invite { of, offer } => {
                let b = body(|w| {
                    write_collection(w, of);
                    write_role(w, offer.role);
                    let ms = u64::try_from(offer.valid_for.as_millis()).unwrap_or(u64::MAX);
                    write_number(w, NUMBER, ms);
                    write_names(w, PERSON, &offer.readmit);
                });
                (INVITE, b)
            }
            Ask::Codes(p) => of_one(CODES, p),
            Ask::CloseCode { of, id } => {
                let b = body(|w| {
                    write_collection(w, of);
                    w.write_tlv(ID, id);
                });
                (CLOSE_CODE, b)
            }
            Ask::Split(p) => of_one(SPLIT, p),
            Ask::Leave(p) => of_one(LEAVE, p),
            Ask::Settle { of, people } => {
                let b = body(|w| {
                    write_collection(w, of);
                    write_names(w, PERSON, people);
                });
                (SETTLE, b)
            }
            Ask::KeepSyncing(set) => {
                let on = |on| match on {
                    true => KeepSyncing::On,
                    false => KeepSyncing::Off,
                };
                let b = body(|w| {
                    if let Some(set) = set {
                        write_syncing(w, on(*set));
                    }
                });
                (KEEP_SYNCING, b)
            }
            Ask::Emit {
                of,
                path,
                mode,
                message,
            } => {
                let b = body(|w| {
                    write_collection(w, of);
                    write_name(w, PATH, path);
                    match mode {
                        Mode::Latest => write_small(w, MODE, 0),
                        Mode::Reliable => write_small(w, MODE, 1),
                        Mode::Window(n) => {
                            write_small(w, MODE, 2);
                            write_number(w, NUMBER, u64::from(*n));
                        }
                    }
                    message.write(w);
                });
                (EMIT, b)
            }
            Ask::Get { of, what } => {
                let (path, below) = match what {
                    Select::Path(path) => (path, false),
                    Select::Prefix(path) => (path, true),
                };
                let b = body(|w| {
                    write_collection(w, of);
                    write_name(w, PATH, path);
                    write_flag(w, FLAG, below);
                });
                (GET, b)
            }
            Ask::Parties(p) => (PARTIES, body(|w| write_collection(w, p))),
            Ask::MayRead(p) => (MAY_READ, body(|w| write_collection(w, p))),
            Ask::Authenticate { packet, carried } => {
                let b = body(|w| {
                    w.write_tlv(PACKET, packet);
                    carried.iter().for_each(|c| w.write_tlv(CERT, c));
                });
                (AUTHENTICATE, b)
            }
            Ask::Objects { of, oids } => {
                let b = body(|w| {
                    write_collection(w, of);
                    write_flag(w, FLAG, oids.is_none());
                    write_names(w, OID, oids.iter().flatten());
                });
                (OBJECTS, b)
            }
            Ask::Together { of, oids } => {
                let b = body(|w| {
                    write_collection(w, of);
                    write_names(w, OID, oids);
                });
                (TOGETHER, b)
            }
            Ask::Value { of, version, fetch } => {
                let b = body(|w| {
                    write_collection(w, of);
                    write_name(w, VERSION_NAME, version.name());
                    write_flag(w, FLAG, *fetch);
                });
                (VALUE, b)
            }
        }
    }

    /// The collection it is about.
    pub fn of(&self) -> Option<&PolicyId> {
        match self {
            Ask::Open(p) | Ask::Members(p) | Ask::Codes(p) | Ask::Split(p) => Some(p),
            Ask::Parties(p) | Ask::MayRead(p) | Ask::Leave(p) => Some(p),
            Ask::Put { of, .. } | Ask::Read { of, .. } | Ask::LetGo { of, .. } => Some(of),
            Ask::Invite { of, .. } | Ask::CloseCode { of, .. } => Some(of),
            Ask::Settle { of, .. } | Ask::Emit { of, .. } | Ask::Get { of, .. } => Some(of),
            Ask::Objects { of, .. } | Ask::Together { of, .. } | Ask::Value { of, .. } => Some(of),
            Ask::Create { .. } | Ask::Join(_) | Ask::Collections => None,
            Ask::KeepSyncing(_) | Ask::Authenticate { .. } => None,
        }
    }

    /// The octets that go with it.
    pub fn load(&self) -> Option<&Load> {
        match self {
            Ask::Put { value: load, .. } | Ask::Emit { message: load, .. } => Some(load),
            _ => None,
        }
    }

    pub fn decode(typ: u8, b: &Bytes) -> Result<Ask, FieldError> {
        // What is in one that isn't known, nobody can say.
        if !matches!(
            typ,
            CREATE..=OPEN | PUT..=LEAVE | PARTIES..=TOGETHER | EMIT | GET
        ) {
            return newer(typ.into());
        }
        read(b, |f| {
            Ok(match typ {
                CREATE => Ask::Create {
                    root: f.array(ID)?,
                    sharing: sharing(f)?,
                },
                JOIN => Ask::Join(Secret(text(CODE, &f.one(CODE)?)?)),
                COLLECTIONS => Ask::Collections,
                OPEN => Ask::Open(collection(f)?),
                PUT => Ask::Put {
                    of: collection(f)?,
                    path: f.name(PATH)?,
                    id: f.array(ID)?,
                    again: f.flag(FLAG)?,
                    value: Load::read(f)?,
                },
                READ => Ask::Read {
                    of: collection(f)?,
                    path: f.name(PATH)?,
                },
                MEMBERS => Ask::Members(collection(f)?),
                LET_GO => Ask::LetGo {
                    of: collection(f)?,
                    person: f.name(PERSON)?,
                    seen: maybe_name(f, VERSION_NAME)?,
                    agreed: (f.maybe(DIGEST).map(|d| array(DIGEST, &d)))
                        .transpose()?
                        .map(Lost),
                },
                INVITE => Ask::Invite {
                    of: collection(f)?,
                    offer: Offer {
                        role: role(f)?,
                        valid_for: Duration::from_millis(f.number(NUMBER)?),
                        readmit: maybe_name(f, PERSON)?,
                    },
                },
                CODES => Ask::Codes(collection(f)?),
                CLOSE_CODE => Ask::CloseCode {
                    of: collection(f)?,
                    id: f.array(ID)?,
                },
                SPLIT => Ask::Split(collection(f)?),
                LEAVE => Ask::Leave(collection(f)?),
                SETTLE => Ask::Settle {
                    of: collection(f)?,
                    people: f.names(PERSON)?,
                },
                KEEP_SYNCING if f.is_over() => Ask::KeepSyncing(None),
                KEEP_SYNCING => match syncing(f)? {
                    KeepSyncing::On => Ask::KeepSyncing(Some(true)),
                    KeepSyncing::Off => Ask::KeepSyncing(Some(false)),
                    KeepSyncing::Ask => return Err(shape("nobody chooses to be asked")),
                },
                EMIT => Ask::Emit {
                    of: collection(f)?,
                    path: f.name(PATH)?,
                    mode: match f.array(MODE)? {
                        [0] => Mode::Latest,
                        [1] => Mode::Reliable,
                        [2] => {
                            let n = u32::try_from(f.number(NUMBER)?);
                            Mode::Window(n.map_err(|_| shape("a window of too many messages"))?)
                        }
                        [_] => return newer(MODE),
                    },
                    message: Load::read(f)?,
                },
                GET => {
                    let (of, path) = (collection(f)?, f.name(PATH)?);
                    let what = match f.flag(FLAG)? {
                        true => Select::Prefix(path),
                        false => Select::Path(path),
                    };
                    Ask::Get { of, what }
                }
                PARTIES => Ask::Parties(collection(f)?),
                MAY_READ => Ask::MayRead(collection(f)?),
                AUTHENTICATE => Ask::Authenticate {
                    packet: f.one(PACKET)?,
                    carried: each(f, CERT, Ok)?,
                },
                OBJECTS => {
                    let of = collection(f)?;
                    let all = f.flag(FLAG)?;
                    let oids = (!all).then(|| f.names(OID)).transpose()?;
                    Ask::Objects { of, oids }
                }
                TOGETHER => Ask::Together {
                    of: collection(f)?,
                    oids: f.names(OID)?,
                },
                VALUE => Ask::Value {
                    of: collection(f)?,
                    version: version(VERSION_NAME, f.one(VERSION_NAME)?)?,
                    fetch: f.flag(FLAG)?,
                },
                _ => return Err(FieldError::Unknown(typ.into())),
            })
        })
    }
}

fn maybe_name(f: &mut Fields, typ: u64) -> Result<Option<Name>, FieldError> {
    f.maybe(typ).map(|v| read_name(typ, v)).transpose()
}

/// What the service tells without being asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Push {
    Epoch(PolicyId, u64),
    Changed(Changed),
    Stands {
        /// Of the key.
        digest: [u8; 32],
        /// Until when (ms), or why not; `None`: nothing more is told of it.
        until: Option<Result<u64, Refused>>,
    },
    Mine(Mine),
    /// This app may use the collection no longer.
    Ended(PolicyId, Refused),
    /// A person has to settle who is in it.
    Needs(PolicyId),
    Alert(Alert),
}

/// What a program that is taken in is told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Welcome {
    pub mine: Mine,
    /// It is an app in a sandbox.
    pub sandboxed: bool,
}

impl Welcome {
    pub fn encode(&self) -> Bytes {
        body(|w| {
            self.mine.write(w);
            write_flag(w, FLAG, self.sandboxed);
        })
    }

    pub fn decode(b: &Bytes) -> Result<Welcome, FieldError> {
        read(b, |f| {
            Ok(Welcome {
                mine: Mine::read(f)?,
                sandboxed: f.flag(FLAG)?,
            })
        })
    }
}

/// This device's own key as the others know it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mine {
    pub signer: Signer,
    /// Until when it stands (ms), or why it doesn't.
    pub until: Result<u64, Refused>,
    /// Its certificate and the issuers'.
    pub chain: Vec<Bytes>,
}

impl Mine {
    fn write(&self, w: &mut TlvWriter) {
        write_signer(w, &self.signer);
        write_until(w, &self.until);
        self.chain.iter().for_each(|c| w.write_tlv(CERT, c));
    }

    fn read(f: &mut Fields) -> Result<Mine, FieldError> {
        Ok(Mine {
            signer: signer(f)?,
            until: until(f)?.ok_or_else(|| shape("whether the own key stands isn't said"))?,
            chain: each(f, CERT, Ok)?,
        })
    }
}

impl Push {
    /// Its whole record.
    pub fn encode(&self) -> Bytes {
        let (typ, b) = match self {
            Push::Epoch(p, n) => {
                let b = body(|w| {
                    write_collection(w, p);
                    write_number(w, NUMBER, *n);
                });
                (EPOCH, b)
            }
            Push::Changed(Changed::All) => (CHANGED, Bytes::new()),
            Push::Changed(Changed::These(these)) => {
                let b = body(|w| {
                    for (p, oid) in these {
                        write_collection(w, p);
                        write_name(w, OID, oid);
                    }
                });
                (CHANGED, b)
            }
            Push::Stands { digest, until } => {
                let b = body(|w| {
                    w.write_tlv(DIGEST, digest);
                    if let Some(until) = until {
                        write_until(w, until);
                    }
                });
                (STANDS, b)
            }
            Push::Mine(mine) => (MINE, body(|w| mine.write(w))),
            Push::Ended(p, why) => {
                let b = body(|w| {
                    write_collection(w, p);
                    write_refused(w, why);
                });
                (ENDED, b)
            }
            Push::Needs(p) => (NEEDS, body(|w| write_collection(w, p))),
            Push::Alert(alert) => {
                let (kind, names, count): (u8, Vec<&Name>, _) = match &alert.what {
                    What::Restored => (0, vec![], None),
                    What::Copied { device } => (1, vec![device], None),
                    What::Odd => (2, vec![], None),
                    What::Lost { key } => (3, vec![key], None),
                    What::DiskLow => (4, vec![], None),
                    What::Unrecorded => (5, vec![], None),
                    What::SharedComing => (6, vec![], None),
                    What::SharedKept { collections } => (7, vec![], Some(*collections)),
                    What::SharedMissing {
                        collections,
                        things,
                    } => (8, collections.iter().collect(), Some(*things)),
                    What::NoWay { collection, owner } => (9, vec![collection, owner], None),
                    What::TooOldToGive { collections } => (10, collections.iter().collect(), None),
                    What::UnknownMember { collection, person } => {
                        (11, vec![collection, person], None)
                    }
                    What::Newer { kind } => (*kind, vec![], None),
                };
                let b = body(|w| {
                    write_small(w, KIND, kind);
                    if let Some(count) = count {
                        write_number(w, NUMBER, count as u64);
                    }
                    write_names(w, DEVICE, names);
                    w.write_tlv(WHY, alert.why.as_bytes());
                });
                (ALERT, b)
            }
        };
        record(typ, 0, &b)
    }

    /// Whether [`decode`](Self::decode) knows such a record.
    pub(crate) fn is_known(typ: u8) -> bool {
        matches!(typ, EPOCH | CHANGED | STANDS | MINE | ENDED | NEEDS | ALERT)
    }

    pub fn decode(typ: u8, b: &Bytes) -> Result<Push, FieldError> {
        if typ == ALERT {
            return alert(b).map(Push::Alert);
        }
        read(b, |f| {
            Ok(match typ {
                MINE => Push::Mine(Mine::read(f)?),
                ENDED => {
                    let p = collection(f)?;
                    let why = maybe_refused(f)?;
                    let why = why.ok_or_else(|| shape("a right ended and it isn't said why"))?;
                    Push::Ended(p, why)
                }
                NEEDS => Push::Needs(collection(f)?),
                EPOCH => Push::Epoch(collection(f)?, f.number(NUMBER)?),
                CHANGED if f.is_over() => Push::Changed(Changed::All),
                CHANGED => {
                    let mut these = Vec::new();
                    while let Some(name) = f.maybe(COLLECTION) {
                        these.push((collection_of(name)?, f.name(OID)?));
                    }
                    Push::Changed(Changed::These(these))
                }
                STANDS => Push::Stands {
                    digest: f.array(DIGEST)?,
                    until: until(f)?,
                },
                _ => return Err(FieldError::Unknown(typ.into())),
            })
        })
    }
}

/// An alert. One that isn't known is still for a person to read.
fn alert(b: &Bytes) -> Result<Alert, FieldError> {
    let known = read(b, |f| {
        let what = match f.array(KIND)? {
            [0] => What::Restored,
            [1] => What::Copied {
                device: f.name(DEVICE)?,
            },
            [2] => What::Odd,
            [3] => What::Lost {
                key: f.name(DEVICE)?,
            },
            [4] => What::DiskLow,
            [5] => What::Unrecorded,
            [6] => What::SharedComing,
            [7] => What::SharedKept {
                collections: count(f)?,
            },
            [8] => What::SharedMissing {
                things: count(f)?,
                collections: f.names(DEVICE)?,
            },
            [9] => What::NoWay {
                collection: f.name(DEVICE)?,
                owner: f.name(DEVICE)?,
            },
            [10] => What::TooOldToGive {
                collections: f.names(DEVICE)?,
            },
            [11] => What::UnknownMember {
                collection: f.name(DEVICE)?,
                person: f.name(DEVICE)?,
            },
            [_] => return newer(KIND),
        };
        let why = text(WHY, &f.one(WHY)?)?;
        Ok(Alert { what, why })
    });
    let Err(FieldError::Unknown(_)) = known else {
        return known;
    };
    let mut f = Fields::read(b.clone())?;
    let mut newer = Alert {
        what: What::Newer { kind: 0 },
        why: "ndn-agent tells something newer than this app knows; update the app to read it"
            .into(),
    };
    while let Some((typ, v)) = f.any() {
        match typ {
            KIND => {
                let [kind] = array(KIND, &v)?;
                newer.what = What::Newer { kind };
            }
            WHY => newer.why = text(WHY, &v)?,
            _ => {}
        }
    }
    Ok(newer)
}

fn write_until(w: &mut TlvWriter, until: &Result<u64, Refused>) {
    match until {
        Ok(ms) => write_number(w, NUMBER, *ms),
        Err(e) => write_refused(w, e),
    }
}

fn until(f: &mut Fields) -> Result<Option<Result<u64, Refused>>, FieldError> {
    if let Some(ms) = f.maybe(NUMBER) {
        return Ok(Some(Ok(u64::from_be_bytes(array(NUMBER, &ms)?))));
    }
    Ok(maybe_refused(f)?.map(Err))
}

fn write_refused(w: &mut TlvWriter, e: &Refused) {
    w.write_tlv(REASON, &e.reason.to_wire().to_be_bytes());
    w.write_tlv(WHY, e.why.as_bytes());
    if let Some(ms) = e.retry_after_ms {
        w.write_tlv(RETRY, &ms.to_be_bytes());
    }
}

fn maybe_refused(f: &mut Fields) -> Result<Option<Refused>, FieldError> {
    let Some(reason) = f.maybe(REASON) else {
        return Ok(None);
    };
    let retry = |v: Bytes| array(RETRY, &v).map(u32::from_be_bytes);
    Ok(Some(Refused {
        reason: Reason::from_wire(u16::from_be_bytes(array(REASON, &reason)?)),
        why: text(WHY, &f.one(WHY)?)?,
        retry_after_ms: f.maybe(RETRY).map(retry).transpose()?,
    }))
}

pub fn encode_refused(e: &Refused) -> Bytes {
    body(|w| write_refused(w, e))
}

pub fn decode_refused(b: &Bytes) -> Result<Refused, FieldError> {
    read(b, |f| {
        maybe_refused(f)?.ok_or_else(|| shape("a refusal without a reason"))
    })
}

fn write_signer(w: &mut TlvWriter, s: &Signer) {
    write_name(w, KEY, &s.key);
    w.write_tlv(DIGEST, &s.key_digest);
    write_name(w, DEVICE, &s.device);
    write_name(w, PERSON, &s.person);
}

fn signer(f: &mut Fields) -> Result<Signer, FieldError> {
    Ok(Signer {
        key: f.name(KEY)?,
        key_digest: f.array(DIGEST)?,
        device: f.name(DEVICE)?,
        person: f.name(PERSON)?,
    })
}

/// The answer to [`Ask::Authenticate`]: the signer, and until when it stands.
pub fn encode_known(s: &Signer, until: &Result<u64, Refused>) -> Bytes {
    body(|w| {
        write_signer(w, s);
        write_until(w, until);
    })
}

pub fn decode_known(b: &Bytes) -> Result<(Signer, Result<u64, Refused>), FieldError> {
    read(b, |f| {
        let s = signer(f)?;
        let until = until(f)?.ok_or_else(|| shape("whether the signer stands isn't said"))?;
        Ok((s, until))
    })
}

/// The answer to [`Ask::Parties`]: who, and the epoch it is true for.
pub fn encode_parties(p: &Parties, epoch: u64) -> Bytes {
    body(|w| {
        write_number(w, NUMBER, epoch);
        write_names(w, WRITER, &p.writers);
        write_names(w, READER, &p.readers);
    })
}

pub fn decode_parties(b: &Bytes) -> Result<(Parties, u64), FieldError> {
    read(b, |f| {
        let epoch = f.number(NUMBER)?;
        let writers: BTreeSet<Name> = f.names(WRITER)?;
        let readers = f.names(READER)?;
        Ok((Parties { writers, readers }, epoch))
    })
}

fn write_standing(w: &mut TlvWriter, s: &Standing) {
    write_name(w, PERSON, &s.by);
    write_name(w, DEVICE, &s.device);
    // The version that stands is the first of them.
    write_name(w, VERSION_NAME, s.version.name());
    let rest = s.heads.iter().filter(|v| **v != s.version);
    rest.for_each(|v| write_name(w, VERSION_NAME, v.name()));
    w.write_tlv(OMITTED, &s.omitted.to_be_bytes());
    if let Some(device) = &s.said_again_by {
        write_name(w, AGAIN_BY, device);
    }
}

fn standing(f: &mut Fields) -> Result<Standing, FieldError> {
    let (by, device) = (f.name(PERSON)?, f.name(DEVICE)?);
    let heads = each(f, VERSION_NAME, |v| version(VERSION_NAME, v))?;
    let first = heads.first().cloned();
    Ok(Standing {
        by,
        device,
        version: first.ok_or_else(|| shape("nothing stands where something should"))?,
        heads,
        omitted: u32::from_be_bytes(f.array(OMITTED)?),
        said_again_by: match f.names::<Vec<Name>>(AGAIN_BY)?.as_slice() {
            [] => None,
            [device] => Some(device.clone()),
            _ => return Err(shape("two devices said one value again")),
        },
    })
}

/// The answer to [`Ask::Together`]; empty for `None`.
pub fn encode_standing(s: Option<&Standing>) -> Bytes {
    body(|w| {
        if let Some(s) = s {
            write_standing(w, s);
        }
    })
}

pub fn decode_standing(b: &Bytes) -> Result<Option<Standing>, FieldError> {
    read(b, |f| match f.is_over() {
        true => Ok(None),
        false => standing(f).map(Some),
    })
}

/// The answer to [`Ask::Objects`]; a set flag for `None`.
pub fn encode_found(found: Option<&Found>) -> Bytes {
    body(|w| {
        write_flag(w, FLAG, found.is_none());
        let Some(found) = found else { return };
        for o in &found.objects {
            w.write_nested(OBJECT, |w| {
                write_name(w, OID, &o.oid);
                write_name(w, PATH, &o.path);
                write_standing(w, &o.stands);
                write_flag(w, FLAG, o.removed);
            });
        }
        write_names(w, LATER, &found.later);
    })
}

pub fn decode_found(b: &Bytes) -> Result<Option<Found>, FieldError> {
    read(b, |f| {
        if f.flag(FLAG)? {
            return Ok(None);
        }
        let objects = each(f, OBJECT, |v| {
            read(&v, |f| {
                Ok(Object {
                    oid: f.name(OID)?,
                    path: f.name(PATH)?,
                    stands: Arc::new(standing(f)?),
                    removed: f.flag(FLAG)?,
                })
            })
        })?;
        let later = f.names(LATER)?;
        Ok(Some(Found { objects, later }))
    })
}
