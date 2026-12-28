//! The records between the program that keeps the collections and those that use them
//! (`docs/specs/data-service.md`, The records). A record is its length (u32) of what follows, its
//! type (u8), the number of the request it belongs to (u32) and its body, whose fields
//! `ndn_packet::fields` reads. All of it is versioned as a whole: [`VERSION`].

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use ndn_channel::{Found, Object, Parties, Standing};
use ndn_object::VersionName;
use ndn_packet::Name;
use ndn_packet::fields::{
    FieldError, Fields, array, read_name, write_flag, write_name, write_names, write_number,
};
use ndn_policy::{Changed, PolicyId, Signer};
use ndn_refusal::{Reason, Refused};
use ndn_tlv::TlvWriter;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Another one isn't spoken.
pub const VERSION: u64 = 1;
/// The most octets of a record behind its length.
pub const RECORD_MAX: usize = 1024 * 1024;
/// The same of a [`HELLO`], which anybody may send.
pub const HELLO_MAX: usize = 4 * 1024;
/// The most octets of an answer that go in one record; a longer one goes in parts of this size,
/// so that nothing else waits for it.
pub const PART_MAX: usize = 256 * 1024;
/// The requests on the way in one session.
pub const ASKS_MAX: usize = 32;

/// The most octets of an answer: the longest value, and as much again for a long list.
pub const ANSWER_MAX: u64 = 128 << 20;

pub const HELLO: u8 = 1;
/// The program is taken in. Its body is that of a [`Push::Mine`].
pub const WELCOME: u8 = 2;
/// The answer to a request.
pub const DONE: u8 = 3;
pub const REFUSED: u8 = 4;
/// Octets of an answer that is longer than [`PART_MAX`]; an empty one ends it.
pub const PART: u8 = 5;
/// The request of this number is given up.
pub const STOP: u8 = 6;
const VALUE: u8 = 26;
const PARTIES: u8 = 40;
const MAY_READ: u8 = 41;
const AUTHENTICATE: u8 = 42;
const OBJECTS: u8 = 43;
const TOGETHER: u8 = 44;
const EPOCH: u8 = 64;
const CHANGED: u8 = 65;
const STANDS: u8 = 66;
const MINE: u8 = 67;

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
const EVERY: std::ops::RangeInclusive<u64> = COLLECTION..=AGAIN_BY;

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
    let out = fields(&mut f)?;
    f.end(EVERY)?;
    Ok(out)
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
    let name = f.name(COLLECTION)?;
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
        let mut f = Fields::read(b.clone())?;
        let version = f.number(NUMBER)?;
        if version != VERSION {
            return Ok(Hello {
                version,
                pass: [0; 16],
                label: String::new(),
            });
        }
        let hello = Hello {
            version,
            pass: f.array(PASS)?,
            label: text(LABEL, &f.one(LABEL)?)?,
        };
        f.end(EVERY)?;
        Ok(hello)
    }
}

fn text(typ: u64, v: &Bytes) -> Result<String, FieldError> {
    let read = std::str::from_utf8(v).map(str::to_owned);
    read.map_err(|_| shape(format_args!("field {typ:#04x} is no text")))
}

/// A call of the data core. From the first one that names a collection on, what changes in it is
/// told.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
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
        match self {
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
            Ask::Parties(p) | Ask::MayRead(p) => Some(p),
            Ask::Objects { of, .. } | Ask::Together { of, .. } | Ask::Value { of, .. } => Some(of),
            Ask::Authenticate { .. } => None,
        }
    }

    pub fn decode(typ: u8, b: &Bytes) -> Result<Ask, FieldError> {
        read(b, |f| {
            Ok(match typ {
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
    pub fn encode(&self) -> Bytes {
        body(|w| {
            write_signer(w, &self.signer);
            write_until(w, &self.until);
            self.chain.iter().for_each(|c| w.write_tlv(CERT, c));
        })
    }

    pub fn decode(b: &Bytes) -> Result<Mine, FieldError> {
        read(b, |f| {
            Ok(Mine {
                signer: signer(f)?,
                until: until(f)?.ok_or_else(|| shape("whether the own key stands isn't said"))?,
                chain: each(f, CERT, Ok)?,
            })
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
            Push::Mine(mine) => (MINE, mine.encode()),
        };
        record(typ, 0, &b)
    }

    pub fn decode(typ: u8, b: &Bytes) -> Result<Push, FieldError> {
        if typ == MINE {
            return Mine::decode(b).map(Push::Mine);
        }
        read(b, |f| {
            Ok(match typ {
                EPOCH => Push::Epoch(collection(f)?, f.number(NUMBER)?),
                CHANGED if b.is_empty() => Push::Changed(Changed::All),
                CHANGED => {
                    let mut these = Vec::new();
                    while let Some(name) = f.maybe(COLLECTION) {
                        let name = read_name(COLLECTION, name)?;
                        let p = PolicyId::of_prefix(&name)
                            .ok_or_else(|| shape(format_args!("{name} is no collection's name")))?;
                        these.push((p, f.name(OID)?));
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

/// The body of a [`DONE`]: all of the answer, or how long the parts behind it are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Done {
    Whole(Bytes),
    InParts(u64),
}

impl Done {
    pub fn encode(&self) -> Bytes {
        body(|w| match self {
            Done::Whole(octets) => w.write_tlv(OCTETS, octets),
            Done::InParts(size) => write_number(w, SIZE, *size),
        })
    }

    pub fn decode(b: &Bytes) -> Result<Done, FieldError> {
        read(b, |f| match f.maybe(OCTETS) {
            Some(octets) => Ok(Done::Whole(octets)),
            None => Ok(Done::InParts(f.number(SIZE)?)),
        })
    }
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
    if b.is_empty() {
        return Ok(None);
    }
    read(b, standing).map(Some)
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
