//! The commands that keep a [`Table`](crate::Table) (`docs/specs/join.md`, Told to another
//! process). Their types are of one octet and local to them, so none is registered.
//!
//! Fields come in the order given. Odd types are critical, even ones reserved for additive
//! fields: an unknown even one is passed over, an unknown odd one is `Upgrade` 224. Everything
//! else that breaks the shape is `FixRequest` 225.

use std::collections::BTreeSet;
use std::iter::Peekable;
use std::vec::IntoIter;

use bytes::Bytes;
use ndn_packet::Name;
use ndn_refusal::Refused;
use ndn_tlv::{TlvReader, TlvWriter};

use crate::refusal::{malformed, upgrade};
use crate::rows::owner_of;
use crate::{Collection, Departure, Entry, Grant, InviterRoutes, LinkChange, Mark, Routes};

const NUMBER: u64 = 0x81;
const OCTETS: u64 = 0x83;
/// Empty: with these octets the changes are whole.
const LAST: u64 = 0x85;

pub(crate) const RESET: u64 = 0x91;
const COLLECTION: u64 = 0x93;
const GONE: u64 = 0x95;
const KNOWN: u64 = 0x97;
const ROUTES: u64 = 0x99;
const OPEN_UNTIL: u64 = 0x9B;
const GRANT: u64 = 0x9D;
const REVOKE: u64 = 0x9F;
const DEPARTURE: u64 = 0xA1;

const FOLDER: u64 = 0xB1;
const KEY: u64 = 0xB3;
const PERSON: u64 = 0xB5;
const WRITE: u64 = 0xB7;
const VERSION: u64 = 0xB9;
const PAYLOAD: u64 = 0xBB;
/// Milliseconds since the Unix epoch, 8 octets.
const UNTIL: u64 = 0xBD;
const LIST: u64 = 0xBF;
const KEYS: u64 = 0xC1;
const GROUP: u64 = 0xC3;
const WRITER: u64 = 0xC5;
const REMOVED: u64 = 0xC7;
const READER: u64 = 0xC9;
const INVITER: u64 = 0xCB;
const MARKS: u64 = 0xCD;
/// The paths of one collection joined.
const JOINED: u64 = 0xCF;
const OWNER: u64 = 0xD1;
const OWNED: u64 = 0xD3;

/// The most octets of changes in one command: it goes in a packet with what signs it.
const PART_MAX: usize = 48 * 1024;

/// The commands that tell a table `changes`, applied together; the first has the number `first`,
/// each other one more.
pub fn encode(first: u64, changes: &[LinkChange]) -> Vec<Bytes> {
    let mut w = TlvWriter::new();
    changes.iter().for_each(|c| write_change(&mut w, c));
    let body = w.finish();
    let parts = body.chunks(PART_MAX);
    let last = parts.len().saturating_sub(1);
    let numbered = (first..).zip(parts.enumerate());
    numbered
        .map(|(number, (i, octets))| part(number, i == last, octets))
        .collect()
}

pub(crate) fn part(number: u64, last: bool, octets: &[u8]) -> Bytes {
    let mut w = TlvWriter::with_capacity(octets.len() + 24);
    w.write_tlv(NUMBER, &number.to_be_bytes());
    w.write_tlv(OCTETS, octets);
    if last {
        w.write_tlv(LAST, &[]);
    }
    w.finish()
}

fn write_name(w: &mut TlvWriter, typ: u64, name: &Name) {
    w.write_tlv(typ, &name.encode_to_tlv());
}

fn write_names<'a>(w: &mut TlvWriter, typ: u64, of: impl IntoIterator<Item = &'a Name>) {
    of.into_iter().for_each(|x| write_name(w, typ, x));
}

fn write_flag(w: &mut TlvWriter, typ: u64, set: bool) {
    if set {
        w.write_tlv(typ, &[]);
    }
}

fn write_change(w: &mut TlvWriter, change: &LinkChange) {
    match change {
        LinkChange::Reset => w.write_tlv(RESET, &[]),
        LinkChange::Collection(c) => w.write_nested(COLLECTION, |w| {
            write_name(w, FOLDER, &c.folder);
            write_name(w, LIST, &c.list);
            write_name(w, KEYS, &c.keys);
            write_name(w, GROUP, &c.group);
            write_names(w, WRITER, &c.writers);
            write_names(w, REMOVED, &c.removed);
            write_names(w, READER, &c.readers);
            write_flag(w, WRITE, c.write);
            if let Some((device, key)) = &c.inviter {
                write_name(w, INVITER, device);
                w.write_tlv(KEY, key);
            }
        }),
        LinkChange::Gone(folder) => w.write_nested(GONE, |w| write_name(w, FOLDER, folder)),
        LinkChange::Known { folder, marks } => w.write_nested(KNOWN, |w| {
            write_name(w, FOLDER, folder);
            w.write_tlv(MARKS, marks.as_flattened());
        }),
        LinkChange::Routes(r) => w.write_nested(ROUTES, |w| {
            for j in &r.joined {
                w.write_nested(JOINED, |w| {
                    w.write_tlv(KEY, &j.inviter);
                    write_name(w, OWNER, &j.owner);
                    write_names(w, OWNED, &j.owned);
                    write_names(w, PERSON, &j.persons);
                });
            }
            write_names(w, WRITER, &r.own);
        }),
        LinkChange::OpenUntil(ms) => {
            w.write_nested(OPEN_UNTIL, |w| w.write_tlv(UNTIL, &ms.to_be_bytes()));
        }
        LinkChange::Entry(Entry::Grant(g)) => w.write_nested(GRANT, |w| {
            w.write_tlv(KEY, &g.key);
            write_name(w, PERSON, &g.person);
            write_name(w, FOLDER, &g.folder);
            write_flag(w, WRITE, g.write);
        }),
        LinkChange::Entry(Entry::Revoke { key, folder }) => w.write_nested(REVOKE, |w| {
            w.write_tlv(KEY, key);
            write_name(w, FOLDER, folder);
        }),
        LinkChange::Entry(Entry::Departure(d)) => w.write_nested(DEPARTURE, |w| {
            w.write_tlv(KEY, &d.key);
            write_name(w, PERSON, &d.person);
            write_name(w, FOLDER, &d.folder);
            write_name(w, VERSION, &d.version);
            if let Some(p) = &d.payload {
                w.write_tlv(PAYLOAD, p);
            }
            w.write_tlv(UNTIL, &d.until_ms.to_be_bytes());
        }),
    }
}

/// A command, read.
pub(crate) struct Part {
    pub(crate) number: u64,
    pub(crate) last: bool,
    pub(crate) octets: Bytes,
}

pub(crate) fn command(wire: &Bytes) -> Result<Part, Refused> {
    let mut f = Fields::read(wire.clone())?;
    let part = Part {
        number: f.number(NUMBER)?,
        octets: f.one(OCTETS)?,
        last: f.flag(LAST)?,
    };
    f.end()?;
    if part.octets.is_empty() {
        return Err(malformed("a command says nothing"));
    }
    Ok(part)
}

pub(crate) fn changes(body: Bytes) -> Result<Vec<LinkChange>, Refused> {
    let all = Fields::read(body)?;
    all.0.map(|(typ, v)| change(typ, v)).collect()
}

fn change(typ: u64, value: Bytes) -> Result<LinkChange, Refused> {
    // Of a change nobody knows here, nor are the fields.
    let mut f = match typ {
        RESET..=DEPARTURE => Fields::read(value)?,
        _ => return Err(upgrade(typ)),
    };
    let out = match typ {
        RESET => LinkChange::Reset,
        COLLECTION => LinkChange::Collection(f.collection()?),
        GONE => LinkChange::Gone(f.name(FOLDER)?),
        KNOWN => LinkChange::Known {
            folder: f.name(FOLDER)?,
            marks: marks(&f.one(MARKS)?)?,
        },
        ROUTES => {
            let mut joined = Vec::new();
            while let Some(v) = f.maybe(JOINED) {
                let mut j = Fields::read(v)?;
                joined.push(InviterRoutes {
                    inviter: j.digest(KEY)?,
                    owner: j.name(OWNER)?,
                    owned: j.names(OWNED)?,
                    persons: j.names(PERSON)?,
                });
                j.end()?;
            }
            LinkChange::Routes(Routes {
                joined,
                own: f.names(WRITER)?,
            })
        }
        OPEN_UNTIL => LinkChange::OpenUntil(f.number(UNTIL)?),
        GRANT => LinkChange::Entry(Entry::Grant(Grant {
            key: f.digest(KEY)?,
            person: f.name(PERSON)?,
            folder: f.name(FOLDER)?,
            write: f.flag(WRITE)?,
        })),
        REVOKE => LinkChange::Entry(Entry::Revoke {
            key: f.digest(KEY)?,
            folder: f.name(FOLDER)?,
        }),
        DEPARTURE => LinkChange::Entry(Entry::Departure(Departure {
            key: f.digest(KEY)?,
            person: f.name(PERSON)?,
            folder: f.name(FOLDER)?,
            version: f.name(VERSION)?,
            payload: f.maybe(PAYLOAD).map(|v| array(PAYLOAD, &v)).transpose()?,
            until_ms: f.number(UNTIL)?,
        })),
        _ => return Err(upgrade(typ)),
    };
    f.end()?;
    Ok(out)
}

fn marks(v: &Bytes) -> Result<Vec<Mark>, Refused> {
    match v.as_chunks() {
        (marks, []) => Ok(marks.to_vec()),
        _ => Err(malformed("the marks of what is known are not of 16 octets")),
    }
}

fn array<const N: usize>(typ: u64, v: &[u8]) -> Result<[u8; N], Refused> {
    let n = v.len();
    v.try_into()
        .map_err(|_| malformed(format_args!("field {typ:#04x} has {n} octets, not {N}")))
}

/// The fields of a value that are to be read, in their order.
struct Fields(Peekable<IntoIter<(u64, Bytes)>>);

impl Fields {
    fn read(value: Bytes) -> Result<Fields, Refused> {
        let mut r = TlvReader::new(value);
        let mut all = Vec::new();
        while !r.is_empty() {
            let (typ, v) = r
                .read_tlv()
                .map_err(|e| malformed(format_args!("a command is no TLV ({e:?})")))?;
            if typ & 1 == 1 {
                all.push((typ, v));
            }
        }
        Ok(Fields(all.into_iter().peekable()))
    }

    fn maybe(&mut self, typ: u64) -> Option<Bytes> {
        self.0.next_if(|f| f.0 == typ).map(|f| f.1)
    }

    fn one(&mut self, typ: u64) -> Result<Bytes, Refused> {
        self.maybe(typ)
            .ok_or_else(|| malformed(format_args!("field {typ:#04x} is not where it should be")))
    }

    fn flag(&mut self, typ: u64) -> Result<bool, Refused> {
        match self.maybe(typ) {
            Some(v) => array::<0>(typ, &v).map(|_| true),
            None => Ok(false),
        }
    }

    fn number(&mut self, typ: u64) -> Result<u64, Refused> {
        array(typ, &self.one(typ)?).map(u64::from_be_bytes)
    }

    fn digest(&mut self, typ: u64) -> Result<[u8; 32], Refused> {
        array(typ, &self.one(typ)?)
    }

    fn name(&mut self, typ: u64) -> Result<Name, Refused> {
        read_name(typ, self.one(typ)?)
    }

    fn names<C: FromIterator<Name>>(&mut self, typ: u64) -> Result<C, Refused> {
        std::iter::from_fn(|| self.maybe(typ))
            .map(|v| read_name(typ, v))
            .collect()
    }

    fn collection(&mut self) -> Result<Collection, Refused> {
        let folder = self.name(FOLDER)?;
        let owner = owner_of(&folder)
            .ok_or_else(|| malformed(format_args!("{folder} is no collection's name")))?;
        let mut under = |typ| {
            let name = self.name(typ)?;
            match name.has_prefix(&owner) && name.len() == owner.len() + 2 {
                true => Ok(name),
                false => Err(malformed(format_args!("{name} is not {owner}'s to have"))),
            }
        };
        let (list, keys, group) = (under(LIST)?, under(KEYS)?, under(GROUP)?);
        Ok(Collection {
            folder,
            owner,
            list,
            keys,
            group,
            writers: self.names::<BTreeSet<_>>(WRITER)?,
            removed: self.names(REMOVED)?,
            readers: self.names(READER)?,
            write: self.flag(WRITE)?,
            inviter: match self.maybe(INVITER) {
                Some(v) => Some((read_name(INVITER, v)?, self.digest(KEY)?)),
                None => None,
            },
        })
    }

    fn end(&mut self) -> Result<(), Refused> {
        match self.0.peek() {
            None => Ok(()),
            Some((typ, _)) if (NUMBER..=OWNED).contains(typ) => Err(malformed(format_args!(
                "field {typ:#04x} is not where it should be"
            ))),
            Some((typ, _)) => Err(upgrade(*typ)),
        }
    }
}

fn read_name(typ: u64, v: Bytes) -> Result<Name, Refused> {
    let name = Name::decode_from_tlv(v.clone()).ok();
    name.filter(|n| n.encode_to_tlv() == v)
        .ok_or_else(|| malformed(format_args!("field {typ:#04x} is not one Name")))
}
