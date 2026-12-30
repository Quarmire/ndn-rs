//! The answers to what an app asks for itself, and the items of its streams.

use ndn_channel::{Got, Kept, Message, Notice};
use ndn_join::{Code, CodeEntry, CodeState, Role};

use super::*;
use crate::types::{KeepSyncing, LetGo, Lost, Members, Sharing, Split};

/// Octets that go in the record that names them, or in parts behind it, and then how many.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Load {
    Whole(Bytes),
    InParts(u64),
}

impl Load {
    /// Of `octets`: whole if they are few.
    pub fn of(octets: &Bytes) -> Load {
        match octets.len() <= PART_MAX {
            true => Load::Whole(octets.clone()),
            false => Load::InParts(octets.len() as u64),
        }
    }

    pub fn len(&self) -> u64 {
        match self {
            Load::Whole(octets) => octets.len() as u64,
            Load::InParts(size) => *size,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn write(&self, w: &mut TlvWriter) {
        match self {
            Load::Whole(octets) => w.write_tlv(OCTETS, octets),
            Load::InParts(size) => write_number(w, SIZE, *size),
        }
    }

    pub(super) fn read(f: &mut Fields) -> Result<Load, FieldError> {
        match f.maybe(OCTETS) {
            Some(octets) => Ok(Load::Whole(octets)),
            None => Ok(Load::InParts(f.number(SIZE)?)),
        }
    }

    pub fn encode(&self) -> Bytes {
        body(|w| self.write(w))
    }

    pub fn decode(b: &Bytes) -> Result<Load, FieldError> {
        read(b, Load::read)
    }
}

/// A code's text: whoever has it is let in, so it is in no log.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret")
    }
}

pub(super) fn write_small(w: &mut TlvWriter, typ: u64, n: u8) {
    w.write_tlv(typ, &[n]);
}

/// The one of `all` that the octet of field `typ` stands for, by its place in them.
fn small<T: Copy>(f: &mut Fields, typ: u64, all: &[T]) -> Result<T, FieldError> {
    let [n] = f.array(typ)?;
    all.get(usize::from(n))
        .copied()
        .map_or_else(|| newer(typ), Ok)
}

pub(super) fn write_sharing(w: &mut TlvWriter, s: Sharing) {
    write_small(w, SHARING, s as u8);
}

pub(super) fn sharing(f: &mut Fields) -> Result<Sharing, FieldError> {
    let all = [Sharing::Private, Sharing::Shared, Sharing::Public];
    small(f, SHARING, &all)
}

pub(super) fn write_role(w: &mut TlvWriter, r: Role) {
    write_small(w, ROLE, u8::from(r == Role::Write));
}

pub(super) fn role(f: &mut Fields) -> Result<Role, FieldError> {
    small(f, ROLE, &[Role::Read, Role::Write])
}

pub(super) fn write_syncing(w: &mut TlvWriter, k: KeepSyncing) {
    write_small(w, SYNCING, k as u8);
}

pub(super) fn syncing(f: &mut Fields) -> Result<KeepSyncing, FieldError> {
    let all = [KeepSyncing::Ask, KeepSyncing::On, KeepSyncing::Off];
    small(f, SYNCING, &all)
}

/// The answer to [`Ask::Create`]; that to [`Ask::Collections`] is any number of them.
pub fn encode_collections(all: &[PolicyId]) -> Bytes {
    body(|w| all.iter().for_each(|p| write_collection(w, p)))
}

/// One whose name isn't known as a collection's is left out: a newer service may have others.
pub fn decode_collections(b: &Bytes) -> Result<Vec<PolicyId>, FieldError> {
    read(b, |f| {
        let names: Vec<Name> = f.names(COLLECTION)?;
        let all = names.iter().filter_map(PolicyId::of_prefix);
        Ok(all.collect())
    })
}

/// The answer to [`Ask::Join`].
pub fn encode_joined(p: &PolicyId, r: Role, s: Sharing) -> Bytes {
    body(|w| {
        write_collection(w, p);
        write_role(w, r);
        write_sharing(w, s);
    })
}

pub fn decode_joined(b: &Bytes) -> Result<(PolicyId, Role, Sharing), FieldError> {
    read(b, |f| Ok((collection(f)?, role(f)?, sharing(f)?)))
}

/// The answer to [`Ask::Open`].
pub fn encode_sharing(s: Sharing) -> Bytes {
    body(|w| write_sharing(w, s))
}

pub fn decode_sharing(b: &Bytes) -> Result<Sharing, FieldError> {
    read(b, sharing)
}

/// The answer to [`Ask::Put`]; empty when there was nothing to remove.
pub fn encode_saved(v: Option<&VersionName>) -> Bytes {
    body(|w| {
        if let Some(v) = v {
            write_name(w, VERSION_NAME, v.name());
        }
    })
}

pub fn decode_saved(b: &Bytes) -> Result<Option<VersionName>, FieldError> {
    read(b, |f| {
        let v = f.maybe(VERSION_NAME);
        v.map(|v| version(VERSION_NAME, v)).transpose()
    })
}

/// The answer to [`Ask::Read`] up to its value of `size` octets, which follows. The answer is
/// empty when nothing stands there.
pub fn encode_read(s: &Standing, size: usize) -> Bytes {
    body(|w| {
        write_standing(w, s);
        w.write_varu64(OCTETS);
        w.write_varu64(size as u64);
    })
}

/// `path`: what was asked for.
pub fn decode_read(b: &Bytes, path: &Name) -> Result<Option<Kept>, FieldError> {
    read(b, |f| {
        if f.is_over() {
            return Ok(None);
        }
        let stands = standing(f)?;
        Ok(Some(kept(path.clone(), stands, Some(f.one(OCTETS)?))))
    })
}

fn kept(path: Name, s: Standing, value: Option<Bytes>) -> Kept {
    Kept {
        path,
        value,
        version: Some(s.version),
        by: s.by,
        device: s.device,
        said_again_by: s.said_again_by,
        heads: s.heads,
        omitted: s.omitted,
    }
}

/// The answer to [`Ask::Members`].
pub fn encode_members(m: &Members) -> Bytes {
    body(|w| {
        write_name(w, PERSON, &m.owner);
        write_names(w, WRITER, &m.writers);
        write_names(w, READER, &m.readers);
        write_flag(w, FLAG, m.settled);
        write_name(w, VERSION_NAME, &m.version);
        if let Some(at) = m.heard {
            write_number(w, NUMBER, at);
        }
    })
}

pub fn decode_members(b: &Bytes) -> Result<Members, FieldError> {
    read(b, |f| {
        Ok(Members {
            owner: f.name(PERSON)?,
            writers: f.names(WRITER)?,
            readers: f.names(READER)?,
            settled: f.flag(FLAG)?,
            version: f.name(VERSION_NAME)?,
            heard: (f.maybe(NUMBER).map(|at| array(NUMBER, &at)))
                .transpose()?
                .map(u64::from_be_bytes),
        })
    })
}

/// The answer to [`Ask::LetGo`]; empty once it is done.
pub fn encode_let_go(l: &LetGo) -> Bytes {
    body(|w| {
        if let LetGo::WouldLose { lost, count } = l {
            w.write_tlv(DIGEST, &lost.0);
            write_number(w, NUMBER, u64::from(*count));
        }
    })
}

pub fn decode_let_go(b: &Bytes) -> Result<LetGo, FieldError> {
    read(b, |f| {
        if f.is_over() {
            return Ok(LetGo::Done);
        }
        let lost = Lost(f.array(DIGEST)?);
        let count = u32::try_from(f.number(NUMBER)?).unwrap_or(u32::MAX);
        Ok(LetGo::WouldLose { lost, count })
    })
}

/// The answer to [`Ask::Invite`].
pub fn encode_code(c: &Code) -> Bytes {
    body(|w| {
        w.write_tlv(CODE, c.text.as_bytes());
        w.write_tlv(ID, &c.id);
        write_number(w, NUMBER, c.until_ms);
    })
}

pub fn decode_code(b: &Bytes) -> Result<Code, FieldError> {
    read(b, |f| {
        Ok(Code {
            text: text(CODE, &f.one(CODE)?)?,
            id: f.array(ID)?,
            until_ms: f.number(NUMBER)?,
        })
    })
}

/// The answer to [`Ask::Codes`].
pub fn encode_codes(all: &[CodeEntry]) -> Bytes {
    body(|w| {
        for c in all {
            w.write_nested(ENTRY, |w| {
                w.write_tlv(ID, &c.id);
                write_collection(w, &c.collection);
                write_role(w, c.role);
                write_number(w, NUMBER, c.until_ms);
                let (state, person) = match &c.state {
                    CodeState::Open => (0, None),
                    CodeState::Used { person } => (1, Some(person)),
                    CodeState::Expired => (2, None),
                    CodeState::Closed => (3, None),
                };
                write_small(w, STATE, state);
                write_names(w, PERSON, person);
                if let Some(e) = &c.waiting {
                    write_refused(w, e);
                }
            });
        }
    })
}

/// A code of a kind or in a state that isn't known is given as one that lets in to write and is
/// open, which is the most it may be, and says that it is newer: so a person sees it and can close
/// it.
pub fn decode_codes(b: &Bytes) -> Result<Vec<CodeEntry>, FieldError> {
    let one = |f: &mut Fields| {
        Ok(CodeEntry {
            id: f.array(ID)?,
            collection: collection(f)?,
            role: role(f)?,
            until_ms: f.number(NUMBER)?,
            state: match f.array(STATE)? {
                [0] => CodeState::Open,
                [1] => CodeState::Used {
                    person: f.name(PERSON)?,
                },
                [2] => CodeState::Expired,
                [3] => CodeState::Closed,
                [_] => return newer(STATE),
            },
            waiting: maybe_refused(f)?,
        })
    };
    let of_newer = |v: Bytes, e: FieldError| {
        let mut f = Fields::read(v)?;
        let (id, collection) = (f.array(ID)?, collection(&mut f)?);
        f.one(ROLE)?;
        Ok(CodeEntry {
            id,
            collection,
            role: Role::Write,
            until_ms: f.number(NUMBER)?,
            state: CodeState::Open,
            waiting: Some(crate::refusal::old_app(e)),
        })
    };
    read(b, |f| {
        each(f, ENTRY, |v| match read(&v, one) {
            Err(e @ FieldError::Unknown(_)) => of_newer(v, e),
            read => read,
        })
    })
}

/// The answer to [`Ask::Split`]; a set flag for `None`.
pub fn encode_split(s: Option<&Split>) -> Bytes {
    body(|w| {
        write_flag(w, FLAG, s.is_none());
        if let Some(s) = s {
            write_names(w, EVERYWHERE, &s.everywhere);
            write_names(w, APART, &s.apart);
            write_names(w, DEVICE, &s.devices);
        }
    })
}

pub fn decode_split(b: &Bytes) -> Result<Option<Split>, FieldError> {
    read(b, |f| {
        if f.flag(FLAG)? {
            return Ok(None);
        }
        Ok(Some(Split {
            everywhere: f.names(EVERYWHERE)?,
            apart: f.names(APART)?,
            devices: f.names(DEVICE)?,
        }))
    })
}

/// The answer to [`Ask::KeepSyncing`].
pub fn encode_syncing(k: KeepSyncing) -> Bytes {
    body(|w| write_syncing(w, k))
}

pub fn decode_syncing(b: &Bytes) -> Result<KeepSyncing, FieldError> {
    read(b, syncing)
}

/// The body of a [`MORE`]: so many octets more may be sent.
pub fn encode_more(octets: u64) -> Bytes {
    body(|w| write_number(w, NUMBER, octets))
}

pub fn decode_more(b: &Bytes) -> Result<u64, FieldError> {
    read(b, |f| f.number(NUMBER))
}

/// What stands where `k` is, but for its value.
pub(crate) fn standing_of(k: &Kept) -> Option<Standing> {
    Some(Standing {
        version: k.version.clone()?,
        by: k.by.clone(),
        device: k.device.clone(),
        said_again_by: k.said_again_by.clone(),
        heads: k.heads.clone(),
        omitted: k.omitted,
    })
}

/// What a stream gives next: the body of an [`ITEM`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    /// What stands at a path. A version without a value: the value is long, and to be asked for.
    Kept(Kept),
    /// A message, whose own octets are left empty here: they are `load`, or in parts behind it.
    Live {
        message: Message,
        load: Load,
    },
    Notice(Notice),
    /// What was kept at the beginning was all given: from now on come changes and messages.
    Begun,
    /// Something of this kind that isn't known, or says more that has to be: of a newer service.
    Newer(u8),
}

impl From<Got> for Item {
    fn from(got: Got) -> Item {
        match got {
            Got::Live(mut message) => {
                let load = Load::of(&std::mem::take(&mut message.bytes));
                Item::Live { message, load }
            }
            Got::Kept(kept) => Item::Kept(kept),
        }
    }
}

impl Item {
    pub fn encode(&self) -> Bytes {
        body(|w| match self {
            Item::Kept(k) => {
                write_small(w, KIND, 1);
                write_name(w, PATH, &k.path);
                write_flag(w, FLAG, k.version.is_none());
                let Some(stands) = standing_of(k) else { return };
                write_standing(w, &stands);
                if let Some(value) = &k.value {
                    w.write_tlv(OCTETS, value);
                }
            }
            Item::Live { message, load } => {
                write_small(w, KIND, 2);
                write_name(w, PATH, &message.path);
                write_name(w, PERSON, &message.by);
                write_name(w, DEVICE, &message.device);
                write_number(w, CHANNEL, message.channel);
                write_number(w, NUMBER, message.seq);
                load.write(w);
            }
            Item::Notice(Notice::Lagged { missed }) => {
                write_small(w, KIND, 3);
                write_number(w, NUMBER, *missed);
            }
            Item::Notice(Notice::Retracted {
                device,
                channel,
                from,
                to,
            }) => {
                write_small(w, KIND, 4);
                write_name(w, DEVICE, device);
                write_number(w, CHANNEL, *channel);
                write_number(w, NUMBER, *from);
                write_number(w, NUMBER, *to);
            }
            Item::Notice(Notice::SenderEnded { device, why }) => {
                write_small(w, KIND, 5);
                write_name(w, DEVICE, device);
                write_refused(w, why);
            }
            Item::Notice(Notice::KeptEnded { why }) => {
                write_small(w, KIND, 6);
                write_refused(w, why);
            }
            Item::Begun => write_small(w, KIND, 7),
            Item::Newer(kind) => write_small(w, KIND, *kind),
        })
    }

    pub fn decode(b: &Bytes) -> Result<Item, FieldError> {
        let why = |f: &mut Fields| {
            maybe_refused(f)?.ok_or_else(|| shape("something ended and it isn't said why"))
        };
        let item = read(b, |f| {
            Ok(match f.array(KIND)? {
                [1] => {
                    let path = f.name(PATH)?;
                    if f.flag(FLAG)? {
                        return Ok(Item::Kept(Kept {
                            path,
                            value: None,
                            version: None,
                            by: Name::root(),
                            device: Name::root(),
                            said_again_by: None,
                            heads: Vec::new(),
                            omitted: 0,
                        }));
                    }
                    let stands = standing(f)?;
                    Item::Kept(kept(path, stands, f.maybe(OCTETS)))
                }
                [2] => Item::Live {
                    message: Message {
                        path: f.name(PATH)?,
                        bytes: Bytes::new(),
                        by: f.name(PERSON)?,
                        device: f.name(DEVICE)?,
                        channel: f.number(CHANNEL)?,
                        seq: f.number(NUMBER)?,
                    },
                    load: Load::read(f)?,
                },
                [3] => Item::Notice(Notice::Lagged {
                    missed: f.number(NUMBER)?,
                }),
                [4] => Item::Notice(Notice::Retracted {
                    device: f.name(DEVICE)?,
                    channel: f.number(CHANNEL)?,
                    from: f.number(NUMBER)?,
                    to: f.number(NUMBER)?,
                }),
                [5] => Item::Notice(Notice::SenderEnded {
                    device: f.name(DEVICE)?,
                    why: why(f)?,
                }),
                [6] => Item::Notice(Notice::KeptEnded { why: why(f)? }),
                [7] => Item::Begun,
                [_] => return newer(KIND),
            })
        });
        match item {
            Err(FieldError::Unknown(_)) => {
                let kinds = |(typ, v): (u64, Bytes)| (typ == KIND).then(|| array(KIND, &v));
                let mut f = Fields::read(b.clone())?;
                let kind = std::iter::from_fn(|| f.any()).find_map(kinds);
                let [kind] = kind.unwrap_or(Ok([0]))?;
                Ok(Item::Newer(kind))
            }
            item => item,
        }
    }
}
