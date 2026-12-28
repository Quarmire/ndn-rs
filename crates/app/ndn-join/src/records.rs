//! The records of codes and joins: `/localhost/ndn-join/code/<token>` and
//! `/localhost/ndn-join/in/<owner>/<pid>`, never served. Each is one value, a version octet and
//! fields, rewritten whole and synced, so no two can disagree. A damaged one is named and left
//! out, and the others work.

use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::{Name, NameComponent, tlv_type};
use ndn_policy::PolicyId;
use ndn_refusal::Refused;
use ndn_sync::DataStore;
use ndn_tlv::{TlvReader, TlvWriter};
use zeroize::Zeroizing;

use crate::wire::fields;
use crate::{Role, refusal};

/// The version octet of every record.
const VERSION: u8 = 1;

/// Whose a code is from the first ask that was judged good.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Claim {
    pub(crate) key: Name,
    pub(crate) digest: [u8; 32],
    pub(crate) person: Name,
    /// The person was held here before the claim, so dropping it leaves nobody new behind.
    pub(crate) held: bool,
    /// The key was judged by what is held of the person here, which no older context they show
    /// can get around. Only then may it link.
    pub(crate) proved: bool,
}

/// Whom a code brings back, and the entries that let them go when it was made: the ones it may
/// undo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Back {
    pub(crate) person: Name,
    pub(crate) rids: Vec<[u8; 16]>,
}

/// A code this device made.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CodeRecord {
    pub(crate) token: [u8; 16],
    pub(crate) collection: PolicyId,
    pub(crate) role: Role,
    pub(crate) until_ms: u64,
    pub(crate) secret: Zeroizing<[u8; 16]>,
    pub(crate) claim: Option<Claim>,
    /// The policy version that let the claim's person in.
    pub(crate) used: Option<Name>,
    /// When that person was let go.
    pub(crate) let_go_ms: Option<u64>,
    pub(crate) closed_ms: Option<u64>,
    pub(crate) readmit: Option<Back>,
}

/// Never the secret.
impl std::fmt::Debug for CodeRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodeRecord")
            .field("token", &self.token)
            .field("collection", &self.collection)
            .field("until_ms", &self.until_ms)
            .field("claim", &self.claim)
            .field("used", &self.used)
            .field("let_go_ms", &self.let_go_ms)
            .field("closed_ms", &self.closed_ms)
            .field("readmit", &self.readmit)
            .finish_non_exhaustive()
    }
}

/// A collection this device was let into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct JoinedRecord {
    pub(crate) token: [u8; 16],
    pub(crate) collection: PolicyId,
    pub(crate) role: Role,
    /// The device that let it in, and its key's digest.
    pub(crate) inviter: Name,
    pub(crate) inviter_key: [u8; 32],
    pub(crate) version: Name,
}

/// Everything read at the start.
#[derive(Debug, Default)]
pub(crate) struct Loaded {
    pub(crate) codes: Vec<CodeRecord>,
    pub(crate) joined: Vec<JoinedRecord>,
    /// The token of each code whose record is damaged, and what to say of it.
    pub(crate) bad_codes: Vec<([u8; 16], Refused)>,
    /// What to say of each other damaged record.
    pub(crate) bad: Vec<Refused>,
}

pub(crate) struct Records(pub(crate) Arc<dyn DataStore>);

fn under(kind: &str) -> Name {
    Name::root()
        .append("localhost")
        .append("ndn-join")
        .append(kind)
}

fn code_at(token: &[u8; 16]) -> Name {
    under("code").append(token)
}

fn joined_at(p: &PolicyId) -> Name {
    let of = |n: &Name| NameComponent::generic(n.encode_to_tlv());
    under("in")
        .append_component(of(&p.owner))
        .append_component(of(&p.pid))
}

impl Records {
    pub(crate) fn load(&self) -> Loaded {
        let mut out = Loaded::default();
        for (at, v) in self.0.scan_under(&under("code"), 0) {
            let token = (at.components().last()).and_then(|c| c.value.as_ref().try_into().ok());
            let rec = token.and_then(|t| decode_code(t, &v));
            match (rec, token) {
                (Some(rec), _) => out.codes.push(rec),
                (None, Some(t)) => out.bad_codes.push((t, damaged(&at))),
                (None, None) => out.bad.push(damaged(&at)),
            }
        }
        for (at, v) in self.0.scan_under(&under("in"), 0) {
            match decode_joined(&v).filter(|r| joined_at(&r.collection) == at) {
                Some(rec) => out.joined.push(rec),
                None => out.bad.push(damaged(&at)),
            }
        }
        out
    }

    pub(crate) async fn put_code(&self, rec: &CodeRecord) -> Result<(), Refused> {
        let at = code_at(&rec.token);
        self.0.insert(at.clone(), encode_code(rec));
        self.sync(&at).await
    }

    pub(crate) async fn put_joined(&self, rec: &JoinedRecord) -> Result<(), Refused> {
        let at = joined_at(&rec.collection);
        self.0.insert(at.clone(), encode_joined(rec));
        self.sync(&at).await
    }

    pub(crate) async fn drop_joined(&self, p: &PolicyId) -> Result<(), Refused> {
        let at = joined_at(p);
        self.0.remove(&at);
        self.sync(&at).await
    }

    /// Forget a code nobody is told of any more. Not synced: one that comes back is forgotten
    /// again.
    pub(crate) fn forget_code(&self, token: &[u8; 16]) {
        self.0.remove(&code_at(token));
    }

    async fn sync(&self, at: &Name) -> Result<(), Refused> {
        let done = if self.0.sync_is_immediate() {
            self.0.sync()
        } else {
            self.flush().await
        };
        done.map_err(|e| refusal::record(at, format_args!("couldn't be made durable ({e})")))
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn flush(&self) -> std::io::Result<()> {
        let store = Arc::clone(&self.0);
        let done = tokio::task::spawn_blocking(move || store.sync()).await;
        done.map_err(std::io::Error::other)?
    }

    #[cfg(target_arch = "wasm32")]
    async fn flush(&self) -> std::io::Result<()> {
        self.0.sync()
    }
}

fn damaged(at: &Name) -> Refused {
    refusal::record(at, "is damaged")
}

fn write_policy(w: &mut TlvWriter, p: &PolicyId) {
    w.write_nested(OF, |w| {
        w.write_raw(&p.owner.encode_to_tlv());
        w.write_raw(&p.pid.encode_to_tlv());
    });
}

/// The fields of a record, all odd, so that one of newer software is damaged and not misread.
const OF: u64 = 1;
const ROLE: u64 = 3;
const UNTIL: u64 = 5;
const SECRET: u64 = 7;
const CLAIM: u64 = 9;
const VERSION_NAME: u64 = 11;
const LET_GO: u64 = 13;
const CLOSED: u64 = 15;
const TOKEN: u64 = 17;
const INVITER: u64 = 19;
const READMIT: u64 = 21;

fn encode_code(rec: &CodeRecord) -> Bytes {
    let mut w = TlvWriter::new();
    w.write_raw(&[VERSION]);
    write_policy(&mut w, &rec.collection);
    w.write_tlv(ROLE, &[rec.role as u8]);
    w.write_tlv(UNTIL, &rec.until_ms.to_be_bytes());
    w.write_tlv(SECRET, &*rec.secret);
    if let Some(c) = &rec.claim {
        w.write_nested(CLAIM, |w| {
            w.write_raw(&c.key.encode_to_tlv());
            w.write_raw(&c.person.encode_to_tlv());
            w.write_raw(&c.digest);
            w.write_raw(&[c.held as u8, c.proved as u8]);
        });
    }
    for (t, v) in [
        (VERSION_NAME, rec.used.as_ref().map(Name::encode_to_tlv)),
        (LET_GO, rec.let_go_ms.map(time)),
        (CLOSED, rec.closed_ms.map(time)),
    ] {
        if let Some(v) = v {
            w.write_tlv(t, &v);
        }
    }
    if let Some(b) = &rec.readmit {
        w.write_nested(READMIT, |w| {
            w.write_raw(&b.person.encode_to_tlv());
            b.rids.iter().for_each(|rid| w.write_raw(rid));
        });
    }
    w.finish()
}

fn time(ms: u64) -> Bytes {
    Bytes::copy_from_slice(&ms.to_be_bytes())
}

fn encode_joined(rec: &JoinedRecord) -> Bytes {
    let mut w = TlvWriter::new();
    w.write_raw(&[VERSION]);
    write_policy(&mut w, &rec.collection);
    w.write_tlv(ROLE, &[rec.role as u8]);
    w.write_tlv(VERSION_NAME, &rec.version.encode_to_tlv());
    w.write_tlv(TOKEN, &rec.token);
    w.write_nested(INVITER, |w| {
        w.write_raw(&rec.inviter.encode_to_tlv());
        w.write_raw(&rec.inviter_key);
    });
    w.finish()
}

/// What follows the version octet of a record.
fn body(v: &Bytes) -> Option<Bytes> {
    (v.first() == Some(&VERSION)).then(|| v.slice(1..))
}

fn name(r: &mut TlvReader) -> Option<Name> {
    match r.read_tlv().ok()? {
        (tlv_type::NAME, v) => Name::decode(v).ok(),
        _ => None,
    }
}

fn array<const N: usize>(b: &[u8]) -> Option<[u8; N]> {
    b.try_into().ok()
}

/// `f` of the whole of `v`.
fn whole<T>(v: Bytes, f: impl FnOnce(&mut TlvReader) -> Option<T>) -> Option<T> {
    let mut r = TlvReader::new(v);
    f(&mut r).filter(|_| r.is_empty())
}

/// `Some(None)` for an absent field, `None` for one that doesn't read.
fn optional<T>(v: Option<Bytes>, f: impl FnOnce(Bytes) -> Option<T>) -> Option<Option<T>> {
    match v {
        None => Some(None),
        Some(v) => f(v).map(Some),
    }
}

fn policy(v: Bytes) -> Option<PolicyId> {
    whole(v, |r| {
        Some(PolicyId {
            owner: name(r)?,
            pid: name(r)?,
        })
    })
}

fn role(v: Bytes) -> Option<Role> {
    match v[..] {
        [1] => Some(Role::Read),
        [2] => Some(Role::Write),
        _ => None,
    }
}

fn millis(v: Bytes) -> Option<u64> {
    array(&v).map(u64::from_be_bytes)
}

fn flag(r: &mut TlvReader) -> Option<bool> {
    match r.read_bytes(1).ok()?[..] {
        [0] => Some(false),
        [1] => Some(true),
        _ => None,
    }
}

fn claim_of(v: Bytes) -> Option<Claim> {
    whole(v, |r| {
        Some(Claim {
            key: name(r)?,
            person: name(r)?,
            digest: array(&r.read_bytes(32).ok()?)?,
            held: flag(r)?,
            proved: flag(r)?,
        })
    })
}

fn back(v: Bytes) -> Option<Back> {
    whole(v, |r| {
        let person = name(r)?;
        let mut rids = Vec::new();
        while !r.is_empty() {
            rids.push(array(&r.read_bytes(16).ok()?)?);
        }
        (!rids.is_empty()).then_some(Back { person, rids })
    })
}

fn decode_code(token: [u8; 16], v: &Bytes) -> Option<CodeRecord> {
    let order = [
        OF,
        ROLE,
        UNTIL,
        SECRET,
        CLAIM,
        VERSION_NAME,
        LET_GO,
        CLOSED,
        READMIT,
    ];
    let [
        of,
        kind,
        until,
        secret,
        claim,
        used,
        let_go,
        closed,
        readmit,
    ] = fields(body(v)?, order).ok()?;
    let rec = CodeRecord {
        token,
        collection: policy(of?)?,
        role: role(kind?)?,
        until_ms: millis(until?)?,
        secret: Zeroizing::new(array(&secret?)?),
        claim: optional(claim, claim_of)?,
        used: optional(used, |v| whole(v, name))?,
        let_go_ms: optional(let_go, millis)?,
        closed_ms: optional(closed, millis)?,
        readmit: optional(readmit, back)?,
    };
    let whose = ndn_pair_code::hint_token(&rec.secret) == token;
    (whose && (rec.claim.is_some() || rec.used.is_none())).then_some(rec)
}

fn decode_joined(v: &Bytes) -> Option<JoinedRecord> {
    let order = [OF, ROLE, VERSION_NAME, TOKEN, INVITER];
    let [of, kind, version, token, inviter] = fields(body(v)?, order).ok()?;
    let (inviter, inviter_key) = whole(inviter?, |r| {
        Some((name(r)?, array(&r.read_bytes(32).ok()?)?))
    })?;
    Some(JoinedRecord {
        token: array(&token?)?,
        collection: policy(of?)?,
        role: role(kind?)?,
        inviter,
        inviter_key,
        version: whole(version?, name)?,
    })
}
