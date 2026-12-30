//! The rows of what a link carries: each name that crosses, and why.

use ndn_packet::{Name, NameComponent, tlv_type};
use ndn_pair_code::intro_prefix;
use ndn_security::sync_group;
use ndn_security::trust_context::TRUST_CONTEXT_KEYWORD;

use crate::Collection;

/// Why a name crosses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Row {
    Policy,
    List,
    KeyPacket,
    Value,
    Notice,
    HeldCopy,
    HoldProof,
    Sync,
    Announce,
    Channel,
    Context,
    Certificate,
    Intro,
}

impl Row {
    pub const ALL: [Row; 13] = [
        Row::Policy,
        Row::List,
        Row::KeyPacket,
        Row::Value,
        Row::Notice,
        Row::HeldCopy,
        Row::HoldProof,
        Row::Sync,
        Row::Announce,
        Row::Channel,
        Row::Context,
        Row::Certificate,
        Row::Intro,
    ];
}

/// What a value is known by: the first 16 octets of a version's `VersionDigest`, or of the
/// SHA-256 of a payload in pieces.
pub type Mark = [u8; 16];

/// The octets of a hold proof's nonce.
const NONCE: usize = 16;

fn is_kw(c: &NameComponent, word: &[u8]) -> bool {
    c.typ == tlv_type::KEYWORD && c.value.as_ref() == word
}

fn is_digest(c: &NameComponent) -> bool {
    c.typ == tlv_type::PARAMETERS_SHA256 && c.value.len() == 32
}

/// `name` without an implicit digest at its end.
pub fn bare(name: &Name) -> Name {
    match name.components().split_last() {
        Some((last, rest)) if last.typ == tlv_type::IMPLICIT_SHA256 => {
            Name::from_components(rest.iter().cloned())
        }
        _ => name.clone(),
    }
}

/// What follows `prefix` in `name`, if anything does.
fn after<'a>(prefix: &Name, name: &'a Name) -> Option<&'a [NameComponent]> {
    let rest = name.components().get(prefix.len()..)?;
    (name.has_prefix(prefix) && !rest.is_empty()).then_some(rest)
}

/// Whether `rest`, below an object's prefix, is a version of it or a piece of one.
fn of_object(rest: &[NameComponent]) -> bool {
    (rest.first()).is_some_and(|c| c.typ == tlv_type::VERSION_DIGEST || is_kw(c, b"piece"))
}

/// The key and certificate names of a person, below their name: of the root (`KEY/…`), their
/// CA, a device (`<role>/<device>/KEY/…`) or the encryption key (`32=enc/KEY/…`).
fn is_certificate(rest: &[NameComponent]) -> bool {
    let plain = |c: &NameComponent| c.typ == tlv_type::NAME_COMPONENT;
    let Some(at) = (rest.iter()).position(|c| plain(c) && c.value.as_ref() == b"KEY") else {
        return false;
    };
    let role = |c: &NameComponent| {
        (ndn_cert::Role::ALL.iter()).any(|r| r.as_str().as_bytes() == c.value.as_ref())
    };
    let whose = match &rest[..at] {
        [] => true,
        [c] => is_kw(c, b"enc") || (plain(c) && c.value.as_ref() == b"CA"),
        [r, d] => plain(r) && plain(d) && role(r),
        _ => false,
    };
    whose
        && match &rest[at + 1..] {
            [id] => plain(id),
            [id, issuer] => plain(id) && plain(issuer),
            [id, issuer, v] => plain(id) && plain(issuer) && v.typ == tlv_type::VERSION,
            _ => false,
        }
}

/// Whether `rest`, below a person's name, is of their trust context or a key or certificate
/// of theirs.
fn proves(rest: &[NameComponent]) -> Option<Row> {
    if is_kw(&rest[0], TRUST_CONTEXT_KEYWORD) {
        return Some(Row::Context);
    }
    is_certificate(rest).then_some(Row::Certificate)
}

/// Whether `name` is the name of an ask at `device`.
pub fn is_ask(device: &Name, name: &Name) -> bool {
    matches!(after(&intro_prefix(device), name), Some([d]) if is_digest(d))
}

/// Whether a stranger may ask for `name` while a code of `device` is open: an ask, or a version of
/// `person`'s trust context or the pointer to the newest, for who knows them by another root key.
/// Nothing of its sync group. And the certificates the answer to an ask is judged by, for who
/// has taken that trust context in since, over a link that was made before.
pub fn stranger_may_ask(device: &Name, person: &Name, name: &Name) -> bool {
    let context = |rest: &[NameComponent]| {
        let of = rest
            .split_first()
            .filter(|(c, _)| is_kw(c, TRUST_CONTEXT_KEYWORD));
        of.is_some_and(|(_, rest)| match rest.first() {
            Some(c) => c.typ == tlv_type::VERSION || is_kw(c, b"metadata"),
            None => false,
        })
    };
    let judged_by = |rest: &[NameComponent]| {
        let of_ca = rest[0].typ == tlv_type::NAME_COMPONENT && rest[0].value.as_ref() == b"CA";
        is_certificate(rest) && (of_ca || name.has_prefix(device))
    };
    is_ask(device, name) || after(person, name).is_some_and(|r| context(r) || judged_by(r))
}

fn first_half(c: &NameComponent) -> Option<Mark> {
    let whole: &[u8; 32] = c.value.as_ref().try_into().ok()?;
    whole.first_chunk().copied()
}

/// The mark of the version `name` is the full name of, or of the payload it is a piece of, with
/// or without an implicit digest at its end.
pub fn mark_of(name: &Name) -> Option<Mark> {
    let name = bare(name);
    let c = name.components();
    let (last, rest) = c.split_last()?;
    if last.typ == tlv_type::VERSION_DIGEST {
        return first_half(last);
    }
    let rest = match rest.split_last() {
        Some((node, base)) if is_kw(node, b"manifest") => base,
        _ => rest,
    };
    match rest {
        [.., word, payload] if last.typ == tlv_type::SEGMENT && is_kw(word, b"piece") => {
            first_half(payload)
        }
        _ => None,
    }
}

/// Whether `name` may cross the link of a person whom the policy version `version` lets go: that
/// version, the pieces of `payload`, the SHA-256 of its payload, and what proves its owner.
pub fn departure_carries(
    version: &Name,
    name: &Name,
    payload: impl FnOnce(&Name) -> Option<[u8; 32]>,
) -> bool {
    let (version, name) = (bare(version), bare(name));
    let Some((folder, owner)) = policy_version(&version) else {
        return false;
    };
    if name == version || after(&owner, &name).is_some_and(|rest| proves(rest).is_some()) {
        return true;
    }
    match after(&folder, &name) {
        Some([word, of, _, ..]) if is_kw(word, b"piece") => {
            payload(&version).is_some_and(|p| of.value.as_ref() == p)
        }
        _ => false,
    }
}

/// The folder and the owner of the policy version `name`, if it is one.
fn policy_version(name: &Name) -> Option<(Name, Name)> {
    let (last, folder) = name.components().split_last()?;
    if last.typ != tlv_type::VERSION_DIGEST || last.value.len() != 32 {
        return None;
    }
    let folder = Name::from_components(folder.iter().cloned());
    let owner = owner_of(&folder)?;
    Some((folder, owner))
}

/// `O` of the folder `/<O>/32=pol/<pid>`.
pub(crate) fn owner_of(folder: &Name) -> Option<Name> {
    let c = folder.components();
    let at = c.iter().position(|x| x.typ == tlv_type::KEYWORD)?;
    (at > 0 && is_kw(&c[at], b"pol") && c.len() > at + 1)
        .then(|| Name::from_components(c[..at].iter().cloned()))
}

impl Collection {
    /// Everyone it has to do with.
    pub fn persons(&self) -> impl Iterator<Item = &Name> {
        let c = self.writers.iter();
        c.chain(&self.removed).chain(&self.readers)
    }

    /// Whether `person` is in it now, as its owner, a writer or a reader.
    pub fn is_in(&self, person: &Name) -> bool {
        let named = *person == self.owner
            || self.writers.contains(person)
            || (self.readers.contains(person) && !self.doubted.contains(person));
        named && !self.removed.contains(person)
    }

    /// The owner's name, and those under it that a device that joined answers for too.
    pub fn owned(&self) -> Vec<Name> {
        let of = [&self.owner, &self.list, &self.keys];
        let group = sync_group(&self.owner);
        of.into_iter().cloned().chain([group]).collect()
    }

    /// Why `name` crosses a link for this collection at `device`, if it does. `known` tells
    /// whether the peer may ask for a value by this name.
    pub fn row(&self, device: &Name, name: &Name, known: &dyn Fn(&Name) -> bool) -> Option<Row> {
        self.row_to(device, name, known, true)
    }

    fn row_to(
        &self,
        device: &Name,
        name: &Name,
        known: &dyn Fn(&Name) -> bool,
        copies: bool,
    ) -> Option<Row> {
        let name = &bare(name);
        if after(&self.folder, name).is_some_and(of_object) {
            return Some(Row::Policy);
        }
        if after(&self.list, name).is_some() {
            return Some(Row::List);
        }
        if after(&self.keys, name).is_some() {
            return Some(Row::KeyPacket);
        }
        if let Some(rest) = after(&self.group, name) {
            return match rest {
                [c, d] if is_kw(c, b"chan") && is_digest(d) => Some(Row::Announce),
                [v, ..] if v.as_version() == Some(2) => Some(Row::Sync),
                _ => None,
            };
        }
        // The first keyword says what lies under a device or a person, whose own name may hold
        // the proof of their key.
        let c = name.components();
        let Some(at) = c.iter().position(|x| x.typ == tlv_type::KEYWORD) else {
            return self.proves(name);
        };
        let (whose, rest) = (Name::from_components(c[..at].iter().cloned()), &c[at..]);
        if at > 0 && is_kw(&rest[0], b"held") {
            return self.held(device, &rest[1..], known).filter(|_| copies);
        }
        let gid = self.group.components().last();
        if at > 0 && is_kw(&rest[0], b"ntc") && rest.len() > 2 && rest.get(1) == gid {
            return Some(Row::Notice);
        }
        if is_kw(&rest[0], b"intro") {
            let inviter = self.inviter.as_ref().is_some_and(|(d, _)| *d == whose);
            let asks = matches!(rest, [_, d] if is_digest(d));
            return (asks && (whose == *device || inviter)).then_some(Row::Intro);
        }
        if is_kw(&rest[0], b"obj") {
            let writes = self.writers.contains(&whose) || self.removed.contains(&whose);
            return (writes && rest.len() > 1 && known(name)).then_some(Row::Value);
        }
        if is_kw(&rest[0], b"chan") && rest.len() > 1 {
            let of = |w: &Name| whose.has_prefix(w) && whose.len() > w.len();
            return self.writers.iter().any(of).then_some(Row::Channel);
        }
        self.proves(name)
    }

    /// A person's trust context, or a key or certificate name of theirs.
    fn proves(&self, name: &Name) -> Option<Row> {
        self.persons().find_map(|x| proves(after(x, name)?))
    }

    /// A held copy of what this table carries itself, or a hold proof's ask for such a version:
    /// its components, a nonce and what signs the ask.
    fn held(
        &self,
        device: &Name,
        rest: &[NameComponent],
        known: &dyn Fn(&Name) -> bool,
    ) -> Option<Row> {
        if let [_, wanted] = rest {
            let wanted = Name::decode_from_tlv(wanted.value.clone()).ok()?;
            let row = self.row_to(device, &wanted, known, false)?;
            return (row != Row::Intro).then_some(Row::HeldCopy);
        }
        let at = (rest.iter()).position(|c| c.typ == tlv_type::VERSION_DIGEST)?;
        let (version, [nonce, signed @ ..]) = rest.split_at(at + 1) else {
            return None;
        };
        let asks = version[at].value.len() == 32
            && nonce.typ == tlv_type::NAME_COMPONENT
            && nonce.value.len() == NONCE
            && signed.iter().all(|c| c.typ == tlv_type::PARAMETERS_SHA256);
        let version = Name::from_components(version.iter().cloned());
        let versions = [Row::Policy, Row::List, Row::KeyPacket, Row::Value];
        let carried = asks.then(|| self.row_to(device, &version, known, false))??;
        versions.contains(&carried).then_some(Row::HoldProof)
    }

    /// Whether Data named `name` is taken from a device of `person` at `device`, a device of
    /// `me`'s ([`Surfaced::peer_may_answer`](crate::Surfaced::peer_may_answer)).
    pub fn may_answer(&self, device: &Name, me: &Name, person: &Name, name: &Name) -> bool {
        let name = bare(name);
        // Signed by nobody: whoever answers first would say which version is the newest.
        let newest = |c: &[NameComponent]| {
            let at = c.iter().position(|x| is_kw(x, TRUST_CONTEXT_KEYWORD));
            at.is_some_and(|at| c.get(at + 1).is_some_and(|x| is_kw(x, b"metadata")))
        };
        if newest(name.components()) && !name.has_prefix(person) {
            return false;
        }
        if *person == self.owner {
            return !name.has_prefix(me) && self.row(device, &name, &|_| true).is_some();
        }
        after(person, &name).is_some_and(|rest| {
            proves(rest).is_some() || (is_kw(&rest[0], b"obj") && self.writers.contains(person))
        })
    }
}
