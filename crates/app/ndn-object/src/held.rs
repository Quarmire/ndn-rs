//! Held copies (`docs/specs/object.md`, Held copies): the packet a device holds, asked of
//! that device by `/<H>/32=held/<nonce>/<wanted Name TLV>`, so a copy needs no route for its
//! own name. The answer's wrapper proves nothing; what it carries is judged as any copy.

use std::time::Duration;

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Interest, Name, NameComponent, tlv_type};

use crate::net::REPLY_MAX;
use crate::store::Store;

/// The largest packet given as a held copy, in octets: it and both names fit one reply.
const COPY_MAX: usize = 8_000;

const HELD: &[u8] = b"held";
const NONCE_LEN: usize = 8;
/// The fewest components a hold proof's ask has after `32=held` (a version Name and a nonce).
const PROOF_MIN: usize = 5;

/// What an Interest under `/<device>/32=held` asks for, by its shape.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeldAsk {
    /// The packet held at `name` ([`held_answer`] answers it).
    Copy { nonce: [u8; NONCE_LEN], name: Name },
    /// A hold proof (`ndn-access`'s `Access::answer` answers it).
    Proof,
}

fn keyword(c: &NameComponent, word: &[u8]) -> bool {
    c.typ == tlv_type::KEYWORD && c.value.as_ref() == word
}

/// What `ask` asks `device` for; `None` when it is neither shape.
pub fn held_ask(device: &Name, ask: &Interest) -> Option<HeldAsk> {
    let rest = ask.name.components().get(device.len()..)?;
    let (held, rest) = rest.split_first()?;
    if !ask.name.has_prefix(device) || !keyword(held, HELD) {
        return None;
    }
    match rest {
        [nonce, name] => {
            let generic = |c: &NameComponent| c.typ == tlv_type::NAME_COMPONENT;
            if !generic(nonce) || !generic(name) {
                return None;
            }
            Some(HeldAsk::Copy {
                nonce: nonce.value.as_ref().try_into().ok()?,
                name: Name::decode_from_tlv(name.value.clone())
                    .ok()
                    .filter(|n| n.encode_to_tlv() == name.value)?,
            })
        }
        rest if rest.len() >= PROOF_MIN => Some(HeldAsk::Proof),
        _ => None,
    }
}

/// The Name that asks `holder` for its copy of `wanted`.
pub(crate) fn copy_ask(holder: &Name, nonce: [u8; NONCE_LEN], wanted: &Name) -> Name {
    holder
        .clone()
        .append_component(NameComponent::keyword(Bytes::from_static(HELD)))
        .append_component(NameComponent::generic(Bytes::copy_from_slice(&nonce)))
        .append_component(NameComponent::generic(wanted.encode_to_tlv()))
}

/// How many components a packet's Name has beyond `asked`, when `asked` stands for the
/// newest packet under it: a certificate under its key's Name (`…/KEY/<id>` ‖ issuer ‖
/// version), a trust context (`<ns>/32=trust-context` ‖ version).
fn newest_under(asked: &Name) -> Option<usize> {
    let c = asked.components();
    let last = c.last()?;
    if keyword(last, b"trust-context") {
        return Some(1);
    }
    let key = c.len().checked_sub(2).map(|i| &c[i])?;
    (key.typ == tlv_type::NAME_COMPONENT && key.value.as_ref() == b"KEY").then_some(2)
}

/// Whether a packet named `got` answers an ask for `asked`: that very Name, or a packet
/// `asked` stands for the newest of.
pub(crate) fn answers(asked: &Name, got: &Name) -> bool {
    got == asked
        || newest_under(asked).is_some_and(|more| {
            got.len() == asked.len() + more
                && got.has_prefix(asked)
                && got.components()[got.len() - 1].typ == tlv_type::VERSION
        })
}

/// The packet `store` holds for `ask`, a held-copy ask, in a DigestSha256 Data named as the
/// ask, of FreshnessPeriod 0. A key's Name (`…/KEY/<id>`) is answered with the newest
/// certificate held under it, `<ns>/32=trust-context` with the newest context version.
/// Nothing for a packet over 8,000 octets, a host-scoped or `32=cap` name, what is not held, or
/// a version that is not durable yet ([`Store::is_unsynced`]). It judges nothing: whether this
/// device answers at all is the caller's rule.
pub fn held_answer(store: &Store, ask: &Interest) -> Option<Bytes> {
    let device = ask
        .name
        .components()
        .get(..ask.name.len().checked_sub(3)?)?;
    let device = Name::from_components(device.iter().cloned());
    let HeldAsk::Copy { name, .. } = held_ask(&device, ask)? else {
        return None;
    };
    if name.is_host_scoped() || name.components().iter().any(|c| keyword(c, b"cap")) {
        return None;
    }
    let at = match newest_under(&name) {
        None => name,
        Some(_) => newest(store, &name)?,
    };
    if store.is_unsynced(&at) {
        return None;
    }
    let packet = store.fetch(&at).ok().flatten()?;
    if packet.len() > COPY_MAX {
        return None;
    }
    let reply = DataBuilder::new((*ask.name).clone(), &packet)
        .freshness(Duration::ZERO)
        .sign_digest_sha256();
    (reply.len() <= REPLY_MAX).then_some(reply)
}

/// The full name of the highest version held that `asked` stands for.
fn newest(store: &Store, asked: &Name) -> Option<Name> {
    store
        .held(asked)
        .into_iter()
        .filter_map(|full| {
            let c = full.components();
            let bare = Name::from_components(c[..c.len() - 1].iter().cloned());
            let v = answers(asked, &bare).then(|| c[c.len() - 2].value.clone())?;
            Some(((v.len(), v), full))
        })
        .max()
        .map(|(_, full)| full)
}
