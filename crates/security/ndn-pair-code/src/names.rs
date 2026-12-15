//! The names a pairing code leads to (spec §19.2): a hint record's
//! `<device>/32=hint/<token>` and the prefixes a stranger's link to a device
//! carries. A device name has no keyword or digest component, so the first
//! `32=intro` or `32=hint` after it ends it.
//!
//! The private helpers below are copies of ndn-invite's (`wire.rs`), which keeps
//! its own for the offer's and the ask's names; ndn-invite's `wire_tests`, the
//! name tests here and conformance c46/c47 guard both.

use bytes::Bytes;
use ndn_foundation_types::{Name, NameComponent, tlv_type};

/// The keyword of an ask's and an offer's name: `<D>/32=intro/…`.
const INTRO: &[u8] = b"intro";
/// The keyword of a hint record's name: `<D>/32=hint/<token>`.
const HINT: &[u8] = b"hint";

/// Octets of a hint token.
pub const HINT_TOKEN_LEN: usize = 16;

fn kw(word: &'static [u8]) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(word))
}

fn is_kw(c: &NameComponent, word: &[u8]) -> bool {
    c.typ == tlv_type::KEYWORD && c.value.as_ref() == word
}

fn name_of(comps: &[NameComponent]) -> Name {
    Name::from_components(comps.iter().cloned())
}

/// A component that may stand in a namespace or a device name: no keyword (those
/// mark the layer's own names) and no digest.
fn is_plain(c: &NameComponent) -> bool {
    !matches!(
        c.typ,
        tlv_type::KEYWORD | tlv_type::IMPLICIT_SHA256 | tlv_type::PARAMETERS_SHA256
    )
}

/// Whether `comps` can be a device name: not the root, and no keyword or digest
/// component, so the first `32=intro`, `32=hint` or `32=ask` after it ends it.
fn is_device_comps(comps: &[NameComponent]) -> bool {
    !comps.is_empty() && comps.iter().all(is_plain)
}

/// `<device>/32=intro`: an ask Interest's name before its parameters digest,
/// what an ask's sealing binds as associated data, and the prefix of the offers.
pub fn intro_prefix(device: &Name) -> Name {
    device.clone().append_component(kw(INTRO))
}

/// `<device>/32=hint`: the prefix of a device's hint records.
pub fn hint_prefix(device: &Name) -> Name {
    device.clone().append_component(kw(HINT))
}

/// A hint record's name: `<device>/32=hint/<token>`.
pub fn hint_name(device: &Name, token: &[u8; HINT_TOKEN_LEN]) -> Name {
    hint_prefix(device).append(token)
}

/// The device and token a hint name `<device>/32=hint/<token>` names; `None` for
/// any other name (a hint prefix, a longer name, a token of another length).
pub fn parse_hint_name(name: &Name) -> Option<(Name, [u8; HINT_TOKEN_LEN])> {
    let comps = name.components();
    let at = comps.iter().position(|c| is_kw(c, HINT))?;
    let token = comps.get(at + 1)?;
    (is_device_comps(&comps[..at])
        && at + 2 == comps.len()
        && token.typ == tlv_type::GENERIC_NAME_COMPONENT)
        .then(|| <[u8; HINT_TOKEN_LEN]>::try_from(&token.value[..]).ok())
        .flatten()
        .map(|token| (name_of(&comps[..at]), token))
}

/// The name prefixes a stranger's link to `device` carries (spec §19.2): the
/// ask and the offer under `<device>/32=intro`, and a short code's hint record
/// under `<device>/32=hint`, and nothing else of the device.
pub fn introduction_prefixes(device: &Name) -> [Name; 2] {
    [intro_prefix(device), hint_prefix(device)]
}
