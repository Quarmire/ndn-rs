//! The names of the setup (docs/specs/channel.md, Names).
//!
//! | What | Name |
//! |---|---|
//! | a collection, in the records | `/<O>/32=pol/<pid…>` |
//! | a sender | `/<D>/32=chan/<inst>` |
//! | an ask, and the answer to it | the sender's name, then the digest of the ask's parameters |
//! | an announce | the collection's sync group, `32=chan`, then the digest of its parameters |

use bytes::Bytes;
use ndn_packet::{Interest, Name, NameComponent, tlv_type};
use ndn_policy::PolicyId;
use ndn_security::cert_name::{is_key_name, key_name_of};
use sha2::{Digest, Sha256};

const KW_CHAN: &[u8] = b"chan";
const KW_POL: &[u8] = b"pol";
const KW_SYNC: &[u8] = b"sync";

/// The octets of `<inst>`.
const INST: usize = 8;

/// The most octets of a device's name in a sender's.
const DEVICE_MAX: usize = 100;

fn kw(word: &'static [u8]) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(word))
}

fn is_kw(component: &NameComponent, word: &[u8]) -> bool {
    component.typ == tlv_type::KEYWORD && component.value.as_ref() == word
}

fn first(name: &Name, n: usize) -> Name {
    Name::from_components(name.components()[..n].iter().cloned())
}

/// `p` as the records name it.
pub(crate) fn collection(p: &PolicyId) -> Name {
    let owner = p.owner.clone().append_component(kw(KW_POL));
    p.pid
        .components()
        .iter()
        .fold(owner, |name, c| name.append_component(c.clone()))
}

/// The policy `name` names, if it is a collection's.
pub(crate) fn policy_of(name: &Name) -> Option<PolicyId> {
    let parts = name.components();
    let at = parts.iter().position(|c| is_kw(c, KW_POL))?;
    let (owner, pid) = (&parts[..at], &parts[at + 1..]);
    if owner.is_empty() || pid.is_empty() || pid.iter().any(|c| is_kw(c, KW_POL)) {
        return None;
    }
    Some(PolicyId {
        owner: Name::from_components(owner.iter().cloned()),
        pid: Name::from_components(pid.iter().cloned()),
    })
}

/// The name one program of `device` sends under: another for every program that opens channels.
pub(crate) fn new_sender(device: &Name) -> Name {
    let mut inst = [0u8; INST];
    getrandom::getrandom(&mut inst).expect("the operating system's randomness");
    device.clone().append_component(kw(KW_CHAN)).append(inst)
}

/// The device whose program sends under `sender`: `None` when it is no such name, or one this
/// device signs no Interest for (this host's or its neighbours' names, one below another keyword, a
/// longer one than devices have).
pub(crate) fn device_of(sender: &Name) -> Option<Name> {
    let parts = sender.components();
    let n = parts.len().checked_sub(2)?;
    let inst = &parts[n + 1];
    let fits = n > 0
        && is_kw(&parts[n], KW_CHAN)
        && inst.typ == tlv_type::NAME_COMPONENT
        && inst.value.len() == INST
        && !parts[..n].iter().any(|c| c.typ == tlv_type::KEYWORD)
        && !sender.is_host_scoped();
    let device = first(sender, n);
    (fits && device.encode_to_tlv().len() <= DEVICE_MAX).then_some(device)
}

/// The key a KeyLocator names, and its device.
pub(crate) fn key_of(locator: &Name) -> Option<(Name, Name)> {
    let key = key_name_of(locator);
    let device = is_key_name(&key).then(|| first(&key, key.len() - 2))?;
    Some((key, device))
}

/// The prefix the announces of every collection of `owner` arrive under.
pub(crate) fn sync_prefix(owner: &Name) -> Name {
    owner.clone().append_component(kw(KW_SYNC))
}

/// The name of the announces in the sync group `group`, without the digest.
pub(crate) fn announce_in(group: Name) -> Name {
    group.append_component(kw(KW_CHAN))
}

/// The sync group `name` is an announce in.
pub(crate) fn announced_in(name: &Name) -> Option<Name> {
    let n = name.len().checked_sub(2)?;
    is_kw(&name.components()[n], KW_CHAN).then(|| first(name, n))
}

/// Whether the last component of `interest` is the digest of its parameters.
pub(crate) fn digest_holds(interest: &Interest) -> bool {
    interest.name.components().last().is_some_and(|last| {
        last.typ == tlv_type::PARAMETERS_SHA256
            && interest
                .parameters_portion()
                .is_some_and(|portion| Sha256::digest(&portion).as_slice() == last.value.as_ref())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(name: &str) -> Name {
        name.parse().unwrap()
    }

    #[test]
    fn a_collection_is_named_by_its_policy_and_read_back() {
        let p = PolicyId {
            owner: n("/alice/home"),
            pid: n("/notes/2024"),
        };
        assert_eq!(policy_of(&collection(&p)), Some(p.clone()));
        for bad in [n("/alice/notes"), first(&collection(&p), 3)] {
            assert_eq!(policy_of(&bad), None);
        }
        let below = Name::root().append_component(kw(KW_POL)).append("notes");
        assert_eq!(policy_of(&below), None);
    }

    #[test]
    fn a_sender_is_one_program_of_a_device() {
        let device = n("/alice/laptop");
        let one = new_sender(&device);
        assert_eq!(device_of(&one), Some(device.clone()));
        assert_ne!(one, new_sender(&device));
        assert_eq!(device_of(&first(&one, 3)), None);
        assert_eq!(device_of(&one.append("x")), None);
        let key = n("/alice/laptop/KEY/1");
        assert_eq!(key_of(&key), Some((key.clone(), device.clone())));
        assert_eq!(
            key_of(&n("/alice/laptop/KEY/1/self/v=1")),
            Some((key, device))
        );
        assert_eq!(key_of(&n("/alice/laptop")), None);
    }
}
