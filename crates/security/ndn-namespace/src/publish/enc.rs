//! Serving a person's encryption packets (stage 1d rule 8): every node that
//! adopts the person's context — any device or relay, as for contexts —
//! keeps and serves, under `<ns>/32=enc`, the certificates of every
//! code-3 and code-4 key named in the versions it holds, and their grant
//! sets and grants, so a certificate is fetchable by name and an escrow
//! recovery works with every device of the person gone.
//!
//! Nothing but certificates is served under `<ns>/32=enc/KEY/` or
//! `<ns>/32=enc/ESCROW/`: a packet there is kept only when it is named
//! `<key>/NDNCERT/v=<N>` and carries an X25519 SPKI ([`admits`]). Under
//! `<ns>/32=enc/32=grant/<kid>/` only grants (`<r>`, 16 octets) and grant
//! sets (`32=set/v=<N>`, at most [`MAX_SET_GRANTS`] `<r>`) are kept; nothing
//! else is. A delivery key (`<ns>/<role>/<device>/32=enc/<id>`) is its
//! device's and served by its device with its certificates
//! ([`super::OwnCertificates`]).
//!
//! The packets are signed (certificates by the CA, grants and sets by the
//! root device's admin key). A node republishes what it fetched, and a
//! CanBePrefix Interest is answered with the newest packet under its name,
//! so a node keeps and serves a packet only after it validated it under
//! the context version it holds (`crate::enc_device`): what it serves
//! is what the person's root device and CA signed.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use ndn_packet::{Data, Name, NameComponent};
use sha2::{Digest, Sha256};

/// `<ns>/32=enc`.
pub(crate) fn prefix(namespace: &Name) -> Name {
    namespace.clone().append_component(keyword(b"enc"))
}

pub(crate) fn keyword(word: &'static [u8]) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(word))
}

/// The most `<r>` one grant set lists: its content (16 octets each) then
/// fits one Data packet. A set listing more is refused by every node; the
/// root device rotates the key before its set would.
pub(crate) const MAX_SET_GRANTS: usize = 512;

/// Whether `data` is a packet of `namespace` this node keeps and serves
/// (once validated): a certificate `<ns>/32=enc/{KEY,ESCROW}/<id>/NDNCERT/v=<N>`
/// with an X25519 SPKI, a grant `<ns>/32=enc/32=grant/<kid>/<r>` (`<r>` 16
/// octets), or a grant set `<ns>/32=enc/32=grant/<kid>/32=set/v=<N>` of
/// at most [`MAX_SET_GRANTS`] 16-octet `<r>`.
pub(crate) fn admits(namespace: &Name, data: &Data) -> bool {
    let name: &Name = &data.name;
    let enc = prefix(namespace);
    if !name.has_prefix(&enc) {
        return false;
    }
    let c = name.components();
    let n = enc.len();
    if c.get(n) == Some(&keyword(b"grant")) {
        return match c.len() - n {
            3 => c[n + 2].value.len() == 16,
            4 => {
                let content = data.content().map_or(0, |c| c.len());
                c[n + 2] == keyword(b"set")
                    && c[n + 3].as_version().is_some()
                    && content.is_multiple_of(16)
                    && content / 16 <= MAX_SET_GRANTS
            }
            _ => false,
        };
    }
    if c.len() != n + 4 {
        return false;
    }
    let key = Name::from_components(c[..n + 2].iter().cloned());
    (ndn_security::is_enc_key_name(namespace, &key)
        || ndn_security::is_escrow_key_name(namespace, &key))
        && c[n + 2].value.as_ref() == ndn_security::cert_name::NDNCERT_ISSUER.as_bytes()
        && c[n + 3].as_version().is_some()
        && data
            .content()
            .is_some_and(|content| ndn_security::is_x25519_spki(content))
}

/// The encryption packets one namespace's node serves, by name.
#[derive(Debug, Clone, Default)]
pub(crate) struct EncSet {
    packets: BTreeMap<Name, Bytes>,
}

impl EncSet {
    /// Serve `wire` too, when [`admits`] keeps it; whether it is newly
    /// served.
    pub(crate) fn add(&mut self, namespace: &Name, wire: &Bytes) -> bool {
        let Ok(data) = Data::decode(wire.clone()) else {
            return false;
        };
        if !admits(namespace, &data) {
            return false;
        }
        self.packets
            .insert((*data.name).clone(), wire.clone())
            .is_none()
    }

    /// What answers an Interest for `name`: the packet of that name; with
    /// `can_be_prefix`, the last packet under it in canonical order (the
    /// newest version of a certificate or a grant set).
    pub(crate) fn answer(&self, name: &Name, can_be_prefix: bool) -> Option<&Bytes> {
        if let Some(wire) = self.packets.get(name) {
            return Some(wire);
        }
        if !can_be_prefix {
            return None;
        }
        self.packets
            .range(name.clone()..)
            .take_while(|(n, _)| n.has_prefix(name))
            .last()
            .map(|(_, wire)| wire)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.packets.len()
    }
}

/// What a node keeps and serves ([`crate::ContextStore::persist_enc_packet`]).
pub(crate) const SERVED: &str = "served";
/// What a root operation signed for the running root device to publish.
pub(crate) const OUTBOX: &str = "outbox";
/// The root device's certificates of its person and escrow keys.
pub(crate) const CERTS: &str = "certs";
/// The root device's grant sets: which `<r>` each `<kid>` lists.
pub(crate) const GRANTS: &str = "grants";

/// `<pib>/enc/<part>/<first 16 octets of SHA-256 of the namespace URI, hex>`:
/// one directory per namespace for `part` ([`SERVED`], [`OUTBOX`],
/// [`CERTS`], [`GRANTS`]).
pub(crate) fn ns_dir(pib: &Path, part: &str, namespace: &Name) -> PathBuf {
    let digest = Sha256::digest(namespace.to_string().as_bytes());
    pib.join("enc").join(part).join(crate::hex(&digest[..16]))
}

/// The file `dir` keeps the packet named `name` in.
pub(crate) fn packet_path(dir: &Path, name: &Name) -> PathBuf {
    let digest = Sha256::digest(name.encode_to_tlv());
    dir.join(format!("{}.data", crate::hex(&digest)))
}

/// Keep `wire` (a Data) in `dir`, owner-only, durably before this returns;
/// where.
pub(crate) fn write_packet(dir: &Path, wire: &Bytes) -> io::Result<PathBuf> {
    let data = Data::decode(wire.clone())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    ndn_security::secure_fs::create_private_dir_all(dir)?;
    let path = packet_path(dir, &data.name);
    ndn_security::secure_fs::write_private(&path, wire)?;
    Ok(path)
}

/// Every packet `dir` keeps (none when it does not exist); unreadable files
/// are skipped and logged.
pub(crate) fn read_packets(dir: &Path) -> io::Result<Vec<(PathBuf, Bytes)>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_none_or(|x| x != "data") {
            continue;
        }
        match std::fs::read(&path) {
            Ok(bytes) => out.push((path, Bytes::from(bytes))),
            Err(e) => tracing::warn!(
                target: "security",
                path = %path.display(),
                error = %e,
                "an encryption packet kept here cannot be read"
            ),
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ndn_packet::encode::DataBuilder;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    #[test]
    fn only_certificates_are_kept_under_key_and_escrow() {
        let ns = n("/home/bob");
        let key = "/home/bob/32=enc/KEY/0011223344556677";
        let spki = ndn_security::wrap_x25519(&[9; 32]);
        let cert = |name: &str, content: &[u8]| DataBuilder::new(n(name), content).build();
        let mut set = EncSet::default();
        assert!(set.add(&ns, &cert(&format!("{key}/NDNCERT/v=1"), &spki)));
        assert!(!set.add(&ns, &cert(&format!("{key}/NDNCERT/v=2"), &[1; 32])));
        assert!(!set.add(&ns, &cert(&format!("{key}/x"), &spki)));
        assert!(!set.add(&ns, &cert(key, &spki)));
        assert!(!set.add(
            &ns,
            &cert("/home/bob/member/phone/32=enc/0011223344556677", &spki)
        ));
        let grant = "/home/bob/32=enc/32=grant/0011223344556677/r";
        assert!(!set.add(&ns, &cert(grant, b"g")), "<r> is 16 octets");
        let grant = "/home/bob/32=enc/32=grant/0011223344556677/0123456789abcdef";
        assert!(set.add(&ns, &cert(grant, b"g")));
        let sets = "/home/bob/32=enc/32=grant/0011223344556677/32=set";
        assert!(set.add(&ns, &cert(&format!("{sets}/v=1"), &[1; 32])));
        assert!(!set.add(&ns, &cert(&format!("{sets}/v=2"), &[1; 17])));
        assert!(!set.add(
            &ns,
            &cert(&format!("{sets}/v=3"), &vec![1; 16 * (MAX_SET_GRANTS + 1)])
        ));
        assert_eq!(set.len(), 3);
        let answered = set.answer(&n(key), true).unwrap();
        let data = Data::decode(answered.clone()).unwrap();
        assert!(data.name.has_prefix(&n(&format!("{key}/NDNCERT"))));
    }
}
