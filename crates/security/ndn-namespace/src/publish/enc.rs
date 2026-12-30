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
use std::sync::Arc;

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
/// (once validated): by its name ([`ndn_cert::enc_material`], the shape
/// ndn-link's enrollment scope carries too) a certificate
/// `<ns>/32=enc/{KEY,ESCROW}/<id>/NDNCERT/v=<N>` with an X25519 SPKI, a
/// grant `<ns>/32=enc/32=grant/<kid>/<r>` (`<r>` 16 octets), or a grant set
/// `<ns>/32=enc/32=grant/<kid>/32=set/v=<N>` of at most [`MAX_SET_GRANTS`]
/// 16-octet `<r>`.
pub(crate) fn admits(namespace: &Name, data: &Data) -> bool {
    use ndn_cert::EncMaterial;
    let content = data.content();
    match ndn_cert::enc_material(namespace, &data.name) {
        Some(EncMaterial::Grant) => true,
        Some(EncMaterial::GrantSet) => {
            let len = content.map_or(0, |c| c.len());
            len.is_multiple_of(16) && len / 16 <= MAX_SET_GRANTS
        }
        Some(EncMaterial::Certificate) => {
            content.is_some_and(|content| ndn_security::is_x25519_spki(content))
        }
        Some(EncMaterial::Key | EncMaterial::GrantSets) | None => false,
    }
}

/// Whether `ctx` revokes what `data` (a packet kept for `ctx`'s namespace)
/// rests on: the key that signed it, or, for an issuer certificate kept on
/// a chain (outside `<ns>/32=enc`), the key it certifies. Such a packet is
/// neither kept nor served any more. A certificate of a revoked person or
/// escrow key stays: escrow opens past keys, and the CA signed it.
pub(crate) fn revoked_by(ctx: &ndn_security::SignedTrustContext, data: &Data) -> bool {
    let signer = data.sig_info().and_then(|s| s.key_locator_name());
    signer.is_some_and(|locator| ctx.is_revoked(&locator))
        || (!data.name.has_prefix(&prefix(ctx.namespace())) && ctx.is_revoked(&data.name))
}

/// Whether `data`, when a grant or grant set of `namespace`, is signed by
/// a root device key ([`KeyRole::ROOT_DEVICE`]) one of `versions` (the
/// held and stored versions) lists: only the root device's admin key signs
/// them (personal-namespace.md), while schema rule G admits any admin
/// device. Any other packet: `true`.
///
/// [`KeyRole::ROOT_DEVICE`]: ndn_security::KeyRole::ROOT_DEVICE
pub(crate) fn root_device_signed<'a>(
    namespace: &Name,
    versions: impl IntoIterator<Item = &'a ndn_security::SignedTrustContext>,
    data: &Data,
) -> bool {
    use ndn_cert::EncMaterial;
    if !matches!(
        ndn_cert::enc_material(namespace, &data.name),
        Some(EncMaterial::Grant | EncMaterial::GrantSet)
    ) {
        return true;
    }
    let Some(signer) = data
        .sig_info()
        .and_then(|s| s.key_locator_name())
        .map(|l| ndn_security::cert_name::key_name_of(&l))
    else {
        return false;
    };
    versions.into_iter().any(|v| {
        v.keys_with_role(ndn_security::KeyRole::ROOT_DEVICE)
            .any(|k| *k == signer)
    })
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
        if !admits(namespace, &data) && !crate::older::is_older(namespace, &data.name) {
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

    /// Serve the packet named `name` no more.
    pub(crate) fn remove(&mut self, name: &Name) {
        self.packets.remove(name);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.packets.len()
    }
}

/// The issuer certificates a node keeps beside a namespace's encryption
/// packets (the CA's, the admin devices': the chains of the packets it
/// kept), each the newest copy of its key this node validated. Served
/// under `<ns>` behind every upstream route ([`super::HELD_ROUTE_COST`]),
/// so an Interest for an issuer reaches its owner first and a renewal is
/// learned there; a held copy answers only once upstream Nacks or no
/// upstream route is left (every device of the person gone).
#[derive(Debug, Clone, Default)]
pub(crate) struct HeldIssuers {
    certs: BTreeMap<Name, (ndn_security::Certificate, Bytes)>,
}

impl HeldIssuers {
    /// Hold the certificate `wire` (named `<identity>/KEY/<id>/<issuer>/v=<N>`)
    /// in place of any older copy of its key; whether it is held now (not
    /// when a newer copy of the key is).
    pub(crate) fn add(&mut self, wire: &Bytes) -> bool {
        let Some(cert) = Data::decode(wire.clone())
            .ok()
            .filter(|data| {
                let c = data.name.components();
                c.len() >= 4
                    && c[c.len() - 4].value.as_ref() == b"KEY"
                    && c[c.len() - 1].as_version().is_some()
            })
            .and_then(|data| ndn_security::Certificate::decode(&data).ok())
        else {
            return false;
        };
        let key = cert.key_name();
        let order = |c: &ndn_security::Certificate| (c.valid_from, Arc::clone(&c.name));
        if self
            .certs
            .values()
            .any(|(held, _)| held.key_name() == key && order(held) > order(&cert))
        {
            return false;
        }
        self.certs.retain(|_, (held, _)| held.key_name() != key);
        self.certs
            .insert((*cert.name).clone(), (cert, wire.clone()));
        true
    }

    /// What answers an Interest for `name`: the certificate of that name,
    /// or with `can_be_prefix` the newest one under it; only one valid now.
    pub(crate) fn answer(&self, name: &Name, can_be_prefix: bool) -> Option<&Bytes> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        self.certs
            .range(name.clone()..)
            .take_while(|(n, _)| n.has_prefix(name))
            .filter(|(n, _)| can_be_prefix || *n == name)
            .filter(|(_, (cert, _))| cert.is_valid_at(now))
            .max_by_key(|(_, (cert, _))| (cert.valid_from, Arc::clone(&cert.name)))
            .map(|(_, (_, wire))| wire)
    }

    /// Serve the certificate named `name` no more.
    pub(crate) fn remove(&mut self, name: &Name) {
        self.certs.remove(name);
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
/// The certificates of the namespace's admin and member devices this node
/// vouched for ([`crate::ContextStore::record_device_cert`]).
pub(crate) const DEVICES: &str = "devices";

/// Which root device this one was paired with by a code
/// ([`crate::ContextStore::keep_paired`]).
pub(crate) const PAIRED: &str = "paired";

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

    /// A certificate `name` of a fixed key, valid from `from` to `until`
    /// (ns since the epoch).
    async fn issuer_cert(name: &str, from: u64, until: u64) -> Bytes {
        let signer = ndn_security::Ed25519Signer::from_seed(&[3; 32], n("/home/bob/CA/KEY/ca"));
        ndn_security::encode_cert_data(&n(name), &[7; 32], &signer, from, until)
            .await
            .unwrap()
    }

    /// Review N1: of each key's issuer certificates, only the newest valid
    /// now is served; an older one is dropped once a newer one is held, an
    /// expired one is never served, and nothing but a certificate answers.
    #[tokio::test]
    async fn held_issuers_serve_only_the_newest_copy_valid_now() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let hour = 3_600_000_000_000;
        let key = "/home/bob/admin/desk/KEY/device";
        let old = issuer_cert(&format!("{key}/NDNCERT/v=1"), now - 2 * hour, now + hour).await;
        let new = issuer_cert(&format!("{key}/NDNCERT/v=2"), now - hour, now + 2 * hour).await;
        let mut held = HeldIssuers::default();
        assert!(held.add(&old));
        assert!(held.add(&new), "a renewal replaces the copy held");
        assert!(!held.add(&old), "an older copy never comes back");
        assert_eq!(held.answer(&n(key), true), Some(&new));
        assert_eq!(held.answer(&n(&format!("{key}/NDNCERT/v=1")), false), None);
        assert_eq!(held.answer(&n("/home/bob/admin/desk/data"), true), None);

        let ca = "/home/bob/CA/KEY/ca";
        let expired = issuer_cert(&format!("{ca}/NA/v=1"), now - 2 * hour, now - hour).await;
        assert!(held.add(&expired));
        assert_eq!(held.answer(&n(ca), true), None, "an expired copy is served");
        assert_eq!(held.answer(&n(&format!("{ca}/NA/v=1")), false), None);
    }
}
