//! Persons: a root key that signs their trust context, devices with certificates of it, and an
//! encryption key. Everything they show is what a real one shows.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name, SignatureType};
use ndn_security::self_certifying::self_certifying_name;
use ndn_security::{
    AdvertisedRelay, Certificate, Ed25519Signer, KeyRole, RecipientKey, RevocationCut, SchemaRule,
    SignedTrustContext, Signer as _, TrustSchema, encode_cert_data, public_key_digest, wrap_x25519,
};
use sha2::{Digest, Sha256};

use crate::wire::{binding, proof_name};

/// Whose names prove their keys, and are written in the tests by these short ones.
static PROVEN: LazyLock<BTreeMap<&str, Name>> = LazyLock::new(|| {
    let of = |p| (p, self_certifying_name(&proven_root(p).raw()));
    (["alice", "bob", "carol", "dave", "mallory"]
        .into_iter()
        .map(of))
    .collect()
});

fn proven_root(person: &str) -> Key {
    Key {
        name: Name::root(),
        seed: Sha256::digest(person).into(),
    }
}

/// The name `s`, where `/alice/…` stands for what lies under Alice's own name. `/erin` and all
/// others are called what they are called.
pub(crate) fn n(s: &str) -> Name {
    let name = plain(s);
    let first = name.components().first();
    let whose = first.and_then(|c| PROVEN.get(std::str::from_utf8(&c.value).ok()?));
    let Some(whose) = whose else {
        return name;
    };
    let rest = &name.components()[1..];
    rest.iter()
        .fold(whose.clone(), |x, c| x.append_component(c.clone()))
}

/// The name `s` as it stands.
pub(crate) fn plain(s: &str) -> Name {
    s.parse().unwrap()
}

/// An Ed25519 key: its name and seed.
#[derive(Clone, Debug)]
pub(crate) struct Key {
    pub(crate) name: Name,
    pub(crate) seed: [u8; 32],
}

impl Key {
    pub(crate) fn new(name: Name) -> Key {
        let seed = Sha256::digest(name.encode_to_tlv()).into();
        Key { name, seed }
    }

    pub(crate) fn signer(&self) -> Ed25519Signer {
        Ed25519Signer::from_seed(&self.seed, self.name.clone())
    }

    pub(crate) fn raw(&self) -> [u8; 32] {
        self.signer().public_key_bytes()
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        public_key_digest(&self.raw())
    }

    /// The name before `KEY`.
    pub(crate) fn device(&self) -> Name {
        let c = self.name.components();
        Name::from_components(c[..c.len() - 2].iter().cloned())
    }

    pub(crate) fn data(&self, name: Name, content: &[u8]) -> Bytes {
        self.data_as(&self.name, name, content)
    }

    /// The same, naming the key as `locator`.
    pub(crate) fn data_as(&self, locator: &Name, name: Name, content: &[u8]) -> Bytes {
        let signer = self.signer();
        DataBuilder::new(name, content).sign_sync(
            SignatureType::SignatureEd25519,
            Some(locator),
            |r| signer.sign_sync(r).unwrap(),
        )
    }

    /// Another's key made up by the holder of this one: the same name, this one's own secret.
    pub(crate) fn posing_as(&self, other: &Key) -> Key {
        Key {
            name: other.name.clone(),
            seed: self.seed,
        }
    }

    /// Its certificate, version `v`, by `issuer`.
    pub(crate) async fn certified(&self, issuer: &Key, v: u64) -> Bytes {
        let name = self.name.clone().append("NA").append_version(v);
        encode_cert_data(&name, &self.raw(), &issuer.signer(), 0, u64::MAX)
            .await
            .unwrap()
    }
}

pub(crate) fn cert(wire: &Bytes) -> Certificate {
    Certificate::decode(&Data::decode(wire.clone()).unwrap()).unwrap()
}

/// A person, and what the next version of their trust context is built from.
pub(crate) struct Person {
    pub(crate) ns: Name,
    pub(crate) root: Key,
    pub(crate) anchor: Certificate,
    pub(crate) devices: BTreeMap<String, Key>,
    /// The certificates of each device's chain, its own first.
    pub(crate) chains: BTreeMap<String, Vec<Bytes>>,
    /// The encryption keys and their certificates, the last one listed.
    pub(crate) enc: Vec<(Name, [u8; 32], Bytes)>,
    pub(crate) revoked: Vec<Name>,
    pub(crate) relays: Vec<AdvertisedRelay>,
    pub(crate) cuts: Vec<RevocationCut>,
    /// A recovery kit, listed from the next version on.
    pub(crate) kit: Option<Key>,
    /// Who signs the next version in the root's place; an anchor of it too.
    pub(crate) by: Option<Key>,
    /// Every version of the context, signed, oldest first.
    pub(crate) contexts: Vec<Bytes>,
}

impl Person {
    /// `/<name>` with `devices` (`<role>/<device>`).
    pub(crate) async fn named(name: &str, devices: &[&str]) -> Person {
        let ns = n(name);
        let mut root = Key::new(ns.clone().append("KEY").append("0"));
        if PROVEN.contains_key(&name[1..]) {
            root.seed = proven_root(&name[1..]).seed;
        }
        Self::rooted(ns, root, devices).await
    }

    /// A self-certifying person whose first key has this seed.
    pub(crate) async fn proven(seed: u8, devices: &[&str]) -> Person {
        let mut root = Key::new(Name::root());
        root.seed = [seed; 32];
        let ns = self_certifying_name(&root.raw());
        root.name = ns.clone().append("KEY").append("0");
        Self::rooted(ns, root, devices).await
    }

    /// One who made up another's name, with a root key of their own.
    pub(crate) async fn posing(name: &str, devices: &[&str]) -> Person {
        let ns = n(name);
        let mut root = Key::new(ns.clone().append("KEY").append("0"));
        root.seed[0] ^= 1;
        Self::rooted(ns, root, devices).await
    }

    async fn rooted(ns: Name, root: Key, devices: &[&str]) -> Person {
        let anchor = cert(&root.certified(&root, 1).await);
        let mut p = Person {
            ns,
            anchor,
            root,
            devices: BTreeMap::new(),
            chains: BTreeMap::new(),
            enc: Vec::new(),
            revoked: Vec::new(),
            relays: Vec::new(),
            cuts: Vec::new(),
            kit: None,
            by: None,
            contexts: Vec::new(),
        };
        for d in devices {
            let (role, dev) = d.split_once('/').unwrap();
            let key = Key::new(
                p.ns.clone()
                    .append(role)
                    .append(dev)
                    .append("KEY")
                    .append("1"),
            );
            let chain = vec![key.certified(&p.root, 1).await];
            p.chains.insert(dev.into(), chain);
            p.devices.insert(dev.into(), key);
        }
        p.new_enc().await;
        p.publish(|_| ());
        p
    }

    /// Another root key from the next two versions on: the first is signed by `by`, the second
    /// by the new root. The devices' certificates and a new encryption key's are by it.
    pub(crate) async fn new_root(&mut self, by: Key) {
        let id = format!("{}", self.contexts.len());
        self.root = Key::new(self.ns.clone().append("KEY").append(id));
        self.anchor = cert(&self.root.certified(&self.root, 1).await);
        for (dev, key) in &self.devices {
            let chain = vec![key.certified(&self.root, 2).await];
            self.chains.insert(dev.clone(), chain);
        }
        self.new_enc().await;
        self.by = Some(by);
        self.publish(|_| ());
        self.publish(|_| ());
    }

    /// One more encryption key, which the next version lists.
    pub(crate) async fn new_enc(&mut self) {
        let id = format!("{:016x}", self.enc.len() + 1);
        let key = n(&format!("{}/32=enc/KEY/{id}", self.ns));
        let secret: [u8; 32] = Sha256::digest(key.encode_to_tlv()).into();
        let spki = wrap_x25519(&RecipientKey::from_bytes(secret).public());
        let name = key.clone().append("NDNCERT").append_version(1);
        let wire = encode_cert_data(&name, &spki, &self.root.signer(), 0, u64::MAX).await;
        self.enc.push((key, secret, wire.unwrap()));
    }

    /// The next version of the context, built after `edit`.
    pub(crate) fn publish(&mut self, edit: impl FnOnce(&mut Person)) {
        edit(self);
        let (enc, _, _) = self.enc.last().unwrap();
        let mut ctx = SignedTrustContext::hierarchical(self.ns.clone())
            .with_version(self.contexts.len() as u64 + 1)
            .schema_authoritative()
            .with_relays(self.relays.clone())
            .with_key_role(KeyRole::PERSON_ENCRYPTION, enc.clone());
        for r in &self.revoked {
            ctx = ctx.with_revocation(r.clone());
        }
        for c in &self.cuts {
            ctx = ctx.with_revocation_cut(c.clone());
        }
        if let Some(k) = self.devices.values().next() {
            ctx = ctx.with_key_role(KeyRole::ROOT_DEVICE, k.name.clone());
        }
        let by = self.by.take();
        if let Some(kit) = &self.kit {
            ctx = ctx.with_key_role(KeyRole::RECOVERY_ANCHOR, kit.name.clone());
        }
        for key in self.kit.iter().chain(&by) {
            ctx.add_anchor(cert(&futures::executor::block_on(key.certified(key, 1))));
        }
        assert!(ctx.add_anchor(self.anchor.clone()));
        ctx.set_schema(schema(&self.ns));
        let signer = by.as_ref().unwrap_or(&self.root).signer();
        let signed = ctx.sign_into_data(&signer).unwrap();
        self.contexts.push(signed.raw().clone());
    }

    pub(crate) fn device(&self, d: &str) -> &Key {
        &self.devices[d]
    }

    /// The versions before the newest that prove it.
    pub(crate) fn lineage(&self) -> Vec<Bytes> {
        let all: Vec<Data> = (self.contexts.iter())
            .map(|w| Data::decode(w.clone()).unwrap())
            .collect();
        (ndn_cert::shortest_lineage(&all).iter())
            .map(|d| d.raw().clone())
            .collect()
    }

    /// What `d` shows in an ask: context, chain, the encryption key's certificate.
    pub(crate) fn shows(&self, d: &str) -> Vec<Bytes> {
        let mut out = vec![self.contexts.last().unwrap().clone()];
        out.extend(self.chains[d].iter().cloned());
        out.push(self.enc.last().unwrap().2.clone());
        out
    }

    /// `d`'s proof for an ask to `to` by the code of `token`, showing this.
    pub(crate) fn proof(
        &self,
        d: &str,
        to: &Name,
        token: &[u8; 16],
        shows: &[Bytes],
        lineage: &[Bytes],
    ) -> Bytes {
        let key = self.device(d);
        let bound = binding(to, token, shows, lineage);
        key.data(proof_name(&key.device(), &bound), &[])
    }
}

pub(crate) fn open(wire: &Bytes) -> SignedTrustContext {
    let data = Data::decode(wire.clone()).unwrap();
    let v = data.name.components().last().unwrap().as_version().unwrap();
    SignedTrustContext::decode_content(data.content().unwrap(), v).unwrap()
}

/// The root key signs anything of its person's; admin and member devices too; a guest what
/// lies under its own device.
fn schema(ns: &Name) -> TrustSchema {
    let vars: String = (0..ns.len()).map(|i| format!("/<p{i}>")).collect();
    let mut s = TrustSchema::new();
    let mut rule = |r: String| s.add_rule(SchemaRule::parse(&r).unwrap());
    rule(format!("{vars}/<**r> => {vars}/KEY/<k>"));
    for role in ["admin", "member"] {
        rule(format!("{vars}/<**r> => {vars}/{role}/<d>/KEY/<k>"));
    }
    rule(format!(
        "{vars}/guest/<d>/<**r> => {vars}/guest/<d>/KEY/<k>"
    ));
    s
}
