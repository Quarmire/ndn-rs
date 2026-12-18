//! Unit tests (`docs/specs/policy.md`, Tests). c1 is `tests/corpus.rs`.

use std::sync::Arc;

use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use ndn_object::{
    LocalLedger, O_INLINE, O_KIND, O_PARENT, O_POLICY, O_WPREV, O_WSEQ, OBJECT, Objects, Store,
    key_digest, version_digest,
};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Name, NameComponent, SignatureType};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::{BoxFuture, Claim, PacketSigner, StreamLedger};
use ndn_sync::{DataStore, MemoryStore};
use ndn_tlv::TlvWriter;

mod wire;

pub(crate) fn n(s: &str) -> Name {
    s.parse().unwrap()
}

pub(crate) fn is(e: &Refused, class: NextStep, k: u8) -> bool {
    e.reason == Reason::new(class, k)
}

/// A person namespace of real length: `/user/161=<32 octets>`.
pub(crate) fn person(i: usize) -> Name {
    let mut d = [0u8; 32];
    d[..8].copy_from_slice(&(i as u64).to_be_bytes());
    d[8] = 0xA5;
    n("/user").append_component(NameComponent::new(161, Bytes::copy_from_slice(&d)))
}

/// An Ed25519 `PacketSigner` over a fixed seed.
pub(crate) struct TestSigner {
    pub key: Name,
    pub sk: SigningKey,
}

impl TestSigner {
    pub(crate) fn new(seed: u8, key: Name) -> Self {
        TestSigner {
            key,
            sk: SigningKey::from_bytes(&[seed; 32]),
        }
    }

    pub(crate) fn public(&self) -> [u8; 32] {
        self.sk.verifying_key().to_bytes()
    }

    pub(crate) fn sign_now(&self, b: DataBuilder) -> Bytes {
        let sk = &self.sk;
        b.sign_sync(SignatureType::SignatureEd25519, Some(&self.key), |r| {
            Bytes::copy_from_slice(&sk.sign(r).to_bytes())
        })
    }
}

impl PacketSigner for TestSigner {
    fn key(&self) -> &Name {
        &self.key
    }
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        let w = self.sign_now(data);
        Box::pin(async move { Ok(w) })
    }
    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        let w: Vec<Bytes> = data.into_iter().map(|d| self.sign_now(d)).collect();
        Box::pin(async move { Ok(w) })
    }
    fn sign_interest<'a>(&'a self, _i: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async {
            Err(Refused {
                reason: Reason::new(NextStep::FixLocal, 1),
                why: "the test signer signs no Interest".into(),
                retry_after_ms: None,
            })
        })
    }
}

/// One writer key over its own store: makes versions, by `Objects::put` or by hand.
pub(crate) struct Author {
    pub signer: Arc<TestSigner>,
    pub objects: Arc<Objects>,
}

impl Author {
    /// A key `/<writer>/KEY/<seed>` writing as `writer`.
    pub(crate) fn new(seed: u8, writer: Name) -> Self {
        let key = writer.clone().append("KEY").append(format!("{seed}"));
        Self::with_key(seed, writer, key)
    }

    pub(crate) fn with_key(seed: u8, writer: Name, key: Name) -> Self {
        let signer = Arc::new(TestSigner::new(seed, key));
        let ds = Arc::new(MemoryStore::new());
        let store = Store::open(ds as Arc<dyn DataStore>).unwrap();
        let ledger = Arc::new(LocalLedger::open(store, &[signer.public()]).unwrap());
        let objects = Arc::new(
            Objects::open(
                ledger,
                writer,
                Arc::clone(&signer) as Arc<dyn PacketSigner>,
                signer.public(),
            )
            .unwrap(),
        );
        Author { signer, objects }
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        key_digest(&self.signer.public())
    }

    pub(crate) async fn claim(&self, pid: &Name, instance: u8) -> Claim {
        self.objects
            .ledger()
            .claim(self.digest(), pid, [instance; 16])
            .await
            .unwrap()
    }

    /// An envelope built by hand under `prefix` (no ledger), signed by this key.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn raw_envelope(
        &self,
        prefix: Name,
        kind: u64,
        parents: Vec<Name>,
        policy: Option<Name>,
        lane: u16,
        seq: u64,
        wprev: Option<Name>,
        value: &[u8],
    ) -> Bytes {
        self.raw_envelope_as(
            self.digest(),
            prefix,
            kind,
            parents,
            policy,
            lane,
            seq,
            wprev,
            value,
        )
    }

    /// As `raw_envelope`, with `signer` as the `O_WSEQ` digest.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn raw_envelope_as(
        &self,
        signer: [u8; 32],
        prefix: Name,
        kind: u64,
        parents: Vec<Name>,
        policy: Option<Name>,
        lane: u16,
        seq: u64,
        wprev: Option<Name>,
        value: &[u8],
    ) -> Bytes {
        let value_of = |n: &Name| n.encode_to_tlv().slice(name_header(n)..);
        let mut w = TlvWriter::new();
        w.write_nested(OBJECT, |w| {
            w.write_tlv(O_KIND, &[kind as u8]);
            for p in &parents {
                w.write_tlv(O_PARENT, &value_of(p));
            }
            if let Some(p) = &policy {
                w.write_tlv(O_POLICY, &value_of(p));
            }
            let mut ws = [0u8; 42];
            ws[..32].copy_from_slice(&signer);
            ws[32..34].copy_from_slice(&lane.to_be_bytes());
            ws[34..].copy_from_slice(&seq.to_be_bytes());
            w.write_tlv(O_WSEQ, &ws);
            if let Some(p) = &wprev {
                w.write_tlv(O_WPREV, &value_of(p));
            }
            w.write_tlv(O_INLINE, value);
        });
        let content = w.finish();
        let vd = version_digest(&prefix, &content);
        let name = prefix.append_component(NameComponent::new(162, Bytes::copy_from_slice(&vd)));
        self.signer.sign_now(DataBuilder::new(name, &content))
    }
}

/// The header length of a Name TLV (type and length octets).
fn name_header(n: &Name) -> usize {
    let whole = n.encode_to_tlv();
    let mut r = ndn_tlv::TlvReader::new(whole.clone());
    let (_, v) = r.read_tlv().unwrap();
    whole.len() - v.len()
}
