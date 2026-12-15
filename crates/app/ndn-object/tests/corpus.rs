//! c1: the frozen wire corpus. A fixed Ed25519 key, fixed roots and values give one inline
//! envelope (a root `pol` version) and one blob envelope (a data version under it), compared
//! whole. Envelopes carry no SignatureTime (`DataBuilder` writes none).

use std::sync::Arc;

use bytes::Bytes;
use ed25519_dalek::{Signer as _, SigningKey};
use ndn_object::{Draft, KIND_POL, ObjectRoot, Objects, Oid, Store, Value};
use ndn_packet::encode::{DataBuilder, InterestBuilder};
use ndn_packet::{Name, NameComponent, SignatureType};
use ndn_refusal::{NextStep, Reason, Refused};
use ndn_signer::{BoxFuture, PacketSigner};
use ndn_sync::{DataStore, MemoryStore};

const SEED: [u8; 32] = [0x42; 32];

fn name(s: &str) -> Name {
    s.parse().unwrap()
}

/// An Ed25519 `PacketSigner` over `SEED`.
struct Fixed {
    key: Name,
    sk: SigningKey,
}

impl Fixed {
    async fn one(&self, b: DataBuilder) -> Result<Bytes, Refused> {
        let sk = &self.sk;
        b.sign_fallible(SignatureType::SignatureEd25519, Some(&self.key), |r| {
            let sig = Bytes::copy_from_slice(&sk.sign(r).to_bytes());
            async move { Ok(sig) }
        })
        .await
    }
}

impl PacketSigner for Fixed {
    fn key(&self) -> &Name {
        &self.key
    }
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        Box::pin(self.one(data))
    }
    fn sign_many<'a>(
        &'a self,
        data: Vec<DataBuilder>,
    ) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>> {
        Box::pin(async move {
            let mut out = Vec::new();
            for d in data {
                out.push(self.one(d).await?);
            }
            Ok(out)
        })
    }
    fn sign_interest<'a>(&'a self, _i: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>> {
        Box::pin(async {
            Err(Refused {
                reason: Reason::new(NextStep::FixRequest, 1),
                why: "the corpus signs no Interest".into(),
                retry_after_ms: None,
            })
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let text: String = text.split_whitespace().collect();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The frozen file, or a failure that shows the bytes to freeze.
fn frozen(file: &str, fresh: &[u8]) -> Vec<u8> {
    let path = format!("{}/tests/corpus/{file}", env!("CARGO_MANIFEST_DIR"));
    match std::fs::read_to_string(&path) {
        Ok(text) => unhex(&text),
        Err(e) => panic!(
            "{path}: {e}. Freeze it only for a new corpus entry; its bytes are:\n{}",
            hex(fresh)
        ),
    }
}

#[tokio::test]
async fn c1_frozen_envelopes() {
    let mem: Arc<dyn DataStore> = Arc::new(MemoryStore::new());
    let store = Store::open(mem).unwrap();
    let signer = Fixed {
        key: name("/corpus/device/KEY/k1"),
        sk: SigningKey::from_bytes(&SEED),
    };
    let own = signer.sk.verifying_key().to_bytes();
    let objects =
        Objects::open(store.clone(), name("/corpus/device"), Arc::new(signer), own).unwrap();
    let oid = |id: &str| Oid {
        root: ObjectRoot::derived(&name("/corpus/device"), id.as_bytes()),
        readable: vec![NameComponent::generic(Bytes::copy_from_slice(
            id.as_bytes(),
        ))],
    };
    let pol = objects
        .put(Draft {
            oid: Some(oid("policy")),
            kind: KIND_POL,
            parents: vec![],
            policy: None,
            lane: 0,
            value: Value::Plain(Bytes::from_static(b"corpus policy")),
        })
        .await
        .unwrap();
    let blob: Vec<u8> = (0..5000u32).map(|i| (i % 253) as u8).collect();
    let data = objects
        .put(Draft {
            oid: Some(oid("blob")),
            kind: 16,
            parents: vec![],
            policy: Some(pol.clone()),
            lane: 1,
            value: Value::Plain(Bytes::from(blob)),
        })
        .await
        .unwrap();
    for (file, v) in [("inline.hex", &pol), ("blob.hex", &data)] {
        let wire = store.fetch(v.name()).unwrap().unwrap();
        assert_eq!(
            hex(&wire),
            hex(&frozen(file, &wire)),
            "{file} is byte for byte the frozen one"
        );
    }
}
