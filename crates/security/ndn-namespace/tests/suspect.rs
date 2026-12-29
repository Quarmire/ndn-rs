//! The suspect marks with no data layer (SHAPES-DATA-CORE §13.1c, R40): a
//! forwarder-shaped validator keeps what a lost device signed before its
//! mark, refuses the rest, and lists the first for the owner's cut; the
//! marks and records live in the PIB ([`PibSuspectStore`]).

use std::cell::Cell;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use ndn_namespace::PibSuspectStore;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name, SignatureType};
use ndn_refusal::NextStep;
use ndn_security::{
    CertCache, Certificate, Ed25519Signer, FirstVerified, Keyring, MarkEntry, RecordBound,
    SignedTrustContext, Signer, SuspectMarks, SuspectStore, TrustError, ValidationResult,
    Validator,
};

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(1_000) };
}

fn clock() -> u64 {
    NOW.with(Cell::get)
}

fn set_now(ms: u64) {
    NOW.with(|c| c.set(ms));
}

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

struct Key {
    name: Name,
    signer: Ed25519Signer,
}

impl Key {
    fn new(name: &str, seed: u8) -> Self {
        let name = n(name);
        let signer = Ed25519Signer::from_seed(&[seed; 32], name.clone());
        Self { name, signer }
    }

    fn anchor(&self) -> Certificate {
        Certificate {
            name: Arc::new(self.name.clone()),
            public_key: Bytes::copy_from_slice(&self.signer.public_key_bytes()),
            valid_from: 0,
            valid_until: u64::MAX,
            issuer: None,
            signed_region: None,
            sig_value: None,
            sig_type: SignatureType::SignatureEd25519,
        }
    }

    fn data(&self, name: &str) -> Data {
        let wire = DataBuilder::new(n(name), b"reading").sign_sync(
            SignatureType::SignatureEd25519,
            Some(&self.name),
            |region| self.signer.sign_sync(region).unwrap(),
        );
        Data::decode(wire).unwrap()
    }

    fn certified_by(&self, issuer: &Key) -> Certificate {
        let wire = DataBuilder::new(
            self.name.clone().append("NA").append_version(1),
            &self.signer.public_key_bytes(),
        )
        .content_type(ndn_packet::meta_info::ContentType::Key)
        .sign_sync(
            SignatureType::SignatureEd25519,
            Some(&issuer.name),
            |region| issuer.signer.sign_sync(region).unwrap(),
        );
        Certificate::decode(&Data::decode(wire).unwrap()).unwrap()
    }
}

const D1: &str = "/home/bob/sensor/reading/1";
const D2: &str = "/home/bob/sensor/reading/2";

fn root() -> Key {
    Key::new("/home/bob/KEY/0", 10)
}

fn device() -> Key {
    Key::new("/home/bob/sensor/KEY/4", 12)
}

/// A forwarder's validator: a keyring holding `/home/bob` (hierarchical,
/// anchored at its root), the device's certificate cached, marks over the
/// PIB at `pib` attached. No heap node.
fn forwarder(pib: &Path) -> (Validator, Arc<SuspectMarks>) {
    let root = root();
    let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
        .with_ca_endpoint(n("/home/bob/CA"))
        .with_version(1);
    assert!(ctx.add_anchor(root.anchor()));
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::new(ctx)).unwrap();
    let certs = Arc::new(CertCache::new());
    certs.insert(device().certified_by(&root));
    let v = Validator::with_keyring(keyring, certs, None, 5);
    let marks = SuspectMarks::open(
        Arc::new(PibSuspectStore::new(pib)),
        vec![n("/home/bob")],
        clock,
    )
    .unwrap();
    v.attach_suspect_marks(Arc::clone(&marks)).unwrap();
    (v, marks)
}

fn valid(r: &ValidationResult) -> bool {
    matches!(r, ValidationResult::Valid(_))
}

fn suspected(r: &ValidationResult) -> bool {
    matches!(r, ValidationResult::Invalid(TrustError::Suspected { .. }))
}

/// R40: no heap node; D1 first verified before the mark stays valid, D2
/// after it is refused, and the cut lists D1 alone.
#[tokio::test]
async fn n1_a_lost_devices_later_data_is_refused_and_the_cut_lists_the_earlier() {
    let pib = tempfile::tempdir().unwrap();
    set_now(1_000);
    let (v, marks) = forwarder(pib.path());
    let dev = device();
    let d1 = dev.data(D1);
    assert!(valid(&v.validate_durable_cached(&d1).await.0));

    set_now(2_000);
    v.suspect(&dev.name, 1_500).unwrap();
    assert_eq!(marks.suspected(&dev.name), Some(1_500));
    let d2 = dev.data(D2);
    assert!(suspected(&v.validate_durable_cached(&d2).await.0));
    assert!(valid(&v.validate_durable_cached(&d1).await.0));

    let candidates = marks
        .cut_candidates(&dev.name, RecordBound::default())
        .unwrap();
    let names: Vec<Name> = candidates.into_iter().map(|c| c.full_name).collect();
    assert_eq!(
        names,
        vec![
            d1.name
                .as_ref()
                .clone()
                .append_implicit_digest(d1.implicit_digest())
        ]
    );
}

fn record(i: u8, seq: u64) -> FirstVerified {
    FirstVerified {
        name: n("/home/bob/sensor/reading").append(format!("{i}")),
        implicit_digest: [i; 32],
        signed_digest: [i + 100; 32],
        key_digest: [7; 32],
        at_ms: 1_000 + u64::from(i),
        seq,
    }
}

#[test]
fn n3_removed_records_are_gone_and_new_ones_follow_the_rest() {
    let pib = tempfile::tempdir().unwrap();
    let (key, other) = (device().name, root().name);
    let store = PibSuspectStore::new(pib.path());
    for seq in 1..=4 {
        store.put_record(&key, &record(seq, seq.into())).unwrap();
    }
    store.put_record(&other, &record(5, 5)).unwrap();
    let gone = [(key.clone(), record(1, 1)), (key.clone(), record(3, 3))];
    store.remove_records(&gone).unwrap();
    store.put_record(&key, &record(6, 6)).unwrap();
    store.sync_records().unwrap();
    let loaded = PibSuspectStore::new(pib.path()).load().unwrap().records;
    let seqs: Vec<(Name, u64)> = loaded.into_iter().map(|(k, r)| (k, r.seq)).collect();
    let left = [(&key, 2), (&key, 4), (&other, 5), (&key, 6)];
    assert_eq!(seqs, left.map(|(k, seq)| (k.clone(), seq)));
}

fn records_file(pib: &Path, key: &Name) -> std::path::PathBuf {
    use sha2::{Digest, Sha256};
    let hex: String = Sha256::digest(key.encode_to_tlv())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    pib.join("suspect").join("verified").join(hex)
}

#[test]
fn n2_the_store_survives_reopen_and_cuts_a_bad_record() {
    let pib = tempfile::tempdir().unwrap();
    let key = device().name;
    let mark = MarkEntry {
        key: key.clone(),
        since_ms: 1_500,
        seq: 9,
        public_keys: vec![[7; 32], [8; 32]],
    };
    {
        let store = PibSuspectStore::new(pib.path());
        store.put_record(&key, &record(1, 1)).unwrap();
        store.put_record(&key, &record(2, 2)).unwrap();
        store.sync_records().unwrap();
        store.put_marks(std::slice::from_ref(&mark)).unwrap();
    }
    let loaded = PibSuspectStore::new(pib.path()).load().unwrap();
    assert_eq!(loaded.marks, vec![mark.clone()]);
    assert_eq!(
        loaded.records,
        vec![(key.clone(), record(1, 1)), (key.clone(), record(2, 2))]
    );

    // A torn append: the file is cut at the first undecodable record, and
    // records appended after the cut load.
    let path = records_file(pib.path(), &key);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0x07, 0x40, 0x01]);
    std::fs::write(&path, &bytes).unwrap();
    let store = PibSuspectStore::new(pib.path());
    assert_eq!(store.load().unwrap().records.len(), 2);
    store.put_record(&key, &record(3, 3)).unwrap();
    store.sync_records().unwrap();
    assert_eq!(
        PibSuspectStore::new(pib.path()).load().unwrap().records,
        vec![
            (key.clone(), record(1, 1)),
            (key.clone(), record(2, 2)),
            (key.clone(), record(3, 3))
        ]
    );

    std::fs::write(pib.path().join("suspect").join("marks"), [0x07, 0x05, 0x08]).unwrap();
    let refused = PibSuspectStore::new(pib.path()).load().unwrap_err();
    assert_eq!(
        (refused.next(), refused.reason.n()),
        (NextStep::FixLocal, 3)
    );
    assert!(
        refused.why.contains("marks"),
        "names the file: {}",
        refused.why
    );
}

#[tokio::test]
async fn n3_after_reopen_the_verdicts_stand() {
    let pib = tempfile::tempdir().unwrap();
    let dev = device();
    let (d1, d2) = (dev.data(D1), dev.data(D2));
    set_now(1_000);
    {
        let (v, _marks) = forwarder(pib.path());
        assert!(valid(&v.validate_durable_cached(&d1).await.0));
        set_now(2_000);
        v.suspect(&dev.name, 1_500).unwrap();
    }
    set_now(3_000);
    let (v, marks) = forwarder(pib.path());
    assert_eq!(marks.suspected(&dev.name), Some(1_500));
    assert!(valid(&v.validate_durable_cached(&d1).await.0));
    assert!(suspected(&v.validate_durable_cached(&d2).await.0));
}

/// n2, review round: the store's files are private.
#[cfg(unix)]
#[test]
fn n2_the_store_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let pib = tempfile::tempdir().unwrap();
    let key = device().name;
    let store = PibSuspectStore::new(pib.path());
    store.put_record(&key, &record(1, 1)).unwrap();
    store.sync_records().unwrap();
    store.put_marks(&[]).unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let dir = pib.path().join("suspect");
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("verified")), 0o700);
    assert_eq!(mode(&dir.join("marks")), 0o600);
    assert_eq!(mode(&records_file(pib.path(), &key)), 0o600);
}
