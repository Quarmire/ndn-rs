//! Key custody (SHAPES-R8 §3): a PIB key or secret recorded as kept by a
//! [`SecretKeeper`] is opened only through it, never from a file, and every
//! refusal carries its code, retry and next step. Each test guards one
//! invariant, over the in-process [`MemoryKeeper`] test double.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ndn_cert::report::{NextStep, code, key_store_refusal};
use ndn_packet::Name;
use ndn_security::keeper::{KeeperEntry, KeyStore, MemoryKeeper, SecretKeeper};
use ndn_security::{Certificate, FilePib, KeyCustody, PibError, SecurityManager, Signer};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn keeper() -> Arc<MemoryKeeper> {
    Arc::new(MemoryKeeper::new())
}

fn dynk(k: &Arc<MemoryKeeper>) -> Option<Arc<dyn SecretKeeper>> {
    Some(Arc::clone(k) as Arc<dyn SecretKeeper>)
}

/// A PIB at `dir` keeping new keys in `keeper`.
fn protected_pib(dir: &Path, keeper: &Arc<MemoryKeeper>) -> FilePib {
    let pib = FilePib::new(dir, dynk(keeper)).unwrap();
    pib.set_new_keys(KeyStore::OsKeyring).unwrap();
    pib
}

/// Every file under `dir` with its contents.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else {
                out.push((path.clone(), std::fs::read(&path).unwrap()));
            }
        }
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn key_dir(pib: &Path, key: &Name) -> PathBuf {
    let only: Vec<PathBuf> = std::fs::read_dir(pib.join("keys"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            std::fs::read_to_string(p.join("name.uri"))
                .is_ok_and(|uri| uri.trim().parse::<Name>().ok().as_ref() == Some(key))
        })
        .collect();
    assert_eq!(only.len(), 1, "one directory of {key}");
    only.into_iter().next().unwrap()
}

async fn signs_and_verifies(signer: &dyn Signer) {
    let msg = b"region";
    let sig = signer.sign(msg).await.unwrap();
    let pk = signer.public_key().unwrap();
    assert_eq!(
        ndn_security::verify_by_sig_type(signer.sig_type(), msg, &sig, &pk)
            .await
            .unwrap(),
        ndn_security::VerifyOutcome::Valid
    );
}

fn refusal_of(e: &PibError) -> ndn_cert::report::TrustRefusal {
    match e {
        PibError::KeyStore(r) => key_store_refusal(r),
        other => panic!("not a key-store refusal: {other}"),
    }
}

/// A file key `key` in a PIB whose policy is `file`, its PKCS#8 returned.
fn file_key(dir: &Path, keeper: &Arc<MemoryKeeper>, key: &Name) -> (FilePib, Vec<u8>) {
    let pib = FilePib::new(dir, dynk(keeper)).unwrap();
    pib.set_new_keys(KeyStore::File).unwrap();
    pib.generate_ed25519(key).unwrap();
    let pkcs8 = pib.export_pkcs8(key).unwrap().to_vec();
    (pib, pkcs8)
}

#[tokio::test]
async fn a_protected_key_has_no_plaintext_and_signs_as_before() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let (pib, pkcs8) = file_key(dir.path(), &k, &key);
    let before = pib.get_signer(&key).unwrap().public_key().unwrap();

    pib.protect(&key).unwrap();

    let kd = key_dir(dir.path(), &key);
    assert!(!kd.join("private.pkcs8.der").exists());
    assert!(!kd.join("private.key").exists());
    assert!(kd.join("custody.toml").is_file() && kd.join("private.sealed").is_file());
    for (path, body) in files(dir.path()) {
        assert!(!contains(&body, &pkcs8), "{} holds the key", path.display());
    }
    let reopened = FilePib::open(dir.path(), dynk(&k)).unwrap();
    let signer = reopened.get_signer(&key).unwrap();
    assert_eq!(signer.public_key().unwrap(), before, "the same key");
    signs_and_verifies(signer.as_ref()).await;
    assert_eq!(
        reopened.key_custody(&key).unwrap(),
        Some(KeyCustody::OsKeyring)
    );
}

#[test]
fn a_recorded_keychain_key_is_never_read_from_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let (pib, pkcs8) = file_key(dir.path(), &k, &key);
    pib.protect(&key).unwrap();
    // A plaintext planted beside the record (an interrupted move, or a
    // copy put back) is never read: the key is refused.
    let kd = key_dir(dir.path(), &key);
    std::fs::write(kd.join("private.pkcs8.der"), &pkcs8).unwrap();
    let err = pib.get_signer(&key).err().expect("refused");
    let r = refusal_of(&err);
    assert!(r.is(code::KEY_STORE_INCONSISTENT), "{r:?}");
    assert_eq!(r.next, NextStep::FixLocal);
    assert!(
        r.reason.contains("protect"),
        "says what to do: {}",
        r.reason
    );
    // Even with the keeper emptied, nothing falls back to the file.
    k.empty();
    assert!(pib.get_signer(&key).is_err());
    assert!(pib.export_pkcs8(&key).is_err());
}

#[test]
fn no_keeper_refuses_key_store_not_built_and_never_falls_back() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let (pib, _) = file_key(dir.path(), &k, &key);
    pib.protect(&key).unwrap();
    let without = FilePib::open(dir.path(), None).unwrap();
    let err = without.get_signer(&key).err().expect("refused");
    let r = refusal_of(&err);
    assert!(r.is(code::KEY_STORE_NOT_BUILT), "{r:?}");
    assert_eq!(r.next, NextStep::FixLocal);
    assert!(!r.retry);
    assert!(without.export_pkcs8(&key).is_err());
    // An unknown kind is refused too, never tried as a file.
    let kd = key_dir(dir.path(), &key);
    let record = std::fs::read_to_string(kd.join("custody.toml")).unwrap();
    std::fs::write(
        kd.join("custody.toml"),
        record.replace("\"os-keyring\"", "\"tpm2\""),
    )
    .unwrap();
    let r = refusal_of(&pib.get_signer(&key).err().expect("refused"));
    assert!(r.is(code::KEY_STORE_UNKNOWN), "{r:?}");
}

#[test]
fn a_locked_keeper_refuses_keychain_locked_with_fix_local_and_retry() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let pib = protected_pib(dir.path(), &k);
    pib.generate_ed25519(&key).unwrap();
    k.lock();
    let r = refusal_of(&pib.get_signer(&key).err().expect("refused while locked"));
    assert!(r.is(code::KEYCHAIN_LOCKED), "{r:?}");
    assert_eq!(r.next, NextStep::FixLocal);
    assert!(r.retry, "unlocking makes the same start succeed");
    assert!(r.reason.contains("unlock"), "{}", r.reason);
    k.unlock();
    assert!(pib.get_signer(&key).is_ok());
}

#[test]
fn a_missing_entry_refuses_with_enroll() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let pib = protected_pib(&dir.path().join("pib"), &k);
    pib.generate_ed25519(&key).unwrap();
    // The PIB copied to another path: the entry is bound to the original.
    let copy = dir.path().join("copy");
    for (path, body) in files(&dir.path().join("pib")) {
        let to = copy.join(path.strip_prefix(dir.path().join("pib")).unwrap());
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(&to, body).unwrap();
    }
    let copied = FilePib::open(&copy, dynk(&k)).unwrap();
    let r = refusal_of(&copied.get_signer(&key).err().expect("refused"));
    assert!(r.is(code::KEYCHAIN_ENTRY_MISSING), "{r:?}");
    assert_eq!(r.next, NextStep::Enroll);
    assert!(!r.retry);
    // A reset keychain is the same refusal.
    k.empty();
    let r = refusal_of(&pib.get_signer(&key).err().expect("refused"));
    assert!(r.is(code::KEYCHAIN_ENTRY_MISSING), "{r:?}");
}

#[test]
fn protect_interrupted_before_the_record_leaves_the_file_key_authoritative() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let (pib, _) = file_key(dir.path(), &k, &key);
    let pk = pib.get_signer(&key).unwrap().public_key().unwrap();
    // A crash after the sealed file and the entry, before the record.
    let kd = key_dir(dir.path(), &key);
    std::fs::write(kd.join("private.sealed"), b"leftover of a crashed move").unwrap();
    let entry = KeeperEntry {
        service: "ndn device key".into(),
        account: "stale".into(),
    };
    k.put(&entry, &zeroize::Zeroizing::new([7u8; 32])).unwrap();
    assert_eq!(pib.get_signer(&key).unwrap().public_key().unwrap(), pk);
    assert_eq!(pib.key_custody(&key).unwrap(), Some(KeyCustody::File));
    // The next protect overwrites the leftovers.
    pib.protect(&key).unwrap();
    assert_eq!(pib.get_signer(&key).unwrap().public_key().unwrap(), pk);
    assert!(!kd.join("private.pkcs8.der").exists());
}

#[test]
fn protect_interrupted_after_the_record_is_finished_by_protect_again() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let (pib, pkcs8) = file_key(dir.path(), &k, &key);
    let pk = pib.get_signer(&key).unwrap().public_key().unwrap();
    pib.protect(&key).unwrap();
    // After the commit point, before the shred: record, sealed, plaintext.
    let kd = key_dir(dir.path(), &key);
    std::fs::write(kd.join("private.pkcs8.der"), &pkcs8).unwrap();
    assert!(pib.get_signer(&key).is_err(), "inconsistent until finished");
    pib.protect(&key).unwrap();
    assert!(!kd.join("private.pkcs8.der").exists(), "plaintext shredded");
    assert_eq!(pib.get_signer(&key).unwrap().public_key().unwrap(), pk);
    // A plaintext that is another key is never shredded over the record.
    let other = tempfile::tempdir().unwrap();
    let (_, foreign) = file_key(other.path(), &k, &n("/x/KEY/1"));
    std::fs::write(kd.join("private.pkcs8.der"), &foreign).unwrap();
    assert!(pib.protect(&key).is_err());
    assert!(kd.join("private.pkcs8.der").exists());
}

#[test]
fn new_keys_follow_the_pib_policy_and_unset_policy_without_keychain_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    // Unset policy, no keeper: refused, nothing written.
    let bare = FilePib::new(dir.path().join("a"), None).unwrap();
    assert_eq!(bare.new_keys().unwrap(), None);
    let r = refusal_of(
        &bare
            .generate_ed25519(&n("/a/KEY/1"))
            .err()
            .expect("refused"),
    );
    assert!(r.is(code::NO_DEFAULT_KEY_STORE), "{r:?}");
    assert_eq!(r.next, NextStep::FixLocal);
    assert!(r.reason.contains("key store file"), "{}", r.reason);
    assert!(!bare.has_private_key(&n("/a/KEY/1")));
    let r = refusal_of(&bare.store_secret(&n("/a/s"), b"x").err().expect("refused"));
    assert!(r.is(code::NO_DEFAULT_KEY_STORE), "{r:?}");
    // Unset policy, keeper unreachable: the same.
    let gone = keeper();
    gone.make_unreachable();
    let pib = FilePib::new(dir.path().join("b"), dynk(&gone)).unwrap();
    let r = refusal_of(&pib.generate_ed25519(&n("/b/KEY/1")).err().expect("refused"));
    assert!(r.is(code::NO_DEFAULT_KEY_STORE), "{r:?}");
    // Recorded `file`: plaintext.
    bare.set_new_keys(KeyStore::File).unwrap();
    bare.generate_ecdsa_p256(&n("/a/KEY/2")).unwrap();
    assert_eq!(
        bare.key_custody(&n("/a/KEY/2")).unwrap(),
        Some(KeyCustody::File)
    );
    // Recorded `os-keyring`: sealed, and refused without the keeper.
    let p = protected_pib(&dir.path().join("c"), &k);
    p.generate_ed25519(&n("/c/KEY/1")).unwrap();
    assert_eq!(
        p.key_custody(&n("/c/KEY/1")).unwrap(),
        Some(KeyCustody::OsKeyring)
    );
    let no_keeper = FilePib::open(dir.path().join("c"), None).unwrap();
    assert_eq!(no_keeper.new_keys().unwrap(), Some(KeyStore::OsKeyring));
    let r = refusal_of(
        &no_keeper
            .generate_ed25519(&n("/c/KEY/2"))
            .err()
            .expect("refused"),
    );
    assert!(r.is(code::KEY_STORE_NOT_BUILT), "{r:?}");
}

#[tokio::test]
async fn an_unopenable_identity_is_a_fact_in_status_not_an_info_log() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let pib = protected_pib(dir.path(), &k);
    let (node, other) = (n("/node/KEY/1"), n("/alice/laptop/KEY/1"));
    for key in [&node, &other] {
        let signer = pib.generate_ed25519(key).unwrap();
        let pk = signer.public_key().unwrap();
        let cert_name = ndn_security::cert_name::new_cert_name(key, "self");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let wire = ndn_security::manager::encode_cert_data(
            &cert_name,
            &pk,
            &signer,
            now - 1_000_000_000,
            now + 3_600_000_000_000,
        )
        .await
        .unwrap();
        let data = ndn_packet::Data::decode(wire).unwrap();
        pib.store_cert(key, &Certificate::decode(&data).unwrap())
            .unwrap();
    }
    let mgr = SecurityManager::from_pib(&pib, &n("/node")).unwrap();
    assert!(mgr.unavailable_keys().is_empty());
    // The other identity's entry is gone: the manager keeps the fact.
    let entry = KeeperEntry {
        service: "ndn device key".into(),
        account: format!(
            "{other} @ {}",
            std::fs::canonicalize(dir.path()).unwrap().display()
        ),
    };
    k.delete(&entry).unwrap();
    let mgr = SecurityManager::from_pib(&pib, &n("/node")).unwrap();
    let facts = mgr.unavailable_keys();
    assert_eq!(facts.len(), 1, "{facts:?}");
    assert_eq!(facts[0].identity, n("/alice/laptop"));
    assert_eq!(facts[0].key, other);
    let ndn_security::KeyUnavailable::KeyStore(why) = &facts[0].unavailable else {
        panic!("a key-store refusal: {:?}", facts[0].unavailable);
    };
    assert!(key_store_refusal(why).is(code::KEYCHAIN_ENTRY_MISSING));
    // The node's `security/identity-status` row for it.
    let row = ndn_cert::report::UnavailableKeyStatus::of(&facts[0]);
    assert_eq!(row.identity, "/alice/laptop");
    assert!(row.refusal.is(code::KEYCHAIN_ENTRY_MISSING));
    assert_eq!(row.refusal.next, NextStep::Enroll);
    // The node key's refusal stops the start.
    k.lock();
    assert!(SecurityManager::from_pib(&pib, &n("/node")).is_err());
}

/// The PIB at `from` copied file by file to `to`.
fn copy_pib(from: &Path, to: &Path) {
    for (path, body) in files(from) {
        let dest = to.join(path.strip_prefix(from).unwrap());
        std::fs::create_dir_all(dest.parent().unwrap()).unwrap();
        std::fs::write(&dest, body).unwrap();
    }
}

#[test]
fn deleting_a_key_in_a_copied_pib_leaves_the_original_entry() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let secret = n("/localhost/ndn-heap/seal/laptop");
    let pib = protected_pib(&dir.path().join("pib"), &k);
    pib.generate_ed25519(&key).unwrap();
    pib.store_secret(&secret, b"heap seal").unwrap();
    copy_pib(&dir.path().join("pib"), &dir.path().join("copy"));
    let copied = FilePib::open(dir.path().join("copy"), dynk(&k)).unwrap();
    // Deleting, and replacing under the `file` policy, in the copy...
    copied.delete_key(&key).unwrap();
    copied.set_new_keys(KeyStore::File).unwrap();
    copied.store_secret(&secret, b"replaced").unwrap();
    // ...never touches the original's entries.
    assert!(pib.get_signer(&key).is_ok(), "the original key opens");
    assert_eq!(
        pib.secret(&secret).unwrap().unwrap().as_slice(),
        b"heap seal"
    );
}

#[test]
fn protect_all_finishes_an_interrupted_key_move() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let (pib, pkcs8) = file_key(dir.path(), &k, &key);
    pib.protect(&key).unwrap();
    // After the commit point, before the shred.
    let kd = key_dir(dir.path(), &key);
    std::fs::write(kd.join("private.pkcs8.der"), &pkcs8).unwrap();
    // Status: not sealed, its plaintext still on disk.
    let custody = pib.key_custody(&key).unwrap().unwrap();
    assert_eq!(custody, KeyCustody::Interrupted);
    assert!(custody.in_files());
    pib.protect_all().unwrap();
    assert_eq!(pib.key_custody(&key).unwrap(), Some(KeyCustody::OsKeyring));
    assert!(!kd.join("private.pkcs8.der").exists(), "plaintext shredded");
    assert!(pib.get_signer(&key).is_ok());
}

#[test]
fn an_interrupted_secret_move_names_the_verb_that_finishes_it() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let secret = n("/localhost/ndn-heap/seal/laptop");
    let pib = protected_pib(dir.path(), &k);
    pib.store_secret(&secret, b"heap seal").unwrap();
    let sd = secret_dir(dir.path(), &secret);
    std::fs::write(sd.join("secret"), b"heap seal").unwrap();
    assert_eq!(pib.list_secrets().unwrap(), vec![secret.clone()]);
    assert_eq!(
        pib.secret_custody(&secret).unwrap(),
        Some(KeyCustody::Interrupted)
    );
    let r = refusal_of(&pib.secret(&secret).err().expect("refused"));
    assert!(r.is(code::KEY_STORE_INCONSISTENT), "{r:?}");
    assert!(r.reason.contains("key protect --all"), "{}", r.reason);
    pib.protect_all().unwrap();
    assert_eq!(
        pib.secret(&secret).unwrap().unwrap().as_slice(),
        b"heap seal"
    );
}

fn secret_dir(pib: &Path, name: &Name) -> PathBuf {
    std::fs::read_dir(pib.join("secrets"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            std::fs::read_to_string(p.join("name.uri"))
                .is_ok_and(|uri| uri.trim().parse::<Name>().ok().as_ref() == Some(name))
        })
        .expect("the secret's directory")
}

#[test]
fn protect_all_walks_every_item_directory() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let (pib, pkcs8) = file_key(dir.path(), &k, &key);
    // A secret whose record was never written (the put was denied): absent,
    // skipped, its stale sealed file removed.
    let p = protected_pib(&dir.path().join("other"), &k);
    let gone = n("/localhost/ndn-heap/seal/x");
    p.store_secret(&gone, b"x").unwrap();
    let gd = secret_dir(&dir.path().join("other"), &gone);
    std::fs::remove_file(gd.join("custody.toml")).unwrap();
    let into = dir.path().join("secrets").join(gd.file_name().unwrap());
    std::fs::create_dir_all(&into).unwrap();
    for f in ["name.uri", "secret.sealed"] {
        std::fs::copy(gd.join(f), into.join(f)).unwrap();
    }
    // A plaintext temp file left by a crashed write.
    let kd = key_dir(dir.path(), &key);
    let tmp = kd.join(".private.pkcs8.der.4242.0.tmp");
    std::fs::write(&tmp, &pkcs8).unwrap();
    pib.protect_all().unwrap();
    assert!(
        !tmp.exists(),
        "the leftover plaintext temp file is shredded"
    );
    assert!(
        !into.join("secret.sealed").exists(),
        "stale sealed file removed"
    );
    assert!(pib.get_signer(&key).is_ok());
    // A key directory holding plaintext but no readable name is refused,
    // never skipped.
    let nameless = dir.path().join("keys").join("nameless");
    std::fs::create_dir_all(&nameless).unwrap();
    std::fs::write(nameless.join("private.pkcs8.der"), &pkcs8).unwrap();
    assert!(pib.protect_all().is_err(), "nameless plaintext refused");
    assert!(nameless.join("private.pkcs8.der").exists());
}

#[test]
fn protect_finishes_a_move_whose_kept_copy_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let (pib, pkcs8) = file_key(dir.path(), &k, &key);
    let pk = pib.get_signer(&key).unwrap().public_key().unwrap();
    pib.protect(&key).unwrap();
    // The record survived, the sealed file did not; the plaintext is good.
    let kd = key_dir(dir.path(), &key);
    std::fs::write(kd.join("private.pkcs8.der"), &pkcs8).unwrap();
    std::fs::remove_file(kd.join("private.sealed")).unwrap();
    pib.protect(&key).unwrap();
    assert!(!kd.join("private.pkcs8.der").exists());
    assert_eq!(pib.get_signer(&key).unwrap().public_key().unwrap(), pk);
}

#[test]
fn a_crash_while_shredding_leaves_the_kept_key_usable_and_protect_finishes_it() {
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let key = n("/alice/laptop/KEY/1");
    let (pib, pkcs8) = file_key(dir.path(), &k, &key);
    pib.protect(&key).unwrap();
    // What a crash part way through overwriting the plaintext leaves.
    let kd = key_dir(dir.path(), &key);
    let mut half = pkcs8.clone();
    half[..8].fill(0);
    std::fs::write(kd.join("private.pkcs8.der.shred"), &half).unwrap();
    assert!(pib.get_signer(&key).is_ok());
    pib.protect_all().unwrap();
    assert!(!kd.join("private.pkcs8.der.shred").exists());
}

#[test]
fn status_lists_secrets_and_unreadable_records_and_counts_plaintext() {
    use ndn_cert::report::KeyCustodyStatus;
    let dir = tempfile::tempdir().unwrap();
    let k = keeper();
    let (key, secret) = (
        n("/alice/laptop/KEY/1"),
        n("/localhost/ndn-heap/seal/laptop"),
    );
    let pib = protected_pib(dir.path(), &k);
    pib.generate_ed25519(&key).unwrap();
    pib.set_new_keys(KeyStore::File).unwrap();
    pib.store_secret(&secret, b"heap seal").unwrap();
    // A file secret is plaintext on disk.
    let mut in_files = false;
    let row = KeyCustodyStatus::of(&secret, pib.secret_custody(&secret), &mut in_files).unwrap();
    assert_eq!(row.custody, "file");
    assert!(in_files, "a file secret counts as keys in files");
    // A key whose record is unreadable is a row with its refusal.
    std::fs::write(key_dir(dir.path(), &key).join("custody.toml"), "kind = ").unwrap();
    let mut in_files = false;
    let row = KeyCustodyStatus::of(&key, pib.key_custody(&key), &mut in_files)
        .expect("listed, not dropped");
    assert_eq!(row.custody, "unreadable");
    assert!(row.refusal.is_some());
}

#[test]
fn auto_init_refuses_a_new_key_before_creating_the_pib() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pib");
    let err = SecurityManager::auto_init(&n("/node"), &path, None)
        .err()
        .expect("no store for new keys: refused");
    let ndn_security::TrustError::KeyStoreRefused(r) = &err else {
        panic!("a typed key-store refusal: {err}");
    };
    assert!(key_store_refusal(r).is(code::NO_DEFAULT_KEY_STORE));
    assert!(!path.exists(), "nothing created behind a refusal");
}
