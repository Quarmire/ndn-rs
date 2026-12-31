//! The list of what stood before, as the root makes it: what a removal adds,
//! what it carries on, what it leaves out and says so.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ndn_cert::report::code;
use ndn_cert::{PolicyInput, RootSecret, StoodList, read_stored_context};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name, SignatureType};
use ndn_security::safe_data::TrustPath;
use ndn_security::stood::{Listing, MAX_OF_KEY, StoodKey, StoodLists};
use ndn_security::{
    CertCache, Certificate, Ed25519Signer, Keyring, SignedTrustContext, Signer, ValidationResult,
    Validator, public_key_digest,
};
use parking_lot::Mutex;

use super::collections::{KeptOfKey, LostKey};
use super::device::{Reach, RunningDevice};
use super::init::{InitNamespace, InitRequest, RootStoreChoice};
use super::stood::{Stood, StoodAsk};
use super::{RootError, SecretRequest, SecretSource, end_keys, init, revoke, stood};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

const PHONE: &str = "/home/bob/member/phone/KEY/p";
const TABLET: &str = "/home/bob/member/tablet/KEY/t";

fn signer(key: &str) -> Ed25519Signer {
    let seed = key.bytes().fold(7u8, |a, b| a.wrapping_mul(31) ^ b);
    Ed25519Signer::from_seed(&[seed; 32], n(key))
}

fn public(key: &str) -> Bytes {
    Bytes::copy_from_slice(&signer(key).public_key_bytes())
}

/// The `i`th thing an app had the device of `key` sign.
fn thing(key: &str, i: usize) -> Data {
    let by = signer(key);
    let device = by.key_name().components()[..4].iter().cloned();
    let name = Name::from_components(device).append(format!("note{i}"));
    let wire = DataBuilder::new(name, b"x").sign_sync(
        SignatureType::SignatureEd25519,
        Some(by.key_name()),
        |region| by.sign_sync(region).unwrap(),
    );
    Data::decode(wire).unwrap()
}

fn listing(key: &str, digests: Vec<[u8; 32]>) -> Listing {
    Listing {
        key: n(key),
        sig_type: SignatureType::SignatureEd25519,
        public_key: public(key),
        lost_at: 5,
        digests,
    }
}

fn things(key: &str, which: std::ops::Range<usize>) -> Listing {
    listing(
        key,
        which.map(|i| thing(key, i).implicit_digest()).collect(),
    )
}

/// A device that says what is to be listed.
#[derive(Default)]
struct Says {
    given: Mutex<Vec<Listing>>,
    fails: bool,
    /// Of each ask: the keys newly revoked, and the room for the phone's.
    asked: Mutex<Vec<(Vec<Name>, usize)>>,
    /// The digests of [`PHONE`] the list has, each time.
    listed: Mutex<Vec<Option<Vec<[u8; 32]>>>>,
}

impl Says {
    fn these(given: Vec<Listing>) -> Self {
        Self {
            given: Mutex::new(given),
            ..Self::default()
        }
    }
}

#[async_trait::async_trait]
impl RunningDevice for Says {
    fn address(&self) -> String {
        "test".into()
    }
    async fn reach(&self) -> Result<Reach, RootError> {
        Ok(Reach::NotRunning {
            error: "nothing listens".into(),
        })
    }
    async fn collections(
        &self,
        _: &[LostKey],
        _: Option<&Certificate>,
    ) -> Result<Vec<KeptOfKey>, RootError> {
        Ok(Vec::new())
    }
    fn collections_done(&self, _: bool) {}
    async fn stood(&self, ask: &StoodAsk<'_>) -> Result<Vec<Listing>, RootError> {
        let lost = ask.lost.iter().map(|l| l.key.clone()).collect();
        let room = ask.room(&n(PHONE), &public(PHONE));
        self.asked.lock().push((lost, room));
        let listed = ask.listed(&n(PHONE), &public(PHONE));
        self.listed.lock().push(listed.map(<[_]>::to_vec));
        if self.fails {
            return Err(RootError::new(code::DEVICE_FAILED, "the record is gone"));
        }
        Ok(std::mem::take(&mut *self.given.lock()))
    }
}

struct Passphrase;

#[async_trait::async_trait]
impl SecretSource for Passphrase {
    async fn secret(&self, _: &SecretRequest) -> Result<RootSecret, RootError> {
        Ok(RootSecret::new(b"passphrase".to_vec()))
    }
}

struct World {
    _dir: tempfile::TempDir,
    pib: PathBuf,
}

impl World {
    async fn new() -> World {
        let dir = tempfile::tempdir().unwrap();
        let request = InitRequest {
            pib_dir: dir.path().to_path_buf(),
            namespace: InitNamespace::Named(n("/home/bob")),
            device: "desk".into(),
            force: false,
            stated: PolicyInput::default(),
            root: RootStoreChoice::SealedFile,
            keeper: None,
            key_store: Some(ndn_security::KeyStore::File),
        };
        init::init(request, &Passphrase).await.unwrap();
        World {
            pib: dir.path().to_path_buf(),
            _dir: dir,
        }
    }

    fn held(&self) -> SignedTrustContext {
        let held = read_stored_context(&self.pib, &n("/home/bob")).unwrap();
        held.unwrap().0
    }

    async fn revoke(&self, key: &str, says: &Says) -> Stood {
        let key = n(key);
        let planned = revoke::plan(&self.pib, None, &key, None, None).unwrap();
        let none = end_keys::Ending::none();
        revoke::revoke(planned, &key, none, &self.pib, says, &Passphrase)
            .await
            .unwrap()
            .stood
    }

    /// The index `list` names is lost: its file, and what was in it.
    fn lose_index(&self, list: &Name) -> (PathBuf, Bytes) {
        let stored = ndn_cert::read_cut_manifest_packets(&self.pib, &n("/home/bob")).unwrap();
        let mut stored = stored.into_iter().map(|(path, wire)| (path, wire.unwrap()));
        let index = stored.find(|(_, wire)| {
            let data = Data::decode(wire.clone()).unwrap();
            let name = data.name.as_ref().clone();
            name.append_implicit_digest(data.implicit_digest()) == *list
        });
        let index = index.unwrap();
        std::fs::remove_file(&index.0).unwrap();
        index
    }

    async fn add(&self, given: Vec<Listing>) -> Result<Stood, RootError> {
        self.add_without(given, None).await
    }

    async fn add_without(
        &self,
        given: Vec<Listing>,
        without: Option<&Name>,
    ) -> Result<Stood, RootError> {
        let says = Says::these(given);
        let added = stood::add(&self.pib, None, None, without, &says, &Passphrase).await?;
        let version = added.signed.map_or(added.held_version, |s| s.version);
        assert_eq!(version, self.held().version());
        Ok(added.stood)
    }

    /// The whole list the held version names, from what is stored.
    fn list(&self) -> (StoodLists, Vec<StoodKey>) {
        read_list(&self.pib, self.held().stood_before().expect("a list"))
    }

    /// Whether `data` counts for a reader who holds the newest version.
    async fn counts(&self, data: &Data) -> bool {
        let keyring = Keyring::new();
        let held = self.held();
        let list = held.stood_before().cloned();
        keyring.adopt(Arc::new(held)).unwrap();
        let certs = Arc::new(CertCache::new());
        if let Some(list) = list {
            take(&self.pib, certs.stood(), &list);
        }
        let v = Validator::with_keyring(Arc::new(keyring), certs, None, 5);
        matches!(v.validate_durable(data).await, ValidationResult::Valid(safe)
            if matches!(safe.trust_path(), TrustPath::StoodBefore { .. }))
    }
}

fn take(pib: &Path, lists: &StoodLists, root: &Name) {
    let packets = ndn_cert::read_cut_manifest_packets(pib, &n("/home/bob")).unwrap();
    let packets: Vec<Data> = (packets.into_iter())
        .map(|(_, wire)| Data::decode(wire.unwrap()).unwrap())
        .collect();
    let missing = lists.take(&n("/home/bob"), root, |name| {
        let at = packets.iter().find(|d| {
            name.has_prefix(&d.name) && {
                let digest = d.implicit_digest();
                name.components().last().unwrap().value.as_ref() == digest
            }
        })?;
        Data::decode(at.raw().clone()).ok()
    });
    assert!(missing.is_empty(), "stored whole: {missing:?}");
}

fn read_list(pib: &Path, root: &Name) -> (StoodLists, Vec<StoodKey>) {
    let lists = StoodLists::default();
    take(pib, &lists, root);
    let keys = lists.keys(&n("/home/bob"), root).unwrap();
    (lists, keys)
}

/// sb1, sb14: what is given for the key removed counts, in the version that
/// ends it, and still after the next removal; what isn't given doesn't.
#[tokio::test]
async fn a_removal_lists_what_stood_and_keeps_the_earlier_lists() {
    let w = World::new().await;
    let says = Says::these(vec![things(PHONE, 0..2)]);
    let stood = w.revoke(PHONE, &says).await;
    assert_eq!(says.asked.lock()[0].0, [n(PHONE)]);
    assert_eq!((stood.added[0].added, stood.added[0].too_many), (2, 0));
    assert_eq!(w.held().stood_before(), stood.list.as_ref());
    assert_eq!(w.held().version(), 2, "one version, one signature");
    assert!(w.counts(&thing(PHONE, 0)).await && w.counts(&thing(PHONE, 1)).await);
    assert!(!w.counts(&thing(PHONE, 2)).await);
    let cut = w.held().revocation_cut(&n(PHONE)).unwrap().clone();
    assert_eq!(cut.key_digest(), Some(&public_key_digest(&public(PHONE))));

    w.revoke(TABLET, &Says::these(vec![things(TABLET, 0..1)]))
        .await;
    for data in [thing(PHONE, 0), thing(PHONE, 1), thing(TABLET, 0)] {
        assert!(w.counts(&data).await, "{}", data.name);
    }
    assert!(!w.counts(&thing(TABLET, 1)).await);
}

/// A device asked for more hears what the list has of a key: nothing yet, its
/// digests, or that they aren't whole here, and then there is no room either.
#[tokio::test]
async fn a_device_hears_what_is_listed_already() {
    let w = World::new().await;
    let given = things(PHONE, 0..300);
    let mut digests = given.digests.clone();
    digests.sort();
    let first = Says::these(vec![given]);
    let stood = w.revoke(PHONE, &first).await;
    assert_eq!(*first.listed.lock(), [Some(Vec::new())]);

    let hears = async || {
        let says = Says::default();
        let _ = stood::add(&w.pib, None, None, None, &says, &Passphrase).await;
        let mut listed = says.listed.lock().pop().unwrap();
        listed.iter_mut().for_each(|digests| digests.sort());
        let room = says.asked.lock().pop().unwrap().1;
        (listed, room > 0)
    };
    assert_eq!(hears().await, (Some(digests), true));

    let list = stood.list.unwrap();
    let stored = ndn_cert::read_cut_manifest_packets(&w.pib, &n("/home/bob")).unwrap();
    let part = stored.into_iter().find(|(_, wire)| {
        let data = Data::decode(wire.as_ref().unwrap().clone()).unwrap();
        list.components().last().unwrap().value.as_ref() != data.implicit_digest()
    });
    std::fs::remove_file(part.unwrap().0).unwrap();
    assert_eq!(hears().await, (None, false));
}

/// A removal the root's secret is refused for leaves the contexts' directory
/// as it was, whatever there was to list; the next one lists it.
#[tokio::test]
async fn a_refused_removal_leaves_nothing_behind() {
    struct Wrong;
    #[async_trait::async_trait]
    impl SecretSource for Wrong {
        async fn secret(&self, _: &SecretRequest) -> Result<RootSecret, RootError> {
            Ok(RootSecret::new(b"another".to_vec()))
        }
    }
    let w = World::new().await;
    let files = || {
        let dir = std::fs::read_dir(w.pib.join(ndn_cert::CONTEXTS_DIR)).unwrap();
        let mut names: Vec<_> = dir.map(|e| e.unwrap().file_name()).collect();
        names.sort();
        names
    };
    let before = files();
    let key = n(PHONE);
    for given in [vec![], vec![things(PHONE, 0..2)]] {
        let planned = revoke::plan(&w.pib, None, &key, None, None).unwrap();
        let none = end_keys::Ending::none();
        let says = Says::these(given);
        let refused = revoke::revoke(planned, &key, none, &w.pib, &says, &Wrong).await;
        assert!(refused.is_err());
        assert_eq!(files(), before);
    }
    w.revoke(PHONE, &Says::these(vec![things(PHONE, 0..2)]))
        .await;
    assert!(w.counts(&thing(PHONE, 1)).await);
}

/// M5, M9: more is added later, for a version of its own; the tree doesn't
/// grow with what fills it up. Nothing to add signs nothing.
#[tokio::test]
async fn more_can_be_added_later() {
    let w = World::new().await;
    w.revoke(PHONE, &Says::these(vec![things(PHONE, 0..100)]))
        .await;
    for step in 1..=3 {
        let stood = w
            .add(vec![things(PHONE, 0..100 + 10 * step)])
            .await
            .unwrap();
        assert_eq!(stood.added[0].added, 10, "those listed already don't count");
        let (_, keys) = w.list();
        assert_eq!(keys[0].count, 240, "what filled it up went");
        assert_eq!(keys[0].lost_at, 5);
    }
    assert!(w.counts(&thing(PHONE, 0)).await && w.counts(&thing(PHONE, 129)).await);
    let before = w.held().version();
    for given in [vec![], vec![things(PHONE, 0..130)]] {
        let e = w.add(given).await.unwrap_err();
        assert!(e.is(code::NOTHING_TO_SIGN), "{:?}", e.refusal);
    }
    assert_eq!(w.held().version(), before);
}

/// A list whose index no device has any more is given up at the person's word
/// alone: the last one before it is taken in its place, and later versions
/// don't look for it again. One that can be read is never given up.
#[tokio::test]
async fn a_list_nobody_has_can_be_given_up() {
    let w = World::new().await;
    w.revoke(PHONE, &Says::these(vec![things(PHONE, 0..1)]))
        .await;
    w.add(vec![things(PHONE, 0..2)]).await.unwrap();
    let lost = w.held().stood_before().cloned().unwrap();
    let e = w.add_without(vec![], Some(&lost)).await.unwrap_err();
    assert!(e.is(code::NOTHING_TO_SIGN), "it can be read");

    w.lose_index(&lost);
    let more = || vec![things(PHONE, 2..4)];
    assert!(w.add(more()).await.is_err());
    let another = n("/another/list");
    assert!(w.add_without(more(), Some(&another)).await.is_err());
    w.add_without(more(), Some(&lost)).await.unwrap();
    let counts = async |i| w.counts(&thing(PHONE, i)).await;
    assert!(counts(0).await && counts(2).await && counts(3).await);
    assert!(!counts(1).await, "it was in the one given up alone");
    w.add(vec![things(PHONE, 4..5)]).await.unwrap();

    // Those before it that nobody has either go with it; what fails for
    // another reason gives nothing up.
    let w = World::new().await;
    let mut lists = Vec::new();
    w.revoke(PHONE, &Says::these(vec![things(PHONE, 0..1)]))
        .await;
    for upto in [2, 3] {
        w.add(vec![things(PHONE, 0..upto)]).await.unwrap();
        lists.push(w.held().stood_before().cloned().unwrap());
    }
    let (path, wire) = w.lose_index(&lists[1]);
    std::fs::write(&path, wire).unwrap();
    let fill = w.pib.join(ndn_cert::CONTEXTS_DIR).join("stood-before.fill");
    let kept = std::fs::read(&fill).unwrap();
    std::fs::remove_file(&fill).unwrap();
    std::fs::create_dir(&fill).unwrap();
    let e = w.add_without(vec![], Some(&lists[1])).await.unwrap_err();
    assert!(e.is(code::NOTHING_TO_SIGN), "{:?}", e.refusal);
    assert_eq!(w.held().stood_before(), Some(&lists[1]), "it stays");
    std::fs::remove_dir(&fill).unwrap();
    std::fs::write(&fill, kept).unwrap();
    for list in &lists {
        w.lose_index(list);
    }
    let last = lists.last();
    w.add_without(vec![], last).await.unwrap();
    assert!(w.counts(&thing(PHONE, 0)).await && !w.counts(&thing(PHONE, 1)).await);

    // One that only a note names, with nothing to add: no version for it.
    let w = World::new().await;
    w.revoke(PHONE, &Says::these(vec![things(PHONE, 0..1)]))
        .await;
    let noted = w.held().stood_before().cloned().unwrap();
    w.lose_index(&noted);
    without_list(&w).await;
    ndn_cert::persist_unfinished_list(&w.pib, &n("/home/bob"), &noted).unwrap();
    let before = w.held().version();
    w.add_without(vec![], Some(&noted)).await.unwrap();
    assert_eq!(w.held().version(), before);
    let ns = n("/home/bob");
    assert_eq!(ndn_cert::read_unfinished_list(&w.pib, &ns), None);
    assert_eq!(ndn_cert::read_lists_given_up(&w.pib, &ns), [noted]);

    // With none before it, the version names none, and so does the next.
    let w = World::new().await;
    w.revoke(PHONE, &Says::these(vec![things(PHONE, 0..1)]))
        .await;
    let lost = w.held().stood_before().cloned().unwrap();
    std::fs::remove_dir_all(
        (ndn_cert::read_cut_manifest_packets(&w.pib, &n("/home/bob")).unwrap())[0]
            .0
            .parent()
            .unwrap(),
    )
    .unwrap();
    w.add_without(vec![], Some(&lost)).await.unwrap();
    assert_eq!(w.held().stood_before(), None);
    let stood = w.revoke(TABLET, &Says::default()).await;
    assert_eq!((stood.failed, w.held().stood_before()), (None, None));
}

/// A key the version doesn't end by that very public key is left out, and
/// the caller hears it; the removal goes on.
#[tokio::test]
async fn what_can_not_count_is_left_out_and_said() {
    let w = World::new().await;
    let mut other = things(PHONE, 0..1);
    other.public_key = public(TABLET);
    let says = Says::these(vec![things(PHONE, 0..1), other, things(TABLET, 0..1)]);
    let stood = w.revoke(PHONE, &says).await;
    assert_eq!(stood.added.len(), 1);
    let left: Vec<&Name> = stood.left_out.iter().map(|(k, _)| k).collect();
    assert_eq!(left, [&n(PHONE), &n(TABLET)]);
    assert!(stood.left_out[0].1.contains("another public key"));
    assert!(stood.left_out[1].1.contains("isn't revoked"));

    let fails = Says {
        fails: true,
        ..Says::default()
    };
    let stood = w.revoke(TABLET, &fails).await;
    assert!(stood.failed.unwrap().contains("the record is gone"));
    assert!(w.held().is_revoked(&n(TABLET)), "never held up");
    assert!(w.counts(&thing(PHONE, 0)).await, "the list there is stands");
}

/// `held` made anew by software that knows no list: the field is gone.
async fn without_list(w: &World) {
    let held = w.held();
    let next = SignedTrustContext::decode_content(&held.encode_content(), held.version() + 1);
    let next = next.unwrap().with_stood_before(None).unwrap();
    let pib = ndn_security::FilePib::open(&w.pib, None).unwrap();
    let root = ndn_cert::root_device(&pib, None, "a test").unwrap();
    let secret = RootSecret::new(b"passphrase".to_vec());
    let root = root.store.signer(Some(&secret)).await.unwrap();
    let data = next.sign_into_data_async(root.as_ref()).await.unwrap();
    ndn_cert::persist_context(&w.pib, &next, &data).unwrap();
}

/// M6, sb11: a version without the list is followed by one that names it
/// again. M7: a recovery from a compromised root carries on only what was
/// kept here before the root was lost.
#[tokio::test]
async fn what_the_next_version_starts_from() {
    let w = World::new().await;
    w.revoke(PHONE, &Says::these(vec![things(PHONE, 0..1)]))
        .await;
    let first = w.held().stood_before().cloned().unwrap();
    // A thief with the root adds to it.
    w.add(vec![things(PHONE, 0..2)]).await.unwrap();
    let second = w.held().stood_before().cloned().unwrap();
    let kept_at = |version: u64, ms: u64| {
        let path = ndn_cert::context_version_path(&w.pib, &n("/home/bob"), version);
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_millis(ms))
            .unwrap();
    };
    kept_at(1, 1_000);
    kept_at(2, 2_000);
    kept_at(3, 4_000);
    let next = |lost_at: Option<u64>, given: Vec<Listing>| {
        let (held, pib) = (w.held(), w.pib.clone());
        async move {
            let says = Says::these(given);
            let version = held.version() + 1;
            let made = stood::prepare(&says, &pib, &held, version, &[], &mut [], lost_at).await;
            made.keep(&pib, held.namespace()).1
        }
    };
    assert_eq!(next(None, vec![]).await.list, None, "carried as it is");
    assert_eq!(next(Some(3_000), vec![]).await.list, Some(first));
    assert_eq!(next(Some(1_500), vec![]).await.list, None);
    let own = next(Some(1_500), vec![things(PHONE, 5..6)]).await;
    let (lists, keys) = read_list(&w.pib, &own.list.unwrap());
    let digests = lists.digests(&keys[0]).unwrap();
    assert!(digests.contains(&thing(PHONE, 5).implicit_digest()));
    for i in 0..2 {
        assert!(!digests.contains(&thing(PHONE, i).implicit_digest()));
    }

    without_list(&w).await;
    assert_eq!(w.held().stood_before(), None);
    assert!(!w.counts(&thing(PHONE, 0)).await);
    assert_eq!(next(None, vec![]).await.list, Some(second.clone()));
    // Whatever the next version is for.
    w.revoke(TABLET, &Says::default()).await;
    assert_eq!(w.held().stood_before(), Some(&second));
    assert!(w.counts(&thing(PHONE, 0)).await);
}

/// Versions of `/home/bob` made by hand, as the device stores them: each with
/// its root, the keys it ends, its list, and when it was stored.
struct Made {
    dir: tempfile::TempDir,
}

impl Made {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn pib(&self) -> &Path {
        self.dir.path()
    }

    /// A list of `given`, stored.
    fn list(&self, version: u64, given: Vec<Listing>) -> Name {
        let fill = ndn_security::stood::Fill::new([1; 32]);
        let list = ndn_security::stood::build(&n("/home/bob"), version, given, vec![], &fill);
        let list = list.unwrap();
        for wire in &list.packets {
            ndn_cert::persist_cut_manifest_packet(self.pib(), &n("/home/bob"), wire).unwrap();
        }
        list.root
    }

    fn version(
        &self,
        version: u64,
        root: &str,
        ends: &[&str],
        list: Option<&Name>,
        stored_ms: u64,
    ) -> SignedTrustContext {
        let root = signer(root);
        let mgr = ndn_security::SecurityManager::new();
        mgr.register_signer(
            root.key_name().clone(),
            Arc::new(signer(&root.key_name().to_string())),
        );
        let anchor = futures::executor::block_on(mgr.issue_self_signed_async(
            root.key_name(),
            Bytes::copy_from_slice(&root.public_key_bytes()),
            u64::MAX,
        ));
        let mut ctx = SignedTrustContext::hierarchical(n("/home/bob")).with_version(version);
        for key in ends {
            let mut cut = ndn_security::RevocationCut::new(n(key));
            cut.set_key_digest(public_key_digest(&public(key)));
            ctx = ctx.with_revocation(n(key)).with_revocation_cut(cut);
        }
        let ctx = ctx.with_stood_before(list.cloned()).unwrap();
        assert!(ctx.add_anchor(anchor.unwrap()));
        let data = ctx.sign_into_data(&root).unwrap();
        ndn_cert::persist_context(self.pib(), &ctx, &data).unwrap();
        let path = ndn_cert::context_version_path(self.pib(), ctx.namespace(), version);
        let file = std::fs::File::options().write(true).open(path).unwrap();
        file.set_modified(UNIX_EPOCH + Duration::from_millis(stored_ms))
            .unwrap();
        ctx
    }

    async fn next(
        &self,
        held: &SignedTrustContext,
        revoking: &[Name],
        lost_at: Option<u64>,
    ) -> (StoodList, Stood) {
        let mut cuts: Vec<_> = (revoking.iter())
            .map(|key| {
                let mut cut = ndn_security::RevocationCut::new(key.clone());
                cut.set_key_digest(public_key_digest(&public(&key.to_string())));
                cut.set_lost_at(5);
                cut
            })
            .collect();
        let version = held.version() + 1;
        let says = Says::default();
        stood::prepare(
            &says,
            self.pib(),
            held,
            version,
            revoking,
            &mut cuts,
            lost_at,
        )
        .await
        .keep(self.pib(), held.namespace())
    }
}

const OLD_ROOT: &str = "/home/bob/KEY/old";
const NEW_ROOT: &str = "/home/bob/KEY/new";

/// A list one recovery dropped isn't brought back by the next: it starts from
/// the newest version stored before the root was lost, list or not.
#[tokio::test]
async fn a_dropped_list_does_not_come_back_with_the_next_recovery() {
    let made = Made::new();
    let thiefs = made.list(5, vec![things(PHONE, 0..3)]);
    made.version(5, OLD_ROOT, &[PHONE], Some(&thiefs), 5_000);
    let held = made.version(6, NEW_ROOT, &[PHONE], None, 6_000);
    let (list, stood) = made.next(&held, &[], Some(9_000)).await;
    assert_eq!((list, stood.list), (StoodList::Carried, None));
    // Nor by an ordinary version after the recovery.
    assert_eq!(made.next(&held, &[], None).await.0, StoodList::Carried);
    // One of the same root is, and the result says where it is from.
    let own = made.list(7, vec![things(PHONE, 0..1)]);
    made.version(7, NEW_ROOT, &[PHONE], Some(&own), 7_000);
    let held = made.version(8, NEW_ROOT, &[PHONE], None, 8_000);
    let (list, stood) = made.next(&held, &[], Some(9_000)).await;
    assert_eq!(list, StoodList::Named(own));
    let from = stood.carried_from.unwrap();
    assert_eq!((from.version, from.stored_ms), (7, Some(7_000)));
}

/// A list that names a key its own version doesn't end is no honest one: the
/// key's part isn't carried on when a later version ends the key.
#[tokio::test]
async fn a_living_key_listed_beforehand_is_not_carried_on() {
    for lost_at in [None, Some(9_000)] {
        let made = Made::new();
        let list = made.list(5, vec![things(PHONE, 0..1), things(TABLET, 0..3)]);
        let held = made.version(5, OLD_ROOT, &[PHONE], Some(&list), 5_000);
        let (next, _) = made.next(&held, &[n(TABLET)], lost_at).await;
        let StoodList::Named(next) = next else {
            panic!("{next:?}");
        };
        let (_, keys) = read_list(made.pib(), &next);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key, n(PHONE));

        let made = Made::new();
        let list = made.list(5, vec![things(TABLET, 0..3)]);
        let held = made.version(5, OLD_ROOT, &[], Some(&list), 5_000);
        let (next, _) = made.next(&held, &[n(TABLET)], lost_at).await;
        assert_eq!(next, StoodList::Gone);
    }
}

/// The packets of `/home/bob` stored in `made`.
fn packets(made: &Made) -> Vec<(PathBuf, Bytes)> {
    let stored = ndn_cert::read_cut_manifest_packets(made.pib(), &n("/home/bob")).unwrap();
    stored
        .into_iter()
        .map(|(p, wire)| (p, wire.unwrap()))
        .collect()
}

/// The file of the index `list` names.
fn index_of(made: &Made, list: &Name) -> (PathBuf, Bytes) {
    let digest = |wire: &Bytes| Data::decode(wire.clone()).unwrap().implicit_digest();
    let end = |wire: &Bytes| n("/x").append_implicit_digest(digest(wire));
    let last = list.components().last();
    let mut all = packets(made).into_iter();
    all.find(|(_, w)| end(w).components().last() == last)
        .unwrap()
}

/// A recovery that can't read the list it was to carry on leaves word of it
/// once it is signed: the next version, under the new root, takes it up when
/// it is here. A missing part of a tree holds nothing up: the key is carried
/// as it is.
#[tokio::test]
async fn a_list_that_is_not_whole_is_taken_up_by_the_next_version() {
    let made = Made::new();
    let ns = n("/home/bob");
    let list = made.list(5, vec![things(PHONE, 0..300)]);
    let held = made.version(5, OLD_ROOT, &[PHONE], Some(&list), 5_000);
    let all = packets(&made);
    let index = index_of(&made, &list).0;
    let part = &all.iter().find(|(path, _)| *path != index).unwrap().0;

    std::fs::remove_file(part).unwrap();
    let (next, _) = made.next(&held, &[], Some(9_000)).await;
    assert_eq!(next, StoodList::Named(list.clone()));

    std::fs::remove_file(&index).unwrap();
    let (next, stood) = made.next(&held, &[], Some(9_000)).await;
    assert_eq!(next, StoodList::Carried);
    assert!(
        stood
            .failed
            .as_ref()
            .unwrap()
            .contains("isn't on this device")
    );
    let store = crate::PibContextStore::new(made.pib());
    let noted = || crate::ContextStore::unfinished_list(&store, &ns);
    assert_eq!(noted(), None, "nothing is signed yet");
    stood::note_unread(made.pib(), &ns, &stood);
    assert_eq!(noted(), Some(list.clone()));

    let held = made.version(6, NEW_ROOT, &[PHONE], None, 9_500);
    assert!(made.next(&held, &[], None).await.1.failed.is_some());
    for (_, wire) in &all {
        ndn_cert::persist_cut_manifest_packet(made.pib(), &ns, wire).unwrap();
    }
    assert_eq!(made.next(&held, &[], None).await.0, StoodList::Named(list));

    // Done again with an earlier time, the recovery carries nothing on.
    let (_, stood) = made.next(&held, &[], Some(1_000)).await;
    stood::note_unread(made.pib(), &ns, &stood);
    assert_eq!(noted(), None);
    assert_eq!(made.next(&held, &[], None).await.0, StoodList::Carried);
}

/// A removal that couldn't read the list names it on. The entry of a key that
/// only the removal ended is no more honest for that.
#[tokio::test]
async fn an_entry_is_judged_by_the_first_version_that_names_its_list() {
    let made = Made::new();
    let list = made.list(5, vec![things(PHONE, 0..1), things(TABLET, 0..3)]);
    let held = made.version(5, OLD_ROOT, &[PHONE], Some(&list), 5_000);
    let (index, wire) = index_of(&made, &list);
    std::fs::remove_file(&index).unwrap();
    let (next, stood) = made.next(&held, &[n(TABLET)], None).await;
    assert_eq!(
        (next, stood.unread),
        (StoodList::Carried, Some(list.clone()))
    );
    let held = made.version(6, OLD_ROOT, &[PHONE, TABLET], Some(&list), 6_000);
    std::fs::write(&index, &wire).unwrap();
    let (next, _) = made.next(&held, &[], None).await;
    let StoodList::Named(next) = next else {
        panic!("{next:?}");
    };
    let (_, keys) = read_list(made.pib(), &next);
    let keys: Vec<_> = keys.into_iter().map(|k| k.key).collect();
    assert_eq!(keys, [n(PHONE)]);
}

/// The newest version is stored apart too: without its own file its list is
/// the one to start from all the same.
#[tokio::test]
async fn the_held_version_counts_without_its_file() {
    let made = Made::new();
    let first = made.list(5, vec![things(PHONE, 0..1)]);
    made.version(5, OLD_ROOT, &[PHONE], Some(&first), 5_000);
    let longer = made.list(6, vec![things(PHONE, 0..3)]);
    let held = made.version(6, OLD_ROOT, &[PHONE], Some(&longer), 6_000);
    let path = ndn_cert::context_version_path(made.pib(), held.namespace(), 6);
    std::fs::remove_file(path).unwrap();
    let (list, stood) = made.next(&held, &[], None).await;
    assert_eq!((list, stood.failed), (StoodList::Carried, None));
    assert_eq!(stood.carried_from.unwrap().version, 6);
}

/// What is kept for the next version is never what it is about to name: its
/// parts stay, though only the held version names them and they are old.
#[tokio::test]
async fn what_is_carried_on_is_no_leftover() {
    let made = Made::new();
    let list = made.list(5, vec![things(PHONE, 0..300)]);
    let held = made.version(5, OLD_ROOT, &[PHONE, TABLET], Some(&list), 5_000);
    let path = ndn_cert::context_version_path(made.pib(), held.namespace(), 5);
    std::fs::remove_file(path).unwrap();
    for (path, _) in packets(&made) {
        let file = std::fs::File::options().write(true).open(path).unwrap();
        let old = SystemTime::now() - Duration::from_secs(48 * 60 * 60);
        file.set_modified(old).unwrap();
    }
    let says = Says::these(vec![things(TABLET, 0..1)]);
    let next = stood::prepare(&says, made.pib(), &held, 6, &[], &mut [], None).await;
    let (next, _) = next.keep(made.pib(), held.namespace());
    let StoodList::Named(next) = next else {
        panic!("{next:?}");
    };
    // Whole, or this panics.
    let (_, keys) = read_list(made.pib(), &next);
    assert_eq!(keys.len(), 2);
}

/// Of two operations at once each made a secret of its own: the one kept
/// first stays, and what the other filled up isn't named.
#[tokio::test]
async fn a_secret_that_is_there_is_never_replaced() {
    let made = Made::new();
    let held = made.version(5, OLD_ROOT, &[PHONE], None, 5_000);
    let make = async || {
        let says = Says::these(vec![things(PHONE, 0..1)]);
        stood::prepare(&says, made.pib(), &held, 6, &[], &mut [], None).await
    };
    let (one, other) = (make().await, make().await);
    let (list, _) = one.keep(made.pib(), held.namespace());
    assert!(matches!(list, StoodList::Named(_)));
    let fill = made.pib().join(ndn_cert::CONTEXTS_DIR);
    let fill = fill.join("stood-before.fill");
    let secret = std::fs::read(&fill).unwrap();
    let (list, stood) = other.keep(made.pib(), held.namespace());
    assert_eq!(list, StoodList::Carried);
    assert!(stood.failed.unwrap().contains("try again"));
    assert_eq!(std::fs::read(&fill).unwrap(), secret);
    // Tried again it goes by the one there.
    let (list, _) = make().await.keep(made.pib(), held.namespace());
    assert!(matches!(list, StoodList::Named(_)));
}

/// Packets of an operation that was given up go with a later one, but not
/// those of one that may still wait for the root's secret, nor those a stored
/// version leads to.
#[tokio::test]
async fn packets_no_version_names_are_removed_after_a_day() {
    let made = Made::new();
    let list = made.list(5, vec![things(PHONE, 0..300)]);
    let held = made.version(5, OLD_ROOT, &[PHONE], Some(&list), 5_000);
    let named = packets(&made).len();
    made.list(6, vec![things(PHONE, 300..900)]);
    let all = packets(&made);
    assert!(all.len() > named);
    made.next(&held, &[], None).await;
    assert_eq!(packets(&made).len(), all.len());
    for (path, _) in &all {
        let file = std::fs::File::options().write(true).open(path).unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(25 * 60 * 60);
        file.set_modified(old).unwrap();
    }
    made.next(&held, &[], None).await;
    assert_eq!(packets(&made).len(), named);
    take(made.pib(), &StoodLists::default(), &list);
}

/// M8: the total nearly full, then another removal: the earlier lists stand
/// whole, the new one is cut to what fits, its oldest first, and the number
/// is told.
#[tokio::test]
async fn a_full_list_takes_what_fits_and_says_the_rest() {
    let w = World::new().await;
    let keys: Vec<String> = (0..4)
        .map(|i| format!("/home/bob/member/d{i}/KEY/k"))
        .collect();
    let digest = |i: usize| {
        let mut d = [0; 32];
        d[..8].copy_from_slice(&(i as u64).to_be_bytes());
        d
    };
    let many = |key: &str| listing(key, (0..MAX_OF_KEY + 5).map(digest).collect());
    let mut told = Vec::new();
    let began = SystemTime::now();
    for key in &keys {
        let stood = w.revoke(key, &Says::these(vec![many(key)])).await;
        assert_eq!(stood.failed, None);
        let added = &stood.added[0];
        assert_eq!(added.added + added.too_many, MAX_OF_KEY + 5);
        told.push(added.added);
    }
    println!("made in {:?}", began.elapsed());
    assert_eq!(told[..3], [MAX_OF_KEY; 3]);
    assert!(told[3] > 0 && told[3] < MAX_OF_KEY, "{told:?}");
    let (lists, listed) = w.list();
    let total: u64 = listed.iter().map(|k| u64::from(k.count)).sum();
    assert!(total <= ndn_security::stood::MAX_DIGESTS, "{total}");
    for (key, added) in keys.iter().zip(&told).filter(|(_, added)| **added > 0) {
        let entry = listed.iter().find(|k| k.key == n(key)).unwrap();
        let mut digests = lists.digests(entry).unwrap();
        digests.sort_unstable();
        assert!(digests.binary_search(&digest(added - 1)).is_ok());
        assert!(digests.binary_search(&digest(*added)).is_err());
    }
}
