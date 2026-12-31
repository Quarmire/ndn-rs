//! OK7e: after a recovery a device asks to be certified again with the key it has, and the
//! person types the digits it shows on the computer recovered on.

use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use ndn_cert::asked_again::{self, AskedAgain, MAX_ASKED, OPEN_SECS, SeenHere};
use ndn_cert::ca::{CaConfig, CaState};
use ndn_cert::challenge::token::TokenStore;
use ndn_cert::{
    ApprovalEnrollError, ApprovalPolicy, ApprovalPoll, ApprovalStore, CaExchange, CertError,
    DeviceApprovalChallenge, FileCaStore, HierarchicalPolicy, KeysToEnd, LostKeys, NewRootStore,
    PendingRequest, PersistedNamespace, RecoverySeed, RolePolicy, RootStore,
};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Interest, Name};
use ndn_security::{
    Certificate, Ed25519Signer, FilePib, KeyStore, Keyring, SecurityManager, Signer,
};

fn n(name: &str) -> Name {
    name.parse().unwrap()
}

fn ns() -> Name {
    n("/home/bob")
}

/// The lost computer, version 2 that lists a kit, and what the recovery from it made.
struct Scene {
    old: PersistedNamespace,
    old_pib: FilePib,
    pib: FilePib,
    mgr: Arc<SecurityManager>,
    ca_key: Name,
    ca: Wire,
    again: Arc<AskedAgain>,
    /// What a device holds that has the recovery's version.
    keyring: Arc<Keyring>,
    _dirs: [tempfile::TempDir; 2],
}

/// The CA, whose answers `signs` signs.
#[derive(Clone)]
struct Wire {
    ca: Arc<CaState>,
    signs: (Arc<dyn Signer>, Name),
}

impl CaExchange for Wire {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let interest = Interest::decode(interest).unwrap();
        let name = interest.name.as_ref().clone();
        let comps = name.components();
        let at = |v: &[u8]| comps.iter().position(|c| c.value.as_ref() == v);
        let body = if at(b"NEW").is_some() {
            let params = interest.app_parameters().cloned().unwrap_or_default();
            self.ca.handle_new(&params).await?
        } else if let Some(i) = at(b"CHALLENGE") {
            let id = comps[i + 1].value.iter();
            let id: String = id.map(|b| format!("{b:02x}")).collect();
            self.ca.handle_challenge_interest(&id, &interest).await?
        } else {
            let found = (self.ca).cert_for_interest(&name, interest.selectors().can_be_prefix);
            let wire = found.ok_or_else(|| CertError::Transport(format!("no {name}")))?;
            return Ok(Data::decode(wire.into()).unwrap());
        };
        let (signer, by) = self.signs.clone();
        let wire = DataBuilder::new(name, &body).sign_sync(signer.sig_type(), Some(&by), |r| {
            signer.sign_sync(r).unwrap()
        });
        Ok(Data::decode(wire).unwrap())
    }
}

type Known = fn(Option<&Name>, u64) -> bool;

/// What the computer recovered on knows, and that its person marked `gone` as lost.
struct Seen(Known);

impl SeenHere for Seen {
    fn before(&self, key: &Name, _: &[u8; 32], lost_at: u64) -> bool {
        self.0(Some(key), lost_at)
    }
    fn any_before(&self, namespace: &Name, lost_at: u64) -> bool {
        *namespace == ns() && self.0(None, lost_at)
    }
    fn marked(&self, key: &Name, _: &[u8; 32]) -> bool {
        key.to_string().contains("/marked/")
    }
}

impl Scene {
    async fn new(known: Known) -> Self {
        Self::since(known, 0, Some(1_000)).await
    }

    /// The recovery was `ago` seconds ago.
    async fn since(known: Known, ago: u64, lost_at: Option<u64>) -> Self {
        let dirs = [(); 2].map(|()| tempfile::tempdir().unwrap());
        let [old_pib, pib] =
            [0, 1].map(|i| FilePib::create(dirs[i].path(), None, KeyStore::File).unwrap());
        let old =
            ndn_cert::init_namespace_in_pib(&old_pib, &ns(), "desk", false, &NewRootStore::File)
                .await
                .unwrap();
        let root = RootStore::open(&old_pib).unwrap().unwrap();
        let root = root.signer(None).await.unwrap();
        let seed = RecoverySeed::generate().unwrap();
        let kit = ndn_cert::recovery_anchor(Arc::new(seed.signer(&ns())))
            .await
            .unwrap();
        let v1 = &old.init.context_data;
        let v2 = ndn_cert::add_recovery_anchor(
            root.as_ref(),
            v1,
            &kit,
            None,
            &KeysToEnd::default(),
            None,
        )
        .await
        .unwrap();
        let signer = seed.signer(&ns());
        let recovered = ndn_cert::recover_namespace_in_pib(
            &pib,
            &v2.data,
            &signer,
            "laptop",
            &[],
            LostKeys::at(1_000),
            &NewRootStore::File,
            None,
            None,
        );
        let recovered = recovered.await.unwrap();
        for v in [&v2, &recovered.version.bump, &recovered.root_version] {
            ndn_cert::persist_context(pib.root(), &v.context, &v.data).unwrap();
        }
        let now = UNIX_EPOCH.elapsed().unwrap().as_secs();
        asked_again::open_after_recovery(pib.root(), &ns(), 2, lost_at, now - ago).unwrap();

        let store = Arc::new(FileCaStore::open(ndn_cert::ca_dir(pib.root(), &ns())).unwrap());
        let ttl = Duration::from_secs(7 * 86_400);
        let requests = ApprovalStore::with_store(ns(), Some(ns()), ttl, store.clone()).unwrap();
        let again = AskedAgain::load(pib.root(), &ns(), requests.clone(), Arc::new(Seen(known)));
        let again = Arc::new(again.unwrap());
        let policy = ApprovalPolicy::new_namespace();
        let challenge = DeviceApprovalChallenge::new(requests)
            .requiring_invite(ns(), policy.roles.clone(), TokenStore::new())
            .asked_again(Arc::clone(&again));
        let mgr = Arc::new(SecurityManager::new());
        let ca_key = recovered.ca_key.clone();
        mgr.register_signer(ca_key.clone(), pib.get_signer(&ca_key).unwrap());
        mgr.cert_cache().insert(recovered.ca_cert.clone());
        let days = Duration::from_secs(90 * 86_400);
        let mut config = CaConfig::new(
            ns(),
            "CA".into(),
            days,
            days,
            vec![Box::new(challenge)],
            Box::new(HierarchicalPolicy),
        )
        .with_signing_key(ca_key.clone());
        config.issuance = Box::new(RolePolicy::new(ns()).with_approval(policy));
        let ca = CaState::with_store(config, Arc::clone(&mgr), store).unwrap();
        let keyring = Arc::new(Keyring::new());
        let held = ndn_cert::open_signed_context(&recovered.root_version.data)
            .unwrap()
            .0;
        keyring.adopt(Arc::new(held)).unwrap();
        let signs = (
            pib.get_signer(&ca_key).unwrap(),
            (*recovered.ca_cert.name).clone(),
        );
        Self {
            old,
            old_pib,
            mgr,
            ca_key,
            ca: Wire {
                ca: Arc::new(ca),
                signs: (signs.0, signs.1),
            },
            again,
            keyring,
            pib,
            _dirs: dirs,
        }
    }

    /// `public_key` as `key`, certified by the lost computer's CA.
    async fn by_the_old_ca(&self, key: &Name, public_key: Bytes, valid_ms: u64) -> Data {
        let mgr = SecurityManager::new();
        let ca = &self.old.ca_key;
        mgr.register_signer(ca.clone(), self.old_pib.get_signer(ca).unwrap());
        let by = ndn_security::cert_name::NDNCERT_ISSUER;
        let cert = mgr.certify_as(key, public_key, ca, valid_ms, by, None);
        wire(&cert.await.unwrap())
    }

    async fn ask(
        &self,
        ca: &Wire,
        key: &Arc<dyn Signer>,
        former: &Data,
    ) -> Result<PendingRequest, ApprovalEnrollError> {
        let issuers = [wire(&self.old.ca_cert)];
        let key = Arc::clone(key);
        let (ns, mut ca) = (ns(), ca.clone());
        asked_again::ask_again(&mut ca, &self.keyring, &ns, &ns, key, former, &issuers).await
    }

    /// A device `at` with a key of its own and what the old CA gave it asks.
    async fn device(&self, at: &str, seed: u8) -> Result<PendingRequest, ApprovalEnrollError> {
        let key = key(at, seed);
        let former = self.by_the_old_ca(key.key_name(), key.public_key().unwrap(), 86_400_000);
        self.ask(&self.ca, &key, &former.await).await
    }

    async fn fetch(&self, key: &Arc<dyn Signer>, id: &str) -> ApprovalPoll {
        let key = Arc::clone(key);
        let (ns, mut ca) = (ns(), self.ca.clone());
        let id = Some(id);
        ndn_cert::poll_approval(&mut ca, &self.keyring, &ns, &ns, key, id, None, None, None)
            .await
            .unwrap()
    }
}

fn wire(cert: &Certificate) -> Data {
    Data::decode(ndn_cert::ca::serialize_cert(cert).into()).unwrap()
}

/// The key of the device `<role>/<name>/KEY/<id>`.
fn key(at: &str, seed: u8) -> Arc<dyn Signer> {
    let key = n(&format!("/home/bob/{at}"));
    Arc::new(Ed25519Signer::from_seed(&[seed; 32], key))
}

fn now_ms() -> u64 {
    UNIX_EPOCH.elapsed().unwrap().as_millis() as u64
}

fn nobody(_: Option<&Name>, _: u64) -> bool {
    false
}

const PHONE: &str = "member/phone/KEY/p";

/// The phone keeps its key: it shows digits, the list doesn't, and the digits typed let it in.
/// Its old certificate has lapsed (ok7-12). Asked before that, once more after its app was
/// killed, it still takes one place.
#[tokio::test]
async fn ok7_a_device_asks_with_the_key_it_has() {
    let scene = Scene::new(nobody).await;
    let phone = key(PHONE, 1);
    let public = phone.public_key().unwrap();
    let lapsed = scene
        .by_the_old_ca(phone.key_name(), public.clone(), 1)
        .await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    let first = scene.ask(&scene.ca, &phone, &lapsed).await.unwrap();
    let asked = scene.ask(&scene.ca, &phone, &lapsed).await.unwrap();
    assert_ne!(first.code, asked.code);
    let waiting = scene.again.waiting();
    assert_eq!(waiting.len(), 1);
    assert_eq!((&*waiting[0].device, waiting[0].known), ("phone", false));
    let shown = serde_json::to_string(&waiting).unwrap();
    assert!(!shown.contains(&asked.code), "{shown}");

    assert!(matches!(
        scene.fetch(&phone, &asked.request_id).await,
        ApprovalPoll::Pending(_)
    ));
    assert!(scene.again.accept(&first.code, "her").is_err());
    let record = scene
        .again
        .accept(&asked.code.replace(' ', ""), "her")
        .unwrap();
    assert_eq!(record.key_name, phone.key_name().to_string());
    let ApprovalPoll::Issued(issued) = scene.fetch(&phone, &asked.request_id).await else {
        panic!("certified");
    };
    assert_eq!(issued.cert.public_key, public);
    assert_eq!(
        issued.issuer.and_then(|i| ndn_cert::key_name_of(&i)),
        Some(scene.ca_key.clone())
    );
    assert!(scene.again.waiting().is_empty());

    // ok7-11: a second "Phone" beside the one that is in.
    assert!(scene.device("member/phone/KEY/q", 2).await.is_err());
    assert!(scene.again.waiting().is_empty());
}

/// ok7-8: an answer by the old CA's key shows no digits, nor one with another number than the CA
/// gave the hash of; and who asks learns the digits only from the answer that counts him.
#[tokio::test]
async fn ok7_only_the_new_cas_answer_shows_digits() {
    let scene = Scene::new(nobody).await;
    let phone = key(PHONE, 1);
    let public = phone.public_key().unwrap();
    let former = scene
        .by_the_old_ca(phone.key_name(), public.clone(), 86_400_000)
        .await;
    let old = scene.old_pib.get_signer(&scene.old.ca_key).unwrap();
    let between = Wire {
        signs: (old, (*scene.old.ca_cert.name).clone()),
        ..scene.ca.clone()
    };
    let said = scene.ask(&between, &phone, &former).await;
    assert!(
        matches!(said, Err(ApprovalEnrollError::UntrustedAnswer(_))),
        "{said:?}"
    );
    assert!(scene.again.waiting().is_empty());

    let code = |n, ca| asked_again::asked_again_code(&ns(), &public, &[n; 32], &[ca; 32]);
    assert_ne!(code(1, 1), code(2, 1));
    assert_ne!(code(1, 1), code(1, 2));
    // Whatever number he sends, NEW's answer alone tells nobody the digits: it has a hash alone.
    let mut heard = Heard {
        wire: scene.ca.clone(),
        swap: false,
        news: Vec::new(),
    };
    let issuers = [wire(&scene.old.ca_cert)];
    for swap in [false, true] {
        heard.swap = swap;
        let (of, key) = (ns(), Arc::clone(&phone));
        let ring = &scene.keyring;
        let asked =
            asked_again::ask_again(&mut heard, ring, &of, &of, key, &former, &issuers).await;
        assert_eq!(asked.is_ok(), !swap, "{asked:?}");
    }
    let hash = |new: &ndn_cert::tlv::NewResponseTlv| new.number_hash.unwrap();
    assert_ne!(
        hash(&heard.news[0]),
        hash(&heard.news[1]),
        "a new one each time"
    );
}

/// ok7-11: who may not ask, and that nothing of it is shown.
#[tokio::test]
async fn ok7_who_may_not_ask() {
    let scene = Scene::new(nobody).await;
    let day = 86_400_000;
    let theirs = |of: Arc<dyn Signer>| of.public_key().unwrap();
    // A guest, this computer's own name, a key of the lost one, and the CA's.
    for at in [
        "guest/friend/KEY/k",
        "member/Laptop/KEY/k",
        "admin/laptop/KEY/k",
        "CA/KEY/k",
        // A Hub, which the lost computer may have the login to.
        "node/hub/KEY/k",
        // Marked here as lost.
        "member/marked/KEY/k",
    ] {
        assert!(scene.device(at, 3).await.is_err(), "{at}");
    }
    let lost = scene.old_pib.get_signer(&scene.old.device_key).unwrap();
    let former = scene
        .by_the_old_ca(lost.key_name(), theirs(lost.clone()), day)
        .await;
    assert!(
        scene.ask(&scene.ca, &lost, &former).await.is_err(),
        "the lost computer"
    );
    let phone = key(PHONE, 1);
    // Another's certificate, one of another name, one that the new CA made.
    let other = scene
        .by_the_old_ca(phone.key_name(), theirs(key(PHONE, 2)), day)
        .await;
    assert!(scene.ask(&scene.ca, &phone, &other).await.is_err());
    let named = n("/home/bob/member/tablet/KEY/p");
    let named = scene
        .by_the_old_ca(&named, theirs(phone.clone()), day)
        .await;
    assert!(scene.ask(&scene.ca, &phone, &named).await.is_err());
    let public = theirs(phone.clone());
    let new = scene
        .mgr
        .certify(phone.key_name(), public.clone(), &scene.ca_key, day);
    assert!(
        scene
            .ask(&scene.ca, &phone, &wire(&new.await.unwrap()))
            .await
            .is_err()
    );
    // Revoked in a version after the recovery's.
    let root = RootStore::open(&scene.pib).unwrap().unwrap();
    let root = root.signer(None).await.unwrap();
    let held = ndn_cert::read_stored_context(scene.pib.root(), &ns())
        .unwrap()
        .unwrap();
    let gone = key("member/gone/KEY/g", 4);
    let gone = std::slice::from_ref(gone.key_name());
    let next = ndn_cert::bump_context_revoking(root.as_ref(), &held.1, gone, &[], None);
    let next = next.await.unwrap().unwrap();
    ndn_cert::persist_context(scene.pib.root(), &next.context, &next.data).unwrap();
    assert!(scene.device("member/gone/KEY/g", 4).await.is_err());
    // Only its certificate.
    let worn = key("member/worn/KEY/w", 5);
    let cert = scene.by_the_old_ca(worn.key_name(), theirs(worn.clone()), day);
    let cert = cert.await;
    let last = ndn_cert::open_signed_context(&next.data).unwrap().0;
    let last = last.with_version(next.context.version() + 1);
    let last = last.with_revocation(cert.name.as_ref().clone());
    let data = last.sign_into_data_async(root.as_ref()).await.unwrap();
    ndn_cert::persist_context(scene.pib.root(), &last, &data).unwrap();
    assert!(scene.ask(&scene.ca, &worn, &cert).await.is_err());
    assert!(scene.again.waiting().is_empty());

    let honest = scene.by_the_old_ca(phone.key_name(), public, day).await;
    scene.ask(&scene.ca, &phone, &honest).await.unwrap();
}

/// Hears what the CA answers to NEW, and may put another hash of its number there.
struct Heard {
    wire: Wire,
    swap: bool,
    news: Vec<ndn_cert::tlv::NewResponseTlv>,
}

impl CaExchange for Heard {
    async fn express(&mut self, interest: Bytes) -> Result<Data, CertError> {
        let answer = self.wire.express(interest).await?;
        let is_new = |c: &ndn_packet::NameComponent| c.value.as_ref() == b"NEW";
        if !answer.name.components().iter().any(is_new) {
            return Ok(answer);
        }
        let content = answer.content().unwrap().clone();
        let mut new = ndn_cert::tlv::NewResponseTlv::decode(content).unwrap();
        if self.swap {
            new.number_hash = Some([9; 32]);
        }
        let (signer, by) = self.wire.signs.clone();
        let name = answer.name.as_ref().clone();
        let signed =
            DataBuilder::new(name, &new.encode()).sign_sync(signer.sig_type(), Some(&by), |r| {
                signer.sign_sync(r).unwrap()
            });
        self.news.push(new);
        Ok(Data::decode(signed).unwrap())
    }
}

/// ok7-9, ok7-10: a thief with the old CA asks as often as he can. Half of the places stay for
/// the devices known here; after 64 no more are taken, and her phone, which waits, still gets in;
/// the person opens it again.
#[tokio::test]
async fn ok7_a_flood_ends_the_asking_and_drops_nobody() {
    fn phone_is_known(of: Option<&Name>, lost_at: u64) -> bool {
        lost_at == 1_000 && of.is_none_or(|key| *key == n(&format!("/home/bob/{PHONE}")))
    }
    let scene = Scene::new(phone_is_known).await;
    for i in 0..6 {
        let asked = scene.device(&format!("member/junk{i}/KEY/k"), 10 + i).await;
        assert_eq!(asked.is_ok(), i < 4, "{i}: {asked:?}");
    }
    let phone = scene.device(PHONE, 1).await.unwrap();
    assert_eq!(scene.again.waiting().len(), 5);
    assert!(
        scene
            .again
            .waiting()
            .iter()
            .any(|w| w.known && w.device == "phone")
    );
    assert!(scene.again.open_until().is_some());
    for _ in 7..MAX_ASKED {
        assert!(scene.device("member/junk0/KEY/k", 10).await.is_ok());
    }
    assert!(scene.again.open_until().is_none());
    assert!(scene.device("member/junk0/KEY/k", 10).await.is_err());
    assert!(scene.device(PHONE, 1).await.is_err());
    assert_eq!(scene.again.waiting().len(), 5);
    scene.again.accept(&phone.code, "her").unwrap();

    assert!(scene.again.open_again().unwrap());
    assert_eq!(scene.again.waiting().len(), 4);
    let tablet = scene.device("member/junk0/KEY/k", 10).await.unwrap();
    scene.again.close().unwrap();
    assert!(scene.again.waiting().is_empty());
    assert!(scene.again.accept(&tablet.code, "her").is_err());
    let scene = Scene::since(nobody, OPEN_SECS, None).await;
    assert!(scene.device(PHONE, 1).await.is_err(), "a day has passed");
    // Nobody said when it was lost: nobody is known from before that.
    let scene = Scene::since(|_, _| true, 0, None).await;
    scene.device(PHONE, 1).await.unwrap();
    assert!(!scene.again.waiting()[0].known);
}

/// The recovery was cut off once it was taken, and the person finishes it, now saying that the
/// computer was lost earlier. A device first verified in between, which a thief may have added, is
/// no known one then, whether it asked before or asks after; nor at the next start. A later time
/// changes nothing.
#[tokio::test]
async fn the_earlier_time_of_the_loss_stands() {
    fn since_500(_: Option<&Name>, lost_at: u64) -> bool {
        500 < lost_at
    }
    let known = |again: &AskedAgain| {
        let waiting = again.waiting();
        waiting.iter().map(|w| w.known).collect::<Vec<_>>()
    };
    for runs in [true, false] {
        let scene = Scene::new(since_500).await;
        scene.device(PHONE, 1).await.unwrap();
        assert_eq!(known(&scene.again), [true]);
        let requests = ApprovalStore::with_store(
            ns(),
            Some(ns()),
            Duration::from_secs(7 * 86_400),
            Arc::new(FileCaStore::open(ndn_cert::ca_dir(scene.pib.root(), &ns())).unwrap()),
        );
        let requests = requests.unwrap();
        let load = || {
            let seen = Arc::new(Seen(since_500));
            AskedAgain::load(scene.pib.root(), &ns(), requests.clone(), seen).unwrap()
        };
        let lost_by = |at| match runs {
            true => scene.again.lost_by(at),
            false => asked_again::lost_by(scene.pib.root(), &ns(), at),
        };
        assert!(lost_by(2_000).unwrap());
        assert_eq!(known(&load()), [true]);
        assert!(lost_by(400).unwrap() && lost_by(2_000).unwrap());
        assert_eq!(known(&load()), [false]);
        if runs {
            assert_eq!(known(&scene.again), [false]);
            scene.device("member/tablet/KEY/t", 2).await.unwrap();
            assert_eq!(known(&scene.again), [false, false]);
            // That wrote the window anew.
            assert_eq!(known(&load()), [false]);
        }
    }
    // Nothing was said at first, and "just now" long after: a key verified since the recovery isn't
    // from before the loss. An earlier time is taken as it is.
    fn since_a_minute_ago(_: Option<&Name>, lost_at: u64) -> bool {
        now_ms() - 60_000 < lost_at
    }
    for (known_by, at, is_known) in [
        (since_a_minute_ago as Known, now_ms(), false),
        (since_500, 900, true),
    ] {
        let scene = Scene::since(known_by, 3_600, None).await;
        assert!(scene.again.lost_by(at).unwrap());
        scene.device(PHONE, 1).await.unwrap();
        assert_eq!(known(&scene.again), [is_known]);
    }
    let nothing = tempfile::tempdir().unwrap();
    assert!(!asked_again::lost_by(nothing.path(), &ns(), 1).unwrap());
}
