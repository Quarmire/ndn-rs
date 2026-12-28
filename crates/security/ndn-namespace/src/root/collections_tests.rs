//! What the program that keeps the person's collections hears of a root operation that revokes a
//! device key, in which order, and what of its answer is signed.

use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::report::code;
use ndn_cert::{PolicyInput, RootSecret, read_stored_context};
use ndn_packet::{Name, NameComponent, tlv_type};
use ndn_security::{Certificate, KeyRole};
use parking_lot::Mutex;

use super::collections::{KeptOfKey, LostKey};
use super::device::{Reach, RunningDevice};
use super::init::{InitNamespace, InitRequest, RootStoreChoice};
use super::{RootError, SecretRequest, SecretSource, end_keys, init, revoke};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// What happened, in order.
type Seen = Arc<Mutex<Vec<String>>>;

/// The full name of a version of the reader list of a collection of `/home/bob`'s.
fn list_version(nth: u8) -> Name {
    let keyword = NameComponent::keyword(Bytes::from_static(b"acl"));
    let digest = |typ, x: u8| NameComponent::new(typ, Bytes::from(vec![x; 32]));
    (n("/home/bob").append_component(keyword).append([7; 16]))
        .append_component(digest(tlv_type::VERSION_DIGEST, nth))
        .append_component(digest(tlv_type::IMPLICIT_SHA256, nth))
}

type Answer = Box<dyn Fn(&[LostKey]) -> Result<Vec<KeptOfKey>, RootError> + Send + Sync>;

/// A device whose collections answer as scripted; nothing takes versions, so they are kept.
struct Keeps {
    seen: Seen,
    answer: Answer,
    told: Mutex<Vec<(Vec<LostKey>, Option<Certificate>)>>,
}

impl Keeps {
    fn new(
        seen: &Seen,
        answer: impl Fn(&[LostKey]) -> Result<Vec<KeptOfKey>, RootError> + Send + Sync + 'static,
    ) -> Keeps {
        Keeps {
            seen: Arc::clone(seen),
            answer: Box::new(answer),
            told: Mutex::default(),
        }
    }
}

#[async_trait::async_trait]
impl RunningDevice for Keeps {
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
        lost: &[LostKey],
        new_enc: Option<&Certificate>,
    ) -> Result<Vec<KeptOfKey>, RootError> {
        self.seen.lock().push("collections".into());
        self.told.lock().push((lost.to_vec(), new_enc.cloned()));
        (self.answer)(lost)
    }
    fn collections_done(&self, signed: bool) {
        self.seen.lock().push(format!("done {signed}"));
    }
}

/// The root's passphrase, or why it isn't given.
struct Asks {
    seen: Seen,
    gives: Gives,
}

enum Gives {
    It,
    Refuses,
    Never,
}

#[async_trait::async_trait]
impl SecretSource for Asks {
    async fn secret(&self, _: &SecretRequest) -> Result<RootSecret, RootError> {
        self.seen.lock().push("secret".into());
        match self.gives {
            Gives::It => Ok(RootSecret::new(b"passphrase".to_vec())),
            Gives::Refuses => Err(RootError::new(code::SECRET_UNAVAILABLE, "not given")),
            Gives::Never => std::future::pending().await,
        }
    }
}

struct World {
    _dir: tempfile::TempDir,
    pib: PathBuf,
    seen: Seen,
}

impl World {
    /// The root device of `/home/bob`, whose root is sealed with a passphrase.
    async fn new() -> World {
        let dir = tempfile::tempdir().unwrap();
        let w = World {
            pib: dir.path().to_path_buf(),
            _dir: dir,
            seen: Seen::default(),
        };
        let request = InitRequest {
            pib_dir: w.pib.clone(),
            namespace: InitNamespace::Named(n("/home/bob")),
            device: "desk".into(),
            force: false,
            stated: PolicyInput::default(),
            root: RootStoreChoice::SealedFile,
            keeper: None,
            key_store: Some(ndn_security::KeyStore::File),
        };
        init::init(request, &w.asks(Gives::It)).await.unwrap();
        w.seen.lock().clear();
        w
    }

    fn asks(&self, gives: Gives) -> Asks {
        Asks {
            seen: Arc::clone(&self.seen),
            gives,
        }
    }

    fn held(&self) -> ndn_security::SignedTrustContext {
        let held = read_stored_context(&self.pib, &n("/home/bob")).unwrap();
        held.unwrap().0
    }

    async fn revoke(
        &self,
        key: &Name,
        device: &Keeps,
        gives: Gives,
    ) -> Result<revoke::Revoked, RootError> {
        let planned = revoke::plan(&self.pib, None, key, None, None).unwrap();
        let none = end_keys::Ending::none();
        let asks = self.asks(gives);
        revoke::revoke(planned, key, none, &self.pib, device, &asks).await
    }

    fn seen(&self) -> Vec<String> {
        std::mem::take(&mut *self.seen.lock())
    }
}

fn phone() -> Name {
    n("/home/bob/member/phone/KEY/p")
}

/// hk1: the collections are told between the new encryption key and the root's secret: which key
/// is lost, since when, and the certificate of the key the version lists instead. What they keep
/// is in the key's cut. A version that revokes no device key tells them nothing.
#[tokio::test]
async fn hk1_the_collections_make_ready_before_the_root_signs() {
    let w = World::new().await;
    let keeps = Keeps::new(&w.seen, |lost| {
        Ok(vec![KeptOfKey {
            key: lost[0].key.clone(),
            digest: [3; 32],
            exact: vec![list_version(1), list_version(2)],
        }])
    });
    w.revoke(&phone(), &keeps, Gives::It).await.unwrap();
    assert_eq!(w.seen(), ["collections", "secret", "done true"]);

    let held = w.held();
    let cut = held.revocation_cut(&phone()).unwrap();
    let (lost, cert) = keeps.told.lock()[0].clone();
    let told = LostKey {
        key: phone(),
        digest: None,
        lost_at: cut.lost_at().unwrap(),
    };
    assert_eq!(lost, [told]);
    let listed = held.keys_with_role(KeyRole::PERSON_ENCRYPTION).next();
    assert_eq!(cert.map(|c| c.key_name()).as_ref(), listed);
    assert_eq!(cut.exact(), [list_version(1), list_version(2)]);
    assert_eq!(cut.key_digest(), Some(&[3; 32]));

    let service = n("/home/bob/service/KEY/s");
    w.revoke(&service, &keeps, Gives::It).await.unwrap();
    assert_eq!(w.seen(), ["secret"]);
}

/// hk2: a refusal of theirs, or an answer that can't be signed, signs nothing and asks for no
/// secret; they hear that nothing was signed, once.
#[tokio::test]
async fn hk2_a_refusal_signs_nothing() {
    let w = World::new().await;
    let refuses = Keeps::new(&w.seen, |_| {
        Err(RootError::new(code::DEVICE_FAILED, "the person said no"))
    });
    let e = w.revoke(&phone(), &refuses, Gives::It).await.unwrap_err();
    assert!(e.is(code::DEVICE_FAILED), "{:?}", e.refusal);
    assert_eq!(w.seen(), ["collections", "done false"]);

    let elsewhere = |key: Name, name: Name| {
        move |_: &[LostKey]| {
            Ok(vec![KeptOfKey {
                key: key.clone(),
                digest: [3; 32],
                exact: vec![name.clone()],
            }])
        }
    };
    let tablet = n("/home/bob/member/tablet/KEY/t");
    let data = n("/home/bob/32=obj/x/y").append_implicit_digest([1; 32]);
    let bare = list_version(1).append("more");
    for (key, name) in [(tablet, list_version(1)), (phone(), data), (phone(), bare)] {
        let odd = Keeps::new(&w.seen, elsewhere(key, name));
        let e = w.revoke(&phone(), &odd, Gives::It).await.unwrap_err();
        assert!(e.is(code::CUT_REFUSED), "{:?}", e.refusal);
        assert_eq!(w.seen(), ["collections", "done false"]);
    }
    assert_eq!(w.held().version(), 1);
}

/// hk3: no secret, or the operation given up while it is asked for: nothing is signed, and they
/// hear it.
#[tokio::test]
async fn hk3_a_cancelled_operation_tells_them() {
    let w = World::new().await;
    let keeps = Keeps::new(&w.seen, |_| Ok(Vec::new()));
    let e = w.revoke(&phone(), &keeps, Gives::Refuses).await;
    assert!(e.unwrap_err().is(code::SECRET_UNAVAILABLE));
    assert_eq!(w.seen(), ["collections", "secret", "done false"]);

    let phone = phone();
    let stuck = w.revoke(&phone, &keeps, Gives::Never);
    let given_up = tokio::time::timeout(std::time::Duration::from_secs(2), stuck).await;
    assert!(given_up.is_err());
    assert_eq!(w.seen(), ["collections", "secret", "done false"]);
    assert_eq!(w.held().version(), 1);
}
