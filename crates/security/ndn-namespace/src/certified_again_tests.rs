//! ok7-1 at the device that was certified again: it finds the certificate by its key's name.

use std::sync::Arc;

use ndn_face::local::InProcFace;
use ndn_packet::{Data, Interest, Name};
use ndn_security::{Certificate, Ed25519Signer, Keyring, SecurityManager};
use tokio_util::sync::CancellationToken;

use crate::ca_host::tests::pair_join::TestVault;
use crate::renewal::certified_again;
use crate::{KeyVault, Participant, ParticipantParts, PibContextStore};

fn n(name: &str) -> Name {
    name.parse().unwrap()
}

type Asked = Arc<parking_lot::Mutex<Vec<Name>>>;

/// A link to the namespace behind which somebody has `certs`; what it was asked.
fn link(engine: &ndn_engine::ForwarderEngine, cost: u32, certs: Vec<Certificate>) -> Asked {
    let id = engine.faces().alloc_id();
    let (face, far) = InProcFace::new(id, 64);
    engine.add_face(face, CancellationToken::new());
    engine.fib().add_nexthop(&n("/home/bob"), id, cost);
    let asked = Asked::default();
    let heard = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Some(wire) = far.recv().await {
            let name = Name::clone(&Interest::decode(wire).unwrap().name);
            heard.lock().push(name.clone());
            if let Some(cert) = certs.iter().find(|c| c.name.has_prefix(&name)) {
                let wire = ndn_cert::ca::serialize_cert(cert);
                far.send(wire.into()).await.unwrap();
            }
        }
    });
    asked
}

/// After a recovery ended its CA, the tablet asks each link, takes the one certificate of its own
/// key that chains to the version it holds, keeps it with the CA's, and asks no more. Not one for
/// another key under its name, and nothing before the recovery nor for a revoked key.
#[tokio::test]
async fn ok7_a_device_finds_the_certificate_a_recovery_made_for_it() {
    let ns = n("/home/bob");
    let mgr = SecurityManager::new();
    let bob = ndn_cert::init_namespace(&mgr, &ns).unwrap();
    let root = mgr.get_signer_sync(&bob.anchor_key).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let vault = TestVault {
        root: dir.path().to_path_buf(),
    };
    let key = n("/home/bob/member/tablet/KEY/t");
    let tablet = vault.generate(&key).unwrap();
    let (old, new) = (n("/home/bob/CA/KEY/old"), n("/home/bob/CA/KEY/new"));
    let mut of_ca = Vec::new();
    for (seed, ca) in [(1, &old), (2, &new)] {
        let signer = Ed25519Signer::from_seed(&[seed; 32], ca.clone());
        let public = signer.public_key_bytes().to_vec();
        mgr.register_signer(ca.clone(), Arc::new(signer));
        let cert = mgr.certify(ca, public.into(), &bob.anchor_key, 86_400_000);
        of_ca.push(cert.await.unwrap());
    }
    let certify = async |public: bytes::Bytes, ca: &Name| {
        let by = ndn_security::cert_name::NDNCERT_ISSUER;
        let cert = mgr.certify_as(&key, public, ca, 86_400_000, by, None);
        cert.await.unwrap()
    };
    let own = tablet.public_key().unwrap();
    let before = certify(own.clone(), &old).await;
    let again = certify(own, &new).await;
    let other = Ed25519Signer::from_seed(&[3; 32], key.clone()).public_key_bytes();
    let other = certify(other.to_vec().into(), &new).await;
    let wire = Data::decode(ndn_cert::ca::serialize_cert(&before).into()).unwrap();
    vault.store_certificate(&key, &wire).unwrap();

    let (engine, shutdown) = ndn_engine::EngineBuilder::new(Default::default())
        .security_profile(ndn_security::SecurityProfile::Disabled)
        .security(Arc::new(SecurityManager::new()))
        .build()
        .await
        .unwrap();
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::clone(&bob.context)).unwrap();
    let first = link(&engine, 1, vec![other, of_ca[1].clone()]);
    let second = link(&engine, 2, vec![again.clone(), of_ca[1].clone()]);
    let p = Participant::new(ParticipantParts {
        engine,
        keyring: Arc::clone(&keyring),
        store: Arc::new(PibContextStore::new(dir.path())),
        publisher: None,
        own_certs: None,
        sync: None,
        cas: Vec::new(),
        words: Default::default(),
    });
    let content = bob.context.encode_content();
    let adopt = |revoked: &[&Name]| {
        let version = keyring.version_of(&ns).unwrap() + 1;
        let mut next = ndn_security::SignedTrustContext::decode_content(&content, version).unwrap();
        for name in revoked {
            next = next.with_revocation((*name).clone());
        }
        let data = next.sign_into_data(root.as_ref()).unwrap();
        let next = ndn_cert::open_signed_context(&data).unwrap().0;
        keyring.adopt_update(Arc::new(next)).unwrap();
    };

    assert!(certified_again(&p, &vault).await.unwrap().is_empty());
    assert!(first.lock().is_empty(), "its certificate holds");

    adopt(&[&old]);
    let found = certified_again(&p, &vault).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, again.name);
    let kept = vault.issued_certificate(&key).unwrap().unwrap();
    let kept = Certificate::decode(&Data::decode(kept).unwrap()).unwrap();
    assert_eq!(kept.name, again.name);
    assert_eq!(vault.issuers().len(), 1, "with its CA's certificate");
    assert_eq!(first.lock()[0], key.clone().append("NDNCERT"));

    let asked = second.lock().len();
    assert!(certified_again(&p, &vault).await.unwrap().is_empty());
    adopt(&[&old, &new, &key]);
    assert!(certified_again(&p, &vault).await.unwrap().is_empty());
    assert_eq!(second.lock().len(), asked, "nothing to ask for");
    shutdown.shutdown().await;
}
