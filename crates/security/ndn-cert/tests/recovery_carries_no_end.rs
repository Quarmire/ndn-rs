//! Whoever had the lost root may have revoked, in his last version, a name above what the recovery
//! makes: the namespace, its CA, a role, the new computer's name, the kit. `N+1` doesn't carry that.

use std::sync::Arc;

use ndn_cert::{
    KeysToEnd, LostKeys, NewRootStore, RecoverySeed, RootStore, add_recovery_anchor,
    init_namespace_in_pib, open_context_update, recover_namespace_in_pib, recovery_anchor,
};
use ndn_packet::Name;
use ndn_security::{FilePib, KeyStore, RevocationCut, SignedTrustContext};

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

#[tokio::test]
async fn what_the_thief_revoked_above_the_new_keys_is_not_carried() {
    let home = tempfile::tempdir().unwrap();
    let pib = FilePib::create(home.path(), None, KeyStore::File).unwrap();
    let ns = n("/home/ann");
    let store = NewRootStore::File;
    let made = init_namespace_in_pib(&pib, &ns, "desk", false, &store)
        .await
        .unwrap();
    let root = RootStore::open(&pib).unwrap().unwrap();
    let root = root.signer(None).await.unwrap();
    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&ns))).await.unwrap();
    let ends = KeysToEnd::default();
    let first = made.init.context_data;
    let hers = add_recovery_anchor(root.as_ref(), &first, &kit, None, &ends, None);
    let hers = hers.await.unwrap().data;
    let removed = [
        n("/home/ann/member/old/KEY/1"),
        n("/home/ann/member/tab/KEY/1"),
    ];
    let his = [
        n("/home"),
        ns.clone(),
        n("/home/ann/CA"),
        n("/home/ann/CA/KEY"),
        n("/home/ann/KEY"),
        n("/home/ann/admin"),
        n("/home/ann/member"),
        n("/home/ann/admin/laptop"),
        n("/home/ann/admin/laptop/KEY"),
        n("/home/ann/member/phone"),
        kit.key_name(),
    ];
    for name in his {
        let (last, _) = SignedTrustContext::open_signed(&hers).await.unwrap();
        let version = last.version() + 1;
        let last = last
            .with_version(version)
            .with_revocation(removed[0].clone())
            .with_revocation(removed[1].clone())
            .with_revocation(name.clone());
        let last = last.sign_into_data_async(root.as_ref()).await.unwrap();

        let here = tempfile::tempdir().unwrap();
        let here = FilePib::create(here.path(), None, KeyStore::File).unwrap();
        let (signer, lost) = (seed.signer(&ns), LostKeys::at(1));
        let made = recover_namespace_in_pib(
            &here,
            &last,
            &signer,
            "laptop",
            &[],
            lost,
            &store,
            None,
            None,
        )
        .await
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(made.version.not_carried, std::slice::from_ref(&name));
        // Whoever follows the namespace took his version if it left the roots alone, and takes hers.
        // The kit alone revoked is a fork: hers counts from a version before his.
        let (at, _) = SignedTrustContext::open_signed(&hers).await.unwrap();
        let at = match open_context_update(&at, &last).await {
            Ok((his, _)) if name != kit.key_name() => his,
            _ => at,
        };
        let followed = open_context_update(&at, &made.version.bump.data).await;
        followed.unwrap_or_else(|e| panic!("{name}: not followed: {e}"));
        for version in [&made.version.bump.data, &made.root_version.data] {
            let (now, _) = SignedTrustContext::open_signed(version).await.unwrap();
            let paired_later = n("/home/ann/member/phone/KEY/2");
            let new = [
                &made.anchor.name,
                &made.ca_cert.name,
                &made.device_cert.name,
                &kit.name,
                &paired_later,
            ];
            for key in new {
                assert!(!now.is_revoked(key), "{name} ends {key}");
            }
            for old in [&removed[0], &removed[1], &made.version.old_root_keys[0]] {
                assert!(now.is_revoked(old), "{old} is revoked no more, with {name}");
            }
        }
    }
}

/// Nor does a cut that says a key was lost long after the recovery's loss, by which all that its
/// thief signed would count as from before: the loss is the latest it says.
#[tokio::test]
async fn no_cut_carried_says_a_time_after_the_loss() {
    let home = tempfile::tempdir().unwrap();
    let pib = FilePib::create(home.path(), None, KeyStore::File).unwrap();
    let ns = n("/home/ann");
    let store = NewRootStore::File;
    let made = init_namespace_in_pib(&pib, &ns, "desk", false, &store).await;
    let root = RootStore::open(&pib).unwrap().unwrap();
    let root = root.signer(None).await.unwrap();
    let seed = RecoverySeed::generate().unwrap();
    let kit = recovery_anchor(Arc::new(seed.signer(&ns))).await.unwrap();
    let (ends, first) = (KeysToEnd::default(), made.unwrap().init.context_data);
    let hers = add_recovery_anchor(root.as_ref(), &first, &kit, None, &ends, None);
    let hers = hers.await.unwrap();
    let (stolen, earlier) = (
        n("/home/ann/member/phone/KEY/1"),
        n("/home/ann/member/old/KEY/1"),
    );
    let (lost, year_2100, before) = (1_798_639_126_000, 4_102_444_800_000, 1_700_000_000_000);
    let version = hers.context.version() + 1;
    let mut last = hers.context.with_version(version);
    for (key, at) in [(&stolen, year_2100), (&earlier, before)] {
        let mut cut = RevocationCut::new(key.clone());
        cut.set_key_digest([7; 32]);
        cut.set_lost_at(at);
        last = last.with_revocation(key.clone()).with_revocation_cut(cut);
    }
    let last = last.sign_into_data_async(root.as_ref()).await.unwrap();
    let here = tempfile::tempdir().unwrap();
    let here = FilePib::create(here.path(), None, KeyStore::File).unwrap();
    let (kit, at) = (seed.signer(&ns), LostKeys::at(lost));
    let made = recover_namespace_in_pib(&here, &last, &kit, "laptop", &[], at, &store, None, None);
    let made = made.await.unwrap();
    for version in [&made.version.bump.data, &made.root_version.data] {
        let (now, _) = SignedTrustContext::open_signed(version).await.unwrap();
        let says = |key: &Name| {
            let mut cuts = now.revocation_cuts().iter();
            cuts.find(|c| c.key() == key).and_then(|c| c.lost_at())
        };
        assert_eq!((says(&stolen), says(&earlier)), (Some(lost), Some(before)));
    }
}
