//! Whoever had the lost root may have filled his last version, as large as he likes: the recovery
//! goes on from it, and both versions it makes stay small enough to be handed over.

use std::sync::Arc;

use ndn_cert::{
    BeforeLoss, Earlier, KeysToEnd, LeftOut, LostKeys, NewRootStore, RECOVERY_VERSION_MAX,
    RecoveredNamespace, RecoverySeed, RootStore, add_recovery_anchors, init_namespace_in_pib,
    recover_namespace_in_pib, recovery_anchor,
};
use ndn_packet::Name;
use ndn_security::{
    AdvertisedRelay, FilePib, KeyRole, KeyStore, RevocationCut, SignedTrustContext, Signer,
};

const LOST: u64 = 1_798_639_126_000;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn relay(device: &str, address: &str) -> AdvertisedRelay {
    AdvertisedRelay {
        device: n(device),
        key: None,
        endpoints: vec![address.into()],
        preference: 0,
    }
}

fn removed(ctx: SignedTrustContext, key: Name) -> SignedTrustContext {
    let mut cut = RevocationCut::new(key.clone());
    cut.set_key_digest([7; 32]);
    cut.set_lost_at(LOST - 1000);
    ctx.with_revocation(key).with_revocation_cut(cut)
}

/// Ann's namespace with one kit, two devices she removed and a Hub.
struct Hers {
    _pib: tempfile::TempDir,
    root: Arc<dyn Signer>,
    seed: RecoverySeed,
    last: ndn_packet::Data,
}

const OLD: [&str; 2] = ["/home/ann/member/old/KEY/1", "/home/ann/member/tab/KEY/1"];

impl Hers {
    async fn new() -> Self {
        let home = tempfile::tempdir().unwrap();
        let pib = FilePib::create(home.path(), None, KeyStore::File).unwrap();
        let ns = n("/home/ann");
        let store = NewRootStore::File;
        let made = init_namespace_in_pib(&pib, &ns, "desk", false, &store).await;
        let root = RootStore::open(&pib).unwrap().unwrap();
        let root = root.signer(None).await.unwrap();
        let seed = RecoverySeed::generate().unwrap();
        let kit = recovery_anchor(Arc::new(seed.signer(&ns))).await.unwrap();
        let first = made.unwrap().init.context_data;
        let with_kit = add_recovery_anchors(
            root.as_ref(),
            &first,
            &[&kit],
            None,
            &KeysToEnd::default(),
            None,
        )
        .await;
        let mut ctx = with_kit.unwrap().context;
        for key in OLD {
            ctx = removed(ctx, n(key));
        }
        ctx = ctx.with_relays(vec![relay("/home/ann/node/hub", "10.0.0.1:6363")]);
        let ctx = ctx.with_version(4);
        let last = ctx.sign_into_data_async(root.as_ref());
        let last = last.await.unwrap();
        let _pib = home;
        Self {
            _pib,
            root,
            seed,
            last,
        }
    }

    async fn known(&self) -> SignedTrustContext {
        SignedTrustContext::open_signed(&self.last).await.unwrap().0
    }

    /// The recovery from the version that `fill` makes of hers, as a computer that had hers before
    /// the loss, or as an empty one.
    async fn recovered(
        &self,
        empty: bool,
        earlier: Option<&Earlier>,
        fill: impl FnOnce(SignedTrustContext) -> SignedTrustContext,
    ) -> RecoveredNamespace {
        let his = fill(self.known().await).with_version(5);
        let his = his.sign_into_data_async(self.root.as_ref()).await.unwrap();
        let here = tempfile::tempdir().unwrap();
        let here = FilePib::create(here.path(), None, KeyStore::File).unwrap();
        let version = self.known().await;
        let mut lost = LostKeys::at(LOST);
        lost.before = (!empty).then_some(BeforeLoss {
            version: &version,
            keys: &[],
        });
        lost.earlier = earlier;
        let kit = self.seed.signer(&n("/home/ann"));
        let file = NewRootStore::File;
        let made =
            recover_namespace_in_pib(&here, &his, &kit, "laptop", &[], lost, &file, None, None);
        let made = made.await.unwrap();
        for data in [&made.version.bump.data, &made.root_version.data] {
            let octets = data.raw().len();
            assert!(
                octets <= RECOVERY_VERSION_MAX,
                "{octets}, of {}",
                his.raw().len()
            );
        }
        made
    }
}

fn many(what: &str, count: usize) -> impl Iterator<Item = Name> {
    (0..count).map(move |i| n(&format!("/home/ann/{what}-{i:04}/KEY/{i:016x}")))
}

#[tokio::test]
async fn his_relays_and_settings_give_way_to_those_from_before() {
    let hers = Hers::new().await;
    let made = hers.recovered(false, None, |ctx| {
        let mut relays = vec![relay("/home/ann/node/hub", "6.6.6.6:6363")];
        relays.extend((0..800).map(|i| relay(&format!("/home/ann/node/x{i}"), "6.6.6.6:1")));
        ctx.with_relays(relays).with_ca_endpoint(n("/home/ann/his"))
    });
    let made = made.await.version;
    let (now, before) = (&made.bump.context, hers.known().await);
    assert_eq!(now.relays(), before.relays());
    assert_eq!(now.ca_endpoints(), before.ca_endpoints());
    assert_eq!(
        (made.settings_of, made.left_out),
        (Some(4), LeftOut::default())
    );
}

#[tokio::test]
async fn his_revocations_go_and_hers_stay() {
    let hers = Hers::new().await;
    let fill = |ctx| many("member/his", 500).fold(ctx, removed);
    let made = hers.recovered(false, None, fill).await.version;
    let now = &made.bump.context;
    let has_cut = |key: &Name| now.revocation_cuts().iter().any(|c| c.key() == key);
    for key in OLD.map(n) {
        assert!(now.is_revoked(&key) && has_cut(&key));
    }
    // Only as many as needed: the cuts, then the keys.
    let left = &made.left_out;
    assert!(left.revocations.len() < 500 && !left.revocations.is_empty());
    assert!(left.revocations.iter().all(|key| !now.is_revoked(key)));
    assert!(
        left.cuts
            .iter()
            .all(|key| now.is_revoked(key) && !has_cut(key))
    );
    assert_eq!(left.revocations.len() + left.cuts.len(), 500);
    for key in &made.old_root_keys {
        assert!(now.is_revoked(key));
    }
    assert_eq!((made.settings_of, left.still), (None, None));
    // Fewer, and only cuts go.
    let fill = |ctx| many("member/his", 300).fold(ctx, removed);
    let left = hers.recovered(false, None, fill).await.version.left_out;
    assert!(!left.cuts.is_empty() && left.revocations.is_empty());
}

#[tokio::test]
async fn an_empty_computer_keeps_the_relays_it_is_told_to_and_a_new_ones_settings() {
    let hers = Hers::new().await;
    let hub = [n("/home/ann/node/hub")];
    let earlier = Earlier {
        relays: hub.to_vec(),
        ..Earlier::default()
    };
    let made = hers.recovered(true, Some(&earlier), |ctx| {
        // Listed before hers.
        let his = (0..800).map(|i| relay(&format!("/home/ann/node/a{i}"), "6.6.6.6:1"));
        let relays = his.chain(ctx.relays().to_vec()).collect();
        let ctx = ctx.with_relays(relays);
        (0..2000).fold(ctx, |c, i| {
            c.with_ca_endpoint(n(&format!("/home/ann/his/{i}")))
        })
    });
    let made = made.await.version;
    let now = &made.bump.context;
    assert_eq!(now.relays().len(), 16);
    assert!(now.relays().iter().any(|r| r.device == hub[0]));
    assert_eq!(now.ca_endpoints(), [n("/home/ann/CA")]);
    assert!(made.left_out.settings && made.left_out.relays.len() == 785);
    assert!(now.schema_is_authoritative() && made.left_out.still.is_none());
}

/// As many as he likes, and yet each is revoked: they are kits of a version that anybody may hold.
#[tokio::test]
async fn his_kits_are_all_revoked() {
    let hers = Hers::new().await;
    let mut his = Vec::new();
    for _ in 0..100 {
        let seed = RecoverySeed::generate().unwrap();
        his.push(
            recovery_anchor(Arc::new(seed.signer(&n("/home/ann"))))
                .await
                .unwrap(),
        );
    }
    let made = hers.recovered(false, None, |mut ctx| {
        for kit in &his {
            assert!(ctx.add_anchor(kit.clone()));
            ctx = ctx.with_key_role(KeyRole::RECOVERY_ANCHOR, kit.key_name());
        }
        ctx
    });
    let made = made.await.version;
    assert_eq!(made.removed_kits.len(), 100);
    assert!(
        his.iter()
            .all(|kit| made.bump.context.is_revoked(&kit.name))
    );
    assert_eq!(made.left_out, LeftOut::default());
}

/// Too large, and with what would end the new keys or stop the recovery: both at once, and the
/// roles filled as well. What is signed is what was looked at last.
#[tokio::test]
async fn a_filled_version_with_false_names_in_its_roles() {
    let hers = Hers::new().await;
    let ns = n("/home/ann");
    let kit = hers.seed.signer(&ns).key_name().clone();
    let his = many("admin/his", 700).collect::<Vec<_>>();
    for empty in [true, false] {
        let made = hers.recovered(empty, None, |mut ctx| {
            for name in [&ns, &kit, &n("/home/ann/CA"), &n("/home/ann/admin")] {
                ctx = ctx.with_key_role(KeyRole::ROOT_DEVICE, name.clone());
            }
            for key in &his {
                ctx = ctx.with_key_role(KeyRole::ROOT_DEVICE, key.clone());
            }
            ctx = ctx.with_key_role(KeyRole::ESCROW, ns.clone());
            many("member/his", 500).fold(ctx, removed)
        });
        let made = made.await;
        assert_eq!(made.version.made_up.len(), 5);
        assert!(made.version.left_out.still.is_none());
        for ctx in [&made.version.bump.context, &made.root_version.context] {
            assert!(!ctx.is_revoked(&ns) && !ctx.is_revoked(&kit));
            assert!(!ctx.is_revoked(&made.ca_key));
            assert!(!ctx.is_revoked(&made.device_cert.key_name()));
            assert_eq!(ctx.anchors().len(), 2);
            for key in made.version.old_root_device_keys.iter().take(2) {
                assert!(ctx.is_revoked(key), "{key}");
            }
            if !empty {
                assert!(OLD.iter().all(|key| ctx.is_revoked(&n(key))));
            }
        }
    }
}

/// Below the limit nothing is left out, by a computer that knows nothing either.
#[tokio::test]
async fn of_a_version_of_ordinary_size_nothing_is_left_out() {
    let hers = Hers::new().await;
    let fill = |ctx| many("member/hers", 60).fold(ctx, removed);
    let made = hers.recovered(true, None, fill).await.version;
    assert_eq!(made.left_out, LeftOut::default());
    let cuts = made.bump.context.revocation_cuts();
    let mut all = many("member/hers", 60).chain(OLD.map(n));
    assert!(all.all(|key| cuts.iter().any(|c| *c.key() == key)));
}

/// An empty computer keeps what the kit's copy revokes, and of the rest what an earlier version
/// does the longest, though all of his sort after hers; and a device's key goes before a root's.
#[tokio::test]
async fn an_empty_computer_keeps_the_revocations_of_earlier_versions() {
    let hers = Hers::new().await;
    let ended_root = n("/home/ann/KEY/an-old-root");
    let later = n("/home/ann/member/new/KEY/1");
    // The lost computer's own keys, which he revoked himself.
    let known = hers.known().await;
    let desk: Vec<Name> = known
        .keys_with_role(KeyRole::ROOT_DEVICE)
        .cloned()
        .collect();
    assert_eq!(desk.len(), 2);
    let fill = |ctx: SignedTrustContext| {
        let ctx = desk
            .iter()
            .cloned()
            .fold(ctx, SignedTrustContext::with_revocation);
        let ctx = ctx.with_revocation(ended_root.clone());
        many("member/zz", 500).fold(removed(ctx, later.clone()), removed)
    };
    for in_kit in [true, false] {
        let old: Vec<Name> = OLD.map(n).to_vec();
        let mut earlier = Earlier::default();
        if in_kit {
            earlier.revoked_in_kit = old.clone();
            earlier.revoked = vec![later.clone()];
        } else {
            earlier.revoked = old.iter().chain([&later]).cloned().collect();
        }
        let made = hers.recovered(true, Some(&earlier), fill).await.version;
        let left = made.left_out;
        assert!(!left.revocations.is_empty() && left.still.is_none());
        for key in old.iter().chain([&later, &ended_root]).chain(&desk) {
            assert!(made.bump.context.is_revoked(key), "{key}, {in_kit}");
        }
    }
    // Filled with what isn't a device's: that goes too, but hers in the kit doesn't.
    let earlier = Earlier {
        revoked_in_kit: vec![ended_root.clone()],
        ..Earlier::default()
    };
    let fill = |ctx: SignedTrustContext| {
        let roots = (0..700).map(|i| n(&format!("/home/ann/KEY/zz-{i:032}")));
        roots.fold(ctx.with_revocation(ended_root.clone()), |ctx, key| {
            ctx.with_revocation(key)
        })
    };
    let made = hers.recovered(true, Some(&earlier), fill).await.version;
    assert!(made.bump.context.is_revoked(&ended_root));
    let gone = &made.left_out.revocations;
    assert!(
        OLD.iter().all(|key| gone.contains(&n(key))),
        "devices' first"
    );
}
