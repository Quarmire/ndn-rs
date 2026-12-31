//! Whoever had the lost root may have filled his last version, as large as he likes: the recovery
//! goes on from it, and both versions it makes stay small enough to be handed over.

use std::sync::Arc;

use ndn_cert::{
    BeforeLoss, Earlier, EncRotation, KeysToEnd, LeftOut, LostKeys, NewRootStore,
    RECOVERY_VERSION_MAX, RecoveredNamespace, RecoverySeed, RootStore, add_recovery_anchors,
    init_namespace_in_pib, recover_namespace_in_pib, recovered_from, recovery_anchor,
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
        let known = self.known().await;
        let before = (!empty).then_some(&known);
        self.recovered_knowing(before, earlier, fill(self.known().await))
            .await
    }

    /// The recovery from `his`, where `before` was stored here before the loss.
    async fn recovered_knowing(
        &self,
        before: Option<&SignedTrustContext>,
        earlier: Option<&Earlier>,
        his: SignedTrustContext,
    ) -> RecoveredNamespace {
        let his = his.with_version(5);
        let his = his.sign_into_data_async(self.root.as_ref()).await.unwrap();
        let here = tempfile::tempdir().unwrap();
        let here = FilePib::create(here.path(), None, KeyStore::File).unwrap();
        let mut lost = LostKeys::at(LOST);
        lost.before = before.map(|version| BeforeLoss { version, keys: &[] });
        lost.earlier = earlier;
        let kit = self.seed.signer(&n("/home/ann"));
        let file = NewRootStore::File;
        let (held, _) = SignedTrustContext::open_signed(&his).await.unwrap();
        let (held, _) = recovered_from(held, &[kit.key_name()]);
        let old = held.keys_with_role(KeyRole::PERSON_ENCRYPTION).next();
        let rotation = old.map(|old| EncRotation {
            new_key: n("/home/ann/32=enc/KEY/0000000000000009"),
            retire: Some(old.clone()),
            revoke: true,
            grant_set: n("/home/ann/32=enc/32=grant/0000000000000009/32=set").append_version(6),
        });
        let enc = rotation.as_ref();
        let made =
            recover_namespace_in_pib(&here, &his, &kit, "laptop", &[], lost, &file, None, enc);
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

/// Few names, each as long as he likes, wherever a recovery would keep them: what he made goes, the
/// longest first, and what she has stays. So too where the version stored here before the loss, or
/// the kit's copy, is already his: she named the loss too late, or refreshed the kit after it.
#[tokio::test]
async fn his_long_names_fill_nothing() {
    let hers = Hers::new().await;
    let known = hers.known().await;
    let desk: Vec<Name> = (known.keys_with_role(KeyRole::ROOT_DEVICE))
        .cloned()
        .collect();
    let long =
        |of: &str, i: usize, octets: usize| n(of).append(format!("{i:016x}{}", "0".repeat(octets)));
    let mut kits = Vec::new();
    for i in 0..30 {
        let key = ndn_security::Ed25519Signer::from_seed(
            &[i as u8 + 1; 32],
            long("/home/ann/KEY", i, 1500),
        );
        kits.push(recovery_anchor(Arc::new(key)).await.unwrap());
    }
    let role = |ctx: SignedTrustContext, role: KeyRole, of: &str, count: usize, octets: usize| {
        (0..count).fold(ctx, |ctx, i| ctx.with_key_role(role, long(of, i, octets)))
    };
    let cases = [
        "root device",
        "kits",
        "encryption",
        "escrow",
        "unknown role",
        "relays",
    ];
    let knowing = ["nothing", "hers", "his", "his in the kit"];
    let all = cases.iter().flat_map(|c| knowing.map(|k| (*c, k)));
    for (case, knows) in all {
        let empty = ["nothing", "his in the kit"].contains(&knows);
        let fill = |ctx: SignedTrustContext| match case {
            // Hers last.
            "root device" => {
                let ctx = ctx.without_key_roles(|role, _| role == KeyRole::ROOT_DEVICE);
                let of = "/home/ann/admin/his/KEY";
                let ctx = role(ctx, KeyRole::ROOT_DEVICE, of, 14, 2500);
                desk.iter().fold(ctx, |ctx, key| {
                    ctx.with_key_role(KeyRole::ROOT_DEVICE, key.clone())
                })
            }
            "kits" => kits.iter().fold(ctx, |ctx, kit| {
                assert!(ctx.add_anchor(kit.clone()));
                ctx.with_key_role(KeyRole::RECOVERY_ANCHOR, kit.key_name())
            }),
            "encryption" => {
                let of = "/home/ann/32=enc/KEY";
                role(ctx, KeyRole::PERSON_ENCRYPTION, of, 1, 40_000)
            }
            "escrow" => role(ctx, KeyRole::ESCROW, "/home/ann/32=enc/ESCROW", 1, 40_000),
            "unknown role" => role(ctx, KeyRole(200), "/home/ann/KEY", 2, 20_000),
            _ => {
                let relays = (0..10).map(|i| {
                    let address = format!("10.0.0.{i}:6363");
                    let device = long("/home/ann/node", i, 4000).to_string();
                    relay(&device, &address)
                });
                let relays = relays.chain(ctx.relays().to_vec()).collect();
                ctx.with_relays(relays)
            }
        };
        let his = fill(hers.known().await);
        let mut earlier = Earlier::default();
        if knows == "his in the kit" {
            earlier.in_kit = his.revocations().to_vec();
            (earlier.in_kit).extend(his.key_roles().iter().map(|(_, name)| name.clone()));
        }
        let before = match knows {
            "hers" => Some(hers.known().await),
            "his" => Some(fill(hers.known().await)),
            _ => None,
        };
        let made = hers.recovered_knowing(before.as_ref(), Some(&earlier), his);
        let made = made.await;
        let left = &made.version.left_out;
        assert!(left.still.is_none(), "{case}, {knows}");
        assert!(!left.settings || empty, "{case}");
        // An encryption or escrow key's id has one length: another is no such key.
        let made_up = &made.version.made_up;
        let told = [&left.revocations, &left.relays, &left.roles, made_up];
        let told = told.iter().any(|names| !names.is_empty());
        let hers_known = knows == "hers";
        assert_eq!(told, case != "relays" || !hers_known, "{case}: told");
        for ctx in [&made.version.bump.context, &made.root_version.context] {
            let mut keys = desk.iter().cloned().chain(OLD.map(n));
            assert!(keys.all(|key| ctx.is_revoked(&key)), "{case}, {empty}");
            assert_eq!(ctx.anchors().len(), 2, "{case}");
            let hub = n("/home/ann/node/hub");
            assert!(ctx.relays().iter().any(|r| r.device == hub), "{case}");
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
            earlier.in_kit = old.clone();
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
        in_kit: vec![ended_root.clone()],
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
