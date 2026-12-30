//! Who may change the roots of a namespace others follow: a recovery kit that
//! counts, by how it came (trust-context.md §5.2). Each case is a line of
//! versions a device follows one after the other; what it holds is read back
//! from its disk as well, and must judge the next version alike.

use std::collections::BTreeMap;
use std::sync::Arc;

use ndn_cert::{
    CatchUpStop, Unfetched, UpdateRefusal, VersionSource, follow_versions, open_context_by_hand,
    open_context_update, persist_context, recovery_anchor, start_history,
};
use ndn_packet::{Data, Name};
use ndn_security::{Ed25519Signer, KeyRole, Keyring, SignedTrustContext, Signer};

fn ns() -> Name {
    "/alice".parse().unwrap()
}

/// The key `seed`, under the name `id` if it is to have another than its own.
fn key(seed: u8, id: Option<&str>) -> Arc<dyn Signer> {
    let own = format!("k{seed}");
    let name = ns().append("KEY").append(id.unwrap_or(&own));
    Arc::new(Ed25519Signer::from_seed(&[seed; 32], name))
}

/// The person's root and kits, and the thief's.
const ROOT: u8 = 1;
const NEW_ROOT: u8 = 2;
const KIT: u8 = 3;
const KIT_2: u8 = 4;
const THIEF: u8 = 5;
const THIEFS_KIT: u8 = 6;

/// A version: its number, its roots, its kits, who signs it.
#[derive(Clone, Copy)]
struct V(u64, &'static [u8], &'static [u8], u8);

impl V {
    async fn sign(self) -> Data {
        self.sign_with(|_| None, &[]).await
    }

    /// With other names for some keys, and `revoked` ones.
    async fn sign_with(self, id: impl Fn(u8) -> Option<&'static str>, revoked: &[u8]) -> Data {
        let V(version, roots, kits, by) = self;
        let mut ctx = SignedTrustContext::hierarchical(ns()).with_version(version);
        for kit in kits {
            let name = key(*kit, id(*kit)).key_name().clone();
            ctx = ctx.with_key_role(KeyRole::RECOVERY_ANCHOR, name);
        }
        for dead in revoked {
            ctx = ctx.with_revocation(key(*dead, id(*dead)).key_name().clone());
        }
        for anchor in roots.iter().chain(kits) {
            let cert = recovery_anchor(key(*anchor, id(*anchor))).await.unwrap();
            assert!(ctx.add_anchor(cert));
        }
        let by = key(by, id(by));
        ctx.sign_into_data(by.as_ref()).unwrap()
    }
}

fn copy(data: &Data) -> Data {
    Data::decode(data.raw().clone()).unwrap()
}

/// A device that follows the namespace.
struct Device {
    pib: tempfile::TempDir,
    held: Arc<SignedTrustContext>,
}

impl Device {
    async fn holding(first: Data) -> Self {
        let keyring = Keyring::new();
        let (ctx, _) = ndn_cert::open_signed_context(&first).unwrap();
        let held = Arc::new(ctx);
        keyring.adopt(Arc::clone(&held)).unwrap();
        let pib = tempfile::tempdir().unwrap();
        persist_context(pib.path(), &held, &first).unwrap();
        Self { pib, held }
    }

    /// What it holds, read back from its disk.
    fn restarted(&self) -> Arc<SignedTrustContext> {
        let keyring = Keyring::new();
        let loaded = ndn_cert::load_persisted_contexts(self.pib.path(), &keyring).unwrap();
        assert!(loaded.iter().all(|(_, read)| read.is_ok()), "{loaded:?}");
        keyring.held(&ns()).unwrap()
    }

    async fn takes(&mut self, next: Data) -> Result<(), UpdateRefusal> {
        let read_back = self.restarted();
        assert_eq!(read_back.version(), self.held.version());
        let then = open_context_update(&read_back, &next).await;
        let now = open_context_update(&self.held, &next).await;
        assert_eq!(now.is_ok(), then.is_ok(), "a restart changes nothing");
        let (ctx, _) = now?;
        persist_context(self.pib.path(), &ctx, &next).unwrap();
        self.held = Arc::new(ctx);
        Ok(())
    }

    /// Takes all of `line` but the last, which is refused for its roots.
    async fn refuses_the_last(what: &str, line: &[V]) {
        let (last, before) = line.split_last().unwrap();
        let mut device = Self::follows(what, before).await;
        let refused = device.takes(last.sign().await).await;
        assert!(
            matches!(refused, Err(UpdateRefusal::RootsWithoutKit { .. })),
            "{what}: {refused:?}"
        );
    }

    async fn follows(what: &str, line: &[V]) -> Self {
        let mut device = Self::holding(line[0].sign().await).await;
        for v in &line[1..] {
            let taken = device.takes(v.sign().await).await;
            assert!(taken.is_ok(), "{what}, v{}: {taken:?}", v.0);
        }
        device
    }
}

#[tokio::test]
async fn a_root_alone_changes_no_roots() {
    let first = V(1, &[ROOT], &[KIT], ROOT);
    for (what, line) in [
        ("one beside it", vec![V(2, &[ROOT, THIEF], &[KIT], ROOT)]),
        // In its place he can't: who signs a version is in it.
        (
            "his own kit, then a recovery with it",
            vec![
                V(2, &[ROOT], &[KIT, THIEFS_KIT], ROOT),
                V(3, &[THIEF], &[THIEFS_KIT], THIEFS_KIT),
            ],
        ),
        (
            "the person's kit dropped, his own, a recovery with it",
            vec![
                V(2, &[ROOT], &[], ROOT),
                V(3, &[ROOT], &[THIEFS_KIT], ROOT),
                V(4, &[THIEF], &[THIEFS_KIT], THIEFS_KIT),
            ],
        ),
        (
            "his own kit made a root",
            vec![
                V(2, &[ROOT], &[KIT, THIEFS_KIT], ROOT),
                V(3, &[ROOT, THIEFS_KIT], &[KIT], ROOT),
            ],
        ),
        (
            "his kit is only carried on by the person's recovery",
            vec![
                V(2, &[ROOT], &[KIT, THIEFS_KIT], ROOT),
                V(3, &[NEW_ROOT], &[KIT, THIEFS_KIT], KIT),
                V(4, &[THIEF], &[THIEFS_KIT], THIEFS_KIT),
            ],
        ),
        (
            "the root that a recovery ended comes back",
            vec![
                V(2, &[NEW_ROOT], &[KIT], KIT),
                V(3, &[NEW_ROOT, ROOT], &[KIT], NEW_ROOT),
            ],
        ),
        (
            "a kit that was removed and comes back by the root",
            vec![
                V(2, &[ROOT], &[KIT, KIT_2], KIT),
                V(3, &[ROOT], &[KIT_2], ROOT),
                V(4, &[ROOT], &[KIT_2, KIT], ROOT),
                V(5, &[THIEF], &[KIT_2, KIT], KIT),
            ],
        ),
    ] {
        let line: Vec<V> = std::iter::once(first).chain(line).collect();
        Device::refuses_the_last(what, &line).await;
    }
}

#[tokio::test]
async fn a_kit_that_counts_recovers() {
    for (what, line) in [
        (
            "one that was there from the start",
            &[V(1, &[ROOT], &[KIT], ROOT), V(2, &[NEW_ROOT], &[KIT], KIT)][..],
        ),
        (
            "the first ever, made later",
            &[
                V(1, &[ROOT], &[], ROOT),
                V(2, &[ROOT], &[KIT], ROOT),
                V(3, &[NEW_ROOT], &[KIT], KIT),
            ],
        ),
        (
            "either of two made at once",
            &[
                V(1, &[ROOT], &[], ROOT),
                V(2, &[ROOT], &[KIT, KIT_2], ROOT),
                V(3, &[NEW_ROOT], &[KIT, KIT_2], KIT_2),
                V(4, &[ROOT], &[KIT, KIT_2], KIT),
            ],
        ),
        (
            "one made with the old one in hand, which is removed after",
            &[
                V(1, &[ROOT], &[KIT], ROOT),
                V(2, &[ROOT], &[KIT, KIT_2], KIT),
                V(3, &[ROOT], &[KIT_2], ROOT),
                V(4, &[NEW_ROOT], &[KIT_2], KIT_2),
            ],
        ),
        (
            "a recovery that numbers on",
            &[V(1, &[ROOT], &[KIT], ROOT), V(65, &[NEW_ROOT], &[KIT], KIT)],
        ),
    ] {
        Device::follows(what, line).await;
    }
}

/// Keys are told by their public key: a root certified again under another
/// name is the same root, and a kit that was revoked by its name is none under
/// another.
#[tokio::test]
async fn a_key_is_the_same_under_another_name() {
    let renamed = |k: u8| match k {
        ROOT => Some("same-root"),
        KIT => Some("same-kit"),
        _ => None,
    };
    let mut device = Device::holding(V(1, &[ROOT], &[KIT], ROOT).sign().await).await;
    let same_root = V(2, &[ROOT], &[KIT], ROOT).sign_with(renamed, &[]).await;
    device.takes(same_root).await.unwrap();

    let mut device = Device::holding(V(1, &[ROOT], &[KIT], ROOT).sign().await).await;
    let revoked = V(2, &[ROOT], &[KIT], ROOT)
        .sign_with(|_| None, &[KIT])
        .await;
    device.takes(revoked).await.unwrap();
    let again = V(3, &[ROOT], &[KIT], ROOT).sign_with(renamed, &[]).await;
    device.takes(again).await.unwrap();
    let with_it = V(4, &[THIEF], &[KIT], KIT).sign_with(renamed, &[]).await;
    let refused = device.takes(with_it).await;
    assert!(
        matches!(refused, Err(UpdateRefusal::RootsWithoutKit { .. })),
        "{refused:?}"
    );
}

/// What a namespace's peers serve, by version.
struct Served(BTreeMap<u64, Data>);

impl Served {
    async fn of(line: &[V]) -> Self {
        let mut served = BTreeMap::new();
        for v in line {
            served.insert(v.0, v.sign().await);
        }
        Self(served)
    }
}

impl VersionSource for Served {
    async fn fetch(&mut self, at: u64, _: &SignedTrustContext) -> Result<Data, Unfetched> {
        let data = self.0.get(&at).map(copy);
        data.ok_or_else(|| Unfetched::Missing("nobody has it".into()))
    }
}

/// A kit that came while the device was away counts by the version that brought
/// it. If that one can't be had, the newest is taken all the same, and the kit
/// doesn't count.
#[tokio::test]
async fn a_kit_from_a_gap_counts_only_by_the_version_that_brought_it() {
    let line = [
        V(1, &[ROOT], &[], ROOT),
        V(2, &[ROOT], &[KIT], ROOT),
        V(3, &[ROOT], &[KIT], ROOT),
        V(4, &[ROOT], &[KIT], ROOT),
    ];
    let recovery = V(5, &[NEW_ROOT], &[KIT], KIT);
    for (missing, follows) in [(None, true), (Some(3), true), (Some(2), false)] {
        let device = Device::holding(line[0].sign().await).await;
        let newest = line[3].sign().await;
        let opened = open_context_update(&device.held, &newest).await;
        let opened = opened.as_ref().map(|(ctx, _)| ctx);
        assert!(
            ndn_cert::asks_between(&device.held, 4, opened),
            "it lists a kit"
        );
        let mut served = Served::of(&line).await;
        missing.map(|v| served.0.remove(&v));
        let walk = follow_versions(&device.held, 2..=4, &mut served).await;
        let walk = walk.unwrap_or_else(|e| panic!("without {missing:?}: {e}"));
        let reached = &walk.steps.last().unwrap().context;
        assert_eq!(reached.version(), 4);
        let taken = open_context_update(reached, &recovery.sign().await).await;
        assert_eq!(taken.is_ok(), follows, "without {missing:?}: {taken:?}");
    }
}

/// Over a gap too, the roots change by a kit alone.
#[tokio::test]
async fn a_walk_past_a_root_s_own_change_is_refused() {
    let line = [
        V(1, &[ROOT], &[KIT], ROOT),
        V(2, &[ROOT, THIEF], &[KIT], ROOT),
        V(3, &[THIEF], &[], THIEF),
    ];
    let device = Device::holding(line[0].sign().await).await;
    let mut served = Served::of(&line).await;
    let stop = follow_versions(&device.held, 2..=3, &mut served).await;
    assert!(
        matches!(
            stop,
            Err(CatchUpStop::Missing { .. } | CatchUpStop::Refused { .. })
        ),
        "{stop:?}"
    );
}

/// The person's own hand, on the device itself: a second kit recovers there,
/// though it doesn't count, and the history starts anew with it. A version the
/// rule takes starts nothing anew, or a thief's kit would count from then on.
#[tokio::test]
async fn by_hand_a_history_starts_anew_only_where_the_rule_refuses() {
    let line = [
        V(1, &[ROOT], &[KIT], ROOT),
        V(2, &[ROOT], &[KIT, KIT_2], ROOT),
    ];
    let device = Device::follows("a second kit", &line).await;
    let ordinary = V(3, &[ROOT], &[KIT, KIT_2], ROOT).sign().await;
    let (ctx, _, anew) = open_context_by_hand(&device.held, &ordinary).await.unwrap();
    assert!(!anew && !ctx.kits().counts(&key(KIT_2, None).public_key().unwrap()));

    let by_second = V(3, &[NEW_ROOT], &[KIT_2], KIT_2).sign().await;
    let mut device = Device::follows("a second kit", &line).await;
    assert!(device.takes(copy(&by_second)).await.is_err());
    let (ctx, _, anew) = open_context_by_hand(&device.held, &by_second)
        .await
        .unwrap();
    assert!(anew);
    // Killed right after it was written that the history starts there: it was
    // not taken, and nothing changed.
    start_history(device.pib.path(), &ns(), &by_second).unwrap();
    let next = V(3, &[THIEF], &[KIT_2], KIT_2).sign().await;
    assert!(device.takes(next).await.is_err());
    // Taken.
    persist_context(device.pib.path(), &ctx, &by_second).unwrap();
    // A process that held the version before follows what was done on its disk.
    let running = Keyring::new();
    running.adopt(Arc::clone(&device.held)).unwrap();
    ndn_cert::load_persisted_contexts(device.pib.path(), &running).unwrap();
    assert_eq!(running.held(&ns()).unwrap().version(), 3);

    let mut device = Device {
        pib: device.pib,
        held: Arc::new(ctx),
    };
    let next = V(4, &[ROOT], &[KIT_2], KIT_2).sign().await;
    device.takes(next).await.unwrap();
}
