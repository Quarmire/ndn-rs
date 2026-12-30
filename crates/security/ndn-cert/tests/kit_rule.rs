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
        Self::read(&self.pib)
    }

    fn read(pib: &tempfile::TempDir) -> Arc<SignedTrustContext> {
        let keyring = Keyring::new();
        let loaded = ndn_cert::load_persisted_contexts(pib.path(), &keyring).unwrap();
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

/// The files of a store as a program before 2026-12-29 left it: the versions
/// `line` and the newest, and nothing that says where the history starts.
async fn older_store(line: &[V]) -> tempfile::TempDir {
    let pib = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(ndn_cert::context_versions_dir(pib.path(), &ns())).unwrap();
    for v in line {
        let wire = v.sign().await.raw().clone();
        let own = ndn_cert::context_version_path(pib.path(), &ns(), v.0);
        std::fs::write(own, &wire).unwrap();
        std::fs::write(ndn_cert::context_file_path(pib.path(), &ns()), &wire).unwrap();
    }
    pib
}

fn starts(pib: &tempfile::TempDir) -> Option<String> {
    let dir = ndn_cert::context_versions_dir(pib.path(), &ns());
    std::fs::read_to_string(dir.join("starts")).ok()
}

/// A device that opens the store `pib`.
fn opens(pib: tempfile::TempDir) -> Device {
    let held = Device::read(&pib);
    Device { pib, held }
}

/// The versions `line` as an older program kept them, and what follows then:
/// each version of `then`, and whether it is taken, now and after a restart.
async fn older(what: &str, line: &[V], then: &[(V, bool)]) {
    let mut device = opens(older_store(line).await);
    for (v, taken) in then {
        let told = device.takes(v.sign().await).await;
        assert_eq!(told.is_ok(), *taken, "{what}, v{}: {told:?}", v.0);
    }
}

/// A device paired by an older program kept version 1 and the one it was given,
/// and nothing about the gap: the kits of the latter count, and hers alone.
#[tokio::test]
async fn a_store_an_older_program_kept_follows_a_recovery() {
    let first = V(1, &[ROOT], &[], ROOT);
    let paired = V(5, &[ROOT], &[KIT], ROOT);
    let hers = |v| V(v, &[NEW_ROOT], &[KIT], KIT);
    let his = |v| V(v, &[THIEF], &[THIEFS_KIT], THIEFS_KIT);
    let slipped_in = |v| V(v, &[ROOT], &[KIT, THIEFS_KIT], ROOT);
    let only_his = |v| V(v, &[ROOT], &[THIEFS_KIT], ROOT);
    let after = V(70, &[NEW_ROOT], &[KIT], NEW_ROOT);
    older("hers", &[first, paired], &[(hers(69), true), (after, true)]).await;
    older(
        "his slipped in after the update",
        &[first, paired],
        &[(slipped_in(6), true), (his(7), false), (hers(8), true)],
    )
    .await;
    // The older program had taken it already.
    older(
        "his slipped in before",
        &[first, paired, slipped_in(6)],
        &[(his(7), false), (hers(7), true)],
    )
    .await;
    older(
        "his in the place of hers",
        &[first, paired, only_his(6)],
        &[(his(7), false)],
    )
    .await;
    older(
        "his over a second gap",
        &[first, paired, slipped_in(9)],
        &[(his(10), false), (hers(10), true)],
    )
    .await;
    // Paired before there was a kit, then away.
    let before = V(3, &[ROOT], &[], ROOT);
    older(
        "one after a later gap",
        &[first, before, paired],
        &[(hers(6), true)],
    )
    .await;
    older(
        "two after a later gap",
        &[first, before, slipped_in(5)],
        &[(his(6), false), (hers(6), false)],
    )
    .await;
}

/// What an older program kept is settled once. A gap that comes about later
/// says nothing of the kits after it: whoever has the root can make one.
#[tokio::test]
async fn a_gap_made_later_makes_no_kit_count() {
    let far = V(9, &[ROOT], &[THIEFS_KIT], ROOT);
    let with_hers = V(9, &[ROOT], &[KIT, THIEFS_KIT], ROOT);
    let his = V(10, &[THIEF], &[THIEFS_KIT], THIEFS_KIT);
    let none = V(1, &[ROOT], &[], ROOT);
    let first = V(5, &[ROOT], &[KIT], ROOT);
    let then = [(far, true), (his, false)];
    older("no kit before", &[none], &then).await;
    older(
        "hers before",
        &[none, first],
        &[(with_hers, true), (his, false)],
    )
    .await;
    // Of a store that this program made.
    let mut device = Device::follows("no kit before", &[none]).await;
    device.takes(far.sign().await).await.unwrap();
    device.takes(his.sign().await).await.unwrap_err();
}

/// With only the newest file the version held gets one of its own first: else
/// the next would be the first one kept, all of whose kits count.
#[tokio::test]
async fn the_version_held_is_kept_too() {
    let pib = older_store(&[V(5, &[ROOT], &[KIT], ROOT)]).await;
    std::fs::remove_dir_all(ndn_cert::context_versions_dir(pib.path(), &ns())).unwrap();
    let mut device = opens(pib);
    let slipped_in = V(6, &[ROOT], &[KIT, THIEFS_KIT], ROOT);
    device.takes(slipped_in.sign().await).await.unwrap();
    let his = V(7, &[THIEF], &[THIEFS_KIT], THIEFS_KIT);
    device.takes(his.sign().await).await.unwrap_err();
    let hers = V(7, &[NEW_ROOT], &[KIT], KIT);
    device.takes(hers.sign().await).await.unwrap();
}

/// That kits count is no word of the person's: a version after the one whose
/// kits do is judged by the rule, also by a program that holds one before it,
/// and by one that was killed before it wrote the newest file.
#[tokio::test]
async fn kits_that_count_take_no_version_by_the_signature_alone() {
    let paired = V(5, &[ROOT], &[KIT], ROOT);
    let taken_over = V(6, &[ROOT, THIEF], &[KIT], ROOT);
    let pib = older_store(&[V(1, &[ROOT], &[], ROOT), paired]).await;
    let running = Keyring::new();
    let (v4, _) = ndn_cert::open_signed_context(&V(4, &[ROOT], &[KIT], ROOT).sign().await).unwrap();
    running.adopt(Arc::new(v4)).unwrap();
    // It is written while the other holds v4.
    let device = opens(pib);
    assert!(starts(&device.pib).unwrap().contains("kits "));
    let wire = taken_over.sign().await;
    let own = ndn_cert::context_version_path(device.pib.path(), &ns(), 6);
    std::fs::write(own, wire.raw()).unwrap();
    // Killed there.
    assert_eq!(device.restarted().version(), 5);
    let newest = ndn_cert::context_file_path(device.pib.path(), &ns());
    std::fs::write(newest, wire.raw()).unwrap();
    let loaded = ndn_cert::load_persisted_contexts(device.pib.path(), &running).unwrap();
    assert!(loaded[0].1.is_err(), "{loaded:?}");
    assert_eq!(running.held(&ns()).unwrap().version(), 4);
}

/// What can't be written down doesn't count, and is tried again at the next
/// start. Reading writes nothing.
#[cfg(unix)]
#[tokio::test]
async fn nothing_counts_that_is_not_written_down() {
    use std::os::unix::fs::PermissionsExt;
    let paired = V(5, &[ROOT], &[KIT], ROOT);
    let pib = older_store(&[V(1, &[ROOT], &[], ROOT), paired]).await;
    let kit = key(KIT, None).public_key().unwrap();

    let (read, data) = ndn_cert::read_stored_context(pib.path(), &ns())
        .unwrap()
        .unwrap();
    ndn_cert::judge_kits(pib.path(), &read, &data).unwrap();
    assert!(!read.kits().counts(&kit) && starts(&pib).is_none());

    let dir = ndn_cert::context_versions_dir(pib.path(), &ns());
    let may = |mode| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode));
    may(0o500).unwrap();
    // Root may write there all the same.
    let refused = std::fs::write(dir.join("try"), b"").is_err();
    if refused {
        assert!(!Device::read(&pib).kits().counts(&kit));
        assert_eq!(starts(&pib), None);
        let next = V(6, &[ROOT], &[KIT], ROOT).sign().await;
        let (ctx, _) = ndn_cert::open_signed_context(&next).unwrap();
        persist_context(pib.path(), &ctx, &next).unwrap_err();
    }
    may(0o700).unwrap();
    assert!(Device::read(&pib).kits().counts(&kit));

    // One that can't be read isn't none.
    let starts = dir.join("starts");
    std::fs::remove_file(&starts).unwrap();
    std::fs::create_dir(&starts).unwrap();
    let loaded = ndn_cert::load_persisted_contexts(pib.path(), &Keyring::new()).unwrap();
    assert!(loaded[0].1.is_err(), "{loaded:?}");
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

/// A recovery by a kit that doesn't count here is told as another line, though
/// the version after it is signed by a root nobody here knows. One that isn't
/// theirs at all is not.
#[tokio::test]
async fn a_recovery_that_is_not_taken_is_told() {
    #[derive(Default)]
    struct Told(std::sync::Mutex<Vec<bool>>);
    impl ndn_security::LineWatch for Told {
        fn known_to_others<'a>(
            &'a self,
            _: &'a Arc<SignedTrustContext>,
        ) -> futures::future::BoxFuture<'a, Vec<Arc<SignedTrustContext>>> {
            Box::pin(async { Vec::new() })
        }
        fn did_not_follow(&self, _: &Arc<SignedTrustContext>, _: Option<&Data>, another: bool) {
            self.0.lock().unwrap().push(another);
        }
    }
    let line = [V(1, &[ROOT], &[], ROOT), V(5, &[ROOT], &[KIT], ROOT)];
    let device = Device::follows("a kit over a gap", &line).await;
    let recovery = V(69, &[NEW_ROOT], &[KIT], KIT);
    let strangers = V(69, &[THIEF], &[THIEFS_KIT], THIEFS_KIT);
    for (first, by, another) in [(recovery, NEW_ROOT, true), (strangers, THIEF, false)] {
        let V(_, roots, kits, _) = first;
        let newest = V(70, roots, kits, by).sign().await;
        let mut served = Served::of(&[first]).await;
        served.0.insert(70, copy(&newest));
        let stop = follow_versions(&device.held, 6..=70, &mut served).await;
        let refusal = UpdateRefusal::CatchUp {
            held: 5,
            offered: 70,
            stop: stop.err().unwrap(),
        };
        let told = Arc::new(Told::default());
        let watch: Arc<dyn ndn_security::LineWatch> = Arc::clone(&told) as _;
        let keyring = Keyring::new();
        keyring.set_line_watch(Arc::downgrade(&watch));
        ndn_cert::tell_refused(&keyring, &device.held, Some(&newest), &refusal);
        assert_eq!(*told.0.lock().unwrap(), [another]);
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
