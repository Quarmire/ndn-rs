//! Test vectors for readers without an agent: which of a person's trust
//! contexts counts, and whether a packet counts by the list of what stood
//! before (`docs/specs/trust-context.md` §3.3.15, §5.2). They are files any
//! language can read, `corpus/reader-contexts.json` and
//! `corpus/reader-lists.json`; this makes them, always the same, and checks
//! what ndn-rs itself can judge. `WRITE_VECTORS=1` writes them anew.

use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::roles::namespace_schema;
use ndn_packet::encode::DataBuilder;
use ndn_packet::meta_info::ContentType;
use ndn_packet::{Data, Name, NameComponent, SignatureType};
use ndn_security::safe_data::TrustPath;
use ndn_security::self_certifying::self_certifying_name;
use ndn_security::stood::{AskedDigest, BuiltList, Fill, Listing, ShownDigest, StoodLists, build};
use ndn_security::{
    CertCache, Certificate, EcdsaP256Signer, Ed25519Signer, KeyRole, Keyring, RevocationCut,
    SignedTrustContext, Signer, TrustError, ValidationResult, Validator, public_key_digest,
};
use serde::Serialize;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|b| format!("{b:02x}")).collect()
}

/// The file `name` is what `made` writes.
fn is_file(name: &str, made: &impl Serialize) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus")
        .join(name);
    let made = serde_json::to_string_pretty(made).unwrap() + "\n";
    if std::env::var_os("WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &made).unwrap();
    }
    let kept = std::fs::read_to_string(&path).unwrap();
    assert!(
        kept == made,
        "{name} isn't what is made here: readers elsewhere go by it"
    );
}

#[derive(Serialize)]
struct Packet {
    name: &'static str,
    wire: String,
}

/// A key by its seed: 32 times that octet. The hardware's are P-256.
#[derive(Clone, Copy, PartialEq)]
enum Key {
    Ed(u8),
    P256(u8),
}

const FIRST: Key = Key::Ed(1);
const KIT: Key = Key::Ed(2);
const NEW: Key = Key::Ed(3);
const SECOND_KIT: Key = Key::Ed(7);
const NEWER: Key = Key::Ed(4);
const THIEF: Key = Key::Ed(9);
const THIEFS_KIT: Key = Key::Ed(8);
const YUBI_ROOT: Key = Key::P256(5);
const YUBI_KIT: Key = Key::P256(6);

fn person() -> Name {
    let Key::Ed(seed) = FIRST else { unreachable!() };
    let first = Ed25519Signer::from_seed(&[seed; 32], n("/x"));
    self_certifying_name(&first.public_key_bytes())
}

impl Key {
    fn name(self) -> Name {
        let id = match self {
            Self::Ed(seed) => format!("k{seed}"),
            Self::P256(seed) => format!("p{seed}"),
        };
        person().append("KEY").append(id)
    }

    fn signer(self) -> Box<dyn Signer> {
        match self {
            Self::Ed(seed) => Box::new(Ed25519Signer::from_seed(&[seed; 32], self.name())),
            Self::P256(seed) => {
                Box::new(EcdsaP256Signer::from_seed(&[seed; 32], self.name()).unwrap())
            }
        }
    }

    fn anchor(self) -> Certificate {
        let signer = self.signer();
        let name = self.name().append("self").append_version(1);
        let public = signer.public_key().unwrap();
        certificate(&name, &public, signer.as_ref())
    }

    /// As [`ndn_security::Kits`] tells keys.
    fn digest(self) -> String {
        hex(&public_key_digest(&self.anchor().public_key))
    }
}

fn certificate(name: &Name, public: &[u8], by: &dyn Signer) -> Certificate {
    let wire = ndn_security::encode_cert_data(name, public, by, 0, u64::MAX);
    let wire = futures::executor::block_on(wire).unwrap();
    Certificate::decode(&Data::decode(wire).unwrap()).unwrap()
}

/// Version `version` of the person's context with these roots and kits,
/// signed by `by`. `ends`: a device it revokes, which tells two versions of
/// one number apart.
fn context(version: u64, roots: &[Key], kits: &[Key], by: Key, ends: &str) -> Data {
    let mut ctx = SignedTrustContext::hierarchical(person()).with_version(version);
    for kit in kits {
        ctx = ctx.with_key_role(KeyRole::RECOVERY_ANCHOR, kit.name());
    }
    if !ends.is_empty() {
        let device = person().append("member").append(ends);
        ctx = ctx.with_revocation(device.append("KEY").append("1"));
    }
    for key in roots.iter().chain(kits) {
        assert!(ctx.add_anchor(key.anchor()));
    }
    let data = ctx.sign_into_data(by.signer().as_ref()).unwrap();
    let opened = futures::executor::block_on(SignedTrustContext::open_signed(&data));
    assert!(opened.is_ok(), "one of its own anchors signed it");
    data
}

/// What a reader remembers of a person.
#[derive(Clone, Serialize)]
struct Memory {
    /// The context it goes by.
    context: &'static str,
    /// The kits that count there: SHA-256 of their public keys, as a
    /// certificate carries them.
    kits_that_count: Vec<String>,
    /// Whether a kit was listed there or before.
    ever_a_kit: bool,
    /// The number of the last recovery on its line; 0: none.
    last_recovery: u64,
}

fn memory(context: &'static str, kits: &[Key], ever: bool, last_recovery: u64) -> Memory {
    Memory {
        context,
        kits_that_count: kits.iter().map(|k| k.digest()).collect(),
        ever_a_kit: ever,
        last_recovery,
    }
}

/// `outcome` is one of three:
/// - `counts`: the context `context` counts;
/// - `cant-be-told`: nothing of the person's counts, for who comes first;
/// - `nothing-counts-memory-kept`: nothing counts, and what was remembered
///   stays remembered as it was.
#[derive(Serialize)]
struct Verdict {
    outcome: &'static str,
    context: Option<&'static str>,
}

fn counts(context: &'static str) -> Verdict {
    Verdict {
        outcome: "counts",
        context: Some(context),
    }
}

fn cant_be_told() -> Verdict {
    Verdict {
        outcome: "cant-be-told",
        context: None,
    }
}

fn nothing_counts() -> Verdict {
    Verdict {
        outcome: "nothing-counts-memory-kept",
        context: None,
    }
}

#[derive(Serialize)]
struct ContextCase {
    name: &'static str,
    why: &'static str,
    /// What lies there, in no order.
    there: Vec<&'static str>,
    /// Lie there as well: that many contexts made of a packet by a stranger's
    /// key. Each is that packet with another version in its name, from
    /// `first_version` on, signed anew with the Ed25519 key of that seed.
    #[serde(skip_serializing_if = "Option::is_none")]
    strangers: Option<Strangers>,
    remembered: Option<Memory>,
    expected: Verdict,
    /// What is remembered afterwards; `null`: nothing.
    remembered_then: Option<Memory>,
    /// Of a reader that can't check a P-256 signature, where that differs.
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_without_p256: Option<Verdict>,
}

#[derive(Serialize)]
struct Strangers {
    like: &'static str,
    count: u64,
    first_version: u64,
    seed: String,
}

#[derive(Serialize)]
struct ContextVectors {
    about: Vec<&'static str>,
    person: String,
    contexts: Vec<Packet>,
    cases: Vec<ContextCase>,
}

fn contexts() -> Vec<(&'static str, Data)> {
    let both = [FIRST, NEW];
    let mut forged = context(90, &[THIEF], &[YUBI_KIT], YUBI_KIT, "")
        .raw()
        .to_vec();
    // Within the signature's numbers: still well-formed DER.
    *forged.last_mut().unwrap() ^= 1;
    let forged = Data::decode(Bytes::from(forged)).unwrap();
    assert!(futures::executor::block_on(SignedTrustContext::open_signed(&forged)).is_err());
    vec![
        // Her line: a kit, a device removed, a recovery, and on.
        ("v1", context(1, &[FIRST], &[], FIRST, "")),
        ("v2-kit", context(2, &[FIRST], &[KIT], FIRST, "")),
        ("v3", context(3, &[FIRST], &[KIT], FIRST, "phone")),
        ("v4-recovery", context(4, &[NEW], &[KIT], KIT, "desk")),
        ("v5", context(5, &[NEW], &[KIT], NEW, "desk")),
        ("v70-recovery", context(70, &[NEWER], &[KIT], KIT, "laptop")),
        ("v80", context(80, &[NEWER], &[KIT], NEWER, "laptop")),
        // Somebody else with her first root.
        ("thief-v3", context(3, &[FIRST], &[KIT], FIRST, "tablet")),
        ("thief-v1000", context(1000, &[FIRST], &[KIT], FIRST, "")),
        ("thief-v1001", context(1001, &[FIRST], &[KIT], FIRST, "")),
        (
            "thief-v1000-drops-kit",
            context(1000, &[FIRST], &[], FIRST, ""),
        ),
        (
            "thief-v4-own-kit",
            context(4, &[FIRST], &[KIT, THIEFS_KIT], FIRST, ""),
        ),
        (
            "thief-v5-own-recovery",
            context(5, &[THIEF], &[THIEFS_KIT], THIEFS_KIT, ""),
        ),
        // Whose is it?
        (
            "v4-another-recovery",
            context(4, &[THIEF], &[KIT], KIT, "desk"),
        ),
        (
            "v4-destroyed-recovery",
            context(4, &both, &[KIT], KIT, "desk"),
        ),
        // Ordinary versions: two of one number, and one by the kit, which
        // brings another.
        ("v4-one", context(4, &[FIRST], &[KIT], FIRST, "tablet")),
        ("v4-two", context(4, &[FIRST], &[KIT], FIRST, "laptop")),
        (
            "v4-second-kit",
            context(4, &[FIRST], &[KIT, SECOND_KIT], KIT, "phone"),
        ),
        // Two kits, each with a recovery of its own; the first ends the other.
        (
            "v2-two-kits",
            context(2, &[FIRST], &[KIT, SECOND_KIT], FIRST, ""),
        ),
        (
            "v3-recovery-by-one-kit",
            context(3, &[NEW], &[KIT], KIT, "desk"),
        ),
        (
            "v3-recovery-by-the-other-kit",
            context(3, &[THIEF], &[KIT, SECOND_KIT], SECOND_KIT, "desk"),
        ),
        // Before she had a kit, and a line where the version that brought it
        // is missing.
        ("v3-no-kit", context(3, &[FIRST], &[], FIRST, "phone")),
        ("v6-kit", context(6, &[FIRST], &[KIT], FIRST, "phone")),
        ("v7-recovery", context(7, &[NEW], &[KIT], KIT, "desk")),
        // Hardware keys.
        ("v4-to-p256", context(4, &[YUBI_ROOT], &[KIT], KIT, "desk")),
        (
            "v5-by-p256",
            context(5, &[YUBI_ROOT], &[KIT], YUBI_ROOT, "desk"),
        ),
        ("v2-p256-kit", context(2, &[FIRST], &[YUBI_KIT], FIRST, "")),
        (
            "v3-recovery-by-p256",
            context(3, &[NEW], &[YUBI_KIT], YUBI_KIT, "desk"),
        ),
        (
            "v80-p256-kit",
            context(80, &[NEW], &[YUBI_KIT], NEW, "desk"),
        ),
        (
            "thief-v1000-p256-kit",
            context(1000, &[FIRST], &[YUBI_KIT], FIRST, ""),
        ),
        ("forged-v90-by-p256", forged),
        ("stranger", context(2, &[THIEF], &[THIEFS_KIT], THIEF, "")),
    ]
}

fn case(
    name: &'static str,
    why: &'static str,
    there: &[&'static str],
    remembered: Option<Memory>,
    expected: Verdict,
    then: Option<Memory>,
) -> ContextCase {
    ContextCase {
        name,
        why,
        there: there.to_vec(),
        strangers: None,
        remembered,
        expected,
        remembered_then: then,
        expected_without_p256: None,
    }
}

const HERS: [&str; 5] = ["v1", "v2-kit", "v3", "v4-recovery", "v5"];

fn context_cases() -> Vec<ContextCase> {
    let hers =
        |more: &[&'static str]| -> Vec<&'static str> { HERS.iter().chain(more).copied().collect() };
    let v5 = || Some(memory("v5", &[KIT], true, 4));
    let v80 = |last| Some(memory("v80", &[KIT], true, last));
    let far = || Some(memory("thief-v1000", &[KIT], true, 0));
    let far_unknown = || Some(memory("thief-v1000", &[], true, 0));
    let v3_no_kit = || Some(memory("v3-no-kit", &[], false, 0));
    let p256 = || Some(memory("v80-p256-kit", &[YUBI_KIT], true, 3));
    let mut cases = vec![
        case(
            "one-line",
            "All lie on one line, with a recovery on it: its last counts.",
            &HERS,
            None,
            counts("v5"),
            v5(),
        ),
        case(
            "fork-at-the-recovery",
            "The old root goes on with v=1000. Her kit counted before, and her recovery ends that \
             root: the number says nothing.",
            &hers(&["thief-v1000"]),
            None,
            counts("v5"),
            v5(),
        ),
        case(
            "fork-one-version-before-the-recovery",
            "The old root's line forks off at v=2, a version before her recovery's: her branch \
             contains the recovery, it needn't begin with it.",
            &hers(&["thief-v3", "thief-v1000"]),
            None,
            counts("v5"),
            v5(),
        ),
        case(
            "other-branch-dropped-the-kit",
            "She may have removed a stolen kit there, or a thief hers.",
            &hers(&["thief-v1000-drops-kit"]),
            None,
            cant_be_told(),
            None,
        ),
        case(
            "two-recoveries-by-one-kit",
            "Neither wins over the other.",
            &hers(&["v4-another-recovery"]),
            None,
            cant_be_told(),
            None,
        ),
        case(
            "other-branch-recovered-too",
            "Two kits that count, one of them stolen: whose? That one recovery ends the other's \
             kit says nothing.",
            &[
                "v1",
                "v2-two-kits",
                "v3-recovery-by-one-kit",
                "v3-recovery-by-the-other-kit",
            ],
            None,
            cant_be_told(),
            None,
        ),
        case(
            "destroyed-recovery",
            "It leaves the old root in force, so whoever has that could go on from it too.",
            &["v1", "v2-kit", "v3", "v4-destroyed-recovery", "thief-v1000"],
            None,
            cant_be_told(),
            None,
        ),
        case(
            "thiefs-own-kit-beside-her-recovery",
            "His kit came by the old root alone while there was one already, so it doesn't count; \
             her recovery ends that root.",
            &hers(&["thief-v4-own-kit", "thief-v5-own-recovery"]),
            None,
            counts("v5"),
            v5(),
        ),
        case(
            "thiefs-own-kit-alone",
            "His \"recovery\" is by a kit that is listed and doesn't count: it is never followed, \
             and whose it is can't be told here.",
            &[
                "v1",
                "v2-kit",
                "v3",
                "thief-v4-own-kit",
                "thief-v5-own-recovery",
            ],
            None,
            cant_be_told(),
            None,
        ),
        case(
            "back-from-v1000",
            "Who followed v=1000 comes back to her lower number, from the last version before the \
             fork.",
            &hers(&["thief-v1000"]),
            far(),
            counts("v5"),
            v5(),
        ),
        case(
            "not-back-to-v1001",
            "From a line with a recovery the old root leads nowhere.",
            &hers(&["thief-v1000", "thief-v1001"]),
            v5(),
            counts("v5"),
            v5(),
        ),
        case(
            "first-version-and-recovery-missing",
            "His line is the only one there. A known limit, no mistake: that she recovered can't \
             be seen here. v=1 is missing, so no kit of it is known to count.",
            &["v3", "thief-v1000"],
            None,
            counts("thief-v1000"),
            far_unknown(),
        ),
        case(
            "first-version-missing-recovery-there",
            "A recovery by a kit that is listed and not known to count is never passed over.",
            &["v3", "v4-recovery", "thief-v1000"],
            None,
            cant_be_told(),
            None,
        ),
        case(
            "v1000-and-her-recovery-alone",
            "The same with nothing else there: else v=1000 would count.",
            &["v4-recovery", "thief-v1000"],
            None,
            cant_be_told(),
            None,
        ),
        case(
            "v1000-remembered-recovery-there",
            "The recovery isn't on the remembered line, and is by a kit listed there. What was \
             remembered may be the thief's: it doesn't count, and is kept.",
            &["v3", "v4-recovery", "thief-v1000"],
            far(),
            nothing_counts(),
            far(),
        ),
        case(
            "v1000-remembered-only-the-recovery-there",
            "The same with nothing there but the recovery.",
            &["v4-recovery"],
            far(),
            nothing_counts(),
            far(),
        ),
        case(
            "v1000-remembered-from-an-unknown-start",
            "The same for who never saw v=1, so that no kit is known to count: it is enough that \
             the remembered context lists it.",
            &["v4-recovery"],
            far_unknown(),
            nothing_counts(),
            far_unknown(),
        ),
        case(
            "then-the-missing-versions-come",
            "With v=1 and the version that brought her kit it can be decided: hers.",
            &hers(&["thief-v1000"]),
            far_unknown(),
            counts("v5"),
            v5(),
        ),
        case(
            "remembered-after-the-recovery",
            "The recovery there is the last one on the remembered line: its past.",
            &["v4-recovery"],
            v5(),
            counts("v5"),
            v5(),
        ),
        case(
            "an-older-recovery-of-hers",
            "She recovered twice (v=4, v=70). The first one is older than the last on the \
             remembered line.",
            &["v4-recovery"],
            v80(70),
            counts("v80"),
            v80(70),
        ),
        case(
            "an-older-recovery-memory-from-an-agent",
            "The same when an agent gave v=80 and didn't say when the last recovery was: the \
             context's own number is taken.",
            &["v4-recovery"],
            v80(80),
            counts("v80"),
            v80(80),
        ),
        case(
            "kit-came-and-was-dropped-since",
            "Remembered from before she had a kit. The kit of the recovery was listed by v=6 and \
             dropped by v=1000, which would be gone on to: one between the two is enough.",
            &["v6-kit", "v7-recovery", "thief-v1000-drops-kit"],
            v3_no_kit(),
            nothing_counts(),
            v3_no_kit(),
        ),
        case(
            "kit-came-and-was-dropped-first-time",
            "The same files for who comes first.",
            &["v6-kit", "v7-recovery", "thief-v1000-drops-kit"],
            None,
            cant_be_told(),
            None,
        ),
    ];
    let dropped = || Some(memory("thief-v1000-drops-kit", &[], true, 0));
    let v3 = || Some(memory("v3", &[KIT], true, 0));
    cases.extend([
        case(
            "ordinary-fork-remembered",
            "Two versions go on from the remembered one, neither is a recovery: whose is whose \
             can't be told, so what was remembered goes on counting.",
            &["v4-one", "v4-two"],
            v3(),
            counts("v3"),
            v3(),
        ),
        case(
            "destroyed-recovery-remembered",
            "Her recovery left the old root in force, so it doesn't win over v=1000, though \
             nothing is missing.",
            &["v1", "v2-kit", "v3", "v4-destroyed-recovery"],
            far(),
            nothing_counts(),
            far(),
        ),
        case(
            "remembered-line-dropped-the-kit",
            "A known limit, no mistake: who followed a version that dropped her kit stays with \
             it, until an agent or she herself says otherwise.",
            &HERS,
            dropped(),
            counts("thief-v1000-drops-kit"),
            dropped(),
        ),
        case(
            "kit-signs-an-ordinary-version",
            "Signed by the kit, but with the same roots: no recovery. The new kit counts, for one \
             that counts signed it.",
            &["v1", "v2-kit", "v3", "v4-second-kit"],
            None,
            counts("v4-second-kit"),
            Some(memory("v4-second-kit", &[KIT, SECOND_KIT], true, 0)),
        ),
    ]);
    cases.push(ContextCase {
        strangers: Some(Strangers {
            like: "stranger",
            count: 1025,
            first_version: 2,
            seed: hex(&[9; 32]),
        }),
        ..case(
            "a-thousand-strangers",
            "None of her contexts lists the key that signed them: they go before any limit is \
             looked at.",
            &HERS,
            None,
            counts("v5"),
            v5(),
        )
    });
    cases.push(ContextCase {
        expected_without_p256: Some(cant_be_told()),
        ..case(
            "p256-root",
            "She recovered to a root on a hardware key, which signs from then on.",
            &[
                "v1",
                "v2-kit",
                "v3",
                "v4-to-p256",
                "v5-by-p256",
                "thief-v1000",
            ],
            None,
            counts("v5-by-p256"),
            Some(memory("v5-by-p256", &[KIT], true, 4)),
        )
    });
    cases.push(ContextCase {
        expected_without_p256: Some(cant_be_told()),
        ..case(
            "p256-kit",
            "Her kit is on a hardware key and signed the recovery.",
            &[
                "v1",
                "v2-p256-kit",
                "v3-recovery-by-p256",
                "v80-p256-kit",
                "thief-v1000-p256-kit",
            ],
            None,
            counts("v80-p256-kit"),
            p256(),
        )
    });
    cases.push(ContextCase {
        expected_without_p256: Some(nothing_counts()),
        ..case(
            "forged-recovery-naming-a-p256-kit",
            "Anybody can name her hardware kit as the signer: a bad signature is no recovery, \
             whatever its number. A reader that can't check P-256 must take it for one, so \
             anybody can switch that reader off without any key: check P-256.",
            &["forged-v90-by-p256"],
            p256(),
            counts("v80-p256-kit"),
            p256(),
        )
    });
    cases
}

/// Which context counts, for a reader that finds several beside the data.
#[test]
fn which_context_counts() {
    let contexts = contexts();
    let cases = context_cases();
    for case in &cases {
        let known = |name: &&str| contexts.iter().any(|(n, _)| n == name);
        let remembered = case.remembered.iter().map(|m| m.context);
        for name in case.there.iter().copied().chain(remembered) {
            assert!(known(&name), "{name}");
        }
    }
    is_file(
        "reader-contexts.json",
        &ContextVectors {
            about: vec![
                "Which of a person's trust contexts counts for a reader without the person's \
                 agent: ndn-rs docs/specs/trust-context.md 5.2.",
                "contexts: Data packets, hex. The name of the person proves the first root: \
                 SHA-256 of its public key.",
                "cases: what lies there, what the reader remembers (null: it comes for the first \
                 time), what counts then, and what is to be remembered afterwards.",
                "outcome: counts (that context), cant-be-told (nothing counts, first time), \
                 nothing-counts-memory-kept (nothing counts, and the memory stays as it was).",
                "expected_without_p256: the outcome for a reader that can't check a P-256 \
                 signature, where it is another; it then remembers what it did before.",
            ],
            person: person().to_string(),
            contexts: contexts
                .iter()
                .map(|(name, data)| Packet {
                    name,
                    wire: hex(data.raw()),
                })
                .collect(),
            cases,
        },
    );
}

const PHONE: &str = "/home/bob/member/phone/KEY/1";
const TABLET: &str = "/home/bob/member/tablet/KEY/1";

fn phone() -> Ed25519Signer {
    Ed25519Signer::from_seed(&[11; 32], n(PHONE))
}

fn keyword(word: &'static str) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(word.as_bytes()))
}

/// Version `item` of an item of file-ng's, `<ns>/shared/fng/<item>/32=v`.
fn version_of(ns: &str, item: &str, content: &[u8], by: &Ed25519Signer) -> Data {
    let name = n(ns).append("shared").append("fng").append(item);
    signed(name.append_component(keyword("v")), content, by)
}

fn signed(name: Name, content: &[u8], by: &Ed25519Signer) -> Data {
    let wire = DataBuilder::new(name, content).sign_sync(
        SignatureType::SignatureEd25519,
        Some(by.key_name()),
        |region| by.sign_sync(region).unwrap(),
    );
    Data::decode(wire).unwrap()
}

fn listing(by: &Ed25519Signer, things: &[&Data], others: u32) -> Listing {
    let mut digests: Vec<[u8; 32]> = things.iter().map(|d| d.implicit_digest()).collect();
    digests.extend((0..others).map(|i| public_key_digest(&i.to_be_bytes())));
    Listing {
        key: by.key_name().clone(),
        sig_type: SignatureType::SignatureEd25519,
        public_key: Bytes::copy_from_slice(&by.public_key_bytes()),
        lost_at: 1_790_000_000_000,
        digests,
    }
}

fn list(version: u64, keys: Vec<Listing>) -> BuiltList {
    let fill = Fill::new([1; 32]);
    build(&n("/home/bob"), version, keys, vec![], &fill).unwrap()
}

/// `list` of two keys with their entries in the wrong order.
fn out_of_order(mut list: BuiltList) -> BuiltList {
    let index = Data::decode(list.packets[0].clone()).unwrap();
    let content = index.content().unwrap().clone();
    let mut r = ndn_tlv::TlvReader::new(content.clone());
    r.read_tlv().unwrap();
    let (first, second) = content.split_at(content.len() - r.remaining());
    r.read_tlv().unwrap();
    assert_eq!(r.remaining(), 0, "two entries");
    let wire = DataBuilder::new((*index.name).clone(), &[second, first].concat());
    list.packets[0] = wire.sign_digest_sha256();
    list.root = full_name(&list.packets[0]);
    list
}

/// Version `version` of `/home/bob`, which ended the key of `by` and names
/// `list`.
fn bobs(version: u64, by: &Ed25519Signer, list: Option<&BuiltList>) -> Data {
    let root = Ed25519Signer::from_seed(&[12; 32], n("/home/bob/KEY/root"));
    let name = n("/home/bob/KEY/root/self").append_version(1);
    let anchor = certificate(&name, &root.public_key_bytes(), &root);
    let mut cut = RevocationCut::new(by.key_name().clone());
    cut.set_key_digest(public_key_digest(&by.public_key_bytes()));
    cut.set_lost_at(1_790_000_000_000);
    let schema = namespace_schema(&n("/home/bob")).unwrap().blobs();
    let ctx = SignedTrustContext::hierarchical(n("/home/bob"))
        .with_ca_endpoint(n("/home/bob/CA"))
        .with_version(version)
        .with_schema_blobs(schema)
        .unwrap()
        .schema_authoritative()
        .with_revocation(by.key_name().clone())
        .with_revocation_cut(cut)
        .with_stood_before(list.map(|l| l.root.clone()))
        .unwrap();
    assert!(ctx.add_anchor(anchor));
    ctx.sign_into_data(&root).unwrap()
}

/// `outcome` is one of five:
/// - `this-packet-only`: the packet counts, and nothing else its key signs;
/// - `listed-elsewhere`: the same for a name under another person's: the
///   app's own rule on who may write there must follow, no schema does;
/// - `revoked`: its key is, and it doesn't count;
/// - `not-by-the-list`: its key isn't revoked. The list says nothing, and the
///   packet is judged as any other;
/// - `cant-be-told`: not before the list packet `missing` is there.
#[derive(Serialize)]
struct ListCase {
    name: &'static str,
    why: &'static str,
    /// The context that counts for the person whose key signed.
    context: &'static str,
    packet: &'static str,
    /// The list packets that are there.
    there: Vec<String>,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    missing: Option<String>,
}

#[derive(Serialize)]
struct ListVectors {
    about: Vec<&'static str>,
    contexts: Vec<Packet>,
    /// By their full names, as a URI.
    list_packets: Vec<ListPacket>,
    packets: Vec<Packet>,
    cases: Vec<ListCase>,
}

#[derive(Clone, Serialize)]
struct ListPacket {
    name: String,
    wire: String,
}

/// Of a [`ListCase`]: its name, why, the context, the packet, what is there,
/// the outcome, and what is missing.
type Row<'a> = (
    &'a str,
    &'a str,
    &'a str,
    &'a str,
    Vec<Name>,
    &'a str,
    Option<Name>,
);

fn full_name(wire: &Bytes) -> Name {
    let data = Data::decode(wire.clone()).unwrap();
    let digest = data.implicit_digest();
    data.name.as_ref().clone().append_implicit_digest(digest)
}

/// Whether a packet counts by the list, for a reader that has the context and
/// the list's packets beside it.
#[tokio::test]
async fn whether_a_packet_is_listed() {
    let phone = phone();
    let thief = Ed25519Signer::from_seed(&[13; 32], n(PHONE));
    let tablet = Ed25519Signer::from_seed(&[14; 32], n(TABLET));
    let listed = version_of("/home/bob", "k3f9t2m8q1zc", b"listed", &phone);
    let unlisted = version_of("/home/bob", "k3f9t2m8q1zc", b"not listed", &phone);
    let later = version_of("/home/bob", "k3f9t2m8q1zc", b"listed later", &phone);
    let alices = version_of("/home/alice", "p4wz8n1c6hte", b"by Bob", &phone);
    let of_an_alias = signed(
        n("/home/bob/shared/fng")
            .append_component(keyword("alias"))
            .append("trip-plan")
            .append_component(keyword("v")),
        b"an alias",
        &phone,
    );
    let forged = version_of("/home/bob", "k3f9t2m8q1zc", b"forged", &thief);
    let log = signed(
        n("/home/bob/member/phone")
            .append_component(keyword("log"))
            .append_sequence_num(1),
        b"no app's name",
        &phone,
    );
    let key_packet = DataBuilder::new(n("/home/bob/shared/a-key"), b"x")
        .content_type(ContentType::Key)
        .sign_sync(
            SignatureType::SignatureEd25519,
            Some(phone.key_name()),
            |region| phone.sign_sync(region).unwrap(),
        );
    let key_packet = Data::decode(key_packet).unwrap();

    let fng = || n("/home/bob/shared/fng");
    let in_the_middle = signed(
        fng()
            .append("k3f9t2m8q1zc")
            .append_component(keyword("v"))
            .append("more"),
        b"32=v isn't last",
        &phone,
    );
    let bare_alias = signed(
        fng().append_component(keyword("alias")).append("trip-plan"),
        b"32=alias, and no version",
        &phone,
    );
    let key_in_name = signed(
        fng()
            .append("KEY")
            .append("1")
            .append_component(keyword("v")),
        b"KEY in the name",
        &phone,
    );
    let under_ca = signed(
        n("/home/bob/CA/x").append_component(keyword("v")),
        b"under the CA",
        &phone,
    );

    let old = [
        &listed,
        &alices,
        &of_an_alias,
        &forged,
        &log,
        &key_packet,
        &in_the_middle,
        &bare_alias,
        &key_in_name,
        &under_ca,
    ];
    // More than a leaf holds, so that the tree has a root of its own.
    let first = list(2, vec![listing(&phone, &old, 250)]);
    let more: Vec<&Data> = old.iter().copied().chain([&later]).collect();
    let second = list(3, vec![listing(&phone, &more, 250)]);
    let both = vec![listing(&phone, &[&listed], 0), listing(&tablet, &[], 0)];
    let broken = out_of_order(list(7, both));
    let contexts = vec![
        ("bob-v2", bobs(2, &phone, Some(&first))),
        ("bob-v3", bobs(3, &phone, Some(&second))),
        ("bob-v4-no-list", bobs(4, &phone, None)),
        ("bob-v5-ends-another", bobs(5, &tablet, Some(&second))),
        (
            "bob-v6-ends-another-public-key",
            bobs(6, &thief, Some(&first)),
        ),
        ("bob-v7-broken-index", bobs(7, &phone, Some(&broken))),
    ];
    let packets = vec![
        ("listed", listed),
        ("not-listed", unlisted),
        ("listed-later", later),
        ("under-alices-name", alices),
        ("alias", of_an_alias),
        ("forged", forged),
        ("no-apps-name", log),
        ("key-packet", key_packet),
        ("v-in-the-middle", in_the_middle),
        ("alias-without-v", bare_alias),
        ("key-in-the-name", key_in_name),
        ("under-the-ca", under_ca),
    ];
    let lists = [&first, &second, &broken];
    let all: Vec<&Bytes> = lists.iter().flat_map(|l| &l.packets).collect();

    // The packets from a tree's root to the leaf of `listed`.
    let public = public_key_digest(&phone.public_key_bytes());
    let asked = |data: &Data| AskedDigest {
        key: phone.key_name().clone(),
        public_key: public,
        digest: data.implicit_digest(),
    };
    let context_of = |name: &str| {
        let (_, data) = contexts.iter().find(|(n, _)| *n == name).unwrap();
        let opened = futures::executor::block_on(SignedTrustContext::open_signed(data));
        opened.unwrap().0
    };
    let whole = StoodLists::default();
    for wire in &first.packets {
        whole.insert(&Data::decode(wire.clone()).unwrap()).unwrap();
    }
    let shown = whole.shown(&context_of("bob-v2"), &[asked(&packets[0].1)]);
    let ShownDigest::Listed(path) = &shown.answers[0] else {
        panic!("{:?}", shown.answers[0]);
    };
    assert_eq!((shown.index.len(), path.len()), (1, 2));
    let names = |list: &BuiltList| -> Vec<Name> { list.packets.iter().map(full_name).collect() };
    let (index, leaf) = (full_name(&first.packets[0]), path[1].name.clone());
    assert_eq!(index, shown.index[0].name);
    let enough = vec![index.clone(), path[0].name.clone(), leaf.clone()];
    let no_leaf = vec![index.clone(), path[0].name.clone()];
    let without =
        |gone: &Name| -> Vec<Name> { names(&first).into_iter().filter(|n| n != gone).collect() };

    let good = "this-packet-only";
    let cases: Vec<Row> = vec![
        (
            "listed",
            "The version of an item, listed.",
            "bob-v2",
            "listed",
            names(&first),
            good,
            None,
        ),
        (
            "listed-with-its-path-alone",
            "The index and the packets from the tree's root to its leaf are enough.",
            "bob-v2",
            "listed",
            enough,
            good,
            None,
        ),
        (
            "alias",
            "A version of an item with 32=alias in its name.",
            "bob-v2",
            "alias",
            names(&first),
            good,
            None,
        ),
        (
            "not-listed",
            "Another version of the same item, by the same key: a yes for one packet is no yes \
             for its key.",
            "bob-v2",
            "not-listed",
            names(&first),
            "revoked",
            None,
        ),
        (
            "leaf-missing",
            "The packet that would say isn't there: never \"revoked\".",
            "bob-v2",
            "listed",
            without(&leaf),
            "cant-be-told",
            Some(leaf.clone()),
        ),
        (
            "index-missing",
            "The same for the index, whatever else is there.",
            "bob-v2",
            "listed",
            without(&index),
            "cant-be-told",
            Some(index.clone()),
        ),
        (
            "index-of-another-version",
            "Only the index that the context names counts, and it isn't there.",
            "bob-v2",
            "listed",
            names(&second),
            "cant-be-told",
            Some(index),
        ),
        (
            "listed-by-a-later-version-only",
            "Both lists are there; the context that counts names the first.",
            "bob-v2",
            "listed-later",
            names(&first).into_iter().chain(names(&second)).collect(),
            "revoked",
            None,
        ),
        (
            "listed-later",
            "The same packet where the later version counts.",
            "bob-v3",
            "listed-later",
            names(&second),
            good,
            None,
        ),
        (
            "no-list",
            "The context that counts names none, whatever lies there.",
            "bob-v4-no-list",
            "listed",
            names(&second),
            "revoked",
            None,
        ),
        (
            "under-anothers-name",
            "Bob's key signed it under Alice's name. It is looked for in Bob's context; whether \
             Bob may write there is the app's to say.",
            "bob-v2",
            "under-alices-name",
            names(&first),
            "listed-elsewhere",
            None,
        ),
        (
            "forged",
            "Its digest is listed, but another key signed it under that key's name.",
            "bob-v2",
            "forged",
            names(&first),
            "revoked",
            None,
        ),
        (
            "forged-and-leaf-missing",
            "The same without the tree's leaves: the signature is looked at first, so nothing is \
             waited for. Else anybody could make a reader wait, and fetch.",
            "bob-v2",
            "forged",
            no_leaf,
            "revoked",
            None,
        ),
        (
            "no-apps-name",
            "Listed, but its name isn't one apps give (32=log).",
            "bob-v2",
            "no-apps-name",
            names(&first),
            "revoked",
            None,
        ),
        (
            "key-packet",
            "Listed, but its ContentType is KEY: a list makes no key.",
            "bob-v2",
            "key-packet",
            names(&first),
            "revoked",
            None,
        ),
        (
            "v-in-the-middle",
            "Listed, but 32=v is not the last component.",
            "bob-v2",
            "v-in-the-middle",
            names(&first),
            "revoked",
            None,
        ),
        (
            "alias-without-v",
            "Listed, but 32=alias stands only in the name of a version.",
            "bob-v2",
            "alias-without-v",
            names(&first),
            "revoked",
            None,
        ),
        (
            "key-in-the-name",
            "Listed, but KEY is in its name.",
            "bob-v2",
            "key-in-the-name",
            names(&first),
            "revoked",
            None,
        ),
        (
            "under-the-ca",
            "Listed, but under the CA's name.",
            "bob-v2",
            "under-the-ca",
            names(&first),
            "revoked",
            None,
        ),
        (
            "living-key",
            "The packet is listed, but this context doesn't end its key: a list vouches for no \
             living key.",
            "bob-v5-ends-another",
            "listed",
            names(&second),
            "not-by-the-list",
            None,
        ),
        (
            "cut-names-another-public-key",
            "The context ends that key's name with a cut naming another public key than the \
             list's entry.",
            "bob-v6-ends-another-public-key",
            "listed",
            names(&first),
            "revoked",
            None,
        ),
        (
            "index-out-of-order",
            "The index has two keys in the wrong order: it lists nothing at all, and nothing is \
             missing.",
            "bob-v7-broken-index",
            "listed",
            names(&broken),
            "revoked",
            None,
        ),
    ];

    for (name, _, context, packet, there, outcome, missing) in &cases {
        let ctx = context_of(context);
        let (_, data) = packets.iter().find(|(n, _)| n == packet).unwrap();
        let certs = Arc::new(CertCache::new());
        for wire in all.iter().filter(|w| there.contains(&full_name(w))) {
            let part = Data::decode((*wire).clone()).unwrap();
            // The broken one is refused, and held as what its digest names.
            let _ = certs.stood().insert(&part);
        }
        if *outcome == "listed-elsewhere" {
            let shown = certs.stood().shown(&ctx, &[asked(data)]);
            assert!(matches!(shown.answers[0], ShownDigest::Listed(_)), "{name}");
            continue;
        }
        let keyring = Arc::new(Keyring::new());
        keyring.adopt(Arc::new(ctx)).unwrap();
        let v = Validator::with_keyring(keyring, certs, None, 5);
        let (result, lacks) = v.validate_durable_cached(data).await;
        let stands = matches!(&result, ValidationResult::Valid(safe)
            if matches!(safe.trust_path(), TrustPath::StoodBefore { .. }));
        let lacks = lacks.map(|name| (*name).clone());
        match *outcome {
            "this-packet-only" => assert!(stands, "{name}: {result:?}"),
            "cant-be-told" => assert_eq!(&lacks, missing, "{name}: {result:?}"),
            _ => {
                let revoked = matches!(
                    result,
                    ValidationResult::Invalid(TrustError::Revoked { .. })
                );
                // No certificate is held here, so what isn't listed waits for
                // that, which ndn-rs would then refuse as revoked.
                let list = lacks
                    .as_ref()
                    .is_some_and(ndn_security::stood::is_stood_part);
                assert!(!stands && !list, "{name}: {result:?}");
                assert!(revoked || lacks.is_some(), "{name}: {result:?}");
            }
        }
    }

    let mut list_packets: Vec<ListPacket> = Vec::new();
    for wire in &all {
        let name = full_name(wire).to_string();
        if !list_packets.iter().any(|p| p.name == name) {
            list_packets.push(ListPacket {
                name,
                wire: hex(wire),
            });
        }
    }
    let as_packets = |of: &[(&'static str, Data)]| -> Vec<Packet> {
        let packet = |(name, data): &(&'static str, Data)| Packet {
            name,
            wire: hex(data.raw()),
        };
        of.iter().map(packet).collect()
    };
    is_file(
        "reader-lists.json",
        &ListVectors {
            about: vec![
                "Whether a packet of a revoked key counts by the trust context's list of what \
                 stood before: ndn-rs docs/specs/trust-context.md 3.3.15.",
                "contexts, list_packets, packets: Data packets, hex. Each case's context is the \
                 one that counts for the person whose key signed; which that is, \
                 reader-contexts.json is about.",
                "outcome: this-packet-only (it counts, and nothing else of its key), \
                 listed-elsewhere (the same under another person's name: the app's own rule on \
                 who may write there must follow), revoked (it doesn't count), not-by-the-list \
                 (its key isn't revoked: judge it as any other), cant-be-told (missing: the list \
                 packet that would say).",
                "What binds is whether the list lets the packet count: yes, no, or can't be told. \
                 Which reason a reader gives for a no (revoked, a bad signature, the name) is its \
                 own.",
            ],
            contexts: as_packets(&contexts),
            list_packets,
            packets: as_packets(&packets),
            cases: cases
                .into_iter()
                .map(
                    |(name, why, context, packet, there, outcome, missing)| ListCase {
                        name,
                        why,
                        context: contexts.iter().find(|(n, _)| *n == context).unwrap().0,
                        packet: packets.iter().find(|(n, _)| *n == packet).unwrap().0,
                        there: there.iter().map(Name::to_string).collect(),
                        outcome,
                        missing: missing.map(|n| n.to_string()),
                    },
                )
                .collect(),
        },
    );
}
