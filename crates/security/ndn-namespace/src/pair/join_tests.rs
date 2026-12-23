//! The joiner's checks of a pairing record (SHAPES-R2R3 S5, `docs/specs/pairing.md` §6.2): their
//! order (c49), the refusal each says, and what a code given to `pair` must be.

use std::net::SocketAddr;

use bytes::Bytes;
use ndn_cert::report::NextStep;
use ndn_packet::{Data, Name};
use ndn_pair_code::{Contact, HintCandidate, HintKind, LinkHint, ShortCode};
use ndn_security::{
    AdvertisedRelay, Certificate, Ed25519Signer, SignedTrustContext, Signer, anchor_fingerprint,
    encode_cert_data,
};

use super::ca::{ResolveFuture, Resolver};
use super::join::{Held, RelayDial, read_code, verify};
use super::wire::{
    PairGone, PairGoneReason, PairHint, PairMode, PairRecord, PairRole, sign_record,
};
use super::{hint_record_name, pairing_code};
use crate::code;

const S: [u8; 16] = [7; 16];
const NOW: u64 = 1_800_000_000;
const HOUR_NS: u64 = 3_600_000_000_000;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

fn contact() -> SocketAddr {
    "192.0.2.7:6363".parse().unwrap()
}

fn relay_key() -> [u8; 32] {
    [0x52; 32]
}

/// A resolver that resolves nothing (every relay endpoint here is an address).
struct NoDns;

impl Resolver for NoDns {
    fn resolve<'a>(&'a self, endpoint: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move { Err(format!("{endpoint}: no DNS in this test")) })
    }
}

fn now_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

async fn certificate(key: &Name, public: [u8; 32], issuer: &Ed25519Signer, id: &str) -> Bytes {
    certificate_valid(
        key,
        public,
        issuer,
        id,
        now_ns() - HOUR_NS,
        now_ns() + 24 * HOUR_NS,
    )
    .await
}

async fn certificate_valid(
    key: &Name,
    public: [u8; 32],
    issuer: &Ed25519Signer,
    id: &str,
    from: u64,
    until: u64,
) -> Bytes {
    let name = ndn_security::cert_name::new_cert_name(key, id);
    encode_cert_data(&name, &public, issuer, from, until)
        .await
        .unwrap()
}

/// A namespace as `ndn-cert` makes one, from seeds: the root anchor, the CA `/<ns>/CA` it
/// certified, and its trust context (version 1) listing `relays`.
struct Ns {
    name: Name,
    root: Ed25519Signer,
    anchor: [u8; 32],
    ca: Ed25519Signer,
    ca_cert: Bytes,
    context: Bytes,
}

async fn namespace(name: &str, seed: u8, relays: Vec<AdvertisedRelay>) -> Ns {
    let name = n(name);
    let root = Ed25519Signer::from_seed(&[seed; 32], name.clone().append("KEY").append("root"));
    let root_cert = certificate(root.key_name(), root.public_key_bytes(), &root, "self").await;
    let ca = Ed25519Signer::from_seed(
        &[seed.wrapping_add(1); 32],
        name.clone().append("CA").append("KEY").append("ca"),
    );
    let ca_cert = certificate(ca.key_name(), ca.public_key_bytes(), &root, "NA").await;
    let anchor_cert = Certificate::decode(&Data::decode(root_cert).unwrap()).unwrap();
    let anchor = anchor_fingerprint(&anchor_cert);
    let schema = ndn_cert::namespace_schema(&name).unwrap();
    let ctx = SignedTrustContext::hierarchical(name.clone())
        .with_schema_blobs(schema.blobs())
        .unwrap()
        .schema_authoritative()
        .with_ca_endpoint(name.clone().append("CA"))
        .with_relays(relays)
        .with_version(1);
    assert!(ctx.add_anchor(anchor_cert));
    let context = ctx.sign_into_data_async(&root).await.unwrap().raw().clone();
    Ns {
        name,
        root,
        anchor,
        ca,
        ca_cert,
        context,
    }
}

fn vps() -> AdvertisedRelay {
    AdvertisedRelay {
        device: n("/ann/node/vps"),
        key: Some(relay_key()),
        endpoints: vec![contact().to_string()],
        preference: 0,
    }
}

async fn ann() -> Ns {
    namespace("/ann", 10, vec![vps()]).await
}

impl Ns {
    fn ca_prefix(&self) -> Name {
        self.name.clone().append("CA")
    }

    /// The code for this namespace's CA, with `contact`.
    fn code(&self) -> ShortCode {
        pairing_code(
            self.ca_prefix(),
            Contact::Address(contact()),
            S,
            &self.anchor,
        )
    }

    fn asked(&self) -> Name {
        hint_record_name(&self.ca_prefix(), &S)
    }

    fn hint(&self, until: u64) -> PairHint {
        PairHint {
            until,
            role: PairRole::Member,
            mode: PairMode::TokenThenApproval,
            device: Some(ndn_packet::NameComponent::generic(Bytes::from_static(
                b"phone",
            ))),
            context: self.context.clone(),
            ca_cert: self.ca_cert.clone(),
            link: None,
            lineage: Vec::new(),
        }
    }

    async fn signed(&self, name: Name, record: &PairRecord, by: &dyn Signer) -> Data {
        Data::decode(sign_record(name, record, by).await.unwrap()).unwrap()
    }

    /// The genuine open record.
    async fn record(&self) -> Data {
        self.signed(
            self.asked(),
            &PairRecord::Hint(self.hint(NOW + 300)),
            &self.ca,
        )
        .await
    }
}

/// The first failing check of `data` for `code`, with what it says.
async fn first_failing(
    code: &ShortCode,
    data: &Data,
    held: &Held,
) -> Result<RelayDial, (u8, crate::TrustRefusal)> {
    verify(code, data, held, &NoDns, NOW)
        .await
        .map(|v| v.relay)
        .map_err(|r| (r.check, r.refusal))
}

/// c49: a corpus of bad records, each with the first check of §6.2 it fails; a record with
/// several faults fails at the first of them.
#[tokio::test]
async fn c49_refusal_order() {
    let ann = ann().await;
    let other = namespace("/ann", 40, vec![vps()]).await;
    let code = ann.code();
    let asked = ann.asked();
    let none = Held::default();
    let hint = |until| PairRecord::Hint(ann.hint(until));
    let forger = Ed25519Signer::from_seed(&[0x99; 32], ann.ca.key_name().clone());

    let mut corpus: Vec<(&str, Data, Held, u8, &str)> = Vec::new();
    // 1: named otherwise, and also signed by another key: the name is judged first.
    corpus.push((
        "another name",
        ann.signed(n("/ann/CA/32=hint/other"), &hint(NOW + 300), &forger)
            .await,
        Held::default(),
        1,
        code::PAIR_HINT_DAMAGED.code,
    ));
    // 2: content that is no record; a context whose signature is broken.
    let garbage = ndn_packet::encode::DataBuilder::new(asked.clone(), b"not a record")
        .sign_fallible(ann.ca.sig_type(), Some(ann.ca.key_name()), |region| {
            let region = region.to_vec();
            let ca = &ann.ca;
            async move { ca.sign(&region).await }
        })
        .await
        .unwrap();
    corpus.push((
        "not a record",
        Data::decode(garbage).unwrap(),
        Held::default(),
        2,
        code::PAIR_HINT_DAMAGED.code,
    ));
    let mut broken = ann.context.to_vec();
    let last = broken.len() - 1;
    broken[last] ^= 0xFF;
    let mut bad_ctx = ann.hint(NOW + 300);
    bad_ctx.context = Bytes::from(broken);
    corpus.push((
        "context not self-signed",
        ann.signed(asked.clone(), &PairRecord::Hint(bad_ctx), &ann.ca)
            .await,
        Held::default(),
        2,
        code::PAIR_HINT_DAMAGED.code,
    ));
    // 3: another root's context (the same namespace name), its own CA, expired too.
    corpus.push((
        "another anchor",
        other
            .signed(
                asked.clone(),
                &PairRecord::Hint(other.hint(NOW - 1)),
                &other.ca,
            )
            .await,
        Held::default(),
        3,
        code::PAIR_ANCHOR_MISMATCH.code,
    ));
    // 4: a CA certificate from another root; an expired one; one not named /<ns>/CA/KEY.
    let mut foreign = ann.hint(NOW + 300);
    foreign.ca_cert = other.ca_cert.clone();
    corpus.push((
        "CA certificate of another root",
        ann.signed(asked.clone(), &PairRecord::Hint(foreign), &other.ca)
            .await,
        Held::default(),
        4,
        code::PAIR_CA_NOT_CERTIFIED.code,
    ));
    let mut lapsed = ann.hint(NOW + 300);
    lapsed.ca_cert = certificate_valid(
        ann.ca.key_name(),
        ann.ca.public_key_bytes(),
        &ann.root,
        "NA",
        now_ns() - 48 * HOUR_NS,
        now_ns() - 24 * HOUR_NS,
    )
    .await;
    corpus.push((
        "expired CA certificate",
        ann.signed(asked.clone(), &PairRecord::Hint(lapsed), &ann.ca)
            .await,
        Held::default(),
        4,
        code::PAIR_CA_NOT_CERTIFIED.code,
    ));
    let device = Ed25519Signer::from_seed(&[0x77; 32], n("/ann/member/tab/KEY/k"));
    let mut misnamed = ann.hint(NOW + 300);
    misnamed.ca_cert = certificate(
        device.key_name(),
        device.public_key_bytes(),
        &ann.root,
        "NA",
    )
    .await;
    corpus.push((
        "a device's certificate as the CA's",
        ann.signed(asked.clone(), &PairRecord::Hint(misnamed), &device)
            .await,
        Held::default(),
        4,
        code::PAIR_CA_NOT_CERTIFIED.code,
    ));
    // 5: signed by a key that is not the certificate's (and past its expiry too).
    corpus.push((
        "forged signature",
        ann.signed(asked.clone(), &hint(NOW - 1), &forger).await,
        Held::default(),
        5,
        code::PAIR_HINT_DAMAGED.code,
    ));
    // 6: past U; a contact that is no listed relay with a key.
    corpus.push((
        "expired code",
        ann.signed(asked.clone(), &hint(NOW), &ann.ca).await,
        Held::default(),
        6,
        code::PAIR_EXPIRED.code,
    ));
    let keyless = namespace("/ann", 10, vec![AdvertisedRelay { key: None, ..vps() }]).await;
    corpus.push((
        "relay without a key",
        keyless.record().await,
        Held::default(),
        6,
        code::PAIR_CONTACT_UNKNOWN.code,
    ));
    // 7: the namespace held under another anchor; this device a member already.
    corpus.push((
        "held under another anchor",
        ann.record().await,
        Held {
            contexts: vec![(n("/ann"), other.anchor)],
            members: Vec::new(),
        },
        7,
        code::PAIR_NAMESPACE_CONFLICT.code,
    ));
    corpus.push((
        "a namespace overlapping it held under another anchor",
        ann.record().await,
        Held {
            contexts: vec![(n("/ann/kids"), other.anchor)],
            members: Vec::new(),
        },
        7,
        code::PAIR_NAMESPACE_CONFLICT.code,
    ));
    corpus.push((
        "already a member",
        ann.record().await,
        Held {
            contexts: vec![(n("/ann"), ann.anchor)],
            members: vec![(n("/ann"), n("/ann/member/phone"))],
        },
        7,
        code::PAIR_ALREADY_MEMBER.code,
    ));

    for (what, data, held, check, refusal) in corpus {
        let (failed, said) = first_failing(&code, &data, &held).await.expect_err(what);
        assert_eq!(
            (failed, said.code.as_str()),
            (check, refusal),
            "{what}: {said:?}"
        );
    }

    // The genuine record passes every check, held or not (the same anchor held is no conflict).
    let relay = first_failing(&code, &ann.record().await, &none)
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        relay,
        RelayDial {
            namespace: n("/ann"),
            device: Some(n("/ann/node/vps")),
            key: relay_key(),
            addrs: vec![contact()],
        }
    );
    let held_same = Held {
        contexts: vec![(n("/ann"), ann.anchor)],
        members: Vec::new(),
    };
    first_failing(&code, &ann.record().await, &held_same)
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
}

/// A record answered by an impostor that holds another root and a CA of its own: refused at
/// the expected fingerprint, saying to make a new code and compare it.
#[tokio::test]
async fn anchor_mismatch_says_make_new_code() {
    let ann = ann().await;
    let impostor = namespace("/ann", 66, vec![vps()]).await;
    let forged = impostor
        .signed(
            ann.asked(),
            &PairRecord::Hint(impostor.hint(NOW + 300)),
            &impostor.ca,
        )
        .await;
    let refused = verify(&ann.code(), &forged, &Held::default(), &NoDns, NOW)
        .await
        .expect_err("an impostor's record is refused");
    assert_eq!(refused.check, 3);
    assert_eq!(refused.refusal.code, code::PAIR_ANCHOR_MISMATCH.code);
    assert_eq!(refused.refusal.next, NextStep::FixRequest);
    assert!(!refused.refusal.retry);
    assert!(
        refused.refusal.reason.contains("make a new code"),
        "{}",
        refused.refusal.reason
    );
    assert_eq!(refused.refusal.param("namespace"), Some("/ann"));
}

/// A gone mark is reported as the fact its reason states once its signature verifies under
/// the CA certificate it carries; one that does not verify is damage, not a fact.
#[tokio::test]
async fn gone_mark_reports_used_withdrawn_expired() {
    let ann = ann().await;
    for (reason, said, next) in [
        (
            PairGoneReason::Used,
            code::PAIR_USED.code,
            NextStep::GetInvite,
        ),
        (
            PairGoneReason::Withdrawn,
            code::PAIR_WITHDRAWN.code,
            NextStep::GetInvite,
        ),
        (
            PairGoneReason::Expired,
            code::PAIR_EXPIRED.code,
            NextStep::GetInvite,
        ),
    ] {
        let gone = PairRecord::Gone(PairGone {
            reason,
            context: ann.context.clone(),
            ca_cert: ann.ca_cert.clone(),
        });
        let data = ann.signed(ann.asked(), &gone, &ann.ca).await;
        let refused = verify(&ann.code(), &data, &Held::default(), &NoDns, NOW)
            .await
            .expect_err("a gone mark ends the join");
        assert_eq!(
            (
                refused.check,
                refused.refusal.code.as_str(),
                refused.refusal.next
            ),
            (6, said, next),
            "{reason:?}"
        );
        // Signed by another key: damage or an impostor, before any fact is reported.
        let forger = Ed25519Signer::from_seed(&[0x99; 32], ann.ca.key_name().clone());
        let forged = ann.signed(ann.asked(), &gone, &forger).await;
        let refused = verify(&ann.code(), &forged, &Held::default(), &NoDns, NOW)
            .await
            .err()
            .unwrap();
        assert_eq!(
            (refused.check, refused.refusal.code.as_str()),
            (5, code::PAIR_HINT_DAMAGED.code),
            "{reason:?}"
        );
        // A gone mark whose certificate is no CA's of the code's namespace.
        let device = Ed25519Signer::from_seed(&[0x77; 32], n("/ann/member/tab/KEY/k"));
        let misnamed = PairRecord::Gone(PairGone {
            reason,
            context: ann.context.clone(),
            ca_cert: certificate(
                device.key_name(),
                device.public_key_bytes(),
                &ann.root,
                "NA",
            )
            .await,
        });
        let data = ann.signed(ann.asked(), &misnamed, &device).await;
        let refused = verify(&ann.code(), &data, &Held::default(), &NoDns, NOW)
            .await
            .err()
            .unwrap();
        assert_eq!(
            (refused.check, refused.refusal.code.as_str()),
            (4, code::PAIR_CA_NOT_CERTIFIED.code),
            "{reason:?}"
        );
    }
}

/// A gone mark is judged as a hint is (checks 2–4 in full): a first contact that forges one under
/// a certificate it signed itself, or under another namespace's context, is refused before any
/// fact is reported; a gone mark that carries no context is damage, which the joiner may retry.
#[tokio::test]
async fn a_forged_gone_mark_is_never_reported_as_a_fact() {
    let ann = ann().await;
    // A self-signed certificate named as the CA's key.
    let forger = Ed25519Signer::from_seed(&[0x66; 32], n("/ann/CA/KEY/x"));
    let self_signed = certificate(
        forger.key_name(),
        forger.public_key_bytes(),
        &forger,
        "self",
    )
    .await;
    let forged = PairRecord::Gone(PairGone {
        reason: PairGoneReason::Used,
        context: ann.context.clone(),
        ca_cert: self_signed,
    });
    let data = ann.signed(ann.asked(), &forged, &forger).await;
    let refused = verify(&ann.code(), &data, &Held::default(), &NoDns, NOW)
        .await
        .expect_err("a forged gone mark is refused");
    assert_eq!(
        (refused.check, refused.refusal.code.as_str()),
        (4, code::PAIR_CA_NOT_CERTIFIED.code)
    );

    // An impostor's own namespace, context and CA.
    let impostor = namespace("/ann", 40, vec![vps()]).await;
    let theirs = PairRecord::Gone(PairGone {
        reason: PairGoneReason::Withdrawn,
        context: impostor.context.clone(),
        ca_cert: impostor.ca_cert.clone(),
    });
    let data = impostor.signed(ann.asked(), &theirs, &impostor.ca).await;
    let refused = verify(&ann.code(), &data, &Held::default(), &NoDns, NOW)
        .await
        .expect_err("an impostor's gone mark is refused");
    assert_eq!(
        (refused.check, refused.refusal.code.as_str()),
        (3, code::PAIR_ANCHOR_MISMATCH.code)
    );

    // No context: damage, retryable.
    let mut w = ndn_tlv::TlvWriter::new();
    w.write_nested(super::wire::tlv::PAIR_GONE, |w| {
        w.write_tlv(super::wire::tlv::PAIR_GONE_REASON, &[1]);
        w.write_tlv(super::wire::tlv::PAIR_CA_CERT, &ann.ca_cert);
    });
    let bare = ndn_packet::encode::DataBuilder::new(ann.asked(), &w.finish()).sign_sync(
        ann.ca.sig_type(),
        Some(ann.ca.key_name()),
        |region| ann.ca.sign_sync(region).unwrap(),
    );
    let data = Data::decode(bare).unwrap();
    let refused = verify(&ann.code(), &data, &Held::default(), &NoDns, NOW)
        .await
        .expect_err("a gone mark without a context is refused");
    assert_eq!(
        (refused.check, refused.refusal.code.as_str()),
        (2, code::PAIR_HINT_DAMAGED.code)
    );
    assert!(refused.refusal.retry);
}

/// The code is a secret until it is used: a request to join prints it redacted.
#[test]
fn a_join_request_never_prints_its_code() {
    let code = pairing_code(n("/ann/CA"), Contact::Address(contact()), S, &[3; 32])
        .encode()
        .unwrap();
    let request = super::join::JoinRequest {
        code: code.clone(),
        device: Some("phone".into()),
    };
    let printed = format!("{request:?}");
    let words = code
        .split_whitespace()
        .skip(2)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(!printed.contains(&words), "{printed}");
    assert!(printed.contains("phone"), "{printed}");
}

/// A code made on one network: its contact is the CA device's own address, which the CA-signed
/// record names in its link hint with the device's key; the joiner redials that key there.
#[tokio::test]
async fn a_lan_code_redials_the_ca_device_by_the_key_its_record_names() {
    let home = namespace("/ann", 10, Vec::new()).await;
    let lan: SocketAddr = "192.168.1.20:6363".parse().unwrap();
    let code = pairing_code(home.ca_prefix(), Contact::Address(lan), S, &home.anchor);
    let mut hint = home.hint(NOW + 300);
    hint.link = Some(LinkHint {
        key: [0x1A; 32],
        candidates: vec![HintCandidate {
            kind: HintKind::Host,
            addr: lan,
        }],
    });
    let data = home
        .signed(home.asked(), &PairRecord::Hint(hint), &home.ca)
        .await;
    let relay = first_failing(&code, &data, &Held::default())
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        relay,
        RelayDial {
            namespace: n("/ann"),
            device: None,
            key: [0x1A; 32],
            addrs: vec![lan],
        }
    );
}

/// An introduction code (its device slot a device, not `/<ns>/CA`) given to `pair` is refused
/// before anything is dialled, saying it is an invitation to a space; a code that does not
/// read says to check it.
#[test]
fn intro_code_given_to_pair_refused() {
    let intro = ShortCode {
        device: n("/alice/member/laptop"),
        contact: Some(Contact::Address(contact())),
        secret: S,
        fingerprint: vec![1; 10],
    }
    .encode()
    .unwrap();
    let refused = read_code(&intro).expect_err("an intro code is no pairing code");
    assert_eq!(refused.code, code::PAIR_NOT_A_PAIRING_CODE.code);
    assert_eq!(refused.next, NextStep::FixRequest);
    assert_eq!(refused.param("device"), Some("/alice/member/laptop"));
    assert!(refused.reason.contains("join"), "{}", refused.reason);

    let mut typo = pairing_code(n("/ann/CA"), Contact::Address(contact()), S, &[3; 32])
        .encode()
        .unwrap();
    typo.push('x');
    let refused = read_code(&typo).expect_err("a mistyped code");
    assert_eq!(refused.code, code::PAIR_CODE_UNREADABLE.code);
    assert_eq!(refused.next, NextStep::FixRequest);

    let by_relay_name = ShortCode {
        device: n("/ann/CA"),
        contact: Some(Contact::Relay(n("/ann/node/vps"))),
        secret: S,
        fingerprint: vec![1; 10],
    }
    .encode()
    .unwrap();
    let refused = read_code(&by_relay_name).expect_err("a pairing code's contact is an address");
    assert_eq!(refused.code, code::PAIR_CODE_UNREADABLE.code);

    let good = pairing_code(n("/ann/CA"), Contact::Address(contact()), S, &[3; 32])
        .encode()
        .unwrap();
    let read = read_code(&good).unwrap();
    assert_eq!(read.namespace, n("/ann"));
    assert_eq!(read.contact, contact());
}

/// The CA of a code is asked for its record before anything is verified: a code naming one under
/// `/localhost` or `/localhop` would have this host's own management asked. It is refused before
/// anything is dialled.
#[test]
fn a_code_naming_a_ca_under_localhost_is_refused() {
    for ca in [
        "/localhost/nfd/status/shutdown/CA",
        "/localhop/nfd/rib/register/CA",
    ] {
        let text = pairing_code(n(ca), Contact::Address(contact()), S, &[3; 32])
            .encode()
            .unwrap();
        let refused = read_code(&text).expect_err(ca);
        assert_eq!(refused.code, code::PAIR_CODE_UNREADABLE.code);
        assert!(refused.reason.contains(ca), "{}", refused.reason);
    }
}

/// R42 review L3: a refusal is classified by what the CA's answer carries, never by its free
/// text: an admin's denial whose reason reads like an endpoint refusal stays `request-denied`.
#[test]
fn an_admins_denial_text_is_never_read_as_an_endpoint_refusal() {
    let denied = crate::enroll::approval_refusal(&ndn_cert::ApprovalEnrollError::Denied(
        "request 1a denied by uid 0: pair-endpoint-invalid: not ours".into(),
    ));
    assert_eq!(
        super::join::as_pairing(denied).code,
        code::REQUEST_DENIED.code
    );
}
