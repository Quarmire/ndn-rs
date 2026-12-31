//! Whoever has the root of a namespace writes the last version before the recovery, and writes it by
//! the octet: whatever its devices take, her recovery with her kit succeeds, the versions it makes
//! have the new root and her kit and nothing of his, and who took his follows them.

use std::sync::Arc;

use bytes::Bytes;
use ndn_cert::{
    EncRotation, KeysToEnd, LostKeys, NewRootStore, RECOVERY_VERSION_MAX, RecoveryPlan,
    RecoverySeed, RootStore, StoodList, add_recovery_anchors, init_namespace_in_pib,
    open_context_update, recover_namespace_in_pib, recovered_from, recovery_anchor,
    recovery_key_name, recovery_version, reissue_version,
};
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name};
use ndn_security::cert_name::{DEFAULT_ISSUER, NDNCERT_ISSUER};
use ndn_security::trust_context::tlv;
use ndn_security::{
    CertCache, Certificate, Ed25519Signer, FilePib, KeyRole, KeyStore, Keyring, SecurityManager,
    SignedTrustContext, Signer, ValidationResult, Validator,
};
use ndn_tlv::{TlvReader, TlvWriter};

const LOST: u64 = 1_790_000_000_000;

fn n(s: &str) -> Name {
    s.parse().unwrap()
}

/// SplitMix64: the same cases every time.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn of<'a, T>(&mut self, all: &'a [T]) -> &'a T {
        &all[self.below(all.len())]
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

async fn certify(name: Name, key: &[u8], by: &Ed25519Signer, from: u64) -> Certificate {
    let cert = ndn_security::encode_cert_data(&name, key, by, from, u64::MAX).await;
    Certificate::decode(&Data::decode(cert.unwrap()).unwrap()).unwrap()
}

/// The fields of a context's content, each with its type.
fn fields(content: Bytes) -> Vec<(u64, Bytes)> {
    let (_, inner) = TlvReader::new(content).read_tlv().unwrap();
    let mut inner = TlvReader::new(inner);
    let mut all = Vec::new();
    while !inner.is_empty() {
        all.push(inner.read_tlv().unwrap());
    }
    all
}

async fn signed(ns: &Name, version: u64, fields: &[(u64, Bytes)], by: &dyn Signer) -> Data {
    let mut w = TlvWriter::new();
    w.write_nested(tlv::TRUST_CONTEXT, |w| {
        for (typ, value) in fields {
            w.write_tlv(*typ, value);
        }
    });
    let name = SignedTrustContext::hierarchical(ns.clone())
        .with_version(version)
        .rdr_name();
    let wire = DataBuilder::new(name, &w.finish()).sign_fallible(
        by.sig_type(),
        Some(by.key_name()),
        |region| {
            let region = region.to_vec();
            async move { by.sign(&region).await }
        },
    );
    Data::decode(wire.await.unwrap()).unwrap()
}

/// What the thief draws from.
struct His {
    names: Vec<Name>,
    anchors: Vec<Certificate>,
    /// Whether he fills this one with long names.
    long: bool,
}

impl His {
    /// One of the names; where he fills his version with long ones, mostly a key's whose id he made
    /// as long as he liked.
    fn name(&self, dice: &mut Dice) -> Name {
        if !self.long || dice.one_in(4) {
            return dice.of(&self.names).clone();
        }
        let of = *dice.of(&[
            "/home/bob/KEY",
            "/home/bob/admin/his/KEY",
            "/home/bob/member/his/KEY",
            "/home/bob/32=enc/KEY",
            "/home/bob/32=enc/ESCROW",
        ]);
        let long = "0".repeat(dice.below(8000));
        n(of).append(format!("{:016x}{long}", dice.next()))
    }
}

/// One version of his, from the fields `hers` of her last one.
fn made_up(dice: &mut Dice, hers: &[(u64, Bytes)], his: &His) -> Vec<(u64, Bytes)> {
    let mut all: Vec<(u64, Bytes)> = hers.to_vec();
    // Now and then something of hers is gone.
    if dice.one_in(4) {
        let gone = dice.below(all.len());
        if [tlv::KEY_ROLE, tlv::REVOCATION, tlv::ENROLLMENT_HINT].contains(&all[gone].0) {
            all.remove(gone);
        }
    }
    if dice.one_in(2) {
        let set = all.iter_mut().find(|(t, _)| *t == tlv::ANCHOR_SET).unwrap();
        let mut certs: Vec<Vec<u8>> = vec![set.1.to_vec()];
        for _ in 0..=dice.below(4) {
            certs.push(dice.of(&his.anchors).data_wire().unwrap().to_vec());
        }
        let at = dice.below(certs.len());
        certs.swap(0, at);
        set.1 = certs.concat().into();
    }
    let role = |role: u8, key: &Name| {
        let mut value = vec![role];
        value.extend_from_slice(&key.encode_to_tlv());
        (tlv::KEY_ROLE, Bytes::from(value))
    };
    for _ in 0..dice.below(if his.long { 24 } else { 6 }) {
        // Mostly roles there are, and in half of the cases a name that a kit's listing needs.
        let which = *dice.of(&[1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 6, 7, 200]);
        let key = his.name(dice);
        let one = role(which, &key);
        if dice.one_in(3) {
            all.push(one.clone());
        }
        all.push(one);
    }
    // The role that the names of his anchors need for nobody to see new roots in them.
    for cert in &his.anchors {
        if dice.below(8) > 0 {
            all.push(role(1, &cert.key_name()));
        }
    }
    for _ in 0..dice.below(3) {
        let key = his.name(dice).encode_to_tlv();
        all.push((tlv::REVOCATION, key));
    }
    let mut cut_keys: Vec<Name> = Vec::new();
    for _ in 0..dice.below(3) {
        let key = his.name(dice);
        if cut_keys.contains(&key) {
            continue;
        }
        cut_keys.push(key.clone());
        let mut cut = ndn_security::RevocationCut::new(key);
        if dice.one_in(2) {
            cut.set_key_digest([dice.below(3) as u8; 32]);
        }
        if dice.one_in(2) {
            cut.set_lost_at(*dice.of(&[0, LOST - 1, LOST + 1, u64::MAX]));
        }
        let ctx = SignedTrustContext::hierarchical(n("/x")).with_revocation_cut(cut);
        let made = fields(ctx.encode_content());
        all.extend(made.into_iter().filter(|(t, _)| *t == tlv::REVOCATION_CUT));
    }
    if dice.one_in(4) {
        all.push((
            0x0500 + 2 * dice.below(40) as u64,
            vec![1; dice.below(50)].into(),
        ));
    }
    if dice.one_in(40) {
        all.push((0x0501 + 2 * dice.below(40) as u64, vec![1; 3].into()));
    }
    if dice.one_in(2) {
        for i in (1..all.len()).rev() {
            all.swap(i, dice.below(i + 1));
        }
    }
    all
}

/// The new root device, made once: its certificates and its root.
struct New {
    root: Arc<dyn Signer>,
    root_cert: Certificate,
    ca: Certificate,
    device: Certificate,
}

impl New {
    async fn new(ns: &Name) -> Self {
        let key = |seed: u8, at: &str| {
            let name = n(&format!("{ns}{at}/KEY/{seed:016x}"));
            Arc::new(Ed25519Signer::from_seed(&[seed; 32], name))
        };
        let (root, ca, device) = (key(101, ""), key(102, "/CA"), key(103, "/admin/laptop"));
        let mgr = SecurityManager::new();
        mgr.register_signer(root.key_name().clone(), root.clone());
        mgr.register_signer(ca.key_name().clone(), ca.clone());
        let certify = async |of: &Ed25519Signer, by: &Name, issuer: &str| {
            let public = Bytes::copy_from_slice(&of.public_key_bytes());
            let cert = mgr.certify_as(of.key_name(), public, by, 86_400_000, issuer, None);
            cert.await.unwrap()
        };
        Self {
            root_cert: recovery_anchor(root.clone()).await.unwrap(),
            ca: certify(&ca, root.key_name(), DEFAULT_ISSUER).await,
            device: certify(&device, ca.key_name(), NDNCERT_ISSUER).await,
            root,
        }
    }
}

async fn counts(ctx: &SignedTrustContext, cert: &Certificate, issuers: &[&Certificate]) -> bool {
    let copy = SignedTrustContext::decode_content(&ctx.encode_content(), ctx.version()).unwrap();
    let keyring = Arc::new(Keyring::new());
    keyring.adopt(Arc::new(copy)).unwrap();
    let validator = Validator::with_keyring(keyring, Arc::new(CertCache::new()), None, 8);
    for issuer in issuers {
        validator.cert_cache().insert((*issuer).clone());
    }
    let data = Data::decode(cert.data_wire().unwrap()).unwrap();
    let judged = validator.validate_chain_cached(&data).await.0;
    matches!(judged, ValidationResult::Valid(_))
}

/// Why a recovery's version isn't what it must be; none: it is.
async fn wrong(
    ctx: &SignedTrustContext,
    kit: &Ed25519Signer,
    root: &Certificate,
    ca: &Certificate,
    device: &Certificate,
    his: &[Certificate],
) -> Option<String> {
    let mut keys: Vec<Bytes> = Vec::new();
    for anchor in ctx.anchors().iter() {
        keys.push(anchor.value().public_key.clone());
        if ctx.is_revoked(anchor.key()) {
            return Some(format!("{} is an anchor and revoked", anchor.key()));
        }
    }
    keys.sort();
    keys.dedup();
    let mut expected = [
        root.public_key.clone(),
        Bytes::copy_from_slice(&kit.public_key_bytes()),
    ];
    expected.sort();
    if keys != expected {
        return Some(format!("{} anchors, not hers alone", keys.len()));
    }
    if !ctx.lists_kit(&kit.public_key_bytes()) {
        return Some("her kit is none".into());
    }
    if ctx.is_revoked(ctx.namespace()) {
        return Some("all of it is revoked".into());
    }
    if !counts(ctx, device, &[ca]).await {
        return Some("the new device's certificate doesn't count".into());
    }
    for cert in his {
        if counts(ctx, cert, &[]).await {
            return Some(format!("{} by him counts", cert.name));
        }
    }
    None
}

/// Many versions of his; each that a device of hers takes, with her kit still counting in it, is
/// one she recovers from. More of them: `CASES=20000`, from another one on: `FROM=2000`.
#[tokio::test]
async fn she_recovers_from_whatever_her_devices_take() {
    let cases: u64 = std::env::var("CASES").map_or(500, |c| c.parse().unwrap());
    let from: u64 = std::env::var("FROM").map_or(0, |c| c.parse().unwrap());
    let ns = n("/home/bob");
    let dir = tempfile::tempdir().unwrap();
    let pib = FilePib::create(dir.path(), None, KeyStore::File).unwrap();
    let made = init_namespace_in_pib(&pib, &ns, "desk", false, &NewRootStore::File).await;
    let made = made.unwrap();
    let root = RootStore::open(&pib).unwrap().unwrap();
    let root = root.signer(None).await.unwrap();
    let words = "legal winner thank year wave sausage worth useful legal winner thank year wave \
                 sausage worth useful legal winner thank year wave sausage worth title";
    let seed = RecoverySeed::from_words(words).unwrap();
    let kit = seed.signer(&ns);
    let kit_anchor = recovery_anchor(Arc::new(seed.signer(&ns))).await;
    let second = Ed25519Signer::from_seed(&[8; 32], n("/x"));
    let second = recovery_key_name(&ns, &second.public_key_bytes());
    let second_anchor = Ed25519Signer::from_seed(&[8; 32], second.clone());
    let second_anchor = recovery_anchor(Arc::new(second_anchor)).await;
    let with_kits = add_recovery_anchors(
        root.as_ref(),
        &made.init.context_data,
        &[&kit_anchor.unwrap(), &second_anchor.unwrap()],
        None,
        &KeysToEnd::default(),
        None,
    )
    .await;
    let hers = with_kits.unwrap().data;
    let held = SignedTrustContext::open_signed(&hers).await.unwrap().0;

    let his_key = Ed25519Signer::from_seed(&[66; 32], n("/home/bob/KEY/his"));
    let his_kit = recovery_key_name(&ns, &his_key.public_key_bytes());
    let k = kit.key_name();
    let enc = |id: u8| n(&format!("/home/bob/32=enc/KEY/{id:016x}"));
    let names = vec![
        Name::root(),
        n("/home"),
        ns.clone(),
        n("/home/bob/KEY"),
        n("/home/bob/CA"),
        n("/home/bob/CA/KEY"),
        n("/home/bob/admin"),
        n("/home/bob/admin/laptop"),
        n("/home/bob/32=enc"),
        n("/home/bob/32=enc/KEY"),
        n("/home/eve/KEY/k"),
        n("/home/bob/member/phone/KEY/p"),
        n("/home/bob/KEY/his"),
        made.ca_key.clone(),
        made.device_key.clone(),
        made.init.anchor_key.clone(),
        k.clone(),
        k.clone().append("self"),
        k.clone().append("x"),
        k.clone().append("a").append("KEY").append("d"),
        second.clone(),
        his_kit.clone(),
        enc(1),
        enc(2),
        n("/home/bob/32=enc/ESCROW/0000000000000001"),
        ndn_security::escrow_key_name(&ns, &kit.public_key_bytes()).unwrap(),
    ];
    let mut anchors = Vec::new();
    let mut certified = Vec::new();
    for at in names.iter().skip(1) {
        for name in [at.clone(), at.clone().append("self").append_version(3)] {
            for from in [0, 1_700_000_000_000_000_000] {
                let his_pk = his_key.public_key_bytes();
                anchors.push(certify(name.clone(), &his_pk, &his_key, from).await);
                let her_pk = kit.public_key_bytes();
                anchors.push(certify(name.clone(), &her_pk, &his_key, from).await);
            }
        }
        // And what he certifies as each of them.
        let as_it = Ed25519Signer::from_seed(&[66; 32], at.clone());
        let phone = n("/home/bob/member/his/KEY/k/NA").append_version(1);
        certified.push(certify(phone, &[1; 32], &as_it, 0).await);
    }
    let his = His {
        names,
        anchors,
        long: false,
    };
    let new = New::new(&ns).await;
    let device_keys = [n("/home/bob/member/phone/KEY/p")];
    let hers = fields(hers.content().unwrap().clone());

    // Whether her devices take it; and if so, how she recovers from it.
    let run = async |case: u64| -> Option<Result<(), String>> {
        let mut dice = Dice(case);
        let some: Vec<Certificate> = (0..4).map(|_| dice.of(&his.anchors).clone()).collect();
        let his = His {
            names: his.names.clone(),
            anchors: some,
            long: dice.one_in(6),
        };
        let fields = made_up(&mut dice, &hers, &his);
        let n3 = signed(&ns, 3, &fields, root.as_ref()).await;
        // What her devices don't take, or take without her kit, isn't what this is about: whoever
        // has the root can always do that.
        let (before, _) = open_context_update(&held, &n3).await.ok()?;
        if !before.kits().counts(&kit.public_key_bytes()) {
            return None;
        }
        let done: Result<(), String> = async {
            let raw = SignedTrustContext::open_signed(&n3).await.unwrap().0;
            let encrypts = raw.keys_with_role(KeyRole::PERSON_ENCRYPTION).next();
            let encrypts = encrypts.is_some();
            let (cleaned, _) = recovered_from(raw, &[k]);
            let retire = cleaned.keys_with_role(KeyRole::PERSON_ENCRYPTION).next();
            let rotation = EncRotation {
                new_key: enc(9),
                retire: retire.cloned(),
                revoke: true,
                grant_set: n("/home/bob/32=enc/32=grant/0000000000000009/32=set").append_version(4),
            };
            let enc = encrypts.then_some(&rotation);
            let plan = RecoveryPlan {
                new_root: &new.root_cert,
                new_root_device_keys: &[&new.ca, &new.device].map(|cert| {
                    let digest = ndn_security::public_key_digest(&cert.public_key);
                    (cert.key_name(), digest)
                }),
                kept_kits: &[],
                device_keys: &device_keys,
                cuts: &[],
                lost_at: LOST,
                stood: StoodList::Carried,
                before: None,
                earlier: None,
                at: None,
            };
            let first = recovery_version(&kit, &n3, &plan, enc).await;
            let first = first.map_err(|e| format!("refused: {e}"))?;
            let second = reissue_version(new.root.as_ref(), &first.bump.data).await;
            let second = second.map_err(|e| format!("N+2: {e}"))?;
            let (mut root, mut ca, mut device) = (&new.root_cert, &new.ca, &new.device);
            let mut versions = [&first.bump.data, &second.data];
            // Some of them all the way, with keys and a store of their own.
            let whole;
            if case.is_multiple_of(50) {
                let dir = tempfile::tempdir().unwrap();
                let pib = FilePib::create(dir.path(), None, KeyStore::File).unwrap();
                let (lost, file) = (LostKeys::at(LOST), NewRootStore::File);
                let done =
                    recover_namespace_in_pib(&pib, &n3, &kit, "phone", &[], lost, &file, None, enc);
                whole = done.await.map_err(|e| format!("in a PIB, refused: {e}"))?;
                (root, ca, device) = (&whole.anchor, &whole.ca_cert, &whole.device_cert);
                versions = [&whole.version.bump.data, &whole.root_version.data];
            }
            // What his keys certify in every tenth: they are no anchors in any.
            let certified = match case % 10 {
                0 => &certified[..],
                _ => &[],
            };
            let mut last = None;
            for data in versions {
                let octets = data.raw().len();
                if octets > RECOVERY_VERSION_MAX {
                    return Err(format!("{octets} octets, of {}", n3.raw().len()));
                }
                let from = last.as_ref().unwrap_or(&before);
                let next = open_context_update(from, data).await;
                let next = next.map_err(|e| format!("a device doesn't follow: {e}"))?.0;
                if let Some(why) = wrong(&next, &kit, root, ca, device, certified).await {
                    return Err(format!("v{}: {why}", next.version()));
                }
                last = Some(next);
            }
            Ok(())
        }
        .await;
        Some(done.map_err(|why| format!("case {case}: {why}")))
    };
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let done: Vec<Result<(), String>> = std::thread::scope(|scope| {
        let part = |first: u64| {
            let run = &run;
            move || {
                let mut runtime = tokio::runtime::Builder::new_current_thread();
                let runtime = runtime.enable_all().build().unwrap();
                let cases = (from + first..from + cases).step_by(threads as usize);
                let done = cases.filter_map(|case| runtime.block_on(run(case)));
                done.collect::<Vec<_>>()
            }
        };
        let parts: Vec<_> = (0..threads).map(|t| scope.spawn(part(t))).collect();
        (parts.into_iter())
            .flat_map(|p| p.join().unwrap())
            .collect()
    });
    let taken = done.len() as u64;
    let failed: Vec<String> = done.into_iter().filter_map(Result::err).collect();
    println!("{taken} of {cases} are taken");
    assert!(
        failed.is_empty(),
        "{} of {taken}:\n{}",
        failed.len(),
        failed.join("\n")
    );
    assert!(taken * 5 > cases, "only {taken} of {cases} are taken");
}
