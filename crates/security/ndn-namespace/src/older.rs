//! The person's earlier encryption keys for a device paired later (trust-context.md §3.3.14, "Older
//! keys").
//!
//! A device paired after a removal gets the current person key, and nothing that was sealed to one
//! before it opens there. The root device gives it those too, in one packet sealed to the device's
//! delivery key. It goes by what the person did, never by a certificate: whoever has a copy of the
//! CA's key can certify a device, and the catch-up pass grants that the current key.
//!
//! - The root device notes the device key of each request a person approved on its CA
//!   (`approve`), and those the person let read older things afterwards ([`let_read_older`]).
//!   `give` makes the packet of each noted device whose key still counts.
//! - The device notes the root device a pairing ended with ([`Participant::paired_by_code`]), and
//!   takes older keys from that one alone (`take`): another one that a later version names can
//!   put no false key in the place of a true one, and neither can one that takes its name. A device paired before there was such a note
//!   takes a key only if its certificate validates.
//! - After a recovery on a computer that had nothing, the root device lacks them itself. A device
//!   paired with it again by a code hands them up when the person says so
//!   ([`Participant::hand_up_older`]); the root device takes them from the devices it noted
//!   (`take_handed_up`), and gives them on.

use std::io;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name};
use ndn_refusal::Refused;
use ndn_security::cert_name::key_name_of;
use ndn_security::{
    EncKeys, FilePib, KeyRole, OLDER_KEYS_MAX, SignedTrustContext, ValidationResult, secure_fs,
};

use crate::publish::enc::{keyword, ns_dir, prefix};
use crate::root::RootError;
use crate::root::enc::{self, is_target_role, listed};
use crate::{ContextStore, Participant};

/// `<pib>/enc/older/<namespace>/`: the devices that get older keys.
const OLDER: &str = "older";

/// `<ns>/32=enc/32=grant/32=older/<id>`, `<id>` the last component of the delivery key `delivery`:
/// what the versions of the packet sealed to it lie under. The schema's rule for grants covers it.
fn packets_for(ns: &Name, delivery: &Name) -> Option<Name> {
    let id = delivery.components().last()?.clone();
    let of = prefix(ns).append_component(keyword(b"grant"));
    Some(of.append_component(keyword(b"older")).append_component(id))
}

/// `<ns>/32=enc/32=grant/32=older/32=root`: the root device's own delivery key lies under it, for
/// the devices that hand keys up to it.
fn root_delivery(ns: &Name) -> Name {
    let of = prefix(ns).append_component(keyword(b"grant"));
    of.append_component(keyword(b"older"))
        .append_component(keyword(b"root"))
}

/// `<device>/32=older`: what the device `device` hands up lies under it.
fn handed_up_by(device: &Name) -> Name {
    device.clone().append_component(keyword(b"older"))
}

/// Whether `name` is one of a packet under `<ns>/32=enc/32=grant/32=older`: the root device serves it, and nobody else keeps it.
pub(crate) fn is_older(ns: &Name, name: &Name) -> bool {
    let of = prefix(ns)
        .append_component(keyword(b"grant"))
        .append_component(keyword(b"older"));
    name.has_prefix(&of)
        && name.len() == of.len() + 2
        && (name.components().last()).is_some_and(|c| c.as_version().is_some())
}

// ── the root device ────────────────────────────────────────────────────────

/// A device that gets older keys, and what it was given last.
#[derive(Debug, PartialEq, Eq)]
struct Note {
    device: Name,
    given: Option<Given>,
}

#[derive(Debug, PartialEq, Eq)]
struct Given {
    packet: Name,
    to: Name,
    keys: Vec<Name>,
}

impl Note {
    fn encode(&self) -> String {
        let mut text = format!("{}\n", self.device);
        if let Some(given) = &self.given {
            text.push_str(&format!("{}\n{}\n", given.packet, given.to));
            for key in &given.keys {
                text.push_str(&format!("{key}\n"));
            }
        }
        text
    }

    fn decode(text: &str) -> Option<Note> {
        let mut names = text.lines().map(|l| l.parse::<Name>().ok());
        let device = names.next()??;
        let given = match names.next() {
            None => None,
            Some(packet) => Some(Given {
                packet: packet?,
                to: names.next()??,
                keys: names.collect::<Option<_>>()?,
            }),
        };
        Some(Note { device, given })
    }
}

fn note_path(pib_dir: &Path, ns: &Name, device: &Name) -> PathBuf {
    crate::publish::enc::packet_path(&ns_dir(pib_dir, OLDER, ns), device).with_extension("note")
}

fn keep(pib_dir: &Path, ns: &Name, note: &Note) -> io::Result<()> {
    secure_fs::create_private_dir_all(&ns_dir(pib_dir, OLDER, ns))?;
    secure_fs::write_private(&note_path(pib_dir, ns, &note.device), note.encode())
}

/// The notes of `ns`; a damaged one is none: it only gives.
fn notes(pib_dir: &Path, ns: &Name) -> io::Result<Vec<Note>> {
    let entries = match std::fs::read_dir(ns_dir(pib_dir, OLDER, ns)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().is_none_or(|x| x != "note") {
            continue;
        }
        match Note::decode(&std::fs::read_to_string(&path)?) {
            Some(note) if path == note_path(pib_dir, ns, &note.device) => out.push(note),
            _ => {
                tracing::warn!(target: "security", path = %path.display(), "a damaged note of a device that gets older keys is passed over");
            }
        }
    }
    Ok(out)
}

/// A person approved the request of the device key `device` on this device's CA: it gets older keys
/// from now on.
pub(crate) fn approve(pib_dir: &Path, ns: &Name, device: &Name) -> io::Result<()> {
    if notes(pib_dir, ns)?.iter().any(|n| n.device == *device) {
        return Ok(());
    }
    let note = Note {
        device: device.clone(),
        given: None,
    };
    keep(pib_dir, ns, &note)
}

/// Let the device with the key `device`, paired with the root device at `pib_dir` before, read what
/// is older than its pairing: the person's own act on this device, who was told that it will read
/// everything this one can. Its delivery key is the one kept here, which its device key signed. The
/// running device gives the keys at its next pass ([`enc::RootEnc::pass`]).
pub fn let_read_older(pib_dir: &Path, ns: &Name, device: &Name) -> Result<(), RootError> {
    let known = enc::directory(pib_dir)?;
    let newest = enc::stored_versions(pib_dir, ns)?;
    let counts = newest.last().is_some_and(|c| !c.is_revoked(device));
    if !is_target_role(ns, device) || !counts || !known.iter().any(|(k, _)| k == device) {
        return Err(enc::local(
            "no admin or member device in use has this key here, so it is given nothing; pair \
             the device with this one first",
            device,
        ));
    }
    approve(pib_dir, ns, device).map_err(|e| enc::local("it was not written down", e))
}

/// The keys of `ns`'s devices that get older keys from the root device at `pib_dir`.
pub fn readers_of_older(pib_dir: &Path, ns: &Name) -> Result<Vec<Name>, RootError> {
    let all =
        notes(pib_dir, ns).map_err(|e| enc::local("who gets older keys cannot be read", e))?;
    Ok(all.into_iter().map(|n| n.device).collect())
}

/// The person's earlier encryption keys that the root device at `pib_dir` gives to no device, as
/// they are more than one is given: what lies under them opens where they are held already. The
/// person is to be told so on this device.
pub fn left_out(
    pib_dir: &Path,
    keeper: Option<std::sync::Arc<dyn ndn_security::SecretKeeper>>,
    ns: &Name,
) -> Result<Vec<Name>, RootError> {
    let versions = enc::stored_versions(pib_dir, ns)?;
    let Some(newest) = versions.last() else {
        return Ok(Vec::new());
    };
    let (mut keys, fit) = older_keys(&crate::root::open_pib(pib_dir, keeper)?, newest)?;
    Ok(keys.split_off(fit))
}

fn handed_path(pib_dir: &Path, ns: &Name) -> PathBuf {
    ns_dir(pib_dir, OLDER, ns).join("handed")
}

/// The keys the person's devices handed up to this one, which no version kept here may name.
fn handed(pib_dir: &Path, ns: &Name) -> io::Result<Vec<Name>> {
    match std::fs::read_to_string(handed_path(pib_dir, ns)) {
        Ok(text) => Ok(text.lines().filter_map(|l| l.parse().ok()).collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// `keys`, those a later version lists first, and how many of them one packet holds.
fn newest_first<'a>(
    keys: impl Iterator<Item = Name>,
    versions: impl IntoIterator<Item = &'a SignedTrustContext> + Clone,
) -> (Vec<Name>, usize) {
    let mut keys: Vec<(u64, Name)> = keys
        .map(|key| {
            let lists = |v: &&SignedTrustContext| v.has_key_role(&key, KeyRole::PERSON_ENCRYPTION);
            let at = versions.clone().into_iter().filter(lists);
            (at.map(|v| v.version()).max().unwrap_or(0), key)
        })
        .collect();
    keys.sort_by(|a, b| b.cmp(a));
    let fit = keys.len().min(OLDER_KEYS_MAX);
    (keys.into_iter().map(|(_, key)| key).collect(), fit)
}

/// The person keys held at `pib` beside the current one that a stored version names or a device
/// handed up. Any other was made for a version that is not signed yet: a device removed by that
/// version must not have it.
fn older_keys(pib: &FilePib, ctx: &SignedTrustContext) -> Result<(Vec<Name>, usize), RootError> {
    let ns = ctx.namespace();
    let versions = enc::stored_versions(pib.root(), ns)?;
    let handed = handed(pib.root(), ns)
        .map_err(|e| enc::local("the keys that were handed up cannot be read", e))?;
    let current = listed(ctx);
    let held = enc::enc_keys(pib).held().map_err(enc::refused)?;
    let keys = (held.into_iter().map(|(key, _)| key))
        .filter(|key| ndn_security::is_enc_key_name(ns, key) && Some(key) != current.as_ref())
        .filter(|key| enc::names_key(&versions, key) || handed.contains(key));
    Ok(newest_first(keys, &versions))
}

/// The root device's own delivery key.
fn own_delivery(pib: &FilePib, ns: &Name) -> Result<Option<Data>, RootError> {
    let own = enc::device_signer(pib, ns)?;
    let known = enc::directory(pib.root())?;
    Ok((known.into_iter()).find_map(|(k, d)| (k == *own.key_name()).then_some(d)))
}

/// Put the root device's delivery key into the outbox, for the devices that hand keys up, unless
/// it is served.
async fn publish_own(pib: &FilePib, ns: &Name) -> Result<(), RootError> {
    let Some(own) = own_delivery(pib, ns)? else {
        return Ok(());
    };
    let of = root_delivery(ns);
    let served = crate::PibContextStore::new(pib.root())
        .stored_enc_packets(ns)
        .map_err(|e| enc::local("the packets served cannot be read", e))?;
    let is_it = |wire: &Bytes| {
        Data::decode(wire.clone())
            .is_ok_and(|d| d.name.has_prefix(&of) && d.content() == own.content())
    };
    if served.iter().any(is_it) {
        return Ok(());
    }
    let content = own.content().cloned().unwrap_or_default();
    let packet = DataBuilder::new(of.append_version(enc::now_ms()), &content);
    let wire = enc::sign_packet(&enc::device_signer(pib, ns)?, packet).await?;
    enc::to_outbox(pib.root(), ns, &[wire])
        .map_err(|e| enc::local("the root device's delivery key was not kept", e))
}

/// Take the earlier keys that the noted devices whose key counts by `ctx` hand up. Those of a
/// certificate kept here with other bits are left.
pub(crate) async fn take_handed_up(
    pib: &FilePib,
    ctx: &SignedTrustContext,
    engine: &ndn_engine::ForwarderEngine,
    validator: &ndn_security::Validator,
) -> Result<(), RootError> {
    let (ns, pib_dir) = (ctx.namespace(), pib.root());
    let failed = |e: io::Error| enc::local("the keys a device handed up were not kept", e);
    let (known, targets) = (enc::directory(pib_dir)?, enc::targets(pib, ctx, &[])?);
    let counts = |device: &Name| {
        let delivery = known.iter().find(|(k, _)| k == device);
        delivery.is_some_and(|(_, d)| targets.iter().any(|t| t.recipient == *d.name))
    };
    let devices: Vec<Name> = (notes(pib_dir, ns).map_err(failed)?.into_iter())
        .map(|n| n.device)
        .filter(counts)
        .collect();
    let Some(own) = own_delivery(pib, ns)?.filter(|_| !devices.is_empty()) else {
        return Ok(());
    };
    let store = crate::PibContextStore::new(pib_dir);
    let asked = devices.into_iter().map(|device| async move {
        let of = handed_up_by(&enc::identity_of(&device));
        let packet = enc::fetch(engine, of, true).await?;
        match validator.validate_chain(&packet).await {
            ValidationResult::Valid(safe)
                if (safe.signer()).is_some_and(|l| key_name_of(l) == device) =>
            {
                Some((device, packet))
            }
            _ => {
                tracing::warn!(target: "security", name = %packet.name, %device, "keys handed up that this device did not sign are not taken");
                None
            }
        }
    });
    for (device, packet) in futures::future::join_all(asked).await.into_iter().flatten() {
        let may = |key: &Name, public: &[u8; 32], held: Option<&[u8; 32]>| {
            fits(&store, ns, key, public, held, true)
        };
        let given = match enc::enc_keys(pib).apply_older(&packet, ns, &own.name, may) {
            Ok(given) => given,
            Err(e) => {
                tracing::warn!(target: "security", %device, error = %e, "the keys a device handed up don't open here: pair it with this device again");
                continue;
            }
        };
        let mut all = handed(pib_dir, ns).map_err(failed)?;
        let before = all.len();
        for (key, _) in given {
            if !all.contains(&key) {
                all.push(key);
            }
        }
        if all.len() > before {
            let text: String = all.iter().map(|k| format!("{k}\n")).collect();
            secure_fs::write_private(&handed_path(pib_dir, ns), text).map_err(failed)?;
            tracing::info!(target: "security", %device, keys = all.len() - before, "took the earlier encryption keys a device handed up");
        }
    }
    Ok(())
}

/// Make the packet of each noted device whose key counts by `ctx` and that lacks an earlier key,
/// into the outbox. The names of the packets that are replaced, or whose device counts no more:
/// not to be served any longer.
pub(crate) async fn give(pib: &FilePib, ctx: &SignedTrustContext) -> Result<Vec<Name>, RootError> {
    let (ns, pib_dir) = (ctx.namespace(), pib.root());
    let failed = |e: io::Error| enc::local("a device's older keys were not kept", e);
    let mut gone = Vec::new();
    let all = notes(pib_dir, ns).map_err(failed)?;
    if all.is_empty() {
        return Ok(gone);
    }
    publish_own(pib, ns).await?;
    let (mut keys, fit) = older_keys(pib, ctx)?;
    keys.truncate(fit);
    let (known, targets) = (enc::directory(pib_dir)?, enc::targets(pib, ctx, &[])?);
    for note in all {
        if ctx.is_revoked(&note.device) {
            std::fs::remove_file(note_path(pib_dir, ns, &note.device)).map_err(failed)?;
            gone.extend(note.given.map(|g| g.packet));
            continue;
        }
        let delivery = known.iter().find(|(k, _)| *k == note.device);
        let to = delivery.and_then(|(_, d)| targets.iter().find(|t| t.recipient == *d.name));
        let Some(to) = to.filter(|_| !keys.is_empty()) else {
            continue;
        };
        if (note.given.as_ref()).is_some_and(|g| g.to == to.recipient && g.keys == keys) {
            continue;
        }
        let Some(of) = packets_for(ns, &to.recipient) else {
            continue;
        };
        let packet = of.append_version(enc::now_ms());
        let content = enc::enc_keys(pib)
            .older(&keys, &to.public, &packet)
            .map_err(enc::refused)?;
        let device = enc::device_signer(pib, ns)?;
        let wire = enc::sign_packet(&device, DataBuilder::new(packet.clone(), &content)).await?;
        enc::to_outbox(pib_dir, ns, &[wire]).map_err(failed)?;
        gone.extend(note.given.map(|g| g.packet));
        tracing::info!(target: "security", device = %note.device, keys = keys.len(), "gave a paired device the earlier encryption keys");
        let given = Some(Given {
            packet,
            to: to.recipient.clone(),
            keys: keys.clone(),
        });
        let note = Note {
            device: note.device,
            given,
        };
        keep(pib_dir, ns, &note).map_err(failed)?;
    }
    Ok(gone)
}

/// A root device that a person's pairing ended with: the one whose grant the SUCCESS of the CA
/// carried, once a person had approved the request there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedRoot {
    /// Its device key, by name.
    pub key: Name,
    /// SHA-256 of that key's bits. Whoever signs a trust context, or certifies in it, can give the
    /// name to another key.
    pub digest: [u8; 32],
}

/// What a device keeps of its pairings in a namespace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Paired {
    /// The root device that this one takes earlier keys from, and may hand its own to.
    pub root: Option<PairedRoot>,
    /// Earlier keys were taken from it since that pairing. The first time they replace whatever is
    /// held: another may have certified a key of their own under the name of one of these. Never
    /// after that: a copy of the root device's keys, stolen later, spoils nothing here.
    pub settled: bool,
    /// That of the last pairing that ended, and the device key it certified. It counts for nothing
    /// until the person has said that both devices showed the same digits.
    pub last: Option<(Name, PairedRoot)>,
}

impl Paired {
    pub(crate) fn encode(&self) -> String {
        let of = |r: &PairedRoot| format!("{} {}", crate::hex(&r.digest), r.key);
        let root = self.root.iter().map(|r| format!("root {}\n", of(r)));
        let last = (self.last.iter()).map(|(device, r)| format!("last {}\n{device}\n", of(r)));
        let settled = self.settled.then(|| "settled\n".to_owned());
        root.chain(settled).chain(last).collect()
    }

    pub(crate) fn decode(text: &str) -> Option<Paired> {
        let of = |line: &str| {
            let (digest, key) = line.split_once(' ')?;
            Some(PairedRoot {
                key: key.parse().ok()?,
                digest: enc::unhex(digest)?,
            })
        };
        let mut paired = Paired::default();
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if line == "settled" {
                paired.settled = true;
                continue;
            }
            match line.split_once(' ')? {
                ("root", rest) => paired.root = Some(of(rest)?),
                ("last", rest) => paired.last = Some((lines.next()?.parse().ok()?, of(rest)?)),
                _ => return None,
            }
        }
        Some(paired)
    }
}

/// An enrollment a person approved, as it ends.
#[derive(Clone)]
pub(crate) struct Approved {
    /// The key it certified.
    pub(crate) device: Name,
    /// The device was in the namespace with no other key: nothing it holds came from another root
    /// device, so this one counts at once.
    pub(crate) first: bool,
}

/// Note the root device of the pairing `of`, which signed the `grant` that SUCCESS carried.
pub(crate) async fn note_root(
    store: &dyn ContextStore,
    ctx: &SignedTrustContext,
    grant: &Data,
    of: &Approved,
    validator: &ndn_security::Validator,
) {
    let ns = ctx.namespace();
    let ValidationResult::Valid(safe) = validator.validate_chain(grant).await else {
        return;
    };
    let Some(root) = signer_of(&safe).filter(|r| ctx.has_key_role(&r.key, KeyRole::ROOT_DEVICE))
    else {
        return;
    };
    let noted = store.paired(ns).and_then(|was| {
        let mut now = was.clone();
        now.last = Some((of.device.clone(), root.clone()));
        if of.first && now.root.is_none() {
            now.root = Some(root);
        }
        if now == was {
            return Ok(());
        }
        store.keep_paired(ns, &now)
    });
    if let Err(e) = noted {
        tracing::warn!(target: "security", error = %e, "which root device this one was paired with was not written down; earlier encryption keys are taken by their certificates alone");
    }
}

fn signer_of(safe: &ndn_security::SafeData) -> Option<PairedRoot> {
    Some(PairedRoot {
        key: key_name_of(safe.signer()?),
        digest: safe.signer_key_digest()?,
    })
}

// ── a device ───────────────────────────────────────────────────────────────

impl Participant {
    /// The person paired this device again by a code typed here, the enrollment that certified
    /// `device` ended well, and they said that both devices showed the same digits: from now on
    /// this device takes their earlier encryption keys from the root device it ended with, and
    /// from no other. A device's first pairing in `ns` needs no call. Never to be called for a
    /// pairing that was stopped, or whose digits nobody compared: the CA alone can approve.
    pub fn paired_by_code(&self, ns: &Name, device: &Name) -> Result<(), String> {
        let mut paired = self.store().paired(ns)?;
        // One noted before a recovery is of a root device that is gone.
        let ctx = self.held_context(ns);
        let stands = |root: &PairedRoot| {
            ctx.is_some_and(|ctx| ctx.has_key_role(&root.key, KeyRole::ROOT_DEVICE))
        };
        match &paired.last {
            Some((of, root)) if of == device && stands(root) => {
                paired.root = Some(root.clone());
                paired.settled = false;
            }
            _ => {
                return Err(format!(
                    "which root device certified {device} is not known here yet: keep both \
                     devices on and online, and try again; else pair this device again"
                ));
            }
        }
        self.store().keep_paired(ns, &paired)
    }

    /// Hand the person's earlier encryption keys up to the root device this one was last paired
    /// with by a code, and to no other; how many. For a root device recovered on a computer that
    /// had nothing: the person was told on this device that the other one will get every key this
    /// device has, and read everything sealed to them, and said yes. To be called once such a
    /// pairing has ended well, `signer` this device's key in `ns`. The root device takes them at
    /// its next pass.
    pub async fn hand_up_older(
        &self,
        ns: &Name,
        signer: std::sync::Arc<dyn ndn_security::Signer>,
    ) -> Result<usize, String> {
        let store = self.store();
        let keys = self
            .enc
            .get()
            .ok_or("this device holds no encryption keys")?;
        let ctx = self.held_context(ns);
        let ctx = ctx.ok_or("this device doesn't hold that namespace")?;
        let cancel = tokio_util::sync::CancellationToken::new();
        let _faces = cancel.clone().drop_guard();
        let validator = enc::validator(self.engine(), self.keyring(), &cancel);
        let paired = store.paired(ns)?.root;
        let of = root_delivery(ns);
        let own = self.publisher().map(|p| p.face());
        let Some(to) = enc::fetch_past(self.engine(), own, of.clone(), true).await else {
            return Err(
                "the root device doesn't answer: keep both devices on and online, and \
                        try again"
                    .into(),
            );
        };
        let theirs = to.name.has_prefix(&of)
            && matches!(validator.validate_chain(&to).await,
                ValidationResult::Valid(safe) if paired.is_some() && signer_of(&safe) == paired);
        let public = to.content().and_then(|c| ndn_security::unwrap_x25519(c));
        let Some(public) = public.filter(|_| theirs) else {
            return Err(
                "the device that answers is not the root device this one was paired \
                        with, so it gets no keys: pair this device with it by a code first"
                    .into(),
            );
        };
        let versions = store.stored_versions(ns).unwrap_or_default();
        let versions: Vec<&SignedTrustContext> = (versions.iter())
            .filter_map(|s| s.read.as_ref().ok().map(|(c, _)| c))
            .collect();
        let current = listed(&ctx);
        let held = keys.held().map_err(|e| e.why)?;
        let older = (held.into_iter().map(|(key, _)| key))
            .filter(|key| ndn_security::is_enc_key_name(ns, key) && Some(key) != current.as_ref());
        let (mut older, fit) = newest_first(older, versions.iter().copied());
        older.truncate(fit);
        if older.is_empty() {
            return Ok(0);
        }
        let under = handed_up_by(&enc::identity_of(signer.key_name()));
        let packet = under.clone().append_version(enc::now_ms());
        let content = keys.older(&older, &public, &packet).map_err(|e| e.why)?;
        let wire = enc::sign_packet(&signer, DataBuilder::new(packet, &content))
            .await
            .map_err(|e| e.refusal.reason)?;
        for before in store.stored_enc_packets(ns)? {
            if let Ok(d) = Data::decode(before)
                && d.name.has_prefix(&under)
            {
                store.forget_enc_packet(ns, &d.name)?;
            }
        }
        store.persist_enc_packet(ns, &wire)?;
        self.serve_handed_up(ns, signer.key_name());
        Ok(older.len())
    }

    /// Serve what the device with the key `device` handed up in `ns`, if anything is kept.
    pub(crate) fn serve_handed_up(&self, ns: &Name, device: &Name) {
        let under = handed_up_by(&enc::identity_of(device));
        let Some(own) = self.own_certs() else { return };
        for wire in self.store().stored_enc_packets(ns).unwrap_or_default() {
            if Data::decode(wire.clone()).is_ok_and(|d| d.name.has_prefix(&under)) {
                own.serve_delivery(wire);
            }
        }
    }
}

/// Take the earlier person keys of `ctx`'s namespace that the root device sealed to this device.
/// Others are asked: neither this node's Content Store nor
/// its publisher on the face `own` answers.
pub(crate) async fn take(
    store: &dyn ContextStore,
    keys: &EncKeys,
    ctx: &SignedTrustContext,
    validator: &ndn_security::Validator,
    engine: &ndn_engine::ForwarderEngine,
    own: Option<ndn_transport::FaceId>,
) -> Result<usize, Refused> {
    let ns = ctx.namespace();
    let note = store.paired(ns).unwrap_or_else(|e| {
        tracing::warn!(target: "security", error = %e, "which root device this one was paired with cannot be read");
        Paired::default()
    });
    let paired = &note.root;
    let mends = paired.is_some() && !note.settled;
    let held = keys.held()?;
    // A device paired later may know no version that names an earlier key: it asks each time.
    if paired.is_none() && holds_all(store, ctx, &held) {
        return Ok(0);
    }
    let current = listed(ctx);
    let mut taken = 0;
    for (via, _) in &held {
        if !crate::enc_device::is_delivery_of(ns, via) {
            continue;
        }
        let Some(of) = packets_for(ns, via) else {
            continue;
        };
        let Some(packet) = enc::fetch_past(engine, own, of, true).await else {
            continue;
        };
        if !is_older(ns, &packet.name) {
            continue;
        }
        let from = match validator.validate_chain(&packet).await {
            ValidationResult::Valid(safe) => match paired {
                Some(root) => signer_of(&safe).as_ref() == Some(root),
                None => (safe.signer())
                    .is_some_and(|l| ctx.has_key_role(&key_name_of(l), KeyRole::ROOT_DEVICE)),
            },
            _ => false,
        };
        if !from {
            tracing::warn!(target: "security", name = %packet.name, "older encryption keys that don't come from the root device this one was paired with are not taken");
            continue;
        }
        // The current key comes by a grant, whose secret is checked against its certificate.
        let may = |key: &Name, public: &[u8; 32], held: Option<&[u8; 32]>| {
            current.as_ref() != Some(key)
                && (mends || fits(store, ns, key, public, held, paired.is_some()))
        };
        let given = keys.apply_older(&packet, ns, via, may)?;
        taken += given.iter().filter(|(_, new)| *new).count();
        if mends {
            let mut now = store.paired(ns).unwrap_or_default();
            if now.root == note.root {
                now.settled = true;
                if let Err(e) = store.keep_paired(ns, &now) {
                    tracing::warn!(target: "security", error = %e, "that earlier encryption keys were taken since the pairing was not written down");
                }
            }
        }
    }
    if taken > 0 {
        tracing::info!(target: "security", namespace = %ns, keys = taken, "this device holds earlier encryption keys of the person");
    }
    Ok(taken)
}

/// Whether every person key that `ctx` revokes or a kept version lists is among `held`.
fn holds_all(
    store: &dyn ContextStore,
    ctx: &SignedTrustContext,
    held: &[(Name, ndn_security::KeyId)],
) -> bool {
    let holds = |key: &Name| {
        !ndn_security::is_enc_key_name(ctx.namespace(), key) || held.iter().any(|(k, _)| k == key)
    };
    let kept = store.stored_versions(ctx.namespace()).unwrap_or_default();
    ctx.revocations().iter().all(holds)
        && (kept.iter().filter_map(|s| s.read.as_ref().ok()))
            .all(|(v, _)| v.keys_with_role(KeyRole::PERSON_ENCRYPTION).all(holds))
}

/// Whether the earlier key `key` may be kept with the bits `public`: those of a certificate kept
/// here, in the place of others that no certificate has; with no certificate kept, only if it may
/// come `without` one and nothing is `held`.
fn fits(
    store: &dyn ContextStore,
    ns: &Name,
    key: &Name,
    public: &[u8; 32],
    held: Option<&[u8; 32]>,
    without: bool,
) -> bool {
    match certified(store, ns, key) {
        Some(of) => of.contains(public) && held.is_none_or(|h| !of.contains(h)),
        None => without && held.is_none(),
    }
}

/// The public keys that the certificates kept here, each validated, say `key` has; none kept:
/// `None`.
fn certified(store: &dyn ContextStore, ns: &Name, key: &Name) -> Option<Vec<[u8; 32]>> {
    let kept = store.stored_enc_packets(ns).unwrap_or_default();
    let of: Vec<[u8; 32]> = (kept.into_iter())
        .filter_map(|wire: Bytes| Data::decode(wire).ok())
        .filter(|d| d.name.has_prefix(key))
        .filter_map(|d| ndn_security::unwrap_x25519(d.content()?))
        .collect();
    (!of.is_empty()).then_some(of)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_reads_as_it_was_written() {
        let n = |s: &str| s.parse::<Name>().unwrap();
        let mut note = Note {
            device: n("/home/bob/member/phone/KEY/1"),
            given: None,
        };
        assert_eq!(Note::decode(&note.encode()).as_ref(), Some(&note));
        note.given = Some(Given {
            packet: n("/home/bob/32=enc/32=grant/32=older/x").append_version(7),
            to: n("/home/bob/member/phone/32=enc/x"),
            keys: vec![n("/home/bob/32=enc/KEY/0011223344556677")],
        });
        assert_eq!(Note::decode(&note.encode()).as_ref(), Some(&note));
        assert_eq!(Note::decode("/home/bob\n/x\n"), None);

        let root = PairedRoot {
            key: n("/home/bob/admin/desk/KEY/device"),
            digest: [7; 32],
        };
        let mut paired = Paired::default();
        assert_eq!(Paired::decode(&paired.encode()).as_ref(), Some(&paired));
        paired.last = Some((n("/home/bob/member/phone/KEY/1"), root.clone()));
        assert_eq!(Paired::decode(&paired.encode()).as_ref(), Some(&paired));
        paired.root = Some(root);
        paired.settled = true;
        assert_eq!(Paired::decode(&paired.encode()).as_ref(), Some(&paired));
        assert_eq!(Paired::decode("root 07 /x\n"), None);
    }

    /// Of more keys than fit, the newest are given; what is left out are the oldest.
    #[test]
    fn the_oldest_keys_are_left_out() {
        let key = |i: u64| -> Name { format!("/home/bob/32=enc/KEY/{i:016x}").parse().unwrap() };
        let most = OLDER_KEYS_MAX as u64;
        let versions: Vec<SignedTrustContext> = (1..=most + 2)
            .map(|v| {
                SignedTrustContext::hierarchical("/home/bob".parse().unwrap())
                    .with_key_role(KeyRole::PERSON_ENCRYPTION, key(v))
                    .with_version(v)
            })
            .collect();
        let (mut keys, fit) = newest_first((1..=most + 2).map(key), &versions);
        assert_eq!(keys.split_off(fit), [key(2), key(1)]);
        assert_eq!((keys.len(), &keys[0]), (OLDER_KEYS_MAX, &key(most + 2)));
    }
}
