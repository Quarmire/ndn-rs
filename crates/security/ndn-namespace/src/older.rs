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
//!   takes older keys from that one alone (`take`). One with no such note, or whose noted root
//!   device is none any more, takes a key only with the bits its certificate says.
//! - After a recovery on a computer that had nothing, the root device lacks them itself. A device
//!   paired with it again by a code hands them up when the person says so
//!   ([`Participant::hand_up_older`]); the root device takes them from the devices it noted
//!   (`take_handed_up`), and gives them on.
//! - No key held is lost by what another device sends: other bits for its name stand beside it.

use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name};
use ndn_refusal::Refused;
use ndn_security::cert_name::key_name_of;
use ndn_security::{
    EncKeys, FilePib, KeyId, KeyRole, OLDER_KEYS_MAX, SignedTrustContext, ValidationResult,
    secure_fs,
};

use crate::publish::enc::{keyword, ns_dir, prefix};
use crate::root::RootError;
use crate::root::enc::{self, is_target_role, listed};
use crate::{ContextStore, Participant};

/// `<pib>/enc/older/<namespace>/`: the devices that get older keys.
const OLDER: &str = "older";

/// The most keys one device hands up to the root device, all its packets together: two full ones.
/// Each such device was approved by the person, so this bounds what one let in by mistake can fill.
const HANDED_MAX: usize = 2 * OLDER_KEYS_MAX;

/// The most keys a device takes from the root device of one pairing: four full packets. Past it
/// that root device gives this one no more until the person pairs the two again.
const TAKEN_MAX: usize = 4 * OLDER_KEYS_MAX;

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
    /// Each with the id of its bits; none where an earlier build noted the names alone.
    keys: Vec<(Name, KeyId)>,
}

/// How many keys may still be taken from one device.
struct Room {
    left: Cell<usize>,
    /// Whether one was left for want of room.
    full: Cell<bool>,
}

impl Room {
    fn of(most: usize, taken: usize) -> Room {
        Room {
            left: Cell::new(most.saturating_sub(taken)),
            full: Cell::new(false),
        }
    }

    fn takes(&self) -> bool {
        let left = self.left.get();
        self.left.set(left.saturating_sub(1));
        self.full.set(self.full.get() || left == 0);
        left > 0
    }
}

fn id_text(id: &KeyId) -> String {
    id.0.iter().map(|b| format!("{b:02x}")).collect()
}

fn id_of(text: &str) -> Option<KeyId> {
    let bits = u64::from_str_radix(text, 16)
        .ok()
        .filter(|_| text.len() == 16)?;
    Some(KeyId(bits.to_be_bytes()))
}

impl Note {
    fn encode(&self) -> String {
        let mut text = format!("{}\n", self.device);
        if let Some(given) = &self.given {
            text.push_str(&format!("{}\n{}\n", given.packet, given.to));
            for (key, id) in &given.keys {
                text.push_str(&format!("{key} {}\n", id_text(id)));
            }
        }
        text
    }

    fn decode(text: &str) -> Option<Note> {
        let mut lines = text.lines();
        let device = lines.next()?.parse().ok()?;
        let given = match lines.next() {
            None => None,
            Some(packet) => Some(Given {
                packet: packet.parse().ok()?,
                to: lines.next()?.parse().ok()?,
                keys: lines
                    .filter_map(|l| l.split_once(' '))
                    .map(|(key, id)| Some((key.parse().ok()?, id_of(id)?)))
                    .collect::<Option<_>>()?,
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
    let pib = crate::root::open_pib(pib_dir, keeper)?;
    let (keys, fit) = older_keys(&pib, newest)?;
    let mut out: Vec<Name> = (keys.into_iter().skip(fit))
        .filter(|k| !k.doubted)
        .map(|k| k.key)
        .collect();
    out.dedup();
    Ok(out)
}

fn handed_path(pib_dir: &Path, ns: &Name) -> PathBuf {
    ns_dir(pib_dir, OLDER, ns).join("handed")
}

/// A key that a device handed up to this one. Nothing says that it is a true one: whatever else
/// is held or comes under its name stays beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Handed {
    key: Name,
    /// The id of its bits, and the device key that signed it or the escrow key it was sealed to;
    /// an earlier build noted neither.
    bits: Option<(KeyId, Name)>,
}

impl Handed {
    fn encode(&self) -> String {
        match &self.bits {
            Some((id, by)) => format!("{} {} {by}\n", self.key, id_text(id)),
            None => format!("{}\n", self.key),
        }
    }

    fn decode(line: &str) -> Option<Handed> {
        let mut parts = line.split(' ');
        let key = parts.next()?.parse().ok()?;
        let bits = match parts.next() {
            Some(id) => Some((id_of(id)?, parts.next()?.parse().ok()?)),
            None => None,
        };
        Some(Handed { key, bits })
    }

    fn is(&self, key: &Name, id: &KeyId) -> bool {
        self.key == *key && self.bits.as_ref().is_none_or(|(of, _)| of == id)
    }
}

/// The keys the person's devices handed up to this one, which no version kept here may name.
fn handed(pib_dir: &Path, ns: &Name) -> io::Result<Vec<Handed>> {
    match std::fs::read_to_string(handed_path(pib_dir, ns)) {
        Ok(text) => Ok(text.lines().filter_map(Handed::decode).collect()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Note `given`, each with the id of its bits and whether it is new here, as given `by`. One that
/// this device had by itself needs nobody's word. How many are noted anew.
fn note_given(
    pib_dir: &Path,
    ns: &Name,
    by: &Name,
    given: impl IntoIterator<Item = (Name, KeyId, bool)>,
) -> io::Result<usize> {
    let mut all = handed(pib_dir, ns)?;
    let before = all.len();
    for (key, id, new) in given {
        let known: Vec<&Handed> = all.iter().filter(|h| h.is(&key, &id)).collect();
        let says = |h: &&Handed| h.bits.as_ref().is_none_or(|(_, of)| of == by);
        if (new || !known.is_empty()) && !known.iter().any(says) {
            let bits = Some((id, by.clone()));
            all.push(Handed { key, bits });
        }
    }
    let more = all.len() - before;
    if more > 0 {
        let text: String = all.iter().map(Handed::encode).collect();
        secure_fs::create_private_dir_all(&ns_dir(pib_dir, OLDER, ns))?;
        secure_fs::write_private(&handed_path(pib_dir, ns), text)?;
    }
    Ok(more)
}

/// Note what a recovery `opens` with the escrow key `escrow` and no certificate vouches for, as
/// given by that key: a thief who had the root device could seal any number to it.
pub(crate) fn note_escrowed(
    pib: &FilePib,
    ns: &Name,
    escrow: &Name,
    opens: Vec<(Name, KeyId, bool)>,
) -> Result<(), RootError> {
    let held = enc::enc_keys(pib).person_keys(ns).map_err(enc::refused)?;
    let given = (opens.into_iter())
        .filter(|(.., certified)| !certified)
        .map(|(key, id, _)| {
            let new = !held.iter().any(|(k, of)| *k == key && *of == id);
            (key, id, new)
        });
    note_given(pib.root(), ns, escrow, given)
        .map(|_| ())
        .map_err(|e| enc::local("which keys the kit brought was not written down", e))
}

/// Whether `by`, which gave a key, is a device that `ctx` removed. An escrow key ends with its
/// kit; that says nothing against what it brought.
fn is_removed(ctx: &SignedTrustContext, by: &Name) -> bool {
    ctx.is_revoked(by) && !ndn_security::is_escrow_key_name(ctx.namespace(), by)
}

/// An earlier key held, by the id of its bits.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Older {
    key: Name,
    id: KeyId,
    /// Only devices that were removed since handed it up: it goes last, so that what one of them
    /// made up takes no room in a packet. It may be true all the same, so it stays.
    doubted: bool,
}

/// `keys` (those of one name together, the first the best known), in the order they are given
/// in: those of a name that a version lists or revokes before any other, one of each name before
/// a second, a later version's first; the `doubted` last. And how many of them one packet holds.
/// So neither many bits for one name nor made-up names crowd out the rest.
fn newest_first<'a>(
    keys: impl Iterator<Item = Older>,
    versions: impl IntoIterator<Item = &'a SignedTrustContext> + Clone,
) -> (Vec<Older>, usize) {
    let mut seen: HashMap<(Name, bool), usize> = HashMap::new();
    let mut keys: Vec<_> = keys
        .map(|k| {
            let lists =
                |v: &&SignedTrustContext| v.has_key_role(&k.key, KeyRole::PERSON_ENCRYPTION);
            let at = versions.clone().into_iter().filter(lists);
            let at = at.map(|v| v.version()).max().unwrap_or(0);
            let nth = seen.entry((k.key.clone(), k.doubted)).or_default();
            *nth += 1;
            let unnamed = !enc::names_key(versions.clone(), &k.key);
            let place = (k.doubted, unnamed, *nth, Reverse((at, k.key.clone())));
            (place, k)
        })
        .collect();
    keys.sort_by(|(a, _), (b, _)| a.cmp(b));
    let fit = keys.len().min(OLDER_KEYS_MAX);
    (keys.into_iter().map(|(_, k)| k).collect(), fit)
}

/// The person keys held at `pib` beside the current one that a stored version names or a device
/// handed up. Any other was made for a version that is not signed yet: a device removed by that
/// version must not have it.
fn older_keys(pib: &FilePib, ctx: &SignedTrustContext) -> Result<(Vec<Older>, usize), RootError> {
    let ns = ctx.namespace();
    let versions = enc::stored_versions(pib.root(), ns)?;
    let handed = handed(pib.root(), ns)
        .map_err(|e| enc::local("the keys that were handed up cannot be read", e))?;
    let current = listed(ctx);
    let held = enc::enc_keys(pib).person_keys(ns).map_err(enc::refused)?;
    let keys = held.into_iter().filter_map(|(key, id)| {
        let by: Vec<&Handed> = handed.iter().filter(|h| h.is(&key, &id)).collect();
        let earlier =
            Some(&key) != current.as_ref() && (enc::names_key(&versions, &key) || !by.is_empty());
        let removed = |h: &&Handed| (h.bits.as_ref()).is_some_and(|(_, by)| is_removed(ctx, by));
        let doubted = !by.is_empty() && by.iter().all(removed);
        earlier.then_some(Older { key, id, doubted })
    });
    Ok(newest_first(keys, &versions))
}

/// How many secrets of one earlier key are granted to an escrow key: a kit's packets are kept by
/// every node of the person, and fetched one by one at a recovery.
const ESCROWED_MAX: usize = 16;

/// The person keys held at `pib`, each with the ids of its bits that go to an escrow key: what
/// this device had by itself, then one that each giver gave before a second of any; what only
/// devices gave that `newest` removed goes last. So whoever gave many keeps no other's out.
pub(crate) fn for_escrow(
    pib: &FilePib,
    newest: &SignedTrustContext,
) -> Result<Vec<(Name, Vec<KeyId>)>, RootError> {
    let ns = newest.namespace();
    let handed = handed(pib.root(), ns)
        .map_err(|e| enc::local("the keys that were handed up cannot be read", e))?;
    let held = enc::enc_keys(pib).person_keys(ns).map_err(enc::refused)?;
    let mut out: Vec<(Name, Vec<KeyId>)> = Vec::new();
    for (key, id) in held {
        match out.last_mut().filter(|(k, _)| *k == key) {
            Some((_, ids)) => ids.push(id),
            None => out.push((key, vec![id])),
        }
    }
    for (key, ids) in &mut out {
        fair(key, ids, &handed, |by| is_removed(newest, by));
        if ids.len() > ESCROWED_MAX {
            tracing::warn!(target: "security", %key, given = ids.len(), most = ESCROWED_MAX, "devices gave more secrets for one earlier encryption key than a kit with escrow gets; the rest are held on this device alone: remove the device that gave them if you don't know it");
            ids.truncate(ESCROWED_MAX);
        }
    }
    Ok(out)
}

/// `ids`, the secrets held for `key`, in the order [`for_escrow`] says.
fn fair(key: &Name, ids: &mut [KeyId], handed: &[Handed], removed: impl Fn(&Name) -> bool) {
    let mut given: HashMap<&Name, usize> = HashMap::new();
    let mut place: HashMap<KeyId, (bool, usize)> = HashMap::new();
    for h in handed.iter().filter(|h| h.key == *key) {
        let Some((id, by)) = &h.bits else { continue };
        let nth = given.entry(by).or_default();
        *nth += 1;
        let of_it = (removed(by), *nth);
        let at = place.entry(*id).or_insert(of_it);
        *at = (*at).min(of_it);
    }
    ids.sort_by_key(|id| place.get(id).copied().unwrap_or_default());
}

/// `keys` as [`EncKeys::older`] takes them.
fn in_packet(keys: Vec<Older>) -> Vec<(Name, KeyId)> {
    keys.into_iter().map(|k| (k.key, k.id)).collect()
}

/// The root device's own delivery key.
fn own_delivery(pib: &FilePib, ns: &Name) -> Result<Option<Data>, RootError> {
    let own = enc::device_signer(pib, ns)?;
    let known = enc::directory(pib.root())?;
    Ok((known.into_iter()).find_map(|(k, d)| (k == *own.key_name()).then_some(d)))
}

/// Put the root device's delivery key into the outbox, for the devices that hand keys up, unless
/// it is served.
pub(crate) async fn publish_own(pib: &FilePib, ns: &Name) -> Result<(), RootError> {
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

/// Take the earlier keys that the noted devices whose key counts by `ctx` hand up, each beside
/// whatever is held under its name: one that was let in by mistake can put in false ones, but
/// takes the place of none. No device puts in more than [`HANDED_MAX`].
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
    let current = listed(ctx);
    for (device, packet) in futures::future::join_all(asked).await.into_iter().flatten() {
        let all = handed(pib_dir, ns).map_err(failed)?;
        let by_it = |h: &&Handed| h.bits.as_ref().is_some_and(|(_, by)| *by == device);
        let room = Room::of(HANDED_MAX, all.iter().filter(by_it).count());
        let may = |key: &Name, _: &[u8; 32]| current.as_ref() != Some(key) && room.takes();
        let certified = |key: &Name, public: &[u8; 32]| is_certified(&store, ns, key, public);
        let given = match enc::enc_keys(pib).apply_older(&packet, ns, &own.name, may, certified) {
            Ok(given) => given,
            Err(e) => {
                tracing::warn!(target: "security", %device, error = %e, "the keys a device handed up don't open here: pair it with this device again");
                continue;
            }
        };
        if room.full.get() {
            tracing::warn!(target: "security", %device, most = HANDED_MAX, "a device hands up more earlier encryption keys than one may; the rest of its keys are not taken: remove it if you don't know it, or pair another device with this one");
        }
        let more = note_given(pib_dir, ns, &device, given).map_err(failed)?;
        if more > 0 {
            tracing::info!(target: "security", %device, keys = more, "took the earlier encryption keys a device handed up");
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
    let keys = in_packet(keys);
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
            .older(ns, &keys, &to.public, &packet)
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
    /// How many keys it gave that were new here since that pairing, at most 760: four full packets.
    pub taken: usize,
    /// That of the last pairing that ended, and the device key it certified. It counts for nothing
    /// until the person has said that both devices showed the same digits.
    pub last: Option<(Name, PairedRoot)>,
}

impl Paired {
    pub(crate) fn encode(&self) -> String {
        let of = |r: &PairedRoot| format!("{} {}", crate::hex(&r.digest), r.key);
        let root = self.root.iter().map(|r| format!("root {}\n", of(r)));
        let last = (self.last.iter()).map(|(device, r)| format!("last {}\n{device}\n", of(r)));
        let taken = (self.taken > 0).then(|| format!("taken {}\n", self.taken));
        root.chain(taken).chain(last).collect()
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
            // An earlier build noted that the first packet had come.
            if line == "settled" {
                continue;
            }
            match line.split_once(' ')? {
                ("taken", n) => paired.taken = n.parse().ok()?,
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
                paired.taken = 0;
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
        let held = keys.person_keys(ns).map_err(|e| e.why)?.into_iter();
        let older =
            (held.filter(|(key, _)| Some(key) != current.as_ref())).map(|(key, id)| Older {
                key,
                id,
                doubted: false,
            });
        let (mut older, fit) = newest_first(older, versions.iter().copied());
        older.truncate(fit);
        if older.is_empty() {
            return Ok(0);
        }
        let under = handed_up_by(&enc::identity_of(signer.key_name()));
        let packet = under.clone().append_version(enc::now_ms());
        let older = in_packet(older);
        let content = keys
            .older(ns, &older, &public, &packet)
            .map_err(|e| e.why)?;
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
    // One that is no root device any more gives nothing: whoever is it now, this device wasn't
    // paired with, and gives only what a certificate vouches for.
    let paired = &(note.root.clone()).filter(|r| ctx.has_key_role(&r.key, KeyRole::ROOT_DEVICE));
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
        let certified = |key: &Name, public: &[u8; 32]| is_certified(store, ns, key, public);
        let room = Room::of(TAKEN_MAX, note.taken + taken);
        let may = |key: &Name, public: &[u8; 32]| {
            current.as_ref() != Some(key)
                && match paired {
                    Some(_) => room.takes(),
                    None => certified(key, public),
                }
        };
        let given = keys.apply_older(&packet, ns, via, may, certified)?;
        if room.full.get() {
            tracing::warn!(target: "security", namespace = %ns, most = TAKEN_MAX, "the root device gives more earlier encryption keys than one pairing brings; the rest are not taken: pair this device with it again by a code");
        }
        let new = given.iter().filter(|(.., new)| *new).count();
        taken += new;
        if paired.is_some() && new > 0 {
            let mut now = store.paired(ns).unwrap_or_default();
            if now.root == note.root {
                now.taken = now.taken.saturating_add(new);
                if let Err(e) = store.keep_paired(ns, &now) {
                    tracing::warn!(target: "security", error = %e, "how many earlier encryption keys were taken since the pairing was not written down");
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

/// Whether a certificate kept here, each validated, says that `key` has the bits `public`.
fn is_certified(store: &dyn ContextStore, ns: &Name, key: &Name, public: &[u8; 32]) -> bool {
    let kept = store.stored_enc_packets(ns).unwrap_or_default();
    (kept.into_iter())
        .filter_map(|wire: Bytes| Data::decode(wire).ok())
        .filter(|d| d.name.has_prefix(key))
        .any(|d| d.content().and_then(|c| ndn_security::unwrap_x25519(c)) == Some(*public))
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
            keys: vec![(
                n("/home/bob/32=enc/KEY/0011223344556677"),
                KeyId([1, 2, 3, 4, 5, 6, 7, 0x80]),
            )],
        });
        assert_eq!(Note::decode(&note.encode()).as_ref(), Some(&note));
        // An earlier build's note of names alone: the packet is made anew.
        let bare = note.encode().replace(" 0102030405060780", "");
        assert_eq!(Note::decode(&bare).unwrap().given.unwrap().keys, []);
        let mut one = Handed {
            key: n("/home/bob/32=enc/KEY/0011223344556677"),
            bits: Some((KeyId([9; 8]), n("/home/bob/member/phone/KEY/1"))),
        };
        assert_eq!(Handed::decode(one.encode().trim_end()), Some(one.clone()));
        one.bits = None;
        assert_eq!(Handed::decode(one.encode().trim_end()), Some(one));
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
        paired.taken = 7;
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
        let older = |i: u64, id: u8, doubted: bool| Older {
            key: key(i),
            id: KeyId([id; 8]),
            doubted,
        };
        let all = (1..=most + 2).map(|i| older(i, 1, false));
        let (mut keys, fit) = newest_first(all, &versions);
        assert_eq!(
            keys.split_off(fit),
            [older(2, 1, false), older(1, 1, false)]
        );
        assert_eq!((keys.len(), &keys[0].key), (OLDER_KEYS_MAX, &key(most + 2)));

        // One of each name before a second; what only removed devices said is last of all.
        let mixed = [
            older(1, 1, false),
            older(1, 2, false),
            older(2, 3, true),
            older(2, 4, false),
            older(3, 5, true),
        ];
        let (keys, _) = newest_first(mixed.into_iter(), &versions);
        let ids: Vec<u8> = keys.iter().map(|k| k.id.0[0]).collect();
        assert_eq!(ids, [4, 1, 2, 5, 3]);

        // A full packet of made-up names takes no room of a key that a version names, nor do
        // other bits for one; a device takes no more than it may, and says that it was full.
        let made_up = (0..most).map(|i| older(1000 + i, 6, false));
        let all = made_up.chain([older(1, 1, false), older(1, 2, false)]);
        let (keys, fit) = newest_first(all, &versions);
        assert_eq!(keys[..2], [older(1, 1, false), older(1, 2, false)]);
        assert_eq!((fit, keys.len()), (OLDER_KEYS_MAX, OLDER_KEYS_MAX + 2));

        // What goes to escrow: one of each device first, a removed one's last.
        let by = |id: u8, by: &str| Handed {
            key: key(1),
            bits: Some((KeyId([id; 8]), by.parse().unwrap())),
        };
        let handed = [
            by(1, "/a"),
            by(2, "/a"),
            by(3, "/a"),
            by(4, "/b"),
            by(5, "/c"),
        ];
        let mut ids = [1, 2, 3, 4, 5, 6].map(|i| KeyId([i; 8]));
        let gone: Name = "/a".parse().unwrap();
        fair(&key(1), &mut ids, &handed, |_| false);
        assert_eq!(ids.map(|i| i.0[0]), [6, 1, 4, 5, 2, 3]);
        fair(&key(1), &mut ids, &handed, |by| *by == gone);
        assert_eq!(ids.map(|i| i.0[0]), [6, 4, 5, 1, 2, 3]);
        // An escrow key is one giver, however many it brought, and none that was removed.
        let ns: Name = "/home/bob".parse().unwrap();
        let escrow = ndn_security::escrow_key_name(&ns, &[5; 32]).unwrap();
        let mut handed: Vec<Handed> = (10..40).map(|i| by(i, &escrow.to_string())).collect();
        handed.push(by(1, "/b"));
        let mut ids: Vec<KeyId> = (10..40).chain([1]).map(|i| KeyId([i; 8])).collect();
        let ended = SignedTrustContext::hierarchical(ns).with_revocation(escrow.clone());
        assert!(ended.is_revoked(&escrow) && !is_removed(&ended, &escrow));
        fair(&key(1), &mut ids, &handed, |by| is_removed(&ended, by));
        assert_eq!(ids[1], KeyId([1; 8]));
        let room = Room::of(3, 1);
        assert!(room.takes() && room.takes() && !room.full.get());
        assert!(!room.takes() && room.full.get());
        assert!(!Room::of(3, 9).takes());
    }
}
