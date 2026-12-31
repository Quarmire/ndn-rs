//! Making the list of what stood before: the Data that devices whose keys
//! ended had signed for apps before they were lost, which goes on counting
//! ([`ndn_security::stood`], trust-context.md §3.3.15).
//!
//! Every version the root signs asks the running device what is to be added
//! ([`RunningDevice::stood`]) and names the list it comes to; [`add`] signs
//! one for that alone. The list only grows, key by key. The packets are
//! stored beside the contexts once the signing key is unlocked, so a refused
//! operation leaves nothing, and before the version is signed, as a cut's
//! manifest is, and the running device serves them with it.
//!
//! A key can only be listed when the version revokes it with a cut naming its
//! public key: another is left out, and the result says so. A version made by
//! software that knows no list has none; the next one made here names the
//! last list of the same root again. After a recovery
//! only what this device held of the list before the root was lost is carried
//! on: whoever had the root may have added to it.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ndn_cert::report::code;
use ndn_cert::{KeysToEnd, StoodList, bump_context_ending, read_stored_versions};
use ndn_packet::{Data, Name};
use ndn_security::stood::{
    Fill, Listing, MAX_DIGESTS, StoodKey, StoodLists, build, filled, is_stood_part, room,
};
use ndn_security::{KeyRole, RevocationCut, SignedTrustContext, public_key_digest};

use super::collections::LostKey;
use super::device::{RunningDevice, check_device, hand_over, settle};
use super::end_keys::Ending;
use super::{RootError, SecretSource, VersionChange, open_pib, unlock_root};
use crate::admin::HandedOver;

/// What a version about to be signed asks for ([`RunningDevice::stood`]).
pub struct StoodAsk<'a> {
    /// The held version: the keys it revokes, and the list it names.
    pub held: &'a SignedTrustContext,
    /// The device keys the version newly revokes, and since when.
    pub lost: &'a [LostKey],
    /// A recovery: what is listed already and isn't
    /// answered again may be gone, see [the module](self).
    pub compromised: bool,
    base: &'a Base,
}

impl StoodAsk<'_> {
    /// The digests of `key` with this public key in the list the version
    /// starts from: none for a key it doesn't have. `None`: they aren't
    /// whole here, so none can be added either.
    pub fn listed(&self, key: &Name, public_key: &[u8]) -> Option<&[[u8; 32]]> {
        match self.base.of(key, public_key) {
            Some(listed) => listed.real.as_deref(),
            None => Some(&[]),
        }
    }

    /// How many more digests of `key` with this public key fit the list, if
    /// nothing else is added.
    pub fn room(&self, key: &Name, public_key: &[u8]) -> usize {
        let has = self.listed(key, public_key);
        has.map_or(0, |has| room(has.len(), self.base.left()))
    }
}

/// What became of the list in one version.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stood {
    /// The list the version names, when it is another than before.
    pub list: Option<Name>,
    /// The version whose list was started from. After a
    /// recovery it tells the person what was taken for theirs: ask
    /// when the root was lost, since whoever had it may have made that list.
    pub carried_from: Option<CarriedFrom>,
    /// Per key with something added.
    pub added: Vec<AddedOfKey>,
    /// Keys whose digests were given and can't be listed, and why.
    pub left_out: Vec<(Name, String)>,
    /// Why nothing was added: the device couldn't say, or the list there is
    /// can't be read here.
    pub failed: Option<String>,
    /// The list there is, when it can't be read here. [`add`] can go on
    /// without it.
    pub unread: Option<Name>,
    /// The list there is, when it was to be read or added to and wasn't, for
    /// whatever reason ([`note_unread`]).
    not_carried: Option<Name>,
}

/// Where a list was carried on from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedFrom {
    pub version: u64,
    /// When this device stored that version (ms since the Unix epoch).
    pub stored_ms: Option<u64>,
}

/// What was added for one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedOfKey {
    pub key: Name,
    pub added: usize,
    /// Given and not listed: the list is full.
    pub too_many: usize,
}

/// A key of the list there is.
struct Listed {
    entry: StoodKey,
    /// Its digests, without what fills the tree up; `None`: its tree isn't
    /// whole here, so it is carried as it is.
    real: Option<Vec<[u8; 32]>>,
}

/// The list a version starts from.
#[derive(Default)]
struct Base {
    root: Option<Name>,
    from: Option<CarriedFrom>,
    keys: Vec<Listed>,
    /// Some of its entries are not carried on.
    cut: bool,
}

impl Base {
    fn of(&self, key: &Name, public_key: &[u8]) -> Option<&Listed> {
        (self.keys.iter()).find(|k| k.entry.key == *key && k.entry.public_key == public_key)
    }

    /// How much the whole list may still grow.
    fn left(&self) -> usize {
        let has: u64 = self.keys.iter().map(|k| u64::from(k.entry.count)).sum();
        MAX_DIGESTS.saturating_sub(has) as usize
    }
}

fn fill_path(pib_dir: &Path) -> PathBuf {
    let contexts = pib_dir.join(ndn_cert::CONTEXTS_DIR);
    contexts.join("stood-before.fill")
}

/// The secret that tells what fills the trees up; `None` before the first is
/// made here. Lost, or on another device after a recovery, what filled them
/// up counts as listed.
fn kept_fill(pib_dir: &Path) -> Result<Option<Fill>, String> {
    let path = fill_path(pib_dir);
    match std::fs::read(&path) {
        Ok(secret) => Ok(secret.try_into().ok().map(Fill::new)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{} can't be read: {e}", path.display())),
    }
}

/// The list of a version about to be signed. Nothing of it is stored yet, so
/// an operation that is refused, for a wrong passphrase say, leaves nothing.
#[must_use = "its packets are stored by `keep`"]
pub(super) struct Made {
    list: StoodList,
    stood: Stood,
    packets: Vec<Bytes>,
    /// The secret of [`kept_fill`], when it was made for this one.
    new_fill: Option<[u8; 32]>,
    /// The list started from.
    from: Option<Name>,
}

impl Made {
    fn of(from: Option<Name>, list: StoodList, stood: Stood) -> Self {
        Self {
            list,
            stood,
            packets: Vec::new(),
            new_fill: None,
            from,
        }
    }

    /// Not added to: the version names what there is.
    fn failed(ns: &Name, why: String, unread: Option<Name>, from: Option<Name>) -> Self {
        tracing::warn!(target: "security", namespace = %ns, error = %why, "the list of what removed devices made before is not added to");
        let stood = Stood {
            failed: Some(why),
            unread,
            not_carried: from.clone(),
            ..Stood::default()
        };
        Self::of(from, StoodList::Carried, stood)
    }

    /// Store it, once the key that signs the version is unlocked and before
    /// it signs. Killed in between, the secret is there whole or not at all
    /// and is used again, and so are the packets by the same operation tried
    /// again; else they go after a day ([`remove_unreached`]). What can't be
    /// stored isn't named: the version names what there was.
    pub(super) fn keep(self, pib_dir: &Path, ns: &Name) -> (StoodList, Stood) {
        let from = self.from.as_ref();
        let tidied =
            stored_parts(pib_dir, ns).and_then(|p| remove_unreached(pib_dir, ns, &p, from));
        if let Err(e) = tidied {
            tracing::warn!(target: "security", namespace = %ns, error = %e, "list packets no version names any more were not removed");
        }
        match self.store(pib_dir, ns) {
            Ok(()) => (self.list, self.stood),
            Err(why) => {
                let made = Self::failed(ns, why, None, self.from);
                (made.list, made.stood)
            }
        }
    }

    /// [`keep`](Self::keep), and have the version that ends the keys of
    /// `to_end` name it.
    pub(super) fn keep_for(self, pib_dir: &Path, ns: &Name, to_end: &mut KeysToEnd) -> Stood {
        let (list, stood) = self.keep(pib_dir, ns);
        to_end.stood = list;
        stood
    }

    fn store(&self, pib_dir: &Path, ns: &Name) -> Result<(), String> {
        if let Some(secret) = &self.new_fill {
            let path = fill_path(pib_dir);
            // A version may be signed that was filled up with it.
            if kept_fill(pib_dir)?.is_some() {
                return Err(
                    "another operation made its list meanwhile; try again to add to it".into(),
                );
            }
            ndn_security::secure_fs::write_private(&path, secret)
                .map_err(|e| format!("{} can't be written: {e}", path.display()))?;
        }
        for wire in &self.packets {
            let not_stored =
                |e: String| format!("its packets can't be stored beside the contexts: {e}");
            let path = ndn_cert::persist_cut_manifest_packet(pib_dir, ns, wire)
                .map_err(|e| not_stored(e.to_string()))?;
            // One there already is as good as new ([`remove_unreached`]).
            (std::fs::File::options().write(true).open(path))
                .and_then(|file| file.set_modified(std::time::SystemTime::now()))
                .map_err(|e| not_stored(e.to_string()))?;
        }
        Ok(())
    }
}

/// The keys that sign `ctx`'s versions, kits aside: the same ones, the same
/// root.
fn roots(ctx: &SignedTrustContext) -> HashSet<Name> {
    (ctx.anchors().iter())
        .map(|a| a.value().key_name())
        .filter(|k| !ctx.has_key_role(k, KeyRole::RECOVERY_ANCHOR))
        .collect()
}

/// When `path` was last written (ms since the Unix epoch).
pub(super) fn written_ms(path: &Path) -> Option<u64> {
    let at = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
    let at = at.duration_since(std::time::UNIX_EPOCH).ok()?;
    u64::try_from(at.as_millis()).ok()
}

/// A list, and the first version kept here that names it: who made it had to
/// end each key it lists by then.
struct Source {
    ctx: SignedTrustContext,
    list: Name,
    /// When this device stored that version.
    stored_ms: Option<u64>,
}

/// The list the version after `held` starts from. `lost_at`: of a recovery,
/// when the root was lost: nothing stored since counts.
/// A version without a list has the last one of the same root, but for those
/// `given_up` ([`add`]).
fn source(
    pib_dir: &Path,
    held: &SignedTrustContext,
    lost_at: Option<u64>,
    given_up: &[Name],
) -> Result<Option<Source>, String> {
    let ns = held.namespace();
    let before = |at: Option<u64>| lost_at.is_none_or(|lost| at.is_some_and(|at| at < lost));
    let mut kept: Vec<(SignedTrustContext, Option<u64>)> = read_stored_versions(pib_dir, ns)
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter_map(|(path, read)| Some((read.ok()?.0, written_ms(&path))))
        .filter(|(ctx, at)| ctx.version() <= held.version() && before(*at))
        .collect();
    // Its own file may be missing or damaged: the newest is stored apart too.
    if lost_at.is_none() && !kept.iter().any(|(ctx, _)| ctx.version() == held.version()) {
        let held = SignedTrustContext::decode_content(&held.encode_content(), held.version());
        kept.push((held.map_err(|e| e.to_string())?, None));
    }
    kept.sort_by_key(|(ctx, _)| ctx.version());
    let Some(of_root) = kept.last().map(|(ctx, _)| roots(ctx)) else {
        return Ok(None);
    };
    let named = (kept.iter().rev())
        .filter(|(ctx, _)| roots(ctx) == of_root)
        .find_map(|(ctx, _)| ctx.stood_before().filter(|l| !given_up.contains(l)))
        .cloned();
    // A recovery that couldn't read the list it was to carry on left word of it.
    let noted = || {
        let written = written_ms(&ndn_cert::unfinished_list_path(pib_dir, ns));
        ndn_cert::read_unfinished_list(pib_dir, ns)
            .filter(|list| before(written) && !given_up.contains(list))
    };
    let Some(list) = named.or_else(noted) else {
        return Ok(None);
    };
    let first = (kept.into_iter()).find(|(ctx, _)| ctx.stood_before() == Some(&list));
    Ok(first.map(|(ctx, stored_ms)| Source {
        ctx,
        list,
        stored_ms,
    }))
}

/// List packets stored here, by full name.
type Parts = HashMap<Name, (PathBuf, Bytes)>;

fn part(parts: &Parts, name: &Name) -> Option<Data> {
    Data::decode(parts.get(name)?.1.clone()).ok()
}

/// The list packets stored for `ns`.
fn stored_parts(pib_dir: &Path, ns: &Name) -> Result<Parts, String> {
    let stored = ndn_cert::read_cut_manifest_packets(pib_dir, ns).map_err(|e| e.to_string())?;
    Ok((stored.into_iter())
        .filter_map(|(path, wire)| {
            let data = Data::decode(wire.ok()?).ok()?;
            let name = data.name.as_ref().clone();
            let name = name.append_implicit_digest(data.implicit_digest());
            is_stood_part(&name).then(|| (name, (path, data.raw().clone())))
        })
        .collect())
}

/// Why a list isn't made.
enum NotListed {
    /// The index of this one isn't here.
    Unread(Name, String),
    Failed(String),
}

impl From<String> for NotListed {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

/// The list of `source`. What its own version doesn't end by that public key
/// isn't carried on: no list made here says so, but one who had the root may
/// have listed a key that is only ended now.
fn read_base(
    parts: &Parts,
    ns: &Name,
    source: Option<Source>,
    fill: Option<&Fill>,
) -> Result<Base, NotListed> {
    let Some(source) = source else {
        return Ok(Base::default());
    };
    let lists = StoodLists::default();
    lists.take(ns, &source.list, |name| part(parts, name));
    let Some(keys) = lists.keys(ns, &source.list) else {
        let why = format!(
            "the list of version {} isn't on this device ({}); it is fetched from your other \
             devices, and the next version adds to it again",
            source.ctx.version(),
            source.list
        );
        return Err(NotListed::Unread(source.list, why));
    };
    let all = keys.len();
    let keys: Vec<Listed> = (keys.into_iter())
        .filter(|k| ends(&source.ctx, &k.key, &public_key_digest(&k.public_key)).is_ok())
        .map(|entry| {
            let real = lists.digests(&entry);
            let real = real.map(|all| match fill {
                Some(fill) => fill.removed(&entry.public_key, all),
                None => all,
            });
            Listed { entry, real }
        })
        .collect();
    Ok(Base {
        root: Some(source.list),
        from: Some(CarriedFrom {
            version: source.ctx.version(),
            stored_ms: source.stored_ms,
        }),
        cut: keys.len() < all,
        keys,
    })
}

/// The list the version `version` after `held` names, which newly revokes
/// `revoking` with `cuts`: asked of `device` and made. `lost_at`: of
/// a recovery, when the root was lost. A cut that says no
/// public key and names nothing gets the one given for its key. Never an
/// error: a version is not held up by its list.
pub(super) async fn prepare(
    device: &dyn RunningDevice,
    pib_dir: &Path,
    held: &SignedTrustContext,
    version: u64,
    revoking: &[Name],
    cuts: &mut [RevocationCut],
    lost_at: Option<u64>,
) -> Made {
    let gone = ndn_cert::read_lists_given_up(pib_dir, held.namespace());
    let mut named = None;
    let made = async {
        let source = source(pib_dir, held, lost_at, &gone)?;
        named = source.as_ref().map(|s| s.list.clone());
        listed(
            device, pib_dir, held, version, revoking, cuts, lost_at, source,
        )
        .await
    };
    let made = made.await;
    match made {
        Ok(made) => made,
        Err(NotListed::Unread(list, why)) => Made::failed(held.namespace(), why, Some(list), named),
        Err(NotListed::Failed(why)) => Made::failed(held.namespace(), why, None, named),
    }
}

/// A recovery is signed: the list it was to carry on
/// and couldn't is noted for the next version, since the roots change and
/// no version leads back to it. Any earlier note goes: what a recovery that
/// was given up would have carried on isn't.
pub(super) fn note_unread(pib_dir: &Path, ns: &Name, stood: &Stood) {
    let noted = match &stood.not_carried {
        Some(list) => ndn_cert::persist_unfinished_list(pib_dir, ns, list),
        None => ndn_cert::remove_unfinished_list(pib_dir, ns),
    };
    if let Err(e) = noted {
        tracing::warn!(target: "security", namespace = %ns, error = %e, "the list not carried on isn't noted for the next version");
    }
}

/// [`prepare`] for the version after `held` that ends the keys of `to_end`:
/// [`Made::keep_for`] has it name the list.
pub(super) async fn of_version(
    device: &dyn RunningDevice,
    pib_dir: &Path,
    held: &SignedTrustContext,
    to_end: &mut KeysToEnd,
) -> Made {
    let version = held.version().saturating_add(1);
    let (keys, cuts) = (&to_end.keys, &mut to_end.cuts);
    prepare(device, pib_dir, held, version, keys, cuts, None).await
}

#[allow(
    clippy::too_many_arguments,
    reason = "what the version is, passed on from its one caller"
)]
async fn listed(
    device: &dyn RunningDevice,
    pib_dir: &Path,
    held: &SignedTrustContext,
    version: u64,
    revoking: &[Name],
    cuts: &mut [RevocationCut],
    lost_at: Option<u64>,
    source: Option<Source>,
) -> Result<Made, NotListed> {
    let ns = held.namespace();
    let fill = kept_fill(pib_dir)?;
    let parts = stored_parts(pib_dir, ns)?;
    let base = read_base(&parts, ns, source, fill.as_ref())?;
    let lost: Vec<LostKey> = (cuts.iter())
        .filter(|c| revoking.contains(c.key()) && !held.is_revoked(c.key()))
        .filter_map(|c| {
            Some(LostKey {
                key: c.key().clone(),
                digest: c.key_digest().copied(),
                lost_at: c.lost_at()?,
            })
        })
        .collect();
    let ask = StoodAsk {
        held,
        lost: &lost,
        compromised: lost_at.is_some(),
        base: &base,
    };
    let mut stood = Stood {
        carried_from: base.from.clone(),
        ..Stood::default()
    };
    let given = match device.stood(&ask).await {
        Ok(given) => given,
        Err(e) => {
            // What is listed already is carried on all the same.
            stood.failed = Some(e.refusal.reason.clone());
            Vec::new()
        }
    };

    let from = base.root.clone();
    let mut left = base.left();
    let mut new: Vec<Listing> = Vec::new();
    for mut listing in given {
        let mut out = |why: &str| stood.left_out.push((listing.key.clone(), why.to_owned()));
        if let Err(why) = names_it(held, revoking, cuts, &listing) {
            out(why);
            continue;
        }
        let same = |l: &Listing| l.key == listing.key && l.public_key == listing.public_key;
        if new.iter().any(same) {
            out("it was given twice");
            continue;
        }
        let before = base.of(&listing.key, &listing.public_key);
        let has = match before {
            None => &[][..],
            Some(Listed { real: Some(r), .. }) => r,
            Some(_) => {
                out("what is listed of it already isn't whole on this device yet; try again");
                continue;
            }
        };
        let mut seen: HashSet<[u8; 32]> = has.iter().copied().collect();
        listing.digests.retain(|d| seen.insert(*d));
        let given = listing.digests.len();
        listing.digests.truncate(room(has.len(), left));
        let added = listing.digests.len();
        if given > 0 {
            stood.added.push(AddedOfKey {
                key: listing.key.clone(),
                added,
                too_many: given - added,
            });
        }
        if added == 0 {
            continue;
        }
        let was = before.map_or(0, |b| b.entry.count as usize);
        left = (left + was).saturating_sub(filled(has.len() + added));
        listing.digests.extend_from_slice(has);
        if let Some(before) = before {
            listing.lost_at = before.entry.lost_at;
        }
        new.push(listing);
    }
    if new.is_empty() && !base.cut {
        // Named as it is. A recovery must say so, and
        // a version after one without a list.
        let list = match base.root {
            Some(list) if lost_at.is_some() || held.stood_before() != Some(&list) => {
                stood.list = Some(list.clone());
                StoodList::Named(list)
            }
            _ => StoodList::Carried,
        };
        return Ok(Made::of(from, list, stood));
    }
    let remade =
        |k: &StoodKey| (new.iter()).any(|l| l.key == k.key && l.public_key == k.public_key);
    let carried: Vec<StoodKey> = (base.keys.into_iter())
        .map(|k| k.entry)
        .filter(|k| !remade(k))
        .collect();
    if new.is_empty() && carried.is_empty() {
        return Ok(Made::of(from, StoodList::Gone, stood));
    }
    let (fill, new_fill) = match fill {
        Some(fill) => (fill, None),
        None => {
            let mut secret = [0; 32];
            getrandom::getrandom(&mut secret).map_err(|e| format!("no random octets: {e}"))?;
            (Fill::new(secret), Some(secret))
        }
    };
    let built = build(ns, version, new, carried, &fill).map_err(|e| e.to_string())?;
    stood.list = Some(built.root.clone());
    Ok(Made {
        packets: built.packets,
        new_fill,
        ..Made::of(from, StoodList::Named(built.root), stood)
    })
}

/// How long packets no version leads to stay: another operation may have
/// stored them, and is about to sign.
const LEFTOVER_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// Remove the list packets of `parts` that no version stored here leads to,
/// nor the list the next one starts `from`: of an operation that was given up.
fn remove_unreached(
    pib_dir: &Path,
    ns: &Name,
    parts: &Parts,
    from: Option<&Name>,
) -> Result<(), String> {
    if parts.is_empty() {
        return Ok(());
    }
    let stored = read_stored_versions(pib_dir, ns).map_err(|e| e.to_string())?;
    let mut lists: HashSet<Name> = from.cloned().into_iter().collect();
    for (_, read) in stored {
        // One that can't be read may name what looks unreached.
        let (ctx, _) = read.map_err(|e| e.to_string())?;
        lists.extend(ctx.stood_before().cloned());
    }
    lists.extend(ndn_cert::read_unfinished_list(pib_dir, ns));
    let mut reached: HashSet<Name> = HashSet::new();
    for list in lists {
        let held = StoodLists::default();
        held.take(ns, &list, |name| part(parts, name));
        reached.extend(held.reached(ns, &list));
    }
    let old = |path: &Path| {
        let at = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        at.and_then(|at| at.elapsed().ok())
            .is_some_and(|age| age > LEFTOVER_FOR)
    };
    for (name, (path, _)) in parts {
        if !reached.contains(name) && old(path) {
            std::fs::remove_file(path).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(())
}

/// Whether `ctx` revokes `key` with a cut that names the public key of
/// `digest`, or why it can't be listed.
fn ends(ctx: &SignedTrustContext, key: &Name, digest: &[u8; 32]) -> Result<(), &'static str> {
    if !ctx.is_revoked(key) {
        return Err("it isn't revoked");
    }
    let cut = ctx.revocation_cut(key).and_then(|c| c.key_digest());
    names(cut, digest)
}

fn names(cut: Option<&[u8; 32]>, digest: &[u8; 32]) -> Result<(), &'static str> {
    match cut {
        Some(named) if named == digest => Ok(()),
        Some(_) => Err("the cut that ended it names another public key of the same name"),
        None => Err("it was ended without saying which public key it is"),
    }
}

/// Whether the version revokes the key of `listing` with a cut that names its
/// public key, or why it can't be listed.
fn names_it(
    held: &SignedTrustContext,
    revoking: &[Name],
    cuts: &mut [RevocationCut],
    listing: &Listing,
) -> Result<(), &'static str> {
    let digest = public_key_digest(&listing.public_key);
    if held.is_revoked(&listing.key) {
        return ends(held, &listing.key, &digest);
    }
    if !revoking.contains(&listing.key) {
        return Err("it isn't revoked");
    }
    let cut = cuts.iter_mut().find(|c| *c.key() == listing.key);
    let cut = cut.ok_or("it is ended without a cut")?;
    if cut.key_digest().is_none() && cut.names_nothing() {
        cut.set_key_digest(digest);
    }
    names(cut.key_digest(), &digest)
}

/// What [`add`] did.
#[derive(Debug)]
pub struct StoodAdded {
    pub namespace: Name,
    pub held_version: u64,
    pub stood: Stood,
    /// The lists given up: the one the person said, and those before it that
    /// can't be read here either.
    pub given_up: Vec<Name>,
    /// `None`: a list was given up that the held version doesn't name, and
    /// there was nothing to list; the root wasn't needed.
    pub signed: Option<StoodSigned>,
}

/// A version signed for the list alone, and handed over.
#[derive(Debug)]
pub struct StoodSigned {
    pub version: u64,
    /// The root key that signed.
    pub root_key: Name,
    pub handed_over: HandedOver,
}

/// Sign and hand over a version of `namespace` (else the only one whose root
/// the PIB at `pib_dir` holds) that lists more of what removed devices made
/// before they were lost, and changes nothing else. Refusals:
/// `nothing-to-sign` (nothing to add; `why`, when the device or the list says
/// so), the running device's, the secret's and `root-not-unlocked`,
/// `version-not-taken`, `hand-over-unknown`.
///
/// `without`: a list that can't be read here ([`Stood::unread`]) and that no
/// device has any more, for the person's word: it is given up, with all it
/// lists, and the last one before it that can be read is taken in its place.
/// One that can be read is never given up.
pub async fn add(
    pib_dir: &Path,
    keeper: Option<Arc<dyn ndn_security::SecretKeeper>>,
    namespace: Option<&Name>,
    without: Option<&Name>,
    device: &dyn RunningDevice,
    secrets: &dyn SecretSource,
) -> Result<StoodAdded, RootError> {
    let pib = open_pib(pib_dir, keeper)?;
    let root = ndn_cert::root_device(&pib, namespace, "what removed devices made before counts")?;
    let namespace = root.context.namespace().clone();
    let held_version = root.context.version();
    check_device(device, pib_dir).await?;
    let version = held_version.saturating_add(1);
    let held = &root.context;
    let mut made = prepare(device, pib_dir, held, version, &[], &mut [], None).await;
    let mut given_up: Vec<Name> = Vec::new();
    let mut gone = ndn_cert::read_lists_given_up(pib_dir, &namespace);
    let mut unread = (made.stood.unread.clone()).filter(|list| Some(list) == without);
    while let Some(lost) = unread.take() {
        gone.push(lost.clone());
        given_up.push(lost);
        let next = async {
            let source = source(pib_dir, held, None, &gone)?;
            listed(device, pib_dir, held, version, &[], &mut [], None, source).await
        };
        match next.await {
            Ok(next) => {
                made = next;
                // Without one before it, none is named any more.
                if made.list == StoodList::Carried {
                    made.list = StoodList::Gone;
                }
            }
            Err(NotListed::Unread(before, _)) => unread = Some(before),
            Err(NotListed::Failed(why)) => {
                made.stood.failed = Some(why);
                given_up.clear();
            }
        }
    }
    let note_given_up = || {
        ndn_cert::persist_lists_given_up(pib_dir, &namespace, &gone)
            .and_then(|()| ndn_cert::remove_unfinished_list(pib_dir, &namespace))
    };
    if !given_up.is_empty() && made.list == StoodList::Gone && held.stood_before().is_none() {
        note_given_up()?;
        return Ok(StoodAdded {
            namespace,
            held_version,
            stood: made.stood,
            given_up,
            signed: None,
        });
    }
    let nothing = |stood: &Stood| {
        let mut refused = RootError::new(
            code::NOTHING_TO_SIGN,
            "nothing more of what removed devices made before they were lost is known here, or \
             none of it can be listed; nothing was signed",
        )
        .with("version", held_version);
        if let Some(why) = &stood.failed {
            refused = refused.with("why", why);
        }
        let left_out = (stood.left_out.iter()).map(|(key, why)| format!("{key}: {why}"));
        let left_out: Vec<String> = left_out.collect();
        if !left_out.is_empty() {
            refused = refused.with("left_out", left_out.join("; "));
        }
        let too_many: usize = stood.added.iter().map(|a| a.too_many).sum();
        if too_many > 0 {
            refused = refused.with("too_many", too_many);
        }
        refused
    };
    if made.list == StoodList::Carried {
        return Err(nothing(&made.stood));
    }
    let change = VersionChange::StoodBefore {
        namespace: namespace.clone(),
    };
    let digests = super::root_digests(pib_dir, &root)?;
    let signer = unlock_root(&root.store, secrets, change, &Ending::none()).await?;
    let mut ending = KeysToEnd {
        digests,
        ..KeysToEnd::default()
    };
    let stood = made.keep_for(pib_dir, &namespace, &mut ending);
    let bump = bump_context_ending(signer.as_ref(), &root.data, &ending, None).await;
    drop(signer);
    let bump = bump?.ok_or_else(|| nothing(&stood))?;
    let version = bump.context.version();
    if !given_up.is_empty()
        && let Err(e) = note_given_up()
    {
        tracing::warn!(target: "security", %namespace, error = %e, "the list given up isn't noted: the next version looks for it again");
    }
    let handed = hand_over(device, pib_dir, &bump).await;
    let params = [("namespace", namespace.to_string())];
    let handed_over = settle(handed, version, held_version, &params)?;
    Ok(StoodAdded {
        namespace,
        held_version,
        stood,
        given_up,
        signed: Some(StoodSigned {
            version,
            root_key: root.store.key_name().clone(),
            handed_over,
        }),
    })
}
