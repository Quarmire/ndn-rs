//! On-disk store of the trust contexts a node holds, kept beside its PIB so
//! adoption survives restarts and every version the node held stays
//! available to the nodes behind it:
//!
//! ```text
//! <pib_root>/contexts/<hex(namespace URI)>.tc               # the newest version held
//! <pib_root>/contexts/<hex(namespace URI)>.versions/<N>.tc  # every version held, by version
//! <pib_root>/contexts/<hex(namespace URI)>.cuts/<hex(d)>.data  # cut manifest packets, by digest
//! ```
//!
//! The cut manifest packets are those of the namespace's revocation cuts
//! (each cut names its manifest's root packet by full name): kept and
//! served by every node that keeps the namespace's contexts, so a reader can
//! fetch them by full name. They are self-certifying: a file whose bytes do
//! not hash to its name is refused ([`read_cut_manifest_packets`]).
//!
//! Each file is the SIGNED context Data wire exactly as it was verified on
//! adoption. The newest file is what a node loads into its keyring at start
//! ([`load_persisted_contexts`]); it only ever moves forward
//! ([`persist_context`]). The version files are what the node serves by
//! exact name (`<ns>/32=trust-context/v=<N>`): a node still holding an
//! older version follows the namespace version by version when the newest
//! is not signed by an anchor of the version it holds — a recovery kit
//! installed a new root in between ([`crate::context_update`]). A store
//! written before version files were kept holds the newest file only; the
//! versions it holds from then on are kept.
//!
//! Loading and reading re-verify each file's signature against the anchors
//! that same file carries, and refuse a file stored under another
//! namespace's name (or another version's). That catches corruption and
//! misfiling (a truncated or bit-flipped file, a context copied under the
//! wrong name); it does not stop a deliberate edit, which can re-sign the
//! context under a substituted anchor of the same namespace. Tamper
//! resistance against local writers is out of this store's reach: write
//! access to the PIB directory already controls the node (its keys live
//! there), and any expected fingerprint stored beside the file — e.g. the
//! adopted anchor's — could be rewritten by the same writer.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use ndn_packet::{Data, Name};
use ndn_security::self_certifying::Genesis;
use ndn_security::{Keyring, SignedTrustContext};
use ndn_trust_envelope::TrustEnvelope;

use crate::context_update::{Follow, Unfetched, UpdateRefusal, VersionSource, walk_versions};
use crate::onboarding::{
    AdoptError, LinkAdoption, adopt_anchor_envelope, adopt_or_held, not_continuous,
    open_signed_context, refused,
};

/// Directory (under the PIB root) holding adopted contexts.
pub const CONTEXTS_DIR: &str = "contexts";
/// File extension of a stored context.
pub const CONTEXT_FILE_EXT: &str = "tc";
/// Extension of the directory beside a namespace's newest file that holds
/// every version of it the node held.
pub const VERSIONS_DIR_EXT: &str = "versions";

/// Why a stored context could not be written or loaded.
#[derive(Debug, thiserror::Error)]
pub enum ContextStoreError {
    #[error("I/O on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path} is not a decodable NDN Data packet: {reason}")]
    BadData { path: PathBuf, reason: String },
    #[error("{path} holds the context for {namespace}, which is stored under another name")]
    Misfiled { path: PathBuf, namespace: String },
    #[error("{path} holds version {version}, which is stored under another version")]
    MisfiledVersion { path: PathBuf, version: u64 },
    #[error(transparent)]
    Adopt(#[from] AdoptError),
    #[error(
        "{namespace} is self-certifying, and its genesis (version 1) is not stored at {}: it is \
         trusted only from that version; adopt {namespace} by name again",
        path.display()
    )]
    GenesisMissing { namespace: String, path: PathBuf },
}

/// The hex of `namespace`'s URI: the file stem of its store entries, and
/// the directory name of its root store ([`crate::root_store`]) and CA
/// ([`crate::namespace::ca_dir`]).
pub fn namespace_hex(namespace: &Name) -> String {
    let uri = namespace.to_string();
    let mut stem = String::with_capacity(uri.len() * 2);
    for b in uri.as_bytes() {
        stem.push_str(&format!("{b:02x}"));
    }
    stem
}

/// `<pib_root>/contexts/<hex of the namespace URI>.tc`: the newest version
/// held.
pub fn context_file_path(pib_root: &Path, namespace: &Name) -> PathBuf {
    let stem = namespace_hex(namespace);
    pib_root
        .join(CONTEXTS_DIR)
        .join(format!("{stem}.{CONTEXT_FILE_EXT}"))
}

/// `<pib_root>/contexts/<hex of the namespace URI>.versions`: every version
/// held.
pub fn context_versions_dir(pib_root: &Path, namespace: &Name) -> PathBuf {
    let stem = namespace_hex(namespace);
    pib_root
        .join(CONTEXTS_DIR)
        .join(format!("{stem}.{VERSIONS_DIR_EXT}"))
}

/// `<pib_root>/contexts/<hex of the namespace URI>.versions/<version>.tc`.
pub fn context_version_path(pib_root: &Path, namespace: &Name, version: u64) -> PathBuf {
    context_versions_dir(pib_root, namespace).join(format!("{version}.{CONTEXT_FILE_EXT}"))
}

/// The version of the newest context stored for `namespace` under
/// `pib_root`, when that file verifies; a missing or damaged one counts as
/// none (it is replaced).
fn stored_newest_version(pib_root: &Path, namespace: &Name) -> Option<u64> {
    read_one(pib_root, &context_file_path(pib_root, namespace))
        .ok()
        .map(|(ctx, _)| ctx.version())
}

/// Keep `context_data` (the signed Data of `context`, version `N`) under
/// `pib_root`: as version `N` of its namespace, and as the namespace's
/// newest version unless a newer one is stored — the newest file only moves
/// forward, so storing the versions a node walked through, in any order,
/// never takes it back, and is written last: killed before that, the next
/// reader does it ([`read_stored_context`]). Returns the newest file when this
/// version is the newest stored, else its version file. Each write is atomic
/// (temp file + rename) so a crash never leaves a truncated context, and
/// owner-only like the rest of the PIB (`ndn_security::secure_fs`).
pub fn persist_context(
    pib_root: &Path,
    context: &SignedTrustContext,
    context_data: &Data,
) -> Result<PathBuf, ContextStoreError> {
    let _one = one_at_a_time();
    persist(pib_root, context, context_data)
}

/// [`persist_context`]; the caller holds [`CHANGING`]. In a store that isn't
/// [`settled`](settle) nothing is kept.
fn persist(
    pib_root: &Path,
    context: &SignedTrustContext,
    context_data: &Data,
) -> Result<PathBuf, ContextStoreError> {
    let namespace = context.namespace();
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| ContextStoreError::Io { path, source }
    };
    let versions = context_versions_dir(pib_root, namespace);
    ndn_security::secure_fs::create_private_dir_all(&versions).map_err(io(&versions))?;
    settle(pib_root, namespace)?;
    let newest = context_file_path(pib_root, namespace);
    let is_newest =
        stored_newest_version(pib_root, namespace).is_none_or(|stored| stored <= context.version());
    if is_newest && context.starts_history() && !kept_versions(pib_root, namespace).is_empty() {
        write_start(pib_root, namespace, context_data)?;
    }
    // Among the versions first: what is the newest is replaced by the next, and a version kept
    // nowhere else would be gone, with a kit that only it lists.
    let version = context_version_path(pib_root, namespace, context.version());
    write_anew(&version, context_data.raw()).map_err(io(&version))?;
    if is_newest {
        write_anew(&newest, context_data.raw()).map_err(io(&newest))?;
    }
    Ok(if is_newest { newest } else { version })
}

/// Write `path`, unless it holds just that: a version kept already costs no write,
/// and none that a full disk could refuse.
fn write_anew(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    match std::fs::read(path) {
        Ok(there) if there == bytes => Ok(()),
        _ => ndn_security::secure_fs::write_private(path, bytes),
    }
}

/// `<pib_root>/contexts/<hex of the namespace URI>.replacing`: a line that goes in
/// the place of all that is stored of a namespace ([`replace_stored_context`]), each
/// version as its length in four octets and its signed Data, oldest first.
const REPLACING_EXT: &str = "replacing";

/// One change of what is stored at a time: two that finish the same replacement could
/// leave neither it nor what it says, and a version finished while its namespace is
/// removed would bring it back.
static CHANGING: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    CHANGING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn replacing_path(pib_root: &Path, namespace: &Name) -> PathBuf {
    let stem = namespace_hex(namespace);
    pib_root
        .join(CONTEXTS_DIR)
        .join(format!("{stem}.{REPLACING_EXT}"))
}

/// Keep `versions`, oldest first, in the place of every version stored of
/// `namespace`; its history starts with the last. In one step: whatever ends this
/// process, either the old line is there at the next start or this one, never none,
/// since a device that lost its own person's can't open its identity. `Err`: nothing
/// changed. `Ok(Some(_))`: this one stands, and what kept it from being put in its
/// place is tried again when the contexts are read next.
pub fn replace_stored_context(
    pib_root: &Path,
    namespace: &Name,
    versions: &[Data],
) -> Result<Option<ContextStoreError>, ContextStoreError> {
    let _one = one_at_a_time();
    let path = replacing_path(pib_root, namespace);
    let mut all = Vec::new();
    for data in versions {
        all.extend_from_slice(&(data.raw().len() as u32).to_be_bytes());
        all.extend_from_slice(data.raw());
    }
    ndn_security::secure_fs::write_private(&path, all).map_err(|source| ContextStoreError::Io {
        path: path.clone(),
        source,
    })?;
    Ok(put_in_place(pib_root, namespace).err())
}

/// Finish the replacement of `namespace` that an earlier run left, if one did.
fn finish_replacing(pib_root: &Path, namespace: &Name) -> Result<(), ContextStoreError> {
    if !replacing_path(pib_root, namespace).exists() {
        return Ok(());
    }
    let _one = one_at_a_time();
    put_in_place(pib_root, namespace)
}

/// [`finish_replacing`] of every namespace. What fails is logged, and stays for the
/// next time.
fn finish_all_replacing(pib_root: &Path) {
    let Ok(entries) = std::fs::read_dir(pib_root.join(CONTEXTS_DIR)) else {
        return;
    };
    for path in entries.filter_map(|e| e.ok().map(|e| e.path())) {
        if path.extension().is_none_or(|ext| ext != REPLACING_EXT) {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str());
        let Some(namespace) = stem.and_then(namespace_from_hex) else {
            continue;
        };
        if let Err(e) = finish_replacing(pib_root, &namespace) {
            tracing::error!(target: "security", %namespace, error = %e, "a trust context that is to replace another is not in its place yet");
        }
    }
}

/// The caller holds [`CHANGING`]. Done again from the start after an interruption.
fn put_in_place(pib_root: &Path, namespace: &Name) -> Result<(), ContextStoreError> {
    let path = replacing_path(pib_root, namespace);
    let io = |source| ContextStoreError::Io {
        path: path.clone(),
        source,
    };
    let all = match std::fs::read(&path) {
        Ok(all) => all,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io(e)),
    };
    let bad = |reason: &str| ContextStoreError::BadData {
        path: path.clone(),
        reason: reason.to_owned(),
    };
    let mut versions = Vec::new();
    let mut rest = &all[..];
    while let Some((len, after)) = rest.split_first_chunk::<4>() {
        let len = u32::from_be_bytes(*len) as usize;
        let (wire, after) = after.split_at_checked(len).ok_or_else(|| bad("cut off"))?;
        let data = Data::decode(bytes::Bytes::copy_from_slice(wire));
        let data = data.map_err(|e| bad(&e.to_string()))?;
        let (ctx, _) = open_signed_context(&data).map_err(|e| bad(&e.to_string()))?;
        if ctx.namespace() != namespace {
            return Err(bad("another namespace's"));
        }
        versions.push((ctx, data));
        rest = after;
    }
    let Some((newest, _)) = versions.last() else {
        return Err(bad("no version"));
    };
    newest.start_history();
    remove_stored(pib_root, namespace)?;
    for (ctx, data) in &versions {
        persist(pib_root, ctx, data)?;
    }
    remove_replacing(pib_root, namespace)
}

fn remove_replacing(pib_root: &Path, namespace: &Name) -> Result<(), ContextStoreError> {
    let path = replacing_path(pib_root, namespace);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(ContextStoreError::Io { path, source }),
    }
    let dir = pib_root.join(CONTEXTS_DIR);
    ndn_security::secure_fs::sync_dir(&dir)
        .map_err(|source| ContextStoreError::Io { path: dir, source })
}

/// The file beside a namespace's kept versions that says where its history
/// starts, a line each: the digest of a version it starts anew with
/// ([`start_history`]); `kits` and the digest of one whose kits all count
/// ([`settle`]); and [`SETTLED`]. Older programs know only the first kind.
const STARTS_FILE: &str = "starts";

/// Says that a program wrote or settled this store that knows of starts.
const SETTLED: &str = "settled";

/// Before the word and the space of a line ([`STARTS_FILE`]).
const KITS_LINE: &str = "kits ";

/// Settle what is stored of `namespace`, once: programs before 2026-12-29 kept
/// a device's first version and the one it was paired at, and nothing that says
/// so. By the rule the kits of the latter don't count then, as a version
/// between may have brought them, and a recovery is never followed. So the
/// first that lists kits after such a gap is written down as the one whose kits
/// count ([`first_kits_after_a_gap`]). Only once, and before any later version
/// is kept, since a gap comes about in later programs too, and whoever has a
/// stolen root can make one. The caller holds [`CHANGING`].
///
/// The version held gets a file among the versions first: older programs wrote
/// that last, and without it the next version would be the first one kept, all
/// of whose kits count.
fn settle(pib_root: &Path, namespace: &Name) -> Result<(), ContextStoreError> {
    let dir = context_versions_dir(pib_root, namespace);
    let path = dir.join(STARTS_FILE);
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| ContextStoreError::Io { path, source }
    };
    if is_settled(pib_root, namespace)? {
        return Ok(());
    }
    let mut starts = starts_of(pib_root, namespace)?;
    ndn_security::secure_fs::create_private_dir_all(&dir).map_err(io(&dir))?;
    if let Ok((held, data)) = read_one(pib_root, &context_file_path(pib_root, namespace)) {
        let own = context_version_path(pib_root, namespace, held.version());
        write_anew(&own, data.raw()).map_err(io(&own))?;
        let kept: Vec<(SignedTrustContext, Data)> = read_stored_versions(pib_root, namespace)?
            .into_iter()
            .filter_map(|(_, read)| read.ok())
            .filter(|(ctx, _)| ctx.version() <= held.version())
            .collect();
        let first = first_kits_after_a_gap(kept.iter().map(|(ctx, _)| ctx));
        if let Some((ctx, data)) = kept.iter().find(|(ctx, _)| Some(ctx.version()) == first) {
            tracing::info!(target: "security", %namespace, version = ctx.version(), "this trust context was kept by an older program: the recovery kits of the version this device was given count");
            starts.push_str(KITS_LINE);
            starts.push_str(&digest_hex(data.raw()));
            starts.push('\n');
        }
    }
    starts.push_str(SETTLED);
    starts.push('\n');
    ndn_security::secure_fs::write_private(&path, starts).map_err(io(&path))
}

fn is_settled(pib_root: &Path, namespace: &Name) -> Result<bool, ContextStoreError> {
    let starts = starts_of(pib_root, namespace)?;
    Ok(starts.lines().any(|line| line == SETTLED))
}

/// The version among `kept`, oldest first, whose recovery kits all count though
/// how they came isn't known: the first that lists any, if the one right before
/// it is missing. For a store that nobody said where it starts, kept by a
/// program that didn't know of that. Right after version 1 it is the one the
/// device was given when it was paired, where every kit counts. After a later
/// one only a single kit does: of several one may be a thief's, slipped in
/// beside the person's, and none counts.
pub fn first_kits_after_a_gap<'a>(
    kept: impl IntoIterator<Item = &'a SignedTrustContext>,
) -> Option<u64> {
    let mut before: Option<u64> = None;
    for ctx in kept {
        let version = ctx.version();
        let mut listed = ctx.keys_with_role(ndn_security::KeyRole::RECOVERY_ANCHOR);
        if listed.next().is_some() {
            let gap = before.filter(|before| before + 1 < version)?;
            return (gap == 1 || ctx.kits_listed() == 1).then_some(version);
        }
        before = Some(version);
    }
    None
}

/// [`settle`] every namespace stored. One that can't be stays as it is: no kit
/// counts anew there, and the next start tries again.
fn settle_all(pib_root: &Path) {
    let Ok(entries) = std::fs::read_dir(pib_root.join(CONTEXTS_DIR)) else {
        return;
    };
    for path in entries.filter_map(|e| e.ok().map(|e| e.path())) {
        if path.extension().is_none_or(|ext| ext != CONTEXT_FILE_EXT) {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str());
        let Some(namespace) = stem.and_then(namespace_from_hex) else {
            continue;
        };
        let _one = one_at_a_time();
        // A damaged one is none: what is kept beside it says nothing yet. Or it
        // was forgotten meanwhile.
        let settled = is_settled(pib_root, &namespace).and_then(|settled| {
            match settled || read_one(pib_root, &path).is_err() {
                true => Ok(()),
                false => settle(pib_root, &namespace),
            }
        });
        if let Err(e) = settled {
            tracing::error!(target: "security", %namespace, error = %e, "which recovery kits count in a trust context kept by an older program can't be written down yet");
        }
    }
}

/// Say that the history of `namespace` starts anew with `data`, its signed
/// version: every recovery kit it lists counts ([`ndn_security::Kits`]), whatever
/// the older versions kept say. For a version the person handed over on this
/// device that the rule would have refused
/// ([`open_context_by_hand`](crate::open_context_by_hand)), and for one adopted
/// without one held. On disk, durably, before the version is adopted: a version
/// that never came to be taken starts nothing, as it is named by its bytes.
pub fn start_history(
    pib_root: &Path,
    namespace: &Name,
    data: &Data,
) -> Result<(), ContextStoreError> {
    let _one = one_at_a_time();
    settle(pib_root, namespace)?;
    write_start(pib_root, namespace, data)
}

/// [`start_history`] in a settled store; the caller holds [`CHANGING`].
fn write_start(pib_root: &Path, namespace: &Name, data: &Data) -> Result<(), ContextStoreError> {
    let mut starts = starts_of(pib_root, namespace)?;
    let this = digest_hex(data.raw());
    if starts.lines().any(|line| line == this) {
        return Ok(());
    }
    starts.push_str(&this);
    starts.push('\n');
    let path = context_versions_dir(pib_root, namespace).join(STARTS_FILE);
    ndn_security::secure_fs::write_private(&path, starts)
        .map_err(|source| ContextStoreError::Io { path, source })
}

/// What [`STARTS_FILE`] says; nothing where there is none. One that can't be
/// read is an error.
fn starts_of(pib_root: &Path, namespace: &Name) -> Result<String, ContextStoreError> {
    let path = context_versions_dir(pib_root, namespace).join(STARTS_FILE);
    match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        read => read.map_err(|source| ContextStoreError::Io { path, source }),
    }
}

/// How the recovery kits a kept version lists came to be there.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Start {
    /// As the versions before it say.
    No,
    /// Every one counts; that isn't known ([`settle`]).
    Kits,
    /// Every one counts: the history starts here.
    History,
}

/// Which recovery kits count at `ctx`, stored as `data`, and whether its
/// history starts anew after `since`: worked out from the versions kept, from
/// where the history starts. Without them the history starts here.
fn read_history(
    pib_root: &Path,
    ctx: &SignedTrustContext,
    data: &Data,
    since: u64,
) -> Result<bool, ContextStoreError> {
    let namespace = ctx.namespace();
    let starts = starts_of(pib_root, namespace)?;
    let start = |wire: &[u8]| {
        let digest = digest_hex(wire);
        let mut start = Start::No;
        for line in starts.lines() {
            if line == digest {
                return Start::History;
            }
            if line.strip_prefix(KITS_LINE) == Some(&digest) {
                start = Start::Kits;
            }
        }
        start
    };
    let mut anew = false;
    let mut before: Option<SignedTrustContext> = None;
    // Damaged ones are missing ones.
    let kept = read_stored_versions(pib_root, namespace)?;
    let kept = kept.into_iter().filter_map(|(_, read)| read.ok());
    let older = kept.filter(|(v, _)| v.version() < ctx.version());
    for (version, wire) in older {
        let start = start(wire.raw());
        judge_kept(before.as_ref(), &version, &wire, start);
        anew |= version.version() > since && start == Start::History;
        before = Some(version);
    }
    let start = start(data.raw());
    judge_kept(before.as_ref(), ctx, data, start);
    Ok(anew || start == Start::History)
}

/// Say which recovery kits count at `ctx`, read from under `pib_root` as `data`
/// ([`SignedTrustContext::kits`]): for who shows them or makes a new one. A context
/// adopted knows it already.
pub fn judge_kits(
    pib_root: &Path,
    ctx: &SignedTrustContext,
    data: &Data,
) -> Result<(), ContextStoreError> {
    read_history(pib_root, ctx, data, u64::MAX).map(|_| ())
}

/// Say which kits count at each of `versions`, oldest first, which a store of its own
/// kept after `before`: before the last is adopted, or its history would start there
/// and every kit it lists count, however it came. `start`: the version whose kits all
/// count, if it isn't the first of them.
pub fn judge_in_order<'a>(
    before: Option<&'a SignedTrustContext>,
    versions: impl IntoIterator<Item = (&'a SignedTrustContext, &'a Data)>,
    start: Option<u64>,
) {
    let mut before = before;
    for (version, wire) in versions {
        let start = match start == Some(version.version()) {
            true => Start::Kits,
            false => Start::No,
        };
        judge_kept(before, version, wire, start);
        before = Some(version);
    }
}

/// Say which kits count at `version`, taken here after `before`.
fn judge_kept(
    before: Option<&SignedTrustContext>,
    version: &SignedTrustContext,
    wire: &Data,
    start: Start,
) {
    let before = match (start, before) {
        (Start::No, Some(before)) => before,
        (Start::Kits, _) => return version.count_all_kits(),
        (Start::History, _) | (Start::No, None) => return version.set_kits(version.kits()),
    };
    let signer = open_signed_context(wire).ok().map(|(_, signer)| signer);
    let signer = signer.map(|signer| signer.public_key).filter(|key| {
        let mut anchors = before.anchors().iter();
        anchors.any(|a| a.value().public_key == *key)
    });
    version.set_kits(before.kits_after(version, signer.as_deref()));
}

/// Forget everything stored for `namespace` under `pib_root`: its newest
/// file, every version and the cut manifest packets (`forget` on a running
/// device; `ndn-fwd init --force` replacing a namespace with a new root).
/// Nothing stored is not an error, so it finishes a removal an earlier one
/// left half done. An offline mark ([`crate::OfflineMark`]) is not touched:
/// it is not trust, and its owner decides when it goes.
///
/// The newest file goes first, durably, before anything else: it is what a
/// node loads at start ([`load_persisted_contexts`]) and what every other
/// file of the namespace is read through, so once it is gone the namespace
/// is no longer trusted whatever is left. The commit point is the sync of
/// its directory after the unlink, made also when the file was gone already
/// (an earlier removal may have unlinked it and failed to sync): an error
/// up to and including it is [`RemoveError::NotCommitted`], and the
/// namespace may still be loaded at the next start. An error after it
/// ([`RemoveError::Leftover`]) leaves only files no one reads; removing
/// again finishes them ([`unfinished_removals`]).
pub fn remove_stored_context(pib_root: &Path, namespace: &Name) -> Result<(), RemoveError> {
    let _one = one_at_a_time();
    // Else it would come back with that.
    remove_replacing(pib_root, namespace).map_err(RemoveError::NotCommitted)?;
    remove_stored(pib_root, namespace)
}

fn remove_stored(pib_root: &Path, namespace: &Name) -> Result<(), RemoveError> {
    let io = |path: PathBuf| move |source| ContextStoreError::Io { path, source };
    let newest = context_file_path(pib_root, namespace);
    match std::fs::remove_file(&newest) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(RemoveError::NotCommitted(io(newest)(e)));
        }
        _ => {}
    }
    let dir = pib_root.join(CONTEXTS_DIR);
    match ndn_security::secure_fs::sync_dir(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(RemoveError::NotCommitted(io(dir)(e)));
        }
        _ => {}
    }
    for dir in [
        context_versions_dir(pib_root, namespace),
        cut_manifests_dir(pib_root, namespace),
        unfinished_list_path(pib_root, namespace),
        lists_given_up_path(pib_root, namespace),
    ] {
        if dir.is_file() {
            std::fs::remove_file(&dir).map_err(|e| RemoveError::Leftover(io(dir)(e)))?;
            continue;
        }
        match std::fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(RemoveError::Leftover(io(dir)(e)));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Why [`remove_stored_context`] did not finish.
#[derive(Debug, thiserror::Error)]
pub enum RemoveError {
    /// The newest file is not durably gone: the namespace may be loaded
    /// again at the next start. Nothing counts as forgotten.
    #[error("{0}")]
    NotCommitted(ContextStoreError),
    /// The newest file is durably gone; something kept beside it is left.
    #[error("{0}")]
    Leftover(ContextStoreError),
}

impl From<RemoveError> for ContextStoreError {
    fn from(e: RemoveError) -> Self {
        match e {
            RemoveError::NotCommitted(e) | RemoveError::Leftover(e) => e,
        }
    }
}

/// The namespaces with files stored under `pib_root` but no newest file:
/// what a [`remove_stored_context`] interrupted after its first step left,
/// read by no one, for the next start to finish.
pub fn unfinished_removals(pib_root: &Path) -> Result<Vec<Name>, ContextStoreError> {
    finish_all_replacing(pib_root);
    let dir = pib_root.join(CONTEXTS_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(ContextStoreError::Io { path: dir, source }),
    };
    let leftovers = [VERSIONS_DIR_EXT, CUT_MANIFESTS_DIR_EXT];
    let mut found = Vec::new();
    for path in entries.filter_map(|e| e.ok().map(|e| e.path())) {
        let (Some(stem), Some(ext)) = (
            path.file_stem().and_then(|s| s.to_str()),
            path.extension().and_then(|x| x.to_str()),
        ) else {
            continue;
        };
        if !leftovers.contains(&ext) {
            continue;
        }
        let Some(namespace) = namespace_from_hex(stem) else {
            continue;
        };
        if namespace_hex(&namespace) == stem
            && !context_file_path(pib_root, &namespace).exists()
            && !replacing_path(pib_root, &namespace).exists()
            && !found.contains(&namespace)
        {
            found.push(namespace);
        }
    }
    Ok(found)
}

/// The namespace whose URI `stem` is the hex of ([`namespace_hex`]).
fn namespace_from_hex(stem: &str) -> Option<Name> {
    if !stem.len().is_multiple_of(2) {
        return None;
    }
    let bytes = (0..stem.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(stem.get(i..i + 2)?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    String::from_utf8(bytes).ok()?.parse().ok()
}

/// Extension of the file beside a namespace's newest file that holds its
/// offline mark ([`crate::OfflineMark`]).
pub const OFFLINE_MARK_EXT: &str = "offline-mark";

/// `<pib_root>/contexts/<hex of the namespace URI>.offline-mark`.
pub fn offline_mark_path(pib_root: &Path, namespace: &Name) -> PathBuf {
    pib_root
        .join(CONTEXTS_DIR)
        .join(format!("{}.{OFFLINE_MARK_EXT}", namespace_hex(namespace)))
}

/// Keep `mark` as its namespace's offline mark, replacing the one kept,
/// durably (atomic, owner-only, its directory synced) before this returns.
/// Returns where it is.
pub fn persist_offline_mark(
    pib_root: &Path,
    mark: &crate::OfflineMark,
) -> Result<PathBuf, ContextStoreError> {
    let io = |path: PathBuf| move |source| ContextStoreError::Io { path, source };
    let dir = pib_root.join(CONTEXTS_DIR);
    ndn_security::secure_fs::create_private_dir_all(&dir).map_err(io(dir.clone()))?;
    let path = offline_mark_path(pib_root, &mark.namespace);
    ndn_security::secure_fs::write_private(&path, mark.encode().as_bytes())
        .map_err(io(path.clone()))?;
    ndn_security::secure_fs::sync_dir(&dir).map_err(io(dir))?;
    Ok(path)
}

/// Every offline mark kept under `pib_root`. A mark that cannot be read is
/// an error, never taken as none (fail closed).
pub fn read_offline_marks(pib_root: &Path) -> Result<Vec<crate::OfflineMark>, ContextStoreError> {
    let dir = pib_root.join(CONTEXTS_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(ContextStoreError::Io { path: dir, source }),
    };
    let mut marks = Vec::new();
    for path in entries.filter_map(|e| e.ok().map(|e| e.path())) {
        if path.extension().and_then(|x| x.to_str()) != Some(OFFLINE_MARK_EXT) {
            continue;
        }
        marks.push(read_offline_mark_file(&path)?);
    }
    marks.sort_by(|a, b| a.namespace.cmp(&b.namespace));
    Ok(marks)
}

fn read_offline_mark_file(path: &Path) -> Result<crate::OfflineMark, ContextStoreError> {
    let text = std::fs::read_to_string(path).map_err(|source| ContextStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    crate::OfflineMark::decode(&text).map_err(|why| ContextStoreError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, why),
    })
}

/// Remove `mark` — only if the mark kept for its namespace is exactly it
/// (compare, then delete: the caller serializes changes of the namespace).
/// Returns whether it was removed; another mark, or none, is left as it is.
pub fn remove_offline_mark(
    pib_root: &Path,
    mark: &crate::OfflineMark,
) -> Result<bool, ContextStoreError> {
    let path = offline_mark_path(pib_root, &mark.namespace);
    match read_offline_mark_file(&path) {
        Ok(kept) if kept == *mark => {}
        Ok(_) => return Ok(false),
        Err(ContextStoreError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    let io = |path: PathBuf| move |source| ContextStoreError::Io { path, source };
    std::fs::remove_file(&path).map_err(io(path.clone()))?;
    let dir = pib_root.join(CONTEXTS_DIR);
    ndn_security::secure_fs::sync_dir(&dir).map_err(io(dir))?;
    Ok(true)
}

/// Extension of the file beside a namespace's newest file that holds its
/// kit-alone mark ([`crate::KitAloneMark`]).
pub const KIT_ALONE_MARK_EXT: &str = "kit-alone-mark";

/// `<pib_root>/contexts/<hex of the namespace URI>.kit-alone-mark`.
pub fn kit_alone_mark_path(pib_root: &Path, namespace: &Name) -> PathBuf {
    pib_root
        .join(CONTEXTS_DIR)
        .join(format!("{}.{KIT_ALONE_MARK_EXT}", namespace_hex(namespace)))
}

/// Keep `mark` as its namespace's kit-alone mark, replacing the one kept,
/// durably (atomic, owner-only, its directory synced) before this returns:
/// a recovery from a kit's own copy writes it before it hands its first
/// version over. Returns where it is.
pub fn persist_kit_alone_mark(
    pib_root: &Path,
    mark: &crate::KitAloneMark,
) -> Result<PathBuf, ContextStoreError> {
    let io = |path: PathBuf| move |source| ContextStoreError::Io { path, source };
    let dir = pib_root.join(CONTEXTS_DIR);
    ndn_security::secure_fs::create_private_dir_all(&dir).map_err(io(dir.clone()))?;
    let path = kit_alone_mark_path(pib_root, &mark.namespace);
    ndn_security::secure_fs::write_private(&path, mark.encode().as_bytes())
        .map_err(io(path.clone()))?;
    ndn_security::secure_fs::sync_dir(&dir).map_err(io(dir))?;
    Ok(path)
}

/// Every kit-alone mark kept under `pib_root`, by namespace. One that cannot
/// be read is an error, never taken as none (fail closed).
pub fn read_kit_alone_marks(
    pib_root: &Path,
) -> Result<Vec<crate::KitAloneMark>, ContextStoreError> {
    let dir = pib_root.join(CONTEXTS_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(ContextStoreError::Io { path: dir, source }),
    };
    let mut marks = Vec::new();
    for path in entries.filter_map(|e| e.ok().map(|e| e.path())) {
        if path.extension().and_then(|x| x.to_str()) != Some(KIT_ALONE_MARK_EXT) {
            continue;
        }
        let text = std::fs::read_to_string(&path).map_err(|source| ContextStoreError::Io {
            path: path.clone(),
            source,
        })?;
        let mark = crate::KitAloneMark::decode(&text).map_err(|why| ContextStoreError::Io {
            path: path.clone(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, why),
        })?;
        marks.push(mark);
    }
    marks.sort_by(|a, b| a.namespace.cmp(&b.namespace));
    Ok(marks)
}

/// Remove the kit-alone mark of `namespace`; whether one was kept.
pub fn remove_kit_alone_mark(pib_root: &Path, namespace: &Name) -> Result<bool, ContextStoreError> {
    let path = kit_alone_mark_path(pib_root, namespace);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(source) => return Err(ContextStoreError::Io { path, source }),
    }
    let dir = pib_root.join(CONTEXTS_DIR);
    ndn_security::secure_fs::sync_dir(&dir)
        .map_err(|source| ContextStoreError::Io { path: dir, source })?;
    Ok(true)
}

/// Extension of the file beside a namespace's newest file that marks it as
/// adopted by a recovery that has not finished (its first version neither
/// handed over nor refused).
pub const RECOVERY_ADOPTION_EXT: &str = "recovery-adoption";

/// `<pib_root>/contexts/<hex of the namespace URI>.recovery-adoption`.
fn recovery_adoption_path(pib_root: &Path, namespace: &Name) -> PathBuf {
    pib_root.join(CONTEXTS_DIR).join(format!(
        "{}.{RECOVERY_ADOPTION_EXT}",
        namespace_hex(namespace)
    ))
}

/// Mark `namespace` as being adopted by a recovery on a device that held
/// none of it, durably, before the device is asked to adopt it: a recovery
/// stopped before it handed its first version over (the process ended, the
/// person stopped it at a prompt) leaves the mark, and the next recovery
/// forgets what it adopted and starts from nothing again — it never takes
/// the copy left behind for one the device held. Returns where it is.
pub fn persist_recovery_adoption(
    pib_root: &Path,
    namespace: &Name,
) -> Result<PathBuf, ContextStoreError> {
    let io = |path: PathBuf| move |source| ContextStoreError::Io { path, source };
    let dir = pib_root.join(CONTEXTS_DIR);
    ndn_security::secure_fs::create_private_dir_all(&dir).map_err(io(dir.clone()))?;
    let path = recovery_adoption_path(pib_root, namespace);
    ndn_security::secure_fs::write_private(
        &path,
        format!("ndn-recovery-adoption 1\nnamespace {namespace}\n").as_bytes(),
    )
    .map_err(io(path.clone()))?;
    ndn_security::secure_fs::sync_dir(&dir).map_err(io(dir))?;
    Ok(path)
}

/// Whether a recovery-adoption mark of `namespace` is kept
/// ([`persist_recovery_adoption`]). One that cannot be checked is an error.
pub fn recovery_adoption_kept(
    pib_root: &Path,
    namespace: &Name,
) -> Result<bool, ContextStoreError> {
    let path = recovery_adoption_path(pib_root, namespace);
    path.try_exists()
        .map_err(|source| ContextStoreError::Io { path, source })
}

/// Remove the recovery-adoption mark of `namespace`: the recovery handed its
/// first version over, or forgot what it adopted. Whether one was kept.
pub fn remove_recovery_adoption(
    pib_root: &Path,
    namespace: &Name,
) -> Result<bool, ContextStoreError> {
    let path = recovery_adoption_path(pib_root, namespace);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(source) => return Err(ContextStoreError::Io { path, source }),
    }
    let dir = pib_root.join(CONTEXTS_DIR);
    ndn_security::secure_fs::sync_dir(&dir)
        .map_err(|source| ContextStoreError::Io { path: dir, source })?;
    Ok(true)
}

/// `<pib_root>/contexts/<hex of the namespace URI>.cuts`: the packets of
/// the cut manifests of the namespace's revocation cuts, one file each,
/// named by the hex of the packet's implicit digest (SHA-256 of its wire).
pub fn cut_manifests_dir(pib_root: &Path, namespace: &Name) -> PathBuf {
    let stem = namespace_hex(namespace);
    pib_root
        .join(CONTEXTS_DIR)
        .join(format!("{stem}.{CUT_MANIFESTS_DIR_EXT}"))
}

/// Extension of the directory beside a namespace's newest file that holds
/// its cut manifest packets.
pub const CUT_MANIFESTS_DIR_EXT: &str = "cuts";

/// Keep the cut manifest packet `wire` (a Data wire) of `namespace` under
/// `pib_root`, named by its implicit digest; storing it again changes
/// nothing. Atomic and owner-only like the context files. Returns where it
/// is kept.
pub fn persist_cut_manifest_packet(
    pib_root: &Path,
    namespace: &Name,
    wire: &Bytes,
) -> Result<PathBuf, ContextStoreError> {
    let dir = cut_manifests_dir(pib_root, namespace);
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| ContextStoreError::Io { path, source }
    };
    Data::decode(wire.clone()).map_err(|e| ContextStoreError::BadData {
        path: dir.clone(),
        reason: e.to_string(),
    })?;
    ndn_security::secure_fs::create_private_dir_all(&dir).map_err(io(&dir))?;
    let path = dir.join(format!("{}.data", digest_hex(wire)));
    if !path.exists() {
        ndn_security::secure_fs::write_private(&path, wire).map_err(io(&path))?;
    }
    Ok(path)
}

/// `<pib_root>/contexts/<hex of the namespace URI>.stood`: the list of what
/// stood before that a recovery was to carry on and couldn't read
/// ([`persist_unfinished_list`]).
pub fn unfinished_list_path(pib_root: &Path, namespace: &Name) -> PathBuf {
    stood_path(pib_root, namespace, "stood")
}

/// `<pib_root>/contexts/<hex of the namespace URI>.stood-gone`: the lists the
/// person went on without ([`persist_lists_given_up`]).
fn lists_given_up_path(pib_root: &Path, namespace: &Name) -> PathBuf {
    stood_path(pib_root, namespace, "stood-gone")
}

fn stood_path(pib_root: &Path, namespace: &Name, ext: &str) -> PathBuf {
    let stem = namespace_hex(namespace);
    pib_root.join(CONTEXTS_DIR).join(format!("{stem}.{ext}"))
}

fn write_names(path: PathBuf, names: &[Name]) -> Result<(), ContextStoreError> {
    let octets: Vec<u8> = names.iter().flat_map(Name::encode_to_tlv).collect();
    ndn_security::secure_fs::write_private(&path, octets)
        .map_err(|source| ContextStoreError::Io { path, source })
}

fn read_names(path: &Path) -> Vec<Name> {
    let mut octets = Bytes::from(std::fs::read(path).unwrap_or_default());
    let mut names = Vec::new();
    while let Ok(name) = Name::decode_from_tlv(octets.clone()) {
        let read = name.encode_to_tlv().len();
        if read > octets.len() || read == 0 {
            break;
        }
        octets = octets.slice(read..);
        names.push(name);
        if octets.is_empty() {
            break;
        }
    }
    names
}

/// Note `list` of `namespace` for the next version made here: after a
/// recovery the roots are others, and no version leads back to it.
pub fn persist_unfinished_list(
    pib_root: &Path,
    namespace: &Name,
    list: &Name,
) -> Result<(), ContextStoreError> {
    let path = unfinished_list_path(pib_root, namespace);
    write_names(path, std::slice::from_ref(list))
}

/// What [`persist_unfinished_list`] noted.
pub fn read_unfinished_list(pib_root: &Path, namespace: &Name) -> Option<Name> {
    read_names(&unfinished_list_path(pib_root, namespace)).pop()
}

/// Take back what [`persist_unfinished_list`] noted.
pub fn remove_unfinished_list(pib_root: &Path, namespace: &Name) -> Result<(), ContextStoreError> {
    let path = unfinished_list_path(pib_root, namespace);
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(ContextStoreError::Io { path, source: e })
        }
        _ => Ok(()),
    }
}

/// Note that the person went on without `lists`: no version made here starts
/// from them again.
pub fn persist_lists_given_up(
    pib_root: &Path,
    namespace: &Name,
    lists: &[Name],
) -> Result<(), ContextStoreError> {
    write_names(lists_given_up_path(pib_root, namespace), lists)
}

/// What [`persist_lists_given_up`] noted.
pub fn read_lists_given_up(pib_root: &Path, namespace: &Name) -> Vec<Name> {
    read_names(&lists_given_up_path(pib_root, namespace))
}

/// One stored cut manifest packet: its file, and its bytes or why that
/// file is refused ([`read_cut_manifest_packets`]).
pub type StoredCutManifestPacket = (PathBuf, Result<Bytes, ContextStoreError>);

/// Every cut manifest packet stored for `namespace` under `pib_root`, each
/// with its file, or why that file is refused (not a Data packet, or its
/// bytes do not hash to its name). A missing directory holds none.
pub fn read_cut_manifest_packets(
    pib_root: &Path,
    namespace: &Name,
) -> Result<Vec<StoredCutManifestPacket>, ContextStoreError> {
    let dir = cut_manifests_dir(pib_root, namespace);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(ContextStoreError::Io { path: dir, source }),
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "data"))
        .collect();
    paths.sort();
    Ok(paths
        .into_iter()
        .map(|path| {
            let read = std::fs::read(&path)
                .map_err(|source| ContextStoreError::Io {
                    path: path.clone(),
                    source,
                })
                .and_then(|wire| {
                    let wire = Bytes::from(wire);
                    let named =
                        path.file_stem().and_then(|s| s.to_str()) == Some(&digest_hex(&wire));
                    match Data::decode(wire.clone()) {
                        Ok(_) if named => Ok(wire),
                        Ok(_) => Err(ContextStoreError::BadData {
                            path: path.clone(),
                            reason: "its bytes do not hash to its file name".to_owned(),
                        }),
                        Err(e) => Err(ContextStoreError::BadData {
                            path: path.clone(),
                            reason: e.to_string(),
                        }),
                    }
                });
            (path, read)
        })
        .collect())
}

/// Lowercase hex of the SHA-256 of `wire` (a packet's implicit digest).
fn digest_hex(wire: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(wire)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// One persisted context file adopted, or why it was refused.
type AdoptedRead = Result<Arc<SignedTrustContext>, ContextStoreError>;
/// One stored context file with its signed Data as stored, or why it was refused.
type StoredRead = Result<(SignedTrustContext, Data), ContextStoreError>;

/// Load every stored context under `pib_root` into `keyring`, re-verifying
/// each one ([`adopt_stored_context`]: a namespace held already moves on to
/// the stored version only by the continuity rule). Returns one entry per
/// `*.tc` file (sorted by path) with the adopted context or why that file
/// was refused; a missing store directory yields an empty list. A store that an
/// older program kept is settled first: which recovery kits count there is
/// written down, once.
pub fn load_persisted_contexts(
    pib_root: &Path,
    keyring: &Keyring,
) -> Result<Vec<(PathBuf, AdoptedRead)>, ContextStoreError> {
    finish_all_replacing(pib_root);
    settle_all(pib_root);
    Ok(read_stored_contexts(pib_root)?
        .into_iter()
        .map(|(path, stored)| {
            let result =
                stored.and_then(|(ctx, data)| adopt_stored_context(pib_root, keyring, ctx, &data));
            (path, result)
        })
        .collect())
}

/// Adopt `ctx`, stored under `pib_root` as its signed Data `data`, into
/// `keyring`. A namespace not held adopts it, and the held version again
/// changes nothing. A held namespace moves on to it only by the continuity
/// rule, as a refresh does: `ctx` signed by an anchor of the held version,
/// or reached through the versions stored in between, each signed by an
/// anchor of the one before (a recovery: [`crate::follow_versions`]) — adopted
/// over exactly the version it was checked against. A stored copy never
/// replaces a held namespace's anchors otherwise
/// ([`AdoptError::NotContinuous`]); an older one is a rollback.
///
/// A self-certifying namespace not held is taken only from its stored
/// genesis, as on its first adoption: version 1 checked against the name,
/// then `ctx` reached from it through the stored versions
/// ([`ContextStoreError::GenesisMissing`] when version 1 is not stored).
pub fn adopt_stored_context(
    pib_root: &Path,
    keyring: &Keyring,
    ctx: SignedTrustContext,
    data: &Data,
) -> Result<Arc<SignedTrustContext>, ContextStoreError> {
    let held = keyring.version_of(ctx.namespace()).unwrap_or(u64::MAX);
    // What the person handed over here is taken by the signatures alone.
    let follow = match read_history(pib_root, &ctx, data, held)? {
        true => Follow::Signatures,
        false => Follow::Rule,
    };
    let ctx = Arc::new(ctx);
    // The verifiers never suspend and the versions are read from disk:
    // drive the futures inline.
    futures::executor::block_on(async {
        loop {
            let held = match adopt_or_held(keyring, &ctx) {
                Err(AdoptError::GenesisRequired { .. }) => {
                    match adopt_stored_genesis(pib_root, keyring, &ctx, data).await? {
                        Some(held) => held,
                        None => return Ok(Arc::clone(&ctx)),
                    }
                }
                other => match other? {
                    Some(held) => held,
                    None => return Ok(Arc::clone(&ctx)),
                },
            };
            match follow.open(&held, data).await {
                Ok(_) => {}
                // A version stored in between may have installed the key
                // that signed it (a recovery).
                Err(refusal) if follow.asks_between(&held, ctx.version(), Err(&refusal)) => {
                    let mut stored =
                        StoredVersions::new(pib_root, ctx.namespace(), (ctx.version(), data));
                    let walk = held.version() + 1..=ctx.version();
                    if let Err(stop) = walk_versions(follow, &held, walk, &mut stored).await {
                        let refusal = UpdateRefusal::CatchUp {
                            held: held.version(),
                            offered: ctx.version(),
                            stop,
                        };
                        return Err(not_continuous(&ctx, &held, refusal).into());
                    }
                }
                Err(refusal) => return Err(not_continuous(&ctx, &held, refusal).into()),
            }
            if keyring.adopt_update_from(&held, Arc::clone(&ctx)).is_ok() {
                return Ok(Arc::clone(&ctx));
            }
            // Another version was adopted meanwhile: judge against it.
        }
    })
}

/// [`adopt_stored_context`] of a self-certifying namespace not held: its
/// stored genesis checked against the name, `ctx` reached from it through
/// the stored versions, both adopted. `Some(held)` when another adoption
/// took the namespace meanwhile.
async fn adopt_stored_genesis(
    pib_root: &Path,
    keyring: &Keyring,
    ctx: &Arc<SignedTrustContext>,
    data: &Data,
) -> Result<Option<Arc<SignedTrustContext>>, ContextStoreError> {
    let namespace = ctx.namespace();
    let path = context_version_path(pib_root, namespace, 1);
    let wire = match std::fs::read(&path) {
        Ok(wire) => Bytes::from(wire),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ContextStoreError::GenesisMissing {
                namespace: namespace.to_string(),
                path,
            });
        }
        Err(source) => return Err(ContextStoreError::Io { path, source }),
    };
    let genesis = Data::decode(wire).map_err(|e| ContextStoreError::BadData {
        path: path.clone(),
        reason: e.to_string(),
    })?;
    let genesis = Genesis::open_stored(&genesis)
        .await
        .map_err(AdoptError::from)?;
    if genesis.namespace() != namespace {
        return Err(ContextStoreError::Misfiled {
            path,
            namespace: genesis.namespace().to_string(),
        });
    }
    if ctx.version() > 1
        && let Err(refusal) = Follow::Signatures.open(genesis.context(), data).await
    {
        let reached = match refusal {
            UpdateRefusal::NotSignedByHeldAnchor { .. } if ctx.version() > 2 => {
                let mut stored = StoredVersions::new(pib_root, namespace, (ctx.version(), data));
                let walk = 2..=ctx.version();
                walk_versions(Follow::Signatures, genesis.context(), walk, &mut stored)
                    .await
                    .map(|_| ())
                    .map_err(|stop| UpdateRefusal::CatchUp {
                        held: 1,
                        offered: ctx.version(),
                        stop,
                    })
            }
            refusal => Err(refusal),
        };
        if let Err(refusal) = reached {
            return Err(not_continuous(ctx, genesis.context(), refusal).into());
        }
    }
    match keyring.adopt_genesis(&genesis, Arc::clone(ctx)) {
        Ok(()) => Ok(None),
        Err(refusal) => Ok(Some(refused(refusal, ctx.version())?)),
    }
}

/// Keep an adoption under `pib_root`: the versions it was reached through
/// ([`LinkAdoption::earlier`], a self-certifying namespace's genesis among
/// them), then the newest ([`persist_context`]). Returns the newest's file.
pub fn persist_adoption(
    pib_root: &Path,
    adoption: &LinkAdoption,
) -> Result<PathBuf, ContextStoreError> {
    for step in &adoption.earlier {
        persist_context(pib_root, &step.context, &step.data)?;
    }
    persist_context(pib_root, &adoption.context, &adoption.data)
}

/// The versions of `namespace` stored under `pib_root`, for a walk from a
/// held version to the stored newest one, `newest`. Each is read as Data
/// only: the walk checks each against the version before it
/// ([`open_context_update`] — its signature, namespace and version). The
/// versions not stored are passed over at once ([`Unfetched::MissingUntil`]),
/// so a walk costs what is stored, however far apart the versions are.
struct StoredVersions<'a> {
    pib_root: &'a Path,
    namespace: &'a Name,
    newest: Option<(u64, &'a Data)>,
    /// The versions with a file of their own, ascending.
    kept: Vec<u64>,
}

impl<'a> StoredVersions<'a> {
    fn new(pib_root: &'a Path, namespace: &'a Name, newest: (u64, &'a Data)) -> Self {
        Self {
            pib_root,
            namespace,
            newest: Some(newest),
            kept: kept_versions(pib_root, namespace),
        }
    }
}

/// The versions of `namespace` with a file of their own, ascending.
fn kept_versions(pib_root: &Path, namespace: &Name) -> Vec<u64> {
    let mut kept: Vec<u64> = std::fs::read_dir(context_versions_dir(pib_root, namespace))
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            if path.extension()? != CONTEXT_FILE_EXT {
                return None;
            }
            path.file_stem()?.to_str()?.parse().ok()
        })
        .collect();
    kept.sort_unstable();
    kept
}

impl VersionSource for StoredVersions<'_> {
    async fn fetch(
        &mut self,
        position: u64,
        _from: &SignedTrustContext,
    ) -> Result<Data, Unfetched> {
        let wire = match self.newest.take_if(|(version, _)| *version == position) {
            Some((_, data)) => data.raw().clone(),
            None if self.kept.binary_search(&position).is_err() => {
                let after = self.kept.partition_point(|&v| v <= position);
                let next = self.kept.get(after).copied().unwrap_or(u64::MAX);
                return Err(Unfetched::MissingUntil {
                    next,
                    reason: format!("no version of {} is stored there", self.namespace),
                });
            }
            None => {
                let path = context_version_path(self.pib_root, self.namespace, position);
                Bytes::from(
                    std::fs::read(&path)
                        .map_err(|e| Unfetched::Missing(format!("{}: {e}", path.display())))?,
                )
            }
        };
        Data::decode(wire).map_err(|e| Unfetched::Missing(e.to_string()))
    }
}

/// Read and re-verify every stored context under `pib_root` without adopting
/// it: one entry per `*.tc` file (sorted by path) with the decoded context and
/// its signed Data exactly as stored, or why that file was refused. A missing
/// store directory yields an empty list. This is what a node publishes
/// (byte-identical Data, never re-signed). Versions kept after a namespace's
/// newest one are taken as [`read_stored_context`] says.
pub fn read_stored_contexts(
    pib_root: &Path,
) -> Result<Vec<(PathBuf, StoredRead)>, ContextStoreError> {
    finish_all_replacing(pib_root);
    let dir = pib_root.join(CONTEXTS_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(ContextStoreError::Io { path: dir, source }),
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == CONTEXT_FILE_EXT))
        .collect();
    paths.sort();
    Ok(paths
        .into_iter()
        .map(|path| {
            let result = read_newest(pib_root, &path);
            (path, result)
        })
        .collect())
}

/// The stored context of `namespace` under `pib_root`, re-verified as
/// [`read_stored_contexts`] does; `None` when none is stored.
///
/// Versions kept after it, by a run that was killed before it wrote the newest
/// file ([`persist_context`]), are taken first: each that follows by the rule of
/// an update, as if it came now ([`adopt_stored_context`]), becomes the newest.
/// So whoever starts from what is stored, to trust, to serve or to sign the
/// next version, starts from the same one. One that doesn't follow is left and
/// logged.
pub fn read_stored_context(
    pib_root: &Path,
    namespace: &Name,
) -> Result<Option<(SignedTrustContext, Data)>, ContextStoreError> {
    finish_replacing(pib_root, namespace)?;
    match read_newest(pib_root, &context_file_path(pib_root, namespace)) {
        // Or it was forgotten while this waited for its turn.
        Err(ContextStoreError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        read => read.map(Some),
    }
}

/// The newest version stored at `path`, gone on to those kept after it.
fn read_newest(pib_root: &Path, path: &Path) -> StoredRead {
    let newest = read_one(pib_root, path)?;
    if kept_after(pib_root, &newest.0).is_empty() {
        return Ok(newest);
    }
    let _one = one_at_a_time();
    // It may have been finished meanwhile.
    let (held, data) = read_one(pib_root, path)?;
    let namespace = held.namespace().clone();
    let mut after = kept_after(pib_root, &held);
    let keyring = Keyring::new();
    if let Err(e) = adopt_stored_context(pib_root, &keyring, held, &data) {
        tracing::warn!(target: "security", %namespace, error = %e, "versions of a trust context kept after the newest can't be judged; they are left where they are");
        after.clear();
    }
    let mut reached = None;
    for version in after {
        let file = context_version_path(pib_root, &namespace, version);
        let took = read_one_version(pib_root, &namespace, version, &file)
            .and_then(|(ctx, data)| adopt_stored_context(pib_root, &keyring, ctx, &data));
        match took {
            Ok(_) => reached = Some(file),
            Err(e) => {
                tracing::warn!(target: "security", %namespace, version, error = %e, "a version of a trust context kept here doesn't follow the newest one; it is left where it is");
            }
        }
    }
    let Some(file) = reached else {
        return read_one(pib_root, path);
    };
    let (ctx, data) = read_verified(&file)?;
    tracing::info!(target: "security", %namespace, version = ctx.version(), "a trust context version kept before this device was stopped is its newest now");
    // It counts all the same, and is written at the next start.
    if let Err(e) = write_anew(path, data.raw()) {
        tracing::error!(target: "security", %namespace, path = %path.display(), error = %e, "the newest trust context isn't written yet");
    }
    Ok((ctx, data))
}

/// The versions kept after `newest`, ascending.
fn kept_after(pib_root: &Path, newest: &SignedTrustContext) -> Vec<u64> {
    let mut kept = kept_versions(pib_root, newest.namespace());
    kept.retain(|version| *version > newest.version());
    kept
}

/// Every version of `namespace` stored under `pib_root`, oldest first: the
/// decoded context and its signed Data exactly as stored, or why that file
/// was refused — re-verified as [`read_stored_contexts`] does, and refused
/// when it holds another namespace or another version than its file names.
/// Files whose name is no version are not the store's and are skipped; a
/// missing directory yields an empty list. What a node serves by exact name
/// so nodes behind it can follow the namespace version by version.
pub fn read_stored_versions(
    pib_root: &Path,
    namespace: &Name,
) -> Result<Vec<(PathBuf, StoredRead)>, ContextStoreError> {
    let dir = context_versions_dir(pib_root, namespace);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(ContextStoreError::Io { path: dir, source }),
    };
    let mut versions: Vec<(u64, PathBuf)> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == CONTEXT_FILE_EXT))
        .filter_map(|p| {
            let version = p.file_stem()?.to_str()?.parse::<u64>().ok()?;
            Some((version, p))
        })
        .collect();
    versions.sort();
    Ok(versions
        .into_iter()
        .map(|(version, path)| {
            let result = read_one_version(pib_root, namespace, version, &path);
            (path, result)
        })
        .collect())
}

fn read_verified(path: &Path) -> Result<(SignedTrustContext, Data), ContextStoreError> {
    let wire = std::fs::read(path).map_err(|source| ContextStoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let data = Data::decode(Bytes::from(wire)).map_err(|e| ContextStoreError::BadData {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })?;
    // Re-verify against the context's own anchors (the expected fingerprint
    // from the out-of-band link was checked on first adoption, continuity on
    // every update).
    let (ctx, _signer) = open_signed_context(&data)?;
    Ok((ctx, data))
}

fn read_one(pib_root: &Path, path: &Path) -> Result<(SignedTrustContext, Data), ContextStoreError> {
    let (ctx, data) = read_verified(path)?;
    // Check the file is stored under its own namespace *before* anyone
    // trusts or publishes it, so a context copied over another namespace's
    // file is refused.
    if context_file_path(pib_root, ctx.namespace()) != path {
        return Err(ContextStoreError::Misfiled {
            path: path.to_path_buf(),
            namespace: ctx.namespace().to_string(),
        });
    }
    Ok((ctx, data))
}

fn read_one_version(
    pib_root: &Path,
    namespace: &Name,
    version: u64,
    path: &Path,
) -> Result<(SignedTrustContext, Data), ContextStoreError> {
    let (ctx, data) = read_verified(path)?;
    if ctx.namespace() != namespace {
        return Err(ContextStoreError::Misfiled {
            path: path.to_path_buf(),
            namespace: ctx.namespace().to_string(),
        });
    }
    if ctx.version() != version || context_version_path(pib_root, namespace, version) != path {
        return Err(ContextStoreError::MisfiledVersion {
            path: path.to_path_buf(),
            version: ctx.version(),
        });
    }
    Ok((ctx, data))
}

/// `ndn-fwd adopt`'s one-shot with no daemon (no network bound): TOFU-adopt
/// the context carried inline by an anchor `envelope`
/// ([`adopt_anchor_envelope`]) and persist it under `pib_root`. Contexts
/// already stored there are loaded first, so anti-rollback holds across
/// invocations (an older version never replaces a newer stored one).
/// Returns the adoption — whose [`LinkAdoption::offline_genesis`] says a
/// self-certifying namespace was taken from the link's own version 1
/// without checking the network — and the file it was written to.
pub fn adopt_envelope_into_store(
    pib_root: &Path,
    envelope: &TrustEnvelope,
) -> Result<(LinkAdoption, PathBuf), ContextStoreError> {
    let keyring = Keyring::new();
    // A stored file that no longer verifies must not block a fresh adoption;
    // it is simply replaced below.
    for (path, result) in load_persisted_contexts(pib_root, &keyring)? {
        if let Err(e) = result {
            tracing::warn!(path = %path.display(), error = %e, "ignoring unloadable stored trust context");
        }
    }
    let adopted = adopt_anchor_envelope(&keyring, envelope)?;
    let path = persist_context(pib_root, &adopted.context, &adopted.data)?;
    Ok((adopted, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_name_is_hex_of_the_namespace_uri() {
        let ns: Name = "/home/bob".parse().unwrap();
        assert_eq!(
            context_file_path(Path::new("/pib"), &ns),
            PathBuf::from("/pib/contexts/2f686f6d652f626f62.tc")
        );
    }

    #[test]
    fn missing_store_loads_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Keyring::new();
        assert!(
            load_persisted_contexts(dir.path(), &keyring)
                .unwrap()
                .is_empty()
        );
        assert!(keyring.is_empty());
    }

    /// What a node publishes is exactly the stored signed Data; a damaged file
    /// is refused with a reason, not published.
    #[test]
    fn stored_context_reads_back_byte_identical_and_damage_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let ns: Name = "/home/bob".parse().unwrap();
        let root_dev =
            crate::namespace::init_namespace(&ndn_security::SecurityManager::new(), &ns).unwrap();
        let path = persist_context(dir.path(), &root_dev.context, &root_dev.context_data).unwrap();

        let stored = read_stored_contexts(dir.path()).unwrap();
        assert_eq!(stored.len(), 1);
        let (ctx, data) = stored[0].1.as_ref().unwrap();
        assert_eq!(data.raw(), root_dev.context_data.raw());
        assert_eq!(ctx.namespace(), &ns);

        let mut wire = root_dev.context_data.raw().to_vec();
        let last = wire.len() - 1;
        wire[last] ^= 0xff; // flip a signature byte
        std::fs::write(&path, &wire).unwrap();
        let stored = read_stored_contexts(dir.path()).unwrap();
        assert!(matches!(
            stored[0].1,
            Err(ContextStoreError::Adopt(AdoptError::BadSignature(_)))
        ));
        std::fs::write(&path, &wire[..wire.len() / 2]).unwrap();
        let stored = read_stored_contexts(dir.path()).unwrap();
        assert!(matches!(
            stored[0].1,
            Err(ContextStoreError::BadData { .. })
        ));
    }

    /// A line put in the place of another is whole at the next start wherever the process
    /// ended, and so was the old one until then; it is not taken for a forget that was
    /// interrupted, and a forget leaves nothing of it to come back.
    #[test]
    fn a_line_replaces_another_wherever_it_is_interrupted() {
        let ns: Name = "/home/bob".parse().unwrap();
        let line = |upto: u64| -> Vec<Data> {
            let mgr = ndn_security::SecurityManager::new();
            let root_dev = crate::namespace::init_namespace(&mgr, &ns).unwrap();
            let signer = mgr.get_signer_sync(&root_dev.anchor_key).unwrap();
            let content = root_dev.context.encode_content();
            let version = |v| {
                let ctx = SignedTrustContext::decode_content(&content, v).unwrap();
                ctx.sign_into_data(signer.as_ref()).unwrap()
            };
            (1..=upto).map(version).collect()
        };
        let (old, new) = (line(3), line(2));
        let keep = |root: &Path, all: &[Data]| {
            for data in all {
                let (ctx, _) = open_signed_context(data).unwrap();
                persist_context(root, &ctx, data).unwrap();
            }
        };
        let wires = |root: &Path| -> Vec<bytes::Bytes> {
            let kept = read_stored_versions(root, &ns).unwrap();
            let kept = kept.into_iter().map(|(_, read)| read.unwrap());
            kept.map(|(_, data)| data.raw().clone()).collect()
        };
        let raw =
            |all: &[Data]| -> Vec<bytes::Bytes> { all.iter().map(|d| d.raw().clone()).collect() };
        for step in 0..5 {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            keep(root, &old);
            assert_eq!(wires(root), raw(&old));
            assert!(replace_stored_context(root, &ns, &new).unwrap().is_none());
            // Back to where it was interrupted.
            let mut all = Vec::new();
            for data in &new {
                all.extend_from_slice(&(data.raw().len() as u32).to_be_bytes());
                all.extend_from_slice(data.raw());
            }
            std::fs::write(replacing_path(root, &ns), &all).unwrap();
            if step < 4 {
                remove_stored(root, &ns).unwrap();
            }
            match step {
                0 => keep(root, &old),
                1 => {}
                2 => keep(root, &new[..1]),
                3 => keep(root, &new),
                _ => {}
            }
            if step == 4 {
                remove_stored_context(root, &ns).unwrap();
                assert!(read_stored_context(root, &ns).unwrap().is_none());
                continue;
            }
            assert!(unfinished_removals(root).unwrap().is_empty());
            let keyring = Keyring::new();
            let loaded = load_persisted_contexts(root, &keyring).unwrap();
            assert!(loaded.iter().all(|(_, r)| r.is_ok()), "step {step}");
            assert_eq!(keyring.version_of(&ns), Some(2), "step {step}");
            assert_eq!(wires(root), raw(&new), "step {step}");
            assert!(!replacing_path(root, &ns).exists());
            let starts = starts_of(root, &ns).unwrap();
            let here = digest_hex(new[1].raw());
            assert_eq!(starts, format!("{SETTLED}\n{here}\n"), "it starts here");
        }
    }

    /// Every version stored is kept by version, for nodes behind this one;
    /// the newest file only moves forward, so storing the versions a walk
    /// went through never takes a node back; a version file holding another
    /// version is refused; forgetting a namespace removes all of it.
    #[test]
    fn every_version_is_kept_and_the_newest_only_moves_forward() {
        let dir = tempfile::tempdir().unwrap();
        let ns: Name = "/home/bob".parse().unwrap();
        let mgr = ndn_security::SecurityManager::new();
        let root_dev = crate::namespace::init_namespace(&mgr, &ns).unwrap();
        let signer = mgr.get_signer_sync(&root_dev.anchor_key).unwrap();
        let content = root_dev.context.encode_content();
        let version = |v: u64| {
            let ctx = SignedTrustContext::decode_content(&content, v).unwrap();
            let data = ctx.sign_into_data(signer.as_ref()).unwrap();
            (ctx, data)
        };
        let (v1, v2, v3) = (version(1), version(2), version(3));
        for (ctx, data) in [&v1, &v3, &v2] {
            persist_context(dir.path(), ctx, data).unwrap();
        }
        let (newest, _) = read_stored_context(dir.path(), &ns).unwrap().unwrap();
        assert_eq!(newest.version(), 3);
        assert_eq!(read_stored_contexts(dir.path()).unwrap().len(), 1);
        let kept: Vec<u64> = read_stored_versions(dir.path(), &ns)
            .unwrap()
            .into_iter()
            .map(|(_, stored)| stored.unwrap().0.version())
            .collect();
        assert_eq!(kept, [1, 2, 3]);

        std::fs::copy(
            context_version_path(dir.path(), &ns, 2),
            context_version_path(dir.path(), &ns, 7),
        )
        .unwrap();
        let stored = read_stored_versions(dir.path(), &ns).unwrap();
        assert!(matches!(
            stored.last().unwrap().1,
            Err(ContextStoreError::MisfiledVersion { version: 2, .. })
        ));

        remove_stored_context(dir.path(), &ns).unwrap();
        assert!(read_stored_context(dir.path(), &ns).unwrap().is_none());
        assert!(read_stored_versions(dir.path(), &ns).unwrap().is_empty());
    }

    /// A mark is removed only by comparing it first: the confirmation of
    /// one adoption never clears the mark of a later one, nor of a contested one;
    /// a removal of the stored versions leaves the mark alone.
    #[test]
    fn a_mark_is_removed_only_when_it_is_the_one_kept() {
        let dir = tempfile::tempdir().unwrap();
        let ns: Name = "/user/a".parse().unwrap();
        let old = crate::OfflineMark {
            namespace: ns.clone(),
            taken: vec![(1, [1; 32])],
            contested: false,
        };
        let new = crate::OfflineMark {
            taken: vec![(1, [1; 32]), (2, [2; 32])],
            ..old.clone()
        };
        persist_offline_mark(dir.path(), &new).unwrap();
        assert!(!remove_offline_mark(dir.path(), &old).unwrap());
        assert!(!remove_offline_mark(dir.path(), &new.contested()).unwrap());
        remove_stored_context(dir.path(), &ns).unwrap();
        assert_eq!(read_offline_marks(dir.path()).unwrap(), vec![new.clone()]);
        assert!(remove_offline_mark(dir.path(), &new).unwrap());
        assert!(read_offline_marks(dir.path()).unwrap().is_empty());
    }
}

#[cfg(test)]
mod held_tests {
    use super::*;
    use ndn_security::SecurityManager;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    /// A root of `/carol` whose key `keys` holds.
    fn root() -> (SecurityManager, crate::namespace::NamespaceInit) {
        let keys = SecurityManager::new();
        let init = crate::namespace::init_namespace(&keys, &n("/carol")).unwrap();
        (keys, init)
    }

    /// `ctx` again at `version`, signed by `key` of `keys`.
    fn signed(
        keys: &SecurityManager,
        key: &Name,
        ctx: &SignedTrustContext,
        version: u64,
    ) -> (SignedTrustContext, Data) {
        let ctx = SignedTrustContext::decode_content(&ctx.encode_content(), version).unwrap();
        let data = ctx
            .sign_into_data(keys.get_signer_sync(key).unwrap().as_ref())
            .unwrap();
        (ctx, data)
    }

    fn fingerprint(ctx: &SignedTrustContext) -> Vec<[u8; 32]> {
        ctx.anchors()
            .iter()
            .map(|a| ndn_security::anchor_fingerprint(a.value()))
            .collect()
    }

    /// Where keeping a version is interrupted, the newest stored has a file among the versions:
    /// else the one after it takes its place, and a kit that only it lists is known no more.
    #[test]
    fn a_version_is_the_newest_only_once_it_is_among_the_versions() {
        let dir = tempfile::tempdir().unwrap();
        let (keys, root) = root();
        persist_context(dir.path(), &root.context, &root.context_data).unwrap();
        let ns = root.context.namespace();
        let next = root.context.version() + 1;
        let (ctx, data) = signed(&keys, &root.anchor_key, &root.context, next);
        // Nothing can be written there.
        let file = context_version_path(dir.path(), ns, next);
        std::fs::create_dir(&file).unwrap();
        persist_context(dir.path(), &ctx, &data).unwrap_err();
        let newest = || read_stored_context(dir.path(), ns).unwrap().unwrap().0;
        assert_eq!(newest().version(), root.context.version());
        std::fs::remove_dir(&file).unwrap();
        persist_context(dir.path(), &ctx, &data).unwrap();
        assert_eq!(newest().version(), next);
    }

    /// Invariant: a stored copy never replaces a held namespace's anchors.
    /// `ndn-fwd adopt` of Mallory's `/carol` v1000 envelope over the stored
    /// Carol v3 leaves v3 stored; loading a store holding Mallory's v1000
    /// into a keyring holding Carol's v3 leaves v3 held.
    #[test]
    fn a_stored_copy_never_replaces_a_held_namespace() {
        let (carol_keys, carol) = root();
        let (mallory_keys, mallory) = root();
        let (v3, v3_data) = signed(&carol_keys, &carol.anchor_key, &carol.context, 3);
        let (forged, forged_data) =
            signed(&mallory_keys, &mallory.anchor_key, &mallory.context, 1000);

        let dir = tempfile::tempdir().unwrap();
        persist_context(dir.path(), &v3, &v3_data).unwrap();
        let envelope = TrustEnvelope::Anchor {
            namespace: Some("/carol".into()),
            fingerprint: Some(ndn_security::anchor_fingerprint(&mallory.anchor)),
            version: Some(1000),
            context_data: Some(forged_data.raw().clone()),
            context_content: None,
        };
        let _ = adopt_envelope_into_store(dir.path(), &envelope);
        let (stored, _) = read_stored_context(dir.path(), &n("/carol"))
            .unwrap()
            .unwrap();
        assert_eq!(
            (stored.version(), fingerprint(&stored)),
            (3, fingerprint(&v3)),
            "Mallory's envelope replaced the stored /carol"
        );

        let keyring = Keyring::new();
        keyring.adopt(Arc::new(v3)).unwrap();
        let held = keyring.held(&n("/carol")).unwrap();
        let other = tempfile::tempdir().unwrap();
        persist_context(other.path(), &forged, &forged_data).unwrap();
        let _ = load_persisted_contexts(other.path(), &keyring);
        assert!(
            Arc::ptr_eq(&keyring.held(&n("/carol")).unwrap(), &held),
            "a stored copy of Mallory's /carol replaced the held one"
        );
    }

    /// A held namespace follows its owner's newer versions from the store:
    /// v5, signed by a kit v4 brought, is reached from v3 through the
    /// stored v4 (as a refresh walks a recovery), and refused when v4 is not
    /// stored.
    #[test]
    fn a_held_namespace_follows_the_stored_versions_by_continuity() {
        let (keys, carol) = root();
        let (v3, _) = signed(&keys, &carol.anchor_key, &carol.context, 3);
        let second = n("/carol/KEY/second");
        keys.generate_ed25519(second.clone()).unwrap();
        let pk = keys
            .get_signer_sync(&second)
            .unwrap()
            .public_key()
            .unwrap_or_default();
        let second_anchor =
            futures::executor::block_on(keys.issue_self_signed_async(&second, pk, u64::MAX))
                .unwrap();
        let rotated = SignedTrustContext::decode_content(&v3.encode_content(), 4)
            .unwrap()
            .with_key_role(ndn_security::KeyRole::RECOVERY_ANCHOR, second.clone());
        rotated.add_anchor(second_anchor);
        let (v4, v4_data) = signed(&keys, &carol.anchor_key, &rotated, 4);
        let (v5, v5_data) = signed(&keys, &second, &rotated, 5);

        let dir = tempfile::tempdir().unwrap();
        persist_context(dir.path(), &v5, &v5_data).unwrap();
        let keyring = Keyring::new();
        keyring.adopt(Arc::new(v3)).unwrap();
        let loaded = load_persisted_contexts(dir.path(), &keyring).unwrap();
        assert!(
            matches!(
                loaded[0].1,
                Err(ContextStoreError::Adopt(AdoptError::NotContinuous { .. }))
            ),
            "{:?}",
            loaded[0].1
        );
        assert_eq!(keyring.version_of(&n("/carol")), Some(3));

        persist_context(dir.path(), &v4, &v4_data).unwrap();
        let loaded = load_persisted_contexts(dir.path(), &keyring).unwrap();
        assert!(loaded[0].1.is_ok(), "{:?}", loaded[0].1);
        assert_eq!(keyring.version_of(&n("/carol")), Some(5));
    }

    /// What a process killed while it kept `versions` leaves: the first is the newest,
    /// the others are only among the versions.
    fn killed(versions: &[&(SignedTrustContext, Data)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let (first, rest) = versions.split_first().unwrap();
        persist_context(dir.path(), &first.0, &first.1).unwrap();
        for (ctx, data) in rest {
            let path = context_version_path(dir.path(), ctx.namespace(), ctx.version());
            ndn_security::secure_fs::write_private(&path, data.raw()).unwrap();
        }
        dir
    }

    /// The version both readers give, the one a start loads, and the one in the newest file.
    fn starts_with(dir: &Path) -> [Option<u64>; 4] {
        let ns = n("/carol");
        let of = |read: StoredRead| read.ok().map(|(ctx, _)| ctx.version());
        let all = read_stored_contexts(dir).unwrap().pop().unwrap().1;
        let one = read_stored_context(dir, &ns).unwrap().unwrap().0;
        let keyring = Keyring::new();
        load_persisted_contexts(dir, &keyring).unwrap();
        [
            of(all),
            Some(one.version()),
            keyring.version_of(&ns),
            stored_newest_version(dir, &ns),
        ]
    }

    /// A version kept when the process was killed before it became the newest becomes it
    /// at the next start, by the rule of an update: a removal, and the two versions of a
    /// recovery, killed after each step. Else a removed key stays trusted, and the root
    /// signs another version of the same number.
    #[test]
    fn a_version_kept_before_a_kill_is_the_newest_at_the_next_start() {
        let (keys, carol) = root();
        let old = &carol.anchor_key;
        let made = |name: &str| {
            let key = n(name);
            keys.generate_ed25519(key.clone()).unwrap();
            let public = keys.get_signer_sync(&key).unwrap().public_key().unwrap();
            let own = keys.issue_self_signed_async(&key, public, u64::MAX);
            let own = futures::executor::block_on(own).unwrap();
            (key, own)
        };
        let (kit, kit_cert) = made("/carol/KEY/kit");
        let (new, new_cert) = made("/carol/KEY/new");
        let with_kit = SignedTrustContext::decode_content(&carol.context.encode_content(), 3)
            .unwrap()
            .with_key_role(ndn_security::KeyRole::RECOVERY_ANCHOR, kit.clone());
        with_kit.add_anchor(kit_cert.clone());
        let v3 = signed(&keys, old, &with_kit, 3);

        let phone = n("/carol/member/phone/KEY/1");
        let removal = SignedTrustContext::decode_content(&v3.0.encode_content(), 4)
            .unwrap()
            .with_revocation(phone.clone());
        let removal = signed(&keys, old, &removal, 4);
        let dir = killed(&[&v3, &removal]);
        assert_eq!(starts_with(dir.path()), [Some(4); 4]);
        let (held, _) = read_stored_context(dir.path(), &n("/carol"))
            .unwrap()
            .unwrap();
        assert!(held.is_revoked(&phone));

        // A recovery: a kit names the new root, which signs the next one.
        let renewed = SignedTrustContext::hierarchical(n("/carol"))
            .with_key_role(ndn_security::KeyRole::RECOVERY_ANCHOR, kit.clone());
        renewed.add_anchor(kit_cert);
        renewed.add_anchor(new_cert);
        let by_kit = signed(&keys, &kit, &renewed, 4);
        let by_new = signed(&keys, &new, &renewed, 5);
        for (left, comes_to) in [
            (&[&v3, &by_kit][..], 4),
            (&[&by_kit, &by_new], 5),
            (&[&v3, &by_kit, &by_new], 5),
        ] {
            let dir = killed(left);
            assert_eq!(starts_with(dir.path()), [Some(comes_to); 4]);
        }
    }

    /// Being on the disk makes no version trusted: what doesn't follow stays where it is.
    #[test]
    fn a_kept_version_that_does_not_follow_is_left() {
        let (keys, carol) = root();
        let (others, mallory) = root();
        let old = &carol.anchor_key;
        let v3 = signed(&keys, old, &carol.context, 3);
        let forged = signed(&others, &mallory.anchor_key, &mallory.context, 4);
        let dir = killed(&[&v3, &forged]);
        assert_eq!(starts_with(dir.path()), [Some(3); 4]);
        assert!(context_version_path(dir.path(), &n("/carol"), 4).exists());
        // Nor does it keep back one after it that follows.
        let v5 = signed(&keys, old, &carol.context, 5);
        let dir = killed(&[&v3, &forged, &v5]);
        assert_eq!(starts_with(dir.path()), [Some(5); 4]);

        // Without the newest the namespace was forgotten.
        let dir = killed(&[&v3, &signed(&keys, old, &carol.context, 4)]);
        std::fs::remove_file(context_file_path(dir.path(), &n("/carol"))).unwrap();
        assert!(read_stored_contexts(dir.path()).unwrap().is_empty());
        assert!(
            read_stored_context(dir.path(), &n("/carol"))
                .unwrap()
                .is_none()
        );
    }
}
