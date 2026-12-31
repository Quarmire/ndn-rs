//! What stood before a key ended: the list of the Data a revoked key signed
//! before it was lost, which a trust context goes on accepting
//! (trust-context.md §3.3.15).
//!
//! Apps have their Data signed by the device's key and name it as they like,
//! so no cut can name it. The context names a **list** instead
//! ([`tlv::STOOD_BEFORE`], the full name of the list's index packet): per
//! revoked key its whole public key and a tree of the implicit digests of
//! what counts. The packets are self-certifying (DigestSha256), named
//! `/<ns>/32=trust-context/32=stood/v=<version>/seg=<i>`: whoever holds one
//! may serve it, and it counts only under the digest that names it.
//!
//! ```text
//! index    = 1*StoodKey [StoodMore]            ; the first packet is seg=0
//! StoodMore = 0x087B 4OCTET 32OCTET            ; segment and digest of the index's next packet
//! StoodKey = 0x0879 Name SignatureType Content ; the key, how it signs, its public key
//!                   8OCTET 4OCTET              ; when it was lost (ms), digests in the tree
//!                   8OCTET 4OCTET 32OCTET      ; version, segment and digest of the tree's root
//! interior = 0x087B 1*(32OCTET 4OCTET 32OCTET) ; first digest, segment and digest of each child
//! leaf     = 0x087A 1*32OCTET                  ; implicit digests
//! ```
//!
//! Numbers are big-endian. Keys ascend by name, then public key; digests
//! ascend, each once. A packet that breaks a rule lists nothing; an index
//! that breaks one, or a bound, lists nothing at all.
//!
//! A list admits only Data ([`Validator::validate_durable`](crate::Validator::validate_durable)),
//! only of a key the same context revokes with a cut naming that public key,
//! and only under a name an app may use ([`name_allowed`]): it can make no
//! certificate, no context and nothing in a collection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use dashmap::DashMap;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, KeyLocator, Name, NameComponent, SignatureType, tlv_type};
use ndn_tlv::TlvWriter;
use tokio::time::Instant;

use crate::cert_name::{is_key_component, key_name_of};
use crate::cut_manifest::{FRESHNESS, MAX_PACKET_SIZE};
use crate::trust_context::{SignedTrustContext, TRUST_CONTEXT_KEYWORD, public_key_digest, tlv};
use crate::verifier::{VerifyOutcome, verify_digest, verify_public_key_signature};

/// Most keys a list has.
pub const MAX_KEYS: usize = 1024;
/// Most packets its index has.
pub const MAX_INDEX_PACKETS: usize = 16;
/// Most packets from a tree's root to a leaf, both counted.
pub const MAX_DEPTH: usize = 4;
/// Most digests a leaf has.
pub const LEAF_DIGESTS: usize = 240;
/// Parts of one key's tree fetched in a minute at most: who has the lost key
/// can sign as much junk as they like.
pub const FETCHES_A_MINUTE: u32 = 120;
/// Most digests a list has, those its trees are filled up with too.
pub const MAX_DIGESTS: u64 = 1 << 20;
/// Most digests a list is made with for one key.
pub const MAX_OF_KEY: usize = 1 << 18;

/// Packets a [`StoodLists`] holds, and the most anybody keeps of one list:
/// room for [`MAX_DIGESTS`], and more.
pub const PACKETS_MAX: usize = 8192;
/// Whole indexes it holds beside them.
const INDEXES_MAX: usize = 64;
/// Missing packets it remembers the key of.
const WANTED_MAX: usize = 4096;

const STOOD_KEYWORD: &[u8] = b"stood";
const CHILD: usize = 32 + 4 + 32;
const MORE: usize = 4 + 32;
const TAIL: usize = 8 + 4 + 8 + 4 + 32;

fn keyword(value: &'static [u8]) -> NameComponent {
    NameComponent::keyword(Bytes::from_static(value))
}

/// `/<ns>/32=trust-context/32=stood`, which every list packet of `namespace`
/// is under.
pub fn stood_prefix(namespace: &Name) -> Name {
    namespace
        .clone()
        .append_component(keyword(TRUST_CONTEXT_KEYWORD))
        .append_component(keyword(STOOD_KEYWORD))
}

/// `<prefix>/v=<version>/seg=<segment>/<digest>`.
fn part_name(prefix: &Name, version: u64, segment: u32, digest: [u8; 32]) -> Name {
    prefix
        .clone()
        .append_version(version)
        .append_segment(segment.into())
        .append_implicit_digest(digest)
}

/// The digest `name` ends in when it is the full name of a list packet,
/// whosever namespace it is in.
pub(crate) fn part_digest(name: &Name) -> Option<[u8; 32]> {
    let comps = name.components();
    let [.., context, stood, version, segment, digest] = comps else {
        return None;
    };
    (*context == keyword(TRUST_CONTEXT_KEYWORD)
        && *stood == keyword(STOOD_KEYWORD)
        && version.as_version().is_some()
        && segment.as_segment().is_some()
        && digest.typ == tlv_type::IMPLICIT_SHA256)
        .then(|| digest.value.as_ref().try_into().ok())
        .flatten()
}

/// Whether `name` is the full name of a list packet, in whosever namespace.
pub fn is_stood_part(name: &Name) -> bool {
    part_digest(name).is_some()
}

/// Whether `name` is the full name of a packet of a list in `namespace`.
pub fn is_part_of(namespace: &Name, name: &Name) -> bool {
    part_digest(name).is_some() && name.has_prefix(namespace) && name.len() == namespace.len() + 5
}

/// Whether `name` is of the shape of the names apps give what they make,
/// whoever's name it is under: no keyword component but `32=app` and
/// `32=web`, and file-ng's: a version of an item is named `<item>/32=v`, and
/// the item may have `32=alias` or `32=media` in its name. No `KEY`, nothing
/// of this host's own.
pub fn is_app_name(name: &Name) -> bool {
    let (item, version) = match name.components() {
        [item @ .., v] if v.typ == tlv_type::KEYWORD && v.value.as_ref() == b"v" => (item, true),
        all => (all, false),
    };
    let may = |c: &NameComponent| match c.typ {
        tlv_type::KEYWORD => match c.value.as_ref() {
            b"app" | b"web" => true,
            b"alias" | b"media" => version,
            _ => false,
        },
        _ => !is_key_component(c),
    };
    !name.is_host_scoped() && item.iter().all(may)
}

/// Whether Data named `name`, in `ctx`'s namespace, may count by a list: an
/// app's ([`is_app_name`]), and nothing of the CA's.
pub fn name_allowed(ctx: &SignedTrustContext, name: &Name) -> bool {
    let ns = ctx.namespace();
    name.has_prefix(ns)
        && is_app_name(name)
        && !name.has_prefix(&ns.clone().append("CA"))
        && !ctx.ca_endpoints().iter().any(|ca| name.has_prefix(ca))
}

/// Why a list packet, or a list, cannot be used or made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoodError {
    #[error(
        "a packet of the list of what stood before must carry a valid DigestSha256 signature (it \
         is trusted by its implicit digest); this one does not"
    )]
    NotDigestSigned,
    #[error("malformed list of what stood before: {0}")]
    Malformed(&'static str),
    #[error(
        "the list of what stood before has {what}, more than the {most} it may have; list fewer"
    )]
    TooMany { what: &'static str, most: usize },
}

/// One key of a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoodKey {
    /// The revoked key's name.
    pub key: Name,
    pub sig_type: SignatureType,
    /// Its public key, as its certificate carries it.
    pub public_key: Bytes,
    /// When it was lost (ms since the Unix epoch).
    pub lost_at: u64,
    /// Digests in the tree, those it is filled up with too.
    pub count: u32,
    /// The version whose list made the tree.
    pub tree_version: u64,
    /// The segment of the tree's root.
    pub root_segment: u32,
    /// The root packet's implicit digest.
    pub root: [u8; 32],
}

/// How a public key signs, for the types that have one.
fn public_type(code: u64) -> Option<SignatureType> {
    Some(SignatureType::from_code(code)).filter(|t| {
        matches!(
            t,
            SignatureType::SignatureEd25519
                | SignatureType::SignatureSha256WithRsa
                | SignatureType::SignatureSha256WithEcdsa
        )
    })
}

impl StoodKey {
    fn order(&self) -> (&Name, &Bytes) {
        (&self.key, &self.public_key)
    }

    fn encode(&self) -> Bytes {
        let mut w = TlvWriter::new();
        w.write_nested(tlv::STOOD_KEY, |w| {
            w.write_raw(&self.key.encode_to_tlv());
            w.write_tlv(tlv_type::SIGNATURE_TYPE, &[self.sig_type.code() as u8]);
            w.write_tlv(tlv_type::CONTENT, &self.public_key);
            w.write_raw(&self.lost_at.to_be_bytes());
            w.write_raw(&self.count.to_be_bytes());
            w.write_raw(&self.tree_version.to_be_bytes());
            w.write_raw(&self.root_segment.to_be_bytes());
            w.write_raw(&self.root);
        });
        w.finish()
    }

    fn decode(value: &[u8]) -> Option<Self> {
        let (t, name, rest) = read_tlv(value)?;
        if t != tlv_type::NAME {
            return None;
        }
        let key = Name::decode(Bytes::copy_from_slice(name)).ok()?;
        let (t, sig_type, rest) = read_tlv(rest)?;
        let [code] = *sig_type else { return None };
        if t != tlv_type::SIGNATURE_TYPE || key_name_of(&key) != key {
            return None;
        }
        let (t, public_key, rest) = read_tlv(rest)?;
        if t != tlv_type::CONTENT || public_key.is_empty() || rest.len() != TAIL {
            return None;
        }
        Some(Self {
            key,
            sig_type: public_type(code.into())?,
            public_key: Bytes::copy_from_slice(public_key),
            lost_at: u64::from_be_bytes(rest[..8].try_into().ok()?),
            count: be32(&rest[8..12]),
            tree_version: u64::from_be_bytes(rest[12..20].try_into().ok()?),
            root_segment: be32(&rest[20..24]),
            root: rest[24..].try_into().ok()?,
        })
    }
}

fn be32(four: &[u8]) -> u32 {
    four.iter().fold(0, |n, b| (n << 8) | u32::from(*b))
}

fn read_tlv(input: &[u8]) -> Option<(u64, &[u8], &[u8])> {
    let (t, tn) = ndn_tlv::read_varu64(input).ok()?;
    let (l, ln) = ndn_tlv::read_varu64(&input[tn..]).ok()?;
    let start = tn + ln;
    let end = start.checked_add(usize::try_from(l).ok()?)?;
    (end <= input.len()).then(|| (t, &input[start..end], &input[end..]))
}

/// What a list packet carries.
#[derive(Clone, Debug)]
enum Part {
    Index {
        keys: Vec<StoodKey>,
        more: Option<(u32, [u8; 32])>,
    },
    /// [`CHILD`] octets for each child.
    Interior(Bytes),
    /// 32 octets for each digest.
    Leaf(Bytes),
    /// What its digest names, and no list packet: it lists nothing.
    Nothing,
}

fn ascending(entries: &[u8], each: usize) -> bool {
    let firsts = |i: usize| &entries[i * each..i * each + 32];
    (1..entries.len() / each).all(|i| firsts(i - 1) < firsts(i))
}

fn parse(data: &Data) -> Result<Part, StoodError> {
    let malformed = StoodError::Malformed;
    let signed = data.sig_info().is_some_and(|s| {
        s.sig_type == SignatureType::DigestSha256
            && matches!(
                verify_digest(s.sig_type, data.signed_region(), data.sig_value()),
                Ok(VerifyOutcome::Valid)
            )
    });
    if !signed {
        return Err(StoodError::NotDigestSigned);
    }
    if data.raw().len() > MAX_PACKET_SIZE {
        return Err(malformed("a packet of more than 8000 octets"));
    }
    let content = data.content().ok_or(malformed("no Content"))?;
    let (t, value, rest) = read_tlv(content).ok_or(malformed("not a TLV"))?;
    match t {
        tlv::STOOD_LEAF | tlv::STOOD_CHILDREN => {
            let each = if t == tlv::STOOD_LEAF { 32 } else { CHILD };
            if !rest.is_empty()
                || value.is_empty()
                || value.len() % each != 0
                || !ascending(value, each)
            {
                return Err(malformed("digests that are cut short or out of order"));
            }
            let value = Bytes::copy_from_slice(value);
            Ok(if t == tlv::STOOD_LEAF {
                Part::Leaf(value)
            } else {
                Part::Interior(value)
            })
        }
        _ => {
            let mut keys: Vec<StoodKey> = Vec::new();
            let mut more = None;
            let mut cur: &[u8] = content;
            while !cur.is_empty() {
                let (t, value, rest) = read_tlv(cur).ok_or(malformed("a truncated element"))?;
                cur = rest;
                match t {
                    tlv::STOOD_KEY => {
                        let key = StoodKey::decode(value).ok_or(malformed("a key's entry"))?;
                        if keys.last().is_some_and(|k| k.order() >= key.order()) {
                            return Err(malformed("keys out of order"));
                        }
                        keys.push(key);
                    }
                    tlv::STOOD_CHILDREN if value.len() == MORE && rest.is_empty() => {
                        let digest = value[4..].try_into().expect("32 octets of 36");
                        more = Some((be32(&value[..4]), digest));
                    }
                    _ => return Err(malformed("an element an index has not")),
                }
            }
            if keys.is_empty() {
                return Err(malformed("an index without a key"));
            }
            Ok(Part::Index { keys, more })
        }
    }
}

/// A whole index, by key name; empty when it breaks a rule or a bound.
type Index = HashMap<Name, Vec<StoodKey>>;

/// A list packet held: what it carries, and itself.
struct Held {
    part: Part,
    wire: Bytes,
}

/// What the tree of a key says of a digest.
enum Found {
    Yes,
    No,
    Missing(Name),
}

/// Taken in the order they came, the oldest forgotten first.
struct Bounded<V> {
    held: DashMap<[u8; 32], V>,
    order: Mutex<VecDeque<[u8; 32]>>,
    most: usize,
}

impl<V> Bounded<V> {
    fn new(most: usize) -> Self {
        Self {
            held: DashMap::new(),
            order: Mutex::default(),
            most,
        }
    }

    fn insert(&self, digest: [u8; 32], value: V) {
        if self.held.insert(digest, value).is_some() {
            return;
        }
        let mut order = self.order.lock().unwrap_or_else(PoisonError::into_inner);
        order.push_back(digest);
        if order.len() > self.most
            && let Some(oldest) = order.pop_front()
        {
            self.held.remove(&oldest);
        }
    }
}

/// The key a missing packet is of (`None`: an index), and what was fetched
/// for each key in its last minute.
#[derive(Default)]
struct Fetches {
    wanted: HashMap<[u8; 32], Option<[u8; 32]>>,
    spent: HashMap<[u8; 32], (Instant, u32)>,
}

/// The packets of lists held here, by their digests, beside the certificates
/// ([`CertCache::stood`](crate::CertCache::stood)): fetched when a packet
/// needs one, or put there by a device that keeps the whole list.
pub struct StoodLists {
    /// Whether any packet was ever put here.
    any: AtomicBool,
    parts: Bounded<Held>,
    indexes: Bounded<Arc<Index>>,
    fetches: Mutex<Fetches>,
}

impl Default for StoodLists {
    fn default() -> Self {
        Self {
            any: AtomicBool::new(false),
            parts: Bounded::new(PACKETS_MAX),
            indexes: Bounded::new(INDEXES_MAX),
            fetches: Mutex::default(),
        }
    }
}

impl std::fmt::Debug for StoodLists {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoodLists")
            .field("parts", &self.parts.held.len())
            .finish_non_exhaustive()
    }
}

impl StoodLists {
    /// Take the list packet `data`, returning its full name. One that is no
    /// list packet is held too (it is what that digest names, and it lists
    /// nothing), and its error returned.
    pub fn insert(&self, data: &Data) -> Result<Name, StoodError> {
        let digest = data.implicit_digest();
        let parsed = parse(data);
        let error = parsed.as_ref().err().cloned();
        let held = Held {
            part: parsed.unwrap_or(Part::Nothing),
            wire: data.raw().clone(),
        };
        self.parts.insert(digest, held);
        self.any.store(true, Ordering::Release);
        self.fetches().wanted.remove(&digest);
        match error {
            Some(e) => Err(e),
            None => Ok(data.name.as_ref().clone().append_implicit_digest(digest)),
        }
    }

    /// Take from `stored` what is missing of the list `root` names, as far as
    /// it goes; what is still missing then.
    pub fn take(
        &self,
        namespace: &Name,
        root: &Name,
        stored: impl Fn(&Name) -> Option<Data>,
    ) -> Vec<Name> {
        loop {
            let missing = self.missing(namespace, root);
            let mut found = false;
            for name in &missing {
                if let Some(data) = stored(name) {
                    found |= self.insert(&data).is_ok();
                }
            }
            if !found {
                return missing;
            }
        }
    }

    /// The packets held of the list `root` names.
    pub fn reached(&self, namespace: &Name, root: &Name) -> Vec<Name> {
        let mut reached: Vec<Name> = (self.index_packets(root).into_iter())
            .filter(|(_, digest)| self.parts.held.contains_key(digest))
            .map(|(name, _)| name)
            .collect();
        if let Ok(index) = self.index(namespace, root) {
            self.walk(namespace, &index, |name, held| {
                if held {
                    reached.push(name);
                }
            });
        }
        reached
    }

    /// Every digest in the tree of `key`, those it is filled up with too;
    /// `None` when a packet of it isn't held or lists nothing.
    pub fn digests(&self, key: &StoodKey) -> Option<Vec<[u8; 32]>> {
        let mut all = Vec::with_capacity((key.count as usize).min(MAX_OF_KEY));
        let mut queue = vec![(key.root, 1)];
        while let Some((digest, depth)) = queue.pop() {
            match &self.parts.held.get(&digest)?.part {
                Part::Leaf(digests) => {
                    all.extend(digests.chunks_exact(32).map(|d| {
                        let d: [u8; 32] = d.try_into().expect("32 octets");
                        d
                    }));
                    if all.len() as u64 > MAX_DIGESTS {
                        return None;
                    }
                }
                Part::Interior(children) if depth < MAX_DEPTH => {
                    queue.extend(children.chunks_exact(CHILD).map(|c| {
                        let child: [u8; 32] = c[36..].try_into().expect("32 octets of 68");
                        (child, depth + 1)
                    }));
                }
                _ => return None,
            }
        }
        Some(all)
    }

    /// Whether any packet of any list may be held.
    pub(crate) fn any(&self) -> bool {
        self.any.load(Ordering::Acquire)
    }

    /// Whether the packet `full_name` names is held.
    pub fn contains(&self, full_name: &Name) -> bool {
        part_digest(full_name).is_some_and(|d| self.parts.held.contains_key(&d))
    }

    fn fetches(&self) -> std::sync::MutexGuard<'_, Fetches> {
        self.fetches.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Remember that `name` is missing, for `key`'s tree or an index.
    fn want(&self, name: Name, digest: [u8; 32], key: Option<[u8; 32]>) -> Name {
        let mut fetches = self.fetches();
        if fetches.wanted.len() >= WANTED_MAX {
            fetches.wanted.clear();
        }
        fetches.wanted.insert(digest, key);
        name
    }

    /// Whether the packet `full_name` may be fetched now: one a verdict
    /// waits for, and for a key's tree no more than [`FETCHES_A_MINUTE`].
    pub(crate) fn may_fetch(&self, full_name: &Name) -> bool {
        let Some(digest) = part_digest(full_name) else {
            return false;
        };
        let mut fetches = self.fetches();
        let Some(&key) = fetches.wanted.get(&digest) else {
            return false;
        };
        let Some(key) = key else {
            return true;
        };
        let now = Instant::now();
        let over = |began: &Instant| now.duration_since(*began) >= Duration::from_secs(60);
        if fetches.spent.len() >= MAX_KEYS {
            fetches.spent.retain(|_, (began, _)| !over(began));
        }
        let (began, n) = fetches.spent.entry(key).or_insert((now, 0));
        if over(began) {
            (*began, *n) = (now, 0);
        }
        *n += 1;
        *n <= FETCHES_A_MINUTE
    }

    /// The whole index `root` names, or its first packet not held, which may
    /// then be fetched.
    fn index(&self, namespace: &Name, root: &Name) -> Result<Arc<Index>, Name> {
        (self.held_index(namespace, root)).map_err(|(name, digest)| self.want(name, digest, None))
    }

    /// The whole index `root` names, or its first packet not held.
    fn held_index(&self, namespace: &Name, root: &Name) -> Result<Arc<Index>, (Name, [u8; 32])> {
        let Some(first) = part_digest(root) else {
            return Ok(Arc::default());
        };
        if let Some(index) = self.indexes.held.get(&first) {
            return Ok(Arc::clone(index.value()));
        }
        let prefix = root.components()[..root.len() - 2].iter().cloned();
        let prefix = Name::from_components(prefix);
        let mut all: Vec<StoodKey> = Vec::new();
        let mut at = Some((root.clone(), first));
        let mut packets = 0;
        let mut digests: u64 = 0;
        while let Some((name, digest)) = at.take() {
            packets += 1;
            let Some(part) = self.parts.held.get(&digest) else {
                return Err((name, digest));
            };
            let Part::Index { keys, more } = &part.part else {
                all.clear();
                break;
            };
            let follows = (all.last().zip(keys.first()))
                .is_none_or(|(before, next)| before.order() < next.order());
            digests += keys.iter().map(|k| u64::from(k.count)).sum::<u64>();
            if !follows
                || digests > MAX_DIGESTS
                || all.len() + keys.len() > MAX_KEYS
                || (more.is_some() && packets == MAX_INDEX_PACKETS)
                || keys.iter().any(|k| !k.key.has_prefix(namespace))
            {
                all.clear();
                break;
            }
            all.extend(keys.iter().cloned());
            at = more.map(|(segment, digest)| {
                let name = prefix.clone().append_segment(segment.into());
                (name.append_implicit_digest(digest), digest)
            });
        }
        let mut index = Index::new();
        for key in all {
            index.entry(key.key.clone()).or_default().push(key);
        }
        let index = Arc::new(index);
        self.indexes.insert(first, Arc::clone(&index));
        Ok(index)
    }

    /// Whether the tree of `key` in `namespace`'s list has `digest`; a packet
    /// not held may then be fetched.
    fn find(&self, namespace: &Name, key: &StoodKey, digest: &[u8; 32]) -> Found {
        let found = self.descend(namespace, key, digest, |_, _, _| {});
        if let Found::Missing(name) = &found
            && let Some(missing) = part_digest(name)
        {
            let of = public_key_digest(&key.public_key);
            self.want(name.clone(), missing, Some(of));
        }
        found
    }

    /// [`find`](Self::find) by looking alone, telling `passed` the segment,
    /// digest and packet of each step from the root down.
    fn descend(
        &self,
        namespace: &Name,
        key: &StoodKey,
        digest: &[u8; 32],
        mut passed: impl FnMut(u32, [u8; 32], &Bytes),
    ) -> Found {
        let (mut segment, mut at) = (key.root_segment, key.root);
        for _ in 0..MAX_DEPTH {
            let Some(part) = self.parts.held.get(&at) else {
                let prefix = stood_prefix(namespace);
                return Found::Missing(part_name(&prefix, key.tree_version, segment, at));
            };
            passed(segment, at, &part.wire);
            match &part.part {
                Part::Leaf(digests) => {
                    let i = first_at_least(digests, 32, digest);
                    let found = digests.get(i * 32..(i + 1) * 32) == Some(digest.as_slice());
                    return if found { Found::Yes } else { Found::No };
                }
                Part::Interior(children) => {
                    // The last child whose first digest isn't above it.
                    let i = first_at_least(children, CHILD, digest);
                    let exact = children.get(i * CHILD..i * CHILD + 32) == Some(digest.as_slice());
                    let Some(i) = (if exact { Some(i) } else { i.checked_sub(1) }) else {
                        return Found::No;
                    };
                    let child = &children[i * CHILD..(i + 1) * CHILD];
                    let next = child[36..].try_into().expect("32 octets of 68");
                    segment = be32(&child[32..36]);
                    drop(part);
                    at = next;
                }
                Part::Index { .. } | Part::Nothing => return Found::No,
            }
        }
        Found::No
    }

    /// The packets of the list `root` names that are not held, as far as the
    /// held ones tell. Fetch them and ask again until it is empty: the whole
    /// list is then held.
    pub fn missing(&self, namespace: &Name, root: &Name) -> Vec<Name> {
        let index = match self.index(namespace, root) {
            Ok(index) => index,
            Err(name) => return vec![name],
        };
        let mut missing = Vec::new();
        self.walk(namespace, &index, |name, held| {
            if !held {
                missing.push(name);
            }
        });
        missing
    }

    /// Every packet of the trees of `index` once, and whether it is held, as
    /// far as the held ones lead.
    fn walk(&self, namespace: &Name, index: &Index, mut each: impl FnMut(Name, bool)) {
        let prefix = stood_prefix(namespace);
        // One who names the same child again and again names it once.
        let mut seen: HashSet<[u8; 32]> = HashSet::new();
        for key in index.values().flatten() {
            let mut queue = vec![(key.root_segment, key.root, 1)];
            while let Some((segment, digest, depth)) = queue.pop() {
                if !seen.insert(digest) {
                    continue;
                }
                let part = self.parts.held.get(&digest);
                let name = part_name(&prefix, key.tree_version, segment, digest);
                each(name, part.is_some());
                if let Some(Part::Interior(children)) = part.as_deref().map(|held| &held.part)
                    && depth < MAX_DEPTH
                {
                    for c in children.chunks_exact(CHILD) {
                        let digest = c[36..].try_into().expect("32 octets of 68");
                        queue.push((be32(&c[32..36]), digest, depth + 1));
                    }
                }
            }
        }
    }

    /// Whether packets are listed by `ctx`, the context of the person whose
    /// keys signed them, and what a reader who keeps that context for itself
    /// needs to see it. From what is held here; what isn't is named, and
    /// fetched only once the caller says so ([`fetch_for`](Self::fetch_for)).
    /// The names the packets have, and whose they are, are the asker's to
    /// look at ([`is_app_name`]), and so are their signatures. Many answers
    /// name the same packets: send each once.
    pub fn shown(&self, ctx: &SignedTrustContext, asked: &[AskedDigest]) -> Shown {
        let ended = |asked: &AskedDigest| {
            let cut = ctx.revocation_cut(&asked.key);
            ctx.is_revoked(&asked.key)
                && cut.and_then(|cut| cut.key_digest()) == Some(&asked.public_key)
        };
        let not_here = |missing: Name| {
            let answer = |asked: &AskedDigest| match ended(asked) {
                true => ShownDigest::Missing(missing.clone()),
                false => ShownDigest::NotListed(Vec::new()),
            };
            Shown {
                index: Vec::new(),
                answers: asked.iter().map(answer).collect(),
            }
        };
        let Some(root) = ctx.stood_before().filter(|_| asked.iter().any(ended)) else {
            return Shown {
                index: Vec::new(),
                answers: vec![ShownDigest::NotListed(Vec::new()); asked.len()],
            };
        };
        let ns = ctx.namespace();
        let index = match self.held_index(ns, root) {
            Ok(index) => index,
            Err((missing, _)) => return not_here(missing),
        };
        // One read whole may have been forgotten since, packet by packet.
        let mut packets = Vec::new();
        for (name, digest) in self.index_packets(root) {
            match self.parts.held.get(&digest) {
                Some(held) => packets.push(ListPacket {
                    name,
                    wire: held.wire.clone(),
                }),
                None => return not_here(name),
            }
        }
        let prefix = stood_prefix(ns);
        let answer = |asked: &AskedDigest| {
            let entry = (index.get(&asked.key).into_iter().flatten())
                .find(|k| public_key_digest(&k.public_key) == asked.public_key);
            let Some(listed) = entry.filter(|_| ended(asked)) else {
                return ShownDigest::NotListed(Vec::new());
            };
            let mut parts = Vec::with_capacity(MAX_DEPTH);
            let passed = |segment, at, wire: &Bytes| {
                parts.push(ListPacket {
                    name: part_name(&prefix, listed.tree_version, segment, at),
                    wire: wire.clone(),
                });
            };
            match self.descend(ns, listed, &asked.digest, passed) {
                Found::Yes => ShownDigest::Listed(parts),
                Found::No => ShownDigest::NotListed(parts),
                Found::Missing(name) => ShownDigest::Missing(name),
            }
        };
        Shown {
            index: packets,
            answers: asked.iter().map(answer).collect(),
        }
    }

    /// Let the packet that [`shown`](Self::shown) named missing for `asked`
    /// be fetched, as one of the 120 a minute of that key. Nobody has checked
    /// a signature for it, so an asker with digests made up could use those
    /// up: bound what each may have fetched, and never fetch for a website.
    pub fn fetch_for(&self, asked: &AskedDigest, missing: &Name) {
        if let Some(digest) = part_digest(missing) {
            self.want(missing.clone(), digest, Some(asked.public_key));
        }
    }

    /// The index packets of the list `root` names, as far as the held ones
    /// lead: the last may not be held.
    fn index_packets(&self, root: &Name) -> Vec<(Name, [u8; 32])> {
        let prefix = root.components()[..root.len().saturating_sub(2)].iter();
        let prefix = Name::from_components(prefix.cloned());
        let mut packets = Vec::new();
        let mut at = part_digest(root).map(|digest| (root.clone(), digest));
        while let Some((name, digest)) = at.take() {
            packets.push((name, digest));
            if packets.len() < MAX_INDEX_PACKETS
                && let Some(held) = self.parts.held.get(&digest)
                && let Part::Index {
                    more: Some((segment, digest)),
                    ..
                } = &held.part
            {
                let name = prefix.clone().append_segment((*segment).into());
                at = Some((name.append_implicit_digest(*digest), *digest));
            }
        }
        packets
    }

    /// The keys of the list `root` names; `None` while its index isn't held.
    pub fn keys(&self, namespace: &Name, root: &Name) -> Option<Vec<StoodKey>> {
        let index = self.index(namespace, root).ok()?;
        let mut keys: Vec<StoodKey> = index.values().flatten().cloned().collect();
        keys.sort_by(|a, b| a.order().cmp(&b.order()));
        Some(keys)
    }
}

/// The first of `entries` (`each` octets, ascending by their first 32) whose
/// digest isn't below `digest`.
fn first_at_least(entries: &[u8], each: usize, digest: &[u8; 32]) -> usize {
    let (mut low, mut high) = (0, entries.len() / each);
    while low < high {
        let mid = (low + high) / 2;
        if entries[mid * each..mid * each + 32] < digest[..] {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    low
}

/// A packet asked about ([`StoodLists::shown`]).
#[derive(Clone, Debug)]
pub struct AskedDigest {
    /// The key that signed it.
    pub key: Name,
    /// SHA-256 of the public key its signature was checked with
    /// ([`public_key_digest`]).
    pub public_key: [u8; 32],
    /// Its implicit digest.
    pub digest: [u8; 32],
}

/// A list packet, by its full name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListPacket {
    pub name: Name,
    pub wire: Bytes,
}

/// What shows that packets are listed ([`StoodLists::shown`]).
#[derive(Clone, Debug)]
pub struct Shown {
    /// The whole index; empty when no packet can be listed or it isn't here.
    pub index: Vec<ListPacket>,
    /// One for each asked, in their order.
    pub answers: Vec<ShownDigest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShownDigest {
    /// With its tree's packets from the root down to the leaf: several asked
    /// share the upper ones.
    Listed(Vec<ListPacket>),
    /// With its tree's packets from the root down to where it would stand, so
    /// that a reader can tell it from a part that is missing. None: the index
    /// shows it, or the context doesn't revoke the key with a cut naming that
    /// public key.
    NotListed(Vec<ListPacket>),
    /// That can't be told before this packet is here.
    Missing(Name),
}

/// What a context's list says of a packet.
pub(crate) enum Stood {
    /// Not that it counts.
    No,
    /// That is not known before this packet of the list is held.
    Missing(Name),
    /// It counts, by this key.
    By(StoodKey),
}

/// Whether `data` counts by the list of `ctx`, which governs its name: the
/// key it names is revoked with a cut naming its public key, the name is an
/// app's and the schema lets that key sign it, the list has the key, the
/// signature holds under the public key **of the list**, and then, last, the
/// digest is in its tree. No certificate, issuer or clock is asked.
pub(crate) fn ask(ctx: &SignedTrustContext, lists: &StoodLists, data: &Data) -> Stood {
    let Some(root) = ctx.stood_before() else {
        return Stood::No;
    };
    let Some(sig) = data.sig_info() else {
        return Stood::No;
    };
    let Some(KeyLocator::Name(locator)) = &sig.key_locator else {
        return Stood::No;
    };
    let key = key_name_of(locator);
    let Some(ended) = (ctx.revocation_cut(&key))
        .filter(|_| ctx.is_revoked(&key))
        .and_then(|cut| cut.key_digest())
    else {
        return Stood::No;
    };
    let certificate = (data.meta_info())
        .is_some_and(|m| m.content_type == ndn_packet::meta_info::ContentType::Key);
    if certificate
        || !name_allowed(ctx, &data.name)
        || !ctx.authorizes_hop(&data.name, locator, None)
    {
        return Stood::No;
    }
    let index = match lists.index(ctx.namespace(), root) {
        Ok(index) => index,
        Err(missing) => return Stood::Missing(missing),
    };
    let Some(listed) = (index.get(&key).into_iter().flatten())
        .find(|k| k.sig_type == sig.sig_type && public_key_digest(&k.public_key) == *ended)
    else {
        return Stood::No;
    };
    let verified = verify_public_key_signature(
        sig.sig_type,
        data.signed_region(),
        data.sig_value(),
        &listed.public_key,
    );
    if !matches!(verified, Ok(VerifyOutcome::Valid)) {
        return Stood::No;
    }
    match lists.find(ctx.namespace(), listed, &data.implicit_digest()) {
        Found::Yes => Stood::By(listed.clone()),
        Found::No => Stood::No,
        Found::Missing(name) => Stood::Missing(name),
    }
}

/// What a list is made of: a key and the digests that count of it.
#[derive(Clone, Debug)]
pub struct Listing {
    pub key: Name,
    pub sig_type: SignatureType,
    /// As the key's certificate carries it.
    pub public_key: Bytes,
    pub lost_at: u64,
    /// In any order.
    pub digests: Vec<[u8; 32]>,
}

/// A list made: the full name its context names it by, and its packets, the
/// index first.
#[derive(Clone, Debug)]
pub struct BuiltList {
    pub root: Name,
    pub packets: Vec<Bytes>,
}

/// What a list's trees are filled up with: digests only who knows the secret
/// can tell from those of Data. They stay the same from version to version;
/// new ones each time would show, by what goes and what stays, how many are
/// real.
pub struct Fill([u8; 32]);

impl Fill {
    pub const fn new(secret: [u8; 32]) -> Self {
        Self(secret)
    }

    /// The `i`th of the tree of the key with [`public_key_digest`] `key`.
    fn digest(&self, key: &[u8; 32], i: u32) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        hash.update(self.0);
        hash.update(key);
        hash.update(i.to_be_bytes());
        hash.finalize().into()
    }

    /// `digests`, all of the tree of the key `public_key`, without what
    /// fills it up.
    pub fn removed(&self, public_key: &[u8], mut digests: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
        let key = public_key_digest(public_key);
        let fill: HashSet<[u8; 32]> = (0..digests.len() as u32)
            .map(|i| self.digest(&key, i))
            .collect();
        digests.retain(|d| !fill.contains(d));
        digests
    }
}

/// How many digests a tree made with `n` has.
pub fn filled(n: usize) -> usize {
    leaves_for(n.div_ceil(LEAF_DIGESTS).max(1)) * LEAF_DIGESTS
}

/// How many more digests fit a key's tree made with `n` so far, when the
/// whole list may still grow by `left` ([`MAX_DIGESTS`]).
pub fn room(n: usize, left: usize) -> usize {
    let now = if n == 0 { 0 } else { filled(n) };
    let leaves = (now + left).min(filled(MAX_OF_KEY)) / LEAF_DIGESTS;
    let leaves = if leaves < 64 {
        leaves.checked_ilog2().map_or(0, |log| 1 << log)
    } else {
        leaves / 64 * 64
    };
    (leaves * LEAF_DIGESTS).min(MAX_OF_KEY).saturating_sub(n)
}

/// How many leaves are made for `n` full ones, so that the size doesn't tell
/// how much there is: 1, 2, 4 … 64, then a multiple of 64.
fn leaves_for(n: usize) -> usize {
    if n <= 64 {
        n.next_power_of_two()
    } else {
        n.next_multiple_of(64)
    }
}

/// A packet's wire and implicit digest.
fn packet(prefix: &Name, segment: u32, content: &[u8]) -> (Bytes, [u8; 32]) {
    use sha2::{Digest, Sha256};
    let wire = DataBuilder::new(prefix.clone().append_segment(segment.into()), content)
        .freshness(FRESHNESS)
        .sign_digest_sha256();
    let digest = Sha256::digest(&wire).into();
    (wire, digest)
}

fn element(typ: u64, value: &[u8]) -> Bytes {
    let mut w = TlvWriter::new();
    w.write_tlv(typ, value);
    w.finish()
}

/// The list version `version` of `namespace`'s context names: `new` keys with
/// trees made now, filled up by `fill`, and `carried` ones whose trees stand
/// as they are.
pub fn build(
    namespace: &Name,
    version: u64,
    new: Vec<Listing>,
    carried: Vec<StoodKey>,
    fill: &Fill,
) -> Result<BuiltList, StoodError> {
    let prefix = stood_prefix(namespace).append_version(version);
    // What a packet has room for beside its own fields, its lengths at most.
    let room = MAX_PACKET_SIZE
        .checked_sub(packet(&prefix, u32::MAX, &[]).0.len() + 16)
        .filter(|room| *room > 1024)
        .ok_or(StoodError::Malformed(
            "a namespace too long for a list packet",
        ))?;

    let mut keys = carried;
    let mut trees: Vec<Vec<[u8; 32]>> = Vec::with_capacity(new.len());
    let made = keys.len()..keys.len() + new.len();
    for listing in new {
        if public_type(listing.sig_type.code()).is_none() {
            return Err(StoodError::Malformed("a key that has no public key"));
        }
        let mut digests = listing.digests;
        digests.sort_unstable();
        digests.dedup();
        let per_leaf = LEAF_DIGESTS.min(room / 32);
        let full = leaves_for(digests.len().div_ceil(per_leaf).max(1)) * per_leaf;
        let key = public_key_digest(&listing.public_key);
        let more = full - digests.len();
        digests.extend((0..more as u32).map(|i| fill.digest(&key, i)));
        digests.sort_unstable();
        let count = u32::try_from(digests.len()).map_err(|_| StoodError::TooMany {
            what: "too many digests",
            most: u32::MAX as usize,
        })?;
        trees.push(digests);
        keys.push(StoodKey {
            key: listing.key,
            sig_type: listing.sig_type,
            public_key: listing.public_key,
            lost_at: listing.lost_at,
            count,
            tree_version: version,
            root_segment: 0,
            root: [0; 32],
        });
    }
    if keys.is_empty() {
        return Err(StoodError::Malformed("a list without a key"));
    }
    if keys.len() > MAX_KEYS {
        return Err(StoodError::TooMany {
            what: "more keys",
            most: MAX_KEYS,
        });
    }
    // A reader takes nothing from an index over the total: every list that
    // stands would go with it.
    if keys.iter().map(|k| u64::from(k.count)).sum::<u64>() > MAX_DIGESTS {
        return Err(StoodError::TooMany {
            what: "more digests",
            most: MAX_DIGESTS as usize,
        });
    }

    // The index's packets come first by number, and are made last: they hold
    // the trees' roots. An entry's size doesn't depend on them.
    let mut order: Vec<usize> = (0..keys.len()).collect();
    order.sort_by(|a, b| keys[*a].order().cmp(&keys[*b].order()));
    if (order.windows(2)).any(|w| keys[w[0]].order() == keys[w[1]].order()) {
        return Err(StoodError::Malformed("a key listed twice"));
    }
    let more = MORE + 8;
    let mut index: Vec<Vec<usize>> = vec![Vec::new()];
    let mut used = more;
    for i in order {
        let size = keys[i].encode().len();
        if size + more > room {
            return Err(StoodError::Malformed("a key too long for a list packet"));
        }
        if used + size > room {
            index.push(Vec::new());
            used = more;
        }
        used += size;
        index.last_mut().expect("never empty").push(i);
    }
    if index.len() > MAX_INDEX_PACKETS {
        return Err(StoodError::TooMany {
            what: "more index packets",
            most: MAX_INDEX_PACKETS,
        });
    }

    let mut segment = index.len() as u32;
    let mut parts: Vec<Bytes> = Vec::new();
    let mut put = |content: &[u8]| {
        let (wire, digest) = packet(&prefix, segment, content);
        parts.push(wire);
        segment += 1;
        (segment - 1, digest)
    };
    for (i, digests) in made.zip(trees) {
        let per_leaf = LEAF_DIGESTS.min(room / 32);
        let mut level: Vec<([u8; 32], u32, [u8; 32])> = (digests.chunks(per_leaf))
            .map(|leaf| {
                let (segment, digest) = put(&element(tlv::STOOD_LEAF, leaf.as_flattened()));
                (leaf[0], segment, digest)
            })
            .collect();
        let mut depth = 1;
        while level.len() > 1 {
            depth += 1;
            level = (level.chunks(room / CHILD))
                .map(|children| {
                    let mut value = Vec::with_capacity(children.len() * CHILD);
                    for (first, segment, digest) in children {
                        value.extend_from_slice(first);
                        value.extend_from_slice(&segment.to_be_bytes());
                        value.extend_from_slice(digest);
                    }
                    let (segment, digest) = put(&element(tlv::STOOD_CHILDREN, &value));
                    (children[0].0, segment, digest)
                })
                .collect();
        }
        if depth > MAX_DEPTH {
            return Err(StoodError::TooMany {
                what: "a tree of more levels",
                most: MAX_DEPTH,
            });
        }
        (_, keys[i].root_segment, keys[i].root) = level[0];
    }

    let mut packets: Vec<Bytes> = Vec::with_capacity(index.len() + parts.len());
    let mut next: Option<(u32, [u8; 32])> = None;
    for (segment, entries) in index.iter().enumerate().rev() {
        let mut content = Vec::with_capacity(MAX_PACKET_SIZE);
        for i in entries {
            content.extend_from_slice(&keys[*i].encode());
        }
        if let Some((segment, digest)) = next {
            let mut value = segment.to_be_bytes().to_vec();
            value.extend_from_slice(&digest);
            content.extend_from_slice(&element(tlv::STOOD_CHILDREN, &value));
        }
        let (wire, digest) = packet(&prefix, segment as u32, &content);
        packets.push(wire);
        next = Some((segment as u32, digest));
    }
    packets.reverse();
    packets.extend(parts);
    let (segment, digest) = next.expect("an index has a packet");
    Ok(BuiltList {
        root: prefix
            .append_segment(segment.into())
            .append_implicit_digest(digest),
        packets,
    })
}
