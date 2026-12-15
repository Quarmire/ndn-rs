//! Values over 1,024 octets, in pieces (`docs/specs/object.md`, Pieces). Copied from heap's
//! `pieces.rs` and `wire/pieces.rs`; only the names changed.
//!
//! A payload (ciphertext, when sealed) is cut into chunks of [`CHUNK`] octets, listed by a
//! manifest tree of fan-out [`FANOUT`] whose root's implicit digest the envelope carries. Every
//! piece is a DigestSha256 Data its parent lists by implicit digest, so a piece verifies by its
//! digest alone, from whichever holder it came. Pieces are named under the object prefix `P`
//! and the payload's SHA-256, never under the `VersionDigest`: chunk
//! `<P>/32=piece/<sha>/seg=<i>`, node `<P>/32=piece/<sha>/32=manifest/seg=<k>`.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use ndn_packet::encode::DataBuilder;
use ndn_packet::{Data, Name, NameComponent};

use crate::wire::{Blob, VALUE_MAX, kw, sha256};

/// The payload octets one chunk carries (the last may carry fewer).
pub const CHUNK: usize = 4096;
/// The digests one manifest node lists.
pub const FANOUT: usize = 128;

const PIECE: &[u8] = b"piece";
const MANIFEST: &[u8] = b"manifest";

/// A piece: a node of the manifest tree (heap order from the root, 0) or a chunk. Nodes sort
/// before chunks: each unlocks more pieces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PieceKind {
    Manifest(u64),
    Chunk(u64),
}

/// `<P>/32=piece/<payload sha256>`: the prefix of every piece of one payload of one object.
pub fn pieces_base(object_prefix: &Name, payload: &[u8; 32]) -> Name {
    object_prefix
        .clone()
        .append_component(kw(PIECE))
        .append_component(NameComponent::generic(Bytes::copy_from_slice(payload)))
}

/// The name of piece `kind` under `base` ([`pieces_base`]).
pub fn piece_name(base: &Name, kind: PieceKind) -> Name {
    match kind {
        PieceKind::Chunk(i) => base.clone().append_segment(i),
        PieceKind::Manifest(k) => base
            .clone()
            .append_component(kw(MANIFEST))
            .append_segment(k),
    }
}

/// The shape of one payload's manifest tree (heap `wire/pieces.rs`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Shape {
    pub size: u64,
    pub chunks: u64,
    /// Manifest levels (the root is level 1).
    pub depth: u32,
}

impl Shape {
    pub(crate) fn of(size: u64) -> Shape {
        let chunks = size.div_ceil(CHUNK as u64).max(1);
        let mut depth = 1;
        let mut reach = FANOUT as u64;
        while reach < chunks {
            reach = reach.saturating_mul(FANOUT as u64);
            depth += 1;
        }
        Shape {
            size,
            chunks,
            depth,
        }
    }

    /// Nodes at `level` (1 = root).
    fn width(&self, level: u32) -> u64 {
        let span = (FANOUT as u64).saturating_pow(self.depth - level + 1);
        self.chunks.div_ceil(span)
    }

    /// Heap number of the first node of `level`.
    fn offset(level: u32) -> u64 {
        let f = FANOUT as u64;
        (0..level - 1).fold(0, |acc, _| acc * f + 1)
    }

    /// Every piece: the chunks in order, then the manifest nodes in heap order.
    pub(crate) fn kinds(self) -> impl Iterator<Item = PieceKind> {
        (0..self.chunks)
            .map(PieceKind::Chunk)
            .chain((1..=self.depth).flat_map(move |l| {
                let off = Self::offset(l);
                (0..self.width(l)).map(move |j| PieceKind::Manifest(off + j))
            }))
    }

    fn locate(&self, k: u64) -> Option<(u32, u64)> {
        (1..=self.depth).find_map(|l| {
            let off = Self::offset(l);
            (k >= off && k < off + self.width(l)).then_some((l, k - off))
        })
    }

    /// What node `k` lists, in order.
    fn children(&self, k: u64) -> Option<Vec<PieceKind>> {
        let (level, j) = self.locate(k)?;
        let f = FANOUT as u64;
        if level == self.depth {
            let lo = j * f;
            let hi = ((j + 1) * f).min(self.chunks);
            return Some((lo..hi).map(PieceKind::Chunk).collect());
        }
        let below = self.width(level + 1);
        let off = Self::offset(level + 1);
        let lo = j * f;
        let hi = ((j + 1) * f).min(below);
        Some((lo..hi).map(|i| PieceKind::Manifest(off + i)).collect())
    }

    fn chunk_len(&self, i: u64) -> usize {
        let start = i * CHUNK as u64;
        (self.size.saturating_sub(start)).min(CHUNK as u64) as usize
    }
}

/// Why a payload or a piece was refused, or is not whole yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PieceError {
    /// The piece (name, digest) is not held.
    Incomplete { missing: Name, digest: [u8; 32] },
    /// A copy that is not the piece its parent lists (altered, or another's).
    Wrong { name: Name, digest: [u8; 32] },
    /// The listed piece is not a well-formed piece of this payload: its writer signed an
    /// envelope that contradicts itself.
    Shape { name: Name, why: String },
}

/// One piece.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Piece {
    pub wire: Bytes,
}

/// The pieces of one payload: chunks in order, then the manifest nodes bottom-up (the root
/// last), and the root's digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pieces {
    pub packets: Vec<Piece>,
    pub blob: Blob,
}

fn packet(name: Name, content: &[u8]) -> (Piece, [u8; 32]) {
    let wire = DataBuilder::new(name, content).sign_digest_sha256();
    let digest = sha256(&wire);
    (Piece { wire }, digest)
}

/// A manifest node's Content: its children's digests, concatenated.
fn encode_manifest(digests: &[[u8; 32]]) -> Vec<u8> {
    digests.concat()
}

/// Cut `payload` (at most 64 MiB, checked by the caller) into the pieces of the object whose
/// prefix is `object_prefix`.
pub(crate) fn split(object_prefix: &Name, payload: &[u8]) -> Pieces {
    let size = payload.len() as u64;
    let payload_sha = sha256(payload);
    let base = pieces_base(object_prefix, &payload_sha);
    let shape = Shape::of(size);
    let cuts = payload
        .chunks(CHUNK)
        .chain(payload.is_empty().then_some(payload));
    let mut packets = Vec::new();
    let mut below = Vec::new();
    for (i, c) in cuts.enumerate() {
        let (p, d) = packet(piece_name(&base, PieceKind::Chunk(i as u64)), c);
        packets.push(p);
        below.push(d);
    }
    for level in (1..=shape.depth).rev() {
        let offset = Shape::offset(level);
        let mut here = Vec::with_capacity(shape.width(level) as usize);
        for (j, group) in below.chunks(FANOUT).enumerate() {
            let k = offset + j as u64;
            let (p, d) = packet(
                piece_name(&base, PieceKind::Manifest(k)),
                &encode_manifest(group),
            );
            here.push(d);
            packets.push(p);
        }
        below = here;
    }
    Pieces {
        packets,
        blob: Blob {
            size,
            payload: payload_sha,
            root: below[0],
        },
    }
}

/// Decode `wire` as piece `kind`, checked to be the one `expected` names.
fn decode(
    base: &Name,
    kind: PieceKind,
    wire: &Bytes,
    expected: &[u8; 32],
) -> Result<Data, PieceError> {
    let name = piece_name(base, kind);
    if sha256(wire) != *expected {
        return Err(PieceError::Wrong {
            name,
            digest: *expected,
        });
    }
    let data = Data::decode(wire.clone()).map_err(|_| PieceError::Shape {
        name: name.clone(),
        why: "it is not a Data packet".into(),
    })?;
    if *data.name != name {
        return Err(PieceError::Shape {
            name,
            why: "the listed packet carries another name".into(),
        });
    }
    Ok(data)
}

fn shape_err(name: Name, why: String) -> PieceError {
    PieceError::Shape { name, why }
}

/// The digests node `k` lists, checked against `expected` and the shape.
fn open_node(
    base: &Name,
    shape: &Shape,
    k: u64,
    wire: &Bytes,
    expected: &[u8; 32],
) -> Result<Vec<[u8; 32]>, PieceError> {
    let kind = PieceKind::Manifest(k);
    let data = decode(base, kind, wire, expected)?;
    let name = piece_name(base, kind);
    let content = data.content().cloned().unwrap_or_default();
    let Some(children) = shape.children(k) else {
        return Err(shape_err(
            name,
            format!("a payload of {} octets has no such node", shape.size),
        ));
    };
    if content.len() != children.len() * 32 {
        return Err(shape_err(
            name,
            format!(
                "it lists {} octets of digests where a payload of {} octets has {} digests",
                content.len(),
                shape.size,
                children.len()
            ),
        ));
    }
    Ok(content
        .chunks_exact(32)
        .map(|c| {
            let mut d = [0u8; 32];
            d.copy_from_slice(c);
            d
        })
        .collect())
}

/// The octets chunk `i` carries, checked against `expected` and the shape.
fn open_chunk(
    base: &Name,
    shape: &Shape,
    i: u64,
    wire: &Bytes,
    expected: &[u8; 32],
) -> Result<Bytes, PieceError> {
    let kind = PieceKind::Chunk(i);
    let data = decode(base, kind, wire, expected)?;
    let content = data.content().cloned().unwrap_or_default();
    if i >= shape.chunks || content.len() != shape.chunk_len(i) {
        return Err(shape_err(
            piece_name(base, kind),
            format!(
                "it carries {} octets where chunk {i} of a payload of {} octets carries {}",
                content.len(),
                shape.size,
                shape.chunk_len(i)
            ),
        ));
    }
    Ok(content)
}

/// Plans the fetch of the pieces of one payload, each proven against the digest its parent
/// lists. It keeps no piece (heap `pieces.rs`).
pub(crate) struct Assembler {
    base: Name,
    shape: Shape,
    wanted: BTreeMap<PieceKind, [u8; 32]>,
    proven: BTreeSet<PieceKind>,
}

impl Assembler {
    pub(crate) fn new(object_prefix: &Name, blob: &Blob) -> Assembler {
        Assembler {
            base: pieces_base(object_prefix, &blob.payload),
            shape: Shape::of(blob.size),
            wanted: BTreeMap::from([(PieceKind::Manifest(0), blob.root)]),
            proven: BTreeSet::new(),
        }
    }

    /// At most `window` pieces to ask for now, each with its name and the digest its parent
    /// lists: nodes first, then chunks.
    pub(crate) fn next_wanted(&self, window: usize) -> Vec<(PieceKind, Name, [u8; 32])> {
        self.wanted
            .iter()
            .take(window)
            .map(|(&k, &d)| (k, piece_name(&self.base, k), d))
            .collect()
    }

    /// Offer the packet for `kind`. `Ok(true)` when proven (the caller keeps it); `Ok(false)`
    /// when it is not wanted now. A copy that is not the listed piece is `Wrong` and changes
    /// nothing.
    pub(crate) fn offer(&mut self, kind: PieceKind, wire: &Bytes) -> Result<bool, PieceError> {
        if self.proven.contains(&kind) {
            return Ok(false);
        }
        let Some(expected) = self.wanted.get(&kind).copied() else {
            return Ok(false);
        };
        match kind {
            PieceKind::Manifest(k) => {
                let digests = open_node(&self.base, &self.shape, k, wire, &expected)?;
                let kids = self.shape.children(k).into_iter().flatten();
                self.wanted.extend(kids.zip(digests));
            }
            PieceKind::Chunk(i) => {
                open_chunk(&self.base, &self.shape, i, wire, &expected)?;
            }
        }
        self.wanted.remove(&kind);
        self.proven.insert(kind);
        Ok(true)
    }
}

/// The payload from its pieces as `get` finds them by (name, digest), every node and chunk
/// checked against the digest its parent lists and the root against `blob.root`. The chunks
/// are read only once `has` says every one is held, so a value with a piece missing costs the
/// nodes read and nothing of its size; the output is allocated once.
pub(crate) fn join(
    object_prefix: &Name,
    blob: &Blob,
    get: impl Fn(&Name, &[u8; 32]) -> Option<Bytes>,
    has: impl Fn(&Name, &[u8; 32]) -> bool,
) -> Result<Vec<u8>, PieceError> {
    let base = pieces_base(object_prefix, &blob.payload);
    let shape = Shape::of(blob.size.min(VALUE_MAX));
    let mut wanted = BTreeMap::from([(PieceKind::Manifest(0), blob.root)]);
    while let Some((&PieceKind::Manifest(k), &expected)) = wanted.iter().next() {
        wanted.remove(&PieceKind::Manifest(k));
        let name = piece_name(&base, PieceKind::Manifest(k));
        let wire = get(&name, &expected).ok_or(PieceError::Incomplete {
            missing: name,
            digest: expected,
        })?;
        let digests = open_node(&base, &shape, k, &wire, &expected)?;
        wanted.extend(shape.children(k).into_iter().flatten().zip(digests));
    }
    for (&kind, d) in &wanted {
        let name = piece_name(&base, kind);
        if !has(&name, d) {
            return Err(PieceError::Incomplete {
                missing: name,
                digest: *d,
            });
        }
    }
    let mut out = Vec::with_capacity(blob.size as usize);
    for (kind, expected) in wanted {
        let name = piece_name(&base, kind);
        let wire = get(&name, &expected).ok_or(PieceError::Incomplete {
            missing: name,
            digest: expected,
        })?;
        if let PieceKind::Chunk(i) = kind {
            out.extend_from_slice(&open_chunk(&base, &shape, i, &wire, &expected)?);
        }
    }
    Ok(out)
}
