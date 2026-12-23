# Heap: a signed, hash-chained log per writer and space

- **Status:** Normative. The data layer of `ndn-heap`: spaces, entries and
  their chains, membership as an operation fold, seals and grants, durability
  by sequence reservation, and the names and TLVs that carry them. It replaced
  the former data layer (`ndn-data`, removed from the workspace; its
  specification is kept in [history/](history/)) in the `ndn-heap` crate. The two
  formats were incompatible (TLV block 0x0600–0x063F, store prefix
  `/localhost/ndn-heap/`); no `ndn-data` space or store is migrated.
- **Scope:** the data model every file, database and exchange of a group of
  people shares: a **space** with its members, the **entries** its writers sign,
  the **chain** that binds each writer's entries, the **seal** that keeps a
  space's content to its readers, and the **durability** that keeps a restart
  from making an honest device contradict itself. The Rust contract and its
  reference implementation are the `ndn-heap` crate
  (`crates/app/ndn-heap`: `Node`, `Heap`); conformance cases are
  `ndn-data-conformance` in ndn-sim (§13). A process that does not hold the
  node uses the same `Heap` through an **attach link** to the process that
  does; the records and the rules of that link are §16.
- **Out of scope:** views and lenses above the layer; trust-context encoding
  ([trust-context.md](trust-context.md)); link admission
  ([ndn-link.md](ndn-link.md)); State Vector Sync itself (ndn-svs v2, as
  `ndn-sync` implements it); invitations (`ndn-invite`); the setup, frames and
  carriers of live data ([channel.md](channel.md)); the program that owns an
  attach link (its sockets, rings and memfds, the connection, the person's
  grants and the person's verbs: ndn-agent).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174)
when, and only when, they appear in all capitals, as shown here.

## 1. Model and invariants

### 1.1 Principle: end to end

The ends are the signing key and the reader. Caching, combining requests,
relaying and holding are performance or protection only. Whether an entry is
genuine, newest, readable or still valid MUST be decided by the reader, from
the entry, its name, the trust context and the chain. A reader's correctness
MUST NOT depend on any forwarder, cache, repository, relay or sync notice.

### 1.2 The model

- A **namespace** `O` is the name of a trust context
  ([trust-context.md](trust-context.md)): one or more components (`/alice`,
  `/home/bob`), none of them a KeywordNameComponent (TLV-TYPE 0x20), a digest
  component or a SequenceNumNameComponent. A **person** is a namespace. Members
  of a space are persons, **matched exactly**: there are no writer prefixes and
  no hierarchical admission (`/home` does not admit `/home/bob`). A person's
  **self-certifying namespace** `/user/<h>` (`<h>` a component of type `0xA1`,
  trust-context.md §4.5) is a namespace like any other here.
- A **device** `D` is the identity of one key; the key is named
  `<D>/KEY/<key-id>` (NDN key naming). `D` has one or more components, none a
  KeywordNameComponent or a digest component. The **person of a device** (of a
  key) is the namespace of the trust context that validates its key (§9). A
  device is never a person.
- A **space** `S` is the one unit of sharing, membership, sealing, sync and
  follow. Its name is `<O>/32=data/<c1>[/<c2>…]` (§2); its **owner** is `O`,
  the components before `32=data`. An **owner device** is a device whose name
  lies under `O`, whose key the trust context of `O` itself validates, and whose
  role is `admin` or `member` where `O` declares the role layout (§2.1, §3.8
  step 6). A space has **writers** and **readers** (persons); the owner is an
  implicit writer (through its owner devices) and, unless the space is public,
  an implicit reader.
  A space is **public** when its creation says `ANYONE` (§5), and **sealed**
  otherwise.
- An **entry** is one Data packet named `<D>/32=log/<S>/seq=<n>` and signed by
  a key of `D` (§3). The entries of one device in one space are its **log**,
  numbered by `seq` from 1. Each entry carries the signed-region digest of the
  one before it (`PREV`, §3.6), so a log is a **hash chain**; the entry named by
  the highest seq a node holds of a device is that device's **tip** there. A
  device's **own head** is the highest seq of its own log.
- An entry is **plain** (`Put`: one path and its value), **sealed** (a `Put`
  whose path and value are ciphertext), or **structural**: `Members` (the
  space's creation, additions and removals) or `Epoch` (a new sealing epoch).
  Structural entries are signed by owner devices only and are published only
  once durable (§4).
- A **register** keeps, per path, the newest value (§10). Nothing else is
  merged: no rule is named, no host decides.
- A **node** holds any number of spaces on one store, over one transport, as
  one device (the host object `Node`, §10). Its in-memory state of one space is
  `Heap`.

### 1.3 Invariants

Every implementation MUST hold all of these.

1. **Checkable anywhere.** Any entry verifies from its bytes, its name, the
   trust context and the chain: never from a server, never because of a clock
   (§1.4), never because a notice said so.
2. **One name, one content.** One entry name `<D>/32=log/<S>/seq=<n>` has one
   signed content. Two packets under one name whose **signed regions** differ
   are proof of misbehaviour attributable to that key (equivocation); a node
   MUST keep both and MUST tell its host (`Alert::Equivocation`), for entries of
   every kind including `Members` and `Epoch`. Two packets whose signed regions
   are equal are one object (§1.5).
3. **Monotonic.** A device's seq never goes back and never repeats, a power
   loss, a crash and a restart included: a device MUST NOT sign at a seq above
   its durable reservation and MUST resume above everything it may have
   published (§4). A node never takes a lower head than it holds, and an own
   head after a restart is read from the own device's `ledger/` record, which
   lists every stored own entry (§4.1, §4.3).
4. **Completeness is relative.** "I have everything" always means "everything
   on the chain up to this tip".
5. **Stale, never wrong.** Failures degrade to older verified data, and the
   reader is told it is older; an unreachable network is not an error of a
   read.
6. **Authority is in the data.** Writing follows the members entries and the
   trust context; reading follows the seal; a removal ends writing from a tip
   on (§3.8, §5).
7. **Retention is forever.** No node drops an entry, its marker or any record of
   §4.3 but those named here. A node MAY drop the **pieces** of a value that is
   not the value of any head it holds (§8.8). It then serves none of them,
   never says it holds them, and asks for them again only when the value is a
   head again or a caller asks for it.
8. **Nothing is lost by not understanding it.** An entry carrying fields a
   node does not know is stored and served exactly as received (a packet is
   never re-encoded), and a writer MUST keep every field it does not know when
   it writes about it (§3.4).
9. **Forward-only, said plainly.** Removal, revocation and deletion stop future
   reads and writes; an implementation MUST NOT claim to recall copies already
   made or keys already granted.
10. **The chain.** An entry of a removed person counts only if the tip the
    removal names reaches it by following `PREV`; entries off that chain, or
    above its tip, never count, in any arrival order. A device's chain is also
    what lets a reader skip a hole the device declared (§3.6) and no other.

### 1.4 No clock decides

No validity decision accepts anything because of a wall clock, nor compares a
certificate's validity period with one, with one exception that can only
refuse: a key of a role the trust context lists in DataRequiresCut (every role,
by default) whose certificate lapsed is refused until its revocation cut is held
(§9). Such a refusal (`Lapsed`) is not recorded as a verdict on the entry: the
entry is judged again whenever it is fetched again. Time stamps in this layer
(`at` of a `verified/` record, §4.3) are for display and for bounding a
revocation cut a node makes; no reader reads them to decide.

### 1.5 Digests are signed-region digests

The **signed-region digest** of a Data packet is SHA-256 over its signed region:
the bytes the signature covers, from the Name through the SignatureInfo,
excluding the SignatureValue. It is the only digest this layer uses for
ordering, tie-breaks, parent and chain links (`PREV`), `ENTRY_REF` digests, cut
tips, equivocation comparison, markers, and the choice between duplicate
membership facts (§5). The **implicit digest** (SHA-256 over the whole wire
encoding) addresses exact bytes and is used only for DigestSha256 packets:
pieces and manifest nodes (§8).

A packet that does not decode as Data has no signed region and never verifies;
its digest is its implicit digest, which no verified packet shares by accident.

*Threat note (malleable signatures).* An ECDSA signature is malleable: `(r, s)`
and `(r, n − s)` both verify, and a signer that randomises signs the same
content to another value each time. A relay's high-S copy, or a re-signed copy,
has the same signed region and therefore the same digest: it is the same object
and changes nothing (no equivocation, no new chain link, no different tip).
Comparing whole packets would let any relay frame an honest key.

### 1.6 Where each property of the design is held

| # | Property | Where |
|---|---|---|
| 1 | A removed writer cannot sign a new entry at a gap seq below a limit: the chain of the removal's tip decides, not a seq limit | §1.3 (10), §3.8 |
| 2 | A removed writer cannot sign other bytes at a kept seq: the tip's digest binds every entry below it | §3.8 |
| 3 | Concurrent membership edits converge; removal wins | §5 |
| 4 | A late removal or revocation withdraws what was applied | §3.8, §9, §10 |
| 5 | A writer never seals in an epoch whose audience still holds a removed reader | §5, §6 |
| 6 | An epoch key is delivered only to whom the records admit, and checked against the owner-signed key check | §6 |
| 7 | An unsealed entry in a sealed space is refused | §3.8, §6 |
| 8 | Equivocation compares signed regions | §1.5, §3.7 |
| 9 | The highest head survives restart; a replayed lower one changes nothing | §4 |
| 10 | No decision accepts anything because of a clock | §1.4 |
| 11 | A sync notice is bounded and decides nothing | §7 |
| 12 | A miss decides nothing: ask again while owed | §7 |
| 13 | A space replicates exactly its members' logs | §3.8, §7 |
| 14 | A big payload verifies piece by piece and a sealed one shows only its size | §8 |
| 15 | Errors say why and what to do; `put` never waits on the network | §4.7, §10 |

### 1.7 Non-goals

- **No partial replication inside a space.** Whole spaces replicate; large
  payloads fetch lazily by their pieces (§8). Narrowing access is a second
  space.
- **No per-path access control, no writer prefixes, no groups.** Members are
  persons matched exactly (§1.2).
- **No merge engine and no host rule.** The register keeps the newest value per
  path (§10); a value a host merges is a value a host writes.
- **No time ordering.** No last-writer-wins by date, no expiry, no
  retention classes, no streams.
- **No compaction of entries.** Every entry is kept forever (invariant 7); only
  the pieces of a superseded value may be forgotten (§8.8). The cost is the
  size of the history; it is accepted (§4.10).
- **No custody, no answers.** No node holds data for another against its will;
  no request/response exchange is part of the layer.
- **No confidentiality of the log's shape.** A relay sees names, kinds,
  writers, seqs, chain links, the digests an entry supersedes, sizes and epoch
  ids; sealing hides paths and values only (§6.7).
- **No recall.** Invariant 9.
- **No migration.** An `ndn-data` space is not read.

## 2. Names

`D` is a device name, `O` a namespace, `S` a space, `E` an entry's name, `G`
and `H` device names. `32=` is a KeywordNameComponent (TLV-TYPE 0x20, `32`),
`seq=` a SequenceNumNameComponent (0x3A, 58), `seg=` a SegmentNameComponent
(0x32, 50), all from the NDN naming conventions; a sequence number or segment
number is a NonNegativeInteger below 2⁶⁴. Every other component here is a
GenericNameComponent (0x08).

### 2.1 Name classes

| Class | Form |
|---|---|
| namespace `O` | one or more components; none a keyword, a digest (ImplicitSha256Digest, ParametersSha256Digest) or `seq=` |
| device `D` | one or more components; none a keyword or a digest |
| key name | `<D>/KEY/<key-id>`: the last two components are the GenericNameComponent `KEY` and the key id; what precedes them (one or more components) is the device |
| space `S` | `<O>/32=data/<c1>[/<c2>…]`: `O` a namespace, then the one keyword `data`, then 1 to 4 GenericNameComponents |
| path | a name **relative to the space**: 1 to 8 GenericNameComponents, at most 200 octets in all (§3.3) |

The **owner rule.** A key `<D>/KEY/<id>` is a key of an owner device of space
`S = <O>/32=data/…` only if the components of `O` are a prefix of those of `D`,
the trust context that validates the key is `O`'s own (§9), **and** its role is
`admin` or `member` where `O` declares the role layout. The first half
depends on the two names alone, so every node judges it alike in any order; the
second is the **person** of the key (the namespace of the held context that
governs the device's name, §9.1), which must be `O` itself; the third is the
key's **role** (the component after `O` in the device name), judged by the
governing context and carried with the verdict (`Verified::owner_capable`).
Admission checks all three for a `Members` or `Epoch` entry (§3.8 step 6). A
device under a longer held namespace
is that namespace's device: with `/home` and `/home/bob` held,
`/home/bob/member/laptop` is a device of `/home/bob`, not of `/home`, although
`/home` is a prefix of its name, and so it carries no `Members` or `Epoch` entry
of a space of `/home`. **The role layout** is declared by a marker the root
signs into the context: its schema is *authoritative* (the generated namespace
schema of every `ndn-cert` namespace). Where it is declared, a `guest`, a `node`,
any other role and a device with no role are not owner devices **and hold no epoch
key and no standing for channels in any person's name, a reader's included**
(§6.5 condition 2, §11.1; the entries of a person's guest device are judged by
the members entries alone, so guest *writes* stay as the record admits them);
where it is not
(a flat namespace), every device of `O` is. The `DataRequiresCut` list is not
the marker: an owner can narrow it to nothing without declaring a flat layout.

### 2.2 Packets

Every packet a device signs MUST be named under that device, so any
forwarder's hierarchical schema admits it and Interests for it route to the
device.

| Packet | Name | Content | Signature |
|---|---|---|---|
| entry | `<D>/32=log/<S>/seq=<n>`, `n ≥ 1` | one `ENTRY` TLV (§3) | a key of device `D` |
| chunk of the payload of entry `E` | `<E>/32=piece/seg=<i>` | the chunk's octets (§8) | DigestSha256 |
| manifest node `k` of entry `E` | `<E>/32=piece/32=manifest/seg=<k>` | `DIGEST`* (§8) | DigestSha256 |
| seal key of device `D` | `<D>/32=seal/<public key>`, the last component 32 octets; also asked by the **keyless** name `<D>/32=seal` (an Interest with CanBePrefix), which `D` answers with the same signed packet | one `SEAL_KEY` TLV (§6.2) | a key of device `D` |
| grant | `<G>/32=grant/<GrantAsk TLV>`, the last component one GenericNameComponent holding the `GRANT_ASK` TLV, which carries the asker's seal key packet and the certificates of its signer chain | one `GRANT` TLV (§6.5) | a key of the granter `G` |
| held copy | `<H>/32=held/<Name TLV of the original>`, the last component one GenericNameComponent | the complete wire of the original packet | DigestSha256 |
| channel ask and session (never stored; [channel.md](channel.md)) | `<D>/32=chan/<ParametersSha256Digest>`, exactly one component after the keyword, a ParametersSha256DigestComponent of 32 octets | the ask's ApplicationParameters (a `CHAN_ASK`) go in the Interest; the Data's Content is a `CHAN_SESSION` or a `CHAN_REFUSAL` | the Interest by a key of the asker's device, the Data by a key of device `D` |
| query and its answer (never stored; [query.md](query.md)) | `<D>/32=query/<ParametersSha256Digest>`, exactly one component after the keyword, a ParametersSha256DigestComponent of 32 octets | the query's ApplicationParameters (a `QUERY_ASK`) go in the Interest; the Data's Content is a `QUERY_ANSWER`, `FreshnessPeriod` 0, `CachePolicy` `NoCache` | the Interest by a key of the asker's device, the Data by a key of device `D` |
| sync group | `<O>/32=sync/<c1>[/<c2>…]` | State Vector Sync Interests and Data (§7) | as `ndn-sync` |

A space is not a packet: it exists as the entries under its name. Entries are
named after the **writer's** device, not the space, because a writer of another
namespace can only sign under its own
(`/bob/laptop/32=log/alice/32=data/docs/seq=3`). A **held copy** is how a node
serves the packet of another device that it holds and has verified (§7): the
Content is the original packet exactly as held, the outer DigestSha256 only
makes it a valid Data, and a receiver MUST verify the **inner** packet as if it
had been fetched from its own name, whose Name MUST equal the Name TLV the held
name carries.

Names under `/localhost/ndn-heap/` are the keys of a node's store (§4.3). They
MUST NOT be served, announced, or accepted as the name of any packet received.

### 2.3 Parse rules

Every name parses one way, and a node MUST refuse a name that does not parse.

- **Space.** The owner is the components before the first `32=data`; the rest,
  the 1 to 4 components after it. The owner MUST be a namespace; the rest MUST
  all be GenericNameComponents (no keyword, no digest, no other type). A name
  with no marker, an empty owner, an empty or longer rest, or any other
  keyword or digest component is no space.
- **Entry.** `D` is the components before the first `32=log` (so `D` has no
  keyword); the last component is `seq=<n>`; what lies between is a space name.
  `n` is 1 or more: a name with `seq=0` names no entry.
- **Piece.** The last component is `seg=<n>`; if the one before it is
  `32=manifest` the piece is manifest node `n`, otherwise chunk `n`; the next
  component is `32=piece`; what precedes is an entry name.
- **Seal key.** `D` is the components before the first `32=seal` (a device
  name); exactly one component follows, a GenericNameComponent of 32 octets:
  the X25519 public key, equal to the key the packet's Content carries.
- **Grant.** `G` is the components before the first `32=grant` (a device
  name); exactly one GenericNameComponent follows whose value is one `GRANT_ASK`
  TLV: the space as one `Name` TLV (which MUST parse as a space name), one
  `EPOCH_ID`, one `SEAL_KEY_PACKET`, the asker's **seal key packet** — the
  whole signed Data `<D>/32=seal/<public key>` (its name MUST parse as a seal key
  name, and it is at most 2,048 octets, `SEAL_KEY_PACKET_MAX`) — and **at most 4
  `ASKER_CERT`**, the certificates of the key that signed the packet and of its
  issuers, leaf first, each a whole Data of at most 4,096 octets (the held-copy
  limit) and at most 6,144 octets in all. The ask carries the packet and the
  chain themselves, not their names, so the granter learns the asker's device and
  key, and judges the packet, from the ask alone and sends no Interest (§6.5).
  An ask with no `ASKER_CERT` is valid and is judged from the certificates the
  granter holds.
  The encoding MUST be canonical: re-encoding the decoded ask MUST give the same
  octets, so one ask has one name. A name of the older form (the seal key named,
  not carried) names no grant.
- **Held copy.** `H` is the components before the first `32=held` (a device
  name); exactly one GenericNameComponent follows whose value is the Name TLV
  of the original.
- **Channel ask.** `D` is the components before the first `32=chan` (a device name); exactly one
  component follows, a ParametersSha256DigestComponent of 32 octets. Nothing else parses (no
  component, two, a generic one, a digest of another length). The announce of a channel has the
  same two components under a sync group instead of a device ([channel.md](channel.md) §9).
- **Query.** `D` is the components before the first `32=query` (a device name); exactly one
  component follows, a ParametersSha256DigestComponent of 32 octets. Nothing else parses, as for a
  channel ask ([query.md](query.md) §5).
- **Seal key, keyless.** `<D>/32=seal` with `D` a device name and nothing after the keyword is the
  keyless name of `D`'s seal key packet: an asker that knows the device and not yet its key sends
  an Interest for it with CanBePrefix and takes the signed packet it is answered with
  ([query.md](query.md) §7.1). The keyed name above is not the keyless name.
- **Sync group.** `<O>/32=sync` followed by the 1 to 4 components of a space's
  rest (§2.5).

### 2.4 The keyword router

A node answers an Interest by the keyword right after the device part of its
name. By one look: the **first component that is a keyword or a digest** of the
name decides, since a device name holds neither. If it is not a keyword the
name is none of these. If it is a keyword:

| keyword | served kind |
|---|---|
| `log` | an entry, or a piece under one |
| `held` | a held copy |
| `seal` | a seal key packet, by its keyed name or by the keyless `<D>/32=seal` |
| `grant` | a grant answer |
| `chan` | a channel session or a signed refusal ([channel.md](channel.md)) |
| `query` | a query: a signed answer, a Nack, or nothing ([query.md](query.md)) |
| any other, **registered by an extension** (§10.9) | that extension's answer |
| any other | not served |

`sync` has no row: a sync-group name `<O>/32=sync/…` (§2.3, §2.5) carries
no device part and is never answered by this router, which Nacks it as a core
keyword no kind owns; the SVS producer of the group answers it.

The parser of the kind still judges the name; the router only chooses which
parser to run. A node MUST NOT serve any other name, except its **own key** `<D>/KEY/<id>`
and the certificates of that key (§7.6), which it answers whatever the keyword rule says (a
device name holds `KEY` as a plain component: such a name has no keyword), and MUST NOT serve a
name under `/localhost`. The keywords above, and `data`, `piece`, `manifest`,
`sync` (the other keyword this layer's names carry), are
**core**: an extension MUST NOT be given an Interest under one (§10.9).

### 2.5 The sync group of a space

Each space has one sync group, `<O>/32=sync/<c1>[/<c2>…]`: the owner's group
name (`<O>/32=sync`, `ndn_security::sync_group(O)`) followed by the components
of the space name after `32=data`. The name is a pure function of the space
name; nothing else names a group. A node joins the group of every space it
holds as one SVS producer named by its device name; the producer's counter is
its own seq in that space, so a state-vector entry `(D, n)` of the group names
exactly the entry `<D>/32=log/<S>/seq=<n>` (§7). A forwarder that routes
`<O>/32=sync` by prefix routes every group of `O`'s spaces.

## 3. The entry

### 3.1 The packet

An entry is a Data packet named `<D>/32=log/<S>/seq=<n>` (§2.2) whose Content
is exactly one `ENTRY` TLV (0x0601) and whose signature is made by a key of
device `D`: the KeyLocator is a key name `<D'>/KEY/<id>` and `D'` MUST equal
`D`. A node MUST refuse an entry whose key names another device.

The encoding of the `ENTRY` TLV MUST NOT exceed **8,000 octets** (`ENTRY_MAX`:
the 8,800-octet maximum NDN packet size less 800 octets that the name, the
signature information with its key locator and the signature value take).
The codec checks the `ENTRY` encoding only: a decoder refuses a longer `ENTRY`
(`TooLarge`) and a writer's `encode` refuses to produce one. The reserve covers
the name, the key locator and the signature of ordinary devices; a writer whose
device and space names or signature exceed it can sign a packet above 8,800
octets, which no bare face carries, and a node SHOULD keep its names short enough
that it does not. What does not fit in an entry travels in pieces under it (§8).

### 3.2 Layout

```
ENTRY      = 0x0601 { KIND [PREV [PREV_SEQ]] ENTRY_REF{0..8} body }
body       = PATH (INLINE | BLOB)         ; Put, plain
           | SEALED                       ; Put or Puts, sealed
           | MEMBERS                      ; Members
           | EPOCH_BODY                   ; Epoch
           | PUTS                         ; Puts, plain
PUTS       = 0x0861 { PUT{2..32} }
PUT        = 0x0863 { PATH INLINE ENTRY_REF{0..8} }
```

A writer emits the fields in the order shown; a reader accepts them in any
order (the packet is never re-encoded, so order does not affect identity).
`KIND` is NonNegativeInteger 0 (**Put**), 1 (**Members**), 2 (**Epoch**) or
3 (**Puts**) and is derived from the body, never chosen: a plain or sealed Put
is 0, `MEMBERS` is 1, `EPOCH_BODY` is 2, `PUTS` and a sealed Puts are 3. A
`SEALED` body is the one body whose kind the packet states and does not show:
with `KIND` 0 its plaintext is a Put's, with `KIND` 3 a Puts' (§6.4). A decoder
refuses an entry whose `KIND` disagrees with
its body (`KindMismatch`), a `KIND` above 3 (`UnknownKind`), an entry with no
`KIND` and an entry with no body. Exactly one body is present: two bodies, or
both `INLINE` and `BLOB`, refuse the entry. `ENTRY_REF` appears only in a Put
(it lists the heads that the write supersedes, §3.5) and in an Epoch (the
epochs it replaces, §3.5): in a Members entry it refuses the entry, and in a
Puts entry, whose refs are each `PUT`'s own, it refuses the entry too
(`Malformed`: one meaning per place). One path per Put entry; a Puts entry
writes 2 to 32 distinct paths in one signed act. A **removal** is a Put (or
a `PUT`) with an `INLINE` of zero octets.

### 3.3 The TLVs

Every TLV below is odd, hence critical (§3.4). A TLV that is not defined in
the record that holds it is unknown there, whatever number it has.
`NNI` is a NonNegativeInteger: 1, 2, 4 or 8 octets, big-endian; a writer uses
the shortest, a reader accepts any of the four lengths. A `Name` is the NDN
`Name` TLV (0x07) holding the components. A *device name* is a name that
passes the device class of §2.1, a *person* one that passes the namespace
class.

| TLV | # | In | Content | Count and limits |
|---|---|---|---|---|
| `ENTRY` | 0x0601 | Content | the fields of §3.2 | exactly one; ≤ 8,000 octets |
| `KIND` | 0x0603 | `ENTRY` | NNI 0, 1, 2 or 3 | exactly one |
| `PREV` | 0x0605 | `ENTRY` | 32 octets: the signed-region digest of the previous entry (§3.6) | at most one; absent exactly at seq 1 |
| `PREV_SEQ` | 0x0607 | `ENTRY` | NNI: the previous entry's seq (§3.6) | at most one; only with `PREV`; present iff the previous entry's seq is not `seq − 1` |
| `ENTRY_REF` | 0x0609 | `ENTRY`, `PUT`, `REMOVE` | `Name` (a device name), `SEQ`, `DIGEST` | in `ENTRY`: 0 to 8, Put (heads superseded) or Epoch (epochs replaced) only; in `PUT`: 0 to 8, the heads of that put's path it supersedes, at most 64 over all the `PUT`s of one entry; in `REMOVE`: 0 to 64 |
| `SEQ` | 0x060B | `ENTRY_REF`, `EPOCH_ID` | NNI: a seq | exactly one per container |
| `DIGEST` | 0x060D | `ENTRY_REF`; manifest node | 32 octets: a signed-region digest (in an `ENTRY_REF`); an implicit digest (in a manifest node, §8) | exactly one in an `ENTRY_REF` |
| `PATH` | 0x060F | `ENTRY` (plain Put); `PUT`; sealed plaintext (§6.4) | the components of a path, each TLV directly | exactly one; 1 to 8 GenericNameComponents, ≤ 200 octets in all (each component counted with its TLV header) |
| `INLINE` | 0x0611 | `ENTRY` (plain Put); `PUT`; sealed plaintext | the value's octets; empty is a removal | at most one, exactly one in a `PUT`; ≤ 6,144 octets (`INLINE_MAX`); every payload of ≤ 1,024 octets is `INLINE` (§3.5) |
| `BLOB` | 0x0613 | `ENTRY` (plain Put); sealed plaintext of a Put | `SIZE`, `ROOT` | at most one; instead of `INLINE`; never in a `PUT` (pieces are named under the entry, so two values in pieces of one entry would share names) |
| `SIZE` | 0x0615 | `BLOB` | NNI: the octets of the payload as carried | exactly one; 1,025 to 67,108,864 (over `BLOB_FLOOR`, at most `PAYLOAD_MAX`, 64 MiB; §3.5) |
| `ROOT` | 0x0617 | `BLOB` | 32 octets: the implicit digest of the root manifest node packet (§8) | exactly one |
| `SEALED` | 0x0619 | `ENTRY` | `EPOCH_ID`, `CIPHERTEXT`; replaces `PATH` and the payload (`KIND` 0) or `PUTS` (`KIND` 3) | at most one |
| `EPOCH_ID` | 0x061B | `SEALED`, `ADD`, `GRANT_ASK` | `Name` (the creator, a device name), `SEQ` | exactly one `Name` and one `SEQ` |
| `CIPHERTEXT` | 0x061D | `SEALED`, `GRANT` | `nonce (12) ‖ tag (16) ‖ ciphertext` | exactly one; in `SEALED` 28 to 6,400 octets (`SEALED_MAX`) |
| `EPHEMERAL_KEY` | 0x061F | `GRANT` | 32 octets: the granter's X25519 public key | exactly one |
| `MEMBERS` | 0x0621 | `ENTRY` | `CREATE`?, (`ADD` \| `REMOVE`)* | at most one `CREATE`; `ADD` and `REMOVE` together ≤ 32 operations |
| `CREATE` | 0x0623 | `MEMBERS` | `ANYONE` | exactly one `ANYONE` |
| `ANYONE` | 0x0625 | `CREATE` | NNI 0 or 1: whether readers are everybody | exactly one |
| `ADD` | 0x0627 | `MEMBERS` | `ID`, `Name` (a person), `ROLE`, `EPOCH_ID`? | `ID`, person and `ROLE` exactly one each |
| `ID` | 0x0629 | `ADD`, `REMOVE` | 16 octets: names an addition | exactly one |
| `ROLE` | 0x062B | `ADD` | NNI 0 (writer) or 1 (reader) | exactly one |
| `REMOVE` | 0x062D | `MEMBERS` | `ID`, `ENTRY_REF`* (the tips) | `ID` exactly one; ≤ 64 tips |
| `EPOCH_BODY` | 0x062F | `ENTRY` | `KEY_CHECK`, `AUDIENCE` | at most one |
| `KEY_CHECK` | 0x0631 | `EPOCH_BODY` | 32 octets (§6.2) | exactly one |
| `AUDIENCE` | 0x0633 | `EPOCH_BODY` | `Name`* (persons) | exactly one; 0 to 256 persons |
| `GRANT_ASK` | 0x0635 | the last name component of a grant | `Name` (space), `EPOCH_ID`, `SEAL_KEY_PACKET`, `ASKER_CERT`* | see §2.3 |
| `SEAL_KEY` | 0x0637 | Content of a seal key packet | 32 octets: an X25519 public key | exactly one |
| `GRANT` | 0x0639 | Content of a grant packet | `EPHEMERAL_KEY`, `CIPHERTEXT` | exactly one of each |
| `SEAL_KEY_PACKET` | 0x063B | `GRANT_ASK` | the wire of the asker's seal key packet, a whole Data | exactly one; ≤ 2,048 octets (`SEAL_KEY_PACKET_MAX`) |
| `ASKER_CERT` | 0x063D | `GRANT_ASK` | the wire of one certificate of the asker's signer chain, a whole Data | at most 4 (`ASKER_CHAIN_MAX`), each ≤ 4,096 octets, ≤ 6,144 in all |
| `PUTS` | 0x0861 | `ENTRY` (plain Puts); sealed plaintext of a Puts | `PUT`{2..32} | at most one; 2 to 32 `PUT`s (`PUTS_MAX`), their paths distinct, their `ENTRY_REF`s 64 at most in all (`PUT_REFS_MAX`) |
| `PUT` | 0x0863 | `PUTS` | `PATH`, `INLINE`, `ENTRY_REF`* | `PATH` and `INLINE` exactly one each; 0 to 8 `ENTRY_REF` |

`SEAL_KEY` and `GRANT` are packet Contents, not parts of an entry; `GRANT_ASK`
and `SEAL_KEY_PACKET` live in a name, as does `ASKER_CERT`. 0x063F and every even number of the
block are free (§15). `PUTS` and `PUT` are the first numbers of the second block, 0x0860–0x087F.

### 3.4 Decoding

One set of limits holds on both sides: a decoder validates what it parses
exactly as an encoder validates what it is given, so nothing that encodes
fails to decode and nothing that decodes fails to encode.

- **Critical and skippable.** Inside any record of §3.3, an unknown **odd**
  TLV-TYPE refuses the record (`UnknownCritical`: the writer is newer than
  this reader; upgrade). An unknown **even** TLV-TYPE is skipped. The block
  reserves the even numbers for additive fields. Because a served packet is
  never re-encoded, a skipped field stays in the stored and served packet.
  A node MUST keep every packet exactly as received (invariant 8).
- **Duplicates.** A field that may appear once and appears again refuses the
  record (`Duplicate`). `ENTRY_REF`, `ADD`, `REMOVE`, `PUT` and the `Name`s of an
  `AUDIENCE` repeat, within their limits. Operations and puts keep their order.
  Two `PUT`s of one entry at the same path refuse the entry (`Duplicate`).
- **Required fields.** An absent required field refuses the record
  (`Missing`). A `PREV_SEQ` without a `PREV` refuses the entry.
- **Sizes.** A `Name` that does not decode into well-formed components, a
  digest or key of other than 32 octets, an `ID` of other than 16, an NNI of
  other than 1, 2, 4 or 8 octets, an `ANYONE` other than 0 or 1, a `ROLE`
  other than 0 or 1, a person that is no namespace, a device that is no device
  name, a path that is not 1 to 8 GenericNameComponents within 200 octets: each
  refuses the record (`Malformed`). A list over its limit refuses it
  (`TooMany`), a value over its limit refuses it (`TooLarge`).
- **A refused entry is never applied or served as data**, and a decoder never
  panics on any octets.

### 3.5 Bodies

**Plain Put.** `PATH` and `INLINE` or `BLOB`. **The band:** a payload of at
most 1,024 octets (`BLOB_FLOOR`) MUST be written `INLINE`; a payload over
6,144 octets (`INLINE_MAX`) MUST be cut into pieces (§8) and the entry holds
`BLOB { SIZE, ROOT }`; between the two the writer chooses (`PutOptions::pieces`,
§10.3: false, the default, writes `INLINE`). A decoder enforces both ends: a
`BLOB` whose `SIZE` is 1,024 or less refuses the entry (`Malformed`: "write a
payload of at most 1,024 octets INLINE"; this also closes `SIZE` 0, a
non-removal that would look empty), an `INLINE` over 6,144 octets refuses it
(`TooLarge`: "a larger value travels in pieces"), and a `SIZE` over
`PAYLOAD_MAX` refuses it (`TooLarge`). The same holds inside a sealed
plaintext (§6.4), where `SIZE` counts the ciphertext's octets (always more than
the value's, so a writer that keeps the band keeps the floor). Why a floor:
below about 1 KiB a blob costs a manifest and a chunk, two more Interests and
some 300 octets, for nothing, and one encoding per tiny value keeps one way to
do each thing where the choice carries no information. `ENTRY_REF*` (the entry's `after`) lists the current heads of this
entry's path that the write supersedes, at most 8: a writer that sees more
lists the 8 with the highest digests, and the others remain heads (§10). Each
reference is `(device, seq, signed-region digest)` of an entry in the same
space.

**Sealed Put.** `SEALED { EPOCH_ID, CIPHERTEXT }`. The path and the value are
inside the ciphertext (§6.4); `ENTRY_REF*` stay plain. No path appears in the
packet.

**Puts.** `PUTS { PUT{2..32} }`, `KIND` 3: one signed act that writes 2 to 32
**distinct** paths, each `PUT { PATH, INLINE, ENTRY_REF{0..8} }` with its own
`after`, at most 64 refs over all the puts (`PUT_REFS_MAX`), so that the
register's work for one entry stays bounded. Each `PUT` is to the register what a
plain Put of the same entry at that path would be (§10.1): its `after` lists the
heads **of that put's path** it supersedes, chosen as a Put's are. The values
are `INLINE` only: pieces are named under the entry (§8.2), so two values in
pieces of one entry would share names; a value over 6,144 octets keeps its own
Put entry. A `BLOB` inside a `PUT` refuses the entry (`UnknownCritical`, a
field the record does not define), and so does an entry-level `ENTRY_REF` in a
Puts entry (`Malformed`). The whole entry stays within `ENTRY_MAX`. A `PUT`
whose `INLINE` is empty removes its path. A Puts entry is atomic within its
space: it is applied, withdrawn and refused whole. An act over two spaces is
two entries, ordered by the writer.

**Sealed Puts.** `SEALED { EPOCH_ID, CIPHERTEXT }` with `KIND` 3: the
plaintext is one `PUTS` TLV (§6.4) under the same limits, the whole
`CIPHERTEXT` within `SEALED_MAX`. The `PUT`s' refs are inside it, like their
paths.

**Members.** `MEMBERS { CREATE?, (ADD | REMOVE)* }`, at most 32 operations
(§5). An `ADD` is `{ ID, Name(person), ROLE, EPOCH_ID? }`; the `EPOCH_ID` of an
addition of a reader names the epoch whose history the reader reads (§6.6).
A `REMOVE` is `{ ID, ENTRY_REF* }`.

**Epoch.** `EPOCH_BODY { KEY_CHECK, AUDIENCE { Name* } }`: the check of the
epoch key (§6.2) and up to 256 persons the epoch is for. Its `EpochId` is
`(the device that signed the entry, the entry's seq)`. The entry's
`ENTRY_REF*` (at most 8) name the epochs it **replaces**: the owner device lists
the epochs no held epoch replaces when it signs (§5.3 rules 6–8); a reader of
the entry takes only each reference's `(device, seq)` as an `EpochId`.

### 3.6 The chain

Each entry links to the one before it in the same (device, space) log:

- `PREV` is the **signed-region digest** (§1.5) of the previous entry. An
  entry at seq 1 carries no `PREV`; every entry at seq 2 or more MUST carry
  one.
- `PREV_SEQ` is present **iff the previous entry's seq is not `seq − 1`**: it
  is the signed gap statement, and it MUST be below `seq`. A writer MUST NOT
  write a `PREV_SEQ` equal to `seq − 1`; a receiver reads one as the dense link.
- **The zero form.** `PREV` of 32 zero octets with `PREV_SEQ` 0 means "this
  device lost everything before". `PREV` is 32 zero octets **exactly when**
  `PREV_SEQ` is 0; a decoder refuses one without the other.

A receiver that finds an entry violating these (a `PREV` at seq 1, none above
it, a `PREV_SEQ` not below `seq`) reads it as **verified but not readable**
(§3.8 step 4): it records the refusal and applies nothing.

A **gap statement** (an entry at `seq` with `PREV_SEQ = p < seq − 1`) says: "I
(this key) have signed nothing in `(p, seq)` that I know of, and I will sign
nothing there again". It is attributable and it is **not a retraction**: an
entry inside `(p, seq)` that exists and verifies is a valid **orphan**, kept
and applied (invariant 9). A device makes it after an unclean start (§4.5) and
after losing its log. Because a gap is declared, a reader never asks for the
seqs inside it (§7); an undeclared hole costs misses until a later entry
declares it. A gap statement **counts** only while its entry is admitted
(applied, or closed for want of a key) and its name is not equivocal: the
gap of a refused entry, of an entry whose chain forks (`Chain`), or of an
entry found equivocal (§3.7) declares nothing, and when an entry stops
counting what only it declared absent is asked for again. *Threat (fixed,
review L5):* a writer whose fork arrived first made a reader skip its real
entries inside the fork's gap for good.

A node keeps for each verified entry a **marker** `verified/<entry name>` (§4.3)
holding the entry's signed-region digest, `PREV`, and the absolute seq of the
previous entry (0 with a zero `PREV`). A **chain walk** from a tip follows
these markers only — no entry body is read or decoded — and ends at **genesis**
(an entry with no `PREV`, or the zero form), at a **missing** marker (the seq
to fetch), at a marker whose digest differs from the one the chain names
(**divergence**: other bytes at a name), or at a marker that cannot be read or
links to a seq not below its own (corrupt).

### 3.7 Equivocation

A node finds equivocation in three ways:

- **Two packets at one entry name** whose signed regions differ.
- **A fork in the chain.** An entry's `PREV` names other bytes than the entry
  held at `PREV_SEQ` (or `seq − 1`), or the nearest held entry above it links to
  this seq with another digest. The conflict is at that seq.
- **A displaced packet.** Other bytes were refused at a name as outside a
  removal cut, and the bytes the cut names then arrive (§3.8 step 7): both are
  kept.

On any of them a node keeps **both** packets (the one held first at the entry
name, the other at `equivocal/<entry name>`, §4.3), raises
`Alert::Equivocation { device, seq }` to its host, and marks the signing key
**suspected**. An entry that forks the chain is also refused (`Chain`); a second
packet at a name is kept as evidence (not applied), **except** that a second
`Members` or `Epoch` packet is applied to the fold as the first is, because a
fold is a set of facts and every holder must agree whichever packet came first
(§5). A node MUST NOT prefer either packet silently. The alert is raised for
entries of every kind; for `Members` and `Epoch` entries it is the host's cue to
use an owner device (`UseOwnerDevice`).

A **suspected** key's new entries are not taken (`Suspected`) while its person
is a writer, until its revocation is held (§9) or the host unsuspects it;
entries held from before stay. A removed person's entries are judged by the
removal cut alone, so suspicion does not touch them, and a fork in the chain among
them is not refused as one: the cut decides what is kept. The fork is still the
evidence of a key that signed two chains, so it raises `Alert::Equivocation` (no refusal
and no suspicion) and the host sees a copied key even when the cut decides. `Suspected` is never kept
as an entry's verdict: the entry is taken when the mark ends and it is offered
again.

An honest device never produces equivocation by a crash or a restart (§4); a
copy of its key, a restored backup or two live processes with one key do.

### 3.8 Admission of a received entry

A node takes an entry received by any route (a fetch, a held copy, a recovery)
only through these steps in order. Each refusal says why and what to do
(`Refusal` and `NextStep`, §10).

1. **Name and key.** The name parses as an entry name of the space this node
   holds, `n ≥ 1`, and the key's device is `D` (§3.1); otherwise it is refused
   (`BadSignature`).
2. **Validation.** The packet validates under the durable rule (§9) — one
   verification — yielding the signer's key digest and its person `P`. A packet
   whose signer's certificate chain or person is not yet held is **pending**
   (it waits, it is not refused). `Lapsed` is not recorded as refused (§1.4).
   A key suspected here, while its person is a writer, is refused (`Suspected`,
   §3.7).
3. **Own name.** An entry under this node's own device name is taken only if
   this device's current key signed it (otherwise `BadSignature`, not
   stored). It is applied once it **chains to what is applied of this device's
   own log** (its `PREV` names the entry held at `PREV_SEQ`, which was
   admitted; a `PREV_SEQ` of 0 chains), and until then it is **held, waiting**
   (§4.3 status 2): not applied, not asked for again, judged again whenever an
   own entry is applied, so own entries that come back out of order are applied
   in order. Above the reservation the store held when this node opened the
   space (`R_durable` at open: the extensions this run wrote do not count) it
   is a restored old image or a copy of the key: `Alert::RolledBack { reserved,
   seen }` is raised and the next seq to sign moves above it (§4.8), and it is
   applied all the same when it chains, as every peer applied it, so this
   device and its peers read the same value. *Threat:* before this an own
   entry above the reservation was refused for good on the device that signed
   it while its peers applied it, and the two diverged.
4. **Decoding.** The content decodes (§3.4) and its chain link is well formed
   (§3.6). An entry that verifies but does not decode is **refused for what it
   carries**: it is stored, its marker is written with the chain link it
   states (`PREV` / `PREV_SEQ` are read even when the body fails; zero and 0
   only if it states none that can be read) and a status record says so, so a
   chain walk through it follows its real link, completes, nobody fetches it
   again, and it is never applied. This is how a node older than a kind reads
   it: a node that predates Puts entries decodes `KIND` 3 as `UnknownKind`, so it
   keeps the entry and its marker (status 3, not readable), the writer's chain
   stays whole through it, and the node is stale for those paths, never wrong
   (invariant 5). **Rollout:** a writer should not write Puts entries in a space
   that nodes older than the release that reads them still read; nothing in the
   data negotiates it.
5. **Chain.** A fork (§3.7) refuses the entry (`Chain`) and raises the alert.
   Entries inside a declared gap are valid orphans and are kept and applied.
6. **Carrier.** A `Members` or `Epoch` entry MUST be signed by a key whose
   device lies under the owner's namespace by name (§2.1), whose person
   (the namespace of the held context that governs its name, §9.1) is the owner,
   **and** whose role is `admin` or `member` where the owner declares the role
   layout (`Verified::owner_capable`, §2.1); otherwise it is refused
   (`NotMember`; `NotOwnerDevice` for a device of the owner that is no owner
   device). The owner's person writes the same way: an entry of any kind
   signed by a guest, node or role-less device of the owner is refused
   (`NotOwnerDevice`), since the owner's implicit write is its owner devices'.
7. **Membership.** The signer's person `P` is the owner, or is a writer of the
   space (§5), or `P` was removed and the entry is **inside the cut**: there is
   a tip `t` among the removal tips for `P` with `t.device == D`, and the entry
   is **kept** by the tips of `D` (chain ancestry, below). Otherwise: no tip
   names `D` (`P` never was a writer, or the removal bound none of its devices)
   is `NotMember`; a tip names `D` and the entry is not kept is `OutsideCut`
   (naming `D` and the highest seq the cut keeps); a tip names `D` and the chain
   to it is not whole yet is **waiting**: stored, not applied, judged again
   whenever a missing link arrives, never accepted meanwhile.
8. **Seal.** A Put is judged by the space's creation (§5): `CREATE` known and
   public, a sealed Put is refused (`Sealed`); known and sealed, a plain Put is
   refused (`Unsealed`); a sealed Put whose epoch key is not held is **held
   closed** (stored, chained, not applied, its path unknown; the node asks for
   the key, §6.5) and opens when the key arrives; a sealed Put whose epoch's
   creator is no owner device of the space (its name is not under the owner's,
   or the log holds the device as no owner device, §2.1) is refused
   (`NotOwnerEpoch`: no Epoch entry can ever name that epoch, and holding it
   closed would have every reader wait for its key for good); a sealed Put that
   does not open under the key it names is refused (`BadSignature`). **Until a `CREATE` is
   known** neither is refused for it: a plain Put is applied, a sealed one waits
   as above, and every held entry is judged again when the creation arrives.
9. **Apply.** The register and the fold take it, and everything is written as
   one batch (§4.4).

The decision of steps 3 and 6 to 8 is a pure function of what is held (the
fold, the keys, the cuts, this device's own log), so it is made again by the
same function whenever any of them changes, and an entry never depends on the
order things arrived in. A verdict that depends on what is held can change
(`NotMember`, `OutsideCut`, `Unsealed`, `Sealed`, `Untrusted`, closed,
waiting); one about the entry itself cannot (`BadSignature`, `Chain`, not
readable). A second copy of an entry already held (the same signed bytes) is a
duplicate and writes nothing, but is judged again if its verdict can change.

**Fragmentation is capped.** The `ledger/` record of a device is rewritten with
every entry of it, so a node keeps at most 1,024 separate runs of held seqs and
1,024 counting gap statements (§3.6) of one other device. An entry that would
start a 1,025th run or state a 1,025th gap is **not stored** and is refused
`Fragmented` (next step: ask the owner: a writer that signs with gaps on
purpose is removed); one that extends a run is taken. An honest device stays
far below this (one gap per unclean start). *Threat:* before the cap a member
that alternated gap statements fragmented its runs and made a node write
O(N²) octets for N entries.

**Chain ancestry (cuts as tips).** A removal names, per device `D` of the removed
person, tips `(D, s, d)`. The set *kept* for `D` is the set of seqs reachable
from its tips by following `PREV` / `PREV_SEQ` through the markers (§3.6), each
link reached only if the marker holds the digest the chain names. An entry at
seq `q` is kept iff `q` is in the set **and** its signed digest equals the
digest the chain names at `q`, so other bytes at a kept seq are refused. The
walk stops at a **frontier**: a link whose entry is not held (or is held as
other bytes). The entry the chain names at a frontier is kept when it arrives
with exactly those bytes, and it is asked for by that exact digest (§7);
everything below a frontier is **waiting**, never accepted. Once a walk has
reached genesis, what it did not reach is not kept: an orphan inside a gap
that the chain jumps over, anything above a tip, anything before a zero form.
The kept set is computed once per removal, extended as the entries of its
chain arrive, and recomputed when the tips change. It is **not stored**: a
node computes it again at open, from the tips the fold says and the `verified/`
markers alone, which gives the same set and the same frontier (§4.3).

**Chain ancestry of a revoked key's tip (§9.5).** The same ancestry binds a key that a
trust context revokes with a cut that names a **tip** of this device's log of this
space: the validator accepts the key's packets below the tip by name (it holds one packet
and cannot see which bytes the owner meant) and the tip's own seq only with the tip's
signed-region digest, so the data layer is the end that binds the bytes. An entry signed by
that key at seq `q` at or below the tip is kept iff it is a chain ancestor of the tip (the
rule above, one tip, the digests being signed-region digests: a relay's high-S copy is the
same entry), **or** the cut re-admits that exact packet by name (`CutExact`: the entries a tip
leaves out are listed for the owner to re-admit one by one, §9.5). Otherwise: waiting while
the chain below the tip is not whole, `OutsideCut` (naming `D` and the tip's seq) once the
walk has passed `q` or reached genesis without it. An entry above the tip is not the chain's
to judge: the validator refused it, or a range of the same cut accepted it. The tip is wanted
by its digest from any node that holds the cut, whatever counter the group shows, and the
chain from it by the frontier as for a removal. The verdict of the judge tells the log the tip
with every entry it validates (`Verified::tip`) and with each re-judgement of a context
(§9.7); like a removal's, the walk is not stored and is computed again from the markers.

**Re-check and withdrawal.** Every change of what decides admission (a
`Members` or `Epoch` entry, an adopted trust context or person, a revocation, a
key that arrives, an entry that completes a cut's chain) judges again the held
entries it may affect, read from the store, not from memory. An entry applied
and now refused is taken out of the register or the fold — its place in the
register is taken by the entries in its `after` that nothing else applied
names, loaded by name — and the host's `get` streams are told
(`GetNotice::Withdrawn { id, why }`, §10.3). An entry the trust layer refused after the fact stays refused until it is
offered again and verifies.

### 3.9 Threat notes

- **Equivocation visibility.** It is visible to the host for every entry kind,
  not only data (invariant 2). A silent choice between two `Members` entries
  would let one owner device un-sign a removal for some readers and not others.
- **What a relay learns.** Without sealing, everything. With sealing: the
  writer, seq, chain links, the digests the entry supersedes, the epoch id and
  the size of the ciphertext — **not the path** (§6.7).
- **A forged `after`.** A ref that names a digest the entry at that name does
  not have, or an entry of another path, supersedes nothing (§10.1, §10.8).
- **Unknown critical TLV.** A newer writer's critical field refuses the entry
  at an old reader rather than being misread; the entry is not applied, and
  the reader is told to upgrade.
- **A hole is not a retraction.** A gap statement lets readers stop waiting;
  it removes nothing a peer holds (§3.6).

### 3.10 The public wire module

The crate exports its wire format as `ndn_heap::wire`, so that a program that is
not a node (the conformance suite, §13) can build, name, read and digest
entries exactly as a node does. Nothing else of the module is public (the
names of grants, held copies and seal keys, the pieces, the record
codecs, the TLV registry, the function that signs an entry are the layer's own).
There is no switch and no feature behind it: it is the format this section and §2
specify.

```rust
pub mod wire {
    pub struct Entry { pub prev: Option<Prev>, pub after: Vec<EntryRef>, pub body: Body }
    impl Entry {
        pub fn kind(&self) -> Kind;
        pub fn encode(&self) -> Result<Bytes, WireError>;      // the ENTRY TLV (§3.2)
        pub fn decode(content: &[u8]) -> Result<Entry, WireError>;   // §3.4
    }
    pub struct Prev { pub digest: [u8; 32], pub seq: Option<u64> }      // §3.6
    pub struct EntryRef { pub device: Name, pub seq: u64, pub digest: [u8; 32] }
    pub enum Kind { Put, Members, Epoch, Puts }
    pub enum Body { Put(PutBody), Sealed(SealedBody), Members(MembersBody), Epoch(EpochBody),
                    Puts(PutsBody), SealedPuts(SealedBody) }
    pub struct PutBody { pub path: Name, pub payload: Payload }
    pub enum Payload { Inline(Bytes), Blob { size: u64, root: [u8; 32] } }
    // SealedBody, EpochId, MembersBody, Op, Role, EpochBody: the shapes of §5, §6.
    pub enum WireError { /* §3.4 refusals */ }
    pub fn log_name(device: &Name, space: &Name, seq: u64) -> Name;       // §2.2
    pub fn signed_digest(wire: &Bytes) -> [u8; 32];                      // §1.5
    pub fn signed_digest_of(data: &Data) -> [u8; 32];
}
```

There is no public function that signs an entry. One that signed `entry` at any
`(device, space, seq)` with a `Signer` the caller passes would let a host make a device
equivocate (two entries at one name: its key is suspected everywhere, invariant 8), and
nothing outside the crate needs it: a node signs its own entries with its own key through
`Heap::put` and `Heap::change`, under the reservation of §4, and the conformance suite makes
a device write through them. A doctest of the crate fails if it is made public again.
`Entry::decode` reads the Content of a stored packet back (`Data::decode`, then
`content()`) into the fields it was built from, `log_name` names where it is stored, and
`signed_digest` is the id of its bytes.

## 4. Durability, normative

A node signs an entry, stores it and publishes it **before** it is on disk.
What keeps a crash from making an honest device sign a different entry at a
seq a peer already saw (invariant 2, with its consequence: a suspected key and
a re-enrolled device) is a **durable reservation** of seqs, recovery of the
device's own entries from its peers, and a **signed gap statement** for what a
crash leaves unissued. This replaces "flush before every publication": the put
path carries no flush.

### 4.1 Words

- **Process-durable:** a store write returned. It survives the process being
  killed (`kill -9`, an out-of-memory kill, a crash of the application).
- **Power-durable:** a store write made before a `DataStore::sync` that
  returned. It survives a power loss.
- **The store.** A node keeps everything in one `ndn_sync::DataStore`. Each
  store instance keeps, on its own: a write that returned survives the process
  being killed; a write before a returned `sync` survives a power loss; after a
  power loss the store opens at a whole state at or after its last returned
  `sync`, never part of a write (for an atomic `apply`), and a torn tail rolls
  back without error and without refusing to open. `sync` returns once every
  write that returned before the call is durable, or with the error saying why
  it may not, and coalesces concurrent calls. A store that keeps nothing across
  a restart (the memory store) reports every write durable at once and keeps
  nothing; a node on one starts again with an empty log and signs from seq 1
  under the same key: it is for tests and for identities that never restart.
- **`R`**, the **reservation** of a (device, space): the highest seq the device
  may sign once `R` is durable. **`R_durable`**: the largest `R` whose write a
  returned `sync` covered (or that the store held at open). The device signs no
  seq above `R_durable`; always `own head ≤ R_durable ≤ R`.
- **Own head:** the highest seq of the device's own entries in the space held
  in the store, read from the own device's `ledger/` record (§4.3), which is
  written in the batch of every entry taken, decoding or not (a head taken from
  decoded packets would miss an entry that does not decode, and the device
  would sign again at its seq). It is one read at open: no entry and no piece
  is listed or read to find it, so a device with gigabytes of its own values
  starts in memory proportional to its devices and ranges (threat note M5).
  Pieces of an entry, other devices' entries and entries of a space that
  extend this one move nothing.
- **Structural entry:** a `Members` or `Epoch` entry.

### 4.2 The rules

1. A device MUST NOT sign at a seq above its durable reservation `R_durable`,
   and MUST resume at `max(own head, R) + 1` after an unclean start (§4.5).
2. A device MAY serve and announce an entry as soon as it is stored and
   applied (the store write returned).
3. A device MUST flush before serving or announcing a `Members` or `Epoch`
   entry, and before it signs under a reservation extension: a seq above
   `R_durable` waits for the flush that covers the extension. Whether an own
   entry may be served, and whether its epoch key may be granted, is decided
   under the space's lock, where the signing call that stores the entry also
   records it as held back: an Interest that arrives meanwhile cannot find it
   stored and not yet held back. The owner checks of `change` and of the epoch
   repair apply the same rule admission does (the name is under the owner's
   **and** the key is vouched for as the owner's person), so a device of
   another person under the owner's name is refused at once with `NotOwner`
   and starts no repair.
4. `put` returns when the entry is signed, stored and applied; with `durable`
   it returns after the flush that covers it (§4.7).
5. After an unclean start that leaves a hole (the first seq is not `own head +
   1`), the first entry MUST carry the signed gap statement (§4.5).
6. A device that hears its own name above its own head MUST NOT raise its head
   on that counter alone; it MUST fetch and verify the entries behind the
   counter and MUST tell its host (§4.8).
7. A failed flush stops signing past `R_durable` and the error says which
   disk; nothing already signed is retracted and reads continue (§4.6).
8. An own-name entry above the reservation the store held at open
   (`R_durable` then; this run's extensions do not count) is evidence of a key
   copy or a rollback: it MUST be stored and MUST be reported (§4.8); it is
   applied as any entry is, when it chains, since every peer applies it.

### 4.3 The store layout

Entries are stored **at their own names** (`<D>/32=log/<S>/seq=<n>`, value the
Data wire) and pieces at theirs. Everything else is under
`/localhost/ndn-heap/`, a prefix no device serves. A `<S>`, `<device>` or
`<creator>` shown as a *TLV component* is **one GenericNameComponent holding the
`Name` TLV** of that name: a space name is a prefix of the names of spaces that
extend it, so spelled out as components a scan of one space's keys would list
another's. A `seq` shown as *seq 8* is one GenericNameComponent of 8 octets,
big-endian, so keys order numerically. Other names are appended as components.

| Key under `/localhost/ndn-heap/` | Value | Written |
|---|---|---|
| `verified/<entry name>` | the **marker**, 112 octets: signed-region digest 32 ‖ key digest 32 ‖ `PREV` 32 (zero when none) ‖ previous seq 8 (absolute; 0 with a zero `PREV`) ‖ `at` 8 (first-seen time, `Config.clock` in milliseconds; display and cut bounds only) | with the entry |
| `assembled/<entry name>` | 1 octet: every piece of the entry's value in pieces is held and proved (§8.5); a value not marked is not read | after the last piece arrives; in the entry's batch for a value this device wrote |
| `forgotten/<entry name>` | 1 octet: the pieces of the entry's value were forgotten here (§8.8). While the value is not owed (§8.5), a piece of it that arrives is dropped and the value is not marked whole | in the batch of `forget` that removes the pieces and `assembled/<entry name>`; removed in the batch that writes `assembled/<entry name>` again |
| `head/<S>` | own `seq` 8 ‖ its signed-region digest 32 (40 octets) | with every own entry |
| `reserve/<S>` | `R` 8 (big-endian) ‖ clean 1 (0 or 1): 9 octets | at open, at each extension, at clean close |
| `revoked/<S>` | 32 octets: the digest of the revocations of the readers' devices (§5.3 rule 8) and the keys of them this node suspects (§9.8) that the last `Epoch` entry this device signed accounted for | after each Epoch entry this device signs |
| `rule/<S>` | 1 octet: the version of the owner rule (§2.1, §9.9) the space's entries were last judged by here; 2 is the current rule (1: the role rule alone, before the stage-7 grant rules) | at the first open of a space with no entries, and after the one judgement at start (and the fresh epoch an owner device of a sealed space signs) of a space stored under an earlier rule |
| `form/<S>` | 1 octet: the form of the space's `supers/` records; 3 is the current form (keyed by the path the namer wrote, since Puts entries; every row lists only applied namers and the heads agree with the rows); 2, the same keys as written by an earlier migration that could file a namer not applied and leave its target a head; no record, the form before paths (`supers/<S>/<device>/<seq 8>/<digest 32>`, no path) | at every open of a space whose record is not 3, after the keys and `heads/` are read, in one batch: every `supers/` row, of either form, is dropped, and each namer a row lists that is applied now is filed again as its apply files it (§4.3: under each path whose write names the target, unless the target is applied and writes nothing there), with its `named/` record rewritten to match; a namer not applied (not held, held closed, or withdrawn) loses its `named/` record and is filed by its own apply if it ever is. Then each target the rows named is a head at a path it writes exactly when no row there lists a namer, and the record is written 3. The result is what the entries held make, whatever order they came in |
| `granted/<S>/<person>/<key>` (each as a TLV component) | the grant ask (§6.5: the seal key packet and the certificate chain it carried, at most 2,048 + 6,144 octets) of a device of `<person>` this owner device granted an epoch key of the sealed space to, by the key that signed the packet; at most 32 a person | before the grant is answered, and again only if the ask differs; removed when the epoch signed for the device's lapse is, when `<person>` no longer reads the space (at the change and at each sweep), and when the key is revoked (at each sweep) |
| `space/<S>` | 1 octet: 1 a space this node is a member of, 2 a space it only follows (§10) | when the space is created, opened or followed |
| `joined/<S>` | 1 octet, 3 (the form), the admission the answer told: 1 octet writer flag, the 32-octet digest of the inviter's public key, the inviter's namespace as verified at join (u16 length, Name TLV), the inviter's key name (u16 length, Name TLV), the admitting entry (0, or 1 then its device's Name TLV u16-length-prefixed, its 8-octet seq and 32-octet digest); then the 32-octet signed-region digest of each `Members` entry held that removes the device's person: an offer's answer admitted this device to the space and the fold does not list its person yet (§10.9); while it stands, a refusal for want of a listing is a wait. A note of another form (form 2 included) is removed with a warning (join again) | at `note_joined`, when the fold does not list the person; removed when it does, and when a removal of her arrives that it does not name |
| `structural/<S as TLV component>/<device as TLV component>/<seq 8>` | empty | with a `Members` or `Epoch` entry (start replays only these) |
| `heads/<S as TLV component>/<SHA-256 of the PATH TLV>` | the `PATH` TLV ‖ `ENTRY_REF`* | with the apply |
| `supers/<S as TLV component>/<device as TLV component>/<seq 8>/<digest 32>/<SHA-256 of the PATH TLV>` | `ENTRY_REF`* of the applied entries that name the entry `<device>/<seq>` of that signed-region digest in the `after` of their write **at that path** (a Put's entry-level `after`, a `PUT`'s own); not recorded for a target held applied that writes nothing at the namer's path | with the apply |
| `named/<S as TLV component>/<device as TLV component>/<seq 8>/<digest 32>` | the reverse of `supers/`: for each `(x, path)` whose `supers/` record lists the entry `<device>/<seq>` of that signed-region digest, the `ENTRY_REF` of `x` then the `PATH` TLV, in order. A withdrawal (§10.1) reads what to undo here and never from the entry itself: a sealed Puts entry names its refs inside the ciphertext (§6.4), and one whose epoch key is gone is withdrawn all the same | with the apply that records the entry in a `supers/` record; removed when the entry is withdrawn; rewritten for every applied namer, and removed for every other, when `form/<S>` is migrated to 3 |
| `epoch/<S as TLV component>/<creator as TLV component>/<seq 8>` | the epoch key wrapped to this device's own seal key: a `GRANT` TLV (§6.5), the wrap's AAD the `Name` TLV of this very store key | in the batch of the Epoch entry, ahead of it |
| `equivocal/<entry name>` | the second packet | on equivocation |
| `suspected/<key name>` | `since` 8 octets, big-endian, ms (`Config.clock`), then the `Name` TLV of the person the mark counts against (§9.8) | when a key is suspected; one record per key, for the whole node: one map shared by every space's log, read once at start |
| `scoped/<person>` | the adopted trust context of a person (§9.4) | on adoption |
| `ledger/<S as TLV component>/<device as TLV component>` | what the node holds of one device: the length (2 octets) and the `Name` TLV of its person ‖ the seqs held as a count (4 octets) then `(low 8, high 8)` ranges, ascending, disjoint, non-adjacent ‖ the **counting gap statements** (§3.6) as a count (4 octets) then `(seq 8, prev seq 8)`, ascending; the seqs declared void are derived from them ‖ one octet, the device's **standing**: 1 an owner device where its person owns the space, 0 not (§2.1; a record without it reads as 1 until the one judgement at start, §9.9). At most 1,024 ranges and 1,024 gap statements (§3.8) | with every entry taken, when a gap statement stops or starts counting, and when the judge says a device's standing changed |
| `status/<S as TLV component>/<device as TLV component>/<seq 8>` | why a held entry is not applied, one octet, the kind and nothing more: 1 closed, 2 waiting, 3 not readable, 4 `NotMember`, 5 `OutsideCut`, 6 `Unsealed`, 7 `Sealed`, 8 `Untrusted`, 10 `Chain`, 11 any other (read back as `BadSignature`), 12 `NotOwnerDevice`; absent for an applied entry. What a refusal says besides its kind (the seq a cut keeps to, the judge's reason) is told to the host when the refusal is made, and is not stored: nothing reads it back | with the entry |

A record the store holds that cannot be read (wrong length, a clean flag other
than 0 or 1) is **never taken for an absent one**: a node that cannot tell what
it reserved could sign a seq a peer saw. It refuses to open the space and says
what to do (restore the store from a copy, or remove it and recover from peers).

### 4.4 Batches

Every write of one entry — the entry, its marker, `head`, `heads`, `supers`,
`named`, `structural`, and for a large payload its pieces — is one `DataStore::apply`.
A node MUST hand the batch to the store before the `put` that made it returns
and MUST NOT defer it to a background writer: a write that returned survives
`kill -9`. A read by prefix that a node makes while a batch is open MUST answer
as the store would with the batch applied (what the batch stores appears, what
it removes does not) and MUST NOT hand a part of the batch to the store. A node
MUST apply the batches of puts in the order their seqs were numbered, so
publication follows put order. A store MAY apply a batch atomically (all of it
survives a kill and a power loss, or none: the persistent backends do) and one
that cannot applies it one write at a time in order; a state left by a
prefix of a batch MUST be one a restart accepts, and a record that is not an
entry (a marker, a head, a structural record) has meaning only with its entry:
the **ledger**, written in the entry's batch, is the authority for the own head
(it lists the entry whether or not it decodes). A store that returns
from `apply` having kept only some of it, or reports a batch durable before it
is, defeats the barrier as a disk that lies does (§4.10).

The epoch key of a new epoch is written (`epoch/…`) in the **same batch** as
the `Epoch` entry that names it, ahead of it (§6.3), so a restart finds both or
neither. A stored key is no authority without its entry: a node takes a stored
key only if a held `Epoch` entry names its epoch and the key matches that
entry's key check (§6.2); otherwise it is dropped.

### 4.5 Reservation, open and resume

1. **Reservation.** Per (this device, space) the device keeps `R` durable. It
   MUST NOT sign a seq above `R_durable`. When the seq about to be signed
   exceeds `R − ⌊reserve_block / 2⌋`, the node writes `reserve/<S> =
   (max(R, seq) + reserve_block, clean 0)` straight to the store and asks the
   flusher for a flush; a seq above `R_durable` waits for it, and only a disk
   that stalls makes a put wait. `Config.reserve_block` is 1,024 by default.
2. **Open.** To open a space the node reads `reserve/<S>` and `head/<S>` and
   the own head from the own device's `ledger/` record (§4.1: one read; an
   own record that cannot be read refuses the open), recovering from peers
   first when the start is unclean and peers are known (§4.8). The start is
   **clean** iff the record says clean, `R` equals the seq of the `head/<S>`
   record, **and** the own head from the ledger equals that seq. The first seq
   to sign is **always**
   `max(own head, R) + 1`. Before anything is signed the node writes
   `reserve/<S> = (max(R, first seq − 1) + reserve_block, clean 0)`, clean
   start included, and asks for its flush; the first put waits for that flush
   only if it arrives before it completes. One flush at open covers every open
   space. The `R` the store answers with is durable only if every write made
   before it was read is: a node that left the space and opens it again in the
   same process reads the first run's `R` before any flush covered it. It
   counts as `R_durable` only when the flush that covers the writes so far has
   returned; until then nothing is signed under it (a seq the gate says Ok for
   is covered by the image a power cut leaves).
3. **A clean start has no hole:** it resumes at `head + 1`. A start whose `R`
   is above the head leaves a **hole** `(head, first seq)`, and the first entry
   signed after it carries the **signed gap statement**: `PREV` the
   signed-region digest of the entry at the own head and `PREV_SEQ` that head;
   when nothing is held, `PREV` 32 zero octets and `PREV_SEQ` 0 (§3.6). The node
   tells its host (`Alert::GapSigned { after, resumed }`). An unclean start
   with no hole (the first seq is `own head + 1`) states nothing.
4. **Clean close.** `Node::close` refuses new puts, drains the publisher,
   flushes, writes `reserve/<S> = (own head, clean 1)` for every open space
   whose next seq is `own head + 1`, flushes again, ends the node's live channels
   (each sends its `END` on the stream, best effort, for at most 500 ms:
   channel.md §13.11) and stops its tasks. The next
   start is clean. A space that started unclean and has signed nothing since
   keeps its `R` above the head (an earlier run may have shown those seqs), so
   its next start is unclean again. `Node::shutdown` (what `Drop` calls) stops
   at once and leaves `R` above the head: the next start is unclean, with a
   hole and a gap statement.
5. **After `close` returns the store is released.** Every task the node
   started has ended and been dropped (the recovery of a space's own entries,
   the fetches of entries, pieces and keys, the announcements, the answers to
   Interests, the adoptions it asked its host for, the flusher's task and a flush
   under way, the sync driver, and the tasks a sibling crate spawned with
   `NodeHandle::spawn`), and with them every hold on the store: a store that is a
   directory (fjall) opens again in the same process at once, with no retry
   and no wait for `Config.settle`. No task is waited for by a timer: `close`
   stops each task (they end at their next poll) and waits for each to have been
   dropped. What the caller still holds of the node keeps its store: a `Heap`, a
   `Follower` or a `NodeHandle` (the invitations hold one) is one hold each, and
   the store is released when the last is dropped: at `close` if none is held
   then. `shutdown` stops every task the same way but does not wait for them.

### 4.6 The flusher and the publisher

- **One flusher per node.** While any write is unsynced it calls
  `DataStore::sync`, which covers every write that returned before the call;
  writes arriving meanwhile share the next flush; no timer. Natively the call
  runs on the flusher's one long-lived thread (`ndn-heap-flush`, started at the
  first flush, ended with the flusher; not the runtime's blocking pool, which a
  paused clock waits on), except for a store whose `sync` returns at once; on
  `wasm32` it runs inline. The thread holds the store only during a flush. A
  write is made durable when a flush that began after it returned has returned:
  a node takes its flush ticket **after** the write returned, never before.
- **A reopened fjall store syncs slower than a fresh one (known residual).**
  fjall pre-sizes a new journal to 64 MiB, so appends stay inside its size; on
  reopen it truncates the active journal to its used length and appends to it,
  so every append grows the file and each `fdatasync` also commits the inode's
  size (about 2× a fresh store's sync, measured). fjall 3.1 has no public call
  that rotates or re-sizes the journal at open, and re-sizing it from outside
  would put fjall's appends after the zeros, which its recovery drops. The fix
  is upstream: a public `Database::rotate_journal()`, called by `FjallBackend`
  when it opens an existing database.
- **Failure is sticky.** Once a `sync` fails, no flush is begun again. Signing
  past `R_durable`, every wait for a flush that has not covered a write, and
  every structural change answer `Local` (next step `FixLocal`; the reason is
  the disk's own: "the store could not make this node's writes durable:
  …"), `Alert::StoreFailed { why }` is raised, nothing already signed is
  retracted, writes covered before the failure stay durable, entries at seqs
  up to `R_durable` may still be signed, and reads continue. The repair is to
  fix the disk and restart the node.
- **The in-order publisher.** Each own entry results in exactly one
  announcement (`SyncHandle::publish`, §7), in seq order, one at a time. A
  structural entry — and every entry after it — is **held** until a flush
  covering the structural entry returned. If that flush fails the held entries
  are never announced.

### 4.7 `put`, `durable`, `flush`, `close`

- **`put`** signs the entry, writes one batch, applies it and returns. The
  entry is served and announced at once (rule 2) — except a structural entry
  (rule 3). A `put` MUST NOT wait for the network; it waits for the disk only
  when its seq is above `R_durable`.
- **`PutOptions::durable: Option<bool>`** (its other field, `pieces`, is §10.3's). With `durable` true, `put` returns
  after the flush covering the entry. The default is `durable = structural ||
  no_peers`, where `no_peers` holds when no device other than this one is
  vouched for (an admitted entry of it is held in the log): the group's
  unsigned vector decides nothing, so a forged name cannot flip it. A
  structural change (`change`, `create`) always returns after the
  flush that covers it; the entry is then free for the publisher to release
  (§4.6).

  **A reader that has announced itself is not a peer here, and `no_peers` does not count it.**
  The default exists for one case: a power cut loses the window, and the device's own
  lost entries come back from a peer that holds them (§4.8). That peer is a device the log
  vouches for, since recovery asks only the heard members whose signed entries are held
  (§7.4 `source`, the `relays` of §7.2), and the device holds nothing signed by a reader
  that never writes: the reader's announcement is a counter of 0 in an unsigned vector (a
  device at counter 0 is not even kept as heard), which anyone can send under any name, and
  that it fetches the writer's entries is no evidence either (the fetch is an anonymous
  Interest; whether the fetcher stores and serves what it got is unsaid). Counting such a
  device would make a lone writer non-durable on the word of a forged or silent name, and
  the entries lost at a power cut would be ones nobody that recovery asks holds. So the
  lone writer's default `put` keeps its flush (about 1.8 ms at 1 KiB on the ladder's
  disk), and returns without it once another device's admitted entry is held — the writer
  has then a vouched peer of the kind recovery asks. A host
  that accepts the window with only readers around passes `durable: Some(false)`; the
  announcement of the entry never waits for the flush either way (§4.6), so the flush
  is in the `put` call and not in the time a reader needs to see the value.
- **`Node::flush()`** waits for a flush covering everything written so far and
  returns the sticky error if there is one.
- **`Node::close`** and **`Node::shutdown`** are §4.5, rule 4.
- **Counter = seq.** The producer counter of the space's sync group at join is
  the own head after recovery; every entry results in one publication (§4.6).

### 4.8 Recovery from peers, and counters heard

An unbacked counter never raises a head. A state vector names no sender and its
validator is insecure by default, so a forged `(D, 2⁴⁰)` could push a device's
seq up; counters only decide **what to fetch**.

1. **At every start with peers known** (an admitted entry of another device is
   held: clean or not, §4.5; an old image closed cleanly looks complete) the node
   waits up to `Config.settle` (1 s by default) for the first vector of the
   group, and then until the own-name entries it wants are fetched or each has
   been asked for in vain `FETCH_TRIES` (3) times. It fetches `head + 1 …` from
   the members heard (never from itself), through `32=held` (§2.2), at most
   `4 × reserve_block` above its head. **When any other device's entry is held
   in this space the node does this before its first publication**, waiting at
   most `settle` + 3 `lifetime`; with no such peer it does not wait: the same
   recovery runs in the background and what it fetches is handed to the log as
   it arrives.
2. **Adoption.** An entry is adopted only if it verifies under this device's
   key, carries the right name, chains to the previous (`PREV` equals the signed
   digest of the entry before it) and its seq is at most the reservation the
   store held at open (`R_durable` then). The node
   adopts the longest such prefix, raises its own head to it, and signs above
   it. Entries of the hole that are not in that prefix stay valid orphans.
3. **Evidence.** An own-name entry above that reservation that verifies is evidence
   of a rollback or a key copy: the node stores it, applies it when it chains
   (held, waiting, until then), raises `Alert::RolledBack { reserved, seen }`,
   and resumes above it.
4. **Unbacked.** A heard counter for this device above its own head with no
   fetched, verified entry behind it raises `Alert::UnbackedCounter { device,
   seen }` and changes nothing.
5. **Later.** A heard own-name counter above the head at any later time
   triggers the same fetch, adoption and alerts.

If peers are known but no vector arrives within `settle`, the node proceeds,
the hole is signed and nothing is recovered (§4.10). Raising `settle` to the
sync layer's suppression period plus jitter is the remedy; weakening rule 6 is
not.

### 4.9 The durability matrix

`h` is the durable own head after a restart; "the window" is the entries signed
since the last completed flush; a peer "held" an entry if it fetched it.

| Event | After restart | Outcome |
|---|---|---|
| Process killed (`kill -9`, no power loss) | every returned write is in the store; own head from the names; `R` above it | nothing lost; hole `(head, R]` declared by the gap statement; no seq re-signed |
| Power cut in the window; **no peer held** the entries | the window's entries are gone; `R_durable ≥` every seq ever signed | the entries are lost at this device though `put` returned (unless `durable`); hole signed; no seq re-signed; readers do not wait |
| Power cut in the window; **a peer held** an entry; peer reachable | recovery (§4.8) fetches it | recovered **whole**: adopted, head above it, no hole for what was recovered |
| Same, **no peer reachable** within `settle` | the entry is not at this device | hole signed above `R`; the peer's copy stays a valid orphan; never re-signed |
| `put` with `durable` true, power cut after it returned | the entry is in the durable image | nothing acknowledged is lost |
| Members or Epoch entry, power cut before its flush | the entry is gone, and was never served or announced | nothing a peer saw is lost |
| Reservation flush fails (disk) | — | puts past `R_durable` refused with the disk's reason; `StoreFailed`; reads continue |
| Restored old image, peers online | the first vector shows this device's counter above its head | `RolledBack` raised; the own entries above that chain are applied; seq jumps above them; nothing re-signed |
| Restored old image that says **clean**, peers known | the node waits for the first vector (bounded by `settle`, liveness only) | `RolledBack`, seq jumps above what peers hold; nothing re-signed |
| Same, **no peer known** in the image | no wait is made | may sign a seq a peer holds: equivocation, detected at the first vector (§4.10) |
| Cloned or restored, no peer, later meets a peer | — | equivocation, attributable; key suspected; re-enrol the device (§4.10) |
| Own-name entry above `R_durable` seen | — | rule 8: `RolledBack`; applied when it chains |
| `Node::close` | `reserve = (head, clean 1)` | next start clean; no hole, no gap statement |
| Single device, no peers | — | no re-sign; the window is lost unless `durable`, which defaults on |
| Removed device's entries recovered | — | count only inside the removal cut (§3.8); outside never |
| Disk acknowledges a flush it did not make | — | defeated: a power loss can still make an honest device equivocate (§4.10) |

### 4.10 Threat notes and residuals

Residuals are stated plainly; the layer does not hide them.

- **D17: an unbacked counter never raises a head.** A state vector decides
  what to fetch, never a seq (§4.8).
- **The window.** On a power loss, the entries signed since the last completed
  flush (about the duration of one flush, 1–3 ms of puts at default) are lost
  at this device though `put` returned, unless `durable` was set. This is the
  loss window of any application that does not flush per write. The layer does
  not widen it.
- **Restore from backup offline, with no peer reachable.** The device may sign
  a seq a peer holds. This is detected and attributed (`Equivocation`), and
  handled as a compromise of the key: "this device's key signed two things at
  one seq; it was restored or copied; re-enrol it". Restoring a device from a
  backup is unsupported; enrol anew. A backup taken at a clean close and
  restored carries `clean`; with peers known (an admitted entry of another
  device held) the node still waits for their first vector and for the own
  entries it shows before its first publication (§4.8, rule 1), and then
  raises `RolledBack` and signs above. The wait ends on that signed data; its
  timeout (`Config.settle`) is liveness only, never a rule. **Residual:** with
  **no peer known** at that start (none held in the image) nothing is waited
  for, and the device may sign a seq a peer holds (equivocation, attributable,
  §3.7).
- **History forever.** No entry is dropped (invariant 7); the log grows. The
  cost is accepted; there is no compaction.
- **A disk that lies about a flush** (a write cache without power-loss
  protection, a virtual disk with unsafe caching, some removable media) defeats
  the barrier: a power loss can then make an honest device equivocate. Readers
  treat that as any equivocation; it is a residual of such hardware.
- **Orphans above a cut's tip.** A removal binds what the removing owner device
  held of the removed person's devices. What it never held, and every entry
  above a tip, is outside the cut and never counts, in any arrival order. An
  entry the person signed after the removal is not retracted from copies
  already made.
- **Holes.** A crash leaves up to `reserve_block` seqs unissued. Readers skip a
  hole a gap statement declares; an undeclared hole costs misses until a later
  entry declares it (§7).
- **Equivocation by this device** is evidence of a copy (rule 8) or of two live
  processes; it is never produced by a crash.
- **A store that keeps nothing across a restart** (the memory store) reports
  every write durable at once and keeps nothing (§4.1).
- **A process killed without a power loss** loses nothing that returned.

## 5. Membership: an operation fold

What a space's members are is stored nowhere: it is **computed** from the
`Members` and `Epoch` entries the owner's devices signed. Those entries are
facts in grow-only sets, every query is a pure function of the sets, so two
nodes holding the same entries agree whatever order the entries reached them in
and however often they were applied. Removal wins over an addition of the same
id; a person removed and admitted again needs a fresh id.

### 5.1 The entries

`Members` entries are signed by **owner devices** only (§2.1, §3.8 step 6).
A `Members` entry holds at most one `CREATE` and at most 32 operations (an owner
device splits a larger change across entries):

- **`CREATE { ANYONE }`** is the space's creation, once. `ANYONE` 1 makes the
  space **public**: readers are everybody and nothing is sealed (§6). `ANYONE` 0
  makes it sealed.
- **`ADD { ID, person, ROLE, EPOCH_ID? }`** admits `person` (a namespace, matched
  exactly) as a writer (0) or a reader (1). `ID` is 16 octets that a writer
  chooses at random and that name this addition. A reader's `EPOCH_ID` names
  the epoch whose history it reads (§6.6).
- **`REMOVE { ID, ENTRY_REF* }`** removes every addition under `ID`. The
  `ENTRY_REF`s are the **tips**: what the removing owner device held, verified,
  of the removed person's devices (§5.6).

An `Epoch` entry (§6.3) is applied to the same fold.

### 5.2 The state

The fold keeps four sets and the entries that carry them:

1. **`adds`**: `ID → Add`. If several carriers claim one `ID`, the fold keeps the
   `Add` of the carrier of lowest **rank**: its signed-region digest, then its
   device name, then its seq (the digest decides; the rest only make the order
   total).
2. **`removed`**: `ID → ⋃ tips`: the union of the tips of **every** `REMOVE` that
   names `ID`, in any entry. A `REMOVE` of an `ID` whose `ADD` is not held yet
   stands: the `ADD` is removed when it arrives. (A removal that needs more than
   64 tips repeats its `ID` in further `REMOVE` operations.)
3. **`epochs`**: `EpochId → (EpochBody, replaces)`, where `replaces` is the
   epoch ids the entry's `ENTRY_REF*` name. If an owner device signed two
   packets for one id (equivocation, which the log reports), the fold keeps the
   **least** by `(KEY_CHECK, AUDIENCE, replaces)`.
4. **`create`**: the `CREATE` of the carrier of lowest rank (and, for one
   carrier, the lower `ANYONE`). Until a `CREATE` is known the fold reports
   none; the log then neither accepts nor refuses a write for the space's
   seal (§3.8 step 8) and an own write answers `NotReady`.

A carrier is identified by `(device, seq, signed-region digest)`: two
equivocating packets are two carriers.

### 5.3 Rules

1. **Facts.** The state is the sets of §5.2. Applying a `Members` entry or an
   `Epoch` entry is **idempotent and commutative**; the fold trusts its caller:
   only entries signed by owner devices are applied (§3.8 step 6).
2. **The owner.** The owner `O` (the first components of the space name) is an
   implicit writer and, unless the space is public, an implicit reader. A
   `REMOVE` of an `ADD` that names `O` is ignored.
3. **Writers and readers.** `writers()` is `{ who | ADD(writer) stands }`,
   `readers()` likewise for the role reader, where an `ADD` **stands** iff its
   `ID` is not in `removed` (or it names the owner). **Removal wins over an
   addition of the same `ID`**, in any order. A person removed and later
   re-admitted needs an `ADD` under a **fresh `ID`**; an `ADD` under another
   `ID` that is concurrent with a removal is a re-admission and stands. Both
   lists are sorted with the owner first and the rest in NDN canonical name
   order; `readers()` is "everybody" for a public space.
4. **Removal tips.** `removal_tips(P)` is the union of the tips of every
   removed writer `ADD` whose person is `P`, sorted; never any for the owner.
   (A reader's removal carries no tips that count.)
5. **Audience and holders.** Two sets are kept per epoch `E`, because removing a
   person takes back a promise and not a key.
   - `audience(E)` is whom `E`'s key is **to be given** now: the persons the
     epoch's `EPOCH_BODY` lists **plus** every **standing** reader whose `ADD`
     names `E`. A person the epoch lists who is no longer a reader stays in it.
     Grant condition 2 (§6.5) reads this set.
   - `holders(E)` is who **holds, or was admitted to hold**, `E`'s key: the
     persons the epoch's `EPOCH_BODY` lists **plus** every reader any `ADD` ever
     named to `E`, **removed or not**. A removal never shrinks it. (A reader
     added by `change` is written with `EPOCH_ID` = the epoch in force, is
     granted its key at once, and keeps it when removed: its removal leaves
     `audience(E)` as it was and `holders(E)` as it grew.)
6. **In force.** An epoch is **replaced** when a held `Epoch` entry names it in
   its `ENTRY_REF*` (§3.5, §6.3). `in_force()` is the epoch with the greatest
   `(creator name, seq)` (NDN canonical order of the creator, then the seq)
   among the known epochs that no held epoch replaces and whose `holders(E)` is
   a subset of `readers()` (the owner counted among them); none if there is
   none, and none for a public space. `complete()` holds iff `holders(in_force)`
   equals `readers()` exactly; a public space is always complete.
7. **Repair.** Owner devices MUST sign a new `Epoch` entry, whose audience is
   `readers()` and whose `ENTRY_REF*` are the epochs no held epoch replaces
   (the **tips**, at most 8, the greatest ids), whenever a sealed space is
   **not** `complete()` (§6.3), and whenever a key of a reader's device is
   revoked and no epoch the device signed accounts for it (rule 8). A writer
   MUST NOT seal in any epoch but `in_force()` (§6.4). Concurrent owner devices
   may sign duplicates: all have equal audience, `in_force` picks the greatest
   id, and nothing is lost.
8. **Revocation of a reader's device key.** A revocation changes no member, so
   the fold alone cannot tell that the key in force is out of hand. An owner
   device therefore keeps, per space, the digest of the revocations (of keys
   under the namespace of a person `readers()` lists) that its last `Epoch`
   entry accounted for (`revoked/<S>`, §4.3), and signs a new epoch (rule 7)
   whenever the revocations it holds now are not those: at start, and whenever
   a trust context or person is adopted. The new epoch **replaces** the epoch
   in force, so it is the one in force whatever the order of the creators'
   names. Two owner devices may each sign one; a restart signs none more.

### 5.4 Queries

| Query | Answer |
|---|---|
| `writers()` | the persons that may write, owner first, then sorted |
| `readers()` | everybody (public), or the persons that may read, owner first, then sorted |
| `is_writer(P)` | `P` is the owner or a standing writer |
| `is_reader(P)` | public, or `P` is the owner or a standing reader |
| `persons()` | every person a standing `ADD` lists, owner first |
| `removal_tips(P)` | rule 4 |
| `standing_ids(P)` | the `ID`s of the standing `ADD`s that name `P`, in either role, sorted; none for the owner: what a removal of `P` names |
| `audience(E)`, `holders(E)` | rule 5 |
| `epoch_tips()` | the epochs no held epoch replaces, ascending (rule 6) |
| `in_force()`, `complete()` | rule 6 |
| `create()` | whether the space is public, once a `CREATE` is known |

### 5.5 Convergence

Every set above is a join-semilattice and every query is a function of the sets;
so any two nodes that have applied the same carriers hold the same state,
whatever the arrival order and duplicates. A carrier later **withdrawn** (its
signer's key revoked, a context changed: §3.8) is taken out of the fold by
**recomputing** the sets from the carriers that remain — facts cannot be
subtracted — which is the same function; an `Epoch` withdrawn is dropped by its
id.

### 5.6 Writing a removal

A removing owner device lists, **per device of the removed person that it holds
verified entries of** (devices whose person is the removed person), one
`ENTRY_REF`: the highest seq it holds of that device in this space, applied or
not, and its signed-region digest, collected within `Config.first_look` (4 s by
default). A writer lists at most 64 tips (`TIPS_MAX`); a person with more
devices than that is cut at 64, and the devices left out are **outside the cut**
(the fold itself unions the tips of repeated `REMOVE`s of one `ID`, §5.2). What
an owner never held is likewise outside the cut: an entry of a device above its
tip, or one the owner never saw, never counts (the stated trade-off; §4.10). A
person who is both writer and reader has two `ADD`s with two ids; removing "from
both roles" is one `REMOVE` per standing `ID` of the person (`standing_ids`),
each carrying the same tips, and only the writer `ADD`'s tips count (rule 4).
The cut is applied by every reader as chain ancestry of the tips (§3.8): the
tip's digest binds every entry below it.

An **owner device** is not removed by a members operation: its key is revoked by
the owner namespace's trust context (§9). The trust layer revokes a key; a
members operation removes a person.

### 5.7 Threat notes

- **Concurrent owner devices** may each sign an `ADD`, a `REMOVE` or an `Epoch`
  at once; the sets union, removal wins, and `in_force` / `complete` repair
  an epoch whose audience outgrew the readers. Nothing is lost.
- **A removal is not a retraction.** The removed person keeps what it already
  opened and the copies it made (invariant 9).
- **The owner cannot be removed** by a members operation, so an owner device
  that signs `REMOVE` of the owner changes nothing.
- **Equivocating owner devices.** Both carriers are applied; their `ADD`s under
  one `ID` resolve by the lowest digest, and the host is told (§3.7).
- **Writers that are not readers** of a sealed space cannot be granted an epoch
  key (§6.5) and so cannot seal (§6.4): their `put` answers `NotAllowed`, and
  the owner SHOULD list every writer of a sealed space as a reader too.

## 6. Seal and grants

### 6.1 Public and sealed spaces

A **public** space (`CREATE` with `ANYONE` 1) has no epochs and no sealed
entries: a sealed Put in it is refused (`Sealed`, §3.8 step 8). Every other
space is **sealed**: every Put in it carries its path and value as ciphertext
under the key of an **epoch**, and an unsealed Put in it is refused
(`Unsealed`).

An **epoch** is named by the `Epoch` entry that started it: `EpochId { creator,
seq }`, the device that signed the entry and its seq. Its key is 32 random
octets made by that device. The entry carries the key's **check** and the
**audience**: the persons the epoch is for. The epoch **in force** (§5.3 rule 6)
is the one writers seal in. A space with a reader removed since its last
epoch, or added by an `ADD` that does not name the epoch in force, is not
`complete()` until an owner device signs a new epoch (§5.3 rules 5–7).

### 6.2 Keys and primitives

All cryptography is ChaCha20-Poly1305, HKDF-SHA256 and X25519 as `ndn-security`'s
confidentiality module implements them. Every secret is held in a type that
zeroizes on drop.

- **Epoch key.** 32 octets from the system CSPRNG.
- **Key check.** `KEY_CHECK = HKDF-SHA256(IKM = the epoch key, salt = none, info
  = "ndn-heap/seal/check/1" ‖ the Name TLV of S ‖ the Name TLV of the creator ‖
  the epoch's seq, 8 octets big-endian)`, 32 octets of output. The ASCII label
  has no terminator. A key is taken for an epoch only if its check equals the
  `KEY_CHECK` of a **held, owner-signed `Epoch` entry** naming that epoch of
  that space; otherwise it is dropped (zeroized).
- **Sealing.** `ChaCha20-Poly1305(key = the epoch key, nonce = 96 fresh random
  bits, aad = the Name TLV of the entry's name)`; stored as `nonce (12) ‖ tag
  (16) ‖ ciphertext`. Opening fails for another key, another entry name (the
  AAD binds the ciphertext to its entry), an altered or a truncated value.
- **Recipient key.** An X25519 key pair per device, the secret 32 random
  octets kept in the node's key store under `/localhost/ndn-heap/seal/<device>`
  and made once. A key store that keeps something other than 32 octets there is
  never overwritten (grants wrapped to the old key would be lost): the node
  says so and the operator removes it by hand. The public half is published as
  the device's **seal key packet** `<D>/32=seal/<pk>` (§2.2), Content one
  `SEAL_KEY` TLV, signed by a key of `D`. A node takes a key from such a packet
  only if the name equals `<D>/32=seal/<pk>`, the Content is that same `pk`, and
  the validator accepts the packet as signed by a key of `D` (§9).
- **Wrapping a key to a seal key `to`** under `aad` (a Name TLV): a fresh
  ephemeral X25519 pair; shared secret `X25519(ephemeral secret, to)` (an
  all-zero shared secret refuses); `KEK = HKDF-SHA256(IKM = shared, salt = none,
  info = "ndn-security/confidentiality/x25519-kek/1" ‖ ephemeral public ‖ to)`,
  32 octets; the wrapped key is `ChaCha20-Poly1305(KEK, 96 fresh random bits,
  aad, the 32 epoch-key octets)` stored `nonce ‖ tag ‖ ciphertext` (60 octets).
  The result is the Content of a grant: `GRANT { EPHEMERAL_KEY, CIPHERTEXT }`.

### 6.3 Epoch entries

An `Epoch` entry is **structural**: it is served and announced only after a
flush covering it (§4.2 rule 3), and the call that made it returns after that
flush. An owner device makes one:

- at the creation of a sealed space (`create`): audience the owner and the
  listed readers; none for a public space;
- whenever a change leaves the space not `complete()`, and whenever it learns
  from received entries that it is not (§5.3 rule 7);
- whenever a key of a reader's device is revoked and no epoch it signed accounts
  for it (§5.3 rule 8).

The entry's `ENTRY_REF*` are the epochs no held epoch replaces (§5.3 rule 7).

The ceremony is, in this order: allocate the seq the entry will have (under the
reservation, §4.5); generate the key; hold it; compute the key check; wrap it to
this device's own seal key; sign the entry with the audience the owner device
gives (`readers()`, owner first, then sorted); write, in **one batch**, the
wrapped key at `epoch/<S>/<creator>/<seq>` (§4.3) and then the entry with its
records; flush; publish. A sealed space has **at most 256 readers**, the owner
counted, because an `AUDIENCE` holds at most 256 persons; `create` and
`change` check it **before anything is signed** and refuse with `BadRequest`
(a sealed space lists at most 256 readers, the owner included).

### 6.4 Sealing a write

A writer to a sealed space MUST seal in `in_force()` and in no other epoch; if
none is in force, or it does not hold the key of the one in force, the write
answers `NotReady` (next step `RetryLater`) and the node asks for the key (§6.5).
A writer whose person is not in the audience (no reader, §5.7) is told at once
`NotAllowed` (`AskOwner`), since its key never comes.
The **plaintext** sealed is the TLV bytes of a `PATH` followed by exactly one of
`INLINE` or `BLOB` (§3.3), so the path, a removal (an empty `INLINE`) and the
blob's root are inside the ciphertext. The entry is
`SEALED { EPOCH_ID, CIPHERTEXT }` with `ENTRY_REF*` left plain. A payload over
6,144 octets travels in pieces (§8); a sealed payload is sealed whole before it
is cut, so holders of the pieces see only its size.

A **Puts** entry (§3.5) seals the same way: its plaintext is the TLV bytes of
one `PUTS` (each `PUT` with its `PATH`, `INLINE` and `ENTRY_REF`s), and the entry
is `KIND` 3, `SEALED { EPOCH_ID, CIPHERTEXT }` with no `ENTRY_REF` of its own;
the plaintext holds 2 to 32 puts under the limits of a plain `PUTS` and the
`CIPHERTEXT` at most `SEALED_MAX` (6,400 octets), so a sealed Puts carries less
than a plain one. A writer whose puts do not fit is refused `TooLarge` before
anything is signed, and splits them over several entries.

A reader opens a sealed entry with the key of the epoch it names; without the
key the entry is **held closed**: kept, chained, its path unknown. `kept` on a
space with any entry held closed answers `NotReady` (`RetryLater`) to a reader
whose key is on its way by grant, and `Sealed` otherwise (the path of a closed
entry is unknown, so no answer would be complete; §10.3).

### 6.5 Grants

An epoch key reaches a reader by a **pull**, not inside an entry: the devices of
a person cannot be enumerated by the signer of an entry, so a new device of an
admitted person could never be a recipient of a wrap. A grant is one packet per
(asker seal key, space, epoch): `<G>/32=grant/<GrantAsk>` (§2.3), Content `GRANT`.

**Reader side.** To obtain the key of epoch `E` a device asks the epoch's
creator first and then the other devices heard in the space (at most 8,
`RELAYS_ASKED`), round after round with a capped back-off, until the key is held
or no longer owed. It MUST NOT ask a name that only a Sync Interest carried (a
notice names nothing it decides, §7). A granted key is taken only if it
matches the key check of a held owner-signed `Epoch` entry naming `E`;
otherwise it is dropped. It unwraps with its recipient key and the grant's name
as AAD. Every ask carries the device's own seal key packet as it signed it.

**Granter side.** A device `G` answers `<G>/32=grant/<GrantAsk>` **only when all
eight hold**, checked in this order:

1. a held owner-signed `Epoch` entry names `E` (`EpochNotNamed`);
2. the asker is an `admin` or `member` device of its person: where the asker's
   person declares the role layout, a **guest, node or role-less device of any
   person** — the owner's or a reader's — is refused
   (`NotAdminOrMemberDevice`; §2.1, §9.9). Nothing rotates the epoch when a guest
   or a relay device lapses, and the owner never admitted it and cannot see it, so
   only the `admin` and `member` devices of a person hold a key; the asker is told to read from
   one of those. In a flat namespace every device passes;
3. `audience(E)` contains the asker's **person** — the person of the device
   `D` of the seal key name in the ask (`NotInAudience`);
4. `readers()` contains that person **now** (`NotReaderNow`): a removed
   reader fails here for every later ask;
5. `G` holds the epoch's key (`KeyNotHeld`);
6. the key that signed the asker's seal key packet is **not revoked** by a trust
   context `G` holds (`AskerKeyRevoked`): known only once the packet is judged,
   so it is checked after the judging;
7. that key is **not lapsed** by `G`'s clock: a key of a role whose Data needs a
   cut, none of whose certificates is valid now, is granted nothing
   (the packet is refused as `Lapsed`, §9.3; the asker's device renews its certificate, or its owner
   enrolls it again, and asks again). A lapse moves no counter of the judge and
   writes no record, so it is judged **at every ask**, never taken from what was
   kept: the packet in the ask is judged afresh each time, a grant already
   made for the name included;
8. that key is **not suspected here** (`AskerKeySuspected`, §9.8): a key this
   node marks suspected (reported stolen, or caught signing two packets at one
   name) is granted nothing until the mark is lifted or the key is revoked and
   the device enrolled again. Suspicion is this node's own mark, so it is judged
   at every ask like a lapse.

Anything else gets **no answer**, and `G` sends no Interest for any ask: the
exchange is one Interest and one Data. Conditions 1–5 are decided first, from the
ask's names alone, before the packet in it is decoded. Then `G` decodes the seal
key packet the ask carries — `<D>/32=seal/<pk>` — and verifies it **from the
certificates the ask carries and `G` holds** (§6.2: signed by a key of `D`,
chained to `D`'s person's trust context as any packet of a device is, the Content
equal to `pk`; nothing about it is kept). The asker **carries its signer chain**
(`ASKER_CERT`, §2.3): the certificate of the key that signed the packet and those
of its issuers up to what `G` can anchor, from its own validator. `G` hands each
carried certificate to its validator **only as an unverified copy** (as a held
copy is, §7.6) and only for the hop the judging waits for — a certificate of the
key that hop names — and judges the packet from certificates held alone; the walk
vouches for a copy by reaching a trust anchor of the context that governs the
key through it, and what it cannot vouch for is dropped again, so a forged chain
leaves nothing held and makes nothing valid. A certificate whose NotAfter has
passed is no better for being carried: the lapse of condition 7 is judged on
the chain as it stands, at every ask. A signer whose chain is carried by no ask
and held by no one is not fetched for: the ask gets no answer and the log says
so (the asker's device holds no certificate of its own key when it carries
none: it is to be enrolled, or its certificate loaded); the asker asks another
device of the space (up to 8, above) and this one again, carrying its chain
afresh each round (a renewed certificate is carried as soon as it is held). All eight
conditions are checked **again** after the judging, with the key that signed it,
since the records may have moved. It answers with the key wrapped to `pk` (§6.2) under the
**grant's own name** as AAD, signed by its device key. `pk` is the key of the
packet `D`'s device signed, never a key the ask names on its own: a grant ask
made by anyone but `D` cannot make `G` wrap the key to any key but `D`'s.
One name has one packet while it is kept; a granter keeps its last 4,096 grants
(and only after the decisions above hold for the ask in hand), **for one
generation of its judge**: a counter that moves whenever a revoking context is
adopted or a person's newer version refuses more (`Judge::generation`). What
was kept under another generation is not served; the packet is judged again. It
works on at most 32 asks of one asker device at a time; a packet that does not
verify gets no answer, and the asker's next round asks again. An epoch that
this device itself made is not granted until its `Epoch` entry has been
flushed (it is not servable before), so that a power loss cannot take the entry
and leave the key granted. Every ask a device does not answer is Nacked, never
left to time out.

**A reader's lapse owes an epoch (stage-7 M2, N1, N2).** An owner device that grants
a key records the device first: `granted/<S>/<person>/<key>` holds the **grant ask**
the key was granted by, the seal key packet and the certificate chain it carried
(§4.3). At most 32 devices of one person (`GRANTEES_PER_PERSON`) are recorded a
space, so no reader can fill the record for the others; a grant that would pass
that is not answered and says why, so no key is ever given untracked. The
record is looked up by one `get`, and written again only if the ask differs.
Every `lapse_sweep` (60 s by default, and at once at start) the owner device
first ends the records of persons who no longer read the space (also when the
removal is applied, and when the epoch it owes is signed) and of revoked keys (an
epoch accounts for a revoked key through `revoked/<S>`, §6.6), then judges each
remaining packet again with the chain stored beside it (§9.3; nothing is
fetched): a key that is **lapsed by this node's clock** owes the space a new epoch,
as a revocation does (§6.6), because the device still holds the key in force and
nothing else rotates it. The chain is kept because nothing keeps other people's
certificates across a restart: judged by the certificates held alone, a node that
restarted would see `Pending` for every grantee and a lapse would never be seen.
**It fails closed:** a grantee still `Pending` after **5 sweeps in a row**
(`PENDING_SWEEPS_MAX`; five minutes at the default, counted in sweeps and never
read off a clock, in memory so a restart counts again) also owes the epoch. One or
two undecided sweeps happen while the node loads its trust contexts; five mean the
node cannot vouch for that key any more, and a key nobody can vouch for is
re-keyed rather than trusted. The epoch is signed once for the devices owed at the
time, they leave the record, and a device that renews asks again and is granted
the new epoch. The epoch signed on the lapse is owed on the clock and the
certificates **this owner device** holds: a lapse that another node's clock sees
owes nothing here. **Only an owner device gives a key** where the asker's
namespace declares the role layout (stage-7 L7, `GranterNotOwnerDevice`): a reader's
device that holds the key but is no owner device keeps no record, so a key it gave
would be rotated by no device when the asker's certificate lapsed; it refuses, says
so and tells the asker to ask an owner's `admin` or `member` device, the epoch's
creator first (the reader side asks the others in turn). **Accepted residual:** in a
flat namespace (no signed role layout) a reader device still hands the key on, and
that key is tracked by no owner device: it is rotated only when a change of members
or a loss owes an epoch. A flat namespace tells its devices apart by no role, which
is also why the grant has no role rule there (§2.1).

Why the exchange is one: an ask that made the granter fetch the asker's seal key
packet put two exchanges inside one Interest lifetime (the ask, the granter's
Interest for the packet, the packet, then the grant: four legs, two of them Data).
On a path that delays and drops Data (the suite's faulty profile holds a Data up
to 1.9 s on every link and drops one packet in five) the four legs together
outlast the lifetime almost always: in the suite's k2 under `--faulty --fault-seed
2`, none of the phone's 34 grant asks was answered in time and 2 of the 17 seal
key fetches arrived, so the key never came within the case's 120 s. The asker
has the packet, signed, and is the one party that must send it; the granter's
judging of it is local.

### 6.6 Forward only

Said plainly (invariant 9): a **removed reader is refused every later grant**
(condition 4), and the new epoch that its removal forces has a key that did not
exist before; a **device whose key is revoked is refused every later grant**
(condition 6), whatever its person may read, and the epoch the revocation forces
(§5.3 rule 8) has a key it was never given. **What a removed reader or a revoked
device already opened it keeps**, and a key it was already granted still opens
what it sealed. A reader added by an `ADD` that names the
current epoch reads that epoch's history; an epoch that ended before a reader
was listed stays **closed** to it. To open an earlier epoch to a reader the
owner adds it with that epoch's `EPOCH_ID`; the reader still joins the epoch in
force through the new `Epoch` entry the addition requires (§5.3 rule 7). The
same reader, once removed, makes that epoch **outgrown** though its audience did
not change: the epoch stays in the readers' history and leaves force (§5.3
rule 5).

### 6.7 What a relay sees, and threat notes

A relay (a forwarder cache, a repository) of a sealed space sees names, kinds,
writers, seqs, chain links, epoch ids, the digests a Put entry supersedes and the
size of the ciphertext. It does **not** see the path or the value: the path is
inside the sealed body. Of a **Puts** entry it sees that it is one (`KIND` 3) and,
from the ciphertext's size, roughly how many puts it carries: the number of puts
is **not** hidden. Its paths, values and the digests each put supersedes are
inside the ciphertext.

- **Outgrown epoch.** A writer that sealed in an epoch whose audience still held
  a removed reader would give that reader the new data; hence §6.4.
- **Unsealed entry in a sealed space.** A relay that strips encryption would make
  a reader take plaintext; it is refused (`Unsealed`).
- **Key to the wrong device.** A grant is wrapped only to a seal key that a key
  of the asker's device signed, and only to a person the records admit; the key
  that arrives is checked against the owner-signed check.
- **A captured ask replayed.** A grant ask is a name, and a name can be sent
  again by anyone who saw it. It gives the replayer nothing: the reply is
  wrapped to the seal key inside the packet the ask carries, which the asker's
  device signed, so only the holder of that recipient key opens it, and the
  granter takes the key to wrap to from nowhere else (the ask names no key of
  its own). A replayer cannot put its own key in the ask either: the packet must
  verify as signed by the asker's device. Every ask is decided afresh, so a
  replay after the asker's person was removed from the readers, or after its key
  was revoked, is refused as the asker's own ask would be (§6.6), and the kept
  grant answers only within the judge's generation it was made in.
- **Stolen epoch key.** An epoch key a thief holds opens what it was sealed in;
  revoking the device's key rotates the epoch for what follows (§5.3 rules 7–8),
  it does not recall (invariant 9). Between the theft and the revocation the
  thief reads what is written, and nothing here narrows that window.
- **A reader added after the creation, then removed.** The reader holds the key
  of the epoch it was added to, though that epoch's body never listed it. An
  epoch stays out of force while anyone who ever held its key is no reader
  (`holders`, §5.3 rule 5), so a new epoch is signed and the removed reader
  does not read what follows.
- **A kept answer outliving a revocation or a lapse.** A granter's kept grants
  are valid only for the judge's generation they were made in (§6.5): a
  revocation clears them, so a revoked device is judged again, never served from
  what was kept before. A lapse (a certificate whose NotAfter passed by `G`'s
  clock) moves no generation, so nothing about an asker's key is kept at all:
  its seal key packet is judged at every ask, and a kept grant is served only
  after that judging and the other conditions hold again. (Stage-7 M1: a device
  whose certificate lapsed after its seal key was verified was granted every
  later epoch from a kept seal key.)
- **A forged ask.** An ask names no sender; a stranger's ask costs the granter
  no signature check (conditions 1–4 are checked first, from the names alone),
  and one that passes them for a real reader's device costs at most one
  judging of a packet of at most 2,048 octets, under the per-asker bound of 32.
  That judging is from held and carried certificates only (stage-7 L1): asks naming made-up
  keys of a reader's person (`/bob/x<i>/KEY/k`) cannot make `G` send an
  Interest toward that person, one out per Interest in, whatever names they use.
  **A forged chain** (certificates the asker made up or issued by another key, a chain
  with a hop left out, junk) is verified as any held copy is: unverified, vouched for
  only by a walk that reaches an anchor, dropped when it does not; it never makes a
  packet valid and stays held only if vouched for. The extra work is bounded: at most
  4 certificates and 6,144 octets in an ask, one judging per carried certificate and one
  more, each a few signature checks, all inside the per-asker bound of 32.

## 7. Sync and fetch

How a node learns that a device wrote, fetches what it wrote, catches up, serves
what it holds and pulls an epoch key. Nothing here decides what is true: every
packet fetched goes through admission (§3.8), and a sync notice decides nothing
(§7.2).

### 7.1 One group per space

A node joins the sync group of each space it holds (§2.5) as one State Vector
Sync producer named by its device name, through **one** SVS driver for all its
groups. The groups' configuration is the node's `SvsConfig` with three fields set
per group: `local_seq`, the producer counter at join; `max_producers`,
`HEARD_MAX` (64) devices besides this one; and `vouch`, a device is vouched for
exactly when an admitted entry of it is held in the space. The dialect is SVS
version 2 as `ndn-sync` implements it; this layer adds no wire to it and uses no
two-phase acknowledgement. The sync face registers the owner's prefix
`<O>/32=sync` once, however many of `O`'s spaces the node joins; the forwarder's
own routes carry the Sync Interests (§7.9).

- **Counter = seq.** A producer's counter in a space is its own seq there, so
  the vector entry `(D, n)` names exactly `<D>/32=log/<S>/seq=<n>`. Every own
  entry results in exactly one publication of the group, in seq order (§4.6).
  The counter at join is the own head (`Log::head()`): a publication sets the
  counter to its entry's seq (`MultiSvs::publish_at`), so a seq that was never
  signed (a hole a crash left, §4.5; a rollback's jump) is announced only with
  the entry that declares it, and readers ask nothing in `(head, R]` (M1)
  (above a hole that a crash left, §4.5, the hole is declared by the next
  entry's gap statement); a **follower** (§10) joins with counter
  0 and publishes nothing. A peer asking for the entry at a counter above a hole
  gets no answer until a later entry declares the hole (§3.6); the asks pause and
  grow (§7.4).
- **A notice is unauthenticated.** A Sync Interest names no sender and its
  validator is insecure by default.
- **Idle back-off (local, not on the wire).** The node's `SvsConfig` sets
  `idle_backoff` (`ndn-sync` `IdleBackoff`, on by default and in every preset;
  `None` turns it off):
  a group that sent `after_periods` periodic Sync Interests (default 3) with no
  local publication, no newer counter and no newly heard device doubles its
  period at each further idle period, up to `max_factor` (default 8) times the
  base period. A local publication, an announcement (the join's, or a face up's,
  §7.7) or a received vector with a newer counter or a new device returns it to
  the base period at once. The join announcement, the
  announcement of each publication and the reply-to-stale path are unchanged, so
  a write is still heard at once; only the time to notice a lost notice in an
  idle group grows, to at most `max_factor` periods. Nothing on the wire changes,
  peers cannot tell, and no rule of this document depends on the period: a
  notice decides nothing (§7.2) and what is wanted is asked again from what is
  held (§7.4). Measured on one node with only idle groups, the steady rate falls
  from one Sync Interest per group per period to about one per eight periods.

### 7.2 The notice decides nothing

An update `(D, high)` of a group is handled so:

1. **Counter 0** names no entry and is ignored: the device is not heard, takes no
   room and displaces no one.
2. **This node's own name** is never fetched from itself: a counter above the
   own head raises `Alert::UnbackedCounter` and nothing else (§4.8), and wakes the
   recovery's fetch from other members.
3. **Another device** is *heard*: kept in a list of at most `HEARD_MAX` (64) per
   group, each with when it was last heard. Past the bound the device heard
   longest ago that **nothing held vouches for** is dropped (the device just
   heard when every other is vouched for), else the one heard longest ago: a
   name a Sync Interest carried never displaces a device that signed data held
   here. A dropped name is walked no further.
4. The log is told nothing of another device's counter (M4): the entry the
   counter names is **probed** when the log neither holds it nor asks for it,
   alone for a stranger, `FETCH_TRIES` (3) asks (after the first and second misses
   250 ms and 500 ms, as §7.4) and then, after the k-th miss from the third on, a pause
   of 4 s × 2^(k−3), at most 16 s: 4 s, 8 s, then 16 s (`PROBE_PAUSE_MAX`; r5 under loss: a device away for a minute
   and back must not wait 64 s after one lost ask; a forged counter's steady cost is one
   ask per 16 s per name); the holes below it are wanted once it is held and verified.
   **The ladder belongs to the device**: a higher counter changes the entry the probe
   names and never its pauses, and at most 8 (`PROBES_MAX`) probes of a group are in
   flight (the devices with the fewest misses first, vouched ones before strangers, then by
   name), so counters that rise at every Sync Interest cost one ladder each, not an ask
   each. A device the log vouches for has up to 4 (`PROBE_FLIGHTS`) of its counters asked
   at once (a writer that never pauses names a new entry every few milliseconds, and the
   entry a notice names is often not to be had when asked; o4 under loss): the asks that
   nothing answered pause a quarter second, 16 in a row (`REFRESH_TRIES`) then a minute,
   and a packet that took nothing (a forgery) pauses as a want's does, growing; an ask
   of any of its counters that takes something ends the run. A forged counter for such a
   device costs 16 asks and then one a minute. A probe that is answered ends the
   run: the device's next counter is asked at
   once. This device's own counter is told
   (`note_own_counter`: `UnbackedCounter` above the head, and the entries within
   `R` wanted). A device nothing vouches for yet costs the same one probe; the
   log hears its entry only once admitted.

A notice only **names an entry to probe**; nothing it says is believed: a
forged vector entry changes no wants and no state, and a replayed old one never
ends an ask (§7.4).

### 7.3 The hot path: one notice, one fetch

The entry a notice names is `<D>/32=log/<S>/seq=<high>`. It is fetched
**directly** from `D`, **first and alone** while nothing at or above it is held
(its own gap statement may declare everything below it void), as one Interest
with a lifetime of `Config.lifetime` (4 s by default), verified and taken
(§3.8). Only after that is the rest below it asked for (§7.4). One new entry
therefore costs one Interest.

An ask is made by an **expressed** Interest: if nothing answers within the
retransmission timeout, the same Interest is expressed again under a fresh
nonce, up to 3 times within the lifetime; the timeout is the smoothed round
trip plus four times its variation (RFC 6298; only an ask answered by its first
Interest gives a sample; none before the first sample: then the timeout is one
second, RFC 6298 §2.1, so a lost first Interest is expressed again within the
lifetime), doubled for every ask since the last sample that needed a
re-expression or missed, at least 250 ms (a forwarder holds back a fresh-nonce
Interest from the same face for about that long), at most the lifetime, and
doubled again at each re-expression of one ask. A Nack with reason Congestion
is asked again by the consumer after a short jittered pause, and, when the ask was made to the device itself, cuts the device's window (§7.4). The node has `Config.in_flight` (256) slots for asks, shared by
kind so that nobody's asks starve the others': the asks of the wanted entries and
pieces (**walks**) hold at most three quarters of them, one device's walks at most
half; the probes (§7.2) at most an eighth; a grant pull takes from what is
left, so it finds a slot whoever floods the
walks. An ask waits for its slots at most one lifetime and is then a miss.

A **miss** is: nothing answered in time; a Congestion Nack that asking again
soon did not mend; a packet refused as not genuine (a forwarder's
`bad-signature` is final for that packet, never for the name); no slot. A miss
is *again*. Any other Nack, or the connection ending, is *gone*: asking another
source may still get it. **A miss decides nothing** (§7.4).

### 7.4 What is wanted, and asking again

The log says what is **wanted** of the space, and the fetch asks for it until
the log holds it; nothing else ends an ask. This is *level-triggered*: a notice,
a restart, a lost packet or a refusal changes nothing about what is owed.

- **The holes.** For each device walked (an admitted entry of it is held, or it
  is this device, or a removed one), every seq from 1 up to the highest *held*
  that is neither held nor **void** (declared absent by a held gap statement,
  §3.6). A heard counter adds nothing here (it is unsigned): the entry it names
  is probed alone (§7.3), and only once it is held and verified are the holes
  below it wanted. Entries inside a declared void are **never asked for**; an
  undeclared hole of another device is asked a block at a time: the seq below a hole
  is held or void, so only the first `reserve_block` seqs of each hole are asked,
  that is at most `reserve_block` above what is held, and the next ones once those
  are held (the hole's start moves up) or a later entry declares the rest void. A
  device that signs an entry at seq 10^9 and nothing between therefore costs a
  few asks (its window), never the walk of 10^9 seqs. For this device the heard
  counter is also believed up to `R` (what an earlier run could have signed),
  `(head, min(seen, R)]`.
  The prefix a device is held to is the largest `n` with every seq of `1..n`
  held or void.
- **The top of a hole is asked first.** The seq just below a held entry that is neither
  held nor void is the **top** of its hole, and the held, verified entry above it names
  it by its chain (§3.6: `PREV` at `seq − 1`, or the `PREV_SEQ` of a gap statement
  that declares what lies above it void). It is the one entry that can end the hole
  at once: if it carries a `PREV_SEQ`, everything between that and the top is void, and
  the next top is that `PREV_SEQ`. A node therefore asks the tops of the **lowest
  `HOLE_TOPS` (4) holes** of a device **before** the asks from the bottom, and **beside**
  their window, never behind it (a lane of its own: they take no place in the window, and
  a window of asks from the bottom that nothing answers cannot keep the declaring entry
  from being asked). The tops of the other holes are seqs of the window like any, in seq
  order: a reader of a writer that never pauses, over a lossy path, has many one-seq holes,
  and four at a time would hold its catch-up to a trickle (o4). A top is asked whatever
  the hole's length, even where `reserve_block` stops the asks from the bottom short of it.
  This is **not**
  a top-down chain walk alone: a dense hole of a thousand entries a reader missed while
  away (o4) would then cost a thousand round trips in a row, where the window from the
  bottom takes them in parallel; the two ends meet, and each round that holds a top moves the
  next top down or ends the hole by its `PREV_SEQ` (a device that resumed above its
  reservation, `stolen`: the reader hears only the counter 1026, probes and holds it,
  asks 1025 with the first asks of the hole, holds the gap statement `PREV_SEQ = 2`,
  and asks nothing of 3..1024). The asks inside a void that were already in flight when its
  declaring entry was held are at most the window, never the length of the void.
- **The entries a cut names.** A revocation cut a held trust context lists (§9.5) wants the
  seqs it keeps that are neither held nor void, whatever counter the group shows, and the
  entries it re-admits one by one, by their implicit digest: the bytes must be those. A tip it
  names (§9.5) is wanted by its signed-region digest until an entry with that digest is held,
  and the chain below it by the frontier of its walk (§3.8), each link by the exact digest the
  chain names. Only
  the cuts of keys the context itself governs count, those under its own namespace: a
  context another person signed that lists a cut for someone else's device says nothing
  here, and wants nothing (an adopted friend's context cannot make a node walk another
  person's log). An exact entry is held only when the packet at its name (the first one
  taken) has those bytes: the same bytes kept as evidence beside others (§3.7) are not the
  entry, and are asked for, and §9.7 takes them in place of the others when the judge
  accepts them. The exact asks are windowed as the holes are, below.
- **Windowing.** The asks of one device in flight, or pausing after a miss, are at most
  its **window**, which the node keeps per device (not per space or value: the asks of
  every space and every value in pieces count against it). It starts at 16, grows by
  one for every ask answered (it doubles each round), is at most `Config.window` (128)
  and half of `Config.in_flight`, and halves, to at least 2, after a round (as many
  asks answered or timed out as the window is wide) in which more asks timed out than
  were answered. **A Congestion Nack cuts it too,** the Nack of an ask made to the device
  itself (never one of an ask for a copy through a heard member, `<H>/32=held/…`, which says
  nothing of the path to the writer: a holder that Nacks must not hold a good writer's window
  down): the path says it is over a rate (a link's
  quota of what one key may ask or be answered), so the window halves, to at least 2, at
  once, **once for all the asks that were in flight** (an ask carries the number of cuts its
  device's window had when it began; the Nack of an ask that began before the last cut says
  what that cut already answered), and from then on it grows by one a round, not by one for
  every ask answered, until it is cut again. A window that doubled back every round would
  meet the rate again at every transfer, with a Nack for each ask over it, and a link Nacks
  only so many a second (`CONGESTION_NACKS`, 256 at once and 128 a second per link: what is
  Nacked past it is dropped silently, and its asker left to its timer). An ask that was
  asked again after Nacks only (none by the timer) gives no round-trip sample and does not
  double the timeout. Loss is not silence: a path that loses a third of its asks answers
  more than it misses and keeps its window, so 1,200 owed entries over a path of over
  a second's round trip that loses a third of its asks are still held within a minute
  of virtual time (with a window of 32 they took 87 s), what a reader of an
  entry-per-save writer (o4) needs to keep up; a device that answers nothing is down to
  2 after a few rounds, however many seqs lie below its newest entry. A reply that is not
  genuine counts neither way. An ask that missed holds its place in
  the window while it pauses (until it has missed 16 times in a row, when it waits a
  minute at a time and holds a place only while asked), so the walk does not slide on
  over the seqs nothing answers. The asks go in seq order, the entry at the highest
  seq first and alone while nothing at or above it is held (§7.3), and the tops of the
  holes before the asks from the bottom.
- **Own entries** are wanted only up to `4 × reserve_block` above the own head
  (§4.8).
- **Sources.** The ask goes to the **writer** by its own name; after a miss to
  the next source: the **heard members** vouched for, through
  `<H>/32=held/<Name TLV of the original>` (§2.2), at most `RELAYS_ASKED` (8) of
  them, those of which this node holds an unbroken prefix of their own log
  leading, never this node or the
  writer, and then the **holders** (`Config.holders`, in the order configured: places
  the host names that keep copies, such as a repo follower, which signs no entry of
  the space and so is never vouched for; never this node, the writer or a relay already
  listed), asked the same way, so that the relays and holders together are at most
  `RELAYS_ASKED`: a holder never displaces a vouched relay. Miss number `m` goes to the
  writer when `m` is even, and to the `⌊m/2⌋ mod k`-th of the `k` relays and holders
  when it is odd (the writer holds what it signed; a member
  holds a hole only if it got it, and the members that heard of a hole are as many as
  miss it too, so a ring over all of them left a hole only the writer held for minutes
  at 20 % loss). A relay's or holder's answer is the
  original packet, whose name MUST equal the name asked for; the original is
  verified as if it had come from the writer, so a holder that gives a packet that does
  not verify, or another entry's packet, is a miss and the next source is asked. An
  own entry is asked of relays and holders only (miss `m` goes to the `m mod k`-th).
  A holder is for **copies only**: epoch keys are asked of the epoch's creator and the
  vouched members (§6.5), never of a holder.
- **Asking again.** After an ask resolved, the next look at the same entry waits
  250 ms. After the k-th miss in a row an ask waits 250 ms × 2^(k−1), at most
  4 s: 250 ms, 500 ms, 1 s, 2 s, then 4 s; from the 17th miss in a row (16
  missed before it), 64 s: a source away for long costs one ask a minute,
  until the entry comes or is no longer wanted. A refused packet (a forged copy,
  an entry whose judgement is pending) is not held, so it stays wanted and is
  asked again the same way; a genuine copy from another source ends it. An
  answer that resolved nothing counts as a miss too (L2): a packet the log
  already knew while it still wants the entry, or evidence; and for an exact
  entry a removal cut names, other bytes than the cut's signed digest are not
  handed to the log at all, so the next source is asked.
- **Never this host's own names.** A removal's tips name whatever devices the
  space's owner wrote there. No entry, piece, held copy or grant is asked for
  under `/localhost` or `/localhop`: that Interest would be a command to this
  host's own management. What such a name wants stays unheld.

Pieces of a value not yet whole (§8), epoch keys that are owed (§7.8) and the
certificates and cut manifests a judgement waits for are owed the same way.

### 7.5 Catch-up at open

At open the log holds what the store held, so what it wants at once is the holes
below the highest seq of each device it holds. Every `(device, high)` the group's
vectors then carry is a notice, and for each one above the prefix the node holds
the same plan runs. A returning device fetches only what changed. Its own entries
are recovered first, by §4.8.

### 7.6 Serving

A node answers an Interest by the keyword after its own name (§2.4); every
Interest it does not answer is **Nacked** (`NoRoute`), never left to time out.
A name under `/localhost` is never served.

| Name | Answer |
|---|---|
| `<D>/32=log/<S>/seq=<n>` with `D` this device | its own entry at that seq, if held, verified and not held back (a structural entry not yet flushed, §4.2 rule 3) |
| `<E>/32=piece/…` with `E` this device's entry | the piece, if the entry is served |
| `<H>/32=held/<Name TLV>` with `H` this device | the packet named — another device's entry, or a piece — **only if it is held and admitted** (a follower serves what it verified), or a **certificate** its validator vouches for (the name is a key name `<device>/KEY/<id>`, answered with the newest certificate of the key, or a certificate name; at most 4,096 octets; one fetched and not yet vouched for by a walk is not served; an NDNCERT decision `…/ndncert-approve/…` is no certificate), or a certificate of **this device's own chain** (below), wrapped as the Content of a DigestSha256 packet, so it carries no claim of having been signed by this device |
| `<D>/KEY/<id>`, or a certificate name `<D>/KEY/<id>/<issuer>/<version>`, with `D` this device | the certificate of this device's own signing key (the newest for the key name), as its issuer signed it, **whether a walk vouched for it or not** (a device that never judged its own chain has none vouched); a name of another key is Nacked |
| `<D>/32=seal/<pk>` with `D` this device and `pk` its recipient public key, or the keyless `<D>/32=seal` with `D` this device | its seal key packet |
| `<D>/32=query/<digest>` with `D` this device | judged and answered by [query.md](query.md) §8: a signed answer, a Nack, or nothing |
| `<G>/32=grant/<ask>` with `G` this device | by §6.5 |
| `<D>/32=<keyword>/…` with `D` this device and `keyword` registered by an extension | by §10.9: what the extension answers, else Nacked |

An entry is served from the entry's own record: held and verified, and either
applied or held closed; one refused, waiting or unreadable is not served.

**A node serves its own certificates, by default.** The validator that meets a device's
entries asks for the certificate of the key that signed them by name (its KeyLocator,
`<D>/KEY/<id>`), and the route to `<D>` leads to the device. So every node answers that
name with the certificate of its own signing key, and answers the `32=held` row with the
certificates of its **own chain**: the certificates of its signing key and the issuers
above them as far as its validator holds them (the chain it carries in a grant ask, §6.5:
at most 4 (`ASKER_CHAIN_MAX`) certificates, each at most 4,096 octets, at most 6,144 in all).
Nothing starts it: it is part of serving the device's name, begun with the node and
ended when the node stops (`close`, `shutdown`, §4.7), and no host starts a certificate
server for it. It is bounded to the node's own chain: it answers nothing for another key's
certificate that it merely holds (those a walk vouched for are served only as held copies, by
the row above, never by the key name), a name outside `<D>/KEY/…` is not answered as a
certificate, an NDNCERT decision is none, and what the node serves is public data a verifier
checks for itself. A node is therefore **no general certificate server**: it never answers for
a name that is not its own, and the only certificates of others it gives are those its
validator vouched for, as held copies. A reader that finds the certificate of an entry's
signer missing asks the writer's own chain last, as a held copy, after the heard members that
vouch and the configured holders (§9.1).

A place that keeps copies and signs nothing of the space (a repo follower, a NAS) answers
the `32=held` row alone. No reader vouches for it, so none asks it by itself: a reader
asks it only when its host names it in `Config.holders` (§7.4).

### 7.7 Face up

A link coming up is when someone can hear what was announced while none was. The
forwarder's routes are the trigger: a route whose prefix covers a joined group,
added to its FIB on a face that is not a local application's, makes the node
announce that group's state vector at once instead of at the group's next period.
The announcement is the one a join makes; nothing about the devices heard is set
by it. It is bounded: at most one announcement per group a second, and at most 32
a second over all groups (a batch is deferred, never dropped). A connection that
cannot tell routes gives none, and the periodic announcement alone runs.

### 7.8 The grant pull, network halves

The conditions and the cryptography are §6.5. As implemented:

- **Reader.** A device owes the key of an epoch when a held owner-signed `Epoch`
  entry names it, this device's person may hold it, it does not, and an entry
  waits for it or it is the epoch in force. It asks `<G>/32=grant/<ask>` of the
  epoch's creator (unless it is this device) and then of the heard members
  vouched for (at most 8), one after another, round after round with the pause
  of §7.4, for as long as the key is owed. It never asks a name that only a Sync
  Interest carried. A grant is judged as a packet of the granter's device
  (§9.1), unwrapped with the recipient key under the grant's name, and taken
  only if the log accepts it (§6.2); one that fails is dropped and the asking
  goes on. The ask is built each round from this device's own seal key
  packet, which the node signed at start (`SEAL_KEY_PACKET`), and its signer chain
  (`ASKER_CERT`, §6.5) from its validator; a device that holds no certificate of its
  own key warns that it asks without one.
- **Granter.** §6.5, with its bounds (asks per asker, grants kept).

### 7.9 Routing is the forwarder's

This layer installs no routes. A deployment makes the owner's sync prefix
`<O>/32=sync` reach the other devices (the forwarder's group strategy and routes
for the namespace), and the entries' and pieces' names route to their devices by
their own prefix (§2.2). A sync face that registers `<O>/32=sync` receives the
Sync Interests of every group of every space of `O`.

### 7.10 What the previous design did that this one does not, and what it has back

The previous design **hailed** (it asked a group again for its members' state,
with a growing pause, when a first look found no device heard) and **heralded**
(it announced its newest change again while no member was heard to have taken
it). This layer does not hail without bound: a group's own period and the
announcement at every link coming up (§7.7) repeat what is announced, and
because the fetch is level-triggered by what the log wants (§7.4), no peer's
progress depends on hearing a notice a second time once a peer is heard at all.
It hails once per join, in the bounded form below.

It heralds, in a form the faulty runs of the conformance suite (§13, `o5` at
seeds 3 to 6) required. A notice is what makes a peer want an entry at all (a
counter names it), so a notice lost on its way to the only peer that wants the
entry cost that peer a whole group period (half a minute by default; `o5` took 32
and 62 s against a bound of 10 s). A device therefore announces its newest own
entry again after each pause of the capped doubling of §7.4 (250 ms, 500 ms, 1 s,
2 s, then 4 s) until a peer is seen to have taken it: a peer's vector carries this
device's counter at that seq, or a peer asked this device for that entry or a
later one. Three announcements are made whatever is seen (a group has several
peers, and the one that took the entry says nothing of the others), and at most
eight for one change; a newer own entry starts the pauses again. Nothing is kept
per peer, and what is announced is unchanged: a counter names an entry to be
fetched and judged, never a head (D17), so an absent peer or a forged counter
costs a bounded handful of Sync Interests per change, never one per period.

What ends the announcing early is not signed, and that is a **bounded residual**: any
requester of the newest entry (an Interest names no sender) or a vector that carries
this device's counter (a Sync Interest is unsigned) stops it after the three
announcements made whatever is seen. A stranger can thus cut a change's re-announcing
to three; a lost notice is then heard at the group's next period, a delay and never
a wrong state (a counter names an entry to be fetched and judged, D17). No signed signal
closes it: the only evidence of a peer holding the entry that a peer signs is an entry
of its own that supersedes this one on the same path (`after`), which most puts never
get, so waiting for it would make every put announce eight times to save a stranger
three.

It hails, in a form the faulty runs of the conformance suite (`p1` at seed 1)
required. A device that joins a group announces itself at once, and a peer that
is ahead answers with its vector; both Sync Interests must cross the link, and
when one is lost nothing else comes before the group's next period (`p1`'s
laptop joined a space its phone wrote into, the phone's answers were lost three
times in a row, and the first notice of the phone came 95 s after the join, when
the 120 s a host retries a refusal for were nearly spent). A device
therefore announces a group it joined again after each pause of the same capped
doubling until a notice of the group is heard (a counter of any device,
this one included), at most eight times; peers that wrote nothing never answer,
and cost the bounded handful and no more.

### 7.11 Timeline events

For measurement, a node emits `tracing` events at level `trace` under the target
`ndn_heap::timeline`, one per seam a put crosses to another device's `get`:
`put_returns`, `flush_begin`, `flush_end`, `announce`, `sync_update`,
`fetch_out`, `fetch_in`, `fetch_miss`, `verify_begin`, `verify_end`, `judged`
(the judge decided a fetched entry), `admitted` (the log took it), `routed`
(its changes were told and its effects routed) and `watch_send` (the feeds of `get` told; the
name is the one the event had). They change
nothing a node does; the `put_watch` example records them (§13.8).

### 7.12 Threat notes

- **Forged notices.** A stranger can name any device at any counter. It costs a
  list of at most 64 names per group, vouched-for devices never displaced, and,
  per device, entries probed: of a stranger one at a time, `FETCH_TRIES` (3) asks (250 ms
  and 500 ms apart), then after the third and later misses 4 s, 8 s, then 16 s (liveness: a device that was
  away for a minute and speaks again is asked within 16 s; a forged counter's steady
  cost is one ask per 16 s per name, however often it rises: the ladder is the device's,
  not the counter's, §7.2); of a device the log vouches for, see §7.2 item 4.
  At most 8 probes of a group are in
  flight and at most an eighth of the node's slots hold probes, so counters that rise
  at every Sync Interest of 64 names (M2) take no slot an owed ask or a grant pull
  waits for. It raises no head, no
  want and no head of `ready()` (a counter wants nothing of the log: M4), ends
  no ask (D17, §4.8), and cannot flip `put`'s `durable` default (`no_peers` is
  decided by vouched devices in the log, not by the unsigned vector).
- **One device pins the slots (M3).** A writer's device that signs an entry at a huge
  seq with no gap statement, and answers nothing, leaves a hole of that size that
  every member is owed. What is asked of it is its window (starts at 16, down to 2
  while nothing answers, §7.4), the first `reserve_block` seqs of the hole only, at
  most half of the node's slots whatever the spaces, and the asks that missed keep
  their place in the window instead of letting the walk slide on. The same holds for
  pieces nothing serves (they take the device's window and slots). A grant pull, a
  seal key and the probe of a device not asked yet find a slot (§7.3).
- **The top of a hole names no counter.** The entry asked first is the one an admitted,
  verified entry's chain names (D17 holds: nothing unsigned raises a head or a want),
  one per hole, at most `HOLE_TOPS` of a device at once beside its window, so a writer
  that signs an entry at seq 10^9 costs a few asks more than its window, never an ask
  proportional to the seq, and a counter heard adds none. A top that is not to be had
  (its writer withholds it) is asked again by the miss ladder, as any want is, and holds
  no place in the window: it keeps no honest ask of the same device waiting.
- **A holder is a place, not an authority.** `Config.holders` names where copies may
  be had, and nothing else about it is believed. What it gives is verified as if the
  writer had given it (the original packet, under the name asked), so it can withhold
  or lie, and the cost is a miss: it cannot make an entry count (§3.8 decides), raise a
  head (a counter heard of it raises nothing, D17), displace a vouched relay (it is asked
  only within what `RELAYS_ASKED` leaves), or be asked for a key (§6.5: creator and
  vouched members only), and a device that is not in the list is never asked by this
  rule. A holder that withholds costs one ask in `RELAYS_ASKED` per round, on the same
  capped back-off as any source.
- **A certificate from a holder is a copy, not a verdict.** What a holder or a relay
  gives for a missing certificate (§9.1) is held unverified and counts for nothing until a
  walk reaches a trust anchor through it: a forged or foreign certificate fails the
  walk and is dropped, never makes an entry count, and costs one ask. The names asked come
  from entries fetched and not yet judged (which anyone who is asked may have forged), so
  one round per name at a time per space, 64 names, and the pause of any ask bound what
  that costs; a holder is asked within `RELAYS_ASKED` and never for a key.
- **Strangers' entries (L7).** A device certified in a held context that is no
  member has at most one refused entry stored and one alert per device: a
  probe of it (`Host::take(.., probe = true)`) is neither stored nor told when
  that device already holds one and nothing of it is vouched for. Its holes are
  not walked. An entry the log asked for is stored as before.
- **A stranger never answers for another or grants.** Only devices vouched for by
  an admitted entry are asked as relays or granters.
- **A poisoned cache** or a forged relay: the inner packet fails verification or
  carries another name; it is dropped, nothing is kept against the name, and the
  next source is asked (§7.4).
- **Replayed notices** never make a reader stop asking for a newer entry: the
  notice names the entry by construction and the want never shrinks except by
  holding (§7.4).

## 8. Large payloads: pieces

A value over 6,144 octets is **cut into pieces** under its entry's name, and
one of 1,025 to 6,144 octets may be, at the writer's choice (§3.5); the
entry holds only the value's size and the digest of the root of the pieces'
manifest tree. Each piece verifies alone, from whichever holder it came from.

### 8.1 Shape

A payload of `size` octets (at most `PAYLOAD_MAX`, 67,108,864 octets) is cut into
`chunks = max(1, ⌈size / 4096⌉)` chunks of `CHUNK` = 4,096 octets (the last
carries the rest). The chunks are listed by a **manifest tree** of fan-out
`FANOUT` = 128: `depth` is the least `d ≥ 1` with `128^d ≥ chunks`; level `l`
(the root is level 1) has `⌈chunks / 128^(depth − l + 1)⌉` nodes; nodes are numbered
**in heap order** from the root, node 0, the first node of level `l` being
`(128^(l−1) − 1) / 127`. A node of the bottom level lists up to 128 chunks; any
other lists up to 128 nodes of the level below. The tree's shape follows from
`size` alone.

### 8.2 Pieces

| Piece | Name | Content |
|---|---|---|
| chunk `i` | `<E>/32=piece/seg=<i>` | the chunk's octets: exactly 4,096, but the last, which carries `size − 4096 × (chunks − 1)` |
| manifest node `k` | `<E>/32=piece/32=manifest/seg=<k>` | `DIGEST`*, 1 to 128 of them: the **implicit digests** (§1.5) of the packets of the children it lists, in order |

Every piece is a Data packet signed DigestSha256, so no key signs a piece and
its implicit digest names exactly its bytes. The entry's `ROOT` is the implicit
digest of node 0.

### 8.3 Sealing

A sealed value is **sealed whole first** (§6.2, `nonce ‖ tag ‖ ciphertext`, the
AAD the entry's `Name` TLV) and the ciphertext is cut: `SIZE` is the ciphertext's
octets, and a holder of the pieces learns the value's size and nothing else. In a
sealed space the entry is `SEALED`, whose plaintext holds the path and the
`BLOB { SIZE, ROOT }` (§6.4).

### 8.4 Writing

A writer cuts the payload (sealed first, if sealed) for the entry name of the seq
it is about to sign, and writes **all the pieces and the `assembled/<entry
name>` record in the one batch of the entry** (§4.4), the pieces ahead of the entry's records. Because the seq and the epoch
are fixed before the work is done, a writer that finds either moved before it
signs does the work again. A value over `PAYLOAD_MAX` is refused (`TooLarge`,
limit `PAYLOAD_MAX`). A value of 1,025 to 6,144 octets is cut only when the
caller asks (`PutOptions::pieces`, §10.3), as a value it may later forget
or does not want copied while superseded; it is written and assembled locally
in the entry's batch like any other.

### 8.5 Reading

A reader gathers the pieces of one value with these rules:

1. It asks for the **manifest nodes first** (each unlocks up to 128 more), then
   chunks in order, at most the writer's window (§7.4: it starts at 16 and is at most
   `Config.window` (128); the asks of the values gathered at once, up to 4, share it)
   at a time, from the writer and then the heard members (§7.4); the root's digest is
   the entry's `ROOT`.
2. It names and accepts a piece **only** if its parent, already held, lists its
   implicit digest, its name is the piece's, a node lists as many digests as its
   place in the tree holds and a chunk has as many octets as its place holds. A
   copy that is not the listed one is dropped alone and the piece is still
   wanted; a piece that is no piece of this payload is ignored.
3. **A proved piece is stored at once**, in one batch with the others its round
   proved (a piece is only ever read through the tree, from the digest the
   entry carries, so a stored piece of an unfinished value proves nothing and
   harms nothing). When the last piece is held the node writes
   `assembled/<entry name>` and the value becomes readable; the marker follows
   the pieces in write order, and a value written by this device carries the
   marker in its entry's batch (§8.4). A restart resumes an unfinished value
   from the pieces the store holds, each proved again before it counts. At most
   4 values gather at once (`ASSEMBLIES_MAX`); a turn ends when the value is
   whole or a round brought nothing, and the next turn is waited for after a
   pause, so a value whose holders are away never keeps the others from
   theirs.

Pieces still owed are asked for again while the node lists the value as owed
(§7.4) and the entry is still wanted.

**What is owed, and the `asked` set.** By default only the values that are
the head of their path are owed their pieces (the winner, or every head while a
feed of every head is open, §10.4): a superseded value is never fetched, and
one that a later entry supersedes while it gathers stops being owed. A read of
a superseded value (`kept_entry`, §10.3) adds it to a second set, **`asked`**,
of at most 16 values (`ASKED_MAX`; a seventeenth drops the oldest ask). An
asked value gathers as an owed one does, under the same `ASSEMBLIES_MAX` and
the writer's window, and leaves the set when it is whole, or **when the caller
stops asking**: each turn of its gathering that ends with the value not whole
takes the ask, and the next turn is taken only if `kept_entry` asked for it
again meanwhile. No clock decides it; a caller that keeps reading keeps it
fetched, and one that stops costs one more turn at most. The set is in memory
only: a restart forgets it.

### 8.6 Reading a blob head

`kept` of a path whose head is a blob answers the item only when the value is
recorded whole (`assembled/<entry name>`, §4.3) and the root, every node and
every chunk verify as it is read and, if sealed, the value opens; otherwise
`Unavailable` (`RetryLater`) and a background fetch of the missing pieces. A
value that is not recorded whole is not read: nothing is allocated for it. If
the store lost or damaged a piece it recorded whole, the record is dropped and
the value is gathered again. A value that is sealed and does not open under the
epoch key it names is a local failure, not an empty value. A change to a
get stream (a `Kept` item) for a blob is emitted when it is whole; the stream's
queue holds a reference and the value is read when the stream reaches it, and
skipped if its entry is no longer the head of its path. Pieces are served with
their entry (§7.6).

### 8.7 Threat notes

- **A piece from a stranger** verifies by its digest alone: it is the listed bytes
  or it is nothing.
- **A writer that signs an entry whose root the pieces do not match** leaves the
  value `Unavailable`; nothing else of the space is held back.
- **What holders of a sealed value's pieces see** is its ciphertext's size.
- **Memory.** Nothing of a payload is held in memory but what is being read
  out: an assembly keeps the digests its proved nodes listed (about 40 octets
  per chunk, so under 1 MiB for a 64 MiB value), never a piece; at most
  `ASSEMBLIES_MAX` (4) values gather at once on the node and the others wait
  for a turn with nothing in memory; a value is allocated, once, when it is
  read, and only after every piece is known to be held; a `get` stream's queue holds
  a reference to a value, never the value (§10.4). An entry that claims more
  than `PAYLOAD_MAX` is refused. A device with many large values of its own
  starts reading no entry and no piece (§4.5).

### 8.8 Forgetting pieces

A node MAY forget the **pieces** of a value that is the value of **no head it
holds** (a superseded value: neither the winner nor any other head of its path).
It never forgets an entry, its marker or any other record of §4.3:
re-judgement, withdrawal, equivocation, the chain walks and other readers'
completeness all read the entry (invariant 7). An `INLINE` value is inside the
signed entry and is never forgotten; a writer that wants a value forgettable
writes it in pieces (§3.5, `PutOptions::pieces`).

`forget` (§10.3) forgets in **one store batch**: it removes every piece of the
value the store holds (`<entry name>/32=piece/…`, named from the value's `SIZE`
by the shape of §8.1 and looked up by name: no piece is read), removes
`assembled/<entry name>` and writes `forgotten/<entry name>` (§4.3). Whether each
value is the value of a head is decided **again as the batch is applied, under the
log's lock** (where a withdrawal changes the register): a value that became a head
again since it was chosen keeps its pieces (`Forget::Entries` is then refused as a
current value, `Forget::Below` leaves it out), so no head loses its pieces. Then:

1. **Serving.** A piece Interest for it is answered as for anything not held:
   Nacked (`NoRoute`, §7.6). That is the node saying it no longer holds them; a
   Nack decides nothing for the asker, which moves on to the relays and holders
   (§7.4). The entry itself is still served.
2. **Fetching.** The value is owed its pieces again exactly when §8.5 says a
   value is owed: when it is a head again (a withdrawal restores it, §10.1: a
   pure function of what is held) or a caller reads it (`kept_entry` puts it in
   the `asked` set). While it is owed, pieces that arrive are kept and the value
   is marked whole as before, **once every piece of it is held** (one dropped in
   flight while it was not owed is asked for again; the record is decided under
   the log's lock, so no forget lands between the look and it);
   `forgotten/<entry name>` is removed in the batch
   that writes `assembled/<entry name>`. While it is not owed, a piece of it that
   arrives (one in flight when it was forgotten) is dropped and the value is not
   marked whole; the record is what tells the two apart, restart or not.
3. **Reading.** A read of it (`kept_entry`) answers `Unavailable`
   (`RetryLater`) until it is whole again, never another value (invariant 5).
4. **Forged pieces.** A piece is accepted only against the `ROOT` of the
   still-held signed entry (§8.5 rule 2): a node that forgot a value refuses a
   forged piece of it as before.
5. **Sealed spaces.** Unchanged: the pieces are ciphertext and the entry stays.
   A device that cannot open the entry (no reader, or its epoch key not held)
   cannot tell what it wrote and forgets nothing of it (`Sealed`, as
   `kept_entry`).
6. **Own values.** A device may forget the pieces of a value it wrote; then no
   node may hold a copy. While the node names no holder (`Config::holders`)
   its pieces here may be the last copy anywhere, so `forget` **refuses** such a
   value (`BadRequest`, all or none, for both forms: "may be its last copy …;
   name a holder first, or call forget with allow_last_copy") unless the caller
   passes `allow_last_copy`; then it forgets it and `Forgotten::last_copy_risk`
   says so. No node can know who else holds a copy, so a named holder is taken
   as enough, and the opt-in is the caller's word that the value may go.

Nothing else changes: the chain, the register, the `supers/` and `named/`
records and every marker are untouched, so a removal's or a revocation's walk,
a withdrawal and `earlier` answer as before.

## 9. Trust, revocation and suspicion

### 9.1 The judge

One place checks an entry's signature: the **judge**, which runs the durable rule
of the node's validator (`validate_durable`: the certificate chain to the trust
anchors of the trust context that governs the packet's name, no clock except
where a role needs a cut, the key's revocation and role rules; certificates and
cut manifests are fetched through the validator's fetcher). It answers, for the
log: **valid** (who signed, by which key), **refused** (why) or **pending** (what
it waits for). A verdict is data the log keeps; the judge keeps none.

The **person** of a valid packet is the namespace of the held trust context that
governs its **name** (the longest held prefix; for a name under a
self-certifying `/user/<h>`, only that person's own context, held or adopted,
§9.4), not of any claim in the packet. The verification happens **once**: the
digest of the public key that verified comes from the certificate whose key
verified, and a revocation cut binds to it (§9.5) without verifying again.

A node judges a packet that is not an entry (a seal key packet, a grant) as
`validate_device_packet`: as above, by the view adopted for the person only when
the space lists her as a **writer or reader** (not as a person only a cut keeps),
and valid only if the key belongs to the device the packet's name is under.

While a judgement runs the trust layer may change (a context adopted, a version
that refuses more): the judge keeps a **generation** (the keyring's revocation
epoch plus the count of person versions that refused more), and a verdict "valid"
reached while it moved is reached again, up to three times.

**A certificate the judgement waits for, asked as a held copy.** The validator asks for
a certificate by name through its fetcher, and when that fails the judgement is
**pending**. That is not the end where the writer is away and the only route for the
name of its certificate is the writer's own link: when the fetch of an entry that arrived
(from the writer, a relay or a holder) answers pending, the node asks for what is missing,
one hop of the chain at a time (at most six), as a held copy `<H>/32=held/<missing>` of the
heard members that vouch and then of the configured `Config.holders` (§7.4: the same
order, the same bound of `RELAYS_ASKED`) and last of the writer itself, which answers for
its own chain (§7.6), the missing name being the one the validator
names from its cache alone (`validate_durable_cached`: the signer's key, then the
issuer's, …; a cut manifest named by its full name is not a certificate and is not
asked this way). A packet a source gives is taken **only** if it is a certificate of the
key asked for (its name under that key, not another key's, not an NDNCERT decision,
at most 4,096 octets) and then only **held unverified**: the judgement vouches for it
by reaching a trust anchor through it and drops it when it cannot, so the source is
believed for nothing it says, a forgery is a copy that does not stand and the next
source is asked, and a certificate vouched for under the same name is never displaced.
The entry is then judged again. One round of asks for a name at a time per space,
however many entries wait for it, and after a round that took nothing the name pauses
as an ask does (§7.4 back-off); at most 64 names are kept.

### 9.2 The mapping

| The validator says | The judge says |
|---|---|
| valid, signed by a key, the key locator naming `<D>/KEY/<id>` | **valid**: key, device `D`, the person, the key digest |
| valid, but the trust path is a DigestSha256 | refused `Untrusted` (a digest names no signer) |
| valid without a key digest or key locator | refused `BadSignature` |
| valid, the key not named `<device>/KEY/<id>` | refused `Untrusted` |
| pending (a certificate or a cut manifest not to be had now) | **pending** on the chain: judged again when it is held |
| the signing key itself is revoked, and the cut does not accept the packet | refused `OutsideCut` naming `D` and the highest seq the revocation's cut keeps of `<D>/32=log/<S>` (0 if it has none) |
| a certificate of the key, or an issuer above it, is revoked | refused `Untrusted` (no cut excuses it) |
| the key's certificates lapsed (§9.3) | refused `Lapsed { not_after, now }` |
| the person's namespace is self-certifying and not held | **pending** on the adoption of that person (§9.4) |
| invalid signature, invalid key, unsupported signature type, not a public-key signature, certificate not found, key store error, no signing identity | refused `BadSignature` (it may verify from another holder, or once a certificate arrives) |
| anything else | refused `Untrusted` with the validator's reason |

### 9.3 The lapsed rule

No decision accepts anything because of a clock (§1.4). The one exception can
only refuse: for **every role the trust context lists in DataRequiresCut** (every
role, by default, in a context `ndn-fwd init` makes) a key whose certificates
have all lapsed by this node's clock is **refused until the lapse is ended for
that key**: by a renewed certificate, or by the revocation cut of the key being
held (the cut then decides). No role is exempt that the context lists; a device
that renews before its expiry is never refused. The refusal (`Lapsed`) is **not
kept as an entry's verdict**: only this node's clock says it, so the entry is
judged again whenever it is fetched again, and a re-judgement after a change of
trust leaves it as it is (§9.7). The host is told **once per entry**
(`Alert::Refused`, §10.6).

### 9.4 Adoption of persons, per space

A person's self-certifying namespace `/user/<0xA1: hash>` (exactly two
components) that this node does not hold is judged only by that person's own trust
context (trust-context.md §4.5). The host **adopts it for a space** — by name,
through the `Adopter` it gives the node — and the adoption judges, through a
*view* of the node's validator that no other path sees, exactly the packets about
the spaces that list her. It goes into no keyring the node judges by.

- **Whom.** From a space's listing: its writers, then its readers, then the
  persons only a removal cut keeps, in that order, that are self-certifying and
  not held: the first **64** for one space (`SCOPE_PER_SPACE`) and at most **256**
  persons in all spaces (`SCOPE_NAMESPACES`, spaces taken in name order so the cap
  falls the same way in any order). The rest are not adopted for it, and the
  node logs **one warning** (when the number left out changes) that says how many,
  why, and what to do.
- **The host's side.** `trait Adopter { fn adopt_scoped(&self, namespace, held:
  Option<&ScopedContext>) -> Scoping; fn release_scoped(&self, namespace); }`.
  `adopt_scoped` fetches her genesis (version 1, checked as the genesis her name
  hashes) and reaches her newest version from it, or, when `held` is the version
  the node already judges her by, from that version by continuity. It judges
  nothing itself. `release_scoped` is told when no space lists her any more or the
  node holds her context itself; it MUST neither block nor call back into the
  layer. A node with no adopter never adopts, and the entries of such persons
  wait (`Pending`).
- **Pacing.** At most 4 adoptions are in flight; a person the host could not adopt
  is asked for again after 2 s, doubling to 64 s; a person already adopted is
  **refreshed** (from the version held, by continuity) when a new listing names
  her, and a failed refresh keeps the version judging and is asked again after the
  same growing pause.
- **Which packets.** A packet whose person's namespace is held by no keyring
  context is judged by the person's adopted view only when a listing of the space
  it is about names her; otherwise the node's own validator refuses it as not
  held, which is **pending** on her adoption.
- **Kept across restarts.** The newest version adopted of each person is kept at
  `scoped/<person>` (§4.3): its version (8 octets), the SHA-256 of its content
  (32), and, when the host gave signed Data, the genesis' length (4) and Data and
  the newest version's Data (none for version 1). After a restart each listed
  person is held again at that version at once (the genesis checked as stored,
  signature and genesis rule, no clock; the newest version's signature), judges
  without any host reachable, and is refreshed by continuity, never walked to from
  her genesis again. An **older** version than the newest adopted, or that
  version number with other content (a fork), is refused; a record that cannot be
  opened is reported and she is adopted from her genesis, no older than the version
  it names. No ask goes to the host before the records are opened.
- **Release.** A person no listing names, or whom the node now holds itself (its
  keyring adopted her context), is released.
- **What the log is told.** `Adoption::Person { person, spaces, refuses }`: whether
  the version now held may refuse more than the one before it (it revokes a name
  the older did not, shrinks a cut, lists a role whose Data needs a cut that the
  older did not, or drops an anchor; a first adoption does). When it may, the held
  entries of her devices are judged again and what is refused is withdrawn; when
  not, only what waited for her is judged. `Adoption::Context` says the keyring
  adopted a context (§9.7).

Named, non-self-certifying namespaces (`/alice`) are never adopted this way; the
host holds them (`Host::adopt`, in `ndn-invite`).

### 9.5 Revocation cuts

A key lost to a thief is revoked by the owner of **its namespace**, in that
namespace's trust context, and the revocation carries a **cut**: the entries of
the key that still count (trust-context.md §3.3.12, the manifest form). A node can
vouch for a cut because for every entry it verified it keeps a marker with the
digest of the public key that verified it and the time it first saw it (§4.3).
`revocation_cut(key, bound)` reads those markers and nothing else:

1. `bound` is a `CutBound { held_before: Option<Timestamp>, upto: BTreeMap<space,
   seq>, tips: bool }`; **at least one** of the first two is given (else `BadRequest`,
   saying so and, when the key is suspected, since when). They are this node's own
   observations, never anything the revoked key signed. `tips` (default false) asks for the
   tip form, below.
2. For every space the node holds, for every entry held of the key's device that
   is **applied or held closed** and whose packet names the key as its signer,
   keep it if it was first verified here **strictly before** `held_before` (the
   marker's `at`) and its seq is at most `upto` of its space (when `upto` is
   given, a space it does not name keeps nothing).
3. The cut lists `(<D>/32=log/<S>, seq)` runs and a **manifest** of the implicit
   digest of every kept packet, made under the namespace of the context that
   governs the key; the key digest comes from the markers (no second
   verification), and the cut is **refused** if the kept entries were verified
   under more than one public key certified under the key's name; with no kept
   entry it binds the one public key the node holds a certificate of, or is
   refused.
4. **Everything the bound leaves out**, and every entry that verified but cannot
   be read, is returned as `left_out`, each by its full name ending in its
   implicit digest, for the owner to re-admit one by one (`ndn-fwd readmit`).
5. The names `<D>/32=log/<S>/seq=<n>` are under `<D>/32=log`, which is all
   `ndn-cert` requires of a cut's names (`check_cut_names`): `ndn-fwd revoke` and
   the cut file need no change. A node hands the manifest it made to its own
   validator, so it judges its held entries by the cut once adopted without
   fetching what it made.

**A cut that names tips.** With `CutBound::tips` the cut names **one tip per space** instead
of runs and a manifest: `RevocationCut::add_tip(<D>/32=log/<S>, seq, digest)` with `digest`
the SHA-256 of the tip entry's **signed region** (the marker's `signed_digest`;
`ndn_security::signed_region_digest`), and no manifest is made (`CutProposal::manifest`
is empty; the tips are `cut.tips()`, the proposal carries no second copy). The tip of a
space is the **highest kept entry whose whole chain below it this node holds and keeps**:
following `PREV` / `PREV_SEQ` through the markers from it, every link is held as the bytes
the chain names, and every entry on the chain that the key may have signed is itself kept
(a hole, other bytes held at a link, or an unreadable entry on the chain makes it no tip).
Kept entries that are **not ancestors** of the tip (a fork beside the chain, an entry the
chain jumps over by a stated gap) are `left_out` with the entries the bound leaves out, each by its
full name and implicit digest, for the owner to re-admit one by one; a space with no
such tip names none and lists everything it holds. The key digest and its refusals are those
of the manifest form. The log prefix names are the same, so the cut file carries the cut
verbatim (`RevocationCut` TLV) and needs no second carrier of the tips.

*Why a tip.* The digest of a tip is of the signed region (§1.5), so a relay's **high-S copy of
an ECDSA writer's entry**, another packet by its whole encoding but one signed object, is the
entry the tip names, below the tip or at it, and the data layer takes it as the entry the chain
names. A manifest lists implicit digests and refuses the copy: that was the residual **L10**,
and naming a tip closes it. The manifest form remains for contexts already published and for
owners who ask for it, and is judged as before. A cut may name both (a tip, and ranges and a
manifest for the entries above it); the data layer binds what lies at or below the tip by chain
and leaves what lies above to the validator.

*The two ends.* The validator accepts below a tip **by name**; a forwarder's content store
re-checks with the same function and cannot bind bytes below a tip, so the ends decide: the
data layer keeps an entry of a tip-cut key only as a **chain ancestor of the tip** (§3.8,
"Chain ancestry of a revoked key's tip"), else `OutsideCut`; it **waits**, never applied,
while the chain below the tip is not whole, as a removed writer's tip cut does, and
re-judges what it holds when the context is adopted (§9.7), withdrawing the held entries off
the chain. A node that does not know tips skips the sub-TLV and sees a cut that accepts
nothing: it keeps refusing (fail closed).

What a revoked key's entries are, once its revocation is held: those the cut
accepts, by seq **and** digest, stay; the rest are refused `OutsideCut`
(`Standing::Revoked` while the person still writes), withdrawn if applied, and
listed by `refused_by_revocation(key)` by their full names with implicit digest
for the owner to re-admit. An entry refused as outside the *removal* cut of a
person who no longer writes is not listed: no re-admission of the key brings it
back.

### 9.6 Removal cuts are tips, not manifests

A person removed from the space (§5) is cut by the **tips** in the `REMOVE`
operation, applied by every reader as chain ancestry (§3.8, §5.6): the trust
context is untouched, and the cut's digests are signed-region digests of entries,
not implicit digests of packets. A revocation (§9.5) is the key's namespace's
decision about a key everywhere; a removal is the space's decision about a
person there. A revocation may itself name tips (§9.5, "A cut that names tips"): the
same ancestry, one tip per log, in the trust context instead of the members operation.

### 9.7 Re-judgement

When a trust context is adopted by the keyring (`Adoption::Context`) the node
first lifts the suspicion of every suspected key the held contexts now revoke
(§9.8), then judges again the held entries of the persons whose namespace is that
context's, in every space, by the durable rule, with the whole walk: an entry
refused now — a revoked issuer in its chain, a cut that no longer accepts it —
is **withdrawn** (§3.8) with the refusal as its reason. A `Lapsed` verdict is left
as it is. A person's newer version that refuses more does the same for her
devices' entries in the spaces that list her. A revoked key whose cut names a tip is judged
again against it: the judge tells each log the tip it now names for every key it accepts
entries of (`Log::cut_tips`), before what is refused, so the held entries of the key off the
tip's chain are withdrawn (`OutsideCut`) and those on it stay.

**What is refused may have a second packet.** A device that signed two packets at one name
(§3.7: a thief heard first, the owner's bytes second) has the first held at the entry name and
the second at `equivocal/<entry name>`. When the first is refused for what a cut or a trust
context can change (`OutsideCut`, `Untrusted`) and the judge accepts the second, the second
**takes the name**: the refused bytes go to `equivocal/` as the evidence, the entry is judged
again as a fresh one (§3.8), and nothing is raised again as an equivocation. This is how the
owner's re-admission of the honest bytes of a name (§9.5) works at a node that heard the
thief first: it applies the honest entry it held, without asking for it again. The cut's wants
(§7.4) count an exact entry as held only when the packet at the name has those bytes.

### 9.8 Suspicion

A node marks a key it fears is in a thief's hands **suspected**: no new entry of
it is taken while its person is a writer (`Suspected`); what is held stays.

- **Where it lives.** In memory, in each space's log (a map from key to
  `since` and the person the mark counts against), and as one shared store
  record `suspected/<key>` (`since`, 8 octets in ms by this node's clock, then
  the person's `Name` TLV; §4.3) that every space's log reads at open. The
  host marks a key in every open space at once (`suspect(key, since)`); an
  equivocation (§3.7) marks it in the space where it was found at once and,
  as soon as that call's effects are routed, in every other open space; a
  space opened later reads the shared record. A device whose **own** key is
  revoked by a context held here, or marked suspected, signs nothing: `put` and
  `change` answer `Refused` (`Untrusted` or `Suspected`, `AskOwner`).
- **`since`** is by this node's clock and is the bound a host may pass as the
  key's cut's `held_before`; it is no default: a cut asked with no bound is
  refused (`BadRequest`, naming `since`; §9.5 step 1).
- **`suspected(key)`** is the earliest `since` among the open spaces' marks.
  **`unsuspect(key)`** clears it in every space; the host does this when the key
  is safe.
- **Bounded per person.** `suspect` refuses past 16 marked keys of the key's
  person (`SUSPECTS_PER_PERSON`, one count over every `suspected/<key>` record
  **kept for** the person, this node's automatic marks and the host's alike):
  `BadRequest`, `FixRequest`, saying to lift some first (`unsuspect`) or revoke
  them; nothing is marked. The count is by the person stored with each mark,
  never by a name prefix of the key, so another person's marks never fill a
  shorter namespace's allowance. A record whose person does not decode stays a
  mark and counts against `/`. Marking a marked key again only moves its
  `since`, keeps its person and is never refused.
- **A key of no person is refused.** `suspect` of a key whose person is `/` (no
  held context governs it: the ambient context) is refused (`BadRequest`,
  `FixRequest`): adopt the trust context of the person whose device it is
  first. An automatic mark (§3.7) of such a key counts against `/`.
- **Residual: no bound across persons.** `suspect` of keys under many invented
  persons' namespaces (each held) grows the store through the host API by 16 a
  person. The host API is the person's own agent, which suspects only the
  person's own devices; a network peer cannot reach it.
- **`lift_revoked`.** Whenever a trust context is adopted, a suspected key that
  the context now revokes is unmarked in every space: from then its **cut decides**
  (§9.5) and the mark would only refuse what the cut keeps.
- **A removed person is not suspected out of the cut:** her entries are judged by
  the removal cut alone (§3.7).
- **A suspected key has no standing in a channel (stage-7 I8).** A key marked
  suspected here does not stand (§11.1), as one revoked does not: it is refused as
  a sender and as a receiver, and its own device's `emit` and ask are refused
  (`NotWriter`, `NotAllowed`): its asks and its frames stop at the mark, not at
  the revocation. The mark is this node's, so other nodes admit the key until they
  hold it or the revocation.
- **A suspected key is granted no epoch key, and rotates the epoch.** A suspected
  key is refused every grant (`AskerKeySuspected`, §6.5 condition 8). A suspected
  key of a device of a person a sealed space reads for may already hold the key in
  force, and its person still reads, so no member changed: **an owner device that
  holds the mark owes the space a new epoch**, as it does for a revoked key
  (§6.6). The suspected keys and the revocations of the readers' devices are
  accounted for together in `revoked/<S>` (a digest of both sets): an epoch is
  owed while the set held now is not the one the last epoch this device signed
  accounted for, and a restart owes nothing more. The mark is checked when it is
  made (`suspect`) and when a call's effects report an equivocation (§3.7).
  Suspicion is **this node's** mark: only an owner device that holds it owes the
  epoch; the other owner devices owe it once the key is revoked (§9.7). The epochs
  for lost keys are at most one per 10 minutes per space, and an equivocation marks
  at most 16 keys of one person (§9.9).

### 9.9 Threat notes

- **A forwarder's cache below a tip.** A forwarder's content-store re-check accepts a
  revoked key's packet below a tip by name, as the validator does (§9.5): it cannot tell the
  bytes the owner meant from another packet of the key's chain at that name. It serves what
  it caches; **readers decide** (a reader refuses an entry off the chain of the tip,
  `OutsideCut`), so a cache can delay a reader but not make it keep other bytes. The
  manifest form binds bytes in the cache too, at the price of listing every entry.
- **A tip is the owner's word about where the chain stopped, not a proof.** A node that
  holds the tip's entry but not the entries below it waits for them (§3.8), and a chain whose
  links nobody serves waits for good: the owner re-admits what it holds by name, or names a
  lower tip. Entries above the tip are never accepted by it.
- **Writes between theft and revocation.** What the owner's node first verified
  before the loss time it states stays accepted (a residual); later entries are
  left out of the cut, listed, and refused everywhere; once the key is suspected,
  the owner's node takes none.
- **A thief backdates, fills a gap, signs other bytes at an accepted name, reuses
  an accepted seq in another space.** Refused: the cut lists names and digests per
  space prefix, and no date or seq outside it counts.
- **A withheld manifest.** The entries it lists wait, never accepted with other
  bytes, and are fetched from another holder.
- **A leaked key whose certificate expired and was never revoked** is a residual
  for a role not in DataRequiresCut; every role is, by default.
- **A person's context in an older version after a restart** is refused (§9.4):
  a key a newer version revoked never writes again.
- **Suspicion and grants (stage-7 L5).** A node that suspected a key still gave it
  every new epoch key until the revocation was adopted. Now a suspected key is
  refused the grant and the owner device that marked it signs a new epoch. What
  remains: a key already granted stays known to the device until the next epoch;
  and a mark made on one owner device does not reach the others, so a thief of a
  reader's key is still granted by owner and reader devices that have not marked it
  until the revocation reaches them.
- **Lost keys cannot force epochs without limit (stage-7 L6).** Every epoch makes
  each reader device ask again and the log keeps it for good, and an admitted
  reader who is also a writer can lose keys at will: she mints a key and has it
  sign two entries at one seq (each equivocation suspects that key), or issues
  short-lived certificates (each lapse). Three bounds, all cost bounds, none a
  verdict:
  - **One epoch per 10 minutes.** An owner device signs at most one epoch per space
    for lost keys (revoked, suspected or lapsed, §6.6, §9.8) per
    `LOSS_EPOCH_INTERVAL_MS` = 10 minutes by its clock. The losses that fall inside
    the interval stay owed, are folded into the one epoch that follows it (it
    accounts for every key lost when it is signed, `revoked/<S>`) and are rotated
    when the interval ends, picked up by the next sweep (`lapse_sweep`, 60 s): a
    lost key is never left un-rotated, it holds the key in force for at most
    10 minutes more after the node knows of it. Ten minutes bound a burst to 144
    epochs a day for a space and still leave a thief's reading short. An epoch for
    a change of members is not delayed by it, and takes the debts into account
    when it is signed. The time of the last such epoch is in memory: a restart
    allows one more.
  - **16 suspicions per person.** An equivocation of a key marks it (§3.7) while
    fewer than 16 keys of its person are marked here, the host's own marks counted
    (`SUSPECTS_PER_PERSON`; the host's `suspect` is refused past the same count);
    past that the equivocation is still told
    (`Equivocation`, both packets kept) and nothing more is marked, so neither the
    map nor the epochs it owes grow with her keys. A person who forks that many
    keys is removed by the owner, whose removal cut judges all her entries (§9.6);
    a revocation of a marked key frees its place.
  - **Accepted residual:** a key beyond the 16 is not refused its new entries by
    the mark, and only an owner's removal or revocation ends it, as for any
    writer who mints keys.
- **A grant ask is parsed before it is judged; space names are probed
  (stage-7 I6, I7).** The seal key packet that names the asker is decoded (at most 2,048
  octets) and the chain it carries is split (at most 4 certificates and 6,144 octets;
  the parse stops at the first one over the limit) before the name-level decision,
  because the asker's identity is that packet's name; nothing is verified or fetched
  before the decision, and one Interest bounds the work. A space's name is chosen by
  people and a prober that names `<owner>/32=sync/<name>` learns whether the space
  exists and, if it does, its devices and entry counts (ndn-link.md §13.6); a space
  that must not be probed has a random component in its name.
- **The owner rule's second half is checked.** An owner device is a key whose
  device lies under the owner's namespace by name **and** whose person is the
  owner (§2.1). A `Members` or `Epoch` entry is refused (`NotMember`) unless its
  signing key meets both (§3.8 step 6), and a device's own signing of one is
  refused the same way (`NotOwner`, next step `UseOwnerDevice`). A device whose
  name lies under `O` but which a deeper held context validates
  (`/home/bob/member/laptop` under `/home`) is a device of the person
  `/home/bob`: it writes `Put` entries of `/home/32=data/…` if `/home` lists
  `/home/bob` as a writer, and it can **never** carry a `Members` or `Epoch`
  entry of that space, listed or not.
- **A guest or relay device of the owner holds none of the owner's powers (the
  owner rule's third half, review H1).** In a namespace that declares the role
  layout, the owner's person acts only through devices whose role is `admin` or
  `member`. Before, "owner device" meant a name under `O` and a key `O`'s context
  validates, so a `guest` device (a friend's, for a weekend) or a `node` relay
  of the owner could sign `Members` (add itself or a stranger as reader, remove
  members) and `Epoch` entries, wrote with the owner's implicit write, and was
  granted the key of every epoch, which defeats sealing against the relay. Now
  the judge decides it once, from the context that governs the key
  (`owner_capable` in `Verified`), and the log uses that one predicate for
  admission step 6, the owner's implicit write (a refused entry says
  `NotOwnerDevice` and what to do), a device's own signing (`NotOwner`; a put
  says `NotAllowed`), the owner-log hole check, epoch repair, `change`, the
  grant (`GrantRefusal::NotOwnerDevice`) and a channel's standing. A device with no
  role at all in a role-layout namespace is no owner device either (fail
  closed). **The role layout is read from a signed marker, not inferred:** the
  governing trust context's schema is *authoritative* — the generated namespace
  schema every namespace `ndn-cert` creates carries, signed into the context by
  the root and kept by every update. The `DataRequiresCut` list is not used for
  it: an owner may narrow that list to nothing, which would turn role-less names
  back into owner devices. A namespace without the marker (a flat namespace of
  devices, as small hosts and tests make) has no roles to tell devices apart by,
  and all its devices are owner devices, as before.
- **A member's guest or node device holds no epoch key and no channel standing
  (stage-7 M2).** The exclusion of H1 protected only the owner's own devices: a
  member's `guest` (a friend's phone for a weekend) or `node` relay that opened a
  private space was granted the key in force, kept reading every later entry after
  its certificate lapsed (nothing rotated), and the owner never admitted it and
  cannot see it. Where a person's namespace declares the role layout, epoch keys
  are now granted to her `admin` and `member` devices only, and so is standing in a channel
  (§6.5 condition 2, §11.1). Her guest and node devices still **write** where the
  record admits her (the entries are the person's, §3.8) and are told, by the
  refusal, to read from an `admin` or `member` device. Every key given in such a
  namespace is given by an owner device, which records it (§6.5, stage-7 L7), and
  the record keeps the carried chain and is bounded per person (N1, N2). What
  remains: a key already granted stays known to the device until the next epoch;
  a lapse is judged by each node's clock, so an owner device owes the rotation only
  on the clock and the certificates it holds (carried with the ask and stored with
  the record) and only for the devices it granted keys to; a grantee it cannot
  judge for 5 sweeps in a row owes the epoch too; a flat namespace has no roles to
  tell devices apart by, and is as before.
- **A node serves any certificate it vouched for (accepted residual, review
  I3).** `<D>/32=held/<certificate name>` answers a certificate its validator
  vouched for (§7.6, `Judge::held_certificate`), which lets a prober who names
  a key exactly learn that this node vouches for it, hence some co-membership.
  The prober needs the exact key name, certificates are public, and only
  vouched copies are served (a holder's copy enters only as unverified and
  through the normal walk, so a returned certificate is never accepted outside
  validation). Nothing is added; the note is the record.
- **Migration.** A space stored under an earlier rule has no `rule/<S>` record, or
  one below the current rule (2; stage-7 I5: rule 1 had the role rule alone, and
  keys given before the grant rules to a member's guest or node device, or by a
  device no owner device tracked, stay valid until some unrelated rotation). At
  start, the first time, every held entry of the owner's devices is
  judged again under the new rule: what a guest or node device signed leaves the
  fold and the register (`Withdrawn`, `NotOwnerDevice`), and each device's
  standing is stored in its ledger record (a record without the flag reads as an
  owner device until this judgement runs). An owner device of a sealed space then
  signs a **fresh epoch** before the record is written (guests may already hold
  keys of the epochs in force, and no earlier grantee has a lapse record), and a
  device that cannot sign one records the
  rule at once. Each owner device that opens the space signs one; they merge as
  concurrent epochs do (§5.3).
- **A writer that holds an owner entry above a hole still seals in the fold's
  epoch (FA6, a residual).** A device that holds a later owner entry above a hole
  in the owner's log judges whether it may write by the fold it holds (a put
  never waits on other devices, `p1`) and seals in the epoch that fold names in
  force: a reader an entry in the hole removes can read what that device writes
  until the hole is filled and the epoch repaired, as with any removal that has
  not reached a device yet (`o1`). The removal binds every device that holds it,
  and no key goes to the removed reader once the removal is held (§6.5).

## 10. Register and API

What a space shows is its **register** (§10.1). The host holds two objects: a
`Node`, one device's layer over one store and one transport (§10.2), and a
`Heap`, one space of a node (§10.3; in a process that does not hold the node, an `AttachedNode` and the same `Heap` over an attach link, §16). A reader of a space follows it with `get`, which tells its
values and, when asked, its state (§10.4);
every call that cannot be done says why and what to do (§10.5); the alerts are
what the host decides about (§10.6); a sealed space has rules of its own
(§10.7). The Rust API is the one `crates/app/ndn-heap` exports at its root; a
call's name and signature below are those of that crate.

### 10.1 The register

For each path the register keeps its **heads**: the applied entries that no
other applied entry names in its `after` (§3.5). The **value** of a path is the
head of highest **rank** unless that head is a removal (a Put whose `INLINE` is
empty), and then the path has no value. The rank of a head is its signed-region
digest, then its device name, then its seq, each compared highest first (the
higher device name in NDN canonical order, then the higher seq, wins a tie);
the digest decides and the other two
only make the order total (§1.5).

- **Named last, else highest digest.** A Put whose `after` names the heads of
  its path replaces them whatever their digests are. Two Puts that do not name
  each other, written by two devices offline, are both heads, and every node
  picks the one of highest rank. No date takes part (§1.4); nothing is merged.
- **A removal is a Put** and competes as any head does. A removal that names
  the heads it saw ends them; a removal concurrent with another Put wins or
  loses by rank; a Put written after seeing the removal replaces it whatever
  its digest.
- **`after`.** A Put lists the current heads of its own path, the 8 of highest
  rank when there are more; the rest remain heads until a later Put names them.
  A reader honours a ref only for the entry it names by digest and only at the
  Put's own path (§10.8).
- **A function of the set of applied entries.** Arrival order, duplicates and a
  restart change no head. An entry that an applied entry already names when it
  arrives is never a head. An entry withdrawn (§3.8) leaves what never having
  applied it would have left: the entries it named that no other applied entry
  names are heads again, read from the store by name.
- **Memory and store.** The register holds, per head, a reference, the person of
  its writer, whether it removes and the size of its payload: O(heads), never
  a value. A value is read from the store by its head's entry name when a call
  needs it. It is kept as the `heads/` and `supers/` records of every apply
  (§4.3, §4.4), read back at open.
- **Puts entries.** A head is an applied write **at a path**: `(entry, path)`.
  Each `PUT` of a Puts entry is applied as the Put of that entry at that path,
  with its own `after`, so one entry can be a head of up to 32 paths, and its puts
  never compete with one another (their paths differ). A ref of a `PUT`
  supersedes the named entry **at that put's path only**: a Put whose `after`
  names a Puts entry ends it there and leaves its other paths as they are. Rank
  is the entry's, as for any head. Withdrawing a Puts entry (§3.8) withdraws
  every put of it together, in one batch: each of its paths gets back what never
  having applied it would have left. `get` tells the puts of one entry as up to
  32 `Kept` items, in path order like any listing.
- **What the host is told.** Whenever the head that decides a path changes, a
  `get` stream over it is told it: a `Kept` item with the new value, or a `Kept`
  item with `removed: true` and empty bytes when the deciding head is a removal or
  the path has none left (§10.4).

### 10.2 The node

```rust
impl Node {
    pub async fn start(transport: Transport, device: Name, keys: Arc<SecurityManager>,
                       validator: Arc<Validator>, store: Arc<dyn DataStore>,
                       config: Config) -> Result<Node, HeapError>;
    pub async fn create(&self, space: &Name, share: Share) -> Result<Heap, HeapError>;
    pub async fn open(&self, space: &Name) -> Result<Heap, HeapError>;
    pub fn space(&self, space: &Name) -> Option<Heap>;
    pub fn spaces(&self) -> Vec<Name>;
    pub async fn follow(&self, space: &Name) -> Result<Follower, HeapError>;
    pub async fn flush(&self) -> Result<(), HeapError>;
    pub async fn close(self);
    pub fn shutdown(&self);
    pub fn name(&self) -> &Name;
    pub fn namespace(&self) -> &Name;
    pub fn writer(&self) -> &Name;
    pub fn signatures(&self) -> u64;
    pub fn held(&self) -> u64;
    pub fn revocation_cut(&self, key: &Name, bound: &CutBound)
                          -> Result<CutProposal, HeapError>;
    pub fn suspect(&self, key: &Name, since: Timestamp) -> Result<(), HeapError>;
    pub fn unsuspect(&self, key: &Name) -> bool;
    pub fn suspected(&self, key: &Name) -> Option<Timestamp>;
    pub fn refused_by_revocation(&self, key: &Name) -> Vec<Name>;
    // feature `attach` (§16.12a): hand this node to another holder without ending its handles
    pub async fn demote(&self, config: AttachedConfig) -> Result<AttachedNode, HeapError>;
}
```

The crate exports exactly these, the types they use (`Transport`, `Config`,
`Clock`, `Share`, `Readers`, `MembersChange`, `Members`, `PutOptions`,
`Item`, `EntryId`, `Alert`, `Follower`,
`HeapError`, `NextStep`, `Refusal`, `Cut`, `Timestamp`, `CutBound`,
`CutProposal`) and the host's trust seam (`Adopter`, `Scoping`, §9.4), and,
for `ndn-invite` alone, the sibling surface of §10.9: the node's `NodeHandle`,
which a `Node` dereferences to (a sibling crate holds a handle and the host keeps
the node). The node offers no raw signing: nothing signs octets a caller names
with the device key (a signature over bytes of the host's choosing would be an
oracle for any protocol that frames them like an entry); a channel's ask is signed
under the name channel.md defines (§5 there). The one exception is the
sibling surface (§10.9), which signs a packet only under a keyword an extension
registered and never under one of the core keywords above.

**`Config`** tunes a node; each field's default is what the spec's numbers are:

| Field | Default | Meaning |
|---|---|---|
| `svs` | SVS's reference timing | State Vector Sync settings of every group (§7.1) |
| `clock` | the system clock, ms since the Unix epoch | the time of a marker's `at` and of a cut bound; display only (§1.4) |
| `lifetime` | 4 s (the NDN default) | Interest lifetime of every fetch: the budget of an ask, within which its Interests are expressed again and a late reply to any of them answers (§7.3); under the faulty profile (round trips of up to 3 s) 2 s misses a reply that was on its way |
| `first_look` | 4 s | how long a removal looks for entries heard of and not yet held (§5.6) |
| `window` | 128 | the most asks of one device in flight, node-wide, whatever space or value they are for; at most half of `in_flight`; it starts at 16 and follows what the device answers (§7.4) |
| `in_flight` | 256 (at least `window`) | asks of the whole node in flight, by kind: walks at most three quarters, probes an eighth (§7.3) |
| `settle` | 1 s | the wait for the first group vector at an unclean start (§4.8) |
| `reserve_block` | 1,024 | seqs one durable reservation covers (§4.5) |
| `watch_queue` | 4,096 (at least 1) | changes a `get` stream's kept queue may leave unread before it reads the heads again (§10.4) |
| `heads_read` | 64 MiB (`PAYLOAD_MAX`) | octets of values a stream of every head holds read ahead when the heads of a path change: it reads them in rank order until the next would pass this (the first is always read) and reads on as its reader takes them (§10.3 `get` item 6) |
| `adopter` | none | adopts persons for the spaces that list them (§9.4); with none, their entries wait |
| `holders` | empty | devices the host names as places that keep copies (a repo follower, a NAS): asked for held copies (`<H>/32=held/…`) of the entries and pieces a reader wants, and of the certificates a judgement waits for (§9.1), after the vouched heard members and within the same `RELAYS_ASKED` (8) in all; never granters; never this device (§7.4) |

**`start`** gives a device its layer: it signs with the key `keys` holds for
`device`, keeps the X25519 recipient secret there too (made on the first start,
§6.2), verifies with `validator`, keeps everything in `store`, serves
`device`'s prefix and registers `<O>/32=sync` (§7.1). The namespace of the node
is the one of the trust context governing `device` in `validator`'s keyring: the
person every one of its entries is by. It answers `Local` (next step `FixLocal`,
saying what to fix) for a device with no key to sign as, one whose key is not
named `<device>/KEY/<id>`, one whose name has a keyword or digest component, one
that no held context covers, one whose namespace is not a namespace of plain
components (§1.2), and a store that cannot make what it holds durable. It then
restores every space the store holds, in the order of §4.5, flushes once, and only
then publishes anything. It never waits for another device.

**`create(space, share)`** makes a space whose owner is this node's namespace:
`NotOwner` (`UseOwnerDevice`) for any other owner, `BadName` for a name that is
no space name, `BadRequest` when the space is open here already or when a
sealed space would list more than 256 readers, the owner counted (checked before
anything is signed, §6.3). It signs the
creation (`CREATE`, with `ANYONE` 1 for `Readers::Anyone`) and one `ADD` per
listed person (the owner is implicit, a person listed twice in one role once;
more than 32 operations go in further `Members` entries), then, unless the space
is public, its first epoch (§6.3), signed by the call itself (no task is left
behind to sign it later), and returns after the flush that covers
them (§4.7). An error after the first of them was signed leaves what was signed
in the store, as nothing signed is retracted (§4.6); the space is left. Two
owner devices that both `create` one name make two creations, and the fold keeps
the one of lowest rank (§5.2): a second device `open`s and waits for `ready`.
`Readers::Persons(vec![])` is the owner alone.

**`open(space)`** joins a space made elsewhere, or answers the handle of one
held: it is idempotent, never waits for the network, and a node's start has
opened every space it held already. A space the node follows (below) is
`BadRequest`, saying to close the follower first. **`space(name)`** and
**`spaces()`** answer the spaces open as a member (never a followed one).

**`follow(space)`** makes the node a **carrier**: it joins the group with
counter 0, publishes no vector entry, verifies and stores what it receives,
serves it as held copies (§7.6) and needs no read key; it hands out no `Heap`,
so it reads nothing, a sealed space's entries staying closed to it.
`Follower::held()` is the entries
held of the space; `Follower::close()` leaves the space (what was stored stays,
and the node does not carry it after a restart). A space open as a member is
`BadRequest`: a member carries it already.

**`flush`** waits for a flush covering everything written so far and answers the
sticky store error, if any, as `Local` (§4.6, §4.7). **`close`** is §4.5 rule 4:
it refuses puts that begin after it, drains each publisher, flushes, records
the head of each space that has signed since its start (or started clean) as a
clean close, flushes, and stops; the next start has no hole. It returns when
every task of the node has ended (§4.5 rule 5), so the store is released when it
returns, unless the caller still holds a `Heap`, a `Follower` or a `NodeHandle`.
**`shutdown`**, and `Drop`, stop at once: every `get` stream ends (a state feed too), whatever the
flusher had not made durable is not, and the next start is unclean (§4.9); the
tasks are told to end, and `shutdown` does not wait for them.

`name()`, `namespace()` and `writer()` are the device, its person and the name of
the key it signs with. `signatures()` counts the signatures the node
made (entries and grants); `held()` the entries it holds in every space, copies
of others' and its own; the suite's cost columns read them (§13).
`revocation_cut`, `suspect`, `unsuspect`, `suspected` and
`refused_by_revocation` are §9.5 and §9.8; they act over every space the node
holds.

**`demote(config)`** (feature `attach`; §16.12a) is the mirror of `AttachedNode::promote` (§16.12): when the agent program starts while an app holds the person's node, that process **becomes an attached process of the new holder without its handles ending**. It happens once (`BadRequest` for a second or a racing call), is refused `NotReady` while a dispatcher run that has reached the node is alive and `BadRequest` for a serving that cannot move, swaps every cell behind a handle from the held space to an attached one, closes the node as `close` does (a flush that covers every acknowledged `put`, its channels ended with `END`), **releases its store** through a gate (a directory store is a file lock the next process must take), and returns an `AttachedNode` that is `Lost` until `rebind(link)` reaches the new holder. After it, `NodeHandle::store()` is that gate and not the store the caller passed to `start`.

### 10.3 The space

```rust
impl Heap {
    pub fn name(&self) -> &Name;
    pub async fn put(&self, path: &Name, bytes: Bytes, opts: PutOptions)
                     -> Result<EntryId, HeapError>;
    pub async fn put_merged(&self, path: &Name, bytes: Bytes, merged: &[EntryId], opts: PutOptions)
                            -> Result<Merged, HeapError>;
    pub async fn put_many(&self, puts: &[PutOne]) -> Result<EntryId, HeapError>;
    pub async fn kept(&self, path: &Name) -> Result<Option<Item>, HeapError>;
    pub async fn kept_all(&self, path: &Name) -> Result<Vec<Item>, HeapError>;
    pub async fn kept_entry(&self, id: &EntryId, path: &Name) -> Result<Item, HeapError>;
    pub async fn earlier(&self, id: &EntryId, path: &Name) -> Result<Vec<EntryId>, HeapError>;
    pub async fn forget(&self, which: Forget, allow_last_copy: bool)
                        -> Result<Forgotten, HeapError>;
    pub fn get(&self, what: Select, opts: GetOptions) -> Result<Items, HeapError>;
    pub async fn emit(&self, path: &Name, bytes: Bytes, opts: EmitOptions)
                      -> Result<(), EmitError>;
    pub async fn serve(&self, prefix: Name, handler: impl Handler)
                       -> Result<Serving, ServeError>;   // query.md §3.1; a held heap answers at once
    pub async fn verify_answer_proof(&self, proof: &[u8]) -> Result<VerifiedAnswer, ProofError>;   // query.md §10.1
    pub fn members(&self) -> Members;
    pub fn ready(&self) -> bool;
    pub fn holds_epoch_key(&self) -> bool;
    pub fn applied(&self, id: &EntryId) -> bool;
    pub async fn change(&self, c: MembersChange) -> Result<EntryId, HeapError>;
}
pub struct PutOptions { pub durable: Option<bool>, pub pieces: bool }
pub const ASKED_MAX: usize = 16;    // the superseded values `kept_entry` keeps owed at once (§8.5)
pub enum Forget { Entries(Vec<EntryId>), Below { path_prefix: Name, keep_last: u32 } }
pub struct Forgotten { pub entries: Vec<EntryId>, pub pieces: u64, pub last_copy_risk: bool,
                       pub more: bool }
pub const FORGET_MAX: usize = 64;   // the most values one `forget` names or forgets
pub const FORGET_VISIT_MAX: usize = 256;   // the most entries one `Forget::Below` call reads
pub struct Merged { pub id: EntryId, pub open: Vec<EntryId> }   // `open`: the heads of the path other than `id`, as of the put
pub const MERGED_MAX: usize = 8;    // the most heads one entry names (`AFTER_MAX`, §3.5)
pub struct Item { pub path: Name, pub bytes: Bytes, pub by: Name, pub writer: Name,
                  pub id: EntryId, pub as_of: Option<Duration>, pub heads: usize }
pub struct EntryId { pub device: Name, pub seq: u64, pub digest: [u8; 32] }
pub struct Share { pub readers: Readers, pub writers: Vec<Name> }
pub enum Readers { Anyone, Persons(Vec<Name>) }
pub struct MembersChange { pub add_writers: Vec<Name>, pub add_readers: Vec<Name>,
                           pub remove: Vec<Name> }
pub struct Members { pub owner: Name, pub writers: Vec<Name>, pub readers: Readers }
pub enum Select { Path(Name), Prefix(Name) }
pub struct GetOptions { pub kept: bool, pub heads: Heads, pub live: Live, pub modes: Modes,
                        pub trust: Trust, pub congestion: Congestion, pub ask: Option<Ask>,
                        pub state: StateNotices }
                        // kept: true, Heads::Winner, Live::Emitted, ask: None, state: NONE by default; `Clone`, not `Copy`
pub struct StateNotices { pub members: bool, pub alerts: bool }   // Copy; consts NONE (default), MEMBERS, ALERTS, ALL; `|`
pub enum Heads { Winner, All }      // `Winner` (the default) is what `get` always told; `All`: every head of a path
pub const HEADS_MAX: usize = 64;    // the most heads of one path an `All` stream tells
pub struct Items;   // Stream<Item = Result<Got, GetNotice>>; next, next_batch, caught_up, hello_seen
pub struct Got { pub path: Name, pub bytes: Bytes, pub by: Name, pub writer: Name, pub kind: Kind }
#[non_exhaustive]
pub enum Kind { Kept(Kept), Emitted(Emitted), Answered(Answered) }   // Answered: a query's answer, never an entry (query.md §3.2)
#[non_exhaustive]
pub struct Kept { pub id: EntryId, pub as_of: Option<Duration>, pub removed: bool,
                  pub winner: bool, pub supersedes: Vec<EntryId>,
                  pub heads: usize }   // `Kept::new(id)`: winner, one head, nothing superseded
#[non_exhaustive]
pub enum GetNotice { Lagged { missed: u64 }, Withdrawn { id: EntryId, why: Refusal },
                     WithdrawalsMissed { missed: u64 },
                     LiveEnded(LiveEnd), KeptEnded { why: String },
                     Retracted { writer: Name, from: u64, to: u64 },
                     HeadsEnded { path: Name, ids: Vec<EntryId> },
                     HeadsCapped { path: Name, hidden: u32 },
                     QueryFailed { server: Name, why: QueryError },
                     AnswersDone { asked: u32, answered: u32, refused: u32, failed: u32, silent: u32, not_asked: u32 },
                     Members(Members), Epoch(Option<(EpochId, bool)>), Ready(bool), EpochKey(bool),
                     Alert(Alert),   // the last five: `GetOptions::state` (§10.4), never on the attach wire
                     HolderChanged }   // an attached `Heap`'s kept feed was reopened on a new holder: told before the
                                       // first reopened item; the app's own notice, never on the attach wire
```

**`serve` and `GetOptions::ask`** are not part of the log: a handler on a writer's device
answers a query by name, to the asker alone, and **no answer is an entry**, stored, cached or
anyone's current value. `Kind::Answered`, `GetNotice::QueryFailed` and
`GetNotice::AnswersDone` carry what a query yields through `get`; the API, the names
(`<D>/32=query/<digest>`, the keyless `<D>/32=seal`), the TLV block 0x06C0–0x06FF, sealing in a
sealed space, the server's judging and the verification of an answer's proof are in [query.md](query.md).
A query takes one of two paths, chosen per server by `Ask::via` (`QueryPath::{Auto, Signed, Channel}`):
the signed path above, or the **channel path** (query.md §15), in which one signed ask makes an `Ask`
channel session ([channel.md](channel.md) §3.7) and each query after it is a sealed `QUERY` frame up and a
sealed `ANSWER` frame down, with no signature and no TLV of this layer; `Answered::via` says which (`Signed` or `Sealed`).

A `Heap` is a cheap handle, `Clone`, on one space of one node: a **space cell** whose backend is the space this process holds (`HeldHeap`, which the rest of this section describes) or, in a process that does not hold the node, an attached space (§16.10); the cell is what lets a promotion swap the backend under live handles (§16.12). `Item.by` is the
person of the writer (the namespace of the held context that governs its device's name, §9.1),
`Item.writer` its device, `Item.id` the entry (its digest is the signed-region
digest, §1.5). `Item.as_of` is `None` in every item this layer hands out; a read
of a past state does not exist. `Readers::Persons` and `Members.writers` list
the owner first and the rest in NDN canonical order.

**`put(path, bytes, opts)`** is the one write. Its promises:

1. *What `Ok` says.* The entry is signed by this device's key, chained to the
   one before (§3.6), stored in **one** batch with its records and, for a value
   in pieces, its pieces (§4.4), applied to the register, and handed to the
   in-order publisher: `kept` on this node answers the value and every `get`
   stream of this node has been told (a value in pieces: once its pieces are whole
   here), before `put` returns, and the entry is served and announced as
   soon as the publisher releases it (§4.6, §7.6). The `EntryId` names the
   entry.
2. *It never waits for the network.* No peer, group, fetch or notice is
   waited for, ever. It waits for the disk in two cases only: the seq it signs
   is above `R_durable` (the reservation's flush is awaited, §4.5), and
   `durable` (below).
3. *`durable`.* With `Some(true)` it returns after a flush that began after the
   write returned (§4.6); with `Some(false)` it does not wait; with `None`
   it is `true` exactly when the space's observed sync state holds no device but
   this one (nobody else can hold the entry yet) and `false` otherwise (§4.7). An
   `Ok` without `durable` does **not** say the entry survives a power loss, nor
   that any device holds it: a power cut can take the entries signed since the
   last completed flush that no peer fetched (§4.9), and a process kill takes
   none that returned.
4. *`Err` before the entry is signed* signs nothing. `Err` from the flush that a
   `durable` put waits for (`Local`, the disk's reason, §4.6) comes **after**
   the entry was signed, stored, applied and announced: it is not retracted, the
   caller simply has no `EntryId`, and a put again writes a second entry.
5. *Empty `bytes` removes the path* (§3.2). A value of 1,024 octets or fewer
   travels inline; one of 1,025 to 6,144 inline too, unless `pieces` is true;
   a larger one up to `PAYLOAD_MAX` (64 MiB), or a `pieces` one, is sealed whole if
   the space is sealed, cut into pieces and written with its entry (§8.4); a
   put that moves the seq or the epoch in force while it cuts does it again.
   `pieces` changes nothing for a value of 1,024 octets or fewer (the band of
   §3.5 makes it `INLINE`) or over 6,144 (always in pieces).
   `Local` after `Node::close` began.
6. *A sealed space seals* in the epoch in force and in no other (§6.4).

It refuses with: `BadName` (a path that is not 1 to 8 generic components of 200
octets in all, counted with their TLV headers: the codec's one definition,
§3.3), `TooLarge` (over `PAYLOAD_MAX`; the entry's own limits, §3.1), `NotReady`
(the space's creation is not held yet; or, sealed, no epoch is in force or its
key is not held, §6.4: ask again), `NotAllowed` (carrying `why` and `refused`,
the right refused, here `Access::Write`; a refused read names `Access::Read` and
its words never say "write"; a follower refused a channel or a query names
`Access::TakePart` ("may not take part in", wire word `take-part`: it can still
read), and an attached app refused a create or join over its cap names
`Access::Make` ("may not make or join a space under /", wire word `make`; a join the
introduction refused for good is `HeapError::Introduction`, §16.6, never this); `AskOwner`:
this device's person is no writer, or, in a sealed space, a writer that is no
reader and so can never hold the key, §10.7), `Refused` (`AskOwner`: this
device's own key is revoked by a context held here, `Untrusted`, or marked
suspected, `Suspected`, §9.8: it signs nothing), `Local` (the disk, the keys, or
a closing node). It never refuses for what a peer holds.

**`put_merged(path, bytes, merged, opts)`** is `put` for a library that merges
concurrent writes itself. `put` names, as the entries it supersedes, **every head of the
path this device holds when it signs** (at most `MERGED_MAX`, §3.5), so a library that read
the heads A and B, merged them and put while C arrived in between would supersede C without
having merged it: a silent lost edit. `put_merged` names **exactly** `merged`, sorted and
without repeats, and nothing else: C stays a head, the next `get` of every head tells it, and
the library merges again. The names are checked and signed under the one lock that
signs, so the check and the register are one step. `Merged.id` is the entry; `Merged.open`
is the heads of `path` other than `id` as of that step (empty: the put left a single head).
Everything else is `put`'s (an empty `bytes` is a removal that is a head and names
`merged` the same way; a value in pieces, `durable`, the sealed space's epoch).

It refuses, before it signs anything, with `BadRequest` (`FixRequest`) for more than
`MERGED_MAX` distinct ids, for an id that is an applied entry at another path (the
refusal names that path) and for an id that is an applied entry that writes no path (a
Members or Epoch entry); the path of an id is read from the entry itself, never from the
register's heads, so the refusal is the same whether or not the entry is a head now. It
refuses with `NotReady` (`RetryLater`) for an id that is not an
applied entry here (not held yet, refused, held closed for want of a key, outside a cut:
`applied(id)` is false): read the heads again. An id that **is** applied at `path` and is
no head any more (something superseded it) is accepted and has no effect: whatever
superseded it stays a head, concurrent with the new entry, and the library sees it. It
cannot name an entry of another path or one that is no write, so it cannot supersede
unrelated data, and naming
fewer heads leaves more heads, never fewer: it cannot hide another writer's edit.

**`put_many(puts)`** writes 2 to 32 distinct paths as **one** Puts entry (§3.5): one
signature, one batch, applied, withdrawn and refused whole. Each
`PutOne { path, bytes, merged }` is one put: `merged: None` supersedes the heads of that
path held when it signs (as `put`), `Some(ids)` exactly `ids` (as `put_merged`, with its
refusals, judged per path). One entry names at most 64 refs (`PUT_REFS_MAX`): the `Some`
puts' are taken first, and what is left is **spread over the `None` puts by rank** (the
winner of every path, then the second head of every path, and so on); a head left out
stays a head, as for a `put` over more heads than it names. An empty `bytes` removes that
path. It returns the entry, which
each path's `Item::id` then names. It refuses before it signs anything: `BadRequest`
(`FixRequest`) for fewer than 2 or more than 32 puts, for two puts at one path and for
`Some` merges naming more than 64 refs in all; `BadName` for a path the codec refuses; and `TooLarge` (`FixName`) for a
value over 6,144 octets (each value is carried in the entry: write a larger one with `put`)
and for puts that do not fit one entry (`ENTRY_MAX`, and `SEALED_MAX` in a sealed space):
**split them over several calls**. Durability is `put`'s with `PutOptions::default()`: it
waits for the flush only when the space has no peer. Atomic within the space only: an act
over two spaces is two calls, and the caller orders them.

*More than eight heads.* An entry names at most `MERGED_MAX`, so a fork of `N` heads is
merged in `⌈(N-1)/7⌉` rounds: the library merges eight heads, then the `open` ones and
its own merge (12 heads: eight, which leaves five heads; then those five).

*The library's contract* (documented, not enforced): (a) merge **deterministically**: the
same heads give the same bytes, in whatever order they are read and on whichever replica;
(b) with the heads `S` read and their merge `R`, **put only if some head's bytes differ from
`R`** (then `put_merged(R, S)`); if every head already holds `R`, write nothing. Two
replicas that both merge A and B each put an entry of bytes `R`; a library that merged
whenever it saw two heads would merge those two forever. With the rule the two equal
heads stand (the winner is the same on every replica, §10.1) and nothing more is
written.

**A value read says how many heads its path has.** Every `Item` (`kept`, `kept_all`,
`kept_entry`, a watched change) and every `Kept` of a `get` carries `heads`: how many heads the
path had when it was read or told, this one among them (0 for a removal the register holds no
head of any more). **More than 1 says writers wrote concurrently**: the value is the head of
highest signed-region digest (§10.1), a deterministic but arbitrary winner and not a merge,
and the others are read with `kept_all` or a `Heads::All` stream. In `Heads::Winner` a later
head that does not win is not told, so the count is that of the moment of telling; a reader
that must see every concurrent write uses `Heads::All`. Over an attached link the count
crosses as `A_ITEM`'s `0x88 heads`, even so that a reader that does not know it skips it.

**`kept(path)`** reads what this node holds and never waits for the network:
`Some(item)` the value, `None` for a path that has none or was removed. Stale,
never wrong (§1.3 invariant 5): a path the node has not caught up on answers
what it holds. `Unavailable` (`RetryLater`) answers for a value in pieces that is
not whole here yet (§8.6); it is being fetched. `Sealed` (`AskOwner`) answers
when the space is sealed and this node's person is neither the owner nor a
listed reader. While any entry of a sealed space is held closed (its epoch key
has not arrived, so its path is unknown and no answer would be complete, §6.4)
`kept` answers `NotReady` (`RetryLater`) to a reader that is entitled to every
key it lacks, the keys being on their way by the grant pull (§7.8), and `Sealed`
otherwise.

**`kept_all(path)`** is the point read of every head of `path`, the winner first: the
heads the register holds now, each an `Item` (a removal that is a head has empty `bytes`,
and `put_merged` names it like any head), as `kept` reads the winner and with the same
refusals (`Sealed`, `NotReady` while an entry of a sealed space is held closed, §6.4). It
returns every head, also past the `HEADS_MAX` a stream tells. `Unavailable` (`RetryLater`)
answers for a head whose value in pieces is not whole here: a head that does not win is
gathered only while a `Heads::All` stream is open (the others are fetched as winners), so a
library that merges large values opens one.

**`kept_entry(id, path)`** reads the value that the applied write entry `id` wrote at
`path`, whether or not it is still a head: a superseded value, from what this node holds.
An inline value answers at once from the held entry, with no network; a removal is an
`Item` with empty `bytes`. A value in pieces answers once it is whole here (§8.6);
until then `Unavailable` (`RetryLater`), and the ask owes its pieces in the `asked`
set (§8.5: at most `ASKED_MAX`, 16, the oldest dropped; gathered while the caller keeps
asking). Refusals: `Sealed` (`AskOwner`) for a person outside a sealed space's audience;
for an entry held closed or whose epoch key is not held (its path is inside the
ciphertext, §10.7) what `kept` answers then: `NotReady` (`RetryLater`) to a reader entitled
to the keys it lacks, `Sealed` otherwise; `NotReady` (`RetryLater`) for an id that is not
an applied entry here (not held yet, refused, waiting); `BadName` (`FixName`) for a path
the codec refuses; `BadRequest` (`FixRequest`) for an applied entry that writes nothing at
`path` (a Members or Epoch entry, or another path). For a Puts entry `path` picks the put.

**`earlier(id, path)`** is the history step: the `after` refs of `id`'s write at `path`
(an entry's own, or for a Puts entry the put's at `path`), at most 8, as signed, read from
the held entry with no network. A caller walks back by calling it on each ref it gets
and reads each value with `kept_entry`; how far back and when is the caller's policy.
A ref names an entry that may not be held or applied here (then `kept_entry` answers
`NotReady`). Its refusals are `kept_entry`'s.

**`forget(which, allow_last_copy)`** forgets the pieces of superseded values (§8.8), in one
store batch, and answers what it dropped: the entries whose pieces it forgot, how many pieces
it removed, `last_copy_risk` and `more`. A value this device wrote while the node names no
holder refuses the call unless `allow_last_copy` (§8.8 rule 6).
`Forget::Entries(ids)` names 1 to `FORGET_MAX` (64) applied write entries, each written
in pieces; all are forgotten or none: `BadRequest` (`FixRequest`) for an entry whose value
is the value of a head held here (**"this is a current value"**: write over it first), for
an `INLINE` value (it is inside the entry), for a Members or Epoch entry, and for no ids or
more than 64; `NotReady` and `Sealed` as `kept_entry`. An entry forgotten already is listed
again with nothing removed.
`Forget::Below { path_prefix, keep_last }` walks back from the heads of every path under
`path_prefix` (the empty name: every path), in name order, by each entry's signed `after`
at the path (as `earlier`), keeps the nearest `keep_last` superseded versions of each path
(an inline one counts) and forgets the pieces of the older ones written in pieces, skipping
the ones forgotten already. **Its work is bounded per call:** it forgets at most
`FORGET_MAX` values and reads at most `FORGET_VISIT_MAX` (256) entries (a path looked at
counts as one), taking the log's lock for one entry at a time (an entry never changes), so
no call holds the lock for long whatever the history. When it stops at the bound it
answers `more`, keeps where it stopped (in memory, one walk per space) and the next call
with the same `path_prefix` and `keep_last` goes on from there; a call with others starts
again. The caller calls again while `more` (a walk that reaches its end answers `more`
false and the next call starts from the heads again). What the walk chose is checked
against the heads again as the batch is applied (§8.8). The walk keeps the ids it met on
the path it is walking (memory proportional to that path's history). A ref the walk cannot
read (not held, not applied, closed) ends that branch. Refusals: `BadName` for a prefix the
codec refuses, `Sealed` for a person outside a sealed space's audience.

**`get(what, opts)`** is the one stream of the space: its kept values and their
changes merged with the emissions of its channels ([channel.md](channel.md)
§17 states every rule exactly). It is synchronous and does no network I/O;
when it returns the kept feed and, with `Live::Emitted`, the emission sink
are registered, so nothing after the call is lost. Each item says what it is
(`Got.kind`): **`Kept`** is the register's head of a path (`Kept.id`, durable,
signed, `removed: true` with empty `bytes` for a removal), **`Emitted`** is an
ephemeral message of a channel, a remote sender's or this node's own (item 9), and is
never the current value of a path.

1. *Order.* The kept listing first, always: every path under `what` with a
   value, in path order (§10.4); `Items::caught_up`
   resolves once it was yielded. Emissions that arrive during the listing come
   after it. Then the kept changes and the emissions alternate fairly, neither
   starving the other, with no order promised between the two. Kept items are in
   the order the register applied the changes, never an older value of a path
   after a newer; emitted items are in the mode's order.
2. *Duplicates.* A path both put and emitted gives two items, one `Kept` and one
   `Emitted`, never merged or deduplicated; no emission is suppressed by a put. A
   kept entry is given once per `Items`, also after a lag. A `stand` replay is
   `Emitted` with `stands`. An application takes `kind` as the authority: `Kept`
   is durable and signed, `Emitted` is not.
3. *A slow reader never loses a kept value.* The kept queue holds
   `Config.watch_queue` changes and the stream is never told it lagged: when it
   overflowed, the
   stream reads the heads again under the space's lock, in the step that
   forgets what was dropped, and gives every path's current value it did not
   give (and a removal for a path it gave that has none now). A path that changed
   several times meanwhile is given its latest value; the intermediate ones are
   skipped by state: `get` gives the current value of each path, not the history. An emitted queue
   follows the mode (channel.md §17.5): `Latest` keeps the newest per name and tells
   `Lagged` past its bound, `Reliable` and `Window` stall the sender (`Block`) or
   drop the oldest and tell `Lagged` (`Drop`).
4. *`by` and `writer`.* For `Kept`, the writing device and the person of the
   trust context that validated its key; for `Emitted`, the sender's device and
   its person as judged when the session was set up: the person the channel
   belongs to, not proof that this frame came from that device. `Emitted::verified`
   says whether a signed checkpoint listed the frame before it was given (always
   `false` for `Trust::Prompt`; channel.md §17.6, §13.12 item 31).
5. *Entries refused after the fact* are told `GetNotice::Withdrawn { id, why }` for **every**
   applied entry refused (§3.8) at a path under the stream's selector, whether or not this
   stream told it: a stream whose value of
   a path a later one superseded still hears that the older was refused (a thief's two notes,
   the second over the first, each withdrawn by the cut), and a stream that never held the
   entry drops nothing and ignores it. The notice names no path, but the entry it names wrote
   one when this device can say it (`Change::Withdrawn` carries it): an entry at a path the
   selector excludes is not queued to the stream (it could not have held it, and a flood of
   them must not make it read again, §10.4), and one whose path is not known (a members or
   epoch entry, a sealed write whose epoch key is no longer held) is told under any selector,
   to every kept stream of the space (a reader of the space is told the id and the
   reason, no content), so a consumer that must see each refused entry (an audit, or code
   that drops what it derived from each) is told each of the paths it selects. The entry the refused one superseded
   returns as the next `Kept` when it was this stream's value. A queue that overflowed
   drops the withdrawals it cannot hold and tells how many: `GetNotice::WithdrawalsMissed
   { missed }` (§10.4, a slow reader; not `Lagged`, which a reader of kept values is never
   told). A feed that ends
   because its reader was removed tells, first, the withdrawals still queued of the entries it
   had told and still holds as told (§10.4). The members and the alerts are not data and
   are not given by a kept `get`: `StateNotices` asks for them (item 11, §10.4).
6. *`heads: Heads::All`* tells every head of a path, not the winner only: the first
   listing is, per path in path order, **every head in rank order** (§10.1: the winner
   first), each its own `Kind::Kept` with `winner` (whether it was the winner when told: a
   snapshot, as another head may outrank it later; `kept` reads it now) and `supersedes`
   (below); a removal that is a head is told with `removed: true`. After that each
   change of a path's set of heads is told: **every head the stream does not hold as told
   is an item**, whether or not it wins, and a head that is superseded, withdrawn or no
   longer among the `HEADS_MAX` (64) of highest rank leaves the stream's set. It tells
   heads, not history: a superseded entry is never told. A path with more than `HEADS_MAX`
   heads is told with its 64 of highest rank and a `GetNotice::HeadsCapped { path, hidden }`
   says how many are not (when that number changes), so a gap is never silent. *What a
   stream costs does not grow with the number of heads of a path*, which the register does
   not cap (a writer makes one head per entry it signs without naming the others; the
   register keeps a reference per head, §10.1): the change the register reports and the event
   a stream queues hold the 64 heads of highest rank and how many there are in all, not every
   head (so a queue of `watch_queue` events holds at most 64 head references each); the
   values of the heads told are read in rank order and at most `Config::heads_read` octets
   ahead (the first one always, whole), the rest as the reader takes what was read, so
   64 values of 64 MiB are never held at once; and the pieces of a head that does not win are
   fetched only for the 64 told (a head that rises into them is fetched then), not for the
   heads beyond them. `kept_all` reads every head, also past the 64, and for those that
   are values in pieces not whole here it asks for the pieces when it answers
   `Unavailable`, while a stream of every head is open.
7. *`supersedes` is stream-relative.* It lists the heads **this stream had told at the
   path** that are no longer heads once this item applies, whatever chain of entries lies
   between (a head `M2` that superseded `M` that superseded `A`, told to a reader that never
   saw `M`, lists `A`, not `M`). It is on the first new item of the change. A library keeps
   `id → value`, deletes `supersedes`, inserts the item, and is never left holding a head
   the register no longer has. A head that leaves with no new head to carry it (a withdrawn
   entry with nothing to restore; an entry that arrives already superseded and supersedes
   a told head) is told as `GetNotice::HeadsEnded { path, ids }`, after the `Withdrawn` of
   the entry (item 5); a superseded entry that **returns** (its
   superseder withdrawn) is told again, as an item that supersedes the withdrawn head,
   because the stream no longer holds it. A value in pieces that is not whole here is told
   when its last piece is held, and what it supersedes with it.
8. *`Heads::Winner`* (the default) takes the path above and is unchanged: the same items,
   `winner: true` and an empty `supersedes`, no head notice, and nothing is queued, read
   or fetched for heads it did not ask for (the register reports a path's head changes
   only to the streams that asked for every head). A stream that overflowed reads every
   head again, instead of every winner, and tells what it did not tell: it loses no head.
   `Kept` and `GetNotice` are `#[non_exhaustive]`: build a `Kept` with `Kept::new(id)`, match
   a `GetNotice` with a wildcard arm.
9. *A node's `get` yields its own emissions.* A message this node `emit`s is given, in
   process and before it is sealed, to the `Items` of this node whose selector and
   modes take it (channel.md §17.11): with no receiver, no carrier and no forwarder,
   the node asks no session of itself and needs none. It follows the mode as a
   remote sender's does (`Latest` the newest per author slot and path, `Reliable` and
   `Window` in order with `Block` holding the `emit` until the reader has room and `Drop`
   discarding the oldest and telling `Lagged`), its `author` is this node's device and
   person, `Emitted::slot` is the channel's author slot (0 for the node itself), and
   `Emitted::verified` is `true` at once, for `Trust::Prompt` and `Trust::Verified`
   alike: the node made it and it never left the process. The reader's queue is bounded
   as charged (1 MiB: payload and 64 an entry; a message that does not fit waits for
   room, one over the bound is taken alone), a payload of at most 16 KiB is copied so a
   slice never pins a larger buffer, and a `Block` reader that nothing reads holds every
   emission of its space and mode: read the `Items` in another task or in the same
   `select!`, or open the `get` with `Congestion::Drop` (channel.md §17.11 items 9 and 11,
   §13.12.1).
10. *Author slots.* One device may have several authors in one (space, mode), each its
   own channel named by a slot (channel.md §3.8, §17.6): **one `Items` takes every slot
   of a sender**, with no order between slots (`Reliable` and `Window` in order within a
   slot, `Latest` coalesces per slot and path, `Lagged` is per slot). `Emitted::slot`
   says which of the device's authors wrote an item (a number the device chose, never
   an app: `author` is unchanged, the device and its person), `(slot, seq)` is the
   identity of an emission, `GetNotice::Retracted { writer, slot, from, to }` names the
   slot, and a slot that ends while another of the sender goes on is told
   `GetNotice::AuthorEnded { writer, slot, reason }`; `LiveEnded` is told when the last
   slot ends. A device has at most 8 live slots per (space, mode), its own node's slot 0
   counted whether it is live or not (so at most 7 of apps); a receiver holds at most 8
   sessions per sender, always within the slots of the sender's newest signed answer: a slot
   the answer no longer lists ends as if the sender had closed it (`AuthorEnded` with
   `EndReason::Closed`). A slot of an app has no idle expiry: its holder closes it. A sender
   with one slot tells exactly what it told before slots.
11. *State notices* (`GetOptions::state`, §10.4). With `StateNotices::MEMBERS` the stream tells
   `Members`, `Epoch`, `Ready` and `EpochKey`, the values `members()`, `epoch()`, `ready()` and
   `holds_epoch_key()` answer, **first** (after the kept listing, `caught_up` unaffected) and
   then each as it changes, coalesced to the latest of its kind; with `StateNotices::ALERTS` it
   tells the standing and refused alerts first, then each alert as it is raised, and
   `Lagged { missed }` for the alerts it dropped when it left 64 unread. A put tells none of
   them. A `get` that asks for nothing else (`kept: false`, `live: Live::Off`, no `ask`) is a
   **state feed**: it ends only when it is dropped, when the node stops or when the space is
   left. A space with no such stream does no work for it.

`get` refuses with `BadRequest` for `kept: false` with `Live::Off`, no `ask` and no `state` (it
asks for nothing), `NotAllowed` for `Live::Emitted` on a space this device only follows
(it may read kept values with `Live::Off`), and `Sealed` for kept values or state notices of a
sealed space whose audience does not list this device's person (also a member
removed since, for kept values). `put` and `emit` need a writer, `get` a reader or a writer.

**`members()`** answers who the space lists now,
from the fold (§5.4), the owner first; it never waits. **`ready()`** says the
first catch-up is done: the space's creation is held and everything heard of
is held (§7.4). A host that opens a space made elsewhere waits for it before it
reads `members()`, and before any call that answers `NotReady` for the creation. A host that
keeps a view of them asks `get` for their notices (§10.4) instead of reading them again.

**`holds_epoch_key()`** says whether a `put` seals now instead of answering
`NotReady` while the key of the epoch in force is asked for (§6.4, §6.5): the
node holds that key, or the space is public and needs none. It is `false` while
the creation is not held and, in a sealed space, while no epoch is in force. The
owner's devices each sign an epoch for the readers they see, and the greatest is
in force (§5.3 rule 6), so the epoch in force of a device can change when it
learns of another owner device's epoch, and the key of the new one comes by a
grant (one exchange). A host that is to write while cut off from the others waits
for this before it goes offline, and a `put` made when it is `true` is not
answered `NotReady` for the key unless the epoch in force changed since. It reads
the space's records under the space's lock and never waits.

**`applied(id)`** says whether this node has applied the entry `id` (an
`EntryId` from `put`, `change`, an `Item` or a peer): it holds exactly those
signed bytes (the digest is the signed-region digest, §1.5), verified and
chained to its writer's log, and admitted it (§3.8): the writer's person was a
member, inside the cut if removed, and the entry was neither refused, waiting
on a removal cut, held closed for want of its epoch's key, unreadable, nor
withdrawn since (§3.8, re-check). An entry never held, or held as other bytes
at its name, is not applied. Every applied entry counts, one a later write
superseded too: `kept` shows only the heads, `applied` is how a host (or the
suite's "device D holds entry E") sees the entries below them. It reads the
space's records under the space's lock, never waits for the network or the
disk's flush, and is not a durability statement (§4.9).

**An attached `Heap`** (feature `attach`: the process does not hold the node and its calls cross a
link to the one that does) is the same type with the same methods; the differences are these.
`members`, `members_known`, `ready`, `epoch`, `holds_epoch_key`, `owner_device`,
`started_unclean`, `rolled_back` and `rollbacks` answer from a **state mirror** (the last
`SPACE_STATE` the holder pushed, which it sends before the answer to a call that changed it, so
`change(..).await` then `members()` shows the change). **`applied(id)`** answers for the entries
the holder *told this handle were applied* (the answer of its own `put` or `change`, an item its
`get` gave, a head `kept` or `kept_all` read), at most the latest 8,192 per space: it is `false`
for an entry that is applied and that this handle never heard of, and for one older than the
latest 8,192 it heard of. `kept` and `kept_all` are a round trip to the holder, not a local
read. A write the grant forbids (a read-only grant) is refused in the app with the holder's own
words and sends nothing; a value over 64 MiB is `TooLarge` before any octet is copied. A call
the holder does not answer in one second closes the link and answers `Local` (a durable `put`, `create` and `join` are not held to one second: §16.10); a call in flight
when the link is lost answers `NotReady` (next step `RetryLater`; a write, `change`, `create`,
`join` or `invite` may or may not have been applied, and the words say to read it with `kept`
before writing again; a read in flight says it changed nothing and is not resent), and later calls
answer `NotReady` ("the holder is being reattached (retry)") until the holder is reached
again (`AttachedNode::rebind`, §16.11; when this process becomes the holder instead, `promote`, §16.12). **`get`** returns the same `Items`: the kept listing, the changes and their notices are
the holder's held `get` streamed (§10.3 items 1 to 8 are the holder's own), a slow reader is
never told it lagged (the app-side queue, bounded by `Config::watch_queue` changes and by
octets, drops what it cannot hold and reads the kept values again from the holder, giving what
it did not give and a removal for a path it gave that has no value now), an `ask` runs at the
holder and its answers arrive as `Kind::Answered` items, and `GetOptions::state` is told from
the mirror (`Members`, `Epoch`, `Ready`, `EpochKey` at start and at each change, **never**
`Alert`: an attached heap has no alerts). **`GetNotice::HolderChanged`** is told, before the
first reopened item, when the kept feed is reopened on a new holder (and when this process is promoted). **Emissions on an attached heap are delegated channels (R9, §16.5.4 to §16.5.7):** `emit` runs in the app, which seals under a key the holder issued, writes a ring of its own and has the holder sign each checkpoint; `live: Live::Emitted` gives the app's own emissions in process and, through a listener at the holder, the sessions the holder names (a sibling app, the holder's own channel, a remote sender through a relay ring). Both need the holder's `DispatcherLimits::delegate` and a ring host the app attached (`AttachedNode::attach_ring_host`); without them `emit` answers `Local` or `FixRequest` with words that say what to do, and a `get` for emissions is told `LiveEnded(NoPath)` with the holder's refusal. A `get` that asks for nothing at all is `BadRequest`. A refusal the holder makes of the stream (a grant that does not name the space)
comes in the stream, as `KeptEnded` for the kept part and as a failed query for the answers.
**`serve`** waits for the holder's first answer and returns its refusal (`Overlap` with another
app's prefix, `TooMany`, `NotWriter`); the handler runs, over the link, for each question the
holder forwards (a query of at most 2,048 octets, an answer of at most 65,536: a longer one is
not sent, and the asker counts the server silent). What crosses for each call, what each answers and the rules of the link are §16.
Measured over the in-memory loopback (release, median of 5 rounds; no socket, ring or memfd, so
this is the codec, two tasks and two queues and not a real link's cost), held against attached:
`put` of 16 octets 63 µs against 118 µs, `kept` 4 µs against 26 µs, a 64 KiB `put` 258 µs
against 331 µs, a 64 KiB `kept` 94 µs against 129 µs, and a listing of 10,000 paths through
`get` 59 ms against 108 ms (1.8 times: under the factor of three at which a batched `ITEMS`
record would be considered, so none is defined).

**`change(c)`** edits who the space lists and only an owner device signs it:
`NotOwner` (`UseOwnerDevice`) from any other, including a device under the
owner's name that is of another person (§9.9). The operations are the
removals, one `REMOVE` per standing `ID` of each person removed (from both
roles), carrying the tips this device holds of that person's devices, collected
within `first_look` (§5.6), then the additions, a person already standing in a
role skipped; at most 32 operations to an entry, more in further entries. When the
change leaves a sealed space without an epoch for exactly its readers a new
`Epoch` is signed (§6.3). It returns the last entry's `EntryId` after the flush
that covers everything signed (§4.7), `BadRequest` when nothing was to be
signed or when a sealed space would list more than 256 readers, the owner
counted (checked before anything is signed, §6.3), and `Refused` as `put` does
for a revoked or suspected own key. A reader's addition names the epoch in
force (§6.6, `ADD`'s `EPOCH_ID`): the reader is in that epoch's audience, is
granted its key and
reads its history, and the space stays complete with no new epoch; a writer's
addition names none. The call has no way to name an earlier epoch.

### 10.4 Following a space

A space is followed with `get`, which tells what it holds (its kept values) and, when asked,
what it says of itself (its members, epoch, readiness, key and alerts, as **state notices**). There
is no other stream and no separate wake: the verb that told changes, members and alerts in one
(`watch`, with `Change`, `Changes` and `Frontier`) does not exist, and `get` is the single read
verb.

**Values: `get`** (§10.3). Its kept side registers its queue **and** takes its first listing
under one lock, so no change falls between them and none is told twice, and answers `Sealed` as
`kept` does for a person outside the audience. It tells, in this order:

1. **What is held.** Every head that has a value under the selector, as a `Kept` item, in path
   order. A removed path is not listed. A value in pieces is queued by reference after the
   inline heads and read from the store when the stream reaches it: it is told only if it is
   still the head of its path and whole here (it may therefore come after later changes; a
   reader that reads slowly holds a few hundred octets per value, never the value). The first
   listing is never lagged and does not count against `watch_queue`.
2. **The changes**, in the order the register applied them: a `Kept` item for a new value; a
   `Kept` item with `removed: true` and empty `bytes` for a removal; and
   `GetNotice::Withdrawn { id, why }` (an applied entry was refused after the fact, §3.8, told
   for every such entry at a path under the selector (or at a path not known here) whether or
   not this stream told it, item 5 of §10.3: drop what was
   derived from `id`; the paths whose deciding head moved follow as `Kept` items).

Dropping the `Items` ends the registration; its kept side ends by itself once the node stopped
or the space was left. A reader that keeps what it was told keeps it by `Kept.id`, and drops
what a `Withdrawn`, a removal or `supersedes` names.

**A slow reader.** The kept queue holds `Config.watch_queue` live changes. A change that does
not fit is dropped and counted, and so is every later one until the reader has read what was
queued; the stream is then **not** told how many: it reads the heads again under the space's
lock and gives each path's current value it did not give (§10.3 `get` item 3), so a host has
nothing to repair. The one thing the read of the heads does not give back is which entries
were refused: the `Withdrawn` among the changes dropped. They are **counted** (the queue
counts the withdrawals it drops, apart from the other changes) and the stream is told
`GetNotice::WithdrawalsMissed { missed }` before the heads it reads again: the values it keeps
by `Kept.id` are right, and it knows how many refusals it was not told (a consumer that must
see each, an audit, knows it missed some and takes `kept` as the truth; one that drops what it
derived from each refused entry derives it again). It is a notice of its own and not
`Lagged`, which says that emissions or answers were lost and which a reader of kept values is
never told. A slow reader never slows a put, a fetch or another reader. The changes of
other paths are never queued for a stream over a selector (they would only fill it), nor are
the withdrawals of entries written at another path (a `Withdrawn` carries the path the entry
wrote when this device can say it), so no flood of them makes it read again; a withdrawal of
an entry whose path is not known (a members or epoch entry, a sealed write whose epoch key is
no longer held: its path is sealed with the key) is queued to every stream, and counted when
dropped, so it is the one kind that can fill a queue it has no business with. `get` is **not
resumable** and tells no history: it lists
the current heads, and what it told is kept by `Kept.id`.

**`get` is built on the register** and tells its changes in the register's order, filtered to
its selector: it is not a second source of truth for kept data. It refuses the listing
(`NotReady`, as `kept` does) while an entry of a sealed space is held closed, and an open kept
feed ends with `GetNotice::KeptEnded { why }` when its reader is removed or when it must read
the heads again while an entry is held closed (channel.md §17.5, §17.7). A feed that ends
because its reader was removed first tells the `Withdrawn` still queued of the entries it had
told **and still holds as told** (a removed writer's offline entry, refused by her removal: her
device holds it and is told it did not stand; the notice names the entry and why, nothing of
the space), then `KeptEnded`; it tells no other entry's withdrawal and nothing after. An entry
it told and a later value of the path superseded is not held as told (the feed forgets it), so
its withdrawal is not told at the end: a removed writer's two offline notes at one path, the
second written over the first and both refused by her removal, are told as the second's
withdrawal only, and `KeptEnded` follows.

**`get` with every head** is the same queue and the same order with one more kind of
entry in it: for a stream that asked for `Heads::All` the register's changes are the
changes of a path's **set of heads** (a path whose heads differ before and after a call,
winner or not), not of its winner, and the stream tells them by comparing the set with what
it told (§10.3 `get` items 6 and 7). The register reports them with each applied or
withdrawn entry; a queue that did not ask for them is never given them. The event a queue
holds is the 64 heads of highest rank of the path and
their number (§10.3 `get` item 6): the register's change holds no more, so a path with
thousands of heads costs a queue what a path with 64 does.

**What the space says of itself: state notices.** `GetOptions::state` (a [`StateNotices`] set, none
by default) asks the stream for them, as [`GetNotice`]s, in the same stream as the values:

- **`StateNotices::MEMBERS`** tells `Members(Members)`, `Epoch(Option<(EpochId, bool)>)`,
  `Ready(bool)` and `EpochKey(bool)`: the values `members()`, `epoch()`, `ready()` and
  `holds_epoch_key()` answer. They are told **first**, as the kept listing is (the kept listing
  still comes first and `Items::caught_up` is about it alone), and then each **when it changes**,
  in the order the register applied what changed it. They **coalesce**: a notice not read yet
  is replaced by a later one of its kind, so a slow stream is told the latest value of each
  kind and is never lagged for them. Every entry the space takes, every key that arrives and
  every change of what it holds is compared with what the stream last had; a put changes none
  of them and is told none.
- **`StateNotices::ALERTS`** tells `Alert(Alert)`: first the standing alerts the space kept
  (`Equivocation` and `RolledBack`, the first 32 distinct) and the `Refused` alerts of entries
  the judge refused (the last 256, one per packet), then `StoreFailed` if the store has already
  failed, all as the stream's own list (never lagged), then each alert **as it is raised**
  (§10.6), whichever code of the node raises it. At most 64 live alerts wait unread: past that
  they are dropped and counted, and `Lagged { missed }` is told once the ones queued are read
  (the next alerts then flow again; a stream opened later is told the standing ones again).
- **`StateNotices::ALL`** is both; they are a small copyable set (`NONE`, `MEMBERS`, `ALERTS`,
  `ALL`, and `|`).

A `get` with `kept: false`, `live: Live::Off`, no `ask` and a `state` is a **state feed**, and
it **never ends** until it is dropped, the node stops or the space is left (it then ends once
what it holds is read): a host that keeps a view of the space (who is listed, whether it is
ready, which alerts stand) judges when a notice arrives, and the notices that are queued are one
judgement. The reader check is made once, when the stream begins: a sealed space answers `Sealed`
to a person outside its audience. The values are the same ones the synchronous reads
(`members()`, `members_known()`, `ready()`, `epoch()`, `holds_epoch_key()`, `owner_device()`,
`rolled_back()`, `rollbacks()`, `started_unclean()`) answer, which stay as they were. **A space
with no stream that asked for state notices does no work for them**: a routed call reads one
counter of such streams (a relaxed atomic load) and goes on; nothing is compared, built or
queued.

**Where each thing a `watch` carried now stands:**

| `watch` told | Now |
|---|---|
| `Change::Put` (every head held at the start, then each new winner) | a kept `get`: `Kept` items, the listing first, then the changes |
| `Change::Removed` | a kept `get`: a `Kept` item with `removed: true` and empty bytes |
| `Change::Withdrawn { id, why, path }` | `GetNotice::Withdrawn { id, why }` of a kept `get`, **for every applied entry refused after the fact** at a path under the stream's selector (or at a path this device cannot say), whether or not that stream told it (§10.3 `get` item 5) |
| `Change::Members(Members)` | `GetNotice::Members`, `Epoch`, `Ready` and `EpochKey` with `StateNotices::MEMBERS` (also: `members()`, `epoch()`, `ready()`, `holds_epoch_key()` as snapshot reads) |
| `Change::Alert(Alert)`, the standing and refused alerts at the start | `GetNotice::Alert` with `StateNotices::ALERTS`, the same list at the start and the same bounds (§10.6) |
| `Change::Lagged { missed }` | none for kept values (never lagged: §10.3 `get` item 3), bar the count of dropped withdrawals, `GetNotice::WithdrawalsMissed { missed }`; `GetNotice::Lagged { missed }` for the alerts of a state feed past 64 unread; the state values coalesce |
| `Frontier` (resume, skip what was seen) | none: a `get` lists the current heads and tells no history; keep what was told by `Kept.id` |
| whether a rollback stands, how many were raised | `rolled_back()` and `rollbacks()`, snapshot reads, as they were |

### 10.5 Errors

Every error says why in its message and what to do in `HeapError::next()`, and
`retry()` says the same call can succeed later (`next() == RetryLater`).

| `HeapError` | Raised when | `next()` |
|---|---|---|
| `Unavailable { name }` | a value in pieces is not whole here; a name is not held and no holder answered | `RetryLater` |
| `NotReady { name, why }` | the creation is not held; no epoch in force or its key not held; `why` says what it waits for | `RetryLater` |
| `BadName { name, why }` | a space or a path that does not parse (§2.3) | `FixName` |
| `TooLarge { name, limit }` | a value over `PAYLOAD_MAX`, an entry over its limit | `FixName` |
| `NotAllowed { space, refused, why }` | this device's person is no writer; or a writer that is no reader of a sealed space (`why` says which and what to ask); or, for a channel, neither a writer (to `emit`) nor a writer or reader (to receive), or its key revoked or marked suspected (§11). `refused` is the right refused (`Access::Read`, `Write`, `Own`, `TakePart` for a follower refused a channel or a query, `Make` for an attached app over its cap of spaces; wire words `read`, `write`, `own`, `take-part`, `make`), and the words name it (§10.3) | `AskOwner` |
| `Sealed { space }` | a read of a sealed space by a person outside its audience, or while an entry is held closed in an epoch the person is not entitled to (§10.3) | `AskOwner` |
| `NotOwner { space }` | a structural call from a device that is not an owner device (§9.9) | `UseOwnerDevice` |
| `Refused { name, why }` | `put`, `change` or an epoch by a device whose own key is revoked by a context held here (`Untrusted`) or marked suspected (`Suspected`) (§9.8) | that of `why` (`AskOwner`) |
| `BadRequest { why }` | a request no device does as given (§10.2, §10.7) | `FixRequest` |
| `Local { reason }` | the store, the keys, a closing node | `FixLocal` |

`Refusal` is the verdict on an entry (§3.8): `OutsideCut`, `Lapsed`, `NotMember`,
`Suspected`, `Untrusted` and `Fragmented` say `AskOwner`; `BadSignature` says
`RetryLater` (another holder's copy may verify); `Unsealed`,
`Sealed` and `Chain` say `None` (final, and its writer writes again).
An entry **received** and refused is not a call the host made:
it reaches the host as `Alert::Refused`, `Alert::OutsideCut` or
`GetNotice::Withdrawn` (§10.6), never as a failed call.

**Across an attach link** (§16.6) every error of the API crosses as a `REFUSED` and an attached `Heap` rebuilds the variant, so a caller that matches `HeapError`, `EmitError`, `ServeError`, `QueryError` and `ProofError` exhaustively sees what a held `Heap` gives, with two stated exceptions: `QueryError::NoSession` rebuilds its `ChanError` from the setup's words and next step as the new variant **`ChanError::Holder { text, next }`** ([channel.md](channel.md) §6; `ChanError` is `#[non_exhaustive]` since then), and the `&'static str` of `EmitError` and `QueryError` cross through a table of the strings in use. **`GetNotice::HolderChanged`** (§10.3) is what an attached `get` tells when its kept feed was reopened on another holder; it has no wire form. **`GetNotice::WithdrawalsMissed { missed }`** (§10.3 `get` item 5) is the count of refusals a kept queue dropped; an attached feed adds the ones its own queue drops and tells them with the same notice, which does cross (notice 10, §16.5.2). An attached `emit` maps the holder's refusals of `CHAN_OPEN` and `CKPT_REFUSED` onto `EmitError` (`NotWriter`, `NotReady`, `FixRequest` for `AuthorsFull` and mode `Ask`, `TooLarge { what: "channels of one app" }`, `Local`: §16.5.6), and `Node::demote` answers `BadRequest`, `NotReady` or `Local` as §16.12a says. What an attached `Heap` itself says (the holder is being reattached, the holder does not answer, the outcome of a call in flight is not known, the holder is being handed over) is `HeapError::NotReady` or `Local` with the words of §16.10 and §16.11.

### 10.6 Alerts and what the host does

An alert is a `GetNotice::Alert` of a `get` that asked for `StateNotices::ALERTS` (§10.4) and a
`warn` event of the node's log. Two kinds are **standing** and told to every stream that begins
later, after the heads: `Equivocation` and `RolledBack` (a space keeps up to 32 distinct ones;
`rollbacks()` counts every `RolledBack`, and `rolled_back()` says whether one stands), and the
`Refused` alerts of entries the judge refused (below), of which a space remembers the last 256,
one per packet. Every other alert is told to the streams there are when it is raised
(`StoreFailed` also to one that begins after the store failed) and kept for none. A host that
wants to see alerts therefore holds a state feed for as long as it runs.

| Alert | Raised when | The host |
|---|---|---|
| `Equivocation { device, seq }` | one key signed two things at one name, or forked its chain (§3.7), for an entry of any kind | treats the key as copied or compromised; the node has already suspected it (§9.8); the host unsuspects it only when it knows the key is safe; for a `Members` or `Epoch` entry it uses an owner device and tells the owner; revokes with a cut (§9.5) |
| `OutsideCut { id }` | an entry is refused as outside a removed person's removal cut (§3.8 step 7); a refusal by the judge of a revoked key's cut or of a bad signature is no alert of this kind: the entry is not taken and is asked for again, and `refused_by_revocation` lists what a revocation refused | shows it; nothing re-admits an entry outside a removal cut, and the owner re-admits a revoked key's entries by name and digest (§9.5) |
| `Refused { id, why, next }` | an entry that verified is refused for the chain, the carrier, the membership or the seal (§3.8 steps 5 to 8); and, **once per entry**, an entry the judge refused as `Lapsed` or `Untrusted` or that a suspected key signed (`Suspected`) (§9.2, §9.3, §3.7) | shows `why` and does `next`; nothing the layer needs |
| `RolledBack { reserved, seen }` | an entry under this device's own name lies above the reservation the store held when the node opened the space (§3.8 step 3, §4.8) | marks the key suspected on this node, asks the owner to revoke it with a cut and enrols the device again: a restored image or a copy of the key signs; the entries above are applied when they chain |
| `GapSigned { after, resumed }` | the first entry after an unclean start stated the gap it skipped (§4.5) | informs; nothing is lost beyond the entries no peer held (§4.9) |
| `UnbackedCounter { device, seen }` | a peer's counter for this device's own name lies above its head with no entry behind it (§4.8) | informs, and watches for `RolledBack`: nothing was applied or signed because of it |
| `StoreFailed { why }` | the store could not make writes durable (§4.6) | stops offering writes, shows the disk's reason, repairs the disk and restarts the node; reads continue and nothing signed is retracted |

A `GetNotice::Withdrawn` is not an alert but is what a late removal or revocation
does to the host's picture: what was derived from `id` is dropped, the paths it
decided show what they decided before.

### 10.7 Sealed spaces

- **A reader is an audience member.** `kept` and `get` of a sealed space answer
  `Sealed` to a node whose person is neither the owner nor a standing reader.
  Opening what the audience may read needs the key of the epoch an entry
  names, which arrives by grant (§6.5); until it has, `kept` answers `NotReady`
  (`RetryLater`) to a reader entitled to the key and `Sealed` to one that is not
  (§10.3).
- **A writer that is not a reader cannot seal.** Writing needs the key of the
  epoch in force, and a key is granted only to a person in the epoch's audience
  and a standing reader (§6.5). A person listed as a writer only never holds the
  key, so `put` answers `NotAllowed` (`AskOwner`, `why` saying so) until the
  owner adds the person as a reader too. The owner SHOULD list every writer of a
  sealed space as a reader (§5.7).
- **At most 256 persons in an epoch's audience, the owner counted** (§6.3).
  `create` and `change` refuse with `BadRequest` (a sealed space lists at most
  256 readers, the owner included; list fewer, or make the space public)
  **before anything is signed**, so a refused call leaves nothing behind. A
  reader added to a space with an epoch in force names it and needs no new
  epoch.
- **A reader added later** names the epoch in force and reads its history; an
  epoch that ended before it was added stays closed to it (§6.6).
- **A public space** seals nothing: `Readers::Anyone`, no epochs, `kept` and
  `get` answer everybody.
- **Channels.** A reader of a sealed space that is in the audience of the epoch in
  force may receive a channel of it (§11.3); sending stays with writers.

### 10.8 Threat notes

- **A forged `after`.** `put` lists only the heads of the path it writes, but
  the wire lets a Put name any entry of the space in its `after`, with any
  digest. A reader supersedes only what the ref names **exactly**: an entry
  of the named device and seq whose signed-region digest is the ref's (the
  `supers/` record is keyed by that digest), and only an entry **at the Put's
  own path** (a ref whose target is held at another path is ignored; one whose
  target arrives later is ignored when it does). So a writer cannot hide
  another writer's entry, present or future, by naming its (device, seq) with
  a wrong digest, nor a head of another path by naming it. *Threat (fixed,
  review H2):* before this, `supers/` was keyed by (device, seq) alone and a
  writer could name the next eight seqs of another device under any digest:
  their real entries never became heads at any reader, including that device
  itself, and withdrawing the forged entry did not repair it. A host still
  MUST NOT rely on a path's value being untouched by what the other writers of
  the space write at that path (§1.7, no per-path access control).
- **A slow or hostile reader** is bounded by `watch_queue`: it reads the heads again, it does not
  grow without bound and does not slow any other (§10.4).
- **Many heads of one path.** A writer can make as many heads of one path as it
  signs entries (an entry's `after` need not name the others, and `put_merged` with no ids
  names none). The register holds a reference per head and rewrites the path's `heads/`
  record at each change (O(heads), as it always did, §10.1); that is the **accepted
  residual**, paid once per entry the writer signed (a signature each, by a writer the
  space lists), and not capped in the register: the heads are a function of the set of
  applied entries (§10.1), and a head dropped for a cap would have to be found again when
  the better ranked head that displaced it is withdrawn. What a stream of every
  head pays is bounded independently of it: events hold 64 heads and a count, values are read
  under `heads_read`, and pieces of heads beyond the 64 told are not fetched (§10.3 `get`
  item 6). `kept_all` is the exception, accepted: it answers with the value of every head
  (memory proportional to the heads the writer made, at the host's own call, and its pieces
  are owed for all of them), so a host that must stay bounded under a hostile writer reads
  with `get` and `Heads::All` (64 heads, `heads_read`) and merges in rounds.
- **`Item.by` is the namespace of the held context governing the writer's
  device name** (§9.1), not a claim in the entry: a host that shows who wrote a
  value shows `by` and `writer`, and not the entry's bytes.
- **Residuals of the review of lazy values, Puts entries and forgetting** (none open as a
  defect; each is what the code does not do):
  - *Band slack of a sealed `BLOB` (I1).* `SIZE` counts the ciphertext, so a sealed `BLOB`
    of `SIZE` 1,025 to 1,052 may carry a plaintext of 1,024 octets or fewer, which §3.5
    would have written `INLINE`. Accepted: the decoder judges what it can see, and the
    plaintext's length is the writer's.
  - *One `asked` set per space (I3).* `kept_entry` asks of every caller of a space share the
    16 places of §8.5, oldest out: one caller's asks can push out another's. It costs the
    pushed-out caller another turn (its next `kept_entry` asks again), never data.
  - *A Puts entry is 32 heads for one signature (I4).* One Puts entry adds a head at up to 32
    paths and rewrites their `heads/` records (the residual above, times 32), and the holder
    rates `PUT_MANY` as one `PUT` of its octets. Accepted with the residual above: paid per
    signature of a listed writer.
  - *`forget` and a piece in flight.* `forget` looks up which pieces are held before it
    takes the log's lock; a piece of an owed value that lands between the look and the batch
    stays in the store, unnamed by the batch. It is a proved piece (served as any held piece)
    and the next `forget` of the value removes it.
  - *`Forget::Below`'s walk.* It keeps, per space and in memory, where it stopped, with the ids
    met on the path it walks (memory proportional to that path's history) and the heads of the
    path it is at (read under the lock once per path: proportional to that path's heads, the
    residual above). A walk that reaches its end starts again from the heads at the next call,
    so a host that calls it periodically reads up to `FORGET_VISIT_MAX` entries a call even
    when nothing is left to forget.
  - *Own means this device.* `forget`'s last-copy refusal (§8.8 rule 6) counts a value as own
    when this device signed it; a value of another device of the same person is not refused.

### 10.9 The sibling surface

`ndn_heap::host` is the interface for `ndn-invite` and for no other program; a
host that reads and writes spaces never uses it. It lets a
sibling crate add a protocol of its own to a device (introductions, invite.md)
that rides the device's key, trust, store and serving, without this layer
growing a case for it. `Node` dereferences to a `NodeHandle`, the same
surface held by a task or an extension: a `Node` stops when it is dropped, a
handle does not, and a stopped node makes every method that needs the network
answer `HeapError::Local` and the rest read what it held. A handle keeps the
node, and so its store, alive for as long as it lives; the tasks a sibling crate
runs alongside the node are spawned with `NodeHandle::spawn`, so that they are
the node's own: dropped when it stops and waited for by `close` (§4.5 rule 5).

```rust
pub trait Extension: Send + Sync {
    fn keywords(&self) -> &'static [&'static str];
    fn answer<'a>(&'a self, interest: &'a Interest) -> AnswerFuture<'a>; // Option<Answer>
}

pub struct Answer { pub wire: Bytes, pub side: Option<(u64, u16)> }  // the Data, and the route label it carries
impl Answer {
    pub fn plain(wire: Bytes) -> Answer;                              // no label
    pub fn routed(wire: Bytes, id: u64, ttl_secs: u16) -> Answer;     // the label (id, ttl)
}

impl Node { pub fn handle(&self) -> NodeHandle; }          // and Deref<Target = NodeHandle>
impl NodeHandle {                                          // Clone; every method is Node's too
    pub fn sign_packet(&self, packet: DataBuilder) -> Result<Bytes, HeapError>;
    pub fn extend(&self, extension: Arc<dyn Extension>) -> Result<(), HeapError>;
    pub fn spawn<F: Future<Output = ()> + Send + 'static>(&self, task: F); // a task of the node (§4.5 rule 5)
    pub fn consumer(&self) -> Consumer;
    pub fn validator(&self) -> &Arc<Validator>;
    pub fn keys(&self) -> &Arc<SecurityManager>;
    pub fn store(&self) -> &Arc<dyn DataStore>;
    pub fn recipient(&self) -> &RecipientKey;
    pub fn note_joined(&self, space: &Name, admission: &Admission);
    pub fn joining(&self) -> Vec<Joining>;
    pub async fn fetch_entry(&self, name: &Name) -> Result<EntryId, HeapError>;
    pub fn now(&self) -> Timestamp;
    pub fn config(&self) -> &Config;
    pub fn person_of(&self, device: &Name) -> Name;
    pub fn adopted_persons(&self) -> Vec<Name>;
    pub fn name(&self) -> &Name;  pub fn namespace(&self) -> &Name;  pub fn writer(&self) -> &Name;
    pub async fn open(&self, space: &Name) -> Result<Heap, HeapError>;
    pub fn space(&self, space: &Name) -> Option<Heap>;
    /// The same spaces as the holder works on them (`HeldHeap`, the space of a node this process holds).
    pub async fn open_held(&self, space: &Name) -> Result<HeldHeap, HeapError>;
    pub fn space_held(&self, space: &Name) -> Option<HeldHeap>;
    pub async fn flush(&self) -> Result<(), HeapError>;
}
impl HeldHeap { pub fn removed_by(&self, person: &Name) -> Option<EntryId>; }
```

**Extensions.** `extend` registers an extension for **all** its keywords or for
none, and answers `HeapError::BadRequest` (next step `FixRequest`) when it
claims no keyword; a word that is not a keyword (lowercase ASCII letters,
digits and `-`, at least one); a core keyword (§2.4: `data`, `log`, `seal`,
`grant`, `held`, `piece`, `manifest`, `sync`, `chan`, `query`); or a keyword
claimed already, by another extension or twice by itself. An Interest whose
name is under this device's own name and whose keyword right after it is
registered is **given to that extension, and to no other code**: it answers
in a task of its own (it may sign, wait for the store or ask the network), a
`None` is **Nacked** like any Interest nothing answers, and a name under
`/localhost`, a name of another device, and a name of a core kind never
reach it. The router of §2.4 is otherwise unchanged. A sibling's records live
in the store under `/localhost/ndn-<crate>/`, which no device serves and this
layer neither scans nor writes; `flush` makes them durable.

**The answer.** `answer` returns an `Answer { wire, side }`: the signed Data, and
optionally a **route label** `(id, ttl_secs)`. A label goes out as the NDNLPv2
`SideRoute` header (TLV-TYPE 0x0370, [channel.md](channel.md) §14.3) on the Data,
so that each forwarder on the Data's reverse path installs a route for the
channel frames of `id` that the extension then sends over its connection; an
answer with no label (`Answer::plain`) goes out bare, as before. Before channel
stage 4 `answer` returned the Data's octets alone (`Option<Bytes>`); an
extension that sets up no route changes only by wrapping them in
`Answer::plain`. The channel's own session Data is the label's user (`NoCache`,
TTL 30 s).

**Signing.** `sign_packet` signs with the device's key, and **only** a Data
named `<D>/32=<keyword>/…` where `D` is this device, the keyword is the
component right after it, and an extension has registered it. The name is read
from the very bytes about to be signed, before the key is used, so nothing
signs a name the caller builds around it. Every other name (an entry
`32=log`, a seal key, a grant, a certificate or key name
`<D>/KEY/…`, another device's, one with no keyword or the keyword not right
after the device, an unregistered keyword) is `HeapError::BadRequest` naming why
and what to register, signs nothing and counts no signature. A name with a
generic `KEY` component anywhere, even under a registered keyword
(`<D>/32=<keyword>/KEY/<id>/<issuer>/v=<n>` is a certificate's shape), is
refused too, so a keyword is no way to have the device key certify a key. So the
node is no signing oracle: it cannot be made to sign an entry at a chosen name (the
device would equivocate, §3.7), speak for the namespace, or frame octets as
an entry. A packet signed under a registered keyword parses as none of the
core kinds (§2.3: the first keyword decides), so a peer never takes it for an
entry, a seal key or a grant.

**Joining.** `note_joined(space, admission)` records at `joined/<S>` (§4.3) that an offer's
answer admitted this device to `space`. While the record stands and the fold of
`space` held here does not list this device's person (the owner, a standing
writer or a standing reader), a `put` that would answer `NotAllowed` (the
person is not a writer) answers **`NotReady`**, next step `RetryLater`, and says
the entry that lists the person has not arrived: the entry is on its way, not
refused. Nothing else changes: the judge is as strict as before, the put still
writes nothing until the fold lists the person, and an error other than
`NotAllowed` is returned as it is (`NotOwner`, `Sealed`, a refused key). The
record is removed when the fold lists the person (checked when a members entry
is applied and when the space is opened), and when a removal of her arrives
that the record did not name while no Add of hers stands (the admission was
undone before this device ever saw it listed: the record keeps the digests of
the removals held when it was made, so a removal of an earlier invitation is not
mistaken for one of this): then the entry it waited for is never to come, and
the refusal is `NotAllowed` again. It is not made for a space that lists the
person already. It survives a restart, so a device that stopped between the
answer and the entry still waits instead of being told to ask the owner. A
device that really is no member, with no record, is told `NotAllowed`. No
clock takes part: what ends the wait is a listing or a removal, both signed
entries.

**Joins pending.** `joining()` lists each `joined/<S>` record that stands, as
`Joining { space, inviter, waiting_for }`, judged now against the fold held here
(a record the fold has made moot is released then, as a put would release it:
the same derivation from signed entries, no clock, so the read changes no
answer — the record was already no wait; a record of another form is removed
too, failing closed). The record keeps the inviter's namespace as verified when
the answer was accepted (`Admission::inviter`). `inviter` is
`{inviter: known, namespace}` only when the trust context held here for the key
that signed the answer (`keyring.held_for`) is exactly that namespace's and does
not revoke the key; else (none held, a parent or other namespace's context, or
a version that revokes the key) `{inviter: unknown, key}` with the key's digest
in hex, never a name the answer claims. `waiting_for` is the first thing still missing, in the order it
arrives, as `Heap::admission_missing(person, writer, admitted)` computes it for
the join's wait too (invite.md §8.5): `not-open`, `creation`,
`listing {writer}`, `epoch-key`, `entry {device, seq}`; a record with nothing
missing is not listed. The record decides the entry, not a timer: it leaves the
list when the record is released. A join whose offer never answered has no
record and is not listed (the app holding the code retries). Leaving the space
ends it; there is nothing to withdraw.

**Residual (join records of the earlier form).** A `joined/<S>` record of form `2`,
written before the record kept the inviter's namespace, does not read and is
removed: a join pending across the upgrade waits no more, a put is `NotAllowed`
until the listing arrives. Join again with the same code: the inviter answers the
same key again until the offer's `until`.

**One entry by name.** `fetch_entry(name)` takes the log name of one entry,
`<device>/32=log/<S>/seq=<n>`, of a space **open here** (`BadName` for any
other name, `BadRequest` for a space not open). It asks the writer and the
heard members that vouch for its log, in turn (two asks of each, within one
Interest lifetime each), and hands what arrives to the same admission every
fetched entry passes (§3.8, through the judge of §9.1 and the log): **no
bypass, and nothing else is fetched**. It answers the entry's id (`device`,
`seq`, signed-region digest) when the entry is held, a duplicate included;
whether it was applied is `Heap::applied`'s to say (a refused entry is
`HeapError::Refused` with the judge's reason; one that waits for a context or
a certificate is `NotReady`; none answered is `Unavailable`). It is the call a
removed person's node makes for the entry that removed it, the name `removed_by`
gave its inviter.

**Who removed a person.** `HeldHeap::removed_by(person)` (a `Heap` has no such method: it is the surface of the process that holds the node, reached by `open_held` or `space_held`) is `None` for a person
the fold lists (as owner, writer or reader), one it never listed, and the
owner. For a person it lists no more it is the id of the applied `Members`
entry that carries a `Remove` naming an `Add` of hers, and of those the one of
the lowest rank (signed-region digest, then device, then seq: the order that
picks between entries claiming one fact, §5.2), so every node holding the same
entries names the same one. A withdrawn entry names nobody.

**What else a sibling reads.** `consumer` is a consumer on the node's own face
(its Interests go where the node's go, a new one per call; it may carry a
forwarding hint and parameters). `validator` and `keys` are the node's own
(the keyring of trust contexts held, the certificate caches, the key store).
`recipient` is this device's X25519 key: the secret stays in the key store,
never in the data store, so a sibling derives the keys that protect its own
notes from it with an HKDF label of its own. `now` is `Config.clock`, as the
times the node writes are read. `config` gives the node's `lifetime` and
`first_look`, the bounds of a sibling's waits. `person_of(device)` is the
namespace of the context that governs the device here (the self-certifying
namespace its name hashes to, while no context of it is held).
`adopted_persons` is the sorted set of persons whose context the host's
`Adopter` adopted here for the spaces that list them (§9.4), not those the
keyring holds and not those still being adopted.

**Waiting for a join** needs no other call: a sibling opens the space, notes
the join, and waits, bounded, for `Heap::members` to list the person
(a `get` with `StateNotices::MEMBERS` tells it, §10.4; re-check on a bounded tick as well), for
`Heap::holds_epoch_key`, and for `Heap::applied` of the id `Heap::change`
returned to the inviter (the last entry that change signed: its Members entry,
or the Epoch entry it owed a sealed space, which follows it in the same log).

**The attach seams.** `ndn_heap::attach` (not `host`) is the other interface of this section, for the program that owns an attach link (ndn-agent) and for no other: `AttachLink` (the one seam a link implements), `AttachAuth` (who may do what, asked for every record; `AppGrant::witness` is the person's choice of witness mode for an app), `HolderSpaces` (how the holder makes, joins and invites to spaces; it names `HeldHeap`), `Dispatcher` (the holder's half of the link, with `DispatcherLimits` and, for R9, `DelegateLimits`; `Dispatcher::holder_leaving()` ends the apps' channels and reads before the program lets their runs end) and `AttachedNode` (the attached counterpart of `Node` for the calls an app makes; `AttachedConfig::welcomed(person, device)` gives it the holder's names and `attach_ring_host(host)` the ring host its `emit` writes through), with the types they use; and, from the holder's side, **`Node::demote(AttachedConfig)`** (§10.2, §16.12a), the call by which a process that holds the node becomes an attached process of another holder with its handles alive. `HeldHeap` is what the holder works on (the sibling surface above adds `removed_by` to it). Their obligations and every record that crosses the link are §16.

**The ring host.** `NodeHandle::attach_ring_host(host: Arc<dyn CarrierHost>)` is the last seam of this section (it is in `chan::carrier`, not in `ndn_heap::host`): it lets an extension crate give the node the **ring carrier** of [channel.md](channel.md) §14.9, a pair of shared-memory lanes, without `ndn-heap` depending on any face. The implementation is `RingHost` in ndn-ext's `ndn-ring-host`, Linux only: elsewhere its `attach_ring` answers `NotHere` and its `offer_ring` `Unavailable`. A second call replaces the first host; a channel gets its ring at the first ask admitted after the call.

```rust
pub trait CarrierHost: Send + Sync {
    /// Create the ring pair `ring`, serve its control socket, bind it at the host's engine for route id `route` (the channel id, the
    /// id the session Data's `SideRoute` carries) if the host has one, and return the secrets and a complete carrier. Called once per
    /// channel (never twice for one `ring` name), at the first admitted ask, before the channel's first welcome frame.
    /// `frame_max` is 9,000 (the host clamps it).
    fn offer_ring(&self, ring: &Name, route: u64, frame_max: usize) -> CarrierFuture<'_, Result<RingOffered, RingRefused>>;
    /// Attach to `ring` with `secret` iff it is served on this host: `NotHere` at once otherwise.
    fn attach_ring(&self, ring: &Name, secret: [u8; 32]) -> CarrierFuture<'_, Result<RingAttached, RingRefused>>;
}
pub struct RingOffered  { pub secret: [u8; 32], pub relay_secret: [u8; 32], pub carrier: Arc<dyn Carrier> }
pub struct RingAttached { pub reader: Box<dyn RingReader>, pub ingress: u64 }   // dropping `reader` leaves the ring

/// `&self`: the node reads the two lanes from two tasks at once, and polls each again only after the previous frame was accepted.
pub trait RingReader: Send + Sync {
    fn recv_datagram(&self) -> CarrierFuture<'_, RingItem>;   // the lossy lane; after End it keeps answering End
    fn recv_stream(&self)   -> CarrierFuture<'_, RingItem>;   // the reliable lane; calling it again IS the back pressure
}
pub enum RingItem {
    Frame(Bytes),
    Gap { missed: u64, why: String },   // frames of this lane lost to this reader (a lap or a demotion); the next Frame follows in order; Items are told Lagged
    End { clean: bool },                // the writer left: both lanes end, and the node asks the sender again
}
#[non_exhaustive]
pub enum RingRefused { NotHere, Refused, Declined(String), Unavailable(String) }
impl RingRefused { pub fn next(&self) -> NextStep }
```

`RingRefused::next()` is `NotHere` `FixRequest` (use the link carriers), `Refused` `RetryLater` (the session may be old: ask again), `Declined(why)` `AskOwner` when the owner's text names an owner, uid, user, permission or denial and `RetryLater` otherwise, and `Unavailable` `FixLocal`. `ndn_heap::wire::ring_name(sender, id, tag)` is the ring's name, `<sender>/32=chan/32=ring/<id, 8 octets>` with a last component of the 8 octets of `tag` when it is not 0; it is never sent. `Carrier` gains three defaulted methods, `batch_begin`, `batch_done` and `receiver_added(channel)`.

- **The sender** lists kind 5 in `ASK_CARRIERS` iff a host is attached, and calls `offer_ring(ring_name(sender, channel id, &[0; 8]), channel id, 9000)` once per channel, at the first admitted ask, for every mode but `Ask`, whoever the first asker is and whether or not it lists 5. The returned carrier then carries **every frame of the channel** (local readers attach to the ring, the rest are reached through a forwarder that reads it) and the node's fixed carrier is not used for it. An `Err` leaves the channel on the fixed route with no kind 5. Kind 5 and the 64-octet wrap (`K` and `secret`: channel.md §3.2) go only to an ask that lists 5, which is not refused `NoStream` for a first hop with no stream. `relay_secret` is zeroed by the heap and never sent.
- **The receiver** calls `attach_ring(name, secret)` once per session id. `Ok`: two tasks call `NodeHandle::deliver_frame(frame, ingress)` (`ingress` is the host's number, `>= 1 << 63`, one per attach, so it names no forwarder face and a bar of it finds none), taking the next stream frame only after `deliver_frame` returned, and the node sends **one `Unsub` for each answer that installs its route** and no `Keep`; a frame whose side-header id is not the session's is dropped `malformed`. `NotHere` and `Unavailable` (one `warn` with the reason) make the session an **ordinary route receiver**, remembered for the session and tried again when an answer comes again after 30 s; any other `Err` ends the session `NoPath { why }` with the host's words, gives its route up and sends no `Keep`. `Gap` is told once as `Lagged` and `End` makes the node ask the sender again (the same channel id: the route; a new channel: a new attach).
- **Passes.** The combining writer brackets each pass of datagrams (up to `COMBINE_MAX` = 4 frames of an emission, or the whole `on_ready` drain) with `batch_begin` and `batch_done`, however the pass ends (a pass whose first frame the carrier refused ends with nothing published). A ring carrier publishes datagrams without waking readers between them and wakes once at `batch_done`; a publish with no pass open wakes at once; stream frames are never batched, and a datagram is never handed to the carrier outside a pass.
- **The welcome gate** is the carrier's: the heap calls `receiver_added(channel)` once for each welcome it queues (a fresh receiver, a claim, a window replay), **before** the welcome's first frame is handed to `send_stream` and before the session Data leaves. The ring carrier owes one more attach or one more `Keep` for each and holds its stream frames until one comes, at most 1 s ([channel.md](channel.md) §14.10); the heap does nothing else.
- **Secrets.** The ring secret is `Zeroizing` where the heap owns it (`Offered`, the receiver's copy); `RingOffered` and `RingAttached` print redacted. The by-value `[u8; 32]` that `attach_ring` takes, and the copy inside its future, are the host's to zero.
- **The host's four seams for attached apps (R9; `ndn-ring-host` `delegated.rs`; [channel.md](channel.md) §14.9).** `CarrierHost` has four more methods, each defaulted to `Unavailable` that says what to implement. **`offer_delegated(ring, frame_max) -> DelegatedOffered { secret, relay_secret, carrier }`** is the *app's* host: the ring pair the app names, two fresh secrets, the control socket, **no engine bound** (the host may have none and need not be `local_only`), the relay slot left free; dropping the last handle on the carrier ends both lanes and closes the ring. **`attach_relay(ring, secret, relay_secret, route) -> RelayBound`** is the *holder's* host: it attaches as the ring's relay reader proving **both** secrets (the owner's handshake runs the audience capability first, whatever role is asked for, so a host given the relay secret alone cannot attach) and binds it at its engine for `route` = the channel id; `NotHere` (not served here, or an owner silent past 1 s), `Refused` (wrong audience secret), `Declined` (the owner's words: a wrong relay secret, the slot taken), `Unavailable` (no engine binding, descriptors, budget, the table's refusal); dropping the `RelayBound` unbinds after the forwarder has read what the ring still holds (the `END` and its checkpoint), at most 1 s. **`offer_relay_ring(ring, route, frame_max) -> RelayRingOffered`** makes a ring whose writer is a face of the host's forwarder and a pinned sink of the route the remote sender's session installed (the holder calls it after the session is installed; no route is `Unavailable`), 31 audience places, writer hold 1 s; dropping it removes the ring and its sink. **`bar_route(route)`** bars the route's source face as `side/quarantine` does. Each seam counts its descriptors (`FDS_PER_RING_*`) and is refused at `used + cost + 64 > RLIMIT_NOFILE`.
- **The gate credits an early reader, and the holder's witness is none (SecFix F9).** The holder tells a delegated channel's author (`RECEIVER_ADDED`) and its sibling reader (`READ_OPENED`) over two links, so the reader may attach before `receiver_added`. A carrier's gate therefore counts a reader that attached within 250 ms before the welcome was queued, and that no welcome used, as that welcome's receiver (open at once); an older attach, and any `Keep`, pays for nothing and the gate waits as before. **The holder's own witness attach is no receiver:** at `CHAN_OPEN` of a witnessed channel the holder attaches through `CarrierHost::attach_witness` (default: `attach_ring`), which the real host sends as the ring role `Witness` (ndn-face-shm `RingRole::Witness`, code 2): the owner gives it a reader's place and **does not count it as an attach**, so the first remote receiver's welcome is not pre-paid by it (it was: the welcome was written before the receiver's route was up and the forwarder dropped it, a liveness loss). Tested at the heap (`the_holders_witness_attaches_through_the_witness_seam_and_a_plain_channel_attaches_nothing`), at the ring (`a_witness_is_given_a_place_and_is_not_counted_as_an_attach`), at the host (`the_holders_witness_is_no_receiver_that_came_and_does_not_open_the_welcome_gate`) and end to end (`a_witnessed_apps_first_remote_receiver_is_welcomed_though_the_witness_attached_just_before`, which holds the attach count at the real holder). The in-memory test host's gate is a state ("a reader is attached"), which fits its replaying readers; a real ring has none.
- **Measured with sealed frames once** (channel.md §14.9, last bullet; ndn-ext `attach_rings` `the_gates_of_3_7_hold_with_sealed_frames`, release, one process, load average 21 on 64 CPUs, frames of at most 1,044 octets): every §3.7 row it covers is met (`D` four readers back to back 2.69 / 2.21 M frames/s at 64 B / 1,000 B, `write(2)` 0.00003 per frame, a stopped reader on `S` demoted after 2.008 s); the larger sizes are not measured.
- **The checkpoint signer seam (crate-private; [channel.md](channel.md) §15.3).** Who makes a checkpoint's signature is `chan::tx::CheckpointSigner`: `Local` (the node's device key, signed synchronously: the held path as before) or `Holder` (a `HolderSigner`, which the attached node supplies over its link: `sign(&SignRequest { channel, key_epoch, message: [u8; 92], octets, entries }) -> SignOutcome`). The writer **awaits** it where the synchronous call was (`checkpoint::sign_with_async`: one code path with the held `sign_with`). `SignOutcome` is `Signed(signature)`, `Retry` (no answer in time, a stale key, a rate to wait out: the frames stay in the ring and the period's timer asks again, as it does after every failed checkpoint) or `Skip` (the holder will not sign this range: it is given up, `ckpt.hi` moves past it and its frames are counted unchecked and never listed). It is no surface for a host or a sibling: no `Holder` signer exists outside the attach layer, and the holder signs only through `checkpoint::sign_message`, the path its own checkpoints take (§16.5.4).

Threat notes:

- **A registered keyword cannot reach the core, nor the core an extension.** The
  core keywords are refused at registration, and a name is routed by its first
  keyword alone (§2.4), so an extension that registers `ping` cannot be asked
  for `<D>/32=log/…` and cannot make a node sign one.
- **A sibling is trusted with the device's name under its keywords**, and with
  nothing else: the signing it is lent is bounded as above, the validator and
  the store it reads are the node's, and a sibling that signs a wrong answer
  under `<D>/32=<its keyword>` harms only the protocol of that keyword.
- **`note_joined` admits no one.** It changes the words of one refusal, and only
  while the fold does not list the person; a forged or stale record keeps a
  device waiting, never lets it write.
- **`fetch_entry` is no admission path.** An entry a caller names is judged
  by the rules of §3.8 and §9; a name of a space not open here is refused
  before anything is asked.
- **A ring host is trusted with the ring and with nothing else.** It holds the two secrets and the ring's writer, never `K`, a key of the device or a name of a space; a ring's frames are sealed under `K` and the host cannot forge one that a receiver accepts. It can end a ring or refuse an attach, which costs a receiver the ring and never the session (`Unavailable` and `NotHere` leave it on its route). A host that refuses everything is a node with no ring.

## 11. Channels: the gate

A **channel** is ephemeral live data of a space (presence, a cursor, a drag): `emit`
sends it, `get` receives it beside the kept values, and nothing of it is an entry:
this layer stores, serves and counts none of it. Its setup by signed NDN, its
frames, its receiver and sender, the forwarder's side table and its checkpoints are
specified in [channel.md](channel.md) and built in `ndn-heap`'s `chan` module. This
section states the one thing the layer decides for it: **who may take part**, the
gate, which is a function of what is held (the members record, §5, and the trust
contexts, §9), and so changes the moment a record or a context is held, never by
time. The signals of earlier rounds, which had a gate of their own, are replaced by
channels; their specification is kept in [history/signals.md](history/signals.md).

### 11.1 Standing

A key **stands** for a space, in the role asked, when all of these hold:

- the key names a device (`<device>/KEY/<id>`) whose **person** the members record
  lists in that role: as a **writer** (the owner always is), or as **listed**, a
  writer or a reader the record lists (a public space makes no reader of an unlisted
  person: a channel's key is wrapped to a judged key);
- the key's role is `owner_capable` (§9.9): an `admin` or `member` device where the
  person's namespace declares the role layout, so a `guest` or a `node` device of
  any person, a member's included, never stands;
- the trust context that governs the key does not revoke it;
- this node does not mark it suspected (§9.8: a suspected key's entries are
  refused, so is its standing).

The person is the namespace of the context that governs the key, taken from the
view the node judges the key's packets about the space by (§9.4): the node's own for
a person it holds, else the view adopted for her while a listing of the space names
her as a writer or a reader. The answer is read **offline, from what is held at the
call**: the fold of the `Members` entries held and the contexts held, so it flips on
the first call after the entry that removes a person, or the context that revokes a
key, is held.

### 11.2 Who is judged as what

| Party | Judged as | Where |
|---|---|---|
| the sender, by itself | a writer, and the creation of the space held | before every `emit`: `NotReady` while the creation is not held, `NotWriter` when its own key does not stand as a writer (the refusal says why and what to ask the owner) |
| the sender, by a receiver | a writer | on the session's Data, and for every frame once the judge's generation or the space's record has moved (channel.md §3.4, §12.3); a reader's device is `SenderNotWriter` whatever it holds |
| the receiver, by itself | listed (a writer or a reader) | before it asks: `NotAllowed` otherwise |
| the receiver, by the sender | listed | at the ask, before any signature is checked for a stranger, and again once the signature verified (channel.md §3.3); and for every receiver whenever the record changes or a context that revokes keys is adopted (channel.md §3.6) |

A `guest` or `node` device is judged as no one (§11.1). A node holding the creation of
a space only as a follower, not as a member, takes no part.

### 11.3 Sealed spaces

A sealed space adds its **audience**: the persons the epoch in force is sealed to (§6.3).
The sender answers an ask only if the asker's person is in the audience of the epoch
in force (a signed `NotAudience` refusal says what a plain read of a sealed path
would), and a receiver takes a session only if the audience epoch it names is the epoch
in force at the receiver (`StaleEpoch` and `NotReady` say which side is behind,
channel.md §3.3 step 8, §3.4 step 6). A channel's key is random for each session, never
derived from an epoch's content key, and wrapped to the receiver's recipient key, so
a person outside the audience holds none. `emit` in a sealed space with no epoch in
force is `NotReady`.

### 11.4 Threat notes

- **A removed member** keeps sending until the removal is held here: the answer is
  exact by what is held, never by time. The first frame after the node holds the
  removing record is refused and its session ends (channel.md §12.3).
- **A stranger's ask** costs a lookup and no signature check (channel.md §3.3).
- **A revoked issuer** ends the sessions of the keys it certified: the judge's
  generation (§9.1) moves, and every receiver and sender is judged again.
- **A key holder that is no writer** can seal frames a receiver accepts; what the
  gate does not decide, the checkpoints of the sender tell (channel.md §15).

## 12. Failure model

| Failure | Required behaviour | Rests on |
|---|---|---|
| Partition / offline | Reads and writes continue locally under each device's key; the group reconciles when a path returns: what a returning device is missing is fetched by what the log wants. | §4, §7 |
| Writer offline, and no heard member vouched for here holds the entry | A device the host names in `Config.holders` (a repo follower, a NAS) is asked for a held copy after the vouched relays; the copy is verified as the writer's own, so the holder buys availability only: it can never make an entry count, raise a head or give a key. | §7.4, §7.6, §7.12 |
| Writer offline, and the certificate its entries' judgement waits for is routable only through the writer | The certificate is asked as a held copy of the heard members that vouch and of the configured holders and taken only as an unverified copy the judgement vouches for by reaching an anchor; the entries are then judged. | §7.6, §9.1, §7.12 |
| Lost device | The devices that hold its entries keep serving them as held copies; the owner marks its key suspected on the node it revokes from, says when it was lost, and revokes it in the trust context with a cut of what that node first verified before then; the entries left out are listed and any honest one is re-admitted by exact name and digest. | §7.6, §9.5, §9.8 |
| Compromised key | The revocation cut keeps exactly the entries it lists, by seq and digest, and refuses the rest whatever they claim; the key's seal keys and grants are refused; sealed data re-keys forward. | §9.5, §6 |
| Bad or lying clock | Never makes an entry accepted: Data is judged without certificate validity periods and a cut, not a date, ends a key; a reader's clock only decides when a lapsed key's entries start being refused until its renewal or its cut. A writer's clock moves only the display time of its markers. | §1.4, §9.3 |
| Thief writes between the theft and the revocation | Entries the owner's node first verified before the loss time stay accepted (residual); later ones are left out of the cut and refused everywhere; once the key is suspected, that node takes none. | §9.5, §9.8 |
| Thief backdates, or fills a gap, with a revoked key | Refused wherever the revocation is held: the cut lists names and digests, and no date or seq outside it counts. | §9.5 |
| Thief reuses an accepted seq in another space | Refused: the cut's runs are per `<D>/32=log/<S>` prefix. | §9.5 |
| Thief signs other bytes at an accepted name | Refused: only the digests the manifest lists are accepted, and in-cut entries are fetched by their exact digest. | §9.5 |
| Manifest packets withheld | The entries they list stay pending, never accepted with other bytes; they are fetched from another holder. | §9.5, §7.4 |
| Revocation arrives after a thief's entry was accepted | On adopting the revoking context the node withdraws it and tells every `get` stream of the space whose selector covers its path (`GetNotice::Withdrawn`, for every entry withdrawn, a superseded one too); in-cut entries stay. A stream whose queue overflowed in the burst is told how many it missed (`WithdrawalsMissed`). | §3.8, §9.7 |
| Issuer revoked after its keys' entries were held | On adopting the revoking context, and on restore, every held entry of the persons affected is judged again with the whole walk; those whose chain passes the revoked issuer are withdrawn. | §9.7 |
| Honest work outside the cut | Refused and listed with its full name and digest; the owner re-admits it by exact name and digest, and every node holding it then applies it. | §9.5 |
| Certificate renewed, or expired | The key's entries verify alike under the old and the new certificate; the log continues. A key whose certificate lapsed without renewal is the exception, for every role the context lists in DataRequiresCut: refused (`Lapsed`, not kept) until its renewal or its cut. | §9.3 |
| Device key replaced by a new enrolment | Its entries stay accepted until the owner ends it with a cut bounded at the replacement. | §9.5 |
| Copy of the device's own key writes under its name | An own-name entry above `R_durable` raises `RolledBack` and the next seq goes above it; it is applied once it chains to this device's own log (and waits, held, until then), so the device and its peers agree; the head moves only for what was fetched, verified and chains, and never for a counter. | §3.8, §4.8 |
| Power loss | The device loses at most the entries since its last completed flush that no peer held; it never signs a different entry at a seq a peer holds, because it resumes above its durable reservation and says so in a signed gap statement; entries a peer held return from the peer. | §4 |
| Process killed (no power loss) | Every write that returned is kept; the restarted device resumes above `R` and signs the hole it left. | §4.9 |
| Disk flush fails | Signing past `R_durable` and every Members or Epoch change are refused with the disk's reason; nothing signed is retracted; reads continue; `StoreFailed` is raised. | §4.6 |
| Disk acknowledges a flush it did not make | Residual: a power loss can then make an honest device equivocate, and readers report it as any equivocation. | §4.10, §3.7 |
| Restored or cloned device | Detected at the first peer vector (`RolledBack`): the own entries above the reservation that chain are applied, as every peer applied them, and nothing is re-signed; with no peer reachable it can sign a seq a peer holds: equivocation, attributable (residual). | §4.8, §4.10 |
| Member removed mid-edit | Entries inside the removal cut merge; later ones are refused, and a reader that applied one before the cut arrived withdraws it and says so. | §3.8, §5 |
| Holder withholds, or rolls back | A relay's answer is the original, verified; an older or replayed notice never ends an ask; another source is asked. | §7.4 |
| Writer equivocates | Both packets are kept and reported (`Alert::Equivocation`), at one name or as a fork of the chain, for every entry kind; the key is suspected. | §3.7 |
| Writer names a previous entry by other bytes than the one held | The entry is refused (`Chain`), reported as a fork; nothing waits for it. | §3.7, §3.8 |
| Old software writes | Unknown even TLVs survive (the packet is never re-encoded); an unknown critical TLV refuses the entry and says to upgrade. | §3.4 |
| Poisoned cache | Verification fails, or the packet is signed by another device's key or does not decode: it is dropped, nothing is kept against its name, and it is fetched elsewhere. | §3.8, §7.4 |
| Stranger in a sync group | Costs a bounded list (64 names) and three asks per name nothing vouches for; never asked to answer for another device or to grant; its entries are refused. | §7.2, §7.12 |
| Removed reader | Refused every grant; the key of the epoch its removal starts did not exist before it, so the new epoch's entries stay closed to it; what it opened before it keeps. | §6.5, §6.6 |
| Owner's devices edit members at once | The facts union, removal wins, and each owner device repairs the epoch; the state depends on the entries held alone, not on their order. | §5 |
| Removed writer signs a new entry at a seq below its tip, or other bytes at a kept seq | Refused (`OutsideCut`) at every reader, in any arrival order: the chain of the tips decides and binds each kept entry's digest. | §3.8 |
| Removal cut's chain withheld | The entries it keeps wait, neither applied nor refused, the missing link asked for by its exact digest from any holder; never accepted unbound. | §3.8, §7.4 |
| Wrong key granted | Refused against the epoch's key check; the right key from any device is taken. | §6.2, §6.5 |
| Writer behind on a seal | Its unsealed entry is refused (`Unsealed`) in a sealed space; its later sealed entries do not wait for it. | §3.8, §6 |
| Relay or repository of another person | Carries ciphertext and grants wrapped to one device each; reads no payload and no key, and sees the metadata §6.7 lists. | §6.7 |
| Lossy link (packets dropped, delayed past the lifetime) | Every fetch that missed is asked again while the log still wants it — pausing 250 ms doubling to 4 s, then a minute after 16 misses — never waiting for a new notice; within one ask an unanswered Interest is expressed again under a fresh nonce; a notice naming nothing held costs bounded asks. | §7.3, §7.4 |
| Owner lists thousands of persons | A node adopts, refreshes and judges at most 64 self-certifying persons for one space and 256 in all; the rest are logged and told, their entries waiting. | §9.4 |
| After a restart a path serves only an older version of a member's context | The newest version adopted is kept signed, held again at start and refreshed from by continuity; an older version, that number with other content, or a branch not descending from it is refused. | §9.4 |
| Value in pieces, a piece forged or missing | A piece verifies by the digest its parent lists or is dropped; the value is `Unavailable` until whole; nothing is stored of a partial value. | §8 |
| Space created by an outsider under an owner's name | Its `Members` entries are refused (`NotMember`): only keys of devices of the owner's person, under its namespace by name, carry them. | §3.8, §9.9 |
| Channel sender or receiver removed or revoked | The gate flips on the first frame after the removal or revocation is held. | §11 |

The durability cases — a crash at each point, with and without a peer, with and
without `durable`, a restored image, a failing disk — are the matrix of §4.9.

## 13. Conformance

The conformance suite is `ndn-data-conformance` in ndn-sim (the crate keeps its name). Each case has an id,
a title, the **property it guards** and a body written once over a neutral
trait (`Spaces`: `create`, `change`, `members`, `put`, `get`, `open`,
with plain data types, and hooks for crashes, images, keys and the
network); the suite has one provider, over `ndn-heap` (it had two while the former `ndn-data` ran beside it, and the ids are those of that time). A case MUST NOT be weakened to
pass: a failure is a defect of the implementation, or a mistaken re-expression
of the case, and is corrected there. Every case also runs over lossy and
reordering networks (seeds 0 to 39, `--faulty`), and the faulty runs are
deterministic for one seed (`--check-determinism`); the cost columns the suite
prints (`round_trips`, `bytes`, `signatures`, `converge_ms`, from `Node::signatures`
and `Node::held`) are a measurement, never a verdict.

The tables name the property each case guards, in this layer's terms, and the
tests of the `ndn-heap` crate that already hold it (names as in the crate; "suite
only" says the case is shown by the suite alone). A property the layer no longer
has is said so.

### 13.1 The core cases

| Case | Property | Crate tests |
|---|---|---|
| c1 | Two devices' offline writes to one path are distinct entries that converge on every device to one value, the head of highest digest, and are never reported as equivocation | `two_offline_writers_converge_on_the_highest_digest`, `concurrent_versions_give_one_winner_in_any_order`, `register_state_is_independent_of_arrival_order`, `d9_a_crash_between_put_and_flush_never_re_signs_a_seq_a_peer_saw` |
| c2 | Removing a person is a chain cut: the entries inside it stay, a later one by her is refused at every reader whatever date it claims | `a_removed_writers_entry_inside_the_cut_is_kept_and_outside_it_refused`, `an_entry_by_a_removed_person_after_the_tip_never_counts_in_any_arrival_order`, `an_owners_removal_binds_what_it_holds_and_the_cut_survives_a_restart` |
| c3 | Revoking a stolen key is a cut: what others had seen from it stays, nothing the thief signs later is accepted, whatever date it claims; a device whose own key is revoked here signs nothing | `a_cut_keeps_exactly_what_the_device_holds_verified`, `a_thiefs_entry_first_verified_after_the_loss_is_left_out`, `a_revoked_key_is_outside_its_cut`, `a_device_whose_key_is_revoked_here_is_refused_by_name` |
| c4 | Seal audiences are persons (devices and groups are not audiences here): a reader opens what its person may read, and a person outside the audience cannot; a writer outside the audience is told so; a relay sees no path | `a_writer_in_a_private_space_seals_and_a_reader_outside_the_audience_gets_sealed`, `a_writer_outside_the_audience_is_told_so_not_to_retry`, `an_audience_member_waiting_for_its_key_is_told_to_retry_not_sealed`, `may_grant_refuses_each_condition_and_names_which`, `a_non_reader_gets_no_answer_and_the_granter_fetches_nothing`, `a_relay_sees_no_path` |
| c8 | A device back after a long absence fetches only what changed and reports exactly the changed paths, in far fewer round trips than one per entry | `a_returning_device_fetches_only_what_changed` (in `sync_tests` and over a forwarder in `mesh_net_tests`), `a_gap_in_the_notice_is_backfilled_in_a_window`, `a_cold_open_reads_one_marker_per_device_not_one_per_entry` |
| c9 | A space replicates exactly its members' logs: every member's entry reaches the others, and a non-member's entry under the same path reaches no one | `an_entry_before_the_members_entry_that_admits_its_writer_waits_for_it`, `a_listed_writers_own_device_packets_verify_and_nothing_else_of_hers_does`, `a_person_no_listing_names_has_nothing_judged`, `a_non_writer_put_is_refused_not_allowed` |
| k1 | No validity depends on a reader's clock: a key whose certificate lapsed is refused until the owner ends it, and after the cut a reader a year ahead still accepts what was signed before the lapse | `a_key_lapsed_by_this_clock_is_lapsed` (the cut half: suite only) |
| k2 | A revoked key's entry outside its cut is refused at every honest device, one that joins after the revocation included, while the entries inside stay readable | `a_revoked_key_is_outside_its_cut`, `what_a_revocation_refused_is_listed_and_not_kept` |
| k3 | Re-admitting an entry outside a cut brings back that entry only: not the key's next entry, nor the same seq in another space | `a_withdrawn_entry_is_taken_back_only_when_offered_again_and_verified`, `the_cut_names_satisfy_check_cut_names` (the re-admission itself is a trust-context operation: suite only) |
| k4 | A revocation that reaches a device is re-checked against what it accepted: an entry outside the cut is withdrawn and told to the `get` streams that gave it, the entries inside stay | `a_late_cut_withdraws_what_it_does_not_keep`, `a_context_the_keyring_adopts_is_announced`, `a_key_revoked_while_the_node_was_off_is_withdrawn_at_start` |
| k5 | A renewed certificate continues the key's log: entries signed before and after stay valid at every reader, also once the old certificate expired | suite only (the judge's mapping, §9.2, is in `a_signer_of_a_held_namespace_is_valid_and_named`) |
| k6 | After the namespace recovers from a compromised root a revoked key's cut still holds everywhere, a device joining later included, and honest data verifies under renewed certificates | `the_authority_is_the_context_the_node_holds_for_the_key` (the recovery flow: suite only) |
| k7 | A thief's entries between the theft and the owner's report stay out of the cut though the owner's node held them: the cut keeps only what was first verified before the stated loss, the node takes nothing new of a suspected key, and the honest entries left out come back one by one | `a_thiefs_entry_first_verified_after_the_loss_is_left_out`, `a_suspected_keys_new_entries_are_not_taken_until_its_revocation`, `an_unreadable_entry_is_left_out_and_listed`, `unsuspect_lifts_every_space_and_a_non_key_is_refused` |
| k8 | A friend's guest key's authority over data ends with its certificate (the writer is `/bob/guest/phone`, a device of the listed writer Bob: a guest of the owner's own namespace holds none of the owner's powers, §1.2): what it signs after the lapse is refused by a reader whose clock says so, and the host is told once per entry; after the cut of Bob's root, what it wrote before is accepted and what it wrote after stays out | `a_key_lapsed_by_this_clock_is_lapsed`, `a_refusal_the_judge_or_the_mark_makes_is_alerted_once_and_replayed`, `only_the_cuts_of_keys_a_context_governs_raise_wants` (the cut half: suite only) |
| k9 | A cut binds the bytes it keeps: a device joining after the revocation reads the honest entry at every name in the cut, and the thief's other bytes at one are refused, also when a forwarder saw the thief's copy first | `the_cut_binds_the_digest_of_the_key_that_verified_each_entry_without_a_second_verification`, `other_bytes_at_a_kept_seq_are_refused` (the forwarder half: suite only) |
| k10 | A later trust-context version that revokes an issuer re-judges what a device holds through it: the entry is withdrawn and told, on adoption and after a restart, and an honest entry returns once its key is certified anew | `a_key_revoked_while_the_node_was_off_is_withdrawn_at_start`, `a_context_the_keyring_adopts_is_announced` |
| o1 | A cut that arrives is re-checked against what was already accepted: an entry accepted before and refused by the cut is withdrawn and told as withdrawn | `a_late_cut_withdraws_what_it_does_not_keep`, `withdrawing_a_head_restores_the_entry_it_superseded`, `withdrawal_leaves_what_never_applying_would_have_left` |
| o2 | Entries outside a revocation cut are refused until the owner re-admits specific ones by name and digest; exactly those return, the thief's stay out, even one at the same name, also at a node that heard the thief first and kept the honest entry as evidence | `what_a_revocation_refused_is_listed_and_not_kept`, `a_withdrawn_entry_is_taken_back_only_when_offered_again_and_verified`, `the_second_packet_kept_as_evidence_takes_the_name_when_the_first_is_refused`, `the_honest_copy_kept_as_evidence_is_applied_when_the_owner_readmits_it` |
| o3 | Completeness is per writer: a reader holds exactly each other member's chain up to its tip, and an offline member is a tip that has not moved, not a gap the reader cannot see | `a_gap_in_the_notice_is_backfilled_in_a_window`, `one_new_entry_is_one_fetch`, `a_restart_finds_the_fold_the_register_and_the_held_ranges` |
| o4 | A reader keeps up with a writer that never pauses: it comes to hold everything written before it looked, then every entry up to any later moment | `a_replayed_stale_notice_never_stops_the_fetch_of_a_newer_entry`, `a_gap_in_the_notice_is_backfilled_in_a_window`, `one_new_entry_is_one_fetch` |
| o5 | With one packet in five lost on its way to each device, the first entry a writer seals reaches a reader's `get` opened within seconds, not minutes: a grant, an epoch key, an entry that missed is asked again with a capped back-off until held | `a_forged_entry_is_asked_again_with_growing_pauses`, `the_grant_pull_walks_creator_then_relays_with_backoff` (the loss profile: suite only) |
| p1 | A put never waits on another device | `a_put_never_waits_on_the_network`, `put_visible_at_once_is_served_before_the_flush_returns` |
| r1 | Two owner devices remove readers at once: the facts merge, removal wins, each repairs, writers seal in one complete epoch, and a removed reader reads nothing written after both are known | `concurrent_removals_leave_a_complete_epoch_after_each_owner_device_repairs`, `concurrent_removals_end_with_one_complete_epoch`, `a_removed_reader_leaves_no_epoch_in_force_until_the_owner_repairs`, `an_owner_device_signs_the_epoch_a_members_entry_of_another_leaves_incomplete`, `a_writer_never_seals_in_an_outgrown_epoch` |
| r3 | A device under the owner's name reads only while its **person** is in the audience: the premise of the old case, a device of the owner locked out of a space its person still reads, does not exist here (the audience is persons), so the case is re-expressed over a device of another person under the owner's name | `a_writer_device_under_the_owners_name_but_of_another_person_cannot_carry_members_or_epoch_entries`, `a_device_of_another_person_under_the_owners_name_does_not_sign_members_or_epoch_entries`, `a_writer_in_a_private_space_seals_and_a_reader_outside_the_audience_gets_sealed` |
| r4 | An addition on one owner device and a removal on another, concurrent, both stand: the added person writes and reads everywhere, the removed one stays removed, his later entries refused and nothing sealed after both is opened by him | `fold_state_is_independent_of_arrival_order`, `removal_beats_an_add_of_the_same_id`, `an_entry_by_a_removed_person_after_the_tip_never_counts_in_any_arrival_order` |
| r5 | A removal cut binds the entries it keeps to their bytes: a reader that never held a kept entry refuses other bytes the removed writer signed at its name (`OutsideCut`) and reads the honest entry once a holder answers | `other_bytes_at_a_kept_seq_are_refused`, `two_packets_at_one_name_are_evidence_and_the_key_is_suspected` |
| r7 | A person removed in one entry stays removed when a device that had not seen it signs the next listing of her: every device ends with one membership, the removed person neither writer nor reader, her later entries refused | `removal_beats_an_add_of_the_same_id`, `fold_state_is_independent_of_arrival_order`, `removed_writers_lists_each_person_removed_and_not_readmitted` |
| h1 | A payload larger than an entry travels in pieces under its entry's name, each verified by the digest its parent lists: a reader reads exactly the bytes written, and it stays sealed to its audience all the way (a relay sees only its size) | `a_1_mib_payload_round_trips_through_pieces`, `a_1_mib_payload_reaches_the_peer_in_pieces`, `a_payload_over_the_inline_limit_round_trips_in_pieces_in_one_entry_batch`, `a_tampered_piece_is_refused_alone`, `a_sealed_payload_shows_only_its_size`, `a_blob_head_is_unavailable_until_assembled` |
| h10 | An entry reaches a reader from another member that holds it, the writer offline and no cache holding it: the holder answers with the writer's own signed entry (sealed, as ciphertext) and the reader verifies it against the writer's key | `a_held_copy_is_served_only_if_admitted`, `a_notice_naming_this_device_is_fetched_from_relays_never_from_itself`, `a_bad_piece_is_never_taken_and_another_holder_is_asked` |
| f1 | One `Members` entry and one grant per reader per epoch let a reader read every path of a space, however many there are (the per-path way of the old layer does not exist here) | `a_new_device_of_an_admitted_person_gets_the_key_by_a_grant` |
| w1 | One `get` of a space reports every path under it, those created after it began included, whoever writes them, each tagged with its path, and never hands one `get` the same entry twice | `create_put_get_remove_round_trip`, `get_lists_held_then_live_and_loses_nothing_past_the_queue` |
| n1 | A person named by her genesis key is adopted by name alone, version 1 fetched and checked as signed by the key the name hashes, and another key's version 1 for that name is refused and left held nowhere; once adopted, a space shared with her is read and written both ways | `a_person_listed_by_a_members_entry_is_adopted_for_that_space_only`, `an_unheld_person_is_judged_pending_until_adopted`, `adoption_survives_a_restart` |
| n2 | Members of one space named by their keys read each other with no gesture beyond the owner's listing: a device adopts, for that space's data alone, every self-certifying writer an owner-signed entry lists, and drops her when the listing does, her old entries kept by the cut | `a_person_listed_by_a_members_entry_is_adopted_for_that_space_only`, `a_person_no_fold_lists_is_released`, `a_listed_writers_own_device_packets_verify_and_nothing_else_of_hers_does`, `a_listing_past_the_caps_adopts_the_first_and_reports_the_rest` |
| d8 | The writes of a put reach the store as one batch without changing what a peer sees: sixty back-to-back puts take consecutive seqs and all arrive in order; after `close` and a start on the store the next put signs the next seq | `batches_reach_the_store_as_one_apply`, `an_own_put_is_signed_chained_stored_in_one_batch_and_applied`, `a_clean_close_leaves_no_hole_and_no_gap_statement`, `start_restores_held_spaces`, `each_structural_entry_holds_everything_after_it_until_its_own_flush` |
| m1 | A Puts entry is one act within its space: two devices each write a burst of 32 paths offline as one `put_many` entry, and every device converges on the same value at each path (per path, the put of highest rank; one entry is a head of many paths); a later single put supersedes one path of a burst and leaves the others; withdrawing a burst's writer ends every put of the entry together | `a_puts_entry_applies_every_path_as_one_entry_and_a_restart_reads_the_same_heads`, `a_later_put_supersedes_one_path_of_a_puts_entry`, `withdrawing_a_puts_entry_restores_every_path`, `a_sealed_puts_entry_opens_applies_and_withdraws_whole`, `register_heads_are_entry_and_path`, `put_many_writes_every_path_as_one_entry_and_refuses_what_does_not_fit` (held and attached); the two devices offline and the removal's withdrawal: the suite's `m1` |
| l1 | Lazy values: a path written four times (the first, 2,048 octets, in pieces) is walked back from its head by each entry's signed `after` (`earlier`) on the writer and on a reader, every version reads as written (`kept_entry`), and the superseded value in pieces is fetched only when asked for; the band is enforced at both ends by the decoder | `the_band_is_held_at_both_ends_on_both_sides`, `a_hostile_blob_is_refused_whatever_it_claims`, `a_band_value_written_with_pieces_is_a_blob_assembled_locally`, `a_superseded_blob_is_not_fetched_by_default`, `kept_entry_fetches_a_superseded_blob_while_asked_and_stops_when_the_caller_does`, `the_asked_set_is_bounded_and_drops_the_oldest_ask`, `inline_history_is_read_with_no_network_and_earlier_walks_back`, `earlier_of_a_puts_entry_is_the_put_at_the_given_path`, `a_sealed_non_reader_gets_sealed`, `history_reads_superseded_values_and_walks_back_alike` (held and attached) |

### 13.2 Durability (this layer only)

Over the hooks `crash` (the store's image at the last returned `sync`, the node
dropped, a start from the image), `image`, `restore` and `block_flush`.

| Case | Property | Crate tests |
|---|---|---|
| d9 | A crash between a put and its flush never makes the device sign a different entry at a seq a peer saw | `d9_a_crash_between_put_and_flush_never_re_signs_a_seq_a_peer_saw`, `no_two_entries_at_one_seq_for_random_crash_points`, `never_signs_above_r_durable` |
| d10 | The same with the peer reachable: the entries the peer held come back whole, adopted, with no hole for them | `d10_a_crash_between_put_and_flush_with_the_peer_reachable_returns_the_entries_whole`, `recovery_adopts_only_own_entries_that_verify_chain_and_lie_within_r_durable` |
| d11 | With no peer, the hole is signed and readers do not wait for it | `d11_with_no_peer_the_hole_is_signed_and_readers_do_not_wait`, `the_first_entry_after_an_unclean_open_states_the_gap`, `a_void_declared_by_a_gap_statement_is_never_asked` |
| d12 | A restored old image with peers online raises `RolledBack`, applies the own entries above the reservation that chain (so this device and its peers read the same value), and signs above them: nothing is re-signed | `d12_a_restored_old_image_with_peers_online_raises_rolledback_and_reuses_nothing`, `an_old_image_applies_every_own_entry_that_chains_and_resumes_above_them`, `an_own_entry_above_r_durable_that_chains_to_nothing_held_raises_rolledback_and_waits`, `recovery_adopts_only_own_entries_that_verify_chain_and_lie_within_r_durable` |
| d13 | A killed process loses nothing that returned | `d13_kill_9_loses_nothing_on_fjall`, `d13_kill_9_loses_nothing_on_redb`, `kill_9_loses_nothing_on_fjall`, `kill_9_loses_nothing_on_redb` |
| d14 | A failed reservation flush refuses puts past `R_durable` with the disk's reason, raises `StoreFailed`, and reads continue | `d14_a_failed_reservation_flush_refuses_puts_past_r_with_the_disks_reason_and_reads_continue`, `a_failed_flush_is_sticky_and_refuses_signing_past_r_durable_with_the_disks_reason_and_reads_continue` |
| d15 | A durable put survives a power cut, whenever the power goes, also while the disk image of an earlier flush is being replaced | `d15_a_durable_put_survives_crash`, `a_power_cut_keeps_what_a_returned_flush_covered_on_fjall`, `a_power_cut_keeps_what_a_returned_flush_covered_on_redb`, `a_power_cut_at_any_moment_leaves_a_whole_image_on_fjall`, `a_power_cut_at_any_moment_leaves_a_whole_image_on_redb` |
| d16 | A `Members` or `Epoch` operation is invisible to peers before its flush | `d16_a_members_operation_is_not_served_or_announced_before_its_flush`, `a_structural_entry_is_released_only_after_a_flush_that_covers_it`, `a_structural_entry_is_never_released_when_its_flush_fails` |

### 13.3 Chain, fold, grant (this layer only)

| Case | Property | Crate tests |
|---|---|---|
| q1 | Equivocation evidence: two packets at one name from a copied key are both kept, `Alert::Equivocation` is raised for an entry of any kind, the key is suspected and its new entries are not applied | `two_packets_at_one_name_are_evidence_and_the_key_is_suspected`, `equivocation_in_a_members_or_epoch_entry_is_reported_to_the_host`, `a_suspected_keys_new_entries_are_not_taken_until_its_revocation` |
| q2 | A removal keeps exactly the chain ancestors of its tips: an orphan inside a declared gap is kept, other bytes at a kept seq refused, an entry above the tip refused; a fork among a removed writer's entries is the cut's to settle and is still told as an equivocation | `an_orphan_inside_a_gap_is_kept`, `other_bytes_at_a_kept_seq_are_refused`, `a_removed_writers_entry_inside_the_cut_is_kept_and_outside_it_refused`, `an_entry_by_a_removed_person_after_the_tip_never_counts_in_any_arrival_order`, `a_removed_writers_fork_below_the_tip_is_told_and_not_refused_as_a_chain_fork` |
| q3 | The membership fold depends on the entries held alone: three devices applying the same `Members` entries in different arrival orders while offline hold the same members and epoch | `fold_state_is_independent_of_arrival_order`, `withdrawing_a_members_entry_equals_never_having_seen_it` |
| q4 | A cold device joining a space whose writer crashed twice fetches every entry and asks for no seq inside a declared gap beyond the miss bound | `a_void_declared_by_a_gap_statement_is_never_asked`, `a_gap_in_the_notice_is_backfilled_in_a_window` |
| q5 | Two owner devices remove two readers at once: after the repair writers seal in one complete epoch and neither removed reader opens later entries | `concurrent_removals_leave_a_complete_epoch_after_each_owner_device_repairs`, `concurrent_removals_end_with_one_complete_epoch`, `a_writer_never_seals_in_an_outgrown_epoch` |
| q6 | A new device of an admitted person gets the epoch key by grant and reads that epoch's history; a removed person's new device is refused | `a_new_device_of_an_admitted_person_gets_the_key_by_a_grant`, `a_reader_added_by_an_add_reads_the_history_of_that_epoch`, `a_removed_reader_is_refused_every_later_grant` |
| q7 | A reader added after the creation and removed again leaves its epoch out of force though the epoch's audience never changed: a new epoch is signed and the removed reader opens nothing written after | `a_reader_added_to_an_epoch_and_removed_leaves_it_out_of_force`, `holders_keep_every_reader_ever_named_to_an_epoch_and_the_audience_only_the_standing`, `holders_never_shrink_and_bound_the_epoch_in_force`, `a_reader_added_by_change_and_removed_again_cannot_open_the_next_put`, `a_reader_added_by_an_add_and_removed_reads_nothing_written_after` |
| q8 | An epoch a held epoch replaces is never in force, whatever the order of the creators' names, and returns when the replacing entry is withdrawn | `an_epoch_a_held_epoch_replaces_is_never_in_force_whatever_their_order`, `withdrawing_an_epoch_equals_never_having_seen_it`, `only_a_put_or_an_epoch_names_what_it_supersedes` |
| q9 | A reader's device whose key is revoked is granted no key and the epoch it held goes out of force: an owner device signs one new epoch that replaces it, a restart none more; a granter's kept seal key and grant never outlive a revocation | `may_grant_refuses_each_condition_and_names_which`, `an_asker_with_a_revoked_key_gets_no_grant`, `a_reader_device_with_a_revoked_key_is_refused_every_grant`, `a_kept_seal_key_and_grant_are_not_served_after_the_judge_moves`, `revoking_a_reader_devices_key_makes_an_owner_device_sign_a_new_epoch_once` |
| q10 | Forgetting pieces: a device forgets the pieces of a superseded value and reads it as unavailable until it fetched them again from another holder; when the writer forgets its own, its piece Interests are Nacked and a reader gets the value from a device that holds it; a forged piece is still refused; a current value is never forgotten; a withdrawal that makes the value a head again owes it again | `forgetting_a_head_is_refused_as_a_current_value`, `a_forgotten_blob_drops_its_pieces_and_keeps_its_entry_and_marker`, `forgotten_survives_a_restart`, `a_forgotten_piece_is_not_served`, `a_withdrawal_owes_a_forgotten_value_again_and_a_peer_refills_it`, `kept_entry_refetches_a_forgotten_value`, `a_forged_piece_of_a_forgotten_value_is_refused` |

### 13.4 Channels (with the channel suite)

The channel is specified and tested in [channel.md](channel.md). The cases of the signals
it replaced (e1–e19) are the conformance suite's channel cases c23–c41, ported or
deleted one by one in its case table; the suite carries the delivery cases. This layer
owns the gate (§11), and its crate tests are these:

| Case | Property | Crate tests |
|---|---|---|
| g1 | A stranger's ask is refused without a signature check; a reader never sends and a Data signed by one is refused | `a_strangers_ask_is_nacked_and_costs_no_signature_verification`, `a_reader_cannot_be_a_sender_and_a_data_from_one_is_refused` |
| g2 | From the moment a device holds the entry that removes a member, or the revocation of a key, it is not answered, its session ends and the channel is re-keyed | `a_removed_receiver_is_not_answered_and_the_channel_rekeys`, `a_removed_sender_is_dropped_at_the_generation_move`, `a_revoked_senders_session_is_dropped_when_the_trust_generation_moves`, `a_revoked_receivers_key_rekeys_the_channel_and_drops_it_with_no_change_of_members` |
| g3 | A sealed space's channel is for the audience of the epoch in force | `a_sealed_space_ask_outside_the_audience_gets_a_signed_refusal_that_says_what_to_do`, `an_ask_naming_an_epoch_the_sender_does_not_have_in_force_is_refused_stale_or_not_ready` |
| g4 | A `guest` or a `node` device of the owner or of a member stands in no role; a suspected key does not stand until it is unsuspected; a reader stands as listed and not as a writer | `a_guest_or_node_device_does_not_stand_in_any_role`, `a_suspected_key_does_not_stand_until_unsuspected`, `a_reader_stands_as_listed_and_not_as_a_writer` |

### 13.5 Invitations (with `ndn-invite`)

The protocol of an invitation (offers, secrets, proofs, short codes) is
`ndn-invite`'s and uses this layer through `change`, `get` with state notices, `open`
and `ready`, and the grant pull. The cases keep their ids; this layer's own
tests of the part they use are named, and the rest
is suite only.

| Case | Property | Crate tests |
|---|---|---|
| i1 | A stranger with only a code becomes a member with the role the offer names and each side reads what the other writes | `a_new_device_of_an_admitted_person_gets_the_key_by_a_grant` |
| i2 | A code once used admits nobody else; its user asking again is answered again | suite only |
| i3 | A code past its expiry admits nobody | suite only |
| i4 | Wrong tries count durably across a restart, then the offer closes for good | suite only |
| i5 | A code replayed by a third party admits one key, never two | suite only |
| i6 | An ask forged without the secret is counted and grants nothing | suite only |
| i7 | A join while the inviter is unreachable is refused as not ready and spends nothing | suite only |
| i8 | A joiner cannot claim a namespace that overlaps one the inviter trusts | suite only |
| i9 | A code cannot make the joiner trust a namespace overlapping one it trusts | suite only |
| i10 | Removing a member who joined by a code lasts: asking again with the code never makes it a member again | `removal_beats_an_add_of_the_same_id`, `a_removed_reader_is_refused_every_later_grant` |
| i11 | A stranger cannot close someone else's offer; a used offer counts no tries | suite only |
| i12 | A member removed from another device of the owner never comes back by its code | `removal_beats_an_add_of_the_same_id`, `a_fresh_id_readmits` |
| i13 | A closed offer admits no one new yet answers the writer it admitted until it expires | suite only |
| i14 | A join returns once the joiner may write and says what it waits for | `a_non_writer_put_is_refused_not_allowed`, `a_sealed_entry_without_the_key_is_held_closed_and_opens_when_the_key_arrives` (`ready`, `NotReady`: §10.3) |
| i15 | An offer's admission makes one grant to link, for the admitted key only | suite only |
| i16 | A held entry that leaves the person out ends the grant, and a restart keeps the rest | `a_members_entry_that_only_removes_a_reader_is_a_membership_change` (the membership change the grant follows), `a_members_removal_ends_the_grant_through_the_spaces_state_notice`, `puts_in_a_followed_space_cost_no_judgement` |
| i17 | A held entry that demotes the person changes the grant's role, and a restart keeps it | `a_members_entry_that_only_removes_a_reader_is_a_membership_change` |
| i18 | Two offers to one person are two grants, and an entry ends one space's alone | suite only |
| i19 | A person let go takes the entry that lets them go and says so | suite only (needs the host surface of `ndn-invite` to fetch an entry) |
| i20 | Writers invited by separate invitations read each other through the inviter's copy | `relays_are_vouched_for_ranked_and_bounded`, `a_held_copy_is_served_only_if_admitted` |
| i21 | A member let go and invited again joins the sealed space and writes again | `a_fresh_id_readmits` |
| i22 | The joiner's list of joined spaces follows the members in force | suite only |
| i23 | The joiner holds a grant for the inviter, told once and re-derived from the entries | suite only |
| i24 | Mutual invitations make an inviter's entry and a mirror entry that end one by one | suite only |
| i25 | A short code joins: one line, a first contact dialled once, a hint record fetched | suite only |
| i26 | A short code is refused saying why: a typo, a wrong count, a closed, expired or unanswered offer, an altered record | suite only |

### 13.6 Cases that are not carried over

| Case | Why |
|---|---|
| p2 | its premise, narrowing a folder by a collection's own record, does not exist; its sealing half is `a_writer_never_seals_in_an_outgrown_epoch` |
| r2 | an audience of people-groups has no counterpart here |
| r6 | the upgrade of an old-form (unbound) cut has no counterpart: a removal cut is tips from the start (§9.6) |
| f3, f4 | a collection's first own record and a host's list of a folder's members have no counterpart; what a host reads of members is `members()`, with `GetNotice::Members` to tell it changed (§10.3, §10.4) |

### 13.7 What a conforming implementation shows

An implementation conforms when every case of §13.1 to §13.5 and §13.10 that applies to it
passes on it, clean and under each faulty seed, with the same body for every
implementation (a second provider, run beside this one, shows no id whose status
differs from this one's). Every property of §1.6 is held
by named crate tests (§14.2) and shown again by cases of this section; a case
that fails where its crate tests pass is a missing crate test, added first.

### 13.8 Measured: put to get

What the reference implementation measured, **on one shared machine** (load
average 12 to 13 on 64 CPUs, four cores with idle SMT siblings picked per run, a
release build at ndn-rs `24ea1e95`). It is a measurement, not a conformance
condition: the numbers move with the machine and are recorded so that a later
change can be compared, and the targets are the ones the design was held to.

The setup is the `put_watch` example of the crate: two `Node`s, one device each of
`/alice`, on two app faces of **one** forwarder, a fjall store each on disk;
every validator holds every certificate, so each entry the second node takes
goes through the whole durable judgement (one signature verification). A's `put`
starts the clock and B's `get` of the kept values yielding that value stops it (the figures below were taken when B read through `watch`, since removed); 10 warm-ups, then
200 runs of each size back to back, in each of 16 process runs. The flush is
off the path: it runs while the notice travels.

| Size | p50 of a process run: min / median / max, ms | p95, median, ms | Target p50, hard fail | Verdict |
|---|---|---|---|---|
| 1 KiB | 0.344 / 0.479 / 0.759 | 0.757 | ≤ 0.7 ms, above 1.0 ms | median within the target; **2 of 16 process runs above 0.7 ms** (0.725 and 0.759), none above 1.0 ms |
| 16 KiB | 0.788 / 0.993 / 1.353 | 1.521 | ≤ 1.6 ms, above 3 ms | within the target in 16 of 16 |
| 1 MiB | 19.3 / 23.1 / 27.2 | 32.9 | ≤ 45 ms, above 70 ms | within the target in 16 of 16 |

One run in the form of the ladder's rows (p50 / p95, ms): the put on A to B's
watch yielding, 1 KiB 0.428 / 0.811, 16 KiB 1.156 / 1.572, 1 MiB 22.849 / 33.622;
A's `put` returning, p50, 0.137, 0.234 and 5.571. No run took over 150 ms. At 1
MiB, 100 traced runs made 260 fetches each: none answered after a
re-expression, none missed.

**After `watch` was removed** the example reads through `get`, over the same register and
queue, and a space with no state feed pays one relaxed load of a counter per routed call
(§10.4). Runs of 300 a size on the same shared machine (load 12 to 13, four pinned cores),
interleaved with the last `watch` build (the figures above): the machine alternates between a fast
and a slow mode from run to run, and each build was seen in both. 1 KiB p50 / p95 ms: `get`
0.347 / 0.680 (fast), 0.758 / 0.845 to 0.791 / 0.879 (slow); `watch` 0.335 / 0.650 (fast, earlier),
0.682 / 0.807 to 0.754 / 0.856 (slow). 16 KiB p50: `get` 0.850 to 0.935, `watch` 0.890 to 0.905. A's
`put` returning, p50: 0.072 and 0.142 to 0.148 for `get`, 0.103 to 0.147 for `watch`. No figure
above changes.

**Where a 1 KiB put's time goes** (hot, p50 ms after the put began): `put_returns`
0.077, `announce` 0.080, `sync_update` 0.121 (the notice, +0.041), `fetch_out`
0.159, `fetch_in` 0.230 (the round trip, +0.072), `verify_begin` 0.234,
`judged` 0.348 (+0.114: the durable judgement, one Ed25519 verification), `watch_send`
0.389 (+0.04: admit and tell), the watch yields at 0.397. The 1 MiB put spends
about 17 of its 23 ms fetching its 260 pieces (window 32) and A about 4 to 6 ms
cutting, hashing and writing it.

**The machine moves it.** With 10 ms of idle between runs the medians were 0.82,
1.81 and 26.9 ms (1 KiB, 16 KiB, 1 MiB) and with 100 ms 0.93, 1.82 and 34.7: a
put that follows silence misses the 1 KiB and 16 KiB targets on this machine,
and every stage of the timeline grows alike, which the measurer reads as CPU
frequency and idle-state exit rather than one stage of the code. A sealed space
measured 0.64, 1.17 and 28.9 ms, two worker threads 0.43, 0.81 and 19.3.

**Cold open of 100,000 entries** (fjall, 120 MiB on disk, 100,000 paths, 15,300
puts a second to build): the store opens in 0.83 to 0.91 s, `Node::start` takes
2.1 to 2.4 s after a clean close and 2.5 to 3.1 s after `shutdown` (an unclean
start), the first `kept` answers in 0.04 to 1.2 ms, and a first listing
(of a `watch` then, now of a `get`) takes 0.63 to 0.69 s. Start plus first `kept` (0.9 s of store open
included) is under 5 s; the layer has no checkpoint, and a start over 5 s is to
be reported to the owner of the layer, checkpoints being a later work. With
1,000 paths of 100 versions each: store open 57 ms, `Node::start` 0.28
to 0.40 s, first `kept` 0.014 ms, listing 5.4 ms.

### 13.9 The sibling surface (this layer only)

| Case | Property | Crate tests |
|---|---|---|
| s1 | An extension answers the Interests under the keyword it registered, signed by the device's key and verified by a peer, and no others: an unregistered keyword and a core one are Nacked and never reach it; the core router serves as before | `an_extension_answers_its_keyword_only` |
| s2 | The node signs for its extensions only `<D>/32=<keyword>/…` of a registered keyword; every other name is refused and signs nothing | `sign_packet_refuses_a_name_no_extension_owns` |
| s3 | An extension claiming a core keyword, a keyword already claimed, none, or a word that is no keyword is refused, and a refused claim registers none of its keywords | `extend_refuses_a_core_keyword_and_a_duplicate`, `every_keyword_the_layers_names_carry_is_a_core_keyword` |
| s4 | A device an offer admitted is told `NotReady` (retry), not `NotAllowed`, until the fold lists its person; the note is removed when it does, survives a restart, is not made for a listed person, and ends (`NotAllowed` again) when the admission was undone before the device ever saw it listed | `note_joined_turns_not_allowed_into_not_ready_until_listed`, `a_joined_note_survives_a_restart`, `a_joined_note_ends_when_the_listing_it_waited_for_was_undone` |
| s5 | One entry is fetched by its log name and admitted by the ordinary judge: held and applied, nothing else fetched; a refused entry is refused to the caller; none answered is `Unavailable` | `fetch_entry_admits_one_entry_by_name`, `fetch_entry_does_not_admit_what_the_judge_refuses` |
| s6 | The Members entry that removed a person is named identically by every node holding the same entries, and by none for a person listed, never listed, or the owner | `removed_by_names_the_members_entry_that_removed_a_person`, `removal_record_names_the_lowest_entry_that_removed_a_person_listed_no_more` |
| s7 | The node lends its key store, validator, store, clock, config, persons and the persons adopted for spaces | `the_node_lends_its_keys_validator_store_clock_and_persons`, `a_person_listed_by_a_members_entry_is_adopted_for_that_space_only` |

### 13.10 The attach records (with the conformance suite, and what it cannot express)

The records that cross an attach link (§16) are read and written by two programs that may be written apart, so their octets are what a second implementation must match. The suite carries them as **three cases over one neutral verb**: `Provider::attach_records` gives an `AttachRecords`, whose `read(octets)` answers what an implementation made of the octets of one record: the record's TLV-TYPE and the octets it writes for it (the canonical form), `Skipped` (an even type no table lists) or `Refused`. The cases use no link, ring, node or network (each plans one device, as every case does, and never touches it), so they run on the faulty network too and are deterministic (`--check-determinism`: identical alone and in the suite). Their vectors are R9's records byte for byte as §16.5.3 gives them (the octets `r9_wire_tests` asserts: 23 vectors, one for each record and each option). With them the suite has 97 cases, and 97 of 97 pass clean and under `--faulty`.

| Case | Property | Crate tests |
|---|---|---|
| c43 | Each of R9's 17 records, in each of its forms, is read as the record the registry numbers (§16.3) and written back as the octets it was given: one canonical encoding | `every_r9_record_round_trips_with_golden_octets`, `the_numbers_are_the_documents` |
| c44 | A record is read by its table (§16.3, §16.4): an unknown even field is dropped; an unknown odd one, a field of another record, a field twice, a missing required field, an octet more or less and a record over 131,072 octets are refused; an unknown even record type is skipped and an unknown odd or retired one refused | `an_unknown_odd_field_is_malformed_and_an_unknown_even_one_is_skipped_in_every_r9_record`, `a_field_not_in_the_records_schema_is_malformed_even_with_a_known_number`, `a_record_type_is_decoded_by_the_table_it_is_in_and_the_rest_is_unknown`, `the_free_numbers_of_r9s_block_are_unknown`, `the_retired_numbers_decode_as_unknown_critical`, `a_record_over_131072_octets_is_refused_and_the_witness_list_is_bounded_by_n` |
| c45 | Each value §16.5.3 bounds (the modes an app may open and read, keys and secrets, the checkpoint message and signature, the witness list's items, the reasons of `CHAN_END`, `READ_END` and `CKPT_REFUSED`, a lifetime, the slots a session lists, a notice's request) is accepted at its limit and refused one step past it, and what is accepted is written in a form that reads again as the same record | `r9_wire_tests` (one test for each field's value), `h_req_is_the_requesters_and_never_0_on_a_request_or_an_answer`, `read_open_with_and_without_h_sender_and_its_set_of_modes`, `the_registry_of_128_to_144_is_the_documents_and_r9s_end_reasons_sit_above_it` |

Each case was shown to fail: with one expectation changed (a record number, an unknown even field made odd, a `CHAN_END` reason accepted that §16.5.3 refuses) all three failed with the offending octets named, and passed again with it restored.

**What does not fit, and why.** The suite's cases are written once over neutral verbs any implementation of the data layer could provide (`Spaces`, `Channels`, the invitation verbs, `AttachRecords`), run on the simulator's forwarders with one `Node` a device. Nothing below can be said over such a surface without making it the reference's own test kit, which would make the case a test of that kit and not a statement of the specification. Each is held by named tests of `ndn-heap` and ndn-ext:

| Behaviour | Why a case cannot carry it | The record |
|---|---|---|
| A link's obligations: back pressure, an atomic blob, the one-second rule, a hostile blob | needs an `AttachLink` and a peer; the only implementations are the crate's loopback and a program's own | `link_tests`, `holder_tests`, `node_tests`, `node_security_tests`, `kill_tests` |
| The holder's judgement of each record, `CKPT_SIGN`'s six steps, `DelegateLimits`, the issuance log, witness mode | needs a `Dispatcher` over a grant table (`AttachAuth`) and a node with a ring host | `holder_delegate_tests`, `holder_delegate_flow_tests`, `holder_read_tests`, `holder_teardown_tests`, `holder_limits_tests` |
| A delegated channel as a remote receiver sees it (a holder-signed checkpoint verifies at an unchanged receiver; `S_AUTHOR`, the slot and siblings) | the sender would be an attached app on a holder with a ring host | `holder_delegate_flow_tests` (a stock receiving node on a real engine), `emit_tests`, ndn-ext `attach_rings.rs` (real rings, real QUIC) |
| The app's `emit` and attached `get`, the relay ring, the welcome gate, a sibling's read | a shared-memory ring (memfds, an eventfd, a control socket) that the simulator's forwarders do not read, and a second process for the real thing | `reader_tests`, `reader_flow_tests`, `emit_tests` (an in-memory ring host), ndn-ext `delegated_rings.rs`, `attach_rings.rs`, `ring_host.rs` |
| The framing attack, a slow sibling, a dying app or holder | ring, holder and remote receiver together | `holder_delegate_flow_tests::the_framing_attack_in_default_mode_is_a_mismatch_and_a_bar_and_the_witness_mode_has_none`, `emit_tests`, ndn-ext `attach_rings.rs` |
| Promotion and demotion in place, reattach | two processes, or two nodes handing a store over | `promote_tests`, `demote_tests`, `reattach_tests`, `kill_tests` |

When an independent implementation of an end of the link exists (ndn-agent is one program over this crate, not a second implementation of the records), `AttachRecords` is the surface it plugs into, and a neutral verb for the holder's judgement could then carry cases of §16.8.1.

## 14. Threat notes

### 14.1 The notes

- **D17: an unbacked counter never raises a head.** A state vector names no
  sender; a counter only decides what to fetch. A head moves only for an entry
  fetched, verified under this device's key and chained, and a counter above the
  head with nothing behind it is reported (`UnbackedCounter`) and changes nothing
  (§4.8, §7.2).
- **Malleable signatures.** Every digest that orders, links or compares is a
  signed-region digest, so a relay's re-signed copy of an ECDSA entry is one
  object (§1.5).
- **Orphans above a cut's tip.** An entry of a removed person above its tip, or
  off the chain of its tip, or of a device the removing owner never held, never
  counts, in any arrival order; a copy already made is not retracted (§3.8, §4.10,
  §5.6).
- **Restore offline with no peer reachable.** A restored backup can sign a seq a
  peer holds; it is detected, attributed and handled as a compromise: re-enrol the
  device (§4.10).
- **A disk that lies about a flush** defeats the barrier: a power loss can then
  make an honest device equivocate (§4.10).
- **History kept forever.** There is no compaction (§1.7, §4.10).
- **Cross-path `after`.** An entry's `after` is honoured literally even across
  paths: a writer can hide another path's head by naming it, with no more power
  than a removal written at that path (§3.9, §10).
- **Equivocation visibility.** It is reported for entries of every kind,
  `Members` and `Epoch` included; both packets are kept and neither is silently
  preferred (§3.7).
- **What a relay sees.** Names, kinds, writers, seqs, chain links, epoch ids, the
  digests an entry supersedes and sizes; with sealing, not the path or the value
  (§6.7). Pieces show only the ciphertext's size (§8.7).
- **The owner rule's second and third halves are checked.** A `Members` or
  `Epoch` carrier must be a device of the owner's *person* (a device under the
  owner's name whose key a deeper context validates cannot carry them) **and**
  an `admin` or `member` device where the owner declares the role layout (a
  `guest`, a `node` relay and a role-less device cannot), at admission, when
  signing, when granting a key and for a channel's standing (§2.1, §3.8 step 6, §9.9, §11.1).
- **Writers that are not readers** of a sealed space cannot hold a key and cannot
  seal (§5.7, §10.7): their `put` answers `NotAllowed`. A sealed space listing
  more than 256 readers is refused before anything is signed (§10.7).

### 14.2 The properties of §1.6 and what holds each

Each property of §1.6 is held by one module and shown by named tests (the
`ndn-heap` crate, under `src/`).

| # | Property | Module | Tests |
|---|---|---|---|
| 1 | A removed writer's new entry never counts: the chain of the tip decides | `log/admit.rs`, `log/chain.rs` | `an_entry_by_a_removed_person_after_the_tip_never_counts_in_any_arrival_order`, `a_removed_writers_entry_inside_the_cut_is_kept_and_outside_it_refused`, `an_orphan_inside_a_gap_is_kept` |
| 2 | Other bytes at a kept seq are refused | `log/chain.rs` | `other_bytes_at_a_kept_seq_are_refused` |
| 3 | Membership converges; removal wins | `fold.rs` | `fold_state_is_independent_of_arrival_order`, `removal_beats_an_add_of_the_same_id`, `a_fresh_id_readmits`, `concurrent_removals_leave_a_complete_epoch_after_each_owner_device_repairs` |
| 4 | A late removal or revocation withdraws what was applied | `log/admit.rs`, `node.rs` | `a_late_cut_withdraws_what_it_does_not_keep`, `withdrawing_a_head_restores_the_entry_it_superseded` (log, register), `a_context_the_keyring_adopts_is_announced` |
| 5 | A writer never seals in an outgrown epoch: one a removed reader holds, or a revoked reader device may hold | `fold.rs`, `log/own.rs`, `space.rs` | `a_writer_never_seals_in_an_outgrown_epoch`, `an_own_members_entry_spawns_no_task_to_sign_its_epoch`, `a_removed_reader_leaves_no_epoch_in_force_until_the_owner_repairs`, `a_reader_added_to_an_epoch_and_removed_leaves_it_out_of_force`, `a_reader_added_by_change_and_removed_again_cannot_open_the_next_put`, `revoking_a_reader_devices_key_makes_an_owner_device_sign_a_new_epoch_once` |
| 6 | An epoch key goes only to whom the records admit, and is checked | `seal.rs`, `serve.rs` | `may_grant_refuses_each_condition_and_names_which`, `a_key_that_fails_the_key_check_is_dropped`, `a_non_reader_gets_no_answer_and_the_granter_fetches_nothing`, `a_removed_reader_is_refused_every_later_grant`, `an_asker_with_a_revoked_key_gets_no_grant`, `a_kept_seal_key_and_grant_are_not_served_after_the_judge_moves` |
| 7 | An unsealed entry in a sealed space is refused | `log/admit.rs` | `an_unsealed_entry_in_a_sealed_space_is_refused`, `a_sealed_entry_in_a_public_space_is_refused` |
| 8 | Digests are signed-region digests | `wire/digest.rs`, `log/admit.rs` | `a_reencoded_copy_has_the_same_signed_digest`, `a_relays_high_s_copy_changes_nothing` |
| 9 | The head survives restart; a replayed lower one changes nothing | `store.rs`, `reserve.rs`, `log.rs` | `a_devices_own_head_after_restart_comes_from_its_ledger_even_if_an_entry_does_not_decode`, `a_device_that_cannot_read_its_own_ledger_does_not_open_the_space`, `a_reopen_in_the_same_process_trusts_only_an_r_a_flush_covered`, `an_own_entry_above_r_durable_that_chains_to_nothing_held_raises_rolledback_and_waits`, `d9_a_crash_between_put_and_flush_never_re_signs_a_seq_a_peer_saw`, `no_two_entries_at_one_seq_for_random_crash_points` |
| 10 | No decision accepts anything because of a clock | `trust.rs` | `a_key_lapsed_by_this_clock_is_lapsed` |
| 11 | A notice is bounded and decides nothing | `heard.rs`, `sync.rs` | `heard_never_displaces_a_vouched_device`, `a_sync_interest_naming_many_devices_leaves_the_list_bounded`, `a_vector_naming_a_device_at_counter_zero_is_ignored`, `a_notice_names_nothing_it_decides` |
| 12 | A miss decides nothing; ask again while owed | `fetch.rs` | `a_forged_entry_is_asked_again_with_growing_pauses`, `a_replayed_stale_notice_never_stops_the_fetch_of_a_newer_entry` |
| 13 | A space replicates exactly its members' logs | `log/admit.rs`, `node.rs` | `a_members_entry_from_a_device_outside_the_owner_namespace_is_refused`, `an_entry_before_the_members_entry_that_admits_its_writer_waits_for_it`, `follow_stores_and_serves_but_publishes_no_vector_entry_and_reads_nothing_sealed` |
| 14 | A big payload verifies piece by piece; a sealed one shows only its size; memory does not grow with the blobs held | `pieces.rs`, `wire/pieces.rs`, `fetch.rs`, `space.rs` | `a_piece_from_a_stranger_verifies_by_digest_alone`, `a_sealed_payload_shows_only_its_size`, `pieces_are_written_in_one_batch_by_the_writer_and_kept_as_the_reader_proves_them`, `a_payload_with_a_piece_missing_reads_no_chunk`, `only_a_few_values_are_gathered_at_once_and_every_one_in_turn`, `opening_a_space_reads_no_payload_and_no_piece`, `a_watch_reads_a_value_in_pieces_only_when_it_reaches_it`, `a_value_whose_piece_the_store_lost_is_unavailable_and_gathered_again` |
| 15 | Errors say why and what to do; `put` never waits on the network | `error.rs`, `space.rs` | `every_refusal_names_a_next_step`, `a_put_never_waits_on_the_network` |

## 15. TLV registry

The data layer owns **0x0600–0x063F** (64 numbers), registered in
[README.md](README.md#tlv-type-numbers). **Odd** numbers are critical: a decoder
refuses a record holding one it does not know. **Even** numbers are skippable
and reserved for additive fields (§3.4). Every number in use is odd; 0x063F
and every even number of the block are free. Its **second block, 0x0860–0x087F**
(entry extensions, the same parity rule), is reserved to this specification in the
registry; the numbers it uses are listed in the table below as they are defined.

| TLV-TYPE | Name | Value | § |
|---|---|---|---|
| 0x0601 | `ENTRY` | the Content of every log packet | 3.2 |
| 0x0603 | `KIND` | NNI: 0 Put, 1 Members, 2 Epoch, 3 Puts | 3.2 |
| 0x0605 | `PREV` | 32 octets: signed-region digest of the previous entry; 32 zero octets with `PREV_SEQ` 0: "lost everything before" | 3.6 |
| 0x0607 | `PREV_SEQ` | NNI: the previous entry's seq; present iff it is not `seq − 1` | 3.6 |
| 0x0609 | `ENTRY_REF` | `Name` (device), `SEQ`, `DIGEST` | 3.3 |
| 0x060B | `SEQ` | NNI | 3.3 |
| 0x060D | `DIGEST` | 32 octets | 3.3 |
| 0x060F | `PATH` | a name relative to the space: 1 to 8 generic components, ≤ 200 octets | 3.3 |
| 0x0611 | `INLINE` | the value's octets, ≤ 6,144; empty is a removal; every payload of ≤ 1,024 octets | 3.3, 3.5 |
| 0x0613 | `BLOB` | `SIZE`, `ROOT` | 3.3, 8 |
| 0x0615 | `SIZE` | NNI, 1,025 to 67,108,864 | 3.3, 3.5 |
| 0x0617 | `ROOT` | 32 octets | 3.3 |
| 0x0619 | `SEALED` | `EPOCH_ID`, `CIPHERTEXT` | 3.5, 6.4 |
| 0x061B | `EPOCH_ID` | `Name` (creator device), `SEQ` | 3.3 |
| 0x061D | `CIPHERTEXT` | `nonce ‖ tag ‖ ciphertext` | 6.2 |
| 0x061F | `EPHEMERAL_KEY` | 32 octets: the granter's ephemeral X25519 public key | 6.5 |
| 0x0621 | `MEMBERS` | `CREATE`?, (`ADD` \| `REMOVE`)*, ≤ 32 operations | 5.1 |
| 0x0623 | `CREATE` | `ANYONE` | 5.1 |
| 0x0625 | `ANYONE` | NNI 0 or 1 | 5.1 |
| 0x0627 | `ADD` | `ID`, `Name` (person), `ROLE`, `EPOCH_ID`? | 5.1 |
| 0x0629 | `ID` | 16 octets | 5.1 |
| 0x062B | `ROLE` | NNI: 0 writer, 1 reader | 5.1 |
| 0x062D | `REMOVE` | `ID`, `ENTRY_REF`* (≤ 64 tips) | 5.1 |
| 0x062F | `EPOCH_BODY` | `KEY_CHECK`, `AUDIENCE` | 3.5, 6.3 |
| 0x0631 | `KEY_CHECK` | 32 octets | 6.2 |
| 0x0633 | `AUDIENCE` | `Name`* (≤ 256 persons) | 3.5 |
| 0x0635 | `GRANT_ASK` | `Name` (space), `EPOCH_ID`, `SEAL_KEY_PACKET`, `ASKER_CERT`*: the last component of a grant's name | 2.3, 6.5 |
| 0x0637 | `SEAL_KEY` | 32 octets: an X25519 public key; the Content of a seal key packet | 6.2 |
| 0x0639 | `GRANT` | `EPHEMERAL_KEY`, `CIPHERTEXT`: the Content of a grant packet | 6.2, 6.5 |
| 0x063B | `SEAL_KEY_PACKET` | the wire of the asker's seal key packet (a whole Data), at most 2,048 octets | 2.3, 3.3, 6.5 |
| 0x063D | `ASKER_CERT` | the wire of one certificate of the asker's signer chain (a whole Data), at most 4 in a `GRANT_ASK`, each at most 4,096 octets, 6,144 in all | 2.3, 3.3, 6.5 |
| 0x0861 | `PUTS` | `PUT`{2..32}, distinct paths, at most 64 `ENTRY_REF` in all: the body of a Puts entry, plain or as the sealed plaintext | 3.2, 3.5, 6.4 |
| 0x0863 | `PUT` | `PATH`, `INLINE`, `ENTRY_REF`{0..8}: one put of a Puts entry | 3.2, 3.5 |

Name keywords this specification owns (KeywordNameComponent, TLV-TYPE 0x20): `data`,
`log`, `piece`, `manifest`, `seal`, `grant`, `held`, `sync` (§2); `chan` is channel.md's and `query` is query.md's. The numbers
that the deletions of the former data layer freed (inside 0x0520–0x057F, except the numbers
`invite.md` lists, and 0x05C0–0x05FE) stay quarantined, so no stale `ndn-data` packet ever decodes as
new content; the block 0x0640–0x0653 belongs to the custodian remote signer of
`ndn-security`, not to this specification.

## 16. The attach records

**Status.** Built in `ndn-heap` (module `attach`) and exercised by the tests this section names: the seams (§16.2), the codec and its registry (§16.3 to §16.5: R6's records and **R9's records and fields, §16.5.3**), the error mapping (§16.6), the blob rule (§16.7), the holder's dispatcher (§16.8) **with both halves of delegated channels at the holder (R9: writing, §16.5.4, and reading, §16.5.5; enabled by `DispatcherLimits::delegate`)**, the attached `Heap` with its state mirror (§16.9, §16.10) **and its half of delegated channels (`emit` in the app, §16.5.6; an attached `get` that reads the live emissions the holder names, §16.5.7)**, reattach (§16.11), promotion in place (§16.12) and **demotion in place (R10, §16.12a)**. With them, outside this crate, ndn-ext's `ndn-ring-host` makes and binds the rings (§10.9, channel.md §14.9) and its end-to-end test runs the whole path over real rings. The seams, the codec and the error mapping build on every target (`wasm32` included); the dispatcher and the attached node are behind the cargo feature **`attach`** (off by default in the crate), because the link they need is Linux's. **Not built, and nothing in this section says it is:** the person's verbs (`0x0800`–`0x083F`: ndn-agent's own specification), the program that owns the link (§16.1), so no real link has run against this crate (§16.13), and the non-Linux arms of the ring host's R9 seams (channel.md §13.12 item 96). §16.13 lists the residuals and what stands in their place.

### 16.1 Model

A **holder** (H) is the process that holds the node (§10.2): a person's agent, or the first app to start. An **app** (A) is another process of the same device that **attaches**: it uses the holder's spaces through one **link** and has no device key, no store and no sync of its own. Both use the one `Heap` type (§10.3). A `Heap` is a handle on a space cell, and the cell's backend is the held space or an attached one: an app's handles are attached, a holder's are held, and a promotion swaps the backend of every live cell of a process in place (§16.12).

| Piece | Where |
|---|---|
| the seams: `AttachLink`, `Blob`, `Peer`, `LinkLost`, `AttachAuth`, `AppGrant`, `Right`, `HolderSpaces` | `attach/{link,auth}.rs`; no socket, process id, user id or descriptor is named in the crate |
| the codec of every record, the registry, the error mapping | `attach/{wire,error_map}.rs` |
| the holder's half: `Dispatcher`, `DispatcherLimits`, `DelegateLimits`, the state hub, delegated channels (`holder/delegate.rs`, `sign.rs`, `witness.rs`, `read.rs`), the node's side of them (`chan/delegate.rs`, `chan/readers.rs`) | `attach/{holder,limits,state_hub}.rs` and `attach/holder/`; feature `attach` |
| the app's half: `AttachedNode`, `AttachedConfig`, the state mirror, the remote kept feed, the attached `serve`, reattach, promotion, demotion (`Node::demote`), the channel-only node and `emit` (`channel.rs`), the reader of the live emissions (`reader.rs`) | `attach/{node,space,mirror,feed,serve,outbox,rebind,promote,demote,channel,reader}.rs`; feature `attach` |
| an in-memory link with fault injection, for tests | `attach/test_kit.rs`; tests and feature `attach` |
| the link itself (rendezvous, identification, sockets, rings, memfds), the connection's `HELLO` and `WELCOME`, the grants with their file and panel, `HolderSpaces` (the names of spaces, invitations), the person's verbs | the program that owns the link (ndn-agent): **not in this crate** |

The program calls `Dispatcher::run(link, extra)` once it has welcomed an app (`extra`: the block of records the program carries on the same link besides this crate's, or `None`, §16.8.8), and `run` serves that link from its next record until the link is lost; an app's `AttachedNode::new(link, config)` takes a link that is welcomed already. The crate encodes and decodes `HELLO` and `WELCOME` (§16.4) and does nothing else with them: it checks no `A_VERSION`, a `HELLO` that reaches `run` is a misdirected record (§16.8), `BadVersion` (§16.6) is sent by no code of this crate, and `Closing` is sent only as the end reason of a delegated channel or a read (`CHAN_END`, `READ_END`, §16.5.4, §16.5.5), never as a `REFUSED` for the connection's own leaving, which is the program's.

### 16.2 The link seam: `AttachLink`

```rust
pub trait AttachLink: Send + Sync + 'static {            // dyn-compatible: both sides hold an Arc<dyn AttachLink>
    fn peer(&self) -> &Peer;
    fn send(&self, record: Bytes) -> SendFuture<'_>;                          // Result<(), LinkLost>
    fn try_send(&self, record: Bytes) -> Result<(), TrySend>;                 // now or not at all, no await
    fn send_with_blob(&self, record: Bytes, blob: Bytes) -> SendFuture<'_>;   // Result<(), LinkLost>
    fn recv(&self) -> RecvFuture<'_>;                                         // Result<Received, LinkLost>
    fn close(&self, why: CloseWhy);
    fn closed(&self) -> ClosedFuture<'_>;                                     // LinkLost
}
pub struct Received { pub record: Bytes, pub blob: Option<Blob> }
pub struct Peer { pub uid: u32, pub pid: u32, pub claimed: String, pub flatpak: Option<String> }
pub struct LinkLost { pub why: LostWhy }          // LostWhy: PeerClosed | Silent | Protocol(String) | Closed
pub enum TrySend { Full(Bytes), Lost(LinkLost) } // Full gives the record back, unwritten
pub enum CloseWhy { Normal, Silent, Protocol(String) }
impl LinkLost { pub fn next(&self) -> NextStep }
pub struct Blob;   // `unsafe fn new(owner: impl AsRef<[u8]> + Send + 'static)` (its contract is below), len, is_empty, as_slice, into_bytes (no copy)
pub const RECORD_MAX: usize = 131_072;     // octets of one record
pub const RING_SLOTS: usize = 32;          // records the ring of one direction holds
pub const BLOB_WINDOW: usize = 8;          // blobs in flight in one direction
pub const PAYLOAD_MAX: u64 = 67_108_864;   // 64 MiB: the largest blob, as the largest value of an entry (§10.3)
```

`Blob` is defined here because `ndn-heap` depends on no face and cannot name a descriptor or a mapping: the link builds it from what it received, and `into_bytes` turns it into `Bytes` without a copy (the blob lives while any clone of it does). **`Blob::new` is `unsafe`**, and its contract is that the octets of `owner` never change while any clone of the blob lives: the holder reads a value in place, hashes it and writes its pieces, and relies on reading the same octets each time. Only a mapping of a memfd sealed `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` and mapped `PROT_READ` satisfies it; `F_SEAL_FUTURE_WRITE` alone does not (the sender's writable mapping keeps working), and neither does a mapping of a file or of a shared buffer the peer can write. The loopback's `test_kit::blob_of` meets it with heap memory that nobody writes. A link MUST keep these promises (the loopback of `attach::test_kit` keeps them; **this crate tests only the loopback**, and the program's link is the program's to test against the same list):

| Call | Obligation |
|---|---|
| `send` | **Back pressure:** it awaits room in the ring (`RING_SLOTS` slots, one record to a slot whatever its size). **Cancel safe:** a dropped future wrote nothing, and once there is room the write has no await, so a record is never half written. A record over `RECORD_MAX` is a protocol violation: the link closes with `Protocol`. |
| `try_send` | **Now or not at all, no await:** the record goes into a free slot of the ring, or the call writes nothing: `Full(record)` gives it back when the ring has no free slot, `Lost(loss)` is the link's loss (a record over `RECORD_MAX` closes the link with `Protocol`, as `send`). It keeps the order of every record written before it by any call, never waits for a lock held across an await, and is trivially cancel safe. It is how a ready record goes straight into the link from the task that made it (below). |
| `send_with_blob` | **One atomic step:** the record that names the blob and the blob go together, after both have room, in one critical section, so two senders never exchange their blobs and a dropped future leaves no blob without its record (the receiver pairs by order: the *n*th flagged record takes the *n*th blob). At most `BLOB_WINDOW` blobs in flight in each direction: the call waits until the receiver has taken one. Cancel safe, as `send`. The link makes the blob from `blob` (§16.7): one copy at the sender, none at the receiver. |
| `recv` | **Cancel safe:** a dropped future loses no record. Returns `blob: Some` **iff** the sender used `send_with_blob`; the link, not the codec, knows. **A real link MUST, before it returns a blob** (any failure is `Protocol` and closes the link): take exactly one descriptor for a record flagged as carrying a blob and none for one that is not (an extra descriptor is closed; `MSG_CTRUNC`, or more than `SCM_MAX_FD` descriptors, is a fault); check that it is a sealable memfd with all four seals (§16.7); check that `fstat`'s size is at most `PAYLOAD_MAX` **before it maps**; map it `PROT_READ` only; enforce `BLOB_WINDOW` on its own side, not only by the sender's waiting; validate the blob flag of the slot header, which the link owns; refuse a record over `RECORD_MAX` before it allocates for it; build the `Blob` with the `unsafe` `Blob::new` only after all of that; and treat `Peer::claimed` as a label and never as a proof. One reader at a time: the dispatcher and the attached node each run one reader task per link. |
| `close` | Idempotent and never blocks. The other side sees `LostWhy::PeerClosed`; the closer sees the loss its `CloseWhy` names (`Normal` is `Closed`, `Silent` is `Silent`, `Protocol(why)` is `Protocol(why)`). |
| `closed` | Resolves when the link is lost, for any reason (the peer's end of file, a silent peer, a protocol fault, a local close), with the **first** cause; every call resolves with the same loss. A peer still reads what was sent before the loss. |
| `peer` | Fixed for the link's life. A `Peer` is what `AttachAuth` judges: `claimed` (what the app said in `HELLO`) is a **label**, not a proof, on plain Linux; `flatpak` comes from the app's sandbox and not from the app. |

`LinkLost` is the only error of the link, and every caller treats it as "reattach" (§16.8 teardown, §16.11). `LinkLost::next()` is `FixLocal` for `Silent` (the other side did not answer in time: close the program that hangs, or restart the agent) and `RetryLater` for every other loss. **Deadlines belong to the callers, never to the link:** the attached node closes a link whose holder does not answer an ordinary call in one second (§16.10), and the dispatcher one whose app makes no progress on a send for `app_stall` (§16.8), each with `close(Silent)`. **No request task awaits `send`:** each side has one writer task, fed by two queues (§16.8, §16.10), so the ring is awaited by that task alone.

Tested by (`link_tests`): `the_ring_holds_32_records_and_the_33rd_send_waits_for_a_recv`, `a_dropped_send_wrote_nothing`, `a_dropped_recv_loses_no_record`, `at_most_eight_blobs_are_in_flight_and_the_ninth_waits_for_the_receiver_to_take_one`, `recv_returns_a_blob_iff_the_sender_used_send_with_blob`, `a_send_with_blob_pair_never_mispairs_under_concurrent_senders`, `closing_ends_both_sides_and_closed_resolves_with_the_first_cause`, `a_close_with_a_reason_tells_the_closer_the_reason_and_the_peer_only_that_it_closed`, `closed_waits_while_the_link_lives_and_a_pending_send_ends_with_the_loss`, `dropping_an_end_is_a_loss_and_the_peer_still_reads_what_was_sent_first`, `a_record_over_the_slot_is_protocol_and_closes_the_link`, `a_blob_over_the_payload_limit_is_protocol_before_anything_is_sent`, `a_hostile_blob_closes_the_link_on_the_receiving_side`, `a_stalled_receiver_reads_nothing_until_it_is_released_and_back_pressure_reaches_the_sender`, `the_peer_is_fixed_for_the_links_life_and_the_link_is_dyn_compatible`, `a_silent_link_asks_for_a_restart_and_every_other_loss_for_a_retry`, `a_blob_is_read_in_place_and_turns_into_bytes_without_a_copy`.

**The direct write (R17).** On each side a record without a blob (urgent or bulk: an answer, an `ITEM`, a call) pushed while both queues are empty and the writer task is not sending goes straight into the link with `try_send`, from the task that pushed it, under the queues' lock; the writer takes the same lock to pop and is "sending" from its pop until it asks for the next record. So the order on the wire is the queues' order whichever way a record goes; urgent-before-bulk holds because nothing is queued when a record goes directly; a record that does not fit (`Full`) is queued as before; a record with a blob always goes through the writer. On the holder that is the reader task when a verb finishes on its first poll (`Conn::start`): an answer costs no hop through the writer task. On the app a call registers its request before it pushes, so an answer read at once finds it. The holder counts both ways (`records_sent_direct`, `records_sent_queued`).

Tested by: `link_tests::try_send_wrote_all_or_nothing`; `extra_tests`: `an_answer_with_empty_queues_is_written_by_the_task_that_made_it`, `records_keep_their_order_across_the_direct_write_and_the_queues`, `a_call_whose_reply_is_instant_is_registered_before_it_is_sent`.

### 16.3 The registry: blocks, parity, shapes, limits

The block **0x0700–0x07FF** is this section's, registered to heap.md in the [specification registry](README.md#tlv-type-numbers). Every number below is the one `attach/wire.rs` defines (the names are its constants).

| Numbers | What | State |
|---|---|---|
| 0x0701–0x071F | R9, the records of delegated channels: `CHAN_OPEN` 0x0701, `CHAN_OPENED` 0x0703, `CHAN_STATE_ASK` 0x0705, `CHAN_STATE` 0x0707, `CKPT_SIGN` 0x0709, `CKPT_SIGNED` 0x070B, `CKPT_REFUSED` 0x070D, `RECEIVER_ADDED` 0x070F, `REKEY` 0x0711, `CHAN_CLOSE` 0x0713, `CHAN_END` 0x0715, `READ_OPEN` 0x0717, `READ_OPENED` 0x0719, `READ_REKEY` 0x071B, `READ_END` 0x071D, `EVIDENCE` 0x071F | built: **decoded and encoded** by the codec (§16.5.3); the numbers are `wire::R9_RECORDS` (with `READ_CLOSE` 0x0755, below); a dispatcher whose `DispatcherLimits::delegate` is `Some` serves the writing half (§16.5.4) and the reading half (§16.5.5), and one with `None` (the default) refuses every one as not enabled (§16.8.1) |
| 0x0721–0x0759 | R9's fields, 36 numbers. Ten are shared with R6 and defined in §16.5.1: `H_REQ` 0x0721, `H_ID` 0x0723, `H_SPACE` 0x0727, `H_SENDER` 0x0729, `H_PREFIX` 0x072B, `H_MODE` 0x072D, `H_REASON` 0x0749, `H_TEXT` 0x0728, `H_RETRY` 0x072A, `H_TRUST` 0x072E | built; the other 26 are `wire::R9_FIELDS`, in §16.5.3 (the highest two, `H_EVIDENCE` 0x0757 and `H_PERSON` 0x0759, came with the holder's and the app's reading halves) |
| 0x0755 | R9's `READ_CLOSE`, a record among the field numbers | built (§16.5.3) |
| 0x075B | **`PUT_MANY`**, a record of R6's kind numbered in R9's block (R6's records end at 0x07C5 and the block has no odd record number left above it) | built (§16.4) |
| 0x075D | **`KEPT_ENTRY`**, a record of R6's kind numbered in R9's block, as `PUT_MANY` | built (§16.4) |
| 0x075F | **`EARLIER`**, a record of R6's kind numbered in R9's block, as `PUT_MANY` | built (§16.4) |
| 0x0761 | **`FORGET`**, a record of R6's kind numbered in R9's block, as `PUT_MANY` | built (§16.4) |
| 0x0763 | **`FORGOTTEN`**, its answer, numbered as `FORGET` | built (§16.4) |
| 0x0765–0x077F | the rest of R9's block | free: an odd one is `UnknownCritical`, an even one is skipped (as is every unlisted number) |
| 0x0781–0x07C5 | **R6's records**: 31 numbers in use, all odd (§16.4) | built |
| 0x0791, 0x07AF, 0x07B1, 0x07B3 | retired records (the dropped `REMOVE`, `MEMBERS`, `MEMBERS_ARE`, `LET_GO`) | **never reused**; they decode as unknown critical (`wire::RETIRED_RECORDS`) |
| 0x07C7–0x07FF | **R6's fields**: 22 numbers in use (§16.5.1) | built |
| 0x07D1 | a retired field (the dropped `A_INSTANCE`) | **never reused**; unknown critical (`wire::RETIRED_FIELDS`) |
| 0x07F5, 0x07F7, 0x07F9, 0x07FB, 0x07FD, 0x07FF | free odd field numbers | free |
| 0x0800–0x083F | **not this section's**: reserved for ndn-agent, which uses no number of it (its former person's records were deleted; its verbs are `/localhost/ndn-agent/…` commands with bodies local to each command; README.md registry) | no number of it is defined or decoded by this crate |

**Parity.** Odd is critical and even is skippable, as in every block of the registry. Every record and every field in use is odd except the informational even fields (below). A reader that meets an **even** type it does not list skips it (an even record type is skipped whole, and its blob, if one came, is dropped: `wire::open` answers `Ok(None)`). A reader that meets an **odd** type it does not list refuses the record: a registered number in a record whose schema lacks it is `NotInSchema` (a field of another record is no field of this one, whatever its number), an unregistered one is `UnknownCritical`. **No field that changes what a call means is skippable:** `durable`, `merged`, `below`, `heads`, `ask`, `no_kept`, `all`, `role` and the rest are odd fields of a body that is decoded against a schema, so a peer that does not know one refuses the record and never reads a durable `put` as a plain one. The even fields in use only inform: `H_TEXT` 0x0728, `H_RETRY` 0x072A and `H_TRUST` 0x072E (R9's, in no R6 record), `A_HOLDER`'s `pid` 0x82 and `grace_ms` 0x84, and `owner_device_why` 0x92 of `SPACE_STATE`'s body (which, when the owner-device check failed, is required: exactly one of `0x91` and `0x92`).

**R9's even fields.** `H_WINDOW` 0x0722, `H_LIST` 0x0724, `H_WITNESS` 0x0726, `H_SINCE` 0x072C and `H_SLOTS` 0x0730 are even and additive: a reader that does not know one skips it. None can make a holder sign or end what it should not: a holder that witnesses a channel refuses a `CKPT_SIGN` without the list (`ListRequired`) whatever the decoder skipped, so an app that skips `H_WITNESS` sends no list and is refused (fail closed); every other R9 field and every R9 record is odd and critical.

**Shapes.** A record is one TLV of a record type, filling the octets it is read from exactly, and its fields are TLVs. A parameter that belongs to one record lives in that record's **`A_BODY`**, whose inner types are **one octet** (`0x81`–`0xFC`, odd critical, even skippable) and **local** to the record type; the inner types of a group (`A_HOLDER`, `A_GRANT`, `A_ITEM`, `A_ANSWER`, `A_DETAIL`) are local to it too, except where a table names a global one. A TLV that the record holding it does not define is unknown there, whatever number it has (§3.3). A field that appears once appears once (`Duplicate`), and a required one is there (`Missing`). The values: a **flag** is a field with no value, true when present; a **name** (`H_SPACE`, `A_PATH`, `A_BY`, …) holds the *components* of the name, as `PATH` does (§3.3); an `A_ENTRY` holds the value of an `ENTRY_REF` (`Name` 0x07, `SEQ` 0x060B, `DIGEST` 0x060D); a **number** is a NonNegativeInteger of 1, 2, 4 or 8 octets, the shortest when written; text is UTF-8. **Canonical form:** a field left out means its default (a flag false, a list empty, `heads` the winner, `rollbacks` 0), and an empty body is not written; a reader accepts a default written out. The numbers of the names `A_*` here are this section's: query.md §6 has fields of the same prefix at 0x06C0–0x06FF (`A_STATUS`, `A_BYTES`, `A_CODE`, `A_TEXT`, `A_SEALED`), no name coincides (the invitation code is `A_INVITE_CODE` so that `A_CODE` means one thing), and the numbers differ.

**Limits.** Every length is checked by the codec **before** the octets are copied, allocated or mapped, on the way in and on the way out (an encoder refuses what a decoder would):

| What | Limit | Over it |
|---|---|---|
| a record | 131,072 octets (`RECORD_MAX`) | `TooLarge`; a link given more closes with `Protocol` (§16.2) |
| `A_VALUE` of a `PUT` or an `A_ITEM` | 114,688 octets (`INLINE_MAX`, 112 KiB) | the value crosses as a blob (§16.7); a decoder refuses a longer `A_VALUE` |
| `A_BLOB` | 1 to 67,108,864 octets (`PAYLOAD_MAX`); a removal is an empty `A_VALUE`, never an empty blob | malformed |
| `A_PATH`, a served prefix | 255 octets (`PATH_MAX`: the components with their TLV headers) | `TooLarge` |
| any other name (a space, a person, a device) | 1,024 octets (`NAME_MAX`) | `TooLarge` |
| nesting of groups | 4 (`NESTING_MAX`) | `TooDeep`, malformed |
| a text (`H_TEXT`, a detail's strings) / `A_APP` / `A_INVITE_CODE` | 4,096 / 1 to 64 / 1,024 octets | `TooLarge` |
| a query (`QUESTION`, an ask's `A_VALUE`) | 2,048 octets | `TooLarge` |
| an answer (`A_ANSWER`, `REPLY`, `VERIFIED`) / a proof (`VERIFY`, `A_ANSWER`) / an `AppRefusal` text | 65,536 / 32,768 / 256 octets | `TooLarge` |
| items of a repeated field | 1,024 (`LIST_MAX`); `supersedes` and `open` at most 64 (`HEADS_MAX`), `merged` at most 8 (`MERGED_MAX`) | `TooMany` |
| blobs named by one record | 1 | `TooMany`; a `KEPT_IS` with more is split with `A_MORE` |
| the inline values of one `KEPT_IS` | together at most `RECORD_MAX`, checked before any is copied | `TooLarge` |

The holder's own bounds on what an app costs it are §16.8.

Tested by: `wire_tests`: `every_record_round_trips_with_golden_octets`, `the_golden_table_names_each_record_variant_once_at_least`, `the_registry_has_no_collision_and_the_right_parity`, `no_number_of_the_attach_block_collides_with_another_or_with_a_readme_block` (it reads the registry table of the README), `the_retired_numbers_decode_as_unknown_critical`, `a_record_type_is_decoded_by_the_table_it_is_in_and_the_rest_is_unknown`, `an_unknown_odd_field_is_malformed_and_an_unknown_even_one_is_skipped`, `a_field_not_in_the_records_schema_is_malformed_even_with_a_known_number`, `a_record_over_131072_octets_is_refused_by_encode_and_decode`, `every_length_is_bounded_before_anything_is_allocated_or_mapped`, `a_value_over_the_limits_of_its_field_is_refused_by_the_encoder`, `nesting_deeper_than_four_is_malformed`, `hostile_lengths_cost_nothing_to_refuse`, `the_decoder_never_panics_and_never_allocates_over_its_bounds_on_hostile_octets` (R6's and R9's vectors both); R9's own are in §16.5.3.

### 16.4 The records

All odd, all critical. `?` is optional and `*` repeated; **A→H** is sent by an app, **H→A** by the holder; a *notice* answers no request. A request and an answer carry the request's `H_REQ`, which is never 0 (§16.5.1); `GRANT_CHANGED`, `HOLDER_LEAVING`, `BYE` and `RELEASE` carry none, and `SPACE_STATE` carries none or 0.

| Type | Record | Direction | Fields | Answer |
|---|---|---|---|---|
| 0x0781 | `HELLO` | A→H | `H_REQ`, `A_APP`, `A_VERSION`, `A_BODY{holder_kind?}` | `WELCOME` or `REFUSED`, from the program's connection code |
| 0x0783 | `WELCOME` | H→A | `H_REQ`, `A_PERSON`, `A_DEVICE`, `A_HOLDER`, `A_GRANT` | |
| 0x0785 | `REFUSED` | H→A | `H_REQ`, `H_REASON`, `A_NEXT`, `H_TEXT?`, `H_RETRY?`, `A_DETAIL?` | answers any request that fails (§16.6); a `REFUSED` of a `WATCH` or a `SERVE` ends it |
| 0x0787 | `DONE` | H→A | `H_REQ`, `A_ENTRY?`, `A_BODY{open?}` | success of `PUT`, `CHANGE` and `SERVE`; also ends a stream the holder ends |
| 0x0789 | `GRANT_CHANGED` | H→A, notice | `A_GRANT` | |
| 0x078B | `HOLDER_LEAVING` | H→A, notice | none | the app starts no new call and reattaches (§16.11) |
| 0x078D | `BYE` | A→H | none | none; `run` closes the link with `Normal` |
| 0x078F | `PUT` | A→H | `H_REQ`, `H_SPACE`, `A_PATH`, `A_VALUE` or `A_BLOB`, `A_BODY{durable?, merged?}` | `DONE` with `A_ENTRY` (with `merged`, also `A_BODY{open}`). Empty bytes is the removal |
| 0x075B | `PUT_MANY` | A→H | `H_REQ`, `H_SPACE`, `A_BODY{put{2..32}}` | `DONE` with `A_ENTRY` (the one Puts entry). Each put's empty value is that path's removal |
| 0x0793 | `KEPT` | A→H | `H_REQ`, `H_SPACE`, `A_PATH`, `A_BODY{all?}` | `KEPT_IS` |
| 0x075D | `KEPT_ENTRY` | A→H | `H_REQ`, `H_SPACE`, `A_PATH`, `A_ENTRY` | `KEPT_IS` with exactly one item (a blob as `KEPT_IS` carries one), not marked the winner |
| 0x075F | `EARLIER` | A→H | `H_REQ`, `H_SPACE`, `A_PATH`, `A_ENTRY` | `DONE` with no `A_ENTRY` and `A_BODY{open}` listing the refs (at most 8), present even when empty |
| 0x0761 | `FORGET` | A→H | `H_REQ`, `H_SPACE`, then `A_ENTRY{1..64}` (`Forget::Entries`), or `A_PATH?` (absent: every path) and `A_BODY{below, keep_last?}` (`Forget::Below`); exactly one form; `A_BODY{allow_last_copy}` in either | `FORGOTTEN` |
| 0x0763 | `FORGOTTEN` | H→A | `H_REQ`, `A_ENTRY{0..64}` (the entries forgotten), `A_BODY{pieces?, risk?, more?}` | answers `FORGET` |
| 0x0795 | `KEPT_IS` | H→A | `H_REQ`, `A_ITEM*`, `A_MORE?` | |
| 0x0797 | `WATCH` | A→H | `H_REQ`, `H_SPACE`, `A_PATH`, `A_BODY{below?, heads?, ask?, no_kept?}` | a stream of `ITEM` and `NOTICE`, ended by `DONE` (the holder), `REFUSED` (the holder) or `UNWATCH` (the app) |
| 0x0799 | `ITEM` | H→A, stream | `H_REQ`, `A_ITEM` or `A_ANSWER` (one of them) | |
| 0x079B | `NOTICE` | H→A, stream | `H_REQ`, `A_NOTICE`, `A_DETAIL?` | |
| 0x079D | `UNWATCH` | A→H | `H_REQ` | none |
| 0x079F | `SERVE` | A→H | `H_REQ`, `H_SPACE`, `A_PATH` (the prefix) | `DONE` (registered) or `REFUSED`; then a stream of `QUESTION` |
| 0x07A1 | `QUESTION` | H→A, stream | `H_REQ` (the `SERVE`'s), `A_QUERY` (the holder's ticket), `A_PATH`, `A_VALUE` (the query), `A_BY`, `A_WRITER`, `A_BODY{id, via, deadline_ms}` | `REPLY` |
| 0x07A3 | `REPLY` | A→H | `H_REQ` (the `SERVE`'s), `A_QUERY`, and one of `A_VALUE` (an answer, possibly empty), `H_REASON` with `H_TEXT?` (the app's refusal), or neither (a pass) | none |
| 0x07A5 | `CREATE` | A→H | `H_REQ`, `A_SHARING` | `SPACE_IS` |
| 0x07A7 | `SPACE_IS` | H→A | `H_REQ`, `H_SPACE` | |
| 0x07A9 | `INVITE` | A→H | `H_REQ`, `H_SPACE`, `A_BODY{role?, for_s?, tries?}` | `CODE_IS` |
| 0x07AB | `CODE_IS` | H→A | `H_REQ`, `A_INVITE_CODE` | |
| 0x07AD | `JOIN` | A→H | `H_REQ`, `A_INVITE_CODE` | `SPACE_IS` |
| 0x07B5 | `SPACES` | A→H | `H_REQ` | `SPACES_ARE` |
| 0x07B7 | `SPACES_ARE` | H→A | `H_REQ`, `H_SPACE*`, `A_MORE?` | |
| 0x07B9 | `OPEN` | A→H | `H_REQ`, `H_SPACE` | `SPACE_IS` |
| 0x07BB | `SPACE_STATE` | H→A, notice | `H_SPACE`, `A_BODY` | |
| 0x07BD | `CHANGE` | A→H | `H_REQ`, `H_SPACE`, `A_BODY{add_writers?, add_readers?, remove?}` | `DONE` with `A_ENTRY` |
| 0x07BF | `RELEASE` | A→H | `H_SPACE` | none |
| 0x07C1 | `UNSERVE` | A→H | `H_REQ` (the `SERVE`'s) | none |
| 0x07C3 | `VERIFY` | A→H | `H_REQ`, `H_SPACE`, `A_VALUE` (the proof) | `VERIFIED` |
| 0x07C5 | `VERIFIED` | H→A | `H_REQ`, `A_BODY` | |

An app picks a new `H_REQ` for every request; the number identifies the request, the stream (`WATCH`) or the serving (`SERVE`) for as long as it is open, and one in use by a request, a watch or a serve still open on the connection closes the link with `Protocol` (§16.8). The holder's `A_QUERY` is a ticket of the connection. A `KEPT_IS` or a `SPACES_ARE` that does not fit one record is split across records with `A_MORE` on every record but the last, under the same `H_REQ`. A `REPLY` is never a blob: `A_BLOB` is in no schema of `REPLY`, `QUESTION` or `A_ANSWER` (it is malformed there).

### 16.5 Fields, bodies and groups

#### 16.5.1 The fields

R6's fields, **0x07C7–0x07FF**:

| Type | Field | Value |
|---|---|---|
| 0x07C7 | `A_APP` | text, 1 to 64 octets: the name the app claims |
| 0x07C9 | `A_VERSION` | number: the protocol version the sender speaks |
| 0x07CB | `A_PERSON` | name: a person |
| 0x07CD | `A_DEVICE` | name: a device |
| 0x07CF | `A_HOLDER` | group: `0x81 kind` (1 the agent, 2 an app), `0x82 pid` (a number below 2³², absent 0), `0x84 grace_ms` (the same) |
| 0x07D3 | `A_GRANT` | group: `0x81 app` (text, 1 to 64 octets), `0x83 known_by` (1 the claimed name, 2 a Flatpak id), `0x85 space_right`* (group: `H_SPACE`, `0x81 right` 1 read, 2 write, 3 own), `0x87 witness` (flag), `0x89 generation` (number), `0x8C prefix_right`* (group: `0x81 right`, `0x83 prefix` a name; even, so an app that does not know it skips it: the holder judges): a right on every space whose name the prefix begins with, component by component, when the prefix is no shorter than the space's owner namespace (`/alice` reaches every `/alice/32=data/…`, never `/alice/work/32=data/…`, `/alicex/…` or another person's space the person is a member of); a space's right is the strongest of its `space_right` and every `prefix_right` that reaches it. At most 1,024 of each. An `OPEN` of a space the holder does not hold, reached by a prefix alone, is charged to the create buckets as a `JOIN` is |
| 0x07D5 | `A_BODY` | the record's own parameters (§16.5.2) |
| 0x07D7 | `A_DETAIL` | the typed fields of an error or a notice (§16.5.2) |
| 0x07D9 | `A_MORE` | flag: more records of this reply follow under the same `H_REQ` |
| 0x07DB | `A_NEXT` | a `NextStep` by its declared position: 0 `None`, 1 `RetryLater`, 2 `AskOwner`, 3 `UseOwnerDevice`, 4 `FixLocal`, 5 `FixName`, 6 `FixRequest` |
| 0x07DD | `A_ENTRY` | an `EntryId`: the value of an `ENTRY_REF` |
| 0x07DF | `A_PATH` | name relative to the space, at most 255 octets |
| 0x07E1 | `A_VALUE` | octets; the limit depends on the record (§16.3) |
| 0x07E3 | `A_BLOB` | number: the length of the blob the record names (§16.7) |
| 0x07E5 | `A_ITEM` | group: a kept value (§16.5.2) |
| 0x07E7 | `A_BY` | name: a person |
| 0x07E9 | `A_WRITER` | name: a device |
| 0x07EB | `A_ANSWER` | group: a query's answer (§16.5.2) |
| 0x07ED | `A_NOTICE` | number 1 to 9 except 6 (§16.5.2) |
| 0x07EF | `A_QUERY` | number: the holder's ticket of a `QUESTION` |
| 0x07F1 | `A_SHARING` | 1 private, 2 shared, 3 public (ndf's `Sharing`, opaque here, passed to `HolderSpaces::create`) |
| 0x07F3 | `A_INVITE_CODE` | text, at most 1,024 octets |

The fields R6 shares with R9, **with R9's numbers**: `H_REQ` 0x0721 (number, at least 1), `H_SPACE` 0x0727 (a space name), `H_REASON` 0x0749 (number, at most 65,535: §16.6; in a `REPLY` it is the **app's** own refusal code, `AppRefusal.code`, and not the registry's), `H_TEXT` 0x0728 (text; at most 256 octets in a `REPLY`; even), `H_RETRY` 0x072A (number: milliseconds before asking again is of use; even). Five more are R9's alone and in no R6 record (`H_ID` 0x0723, `H_SENDER` 0x0729, `H_PREFIX` 0x072B, `H_MODE` 0x072D, `H_TRUST` 0x072E): an R6 record that holds one is `NotInSchema`.

#### 16.5.2 Bodies and groups

The inner types are local to the record or group named; each is decoded against that schema.

| Scope | Local fields |
|---|---|
| `HELLO` body | `0x81 holder_kind` (1: the sender is the agent program; any other value is malformed) |
| `DONE` body | `0x81 open` (a list of `A_ENTRY`, at most 64: `Merged.open`) |
| `PUT` body | `0x81 durable` (1 true, 2 false; absent `None`), `0x83 merged` (a list of `A_ENTRY`, at most 8; **present, even when empty, means `put_merged`**), `0x87 pieces` (flag: `PutOptions::pieces`; absent false; `0x85`, the retired `resent`, is never reused) |
| `PUT_MANY` body | `0x81 put`, repeated 2 to 32 times, in the caller's order: a group `{ A_PATH, A_VALUE (at most 6,144 octets: a put's value is carried in the entry, never as a blob), 0x81 merged?, A_ENTRY* }`, where `merged` is a flag and the `A_ENTRY`s beside it (at most 8) are the heads the put names: **the flag present, even with no `A_ENTRY`, means that put names exactly those heads** (`PutOne::merged` `Some`); an `A_ENTRY` without the flag is malformed. (Not a list group as `PUT`'s `merged`: one level deeper than the put group would pass the nesting limit of 4.) |
| `KEPT` body | `0x81 all` (flag) |
| `FORGET` body | `0x81 below` (flag: the `Forget::Below` form), `0x83 keep_last` (absent 0), `0x85 allow_last_copy` (flag: the caller's opt-in of §8.8 rule 6) |
| `FORGOTTEN` body | `0x81 pieces` (the pieces removed; absent 0), `0x83 risk` (flag: `last_copy_risk`), `0x85 more` (flag: `Forgotten::more`) |
| `WATCH` body | `0x81 below` (flag: `Select::Prefix`), `0x83 heads` (1 winner, 2 all; absent winner), `0x85 ask` (a group, below), `0x87 no_kept` (flag) |
| the `ask` group | `0x81 targets` (1 serving, 2 devices, 3 person), `0x83 target`* (names: none for serving, 1 to 16 for devices, exactly one for person), `0x85 via` (1 auto, 2 signed, 3 channel), `0x87 deadline_ms` (1 to 10,000), `0x89 answer_max` (at most 65,536), `0x8B proof` (flag), and the query octets as `A_VALUE` (at most 2,048). `targets`, `via`, `deadline_ms` and `answer_max` are always written: no default is hidden |
| `QUESTION` body | `0x81 id` (number: the asker's `QueryId`), `0x83 via` (1 signed, 2 sealed), `0x85 deadline_ms` (a number below 2³²: what the asker still waits) |
| `CHANGE` body | `0x81 add_writers`, `0x83 add_readers`, `0x85 remove` (each a list of `A_PERSON`, at most 1,024; an empty list is not written) |
| `INVITE` body | `0x81 role` (0 reader, 1 writer), `0x83 for_s` (seconds, below 2³²), `0x85 tries` (below 2³²) |
| `SPACE_STATE` body | `0x81 owner` (name), `0x83 writers` (list of `A_PERSON`), `0x85 readers` (list of `A_PERSON`), `0x87 anyone` (flag: `Readers::Anyone`, instead of `readers`), `0x89 known` (flag), `0x8B ready` (flag), `0x8D holds_key` (flag), `0x8F epoch` (group: `0x81 device`, `0x83 seq`, `0x85 complete` flag; absent when no epoch is in force), `0x91 owner_device_ok` (flag) or `0x92 owner_device_why` (text; exactly one of the two), `0x95 unclean` (flag), `0x97 rolled_back` (flag), `0x99 rollbacks` (number; absent 0), `0x9B writer` (flag), `0x9D right` (1 read, 2 write, 3 own; required). §16.9 says what each answers |
| `VERIFIED` body | `0x81 space`, `0x83 query_id`, `0x85 asker`, `0x87 asker_device`, `0x89 server_person`, `0x8B server`, `0x8D path`?, `0x8F query`?, `0x91 signed_at` (number), `0x93 answer` (group: `0x81 kind` 1 answered with `0x83 bytes`, 2 refused with `0x85 code` and `0x87 text`, 3 not served, 4 too large with `0x89 max`, 5 sealed with `0x83 bytes`, the ciphertext) |
| `A_ITEM` (a kept value) | `A_PATH`, `A_VALUE` or `A_BLOB`, `A_BY`, `A_WRITER`, `A_ENTRY`, `0x81 removed` (flag: written **exactly** when the value is empty inline, refused otherwise), `0x83 winner` (flag), `0x85 supersedes` (a list of `A_ENTRY`, at most 64), `0x88 heads` (number: how many heads the path had, absent 1; more than 1 says writers wrote concurrently; even, skippable) |
| `A_ANSWER` (a query's answer) | `A_PATH`, `A_VALUE` (at most 65,536), `A_BY`, `A_WRITER`, `0x81 query_id`, `0x83 via` (1 signed, 2 sealed), `0x85 refusal` (group: `0x81 code`, `0x83 text`), `0x87 proof` (octets, at most 32,768) |
| `A_DETAIL` | `0x81 name`, `0x83 space` (names), `0x85 limit`, `0x87 size`, `0x89 max` (numbers), `0x8B what` (text), `0x8D retry_after_ms`, `0x8F verdict` (a group, below), `0x91 missed`, `0x93 hidden`, `0x95 counts` (24 octets: six big-endian `u32`, in the order asked, answered, refused, failed, silent, not asked), and the globals `A_PATH`, `A_ENTRY`*, `A_WRITER`, `H_TEXT`, and, in a notice 8 only, `H_REASON` and `A_NEXT` |
| the `verdict` group | `0x81 number` (1 `OutsideCut`, 2 `Lapsed`, 3 `NotMember`, 4 `NotOwnerDevice`, 5 `NotOwnerEpoch`, 6 `BadSignature`, 7 `Unsealed`, 8 `Sealed`, 9 `Suspected`, 10 `Untrusted`, 11 `Chain`, 12 `Fragmented`), `0x83 device`, `0x85 keeps_to`, `0x87 not_after`, `0x89 now`, `0x8B key`, `0x8D since`, `0x8F why`: a `Refusal` by number with the fields its number uses |

**`A_NOTICE`** (the notice of a `WATCH`, with the `get` item it is): 1 the kept listing is read (no detail); 2 `Withdrawn { id, why }` (detail: `A_ENTRY` once and `verdict`); 3 `Lagged { missed }` (`missed`; answers only: the kept side is never told it lagged); 4 `HeadsEnded { path, ids }` (`A_PATH`, `A_ENTRY`*); 5 `KeptEnded { why }` (`H_TEXT`); **6 the holder changed: local, never on the wire**, a decoder refuses it, and the attached side makes it itself (`GetNotice::HolderChanged`, §16.11); 7 `HeadsCapped { path, hidden }` (`A_PATH`, `hidden`); 8 `QueryFailed { server, why }` (`A_WRITER`, the variant's typed fields, `H_REASON` and `A_NEXT` **inside the detail**, and for `NoSession` the setup's words as `H_TEXT`); 9 `AnswersDone` (`counts`); 10 `WithdrawalsMissed { missed }` (`missed`: the withdrawals the holder's queue dropped, §10.4; the attached side adds the ones its own queue drops and tells them with the same notice). A notice carries only the detail fields its number uses; any other is malformed. A `REFUSED` carries its reason and next step itself, not in its detail.

Tested by: `wire_tests`: `every_record_round_trips_with_golden_octets` (each record, each body and group), `h_req_zero_is_a_notice_and_a_request_with_it_is_malformed`, `notice_six_on_the_wire_is_malformed`; `error_map_tests`: `notices_carry_a_refusal_and_a_query_error_and_rebuild_them`, `holder_changed_and_every_local_notice_have_no_wire_form_and_the_rest_rebuild`, `a_notice_body_that_lacks_what_its_notice_needs_is_refused`.

#### 16.5.3 R9's records, fields and groups

R9's records (`SHAPES-RING.md` §7 as `SHAPES-ATTACH.md` §7.2 and §11 amend it) are typed by the codec like R6's. `?` is optional, `*` repeated. **A request or an answer carries `H_REQ` (the requester's, never 0; one namespace per connection and direction, for R6 and R9); a notice carries none, or 0** (`RECEIVER_ADDED`, `REKEY`, `CHAN_CLOSE`, `CHAN_END`, `READ_REKEY`, `EVIDENCE`).

| Type | Record | Dir | Fields |
|---|---|---|---|
| 0x0701 | `CHAN_OPEN` | A→H | `H_REQ`, `H_SPACE`, `H_MODE` (1 to 4: `Ask` is decoded so that the holder refuses it as `OpenRefused`), `H_RING_NAME`, `H_RING_SECRET`, `H_RELAY_SECRET` (the two differ), `H_FRAME_MAX` |
| 0x0703 | `CHAN_OPENED` | H→A | `H_REQ` (the `CHAN_OPEN`'s), `H_ID`, `H_SLOT` (1 and up), `H_KEY`, `H_KEY_EPOCH`, `H_AEAD`, `H_CKPT_MS`, `H_LIMITS`, `H_WITNESS`? |
| 0x0705 | `CHAN_STATE_ASK` | H→A | `H_REQ` (the holder's), `H_ID` |
| 0x0707 | `CHAN_STATE` | A→H | `H_REQ` (the ask's), `H_ID`, `H_SEQ`, `H_TABLE`? (empty is left out), `H_WINDOW`? |
| 0x0709 | `CKPT_SIGN` | A→H | `H_REQ`, `H_ID`, `H_KEY_EPOCH`, `H_MESSAGE` (92 octets), `H_OCTETS`, `H_LIST`? |
| 0x070B | `CKPT_SIGNED` | H→A | `H_REQ`, `H_ID`, `H_SIGNATURE` (64 octets) |
| 0x070D | `CKPT_REFUSED` | H→A | `H_REQ`, `H_ID`, `H_REASON` (`CkptReason`), `H_TEXT`?, `H_RETRY`? |
| 0x070F | `RECEIVER_ADDED` | H→A notice | `H_ID`, `H_WELCOME`, `H_SINCE`? (with welcome 3 only) |
| 0x0711 | `REKEY` | H→A notice | `H_ID`, `H_KEY`, `H_KEY_EPOCH` |
| 0x0713 | `CHAN_CLOSE` | A→H | `H_ID` |
| 0x0715 | `CHAN_END` | H→A notice | `H_ID`, `H_REASON` (`EndReason` 143, 144, 160, 161, 165), `H_TEXT`? |
| 0x0717 | `READ_OPEN` | A→H | `H_REQ`, `H_SPACE`, `H_SENDER`? (**absent: listen to the space**, `SHAPES-ATTACH.md` §4.4.1), `H_MODE`+ (a set of 1 to 3 of 1 to 3, one field each, strictly ascending), `H_PREFIX`? (empty is left out), `H_TRUST`?, `H_SLOT`? |
| 0x0719 | `READ_OPENED` | H→A | `H_REQ` (**the `READ_OPEN`'s, also on a pushed one**), `H_ID`, `H_SLOT`, `H_SLOTS`?, `H_SENDER`, `H_PERSON`, `H_MODE` (1 to 3), `H_KEY`, `H_KEY_EPOCH`, `H_AEAD`, `H_CKPT_MS`, `H_SENDER_KEY` (32 octets), `H_RING`, `H_SEQ`, `H_TABLE`?, `H_WINDOW`?, `H_FRAME_MAX`, `H_LIFETIME` |
| 0x071B | `READ_REKEY` | H→A notice | `H_ID`, `H_KEY`, `H_KEY_EPOCH` |
| 0x071D | `READ_END` | H→A | `H_REQ` (the `READ_OPEN`'s), `H_ID`? (absent: the whole read ended), `H_SLOT`? (only with `H_ID`), `H_REASON` (`EndReason` 143, 144, 160, 162, 163, 164), `H_TEXT`? |
| 0x071F | `EVIDENCE` | A→H notice | `H_ID`, `H_EVIDENCE` |
| 0x0755 | `READ_CLOSE` | A→H | `H_REQ` (the `READ_OPEN` it ends) |

R9's fields beyond the ten of §16.5.1. Odd is critical; `H_WINDOW`, `H_LIST`, `H_WITNESS`, `H_SINCE` and `H_SLOTS` are even (skippable). The values were fixed where `SHAPES-RING.md` §7 only named them, each by a golden vector (`r9_wire_tests`):

| Type | Field | Value |
|---|---|---|
| 0x0723 | `H_ID` | 8 octets, big-endian: a channel id (as `S_ID`) |
| 0x0725 | `H_SLOT` | number, at most 65,535 (a delegated channel's is 1 and up) |
| 0x072D | `H_MODE` | number: 1 `Latest`, 2 `Reliable`, 3 `Window`; 4 `Ask` only in `CHAN_OPEN` |
| 0x072B | `H_PREFIX` | name: the components of a path prefix, at most 255 octets |
| 0x072E | `H_TRUST` | number, even: 1 `Prompt`, 2 `Verified`; absent is `Prompt` |
| 0x072F | `H_RING_NAME` | name: the ring's name, at most 1,024 octets |
| 0x0731, 0x0733 | `H_RING_SECRET`, `H_RELAY_SECRET` | 32 octets |
| 0x0735 | `H_FRAME_MAX` | number below 2³² |
| 0x0737 | `H_KEY` | 32 octets: `K` |
| 0x0739 | `H_KEY_EPOCH` | number below 2³² |
| 0x073B | `H_AEAD` | number: 1 AES-256-GCM, 2 ChaCha20-Poly1305 (as `S_AEAD`) |
| 0x073D | `H_CKPT_MS` | number: the checkpoint period in milliseconds |
| 0x073F | `H_MESSAGE` | 92 octets: `checkpoint::signed_message` |
| 0x0741 | `H_SIGNATURE` | 64 octets |
| 0x0743 | `H_OCTETS` | number |
| 0x0745 | `H_SEQ` | number |
| 0x0747 | `H_TABLE` | the value of channel.md's `S_TABLE`: `S_BIND`* of `B_ID` (number) and `B_NAME` (name), at most 64 binds and 4,096 octets, each id once; empty is left out |
| 0x0722 | `H_WINDOW` | the value of `S_WINDOW`: `W_MESSAGES`, `W_BYTES`, `W_MS`, all written, each 1 to 4,096 / 16 MiB / 300,000 ms (what a channel may be asked to keep) |
| 0x0724 | `H_LIST` | the frames of a witnessed checkpoint: a whole number of **24-octet items, `seq0` (8, big-endian) then the frame's 16-octet hash**, at most 4,096 (`WITNESS_LIST_MAX`); 4,096 items are 98,304 octets and fit one record. Present, even empty, means a list. The codec checks whole items and the count; that the items **rise** within `[lo, hi)`, that their number and digest are the message's and that they are the frames the holder read are the holder's (`ListDiffers`, §16.5.4) |
| 0x0726 | `H_WITNESS` | flag |
| 0x0749 | `H_REASON` | number, at most 65,535, **in the registry of §16.6** |
| 0x074B | `H_SENDER_KEY` | 32 octets: the sender device's key, the holder's verdict |
| 0x074D | `H_RING` | group: `H_RING_NAME`, `H_RING_SECRET` (the global numbers), local `0x81 owner` (1 origin, 2 relay), `0x83 tag` (8 octets; zeros for an origin ring); all written |
| 0x074F | `H_LIFETIME` | number of seconds, 60 to 86,400 (what a session carries, `S_LIFETIME`) |
| 0x0751 | `H_LIMITS` | group, all six written: `0x81 frame_max` (32 bits, above 0), `0x83 outstanding` (the `CKPT_SIGN`s in flight, 4), `0x85 sign_ms` (250), `0x87 list_max` (at most 4,096), `0x89 span_max` (at most 2^24), `0x8B silent_ms` (1,000); each above 0 |
| 0x0753 | `H_WELCOME` | number: 1 fresh, 2 claim, 3 since |
| 0x0728, 0x072A | `H_TEXT`, `H_RETRY` | as everywhere: a text of at most 4,096 octets; milliseconds |
| 0x072C | `H_SINCE` | number, even: the first sequence a welcome 3 replays; written with welcome 3 and only then |
| 0x0730 | `H_SLOTS` | `u16` big-endian each, one to eight, none twice, the session's own among them; `[slot]` alone is left out (as `S_SLOTS`) |
| 0x0757 | `H_EVIDENCE` | channel.md §15.5's evidence record, version 2: the octets of `ChannelEvidence::encode` (the codec of `chan/evidence.rs` reads them: a part over 128 KiB is its length and SHA-256, and a record over 131,072 octets is refused, so the sender keeps a part of the evidence as its hash) |
| 0x0759 | `H_PERSON` | name: the person of the sender's device as the holder judged it (`Author::by` of the items the session delivers); required in `READ_OPENED`, since an app has no keyring to derive it from |

Keys and secrets (`Secret`) are 32 octets that no `Debug` prints and that are zeroed when dropped. `CKPT_REFUSED`'s reasons are `error_map::CkptReason`: SHAPES-RING §6.3's table, with `TooMany` (132) for `n` over 4,096. `CHAN_END`'s and `READ_END`'s are `error_map::EndReason`: 143 `Closing` and 144 `GrantWithdrawn` of the registry, and R9's own **160 `TrustMoved`**, **161 `WriterDropped`** (`CHAN_END` only), **162 `SenderGone`**, **163 `StandingLost`**, **164 `KeyRotationEnded`** (`READ_END` only), 165 to 167 free. Each record refuses a number outside its own set. What the codec does not check: that `H_MESSAGE`'s label, channel id and epoch are right, that `EVIDENCE`'s channel is the `H_ID` it names, that a witness list is the frames' own: they are the holder's.

Tested by: `r9_wire_tests`: `every_r9_record_round_trips_with_golden_octets`, `the_numbers_are_the_documents`, `the_free_numbers_of_r9s_block_are_unknown`, `a_record_over_131072_octets_is_refused_and_the_witness_list_is_bounded_by_n`, `an_unknown_odd_field_is_malformed_and_an_unknown_even_one_is_skipped_in_every_r9_record`, `an_unknown_field_inside_a_group_follows_the_same_rule`, `h_req_is_the_requesters_and_never_0_on_a_request_or_an_answer`, `read_open_with_and_without_h_sender_and_its_set_of_modes`, and one test for each field's value; `error_map_tests`: `the_registry_of_128_to_144_is_the_documents_and_r9s_end_reasons_sit_above_it`.

#### 16.5.4 The holder's R9 behaviour, as built (A5, the writing half)

Enabled by `DispatcherLimits::delegate: Some(DelegateLimits)` (default `None`: every R9 record is refused `NotAttached` "not enabled on this dispatcher"). With it on, the holder serves `CHAN_OPEN`, `CKPT_SIGN`, `CHAN_STATE` and `CHAN_CLOSE` (this section) and `READ_OPEN`, `READ_CLOSE` and `EVIDENCE` (§16.5.5). The node needs a ring host (`NodeHandle::attach_ring_host`) that implements `CarrierHost::attach_relay` for the app's ring and, for the reads of remote senders, `offer_relay_ring` and `bar_route` (defaults: `Unavailable`, FixLocal, saying what to implement) and a device key that signs Ed25519.

**The holder's bounds for R9** (`DelegateLimits::default()`; the node's own caps are channel.md §3.8 and §6):

| What (field) | Default | Over it |
|---|---|---|
| delegated channels one app holds, over all its connections (`channels_per_app`) | 16 | `TooMany` (132, `FixRequest`) at `CHAN_OPEN` |
| delegated channels the node holds, over all its apps | 128 | `TooMany` (132, `RetryLater`) |
| `CHAN_OPEN`s of one app, over all its connections (`chan_opens`, a token bucket) | a burst of 8, one more every 2 s | `Busy` with `H_RETRY`, `RetryLater`; counted `refused_busy` |
| live author slots of one (space, mode), the holder's slot 0 counted live or not | 8 (so at most seven apps) | `AuthorsFull` (130) |
| a delegated channel's frame limit (`H_FRAME_MAX` of `CHAN_OPEN`, clamped) | at most 9,000 (`FRAME_CAP`) | clamped, told in `CHAN_OPENED` |
| `CKPT_SIGN`s outstanding on one channel, answered in order (`sign_outstanding`) | 4 | `Rate` (141), retry 10 ms |
| the answer to a `CKPT_SIGN` (`sign_deadline`; `H_LIMITS` `sign_ms`) | 250 ms | the app counts the checkpoint failed |
| the app's answer to a `CHAN_STATE_ASK` (`state_deadline`) | 250 ms | the asker is told signed `Busy`, retry 250 ms |
| signatures a second, one channel / one app (`sign_ceiling_channel`, `sign_ceiling_app`), a sliding second | 4,000 / 8,000 | `Rate` with the wait |
| how far a checkpoint's `hi` may rise past the last signed (`span_max`) | 2^24 | `SpanTooBig` (138) |
| frames one checkpoint lists (`list_max`) | 4,096 | `TooMany` (132) |
| the holder's silence after which an app ends its channels (`silent`; `H_LIMITS` `silent_ms`) | 1 s | the app's one-second rule |
| issuance records: age and count (`issuance_age`, `issuance_records`) | 24 h, 4,096 (the oldest forgotten) | |
| signatures remembered for each channel (`signed_kept`) | 64 | |
| a witnessed `CKPT_SIGN` waits for frames it lists (`witness_wait`) | 100 ms | `ListDiffers` (140) |
| frames a witnessing reader keeps for a channel (`witness_frames`) | 16,384 | the oldest are given up; a range that needs them is `ListDiffers` |
| the ring host's answer to a bind or an attach (`ring_wait`; the host's own bound is 1 s) | 2 s | `Unavailable`, `FixLocal` |
| live reads of one connection, listeners and named reads together (`reads_per_connection`) | 64 | `TooMany` (132, `FixRequest`) |
| the proved `EVIDENCE` reports of one connection (`evidence`) | 1 a second, burst 8 | ignored, counted `evidence_ignored` |

- **`CHAN_OPEN`** is judged in this order: the grant covers writing the space (the decision `PUT` is judged by; a denial is `NotGranted` 129 `AskOwner`, built from the name the app sent only, so a space the grant does not name is answered as one that does not exist); this device is a writer of the space and the space is ready (`emit`'s gate: `NotWriter` 16, `NotReady` 17); mode `Ask` is `OpenRefused` 131; eight live slots of (space, mode), **the holder's slot 0 counted whether it is live or not**, is `AuthorsFull` 130; the app holds its limit (16) of channels, `TooMany` 132; the node has a ring host and an Ed25519 key (`Local` 23, FixLocal); the app's ring is bound at the host as its relay reader with the app's relay secret and route = the channel id (`attach_relay`, both secrets); when the grant says `witness` the holder also attaches as an audience reader (`attach_ring`). Only then is the channel made (`Channels::open_remote`: id, slot, `K`, key epoch 0, `Aead::preferred()`), so a refused bind burns no slot number; the node's 128 delegated channels and the 65,535 slot numbers a (space, mode) gives in a holder's life are checked there (`TooMany`, `RetryLater`, and `FixLocal`: "restart the holder"), and a connection that ended meanwhile is `Closing` 143, the channel not kept. **A channel the node ends between `open_remote` and the record (the holder closing, a trust that moved, the writer dropped) is not kept either (SecFix N3):** `Issued::ended` retires the channel first (the node's end then has no live entry to finish), the open finds it retired under the connection's `st` and answers `Closing` 143 (`RetryLater`) or `OpenRefused` 131 (`AskOwner`) in the node's own words; the place, the relay binding and `K` go with it, and no zombie holds them until the connection ends (`a_channel_the_node_ended_before_the_open_recorded_it_is_refused_not_kept`, which pauses the open between the two steps). The issuance record `(id, slot, app grant key id, space, mode, key id, time)` is kept 24 h and 4,096 records. `CHAN_OPENED` carries `H_LIMITS` (the frame limit, 4 outstanding, 250 ms, 4,096 frames, 2^24, 1,000 ms) and `H_WITNESS` for a witnessed grant.
- **Asks** run the ordinary ask code; at answer time the holder sends `CHAN_STATE_ASK` (its request id is drawn from the holder's side of the connection's namespace) and waits at most 250 ms for `CHAN_STATE`: past it no session is signed, the place the ask took is given back and the asker is told signed `Busy`, retry 250 ms (a connection that is gone is a Nack). The session carries `S_SLOT`, `S_SLOTS` and `S_AUTHOR` (0x06AE, even, 16 octets: the first 16 of `HMAC-SHA256(holder key, "ndn-channel/author/1" ‖ id ‖ grant key id)`, the next bullet; `ChannelInfo::delegated`) and **offers no kind 5** (the wrap is `K` alone; why: §16.5.6); a re-key sends `REKEY` before the session that carries the new key. `RECEIVER_ADDED` is sent for a fresh device (`Fresh`), a claim (`Claim`) and a `Window` replay request (`Since`); a plain renewal needs no welcome and sends none, and a fresh `Window` receiver that names `since` is told `Fresh` (the whole replay). An ask for a closed delegated slot is the existing signed `NoSuchSlot`. A late, repeated or foreign `CHAN_STATE` is dropped and counted (`reply_dropped`); one for a request the holder never made counts toward the 64 in 10 s.
- **`S_AUTHOR` is the holder's commitment, and a receiver cannot confirm a guess of the app.** The 16 octets are `HMAC-SHA256(holder key, "ndn-channel/author/1" ‖ channel id ‖ how the app is known (1 octet) ‖ the app's name)[..16]`. The holder key is 32 random octets made with the dispatcher, in memory only and zeroed when it goes (`Delegate::commit`). An unkeyed hash would be dictionary-attackable (a receiver holds the channel id and the commitment, and an app's name is a word of a short list); this one is a function of nothing a receiver has, so it names no app (SHAPES-RING §4.2 and §6.4: a receiver learns the slot, never the app), it links nothing across channels (the id is in it) and another holder gives another value for the same channel id and app. The holder recomputes it from an issuance record (`Delegate::commitment_of`: how it says which of its apps was issued a channel). Tested by `the_author_commitment_depends_on_the_holders_secret_and_the_channel` (two holders give two values for one channel id and app; one holder one value; the unkeyed hash of every name of a list is not the value: a test cannot prove a MAC, it holds the construction) and by the pin in `holder_delegate_flow_tests`.
- **The 65,535 slot numbers a (space, mode) gives are spent by opens, and an app that loops would spend them for everyone.** Each `CHAN_OPEN` takes a number from the counter whether or not the channel lives long, and a number is never reused in a holder's life (channel.md §3.8: so a replacement author is never taken for the one before it). An app with a write grant that opened and closed in a loop burnt them for every app until the holder restarted. The cause is cured where it is cheap: the opens of an app (over all its connections) are a token bucket (`DelegateLimits::chan_opens`: a burst of 8, one more every 2 s), checked after the app's place (`TooMany` first) and before the host is asked for anything, so a refused open costs no ring and no number; over it `Busy` with `H_RETRY` and the words "a burst of 8, then one every 2000 ms". One app can burn at most 8 numbers at once and 1,800 an hour. **Reusing a number was weighed and not done.** A reused number is a replacement the receivers already handle (channel.md §3.4 step 8: the same sender, mode and slot with another channel id replaces the old session silently, §13.12 item 91), but item 91 accepts it **once for each holder restart and slot**, and a reused number inside a holder's life would make it once for each open and close of any app: the holder cannot know which receivers still hold a session of the old channel (one that missed the `END` holds it for its lifetime), so it cannot show that no receiver would take the new author for the old. What is left, said once: the bucket is per app and apps are many (bounded by the grants file), so a set of apps can still reach 65,535 over days; the next open then fails `TooMany` (`FixLocal`: "restart the holder"), and the holder logs it at error level (`tracing`, "no channel can be opened in it until the holder restarts"). Tested by `an_app_that_opens_and_closes_in_a_loop_is_throttled_and_another_app_still_opens` (on a paused clock).
- **`EVIDENCE` is proved, then only recorded (SecFix F2, N1).** A reader that was told a session may send `EVIDENCE` naming it and its sender; the holder takes a token of the connection's bucket (1 a second, burst 8) and then **proves the evidence from the keys it holds** (`ChannelEvidence::proven`; for a remote session the session's key, the epoch before it for 5 s, the AEAD and the sender's certified key; for a slot of this device the app's or the node's own `K` and the device key). `Mismatch`: the frame and the proof open under the channel's key, the proof is a checkpoint whose signature verifies under the sender's key, the frame lies in its range and is not listed at its sequence. `BadCheckpoint`: a checkpoint that opens under the key, parses and does not verify under the sender's key. `Conflict`: two frames that open under the key at one sequence with different octets. Evidence that does not prove itself (random octets, frames of another key or channel, a checkpoint that lists the frame or is eve's, a part kept only as its hash, a frame outside the range, evidence from before the epoch the holder holds) is dropped, counted `evidence_unproven`, and nothing more. **Evidence that proves is only recorded:** counted (`evidence_reported`) and logged at `warn`; **no face is barred, no `Alert` names the sender's device, and nothing enters the node's evidence log** (it has no way to mark who reported, and its wire is not extended). The proof shows that **a holder of the channel key** made the frame (channel.md §15.5), a reader holds the key, so a reader can seal a frame, or a checkpoint with a bad signature, and have it proved: acting on it would let a reader bar the honest sender's link for 60 s, doubling to 1 h, and accuse its device. The reader's own receiver has refused the frame already; what the holder bars and alerts on is the evidence **its own receivers** raise from frames that arrived over a face it can name. Tested by `evidence_that_proves_nothing_neither_alerts_nor_bars`, `proven_evidence_of_a_conflict_and_of_a_bad_checkpoint_is_recorded_and_bars_and_alerts_nothing`, `evidence_about_a_sibling_slot_is_proved_too_and_never_bars`, `evidence_for_another_connections_channel_is_ignored_and_counted` and the two `reader_flow_tests` on a forged frame in an origin ring and in a relay ring. **Residual (said once):** a genuine link forgery that only an attached reader sees (the holder's own receivers hold no session of that channel) is refused by each reader and is **not barred**: the holder fails closed against a false bar.
- **`CKPT_SIGN`** (SHAPES-RING §6.3) is judged in six steps, in order. The first that refuses answers `CKPT_REFUSED` with its reason, words that say why and what to do and, for `Rate`, `H_RETRY`; nothing is signed. **The holder signs nothing but the 92-octet message of a channel it issued to the asking connection.**

| Step | What the holder checks | Refusal (`CkptReason`, `H_REASON`) |
|---|---|---|
| 1 | the channel was issued to **this connection**, is not ended, and the app's grant still allows writing its space (unknown, ended, another connection's and a lowered right are one answer) | `NotYours` (134) |
| 1 | at most 4 requests outstanding on the channel, answered in order | `Rate` (141), retry 10 ms |
| 2 | the 92 octets parse by `checkpoint::Message::parse` (the label) and the message names the record's channel id and key epoch | `Malformed` (135) |
| 2 | the key epoch is the channel's current one | `EpochStale` (136) |
| 3 | `hi` ≥ `lo`; `lo` ≥ the `hi` of the last range signed (an equal `lo` starts at it); `hi` − that `hi` ≤ 2^24; `n` ≤ 4,096 and `n` ≤ `hi` − `lo` | `Malformed`; `Rewind` (137); `SpanTooBig` (138); `TooMany` (132) |
| 4 | a witnessed channel only: the list is present, has `n` items of 24 octets rising within `[lo, hi)`, its digest is the message's, and it equals the frames the holder read there | `ListRequired` (139); `ListDiffers` (140), the first difference named |
| 5 | the rate: the receivers' bucket for a channel (64, two a period, at least four a second, credited by the claim: the larger of `octets` / 512 KiB and `n` / 1,024) and the ceilings of 4,000 a second for a channel and 8,000 for an app (sliding second) | `Rate` (141) with the wait |
| 6 | the signature is `checkpoint::sign_message`, the one path `checkpoint::sign` takes; `last_hi := hi`; `(lo, hi, n, digest, time)` is logged (the last 64 per channel) | |

`TooMany` for `n` over 4,096 is 132. A list sent for a channel whose grant does not witness is ignored.
- **Witness mode** (the grant's `witness`, told in `CHAN_OPENED.witness`): the request carries `H_LIST`, 24-octet items, `seq0` (8, big-endian) then the 16-octet frame hash, the receivers' own `(seq0, hash)` pairs. The holder reads both lanes of the ring as an audience reader, hashes each frame as the receivers do (`frame_hash`, checkpoint frames excluded) and signs when the list is exactly the frames it read in `[lo, hi)`, the message's `n` and digest being the list's. A listed frame the holder has not read yet is waited for (100 ms); a frame it has read in the range that the list lacks is a difference at once. A grant without the flag is never asked for a list; an app that skips `H_WITNESS` sends none and is refused `ListRequired`. **Residuals:** `RingItem::Gap` carries a count, not the lost sequences, so a gap blinds its lane from the last `seq0` read on it to the next and a range overlapping it is refused (`ListDiffers`: "the holder could not witness frames … of this range"), the app starting past it (channel.md §13.12 item 95); and a frame the app writes **after** the compare, at a sequence inside the range just signed, is read below the signed floor and dropped, so witness mode narrows the framing attack and does not close it (channel.md §13.12 item 89).
- **Ending.** A re-key (a renewal, a trust move, the sequence limit) sends `REKEY` at once, under the table's lock, before the session with the new key is answered. `CHAN_CLOSE` forgets the channel, frees the slot, zeroes `K` and unbinds the ring. The node ending a channel (the space's record dropped this device as writer: `WriterDropped` 161; this device's key revoked or suspected: `TrustMoved` 160; the node closing or `Dispatcher::holder_leaving()`: `Closing` 143) and a withdrawn grant (`GrantWithdrawn` 144, in the step that ends the streams, before `GRANT_CHANGED`) send `CHAN_END`. A lost connection closes its channels with **no END**: asks find no channel, `K` is zeroed, slots free, ring unbound. `Dispatcher::watch_channels` is the hook the reading half uses to be told of opens and ends (`SenderGone`).

Tested by: `holder_delegate_tests` (`the_holder_refuses_to_sign_for_a_channel_it_issued_to_another_connection`, `a_range_below_the_last_signed_hi_is_rewind_equal_and_one_above_are_not`, `a_stale_key_epoch_is_refused_after_a_rekey`, `a_span_over_2_24_is_refused`, `a_malformed_message_never_reaches_the_signer`, `the_signing_is_identical_to_local_signing_byte_for_byte`, `an_app_without_a_write_grant_is_refused_with_its_next_step`, `a_chan_open_for_a_space_the_grant_does_not_name_is_answered_like_one_that_does_not_exist`, `the_same_function_judges_chan_open_and_put`, `two_apps_open_two_slots_and_the_eighth_is_authors_full_slot_zero_counted`, `an_app_holds_at_most_sixteen_channels_and_a_ring_that_fails_to_bind_burns_no_slot`, `a_witnessed_channel_refuses_a_list_that_differs_and_one_it_could_not_read` (a lapped reader included), `a_grant_without_the_witness_flag_is_never_asked_for_a_list`, `a_grant_withdrawn_ends_the_channel_in_the_same_step_and_before_grant_changed`, `a_close_and_a_teardown_free_the_slots_and_a_teardown_sends_no_end`, `the_holder_leaving_ends_channels_with_closing_and_the_hook_sees_opens_and_ends`, `r9_and_r6_records_share_one_link_and_one_h_req_namespace`); `holder_delegate_flow_tests`, through real nodes (a stock receiving `Node`, frames sealed by a fake app with the key it was issued): `the_checkpoint_a_holder_signs_verifies_at_an_unchanged_receiver`, `a_checkpoint_signed_for_other_frames_does_not_verify_them_at_the_receiver`, `the_session_of_a_delegated_channel_carries_s_author_slot_and_siblings_and_a_receiver_that_predates_them_still_verifies`, `the_asker_is_told_busy_when_the_app_does_not_answer_the_state_in_250_ms` (real time, not a paused clock: the nodes run on a real engine), `receiver_added_says_fresh_since_and_claim`, `at_most_four_requests_are_outstanding_on_a_channel_and_the_rest_are_rate`, `a_ckpt_sign_is_not_delayed_behind_a_bulk_watch`; `holder::sign::tests` (`the_rate_ceilings_hold_at_4000_per_channel_and_8000_per_app`, paused clock). A teardown's absence of an `END` is not observable at the app (its link is gone); the test checks that the hook is told `LinkLost`, never a holder's end.

#### 16.5.5 The holder's R9 behaviour, as built (the reading half)

`READ_OPEN { H_REQ, H_SPACE, H_SENDER?, H_MODE+, H_PREFIX?, H_TRUST?, H_SLOT? }` is judged by the same function as the kept verbs (the grant covers **reading** the space: `Right::Read` or more; a space the grant does not name is answered `NotAllowed` with the same words as one that does not exist), then the node must be a member (a follower is refused as `get` refuses it: `NotAllowed`, "this device only follows the space …"), then at most `DelegateLimits::reads_per_connection` (64) live reads, listeners and named reads together (`TooMany` 132, `FixRequest`: "READ_CLOSE one"). One listener per (connection, space, mode set): a second is `BadRequest`. `H_PREFIX` and `H_TRUST` are the app's (the holder asks and gives everything; the app filters and verifies). A `READ_OPEN` that succeeds is **not answered**: a `READ_OPENED` for each session answers it (none while a listener has no sender), all carrying the `READ_OPEN`'s `H_REQ`; a refusal is a `REFUSED` with that id, also after some `READ_OPENED` of a named read were sent (the read is then over). The request id stays in use until the read ends.

- **No `H_SENDER` (a listener)** takes the `chan_listen` an `Items` takes, so announces of senders make the holder's node ask them; it is told every session the node holds already, every session its node installs afterwards (`chan::readers::SessionEvents::installed`), and every live local slot, in the modes it names. **`H_SENDER` is the holder's own device**: the local slots only. **Any other `H_SENDER`**: the node asks that sender for each mode (the code `ask_channel` runs: judging the answer, the key and the generation guard), then each slot the answer lists; a mode whose session the node holds already is not asked again; all-or-nothing at open.
- **A sender on this device** (an attached app's slot, or the holder's own slot 0) is answered from the holder's table, with no Interest, no signature and no ask rate: for an app's slot `CHAN_STATE_ASK` (250 ms) gives `seq`, names and window, the author is sent `RECEIVER_ADDED { Fresh }` so that it queues the welcome the reader's attach will bring, then `READ_OPENED` carries the app's origin ring (name and secret as `CHAN_OPEN` gave them, owner 1, tag 0), `K`, the key epoch, the AEAD, `ckpt_ms`, `frame_max`, the live slots (always including its own; the wire leaves `[slot]` alone out), `H_SENDER_KEY` = the holder's device public key (32 octets) and `H_LIFETIME` 3,600. For slot 0 the same values come from the channel table and its sender (`chan_own_slot`: the origin ring is offered by the host if no receiver had asked, and the welcome is queued as a fresh receiver's). **The reader's own slots are never told to it** (they are in its process). A new slot is told at once (`ChannelEvents::opened`, fired after the author has its `CHAN_OPENED`; slot 0 by the table's `OwnEvents::opened`); `READ_END { id, slot }` when one ends: `SenderGone` (`CHAN_CLOSE`, a lost connection, the holder's own channel closing), `Closing`, `TrustMoved`, `StandingLost` (the author's grant withdrawn, the writer dropped); `READ_REKEY` on a re-key.
- **A remote sender** keeps a **session held by the node for attached readers** (`chan/readers.rs`): its asks list no ring, its renewal at 75 % of the lifetime and the sibling slots of `S_SLOTS` are the node's own tick, and **no frame of it enters the pipeline** (`Dropped::ReadsOnly`, counted `NodeInner::chan.readers.dropped`) while no `Items` of the node takes the space and mode; an `Items` that does makes the node read it again, and the session is kept while either wants it. The holder asks the host (`CarrierHost::offer_relay_ring`) for a **relay ring** named `ring_name(sender, id, tag)` with a random tag, route = the channel id, **made once for the channel and shared by every local reader** (dropped, the host closes the ring and unroutes) and `READ_OPENED` carries it (owner 2) with `S_SEQ`, table, window, `frame_max` and the sender key the node's verdict gave. A session whose sender key is unknown, or for which the host makes no relay ring, is not told (a named read: `REFUSED`, `FixLocal`, with the host's words). A lost standing (`NotMember`, bad checkpoint) is told as `READ_END` `StandingLost`, an `END`, a replacement or a lapse as `SenderGone`, the holder leaving the space as `Closing`; a new key epoch is `READ_REKEY`. The last read to let go releases the session (`chan_release_read`) and the relay ring.
- **`READ_CLOSE { H_REQ }`** releases the read, its listener, its sessions and its relay-ring references and tells nothing; one for an id the connection does not hold is ignored. A **withdrawn grant** ends every read of the space whole (`READ_END` with no `H_ID`, `GrantWithdrawn`) in the step that ends the streams, before `GRANT_CHANGED`; a widened grant sends nothing. A **lost connection** releases its reads with nothing told; the apps' channels that died with it are told to their readers as `SenderGone`. `Dispatcher::holder_leaving()` ends every read with `Closing`.
- **`EVIDENCE { H_ID, H_EVIDENCE }`** is taken only for a session this connection reads, naming that channel and its sender: the holder proves it from the keys it holds (§16.5.4) and then **only counts it (`evidence_reported`) and logs it at `warn`**: it bars no face (`CarrierHost::bar_route` is not called on a reader's word), raises no `Alert` that names the sender's device, and keeps nothing in the node's evidence log (`channel_evidence()`, which has no way to say who reported). The proof shows that a holder of the channel key made the frame, and a reader holds the key; the app's own verification has already refused the frame. What the holder bars and alerts on is the evidence **its own receivers** raise from frames that arrived over a face it can name. Anything else is counted (`evidence_ignored`) and ignored, no error; at most `DelegateLimits::evidence` (8 burst, 1 a second) a connection is taken.
- **Queues.** `READ_OPENED`, `READ_REKEY` and `READ_END` go on the **urgent** queue: each is small (a table is at most 4 KiB), a new slot is told at once, and they are R9's control records (SHAPES-ATTACH §3.3).

Tested by: `holder_read_tests` (the 17 tests of the reading half: `a_listener_read_open_without_a_sender_…`, `a_session_the_node_holds_already_is_told_…`, `read_close_releases_the_listener_and_its_relay_ring`, `a_new_slot_is_pushed_to_a_sibling_at_once_and_an_ended_one_is_told`, `own_slots_are_never_returned_to_their_author`, `a_read_grant_is_needed_…`, `a_follower_is_refused`, `sixty_four_live_reads_then_too_many`, `an_app_that_dies_ends_its_channel_without_an_end_…`, `a_remote_sender_session_through_a_real_ask_is_held_and_renewed_…`, `a_session_held_for_readers_alone_asks_without_the_ring_…`, `a_host_that_makes_no_relay_ring_refuses_a_named_read_…`, `a_withdrawn_grant_ends_reads_in_the_same_step_…`, `evidence_for_another_connections_channel_is_ignored_and_counted`, `a_rekey_of_a_remote_senders_channel_is_pushed_as_read_rekey`, `the_read_opened_of_a_sibling_slot_carries_what_a_stock_receivers_session_gives_…`, `the_holders_own_slot_zero_is_told_to_readers_…`).

#### 16.5.6 The app's R9 behaviour, as built (the writing half, A6a)

`Heap::emit` over an attached space runs **in the app** (`attach/channel.rs`; `SHAPES-ATTACH.md` §4.6). The first `emit` of (space, mode) makes the ring pair through the app's `CarrierHost::offer_delegated` (the host makes the pair, an audience secret and a relay secret, binds no engine and leaves the relay slot free; dropping the last handle on the returned carrier ends both lanes and closes the ring), sends `CHAN_OPEN { space, mode, ring name, secrets, frame_max }` and awaits `CHAN_OPENED` (one open at a time for each (space, mode): concurrent first emissions share it). The existing `TxChannel` then sequences, combines and **seals under the frame key of the `K` the holder issued**, in the AEAD `CHAN_OPENED` names, writing datagram frames to lane `D` and stream frames to lane `S` through the app's own carrier. **No frame crosses the holder**; the holder reads 92 octets of message for each checkpoint (and the list, only when `CHAN_OPENED.witness`).

- **The app's node holds no connection to a forwarder.** Its only transports are the `AttachLink` and its ring host. It is a *channel-only node* (`ChanNode`): the channel table, the local feed's sink set, the frame layer's pool, tasks and counters. An `AttachedConfig` made with `welcomed(person, device)` (the holder's `WELCOME`) names the author of its own items and the device its rings are named under; without it `emit` is `Local` and says so. `AttachedNode::attach_ring_host` gives it its host; without one `emit` is `Local` (`FixLocal`) and says so.
- **What the holder asks, the app answers:** `CHAN_STATE_ASK` with the next sequence, the first binds and the window (`TxChannel::session_state`, within the holder's 250 ms); `RECEIVER_ADDED` by queueing the welcome with the **one** welcome of the frame layer (`TxChannel::welcome`, the held node's own); `REKEY` by sealing under `K'` from the next frame; `CHAN_END` by writing the `END` if it still can and dropping the ring. A record about a channel the app has not installed yet (the holder's first question can cross its own `CHAN_OPENED`) is kept for it up to 32 records and 2 s.
- **Checkpoints.** The stream lane sends `CKPT_SIGN { id, key epoch, 92-octet message, octets, list? }` and **awaits** the answer where it used to sign (`CheckpointSigner::Holder`, `checkpoint::sign_with_async`); frames written after the checkpoint's sequence wait behind it (one checkpoint at a time per channel; the client enforces the holder's limit of four requests on the wire in any case, and a request stays counted until it is *answered*, also past the writer's deadline). A request unanswered in the holder's `sign_ms` (250 ms) is a failed checkpoint (`checkpoint_failed`): its frames stay in the ring for the next, which the period's timer asks for. A request unanswered for 1 s is the node's one-second rule: the link is closed `Silent` and every channel is lost.
- **A refused checkpoint is typed (`CkptReason`).** `Rate`: wait `H_RETRY` if the deadline allows, else a failed checkpoint. `EpochStale`: a failed checkpoint; the `REKEY` is taken as it arrives, and the next is built under it. `Rewind`, `ListDiffers`: **the range is given up** (below). `Malformed`, `NotYours`, `SpanTooBig`, `TooMany`, `ListRequired`: bugs or attacks, counted, logged as errors, the channel is closed at the holder (`CHAN_CLOSE`) and stops sealing; the next `emit` opens another. Nothing retries silently.
- **Why giving a range up cannot make the holder sign twice or hide an attack** (`channel.md` §15.3: a checkpoint never covers a frame it does not list). The holder signs a range once: `lo >= last_hi`. A signature that arrives *after* the 250 ms deadline moves the holder's `last_hi` to that request's `hi`, and the signature is dropped, never written into a frame; the retry then asks for a range that begins below `last_hi` and is refused `Rewind`. The app then **moves its own `ckpt.hi` to the `hi` of the refused request** (`Done::Skipped`): the next range begins there, which is at or above every `hi` it ever asked for (the watermark only rises), so the holder is asked for each range at most once and always accepts the next. The frames of the given-up range are removed from the ring, **never listed** by any checkpoint, and counted `unchecked`: no frame is covered by a checkpoint that does not list it (a checkpoint covers only its own range, and no signed range ever reaches a receiver for them). What is lost is *coverage*: a `Trust::Verified` receiver holds those frames unverified and ends the session `Unverifiable` past its bounds, which is visible to it, and the app logs a warning and counts `ckpt_rewound` / `ckpt_list_differs` for each range. It hides no attack: only the holder's own refusal on the app's own connection causes it (an attacker cannot forge one), and a hostile app can always withhold its own coverage.
- **Loss.** A lost, hung or replaced holder (`lose_if`, `rebind`, `promote`) stops every channel **without an `END`** (no holder can cover one): the key is zeroed, what was accepted and not sealed is counted (`lost_unsealed`) and a warning says so, and the ring is dropped (the host writes its end of stream). The next `emit` opens a **new** channel (new id, `K`, ring, slot); nothing is replayed. Between holders `emit` is `NotReady`; a hung holder is `Local` with the named-holder words (§16.10).
- **Close.** The last handle on the space (or a sequence limit) closes the channels: the app seals its `END`, the checkpoint that lists it is signed like any other, and `CHAN_CLOSE` follows.
- **Kind 5 is not offered for a delegated channel.** The app names its ring before the holder makes the channel's id, so a stock receiver cannot derive the ring's name from `S_SENDER`, `S_ID` and the tag: it would find `NotHere`, fall back on the route and retry the ring after 30 s. A delegated session therefore lists no ring (the wrap is `K` alone); a stock receiver, on this host or another, reads the route carriers, which the holder's forwarder fills from the ring through `attach_relay`; an attached sibling is given the ring's name and secret explicitly by `READ_OPENED`. An ask that lists the ring over a first hop with no stream, which the holder lets through for a ring's sake, is judged after admission: the place is given back and the asker is refused `NoStream` (nothing is sent on a stream the hop cannot carry). **Residual:** a receiver behind a hop with no stream cannot read a delegated `Latest` channel either (the app has no flag for it in `RECEIVER_ADDED`).
- **EmitError mapping** (`SHAPES-ATTACH.md` §4.6): 129 `NotWriter` (AskOwner); 130 `FixRequest` ("seven apps already write `<space>` in mode `<mode>`: close one or use another mode"); 131 `FixRequest`; 16, 17, 23 as held; 132 `TooLarge { what: "channels of one app", size: held + 1, max: held }`; 128 and 133 by the holder's `next` (`NotReady` for `RetryLater`; a dispatcher with no R9 says `FixRequest` with its words); a hung holder `Local` with the named-holder words.
- **Residuals:** (a) `welcome` runs at the app after the holder signed the session, so a claim the replay limiter refuses cannot be answered `Busy`: the receiver's session has no `HELLO` and ends (counted `claims_refused`, logged); (b) a name bound between `CHAN_STATE` and `RECEIVER_ADDED` is carried only by the 200 ms `BIND_WINDOW`; (c) `RECEIVER_ADDED` says nothing of a receiver that went, so a channel sends frames from its first receiver on.

Tested by: `attach/emit_tests` (19 tests: the three modes through a real forwarder and a stock verifying receiver, frames never crossing the holder, two apps in two slots, the app's own `get`, loss and a new holder, a lost unsealed emission, each `CKPT_REFUSED` reason, the deadline, the witness list, four outstanding, each `CHAN_OPEN` refusal, no ring host, the kind-5 decision and the ring-hop judgement), `chan/tx_tests` (the signer seam) and `chan/ring_tests` (the host seam).

#### 16.5.7 The app's R9 behaviour, as built (the reading half, A6b)

Module `attach/reader.rs`; the receiver is `chan/rx.rs`'s, run through the seam `RxNode` / `RxHost` (the tables are the same types; what differs is behind `RxHost`).

- **A listener per (space, modes) per app.** `Heap::get` with `Live::Emitted` registers its sink at the app's channel-only node and takes the listener (`READ_OPEN`, no sender, every path, `Trust::Prompt`: the app filters and verifies itself); the last drop sends `READ_CLOSE`. The holder's `READ_OPENED` carries a new field, **`H_PERSON` (0x0759, a name, required)**: the person of the sender's device as the holder judged it (`Author::by`), since an app has no keyring.
- **A session** is a `RecvSession` made from `READ_OPENED` (`RecvSession::read`: key `K`, terms, the sender key `H_SENDER_KEY`; no judge, no certificate walk, a lifetime of ten years: the holder renews and says `READ_END`). Installed once per link: told by two listeners it is one session and one ring (`told_by`); the same id from an older holder, or the same (space, sender, mode, slot) with a new id, replaces the old session and tells nothing. At most 64 rings at once (`SESSIONS_MAX`); over it the session is not read and the sinks are told `LiveEnded(NoPath)` with words.
- **The ring** is attached through `CarrierHost::attach_ring` (bounded at 5 s); a refusal or an app with no host ends the session with the host's words and `RingRefused::next()` as `LiveEnded(NoPath)`. Two lane tasks read `D` and `S`; `Receivers::deliver_known` takes each frame (the lengths, header, channel check, then `ChannelRx::receive`), the next frame only after the last was accepted (back pressure); `RingItem::Gap` is told in its place; a ring that ends leaves the session in place (the holder says `READ_END`).
- **Keys.** `READ_REKEY` moves the key (the one before stays 5 s). A frame under an epoch not held is waited for once (1 s, for the notice that may cross the author's first frame), then dropped at once until a key comes: a reader never given a key reads nothing of it.
- **Evidence.** A forged frame or a checkpoint the sender's key did not sign is refused by the app's own receiver (the frame is never delivered as the sender's, the `Verified` session ends) and reported with `EVIDENCE { id, evidence }` to the holder (the holder's rate: 1/s, burst 8; evidence of a channel the app does not read is dropped and counted); no face is barred at the app. The holder proves the report, counts and logs it, and **bars nothing and raises no alert on a reader's word** (a reader holds the channel key and can seal a frame that proves; the report says nothing of the link the frame came over). **Residual:** a genuine link forgery that only an attached reader sees is refused by every reader, and the face is not barred (fail closed against a false bar).
- **Ends.** `READ_END` of a session: `SenderGone` → `EndReason::Closed`, `Closing` → `Left`, a loss of standing → `NotMember { holder's words and next step }`; told as `AuthorEnded` or `LiveEnded` by the receiver's own rule. `READ_END` of the whole read and a `REFUSED` of the `READ_OPEN` end the live part that came from the holder with `LiveEnded(NoPath)` and the words and what to do.
- **A holder change.** A rebind leaves the listener to reopen (new `H_REQ`) as an `Items` is polled; the sinks are fenced first (`Sink::holder_changed`: the queued items, then the marker `HolderChanged`, then the new holder's; a fence with nothing offered since the last is no new marker); sessions of the old holder the new one does not give within 3 s end `Lapsed`. A promotion moves the carried sinks to the node's receiver at once; a demotion takes them out of the stopped node and puts them, fenced, in the attached node's receiver at once (§16.12a). An `Items` with a kept part tells `HolderChanged` once per change of holder, from whichever part reaches its marker first.
- **What the app does not do:** raise alerts, bar faces, and **ask a sender again** (it has no signed ask: the holder renews each session and tells a new key, `READ_REKEY`). Each place a held node asks again is, at the app (`ReadHost`, counted `asks_unmade`):
  - *a frame under a key epoch not held:* the lane waits once for `READ_REKEY` (1 s), then drops it, and drops every later frame of that epoch at once until a key arrives. Never read without the key.
  - *an authentic frame far ahead of the sequences held* (`Dropped::TooFar`): refused and **marks nothing** (the replay window does not move), so the sender's genuine frames after it are still taken; the held node asks for the sender's sequence to move its floor, the app cannot, so a reader that was cut off for more than 2^24 sequences keeps refusing until the holder gives the session again (`READ_OPENED` with its current `seq`).
  - *frames refused as too old on a channel with no checkpoints* (a key holder sealed one far ahead within the jump bound, which moved the window): the held node asks the sender where it stands and puts the window back. The app cannot: those genuine frames stay refused (`too_old`) until the session is given again. Frames are lost, never wrong: a refused frame is not delivered. A channel with checkpoints is not wedged this way (the silence rule ends the session).
  - *a gap in a `Window` channel:* the held node asks the sender to replay it. The app tells the gap in its place (`Lagged`) and goes on: the messages are missing, never different. Over a ring a gap arises only when the ring demotes the reader.

Tested by: `attach/reader_tests` (the driver rig: listener sharing, both classes, `Verified` and `Prompt`, forged frames and bad checkpoints, evidence dropped, `READ_END` reasons, whole-read end, refusal, two listeners one ring, host refusals, the ring bound, keys and the race, replacement, a holder change), `attach/reader_flow_tests` (real holder: a sibling, a removed member, all three modes, slots pushed and ended, a dying app, own slots, a demoted sibling, a hostile author, a remote sender's relay ring, promotion), `attach/demote_tests` (`a_get_with_live_emitted_over_a_demoted_process_keeps_reading`).

### 16.6 Errors across the link: `REFUSED` and `H_REASON`

Every call that fails is answered by `REFUSED { H_REQ, H_REASON, A_NEXT, H_TEXT?, H_RETRY?, A_DETAIL? }`. `H_REASON` is one `u16` registry whose classes are the error types of the API; `A_NEXT` is the variant's `NextStep` by position; `H_TEXT` is the error's whole display, so that a log of the wire reads in words; `A_DETAIL` carries the typed fields the variant needs to be rebuilt (the free text of a variant, its `why` or `reason`, is `H_TEXT` inside the detail).

| Reasons | Class | Meaning |
|---|---|---|
| 1 to 15 | `HeapError` | 1 `Unavailable`, 2 `NotReady`, 3 `BadName`, 4 `TooLarge`, 5 `NotAllowed`, 6 `Sealed`, 7 `NotOwner`, 8 `Refused`, 9 `BadRequest`, 10 `Local`, 11 `HalfHandedOver` (§16.12a), 12 `Introduction` (below); 13 to 15 free |
| 16 to 31 | `EmitError` | 16 `NotWriter`, 17 `NotReady`, 18 `TooLarge`, 19 `Congested`, 20 `NoStream`, 21 `FixRequest`, 22 `SequenceExhausted`, 23 `Local`; 24 to 31 free |
| 32 to 47 | `ServeError` | 32 `NotWriter`, 33 `NotReady`, 34 `Overlap`, 35 `TooMany`, 36 `BadPrefix`; 37 to 47 free |
| 48 to 63 | `QueryError`, in declared order | 48 `NoServer`, 49 `NotListed`, 50 `NotServed`, 51 `Busy`, 52 `NotYet`, 53 `Unreachable`, 54 `TooLarge`, 55 `AnswerTooLarge`, 56 `BadAnswer`, 57 `TooManyOutstanding`, 58 `NotWriter`, 59 `NotReady`, 60 `NoSession`, 61 `Congested`; 62 and 63 free |
| 64 to 79 | `ProofError`, in declared order | 64 `Malformed`, 65 `OtherSpace`, 66 `NoRecord`, 67 `Question`, 68 `AskerNotListed`, 69 `Unrelated`, 70 `Answer`, 71 `ServerNotWriter`, 72 `NotJudged`; 73 to 79 free |
| 128 and up | the attach layer's own (`error_map::AttachReason`) | the next table |

| Reason | Name | Meaning | Sent by this crate |
|---|---|---|---|
| 128 | `NotAttached` | no `HELLO` was accepted on the link, or the holder does not enable what the record asks for | an R9 record (`0x0701`–`0x071F`, `0x0755`) the dispatcher does not serve (all of them with `delegate: None`), with `FixRequest`: "R9 (delegated channels and their reads) is not enabled on this dispatcher" |
| 129 | `NotGranted` | the grant does not allow it, in the form R9 uses | yes, for `CHAN_OPEN` only (§16.5.4); the kept verbs say `NotAllowed` (5, §16.8) |
| 130 | `AuthorsFull` | the eight author slots of (space, mode) are taken | yes (§16.5.4) |
| 131 | `OpenRefused` | a channel open was refused (mode `Ask`) | yes (§16.5.4) |
| 132 | `TooMany` | an attach limit was reached | yes (§16.8): open spaces, watches, `ask` streams, the listing budget, `may_make`'s cap, a failed `own` after the space exists; and R9's (§16.5.4, §16.5.5): the app's 16 delegated channels and the node's 128 (`RetryLater`), the connection's 64 live reads (`FixRequest`), a checkpoint that lists over 4,096 frames (`CkptReason::TooMany`) |
| 133 | `Busy` | the holder is over a rate or a bound: retry after `H_RETRY` | yes (§16.8): requests in flight, the record rate, the put, create and serve rates, put octets, value octets in flight |
| 134 | `NotYours` | a checkpoint for a channel not issued to this connection | yes, as `CkptReason::NotYours` (§16.5.4) |
| 135 | `Malformed` | the record is malformed, or is one an app does not send | yes (§16.8), when its `H_REQ` can be read |
| 136 to 141 | `EpochStale`, `Rewind`, `SpanTooBig`, `ListRequired`, `ListDiffers`, `Rate` | R9's checkpoint refusals | yes, as `CkptReason` in `CKPT_REFUSED` (§16.5.4) |
| 142 | `BadVersion` | the protocol version is not one the holder speaks | no: the connection's, not the dispatcher's |
| 143 | `Closing` | the holder is leaving | yes, in `CHAN_END` and `READ_END` (the node closing, `Dispatcher::holder_leaving`, §16.5.4, §16.5.5) and as the refusal of a `CHAN_OPEN` whose connection ended while its ring was bound; a `REFUSED` for the connection's own leaving is the program's |
| 144 | `GrantWithdrawn` | the person withdrew the app's access | yes: a `SERVE` ended by a withdrawn grant (§16.8), a `CHAN_END` of a delegated channel and a whole-read `READ_END` (§16.5.4, §16.5.5) |
| 160 to 167 | R9's end reasons (`error_map::EndReason`): 160 `TrustMoved`, 161 `WriterDropped`, 162 `SenderGone`, 163 `StandingLost`, 164 `KeyRotationEnded`, 165 `WitnessLied` (the holder's witness read a frame inside a range it had signed, `FixLocal`); 166 and 167 free | why a delegated channel or a local read ended (`CHAN_END`, `READ_END`; 143 and 144 are theirs too) | yes, in `CHAN_END`: 160, 161, 165 (§16.5.4); 143 and 144 also; in `READ_END`: 143, 144, 160, 162 and 163 (§16.5.5); 164 is not sent: a reader's standing is the holder's own, whose loss ends the channels and sessions as 160 or 163 |

**The attached side rebuilds the variant**, so a caller that matches the errors exhaustively sees what a held `Heap` gives. The acceptance rule, tested for every variant of the five enums: `decode(encode(e)).to_string() == e.to_string()`, `.next() == e.next()` and the typed fields are equal, **with two exceptions**:

1. `QueryError::NoSession { why: ChanError }` rebuilds its `ChanError` from the setup's words and `A_NEXT` as **`ChanError::Holder { text, next }`** ([channel.md](channel.md) §6): its display is the words the holder said, and its `next()` the holder's.
2. The `&'static str` of `EmitError::{TooLarge, NoStream}` and `QueryError::TooLarge` cross as text and come out as themselves through an interned table, `error_map::WHATS` (19 strings, one of them `"channels of one app"`, R9's; a test reads the crate's sources and fails when one is missing or stale). A `what` this version does not hold becomes `EmitError::FixRequest { why: <the words> }`, and a `QueryError::TooLarge` keeps its limit with the text "something this version has no name for (the holder runs a newer ndn-heap)".

**`HeapError::NotAllowed`'s `refused` crosses as the detail's `what`**, its `Access` wire word (`read`, `write`, `own`, `take-part`, `make`). A `NotAllowed` whose `what` is none of them is not rebuilt as `NotAllowed` with a guessed right: it stays `Failure::Unknown` with its number, next step and words (below). When a call makes such a refusal (or an attach-layer one with `AskOwner`) a `NotAllowed`, `refused` is the right that call asked for (a read `Access::Read`, a create or join `Access::Make`, …).

**A join the introduction refused for good is `HeapError::Introduction { code, why }` (R34), reason 12.** `code` is an `IntroRefused`, ndn-invite's refusals that only the code's giver mends with a new code: `Unknown`, `Used`, `Expired`, `Closed`, `HintMismatch`, `TooLarge`, `InviterConflict`; its class is `AskOwner` for each. It crosses with its wire word as the detail's `what` (`unknown`, `used`, `expired`, `closed`, `hint-mismatch`, `too-large`, `inviter-conflict`) and its words as the detail's `H_TEXT` (not empty, at most 4,096 octets). A `HolderSpaces::join` says such a refusal with `InviteError::introduction()` (ndn-invite; `IntroRefusal::for_good` names the code), and never as `NotAllowed { refused: Make }`, which is an app over its cap of spaces. **Unlike other reasons, a reason 12 this version cannot rebuild is a decode error, not `Failure::Unknown`:** a `REFUSED` of reason 12 with no detail, a `what` that is none of the seven words, no words or empty words, or an `A_NEXT` other than `AskOwner` is `WireError::Malformed`, and like every record of the holder that does not decode it **closes the whole attach link** (the attached node faults). Its words say so and what to do: update the app to a version that knows the word, or the holder. **Upgrade rule:** a new `IntroRefused` word, or another class for one, needs a new attach `A_VERSION`. Tested by: `attach/holder_tests::a_join_with_a_used_code_is_refused_as_used_with_ask_owner`, `attach/error_map_tests::{every_introduction_refusal_crosses_as_itself_with_ask_owner, a_hostile_introduction_refusal_is_a_decode_error_never_an_unknown_failure}`, ndn-invite `error_tests::a_refusal_for_good_is_a_heap_introduction_with_its_words_and_class`.

The wire also bounds: a text over 4,096 octets is cut at a character boundary, a name over its bound at a whole component, and a `Congested` delay crosses in whole milliseconds, rounded up (in `retry_after_ms` and `H_RETRY`). **A reason this version does not know, and a detail that lacks what its variant needs, are never guessed at:** the refusal keeps its number, its next step and its words (`Failure::Unknown`; when it has no words, "the holder refused (reason N) and gave no words; see its log"). **What a call makes of a refusal that is not of its own class:** a call that returns a `HeapError` makes an attach-layer or unknown refusal by its next step (`RetryLater` is `NotReady`, `AskOwner` is `NotAllowed`, `UseOwnerDevice` is `NotOwner`, `FixName` and `FixRequest` are `BadRequest`, `FixLocal` and `None` are `Local`) and an error of another class `Local` ("the holder refused with an error of another kind than this call's (…): report it"); a `serve` keeps a `ServeError`, makes a `NotAllowed` or an attach refusal with `AskOwner` or `UseOwnerDevice` a `ServeError::NotWriter` and anything else a `ServeError::NotReady`; a `verify_answer_proof` keeps a `ProofError` and makes anything else a `ProofError::NotJudged`.

**The holder does not tell an app the words of an internal failure.** A `HeapError::Local` that the holder would send (its words can name keys, paths and disks of the person's device) crosses as the fixed words "the holder failed locally (see the holder's log)" with `FixLocal`; the detail is logged at the holder. This holds for every verb, `AttachAuth::may_make`'s `AuthError::Local` included. (The words of a `Local` the **app** makes, such as a hung holder, are the app's own: §16.10.)

Tested by: `error_map_tests`: `every_heap_emit_serve_query_proof_error_round_trips_with_text_and_next`, `the_reason_numbers_are_the_registry_of_7_5`, `an_attach_reason_crosses_with_its_words_next_step_and_retry`, `a_reason_this_version_does_not_know_keeps_its_words_and_next_step`, `a_detail_that_lacks_what_its_variant_needs_degrades_to_the_words_not_a_guess`, `an_unknown_what_becomes_a_fix_request_with_the_words`, `the_whats_table_covers_every_static_str_of_emit_and_query_errors`, `a_long_text_is_cut_at_a_character_boundary_and_still_crosses`, `chan_error_holder_says_what_the_holder_said`; `node_tests::an_error_of_every_variant_reaches_the_attached_caller_as_the_same_variant`.

### 16.7 Blobs

**The rule.** A value over `INLINE_MAX` (114,688 octets, 112 KiB) crosses as a **blob**: the record carries `A_BLOB` (the length, 1 to 64 MiB) in place of `A_VALUE`, and the value is a memfd handed over with the record by `send_with_blob` (§16.2). `RECORD_MAX` (131,072) leaves 16,384 octets for the fields around an inline value; an item whose fields do not fit (64 `supersedes` ids with long names) is refused by the encoder (`TooLarge`), and the holder ends that stream with `KeptEnded` rather than drop the item (§16.8). The rule is by the value's length: an app sends a `PUT` as a blob iff its bytes are over `INLINE_MAX`, and the holder does the same for an `ITEM` or a `KEPT_IS` item. A blob is only in a `PUT`, an `A_ITEM` of an `ITEM` or of a `KEPT_IS` (never in a `REPLY`, a `QUESTION` or an `A_ANSWER`: answers are at most 65,536 octets, inline), and **a record names at most one blob** (a `KEPT_IS` with two large values is split across records).

**The maker's seals.** The memfd is made, filled, **unmapped by its maker** and then sealed `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`. `F_SEAL_WRITE` is refused by the kernel while a writable shared mapping of the object exists (`fcntl(2)`: `EBUSY` `[INFERENCE]`, from the manual, not run in this tree), so a sealed blob has no writer alive and the receiver reads it in place and cannot be raced; `F_SEAL_SHRINK` means the object cannot be cut short under a reader `[INFERENCE]`.

**The receiver's checks**, made by its `recv` in this order. Each failure is `Protocol` and closes the link:

1. **exactly one descriptor for a flagged record and none for an unflagged one** (an extra descriptor is closed and is a `Protocol` fault);
2. `fcntl(F_GET_SEALS)` includes **all four** seals;
3. `fstat` size is at most `PAYLOAD_MAX` (64 MiB), **before any mapping**; and the same size equals the record's `A_BLOB` (the codec checks that after decoding: `wire::open` answers `Protocol` for a blob of another length, for a record that names a blob and none came, and for a blob that came with a record that names none);
4. it is a memfd (the `/proc/self/fd` link target starts `memfd:`) and is mapped `PROT_READ`, `MAP_SHARED` or `MAP_PRIVATE`.

**What is built.** This crate checks 3 (`wire::open`) and the pairing of 1, and the loopback models checks 1 to 3 (a flagged record without a blob, a blob without a flagged record, a blob that is not sealed, a blob over 64 MiB: each closes the link with `Protocol`). The descriptor, the memfd, the seals and check 4 are the real link's and **are not built or run here**. **The loopback is not a seal test:** its "sealed" is a flag the test sets, so no test of this crate shows that a real descriptor without a seal is refused; the seals are the link's to check, and the list of what a real link MUST do is in §16.2.

**Why not `SharedBuffer::create_ro`.** It seals `F_SEAL_FUTURE_WRITE`, which, as `ndn-face-shm`'s own documentation says, leaves the creating process's existing writable mapping working. A hostile app that kept its mapping could change a value while the holder hashes it and again while it writes its pieces, and the stored piece would then fail its own digest (§8). With `F_SEAL_WRITE` no copy and no second read are needed. The program's link therefore makes blobs with its own `memfd_create` helper; the rings keep `create_ro`.

**Direction holder to app:** the holder makes the memfd the same way, so the app's `Item.bytes` is `Bytes::from_owner(blob)` with no writer anywhere. **Memory** is the receiver's mapping for as long as a `Bytes` made from it lives. **Accounting:** an app checks a value against `PAYLOAD_MAX` before it copies an octet (`TooLarge`), and the dispatcher counts the blob octets of a connection's `PUT`s in flight, until the `put` returns (§16.8). On the holder a blob goes to `put` as `Bytes::from_owner` of the mapping: the cutter reads it once and writes the pieces (§8.4); nothing copies 64 MiB.

Tested by: `holder_tests`: `a_put_over_112_kib_crosses_as_a_blob_and_is_stored_in_pieces_with_one_read`, `a_blob_that_is_not_sealed_or_the_wrong_size_closes_the_link`; `node_tests`: `a_value_over_112_kib_goes_as_a_blob_and_one_over_64_mib_is_refused_before_anything_is_sent`; `link_tests`: `a_hostile_blob_closes_the_link_on_the_receiving_side`, `a_blob_over_the_payload_limit_is_protocol_before_anything_is_sent`; `wire_tests`: `a_blob_record_without_a_blob_and_a_blob_without_a_record_are_protocol_errors`.

### 16.8 The holder: grants, judgement, the dispatcher

```rust
pub trait AttachAuth: Send + Sync {
    fn grant(&self, peer: &Peer) -> Arc<AppGrant>;                     // a lock-free snapshot, asked for every record
    fn own(&self, peer: &Peer, space: &Name) -> Result<(), AuthError>; // the app made or joined this space
    fn asked(&self, peer: &Peer, space: &Name, right: Right);          // a request the person's panel lists (the dispatcher calls it once per connection, space and right)
    fn may_make(&self, peer: &Peer) -> Result<(), AuthError>;          // may this app make or join one more space? asked BEFORE anything is made
    fn changes(&self) -> watch::Receiver<u64>;                         // the generation of the whole table
}
pub struct AppGrant { pub app: String, pub known_by: KnownBy, pub spaces: Vec<(Name, Right)>, pub prefixes: Vec<(Name, Right)>, pub witness: bool, pub generation: u64 }
// `right(space)`: the strongest of `spaces`' exact entry and every prefix that reaches `space` (`A_GRANT`'s `0x8C`)
pub enum Right { Read = 1, Write = 2, Own = 3 }            // ordered: write includes read, own includes both
pub enum KnownBy { Claimed = 1, Flatpak = 2 }
pub enum AuthError { TooMany { limit: usize }, Local { reason: String } }   // next(): AskOwner, FixLocal
#[async_trait] pub trait HolderSpaces: Send + Sync {
    fn node(&self) -> NodeHandle;
    async fn create(&self, sharing: u8) -> Result<HeldHeap, HeapError>;     // 1 private, 2 shared, 3 public: ndf's Sharing, opaque here
    async fn invite(&self, space: &HeldHeap, offer: OfferRequest) -> Result<String, HeapError>;
    async fn join(&self, code: &str) -> Result<HeldHeap, HeapError>;
}
pub struct OfferRequest { pub role: Option<InviteRole>, pub for_s: Option<u32>, pub tries: Option<u32> }   // InviteRole: Reader = 0, Writer = 1
pub struct Dispatcher;     // new(spaces, auth, limits), async run(link, extra: Option<ExtraBlock>) -> LinkLost, stats(), limits()
```

A **right is the whole space**: a grant cannot name a path (§1.7: there is no access control inside a space). A grant is a snapshot, replaced whole, and its `generation` moves when any grant of the table does. `HolderSpaces` makes, joins and invites for the program, which owns the names of spaces and the invitations. **`create` decides what a `sharing` value may be:** the dispatcher invents no prompt for a public space, and the person's cap is asked of `AttachAuth::may_make`, which the dispatcher calls **before** `create` or `join` does anything, so that a refusal makes nothing; `own` stays the place that records the right. `invite` receives the offer **clamped** by the dispatcher: `for_s` raised to at least `invite_for_s_min` (60 s) and cut to `invite_for_s_max` (7 days), `tries` within 1 and `invite_tries_max` (10), and a field the app left out stays absent (the implementor's default). The `Flatpak` form of `KnownBy` changes nothing in the dispatcher.

#### 16.8.1 The judgement of a record

For **every record** the dispatcher reads `auth.grant(peer)` and compares its `generation` with the one it last acted on (a change is §16.8.6, done first), and then judges the record **before any heap method is called and before a handler exists**. `judge::row` is an exhaustive `match` over the codec's `Record` with no wildcard, so a record type added to the codec does not compile until it has a row; `judge` returns a `Pass`, the only way to reach a space, and `DispatcherStats::heap_reached` counts every reach and needs one.

| Records | Needs | If the grant does not give it | Also |
|---|---|---|---|
| `OPEN`, `KEPT`, `KEPT_ENTRY`, `EARLIER`, `WATCH` (the kept part and an `ask`), `VERIFY` | read | refused; `asked(.., Read)` | `OPEN` opens the space at the holder (`open_held`: idempotent, never waits for the network); the others need it open there (`Unavailable` otherwise) |
| `PUT`, `PUT_MANY`, `SERVE` | write | refused (a `SERVE` as `ServeError::NotWriter`); `asked(.., Write)` | the held call's own refusals: this device is no writer (`NotAllowed`, `NotWriter`), `Overlap`, `TooMany`, `NotReady` |
| `FORGET` | write | refused; `asked(.., Write)` | the held call's own refusals (§10.3); the device need not be a writer of the space |
| `CHANGE`, `INVITE` | own | refused; `asked` is **not** called: the person grants own by making or joining a space with the app | `owner_device()` first: `NotOwner` from a device that is none |
| `CREATE`, `JOIN` | none | — | the create bucket (§16.8.4), then `AttachAuth::may_make` (a refusal makes nothing), then `HolderSpaces::create` or `join`, then `AttachAuth::own` (§16.8.2); the caps are `AttachAuth`'s |
| `SPACES` | none | the answer lists only the grant's spaces that are open at the holder | |
| `RELEASE`, `UNWATCH`, `UNSERVE`, `REPLY` | none | — | the id or ticket must be one of this connection's |
| `BYE` | none | — | `run` closes the link with `Normal` |
| the ones only the holder sends, and `HELLO` | — | not a record an app sends: `REFUSED` 135 with `FixRequest` (when its `H_REQ` can be read), counted with the malformed records | |
| an R9 record (`0x0701`–`0x071F`, `0x0755`) | `CHAN_OPEN` write (a denial is `NotGranted` 129 with the same uniform words), `READ_OPEN` read (a follower is refused as `get` refuses it), `CKPT_SIGN` write **on the space the channel was issued for** (a right lowered since is `NotYours`); `CHAN_STATE`, `CHAN_CLOSE`, `READ_CLOSE` and `EVIDENCE` only the connection's own ids (a record for another's is ignored, and counted where §16.5.4 and §16.5.5 say); the ten the holder sends are refused as malformed, 135 | with `delegate: Some`, the seven an app sends are served (§16.5.4, §16.5.5); with `None` (the default) every R9 record is `REFUSED` 128 `NotAttached` with `FixRequest` ("R9 … is not enabled on this dispatcher …"), counted; the link stays | |

**A space the grant does not reach is answered as one that does not exist.** A grant reaches a space by its exact entry or by a right on a name prefix (`AppGrant::prefixes`): a whole-component prefix of the space's name no shorter than its owner namespace, judged from the two names alone, so it reaches a space made on another device and not yet open here, and never a space of another namespace, a sub-namespace included, nor one of another person the person is a member of (membership is not in a name, and a third person adding the person must not widen an app's reach). The refusal is `HeapError::NotAllowed` (reason 5, `AskOwner`) whose words are built from the app's name and the space name the app sent **alone**: "the person has not allowed `<app>` in this space: ask the person to allow this app in the space"; a `SERVE` is refused as `ServeError::NotWriter` (reason 32) with the same words, so that an attached `serve` rebuilds a `ServeError`. Nothing about the space has been read when it is made, so the same octets answer for a space that exists and one that does not, whether or not the person is in it (a test compares them). A space the grant names with too low a right says so ("this app may only read `<space>`: ask the person to allow `<app>` to write in the space"; "this app does not own `<space>`: only the app that made or joined it may change its members or invite to it …"), which tells the app nothing it does not know. `NotGranted` (129) is not used by the kept verbs. **`asked`** is called for a read or write refusal once per (connection, space, right), for at most `asks_per_connection` pairs of a connection (a refusal is still sent for the rest); the bound of the program's own list is the implementor's.

#### 16.8.2 The verbs

| Verb | What the holder does | Answer |
|---|---|---|
| `OPEN` | opens the space, holds this connection's interest in its state (at most `open_interests`), pushes `SPACE_STATE` (forced) | `SPACE_IS` |
| `CREATE`, `JOIN` | the connection's and the holder's create buckets, then **`AttachAuth::may_make(peer)` before anything is made**: `AuthError::TooMany` is `REFUSED` 132 (`AskOwner`: "no space was made (joined): …"), `AuthError::Local` is `HeapError::Local`, and no space exists. Then `HolderSpaces::create(sharing)` or `join(code)`, then `AttachAuth::own(peer, space)`, then reads the grant again, then pushes `SPACE_STATE`. **`own` moves the app's grant, so `GRANT_CHANGED` comes before `SPACE_STATE`**, then `SPACE_IS`. If `own` fails the space exists (and a consumed offer is not undone): `AuthError::TooMany` is `REFUSED` 132 (`AskOwner`), `AuthError::Local` is `HeapError::Local`, both with "the space `<name>` was made (joined), but the app's right on it could not be recorded (…); the space exists: ask the person to allow this app in the space" | `SPACE_IS` |
| `INVITE` | `owner_device()`, then **clamps the offer** (§16.8), then `HolderSpaces::invite`; `SPACE_STATE` is pushed (if it changed) before the answer | `CODE_IS` |
| `CHANGE` | `owner_device()`, then `HeldHeap::change`; `SPACE_STATE` is pushed (forced) **before** the answer | `DONE` with `A_ENTRY` |
| `SPACES` | the grant's spaces open at the holder (`NodeHandle::space_held`), split across records with `A_MORE` | `SPACES_ARE` |
| `RELEASE` | ends the connection's interest in the space; the streams it counted are ended already | none |
| `PUT` | rated in count and in octets (§16.8.4); `put` or `put_merged`; a blob goes to `put` as the mapping's `Bytes` with no copy; the entry is stored and applied before `DONE`; a `PUT` already read **runs to completion** after the link is lost (§16.8.7) | `DONE` with `A_ENTRY` (`open` for a merge) |
| `PUT_MANY` | rated as one `PUT` of the sum of its values' octets (§16.8.4); `put_many`; the entry is stored and applied before `DONE`; runs to completion after the link is lost, as a `PUT` | `DONE` with `A_ENTRY` |
| `KEPT` | **reserves the octets of what it will read before it reads** (§16.8.3), then `kept` or `kept_all`, winner first, split across records with `A_MORE` (at most one blob to a record) | `KEPT_IS` |
| `KEPT_ENTRY` | **reserves the octets of the value before it reads it**, from the size the held entry declares (a value in pieces) or the length of its inline value, and 4 KiB of fields (an entry the person may not read, or that cannot be read, reserves the fields and is refused by the call), then `kept_entry`; over the budget, `Busy` with nothing read; a value over 112 KiB crosses as a blob | `KEPT_IS` |
| `EARLIER` | `earlier` | `DONE` with `A_BODY{open}` |
| `FORGET` | `forget`, rated (`forget_rate`, §16.8.4) | `FORGOTTEN` |
| `WATCH` | below | a stream |
| `UNWATCH`, `UNSERVE` | ends the stream or the serving at once; one for an id that is gone (it crossed the holder's `DONE`) is ignored | none |
| `SERVE`, `REPLY` | below | `DONE`, `REFUSED`; `QUESTION` |
| `VERIFY` | `verify_answer_proof` | `VERIFIED`, or `REFUSED` with a `ProofError` |

**`WATCH`** calls the held `get` with `GetOptions { kept: !no_kept, heads, live: Off, ask, state: NONE }` and the selector `Select::Prefix(path)` when `below`, else `Select::Path(path)`, and tells in order: each kept item as `ITEM { A_ITEM }`, **`NOTICE 1` after the last item of the listing (sent on every `WATCH`, at once for `no_kept`)**, then each `GetNotice` as its notice (§16.5.2; the live side's, the state's and `HolderChanged` are never told on a `WATCH`) and each answer as `ITEM { A_ANSWER }`; `DONE` ends a stream the holder ends (a query-only stream after `AnswersDone`, or the space left). **Every rule of §10.3 `get` items 1 to 8 is the held `Items`' own; the attached side adds none and removes none.** The listing is read one item at a time (the crate-private `Items::listing_next`, not `caught_up`, which reads the whole listing ahead), so a `WATCH` the app does not read costs the holder a bounded `Items`. A `get` the held heap refuses (`Sealed`, `BadRequest`) gives its slot back and is answered `REFUSED`. An item the codec cannot write (a name over its bound) ends the stream with `NOTICE 5` ("the holder could not send an item …; the watch ended: open it again") and `DONE`: nothing is dropped silently.

**A `WATCH` is charged when it opens and while it runs.** At open: a connection holds at most `asks_in_flight` (8) `WATCH`es that carry an `ask` (`TooMany`: the node's outstanding queries, 64 in all and 16 to one server, query.md §10.5, are shared by every app); and the **listing budget**: the number of heads of the space (0 for `no_kept`; an upper bound for a narrower prefix) is charged against `watch_listing_per_holder` (1,000,000 paths for all open streams), because a stream pins one slot for each path under it until it ends; over it the `WATCH` is refused `TooMany` with `H_RETRY` 1 s ("watch a narrower prefix, or `UNWATCH` one"), and the charge is given back when the stream drops. While it runs: the **pull gate**. A stream polls its `Items` only while it holds one permit of its connection (`pull_permits_per_connection`, 1) and of the holder (`pull_permits_per_holder`, 8); the permit is held from the poll until the item's value octets are **reserved** against the octet budgets (§16.8.3), and is then given back, on every path (reserved, refused, ended, aborted, lost). So at most `pull_permits_per_holder` items, each up to 64 MiB, are read and not yet reserved in the holder at once. An item whose octets cannot be reserved within `app_stall` ends the stream with `NOTICE 5` ("…: the app did not read what was queued within the stall bound, so no octet budget was free for this value") and `DONE`.

**`SERVE`** needs write. The holder refuses at `serves_per_connection` with `ServeError::TooMany { max }`, then calls `serve` with a **proxy handler**, whose refusal (`Overlap` with another app's prefix, the space's 64 prefixes shared by all apps, `NotWriter`, `NotReady`) is the `REFUSED`, and answers `DONE` when the prefix is registered. When a query reaches the proxy it allocates a ticket, queues a `QUESTION` and awaits the `REPLY` until the asker's deadline less 20 ms: `Reply::Answer` is a `REPLY` with `A_VALUE` (possibly empty), `Reply::Refuse` one with `H_REASON` (the **app's** code) and `H_TEXT`, `Reply::Pass` one with neither. The proxy **passes** (the asker counts the server silent; counted `question_dropped`) when no time is left, the query is over 2,048 octets, or the connection has 32 questions outstanding or the `SERVE` 8. **The proxy makes no statement the app did not choose:** the answer's octets are the app's, and the held `serve` path signs or seals them under the device key as it does for any handler, which is why the right needed is write. A `REPLY` is accepted once, for a ticket of this connection and this `SERVE`; a late, unknown, repeated or another serve's ticket is dropped and counted (`reply_dropped`) and closes nothing, since a slow handler's late reply is legitimate. Dropping the serving, `UNSERVE`, a withdrawn grant and the loss of the link free the prefix at once; a handler already running is not told, and its late `REPLY` has no ticket. An answer is at most 65,536 octets and never a blob; the held `serve` applies its own limit to it (query.md §3.1).

A `SERVE` is also rated (`serve_rate`, §16.8.4): every serve, and its end, announces the space's prefixes to the space's peers. The node also **coalesces that announce per space** to one a second (`ANNOUNCE_GAP`): the first change announces at once, and later changes within the second wait for one announce that reads the table when it is sent, so a loop of `SERVE` and `UNSERVE` costs the peers one announce a second and not one for each turn (query.md §11).

**What the holder cannot encode is still answered.** A `SPACE_STATE` whose `writers` or `readers` list is over 1,024 names is told as the first 1,024 of each (an app that needs the rest reads the space); if the state cannot be encoded even so, `OPEN`, `CREATE` and `JOIN` answer `REFUSED` `BadRequest` ("the state of this space cannot be told over the link, even cut down: the holder cannot open it for an attached app") and **never `SPACE_IS` without a state before it**. A `SPACES_ARE` is split by count (1,000 names to a record) as well as by size, and a `GRANT_CHANGED` for a grant of more than 1,024 spaces names the first 1,024 (the holder still judges by the whole grant). A bulk answer the codec cannot carry (`KEPT_IS`, `SPACES_ARE`: a name over its bound, a record over `RECORD_MAX`) is answered with `REFUSED` `BadRequest` ("the holder cannot send this answer: something in it is too big or too long for the link (…); ask for less, or use shorter names") and never dropped; an urgent answer that cannot be encoded is answered `HeapError::Local` ("the holder could not encode its answer: see its log").

#### 16.8.3 What the holder does for the app, in order

Records of one connection are **started** in ring order (each handler is polled once, in order, before the next record is read) and then run concurrently, so answers may complete out of order, **except** where this says so: `SPACE_STATE` is queued before the answer of `OPEN`, `CREATE`, `JOIN` and `CHANGE` (and of `INVITE` when it changed), by the same task, in the same queue; the `ITEM`s of one `WATCH` are in the held `get`'s order and `NOTICE 1` is after the last item of the listing; the end of a stream follows what it queued. Two concurrent calls of one app promise what two concurrent calls of a held `Heap` do (§10.3 says nothing of their order): **a caller that needs an order awaits the first answer before it sends the second**, and the holder has then applied the first.

Which queue: the **urgent** queue (1 MiB, sent first, never waited for) holds the answers that are small (`DONE`, `SPACE_IS`, `CODE_IS`, `VERIFIED`, `REFUSED`), `SPACE_STATE`, `GRANT_CHANGED` and the ending of a stream by a withdrawn grant; the **bulk** queue (8 MiB) holds `ITEM`, `QUESTION`, `NOTICE` and the two answers that can be large, `KEPT_IS` and `SPACES_ARE`. **A record enters the bulk queue as a reservation:** it waits until the queue is empty or holds at most the bound less its own weight and takes its place in the same step, so no number of waiters can pass the bound together (a record heavier than the bound goes in when the queue is empty); the check that the app still has the right on the space (a withdrawn grant drops the record) and that the connection is not closing is made in that step, under the queue's lock. It is one of at most 64 requests in flight and never awaits `send`. **Values going to the app are reserved before they are read:** `KEPT` and `KEPT_ALL` estimate their cost from what is stored (the size of a value in pieces, the length of an inline one, 4 KiB of fields for each head) and reserve it, and reserve any growth between the estimate and the read; a `WATCH` item reserves its value's octets once it has been pulled. Both take the **same per-connection and per-holder octet budgets as a `PUT`'s blob** (`blob_octets_per_connection`, `blob_octets_per_holder`), and the reservation is held by the record until the writer has sent it. A `KEPT` that does not fit is refused `Busy` (`H_RETRY` 100 ms); a `WATCH` item waits up to `app_stall` for budget.

**R9's records at the holder** all take the urgent queue: `CHAN_OPENED`, `CHAN_STATE_ASK`, `CKPT_SIGNED`, `CKPT_REFUSED`, `RECEIVER_ADDED`, `REKEY`, `CHAN_END`, `READ_OPENED`, `READ_REKEY` and `READ_END`. Each is small (a table is at most 4 KiB), a new slot is told at once, and the app's writer waits for a signature, so a signature is not queued behind bulk (`a_ckpt_sign_is_not_delayed_behind_a_bulk_watch`: behind a saturated bulk `WATCH` the answer falls among the first 15 records of the stream, under 250 ms).

#### 16.8.4 The bounds of one connection

The values are `DispatcherLimits::default()` (the design's first values, to be tuned by the owner after measurement; a program that embeds the dispatcher passes its own). Each over-limit answer says which limit it is and what to do.

| What (field) | Default | Over it |
|---|---|---|
| requests awaiting an answer (`requests_in_flight`), the extra block's records whose `ReplyTo` lives counted (§16.8.8) | 64 | `REFUSED` `Busy` (133, `RetryLater`), `H_RETRY` `request_retry` 10 ms; an extra record goes to `ExtraRecords::busy` with that delay |
| released replies of the extra block alive (`notices_per_connection`, `Notices`, §16.8.8) | 64 | `ReplyTo::release` answers `Err(reply)`: the handler refuses the record in the block's own words |
| spaces held open (`open_interests`) | 256 | `TooMany` (132, `FixRequest`): `RELEASE` one first |
| `WATCH` streams (`watches_per_connection`, `watches_per_holder`) | 256 a connection, 1,024 in the holder | `TooMany` (`RetryLater`); for the holder's bound `H_RETRY` 1 s |
| `WATCH` streams that carry an `ask` (`asks_in_flight`) | 8 a connection | `TooMany` (`RetryLater`) |
| paths pinned by open listings (`watch_listing_per_holder`) | 1,000,000 in the holder, charged at open | `TooMany`, `H_RETRY` 1 s |
| items read and not yet reserved (`pull_permits_per_connection`, `pull_permits_per_holder`) | 1 a connection, 8 in the holder | the stream waits for a permit |
| serving prefixes (`serves_per_connection`) | 16 (of the space's 64, shared by all apps) | `ServeError::TooMany { max: 16 }` |
| `SERVE` rate (`serve_rate`) | 20 a second, burst 32, a connection | `Busy`, `H_RETRY` the bucket's wait |
| `FORGET` rate (`forget_rate`) | 4 a second, burst 8, a connection (each reads up to `FORGET_VISIT_MAX`, 256, entries) | `Busy`, `H_RETRY` the bucket's wait |
| `CREATE` and `JOIN` rate (`create_rate`, `create_rate_holder`) | 10 a second, burst 4, a connection; 20 a second, burst 8, all connections | `Busy`, `H_RETRY` the bucket's wait |
| `QUESTION`s outstanding (`questions_per_connection`, `questions_per_serve`) | 32 a connection, 8 a `SERVE` | the proxy passes, counted |
| `PUT` rate in count (`put_rate`, `put_rate_holder`, `put_reserve`) | 2,000 a second, burst 256, a connection; 4,000 a second, burst 512, all connections, of which each connection keeps a **reserve** of 50 a second, burst 8 (a `PUT` the shared bucket refuses still goes through while the connection is within it, so connections that use the bucket up cannot starve another) | `Busy`, `H_RETRY` the bucket's wait |
| `PUT` rate in value octets (`put_bytes`, `put_bytes_holder`) | 32 MiB a second, burst 32 MiB, a connection; 64 MiB a second, burst 64 MiB, all connections (a value over the burst is charged the burst) | `Busy`, `H_RETRY` the bucket's wait |
| record rate (`record_rate`) | 20,000 a second, burst 2,000 | `Busy` with the wait (when the `H_REQ` can be read); a record of the extra block goes to `ExtraRecords::busy` with the wait instead (§16.8.8); at `flood_factor` 10 times the rate for `flood_for` 5 s the link is closed with `Protocol` |
| value octets in flight (`blob_octets_per_connection`, `blob_octets_per_holder`) | 128 MiB, 512 MiB: a `PUT`'s blob until `put` returns, and every value the holder reads for the app (`KEPT`, `WATCH` items) until the writer has sent it | `Busy`, `H_RETRY` 100 ms (`PUT`, `KEPT`); a `WATCH` item waits up to `app_stall` |
| urgent queue (`urgent_queue`) | 1 MiB | the link is closed with `Protocol`: an app that sends requests and reads no answer is hostile |
| bulk queue (`bulk_queue`) | 8 MiB | a record enters as a reservation (§16.8.3); no record is dropped |
| a send that makes no progress (`app_stall`) | 10 s | the link is closed with `Silent` |
| malformed records in a row (`malformed_in_a_row`) | 8; a record only the holder sends counts in the same run, only a handled record of ndn-heap's block resets it, and an extra block's record neither counts nor resets it (§16.8.8) | the link is closed with `Protocol` |
| replies for a `SERVE` the connection never made (`unknown_replies` in `unknown_replies_window`) | 64 in 10 s | the link is closed with `Protocol` |
| a request id in use by a request, watch or serve still open | — | the link is closed with `Protocol` |
| `SPACE_STATE` pushes of one space (`state_push_window`) | one per 20 ms | coalesced (§16.9) |
| (space, right) pairs `asked` of (`asks_per_connection`) | 256 a connection | no further `asked`; the refusal is still sent |
| teardown's wait for `PUT`s it had read (`drain`) | 2 s | `run` returns; the `PUT` goes on |

A record the codec refuses is answered with `REFUSED` 135 when its `H_REQ` can be read from the octets (the codec's errors carry none), and counts toward the eight in a row either way; a blob that is not sealed, the wrong size or unpaired closes the link at once (§16.7). R9's bounds are not in this table: they are `DispatcherLimits::delegate: Option<DelegateLimits>` (default `None`), the table of §16.5.4.

#### 16.8.5 A slow or stopped app

**The holder never waits for an app except in that app's own writer task.** A request task puts its answer in the urgent queue, which never waits (over its bound the link is closed) or, for a large one, enters the bulk queue as a reservation (§16.8.3); a stream task polls its held `Items` only while it holds a pull permit, and sends an item only after its octets are reserved and while the bulk queue has room for it, so a `WATCH` the app does not read costs a bounded `Items`, at most a reservation of octet budget, and no growth, and resumes where the app resumes. The kept side is never told it lagged (the held rule); `NOTICE 3` is for the answer queue of a query. An app whose single `send` makes no progress for `app_stall` (10 s: a stopped process, a debugger, a hung runtime) has its link closed with `Silent`: the holder frees it, and the teardown below runs. What an app that never reads can hold: its own ring and the 1 MiB and 8 MiB of its queues, and up to its connection's octet budget (128 MiB) of values reserved for it. A hung holder is the app's one-second rule (§16.10).

#### 16.8.6 A changed grant

`AttachAuth::changes()` is awaited as well as the grant read for every record, so an idle app's streams end at once. **The grant is read inside the connection's grant step, and a read of an older generation is ignored:** it can neither replace the newer grant nor be used to judge, so a request task that reads the grant late cannot bring a withdrawn right back. When the generation moved the dispatcher, for each space whose right fell below what a stream or serving needed: ends each `WATCH` of it (queued items not yet sent are dropped, not "delivered") with `NOTICE 5` ("the person withdrew `<app>`'s access to `<space>`: ask the person to allow this app in the space again") and `DONE`, in the urgent queue; ends each `SERVE` of it with `REFUSED` **144 `GrantWithdrawn`** (`AskOwner`: "the person withdrew `<app>`'s right to write `<space>`, so its serve ended …") and frees its prefix and tickets. Then it sends `GRANT_CHANGED`, so the app sees the endings first. It pushes `SPACE_STATE` again (forced) for a space whose right changed and that the app can still read; for a space the grant no longer names the push stops and the last body is forgotten, so a restored right pushes in full. **A bulk record (`KEPT_IS`, `SPACES_ARE`, a `QUESTION`) still waiting for room when the grant falls is checked again as it enters the queue and dropped if the grant no longer allows it.** A widened grant sends the notice and the state only: an app opens again what it wants.

#### 16.8.7 Teardown on the loss of the link

Each step is idempotent, and `run` returns the loss when they are done. In order: the connection is marked closing, so no new request starts and answers that finish are discarded and counted (`answers_discarded`); the output queues are closed and the connection's tasks (writer, pusher, request tasks) are ended; every `WATCH` task is ended, so its `Items` drop, with its kept feed and its query (the pending asks end as a dropped `get`'s do); every serving is dropped, so its prefix is free at once (a running handler is not told); the tickets are dropped; the interests are dropped (the state hub's `get` of a space ends with its last interest) and the blob budgets of `PUT`s that ended are given back. **A `PUT` the dispatcher had already read is not cancelled:** it runs on a detached task to completion, its answer is discarded, it keeps its blob octets counted until it returns, and `run` waits for such puts for at most `drain` (2 s).

**Delegated channels at teardown.** A connection's channels close with it (§16.5.4, Ending): each is forgotten, its slot freed, its `K` zeroed and its ring unbound, and **no `END` is sent** (the link is gone: nothing the holder queues can be read, and the channel's remote receivers learn as channel.md §13.12 item 90 says); the attached readers of those channels are told `READ_END { SenderGone }`; the connection's reads, their listener and their relay-ring references are released and tell nothing; and a `CHAN_OPEN` that was binding its ring when the link was lost gives the channel up (`Closing`).

Tested by: `holder_tests`: `every_record_type_has_a_row_in_the_judgment_table`, `a_read_grant_cannot_put_serve_or_change`, `a_space_the_grant_does_not_name_is_refused_exactly_like_one_that_does_not_exist`, `asked_is_called_once_per_app_space_and_right`, `no_record_of_an_unjudged_connection_reaches_a_heap_method`, `an_attached_put_is_applied_before_done_and_kept_sees_it`, `done_for_a_change_comes_after_the_space_state_that_shows_it`, `create_join_invite_and_spaces_go_through_the_holders_spaces_and_own`, `a_watch_lists_then_says_caught_up_then_alternates_as_a_held_get_does`, `a_watch_the_app_does_not_read_never_grows_the_holder_and_resumes`, `a_watch_the_held_get_refuses_starts_nothing_and_gives_its_slot_back`, `a_stopped_app_with_output_pending_is_closed_in_10_seconds`, `bye_ends_the_connection_as_a_normal_close`; `holder_limits_tests`: `the_limits_of_5_2_each_refuse_and_say_which`, `a_record_flood_is_refused_busy_and_at_ten_times_the_rate_for_five_seconds_closes_the_link`; `holder_serve_tests`: `serve_registers_a_proxy_and_a_slow_handler_is_silent_at_the_askers_deadline`, `questions_over_the_limit_are_passed_and_counted`, `a_hostile_reply_for_an_unknown_ticket_is_dropped_and_counted`, `two_connections_never_see_each_others_tickets_or_requests`; `holder_teardown_tests`: `a_grant_withdrawn_ends_the_watch_and_the_serve_with_the_reason_before_grant_changed`, `teardown_on_link_lost_frees_every_prefix_interest_and_blob_budget`, `a_put_already_read_runs_to_completion_after_the_link_is_lost`, `an_r9_request_is_decoded_judged_and_refused_as_not_enabled`, `an_r9_record_the_holder_sends_is_refused_as_malformed_when_an_app_sends_it`, `the_state_hub_pushes_once_per_window_and_ends_with_the_last_release`.

Tested by (the security fixes, `holder_security_tests`): `sixty_four_kept_of_a_64_mib_value_never_hold_more_than_the_budget`, `a_watch_of_large_values_never_holds_more_than_the_budget_and_one_item`, `many_stopped_watches_of_a_large_value_never_hold_more_than_the_gate_allows`, `watch_unwatch_loop_leaves_the_task_table_empty`, `create_over_the_cap_creates_nothing`, `create_flood_is_refused_busy`, `serve_unserve_churn_is_refused_busy_over_the_bucket`, `ten_thousand_serve_unserve_cycles_send_at_most_n_announces`, `a_read_app_cannot_take_more_than_its_share_of_ask_slots`, `a_space_with_1100_members_opens_attached`, `invite_parameters_are_clamped_before_the_spaces_trait_sees_them`, `a_stale_grant_read_cannot_replace_a_newer_one`, `eight_misdirected_records_close_the_link`, `a_local_error_with_a_key_path_never_reaches_the_app`, `a_put_flood_of_large_values_is_refused_busy_by_bytes`, `many_watches_of_a_large_space_stay_under_budget`, `a_connection_keeps_a_reserve_of_the_holder_put_bucket`; `holder/reply_tests`: `an_answer_the_codec_cannot_carry_is_refused_with_words_not_dropped`, `a_bulk_reply_is_dropped_when_the_grant_fell_before_it_was_queued`.

#### 16.8.8 Another block's records on the same link (R19)

A program may carry its own block on the link (a block of its own, registered in README.md; none is carried today) without a demultiplexer in `AttachLink::recv`: `Dispatcher::run(link, extra)` on the holder and `AttachedConfig::extra` on the attached node take an `ExtraBlock` (module `attach::extra`):

```rust
pub trait ExtraRecords: Send + Sync + 'static {
    fn handles(&self, ty: u64) -> bool;                                          // the block's types
    fn record(&self, record: Bytes, from: &Peer, reply: ReplyTo);                // on the reader task, in ring order: do not block
    fn busy(&self, record: Bytes, from: &Peer, retry: Duration, reply: ReplyTo); // over the record rate or requests_in_flight (holder): refuse in the block's words
}
impl ExtraBlock { pub fn new(handler: Arc<dyn ExtraRecords>) -> Result<ExtraBlock, HeapError> }
impl ReplyTo { pub fn urgent(&self, record: Bytes) -> Result<(), HeapError>; pub fn release(self) -> Result<Notices, ReplyTo> }
impl Notices { pub fn urgent(&self, record: Bytes) -> Result<(), HeapError> }    // a released ReplyTo: in no bound of requests in flight, one of notices_per_connection
pub const HEAP_BLOCK: RangeInclusive<u64> = 0x0700..=0x07FF;
```

- **ndn-heap's block is never another's.** `ExtraBlock::new` asks `handles` about every type of `HEAP_BLOCK` and refuses a handler that claims any (`BadRequest`, `FixRequest`, naming the type); a record of `HEAP_BLOCK` goes to the judge (holder) or the node's dispatch whatever `handles` says; a reply must be one whole TLV of a type the block claims and at most `RECORD_MAX` octets (`BadRequest` otherwise, nothing sent).
- **On the holder** a record the block claims is handed over after the connection's record rate and flood rule and before the codec: it is not judged, not counted malformed, and is counted (`extra_records`). **It neither ends nor extends a run of malformed records:** the run counts ndn-heap's own block alone, so an app that puts an empty extra record between malformed `0x07xx` records is still closed at eight. Why never, rather than reset when the handler accepts: the holder cannot tell an accepted extra record from one the handler drops without a verdict in the trait, and the handler counts its own block's unreadable records itself; a correct app sends no malformed heap record at all, so extra records between them change nothing for it. A blob with it closes the link (`Protocol`): the block carries none.
- **The handler is told the connection.** `record` and `busy` get the `Peer` of the link the record came on, so one handler built once and passed to every `run` tells one app from another; a per-app rule for the block's verbs is the handler's, by that `Peer`.
- **One bound for both blocks (holder).** A handed record is **in flight until its `ReplyTo` drops** and counts against the connection's `requests_in_flight` (§16.8.4) with ndn-heap's own requests: a held record makes a heap request `Busy` and the reverse. At the bound the record is not handed: `busy(record, from, request_retry, reply)` gets it, and the handler refuses it in the block's own words (only the block knows its refusal) with that delay; `busy`'s `reply` counts against nothing, and `refused_busy` counts it. **Over the record rate** the same holds with the rate's wait as `retry`: the holder never writes its own `REFUSED` for a record of the block (whatever `H_REQ` its octets seem to carry), which the peer's handler would never see. A blob with a record of the block closes the link before the rate is looked at. The holder bounds both what a handler holds for a connection (records in flight here, notices below), so a handler keeps no bound of its own and spawns work only for what `record` hands it. The attached node counts nothing and never calls `busy`.
- **A follower's notices (holder).** `ReplyTo::release(self) -> Result<Notices, ReplyTo>` gives up the record's place in flight at once and keeps a handle whose `urgent` sends to the same connection with the same checks, urgent queue, bound and `app_stall` rule; the teardown ends it as it ends a `ReplyTo` (`NotReady`). A watch of the block that follows for as long as the connection lives holds no place in `requests_in_flight`, but a place among the connection's `notices_per_connection` (default 64) until its `Notices` drops: over it `release` answers `Err(reply)`, the record still in flight, and the handler refuses the record through that reply in the block's own words, as from `busy`. So an app that sends watch asks at the record rate holds at most that many followers; the urgent queue's bound and the stall rule bound what they send.
- **Its replies are the connection's.** `ReplyTo::urgent` goes straight into the link when nothing is queued (the direct write, §16.2), else into the connection's urgent queue, ahead of every `ITEM` and `QUESTION` in the bulk queue, with the queue's bound (over it the link is closed) and the `app_stall` rule. The teardown (§16.8.7) drops what is queued and not sent; a `ReplyTo` keeps no connection alive, and once the connection is closing or gone, its output queues closed included (a teardown between the closing check and the push), it answers `NotReady` (`RetryLater`) and never reports a dropped reply as sent; it counts `answers_discarded` while closing.
- **On the attached node** a record of the holder the block claims goes to the handler from the reader task, and its replies take that link's urgent queue (never a later link's after a rebind: `NotReady` once the link is over). Without a block such a record is the holder's fault, as any record the codec refuses.

Tested by (`extra_tests`): `a_record_of_another_block_reaches_its_handler_and_not_the_judge` (with the `Peer`), `an_extra_reply_passes_the_items_already_in_the_bulk_queue`, `a_handler_that_claims_a_type_of_ndn_heap_is_refused`, `a_reply_of_a_type_of_ndn_heap_is_refused_and_never_sent`, `the_teardown_drops_the_extra_replies_not_yet_sent`, `extra_records_count_against_the_requests_in_flight`, `an_extra_record_over_the_record_rate_goes_to_busy_and_is_never_refused_by_the_heap`, `a_blob_with_an_extra_record_closes_the_link_even_over_the_record_rate`, `extra_records_never_end_a_run_of_malformed_records`, `a_released_reply_frees_its_place_in_flight_and_still_sends_notices_until_the_teardown`, `a_release_over_the_notices_of_a_connection_is_refused_and_a_dropped_notices_frees_a_place`, `a_record_of_another_block_from_the_holder_reaches_the_attached_nodes_handler`.

### 16.9 The state mirror

Several reads of a `Heap` are synchronous and cannot cross a link. An attached `Heap` answers them from a **mirror**: the last `SPACE_STATE` the holder pushed for the space (body: §16.5.2).

| `SPACE_STATE` says | The attached `Heap` answers |
|---|---|
| `owner`, `writers`, `readers` or `anyone` | `members()` |
| `known`, `ready`, `holds_key` | `members_known()`, `ready()`, `holds_epoch_key()` |
| `epoch` | `epoch()` |
| `owner_device_ok` or `owner_device_why` | `owner_device()`: `Ok`, or `NotOwner { space }` |
| `unclean`, `rolled_back`, `rollbacks` | `started_unclean()`, `rolled_back()`, `rollbacks()` |
| `writer` | whether this device is a writer of the space by the entries held; an attached `serve` refuses locally with it (§16.10) |
| `right` | the app's right on the space (1 read, 2 write, 3 own): what `put`, `change`, `invite` and `serve` are refused for in the app, with the holder's own words (§16.10) |

**When it is pushed.** The holder pushes: after `OPEN`, `CREATE` and `JOIN`, forced, before `SPACE_IS`; before the `DONE` of a `CHANGE` (forced) and before the `CODE_IS` of an `INVITE` (when it changed); when the holder's **state hub** says the state may have changed; and after `GRANT_CHANGED` for a space whose right changed and that the app can still read (forced). The hub holds **one** held `get` per open space (`state: StateNotices::ALL`, `kept: false`, `live: Off`), shared by every connection that holds the space, and carries no state itself: its notices only say "read again", and the connection reads the same snapshot reads the held `Heap` answers and pushes at most one `SPACE_STATE` per space per `state_push_window` (20 ms), at the leading edge and once more at the end of the window; **a push that says what the last push said is not sent** unless forced. The hub's `get` ends with the last interest (`RELEASE`, or the loss of the link).

**Read your write.** The holder queues the push that shows a change before the answer that reports it, in one queue by one task, so `change(..).await` then `members()` shows the change. A `put` is applied at the holder before its `DONE`, so `kept` after `put(..).await` reads it.

**`applied(id)`** is the one synchronous read a mirror cannot fully answer. It answers **true for an id the holder told this handle's space was applied**: the `A_ENTRY` of the `DONE` of its own `put` or `change`, an item its `get` gave and the ids that item supersedes, a head `kept` or `kept_all` read; at most the latest **8,192** per space (`APPLIED_MAX`), the oldest dropped. It answers **false otherwise**, including for an entry that is applied and that this handle never heard of, and for one older than the latest 8,192; and after a reattach it answers false for what only the old holder had told it (§16.11). It is **this handle's knowledge, not the holder's**; the one caller outside the holder in the tree is ndn-invite, which runs at the holder, held.

**State notices of `get`.** `StateNotices::MEMBERS` on an attached `get` tells `Members`, `Epoch`, `Ready` and `EpochKey` from the mirror at the start and at each change, coalesced as held. **There are no alerts on an attached `Heap`:** `SPACE_STATE` has no field for them, `StateNotices::ALERTS` is dropped from an attached `get`, and a `get` that asks for nothing else asks for nothing (`BadRequest`, §16.10). The alerts of §10.6 are the holder's, and the person's panel is where they are shown (ndn-agent's, not built here).

**After `RELEASE` or a withdrawal.** When the app lets a space go, or the grant no longer gives read, the holder pushes nothing and the mirror keeps the last state. A withdrawal sends no push, so the `right` the mirror shows can be stale: a write it still shows allowed is sent, and the holder refuses it with the uniform words of §16.8.1. A restored right pushes the state in full.

A handle is made only after the holder pushed a state of the space: the holder never answers `OPEN`, `CREATE` or `JOIN` with `SPACE_IS` without one (§16.8.2), and an answer that comes with none closes the link ("the holder opened `<space>` and pushed no state of it before it answered"); before the first push the mirror says nothing is known and nothing is allowed. **The lists of a `SPACE_STATE` are cut to 1,024 names** (`writers`, `readers`), so `members()` of an attached `Heap` of a space with more lists the first 1,024 of each; the whole list is the holder's.

Tested by: `node_tests`: `put_then_kept_then_members_after_change_is_read_your_write`, `members_ready_epoch_and_the_rest_answer_from_the_mirror_and_follow_the_holder`, `applied_is_true_for_a_put_returned_and_false_for_an_unknown_id`, `applied_keeps_the_latest_ids_and_forgets_the_oldest`, `an_attached_state_get_tells_the_mirrors_changes_and_never_alerts`, `dropping_the_last_handle_sends_release_and_the_state_push_stops`; `holder_tests::done_for_a_change_comes_after_the_space_state_that_shows_it`; `holder_teardown_tests::the_state_hub_pushes_once_per_window_and_ends_with_the_last_release`.

### 16.10 The attached `Heap`

```rust
impl AttachedNode {
    pub fn new(link: Arc<dyn AttachLink>, config: AttachedConfig) -> AttachedNode;   // the link is welcomed already; inside a Tokio runtime
    pub async fn open(&self, space: &Name) -> Result<Heap, HeapError>;
    pub async fn create(&self, share: u8) -> Result<Heap, HeapError>;                 // 1 private, 2 shared, 3 public
    pub async fn join(&self, code: &str) -> Result<Heap, HeapError>;
    pub async fn invite(&self, space: &Heap, offer: OfferRequest) -> Result<String, HeapError>;
    pub async fn spaces(&self) -> Result<Vec<Name>, HeapError>;
    pub fn space(&self, space: &Name) -> Option<Heap>;
    pub async fn lost(&self) -> LinkLost;
    pub async fn rebind(&self, link: Arc<dyn AttachLink>) -> Result<(), HeapError>;  // §16.11
    pub async fn promote(&self, node: &Node) -> Result<(), HeapError>;               // §16.12
}
#[non_exhaustive] pub struct AttachedConfig { pub app: String, pub watch_queue: usize, pub watch_queue_bytes: usize }   // AttachedConfig::new(app): 4,096 and 8 MiB
```

`AttachedNode` is the attached counterpart of `Node` for exactly the calls an app makes. **Not offered:** `Node::follow`, `flush`, `close`, `start`, the trust calls (`revocation_cut`, `suspect`, …) and `removed_by` (which is `HeldHeap`'s): they are the holder's. **What crosses for each call**, and what the app does locally first:

| Call | Crosses | Locally, before anything is sent |
|---|---|---|
| `open(space)` | `OPEN`, answered `SPACE_IS` after the state | idempotent: a space this node holds a handle on gives that cell again; a space the grant does not name is the uniform `NotAllowed` |
| `create(share)`, `join(code)` | `CREATE`, `JOIN`, answered `SPACE_IS` | none; the app owns the space it made or joined |
| `invite(space, offer)` | `INVITE`, answered `CODE_IS` | needs own (mirror); a `Heap` not attached through this node is `BadRequest` |
| `spaces()`, `space(name)` | `SPACES` (the grant's spaces open at the holder) / none | `space` answers for the handles this process holds |
| `put`, `put_merged` | `PUT` (a blob over 112 KiB), answered `DONE` with `A_ENTRY` (`open` for a merge); an empty value is the removal | needs write (mirror); `BadName` for a path the codec refuses; **`TooLarge` for a value over 64 MiB before any octet is copied**; `BadRequest` for a merge naming over 8 distinct ids (the ids are sent distinct and sorted) |
| `put_many` | `PUT_MANY`, answered `DONE` with `A_ENTRY` | needs write (mirror); `BadName` for a path the codec refuses; `BadRequest` for fewer than 2 or more than 32 puts, two at one path, or a merge naming over 8 distinct ids; `TooLarge` for a value over 6,144 octets; all before anything is sent. The rest (the entry's size, refs in all, a sealed space's limit) is the holder's `put_many`'s |
| `kept`, `kept_all` | `KEPT`, answered `KEPT_IS`: **a round trip, not a local read** | a path the codec refuses has no value (`None`, an empty list), as held |
| `kept_entry`, `earlier` | `KEPT_ENTRY` answered `KEPT_IS` (one item), `EARLIER` answered `DONE{open}`: round trips | needs read (mirror); `BadName` for a path the codec refuses, before anything is sent; the rest is the holder's call's |
| `forget` | `FORGET`, answered `FORGOTTEN`: a round trip | needs write (mirror); `BadRequest` for no ids or over 64, `BadName` for a prefix the codec refuses, before anything is sent; the rest is the holder's call's |
| `change(c)` | `CHANGE`, answered `DONE` with `A_ENTRY` | needs own (mirror) |
| `verify_answer_proof(proof)` | `VERIFY`, answered `VERIFIED` | a proof over 32 KiB is `ProofError::Malformed` |
| `members`, `members_known`, `ready`, `holds_epoch_key`, `epoch`, `owner_device`, `started_unclean`, `rolled_back`, `rollbacks` | nothing | the mirror (§16.9) |
| `applied(id)` | nothing | the told set (§16.9) |
| `get(what, opts)` | `WATCH` (and a second one for an `ask`) | below |
| `serve(prefix, handler)` | `SERVE`, answered `DONE`; `QUESTION` / `REPLY` | below |
| `emit(..)` | `CHAN_OPEN` for the first emission of a (space, mode), then `CKPT_SIGN` for each checkpoint; **frames go to the app's own ring, never over the link** | §16.5.6: the app seals under the holder's `K`; a refusal maps to an `EmitError`; between holders `NotReady` |

**What a grant does locally.** A call the mirror's `right` shows is refused is refused **in the app with the holder's own words** (`HeapError::NotAllowed`, and `ServeError::NotWriter` for `serve`: "this app may only read `<space>`: …", "this app does not own `<space>`: …") and **sends nothing**. A space a rebind found the new holder's grant no longer names refuses every call the same way (§16.11).

**Deadlines.** An ordinary call the holder does not answer in **one second** closes the link with `Silent` and answers `HeapError::Local` (`FixLocal`) with the words "the holder (`<name>`, pid `<n>`) did not answer for 1 s: close it, or restart the agent". **The name and the pid are the holder's own claims**, as the link's `Peer` reports them (`Peer::claimed`, `Peer::pid`): identification is the program's that makes the link (`SO_PEERCRED`), not ndn-heap's, so the words are a hint for the person who must decide which process to close, never proof of which one hangs, and they carry nothing else (no key, path or space). **The name is sanitised before it is put in the sentence**, because a hostile holder can claim any name and the words reach a person's terminal or panel: every escape sequence (CSI, the string commands up to `BEL` or `ST`, two-character escapes, and their 8-bit forms), every other control character, and the invisible format characters (bidirectional overrides, zero-width marks, tag characters) are removed; every run of white space becomes one space; parentheses and commas, which set the name apart from the pid, become brackets and semicolons, so a name cannot close the parenthesis and write a pid of its own; at most 512 characters of the claim are looked at and the label is cut to 64 characters with an ellipsis; nothing left is `unnamed`. **The same words answer** a call that was in flight when the rule closed the link (whichever call fired it) and every call made after it until a `rebind` or a `promote`, `get`, `serve` and `put` included: the holder keeps the node, so "retry" would be false advice. A link that is lost for any other reason answers the unknown-outcome and "being reattached" words of `NotReady` as before. **Only a `put` with `durable: Some(false)` is held to that rule among the writes**: `None` is resolved at the holder (it alone sees whether a peer is known, and a space with none flushes) and `Some(true)` flushes, and a slow disk is the disk's and never a reason to close the link. Exempt too, because their answers wait on something that is not the holder's liveness: `create` and `join`, and the streams and registrations that are not calls (a `WATCH`, the query of a `get`, a `serve`'s first answer). A holder that hangs while it holds one of those is not noticed by that call; any ordinary call the app makes meets the rule.

**What a hostile peer's words may do to a person (SecFix F10).** The sentence above keeps its shape, which the owner asked for (TO-NDN-WORKSPACE-3: "the holder (notes, pid 4711) did not answer for 1 s: close it, or restart the agent"); that the name and the pid are **what the holder says of itself** is said here and in the rustdoc of `hung_text` (the sentence is a hint, never proof), not in the sentence. The cleaner is **one function in one place** (`text::plain`, `ndn-heap/src/text.rs`): `peer_label` is it cut to 64 characters with the brackets of the sentence; **every `H_TEXT` a holder sends** (`CKPT_REFUSED`, `CHAN_END`, `READ_END`, `REFUSED`) is cleaned where it is decoded (`text::words`: the same removals, one line, at most 1,024 characters, an ellipsis at the cut), so the words that reach an app's logs and errors carry no escape, control or bidirectional character; and **the words of a ring's owner** (`RingRefused::Declined`, and the host's own `Unavailable`) are cleaned where they are displayed, so the `LiveEnd::NoPath` and `attach_failed_text` words are too (the owner of a ring is another program of the user's: `ndn-ring-host` hands its text over as it came). Tested by `peer_label_keeps_plain_names_and_strips_escapes_controls_and_the_rest_to_a_bound`, `the_words_of_a_holder_are_cleaned_where_they_are_decoded` and `a_ring_owners_declining_words_reach_a_person_clean`.

**Output.** One writer task sends what calls and drops queued, urgent before bulk; no call awaits `send`. The urgent queue holds the small control records (`OPEN`, `KEPT`, `CHANGE`, `INVITE`, `SPACES`, `CREATE`, `JOIN`, `WATCH`, `UNWATCH`, `RELEASE`, `SERVE`, `UNSERVE`, the `REPLY` of a question and R9's `CHAN_OPEN`, `CKPT_SIGN`, `CHAN_STATE`, `CHAN_CLOSE`, `READ_OPEN`, `READ_CLOSE` and `EVIDENCE`) and is never waited for, so that a handle dropped can send its `RELEASE` from `Drop`; the bulk queue holds `PUT` and `VERIFY`, and a push waits for room up to 8 MiB (a record with its blob counts whole, and one record is always taken when the queue is empty, so a value of 64 MiB is not refused by the bound). One reader task dispatches the holder's records to the call, stream, serving, mirror or channel that waits for them. **A record for a request id the table does not hold is dropped and counted** and closes nothing; **a record that is not the answer its request waits for, or one only an app sends (R9's `CHAN_OPEN`, `CHAN_STATE`, `CKPT_SIGN`, `CHAN_CLOSE`, `READ_OPEN`, `READ_CLOSE` and `EVIDENCE` among them), is a protocol fault**: the link is closed with `Protocol`. `GRANT_CHANGED` is ignored (the state that follows says what the grant changed); R9's records from the holder are the channel layer's: `CHAN_OPENED`, `CKPT_SIGNED` and `CKPT_REFUSED` answer their requests, `CHAN_STATE_ASK`, `RECEIVER_ADDED`, `REKEY` and `CHAN_END` are §16.5.6's, `READ_OPENED`, `READ_REKEY` and `READ_END` are §16.5.7's.

**`get`** is synchronous and registers its feeds before it returns, as a held `get` does; it answers `NotReady` ("the holder is being reattached (retry)") while the node is not live, and `BadRequest` for a `get` that asks for nothing (`kept: false` with no `ask`, no member state and no emissions). **The kept part** is a remote kept feed: the `Remote` source of the same `Items` code a held `get` runs, with the same memory of what it told (an entry told at a path is never told again, a removal is built from it, the heads told under `Heads::All` are a set per path), `caught_up` and `next_batch`; nothing is told before `NOTICE 1` has been read. **A slow reader loses nothing and is told no lag:** the queue between the reader task and the feed holds at most `AttachedConfig::watch_queue` changes and `watch_queue_bytes` octets of values (a value is in memory here, where the held feed queues references); when it cannot hold an item it drops it and what follows until the feed has read what was queued, then **reopens the `WATCH`** (an `UNWATCH` of the old request id and a `WATCH` under a new one), reads the listing again and gives what it had not given and a removal for each path it gave that has no value now (with `Heads::All`, `HeadsEnded` for the heads it told that are no longer heads). **An `ask`** runs at the holder on a `WATCH` of its own (`no_kept`), so a kept feed that reopens never asks the servers again; answers arrive as `Kind::Answered` and `QueryFailed` and `AnswersDone` as notices. **A refusal the holder makes of the stream** ends the kept part with `KeptEnded { why }` in the holder's words, and of the query fails the one server asked, the holder (`QueryFailed { server: <space>, why: NoSession { Holder { text, next } } }`, then `AnswersDone` with one asked and one failed). **`Live::Emitted`** (the default) registers a sink at the app's channel-only node and holds a listener at the holder (§16.5.7): the app's own emissions in process, before sealing, and the sessions the holder names; the last `Items` of a (space, mode set) sends `READ_CLOSE`. Dropping the `Items` ends its streams (`UNWATCH`); the last handle on a space in the process (the `Heap`s, their `Items` and `Serving`s) sends `RELEASE`.

**`serve`** refuses locally what the app can already see, with the held errors: `BadPrefix` (over 255 octets), `Overlap` with a prefix this app already serves in the space, `TooMany` (the space's 64), `NotWriter` (the mirror's right below write, or `writer` false), `NotReady` (the creation record is not held). It then registers the handler in its own table, sends `SERVE` and **awaits the holder's first answer**: `DONE` is "registered" and `serve` returns the `Serving`; a `REFUSED` is the holder's exact `ServeError` (`Overlap` with another app's prefix, `TooMany`, `NotWriter`) and the registration is removed. A `REFUSED` of a serve that was registered (the grant was withdrawn: 144) ends it, and `Serving::ended()` says why. Each `QUESTION` runs the handler on a task of its own within the asker's deadline and goes back as a `REPLY`; an answer over 65,536 octets is not sent (the asker counts the server silent), a deadline that passes sends nothing, and dropping the `Serving` sends `UNSERVE`.

**What the app accepts from the holder is bounded too.** The octets and the records a reply accumulates across `A_MORE` are capped at 8 MiB (an item is charged its value and 256 octets, a space its name) and 256 records; over it the link is closed with `Protocol`, as a fault of the holder, and not when the app's memory ends. A `QUESTION`'s `deadline_ms` is clamped to 10 s, and the handlers answer at most 8 questions at once for one serving and 32 for the node; a question over a cap is dropped and counted, and its asker counts the server silent. The `right` of the mirror only narrows the app's own refusals: the holder enforces the real one.

Tested by: `node_tests`: `a_hung_holder_fails_calls_in_one_second_and_names_the_holder_by_the_links_peer`, `calls_in_flight_at_the_silence_and_calls_after_it_all_name_the_holder`, `a_name_the_peer_claims_cannot_reach_the_person_as_anything_but_a_bounded_plain_label`, `peer_label_keeps_plain_names_and_strips_escapes_controls_and_the_rest_to_a_bound`, `a_value_over_112_kib_goes_as_a_blob_and_one_over_64_mib_is_refused_before_anything_is_sent`, `an_attached_get_over_a_read_only_grant_reads_and_a_put_is_refused_with_the_holders_words`, `an_answer_for_an_id_the_table_does_not_hold_is_dropped_and_calls_go_on`, `serve_awaits_the_holders_answer_and_returns_its_refusal`, `a_question_runs_the_attached_handler_and_its_reply_reaches_the_asker`, `get_ask_runs_at_the_holder_and_answers_arrive_as_answered_items`, `a_slow_consumer_overflows_reads_again_and_loses_no_kept_value`, `an_error_of_every_variant_reaches_the_attached_caller_as_the_same_variant`; `emit_tests`: `emit_refusals_map_to_emit_error_variants_with_the_tables_next_steps`, `emit_between_holders_is_not_ready_and_opens_no_channel`; `equivalence_tests` (each body runs on a held heap and on an attached one, over the loopback, and asserts the same results and the same errors: put, kept, remove, `kept_all` and `put_merged`, members and `change`, a value over the inline limit and a bad path, the kept listing and `caught_up`, a path and a prefix selector, the order of changes and a removal, a slow reader, another writer's changes and a `get` that asks for nothing, an emissions-only `get`, `serve`'s registration, overlap and prefix limit); `measure_tests::attached_calls_against_held_calls_over_the_loopback` (a measurement, with the figures of §10.3). R9's tests are those of §16.5.4 to §16.5.7.

Tested by (the app's bounds, `node_security_tests`): `a_holder_that_streams_kept_is_forever_is_cut_off_at_the_cap`, `a_holder_that_streams_tiny_replies_is_cut_off_at_the_record_count`, `a_question_flood_is_capped_at_8_per_serve_and_32_per_node_and_the_rest_is_counted`, `a_question_deadline_over_10_s_is_clamped_to_10_s`, `a_put_whose_flush_takes_seconds_does_not_close_the_link_but_a_non_durable_one_is_bounded`, `a_read_in_flight_at_link_loss_says_it_changed_nothing_and_a_write_says_it_may_have`.

### 16.11 Reattach

An attached node is in one of five states:

```text
         HOLDER_LEAVING              link lost
   Live ───────────────► Leaving ───────────► Lost ── rebind(link) ──► Staging ──► Live
     │                                          ▲  │     (a dead link or a refusal: back to Lost)
     └──────────── link lost ───────────────────┘  └── promote(node) ──► Promoted
```

1. **`HOLDER_LEAVING`** takes `Live` to `Leaving` at once, with no grace (`A_HOLDER`'s `pid` and `grace_ms` are carried and this crate uses neither). A call in flight goes on; no new call starts.
2. **A lost link** ends the calls in flight, closes the queues, resolves `lost()` and leaves the streams and servings in the request table: they are what a reached holder takes up.
3. **While `Leaving`, `Lost` or `Staging`, every call and every `get` answers `HeapError::NotReady` (`RetryLater`) at once** with "the holder is being reattached (retry)". **There is no hidden wait.**
4. **A call in flight at the loss answers `HeapError::NotReady`, next step `RetryLater`, and not `Local`** (whose `FixLocal` would say that something on the app's own side is broken, which is false here): "the holder went away before answering; the write may or may not have been applied: read it with `kept` before writing again". It is the answer of `put`, `put_merged`, `change`, `create`, `join` and `invite`; a `kept`, `kept_all`, `spaces` or `open` in flight, which changed nothing, says "the holder went away before answering; nothing was changed: read again once the holder is reached (retry)"; a `serve` in flight, `ServeError::NotReady` ("… serve again when the holder is reached"); a `verify_answer_proof`, `ProofError::NotJudged`.
5. **Nothing is sent again, and the holder keeps no record of what it did for a request: no idempotence record, no store key, no `attach/` key class (§4.3 has none).** A `put` whose answer was lost may or may not have been applied, the words say to read it with `kept` before writing again, and **a caller that writes again without reading can write two entries** (the first is not retracted, §10.3 `put` item 4). A `create` that was applied leaves an empty space, and a `join` whose offer was consumed is refused as used on a retry; each is said, not hidden.
6. **`rebind(link)`** reaches a new holder (`link` is welcomed already). Call it after `lost()` resolved, or when the holder said it is leaving (the leaving holder's link is let go first). It is **all or nothing**. It first **stages**: it opens each live space again on the new link, in name order (`OPEN`: the holder pushes the state, then answers `SPACE_IS`; the first push replaces the mirror), with the node's own calls only, while every handle's call still answers `NotReady`. Only when every space has answered does it **commit**, in one step with nothing awaited: each kept stream is reopened (`WATCH` again under a new request id; the new link has never heard of the old one), each serving is registered again (`SERVE` under its own request id), what `applied` was told by the old holder is forgotten, the node is `Live`, and `lost()` waits for the new link.
7. **`GetNotice::HolderChanged`** is told, before the first reopened item, by every kept feed that was reopened; it is made by the attached side and **never travels** (a decoder refuses `A_NOTICE` 6). The reopened listing is filtered by the `Items`' own memory: an entry it told is not told again, a path it told that has no value now gets a removal, and with `Heads::All` a head it told that the new listing does not tell is **retired with `HeadsEnded`** (the new holder's `supersedes` is relative to its own, empty, told set). That no older value follows a newer one is the order of §10.3 `get` item 1, kept by the new holder's register `[INFERENCE: no test asserts it across two holders with different stores]`.
8. **A `Serving` is registered again** under the same handler: a question that the old link brought and the handler was still answering is lost (its answer is for a holder that is gone) and its asker saw the server silent. **A query of a `get` with an `ask` is not asked again**: it ends with `QueryFailed { server: <space>, why: NoSession { Holder { … } } }` ("the holder went away while this query ran: its answers are over, and the query is not asked again when the holder is reached (ask again with a new `get`)", `RetryLater`) and `AnswersDone` with one asked and one failed.
9. **A space the new holder's grant no longer names** (its `OPEN` is refused `NotAllowed`) ends the kept feeds of that space with the holder's words, ends its servings (`ServeError::NotWriter`) and refuses its calls as `NotAllowed`; the other spaces go on. Any other refusal of an `OPEN`, and a new link lost before the commit, fail `rebind` with the error (`NotReady`: "the new holder went away while the node was being reattached, so nothing was changed: rebind to a link that holds"), **close the new link and leave the node as it was** (`Lost`, its streams, servings and mirrors untouched) so that the next link can be tried; a `rebind` whose future is dropped does the same. `rebind` on a live node, and on a promoted one, is `BadRequest`. `rebind` and `promote` are one at a time.

Tested by: `reattach_tests`: `holder_leaving_reattaches_at_once`, `calls_while_reattaching_answer_not_ready_and_succeed_after_rebind`, `rebind_to_a_dead_link_leaves_nothing_half_applied`, `rebind_refuses_while_the_holder_is_alive_and_says_what_to_do`, `rebind_after_holder_leaving_closes_the_old_link_and_takes_the_new`, `change_create_join_invite_and_put_are_not_resent_and_fail_with_the_unknown_outcome_text`, `a_read_in_flight_at_the_loss_is_not_resent_and_says_it_changed_nothing`, `an_ask_get_ends_with_the_holder_lost_reason`, `a_reopened_watch_repeats_no_entry_it_gave_and_removes_a_path_that_is_gone_and_says_holder_changed_first`, `a_reopened_heads_all_watch_retires_the_heads_the_new_listing_does_not_tell`, `serve_reregisters_and_an_inflight_query_is_silent`, `a_space_the_new_holders_grant_no_longer_names_ends_its_feeds_and_refuses_its_calls`, `a_rebind_that_fails_or_is_dropped_on_a_live_link_closes_it_and_the_next_rebind_works`; `node_tests`: `a_call_in_flight_at_link_loss_is_answered_with_the_unknown_outcome_text`, `a_reopened_feed_says_holder_changed_first_repeats_nothing_and_removes_what_is_gone`; `error_map_tests::holder_changed_and_every_local_notice_have_no_wire_form_and_the_rest_rebuild`.

### 16.12 Promotion in place

A process that attached while another held the node becomes the holder when that one goes away (an editor closes and the preview that was attached takes over): its `Heap`s, `Items` and `Serving`s are live and keep working. `AttachedNode::promote(node: &Node)` (the program calls it after it has started `node` and bound its socket):

1. **It is exclusive and happens once, and one caller wins.** Two calls at once: one is promoted and the other is `BadRequest` ("this node was promoted already: this process holds the node, and a promotion happens once"); so is a call on a promoted node.
2. **It is refused while the holder lives.** The node must be `Lost`. While its link is live, or the holder said it is leaving and the link is not lost yet, or a rebind is staging, `promote` answers `HeapError::NotReady` ("the holder is still there: … promote after `lost()` resolves, or rebind to the holder"): the process becomes a holder only after the link is lost.
3. **It is all or nothing.** Every live space is opened at `node` (`NodeHandle::open_held`); a space it cannot open fails the call with that refusal and nothing has changed (the node stays `Lost`, and a later `promote` or `rebind` may be tried). Then, in one step, the node becomes `Promoted`, **each cell's backend is swapped to the held space** (one atomic store per cell: a call begun on one backend finishes on it, every call after the store runs on the other, none sees a mixture), each serving is registered at `node` under the same handler, the readers of the kept and state feeds are woken, and the link and the node's tasks end. No call is blocked across a promotion: while the node is not live every call answers `NotReady` at once, and a call made after the swap is a held call.

**What the handles keep.** A `put` through an old `Heap` lands in `node`'s store. An `Items` gives what the old holder had told it, then `GetNotice::HolderChanged`, then what `node`'s register says it did not tell: no entry told twice, a removal for a path it told that has no value now, with `Heads::All` `HeadsEnded` for heads that are not heads, and never an older entry after a newer; a state feed is told by the space. A `Serving` is registered at `node` under the same handler, and when `node` already serves an overlapping prefix it ends with the exact `ServeError` (`Serving::ended`). Handles opened through the node after the promotion (`open`, `space`, `spaces`) are held-backed.

**A kept `get` that owes a count goes on too.** A `get` whose queue dropped withdrawals and has not told the count (`GetNotice::WithdrawalsMissed`, §10.3 `get` item 5) is promoted like any other: an empty queue is what lets the feed go on from the register, and the count it owes is handed to the new feed as one more notice, told after what the old stream still held and before `HolderChanged`. (A queue that is behind has no holder to read the heads from once the node is promoted; the register's read of the heads, with the memory of what was told, takes its place and does not say which entries were refused, which is what the count is for.) Tested by `promote_tests::a_kept_get_that_owes_a_count_of_dropped_withdrawals_is_promoted_and_tells_it`.

**Channels at a promotion.** The app's delegated channels ended at the loss (§16.5.6: the node is `Lost` before it can be promoted, and a lost holder ends every channel without an `END`), so the next `emit` after a promotion is sealed by the node's own slot 0 (`the_next_emit_after_promote_is_sealed_by_the_nodes_own_slot_0`), and the sinks of attached `get`s move to the node's receiver at once, their marker (`HolderChanged`) first, told once per change of holder by the `Items` (§16.5.7, §16.12a).

**What does not carry over:** a call in flight at the loss (it answered `NotReady`), a query of a `get` with an `ask` (it ended with the holder-lost reason), and what `applied` was told by the old holder (the held space answers from its own log). `create`, `join` and `invite` are the holder's policy (`HolderSpaces`), which an attached node has not: after a promotion they answer `BadRequest` ("this process holds the node now (it was promoted), so `<call>` is the holder's: make, join and invite through the program that holds the node … and open the space here with `open`"). The attached node keeps a **weak** hold on `node`: after `node` stops, `open` answers `HeapError::Local` ("the node this process was promoted to hold has stopped: start the node again, or restart the app"). `lost()` keeps answering the loss that led here, and `rebind` on a promoted node is `BadRequest`.

Tested by: `promote_tests`: `promote_keeps_handles_items_and_servings_alive`, `promote_is_exclusive_and_exactly_once`, `promote_refuses_while_the_holder_is_alive`, `a_promotion_that_cannot_open_a_space_changes_nothing`, `the_install_step_refuses_a_second_promotion_on_its_own`, `a_serving_that_overlaps_a_prefix_the_node_holds_ends_with_the_exact_serve_error`, `promoted_items_remove_what_the_node_does_not_hold_and_give_what_it_holds`, `promoted_items_give_what_the_old_holder_had_told_first_then_holder_changed_then_the_register`, `the_node_after_a_promotion_opens_held_handles_and_leaves_policy_to_the_holder`. **The holder's death:** `kill_tests::no_acknowledged_put_is_lost_across_a_holder_kill` runs a real holder process over a Unix-socket link (a test-only link with no memfd), puts 2,200 entries one at a time, SIGKILLs the holder after a random number of them, starts a `Node` on the same store directory, promotes the attached node with it, and asserts that every `put` that was answered is there, read through the old `Heap`. That is **process durability** (§4.1): see §16.13 for what is not claimed.

### 16.12a Demotion in place (R10)

The mirror of §16.12: a process that **holds** the node (open `Heap`s, `get`s, `Serving`s) becomes an attached process of another holder **without its handles ending**, when the agent program starts while an app holds the person's node (SHAPES-AGENT §3.3). Two parts; the second is the `rebind` every reattach is.

**Part 1, `Node::demote(&self, AttachedConfig) -> Result<AttachedNode, HeapError>`**, under a guard that lets one demotion through (`BadRequest` "demoted already" / "under way" for a second or a racing call; every refusal leaves the node as it was):

1. Refused first: `NotReady` while a dispatcher run that has reached the node is still alive (the program must have sent `HOLDER_LEAVING` and let the runs end: ndn-heap cannot see the apps' connections otherwise), `BadRequest` while a prefix is served that cannot move (registered on a `HeldHeap` directly, or by a handle attached before this process was promoted), `Local` for a stopped node.
2. Every cell behind a handle (the node remembers them, weakly: `Node::open` and `space` return the same cell for the same space) is swapped in one store from the held space to an attached one whose state mirror shows the held space's state, so `members()` and the other reads keep answering; from then on every new call answers `NotReady` "the holder is being handed over (retry)" (`RetryLater`), `get`, `serve` and `emit` included, with no hidden wait. Calls in flight on the held space finish (the demotion waits for them, 2 s at most).
3. The live part (emission sink) of every `get` made through a handle **goes on**: its sink leaves the stopped node (`Receivers::take_carried`, so the node's stop does not close it) and goes at once, fenced, into the attached node's receiver (so a `promote` moves it on before its `Items` is polled and no emission of the new node is missed); its reader is woken then and at every rebind or promotion after it, and its marker comes before anything of the new source (`GetNotice::HolderChanged`, told once per change of holder by the `Items`); the attached node's listener (§16.5.7) asks the holder once `rebind` has reached one. A `get` made on `HeldHeap` itself (no handle, no cell to follow) is told `LiveEnded(NoPath)` with words saying it cannot follow.
4. The node is closed as `Node::close` closes it (publishers drained, a flush that covers every acknowledged `put`, each space's clean close, this device's channels, slot 0 and delegated, ended with `END`, tasks ended) and **its store is released**: a gate (`store_gate`) between the node and the store drops the node's hold while handles keep the stopped node in memory, because a directory store is a file lock the next process must take. The store the caller passed to `Node::start` is the caller's to drop.

The returned `AttachedNode` is `Lost` (it has no link), `lost()` resolves at once with `Closed`, and what it refuses says "handed over".

**Part 2, `AttachedNode::rebind(link)`**, all or nothing as §16.11, with every carried cell as input: each is `OPEN`ed on the new link in name order (the state replaces the mirror); one commit step under the table's lock registers each carried serving by `SERVE` under the same handler (a refusal ends it with the exact `ServeError`, `Serving::ended()`), opens each cell at the holder and makes the node `Live`. A failure leaves the process `Lost` with its cells, feeds, servings untouched; `rebind` can be tried again, or `promote(&Node)` over a node this process starts again (the cells carry both directions; a `promote` of the demoted node itself is `BadRequest`).

**Feeds** are re-sourced when each `Items` is polled (a cell epoch makes the check one atomic load): the kept feed gives what it had read, then reopens as a `WATCH` with the same memory (`Told`), `GetNotice::HolderChanged` first, no entry told twice, a removal for a path told that is gone, `HeadsEnded` for `Heads::All` heads that are no longer heads; what its queue held and had not read is not given from the old register (the new listing says the latest value of each path) and the withdrawals it held are told as `WithdrawalsMissed`. The state feed is told by the new holder's pushes. A `get` with `ask` that ran here ends with the holder-lost words (ask again).

**Residuals:** the window between the parts answers `NotReady`; a second process that takes the node and is promoted over in that window takes the handles (and `rebind` is then refused); acknowledged `put`s are process-durable, and durable because the close flushes, not power-loss durable beyond that flush; **channels:** while the node hands over, `emit` is `NotReady` ("handed over"), and after `rebind` it opens a delegated channel with the new holder (§16.5.6) while the live part of every `get` made through a handle goes on (part 1, item 3); the node's own channels end at part 1 with an `END` (slot 0 and a delegated channel's remote sealer: `demote_part_one_ends_the_nodes_delegated_channels_on_a_node_with_a_remote_sealer`), and the apps of its dispatcher are told `CHAN_END { Closing }` and `READ_END { Closing }` by `Dispatcher::holder_leaving()`, which the program calls before it lets their runs end; that a remote reader of the node's own channel is *told* the `END` is not observable over the test rig and is not asserted; servings registered directly on a held space, and servings of a promoted-then-demoted attached handle, are not carried (demotion is refused, naming them); a demoted-then-promoted process's later demotion of such handles is likewise refused; the connection check counts runs that reached the node (a connection that did nothing is not counted); the drain of calls in flight (2 s at most) is a nicety no test can hold deterministically: an acknowledged `put` is guaranteed by the close's flush and admission check, and a call the drain would have waited for is refused `NotReady`, never lost; the store gate adds one `arc-swap` read to each store call when feature `attach` is on, and `NodeHandle::store()` is the gate, not the passed store.

**Part 1 and a connection that was not counted (SecFix F8).** The connection check counts runs that reached the node, and the part 1 drain and flush take up to 2 s and more, so a connection that connected earlier and reached the node meanwhile used to be able to open a delegated channel, ask, emit or be signed for after the channels were ended. From the point of no return (the guard disarmed: nothing can fail after it) `Channels::stop_making` closes the table to new channels (`Cap::Closed`: a channel made before is in the table for `close_all` to end, one asked for after is refused), `NodeInner::is_demoting()` makes `Conn::reach` and `reach_open` answer `NotReady` ("this node is being handed over") and `CKPT_SIGN` refuse (`NotYours`, words say so): no channel survives the close and none is signed for after its end. **Cancellation:** the second half of part 1 (the drain, the live sinks, `close_clean`, the store's release) runs as a task of its own (`hand_over`), so dropping the `demote` future after the cells were swapped no longer leaves `demotion` at 1 and the attached node lost: the task finishes and keeps the `AttachedNode`, and the next `demote` returns it once (then "demoted already"). Tested by `a_delegated_open_after_part_one_began_is_refused_and_no_channel_survives`, `a_table_that_stopped_making_channels_refuses_each_and_keeps_the_rest_for_close_all` and `a_demote_future_dropped_in_the_drain_still_finishes_and_hands_back_the_attached_node`. **Residual:** `stop_making` also refuses an ask for a channel the node already has (a receiver's renewal) for the length of part 1, which ends it anyway.

**A refused demotion does not show the node as demoting (SecFix Info).** A served connection is refused (`NotReady`) before the claim is made (`demotion` 0 to 1) and again after it, once the claim stops a new connection from beginning; a refusal made before the claim never closes the node to its apps' requests, not even for a moment (`a_demote_refused_for_a_served_connection_never_shows_the_node_as_demoting`: a thread watches `is_demoting` through 20,000 refused demotions). Only a connection that begins between the two checks is refused after a brief claim, which is the guard's work.

**A demotion that fails partway: `HeapError::HalfHandedOver` (R23).** Every error of `demote` leaves the node as it was, **with one exception**: the task of `hand_over` carries a guard that, if it ends without finishing (a panic, a runtime shut down under it), sets `demotion` to 3, and the node is then **half handed over** (its cells are swapped, its channels may be open; nothing undoes that). Its own variant says so, `HeapError::HalfHandedOver { reason }` (`NextStep::FixLocal`: close the holding, that is drop the `Node` and its handles or end the process, and open the node again from its store), never `Local` (which stays a stopped node's) and never "under way" for ever. **The node can never be served again:** the guard **stops the node at once** (`NodeInner::shutdown`: its spaces, network, tasks; then the store is let go), so nothing of it is given out (`Node::space` and `NodeHandle::space` are `None`, the dispatcher lists no space); the failing `demote`, every later `demote`, `Node::open` and `Node::create` return `HalfHandedOver`, and so does **every call of a handle whose cell was swapped** (the attached node's table is marked: no "retry" for ever). An attached app that reaches the node through its dispatcher is told what it can do instead, `NotReady` (`RetryLater`): "this holder failed to hand the node over and must be restarted: reattach to the next holder, then ask again". On the attach wire `HalfHandedOver` is `H_REASON` 11 (§16.6) with its reason as `H_TEXT`. Tested by `a_handover_that_panics_leaves_the_demotion_failed_for_good_and_says_so` (the variant, not the words, on two `demote`s, an `open` and a `create`), `a_half_handed_over_node_serves_nothing_and_its_handles_say_so` and `an_app_reaching_a_half_handed_over_node_is_told_to_reattach`.

**No wakeup is lost across the handover, and `HolderChanged` is told once per change of holder (R22).** A reader parked in `next()` before `demote` is woken by the demotion and at **every** `rebind` and `promote` after it (the `Handover`'s leases are taken by the first commit; its spaces and carried sinks, held weakly, are woken at each, so a feed that polled while a later link was lost again, and parked once more, is not left asleep). A kept feed that polls in the window cannot reopen (the attached node is not live) and parks on its queue, which the demotion's close closed: the space keeps the queues its close closed (weakly) and `wake_feeds` wakes them with the open ones. A commit racing the poll is not missed either: the `Items` registers its waker and then looks at the cell again (`follow_promotion` runs after the sources are polled). A live-only `get` (`kept: false`) has no queue to park on: its sink goes at once, fenced, into the attached node's receiver and is woken with the feeds. **One `HolderChanged`:** each part keeps its own marker in its own order (the kept feed's before the first thing the new source gives; the sink's after every emission of the old source and before any of the new, a second fence with nothing offered since being no new marker, so demote and the promote or rebind that ends its window are one change), and the `Items` tells the marker of whichever part reaches it first and not the other's (`Rounds`). Tested by `a_reader_parked_across_demote_and_rebind_resumes_told_holder_changed_once`, `..._without_live_...`, `a_reader_parked_across_demote_and_promote_resumes_told_holder_changed_once`, `..._without_live_...`, `a_get_polled_only_after_the_rebind_is_told_holder_changed_once`, `a_live_only_reader_parked_across_demote_is_woken_and_told_holder_changed`, `a_live_only_reader_parked_across_demote_and_promote_resumes_told_holder_changed_once`, `a_feed_parked_after_a_lost_rebind_resumes_at_the_next_rebind` and `a_get_with_both_parts_keeps_the_emission_boundary_across_demote_and_promote` (an emission the old holder queued comes before the notice, the new holder's after it, and the two values of one path are not merged).
Tested by: `demote_tests`: `demote_keeps_handles_items_and_servings_alive`, `calls_during_the_handover_say_so_and_a_call_in_flight_finishes_and_survives`, `every_call_of_a_demoted_handle_says_it_is_being_handed_over_and_the_reads_that_need_no_call_answer`, `part_one_flushes_what_a_put_did_not_wait_for_and_a_second_node_opens_the_store`, `part_one_lets_go_of_the_store_while_the_handles_live`, `demote_is_exactly_once_and_racing_calls_are_refused`, `after_a_demotion_a_rebind_and_a_promote_race_and_exactly_one_wins`, `a_demoted_node_holds_nothing_and_is_not_promoted_over`, `demote_refuses_while_an_attached_apps_connection_is_live_and_changes_nothing`, `demote_refuses_a_serving_that_cannot_move_and_changes_nothing`, `a_failed_part_two_leaves_the_process_lost_and_a_later_rebind_succeeds`, `after_a_failed_part_two_the_process_can_be_promoted_over_a_new_node`, `a_kept_feed_with_every_head_diffs_what_it_told_against_the_new_holders_listing`, `a_get_with_live_emitted_over_a_demoted_process_keeps_reading`.

Also: `part_one_ends_the_nodes_own_channel` (the node's channels table is empty after part 1, as after a holder's close; that a remote reader is *told* the END is not observable over the test rig and is not asserted), `a_query_of_a_get_that_ran_here_ends_with_the_handed_over_words`, `a_carried_serving_the_new_holder_refuses_ends_with_the_exact_error` (also: the carried space is open at the holder, so its last handle sends `RELEASE`), `no_record_a_connection_can_send_demotes_the_node` (HOLDER_LEAVING and BYE from a connection leave the node undemoted; the dispatcher holds a `NodeHandle`, which has no `demote`).

### 16.13 What is not built, and the residuals

- **R9, delegated channels: built, both halves at the holder, both at the app and the real ring host (A5, the reading agent, A6a, A6b, A6c).** The records and fields of R9 decode and encode (§16.5.3), a dispatcher whose `DispatcherLimits::delegate` is `Some` serves `CHAN_OPEN`, `CKPT_SIGN`, `CHAN_STATE` and `CHAN_CLOSE` as §16.5.4 says and `READ_OPEN`, `READ_CLOSE` and `EVIDENCE` as §16.5.5 says, an attached `emit` runs in the app as §16.5.6 says and an attached `get` with `Live::Emitted` reads what the holder names as §16.5.7 says. A dispatcher with `delegate: None` refuses every R9 record `NotAttached` (128) as not enabled, and an attached `get` is then told `LiveEnded(NoPath)` with that refusal's words. **The host:** `ndn-ring-host`'s `RingHost` implements `offer_delegated`, `attach_ring` of an origin and of a relay ring, `attach_relay` (both secrets, §10.9), `offer_relay_ring` and `bar_route` over real rings, and `crates/faces/ndn-ring-host/tests/attach_rings.rs` runs the whole path (real dispatcher, two hosts, a real QUIC link, a stock remote receiver): the three modes verified at a remote and at a sibling, frames never crossing the holder's node, two slots, forged frames, the framing attack by an app that skips a sequence (default mode: `Mismatch` and the link barred at the remote; witness mode: `ListDiffers`, no signature, no evidence), a removed member at the rekey, a slow sibling demoted, a dying app, a dying holder and its replacement, and an attached reader of a remote sender through the relay ring. **What no test covers:** an `EVIDENCE` of an attached reader reaching `bar_route` end to end over real rings (the holder's side is `reader_flow_tests::a_forged_frame_in_a_relay_ring_is_evidence_and_the_holder_bars_the_route`, and `bar_route` has host tests of its own); the relay guard's drain of the `END` after `CHAN_CLOSE`; the early-reader credit of the welcome gate (the host's tests guard it and the end-to-end tests pass without it, a second slower); a frame written after a witnessed compare (channel.md §13.12 item 89); sizes over 1,044 octets of the §3.7 gates, which were measured once, in one process (channel.md §14.9). An attached reader still cannot ask a sender again (a `Window` gap, a frame far ahead of the window): the gap is told and the frame dropped, counted `asks_unmade`. **Residuals of the reading half:** the holder's node still receives the frames of a session it holds for readers (its `Keep` makes it a sink of the route) and drops them at the head of `chan_deliver` (`Dropped::ReadsOnly`); a listener whose session cannot be given a relay ring or a sender key is told nothing (counted `reads_unserved`, logged); a `READ_OPEN` that succeeds is not answered; a ring that ends leaves its session in place until the holder says `READ_END` or gives a replacement; after a promotion or a demotion the listener opens, and the sink's `chan_listen` guard is taken, as the `Items` is next polled; the 64 rings of `SESSIONS_MAX` are a bound of the node, not of a space. **The residuals of R9 as a whole** (what a checkpoint of a delegated channel stands for, the completeness claim, the barred link, no `END` when an app or a holder goes, slot numbers across holders, the secrets in the clear of the record, the ring's name, the attached reader's asks, witness blindness, a host that is not Linux) are channel.md §13.12 items 87 to 96; each half's own are in §16.5.4 to §16.5.7. The `H_REASON` values 129 to 131, 134, 136 to 141 and 160 to 164, and 132 and 133, are sent by the holder's R9 module (§16.5.4, §16.5.5).
- **A program's own block** (none today: ndn-agent's `0x0800`–`0x083F` is reserved and unused) is that program's own specification. This crate defines and decodes none of its numbers; it would carry them through an `ExtraBlock` (§16.8.8).
- **The program that owns the link is not in this crate:** the sockets, the rings, the memfds and their kernel properties (§16.7 check 4), `HELLO` and `WELCOME` as an exchange (this crate carries their records, checks no `A_VERSION`, uses no `pid` or `grace_ms`), `BadVersion` and `Closing` as a refusal for the connection's own leaving, identification and `Peer`, the grants file and the panel behind `AttachAuth`, and the names of spaces and the invitations behind `HolderSpaces`. This crate tests the seam against the in-memory loopback, and `kill_tests` against a Unix-socket link of its own that has no memfd; **no real link has been run against it.**
- **Durability is process durability.** A `put` the holder answered is in the holder's store before the answer (§4.4) and survives the death of the holder process, as `kill_tests` shows for SIGKILL. **Power-loss durability is not claimed:** the answer does not say that the entry survived a power cut or a kernel crash, which only a `put` with `durable: Some(true)` and a flush that covered it says (§4.9, §10.3). A caller that cannot lose an entry to a power cut asks for `durable`.
- **No resend, no idempotence record** (§16.11): a call whose answer was lost has an unknown outcome and the app decides; writing again without reading can write two entries.
- **A holder that hangs during a `put` that flushes, or during `create` or `join`, is not noticed by that call** (§16.10): the one-second rule is for the other calls. A flush that takes seconds is the disk's.
- **No alerts on an attached `Heap`** (§16.9): they are the holder's and the person's panel's.
- **`applied` is this handle's knowledge** (§16.9), and a `right` the mirror shows can be stale after a withdrawal (§16.9): the holder's refusal is then the answer.
- **Queries are not asked again after a loss** and the questions of a lost link are lost (§16.11).
- **The figures of §10.3 are over the in-memory loopback:** the cost of a real socket, ring and memfd is not measured.
- **`A_NOTICE` 6, "the holder changed",** has no wire form by design (§16.5.2).

#### 16.13.1 Residuals the security review named

Each is a statement of what the code does not do, with whose it is. None is open as a defect of this crate.

- **An `ask` makes the device speak, and a Read grant allows it (an owner decision, not changed).** A `WATCH` with an `ask` needs read; the device signs a query whose path (at most 255 octets) and bytes (at most 2,048) another device's handler sees as the person's, which is the act for which a `serve` needs write. The cost to others is bounded: `asks_in_flight` (8) a connection, but the node's pool of outstanding queries (64, 16 to one server) is shared by every app and is not divided per app.
- **The holder-wide counters other than the put bucket are not reserved per connection.** The blob and value octets (512 MiB), the watches (1,024), the create bucket, the put-octets bucket and the listing budget are shared: connections that use one up make the others `Busy` or `TooMany`, and the refusal's words name the holder-wide limit, which tells an app that other apps are busy (a load side channel). Only the put count bucket has a per-connection reserve (`put_reserve`). The pull gate leaves, at the defaults, up to 8 items of 64 MiB (512 MiB) read and not yet reserved in the holder, and the listing budget counts the heads of the whole space for a narrower prefix (an upper bound).
- **A per-app quota on stored octets is the program's policy.** The put buckets bound the rate (32 MiB a second a connection, 64 MiB all connections); nothing in this crate counts what an app has stored.
- **Promotion and rebind are gated by the program (ndn-agent).** `promote` requires only the phase `Lost`, which an app can induce itself (it closes its link, or a call meets the one-second rule): the program MUST call it only after it holds the node. `rebind` binds no holder identity: the program MUST compare the new `WELCOME`'s `A_PERSON` and `A_DEVICE` with the previous before it passes the link, because a holder of another person that the app reaches would replace every mirror and receive its writes. After a promotion a handle's rights are the held heap's: a read-only attached handle can `put`, `change` and `serve`, and handles opened afterwards see every space of the node; the grant's ceiling is gone.
- **The fd headroom check of `ring-attach` in ndn-fwd is not reserved.** Concurrent `ring-attach` commands can each pass the check, which is made before the attach, and together pass three quarters of `RLIMIT_NOFILE`. It needs management privilege and is ndn-fwd's, not this crate's.
- **What a real link MUST do is the link's** (§16.2, `recv`): one descriptor for a flagged record and none otherwise, `MSG_CTRUNC` and `SCM_MAX_FD` as faults, a sealable memfd with all four seals (`F_SEAL_FUTURE_WRITE` is not enough), `fstat` size at most `PAYLOAD_MAX` before any mapping, `PROT_READ`, `BLOB_WINDOW` enforced by the receiver, the slot's blob flag validated, a record over `RECORD_MAX` refused before allocation, `Peer::claimed` a label, and the `Blob` built with `unsafe Blob::new` only after all of that. Nothing in this crate checks a real descriptor, and the loopback's seal is a flag (§16.7).
- **`asked`, `own` and `may_make` implementors bound their own lists.** The dispatcher dedupes `asked` per connection (at most 256 pairs) and not across reconnects, so the implementor MUST dedupe and bound the panel's list; `may_make` and `own` apply the cap (`may_make` before creation, so that a refusal makes nothing; `own` records the right). A grant of more than 1,024 spaces is told in `GRANT_CHANGED` as its first 1,024, and a `WELCOME` with more is the program's to cut.
- **Same user.** Another program of the same user can read the program's files and claim any app's name; the grant is a label, not a boundary (§16.14).
- **A write grant is the whole space.** An app with write can write any path, merge or supersede any head with `put_merged`, serve the root prefix and shadow other apps' serves (64 prefixes a space, 16 a connection); `CREATE` can make a public space when `HolderSpaces::create` allows it (the dispatcher invents no prompt); and a code pasted into an app makes the person's device join a space on the app's `JOIN`: the paste is the consent.
- **Process durability only.** A `put` that returned survives the death of the holder process and **not a power loss** (§16.13); the loopback is not a seal test (§16.7).
- **Withdrawals that pass an attached `get` while its stream is being reopened are not counted (Low).** The reader task drops a record of an older generation without counting it, and the table entry of the old request id is removed when the stream is reopened; a withdrawal the old holder sent between the reopening and its processing of `UNWATCH`, and a refusal that happened while the link was down, are therefore not in `GetNotice::WithdrawalsMissed`. **Why accepted:** the reopening reads the heads again and the values the stream keeps by `Kept.id` are right; only the notice of how many refusals went untold is short. **What would close it:** the holder counting the withdrawals of a stream it ends, and telling the number in the `UNWATCH` answer.
- **A refusal of many entries costs an AEAD open each (Low).** Telling a withdrawal now reads the path of the entry it names (`View::opened_put`: at most 6 KiB opened and decoded) once per withdrawn entry, under the log's lock; the cost is bounded by the entries withdrawn, which an owner's `Members` change or a revocation causes. **What would close it:** carrying the path in the log's record of the entry when it is applied.
- **A held notice can be told after a reader is removed (Info).** A `WithdrawalsMissed` that `catch_up` held while the reader was a member is told before the feed ends for the reader's removal. It is a number of refusals of entries the reader was entitled to know; it names no path and no entry.
- **`AttachLink::try_send` must not re-enter the output queues (Info, the link's).** The direct write (§16.2) calls `try_send` while it holds the connection's output lock (holder and attached node), and that lock is not reentrant: a link whose `try_send` calls back into the outbox synchronously (a close hook that queues, for example) deadlocks. **Why accepted:** taking the lock across the write is what keeps FIFO and urgent-before-bulk without an await. **What the link does:** finish `try_send` without touching the outbox; close hooks run on another task.
- **A direct write that meets a lost link reports the record sent (Info).** When `try_send` answers `Lost`, the record is dropped and the push reports success (the urgent and stream lanes alike); the loss reaches the reader as `LinkLost` and the teardown follows. **Why accepted:** the teardown refuses what comes after and the peer asks again on its next connection; a reply of the extra block (§16.8.8) is the only caller that sees the result, and the connection is ending.

### 16.14 Security notes

The trust domain is the same user: **against another user nothing here is needed and the link's maker is responsible** (the program's: peer credentials, directory and socket modes); **against another program of the same user on plain Linux nothing in this section is a boundary**: an app *claims* its name and gets the grant of that name, a label (`Peer::claimed`), and the same program can read the program's own files `[INFERENCE: stated by the design, not exercised here]`. A Flatpak id comes from the sandbox and not from the peer (`Peer::flatpak`); what keychain-held device keys would add is not built. The attach layer's correctness does not depend on either; only its honesty does.

| An app can | What bounds it, as built | Effect on others |
|---|---|---|
| **Exhaust the holder:** requests, watches, serves, creates, blobs, records, puts (in count and in octets), reads | every axis of §16.8.4, each over-limit a refusal that says which limit; values going to the app are reserved before they are read; a flood past 10 times the record rate for 5 s closes the link; the holder-wide bounds (1,024 watches, 512 MiB of value octets in flight, 4,000 puts and 64 MiB of values a second, 20 creates a second) hold across connections | its own connection, and the shared counters of §16.13.1 |
| **Read a space its grant does not name** | the grant is read for every record (§16.8.1); a space it does not name is answered as one that does not exist; `SPACES_ARE` lists only the grant's spaces, `SPACE_STATE` is pushed only for a space the app can read, and `ITEM` and `KEPT_IS` come only after a judged `WATCH` or `KEPT`; a probe cannot tell a missing space from a refused one | none |
| **Read after the grant is withdrawn** | §16.8.6 ends every `WATCH` and `SERVE` in the step that sees the change (the next record, or `AttachAuth::changes()`); only what was already delivered stays | what it already read |
| **Impersonate another app** | the name is a label (above); **the connection**, not an id the app sends, owns every request id, ticket and serving: a `REPLY` is accepted only for a question this holder asked on this connection, once | none |
| **Forge a reply** (`A_QUERY`, `H_REQ`) | a ticket that is unknown, late, repeated or another serve's is dropped and counted; a reply for a `SERVE` the connection never made counts toward 64 in 10 s, which closes the link; the first reply wins | none: no app can answer another app's question |
| **Make the holder sign what its grant does not allow** | the holder signs for an app only: an entry in a space it may write (`PUT`: the app names the path and the bytes, never the entry's name, which is the device's own log name, §4.3), the `Members` (and, for a sealed space, `Epoch`) entries of a space it owns (`CHANGE`), a query answer in a space it may write (`SERVE`: the answer's octets are the app's), and the invitation `HolderSpaces::invite` makes, which is the program's policy. **Never** a name or octets the app composes (§10.2: the node offers no raw signing, and the sibling surface of §10.9 is not offered over the link), never in a space the grant does not name, never above the right (read cannot write, write cannot `CHANGE`). A write right is the whole space (§1.7). The check is made in one place, the judgement of §16.8.1, before any heap method; `no_record_of_an_unjudged_connection_reaches_a_heap_method` counts the reaches | the person's other devices see only entries the person's device signed |
| **Have the holder sign a checkpoint it should not** (`CKPT_SIGN`) | the capability is the pair (connection, channel id) the holder issued; the six steps and every limit of §16.5.4's table (a range once, a span of 2^24, 4 outstanding, 4,000 and 8,000 signatures a second, the key epoch, the label); on a witnessed grant the list must be the frames the holder read | the device vouches for what the app reports (channel.md §13.12 items 87 to 89): completeness is the app's word in the default mode, and a hostile app can have the device's link barred at remote receivers |
| **Read what is not its to read through `READ_OPEN`** | the same judgement as a `WATCH` (a read grant, a node that is a member), 64 live reads a connection, one listener for a (space, mode set); `EVIDENCE` only for a session this connection reads, proved from the holder's keys, one report a second (burst 8), counted and logged and **never a bar or an alert on a reader's word**; the reader's own slots are never told to it; a withdrawn grant ends every read in the step that ends the streams | none |
| **Take `K` and the ring secrets off the link** | nothing bounds it: the records are plain TLV on a link that one user's program owns (§16.14 above: against another program of the same user nothing here is a boundary) | the channels of that connection (channel.md §13.12 item 92) |
| **Hand a hostile blob** | §16.7: one descriptor for a flagged record, the four seals, the size against `A_BLOB` and `PAYLOAD_MAX` before any mapping, a memfd mapped read-only and read in place; `BLOB_WINDOW` bounds the descriptors in flight and the blob octets in flight are counted | none |
| **Hold the holder with a stream it does not read, or a stopped process** | §16.8.3 and §16.8.5: a value is reserved before it is read, a stream is polled only through the pull gate, a send with no progress for 10 s closes the link | its own connection |
| **Flood the panel with requests, or mint spaces** | `asked` is called once per (connection, space, right) and for at most 256 pairs; `may_make` is asked before anything is made, and creates are rated; the panel's bound and the cap are the implementor's (§16.13.1) | the panel's list |
| **Make the device speak with only a Read grant** | `ask` needs read: a query signed by the device with the app's path and bytes, bounded by 8 `ask` streams a connection (§16.13.1) | the node's pool of outstanding queries |
| **Resend to duplicate a write** | there is no resend and no key to look up (§16.11); each `PUT` is a new write | none |
| **Use `JOIN` as a confused deputy** | a code is the person's consent when it is pasted into that app; the dispatcher passes the code the app sent to `HolderSpaces::join` and to nothing else | none |

**Residuals of the R9 security review (SecFix), each said once** (the fixed ones are in §16.5.4: the lock order of the reading half, `EVIDENCE` proved from the keys, the keyed `S_AUTHOR`, the open rate, `rekey_owed`, the live table, the signing re-check, demotion guards, `WitnessLied`):

- **A hostile `credit_claim` (Info).** A checkpoint request's claimed `octets` and `frames` fill the channel's bucket (`credit_claim`, `chan/verify.rs`): only the ceilings bind (4,000 signatures a second for a channel, 8,000 for an app), as SHAPES-RING §6.3 says and by design; the ceilings are enforced and a claim earns nothing past them.
- **`Delegate.apps` is not pruned (Info).** One `AppState` (a counter, a bucket, a ceiling) is kept for each distinct `(how known, app name)` the grants file names; the number is bounded by that file, which is the person's, not by the apps' behaviour.
- **A `READ_OPEN` of a sibling slot costs its author small writes (Info).** Each read of a slot of this device queues a `Fresh` welcome at the author (`local_told` → `receiver_added`) and `chan_own_slot` welcomes the holder's own channel; the `Window` replay is rate-limited by `replay_allowed`, while `HELLO`, binds and standing values are small bounded writes that are not limited for each slot. A connection holds at most 64 live reads (`reads_per_connection`) and its records are rate-limited by the connection's record rate.
- **The holder-issued and the remote channel ids share `told` and `touched` (fixed where it was cheap).** A remote sender chooses its channel id; one that equals the id of a channel of this device is not told to a reader (`Reading::is_local_id`, `Unserved::Own`), so `told` never says one session of two. Ids that collide by chance are 2^-64.
- **A session whose terms the codec refuses (fixed).** A remote sender's session with a window or lifetime outside the bounds of `READ_OPENED` is told to the reader as `READ_END { SenderGone }` with the words that say so, never dropped in silence (`a_session_the_codec_refuses_to_tell_is_ended_for_the_reader_not_dropped`).
- **The HMAC state is not zeroed (Info).** The 32-octet key of `S_AUTHOR` is `Zeroizing` and goes with the dispatcher; the `hmac` crate's internal block states and the 16-octet outputs are not zeroed after each use. The key stays in memory only, and a process that can read the holder's memory has `K` and the device key too.
**Confidentiality.** Records cross in clear: values, members and invitation codes are visible to whatever reads the link, which is the program's, same-user socket and ring; **since R9, so are `K` and the secrets of the rings** (§16.5.3; channel.md §13.12 item 92). **What a hostile holder can do:** it is the person's own node and the app trusts it as it trusts the library today: it can serve wrong values and answer `VERIFY` as it likes, and it cannot make the app sign, because an `AttachedNode` holds no device key. It does hold the key of every channel an app opens through it and the ring's secrets, so it can read and forge what the app emits inside the checkpoint window, as the signer of those channels' checkpoints it is the one party that can vouch for them (channel.md §13.12 item 87). A blob from the holder is immutable (§16.7).
