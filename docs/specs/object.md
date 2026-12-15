# Object (`ndn-object`)

Status: normative. Crate: `crates/app/ndn-object`. Refounding stage 2 (M1a store, M1b
version format). It judges no authority, computes no heads, decrypts nothing and announces
nothing: those are later stages. It depends on no part of `ndn-heap`; heap's code that it
needed (key layout, pieces, TLV primitives, reservation) was copied, and heap is unchanged.

The key words MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. Two layers

- **M1a** (`Store`, `Net`): any signed Data, stored at its full name and served and fetched
  byte for byte. It checks no signature and parses no Content.
- **M1b** (`Objects`): object versions in the `OBJECT` envelope, signed through an
  `ndn_signer::PacketSigner`, with a durable sequence per stream.

## 2. Wire

A version Data's Content is exactly one `OBJECT` TLV. Its fields appear in the order below.
Odd numbers are critical; the even numbers 0x0866–0x0876 are reserved for additive fields.

| Type | Name | Value |
|---|---|---|
| name comp. 162 | `VersionDigest` | exactly 32 octets: SHA-256( Name TLV of the version Name without its last component ‖ the Data's whole Content TLV-VALUE ) |
| 0x0865 | `OBJECT` | the Data's Content is exactly one `OBJECT` |
| 0x0867 | `O_KIND` | NonNegativeInteger. 1 `pol`, 2 `acl`, 3 `key`, 4 `cap`; ≥ 16 a data kind (keyword `obj`); 0 and 5–15 reserved |
| 0x0869 | `O_PARENT` | 0–8 times; a Name's TLV-VALUE that parses as a version Name with the same root |
| 0x086B | `O_POLICY` | 0 or 1; a Name's TLV-VALUE parsing as a version Name with keyword `pol`. Required unless `O_KIND` = 1 |
| 0x086D | `O_WSEQ` | exactly 10 octets: lane u16 BE ‖ seq u64 BE, 1 ≤ seq ≤ 2^63 |
| 0x086F | `O_WPREV` | 0 or 1; a Name's TLV-VALUE parsing as a version Name |
| 0x0871 | `O_INLINE` | the value, 0–1,024 octets |
| 0x0873 | `O_BLOB` | exactly 72 octets: size u64 BE ‖ payload SHA-256 (32) ‖ implicit digest of the manifest root piece (32); 1,025 ≤ size ≤ 64 MiB |
| 0x0875 | `O_SEALED` | a `Name` TLV (type 7, the ACL version), then exactly one `O_INLINE` or `O_BLOB` holding the ciphertext; nothing else |
| 0x0877 | `O_BATCH` | registered for the agent face's `put_many` (stage 7); never encoded here |

Decoding rules:

1. Exactly one of `O_INLINE`, `O_BLOB`, `O_SEALED`, and it is the last known field.
2. An unknown **even** type MAY appear anywhere among the top-level fields of `OBJECT` (not
   inside `O_SEALED`). The decoder skips it, and the Data is stored and served verbatim.
3. An unknown **odd** type, or a reserved kind, is `Upgrade` 1.
4. A field out of order, a field repeated beyond its count, a required field missing,
   trailing bytes, or a Content that is not exactly one `OBJECT` is `FixRequest` 5. So is an
   `O_INLINE` over 1,024 octets, more than 8 parents, or a seq of 0.
5. The writer computes the `VersionDigest` over the Content as it encoded it. A reader
   recomputes it; a mismatch is `BadDigest` (`FixRequest` 3), and the version is not stored.

The envelope Data is signed by the writer's key (SignatureInfo with a KeyLocator Name).
`DataBuilder` writes no SignatureTime, so envelopes carry none.

## 3. Names

**Version Name:** `/<W>/32=<kw>/<root>/<readable…>/162=<vd>`.

- `kw` is a Keyword (type 32) component ∈ {`obj`, `pol`, `acl`, `key`, `cap`}.
- `W` is every component before the first such component, and is not empty.
- `root` is one Generic component of exactly 16 octets (`ObjectRoot`).
- `readable` are zero or more Generic components.
- `vd` is the last component.

The **object prefix** is the Name without `vd`. Anything else is `FixRequest` 5.

**Keyword and kind:** `obj` ↔ kinds ≥ 16, `pol` ↔ 1, `acl` ↔ 2, `key` ↔ 3, `cap` ↔ 4. A
disagreement is `BadKind` (`FixRequest` 4).

**Roots:**

- `ObjectRoot::random()`: 16 octets from the system random source. A failure of that source
  is `FixLocal` 1.
- `ObjectRoot::derived(creator, id)` = SHA-256(creator Name TLV ‖ id)[..16].
- `Oid { root, readable }`.

**Sealed ids (§3.2 of the refounding plan):**

- A version whose value is `O_SEALED` has no readable component (`FixRequest` 6, at `put`
  and at `admit`).
- `put` of a sealed draft with no parents draws `ObjectRoot::random()` itself and records
  the root in `roots/<root>`. A caller that supplies a root for it is refused `FixRequest` 6.
- A continuation (parents given) requires every parent to share one root. That root must be
  in `roots/`, or at least one parent version is held and every held parent is sealed.
  Otherwise `FixRequest` 6.

**Pieces** (heap §8 shape, copied; names changed):

- chunks of 4,096 octets; manifest fan-out 128;
- every piece a DigestSha256 Data that its parent lists by implicit digest, so it verifies by
  its digest alone;
- a manifest node's Content is its children's 32-octet implicit digests, concatenated (1–128;
  no TLV);
- chunk `<P>/32=piece/<payload SHA-256>/seg=<i>`;
- node `<P>/32=piece/<payload SHA-256>/32=manifest/seg=<k>` (heap order from the root,
  `k` = 0);
- `P` is the object prefix. Piece names never contain `vd`, so two versions of one object
  with one payload share pieces.

## 4. Store (M1a)

```rust
pub struct Store;                      // Clone: one Arc over an Arc<dyn DataStore>
pub enum Inserted { New, Same, Equivocation { first: [u8; 32] } }
pub enum Forget { Value, Whole }
#[non_exhaustive] pub enum KeepPolicy { Everything }
impl Store {
    pub fn open(inner: Arc<dyn DataStore>) -> Result<Self, Refused>;
    pub fn insert(&self, wire: Bytes) -> Result<Inserted, Refused>;
    pub fn insert_many(&self, wires: Vec<Bytes>) -> Result<Vec<Inserted>, Refused>;
    pub fn fetch(&self, name: &Name) -> Result<Option<Bytes>, Refused>;
    pub fn copies(&self, name: &Name) -> Result<Vec<[u8; 32]>, Refused>;
    pub fn forget(&self, name: &Name, how: Forget) -> Result<(), Refused>;
    pub fn retention(&self) -> KeepPolicy;
    pub fn set_retention(&self, p: KeepPolicy) -> Result<(), Refused>;
    pub fn held(&self, prefix: &Name) -> Vec<Name>;
    pub fn sync(&self) -> Result<(), Refused>;
}
```

**Keys.** A Data sits at its full name (Name ‖ ImplicitSha256). Every record sits under
`/localhost/ndn-object/<kind>/…`. When a name follows the kind, it is one Generic component
holding its Name TLV.

| Key | Value |
|---|---|
| `at/<Name>` | the implicit digests of the copies at `Name`, 32 octets each, in arrival order |
| `forgot/<full name>` | 1 octet: 1 value forgotten, 2 whole copy forgotten |
| `keep` | 1 octet: 0 `Everything` |
| `roots/<root>` | 1 octet 1: a root `put` drew for a sealed object |
| `reserve/<key>/<policy prefix>/<lane u16>` | `R`, u64 BE |
| `last/<key>/<policy prefix>/<lane u16>` | last position u64 BE ‖ Name TLV of the version there (0 and the empty Name before the first version) |
| `clean` | 1 octet 1: written by `Objects::close`, removed (and synced) before the next signature |

Rules:

1. `insert` admits any wire that decodes as a Data with SignatureInfo and SignatureValue,
   whatever the signature type. That includes DigestSha256 pieces, Ed25519, and file-ng
   `VERSION` (0x0891) packets and chunks. It checks no signature and parses no Content.
   - Not a Data, ContentType Nack (3), bytes after the Data TLV, or a Name ending in an
     ImplicitSha256 component: `FixRequest` 1.
   - A Name under `/localhost`: `FixRequest` 2, for insert, fetch and serve alike.
2. **Keyed by full name.** Every Data is stored at its full name, so many copies at one Name
   coexist. Per Name, `at/` keeps the arrival-ordered digest list.
   - The same bytes again are `Same`, with no write.
   - If the held copy of that digest was forgotten, or is missing or damaged, the bytes are
     written back, any `forgot/` record is removed, and the result is `New`.
3. **One name, one content at version Names.** A second digest at a Name ending in type 162
   is `Equivocation { first }`. It is kept as evidence, at most 4 copies per such Name;
   further ones are reported and not kept. The first stays first. A copy whose
   `VersionDigest` fails takes no slot: when the 4 are taken, an arriving copy whose digest
   checks evicts the newest copy that fails it. Other Names hold any number of copies
   (`New`).
4. `fetch(full name)` returns exactly those octets. `fetch(name)` without a digest returns the
   **first-arrived** copy.
   - Not held: `Ok(None)`.
   - Forgotten whole: `RetryLater` 1 `Forgotten`. Holders are stage 4.
   - A copy that `at/` lists but the store lacks, and that was not forgotten: `FixLocal` 1.
5. **Forget** is a forced, local act; `Everything` forgets nothing by itself. It addresses
   one full name; a bare name means its first copy.
   - `Forget::Value` on a version removes its pieces and records `forgot/<full name>` = 1.
     The envelope stays and is served.
     - The pieces are listed from the `O_BLOB` shape and `at/`, never by a scan.
     - Each removed piece copy gets `forgot/` = 2, so a fetch of it is `Forgotten`.
     - The pieces go whatever else names the same payload: they are content-addressed and
       fetched again by digest. Another version sharing them reads as not whole offline
       until they are fetched again (`value` with a `Net` does so).
   - `Forget::Value` on an inline version changes nothing.
   - `Forget::Whole` removes that copy and, as for `Value`, its pieces, and records
     `forgot/<full name>` = 2. Other copies (evidence) stay. `held` no longer lists it.
   - One `apply`: records first, then removals.
   - Inserting the **same digest** again clears the record; other bytes never do.
6. `insert_many` is one `DataStore::apply`, and one refused Data refuses all. Ops are ordered
   pieces, then envelopes (as given), then index records, then the caller's records. On a
   store without an atomic `apply`, a prefix of the batch is still a consistent state.
7. A record under `at/`, `forgot/`, `reserve/`, `last/`, `clean` or `keep` that cannot be
   read is never taken for absent: it is `FixLocal` 1, naming the key.

## 5. Net

```rust
impl Net {
    pub fn new(node: ndn_app::Node, lifetime: Duration) -> Self;
    pub async fn serve(&self, store: Store, prefix: &Name, cancel: CancellationToken) -> Result<(), Refused>;
    pub async fn fetch(&self, name: &Name, digest: Option<[u8; 32]>) -> Result<Bytes, Refused>;
    pub async fn fetch_where(&self, name: &Name, digest: Option<[u8; 32]>, accept: impl Fn(&Bytes) -> bool) -> Result<Bytes, Refused>;
}
```

`serve`:

- It answers each Interest under `prefix` by rule 4: a full name, or a bare name with its
  first copy.
- A `CanBePrefix` Interest is answered only by a copy at exactly its name (discovery is
  stage 5).
- It answers nothing for what it does not hold or forgot, and nothing under `/localhost`.
- A refused prefix registration is `FixLocal` 1.

`fetch`:

- It sends one exact-name Interest, with the implicit digest appended when given.
- It takes a reply only when its Name equals `name`, its implicit digest is `digest` (when
  given), and it is at most 8,800 octets.
- Otherwise it keeps listening until the lifetime ends, then `RetryLater` 2.
- It **stores nothing**: the caller decides.

## 6. Objects (M1b)

```rust
pub struct VersionName;  // parse(Name) -> Result<Self, Refused>, name(), writer(), keyword(),
                         // root(), readable(), object_prefix(), digest()
pub enum Value { Plain(Bytes), Sealed { acl: Name, ct: Bytes } }
pub struct Draft { pub oid: Option<Oid>, pub kind: u64, pub parents: Vec<VersionName>,
                   pub policy: Option<VersionName>, pub lane: u16, pub value: Value }
pub enum Admitted { New(VersionName), Same(VersionName), Equivocation(VersionName) }
pub enum Alert { RolledBack { policy: Name, lane: u16, reserved: u64, seen: u64 },
                 Equivocation { name: Name, first: [u8; 32], other: [u8; 32] } }
impl Objects {
    pub fn open(store: Store, writer: Name, signer: Arc<dyn PacketSigner>, own_ed25519: [u8; 32]) -> Result<Self, Refused>;
    pub fn store(&self) -> &Store;
    pub async fn put(&self, d: Draft) -> Result<VersionName, Refused>;
    pub async fn put_many(&self, ds: Vec<Draft>) -> Result<Vec<VersionName>, Refused>;
    pub fn admit(&self, wire: Bytes) -> Result<Admitted, Refused>;
    pub async fn fetch(&self, net: &Net, v: &VersionName) -> Result<Admitted, Refused>;
    pub async fn value(&self, v: &VersionName, net: Option<&Net>) -> Result<Value, Refused>;
    pub fn take_alerts(&self) -> Vec<Alert>;
    pub async fn close(&self) -> Result<(), Refused>;
}
```

**Drafts:**

- `oid: None` is a new object with a fresh random root and no readable component. This is
  required for a new sealed object.
- `Some` is a readable or derived id.
- A plain continuation names its parents and the same `oid`. Parents of another root, or
  parents without an `oid`, are `FixRequest` 5.

Rules:

1. **`put` never touches the network**; it holds no `Net`.
   - It encodes `OBJECT`. A value of at most 1,024 octets goes inline and a larger one in
     pieces; a sealed `ct` goes the same way, inside `O_SEALED`.
   - It computes `vd` and signs through `PacketSigner::sign`. `put_many` makes one
     `sign_many`, all or nothing.
   - It stores pieces, envelope and the stream's `last` record in **one** `apply`. Its own
     envelope is made the **first** copy at its Name: a copy placed there earlier is a
     forgery (only this writer signs there), so it moves behind, and the last copy is dropped
     past the bound of 4. Each displaced copy raises `Alert::Equivocation`.
   - `Ok` means handed to the store, which survives kill -9. The version is durable across
     power loss at the next `Store::sync`.
   - Natively, the store's blocking `sync` runs on `spawn_blocking` unless
     `sync_is_immediate()`; on wasm32 it runs inline.
   - A signer refusal passes through unchanged.
2. **One writer per store and key.** A process-wide registry keyed by the `DataStore` pointer
   and the signer key refuses a second `open` (`FixLocal` 3). The entry is released when the
   `Objects` drops.
   - A stream is serialized: its lock is held from position through signing to `apply`.
   - The sticky failure is checked on entry, again once the stream locks are held, and
     again just before the commit.
3. **Streams and WSEQ.** A stream is (signer key, policy object prefix, lane). The policy
   object prefix is the `O_POLICY` Name without `vd`, or, for a `pol` version with no
   policy, its own object prefix. So a new version of a policy continues its stream.
   - A position `w` is signed only if `w ≤ R` and a returned sync covers `R`.
   - When the next position would pass `R`, `R` grows by steps of 64. `reserve/` and `last/`
     are written in one `apply`, under the stream's state lock, never below an `R` already
     written (by a `put` or a rollback), and synced **before** signing. The in-memory `R`
     moves only after the sync returned `Ok`. Writing both records together means one is
     never present without the other except by damage.
   - A failed sync is sticky: every later `put` refuses `FixLocal` 1 until reopened, and
     nothing is signed.
   - Each stream is read from its own records **by key** the first time it is used. `open`
     scans only to find damage early; a stream the scan lists but whose records read as
     absent is `FixLocal` 1. It resumes at `max(R, last.wseq) + 1`. One record without the
     other is `FixLocal` 1.
   - `WPREV` is `last.Name`. It is absent at a stream's first version. After an **unclean**
     open (no `clean` record), it is absent for each stream's next version: a stated gap,
     since a power loss may have taken a version a peer saw.
   - `put_many` chains `WPREV` through the drafts of one stream.
4. **`admit`** decodes the Data and its `OBJECT`, then checks in this order: the `vd`
   (`BadDigest`), the keyword against the kind (`BadKind`), the sealed-id rule, and the field
   rules (parents of the same root, policy a `pol` version, `WPREV` a version), and for an
   own version reads its stream's records. Only then does it `Store::insert`, so it never
   refuses after storing. It raises `Alert::Equivocation` on `Equivocation`.
   - It checks **no authority**.
   - A refused version is not stored.
5. **RolledBack** (authenticated) is raised only when all of these hold for an admitted
   version: `W` is this writer, its KeyLocator Name is the signer's key, and its signature
   verifies with `own_ed25519` (`ndn_crypto_core::verify_data_ed25519`).
   - At `seen` ≥ the stream's next position, it raises `Alert::RolledBack`.
   - It writes `R ≥ seen + 64` (never below an `R` written) and `last` = (seen, Name) when
     `seen` > `last.wseq`, at once, under the stream's state lock. It runs no blocking sync:
     the records are made durable by the sync every `put` makes before it signs a position
     past the synced `R`. A crash before that loses the records, but nothing was signed in
     between.
   - No later `put` signs at or below `seen`. A `put` checks the stream before signing and
     again before its commit. A rollback that lands while the signer is working makes it
     discard that signature (never stored) and sign again above `seen`.
   - Anything else changes no reservation.
6. **`value`**:
   - The envelope is the first held copy at `v`'s Name whose `VersionDigest` checks; other
     copies are passed over. With none: with `net`, it is fetched; offline, a mismatching
     copy is `BadDigest`, a forgotten one `RetryLater` 1, none `RetryLater` 3.
   - Inline values come from the envelope.
   - A blob is joined from the store:
     - every piece is checked against its parent's digest;
     - the root is checked against `O_BLOB.root`;
     - the payload is checked against `O_BLOB`'s payload digest.
   - Chunks are read only once all are known to be held.
   - With `net`, missing or damaged pieces are fetched by name and implicit digest
     (`Assembler`, 16 at a time) from whichever node answers. They are inserted as proven,
     and a damaged copy is overwritten. A forgotten envelope is fetched again first.
   - A sealed value is returned as ciphertext.
   - Offline: forgotten (the envelope's value or a piece) is `RetryLater` 1; incomplete is
     `RetryLater` 3; a damaged piece is `FixLocal` 2.
   - At most 4 joins run at once per `Objects`.
7. **Lazy:** `fetch` is `Net::fetch_where` then `admit`. A reply whose `VersionDigest` fails
   is passed over and the wait goes on. It fetches the envelope only, with no piece Interest
   before `value`.
8. **Bounds:** `put_many` takes at most 64 drafts and at most 64 MiB of values in total; one
   value is at most 64 MiB (`FixRequest` 7).
9. **Alerts:** a queue bounded at 64; at the bound the oldest `Equivocation` is dropped,
   counted and logged. A `RolledBack` alert is never dropped.
10. **`close`:** excludes every `put` while it runs and refuses (`FixLocal` 1) after a
    failed sync; otherwise sync, write `clean`, sync.

## 7. Reasons

Each refusal is an `ndn_refusal::Refused` whose `why` names what was wrong and what to do.

| Reason | Class, n | Why (as the crate says it) |
|---|---|---|
| not a Data, or an application Nack | `FixRequest` 1 | only a signed Data packet (not a Nack) is stored or served |
| name under `/localhost` | `FixRequest` 2 | that prefix holds this store's own records; use a name outside it |
| `BadDigest` | `FixRequest` 3 | the VersionDigest is not the SHA-256 of the object prefix and Content: altered or misnamed; fetch it again from another holder |
| `BadKind` | `FixRequest` 4 | the keyword disagrees with `O_KIND`; refuse the version |
| malformed `OBJECT` or version Name, a piece of the wrong shape | `FixRequest` 5 | the packet is not a well-formed object version; refuse it |
| readable or unknown-origin id on a sealed version | `FixRequest` 6 | a sealed version is named by an opaque random root only |
| `put_many` over its bounds, value > 64 MiB | `FixRequest` 7 | split the work into smaller batches or smaller values |
| unknown critical field or reserved kind | `Upgrade` 1 | the writer is newer than this software |
| `Forgotten` | `RetryLater` 1 | forgotten here; fetch it again from another holder |
| fetch timed out / nobody answered | `RetryLater` 2 | nobody answered within the Interest lifetime |
| value incomplete, offline | `RetryLater` 3 | a piece is not held; try again with a network |
| store record unreadable, sync failed (sticky), random source failed | `FixLocal` 1 | restore the store from a copy / repair the storage and reopen |
| stored piece damaged, no network | `FixLocal` 2 | read the value again with a network to replace it |
| a second writer on one store | `FixLocal` 3 | use the `Objects` already open |
| signer refusal | passed through unchanged | the signer's own |

## 8. Residuals (stated)

- **R2a.** At stage 2 the first copy of a Name that a peer serves is unjudged (D7(b)). A
  forger under a version Name can make its copy "first" at a node that heard it first. The
  honest copy is kept beside it as evidence, and stage 3 judges.
- **R2b.** `BackendStore::get` reports a read error as absent (ndn-sync's contract,
  unchanged), so rule 7 cannot catch what the `DataStore` itself hides.
- **R2c.** A store without an atomic `apply` keeps only a prefix of a batch. The order of
  rule 6 keeps every prefix consistent, but `put_many`'s all-or-none holds only on an atomic
  store (`MemoryStore`, `BackendStore`).
- **Blocking reads.** `DataStore` reads and `apply` are synchronous. `serve`, `value` and
  `admit` call them on the calling task; only `sync` is moved off it (`spawn_blocking`).

## 9. Tests

Unit tests, written first and seen failing:

- st1–st7 (store);
- pc1 (pieces);
- w1–w4 (wire, digest, kind, sealed ids);
- p1–p6 (put, failed sync, `put_many`, `RolledBack`, concurrency and one writer, damaged
  piece and `Net` over an in-process face);
- c1 (`tests/corpus`, frozen envelopes under a fixed Ed25519 key).

Conformance ob1–ob10, fng1, fng2 and fng4 run in ndn-sim's `ndn-data-conformance`
(`Objects` beside `Spaces`).

## Store cost

Measured by ndn-sim's `store_cost` binary (`ndn-data-conformance`, release, 200 rounds,
interleaved round robin) on an AMD EPYC 7532 (64 threads) under load: loadavg 52.95 / 49.98 /
47.48 before, 52.94 / 50.08 / 47.54 after, from other builds on the same machine. Medians and
p99 in µs; the p99 under this load is noisy.

| Store | Operation | Median | p99 |
|---|---|---:|---:|
| MemoryStore | `Store::insert` + `fetch` by name, 1 KiB Data (signed before timing) | 17.6 | 35.3 |
| MemoryStore | `Objects::put` + `value`, 1 KiB (inline) | 85.4 | 143.3 |
| MemoryStore | heap `put` + `kept`, 1 KiB inline (`durable: Some(false)`) | 101.3 | 179.6 |
| MemoryStore | `Objects::put` + `value`, 1 MiB (pieces) | 6,820.6 | 15,367.3 |
| MemoryStore | heap `put` + `kept`, 1 MiB blob | 3,780.3 | 8,643.0 |
| fjall | `Store::insert` + `fetch`, 1 KiB | 95.5 | 249.3 |
| fjall | `Objects::put` + `value`, 1 KiB | 120.2 | 241.3 |
| fjall | heap `put` + `kept`, 1 KiB | 145.7 | 272.3 |
| fjall | `Objects::put` + `value`, 1 MiB | 9,811.4 | 49,567.3 |
| fjall | heap `put` + `kept`, 1 MiB | 5,561.9 | 15,306.9 |

At 1 KiB ndn-object is at or below heap. At 1 MiB it costs about 1.8× heap. The difference is
work this specification requires and heap's blob does not do: the payload SHA-256 that names
the pieces and that `value` checks (two passes over the payload, ≈0.7 ms each), and the
per-piece copy list (`at/`, Store rule 2) read and written for each of the 257 pieces.
