# Object (`ndn-object`)

Status: normative. Crate: `crates/app/ndn-object`. Refounding stage 2 (M1a store, M1b
version format), and stage 3's writer ledger (`LocalLedger`, SHAPES-DATA-CORE §13.3 D3.1,
D3.2, L1–L10). It judges no authority, computes no heads, decrypts nothing and announces
nothing: those are `ndn-policy` and later stages. It depends on no part of `ndn-heap`; heap's
code that it needed (key layout, pieces, TLV primitives, reservation) was copied, and heap is
unchanged.

The key words MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. Two layers

- **M1a** (`Store`, `Net`): any signed Data, stored at its full name and served and fetched
  byte for byte. It checks no signature and parses no Content.
- **M1b** (`Objects`, `LocalLedger`): object versions in the `OBJECT` envelope, signed
  through an `ndn_signer::PacketSigner` at positions a durable per-stream ledger issues once.

## 2. Wire

A version Data's Content is exactly one `OBJECT` TLV. Its fields appear in the order below.
Odd numbers are critical; the even numbers 0x0866–0x0874 are reserved for additive fields.

| Type | Name | Value |
|---|---|---|
| name comp. 162 | `VersionDigest` | exactly 32 octets: SHA-256( Name TLV of the version Name without its last component ‖ the Data's whole Content TLV-VALUE ) |
| 0x0865 | `OBJECT` | the Data's Content is exactly one `OBJECT` |
| 0x0867 | `O_KIND` | NonNegativeInteger. 1 `pol`, 2 `acl`, 3 `key`, 4 `cap`; ≥ 16 a data kind (keyword `obj`): 17 says the value of its first `O_PARENT` again ([policy.md](policy.md) §7b), 18 says where its signer's device is and is nobody's thing ([data-service.md](data-service.md) §7g), every other one is a value of its signer's; 0 and 5–15 reserved |
| 0x0869 | `O_PARENT` | 0–8 times; a Name's TLV-VALUE that parses as a version Name with the same keyword and the same oid (root ‖ readable), and for a `pol` version the same `W` |
| 0x086B | `O_POLICY` | a `pol` version carries none; every other kind exactly one, a Name's TLV-VALUE parsing as a version Name with keyword `pol` |
| 0x086D | `O_WSEQ` | exactly 42 octets: signer key digest (32; SHA-256 of the raw Ed25519 key) ‖ lane u16 BE ‖ seq u64 BE, 1 ≤ seq ≤ 2^63 |
| 0x086F | `O_WPREV` | 0 or 1; a Name's TLV-VALUE parsing as a version Name |
| 0x0871 | `O_INLINE` | the value, 0–1,024 octets |
| 0x0873 | `O_BLOB` | exactly 72 octets: size u64 BE ‖ payload SHA-256 (32) ‖ implicit digest of the manifest root piece (32); 1,025 ≤ size ≤ 64 MiB |
| 0x0875 | `O_SEALED` | a `Name` TLV (type 7, the ACL version), then exactly one `O_INLINE` or `O_BLOB` holding the ciphertext; nothing else |
| 0x0876 | `O_PATH` | 0 or 1, after `O_SEALED` and only there; 60 to 316 octets, 28 more than a multiple of 32: the object's path, sealed ([access.md](access.md) §7). Even, so a program that doesn't know it skips it and keeps the envelope as it came |
| 0x0877 | `O_BATCH` | retired: it was for apps that sign through the agent, which none does ([data-service.md](data-service.md)); never encoded |

Decoding rules:

1. Exactly one of `O_INLINE`, `O_BLOB`, `O_SEALED`, and it is the last known field but for
   `O_PATH`, which follows `O_SEALED`. A plain version's path is its name, so with it an
   `O_PATH` is malformed.
2. An unknown **even** type MAY appear anywhere among the top-level fields of `OBJECT` (not
   inside `O_SEALED`). The decoder skips it, and the Data is stored and served verbatim.
3. An unknown **odd** type, or a reserved kind, is `Upgrade` 1.
4. A field out of order, a field repeated beyond its count, a required field missing,
   trailing bytes, or a Content that is not exactly one `OBJECT` is `FixRequest` 5. So is an
   `O_INLINE` over 1,024 octets, more than 8 parents, a seq of 0, an `O_WSEQ` of another
   length than 42 (stage 2's 10-octet form included), an `O_POLICY` on a `pol` version, an
   `O_PATH` anywhere else or of another length, or a parent of another keyword, oid or (for
   `pol`) writer.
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
- `put` of a sealed draft with no parents and `oid: None` draws `ObjectRoot::random()` itself
  and records the root in `roots/<root>` = 1.
- `Objects::reserve_sealed_root() -> Result<ObjectRoot, Refused>` draws a random root and
  records `roots/<root>` = 2 (reserved), so the writer knows the root (and the AAD built on
  it) before `put`. A parentless sealed draft with `oid: Some(Oid { root, readable: [] })`
  is accepted only for a reserved, unused root; `put` sets the record to 1 under the store's
  write lock, so one reservation takes one object. Any other supplied root: `FixRequest` 6.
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
pub struct Forgotten { pub name: Name, pub holders: Vec<Name> }
#[non_exhaustive] pub enum KeepPolicy { Everything, Heads }
impl Store {
    pub fn open(inner: Arc<dyn DataStore>) -> Result<Self, Refused>;
    pub fn insert(&self, wire: Bytes) -> Result<Inserted, Refused>;
    pub fn insert_many(&self, wires: Vec<Bytes>) -> Result<Vec<Inserted>, Refused>;
    pub fn fetch(&self, name: &Name) -> Result<Option<Bytes>, Refused>;
    pub fn copies(&self, name: &Name) -> Result<Vec<[u8; 32]>, Refused>;
    pub fn forget(&self, name: &Name, how: Forget) -> Result<(), Refused>;
    pub fn forget_value_held_by(&self, name: &Name, holders: &[Name]) -> Result<(), Refused>;
    pub fn forgotten(&self, full: &Name) -> Result<Option<Forgotten>, Refused>;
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
| `forgot/<full name>` | 1 octet: 1 value forgotten, 2 whole copy forgotten; then the holders' Name TLVs |
| `keep` | 1 octet: 0 `Everything`, 1 `Heads` |
| `roots/<root>` | 1 octet: 1 a sealed root used by a version `put` wrote; 2 reserved, unused |
| `ledger/r/<stream>` | `R`, u64 BE (`<stream>` = key digest ‖ `pid` Name TLV ‖ lane u16, three components) |
| `ledger/last/<stream>` | last position u64 BE ‖ Name TLV of the version there (0 and the empty Name before the first version) |
| `ledger/claim/<stream>` | epoch u64 ‖ instance (16) ‖ live u8 |
| `ledger/open/<stream>/<first u64>` | n u8 ‖ epoch u64: an open reservation |
| `ledger/pend/<stream>/<wseq u64>` | the wire of a version `signed` and not yet stored |
| `clean` | 1 octet 1: written by `close`, removed (and synced) before the next reservation |

Rules:

1. `insert` admits any wire that decodes as a Data with SignatureInfo and SignatureValue,
   whatever the signature type. That includes DigestSha256 pieces, Ed25519, and file-ng
   `VERSION` (0x0891) packets and chunks. It checks no signature and parses no Content.
   - Not a Data, ContentType Nack (3), bytes after the Data TLV, or a Name ending in an
     ImplicitSha256 component: `FixRequest` 1.
   - A Name under `/localhost`: `FixRequest` 2, for insert, fetch and serve alike. Net asks the
     network for no Name under `/localhop` either (the same reason): both are this host's own,
     and its management would take the Interest for a command.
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
   - **Read order:** the copy, then its `forgot/` record. When they disagree (a copy listed
     but not read, or a record without its removal), a `forget` or a re-arrival ran between
     the reads: both are read again under the store's write lock, the one `insert` and
     `forget` take. So a fetch racing either answers the octets or `Forgotten`.
   - Not held: `Ok(None)`.
   - Forgotten whole: `RetryLater` 1 `Forgotten`; its why names the record's holders, which
     `forgotten(full)` returns as `Forgotten { name, holders }` (empty when forgotten by
     hand).
   - Still disagreeing under the lock (a copy `at/` lists but the store lacks, not
     forgotten; or a record beside its copy): `FixLocal` 1.
5. **Forget** is a forced, local act; neither `Everything` nor `Heads` forgets anything by
   itself (`Heads` permits `ndn-access`'s retention to call `forget_value_held_by`, which
   is `Forget::Value` recording the holders on every record it writes). It addresses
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
   the admission sequence, pieces, then envelopes (as given), then index records, then the
   caller's records. On a store without an atomic `apply`, a prefix of the batch is still a
   consistent state: a number of the sequence whose version isn't held is passed over, and no
   version is held that the sequence doesn't tell of.
7. A record under `at/`, `forgot/`, `ledger/`, `clean` or `keep` that cannot be read is
   never taken for absent: it is `FixLocal` 1, naming the key. A store holding stage 2's
   `reserve/` or `last/` records is refused at open (`FixLocal` 1, "stage-2 layout").

## 5. Net

```rust
impl Net {
    pub fn new(node: ndn_app::Node, lifetime: Duration) -> Self;
    pub async fn serve(&self, store: Store, prefix: &Name, cancel: CancellationToken) -> Result<(), Refused>;
    pub async fn fetch(&self, name: &Name, digest: Option<[u8; 32]>) -> Result<Bytes, Refused>;
    pub async fn fetch_where(&self, name: &Name, digest: Option<[u8; 32]>, accept: impl Fn(&Bytes) -> bool) -> Result<Bytes, Refused>;
    // The node it asks over, to answer for other names on the same connection.
    pub fn node(&self) -> &Node;
    // An encoded (e.g. signed) Interest sent as is; the reply named its whole Name (or under it, with CanBePrefix), within its lifetime.
    pub async fn express(&self, interest: Bytes) -> Result<Bytes, Refused>;
    // `holder`'s held copy of `name` (§5.1).
    pub async fn fetch_held(&self, holder: &Name, name: &Name, digest: Option<[u8; 32]>) -> Result<Bytes, Refused>;
    // As this Net; `fetch` asks the name itself, then each holder for its held copy, in turn.
    pub fn with_sources(&self, holders: Vec<Name>) -> Net;
}
```

`serve`:

- It answers each Interest under `prefix` by rule 4: a full name, or a bare name with its
  first copy.
- A `CanBePrefix` Interest is answered only by a copy at exactly its name (discovery is
  stage 5).
- It answers nothing for what it does not hold or forgot, nothing under `/localhost`, and no
  notice (`32=ntc`): those are [notice.md](notice.md)'s, once they are synced.
- A refused prefix registration is `FixLocal` 1.

`fetch`:

- It sends one exact-name Interest, with the implicit digest appended when given.
- It takes a reply only when its Name equals `name`, its implicit digest is `digest` (when
  given), and it is at most 8,800 octets.
- Otherwise it keeps listening until the lifetime ends, or until a Nack says there is no way
  there, then `RetryLater` 2.
- On a `Net` made by `with_sources` it then asks each holder in turn for its held copy, so
  `Objects::fetch` and `Objects::value` find what the name alone does not bring.
- It **stores nothing**: the caller decides.

### 5.1 Held copies

`/<H>/32=held/<nonce>/<X>` asks the device `H` for the packet it holds at a name: `nonce` is 8
random octets, `X` one GenericNameComponent whose value is the wanted packet's Name TLV (with
its implicit digest when known). A copy so needs no route for its own name, only one for `H`,
and the nonce keeps every cache out of it.

- **Answer.** `held_answer(store, ask)`: a DigestSha256 Data named as the ask, FreshnessPeriod
  0, whose Content is the packet held at exactly that name. A key's Name (`…/KEY/<id>`) is
  answered with the newest certificate held under it (`…/<issuer>/v=<n>`, highest `n`), and
  `<ns>/32=trust-context` with the newest context version.
- It answers nothing for a packet over 8,000 octets, a host-scoped name, a `32=cap` name, or
  what the store does not hold. It judges nothing: **the caller decides whether this device
  answers at all**, since an answer shows that it holds the collection.
- **Ask.** `Net::fetch_held` takes an answer only when its Name is the ask's and the packet in
  it has the wanted name, and digest when known. The wrapper proves nothing: admit the packet
  as any copy.
- **One handler.** A hold proof ([access.md](access.md) §8) has the same prefix and at least
  five components after `32=held`, a held copy exactly two. A node gives a prefix to one
  handler, so the host sends each ask by `held_ask(device, ask)` to `held_answer` (`Copy`) or
  `Access::answer` (`Proof`).

## 6. Objects (M1b)

```rust
pub struct VersionName;  // parse(Name) -> Result<Self, Refused>, name(), writer(), keyword(),
                         // root(), readable(), object_prefix(), pid(), digest(); Oid::pid()
pub enum Value { Plain(Bytes), Sealed { acl: Name, ct: Bytes } }
pub struct Draft { pub oid: Option<Oid>, pub kind: u64, pub parents: Vec<VersionName>,
                   pub policy: Option<VersionName>, pub claim: Claim, pub value: Value,
                   pub path: Option<Bytes> }    // O_PATH, already sealed; None for a plain one
pub enum Admitted { New(VersionName), Same(VersionName), Equivocation(VersionName) }
pub enum Alert { RolledBack { stream: StreamKey, reserved: u64, seen: u64 },
                 Equivocation { name: Name, first: [u8; 32], other: [u8; 32] } }
pub fn key_digest(ed25519: &[u8; 32]) -> [u8; 32];   // SHA-256 of the raw key
impl LocalLedger {   // also impl ndn_signer::StreamLedger (claim, reserve, signed, release)
    pub fn open(store: Store, keys: &[[u8; 32]]) -> Result<Self, Refused>;
    pub fn signed_ops(&self, batches: &[(Claim, Vec<Signed>)]) -> Result<Vec<StoreOp>, Refused>;
    pub fn stored(&self, done: &[(StreamKey, u64)]) -> Vec<StoreOp>;
    pub fn pending_all(&self) -> Result<Vec<(StreamKey, u64, Bytes)>, Refused>;
    pub fn seen(&self, s: &StreamKey, wseq: u64, name: &Name) -> Result<Option<u64>, Refused>;
    pub async fn revoke_instance(&self, instance: [u8; 16]) -> Result<(), Refused>;
    pub async fn close(&self) -> Result<(), Refused>;
}
impl Objects {
    pub fn open(ledger: Arc<LocalLedger>, writer: Name, signer: Arc<dyn PacketSigner>, own_ed25519: [u8; 32]) -> Result<Self, Refused>;
    pub fn ledger(&self) -> &Arc<LocalLedger>;
    pub fn key_digest(&self) -> [u8; 32];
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
- A plain continuation names its parents and the same `oid`. A parent of another keyword or
  oid (or, for `pol`, another writer), or parents without an `oid`, are `FixRequest` 5.
- A `pol` draft names its `oid` (its stream is its own `pid`) and no `policy`.
- `path` with a plain value, or of a length no sealed path has, is `FixRequest` 5 before anything
  is signed; so is a version that with its path would be over 8,800 octets: no position is
  reserved for it, and a root of `reserve_sealed_root` it named may be named again.
- `claim` is a live claim (`LocalLedger`, `StreamLedger::claim`) on the draft's stream: this
  key's digest, the `pid` of its `O_POLICY` (its own for `pol`), a lane. Any other stream is
  `FixRequest` 32, before the signer is called (L1).

Rules:

1. **`put` never touches the network**; it holds no `Net`.
   - It refuses a Name over 4,096 octets (`VERSION_NAME_MAX`; `FixRequest` 5): nobody could be
     told of it in a notice.
   - It encodes `OBJECT`. A value of at most 1,024 octets goes inline and a larger one in
     pieces; a sealed `ct` goes the same way, inside `O_SEALED`.
   - It computes `vd` and signs through `PacketSigner::sign`. `put_many` makes one
     `sign_many`, all or nothing.
   - It reserves the drafts' positions per claim (synced before signing), stores the pieces,
     signs, records the signed versions through `LocalLedger::signed_ops` in **one** `apply`
     over every stream (L6), then stores the envelopes in one `apply` that also clears their
     `pend/` records (L7). Its own
     envelope is made the **first** copy at its Name: a copy placed there earlier is a
     forgery (only this writer signs there), so it moves behind, and the last copy is dropped
     past the bound of 4. Each displaced copy raises `Alert::Equivocation`.
   - `Ok` means handed to the store, which survives kill -9. The version is durable across
     power loss at the next `Store::sync`. Until then `Store::is_unsynced` says so, and no other
     device learns of it: `serve` syncs before it gives such a version (and gives nothing while
     that fails), a held copy of it is not given, and a notice that names it is synced with it
     ([notice.md](notice.md)). The same holds of every `pol` version stored, whoever signed it.
   - A sync that failed is the store's last: the disk may tell of an error once and lose what was
     written before, so every later `sync`, `barrier`, reservation and signature is refused
     (`FixLocal` 1) until the store is opened again.
   - Natively, the store's blocking `sync` runs on `spawn_blocking` unless
     `sync_is_immediate()`; on wasm32 it runs inline.
   - A signer refusal passes through unchanged.
   - **Never in clear.** A policy id that is a root of 16 octets and then the generic component
     `private` (its owner alone) or `shared` (whoever the owner lets in) says that what is kept
     under it is for few (`is_for_few`). The first rules of such a policy can't name a list of
     readers, whose key packets name those rules; so a device may hold them and not the list.
     `put` refuses a version of kind ≥ 16 under it that isn't sealed, `RetryLater` 4, whoever
     asks; and one that comes from elsewhere never counts ([policy.md](policy.md) J1). A policy
     with another id never gets a list ([access.md](access.md) L1).
2. **One writer per store and key.** A process-wide registry keyed by the `DataStore` pointer
   and the signer key refuses a second `open` (`FixLocal` 3). The entry is released when the
   `Objects` drops.
   - A stream is serialized: its lock is held from reservation through signing to `apply`.
   - The ledger's sticky failure is checked on entry and by every ledger verb.
3. **Streams and WSEQ** (the ledger, SHAPES-DATA-CORE §13.3 L1–L10). A stream is (SHA-256 of
   the signing key, `pid`, lane); `pid` is the policy's `ObjectRoot` ‖ readable components,
   with no writer and no `vd`, so every version of a policy and every version under it share
   the stream space of one key (D3.2).
   - **Claims** (L2): an instance's live claim on (key, `pid`) is returned unchanged; else the
     lowest lane no live claim holds, at its previous epoch + 1, synced. `open` moves every
     live claim's epoch once. 16 live claims per instance (the least recently used without an
     open reservation is released; else `RetryLater` 35); all lanes live `RetryLater` 34. A
     verb with another epoch or instance is `FixLocal` 32 and writes nothing.
   - **Reservations** (L3, L4): `reserve(c, n)`, `n` in 1..=64 (`FixRequest` 33), at most 4
     open per claim (`RetryLater` 36), past 2^63 `FixLocal` 33. When the signer refuses, `put`
     closes its reservation and the positions stay unused. When the last position passes
     the synced `R`, `R` = last + 64 (never below an `R` written) is written with `last` and
     synced **before** `reserve` returns. A failed sync is the store's last (`FixLocal` 1). Each
     stream is read by key when first used; it resumes at `max(R, last.wseq) + 1`.
   - **`signed`** (L5, L6) verifies every version under the claim's key, its signer digest,
     lane and `pid`, its position in an open reservation above `last`, and `WPREV` = `last`
     (`FixRequest` 35); then records `pend/` and `last` in one `apply`.
   - `WPREV` is `last.Name`, chained through `put_many`. It is absent at a stream's first
     version and, after an **unclean** open, for each stream's next version (a stated gap),
     unless `open` replayed that stream's `pend/` records up to its `last`.
   - **Replay** (L7): `Objects::open` stores every `pend/` version again in one `apply` that
     clears the records.
4. **`admit`** decodes the Data and its `OBJECT`, then checks in this order: the `vd`
   (`BadDigest`), the keyword against the kind (`BadKind`), the sealed-id rule, and the field
   rules (parents of the same keyword and oid, policy a `pol` version, `WPREV` a version), and for an
   own version reads its stream's records. Only then does it `Store::insert`, so it never
   refuses after storing. It raises `Alert::Equivocation` on `Equivocation`.
   - It checks **no authority**.
   - A refused version is not stored.
5. **RolledBack** (authenticated) is raised only when all of these hold for an admitted
   version: `W` is this writer, its KeyLocator Name is the signer's key, its `O_WSEQ` digest is
   this key's, and its signature verifies with `own_ed25519`.
   - It calls `LocalLedger::seen` (L8): at `seen` ≥ the stream's next position, `R ≥ seen + 64`
     and `last` are written at once (synced by the next `reserve`), reservations `last`
     passed close, and it raises `Alert::RolledBack`. A jump past `R + 2^32` still moves `R`.
   - A rollback that lands while the signer works makes `signed` refuse; `put` reserves and
     signs again above `seen` (the discarded signature is never stored).
6. **`value`**:
   - The envelope is the first held copy at `v`'s Name whose `VersionDigest` checks; other
     copies are passed over. With none: with `net`, it is fetched; offline, a mismatching
     copy is `BadDigest`, a forgotten one `RetryLater` 1, none `RetryLater` 3.
   - Inline values come from the envelope.
   - A blob is joined from the store:
     - every piece is checked against its parent's digest;
     - the root is checked against `O_BLOB.root`;
     - the payload is checked against `O_BLOB`'s payload digest, hashed as it is joined (one
       pass).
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
    failed sync; otherwise the ledger syncs, writes `clean`, syncs.

## 7. Reasons

Each refusal is an `ndn_refusal::Refused` whose `why` names what was wrong and what to do.

| Reason | Class, n | Why (as the crate says it) |
|---|---|---|
| not a Data, or an application Nack | `FixRequest` 1 | only a signed Data packet (not a Nack) is stored or served |
| name under `/localhost`, or under `/localhop` asked of the network | `FixRequest` 2 | those names are this host's own, and this store keeps its records there; use a name outside them |
| `BadDigest` | `FixRequest` 3 | the VersionDigest is not the SHA-256 of the object prefix and Content: altered or misnamed; fetch it again from another holder |
| `BadKind` | `FixRequest` 4 | the keyword disagrees with `O_KIND`; refuse the version |
| malformed `OBJECT` or version Name, a piece of the wrong shape | `FixRequest` 5 | the packet is not a well-formed object version; refuse it |
| readable or unknown-origin id on a sealed version | `FixRequest` 6 | a sealed version is named by an opaque random root only |
| `put_many` over its bounds, value > 64 MiB | `FixRequest` 7 | split the work into smaller batches or smaller values |
| unknown critical field or reserved kind | `Upgrade` 1 | the writer is newer than this software |
| `Forgotten` | `RetryLater` 1 | forgotten here; fetch it again from another holder |
| fetch timed out, Nacked, or nobody answered | `RetryLater` 2 | the network has no way to it now, or the wait ended; try again later, or ask another device that holds it |
| value incomplete, offline | `RetryLater` 3 | a piece is not held; try again with a network |
| store record unreadable, sync failed (sticky), random source failed | `FixLocal` 1 | restore the store from a copy / repair the storage and reopen |
| stored piece damaged, no network | `FixLocal` 2 | read the value again with a network to replace it |
| a second writer on one store | `FixLocal` 3 | use the `Objects` already open |
| draft's stream ≠ its claim's (L1) | `FixRequest` 32 | claim the stream of this key and this policy's pid |
| reservation `n` outside 1..=64 | `FixRequest` 33 | reserve 1 to 64 |
| `signed` version that does not verify, of another signer digest, lane or `pid`, outside an open reservation, not above `last`, or with another `WPREV` | `FixRequest` 35 | sign only at a reserved position above the last, with the reservation's `WPREV` |
| a value in clear for a collection for few | `RetryLater` 4 | its list of readers isn't here yet; wait for it, then seal the value |
| all lanes of a (key, `pid`) live | `RetryLater` 34 | retry once a writer releases one |
| 16 live claims, each with an open reservation | `RetryLater` 35 | sign or release one |
| 4 open reservations of a claim | `RetryLater` 36 | sign them or release the claim |
| claim lapsed (epoch or instance) | `FixLocal` 32 | claim again |
| stream exhausted at 2^63 | `FixLocal` 33 | claim a new lane |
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
- **R3-ledger.** `put` stores a blob's pieces before it records the signed version, so a
  replayed version is whole; a kill between them leaves unreferenced pieces, which a forget
  of the version Name does not reach. A replayed stream (its `pend/` records reach its
  `last`) keeps `WPREV` after an unclean open; a power loss that took a later `signed`
  record together with every later store write is not told apart from a kill there.
- **Blocking reads.** `DataStore` reads and `apply` are synchronous. `serve`, `value` and
  `admit` call them on the calling task; only `sync` is moved off it (`spawn_blocking`).

## 9. Tests

Unit tests, written first and seen failing:

- st1–st7 (store);
- pc1 (pieces);
- w1–w5 (wire, digest, kind, sealed ids, parents);
- p1–p6 (put, failed sync, `put_many`, `RolledBack`, concurrency and one writer, damaged
  piece and `Net` over an in-process face), p9 (never in clear);
- lg1–lg14, lc1–lc8 (the ledger, SHAPES-DATA-CORE §13.3; `src/tests/ledger*.rs`);
- or1–or3 (`src/tests/retention.rs`, SHAPES-DATA-CORE §13.4: `Heads` and holders,
  `reserve_sealed_root`, rule 4's read order under a hooked `DataStore` racing `forget`
  and re-insert at every read and in 1,000 random interleavings);
- no1–no3 (`src/tests/held.rs`, SHAPES-DATA-CORE §13.5: held copies, their asks beside hold
  proofs' — one handler for both in `ndn-access`'s `src/tests/held.rs` —, a Nack, sources);
- c1 (`tests/corpus`, frozen envelopes under a fixed Ed25519 key; 42-octet `O_WSEQ` since
  stage 3).

Conformance ob1–ob10, fng1, fng2 and fng4 run in ndn-sim's `ndn-data-conformance`
(`Objects` beside `Spaces`).

## Store cost

Measured by ndn-sim's `store_cost` binary (`ndn-data-conformance`, release, 200 rounds,
interleaved round robin) on an AMD EPYC 7532 (64 threads), before and after the change below in
one session, under load from other builds: loadavg 48.22 / 40.91 / 32.80 → 47.25 / 40.94 / 32.90
for the first run, 29.39 / 46.42 / 43.07 → 29.44 / 46.15 / 43.00 for the second. The load
moved between the runs, so compare each run's ndn-object with its heap. Medians and p99 in µs;
the p99 under this load is noisy, judge by medians.

| Store | Operation | Before: median | p99 | After: median | p99 |
|---|---|---:|---:|---:|---:|
| MemoryStore | `Store::insert` + `fetch` by name, 1 KiB Data (signed before timing) | 21.7 | 48.3 | 10.2 | 25.3 |
| MemoryStore | `Objects::put` + `value`, 1 KiB (inline) | 101.5 | 176.7 | 61.5 | 119.6 |
| MemoryStore | heap `put` + `kept`, 1 KiB inline (`durable: Some(false)`) | 120.1 | 212.9 | 71.8 | 147.8 |
| MemoryStore | `Objects::put` + `value`, 1 MiB (pieces) | 6,918.2 | 23,015.0 | 5,857.1 | 16,156.6 |
| MemoryStore | heap `put` + `kept`, 1 MiB blob | 3,865.7 | 10,328.1 | 3,282.7 | 7,193.3 |
| fjall | `Store::insert` + `fetch`, 1 KiB | 127.0 | 341.9 | 45.7 | 138.4 |
| fjall | `Objects::put` + `value`, 1 KiB | 137.6 | 280.9 | 88.8 | 206.5 |
| fjall | heap `put` + `kept`, 1 KiB | 159.3 | 278.9 | 95.1 | 299.6 |
| fjall | `Objects::put` + `value`, 1 MiB | 10,177.1 | 23,141.0 | 8,416.3 | 31,363.2 |
| fjall | heap `put` + `kept`, 1 MiB | 5,850.3 | 13,156.2 | 4,741.7 | 8,270.1 |

At 1 KiB ndn-object is below heap. At 1 MiB it costs about 1.8× heap, before and after
(MemoryStore 1.79× → 1.78×, fjall 1.74× → 1.77×, within the noise).

Profile of 1 MiB, by phase (a throwaway harness, medians in µs, MemoryStore / fjall):

- `put`: the cut, 2,400–3,950 / 2,600; of it the payload SHA-256 670, 257 DigestSha256
  signatures ≈ 1,100 (their SHA-256 ≈ 700), 257 implicit digests 700, and on MemoryStore
  ≈ 300 page faults for the retained wires. Envelope encode, sign and reserve: 150. The one
  `apply`: 1,300 / 5,000; of it 257 `at/` reads 260 / 480, 257 `at/` writes 410 / 820, the
  piece writes 310 / 2,950.
- `value`: envelope 20 / 45; the join (257 reads, a digest check per piece, the copy out)
  2,250 / 2,100; the payload check 700 before, folded into the join after (saving ≈ 50, the
  second pass over memory; the hashing stays).

The difference from heap is work this specification requires and heap's blob does not do.
`put` hashes the payload three times (the payload SHA-256 that names the pieces, then each
piece's signature and implicit digest), heap's twice. `value` hashes it twice (each piece's
digest, the payload digest `O_BLOB` names), heap's `kept` once. Those two passes are ≈ 1.35
ms. The per-piece copy list (`at/`, Store rule 2) adds ≈ 0.7 ms on MemoryStore and ≈ 1.3 ms
on fjall.

None of it is dropped:

- The payload check is not implied by the piece digests: a writer can sign an `O_BLOB`
  whose payload digest disagrees with its own tree.
- The naming hash is needed before the first chunk is encoded.
- A piece Name can hold other contents (`insert` admits any Data), so its arrival list
  stays.

### Stage 3: `m1`, the real write path

Measured by ndn-sim's `store_cost` (stage 3 commit 8) over ndn-rs `b035d4ed` (after the
review fixes, memoized authority): release, 200 rounds, interleaved round robin, on an AMD
EPYC 7532 32-Core Processor (64 threads, `lscpu`), loadavg 26.05 / 32.19 / 30.81 before,
25.82 / 31.94 / 30.74 after. Medians and p99 in µs; under this load judge by medians.

- **m1** is the real write path, timed as one sample: `Objects::put` (signing through
  `LocalSigner`, every version on one `LocalLedger` claim of the policy's stream, under an
  in-force version of the writer's own policy), `Policy::admit` of its wire, `Policy::judge`
  (`Valid`), `Policy::heads` of its object (it is the winner), `Objects::value`. Its parts
  are timed inside the same sample.
- **stage-2 path** is `Objects::put` + `value` on objects with no `Policy`: no admission,
  judge or heads. The ledger is in it (stage 2's inline reservation is gone).
- **ledger reserve** is `LocalLedger::reserve` of one position on a claim of its own, timed
  alone; `put` pays it once per version. The ledger's `signed` record is one `apply` inside
  `put`, not timed apart.
- **heap** is `Heap::put` (`durable: Some(false)`) + `kept`.

| Store | Size | heap put+kept | stage-2 path | m1 total | m1 put | m1 admit | m1 judge | m1 heads | m1 value |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| MemoryStore | 1 KiB | 84.1 / 173.6 | 116.6 / 202.7 | 633.5 / 962.8 | 107.3 / 182.5 | 228.9 / 392.2 | 215.4 / 315.6 | 68.3 / 92.7 | 7.3 / 13.3 |
| MemoryStore | 64 KiB | 271.9 / 454.2 | 423.0 / 703.1 | 897.0 / 1,302.5 | 286.1 / 445.8 | 207.1 / 329.6 | 203.5 / 325.1 | 66.9 / 126.4 | 122.0 / 168.2 |
| MemoryStore | 1 MiB | 3,295.9 / 11,676.8 | 5,910.8 / 16,681.7 | 6,432.9 / 14,320.3 | 3,505.5 / 11,796.2 | 216.7 / 380.7 | 208.5 / 412.0 | 68.1 / 87.5 | 2,416.8 / 3,205.4 |
| fjall | 1 KiB | 111.9 / 399.7 | 169.4 / 2,375.9 | 721.8 / 4,932.6 | 169.2 / 4,344.9 | 248.4 / 480.1 | 218.9 / 312.9 | 68.8 / 103.3 | 10.6 / 23.3 |
| fjall | 64 KiB | 371.5 / 596.0 | 600.7 / 11,357.2 | 1,092.9 / 5,268.8 | 427.2 / 4,521.0 | 228.9 / 413.9 | 208.6 / 407.3 | 68.0 / 87.3 | 154.8 / 214.9 |
| fjall | 1 MiB | 4,777.3 / 6,697.1 | 7,900.1 / 19,375.8 | 8,150.8 / 15,548.9 | 4,683.2 / 11,474.4 | 250.0 / 501.9 | 217.5 / 493.0 | 69.0 / 122.3 | 2,883.6 / 4,175.8 |

`ledger reserve`: MemoryStore 5.6 / 16.4, fjall 24.5 / 4,518.7 (the fjall p99 is consistent
with the synced write of a new `R`, one per 64 positions, under load; not profiled).
`Store::insert` + `fetch` of 1 KiB: MemoryStore 11.0 / 66.4, fjall 52.8 / 136.1.

Ratios to heap, medians:

| Store | Size | m1 total | stage-2 path | m1 put + value (no authority) |
|---|---|---:|---:|---:|
| MemoryStore | 1 KiB | 7.53× | 1.39× | 1.36× |
| MemoryStore | 64 KiB | 3.30× | 1.56× | 1.50× |
| MemoryStore | 1 MiB | 1.95× | 1.79× | 1.80× |
| fjall | 1 KiB | 6.45× | 1.51× | 1.61× |
| fjall | 64 KiB | 2.94× | 1.62× | 1.57× |
| fjall | 1 MiB | 1.71× | 1.65× | 1.58× |


**Stage 4, sealed m1** (`cd ndn-sim && cargo run --release -p ndn-data-conformance --bin
store_cost -- --rounds 100`; medians in µs, p99 in brackets; the machine was shared and
loaded, so the p99s are noisy):

| Store | Size | plain put+admit+judge+value | sealed seal+put+admit+open_value | seal | open_value |
|---|---|---:|---:|---:|---:|
| MemoryStore | 1 KiB | 234 (416) | 4,044 (7,646) | 2,464 | 1,304 |
| MemoryStore | 64 KiB | 503 (852) | 2,983 (7,125) | 1,248 | 1,343 |
| fjall | 1 KiB | 328 (709) | 1,805 (7,612) | 781 | 717 |
| fjall | 64 KiB | 684 (5,511) | 2,326 (2,908) | 776 | 906 |

Sealed overhead ≈ 2–4 ms vs 0.2–0.7 ms plain. Best guess (not profiled): per call, one
key-packet lookup, a judge of the key packet and of the list version (U2/U3) and one unwrap
(X25519 + HKDF + AEAD), in both `seal` and `open_value`. Not optimised now.

The authority's work (admit + judge + heads) is about 0.48–0.54 ms per version on both
stores, the same at every size; it dominates m1 at 1 KiB and 64 KiB. Heap's `put` + `kept`
does no per-version judge.

**Q5 (SHAPES-DATA-CORE §13.3) is open: the owner's decision.** The recommendation reads
"restate the gate, unless m1 shows 64 KiB above 1.5× heap". Evaluated: m1 at 64 KiB is 3.30×
(MemoryStore) and 2.94× (fjall) heap, above 1.5×, so the recommendation's own condition for
restating the gate does not hold. Most of that excess is the authority's fixed ≈ 0.5 ms, which
a piece redesign would not remove; the piece path alone (m1 put + value) is 1.50× and 1.57×.
Against the restated gate's "≤ 2× heap" for values over 64 KiB, m1 is inside at 1 MiB (1.95×,
1.71×) and outside at 64 KiB (3.30×, 2.94×). Until the owner decides, nothing outside ndn-sim
depends on the piece format.

#### After the policy-path pass (SHAPES-DATA-CORE §13.3a)

The table above is the before. After (ndn-rs `39646196`: held-context map with 4 shards,
memoised certificate-hop signatures, the judge reusing admission's step 2 at its trust
generation, `Objects::admit_authenticated`, and the review fix moving every key's
generation on a dropped certificate): same `store_cost`, release, 200 rounds, same machine
(AMD EPYC 7532, 64 threads), loadavg 6.93 / 8.51 / 8.55 before, 6.64 / 8.40 / 8.51 after.
The load is lower than the before run's; the phase profile (§13.3a) separates what the
changes removed from what the load did.

| Store | Size | heap put+kept | stage-2 path | m1 total | m1 put | m1 admit | m1 judge | m1 heads | m1 value |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| MemoryStore | 1 KiB | 68.0 / 146.6 | 115.7 / 174.3 | 242.4 / 545.6 | 103.0 / 220.0 | 105.7 / 245.0 | 17.6 / 44.6 | 6.8 / 16.0 | 6.8 / 15.4 |
| MemoryStore | 64 KiB | 259.7 / 347.0 | 417.7 / 579.3 | 513.8 / 899.0 | 282.6 / 401.0 | 90.2 / 197.2 | 13.2 / 40.0 | 6.2 / 10.5 | 119.4 / 169.4 |
| MemoryStore | 1 MiB | 3,233.7 / 10,450.1 | 5,740.0 / 13,653.9 | 5,949.4 / 12,773.8 | 3,449.3 / 9,615.4 | 96.5 / 215.1 | 15.0 / 57.3 | 6.8 / 15.7 | 2,366.9 / 3,680.7 |
| fjall | 1 KiB | 90.8 / 178.7 | 164.1 / 11,016.7 | 317.0 / 6,082.4 | 154.4 / 5,827.7 | 123.5 / 269.0 | 20.9 / 49.8 | 7.0 / 16.3 | 9.6 / 23.1 |
| fjall | 64 KiB | 354.5 / 515.1 | 587.2 / 7,175.2 | 711.9 / 5,153.9 | 414.8 / 4,641.5 | 111.3 / 228.2 | 17.6 / 72.3 | 6.6 / 16.0 | 152.7 / 203.5 |
| fjall | 1 MiB | 4,618.0 / 11,415.7 | 7,717.3 / 25,676.9 | 7,548.2 / 12,800.0 | 4,590.7 / 9,826.4 | 125.4 / 273.2 | 19.4 / 52.6 | 7.1 / 16.4 | 2,821.8 / 4,569.0 |

`ledger reserve`: MemoryStore 4.6 / 12.3, fjall 20.8 / 21,659.0. `Store::insert` + `fetch` of
1 KiB: MemoryStore 9.8 / 58.3, fjall 40.3 / 93.4.

Ratios to heap, medians, before → after:

| Store | Size | m1 total | stage-2 path | m1 put + value (no authority) |
|---|---|---:|---:|---:|
| MemoryStore | 1 KiB | 7.53× → 3.56× | 1.39× → 1.70× | 1.36× → 1.61× |
| MemoryStore | 64 KiB | 3.30× → 1.98× | 1.56× → 1.61× | 1.50× → 1.55× |
| MemoryStore | 1 MiB | 1.95× → 1.84× | 1.79× → 1.78× | 1.80× → 1.80× |
| fjall | 1 KiB | 6.45× → 3.49× | 1.51× → 1.81× | 1.61× → 1.81× |
| fjall | 64 KiB | 2.94× → 2.01× | 1.62× → 1.66× | 1.57× → 1.60× |
| fjall | 1 MiB | 1.71× → 1.63× | 1.65× → 1.67× | 1.58× → 1.61× |

The authority's work (admit + judge + heads) is now ≈ 0.11–0.15 ms per version (was
0.48–0.54 ms). 64 KiB is at ≈ 2× heap on both stores; 1 MiB did not regress. 1 KiB stays
≈ 3.5×: the floor there is one Ed25519 signature in `put` plus two verifications of it (the
ledger's `signed`, build note 14, and step 2 at admission), each a required check of a
different layer, against heap's one signature.
