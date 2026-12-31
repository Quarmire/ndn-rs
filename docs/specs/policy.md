# Policy (`ndn-policy`)

`ndn-policy` (refounding stage 3, M4) decides who may write an `ndn-object` object. A
**policy** is a chain of `pol` versions signed by one owner person `O`; each version names the
scope it governs, its full writer list and its complete standing removal set. Every other
version (`obj` and later data kinds, `acl`, `key`, `cap`) names the `pol` version it writes
under (`O_POLICY`), and `Policy::judge` decides it by the steps of §2 in order.

It depends on `ndn-object` (envelopes, store, `Objects::admitted_since`), `ndn-signer`
(`StreamLedger`, `StreamKey`), `ndn-security` (the validator's durable path, per-key
generations, stage 1c's suspect marks and records) and `ndn-refusal`. It depends on no part of
`ndn-heap` (`cargo tree -i ndn-heap -e all` shows no edge); the head rank (§7) and the cut
builder (§4) are copied from heap's §10.1 and `revocation.rs`, not shared. It builds for
wasm32 and never sends an Interest: anything missing is `Unproven { want }` and the caller
fetches it (`Objects::fetch`, then `Policy::admit`) and judges again.

The stream ledger (one writer per stream position, reservations, `WPREV`, the ticket) is
specified in [signer.md](signer.md) §4a (L1–L10) and [object.md](object.md) §6; this note uses
it by reference. The design and its reviews are SHAPES-DATA-CORE §13.3.

## 1. Wire

A `pol` version is an `ndn-object` version (`/<O>/32=pol/<pid>/162=<vd>`, `pid` = 16-octet
`ObjectRoot` ‖ 0+ readable components) whose value (`O_INLINE`, or `O_BLOB` pieces) is exactly
one `POLICY`. A `pol` version carries no `O_POLICY`; its parents are earlier `pol` versions of
the same `W` and oid (object.md). Its stream is (signing key digest, its own `pid`, lane).

Fields appear **in the table's order, not type-number order**. Odd numbers are critical, even
numbers reserved for additive skippable fields.

| Type | Name | Value |
|---|---|---|
| 0x08B1 | `POLICY` | exactly one per `pol` value, ≤ 1 MiB; ≤ 1 MiB − 1,024 octets once its `P_CHECKPOINT` fields are left out |
| 0x08B3 | `P_SCOPE` | 1–64. A Name TLV-VALUE: an oid prefix (`ObjectRoot` then readable components); empty = every oid |
| 0x08B5 | `P_WRITER` | 0–1,024, sorted by person, no duplicate, never `O`. Name TLV (person) ‖ role u8 = 2 (`writer`); another role → `Upgrade` 32 |
| 0x08B7 | `P_ACL` | 0–1. A Name TLV-VALUE: a list version `/<O>/32=acl/<lid>/162=<vd>` (no readable component) whose `W` is the policy's `O`; else `FixRequest` 36 at admission |
| 0x08B9 | `P_REMOVE` | 0–256, sorted by (person, `rid`), no duplicate, never `O`. Name TLV (person) ‖ `rid` 16 ‖ 0–64 `CUT`. The version's complete standing removal set |
| 0x08BB | `P_READMIT` | 0–256, sorted by (person, `rid`), no duplicate. Name TLV (person) ‖ `rid` 16 ‖ 0–256 × `FROM` (key digest 32 ‖ lane u16 ‖ wseq u64). Lifts the entry (person, `rid`) of the same version, forward only |
| 0x08BD | `P_KEEP` | 0–1. k u8 (1–8) ‖ proof validity s u32 ‖ flags u8 (bit 0 disposable). Merged by P2 (§3) |
| 0x08AF | `P_CHECKPOINT` | 0–16, after `P_KEEP`, sorted, no duplicate. Revoked key digest 32 ‖ `bound` u64 (ms). Written only by `ratify` (§6) |
| 0x08BF | `CUT` | key digest 32 ‖ lane u16 ‖ runs u16 (0–1,024) × (from u64 ‖ to u64; 1 ≤ from ≤ to; ascending, disjoint) ‖ tips u16 (0–256) × (wseq u64 ‖ signed-region SHA-256 32 ‖ Name TLV). The `pid` is the enclosing policy's; every tip's wseq lies in a run |

- Unknown even fields are skipped and kept; unknown odd → `Upgrade` 32.
- Out of order, over a count, a bound broken, trailing bytes, over either size limit, `O` in
  `P_WRITER` or `P_REMOVE`, or a person in `P_WRITER` with an entry the version does not lift
  → `FixRequest` 36. A `P_READMIT` naming no entry of its version → `FixRequest` 41.
- `O_WSEQ` (object.md) is 42 octets: signer key digest 32 ‖ lane u16 ‖ seq u64. Step 2 binds
  the digest to the key that verified the version.
- `create`, `change` and `ratify` refuse locally, before signing, what does not encode or what
  `judge` would refuse. The frozen corpus is `tests/corpus.rs` (c1).

**Identity.** A policy is `PolicyId { owner: O, pid }`: every `pol` version under
`/<O>/32=pol/<pid>` belongs to it, so two parentless versions with one `pid` are two heads of
one policy. A look-alike under another `W` is another policy and never counts for `O`'s.
Streams are keyed on `pid` without `W`, so a cut (by key digest) names a writer's streams across
policy versions.

## 2. Validity (`judge`, normative; the first failing step decides)

`judge(V)` for a held version `V` at `/<W>/32=<kw>/<oid>/<vd>` signed by key K:

1. **Decoded and authenticated before storage.** `Policy::admit` is the only admission path on
   a device running `ndn-policy`, for every kind. It decodes (`Objects`) and runs step 2
   before the copy is stored. A copy failing step 2 takes no copy slot; it goes to a 64-entry
   evidence ring (`Policy::evidence`). `AskOwner` 33/34 copies (a lagging context; they wait for
   the certificate their KeyLocator names too, since another one may mend them) and copies
   whose step 2 is `Unproven` wait in the **pending set** (4,096 copies, 64 MiB; 256 copies and
   4 MiB per `W` and per face) and are retried when the key's or context's generation moves
   (`Admitted::Pending`); a failed fetch they await drops them to the evidence ring
   (`Policy::fetch_failed`). A Name a pending judge or a hold awaits is pinned; since anyone's
   data can name a copy, pinned copies are protected only up to half of each quota (per `W`
   and per device, the oldest first). The oldest unprotected copy of a full quota goes
   first, and a copy nothing unprotected can make room for is refused `RetryLater` 32.
2. **Authentic signer** (`Trust::authenticate`, through `Validator::authenticate_durable`):
   the signature verifies under an anchored walk, K is certified under the context governing
   `W`, the schema permits K for the Name, and the signer digest in `O_WSEQ` equals K's
   `public_key_digest` (SHA-256 of the raw Ed25519 key; SPKI unwrapped at construction).
   Revocations and marks are not applied here (step 6). A key whose role the context lists in
   DataRequiresCut (every context made today lists every role) needs a certificate valid now:
   once its last one has ended it passes no version, held or new, until it is renewed, or its
   key is revoked with a cut (then the cut decides alone, whatever the clock says), or a
   removal of its writer keeps the version (§4a). A key of any other role stays good after its
   certificate ended.
   **It decides only on authentic certificates:** each one it used is an anchor's, one vouched
   for, or one signed, up to such a one, by issuers the context lets certify it
   ([trust-context.md](trust-context.md) §6.8). Else, and with no certificate held, the
   version is `Unproven` and waits for the certificate its KeyLocator names, whatever error the
   walk met: anyone can serve a certificate that causes any of them.
   Failures: bad signature, or a chain that ends at a self-signed
   key no held context anchors, cycles or runs too deep `FixRequest` 37; digest mismatch, a
   non-Ed25519 or a non-signing key `FixRequest` 46; a revoked issuer, or a lapsed or
   suspected key, `AskOwner` 38; no held context certifies the key, or its namespace is not
   adopted or has no anchor here, `AskOwner` 33; schema refuses
   `AskOwner` 34. Only 33 and 34 wait as lagging. ndf_7 gate: when `W` is a self-certifying
   namespace not held and a held in-force `pol` version lists `W` as a writer, or removes `W`
   with a cut that has tips, `judge` of an unheld `V` (and a pending copy) wants
   `<W>/32=trust-context/v=1` and `<W>/32=trust-context/32=metadata`
   first, adopted by name from the genesis; otherwise nothing of `W` is wanted.
3. **Own namespace.** `Signer.person` = `W`, else `FixRequest` 38. A `pol`, `acl`, `key` or `cap`
   version, or a device's address (kind 18), whose writer or signer is not `O`, the owner of the policy it names, is refused 43 at
   admission (step 5's rule, before storage): it could only fill the store and move the
   authority (§7a).
4. **Policy reference** (non-`pol`): `O_POLICY` names `Pv`; `p` = (`Pv`'s `W`, `pid`). During
   the hold (§6) → `Unproven { want: the listed Names not yet held }`. `Pv` unheld (and not a
   verified Name), or its body in pieces not read → `Unproven { want: [Pv] }`; `Pv` undecided
   at its own step 2 → `Unproven` for what `Pv` waits for. `Pv` in force (A1): the reference set
   is {`Pv`}.
   `Pv` authenticated as `O` by a key now revoked (held, tombstoned or verified): the reference
   set is `policy_heads(p)` (D3.10; empty → `AskOwner` 35). Otherwise `AskOwner` 35. For
   data kinds only, the scope of `Pv` (under D3.10 the union of the heads' scopes) must
   cover the oid, else `AskOwner` 36; `acl` and `key` versions are bound to their policy by
   `P_ACL` (D4.2), so their `lid` needs no scope.
5. **Who may sign this kind.** Data: `W` = `O` or `W` ∈ `P_WRITER` of a member of the
   reference set; under D3.10 also a person no head lists but a head removes, only for a
   version a cut of that entry passes; else `AskOwner` 37. `acl`, `key`, `cap`, `pol`, kind 18:
   `W` = `O`, else `FixRequest` 43. Siblings' lists never add a writer.
6. **Stream position** (`s` = (K's digest, `pid`, lane), `w` = `WSEQ`):
   - `WPREV`, when held, resolves among copies that verify under K; it must be a version of `s`
     at a lower `WSEQ`, else `FixRequest` 39 and `PolicyAlert::BadChain`.
   - **Key revocation** (every source, §5): a data version must be in `exact` or pass a cut
     naming `s` (C2); a `pol`, `acl`, `key` or `cap` version of a revoked key is refused. Every
     revoking source must pass, else `AskOwner` 38; an unreadable source → `FixLocal` 34.
   - **Sticky removal** (data): S2, else `AskOwner` 39.
   - A proof walk needing an unheld envelope → `Unproven { want }` (C3).
7. **`pol` versions** are `Valid` iff steps 1–3, 5 and 6 (`WPREV`, key revocation) pass and
   D3.4 holds against their held parents that pass the same steps (one level).
8. **Sealed values (J1, data kinds).** (1) `V` plain while `Pv` has a `P_ACL` (under D3.10
   `Pv`'s own, from its body or tombstone; a `Pv` known only as a verified Name: any head's)
   → `AskOwner` 42. The named `Pv` is read, never later heads, so plain history from before
   a list stays valid; but where the policy id says that it is for few (object.md §6, "Never in
   clear"), `V` plain is `AskOwner` 42 whatever `Pv` says. (2) Sealed with `ACL_REF` `A`: `A`
   must be a list version of the policy's `O`, else `FixRequest` 48. (3) A member of the
   reference set (under D3.10 the
   heads and `Pv`'s own; a verified-only `Pv` gives the heads' alone) has `P_ACL` = `A`;
   none has a `P_ACL` → `AskOwner` 41, else `AskOwner` 40 (`OldList`). A list that under D3.10
   `Pv` alone names is a member only if that list version counts: its key isn't revoked, or it
   keeps its body by A4 (recorded here before its key's bound, listed by the revocation's cut, or
   named by an authenticated reference). Else a thief's list, which nobody can open, would hide
   what stood before. While it isn't held: `Unproven`, and it is wanted. Otherwise J1 reads Names
   only (and one stored `P_ACL`), and fetches nothing.

**Cache.** `Valid` and `Refused` are cached per Name, keyed on the trust and source generations
of the signing key and of the key of the list `V` is sealed for, the policy's authority
generation, the stream's generation, the Names the verdict awaited, and the earliest validity
deadline (`Trust::recheck_at`). `Unproven` is never cached. A verdict is a pure function of the
held set, trust and source state and the clock.

## 2a. What `refresh` judges

`refresh` indexes what this device stored itself, retries the pending set, and judges what can
have changed: a version just stored, and a held one when an event of its row comes. Three
events hold for every row but the last: its key's generation moved (an adoption moves every
key's), its policy's authority moved, and the first call after `open`. What a version waits for
is one index in memory from Name to waiting versions, one set per stream where a cut's walk
stopped. Call it after an arrival, and again at `next_edge()`: the next time the clock alone may
change a verdict, or now while something waits for no Name.

| Why it doesn't count, or may stop counting | Judged again when | Fetched by |
|---|---|---|
| `Unproven`: a hold | its last listed Name is held with its value, tombstoned or verified | `wanted` |
| its `Pv` not held | that Name is stored or verified | `wanted` |
| its `Pv` undecided, or its body not read | that changes (it moves the authority) | `wanted` |
| step 2 undecided, or refused 33 or 34 | `fetched` of the KeyLocator's certificate; an adoption | `wanted` |
| a cut's walk stopped at Names not held, the budget spent or not | a copy at any of them is stored | `wanted`, but not once the budget is spent |
| a cut's walk took 65,536 steps | the next `refresh` | nobody |
| a `pol` value in pieces | its envelope is admitted again, once its pieces are held | `wanted`, by its own Name |
| its envelope gone from the store, not forgotten by the person | it is stored again | `wanted` |
| a pending copy | as its row above; after the step cap the next `refresh`; one of an ended key pending in a hold, at the hold's end | `wanted` |
| stored by this device, not indexed (step 2 not passed, for no final reason) | as for step 2 or a lapse; the saved `cursor` stays before it | `wanted` |
| `Refused` 38: certificate ended or not valid yet, or its issuer revoked | the clock passes the edge; `fetched` of its certificate; its key revoked with a cut; a removal of its writer | `wanted`, unless not valid yet |
| 38, 39: key revoked or marked, writer removed, outside the cut | another copy at a tip's Name, or one the marked key's record lists, is stored; a mark lifted | nobody |
| 35–37, 40–42, and a `pol` version refused 34 | the authority moves | nobody |
| `FixLocal` 1, 34 | the person repairs it and opens again; the saved `cursor` stays before a stored version that could not be read | nobody |
| `Valid` with a `WPREV` not held | a copy at that Name is stored | `wanted` |
| final: `FixRequest` 1–6, 36, 37, 39, 41, 43, 46, 48; `Upgrade` | never, but once after `open` | nobody |

- **`wanted(p)`**, as the last `refresh` left it: every Name a held manifest lists, first; then
  `<O>/32=trust-context` if an in-force checkpoint names a key no source revokes here (a
  revocation exists that this device lacks); then ≤ 64 Names per writer, writers in turn, each
  with the writer to charge; pending copies, which anyone can make in a writer's name, take at
  most half of them. The caller tells versions, certificates and contexts apart by
  shape. A `WPREV` under another writer is never asked for.
- **`fetched(name)`**: a certificate (by the KeyLocator's Name it was asked for) or a context
  came; what waits for it is judged. An unverified certificate moves no generation, so only
  this call wakes them. `fetch_failed` is its counterpart.
- **`take_changed()`**: (`p`, root ‖ readable) of every version, of any kind, that became valid
  or stopped being valid, each once; ≤ 4,096, past which, and at the first call after `open`,
  `Changed::All`: read everything again from `held_data(p)`. Read the heads; it says no more.
- **`refresh` opens no merge** (A2).

## 3. Authority (rules A)

- **A1 In force.** A `pol` version of `p` is in force iff some held copy at its Name is `Valid`
  (step 7). No ancestor is walked, no root sought; an unheld parent never withholds anything.
- **A2 Heads.** `policy_heads(p)` = in-force versions no in-force version of `p` names as
  parent. A version **may be merged** that this device signed, or that it admitted before a
  fresh fetch of `O`'s trust context began. The host takes `fetching()` as it starts that fetch
  (MustBeFresh) and gives it back with the version answered: `refreshed(O, &began, version)`
  opens the merge for them only when that is the version held. A failed or older answer opens
  nothing, nor does `refresh`, and what came during the fetch waits for the next one: a thief's
  version admitted by a device that has not heard of the revocation is not merged for that
  alone. What a fetch opened stays open across restarts, while the context held is no older than
  the one it answered. **On `O`'s root device**, where new versions of the context are made, the
  host calls `refreshed` with the version it holds. **Any other host** must fetch past its own
  publisher and caches, or the device answers itself and the gate protects nothing.
  `change` merges, in canonical Name order, ≤ 8 versions that fit one, which carries every removal
  of each byte for byte (two that differ in one entry stay beside each other): the newest in-force
  ones that may be merged, those no other such version comes after, and every head that may be: one
  left out would stay a head for good. A head that may not be merged so
  holds back no change: the new version goes below it, to what it was made from, and stands
  beside it with nothing of it; removals count at once, and a change after the next fetch merges
  both. Only when no version may be merged and one is in force or may come to be (on hold, step 2
  not decided, or refused only for its certificate) is `change` refused `RetryLater` 38, as on a
  new device before its first fetch: a version made then would carry nothing of theirs. Heads
  signed by a key marked when admitted after the mark are never merged; while a checkpoint for K
  is held, `change` never names a K-signed parent. **P1:** parents naming
  different `P_ACL`s (a missing one counts as different) need a `P_ACL` naming a held list
  version that reaches every one through `O_PARENT` edges of held versions of the same list
  (≥ 1 step, ≤ 64), else `FixRequest` 49 (call `change_list`). **P2:** a merge's (and a
  checkpoint's) `P_KEEP` is disposable only if every parent's is, k the largest, s the
  smallest; absent counts as k 1, s 600, not disposable. Only `ratify` names a
  parent signed by a marked or revoked key. On the root device, the **root report** flags every
  in-force version with an ancestor signed by a checkpointed key outside `Kpre`
  (`PolicyAlert::Tainted`, `refresh` returns the undismissed ones, `dismiss` clears one); it
  never signs.
- **A3 Standing removals.** `R(p)` = (head, entry) for every in-force head and each of its
  `P_REMOVE` entries, with that head's readmit. Any pair refuses (S2). A version carries its
  complete set (D3.4: dropping a writer needs a removal; a parent's entries are carried
  byte-identical), so heads alone are read. Removal is by `O` only; `P_READMIT` is forward
  only.
- **A4 Bounds.** Per version as on the wire; ≤ 256 removals per head ever (`change` refuses a
  257th, `FixRequest` 36; merges that would exceed it stay apart). Per (`O`, `pid`) ≤ 65,536
  full `pol` envelopes of keys unrevoked now, beyond → `RetryLater` 32 (exempt: manifest Names
  and the root's own `ratify` output). A revoked key's `pol`, `acl` and `key` envelopes become
  **tombstones** (≤ 65,536 per (`O`, key) for each kind apart, so a key-packet flood never
  evicts a `pol` tombstone), past that a **verified-Name set** of 4,096 per (`O`, key, kind),
  oldest out (manifest Names never evicted; awaited Names pinned, ≤ 4,096 pins). Conversion
  forgets every held copy; a re-sent copy of a tombstoned Name stays a tombstone (no second
  count), but for a `pol` that rules of an unrevoked key name, directly or through others, also
  while that key's new certificate is on its way: its packet
  stays, and is given to whoever asks for it by name, for a new device has to judge by it what was
  written under it. It goes with the last of these. If the revocation came before them, the packet
  is asked for (`wanted`) once they are here, if held data was written by it, and kept. It is never
  in force. One that nobody vouches for, a thief's perhaps, is kept for nobody, whatever was
  written by it: a device that hasn't heard of the revocation would take it.   A `pol` tombstone keeps its `P_ACL`
  (J1), and — only when converted from a body held before revocation, never for a version arriving
  already revoked — three facts about this device's own person: whether it named them as a writer,
  whether it had removed them, and whether it named a readers' list (`Policy::fallen_access`: what
  the newest rules that fell with a removed or lost device, lying over those in force, say of them;
  any removal among those fallen rules keeps `AskOwner`). A `pol` or `acl` envelope keeps its body
  when the key's revocation cut lists that copy's full Name in its exact list
  (SHAPES-DATA-CORE §13.4 RK6), at conversion and on admit; it stays out of force (K4) and
  step 4 resolves such a `pol` version as any held version of a revoked key. An `acl` envelope
  also keeps its body when this device recorded it before its key's mark, or when an
  authenticated reference names it (the `P_ACL` of an in-force version, or the `<A vd>` of a
  held in-force key packet), checked at every copy and conversion against what is in force
  once the revocation is held (never a version the revocation put out of force), so a
  tombstoned list's next copy is kept whole once a reference is held (`takes_again` says when to
  fetch it). At conversion a reference by a key that isn't revoked is enough, though its
  certificate is not here yet: after a recovery it comes later. Once a revoked key's
  `pol` or `acl` body is held, a further copy of that version is taken only if the cut lists
  that very copy; any other is `Tombstoned` and writes nothing. An `acl` or `key` version
  past the tombstone cap is refused as revoked (`AskOwner` 38), not asked for again.
  Every device whose key may sign `O`'s `pol` versions (admin and member devices, the root
  device among them, no guest) keeps the bodies of a key it marked, held at the mark, until a
  `done` record (one per `ratify` run and `p`) names that key for every policy `O` owns, then
  converts them (`acl` and `key` bodies after `reissued`; pre-bound `pol` bodies once a held
  cut of the key lists `pol` versions, i.e. RK6 is signed). Any of them may have to restate what
  a lost device changed: without the bodies the rules fell back to an older version, and whom
  that device had let go was in again. A key revoked but not marked there, or no longer marked,
  keeps no body. Data naming a tombstone or a verified Name is judged by D3.10.
- **A5 Memo.** Per policy: the in-force set, in-force child counts, `R(p)`, the hold state;
  updated in O(parents) per `pol` admission and per generation change of a key that signed one.
  The **authority generation** moves whenever any of these changes, or a `pol` version passes
  step 2 now or no longer (a revoked key's too: D3.10 judges by it), so a cached verdict never
  outlives the start of a hold.

## 4. Cuts (rules C)

- **C1 Shape** as the `CUT` row.
- **C2 Passing.** `V` at (s, w) passes cut `C` naming `s` iff `w` lies in a run of `C` and `V`
  is reached from a tip `T` with `T.wseq` in that run: `V` is `T` (same Name and signed-region
  digest), or `V` is a data version reached by `WPREV` from `T` through held envelopes of `s`,
  each step to a strictly lower `WSEQ`. `pol`, `acl`, `key`, `cap` versions of a revoked key
  never pass a cut or `exact`.
- **C3 Walk.** By Name within one stream; never follows `O_PARENT`; stops at an absent `WPREV`.
  Links resolve through any held envelope. A per-stream chain index (durable) records which tips
  reach each envelope, from the tip down as the walk goes: the next walk of the tip goes on from
  the lowest, stops at a link another tip of the same run has reached, and counts only newly
  reached links as steps. At a tip's own Name its digest decides, whatever the index says; while
  another copy is held there, the tip's own is awaited, and once it comes its digest is recorded
  even if the store holds its four copies of that Name. An unheld link → `Unproven { want: [it] }`
  (every tip's, ≤ 4 told). Budget: 256 unheld links per
  (cut, tip), then `Unproven { want: [], why: RetryLater 33 }` until the link the walk stopped
  at is held by any route, when the budget starts again. ≤ 65,536 new steps per `judge`, then
  the next `refresh` goes on.
- **C4 `removal_cut(p, person, bound)`.** The bound keeps versions at or below `bound.upto`
  per stream, and with `held_before_ms` only those stage 1c recorded before it, by Name and key
  digest (none of the person's versions here has such a record and no key of theirs has ended →
  `FixRequest` 42; neither `held_before_ms` nor `upto` → `FixRequest` 42). Only versions
  `judge` finds `Valid`, or refuses for their key's ended certificate alone (§4a), are kept.
  `RemovalCut.left_out` lists what is not kept though it may count: held versions still
  `Unproven`, or refused only until another certificate or context comes; `WPREV` Names not
  held; and, with `held_before_ms`, every version that would count and has no record at all, as
  what came as a held copy has none. The host looks first at what is still owed
  (ndn-notice's `Status.owed`), which no cut can know of, and shows the owner `left_out` and
  `dropped` before they sign. Of several
  copies at one Name it takes the one a standing removal's tip names. Per stream, kept data
  versions of the person under `p` that no other
  kept version names by `WPREV` are tips; runs = [1, tip wseq], coalesced. If the entry would
  break the wire bounds, tips are dropped lowest `WSEQ` first, then streams lowest key digest
  first; `RemovalCut.dropped` names them, and what is dropped is refused. It is reported and
  never refuses the removal: a writer must not make itself irremovable by writing much.
- **C5** `KeepPolicy` stays `Everything` in stage 3.

## 4a. What a removal keeps outlives the certificate

For a data version step 2 refuses for one reason only: its key's last certificate has ended (not
one not valid yet; the walk reports a lapse only once chain, schema and issuers held, and the
signer's digest and person are checked as for any copy).

1. **Judging.** Steps 3–8 run as for any version. It counts iff they pass and it passes a cut
   (C2, C3) of a `P_REMOVE` entry for its writer in a head of `p`, lifted or not; a walk that
   stops makes it `Unproven`; else `AskOwner` 38.
2. **Admission.** A copy of an ended key is stored only if it passes such a cut, walked as if it
   were held; a walk that stops makes it `Pending`; else it is refused 38 and not stored. So of
   an ended key the index holds nothing but what this device verified before the end by its own
   clock, what a cut keeps, and what ndn-object stored without this layer, which counts for
   nothing.
3. **A removal made after the end** needs no record of when a version was verified: a
   `held_before_ms` at or after the end is met by every held version; an earlier one asks for
   the record (42 without one). A person with an ended and a live key needs `upto`.
4. **Two removals at once** both bound it (S2). The way back is to readmit the narrower one
   `FROM` the next position; the person stays removed.

A thief of the ended key can add no content: a tip binds its version by Name and signed digest,
and each link below is named by the one above, whose Name fixes its content.

## 5. Sticky removal (rules S) and revocation sources (rules K)

- **S1** The in-force versions of `p` are a pure function of the held set; their removals are
  `R(p)`.
- **S2** For each (`h`, {`R`, `rid`, cuts}) ∈ `R(p)`, a data version by `R` naming any `Pv` of
  `p` is refused iff no cut of the entry passes it and `h`'s readmit does not lift it, whatever
  the relation of `Pv` to `h`. A removal whose cuts name no stream of K refuses all of K's
  streams. An `Unproven` walk leaves `V` `Unproven { why: Removed }`, never `Valid`.
- **S3 Readmit.** `P_READMIT {R, rid, FROM*}` in `h` lifts `h`'s entry for `V` iff `V`'s
  (stream, `WSEQ`) is at or above the `FROM` for its stream; a stream with no `FROM` is lifted
  from 1 only if no cut of the entry names it. It lifts nothing in another head.
- **S4 Unproven** arises only from authenticated references: `O_POLICY`, the hold's manifest
  Names, and the cut walk for the version being proven. An unheld `O_PARENT` never makes
  anything `Unproven`.
- **S5 `members(p)`** = the union of `P_WRITER` over the heads, minus persons with an entry some
  head does not lift (`removed`); `O` always. Empty during the hold.

`RevocationSource::revocation(signer, W)` answers `NotRevoked` or `Revoked { cuts, exact }`;
`generation(key_digest)` moves with its answer; `manifest(W)` lists, per revoked key of `W`,
the checkpoint Names of its revocation.

- **K1** A source answers by key Name and digest, from records about `W` only.
- **K2 `MarkRevocations`**: a marked key is revoked with cuts built from stage 1c's
  `cut_candidates` (held data envelopes grouped by stream; tips = candidates no other names by
  `WPREV`; runs [1, tip]); other non-`OBJECT` candidates go to `exact`; `pol`, `acl`, `key`,
  `cap` candidates nowhere. No record keeps nothing. If the context already revokes the key
  for `W`, K2 answers `NotRevoked` and the context's `exact` decides.
- **K3** `revocation_cut(key, bound)` returns K2's cuts for publication at pin 9.
- **K4 `ContextRevocations`**: a key the context governing `W` revokes is `Revoked { cuts: [],
  exact }`, by its Name, whatever public key is certified under it; `exact` is empty for another
  public key than the cut names (`CutKeyDigest`); the log-keyed `CutRange`/`CutTip` are not read
  until pin 9 (R3d). `exact` keeps the content of `pol` and `acl` versions (RK6), puts none in
  force, and names no data version: `check_cut_names` refuses one. `manifest(W)` = the `exact`
  Names under `/<W>/32=pol/`.
- **K5** Policy removals are not a revocation source; they are S2.
- **K6** Sources are kept apart, and all must pass.

## 6. Revoking one of `O`'s keys: the checkpoint (D3.9, D3.10)

Once a revocation of K is held (any source), no `pol`, `acl`, `key` or `cap` version signed by
K is in force. What K signed honestly survives only as content an unrevoked key restates in a
**checkpoint**: an in-force `pol` version carrying `P_CHECKPOINT`(K) and signed by a key outside
its own `P_CHECKPOINT` set. The revoke flow runs on `O`'s root device
([trust-context.md](trust-context.md) §3.3.12a): mark every key of the revocation, re-issue
K's recorded `acl`/`key`/`cap` heads, call `Policy::ratify(claim, p, keys with bounds)` for
every policy `O` owns (≤ 16 keys per run, more → `FixRequest` 47), then publish the
checkpoints and the revocation whose `exact` list carries every checkpoint top first (the
**manifest**).

`ratify` restates the heads (K-signed versions out of force) and `Kpre` (K's versions stage 1c
recorded before `bound(K)`): removals and readmits as their union, writers as their union minus
removed persons, scope from the first source, and of the lists the sources name the one that
supersedes the others, else the first (other lists in `not_adopted`): an older one may list a
reader dropped since, and a source without a list doesn't make the collection plain. `P_KEEP` by
P2. Every key must be marked on this device first (else `FixRequest` 47, naming the key). It
plans a tree of ≤ 8 parents per version; a version joins a group only if its union fits every
per-version bound (`FROM` ≤ 256 per readmit included) and carries each parent in `H` byte-identical (D3.4), so heads with
conflicting same-(person, rid) entries stay apart, and nothing `judge` would refuse is signed.
It signs the tree and returns `Ratified { checkpoints, not_adopted, tainted, record_full }`. It
re-signs nothing new: what is not restated is listed in `not_adopted` for an explicit `change`.

**The hold.** A device holding a context revocation whose manifest lists checkpoint Names under
`p` judges every non-`pol` version under `p` `Unproven { want: [the listed Names not yet held]
}` and reports nothing from `members(p)` and `heads(p, …)` until every listed Name is held,
tombstoned or verified. A `pol` version whose value isn't here yet counts as not held: nobody
can tell whom it lets go. Its end is recorded durably per (revocation, `p`). A mark alone starts
no hold; a revocation published without the flow lists nothing (R3e).

**Rules that nothing certifies any more.** After a recovery `O`'s context has another root, and
the lost device's certificate leads to none. Its rules would be `Unproven` for good, and with them
every value somebody else wrote under them. So for D3.10 alone rules of `O`'s of a **revoked** key
count as authenticated by `O` when no certificate shows it, if

- a rules version of the same policy has them as a parent that passed step 2 and whose key isn't
  revoked, or that itself came in this way (up to 4,096 versions back); or a head's `P_ACL` is that
  very list; or the revocation lists that very copy. Whoever signed that one had judged its
  parents, and their Names have the digest of their content;
- their KeyLocator names a key of `O`'s, and no certificate held for that key Name contradicts
  them: one at hand must certify the key they name, and the signature must verify under it.

A new device keeps such rules as a tombstone, marked as that. They are never in force, let
nobody in, lift no removal and end no hold; only the data that names them is judged with them, by
the heads. What nothing names yet waits in the pending set. What a thief signed with the lost key
after the loss is named by nobody else's rules, and stays out.

**D3.10.** Data naming a `Pv` of a key of `O`'s that is now revoked is judged against the in-force
heads (step 4), so a revoked key's policy version neither grants nor strands, if that `Pv` is named
as said above, or listed by the revocation. That its signature was good here while the key stood
decides nothing: a device that joins later can't know it, and all are to agree. `ratify` (D3.9)
names what stood before the loss. What others wrote under rules a thief made afterwards counts
nowhere, unless a device of `O`'s that hadn't heard of the loss built on them; `left_out(p, lost)`
says how many such versions there are. While a key is only marked, on one device, the rules that
device recorded before the mark count there as before.

## 7. Heads of an object (rules H)

`Policy::heads(p, oid) -> Heads { winner, all, missing_parents, omitted }` (`#[non_exhaustive]`),
with `oid` = `ObjectRoot` ‖ readable components.

- **H1** `valid` = held versions of the oid under `p` whose verdict is `Valid`, also those whose
  `Pv` a key signed that was revoked since (D3.10); a stranger's look-alike policy is another `p`
  (D3.8) and never adds to or hides `p`'s heads; one per Name,
  ranked by the highest signed-region digest of its copies. `heads` = `valid` minus every Name
  an `O_PARENT` of a valid version names. Only valid edges count; withdrawal restores parents.
- **H2 Order** (heap §10.1): rank = (signed-region SHA-256, device name in NDN canonical order,
  `WSEQ`), highest first; `winner` is the first. A pure function of `valid`, independent of
  arrival order and duplication. A display rule; never a merge.
- **H3 `all`**: heads in rank order, at most 256: first each writer's highest 8, then the rest
  by rank; `omitted` counts the heads left out.
- **H4 `missing_parents`**: Names named by `O_PARENT` of valid versions that are neither valid
  nor held and refused; at most 8 per writer (round robin over writers) and 64 in all.
- **H5 Cost.** Per (p, oid): the valid set, per Name the writers of valid versions naming it,
  the heads ordered by rank and the not-valid named Names per writer, updated on each verdict
  `judge` reaches in O(parents). A read judges each held version of the oid (cache hits when
  nothing moved) and assembles `Heads` in O(heads). `take_changed` (§2a) names the oids to read
  again. The valid set
  is memory only; a read after restart rebuilds it from the judged versions.
- **H6 `heads_at(p, oids)`**: the heads of several objects ranked together as if they were one
  (H2–H4 over all of them; each oid once, in any order), for whoever finds them at one path. This
  layer reads no value, so it can't tell a removed object: its caller leaves those out.

## 7a. Standing and authority

- **`stands(signer) -> until`**: whether a key may act now, whatever the policy, and until when: the
  first millisecond at which it no longer may (`u64::MAX`: no end is known). It needs all of:
  the key isn't marked on this device; no source revokes it; its person's context makes it an
  admin or member device's (`Trust::may_announce`); a certificate of that very public key, vouched
  for, is valid now; and so is one of each issuer up to an anchor of the context, none of them
  revoked. Of several chains the one that lasts longest counts. An issuer whose certificate isn't
  held may be a revoked one: so it refuses once the context revokes anything, and else counts as
  without an end. Refused: revoked, marked, an issuer revoked, a certificate ended `AskOwner` 38; no
  writing device `AskOwner` 34; a certificate missing `RetryLater` 37, naming it. For what a key
  signed and is kept, §2 and the cuts decide, not this.
- **`authority(p)`** is a counter that only rises, readable without a lock. It has moved when `admit`
  of a new `pol`, `acl` or `key` version of `p`, or of a body or copy of one not held before,
  returns, before anybody judged it, and after every
  judgement that changed which of these three kinds are in force or valid, or the hold. It
  never moves for a data version, nor for another policy's, nor for the same copy again; and nobody
  but `O` moves it, as those of anyone else are refused. So whoever keeps an answer about `p`
  (who may write, who may read) compares one number to know whether it may be another one; an answer
  read between two equal numbers is of one state. Revocations and marks have counters of their own
  (`Keyring::generation`, `SuspectMarks::epoch`). The generation by which verdicts are cached (A5) is
  another number: a list or a packet admitted judges no version again.
- **Durable before told.** A `pol` version of anybody's, and an `acl`, `key` or `cap` version
  this device signed, is indexed, so in the heads, the authority, `changes` and `take_changed`,
  and able to end a hold, only once the store has synced it, its value included where that
  travels in pieces: a device never takes back after a
  power loss what somebody acted on, a removal least of all. So a policy version of another
  device costs one sync. `open` syncs once, for what an earlier process left. `create`,
  `change` and `ratify` return once what they signed is durable, by one sync, and are refused
  (`FixLocal` 1) when that fails. When this device can't prove its own key just then, what they
  signed is durable and held back, and they are refused (`RetryLater` 37): it counts once the
  certificate or context is here, and is not to be signed again. A restart signs at new
  positions, as a position is durably reserved before it is used
  ([object.md](object.md), L3). Data is told of on this device at
  once, and elsewhere once it is durable: a notice is synced together with what it names
  ([notice.md](notice.md) §4), and nothing unsynced is served.
  The policy's own records are not synced: the index is read again from the store, but a power
  loss may take back the root report, the end of a hold and that a `ratify` run is done.
- **`changes()`** ticks whenever any policy's authority moved and whenever an object changed as
  `take_changed` tells it, whether anybody takes it or not. Several may share one tick.

## 7b. Somebody's value said again (rules BY)

Once a device is revoked, nothing it wrote counts, and what had been written over its versions
stands beside older values again. Whoever joins them (the data service of the revoked device's
person, [data-service.md](data-service.md)) signs the value that stood last once more. The version
`x` it signs has kind 17 and names the version `h` it repeats **first**. It is judged, counted
and ranked as any other. Its value is shown as `h`'s signer's only if all of this holds, else as
`x`'s signer's; the kind alone says nothing.

- **BY1** `h` is held, is of the same object and of kind 16, and counts now under this very policy.
- **BY2** Every other parent of `x` lies beneath `h`: it is reached from `h` along `O_PARENT`
  through held versions, whether they count or not; or it is itself of kind 17, names `h` first
  and fulfils BY2. (A version's name has the digest of its content, so what it names needs no
  signature looked at. More than eight parents make a row of such versions.)
- **BY3** No other head of the object has `h` beneath it, but versions of kind 17 of `h` that
  fulfil BY2. Else `h`'s signer wrote on.
- **BY4** The value is the same. That is for who reads values ([ndn-channel.md](ndn-channel.md) K7).
- **BY5** One answer looks at 4,096 versions at most, else it is no. It goes down from `h` only
  until all it asks for is found, not through the whole history. Answers are kept, 16,384 of
  them, until a version of the object comes, or begins or ceases to count; then `take_changed`
  tells the object, though its heads may be the same. `touched(p, oid)` has it told when
  something else came that BY4 needs.
- **BY6** Some other parent of `x`, held and not of kind 17, lies beneath `h`, and not through
  versions that count alone. That is the only reason to say anything again; without one a writer
  could repeat another's value to have it win over a third's.

`said_again(p, v)` answers with `h` and its signer for a `v` that stands. A version between that
never came proves nothing, so what is missing gives nobody another's name.

`torn(p, lost)` says before a revocation what it would undo: each head some of the keys `lost`
signed, and each other one that was built, through whatever is held, on versions that would stand
again. `Torn::anew` is what to sign in its place: over a lost head its value, by the signer as his
own; over anybody else's, or one that says another again, that value said again; both naming the
head and what lies beneath it, in a row of several versions when these are more than eight. Heads
nobody is about to lose are never named, so a conflict stays one. Nothing is to be signed where a
lost head only said again what stands by itself then.

## 8. API

```rust
impl Policy {
    // Replays the ledger's recorded own versions the store lost through `admit` (L7); a
    // record clears only once its version is stored, so a refused or pending one is retried
    // at the next open (its reason in `evidence`). Before that, versions stored and not indexed when
    // the process ended are indexed: when it returns the device knows what it signed, and no
    // call signs it again. The certificates of its own key must be found by `trust` by then; a
    // version not authenticated yet waits for `refresh`.
    pub async fn open(objects, records, trust, revocations) -> Result<Self, Refused>;
    pub async fn admit(&self, wire: Bytes) -> Result<Admitted, Refused>;  // the only entry
    pub async fn admit_from(&self, wire: Bytes, face: Option<u64>) -> Result<Admitted, Refused>;
    pub fn fetch_failed(&self, name: &Name);
    pub async fn judge(&self, v: &VersionName) -> Verdict;  // Valid | Refused | Unproven { want, why }
    pub async fn create(&self, claim, oid, body) -> Result<PolicyId, Refused>;
    pub async fn change(&self, claim, p, body) -> Result<VersionName, Refused>;
    pub async fn change_over(&self, claim, p, body, with: &[VersionName]) -> Result<VersionName, Refused>;  // `with`: lists and packets put for it and not admitted yet; synced and told of together
    pub async fn merge_base(&self, p) -> Result<(Vec<VersionName>, PolicyBody), Refused>;
    pub async fn ratify(&self, claim, p, revoking: &[([u8; 32], RecordBound)]) -> Result<Ratified, Refused>;
    pub async fn refresh(&self) -> Result<Vec<Tainted>, Refused>;                  // §2a
    pub fn next_edge(&self) -> Option<u64>;                                        // when to refresh at the latest (ms)
    pub fn wanted(&self, p) -> Vec<(Name, Option<Name>)>;                          // what to fetch, and the writer to charge
    pub fn known(&self, v: &VersionName) -> bool;                                  // held, tombstoned or a verified Name
    pub async fn fetched(&self, name: &Name);                                      // a certificate or context came
    pub fn take_changed(&self) -> Changed;                                         // All | These(Vec<(PolicyId, Name)>)
    pub fn authority(&self, p) -> Arc<AtomicU64>;                                  // §7a
    pub fn changes(&self) -> watch::Receiver<u64>;                                 // §7a
    pub fn queued_on(&self);                                                       // one tick more, of who fills a queue from take_changed
    pub fn stands(&self, s: &Signer) -> Result<u64, Refused>;                      // §7a
    pub fn fetching(&self) -> Fetching;                                            // A2: before a fresh fetch of O's context …
    pub fn refreshed(&self, owner: &Name, began: &Fetching, version: u64) -> bool; // … and once it answered
    pub fn dismiss(&self, version: &Name);
    pub async fn body(&self, v: &VersionName) -> Result<PolicyBody, Refused>;
    pub async fn policy_heads(&self, p) -> Result<Vec<VersionName>, Refused>;
    pub async fn heads(&self, p, oid: &Name) -> Result<Heads, Refused>;
    pub async fn heads_at(&self, p, oids: &[Name]) -> Result<Heads, Refused>;      // H6
    pub async fn members(&self, p) -> Result<Members, Refused>;
    pub async fn removed(&self, p) -> Result<BTreeSet<Name>, Refused>;  // members' `removed`, also during a hold
    pub fn signers(&self, p) -> Vec<Signer>;  // of its held versions, each key once
    // Whether `name` is the full name of a version of `p` held or kept as a tombstone, or of a piece of its value, with or
    // without an implicit digest: a few lookups in the index, no store read, no walk. False for a prefix, for another
    // policy's, and for what the store has and this layer never took.
    pub fn is_of(&self, p, name: &Name) -> bool;
    pub fn positions(&self, p, person: &Name) -> BTreeMap<StreamKey, u64>;  // their streams held here, the highest position of each
    pub fn copies(&self, name: &Name) -> Vec<[u8; 32]>;  // those taken here, by implicit digest
    pub async fn removal_cut(&self, p, person, bound: CutBound) -> Result<RemovalCut, Refused>;
    pub async fn revocation_cut(&self, key, bound: RecordBound) -> Result<Vec<Cut>, Refused>;
    pub fn take_alerts(&self) -> Vec<PolicyAlert>;          // ≤ 64
    pub fn evidence(&self) -> Vec<(Name, Refused)>;         // ≤ 64
    // Valid iff v is held with its body and passes steps 1–3 and 5 as O's acl or key
    // version (no revocation, no in-force test); else the step's refusal or Unproven { [v] }.
    pub async fn authenticated_owner(&self, v: &VersionName) -> Verdict;
    // The versions of `kind` stage 1c's record shows the key signed before `bound` (Kpre).
    pub fn recorded_kind(&self, key_digest: &[u8; 32], bound: RecordBound, kind: u64) -> Vec<Name>;
    pub fn reissued(&self, keys: &[[u8; 32]]) -> Result<(), Refused>;  // RK4 done (durable): the root's acl/key bodies of these marked keys, kept past ratify for reissue, become tombstones (A4)
    pub fn acl_of(&self, v: &VersionName) -> Option<Name>;  // the held pol version's P_ACL, from its body or tombstone (RK5's sources)
    pub async fn held_data(&self, p) -> Result<Vec<VersionName>, Refused>;  // held data-kind versions under p, sorted, from the index
    // A non-version packet's signer (a Data, or an Ed25519-signed Interest: its key's chain walked through held certificates, never fetched, to an anchor of the context governing the key's device — so that context certifies the key and an unverified certificate counts only once vouched for —, certificate valid now, context not revoking the key; no schema walk on the Interest's Name) and NotRevoked by every source; Unproven → RetryLater 37.
    pub async fn authenticate_packet(&self, wire: &Bytes) -> Result<Signer, Refused>;  // over Trust::authenticate_packet (hold proofs, ndn-access HP1)
    pub fn now_ms(&self) -> u64;  // the trust's clock (ndn-access's default for ask budgets and proof expiry)
}
```

`PolicyAlert` = `Equivocation`, `BadChain`, `Tainted` (root device only).
`Admitted` = `Stored`, `Tombstoned`, `Verified`, `Pending { want }`. `Trust` is implemented by
`ValidatorTrust` over the validator's durable path (`ValidatorTrust::new(validator, own key
Name, clock)`). A device is `O`'s **root device** iff its own key Name has
`KeyRole::ROOT_DEVICE` in `O`'s held trust context (`Trust::root_device(O)`; being an anchor
does not count, and no certificate cache is read). `Trust::may_announce(signer)` = the context
of its person lets the key sign that person's data versions: an admin or member device, never a
guest or a node. `Trust::certified_until(signer)` is `stands`' look at the certificates.
`Trust::marked(digest)` reads the durable
suspect mark's own digests (`SuspectMarks::suspected_digest`), so a restart keeps it. Records
(`records`, local, never served) live under
`/localhost/ndn-policy/<kind>/<Name TLV>`: `idx` (each held version or tombstone; one written
before it told a value in pieces is completed from its envelope at the next open), `vset` (the
verified-Name set), `tomb` (a tombstone counted against its (`O`, key, kind) cap; listed ones are
not), `chain` (the per-stream chain index), `held` (a hold ended), `flag` and
`tainted` (the root report), `done` (a `ratify` run done for a policy), `cursor` (the
`Objects::admitted_since` position before which everything is indexed or final), `gate` (per
owner, how far A2's gate is open, and the context version it was opened with). The verdict
cache and what versions wait for are in memory.

## 9. Reasons

`ndn-policy` and the stream ledger take numbers 32–63 in each class
([next-step.md](next-step.md) §6: numbers are global per class).

| Reason | Class, n |
|---|---|
| draft's stream ≠ claim (ledger) | `FixRequest` 32 |
| `n` out of 1..=64 (ledger) | `FixRequest` 33 |
| dropping a writer without a removal, or a parent's removal entry (D3.4) | `FixRequest` 34 |
| `signed` outside an open reservation, not above `last`, or a wrong `WPREV` (ledger) | `FixRequest` 35 |
| malformed `POLICY`/`CUT`, a bound broken, over a size limit | `FixRequest` 36 |
| signature does not verify | `FixRequest` 37 |
| writes outside its own namespace | `FixRequest` 38 |
| `WPREV` not a lower position of the same stream | `FixRequest` 39 |
| (retired: a policy is (`O`, `pid`)) | `FixRequest` 40 |
| `P_READMIT` naming no `P_REMOVE` entry of its version | `FixRequest` 41 |
| `removal_cut` bound unusable | `FixRequest` 42 |
| a `pol`, `acl`, `key` or `cap` version, or a device's address, not signed by the owner | `FixRequest` 43 |
| (retired: `ratify` reports tainted versions instead) | `FixRequest` 44 |
| (retired: the retroactive readmit is deferred to pin 9) | `FixRequest` 45 |
| signer digest in `O_WSEQ` ≠ the verifying key, or not Ed25519 | `FixRequest` 46 |
| `ratify` with more than 16 keys, its own key, or a key not marked | `FixRequest` 47 |
| `ACL_REF` not a list version of the policy's owner (J1) | `FixRequest` 48 |
| a merge of heads naming different lists without a list that supersedes them (P1) | `FixRequest` 49 |
| unknown critical field or role | `Upgrade` 32 |
| policy at its storage cap | `RetryLater` 32 |
| proof fetch budget spent (in `Unproven.why`) | `RetryLater` 33 |
| all lanes live (ledger) | `RetryLater` 34 |
| 16 live claims for this instance (ledger) | `RetryLater` 35 |
| 4 open reservations (ledger) | `RetryLater` 36 |
| a packet's signer, or that a key stands, not provable yet (`authenticate_packet`, `stands`; names what to fetch) | `RetryLater` 37 |
| `change` while versions of the policy are or may come in force and none may be merged (A2) | `RetryLater` 38 |
| `removal_cut` while the policy is on hold: no version of the person is decided, and the cut would keep none (C4) | `RetryLater` 39 |
| claim lapsed (ledger) | `FixLocal` 32 |
| stream exhausted (ledger) | `FixLocal` 33 |
| revocation source unreadable | `FixLocal` 34 |
| key not of `W`'s context | `AskOwner` 33 |
| schema refuses the key for the Name, or lets it write nothing of its person's (`stands`) | `AskOwner` 34 |
| named policy version not in force | `AskOwner` 35 |
| oid outside the policy's scope | `AskOwner` 36 |
| not a writer | `AskOwner` 37 |
| key revoked, position outside its cut; a key that doesn't stand | `AskOwner` 38 |
| writer removed, position outside the cut | `AskOwner` 39 |
| sealed under a list the policy does not name (`OldList`, J1) | `AskOwner` 40 |
| sealed under a policy with no list (J1) | `AskOwner` 41 |
| a plain value under a sealed policy (J1) | `AskOwner` 42 |

## 10. Residuals (stated)

- R3b a power loss before a sync states a gap (ledger L5).
- R3c a cut too large for the wire drops the lowest tips, then streams; what it drops is refused.
- R3d `ContextRevocations` reads only `exact` until pin 9.
- R3e verdicts, `members()` and `heads` are the holder's view. A removal stands once the device
  holds any head carrying it; a fetch-latency window remains for removals it has not heard of
  (`take_changed` reports what a later arrival withdraws). A revocation with a manifest
  freezes each listed policy until the listed Names are held (fail-closed); one published
  without the flow leaves the revoked key's restated content out of force until `ratify` runs
  (fail-open for those removals in that gap).
- R3f the forwarder's suspect gate still refuses to forward honest pre-mark versions K2 accepts.
- R3g scope narrowing and `P_ACL` changes are not sticky.
- R3j a version reached by `WPREV` from a recorded tip passes K2 without having been held
  before the mark.
- R3k the durable path checks validity periods only for DataRequiresCut roles.
- R3l a K-signed version recorded before the bound is restated like `O`'s own; an unrevoked
  key's merge of a thief head stays in force, and the root report lists it.
- R3m one person governs a policy.
- R3n ≤ 256 removals per head in a policy's life and ≤ 65,536 full envelopes of unrevoked keys
  per policy; past either the person starts a new policy.
- R3o no retroactive readmit before pin 9.
- R3p honest K content the root device did not record before the bound is listed in
  `not_adopted`, not restated.
- R3q a key's `pol` envelopes are kept in full until a revocation of it is held.
- R3r thief removals signed before the mark are permanent once an honest merge carries them.
- R3s manifest Names count against the revocation's `exact` bound; unlisted tops have no hold.
- R3t holders without `ndn-policy` keep stage 2's 4-copy slot rule.
- R3u a revoked key's holder can fill a Name's 4 slots with SignatureInfo variants of its own
  version on a late joiner.
- R3v what a removing device had not fetched when a writer's key ended is lost with the removal
  (`RemovalCut.left_out` names what it knows of).
- The verdict cache and the heads' valid sets are in memory; tombstones are `idx` records with
  a tomb flag (SHAPES-DATA-CORE §13.3, Build deviations).

## 11. Tests

Unit tests in `src/tests/` (wire pw1–pw2, judge pj1–pj8, authority pa1–pa8 and pa21–pa37,
sticky removal ps1–ps4, cuts pk1–pk5, sources rv1–rv6, heads ph1–ph7 with proptest under fixed
seeds; stage 4's pw3, pj9, pj10, pa58, pa59, and pj13 in `sealed.rs`; stage 5's pa62–pa65 in
`revoked.rs`, pc1–pc5 and pc7 in `changes.rs`, pc6 and pc8 in `lapse.rs`, pc9 (what waits, wakes
and is kept at the edges of both) in `review.rs`; stage 6's pc10–pc12 in `standing.rs`, jp1 in
`is_of.rs`) and the frozen corpus c1 (`tests/corpus.rs`). The ndn-sim harness (po*, fng5, ndf_2,
ndf_6/ndf_7 halves) is stage 3 commit 7.
