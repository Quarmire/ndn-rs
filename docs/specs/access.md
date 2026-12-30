# Access (`ndn-access`, M3)

Status: built at refounding stage 4 (SHAPES-DATA-CORE §13.4). Crate `crates/app/ndn-access`,
depending on `ndn-object`, `ndn-policy`, `ndn-signer`, `ndn-security`, `ndn-refusal`,
`ndn-packet`, `ndn-tlv`; never on `ndn-heap`, `ndn-namespace` or `ndn-sync`. The forwarder
depends on none of it.

Access is per **reader person**: a policy's access list names persons; one key packet per
reader wraps the list version's content key (CK) to that person's KeyRole-3 key (the person
encryption key, [trust-context.md](trust-context.md)), so every admin and member device of the
person opens it. Writers seal values under the list `P_ACL` names; readers open them through a
`KeyOpener`. Hold proofs let a holder forget a payload that others provably keep.

## 1. Names

Every data root is a 16-octet `ObjectRoot` drawn at random; `vd` is component 162
([object.md](object.md)).

| What | Name | Signed by | Content |
|---|---|---|---|
| list version | `/<O>/32=acl/<lid>/162=<vd>` (no readable component) | a device key of `O` | `OBJECT { O_KIND 2, O_PARENT* (the list versions it supersedes), O_POLICY, O_WSEQ, O_WPREV?, O_INLINE or O_BLOB = ACL }` |
| key packet | `/<O>/32=key/<lid>/<A vd>/<B>/162=<vd>`: `<A vd>` (32 octets) the `vd` of list version `A`; `<B>` (16 octets) the reader tag | a device key of `O` | `OBJECT { O_KIND 3, no O_PARENT, O_POLICY, O_WSEQ, O_WPREV?, O_INLINE = WRAPPED }` |
| sealed version | `/<W>/32=obj/<root>/162=<vd>` | a writer's device key | `OBJECT { …, O_SEALED { Name = ACL_REF, O_INLINE or O_BLOB = nonce ‖ tag ‖ ct } }` |
| hold-proof ask | `/<H>/32=held/<components of V's Name>/<nonce>` then the signed-Interest components; `H` the holder's device, `nonce` 16 random octets | the asker's device key | — |
| hold-proof answer | the ask's full Name | the holder's device key | `HELD` |

- **One list per policy** (D4.2): `lid = ObjectRoot::derived(O, pid Name TLV ‖ 32=acl TLV)`.
  Every version of a policy's list shares one oid, so any two can be named as `O_PARENT` of a
  superseding version. Every list change is a new list version **and** a policy change moving
  `P_ACL` to it; "the current list" is read from the policy's in-force heads.
- The key packet's oid is `lid ‖ <A vd> ‖ <B>`.
- `O` is never a reader: it reads every list it owns through a packet wrapped to its own
  current KeyRole-3 key, made with every list version.

**AADs** (D4.4; never the `VersionDigest`, which hashes the ciphertext): a key packet's is the
Name TLV of its object prefix `/<O>/32=key/<lid>/<A vd>/<B>`; `A_READERS`' is the list
version's object prefix TLV `/<O>/32=acl/<lid>`; a sealed value's is `/<W>/32=obj/<root>` TLV
‖ the `ACL_REF` Name TLV (writer, object and list version bound).

**The reader tag is pairwise** (D4.5). Each list version carries a fresh X25519 tag key `t`:
`t_pub` in plain text (`A_TAG_KEY`), `t` inside the sealed reader list. For a reader key `R`,
`B = HKDF-SHA256(ikm = X25519(t, R), salt = none, info = "ndn-access/reader-tag/1" ‖ t_pub ‖
R)[..16]`: the owner computes it from `t` (`ndn_security::reader_tag_for`), the reader from
its private half (`EncKeys::reader_tags`, through `KeyOpener::tags`). Without `t` or the
reader's private key a tag tests nothing; no public function takes `t_pub` and a public key.
The reader list is sealed under the version's CK (D4.6).

## 2. Wire (0x08A0–0x08AD)

Odd types critical, even reserved for additive skippable fields; **no odd number is left** in
the block (a new critical field needs a new block).

| Type | Name | Value |
|---|---|---|
| 0x08A1 | `ACL` | a list version's value is exactly one `ACL` of ≤ 1 MiB: `A_TAG_KEY` then `A_READERS` |
| 0x08A3 | `A_READER` | Name TLV (a person) ‖ Name TLV (the key Name this version's packet for them is wrapped to; empty while pending) ‖ `A_FROM`. Only inside `A_READERS`' plaintext: 0–1,024 times, sorted by person Name (NDN canonical order), no duplicate, never `O` |
| 0x08A5 | `A_FROM` | exactly 1 octet: 0 from now, 1 current too, 2 whole history |
| 0x08A7 | `A_TAG_KEY` | exactly 32 octets, `t_pub`; non-canonical or low order → `FixRequest` 66 at decoding |
| 0x08A9 | `WRAPPED` | exactly 92 octets: ephemeral X25519 public (32) ‖ nonce (12) ‖ tag (16) ‖ wrapped CK (32), `ndn_security::wrap_key_packet` with the key packet's AAD |
| 0x08AB | `HELD` | exactly 32 octets (HP3) |
| 0x08AD | `A_READERS` | nonce (12) ‖ tag (16) ‖ ciphertext: the CK seals `t` (32) ‖ Name TLV (`O`'s key Name its own packet is wrapped to) ‖ `A_READER`* under the list version's AAD |

Unknown even fields are skipped and kept (re-encoded where they stood); an unknown odd one is
`Upgrade` 64. Out of order, over a count, a broken length, trailing bytes, `O` among the
readers, unsorted or duplicate readers, or a `t` whose public half is not `A_TAG_KEY` →
`FixRequest` 66. The frozen corpus is `tests/corpus/` (c1).

## 3. Policy rules this crate relies on

[policy.md](policy.md) holds them: step 4's scope test applies to data kinds only; `P_ACL`
must name a list version of the policy's owner (`FixRequest` 36); **P1** (a merge of heads
naming different lists needs a superseding list version, `FixRequest` 49) and **P2**
(`P_KEEP` in merges); A4 extended to `acl` and `key` (separate caps, bodies kept when named);
**J1**, the sealed-version step (`AskOwner` 40, 41, 42; `FixRequest` 48), which takes no list
that a key signed after it was lost if only that key's rules name it, and else compares
Names only; `Policy::authenticated_owner`, `recorded_kind`, `held_data`, `policies`,
`authenticate_packet`.

## 4. Lists (owner side)

`Access::open(policy, objects, signer, keys: PersonKeys, opener: KeyOpener)`. It claims its
own lane per policy from the `Objects`' ledger, signs versions through `Objects` and `Policy`,
and `HELD` answers and proof asks through `signer`. It never holds a person private key:
tags for others come from `t`, and every CK it reuses comes from its `KeyOpener`.

**One at a time.** `create_list`, `change_list`, `let_go`, `admit`, `wrap_pending`, `reissue` and
`reversion` take turns on one device: each reads who was let go and who may read, and signs
later, so a removal that finished in between would be followed by a list or a key packet for the
person let go. A change the host signs itself takes no turn, and neither does one that arrives. So
right before a call signs the policy version that names a new list, it looks at the heads again:
if one of them, or the merged body, leaves a removal of a listed reader standing, it answers
`RetryLater` 68 and signs no policy version; the list stays unnamed. What the host may sign
directly with `Policy`, at any time: `create`, `ratify`, and a `change` that keeps `P_ACL`, lifts
no removal and removes nobody. It removes with `let_go`, lets back with `admit`, and changes
lists here: a removal it signs itself while the policy version of such a call is at the signer is
seen by nobody.

**A signature that fails** or is dropped locks nothing. The positions reserved for it stay open in
the ledger, which has room for 4 per claim ([object.md](object.md)): the claim is released before
the next is taken. Claims are asked for right before signing and never kept, as an instance holds
16 and a person may have more collections. The instance is the host's to give (`Access::open`): it
MUST be the same at each start and nobody else's on the device. Another each time takes a new lane
at each start, and a cut names no more than 64 streams of a person.

**Durable before told.** Each of these calls returns once what it signed is on the disk, and
nobody hears of it before ([policy.md](policy.md) §7a): the list, its packets and the policy
version by one sync, however many there are, and a history (L4) by a second. What the policy holds
back, as this device's own key can't be proven just then, is durable and refused (`RetryLater` 67
or 37): it is not to be signed again. The syncs stay apart
as a power loss may keep a later write and lose an earlier one: the history of a policy version
that is gone would be keys for somebody not let in.

- **L1 `create_list(p, readers)`**: this device's person is `p`'s `O` (else `AskOwner` 65),
  `p` has no `P_ACL`, and this device holds its person's current code-3 key (else `RetryLater`
  2 `enc-grant-missing`); then L2's version with no parents and the policy change. Neither this
  nor any other call makes a list version for a policy whose id doesn't say that it is for few
  (object.md, "Never in clear"): `FixRequest` 66, for others may have taken it for public.
- **L2 `change_list(p, readers)`**: the readers are the complete list. Before signing, the
  device opens its own packet under every `P_ACL` of the in-force heads and holds the current
  key (else `RetryLater` 2). A fresh CK and tag key; `A`'s parents are those list versions (so
  a merge passes P1); `O_POLICY` an in-force head. One packet per reader whose key
  `PersonKeys::current` resolves and `reader_tag_for` accepts, and one to `O`'s current key.
  Signed in `put_many` batches of ≤ 64: the list version, its packets, the policy change
  (`P_ACL` = `A`), so `P_ACL` never names a list whose packets are unsigned, and the history (L4)
  last: its packets open lists that stand already, so before the policy change they would give
  those keys to somebody nobody has let in. What stops the history is told in `pending`, for the
  change is made; `wrap_pending` makes what is missing, after a crash too.
- **L3 pending**: a reader whose key does not resolve (`Unproven` → `RetryLater` 67, an
  `enc-*` refusal, a bad point `FixRequest` 14, a wrap failure) gets no packet and is listed
  in `Changed.pending`, and in `A_READERS` with the listed code-3 Name when known, else an
  empty Name. A certificate of an issuer of the key's that isn't here makes the key `Unproven`,
  naming that issuer, and not refused; one the store has counts if it is genuine, and what one
  that isn't says of its own issuer is not asked for. `unserved(p)`
  names who waits so. `wrap_pending(p)` wraps the current list's CK, under the same version, only to
  the key Name the version records for a reader while it is still their current key
  (else `AskOwner` 68: call `change_list`), and only if the caller fetched that reader's
  context MustBeFresh and gave `Access::refreshed(reader, &began, version)` the version it
  answered, that version is the one held, and the fetch began within `REFRESH` (else
  `RetryLater` 67 naming the context to fetch), then the history left. `keyless(p)` names whom
  the one list in force lists with an empty key Name: `admit` or `change_list` mends that once
  their key resolves.
- **L4 history** (`A_FROM`): a newly added reader (one that not every head's list names) with
  `Current` also gets packets under each list version that is the `ACL_REF` of a valid data head
  held under `p`; with `History`, under every earlier held version of the list. ≤ 4,096 per call, the rest in `history_pending`. An
  earlier version this device cannot open is named in `pending` with `UseOtherDevice` 1.
  `O`'s own current key gets a packet, before all readers, under every earlier held version of the
  list that was made for a key of `O`'s revoked since, that this device can open and that has none
  for it, at a change of the list and at each `wrap_pending`, while the current key is one the
  host gave with `gives_older_to`: one that came of what the person did on this device
  (data-service.md §7c), as whoever can sign `O`'s trust context can list a key of theirs. It is
  told by its public key: they can certify another under the same name. Else a
  device of `O`'s that never had the revoked key, one paired after a removal, could read nothing
  from before. A version this device cannot open is left to one that can, and named nowhere; one made
  for a key that isn't revoked is passed by, for a run (§5) may be under way that leaves the
  current key out.
- **L5 `readers(p)`**: the intersection of the reader lists of every `P_ACL` the heads name
  (`Readers.agreed`; a concurrent removal is never undone); the additions only some carry
  (`Readers.confirm`, never counted as readers): whom a list names over the ones it was made from,
  so its last step alone; and everybody else some list names (`Readers.elsewhere`): dropped by one
  side, or added further back. The three together are whom a person chooses from to settle a split.
  `agreed(p)` is the first part as names, memoised as HP1 says and empty while a list doesn't open
  here; whom `Policy::removed` names is its caller's to leave out.
- **L6 `serve_prefixes()`**: `/<O>/32=key/<lid>` and `/<O>/32=acl/<lid>` of each list of each
  policy this person owns or writes under; none for one it only reads, since a device that
  answers for a list shows that its person reads it.
- **L7 `stale(p)`**: a list version is stale when its signer is revoked (`judge` gives
  `AskOwner` 38) or a key Name its `A_READERS` records is revoked in that person's newest held
  context: Name comparisons only. `stale_by(p)` names whose revocations these are, a revoked
  signer's being `O`'s. What decides whether a list opens here (`opening(p)`: the heads, the lists
  and key packets held, `O`'s and the own trust context) is kept with a list that didn't open, so
  that it isn't tried again at each look. `refresh_targets()` lists the persons whose contexts must be
  refreshed at least once per `REFRESH` (600 s), off the seal path; the pin-7 service runs it.
- **`let_go(p, person, bound, leave_out)`**: one policy change carrying `person`'s `P_REMOVE`
  entry (from `removal_cut`) and `P_ACL` = a new list version without them. A standing entry is
  never cut again. So the host looks first at what is still owed of the collection
  (ndn-notice's `Status.owed`), then calls `removal_cut`, shows the owner its `left_out` and
  `dropped` (those versions are lost to everyone), and calls `let_go` without waiting in
  between. While a version is left out that `leave_out`, what the owner agreed to, doesn't name,
  nothing is signed (`RetryLater` 69). What is `dropped`
  is reported only, or a writer with more streams than a cut has room for could make itself
  irremovable. The new list names only whom every
  head's list names, and nobody a head's removal names, also of a head that may not be merged
  yet ([policy.md](policy.md) A2) or whose list doesn't open here: whoever was let go there gets
  no new key. Every reader some head's list names and the new one doesn't, but for `person` and
  those the new version leaves removed, is in `Changed.pending` (`AskOwner` 67), so nobody loses
  reading unnoticed, also whom one side brought back while another still carries their removal; a
  head without a list lists nobody. Whom a list names that doesn't open here isn't
  known.
  When no version the change builds on names a list, the collection is plain and stays so: the
  change carries the removal alone (`LetGo::Plain`; but where the id says that it is for few,
  object.md, neither this nor `admit` does anything before a list is there: `RetryLater` 67),
  with no list version, no key packet and no need for `O`'s encryption key. If only some name
  one, it stays sealed (`LetGo::Listed`). RK5 passes a plain collection by.
- **`admit(p, { person, write, readmit })`**, `let_go`'s mirror: the policy version that lists
  the person, with a list version when the collection is sealed. In this order, everything that can
  refuse before anything is signed:
  1. `O` only (`AskOwner` 65); not on hold (`RetryLater` 70); built on `Policy::merge_base`
     (`RetryLater` 68 when nothing may be merged). A reader (`write` false) of a collection without
     a list is `FixRequest` 66: the policy has no place to say it.
  2. *In already*, judged over the versions it would build on: none removes the person, each lists
     them as a writer if `write`, and all name one list that names them and holds a packet for the
     key they have **now**, or none names a list. Then the first of these is the answer and nothing
     is signed: every call may be repeated. A head that may not be merged yet is left out here, as
     signing again wouldn't change it.
  3. *Let go:* a removal of them that any head leaves standing, mergeable or not, and whose `rid`
     `readmit` doesn't name is `AskOwner` 69: so a leave to come back lifts only the removals
     that stood when it was given. One it names, in a head that may not be merged yet, is
     `RetryLater` 68, since only a version that carries a removal lifts it. Each other one gets a
     `P_READMIT` with a `FROM` for **every** stream of theirs held here (`Policy::positions`) or
     named by its cut, one above the highest position in either: a stream left out would be
     lifted from 1, and with it what they wrote on a fresh lane while they were out. A removal the
     merged body lifts already keeps its `FROM`.
  4. *The list.* Of the lists these versions name, those another was made from fall away. So do,
     beside others, those that name nobody and were made from none: a collection for few begins
     with such a one, and each of `O`'s devices that lacks the others' may make it. It lets nobody
     go; removals stand in the rules. For the same reason it doesn't count among those a list was
     made from, nor in L5 beside other lists. One left: its readers. Several: each must have been
     made in one step from the same ones (`O_PARENT`), as only a list's last step tells whom it
     added. Else `RetryLater` 65: a person merges with `change_list`. The same goes for a version
     that names a list beside one that names none, and for lists made from one that names nobody
     but was itself made from others. The lists they were made from must be held and open here
     (`RetryLater` 67). Then the readers are L5's `agreed` and
     `confirm`: whom either side added stays, whom either dropped stays out. The person is added
     with `A_FROM` = current; whom any head removes and the merged body doesn't lift is taken
     out; and the person's current key must resolve (`RetryLater` 67). Then as `change_list`: the
     list version, its packets, the policy version, the history. A reader some head's list doesn't
     name counts as newly added (L4), so each side's additions get what was sealed on the other.

  `Admitted { policy, pending, history_pending }`: `pending` names whom the new list leaves
  without a packet and why, as `Changed.pending`, readers there were before included; show it, or
  nobody learns of them. Once the policy version is signed the answer is `Ok`: the person
  themselves in `pending` means they are listed and lack a key. The next call gives them one to
  the new list, `wrap_pending` what is missing of the history; an answer that signed nothing
  doesn't tell of such a gap.

  What it signs replaces all it was built on by one, so it never signs twice over the same heads.
  `mergeable(p)` says beforehand whether step 4 could: 65, 67 or 68 as `admit` would answer.
- **No key is given while the policy is on hold** ([policy.md](policy.md) §6): a removal the
  revoked device made is out of force until the checkpoint that restates it is here, so nobody
  can tell whom it let go. `create_list`, `change_list`, `let_go`, `wrap_pending` and RK5 answer
  `RetryLater` 70; RK4 gives nobody a key they had not, and goes on.
- **No list gives a key to anyone a head's removal names** until a readmit lifts it:
  `create_list` and `change_list` refuse such a reader (`AskOwner` 69), `wrap_pending` tells
  them in `pending`, RK5 leaves them out. A reader only another list dropped may be listed
  again, and is named in `Changed.added_again` for the host to show.

## 5. Re-key on device revocation (RK1–RK7)

The root device's flow (the run is the pin-7 service's; the sim drives it at stage 4): RK1
mark every key of the run; RK2 generate and certify `E′`, seal the grants (nothing listed);
RK3 `ratify` every owned policy (checkpoints follow P1, P2); **RK4 `reissue(revoking)`**
re-signs every key packet a run key signed before its bound, at the same prefix with its
`WRAPPED` unchanged, naming an in-force head signed outside the run (no unwrap, no CK);
post-bound ones are `not_adopted`; **RK5 `reversion(E′, revoking)`**: per owned policy with a
list, one new list version `A′` with L5's readers over the lists of the heads and, under a
checkpoint, of what it restates, but for a source another one was made over (`Policy::newest`):
whom the later one names was let in after it (one-sided additions returned as "confirm",
`AskOwner` 67), a fresh CK and tag key,
`O`'s packet wrapped to `E′` and never to a key in `revoking`, superseding every list the heads
name (past 8, through link versions with only `O`'s packet), then policy changes until every
head names `A′`; `FixRequest` 70 when `E′` is the key listed now or one being revoked; a source
list not held (or whose packet is not) is `RetryLater` 67 naming what to fetch, nothing signed,
and only a source a run key signed after its bound (no packet opens, `AskOwner` 38) adds no
reader; a policy
whose list already records `E′` is skipped (a resumed run); **RK6 `readmits(revoking,
tops)`** gives the full Names `N+1`'s cut lists by CutExact: RK3's tops, then every `pol` and
`acl` version held here that a run key signed before its bound (`recorded_kind`), so they
cross forwarders as content; `FixRequest` 71, nothing signed, past 48 KiB of entries (one
context version is one packet; residual until pin 9's stream cuts); it also gives each
held list version a run key signed that one of those pre-bound key packets names, recorded
before the bound or not (the packet fixes its content by digest); then sign `N+1`; RK7
publish, `N+1` last. A K-signed list version stays readable as content (U3 authenticates it
as `O`'s); a listed K-signed `pol` or `acl` version keeps its body, out of force (policy.md A4).

## 6. KeyOpener (`LocalOpener`, U0–U6; the first failure decides)

`KeyOpener` ([signer.md](signer.md)): `unwrap(key packet) -> Unwrapped::{Key(OpenedKey),
Unproven}` and `tags(t_pub)`, this person's reader tags in U4's order, so a caller finds and
unwraps exactly its own packet (one unwrap per call).

- **U0** a Data whose Content is an `OBJECT` of kind 3, Name `/<O>/32=key/<lid>/<A vd>/<B>/162`
  (16/32/16), value one inline `WRAPPED`; else `FixRequest` 64.
- **U1** not held → `Policy::admit`. **U2** `judge` `Valid`; `Unproven` is returned, not refused.
- **U3** `A` passes `authenticated_owner` with its value whole (else `Unproven { want: [A] }`)
  and names the key packet's policy; else `FixRequest` 65.
- **U4–U6** run where the person's private keys are (`PersonOpen`: `unwrap` and `tags`), after U0–U3
  here: in this process (`HeldPersonKeys`) or in the agent's. `EncKeys::unwrap`
  ([trust-context.md](trust-context.md)): candidates current,
  known, then other held keys of the person; never delivery or escrow keys. No tag matches:
  `RetryLater` 2 on an admin or member device lacking a listed key, `UseOtherDevice` 1 on a
  guest or node device, else `AskOwner` 8. A bad ephemeral `FixRequest` 14; an AEAD failure
  `FixRequest` 15.
- U7 (a CAP's `read`) is the stage-7 agent's.

## 7. Sealing and opening values

- **V1 `seal(pv, root, plaintext)`**: `pv` is held and `Valid`; every in-force head and `pv`
  name one `P_ACL` `A` (else `RetryLater` 65; none → `AskOwner` 66); this device's packet
  under `A` opens (else `AskOwner` 64 `seal-not-a-reader`); `A` is not stale by the contexts held
  (else `RetryLater` 66). `ct = OpenedKey::seal(plaintext, AAD)` for a `Draft` naming `pv`; `root`
  is a `reserve_sealed_root` root or the parents'. A reader whose context was never held holds up
  nothing (Q16, decided by the owner): the signed list gave their key its content key already.
  *Residual:* if they took that key back and this device hasn't heard, whoever stole it reads this
  value too, as with a context that is held and old. The host fetches the context once the list is
  here (data-service.md §7).
- **V2 `open_value(v)`**: `judge(v)` `Valid`; this person's packet under `ACL_REF` held
  (else `Unproven` naming `/<O>/32=key/<lid>/<A vd>/<B>` for each of its tags, also when a
  revocation arriving during the call forgot the last one); an AEAD failure is `FixRequest`
  67 `seal-tampered`.
- **V3** an `OpenedKey` and a `t` live for one call and are zeroized; no CK cache.
- **V4 A sealed object's path** (`O_PATH`, [object.md](object.md)): its name says nothing, so where
  it lies is in the envelope, sealed under the same list version as the value: nonce (12) ‖ tag
  (16) ‖ ciphertext of the path's Name TLV filled up with zeros to a multiple of 32, at most 288
  octets. The AAD is the value's followed by one octet `0x01`, so a path and a value never open as
  each other. Outside, only the length shows, in steps of 32.
  `seal_path(value, root, path)` makes it for the value `seal` gave; every sealed version has one, a
  removal too, for the reader finds a path by its newest version alone. An empty path, or one too
  long, is `FixRequest` 66. `open_path(versions)` opens many, each list version once: `At` the
  path, `Nowhere` (a plain version, or one sealed without), or `Unproven` as `open_value`. One
  that was moved or damaged is `FixRequest` 67, and the others stand.

## 8. Hold proofs and retention (HP1–HP6)

Proofs and forgets are about a payload, keyed by (object prefix, payload digest) (D4.8).
`KeepPolicy::Heads` forgets values only: payloads in pieces of data versions no head carries;
envelopes, inline values and `pol`/`acl`/`key`/`cap` versions stay (D4.9).

- **HP1 holders** of `p`: devices of `O`, of `members(p).writers`, and of L5's agreed readers,
  whose packet signature passes `Policy::authenticate_packet` (trust and every revocation
  source). A device that cannot open the list counts `O` and members only. The agreed readers
  are memoised per policy by the in-force heads' Names (a list version's content is fixed by
  its Name) and reused only while the heads are the same and every list they name still
  authenticates as its owner's (U3, judged on each use); members are read each time.
- **HP2 `prove(net, V, H)`**: `V` held, `Valid`, data kind, payload in pieces held whole; a
  signed ask, MustBeFresh, lifetime 4 s.
- **HP3 `answer(ask, face)`**: budgets first (256 asks per minute per face, then 64 per
  (face, claimed asker key), so junk claiming a key on one face spends nothing of that key's
  asks on another; the rest dropped), then the Name parses with `H` this device, the asker is
  authenticated and a holder, and `V`'s payload is held whole and verified; else nothing. The
  store is synced before the proof is signed, as the asker may forget its own copy on it. The
  payload read whole and verified is kept per (prefix, digest) with the full Names of its
  pieces held then (≤ 8 payloads), and read again whenever those Names change (a forget, a
  copy inserted).
  `HELD = SHA-256("ndn-access/held/1" ‖ nonce ‖ i ‖ chunk i)`, chunks of 4,096 octets, `i` =
  u64 BE of SHA-256(nonce)[..8] mod chunks; FreshnessPeriod 0.
- **HP4 accept**: the Name is the ask's, `H` passes HP1, `HELD` matches the asker's own copy;
  the proof lasts `T` = the smallest `P_KEEP` validity over the heads (600 s by default), in
  memory only.
- **HP5 `forget(V)`**: retention `Heads`; `V` data kind with its payload in pieces; no held
  version with the same object prefix and payload is an H1 head (else `FixRequest` 69). Then
  (b) every head disposable, or (a) the rank rule: rank = SHA-256(device Name TLV ‖ object
  prefix TLV ‖ payload digest); this device forgets only with unexpired proofs, re-checked
  against HP1, from `k` other persons all ranked below it (else `RetryLater` 64);
  `Store::forget_value_held_by` records the proved holders. `forgettable(p)` lists the
  candidates, computing each policy's H1 heads once per call.
- **HP6**: the `k` lowest-ranked holder persons never forget by proofs, so losing a payload
  needs them to discard it.

## 9. Reasons (64–95 of each class)

`FixRequest` 64 not a key packet; 65 key packet and list of different owners or policies; 66
malformed access wire or a bound broken, or a reader let into a collection without a list; 67
`seal-tampered`; 69 `forget` not allowed; 70 `reversion` without a rotated key; 71 RK6's readmission too large. `Upgrade` 64 unknown
critical `ACL` field. `RetryLater` 64 too few fresh proofs; 65 heads name different lists; 66
stale list; 67 not held yet (or a reader not refreshed); 68 nothing may be merged yet
([policy.md](policy.md) A2): a change of a list goes below a head that may not be merged, and
names what that one was made from; 69 `let_go` would lose versions the owner didn't agree to.
`AskOwner` 64 `seal-not-a-reader`; 65 not the owner; 66 no list; 67 confirm; 68 recorded key
not current; 69 the reader was let go: lift the removal first. `FixLocal` 64 this device failed.
`RetryLater` 65 tells the owner's devices to merge with `change_list`, and anyone else to wait.
Passed through: ndn-security's `enc-*`,
`unwrap-*` (`AskOwner` 8, `FixRequest` 14, 15, `RetryLater` 2, `UseOtherDevice` 1) and M4's
refusals ([next-step.md](next-step.md) §6).

## 10. Risks and residuals

- **CK exposure** (R4a): a writer or app holding a CK opens every value under that list
  version until the list changes; a removed reader or revoked device keeps the CKs it opened
  (forward-only); `History` gives a new reader every earlier CK; the escrow kit opens everything
  sealed to the person; every reader can name its co-readers (R4e). Bounded by a new CK per list
  version, RK5, L7 and stage 7's rotation on a revoked `read`.
- **One turn, no time limit** (§4): a signer or opener that never answers holds up `let_go` and
  every other of these calls, in every collection of the device, until its caller drops the call
  that waits. `admit` keeps the turn while it judges the collection's held versions.
- **A list no policy names**: a call stopped before its policy version leaves a list and its
  packets. Whoever it was to let in can open it and read whom it names, but no value: nobody
  seals under it.
- **Key-packet serving**: any holder serves what it holds; list versions and packets show the
  list, the owner and the reader count, never who reads; a holder may serve forged packets,
  refused at U1/U2 at the cost of a fetch.
- R3a closed by J1. R4b a writer that has not seen a list change seals under the previous
  list, which a removed reader opens. R4c a reader's device revocation makes lists naming them
  stale and writers wait until the owner re-versions (L7's refresh bounds the window). R4d
  is closed: packets and list versions travel by [notices](notice.md) and as held copies. R4f
  `P_ACL` may name an unpublished list version. R4g new devices never receive retired keys, so what lies under
  a list version is unreadable there until the device that retired the key gave the current one a
  packet (L4), or after a recovery one that the person paired again. `shut(p)` counts what stands
  there and doesn't open. R4h hold proofs assume `k` honest lowest-ranked holders; a
  member may grind a device name; proofs are lost on restart. R4i `O`'s other devices open
  re-keyed lists only after `N+1` and their grant. R4j anything sealed through `agree` is outside
  M3. R4k under D3.10 a `Pv` known only as a Name gives J1 the heads' `P_ACL`. R4l a thief may
  set the disposable bit before the mark. R4m `EncKeys::unwrap` is public in-process API. R4n
  a writer may name an older list-less policy version. R4o a reader may make lists stale at will
  by rotating. R4p between RK3 and RK5 a checkpoint restates one list. R4q one asker can use up a
  relay face's ask budget (only delays forgetting). R4r the root lost between RK5 and RK6 leaves
  lists wrapped to an unlisted `E′`. R4s is closed by L6: a reader's device registers nothing.
  R4t (for stage 7) `reversion` can't move every head: one that may not be merged yet, or whose
  removals conflict with another's, keeps its list. A thief's head beside the owner's so holds up
  sealing (`RetryLater` 65) until the thief's key is revoked; `Changed.pending` names each such
  head. Nobody gets a key by it.
- P1 is enforced when this device signs a merge (`Policy::change`); another device's merge is
  judged by its signature and authority, not re-checked for P1 (`O`'s own devices are trusted
  for authority until revoked).
- A signed ask is authenticated by its key's certificate and the asker's held context (the
  schema walk of the name does not apply: the asker signs under the holder's name).
