# next-step: one taxonomy for refusals

Crate: `ndn-refusal` (`crates/core/ndn-refusal`). `no_std` with `alloc`, no dependencies.
Status: stage 1 of the data-layer refounding. New crates use it; old crates move at pin 9.

## 1. Purpose

Every refusal tells its reader two things: **why**, and **what to do next**. The "what to do"
part is one of ten classes, the same in every module, so an app, a CLI and an agent can show
one fixed text and offer one action per class without knowing which module refused.

## 2. Classes

`NextStep` is `#[repr(u8)]` and deliberately **not** `#[non_exhaustive]`: ten classes are the
contract, and an eleventh is a breaking change at a pin.

The texts are normative. A user interface shows them as written.

| # | Class | Text |
|---|---|---|
| 0 | `None` | "nothing to do" |
| 1 | `RetryLater` | "try again later" |
| 2 | `FixRequest` | "correct the request and try again" |
| 3 | `FixLocal` | "repair this device's setup (storage, configuration, permissions)" |
| 4 | `AskOwner` | "ask the owner to allow it" |
| 5 | `AskInviter` | "contact the person who invited you, by another channel" |
| 6 | `UseOtherDevice` | "do this on a device that holds the right key" |
| 7 | `Enroll` | "enroll or renew this device" |
| 8 | `ProvideSecret` | "give the secret (passphrase, PIN, recovery words)" |
| 9 | `Upgrade` | "update this software; the other side is newer" |

Meaning of the less obvious classes:

- `AskOwner`: the owner of the data or namespace decides.
- `AskInviter`: contact the person who invited you, or the namespace owner, by another channel.
- `Upgrade`: also the reading of any class number this software does not know.

## 3. Reasons on the wire

A `Reason` is a `u16`, big-endian on the wire:

```text
reason = class * 256 + n
```

- `class` is the high octet, `n` the low octet. `n` is defined by the refusing module and is
  documented in that module's spec.
- Any `u16` is accepted (`Reason::from_wire`). A class octet of 10 or more reads as `Upgrade`
  (`NextStep::from_class`): the other side is newer.
- `to_wire` returns the value unchanged, so an unknown class is forwarded as received.

## 4. `Refused`

```rust
pub struct Refused { pub reason: Reason, pub why: String, pub retry_after_ms: Option<u32> }
```

- `why` is for a person: what was refused and the cause. It never carries key material, but
  may name local keys, certificates, paths and keychain entries; a module that answers a remote
  caller replaces it with a fixed text and logs the detail locally.
- A `why` received from another node is that node's words: show it as plain text, and never
  act on its class alone (a remote `ProvideSecret` does not open a secret prompt).
- `retry_after_ms` is set only when a retry after that delay can succeed.
- `Display` is `<why> — <class text>`.
- `Refused` implements `core::error::Error`.

## 5. API

```rust
impl NextStep {
    pub const fn from_class(c: u8) -> Self;   // 0..=9 exact; >= 10 -> Upgrade
    pub const fn class(self) -> u8;
    pub const fn text(self) -> &'static str;
}
impl Reason {
    pub const fn new(class: NextStep, n: u8) -> Self;
    pub const fn from_wire(v: u16) -> Self;
    pub const fn to_wire(self) -> u16;
    pub const fn next(self) -> NextStep;      // from_class((v >> 8) as u8)
    pub const fn n(self) -> u8;
}
impl Refused { pub fn next(&self) -> NextStep; }
```

## 6. Reasons defined so far

| Module | Reason | Meaning |
|---|---|---|
| `ndn-signer` `LocalSigner` | `FixLocal` 1 | the key store failed (`TrustError::KeyStore`) |
| `ndn-signer` `LocalSigner` | `FixLocal` 2 | any other signing error, including a typed key-store refusal (`TrustError::KeyStoreRefused`) |
| `ndn-signer` `LocalSigner` | `FixRequest` 1 | an Interest whose first name component is a Name TLV (its signature would verify as a Data) |
| `ndn-security` `SuspectMarks` | `FixLocal` 3 | the suspect store failed (a mark or lift holds for this run only; an unreadable marks file at load, its path in `why`) |
| `ndn-security` `SuspectMarks` | `FixLocal` 4 | `Validator::suspect` with no suspect store attached to the validator (the host attaches one at start) |
| `ndn-security` `SuspectMarks` | `FixRequest` 2 | `cut_candidates` with no bound for a key that is not marked |
| `ndn-security` `SuspectMarks` | `FixRequest` 3 | `suspect` of a name that is no key or certificate name |
| `ndn-security` `SuspectMarks` | `FixRequest` 4 | `suspect` past `MARKS_MAX` keys marked, or of more than 255 public keys for one mark |
| `ndn-security` `SuspectMarks` | `FixRequest` 5 | `Validator::suspect` of a trust anchor's key (a root is replaced by a new context version) |
| `ndn-security` `SuspectMarks` | `FixRequest` 6 | `suspect` with `since` after this device's clock |
| `ndn-security` `SuspectMarks` | `FixRequest` 7 | `cut_candidates` over records of two public keys of the key |
| `ndn-security` `Validator::record_verified` | `FixRequest` 13 | a packet with no signer whose key verified it (a digest, or trusted locally); `FixLocal` 4 and 3 as for `SuspectMarks` |
| `ndn-security` `person_enc` | `AskOwner` 1 | `enc-no-key`: the context lists no person encryption key (KeyRole 3) |
| `ndn-security` `person_enc` | `AskOwner` 2 | `enc-ambiguous`: the context lists two or more KeyRole 3 entries |
| `ndn-security` `person_enc` | `AskOwner` 3 | `enc-misnamed`: a listed or certified name of the wrong shape |
| `ndn-security` `person_enc` | `AskOwner` 4 | `enc-wrong-key-type`: the certificate's content is not an X25519 SPKI |
| `ndn-security` `person_enc` | `AskOwner` 5 | `enc-unchained`: the certificate does not chain to an anchor of the context |
| `ndn-security` `person_enc` | `AskOwner` 6 | `enc-revoked`: the key or its certificate is revoked in the context |
| `ndn-security` `person_enc` | `RetryLater` 1 | `enc-expired`: the certificate is past NotAfter; the person's root device must be online to renew it |
| `ndn-security` `EncKeys` | `RetryLater` 2 | `enc-grant-missing`: no held grant for the current key opens |
| `ndn-security` `EncKeys` | `FixRequest` 8 | `enc-grant-bad`: a grant is malformed, of the wrong length, or its secret does not match the certificate |
| `ndn-security` `EncKeys::agree` | `FixRequest` 9 | `agree-bad-point`: a low-order or non-canonical ephemeral |
| `ndn-security` `EncKeys::agree` | `FixRequest` 10 | `agree-bad-input`: salt over 64 or info over 256 octets |
| `ndn-security` `EncKeys::agree` | `FixRequest` 11 | `agree-unknown-key`: the named key is provably not this person's (not `<ns>/32=enc/KEY/<id>` of the history's namespace) |
| `ndn-security` `EncKeys::agree` | `AskOwner` 7 | `agree-no-key`: no KeyRole 3 entry, the current key revoked, or not held |
| `ndn-security` `EncKeys::agree`, `EncKeys::grant` | `UseOtherDevice` 1 | `agree-key-not-held`: a well-formed name of the person's keys, or an id, not held on this device; another device of the person may hold it (also `grant` of a key not held) |
| `ndn-security` `EncKeys` | `FixLocal` 5 | `enc-store-failed`: the PIB secret store failed (or the RNG) |
| `ndn-security` `EncKeys` | `FixRequest` 12 | `enc-key-held`: generate, import or apply a grant for a name already held with another secret (held keys are never replaced) |
| `ndn-security` `EncKeys::unwrap` | `AskOwner` 8 | `unwrap-not-a-reader`: no person key held here is a reader of the key packet (also a device the context revokes) |
| `ndn-security` `EncKeys::unwrap`, `reader_tag_for`, `wrap_key_packet` | `FixRequest` 14 | `unwrap-bad-point`: a non-canonical or low-order ephemeral, tag key or reader key (a forged key packet) |
| `ndn-security` `EncKeys::unwrap` | `FixRequest` 15 | `unwrap-tampered`: the key packet does not open (relabelled or damaged) |
| `ndn-object` `LocalLedger` | `FixRequest` 32 | a draft whose stream is not its claim's |
| `ndn-object` `LocalLedger` | `FixRequest` 33 | a reservation of `n` outside 1..=64 |
| `ndn-object` `LocalLedger` | `FixRequest` 35 | `signed` outside an open reservation, not above `last`, or a wrong `WPREV` |
| `ndn-object` `LocalLedger` | `RetryLater` 34 | every lane of the (key, pid) is live |
| `ndn-object` `LocalLedger` | `RetryLater` 35 | 16 live claims for this instance |
| `ndn-object` `LocalLedger` | `RetryLater` 36 | 4 open reservations on the claim |
| `ndn-object` `LocalLedger` | `FixLocal` 32 | the claim lapsed (another epoch or instance) |
| `ndn-object` `LocalLedger` | `FixLocal` 33 | the stream is exhausted (2^63) |
| `ndn-policy` | `FixRequest` 34 | dropping a writer without a removal, or a parent's removal entry (D3.4) |
| `ndn-policy` | `FixRequest` 36 | a malformed `POLICY` or `CUT`, a bound broken, over a size limit |
| `ndn-policy` | `FixRequest` 37 | the signature does not verify |
| `ndn-policy` | `FixRequest` 38 | a version outside its signer's own namespace |
| `ndn-policy` | `FixRequest` 39 | `WPREV` not a lower position of the same stream |
| `ndn-policy` | `FixRequest` 40, 44, 45 | retired; never reused |
| `ndn-policy` | `FixRequest` 41 | a `P_READMIT` naming no `P_REMOVE` entry of its version |
| `ndn-policy` | `FixRequest` 42 | a `removal_cut` bound it cannot use (a key with no record) |
| `ndn-policy` | `FixRequest` 43 | a `pol`, `acl`, `key` or `cap` version not signed by the policy's owner |
| `ndn-policy` | `FixRequest` 46 | the signer digest in `O_WSEQ` is not the verifying key's, or the key is not Ed25519 |
| `ndn-policy` | `FixRequest` 47 | `ratify` of more than 16 keys at once |
| `ndn-policy` | `Upgrade` 32 | an unknown critical `POLICY` field or writer role |
| `ndn-policy` | `RetryLater` 32 | the policy is at its storage cap |
| `ndn-policy` | `RetryLater` 33 | a proof's fetch budget is spent (in `Unproven.why`) |
| `ndn-policy` | `FixLocal` 34 | a revocation source cannot read |
| `ndn-policy` | `AskOwner` 33 | the key is not of the writer's trust context |
| `ndn-policy` | `AskOwner` 34 | the schema refuses the key for the Name, or lets it write nothing of its person's |
| `ndn-policy` | `AskOwner` 35 | the named policy version is not in force |
| `ndn-policy` | `AskOwner` 36 | the oid is outside the policy's scope |
| `ndn-policy` | `AskOwner` 37 | not a writer of the policy |
| `ndn-policy` | `AskOwner` 38 | the key is revoked and the position is outside its cut; asked whether a key stands: revoked, marked here, its issuer revoked, or its certificate ended |
| `ndn-policy` | `AskOwner` 39 | the writer is removed and the position is outside the cut |
| `ndn-policy` | `FixRequest` 48 | a sealed version's `ACL_REF` is not a list version of the policy's owner (J1) |
| `ndn-policy` | `FixRequest` 49 | a merge of heads naming different lists without a list version superseding them (P1) |
| `ndn-policy` | `AskOwner` 40 | `OldList`: sealed under a list the policy does not name (J1) |
| `ndn-policy` | `AskOwner` 41 | sealed under a policy with no list (J1) |
| `ndn-policy` | `AskOwner` 42 | a plain value under a policy version with a list (J1) |
| `ndn-signer` `OpenedKey::open` | `FixRequest` 67 | `seal-tampered`: the sealed value does not open (ndn-access's number, passed through) |
| `ndn-access` | `FixRequest` 64 | `unwrap-not-key-packet`: not a key packet (U0) |
| `ndn-access` | `FixRequest` 65 | a key packet and its list version of different owners or policies (U3) |
| `ndn-access` | `FixRequest` 66 | a malformed `ACL`, `A_READERS`, `WRAPPED` or `HELD`, or a bound broken; `admit` of a reader to a collection without a list |
| `ndn-access` | `FixRequest` 67 | `seal-tampered` |
| `ndn-access` | `FixRequest` 69 | `forget` not allowed (a head's payload, inline, non-data kind, or not `Heads`) |
| `ndn-access` | `FixRequest` 70 | `reversion` without a rotated key ("rotate first") |
| `ndn-access` | `FixRequest` 71 | RK6's readmission (`readmits`) would not fit one trust-context version: too many `pol`/`acl` versions signed by the lost key; nothing signed |
| `ndn-access` | `Upgrade` 64 | an unknown critical field in `ACL` |
| `ndn-access` | `RetryLater` 64 | not enough fresh hold proofs |
| `ndn-access` | `RetryLater` 65 | the in-force heads name different lists (`seal`), in a way only a person can merge (`admit`, `mergeable`): the owner's devices are told to merge with `change_list`, others to wait |
| `ndn-access` | `RetryLater` 66 | the list is stale (`seal`) |
| `ndn-access` | `RetryLater` 67 | something the call needs is not held yet (a reader's context or key certificate, the policy), or a reader's context not refreshed within `REFRESH`; a pending reader's reason |
| `ndn-access` | `RetryLater` 68 | no version of the policy may be merged yet, or not the one whose removal `admit` is to lift: refresh first; or a reader was let go while the list that names them was being made |
| `ndn-access` | `RetryLater` 69 | `let_go` would lose versions of the person not judged or not held yet: fetch them, or have the owner agree by name |
| `ndn-access` | `RetryLater` 70 | a call that gives a key (`create_list`, `change_list`, `let_go`, `admit`, `wrap_pending`, `reversion`) while the policy is on hold |
| `ndn-access` | `AskOwner` 64 | `seal-not-a-reader` |
| `ndn-access` | `AskOwner` 65 | a list change by a device whose person is not the policy's owner |
| `ndn-access` | `AskOwner` 66 | no access list (`seal`) |
| `ndn-access` | `AskOwner` 67 | `confirm`: a reader only some merged lists carry (L5, RK5) |
| `ndn-access` | `AskOwner` 68 | a listed reader whose recorded key is empty or no longer current; `change_list` lists them again (L3) |
| `ndn-access` | `AskOwner` 69 | a reader who was let go: lift the removal (readmit them) before listing them; `admit` without leave to lift it |
| `ndn-access` | `RetryLater` 2, `UseOtherDevice` 1 | ndn-security's `enc-grant-missing` (L1, L2) and a history list version no key here opens (L4) |
| `ndn-access` | `FixLocal` 64 | this device failed: its random source, its own store, or it holds no context of its own person |
| `ndn-notice` | `FixRequest` 96 | a malformed `NOTICE` or notice Name, or a bound broken |
| `ndn-notice` | `FixRequest` 97 | a Name the announcer may not list, or an owner under `/localhost` or `/localhop` |
| `ndn-notice` | `Upgrade` 96 | an unknown critical field in `NOTICE` |
| `ndn-notice` | `AskOwner` 96 | this device may not announce in the collection |
| `ndn-notice` | `FixLocal` 96 | this device's own notices, records or store failed, or were opened wrongly |
| `ndn-channel` | `RetryLater` 128 | it is not decided who may take part: on hold, no policy version in force here, or the list does not open here |
| `ndn-channel` | `RetryLater` 129 | the sender is busy, or 256 MiB of large messages wait |
| `ndn-channel` | `RetryLater` 130 | the sender did not answer, or this device does not know it yet |
| `ndn-channel` | `RetryLater` 131 | nothing came over the path to the sender within 2 s |
| `ndn-channel` | `RetryLater` 132 | what proves the sender's messages stopped, or was not its own |
| `ndn-channel` | `RetryLater` 133 | the sender closed, or its answer made no sense |
| `ndn-channel`, `ndn-data-service` | `FixRequest` 128 | a path too long or of nothing, or an owner under `/localhost` or `/localhop` |
| `ndn-channel`, `ndn-data-service` | `FixRequest` 130 | a message or a value too large |
| `ndn-channel` | `FixRequest` 129 | no ordered stream on the way to the sender |
| `ndn-channel` | `AskOwner` 128 | this device may not write here |
| `ndn-channel` | `AskOwner` 129 | this person may not read here |
| `ndn-channel` | `AskOwner` 130 | the sender may no longer write here |
| `ndn-channel` | `FixLocal` 128 | the connection carries no channel frames or no ordered stream, the forwarder takes no prefix, or the channels are closed |
| `ndn-channel` | `Upgrade` 128 | an unknown critical field |
| `ndn-join` | `FixRequest` 160 | the code doesn't read |
| `ndn-join` | `FixRequest` 161 | the code is for a collection of one's own |
| `ndn-join` | `FixRequest` 162 | an offer this device or collection can't make, no such code, or a departure that isn't one |
| `ndn-join` | `FixRequest` 163 | the joiner's name or credentials conflict with what the inviter trusts |
| `ndn-join` | `FixLocal` 160 | the records of codes and joins can't be read or synced |
| `ndn-join` | `FixLocal` 161 | this device can't show who it is |
| `ndn-join` | `FixLocal` 162 | the forwarder doesn't take this device's name for asks |
| `ndn-join` | `RetryLater` 160 | this device has no address others can reach |
| `ndn-join` | `RetryLater` 161 | the inviter doesn't answer |
| `ndn-join` | `RetryLater` 162 | the inviter can't let anyone in just now |
| `ndn-join` | `RetryLater` 163 | let in, and not usable here yet: what is missing |
| `ndn-join` | `RetryLater` 164 | a part of this device didn't answer in time, its joins are closed, or a version told of hasn't come |
| `ndn-join` | `AskOwner` 160 | the collection is another person's |
| `ndn-join` | `AskInviter` 160, 161, 162 | the code was used, expired, closed |
| `ndn-join` | `AskInviter` 163 | what answered isn't the person the code names |
| `ndn-join` | `AskInviter` 164 | the inviter's name conflicts with one trusted here |
| `ndn-join` | `AskInviter` 165 | the person was let go |
| `ndn-join` | `AskInviter` 166 | the code brings back somebody else |
| `ndn-join` | `UseOtherDevice` 160 | a guest or node device |
| `ndn-join` | `Upgrade` 160 | an unknown critical field in an answer |
| `ndn-data-service` | `RetryLater` 192 | the program that keeps the collections is ending, or the forwarder takes no name: ask again |
| `ndn-data-service` | `FixLocal` 192 | another program of this person has the store: use it, or close it |
| `ndn-data-service` | `RetryLater` 194 | too much is on its way to this program, or it has too many sessions or streams: read it or close some, then ask again |
| `ndn-data-client` | `RetryLater` 195 | a code was made and couldn't be shown: close it, make another |
| `ndn-data-service`, `ndn-data-client` | `RetryLater` 196 | whether a write was saved isn't known: read what stands, then decide |
| `ndn-data-service` | `RetryLater` 197 | nobody gives a trust context as it is now |
| `ndn-data-service` | `RetryLater` 65, 66, 67 | as `ndn-access`'s own, at a save, and who can help: the owner has to say who is in; a device of the owner's has to make a new list; a key hasn't come yet |
| `ndn-data-service` | `RetryLater` 198 | a split was settled otherwise: look who is in |
| `ndn-data-client`, `ndn-data-service` | `RetryLater` 134 | the connection to the program that keeps the collections ended: do the same again |
| `ndn-data-client` | `RetryLater` 192 | the program that keeps the collections doesn't answer |
| `ndn-data-client` | `RetryLater` 199 | whether a key stands isn't known here |
| `ndn-data-service`, `ndn-data-client` | `Upgrade` 192 | the program and the one that keeps the collections are of different versions |
| `ndn-data-service` | `AskOwner` 194 | only the owner lets somebody go |
| `ndn-data-service` | `FixRequest` 192 | a path with a part named `KEY` |
| `ndn-data-service` | `FixRequest` 193 | a private collection invites nobody |
| `ndn-data-client` | `FixRequest` 194 | closed while a collection is in use |
| `ndn-data-service` | `FixRequest` 195 | a split is settled among whom its lists name |
| `ndn-data-service` | `FixRequest` 196 | no version of something kept in that collection |
| `ndn-data-client` | `FixRequest` 197 | more is named than one request may |
| `ndn-data-service` | `FixRequest` 198 | the pass is another program's |
| `ndn-data-service` | `FixRequest` 199 | one session hears of 256 collections at most |
| `ndn-data-service`, `ndn-data-client` | `FixRequest` 200 | no collection's name here, or a root kept for the list of them |
| `ndn-data-service` | `FixRequest` 201 | a write asked for again with another value |
| `ndn-data-service` | `FixRequest` 202 | a root used for a collection for others |
| `ndn-data-service` | `FixRequest` 203 | more than 16 devices removed at once |
| `ndn-data-client` | `FixRequest` 204 | a value of no octets saved: remove it instead |
| `ndn-data-service` | `FixRequest` 205 | live data by the service, for a program that has channels of its own |
| `ndn-data-service` | `FixRequest` 206 | no such code for this collection |
| `ndn-data-client` | `FixRequest` 207 | the program closed its session |
| `ndn-data-service` | `FixLocal` 193 | 256 collections are followed, or their names are too long together: leave one |
| `ndn-data-service` | `FixLocal` 194 | the store can't be opened, read or synced |
| `ndn-data-service` | `FixLocal` 196 | the disk has too little room for what an app in a sandbox would store |
| `ndn-data-service` | `FixLocal` 195 | the agent lacks its person's trust context or this device's certificate: restart it, else pair again |
| `ndn-data-client` | `FixLocal` 197 | the program was given no connection for live data |
| `ndn-data-client` | `FixLocal` 198 | the system gives no random octets |
| `ndn-data-service` | `FixLocal` 199 | the person hasn't allowed this app that, or there is no such collection: allow it in Identity |
| `ndn-data-service` | `FixLocal` 200 | this app has stored as much as it may: allow it more |
| `ndn-data-service` | `FixLocal` 201 | only a program with the person's login may ask this |
| `ndn-surface` | `FixRequest` 224 | the links' table lacks a command before this one: tell it everything anew |
| `ndn-surface` | `FixRequest` 225 | a command to the links' table is malformed |
| `ndn-surface` | `RetryLater` 224 | no program on this device keeps that collection just now |
| `ndn-surface` | `Upgrade` 224 | the links' table was told something of a newer version |

Numbers are global per class. **32–63 in each class** belong to the refounding's object
layer: `ndn-object`'s stream ledger and `ndn-policy` ([object.md](object.md),
[policy.md](policy.md)); **64–95** to `ndn-access` ([access.md](access.md)); **96–127** to
`ndn-notice` ([notice.md](notice.md)); **128–159** to `ndn-channel`
([ndn-channel.md](ndn-channel.md)); **160–191** to `ndn-join` ([join.md](join.md)); **192–223** to
the data service and its client ([data-service.md](data-service.md)); **224–239** to `ndn-surface` ([join.md](join.md) §6a); other
modules take numbers below 32 or from 240 that no other has.

Every `Refused.why` from `person_enc` begins with its code and `": "`.

## 7. Mapping from the old taxonomies (documentation only)

Two older enums exist until pin 9: ndn-heap's (`error.rs`, `A_NEXT` 0–6) and ndn-cert's
(`report.rs`). No code maps them in stage 1. At pin 9 both enums, and heap's `heap_next()`,
migrate to `ndn-refusal` or disappear. Until then two taxonomies exist, bounded by the freeze.
One ndn-cert code belongs to the person encryption key: `enc-rotation-required`
(`BumpError::EncRotationRequired` with its `report::code`), a version that revokes a key
without rotating the person encryption key (trust-context.md §3.3.14). It stays in ndn-cert's
taxonomy until pin 9, as do ndn-namespace's `RootError` codes `escrow-unsupported-kit`,
`escrow-exists`, `enc-delivery-role` and `enc-schema-outdated`.

| # | Class | Heap | ndn-cert |
|---|---|---|---|
| 0 | `None` | None | None |
| 1 | `RetryLater` | RetryLater | RetryLater, Wait |
| 2 | `FixRequest` | FixRequest, FixName | FixRequest |
| 3 | `FixLocal` | FixLocal | FixLocal |
| 4 | `AskOwner` | AskOwner | AskAdmin |
| 5 | `AskInviter` | — | GetInvite; AskOwner (fork check out-of-band) |
| 6 | `UseOtherDevice` | UseOwnerDevice | UseOtherDevice |
| 7 | `Enroll` | — | Enroll, Adopt, Refresh |
| 8 | `ProvideSecret` | — | ProvideSecret |
| 9 | `Upgrade` | — | Other |

## 8. Tests

| Id | Test |
|---|---|
| r1 | `from_class(c).class() == c` for c ≤ 9; `from_class(10..=255) == Upgrade` |
| r2 | `Reason::from_wire(0x0403).next() == AskOwner`, `.n() == 3`; `from_wire(0xFF01).next() == Upgrade` |
| r3 | every class has its non-empty text; `Display` of `Refused` contains `why` and the class text |
| c1 | the wire `u16` of each class's `n = 0` reason is frozen in `ndn-signer/tests/corpus/reasons.hex` |
