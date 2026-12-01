# Pairing: enrolling one's own device by a short code

- **Status:** Draft
- **Scope:** The pairing code a device that runs a namespace's CA shows, so that
  another device of the same person enrols into the namespace by reading it: the
  code's form, what is derived from it, the CA's signed records
  `/<ns>/CA/32=hint/<T>` (`PairHint`, `PairGone`) and their TLV numbers, the code's
  lifetime and limits, how the first contact is chosen, the order in which the
  joiner verifies, the approval every pairing goes through, the refusals and
  their next steps, and the security properties. Implemented by
  `ndn_namespace::pair` (derivations, `pair::wire` records).
- **Out of scope:** the short-code grammar, its checksum and words
  ([invite.md](invite.md) §6.3, §6.4, unchanged); NDNCERT and its invite tokens
  and approvals ([ndncert-extensions.md](ndncert-extensions.md), unchanged);
  links and their scopes ([ndn-link.md](ndn-link.md)); the trust context
  ([trust-context.md](trust-context.md)); the refusal catalogue's texts
  ([mgmt-trust.md](mgmt-trust.md)).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174)
when, and only when, they appear in all capitals, as shown here.

Items marked **[verify: …]** name behaviour whose code had not landed when this
text was written (SHAPES-R2R3 stages S4, CA side, and S5, joiner side). The
symbols named are the ones the design gives; a later pass MUST check each one
against the code and remove the mark, or correct the text.

## 1. Terminology

- **CA device**: the device that holds the namespace's CA key `/<ns>/CA/KEY/…`
  and runs the CA (`ndn_namespace::ca_host`). It makes codes.
- **Joiner**: the device that reads a code and enrols.
- **Code**: a pairing code (§2). **Secret** `S`: its 16 random octets.
- **Expected fingerprint**: the anchor fingerprint the code carries; the anchor
  is judged against it and nothing else.
- **First contact**: the one address a code carries, dialled with no key to
  expect ([ndn-link.md](ndn-link.md) §13.3A). Nothing is trusted on its account.

## 2. The code

### 2.1 Form

A pairing code is [invite.md](invite.md) §6.3's short code, unchanged on the wire
and read by `ShortCode::parse` (same tokens, same 12-bit checksum over the bound
text, same `161=*` rule, same refusal order), with the CA prefix in its device
slot:

```text
pair-code = ca-prefix SP contact SP word{20}   ; named namespace
          | ca-prefix SP contact SP word{36}   ; self-certifying namespace (161=* in ca-prefix)
ca-prefix = /<ns>/CA
```

Example: `/ann/CA 192.0.2.7:6363 abandon ability …` (20 words).

- The device slot is the name whose `32=hint` holds the record. A reader MUST
  treat a code whose device slot ends in the generic component `CA`, with at
  least one component before it, as a pairing code naming the namespace `/<ns>`
  (`pairing_namespace`). A device is never named `…/CA` (the role layout is
  `/<ns>/<role>/<device>`), so the two kinds do not overlap.
- A pairing code MUST carry a contact (§5). An introduction code given to the
  pairing verb MUST be refused with `pair-not-a-pairing-code` before anything is
  dialled.

### 2.2 Payload

The words carry `S ‖ F` (`payload`, `split_payload`):

- `S`: 16 octets from a CSPRNG, fresh for each code.
- `F`: for a named namespace, the 10-octet keyed fingerprint
  `keyed_fingerprint(S, fp(anchor))` of invite.md §6.4 (label
  `ndn-invite/intro/fp/1`, the same computation); for a self-certifying namespace
  (the anchor's fingerprint appears as the `161=*` component of `ca-prefix`), all
  32 octets of the anchor's fingerprint (`code_fingerprint`).

A payload whose fingerprint is not 10 or 32 octets MUST be refused.

### 2.3 Derivations

From `S`, under labels of their own so a pairing secret and an introduction
secret never derive the same value (invite.md §4.5, pairing row):

| Value | Derivation | Use |
|---|---|---|
| hint token `T` | `HMAC-SHA256(key = S, "ndn-namespace/pair/hint/1")[0..16]` (`hint_token`) | names the record `/<ns>/CA/32=hint/<T>` (`hint_record_name`, invite.md's `hint_name`) |
| enrolment token `K` | `<role> "-" hex(HMAC-SHA256(key = S, "ndn-namespace/pair/token/1")[0..16]) "-until" U` (`enrolment_token`) | an ordinary invite token (ndncert-extensions §5.1), redeemed once inside NDNCERT's encrypted CHALLENGE |

`<role>` is `member` or `guest`; `hex` is lower case, 32 characters; `U` is the
code's expiry in Unix seconds, decimal, which the joiner reads from the signed
record (`PairUntil`).

`K` MUST NOT appear on any wire other than inside NDNCERT's encrypted CHALLENGE.
In particular the record carries no token: it crosses a relay unencrypted.

### 2.4 What the CA keeps

On making a code the CA MUST record an ordinary invite (`CaInvites`) whose stored
value is the hash of `K`, together with `T`, the role, the mode (§4) and `U`, and
MUST then forget `S` and `K`. A read of the CA's store yields neither the code
nor the token. **[verify: S4 `Pairing::make`; test `make_records_hash_not_secret`]**

### 2.5 Lifetime, one use, limits

- **Lifetime.** A code lives 5 minutes unless its maker chooses otherwise, within
  1 to 60 minutes (`DEFAULT_TTL`, `TTL_MIN`, `TTL_MAX`). `U` is signed data: it is
  in the record and in `K`. Expiry MUST be judged from the signed `U`, never from
  a timer or the time a record was received. The CA MUST refuse a token whose `U`
  has passed (ndncert-extensions §5.1).
- **One use.** The token's redemption MUST be recorded durably before issuance
  (ndncert-extensions §5.2 rule 4). From then on the record name answers a
  signed `PairGone` with reason 1. A withdrawn code answers reason 2, an expired
  one reason 3.
- **Open codes.** Making a code does not withdraw the open ones. At most
  `PairingPolicy::open_max` (4) codes MAY be open per CA; one more is refused
  with `pair-too-many-open`. **[verify: S4 `PairingPolicy::open_max`,
  `Pairing::{make, list, withdraw}`; test `open_max`]**
- **Rate.** The CA MUST bound NEW requests made under pairing codes:
  `PairingPolicy::new_per_minute` (default 30, across all codes) and at most 3
  open NEW sessions per open code; beyond either it answers `pair-busy`. These
  bound denial of service, not guessing (§9). **[verify: S4
  `PairingPolicy::new_per_minute`; test `pair-busy` limits]**
- **Roles.** A code MUST enrol only `member` or `guest`. Making a code for admin
  or node MUST be refused with `invite-role-needs-approval` (`AskAdmin`): those
  roles enrol only by the existing approval flow. **[verify: S4 test
  `admin_role_refused`]**

## 3. The records

### 3.1 Name and signature

- **Name:** `/<ns>/CA/32=hint/<T>`, `T` as one generic component of 16 octets.
- **Signed by the CA key** `/<ns>/CA/KEY/…`, whose certificate the namespace
  root issues; the KeyLocator is the CA certificate's name (`sign_record`).
- `FreshnessPeriod` 0, `NoCache`: no cache answers for the CA. The CA makes the
  record on request and MAY keep it for `HINT_CACHE` seconds, as invite.md's hint.
- An Interest for a `T` the CA does not know MUST answer nothing: the producer is
  no oracle. **[verify: S4 hint producer under `<prefix>/CA/32=hint`; test
  `hint_answers_only_known_token`]**

### 3.2 Content

The Content is exactly one of:

```text
PairHint = PAIR_HINT { PairUntil PairRole PairMode [PairDevice] PairContext PairCaCert [LinkHint] }
PairGone = PAIR_GONE { PairGoneReason PairCaCert }
```

| TLV | Type | Value |
|---|---|---|
| `PAIR_HINT` | 0x0841 | the open code's record |
| `PAIR_GONE` | 0x0843 | the spent code's record |
| `PairUntil` | 0x0845 | NonNegativeInteger: `U`, Unix seconds |
| `PairRole` | 0x0847 | NonNegativeInteger: 1 member, 2 guest |
| `PairMode` | 0x0849 | NonNegativeInteger: 1 token, 2 token then approval |
| `PairContext` | 0x084B | the namespace's newest trust-context Data, byte for byte |
| `PairCaCert` | 0x084D | the CA's certificate Data |
| `PairGoneReason` | 0x084F | NonNegativeInteger: 1 used, 2 withdrawn, 3 expired |
| `PairDevice` | 0x0850 | the suggested device name: a generic NameComponent's value, not empty |
| `LinkHint` | 0x0852 | the CA device's candidates for a later direct path: the value of invite.md §6.1's `LinkHint` (`LinkKey` 0x05B0, `LinkCandidate` 0x05B2) |

The numbers are ndn-namespace's block 0x0840–0x085F ([README.md](README.md));
0x0840 and 0x0853–0x085F are free. Odd types are critical, even ones skippable.
A reader MUST refuse:

- a record of another type, or octets after the record;
- an unknown odd field inside a record (an unknown even field is passed over);
- a field that appears twice, or a missing required field;
- a `PairRole`, `PairMode` or `PairGoneReason` outside its table; an empty
  `PairDevice`; a `PairContext` or `PairCaCert` that is not one Data.

A `LinkHint` that does not read is passed over: it only helps reach. A writer
MUST write the fields in the order of the grammar; the canonical form drops an
unknown even field.

`PairContext` lets the joiner adopt the context without fetching anything.
`PairCaCert` makes the chain to the anchor one step.

## 4. Approval: every pairing is token then approval

The CA writes in `PairMode` what the namespace's trust context asks in its
`EnrollmentHint`: `TokenThenApproval` (2) when the code's role is in the approval
roles and requires-invite is set, else `Token` (1). The owner's decision is that
every pairing is confirmed: a namespace that offers pairing puts `member` (and
`guest`, if guest codes are made) in its approval roles with requires-invite.
This is policy data in the context, not a CA setting, and a CA MUST NOT write a
mode its held context does not ask. **[verify: S4 `Pairing::make` mode from the
held `EnrollmentHint`; whether `init`'s default hint puts `member` in the approval
roles]**

- **`TokenThenApproval`.** The joiner opens a `device-approval` request that
  redeems `K` once when it is opened (`DeviceApprovalChallenge::requiring_invite`).
  Both screens MUST show the six-digit verification code bound to the requesting
  key and request (ndncert-extensions §7); the CA device's panel lists the
  request with `PairDevice` and the code, and the person compares and approves at
  the CA device (the local-operator path, `ndn_namespace::approver::decide`). The
  joiner waits on `<ca>/CA/STATUS/<id>` (`approval_wait`). The device name alone
  MUST NOT be presented as sufficient to approve.
- **`Token`.** The joiner runs NEW, then CHALLENGE `token` with `K`
  (`ndn_namespace::enroll` with an invite). `RolePolicy` scopes the token to the
  role and `single_key_identity` applies.

Either way the CA enforces its held policy: a request the policy requires to be
approved is not issued on the token alone.

## 5. The contact

The CA device chooses the contact when the code is made, the first that fits the
code width (`PairingPolicy::short_width`, 294) of:

1. each relay the context advertises (trust-context §3.3.11 `RelayEndpoint`),
   endpoints that are IP literals, in preference order. A relay endpoint that is
   a DNS name MUST be resolved by the CA device when the code is made; the code
   carries the address. A relay whose address changes within the code's life
   invalidates the code; the person makes a new one;
2. the CA device's own reachable link-hint candidates, reflexive or mapped
   first. A code whose contact is a host candidate works on that network only:
   `make` MUST say so in its answer with the warning `pair-lan-only` ("this code
   works only on <person>'s home network; add a relay to pair from anywhere").

There is no default relay: an implementation MUST NOT build in a third party's
relay. With no candidate, `make` MUST refuse with `pair-no-contact` (`FixLocal`).
**[verify: S4 contact choice in `Pairing::make`; tests `no_contact_refusal`,
`pair-lan-only` warning]**

On one network the contact reaches the CA device itself, whose first-contact
admission MUST carry `/<ns>/CA/32=hint` while a pairing code is open: ndn-link
§8.6's introduction surface is open while "an offer or a pairing code is open".
**[verify: S5 ndn-link one-condition change; test
`same_lan_code_via_intro_surface_union`]**

## 6. The joiner

### 6.1 Steps

1. Parse the code (`ShortCode::parse`); refuse a code that does not read, or is
   not a pairing code (§2.1), before any dial.
2. Dial the contact as a first contact (`dial_first`): empty hello, no key
   expected. The joiner's scope is the introduction prefixes of `/<ns>/CA`
   (`/<ns>/CA/32=intro`, `/<ns>/CA/32=hint`), which carry the record and no
   NDNCERT name.
3. Fetch `/<ns>/CA/32=hint/<T>`, up to 8 tries.
4. Verify the record (§6.2). On any failure nothing is dialled, adopted or asked.
5. Adopt `PairContext` with the verified fingerprint (`keep::adopt`); take the
   first-contact link down.
6. Dial the relay chosen in check 6 **by its key from the adopted context** as an
   enrollment link for `/<ns>` (ndn-link §8.2): the expected fingerprint, never
   trust on first use.
7. Enrol per `PairMode` (§4): generate the device key, NEW/CHALLENGE, check the
   issued certificate's chain to the anchor, install
   `/<ns>/<role>/<device>/KEY/…`.
8. Close the enrollment link and link to the relay with the new certificate (a
   full link).

**[verify: S5 `ndn_namespace::pair::join` composing `dial_first`, `keep::adopt`,
`enroll`/`approval_wait`; test `relay_redial_is_by_expected_key`]**

### 6.2 Verification order

The joiner MUST verify in this order and stop at the first failure. A failure
before check 5 (the signature) is damage or an impostor and is retryable; a
failure after it is a refusal the CA signed.

1. The Data's name is exactly the one asked.
2. The Content reads (§3.2); `PairContext` parses and is self-consistent: signed
   by an anchor of its own (trust-context §5).
3. `keyed_fingerprint(S, fp(anchor))` equals the code's 10 octets, compared in
   constant time (`verify_truncated_left`), or the anchor's fingerprint equals the
   code's 32 octets for a self-certifying namespace. **This is the expected
   fingerprint check: the anchor is judged here and only here.**
4. `PairCaCert` is issued by that anchor, is currently valid, is not revoked by
   `PairContext`, and is named `/<ns>/CA/KEY/…` with `/<ns>` the code's prefix
   without its last component `CA`.
5. The record's signature verifies under `PairCaCert`.
6. For a `PairHint`: `PairUntil` > now; `PairRole` is member or guest; the relay
   the joiner will redial is in `PairContext` with a `RelayKey`, or is a device of
   the namespace. A `PairGone` is reported here as the fact its reason states.
7. The namespace is not one this device is already a member of
   (`pair-already-member`), and does not overlap one it holds under another
   anchor (`pair-namespace-conflict`): the judgements of invite.md §8.3 S5
   check 10.

**[verify: S5 conformance c49 (refusal order corpus); tests
`forged_hint_adopts_nothing`, `anchor_mismatch_says_make_new_code`]**

## 7. Refusals

Every refusal is a `TrustRefusal` with a stable code, its parameters and a
`NextStep`; the texts are in [mgmt-trust.md](mgmt-trust.md). **[verify: S4 adds the
`pair-*` codes to `ndn_cert::report::code` and mgmt-trust.md]**

| Code | Where | Why (parameters) | NextStep |
|---|---|---|---|
| ShortCode `Device`/`Contact`/`Words`/`Placeholder`/`UnknownWord`/`Checksum`/`Local` (invite.md §17.2) | joiner, step 1 | the code does not read; nothing dialled | `FixRequest` (check the code on the CA device) |
| `pair-not-a-pairing-code` | joiner, step 1 | the device slot names a device, not `/<ns>/CA` | `FixRequest` (an invitation to a space: use join) |
| `pair-unreachable` | joiner, steps 2–3 | the first contact did not answer, or no record after 8 tries (contact) | `RetryLater` |
| `pair-hint-damaged` | joiner, checks 1, 2, 5 | name, parse or signature failed (which) | `RetryLater` |
| `pair-anchor-mismatch` | joiner, check 3 | the anchor's fingerprint differs from the code's | `FixRequest` (make a new code and compare it) |
| `pair-ca-not-certified` | joiner, check 4 | CA certificate not issued by the anchor, expired, or revoked (which) | `UseOtherDevice` (renew the CA on the root device) |
| `pair-expired` | joiner, check 6, or `PairGone` reason 3 | `U` passed (U) | `GetInvite` (make a new code) |
| `pair-used` | `PairGone` reason 1, or `invite-redeemed` | already redeemed (when, by which key name) | `GetInvite` |
| `pair-withdrawn` | `PairGone` reason 2, or `invite-withdrawn` | withdrawn on the CA device | `GetInvite` |
| `pair-already-member` | joiner, check 7 | already in the namespace (identity) | `None` |
| `pair-namespace-conflict` | joiner, check 7 | the namespace is held under another anchor (held vs code fingerprint) | `UseOtherDevice` |
| `invite-out-of-scope`, `single-key-identity` | CA, CHALLENGE | the device name is taken by another key | `FixRequest` or `AskAdmin` |
| `approval-denied`, `approval-expired` | CA | denied at the panel (reason) / no decision in time | `GetInvite` |
| `pair-busy` | CA | a rate bound of §2.5 (retry after) | `RetryLater` |
| `pair-too-many-open` | CA device, make | `open_max` codes open | `FixRequest` (withdraw one or let it expire) |
| `pair-no-contact` | CA device, make | §5: no relay and no reachable candidate | `FixLocal` (add a relay, or pair on the same network) |
| `invite-role-needs-approval` | CA device, make | admin or node asked | `AskAdmin` |

`pair-lan-only` is a warning on a made code, not a refusal (§5).

## 8. Relays: the CA route

A relay carries the pairing without new link kinds or scopes:

- On an enrollment link a relay passes the record name and NDNCERT, both under
  the CA endpoint `/<ns>/CA` (ndn-link §8.1, §8.3).
- A relay routes `/<ns>/CA` toward the CA device only over a full link whose peer
  proves the CA key in its hello: a Membership of `/<ns>/CA/KEY/…` bound to the
  link (ndn-link §5.8), valid, unrevoked, chaining to the held anchor, the peer
  admitted as a held device of that namespace (ndn-link §10, CA routes). An
  enrollment link never gets the route; revoking the CA certificate removes it.
- The CA device MUST therefore supply its CA signer and certificate chain to its
  links (`ndn_link::LinkTrust::own_ca_keys`). **[verify: S4/ca_host or the host's
  link trust implements `own_ca_keys`]**

## 9. Security considerations

- **Trust comes from the expected fingerprint only.** The contact is a first
  contact outside the trust plane: nothing is trusted on its account, and no full
  link and no route forms from it (personal-namespace.md §9).
- **Stolen code** (photographed, overheard). With token then approval (§4), a
  code alone enrols nothing: the person must also compare six digits and approve
  at the CA device. Further bounds: 5-minute default life, one use (the loser of a
  race sees `pair-used`), the panel shows the key that used it, revocation is the
  remedy.
- **Guessed code.** `S` is 128 bits; `T` is an HMAC output and reveals nothing of
  `S`; `K` carries 128 bits. The checksum is no authenticator and MUST NOT be
  relied on as one.
- **Malicious record** (a relay or on-path party answers). It cannot pass checks
  3–5 without the anchor whose keyed fingerprint matches under `S` and a CA
  certificate the root issued. A hostile first contact learns only that someone
  dialled and can answer only within the introduction-prefix scope; a hostile
  relay can drop the exchange (`pair-unreachable`), not subvert it.
- **Token confidentiality.** `K` never appears in the record; it is derived on
  both sides and sent only inside NDNCERT's encrypted CHALLENGE.
- **Denial of service at the CA.** Records are made on request and an unknown `T`
  answers nothing; NEW is bounded per relay link by enrollment-link limits and at
  the CA by §2.5's bounds; approval records by the `ApprovalStore`'s TTL; open
  codes by `open_max`.
- **Replay.** NDNCERT sessions are ECDH-keyed per request; a spent token answers
  `invite-redeemed`; a replayed record is checked against the signed `U` and
  adopting the same context twice changes nothing; a replayed `PairGone` is only
  a refusal.
- **The approval panel.** A local operator's decision is recorded as such, with no
  signature claimed; the panel is as trustworthy as the local socket. Only the
  person's own verbs (`approve <digits>`, through `ndn_namespace::approver::decide`)
  may decide, and they MUST be refused to sandboxed apps.
- **Compromise of the CA device.** The root device revokes the CA certificate in a
  new context version; records signed under it then fail check 4, so open codes
  die with the key. If the CA device is also the root device, recovery follows
  [recovery-kit.md](recovery-kit.md); codes made before a recovery are not carried
  over.
- **Residuals.** A code carries one network address, so whoever sees it learns the
  relay's (already published) address. A relay address that changes within a
  code's life breaks the code (fail closed; make a new one). A link that proved
  the CA key keeps the CA route until revocation even if the CA certificate's
  validity period ends during the link (ndn-link checks it at hello time only).
  A LAN-only code needs the CA device's introduction surface open while it is
  open.

## 10. Golden vectors

Neutral conformance cases (ndn-sim), continuing after c45:

- **c46**: a fixed `S`, anchor and code text → payload, words, checksum, `T`, `K`,
  keyed fingerprint. Also `ndn-namespace/src/pair/tests.rs`.
- **c47**: a fixed `PairHint` → exact octets and the signed Data (fixed Ed25519
  key). Also in `pair/tests.rs`.
- **c48**: `PairGone` for each reason. Also in `pair/tests.rs`.
- **c49**: refusal order: a corpus of bad records → the first failing check of
  §6.2. **[verify: S5]**
- **c50**: one use: two CHALLENGEs with the same `K` → issued, then
  `invite-redeemed`. **[verify: S5]**
