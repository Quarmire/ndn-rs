# Pairing: enrolling one's own device by a short code

- **Status:** Draft
- **Scope:** The pairing code a device that runs a namespace's CA shows, so that
  another device of the same person enrols into the namespace by reading it: the
  code's form, what is derived from it, the CA's signed records
  `/<ns>/CA/32=hint/<T>` (`PairHint`, `PairGone`) and their TLV numbers, the code's
  lifetime and limits, how the first contact is chosen, the order in which the
  joiner verifies, the approval every pairing goes through, the refusals and
  their next steps, and the security properties. Implemented by
  `ndn_namespace::pair` (derivations, `pair::wire` records, `pair::ca` the CA
  side, `pair::join` the joiner side).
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
  `ndn-invite/intro/fp/1`, the same computation, from `ndn-pair-code`, which
  ndn-namespace uses without ndn-invite or the data layer); for a self-certifying namespace
  (the anchor's fingerprint appears as the `161=*` component of `ca-prefix`), all
  32 octets of the anchor's fingerprint (`code_fingerprint`).

A payload whose fingerprint is not 10 or 32 octets MUST be refused.

### 2.3 Derivations

From `S`, under labels of their own so a pairing secret and an introduction
secret never derive the same value (invite.md §4.5, pairing row):

| Value | Derivation | Use |
|---|---|---|
| hint token `T` | `HMAC-SHA256(key = S, "ndn-namespace/pair/hint/1")[0..16]` (`hint_token`) | names the record `/<ns>/CA/32=hint/<T>` (`hint_record_name`, ndn-pair-code's `hint_name`) |
| enrolment token `K` | `<role> "-" hex(HMAC-SHA256(key = S, "ndn-namespace/pair/token/1")[0..16]) "-until" U` (`enrolment_token`) | an ordinary invite token (ndncert-extensions §5.1), redeemed once inside NDNCERT's encrypted CHALLENGE |

`<role>` is `member` or `guest`; `hex` is lower case, 32 characters; `U` is the
code's expiry in Unix seconds, decimal, which the joiner reads from the signed
record (`PairUntil`).

`K` MUST NOT appear on any wire other than inside NDNCERT's encrypted CHALLENGE.
In particular the record carries no token: it crosses a relay unencrypted.

### 2.4 What the CA keeps

On making a code the CA MUST record an ordinary invite (`CaInvites`) whose stored
value is the hash of `K`, together with `T`, the role, the mode (§4), `U` and,
when the code was made with one, the CA device's own `LinkHint` (its value, hex),
and MUST then forget `S` and `K`. A read of the CA's store yields neither the code
nor the token (`Pairing::make`, `ndn_cert::InvitePairing`). Everything a record
carries is read from that store and the context store when it is answered, so an
open code survives the CA's restart or its move to another process on the same
PIB, its record still naming its link (§6.2 check 6).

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
  with `pair-too-many-open` (`Pairing::make`). A code is a CA invite with
  `pairing` set: it is listed and withdrawn as an invite (`CaInvites::{list,
  withdraw}`, mgmt `ca/invite-list` and `ca/invite-withdraw`); there is no
  pairing-only list or withdraw.
- **A request's life is the code's.** A `device-approval` request that redeemed
  a code's token is pending until `U` at the latest (the CA's request lifetime
  when that ends first): `U` is recorded with the request as its deadline
  (`ApprovalRecord::expires_secs`; `code_until` keeps `U` itself, which a decision does not move), judged by the CA's
  clock against that data, never a timer. Past it the request is not pending,
  `approve` refuses it `pair-request-expired` (`GetInvite`: make a new code and
  ask them to pair again), and its requester is told it expired. A request without a code keeps
  the CA's request lifetime.
- **Rate.** The CA MUST bound the requests that present a pairing token: at most
  `PairingPolicy::new_per_minute` (default 30) per minute across the CA, and
  at most `PairingPolicy::sessions_per_code` (default 3) distinct requesting
  keys per open code; beyond either it answers `pair-busy` (parameter `limit`:
  `per-minute` or `per-code`). The per-minute bound counts every request whose
  token is not an invite link's: an open code's, a spent code's, and one the CA
  never made (a guess). The per-code sets of codes that ended are dropped. The CA
  also holds at most 1024 NDNCERT sessions (`ca-busy`). These bound denial of
  service, not guessing (§9).
- **Roles.** A code MAY enrol `member`, `guest` or `node`, each only where §4
  confirms that role (approval roles with an invite required). Making a code for
  admin MUST be refused with `invite-role-needs-approval` (`FixRequest`): an
  admin can decide every request, so it enrols only by an approval-only admin
  invite (mgmt-trust.md, Invites). A `node` code enrols the person's own
  always-on box as `/<ns>/node/<device>`; once approved it holds exactly a
  node's powers, relaying included (§9).
- **Namespace CA only.** A CA whose key is not `/<ns>/CA` certified by the
  namespace's root (a demo CA) makes no codes: `pair-no-namespace`.

## 3. The records

### 3.1 Name and signature

- **Name:** `/<ns>/CA/32=hint/<T>`, `T` as one generic component of 16 octets.
- **Signed by the CA key** `/<ns>/CA/KEY/…`, whose certificate the namespace
  root issues; the KeyLocator is the CA certificate's name (`sign_record`).
- `FreshnessPeriod` 0, `NoCache`: no cache answers for the CA. The CA makes the
  record on request and MAY reuse the signed Data for `HINT_CACHE` seconds, as
  invite.md's hint, only while the record it would make now is the same, octet
  for octet: the record is rebuilt (the code's invite read from the store, the
  newest context and its lineage read alone) on every answer, so a newer context is carried at once;
  the cache saves only the signature.
- An Interest for a `T` the CA does not know MUST answer nothing: the producer is
  no oracle (`Pairing::answer`, served under `<prefix>/CA/32=hint`). The CA keeps
  an index of the codes it holds, so such an Interest reads no store.

### 3.2 Content

The Content is exactly one of:

```text
PairHint = PAIR_HINT { PairUntil PairRole PairMode [PairDevice] PairContext PairCaCert [LinkHint]
                       [PairLineage] }
PairGone = PAIR_GONE { PairGoneReason PairContext PairCaCert }
```

| TLV | Type | Value |
|---|---|---|
| `PAIR_HINT` | 0x0841 | the open code's record |
| `PAIR_GONE` | 0x0843 | the spent code's record |
| `PairUntil` | 0x0845 | NonNegativeInteger: `U`, Unix seconds |
| `PairRole` | 0x0847 | NonNegativeInteger: 1 member, 2 guest, 3 node (admin has no number) |
| `PairMode` | 0x0849 | NonNegativeInteger: 1 token, 2 token then approval |
| `PairContext` | 0x084B | the namespace's newest trust-context Data, byte for byte |
| `PairCaCert` | 0x084D | the CA's certificate Data |
| `PairGoneReason` | 0x084F | NonNegativeInteger: 1 used, 2 withdrawn, 3 expired |
| `PairDevice` | 0x0850 | the suggested device name: a generic NameComponent's value, not empty |
| `LinkHint` | 0x0852 | the CA device's own link hint: the value of invite.md §6.1's `LinkHint` (`LinkKey` 0x05B0, `LinkCandidate` 0x05B2); a first contact at the CA device's own address is judged by it (§6.2 check 6) |
| `PairLineage` | 0x0854 | the shortest lineage of a self-certifying namespace up to `PairContext` (`ndn_cert::shortest_lineage`): trust-context Data, whole, oldest first, version 1 first; absent for any other namespace and at version 1 |

The numbers are ndn-namespace's block 0x0840–0x085F ([README.md](README.md));
0x0858 is `NodeEndpoints` (§4, the value of a node's CHALLENGE parameter, not a record field);
0x0840, 0x0853, 0x0856 and 0x0859–0x085F are free; 0x0855 and 0x0857 are
[hub-code.md](hub-code.md)'s. Odd types are critical, even ones
skippable.
A reader MUST refuse:

- a record of another type, or octets after the record;
- an unknown odd field inside a record (an unknown even field is passed over);
- a field that appears twice, or a missing required field;
- a `PairRole`, `PairMode` or `PairGoneReason` outside its table; an empty
  `PairDevice`; a `PairContext` or `PairCaCert` that is not one Data; an empty
  `PairLineage`, or one holding anything but whole Data.

A `LinkHint` that does not read is passed over: it only helps reach. A writer
MUST write the fields in the order of the grammar; the canonical form drops an
unknown even field.

`PairContext` lets the joiner adopt the context without fetching anything, and
lets it judge `PairCaCert` against the code's anchor for a gone mark as for a
hint. It is the newest version of the namespace's context the CA device holds
**when it answers**, read from its context store (signed durable data), never a
version cached when the code was made: a version made after the code that
revokes the CA's certificate, or a certificate on its chain, is the one the
joiner judges, and check 4 refuses (`pair-ca-not-certified`, signed by the CA).
With no stored context of the namespace the CA answers nothing; when the newest
stored version cannot be read it answers nothing, never an older version in its
place, and `make` and the CA's start refuse `ca-store-unreadable` (fail closed).
`PairCaCert` makes the chain to the anchor one step.

`PairLineage` is R11's lineage (invite.md §12 `anchor`, trust-context.md §4.5):
for a self-certifying namespace (every person's `/user/<hash>`) it is what lets
the joiner check `PairContext` against the namespace's name with nothing routed
to `/<ns>` (§6.1 step 6). The CA builds it from the versions its context store
keeps before the newest, version 1 first; a stored version that does not read,
or no version 1, answers nothing (`ca-store-unreadable` at `make`). It travels
within invite.md §16.4's bounds (16 versions, 40 KiB): `make` refuses a code
whose lineage is over them with `lineage-too-long` (adopt the namespace by its
link on the new device first, then pair: a joiner holding the namespace adopts
nothing). A record answered after the namespace moved past the bound still
carries it, and the joiner refuses it with that code.

## 4. Approval: every pairing is token then approval

The mode is policy data in the namespace's trust context, not a CA setting.
Every pairing is confirmed at the CA device: the CA MUST make a code only when
the newest held context's `EnrollmentHint` puts the code's role in the approval
roles with an invite required, and then writes `TokenThenApproval` (2). Otherwise
it MUST refuse to make the code with `pair-needs-confirmation` (`FixLocal`): a
code alone never enrols a device. A CA never writes `Token` (1); the value stays
on the wire for a reader. A new namespace's default hint
(`EnrollmentHint::namespace_default`) puts admin, node and member in the approval
roles with an invite required.

The joiner opens a `device-approval` request that redeems `K` once when it is
opened (`DeviceApprovalChallenge::requiring_invite`). The CA MUST redeem it only
for a key under the code's own `/<ns>/<role>` (the invite's scope): a member
code never opens an admin, node or guest request; the refusal is
`invite-out-of-scope` and spends nothing. The request records the code's invite
id, its `PairDevice`, as its deadline the code's `U` (§2.5), and the fingerprint of the key
the joiner's enrolment link proves, which the joiner sends inside its CHALLENGE
(`ndn_cert::approval::LINK_PARAM`, from `PairLinks::link_fingerprint`): the request key is
another key, so the link is bound to the request by this recorded value, never by the request
key's fingerprint. The value is encrypted under the NDNCERT session key, so it is
authenticated only to the session that redeemed the code — to whoever holds the code — not
signed by the request key; the CA's device compares it with the handshake-proven key of the
link that carries each packet (ndn-link §8.1), and §9 states what a code holder can claim
(`ApprovalRecord::{invite_id, suggested_device, expires_secs, code_until, link_fingerprint,
endpoints}`). A joiner by a **node** code also sends the endpoints it takes links at, at most 8
concrete unicast addresses (never a wildcard `0.0.0.0:P` or `[::]:P`: its links resolve a
wildcard bind to this host's interface addresses on `P`), as the CHALLENGE parameter
`node-endpoints` (`ndn_cert::node_endpoints`): the TLV `NodeEndpoints` 0x0858 = { `NodeEndpoint`
0x0655 (1 to 8: the address's 4 or 16 octets, then the port's 2, big-endian), `NodeEndpointsSig`
0x0657 }, base64url without padding, the signature by the request key (Ed25519 or ECDSA P-256)
over `"ndn-pair-node-endpoints\0"`, the request key's Name TLV and the `NodeEndpoint` TLVs as
sent. The CA verifies it under the request's public key, refuses it from a key that is not
`/<ns>/node/<device>` (or at a CA with no namespace) and records the endpoints with a request it
opens (`ApprovalRecord::endpoints`), reading the parameter only when it opens a new request. A
refusal is a CHALLENGE failure whose parameter `refusal` names its code
(`ChallengeOutcome::Refused`, `node_endpoints::Refused`), never read from the failure's text:
`pair-endpoint-invalid`, `pair-endpoint-not-a-node` or `pair-endpoint-no-namespace` (§7); no
request is opened and the code is not used. `approvals list` and the panel show them. Both
screens MUST show the
six-digit verification code bound to the requesting key and request
(ndncert-extensions §7); the CA device's panel lists the request with
`PairDevice`, the invite id and the code, and the person compares and approves at the CA device
(the local-operator path, `ndn_namespace::approver::decide`). The joiner waits on
`<ca>/CA/STATUS/<id>` (`approval_wait`). The device name alone MUST NOT be
presented as sufficient to approve. A joiner given `Token` runs NEW, then
CHALLENGE `token` with `K`; the CA's held policy decides either way. Whatever
policy the CA runs, its `token` challenge MUST refuse the token of a code whose
stored mode is `token-then-approval` with `invite-needs-approval`, unspent
(`InviteInfo::requires_approval`): a restart under a wider policy never lets a
pending code issue by its token alone.

## 5. The contact

The CA device chooses the contact when the code is made, the first that fits the
code width (`PairingPolicy::short_width`, 1024) of:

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
relay. With no candidate, `make` MUST refuse with `pair-no-contact` (`FixLocal`)
(`Pairing::make`).

On one network the contact reaches the CA device itself. Its first-contact
admission MUST carry exactly the record names `/<ns>/CA/32=hint/<T>` of the
codes the CA still lists, open or ended (used, withdrawn, expired; until the
invite store forgets them, 30 days after they ended, judged at every ask), and nothing else of the CA
(`Pairing::lists_hint`, `Pairing::any_listed`), so a joiner with an ended code reads the signed
`PairGone` and is told why and to make a new code, never "did not answer".
`T` derives one-way from the code's secret `S` (§2.3): only who holds the code
can name its record, and an unknown `T` answers nothing (§3.1). ndn-link §8.6's
introduction surface is open while "an offer or a pairing code is open"
(`Pairing::open_hint_prefix`) or a listed code's exact name is asked.

## 6. The joiner

### 6.1 Steps

1. Read the code (`read_code` over `ShortCode::parse`); refuse a code that does
   not read (`pair-code-unreadable`), names a CA under `/localhost` or
   `/localhop` (the same code: its record would be asked of the joiner's own
   management) or is not a pairing code (`pair-not-a-pairing-code`) before any
   dial.
2. Dial the contact as a first contact (`PairLinks::dial_first`): empty hello, no
   key expected. The joiner's scope is the introduction prefixes of `/<ns>/CA`
   (`/<ns>/CA/32=intro`, `/<ns>/CA/32=hint`), which carry the record and no
   NDNCERT name.
3. Fetch `/<ns>/CA/32=hint/<T>`. A dial (steps 2 and 7), this fetch and the
   enrolment's exchanges are asked again, after pauses of 0.25 s to 2 s, where
   they get no link, no route or no answer: for 20 s over all of them together. A
   relay that has just started refuses at once until the CA's device links to it.
4. Verify the record (§6.2). On any failure nothing more is dialled, adopted or
   asked.
5. Take the first-contact link down, whatever the record said: it proved nothing.
   A node code's joiner then gathers the endpoints it takes links at
   (`PairLinks::endpoints`: a wildcard bind resolved to this host's interface
   addresses on its port, and the addresses configured to reach it) and checks them
   (`ndn_cert::node_endpoints::check`), refusing `pair-endpoint-invalid` before
   anything is adopted, dialled or asked. A node that does not listen sends none.
6. Adopt `PairContext` with the verified fingerprint and the record's
   `PairLineage`, with no network (`keep::adopt_introduced`, R11's one path): a
   self-certifying namespace is checked against its name by the lineage, its
   offline mark (the digests of every version taken) is stored durably before
   the keyring takes it, and the first fetch of it by name confirms those
   versions or tells of another line (`refresh`); any other namespace is adopted
   from `PairContext` alone. Refusals are the adoption's: `lineage-too-long`,
   `lineage-gap`, `context-not-stored`.
7. Dial the relay check 6 chose **by its key from the verified context** (or the
   CA device by the key its record names) as an enrollment link for `/<ns>`
   (ndn-link §8.2): the expected fingerprint, never trust on first use. The
   context is adopted first so the link is made holding the namespace: the
   relay is identified on it at once, and a link dialled by key is not made
   again when its namespace comes to be held (ndn-link §13.3) while NDNCERT
   runs over it.
8. Enrol per §4: generate the device key, NEW/CHALLENGE, check the issued
   certificate's chain to the anchor, install `/<ns>/<role>/<device>/KEY/…`.
9. Link to the relay again with the new certificate (a full link); on a refusal,
   close the enrollment link.

`ndn_namespace::pair::join` composes these.

**Person encryption key.** An admin or member joiner makes its delivery key
before NEW and puts `ENC_DELIVERY` (`0x040C`: the delivery-key Data, signed by
its device key) in the NEW body after `cert_request`; a CA without it skips
the field. The CA keeps it with the pending request. On SUCCESS for an admin
or member subject, it checks the Data (named `<identity>/32=enc/<id>` under
the requested identity, KeyLocator naming the requested key, signed by the
`cert_request`'s key, X25519 content), stores it, seals and
publishes one grant of the current key, and appends the grant Data as
`enc_grant` to the SUCCESS answer, inside the session envelope; an older
joiner skips it. A guest or node subject's `ENC_DELIVERY` is ignored. A
replayed request gets a grant only the genuine delivery key opens. After
approval the fresh NEW carries `ENC_DELIVERY` again. With no field, a bad
one, or a CA without the key, the device joins without the key and the root
device's catch-up pass grants it later (trust-context.md §3.3.14). A device
whose request a person approved also gets the person's earlier keys, from the
root device its code led to (trust-context.md §3.3.14, "Older keys").

### 6.2 Verification order

The joiner MUST verify in this order and stop at the first failure. A failure
before check 5 (the signature) is damage or an impostor and is retryable; a
failure after it is a refusal the CA signed.

1. The Data's name is exactly the one asked.
2. The Content reads (§3.2); `PairContext` (a hint's or a gone mark's: both
   carry one, and a gone mark without it does not read) parses and is
   self-consistent: signed by an anchor of its own (trust-context §5).
3. `keyed_fingerprint(S, fp(anchor))` equals the code's 10 octets, compared in
   constant time, or the anchor's fingerprint equals the code's 32 octets for a
   self-certifying namespace, and the context is the code's namespace's. **This
   is the expected fingerprint check: the anchor is judged here and only here.**
4. `PairCaCert` is named `/<ns>/CA/KEY/…` with `/<ns>` the code's prefix without
   its last component `CA`, is currently valid, is issued by that anchor and is
   not revoked by `PairContext`, for a gone mark as for a hint.
5. The record's signature verifies under `PairCaCert`.
6. A `PairGone` is reported as the fact its reason states. For a `PairHint`:
   `PairUntil` > now; and the code's first contact is either a relay
   `PairContext` lists with its `RelayKey` (that relay is redialled by that key),
   or the CA device's own address named in the record's `LinkHint` with its
   `LinkKey` (the CA device is redialled by that key). Any other contact is
   refused with `pair-contact-unknown`: there is nothing to dial by an expected
   key.
7. The namespace is not one this device is already a member of
   (`pair-already-member`), and does not overlap one it holds under another
   anchor (`pair-namespace-conflict`): the judgements of invite.md §8.3 S5
   check 10.

A conforming reader stops at the same check as conformance case c49.

### 6.4 A server that is given a code over its link

A server that waits to become a Hub is dialed by the CA's device, and both prove the
server's own code ([hub-code.md](hub-code.md), ndn-link §8.12). What it enrols by is
then an ordinary code of this document, given to it over that link:

- **Made** by `Pairing::offer`: role `node`, the device name the person chose, a
  secret of its own (nothing of it follows from the server's code), and **no first
  contact**. Its record's `LinkHint` has the key of the CA's device and no address.
  It counts among the open codes (§2.5) and is withdrawn when the server isn't reached.
- **Joined** by `pair::join::join_offered`: §6.1 without its dials. All of it goes over
  the link the server has, for the namespace that link was said to be for and the role
  `node` alone. In the place of the first contact, check 6 (§6.2) takes the
  key that link proved: the record's `LinkHint` has to name it, else
  `pair-contact-unknown`. A request that a former try
  left waiting is made anew by this offer, with the key it has: the CA may have certified
  that key already, and certifies no other in this name then. The server says no endpoints (§4); the address that was
  dialed is the one the person's devices are told.
- **Let in** by `Pairing::let_in`, without a comparison of six digits: the person said
  yes to this server before it was dialed, and both proved the code since. It approves
  the one request that redeems this offer, if its key is of exactly the node offered and
  it names the link key the server proved, and denies any other. It then waits for the end of the link. The
  server closes it with 0x03 once it has its certificate, and with another code or none
  when it won't get one; only the first is a pairing, and only if a request of that name and of the link key
  the server proved was certified. It waits until the offer's `U`, and 15 s longer for a
  server that was let in. A server therefore keeps its link key when it starts again. The offer is withdrawn in every case.

## 7. Refusals

Every refusal is a `TrustRefusal` with a stable code, its parameters and a
`NextStep`; the codes are `ndn_cert::report::code`'s `pair-*` entries and their
texts are in [mgmt-trust.md](mgmt-trust.md).

| Code | Where | Why (parameters) | NextStep |
|---|---|---|---|
| `pair-code-unreadable` | joiner, step 1 | the code does not read (a ShortCode error of invite.md §17.2), names a CA under `/localhost` or `/localhop`, or its first contact is no address; nothing dialled (error) | `FixRequest` (check the code on the CA device) |
| `pair-not-a-pairing-code` | joiner, step 1 | the device slot names a device, not `/<ns>/CA` (device) | `FixRequest` (an invitation to a space: use join) |
| `pair-unreachable` | joiner, steps 2–3, 6 | the first contact or the relay did not answer, or no record came, within 20 s of asking (contact, tries) | `RetryLater` |
| `pair-endpoint-invalid` | joiner, after step 5; or the CA's `device-approval` refusal | a node's endpoints include a wildcard, port 0, a multicast or broadcast or IPv4-mapped address, a repeat, or more than 8 (endpoints, error); at the CA, a value that does not read or is not signed by the request key (error). Nothing is opened and the code is not used | `FixLocal` (fix where the link socket listens) |
| `pair-endpoint-not-a-node` | the CA's `device-approval` refusal | endpoints from a key that is not `/<ns>/node/<device>` (error); nothing opened | `FixRequest` (pair by a node code) |
| `pair-endpoint-no-namespace` | the CA's `device-approval` refusal | the CA is no namespace's CA (error); nothing opened | `UseOtherDevice` (pair with the namespace's own CA) |
| `pair-contact-unknown` | joiner, check 6 | the first contact is neither a listed relay with its key nor the CA device's own address in the record (contact, namespace) | `GetInvite` |
| `pair-hint-damaged` | joiner, checks 1, 2, 5 | name, parse or signature failed (which) | `RetryLater` |
| `pair-anchor-mismatch` | joiner, check 3 | the anchor's fingerprint differs from the code's | `FixRequest` (make a new code and compare it) |
| `pair-ca-not-certified` | joiner, check 4 | CA certificate not issued by the anchor, expired, or revoked (which) | `UseOtherDevice` (renew the CA on the root device) |
| `pair-expired` | joiner, check 6, or `PairGone` reason 3 | `U` passed (U) | `GetInvite` (make a new code) |
| `pair-used` | `PairGone` reason 1, or `invite-redeemed` | already redeemed (when, by which key name) | `GetInvite` |
| `pair-withdrawn` | `PairGone` reason 2, or `invite-withdrawn` | withdrawn on the CA device | `GetInvite` |
| `pair-already-member` | joiner, check 7 | already in the namespace (identity) | `None` |
| `pair-namespace-conflict` | joiner, check 7 | the namespace is held under another anchor (held vs code fingerprint) | `UseOtherDevice` |
| `invite-out-of-scope` | CA, CHALLENGE | the key is not under the code's `/<ns>/<role>` (nothing spent) | `FixRequest` |
| `single-key-identity` | CA, NEW / CHALLENGE | the device name is held by another key's valid certificate; no approval takes it over (nothing spent) | `FixRequest` (another device name, or revoke the old one) |
| `invite-needs-approval` | CA, CHALLENGE `token` | the code runs token then approval; its token alone never issues (nothing spent) | `FixRequest` |
| `request-denied`, `request-expired` | joiner, waiting | denied at the panel (reason) / no decision in time; a request made by a code ends with the code (§2.5) (request, error) | `Enroll` (pair again) |
| `pair-request-expired` | CA device, `approve`/`deny` | the request was made by a code whose life ended (§2.5): it is no longer pending (request, expired) | `GetInvite` (make a new code; they pair again) |
| `approval-expired` | CA device, `approve`/`deny` | a request made without a code expired undecided (request, expired) | `None` (the device must ask again) |
| `lineage-too-long` | CA device, make; joiner, step 6 | the namespace's shortest lineage is over 16 versions or 40 KiB (namespace, error) | `Adopt` (adopt it by its link on the new device, then pair) |
| `pair-busy` | CA, CHALLENGE with a code's token | per-minute or per-code bound of §2.5 (limit, max, retry after) | `RetryLater` |
| `pair-too-many-open` | CA device, make | `open_max` codes open (open, max) | `FixRequest` (withdraw one or let it expire) |
| `pair-no-contact` | CA device, make | §5: no relay and no reachable candidate | `FixLocal` (add a relay, or pair on the same network) |
| `pair-needs-confirmation` | CA device, make | the context does not put the role in the approval roles with an invite required (namespace, version, advertised) | `FixLocal` |
| `pair-no-namespace` | CA device, make | the CA is not a namespace's `/<ns>/CA` (prefix) | `FixLocal` |
| `invite-unknown` | CA device, withdraw (`ca/invite-withdraw`) | no invite, so no code, with that id (id) | `FixRequest` |
| `invite-role-needs-approval` | CA device, make | admin asked | `FixRequest` |

`pair-lan-only` is a warning on a made code, not a refusal (§5).

## 8. Relays: the CA route

A relay carries the pairing without new link kinds or scopes:

- On an enrollment link a relay passes the record name and NDNCERT, both under
  the CA endpoint `/<ns>/CA` (ndn-link §8.1, §8.3). It admits enrollment links
  for `/<ns>` only as a device of `/<ns>` whose role the link policy lets relay
  (ndn-link §8.1: a certificate of its link key or a membership; `node` by
  default): an advertised relay (`[[ca.relay]]`) is a device of the namespace.
  The CA device itself, when its role may not relay, admits them only while a
  code of `/<ns>` is open (`Pairing::code_open_for`, the CA's namespace compared for
  equality), or for a peer whose link key is the one requests made from a code
  recorded (§4; a device that pairs again holds several, and the link carries what any
  of them allows), while one is pending (until `U`) or for
  `ndn_cert::approval::DECIDED_LINK_SECS` (240 s, two enrolment idle windows) after its
  recorded decision (`ApprovalRecord::link_until`), not the days the decision is kept
  (`Pairing::code_requests_for`, giving a `CodeRequest { status, poll }` each): such a link
  then reaches only `<ns>/CA/STATUS/<id>`, the CA's own key and certificates
  (`/<ns>/CA/KEY/…`, what validates the status answer, approved or denied), and, unless the
  request is denied (`poll` is `None`: its status alone tells the joiner), the NDNCERT
  exchange each poll of the request runs (`<ns>/CA/NEW` and names under
  `<ns>/CA/CHALLENGE`: every poll is a fresh NEW, under an NDNCERT request id drawn then,
  so no fixed name covers it; the CA judges each NEW as from any requester: it opens a
  request only with a live code's token, an approval for its key, or for a role its policy
  takes uninvited requests for, §9) and, hinted toward `/<ns>/CA`, the names under its
  request's key (its issued certificate), so it learns its outcome and fetches its
  certificate. It
  checks that again for every packet on such a link and closes the link once
  neither holds, and delivers them only to its CA: Interests under `/<ns>/CA`,
  or hinted toward it (ndn-link §8.1, "Enrollment that ends at the CA");
  otherwise it refuses with `enrollment-ca-no-open-code`.
- The joiner fetches its issued certificate (`<identity>/KEY/…`, outside the CA
  endpoint) with a ForwardingHint naming the CA endpoint `/<ns>/CA`
  (`ndn_cert::client::fetch_issued_cert_via`): the relay routes the endpoint, not
  the namespace.
- The record is signed by a namespace the joiner does not hold yet: the joiner's
  host carries `/<ns>/CA/32=hint` in transit for the length of the join, as an
  introduction's hint (invite.md §12.1), so its forwarder passes the record to
  the join unvalidated; the join judges it by §6.2.
- A relay routes `/<ns>/CA` toward the CA device only over a full link whose peer
  proves the CA key in its hello: a Membership of `/<ns>/CA/KEY/…` bound to the
  link (ndn-link §5.8), valid, unrevoked, chaining to the held anchor, the peer
  admitted as a held device of that namespace (ndn-link §10, CA routes). An
  enrollment link never gets the route. The route ends, the link staying, when
  the CA certificate (or an issuer sent with it) passes its signed NotAfter, and
  when an adopted context version revokes it or no longer lists the endpoint.
- Supplying the CA signer and certificate chain to the links is the host's duty:
  a host that runs a CA MUST return it from its link trust's
  `ndn_link::LinkTrust::own_ca_keys` (`OwnMembership { namespace, chain, signer }`),
  or no relay routes `/<ns>/CA` to it.

## 9. Security considerations

- **Trust comes from the expected fingerprint only.** The contact is a first
  contact outside the trust plane: nothing is trusted on its account, and no full
  link and no route forms from it (personal-namespace.md §9).
- **Stolen code** (photographed, overheard). With token then approval (§4), a
  code alone enrols nothing: the person must also compare six digits and approve
  at the CA device. A code opens a request only under its own role, and never
  under a device name another key holds (the single-key rule binds approvals
  too: nothing expresses a re-key), so a wrong tap admits at most a device of
  the code's role under a free name. Further bounds: 5-minute default life, one use (the loser of a
  race sees `pair-used`), the panel shows the key, the requested role and the invite that used
  it, revocation is the remedy.
- **A node code grants relay power once approved** (residual). A `node` code enrols a device
  that, under the default link policy, may relay for the namespace's devices (`relay_roles`)
  and make direct paths (personal-namespace.md, link policy). It is made only where the context
  confirms node (§4), so the same bounds hold: six digits compared and an explicit approval at
  the CA device, whose panel names the role `node`; one use; a 5-minute default life; the
  request ends with its code; and the enrolment link carries only what the R28/R30 rules let a
  pending or decided request reach. A wrong tap on a node request therefore admits a relay, not
  just a device: approve a `node` request only for one's own box. The node holds exactly a
  node's powers (nothing records how it enrolled), and revocation is the remedy. Admin is never
  offered by code.
- **A node's endpoints are its own claim** (R42). A node joining by a node code sends where it
  takes links (`NodeEndpoints`, §4), signed by its request key: the signature says which key
  claims the list, so it cannot be moved onto another request, but it proves no reachability —
  a code holder can list any concrete unicast addresses, as it can choose its device name. The
  panel and `approvals list` show them as what the node says. The list is built from the
  node's own knowledge only (its interfaces' addresses on the link socket's port and the
  addresses configured to reach it), never from what a linked peer reports seeing it at, so a
  peer cannot put an address into it or block a pairing through it.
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
  the CA by §2.5's bounds; a namespace CA takes at NEW only device keys
  `/<ns>/<role>/<device>/KEY/<id>` (`RoleLayoutPolicy`) and `device-approval`
  refuses any other key, so pending groups are the four roles. Requests without
  an invite may hold at most `MAX_UNINVITED_PENDING` (half of `MAX_PENDING`) and
  `MAX_PENDING_PER_PREFIX` per role; the invite is checked before those caps and
  invited requests are not counted against them, so strangers cannot crowd out
  a real code's request. Approval records end by the `ApprovalStore`'s TTL; open
  codes are bounded by `open_max`.
- **Replay.** NDNCERT sessions are ECDH-keyed per request; a spent token answers
  `invite-redeemed`; a replayed record is checked against the signed `U` and
  adopting the same context twice changes nothing; a replayed `PairGone` is only
  a refusal.
- **The approval panel.** A local operator's decision is recorded as such, with no
  signature claimed; the panel is as trustworthy as the local socket. Only the
  person's own verbs (`approve <digits>`, through `ndn_namespace::approver::decide`)
  may decide, and they MUST be refused to sandboxed apps.
- **Compromise of the CA device.** The root device revokes the CA certificate in a
  new context version; records signed under it then fail check 4 (the record
  carries the newest version the CA device holds when it answers, §3.2), so open
  codes die with the key once that device holds the version. If the CA device is
  also the root device, recovery follows [recovery-kit.md](recovery-kit.md); codes
  made before a recovery are not carried over.
- **Codes made before a recovery** (residual). A code names the anchor of its
  time: after a recovery that replaces the root, a pre-recovery code names the
  **old** anchor. Its token is unknown to the new CA, so through the new root
  nothing answers it (`pair-unreachable`). But a joiner that reaches a
  still-running old root (the `compromised` case of recovery-kit.md) within the
  code's lifetime enrols there: the old root never fetches the recovered version
  (a root device makes versions, it does not fetch them), so its CA answers with
  a context that does not revoke it, and the code's expected fingerprint is that
  old anchor. This is bounded by the code's lifetime (5 minutes by default, 60 at
  most) and is no worse than the attacker making a fresh code with the old key,
  which holding the old root already allows. The remedy after a recovery is to
  make new codes; old ones are useless against the new root anyway. No listing
  marks codes as made before a recovery: nothing held dates a recovery (a
  trust-context version carries no time, an invite records no anchor, CA key
  or version at make), and the new CA holds none of the old codes, which live
  only on the old root. The remedy is said once, in the recovery's outcome.
- **Residuals.** A code carries one network address, so whoever sees it learns the
  relay's (already published) address. A relay address that changes within a
  code's life breaks the code (fail closed; make a new one). A LAN-only code
  needs the CA device's introduction surface open while it is open.
- **Other keys under a kept request** (residual). A peer whose code request is
  kept (pending, or for 240 s after an approval) may send NEW and CHALLENGE for
  keys other than the one it paired with: session ids are fresh per NEW, so the
  challenge name cannot be pinned to the paired key. The CA issues nothing
  without a live token or an approval. A denied request keeps only its status
  name and the CA's own key and certificates (`/<ns>/CA/KEY/…`, public, what
  validates that status answer) reachable, for 240 s: its NEW and CHALLENGE
  are dropped, so the denied joiner hears its denial and its reason and, while
  no other code of the namespace is open, opens no new request over that link.
- **Uninvited requests over a kept request's link** (residual). That NEW and
  CHALLENGE reach the CA as from any requester, so they may open
  `device-approval` requests for any role the CA's policy does not require an
  invite for (`redeem_invite` needs none there): such requests land on the
  person's panel like any uninvited request, bounded by
  `MAX_UNINVITED_PENDING` and `MAX_PENDING_PER_PREFIX`, and are issued only on
  the person's approval after comparing six digits. The link adds reach (the
  CA's device directly) only for the request's link life: pending, or 240 s
  after an approval; never after a denial.
- **The link fingerprint is the code holder's claim** (residual). The CA checks
  the request key's signature on a CHALLENGE only before a new request
  replaces a waiting one (ndncert-extensions §6.1), so when none waits,
  `link-fingerprint` is authenticated only to the NDNCERT session that redeemed
  the code, and nothing ties it to the link that carried the CHALLENGE: a code
  holder can name any link key `F`. The CA's device carries a packet on the link
  proving `F` only if one of the requests naming `F` allows it, and a link
  reaches what any of them allows (`code_requests_for` is the union), so a false
  claim never hides `F`'s own request; the link of `F` gains only the claimant's
  request's status, the CA's public certificates and, unless denied, its NDNCERT
  exchange and key names.
- **The durable link hint at rest** (residual). The LinkHint (CA link public
  key and candidate addresses, including the reflexive public IP) sits in
  owner-only store files for up to 30 days and is shown in `ca/invite-list`
  with `T`. It is never refreshed: a link key or address change after make is
  not reflected in it.
- **Ended codes still listed** (residual). A listed ended code keeps a
  first-contact surface open, for its exact 128-bit names only, for the
  30-day retention.

## 10. Golden vectors

Neutral conformance cases (ndn-sim), continuing after c45:

- **c46**: a fixed `S`, anchor and code text → payload, words, checksum, `T`, `K`,
  keyed fingerprint. Also `ndn-namespace/src/pair/tests.rs`.
- **c47**: a fixed `PairHint` → exact octets and the signed Data (fixed Ed25519
  key). Also in `pair/tests.rs`.
- **c48**: `PairGone` for each reason, carrying the context and the certificate;
  a gone mark without its context is refused. Also in `pair/tests.rs`.
- **c49**: refusal order: a corpus of bad records → the first failing check of
  §6.2.
- **c50**: one use: two CHALLENGEs with the same `K` → issued, then
  `invite-redeemed`.
