# Joining by a code (`ndn-join`)

Status: normative; built at refounding stage 6. Crate `crates/app/ndn-join`, over `ndn-policy`,
`ndn-access`, `ndn-object`, `ndn-notice`, `ndn-security`, `ndn-cert`, `ndn-pair-code`,
`ndn-surface` and `ndn-app`; never on `ndn-heap`, `ndn-invite` or `ndn-namespace`. What a link
carries (§6, §6a) is `crates/app/ndn-surface`'s, which knows names and no policy, list or value.

A device of a collection's owner makes a **code**; another person types it. One sealed ask and
its sealed answer tell each device who the other is, and the owner's device signs the policy
version that lets the joiner in ([access.md](access.md) `admit`). **That version alone is the
admission.** Every other record here may be lost at the cost of a new code, never of a wrong
member. A link opened for a joiner is a path and never a right.

The key words MUST, MUST NOT, SHOULD and MAY are as in RFC 2119. `O` is the owner, `D` the
inviting device, `J` the joining device, `p` the collection: its policy (`O`, `pid`).

## 1. Names and wire

| What | Name | Signed by |
|---|---|---|
| ask (Interest, `MustBeFresh`, lifetime 4 s) | `/<D>/32=intro/<ParametersSha256Digest>` | nobody; the asker's proof is inside |
| answer (Data, FreshnessPeriod 0) | the ask's name | `D`'s device key |
| proof (inside the ask, never fetched) | `/<J>/32=ask/<binding>`, empty Content | `J`'s device key |

`binding` = SHA-256(`"ndn-join ask\0"` ‖ `D`'s Name TLV ‖ token ‖ `J_CREDENTIALS` TLV ‖
`J_LINEAGE` TLV, if any), one generic component of 32 octets.

| Type | Name | Value |
|---|---|---|
| 0x0891 | `JOIN_ASK` | the ask's parameters are exactly one: `J_TOKEN`, `J_SEALED` |
| 0x0893 | `J_TOKEN` | 16 octets: which code the ask is for |
| 0x0895 | `J_SEALED` | nonce 12 ‖ tag 16 ‖ ciphertext. In an ask it holds `J_CREDENTIALS`, `J_LINEAGE`?, `J_PROOF`; in an answer `J_RESULT` and, when it lets in, `J_CREDENTIALS`, `J_LINEAGE`? |
| 0x0897 | `JOIN_ANSWER` | the answer's Content is exactly one: `J_SEALED` |
| 0x0899 | `J_CREDENTIALS` | whole Data packets: the person's signed trust context, the certificates from the device's key to that context's anchor (at most 8), and in an ask last the certificate of the person's encryption key |
| 0x089B | `J_LINEAGE` | whole Data packets, oldest first, of a self-certifying person only; at most 16 and 40 KiB |
| 0x089D | `J_PROOF` | one Data packet, the asker's proof |
| 0x089F | `J_RESULT` | a reason, u16 big-endian ([next-step.md](next-step.md) §3). 0 lets in and is followed by the role (u8: 1 read, 2 write) and the Name TLV of the policy version that let the person in; any other value ends the answer |

- Fields come in the order given, each once. Odd types are critical. Even numbers of the block
  are reserved for additive fields: an unknown one is passed over.
- An unknown critical field in an opened answer ends the join with `Upgrade` 160. In an ask it
  is silence, with a line in the log. Any other break is silence for an ask, and an answer that
  breaks the shape counts as no answer.
- An ask and an answer are each one packet of at most 65,536 octets. An inviter MUST know before
  it shows a code that its answer fits (`FixLocal` 161).

**Keys.** The code holds a secret of 16 octets of the system's randomness.

| Value | Made by |
|---|---|
| token | `ndn_pair_code::hint_token(secret)` |
| ask key, answer key, 32 octets each | HKDF-SHA256(ikm = secret, no salt, info = `"ndn-join/ask/1"` or `"ndn-join/answer/1"` ‖ `D`'s Name TLV) |
| sealing | ChaCha20-Poly1305, a fresh nonce each time. AAD of an ask: `D`'s Name TLV ‖ token; of an answer: the ask's whole Name TLV |

The code itself is `ndn-pair-code`'s short code: `D`, one address or relay, the secret, and the
fingerprint of the anchor of `O`, whole for a self-certifying person, else keyed.

## 2. Making and ending codes

- **II1** `p` is this device's person's own (`AskOwner` 160), and the device is an admin or
  member device (`UseOtherDevice` 160).
- **II2** The code names the first address the link layer gives that others can reach, else the
  first relay the person's context advertises. With neither, `invite` looks again for 5 s, then
  answers `RetryLater` 160 and records nothing.
- **II3** Refused before anything is recorded: `p` on hold, or no version of it, or this
  device's person's encryption key, to be used just now (after one `Host::refresh`;
  `RetryLater` 162); `Read` on a collection without a list, a time outside 60 s to 7 days, a 65th
  open code, a code that brings back somebody nobody let go, or a split that a person must settle
  first (`FixRequest` 162); a chain, context,
  lineage or link key this device can't show (`FixLocal` 161).
- **II4** The record is synced before the code is returned, and the policy version it is for was
  before that (`ndn-policy` goes by none that isn't). The code's text is kept nowhere.
- **II4a Bringing somebody back.** Whom a head lets go comes in again only by a code made for them
  by name (`Offer::readmit`). Its record keeps the person and the `rid` of each removal of theirs
  that some head leaves standing then; it undoes those and no later one. No other person can use
  it.
- **II5** `close_code` takes the same turn as an ask. If the person of its claim is known to be
  in by then, the code counts as used; else it is closed, even while nobody can say so. Closing
  again changes nothing.
- **II6** `codes()` lists the id (the token), collection, role, end, one state (open, used by a
  person, expired, closed) and what the last ask is waiting for. Never the secret.
- **II7** A code that ended unused is forgotten 24 h after; until then its holder is told how it
  ended. A used one is kept while its person is in, and 7 days after they were let go.

## 3. Answering

In this order; from step 3 on one ask at a time, whatever its code (the **turn**).

1. **Silence**, a Nack, the same for each: the parameters don't parse; no code has the token; the
   seal doesn't open. A wrong secret isn't counted: a typo is caught by the code's checksum, and
   what is left is guessing 128 bits.
2. **Credentials**, by themselves: the context opens under its own anchor and is valid now; the
   proof has the name `binding` gives and is signed by a key of `J` that chains to that anchor
   under the context's schema; `J` lies under its namespace. Else silence and a line in the log.
   Then, before anything is adopted: the lineage reaches the context, and the encryption
   certificate is the one the context lists (else `FixRequest` 163); the key may sign its
   person's versions (else `UseOtherDevice` 160).
   A key is the one that signed: its name and digest as verified, never what else was shown under
   the same name. Of the certificates shown, only the person's own from that key to the anchor
   are kept, as ones that vouch for nothing.
3. **Whose the code is.** Used by this key: the same answer again, or `AskInviter` 165 if the
   person is known to be in no more. Claimed by this key: go on. Another key's, the same
   person's included: `AskInviter` 160.
4. **Open.** Closed `AskInviter` 162; past its end `AskInviter` 161. A claim of this key goes on
   if its person is in already; while that can't be told it is `RetryLater` 162.
5. **The person** is not the root, a reserved or shared name, this person or above or below it,
   nor above or below one trusted here or about to be (a standing claim's, or one the host was
   asked to take in and hasn't answered of), nor one trusted under another anchor
   (`FixRequest` 163). For the last of these the joiner's device is asked first for its person's
   trust contexts, over its link alone and before the turn, for 15 s at most (`Host::line_of`): if
   what it has follows from what is held here, it is taken, and they are known again. If not, the
   code's `waiting` says to type a code of theirs here: a code of this device never leads to a
   question. This step is asked again once the person is taken in. A code that brings
   somebody back is theirs (`AskInviter` 166). No head removes them by a removal the code doesn't
   undo (`AskInviter` 165). None of these spends the code, and the code's `waiting` says who tried.
6. **Claim**, synced: the key's name and digest, the person, whether they were held here before.
7. **Adopt** (`Host::adopt`, at most 5 s). A refusal that is the joiner's to mend drops the claim
   and answers `FixRequest` 163; any other keeps it: `RetryLater` 162. A call given up on MUST
   take in nobody afterwards.
8. **Again, by what is held now**: step 2 under the held context. A failure drops the claim only
   if the person was held before it; else the claim stays, so that one code never brings in a
   second person. The record keeps that this was passed: without it nobody gets a link.
9. **`Access::admit`**, repeatable. A hold, a split or trouble of its own keeps the claim and
   answers `RetryLater` 162, with the cause in the code's `waiting`; so does a person listed but
   left without a key, whom the next ask gives one. A removal by any head, mergeable or not,
   is looked for once more: `AskInviter` 165.
10. **Use**, synced after the version it rests on; the link is granted; what the links carry
    (§6) is drawn again with this person in it, and the links have it (`Host::links_told`, at
    most 10 s: an answer isn't kept back for them longer); the answer.

An inviter MUST NOT answer anything as done before its record is synced. It waits at most 10 s
for the host, and for one signature, and 30 s for an admission; giving up on one is safe, and the
next ask goes on from what is stored. An ask still waiting for its turn when the joins are
closed begins nothing.

## 4. Joining

- **IJ1** A code that doesn't read, or names a device under `/localhost` or `/localhop`:
  `FixRequest` 160.
- **IJ2** Before anything is sent: a device of this person's own is `FixRequest` 161; one whose
  name lies deeper under a person trusted here by another anchor than the code's is `AskInviter`
  164.
- **IJ3** This device can show who it is (`FixLocal` 161), is an admin or member device
  (`UseOtherDevice` 160) and holds its person's encryption key.
- **IJ4** `Host::reach` until the join ends, however it ends; a failed dial is tried again. A
  relay's name is the ask's ForwardingHint.
- **IJ4a** The code of a person trusted here under another anchor than the code's. A recovery kit
  counts as another anchor also where it is listed here: that a kit signed the last version says
  that somebody recovered with it, and whether it counts here is still to be seen. The link has an
  empty hello, and before `D` hears who asks, the host fetches that person's trust contexts over
  this link alone and takes what follows by the rule for roots (`Host::line_of`;
  trust-context.md §5.2). The last of them MUST be signed by the anchor the code names.
  Or it is what is held here then, and the code names a recovery kit that counts in it: that code
  was made between two versions, of which the kit signs the first and the root it names the
  second, and in the answer (IJ7) that root stands for the kit. Else `AskInviter` 164: somebody
  shows the person's real, public line beside a context of his own.
  - It is what is held then: the join goes on, and nobody is asked anything.
  - It is a version held here before a newer one: `AskInviter` 164.
  - It doesn't follow: this device's person is asked by the host (`Host::ask_about`), never by an
    app, since the answer changes whom every app trusts: both fingerprints, to be compared by voice
    or in person, whether the signatures alone tie it to a version kept here, and the app that
    brought the code, if one did. No is the default.
    The join ends with `AskOwner` 161 and has changed nothing. After a yes the host forgets the
    line it held and takes exactly the one shown; the same code then goes on.
  - Who holds nothing of the person can't tell the last version a kit signed from an earlier one,
    whose root may be stolen by now: a code that names a kit is good there only while the last
    version is that kit's (else `AskInviter` 163), and a new one is needed.
- **IJ5** Asks for 30 s in all: the same Interest while nothing comes; after `RetryLater` 162 a
  new one, 1, 2, 4, then 8 s apart. Then `RetryLater` 161, or 162 if the inviter said so.
- **IJ6** What a stranger on the way can bring about MUST NOT end a join. An answer that doesn't
  open under this ask's name counts as nothing: one that was changed, or that answered an older
  ask. So does one that opens and whose packet `D` didn't sign: the asking goes on, and if nothing
  better comes the end is `RetryLater` 161, saying that what came couldn't be verified, or 162 if
  the inviter had said so.
  What is sealed only a holder of the code can have made, and it alone ends a join. An answer that
  lets in is taken whole or not at all: its credentials chain to the anchor whose fingerprint the
  code has, show a key of `D` that is an admin or member device's, and admit to a policy version
  of that person's. Else `AskInviter` 163, and nothing is adopted.
  A refusal carries no credentials; it is believed because it opened, whoever signed its packet.
- **IJ7** The inviter's person is judged as in step 5 (`AskInviter` 164), adopted, and the
  answer's signature checked again by what is held then.
- **IJ8** The join is written down, synced; then the inviter's link is granted and the
  collection followed (`Host::follow(p, want, by)`: `by`, the inviting device, is asked first for
  what is wanted, as it alone surely has it); the link of another device that had let this person
  into it before ends.
  The same code again starts here and asks nobody, unless the policy held
  here removes this person: then the record is dropped, and a code asks anew.
- **IJ9** `join` returns once it is true and what this device's links carry (§6) says so too,
  those of another process included (`Host::links_told`), or
  after 60 s with `RetryLater` 163 naming what is
  missing. To write: the heads count this person as a writer, and with a list a value seals here
  and now. To read: the list opens and names this person. The collection stays followed either
  way, and `joined()` says what it still lacks.

## 5. Keeping it so

At the start and at every tick of `Notices::changes()`, for every collection with a used code or
a join here. It is read off the heads; no mark is kept.

- **IS1** On hold, or with no version held, everything stays as it was: the link that would be
  cut may be the one that brings the end of the hold. After a restart the links are told again
  what the records say, and carry what the persons they name need.
- **IS1a** Whether a person is in has one answer: a removal by any head says no; a head that
  lists them as a writer, or every list, or one that added them, says yes; one of several lists
  that names them while the others dropped them says nothing, and so does a list that doesn't
  open here. While nothing is said, the grant stays as it was and nobody is admitted. A removal
  that a used code undid counts no more, though an older head still has it: the next merge undoes
  it there too. A reader brought back so is in once the heads are one.
- **IS2** Whom a head lists may link, with the role the policy gives now.
- **IS3** Whom a head removes, or a single head lists neither as writer nor as reader, is let go:
  `Host::departure` names the version that says so, then the grant ends. They are told for 7
  days from the first time, over restarts. At the joiner's side only the grant ends: what is held
  stays readable.
- **IS4 A split.** While a person this device let in is in, and several heads don't all list them
  or name more than one list, it fetches `O`'s context fresh, then the keys of readers it
  lacks (at most 10 s), and calls `admit` again: at once if the lowest-named head is its own,
  else after 5 s, doubling at each try to 5 minutes. It MUST look just before each `admit` that
  there is still more than one head: `admit` also signs over a single one in which the person has
  no key, and two devices that each lack the other joiner's would split it again without end; and
  that the person is still in. If the split leaves nobody to admit, the code says that a person
  must settle it. The
  pause outlives the healing, so that two devices that merged at once do not go on meeting; it is
  5 s again after 5 quiet minutes. A failed refresh signs nothing. A merge that lacks a reader's
  key lists them without one, which `wrap_pending` doesn't mend: the device that let them in
  makes the list anew, at the same pace, once it has the key of everybody the list names. A split
  deeper than one step, or one that three devices merged differently, stays, and each code's
  `waiting` says so (Ri4).
- **IS5** A claimed code whose person is in counts as used, however they came in: a crash
  between the admission and the record of the use loses nothing.

## 6. What a link carries

The folder of a collection is `/<O>/32=pol/<pid>`. A name, with or without an implicit digest,
crosses a link for it only if it is one of these. `W` is each writer, `O` among them; `G` each
person a head removes; `R` each reader the list names if it opens here.

| Name | |
|---|---|
| `/<O>/32=pol/<pid>/162=…`, `/<O>/32=pol/<pid>/32=piece/…` | policy versions and their pieces |
| `/<O>/32=acl/<lid>/…`, `/<O>/32=key/<lid>/…` | the list, its key packets |
| `/<W>/32=obj/…`, `/<G>/32=obj/…` | values. Asked by the peer: only the full name of a version of `p` known here, or of a piece of one. A name of another collection and one never heard of are refused alike; a prefix never crosses |
| `/<any device>/32=ntc/<gid>/…` | notices |
| `/<any device>/32=held/<nonce>/<X>` | a held copy, when this table carries `X` itself |
| `/<any device>/32=held/<version>/<nonce>…` | a hold proof, when this table carries the version |
| `/<O>/32=sync/<gid>/v=2…`, `/<O>/32=sync/<gid>/32=chan/<digest>` | "something is new"; a channel's announce |
| `/<device of W>/32=chan/…` | channel asks and sessions |
| trust context, key and certificate names of every `W`, `G` and `R` | `/<person>/32=enc/KEY/…` among them, never the grants under `32=enc` |
| `/<D>/32=intro/<digest>` | asking again |

Nothing else: no other collection, no other notice group, no `32=cap`, nothing under `/localhost`.
The names under the peer's own device are the link layer's to add.

- **What a peer may answer.** A device that isn't `O`'s: Data under its own device names, under its
  person's trust context, key and certificate names, and, if the heads list that person as a
  writer, under `/<P>/32=obj`. Everything else it could give comes as a held copy, under its device
  name. A device of `O`'s: what the table carries, but nothing under the person of this device.
  From any peer, the unsigned pointer to a context's newest version (`32=trust-context/
  32=metadata`) only of its own person. A reader so answers nothing of the collection.
- **Whose link.** Any admin's or member's device of a person links for what the person **shares**
  with this device's (`Surfaced::shared_with`): each collection both are in, as writers or readers
  the list names, if one of the two owns it. Of the owner's collections and those joined here the
  codes and joins know that; those joined on another device of this person's the host names
  (`Joins::index_says`), without any the person left. Of such a one
  the paths are laid at once; nobody gets a link by it before a version of its rules is held that
  names this person. A reader whom only one of two lists names isn't in it for this.
- **Routes** ([ndn-link.md](ndn-link.md) §8.7), beside a grant link's own. To whoever was let in:
  `/<O>/32=sync`, `/<P>/32=enc/KEY`, and of a writer `/<P>/32=obj`. To the owner's devices: `/<O>`,
  `/<O>/32=acl/<lid>`, `/<O>/32=key/<lid>`, `/<O>/32=sync`, and `/<X>` of each other writer and, for
  a joiner who writes, each other reader. To each other device of the owner's: `/<W>` of every
  other writer of any collection of theirs, and what goes to the owners of those joined. `X` and `W` only if they are held here or named by their
  own key, and lie neither above nor below this device's person or one held. Once a head removes
  this person, the links to the owner's devices keep only the paths to `O`'s names.
- **Transit.** `Host::carry` names, of all persons of all collections here, those named by their own
  key: a name like `/` in a policy would cover everybody's. It is empty once the joins are closed.
- **Strangers.** A link that proved nobody is taken only while a code is open or ended less than
  24 h ago, and carries only `/<D>/32=intro/<digest>`, and of the trust context of `D`'s person the
  versions by name and the pointer to the newest, for who knows them by another root key (IJ4a),
  and the certificates of `D` and of that person's CA, by which who believed them judges the answer.
  A used code counts until its time is over, and 24 h more.
- **Let go.** The link carries only the policy version that says so, its pieces and `O`'s trust
  context and certificates. The person's device takes it as any version
  (`Surfaced::take_departure`) if the teller is a device of `O` and the version is one of a
  collection joined here; else `FixRequest` 162.
- The links ask through `ndn_surface::Surfaced`. In one process with the codes and joins
  `ndn_join::Surface` answers; it reads a view that is replaced whole at each change, without a
  lock.

### 6a. Told to another process

Where the links are another process's, that one answers from a table (`ndn_surface::Table`) and is
told what changes in **commands**. A command is `0x81` its number (u64), `0x83` octets and, at the
last of a body, `0x85` (empty). The octets of consecutive commands up to `0x85`, at most 16 MiB,
are one body of changes, applied together; a look sees all of a body or none.

| Change | Fields, in this order |
|---|---|
| `0x91` reset | none. Only at the front of a body: everything told before is void |
| `0x93` collection | `0xB1` folder, `0xBF`, `0xC1`, `0xC3` the prefixes of its list, key packets and group, `0xC5` each writer, `0xC7` each person removed, `0xC9` each reader, `0xD5` again each of them whom only one of two lists names, `0xB7` if this person writes, `0xCB` and `0xB3` the inviting device and its key's digest, if any |
| `0x95` gone | `0xB1` folder |
| `0x97` known | `0xB1` folder, `0xCD` marks of 16 octets each |
| `0x99` routes | `0xCF` for each collection joined (`0xB3` the inviting device's key digest, zeros if another device joined, `0xD1` owner, `0xD3` each name of the owner's, `0xB5` each other person), `0xC5` each writer for the person's own devices |
| `0x9B` open until | `0xBD` ms since the Unix epoch: strangers are taken until then |
| `0x9D` grant | `0xB3` key digest, `0xB5` person, `0xB1` folder, `0xB7` if they write |
| `0x9F` revoke | `0xB3` key digest, `0xB1` folder |
| `0xA1` departure | `0xB3` key digest, `0xB5` person, `0xB1` folder, `0xB9` version, `0xBB` the SHA-256 of its payload if that is in pieces, `0xBD` until when |

Names are whole Name TLVs. The types are local to a command, of one octet, and in no registry. A
field nobody knows is passed over if even and `Upgrade` 224 if odd. Folder, list, key packets and
group lie under one owner.

- **SL1** Each command has the number of the last one plus 1; only a reset may begin anew, with any
  number. A gap, a command out of shape (`FixRequest` 224, 225; `Upgrade` 224) and the end of
  whoever tells the table (`Table::end`) MUST leave a table that carries nothing, for strangers,
  members and those let go, until a reset. The links' own grants and paths, and who shares what, stay meanwhile, so that
  nobody is cut off for a restart.
- **SL2** What a body gives the links' own entries is returned to be applied in order. At a reset
  the grants not told again are revoked, after those that are. So one let go while nobody told the
  table loses the grant.
- **SL3** A peer may ask for a value only if its **mark** was told *for that folder*: the first 16
  octets of a version's `VersionDigest`, or of the SHA-256 of a payload in pieces, whose pieces it
  then may ask for. It stands for `Policy::is_of`. Told late, a value is refused and asked again;
  never one that isn't the collection's. Marks are told while somebody else is in it, stay when
  its members change, and go with it.
- **SL3a** `ndn_join::Telling` finds what to tell: everything once, behind a reset, then only what
  changed. If a command is refused or isn't answered, everything is told again, with the
  departures whose time isn't over: the reset takes those from the table too. A collection that
  somebody else comes into is told with all its marks. Now and then the host MUST have everything
  compared with what was told (`Changed::All`), so that a change it missed isn't missing for good.
- **SL4** Another's name with a known mark would need a second preimage of 128 bits, and what the
  peer would get is a packet it names in full.

## 7. Records

In a store that is never served, each a version octet (1) and its fields, synced before what
follows from it is done.

| Key | Holds |
|---|---|
| `/localhost/ndn-join/code/<token>` | the collection, role, end, secret; then the claim (the key, the person, whether they were held before it, whether step 8 was passed), the version that let its person in, when they were let go, when it was closed, and whom it brings back with the removals it may undo |
| `/localhost/ndn-join/in/<O's Name TLV>/<pid's Name TLV>` | the token, role, inviting device and its key's digest, the admitting version |

A record that can't be read costs its own code or join and no other (`FixLocal` 160). A damaged
join is mended by joining again.

## 8. Refusals

| Reason | When | On the wire |
|---|---|---|
| `FixRequest` 160 | the code doesn't read | |
| `FixRequest` 161 | the code is for a collection of one's own | |
| `FixRequest` 162 | an offer this device or collection can't make; no such code; a departure that isn't one | |
| `FixRequest` 163 | the joiner's name or credentials conflict with what the inviter trusts | yes |
| `FixLocal` 160 | the records can't be read or synced | |
| `FixLocal` 161 | this device can't show who it is | |
| `FixLocal` 162 | the forwarder doesn't take this device's name for asks | |
| `RetryLater` 160 | no address others can reach | |
| `RetryLater` 161 | the inviter doesn't answer, or nothing that came could be verified as its answer | |
| `RetryLater` 162 | the inviter can't let anyone in just now | yes |
| `RetryLater` 163 | let in, and not usable here yet: what is missing | |
| `RetryLater` 164 | a part of this device (its service, the keeper of its key) didn't answer in time, its joins are closed, or a version told of hasn't come | |
| `AskOwner` 160 | the collection is another person's | |
| `AskOwner` 161 | the inviter is known here under another anchor, by a line that doesn't follow; this device's person is asked | |
| `AskInviter` 160, 161, 162 | the code was used, expired, closed | yes |
| `AskInviter` 163 | what answered isn't the person the code names | |
| `AskInviter` 164 | the inviter's name conflicts with one trusted here | |
| `AskInviter` 165 | the person was let go | yes |
| `AskInviter` 166 | the code brings back somebody else | yes |
| `UseOtherDevice` 160 | a guest or node device | yes |
| `Upgrade` 160 | an unknown critical field in an answer | |

## 9. Residuals

- **Ri1** Whoever holds the code and stands where `D`'s address is learns who the joiner is. The
  keys come from the code alone: someone who recorded the exchange and finds the code later
  learns the person, the collection and the role.
- **Ri2** The secret of an open code lies in the store as plainly as the collection's data. A
  store restored from before a use lets one more holder of the code in until it expires, and one
  restored from before a code was closed opens it again: close it again after restoring. A used
  code's secret lies there as long as its record, so that its holder can be told again. In memory
  the secret and the code's text are wiped when done with; the octets of a record on its way to
  the store are not.
- **Ri4** A split deeper than one step, or merged differently by three devices, needs a person:
  `Access::readers` shows who is in everywhere and who only here or there, `change_list` settles
  it. Until then nobody seals and no code lets anybody in. A split in which nobody this device
  let in has a part is left alone too.
- **Ri5** The code names one address or one relay. If that changes, the code is dead.
- **Ri6** A device its person removed may link for what they share until this device hears of it or
  its certificate lapses ([ndn-link.md](ndn-link.md) §8.10 rule 7). It gets nothing there that it
  couldn't get by that person's other devices.
- **Ri7** A value sealed by a member who hadn't heard of the joiner yet uses the list before
  them; it opens after the next `wrap_pending`.
- **Ri8** Each admission makes a list version and one key packet per reader.
- **Ri9** A co-writer whose person isn't self-certifying and isn't held here gets no route.
- **Ri10** An NFD on the path carries at most 8,800 octets: a person with a long key history
  doesn't fit.
- **Ri11** Someone with the code and a revoked key of `O`'s can answer with an older context: at a
  first meeting nothing newer is held to compare with.

## 10. Tests

| Id | Test |
|---|---|
| jw1–jw4 | the ask and the answer against octets made from this text alone; fields unknown, repeated, out of order; every octet flipped; an answer to another ask |
| jr1 | records after a crash, and damaged ones |
| ji1–ji11 | §2 and §3: what can't be offered; silence; credentials; a claim and an adoption killed at every write; two askers at once; ends and forgetting |
| jj1–jj11 | §4, on a simulated network in paused time: nothing sent for a code that can't be joined by; false inviters; nobody answers; later, then in; killed once let in; each missing piece; another device; let go and in again |
| js1 | §6's table: each row crosses, its nearest neighbour doesn't |
| ta1 | §6a: a table told what a device's codes and joins say answers as they do, for every row, its neighbours, and versions and pieces really held |
| ta2–ta4 | §6a: marks are each folder's own; gaps, resets, bodies in parts, every octet changed or cut; 100,000 marks; looks during changes (`ndn-surface`) |
| js2, js3, js4 | strangers; a hold; grants, departures and seven days over restarts and kills |
| js5 | §5's splits: two let in apart, whoever hears first, both merging at once; deeper; three devices; no fresh context; a reader dropped on purpose |
| jl1–jl12 | §6 over real links that are told by commands (ndn-ext `ndn-link`; jl2 also beside the joins): readers hear at once; guests read each other and no other collection; each answers for themselves; let go, online and away; a reader made a writer; held copies alone; forwarders that validate |
| js6 | who may tell of a departure, and what its link carries |
