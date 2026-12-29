# Notices (`ndn-notice`, M2)

Status: normative; built at refounding stage 5 (SHAPES-DATA-CORE §13.5). Crate
`crates/app/ndn-notice`, over `ndn-object`, `ndn-policy`, `ndn-security`, `ndn-sync` and
`ndn-app`; never on `ndn-heap`, `ndn-access` or `ndn-namespace`.

A device that writes in a collection says so in signed, numbered **notices**, each listing the
full names of new versions; the devices that follow the collection's group fetch what they name.
A notice decides nothing: whether a version counts is [policy.md](policy.md)'s verdict alone. A
Sync Interest is not signed and only says "look": a number in one is never believed.

The key words MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. Names

One group per policy (`O`, `pid`); its id is `gid` = SHA-256(`"ndn-notice/group/1"` ‖ `O`'s Name
TLV ‖ `pid`'s Name TLV)[..16].

| What | Name | Signed by |
|---|---|---|
| group | `/<O>/32=sync/<gid>`: `gid` one generic component of 16 octets | – |
| Sync Interest | `/<O>/32=sync/<gid>/v=2` (ndn-sync, dialect `V2`) | nobody |
| notice | `/<D>/32=ntc/<gid>/seq=<n>` | `D`'s device key |

- `D` is the device name: not empty, not under `/localhost` or `/localhop`, without a keyword
  component, at most 100 octets as a Name TLV.
- `n` is a SequenceNum component in its shortest form, 1 ≤ `n` ≤ 2^63. A device's notices are
  numbered 1, 2, 3 … without holes.

## 2. Wire

| Type | Name | Value |
|---|---|---|
| 0x087D | `NOTICE` | the Data's Content is exactly one `NOTICE`: `N_PREV`, then 1–64 `Name` TLVs (type 7), no duplicate |
| 0x087F | `N_PREV` | exactly 32 octets: the implicit digest of this device's notice `n − 1`; absent iff `n` = 1 |

- Odd numbers are critical. The even numbers 0x087C and 0x087E are reserved for additive
  fields: an unknown even field MAY appear anywhere in `NOTICE`, and the packet is stored and
  served verbatim. An unknown odd one is `Upgrade` 96.
- The whole packet is at most 8,000 octets. Nothing is compressed.
- Each Name is a **version's full name** (`…/162=<vd>/<implicit digest>`,
  [object.md](object.md)) with the keyword `obj`, `pol`, `acl` or `key`, never `cap`, and never
  under `/localhost` or `/localhop`. A person other than `O` lists only `obj` versions of its
  own namespace; `O`'s devices may list any version. One bad Name refuses the whole notice.

## 3. The group

- `Notices::open(…)` needs a validator that walks to a trust anchor, and is the only one on its
  store. `join(p)` registers `/<O>/32=sync` once per owner and joins the group with the highest
  own number held. Before it joins a collection of another namespace, the host marks
  `group_of(p)` on its forwarder and keeps the mark until after `leave`; if the mark is refused
  it shows the refusal and does not join, as a group nobody relays looks followed and stays
  silent.
- **A path that comes up.** When the forwarder gains a route that covers a joined group
  (`Connection::routes`), the group's vector is sent at once, not at the next period: what either
  side said while there was no path is lost, and whoever has more answers. At most once a second
  per group and 32 groups a second. A connection that can't tell its routes waits for the period.
- The vector holds this device and at most 64 others. Devices with an accepted notice that may
  announce keep their places: at most 8 per person, those heard last, and 48 in all, the
  owner's first, then persons in turn. A number is sent only once its notice is held and
  verified.
- Who may announce: `admin` and `member` devices of `O` and of the policy's writers, with a key
  nobody revoked. A removed writer's devices may not.

## 4. Publishing

1. **What.** Every version of `p` signed by this device's own key, in the order it was stored,
   never a `cap`. A list change so announces the list, its packets, then the policy version.
2. **Order.** Sign number `last + 1` with `N_PREV`; store it; sync the store; tell the group;
   record how far the store was covered. What comes meanwhile goes into the next notice. One
   sync covers the notice and the versions it names, so a `put` is heard of only once it is
   durable. When it fails, nothing is announced (`FixLocal` 96) until the store is opened again,
   as no later sync can be trusted ([object.md](object.md)). What else fails is tried again after
   1 s, doubling to 64 s. An own notice is given to nobody before it is announced, and a held
   copy of an own version to nobody before it is durable.
3. **Restart.** The next number is one above the highest own notice held. A device with a new
   key goes on above the last own notice without a hole from the first on.
4. **Hold.** While `hold(true)`, no notice is made. `announced(p)` returns once every version
   signed before the call is announced; the owner's revocation run waits for it before it
   publishes the context that revokes.
5. **What outlives its notice.** A held notice is *live* if its device may announce and it lies
   on the chain `N_PREV` makes below that device's highest; with several at the highest number,
   only what lies below where they meet is. A valid version no live notice names, whose device
   may no longer announce or whose notice lies off the chain, is announced again: by its
   person's other devices, by `O`'s root device, and by the device that removed the writer, as
   its cut keeps what it held and the root may lack. Every copy taken here counts for itself, as
   a cut may keep another one than the first. A chain not held whole is waited for. A Name no
   notice has room for (`Objects::put` makes none) is left out with a warning.
6. **Own notices come back.** If the group names this device's own number above what it holds,
   and it may announce, it asks other members for them, and counts on above them.

## 5. Following

- **A claim is a reason to look.** An entry of a vector is taken only for a device one to three
  components below a person who may announce (while no version of `p` is held: `O` alone), at
  most 100 octets, not host-scoped, without a keyword. A device is of the nearest such person
  above it, as one may be named under another. One heard before the policy says who writes is
  looked at once it does.
- **A look** at a device whose highest held number is `t` asks for `t + 1` by name and, at once,
  as a held copy: of other announcing devices, each before any is asked again (for a device not
  vouched for in random order, so that invented names load no member alone; whoever gave a notice
  that couldn't be checked yet goes first), and at every second look of the device itself. The first look also asks for the claimed number, and so does every
  look while no notice of the device counts: it may have a new key, whose notices go on above
  the old one's (`t` is then the last held without a hole).
  `t + 1` is asked whatever is claimed, so a false number hides nothing. If what the name brings
  is not accepted, the device's own held copy is asked. A miss pauses the device 1 s, doubling
  to 16 s; only an accepted notice, or a trust context of its person adopted, ends the pause.
  A context ends the look under way too, which may still wait for a source that says nothing.
  Everybody hears of a notice at once, so who is asked for a copy may still be fetching it, and
  says nothing, and a member may never have it: while nothing was looked for in vain, four copies
  are asked for, at 0, 0.25, 0.75 and 1.75 s, each of the next member, the earlier asks staying
  open. A version a notice names is asked for at the same times, of the device that gave the
  notice, in its first round of sources only.
  Each copy is judged for itself as it comes, those that wait for a certificate beside the others,
  one search for each ask at most. Only an accepted notice ends the look, of a copy or of a name:
  a false one delays no true one. Who gave a false one, or one whose certificate nobody had, is
  asked last at that device's next looks.
  Devices not vouched for share 4 looks per group, the one not looked at for longest first.
- **What changed ends the pauses**, of looks and of what is owed, in the group it concerns: a path
  toward somebody who may announce came up, who may announce changed, a person is heard for the
  first time, or the host says that the ways changed (`Notices::ways_changed`: what a link
  carries). What is under way then is followed by no pause either. The counts of what was in vain
  stay, so nothing counts as news again. At most 4 times in 64 s for each group; a change beyond
  that waits for its turn.
- **Accepting a notice**: its shape, its key under its device, the signature, who may announce,
  then its Names; only then is it kept. A second genuine notice at one number is kept too, at
  most 4 of keys not revoked, and raises `NoticeAlert::Forked`. The one `N_PREV` names is fetched by its digest, so
  a fork is followed down to where it began. A notice held of a key in doubt is no answer.
- **Certificates.** For a signer whose certificate is missing, lapsed or of a revoked issuer,
  the certificate and at most 4 issuers, all under the person's own namespace, are asked of who
  gave the notice, at once, then of one source at a time, one search per key. What proves not genuine is dropped again. The genuine
  certificates of whoever signed something kept, and their trust contexts, are kept and given to
  others, however they came. The search ends with the first genuine certificate that
  is valid now and whose issuer nobody revoked and is an anchor or has such a one itself. A trust context is wanted from the host
  (`Contexts`).
- **Owed**, computed from what is held, so a restart loses nothing: missing notices (of each gap
  the 64 highest numbers and the lowest); every listed version neither held, forgotten, known,
  nor refused for good in this run; what held versions wait for (`Policy::wanted`); what the host
  wants, until it is held; and the value of every `pol` version that the policy hasn't read and of
  the lists in force. Newest notice first; `pol`, `acl` and
  `key` before `obj`. A key packet is fetched whoever it is for, and `want` moves none forward.
  Each name pauses 0.25 s, doubling to 64 s, whatever else arrives. What a writer's versions wait
  for is asked only under that writer or `O`: their KeyLocators are the sender's own words.
- **A version** must be the octets its digest names and belong to `p`, then `Policy::admit`
  decides. A final refusal settles those octets, never the bare Name, and a copy at a bare Name
  that must wait doesn't end the round: the next source may hold another. A version of a lapsed key
  is asked again only once a better certificate, a new context or a change of the policy came.
- **Sources** in turn: the name, the announcer's held copy, then those of up to 8 other
  announcing devices, `O`'s first. The one that last served that announcer goes first, and so
  does the device whose copy of a notice came, for what checking that notice takes (certificate,
  trust context) and for what it names. Being asked first is all it gets: what it gives is judged
  as anybody's, and if it says nothing the next is asked after one lifetime of an ask. What the
  host wants because a device told of it (`want_from`: who let this person in, or let them go) is
  asked of that device before all others, heard in the group or not.
- **Limits** over all groups: 64 looks, of at most 8 asks each, and 64 asks for owed names, at
  most 32 of these for one person's notices, persons in turn. No name under `/localhost` or `/localhop` is ever asked.

## 6. Serving

`Notices::answer` answers under `/<D>/32=ntc` (own notices, announced ones only) and
`/<D>/32=held` (held copies, [object.md](object.md)): notices, versions, their pieces, and the
certificates and trust contexts of whoever signed a version, its own person's among them, all of
collections this device has announced in. For anything else it is silent, so nobody learns who only reads.

## 7. What the host sees

`status(p)`: devices heard, what is owed, held versions not judged, missing policy versions, and
whether the policy is on hold. Before a removal the host looks at `owed` ([access.md](access.md),
`let_go`): what is still asked for, of all writers together. It is a hint, not a proof: 0 says
nothing of versions no notice held here names, and a certificate nobody gives keeps it above 0.
A device whose key was copied is revoked and enrolled again under a new device name: the thief may
have numbered its notices past any the device could still make. `take_changed()` replaces
`Policy::take_changed`, which these notices empty; it has one caller, as it empties its own queue.
`changes()` is the policy's `changes` ([policy.md](policy.md) §7a), ticking once more when a change
is in `take_changed`'s queue: for every `pol`, `acl` or `key` version admitted, every object changed
and every hold that begins or ends, whether anybody empties the queue or not, and whoever had the
version judged. Any number may wait on it, and several changes may share one tick.
`take_alerts()`: at most 64 forks. After its certificate was renewed the host calls `renewed()`.

`records` keeps when each device was last heard and how far own versions were announced: neither
is evidence, and losing them costs asks, never a version.

**Left open: a restored backup.** A device put back to an older state numbers its next notices
again. Members that hold others of these numbers raise `NoticeAlert::Forked` and keep both, but
only once one of the new ones reaches them; until then neither it nor they know. It learns of its
own lost notices only from a member that names a higher number (§4, 6). An owner put back to
before they first let somebody in has nobody to ask.

## 8. Reasons

`ndn-notice` takes 96–127 in each class ([next-step.md](next-step.md) §6).

| Reason | Class, n |
|---|---|
| malformed `NOTICE` or notice Name, or a bound broken | `FixRequest` 96 |
| a Name the announcer may not list; an owner under `/localhost` or `/localhop` | `FixRequest` 97 |
| unknown critical field | `Upgrade` 96 |
| this device may not announce in the collection | `AskOwner` 96 |
| not opened, joined or stored rightly; a damaged record, named | `FixLocal` 96 |

## 9. Tests

`src/tests/wire.rs`: nw1 (round trip, bounds, order, unknown fields, the notice's Name), nw2 (who
may list what; group ids). `tests/corpus.rs`: c1, one frozen notice and the `gid` of a fixed
policy, made without this crate. `src/tests/publish.rs`: np1–np7, nw3 (`changes`); `follow.rs`:
nf1–nf12; `limits.rs`: nb1–nb3, nb5, over a simulated network in paused time.
