# The data service (`ndn-data-service`)

Status: normative; being built at refounding stage 7. What this text has is built: opening, the
trust contexts of co-writers, one feed of changes, the alerts, following, joining, the duties of
an owner's device, making collections, writing and reading in them, letting somebody go, fetching
values, removing one of the person's devices, the data core of another program, the socket for
apps and what one in a sandbox may do, and ending. Crates
`crates/app/ndn-data-service`, and `ndn-data-client` for the other programs, over `ndn-object`,
`ndn-policy`, `ndn-access`, `ndn-notice`, `ndn-join` and `ndn-channel`; never on `ndn-heap`, `ndn-invite`, `ndn-namespace` or `ndn-agent`.

One program for each person and device keeps the person's shared collections: it alone has the
store and signs versions in the name of the device. The keys, the forwarder and the links are the
person's **agent**'s, a program or program part the service reaches through the trait `Agent`.

The key words MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. What it keeps

One directory of the person's, mode `0700`: `lock` and `store/` (fjall; on Android, where its
file lock always fails, SQLite in `store.sqlite`). One `DataStore` for the objects
and every record, so that there is one order of syncs. The parts keep theirs under
`/localhost/ndn-object`, `-policy`, `-notice`; the service under `/localhost/ndn-data`:

| Name | Holds |
|---|---|
| `marks` | the suspect marks (trust-context.md §6.7), as `ndn_security::suspect_codec` writes them |
| `seen/<seq>` | a first-verified record: the key's Name TLV, then the record in the same octets, then one octet 1 if this device signed the version itself (§7f); `seq` 8 octets |
| `context/<person>/<version>` | a trust context of a person the agent doesn't keep: the signed packet; the person as a Name TLV in one component, the version 8 octets |
| `instance` | 16 random octets, drawn once and synced before they are used: `Access`'s claims (signer.md) |
| `heeded/<collection>/<person>` | §7: when that person's revocations count again, and the next wait, 8 octets each, in ms |
| `making/<collection>` | §6b: this collection lacks its first list |
| `made/<collection>` | §7e: this device made it, whatever its key was then |
| `own` | §7c: the own person's trust context as it was held last |
| `revoking` | §7c: the keys an operation of the agent's is about to revoke, when each was lost, and the new encryption key's certificate |
| `treated/<key>` | §7c: what the loss of this key tore is mended |
| `own-key` | §7c: the public encryption key of the person's that older lists may be given to, and the device key whose revocation it came with |
| `recovery` | §7f: the key this device had when a recovery began here, and by collection, 8 octets each, which things stood then |
| `put/<id>`, `put/<id>/<app>` | §6b: what a write was about to sign, of the person's own programs, or of an app in a sandbox: the object, its parents, the value's SHA-256, when |
| `used/<app>` | §7d: how many octets an app in a sandbox has stored, 8 octets |
| `syncing` | §8: whether the person wants the service to stay while nobody uses it: one octet, 1 or 0 |

Integers are big-endian. None of it leaves the device.

## 2. Opening

Each step comes before the next:

- **O1** The lock of the directory, held as long as anything holds the store. Held elsewhere, it is
  waited for 5 s, as a killed program's ends a moment after it; then `FixLocal` 192.
- **O2** The role, `Agent::serve`: one for each person and device, whatever the store. Held
  elsewhere: the agent's `RetryLater`.
- **O4** A keyring of the service's own takes every trust context the agent keeps, then those kept
  under `context/`. Without the own person's: `FixLocal` 195. A validator over it gets the
  suspect marks, set to what the agent says: a key it doesn't name is unmarked, and a time ahead
  of this device's clock counts from now. A mark that is there only ever moves to an earlier time.
- **O5** This device's certificates are inserted as vouched for by their holder. **Before O6:**
  else `Policy::open` holds back what this device signed until a network brings them. A chain
  that doesn't begin with this device's key: `FixLocal` 195.
- **O6** The ledger, the objects, the policies, the lists, the notices, the data core. Then it
  answers for `/<person>/32=obj`, `/<person>/32=pol`, `Access::serve_prefixes()` (looked at again
  after each change), `/<device>/32=ntc` and `/<device>/32=held`, where it tells hold proofs from
  held copies (object.md §5.1). **All on the connection it also asks from:** a name answered for on
  another face would be asked of that one, and never of the network.
- **O8** Every collection held is followed, after one word to the agent for all of them. One that
  can't be is listed with the reason, and tried again in each round (§7). The person's list of
  collections is among them, also before it is here (§7e).
- **O9** The codes and joins (`ndn_join::Joins`) are opened, on the same connection and store.

A refusal after O6 began ends in order what runs.

## 3. Trust contexts of people met in a collection

- **H3** Whoever only writes in a followed collection is adopted into the service's keyring alone,
  by name from their first version on (`ndn_cert::adopt_by_name`), and kept under `context/`.
- Asked are, in this order: who gave the notice, the other devices of the collection
  (their held copies), then the network by name. If nobody has it: again after 1 s, then twice as
  long each time, at most 60 s, and at once when others may have it.
- A version older than the one held never takes its place, whoever gives it. If the agent keeps
  the person later, its versions count from then on, and newer ones come from there. If it kept
  them earlier, the first version it gave is kept with the later ones: without it nobody is taken
  again at a start.
- **H2 `refresh(person)`** gets a trust context as it is **now**; what this device or its agent
  holds is no answer. The time is taken first (`Policy::fetching`). A person the agent keeps: the
  agent fetches past its own publisher and every cache and says which version it got, and the
  service waits until it has it (5 s). Anybody else: asked of the network, `MustBeFresh`. On the
  root device, where the versions are made, the version held is the answer. Then the certificate
  of the encryption key it lists: from 3 devices of the person's collections, then by name. Then
  `Policy::refreshed` and `Access::refreshed`; an answer other than the version held is refused
  (`RetryLater` 197), and nothing is merged or wrapped on it.

## 4. One feed

- The service alone empties `Notices::take_changed`. Each reader of `Service::changes` has a queue
  of its own, and every change goes to all of them; past 4,096, and at first, everything changed.
- A reader is woken after its queue has the change, never before: whoever looks when woken misses
  nothing. `Service::core` is `LocalCore` with such a queue, for one `Channels`.

## 5. Alerts

The same turn empties `take_alerts` of the notices, the objects and the policies. A person is told
in words, each thing once in a run:

| | Found | Said |
|---|---|---|
| `Restored` | an own version at or above the next number (`RolledBack`), or two of one number of this device | this device was put back from a backup |
| `Copied` | two of one number of another device of the person's | somebody signs as that device, or it was put back; remove it |
| `Odd` | the same of anybody else's, a broken chain, a policy resting on a removed device | tell its owner |
| `DiskLow` | the disk has less free than it should (§7a), or was as good as full (under 64 MiB) when the service began | make room; told no more once there is |
| `NoWay` | nothing came of a collection of somebody else's for 7 days, and none of the owner's devices answers (§7g) | what is saved stays here; if it doesn't end, ask the owner for a new code; told no more once something comes |
| `Unrecorded` | no more of what the person's devices write can be noted (§7c) | end what writes so much; told no more once there is room |
| `SharedComing` | §7f: after a recovery here, before all is signed anew | what was shared is coming; told no more once it is done |
| `SharedKept` | all of it stands again | in how many collections; once |
| `SharedMissing` | something that stood before doesn't; or, on a device no recovery was begun on, things of the own collections didn't open at two rounds, as they lie under lists made for an encryption key it never had | how many things, in which collections; told no more once they stand, or open |
| `TooOldToGive` | on the device that pairs the others: things of the own collections stand under lists made for an encryption key that is older than those a device paired later is given (trust-context.md §3.3.14, "Older keys": 190) | in which collections, and to save them again here; told no more once nothing does |
| `UnknownMember` | someone named in the rules in force of an own collection has no trust context on this device yet after a look (W1m) | once per person, naming one collection: turn on another device that knows them, or send a new code; told no more once their identity is here |

**After a device was put back from a backup** it gets back what the person did since from any device
it had heard in the collection before and that is on: one of theirs, or of anybody in it. If there
is none, it doesn't, and nothing tells: whoever was let go since the backup is in again. That is so
when this is the owner's only device and the only one who knows is the one let go, whose device
never wrote there, is off, or keeps it to itself. So after restoring a device the person SHOULD
look at who is in each collection they own, let those go again whom they had let go, and close
again the codes that are open (join.md Ri2). Who is let go again is out for everybody. What they
wrote in between counts until then, as with any removal.

## 6. Following

- **H1** `follow` has the agent carry the group and everybody in the collection (its owner, its
  writers and readers, whoever signed what is held), then joins. **If the agent refuses, nothing is
  joined** and the refusal is given. The set the agent carries is replaced whole; it changes when
  who is in the collections does.
- At most `ndn_security::FOLLOWED_GROUPS_MAX` = 256 collections, one's own among them and the
  person's list of them (§7e), whose
  groups' names take at most `FOLLOWED_OCTETS_MAX` = 32 KiB together: a link's greeting can't name
  more. One more is refused `FixLocal` 193 before the agent is asked, and a join before the
  inviter is. Held already at a start, it waits with that reason, one's own last. If the agent
  carries them together for a reason that asking again doesn't mend, each is asked for alone, so
  that one bad name keeps no other from being followed.
- At most 16,384 persons are carried. A collection whose people would be too many beside the
  others', another person's before one's own, waits with `FixLocal` 193, also when it was followed
  before and grew: none of its people is carried then, and all of the others' are. What the agent
  refused to carry it is told again after each change and in each round.

### 6a. Joining

The service is the host of `Joins` (join.md §4):

- **H4** Somebody is taken in by the agent under a random id. Whatever is not answered with a yes
  within the 5 s the joins wait, refused, late or lost, is undone under that id, again and again
  until the agent says so (after 1 s, doubling to 60 s): from then on the id takes in nobody. If
  they were unknown here before, their context is held no more.
- **H5** The person as shown to others is asked of the agent at the start and when a context
  changes; the address is what the agent said last; reaching an inviter is the agent's.
- The links are told by `Agent::links` what `ndn_join::Telling` finds (join.md §6a), at each
  change. A command that isn't taken: after 1 s, doubling to 60 s, everything again. Once they
  took what is in a collection, what brought nothing so far is asked for again
  (`Notices::ways_changed`).
- **H6** This person's private collection (its `pid` ends with `private`) invites nobody:
  `FixRequest` 193.

### 6b. Making, writing, reading, letting go

- **M1 Making** is asked for with 16 random octets, the root, and for whom: `Private` (this person
  alone, for good; its `pid` ends with `private`), `Shared` (it ends with `shared`) or `Public`
  (it is the root alone). The same root for the same people gives the same collection again.
  Whether the links can name one more is asked before anything is signed (`FixLocal` 193). The
  root SHA-256(the person's Name TLV ‖ `ndn-data/index/1`)[..16] is kept for the list of the
  person's collections: nobody makes one with it (`FixRequest` 200), and no program names it.
- **M2** All but a public one get their list, naming the owner alone, before anybody is told of
  them; the certificate of the own encryption key is fetched for it if it isn't here. `making` is
  on the disk before the first version of the rules is; a start and each round
  give the list to those that lack it, and until then nothing is followed, listed or written.
- **M3** Another device may get the first rules and not yet the list: of the list of collections
  (§7e), which it follows before it is there, or when the network loses something. Since the name
  says that the collection is for few (object.md, "Never in clear"), nothing is written in it
  then, by nobody: a save, letting somebody in or go are refused (`RetryLater` 67), who is in it
  isn't known, no message is sent, and `collections` says why it waits. If the list stays away for
  60 s, for the device that made the collection may be gone, another own device makes one, and
  again after 60 s if it can't. The maker may have let people in that this device doesn't know of:
  its list, which names nobody, takes none of them out, and any own device makes one list of both
  (access.md, `admit` 4), at a save or by itself (H8): the one that made the late list at once,
  another within 10 minutes; whom the rules remove stays out. No list is made of several while
  something of the collection is named that hasn't come: at a save for 1 s, else for 10 minutes.
  A public collection has no mark in its name and never gets a list (`FixRequest` 66, access.md).
- **P1** A path has 1 to 255 octets (`FixRequest` 128), a value at most 64 MiB (130). No part of a path
  is `KEY`, in a sealed collection either (`FixRequest` 192): the agent signs no such name.
- **P2** Who may write is decided by the rules alone: somebody let go, who can't open the list any
  more, hears that they may not write (`AskOwner` 128) and not to wait.
- **P3** A value goes on from what stands at its path: its version names the heads as parents, at
  most 8, the next one the rest. Other objects at that path are removed by the same write, or two
  things would lie there. An empty value removes what stands; where nothing does, nothing is
  signed.
- **P4** A save waits for no other person and not for the network. What sealing needs and lacks
  (`Sealed::Unproven`), also this person's key to a list that came before it, is asked for and the
  save refused at once, `RetryLater` 67. A reader whose trust context was never here holds up
  nothing: the owner's list gave them its key already. If they took that key back and this device
  hasn't heard, whoever stole it reads this value too, as with a context that is held and old; it
  is asked for once the list is here (§7). Lists that don't name the same people: 65. A stale list: 66,
  with who took a key back. Each names who can help. **On an owner's device** the save makes a
  stale list anew itself, and one list of several for the same people, whichever device signed the
  last and however short ago (§7), by the trust contexts held; what is newer is asked for after
  that. It waits 2 s for this at most. Right before a version is signed the rules
  must be those it was sealed under, else it is made anew: from the moment letting somebody go, or
  settling who is in, is answered, nothing is signed here that they could open.
- **P5** The writes of one collection come one after the other, and each knows those before it.
  Answered is a write once it is on the disk; those that wait for that at the same time share a
  sync. Of 32 collections it is remembered what lies where, the last ones used.
- **P6 Asked again.** Each write has 16 random octets of its own. `put` keeps under them what is
  about to be signed. Asked again, with the same octets and value, the version of this device's
  with those parents and that value is the answer if there is one, else it is written now: so a
  write whose answer got lost is not written over what came since. Remembered are 4,096 of at most
  10 minutes, and of these at most 512 of one app in a sandbox, whose own oldest goes first;
  `RetryLater` 196 for any other, `FixRequest` 201 for another value.
- **P7** What the agent said about a key is kept in memory, 64 answers of each kind, until this
  person's trust context changes. Whether a key counts is decided each time, before it is used.
- **Reading** gives what stands of all objects at the path together, fetched if it isn't here.
- **H10 Letting go.** Everything of theirs that is here stays. What came from them and doesn't
  count yet, or is known to be missing, would be lost to everybody: then nothing is done and the
  answer is what would be lost, as a digest and a number. Asked again with that digest it is done,
  if that is still all; else the answer is the new digest. Somebody let go already is let go no
  second time, unless the caller names a version of the rules that is in force and has them in:
  another device let them in again beside this one's rules. If another device's rules are not
  built on yet, the own trust context is refreshed first; without a network it is done beside them.

## 7. What an owner's device does by itself

- **H7 The round,** at the start and every 600 s: what couldn't be followed is tried again; the
  own context and that of everybody a list names is refreshed (H2); every own list gives its
  readers the packets they lack. **Who is in and gets nothing yet** (`Access::unserved`), since
  their key, or the certificate of who issued it, isn't here, is asked for apart: at once, again
  after 5 s, then less and less often, every 10 minutes at least, and at once when their key
  comes to be known. An issuer's certificate is kept only if it is genuine. Then they get a packet to the list there is, and no other reader loses theirs. Somebody
  listed whose context changes is refreshed at once. The
  context of somebody in a collection that was never here is fetched as soon as the rules or the
  list that name them are, eight people at once, from the network, else from the devices in that
  collection: who took a key back is known by it.
- **H8** An own list is made anew with the same readers when a revocation made it stale; when a
  reader who had no key has one now, and the key of nobody else it names is unknown (they would
  lose theirs); and when several current lists name the same people. The device that signed the
  current list does so at once, any other after 10 minutes if it is still to be done. Of several
  lists it is the device of the lowest-named head, and one whose own names nobody and was made
  from none (M3): it is there, and the others' may be gone. Before it signs, it fetches the own
  context anew. A save doesn't wait for that time (P4). Who can't open one of several lists is
  refused with `RetryLater` 65 too, which then says to try again soon and nothing of a decision.
- **One person** other than the owner makes the owner sign at most once an hour in one
  collection; each time after that the wait doubles, to a day. It begins anew after a quiet time
  as long as the next wait. When it ends is kept in the store (`heeded`), so a restart doesn't
  shorten it; a clock that was set back makes it no longer than the next wait. Until the list is
  made nobody seals (`RetryLater` 66). A try that fails is made again after 5 s, doubling to 10
  minutes.
- **H9 A split.** Current lists that don't name the same people, those let go left out, are for a
  person to settle: `splits()` names the collections, `split(p)` who is in everywhere, who only
  somewhere, and which of the owner's devices signed these lists: one that was stolen can cause a
  split, and nobody but the owner's devices can. `settle(p, people)` makes the one list. Said
  twice it changes nothing. `FixRequest`
  195 for somebody no list names, `RetryLater` 198 when it is settled otherwise.

## 7a. Values nobody asked for yet

A version of up to 1 KiB carries its value. A longer value is in pieces (object.md), and the
notices fetch only those of policies and lists.

- **H11** Of every object in every collection kept here, own or joined, the service fetches the
  value of each version that **stands** and isn't here whole, if it has at most **4 MiB**: so it
  can be read offline, and there is a second copy when a device is lost. A longer one comes when
  somebody reads it (`Core::value`). With a version that says another one again
  ([policy.md](policy.md) §7b) the value of that one is fetched too, else nobody could see that
  they are the same.
- Two at once. The collections take turns, and in each the people who wrote there; of one person's
  in one collection the one that came last is first. So nobody's many values hold up another's.
  One replaced before its turn is dropped. A fetch that
  fails is made again after 5 s, doubling to 600 s, and within 5 s after anything of that
  collection came: somebody is there. What is missing is looked for in the store at the start and
  at each change, so a restart loses nothing and no new notice is needed.
- A sealed value is stored as it comes; nothing is opened for this. A value a person forgot here
  isn't fetched again.
- **H12** What was fetched so and nobody read since is forgotten once its collection is left
  (§7e): the store keeps which that is in `unasked/<collection>/<version>`. What this person
  wrote or read here stays, and every version, with the rules and lists. So what a stolen device
  listed fills the disk no longer than until its removal. If the collection is kept again, those
  values are fetched again.
- **The disk.** While less would be free than `Config::keep_free`, or a twentieth of the disk (at
  least 2 GiB, at most 10), or while that can't be told, none is fetched, and the alert `DiskLow` is
  given once until there is room; it is looked at again every 60 s. It says whose values take most
  of the room, and in which collection, so that they can be let go: there is no budget for one
  writer. What somebody reads isn't held to it, nor what is written here, except by a program in a
  sandbox (§7d).

## 7g. Where the owner's devices are

The devices of two people who share link whoever's code was used ([ndn-link.md](ndn-link.md) §8.10
rule 7), if each knows the other person and has an address to dial.

- **AD1 The address object.** Each admin's or member's device **of the owner** keeps one object in
  every collection of theirs that has a list and somebody else in it: kind 18
  ([object.md](object.md)), sealed as a value is, signed by that device, with no path. Its value is
  `0x81` the device's `LinkHint`, at most 4 addresses, `0x83` when it was written (ms, u64), and
  `0x84` octets that say nothing, 1,100 in all. It counts only from such a device and with that
  device's key in it, so nobody gives an address in another device's name; more than four
  addresses are cut. One that isn't the owner's is refused at the door ([policy.md](policy.md) §2
  step 3), or a writer could store there what nothing shows or counts.
- **AD2 When.** Written when none of the device's present addresses is in the one that stands, or
  the list in force is another than it was sealed under; the present ones first, then those used
  last. **At most once an hour** in each collection; what changed meanwhile is written then.
- **AD3 No history.** It is written over. Each device forgets the octets of a version as soon as a
  newer one stands. That this device wrote, and when, stays. A member can keep copies.
- **AD4 Nobody's thing.** It is in no list, stream or reading, and in no count of what is kept or
  would be lost. A removed device's ends with its key: nobody writes it anew.
- **AD5 Members dial, owners accept.** Nobody is told a member's address. The agent is told the
  whole set at each change (`Agent::known`), at most 16 devices, first those of owners from whom
  nothing came longest; of one owner more than 4 only in places that others' devices leave.
  Somebody let go, or who left, dials nobody for that collection.
- **AD6 Whom the agent must know.** A collection that is here by the person's list alone (§7e) is
  told to the joins (`Joins::index_says`), and the agent takes in its owner; at an owner's device
  it takes in each member another own device let in. Only once rules are held here that name both;
  only persons whose name proves their key; at most 64. Any other person stays unknown to the
  links, and that device gets no link of its own to them. It ends with the collection, also when
  the device that listed it is removed.
- **AD7 `Members::heard`** is when anything another person's device made came here last. It decides
  nothing. The alert `NoWay` is given on a member's device when nothing came for 7 days and each of
  the owner's known devices was tried five times in vain (`Event::Unreached`), or none is known. It
  ends when something comes. An owner's device dials nobody and can't tell.

**Residual.** Everybody in a private shared collection can learn the network addresses of its
owner's devices, and when they moved, for as long as they are in; who was let go keeps what they
saw last. A stolen device of the owner's can lie about its own address only.

## 7c. Removing one of the person's devices

Once a device key is revoked nothing it signed counts, whatever a cut names. So what stands by it,
or on it, is signed anew first by a device that stays ([policy.md](policy.md) §7b, `torn`), each
thing as it stood when the device was lost. What this device first saw after that, or has no
record of, is never signed anew.

**The record** (`seen/<seq>`) is kept of every version the person's devices sign. Those of a device
go once its removal is over. The one of a replaced version goes once a version over it was noted
90 days ago: nobody says later that a device was lost before that. When more than half of the
room is used (65,536 of a key and 16 MiB, 256 MiB in all; looked at once a day, then every 10
minutes), 30 days are enough, over 60 % 7, over 75 % one. If no more can be noted all the same,
the alert `Unrecorded` says so, until something went.

- **V Before the revocation is made here.** The agent's event `Revoking` names the keys, since
  when each is lost, and the certificate of the encryption key that is listed instead. At most 16
  keys (`FixRequest` 203). The service keeps that in `revoking`, synced, and holds its notices
  back; fetches all at once what is still missing of its own collections' rules, of the values
  the loss tears and of the readers' encryption keys, 10 s at most for everything together, so
  that the lost device can't delay its removal; marks the keys from the time of the loss, each
  with the public key the event names, as this device may hold no certificate of one that signed
  nothing here; ratifies the rules of each own collection,
  signs the readers' keys anew, and makes each list anew for the new key, or, if none comes with
  the event, those the lost device signed; signs anew what the loss
  tears and is here. It answers with the full names the cut is to list, each with the key
  that signed it, and with what the person should know (`Told`: a text, and a code with arguments
  for a program with its own words: `reads-later` person, `left-out` person, `things-lost`
  count, `collections-left` count (§7e), `others-lost` count: what others wrote by rules the lost device made after the loss,
  which counts nowhere; in B the alert `Lost` counts it too). A refusal: nothing is to be signed.
- After a removal, made here or elsewhere, whoever is in a list without a key gets theirs at
  once, 10 s at most, and in the next round if theirs isn't found.
- **Older lists.** A device paired later has the new encryption key alone, and the lists from before
  were sealed to the revoked one. The device that made the removal, or on which the person
  recovered, gives the new key those too (access.md L4). It goes by a note of its own, `own-key`,
  not by what the trust context lists: whoever can sign that, with an old backup of the main
  computer or a stolen kit, can list a key of theirs, and leave this computer named as the one
  that makes it. The note is written when a revocation begun here (`Revoking` with a new key, then
  the context held here revokes the lost keys and lists exactly that key) is over, by the sync that
  removes `revoking`; and once for a recovery begun here (§7f), when it is in force. Beside it
  counts the key the person accepted when they paired this device again by a code and compared the
  digits (`Agent::accepted_key`, asked at an opening and at each `Chain`): so what was shared
  before a recovery on an empty computer opens there once a device that had it is paired with it,
  also with a kit that doesn't open it. Each counts while it is the current key. Any other key
  listed later, or one listed when no such thing was done here, is given nothing older.
- `Revoked(false)`: the lists made for the new key are made anew for the one that is listed, the
  marks go. `Revoked(true)`: everything waits for the new trust context, which is then taken at
  once. If it isn't here after 10 minutes that is undone too, and it is one made elsewhere (B)
  when it comes. A service that finds `revoking` at its start settles it there and then: the keys
  are revoked in the context held, or it is undone.
- `Wrote`: whether anything kept here was signed with a key. It isn't to be ended then.
- `Lists`: the collections kept here, also those that wait, that a person owns, writes in or
  reads, and each of which it can't be told now who is in it. Their trust context isn't to be
  forgotten while there are any.
- **B Before a revocation made elsewhere is taken.** A version of the own context that revokes a
  device key not treated yet is held back from the service's keyring, also at a start. The keys
  are marked from the time their cuts say; the rules of each own collection the cuts list no
  checkpoint of are ratified; the n-th own device by name waits n × 30 s, and until what the
  others wrote anew in the own collections has come if the cuts list anything, 10 minutes at most,
  all that before the first try only; then it makes anew the lists that such a key signed, and
  signs what is left. Nothing is fetched. Then the
  keys are noted as `treated`, synced, and the version is taken. Killed before, it does the rest
  at the next start.
  - The new version's root counts already meanwhile, beside the held one's, so that what this
    device signs under a certificate of the new root is taken.
  - A key of the person's that only the revoked ones certified was perhaps made by whoever has
    them. What it signed counts only if it was noted here before the earliest loss. That is looked
    at before each collection, and at the versions themselves right before anything is built on them.
  - A version that revokes this very device's key is never taken: its rules would go from the
    disk. Nothing is saved here any more, `FixLocal` 202: the device was removed, or the identity was
    recovered elsewhere, which the version tells that revoked the key first. It says since which
    day nothing saved here is anywhere else. It goes on showing what it has.
- A version signed anew names what it is over, and, while there is room, what lies below that and
  doesn't count: a device that was off may have only one of those.
- A cut without a time: nothing is signed anew, and the alert `Lost` says so. It also says how
  many things couldn't be. A try that fails is made again after 5 s, doubling to 600 s; after ten
  the version is taken as it is. A try that fails because the keyring is locked, so that the agent
  opens or signs nothing, isn't counted: the marks hold until it is unlocked.
- What the removed device changed in the rules before it was lost is restated by whichever
  device of the person's mends first, the root device or not: each keeps the bodies of the rules
  a marked key signed until then ([policy.md](policy.md) A4).

## 7f. A recovery on a device the person already had

A recovery with the kit revokes the root, and on a device that had one also that device's own key,
and those of the person's other devices that signed something here: whoever has the lost root may
have certified more of the same. This device gets a new key; the others are paired again, each with a
new one. What was shared stays, by §7c B under the new key.

- `OtherDevices { lost_at }`: the keys to revoke beside its own, each with its public key's digest.
  One first noted after `lost_at` counts only until then.
- `Revoking` with this device's own key among the keys: any number of them. The service writes
  nothing more (`RetryLater` 192), fetches what is missing as in V, and notes in `recovery` what
  stands. Nothing is signed, so `kept` is empty. `Told` has `waits-for-device` (a device to be
  paired again), and the losses that nobody can sign anew. `Revoked(false)`, or a start with the
  same key and no revocation of it: the note goes, and it writes on.
- After `Revoked(true)` the agent opens the service anew as the new device, on the same store. B
  runs; `SharedComing` stands. Then what stands is compared with the note: `SharedKept`, or
  `SharedMissing`, and the note goes once nothing is missing.
- **A device paired again** has signed things with its earlier key. Before it signs anything anew it
  waits until it has heard the device that recovered in one of the own collections, a day at most,
  and until nothing more of this person's comes there for 60 s, 10 minutes at most: what was
  written over in the meantime would else come back as a second value. `SharedComing` stands until
  it is done. What it wrote after the recovery began, before it heard of it, counts too, if this
  device noted that it signed it itself. It doesn't if the key was revoked before the recovery, or if
  somebody else changed rules with that key. Which version revoked the key first is looked at: those
  between the held one and the new one are asked for by name. If one is missing right before the
  recovery, it might have been a removal, and nothing past the loss counts.

**What isn't covered.** Whoever had a copy of this device's own key before the recovery signs things
that count until the moment the recovery began: an earlier loss can be given for the root only. Such a
person removes what isn't theirs by hand.

## 7b. Another program's data core

A program that has the person's channels in its own process needs a data core there and can't open
the store. `ndn_data_client::RemoteCore` is that `Core` (ndn-channel.md), over a socket to the
service (`Service::accept`).

**Who.** The peer must be of the same user, else it is closed without a word. It greets within
5 s, in at most 4 KiB, with a pass its agent gave it; `Agent::who` says which process that was,
and it must be the peer's (`FixRequest` 198) and still live: the service holds the peer's process
(a pidfd) from the moment it connects. Only Linux tells this, so on every other system no pass
counts, and only `Service::accept_app` lets an app in: there the program that keeps the service
knows who calls (on Android, by the Binder). At most 64 connections, of them at
most 16 that haven't greeted yet, and of these at most 2 of one process; one more is closed. The
processes that see other mounts than the service, a sandbox's, count as one, and so do those that
can't be looked at. (So the service itself must not be given mounts of its own.)

**The records.** Length (u32) of what follows, type (u8), number of the request (u32, 0 for none),
body; at most 1 MiB. Bodies are fields as `ndn_packet::fields` reads them: an unknown odd type is
refused, an even one passed over.

**Of different ages.** The program and the service are updated each by itself. Within one version,
now 1, either may be the newer one, and a number is never used for something else later.

| Not known | in the program | in the service |
|---|---|---|
| a field of an even type | passed over | passed over |
| a record told without being asked | left out: what a person must hear is an alert | left out |
| a request | | it alone is `Upgrade` 192 |
| an alert | `What::Newer`, with the words it came with, for a person to read | |
| a kind of item in a stream | left out with its parts, and `Notice::Newer` once in a connection | |
| a value of a field, or a field of an odd type | in an answer: that request is `Upgrade` 192. In a list of collections that one is missing; a code is given as open, for writing, `waiting` with `Upgrade` 192. In an item of a known kind: the stream ends for good, `KeptEnded` with the cause `Outdated`. In epochs, changes, keys and rights: the session ends, and every stream of it so; the next request begins another | that request is `Upgrade` 192 |
| a reason | its class counts, a class that isn't known as `Upgrade`; its words are shown | |

**A new kind or record may only add something.** Whatever takes something away is said with those
there are: an item without a value, `KeptEnded`, `ended` (69), `stands` (66), `epoch` (64). An older
program would leave out a new one and go on showing what is gone.

Another version is for what can't be told so. Then nothing else is spoken: `Upgrade` 192 in answer
to the hello, of which only the version is read. Its words say which of the two is to be updated,
the app or ndn-agent.

| Type | Record | Body |
|---|---|---|
| 1 | hello, the program's first | version, pass (16 octets), what the program calls itself |
| 2 | welcome | as 67; whether it is an app in a sandbox |
| 3 | done | the answer, or how long the parts behind it are |
| 4 | refused | reason (u16), why, when to ask again. For request 0: why the session is closed |
| 5 | part | up to 256 KiB of a request, an answer or an item longer than that; an empty one ends it |
| 6 | stop | the request or stream is given up |
| 7 | more | so many octets more may be sent: of a request in parts, or of a stream |
| 16–19, 24–49, 68–72 | §7d | |
| 20 | close | collections nobody in the program uses any more; no answer |
| 26 | value | collection, version, whether to fetch |
| 40–44 | parties, may read, authenticate, objects, together | the calls of `Core` |
| 64 | epoch | collection, epoch |
| 65 | changed | the objects, or nothing: everything |
| 66 | stands | a key's digest, and until when it stands or why not; neither: no more is told of it |
| 67 | mine | this device's signer, until when it stands, its chain |

A collection is named by `PolicyId::prefix`. The parts of long answers take turns with each other
and let every other record pass.

- **Hearing.** From the first request that names a collection on, the session is told of its
  changes and its epoch, until it closes it; 256 collections at once (`FixRequest` 199). The client
  closes one that nobody holds the epoch of when it needs the place. Opened again, its epoch lies
  above where it was.
- **K1** The service's epochs begin at 0 with each run. The client's go on: those of a core made
  `before` this one, plus 1.
- **K2** Whether a signer stands is told with the answer that names it, and again whenever that
  changed: the service remembers the last 4,096 of a session. One not told of stands not
  (`RetryLater` 199).
- **K3** Before each answer, and at each change, the session is told first who stands, the own key
  and what changed, then the epochs, then the answer. So nothing is sealed for somebody let go once
  any answer from after that is there.
- **K5** 4 MiB told and not read: the session is closed.
- **K6** A `RemoteCore` lives as long as its socket. Then every call that waits, and every later one,
  is refused `RetryLater` 134; every epoch moves; `moved` ends; and the channels made by
  `RemoteCore::channels` end with it, after they gave what they had.
- **A value** is given only if it is of the collection named and an object's (`FixRequest` 196):
  the core opens whatever it is asked for.
- **Room.** The answers on their way to one process, read ones no more, have 128 MiB together; a
  sealed value counts twice while it is opened. A value's room is taken before it is read; without
  room a request waits, and the 33rd that would is `RetryLater` 194. A value larger than all of it
  goes alone, one such at a time in the service: it takes its program's room first, and gives way
  (`RetryLater` 194) when it isn't read within 10 s or, to be saved, its turn hasn't come by then.
  From the moment it has the place the program has 10 s, and 1 s for each MiB, to send or to take
  all of it; then its session is closed.
  What isn't on this device is fetched to the disk before any room is taken for it. A session that
  takes up room has 10 s for each record of the service's, and is closed otherwise; if it isn't in
  the middle of one, it is told why. Room belongs to the program until what it was taken for is
  gone, whatever sessions it closes and opens.
- At most 32 requests of a session run, and those that run and the answers it hasn't read are fewer
  than 64 together, or it is closed.

## 7d. Apps

`ndn_data_client::Data` and `Collection` are what an app calls, over the same socket as §7b. The
host's agent part implements `Session`: how to connect, and for programs with the person's login
the connection for live data and the signer. `Service::data` gives the program the service runs
in the same, without a socket. `Service::accept_app` takes in an app the program knows by itself.

**Who asks.** `Agent::who` says whether the pass's program runs with the person's login or is an
app in a sandbox, and which. The first may do everything here. Of the second the agent says what
the person allowed it (`Serving::allowed`, then `Event::Allowed`, each the whole of one app):

| Right | Gives |
|---|---|
| read | open, read, value, members, get |
| write | also put, emit |
| own | also invite, codes, close code, let go, split, settle |

- A right counts for the collection of **exactly the name** it is written with. What only begins
  with it is not meant: `<root>/private` is another collection than `<root>`.
- It is looked at before each request, once more when its answer goes out, and for a write and a
  message right before it is signed or sent; what was saved by then is answered as saved. Without
  it: `FixLocal` 199, **in the same words
  whether there is such a collection or not**; the person is told once in a run and collection
  (`Agent::asked`), if there is one.
- **Taken away while the app runs:** its requests are refused, its streams end with
  `KeptEnded`, what waits to be written to it is not, a write not signed yet isn't, and it is
  told (69). With the right to read left, the streams go on. Nothing is sealed anew: no app has a
  key.
- Only the first kind has the calls of `Core` (40–44) and chooses whether the service stays
  (`FixLocal` 201 else), and is told epochs, changes, keys and alerts.
- **An app that may write speaks as the person:** all is signed by this device. Nobody, the
  person's other programs neither, can tell which app wrote or sent something, or that one did.
- **Making.** The root is SHA-256(the person's Name TLV ‖ `ndn-data/app/1` ‖ 0 ‖ the app's id ‖ 0
  ‖ the 16 octets it gave)[..16]: it can name nobody else's. What is there already it gets only if
  it owns it. Before anything is signed the agent is told that the app owns it (`Agent::made`), and
  has said so itself (`Event::Allowed`, 5 s, else `RetryLater` 192).
- **Joining.** What a code brings here the app owns. What was here before, or came by another
  one's code meanwhile, it gets if the person allows it.
- **Storing.** An app may store 2 GB in all, or what the person says (`FixLocal` 200). Each write
  counts its value and 1,000 octets, before it is signed; one that isn't signed is taken off again,
  and nothing else is, removals neither. A write that leaves less of the disk free than
  `keep_free` is `FixLocal` 196. The person's own programs are held to neither.
- **Room.** An app has 32 MiB, for what it sends too, over all its sessions, of which it has at
  most 8 (`RetryLater` 194). One request takes half of that at most, and what is larger goes alone;
  streams never take that half, so no request waits for a stream. Else §7b's rules.

**The records.** A collection's name, then:

| Type | Record | Body, and the answer |
|---|---|---|
| 16 | create | 16 random octets, for whom (0 private, 1 shared, 2 public): the collection |
| 17 | join | the code: the collection, the role (0 read, 1 write), for whom |
| 18 | collections | those it may use, as far as they are known here now. One that is missing isn't gone, and the answer doesn't say that it may be short: only 200 from `open` (`Gone`) says that it is |
| 19 | open | for whom; `FixRequest` 200 for one not kept here, once that is certain, before it `RetryLater` 192 |
| 24 | put | path, 16 random octets of this write, whether it was asked before, the value: its version, or nothing when nothing was there to remove |
| 25 | read | path: what stands there and its value, or nothing; `RetryLater` 67 while something that can't be opened here may be there |
| 27 | members | owner, writers, readers, whether settled, the version of the rules, and when something of another person's came last, if ever |
| 28 | let go | person, that version, what was agreed to: nothing, or what would be lost and how much |
| 29 | invite | role, for how long (ms), whom it brings back: the code, its id, until when |
| 30, 31 | codes; close code | this collection's; an id among them, else `FixRequest` 206 |
| 32, 33 | split; settle | who is in everywhere, who apart and the devices that signed the lists, or none; who is in |
| 34 | keep syncing | what is chosen: what holds |
| 35 | leave | nothing; `FixRequest` 208 for one's own |
| 48 | emit | path, mode, message; only of an app in a sandbox |
| 49 | get | a path, or everything below it: a stream of 68; only of an app in a sandbox |
| 68 | item | what stands at a path, a message, a notice of ndn-channel.md, or that all that was kept at the beginning was given |
| 69 | ended | the app may use the collection no more, and why |
| 70 | needs | a person has to settle who is in it (H9); to who may do that |
| 72 | alert | §5 |

- Octets of a request over 256 KiB come behind it in parts, each but the last of 256 KiB, once the
  service said that there is room for them (7). Who has room and sends nothing for 10 s is closed.
- A write that came whole is finished, whoever waits for it.

**Live data for an app in a sandbox.** A program with the person's login has channels of its own
(§7b; asked for 48 or 49 it is `FixRequest` 205). For the others the service has one `Channels`,
opened when the first asks, one sender for all of them.

- *Hearing.* Each stream is read whether the app takes anything or not. Its messages wait here, 1 MiB
  of them at most and within the app's room, half of which stays for what it asks for; then the
  oldest go, and `Lagged` says how many, in every mode. What is kept waits as the set of paths
  that changed. The app says how much it took (7), and 256 KiB go ahead of that.
- A kept value over 64 KiB, one there is no room for, and one that isn't here or can't be read
  comes as its version alone, and the library asks for it (26) when its turn comes: first whether
  it is here, then of the others, again after 2 s and up to 60 s.
- *Sending.* One message at a time for each collection and mode, the apps in turn, and 1 MiB of one
  app waits at most: its next one is not answered before there is room.
- 64 streams in a session (`RetryLater` 194).
- A session closed for what the app did or didn't do ends its streams with `RetryLater` 134 and
  why; the library opens another one.

**When a side ends.** The library connects again by itself, once for all who wait.

| Asked for | when the service ends before the answer |
|---|---|
| put, remove | once more with the same 16 octets (P6), within 60 s, if all of it may have been heard; else as if for the first time. Not known then: `RetryLater` 196 |
| invite | `RetryLater` 195 if it may have been heard: the code can't be shown, and stands in codes |
| emit | `RetryLater` 134 if it may have been heard |
| streams | give what they had, and go on over the next connection, as below |
| everything else | once more |

**A stream goes on** (`Items`, for every kind of program) over as many connections as it takes. It
is asked for again at once, then after 2 s, up to 60 s, for ever.

- With each new connection comes `Notice::Gap`: messages sent meanwhile are lost, and nobody can
  tell whether there were any.
- For each path something was given at the library keeps the path and 16 octets of the SHA-256 of
  what stood there: version, whose, by which device, who said it again, the heads. What stands as
  it did isn't given again. A path the new beginning doesn't name is asked for (25), and told as
  gone only when nothing stands there: it may not be known for the moment.
- A value refused with anything but `RetryLater` is told once, `Notice::Unreadable`, with path,
  version and why; it is asked for every 60 s and given if it comes.
- **What can't be opened here has no path either**, for that is sealed too: on a new device before
  the person's key comes, or after a recovery with a kit that lacks it. While there is any,
  `read` of a path where nothing else is known to stand is `RetryLater` 67, not nothing, and so is
  a removal there. **For a read that ends after 10 minutes**, or an app that looks for its settings
  first would be shut out for good by a key that is lost, or by a writer who means to: from then on
  it is nothing. They count from when something here was first asked for and met such a thing,
  written down on the disk; what comes on top of it doesn't begin them anew, nor does a restart,
  only that there was none any more. A removal is refused for as long as it lasts, for what it was
  to remove would stand elsewhere, and so is a read where such a thing lay before. A stream tells it
  once with the empty path, `RetryLater` 67 and one such version (`Notice::Unreadable`), whatever
  paths it is for, and `Notice::NoneHidden` once there is none any more. Only who may read the
  collection hears of it, and what was removed doesn't count, nor what is refused with `AskOwner`:
  that isn't for this person. It is tried again when something moves, and when somebody asks or
  listens after 2 s and up to 60 s. Of the person's own collections they are told what is missing
  and what helps (`SharedMissing`).
- A save at such a path isn't refused: nobody could ever make something new where the key is lost.
  It can't name as its parent what can't be seen, so **both stand**: who can open both gets them as
  two `heads`, and their next save joins them. A program saves no default of its own there.
- It ends with `Notice::KeptEnded` and its `cause`: `NotAllowed` for `FixLocal` 199 and any
  `AskOwner`, `Gone` for `FixRequest` 200, `Closed` once the program closed its `Data`
  (`FixRequest` 207), `Outdated` for `Upgrade` 192.

**Whose a value is** (`Kept::by`): [policy.md](policy.md) §7b. The library's documentation says
to apps what they can and can't build on it.

## 7e. The person's list of collections

What a person makes or joins on one device appears on all their others by itself. For that their
devices keep a list, the **index**: the private collection with the root SHA-256(the person's Name
TLV ‖ `ndn-data/index/1`)[..16].

- **X1** Every admin and member device follows it from its start on, before it is there. One that
  has something to enter, and finds none within 10 s, makes it. Lists that were made apart are one
  policy with several heads, and become one list by itself (H8), at once where something is to be
  entered. A device without the person's encryption key makes none until it has it (X5).
- **X2 An entry** is a value at the path `<32 hex digits>`, the first 16 octets of
  SHA-256(collection's Name TLV ‖ entering device's Name TLV): `COLLECTION` 0x81, that Name; then
  `FROM` 0x83, the Name of a version of the list, at most 32 times; `TURN` 0x85, a number; `LEFT`
  0x87, empty, if the collection was left. It counts only as this person's, and only while every
  version in `FROM` does, or one written over it with the same value: that is how a removed
  device's word is signed anew (policy.md §7b, `torn`). Only who opens both can tell, so an entry
  resting on such a one is written again too, naming the new version. Each version that counts
  does so by itself, whatever was written over
  it or removed it: nobody takes an entry away. **A device
  enters only what it made or joined itself, with no `FROM`.**
  That it holds a collection, or that its rules name the person, says nothing: a stolen device may
  have entered it, joined it by a code, or be the reason why this one changed its rules. What it
  made it knows by the record `made/<collection>`, synced before the first version of the rules,
  so also after a recovery gave it another key and name (§7f); what it joined by the join it wrote
  down. It compares that with the list at each change, so a crash loses nothing; one entry is
  written again after 60 s, doubling to an hour.
- **Written again** is an entry of which none is sealed for the list of readers in force: a device
  paired after the person's key changed could never open it. Who made or joined the collection
  does so at once; 60 s later any other device that can still read an entry, which it names in
  `FROM`, after those that one rests on. If it wrote that one itself, it names only the latter. So
  what a stolen device entered isn't vouched for by whoever writes it again: it goes with its
  removal all the same. *Left:* if no device that could read it is on again, a later one doesn't
  see the collection.
- **Kept** is a collection as long as there is a reason: an entry that counts, or this device made
  it, joined it, or was asked for it in this run. When there is none any more, it is left: nothing
  of it is followed, fetched or carried, its people aren't asked after, and of what is stored the
  values nobody asked for go (H12).
  So what a stolen device entered goes with its removal: an entry a lost key signed counts no more,
  and the others sign anew only those they first saw before it was lost (§7c). How many collections
  of others are left by that the person is told: `collections-left`, or the alert `Lost`.
- **To leave** another person's collection (`Service::leave`, `Collection::leave`) is to say so in
  an entry with `LEFT`; so it goes from every device, also from one that joined it. What was read
  or written stays (H12). Of all entries of one collection those with the greatest `TURN` hold,
  and of those one with `LEFT` before any other. Joining it again, by a new code, enters it with a
  `TURN` one higher, and names in `FROM` the entry it answers and what that one rests on; so does
  leaving at a `TURN` above 0. So a number a stolen device chose falls with its removal, and
  every one built on it: whoever had left says so again at the `TURN` that holds then, and
  whoever had joined falls back to their join. What a device said last it keeps in
  `word/<collection>`, so that it holds while the list can't be written. The owner isn't told, and
  the person stays in the rules until they are let go. One's own can't be left (`FixRequest` 208),
  and an entry saying so counts nowhere. Another device keeps the record of its join, but no link
  goes by it while the collection is left (`Joins::rests`): if a removed device had said `LEFT`
  after it was lost, the collection is there again, and so are the links. *Left:* such a device can
  keep others' collections away until its removal. After about 32 times in which one device left
  and another joined, the next change stays on the device where it was made.
- 0x89 is kept for the fingerprint of an owner whose name doesn't prove their key.
- **X3** Every collection entered is followed (§6). Places go first to the list, then to the
  person's own, to those joined or asked for here, to those whose rules name the person, to the
  others, and last to those of which no rules ever came. A new device gets the
  list first, then the rules, lists and values of all it names. One of another person's needs a way
  to a device that has it, the person's own at least; until then it waits, with the reason, and is
  tried again in each round.
- **X4** No program sees it: it isn't among the collections, and each request that names it is
  refused as one that isn't here. What a program is told of changes never names it.
- **For the person alone.** A list of readers that names anybody else is made anew without them
  before anything is entered, by the device that signed it at once, by the others within 10
  minutes; nobody is asked. Entries of others' never count.
- **A guest device and a relay** (roles `guest`, `node`) neither follow nor make it: they aren't
  told what the person has.
- **Bounds.** At most 512 collections are followed or wait, whatever is entered. One of which no
  rules ever came here is no more than a name: it takes a place only while nothing else needs it,
  and waits once something this device holds, makes or joins does. *Left:* until its removal a
  stolen admin or member device can fill the free places and the disk down to what stays free, so
  that what the person makes on another device appears here late, and a collection joined on
  another device may wait for a place after a restart; both come by themselves after the removal.
  What it entered before it was lost stays. It learns the names of all the person's collections,
  which it could open anyway.
- **Removing a device** (§7c) treats the list as any other own collection: what the device
  entered before it was lost is signed anew.

## 8. Ending

- **T3** `Service::run` takes in who connects to a socket, which is bound once the service is open:
  the agent's pass is good for a short while only. On a computer with a battery it ends 60 s
  after the last program left (`Ended::NoApps`), unless the person chose that it stays; without
  one it stays. What they chose is kept (`syncing`).
- **T4** When the agent ends (its events end), the service ends in order: `Ended::AgentGone`.
- **T5** `close`: nothing new is taken, the joins and the channels are closed, what runs is let
  finish, writes too, then the notices, the objects, the store. After 20 s it ends anyway: whatever
  was answered is on the disk.
- **T6** When a sync of the store fails, whoever asked for it, as on a full disk, the service ends
  in order: from then on nobody can tell what is on the disk and what only in memory. What waits
  for it is refused (`FixLocal` 194: make room, then save again), and so are `Service::run` and
  `close`; nothing was answered with yes that isn't durable. Whoever runs the service starts it
  again, with a pause that grows, and the new one reads what is on the disk. The library connects
  to it by itself.
- **T7** In the service's own program (`Service::data`) nothing starts it again. Once it ends, what
  is asked there is refused, and every stream ends (`KeptEnded`), with the reason: `FixLocal` 194
  when the store failed (`Failed`), `FixRequest` 207 when it was closed or its agent ended
  (`Closed`). The program opens the collections again. What was asked when the connection ended,
  and may have been done, is still told as not known (`RetryLater` 134, 196).

## 9. Reasons

**192–223** of each class, shared with the service's client ([next-step.md](next-step.md)).

| Reason | When, and what to do |
|---|---|
| `RetryLater` 192 | the service is ending or doesn't answer, its agent doesn't, the forwarder takes no name, the person's identity is being recovered here (§7f), what a revoked key of theirs signed isn't signed anew yet, or it isn't known yet which collections there are: the person's list is here and can't be read, or a revocation waits for what it tears (§7c), as right after a recovery; ask again |
| `RetryLater` 67 | what is needed to seal for the readers hasn't come yet; or something in the collection can't be opened here yet and may lie at the path asked for (§7d): it isn't to be taken for empty |
| `RetryLater` 195 | the service ended before a code could be shown; close it in the list, make a new one |
| `RetryLater` 196 | whether a write was saved isn't known any more; read what stands, then decide |
| `RetryLater` 194 | too much is on its way to this program, or it has too many sessions or streams; read or close some, then ask again |
| `RetryLater` 199 | whether a key stands isn't known in this program; it is judged when it asks again |
| `Upgrade` 192 | the program and the service are of different versions, or one said something the other doesn't know (§7b): the words say which to update |
| `FixLocal` 192 | another program of this person has the store; use it, or close it |
| `RetryLater` 197 | nobody gives a trust context as it is now; it is asked again |
| `RetryLater` 198 | the split was settled otherwise; look who is in |
| `RetryLater` 134 | the connection ended, as the channels' own reason; do the same again |
| `AskOwner` 194 | only the owner lets somebody go |
| `FixRequest` 192 | a path with a part named `KEY` |
| `FixRequest` 193 | a private collection invites nobody |
| `FixRequest` 194 | `Data::close` while a collection is in use |
| `FixRequest` 195 | a split is settled among whom its lists name |
| `FixRequest` 196 | no version of something kept in that collection |
| `FixRequest` 197 | a request longer than a record |
| `FixRequest` 198 | the pass is another program's |
| `FixRequest` 199 | a session hears of 256 collections |
| `FixRequest` 200 | a name that is no collection's here, or a root kept for the list of them |
| `FixRequest` 201 | a write asked for again with another value |
| `FixRequest` 203 | more than 16 devices removed at once |
| `FixRequest` 204 | a value of no octets saved; remove it instead |
| `FixRequest` 205 | live data by the service, for a program that has channels of its own |
| `FixRequest` 206 | no such code for this collection |
| `FixRequest` 207 | the program closed its session, or the service it runs itself (T7), and its streams end |
| `FixRequest` 208 | one's own collection can't be left |
| `FixLocal` 193 | this device follows 256 collections, or their names are too long together, or too many people are in them; leave one, or use another device |
| `FixLocal` 194 | the store can't be opened or read: where, and what to look at. Or it can't be synced (T6): make room on the disk, then save again |
| `FixLocal` 196 | the disk has too little room for what an app in a sandbox would store; make room |
| `FixLocal` 197 | the program was given no connection for live data; it saves and reads |
| `FixLocal` 198 | the system gives no random octets |
| `FixLocal` 199 | the person hasn't allowed this app that, or there is no such collection; allow it in Identity |
| `FixLocal` 200 | this app has stored as much as it may; the person can allow more |
| `FixLocal` 201 | only a program with the person's login may ask this; do it in Identity |
| `FixLocal` 202 | this device was removed, or the person's identity was recovered on another one; pair it again, then save again |
| `FixLocal` 195 | the agent gives no trust context of its person, or no certificate of this device's key; restart it, else pair the device again |

## 10. Tests

`ndn-data-service/src/tests`: real keys and stores on one forwarder, with a scripted agent.

| Case | Rule |
|---|---|
| `so1` | O1, O2 |
| `so2` | O5 |
| `so3` | killed at every write of opening, creating and putting |
| `so4` | H3 |
| `so5` | T4, T5 |
| `so6` | §4 |
| `so7` | §5 |
| `the_agents_marks_are_in_force_here` | O4 |
| `a_collection_the_agent_does_not_carry_is_not_joined` | H1, the limit |
| `a_collection_with_too_many_people_waits_alone` | the persons' limit |
| `sd1` | H2: a cache and the agent are behind the network, or nobody answers |
| `sd2` | H4: too late, never, the answer lost |
| `sd3`, `sd9` | H7, H8's readers without a key |
| `sd4`, `sd5` | H8: two devices, a key only replaced, one person again and again, a restart in between |
| `lists_made_apart_for_the_same_people_become_one` | H8 |
| `sd6` | H9 |
| `sd7`, `sd8` | the limit, H6 |
| `a_code_lets_somebody_in_and_the_links_hear_of_it` | joining, and commands that get lost |
| `a_departure_is_told_again_when_the_links_lost_it` | join.md SL3a |
| `what_the_links_held_back_is_asked_for_at_once` | §6a: `Notices::ways_changed` |
| `sw1`–`sw3`, `sw11` | P1, P3 |
| `sw4`, `sw5` | P5, P6: the power goes; killed at every write, then asked again |
| `sw6`, `sw7` | P4, P2, P7 |
| `sw12` | P4: an owner saves at once under a stale list, on two devices, without a network |
| `sw8` | M1, M2: killed at every write; one too many |
| `wy17` | W1m: an unknown member named in the rules in force of own collections raises `UnknownMember` once per person and clears when their identity arrives; none when another device of hers has it; Bob waiting for rules is told to ask the owner for a new code |
| `wy18` | W1n: rules by a removed or recovered device fell over older ones; write and read are `RetryLater` 128 (also after a restart), an open stream waits and resumes when new rules come; someone removed or never named as writer gets `AskOwner` |
| `sw15` | §7d: a device without its person's key says that something is there, as an answer and in a stream, and not that a path is empty; it reads it once the key comes, with nothing else moving; one that never comes blocks reads for 10 minutes, whatever else can't be opened comes meanwhile and over a restart, and removals for as long; a save over it stands beside it, and the other device sees both |
| `sw14` | §7e, §7f: asked all along from the start after a recovery: a collection the list names, one made just before the recovery that it doesn't, one there never was; and after a restart |
| `sw13` | M3: only the first rules are there: of a private one, a shared one, the list of collections |
| `sw9` | H10: twice, killed after it, let in again, let in on another device, something lost |
| `sr1`, `sr2` | §7c V: signed; given up, and killed before that was heard |
| `sr5` | V: the most keys; `Wrote` |
| `sx1`–`sx14`, `sr22` | §7e: a device that never ran before, lists made apart, a joined collection, a guest device, no key yet, wrong and removed entries, more names than places, a removed device's collection, what a stolen device listed or left, a device paired after the key changed, values nobody asked for, a collection left |
| `nobody_else_reads_the_list` | §7e: a reader and a writer let into the list |
| `sr6`, `sr7`, `sr10` | B: turns with somebody else, a removal, once each; killed at every write, no time; a thief who writes on |
| `sr24` | §7f: all of it stands on the phone, at others' and on a new device, public and shared; the tablet paired again; a thief with the old computer, a copy of the phone, or a device certified by it, also at the last moment; killed on the way; given up; something missing; a device removed before |
| `sr25` | §7c: a removed device refuses to save |
| `wy7`, `wy9`, `wy10` | §7g: no way, and it ends; the address told and nobody's thing, seldom written, of an older one nothing left; a device that joined nothing itself |
| `va1`–`va6` | H11: offline, too long, a full disk and who filled it, a restart, sealed, turns |
| `rc1`–`rc3` | §7b: the answers are the core's own, values of that collection only; who is taken in; what nobody gets before greeting |
| `cl3b` | K2: a revocation in a new trust context |
| `cl1`–`cl3`, `cl8`, `cl16`, `cl17` | K1, K3, K2, the room, K6 |
| `what_is_told_and_not_read_has_an_end` | K5 |
| `sw10`, `cl5` | §7d: making, joining |
| `sw5_one_apps…`, `cl14` | P6 and storing, for an app in a sandbox |
| `cl4`, `cl13` | every request with every right, and nothing of another collection in anything it is sent |
| `cl6` | a right taken away during a write, a stream and a message |
| `cl7`, `cl15` | one app reads nothing, one sends without end |
| `cl8` | the room both ways, over all sessions; sessions, streams |
| `rc6` | what nobody uses is closed |
| `cl9`, `cl10`, `cl11` | octets that mean nothing; passes; long values beside small ones and beside a stream |
| `cl12` | the service killed at each record of each request |
| `cl20` | §7b: a newer program is served with what is known here, and each other request refused by itself; which of the two to update |
| `cl18` | a stream goes on after the end of the service, in each part of it |
| `the_library_does_all_of_it…`, `two_people_share…` | the library, for each kind of program |
| `on_a_battery…` | T3 |

In `ndn-data-client/src/tests.rs`: every record, cut and changed; `cl17` for each call against a
silent service; a request given up; a write asked for again; a stream's long values, and a message
that breaks off; `cl18` for 10,000 paths; `cl20` for records of a newer service, made by hand; a
value that can't be read; letting go.
