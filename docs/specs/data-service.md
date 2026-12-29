# The data service (`ndn-data-service`)

Status: normative; being built at refounding stage 7. What this text has is built: opening, the
trust contexts of co-writers, one feed of changes, the alerts, following, joining, the duties of
an owner's device, making collections, writing and reading in them, letting somebody go, fetching
values, removing one of the person's devices, the data core of another program, and ending. Crates
`crates/app/ndn-data-service`, and `ndn-data-client` for the other programs, over `ndn-object`,
`ndn-policy`, `ndn-access`, `ndn-notice`, `ndn-join` and `ndn-channel`; never on `ndn-heap`, `ndn-invite`, `ndn-namespace` or `ndn-agent`.

One program for each person and device keeps the person's shared collections: it alone has the
store and signs versions in the name of the device. The keys, the forwarder and the links are the
person's **agent**'s, a program or program part the service reaches through the trait `Agent`.

The key words MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. What it keeps

One directory of the person's, mode `0700`: `lock` and `store/`. One `DataStore` for the objects
and every record, so that there is one order of syncs. The parts keep theirs under
`/localhost/ndn-object`, `-policy`, `-notice`; the service under `/localhost/ndn-data`:

| Name | Holds |
|---|---|
| `marks` | the suspect marks (trust-context.md §6.7), as `ndn_security::suspect_codec` writes them |
| `seen/<seq>` | a first-verified record: the key's Name TLV, then the record in the same octets; `seq` 8 octets |
| `context/<person>/<version>` | a trust context of a person the agent doesn't keep: the signed packet; the person as a Name TLV in one component, the version 8 octets |
| `instance` | 16 random octets, drawn once and synced before they are used: `Access`'s claims (signer.md) |
| `heeded/<collection>/<person>` | §7: when that person's revocations count again, and the next wait, 8 octets each, in ms |
| `making/<collection>` | §6b: this collection lacks its first list |
| `own` | §7c: the own person's trust context as it was held last |
| `revoking` | §7c: the keys an operation of the agent's is about to revoke, when each was lost, and the new encryption key's certificate |
| `treated/<key>` | §7c: what the loss of this key tore is mended |
| `put/<id>` | §6b: what a write was about to sign: the object, its parents, the value's SHA-256, when |

Integers are big-endian. None of it leaves the device.

## 2. Opening

Each step comes before the next:

- **O1** The lock of the directory, held as long as anything holds the store. Held elsewhere:
  `FixLocal` 192.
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
  can't be is listed with the reason, and tried again in each round (§7).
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
| `DiskLow` | the disk has less free than it should (§7a) | make room; told no more once there is |

## 6. Following

- **H1** `follow` has the agent carry the group and everybody in the collection (its owner, its
  writers and readers, whoever signed what is held), then joins. **If the agent refuses, nothing is
  joined** and the refusal is given. The set the agent carries is replaced whole; it changes when
  who is in the collections does.
- At most `ndn_security::FOLLOWED_GROUPS_MAX` = 256 collections, one's own among them, whose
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
  alone, for good; its `pid` ends with `private`), `Shared` or `Public`. The same root gives the
  same collection again; for others than before: `FixRequest` 202. Whether the links can name one
  more is asked before anything is signed (`FixLocal` 193).
- **M2** All but a public one get their list, naming the owner alone, before anybody is told of
  them; the certificate of the own encryption key is fetched for it if it isn't here. `making` is
  on the disk before the first version of the rules is; a start and each round
  give the list to those that lack it, and until then nothing is followed, listed or written.
- **P1** A path has 1 to 255 octets, a value at most 64 MiB (`FixRequest` 128). No part of a path
  is `KEY`, in a sealed collection either (`FixRequest` 192): the agent signs no such name.
- **P2** Who may write is decided by the rules alone: somebody let go, who can't open the list any
  more, hears that they may not write (`AskOwner` 128) and not to wait.
- **P3** A value goes on from what stands at its path: its version names the heads as parents, at
  most 8, the next one the rest. Other objects at that path are removed by the same write, or two
  things would lie there. An empty value removes what stands; where nothing does, nothing is
  signed.
- **P4** What sealing needs and lacks (`Sealed::Unproven`) is asked for and awaited, 10 s at most
  (`RetryLater` 67), and so is this person's key to a list that came before it. A stale list is
  refused `RetryLater` 66; on the owner's devices, that make it
  anew by themselves (§7), it is awaited like the rest. Right before a version is signed the rules
  must be those it was sealed under, else it is made anew: from the moment letting somebody go, or
  settling who is in, is answered, nothing is signed here that they could open.
- **P5** The writes of one collection come one after the other, and each knows those before it.
  Answered is a write once it is on the disk; those that wait for that at the same time share a
  sync. Of 32 collections it is remembered what lies where, the last ones used.
- **P6 Asked again.** Each write has 16 random octets of its own. `put` keeps under them what is
  about to be signed. Asked again, with the same octets and value, the version of this device's
  with those parents and that value is the answer if there is one, else it is written now: so a
  write whose answer got lost is not written over what came since. Remembered are 4,096 of at most
  10 minutes; `RetryLater` 196 for any other, `FixRequest` 201 for another value.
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
  readers the packets they lack. Somebody listed whose context changes is refreshed at once.
- **H8** An own list is made anew with the same readers when a revocation made it stale; when a
  reader who had no key has one now, and the key of nobody else it names is unknown (they would
  lose theirs); and when several current lists name the same people. The device that signed the
  current list (of several, that of the lowest-named head) does so at once, any other after 10
  minutes if it is still to be done. Before it signs, it fetches the own context anew.
- **One person** other than the owner makes the owner sign at most once an hour in one
  collection; each time after that the wait doubles, to a day. It begins anew after a quiet time
  as long as the next wait. When it ends is kept in the store (`heeded`), so a restart doesn't
  shorten it; a clock that was set back makes it no longer than the next wait. Until the list is
  made nobody seals (`RetryLater` 66). A try that fails is made again after 5 s, doubling to 10
  minutes.
- **H9 A split.** Current lists that don't name the same people, those let go left out, are for a
  person to settle: `splits()` names the collections, `split(p)` who is in everywhere and who only
  somewhere, `settle(p, people)` makes the one list. Said twice it changes nothing. `FixRequest`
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
- **The disk.** While less would be free than `Config::keep_free`, or the larger of 2 GiB and a
  twentieth of the disk, or while that can't be told, none is fetched, and the alert `DiskLow` is
  given once until there is room; it is looked at again every 60 s. It says whose values take most
  of the room, and in which collection, so that they can be let go: there is no budget for one
  writer. What is written here and what somebody reads isn't held to it.

## 7c. Removing one of the person's devices

Once a device key is revoked nothing it signed counts, whatever a cut names. So what stands by it,
or on it, is signed anew first by a device that stays ([policy.md](policy.md) §7b, `torn`), each
thing as it stood when the device was lost. What this device first saw after that, or has no
record of, is never signed anew.

- **V Before the revocation is made here.** The agent's event `Revoking` names the keys, since
  when each is lost, and the certificate of the encryption key that is listed instead. At most 16
  keys (`FixRequest` 203). The service keeps that in `revoking`, synced, and holds its notices
  back; waits 10 s at most for what is still missing of its own collections' rules; marks the
  keys from the time of the loss; ratifies the rules of each own collection, signs the readers'
  keys anew, and makes each list anew for the new key; signs anew what the loss tears, fetching a
  value for 10 s at most. It answers with the full names the cut is to list, each with the key
  that signed it, and with what the person should know. A refusal: nothing is to be signed.
- `Revoked(false)`: the lists made for the new key are made anew for the one that is listed, the
  marks go. `Revoked(true)`: everything waits for the new trust context, which is then taken at
  once. A service that finds `revoking` at its start settles it there and then: the keys are
  revoked in the context held, or it is undone.
- `Wrote`: whether anything kept here was signed with a key. It isn't to be ended then.
- `Lists`: the collections kept here, also those that wait, that a person owns, writes in or
  reads. Their trust context isn't to be forgotten while there are any.
- **B Before a revocation made elsewhere is taken.** A version of the own context that revokes a
  device key not treated yet is held back from the service's keyring, also at a start. The keys
  are marked from the time their cuts say; the rules of each own collection the cuts list no
  checkpoint of are ratified; the n-th own device by name waits n × 30 s, and until what the
  others wrote anew has come if the cuts list anything, 10 minutes at most; then it signs what is
  left. Nothing is fetched. Then the keys are noted as `treated`, synced, and the version is
  taken. Killed before, it does the rest at the next start.
- A cut without a time: nothing is signed anew, and the alert `Lost` says so. It also says how
  many things couldn't be. A try that fails is made again after 5 s, doubling to 600 s; after ten
  the version is taken as it is.
- *Left:* a device that isn't the person's root device keeps no bodies of the rules a marked key
  signed ([policy.md](policy.md) A4), so what a removed device changed in the rules, and no
  revocation run of the root device restated, isn't restated by B.

## 7b. Another program's data core

A program that has the person's channels in its own process needs a data core there and can't open
the store. `ndn_data_client::RemoteCore` is that `Core` (ndn-channel.md), over a socket to the
service (`Service::accept`).

**Who.** The peer must be of the same user, else it is closed without a word. It greets within
5 s, in at most 4 KiB, with a pass its agent gave it; `Agent::who` says which process that was,
and it must be the peer's (`FixRequest` 198) and still live: the service holds the peer's process
(a pidfd, on Linux and Android) from the moment it connects. At most 64 connections, of them at
most 16 that haven't greeted yet, and of these at most 2 of one process; one more is closed. The
processes that see other mounts than the service, a sandbox's, count as one, and so do those that
can't be looked at. (So the service itself must not be given mounts of its own.)

**The records.** Length (u32) of what follows, type (u8), number of the request (u32, 0 for none),
body; at most 1 MiB. Bodies are fields as `ndn_packet::fields` reads them: an unknown odd type is
refused, an even one passed over. The records are versioned as a whole, now 1; another version is
`Upgrade` 192. Nothing else is spoken.

| Type | Record | Body |
|---|---|---|
| 1 | hello, the program's first | version, pass (16 octets), what the program calls itself |
| 2 | welcome | as 67 |
| 3 | done | the answer, or how long the parts behind it are |
| 4 | refused | reason (u16), why, when to ask again |
| 5 | part | up to 256 KiB of a longer answer; an empty one ends it |
| 6 | stop | the request is given up |
| 26 | value | collection, version, whether to fetch |
| 40–44 | parties, may read, authenticate, objects, together | the calls of `Core` |
| 64 | epoch | collection, epoch |
| 65 | changed | the objects, or nothing: everything |
| 66 | stands | a key's digest, and until when it stands or why not; neither: no more is told of it |
| 67 | mine | this device's signer, until when it stands, its chain |

A collection is named by `PolicyId::prefix`. The parts of long answers take turns with each other
and let every other record pass.

- **Hearing.** From the first request that names a collection on, the session is told of its
  changes and its epoch; 256 collections at most (`FixRequest` 199).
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
  goes alone, one such at a time in the service. A session that takes up room and takes no octet
  for 10 s is closed.
- At most 32 requests of a session run, and those that run and the answers it hasn't read are fewer
  than 64 together, or it is closed.

## 8. Ending

- **T4** When the agent ends (its events end), the service ends in order: `Ended::AgentGone`.
- **T5** `close`: nothing new is taken, the joins are closed, what runs is let finish, then the
  notices, the objects, the store. After 20 s it ends anyway: whatever was answered is on the disk.

## 9. Reasons

**192–223** of each class, shared with the service's client ([next-step.md](next-step.md)).

| Reason | When, and what to do |
|---|---|
| `RetryLater` 192 | the service is ending or doesn't answer, its agent doesn't, or the forwarder takes no name; ask again |
| `RetryLater` 196 | whether a write was saved isn't known any more; read what stands, then decide |
| `RetryLater` 194 | too much is on its way to this program, or too many programs; read, then ask again |
| `RetryLater` 199 | whether a key stands isn't known in this program; it is judged when it asks again |
| `Upgrade` 192 | the program and the service are of different versions; restart both |
| `FixLocal` 192 | another program of this person has the store; use it, or close it |
| `RetryLater` 197 | nobody gives a trust context as it is now; it is asked again |
| `RetryLater` 198 | the split was settled otherwise; look who is in |
| `AskOwner` 194 | only the owner lets somebody go |
| `FixRequest` 192 | a path with a part named `KEY` |
| `FixRequest` 193 | a private collection invites nobody |
| `FixRequest` 195 | a split is settled among whom its lists name |
| `FixRequest` 196 | no version of something kept in that collection |
| `FixRequest` 197 | a request longer than a record |
| `FixRequest` 198 | the pass is another program's |
| `FixRequest` 199 | a session hears of 256 collections |
| `FixRequest` 200 | a name that is no collection's |
| `FixRequest` 201 | a write asked for again with another value |
| `FixRequest` 202 | a root used for a collection for others |
| `FixRequest` 203 | more than 16 devices removed at once |
| `FixLocal` 193 | this device follows 256 collections, or their names are too long together, or too many people are in them; leave one, or use another device |
| `FixLocal` 194 | the store can't be opened, read or synced: where, and what to look at |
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
| `sw8` | M1, M2: killed at every write; one too many |
| `sw9` | H10: twice, killed after it, let in again, let in on another device, something lost |
| `sr1`, `sr2` | §7c V: signed; given up, and killed before that was heard |
| `sr5` | V: the most keys; `Wrote` |
| `sr6`, `sr7`, `sr10` | B: turns with somebody else, a removal, once each; killed at every write, no time; a thief who writes on |
| `va1`–`va6` | H11: offline, too long, a full disk and who filled it, a restart, sealed, turns |
| `rc1`–`rc3` | §7b: the answers are the core's own, values of that collection only; who is taken in; what nobody gets before greeting |
| `cl3b` | K2: a revocation in a new trust context |
| `cl1`–`cl3`, `cl8`, `cl16`, `cl17` | K1, K3, K2, the room, K6 |
| `what_is_told_and_not_read_has_an_end` | K5 |

In `ndn-data-client/src/tests.rs`: every record, cut and changed; `cl17` for each call against a
silent service; a request given up.
