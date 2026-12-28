# The data service (`ndn-data-service`)

Status: normative; being built at refounding stage 7. What this text has is built: opening, the
trust contexts of co-writers, one feed of changes, the alerts, following and ending. Writing,
reading and the duties of an owner's device come with it. Crate `crates/app/ndn-data-service`,
over `ndn-object`, `ndn-policy`, `ndn-access`, `ndn-notice` and `ndn-channel`; never on
`ndn-heap`, `ndn-invite`, `ndn-namespace` or `ndn-agent`.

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
  of this device's clock counts from now.
- **O5** This device's certificates are inserted as vouched for by their holder. **Before O6:**
  else `Policy::open` holds back what this device signed until a network brings them. A chain
  that doesn't begin with this device's key: `FixLocal` 195.
- **O6** The ledger, the objects, the policies, the lists, the notices, the data core. Then it
  answers for `/<person>/32=obj`, `/<person>/32=pol`, `Access::serve_prefixes()` (looked at again
  after each change), `/<device>/32=ntc` and `/<device>/32=held`, where it tells hold proofs from
  held copies (object.md §5.1). **All on the connection it also asks from:** a name answered for on
  another face would be asked of that one, and never of the network.
- **O8** Every collection held is followed. One that can't be is listed with the reason.

A refusal after O6 began ends in order what runs.

## 3. Trust contexts of people met in a collection

- **H3** Whoever only writes in a followed collection is adopted into the service's keyring alone,
  by name from their first version on (`ndn_cert::adopt_by_name`), and kept under `context/`.
- Asked are, in this order: who gave the notice, the other devices of the collection
  (their held copies), then the network by name. If nobody has it: again after 1 s, then twice as
  long each time, at most 60 s, and at once when others may have it.
- A version older than the one held never takes its place, whoever gives it. If the agent keeps
  the person later, its versions count from then on, and newer ones come from there.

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

## 6. Following

- **H1** `follow` has the agent carry the group and everybody in the collection (its owner, its
  writers and readers, whoever signed what is held), then joins. **If the agent refuses, nothing is
  joined** and the refusal is given. The set the agent carries is replaced whole; it changes when
  who is in the collections does.
- At most 32 collections of other people: a link's greeting can't name more. The 33rd is refused
  `FixLocal` 193 before the agent is asked.

## 7. Ending

- **T4** When the agent ends (its events end), the service ends in order: `Ended::AgentGone`.
- **T5** `close`: nothing new is taken, what runs is let finish, then the notices, the objects, the
  store. After 20 s it ends anyway: whatever was answered is on the disk.

## 8. Reasons

**192–223** of each class, shared with the service's client ([next-step.md](next-step.md)).

| Reason | When, and what to do |
|---|---|
| `RetryLater` 192 | the service is ending, or the forwarder takes no name; ask again |
| `FixLocal` 192 | another program of this person has the store; use it, or close it |
| `FixLocal` 193 | this device follows 32 collections of other people; leave one |
| `FixLocal` 194 | the store can't be opened, read or synced: where, and what to look at |
| `FixLocal` 195 | the agent gives no trust context of its person, or no certificate of this device's key; restart it, else pair the device again |

## 9. Tests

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
| `a_collection_the_agent_does_not_carry_is_not_joined` | H1 |
