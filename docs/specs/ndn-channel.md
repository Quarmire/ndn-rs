# Live data (`ndn-channel`)

Status: normative; built at refounding stage 6 (SHAPES-DATA-CORE §7). Crate
`crates/app/ndn-channel`, over `ndn-object`, `ndn-policy`, `ndn-access`, `ndn-notice`,
`ndn-signer`, `ndn-security` and `ndn-app`; never on `ndn-heap`.

A device **emits** messages into a collection; the members who listen at that moment are given
them. Nothing of it is kept. A program reads one **stream**: what is kept under a path, then every
change of it and every message. A message is sealed once and carried as a frame, which the
forwarders between copy to each listener.

This document says who takes part, what the setup's records and names are, when the key changes,
what a checkpoint proves, and what the stream gives. What it shares octet for octet with
[channel.md](channel.md) stays there, cited by section. Where the two differ, this one holds for
`ndn-channel`.

The key words MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. Names

`O` is the collection's owner, `pid` its policy's object identifier, `D` a device, `<inst>` one
generic component of 8 random octets.

| What | Name | Signed by |
|---|---|---|
| the collection, inside the records | `/<O>/32=pol/<pid…>`: a policy's prefix, no version | – |
| a sender | `/<D>/32=chan/<inst>` | – |
| an ask, and the session that answers it | `/<D>/32=chan/<inst>/<ParametersSha256Digest>` | the ask by the listener's device key, the session by `D`'s |
| the announce | `/<O>/32=sync/<gid>/32=chan/<ParametersSha256Digest>`, `<gid>` as in [notice.md](notice.md) | nobody |

- **N1** A channel is what one sender emits in one collection in one mode. It has one key at a time
  and one sequence. Its **id** is the first 8 octets, big-endian, of SHA-256 over
  `"ndn-channel/channel/1"` ‖ the sender's Name TLV ‖ the collection's Name TLV ‖ the mode as one
  octet ‖ the 32 octets of `S_CKPT_KEY`. A session whose id is another MUST be refused as malformed:
  every frame shows the id, so without this a member could give his own channel another's id, and a
  listener who holds that one would refuse the true one. It protects the listener's table and not the
  forwarder's (Z14). The checkpoint key is random, so a channel opened anew has a new id.
- **N2** `<inst>` is drawn once for each program that opens its channels. Two programs of one device
  are two senders. It says nothing about the program.
- **N3** A program registers `/<D>/32=chan/<inst>` when it opens its first channel and `/<O>/32=sync`
  when it first listens or sends in a collection of `O`: exactly the prefix `ndn-notice` registers. A
  longer one would hide the links' routes from the announce. Every program that registered it hears
  notices and announces, and drops what is not its own by the name's shape. The host marks the group
  on its forwarder as notice.md §3 says.
- **N4** An owner under `/localhost` or `/localhop` is refused (`FixRequest` 128). A sender's name
  from the network is checked before it is asked: not under those, no keyword before `chan`, a device
  name of at most 100 octets.

## 2. Wire

**As [channel.md](channel.md) has it:** the frame (§11.1–§11.6), the key schedule and nonce
(§11.2), both AEADs, `CONTROL` bodies 1–4 (§13.4), fragments (§19.2), the checkpoint record and its
92 signed octets (§15.2), the `UP` record and the side table (§14), the wrap of the key (32 octets of
plaintext; the associated data is the Name TLV of the answering Data).

MUST NOT be written, and are malformed when read: the message flags `STAND` and `STANDING`, `CONTROL`
5 and 6, frame kinds 5 and 6. A message flagged `REPLAYED` in a channel that is not `Window` is
nobody's: it is treated as a frame that cannot be read (§5, F7).

**The setup's records** keep the numbers of channel.md §7. Fields are written in this order.

| Record | Fields |
|---|---|
| `CHAN_ASK` 0x0661 | `ASK_SPACE` (a policy's prefix), `ASK_MODE` 1–3, `ASK_RECIPIENT`, `ASK_CARRIERS` (MUST name 2, the stream), `ASK_LIFETIME`, `ASK_SINCE`?, `ASK_NEW`?, `ASKER_CERT`\* |
| `CHAN_SESSION` 0x0673 | `S_ID` (N1), `S_SENDER`, `S_SPACE`, `S_MODE`, `S_KEY_EPOCH`, `S_KEY_ID`, `S_WRAP`, `S_AEAD`, **`S_CKPT_KEY` 0x06B7** (exactly 32 octets: an Ed25519 public key), `S_CARRIER`+, `S_TABLE`, `S_CKPT_MS`, `S_WINDOW`?, `S_LIFETIME`, `S_FRAME_MAX`, `S_SEQ`, `S_CERT`\* |
| `CHAN_REFUSAL` 0x0699 | `R_CODE` (2 `Busy`, 3 `NoStream`, 5 `TooMany`), `R_TEXT`, `R_RETRY` |
| `CHAN_ANNOUNCE` 0x06A1 | `S_SENDER` and one to three `ASK_MODE`; or nothing at all: "who sends here?" |

- `S_CKPT_MS` is 1 to 2,000. `ASK_LIFETIME` and `S_LIFETIME` are 60 to 3,600 seconds.
- An ask is at most 8 KiB, a session 8,000 octets, an announce 1 KiB. A record carries at most 4
  certificates of 6,144 octets together; a session that would be too long carries none.
- An unknown odd field is `Upgrade` 128; an unknown even one is skipped.

## 3. Who takes part

`Core` is what the crate asks of the data core; `LocalCore` answers it from `ndn-policy`,
`ndn-access` and `ndn-notice`.

- **T1 A sender** is a device whose key stands and whose person is a writer of the collection now
  ([policy.md](policy.md)).
- **T2 A listener** is a device whose key stands and whose person is a writer, or a reader **every**
  current list names, less whoever was removed. One whose id says that it is for few (object.md)
  and that has no list yet is undecided (T4). Another collection without a list has its writers
  as listeners: anyone may read what is kept there, and nobody else is given the live key.
- **T3** Each `admin` and `member` device of such a person takes part; a guest's or a node's does not.
- **T4 Undecided.** While the collection is on hold, has no policy version in force here, or its list
  does not open here, nobody's right is known, and nothing live moves:
  - an ask gets the Nack a stranger gets; `emit` is `RetryLater` 128;
  - what is queued stays queued and no message is sealed;
  - messages that arrive are dropped, and told as `Lagged` in `Reliable` and `Window`;
  - channels and sessions stay, and are judged when it is decided;
  - an open stream is told nothing of what is kept; when it ends it looks at every path once.
  This is judged again every 2 s while it lasts. Nothing else is looked at by the clock.
- **T5 Several heads.** Writers are the union, readers the intersection. Two devices of the owner
  that change the readers at once therefore pause whom one of them left out, and never let in
  somebody removed.
- **T6 A key** does not stand when it is revoked or its issuer is, when it is marked here, when its
  certificate has ended, or when its person's root device retired it. A certificate missing on the way
  refuses it once its person revoked anything.

### 3.1 Where it is judged

- **T7** Each channel and session remembers the **epoch** of its collection at which it was judged.
  One task judges them. Where the two differ, a sender MUST seal no message until the task has judged;
  a listener takes the frame and wakes the task.
- **T8 An ask makes nothing.** It is answered only for a channel its program has opened by an `emit`
  or an equivalent. For any other collection or mode the answer is `NoRoute`, before anything is
  looked up. An announce names open channels only, so no honest ask needs more.
- **T9 An ask is judged in this order:** shape and size; T8; the lookup budget of the face; whether
  the person its key names is a listener; `SignatureTime` within 120 s; the key's own budget; the
  face's verification budget; the signature, with the certificates it carries; the replay guard; the
  sender's and the asker's right again; the caps. Strangers, forgeries and T4 get a `NoRoute` Nack,
  and nothing is signed.
- **T10** Certificates an ask or a session carries are kept only once they are genuine, judged from
  the top of the chain down. What is not genuine is kept nowhere.
- **T11** The asker is entered as a holder of the key, and the key read, in one step, and only if the
  epoch his right was read at, the one the channel was judged at and the current one are equal.
  Otherwise he is judged again, at most 8 times.
- **T12 A session is taken** when it answers this ask, is signed by a key of the device `S_SENDER`
  names, that person is a writer, and its key opens. A renewal MUST carry the same `S_CKPT_KEY`.
- **T13** A listener that let the channel go while its ask was on the way installs nothing.

### 3.2 When the key changes

- **R1** A channel takes a new random key when somebody who was given the current one may no longer
  listen, and for no other reason but R3.
- **R2 At once:** no message is sealed under the old key once this device has stored the removal,
  queued ones included.
- **R3** The sender keeps everybody it gave the current key, also after the lease ended, at most
  1,024; the next one changes the key first.
- **R4** A stream frame under a key not held yet waits for the answer: 2 MiB of a face and 4 MiB in
  all, each frame counted with 256 octets more than its length, for 2 s. A listener whose answer comes
  within that misses nothing in `Reliable`. A datagram is lost.
- **R5** The old key closes at the first frame that opens under the new one, and 5 s after the answer
  at the latest. A new-key frame of the stream closes it for both; a new-key datagram for datagrams.
- **R6** A session lives for the time asked, at most an hour, and never past the end of the
  certificate that signed the ask or, at the listener, the session. It is renewed at three quarters,
  under the same key.
- **R7** A channel ends when its device may no longer send, when it is closed, when its sequence is
  spent, or after an hour without a listener. It sends `END` and a last checkpoint.

### 3.3 The announce

- **A1** It is a hint: unsigned, it decides nothing.
- **A2** A sender announces when it opens a channel, when a judgement changed who listens or ended a
  pause, and every 30 s.
- **A3** A program that begins to listen sends the empty announce at once and again 2 s later. A sender
  that hears one announces after a random wait of up to 100 ms, at most once a second in a collection.
- **A4** An announce can make a listener ask one instance for a mode it holds no session of. An
  instance that answered before may be asked every 10 s; all others share, for each collection, 8 at
  once and one a second; at most 32 asks are on the way. `NoRoute` is not asked again before the next
  announce; `Congestion` and `Busy` after a second or the time they say, five times.
- **A5 A sender that was lost** (its session ended with `RetryLater` 131 or 132, which it did not say
  itself) is asked again at once, then 1, 2, 4 and 8 s after the ask before, as long as the sender
  signs no answer: an unsigned `NoRoute` ends nothing. Whatever it signs ends this. After the
  five its announces are waited for. Only a session that was heard for 30 s begins the count anew, so
  a sender is asked no more by a listener whose sessions end as soon as they are given.

## 4. Bounds

| What | Bound |
|---|---|
| lookups for asks | 1,024/s a face, 8,192/s in all |
| signatures checked for asks | 64/s (burst 256) a face, 1,024/s in all; one for each certificate walked too |
| asks of one key | 4/s, burst 8 |
| answers being signed at once | 64; then `Congestion` |
| channels of a process | 64 |
| listeners of a channel | 256, 32 of one person |
| sessions held of one device, in one collection and mode | 8 |
| sessions held of one **person**, in one collection and mode | 16 |
| frames, octets a listener takes with no checkpoint | 4,096 and 4 MiB, then it holds; twice that, and the session ends |
| runs of replayed sequences not judged yet | 8,192, then the session ends |
| checkpoints verified | 4,000/s in all, divided equally between the persons heard, and a person's part between that person's channels |
| octets of frames held | 4 MiB a channel, an equal part of 16 MiB in all |
| a message | 64 MiB, its path 255 octets |
| a queue of a stream | 1 MiB; `Latest` also 4,096 paths |

Past the bound on sessions of a device, or of a person, the one heard from longest ago gives way: a
sender with a listener is heard at least every 5 s, so one that died goes first.

## 5. Checkpoints

Every listener has the channel's key, so a frame that opens comes from *somebody who holds it*. A
checkpoint is the sender's signed list of what it sent (channel.md §15.2).

- **C1** A channel makes a random Ed25519 key pair when it opens. The public half is `S_CKPT_KEY`; the
  session's signature vouches for it. The private half is in memory only and is zeroed at the end.
- **C2** At most one checkpoint is made each 20 ms while frames are sent, and one for each 512 KiB or
  1,024 frames. After 5 s without one, an empty one says the sender is there. The device's key signs
  asks and sessions, never a checkpoint.
- **F1** A frame below the highest sequence a verified checkpoint reached is refused unopened.
- **F2 Every message that was given is proven or taken back.** `Retracted` is told when a checkpoint
  covers its sequence and does not list it, when a checkpoint begins above it, and when the session
  ends with it unproven. The sequences told are those that were given and are not proven: a
  message proven before is never among them because a false frame named sequences on both sides of it.
  A checkpoint counts however far datagrams overtook it, and is verified once: one that reaches no
  further than those verified before is dropped unverified. A true message is taken back only where the
  checkpoint that lists it did not come, or came over the limit of §4.
- **F3 A frame that can change how others are read** (a control frame, a message that carries its
  name, a fragment) and is not proven takes with it everything given since it was read. The names are
  forgotten, a message being gathered is dropped, and the sender is asked again. What was taken back
  is not given again under its sequence.
- **F4 What a false frame hid is told as missing** (`Lagged`):
  - in `Reliable` and `Window`, as many as were taken back, unless the checkpoint shows that the
    sender sent nothing there; a frame the checkpoint lists, that did not come, and in whose place a
    copy of an older checkpoint stood; and what lies before the first frame read, when a `HELLO` that said the
    stream begins later was false;
  - in `Latest`, one for each path where a message was dropped as older than the false one, or
    replaced by it.
- **F5 How long a false message stands:** about 22 ms when checkpoints come through, 42 ms when the one
  that covers it is held back, and 3 s when all are, the sender is idle or the sequence is far ahead.
  After 100 ms without a proof nothing further of the sender is shown; after 3 s the session ends.
- **F6 The clock of F5 stands still while a frame waits for room in a stream's queue,** for every
  sender of the process, and goes on from there: no frame of any channel is read meanwhile, also when
  the one that waits had waited for a key, so no proof can come. It does not start again. The 2 s in
  which the first frame of a new session's stream must come (`RetryLater` 131) are read off the same
  clock.
- **F7** A frame that opens and cannot be read, and a checkpoint that is not signed with `S_CKPT_KEY`,
  end the session. The face either came over is barred, as is the face of a frame a checkpoint
  contradicts. A frame that is only unproven says nothing against its link.

`Retracted` means "not proven", not "false": the last messages before a sender crashed are taken back
too.

## 6. Sending

`Live::emit(path, bytes, mode)`; the modes are those of channel.md §13.5.

- **E1** It returns when the message is queued. `Latest` never waits: a newer message of a path
  replaces one not sent yet. `Reliable` and `Window` wait for room. That nobody listens is no error.
- **E2** A message over 64 MiB is `FixRequest` 130, a path over 255 octets `FixRequest` 128; each
  names the limit and the size.
- **E3** Live data needs an ordered stream on the way. A connection without one is `FixLocal` 128 when
  the channels are opened. A listener behind a hop without one is told `FixRequest` 129.
- **E4** A program's own streams are given its messages first, with the channel and sequence others
  see. A `Reliable` emission waits for them too, so a program MUST read a stream in another task than
  the one that emits.

## 7. Reading

`Live::get(what)` gives one stream of what is kept under `what` and of what is emitted there.

- **G1** Both halves are registered before `get` returns.
- **G2** What stands and is whole here comes first, in the order of paths. Messages that come meanwhile
  wait behind it. A hold in the middle changes neither the order nor what comes first.
- **G3** Then changes and messages in turn. No order is promised between the two.
- **G4** A path that changed is read when the stream comes to it: what is given is the newest there is,
  and never older than what was given before. It is told again only if its heads differ from those
  told. A path at which nothing stands any more is told with no value.
- **G5** `Reliable` and `Window` give every message of a channel in order; `Latest` the newest of a
  path, never an older one after it. A message is given once.
- **G6** A path both put and emitted gives two items. An emission never becomes a kept value.
- **G7 A slow reader** loses nothing of what is kept. A full queue stops the stream of a `Reliable` or
  `Window` channel, and with it every channel whose frames come over the same link: the sender waits
  for each reader, wherever the two are. One that takes nothing for 2 s while others wait (2.25 s over
  a link), or makes them go slower than 256 frames and 1 MiB a second for 30 s in all (40 s), is not
  waited for any more for a minute or longer, and is told `Lagged` (channel.md §14.4); the others miss
  nothing. `Latest` drops the oldest path and says so.
- **G8** Somebody who may no longer read is told `KeptEnded`, and the stream ends.
- **G8a The connection ends** when either of its readers gives nothing more: the forwarder stopped, was
  killed, or closed the face. Then, once: every stream gives what is kept and can be read now, and
  the messages that are queued, says `KeptEnded` with `RetryLater` 134, and ends; `emit`, `get` and
  `value` are refused with it, waiting ones too; channels and sessions go, and their keys. Nothing is
  sent, so listeners hear no end: the session runs out, and what was not proven yet is taken back. A
  program opens a new connection and new channels, and is a new sender.
- **G9** `get` is `RetryLater` 128 while it is not known whether this person may read, and `AskOwner`
  129 when he may not. During a hold it opens and gives nothing until the hold ends.
- **G10** `Live::value(version)` gives the value of any version a stream named among the `heads` of a
  path, fetching it if it is not here. Who may not read is refused as by `get`.

### 7.1 What stands at a path

- **K1** A plain object lies at its identifier below `pid`. A sealed one lies where the `O_PATH` of its
  winning head says ([access.md](access.md)), or nowhere.
- **K2** What stands is the object's head of highest rank; `heads` are all of them. An empty value is a
  removal and is given as empty octets.
- **K3** Several objects at one path are ranked together, a removed one only if all are. The layer
  never joins them: whoever writes there next continues one and removes the others.
- **K4** A version that is admitted while its object is read stands: an object is said to be gone only
  when nothing of it stands.
- **K5** A value that is not here is fetched and given when it is whole, and holds up nothing else. Of
  one collection at most 8 are fetched at once, at most 4 of them one person's, whose turns go round.
  One that nobody gave is asked for again after 2 s, then twice as long each time up to 60 s, and when
  something of the collection moves, for as long as somebody reads its path.
- **K6** What is not known yet, though nothing moves, is looked at again after 2 s.
- **K6a** Where an object lies can be unreadable here too: its list doesn't open yet. That something
  is there is told once with the empty path, where nothing can lie: `version` is one such object's,
  and there is no value. Each stream hears it, for it may be at its paths, and only while it is known
  that this person may read. It is tried again when something moves, and after 2 s, then twice as
  long each time up to 60 s; when none is left the empty path is given as one where nothing stands. An
  object that is removed isn't told.
- **K7** What stands may be somebody's value said again ([policy.md](policy.md) §7b). It is given as
  theirs, `said_again_by` naming the device that signed it, if the values are the same: plain ones
  by their octets, or their size and SHA-256 when in pieces; sealed ones opened, if both are here
  whole and have at most 4 MiB. Who can't open one of them sees who signed. When that answer
  changes the path is given once more, with the same `version`.

## 8. Reasons

`ndn-channel` has **128–159** in each class of [next-step.md](next-step.md).

| Reason | When |
|---|---|
| `RetryLater` 128 | it is not decided who may take part: on hold, no policy version in force here, the list does not open here, or newer rules with a readers' list fell with a removed or lost device |
| `RetryLater` 129 | the sender is busy, or 256 MiB of large messages wait |
| `RetryLater` 130 | the sender did not answer, or this device does not know it yet |
| `RetryLater` 131 | nothing of the sender's stream came over the path within 2 s of the session |
| `RetryLater` 132 | the sender's proofs stopped, or one was not its own |
| `RetryLater` 133 | the sender closed, or its answer made no sense |
| `RetryLater` 134 | the connection to the forwarder ended |
| `FixRequest` 128 | a path too long, or an owner whose name means only this host |
| `FixRequest` 130 | a message, or something else than a path, too large |
| `FixRequest` 129 | no ordered stream on the way to this sender |
| `AskOwner` 128 | this device may not write here |
| `AskOwner` 129 | this person may not read here |
| `AskOwner` 130 | the sender may no longer write here |
| `FixLocal` 128 | this device's connection carries no channel frames or no ordered stream, the forwarder takes no prefix, or the channels are closed |
| `Upgrade` 128 | an unknown critical field |

## 9. What is revealed

| To whoever is on the way or in the group | Hidden |
|---|---|
| that a device has a live channel in a collection, from when to when, in which modes | paths, bytes, who says what to whom |
| how much is sent, and when | – |
| that somebody behind a link began to listen, by the empty announce | who, until an ask |
| which device listens to which sender: the ask is signed in the clear | – |
| who sends now, to anyone who sends an empty announce | – |

## 10. Accepted residuals

- **Z1** A listener through whose device another gets the frames can show him a false message for as
  long as F5 says, again after each new ask. It may stand in the place of a true one, which is then
  told as missing.
- **Z2** A holder of the key can end others' sessions with a false checkpoint, or make them hold
  frames. They ask again, and the link is barred.
- **Z3** The announce is unsigned: whoever reaches the group can delay the hearing of a **new** program
  for as long as he sends one a second. An empty one makes every sender announce, once a second each.
- **Z4** A sender that has not heard of a removal goes on sending to the person removed. No clock
  bounds it.
- **Z5** A hold lasts as long as the owner's checkpoint cannot be had, and nothing live moves in it.
- **Z6** A removed reader keeps what he could open before, if he kept the frames.
- **Z7** Where the right was taken from one *program* and not from its device, those who hold its
  session hear it for up to an hour and 5 s.
- **Z8** Whom a list does not open for is told `RetryLater` 128 by `emit`, not that he is no writer:
  such a list says nothing of anybody. A reader left off a list without a removal is told so by `get`
  only when nothing of the collection is owed here any more.
- **Z9** An owner who publishes versions without pause pauses the live data of that collection.
- **Z10** A relay that holds back the `UNBIND` and `BIND` of a name id that is used **again** can leave
  true messages at its old path. An id is used again only when 4,096 names are taken and it was idle
  for 60 s.
- **Z11** A process restored from an image repeats nonces under one key.
- **Z12** Two devices joined by a bare Ethernet segment, with no link, have no live data.
- **Z13** While a frame waits for room, a message that waits for its name still runs out after 50 ms,
  and is told as missing in the modes that promise every one.
- **Z14** A forwarder routes an id by the label beside the frame, which nobody signs. A sender whose
  session a listener holds can label another's id as his own; the other's channel, if it comes over
  another face and has no route there yet, is then refused by the forwarder (channel.md §14.3). The
  listener is told `RetryLater` 131 for as long as this is kept up.
- From channel.md §13.12, unchanged: items 5–8, 13–15, 18, 20, 21, 23, 26–29 and 46–53.

## 11. Tests

`crates/app/ndn-channel/src/*_tests.rs`: the corpus of §2 (`corpus_tests`), who takes part
(`setup_tests`, `local_core_tests`), the key (`channels_tests`), the proofs and what a member who
relays can do (`proof_tests`, `bounds_tests`, `hostile_tests`: a random relay against a model of what
was sent), the stream (`kept_tests`). On whole networks, clean and faulty: `ch1`–`ch26`, `ndf_1`,
`ndf_3`, `ndf_4` in ndn-sim's `ndn-data-conformance`. The feature `test-kit` makes what a holder of a
key could forge; no product turns it on.
