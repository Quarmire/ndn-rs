# Answers to the asker

Status: normative for ndn-rs forwarders and local producers. Code: `ndn-transport`
(`answer_token.rs`, `face_options.rs`, `link_service/mod.rs`), `ndn-face-local`
(`TaggedBytes::pit_token`, `InProcHandle::answer`), `ndn-engine` (`engine.rs`
`issue_answer_token`, `stages/decode.rs` `PrivateAnswerTag`, `stages/pit.rs`, `stages/cs.rs`).

A local producer (forwarder management, an app) can answer an Interest with Data that only
that Interest's sender may see: `ca/pair-make` answers a pairing code, `ca/invite-create` an
invite token. Plain NDN matching would hand that Data to every pending Interest its name
satisfies, including a persistent CanBePrefix subscription
([subscription-request-sub-tlv.md](subscription-request-sub-tlv.md)) at a shorter prefix and
another face's Interest aggregated onto the same PIT entry. `CachePolicy=NoCache` keeps such
Data out of the Content Store; it does not keep it out of the PIT fan-out.

The forwarder therefore gives every Interest it sends to a face that answers its own
Interests a per-Interest **answer token**. A producer that echoes the token **and** the
`PrivateAnswer` marker gets its Data delivered to that one Interest and to nothing else.
Packet semantics do not change; all of this applies only on local faces.

## 1. The answer token

The token is carried as the NDNLPv2 `PitToken` (0x62). Its value is 13 octets:

| Octets | Field |
|---|---|
| 0 | kind: `0x01` answer |
| 1–8 | the PIT key (name hash and discriminator, big-endian) of the entry the Interest is pending in |
| 9–12 | the nonce (big-endian) of that Interest's in-record |

- Kind `0x02` is reserved for the owner tag (a later phase); it shares the `PitToken` field
  and never parses as an answer token. Any other length or kind is not an answer token.
- The token names **one Interest**, not one PIT entry: two faces pending on one name hold
  different nonces and so different tokens.
- The token is predictable: the PIT key is a fixed-key hash anyone can compute. What makes
  it unforgeable for a face is the asker's nonce, which goes only to the producer, together
  with the out-record check of §5.

## 2. The `PrivateAnswer` marker (LP 0x0371)

`PrivateAnswer` (0x0371, empty, odd so critical) on a Data says that Data answers only the
Interest its `PitToken` names. A Data is a **private answer** only when all three hold:

1. it carries a `PitToken` that parses as a kind-`0x01` answer token;
2. it carries the `PrivateAnswer` marker;
3. it arrived on a face the forwarder issues answer tokens to (§3).

A token without the marker is matched as ever. The marker without the other two fails
closed: a Data marked `PrivateAnswer` whose `PitToken` is missing or not a kind-`0x01`
token, or that arrives on a face not receiving tokens **at that moment** (for instance
`ANSWER_TOKENS` was turned off after the Interest went out), is dropped as
`AnswerTokenNotIssued` and logged with what to do; it is never matched as ordinary Data,
fanned out, or cached.

The marker is required because echoing a token is not by itself a statement of privacy.
A forwarder chained behind another on a local face echoes the downstream's tokens on every
Data it returns, public pushes and notifications included, as NDNLPv2 asks of an upstream.
If the token alone narrowed matching, such a chain would starve every other pending entry.
With the marker, only a producer that means "this answer is for its asker" narrows anything.
Being critical, a decoder that predates the marker drops the packet rather than fan the
answer out.

A forwarder passes the marker on. When it delivers a private answer to an in-record whose
`PitToken` is a kind-`0x01` answer token (a downstream forwarder issued it, its face toward
this one having `ANSWER_TOKENS` on), it echoes that token **with** the marker, so the
downstream narrows the answer to its own asker too; privacy holds along the whole chain.
An in-record with any other token, or none, gets the Data without the marker, as before.

The producer's frame is `PitToken` (the token) + `CachePolicy` `NoCache` + `PrivateAnswer`
+ `Fragment` (a bare Data), built by `AnswerToken::frame_answer`.

## 3. Which faces receive tokens

The choice is per face, never by `FaceKind` alone or scope:

- **In-process faces** (`InProcFace`) of an in-process kind (one whose scope policy is
  always local: App, Internal, Management, Compute) always receive tokens. The token travels
  **beside** the bytes (`Transport::send_interest_with_token`, `TaggedBytes::pit_token`),
  never LP-framed: ndn-mgmt and ndn-app's demux refuse LP-framed Interests on these faces.
  An `InProcFace` stamped with a network kind stands in for a network peer and receives none.
- **Local stream faces** (Unix, shared memory, App) receive tokens only with the per-face
  option `ANSWER_TOKENS` (`FaceOption::AnswerTokens`, `faces/create` or `faces/update`
  flag bit `BIT_ANSWER_TOKENS` = `1 << 16`, an ndn-rs bit outside NFD's). With it on, every
  Interest sent there is LP-framed with the token as `PitToken`; without it the face gets
  the same bytes as before. Only the passthrough link service accepts the option, and it
  grants nothing else: no `NextHopFaceId`, no `IncomingFaceId`, and no program face is
  needed (unlike LocalFields). Only the face itself (the command arrives on it, FaceId
  omitted or its own) or the operator's management face may turn it on or off; any other
  face is refused `403` with `field=flags:answer-tokens reason=not-the-requesting-face`
  (in `faces/create`'s re-attach, a `partial_failures` entry), since the option decides
  whether the face's private answers are delivered at all. The option is for producer
  faces and for faces toward an upstream ndn-rs forwarder, which passes the marker on with
  the token (§2); an upstream that echoes tokens without the marker narrows nothing.
- Every other face receives no token.

Every path that sends an Interest issues the token through one helper
(`issue_answer_token`): the strategy's `Send`, the Nack-failover resend and `ForwardAfter`.
An Interest to a token-receiving face that has no PIT entry or nonce goes without a token,
with a warning; its producer cannot answer it privately.

A Nack failover to a token-receiving face resends once per in-record still waiting on the
entry, each with that in-record's nonce and token and from that downstream's face, since
downstreams that aggregated behind a face issued no tokens were all waiting on one
Interest and a private answer satisfies only one. A failover to any other face resends the
entry's Interest once, from the face of the in-record it was sent for.

A Nack from a token-receiving face answers one ask, not the entry. The face's out-record
keeps the last ask sent to it for each downstream face (that downstream's nonce; a new ask
from the same downstream replaces it, so the record is bounded by the downstream faces), and
the Nack is accepted only when its Interest carries the nonce of an ask whose in-record
still waits. The Nack to the last pending ask to that face is the face's answer to the entry
and is handled as any upstream's (the strategy's failover, then the entry's Nack once every
upstream has Nacked). While another ask to the face is still pending, the out-record is not
marked Nacked and the Nack answers this ask alone: if another upstream that has not Nacked
still serves it (a token-receiving face asked for it, or any other upstream, whose Interest
serves every in-record) it keeps waiting; otherwise only its in-record is released and told
the Nack. A Nack from any other face keeps NFD's per-entry handling, and only a send to a
token-receiving face keeps asks.

## 4. No aggregation toward an answering face

If a PIT entry already holds an out-record to a token-receiving face, an Interest from a
**new** downstream face on a **local** face (`FaceScope::Local`) does not join the pending
Interest there. It is sent to those faces itself, with its own token (`AskAnswerers`).
Otherwise a face that joined within the aggregation window, or re-asked with the same name,
would receive the first asker's answer. Within the entry's retransmission-suppression window
that is all it sends: every other upstream's pending Interest serves it, as aggregation does
(the strategy's other choices get no copy). Past the window it is also the entry's
retransmission, forwarded by the strategy as any retransmission is, so an upstream already
asked is asked again. Retransmissions from the same face are handled as for any entry.
Cost: a local producer sees every duplicate Interest from distinct local faces.
The same holds when two local faces ask at once and the second passes the PIT check before
the first's strategy pass has sent anything: the second is tagged a new local downstream,
and when a nexthop answers its own Interests it is forwarded as an own ask. Either pass,
in either order, sends to such a face unless that face already has this very Interest's
nonce; a pending Interest there never stands in for another local asker's.
A downstream on a network face aggregates as in NFD: a private answer means nothing
across a network face, and a remote sender varying its face (a new on-demand UDP face per
source port) must not multiply an in-process producer's work. A producer that answers a
network name privately therefore reaches only the asker whose token it echoes; network
names are answered with `respond`.

## 5. Matching a private answer

A private answer (§2) skips every other PIT lookup (exact name, name without digest, full
name, the CanBePrefix prefix walk). The forwarder looks up only the entry the token's PIT
key names and delivers to the in-record whose nonce is the token's nonce, and to nothing
else. Otherwise it drops the Data with one of three reasons:

| Drop reason | When | What the producer or asker does |
|---|---|---|
| `AnswerTokenStale` | no such entry, or no in-record with that nonce (expired or answered) | the asker asks again; its new Interest gets its own token |
| `AnswerTokenNotIssued` | the entry has no out-record to the face the Data came from; or (at decode, §2) the marker came without a kind-`0x01` token or from a face not receiving tokens now | a producer must echo only the `PitToken` of an Interest it received; a producer on a stream face keeps `ANSWER_TOKENS` on while it answers |
| `AnswerTokenNameMismatch` | the entry's key is neither the Data's name (with or without its implicit digest, or the full name) nor, for a CanBePrefix in-record, a proper prefix of it | a producer must answer an Interest with Data that matches it |

A retransmission from the same face with a new nonce adds an in-record beside the old one
(the face is no new downstream), so the old in-record stays until it expires or is
answered: an answer to the old token still reaches that face, and is not `AnswerTokenStale`.

Name checks compare key hashes under both discriminators, since a subscription entry's
stored name keeps its digest component. A stale answer is not unsolicited Data: no
admission policy (`AdmitLocal`, `AdmitAll`) can cache it.

Credit and reaping are as for any match: a classical in-record is consumed, a persistent
one pays one credit, and the entry goes once no in-record is left. A persistent CanBePrefix
entry of another face never receives a private answer.

## 6. Content Store

A private answer is never inserted into the Content Store, with or without `NoCache` and
whatever the admission policy. Producers still send `NoCache` (`frame_answer` does), but
correctness does not depend on it.

## 7. Producers

- **ndn-face-local:** `InProcHandle::answer(data, token)` builds the LP frame of §2, so the
  caller cannot drop the token or the marker. `TaggedBytes::pit_token` holds the token of a
  received Interest.
- **ndn-mgmt:** every answer goes through a `Reply { handle, token }` and
  `InProcHandle::answer`. A `Reply` without a token is not sent; the handler logs "no answer
  token for <name>: the engine issues one on every Interest to management; not answering".
  Notification streams answer each subscriber's Interest the same way, so a face whose rights
  lack `reads` (mgmt-trust.md) hears no event another subscriber asked for. The later segments of a
  multi-segment dataset are held for the face the dataset Interest came from and served to
  it alone; another face asking for one gets a 403 Nack Data (the version is the daemon's
  clock in milliseconds, so it is guessable, and a segment Interest names no verb to
  authorize).
- **ndn-app:** a `Responder` has two ways to reply. `Responder::answer` sends a private
  answer with the Interest's token and the marker, and fails with an error when the
  Interest carried no token (the face does not receive tokens: enable `ANSWER_TOKENS` on
  it). `Responder::respond` sends ordinary Data that every matching pending Interest may
  receive; use it for public Data.

A Data without a token and marker (pushes, public Data) is matched exactly as
before.
