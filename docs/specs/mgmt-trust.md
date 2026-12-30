# Trust management: structured outcomes and refusal codes

Status: normative for ndn-rs management clients.

## Overview

The trust-admin, approval, invite, issued-certificate, link and root-device
operations of a device in a personal namespace answer with structured data,
never with a host's phrasing. Every refusal carries a stable machine
**code**, the status code it is answered with, whether retrying unchanged can
help, the class of the next step, named **parameters** (names, versions,
times, paths) and a neutral default sentence. Prose inside a successful
outcome (why a refresh failed, what changes at the next start, a note on an
approval listing) is a **detail**: a code, parameters and a neutral default
sentence.

A client (CLI, TUI, mobile app) words its own message from the code and
parameters — naming its own commands, buttons or screens — and falls back to
the neutral sentence for a code it does not know. Daemon answers never name a
host's commands (`ndn-fwd …`), command-line flags or configuration keys; a
parameter carries only facts (a path is a fact, a command is not).

The Rust catalogue is `ndn_cert::report::code` (re-exported by
`ndn-namespace` and `ndn-mgmt`); the refusal type is
`ndn_cert::report::TrustRefusal`, the detail type `ndn_cert::report::Detail`.

## Wire form

A management verb that refuses answers a ControlResponse whose status code is
the refusal's `status_code` and whose status text is the refusal as JSON:

```json
{
  "code": "context-not-held",
  "status_code": 404,
  "retry": false,
  "next": "adopt",
  "params": { "namespace": "/alice" },
  "reason": "no trust context is held for /alice; adopt the namespace first"
}
```

| Field | Type | Meaning |
|---|---|---|
| `code` | string, kebab-case | stable machine id (the tables below) |
| `status_code` | integer | `400` bad link or parameters, `403` refused by a trust check, the CA or the management gate, `404` nothing of that kind here, `409` conflicting state or another such command running, `500` local failure, `504` the network did not deliver |
| `retry` | bool | the same request, unchanged, can succeed later |
| `next` | string | the [next-step class](#next-step-classes) |
| `params` | object string→string | named facts; absent = empty |
| `reason` | string | neutral default sentence |

A client recognises a refusal by a status code ≥ 400 whose status text parses
as this object (`ndn_ipc::trust_refusal(&ControlResponse)`); any other
non-2xx text is an untyped error. A success stays JSON of the outcome (or a
TLV dataset).

A detail is the JSON object `{ "code": …, "params": { … }, "text": … }`
(`params` may be absent = empty).

## Next-step classes

| `next` | The person at the device can… |
|---|---|
| `none` | nothing: what was asked holds already, or the outcome is final |
| `retry-later` | ask again later, unchanged (busy, unreachable, slow) |
| `fix-request` | correct what was given (a link, a name, a parameter) and ask again |
| `get-invite` | get a (new) invite from an admin of the namespace |
| `adopt` | adopt the namespace on this device first (its anchor link) |
| `enroll` | enroll this device (first, or again) |
| `ask-admin` | have an admin approve or deny on an admin or root device |
| `refresh` | check the namespace's trust context for a newer version |
| `use-other-device` | do it on another device (the root device, an admin device) |
| `fix-local` | fix this device's own setup (key storage, configuration, permissions) |
| `provide-secret` | give the right secret (passphrase, PIN, recovery words) |
| `wait` | wait for what is under way (a pending approval, a busy device) |
| `ask-owner` | ask the namespace's owner, by another channel than the one that brought it, which of two lines of their namespace is theirs (a fork); adopt it again only after that check |
| `recover-again` | recover the namespace again from the network, through a device of the line that answered: the line this device made from a kit's own copy is not the namespace's (recovery-kit.md §6) |
| `other` | a step this client does not know (a newer peer): show `reason` |

A client that reads an unknown `next` value treats it as `other`.

## Trust-admin verbs

The verbs that change what a device trusts or holds, under
`/localhost/nfd/security/`. Every one is a trust change: management accepts
it only on the local management socket from a local operator (the daemon's
user, root, or a member of a configured trust-admin group, by the kernel's
peer credentials), never over `/localhop` (the **gate**, refusals below).
`transit` alone has a narrower gate of its own: a local operator, or a
member of a configured transit group ([Transit](#transit)). Each is the
`ndn-namespace` operation of the same name over the host's participant and
key vault; a host without one (no trust-admin backend) refuses with
`not-at-runtime`.

**Who is a local operator is the kernel's word about a Unix socket, never a
face's scope or address.** The caller is identified by the peer credentials
(`SO_PEERCRED`, `getpeereid`) that the daemon read when it accepted the
connection on its management socket; a face that carries none — a TCP, UDP,
WebSocket or WebTransport face, **even to a loopback address**, which is local
in scope but which any process of any user can open — has no caller identity
and is refused `trust-change-unidentified`. A forwarder's face *trust*
(trust-context.md §6.6: which faces' Data it believes) is a separate
property: neither implies the other, and the operator check consults
only the credentials. The two lists are separate too: `trust_admin_groups`
names who may change this node's trust, and `[security] program_groups` names
whose Unix sockets are program faces (the daemon's user and root are both). A
user in only one of them gets that one: an operator's other-user group does not
make its Data unvalidated, and a program peer cannot change this node's trust.
Every other management command over a face without
credentials is decided by its signature, and a `/localhop` command is
always signed.

**A face opened for another program carries face rights, checked first.** A
host that opens a face on another program's behalf (a phone's app mounting a
socket another app handed it: `listeners::mount_restricted_app_face_from_fd`,
or any `Face::restricted(FaceRights)`) mounts it *unidentified* — its peer
credentials are never reported, so a `socketpair()` made in the host's own
process cannot pass for a local operator — and *validated*, never a program
face. Its `FaceRights` are read at each command, before the trust-change gate
and the command gate: a face without `manage` may only register or
unregister, over `/localhost` and on itself (no `FaceId`, or its own), a name
under its local namespace (`FaceRights::local`, e.g. `/localhost/<package>`)
or one its `FaceRegister` allows now; such a registration needs no signature.
Without `reads` it gets no public dataset (`faces/list`, `rib/list`,
`fib/list`, `security/identity-list`, `security/anchor-list`, …) and no
notification stream: they tell every device's address, every program's
prefixes and every identity. `reads` is a switch of its own: `manage` does
not imply it. `FaceRights::app(register, local)`, the rights of a face opened
for another app, has both `false`; `FaceRights::none()` allows nothing but
carrying packets. Everything else, trust verbs included, is
refused `face-not-allowed`. Management is handed whole Interests: the
forwarder reassembles NDNLPv2 fragments before it forwards, so a command sent
in fragments is held to the same rights. When what its `FaceRegister` allows narrows, the
host calls `ForwarderEngine::prune_routes_beyond_rights`, which removes the
routes of every restricted face that its rights no longer allow, and their
reflexive routes. Every route toward a restricted face — `rib/register`,
`fib/add-nexthop`, a ReflexiveName, a self-learned PrefixAnnouncement, the
trust-context sync group's routes — asks its rights first; the RIB's routes
and the reflexive ones are checked and added under one RIB lock that the
prune takes exclusively, so none survives a prune that follows a narrowing.
**The host's rule:** `FaceRegister::allows` runs under that lock, so it must
not block long, must never call the prune or register a route on the same
thread, and the host must release its own grant lock before calling the
prune (holding it across deadlocks against the prune's calls to `allows`).
Nor may `allows` wait on a thread that prunes or registers; it runs on the
forwarder's async workers, so it never `block_on`s; an async host calls the
synchronous prune through `spawn_blocking`.
A face the forwarder opens for a restricted face inherits its rights; a
face that does not exist may hold no route; a command from a face that
closed before it was handled is refused `face-gone`. The Data
such a face answers under its local namespace is taken unvalidated from that
face only, delivered only to faces reading that namespace
(`Face::reading_local`), and neither cached nor forwarded elsewhere; every
other Data from it is validated. None of this names who the program is: the
host's `FaceRegister` decides.

**A name a packet chose never commands management.** Data names its signer
by any name its sender likes, and the forwarder fetches a certificate it does
not hold over a face of its own, which carries no caller identity; a node
taking unsigned commands (`require_signed_commands = false`) would obey a
KeyLocator `/localhost/nfd/rib/register/…`, and so would any node when the
fetch leaves a local operator's own program. So no Interest is expressed for
a name under `/localhost` or `/localhop` that a received packet chose
(`Name::is_host_scoped`):

- a KeyLocator or a cut manifest's packet is fetched only by a key's,
  certificate's (with or without its version) or full name of the network
  (`ndn_security::check_fetchable`,
  the one rule of every `CertFetcher` entry, the forwarder's validation stage
  and the certificate walks of ndn-cert and ndn-namespace); Data naming its
  signer otherwise is refused `unverifiable` at once;
- a ReflexiveName is asked under only in its reserved form `/rfx/<nonce>`
  (`ndn_app::reverse_prefix`);
- a name an answer points to (RDR metadata's versioned name, a compute
  thunk) is followed there only when it lies under the name that was asked
  (`ndn_app::check_followable`);
- a sync group takes in no node or publication named there, unless the group
  is under the same scope (NLSR's, under `/localhop`), and never one under
  `nfd`;
- an anchor link, an invite or an introduction code naming its namespace, CA
  or device there is refused.

Behind that rule, the face the forwarder's certificate fetcher sends from
holds `FaceRights::none()`, so management refuses it whatever it asks. (Its
second face, which asks the neighbour that delivered the Data, sends each
Interest to that neighbour alone, by `NextHopFaceId`, and never to
management.)

**An answer reaches the asking Interest only.** A trust-admin answer can
carry a secret only its asker may see (`ca/pair-make` answers the pairing
code, `ca/invite-create` the invite token, `ca/list-approvals` the pending
requests). Management answers every command with the answer token the
forwarder issued on the Interest (a `Reply`: the management face and the
token; it sends through `InProcHandle::answer`, which adds the PitToken, the
private-answer marker and `CachePolicy = NoCache`), so the forwarder hands
the answer to that Interest alone: a CanBePrefix subscriber under
`/localhost/nfd`, or another face that sent the operator's very Interest,
gets nothing of it, and gets its own refusal for its own Interest. A
command that arrives with no token is not answered: management logs
`no answer token for <name>: the engine issues one on every Interest to
management; not answering`. The later segments of a multi-segment dataset
are served only to the face its first segment was answered to (another face
is answered a 403 Nack Data), so the gate the dataset Interest passed is the
gate for every segment. Notifications (`…/notifications`) are answered the
same way, each subscriber's Interest on its own; they are open to every local
face but one whose rights lack `reads`, which is refused `face-not-allowed`
and hears no event another subscriber asked for.

| verb | ControlParameters | answer (JSON in the status text) |
|---|---|---|
| `context-adopt` | Uri: an `ndn-trust://anchor` link; ContextLineage (0xB2, ndn-rs extension, in ApplicationParameters): present — even empty — only when an introduction asks for the adoption (invite.md §12 `adopt`), each version a ContextData (0xB4) inside it, oldest first: the link's inline context is then adopted with no network, a self-certifying namespace not held from that lineage checked against its name, under a durable offline mark later confirmed by name (`ndn_namespace::keep::adopt_introduced`, trust-context.md §4.5.3); absent for a link from a QR code or a URI. The daemon takes a lineage from any peer its trust-admin gate admits, not only for introductions it ran itself: the gate is the guarantee (a trust-admin can make the node trust any namespace by an inline link anyway) | `AdoptedContextInfo` |
| `enroll` | Uri: an `ndn-trust://invite` link, or an anchor link for a role certified on an admin's approval; Name: `/<ns>/<role>/<device>`; Flags `ENROLL_FORCE`: although already certified | `EnrollOutcome`, tagged `state`: `enrolled` (`EnrolledInfo`) or `pending` (`PendingEnrollInfo`) |
| `enroll-status` | — | list of `ndn_cert::OutgoingRequest` (its `state`; an ended one's `reason` is a detail) |
| `pair` | Uri: `ndn_cert::PairJoinRequest` `{code, device?}` | `ndn_cert::report::PairOutcome`, tagged `state`: `pending` (`PendingEnrollInfo`) once the CA's device shows the request (its six-digit `code`), or `enrolled` (`{namespace, identity, key, certificate, adopted_context?}`) when the join ended first; the node finishes a pending one itself once the person approves (`enroll-status` tells where it stands). A refusal is a pairing code's (`pair-*`) or an enrollment's |
| `context-refresh` | Name: a namespace (absent: every held one) | list of `ContextRefreshInfo` (`detail` is a detail) |
| `context-update` | ContextData: a signed trust-context Data made on this device | one `ContextRefreshInfo` |
| `context-forget` | Name: a namespace | `ndn_cert::report::ContextForgottenInfo` `{namespace, version?, leftover?}`: the namespace is no longer trusted here (`ndn_namespace::keep::forget`); a recovery that adopted it and was then refused leaves the device as empty as it was. Refused with the codes of [Forget](#forget) |
| `renew` | — | list of `RenewalInfo` (`detail` of a refused or failed one is a detail) |
| `transit` | Name: a self-certifying namespace (`/user/<0xA1: 32 bytes>`); Flags `TRANSIT_RELEASE`: take one mark back instead of adding one | `TransitInfo` (`namespace`, `marks`, `held`) — see [Transit](#transit) |
| `memberships` | — | list of `MembershipInfo` (read only: any local client) |
| `identity-status` | — | `IdentityStatus` (read only: any client, unsigned) |

`identity-status` reports the node identity and why, every signing identity
and every root store:

```json
{
  "identity": "/home/bob/node/pi",
  "is_ephemeral": false,
  "pib_path": "/var/lib/ndn/pib",
  "key": "/home/bob/node/pi/KEY/%01",
  "valid_until": "20270101T000000Z",
  "days_left": 74.5,
  "node_identity_source": "pib-default",
  "signing_identities": [ { "identity": "/home/bob/node/pi", "key": "/home/bob/node/pi/KEY/%01" } ],
  "root_stores": [ { "namespace": "/home/bob", "kind": "os-keyring", "key": "/home/bob/KEY/root" } ]
}
```

`identity` is `null` when the node has none; `key`, `valid_until`,
`days_left` and `node_identity_source` (`configured`, `pib-default`,
`root-device`, `first-enrolled`, `ephemeral`) are `null` when the host does
not track its identities; `days_left` is negative once the certificate
expired.

**Wording.** A refusal's `reason` and a detail's `text` are neutral. The
library's sentences that quote what the person does next (adopt, enroll,
renew, decide approvals, fix the key storage) are rebuilt in a client's own
terms from the code and params by `ndn_namespace::HostWords::render` /
`render_detail`, with the client's phrases (`ndn-fwd`: its commands and
configuration keys; the app: its calls); the neutral sentence is the same
rendering with `HostWords::default()`. A refusal wrapping another names it
in `cause` and carries its params too.

### Gate and parameters

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `not-at-runtime` | 404 | no | use-other-device | `operation` (`context-adopt`, `enroll`, `enroll-status`, `pair`, `pair-make`, `context-refresh`, `context-update`, `renew`, `transit`, `memberships`, `approvals`, `ca-info`, `yubikey`) | this node does not do it at runtime (no backend) |
| `missing-parameter` | 400 | no | fix-request | `operation`, `parameter` (`Uri`, `Name`, `ContextData`), `expects` | a required parameter is missing |
| `trust-change-over-localhop` | 403 | no | use-other-device | `operation` (`<module>/<verb>`) | a trust change arrived over `/localhop`; trust changes are made on the node itself |
| `trust-change-unidentified` | 403 | no | fix-local | `daemon_uid`, `groups` (`, `-separated trust-admin groups; empty: none), `transit_groups` (likewise; `transit` only) | the face carries no caller identity (not the local management socket) |
| `trust-change-not-operator` | 403 | no | fix-local | `uid`, `daemon_uid`, `groups` | the caller is a local user who is no operator of this node |
| `face-not-allowed` | 403 | no | fix-request | `operation` (`<module>/<verb>`, or the notification stream's prefix), `name` (the command's Name, if any), `local` (the face's local namespace, if any) | the face was opened for another program and its rights allow neither this command nor this name, nor (without `reads`) any dataset or notification |
| `face-gone` | 403 | yes | retry-later | `face` (the face id) | the face the command arrived on closed before it was handled, so its rights cannot be checked |

Every other signed management command goes through the command gate: on the
local socket a local operator's unsigned command passes on its peer
credentials, anything else is decided by its signature against the node's
command trust anchors.

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `command-not-operator` | 403 | no | fix-local | `uid`, `daemon_uid`, `groups`, `anchor_configured` (`true`/`false`) | an unsigned command from a local user who is no operator, where signed commands are required |
| `command-signer-unverifiable` | 403 | no | fix-request | — | a local operator's command is signed by a key, but no command trust anchor is configured to verify it: send it unsigned |
| `command-no-anchor` | 403 | no | fix-local | — | the command must be signed by a key a command trust anchor vouches for, and none is configured |
| `command-unsigned` | 403 | no | fix-request | — | no key-backed signature (unsigned or DigestSha256) where one is required |
| `command-signature-refused` | 403 | no | fix-request | `error` | the signature is invalid, or its signature time is missing, stale or replayed |
| `command-signer-pending` | 403 | yes | retry-later | — | the signing certificate is not resolved yet |
| `validation-disabled` | 404 | no | fix-local | — | `security/schema-*`: validation is disabled on this node, so it manages no trust schema |

`not-at-runtime` also answers `security/ca-info` on a node that runs no CA
(`operation` = `ca-info`) and `security/yubikey-*` in a build without
YubiKey PIV support (`operation` = `yubikey`).

### Adopt, refresh, update

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `context-not-held` | 404 | no | adopt | `namespace` | no trust context of the namespace is held |
| `link-invalid` | 400 | no | fix-request | `error` | the anchor link is unreadable or incomplete |
| `context-unreachable` | 504 | yes | retry-later | `error`, `namespace`? | the trust context could not be fetched |
| `trust-change-in-progress` | 409 | yes | wait | `error` | another adoption or update of the namespace runs |
| `context-refused` | 403 | no | fix-request | `error`, `namespace`? | the context failed its checks (fingerprint, signature, version) |
| `genesis-fork` | 409 | no | ask-owner | `namespace`, `error` | two lines of a self-certifying namespace exist (two versions 1 signed by the key its name hashes: a link's own and the one its network serves): the one offered isn't adopted |
| `lineage-too-long` | 413 | no | adopt | `error` | an introduction's lineage is longer than this device reads offline (versions or octets): nothing adopted; adopt the namespace by its link on a node that reaches its devices |
| `lineage-gap` | 409 | no | adopt | `error` | an introduction's lineage does not reach the context it presents from the namespace's genesis: nothing adopted; adopt the namespace by its link on a node that reaches its devices |
| `different-root` | 403 | no | fix-request | `namespace`, `held`, `expected` (hex fingerprints) | the held context is signed by another root than the link expects; the held one stays |
| `context-superseded` | 409 | no | none | `namespace`, `version`, `now` | a newer version (`now`) was adopted meanwhile and is kept |
| `context-not-stored` | 500 | no | fix-local | `namespace`, `version`, `error`, `location` | the version holds for this run, storing it failed; or (no `version`) an introduction's offline mark could not be kept or read, and nothing was adopted |
| `update-invalid` | 400 | no | fix-request | `error` | the update is not a trust-context Data |
| `update-refused` | 403 | no | fix-request | `namespace`, `held_version`, `error` | the update does not follow the held version |
| `context-changed-meanwhile` | 409 | no | fix-request | `namespace`, `now` | the held version changed while the update was checked |

### Forget

`ndn_namespace::keep::forget` (personal-namespace.md F12), and a version
kept while its namespace was forgotten.

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `forget-own-namespace` | 409 | no | fix-request | `namespace`, `relation` (`owner`, `member`) | the namespace is the device's own; nothing changed |
| `forget-space-member` | 409 | no | fix-request | `namespace`, `spaces` (comma-separated) | spaces the device holds still list the namespace as a member: remove it from them first; nothing changed |
| `context-not-forgotten` | 500 | no | fix-local | `namespace`, `error`, `location` | the newest stored version could not be removed; nothing changed, the namespace is still trusted |
| `context-forgotten` | 409 | no | adopt | `namespace`, `version` | the namespace was forgotten while this version of it was kept; it is not stored |

### Enroll and enroll-status

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `not-an-enroll-link` | 400 | no | fix-request | `error` | neither an invite nor an anchor link |
| `enroll-busy` | 409 | yes | wait | `namespace` | another enrollment in the namespace runs |
| `ca-busy` | 409 | yes | retry-later | — | the CA holds as many NDNCERT enrolment sessions as it keeps (1024; each ends within a minute unless a challenge extends it); a NEW is refused until older ones end |
| `identity-invalid` | 400 | no | fix-request | `identity`, `namespace` | not `/<namespace>/<role>/<device>` in the link's namespace |
| `identity-outside-invite` | 400 | no | fix-request | `identity`, `prefix` (or `error`) | not `<device>` under the invite's identity namespace |
| `invite-for-another-role` | 400 | no | get-invite | `namespace`, `invite_role`, `role` | the invite admits another role, certified by invite |
| `role-by-invite` | 400 | no | get-invite | `namespace`, `role`, `policy` | an anchor link for a role certified by invite |
| `role-needs-invite-and-approval` | 400 | no | get-invite | `namespace`, `role` | an anchor link for a role certified only on an invite and an approval |
| `already-certified` | 409 | no | fix-request | `namespace`, `still_valid` (`, `-separated `<key> (valid until <ISO 8601>)`); when the newest version could not be confirmed `judged_version`, `judged_detail`, `cause` (the check's detail code) and its params | the device holds a valid certificate in the namespace (force to enroll another key) |
| `keys-unreadable` | 500 | no | fix-local | `error` | the key storage (or its admin keys) could not be read |
| `requests-unreadable` | 500 | no | fix-local | `error` | the request records could not be read or updated |
| `key-not-generated` | 500 | no | fix-local | `error`, `location`? | the device key could not be named (RNG) or generated |
| `invite-invalid` | 400 | no | get-invite | `error`, `namespace`? | the invite is unusable as given |
| `invite-refused` | 403 | no | get-invite | `error`, `adopted_namespace`?, `adopted_version`? | the CA refused the invite (spent, expired, unknown); a context adopted on the way stays adopted |
| `device-name-invalid` | 400 | no | fix-request | `error` | the device name is malformed |
| `device-name-taken` | 409 | no | fix-request | `error` | the CA certified that device name already |
| `ca-unreachable` | 504 | yes | retry-later | `error`, `adopted_*`? | the CA could not be reached, or its answer was not trusted |
| `ca-refused` | 403 | no | fix-request | `error`, `adopted_*`? | the CA refused the request |
| `request-expired` | 410 | no | enroll | `error` | the request expired at the CA |
| `request-denied` | 403 | no | enroll | `error` | an admin denied the request |
| `issued-certificate-refused` | 403 | no | refresh | `error` | the issued certificate failed its checks |
| `signing-failed` | 500 | no | fix-local | `error`, `ca`? | a device or admin key could not sign |
| `request-not-recorded` | 500 | no | fix-local | `request`, `code`, `error`, `location` | the CA holds the request, the device could not record it (its key was deleted) |
| `certificate-not-kept` | 500 | no | fix-local | `certificate`, `location`, `error`, `spent` (`invite`, `approval`) | the issued certificate could not be kept; nothing changed |

### Renew

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `renewal-keys-unreadable` | 500 | no | fix-local | `error` | the certificates to renew could not be read |
| `nothing-to-renew` | 404 | no | enroll | `location` | no certificate a namespace CA issued is held |

### Transit

`security/transit` carries a person's namespace **in transit** for a local
app that adopted it for one scope of its own alone (trust-context.md
§4.5.7; a `ndn-heap` node's spaces, heap.md §9.4), on a forwarder
that does not hold it, so the namespace's Data reaches the app, which
validates every packet itself. It carries as well the two prefixes of an
introduction, `<device>/32=intro` and `<device>/32=hint`, for a data host that
joins by a code (invite.md §12.1): the offer and the hint record are signed by
a namespace the joiner's forwarder does not hold until the join ends. A third
name a mark takes carries nothing in transit: the **sync group of a space an
app follows**, `<owner>/32=sync/<space>`, which has the daemon tell the relays
its links use that the device follows the space (ndn-link.md §5.10).

- **Who may mark.** The transit gate: on the local management socket, by
  the kernel's peer credentials, a local operator (as for every trust
  change) or a member of a group in `[security] transit_groups` — the
  **transit capability**, which runs no other trust-changing verb: it
  enrolls, adopts, refreshes, updates, renews and decides approvals no
  more than any other local user. A data host runs with it, not as a
  trust admin. Another local user is refused (`transit-not-permitted`,
  naming who may and how to be given it); a face with no caller identity
  is refused (`trust-change-unidentified`); over `/localhop` it is
  refused as every trust change is (`trust-change-over-localhop`).
- **The name.** Exactly a self-certifying namespace,
  `/user/<0xA1: 32 bytes>` (trust-context.md §4.5), or exactly an
  introduction's prefix: a device name (one or more components, none a
  keyword or a digest) followed by the one keyword `intro` or `hint`
  (`<device>/32=intro`, `<device>/32=hint`; invite.md §2.3), or exactly a
  followed space's sync group (below). Any other is
  refused (`transit-not-personal`): such a namespace is adopted on the node
  from its anchor link, or carried by the link that serves its devices
  ([ndn-link.md](ndn-link.md) §15.7). An introduction's prefix runs no sync
  group action (it has none); a namespace the node holds is validated
  whatever the marks say, as for a person's namespace.
- **A followed space's group.** A name with the keyword `32=sync`:
  `<owner>/32=sync/<space>`, a non-empty owner namespace, the keyword and one
  to four generic components (the space's name under its owner; heap.md §2.5,
  `ndn_heap::wire::sync_group_of`). The data host that follows the space marks
  it, and **the groups all faces mark are what the daemon's links tell the
  relays they use**, in the hello (ndn-link.md §5.10, `Links::set_followed_groups`):
  the relay routes exactly those groups to this device, so another space of
  the same owner is not routed. The mark carries nothing in transit and runs
  no action of the engine's; the daemon holds the owner's trust context or
  not as it does, and `held` says which. A name with the keyword that is no
  group (the namespace's whole group `<owner>/32=sync`, which is the prefix of
  every space of the owner, or a name of another shape) is refused
  (`transit-not-personal`, naming what it lacks); a mark that would make the
  node follow more groups than a hello names (256) is refused whole
  (`transit-follows-full`); a node that runs no QUIC links refuses it
  (`links-not-running`). A face's followed groups end with the face, like
  its other marks, and the relays are told the smaller set.
- **Marks, counted, owned by the face that asked.** Each command is one
  mark; Flags `TRANSIT_RELEASE` takes one back. Each mark is owned by the
  management face the command arrived on (an internally generated command
  is the node's own), and only that face takes it back. Each mark is one
  reason in the forwarder's one count of the namespace's reasons to be in
  transit (ndn-rs `TransitPrefixes`, with a link's), so it is in transit
  while any reason holds, and the first and the last run the action the
  links' run — its sync group `<ns>/32=sync` runs with the multicast
  strategy meanwhile (heap.md §2.5, §7.9). Two scopes adopting one
  namespace hold two marks; one releasing keeps the other's. A release
  with no mark of its face held changes nothing: it never takes another
  face's mark, nor a link's reason.
- **What transit does** is ndn-link.md §15.7's: Data under the namespace is
  forwarded to the Interests pending for it without validation and never
  enters the Content Store; unsolicited Data is dropped as always. A
  namespace the node holds is never in transit: its Data is validated
  whatever the marks say (`held: true` in the answer). Nothing else
  changes: the keyring, the trust contexts held, the certificates — the
  node keeps refusing the namespace everywhere it judges, as a person's
  namespace not held.
- **Lifetime.** A face's marks end when the face closes: management
  releases every mark it still holds, so an app that ends, crashes or is
  restarted leaves none behind, and its next run marks again over its new
  connection. An app therefore marks over a management connection it keeps
  open for as long as it judges the namespace (the data host: one for its
  whole run). It marks before it fetches the namespace's first packet (its
  adoption for the scope fetches the trust-context versions through this
  transit too) and releases when it stops judging the namespace. All marks
  end with the daemon's run.
- **Answer.** `TransitInfo`: `namespace`; `marks`, those all faces hold
  after this command (`0`: no longer carried for apps, though a link may
  still carry it); `held`.

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `transit-not-personal` | 400 | no | fix-request | `namespace`, `why`? (a name with `32=sync`) | the name is neither a self-certifying namespace, an introduction's prefix (`<device>/32=intro`, `<device>/32=hint`) nor a followed space's sync group (`<owner>/32=sync/<space>`); adopt it on the node, or let a link carry it |
| `transit-follows-full` | 409 | no | fix-request | `namespace` (the group asked), `followed`, `max` | the mark would make the node follow more space groups than a link's hello names (256), or longer names than it has room for (then without `followed` and `max`): release a space no longer followed |
| `transit-not-permitted` | 403 | no | fix-local | `uid`, `daemon_uid`, `groups`, `transit_groups` (`, `-separated; empty: none) | the caller is a local user who is neither an operator nor in a transit group |

**Threat note: who may mark, and what a local app then receives.** Only a
local operator or a member of a transit group marks, on the local
management socket, by the kernel's peer credentials; never over
`/localhop`, never on a face that carries no caller identity, never for
another local user. The transit capability is narrow on purpose: a data
host parses remote content, and a flaw in it gives the attacker only what
the host's own credentials allow — carrying a person's namespace in
transit, which changes no trust (below) — not enrolling, adopting or
approving. Marks die with the face that made them, so a host that crashes
or is killed cannot leave a namespace in transit for the rest of the
daemon's run. While a namespace is marked, any local app on that daemon —
not only the one that asked — may
receive Data under it, **unvalidated and uncached**, for its own pending
Interests: the forwarder vouches for none of it, and a copy forged on the
way reaches the app as the real one would. An app that trusts what its
face delivers because the forwarder validates would take it; an ndn-rs app
validates end to end — the data layer judges each packet of the namespace
with its scoped context, and every other path refuses the namespace as
one not held (trust-context.md §4.5.6 note 4). A forged copy that answers
a pending Interest first costs the app a fetch, which it asks again
(heap.md §7.4), never a wrong answer. Nothing reaches beyond the
node's own apps: the Data answers only Interests pending here, and none of
it enters the Content Store, so no later requester, local or remote, is
served it from this node.

### Details

| code | where | params | meaning |
|---|---|---|---|
| `refresh-source` | `ContextRefreshInfo.detail` | — | this device holds the root key: versions are made here |
| `refresh-current` | 〃 | `version` | the namespace serves the version held |
| `refresh-upstream-older` | 〃 | `offered`, `held`, `freshness_secs` | what answered is older than held |
| `refresh-behind` | 〃 | `answered`, `verified`, `by`, `freshness_secs` | what answered is older than a version known to exist |
| `refresh-unreachable` | 〃 | `error` | nothing answered for the newest version |
| `refresh-failed` | 〃 | `error` | the check failed or the update was refused |
| `context-updated` | 〃 | `version`, `signer`, `from`, `walked`?, `refused_version`? and `refused_reason`? (the first version refused on the way there), `other_failed`? (what another link that was asked too failed by), `published`, `stored` or `cause` and its params, `ca_revoked`?, `ca_not_persisted`? | a newer version was adopted |
| `update-adopted` | 〃 (context-update) | `version`, `signer`, `held`, then as `context-updated` | a version made on this device was adopted |
| `update-already-taken` | 〃 (context-update) | `version`, `held`, `stored` | the version was taken before |
| `context-check-timed-out` | 〃 (`EnrolledInfo.context_check`) | `budget_secs`, `namespace` | enrollment's check of the context ran out of time |
| `renewal-revoked` | `RenewalInfo.detail` | `key` | the held context revokes the key |
| `renewal-key-unavailable` | 〃 | `key`, `error` | the key cannot sign |
| `renewal-refused` | 〃 | `error` | the CA refused for good |
| `renewal-failed` | 〃 | `error` | the attempt failed; it can be retried |
| `renewal-not-stored` | 〃 | `certificate`, `location`, `error` | the new certificate could not be stored |
| `genesis-confirmed` | `ContextRefreshInfo.detail` | `namespace` | every version adopted offline from an introduction's lineage is the one its network serves (fetched by exact name past this node's own publisher and Content Store): its offline mark is gone |
| `next-start-unsigned` | `EnrolledInfo.at_next_start` | `identity` | the device started unsigned: it signs as the identity after a restart |
| `next-start-configured-identity` | 〃 | `configured`, `identity` | the configuration names the node identity; the new one is recorded as default |
| `next-start-not-activated` | 〃 | `identity`, `error` | kept, but not taken into use now |
| `request-unanswered` | `OutgoingState` reason | `request`, `expired` | the CA never answered before the request expired |
| `request-ended` | 〃 | `error`, `key`?, `deleted`, `delete_error`?, `location`?, `cause`? and its params | the CA's signed answer (denied, expired) or a final failure ended it |
| `request-names-no-ca` | 〃 | — | the record names no valid namespace or CA |
| `request-names-no-key` | 〃 | — | the record names no valid namespace, CA, identity or key |
| `request-key-gone` | 〃 | `key`, `why` | the request's key is gone |

## Approvals

`/localhost/nfd/ca/{list-approvals,approve,deny}`: requests for an admin's
approval. On a CA host they are its CAs' records, decided by the local
operator the kernel attests (`uid 1000 (alice)`, recorded as the approver);
on an admin device also the pending requests of each namespace whose CA runs
elsewhere, listed and decided with its admin key. Trust changes: the gate
above applies.

| verb | ControlParameters | answer |
|---|---|---|
| `list-approvals` | — | TLV dataset `ndn_mgmt_wire::ApprovalListing`: the rows, and a note per namespace whose requests could not be listed |
| `approve` | Uri: the request id or the six-digit code | `ApprovalDecision` as JSON |
| `deny` | Uri: `<id or code>[:<reason>]` | `ApprovalDecision` as JSON |

`ApprovalDecision` is the request as decided: `request_id`, `key_name`,
`namespace` (the CA), `role`, `device`, `code`, `state` (`approved`,
`denied`), `approver`, `reason` (a denial's), `expires_secs` (until when the
CA keeps the record), `invite_id` and `suggested_device`.

A row (TLV `PENDING_APPROVAL` 0xCA) carries the same fields. `invite_id`
(0xF2) is the id of the invite the request redeemed (as `ca/invite-list`
lists it). `suggested_device` (0xF4) is the device name that invite was made
for; the approver compares it with `device`, which the requester chose.
Both are empty, and omitted on the wire, when the request redeemed no
invite.

A listing note is a nested TLV `NOTE` (0xE6) beside the rows, with
`NOTE_CODE` (0xE8), one `NOTE_PARAM` (0xEA: `PARAM_NAME` 0xEC,
`PARAM_VALUE` 0xEE) per param, and `NOTE_TEXT` (0xF0, the neutral sentence).
The free-text note 0xE4 is retired; a decoder skips unknown TLVs.

| note code | params | meaning |
|---|---|---|
| `approvals-ca-unreachable` | `namespace`, `error` | the namespace's CA could not be asked; retry when it is up |
| `approvals-not-listed` | `namespace`, `error`, `cause` (the refusal code) and its params | the namespace's CA refused the listing |

A CA's own refusal of a decision or a listing (`ApprovalRefusal`, on the CA
host or sent back to an admin device) carries an approval code and params;
one from a CA that names no code (or one this build does not know) is the
generic code of its kind.

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `nothing-to-approve` | 404 | no | use-other-device | — | this device runs no CA taking approval requests and holds no current admin certificate of another namespace |
| `approval-target-missing` | 400 | no | fix-request | — | approve / deny names no request |
| `approval-not-found` | 404 | no | fix-request | `target`? | no such request (generic) |
| `approval-unknown-target` | 404 | no | fix-request | `target` | neither a request id nor a six-digit code |
| `approval-no-code-match` | 404 | no | fix-request | `code` | no pending request shows the code |
| `approval-not-pending` | 404 | no | fix-request | `target`, `scope` (`local-and-administered`, `administered`), `unasked`? (`; `-separated) | no pending request shows it at the CAs asked; with `unasked` the status is the first unasked CA's |
| `approval-ambiguous` | 409 | no | fix-request | `code`, or `target` and `matches` (`, `-separated `<id> (<CA>)`) | several pending requests show it: decide by request id |
| `approval-conflict` | 409 | no | none | — | a conflicting decision (generic) |
| `approval-decided` | 409 | no | none | `request`, `state` | decided already, and decided once |
| `approval-issued` | 409 | no | none | `request`, `key`, `certificate`? | an approval is not withdrawn once its certificate was issued: revoke the key |
| `approval-expired` | 409 | no | none | `request`, `expired` | expired undecided; the device must ask again. Also the answer to deciding a request, by id or code, that expired undecided (not `approval-no-code-match`) |
| `pair-request-expired` | 409 | no | get-invite | `request`, `expired` | a request made with a pairing code expired undecided: its life ended with the code's; make a new code and ask them to pair again |
| `approval-unauthorized` | 403 | no | use-other-device | `error` | the signer may not decide or list |
| `approval-bad-decision` | 400 | no | fix-request | `error` | the decision is malformed or names another request or key |
| `approval-not-recorded` | 500 | yes | retry-later | `error` | the CA could not record the decision; nothing changed |
| `approval-refused-by-ca` | the CA's | the CA's | the CA's | `ca`, `cause` (the CA's code) and its params, `error` (the CA's sentence) | the namespace's CA refused this admin device's listing or decision |
| `approval-ca-unreachable` | 504 | yes | retry-later | `ca`, `error` | the namespace's CA could not be asked |
| `approval-ca-bad-answer` | 502 | yes | retry-later | `ca`, `error` | the CA's answer was unreadable or untrusted |
| `approvals-unlisted` | first failure's | yes | retry-later | `notes` (`; `-separated note texts) | nothing at all could be listed |
| `signing-failed` | 500 | no | fix-local | `ca`, `error` | the admin key could not sign |
| `keys-unreadable` | 500 | no | fix-local | `error` | the admin keys could not be read |
| `not-at-runtime` | 404 | no | use-other-device | `operation` = `approvals` | the host has no approval backend |

## Links

The links module (`/localhost/nfd/links/*`, local operators only) lists this
device's QUIC links (`links/list`, the TLV dataset of
[ndn-link.md §14.10](ndn-link.md#1410-status-and-link-commands)) and runs
the link commands `links/connect`, `links/disconnect` and `links/mode` on a
configured link named by its label (ControlParameters Uri; the mode in
LocalUri), and `links/dial-recovery`: a recovery's first contact with a Hub
endpoint of a recovery kit (Uri `<ip>:<port>`, Name the namespace) — dialled
with no key to expect and an empty hello, only the namespace's RDR prefix
routed over the link (what the recovery fetches there verifies on its own;
recovery-kit.md §4.2.1). A command answers a detail as JSON in the status
text; it refuses with a refusal (the wire form above). `links/list` refuses
the same way, as a ControlResponse in place of the dataset.

Whatever the link library reports or refuses in words is a **link detail**
(`ndn_mgmt_wire::LinkDetail`, catalogue `ndn_mgmt_wire::link_code`): a code,
params, a neutral sentence and `causes`, the details its sentence quotes —
each cause's sentence appears verbatim in its parent's, in order, so a client
renders the causes it words in place (`LinkDetail::render`). In the dataset a
detail is a nested TLV (code 0x04E0, params 0x04E2, text 0x04E8, causes
0x04EA); the same sentence is the reason phrase of a link this device closes
and the text of a punch it refuses, so the other device reads it too. Six
codes stand in for a host's configuration and commands (a peer entry,
renewing a certificate, having the other device expect a key):
`direct-off-peer-entry`, `direct-refused-peer-entry`,
`expected-device-unconfirmed`, `unrecognized-key`,
`not-served-no-certificate` and `certificate-expired`; a client says them in
its own terms with `ndn_mgmt_wire::LinkWords` (ndn-ctl: `[[peer]]`,
`ndn-fwd renew`, `add [[peer]] key = "…"`; the app: its relay screen and
renewal). Details have no status, retry or next step (`—` below); what to do,
if anything, is in their meaning.

Params are strings. Names are NDN URIs, keys are hex SHA-256 fingerprints,
`reason` is a close code as `0xNN` (ndn-link.md §6.1), `version` a trust
context version, `error` the underlying error's text; a param shown `?` is
set only when it applies.

### Command refusals

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `links-unknown-verb` | 404 | no | fix-request | `verb` | the links module has no such verb (it answers `list`, `connect`, `disconnect`, `mode`, `dial-recovery`) |
| `links-not-running` | 404 | no | fix-local | — | this node runs no QUIC links: it has no key (security is disabled) |
| `link-label-missing` | 400 | no | fix-request | — | the command names no link (Uri empty) |
| `link-mode-invalid` | 400 | no | fix-request | `mode` (as given) | not `always`, `on-demand`, `on-demand:<idle seconds>` or `off` |
| `link-not-found` | 404 | no | fix-request | `label` | no link has this label (`links/list` shows the labels) |
| `link-not-configured` | 400 | no | fix-local | `label` | the device linked in and is not configured: it has no mode and is not dialled; configuring it as a device or relay to link with makes it controllable |
| `link-mode-missing` | 400 | no | fix-request | — | `links/mode` names no mode (LocalUri empty) |
| `link-idle-out-of-range` | 400 | no | fix-request | `idle_secs`, `min`, `max` | the idle close is outside `min..=max` seconds (10..=86400): shorter closes a link between the packets of one exchange |
| `link-endpoint-missing` | 400 | no | fix-request | `uri`? (as given) | `links/dial-recovery` names no namespace (Name), or no endpoint as `<ip>:<port>` (Uri) |
| `link-dial-failed` | 502 | yes | retry-later | `endpoint`, `namespace` | `links/dial-recovery`: nothing linked at the endpoint (it did not answer, or refused the link): try again once it is reachable, or recover from the file kit's own copy |
| `link-key-missing` | 400 | no | fix-request | `uri`? | `links/undial-recovery` names no link key as 64 hex digits (the key `dial-recovery` answered with) |

### Command answers

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `linking` | — | — | — | `label`; `endpoint`, `key` (dial-recovery) | `links/connect`: the link is wanted now, whatever its mode, and dialled at once, until disconnected; `links/dial-recovery`: the Hub endpoint linked (`key`: the key its handshake proved), the namespace's RDR prefix routed over it |
| `link-released` | — | — | — | `label` | `links/disconnect`: the link is no longer asked for; an `off` link closes now, an `on-demand` one once idle, an `always` link stays up (set its mode to off to close it) |
| `link-mode-set` | — | — | — | `label`, `mode` (`always`, `on-demand`, `off`), `idle_secs`? (on-demand) | `links/mode`: the link runs in this mode until the daemon restarts |

### Direct-path state (`direct` of a link)

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `direct-up` | — | — | — | `remote` | a direct path to `remote` is up |
| `direct-ended` | — | — | — | `remote`, `relay`; cause | the direct path ended (cause: why); traffic goes through the relay until the next punch |
| `direct-ended-peer-punches` | — | — | — | `remote`, `peer`; cause | the direct path ended; the other device punches again |
| `direct-linked` | — | — | — | — | linked over a configured endpoint: no punch needed |
| `direct-waiting-for-relay` | — | — | — | `relay` | waiting for the link to the relay the punch goes through |
| `direct-off-peer-entry` | — | — | — | `peer` | this device's peer entry for `peer` turns direct paths off (host term) |
| `direct-off-policy` | — | — | — | `namespace`, `version` | the namespace's link policy turns direct paths off |
| `direct-off-roles` | — | — | — | `namespace`, `version`, `role`, `peer_role` | the namespace's role matrix pairs no direct path between these roles; traffic goes through the relay |
| `direct-full` | — | — | — | `up`, `max` | this device has `max` direct paths up already; traffic goes through the relay |
| `direct-members-first` | — | — | — | — | other members whose direct paths carried traffic more recently get the free direct paths first |
| `direct-punching` | — | — | — | `relay` | punching through the relay |
| `direct-peer-punching` | — | — | — | `peer` | the other device punches a direct path |
| `direct-peer-punches-again` | — | — | — | `peer`; cause | the last punch failed (cause); the other device punches again |
| `direct-repunching` | — | — | — | — | this device's network changed: punching again from its new address |

### Why a punch made no direct path (causes, or the `direct` detail)

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `punch-relay-down` | — | — | — | — | the relay's link is down |
| `punch-no-socket` | — | — | — | `error` | no link socket to punch from |
| `punch-no-key` | — | — | — | `error` | this device has no usable link key |
| `punch-device-host-scoped` | — | — | — | `device` | the device's name is under `/localhost` or `/localhop`, which is each host's own: a punch to it would command this host's management, so none is sent |
| `punch-answer-not-validated` | — | — | — | `device`, `nack` | this device's forwarder cannot validate the other device's answer: it holds no trust context of its namespace or lacks its certificates |
| `punch-unrouted` | — | — | — | `device`, `nack` | nothing routes the punch request to the device now |
| `punch-unanswered` | — | — | — | `device`, `error` | the punch request got no answer (is the device running and linked to the relay?) |
| `punch-refused-by-peer` | — | — | — | `peer`, `reason`, `text` | the other device refused the direct path; `text` is its sentence (not reworded) |
| `punch-answer-unusable` | — | — | — | `peer`; cause (`answer-*`) | the other device's punch answer is not usable |
| `punch-socket-unbound` | — | — | — | `error` | the link socket has no address |
| `punch-unreachable` | — | — | — | `peer`, `socket` | the other device offered no address this device's link socket can reach |
| `punch-busy` | — | — | — | `max` | this device runs `max` punches at once already |
| `punch-ended` | — | — | — | — | the punch ended |
| `punch-no-probe` | — | — | — | `peer`, `secs`, `probed` | no probe arrived and no handshake completed: both networks drop unsolicited UDP or map each destination to another port |
| `punch-no-handshake` | — | — | — | `peer`, `heard`, `secs`, `probed` | probes arrived, but no QUIC handshake completed: the way back stays closed |
| `punch-nothing-to-dial` | — | — | — | `peer` | the other device offered no address this device dials |
| `punch-dials-failed` | — | — | — | `peer`; causes (`punch-dial-failed`) | every dial of the punch failed |
| `punch-dial-failed` | — | — | — | `address`; cause | one dial failed (cause: why) |
| `answer-empty` | — | — | — | — | the answer carries no content |
| `answer-malformed` | — | — | — | `error` | the answer does not decode |
| `answer-bad-key` | — | — | — | `error` | the key it names is not a link key |
| `answer-bad-signature` | — | — | — | `error` | its signature does not verify under the key it names |
| `answer-wrong-key` | — | — | — | `key`, `expected` | it is signed by another key than the one its relay listed |
| `answer-unconfirmed` | — | — | — | `peer` | this device holds no certificate in the other device's namespace yet and cannot confirm it |
| `answer-wrong-device` | — | — | — | `device`, `presented` | its certificate is not of the device punched |

### Why this device refused a punch (sent to the punching device)

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `punch-clock` | — | — | — | `signed_at_ms`, `grace_secs`, `now_ms` | the request's signature time is too far from this device's clock: a replay, or a clock is off |
| `punch-replay` | — | — | — | — | the request repeats an earlier one (same nonce and time) |
| `punch-rate` | — | — | — | `burst`, `refill_secs` | too many punch requests from one key; punch again later |
| `punch-enrollment-only` | — | — | — | `device` | the punching device would be admitted on an enrollment link only, which no direct path carries: it enrolls first |
| `punch-sessions-full` | — | — | — | `max` | this device runs `max` punches at once already; punch again later |
| `punch-no-candidate` | — | — | — | — | the request offers no address |
| `punch-no-socket-for` | — | — | — | `address`, `error` | this device has no link socket for the address offered |

A punch refused for an admission reason carries that refusal's detail
(next section), or `direct-refused-peer-entry`, `direct-off-policy`,
`direct-off-roles`, `direct-full`.

### Why a link did not come up, or ended (`down` of a link, and its causes)

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `down-links-in` | — | — | — | — | the device links in to this one (no endpoint to dial) |
| `down-standby-relay` | — | — | — | — | a standby relay, not needed now |
| `down-off` | — | — | — | — | its mode is off: it links when asked |
| `down-on-demand` | — | — | — | `idle_secs` | on demand and closed: it links on traffic or when the host is active |
| `down-dialling` | — | — | — | — | dialling |
| `dial-failed` | — | — | — | `retry_secs`; cause (`link-*`) | the last dial failed; dialled again after `retry_secs` |
| `peer-shutting-down` | — | — | — | — | the other device closed the link: it is shutting down |
| `offline` | — | — | — | — | this device is offline (`Links::set_online(false)`): it made no link and no attempt, and links again when it is back online (a watcher is told `Next::WhenOnline`) |
| `no-path` | — | — | — | `device` | every address kept for the remembered device failed, and no relay both devices use is linked; the device reaches this one when it dials this device's current address, or when both link to a relay (a watcher is told `Next::WaitingForAddress`) |
| `link-no-key` | — | — | — | `error` | this device has no usable link key |
| `link-tls` | — | — | — | `error` | the TLS handshake failed |
| `link-connect` | — | — | — | `error` | the connection could not be made |
| `link-unexpected-key` | — | — | — | `expected`, `presented` | the other device presented another key than the one expected |
| `link-closed-by-peer` | — | — | — | `text`, `reason`? | the other device closed or refused the link; `text` is its sentence (not reworded) |
| `link-closed-here` | — | — | — | `reason`; cause (the refusal) or `text` | this device closed or refused the link |
| `link-protocol` | — | — | — | `error` | the other device broke the link protocol |
| `link-timeout` | — | — | — | — | the exchange timed out |
| `link-io` | — | — | — | `error` | an I/O error |

### Why this device refused a link (cause of `link-closed-here`; the close sentence)

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `certificate-undecodable` | — | — | — | `error` | the certificate in the hello does not decode |
| `certificate-for-another-key` | — | — | — | `certificate`, `key` | the certificate is for another key than the handshake proved |
| `membership-undecodable` | — | — | — | `error` | a membership certificate in the hello does not decode |
| `membership-not-bound` | — | — | — | `certificate`, `error` | a membership is not shown by its certificate's key for this link (forged or replayed) |
| `binding-unavailable` | — | — | — | `error` | this device cannot bind its memberships to the link |
| `issuer-undecodable` | — | — | — | `error` | an issuer certificate in the hello does not decode |
| `key-revoked` | — | — | — | `key`, `namespace`, `version` | the key is revoked in the namespace |
| `issuer-revoked` | — | — | — | `issuer`, `namespace`, `version` | the certificate's issuer is revoked in the namespace |
| `root-collides` | — | — | — | `certificate`, `root`, `namespace` | the certificate chains to another root under a namespace this relay holds: the names collide |
| `not-expected-key` | — | — | — | `peer`, `expected`, `key` | this device expects another key for that peer |
| `not-expected-device` | — | — | — | `expected`, `devices` | this device expects another device here (`devices`: the ones proved, comma-separated) |
| `expected-device-unconfirmed` | — | — | — | `device`; cause (why not) | this device expects `device` and cannot confirm the peer is it; it links once it holds the device's namespace, or once its peer entry names the key (host term) |
| `role-may-not-link` | — | — | — | `namespace`, `version`, `role` | the namespace's link policy does not let this role link |
| `role-may-not-relay` | — | — | — | `namespace`, `version`, `role` | this device reaches others through the peer, and the policy does not let its role relay |
| `not-served-no-certificate` | — | — | — | `policy` (`listed`, `open`), `key`; cause `no-enrollment-link`? | a listed or open relay routes device names from certificates, and the hello carries none: enroll, or have the other device expect the key (host term) |
| `unrecognized-key` | — | — | — | `key`, `held`? (comma-separated); causes: why, `no-enrollment-link`? | the key is neither of a held namespace nor expected: enroll, or have the other device expect the key (host term) |
| `namespace-collides` | — | — | — | `namespace`, `bound_root`, `root` | the relay serves that namespace name for another root now |
| `quota-namespace-links` | — | — | — | `max`, `namespace`, `links` | the namespace's links at this relay are at its quota |
| `quota-links` | — | — | — | `max`, `links` | this relay's links of other namespaces are at its quota |
| `not-served-uncertified` | — | — | — | `device`, `namespace`, `own`?, `listed`?, `roots`? | the relay holds the namespace's trust context but no certificate in it, and does not serve it |
| `not-served-unlisted` | — | — | — | `listed`, `device`, `namespace`, `root`, `own`? | the namespace's root is not listed by this relay |
| `not-served-own` | — | — | — | `device`, `namespace`, `root`, `own`? | this relay serves its own namespaces only |
| `grant-ended` | — | — | — | `key`, `namespaces`, `folder`, `until`, `ended` (`expired`, `revoked`, `replaced`) | the last grant entry of a link to this key (ndn-link §8.7) ended — `folder` and `until` are those of the entry that ended last: the close sentence of a link it admitted, and a cause appended to the refusal of the key's next link; the inviter invites the person again |
| `grant-unmatched` | — | — | — | `key`, `namespaces`, `shown` | (appended to a not-served refusal) the key is granted a link as a person of `namespaces`, and the certificates it showed are of `shown`, none of them listed |
| `let-go` | — | — | — | `folder`, `record` | a members record of `folder` leaves this device's person out (ndn-link §8.8): the close sentence of the departure link — the inviter carried the record `record` to the person and closed the link — and the cause of `LinkState::Down` on both sides; the person asks whoever invited them to invite them again |
| `enrollment-links-full` | — | — | — | `links`, `from_source`, `max`, `max_per_source` | the relay's enrollment links are full; the device dials again by itself |
| `enrollment-possible` | — | — | — | `namespaces` | (appended to a not-served refusal) a device enrolls in these namespaces over this relay while its hello holds no certificate of another namespace |
| `path-not-taken` | — | — | — | `session` | the other device did not take the dialled direct path as one |
| `path-no-punch` | — | — | — | `session` | this device runs no such punch with the key (it ended) |
| `path-enrollment-only` | — | — | — | — | a direct path carries a full link only, and this device admits the peer on an enrollment link only |
| `direct-refused-peer-entry` | — | — | — | `peer` | this device's peer entry for `peer` turns direct paths off (host term) |
| `path-taken` | — | — | — | `session` | another path of the punch came up first |
| `link-exists` | — | — | — | — | a link between these two devices exists already |

### Why a certificate identifies nobody here (causes)

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `no-certificate` | — | — | — | — | the hello carries no certificate |
| `not-device-certificate` | — | — | — | `certificate`, `namespace`, `expected` | not a device certificate of the namespace: its name is not `<namespace>/<role>/<device>/KEY/<key-id>/<issuer>/<version>` (the role one component naming what the device does there, such as `member`). `certificate` is the name as received (control and invisible characters removed, at most 200 characters, `…` at the cut); `expected` is the shape under the namespace (`/home/<role>/<device>`). The sentence says the shape, the name received, and what to do: issue the device's certificate under that shape (ndn-link §7.1) |
| `certificate-expired` | — | — | — | `certificate` | outside its validity period: the device renews it (host term) |
| `certificate-unauthenticated` | — | — | — | `certificate`, `namespace` | not signed by a key of the namespace |
| `certificate-invalid` | — | — | — | `certificate`, `namespace`, `version`, `error` | does not validate in the held trust context |
| `certificate-chain-unknown` | — | — | — | `certificate` | its issuer chain was not sent and is not known here |
| `foreign-no-root` | — | — | — | `certificate` | of a namespace not held, and the hello carries no root to check it against |
| `foreign-root-no-namespace` | — | — | — | `root` | the root certificate names no namespace |
| `foreign-not-device-certificate` | — | — | — | `certificate`, `namespace`, `root`, `expected` | not a device certificate of its root's namespace: the same refusal, with the root certificate named (`root`, cleaned and shortened as `certificate` is); `expected` is the shape under that root's namespace |
| `foreign-root-invalid-namespace` | — | — | — | `root` | the root names no valid namespace |
| `foreign-root-expired` | — | — | — | `root` | the root certificate is outside its validity period |
| `foreign-certificate-invalid` | — | — | — | `certificate`, `root`, `error` | does not validate against its root |
| `foreign-chain-incomplete` | — | — | — | `certificate`, `root` | the hello does not carry the whole chain to its root |
| `namespace-not-held` | — | — | — | `namespaces` | the peer entry expects a device, and the certificates are of namespaces this device does not hold |

### Why a relay admits no enrollment link (cause `no-enrollment-link`)

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `no-enrollment-link` | — | — | — | causes (one per held namespace) | this relay admits no enrollment link either |
| `enrollment-links-off` | — | — | — | `namespace` | the namespace's link policy turns enrollment links off |
| `enrollment-no-ca` | — | — | — | `namespace` | its trust context names no CA to enroll at |
| `enrollment-role-may-not-relay` | — | — | — | `namespace`, `role` | its link policy does not let this relay's role relay |
| `enrollment-ca-no-open-code` | — | — | — | `namespace` | this device runs its CA but its role may not relay, no pairing code of it is open, and the peer's link key has no request pending made from a code (make a code, or enroll over a relay); checked for each packet of such an enrolment link, which is closed when it fails |
| `enrollment-no-certificate` | — | — | — | `namespace` | this relay holds no certificate in it |
| `enrollment-no-namespace` | — | — | — | — | this relay holds no namespace |

### Relays and serving (`detail` of a relay, `serve`)

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `relay-linked` | — | — | — | `cost` | linked; its routes have this cost |
| `relay-off` | — | — | — | — | its mode is off; it links when asked |
| `relay-down` | — | — | — | `standing_in`?; cause (last failure) | down, dialled again with backoff; `standing_in`: the relays standing in (none: this device is reached through no relay meanwhile) |
| `relay-chosen` | — | — | — | — | chosen; dialling |
| `relay-chosen-on-demand` | — | — | — | — | chosen; on demand, it links on traffic or when the host is active |
| `relay-down-not-needed` | — | — | — | `chosen`; cause (last failure) | down, and not needed while `chosen` more preferred relays are chosen |
| `relay-standby` | — | — | — | `chosen`, `count` | not needed: `chosen` more preferred relays are chosen (`count` wanted) |
| `serve-own` | — | — | — | — | this relay serves its own namespaces |
| `serve-listed` | — | — | — | `listed`, quotas? | its own namespaces and `listed` by root key |
| `serve-open` | — | — | — | quotas | every namespace, under quotas |

Quotas are the params `links_total`, `links_per_namespace`,
`interests_per_key` and `interests_per_namespace` (per second).

## Side routes

The side module (`/localhost/nfd/side/*`, local operators only, an ndn-rs
module that is not an NFD one) shows and bars what the forwarder's **side
table** does with channel frames: the routes it holds for them, its counters,
and the faces it refuses them from (the table is specified in
[channel.md §14](channel.md#14-the-forwarders-side-table)). Both verbs
require a signed command Interest. They are not trust-admin verbs and carry
no refusal **code**: a refusal is a ControlResponse with a status and a plain
sentence, which names what to do.

**What `/localhop` accepts.** The `/localhop/nfd` path is a neighbour's route
registration, as NFD's rib-manager serves it: `rib/register` and
`rib/unregister`, signed by a key the localhop trust anchors vouch for, and
nothing else. A name under `/localhost` or `/localhop` is answered `403`,
whoever signed: it is this host's own, and a route for it would take commands
from its management. A registrant may serve its certificate over the reverse path of
the command (a ReflexiveName `/rfx/<nonce>`); it is held unverified
([trust-context.md](trust-context.md) §6.5) and counts for the command only
when its chain reaches a localhop anchor. Every other module and verb (`side/*`, `faces/*`, `fib/*`,
`strategy/*`, `security/*`, and the rest) is the local operator's and is
answered `403` with a sentence that says it is not accepted over `/localhop`
and to send it on the node's local management socket (`/localhost/nfd`) as its
operator; the command never reaches its module, whoever signed it. The
trust-change verbs keep their own, more specific refusal
(`trust-change-over-localhop`, above). A signer a neighbour's anchors accept
to register routes can therefore not bar a link, read the channel routes or
change the forwarder.

| verb | parameters | answer |
|---|---|---|
| `side/list` | none | status text, read-only: the counters (routes, sinks, frames and octets in and out), the drops by reason (`unrouted`, `wrong_source`, `malformed`, `class_unsupported`, `quota`, `quarantined`, `sink_full`, `sink_error`), a `held_back` line (the frames a local sender was told `Full` for and keeps: not drops), a `stream_held` / `stream_stalled` / `stream_demoted` line (stream frames a link's stream lane waited for room for: not drops; those that waited the bound and were then routed; and the sinks that held the stream for the bound and are lossy for a penalty), the `UP` counters (`keeps`, `keeps_forwarded`, `unsubs`, `sinks_lapsed`), the side PIT's `query:` line (`breadcrumbs`, `queries`, `answers`, `rate_refused`, `pit_dup`, `pit_full`, `pit_face_full`, `pit_route_full`, `unmatched`, `late`), the installs refused by reason (`table_full`, `source_full`, `sink_cap`, `sink_face_full`, `source_mismatch`, `sink_is_source`, `quarantined`, `face_gone`, `not_carried`, `not_asked`), one line for each route (id in hex, source face, each sink with the time left before it lapses, frames, octets, age) and one for each barred face (the time left) |
| `side/quarantine` | `FaceId` (required); `ExpirationPeriod` in milliseconds (optional) | bars the face from sourcing channel frames; the answer is `face barred` or `bar lifted` with `FaceId` and `ExpirationPeriod` set to the length applied |
| `side/ring-attach` | `RingName` 0xB6 (the ring's Name TLV, 1 to 255 octets); `Secret` 0xB8 (32 octets); `RelaySecret` 0xBA (32); `RouteId` 0xBC (8 octets, big-endian); `MaxBytesPerSec` 0xBE (optional, at least 1), all in the command's ApplicationParameters | the forwarder reads the ring pair as a face and binds it to `RouteId` with the face the command arrived on as registrant; the answer is `FaceId` (the new face) and `RouteId`; only on a Linux build with the ring attacher, else 501 |
| `side/ring-detach` | `RouteId` (8 octets, big-endian) | ends the binding the registrant made, with its route, and removes the ring's face; the answer is `FaceId` and `RouteId`; the registrant's alone |

`side/quarantine` without `ExpirationPeriod` applies the face's next bar by
its history: 60 s, doubling for each repeat on the same face up to 1 h, and 60 s
again after an hour clean. A call while a bar is live changes nothing, not even
the history (one incident reported twice is one bar, not two doublings), and
the answer names what is left of the live bar. With a value the bar lasts that
long, at most 1 h (`ExpirationPeriod` is clamped to the longest bar and the
answer names the length applied, so no value bars a face for good), and keeps a
longer one the face already has; `0` lifts the bar and keeps the history. A
barred face has the channel frames it sends dropped and no route is installed
with it as the upstream face; the `Keep` and `Unsub` it sends for the routes it
is a sink of still count (its own sink management: the bar does not cut the
routes to it), and the NDN traffic over it goes on.

`side/ring-attach` and `side/ring-detach` are the operator's like the rest of
the module (a local operator by peer credentials without a signature, any other
face by a signature under a command trust anchor; never over `/localhop`), and
two rules narrow them without replacing that: the **registrant** of a binding
is the face the command arrived on (only a session Data labelled `RouteId` that
arrives from it installs the route, and only it may detach), and the **ring's
secret** (proved to the ring's owner, who proves the relay secret back) limits
which rings a command reaches. `Secret` and `RelaySecret` are sent in
ApplicationParameters and are in no name, log or `Debug` print. `ring-attach`
answers the management loop at once for a field or a table refusal and runs the
handshake with the ring's owner after, bounded to 1 s. [channel.md](channel.md)
§14.11 has the whole text; §13.12 item 73 the residual (an operator can bind an
id before its holder, and there is no operator detach).

| status | when | sentence says |
|---|---|---|
| 400 | `side/quarantine` names no `FaceId` (or 0) | to name the face to bar and where to find it (`faces/list`, `side/list`) |
| 400 | the `FaceId` is no face on this forwarder (a bar of length 0 is not refused) | the face is not on this forwarder; name one from `faces/list` |
| 403 | any `side/*` command arriving over `/localhop` (whoever signed it) | that it is not accepted over `/localhop`, and to send it on the local management socket as the node's operator |
| 404 | any other verb of the module | the verb is unknown |
| 400 | `side/ring-attach` or `side/ring-detach` lacks a field, a field has the wrong length, or the command arrived on no face | the field and its length, and to send the parameters in ApplicationParameters |
| 403 | `side/ring-attach`: the ring's owner declined (another uid, a wrong secret) | the owner's refusal as the forwarder maps it (by variant, never the owner's text), and who may attach |
| 404 | `side/ring-attach`: no ring of that name on this host; `side/ring-detach`: nothing is bound to the `RouteId` | that no such ring is served here, or that nothing is bound |
| 409 | the `RouteId`, the ring or the face is bound already; the ring's relay slot is taken by another forwarder; `side/ring-detach` of another face's binding | what is bound and by whom, and that only the registrant detaches |
| 429 | `side/ring-attach`: the forwarder reads its most rings (256, 64 for a registrant) or its descriptors are short (three quarters of its soft `RLIMIT_NOFILE`) | what to detach, or to raise the limit |
| 500 | `side/ring-attach`: another failure, an owner that did not answer in 1 s included | what failed and to try again or leave the ring unbound |
| 501 | `side/ring-attach`, `side/ring-detach`: this forwarder has no ring attacher (not Linux, or built without `spsc-shm`) | that it cannot read rings and that the channel then travels over its route |

## Invites

A device that runs CAs (one per namespace it is the root of, `[[ca]]`) makes
invites at runtime through three trust-admin verbs. Like the approval verbs,
they are accepted only from a local operator on the management socket, never
over `/localhop`. Each CA keeps its invites durably in its own directory
(`<ca dir>/invites/`). The record holds a hash of the token, never the token,
so invites survive a restart. Every change is recorded before it takes
effect.

| verb | ControlParameters | success (status text, JSON) |
|---|---|---|
| `ca/invite-create` | `Uri`: `ndn_cert::InviteRequest` `{role, ttl_secs?, device?}`; `Name`?: the CA's namespace or prefix | `ndn_cert::CreatedInvite` `{id, ca, namespace, role, scope, created_secs, expires_secs?, device?, created_by, state, token, link}`. This is the only time the token is shown. |
| `ca/invite-list` | `Name`?: one CA (absent: every CA) | `[ndn_cert::CaInviteListing]` `[{ca, namespace, invites: [InviteEntry]}]`: outstanding invites, and those ended in the last 30 days, oldest first, with no token |
| `ca/invite-withdraw` | `Uri`: the invite id; `Name`?: the CA | the withdrawn `ndn_cert::InviteEntry` |

An `InviteEntry` is `{id, role?, scope?, created_secs, expires_secs?,
device?, created_by?, state, ended_secs?, redeemed_for?, pairing?,
approval_only?}`. `state` is
`outstanding`, `expired`, `redeemed` or `withdrawn`. `pairing` marks a pairing
code's invite: `{hint, mode}`, the hex hint token and `token` or
`token-then-approval` (see Pairing codes). `approval_only` (`true`, absent
otherwise) marks an admin or node invite: `invite-create` makes one for
either role, and it only lets the device open a request under that role for
an admin to approve. `device` is a hint: the
invitee's default device name, not a constraint. A request that names no CA
goes to the device's only CA. Changes are announced on the trust stream as
`invite-created`, `invite-withdrawn` and `invite-redeemed` (see
Notifications).

Every invite redeems only under its own scope `/<ns>/<role>`, by the `token`
challenge and beside an admin's approval (`device-approval`) alike, and a
refused invite is not spent. An invite that needs an approval (an
approval-only invite, or a pairing code whose mode is
`token-then-approval`) is refused by the `token` challenge alone; only
`device-approval` redeems it. A request that redeems an invite records its
id and suggested device (`ca/list-approvals`, Approvals).

Params are strings. Lists are `, `-separated.

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `invite-no-ca` | 404 | no | use-other-device | — | this device runs no CA, so it makes no invites |
| `invite-several-cas` | 400 | no | fix-request | `namespaces`, `count` | this device runs several CAs and the request names none: name the namespace |
| `invite-ca-unknown` | 404 | no | fix-request | `requested`, `namespaces` | this device runs no CA of the namespace (or prefix) asked |
| `invite-request-invalid` | 400 | no | fix-request | `error` | the `Uri` of `invite-create` is not an invite request |
| `missing-parameter` | 400 | no | fix-request | `operation`, `parameter` (`Uri`), `expects` | `invite-create` without a request, or `invite-withdraw` without an id |
| `invite-role-unknown` | 400 | no | fix-request | `role` | not a role of the namespace layout |
| `invite-role-needs-approval` | 400 | no | fix-request | `role`, `namespace` | `ca/pair-make` only: a pairing code never enrols an admin; make an (approval-only) admin invite |
| `invite-expiry-invalid` | 400 | no | fix-request | `ttl_secs` | the lifetime is zero, or beyond what a time can hold |
| `invite-device-invalid` | 400 | no | fix-request | `device`, `error` | the suggested device name is not a device name |
| `invite-unknown` | 404 | no | fix-request | `id` | this CA holds no invite with this id |
| `invite-already-redeemed` | 409 | no | none | `id`, `ended_secs`, `redeemed_for`? | nothing to withdraw (revoke the device it admitted instead) |
| `invite-already-withdrawn` | 409 | no | none | `id`, `ended_secs` | withdrawn already |
| `invite-not-recorded` | 500 | yes | fix-local | `error` | the CA could not record the change, so nothing changed |
| `invite-not-made` | 500 | yes | fix-local | `error` | no random token could be drawn |

When the CA's `token` challenge refuses a token, its NDNCERT denial text
starts with a stable code followed by `: ` (`ndn_cert::TokenDenial`, read
back with `TokenDenial::of_reason`). The codes are `invite-missing`,
`invite-unknown`, `invite-redeemed`, `invite-withdrawn`, `invite-expired`,
`invite-out-of-scope`, `invite-needs-approval` (the invite admits only beside
an admin's approval) and `invite-not-recorded`. `device-approval` leads its
invite refusals with the same codes. The enrolling device reports
such a denial as `invite-refused` (Trust-admin verbs), with the denial in
`error`.

## Issued certificates

`ca/issued-list` lists the certificates each CA of a device issued: the
members of each namespace as its root device knows them. Like the invite
verbs it is a trust-admin verb, accepted only from a local operator on the
management socket, never over `/localhop`. It lists what the running CA
holds: the record in its own directory (`<ca dir>/issued/`,
`<ca dir>/revoked/`), loaded when it starts and written before every
issuance and revocation takes effect. The CA's own certificate and those
of earlier CAs of its identity are not listed. The states are judged
against the trust context the device holds for exactly the CA's namespace;
with none held (none adopted, or its stored version could not be read at
start) the verb refuses `context-not-held`, naming the namespace: it never
judges against an empty context or a parent namespace's, where a key a
version revokes would read as valid.

| verb | ControlParameters | success (status text, JSON) |
|---|---|---|
| `ca/issued-list` | `Name`?: one CA, by namespace or prefix (absent: every CA) | `[ndn_cert::CaIssuedListing]` `[{ca, namespace, certificates: [IssuedEntry]}]`, one entry per key with its `state`, CAs in the order the device runs them |

An `IssuedEntry` is `{certificate, key, identity, role?, device?,
valid_from, valid_until, state}`, one entry per key:

- `certificate`: the key's newest certificate (the latest NotAfter); `key`:
  the key it certifies (`<identity>/KEY/<id>`); `identity`: the key name
  without `KEY/<id>`.
- `role` and `device`: the identity's role (`admin`, `member`, `node`,
  `guest`) and device name, when the identity follows the namespace's role
  layout `/<ns>/<role>/<device>`; absent otherwise.
- `valid_from`, `valid_until`: the newest certificate's validity period,
  ISO 8601 basic, UTC (`20261017T120000Z`).
- `state`: the key's one state (`ndn_cert::devices::DeviceState`), an object
  tagged by its own `state` field, decided by the first rule that holds. Each
  carries the signed value it was judged by (instants in ms since the Unix
  epoch); the device's clock only places now against them:

  | `state` | fields | decided by |
  |---|---|---|
  | `revoked` | `by`: `{kind: "version", version, lost_at?}` | a revocation of the key, its newest certificate or a key on its issuer chain (the CA's key, the namespace root's) in the newest held trust-context version: only a version revokes, as only a version ends a key's authority over Data. `lost_at` (ms since the Unix epoch, absent when not stated): when the owner said the key was lost, as the version's cut of the key records it (trust-context.md §3.3.12 CutLostAt), signed with the cut; display data only, absent for a key revoked through its issuer chain |
  | `ca-revoked` | `held_before` | the CA's own revocation record revokes the certificate or any certificate of the key (NDNCERT `REVOKE`, signed by the key's holder or the CA key, or the CA's operator), and no version does: the CA no longer serves or renews it, but validators never read that record, so its Data stays accepted until `end-keys` revokes it. The record carries no instant, so `held_before` is the key's first NotBefore (its cut re-admits nothing it signed) |
  | `replaced` | `by` (the newer key), `enrolled`, `held_before` | the CA certified a newer key for the same device, whose NotBefore `enrolled` has come |
  | `key-to-end` | `lapsed_at`, `held_before` | the newest NotAfter passed and the held version lists the role in `DataRequiresCut`: its Data fails closed until `end-keys` revokes it |
  | `lapsed` | `at` | the newest NotAfter passed and the role is not in `DataRequiresCut`: its Data stays accepted, nothing to end |
  | `renewing` | `until`, `last_failure`? | a role the CA renews, in the last third of the newest certificate's validity |
  | `valid` | `until` | none of the above |

  `ca-revoked`, `replaced` and `key-to-end` are exactly the keys `end-keys`
  ends: on the root device it derives them from the same record (the CA's
  store and revocation record, the held version) by the same rule
  (`ndn_cert::devices::revoked_here`). There is no `revoked` boolean;
  `state` says it.

Certificates are ordered by state (valid, renewing, key to end, revoked at
the CA only, replaced, lapsed, revoked), then device name, then the newest
first NotBefore first,
then by key name. A renewed device keeps one entry: renewal re-certifies the
same key.

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `issued-no-ca` | 404 | no | use-other-device | — | this device runs no CA, so it issued no certificates |
| `issued-ca-unknown` | 404 | no | fix-request | `requested`, `namespaces` | this device runs no CA of the namespace (or prefix) asked |
| `context-not-held` | 404 | no | adopt | `namespace` | the device holds no trust context of exactly the CA's namespace, so no state is judged |
| `devices-context-unreadable` | 500 | no | fix-local | `namespace`, `file`, `error`, `why`? | the devices list (`ndn_namespace::devices::list`, a library call, served by no verb): the newest held trust-context version cannot be read, or (`why` `not-proven`) it is newer than the held version and not signed by one of its anchors, so nothing is judged against it or an older one |

## Running a CA (library)

A device that holds a namespace runs its CA through the library
`ndn_namespace::ca_host`, on any engine: `PreparedCa::prepare` checks the
configuration, loads the CA identity (`/<ns>/CA` from the PIB, or an
ephemeral demo key), opens its store and checks the stated policy against
the namespace's newest stored trust context; `PreparedCa::start` adds the
CA's own face and the route for its prefix; `CaHost::stop` withdraws both.
Everything that can refuse refuses in `prepare`, before anything serves. These
refusals are `TrustRefusal`s that never cross the wire: a host reports them
when its CA does not start (a forwarder does not start). `ndn_config`'s
`CaTomlConfig::host_config` refuses a `[ca]` entry the same way, in the words
of its keys.

A running namespace CA fails closed on a narrowing: once the trust context
version the device holds is newer than the one the CA started under and
advertises another approval policy (enrollment hint) than the CA runs with,
every challenge a new request runs is refused before it begins, with the
sentence of `ca-policy-disagrees` as the CA's refusal (NDNCERT error info),
so no invite is redeemed and no approval request recorded. NEW itself is
answered (it commits nothing). Renewals (the CA's built-in challenge) and
request status continue. The host starts the CA again with a configuration
that agrees.

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `ca-prefix-ends-in-ca` | 400 | no | fix-local | `prefix`, `parent` | the CA prefix ends in `/CA`, which the CA appends itself; `parent` is the prefix to use |
| `ca-lifetime-zero` | 400 | no | fix-local | `what` (`cert-validity`, `approval-request-ttl`), `role`? | a lifetime of 0: certificates already expired, or approval requests that expire at once |
| `ca-identity-missing` | 404 | no | fix-local | `identity`, `location`, `error`? | the CA's signing identity is not on this device: no PIB, no CA certificate, or its key is not held |
| `ca-identity-invalid` | 409 | no | fix-local | `identity`, `certificate`?, `why` (`unreadable`, `other-identity`, `not-valid-now`, `key-mismatch`, `no-issuer`, `issuer-not-anchor`, `unsigned`, `bad-signature`, `anchor-not-valid-now`) | the CA certificate cannot sign for the CA |
| `ca-store-unreadable` | 500 | no | fix-local | `what` (`ca-store`, `invites`, `approvals`, `contexts`), `location`?, `error` | the CA's durable state or the stored trust contexts cannot be read |
| `ca-policy-disagrees` | 409 | no | fix-local | `namespace`, `version`, `advertised`, `running`? | the stated approval policy, link policy or relays disagree with the namespace's trust context (at prepare), or a newer held version advertises another approval policy than the running CA's (new requests) |
| `namespace-policy-refused` | 400 | no | fix-local | `error` | the stated policy itself is refused (an unknown role, a relay without endpoint or key) |
| `ca-config-invalid` | 400 | no | fix-local | `key`, `error` | a configuration value cannot be used: a name that does not parse, an unknown role or challenge, a challenge without its secret, a store given to an ephemeral CA |
| `ca-needs-trust-contexts` | 500 | no | fix-local | `prefix` | the CA offers device-approval, which validates admin devices' decisions under the node's trust contexts, but the engine has no security manager |
| `ca-not-started` | 500 | no | fix-local | `prefix`, `error` | the CA could not be built from what was prepared |

## Pairing codes

A device running a namespace's CA makes pairing codes through
`ndn_namespace::pair::ca::Pairing` (`CaHost::pairing`): `make`, `list`,
`withdraw`. A code is `/<ns>/CA <contact> <20 or 36 words>`; its record
`/<ns>/CA/32=hint/<T>` is answered CA-signed while it is open and with a
signed gone mark once used, withdrawn or past its expiry. The CA keeps the
code as an invite (`pairing` set): the hash of its enrolment token, the hint
token, the expiry, the mode, the suggested device and the CA device's own link
hint (so an open code survives the CA's restart or move on the same PIB, its
record still naming the link), never the code's secret.
A code is made only when the namespace's trust context confirms every pairing
(the role in the approval roles, with an invite required): the joiner then
opens a `device-approval` request redeeming the token, and the person approves
on the CA's device. That request is pending until the code's expiry at the
latest (recorded with it, `ApprovalRecord::code_until`), together with the
fingerprint of the joiner's link key its CHALLENGE carried (authenticated to
the session that redeemed the code, not signed by the request key)
(`link-fingerprint`, `ApprovalRecord::link_fingerprint`): past it,
`approve` refuses it `pair-request-expired` (make a new code; they pair
again). For a self-certifying namespace the record carries its shortest
lineage (`PairLineage`), so the joiner adopts with no network, as an
introduction does; `make` refuses `lineage-too-long` when that lineage (the
versions carried before the presented one, not the namespace's version count)
is over 16 versions or 24 KiB. The CA device's links ask `Pairing::lists_hint`
(whether a name is exactly the record of a code still listed, open or ended,
within the 30 days ended invites are kept: first contacts reach only those, so
an ended code's signed reason reaches the joiner), `Pairing::code_open_for`
(a code of exactly this namespace is open) and `Pairing::code_requests_for`
(every request made from a code that recorded the link key: its link stays
admitted, to their status names and the CA's own key and certificates (what validates
them), and, unless denied, their polls and keys' names,
while one is pending or for 240 s after its decision). A stored link hint that does not read is refused at the
CA (`ca-store-unreadable`): the record is not answered without it.
`[ca.pairing]` bounds it (`ttl_minutes` 1–60, default 5;
`open_max` 4; `new_per_minute` 30; `sessions_per_code` 3). `approval_minutes`
is within how long of its approval a device that came with a code or another
invite fetches its certificate (default: `[ca] approval_request_ttl_days`).

`pair-lan-only` is a warning carried beside a made code, never a refusal. The
joiner's codes are reported by the device that reads a code. When the CA
refuses a request over a limit, its NDNCERT denial text starts with
`pair-busy: `. The CA also answers `invite-role-needs-approval` (admin),
`invite-expiry-invalid`, `invite-device-invalid`, `invite-not-recorded`,
`invite-not-made`, `ca-needs-trust-contexts` (no stored context) and
`ca-store-unreadable` (the newest context, or a version its lineage needs) and
`lineage-too-long` at `make`.

The CA side's one pairing verb is a trust-admin verb like the invite verbs (a
local operator on the management socket, recorded as the code's maker):

| verb | ControlParameters | success (status text, JSON) |
|---|---|---|
| `ca/pair-make` | `Uri`?: `ndn_cert::PairCodeRequest` `{role?, device?, ttl_secs?}` (`role`: `member`, `guest` or `node`, each only where the trust context confirms it, else `pair-needs-confirmation`; `admin` is `invite-role-needs-approval`; absent: a member, the CA's lifetime); `Name`?: the CA's namespace or prefix | `ndn_cert::MadePairCode` `{id, ca, namespace, code, contact, until_secs, role, mode, warnings}`; `warnings` holds `pair-lan-only` refusals as JSON. This is the only time the code is shown. The request the code opens is listed by `ca/list-approvals` with its `role`, so the person approving sees `node` for a node code. |

A made code is a CA invite with `pairing` set (`{hint, mode, link?}`), so it is listed
by `ca/invite-list` and withdrawn by `ca/invite-withdraw` (an unknown id is
`invite-unknown`); there is no pairing-only list or withdraw verb, and
`ca/pair-list` and `ca/pair-withdraw` are unknown verbs. A request to
`pair-make` that does not read is `invite-request-invalid`; a node that runs no
CA answers `invite-no-ca`.

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `pair-busy` | 409 | yes | retry-later | `limit` (`per-minute`, `per-code`), `max`, `retry_after_secs`? | the CA's requests by pairing code in the last minute, or the requesting devices of this code, are at their bound |
| `pair-too-many-open` | 409 | no | fix-request | `open`, `max` | as many codes as the CA keeps are open: withdraw one or let it expire |
| `pair-no-contact` | 409 | no | fix-local | `namespace`, `error`? | no relay can be reached by address (a DNS name is resolved when the code is made) and the device has no candidate of its own: add a relay, or pair on the same network |
| `pair-lan-only` | 409 | no | fix-local | `namespace`, `contact` | warning: no relay is advertised, so the code carries this device's own address and works only on its network |
| `pair-needs-confirmation` | 409 | no | fix-local | `namespace`, `version`, `advertised` | the trust context does not confirm pairings (role in approval roles, invite required): no code is made; state it in `[ca]` and publish a new version |
| `pair-no-namespace` | 404 | no | fix-local | `prefix` | a demo CA (not `/<ns>/CA` certified by the root) makes no codes |
| `pair-not-a-pairing-code` | 400 | no | fix-request | `device` | the code names a device, not `/<ns>/CA`: an invitation to a space, for joining |
| `pair-code-unreadable` | 400 | no | fix-request | `error` | the code does not read (a mistyped word, address or name, or words missing), or its first contact is no address: nothing was dialled |
| `pair-contact-unknown` | 403 | no | get-invite | `contact`, `namespace` | the code's first contact is neither a relay the trust context lists with its key nor the CA device's address the record names: nothing to dial by an expected key |
| `pair-unreachable` | 504 | yes | retry-later | `contact`, `tries`? | the first contact did not answer, or no record came back (a code that ended still answers its signed reason while the CA lists it: `pair-used`, `pair-withdrawn`, `pair-expired`) |
| `pair-endpoint-invalid` | 400 | no | fix-local | `endpoints`? (the joiner's own check), `error` | a node's join would advertise an endpoint no device can dial (a wildcard its links did not resolve, port 0, a multicast, broadcast or IPv4-mapped address, a repeat) or more than 8; or the CA could not read its endpoints or verify them under the request key. Nothing was opened and the code is not used: fix where the link socket listens |
| `pair-endpoint-not-a-node` | 403 | no | fix-request | `error` | the CA took endpoints only from a node's key (`/<ns>/node/<device>`): pair by a node code. Nothing was opened |
| `pair-endpoint-no-namespace` | 409 | no | use-other-device | `error` | the CA is no namespace's CA and records no node's endpoints: pair with the namespace's own CA. Nothing was opened |
| `pair-hint-damaged` | 403 | yes | retry-later | `check` (`name`, `parse`, `signature`), `error`? | the record's name, content or signature failed: damage or an impostor |
| `pair-anchor-mismatch` | 403 | no | fix-request | `namespace` | the anchor's keyed fingerprint differs from the code's: a wrong code, or not the device that made it |
| `pair-ca-not-certified` | 403 | no | use-other-device | `certificate`, `why` (`issuer`, `expired`, `revoked`, `name`) | the CA certificate in the record is not issued by the anchor, expired or revoked |
| `pair-expired` | 403 | no | get-invite | `until` | the code's expiry passed: make a new one |
| `pair-used` | 403 | no | get-invite | `ended_secs`?, `redeemed_for`? | the code was used already |
| `pair-withdrawn` | 403 | no | get-invite | — | the code was withdrawn on the CA's device |
| `pair-already-member` | 409 | no | none | `namespace`, `identity` | this device is a member of the namespace already |
| `pair-namespace-conflict` | 409 | no | use-other-device | `namespace`, `held_fingerprint`, `code_fingerprint` | the namespace is held here under another anchor |

## Data inspection

`security/data-inspect` says what a device's own validator makes of the
Data under a name. The device fetches it like any app on it: one Interest
(CanBePrefix, not MustBeFresh) through its forwarder, so its content store
answers when it holds one and the FIB forwards it otherwise. It validates
the Data that answered with its validator — dispatched to the held trust
context whose namespace covers the name — walking the certificate chain to
a trust anchor and fetching the certificates it misses. The verdict is the
one Data gets ([trust-context.md](trust-context.md) §6.3): no validity
period is compared with the clock, and a revoked signer's Data is valid
where the key's revocation cut accepts it. The fetch and the
validation share the time the command gives. Read only, but the device
expresses Interests and fetches certificates on the caller's behalf, so the
verb is no public read: it goes through the command gate (a local operator
on the management socket, or a command signed by a key the command trust
anchors vouch for). Answered deferred.

| verb | ControlParameters | success (status text, JSON) |
|---|---|---|
| `security/data-inspect` | Name: the Data's name or a prefix of it; ExpirationPeriod?: how long to wait for the Data and its certificates, in milliseconds (absent: 4000; at most 60000) | `ndn_cert::report::DataInspection` |

```json
{
  "name": "/home/bob/photos/1/v=3/seg=0",
  "signature_type": "Ed25519",
  "signer": "/home/bob/member/phone/KEY/%01",
  "signed_at": "20261019T120000Z",
  "content_type": "Blob",
  "freshness_ms": 10000,
  "content_bytes": 4096,
  "valid_from": null,
  "valid_until": null,
  "namespace": "/home/bob",
  "verdict": "valid",
  "detail": { "code": "data-valid", "params": { "signer": "/home/bob/member/phone/KEY/%01", "namespace": "/home/bob" }, "text": "…" },
  "chain": ["/home/bob/member/phone/KEY/%01", "/home/bob/KEY/root"]
}
```

| field | type | meaning |
|---|---|---|
| `name` | string | the name of the Data that answered (the name asked for when the forwarder refused the Data) |
| `signature_type` | string | `Ed25519`, `EcdsaSha256`, `RsaSha256`, `HmacSha256`, `DigestSha256`, `DigestBlake3`, `Blake3Keyed`, or the SignatureType code in decimal; empty when the forwarder refused the Data |
| `signer` | string? | the KeyLocator name: the key (or certificate) that signed it |
| `signed_at` | string? | the SignatureTime, ISO 8601 basic UTC, when the signature carries one |
| `content_type` | string | `Blob`, `Link`, `Key`, `Nack`, `Manifest`, `PrefixAnn`, or the ContentType code in decimal; empty when the forwarder refused the Data |
| `freshness_ms` | integer? | the FreshnessPeriod |
| `content_bytes` | integer | the length of the Content |
| `valid_from`, `valid_until` | string? | a certificate's ValidityPeriod, ISO 8601 basic UTC; absent for Data that is no certificate, and for a bound the certificate does not set |
| `namespace` | string? | the held trust context whose namespace covers the name (the longest): the trusted prefix that vouches for it; absent when none covers it |
| `verdict` | string | `valid`, `invalid`, `pending` (a certificate on the chain could not be had in time), `unchecked` (the device validates nothing); a client reads an unknown value as unknown |
| `detail` | detail | why the verdict (codes below) |
| `chain` | list of string | the signing keys the validation walked, the signer's first, ending at the trust anchor; empty unless the chain was walked to its end |

A Data the device's forwarder refuses (its pipeline validates Data from
other devices) never reaches the inspection: the answer then carries only
the name asked for, the trusted prefix, and the refusal (`data-refused`);
the verdict is `invalid` for a final refusal and `pending` for
`unverifiable`. Data from a program face (an in-process producer, shared
memory, a Unix socket of the daemon's user, root or a `program_groups` member) is not validated
on the way, so the verdict is the inspection's own; Data from a TCP or UDP face, or from the
Unix socket of any other user, is validated even to a loopback address (trust-context.md §6.6).

| code | where | params | meaning |
|---|---|---|---|
| `data-valid` | `DataInspection.detail` | `signer`, `namespace`?; `cut_key`?, `cut_tips`? | the signature verifies and the chain reaches a trust anchor (verdict `valid`) |
| `data-packet-only` | 〃 | `signer`, `namespace`? | the signer's key is revoked, and the trust context lists this Data among what it signed before it was lost (trust-context.md §3.3.15; verdict `valid`): this packet counts, nothing else of the key does |
| `data-digest-only` | 〃 | — | the Data carries a matching SHA-256 digest: intact, but no signer vouches for it (verdict `valid`) |
| `data-invalid` | 〃 | `error`; `cut_key`?, `cut_tips`? | the Data fails validation: bad signature, revoked key, a signer the trust context does not authorize, an untrusted root, an expired certificate (verdict `invalid`) |
| `data-refused` | 〃 | `refusal` (`chain`, `revoked`, `bad-signature`, `schema`, `untrusted-root`, `context`, `unverifiable`), `final` (`true`/`false`) | the device's forwarder refused the Data that answered, so it was not kept to inspect (verdict `invalid`, or `pending` when not final) |
| `data-chain-incomplete` | 〃 | `certificate`? (the first one missing), `manifest`? (the first manifest packet missing), `timeout_ms`; `cut_key`?, `cut_tips`? | a certificate on the chain, or a packet of the manifest of the signer's cut, could not be had in time (verdict `pending`) |
| `data-unchecked` | 〃 | — | the device validates nothing: validation is disabled (verdict `unchecked`) |

`cut_key` and `cut_tips` are set on those three codes (not on `data-refused`,
`data-packet-only`, `data-digest-only` or `data-unchecked`) when the Data names its signer's key
(KeyLocator) and the trust context covering its name holds a revocation cut
for that key that names tips (trust-context.md §3.3.12): `cut_key` is the
key, `cut_tips` its tips as `<log prefix> seq=<n> digest=<hex>` joined by
`, ` (the digest is the SHA-256 of the tip entry's signed region, in the
cut's canonical order). They are told whatever the verdict, of what the cut
accepts and what it refuses alike: the verdict is one packet's, and below a
tip it rests on the tip's name rule (a packet below a tip is accepted by name
when the key verifies it). Binding the bytes below a tip to the tip is the
data layer's chain test, which one packet does not show, so a `valid`
verdict of a Data below a tip does not say the data layer keeps it. A cut
without tips (ranges and a manifest) sets neither.

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `data-not-found` | 504 | yes | retry-later | `name`, `timeout_ms`, `nack`? (`no-route`, `congestion`, `duplicate`, `not-yet`, `unspecified`, or the NackReason code), `error`? | nothing under the name reached the device in time: no Data in its content store, none from the network |
| `missing-parameter` | 400 | no | fix-request | `operation` = `data-inspect`, `parameter` = `Name`, `expects` | no name was given |

## Root-device operations (library)

New versions of a namespace's trust context are signed where its root (or a
recovery kit) is unlocked — an operator's CLI, an app's admin screen — never
inside the running device, which holds public keys only. These operations
are the library `ndn_namespace::root`, called in process; they are no
management verbs, and their refusals never cross the wire. A refusal is a
`ndn_namespace::root::RootError`: a `TrustRefusal` with one of the codes
below, plus the failure underneath as its error source (a host that shows
error chains shows it, one that words codes ignores it).

| operation | library | does |
|---|---|---|
| init | `root::init::init` | a new namespace: its root in the chosen root store, its CA and admin identity, version 1 |
| revoke | `root::revoke::plan`, `revoke` | version `N+1` revoking the keys a device identity, key or certificate name designates, with the revocation cut of a key when one is given (trust-context.md §3.3.12): a cut file bounded no later than the loss time the owner gives, with its key digest and its manifest or its tips (a cut with ranges needs its manifest; a cut of tips alone needs none), whose left-out entries are reported |
| end keys | `root::end_keys::pending`, `pending_all`, `plan`, `end` | the keys to end — lapsed keys of a role listed in DataRequiresCut and keys replaced by a newer key of their device — and one version `N+1` revoking every one of them that has a cut bounded at its end (trust-context.md §5.3); never a key without a cut |
| readmit | `root::readmit::plan`, `readmit` | version `N+1` adding exact versions (full names ending in their implicit digest) to the revocation cut of a revoked key; a cut of tips takes them too, below a tip, at it and above it (an exact entry exempts the packet from the data layer's chain test); only a name a range decides or an exact entry lists already is left out, none left is `nothing-to-sign` |
| recovery kits | `root::kit::create`, `list`, `check`, `revoke` | a recovery key listed as a recovery anchor by `N+1` (24 words, a sealed file, a key on a second YubiKey); the kits held; a kit opened against the held version; `N+1` without it |
| recover | `root::recover::recover` | a replacement device becomes the root device with a kit: `N+1` signed by the kit, `N+2` by the new root, both carrying every revocation cut but those it drops (orphans, names outside the key's log), and a cut for a key it newly revokes when one is given; on the operator's confirmation, the new CA certifies again every key revoked with a cut, from a certificate of it the PIB holds whose public key has the cut's key digest, so its in-cut Data keeps a chain |
| recertify | `root::recover::recertify` | the new CA certifies the keys revoked with a cut that it has not certified yet, from certificates given or held in the PIB whose public key has the cut's key digest (the recovery's re-certification, run again once the missing certificates are found or the operator confirms) |
| root key | `root::key::open`, `HeldRoots::status`, `move_to` | where each root key lives; moving one to another store |
| schema | `root::schema::load`, `view`, `Adopted::explain`, `root_of`, `plan_update`, `update` | the held schema as data; why a key may sign a name; `N+1` carrying the current generated schema |
| data requires cut | `root::schema::parse_data_requires_cut`, `plan_data_requires_cut`, `set_data_requires_cut` (`ndn_cert::bump_context_data_requires_cut`) | version `N+1` changing only the roles listed in DataRequiresCut (trust-context.md §3.3.13; CLI `ndn-fwd schema data-requires-cut <role>[,<role>…]` or `none`, printing `data_requires_cut = <before> -> <after>`); a bad role name is `root-bad-request` (`role`, `error`), the same set as held `nothing-to-sign` |

**Keys to end ride with any root operation.** `revoke`, `readmit`, `kit::create`,
`kit::revoke`, `schema::update` and `set_data_requires_cut` take an
`end_keys::Ending` — made only by `end_keys::plan` (or `Ending::none()`), bound
to the namespace and held version it was planned against — and sign it into
their one version `N+1` (`ndn_cert::KeysToEnd` on every `bump_context_*`, and
the recovery anchor functions); `end_keys::end` is the revocation path with no
key of its own. Their outcomes return it as `ended`; a version not taken names
its keys in the param `ended`. An ending planned against another version is
refused before the root unlocks (`cut-refused`, `part` `ending`: plan the keys
to end again, or sign without them); so is an ending cut whose manifest cannot
be stored. A revocation's own cut decides its key; a key it names without a
cut of its own keeps the ending's cut. The root's secret is asked naming the
keys ended (`SecretPurpose::SignVersion { change, ending }`). The operation's
own `nothing-to-sign` is decided first: an ending never makes an otherwise
empty operation sign. A re-admission into a key no revocation names (an
orphan cut) is `readmit-no-cut`.

**Person encryption key.** `root::enc` keeps the person's X25519 encryption
key (trust-context.md §3.3.14). Every version that revokes a key — `revoke`,
`end_keys::end`, `readmit`, kit and schema versions, and recovery — rotates
it in that same version; a builder given none refuses
`enc-rotation-required`. The root device makes and certifies the new key,
seals the grants, signs, hands over, then publishes; grants it could not
publish wait in `<pib>/enc/outbox/` for the next start. `schema update` lists
the first key; before it, no key or grant is made (`enc-schema-outdated`).
The root daemon renews the certificates of the person key and of the escrow
key at start and on its timer, each in the last third of its validity, with
the CA key only and no new version. At
each start and after each rotation a catch-up pass grants the current key to
admin and member devices that lack it; after a recovery that includes the
devices named by the certificates the trust context holds, which are not
re-paired. `escrow-unsupported-kit`, `escrow-exists`, `enc-delivery-role`
and `enc-schema-outdated` are `RootError` codes, and so is
`escrow-grants-missing`: a recovery with an escrow kit that keeps, and could
fetch over its routes, no grant of the current person key sealed to the
escrow key, or not the escrow key's certificate (params `namespace`,
`escrow`, `missing`); nothing is signed, and the person connects to a node
that keeps the namespace's encryption packets and recovers again.

**Namespaces.** A PIB can hold the roots of several namespaces, one root store
each. Every operation acts on one namespace and changes only its root, held
version and kits: the namespace the host names, else the only one whose root
the PIB holds — several and none named is `several-namespaces` (listing
them), one named whose root is not held is `other-namespace-root`. A
revocation acts on the namespace covering the name (the longest whose root
is held; one named must be that one, `revoke-other-namespace`), and so does
revoking a kit when no namespace is named. A recovery is refused only where
the PIB holds the root of that namespace (`already-root-device`); the roots
of others stay beside the recovered one.

**Plan, then secrets.** Each operation first checks whatever needs no key
(this is the root device, what the name designates, nothing to sign, the
running device uses the same PIB); a host may show the plan before going on.
Only then are secrets asked, through the host's `root::SecretSource`, with
what they are for as data (`SecretRequest { kind, purpose, confirm }`;
`confirm`: a new secret, ask twice). The library never reads a terminal or a
file for a secret; a secret is dropped (zeroed) after its one use and never
goes to the running device, which receives only the signed version.

**Hand-over.** The host's `root::RunningDevice` reaches the device that uses
the PIB; a daemon over its management socket is
`root::daemon::MgmtDevice`, the one implementation `ndn-fwd` and `ndn-tui`
share (it answers the `device-*` codes below, and keeps a refusal the daemon
answered coded, its sentence in the host's words). The library refuses a
device of another PIB (`device-other-pib`), hands each signed version over
with the retry and undo rules of `ndn_namespace::admin::hand_over`, and keeps
the version in the PIB for the device's next start when none runs. A
recovery needs the device running (`device-not-running`): it refreshes the
namespace by name first, so the recovery starts from the newest version (the
`newest-*` codes).

**Collections make ready.** Before an operation revokes a device key of the
person (`revoke`, `end-keys`, any operation that carries keys to end, and a
recovery), it tells the program that keeps the
person's shared collections, through `RunningDevice::collections`: each such
key with the digest of its public key, if a certificate is held, and the time
the version will say it was lost (`CutLostAt`), and the certificate of the
encryption key the version lists. Called after that key is made and certified
and before the root's secret is asked for (in a recovery: before the kit signs `N+1`). It answers,
key by key, the full names that stay readable (`pol` and `acl` versions,
trust-context.md §3.3.12), which are added to the key's cut, with the digest
of the public key that signed them; a name a cut may not list, a key not
revoked here or another public key is `cut-refused`. The host shows the person
what would be lost; its refusal is the operation's, and nothing is signed.
After every call `collections_done` says once whether the version was signed
and may be in force: `false` when it was refused, given up while the secret
was asked for, or not taken by the running device. `MgmtDevice` keeps no
collections and answers none.

**Suspect before revoking.** A lost device's key is first marked suspected
on the devices that validate its packets: `Validator::suspect(key, since)` on
the engine's validator, with `ndn_security::SuspectMarks` attached over the
PIB's `ndn_namespace::PibSuspectStore` (`<pib>/suspect/`; an unreadable marks
file fails the host's start). From then on the key's packets are refused but
for Data this device first verified before the mark; `unsuspect` lifts it.
With no data layer, `revoke` issues a cut that keeps nothing, and
`SuspectMarks::cut_candidates` lists by full name what the owner may re-admit
later (`readmit`). These are library calls, no management verbs; their
refusals are next-step.md §6's (trust-context.md §6.7).

Params are strings. Names are NDN URIs, `pib` and `path` filesystem paths,
`namespaces` (and `namespace` where it lists those held) comma-separated
URIs, `secret` one of `root-passphrase`, `root-pin`, `kit-passphrase`,
`kit-pin`, `kit-words`, `store` a root store kind (`os-keyring`,
`sealed-file`, `yubikey-piv`, `file`), `error` the underlying failure's
text. A refusal that wraps another names it in `cause` and carries its
params too; a param shown `?` is set only when it applies.

| code | status | retry | next | params | meaning |
|---|---|---|---|---|---|
| `pib-unreadable` | 500 | no | fix-local | `pib` | the key storage could not be opened |
| `root-local-failure` | 500 | no | fix-local | `error` | a local failure (storage, encoding, crypto) stopped the operation |
| `not-root-device` | 409 | no | use-other-device | `pib`, `operation` | the PIB holds no namespace root: `operation` is done on the root device |
| `no-longer-root` | 409 | no | use-other-device | `key`, `namespace`, `version` | the PIB's root is no anchor of the held version (the namespace was recovered elsewhere) |
| `namespace-not-held` | 404 | no | adopt | `namespace`, `pib`? | no trust context of the namespace is held |
| `no-namespace-held` | 404 | no | adopt | `pib` | no trust context is held at all |
| `several-namespaces` | 400 | no | fix-request | `namespaces`, `count`, `pib`? | several roots (or held contexts) and none named: name the namespace |
| `other-namespace-root` | 409 | no | fix-request | `pib`, `namespace` (held), `requested`, `operation`? | the PIB holds the roots of other namespaces only |
| `root-bad-request` | 400 | no | fix-request | `error` | a name does not fit the namespace's role layout, or a needed part of the request is missing |
| `secret-unavailable` | 400 | no | provide-secret | `secret`? | the host could give no secret (none entered, entries differ, no way to ask) |
| `secret-needed` | 400 | no | provide-secret | `secret`, `key`, `store`, `location` | the root store needs a secret that was not given |
| `wrong-secret` | 403 | no | provide-secret | `secret`, `path` | the secret does not open the sealed root or kit |
| `bad-recovery-words` | 400 | no | provide-secret | `error` | the recovery words are not text, have an unknown word or fail their checksum |
| `keychain-unreachable` | 500 | yes | fix-local | `reason`, `key`? | no OS keychain is reachable in this session (on Linux: no Secret Service on the session D-Bus); a host without a login session keeps its keys with `--key-store file` |
| `no-default-root-store` | 400 | no | fix-request | `reason` | no root store chosen, and the default (the OS keychain) is not reachable: choose one |
| `root-keychain-entry-missing` | 500 | no | fix-local | `service`, `account`, `path` | the OS keychain lost the entry that seals the root |
| `keychain-locked` | 500 | yes | fix-local | `key` or `pib`, `reason` | the OS keychain sealing the key (or root), or needed by the PIB, is locked: unlock it (log in, or unlock the login keyring), then start again |
| `keychain-denied` | 403 | no | fix-local | `key` or `pib`, `reason` | the keychain refused this program the key: allow it in the keychain's access list |
| `keychain-entry-missing` | 500 | no | enroll | `key`, `service`, `account` | the keychain holds no entry for the PIB key: the keychain was reset, or the PIB was moved or copied (entries are bound to the PIB's canonical path); enroll the device again and revoke the old key |
| `keychain-entry-malformed` | 500 | no | fix-local | `key` (or `path` for a root), `service`, `account`, `reason` | the keychain holds an entry for the key or root that this PIB did not write (not a secret in the expected form, or several entries match): remove or repair that entry, or enroll again; it is never read as another secret |
| `key-store-inconsistent` | 500 | no | fix-local | `key` | the key or secret has a custody record and a plaintext file: a move into the keychain did not finish; `key protect <key>` (a key) or `key protect --all` (a secret) finishes it |
| `key-store-not-built` | 500 | no | fix-local | `key` or `pib` | the key (or the PIB's store for new keys) is the OS keychain and this program has no keychain |
| `key-store-unknown` | 500 | no | fix-local | `key`, `kind` | the key's custody record names a key store this build does not know |
| `key-store-wrong-key` | 500 | no | enroll | `key` | the key opened through the keychain is not the one its record names (the sealed file or the entry was replaced) |
| `no-default-key-store` | 400 | no | fix-local | `pib`, `reason` | a new key or secret, with no store recorded for new keys (`<pib>/custody.toml new_keys`) and no keychain reachable: record one (`ndn-fwd key store file --pib <pib>`, or `--key-store file` on init/recover) or start a keychain |
| `token-in-use` | 409 | no | fix-request | `serial`, `holds` | the token holds the key a new one must not share a token with (the root, or the kit used) |
| `slot-in-use` | 409 | no | fix-request | `serial`, `slot`, `state` | generating in that slot would destroy the key it holds (or may hold) |
| `root-store-not-built` | 500 | no | use-other-device | `store`, `feature` | this build has no support for that root store |
| `token-failed` | 500 | yes | fix-local | `error` | the hardware token failed |
| `kit-token-too-old` | 400 | no | fix-request | `firmware` | the token's firmware cannot hold a recovery kit |
| `root-store-failed` | 500 | no | fix-local | `error` | the root store is unusable (descriptor, wrong key, storage) |
| `root-store-unmovable` | 400 | no | fix-request | `from`, `to`, `reason` | the root cannot be moved to that store |
| `root-not-unlocked` | 403 | no | provide-secret | cause | the root did not unlock; nothing was signed |
| `already-initialized` | 409 | no | fix-request | `namespace`, `pib`, `what` | the namespace is initialized in this PIB already; its root is replaced only when forced |
| `namespace-policy-refused` | 400 | no | fix-local | `error` | the stated namespace policy (enrollment, links, relays) is refused |
| `revoke-outside-namespace` | 400 | no | fix-request | `name`, `namespace` (held), `operation`? | the name (or recovery key) is outside every namespace whose root the PIB holds |
| `revoke-other-namespace` | 400 | no | fix-request | `name`, `namespace`, `requested` | the name is in `namespace`, not the one named |
| `revoke-namespace-ca` | 403 | no | fix-request | `name`, `namespace` | the name is the namespace CA's: devices are revoked one by one |
| `revoke-none-issued` | 404 | no | fix-request | `pib`, `name` | the namespace CA issued no certificate under that device name |
| `revoke-refused` | 403 | no | fix-request | `name`, `error` | the key may not be revoked (not of the namespace, or it covers an anchor) |
| `nothing-to-sign` | 409 | no | none | `version` | the held version has everything asked already |
| `cut-refused` | 400 | no | fix-request | `key`, `error`, `why`; for `why`: `revoking` (`, `-separated), `version`, or `name` and `log`; `held_before` and `lost` (`after-loss`, ms since the epoch); `reason` (`manifest-incomplete`); `namespace` and `version` (`orphan-cut`) | the revocation cut is refused, `why`: `unbounded` (the cut file carries no time bound: say when the device was lost and make the cut again), `after-loss` (bounded later than the loss time answered, or, for `end-keys`, later than the key's end, given as `lost`), `no-key-digest` (made by a tool that predates it) or `no-manifest` (the cut has ranges and no manifest; a cut that names tips alone needs none), `manifest-incomplete` (the cut names a manifest and the file's manifest packets do not form the whole tree its CutManifest names: a node missing, a packet that does not decode or does not match its digest), `duplicate` (two cuts for one key), `orphan-cut` (its key is not revoked), `not-ending` (`end-keys`: the cut's key is no unrevoked lapsed or replaced key); or its key is not one this version newly revokes (`revoking`: the keys it does revoke), or the held `version` revokes that key already, or it lists a `name` (a range prefix, an exact name or a tip's log prefix) outside the key's device log `log`, other than an exact full name under the namespace's `32=pol` or `32=acl` (trust-context.md §3.3.12 rule 6); in a recovery also a cut while the old root is destroyed (nothing is revoked). A cut is added only in the version that revokes its key; single versions are re-admitted with readmit |
| `readmit-no-cut` | 409 | no | fix-request | `key`, `namespace`, `version` | the held version holds no revocation cut for the key: a key not yet revoked is revoked with a cut first; a key revoked without one has none to add to (a cut is added only with its key's revocation), so its Data stays refused |
| `readmit-refused` | 400 | no | fix-request | `key`, `name`, `log`, `error` | a name to re-admit is not a full name ending in its implicit digest (32 octets), or is not under the key's device log `log` (`<device>/32=log`) |
| `not-a-kit` | 400 | no | fix-request | `path`, `reason` | the file is not a recovery kit |
| `kit-other-namespace` | 400 | no | fix-request | `kit`, `namespace`, `path`? | the kit recovers another namespace |
| `kit-not-an-anchor` | 403 | no | fix-request | `key`, `namespace`, `version` | the kit's key is no recovery anchor of the held version |
| `not-a-recovery-kit` | 404 | no | fix-request | `key`, `namespace`, `version` | the key named is no recovery kit of the held version |
| `kit-file-exists` | 409 | no | fix-request | `path` | a file exists where the new kit would be written |
| `kit-not-added` | 409 | no | other | cause, `removed`? | the kit was made but no version listing it was signed or taken: nothing changed, the kit file written was removed |
| `signer-not-an-anchor` | 403 | no | use-other-device | `key`, `namespace`, `version` | the signing key is no anchor of the held version |
| `already-root-device` | 409 | no | use-other-device | `pib`, `namespace`, `store` | a recovery into a PIB holding that namespace's root already |
| `ca-present` | 409 | no | use-other-device | `path` | a recovery into a PIB holding a CA identity of the namespace |
| `loss-time-missing` | 400 | no | fix-request | — | a recovery told which devices are in the person's hand and not when the computer was lost, by which they are told from a thief's |
| `device-not-offered` | 409 | no | fix-request | `key` | a recovery told that this device is in the person's hand, which isn't one of those the device offered for the time of the loss, or any when the newest version came from the endpoints given or the kit alone |
| `device-store-mismatch` | 409 | no | fix-request | `namespace`, `version`, `pib`, `stored`? | the running device holds `version` but its PIB stores another one (`stored`) or none |
| `held-context-invalid` | 500 | no | fix-local | `namespace`, `version` | the stored version does not verify under its own anchors |
| `newest-behind` | 409 | yes | refresh | `namespace`, `held_version`, `detail`; cause | a newer version exists than the one held: a recovery from it would fork the namespace |
| `newest-unconfirmed` | 504 | yes | retry-later | `namespace`, `held_version`, `detail`; cause — or, holding none, `namespace`, `v_kit`, `written_secs`, `confirmed`?; cause | nothing answered: whether the held version is the newest is unknown (the person may vouch for it, `from_held`); holding none, recovering from a file kit's own copy (`v_kit`, written at `written_secs`, shown with `ndn_cert::kit_written_date`) needs the person's yes to exactly that version (`RecoverFrom::NetworkElseKit { kit_copy: Some(v_kit) }`, ndn-fwd `--kit-copy`; `confirmed`: the other version said yes to): it replaces newer changes and the devices pair again |
| `kit-names-no-namespace` | 400 | no | fix-request | `format` | a word kit names no namespace, and none was given: enter the namespace line printed on the kit sheet |
| `kit-needs-anchor-link` | 400 | no | fix-request | `namespace`, `format` | the device holds none of a namespace whose name does not certify it: nothing a kit (words or file) carries beside its sealed key can authenticate it. Adopt the namespace with its anchor link first (from another of your devices or a member), then recover |
| `kit-alone-needs-file-kit` | 504 | yes | retry-later | `namespace`, `format`; cause | nothing of the namespace answered and a word (or YubiKey) kit carries no version to recover from: connect this device to the Hub or another device, then retry |
| `kit-without-lineage` | 504 | yes | retry-later | `namespace`; cause | nothing answered and the kit file carries no copy of the namespace (made before kits carried one): connect this device to the Hub or another device, then retry; refresh the kit file from a device when there is one |
| `kit-newer-than-network` | 409 | yes | use-other-device | `namespace`, `v_kit`, `newest` | what answered, or the version this device holds, is older than the kit's own copy (it is behind, or withholds the newest): the kit's version is the floor; recover through another device or the Hub (a device holding an older version forgets it first to use the kit's copy) |
| `newest-not-reached` | 504 | yes | use-other-device | `namespace`, `offered`, `source`, `error` | a namespace not held answered with its version 1 and a newest version `offered`, then did not deliver it (stalling or withholding): something answered, so no recovery from the kit's own copy is offered; retry, or through another device |
| `kit-line-diverged` | 409 | no | recover-again | `namespace`, `v_kit`, `jumped_to`, `offered` | a device recovered from a kit's own copy met another line of the namespace at a refresh (told as the `kit-line-diverged` event, never answered to a request): recover again from the network |
| `recover-on-root-device` | 409 | no | none | `namespace` | the device holds the namespace's root: nothing to recover |
| `newest-failed` | 504 | yes | retry-later | `namespace`, `held_version`, `detail`; cause | the newest version could not be fetched |
| `newest-not-held` | 404 | no | adopt | `namespace` | the device holds no version and there is no expected fingerprint to adopt one with |
| `newest-not-adopted` | 403 | no | adopt | `namespace`, `status_code`, `reason` | adopting with the kit's expected fingerprint was refused |
| `device-not-running` | 409 | yes | fix-local | `address`, `error` | no device runs where the operation needs one |
| `device-unreachable` | 403 | no | fix-local | `address`, `pib`, `error` | the running device cannot be used (permissions) |
| `device-pib-unknown` | 500 | yes | retry-later | `address`, `error` | the running device did not say which PIB it uses |
| `device-other-pib` | 409 | no | fix-request | `address`, `device_pib`, `pib` | the running device uses another PIB than the one worked on: a version made here must not go there |
| `device-failed` | 500 | yes | retry-later | `address`, `error`, `status_code`?, `reason`? | an exchange with the running device failed (`status_code`, `reason`: a refresh it refused) |
| `hand-over-refused` | 409 | no | other | `version`, `status_code`, `device_code`, `reason` | the running device answered that it did not take the version (`device_code`: its refusal's code) |
| `hand-over-unreadable` | 500 | no | wait | `version`, `error`, `answer` | the device's answer could not be read; it may have taken the version |
| `hand-over-failed` | 504 | yes | wait | `version`, `failure` | handing the version over failed without an answer; it may still be taken |
| `hand-over-unanswered` | 504 | yes | wait | `version`, `waits` | the device never answered; it may still take the version |
| `version-not-stored` | 500 | no | fix-local | `error` | no device runs, and the version could not be kept for its next start |
| `version-not-taken` | 409 | no | other | `version`, `held_version`; cause; the operation's, as for `hand-over-unknown` | the signed version was not taken: nothing changed (what was made for it is undone) |
| `hand-over-unknown` | 504 | yes | wait | `version`, `held_version`; cause; the operation's: `keys` and `name` (revoke, and `lost` with a cut: the loss time signed into it, RFC 3339), `key` and `names` (readmit), `key` (kit), `namespace` (schema), `root_key`, `ca_key`, `device_key`, `pib` (recover); `ended` (`, `-separated) when the version also ends keys to end (end keys: `ended` alone) | whether the device took the version is not known; it may still. Asking again once it is idle settles it (a revocation with a cut: with exactly that `lost` as `--lost`, so the same version is signed) |
| `schema-not-generated` | 500 | no | fix-local | `namespace`, `error` | the namespace's schema could not be generated |
| `schema-narrowing` | 409 | no | fix-request | `namespace`, `version`, `what` (`rules`, `link`, `relays`), `removed` (`; `-separated) | the update narrows what devices may do; it is signed only with consent to narrow |
| `schema-unreadable` | 500 | no | fix-local | `blob`, `format` (`lvs`, `native`), `error` | a schema blob of the held context cannot be read (one of the blobs of a schema view) |
| `no-context-governs` | 404 | no | adopt | `name` | no held trust context governs the name |

The key-custody codes (`keychain-locked` through `no-default-key-store`
above, and `keychain-unreachable` for a PIB key) answer a PIB key or secret
kept by the OS keychain that did not open (at start, at a CA host's start,
or in a verb such as `security/identity-generate`, `safebag-import`,
`key-delete`), or a PIB whose store for new keys cannot be used (`pib`
instead of `key`; the words then name "the PIB {pib}"). Their words are
the refusal's own (`KeyStoreRefusal`'s Display, carried by
`ndn_cert::report::key_store_refusal`), so a caller that keeps only the
text still says why and what to do; {subject} is the key or secret, or
"the PIB {pib}":

| code | words |
|---|---|
| `keychain-locked` | {subject} needs the OS keychain, which is locked ({reason}): unlock it (log in to the desktop session, or unlock the login keyring), then start again |
| `keychain-unreachable` | no OS keychain is reachable ({reason}) for {subject}; on Linux start a Secret Service (gnome-keyring, KeePassXC) on the session D-Bus. A device that runs without a login session keeps its keys in files (`ndn-fwd key store file --pib <dir>`) |
| `keychain-denied` | the keychain refused this program access to {subject} ({reason}): allow this program in the keychain's access list |
| `keychain-entry-missing` | the keychain holds no entry {service}/{account} for {subject}: the keychain was reset, or this PIB was moved or copied from another user or machine. It cannot be opened; enroll this device again (and revoke the old key from an admin device) |
| `keychain-entry-malformed` | the keychain entry {service}/{account} for {subject} is not one this PIB wrote ({reason}): remove or repair that entry in the keychain, or enroll this device again |
| `key-store-inconsistent` | {key} was being moved into the keychain and the move did not finish: run `key protect {key}` (a secret: `key protect --all`) to finish it |
| `key-store-not-built` | {key} is kept in the OS keychain, which this program cannot reach: open this PIB with a program that can (ndn-fwd built with OS keychain support) — for a PIB: the PIB {pib} keeps its keys in the OS keychain, which this program cannot reach: open it with a program that can, or record `ndn-fwd key store file --pib {pib}` for new keys |
| `key-store-unknown` | {key} is kept by a key store of kind {kind}, which this build does not know: open this PIB with the build that made it |
| `key-store-wrong-key` | {key} opened through the keychain is not the key its record names: the sealed file or the keychain entry was replaced; enroll this device again |
| `no-default-key-store` | the PIB {pib} records no store for new keys and no OS keychain is reachable ({reason}): record one with `ndn-fwd key store file --pib {pib}` (or `--key-store file` on init/recover) — keys readable by every program of this user — or start a keychain |
| `root-keychain-entry-missing` | the OS keychain holds no entry {service}/{account} for the sealed root key: the keychain was reset or this PIB was copied from another user or machine; nothing can open {path} without that entry |

A keychain entry is bound to the PIB's canonical path, so moving or copying
the PIB directory gives `keychain-entry-missing` for every sealed key
(`root-keychain-entry-missing` for an `os-keyring` root). Custody, the
sealing and what it does not protect: personal-namespace.md §2.

## Notifications

A client follows what changes on a device — approvals arriving and decided,
invites, the trust-context versions it keeps, its membership in each trusted
prefix (adopted, enrolled, renewed, revoked, root changed), its requests for
an admin's approval ending, renewals failing, links, routes — by subscribing
to three change-notification streams instead of polling the listing verbs.
There is one trust stream: every trust change of the device, whatever made
it, is one event on it. The JSON types are `ndn_cert::report::TrustEvent`,
`ndn_mgmt_wire::events::LinkEvent` and `ndn_mgmt_wire::events::RibEvent`; the
daemon side is `ndn_mgmt::MgmtEvents` (and, for the routes, `ndn_mgmt`'s own
stream of the RIB), the client side `ndn_ipc::events`.

### Streams

| Stream | Prefix | Events |
|---|---|---|
| trust | `/localhost/nfd/security/notifications` | approvals and invites at this node's CAs; trust-context versions, memberships, requests ended, renewals failed of this node |
| links | `/localhost/nfd/links/notifications` | link states |
| rib | `/localhost/nfd/rib/notifications` | routes registered and unregistered through `rib/register` and `rib/unregister`; routes that came up on a face that reaches off the host, however they got in; events lost |

Each is an NFD-style notification stream: event number `N` is the Data
`<prefix>/seq=N` (SequenceNumber name component), unsigned
(`DigestSha256`), its content one JSON object. A subscriber sends a
`MustBeFresh` Interest for `<prefix>/seq=N`; the daemon answers at once when
it holds event `N`, else holds the Interest for its lifetime (at most 60 s)
until event `N` is published. An unanswered Interest is sent again for the
same `N`.

Sources of the trust stream, in one daemon: the device's own changes
(`ndn_namespace::Participant::events`, forwarded from the trust-admin
backend's `TrustAdminMgmtBackend::trust_events`), and each CA it runs (its
approval store's and invite store's observers and its issuance observer,
`CaState::set_issued_observer`, publish directly). Each
change is published once, by the code that made it: a version kept is told
by the keeping (whichever way it came), an enrollment by the installation of
its certificate, a request ended by what ended it (the CA's answer, its
expiry, a failed issuance). A version is stored in the PIB before its
`context-updated` is published, so a subscriber on the same host (a
host built on `ndn-namespace` follows trust contexts this way, without polling the PIB)
reads the stored version once on the event; a version the daemon could
not store is not there, and the next event or resync brings the
subscriber up to date.

Sources and kinds of the rib stream. `register` and `unregister`
(`{"kind":"register","face_id":N,"origin":O,"name":"/prefix"}`) tell a
registration made through `rib/register` or `rib/unregister`, on any face.
`route-up` (`{"kind":"route-up","face_id":N,"name":"/prefix"}`) tells a route
that now puts face `N` into the forwarder's FIB at `/prefix` and did not
before — `ndn_engine::Rib::route_events`, which the engine publishes for
every route that gets into the FIB by the RIB, whatever installed it (a
link layer, configuration, a routing protocol, a registration); a route
already there, one removed, and one written to the FIB directly are not
told. Only a route on a face that reaches off the host (a link, a
tunnel, a radio: a face kind whose scope is not always local,
`ForwarderEngine::face_reaches_off_host`) is a `route-up`; a local
application's or a management socket's route is not, the filter an embedded
app's connection applies too. `routes-missed`
(`{"kind":"routes-missed"}`) tells the daemon's feed of the RIB fell
behind and lost some: any route may have come up. The stream is
the host's: it is served under `/localhost` (the forwarder answers no
remote face for a `/localhost` name) and under no `/localhop` name. This
is the stream `ndn_app::IpcConnection::routes` follows, so the data layer
on a daemon announces its sync group when a link for it comes up
([heap.md](heap.md) §7.7, "Face up"); the client
takes the resync of its first request as the stream's number to follow
from and a later one as lost events. The `register`/`unregister`
events were a text line before this stream was JSON like the others;
nothing read them.

### Sequence numbers, ring and resync

- Events are numbered consecutively. A stream's first event of a daemon run
  is numbered after the run's start time in microseconds, so numbers never
  repeat across restarts.
- The daemon keeps the newest 100 events of each stream.
- When a subscriber asks for an event the stream does not hold — dropped
  from the ring, from an earlier run (below this run's start), or beyond the
  next one — the daemon answers, at the requested name,
  `{"kind":"resync","next":N}`: the subscriber lists the state again
  through the management verbs, then asks for event `N`. Events published
  between the resync and the listing are delivered again; every event
  carries a state, so applying one twice is harmless.
- A new subscriber asks for event `0` and starts with a resync.
- Inside the daemon, a source that falls far behind (a few hundred events)
  loses the oldest; the stream logs how many. A subscriber cannot tell this
  gap from a quiet period, which is why the listing verbs stay the state of
  record and a resync re-reads them.

`ndn_ipc::events::EventSubscription::<TrustEvent | LinkEvent>` does this:
`next()` yields `Notice::Event { seq, event }` in order or
`Notice::Resync { next }`. A long-poll holds its management connection's
receive lock, so a subscription uses a connection of its own
(`EventSubscription::connect(socket)`), not the one commands are sent on.

An app embedding the library (ndn-mobile) gets the same events from
`Participant::events` without a stream; its membership watch
(`watch_memberships`) hands on the `membership-changed` events with the
same fields.

### Event objects

Every object has a `"kind"`. A kind's fields are only ever added (a client
ignores fields it does not know); a change of meaning takes a new kind, and
a client skips kinds it does not know (`Unknown` in the Rust types). Enum
values a client does not know read as `unknown`. Optional fields (`?`) are
absent when empty. Names are NDN URIs; times ISO 8601 UTC.

Trust stream:

| `kind` | Fields | When |
|---|---|---|
| `approval-requested` | `ca`, `request`, `role`? | a device asked a CA of this node for an admin's approval |
| `approval-decided` | `ca`, `request`, `decision`: `approved` \| `denied` | a request at a CA of this node was decided (here or by an admin device); `denied` after `approved`: the approval was withdrawn before anything was certified |
| `invite-created` | `ca`, `id`, `role`? | a CA of this node made an invite |
| `invite-withdrawn` | `ca`, `id` | an invite was withdrawn before it was used |
| `invite-redeemed` | `ca`, `id`, `role`? | a device redeemed an invite |
| `certificate-issued` | `ca`, `certificate`, `role`? | a CA of this node issued a certificate (by invite, on an admin's approval, or a renewal) |
| `context-updated` | `namespace`, `held_version`?, `version`, `how`: `adopt` \| `refresh` \| `update` \| `sync`, `revoked`? | this node now holds `version` of the namespace's trust context |
| `membership-changed` | `namespace`, `relation`, `change`, `version`, `key`?, `revoked`?, `replaced_version`?, `valid_until`?, `request`? | this node's membership in the namespace changed |
| `enrollment-ended` | `namespace`, `identity`, `request`, `state`: `denied` \| `expired` \| `failed` | this node's request for an admin's approval ended without a certificate |
| `renewal-failed` | `key`, `state`: `refused` \| `failed`, `code`? | a renewal of this node's certificate failed; the current one stays in use until it expires |
| `context-forgotten` | `namespace`, `cause`: `forgotten` \| `replaced` | this node no longer trusts what it held of the namespace: forgotten, or another line took its place after the person's yes; a host keeping its own copy of the node's trust contexts drops it |
| `other-line` | `namespace`, `held`, `offered` (a version of the other line, 0: not known now) | there are two lines of the namespace: its owner recovered in a way this node can't check, or somebody has their old key. What is held stays in force and nothing of the other counts. Once a start; the person asks the owner, compares the fingerprint, and a new code of theirs settles it ([trust-context.md](trust-context.md) §4.5.3, §5.2) |
| `kit-line-diverged` | `namespace`, `v_kit`, `jumped_to`, `offered`, `code` = `kit-line-diverged` | this node recovered the namespace from a kit's own copy (`v_kit`, signing `jumped_to`) and a refresh met another line of it, serving `offered`: recover again from the network (next step recover-again); told at each refresh while the mark stands |
| `kit-refresh-due` | `namespace`, `version`, `removed` (key names) | the root device took `version`, which removes keys (a revocation, a rotation, a recovery, a kit removed): kit files made before it carry a stale copy of the namespace; the host prompts the person to refresh them (`ndn_cert::refresh_file_kit`). Versions that only add keys need none |

Fields:

- `ca`: the CA's prefix. `request`: the request id (`ca/list-approvals`,
  `security/enroll-status`). `id`: the invite id (`ca/invite-list`).
  `role`: the role the key asks for, the invite grants or the certificate
  certifies, when it follows the namespace layout.
- `certificate-issued`: `certificate` is the issued certificate's name
  (`<key>/NDNCERT/<version>`); the CA serves it, so it is no secret. It is
  told once the CA recorded it; who it certifies and its validity are read
  through `ca/issued-list`. An approval's certificate is issued when the
  device next asks after the decision, so it follows `approval-decided`.
- `context-updated`: `held_version` is the version held before (absent for
  a namespace new to the node). `how`: `adopt` — from an anchor link
  (`security/context-adopt`, on the way to an enrollment, or an app's
  envelope); `refresh` — fetched from upstream (`security/context-refresh`
  or the periodic check); `update` — handed over by a tool that signed it on
  this device (`security/context-update`: a revocation, a recovery kit, a
  recovery, a schema update); `sync` — pushed over the namespace's sync
  group. `revoked`: the key or certificate names the new version revokes
  that the held one did not. One event per version kept: the versions a
  refresh walked through to reach the newest are stored and served, not
  told; a version refused, or one no newer than the held one, is not told.
- `membership-changed` (always after the `context-updated` of the same
  version when a version caused it): `relation` after the change:
  `following` \| `member` \| `owner` (as `security/memberships`).
  `change`:

  | `change` | When | Fields set |
  |---|---|---|
  | `adopted` | the namespace's trust context was adopted: the node follows it | — |
  | `enrolled` | the node holds a certificate in the namespace now | `key`, `valid_until`; `request` when the enrollment waited for an admin's approval |
  | `renewed` | a certificate of the node's key in the namespace was renewed | `key`, `valid_until` |
  | `revoked` | a version revokes the chain of the key the node signs the namespace's Data with | `key`, `revoked` (the key or certificate name on the chain) |
  | `root-changed` | another root signs the namespace (a recovery); adding or removing a recovery kit is no root change | `replaced_version` |

  `version` is the version of the trust context held after the change.
- `enrollment-ended`: `identity` is the identity asked for. An approved
  request ends in `membership-changed` `enrolled` (with `request`, which
  `enroll-status` lists as `issued` by then), not
  here. `denied` / `expired` delete the request's key; `failed`: approved
  but the certificate could not be kept, or the request could not go on.
  Why: `security/enroll-status`.
- `renewal-failed`: `refused` — the CA refused, renewing again does not
  help; `failed` — it may work later and is retried. `code`: the detail
  code `security/renew` reports for it.

Links stream:

| `kind` | Fields | When |
|---|---|---|
| `link-changed` | `label`, `key`? (hex fingerprint), `device`?, `paths` (kinds up: `direct` \| `link` \| `relay`), `direct` (direct-path state), `mode`?, `relay`? (relay state), `asleep`, `down`? (its `links/list` code) | a link appeared or its state changed: its state now |
| `link-gone` | `label`, `key`? | a link is no longer listed |

The daemon reads its links each second and publishes the links whose state
changed; timers, counters, addresses and texts are not events (`links/list`).

### What is never carried, and why the streams are not gated

The streams are served to every local face: the forwarder answers every
Interest for a name with the same Data (PIT aggregation, the content store),
so a producer cannot keep one local subscriber's events from another. They
therefore carry only identifiers and states — never a verification code, an
invite token, a key or device name of a pending request at a CA, a denial's
reason or any other free text, an approver's identity, a refusal's words or
any secret. A client words each event itself from its kind and fields and
reads the details through the verbs gated to local trust administrators:
`ca/list-approvals` (who asks, the code), `security/enroll-status` (why a
request ended), `ca/invite-list`, `ca/issued-list`, `security/memberships`,
`links/list`, and `security/identity-status` / `security/context-refresh`
for the versions held.
