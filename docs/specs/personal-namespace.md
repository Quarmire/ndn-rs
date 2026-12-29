# Personal namespace: trust, enrollment and links — design

Status: **draft for review**. Scope: how an owner creates, grows, repairs and
shares a personal NDN namespace. Every flow is defined headless (CLI + mobile
FFI) first; the TUI is a thin skin over the same calls.

This document is the design. The bytes on the wire are specified normatively
in separate specs (index: [README.md](README.md)):
[ndn-link.md](ndn-link.md) (QUIC links, §9),
[trust-context.md](trust-context.md) (the trust context, §3, §4),
[ndncert-extensions.md](ndncert-extensions.md) (approval, renewal, invites; F2, F10),
[trust-envelope.md](trust-envelope.md) (`ndn-trust://` envelopes),
[recovery-kit.md](recovery-kit.md) (F7, F8) and
[local-refusal.md](local-refusal.md) (NackReason 170–176).
Where this document and a spec disagree on wire detail, the spec governs.

There is no "network" to "join". A device **adopts** the namespace's trust
context (it accepts Data under `/<ns>` signed by keys chaining to the
namespace root, under the namespace's schema) and, to produce, **enrolls**
(gets a certificate for its key under `/<ns>/<role>/<device>` from the
namespace's CA). Reaching other devices is a separate matter: forwarders form
**links** (faces) to other forwarders, a **relay** is a forwarder at a
reachable address others link to, and **routes** say which prefixes go over
which links (§9).

Terms used throughout:

| Term | Meaning |
|---|---|
| namespace | a name prefix `/<ns>` owned by a root key |
| self-certifying namespace | `/user/<hash>`: a person's namespace named by its genesis root key (`<hash>` = SHA-256 of that Ed25519 key, name component type `0xA1`), followed by name alone (F1; trust-context.md §4.5) |
| root device | the device that creates the namespace's root and CA (`ndn-fwd init`) |
| trust context | the root-signed statement of the namespace's anchors and rules |
| adopt | accept a namespace's trust context (`ndn-fwd adopt`) |
| enroll | obtain a certificate under the namespace (`ndn-fwd enroll`) |
| invite | a one-time token plus a pointer to the trust context |
| link | a face between two forwarders |
| relay | a forwarder at a reachable address others link to (role `node`) |
| route | which prefixes go over which links |

## 1. Principles

1. **Flows before surfaces.** A flow is done when it works from `ndn-fwd` /
   FFI end to end, with a two-process test. Presentation comes after.
2. **Support, don't decide.** Where reasonable owners differ (recovery kit
   format, where they keep copies), the system offers every supported option
   and the owner picks. No option is pre-selected by the library.
3. **One root of authority.** The owner's root key signs the trust context.
   Everything else — CA, admins, members, relays — holds a delegated key
   whose authority the root can withdraw by bumping the context.
4. **Names carry roles.** Authorization is expressed in names so the trust
   schema can check it without new mechanism. Owners never write the schema;
   it is generated (§4).
5. **Nothing is adopted silently.** Every trust decision is a TOFU check
   against an expected fingerprint (QR / short code), the name of a
   self-certifying namespace (which is its genesis root's fingerprint), or
   a signature chain to the adopted root.

## 2. Actors and where keys live

| Actor | Name | Key | Lives on | Online? |
|---|---|---|---|---|
| Root | `/<ns>/KEY/<k>` (`root` from `init`, a fresh id after a recovery) | Ed25519 (P-256 on a YubiKey), root-signed self cert | root device (owner's choice of store) | rarely needed |
| Recovery key | `/<ns>/KEY/r<hex>` | separate key, self-signed anchor marked a recovery anchor in the context | recovery kit, offline (words / sealed file / second YubiKey) | only to replace a lost root device |
| CA | `/<ns>/CA` | delegated, cert issued by root | relay (preferred) or root device | always, if on a relay |
| Admin device | `/<ns>/admin/<device>` | per device, cert issued by CA | owner's devices marked admin | sometimes |
| Member device | `/<ns>/member/<device>` | per device, cert issued by CA | everything else | sometimes |
| Relay | `/<ns>/node/<name>` | per relay, cert issued by CA | VPS / home server at a reachable address (QUIC listener: `[[face]] kind = "quic"`) | always |
| Guest | `/<ns>/guest/<who>` | guest's key, short-lived cert | friend's device | — |

The root device (the primary device) is the first admin. The root key lives
in a **root store** the owner picks at `ndn-fwd init --root-store`, recorded
per namespace in `<pib>/root/<hex of the namespace URI>/store.toml` (a PIB
from before several roots keeps its one `<pib>/root/store.toml`, loaded as
before) (**have**, `ndn_cert::root_store`). A device can be the root device
of several namespaces (trusted prefixes): one store and one CA each; a root
command names the prefix with `--namespace` when the PIB holds several
roots and is refused, listing them, when it does not:

| Store | Private key | Unlock per root operation |
|---|---|---|
| `os-keyring` (default when a keychain is reachable) | SafeBag `<pib>/root/root-keychain.safebag`, sealed by a random secret kept in the OS keychain (Secret Service / macOS Keychain / Windows Credential Manager) | none (the user's login) |
| `sealed-file` | SafeBag `<pib>/root/root.safebag` (PBES2: PBKDF2-SHA256 600k, AES-256-CBC) under the owner's passphrase | the passphrase |
| `yubikey-piv` | generated on a PIV slot (P-256, non-exportable; PIN policy `always`, touch policy recorded) | the PIN (+ touch) |
| `file` | plaintext PKCS#8 in the FilePib (namespaces made before root stores; tests) | none — unprotected; the daemon warns |

Root operations (`init`, `revoke`, `ndn-trust-context build --sign-key`)
take the passphrase / PIN from the operator per operation (env var, a
`--passphrase-file`/`--pin-file`, else the terminal; never argv). The secret
never leaves the command: `revoke` and `recovery-kit` sign the new context
version in the CLI and hand only the signed Data to the daemon
(`security/context-update`). Whether a node is the root device is decided
from the descriptor and the context's anchor public keys, never by loading
the key. `ndn-fwd
root-key move --to <store>` moves a software root (new store signs first,
then the plaintext copy is overwritten and deleted); a software (Ed25519)
root cannot move onto PIV, so a hardware root is a new namespace or F10.
A self-certifying namespace's root goes onto a YubiKey only through a
recovery (F8), which keeps its name (F1).
A relay never holds the root.

The CA key, admin and member device keys, and the PIB's secrets (heap's
seal key, `secrets/`) are held by the daemon and used unattended, without
an operator per signature. Where they are kept is the PIB's **key store**
(**have**, `ndn_security::keeper`), recorded in data: per key a record
`keys/<hash>/custody.toml` (`secrets/<hash>/custody.toml` for a secret),
and for new keys the PIB's policy `<pib>/custody.toml`
`new_keys = "os-keyring" | "file"`:

| Key store | Private key on disk | Opens without an operator |
|---|---|---|
| `os-keyring` (default when a keychain is reachable) | `private.sealed` (`secret.sealed`): ChaCha20-Poly1305 under a fresh random 32-octet secret per key, random nonce, associated data the key's (secret's) NDN name, so a sealed file moved to another key's directory does not open. The secret is kept in the OS keychain, entry service `ndn device key` (`ndn device secret`), account `<key name> @ <canonical PIB path>`. No plaintext file | once the login session unlocks the keychain: a keychain waits for the login session, not for an operator |
| `file` | plaintext PKCS#8 `private.pkcs8.der` (legacy `private.key`), `0600` | always: readable by every program of this user. The choice of a host without a login session (a relay, a headless CA), recorded, and shown as "keys in files" in `ndn-fwd status` |

The record names its kind, entry and the public key the opened key must
carry. `FilePib::get_signer` decides from the record, never by trying: a
recorded keychain key is never read from a file, and a process without a
keychain never falls back to one (`key-store-not-built`); a record beside a
plaintext file is an interrupted move (`key-store-inconsistent`); a record
of an unknown kind is `key-store-unknown`; a key that opens as another
public key is `key-store-wrong-key`. The keychain's own refusals are
`keychain-locked`, `keychain-unreachable`, `keychain-denied` and
`keychain-entry-missing` (codes, retry and next step: `mgmt-trust.md`,
"Root-device operations"). A key that does not open is a fact in the
node's status (`KeyUnavailable`, with its code), not a skipped identity;
the node key's refusal stops the start, and a CA host whose key does not
open does not serve and says why.

- **Choosing.** `ndn-fwd init` and `recover` take `--key-store
  os-keyring|file` and record it. With no policy recorded, each new key or
  secret goes to the keychain when one is reachable and is otherwise
  refused `no-default-key-store` before anything is written (as
  `no-default-root-store` for roots); scripted
  and headless installs give `--key-store file`. Whenever the store in
  effect for `init`/`recover` (given or recorded) is `os-keyring`, the
  keychain is probed first: no keychain in the process is
  `key-store-not-built`, a locked one `keychain-locked`, before any
  passphrase is asked, any PIB written, or `--force` deletes anything.
  `SecurityManager::auto_init` refuses the same way before it creates a
  PIB directory. `ndn-fwd key store
  os-keyring|file` changes the policy for keys made from now on (an
  `os-keyring` choice the process cannot reach is refused at once); keys
  made before stay where they are.
- **Moving existing keys.** Only `ndn-fwd key protect <key> | --all`,
  never at start (`FilePib::protect`): (1) probe the keychain, refusing
  before anything is touched; (2) write `private.sealed` beside the
  plaintext and put its secret in the keychain; (3) write `custody.toml` by
  rename, the commit point — every rename is followed by an `fsync` of its
  directory, so (2) and (3) are durable before (5); (4) open the key
  through the keychain and compare it with the plaintext's public key; (5)
  shred the plaintext: renamed to `<file>.shred` first, so a crash part
  way leaves a tombstone that is never read as the key. A
  crash before (3) leaves the file key authoritative (the next `protect`
  overwrites the leftovers); after (3) the key is refused
  `key-store-inconsistent` until `protect` is run again, which finishes
  (4) and (5) — and when the kept copy does not open (sealed file or entry
  lost, or another seal) and the plaintext is the key the record names,
  seals it again first. Every `protect` also shreds the item's leftovers
  (tombstones, temp files of an unfinished write). An interrupted secret
  move is finished by `--all`. `--all` walks every directory of `keys/`
  and `secrets/`: it protects each item with plaintext on disk (a file
  item or an interrupted move), skips an item that never committed
  (removing its stale sealed file), refuses a directory holding plaintext
  without a readable name, then sets `new_keys = "os-keyring"`. A running
  daemon keeps the keys it opened; it opens them
  through the keychain at its next start. There is no reverse verb: moving
  keys to a headless host is a new enrolment, not a key copy.
- **Deleting.** Deleting or replacing a kept key or secret (`key-delete`,
  `init --force`, a re-made item under the `file` policy) and removing an
  `os-keyring` root remove the keychain entry only when the record names
  this PIB's own entry (kind and `<name> @ <canonical PIB path>`): a copied
  PIB never deletes the entries of the PIB it was copied from.
- **Status.** `ndn-fwd status` and `security/identity-status` list each key
  and secret with its custody: `os-keyring`, `file`, `interrupted-move`
  (record and plaintext both; the plaintext is still on disk), or
  `unreadable` with its refusal (never left out). "Keys in files" is set
  while any key or secret has its plaintext on disk.
- **At run time.** Keys open at start; the signer holds the decrypted key,
  zeroed on drop. Locking the keychain later does not stop a running
  daemon; a restart while locked is refused `keychain-locked`.

The root store's `os-keyring` root shares the mechanism: a SafeBag
(`root-keychain.safebag`, PBES2 as `sealed-file`) whose random passphrase
the same keeper keeps; a lost entry there is `root-keychain-entry-missing`.
A keychain entry this PIB did not write (not a 32-octet secret in the
expected form, or several matching entries) is `keychain-entry-malformed`,
never read as another secret.

**Dashboard keyguard migration (entries written before R8).** On
Linux/Windows the keyguard formerly stored its SafeBag passphrase (64
lowercase hex digits) as the keychain password. On release, an entry that
reads Malformed and is exactly that shape is decoded, rewritten as base64
in the same entry, read back and compared, and only then used; the rewrite
replaces the hex. Any other malformed entry is refused
`keychain-entry-malformed` and left alone. ndn-ext 7108e69.

**What the key store does not protect** (stated, not hidden):
- On Linux, malware running as the same user while the keychain is
  unlocked can ask Secret Service for the secret, or use the running
  daemon's signatures through any verb it grants. The keychain removes the
  copy from disk (a backup tool, a sync client, a disk image, a stolen
  unencrypted disk get sealed files only), not same-uid access.
- A keychain entry is bound to the PIB's canonical path, as roots are:
  moving or copying the PIB directory breaks every sealed key with
  `keychain-entry-missing`, whose next step is to enroll the device again
  (and revoke the old key from an admin device), never the recovery kit.
  A reset keychain gives the same refusal.
- A key in a running process's memory is readable by a same-uid debugger
  where `ptrace` is allowed (Yama `ptrace_scope` 0).
- On macOS the item's access list names the holder's code signature; an
  unsigned or re-signed holder binary resets it, and the person is asked
  again after each upgrade. A prompt is a boundary only if read.
- Shredding the plaintext in `key protect` does not remove copies in
  backups or snapshots taken before; the verb says so. On copy-on-write
  filesystems (btrfs, zfs) and SSDs the overwritten blocks may survive
  too; full-disk encryption covers that.

**Key-store residuals** (known, not fixed; Low/Info):
- Replacing a kept item under the same name (re-import, regenerate) is not
  atomic: the sealed file and entry are overwritten before the record, so a
  crash between them leaves the old record with a new seal
  (`key-store-wrong-key`); two concurrent `protect` runs on one item can
  interleave. Per-seal generation ids and an item lock would close it (Low, R8 L4).
- `MemoryKeeper` (test double, `memory-keeper` feature) records kind
  `os-keyring`; nothing but `[dev-dependencies]` use and the forbidden-feature
  checks keep it out of shipped builds (Low, R8 L6).
- ndn-mobile `tools/check-forbidden-features.sh` does not yet list
  `memory-keeper` (the ndn-ext and ndn-fwd copies do) (Low, R8 L6).
- keyring `TooLong` (service/account longer than the keychain allows) is
  reported `Unreachable`, not a precise reason (Low, R8 L7).
- The AEAD associated data and the keychain account bind the name's URI
  text; a change to `Name`'s URI formatting would refuse every kept item
  (`key-store-wrong-key` / `keychain-entry-missing`). The TLV encoding
  would be stabler (Info, R8 I2).
- The Linux keeper talks to Secret Service with `EncryptionType::Plain`
  and keyring/dbus copy the secret into buffers never zeroed: within the
  same-uid non-boundary above (Info, R8 I4).
- `key protect --all` also seals the key of a `file`-kind root (the root
  store reads it through the PIB); the root descriptor still says `file`,
  and `root status` does not show the key's custody (Info, R8 I5).

## 3. Wire objects (all exist today unless marked NEW)

- **Trust context** — `SignedTrustContext`, root-signed Data at
  `/<ns>/32=trust-context/v=N`: anchors, schema, CA endpoints, revocations.
  Distributed by envelope (first contact), by name over RDR (any `ndn-fwd`
  publishes the contexts in its store, **have**: see
  `docs/wiki/src/reference/trust-context-publication.md`). Updates are pulled
  by name and republished by each holder, adopted only if signed by an anchor
  of the held version and strictly newer (**have**: `ndn-fwd context refresh`,
  `[security] context_refresh_secs`; see
  `docs/wiki/src/reference/context-updates.md`); the root device also pushes
  each version over the namespace's SVS group, adopted under the same rule
  (**have**: `[security] context_sync`, `ndn-fwd` `context_sync.rs`).
- **Envelope** — `ndn-trust://` (`ndn-trust-envelope`): `anchor` (signed
  context or fingerprint pointer: namespace + expected fingerprint +
  version), `invite` (CA prefix + namespace + token + expected fingerprint),
  `capability`, `delegation`, `recovery`, `bag`.
- **Enrollment** — NDNCERT 0.3 via `ndn_cert::client::enroll`; challenges
  `token` (from an invite) and `device-approval` (an admin approves; the
  request waits in a durable record, the CA answers `/<ns>/CA/APPROVAL`
  pushes and admin-signed `/<ns>/CA/PENDING` listings).
- **Revocation** — context revocation list (authoritative, root-signed) and
  CA revocation set (immediate, CA-signed REVOKE). Beside a revoked key, the
  context may carry its **revocation cut** (TLV `RevocationCut`, 0x0428,
  **have**, slice 5): the log entries of the key that stay valid as
  Data — those the root first verified before the owner's stated loss
  time — bound to the key's public key by digest and to their bytes by a
  manifest of every entry, or, per log, by one **tip** (the last entry
  kept, by its seq and the digest of its signed region) instead of a
  manifest, plus later exact re-admissions (name and implicit digest)
  (trust-context.md §3.3.12, heap.md §9.5). Data is judged by
  revocations and cuts, never accepted because of a certificate's validity
  period; a role the context lists in DataRequiresCut (every role, in a
  context `ndn-fwd init` makes) is refused once its certificate lapsed
  until its key is renewed or its cut is held. Live uses
  (links, signed Interests, enrollment, renewal) keep validity periods
  (trust-context.md §3.3.13, §6.3).
- **Recovery kit** — a separate recovery key whose anchor the context lists
  with role `recovery-anchor` (context TLV `KeyRole`, 0x041E); file kits are
  an `ndn-trust://bag` envelope that also names the namespace and its
  expected fingerprint (**have**: F7).
- **Person encryption key** (NEW, R47) — one X25519 key per person, listed
  with KeyRole `3`, certified by the CA, given to admin and member devices by
  grants (trust-context.md §3.3.14):

  | What | Name | Signed by |
  |---|---|---|
  | encryption key | `<ns>/32=enc/KEY/<id>` | never signs |
  | its certificate | `<ns>/32=enc/KEY/<id>/NDNCERT/v=<N>` (X25519 SPKI) | the CA key |
  | escrow key, certificate | `<ns>/32=enc/ESCROW/<id>`, `…/NDNCERT/v=<N>` | the CA key |
  | delivery key | `<ns>/<role>/<device>/32=enc/<id>`, role `admin` or `member` | that device's key |
  | grant set | `<ns>/32=enc/32=grant/<kid>/32=set/v=<ms>` | the root device's admin key |
  | grant | `<ns>/32=enc/32=grant/<kid>/<r>` (`ENC_GRANT`) | the root device's admin key |

## 4. Generated trust schema

Produced from the role layout; carried in the context as LVS binary (for
ndn-rs nodes: ndnd, NDNts and python-ndn refuse it, since it carries no parent
ids) with native text for the rules LVS cannot
express (**have**: `ndn_cert::roles::namespace_schema`, emitted by `init`).

```
/<ns>/KEY/<k>, /<ns>/32=trust-context/<v>  signed by  /<ns>/KEY/<k>        (root)
/<ns>/CA/KEY/<k>                     signed by  /<ns>/KEY/<k>           (the root)
/<ns>/<role>/<dev>/KEY/<k>           signed by  /<ns>/CA/KEY/<k>        role ∈ {admin, member, node, guest}
/<ns>/<role>/<dev>/<**data>          signed by  /<ns>/<role>/<dev>/KEY/<k>   (devices publish under their own name, never under their KEY subtree)
/<ns>/CA/<**data>                    signed by  /<ns>/CA/KEY/<k>        (CA service data: INFO, NEW, …)
<requested key>/ndncert-approve/<id> signed by  /<ns>/admin/<dev>/KEY/<k>    (only admins approve; the name is the requester's key name, which binds the approval to that request; rule #approve)
<requested key>/ndncert-deny/<id>    signed by  /<ns>/admin/<dev>/KEY/<k>    (#deny, likewise)
/<ns>/CA/PENDING/<p>                 signed by  /<ns>/admin/<dev>/KEY/<k>    (#pending: an admin's signed listing request)
/<ns>/shared/<**data>                signed by  /<ns>/{admin,member}/<dev>/KEY/<k>
```

The fixed-shape rows (root, context, CA and device keys, approvals) are LVS.
The `<**data>` rows are native rules OR'd with it: LVS patterns are
fixed-length, and "the device's own key" needs data/key tag equality, which the
in-tree compiler does not lower nor the evaluator check. Signers are key names
(`…/KEY/<k>`): KeyLocators name the key, and each certificate of it is
`<key>/<issuer-id>/<version>` (NDN Certificate Format v2; issuer `self`,
`NDNCERT` from the CA, `NA` for the CA's cert from the root). The context is
*schema-authoritative*: no hierarchy floor (approvals and `shared` are
cross-identity by design) and the schema is checked on every certificate hop,
so a device cannot self-issue keys. The inline anchor envelope carries the whole
context (about 2.8 KB for `/home/bob`), more than one QR code holds at level M
(2331 bytes). A QR therefore carries the fingerprint-only form (`anchor_uri_fp`,
~125 bytes) and the inline form travels as a link ([trust-envelope.md](trust-envelope.md)
§5.6; **have**, F2).

A tool (`ndn-fwd schema show|explain <data-name> <key-name>`, **have**)
renders the schema and answers "would this be accepted, and by which rule".
Hand-written schemas remain possible (native rules or LVS text via
`compile_lvs`); the generated one is the default. A namespace made by an
earlier release gets the current generated schema from `ndn-fwd schema
update` on the root device: a root-signed version `N+1` that prints the rules
it adds and removes and refuses to drop one without `--accept-narrowing`
(**have**; `docs/wiki/src/reference/context-updates.md`).

## 5. Flows

Each flow lists steps, what is stored where, failure handling, and status
(**have** = implemented, **gap** = to build).

### F1 Create a namespace (root device)
1. `ndn-fwd init --namespace /<ns> [--device <name>] [--root-store <store>]`
   → root (in its root store, §2), CA, the primary device as
   `/<ns>/admin/<dev>` (CA-certified; device name defaults to the sanitized
   host name), root-signed context carrying the generated schema, in the
   PIB (**have**).
2. Recovery kit offered immediately (F7): `init` prints the command, and
   `ndn-fwd root-key status` counts the recovery anchors and keeps
   recommending one while there is none (**have**). The owner may decline.
3. Optional: delegate the CA to a relay (F3).

**Self-certifying namespace** (**have**). A person's namespace may instead
be named by its root key: `/user/<hash>`, where `<hash>` is a name
component of type `0xA1` holding SHA-256 of the raw 32-byte Ed25519 public
key that signs the context's version 1, the **genesis root**
(trust-context.md §4.5; registry: [README.md](README.md)). The name is the
same as ndf-rs's `record::personal_root` gives for that key.
- **Create:** `ndn-fwd init --self-certifying [--namespace /user/<hash>]
  [--device <name>] [--root-store os-keyring|sealed-file|file]` makes a new
  Ed25519 root and names the namespace from it; a `--namespace` given must be
  that name. Its version 1, the genesis, lists the root alone under a fixed
  validity — the same bytes whenever the key makes it — and version 2,
  signed by the root, carries the CA, schema, policies and relays; both are
  kept and served. An application holding an Ed25519 key already (ndf-rs)
  creates the namespace of that key: `ndn_cert::GenesisKey::from_seed`,
  then `.probe(&mut exchange)` over its network — refused when a genesis of
  that key answers: the namespace exists (another device, a reinstall), so
  adopt it by name and enroll, or recover it — or explicitly `.offline()`,
  which the init reports as not checked; then
  `init_self_certifying_in_pib_with` (or `init_self_certifying` in
  memory). Everything else is F1 as above. Refused before anything is
  written, each saying why and what to do: a `/user/<hash>` name given to
  an ordinary `init` (a new root never hashes to a chosen name), a name that
  is not the new key's, a `yubikey-piv` root store (PIV holds no Ed25519
  key), a self-certifying namespace that exists already in the PIB (a
  second line of versions after its genesis would be a fork; a recovery
  replaces the root instead), and a held key whose genesis answers the
  probe.
- **Follow by name:** `init` also prints `anchor_uri_name`, an anchor link
  carrying the namespace alone (trust-envelope.md §7.1). Any device adopts
  `/user/<hash>` from that name: it fetches version 1, checks that the key
  the name hashes signed it, and follows the continuity rule to the newest
  version, no expected fingerprint needed (`ndn-fwd adopt`, invites and
  every other adoption path; `ndn_cert::adopt_by_name`). It keeps version 1
  and the versions it walked, and takes the namespace again only from its
  stored version 1 after a restart.
- **The name outlives the root:** only version 1 is judged against the
  name. A recovery (F8), including one onto a P-256 YubiKey root, and the
  re-issue after it keep `/user/<hash>`.
- **What the name does not prove** (trust-context.md §4.5.6): a stolen
  root can sign versions that follow from version 1, and a device adopting
  fresh that reaches only the thief's versions follows them; devices that
  hold the owner's recovery refuse them.
- Names under `/user/<hash>` are the person's: no other namespace is
  adopted under it, and neither a held `/user` context nor a node's other
  trust anchors (its own root included) vouch for them. A node not holding
  `/user/<hash>` refuses everything in it — on a forwarder too, under every
  security profile — and says to adopt it by name first
  (trust-context.md §4.5.6 note 4, §6.1).

### F2 Add a device
- **By invite (token):** an admin makes an invite at the running CA
  (`ca/invite-create`; CLI `ndn-fwd-tokens new [--namespace <ns>] --role
  member|guest [--ttl <dur>] [--device <name>]`, **have**; `list` and
  `withdraw <id>` too). The CA records it durably, keeping only a hash of
  the token, scopes the token to `/<ns>/<role>` and refuses it once it is
  expired, withdrawn or redeemed. The QR or link carries the CA prefix,
  namespace, token, expected root fingerprint and optionally a suggested
  device name. New device: `ndn-fwd enroll
  <invite> [--device <name>]` = adopt the trust context by namespace +
  expected fingerprint if not held (no version floor: an invite names none),
  generate the device key in the daemon's PIB, enroll with the token, check
  the issued certificate's chain to the root, store it and **add** the
  identity to those the device signs as: Data under the namespace is signed
  with the new key from the next packet on, the device's identities in other
  trusted prefixes and its node identity stay as they were (only a device's
  first identity becomes the PIB's default and node identity) (**have**:
  `ndn_cert::enroll_with_invite`, `ndn_identity::enroll_with_invite_via_engine`,
  `security/enroll` gated like `security/context-adopt` by the management
  socket's peer credentials and never accepted over `/localhop`, mobile
  `NdnEngine::enroll_with_invite`, which returns the adopted context for the
  app to persist — see
  `docs/wiki/src/reference/enrollment-by-invite.md`; adoption from a
  fingerprint-only link: `docs/wiki/src/reference/context-adoption.md`).
- **By approval:** new device scans the anchor QR, `ndn-fwd enroll <anchor
  link> --role admin|node` requests enrollment with `device-approval` and
  shows a six-digit verification code bound to its key and request; the CA
  keeps a durable pending record (default 7 days, `[ca]
  approval_request_ttl_days`) and the device waits on it with a held status
  Interest (`/CA/STATUS/<id>`, which the CA answers, signed, the moment the
  request is decided), also across restarts, until issued, denied or
  expired. The person compares the code
  and decides with `ndn-fwd approvals approve|deny <code>`: on the CA host as
  the local operator; on another node as its admin key — it lists the CA's
  `/CA/PENDING` with a signed Interest, signs a decision Data
  (`<requested key>/ndncert-approve/<id>`, content the code, which the CA
  checks; or `…/ndncert-deny/<id>`, content the reason) and pushes it in a
  plain Interest to `/CA/APPROVAL` with the admin certificate chain; the
  decision Data is the authority. If the namespace requires an invite too,
  the device enrolls from the invite link with `--role`, and the token is
  redeemed once when the request is opened. Decisions over `/localhop` or a
  non-local face are refused. A namespace initialized before this release
  gets the `#deny`/`#pending` rules with `ndn-fwd schema update` on its root
  device, a root-signed trust-context update (**have**; see
  `docs/wiki/src/reference/enrollment-by-approval.md`).
- **By pairing code** ([pairing.md](pairing.md)): a short code made at the
  CA's device (`ndn-fwd pair --role member|guest|node`) enrols a member, a
  guest or a node, each only where the trust context confirms that role
  (approval roles with an invite required; the default confirms admin,
  node and member). Every code is token then approval: the device opens a
  `device-approval` request that redeems the code's token, the person
  compares six digits and approves at the CA's device, whose panel shows
  the requested role. One use, 5-minute default life, and the request ends
  with its code. A node code is how the person's own always-on box becomes
  `/<ns>/node/<box>` and so a relay; an admin is never enrolled by code.
- Role: the device enrolls as `/<ns>/<role>/<dev>`; issuing an admin (or
  relay) cert requires an admin approval, never a token alone; tokens
  admit members, and guests only when guest-scoped (**have**:
  `ndn_cert::RolePolicy`, the default for the namespace CA in `[ca]`).
- One key per device name: the CA refuses a new key for `/<ns>/<role>/<dev>`
  while a valid certificate it issued for that name to another key is
  unrevoked, an admin's approval included; the refusal comes before
  the token is redeemed, also for the loser of two concurrent requests for
  one name (**have**: `IssuancePolicy::single_key_identity`, the CA's
  in-flight reservation).
- Lifetime: certificates from the namespace CA last their role's `[ca]
  cert_validity_days` (default 90; e.g. `guest = 7`); a device's request names
  no lifetime, so the CA's setting decides. Devices renew before expiry (F10).
- Several trusted prefixes at once (**have**): a device holds a key and
  certificate in each namespace it is a member of. Data or a signed
  Interest with no explicit key is signed by the identity its name chooses
  (`SecurityManager::signer_for`): the device's identity in the namespace
  whose held trust context governs the name — never that namespace's root
  or CA key, never another namespace's key; a name in a namespace the device
  only follows, or one nothing covers, is refused with which prefix and
  what to do (enroll in it, or name a key). Every PIB identity with a
  currently valid certificate is loaded at start. Enrollments in different
  namespaces run independently (one at a time per namespace); a late
  approval in one changes nothing about another.
- Node identity (**have**): the device's own packets (management
  responses, discovery records, links) are signed as its node
  identity, chosen from durable data — `[security] identity`, else the PIB's
  default identity, else its device identity in a namespace whose root it
  holds, else the first enrolled, else an ephemeral key — logged at start
  and reported by `security/identity-status` (`node_identity_source=`, one
  `signing_identity=` per identity it signs Data as). An operator changes it
  with `[security] identity` or `ndn-fwd node-identity <identity>` (the PIB
  default; applies at the next start).
- Membership (**have**): per held namespace the device is *following*
  (adopted, verify only), *member* (a valid, unrevoked device certificate,
  named `/<namespace>/<role>/<device>/KEY/…`; with its role) or *owner* (holds the root key). `security/memberships`
  answers a JSON list of `{namespace, version, relation, role, identity,
  key, valid_until, node_identity, root_fingerprint}`; each change (adopted,
  enrolled, renewed, revoked, root-changed) is a `membership-changed` event
  of the trust stream `/localhost/nfd/security/notifications` (identifiers
  and states only; `mgmt-trust.md`, "Notifications"); `ndn-ctl status`
  prints the memberships as "trusted prefixes".

### F3 Delegate the CA to a relay
1. The relay generates `/<ns>/CA` key locally; produces a cert request.
2. The root device signs it with the root (QR/file round trip, or over NDN
   while paired) and bumps the context with the new CA endpoint.
3. The relay starts `[ca]` from its PIB (**have**: PIB-backed CA).
Gap: the request/sign round trip.

**Moving the CA is a new CA key on the new device.** Private keys never
leave the device that made them: the CA key is sealed by that device's
key store (§2) and nothing exports it, so a CA moving from the root device
to a relay (or between relays) is a fresh `/<ns>/CA/KEY/<id>` generated on
the new device, certified by the root (a root operation in the CLI, never
the daemon), and the old CA certificate revoked in the next context
version or left to lapse. As with a CA compromise: pairing codes and open
invitations signed by the old CA die with it; certificates it issued stay
valid until revoked. The CA already accepts an identity with several CA
keys (`CaState::is_earlier_ca_key` treats any other key of the CA identity
as an earlier one), but `init` names the first CA key with the fixed id
`ca` (`ndn_cert::namespace::ca_key_name`): the new key MUST take another
id. The same rule lets a future non-exportable CA key need no other design.

### F4 Lose a member device
On the root device: `ndn-fwd revoke /<ns>/<role>/<dev> [--cut <file>]
[--lost <when>]` (or a key or certificate name) (**have**; see
`docs/wiki/src/reference/revocation.md`):
0. Suspect and cut (slice 5): as soon as the owner notices the loss, they
   mark the key **suspected** on the root device (the `ndn-heap` host's
   `suspect <key>`; `ndn_heap::Node::suspect`, heap.md §9.8): the root's data layer
   then takes no new entry of that key, so it stops verifying what a thief
   writes. The revoke flow asks in plain words **"When did you lose it?"**
   (a prompt when interactive, `--lost <when>` otherwise — RFC 3339, `<n>
   <unit> ago` or `now`; with neither, `revoke` refuses and asks for it —
   a field in the TUI). The cut's own bound defaults to the time the key
   was marked suspected. The
   cut (`<file>`) lists the log entries of that key the root device's data
   layer holds verified and **first verified before that moment**, per
   space (`ndn_heap::Node::revocation_cut` with a `CutBound`; the
   host's `cut <key> <file>`), with the digest of the key's public key and
   a manifest binding each listed entry's bytes, or, with `--tips`, one
   tip per log and no manifest (below). The file also records the
   bound used and the entries left out. `revoke` refuses a cut file made
   without a bound or bounded later than the answered loss time, and
   prints the entries left out: the owner re-admits the honest ones one by
   one (step 3). A thief's writes the root verified before the stated time
   stay valid, so the earliest honest answer is the safe one. Without a
   cut, every packet the key signed is refused; with one, exactly the
   entries it lists stay valid, with the bytes its manifest lists (with a
   tips cut, the entries below its tips, below), and
   everything else the key signed — later entries, backdated ones, other
   bytes at a listed name — is refused (heap.md §9.5).
   **Loss time:** the root signs the answered loss time into the key's cut
   (`CutLostAt`, trust-context.md §3.3.12; `RevocationCut::lost_at`),
   so every device that holds the version, after a restart too, can show
   when the key was said to be lost: the devices list's `revoked` state
   carries it as `lost_at` (mgmt-trust.md), the TUI's Members view reads
   "removed in version N, lost 2 Dec 2026, 14:00 UTC". Asked nothing, the
   root signs the moment it began to revoke, for each device key the
   version newly revokes (`revoke`, `end-keys` and `recover` alike; a key
   without a cut gets one that only says this time). What the key's packets
   are judged by is the cut, never this time; before the root signs, the
   program that keeps the person's shared collections makes them ready for
   the version (mgmt-trust.md, Collections make ready). The data layer counts from it
   what the key wrote in collections that a person must look at.
   `--lost` takes RFC 3339, the same to the minute (`2026-12-02 14:00`,
   UTC), `<n> <unit> ago` or `now`, with or without `--cut`.
   `recover --lost` signs it into the cut of each device key it revokes the
   same way, but for the keys the recovering device itself had until then.
   **Tips cut** (`ndn-heap cut <key> <file> --held-before <ms> --tips`,
   then `ndn-fwd revoke <key> --cut <file> --lost <ms>`; `CutBound.tips`,
   `Node::revocation_cut`): per log of the key the cut names one tip, the
   highest entry the bound keeps whose whole chain below it (each entry
   names its predecessor by signed digest) the root device holds and
   keeps, by its seq and the digest of its signed region, and no manifest:
   one small cut however long the logs are, with nothing to fetch or
   serve. A packet of the key below a tip is accepted by name, the tip
   entry only with its signed-region digest — so a relay's high-S ECDSA
   copy of it, the same signed object, is accepted too, which a manifest
   (it lists the whole packet's digest) refuses (residual L10 of heap.md,
   closed) — and nothing above a tip. The validator and a forwarder's
   cache hold one packet and cannot bind the bytes below a tip, so the
   ends decide: the data layer keeps an entry of a tip-cut key only if it
   is a chain ancestor of the tip, else refuses it (`OutsideCut`). The
   kept entries off the tip's chain are listed in the file as left out
   with the rest. A cut can still be made in the manifest form, and cuts
   made so before still decode and are judged as before
   (trust-context.md §3.3.12).
1. Context bump, in the CLI: version `N+1` lists the device's key names as
   revoked, signed by the root key unlocked there for that one signature,
   and is handed to the daemon of the same PIB (`security/context-update`,
   continuity rule), which stores and publishes it. Every node refuses a
   chain through those keys once it holds `N+1`, which it pulls at its next
   refresh and republishes for the nodes behind it (`context_refresh_secs`,
   default 300 s, or `ndn-fwd context refresh`). A node that adopts the
   revoking version evicts from its Content Store the Data the revoked key
   signed that the version refuses — all of it without a cut, what the cut
   does not accept with one — and, for a key revoked without a cut, that
   key's certificate, at once, so it never serves them from cache
   afterwards; a node still on the old version may, but every node holding
   the new version refuses that Data. Data the key signed that its cut
   accepts is kept and forwarded, and so are the certificates of a key
   revoked with a cut, which in-cut Data needs to verify, and the cut's
   manifest (a tips cut has none), which every node keeping the context fetches and serves; a
   reader that applied a version the cut refuses withdraws it, and so does
   one holding Data whose issuer the version revokes (heap.md §9.7).
2. CA, following the signed version: whenever a node running the namespace
   CA keeps a version (handed over, refreshed, adopted) and when the CA
   starts, the CA marks every certificate it issued that the version revokes
   (`revoked/` in the CA's directory, `<pib>/ca/<hex>/`): the key is never
   certified (enrolled, renewed) again and the device name is free to
   enroll with a new key. The certificates of a key revoked without a cut
   are no longer served; those of a key revoked with a cut stay served,
   because they verify its in-cut Data — and only that: a revoked key's
   certificate admits no link, enrollment or renewal. The CA acts on the
   signed version only, never on a separate request.
3. Re-admit (slice 5, **have**): honest work the cut left out — offline
   edits nobody had seen, and the entries `revoke` printed as left out by
   the loss time — is reported by the devices that refused it with its full
   name and digest; the owner runs `ndn-fwd readmit <key> <full-name>…`,
   which signs `N+1` adding those exact names to the cut. Never a range
   or a tip: a neighbouring seq or other bytes at that name stay out. A
   tips cut takes exact entries too, for entries above a tip's seq, at it
   with other bytes, and below it: the tip accepts a name below it by
   name, but the data layer keeps below a tip only the chain ancestors of
   the tip, and an exact entry exempts the packet it lists from that test.
   Only a name a range decides, or an exact entry lists already, is left
   out of the addition; none left is `nothing-to-sign`.
Gap: revoking from an admin device other than the root device (the root key
signs the bump, so the command runs where the root key is).

### F5 Lose an admin device
As F4: `ndn-fwd revoke /<ns>/admin/<dev>` (**have**). A remote admin's
approval or denial is a Data signed by the admin key and validated under the
context (chain, schema, revocation) when pushed, so once the bump revokes the
key the CA refuses its decisions like any other Data; decisions already
recorded stay (a local operator's carry no signature). If it was the root
device, continue with F8.

### F6 Relay compromised
1. Root bump: revoke the relay's node key (**have**: `ndn-fwd revoke
   /<ns>/node/<name>`). Revoking `/<ns>/CA` and adding a new CA endpoint is a
   **gap**: `revoke` refuses the CA's own key, since every device certificate
   chains to it; replacing the CA needs F3's round trip first.
2. Devices keep their certs (issued before compromise) unless the owner
   chooses to re-enroll everything; the UI asks.
3. Links of the revoked relay close on each device as soon as it adopts the
   revocation. A device that linked to the relay by expected fingerprint
   (`[[peer]] key`, not tied to the namespace) keeps that link until its
   admin removes the `[[peer]]` entry.

### F7 Create a recovery kit (**have**)
A kit holds a **separate recovery key**, never a copy of the root: a
hardware root cannot be exported, and a copy of the root written as words
would be the root itself. On the root device, `ndn-fwd recovery-kit create
--format words|file|yubikey` makes the key and the root (unlocked from its
store for this one signature) signs version `N+1` listing its self-signed
certificate as an extra anchor, marked `recovery-anchor` (context TLV
`KeyRole`; carried over by every later version). The key is named
`/<ns>/KEY/r<first 8 bytes of SHA-256(public key), hex>`, so a word list
alone rebuilds it. All formats are supported equally; several may coexist:
- **Word list** — Ed25519 from a 32-byte seed shown once as 24 BIP39 English
  words (the checksum refuses a mistyped word); nothing is stored. The words
  cannot name the namespace, so the kit sheet also shows a non-secret
  **namespace line** (the name-only anchor link `init` prints), which a
  recovery into an empty PIB needs ([recovery-kit.md](recovery-kit.md) §4.1).
- **Encrypted file** — the key in a SafeBag sealed by a kit passphrase
  (PBES2 as the root store), in an `ndn-trust://bag` envelope that also
  carries, outside the sealed key, the namespace, its expected fingerprint,
  the kit's own copy of the namespace (its shortest lineage up to the kit's
  version, at most 16 versions in 24 KiB) and the Hub's endpoints, written
  `0600`. `recovery-kit refresh <file>` rewrites those without the
  passphrase; the root device's host is prompted to (`kit-refresh-due`)
  after every version that removes a key.
- **Hardware** — P-256 generated on a second YubiKey's PIV slot (default
  `9d`, PIN policy `always`, touch policy chosen), non-exportable; refused on
  the root's own token and over a slot that holds a key unless the operator
  says it is not needed (`--replace-slot`).
`recovery-kit list` shows the anchors of the held context, `check <kit>`
opens a kit and confirms its key is a recovery anchor (signs nothing),
`revoke <key>` has the root sign a version without that anchor and revoking
its key. The CLI signs and hands the version to the running daemon that uses
the same PIB (`security/context-update`, adopted under the continuity rule,
stored, published); only the daemon's refusal undoes the CLI's work, never a
missing answer. A recovery anchor is root-equivalent by design: keep it
offline.

### F8 Restore after losing the root device (**have**)
On a replacement device, its daemon running — holding the namespace's
context, or holding nothing of the person at all: `ndn-fwd recover --kit
words|<file>|yubikey --old-root destroyed|compromised [--namespace <ns>]
[--endpoint <ip:port>]… [--from-held] [--keep-kit <key>]… [--cut <file>]…
[--root-store …] [--device <name>]`.
1. The daemon fetches the newest version by name (as `context refresh`). A
   device holding none adopts it first over a link to the Hub (`--endpoint`,
   else a file kit's own endpoints): a self-certifying namespace by its name,
   an ordinary one only with a file kit's expected fingerprint (a context
   with nothing to check it against could be a forgery the recovery key would
   then sign); a word kit needs the namespace line. A version so adopted came
   from the Hub alone, so the recovery jumps 64 versions past it (a version
   the Hub withheld cannot take the namespace back); a refusal after the
   adoption forgets the namespace again. Nothing answering, `--from-held`
   recovers from the held version, or — holding none — from a file kit's own
   copy: always compromised, keeping nothing, jumped 64 past the kit's
   version, and watched for another line of the namespace
   (`kit-line-diverged`: recover again) ([recovery-kit.md](recovery-kit.md)
   §6.2). The kit's key must be a recovery anchor of that version.
2. A new root (in the chosen store; never on the kit's token), a new CA key
   `/<ns>/CA/KEY/<id>` and a new admin identity `/<ns>/admin/<device>`, all
   with fresh key ids; the recovery key signs `N+1`: anchors = new root +
   the recovery anchors kept (+ the old root when `destroyed`); the CA
   endpoint stays `/<ns>/CA`; the new root device's CA and admin keys get the
   `root-device` role. The new root then
   signs `N+2`, the same content (`ndn_cert::reissue_version`), so the newest
   version is root-signed and the new root's fingerprint is the namespace's
   expected fingerprint for anchor links and invites from then on (an
   expected fingerprint authenticates the signer of the version adopted,
   never merely an anchor the fetched context lists).
3. `destroyed`: every certificate the old root and CA issued stays valid;
   devices renew with the new CA, which accepts a current, unrevoked
   certificate of the namespace issued by an earlier CA of `/<ns>/CA` that
   still validates under its context, and serves that CA's certificate from
   then on. `compromised`: `N+1` revokes the old root, the old CA key and the
   old root device's admin key (the `root-device` keys); devices whose
   certificates chain through the old CA stop validating and enroll again
   with invites from the new root device. It also keeps only the recovery
   anchors the operator vouches for — the kit used and those named with
   `--keep-kit` — and removes and revokes the rest: whoever held the old root
   could have added a kit of their own, and a kit is root-equivalent.
   `destroyed` keeps every recovery anchor. Pairing codes made before a
   recovery name the old anchor and are not carried over: make new codes
   ([pairing.md](pairing.md) §9; after `compromised`, a joiner that reaches
   the still-running old root within such a code's lifetime enrols there,
   bounded by that lifetime and no worse than a fresh code from the old key).
   Cuts (slice 5): `N+1` and `N+2` carry every revocation cut of `N`
   verbatim, except orphan cuts (whose key no revocation covers) and cuts
   listing a name outside their key's device log, which they drop:
   `recover` prints `dropped_cut = <key>: <reason>` for each (the old
   root, which signed them, may have been in a thief's hands). With
   `compromised`, `--cut <file>` adds the cut of a key the recovery newly
   revokes (the old admin device's key, say: its entries up to the
   compromise stay valid), made by this device's data layer from what it
   holds verified, bounded by when the root was lost (heap.md §9.5);
   a cut of any other key, a cut with `destroyed`, two cuts for one
   key, an unbounded cut, or one without a key digest, or with ranges and
   without a manifest (a cut of tips needs none) are
   refused (`cut-refused`). Since `compromised` revokes the old CA key, an
   issuer no cut excuses, the new CA must certify again every key the
   recovered context revokes with a cut, from a certificate of it this PIB
   holds **whose public key has the cut's key digest** (`CutKeyDigest`),
   so the in-cut entries keep a chain to the new root; that certificate
   authorizes nothing outside the cut. Once `N+1` is taken, `recover`
   shows the cuts and asks "Certify these keys again with the new CA?
   [y/N]" (`--recertify-cuts yes|no` when not interactive; with neither,
   nothing is certified, `recertified = not now (not confirmed)`, and it
   says to run `ndn-fwd recertify`; the admin TUI's recovery never
   certifies). One `--lost <when>`, the time the old root device was lost,
   bounds every `--cut` file. Per key
   it prints `recertified = <cert>`, or `not_recertified = <key>` with why:
   `unheld` — no certificate of the public key the cut names is held (a
   certificate of the key's name with another public key, from a file the
   old, compromised CA may have issued, is never certified), or
   `no_key_digest` — a cut made before key digests, never certified again.
   Its entries stay refused until the owner certifies the key: `ndn-fwd
   recertify [<cert-file>]… [--yes]` prints the cuts, asks (without a
   terminal it refuses unless `--yes`), and certifies
   from the certificates given or now in the PIB under the same key-digest
   rule (recorded in the CA's store and served once the daemon restarts).
4. `N+1`, then `N+2`, go to the daemon, which adopts, stores and publishes
   each; every node holding `N` adopts both by the continuity rule (`N+1`
   signed by an anchor of `N`, `N+2` by an anchor of `N+1`). A node that
   missed them — offline across the recovery and later root-signed versions —
   follows the versions in between by exact name, oldest first, each under
   the continuity rule from the one before (`ndn_cert::follow_versions`, at
   most 128 versions); every node keeps and serves each version it held
   (`<pib>/contexts/<hex(ns)>.versions/`), so the chain of signed versions,
   not the timing of refreshes, carries it. The operator restarts the daemon
   with the printed `[security]` and `[ca]` lines.
Gaps: the old root's admin key of a namespace made before root-device roles
were recorded must be revoked by hand; a store written before versions were
kept serves only the versions held since.

### F9 Share with a friend (scoped, time-limited)
1. Admin issues a guest cert `/<ns>/guest/<who>` with short validity, plus a
   `capability` envelope listing what it may publish/fetch (**have**: envelope
   kind and `ndn_security::Capability`).
2. Reading private data requires content keys: guests receive keys only for
   the shared scope (confidentiality module; ABE optional).
3. Expiry needs no action for the live uses: the guest's links, signed
   Interests and renewal end with its certificate. Data the guest's key
   signs ends too: every context `ndn-fwd init` makes lists every role,
   `guest` among them, in **DataRequiresCut** (trust-context.md §3.3.13),
   so once the guest's certificate lapsed by a reader's clock, the reader
   refuses Data the key
   signs (fail closed) until the key is revoked with a cut. The guest's
   key is then **lapsed**, a key to end: every root command, `ndn-fwd
   status` (`ending_key = <key> (lapsed at <time>)`, with the data host's
   `cut <key> <file> --held-before <time>` to make its cut, `--tips` for a
   tips cut) and the admin
   TUI's "Keys to end" list it. The owner makes that cut on the root
   device and runs `ndn-fwd end-keys --cut <file>…`, which signs one
   version revoking every key to end that has a cut bounded at its end,
   after one confirmation (`--yes` runs it unattended, from a timer, when
   the root store opens without a secret; otherwise refused). What the
   guest wrote while invited, as far as the root saw it before the
   NotAfter, stays valid; the rest the owner re-admits one by one (F4). A
   key to end is never revoked without a cut, and the daemon never unlocks
   the root to do it. Early end = F4. The same holds for every role, not
   guests alone: every context `ndn-fwd init` makes lists all four roles
   in DataRequiresCut, so a member, admin or node device that failed to
   renew is refused once its certificate lapsed (the refusal says "certificate
   expired at T by this device's clock", so a wrong clock is visible), until
   the owner ends its key and the device enrols again; Data it signed offline
   after NotAfter lies outside the cut and stays refused until the owner
   re-admits exact packets (`ndn-fwd readmit`); a device that renews before
   expiry (F10) never waits. An owner
   may change the list (`ndn-fwd schema data-requires-cut
   <role>[,<role>…]|none`, a version changing only that), and a namespace
   made before this default, whose context lists `guest` alone, is told so
   by `ndn-fwd status`, which names that command.

### F10 Rotate keys
Device certificates renew before expiry without an invite (**have**:
`ndn_cert::renew_certificate` against the CA's built-in `renewal` challenge,
proof of possession of the current certificate's key; same key re-certified
under a new certificate name, the old one kept until it expires;
refused for an expired certificate, a revoked key or a non-renewable role —
guests by default; per-role lifetimes and `[ca] renewable_roles` in
`ndn_cert::RolePolicy`; renewal goes to the namespace's CA and carries the
issuer chain the device kept, so after a recovery the new CA key renews an
earlier CA's certificate — `ndn-fwd` keeps the chain in `<pib>/issuers/`, a
phone persists `NdnEnrolledIdentity::issuers` and passes it back to
`renew_certificate`; the `ndn-fwd` renewal timer `[security] renew_before`
and `ndn-fwd renew`; mobile `NdnEngine::renew_certificate` /
`certificate_validity`; see the wiki's reference/renewal.md). Renewal keeps
the key, so the device's data continues: what it signed under the old
certificate and under the new one verifies alike, also after the old one
expired, since Data is judged without validity periods (heap.md
§9.3). Rotating to a new device key is a new enrollment (invite or admin
approval) (**gap**: no rotation-by-renewal): the new key is a new writer.
The CA allows one key per device identity, so once it enrolls the new key
the old one is **replaced**, a key to end, listed as in F9 (`ending_key =
<key> (replaced by <key> at <time>)`) until `ndn-fwd end-keys` revokes it
with a cut bounded at the replacement's first NotBefore. Until then the
old key stays valid for Data. Root rotation = new root signs a context
that lists both roots for one version, then drops the old one (**gap**).

### F11 Travel / carrier-grade NAT
Devices dial out to a relay — a QUIC link from `[[peer]] device =
"/<ns>/node/<relay>" endpoint = "<host:port>"`, or WebTransport from browsers
and restrictive networks — and route `/<ns>` over that link; the relay
forwards. Two devices behind NATs reach each other **relay-first**: each
links to the relay, which forwards between the two links. When the networks
allow it, a device that names the other in a `[[peer]]` with `relay` punches
a **direct path** to it: a signed punch through the relay, probes, and a
QUIC path between the two that carries their traffic, with the relay as the
fallback ([ndn-link.md](ndn-link.md) §14; off by the link policy's
`direct_paths` or `[[peer]] direct = false`). Adoption and enrollment do not depend on inbound reachability, but
they do need that link and route whenever the context or the CA is not on the
local segment (§9).

### F12 Stop trusting a namespace (forget) (**have**)
A device stops trusting a namespace it adopted — a person, a friend's
trusted prefix — for good with `ndn_namespace::keep::forget(participant,
namespace, listed_by).await`, the undo of every adoption (`keep`). It runs
under the participant's one-change-at-a-time lock (`context_change`), so it
never lands between an introduced adoption's mark and the adoption:

1. **Refused, nothing changed,** for the device's own namespace — it holds
   the root key (owner) or signs the namespace's Data with a certificate in
   it (member): `forget-own-namespace` — and while a space the device holds
   still lists the namespace as a member: `forget-space-member`, naming the
   spaces (`listed_by`, which the host's data layer knows). Each refusal
   says what to do (mgmt-trust.md, "Forget").
2. **Commit point:** the newest stored version (`<pib>/contexts/<hex>.tc`)
   is removed and its directory synced — synced also when the file was
   gone already (an earlier forget may have unlinked it and failed to
   sync). That file is what the next start loads and what every other file
   of the namespace is read through, so from here the namespace is
   untrusted at the next start, whatever an interruption leaves. If it
   cannot be removed, or the sync fails, the forget is refused
   (`context-not-forgotten`) and the namespace is still trusted.
3. Then, in this run: the keyring drops the namespace; the publisher stops
   answering its versions, metadata and cut manifests, and everything under
   `<ns>/32=trust-context` is evicted from the node's Content Store; the
   device leaves the namespace's trust-context sync group (its tasks,
   faces, routes and strategy go); its data-layer sync group `<ns>/32=sync`
   takes the strategy of the prefixes above it again — unless the namespace
   is in transit here (a relay serving its devices), whose last transit
   releases it. Transit marks belong to the links that set them and are
   left alone. A version of the namespace being kept meanwhile (a refresh
   or sync group adoption in flight) is refused (`context-forgotten`),
   never stored after the forget. The host is told: trust event
   `context-forgotten` (cause `forgotten`), on which a host keeping its own
   keyring of the node's contexts (ndn-tools `DaemonHost`) drops it too.
4. The rest of the store goes: every version (`*.versions/`) and the cut
   manifest packets (`*.cuts/`). An interruption here leaves only files no
   one reads; the next start (`Participant::new`) forgets them
   (`ContextStore::unfinished_forgets`). Forgetting a namespace not held
   finishes the same way, and so does the next adoption of the namespace
   before it stores its first version (leftovers of a forgotten line never
   reattach to it). The namespace's offline mark (trust-context.md §4.5.3)
   goes too, unless it records a fork: that record stays, and the namespace
   is refused offline from an introduction until it is adopted by its link
   over the network.

A fork found by a refresh drops the namespace the same way (cause
`genesis-fork`), except that the keyring and the publisher drop it whatever
the store says (fail closed); its fork record makes the next start drop it
again if the store still holds it.

Adopting the namespace again later starts from nothing: it is fetched and
checked like a first adoption.

## 6. Storage layout (per node PIB directory)

```
<pib>/                FilePib keys + certs (default); ndnsec-compat may read ~/.ndn
<pib>/keys/*/certs/*.data  each certificate of the key as the CA returned it
                      (`<key>/<issuer-id>/<version>`; legacy cert.data still loads)
<pib>/custody.toml    new_keys = "os-keyring" | "file": where new keys and
                      secrets go (§2, key store)
<pib>/keys/*/custody.toml + private.sealed  a key sealed by the OS keychain
                      (no plaintext); a file key has private.pkcs8.der
<pib>/secrets/*/      heap's seal secret and others: secret.sealed +
                      custody.toml, or a plaintext file under `file`
<pib>/default-identity  identity loaded when [security] identity is unset
                      (set by `ndn-fwd enroll`)
<pib>/contexts/*.tc   adopted signed contexts, newest version per namespace
                      (loaded at startup, re-verified, published by name
                      unless [security] serve_contexts = false)
<pib>/contexts/*.versions/<N>.tc  every version held, served by exact name
                      so nodes behind can follow version by version
<pib>/ca/<hex>/       per namespace CA: CA cert, anchor cert, node cert,
                      issued/, revoked/, invites/, approvals/ (CA
                      hosts only; a PIB from before several CAs keeps its
                      one CA directly in <pib>/ca/)
<pib>/root/<hex>/     root store of each namespace a root device holds the
                      root of: store.toml (kind, namespace, key, public key,
                      anchor cert), root.safebag / root-keychain.safebag
                      (sealed roots); <pib>/root/store.toml for the one root
                      of a PIB from before several roots
$XDG_STATE_HOME/ndn-fwd/tls/   persistent self-signed WebTransport listener
                      certs (QUIC links use the device key, nothing here)
```

Everything under `<pib>/` is owner-only: directories `0700`, files `0600`,
each file created with its mode before any byte is written, so a namespace's
root key minted by `init` is never readable by another local user, whatever
the umask. Opening a PIB (`FilePib::new`/`open`, also `FileCaStore::open` for
`ca/`) tightens group/other-accessible entries with a warning, and refuses
entries owned by another uid as well as symlinks inside the PIB. The
self-signed TLS cache is `0700`/`0600` too. On non-unix targets nothing is
enforced: files inherit the parent directory's ACL, so keep the PIB inside
the user's profile (see `ndn_security::secure_fs`).

## 7. Build order

1. Generated schema + role naming in `init` and enrollment (F1, F2 roles) — **have**.
2. `adopt` by fingerprint + `enroll` by invite + enrollment by approval, local or remote admin (F2) — **have**;
   enrollment by pairing code ([pairing.md](pairing.md): token then approval at the CA's device) — records **have**,
   CA and joiner sides to build.
3. `revoke` + context bump/publish + pulled updates (F4, F5) — **have**;
   devices list (`ndn_namespace::devices::list`) — **have**. One entry per key, in one of seven states
   decided from signed data, first rule wins: `revoked {by: version n}` (the key, its newest certificate
   or a key on its issuer chain, revoked by the held version: only a version revokes), `ca-revoked
   {held_before}` (the CA's own record revokes it, no version does: its Data is still accepted, so it is a
   key to end, its cut bounded at its first NotBefore since the record carries no instant), `replaced {by,
   enrolled, held_before}`, `key-to-end {lapsed_at, held_before}`, `lapsed {at}`, `renewing {until,
   last_failure?}`, `valid {until}` (mgmt-trust.md "Issued certificates"). `ndn_cert::ending_keys` is the
   filter of these states to `ca-revoked`, `replaced` and `key-to-end`, given the same `revoked_here`
   (`ndn_cert::devices::revoked_here`: a revoked issuer, else the CA's record): from the same certificates,
   CA record and held version the list and `end-keys` cannot disagree, and every key whose Data is still
   accepted though it should end shows as needing its end on both. The clock only places now against the
   signed instant each state carries ("lapsed at …, by this device's clock"). Who sees what: the CA's
   device (the root device) holds every issued certificate and lists every device, `scope: full`; any
   other device lists `scope: this-device-only {ca}`: its own key or keys with their state (revoked when
   the held version revokes a key on its issuer chain, walked through the issuer certificates it keeps),
   plus each key a held version revokes (names only, `revoked`), and points to the CA's device for the
   full list; it never guesses the rest. An unreadable newest held version refuses
   `devices-context-unreadable` (fail closed, never an older version), and so does a stored version newer
   than the held one that is not signed by an anchor of the held one (`why: not-proven`; its own anchors
   vouch for any file). `ca/issued-list` with no held context of exactly the CA's namespace refuses
   `context-not-held`. `next_change` is the earliest signed instant after now at which some state would
   change: a liveness hint telling a viewer when to read again, never an input to a state; every read
   recomputes.

   **Residual (CA record read twice).** The running CA's listing reads the CA's record in memory; `end-keys`
   on the root device reads the same record from the CA's store. A revocation the CA applied but could not
   write to its store (logged: "it will be lost on restart") shows `ca-revoked` in the listing and is
   absent from `end-keys` until it is recorded again; both read the same store otherwise. This only delays
   an ending a version still has to make; it never shows a key as ended.
4. Recovery kit formats + `recover` (F7, F8) — **have**.
5. CA delegation round trip (F3), then F6 tooling.
6. Guest flow (F9), root rotation (F10).
7. Two-process testbed scenario covering F1→F2→F4→F8.
8. TUI over the finished commands.

## 8. Owner-configurable policy

Admission policy is chosen by the owner, not fixed by the design.
`ndn-fwd init` writes it into the context's enrollment hint from `[ca]
approval_roles` (default admin, node; the others enroll by invite) and
`approval_requires_invite` (such a request must also redeem one invite,
once, when it is opened). The namespace CA enforces the hint: if those `[ca]`
keys are set and disagree with it, the CA refuses to start and names the
context's policy. Admin certificates always require an admin approval.
Under `[ca.require_attestation] require_signed`, a local operator's approval
counts only with `accept_local_operator`. Recovery kit formats (§F7) and
root key storage (§2) are likewise the owner's choice.

## 9. Links, relays and routes vs trust and enrollment

Two separate planes, configured separately:

- **Host-centric: links, relays, routes.** A link is a face between two
  forwarders (`[[face]]`, `[[peer]]`, `ndn-ctl face create`). A relay is a
  forwarder at a reachable address (a VPS, a home server with a forwarded
  port) that other forwarders link to. A route (`[[route]]`, `[[peer]]
  routes`, `ndn-ctl route add`) says which prefixes go over which links. A
  link carries any Interest the routes send it.
- **Data-centric: trust and enrollment.** Adopting a trust context decides
  which signed Data under `/<ns>` this node accepts; enrolling gives this
  node's key a certificate under `/<ns>/<role>/<device>`. Both are statements
  about names and keys, not about hosts; they work over whatever links and
  routes exist, or over none (an inline anchor link needs no fetch).

Consequences:

- **A link never forms from a code, an invite or an anchor link.** A pairing
  or short code carries one first contact (the relay's published address, or
  on one network the CA device's own); an invite link and an anchor link carry
  none: an invite holds a CA prefix, a namespace, a token and a fingerprint;
  an anchor link holds a namespace, a fingerprint, a version and optionally
  the signed context. Nothing is trusted on a first contact's account, and no
  full link or route forms from it; trust comes only from the expected
  fingerprint ([pairing.md](pairing.md) §5, §6). Adopting or enrolling adds
  no face and no route.
- On one segment, multicast/discovery faces usually reach the root device
  already, so a fingerprint-only adoption or an enrollment just works.
- **Across NATs or the internet**, a device needs a configured link to a
  relay and a route for `/<ns>` (and the CA prefix) over it before a
  fingerprint-only adoption or an enrollment can reach the context or the
  CA. The relay itself only forwards; it need not hold the CA (F3 is
  optional) and never holds the root. A pairing code is the exception for
  enrollment only: its first contact reaches the relay, and the device then
  redials the relay by the key in the adopted context (pairing.md §6.1).
- **The one deliberate coupling: admitting a QUIC link reads the trust
  plane.** Who may link, and on what terms (a full link, or an enrollment
  link), is decided from held trust contexts (below); a full link carries
  whatever the routes send it.

### QUIC links

- **Identified by keys.** Each end of a QUIC link presents its NDN device
  key in the TLS handshake (raw public keys); no addresses, host names or
  certificate files identify a device. A device is named
  `/<namespace>/<role>/<device>` (one component for the role, such as
  `member`, one for the device) and its certificate
  `/<namespace>/<role>/<device>/KEY/<key-id>/<issuer>/<version>`; any other
  shape identifies no device ([ndn-link.md](ndn-link.md) §7.1). Config names a
  peer by device name (`[[peer]] device`) or by its key's fingerprint
  (`[[peer]] key`).
- **Admitted from held trust contexts or expected fingerprints.** A link is
  admitted when the peer's device certificate (of that shape) validates in a
  namespace this device holds (not revoked, within validity, its role
  allowed), or when its key is one a `[[peer]] key` expects — for another
  namespace or before enrollment. Otherwise it is closed with a reason
  saying what to do; for a certificate of another shape, the reason says the
  shape expected, the name received and that the device's certificate is to
  be issued under that shape.
- **Link policy lives in the trust context** (`LINK_POLICY`): which roles
  may link, which may relay, whether a relay admits an unknown device on
  an enrollment link that carries only its enrollment (CA endpoints, trust
  context), and which role pairs may make direct paths. Default: any device
  role may link; a relay must be a `node` device; enrollment links on when
  the namespace has a CA; direct paths between admin, member and node
  devices, none for guests. `ndn-fwd init -c <config>` states it from `[ca]
  link_roles` / `relay_roles` / `enrollment_links` / `direct_paths` /
  `direct_pairs` (else the default); `ndn-fwd schema update -c <config>`
  changes it, refusing a narrowing without `--accept-narrowing`; a namespace
  CA whose `[ca]` link keys disagree with the context refuses to start. The
  relays the namespace advertises (`[[ca.relay]]`, trust-context.md
  §3.3.11) are written and checked the same way.
- **Enrolling across networks: enrollment links.** A relay of the namespace
  (it holds a certificate of a role the link policy lets relay) admits a
  device whose key it does not know on an enrollment link when the policy
  allows them and the context names a CA endpoint. The device, holding no
  certificate in the namespace of the relay its `[[peer]]` names, links to
  it on the same terms. The link carries Interests under the namespace's CA
  endpoints, `/<ns>/32=trust-context` and certificate names (`…/KEY/…`) from
  the device, and their answers back — nothing else in either direction; a
  dropped Interest is Nacked at once. It is rate-limited (32 per relay, 4 per
  source address, Interests bounded per link) and closed after 120 s
  carrying nothing. When the device switches to its enrolled key it closes
  the enrollment link and dials again with its certificate: a full link, by
  itself. So "add this device" works for a device reachable only over QUIC,
  by invite or by approval.
- **Revocation closes links.** When a device adopts a version that revokes a
  peer's certificate or an issuer, its links to that peer close at once. A
  link admitted only by expected fingerprint ends when the admin removes the
  `[[peer]] key` (F6). A revoked key gets no enrollment link.
- **Relay-first.** Devices that cannot reach each other link to a shared
  relay, which routes each one's device name over its link; each device
  routes `/<ns>` to the relay. A device that only dials picks its source
  address with `[[face]] kind = "quic"`, `listen = false`, `bind`.
- **Not done yet.** Hole punching and endpoint discovery: there is no direct
  path between two NATed devices yet; a link is the pair of keys, so one can
  be added later without changing identity.
