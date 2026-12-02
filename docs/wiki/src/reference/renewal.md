# Certificate renewal (`ndn-fwd renew`)

A device that holds a current certificate from its namespace CA gets a new
one **for the same key** before the old one expires — without a new invite.
Certificates can therefore be short-lived: the CA's policy sets a lifetime
per role, and renewal keeps every renewable device enrolled.

## Concept

- **Proof of possession, not a token.** The device proves it holds the
  private key of a certificate the CA issued. An invite token is spent once;
  the key is what keeps the device enrolled.
- **Same key, new name.** Renewal re-certifies the key the certificate
  certifies; it never certifies a new key. A new key (a lost or rotated
  device key) is a new enrollment: an invite or an admin's device approval.
  Certificates follow NDN Certificate Format v2: a key is
  `/<identity>/KEY/<key-id>`, each certificate of it
  `<key>/<issuer-id>/<version>`. The renewed certificate is a new one,
  `<key>/NDNCERT/v=<new>`; the old one stays valid and stored until it
  expires.
- **Verifiers find it by key name.** KeyLocators name the key; a verifier
  fetches it with CanBePrefix + MustBeFresh and takes the newest currently
  valid certificate. A cached certificate that has expired triggers a
  re-fetch, which is how the renewed one is found. When it judges Data, a
  verifier compares no validity period with its clock (any certificate of
  the key that verifies will do), so Data signed under the old certificate
  stays valid after it expires: the device's data simply continues
  ([revocation](./revocation.md#revocation-cut)).
- **Per-role terms.** `[ca] cert_validity_days` sets each role's lifetime;
  `[ca] renewable_roles` says which roles renew. Guests do not by default:
  guest access — links, signed Interests, renewal — ends at expiry, and so
  does a guest key's authority over Data, because every namespace
  `ndn-fwd init` makes lists every role in the trust context's
  `DataRequiresCut`: once a device's certificate has lapsed, Data its key
  signs is refused until the owner renews it or revokes the key with a cut
  bounded at its NotAfter, which keeps what the device wrote while trusted
  (`ndn-fwd end-keys`, [keys to end](./revocation.md#keys-to-end)). A
  member, admin or node device renews before expiry, so an honest one never
  waits; one that failed to renew is refused until it is renewed or ended.
  A namespace made before this default lists `guest` alone: `ndn-fwd
  status` names the command that lists the others (`ndn-fwd schema
  data-requires-cut admin,member,node,guest`).
- **Rotating to a new key** is a new enrollment, not a renewal. When the
  CA enrolls a new key for a device that already has one, the old key is
  a key to end: revoke it with a cut bounded at the new key's enrollment
  (`ndn-fwd end-keys`).

## What the CA refuses

| Situation | Why | What to do |
|---|---|---|
| The certificate expired | Renewal needs a *current* certificate: an expired key proves nothing the CA can still vouch for | A new invite (`ndn-fwd enroll`) |
| The key is revoked (at the CA or in the trust context) | A revoked key is never renewed, whichever certificate of it is presented | Enroll a new key with a new invite |
| The role is not in `renewable_roles` (guest by default) | The owner chose that access ends at expiry | A new invite, if the owner wants to extend it |
| The certificate was not issued by this CA (nor by an earlier CA of its identity, chaining to the namespace root), is for another key, or the proof does not verify | Renewal is for the holder of a certificate of the namespace's CA | — |
| The CA's policy renews nothing | It does not offer the `renewal` challenge | — |

## Design

Renewal is an NDNCERT 0.3 exchange — NEW, then one CHALLENGE — whose challenge
is the CA's **built-in** `renewal` challenge (it needs the CA's record of the
certificates it issued and revoked, which a pluggable challenge handler does
not see). The CA offers it when its issuance policy renews
(`IssuancePolicy::offers_renewal`).

1. NEW carries the device's public key (as for an enrollment); the CA answers
   with a fresh, random request id.
2. CHALLENGE (`renewal`) carries `cert_name` and `signature`: the device's
   signature, with the certified key, over
   `"ndncert-renewal\n<request id>\n<cert name>"`. The CHALLENGE body is
   encrypted under the exchange's ECDH session key and the request id is new
   for every NEW, so a proof cannot be replayed into another exchange.
3. The CA checks that the certificate is one it issued for the requested
   key with the same public key, is valid now, that no certificate of that
   key is revoked, and that the signature verifies under the certificate's
   key. Then its issuance policy decides: `RolePolicy` issues for a renewable
   role, at that role's lifetime.
4. The CA answers with the new certificate's name in the CHALLENGE response
   and serves the certificate under it; the device fetches it by that name.
   The name is new, so no cache can answer with the old certificate.
5. The device checks the new certificate: it certifies the device key, is
   valid now and chains to the root of the namespace's trust context.

### Renewal at a later CA of the same namespace

When the root device that ran the CA is replaced through a recovery kit, the
new root device runs a new CA key under the same CA identity
(`<ns>/CA/KEY/<fresh id>`), and the earlier CA's certificate — which lived
on the lost device — is served by nobody any more. Devices therefore keep
the issuer certificates of their certificates' chains (`ndn-fwd`:
`<pib>/issuers/`, served beside its own certificates; a phone:
`NdnEnrolledIdentity::issuers`, persisted beside the SafeBag) and pass them
to `renew_certificate`, whose walk of the current certificate's chain takes
each issuer certificate from them before the network (verifying every hop,
as for a fetched one). The CHALLENGE also carries `certificate` (the current
certificate) and `issuers` (the walked issuer chain).
The new CA renews a certificate it did not issue when it was issued by an
earlier key of its identity, is not revoked, and chains to an anchor of the
trust context the CA's node holds, under its schema — a context that
revokes the earlier CA's key refuses it. From then on the new CA serves
the earlier CA's certificate itself, so validators that fetch it by key name
from `<ns>/CA` find it there.

## Code

| Piece | Where |
|---|---|
| Protocol, device side: `renew_certificate`, `renewal_proof_message`, `RenewalError` | `ndn-cert/src/renewal.rs` |
| Issuer certificates a node keeps: `keep_issuer_certs`, `stored_issuer_certs` | `ndn-cert/src/issuers.rs` |
| CA side: built-in `renewal` challenge (`CaState::verify_renewal`, `accept_earlier_ca_certificates`); issued cert name in the CHALLENGE response | `ndn-cert/src/ca.rs`; `ChallengeResponseTlv::issued_cert_name` in `ndn-cert/src/tlv.rs` |
| Per-role lifetime and renewability: `RolePolicy::with_validity` / `with_renewable`, `RoleTerms` | `ndn-cert/src/policy.rs` |
| Engine binding `renew_via_engine`, due time `RenewBefore`, `backoff_delay`, the one schedule `RenewalSchedule` (driven by both timers below); `start_renewal` + `NdncertRenewer` for a `SecurityManager`-held identity | `ndn-identity/src/renewal.rs` |
| Library: `renew_now`, renewal timer `spawn_periodic(p, vault, before, cancel, &TaskTracker)` over a `Participant` and a `KeyVault`, on the holder's tracker (a renewal still asking the CA at the cancel is abandoned before its first write) | `ndn-namespace/src/renewal.rs` |
| Daemon: `security/renew` verb and `[security] renew_before` (glue over the library, PIB as the vault) | `ndn-fwd/binaries/ndn-fwd/src/renewal.rs` |
| CA config → `RolePolicy` | `ndn-fwd/binaries/ndn-fwd/src/ca.rs` (`role_policy`) |
| Config: `CertValidityDays`, `renewable_roles`, `RenewBeforeConfig` | `ndn-config/src/config.rs` |
| Mobile: `NdnEngine::renew_certificate`, `certificate_validity` | `ndn-mobile/crates/ndn-boltffi/src/{engine,identity_core}.rs` |

## Usage

On the root device (the CA):

```toml
[ca]
enabled = true
prefix = "/home/bob"
identity = "/home/bob/CA"
renewable_roles = ["admin", "member", "node"]   # the default

[ca.cert_validity_days]
default = 90
guest = 7
```

On a device:

```toml
[security]
renew_before = 0.333     # or "30d"; 0 = only `ndn-fwd renew`
```

The daemon renews every certificate the namespace CA issued to its keys
(`<pib>/keys/<hash>/certs/*.data`) once less than `renew_before` of it is
left (a fraction of its lifetime, or a fixed time before it expires), stores
the new one in the PIB beside the old one, serves both by name (an Interest
for the key name gets the newest valid one) and keeps signing with the same
key. A fixed time at least as long as the certificates the CA issues (`"30d"`
with `guest = 7` above) would make each new certificate due as it is issued:
those are renewed once a third of their lifetime is left, and a WARN says so
once. A failed attempt is retried after a jittered backoff (30–60 s,
doubling up to 30–60 min; 30–60 min after a refusal) and logged as a WARN
with `days_left`; a PIB the daemon cannot read is logged as a WARN and
retried likewise; an expired certificate is reported once, as an ERROR. This
schedule (`ndn_identity::renewal::RenewalSchedule`) is the only one:
`ndn_identity::start_renewal` follows it too, with its policy's threshold and
check interval.

```sh
ndn-fwd renew -c device.toml      # renew now
ndn-ctl status                    # signing: … key=… valid_until=… days_left=…
```

`ndn-fwd renew` prints each certificate's previous and new expiry, or why it
was refused (and exits non-zero). On a phone, the host app calls
`certificate_validity()` to schedule (`renew_at_secs`) and
`renew_certificate(safebag, password, issuers)` to renew, passing the
`issuers` it persisted from the enrollment or last renewal (without them a
namespace whose root device was replaced through a recovery kit cannot
renew the phone's certificate). It returns an `NdnRenewal`: `Renewed` —
persist `identity.safebag` and `identity.issuers` in place of the old ones;
`Failed` — nothing changed and retrying later can help (the CA was not
reached, or signing failed); `Refused` — final, the `detail` says why
(usually: enroll again with a new invite). An error means nothing was sent:
the SafeBag or password is unusable. An enclave identity is loaded with the
certificate the app persisted from its enrollment
(`load_identity_enclave(key_name, enclave, certificate)`); without one, its
certificate is fetched by key name and taken only if it chains to an adopted
trust context — a self-issued certificate never stands in for it.
