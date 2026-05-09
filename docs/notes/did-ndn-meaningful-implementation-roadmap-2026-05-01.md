# did:ndn — meaningful-implementation roadmap

**Status:** deferred. Pick this up after the spec-compliance audit
(A.01 → N.14, see `spec-compliance-cross-reference-2026-05-01.md`)
closes. Without this work, `did:ndn` is W3C-shaped library surface
without a working NDN resolution path.

**Origin:** post-extraction audit on 2026-05-01 (see commit history
around the BLAKE3_DIGEST 0x03 removal). At that point the DID layer
had:

- Sound encoding and W3C data model (encoding, document, url, metadata).
- Working `did:key` resolver.
- `NdnDidResolver` with **zero tests, zero default wiring**, and a
  cert-fetcher abstraction that does not connect to the rest of
  `ndn-security`'s `CertFetcher` machinery.
- `NdnIdentity` (904 LOC across 7 files in `crates/protocols/ndn-identity/`)
  with **zero tests and zero non-test callers** anywhere in the
  workspace.
- `binaries/did-ndn-driver` that boots a fetcher-less resolver — every
  `did:ndn:*` request returns `InternalError`.

## Tier 1 — make it actually resolve (~2 days)

**Status: ✅ landed 2026-05-09.** `NdnFetchFn` is gone;
`NdnDidResolver` takes `Arc<CertFetcher>`;
`UniversalResolver::with_cert_fetcher(fetcher)` is the recommended
construction path; the stub mode returns `InternalError` loudly.
Witness: `crates/engine/ndn-security/tests/did_ndn_resolution.rs`
— two tests, one for the wired path and one for the stub mode.

The single most leveraged change. Without this, no other tier matters
because the load-bearing path is broken by default.

### T1.1 — Unify the two cert-fetching abstractions

**Where:**
- `crates/engine/ndn-security/src/cert_fetcher.rs` — `CertFetcher`
  type + `FetchFn` (used by `Validator`, has cache + dedup).
- `crates/engine/ndn-security/src/did/resolver/ndn.rs` — `NdnFetchFn`
  type (parallel definition, no cache, no dedup).

**What:** drop `NdnFetchFn`. `NdnDidResolver` takes `Arc<CertFetcher>`
directly. Reuse `CertFetcher`'s in-flight dedup and `CertCache`
integration.

**Why:** today the same `did:ndn:foo` resolved 10× in parallel sends
10 Interests. The Validator's path already fixed that. The DID path
should not reinvent it.

### T1.2 — Default wiring path

**What:** add `UniversalResolver::with_cert_fetcher(Arc<CertFetcher>)`
and document it as the recommended construction path. Keep
`UniversalResolver::new()` for `did:key`-only use cases (it returns a
resolver with no `did:ndn` capability, surfaced in error messages).

### T1.3 — Integration test

**What:** in `crates/engine/ndn-security/`, spin up an in-memory NDN
forwarder + a stub face. Publish a cert at `/test/alice/KEY/v=1/self`.
Resolve `did:ndn:<base64url(/test/alice)>`. Assert the resulting
`DidDocument` has the expected `id`, `verificationMethod[0]`, and
`authentication[0]`. Today this test cannot exist; after T1.1+T1.2
it should be 50–100 lines.

## Tier 2 — close the W3C-spec gaps (~1 day)

These are W3C DID Core conformance items, not nice-to-haves. Without
them ndn-rs's `did:ndn` is a draft method, not a registry-ready one.

### T2.1 — Cert revocation → `deactivated: true`

**Where:** `crates/engine/ndn-security/src/did/resolver/ndn.rs`
`resolve_ca_did` and `crates/engine/ndn-security/src/did/metadata.rs`
`DidDocumentMetadata::deactivated`.

**What:** when the resolver fetches a cert, check whether the cert's
issuing CA has marked it revoked. If so, return the document with
`deactivated: true` rather than failing with `NotFound`.

**Why:** revocation is an explicit DID Core operation
(W3C DID Core §7.4). Today ndn-rs has the field but never sets it.

### T2.2 — Versioned resolution

**What:** NDN cert names already include a Version component. Map
`did:ndn:...?versionId=N` to "fetch the cert at /KEY/v=N/self" — a
free implementation of W3C DID Core §7.1.1 versioned resolution
using existing NDN primitives.

### T2.3 — DID URL path/query dereferencing

**Where:** `crates/engine/ndn-security/src/did/url.rs::deref_did_url`.

**What:** today `deref_did_url` honors fragments. Add path
(service-name lookup) and query (versionId, service type filter).
Spec ref: W3C DID Core §7.2 dereferencing algorithm.

## Tier 3 — make it usable (~2 days)

The "is this a feature or library shelfware" tier. Without it, the
T1+T2 work is technically present but no application uses it.

### T3.1 — Decide `NdnIdentity` fate

`crates/protocols/ndn-identity/` is 904 LOC with zero callers. Two
options:

- **Adopt:** wire `NdnIdentity` into `ndn-fwd`'s key-loading path or
  `ndn-tools-core`'s producer/consumer scaffolds, replacing direct
  `KeyChain` use where lifecycle (enroll/provision/from_did) matters.
- **Delete:** if no application needs it, remove the crate.

The decision turns on whether anyone outside ndn-rs is going to
construct identities programmatically (factory provisioning,
zero-touch device onboarding) vs. via static config files. Memory
entry `project_doc_overhaul.md` mentions a 9-phase project that
likely exercises identity lifecycle — confirm before deletion.

### T3.2 — Trust schema integration

**What:** `Validator::add_trust_anchor_from_did(&str)`. Resolves the
DID, extracts the public key + identity name, calls `add_trust_anchor`.
The wiki (`identity-and-did.md`) already promises this; nothing
implements it.

### T3.3 — `did-ndn-driver` self-sufficient mode

**Where:** `binaries/did-ndn-driver/src/main.rs`.

**What:** when launched without an external NDN context, connect to
a local forwarder over a Unix socket (or the loopback UDP face),
construct a `CertFetcher` against that face, and serve real
`did:ndn` resolutions. Today the driver returns an error for any
`did:ndn` request because the resolver has no fetcher.

## Tier 4 — out of scope unless user demand

Listed for completeness; not on the critical path:

- Verifiable Credentials / Presentations support (W3C VC Data Model 2.0).
- `did:web` cross-anchoring (mentioned in `identity-and-did.md` but
  no implementation).
- DIF Universal Resolver registry submission for `ndn` method.
- `did:peer` for ephemeral peer-to-peer NDN sessions.

## When to start

After the spec-compliance audit closes (A.01 done; A.02 → N.14
remaining). Tier 1 alone is a natural standalone PR — focused on
~3 files, decoupled from any wire-format work. Tier 2+3 can land as
follow-ups in any order.
