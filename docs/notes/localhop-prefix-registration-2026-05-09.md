# Testbed-aligned `/localhop` prefix registration — design + remaining work

Status: ✅ end-to-end witnessed 2026-05-09. Browser tab enrolls
against `/demo/CA`, fetches its issued cert, signs
`/localhop/nfd/rib/register`, the localhop validator accepts it, and
the route is installed in the FIB. `nfdc route list` shows the new
prefix; the browser-served counter round-trips.

## `/localhop` semantics — confirmed against NFD

The `/localhop/nfd` namespace is **the** spec-correct path for
cert-authenticated remote RIB commands. Cross-checked against
`~/Documents/Dev/NFD`:

- `daemon/mgmt/rib-manager.hpp:233` defines
  `LOCALHOP_TOP_PREFIX{"/localhop/nfd"}`.
- `rib-manager.cpp:106-110` registers both `/localhost/nfd` (always)
  and `/localhop/nfd` (when `m_isLocalhopEnabled`, i.e. when
  `rib.localhop_security` is set).
- `rib-manager.cpp:348-350` dispatches each Interest to the
  matching validator: `/localhost` → `m_localhostValidator`
  (loopback-only), `/localhop` → `m_localhopValidator` (chains to
  configured trust anchor).

Per NDN naming convention §4.2 (TR-22), `/localhop` is the **single-
hop** scope: forwarders must not propagate `/localhop` Interests
across more than one hop. Our forwarder enforces this in
`crates/spec/ndn-engine/src/stages/strategy.rs::wouldViolateScope`
(the egress filter mirrors NFD `daemon/fw/algorithm.cpp:45-49`). The
dioxus-demo browser is one hop away from `ndn-fwd` (over WebTransport
to the same host), so the requester is in scope and the path is
applicable.

What the browser does:
1. Enrolls via NDNCERT against the embedded `/demo/CA` (loopback,
   served by the in-process `NdncertCa`).
2. Signs the rib/register Interest with the issued cert.
3. The forwarder routes `/localhop/nfd/...` to the management face,
   which selects the localhop validator. The validator finds the
   leaf cert in its `cert_cache` (shared with the CA's
   `SecurityManager`), verifies the Ed25519 signature, and accepts.
4. `RibManager` adds the route to the RIB and applies it to the
   FIB.

This is exactly the workflow NFD's testbed deployments use: a remote
neighbor with a cert chaining to the operator's trust anchor calls
`nfdc register --remote` (which sends a signed
`/localhop/nfd/rib/register`), and the receiving forwarder admits
the route. We're using the same protocol shape; the only
demo-specific simplification is the auto-approve `nop` challenge
(production paths would use `pin` / `email` / `token`).

## Goal

The dioxus-demo browser tab must register prefixes against ndn-fwd using
`/localhop/nfd/rib/register`, signed with an ECDSA-SHA256 key whose cert
chains to a forwarder-trusted anchor. Wire-compatible with NFD's
`rib.localhop_security` block (NFD `daemon/mgmt/rib-manager.cpp:60-89`).

The `/localhost/...` path that the demo currently uses is a workaround
(WebTransport face temporarily classified `Local`). It's not testbed-
compatible and must go away once `/localhop` works.

## Reference impls

- `~/Documents/Dev/NFD/daemon/mgmt/rib-manager.cpp` — `m_localhostValidator`,
  `m_localhopValidator`, `enableLocalhop`, prefix-keyed validator selection
  at `:340-355`.
- `~/Documents/Dev/NFD/daemon/rib/service.cpp:47` — `CFG_LOCALHOP_SECURITY`.
- `~/Documents/Dev/NFD/daemon/fw/algorithm.cpp:45-49` — `wouldViolateScope`
  (already mirrored in ndn-rs as of commit `ab42861`).
- `~/Documents/Dev/ndn-cxx/ndn-cxx/security/validator-config/` — the
  validator-config DSL we're approximating with `TrustSchema::accept_all`
  in the first cut.

## What's landed (durable)

1. **Scope realignment** (`ab42861`)
   `crates/spec/ndn-engine/src/stages/{decode,strategy}.rs`
   - `/localhop` no longer dropped at ingress; the egress filter in the
     strategy stage drops it from non-local out-faces unless it arrived
     on a local face.
   - `/localhost` egress drop also enforced at strategy level, in
     addition to the existing ingress drop.

2. **Per-prefix mgmt validator hook** (`ab42861`)
   `binaries/spec/ndn-fwd/src/{mgmt_ndn,main}.rs`
   - `MgmtHandles.localhop_command_validator: Option<Arc<Validator>>`.
   - `/localhop/nfd/...` Interests dispatch through the localhop
     validator with `require_signed = true`. `None` → STATUS 403 with
     `"localhop registration disabled (no trust anchor configured)"`.

3. **Trust-anchor loader** (`5b71a08`)
   `crates/extension/ndn-config/src/config.rs`,
   `binaries/spec/ndn-fwd/src/main.rs::load_localhop_validator`
   - `[security.mgmt] localhop_trust_anchor_pib = "/path/to/pib"` opens a
     `FilePib`, walks its trust anchors, builds a `Validator` with
     `TrustSchema::accept_all`, plugs it into `MgmtHandles`.

## Remaining work

### Item A — Forwarder-hosted `/demo/CA` ✅ LANDED 2026-05-09

Implementation:
- `crates/spec/ndn-cert/src/challenge/nop.rs` — `NopChallenge`
  (auto-approve handler, exported as `ndn_cert::NopChallenge`).
- `crates/extension/ndn-config/src/config.rs` — `[demo_ca]` block
  (`enabled`, `prefix`, `identity`).
- `binaries/spec/ndn-fwd/src/demo_ca.rs` — `prepare`/`install_localhop_anchor`/
  `spawn`. Pre-build mints an ephemeral `KeyChain` under `cfg.identity`,
  creates an `InProcFace` for the engine, and merges the self-signed
  cert into the `/localhop` validator anchor set. Post-build adds a
  FIB entry for `prefix` and spawns `NdncertCa::serve`.
- `crates/spec/ndn-identity/src/identity.rs` —
  `NdnIdentity::from_keychain_public` exposed so `demo_ca.rs` can wrap
  the ephemeral keychain into an identity for `NdncertCa::builder`.
- `testbed/configs/dioxus-demo-fwd.toml` — `[demo_ca]` block enabled.

The CA ships with the `ndn-fwd` binary unconditionally (no
`demo-ca` feature flag — the cost is one extra struct + ~140 LoC, not
worth a feature gate).

(Original spec for Item A retained below for reference.)


Acceptance: `ndn-fwd` (when started with the demo config) listens at
`/demo/CA` and answers `INFO`, `NEW`, `CHALLENGE/<id>` per NDNCERT 0.3.
The CA's root cert is added to the localhop trust anchor set in the same
boot, so a cert it issues is implicitly trusted for rib/register.

Surface to touch:
- `binaries/spec/ndn-fwd/src/main.rs`: spawn a `ndn_identity::NdncertCa` on
  an `ndn_app::Producer` built from an in-proc face attached to the
  forwarder's engine. Use `NoOpChallenge` (auto-approve) for the demo
  profile; testbed deployments would use `pin` or `email`.
- New `binaries/spec/ndn-fwd/src/demo_ca.rs` (gated by a `demo-ca` cargo
  feature so it doesn't bloat production builds).
- New TOML block: `[demo_ca] enabled = true, prefix = "/demo/CA",
  identity = "/demo/CA"`. On enable, generate (or load) a P-256 keypair
  for the CA, mint a self-issued CA cert, and append to the localhop
  trust anchor set in-memory (no PIB file needed for demo).

Estimate: ~1 hour. The CA logic is already done (`ndn-cert::CaState`,
`ndn-identity::NdncertCa`). It's plumbing.

### Item B — Browser NDNCERT client (the hard one) — 2026-05-09 status update

**Scope was understated.** First-pass `cargo build --target
wasm32-unknown-unknown -p ndn-cert --no-default-features --features
wasm-client` revealed:

- `ndn-cert → ndn-security → rusqlite` (sqlite C library) is on the
  default path. `rusqlite` is *already* feature-gated (`sqlite-pib`,
  default-on); disabling default features on `ndn-security` removes
  it.
- `ndn-cert → ndn-security → ring` AND `ndn-cert → ndn-packet → ring`.
  `ndn-packet` has a partial `std-wasm` feature that omits ring/blake3
  for the `Data::implicit_digest` API, but the encode modules
  (`encode/interest.rs`, `encode/data.rs`) still call
  `ring::digest::SHA256` *unconditionally* in ~25 sites for
  `ParametersSha256DigestComponent` and signed-region digesting. These
  call sites are needed in wasm (signing Interests is the whole
  point).
- `ndn-security` uses ring at ~10 call sites: SystemRandom (5),
  HMAC-SHA256 (signer.rs+verifier.rs, 3), digest::SHA256 (yubikey.rs +
  pib.rs, 2). All replaceable with `rand_core::OsRng`,
  `hmac::Hmac<sha2::Sha256>`, and `sha2::Sha256::digest`.
- `getrandom 0.2` needs the `js` feature wherever it's transitive
  under wasm32. Currently set on no crate.

**Status update 2026-05-09 (later in the same session): items 1–4
now landed.** `cargo build --target wasm32-unknown-unknown -p
ndn-cert --no-default-features --features wasm-client` succeeds.

1. ✅ Gated `yubikey-challenge` in ndn-cert (now `dep:ring`-gated).
2. ✅ Replaced `ring` in `ndn-packet` (~30 edits): all
   `ring::digest::SHA256` calls → `sha2::Sha256::digest`,
   `ring::rand::SystemRandom` → `getrandom::getrandom`,
   `Data::implicit_digest()` returns `[u8; 32]`. The `std-wasm`
   feature is now an alias for `std` (legacy compat).
3. ✅ Replaced `ring` in `ndn-security`: HMAC-SHA256 via new
   internal `crate::hmac_sha256` module (RFC 2104 by hand on top of
   `sha2`, ~50 LoC + RFC 4231 test vector). RNG via `getrandom`. SHA256
   via `sha2`. Cfg-gated `std::os::unix::fs::PermissionsExt` for
   wasm. Did NOT need a `native-tpm` feature; `safe_bag.rs` /
   `file_tpm.rs` already compile cleanly with the unix gate.
4. ✅ `getrandom` is now a workspace dep with the `js` feature
   conditionally enabled per-crate via
   `[target.'cfg(target_arch = "wasm32")'.dependencies]`. ndn-cert
   pulls `ndn-security` with `default-features = false` so
   `sqlite-pib` (rusqlite) does not transitively reach the wasm
   build.

**Items 5–7 status update 2026-05-09 (later in same session):**

5. ⏭ wasm-pack runtime smoke test deferred — `cargo build --target
   wasm32-unknown-unknown -p dioxus-demo` succeeds with the full
   enrollment + signed-Interest plumbing wired in. Runtime
   verification will be the next session's first task (load the
   demo, watch the browser console for "NDNCERT issued cert: …").
6. ✅ Browser NDNCERT client landed at
   `crates/tooling/dioxus-demo/src/enroll.rs::enroll`. Generates a
   fresh ECDSA P-256 keypair via `KeyChain::ephemeral` (which uses
   `getrandom/js` under the hood), drives the NEW + CHALLENGE
   round-trip against `/demo/CA` via the existing
   `BrowserWebTransportFace`, fetches the issued cert with a final
   Interest, and returns an `EnrolledIdentity { signer, cert_name,
   cert_wire }`. Pending-key registration uses the post-encode
   Interest name (with PSDC) recovered from the wire — robust
   against any encoder digest changes.

   **Deviation from the original design**: web_sys SubtleCrypto and
   IndexedDB are NOT used. The pure-Rust path through ndn-security's
   `EcdsaP256Signer` already runs in wasm now that ring is gone, so
   the JS-bridge dependency is unnecessary. IndexedDB caching is
   deferred — current cut regenerates a fresh identity per browser
   load, which is fine for the demo (the CA auto-approves; cost is
   one extra round-trip per page reload).
7. ✅ `Engine::register_producer_signed(prefix, &identity)` builds a
   spec-compliant signed Interest:
   - name: `/localhop/nfd/rib/register`
   - AppParameters: `ControlParameters{name=prefix}` (TLV 0x68)
   - SignatureType: `SignatureSha256WithEcdsa`
   - KeyLocator: the issued cert name from NDNCERT
   The connection flow in `app.rs::FacePanel::connect` enrolls
   first, then registers; the legacy `register_producer` (5th-
   component / DigestSha256) path stays compiled but unused.

**Architectural alternative — option B'**: extract a
`ndn-cert-wasm-client` crate that depends only on the minimal subset
of ndn-packet and ndn-tlv needed to encode NEW/CHALLENGE Interests,
provide its own ECDH+HKDF+AES-GCM via rustcrypto, and never touch
ndn-security. This sidesteps the ndn-security port. But the
ndn-packet ring removal (item 2) still has to happen, since the
wasm-client must encode signed Interests. Net win: skip steps 3 and
roughly half of 4. Trade-off: code duplication for cert
encode/decode.

(Original spec and pre-discovery breakdown retained below.)

Acceptance: browser tab generates an ECDSA P-256 keypair on first load,
runs NDNCERT NEW + CHALLENGE against `/demo/CA` via the existing WT
face, caches the issued cert in IndexedDB, and exposes a
`SignerWithCert` to the rib/register Interest builder.

Blockers — NOT YET solved:

- **`getrandom 0.2` transitive without `js` feature** breaks the wasm
  build for `ndn-cert`. Need to audit dep graph and either add the `js`
  feature uniformly, or upgrade transitive crates to `getrandom 0.3`
  (which uses `wasm-bindgen` differently).
- **`ring` usage** in `ndn-cert/src/ecdh.rs` (SystemRandom) and
  `challenge/email.rs` (sha256). Replace with `rand_core::OsRng` (with
  `js` feature on getrandom) and `sha2::Sha256` respectively.
  `challenge/yubikey.rs` is `ring::hmac` — doesn't run in browser, gate
  it behind a `yubikey` feature in `ndn-cert`.
- **`p256` ECDH** — pure-Rust, should compile; needs verification.
- **`aes-gcm` AES-NI asm path** — has a wasm fallback via `aes-soft`.
  Verify with `cargo build --target wasm32-unknown-unknown -p ndn-cert
  --no-default-features --features wasm-client`.

Plus the actual UX:
- Key generation via `web_sys::SubtleCrypto::generate_key` (preferred
  for non-extractable keys) or `p256::SecretKey::random`.
- IndexedDB cache via the `idb` crate (or hand-rolled).
- `dioxus-demo` UI: a "request demo cert" button on first load if no
  cached cert, status indicator, error surface.

Estimate: 4–6 hours, mostly the wasm porting iteration cycle.

### Item C — Signed `/localhop/nfd/rib/register` Interest

Acceptance: the demo's `register_producer` builds a Signed Interest per
NDN Packet Format v0.3 §5.4: name with `ParametersSha256DigestComponent`
in slot N-1, `ApplicationParameters` carrying `ControlParameters`,
`InterestSignatureInfo` with `SignatureType=ECDSA`, KeyLocator name =
the issued cert name, `InterestSignatureValue` over the signed region.

Surface:
- `crates/tooling/dioxus-demo/src/engine.rs::register_producer`:
  swap from name-component ControlParameters to AppParams form, hook
  `InterestBuilder::sign_async` (already exists per
  `ndn-security/validator/mod.rs::c11_validate_signed_interest`).
- Update demo URL: `/localhost/nfd/rib/register` →
  `/localhop/nfd/rib/register`.
- **Revert** `crates/spec/ndn-transport/src/face.rs` WT scope
  back to `NonLocal` — no longer needed once we use `/localhop`.

Estimate: 1 hour, blocked on Item B.

### Item D — Witnesses

`testbed/tests/audit/`:
- `g??_localhop_unsigned_rejected.sh` — send unsigned
  `/localhop/nfd/rib/register` over UDP, expect STATUS 403 with the
  `"localhop registration disabled"` reason if anchor unset, or
  `"command authentication required"` if anchor set.
- `g??_localhop_signed_accepted.sh` — provision a PIB with a test
  identity, sign a register Interest with that identity, expect
  STATUS 200 and verify the route appears in `nfdc rib list`.
- `g??_localhop_nfd_interop.sh` — point a real NFD with
  `rib.localhop_security` loaded at the same trust anchor, run
  `nfdc register` from a host outside the loopback, verify ndn-rs
  accepts. Reverse direction (ndn-rs's signed Interest → NFD) is the
  full interop witness.

Estimate: 30–60 min after A/B/C land.

### Item E — Per-route schema (deferred; out of scope here)

NFD's `localhop_security` includes a key-locator regex
(`^<>*<KEY><>{1,3}$`) and a hierarchical data rule. ndn-rs's
`TrustSchema::accept_all` ignores both, which is fine for the demo CA
(every issued cert is trusted), but stricter testbed deployments will
want the regex enforced.

Path forward: extend `PatternComponent` with a "literal-then-bounded-
multi-capture" form (`<KEY>/<id>/[<v>/<seg>]`), or add a parallel
`InterestPolicy` enum keyed on `(prefix, verb)` tuples that runs
alongside `TrustSchema::allows`. Tracked as a separate audit item.

## Test setup for the next session

Already on disk:
- `~/Documents/Dev/NFD` for cross-reference.
- `testbed/configs/dioxus-demo-fwd.toml` — current demo forwarder
  config; add `[security.mgmt] localhop_trust_anchor_pib` once a test
  PIB exists.
- `testbed/configs/identities/gen_identities.sh` — pattern for
  generating PIB-backed test identities.

To begin Item A:
1. Add a `[demo_ca]` block to `dioxus-demo-fwd.toml`.
2. Implement `binaries/spec/ndn-fwd/src/demo_ca.rs::spawn_demo_ca`.
3. On startup, if enabled: generate keypair → mint root cert → add to
   in-memory localhop validator anchor set → spawn `NdncertCa::serve`.

To begin Item B (the rabbit hole):
1. `cargo build --target wasm32-unknown-unknown -p ndn-cert` and follow
   compile errors. Likely first move: gate `yubikey.rs` behind a
   `yubikey-challenge` feature.
2. Audit `getrandom` transitive deps; pin `js` feature where needed.
