# Testbed-aligned `/localhop` prefix registration — design + remaining work

Status: in-flight. Foundation landed; demo CA + browser NDNCERT client + witnesses pending.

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
   `crates/engine/ndn-engine/src/stages/{decode,strategy}.rs`
   - `/localhop` no longer dropped at ingress; the egress filter in the
     strategy stage drops it from non-local out-faces unless it arrived
     on a local face.
   - `/localhost` egress drop also enforced at strategy level, in
     addition to the existing ingress drop.

2. **Per-prefix mgmt validator hook** (`ab42861`)
   `binaries/ndn-fwd/src/{mgmt_ndn,main}.rs`
   - `MgmtHandles.localhop_command_validator: Option<Arc<Validator>>`.
   - `/localhop/nfd/...` Interests dispatch through the localhop
     validator with `require_signed = true`. `None` → STATUS 403 with
     `"localhop registration disabled (no trust anchor configured)"`.

3. **Trust-anchor loader** (`5b71a08`)
   `crates/engine/ndn-config/src/config.rs`,
   `binaries/ndn-fwd/src/main.rs::load_localhop_validator`
   - `[security.mgmt] localhop_trust_anchor_pib = "/path/to/pib"` opens a
     `FilePib`, walks its trust anchors, builds a `Validator` with
     `TrustSchema::accept_all`, plugs it into `MgmtHandles`.

## Remaining work

### Item A — Forwarder-hosted `/demo/CA`

Acceptance: `ndn-fwd` (when started with the demo config) listens at
`/demo/CA` and answers `INFO`, `NEW`, `CHALLENGE/<id>` per NDNCERT 0.3.
The CA's root cert is added to the localhop trust anchor set in the same
boot, so a cert it issues is implicitly trusted for rib/register.

Surface to touch:
- `binaries/ndn-fwd/src/main.rs`: spawn a `ndn_identity::NdncertCa` on
  an `ndn_app::Producer` built from an in-proc face attached to the
  forwarder's engine. Use `NoOpChallenge` (auto-approve) for the demo
  profile; testbed deployments would use `pin` or `email`.
- New `binaries/ndn-fwd/src/demo_ca.rs` (gated by a `demo-ca` cargo
  feature so it doesn't bloat production builds).
- New TOML block: `[demo_ca] enabled = true, prefix = "/demo/CA",
  identity = "/demo/CA"`. On enable, generate (or load) a P-256 keypair
  for the CA, mint a self-issued CA cert, and append to the localhop
  trust anchor set in-memory (no PIB file needed for demo).

Estimate: ~1 hour. The CA logic is already done (`ndn-cert::CaState`,
`ndn-identity::NdncertCa`). It's plumbing.

### Item B — Browser NDNCERT client (the hard one)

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
- `crates/research/dioxus-demo/src/engine.rs::register_producer`:
  swap from name-component ControlParameters to AppParams form, hook
  `InterestBuilder::sign_async` (already exists per
  `ndn-security/validator/mod.rs::c11_validate_signed_interest`).
- Update demo URL: `/localhost/nfd/rib/register` →
  `/localhop/nfd/rib/register`.
- **Revert** `crates/foundation/ndn-transport/src/face.rs` WT scope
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
2. Implement `binaries/ndn-fwd/src/demo_ca.rs::spawn_demo_ca`.
3. On startup, if enabled: generate keypair → mint root cert → add to
   in-memory localhop validator anchor set → spawn `NdncertCa::serve`.

To begin Item B (the rabbit hole):
1. `cargo build --target wasm32-unknown-unknown -p ndn-cert` and follow
   compile errors. Likely first move: gate `yubikey.rs` behind a
   `yubikey-challenge` feature.
2. Audit `getrandom` transitive deps; pin `js` feature where needed.
