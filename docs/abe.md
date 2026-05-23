# Attribute-based encryption

`ndn-abe` (`crates/ndn-abe`) encrypts content under an attribute *policy* —
e.g. `"dept:eng AND clearance:high"` — so any consumer holding a satisfying set
of attribute keys can decrypt, without the producer enumerating recipients. The
ciphertext is wrapped in a versioned NDN-TLV container that rides in the Content
of an ordinary signed Data packet, so the Content Store, the PIT, and signature
verification apply unchanged. *ABE content is just Data.*

This is the one-to-many tier of the confidentiality layering:

```
AEAD baseline  (ndn-crypto-core: ChaCha20-Poly1305)  — symmetric, in-place
   ↓
NAC key-wrap   (X25519 per-recipient, future)         — enumerate recipients
   ↓
ABE policy     (this crate)                            — encrypt under a policy
```

ABE is for named-radio / broadcast fan-out where enumerating recipients (NAC)
does not scale. It is **never the security baseline** — that is Ed25519 +
ChaCha20-Poly1305 in `ndn-crypto-core`. ABE decryption is heavy pairing crypto:
keep it on producer / capable nodes. Do **not** wire it into the embedded
forwarder; a constrained node at most consumes ABE content (possibly offloading
the decrypt).

## Schemes

| Scheme | Authorities | API |
|--------|-------------|-----|
| BSW CP-ABE | single | `bsw_setup` / `bsw_keygen` / `bsw_encrypt` / `bsw_decrypt`, and the top-level `encrypt` / `decrypt` |
| AW11 MA-ABE | multiple | `aw11_global_setup` / `aw11_authgen` / `aw11_keygen` / `aw11_add_attr` / `aw11_encrypt` / `aw11_decrypt` |

```rust
// CP-ABE, single authority
let policy = PolicyExpr::parse("dept:eng AND clearance:high")?;
let (mp, ms) = bsw_setup()?;
let hash = master_params_hash(&mp.public_key_bytes);
let ct = encrypt(&policy, payload, &("/example/kgc".parse()?, hash, mp.clone()))?;

// A consumer with the right attribute keys decrypts; others cannot.
let keys = bsw_keygen(&mp, &ms, &["dept:eng".into(), "clearance:high".into()])?;
let plaintext = decrypt(&ct, &keys)?;
```

## Policy language

`PolicyExpr::parse` accepts `key:value` attributes joined by `AND` / `OR` with
parentheses. A leading `/path/` marks a multi-authority attribute whose prefix
names the issuing authority (KGC); the bare `key:value` tail is what the scheme
sees. `to_canonical` round-trips through `parse`; `to_rabe_bsw` / `to_rabe_aw11`
lower to rabe's HumanPolicy form.

## Wire format

`AbeCiphertext` (TLV type 260) carries the schema version, an `AbeSchemeId`
discriminant, the canonical policy string, zero or more `KgcRef`
(KGC Name + SHA-256 of its published master params), and the
scheme-produced ciphertext blob. `PolicyBlockPayload` (type 276) is the
published descriptor naming the policy and required KGC(s) that protected
content references. Both implement `TlvEncode` / `TlvDecode` from
`ndn-foundation-types`. Type numbers live in `crates/ndn-abe/src/types.rs`
(non-critical extension range 260–280, all even).

Hybrid encryption is internal to rabe — a random Gt element AES-GCMs the
payload and ABE wraps the Gt; no extra symmetric layer is added.

## Scope and dependency note

`extension` — pragmatic engineering with no adopted community wire format. Built
on `rabe` 0.4, which uses the **BN-254** curve (BLS12-381 is unavailable in
rabe 0.4). rabe is niche and lightly maintained; the version is pinned and this
layer should be revisited if rabe stalls.
