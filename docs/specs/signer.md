# signer: packet signing as a capability

Crate: `ndn-signer` (`crates/security/ndn-signer`). Depends on `ndn-packet`, `ndn-security`,
`ndn-refusal`, `bytes`; never on ndn-heap.
Status: stage 1 of the data-layer refounding ships `PacketSigner`, `LocalSigner` and
`CountingSigner`. `StreamLedger` comes at stage 3, `KeyOpener` at stage 4, the agent wire at
stage 7.

## 1. Two layers

- **Region primitive, unchanged:** `ndn_security::Signer` (`sig_type`, `key_name`,
  `cert_name`, `sign(region) -> Bytes`). It is the key primitive. It is **never exposed over the
  agent face**, because region signing is "sign anything".
- **`PacketSigner`:** signs whole packets its caller built, never a bare region. A signed
  Interest's region is the name's component TLVs (of any types the caller chose), then
  AppParameters and InterestSignatureInfo. If the first component is a Name TLV (type 7), that
  region also reads as a Data value (Name, then whatever MetaInfo, Content and SignatureInfo the
  caller put in later components; a Data decoder skips the trailing Interest TLVs), and its
  signature verifies as a forged Data under the key. Every `PacketSigner` refuses such an
  Interest with `FixRequest` 1 before the key is asked. A Data's region always ends with its
  SignatureInfo (type 0x16), never with an InterestSignatureInfo, so a Data cannot be read as an
  Interest.

## 2. `PacketSigner`

```rust
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub trait PacketSigner: Send + Sync {
    fn key(&self) -> &Name;                                     // KeyLocator name
    fn sign<'a>(&'a self, data: DataBuilder) -> BoxFuture<'a, Result<Bytes, Refused>>;
    fn sign_many<'a>(&'a self, data: Vec<DataBuilder>) -> BoxFuture<'a, Result<Vec<Bytes>, Refused>>;
    fn sign_interest<'a>(&'a self, i: InterestBuilder) -> BoxFuture<'a, Result<Bytes, Refused>>;
}
```

- The builders are taken by value. They are `Send` and small (a name, a content buffer, a few
  options), so moving one into a call costs no copy of the content.
- `key()` is the KeyLocator name the packets carry.
- `sign_many` signs in order. On the first refusal it returns that refusal and **no** packets,
  and signs nothing after it: all or nothing toward the caller. An empty input returns an empty
  vector.
- Every refusal is a `Refused` (`next-step.md`).

## 3. `LocalSigner<S: ndn_security::Signer>`

A `PacketSigner` over a key this process holds (`Arc<S>`). It builds packets with
`DataBuilder::sign_fallible` and `InterestBuilder::sign_fallible`.

- KeyLocator: the signer's certificate name when it has one, else its key name.
- Error mapping:
  - `TrustError::KeyStore` → `Reason::new(FixLocal, 1)`;
  - any other `TrustError` → `Reason::new(FixLocal, 2)`;
  - `why` carries the error text; `retry_after_ms` is `None`.
- It refuses an Interest whose first name component has TLV type 7 with
  `Reason::new(FixRequest, 1)` (§1), and asks the key nothing.
- `LocalSigner` never refuses on scope. Scope is the agent's job (§5).
- Its `Debug` shows the KeyLocator name only.

## 4. `CountingSigner<P: PacketSigner>` (feature `test-kit`)

Wraps a `PacketSigner` and counts calls per verb (`sign`, `sign_many`, `sign_interest`) and the
packets returned to callers. `calls()` returns a `Calls` snapshot. For tests of code that takes a
`PacketSigner`.

## 5. Agent-side scope rules (normative for stage 7)

Published with stage 1 so ndn-agent can build its sign service. An agent-side `PacketSigner`
signs for an app only within that app's grants:

1. Data whose name has a reserved keyword (§2.0) needs `own` with presence, **whatever the content** (B7.1).
2. `ContentType KEY` is never signed for an app (B7.4).
3. `sign_interest` is allowed only for:
   - channel setup asks under a channel prefix in scope;
   - hold proofs `/<H>/32=held/<Name>/<nonce>` for a Name in scope.

   Anything else gets `FixRequest` (B7.3).
4. Other Data needs `publish` with the name in scope.
5. Checkpoints:
   - Ed25519 by the device key, every 20 ms by default, so 50 calls/s per channel;
   - at most 4 outstanding per channel and a 250 ms deadline (attach `sign_outstanding`, `sign_deadline`, `attach/limits.rs:145–147, 195–196`);
   - a late signature is a `Rewind` (SHAPES-ATTACH:662–663) (N10).
6. Request bounds: 64 in flight per app, `reserve` `n ≤ 64`, ≤256 positions outstanding per claim (B6.6).

"§2.0" is the reserved-keyword plan of the data-layer refounding (SHAPES-DATA-CORE §2.0).

Notes for the agent's implementation of §5 (normative with it):

- Rule 3 is checked on component TLV types, not on the URI text: the first component is a
  GenericNameComponent under a prefix the agent holds, and a name with any component of type
  0x05–0x07, 0x14–0x17, 0x24, 0x2C or 0x2E is refused with `FixRequest`.
- `why` may name local keys, certificates, paths and keychain entries (`next-step.md` §4). The
  agent answers a remote app with the class and `n` and a fixed `why`, and logs the detail
  locally.

## 6. Least privilege

A module receives only the trait it needs:

| Module | Receives |
|---|---|
| M2, M5, channel setup and checkpoints, query answers | `PacketSigner` |
| M1b, M4 writes | `PacketSigner` + `StreamLedger` |
| M3 readers | `KeyOpener` |
| M3 owners | `PacketSigner` + `StreamLedger` (key packets are `OBJECT`s) |

What may hold its own key: a channel session key and its frame keys; content keys from
`unwrap`; the ring secret. These never sign as the person.

## 7. Tests

Run at stage 1:

| Id | Test |
|---|---|
| s1 | a `CountingSigner<LocalSigner<…>>` over an Ed25519 key kept in a `MemoryKeeper` signs one Data and one signed Interest for code that holds only `&dyn PacketSigner` (that module imports no key type); both verify with the public key; the counter shows 1 `sign` + 1 `sign_interest` |
| s6 | `sign_many` of 3 builders returns 3 packets in input order, each verifying, names matching |
| s7 | `sign_many` whose 2nd builder the key refuses returns `Err`; no packet is returned and the 3rd is not signed |
| s8 | a key store failure is `FixLocal` 1 with the store's text; another trust error is `FixLocal` 2 |
| s9 | `sign_interest` of `/7=<Name>/20=<MetaInfo>/21=<Content>/22=<SignatureInfo>` is `FixRequest` 1 and the key is not asked; a type-7 component after the first is signed |
| c1 | frozen corpus `tests/corpus/`: one signed Data (fixed key, compared byte for byte), one signed Interest (fixed key and SignatureTime; compared byte for byte except the Nonce, SignatureNonce, ParametersSha256Digest and SignatureValue values, which `InterestBuilder` draws at random), and the 10 classes' `n = 0` reasons |

Specified here, run at stage 7 against the agent's signer (each must be refused, with the class
given, and the key must sign nothing):

| Id | Request from an app | Expected |
|---|---|---|
| s2 | Data under a name with a reserved keyword, from an app with `publish` but not `own` (any content) | `AskOwner` |
| s3 | Data with `ContentType KEY`, from an app with `own` | `FixRequest` |
| s4 | `sign_interest` for a name that is neither a channel setup ask in scope nor a hold proof `/<H>/32=held/<Name>/<nonce>` for a Name in scope | `FixRequest` |
| s4b | `sign_interest` for `/7=…/20=…/21=…/22=…`, or any name with a component of type 0x05–0x07, 0x14–0x17, 0x24, 0x2C or 0x2E | `FixRequest` |
| s5 | an `OBJECT` whose name keyword and `O_KIND` disagree | `FixRequest` |
