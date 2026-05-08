# C.13 Live NDNCERT Interop — Diagnostic Notes 2026-05-08

Diagnosis of wire-format gaps between ndn-rs's `EnrollmentSession` and
the upstream `ndncert-ca-server` (C++) reference implementation.
The RUST-UNIT witness (`c13_ndncert_challenge_tlv.sh`) proved that
the CHALLENGE parameter key/value TLV codec is self-consistent, but
live CA interop exposes structural mismatches that require a broader
rework.

Reference implementation: `~/Documents/Dev/ndncert/` (named-data/ndncert,
depth-1 clone).

---

## Gap L1 — NEW cert_request must be a full NDN self-signed Certificate

**ndn-rs** (`client.rs:270-288`, `encode_cert_request_bytes`):

```
[TLV_CERT_REQUEST (0x93)] ← contains:
  [8 bytes: not_before ms] [8 bytes: not_after ms]
  [4 bytes: pubkey_len] [pubkey bytes]
  [4 bytes: name_len] [name UTF-8 bytes]
```

A custom binary blob — not a valid NDN packet.

**Upstream** (`request-encoder.cpp:63-68`):

```cpp
requestPayload.parse();
clientCert = std::make_shared<Certificate>(requestPayload.get(ndn::tlv::Data));
```

Expects a full NDN Data packet (self-signed Certificate) nested inside
`CertRequest (0x93)`. The CA then verifies the cert's self-signature:

```cpp
// ca-module.cpp:282
ndn::security::verifySignature(*clientCert, *clientCert)
```

**Fix required:** `new_request_body` must build a proper NDN Certificate
(certificate naming convention, ValidityPeriod TLV, self-signed with the
requester's key), not the custom blob. This requires the caller to pass a
signing key, or the enrollment helper to hold the key and pass the cert.

---

## Gap L2 — CHALLENGE Interest name must carry request-id as a name component

**ndn-rs** (`ChallengeRequestTlv::encode`, `tlv.rs:381`):

Puts `TLV_REQUEST_ID (0x97)` inside ApplicationParameters.

**Upstream** (`requester-request.cpp:217`):

```cpp
interestName.append("CA").append("CHALLENGE").append(Name::Component(m_requestId));
```

Name is `/<ca-prefix>/CA/CHALLENGE/<request-id-8-bytes>`.

**CA reads** (`ca-module.cpp:477`):

```cpp
component = request.getName().at(m_config.caProfile.caPrefix.size() + 2);
```

The request-id is in the name, not ApplicationParameters.

**Fix required:** remove `request_id` from `ChallengeRequestTlv`; the enrollment
helper must build the CHALLENGE name with the request-id as the last component.

---

## Gap L3 — CHALLENGE ApplicationParameters outer TLV structure

**ndn-rs** (`ChallengeRequestTlv::encode`, `tlv.rs:381-390`):

```
[TLV_REQUEST_ID (0x97)] 8 bytes
[TLV_SELECTED_CHALLENGE (0xA1)] string (cleartext)
[TLV_IV (0x9D)] 12 bytes
[TLV_ENCRYPTED_PAYLOAD (0x9F)] ciphertext
[TLV_AUTH_TAG (0xAF)] 16 bytes
```

**Upstream** (`requester-request.cpp:222-225`, `crypto-helpers.cpp:387-413`):

```cpp
encodeBlockWithAesGcm128(ndn::tlv::ApplicationParameters, m_aesKey.data(),
                         challengeParams.value(), challengeParams.value_size(),
                         m_requestId.data(), m_requestId.size(), m_encryptionIv)
```

Produces:

```
[ApplicationParameters (ndn tlv 0x24)]
  [InitializationVector (0x9D)] 12 bytes
  [AuthenticationTag (0xAF)] 16 bytes
  [EncryptedPayload (0x9F)] ciphertext
```

No `request_id` or `selected_challenge` at the outer level.

**CA decrypts** (`ca-module.cpp:394-397`):

```cpp
plaintext = decodeBlockWithAesGcm128(request.getApplicationParameters(),
                                     requestState->encryptionKey.data(),
                                     requestState->requestId.data(),
                                     requestState->requestId.size(), ...);
```

**Fix required:** `ChallengeRequestTlv` must be redesigned to produce the
`encodeBlockWithAesGcm128`-style layout: `{IV, AuthTag, EncryptedPayload}`.

---

## Gap L4 — SelectedChallenge must be inside the encrypted payload

**ndn-rs** (`client.rs:187-198`): encrypts only the parameter key/value pairs;
`selected_challenge` is a separate cleartext TLV in the outer wrapper.

**Upstream** (`challenge-pin.cpp:115-130`):

```cpp
Block request(tlv::EncryptedPayload);
request.push_back(ndn::makeStringBlock(tlv::SelectedChallenge, CHALLENGE_TYPE));
request.push_back(ndn::makeStringBlock(tlv::ParameterKey, PARAMETER_KEY_CODE));
request.push_back(ndn::makeStringBlock(tlv::ParameterValue, code));
request.encode();
```

`SelectedChallenge` is the first element inside the encrypted plaintext.

**CA reads** (`ca-module.cpp:417`):

```cpp
std::string challengeType = readString(paramTLV.get(tlv::SelectedChallenge));
```

after wrapping the decrypted bytes as `ndn::makeBinaryBlock(tlv::EncryptedPayload, plaintext)`.

**Fix required:** `encode_challenge_parameters` and `challenge_request_body` must
prepend `SelectedChallenge (0xA1)` to the plaintext before encryption.

---

## Gap L5 — CHALLENGE response is AES-GCM encrypted; ndn-rs treats it as cleartext

**ndn-rs** (`client.rs:206-207`):

```rust
let resp = ChallengeResponseTlv::decode(bytes::Bytes::copy_from_slice(body))?;
```

Parses the response body as plain TLV.

**Upstream** (`challenge-encoder.cpp:48-51`):

```cpp
return encodeBlockWithAesGcm128(ndn::tlv::Content, request.encryptionKey.data(),
                                response.value(), response.value_size(),
                                request.requestId.data(), request.requestId.size(),
                                request.encryptionIv);
```

The entire Content block is AES-GCM encrypted. The client must decrypt using the
session key and the request-id as AAD before parsing status TLVs.

**Fix required:** `handle_challenge_response` must AES-GCM decrypt the Content
before calling `ChallengeResponseTlv::decode`.

---

## Gap L6 — Issued cert is returned by name only; must be fetched separately

**ndn-rs** (`client.rs:233-239`): expects issued cert bytes in `resp.encrypted_payload`.

**Upstream**: the CHALLENGE success response contains only
`tlv::IssuedCertName` (an NDN Name TLV). The client fetches the cert via a
separate Interest:

```cpp
// requester-request.cpp:242-248
std::shared_ptr<Interest>
Request::genCertFetchInterest() const {
  auto interest = std::make_shared<Interest>(m_issuedCertName);
  ...
}
```

**Fix required:** on STATUS_SUCCESS, `handle_challenge_response` should return
the `IssuedCertName`, and the enrollment helper must issue a cert-fetch Interest.
`EnrollmentSession::into_certificate` needs a two-step: parse name → fetch cert.

---

## Gap L7 — Interest signing required for NEW and CHALLENGE

**Upstream** (`requester-request.cpp:148`, `requester-request.cpp:227`):

```cpp
m_keyChain.sign(*interest, signingByKey(keyName));
```

Both NEW and CHALLENGE Interests are signed with the requester's key pair.
The CA verifies both:

```cpp
// ca-module.cpp:288, 384
ndn::security::verifySignature(request, *clientCert)
ndn::security::verifySignature(request, requestState->cert)
```

**ndn-rs**: `new_request_body` and `challenge_request_body` produce raw bytes
only; the returned bytes carry no signature. The `EnrollmentSession` API has
no access to a signing key.

**Fix required:** `EnrollmentSession` must accept a signing key reference, or
the enrollment helper must sign the Interest after setting ApplicationParameters.
This also means the API surface of `EnrollmentSession` changes.

---

## Gap L8 — IV counter semantics (minor, single-round)

**Upstream**: the 12-byte IV is `[8 random bytes][4 counter bytes (big-endian)]`.
The counter increments after each block encrypted. The CA rejects IV reuse by
checking that the random component of an incoming decryption IV differs from its
own encryption IV.

**ndn-rs**: generates a fresh uniformly-random 12-byte IV per call. For a
single-round `pin` challenge this passes — `decryptionIv` is empty on first
contact so the counter check is skipped. For multi-round exchanges the counter
check would fire.

**Fix required:** use the structured `[random 8][counter 4]` IV layout and
maintain the counter across rounds.

---

## Summary

| Gap | Severity | Status (2026-05-08) |
|-----|----------|---------------------|
| L1 cert_request is custom blob, not NDN Certificate | BLOCKER | **CLOSED** — `new_request_body()` builds self-signed NDN Certificate via `encode_cert_data()` |
| L2 request-id in AppParams, not Interest name | BLOCKER | **CLOSED** — `request_id_bytes()` accessor; callers append as name component |
| L3 CHALLENGE AppParams outer TLV layout wrong | BLOCKER | **CLOSED** — `ChallengeRequestTlv` is now `{IV, AuthTag, EncryptedPayload}` only |
| L4 SelectedChallenge outside encrypted plaintext | BLOCKER | **CLOSED** — `challenge_request_body()` prepends `SelectedChallenge (0xA1)` inside plaintext |
| L5 CHALLENGE response not decrypted | BLOCKER | **CLOSED** — `handle_challenge_response()` calls `open_envelope()` first |
| L6 cert not embedded in response | BLOCKER | **CLOSED** — `issued_cert_name()` returns name; callers fetch cert separately |
| L7 Interests unsigned | BLOCKER | **CLOSED** — `signer()` accessor exposed; callers (enroll.rs, mgmt_ndn.rs) sign Interests |
| L8 IV counter semantics | MINOR | **CLOSED** — `new_encryption_iv()` + `advance_iv_counter()` in ecdh.rs |

## Resolution (2026-05-08)

All 8 gaps closed in commits 8891a3d–335f5d5 on branch `main`.

Remaining gate: **live interop against `ndncert-ca-server`** — BLOCKED on CA
network infrastructure. The `INTEROP-SCRIPT` witness (`g04_nlsr_interop.sh`
pattern) cannot run until a CA is reachable. Protocol-level RUST-UNIT tests
all pass (`cargo test -p ndn-cert`).

Reverify recipe:
```
# RUST-UNIT
cargo test -p ndn-cert -- ecdh tlv c13  # expected: all pass

# INTEROP-SCRIPT (blocked on CA infra)
# ndncert-ca-server --config ca.conf &
# cargo run --bin ndn-fwd -- enroll /ca-prefix pin:TOKEN
```
