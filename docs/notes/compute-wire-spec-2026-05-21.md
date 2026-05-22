# NDN In-Network Compute — wire spec (draft)

Status: **author-led draft**, version 0.1, 2026-05-21. Not a community-adopted
spec. Intended to be implementable by any NDN library; designed to align with
NFN (Tschudin & Sifalakis, ACM ICN 2014) and RICE (Król et al., ACM ICN 2018 /
`draft-kutscher-icnrg-rice-00`) rather than diverge from them. Companion design:
[`compute-design-2026-05-21.md`](compute-design-2026-05-21.md).

The keywords MUST, SHOULD, MAY are per RFC 2119.

## 1. Scope

Defines how a *computation* is requested and answered over NDN Interest/Data:
the naming convention, the determinism contract that governs caching and PIT
aggregation, the request/response encoding, and the thunk + reflexive-pull
extensions for long-running, large-input, or authenticated computations. It does
**not** mandate an execution engine, a function language, or a placement policy.

Three conformance levels (§12):

- **L1 Direct call** — request and result fit the name / one Data. MUST.
- **L2 Thunked** — long-running computations via thunk handles. SHOULD.
- **L3 Reflexive** — large or authenticated inputs pulled by reference. MAY.

## 2. Terminology

- **Function**: a named, routable computation. Its *function prefix* is the
  routable portion (e.g. `/calc/add`).
- **Invocation name**: the full Interest name identifying one call.
- **Transparent** computation: result depends only on the invocation name
  (referentially transparent). Cacheable; PIT-aggregatable.
- **Opaque** computation: result may differ per call (non-deterministic, or
  depends on hidden server state). Not cacheable across calls.
- **Thunk**: a Data packet that names a not-yet-ready result plus a completion
  estimate; the client later Interests the thunk name to collect the result.

## 3. Naming

### 3.1 Direct-call form (L1, default)

```
/<function-prefix> / <arg-component>* [ / <nonce> ] [ / NFN ]
```

- The function prefix MUST be routable to a node that holds the function.
- Small arguments MAY be carried as `GenericNameComponent`s after the prefix.
  Arguments that do not fit, or that are sensitive, MUST instead be passed by
  the L3 reflexive mechanism (§8) or as `ApplicationParameters` (§5).
- For opaque functions, an unpredictable **nonce component** (§4) MUST be the
  last component before any trailing marker.

### 3.2 NFN expression form (optional, `nfn` feature)

For cross-library interop with NFN/CCN-lite, a computation MAY be expressed as a
λ-expression name terminated by a literal **`NFN` marker** component
(`GenericNameComponent`, value = ASCII `NFN`):

```
/func/combine("Hello",/data/obj1)/NFN
```

A node that does not implement NFN reduction MUST NOT claim the `/NFN` prefix in
its FIB. A node that does implement it treats the leading components as a
reducible expression, dereferencing argument *names* via ordinary sub-Interests
(β-reduction), and returns the result Data named by the original expression.
Expression results are transparent by definition (§4) and cached keyed on the
expression. ndn-rs gates the reduction engine behind a feature; the marker and
encoding are specified here so non-reducing nodes interoperate at the naming
layer.

## 4. Determinism contract (normative — governs caching)

Every function is declared transparent or opaque.

- **Transparent.** The invocation name MUST fully determine the result. The
  result Data MAY set a non-zero `FreshnessPeriod`. Forwarders MAY cache it and
  MAY aggregate concurrent identical invocations into a single PIT entry and a
  single execution.
- **Opaque.** The invocation name MUST include an unpredictable nonce component
  (≥ 64 bits, `GenericNameComponent`). The result Data SHOULD set
  `FreshnessPeriod = 0`. Forwarders MUST NOT serve a cached result to a
  different invocation name.

Rationale and an interop hazard worth stating loudly: a compliant
implementation MUST NOT rely on the `ParametersSha256DigestComponent` (PSDC,
TLV `0x02`) to distinguish two opaque calls that share a name but differ in
`ApplicationParameters`. Some forwarders — ndn-rs among them — strip the PSDC
before PIT/CS keying, so two such Interests would collapse onto one entry and
one result. Disambiguation MUST be a name component, never the
`ApplicationParameters` digest. (This matches RICE's "opaque computations need
an unpredictable name component" rule.)

## 5. Request encoding

Structured arguments and invocation metadata are carried in the Interest's
`ApplicationParameters` (TLV `0x24`) as a single `ComputeRequest` sub-TLV:

```
ComputeRequest        = COMPUTE-REQUEST-TYPE TLV-LENGTH
                          ComputeFlags
                          *ComputeArg
                          [ ResultName ]            ; for thunk/reflexive correlation
ComputeFlags          = COMPUTE-FLAGS-TYPE TLV-LENGTH NonNegativeInteger
                          ; bit0 = opaque, bit1 = thunk-acceptable, bit2 = reflexive-inputs
ComputeArg            = COMPUTE-ARG-TYPE TLV-LENGTH *OCTET   ; opaque to the network
ResultName            = COMPUTE-RESULTNAME-TYPE TLV-LENGTH Name
```

An Interest that carries `ApplicationParameters` MUST also carry the matching
PSDC per Packet Format v0.3 (the forwarder may strip it for keying per §4, but
it MUST be present and correct on the wire so non-stripping forwarders verify
it). Argument *bytes* are application-defined; the `ComputeArg` framing exists
only so a generic forwarder can count and bound them.

A request whose flags or arguments are too large for one Interest MUST use L3
reflexive inputs (§8).

## 6. Direct response (L1)

The result is an ordinary Data packet **named by the invocation name** (after
PSDC stripping, where applicable). Content type `Blob`. Signing per the
application's trust model; a computing node SHOULD sign results with an identity
the consumer can validate. Freshness per §4.

On failure the node returns a Nack (`NackReason::NoRoute`/application-defined) or
an application error Data (an error sub-TLV in content), never a malformed Data.

## 7. Thunks — long-running computations (L2)

When a computation cannot complete within roughly one RTT and the request set
`thunk-acceptable`, the node MUST NOT hold the PIT entry open. Instead it
immediately returns a **thunk Data** named by the invocation name, whose content
is:

```
Thunk         = THUNK-TYPE TLV-LENGTH
                  ThunkName             ; Name the client re-Interests for the result
                  CompletionEstimate    ; THUNK-ETA-TYPE; milliseconds, NonNegativeInteger
ThunkName     = THUNK-NAME-TYPE TLV-LENGTH Name
```

`ThunkName` MUST unambiguously identify the computing node, the instantiated
method, and its internal state (input set, chunk number). The client waits the
estimate, then Interests `ThunkName`:

- if ready, the node returns the result Data (chunked under `ThunkName` if
  large, RDR-style);
- if not ready, the node returns an updated thunk (same `ThunkName`, revised
  estimate).

For transparent functions, identical thunks let multiple clients share one PIT
entry. For opaque functions, `ThunkName` MUST carry the §4 nonce so thunks stay
distinct.

## 8. Reflexive inputs — large / authenticated parameters (L3)

When `reflexive-inputs` is set, parameters are pulled *by reference* from the
consumer rather than pushed in the Interest, following RICE's I1→I2→D2→D1 order
on top of reflexive forwarding (`draft-oran-icnrg-reflexive-forwarding`):

1. **I1** consumer→node: the invocation Interest carries a **reflexive name
   component** (an unpredictable ≥64-bit value; reuse the reflexive-forwarding
   `T_REFLEXIVE_NAME` TLV where the host stack supports it). Forwarders install
   a temporary reverse FIB entry for that name toward the incoming face.
2. **I2** node→consumer: the node Interests a name derived from the reflexive
   name to request parameters / run a key exchange.
3. **D2** consumer→node: the consumer returns the parameters (and auth material)
   as Data over the reverse path.
4. **D1** node→consumer: the node returns either the result (short compute) or a
   thunk (§7).

A node that does not implement L3 MUST ignore the reflexive component and treat
the call as L1 (answering from in-name arguments or Nacking if insufficient).

## 9. Authorization & accounting

Authorization is layered, not invented here:

- **Request authenticity**: invocation Interests MAY be signed
  (`InterestSignatureInfo`); nodes enforcing access control validate the signer
  against a trust schema and MUST apply replay protection (nonce/timestamp/seq).
- **Parameter confidentiality**: handled by the L3 key exchange (D2), out of
  scope to standardize here beyond the message ordering.
- **Accounting**: a node MAY reject with an application error carrying a
  quota/credit reason; standardized accounting tokens are future work.

## 10. Errors

| Condition | Wire response |
|---|---|
| No function at prefix | Nack `NoRoute` |
| Bad/oversized arguments | application error Data (error sub-TLV) |
| Unauthorized | application error Data, `reason=unauthorized` |
| Transient overload | Nack `Congestion` |
| Not ready (thunk) | updated thunk Data |

## 11. TLV code table (provisional, application-scoped)

These live inside `ApplicationParameters` / Data content and are *application
TLVs*, so they do not occupy NDN packet-format codepoints. Codes are provisional
pending interop and MAY change before v1.

| Name | Type (hex) |
|---|---|
| `ComputeRequest` | `0xC900` |
| `ComputeFlags` | `0xC901` |
| `ComputeArg` | `0xC903` |
| `ComputeResultName` | `0xC905` |
| `Thunk` | `0xC910` |
| `ThunkName` | `0xC911` |
| `ThunkEta` | `0xC913` |
| `ComputeError` | `0xC920` |

`NFN` marker: literal `GenericNameComponent` (TLV `0x08`) with value `NFN`.
Reflexive name: reuse `T_REFLEXIVE_NAME` from reflexive-forwarding where
available, else a `GenericNameComponent` nonce.

## 12. Conformance

- **L1 (MUST)**: §3.1 direct naming, §4 determinism, §5 request, §6 response,
  §10 errors.
- **L2 (SHOULD)**: §7 thunks.
- **L3 (MAY)**: §8 reflexive inputs.
- **NFN (MAY)**: §3.2 expression naming + reduction.

An implementation advertises its level out of band; clients fall back to L1.

## 13. References

- Tschudin & Sifalakis, *Named Functions and Cached Computations*, ACM ICN 2014.
- Marxer, *Introduction to NFN*, ACM ICN 2017 tutorial; PiCN docs (cn-uofbasel).
- Król et al., *RICE: Remote Method Invocation in ICN*, ACM ICN 2018;
  `draft-kutscher-icnrg-rice-00`.
- Oran, *Reflexive Forwarding for CCNx and NDN*,
  `draft-oran-icnrg-reflexive-forwarding`.
- Król & Psaras, *NFaaS: Named Function as a Service*, ACM ICN 2017.
- ndn-rs PIT substrate-extension doctrine, `ARCHITECTURE.md`.
