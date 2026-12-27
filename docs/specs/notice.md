# Notices (`ndn-notice`, M2)

Status: normative; being built at refounding stage 5 (SHAPES-DATA-CORE §13.5). Names, wire and
reasons are here; publishing and following are added as they are built. Crate
`crates/app/ndn-notice`, depending on `ndn-object`, `ndn-policy`, `ndn-refusal`, `ndn-packet`
and `ndn-tlv`; never on `ndn-heap`, `ndn-access` or `ndn-namespace`.

A device that writes in a collection says so in signed, numbered **notices**, each listing the
full names of new versions; the devices that follow the collection's group fetch what they name.
A notice decides nothing: whether a version counts is [policy.md](policy.md)'s verdict alone. A
Sync Interest is not signed and only says "look": a number in one is never believed.

The key words MUST, MUST NOT, SHOULD and MAY are as in RFC 2119.

## 1. Names

One group per policy (`O`, `pid`); its id is `gid` = SHA-256(`"ndn-notice/group/1"` ‖ `O`'s Name
TLV ‖ `pid`'s Name TLV)[..16].

| What | Name | Signed by |
|---|---|---|
| group | `/<O>/32=sync/<gid>`: `gid` one generic component of 16 octets | – |
| Sync Interest | `/<O>/32=sync/<gid>/v=2` (ndn-sync, dialect `V2`) | nobody |
| notice | `/<D>/32=ntc/<gid>/seq=<n>` | `D`'s device key |

- `D` is the device name: not empty, not under `/localhost` or `/localhop`, without a keyword
  component, at most 100 octets as a Name TLV.
- `n` is a SequenceNum component in its shortest form, 1 ≤ `n` ≤ 2^63. A device's notices are
  numbered 1, 2, 3 … without holes.

## 2. Wire

| Type | Name | Value |
|---|---|---|
| 0x087D | `NOTICE` | the Data's Content is exactly one `NOTICE`: `N_PREV`, then 1–64 `Name` TLVs (type 7), no duplicate |
| 0x087F | `N_PREV` | exactly 32 octets: the implicit digest of this device's notice `n − 1`; absent iff `n` = 1 |

- Odd numbers are critical. The even numbers 0x087C and 0x087E are reserved for additive
  fields: an unknown even field MAY appear anywhere in `NOTICE`, and the packet is stored and
  served verbatim. An unknown odd one is `Upgrade` 96.
- The whole packet is at most 8,000 octets. Nothing is compressed.
- Each Name is a **version's full name** (`…/162=<vd>/<implicit digest>`,
  [object.md](object.md)) with the keyword `obj`, `pol`, `acl` or `key`, never `cap`, and never
  under `/localhost` or `/localhop`. A person other than `O` lists only `obj` versions of its
  own namespace; `O`'s devices may list any version. One bad Name refuses the whole notice.

## 3. Reasons

`ndn-notice` takes 96–127 in each class ([next-step.md](next-step.md) §6).

| Reason | Class, n |
|---|---|
| malformed `NOTICE` or notice Name, or a bound broken | `FixRequest` 96 |
| a Name the announcer may not list | `FixRequest` 97 |
| unknown critical field | `Upgrade` 96 |

## 4. Tests

`src/tests/wire.rs`: nw1 (round trip, bounds, order, unknown fields, the notice's Name), nw2 (who
may list what; group ids). `tests/corpus.rs`: c1, one frozen notice and the `gid` of a fixed
policy, made without this crate.
