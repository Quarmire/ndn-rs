# Issue to file (deferred): NDN TLV registry submission for ndn-rs face-system extensions

**Status:** notes-to-file. Do NOT file the upstream issue until Tier 5
of the face-system redesign lands and the codes are verified in
shipped wire traffic. Per
`feedback_release_and_issue_workflow` — don't file external issues
ahead of in-tree implementation.

**Context:** the face-system redesign
(`docs/notes/face-system-design-2026-05-20.md`) introduces new TLVs
in two ranges:
- LP-layer experimental range `0x500..=0x5FF` (NDNLPv2 explicit
  experimental allocation).
- NFD-mgmt extension range `0xD0..=0xEF` (ndn-rs-private; verified
  not in use by ndn-cxx / NFD / ndnd as of the draft).

Full allocations list:
`docs/notes/ndn-rs-tlv-allocations-2026-05-20.md`.

**Where to file when ready:**
- Cross-impl registry: `redmine.named-data.net/projects/nfd/wiki/PacketTLVs`
  (LP allocations).
- NFD-mgmt extensions: file in
  `github.com/named-data/ndn-cxx` issues if we want them mainlined,
  otherwise leave as ndn-rs-private app codes.

**Defer until:** every code in this list has been observed in actual
ndn-rs wire traffic (Tier 3 reliability witness + Tier 4 ndn-ctl
notification stream witness). Filing earlier risks asking the registry
to allocate codes we then renumber.

**Pre-filing checklist:**
- [ ] All codes survive the Tier 5 docs revisit unchanged.
- [ ] No collision found by the audit checklist in
      `ndn-rs-tlv-allocations-2026-05-20.md`.
- [ ] At least one cross-impl interop test (e.g. ndn-cxx client
      reading our `faces/list`) confirms NFD-compatible decoding
      tolerates the new fields.
- [ ] User has reviewed and approved the filing draft.

**Out of scope for the immediate face-system redesign.**
