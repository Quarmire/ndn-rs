# Face-system Tier 5 witness transcripts

Three after-transcripts captured for the Tier-5 deferred-items witnesses:

- `face_notification_semantic_events.sh` — Tier 4 §B emission paths reach
  subscribers end-to-end through the mgmt dispatcher; refused-option
  events carry the matching field/reason.
- `ndnctl_face_list_filters.sh` — `--scheme` / `--remote` / `--local`
  filters honour AND semantics on the `face list` output.
- `face_create_idempotent.sh` — re-attaching an existing URI returns
  `200 OK` with the existing face id, partial option-applies collect
  into `body.partial_failures`.

No before-transcripts: these witnesses are scaffolds for new behaviour
the same commit batch lands, not regressions on existing code. Each
script is self-validating (RUST-UNIT / RUST-INTEG steps); rerunning
against a checkout without the Tier-5 §F/§G/§H commits would exit 1.
