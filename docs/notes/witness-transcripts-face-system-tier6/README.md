# Face-system Tier 6 witness transcripts

Two after-transcripts for the Tier-6 engine-wiring + cross-impl
witnesses:

- `face_lifecycle_engine_wiring.sh` — pins the engine-side wiring
  that lands the Tier 3 / Tier 4 trait seams: CongestionMarking
  queue-depth closure injection (§I), Reliability retx pump on the
  face_sender retx tick (§J), and `FaceLifecycleSink` Up/Down
  publishing from mount_management (§K).  Includes the
  `engine_up_and_mgmt_created_both_publish_on_face_create`
  end-to-end integration test.

- `nfdc_interop_face_list.sh` — cross-implementation contract that
  NFD's `nfdc face list` decodes the ndn-rs FaceStatus dataset.
  Exits 2 (SKIP) until `nfdc` is on the testbed PATH; flipping the
  testbed setup trips it to a real assertion.  The scaffold lands so
  a Tier-6 commit cannot accidentally drop the cross-impl contract.

No before-transcripts: the witnesses were authored alongside the
implementation in the same commit batch (Tier 6).
