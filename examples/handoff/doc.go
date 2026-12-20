// Package handoff verifies exported Nexum V3 TaskHandoffV3 proofs against
// independently supplied task/result pins and local artifact files, emitting
// Legatus-compatible agent-report/v1 receipts for Speculum.
//
// Scope and trust boundary:
//
// This package performs strictly offline verification of JSON-serialized
// nex.TaskHandoffV3 bundles exported from the Comlink/Nectere ecosystem (or
// constructed locally via native Nexum V3 APIs). It makes no network calls
// and makes no claim of live Comlink or Nectere exchange.
//
// Security invariants enforced by this package:
//   - Independently supplied pins: expectedTaskID and expectedResultHash must
//     be provided separately by the caller from an authenticated coordination
//     channel; they are never derived from the untrusted handoff bundle.
//   - Bounded inputs: both the JSON handoff payload and the local artifact
//     stream are strictly size-bounded before decoding/hashing.
//   - Strict JSON decoding: nex.DecodeStrictJSON rejects invalid UTF-8/BOM,
//     duplicate keys, unknown fields, non-object/null roots, excessive nesting,
//     and trailing JSON tokens or bytes.
//   - Cryptographic verification: nex.VerifyTaskHandoffV3 verifies task
//     specification integrity, TaskClaimV3 signature, ProtocolSpecV3 binding,
//     signed V3 transcript (StageReport/GradedReview), TaskTerminalBindingV3,
//     and derived TaskResult hash.
//   - Accepted outcome & exact single chosen slot: verification requires
//     result.Outcome == nex.TaskAccepted and exactly one binding matching the
//     caller-chosen named slot.
//   - Local artifact integrity: the local artifact file is streamed through
//     SHA-256 and compared in constant time against the verified slot digest.
package handoff
