// Package interop provides offline interoperability adapters between Speculum
// and external software supply-chain formats:
//
//   - in-toto Statement v1 (https://in-toto.io/Statement/v1) and DSSE v1
//     envelopes signed/verified with Ed25519 over pinned Nexum v3.3.0 keys.
//   - SLSA Provenance v1.0 (https://slsa.dev/provenance/v1) export and import
//     for Speculum build attestations, verification methods, and environments.
//   - Offline Sigstore Bundle v0.3 (application/vnd.dev.sigstore.bundle.v0.3+json)
//     digest/signature reference formatting and verification for messageSignature
//     and dsseEnvelope bundles against pinned Nexum public keys.
//   - SPDX 2.3/3.0 JSON and CycloneDX 1.5/1.6 JSON SBOM parsing, export,
//     canonicalization, and deterministic digest/package binding for Speculum
//     provenance and environment inputs.
//
// Security invariants: this package performs strictly offline verification
// against caller-pinned keys and digests, never performs network I/O, and never
// imports os/exec or executes external binaries.
package interop
