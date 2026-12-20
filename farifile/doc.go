// Package farifile implements the canonical fari/file/v1 wire formats
// (.fari, .farib, .faris, .farix) byte-for-byte identically to
// github.com/WillBeebe/fari/wire/file.
//
// Formats:
//   - .fari: canonical UTF-8 text (BOM stripped, LF line endings, trailing LF,
//     no NUL bytes) with SHA-256 content addressing.
//   - .farib: canonical big-endian framed binary container with strict compact
//     JSON metadata, per-frame SHA-256 integrity, and trailing file SHA-256.
//   - .faris: Ed25519 signed container (embedded or detached) bound to a
//     separately pinned Nexum v3 public key, with UTC expiry and retention
//     policy metadata.
//   - .farix: multi-recipient sign-then-encrypt container wrapping an inner
//     embedded .faris inside X25519 + HKDF-SHA256 + AES-256-GCM encryption
//     and an outer Ed25519 signature verified fail-closed before any ECDH or
//     AEAD decryption.
//
// Security invariant: this package uses only Go stdlib and
// github.com/WillBeebe/nexum/v3/nex, and never imports os/exec or spawns
// subprocesses.
package farifile
