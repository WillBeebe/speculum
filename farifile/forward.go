package farifile

import (
	"time"

	farifile "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	// Wire format 8-byte magic headers.
	MagicFarib = farifile.MagicFarib
	MagicFaris = farifile.MagicFaris
	MagicFarix = farifile.MagicFarix

	// Canonical schema identifiers.
	TextSchema      = farifile.TextSchema
	BinarySchema    = farifile.BinarySchema
	SignedSchema    = farifile.SignedSchema
	EncryptedSchema = farifile.EncryptedSchema

	// CipherSuite identifies the .farix multi-recipient encryption suite.
	CipherSuite = farifile.CipherSuite

	// InnerKindFaris is the required InnerKind for .farix headers.
	InnerKindFaris = "faris"

	// Bounds enforced fail-closed by encoders and decoders.
	MaxFileBytes            = farifile.MaxFileBytes
	MaxFrameBytes           = farifile.MaxFrameBytes
	MaxFrames               = farifile.MaxFrames
	MaxBinaryMetaBytes      = farifile.MaxBinaryMetaBytes
	MaxSignedHeaderBytes    = farifile.MaxSignedHeaderBytes
	MaxEncryptedHeaderBytes = farifile.MaxEncryptedHeaderBytes
	MaxRecipients           = farifile.MaxRecipients
	MaxLabels               = farifile.MaxLabels
	MaxLabelKeyBytes        = 128
	MaxLabelValueBytes      = 1024

	// .farib header flags (bits 2..15 must be 0).
	FlagFaribHasUTF8 = farifile.FlagFaribHasUTF8
	FlagFaribPacked  = farifile.FlagFaribPacked

	// .faris header flags (bits 1..15 must be 0).
	FlagFarisEmbedded = farifile.FlagFarisEmbedded
	FlagFarisDetached = farifile.FlagFarisDetached

	// .farix flags (all bits must be 0).
	FlagFarixDefault uint16 = 0x0000

	// .farib frame kinds (uint16 big-endian).
	FrameFariUTF8        = farifile.FrameFariUTF8
	FrameFari4Canon      = farifile.FrameFari4Canon
	FramePacked1         = farifile.FramePacked1
	FrameTimelineGorilla = farifile.FrameTimelineGorilla
	FrameRawBytes        = farifile.FrameRawBytes

	// Content kinds for .faris / .farix headers.
	ContentKindFari            = farifile.ContentKindFari
	ContentKindFarib           = farifile.ContentKindFarib
	ContentKindRaw             = farifile.ContentKindRaw
	ContentKindSpeculumCapsule = farifile.ContentKindSpeculumCapsule
	ContentKindAttestation     = farifile.ContentKindAttestation

	// Retention policy modes for .faris and .farix files.
	RetentionEphemeral = farifile.RetentionEphemeral
	RetentionStandard  = farifile.RetentionStandard
	RetentionArchival  = farifile.RetentionArchival
	RetentionPinned    = farifile.RetentionPinned
)

var (
	// ErrInvalidMagic indicates unrecognized or mismatched 8-byte wire magic.
	ErrInvalidMagic = farifile.ErrInvalidMagic

	// ErrInvalidFormat indicates malformed framing, bounds, flags, or JSON.
	ErrInvalidFormat = farifile.ErrInvalidFormat

	// ErrTampered indicates checksum, footer digest, AEAD tag, or integrity mismatch.
	ErrTampered = farifile.ErrTampered

	// ErrSignatureInvalid indicates Ed25519 signature or pinned key verification failure.
	ErrSignatureInvalid = farifile.ErrSignatureInvalid

	// ErrExpired indicates the file's ExpiresAtUTC is at or before the evaluation clock.
	ErrExpired = farifile.ErrExpired

	// ErrRecipientNotFound indicates no RecipientSlot matches the decrypting identity.
	ErrRecipientNotFound = farifile.ErrRecipientNotFound

	// ErrRetentionViolation indicates invalid or inconsistent RetentionPolicy metadata.
	ErrRetentionViolation = farifile.ErrRetentionViolation

	// ErrSignerMismatch indicates inner/outer signer or lifecycle metadata mismatch.
	ErrSignerMismatch = farifile.ErrSignerMismatch
)

// Type aliases preserve exact Go type identity with github.com/WillBeebe/fari/file.
type (
	Metadata        = farifile.Metadata
	Frame           = farifile.Frame
	BinaryFile      = farifile.BinaryFile
	RetentionPolicy = farifile.RetentionPolicy
	SignedHeader    = farifile.SignedHeader
	SignOptions     = farifile.SignOptions
	SignedFile      = farifile.SignedFile
	RecipientSlot   = farifile.RecipientSlot
	EncryptedHeader = farifile.EncryptedHeader
	EncryptOptions  = farifile.EncryptOptions
	EncryptedFile   = farifile.EncryptedFile
	InspectSummary  = farifile.InspectSummary
)

// CanonicalizeFari converts a UTF-8 .fari text document into its canonical
// representation and returns the canonical bytes along with its lowercase hex
// SHA-256 digest.
func CanonicalizeFari(src []byte) ([]byte, string, error) {
	return farifile.CanonicalizeFari(src)
}

// EncodeBinary serializes bf into the canonical .farib big-endian wire format.
func EncodeBinary(bf BinaryFile) ([]byte, error) {
	return farifile.EncodeBinary(bf)
}

// DecodeBinary parses and fail-closed verifies a canonical .farib file.
func DecodeBinary(data []byte) (BinaryFile, error) {
	return farifile.DecodeBinary(data)
}

// Sign produces a canonical Ed25519-signed .faris file (embedded or detached)
// over payload using signer.
func Sign(signer nex.Identity, payload []byte, opts SignOptions) ([]byte, error) {
	return farifile.Sign(signer, payload, opts)
}

// VerifySigned verifies an embedded .faris file against a separately pinned
// Nexum v3 public key at UTC clock now (defaulting to time.Now().UTC()).
func VerifySigned(data []byte, pinned nex.Public, now time.Time) (SignedFile, error) {
	return farifile.VerifySigned(data, pinned, now)
}

// VerifyDetached verifies a detached .faris signature file over external
// payload bytes against a separately pinned Nexum v3 public key at UTC clock now.
func VerifyDetached(sigData, payload []byte, pinned nex.Public, now time.Time) (SignedFile, error) {
	return farifile.VerifyDetached(sigData, payload, pinned, now)
}

// Encrypt creates a multi-recipient sign-then-encrypt .farix file.
func Encrypt(sender nex.Identity, recipients []nex.Public, payload []byte, opts EncryptOptions) ([]byte, error) {
	return farifile.Encrypt(sender, recipients, payload, opts)
}

// Decrypt fail-closed verifies and decrypts a .farix file for recipient using
// a separately pinned senderPub at UTC clock now (defaulting to time.Now().UTC()).
func Decrypt(data []byte, recipient nex.Identity, senderPub nex.Public, now time.Time) (SignedFile, EncryptedFile, error) {
	return farifile.Decrypt(data, recipient, senderPub, now)
}

// Inspect detects the fari/file/v1 wire format (.fari, .farib, .faris, .farix),
// validates framing/checksums without requiring any private key, and returns
// an InspectSummary.
func Inspect(data []byte) (InspectSummary, error) {
	return farifile.Inspect(data)
}
