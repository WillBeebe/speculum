package farifile

import (
	"errors"
	"io"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	// Wire format 8-byte magic headers.
	MagicFarib = "FARIB1\x00\x01"
	MagicFaris = "FARIS1\x00\x01"
	MagicFarix = "FARIX1\x00\x01"

	// Canonical schema identifiers.
	TextSchema      = "fari/file/text/v1"
	BinarySchema    = "fari/file/binary/v1"
	SignedSchema    = "fari/file/signed/v1"
	EncryptedSchema = "fari/file/encrypted/v1"

	// CipherSuite identifies the .farix multi-recipient encryption suite.
	CipherSuite = "X25519-HKDF-SHA256-AES-256-GCM"

	// InnerKindFaris is the required InnerKind for .farix headers.
	InnerKindFaris = "faris"

	// Bounds enforced fail-closed by encoders and decoders.
	MaxFileBytes            = 64 << 20 // 64 MiB
	MaxFrameBytes           = 16 << 20 // 16 MiB
	MaxFrames               = 65536
	MaxBinaryMetaBytes      = 16384
	MaxSignedHeaderBytes    = 65536
	MaxEncryptedHeaderBytes = 1 << 20 // 1 MiB
	MaxRecipients           = 256
	MaxLabels               = 32
	MaxLabelKeyBytes        = 128
	MaxLabelValueBytes      = 1024

	// .farib flags (bits 2..15 MUST be 0).
	FlagFaribHasUTF8 uint16 = 0x0001
	FlagFaribPacked  uint16 = 0x0002

	// .faris flags (bits 1..15 MUST be 0).
	FlagFarisEmbedded uint16 = 0x0000
	FlagFarisDetached uint16 = 0x0001

	// .farix flags (all bits MUST be 0).
	FlagFarixDefault uint16 = 0x0000

	// .farib frame kinds (uint16 big-endian).
	FrameFariUTF8        uint16 = 1
	FrameFari4Canon      uint16 = 2
	FramePacked1         uint16 = 3
	FrameTimelineGorilla uint16 = 4
	FrameRawBytes        uint16 = 5

	// Content kinds for .faris / .farix headers.
	ContentKindFari            = "fari"
	ContentKindFarib           = "farib"
	ContentKindRaw             = "raw"
	ContentKindSpeculumCapsule = "speculum-capsule"
	ContentKindAttestation     = "attestation"

	// Retention policy modes.
	RetentionEphemeral = "ephemeral"
	RetentionStandard  = "standard"
	RetentionArchival  = "archival"
	RetentionPinned    = "pinned"
)

var (
	// ErrInvalidMagic indicates unrecognized or mismatched 8-byte wire magic.
	ErrInvalidMagic = errors.New("farifile: invalid magic")

	// ErrInvalidFormat indicates malformed framing, bounds, flags, or JSON.
	ErrInvalidFormat = errors.New("farifile: invalid format")

	// ErrTampered indicates checksum, footer digest, AEAD tag, or integrity mismatch.
	ErrTampered = errors.New("farifile: tampered data")

	// ErrSignatureInvalid indicates Ed25519 signature or pinned key verification failure.
	ErrSignatureInvalid = errors.New("farifile: invalid signature")

	// ErrExpired indicates the file's ExpiresAtUTC is at or before the evaluation clock.
	ErrExpired = errors.New("farifile: expired")

	// ErrRecipientNotFound indicates no RecipientSlot matches the decrypting identity.
	ErrRecipientNotFound = errors.New("farifile: recipient not found")

	// ErrRetentionViolation indicates invalid or inconsistent RetentionPolicy metadata.
	ErrRetentionViolation = errors.New("farifile: retention violation")

	// ErrSignerMismatch indicates inner/outer signer or lifecycle metadata mismatch.
	ErrSignerMismatch = errors.New("farifile: signer mismatch")
)

// Metadata is the canonical compact JSON header stored inside a .farib file.
type Metadata struct {
	Schema       string `json:"schema"`
	ContentType  string `json:"content_type,omitempty"`
	SourceSHA256 string `json:"source_sha256,omitempty"`
	Profile      string `json:"profile,omitempty"`
	Codec        string `json:"codec,omitempty"`
}

// Frame is a single content-addressed frame inside a .farib container.
type Frame struct {
	Kind          uint16 `json:"kind"`
	Flags         uint16 `json:"flags"`
	PayloadSHA256 string `json:"payload_sha256"`
	Payload       []byte `json:"payload"`
}

// BinaryFile represents a decoded or encoded .farib canonical binary file.
type BinaryFile struct {
	Flags         uint16   `json:"flags"`
	CreatedUnixNs uint64   `json:"created_unix_ns"`
	Metadata      Metadata `json:"metadata"`
	Frames        []Frame  `json:"frames"`
	FooterSHA256  string   `json:"footer_sha256"`
}

// RetentionPolicy defines lifecycle retention bounds for .faris and .farix files.
type RetentionPolicy struct {
	Mode              string `json:"mode"`
	MinRetainUntilUTC string `json:"min_retain_until_utc,omitempty"`
	MaxRetainUntilUTC string `json:"max_retain_until_utc,omitempty"`
	DeleteAfterExpiry bool   `json:"delete_after_expiry,omitempty"`
}

// SignedHeader is the canonical compact JSON metadata signed in a .faris file.
type SignedHeader struct {
	Schema              string            `json:"schema"`
	SignerID            string            `json:"signer_id"`
	SignerEd25519SHA256 string            `json:"signer_ed25519_sha256"`
	SignerPublic        nex.Public        `json:"signer_public"`
	ContentKind         string            `json:"content_kind"`
	ContentSHA256       string            `json:"content_sha256"`
	ContentSize         int64             `json:"content_size"`
	CreatedAtUTC        string            `json:"created_at_utc"`
	ExpiresAtUTC        string            `json:"expires_at_utc,omitempty"`
	Retention           *RetentionPolicy  `json:"retention,omitempty"`
	Labels              map[string]string `json:"labels,omitempty"`
}

// SignOptions configures .faris signing.
type SignOptions struct {
	ContentKind  string
	Detached     bool
	CreatedAtUTC time.Time
	ExpiresAtUTC time.Time
	Retention    *RetentionPolicy
	Labels       map[string]string
}

// SignedFile represents a verified or constructed .faris signed file.
type SignedFile struct {
	Flags        uint16       `json:"flags"`
	Header       SignedHeader `json:"header"`
	Payload      []byte       `json:"payload,omitempty"`
	Signature    []byte       `json:"signature"`
	FooterSHA256 string       `json:"footer_sha256"`
}

// RecipientSlot stores one X25519+HKDF-SHA256+AES-256-GCM wrapped CEK.
type RecipientSlot struct {
	RecipientID     string `json:"recipient_id"`
	EphemeralX25519 string `json:"ephemeral_x25519_b64"`
	WrapNonce       string `json:"wrap_nonce_b64"`
	WrappedCEK      string `json:"wrapped_cek_b64"`
}

// EncryptedHeader is the canonical compact JSON header of a .farix file.
type EncryptedHeader struct {
	Schema              string           `json:"schema"`
	FileID              string           `json:"file_id"`
	SenderID            string           `json:"sender_id"`
	SenderEd25519SHA256 string           `json:"sender_ed25519_sha256"`
	SenderPublic        nex.Public       `json:"sender_public"`
	CipherSuite         string           `json:"cipher_suite"`
	InnerKind           string           `json:"inner_kind"`
	CreatedAtUTC        string           `json:"created_at_utc"`
	ExpiresAtUTC        string           `json:"expires_at_utc,omitempty"`
	Retention           *RetentionPolicy `json:"retention,omitempty"`
	Recipients          []RecipientSlot  `json:"recipients"`
}

// EncryptOptions configures .farix multi-recipient sign-then-encrypt.
type EncryptOptions struct {
	ContentKind  string
	CreatedAtUTC time.Time
	ExpiresAtUTC time.Time
	Retention    *RetentionPolicy
	Labels       map[string]string
	Rand         io.Reader // nil defaults to crypto/rand.Reader
	FixedFileID  *[16]byte // deterministic override when Rand != nil
}

// EncryptedFile represents the parsed envelope of a .farix file.
type EncryptedFile struct {
	Header         EncryptedHeader `json:"header"`
	PayloadNonce   []byte          `json:"payload_nonce"`
	CiphertextLen  uint64          `json:"ciphertext_len"`
	OuterSignature []byte          `json:"outer_signature"`
	FooterSHA256   string          `json:"footer_sha256"`
}

// InspectSummary reports unencrypted wire metadata for any fari/file/v1 format.
type InspectSummary struct {
	Format        string           `json:"format"` // fari|farib|faris|farix
	Schema        string           `json:"schema"`
	SignerID      string           `json:"signer_id,omitempty"`
	ContentKind   string           `json:"content_kind,omitempty"`
	ContentSHA256 string           `json:"content_sha256,omitempty"`
	ContentSize   int64            `json:"content_size,omitempty"`
	CreatedAtUTC  string           `json:"created_at_utc,omitempty"`
	ExpiresAtUTC  string           `json:"expires_at_utc,omitempty"`
	Retention     *RetentionPolicy `json:"retention,omitempty"`
	RecipientIDs  []string         `json:"recipient_ids,omitempty"`
	FooterSHA256  string           `json:"footer_sha256,omitempty"`
}
