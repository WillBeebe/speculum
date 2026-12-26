// Package capsule implements the portable, deterministic .speculum Capsule
// bundle format ("speculum/capsule/v1"), selective disclosure (redacted
// commitments and multi-recipient .farix encryption), independent capsule
// witness receipts, and the zero-os/exec ExecutionProvider handoff contract.
//
// Security invariant: this package NEVER imports os/exec or executes external
// binaries or shell commands.
package capsule

import (
	"errors"
	"io"
	"time"

	farifile "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
)

const (
	// CapsuleSchema is the canonical manifest.json schema identifier.
	CapsuleSchema = "speculum/capsule/v1"

	// RedactionsSchema is the canonical disclosure/redactions.json schema identifier.
	RedactionsSchema = "speculum/redactions/v1"

	// TreeDomain is the domain separation prefix for manifest.tree_sha256.
	TreeDomain = "speculum/capsule-tree/v1\x00"

	// WitnessRecordSchema is the signed payload schema for capsule witness receipts.
	WitnessRecordSchema = "speculum/capsule-witness/v1"

	// ExecutionRequestSchema is the data-only handoff request schema.
	ExecutionRequestSchema = "speculum/execution-request/v1"

	// ExecutionResultSchema is the data-only handoff result schema.
	ExecutionResultSchema = "speculum/execution-result/v1"

	// Disclosure modes declared in CapsuleManifest.DisclosureMode.
	DisclosureFull      = "full"
	DisclosureRedacted  = "redacted"
	DisclosureEncrypted = "encrypted"

	// Selective disclosure operations accepted by Disclose.
	DisclosePublicMetadata      = "public_metadata"
	DiscloseEncryptedRecipients = "encrypted_recipients"
	DiscloseSlotAllowlist       = "slot_allowlist"

	// Entry classification levels.
	ClassPublic     = "public"
	ClassRestricted = "restricted"
	ClassRedacted   = "redacted"

	// Hard reader/writer safety limits (bb-2-d26251e1 §3.1).
	MaxEntries    = 1024
	MaxEntryBytes = 64 << 20  // 64 MiB
	MaxTotalBytes = 128 << 20 // 128 MiB
)

var (
	// ErrCapsuleInvalid indicates malformed ZIP structure, bounds, paths, or JSON.
	ErrCapsuleInvalid = errors.New("capsule: invalid capsule")

	// ErrCapsuleTampered indicates digest, tree_sha256, undeclared file, or commitment mismatch.
	ErrCapsuleTampered = errors.New("capsule: tampered capsule")

	// ErrCapsuleNotSealed indicates a capsule lacks a valid seal.faris.
	ErrCapsuleNotSealed = errors.New("capsule: not sealed")

	// ErrSignatureInvalid indicates seal.faris or witness signature failure.
	ErrSignatureInvalid = errors.New("capsule: invalid signature")

	// ErrExpired indicates the capsule seal, manifest, or max_age window elapsed.
	ErrExpired = errors.New("capsule: expired")

	// ErrRevoked indicates a verified active revocation invalidated the capsule.
	ErrRevoked = errors.New("capsule: revoked")

	// ErrDisclosureDenied indicates invalid selective disclosure options or missing commitments.
	ErrDisclosureDenied = errors.New("capsule: disclosure denied")

	// ErrHandoffInvalid indicates a malformed or unbound ExecutionRequest/ExecutionResult.
	ErrHandoffInvalid = errors.New("capsule: invalid execution handoff")

	// ErrFileExists indicates an output path exists and force was false.
	ErrFileExists = errors.New("capsule: output file already exists")
)

// CapsuleEntry describes one logical slot inside a .speculum capsule
// (excluding manifest.json and seal.faris).
type CapsuleEntry struct {
	Path            string `json:"path"`
	SHA256          string `json:"sha256"`
	Size            int64  `json:"size"`
	MediaType       string `json:"media_type"`
	Classification  string `json:"classification"`
	Encrypted       bool   `json:"encrypted,omitempty"`
	EncryptedPath   string `json:"encrypted_path,omitempty"`
	EncryptedSHA256 string `json:"encrypted_sha256,omitempty"`
	Redacted        bool   `json:"redacted,omitempty"`
}

// CapsuleManifest is the canonical manifest.json stored inside a .speculum archive.
type CapsuleManifest struct {
	Schema              string                    `json:"schema"`
	CapsuleID           string                    `json:"capsule_id"`
	ParentCapsuleSHA256 string                    `json:"parent_capsule_sha256,omitempty"`
	CreatedAtUTC        string                    `json:"created_at_utc"`
	ExpiresAtUTC        string                    `json:"expires_at_utc,omitempty"`
	Retention           *farifile.RetentionPolicy `json:"retention,omitempty"`
	DisclosureMode      string                    `json:"disclosure_mode"`
	SourceRevision      string                    `json:"source_revision"`
	RecipeDigest        string                    `json:"recipe_digest"`
	Method              string                    `json:"method"`
	MethodPolicySHA256  string                    `json:"method_policy_sha256"`
	QuorumPolicySHA256  string                    `json:"quorum_policy_sha256"`
	Verdict             string                    `json:"verdict"`
	ReportSchema        string                    `json:"report_schema"`
	TreeSHA256          string                    `json:"tree_sha256"`
	Entries             []CapsuleEntry            `json:"entries"`
}

// RedactionEntry records the original commitment and mode for one redacted or
// .farix-encrypted capsule entry inside disclosure/redactions.json.
type RedactionEntry struct {
	Path             string `json:"path"`
	OriginalSize     int64  `json:"original_size"`
	CommitmentSHA256 string `json:"commitment_sha256"`
	Salted           bool   `json:"salted,omitempty"`
	SaltHex          string `json:"salt_hex,omitempty"`
	Mode             string `json:"mode"` // "redacted" | "encrypted"
	EncryptedPath    string `json:"encrypted_path,omitempty"`
	EncryptedSHA256  string `json:"encrypted_sha256,omitempty"`
	Reason           string `json:"reason"`
}

// RedactionsFile is the canonical disclosure/redactions.json document.
type RedactionsFile struct {
	Schema  string           `json:"schema"`
	Mode    string           `json:"mode"` // "public_metadata" | "encrypted_recipients" | "slot_allowlist"
	Entries []RedactionEntry `json:"entries"`
}

// ArtifactInput provides one artifact file to pack under artifacts/<Name>.
type ArtifactInput struct {
	Name           string
	Path           string
	Bytes          []byte
	MediaType      string
	Classification string // defaults to "public"
}

// AttestationInput provides one signed attestation JSON blob to preserve
// verbatim under attestations/000_<id12>.json.
type AttestationInput struct {
	SignerID string
	RawJSON  []byte
}

// PackOptions configures deterministic .speculum capsule creation.
type PackOptions struct {
	CapsuleID        string
	SourceRevision   string
	RecipeDigest     string
	MethodPolicy     speculum.MethodPolicy
	QuorumPolicy     speculum.QuorumPolicy
	QuorumReport     *speculum.QuorumReport
	ComparisonReport *speculum.ComparisonReport
	Attestations     []AttestationInput
	Artifacts        []ArtifactInput
	InteropFiles     map[string][]byte // e.g. "slsa-v1.json", "spdx-2.3.json", "cyclonedx-1.6.json"
	Revocations      []speculum.RevocationRecord
	CreatedAtUTC     time.Time
	ExpiresAtUTC     time.Time
	Retention        *farifile.RetentionPolicy
	// Optional immediate sealing.
	Sealer       *nex.Identity
	DetachedSeal bool
}

// PackResult summarizes a newly packed .speculum capsule.
type PackResult struct {
	CapsuleSHA256  string          `json:"capsule_sha256"`
	ManifestSHA256 string          `json:"manifest_sha256"`
	TreeSHA256     string          `json:"tree_sha256"`
	Sealed         bool            `json:"sealed"`
	SignerID       string          `json:"signer_id,omitempty"`
	EntryCount     int             `json:"entry_count"`
	Manifest       CapsuleManifest `json:"manifest"`
}

// SealOptions configures Ed25519 .faris sealing of a packed .speculum capsule.
type SealOptions struct {
	Sealer       nex.Identity
	Detached     bool
	CreatedAtUTC time.Time
	ExpiresAtUTC time.Time
	Retention    *farifile.RetentionPolicy
	Labels       map[string]string
}

// SealResult summarizes a sealed .speculum capsule.
type SealResult struct {
	CapsuleSHA256  string `json:"capsule_sha256"`
	ManifestSHA256 string `json:"manifest_sha256"`
	TreeSHA256     string `json:"tree_sha256"`
	SignerID       string `json:"signer_id"`
	Detached       bool   `json:"detached"`
	SealFooterSHA  string `json:"seal_footer_sha256"`
	CreatedAtUTC   string `json:"created_at_utc"`
	ExpiresAtUTC   string `json:"expires_at_utc,omitempty"`
}

// InspectResult reports offline capsule metadata without requiring keys.
type InspectResult struct {
	CapsuleSHA256       string                    `json:"capsule_sha256"`
	ManifestSHA256      string                    `json:"manifest_sha256"`
	TreeSHA256          string                    `json:"tree_sha256"`
	TreeValid           bool                      `json:"tree_valid"`
	Sealed              bool                      `json:"sealed"`
	SealSignerID        string                    `json:"seal_signer_id,omitempty"`
	SealCreatedAtUTC    string                    `json:"seal_created_at_utc,omitempty"`
	SealExpiresAtUTC    string                    `json:"seal_expires_at_utc,omitempty"`
	SealFooterSHA256    string                    `json:"seal_footer_sha256,omitempty"`
	CapsuleID           string                    `json:"capsule_id"`
	ParentCapsuleSHA256 string                    `json:"parent_capsule_sha256,omitempty"`
	DisclosureMode      string                    `json:"disclosure_mode"`
	SourceRevision      string                    `json:"source_revision"`
	RecipeDigest        string                    `json:"recipe_digest"`
	Method              string                    `json:"method"`
	MethodPolicySHA256  string                    `json:"method_policy_sha256"`
	QuorumPolicySHA256  string                    `json:"quorum_policy_sha256"`
	Verdict             string                    `json:"verdict"`
	ReportSchema        string                    `json:"report_schema"`
	Retention           *farifile.RetentionPolicy `json:"retention,omitempty"`
	EntryCount          int                       `json:"entry_count"`
	RedactedCount       int                       `json:"redacted_count"`
	EncryptedCount      int                       `json:"encrypted_count"`
	EncryptedRecipients map[string][]string       `json:"encrypted_recipients,omitempty"`
	InteropPaths        []string                  `json:"interop_paths,omitempty"`
	RevocationCount     int                       `json:"revocation_count,omitempty"`
	Manifest            CapsuleManifest           `json:"manifest"`
}

// VerifyOptions configures offline fail-closed .speculum capsule verification.
type VerifyOptions struct {
	SealerKey                  nex.Public
	SealerKeys                 []nex.Public
	Revocations                []speculum.RevocationRecord
	RevocationKeys             []nex.Public
	ExpectedMethod             string
	ExpectedMethodPolicySHA256 string
	ExpectedSourceRevision     string
	ExpectedRecipeDigest       string
	MaxAgeSeconds              int64
	StaleReason                string
	Now                        time.Time
}

// VerifyResult captures the authenticated 8-state verdict and capsule metadata.
type VerifyResult struct {
	Verdict              speculum.Verdict      `json:"verdict"`
	Status               speculum.ReportStatus `json:"status"`
	Summary              string                `json:"summary"`
	CapsuleSHA256        string                `json:"capsule_sha256,omitempty"`
	ManifestSHA256       string                `json:"manifest_sha256,omitempty"`
	TreeSHA256           string                `json:"tree_sha256,omitempty"`
	SignerID             string                `json:"signer_id,omitempty"`
	SignerEd25519SHA256  string                `json:"signer_ed25519_sha256,omitempty"`
	DisclosureMode       string                `json:"disclosure_mode,omitempty"`
	Method               string                `json:"method,omitempty"`
	MethodPolicySHA256   string                `json:"method_policy_sha256,omitempty"`
	QuorumPolicySHA256   string                `json:"quorum_policy_sha256,omitempty"`
	SourceRevision       string                `json:"source_revision,omitempty"`
	RecipeDigest         string                `json:"recipe_digest,omitempty"`
	AgreedArtifactSHA256 string                `json:"agreed_artifact_sha256,omitempty"`
	K                    int                   `json:"k,omitempty"`
	N                    int                   `json:"n,omitempty"`
	AgreeingCount        int                   `json:"agreeing_count,omitempty"`
	DistinctOperators    int                   `json:"distinct_operators,omitempty"`
	DistinctHosts        int                   `json:"distinct_hosts,omitempty"`
	RedactedCount        int                   `json:"redacted_count,omitempty"`
	EncryptedCount       int                   `json:"encrypted_count,omitempty"`
	ParentCapsuleSHA256  string                `json:"parent_capsule_sha256,omitempty"`
	Manifest             *CapsuleManifest      `json:"manifest,omitempty"`
	Issues               []speculum.Issue      `json:"issues,omitempty"`
}

// DiscloseOptions configures selective disclosure derivation of a child capsule.
type DiscloseOptions struct {
	Mode            string // public_metadata | encrypted_recipients | slot_allowlist
	SourceSealerKey nex.Public
	Sealer          nex.Identity
	DetachedSeal    bool
	Recipients      []nex.Public
	EncryptPaths    []string // defaults to artifacts/* in encrypted_recipients mode
	AllowPaths      []string // used in slot_allowlist mode
	Salted          bool
	Reason          string
	CreatedAtUTC    time.Time
	ExpiresAtUTC    time.Time
	Retention       *farifile.RetentionPolicy
	Now             time.Time
	Rand            io.Reader // optional deterministic source for tests
}

// DiscloseResult summarizes a newly derived selective-disclosure child capsule.
type DiscloseResult struct {
	ParentCapsuleSHA256 string          `json:"parent_capsule_sha256"`
	CapsuleSHA256       string          `json:"capsule_sha256"`
	ManifestSHA256      string          `json:"manifest_sha256"`
	TreeSHA256          string          `json:"tree_sha256"`
	DisclosureMode      string          `json:"disclosure_mode"`
	RedactionsMode      string          `json:"redactions_mode"`
	RedactedCount       int             `json:"redacted_count"`
	EncryptedCount      int             `json:"encrypted_count"`
	SignerID            string          `json:"signer_id"`
	Manifest            CapsuleManifest `json:"manifest"`
}

// OpenEncryptedOptions configures decryption of one .farix entry inside a capsule.
type OpenEncryptedOptions struct {
	EntryPath string // logical path, e.g. "artifacts/app.bin"
	SealerKey nex.Public
	SenderKey nex.Public // defaults to SealerKey if zero
	Recipient nex.Identity
	Now       time.Time
}

// OpenEncryptedResult returns the decrypted, commitment-verified entry metadata.
type OpenEncryptedResult struct {
	EntryPath     string `json:"entry_path"`
	EncryptedPath string `json:"encrypted_path"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size"`
	SenderID      string `json:"sender_id"`
	RecipientID   string `json:"recipient_id"`
}

// CapsuleWitnessRecord is the canonical JSON signed inside a witness .faris receipt.
type CapsuleWitnessRecord struct {
	Schema               string `json:"schema"`
	CapsuleSHA256        string `json:"capsule_sha256"`
	ManifestSHA256       string `json:"manifest_sha256"`
	TreeSHA256           string `json:"tree_sha256"`
	Verdict              string `json:"verdict"`
	Method               string `json:"method"`
	MethodPolicySHA256   string `json:"method_policy_sha256"`
	SourceRevision       string `json:"source_revision"`
	RecipeDigest         string `json:"recipe_digest"`
	AgreedArtifactSHA256 string `json:"agreed_artifact_sha256,omitempty"`
	WitnessID            string `json:"witness_id"`
	OperatorID           string `json:"operator_id"`
	HostID               string `json:"host_id"`
	IsolationDomain      string `json:"isolation_domain,omitempty"`
	ObservedAtUTC        string `json:"observed_at_utc"`
}

// WitnessOptions configures independent verification and witness signing of a capsule.
type WitnessOptions struct {
	SealerKey       nex.Public
	SealerKeys      []nex.Public
	Witness         nex.Identity
	OperatorID      string
	HostID          string
	IsolationDomain string
	Revocations     []speculum.RevocationRecord
	RevocationKeys  []nex.Public
	StaleReason     string
	MaxAgeSeconds   int64
	ExpiresAtUTC    time.Time
	Retention       *farifile.RetentionPolicy
	Now             time.Time
}

// WitnessResult summarizes a signed .faris witness receipt over a verified capsule.
type WitnessResult struct {
	ReceiptSHA256 string                `json:"receipt_sha256"`
	Verdict       speculum.Verdict      `json:"verdict"`
	Status        speculum.ReportStatus `json:"status"`
	Record        CapsuleWitnessRecord  `json:"record"`
	Verify        VerifyResult          `json:"verify"`
}
