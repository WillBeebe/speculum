package speculum

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
	corequorumfari "github.com/WillBeebe/speculum/internal/fari5wave4/corequorum"
	"github.com/WillBeebe/speculum/method"
)

// BuilderPin pins a single participant's identity and independence evidence
// inside a QuorumPolicy. Cryptographic key distinctness NEVER implies operator
// or host independence.
type BuilderPin struct {
	BuilderID       string     `json:"builder_id"`
	Role            string     `json:"role"` // owner|witness|reproducer
	Key             nex.Public `json:"key"`
	OperatorID      string     `json:"operator_id"`
	HostID          string     `json:"host_id"`
	IsolationDomain string     `json:"isolation_domain,omitempty"`
}

// QuorumPolicy configures k-of-n multi-builder verification and explicit
// operator/host independence requirements.
type QuorumPolicy struct {
	Schema               string       `json:"schema"` // "speculum/quorum-policy/v1"
	K                    int          `json:"k"`
	N                    int          `json:"n"`
	MinDistinctOperators int          `json:"min_distinct_operators"` // >= 2 when K >= 2
	MinDistinctHosts     int          `json:"min_distinct_hosts"`     // >= 2 when K >= 2
	RequireDistinctKeys  bool         `json:"require_distinct_keys"`
	RequireOperatorProof bool         `json:"require_operator_proof"`
	Builders             []BuilderPin `json:"builders"`
}

// ExtendedAttestation carries all v1 Attestation fields plus additive
// method, independence, expiry, and Mode-specific MethodEvidence fields.
type ExtendedAttestation struct {
	Schema             string          `json:"schema"` // "speculum/extended-attestation/v1"
	ArtifactName       string          `json:"artifact_name"`
	ArtifactSHA256     string          `json:"artifact_sha256"`
	ArtifactSize       int64           `json:"artifact_size"`
	SourceRevision     string          `json:"source_revision"`
	RecipeDigest       string          `json:"recipe_digest"`
	RecipeNote         string          `json:"recipe_note,omitempty"`
	BuilderLabel       string          `json:"builder_label,omitempty"`
	SignerID           string          `json:"signer_id"`
	SignerEd25519Hash  string          `json:"signer_ed25519_sha256"`
	CreatedAtUTC       string          `json:"created_at_utc"`
	Method             MethodKind      `json:"method,omitempty"`
	MethodPolicySHA256 string          `json:"method_policy_sha256,omitempty"`
	OperatorID         string          `json:"operator_id,omitempty"`
	HostID             string          `json:"host_id,omitempty"`
	IsolationDomain    string          `json:"isolation_domain,omitempty"`
	ExpiresAtUTC       string          `json:"expires_at_utc,omitempty"`
	MethodEvidence     *MethodEvidence `json:"method_evidence,omitempty"`
}

// ExtendedAttestationEnvelope pairs an ExtendedAttestation with its Nexum
// SignedPacket proof. Verification checks Proof first and uses deep structural
// + canonical JSON equality (never pointer ==) to compare Payload against Proof.
type ExtendedAttestationEnvelope struct {
	Schema  string              `json:"schema"` // "speculum/extended-attestation-envelope/v1"
	Payload ExtendedAttestation `json:"payload"`
	Proof   nex.SignedPacket    `json:"proof"`
}

// ExtendedAttestOptions configures creation of a signed ExtendedAttestationEnvelope.
type ExtendedAttestOptions struct {
	Identity        nex.Identity
	ArtifactPath    string
	ArtifactBytes   []byte
	ArtifactName    string
	SourceRevision  string
	RecipeDigest    string
	RecipeFile      string
	RecipeNote      string
	BuilderLabel    string
	MethodPolicy    *MethodPolicy
	OperatorID      string
	HostID          string
	IsolationDomain string
	ExpiresAtUTC    time.Time
	MethodEvidence  *MethodEvidence
	Now             time.Time
}

// BuilderSubmission provides one pinned builder's signed attestation (either
// classic v1 AttestationEnvelope or ExtendedAttestationEnvelope) and optional
// local artifact or mode evidence.
type BuilderSubmission struct {
	BuilderID           string                       `json:"builder_id"`
	Attestation         *AttestationEnvelope         `json:"attestation,omitempty"`
	ExtendedAttestation *ExtendedAttestationEnvelope `json:"extended_attestation,omitempty"`
	ArtifactPath        string                       `json:"artifact_path,omitempty"`
	ArtifactBytes       []byte                       `json:"artifact_bytes,omitempty"`
	Method              MethodKind                   `json:"method,omitempty"`
	MethodPolicySHA256  string                       `json:"method_policy_sha256,omitempty"`
	MethodEvidence      *MethodEvidence              `json:"method_evidence,omitempty"`
	OperatorID          string                       `json:"operator_id,omitempty"`
	HostID              string                       `json:"host_id,omitempty"`
	IsolationDomain     string                       `json:"isolation_domain,omitempty"`
	ExpiresAtUTC        string                       `json:"expires_at_utc,omitempty"`
}

// QuorumOptions configures multi-builder EvaluateQuorum evaluation.
type QuorumOptions struct {
	Policy                 QuorumPolicy        `json:"policy"`
	MethodPolicy           MethodPolicy        `json:"method_policy"`
	Submissions            []BuilderSubmission `json:"submissions"`
	Revocations            []RevocationRecord  `json:"revocations,omitempty"`
	RevocationKeys         []nex.Public        `json:"revocation_keys,omitempty"`
	StaleReason            string              `json:"stale_reason,omitempty"`
	ExpectedSourceRevision string              `json:"expected_source_revision,omitempty"`
	ExpectedRecipeDigest   string              `json:"expected_recipe_digest,omitempty"`
	PolicyExpiresAtUTC     string              `json:"policy_expires_at_utc,omitempty"`
	MaxAgeSeconds          int64               `json:"max_age_seconds,omitempty"`
	RequireFiles           bool                `json:"require_files,omitempty"`
	Now                    time.Time           `json:"now,omitempty"`
}

// BuilderResult records the per-builder verification, lifecycle, and
// independence outcome inside a QuorumReport.
type BuilderResult struct {
	BuilderID       string             `json:"builder_id"`
	Role            string             `json:"role"`
	OperatorID      string             `json:"operator_id"`
	HostID          string             `json:"host_id"`
	IsolationDomain string             `json:"isolation_domain,omitempty"`
	Verified        bool               `json:"verified"`
	Revoked         bool               `json:"revoked,omitempty"`
	Expired         bool               `json:"expired,omitempty"`
	EquivalenceKey  string             `json:"equivalence_key,omitempty"`
	Attestation     AttestationSummary `json:"attestation"`
	FileCheck       *FileCheck         `json:"file_check,omitempty"`
	Issues          []Issue            `json:"issues,omitempty"`
}

// QuorumReport is the deterministic, machine-readable outcome of EvaluateQuorum.
type QuorumReport struct {
	Schema               string          `json:"schema"` // "speculum/quorum-report/v1"
	Verdict              Verdict         `json:"verdict"`
	Status               ReportStatus    `json:"status"`
	Summary              string          `json:"summary"`
	Method               MethodKind      `json:"method"`
	MethodPolicySHA256   string          `json:"method_policy_sha256"`
	K                    int             `json:"k"`
	N                    int             `json:"n"`
	ValidCount           int             `json:"valid_count"`
	AgreeingCount        int             `json:"agreeing_count"`
	DistinctOperators    int             `json:"distinct_operators"`
	DistinctHosts        int             `json:"distinct_hosts"`
	SourceRevision       string          `json:"source_revision,omitempty"`
	RecipeDigest         string          `json:"recipe_digest,omitempty"`
	AgreedArtifactSHA256 string          `json:"agreed_artifact_sha256,omitempty"`
	EvaluatedAtUTC       string          `json:"evaluated_at_utc"`
	Builders             []BuilderResult `json:"builders"`
	Issues               []Issue         `json:"issues,omitempty"`
}

// Validate checks QuorumPolicy structural, key-distinctness, and anti-Sybil
// independence invariants.
func (p QuorumPolicy) Validate() error {
	issues := validateQuorumPolicyIssues(p)
	if len(issues) == 0 {
		return nil
	}
	for _, iss := range issues {
		if iss.Code == ReasonInsufficientIndependence || iss.Code == ReasonSameOperator || iss.Code == ReasonSameHost {
			return fmt.Errorf("%w: %s", ErrInsufficientIndependence, iss.Detail)
		}
	}
	return fmt.Errorf("%w: %s", ErrPolicyInvalid, issues[0].Detail)
}

// Digest returns the lowercase hex SHA-256 of the canonical JSON encoding of p
// (with Builders sorted ascending by BuilderID).
func (p QuorumPolicy) Digest() (string, error) {
	if err := p.Validate(); err != nil {
		return "", err
	}
	canon := p
	if canon.Schema == "" {
		canon.Schema = QuorumPolicySchema
	}
	canon.Builders = append([]BuilderPin(nil), p.Builders...)
	slices.SortFunc(canon.Builders, func(a, b BuilderPin) int {
		return strings.Compare(a.BuilderID, b.BuilderID)
	})
	raw, err := json.Marshal(canon)
	if err != nil {
		return "", fmt.Errorf("%w: marshal quorum policy: %v", ErrPolicyInvalid, err)
	}
	return sha256HexBytes(raw), nil
}

// AttestExtended creates a signed ExtendedAttestationEnvelope binding artifact
// digest, source/recipe metadata, verification method policy, operator/host
// identity, optional expiry, and structured MethodEvidence. No external
// commands are executed.
func AttestExtended(opts ExtendedAttestOptions) (ExtendedAttestationEnvelope, error) {
	pub, err := ValidatePrivateKey(opts.Identity)
	if err != nil {
		return ExtendedAttestationEnvelope{}, err
	}
	if err := validateSourceRevisionField(opts.SourceRevision); err != nil {
		return ExtendedAttestationEnvelope{}, err
	}
	recipeDigest, err := resolveRecipeDigest(opts.RecipeDigest, opts.RecipeFile)
	if err != nil {
		return ExtendedAttestationEnvelope{}, err
	}

	var digest FileDigest
	artifactName := opts.ArtifactName
	switch {
	case opts.ArtifactPath != "" && len(opts.ArtifactBytes) > 0:
		return ExtendedAttestationEnvelope{}, fmt.Errorf("%w: specify either ArtifactPath or ArtifactBytes, not both", ErrInvalidInput)
	case opts.ArtifactPath != "":
		digest, err = HashFile(opts.ArtifactPath)
		if err != nil {
			return ExtendedAttestationEnvelope{}, err
		}
		if artifactName == "" {
			artifactName = filepath.Base(opts.ArtifactPath)
		}
	case opts.ArtifactBytes != nil:
		digest = FileDigest{
			SHA256: sha256HexBytes(opts.ArtifactBytes),
			Size:   int64(len(opts.ArtifactBytes)),
		}
	default:
		return ExtendedAttestationEnvelope{}, fmt.Errorf("%w: artifact path or bytes required", ErrMissingData)
	}
	if err := validateAttestLabels(artifactName, opts.RecipeNote, opts.BuilderLabel, opts.OperatorID, opts.HostID, opts.IsolationDomain); err != nil {
		return ExtendedAttestationEnvelope{}, err
	}

	mp := method.DefaultBytePolicy()
	if opts.MethodPolicy != nil {
		mp, err = opts.MethodPolicy.Canonical()
		if err != nil {
			return ExtendedAttestationEnvelope{}, fmt.Errorf("%w: %v", ErrPolicyInvalid, err)
		}
	}
	mpDigest, err := mp.Digest()
	if err != nil {
		return ExtendedAttestationEnvelope{}, fmt.Errorf("%w: %v", ErrPolicyInvalid, err)
	}

	if opts.MethodEvidence != nil {
		if err := checkMethodEvidenceFinite(opts.MethodEvidence); err != nil {
			return ExtendedAttestationEnvelope{}, err
		}
	}

	now := normalizeUTC(opts.Now)
	nowUTC := now.Format(time.RFC3339Nano)
	var expiresUTC string
	if !opts.ExpiresAtUTC.IsZero() {
		exp := opts.ExpiresAtUTC.UTC()
		if !exp.After(now) {
			return ExtendedAttestationEnvelope{}, fmt.Errorf("%w: expires_at_utc must be after created_at_utc", ErrInvalidInput)
		}
		expiresUTC = exp.Format(time.RFC3339Nano)
	}

	att := ExtendedAttestation{
		Schema:             ExtendedAttestationSchema,
		ArtifactName:       artifactName,
		ArtifactSHA256:     digest.SHA256,
		ArtifactSize:       digest.Size,
		SourceRevision:     opts.SourceRevision,
		RecipeDigest:       recipeDigest,
		RecipeNote:         opts.RecipeNote,
		BuilderLabel:       opts.BuilderLabel,
		SignerID:           pub.ID(),
		SignerEd25519Hash:  Ed25519Fingerprint(pub.Signing),
		CreatedAtUTC:       nowUTC,
		Method:             mp.Method,
		MethodPolicySHA256: mpDigest,
		OperatorID:         opts.OperatorID,
		HostID:             opts.HostID,
		IsolationDomain:    opts.IsolationDomain,
		ExpiresAtUTC:       expiresUTC,
		MethodEvidence:     cloneMethodEvidence(opts.MethodEvidence),
	}

	payloadBytes, err := json.Marshal(att)
	if err != nil {
		return ExtendedAttestationEnvelope{}, err
	}

	streamID := ExtendedStreamIDPrefix + digest.SHA256[:16]
	genesis, err := nex.PacketGenesisHash(streamID, nex.PacketKindArtifact, pub.ID())
	if err != nil {
		return ExtendedAttestationEnvelope{}, fmt.Errorf("%w: compute genesis hash: %v", ErrInvalidInput, err)
	}

	pkt, err := nex.SignPacket(opts.Identity, nex.SignedPacket{
		Version:        nex.PacketVersionV1,
		StreamID:       streamID,
		Kind:           nex.PacketKindArtifact,
		Seq:            0,
		TotalPackets:   1,
		PrevPacketHash: genesis,
		PayloadBytes:   payloadBytes,
		AuthorID:       pub.ID(),
		CreatedAtUTC:   nowUTC,
	})
	if err != nil {
		return ExtendedAttestationEnvelope{}, fmt.Errorf("%w: sign extended attestation: %v", ErrSignatureInvalid, err)
	}

	return ExtendedAttestationEnvelope{
		Schema:  ExtendedAttestationEnvelopeSchema,
		Payload: att,
		Proof:   pkt,
	}, nil
}

// VerifyExtendedAttestation verifies env against a separately pinned Nexum
// public key. It verifies the SignedPacket proof first, validates all fields,
// rejects non-finite floats, and compares env.Payload against the verified
// signed payload using deep structural + canonical JSON equality.
func VerifyExtendedAttestation(env *ExtendedAttestationEnvelope, pinnedKey nex.Public) (ExtendedAttestation, string, error) {
	if env == nil {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: extended attestation envelope is nil", ErrMissingData)
	}
	if err := ValidatePublicKey(pinnedKey); err != nil {
		return ExtendedAttestation{}, "", err
	}
	if env.Schema != ExtendedAttestationEnvelopeSchema {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: unexpected extended attestation envelope schema %q", ErrTamperedAttestation, env.Schema)
	}
	if len(env.Proof.Signature) == 0 || len(env.Proof.PayloadBytes) == 0 {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: signed packet proof is incomplete", ErrMissingData)
	}
	if env.Proof.Kind != nex.PacketKindArtifact {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: unexpected packet kind %q", ErrTamperedAttestation, env.Proof.Kind)
	}
	if env.Proof.Seq != 0 || env.Proof.TotalPackets != 1 {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: expected single-packet stream", ErrTamperedAttestation)
	}
	if !strings.HasPrefix(env.Proof.StreamID, ExtendedStreamIDPrefix) {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: unexpected stream_id prefix %q", ErrTamperedAttestation, env.Proof.StreamID)
	}

	if err := nex.VerifyPacket(pinnedKey, env.Proof); err != nil {
		switch {
		case errors.Is(err, nex.ErrPacketSignature):
			return ExtendedAttestation{}, "", fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
		default:
			return ExtendedAttestation{}, "", fmt.Errorf("%w: %v", ErrTamperedAttestation, err)
		}
	}

	wantGenesis, err := nex.PacketGenesisHash(env.Proof.StreamID, nex.PacketKindArtifact, pinnedKey.ID())
	if err != nil {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: %v", ErrTamperedAttestation, err)
	}
	if subtle.ConstantTimeCompare([]byte(env.Proof.PrevPacketHash), []byte(wantGenesis)) != 1 {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: prev_packet_hash mismatch", ErrTamperedAttestation)
	}

	var verified ExtendedAttestation
	if err := decodeStrictJSON(env.Proof.PayloadBytes, &verified); err != nil {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: invalid signed extended payload JSON: %v", ErrTamperedAttestation, err)
	}
	if err := validateExtendedAttestationPayload(verified, pinnedKey, env.Proof.StreamID, env.Proof.CreatedAtUTC); err != nil {
		return ExtendedAttestation{}, "", err
	}
	if !extendedAttestationsEqual(env.Payload, verified) {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: envelope extended payload does not match signed proof bytes", ErrTamperedAttestation)
	}

	pktHash, err := env.Proof.TryPacketHash()
	if err != nil {
		return ExtendedAttestation{}, "", fmt.Errorf("%w: compute packet hash: %v", ErrTamperedAttestation, err)
	}
	return verified, pktHash, nil
}

type quorumVerifiedBuilder struct {
	pin            BuilderPin
	sub            BuilderSubmission
	summary        AttestationSummary
	artifactSHA256 string
	artifactSize   int64
	sourceRevision string
	recipeDigest   string
	createdAt      time.Time
	expiresAt      *time.Time
	evidence       *MethodEvidence
	artifactBytes  []byte
	revoked        bool
	expired        bool
	resultIdx      int
}

// EvaluateQuorum deterministically evaluates k-of-n multi-builder submissions
// against a QuorumPolicy, pre-agreed MethodPolicy, explicit operator/host
// independence rules, revocations, expiry, and staleness.
func EvaluateQuorum(opts QuorumOptions) QuorumReport {
	evalNow := normalizeUTC(opts.Now)
	nowUTC := evalNow.Format(time.RFC3339Nano)

	mp := opts.MethodPolicy
	if mp == (MethodPolicy{}) {
		mp = method.DefaultBytePolicy()
	}

	rep := QuorumReport{
		Schema:         QuorumReportSchema,
		Method:         mp.Method,
		K:              opts.Policy.K,
		N:              opts.Policy.N,
		EvaluatedAtUTC: nowUTC,
	}

	var fatalIssues []Issue

	// 1. Validate MethodPolicy.
	canonMP, err := mp.Canonical()
	if err != nil {
		fatalIssues = append(fatalIssues, Issue{Code: ReasonMethodFailed, Detail: fmt.Sprintf("invalid method policy: %v", err)})
	} else {
		mp = canonMP
		rep.Method = mp.Method
		digest, err := mp.Digest()
		if err != nil {
			fatalIssues = append(fatalIssues, Issue{Code: ReasonMethodFailed, Detail: fmt.Sprintf("hash method policy: %v", err)})
		} else {
			rep.MethodPolicySHA256 = digest
		}
	}

	// 2. Validate QuorumPolicy (including anti-Sybil operator/host independence).
	policyIssues := validateQuorumPolicyIssues(opts.Policy)
	fatalIssues = append(fatalIssues, policyIssues...)

	// 3. Validate expected source/recipe/timestamps/max-age.
	if opts.ExpectedSourceRevision != "" {
		if err := validateTextField("expected_source_revision", opts.ExpectedSourceRevision, MaxSourceRevisionBytes); err != nil {
			fatalIssues = append(fatalIssues, Issue{Code: classifyError(err), Detail: err.Error()})
		}
	}
	if opts.ExpectedRecipeDigest != "" {
		if err := ValidateSHA256(opts.ExpectedRecipeDigest); err != nil {
			fatalIssues = append(fatalIssues, Issue{Code: classifyError(err), Detail: fmt.Sprintf("expected_recipe_digest: %v", err)})
		}
	}
	if opts.MaxAgeSeconds < 0 {
		fatalIssues = append(fatalIssues, Issue{Code: ReasonInvalidInput, Detail: "max_age_seconds must be >= 0"})
	}
	var policyExpiresAt *time.Time
	if opts.PolicyExpiresAtUTC != "" {
		t, err := ParseTimestampUTC(opts.PolicyExpiresAtUTC)
		if err != nil {
			fatalIssues = append(fatalIssues, Issue{Code: ReasonInvalidInput, Detail: fmt.Sprintf("policy_expires_at_utc: %v", err)})
		} else {
			policyExpiresAt = &t
		}
	}

	// 4. Verify all supplied revocations fail-closed.
	var activeRevocations []RevocationPayload
	for i, rec := range opts.Revocations {
		verified, err := VerifyRevocation(rec, opts.RevocationKeys)
		if err != nil {
			fatalIssues = append(fatalIssues, Issue{
				Code:   ReasonInvalidInput,
				Detail: fmt.Sprintf("revocation[%d]: %v", i, err),
			})
			continue
		}
		eff, err := IsRevocationEffective(verified, evalNow)
		if err != nil {
			fatalIssues = append(fatalIssues, Issue{Code: ReasonInvalidInput, Detail: fmt.Sprintf("revocation[%d]: %v", i, err)})
			continue
		}
		if eff {
			activeRevocations = append(activeRevocations, verified)
		}
	}

	// If policy/method/revocation verification failed, stop fail-closed as unverifiable.
	if len(fatalIssues) > 0 {
		return finalizeUnverifiableQuorum(rep, fatalIssues)
	}

	// Index pinned builders and submissions.
	pinByID := make(map[string]BuilderPin, len(opts.Policy.Builders))
	pinOrder := make([]BuilderPin, len(opts.Policy.Builders))
	copy(pinOrder, opts.Policy.Builders)
	for _, b := range pinOrder {
		pinByID[b.BuilderID] = b
	}

	subByID := make(map[string]BuilderSubmission, len(opts.Submissions))
	for _, sub := range opts.Submissions {
		if _, ok := pinByID[sub.BuilderID]; !ok {
			fatalIssues = append(fatalIssues, Issue{
				Side:   sub.BuilderID,
				Code:   ReasonInvalidInput,
				Detail: fmt.Sprintf("submission for unknown unpinned builder_id %q", sub.BuilderID),
			})
			continue
		}
		if _, dup := subByID[sub.BuilderID]; dup {
			fatalIssues = append(fatalIssues, Issue{
				Side:   sub.BuilderID,
				Code:   ReasonInvalidInput,
				Detail: fmt.Sprintf("duplicate submission for builder_id %q", sub.BuilderID),
			})
			continue
		}
		subByID[sub.BuilderID] = sub
	}
	if len(fatalIssues) > 0 {
		return finalizeUnverifiableQuorum(rep, fatalIssues)
	}

	results := make([]BuilderResult, len(pinOrder))
	var verifiedList []*quorumVerifiedBuilder
	var commonSource, commonRecipe string

	// 5. Verify each pinned builder's submission (cryptographic signature,
	//    method pre-agreement, independence claims, source/recipe, local files).
	for i, pin := range pinOrder {
		br := BuilderResult{
			BuilderID:       pin.BuilderID,
			Role:            pin.Role,
			OperatorID:      pin.OperatorID,
			HostID:          pin.HostID,
			IsolationDomain: pin.IsolationDomain,
		}

		sub, submitted := subByID[pin.BuilderID]
		if !submitted {
			results[i] = br
			continue
		}

		if sub.Attestation != nil && sub.ExtendedAttestation != nil {
			iss := Issue{Side: pin.BuilderID, Code: ReasonInvalidInput, Detail: "submission must specify either attestation or extended_attestation, not both"}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
			results[i] = br
			continue
		}
		if sub.Attestation == nil && sub.ExtendedAttestation == nil {
			iss := Issue{Side: pin.BuilderID, Code: ReasonMissingData, Detail: "submission is missing signed attestation"}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
			results[i] = br
			continue
		}

		var (
			summary       AttestationSummary
			artSHA        string
			artSize       int64
			srcRev        string
			recDigest     string
			createdStr    string
			subMethod     MethodKind
			subMethodHash string
			subOpID       string
			subHostID     string
			subIso        string
			subExpiresStr string
			subEvidence   *MethodEvidence
			verifyErr     error
		)

		if sub.ExtendedAttestation != nil {
			ext, pktHash, err := VerifyExtendedAttestation(sub.ExtendedAttestation, pin.Key)
			if err != nil {
				verifyErr = err
			} else {
				summary = AttestationSummary{
					Verified:          true,
					SignerID:          ext.SignerID,
					SignerEd25519Hash: ext.SignerEd25519Hash,
					BuilderLabel:      ext.BuilderLabel,
					ArtifactName:      ext.ArtifactName,
					ArtifactSHA256:    ext.ArtifactSHA256,
					ArtifactSize:      ext.ArtifactSize,
					SourceRevision:    ext.SourceRevision,
					RecipeDigest:      ext.RecipeDigest,
					CreatedAtUTC:      ext.CreatedAtUTC,
					PacketHash:        pktHash,
				}
				artSHA = ext.ArtifactSHA256
				artSize = ext.ArtifactSize
				srcRev = ext.SourceRevision
				recDigest = ext.RecipeDigest
				createdStr = ext.CreatedAtUTC
				subMethod = ext.Method
				subMethodHash = ext.MethodPolicySHA256
				subOpID = ext.OperatorID
				subHostID = ext.HostID
				subIso = ext.IsolationDomain
				subExpiresStr = ext.ExpiresAtUTC
				subEvidence = ext.MethodEvidence
				if sub.Method != "" && subMethod != "" && sub.Method != subMethod {
					iss := Issue{Side: pin.BuilderID, Code: ReasonMethodMismatch, Detail: "submission method disagrees with signed extended attestation"}
					br.Issues = append(br.Issues, iss)
					fatalIssues = append(fatalIssues, iss)
				}
				if sub.MethodPolicySHA256 != "" && subMethodHash != "" && sub.MethodPolicySHA256 != subMethodHash {
					iss := Issue{Side: pin.BuilderID, Code: ReasonMethodMismatch, Detail: "submission method_policy_sha256 disagrees with signed extended attestation"}
					br.Issues = append(br.Issues, iss)
					fatalIssues = append(fatalIssues, iss)
				}
				if sub.OperatorID != "" && subOpID != "" && sub.OperatorID != subOpID {
					iss := Issue{Side: pin.BuilderID, Code: ReasonInsufficientIndependence, Detail: "submission operator_id disagrees with signed extended attestation"}
					br.Issues = append(br.Issues, iss)
					fatalIssues = append(fatalIssues, iss)
				}
				if sub.HostID != "" && subHostID != "" && sub.HostID != subHostID {
					iss := Issue{Side: pin.BuilderID, Code: ReasonInsufficientIndependence, Detail: "submission host_id disagrees with signed extended attestation"}
					br.Issues = append(br.Issues, iss)
					fatalIssues = append(fatalIssues, iss)
				}
				if subEvidence == nil {
					subEvidence = sub.MethodEvidence
				}
			}
		} else {
			att, pktHash, err := VerifyAttestation(sub.Attestation, pin.Key)
			if err != nil {
				verifyErr = err
			} else {
				summary = summarizeAttestation(att, pktHash)
				artSHA = att.ArtifactSHA256
				artSize = att.ArtifactSize
				srcRev = att.SourceRevision
				recDigest = att.RecipeDigest
				createdStr = att.CreatedAtUTC
				subMethod = sub.Method
				subMethodHash = sub.MethodPolicySHA256
				subOpID = sub.OperatorID
				subHostID = sub.HostID
				subIso = sub.IsolationDomain
				subExpiresStr = sub.ExpiresAtUTC
				subEvidence = sub.MethodEvidence
			}
		}

		if verifyErr != nil {
			iss := Issue{Side: pin.BuilderID, Code: classifyVerifyError(verifyErr), Detail: fmt.Sprintf("verify attestation: %v", verifyErr)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
			results[i] = br
			continue
		}

		// Pre-agreement check: method & method_policy_sha256.
		if subMethod != "" && subMethod != mp.Method {
			iss := Issue{Side: pin.BuilderID, Code: ReasonMethodMismatch, Detail: fmt.Sprintf("attested method %q != pinned policy method %q", subMethod, mp.Method)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}
		if subMethodHash != "" && subMethodHash != rep.MethodPolicySHA256 {
			iss := Issue{Side: pin.BuilderID, Code: ReasonMethodMismatch, Detail: fmt.Sprintf("attested method_policy_sha256 %s != pinned %s", subMethodHash, rep.MethodPolicySHA256)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}
		if sub.ExtendedAttestation != nil && mp.Method != MethodByte && (subMethod == "" || subMethodHash == "") {
			iss := Issue{Side: pin.BuilderID, Code: ReasonMethodMismatch, Detail: "non-byte extended attestation must explicitly bind method and method_policy_sha256"}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}

		// Operator/host pin binding check.
		if subOpID != "" && pin.OperatorID != "" && subOpID != pin.OperatorID {
			iss := Issue{Side: pin.BuilderID, Code: ReasonInsufficientIndependence, Detail: fmt.Sprintf("attested operator_id %q != pinned %q", subOpID, pin.OperatorID)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}
		if subHostID != "" && pin.HostID != "" && subHostID != pin.HostID {
			iss := Issue{Side: pin.BuilderID, Code: ReasonInsufficientIndependence, Detail: fmt.Sprintf("attested host_id %q != pinned %q", subHostID, pin.HostID)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}
		if subIso != "" && pin.IsolationDomain != "" && subIso != pin.IsolationDomain {
			iss := Issue{Side: pin.BuilderID, Code: ReasonInsufficientIndependence, Detail: fmt.Sprintf("attested isolation_domain %q != pinned %q", subIso, pin.IsolationDomain)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}

		// Parse created_at_utc & optional expires_at_utc.
		createdAt, err := ParseTimestampUTC(createdStr)
		if err != nil {
			iss := Issue{Side: pin.BuilderID, Code: ReasonInvalidAttestation, Detail: fmt.Sprintf("invalid created_at_utc: %v", err)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}
		var expiresAtPtr *time.Time
		if subExpiresStr != "" {
			exp, err := ParseTimestampUTC(subExpiresStr)
			if err != nil {
				iss := Issue{Side: pin.BuilderID, Code: ReasonInvalidAttestation, Detail: fmt.Sprintf("invalid expires_at_utc: %v", err)}
				br.Issues = append(br.Issues, iss)
				fatalIssues = append(fatalIssues, iss)
			} else if !createdAt.IsZero() && !exp.After(createdAt) {
				iss := Issue{Side: pin.BuilderID, Code: ReasonInvalidAttestation, Detail: "expires_at_utc must be after created_at_utc"}
				br.Issues = append(br.Issues, iss)
				fatalIssues = append(fatalIssues, iss)
			} else {
				expiresAtPtr = &exp
			}
		}

		// Source revision & recipe digest checks.
		if opts.ExpectedSourceRevision != "" && srcRev != opts.ExpectedSourceRevision {
			iss := Issue{Side: pin.BuilderID, Code: ReasonExpectedSourceMismatch, Detail: fmt.Sprintf("source_revision %q != expected %q", srcRev, opts.ExpectedSourceRevision)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}
		if opts.ExpectedRecipeDigest != "" && recDigest != opts.ExpectedRecipeDigest {
			iss := Issue{Side: pin.BuilderID, Code: ReasonExpectedRecipeMismatch, Detail: fmt.Sprintf("recipe_digest %s != expected %s", recDigest, opts.ExpectedRecipeDigest)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}
		if commonSource == "" {
			commonSource = srcRev
		} else if srcRev != commonSource {
			iss := Issue{Side: pin.BuilderID, Code: ReasonSourceRevisionMismatch, Detail: fmt.Sprintf("source_revision %q disagrees with peer %q", srcRev, commonSource)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}
		if commonRecipe == "" {
			commonRecipe = recDigest
		} else if recDigest != commonRecipe {
			iss := Issue{Side: pin.BuilderID, Code: ReasonRecipeDigestMismatch, Detail: fmt.Sprintf("recipe_digest %s disagrees with peer %s", recDigest, commonRecipe)}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}

		// Local artifact verification when provided or required.
		var rawBytes []byte
		if sub.ArtifactPath != "" && len(sub.ArtifactBytes) > 0 {
			iss := Issue{Side: pin.BuilderID, Code: ReasonInvalidInput, Detail: "specify either artifact_path or artifact_bytes, not both"}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		} else if sub.ArtifactPath != "" {
			attShim := Attestation{ArtifactSHA256: artSHA, ArtifactSize: artSize}
			fc, iss := checkLocalArtifact(pin.BuilderID, sub.ArtifactPath, attShim)
			br.FileCheck = &fc
			if iss != nil {
				br.Issues = append(br.Issues, *iss)
				fatalIssues = append(fatalIssues, *iss)
			}
		} else if sub.ArtifactBytes != nil {
			gotSHA := sha256HexBytes(sub.ArtifactBytes)
			gotSize := int64(len(sub.ArtifactBytes))
			matches := gotSHA == artSHA && gotSize == artSize
			fc := FileCheck{
				Side:            pin.BuilderID,
				Path:            "<memory>",
				ActualSHA256:    gotSHA,
				ActualSize:      gotSize,
				MatchesAttested: matches,
			}
			if !matches {
				fc.Detail = fmt.Sprintf("in-memory artifact sha256=%s size=%d != attested sha256=%s size=%d", gotSHA, gotSize, artSHA, artSize)
				iss := Issue{Side: pin.BuilderID, Code: ReasonArtifactFileMismatch, Detail: fc.Detail}
				br.Issues = append(br.Issues, iss)
				fatalIssues = append(fatalIssues, iss)
			} else {
				fc.Detail = "matches signed attestation"
				rawBytes = sub.ArtifactBytes
			}
			br.FileCheck = &fc
		} else if opts.RequireFiles {
			iss := Issue{Side: pin.BuilderID, Code: ReasonMissingData, Detail: "local artifact file or bytes required by RequireFiles"}
			br.Issues = append(br.Issues, iss)
			fatalIssues = append(fatalIssues, iss)
		}

		br.Attestation = summary
		br.Verified = len(br.Issues) == 0
		results[i] = br

		if br.Verified {
			verifiedList = append(verifiedList, &quorumVerifiedBuilder{
				pin:            pin,
				sub:            sub,
				summary:        summary,
				artifactSHA256: artSHA,
				artifactSize:   artSize,
				sourceRevision: srcRev,
				recipeDigest:   recDigest,
				createdAt:      createdAt,
				expiresAt:      expiresAtPtr,
				evidence:       subEvidence,
				artifactBytes:  rawBytes,
				resultIdx:      i,
			})
		}
	}

	rep.Builders = results
	rep.SourceRevision = commonSource
	rep.RecipeDigest = commonRecipe

	if len(fatalIssues) > 0 {
		return finalizeUnverifiableQuorum(rep, fatalIssues)
	}

	// 6-8. Revocation, expiry, and staleness precedence via Fari 5.
	targetRecipe := commonRecipe
	if targetRecipe == "" {
		targetRecipe = opts.ExpectedRecipeDigest
	}
	verifiedByID := make(map[string]*quorumVerifiedBuilder, len(verifiedList))
	for _, vb := range verifiedList {
		verifiedByID[vb.pin.BuilderID] = vb
	}
	pinEvals := make([]corequorumfari.QuorumPinEvalIn, len(pinOrder))
	for i, pin := range pinOrder {
		_, submitted := subByID[pin.BuilderID]
		pe := corequorumfari.QuorumPinEvalIn{
			BuilderId: pin.BuilderID, Role: pin.Role, OperatorId: pin.OperatorID, HostId: pin.HostID,
			KeyId: pin.Key.ID(), Ed25519Hex: Ed25519Fingerprint(pin.Key.Signing), Submitted: submitted,
		}
		if vb, ok := verifiedByID[pin.BuilderID]; ok {
			pe.Verified, pe.ArtifactSha256 = true, vb.artifactSHA256
			pe.CreatedSec, pe.CreatedNsec = vb.createdAt.Unix(), int64(vb.createdAt.Nanosecond())
			if vb.expiresAt != nil {
				pe.HasExpires, pe.ExpiresSec, pe.ExpiresNsec = true, vb.expiresAt.Unix(), int64(vb.expiresAt.Nanosecond())
			}
		}
		pinEvals[i] = pe
	}
	polExpired := policyExpiresAt != nil && !evalNow.Before(*policyExpiresAt)
	p1, ferr := corequorumfari.TryEvaluateQuorumPhase1(
		int64(opts.Policy.K), int64(opts.Policy.N), int64(opts.Policy.MinDistinctOperators), int64(opts.Policy.MinDistinctHosts),
		opts.MaxAgeSeconds, evalNow.Unix(), int64(evalNow.Nanosecond()), polExpired, opts.PolicyExpiresAtUTC,
		opts.StaleReason, targetRecipe, toFariActiveRevs(activeRevocations), pinEvals,
	)
	if ferr != nil {
		return finalizeUnverifiableQuorum(rep, []Issue{{Code: ReasonInvalidInput, Detail: ferr.Error()}})
	}
	for i := range results {
		if i < len(p1.RevokedFlags) && p1.RevokedFlags[i] {
			results[i].Revoked = true
		}
		if i < len(p1.ExpiredFlags) && p1.ExpiredFlags[i] {
			results[i].Expired = true
		}
	}
	p1Issues := fromFariIssues(p1.Issues)
	for _, iss := range p1Issues {
		if iss.Side != "" {
			for i := range results {
				if results[i].BuilderID == iss.Side {
					results[i].Issues = append(results[i].Issues, iss)
				}
			}
		}
	}
	rep.ValidCount = int(p1.ValidCount)
	if p1.Decided {
		rep.Verdict, rep.Status, rep.Summary, rep.Issues = Verdict(p1.Verdict), ReportStatus(p1.Status), p1.Summary, p1Issues
		return rep
	}

	// 9. Method-specific validation & equivalence clustering.
	activeByID := make(map[string]*quorumVerifiedBuilder, len(p1.ActiveBuilderIds))
	methodInputs := make([]method.Input, 0, len(p1.ActiveBuilderIds))
	activeInfos := make([]corequorumfari.QuorumActiveInfo, 0, len(p1.ActiveBuilderIds))
	for _, bid := range p1.ActiveBuilderIds {
		vb := verifiedByID[bid]
		activeByID[bid] = vb
		methodInputs = append(methodInputs, method.Input{
			BuilderID: bid, ArtifactSHA256: vb.artifactSHA256, ArtifactSize: vb.artifactSize,
			ArtifactBytes: vb.artifactBytes, Evidence: vb.evidence,
		})
		activeInfos = append(activeInfos, corequorumfari.QuorumActiveInfo{
			BuilderId: bid, Role: vb.pin.Role, OperatorId: vb.pin.OperatorID,
			HostId: vb.pin.HostID, ArtifactSha256: vb.artifactSHA256,
		})
	}
	clusterRes, err := method.Cluster(mp, methodInputs)
	if err != nil {
		return finalizeUnverifiableQuorum(rep, []Issue{{Code: ReasonMethodFailed, Detail: fmt.Sprintf("method %s verification failed: %v", mp.Method, err)}})
	}
	for id, eqKey := range clusterRes.EquivalenceKeys {
		if vb, ok := activeByID[id]; ok {
			results[vb.resultIdx].EquivalenceKey = eqKey
		}
	}

	// 10-11. Quorum threshold, independence & conflict/unavailable decision via Fari 5.
	fClusters := make([]corequorumfari.QuorumClusterIn, len(clusterRes.Clusters))
	for i, c := range clusterRes.Clusters {
		fClusters[i] = corequorumfari.QuorumClusterIn{Key: c.Key, Builders: c.BuilderIDs}
	}
	p2, ferr := corequorumfari.TryDecideQuorumFromClusters(
		int64(opts.Policy.K), int64(opts.Policy.N), int64(opts.Policy.MinDistinctOperators), int64(opts.Policy.MinDistinctHosts),
		string(mp.Method), int64(len(activeInfos)), p1.AbsentUnrevoked, clusterRes.HasIndeterminate,
		clusterRes.IndeterminateNote, clusterRes.HasConflict, activeInfos, fClusters,
	)
	if ferr != nil {
		return finalizeUnverifiableQuorum(rep, []Issue{{Code: ReasonInvalidInput, Detail: ferr.Error()}})
	}
	rep.AgreeingCount, rep.DistinctOperators, rep.DistinctHosts = int(p2.AgreeingCount), int(p2.DistinctOps), int(p2.DistinctHosts)
	if Verdict(p2.Verdict) == VerdictUnverifiable {
		return finalizeUnverifiableQuorum(rep, fromFariIssues(p2.Issues))
	}
	rep.Verdict, rep.Status, rep.Summary, rep.AgreedArtifactSHA256 = Verdict(p2.Verdict), ReportStatus(p2.Status), p2.Summary, p2.AgreedArtifactSha256
	rep.Issues = fromFariIssues(p2.Issues)
	return rep
}

func validateQuorumPolicyIssues(p QuorumPolicy) []Issue {
	pins := make([]corequorumfari.QuorumPinIn, len(p.Builders))
	for i, b := range p.Builders {
		keyOK := ValidatePublicKey(b.Key) == nil
		var kid, ed string
		if keyOK {
			kid, ed = b.Key.ID(), Ed25519Fingerprint(b.Key.Signing)
		}
		pins[i] = corequorumfari.QuorumPinIn{
			BuilderId: b.BuilderID, Role: b.Role, KeyValid: keyOK, KeyId: kid, Ed25519Hex: ed,
			OperatorId: b.OperatorID, HostId: b.HostID, IsolationDomain: b.IsolationDomain,
			Utf8Ok: utf8.ValidString(b.BuilderID) && utf8.ValidString(b.OperatorID) && utf8.ValidString(b.HostID) && utf8.ValidString(b.IsolationDomain),
		}
	}
	out, err := corequorumfari.TryValidateQuorumPolicyIssues(p.Schema, int64(p.K), int64(p.N), int64(p.MinDistinctOperators), int64(p.MinDistinctHosts), p.RequireDistinctKeys, p.RequireOperatorProof, pins)
	if err != nil {
		return []Issue{{Code: ReasonInvalidInput, Detail: err.Error()}}
	}
	return fromFariIssues(out)
}

func finalizeUnverifiableQuorum(rep QuorumReport, issues []Issue) QuorumReport {
	items := make([]corequorumfari.IssueItem, len(issues))
	for i, iss := range issues {
		items[i] = corequorumfari.IssueItem{Side: iss.Side, Code: string(iss.Code)}
	}
	codes, err := corequorumfari.TryDedupIssueCodes(items)
	if err != nil || codes == "" {
		codes = string(issues[0].Code)
	}
	rep.Verdict = VerdictUnverifiable
	rep.Status = LifecycleStatusForVerdict(rep.Verdict)
	rep.Issues = issues
	rep.Summary = fmt.Sprintf("Unverifiable quorum (%s): %s", codes, issues[0].Detail)
	return rep
}

func validateExtendedAttestationPayload(a ExtendedAttestation, pinnedKey nex.Public, streamID, proofCreatedAt string) error {
	expOrderOK := true
	if a.ExpiresAtUTC != "" {
		exp, err := ParseTimestampUTC(a.ExpiresAtUTC)
		if err != nil {
			return err
		}
		cr, err := ParseTimestampUTC(a.CreatedAtUTC)
		if err != nil {
			return err
		}
		expOrderOK = exp.After(cr)
	}
	if err := mapCorePayloadErr(corequorumfari.TryValidateAttestationPayloadCore(corequorumfari.AttestationCheckIn{
		Schema: a.Schema, ExpectedSchema: ExtendedAttestationSchema, ArtifactName: a.ArtifactName, ArtifactNameUtf8: utf8.ValidString(a.ArtifactName),
		ArtifactSha256: a.ArtifactSHA256, EmptyFileSha256: emptyFileSHA256, ArtifactSize: a.ArtifactSize,
		SourceRevision: a.SourceRevision, SourceRevUtf8: utf8.ValidString(a.SourceRevision), RecipeDigest: a.RecipeDigest,
		RecipeNote: a.RecipeNote, RecipeNoteUtf8: utf8.ValidString(a.RecipeNote), BuilderLabel: a.BuilderLabel, BuilderLabelUtf8: utf8.ValidString(a.BuilderLabel),
		SignerId: a.SignerID, PinnedId: pinnedKey.ID(), SignerEd25519: a.SignerEd25519Hash, PinnedEd25519: Ed25519Fingerprint(pinnedKey.Signing),
		CreatedAtUtc: a.CreatedAtUTC, ProofCreatedAt: proofCreatedAt, StreamId: streamID, StreamPrefix: ExtendedStreamIDPrefix,
		IsExtended: true, Method: string(a.Method), MethodValid: method.IsValidKind(a.Method), MethodPolicySha256: a.MethodPolicySHA256,
		HasExpires: a.ExpiresAtUTC != "", ExpiresValidOrder: expOrderOK,
	})); err != nil {
		return err
	}
	if a.MethodEvidence != nil {
		return checkMethodEvidenceFinite(a.MethodEvidence)
	}
	return nil
}

// extendedAttestationsEqual performs deep structural AND canonical JSON
// equality while rejecting NaN/Inf floats so pointer fields like MethodEvidence
// never fail on heap-address comparison.
func extendedAttestationsEqual(a, b ExtendedAttestation) bool {
	if a.MethodEvidence != nil {
		if err := checkMethodEvidenceFinite(a.MethodEvidence); err != nil {
			return false
		}
	}
	if b.MethodEvidence != nil {
		if err := checkMethodEvidenceFinite(b.MethodEvidence); err != nil {
			return false
		}
	}
	if !reflect.DeepEqual(a, b) {
		return false
	}
	rawA, errA := json.Marshal(a)
	rawB, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return bytes.Equal(rawA, rawB)
}

func checkMethodEvidenceFinite(ev *MethodEvidence) error {
	for _, m := range ev.NumericMetrics {
		if math.IsNaN(m.Value) || math.IsInf(m.Value, 0) {
			return fmt.Errorf("%w: numeric metric %q contains non-finite float", ErrInvalidInput, m.Name)
		}
	}
	for _, m := range ev.StatMetrics {
		if math.IsNaN(m.Value) || math.IsInf(m.Value, 0) {
			return fmt.Errorf("%w: statistical metric %q contains non-finite float", ErrInvalidInput, m.Name)
		}
	}
	return nil
}

func cloneMethodEvidence(ev *MethodEvidence) *MethodEvidence {
	if ev == nil {
		return nil
	}
	cp := *ev
	if ev.BehavioralExitCode != nil {
		v := *ev.BehavioralExitCode
		cp.BehavioralExitCode = &v
	}
	if ev.NumericMetrics != nil {
		cp.NumericMetrics = append([]MetricEntry(nil), ev.NumericMetrics...)
	}
	if ev.StatMetrics != nil {
		cp.StatMetrics = append([]MetricEntry(nil), ev.StatMetrics...)
	}
	if ev.EnvironmentClaims != nil {
		cp.EnvironmentClaims = append([]EnvClaim(nil), ev.EnvironmentClaims...)
	}
	return &cp
}
