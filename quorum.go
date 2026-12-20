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

	"github.com/WillBeebe/nexum/v3/nex"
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
	if err := validateTextField("source_revision", opts.SourceRevision, MaxSourceRevisionBytes); err != nil {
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
	if err := validateArtifactName(artifactName); err != nil {
		return ExtendedAttestationEnvelope{}, err
	}
	if opts.RecipeNote != "" {
		if err := validateTextField("recipe_note", opts.RecipeNote, MaxRecipeNoteBytes); err != nil {
			return ExtendedAttestationEnvelope{}, err
		}
	}
	if opts.BuilderLabel != "" {
		if err := validateTextField("builder_label", opts.BuilderLabel, MaxLabelBytes); err != nil {
			return ExtendedAttestationEnvelope{}, err
		}
	}
	if opts.OperatorID != "" {
		if err := validateTextField("operator_id", opts.OperatorID, MaxLabelBytes); err != nil {
			return ExtendedAttestationEnvelope{}, err
		}
	}
	if opts.HostID != "" {
		if err := validateTextField("host_id", opts.HostID, MaxLabelBytes); err != nil {
			return ExtendedAttestationEnvelope{}, err
		}
	}
	if opts.IsolationDomain != "" {
		if err := validateTextField("isolation_domain", opts.IsolationDomain, MaxLabelBytes); err != nil {
			return ExtendedAttestationEnvelope{}, err
		}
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

	// 6. Precedence: Verified Active Revocations.
	var revIssues []Issue
	targetRecipe := commonRecipe
	if targetRecipe == "" {
		targetRecipe = opts.ExpectedRecipeDigest
	}
	for _, rev := range activeRevocations {
		if rev.TargetKind == RevocationTargetRecipeDigest && targetRecipe != "" && rev.TargetValue == targetRecipe {
			revIssues = append(revIssues, Issue{
				Code:   ReasonRevoked,
				Detail: fmt.Sprintf("recipe_digest %s revoked effective %s: %s", targetRecipe, rev.EffectiveAtUTC, rev.Reason),
			})
		}
		if rev.TargetKind == RevocationTargetArtifactSHA256 {
			for _, vb := range verifiedList {
				if vb.artifactSHA256 == rev.TargetValue {
					revIssues = append(revIssues, Issue{
						Side:   vb.pin.BuilderID,
						Code:   ReasonRevoked,
						Detail: fmt.Sprintf("artifact_sha256 %s revoked effective %s: %s", rev.TargetValue, rev.EffectiveAtUTC, rev.Reason),
					})
				}
			}
		}
	}

	revokedPolicyIDs := make(map[string]bool)
	ownerRevoked := false
	unrevokedOps := make(map[string]struct{})
	unrevokedHosts := make(map[string]struct{})
	for i, pin := range pinOrder {
		pinID := pin.Key.ID()
		pinEd := Ed25519Fingerprint(pin.Key.Signing)
		for _, rev := range activeRevocations {
			if (rev.TargetKind == RevocationTargetSignerID && rev.TargetValue == pinID) ||
				(rev.TargetKind == RevocationTargetEd25519SHA256 && rev.TargetValue == pinEd) {
				revokedPolicyIDs[pin.BuilderID] = true
				results[i].Revoked = true
				iss := Issue{
					Side:   pin.BuilderID,
					Code:   ReasonRevoked,
					Detail: fmt.Sprintf("builder %s revoked (%s=%s) effective %s: %s", pin.BuilderID, rev.TargetKind, rev.TargetValue, rev.EffectiveAtUTC, rev.Reason),
				}
				results[i].Issues = append(results[i].Issues, iss)
				revIssues = append(revIssues, iss)
				if pin.Role == "owner" {
					ownerRevoked = true
				}
				break
			}
		}
		if !revokedPolicyIDs[pin.BuilderID] {
			if pin.OperatorID != "" {
				unrevokedOps[pin.OperatorID] = struct{}{}
			}
			if pin.HostID != "" {
				unrevokedHosts[pin.HostID] = struct{}{}
			}
		}
	}
	unrevokedPolicyCount := len(pinOrder) - len(revokedPolicyIDs)
	revokedSubmittedCount := 0
	for _, vb := range verifiedList {
		if revokedPolicyIDs[vb.pin.BuilderID] {
			vb.revoked = true
			revokedSubmittedCount++
		}
	}

	targetOrOwnerRevoked := ownerRevoked
	for _, iss := range revIssues {
		if strings.Contains(iss.Detail, "recipe_digest") || strings.Contains(iss.Detail, "artifact_sha256") {
			targetOrOwnerRevoked = true
			break
		}
	}
	if targetOrOwnerRevoked ||
		unrevokedPolicyCount < opts.Policy.K ||
		len(unrevokedOps) < opts.Policy.MinDistinctOperators ||
		len(unrevokedHosts) < opts.Policy.MinDistinctHosts ||
		(revokedSubmittedCount > 0 && (len(verifiedList)-revokedSubmittedCount) < opts.Policy.K && len(subByID) == len(pinOrder)) {
		rep.Verdict = VerdictRevoked
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Issues = revIssues
		rep.ValidCount = len(verifiedList) - revokedSubmittedCount
		rep.Summary = fmt.Sprintf("Revoked: active revocation invalidated target, owner, or quorum capacity (%d/%d unrevoked).", unrevokedPolicyCount, opts.Policy.N)
		return rep
	}

	// 7. Precedence: Expiry (policy expiry, per-builder expiry, or max_age_seconds).
	var expIssues []Issue
	if policyExpiresAt != nil && !evalNow.Before(*policyExpiresAt) {
		expIssues = append(expIssues, Issue{
			Code:   ReasonExpired,
			Detail: fmt.Sprintf("policy expired at %s (evaluated at %s)", opts.PolicyExpiresAtUTC, nowUTC),
		})
		rep.Verdict = VerdictExpired
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Issues = expIssues
		rep.Summary = fmt.Sprintf("Expired: quorum policy expired at %s.", opts.PolicyExpiresAtUTC)
		return rep
	}

	ownerExpired := false
	expiredCount := 0
	for _, vb := range verifiedList {
		if vb.revoked {
			continue
		}
		isExp := false
		var expDetail string
		if vb.expiresAt != nil && !evalNow.Before(*vb.expiresAt) {
			isExp = true
			expDetail = fmt.Sprintf("builder %s attestation expired at %s", vb.pin.BuilderID, vb.expiresAt.Format(time.RFC3339Nano))
		} else if opts.MaxAgeSeconds > 0 {
			deadline := vb.createdAt.Add(time.Duration(opts.MaxAgeSeconds) * time.Second)
			if !evalNow.Before(deadline) {
				isExp = true
				expDetail = fmt.Sprintf("builder %s attestation exceeded max_age_seconds=%d (deadline %s)", vb.pin.BuilderID, opts.MaxAgeSeconds, deadline.Format(time.RFC3339Nano))
			}
		}
		if isExp {
			vb.expired = true
			expiredCount++
			results[vb.resultIdx].Expired = true
			iss := Issue{Side: vb.pin.BuilderID, Code: ReasonExpired, Detail: expDetail}
			results[vb.resultIdx].Issues = append(results[vb.resultIdx].Issues, iss)
			expIssues = append(expIssues, iss)
			if vb.pin.Role == "owner" {
				ownerExpired = true
			}
		}
	}

	var activeBuilders []*quorumVerifiedBuilder
	for _, vb := range verifiedList {
		if !vb.revoked && !vb.expired {
			activeBuilders = append(activeBuilders, vb)
		}
	}
	absentUnrevoked := 0
	for _, pin := range pinOrder {
		if _, submitted := subByID[pin.BuilderID]; !submitted && !revokedPolicyIDs[pin.BuilderID] {
			absentUnrevoked++
		}
	}
	rep.ValidCount = len(activeBuilders)

	if ownerExpired || (expiredCount > 0 && len(activeBuilders)+absentUnrevoked < opts.Policy.K) {
		rep.Verdict = VerdictExpired
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Issues = expIssues
		rep.Summary = fmt.Sprintf("Expired: %d builder attestation(s) expired, preventing %d-of-%d quorum.", expiredCount, opts.Policy.K, opts.Policy.N)
		return rep
	}

	// 8. Precedence: Explicit upstream staleness marker.
	if strings.TrimSpace(opts.StaleReason) != "" {
		reason := strings.TrimSpace(opts.StaleReason)
		rep.Verdict = VerdictStale
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Issues = append(rep.Issues, Issue{Code: ReasonStale, Detail: reason})
		rep.Summary = fmt.Sprintf("Stale: %s", reason)
		return rep
	}

	// 9. Method-specific validation & equivalence clustering.
	activeByID := make(map[string]*quorumVerifiedBuilder, len(activeBuilders))
	methodInputs := make([]method.Input, 0, len(activeBuilders))
	for _, vb := range activeBuilders {
		activeByID[vb.pin.BuilderID] = vb
		methodInputs = append(methodInputs, method.Input{
			BuilderID:      vb.pin.BuilderID,
			ArtifactSHA256: vb.artifactSHA256,
			ArtifactSize:   vb.artifactSize,
			ArtifactBytes:  vb.artifactBytes,
			Evidence:       vb.evidence,
		})
	}

	clusterRes, err := method.Cluster(mp, methodInputs)
	if err != nil {
		fatalIssues = append(fatalIssues, Issue{
			Code:   ReasonMethodFailed,
			Detail: fmt.Sprintf("method %s verification failed: %v", mp.Method, err),
		})
		return finalizeUnverifiableQuorum(rep, fatalIssues)
	}
	for id, eqKey := range clusterRes.EquivalenceKeys {
		if vb, ok := activeByID[id]; ok {
			results[vb.resultIdx].EquivalenceKey = eqKey
		}
	}

	// 10. Check agreeing clusters >= K and enforce operator & host independence.
	type scoredCluster struct {
		group     method.ClusterGroup
		ops       int
		hosts     int
		indepPass bool
	}
	var bestPass *scoredCluster
	var bestQualifyingCount *scoredCluster
	var largestAny *scoredCluster

	for _, c := range clusterRes.Clusters {
		ops, hosts := countDistinctIndependence(c.BuilderIDs, activeByID)
		sc := scoredCluster{
			group:     c,
			ops:       ops,
			hosts:     hosts,
			indepPass: ops >= opts.Policy.MinDistinctOperators && hosts >= opts.Policy.MinDistinctHosts,
		}
		if largestAny == nil || len(sc.group.BuilderIDs) > len(largestAny.group.BuilderIDs) {
			cp := sc
			largestAny = &cp
		}
		if len(sc.group.BuilderIDs) >= opts.Policy.K {
			if bestQualifyingCount == nil || len(sc.group.BuilderIDs) > len(bestQualifyingCount.group.BuilderIDs) ||
				(len(sc.group.BuilderIDs) == len(bestQualifyingCount.group.BuilderIDs) && sc.ops+sc.hosts > bestQualifyingCount.ops+bestQualifyingCount.hosts) {
				cp := sc
				bestQualifyingCount = &cp
			}
			if sc.indepPass {
				if bestPass == nil || len(sc.group.BuilderIDs) > len(bestPass.group.BuilderIDs) {
					cp := sc
					bestPass = &cp
				}
			}
		}
	}

	if bestPass != nil {
		rep.Verdict = VerdictReproduced
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.AgreeingCount = len(bestPass.group.BuilderIDs)
		rep.DistinctOperators = bestPass.ops
		rep.DistinctHosts = bestPass.hosts
		rep.AgreedArtifactSHA256 = pickAgreedArtifactSHA256(bestPass.group.BuilderIDs, activeByID)
		rep.Summary = fmt.Sprintf("Reproduced (%s): %d/%d builders (K=%d) agreed across %d distinct operators and %d distinct hosts.",
			mp.Method, rep.AgreeingCount, opts.Policy.N, opts.Policy.K, rep.DistinctOperators, rep.DistinctHosts)
		return rep
	}

	// Quorum count K was met, but operator or host independence FAILED -> fail closed as unverifiable!
	if bestQualifyingCount != nil {
		rep.AgreeingCount = len(bestQualifyingCount.group.BuilderIDs)
		rep.DistinctOperators = bestQualifyingCount.ops
		rep.DistinctHosts = bestQualifyingCount.hosts
		var indepIssues []Issue
		if bestQualifyingCount.ops < opts.Policy.MinDistinctOperators {
			indepIssues = append(indepIssues, Issue{
				Code:   ReasonSameOperator,
				Detail: fmt.Sprintf("agreeing cluster has %d distinct operator(s), requires >= %d (distinct cryptographic keys do not satisfy operator independence)", bestQualifyingCount.ops, opts.Policy.MinDistinctOperators),
			})
		}
		if bestQualifyingCount.hosts < opts.Policy.MinDistinctHosts {
			indepIssues = append(indepIssues, Issue{
				Code:   ReasonSameHost,
				Detail: fmt.Sprintf("agreeing cluster has %d distinct host(s), requires >= %d (distinct cryptographic keys do not satisfy host independence)", bestQualifyingCount.hosts, opts.Policy.MinDistinctHosts),
			})
		}
		indepIssues = append(indepIssues, Issue{
			Code:   ReasonInsufficientIndependence,
			Detail: fmt.Sprintf("quorum K=%d reached by %d builders, but failed independence thresholds (operators=%d/%d, hosts=%d/%d)", opts.Policy.K, rep.AgreeingCount, bestQualifyingCount.ops, opts.Policy.MinDistinctOperators, bestQualifyingCount.hosts, opts.Policy.MinDistinctHosts),
		})
		return finalizeUnverifiableQuorum(rep, indepIssues)
	}

	// 11. No agreeing cluster reached K: classify signed_mismatch vs inconclusive vs unavailable.
	maxClusterSize := 0
	if largestAny != nil {
		maxClusterSize = len(largestAny.group.BuilderIDs)
		rep.AgreeingCount = maxClusterSize
		rep.DistinctOperators = largestAny.ops
		rep.DistinctHosts = largestAny.hosts
	}

	// Indeterminate statistical/numerical band or insufficient sample count.
	if clusterRes.HasIndeterminate {
		if len(activeBuilders) >= opts.Policy.K || maxClusterSize+absentUnrevoked < opts.Policy.K {
			rep.Verdict = VerdictInconclusive
			rep.Status = LifecycleStatusForVerdict(rep.Verdict)
			detail := clusterRes.IndeterminateNote
			if detail == "" {
				detail = "verification metrics fell inside indeterminate zone"
			}
			rep.Issues = append(rep.Issues,
				Issue{Code: ReasonInconclusive, Detail: detail},
				Issue{Code: ReasonQuorumNotMet, Detail: fmt.Sprintf("largest agreeing cluster has %d builder(s), need K=%d", maxClusterSize, opts.Policy.K)},
			)
			rep.Summary = fmt.Sprintf("Inconclusive (%s): %s.", mp.Method, detail)
			return rep
		}
	}

	// Conflicting non-equivalent outputs where remaining absent builders cannot push any cluster to K.
	if clusterRes.HasConflict && len(activeBuilders) >= 2 && maxClusterSize+absentUnrevoked < opts.Policy.K {
		rep.Verdict = VerdictSignedMismatch
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Summary = fmt.Sprintf("Signed mismatch (%s): %d valid independent builders produced conflicting non-equivalent outputs (max cluster %d, absent %d, cannot reach K=%d).",
			mp.Method, len(activeBuilders), maxClusterSize, absentUnrevoked, opts.Policy.K)
		return rep
	}

	// Enough valid replies received (>= K) without reaching K-consensus (e.g. split vote with undecided tie-breaker).
	if len(activeBuilders) >= opts.Policy.K {
		rep.Verdict = VerdictInconclusive
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Issues = append(rep.Issues,
			Issue{Code: ReasonInconclusive, Detail: fmt.Sprintf("%d valid builders responded without reaching K=%d consensus (max cluster=%d, absent=%d)", len(activeBuilders), opts.Policy.K, maxClusterSize, absentUnrevoked)},
			Issue{Code: ReasonQuorumNotMet, Detail: fmt.Sprintf("quorum K=%d not yet reached", opts.Policy.K)},
		)
		rep.Summary = fmt.Sprintf("Inconclusive (%s): %d/%d valid replies split without K=%d consensus (%d absent).",
			mp.Method, len(activeBuilders), opts.Policy.N, opts.Policy.K, absentUnrevoked)
		return rep
	}

	// Fewer than K valid replies and remaining unsubmitted builders could still satisfy K.
	rep.Verdict = VerdictUnavailable
	rep.Status = LifecycleStatusForVerdict(rep.Verdict)
	rep.Issues = append(rep.Issues,
		Issue{Code: ReasonUnavailable, Detail: fmt.Sprintf("only %d of %d builders submitted valid replies; need K=%d (%d absent)", len(activeBuilders), opts.Policy.N, opts.Policy.K, absentUnrevoked)},
		Issue{Code: ReasonQuorumNotMet, Detail: fmt.Sprintf("quorum K=%d not yet reached", opts.Policy.K)},
	)
	rep.Summary = fmt.Sprintf("Unavailable (%s): %d/%d valid replies received (need K=%d, %d builder(s) absent).",
		mp.Method, len(activeBuilders), opts.Policy.N, opts.Policy.K, absentUnrevoked)
	return rep
}

func validateQuorumPolicyIssues(p QuorumPolicy) []Issue {
	var issues []Issue
	if p.Schema != QuorumPolicySchema {
		issues = append(issues, Issue{Code: ReasonInvalidInput, Detail: fmt.Sprintf("unexpected quorum policy schema %q (want %q)", p.Schema, QuorumPolicySchema)})
	}
	if p.N < 1 || len(p.Builders) != p.N {
		issues = append(issues, Issue{Code: ReasonInvalidInput, Detail: fmt.Sprintf("quorum policy N=%d must be >= 1 and equal len(builders)=%d", p.N, len(p.Builders))})
	}
	if p.K < 1 || p.K > p.N {
		issues = append(issues, Issue{Code: ReasonInvalidInput, Detail: fmt.Sprintf("quorum policy K=%d must be in 1..N (%d)", p.K, p.N)})
	}
	if p.K >= 2 {
		if !p.RequireDistinctKeys {
			issues = append(issues, Issue{Code: ReasonInvalidInput, Detail: "require_distinct_keys must be true when K >= 2"})
		}
		if p.MinDistinctOperators < 2 {
			issues = append(issues, Issue{Code: ReasonInsufficientIndependence, Detail: fmt.Sprintf("min_distinct_operators=%d must be >= 2 when K=%d", p.MinDistinctOperators, p.K)})
		}
		if p.MinDistinctHosts < 2 {
			issues = append(issues, Issue{Code: ReasonInsufficientIndependence, Detail: fmt.Sprintf("min_distinct_hosts=%d must be >= 2 when K=%d", p.MinDistinctHosts, p.K)})
		}
	}
	if p.MinDistinctOperators < 0 || p.MinDistinctOperators > p.N {
		issues = append(issues, Issue{Code: ReasonInvalidInput, Detail: fmt.Sprintf("min_distinct_operators=%d out of range 0..%d", p.MinDistinctOperators, p.N)})
	}
	if p.MinDistinctHosts < 0 || p.MinDistinctHosts > p.N {
		issues = append(issues, Issue{Code: ReasonInvalidInput, Detail: fmt.Sprintf("min_distinct_hosts=%d out of range 0..%d", p.MinDistinctHosts, p.N)})
	}

	seenIDs := make(map[string]struct{}, len(p.Builders))
	validKeys := make([]nex.Public, 0, len(p.Builders))
	distinctOps := make(map[string]struct{})
	distinctHosts := make(map[string]struct{})
	requireIndepFields := p.RequireOperatorProof || p.MinDistinctOperators >= 2 || p.MinDistinctHosts >= 2

	for i, b := range p.Builders {
		if err := validateTextField("builder_id", b.BuilderID, MaxLabelBytes); err != nil {
			issues = append(issues, Issue{Code: ReasonInvalidInput, Detail: fmt.Sprintf("builders[%d]: %v", i, err)})
		} else {
			if _, dup := seenIDs[b.BuilderID]; dup {
				issues = append(issues, Issue{Side: b.BuilderID, Code: ReasonInvalidInput, Detail: fmt.Sprintf("duplicate builder_id %q", b.BuilderID)})
			}
			seenIDs[b.BuilderID] = struct{}{}
		}
		switch b.Role {
		case "owner", "witness", "reproducer":
		default:
			issues = append(issues, Issue{Side: b.BuilderID, Code: ReasonInvalidInput, Detail: fmt.Sprintf("unsupported builder role %q", b.Role)})
		}
		if err := ValidatePublicKey(b.Key); err != nil {
			issues = append(issues, Issue{Side: b.BuilderID, Code: ReasonInvalidKey, Detail: fmt.Sprintf("builders[%d] key invalid: %v", i, err)})
		} else {
			for _, prev := range validKeys {
				if SameSigner(prev, b.Key) {
					issues = append(issues, Issue{Side: b.BuilderID, Code: ReasonSameSigner, Detail: fmt.Sprintf("builder %q shares signing key with another pinned builder", b.BuilderID)})
					break
				}
			}
			validKeys = append(validKeys, b.Key)
		}
		if b.OperatorID != "" {
			if err := validateTextField("operator_id", b.OperatorID, MaxLabelBytes); err != nil {
				issues = append(issues, Issue{Side: b.BuilderID, Code: ReasonInvalidInput, Detail: err.Error()})
			} else {
				distinctOps[b.OperatorID] = struct{}{}
			}
		} else if requireIndepFields {
			issues = append(issues, Issue{Side: b.BuilderID, Code: ReasonInsufficientIndependence, Detail: fmt.Sprintf("builder %q missing required operator_id", b.BuilderID)})
		}
		if b.HostID != "" {
			if err := validateTextField("host_id", b.HostID, MaxLabelBytes); err != nil {
				issues = append(issues, Issue{Side: b.BuilderID, Code: ReasonInvalidInput, Detail: err.Error()})
			} else {
				distinctHosts[b.HostID] = struct{}{}
			}
		} else if requireIndepFields {
			issues = append(issues, Issue{Side: b.BuilderID, Code: ReasonInsufficientIndependence, Detail: fmt.Sprintf("builder %q missing required host_id", b.BuilderID)})
		}
		if b.IsolationDomain != "" {
			if err := validateTextField("isolation_domain", b.IsolationDomain, MaxLabelBytes); err != nil {
				issues = append(issues, Issue{Side: b.BuilderID, Code: ReasonInvalidInput, Detail: err.Error()})
			}
		}
	}

	if len(p.Builders) > 0 && p.MinDistinctOperators > 0 && len(distinctOps) < p.MinDistinctOperators {
		issues = append(issues,
			Issue{Code: ReasonSameOperator, Detail: fmt.Sprintf("policy pool has only %d distinct operator(s), requires >= %d", len(distinctOps), p.MinDistinctOperators)},
			Issue{Code: ReasonInsufficientIndependence, Detail: "policy cannot satisfy min_distinct_operators (distinct keys do not imply distinct operators)"},
		)
	}
	if len(p.Builders) > 0 && p.MinDistinctHosts > 0 && len(distinctHosts) < p.MinDistinctHosts {
		issues = append(issues,
			Issue{Code: ReasonSameHost, Detail: fmt.Sprintf("policy pool has only %d distinct host(s), requires >= %d", len(distinctHosts), p.MinDistinctHosts)},
			Issue{Code: ReasonInsufficientIndependence, Detail: "policy cannot satisfy min_distinct_hosts (distinct keys do not imply distinct hosts)"},
		)
	}
	return issues
}

func finalizeUnverifiableQuorum(rep QuorumReport, issues []Issue) QuorumReport {
	codes := make([]string, 0, len(issues))
	seen := make(map[ReasonCode]struct{}, len(issues))
	for _, iss := range issues {
		if _, ok := seen[iss.Code]; !ok {
			seen[iss.Code] = struct{}{}
			codes = append(codes, string(iss.Code))
		}
	}
	rep.Verdict = VerdictUnverifiable
	rep.Status = LifecycleStatusForVerdict(rep.Verdict)
	rep.Issues = issues
	rep.Summary = fmt.Sprintf("Unverifiable quorum (%s): %s", strings.Join(codes, ", "), issues[0].Detail)
	return rep
}

func countDistinctIndependence(ids []string, byID map[string]*quorumVerifiedBuilder) (int, int) {
	ops := make(map[string]struct{}, len(ids))
	hosts := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if item, ok := byID[id]; ok {
			if item.pin.OperatorID != "" {
				ops[item.pin.OperatorID] = struct{}{}
			}
			if item.pin.HostID != "" {
				hosts[item.pin.HostID] = struct{}{}
			}
		}
	}
	return len(ops), len(hosts)
}

func pickAgreedArtifactSHA256(ids []string, byID map[string]*quorumVerifiedBuilder) string {
	if len(ids) == 0 {
		return ""
	}
	first := ""
	for _, id := range ids {
		item, ok := byID[id]
		if !ok {
			continue
		}
		if item.pin.Role == "owner" {
			return item.artifactSHA256
		}
		if first == "" {
			first = item.artifactSHA256
		}
	}
	return first
}

func validateExtendedAttestationPayload(a ExtendedAttestation, pinnedKey nex.Public, streamID, proofCreatedAt string) error {
	if a.Schema != ExtendedAttestationSchema {
		return fmt.Errorf("%w: unexpected extended payload schema %q", ErrTamperedAttestation, a.Schema)
	}
	if err := validateArtifactName(a.ArtifactName); err != nil {
		return err
	}
	if err := ValidateSHA256(a.ArtifactSHA256); err != nil {
		return fmt.Errorf("artifact_sha256: %w", err)
	}
	if a.ArtifactSize < 0 {
		return fmt.Errorf("%w: artifact_size must be >= 0", ErrInvalidInput)
	}
	if (a.ArtifactSize == 0) != (a.ArtifactSHA256 == emptyFileSHA256) {
		return fmt.Errorf("%w: artifact_size %d is inconsistent with artifact_sha256", ErrTamperedAttestation, a.ArtifactSize)
	}
	if err := validateTextField("source_revision", a.SourceRevision, MaxSourceRevisionBytes); err != nil {
		return err
	}
	if err := ValidateSHA256(a.RecipeDigest); err != nil {
		return fmt.Errorf("recipe_digest: %w", err)
	}
	if a.RecipeNote != "" {
		if err := validateTextField("recipe_note", a.RecipeNote, MaxRecipeNoteBytes); err != nil {
			return err
		}
	}
	if a.BuilderLabel != "" {
		if err := validateTextField("builder_label", a.BuilderLabel, MaxLabelBytes); err != nil {
			return err
		}
	}
	if a.SignerID != pinnedKey.ID() {
		return fmt.Errorf("%w: payload signer_id does not match pinned key ID", ErrSignatureInvalid)
	}
	if a.SignerEd25519Hash != Ed25519Fingerprint(pinnedKey.Signing) {
		return fmt.Errorf("%w: payload signer_ed25519_sha256 does not match pinned Ed25519 key", ErrSignatureInvalid)
	}
	if a.CreatedAtUTC != proofCreatedAt {
		return fmt.Errorf("%w: payload created_at_utc does not match signed packet timestamp", ErrTamperedAttestation)
	}
	wantStreamID := ExtendedStreamIDPrefix + a.ArtifactSHA256[:16]
	if streamID != wantStreamID {
		return fmt.Errorf("%w: signed packet stream_id does not match artifact_sha256 prefix", ErrTamperedAttestation)
	}
	if a.Method != "" && !method.IsValidKind(a.Method) {
		return fmt.Errorf("%w: unsupported method %q", ErrInvalidInput, a.Method)
	}
	if a.MethodPolicySHA256 != "" {
		if err := ValidateSHA256(a.MethodPolicySHA256); err != nil {
			return fmt.Errorf("method_policy_sha256: %w", err)
		}
	}
	if a.ExpiresAtUTC != "" {
		exp, err := ParseTimestampUTC(a.ExpiresAtUTC)
		if err != nil {
			return err
		}
		cr, err := ParseTimestampUTC(a.CreatedAtUTC)
		if err != nil {
			return err
		}
		if !exp.After(cr) {
			return fmt.Errorf("%w: expires_at_utc must be after created_at_utc", ErrInvalidInput)
		}
	}
	if a.MethodEvidence != nil {
		if err := checkMethodEvidenceFinite(a.MethodEvidence); err != nil {
			return err
		}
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
