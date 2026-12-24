package capsule

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	corequorumfari "github.com/WillBeebe/speculum/internal/fari5wave4/corequorum"
)

// ExecutionRequest is the data-only handoff document emitted by Speculum for
// an external build runner (schema "speculum/execution-request/v1").
// Speculum NEVER executes commands or spawns processes.
type ExecutionRequest struct {
	Schema          string                `json:"schema"`
	RequestID       string                `json:"request_id"`
	SourceRevision  string                `json:"source_revision"`
	RecipeDigest    string                `json:"recipe_digest"`
	MethodPolicy    speculum.MethodPolicy `json:"method_policy"`
	CapsuleSHA256   string                `json:"capsule_sha256,omitempty"`
	ChallengePacket *nex.SignedPacket     `json:"challenge_packet,omitempty"`
	IssuedAtUTC     string                `json:"issued_at_utc"`
	ExpiresAtUTC    string                `json:"expires_at_utc"`
}

// ProducedArtifact identifies one artifact returned by an external ExecutionProvider.
type ProducedArtifact struct {
	Name      string `json:"name"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	MediaType string `json:"media_type,omitempty"`
}

// ExecutionResult is the data-only handoff response returned by an external
// build runner (schema "speculum/execution-result/v1").
type ExecutionResult struct {
	Schema              string                                `json:"schema"`
	RequestID           string                                `json:"request_id"`
	ProviderID          string                                `json:"provider_id"`
	OperatorID          string                                `json:"operator_id"`
	HostID              string                                `json:"host_id"`
	IsolationDomain     string                                `json:"isolation_domain,omitempty"`
	ProducedArtifacts   []ProducedArtifact                    `json:"produced_artifacts"`
	Environment         []speculum.EnvClaim                   `json:"environment,omitempty"`
	Attestation         *speculum.AttestationEnvelope         `json:"attestation,omitempty"`
	ExtendedAttestation *speculum.ExtendedAttestationEnvelope `json:"extended_attestation,omitempty"`
	CompletedAtUTC      string                                `json:"completed_at_utc"`
}

// ExecutionProvider defines the strictly out-of-process execution interface
// separating Speculum verification from build execution.
type ExecutionProvider interface {
	Name() string
	Execute(ctx context.Context, req ExecutionRequest) (ExecutionResult, error)
}

// ExecutionRequestOptions configures NewExecutionRequest.
type ExecutionRequestOptions struct {
	RequestID       string
	SourceRevision  string
	RecipeDigest    string
	MethodPolicy    speculum.MethodPolicy
	CapsuleSHA256   string
	ChallengePacket *nex.SignedPacket
	IssuedAtUTC     time.Time
	Lifetime        time.Duration
}

// NewExecutionRequest constructs and validates a canonical data-only
// speculum/execution-request/v1 handoff document.
func NewExecutionRequest(opts ExecutionRequestOptions) (ExecutionRequest, error) {
	if err := validateTextField("source_revision", opts.SourceRevision, speculum.MaxSourceRevisionBytes, false); err != nil {
		return ExecutionRequest{}, fmt.Errorf("%w: %v", ErrHandoffInvalid, err)
	}
	if err := speculum.ValidateSHA256(opts.RecipeDigest); err != nil {
		return ExecutionRequest{}, fmt.Errorf("%w: recipe_digest: %v", ErrHandoffInvalid, err)
	}
	mp := opts.MethodPolicy
	if mp.Method == "" {
		mp = speculum.MethodPolicy{Schema: speculum.MethodPolicySchema, Method: speculum.MethodByte}
	}
	canonMP, err := mp.Canonical()
	if err != nil {
		return ExecutionRequest{}, fmt.Errorf("%w: method_policy: %v", ErrHandoffInvalid, err)
	}
	if opts.CapsuleSHA256 != "" {
		if err := speculum.ValidateSHA256(opts.CapsuleSHA256); err != nil {
			return ExecutionRequest{}, fmt.Errorf("%w: capsule_sha256: %v", ErrHandoffInvalid, err)
		}
	}
	reqID := opts.RequestID
	if reqID == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return ExecutionRequest{}, fmt.Errorf("%w: generate request_id: %v", ErrHandoffInvalid, err)
		}
		reqID = hex.EncodeToString(b[:])
	} else if err := validateTextField("request_id", reqID, 128, false); err != nil {
		return ExecutionRequest{}, fmt.Errorf("%w: %v", ErrHandoffInvalid, err)
	}

	issued := opts.IssuedAtUTC
	if issued.IsZero() {
		issued = time.Now().UTC()
	} else {
		issued = issued.UTC()
	}
	lifetime := opts.Lifetime
	if lifetime == 0 {
		lifetime = 24 * time.Hour
	}
	if lifetime <= 0 {
		return ExecutionRequest{}, fmt.Errorf("%w: lifetime must be positive", ErrHandoffInvalid)
	}
	req := ExecutionRequest{
		Schema:          ExecutionRequestSchema,
		RequestID:       reqID,
		SourceRevision:  opts.SourceRevision,
		RecipeDigest:    opts.RecipeDigest,
		MethodPolicy:    canonMP,
		CapsuleSHA256:   opts.CapsuleSHA256,
		ChallengePacket: opts.ChallengePacket,
		IssuedAtUTC:     issued.Format(time.RFC3339Nano),
		ExpiresAtUTC:    issued.Add(lifetime).Format(time.RFC3339Nano),
	}
	if err := ValidateExecutionRequest(req, issued); err != nil {
		return ExecutionRequest{}, err
	}
	return req, nil
}

// ValidateExecutionRequest checks structural validity, method policy, and
// expiry window of req at UTC clock now.
func ValidateExecutionRequest(req ExecutionRequest, now time.Time) error {
	if _, err := req.MethodPolicy.Digest(); err != nil {
		return fmt.Errorf("%w: method_policy: %v", ErrHandoffInvalid, err)
	}
	issued, err := speculum.ParseTimestampUTC(req.IssuedAtUTC)
	if err != nil {
		return fmt.Errorf("%w: issued_at_utc: %v", ErrHandoffInvalid, err)
	}
	expires, err := speculum.ParseTimestampUTC(req.ExpiresAtUTC)
	if err != nil {
		return fmt.Errorf("%w: expires_at_utc: %v", ErrHandoffInvalid, err)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if !utf8.ValidString(req.RequestID) || !utf8.ValidString(req.SourceRevision) {
		return fmt.Errorf("%w: invalid UTF-8 in request fields", ErrHandoffInvalid)
	}
	res, err := corequorumfari.TryValidateExecRequestCore(
		req.Schema, req.RequestID, true, req.SourceRevision, true, uint64(speculum.MaxSourceRevisionBytes),
		req.RecipeDigest, req.CapsuleSHA256,
		issued.Unix(), int64(issued.Nanosecond()), expires.Unix(), int64(expires.Nanosecond()),
		now.Unix(), int64(now.Nanosecond()),
	)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHandoffInvalid, err)
	}
	if !res.Ok {
		if res.Code == "expired" {
			return fmt.Errorf("%w: execution request expired at %s", ErrExpired, req.ExpiresAtUTC)
		}
		return fmt.Errorf("%w: %s", ErrHandoffInvalid, res.Message)
	}
	return nil
}

// ValidateExecutionResult verifies an ExecutionResult returned by an external
// ExecutionProvider against req and a caller-pinned builder public key.
func ValidateExecutionResult(req ExecutionRequest, res ExecutionResult, pinnedBuilder nex.Public, now time.Time) error {
	if err := ValidateExecutionRequest(req, now); err != nil {
		return err
	}
	if err := speculum.ValidatePublicKey(pinnedBuilder); err != nil {
		return fmt.Errorf("%w: pinned builder key: %v", ErrHandoffInvalid, err)
	}
	issued, _ := speculum.ParseTimestampUTC(req.IssuedAtUTC)
	expires, _ := speculum.ParseTimestampUTC(req.ExpiresAtUTC)
	completed, err := speculum.ParseTimestampUTC(res.CompletedAtUTC)
	if err != nil {
		return fmt.Errorf("%w: completed_at_utc: %v", ErrHandoffInvalid, err)
	}
	if !utf8.ValidString(res.ProviderID) || !utf8.ValidString(res.OperatorID) || !utf8.ValidString(res.HostID) || !utf8.ValidString(res.IsolationDomain) {
		return fmt.Errorf("%w: invalid UTF-8 in execution result fields", ErrHandoffInvalid)
	}
	rCheck, err := corequorumfari.TryValidateExecResultCore(
		res.Schema, res.RequestID, req.RequestID,
		res.ProviderID, true, res.OperatorID, true, res.HostID, true, res.IsolationDomain, true,
		int64(len(res.ProducedArtifacts)),
		issued.Unix(), int64(issued.Nanosecond()), expires.Unix(), int64(expires.Nanosecond()),
		completed.Unix(), int64(completed.Nanosecond()),
		res.Attestation != nil, res.ExtendedAttestation != nil,
	)
	if err != nil || !rCheck.Ok {
		if err != nil {
			return fmt.Errorf("%w: %v", ErrHandoffInvalid, err)
		}
		return fmt.Errorf("%w: %s", ErrHandoffInvalid, rCheck.Message)
	}
	artDigests := make(map[string]int64, len(res.ProducedArtifacts))
	for i, a := range res.ProducedArtifacts {
		if !utf8.ValidString(a.Name) {
			return fmt.Errorf("%w: produced_artifacts[%d] invalid name %q", ErrHandoffInvalid, i, a.Name)
		}
		av, err := corequorumfari.TryValidateProducedArtifact(a.Name, true, a.SHA256, a.Size)
		if err != nil || !av.Ok {
			return fmt.Errorf("%w: produced_artifacts[%d] invalid artifact", ErrHandoffInvalid, i)
		}
		artDigests[a.SHA256] = a.Size
	}
	mpHash, err := req.MethodPolicy.Digest()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHandoffInvalid, err)
	}
	if res.ExtendedAttestation != nil {
		att, _, err := speculum.VerifyExtendedAttestation(res.ExtendedAttestation, pinnedBuilder)
		if err != nil {
			return fmt.Errorf("%w: extended attestation: %v", ErrSignatureInvalid, err)
		}
		sz, ok := artDigests[att.ArtifactSHA256]
		b, err := corequorumfari.TryValidateExecAttBindings(true, att.SourceRevision, req.SourceRevision, att.RecipeDigest, req.RecipeDigest, string(att.Method), string(req.MethodPolicy.Method), att.MethodPolicySHA256, mpHash, att.OperatorID, res.OperatorID, att.HostID, res.HostID, ok, sz, att.ArtifactSize)
		if err != nil || !b.Ok {
			return fmt.Errorf("%w: %s", ErrHandoffInvalid, b.Message)
		}
		return nil
	}
	att, _, err := speculum.VerifyAttestation(res.Attestation, pinnedBuilder)
	if err != nil {
		return fmt.Errorf("%w: attestation: %v", ErrSignatureInvalid, err)
	}
	sz, ok := artDigests[att.ArtifactSHA256]
	b, err := corequorumfari.TryValidateExecAttBindings(false, att.SourceRevision, req.SourceRevision, att.RecipeDigest, req.RecipeDigest, "", "", "", "", "", "", "", "", ok, sz, att.ArtifactSize)
	if err != nil || !b.Ok {
		return fmt.Errorf("%w: %s", ErrHandoffInvalid, b.Message)
	}
	return nil
}
