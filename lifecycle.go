package speculum

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum/method"
)

// Additive lifecycle Verdict values completing the 8-state Speculum lifecycle
// while preserving full backward compatibility with types.go.
const (
	// VerdictUnavailable means quorum cannot yet be reached because required
	// independent builders have not submitted replies, while unsubmitted
	// builders could still satisfy K.
	VerdictUnavailable Verdict = "unavailable"

	// VerdictInconclusive means sufficient builders responded or metric deltas
	// fell inside an indeterminate band / below minimum sample count so neither
	// reproduction nor signed mismatch can be established conclusively.
	VerdictInconclusive Verdict = "inconclusive"

	// VerdictStale means the reproduction result has been invalidated by an
	// upstream dependency change or explicit staleness marker.
	VerdictStale Verdict = "stale"

	// VerdictExpired means the attestation, policy, or challenge validity
	// window has elapsed at the evaluation UTC timestamp.
	VerdictExpired Verdict = "expired"

	// VerdictRevoked means a cryptographically verified active revocation
	// invalidated the artifact, recipe, capsule, owner, or enough builders to
	// drop below quorum K.
	VerdictRevoked Verdict = "revoked"
)

// Additive machine-readable ReasonCode constants for lifecycle, quorum,
// independence, method, capsule, and interop checks.
const (
	ReasonInsufficientIndependence ReasonCode = "insufficient_independence"
	ReasonSameOperator             ReasonCode = "same_operator"
	ReasonSameHost                 ReasonCode = "same_host"
	ReasonQuorumNotMet             ReasonCode = "quorum_not_met"
	ReasonMethodMismatch           ReasonCode = "method_mismatch"
	ReasonMethodFailed             ReasonCode = "method_failed"
	ReasonExpired                  ReasonCode = "expired"
	ReasonRevoked                  ReasonCode = "revoked"
	ReasonStale                    ReasonCode = "stale"
	ReasonUnavailable              ReasonCode = "unavailable"
	ReasonInconclusive             ReasonCode = "inconclusive"
	ReasonCapsuleInvalid           ReasonCode = "capsule_invalid"
	ReasonDisclosureDenied         ReasonCode = "disclosure_denied"
	ReasonInteropInvalid           ReasonCode = "interop_invalid"
)

// Schema identifiers for versioned Speculum v2 lifecycle, method, quorum, and
// revocation records.
const (
	MethodPolicySchema                = method.PolicySchema
	QuorumPolicySchema                = "speculum/quorum-policy/v1"
	QuorumReportSchema                = "speculum/quorum-report/v1"
	RevocationSchema                  = "speculum/revocation/v1"
	RevocationPayloadSchema           = "speculum/revocation-payload/v1"
	RevocationStreamPrefix            = "speculum/revocation/v1/"
	LifecycleReportSchema             = "speculum/lifecycle-report/v1"
	ExtendedAttestationSchema         = "speculum/extended-attestation/v1"
	ExtendedAttestationEnvelopeSchema = "speculum/extended-attestation-envelope/v1"
	ExtendedStreamIDPrefix            = "speculum/extended-attestation/v1/"
)

// RevocationTargetKind enumerates valid target_kind values in RevocationPayload.
const (
	RevocationTargetSignerID       = "signer_id"
	RevocationTargetEd25519SHA256  = "ed25519_sha256"
	RevocationTargetArtifactSHA256 = "artifact_sha256"
	RevocationTargetRecipeDigest   = "recipe_digest"
	RevocationTargetCapsuleSHA256  = "capsule_sha256"
)

// Error sentinels for lifecycle, method, revocation, and quorum checks.
var (
	ErrExpired                  = errors.New("speculum: expired")
	ErrRevoked                  = errors.New("speculum: revoked")
	ErrStale                    = errors.New("speculum: stale")
	ErrPolicyInvalid            = errors.New("speculum: invalid policy")
	ErrInsufficientIndependence = errors.New("speculum: insufficient operator or host independence")
	ErrMethodMismatch           = errors.New("speculum: verification method policy mismatch")
	ErrInvalidRevocation        = errors.New("speculum: invalid revocation record")
)

// Type aliases re-exporting speculum/method contract types directly in package
// speculum for seamless Blackboard contract ergonomics without duplicating
// definitions.
type (
	MethodKind           = method.Kind
	MethodPolicy         = method.Policy
	MethodSpec           = method.MethodSpec
	MethodEvidence       = method.Evidence
	MetricEntry          = method.MetricEntry
	EnvClaim             = method.EnvClaim
	StructuralRule       = method.StructuralRule
	BehavioralRule       = method.BehavioralRule
	NumericalTolerance   = method.NumericalTolerance
	StatisticalTolerance = method.StatisticalTolerance
	EnvironmentPins      = method.EnvironmentPins
	ProvenancePins       = method.ProvenancePins
)

// Verification method kind constants matching speculum/method.
const (
	MethodByte        MethodKind = method.KindByte
	MethodStructural  MethodKind = method.KindStructural
	MethodBehavioral  MethodKind = method.KindBehavioral
	MethodNumerical   MethodKind = method.KindNumerical
	MethodStatistical MethodKind = method.KindStatistical
	MethodEnvironment MethodKind = method.KindEnvironment
	MethodProvenance  MethodKind = method.KindProvenance
)

// AllVerdicts returns all 8 canonical Speculum lifecycle verdicts.
func AllVerdicts() []Verdict {
	return []Verdict{
		VerdictReproduced,
		VerdictSignedMismatch,
		VerdictUnavailable,
		VerdictInconclusive,
		VerdictStale,
		VerdictUnverifiable,
		VerdictExpired,
		VerdictRevoked,
	}
}

// IsValidVerdict reports whether v is one of the 8 canonical lifecycle verdicts.
func IsValidVerdict(v Verdict) bool {
	switch v {
	case VerdictReproduced,
		VerdictSignedMismatch,
		VerdictUnavailable,
		VerdictInconclusive,
		VerdictStale,
		VerdictUnverifiable,
		VerdictExpired,
		VerdictRevoked:
		return true
	default:
		return false
	}
}

// LifecycleStatusForVerdict maps any of the 8 lifecycle verdicts to its
// Legatus agent-report/v1 ReportStatus:
//   - ok: reproduced
//   - attention: signed_mismatch, unavailable, inconclusive, stale
//   - error: unverifiable, expired, revoked
func LifecycleStatusForVerdict(v Verdict) ReportStatus {
	switch v {
	case VerdictReproduced:
		return StatusOK
	case VerdictSignedMismatch, VerdictUnavailable, VerdictInconclusive, VerdictStale:
		return StatusAttention
	default:
		return StatusError
	}
}

// ParseTimestampUTC strictly parses a canonical RFC3339Nano UTC timestamp
// ending in 'Z'.
func ParseTimestampUTC(ts string) (time.Time, error) {
	if ts == "" {
		return time.Time{}, fmt.Errorf("%w: timestamp is empty", ErrMissingData)
	}
	if !strings.HasSuffix(ts, "Z") {
		return time.Time{}, fmt.Errorf("%w: timestamp %q must end with UTC 'Z'", ErrInvalidInput, ts)
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: invalid RFC3339Nano UTC timestamp %q: %v", ErrInvalidInput, ts, err)
	}
	if t.UTC().Format(time.RFC3339Nano) != ts {
		return time.Time{}, fmt.Errorf("%w: timestamp %q is not canonical RFC3339Nano UTC", ErrInvalidInput, ts)
	}
	return t.UTC(), nil
}

// IsExpiredAt reports whether expiresAtUTC is expired at UTC clock now
// (fail-closed: expired when !now.Before(expiresAt)). Empty expiresAtUTC is
// never expired.
func IsExpiredAt(expiresAtUTC string, now time.Time) (bool, error) {
	if expiresAtUTC == "" {
		return false, nil
	}
	exp, err := ParseTimestampUTC(expiresAtUTC)
	if err != nil {
		return false, err
	}
	evalNow := normalizeUTC(now)
	return !evalNow.Before(exp), nil
}

// RevocationPayload is the canonical signed body of a Speculum revocation.
type RevocationPayload struct {
	Schema         string `json:"schema"`
	TargetKind     string `json:"target_kind"`
	TargetValue    string `json:"target_value"`
	Reason         string `json:"reason"`
	EffectiveAtUTC string `json:"effective_at_utc"`
	IssuerID       string `json:"issuer_id"`
}

// RevocationRecord pairs a RevocationPayload with its issuer's public key
// (advisory; MUST match a caller-pinned revoker key) and a Nexum SignedPacket
// proof verifiable offline by both Nexum and pure-stdlib consumers.
type RevocationRecord struct {
	Schema       string            `json:"schema"`
	Payload      RevocationPayload `json:"payload"`
	IssuerPublic nex.Public        `json:"issuer_public"`
	Proof        nex.SignedPacket  `json:"proof"`
}

// SignRevocation creates a cryptographically signed RevocationRecord bound to
// issuer via a Nexum PacketKindAudit SignedPacket.
func SignRevocation(issuer nex.Identity, payload RevocationPayload, now time.Time) (RevocationRecord, error) {
	pub, err := ValidatePrivateKey(issuer)
	if err != nil {
		return RevocationRecord{}, fmt.Errorf("%w: %v", ErrInvalidRevocation, err)
	}
	evalNow := normalizeUTC(now)
	nowUTC := evalNow.Format(time.RFC3339Nano)

	p := payload
	if p.Schema == "" {
		p.Schema = RevocationPayloadSchema
	}
	if p.Schema != RevocationPayloadSchema {
		return RevocationRecord{}, fmt.Errorf("%w: unexpected revocation payload schema %q", ErrInvalidRevocation, p.Schema)
	}
	if p.IssuerID == "" {
		p.IssuerID = pub.ID()
	}
	if p.IssuerID != pub.ID() {
		return RevocationRecord{}, fmt.Errorf("%w: payload issuer_id does not match signing identity", ErrInvalidRevocation)
	}
	if p.EffectiveAtUTC == "" {
		p.EffectiveAtUTC = nowUTC
	}
	if err := validateRevocationPayloadFields(p); err != nil {
		return RevocationRecord{}, err
	}

	payloadBytes, err := json.Marshal(p)
	if err != nil {
		return RevocationRecord{}, fmt.Errorf("%w: marshal revocation payload: %v", ErrInvalidRevocation, err)
	}
	payloadDigest := sha256HexBytes(payloadBytes)
	streamID := RevocationStreamPrefix + payloadDigest[:16]
	genesis, err := nex.PacketGenesisHash(streamID, nex.PacketKindAudit, pub.ID())
	if err != nil {
		return RevocationRecord{}, fmt.Errorf("%w: compute genesis hash: %v", ErrInvalidRevocation, err)
	}

	pkt, err := nex.SignPacket(issuer, nex.SignedPacket{
		Version:        nex.PacketVersionV1,
		StreamID:       streamID,
		Kind:           nex.PacketKindAudit,
		Seq:            0,
		TotalPackets:   1,
		PrevPacketHash: genesis,
		PayloadBytes:   payloadBytes,
		AuthorID:       pub.ID(),
		CreatedAtUTC:   nowUTC,
	})
	if err != nil {
		return RevocationRecord{}, fmt.Errorf("%w: sign revocation packet: %v", ErrInvalidRevocation, err)
	}

	return RevocationRecord{
		Schema:       RevocationSchema,
		Payload:      p,
		IssuerPublic: pub,
		Proof:        pkt,
	}, nil
}

// VerifyRevocation fail-closed verifies rec against caller-pinned revoker
// public keys. Every revocation record MUST be signed by a key explicitly
// present in pinnedIssuers.
func VerifyRevocation(rec RevocationRecord, pinnedIssuers []nex.Public) (RevocationPayload, error) {
	if len(pinnedIssuers) == 0 {
		return RevocationPayload{}, fmt.Errorf("%w: at least one pinned revocation issuer key is required", ErrInvalidRevocation)
	}
	if rec.Schema != RevocationSchema {
		return RevocationPayload{}, fmt.Errorf("%w: unexpected revocation schema %q", ErrInvalidRevocation, rec.Schema)
	}
	if err := ValidatePublicKey(rec.IssuerPublic); err != nil {
		return RevocationPayload{}, fmt.Errorf("%w: issuer_public: %v", ErrInvalidRevocation, err)
	}

	var matchedKey *nex.Public
	for i := range pinnedIssuers {
		pk := pinnedIssuers[i]
		if err := ValidatePublicKey(pk); err != nil {
			return RevocationPayload{}, fmt.Errorf("%w: pinned issuer key[%d]: %v", ErrInvalidRevocation, i, err)
		}
		if pk.ID() == rec.IssuerPublic.ID() &&
			bytes.Equal(pk.Signing, rec.IssuerPublic.Signing) &&
			bytes.Equal(pk.Encryption, rec.IssuerPublic.Encryption) {
			cp := pk
			matchedKey = &cp
			break
		}
	}
	if matchedKey == nil {
		return RevocationPayload{}, fmt.Errorf("%w: issuer %s is not in pinned revocation keys", ErrInvalidRevocation, rec.IssuerPublic.ID())
	}

	if len(rec.Proof.Signature) == 0 || len(rec.Proof.PayloadBytes) == 0 {
		return RevocationPayload{}, fmt.Errorf("%w: revocation proof is incomplete", ErrInvalidRevocation)
	}
	if rec.Proof.Kind != nex.PacketKindAudit {
		return RevocationPayload{}, fmt.Errorf("%w: unexpected revocation packet kind %q", ErrInvalidRevocation, rec.Proof.Kind)
	}
	if rec.Proof.Seq != 0 || rec.Proof.TotalPackets != 1 {
		return RevocationPayload{}, fmt.Errorf("%w: revocation proof must be single-packet (seq=0, total=1)", ErrInvalidRevocation)
	}
	if !strings.HasPrefix(rec.Proof.StreamID, RevocationStreamPrefix) {
		return RevocationPayload{}, fmt.Errorf("%w: unexpected revocation stream_id %q", ErrInvalidRevocation, rec.Proof.StreamID)
	}

	if err := nex.VerifyPacket(*matchedKey, rec.Proof); err != nil {
		return RevocationPayload{}, fmt.Errorf("%w: verify revocation packet: %v", ErrInvalidRevocation, err)
	}

	wantGenesis, err := nex.PacketGenesisHash(rec.Proof.StreamID, nex.PacketKindAudit, matchedKey.ID())
	if err != nil {
		return RevocationPayload{}, fmt.Errorf("%w: compute genesis hash: %v", ErrInvalidRevocation, err)
	}
	if subtle.ConstantTimeCompare([]byte(rec.Proof.PrevPacketHash), []byte(wantGenesis)) != 1 {
		return RevocationPayload{}, fmt.Errorf("%w: revocation prev_packet_hash mismatch", ErrInvalidRevocation)
	}

	var verified RevocationPayload
	if err := decodeStrictJSON(rec.Proof.PayloadBytes, &verified); err != nil {
		return RevocationPayload{}, fmt.Errorf("%w: decode signed revocation payload: %v", ErrInvalidRevocation, err)
	}
	if err := validateRevocationPayloadFields(verified); err != nil {
		return RevocationPayload{}, err
	}
	if verified.IssuerID != matchedKey.ID() {
		return RevocationPayload{}, fmt.Errorf("%w: payload issuer_id %s != pinned issuer %s", ErrInvalidRevocation, verified.IssuerID, matchedKey.ID())
	}
	wantStreamID := RevocationStreamPrefix + sha256HexBytes(rec.Proof.PayloadBytes)[:16]
	if rec.Proof.StreamID != wantStreamID {
		return RevocationPayload{}, fmt.Errorf("%w: revocation stream_id does not match payload digest", ErrInvalidRevocation)
	}
	canonVerified, err := json.Marshal(verified)
	if err != nil || !bytes.Equal(canonVerified, rec.Proof.PayloadBytes) {
		return RevocationPayload{}, fmt.Errorf("%w: signed revocation payload is not canonical JSON", ErrInvalidRevocation)
	}
	if rec.Payload != verified {
		return RevocationPayload{}, fmt.Errorf("%w: envelope revocation payload does not match signed proof bytes", ErrInvalidRevocation)
	}
	return verified, nil
}

// IsRevocationEffective reports whether payload's EffectiveAtUTC has taken
// effect at UTC clock now (!now.Before(effectiveAt)).
func IsRevocationEffective(payload RevocationPayload, now time.Time) (bool, error) {
	eff, err := ParseTimestampUTC(payload.EffectiveAtUTC)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrInvalidRevocation, err)
	}
	evalNow := normalizeUTC(now)
	return !evalNow.Before(eff), nil
}

// LifecycleOptions configures deterministic 8-state lifecycle evaluation over
// an existing reproduction outcome (such as a Compare or Quorum result).
type LifecycleOptions struct {
	BaseVerdict    Verdict            `json:"base_verdict"`
	ArtifactSHA256 string             `json:"artifact_sha256,omitempty"`
	RecipeDigest   string             `json:"recipe_digest,omitempty"`
	CapsuleSHA256  string             `json:"capsule_sha256,omitempty"`
	SignerIDs      []string           `json:"signer_ids,omitempty"`
	Ed25519SHA256s []string           `json:"ed25519_sha256s,omitempty"`
	CreatedAtUTC   string             `json:"created_at_utc,omitempty"`
	ExpiresAtUTC   string             `json:"expires_at_utc,omitempty"`
	MaxAgeSeconds  int64              `json:"max_age_seconds,omitempty"`
	Revocations    []RevocationRecord `json:"revocations,omitempty"`
	RevocationKeys []nex.Public       `json:"revocation_keys,omitempty"`
	StaleReason    string             `json:"stale_reason,omitempty"`
	Now            time.Time          `json:"now,omitempty"`
}

// LifecycleReport is the deterministic output of EvaluateLifecycle.
type LifecycleReport struct {
	Schema         string       `json:"schema"`
	Verdict        Verdict      `json:"verdict"`
	Status         ReportStatus `json:"status"`
	BaseVerdict    Verdict      `json:"base_verdict"`
	Summary        string       `json:"summary"`
	EvaluatedAtUTC string       `json:"evaluated_at_utc"`
	MatchedRevoked []string     `json:"matched_revocations,omitempty"`
	Issues         []Issue      `json:"issues,omitempty"`
}

// EvaluateLifecycle evaluates expiry, max-age, cryptographic revocations, and
// upstream staleness over a base verdict with deterministic fail-closed
// precedence:
//
//	unverifiable (bad inputs/revocation proof) > revoked > expired > stale > base verdict
func EvaluateLifecycle(opts LifecycleOptions) LifecycleReport {
	evalNow := normalizeUTC(opts.Now)
	nowUTC := evalNow.Format(time.RFC3339Nano)

	rep := LifecycleReport{
		Schema:         LifecycleReportSchema,
		BaseVerdict:    opts.BaseVerdict,
		EvaluatedAtUTC: nowUTC,
	}

	if !IsValidVerdict(opts.BaseVerdict) {
		rep.Verdict = VerdictUnverifiable
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Issues = append(rep.Issues, Issue{
			Code:   ReasonInvalidInput,
			Detail: fmt.Sprintf("unsupported base verdict %q", opts.BaseVerdict),
		})
		rep.Summary = fmt.Sprintf("Unverifiable lifecycle input: unsupported base verdict %q.", opts.BaseVerdict)
		return rep
	}

	if opts.MaxAgeSeconds < 0 {
		rep.Verdict = VerdictUnverifiable
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Issues = append(rep.Issues, Issue{
			Code:   ReasonInvalidInput,
			Detail: "max_age_seconds must be >= 0",
		})
		rep.Summary = "Unverifiable lifecycle input: negative max_age_seconds."
		return rep
	}

	// Verify all supplied revocations fail-closed.
	var activeRevocations []RevocationPayload
	for i, rec := range opts.Revocations {
		verified, err := VerifyRevocation(rec, opts.RevocationKeys)
		if err != nil {
			rep.Verdict = VerdictUnverifiable
			rep.Status = LifecycleStatusForVerdict(rep.Verdict)
			rep.Issues = append(rep.Issues, Issue{
				Code:   ReasonInvalidInput,
				Detail: fmt.Sprintf("revocation[%d] verification failed: %v", i, err),
			})
			rep.Summary = fmt.Sprintf("Unverifiable lifecycle state: revocation[%d] failed verification.", i)
			return rep
		}
		eff, err := IsRevocationEffective(verified, evalNow)
		if err != nil {
			rep.Verdict = VerdictUnverifiable
			rep.Status = LifecycleStatusForVerdict(rep.Verdict)
			rep.Issues = append(rep.Issues, Issue{Code: ReasonInvalidInput, Detail: err.Error()})
			rep.Summary = "Unverifiable lifecycle state: invalid revocation effective_at_utc."
			return rep
		}
		if eff {
			activeRevocations = append(activeRevocations, verified)
		}
	}

	// Validate timestamps upfront so malformed timestamps always fail closed as unverifiable.
	var createdAt *time.Time
	if opts.CreatedAtUTC != "" {
		t, err := ParseTimestampUTC(opts.CreatedAtUTC)
		if err != nil {
			rep.Verdict = VerdictUnverifiable
			rep.Status = LifecycleStatusForVerdict(rep.Verdict)
			rep.Issues = append(rep.Issues, Issue{Code: ReasonInvalidInput, Detail: err.Error()})
			rep.Summary = "Unverifiable lifecycle state: malformed created_at_utc."
			return rep
		}
		createdAt = &t
	}
	var expiresAt *time.Time
	if opts.ExpiresAtUTC != "" {
		t, err := ParseTimestampUTC(opts.ExpiresAtUTC)
		if err != nil {
			rep.Verdict = VerdictUnverifiable
			rep.Status = LifecycleStatusForVerdict(rep.Verdict)
			rep.Issues = append(rep.Issues, Issue{Code: ReasonInvalidInput, Detail: err.Error()})
			rep.Summary = "Unverifiable lifecycle state: malformed expires_at_utc."
			return rep
		}
		if createdAt != nil && !t.After(*createdAt) {
			rep.Verdict = VerdictUnverifiable
			rep.Status = LifecycleStatusForVerdict(rep.Verdict)
			rep.Issues = append(rep.Issues, Issue{Code: ReasonInvalidInput, Detail: "expires_at_utc must be after created_at_utc"})
			rep.Summary = "Unverifiable lifecycle state: expires_at_utc <= created_at_utc."
			return rep
		}
		expiresAt = &t
	}
	if opts.MaxAgeSeconds > 0 && createdAt == nil {
		rep.Verdict = VerdictUnverifiable
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Issues = append(rep.Issues, Issue{Code: ReasonMissingData, Detail: "created_at_utc is required when max_age_seconds > 0"})
		rep.Summary = "Unverifiable lifecycle state: missing created_at_utc for max_age_seconds check."
		return rep
	}

	// If base verdict is already unverifiable, preserve unverifiable.
	if opts.BaseVerdict == VerdictUnverifiable {
		rep.Verdict = VerdictUnverifiable
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Summary = "Base reproduction verdict is unverifiable."
		return rep
	}

	// Precedence 1: Active verified revocations.
	for _, rev := range activeRevocations {
		matched := false
		switch rev.TargetKind {
		case RevocationTargetArtifactSHA256:
			matched = opts.ArtifactSHA256 != "" && rev.TargetValue == opts.ArtifactSHA256
		case RevocationTargetRecipeDigest:
			matched = opts.RecipeDigest != "" && rev.TargetValue == opts.RecipeDigest
		case RevocationTargetCapsuleSHA256:
			matched = opts.CapsuleSHA256 != "" && rev.TargetValue == opts.CapsuleSHA256
		case RevocationTargetSignerID:
			matched = slices.Contains(opts.SignerIDs, rev.TargetValue)
		case RevocationTargetEd25519SHA256:
			matched = slices.Contains(opts.Ed25519SHA256s, rev.TargetValue)
		}
		if matched {
			rep.MatchedRevoked = append(rep.MatchedRevoked, fmt.Sprintf("%s:%s", rev.TargetKind, rev.TargetValue))
			rep.Issues = append(rep.Issues, Issue{
				Code:   ReasonRevoked,
				Detail: fmt.Sprintf("revoked %s %s effective %s: %s", rev.TargetKind, rev.TargetValue, rev.EffectiveAtUTC, rev.Reason),
			})
		}
	}
	if len(rep.MatchedRevoked) > 0 || opts.BaseVerdict == VerdictRevoked {
		rep.Verdict = VerdictRevoked
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Summary = fmt.Sprintf("Revoked: %d active revocation(s) invalidated this reproduction.", len(rep.MatchedRevoked))
		return rep
	}

	// Precedence 2: Expiry (explicit ExpiresAtUTC or MaxAgeSeconds).
	if expiresAt != nil && !evalNow.Before(*expiresAt) {
		rep.Verdict = VerdictExpired
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Issues = append(rep.Issues, Issue{
			Code:   ReasonExpired,
			Detail: fmt.Sprintf("expired at %s (evaluated at %s)", opts.ExpiresAtUTC, nowUTC),
		})
		rep.Summary = fmt.Sprintf("Expired: validity window ended at %s.", opts.ExpiresAtUTC)
		return rep
	}
	if opts.MaxAgeSeconds > 0 && createdAt != nil {
		deadline := createdAt.Add(time.Duration(opts.MaxAgeSeconds) * time.Second)
		if !evalNow.Before(deadline) {
			rep.Verdict = VerdictExpired
			rep.Status = LifecycleStatusForVerdict(rep.Verdict)
			rep.Issues = append(rep.Issues, Issue{
				Code:   ReasonExpired,
				Detail: fmt.Sprintf("exceeded max_age_seconds=%d (created %s, deadline %s, evaluated %s)", opts.MaxAgeSeconds, opts.CreatedAtUTC, deadline.Format(time.RFC3339Nano), nowUTC),
			})
			rep.Summary = fmt.Sprintf("Expired: age exceeded max_age_seconds=%d.", opts.MaxAgeSeconds)
			return rep
		}
	}
	if opts.BaseVerdict == VerdictExpired {
		rep.Verdict = VerdictExpired
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		rep.Summary = "Expired reproduction state."
		return rep
	}

	// Precedence 3: Explicit upstream staleness.
	if strings.TrimSpace(opts.StaleReason) != "" || opts.BaseVerdict == VerdictStale {
		rep.Verdict = VerdictStale
		rep.Status = LifecycleStatusForVerdict(rep.Verdict)
		if strings.TrimSpace(opts.StaleReason) != "" {
			rep.Issues = append(rep.Issues, Issue{
				Code:   ReasonStale,
				Detail: strings.TrimSpace(opts.StaleReason),
			})
			rep.Summary = fmt.Sprintf("Stale: %s", strings.TrimSpace(opts.StaleReason))
		} else {
			rep.Summary = "Stale reproduction state."
		}
		return rep
	}

	// Precedence 4: Preserve base verdict.
	rep.Verdict = opts.BaseVerdict
	rep.Status = LifecycleStatusForVerdict(rep.Verdict)
	rep.Summary = fmt.Sprintf("Lifecycle state active (%s).", rep.Verdict)
	return rep
}

func validateRevocationPayloadFields(p RevocationPayload) error {
	if p.Schema != RevocationPayloadSchema {
		return fmt.Errorf("%w: unexpected revocation payload schema %q", ErrInvalidRevocation, p.Schema)
	}
	switch p.TargetKind {
	case RevocationTargetSignerID,
		RevocationTargetEd25519SHA256,
		RevocationTargetArtifactSHA256,
		RevocationTargetRecipeDigest,
		RevocationTargetCapsuleSHA256:
	default:
		return fmt.Errorf("%w: unsupported revocation target_kind %q", ErrInvalidRevocation, p.TargetKind)
	}
	if err := ValidateSHA256(p.TargetValue); err != nil {
		return fmt.Errorf("%w: target_value: %v", ErrInvalidRevocation, err)
	}
	if err := validateTextField("reason", p.Reason, MaxRecipeNoteBytes); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRevocation, err)
	}
	if _, err := ParseTimestampUTC(p.EffectiveAtUTC); err != nil {
		return fmt.Errorf("%w: effective_at_utc: %v", ErrInvalidRevocation, err)
	}
	if err := ValidateSHA256(p.IssuerID); err != nil {
		return fmt.Errorf("%w: issuer_id: %v", ErrInvalidRevocation, err)
	}
	return nil
}

func normalizeUTC(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
