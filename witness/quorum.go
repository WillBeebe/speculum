package witness

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/tessera"
)

const (
	QuorumStreamPrefix       = "testis/quorum-request/v1/"
	WitnessReplyStreamPrefix = "testis/witness-reply/v1/"
	QuorumRequestSchema      = "testis/quorum-request/v1"
	WitnessPayloadSchema     = "testis/witness-payload/v1"
	WitnessEnvelopeSchema    = "testis/witness-reply/v1"
	RevocationPayloadSchema  = speculum.RevocationPayloadSchema
	RevocationRecordSchema   = speculum.RevocationSchema
	RevocationStreamPrefix   = speculum.RevocationStreamPrefix

	MethodByte        = string(speculum.MethodByte)
	MethodStructural  = string(speculum.MethodStructural)
	MethodBehavioral  = string(speculum.MethodBehavioral)
	MethodNumerical   = string(speculum.MethodNumerical)
	MethodStatistical = string(speculum.MethodStatistical)
	MethodEnvironment = string(speculum.MethodEnvironment)
	MethodProvenance  = string(speculum.MethodProvenance)

	VerdictReproduced     = string(speculum.VerdictReproduced)
	VerdictSignedMismatch = string(speculum.VerdictSignedMismatch)
	VerdictUnverifiable   = string(speculum.VerdictUnverifiable)
	VerdictUnavailable    = string(speculum.VerdictUnavailable)
	VerdictInconclusive   = string(speculum.VerdictInconclusive)
	VerdictStale          = string(speculum.VerdictStale)
	VerdictExpired        = string(speculum.VerdictExpired)
	VerdictRevoked        = string(speculum.VerdictRevoked)

	emptyFileSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

var (
	// ErrExpired indicates a quorum request, witness reply, or capsule passed its expiry timestamp.
	ErrExpired = errors.New("witness: request or reply expired")
	// ErrRevoked indicates a verified revocation invalidated the target or quorum.
	ErrRevoked = errors.New("witness: revoked")
	// ErrUnverifiable indicates malformed, tampered, untrusted, or insufficiently independent evidence.
	ErrUnverifiable = errors.New("witness: unverifiable")
)

// RevocationPayload aliases speculum.RevocationPayload.
type RevocationPayload = speculum.RevocationPayload

// RevocationRecord aliases speculum.RevocationRecord.
type RevocationRecord = speculum.RevocationRecord

// ValidateMethod verifies that method is one of the 7 pre-agreed Speculum verification modes.
func ValidateMethod(method string) error {
	switch method {
	case MethodByte,
		MethodStructural,
		MethodBehavioral,
		MethodNumerical,
		MethodStatistical,
		MethodEnvironment,
		MethodProvenance:
		return nil
	default:
		return fmt.Errorf("unsupported verification method %q", method)
	}
}

// QuorumInputs holds the locally pinned inputs, verification mode, and method policy digest.
type QuorumInputs struct {
	Source              string `json:"source_sha256"`
	Recipe              string `json:"recipe_sha256"`
	Method              string `json:"method"`
	MethodPolicySHA256  string `json:"method_policy_sha256"`
	CapsulePolicySHA256 string `json:"capsule_policy_sha256,omitempty"`
}

func (i QuorumInputs) validate() error {
	if speculum.ValidateSHA256(i.Source) != nil || speculum.ValidateSHA256(i.Recipe) != nil {
		return errors.New("source and recipe require lowercase SHA-256 digests")
	}
	if err := ValidateMethod(i.Method); err != nil {
		return err
	}
	if speculum.ValidateSHA256(i.MethodPolicySHA256) != nil {
		return errors.New("method_policy_sha256 requires a lowercase SHA-256 digest")
	}
	if i.CapsulePolicySHA256 != "" && speculum.ValidateSHA256(i.CapsulePolicySHA256) != nil {
		return errors.New("capsule_policy_sha256 requires a lowercase SHA-256 digest")
	}
	return nil
}

// QuorumRequest is the signed challenge payload carried inside a quorum request packet.
type QuorumRequest struct {
	Schema                string       `json:"schema"` // "testis/quorum-request/v1"
	QuorumSHA256          string       `json:"quorum_sha256"`
	WitnessIDs            []string     `json:"witness_ids"`
	Inputs                QuorumInputs `json:"inputs"`
	CapsuleManifestDigest string       `json:"capsule_manifest_digest,omitempty"`
	ExpiresAtUTC          string       `json:"expires_at_utc,omitempty"`
}

// QuorumIssueOptions configures creation of a signed multi-builder quorum request.
type QuorumIssueOptions struct {
	Config                tessera.QuorumConfig
	Inputs                QuorumInputs
	Key                   nex.Identity
	CapsuleManifestDigest string
	Lifetime              time.Duration
	Now                   time.Time
}

// QuorumOpenOptions configures verification and opening of a quorum request packet.
type QuorumOpenOptions struct {
	CapsuleManifestDigest string
	AllowExpired          bool
	Now                   time.Time
}

// IssueQuorum creates one signed k-of-n quorum reproduction challenge.
func IssueQuorum(cfg tessera.QuorumConfig, inputs QuorumInputs, key nex.Identity, now time.Time) (nex.SignedPacket, error) {
	return IssueQuorumRequest(QuorumIssueOptions{
		Config: cfg,
		Inputs: inputs,
		Key:    key,
		Now:    now,
	})
}

// IssueQuorumRequest creates one signed k-of-n quorum challenge binding method_digest
// and optional capsule_manifest_digest.
func IssueQuorumRequest(opts QuorumIssueOptions) (nex.SignedPacket, error) {
	var zero nex.SignedPacket
	_, cfgPin, err := opts.Config.Marshal()
	if err != nil {
		return zero, err
	}
	if err := opts.Inputs.validate(); err != nil {
		return zero, err
	}
	if opts.CapsuleManifestDigest != "" && speculum.ValidateSHA256(opts.CapsuleManifestDigest) != nil {
		return zero, errors.New("capsule_manifest_digest requires a lowercase SHA-256 digest")
	}
	pub, err := speculum.ValidatePrivateKey(opts.Key)
	if err != nil || pub.ID() != opts.Config.Owner.ID || !bytes.Equal(pub.Signing, opts.Config.Owner.Key.Signing) {
		return zero, errors.New("request must be signed by the pinned quorum owner")
	}
	if opts.Now.IsZero() {
		return zero, errors.New("missing clock")
	}
	lifetime := opts.Lifetime
	if lifetime == 0 {
		lifetime = Lifetime
	}
	if lifetime < 0 {
		return zero, errors.New("negative request lifetime")
	}
	nowUTC := opts.Now.UTC()
	expUTC := nowUTC.Add(lifetime)

	witnessIDs := make([]string, len(opts.Config.Witnesses))
	for i, w := range opts.Config.Witnesses {
		witnessIDs[i] = w.ID
	}
	req := QuorumRequest{
		Schema:                QuorumRequestSchema,
		QuorumSHA256:          cfgPin,
		WitnessIDs:            witnessIDs,
		Inputs:                opts.Inputs,
		CapsuleManifestDigest: opts.CapsuleManifestDigest,
		ExpiresAtUTC:          expUTC.Format(time.RFC3339Nano),
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return zero, err
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return zero, err
	}
	stream := QuorumStreamPrefix + hex.EncodeToString(nonce)
	genesis, err := nex.PacketGenesisHash(stream, nex.PacketKindWork, opts.Config.Owner.ID)
	if err != nil {
		return zero, err
	}
	return nex.SignPacket(opts.Key, nex.SignedPacket{
		Version:        nex.PacketVersionV1,
		StreamID:       stream,
		Kind:           nex.PacketKindWork,
		Seq:            0,
		TotalPackets:   1,
		PrevPacketHash: genesis,
		PayloadBytes:   payload,
		AuthorID:       opts.Config.Owner.ID,
		CreatedAtUTC:   nowUTC.Format(time.RFC3339Nano),
	})
}

// QuorumJob represents a verified local view of a multi-builder reproduction challenge.
type QuorumJob struct {
	cfg     tessera.QuorumConfig
	cfgPin  string
	inputs  QuorumInputs
	req     QuorumRequest
	id      string
	issued  time.Time
	expires time.Time
}

// OpenQuorum opens packet only after confirming it matches the locally pinned
// QuorumConfig and QuorumInputs and is within its validity window.
func OpenQuorum(cfg tessera.QuorumConfig, inputs QuorumInputs, packet nex.SignedPacket, now time.Time) (*QuorumJob, error) {
	return OpenQuorumWithOptions(cfg, inputs, packet, QuorumOpenOptions{Now: now})
}

// OpenQuorumWithOptions opens a quorum challenge with optional capsule manifest
// digest pinning and audit-time expiry handling.
func OpenQuorumWithOptions(cfg tessera.QuorumConfig, inputs QuorumInputs, packet nex.SignedPacket, opts QuorumOpenOptions) (*QuorumJob, error) {
	cfgWire, cfgPin, err := cfg.Marshal()
	if err != nil {
		return nil, err
	}
	clonedCfg, err := tessera.VerifyQuorumConfig(cfgWire, cfgPin)
	if err != nil {
		return nil, err
	}
	if err := inputs.validate(); err != nil {
		return nil, err
	}
	if opts.CapsuleManifestDigest != "" && speculum.ValidateSHA256(opts.CapsuleManifestDigest) != nil {
		return nil, errors.New("capsule_manifest_digest requires a lowercase SHA-256 digest")
	}
	if opts.Now.IsZero() {
		return nil, errors.New("missing clock")
	}
	if err := nex.VerifyPacket(clonedCfg.Owner.Key, packet); err != nil {
		return nil, err
	}
	if packet.Kind != nex.PacketKindWork || packet.Seq != 0 || packet.TotalPackets != 1 ||
		len(packet.StreamID) != len(QuorumStreamPrefix)+32 || !strings.HasPrefix(packet.StreamID, QuorumStreamPrefix) {
		return nil, errors.New("wrong quorum request stream")
	}
	suffix := packet.StreamID[len(QuorumStreamPrefix):]
	if !isLowerHex(suffix) {
		return nil, errors.New("wrong quorum request stream nonce")
	}
	genesis, err := nex.PacketGenesisHash(packet.StreamID, nex.PacketKindWork, clonedCfg.Owner.ID)
	if err != nil || packet.PrevPacketHash != genesis {
		return nil, errors.New("wrong quorum request genesis")
	}
	var decoded QuorumRequest
	if err := decodeStrictJSON(packet.PayloadBytes, &decoded); err != nil {
		return nil, fmt.Errorf("malformed quorum request payload: %w", err)
	}
	canonicalPayload, err := json.Marshal(decoded)
	if err != nil || !bytes.Equal(packet.PayloadBytes, canonicalPayload) {
		return nil, errors.New("noncanonical quorum request payload")
	}
	wantWitnessIDs := make([]string, len(clonedCfg.Witnesses))
	for i, w := range clonedCfg.Witnesses {
		wantWitnessIDs[i] = w.ID
	}
	if decoded.Schema != QuorumRequestSchema ||
		decoded.QuorumSHA256 != cfgPin ||
		!slices.Equal(decoded.WitnessIDs, wantWitnessIDs) ||
		decoded.Inputs != inputs ||
		decoded.CapsuleManifestDigest != opts.CapsuleManifestDigest {
		return nil, errors.New("signed quorum members, inputs, or capsule manifest digest do not match local selection")
	}
	issued, err := parseUTC(packet.CreatedAtUTC)
	if err != nil {
		return nil, fmt.Errorf("request created_at_utc: %w", err)
	}
	expires := issued.Add(Lifetime)
	if decoded.ExpiresAtUTC != "" {
		expires, err = parseUTC(decoded.ExpiresAtUTC)
		if err != nil {
			return nil, fmt.Errorf("request expires_at_utc: %w", err)
		}
		if !expires.After(issued) {
			return nil, errors.New("request expires_at_utc must be after created_at_utc")
		}
	}
	nowUTC := opts.Now.UTC()
	if nowUTC.Before(issued) {
		return nil, errors.New("request precedes current clock")
	}
	if !opts.AllowExpired && !nowUTC.Before(expires) {
		return nil, fmt.Errorf("%w: request window closed at %s", ErrExpired, expires.Format(time.RFC3339Nano))
	}
	id, err := packet.TryPacketHash()
	if err != nil {
		return nil, err
	}
	return &QuorumJob{
		cfg:     clonedCfg,
		cfgPin:  cfgPin,
		inputs:  inputs,
		req:     decoded,
		id:      id,
		issued:  issued,
		expires: expires,
	}, nil
}

func (j *QuorumJob) ID() string                   { return j.id }
func (j *QuorumJob) Config() tessera.QuorumConfig { return j.cfg }
func (j *QuorumJob) ConfigSHA256() string         { return j.cfgPin }
func (j *QuorumJob) Inputs() QuorumInputs         { return j.inputs }
func (j *QuorumJob) Request() QuorumRequest {
	out := j.req
	out.WitnessIDs = slices.Clone(j.req.WitnessIDs)
	return out
}
func (j *QuorumJob) IssuedAt() time.Time  { return j.issued }
func (j *QuorumJob) ExpiresAt() time.Time { return j.expires }

// WitnessPayload is the signed reply payload produced by an owner, witness, or reproducer.
type WitnessPayload struct {
	Schema             string `json:"schema"` // "testis/witness-payload/v1"
	RequestID          string `json:"request_id"`
	Role               string `json:"role"`
	BuilderID          string `json:"builder_id"`
	OperatorID         string `json:"operator_id"`
	HostID             string `json:"host_id"`
	IsolationDomain    string `json:"isolation_domain,omitempty"`
	SourceRevision     string `json:"source_revision"`
	RecipeDigest       string `json:"recipe_digest"`
	Method             string `json:"method"`
	MethodPolicySHA256 string `json:"method_policy_sha256"`
	ArtifactName       string `json:"artifact_name"`
	ArtifactSHA256     string `json:"artifact_sha256"`
	ArtifactSize       int64  `json:"artifact_size"`
	MethodDigest       string `json:"method_digest,omitempty"`
	CapsuleSHA256      string `json:"capsule_sha256,omitempty"`
	SignerID           string `json:"signer_id"`
	CreatedAtUTC       string `json:"created_at_utc"`
	ExpiresAtUTC       string `json:"expires_at_utc"`
}

// WitnessEnvelope pairs a WitnessPayload with its Nexum SignedPacket proof.
type WitnessEnvelope struct {
	Schema  string           `json:"schema"` // "testis/witness-reply/v1"
	Payload WitnessPayload   `json:"payload"`
	Proof   nex.SignedPacket `json:"proof"`
}

// QuorumRespondOptions configures a builder's signed witness reply.
type QuorumRespondOptions struct {
	BuilderID     string
	Key           nex.Identity
	ArtifactPath  string
	ArtifactName  string
	MethodDigest  string
	CapsuleSHA256 string
	ExpiresAtUTC  time.Time
	Now           time.Time
}

// Respond attests a local artifact for this quorum challenge.
func (j *QuorumJob) Respond(opts QuorumRespondOptions) (WitnessEnvelope, error) {
	var zero WitnessEnvelope
	if j == nil {
		return zero, errors.New("missing quorum job")
	}
	pub, err := speculum.ValidatePrivateKey(opts.Key)
	if err != nil {
		return zero, err
	}
	builderID := opts.BuilderID
	if builderID == "" {
		builderID = pub.ID()
	}
	member, ok := j.cfg.MemberByID(builderID)
	if !ok {
		return zero, fmt.Errorf("unknown quorum builder %q", builderID)
	}
	if pub.ID() != member.Key.ID() || !bytes.Equal(pub.Signing, member.Key.Signing) {
		return zero, errors.New("key does not match pinned quorum member")
	}
	if opts.Now.IsZero() {
		return zero, errors.New("missing clock")
	}
	nowUTC := opts.Now.UTC()
	if nowUTC.Before(j.issued) || !nowUTC.Before(j.expires) {
		return zero, fmt.Errorf("%w: request outside its time window", ErrExpired)
	}
	expUTC := j.expires
	if !opts.ExpiresAtUTC.IsZero() {
		expUTC = opts.ExpiresAtUTC.UTC()
		if !expUTC.After(nowUTC) {
			return zero, errors.New("reply expires_at_utc must be after now")
		}
	}
	artifactName := opts.ArtifactName
	if artifactName == "" {
		artifactName = "output"
	}
	if err := validateArtifactName(artifactName); err != nil {
		return zero, err
	}
	digest, err := speculum.HashFile(opts.ArtifactPath)
	if err != nil {
		return zero, err
	}
	if j.inputs.Method == MethodByte {
		if opts.MethodDigest != "" && opts.MethodDigest != digest.SHA256 {
			return zero, errors.New("byte method_digest must match artifact_sha256 when specified")
		}
	} else {
		if speculum.ValidateSHA256(opts.MethodDigest) != nil {
			return zero, errors.New("non-byte verification requires lowercase SHA-256 method_digest")
		}
	}
	if j.req.CapsuleManifestDigest != "" {
		if opts.CapsuleSHA256 == "" {
			return zero, errors.New("capsule_sha256 is required for capsule-bound quorum request")
		}
	}
	if opts.CapsuleSHA256 != "" && speculum.ValidateSHA256(opts.CapsuleSHA256) != nil {
		return zero, errors.New("capsule_sha256 requires a lowercase SHA-256 digest")
	}

	nowStr := nowUTC.Format(time.RFC3339Nano)
	payload := WitnessPayload{
		Schema:             WitnessPayloadSchema,
		RequestID:          j.id,
		Role:               member.Role,
		BuilderID:          member.ID,
		OperatorID:         member.OperatorID,
		HostID:             member.HostID,
		IsolationDomain:    member.IsolationDomain,
		SourceRevision:     j.inputs.Source,
		RecipeDigest:       j.inputs.Recipe,
		Method:             j.inputs.Method,
		MethodPolicySHA256: j.inputs.MethodPolicySHA256,
		ArtifactName:       artifactName,
		ArtifactSHA256:     digest.SHA256,
		ArtifactSize:       digest.Size,
		MethodDigest:       opts.MethodDigest,
		CapsuleSHA256:      opts.CapsuleSHA256,
		SignerID:           member.Key.ID(),
		CreatedAtUTC:       nowStr,
		ExpiresAtUTC:       expUTC.Format(time.RFC3339Nano),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return zero, err
	}
	streamID := WitnessReplyStreamPrefix + j.id[:16]
	genesis, err := nex.PacketGenesisHash(streamID, nex.PacketKindReview, member.Key.ID())
	if err != nil {
		return zero, err
	}
	pkt, err := nex.SignPacket(opts.Key, nex.SignedPacket{
		Version:        nex.PacketVersionV1,
		StreamID:       streamID,
		Kind:           nex.PacketKindReview,
		Seq:            0,
		TotalPackets:   1,
		PrevPacketHash: genesis,
		PayloadBytes:   payloadBytes,
		AuthorID:       member.Key.ID(),
		CreatedAtUTC:   nowStr,
	})
	if err != nil {
		return zero, err
	}
	return WitnessEnvelope{
		Schema:  WitnessEnvelopeSchema,
		Payload: payload,
		Proof:   pkt,
	}, nil
}

// VerifyWitness verifies a signed WitnessEnvelope against the pinned QuorumMember
// and returns the verified WitnessPayload. Returns ErrExpired if the request or
// reply validity window elapsed after passing cryptographic and binding checks.
func (j *QuorumJob) VerifyWitness(builderID string, reply *WitnessEnvelope, now time.Time) (WitnessPayload, error) {
	return j.verifyWitness(builderID, reply, now, false)
}

func (j *QuorumJob) verifyWitness(builderID string, reply *WitnessEnvelope, now time.Time, allowCapsuleHashMismatch bool) (WitnessPayload, error) {
	var zero WitnessPayload
	if j == nil {
		return zero, errors.New("missing quorum job")
	}
	member, ok := j.cfg.MemberByID(builderID)
	if !ok {
		return zero, fmt.Errorf("unknown quorum builder %q", builderID)
	}
	if reply == nil {
		return zero, errors.New("missing witness reply")
	}
	if now.IsZero() {
		return zero, errors.New("missing clock")
	}
	if reply.Schema != WitnessEnvelopeSchema {
		return zero, fmt.Errorf("unexpected witness reply schema %q", reply.Schema)
	}
	if err := nex.VerifyPacket(member.Key, reply.Proof); err != nil {
		return zero, err
	}
	wantStream := WitnessReplyStreamPrefix + j.id[:16]
	if reply.Proof.Kind != nex.PacketKindReview || reply.Proof.Seq != 0 || reply.Proof.TotalPackets != 1 ||
		reply.Proof.StreamID != wantStream {
		return zero, errors.New("wrong witness reply packet stream")
	}
	genesis, err := nex.PacketGenesisHash(wantStream, nex.PacketKindReview, member.Key.ID())
	if err != nil || subtle.ConstantTimeCompare([]byte(reply.Proof.PrevPacketHash), []byte(genesis)) != 1 {
		return zero, errors.New("wrong witness reply genesis")
	}
	var verified WitnessPayload
	if err := decodeStrictJSON(reply.Proof.PayloadBytes, &verified); err != nil {
		return zero, fmt.Errorf("invalid signed witness payload: %w", err)
	}
	if verified != reply.Payload {
		return zero, errors.New("witness envelope payload does not match signed proof bytes")
	}
	canonical, err := json.Marshal(verified)
	if err != nil || !bytes.Equal(reply.Proof.PayloadBytes, canonical) {
		return zero, errors.New("noncanonical witness payload bytes")
	}
	if verified.Schema != WitnessPayloadSchema ||
		verified.RequestID != j.id ||
		verified.Role != member.Role ||
		verified.BuilderID != member.ID ||
		verified.OperatorID != member.OperatorID ||
		verified.HostID != member.HostID ||
		verified.IsolationDomain != member.IsolationDomain ||
		verified.SignerID != member.Key.ID() ||
		verified.SourceRevision != j.inputs.Source ||
		verified.RecipeDigest != j.inputs.Recipe ||
		verified.Method != j.inputs.Method ||
		verified.MethodPolicySHA256 != j.inputs.MethodPolicySHA256 ||
		verified.CreatedAtUTC != reply.Proof.CreatedAtUTC {
		return zero, errors.New("witness reply does not match pinned quorum member, request, or method")
	}
	if err := validateArtifactName(verified.ArtifactName); err != nil {
		return zero, err
	}
	if speculum.ValidateSHA256(verified.ArtifactSHA256) != nil || verified.ArtifactSize < 0 {
		return zero, errors.New("invalid witness artifact digest or size")
	}
	if (verified.ArtifactSize == 0) != (verified.ArtifactSHA256 == emptyFileSHA256) {
		return zero, errors.New("artifact_size is inconsistent with artifact_sha256")
	}
	if j.inputs.Method == MethodByte {
		if verified.MethodDigest != "" && verified.MethodDigest != verified.ArtifactSHA256 {
			return zero, errors.New("byte method_digest disagrees with artifact_sha256")
		}
	} else if speculum.ValidateSHA256(verified.MethodDigest) != nil {
		return zero, errors.New("non-byte witness reply missing valid method_digest")
	}
	if verified.CapsuleSHA256 != "" && speculum.ValidateSHA256(verified.CapsuleSHA256) != nil {
		return zero, errors.New("invalid witness capsule_sha256")
	}
	if j.req.CapsuleManifestDigest != "" && !allowCapsuleHashMismatch {
		if verified.CapsuleSHA256 != j.req.CapsuleManifestDigest {
			return zero, errors.New("witness reply capsule_sha256 does not match bound capsule_manifest_digest")
		}
	}

	when, err := parseUTC(verified.CreatedAtUTC)
	if err != nil {
		return zero, fmt.Errorf("witness created_at_utc: %w", err)
	}
	exp, err := parseUTC(verified.ExpiresAtUTC)
	if err != nil {
		return zero, fmt.Errorf("witness expires_at_utc: %w", err)
	}
	if !exp.After(when) {
		return zero, errors.New("witness expires_at_utc must be after created_at_utc")
	}
	nowUTC := now.UTC()
	if when.Before(j.issued) || when.After(nowUTC) {
		return zero, errors.New("witness reply timestamp outside active request window")
	}
	if !nowUTC.Before(j.expires) || !nowUTC.Before(exp) {
		return verified, fmt.Errorf("%w: reply or request expired", ErrExpired)
	}
	return verified, nil
}

// SignRevocation creates and signs a speculum/revocation/v1 record via speculum.SignRevocation.
func SignRevocation(issuer nex.Identity, targetKind, targetValue, reason string, now, effectiveAt time.Time) (RevocationRecord, error) {
	if now.IsZero() {
		return RevocationRecord{}, errors.New("missing clock")
	}
	if effectiveAt.IsZero() {
		effectiveAt = now
	}
	return speculum.SignRevocation(issuer, speculum.RevocationPayload{
		Schema:         speculum.RevocationPayloadSchema,
		TargetKind:     targetKind,
		TargetValue:    targetValue,
		Reason:         reason,
		EffectiveAtUTC: effectiveAt.UTC().Format(time.RFC3339Nano),
	}, now)
}

// VerifyRevocation verifies rec against caller-pinned revocation keys via
// speculum.VerifyRevocation and returns its effective UTC timestamp.
func VerifyRevocation(rec RevocationRecord, pinnedKeys []nex.Public) (time.Time, error) {
	verified, err := speculum.VerifyRevocation(rec, pinnedKeys)
	if err != nil {
		return time.Time{}, err
	}
	return speculum.ParseTimestampUTC(verified.EffectiveAtUTC)
}

// QuorumSubmission holds one builder's signed reply and optional local artifact or capsule.
type QuorumSubmission struct {
	BuilderID    string           `json:"builder_id"`
	Reply        *WitnessEnvelope `json:"reply,omitempty"`
	ArtifactPath string           `json:"artifact_path,omitempty"`
	CapsulePath  string           `json:"capsule_path,omitempty"`
	CapsuleBytes []byte           `json:"capsule_bytes,omitempty"`
}

// QuorumEvalOptions configures multi-builder quorum evaluation.
type QuorumEvalOptions struct {
	Submissions         []QuorumSubmission `json:"submissions"`
	Revocations         []RevocationRecord `json:"revocations,omitempty"`
	RevocationKeys      []nex.Public       `json:"revocation_keys,omitempty"`
	MethodPolicyBytes   []byte             `json:"method_policy_bytes,omitempty"`
	StaleReason         string             `json:"stale_reason,omitempty"`
	RequireFiles        bool               `json:"require_files,omitempty"`
	IndeterminateMargin bool               `json:"indeterminate_margin,omitempty"`
	Now                 time.Time          `json:"now,omitempty"`
}

// QuorumResult captures the full 8-state verdict and quorum diagnostics.
type QuorumResult struct {
	RequestID            string   `json:"request_id"`
	Verdict              string   `json:"verdict"` // 8 verdicts
	Method               string   `json:"method"`
	MethodPolicySHA256   string   `json:"method_policy_sha256"`
	K                    int      `json:"k"`
	N                    int      `json:"n"`
	ValidCount           int      `json:"valid_count"`
	AgreeingCount        int      `json:"agreeing_count"`
	DistinctOperators    int      `json:"distinct_operators"`
	DistinctHosts        int      `json:"distinct_hosts"`
	OwnerSHA256          string   `json:"owner_sha256,omitempty"`
	AgreedArtifactSHA256 string   `json:"agreed_artifact_sha256,omitempty"`
	CapsuleSHA256        string   `json:"capsule_sha256,omitempty"`
	OwnerSize            int64    `json:"owner_size"`
	FirstDifference      *int64   `json:"first_difference,omitempty"`
	AgreeingBuilders     []string `json:"agreeing_builders,omitempty"`
	DisagreeingBuilders  []string `json:"disagreeing_builders,omitempty"`
	UnavailableBuilders  []string `json:"unavailable_builders,omitempty"`
	Issues               []string `json:"issues,omitempty"`
}

type evaluatedBuilder struct {
	member        tessera.QuorumMember
	payload       WitnessPayload
	equivKey      string
	artifactPath  string
	capsuleSHA256 string
	expired       bool
	revoked       bool
}

type activeRevocation struct {
	rec       RevocationRecord
	effective time.Time
}

func (r activeRevocation) matchesMember(m tessera.QuorumMember) bool {
	switch r.rec.Payload.TargetKind {
	case "signer_id":
		return r.rec.Payload.TargetValue == m.Key.ID()
	case "ed25519_sha256":
		return r.rec.Payload.TargetValue == speculum.Ed25519Fingerprint(m.Key.Signing)
	default:
		return false
	}
}

// EvaluateQuorum verifies all submissions, optional files/capsules, revocations,
// expiry, staleness, method equivalence, and operator/host independence, emitting
// one of the 8 lifecycle verdicts.
func (j *QuorumJob) EvaluateQuorum(opts QuorumEvalOptions) QuorumResult {
	if j == nil {
		return QuorumResult{Verdict: VerdictUnverifiable, Issues: []string{"missing quorum job"}}
	}
	res := QuorumResult{
		RequestID:          j.id,
		Verdict:            VerdictUnverifiable,
		Method:             j.inputs.Method,
		MethodPolicySHA256: j.inputs.MethodPolicySHA256,
		K:                  j.cfg.K,
		N:                  j.cfg.N,
		CapsuleSHA256:      j.req.CapsuleManifestDigest,
	}
	if err := j.cfg.Validate(); err != nil {
		res.Issues = append(res.Issues, err.Error())
		return res
	}
	if err := j.inputs.validate(); err != nil {
		res.Issues = append(res.Issues, err.Error())
		return res
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if now.Before(j.issued) {
		res.Issues = append(res.Issues, "evaluation clock precedes request issued timestamp")
		return res
	}

	if len(opts.MethodPolicyBytes) > 0 {
		sum := sha256.Sum256(opts.MethodPolicyBytes)
		if hex.EncodeToString(sum[:]) != j.inputs.MethodPolicySHA256 {
			res.Issues = append(res.Issues, "method_policy_bytes SHA-256 does not match bound method_policy_sha256")
			return res
		}
		var mp struct {
			Method string `json:"method"`
		}
		if err := json.Unmarshal(opts.MethodPolicyBytes, &mp); err != nil || mp.Method != j.inputs.Method {
			res.Issues = append(res.Issues, "method_policy_bytes method does not match bound method")
			return res
		}
	}

	var activeRevs []activeRevocation
	for idx, rec := range opts.Revocations {
		eff, err := VerifyRevocation(rec, opts.RevocationKeys)
		if err != nil {
			res.Issues = append(res.Issues, fmt.Sprintf("revocation[%d]: %v", idx, err))
			return res
		}
		if !now.Before(eff) {
			activeRevs = append(activeRevs, activeRevocation{rec: rec, effective: eff})
		}
	}

	subByID := make(map[string]QuorumSubmission, len(opts.Submissions))
	for _, sub := range opts.Submissions {
		if sub.BuilderID == "" {
			res.Issues = append(res.Issues, "submission missing builder_id")
			return res
		}
		if _, exists := subByID[sub.BuilderID]; exists {
			res.Issues = append(res.Issues, fmt.Sprintf("duplicate submission for builder %q", sub.BuilderID))
			return res
		}
		if _, ok := j.cfg.MemberByID(sub.BuilderID); !ok {
			res.Issues = append(res.Issues, fmt.Sprintf("unknown submission builder %q", sub.BuilderID))
			return res
		}
		subByID[sub.BuilderID] = sub
	}

	ownerSub, hasOwner := subByID[j.cfg.Owner.ID]
	if !hasOwner || ownerSub.Reply == nil {
		res.Issues = append(res.Issues, "missing owner submission reply")
		return res
	}

	// Verify all provided replies, files, and capsules fail-closed for invalid evidence first.
	var evals []evaluatedBuilder
	var unavailable []string
	var openFiles []*os.File
	var openInfos []os.FileInfo
	defer func() {
		for _, f := range openFiles {
			_ = f.Close()
		}
	}()

	for _, member := range j.cfg.Members() {
		sub, submitted := subByID[member.ID]
		if !submitted || (sub.Reply == nil && sub.ArtifactPath == "" && sub.CapsulePath == "" && len(sub.CapsuleBytes) == 0) {
			unavailable = append(unavailable, member.ID)
			continue
		}
		if sub.Reply == nil {
			res.Issues = append(res.Issues, fmt.Sprintf("builder %s supplied artifact or capsule without signed reply", member.ID))
			return res
		}

		hasCapsule := sub.CapsulePath != "" || len(sub.CapsuleBytes) > 0
		payload, err := j.verifyWitness(member.ID, sub.Reply, now, hasCapsule)
		isExpired := false
		if err != nil {
			if errors.Is(err, ErrExpired) {
				isExpired = true
			} else {
				res.Issues = append(res.Issues, fmt.Sprintf("builder %s: %v", member.ID, err))
				return res
			}
		}

		if opts.RequireFiles && sub.ArtifactPath == "" {
			res.Issues = append(res.Issues, fmt.Sprintf("builder %s missing required artifact_path", member.ID))
			return res
		}
		if sub.ArtifactPath != "" {
			f, info, err := openRegularFileVerified(sub.ArtifactPath)
			if err != nil {
				res.Issues = append(res.Issues, fmt.Sprintf("builder %s artifact: %v", member.ID, err))
				return res
			}
			openFiles = append(openFiles, f)
			openInfos = append(openInfos, info)
			for i := 0; i < len(openInfos)-1; i++ {
				if os.SameFile(openInfos[i], info) {
					res.Issues = append(res.Issues, "builders cannot share the same local artifact file")
					return res
				}
			}
			fd, err := speculum.HashReader(f)
			if err != nil {
				res.Issues = append(res.Issues, fmt.Sprintf("builder %s hash artifact: %v", member.ID, err))
				return res
			}
			if fd.SHA256 != payload.ArtifactSHA256 || fd.Size != payload.ArtifactSize {
				res.Issues = append(res.Issues, fmt.Sprintf("builder %s local artifact does not match signed attestation", member.ID))
				return res
			}
		}

		capSHA := ""
		if hasCapsule {
			capRes := j.VerifyCapsuleWitness(CapsuleWitnessOptions{
				CapsulePath:    sub.CapsulePath,
				CapsuleBytes:   sub.CapsuleBytes,
				SealerKey:      member.Key,
				Revocations:    opts.Revocations,
				RevocationKeys: opts.RevocationKeys,
				Now:            now,
			})
			switch capRes.Verdict {
			case VerdictUnverifiable:
				res.Issues = append(res.Issues, capRes.Issues...)
				return res
			case VerdictRevoked:
				res.Verdict = VerdictRevoked
				res.CapsuleSHA256 = capRes.CapsuleSHA256
				res.Issues = append(res.Issues, capRes.Issues...)
				return res
			case VerdictExpired:
				isExpired = true
			}
			if payload.CapsuleSHA256 != "" && payload.CapsuleSHA256 != capRes.CapsuleSHA256 && payload.CapsuleSHA256 != capRes.ManifestSHA256 {
				res.Issues = append(res.Issues, fmt.Sprintf("builder %s capsule_sha256 disagrees with submitted capsule", member.ID))
				return res
			}
			capSHA = capRes.CapsuleSHA256
			if member.ID == j.cfg.Owner.ID && capSHA != "" {
				res.CapsuleSHA256 = capSHA
			}
		}

		if member.ID == j.cfg.Owner.ID {
			res.OwnerSHA256 = payload.ArtifactSHA256
			res.OwnerSize = payload.ArtifactSize
		}
		equivKey := payload.ArtifactSHA256
		if j.inputs.Method != MethodByte {
			equivKey = payload.MethodDigest
		}
		evals = append(evals, evaluatedBuilder{
			member:        member,
			payload:       payload,
			equivKey:      equivKey,
			artifactPath:  sub.ArtifactPath,
			capsuleSHA256: capSHA,
			expired:       isExpired,
		})
	}
	res.UnavailableBuilders = unavailable

	// Precedence 2: Verified revocations effective at now.
	for _, rev := range activeRevs {
		switch rev.rec.Payload.TargetKind {
		case "recipe_digest":
			if rev.rec.Payload.TargetValue == j.inputs.Recipe {
				res.Verdict = VerdictRevoked
				res.Issues = append(res.Issues, fmt.Sprintf("recipe revoked: %s", rev.rec.Payload.Reason))
				return res
			}
		case "capsule_sha256":
			if (j.req.CapsuleManifestDigest != "" && rev.rec.Payload.TargetValue == j.req.CapsuleManifestDigest) ||
				(res.CapsuleSHA256 != "" && rev.rec.Payload.TargetValue == res.CapsuleSHA256) {
				res.Verdict = VerdictRevoked
				res.Issues = append(res.Issues, fmt.Sprintf("capsule revoked: %s", rev.rec.Payload.Reason))
				return res
			}
		}
		if rev.matchesMember(j.cfg.Owner) {
			res.Verdict = VerdictRevoked
			res.Issues = append(res.Issues, fmt.Sprintf("owner revoked: %s", rev.rec.Payload.Reason))
			return res
		}
		if rev.rec.Payload.TargetKind == "artifact_sha256" && rev.rec.Payload.TargetValue == res.OwnerSHA256 {
			res.Verdict = VerdictRevoked
			res.Issues = append(res.Issues, fmt.Sprintf("owner artifact revoked: %s", rev.rec.Payload.Reason))
			return res
		}
	}

	revokedSet := make(map[string]bool)
	for i := range evals {
		for _, rev := range activeRevs {
			hit := rev.matchesMember(evals[i].member) ||
				(rev.rec.Payload.TargetKind == "artifact_sha256" && rev.rec.Payload.TargetValue == evals[i].payload.ArtifactSHA256) ||
				(rev.rec.Payload.TargetKind == "capsule_sha256" &&
					((evals[i].capsuleSHA256 != "" && rev.rec.Payload.TargetValue == evals[i].capsuleSHA256) ||
						(evals[i].payload.CapsuleSHA256 != "" && rev.rec.Payload.TargetValue == evals[i].payload.CapsuleSHA256)))
			if hit {
				evals[i].revoked = true
				revokedSet[evals[i].member.ID] = true
				res.Issues = append(res.Issues, fmt.Sprintf("builder %s revoked: %s", evals[i].member.ID, rev.rec.Payload.Reason))
			}
		}
	}
	for _, w := range j.cfg.Witnesses {
		for _, rev := range activeRevs {
			if rev.matchesMember(w) {
				revokedSet[w.ID] = true
			}
		}
	}
	unrevokedConfiguredOps := make(map[string]struct{})
	unrevokedConfiguredHosts := make(map[string]struct{})
	unrevokedConfiguredCount := 0
	for _, m := range j.cfg.Members() {
		if !revokedSet[m.ID] {
			unrevokedConfiguredCount++
			unrevokedConfiguredOps[m.OperatorID] = struct{}{}
			unrevokedConfiguredHosts[m.HostID] = struct{}{}
		}
	}
	var unrevokedEvals []evaluatedBuilder
	for _, ev := range evals {
		if !ev.revoked {
			unrevokedEvals = append(unrevokedEvals, ev)
		}
	}
	if unrevokedConfiguredCount < j.cfg.K ||
		len(unrevokedConfiguredOps) < j.cfg.MinDistinctOperators ||
		len(unrevokedConfiguredHosts) < j.cfg.MinDistinctHosts ||
		(len(revokedSet) > 0 && len(unrevokedEvals) < j.cfg.K) {
		res.Verdict = VerdictRevoked
		if len(res.Issues) == 0 {
			res.Issues = append(res.Issues, "revocation reduced unrevoked builders below quorum")
		}
		return res
	}

	// Precedence 3: Expiry.
	if !now.Before(j.expires) {
		res.Verdict = VerdictExpired
		res.Issues = append(res.Issues, fmt.Sprintf("quorum request expired at %s", j.expires.Format(time.RFC3339Nano)))
		return res
	}
	var activeEvals []evaluatedBuilder
	expiredSubmitted := 0
	for _, ev := range unrevokedEvals {
		if ev.expired {
			expiredSubmitted++
			res.Issues = append(res.Issues, fmt.Sprintf("builder %s reply expired", ev.member.ID))
			if ev.member.ID == j.cfg.Owner.ID {
				res.Verdict = VerdictExpired
				return res
			}
			continue
		}
		activeEvals = append(activeEvals, ev)
	}
	if expiredSubmitted > 0 && len(activeEvals) < j.cfg.K {
		res.Verdict = VerdictExpired
		return res
	}

	// Precedence 4: Upstream staleness.
	if strings.TrimSpace(opts.StaleReason) != "" {
		res.Verdict = VerdictStale
		res.Issues = append(res.Issues, fmt.Sprintf("stale: %s", strings.TrimSpace(opts.StaleReason)))
		return res
	}

	// Precedence 5 & 6: Cluster valid independent builders by equivalence key.
	res.ValidCount = len(activeEvals)
	clusters := make(map[string][]evaluatedBuilder)
	for _, ev := range activeEvals {
		clusters[ev.equivKey] = append(clusters[ev.equivKey], ev)
	}

	bestKey, bestCluster := pickBestCluster(clusters, j.cfg.Owner.ID)
	ops, hosts := distinctOperatorsAndHosts(bestCluster)
	res.AgreeingCount = len(bestCluster)
	res.DistinctOperators = ops
	res.DistinctHosts = hosts
	for _, ev := range bestCluster {
		res.AgreeingBuilders = append(res.AgreeingBuilders, ev.member.ID)
	}
	for _, ev := range activeEvals {
		if ev.equivKey != bestKey {
			res.DisagreeingBuilders = append(res.DisagreeingBuilders, ev.member.ID)
		}
	}

	if len(bestCluster) >= j.cfg.K {
		if opts.IndeterminateMargin {
			res.Verdict = VerdictInconclusive
			res.Issues = append(res.Issues, "method tolerance within indeterminate margin")
			return res
		}
		if ops < j.cfg.MinDistinctOperators || hosts < j.cfg.MinDistinctHosts {
			res.Verdict = VerdictUnverifiable
			res.Issues = append(res.Issues, fmt.Sprintf("insufficient independence: distinct_operators=%d (min %d), distinct_hosts=%d (min %d)",
				ops, j.cfg.MinDistinctOperators, hosts, j.cfg.MinDistinctHosts))
			return res
		}
		res.Verdict = VerdictReproduced
		res.AgreedArtifactSHA256 = bestCluster[0].payload.ArtifactSHA256
		return res
	}

	// Precedence 7: Below-K outcomes (signed_mismatch vs inconclusive vs unavailable).
	absentCount := len(unavailable)
	if len(clusters) <= 1 {
		res.Verdict = VerdictUnavailable
		return res
	}

	if j.inputs.Method == MethodByte {
		res.FirstDifference = findFirstDifference(bestCluster, activeEvals, bestKey)
	}

	if opts.IndeterminateMargin {
		res.Verdict = VerdictInconclusive
		res.Issues = append(res.Issues, "conflicting outputs inside indeterminate tolerance zone")
		return res
	}

	if len(clusters) >= 3 && countClustersWithSize(clusters, len(bestCluster)) >= 2 {
		res.Verdict = VerdictInconclusive
		res.Issues = append(res.Issues, "multi-way conflict with undecided cluster ties")
		return res
	}

	if len(bestCluster)+absentCount < j.cfg.K {
		res.Verdict = VerdictSignedMismatch
		return res
	}
	if len(activeEvals) >= j.cfg.K {
		res.Verdict = VerdictInconclusive
		res.Issues = append(res.Issues, "quorum replies received without reaching k-consensus")
		return res
	}
	res.Verdict = VerdictUnavailable
	return res
}

func pickBestCluster(clusters map[string][]evaluatedBuilder, ownerID string) (string, []evaluatedBuilder) {
	var bestKey string
	var best []evaluatedBuilder
	bestHasOwner := false
	bestOps := -1
	bestHosts := -1

	keys := make([]string, 0, len(clusters))
	for k := range clusters {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	for _, k := range keys {
		c := clusters[k]
		hasOwner := false
		for _, ev := range c {
			if ev.member.ID == ownerID {
				hasOwner = true
				break
			}
		}
		ops, hosts := distinctOperatorsAndHosts(c)
		better := len(c) > len(best) ||
			(len(c) == len(best) && hasOwner && !bestHasOwner) ||
			(len(c) == len(best) && hasOwner == bestHasOwner && ops+hosts > bestOps+bestHosts)
		if better {
			bestKey = k
			best = c
			bestHasOwner = hasOwner
			bestOps = ops
			bestHosts = hosts
		}
	}
	return bestKey, best
}

func distinctOperatorsAndHosts(list []evaluatedBuilder) (int, int) {
	ops := make(map[string]struct{}, len(list))
	hosts := make(map[string]struct{}, len(list))
	for _, ev := range list {
		ops[ev.member.OperatorID] = struct{}{}
		hosts[ev.member.HostID] = struct{}{}
	}
	return len(ops), len(hosts)
}

func countClustersWithSize(clusters map[string][]evaluatedBuilder, size int) int {
	n := 0
	for _, c := range clusters {
		if len(c) == size {
			n++
		}
	}
	return n
}

func findFirstDifference(best []evaluatedBuilder, all []evaluatedBuilder, bestKey string) *int64 {
	var leftPath string
	for _, ev := range best {
		if ev.artifactPath != "" {
			leftPath = ev.artifactPath
			break
		}
	}
	if leftPath == "" {
		return nil
	}
	for _, ev := range all {
		if ev.equivKey != bestKey && ev.artifactPath != "" {
			comp, err := speculum.CompareFilesStreaming(leftPath, ev.artifactPath)
			if err == nil && comp.FirstDiffOffset != nil {
				v := *comp.FirstDiffOffset
				return &v
			}
		}
	}
	return nil
}

func parseUTC(s string) (time.Time, error) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, errors.New("timestamp must be UTC ending in 'Z'")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func isLowerHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validateArtifactName(name string) error {
	if err := validateTextField("artifact_name", name, speculum.MaxLabelBytes); err != nil {
		return err
	}
	if name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return errors.New("artifact_name must be a clean filename without path separators")
	}
	return nil
}

func validateTextField(name, val string, maxLen int) error {
	if len(val) == 0 {
		return fmt.Errorf("%s must not be empty", name)
	}
	if len(val) > maxLen {
		return fmt.Errorf("%s exceeds %d bytes", name, maxLen)
	}
	if strings.TrimSpace(val) != val {
		return fmt.Errorf("%s must not have leading or trailing whitespace", name)
	}
	for _, r := range val {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%s contains disallowed control characters", name)
		}
	}
	return nil
}

func openRegularFileVerified(path string) (*os.File, os.FileInfo, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil, errors.New("file path is required")
	}
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%s is a symlink (refusing to follow symlinks)", path)
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s changed or is not regular", path)
	}
	return f, finfo, nil
}

func decodeStrictJSON(data []byte, dst any) error {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func walkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]string)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("non-string JSON key")
			}
			lower := strings.ToLower(key)
			if prev, exists := seen[lower]; exists {
				return fmt.Errorf("duplicate or case-variant JSON key %q (conflicts with %q)", key, prev)
			}
			seen[lower] = key
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}
