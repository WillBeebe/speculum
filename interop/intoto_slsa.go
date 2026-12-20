package interop

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
)

const (
	// InTotoStatementType is the canonical in-toto Statement v1 _type URI.
	InTotoStatementType = "https://in-toto.io/Statement/v1"

	// InTotoPayloadType is the canonical DSSE payloadType for in-toto statements.
	InTotoPayloadType = "application/vnd.in-toto+json"

	// SLSAProvenancePredicateType is the SLSA Provenance v1.0 predicateType URI.
	SLSAProvenancePredicateType = "https://slsa.dev/provenance/v1"

	// SpeculumBuildType identifies Speculum-generated SLSA v1.0 build definitions.
	SpeculumBuildType = "https://catena.dev/speculum/build/v1"

	// SpeculumReproductionPredicateType identifies native Speculum reproduction
	// predicates wrapped inside in-toto Statement v1 envelopes.
	SpeculumReproductionPredicateType = "https://catena.dev/speculum/reproduction/v1"

	// SpeculumReproductionPredicateSchema is the schema tag inside
	// SpeculumReproductionPredicate payloads.
	SpeculumReproductionPredicateSchema = "speculum/reproduction-predicate/v1"

	// SpeculumBuilderPrefix prefixes canonical Speculum builder URIs in SLSA
	// runDetails.builder.id.
	SpeculumBuilderPrefix = "https://catena.dev/speculum/builder/"

	emptyFileSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// ResourceDescriptor models an in-toto / SLSA v1.0 ResourceDescriptor.
type ResourceDescriptor struct {
	Name             string            `json:"name,omitempty"`
	URI              string            `json:"uri,omitempty"`
	Digest           map[string]string `json:"digest,omitempty"`
	Content          []byte            `json:"content,omitempty"`
	DownloadLocation string            `json:"downloadLocation,omitempty"`
	MediaType        string            `json:"mediaType,omitempty"`
	Annotations      map[string]any    `json:"annotations,omitempty"`
}

// InTotoStatement models an in-toto Statement v1.
type InTotoStatement struct {
	Type          string               `json:"_type"`
	Subject       []ResourceDescriptor `json:"subject"`
	PredicateType string               `json:"predicateType"`
	Predicate     json.RawMessage      `json:"predicate"`
}

// SLSAProvenance models a SLSA Provenance v1.0 predicate body.
type SLSAProvenance struct {
	BuildDefinition SLSABuildDefinition `json:"buildDefinition"`
	RunDetails      SLSARunDetails      `json:"runDetails"`
}

// SLSABuildDefinition models SLSA Provenance v1.0 buildDefinition.
type SLSABuildDefinition struct {
	BuildType            string               `json:"buildType"`
	ExternalParameters   map[string]any       `json:"externalParameters"`
	InternalParameters   map[string]any       `json:"internalParameters,omitempty"`
	ResolvedDependencies []ResourceDescriptor `json:"resolvedDependencies,omitempty"`
}

// SLSARunDetails models SLSA Provenance v1.0 runDetails.
type SLSARunDetails struct {
	Builder    SLSABuilder          `json:"builder"`
	Metadata   *SLSABuildMetadata   `json:"metadata,omitempty"`
	Byproducts []ResourceDescriptor `json:"byproducts,omitempty"`
}

// SLSABuilder identifies the builder in SLSA Provenance v1.0 runDetails.builder.
type SLSABuilder struct {
	ID                  string               `json:"id"`
	BuilderDependencies []ResourceDescriptor `json:"builderDependencies,omitempty"`
	Version             map[string]string    `json:"version,omitempty"`
}

// SLSABuildMetadata carries invocation metadata in SLSA Provenance v1.0.
type SLSABuildMetadata struct {
	InvocationID string `json:"invocationId,omitempty"`
	StartedOn    string `json:"startedOn,omitempty"`
	FinishedOn   string `json:"finishedOn,omitempty"`
}

// SpeculumReproductionPredicate captures full Speculum attestation, method,
// independence, environment, and SBOM bindings inside an in-toto Statement v1.
type SpeculumReproductionPredicate struct {
	Schema              string            `json:"schema"`
	SourceRevision      string            `json:"sourceRevision"`
	RecipeDigest        string            `json:"recipeDigest"`
	RecipeNote          string            `json:"recipeNote,omitempty"`
	BuilderLabel        string            `json:"builderLabel,omitempty"`
	SignerID            string            `json:"signerId"`
	SignerEd25519SHA256 string            `json:"signerEd25519Sha256"`
	CreatedAtUTC        string            `json:"createdAtUtc"`
	ExpiresAtUTC        string            `json:"expiresAtUtc,omitempty"`
	Method              string            `json:"method,omitempty"`
	MethodPolicySHA256  string            `json:"methodPolicySha256,omitempty"`
	OperatorID          string            `json:"operatorId,omitempty"`
	HostID              string            `json:"hostId,omitempty"`
	IsolationDomain     string            `json:"isolationDomain,omitempty"`
	ArtifactSize        int64             `json:"artifactSize"`
	Environment         map[string]string `json:"environment,omitempty"`
	SBOMBindings        []SBOMBinding     `json:"sbomBindings,omitempty"`
}

// ProvenanceInput supplies Speculum attestation and optional extended policy,
// independence, environment, and SBOM inputs for export.
type ProvenanceInput struct {
	Attestation        speculum.Attestation
	Method             string
	MethodPolicySHA256 string
	OperatorID         string
	HostID             string
	IsolationDomain    string
	ExpiresAtUTC       string
	BuilderID          string
	InvocationID       string
	BuildType          string
	Environment        map[string]string
	Dependencies       []ResourceDescriptor
	SBOMBindings       []SBOMBinding
}

// ImportOptions constrains and enriches provenance statement import.
type ImportOptions struct {
	ExpectedSigner             *nex.Public
	RequireSpeculumSigner      bool
	RequireArtifactSize        bool
	ArtifactSizeOverride       *int64
	ExpectedArtifactSHA256     string
	ExpectedSourceRevision     string
	ExpectedRecipeDigest       string
	ExpectedMethod             string
	ExpectedMethodPolicySHA256 string
}

// ImportedProvenance holds the normalized Speculum attestation and auxiliary
// SLSA/in-toto metadata parsed from an InTotoStatement.
type ImportedProvenance struct {
	StatementType      string               `json:"statement_type"`
	PredicateType      string               `json:"predicate_type"`
	BuildType          string               `json:"build_type,omitempty"`
	BuilderID          string               `json:"builder_id,omitempty"`
	InvocationID       string               `json:"invocation_id,omitempty"`
	Attestation        speculum.Attestation `json:"attestation"`
	HasArtifactSize    bool                 `json:"has_artifact_size"`
	Method             string               `json:"method,omitempty"`
	MethodPolicySHA256 string               `json:"method_policy_sha256,omitempty"`
	OperatorID         string               `json:"operator_id,omitempty"`
	HostID             string               `json:"host_id,omitempty"`
	IsolationDomain    string               `json:"isolation_domain,omitempty"`
	ExpiresAtUTC       string               `json:"expires_at_utc,omitempty"`
	Environment        map[string]string    `json:"environment,omitempty"`
	Subjects           []ResourceDescriptor `json:"subjects"`
	Dependencies       []ResourceDescriptor `json:"dependencies,omitempty"`
	SBOMBindings       []SBOMBinding        `json:"sbom_bindings,omitempty"`
}

// DSSEEnvelope models a Dead Simple Signing Envelope (DSSE v1).
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// DSSESignature models one signature entry inside DSSEEnvelope.
type DSSESignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

// DSSEPAE computes the standard DSSE v1 Pre-Authentication Encoding:
// "DSSEv1 " + len(type) + " " + type + " " + len(payload) + " " + payload.
func DSSEPAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, len(prefix)+len(payload))
	copy(out, prefix)
	copy(out[len(prefix):], payload)
	return out
}

// SignDSSE signs payload and payloadType under id using DSSE v1 PAE and Ed25519.
func SignDSSE(id nex.Identity, payloadType string, payload []byte) (DSSEEnvelope, error) {
	pub, err := speculum.ValidatePrivateKey(id)
	if err != nil {
		return DSSEEnvelope{}, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	if err := validateCleanText("payloadType", payloadType, MaxNameBytes, false); err != nil {
		return DSSEEnvelope{}, err
	}
	if len(payload) == 0 {
		return DSSEEnvelope{}, wrapMissing("DSSE payload must not be empty")
	}
	if len(payload) > MaxInteropBytes {
		return DSSEEnvelope{}, wrapInvalid("DSSE payload exceeds %d bytes", MaxInteropBytes)
	}
	pae := DSSEPAE(payloadType, payload)
	sig := ed25519.Sign(id.Signing, pae)
	return DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []DSSESignature{
			{
				KeyID: pub.ID(),
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}, nil
}

// VerifyDSSE verifies a DSSE v1 envelope against a pinned Nexum public key and
// returns the decoded raw payload bytes.
func VerifyDSSE(env DSSEEnvelope, pinned nex.Public) ([]byte, error) {
	if err := speculum.ValidatePublicKey(pinned); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	if err := validateCleanText("payloadType", env.PayloadType, MaxNameBytes, false); err != nil {
		return nil, err
	}
	payload, err := decodeBase64Strict("dsse.payload", env.Payload)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, wrapMissing("DSSE payload must not be empty")
	}
	if len(payload) > MaxInteropBytes {
		return nil, wrapInvalid("DSSE payload exceeds %d bytes", MaxInteropBytes)
	}
	if len(env.Signatures) == 0 {
		return nil, wrapMissing("DSSE envelope has no signatures")
	}
	if len(env.Signatures) > MaxDSSESignatures {
		return nil, wrapInvalid("DSSE envelope exceeds %d signatures", MaxDSSESignatures)
	}

	pae := DSSEPAE(env.PayloadType, payload)
	pinnedID := pinned.ID()
	seenKeyIDs := make(map[string]struct{}, len(env.Signatures))
	verified := false

	for i, s := range env.Signatures {
		if s.KeyID != "" {
			if err := validateCleanText("signature.keyid", s.KeyID, MaxNameBytes, false); err != nil {
				return nil, err
			}
			if _, dup := seenKeyIDs[s.KeyID]; dup {
				return nil, wrapInvalid("duplicate DSSE signature keyid %q", s.KeyID)
			}
			seenKeyIDs[s.KeyID] = struct{}{}
		}
		sigBytes, err := decodeBase64Strict(fmt.Sprintf("signatures[%d].sig", i), s.Sig)
		if err != nil {
			return nil, err
		}
		if len(sigBytes) != ed25519.SignatureSize {
			return nil, wrapSignatureInvalid("signatures[%d].sig must be %d bytes, got %d", i, ed25519.SignatureSize, len(sigBytes))
		}
		if s.KeyID == pinnedID {
			if !ed25519.Verify(pinned.Signing, pae, sigBytes) {
				return nil, wrapSignatureInvalid("DSSE signature for pinned keyid %s is invalid", pinnedID)
			}
			verified = true
			continue
		}
		if s.KeyID == "" && ed25519.Verify(pinned.Signing, pae, sigBytes) {
			verified = true
		}
	}
	if !verified {
		return nil, wrapSignatureInvalid("no DSSE signature verified against pinned key %s", pinnedID)
	}
	return payload, nil
}

// ParseDSSE strictly decodes a JSON-serialized DSSEEnvelope.
func ParseDSSE(data []byte) (DSSEEnvelope, error) {
	var env DSSEEnvelope
	if err := decodeStrictJSON(data, &env, true); err != nil {
		return DSSEEnvelope{}, err
	}
	if err := validateCleanText("payloadType", env.PayloadType, MaxNameBytes, false); err != nil {
		return DSSEEnvelope{}, err
	}
	if env.Payload == "" {
		return DSSEEnvelope{}, wrapMissing("DSSE payload must not be empty")
	}
	if len(env.Signatures) == 0 {
		return DSSEEnvelope{}, wrapMissing("DSSE envelope has no signatures")
	}
	return env, nil
}

// MarshalDSSE canonically marshals a DSSEEnvelope to JSON.
func MarshalDSSE(env DSSEEnvelope) ([]byte, error) {
	return canonicalJSON(env)
}

// SignStatementDSSE validates stmt, marshals it canonically, and signs it
// inside a DSSEEnvelope with payloadType "application/vnd.in-toto+json".
func SignStatementDSSE(id nex.Identity, stmt InTotoStatement) (DSSEEnvelope, error) {
	if err := ValidateStatement(stmt); err != nil {
		return DSSEEnvelope{}, err
	}
	raw, err := MarshalStatement(stmt)
	if err != nil {
		return DSSEEnvelope{}, err
	}
	return SignDSSE(id, InTotoPayloadType, raw)
}

// VerifyStatementDSSE verifies a DSSEEnvelope against pinned, requires
// payloadType == "application/vnd.in-toto+json", and strictly parses the
// embedded InTotoStatement.
func VerifyStatementDSSE(env DSSEEnvelope, pinned nex.Public) (InTotoStatement, error) {
	if env.PayloadType != InTotoPayloadType {
		return InTotoStatement{}, wrapUnsupported("DSSE payloadType must be %q, got %q", InTotoPayloadType, env.PayloadType)
	}
	payload, err := VerifyDSSE(env, pinned)
	if err != nil {
		return InTotoStatement{}, err
	}
	return ParseStatement(payload)
}

// ExportSLSAProvenance exports input as an in-toto Statement v1 carrying a
// SLSA Provenance v1.0 predicate.
func ExportSLSAProvenance(input ProvenanceInput) (InTotoStatement, error) {
	if err := validateProvenanceInput(input); err != nil {
		return InTotoStatement{}, err
	}
	att := input.Attestation

	buildType := input.BuildType
	if buildType == "" {
		buildType = SpeculumBuildType
	}
	builderID := input.BuilderID
	if builderID == "" {
		builderID = SpeculumBuilderPrefix + att.SignerID
	}
	invocationID := input.InvocationID
	if invocationID == "" {
		invocationID = "speculum/attest/" + att.SignerID[:16] + "/" + att.ArtifactSHA256[:16]
	}

	extParams := map[string]any{
		"sourceRevision": att.SourceRevision,
		"recipeDigest":   att.RecipeDigest,
	}
	if input.MethodPolicySHA256 != "" {
		extParams["methodPolicyDigest"] = input.MethodPolicySHA256
	}
	if input.Method != "" {
		extParams["method"] = input.Method
	}
	if att.RecipeNote != "" {
		extParams["recipeNote"] = att.RecipeNote
	}
	if len(input.Environment) > 0 {
		extParams["environment"] = cloneStringMap(input.Environment)
	}

	intParams := make(map[string]any)
	if input.ExpiresAtUTC != "" {
		intParams["expiresAtUtc"] = input.ExpiresAtUTC
	}
	if input.OperatorID != "" {
		intParams["operatorId"] = input.OperatorID
	}
	if input.HostID != "" {
		intParams["hostId"] = input.HostID
	}
	if input.IsolationDomain != "" {
		intParams["isolationDomain"] = input.IsolationDomain
	}
	if len(intParams) == 0 {
		intParams = nil
	}

	deps := buildResolvedDependencies(att.RecipeDigest, input.Dependencies, input.SBOMBindings)

	builderVersion := map[string]string{
		"signerId":            att.SignerID,
		"signerEd25519Sha256": att.SignerEd25519Hash,
	}
	if att.BuilderLabel != "" {
		builderVersion["builderLabel"] = att.BuilderLabel
	}
	if input.Method != "" {
		builderVersion["method"] = input.Method
	}
	if input.MethodPolicySHA256 != "" {
		builderVersion["methodPolicyDigest"] = input.MethodPolicySHA256
	}
	if input.OperatorID != "" {
		builderVersion["operatorId"] = input.OperatorID
	}
	if input.HostID != "" {
		builderVersion["hostId"] = input.HostID
	}
	if input.IsolationDomain != "" {
		builderVersion["isolationDomain"] = input.IsolationDomain
	}

	prov := SLSAProvenance{
		BuildDefinition: SLSABuildDefinition{
			BuildType:            buildType,
			ExternalParameters:   extParams,
			InternalParameters:   intParams,
			ResolvedDependencies: deps,
		},
		RunDetails: SLSARunDetails{
			Builder: SLSABuilder{
				ID:      builderID,
				Version: builderVersion,
			},
			Metadata: &SLSABuildMetadata{
				InvocationID: invocationID,
				FinishedOn:   att.CreatedAtUTC,
			},
		},
	}
	predBytes, err := canonicalJSON(prov)
	if err != nil {
		return InTotoStatement{}, err
	}
	stmt := InTotoStatement{
		Type: InTotoStatementType,
		Subject: []ResourceDescriptor{
			{
				Name:   att.ArtifactName,
				Digest: map[string]string{"sha256": att.ArtifactSHA256},
				Annotations: map[string]any{
					"speculum.artifactSize": att.ArtifactSize,
				},
			},
		},
		PredicateType: SLSAProvenancePredicateType,
		Predicate:     json.RawMessage(predBytes),
	}
	return stmt, nil
}

// ExportInTotoStatement exports input as an in-toto Statement v1 carrying a
// SpeculumReproductionPredicate (https://catena.dev/speculum/reproduction/v1).
func ExportInTotoStatement(input ProvenanceInput) (InTotoStatement, error) {
	if err := validateProvenanceInput(input); err != nil {
		return InTotoStatement{}, err
	}
	att := input.Attestation
	pred := SpeculumReproductionPredicate{
		Schema:              SpeculumReproductionPredicateSchema,
		SourceRevision:      att.SourceRevision,
		RecipeDigest:        att.RecipeDigest,
		RecipeNote:          att.RecipeNote,
		BuilderLabel:        att.BuilderLabel,
		SignerID:            att.SignerID,
		SignerEd25519SHA256: att.SignerEd25519Hash,
		CreatedAtUTC:        att.CreatedAtUTC,
		ExpiresAtUTC:        input.ExpiresAtUTC,
		Method:              input.Method,
		MethodPolicySHA256:  input.MethodPolicySHA256,
		OperatorID:          input.OperatorID,
		HostID:              input.HostID,
		IsolationDomain:     input.IsolationDomain,
		ArtifactSize:        att.ArtifactSize,
		Environment:         cloneStringMap(input.Environment),
		SBOMBindings:        slices.Clone(input.SBOMBindings),
	}
	predBytes, err := canonicalJSON(pred)
	if err != nil {
		return InTotoStatement{}, err
	}
	return InTotoStatement{
		Type: InTotoStatementType,
		Subject: []ResourceDescriptor{
			{
				Name:   att.ArtifactName,
				Digest: map[string]string{"sha256": att.ArtifactSHA256},
				Annotations: map[string]any{
					"speculum.artifactSize": att.ArtifactSize,
				},
			},
		},
		PredicateType: SpeculumReproductionPredicateType,
		Predicate:     json.RawMessage(predBytes),
	}, nil
}

// ExportVerifiedAttestationSLSA verifies env against pinned before exporting a
// SLSA Provenance v1.0 in-toto statement.
func ExportVerifiedAttestationSLSA(env *speculum.AttestationEnvelope, pinned nex.Public, extra ProvenanceInput) (InTotoStatement, error) {
	verified, _, err := speculum.VerifyAttestation(env, pinned)
	if err != nil {
		return InTotoStatement{}, err
	}
	extra.Attestation = verified
	return ExportSLSAProvenance(extra)
}

// ExportVerifiedAttestationInToto verifies env against pinned before exporting a
// Speculum reproduction in-toto statement.
func ExportVerifiedAttestationInToto(env *speculum.AttestationEnvelope, pinned nex.Public, extra ProvenanceInput) (InTotoStatement, error) {
	verified, _, err := speculum.VerifyAttestation(env, pinned)
	if err != nil {
		return InTotoStatement{}, err
	}
	extra.Attestation = verified
	return ExportInTotoStatement(extra)
}

// MarshalStatement canonically marshals an InTotoStatement to JSON.
func MarshalStatement(stmt InTotoStatement) ([]byte, error) {
	if err := ValidateStatement(stmt); err != nil {
		return nil, err
	}
	return canonicalJSON(stmt)
}

// ParseStatement strictly parses and validates an in-toto Statement v1 JSON document.
func ParseStatement(data []byte) (InTotoStatement, error) {
	var stmt InTotoStatement
	if err := decodeStrictJSON(data, &stmt, true); err != nil {
		return InTotoStatement{}, err
	}
	if err := ValidateStatement(stmt); err != nil {
		return InTotoStatement{}, err
	}
	return stmt, nil
}

// ValidateStatement validates structural and cryptographic-digest invariants
// of an InTotoStatement.
func ValidateStatement(stmt InTotoStatement) error {
	if stmt.Type != InTotoStatementType {
		return wrapUnsupported("in-toto _type must be %q, got %q", InTotoStatementType, stmt.Type)
	}
	if len(stmt.Subject) == 0 {
		return wrapMissing("in-toto statement requires at least one subject")
	}
	if len(stmt.Subject) > MaxSBOMElements {
		return wrapInvalid("in-toto statement subject count exceeds %d", MaxSBOMElements)
	}
	for i, sub := range stmt.Subject {
		if err := validateResourceDescriptor(fmt.Sprintf("subject[%d]", i), sub, true); err != nil {
			return err
		}
	}
	if err := validateCleanText("predicateType", stmt.PredicateType, MaxNameBytes, false); err != nil {
		return err
	}
	trimmed := bytes.TrimSpace(stmt.Predicate)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return wrapInvalid("in-toto predicate must be a non-empty JSON object")
	}
	return nil
}

// ImportProvenanceBytes parses an in-toto Statement v1 JSON document and
// converts it into an ImportedProvenance record.
func ImportProvenanceBytes(data []byte, opts ImportOptions) (ImportedProvenance, error) {
	stmt, err := ParseStatement(data)
	if err != nil {
		return ImportedProvenance{}, err
	}
	return ImportProvenance(stmt, opts)
}

// ImportProvenance imports a validated InTotoStatement (either SLSA Provenance
// v1.0 or Speculum reproduction predicate v1) into ImportedProvenance.
func ImportProvenance(stmt InTotoStatement, opts ImportOptions) (ImportedProvenance, error) {
	if err := ValidateStatement(stmt); err != nil {
		return ImportedProvenance{}, err
	}
	primary := stmt.Subject[0]
	artifactSHA := primary.Digest["sha256"]
	if err := speculum.ValidateSHA256(artifactSHA); err != nil {
		return ImportedProvenance{}, wrapDigestMismatch("primary subject sha256: %v", err)
	}
	artifactName := primary.Name
	if artifactName == "" {
		artifactName = primary.URI
	}
	if err := validateArtifactNameClean(artifactName); err != nil {
		return ImportedProvenance{}, err
	}

	out := ImportedProvenance{
		StatementType: stmt.Type,
		PredicateType: stmt.PredicateType,
		Subjects:      slices.Clone(stmt.Subject),
		Attestation: speculum.Attestation{
			Schema:         speculum.AttestationSchema,
			ArtifactName:   artifactName,
			ArtifactSHA256: artifactSHA,
		},
	}

	switch stmt.PredicateType {
	case SLSAProvenancePredicateType:
		if err := importSLSAPredicate(stmt.Predicate, primary, &out); err != nil {
			return ImportedProvenance{}, err
		}
	case SpeculumReproductionPredicateType:
		if err := importSpeculumPredicate(stmt.Predicate, &out); err != nil {
			return ImportedProvenance{}, err
		}
	default:
		return ImportedProvenance{}, wrapUnsupported("unsupported in-toto predicateType %q", stmt.PredicateType)
	}

	if opts.ArtifactSizeOverride != nil {
		if *opts.ArtifactSizeOverride < 0 {
			return ImportedProvenance{}, wrapInvalid("artifact_size override must be >= 0")
		}
		out.Attestation.ArtifactSize = *opts.ArtifactSizeOverride
		out.HasArtifactSize = true
	}
	if out.HasArtifactSize {
		if (out.Attestation.ArtifactSize == 0) != (out.Attestation.ArtifactSHA256 == emptyFileSHA256) {
			return ImportedProvenance{}, wrapDigestMismatch("artifact_size %d inconsistent with sha256 %s", out.Attestation.ArtifactSize, out.Attestation.ArtifactSHA256)
		}
	} else if out.Attestation.ArtifactSHA256 == emptyFileSHA256 {
		out.Attestation.ArtifactSize = 0
		out.HasArtifactSize = true
	}

	if err := enforceImportOptions(&out, opts); err != nil {
		return ImportedProvenance{}, err
	}
	return out, nil
}

func importSLSAPredicate(rawPredicate []byte, primary ResourceDescriptor, out *ImportedProvenance) error {
	var prov SLSAProvenance
	if err := decodeStrictJSON(rawPredicate, &prov, true); err != nil {
		return err
	}
	if err := validateCleanText("buildDefinition.buildType", prov.BuildDefinition.BuildType, MaxNameBytes, false); err != nil {
		return err
	}
	if err := validateCleanText("runDetails.builder.id", prov.RunDetails.Builder.ID, MaxNameBytes, false); err != nil {
		return err
	}
	if len(prov.BuildDefinition.ExternalParameters) == 0 {
		return wrapMissing("SLSA buildDefinition.externalParameters is required")
	}

	out.BuildType = prov.BuildDefinition.BuildType
	out.BuilderID = prov.RunDetails.Builder.ID
	out.Dependencies = slices.Clone(prov.BuildDefinition.ResolvedDependencies)

	for i, dep := range prov.BuildDefinition.ResolvedDependencies {
		if err := validateResourceDescriptor(fmt.Sprintf("resolvedDependencies[%d]", i), dep, false); err != nil {
			return err
		}
		if b, ok, err := sbomBindingFromDescriptor(dep); err != nil {
			return err
		} else if ok {
			out.SBOMBindings = append(out.SBOMBindings, b)
		}
	}
	for i, bp := range prov.RunDetails.Byproducts {
		if err := validateResourceDescriptor(fmt.Sprintf("byproducts[%d]", i), bp, false); err != nil {
			return err
		}
	}

	ext := prov.BuildDefinition.ExternalParameters
	srcRev, err := extractOptionalString(ext, "sourceRevision", "source_revision")
	if err != nil {
		return err
	}
	if srcRev == "" {
		return wrapMissing("SLSA externalParameters.sourceRevision is required")
	}
	if err := validateCleanText("source_revision", srcRev, speculum.MaxSourceRevisionBytes, false); err != nil {
		return err
	}
	out.Attestation.SourceRevision = srcRev

	recipeDigest, err := extractOptionalString(ext, "recipeDigest", "recipe_digest")
	if err != nil {
		return err
	}
	if recipeDigest == "" {
		for _, dep := range prov.BuildDefinition.ResolvedDependencies {
			if dep.Name == "recipe" && dep.Digest["sha256"] != "" {
				recipeDigest = dep.Digest["sha256"]
				break
			}
		}
	}
	if recipeDigest == "" {
		return wrapMissing("SLSA externalParameters.recipeDigest is required")
	}
	if err := speculum.ValidateSHA256(recipeDigest); err != nil {
		return wrapInvalid("recipe_digest: %v", err)
	}
	out.Attestation.RecipeDigest = recipeDigest

	recipeNote, err := extractOptionalString(ext, "recipeNote", "recipe_note")
	if err != nil {
		return err
	}
	if recipeNote != "" {
		if err := validateCleanText("recipe_note", recipeNote, speculum.MaxRecipeNoteBytes, false); err != nil {
			return err
		}
		out.Attestation.RecipeNote = recipeNote
	}

	method, err := extractOptionalString(ext, "method")
	if err != nil {
		return err
	}
	if method == "" {
		method = prov.RunDetails.Builder.Version["method"]
	}
	if method != "" {
		if err := validateCleanText("method", method, speculum.MaxLabelBytes, false); err != nil {
			return err
		}
		out.Method = method
	}

	methodPolicyDigest, err := extractOptionalString(ext, "methodPolicyDigest", "method_policy_sha256")
	if err != nil {
		return err
	}
	if methodPolicyDigest == "" {
		methodPolicyDigest = prov.RunDetails.Builder.Version["methodPolicyDigest"]
	}
	if methodPolicyDigest != "" {
		if err := speculum.ValidateSHA256(methodPolicyDigest); err != nil {
			return wrapInvalid("method_policy_sha256: %v", err)
		}
		out.MethodPolicySHA256 = methodPolicyDigest
	}

	if envRaw, hasEnv := ext["environment"]; hasEnv && envRaw != nil {
		envMap, err := extractStringMap("environment", envRaw)
		if err != nil {
			return err
		}
		out.Environment = envMap
	}

	intParams := prov.BuildDefinition.InternalParameters
	ver := prov.RunDetails.Builder.Version

	out.OperatorID = firstNonEmpty(ver["operatorId"], stringOrEmpty(intParams, "operatorId"))
	out.HostID = firstNonEmpty(ver["hostId"], stringOrEmpty(intParams, "hostId"))
	out.IsolationDomain = firstNonEmpty(ver["isolationDomain"], stringOrEmpty(intParams, "isolationDomain"))
	out.ExpiresAtUTC = stringOrEmpty(intParams, "expiresAtUtc")

	if err := validateCleanText("operator_id", out.OperatorID, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("host_id", out.HostID, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("isolation_domain", out.IsolationDomain, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if err := validateRFC3339("expires_at_utc", out.ExpiresAtUTC, true); err != nil {
		return err
	}

	out.Attestation.BuilderLabel = ver["builderLabel"]
	if err := validateCleanText("builder_label", out.Attestation.BuilderLabel, speculum.MaxLabelBytes, true); err != nil {
		return err
	}

	signerID := ver["signerId"]
	if signerID == "" && strings.HasPrefix(prov.RunDetails.Builder.ID, SpeculumBuilderPrefix) {
		cand := strings.TrimPrefix(prov.RunDetails.Builder.ID, SpeculumBuilderPrefix)
		if len(cand) == 64 {
			signerID = cand
		}
	}
	if signerID != "" {
		if err := validateLowerHex("signer_id", signerID, 64); err != nil {
			return err
		}
		out.Attestation.SignerID = signerID
	}

	edHash := ver["signerEd25519Sha256"]
	if edHash != "" {
		if err := validateLowerHex("signer_ed25519_sha256", edHash, 64); err != nil {
			return err
		}
		out.Attestation.SignerEd25519Hash = edHash
	}

	if prov.RunDetails.Metadata != nil {
		if err := validateCleanText("invocation_id", prov.RunDetails.Metadata.InvocationID, MaxNameBytes, true); err != nil {
			return err
		}
		out.InvocationID = prov.RunDetails.Metadata.InvocationID
		created := firstNonEmpty(prov.RunDetails.Metadata.FinishedOn, prov.RunDetails.Metadata.StartedOn)
		if created != "" {
			if err := validateRFC3339("created_at_utc", created, false); err != nil {
				return err
			}
			out.Attestation.CreatedAtUTC = created
		}
	}

	if primary.Annotations != nil {
		if rawSize, ok := primary.Annotations["speculum.artifactSize"]; ok {
			sz, err := extractInt64("speculum.artifactSize", rawSize)
			if err != nil {
				return err
			}
			out.Attestation.ArtifactSize = sz
			out.HasArtifactSize = true
		}
	}
	return nil
}

func importSpeculumPredicate(rawPredicate []byte, out *ImportedProvenance) error {
	var pred SpeculumReproductionPredicate
	if err := decodeStrictJSON(rawPredicate, &pred, true); err != nil {
		return err
	}
	if pred.Schema != SpeculumReproductionPredicateSchema {
		return wrapUnsupported("unexpected reproduction predicate schema %q", pred.Schema)
	}
	if err := validateCleanText("source_revision", pred.SourceRevision, speculum.MaxSourceRevisionBytes, false); err != nil {
		return err
	}
	if err := speculum.ValidateSHA256(pred.RecipeDigest); err != nil {
		return wrapInvalid("recipe_digest: %v", err)
	}
	if err := validateCleanText("recipe_note", pred.RecipeNote, speculum.MaxRecipeNoteBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("builder_label", pred.BuilderLabel, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if err := validateLowerHex("signer_id", pred.SignerID, 64); err != nil {
		return err
	}
	if err := validateLowerHex("signer_ed25519_sha256", pred.SignerEd25519SHA256, 64); err != nil {
		return err
	}
	if err := validateRFC3339("created_at_utc", pred.CreatedAtUTC, false); err != nil {
		return err
	}
	if err := validateRFC3339("expires_at_utc", pred.ExpiresAtUTC, true); err != nil {
		return err
	}
	if err := validateCleanText("method", pred.Method, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if pred.MethodPolicySHA256 != "" {
		if err := speculum.ValidateSHA256(pred.MethodPolicySHA256); err != nil {
			return wrapInvalid("method_policy_sha256: %v", err)
		}
	}
	if pred.ArtifactSize < 0 {
		return wrapInvalid("artifact_size must be >= 0")
	}
	if err := validateCleanText("operator_id", pred.OperatorID, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("host_id", pred.HostID, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("isolation_domain", pred.IsolationDomain, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	for k, v := range pred.Environment {
		if err := validateCleanText("environment.key", k, speculum.MaxLabelBytes, false); err != nil {
			return err
		}
		if err := validateCleanText("environment.value", v, MaxPropertyValueBytes, true); err != nil {
			return err
		}
	}

	out.BuilderID = SpeculumBuilderPrefix + pred.SignerID
	out.Attestation.SourceRevision = pred.SourceRevision
	out.Attestation.RecipeDigest = pred.RecipeDigest
	out.Attestation.RecipeNote = pred.RecipeNote
	out.Attestation.BuilderLabel = pred.BuilderLabel
	out.Attestation.SignerID = pred.SignerID
	out.Attestation.SignerEd25519Hash = pred.SignerEd25519SHA256
	out.Attestation.CreatedAtUTC = pred.CreatedAtUTC
	out.Attestation.ArtifactSize = pred.ArtifactSize
	out.HasArtifactSize = true
	out.ExpiresAtUTC = pred.ExpiresAtUTC
	out.Method = pred.Method
	out.MethodPolicySHA256 = pred.MethodPolicySHA256
	out.OperatorID = pred.OperatorID
	out.HostID = pred.HostID
	out.IsolationDomain = pred.IsolationDomain
	out.Environment = cloneStringMap(pred.Environment)
	out.SBOMBindings = slices.Clone(pred.SBOMBindings)
	return nil
}

func enforceImportOptions(out *ImportedProvenance, opts ImportOptions) error {
	if opts.RequireArtifactSize && !out.HasArtifactSize {
		return wrapMissing("imported statement does not carry artifact size")
	}
	if opts.ExpectedArtifactSHA256 != "" {
		if err := speculum.ValidateSHA256(opts.ExpectedArtifactSHA256); err != nil {
			return wrapInvalid("expected_artifact_sha256: %v", err)
		}
		if out.Attestation.ArtifactSHA256 != opts.ExpectedArtifactSHA256 {
			return wrapDigestMismatch("statement artifact sha256 %s != expected %s", out.Attestation.ArtifactSHA256, opts.ExpectedArtifactSHA256)
		}
	}
	if opts.ExpectedSourceRevision != "" && out.Attestation.SourceRevision != opts.ExpectedSourceRevision {
		return wrapInvalid("statement source_revision %q != expected %q", out.Attestation.SourceRevision, opts.ExpectedSourceRevision)
	}
	if opts.ExpectedRecipeDigest != "" {
		if err := speculum.ValidateSHA256(opts.ExpectedRecipeDigest); err != nil {
			return wrapInvalid("expected_recipe_digest: %v", err)
		}
		if out.Attestation.RecipeDigest != opts.ExpectedRecipeDigest {
			return wrapDigestMismatch("statement recipe_digest %s != expected %s", out.Attestation.RecipeDigest, opts.ExpectedRecipeDigest)
		}
	}
	if opts.ExpectedMethod != "" && out.Method != opts.ExpectedMethod {
		return wrapInvalid("statement method %q != expected %q", out.Method, opts.ExpectedMethod)
	}
	if opts.ExpectedMethodPolicySHA256 != "" {
		if err := speculum.ValidateSHA256(opts.ExpectedMethodPolicySHA256); err != nil {
			return wrapInvalid("expected_method_policy_sha256: %v", err)
		}
		if out.MethodPolicySHA256 != opts.ExpectedMethodPolicySHA256 {
			return wrapDigestMismatch("statement method_policy_sha256 %s != expected %s", out.MethodPolicySHA256, opts.ExpectedMethodPolicySHA256)
		}
	}
	if opts.RequireSpeculumSigner || opts.ExpectedSigner != nil {
		if out.Attestation.SignerID == "" || out.Attestation.SignerEd25519Hash == "" {
			return wrapMissing("statement is missing Speculum signer identity metadata")
		}
	}
	if opts.ExpectedSigner != nil {
		if err := speculum.ValidatePublicKey(*opts.ExpectedSigner); err != nil {
			return fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
		}
		if out.Attestation.SignerID != opts.ExpectedSigner.ID() {
			return wrapSignatureInvalid("statement signer_id %s != pinned %s", out.Attestation.SignerID, opts.ExpectedSigner.ID())
		}
		wantEd := speculum.Ed25519Fingerprint(opts.ExpectedSigner.Signing)
		if out.Attestation.SignerEd25519Hash != wantEd {
			return wrapSignatureInvalid("statement signer_ed25519_sha256 %s != pinned %s", out.Attestation.SignerEd25519Hash, wantEd)
		}
	}
	return nil
}

func validateProvenanceInput(input ProvenanceInput) error {
	att := input.Attestation
	if err := validateArtifactNameClean(att.ArtifactName); err != nil {
		return err
	}
	if err := speculum.ValidateSHA256(att.ArtifactSHA256); err != nil {
		return wrapInvalid("artifact_sha256: %v", err)
	}
	if att.ArtifactSize < 0 {
		return wrapInvalid("artifact_size must be >= 0")
	}
	if (att.ArtifactSize == 0) != (att.ArtifactSHA256 == emptyFileSHA256) {
		return wrapDigestMismatch("artifact_size %d inconsistent with artifact_sha256 %s", att.ArtifactSize, att.ArtifactSHA256)
	}
	if err := validateCleanText("source_revision", att.SourceRevision, speculum.MaxSourceRevisionBytes, false); err != nil {
		return err
	}
	if err := speculum.ValidateSHA256(att.RecipeDigest); err != nil {
		return wrapInvalid("recipe_digest: %v", err)
	}
	if err := validateCleanText("recipe_note", att.RecipeNote, speculum.MaxRecipeNoteBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("builder_label", att.BuilderLabel, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if err := validateLowerHex("signer_id", att.SignerID, 64); err != nil {
		return err
	}
	if err := validateLowerHex("signer_ed25519_sha256", att.SignerEd25519Hash, 64); err != nil {
		return err
	}
	if err := validateRFC3339("created_at_utc", att.CreatedAtUTC, false); err != nil {
		return err
	}
	if err := validateRFC3339("expires_at_utc", input.ExpiresAtUTC, true); err != nil {
		return err
	}
	if input.ExpiresAtUTC != "" {
		ct, _ := time.Parse(time.RFC3339Nano, att.CreatedAtUTC)
		et, _ := time.Parse(time.RFC3339Nano, input.ExpiresAtUTC)
		if !et.After(ct) {
			return wrapInvalid("expires_at_utc must be after created_at_utc")
		}
	}
	if err := validateCleanText("method", input.Method, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if input.MethodPolicySHA256 != "" {
		if err := speculum.ValidateSHA256(input.MethodPolicySHA256); err != nil {
			return wrapInvalid("method_policy_sha256: %v", err)
		}
	}
	if err := validateCleanText("operator_id", input.OperatorID, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("host_id", input.HostID, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("isolation_domain", input.IsolationDomain, speculum.MaxLabelBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("builder_id", input.BuilderID, MaxNameBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("invocation_id", input.InvocationID, MaxNameBytes, true); err != nil {
		return err
	}
	if err := validateCleanText("build_type", input.BuildType, MaxNameBytes, true); err != nil {
		return err
	}
	for k, v := range input.Environment {
		if err := validateCleanText("environment.key", k, speculum.MaxLabelBytes, false); err != nil {
			return err
		}
		if err := validateCleanText("environment.value", v, MaxPropertyValueBytes, true); err != nil {
			return err
		}
	}
	for i, dep := range input.Dependencies {
		if err := validateResourceDescriptor(fmt.Sprintf("dependencies[%d]", i), dep, false); err != nil {
			return err
		}
	}
	return nil
}

func validateArtifactNameClean(name string) error {
	if err := validateCleanText("artifact_name", name, speculum.MaxLabelBytes, false); err != nil {
		return err
	}
	if name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return wrapInvalid("artifact_name %q must be a clean filename without path separators", name)
	}
	return nil
}

func validateResourceDescriptor(label string, rd ResourceDescriptor, requireSHA256 bool) error {
	if rd.Name == "" && rd.URI == "" && len(rd.Digest) == 0 {
		return wrapMissing("%s ResourceDescriptor must specify name, uri, or digest", label)
	}
	if err := validateCleanText(label+".name", rd.Name, MaxNameBytes, true); err != nil {
		return err
	}
	if err := validateCleanText(label+".uri", rd.URI, MaxNameBytes, true); err != nil {
		return err
	}
	if err := validateCleanText(label+".downloadLocation", rd.DownloadLocation, MaxNameBytes, true); err != nil {
		return err
	}
	if err := validateCleanText(label+".mediaType", rd.MediaType, MaxNameBytes, true); err != nil {
		return err
	}
	if requireSHA256 || len(rd.Digest) > 0 {
		if err := validateDigestMap(label, rd.Digest, requireSHA256); err != nil {
			return err
		}
	}
	return nil
}

func buildResolvedDependencies(recipeDigest string, extra []ResourceDescriptor, sboms []SBOMBinding) []ResourceDescriptor {
	deps := make([]ResourceDescriptor, 0, 1+len(extra)+len(sboms))
	hasRecipe := false
	for _, d := range extra {
		if d.Name == "recipe" && d.Digest["sha256"] == recipeDigest {
			hasRecipe = true
		}
		deps = append(deps, d)
	}
	if !hasRecipe {
		deps = append(deps, ResourceDescriptor{
			Name:   "recipe",
			Digest: map[string]string{"sha256": recipeDigest},
			Annotations: map[string]any{
				"speculum.role": "recipe",
			},
		})
	}
	for _, sb := range sboms {
		deps = append(deps, sb.ResourceDescriptor())
	}
	return deps
}

func extractOptionalString(m map[string]any, keys ...string) (string, error) {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		s, ok := v.(string)
		if !ok {
			return "", wrapInvalid("%s must be a JSON string", k)
		}
		return s, nil
	}
	return "", nil
}

func stringOrEmpty(m map[string]any, key string) string {
	if len(m) == 0 {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func extractStringMap(label string, v any) (map[string]string, error) {
	raw, ok := v.(map[string]any)
	if !ok {
		return nil, wrapInvalid("%s must be a JSON object", label)
	}
	out := make(map[string]string, len(raw))
	for k, val := range raw {
		s, ok := val.(string)
		if !ok {
			return nil, wrapInvalid("%s.%s must be a JSON string", label, k)
		}
		if err := validateCleanText(label+".key", k, speculum.MaxLabelBytes, false); err != nil {
			return nil, err
		}
		if err := validateCleanText(label+".value", s, MaxPropertyValueBytes, true); err != nil {
			return nil, err
		}
		out[k] = s
	}
	return out, nil
}

func extractInt64(label string, v any) (int64, error) {
	switch x := v.(type) {
	case json.Number:
		n, err := strconv.ParseInt(x.String(), 10, 64)
		if err != nil || n < 0 {
			return 0, wrapInvalid("%s must be a non-negative integer", label)
		}
		return n, nil
	case float64:
		if x < 0 || x != float64(int64(x)) {
			return 0, wrapInvalid("%s must be a non-negative integer", label)
		}
		return int64(x), nil
	case int64:
		if x < 0 {
			return 0, wrapInvalid("%s must be >= 0", label)
		}
		return x, nil
	case int:
		if x < 0 {
			return 0, wrapInvalid("%s must be >= 0", label)
		}
		return int64(x), nil
	default:
		return 0, wrapInvalid("%s must be an integer", label)
	}
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
