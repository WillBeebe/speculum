package interop

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/WillBeebe/speculum"
)

// SBOMFormat identifies a supported SBOM specification and version.
type SBOMFormat string

const (
	SBOMFormatSPDX23      SBOMFormat = "spdx-2.3"
	SBOMFormatSPDX30      SBOMFormat = "spdx-3.0"
	SBOMFormatCycloneDX15 SBOMFormat = "cyclonedx-1.5"
	SBOMFormatCycloneDX16 SBOMFormat = "cyclonedx-1.6"

	CanonicalSBOMSchema = "speculum/canonical-sbom/v1"
	SBOMBindingSchema   = "speculum/sbom-binding/v1"
)

// EnvClaim captures a normalized key-value environment claim extracted from or
// verified against an SBOM.
type EnvClaim struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// CanonicalPackage is the normalized, format-independent package/file/component
// representation used for deterministic digest calculation and provenance binding.
type CanonicalPackage struct {
	ID        string            `json:"id,omitempty"`
	Name      string            `json:"name"`
	Version   string            `json:"version,omitempty"`
	Kind      string            `json:"kind,omitempty"`
	PURL      string            `json:"purl,omitempty"`
	SHA256    string            `json:"sha256,omitempty"`
	Digests   map[string]string `json:"digests,omitempty"`
	Supplier  string            `json:"supplier,omitempty"`
	IsPrimary bool              `json:"is_primary,omitempty"`
}

// CanonicalSBOM is the canonicalized projection of an SPDX 2.3/3.0 or
// CycloneDX 1.5/1.6 SBOM.
type CanonicalSBOM struct {
	Schema          string             `json:"schema"`
	Format          SBOMFormat         `json:"format"`
	SpecVersion     string             `json:"spec_version"`
	DocumentID      string             `json:"document_id"`
	Name            string             `json:"name,omitempty"`
	CreatedAtUTC    string             `json:"created_at_utc,omitempty"`
	CanonicalSHA256 string             `json:"canonical_sha256"`
	RawSHA256       string             `json:"raw_sha256,omitempty"`
	Packages        []CanonicalPackage `json:"packages"`
	Properties      map[string]string  `json:"properties,omitempty"`
}

// ProvenanceBindingRequest specifies expected Speculum provenance and
// environment inputs when binding a CanonicalSBOM.
type ProvenanceBindingRequest struct {
	ExpectedArtifactSHA256     string
	ExpectedArtifactName       string
	RequirePrimaryArtifact     bool
	ExpectedSourceRevision     string
	ExpectedRecipeDigest       string
	ExpectedMethod             string
	ExpectedMethodPolicySHA256 string
	RequireSpeculumProperties  bool
	ExpectedEnv                map[string]string
}

// SBOMBinding is the verified canonical binding between an SBOM and a Speculum
// provenance/environment input set.
type SBOMBinding struct {
	Schema              string            `json:"schema"`
	Format              SBOMFormat        `json:"format"`
	SpecVersion         string            `json:"spec_version"`
	DocumentID          string            `json:"document_id"`
	Name                string            `json:"name,omitempty"`
	CanonicalSHA256     string            `json:"canonical_sha256"`
	RawSHA256           string            `json:"raw_sha256,omitempty"`
	PackageCount        int               `json:"package_count"`
	PrimaryPackage      string            `json:"primary_package,omitempty"`
	BoundArtifactSHA256 string            `json:"bound_artifact_sha256,omitempty"`
	SpeculumProperties  map[string]string `json:"speculum_properties,omitempty"`
	EnvironmentClaims   []EnvClaim        `json:"environment_claims,omitempty"`
}

// ResourceDescriptor projects b into a SLSA / in-toto ResourceDescriptor for
// inclusion in buildDefinition.resolvedDependencies.
func (b SBOMBinding) ResourceDescriptor() ResourceDescriptor {
	name := b.Name
	if name == "" {
		name = string(b.Format) + "-sbom"
	}
	ann := map[string]any{
		"speculum.role":         "sbom",
		"speculum.sbomFormat":   string(b.Format),
		"speculum.sbomVersion":  b.SpecVersion,
		"speculum.packageCount": b.PackageCount,
	}
	if b.RawSHA256 != "" {
		ann["speculum.rawSha256"] = b.RawSHA256
	}
	if b.BoundArtifactSHA256 != "" {
		ann["speculum.boundArtifactSha256"] = b.BoundArtifactSHA256
	}
	if len(b.EnvironmentClaims) > 0 {
		ann["speculum.environmentClaims"] = b.EnvironmentClaims
	}
	return ResourceDescriptor{
		Name:        name,
		URI:         b.DocumentID,
		MediaType:   sbomMediaType(b.Format),
		Digest:      map[string]string{"sha256": b.CanonicalSHA256},
		Annotations: ann,
	}
}

func sbomMediaType(f SBOMFormat) string {
	switch f {
	case SBOMFormatSPDX23:
		return "application/spdx+json"
	case SBOMFormatSPDX30:
		return "application/spdx+json;version=3.0"
	case SBOMFormatCycloneDX15, SBOMFormatCycloneDX16:
		return "application/vnd.cyclonedx+json"
	default:
		return "application/json"
	}
}

func sbomBindingFromDescriptor(rd ResourceDescriptor) (SBOMBinding, bool, error) {
	if rd.Annotations == nil {
		return SBOMBinding{}, false, nil
	}
	role, _ := rd.Annotations["speculum.role"].(string)
	if role != "sbom" {
		return SBOMBinding{}, false, nil
	}
	canonSHA := rd.Digest["sha256"]
	if err := speculum.ValidateSHA256(canonSHA); err != nil {
		return SBOMBinding{}, false, wrapInvalid("sbom dependency canonical sha256: %v", err)
	}
	fmtStr, _ := rd.Annotations["speculum.sbomFormat"].(string)
	verStr, _ := rd.Annotations["speculum.sbomVersion"].(string)
	pkgCount, err := extractInt64("speculum.packageCount", rd.Annotations["speculum.packageCount"])
	if err != nil {
		return SBOMBinding{}, false, err
	}
	rawSHA, _ := rd.Annotations["speculum.rawSha256"].(string)
	if rawSHA != "" {
		if err := speculum.ValidateSHA256(rawSHA); err != nil {
			return SBOMBinding{}, false, wrapInvalid("sbom dependency raw sha256: %v", err)
		}
	}
	boundSHA, _ := rd.Annotations["speculum.boundArtifactSha256"].(string)
	if boundSHA != "" {
		if err := speculum.ValidateSHA256(boundSHA); err != nil {
			return SBOMBinding{}, false, wrapInvalid("sbom dependency bound artifact sha256: %v", err)
		}
	}
	var envClaims []EnvClaim
	if rawClaims, ok := rd.Annotations["speculum.environmentClaims"].([]any); ok {
		for _, item := range rawClaims {
			if m, ok := item.(map[string]any); ok {
				k, _ := m["key"].(string)
				v, _ := m["value"].(string)
				if k != "" {
					envClaims = append(envClaims, EnvClaim{Key: k, Value: v})
				}
			}
		}
	}
	return SBOMBinding{
		Schema:              SBOMBindingSchema,
		Format:              SBOMFormat(fmtStr),
		SpecVersion:         verStr,
		DocumentID:          rd.URI,
		Name:                rd.Name,
		CanonicalSHA256:     canonSHA,
		RawSHA256:           rawSHA,
		PackageCount:        int(pkgCount),
		BoundArtifactSHA256: boundSHA,
		EnvironmentClaims:   envClaims,
	}, true, nil
}

// ParseSBOM auto-detects and strictly parses an SPDX 2.3, SPDX 3.0,
// CycloneDX 1.5, or CycloneDX 1.6 JSON SBOM into a CanonicalSBOM.
func ParseSBOM(raw []byte) (CanonicalSBOM, error) {
	var probe map[string]any
	if err := decodeStrictJSON(raw, &probe, false); err != nil {
		return CanonicalSBOM{}, err
	}
	if _, ok := probe["bomFormat"]; ok {
		return ParseCycloneDX(raw)
	}
	if _, ok := probe["spdxVersion"]; ok {
		return ParseSPDX23(raw)
	}
	if _, ok := probe["@context"]; ok {
		return ParseSPDX30(raw)
	}
	if _, ok := probe["@graph"]; ok {
		return ParseSPDX30(raw)
	}
	return CanonicalSBOM{}, wrapUnsupported("unrecognized SBOM JSON document (expected SPDX 2.3/3.0 or CycloneDX 1.5/1.6)")
}

// ComputeCanonicalSBOMDigest computes the deterministic SHA-256 digest of a
// CanonicalSBOM's sorted packages, digests, properties, and identity fields,
// independent of raw JSON whitespace or input component ordering.
func ComputeCanonicalSBOMDigest(sbom CanonicalSBOM) (string, error) {
	normalized := sbom
	normalized.Schema = CanonicalSBOMSchema
	normalized.CanonicalSHA256 = ""
	normalized.RawSHA256 = ""
	normalized.Packages = sortCanonicalPackages(sbom.Packages)
	normalized.Properties = cloneStringMap(sbom.Properties)
	b, err := canonicalJSON(normalized)
	if err != nil {
		return "", err
	}
	return sha256Hex(append([]byte("speculum/canonical-sbom/v1\x00"), b...)), nil
}

func finalizeCanonicalSBOM(sbom *CanonicalSBOM, raw []byte) error {
	sbom.Schema = CanonicalSBOMSchema
	sbom.Packages = sortCanonicalPackages(sbom.Packages)
	if len(raw) > 0 {
		sbom.RawSHA256 = sha256Hex(raw)
	}
	digest, err := ComputeCanonicalSBOMDigest(*sbom)
	if err != nil {
		return err
	}
	sbom.CanonicalSHA256 = digest
	return nil
}

func sortCanonicalPackages(pkgs []CanonicalPackage) []CanonicalPackage {
	out := make([]CanonicalPackage, len(pkgs))
	for i, p := range pkgs {
		cp := p
		cp.Digests = cloneStringMap(p.Digests)
		if cp.SHA256 == "" && cp.Digests != nil {
			cp.SHA256 = cp.Digests["sha256"]
		}
		out[i] = cp
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.IsPrimary != b.IsPrimary {
			return a.IsPrimary
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		if a.SHA256 != b.SHA256 {
			return a.SHA256 < b.SHA256
		}
		if a.PURL != b.PURL {
			return a.PURL < b.PURL
		}
		return a.ID < b.ID
	})
	return out
}

// BindSBOMToProvenance validates sbom against req's expected artifact digest,
// provenance metadata, and environment claims, returning a canonical SBOMBinding.
func BindSBOMToProvenance(sbom CanonicalSBOM, req ProvenanceBindingRequest) (SBOMBinding, error) {
	if sbom.Schema != CanonicalSBOMSchema {
		return SBOMBinding{}, wrapInvalid("unexpected canonical SBOM schema %q", sbom.Schema)
	}
	if err := speculum.ValidateSHA256(sbom.CanonicalSHA256); err != nil {
		return SBOMBinding{}, wrapInvalid("canonical_sha256: %v", err)
	}
	wantCanon, err := ComputeCanonicalSBOMDigest(sbom)
	if err != nil {
		return SBOMBinding{}, err
	}
	if wantCanon != sbom.CanonicalSHA256 {
		return SBOMBinding{}, wrapDigestMismatch("sbom canonical_sha256 %s != computed %s", sbom.CanonicalSHA256, wantCanon)
	}
	if len(sbom.Packages) == 0 {
		return SBOMBinding{}, wrapMissing("SBOM contains zero packages/components")
	}

	var primaryPkg *CanonicalPackage
	for i := range sbom.Packages {
		if sbom.Packages[i].IsPrimary {
			primaryPkg = &sbom.Packages[i]
			break
		}
	}

	var boundArtifactSHA string
	if req.ExpectedArtifactSHA256 != "" {
		if err := speculum.ValidateSHA256(req.ExpectedArtifactSHA256); err != nil {
			return SBOMBinding{}, wrapInvalid("expected_artifact_sha256: %v", err)
		}
		if req.RequirePrimaryArtifact {
			if primaryPkg == nil {
				return SBOMBinding{}, wrapMissing("SBOM has no primary package/component to bind")
			}
			if primaryPkg.SHA256 != req.ExpectedArtifactSHA256 {
				return SBOMBinding{}, wrapDigestMismatch("primary SBOM package sha256 %q != expected %s", primaryPkg.SHA256, req.ExpectedArtifactSHA256)
			}
			if req.ExpectedArtifactName != "" && primaryPkg.Name != req.ExpectedArtifactName {
				return SBOMBinding{}, wrapInvalid("primary SBOM package name %q != expected %q", primaryPkg.Name, req.ExpectedArtifactName)
			}
			boundArtifactSHA = primaryPkg.SHA256
		} else {
			matched := false
			for _, p := range sbom.Packages {
				if p.SHA256 == req.ExpectedArtifactSHA256 && (req.ExpectedArtifactName == "" || p.Name == req.ExpectedArtifactName) {
					matched = true
					boundArtifactSHA = p.SHA256
					break
				}
			}
			if !matched {
				return SBOMBinding{}, wrapDigestMismatch("no SBOM package matches artifact sha256 %s", req.ExpectedArtifactSHA256)
			}
		}
	} else if primaryPkg != nil && primaryPkg.SHA256 != "" {
		boundArtifactSHA = primaryPkg.SHA256
	}

	props := extractSpeculumProperties(sbom.Properties)
	if err := checkPropertyMatch(props, "speculum:source_revision", req.ExpectedSourceRevision, req.RequireSpeculumProperties, false); err != nil {
		return SBOMBinding{}, err
	}
	if err := checkPropertyMatch(props, "speculum:recipe_digest", req.ExpectedRecipeDigest, req.RequireSpeculumProperties, true); err != nil {
		return SBOMBinding{}, err
	}
	if err := checkPropertyMatch(props, "speculum:method", req.ExpectedMethod, false, false); err != nil {
		return SBOMBinding{}, err
	}
	if err := checkPropertyMatch(props, "speculum:method_policy_sha256", req.ExpectedMethodPolicySHA256, false, true); err != nil {
		return SBOMBinding{}, err
	}

	envClaims := SBOMEnvironmentClaims(sbom)
	envMap := make(map[string]string, len(envClaims))
	for _, c := range envClaims {
		envMap[c.Key] = c.Value
	}
	for k, wantVal := range req.ExpectedEnv {
		if err := validateCleanText("expected_env.key", k, speculum.MaxLabelBytes, false); err != nil {
			return SBOMBinding{}, err
		}
		if gotVal, ok := envMap[k]; ok && gotVal != wantVal {
			return SBOMBinding{}, wrapInvalid("SBOM environment claim %q=%q != expected %q", k, gotVal, wantVal)
		}
	}

	primaryName := ""
	if primaryPkg != nil {
		primaryName = primaryPkg.Name
	}
	return SBOMBinding{
		Schema:              SBOMBindingSchema,
		Format:              sbom.Format,
		SpecVersion:         sbom.SpecVersion,
		DocumentID:          sbom.DocumentID,
		Name:                sbom.Name,
		CanonicalSHA256:     sbom.CanonicalSHA256,
		RawSHA256:           sbom.RawSHA256,
		PackageCount:        len(sbom.Packages),
		PrimaryPackage:      primaryName,
		BoundArtifactSHA256: boundArtifactSHA,
		SpeculumProperties:  props,
		EnvironmentClaims:   envClaims,
	}, nil
}

// BindSBOMBytesToAttestation parses raw SBOM JSON and binds it against att and req.
func BindSBOMBytesToAttestation(raw []byte, att speculum.Attestation, req ProvenanceBindingRequest) (CanonicalSBOM, SBOMBinding, error) {
	sbom, err := ParseSBOM(raw)
	if err != nil {
		return CanonicalSBOM{}, SBOMBinding{}, err
	}
	if req.ExpectedArtifactSHA256 == "" {
		req.ExpectedArtifactSHA256 = att.ArtifactSHA256
	}
	if req.ExpectedArtifactName == "" {
		req.ExpectedArtifactName = att.ArtifactName
	}
	if req.ExpectedSourceRevision == "" {
		req.ExpectedSourceRevision = att.SourceRevision
	}
	if req.ExpectedRecipeDigest == "" {
		req.ExpectedRecipeDigest = att.RecipeDigest
	}
	binding, err := BindSBOMToProvenance(sbom, req)
	if err != nil {
		return CanonicalSBOM{}, SBOMBinding{}, err
	}
	return sbom, binding, nil
}

// SBOMEnvironmentClaims extracts sorted Speculum environment claims from
// sbom.Properties (keys prefixed with "speculum:env:" plus standard toolchain
// keys like "speculum:goos", "speculum:goarch", "speculum:compiler_digest",
// "speculum:toolchain_digest", "speculum:sysroot_digest").
func SBOMEnvironmentClaims(sbom CanonicalSBOM) []EnvClaim {
	if len(sbom.Properties) == 0 {
		return nil
	}
	claimsMap := make(map[string]string)
	for k, v := range sbom.Properties {
		switch {
		case strings.HasPrefix(k, "speculum:env:"):
			envKey := strings.TrimPrefix(k, "speculum:env:")
			if envKey != "" {
				claimsMap[envKey] = v
			}
		case k == "speculum:goos":
			claimsMap["GOOS"] = v
		case k == "speculum:goarch":
			claimsMap["GOARCH"] = v
		case k == "speculum:compiler_digest":
			claimsMap["compiler_digest"] = v
		case k == "speculum:toolchain_digest":
			claimsMap["toolchain_digest"] = v
		case k == "speculum:sysroot_digest":
			claimsMap["sysroot_digest"] = v
		}
	}
	if len(claimsMap) == 0 {
		return nil
	}
	keys := make([]string, 0, len(claimsMap))
	for k := range claimsMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]EnvClaim, 0, len(keys))
	for _, k := range keys {
		out = append(out, EnvClaim{Key: k, Value: claimsMap[k]})
	}
	return out
}

func extractSpeculumProperties(all map[string]string) map[string]string {
	if len(all) == 0 {
		return nil
	}
	out := make(map[string]string)
	for k, v := range all {
		if strings.HasPrefix(k, "speculum:") {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func checkPropertyMatch(props map[string]string, key, expected string, required, isSHA256 bool) error {
	val, exists := props[key]
	if !exists {
		if required && expected != "" {
			return wrapMissing("SBOM missing required %s property", key)
		}
		return nil
	}
	if isSHA256 {
		if err := speculum.ValidateSHA256(val); err != nil {
			return wrapInvalid("SBOM property %s invalid sha256: %v", key, err)
		}
	}
	if expected != "" && val != expected {
		if isSHA256 {
			return wrapDigestMismatch("SBOM property %s=%s != expected %s", key, val, expected)
		}
		return wrapInvalid("SBOM property %s=%q != expected %q", key, val, expected)
	}
	return nil
}

func buildSpeculumPropertiesFromInput(input ProvenanceInput) map[string]string {
	props := make(map[string]string)
	att := input.Attestation
	if att.SourceRevision != "" {
		props["speculum:source_revision"] = att.SourceRevision
	}
	if att.RecipeDigest != "" {
		props["speculum:recipe_digest"] = att.RecipeDigest
	}
	if att.SignerID != "" {
		props["speculum:signer_id"] = att.SignerID
	}
	if input.Method != "" {
		props["speculum:method"] = input.Method
	}
	if input.MethodPolicySHA256 != "" {
		props["speculum:method_policy_sha256"] = input.MethodPolicySHA256
	}
	if input.OperatorID != "" {
		props["speculum:operator_id"] = input.OperatorID
	}
	if input.HostID != "" {
		props["speculum:host_id"] = input.HostID
	}
	if input.IsolationDomain != "" {
		props["speculum:isolation_domain"] = input.IsolationDomain
	}
	for k, v := range input.Environment {
		props["speculum:env:"+k] = v
	}
	if len(props) == 0 {
		return nil
	}
	return props
}

func sortedMapKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func validateSBOMPackageEntry(label string, p CanonicalPackage) error {
	if err := validateCleanText(label+".name", p.Name, MaxNameBytes, false); err != nil {
		return err
	}
	if err := validateCleanText(label+".version", p.Version, MaxNameBytes, true); err != nil {
		return err
	}
	if err := validateCleanText(label+".purl", p.PURL, MaxPropertyValueBytes, true); err != nil {
		return err
	}
	if p.SHA256 != "" {
		if err := speculum.ValidateSHA256(p.SHA256); err != nil {
			return wrapInvalid("%s sha256: %v", label, err)
		}
	}
	return nil
}

func normalizeDigestEntry(label, alg, val string) (string, string, error) {
	normAlg, normHex, err := normalizeHexDigest(alg, val)
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", label, err)
	}
	return normAlg, normHex, nil
}

func deterministicPkgSuffix(p CanonicalPackage) string {
	seed := strings.Join([]string{p.Name, p.Version, p.Kind, p.PURL, p.SHA256, p.Supplier}, "\x00")
	return sha256Hex([]byte(seed))[:12]
}
