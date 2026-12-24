package interop

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/WillBeebe/speculum"
	interopfari "github.com/WillBeebe/speculum/internal/fari5wave4/interop"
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
	s, err := interopfari.TrySbomMediaType(string(f))
	if err != nil {
		return "application/json"
	}
	return s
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
	sortedPkgs, err := sortCanonicalPackages(sbom.Packages)
	if err != nil {
		return "", err
	}
	normalized.Packages = sortedPkgs
	normalized.Properties = cloneStringMap(sbom.Properties)
	b, err := canonicalJSON(normalized)
	if err != nil {
		return "", err
	}
	return sha256Hex(append([]byte("speculum/canonical-sbom/v1\x00"), b...)), nil
}

func finalizeCanonicalSBOM(sbom *CanonicalSBOM, raw []byte) error {
	sbom.Schema = CanonicalSBOMSchema
	sortedPkgs, err := sortCanonicalPackages(sbom.Packages)
	if err != nil {
		return err
	}
	sbom.Packages = sortedPkgs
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

func toFariCanonPkg(p CanonicalPackage) (interopfari.CanonPkg, bool) {
	digs, ok := mapToFariKV(p.Digests)
	ok = ok && utf8.ValidString(p.ID) && utf8.ValidString(p.Name) && utf8.ValidString(p.Version) && utf8.ValidString(p.Kind) && utf8.ValidString(p.PURL) && utf8.ValidString(p.SHA256) && utf8.ValidString(p.Supplier)
	return interopfari.CanonPkg{
		Id: p.ID, Name: p.Name, Version: p.Version, Kind: p.Kind,
		Purl: p.PURL, Sha256: p.SHA256, Supplier: p.Supplier, IsPrimary: p.IsPrimary, Digests: digs,
	}, ok
}

func fromFariCanonPkgs(in []interopfari.CanonPkg) []CanonicalPackage {
	out := make([]CanonicalPackage, len(in))
	for i, p := range in {
		out[i] = CanonicalPackage{
			ID: p.Id, Name: p.Name, Version: p.Version, Kind: p.Kind,
			PURL: p.Purl, SHA256: p.Sha256, Digests: fariKVToMap(p.Digests),
			Supplier: p.Supplier, IsPrimary: p.IsPrimary,
		}
	}
	return out
}

func parseDigestsKV(pairs []interopfari.KVItem) (map[string]string, string, error) {
	if len(pairs) == 0 {
		return nil, "", nil
	}
	digests := make(map[string]string, len(pairs))
	for _, p := range pairs {
		alg, hexVal, err := normalizeHexDigest(p.Key, p.Value)
		if err != nil {
			return nil, "", err
		}
		if prev, dup := digests[alg]; dup && prev != hexVal {
			return nil, "", fromInteropErr("invalid", "conflicting hashes for "+alg)
		}
		digests[alg] = hexVal
	}
	return digests, digests["sha256"], nil
}

func recordSpeculumProp(props map[string]string, k, v string) error {
	if _, dup := props[k]; dup {
		return fromInteropErr("invalid", "duplicate property "+k)
	}
	props[k] = v
	return nil
}

func boundedFariCanonPkg(p CanonicalPackage) (interopfari.CanonPkg, bool) {
	fp, ok := toFariCanonPkg(p)
	if len(fp.Digests) > 64 {
		fp.Digests = nil
		if v, ok := p.Digests["sha256"]; ok && p.SHA256 == "" {
			fp.Digests = []interopfari.KVItem{{Key: "sha256", Value: v}}
		}
	}
	return fp, ok
}

func sortCanonicalPackages(pkgs []CanonicalPackage) ([]CanonicalPackage, error) {
	if len(pkgs) == 0 {
		return make([]CanonicalPackage, 0), nil
	}
	if len(pkgs) > MaxSBOMElements {
		return nil, wrapInvalid("SBOM package count %d exceeds %d", len(pkgs), MaxSBOMElements)
	}
	out := make([]CanonicalPackage, len(pkgs))
	for i, p := range pkgs {
		fp, ok := boundedFariCanonPkg(p)
		if !ok {
			return nil, wrapInvalid("SBOM package[%d] contains invalid UTF-8", i)
		}
		norm, err := interopfari.TryNormalizeCanonPkgSha(fp)
		if err != nil {
			return nil, wrapInvalid("sort canonical packages: %v", err)
		}
		k := interopfari.CanonPkgSortKey{IsPrimary: norm.IsPrimary, Name: norm.Name, Version: norm.Version, Sha256: norm.Sha256, Purl: norm.Purl, Id: norm.Id}
		if _, err := interopfari.TryCompareCanonPkgKeys(k, k); err != nil {
			return nil, wrapInvalid("sort canonical packages: %v", err)
		}
		out[i] = p
		out[i].SHA256 = norm.Sha256
	}
	var sortErr error
	slices.SortStableFunc(out, func(a, b CanonicalPackage) int {
		if sortErr != nil {
			return 0
		}
		ka := interopfari.CanonPkgSortKey{IsPrimary: a.IsPrimary, Name: a.Name, Version: a.Version, Sha256: a.SHA256, Purl: a.PURL, Id: a.ID}
		kb := interopfari.CanonPkgSortKey{IsPrimary: b.IsPrimary, Name: b.Name, Version: b.Version, Sha256: b.SHA256, Purl: b.PURL, Id: b.ID}
		c, err := interopfari.TryCompareCanonPkgKeys(ka, kb)
		if err != nil {
			sortErr = wrapInvalid("sort canonical packages: %v", err)
			return 0
		}
		return int(c)
	})
	if sortErr != nil {
		return nil, sortErr
	}
	return out, nil
}

// BindSBOMToProvenance validates sbom against req's expected artifact digest,
// provenance metadata, and environment claims, returning a canonical SBOMBinding.
func BindSBOMToProvenance(sbom CanonicalSBOM, req ProvenanceBindingRequest) (SBOMBinding, error) {
	wantCanon, err := ComputeCanonicalSBOMDigest(sbom)
	if err != nil {
		return SBOMBinding{}, err
	}
	pkgs := make([]interopfari.CanonPkg, len(sbom.Packages))
	utf8OK := true
	for i, p := range sbom.Packages {
		fp, ok := boundedFariCanonPkg(p)
		if ok && fp.Sha256 == "" {
			if norm, nErr := interopfari.TryNormalizeCanonPkgSha(fp); nErr != nil {
				return SBOMBinding{}, wrapInvalid("bind SBOM: %v", nErr)
			} else {
				fp = norm
			}
		}
		pkgs[i] = fp
		utf8OK = utf8OK && ok
	}
	specFull := make(map[string]string)
	propsOK := true
	for k, v := range sbom.Properties {
		propsOK = propsOK && utf8.ValidString(k) && utf8.ValidString(v)
		if strings.HasPrefix(k, "speculum:") {
			specFull[k] = v
		}
	}
	coreProps := specFull
	if len(specFull) > 512 {
		coreProps = make(map[string]string)
		for _, k := range []string{"speculum:source_revision", "speculum:recipe_digest", "speculum:method", "speculum:method_policy_sha256", "speculum:goos", "speculum:goarch", "speculum:compiler_digest", "speculum:toolchain_digest", "speculum:sysroot_digest"} {
			if v, ok := specFull[k]; ok {
				coreProps[k] = v
			}
		}
		for ek := range req.ExpectedEnv {
			if v, ok := specFull["speculum:env:"+ek]; ok && len(coreProps) < 512 {
				coreProps["speculum:env:"+ek] = v
			}
		}
	}
	allProps, propsEncOK := mapToFariKV(coreProps)
	expEnv, envOK := mapToFariKV(req.ExpectedEnv)
	utf8OK = utf8OK && propsOK && propsEncOK && envOK
	fReq := interopfari.BindSBOMReq{
		ExpectedArtifactSha256: req.ExpectedArtifactSHA256, ExpectedArtifactName: req.ExpectedArtifactName,
		RequirePrimary: req.RequirePrimaryArtifact, ExpectedSourceRev: req.ExpectedSourceRevision,
		ExpectedRecipeDigest: req.ExpectedRecipeDigest, ExpectedMethod: req.ExpectedMethod,
		ExpectedMethodPolicySha256: req.ExpectedMethodPolicySHA256,
		RequireSpeculumProps:       req.RequireSpeculumProperties, ExpectedEnv: expEnv,
	}
	res, ferr := interopfari.TryBindSbomToProvenanceCore(sbom.Schema, sbom.CanonicalSHA256, wantCanon, pkgs, allProps, fReq, utf8OK)
	if ferr != nil {
		return SBOMBinding{}, wrapInvalid("%v", ferr)
	}
	if !res.Ok {
		return SBOMBinding{}, fromInteropErr(res.Kind, res.Message)
	}
	var envClaims []EnvClaim
	if len(specFull) > 512 {
		envClaims = SBOMEnvironmentClaims(sbom)
	} else if len(res.EnvClaims) > 0 {
		envClaims = make([]EnvClaim, len(res.EnvClaims))
		for i, c := range res.EnvClaims {
			envClaims[i] = EnvClaim{Key: c.Key, Value: c.Value}
		}
	}
	if len(specFull) <= 512 {
		specFull = fariKVToMap(res.SpeculumProps)
	}
	return SBOMBinding{
		Schema: SBOMBindingSchema, Format: sbom.Format, SpecVersion: sbom.SpecVersion,
		DocumentID: sbom.DocumentID, Name: sbom.Name, CanonicalSHA256: sbom.CanonicalSHA256,
		RawSHA256: sbom.RawSHA256, PackageCount: len(sbom.Packages), PrimaryPackage: res.PrimaryName,
		BoundArtifactSHA256: res.BoundArtifactSha256, SpeculumProperties: specFull,
		EnvironmentClaims: envClaims,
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
// sbom.Properties.
func SBOMEnvironmentClaims(sbom CanonicalSBOM) []EnvClaim {
	if len(sbom.Properties) == 0 {
		return nil
	}
	byKey := make(map[string]string)
	for k, v := range sbom.Properties {
		if !strings.HasPrefix(k, "speculum:") || !utf8.ValidString(k) {
			continue
		}
		mk, err := interopfari.TryMapEnvPropKey(k)
		if err != nil || mk == "" {
			continue
		}
		byKey[mk] = v
	}
	if len(byKey) == 0 {
		return nil
	}
	keys := sortedMapKeys(byKey)
	out := make([]EnvClaim, len(keys))
	for i, k := range keys {
		out[i] = EnvClaim{Key: k, Value: byKey[k]}
	}
	return out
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
	fp, ok := toFariCanonPkg(p)
	res, err := interopfari.TryValidateSbomPackageEntry(label, fp, ok)
	if err != nil {
		return wrapInvalid("%s: %v", label, err)
	}
	if !res.Ok {
		return fromInteropErr(res.Kind, res.Message)
	}
	return nil
}

func deterministicPkgSuffix(p CanonicalPackage) string {
	seed := strings.Join([]string{p.Name, p.Version, p.Kind, p.PURL, p.SHA256, p.Supplier}, "\x00")
	return sha256Hex([]byte(seed))[:12]
}
