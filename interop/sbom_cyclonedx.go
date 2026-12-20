package interop

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
)

const (
	CycloneDXBOMFormat     = "CycloneDX"
	CycloneDXSpecVersion15 = "1.5"
	CycloneDXSpecVersion16 = "1.6"
)

// CycloneDXBOM models a CycloneDX 1.5 or 1.6 JSON BOM.
type CycloneDXBOM struct {
	SchemaField        string                `json:"$schema,omitempty"`
	BOMFormat          string                `json:"bomFormat"`
	SpecVersion        string                `json:"specVersion"`
	SerialNumber       string                `json:"serialNumber,omitempty"`
	Version            int                   `json:"version,omitempty"`
	Metadata           *CycloneDXMetadata    `json:"metadata,omitempty"`
	Components         []CycloneDXComponent  `json:"components,omitempty"`
	Services           []json.RawMessage     `json:"services,omitempty"`
	ExternalReferences []json.RawMessage     `json:"externalReferences,omitempty"`
	Dependencies       []CycloneDXDependency `json:"dependencies,omitempty"`
	Compositions       []json.RawMessage     `json:"compositions,omitempty"`
	Vulnerabilities    []json.RawMessage     `json:"vulnerabilities,omitempty"`
	Annotations        []json.RawMessage     `json:"annotations,omitempty"`
	Properties         []CycloneDXProperty   `json:"properties,omitempty"`
	Formulation        []json.RawMessage     `json:"formulation,omitempty"`
	Declarations       json.RawMessage       `json:"declarations,omitempty"`
	Definitions        json.RawMessage       `json:"definitions,omitempty"`
	Signature          json.RawMessage       `json:"signature,omitempty"`
}

// CycloneDXMetadata models BOM metadata.
type CycloneDXMetadata struct {
	Timestamp  string              `json:"timestamp,omitempty"`
	Tools      json.RawMessage     `json:"tools,omitempty"`
	Component  *CycloneDXComponent `json:"component,omitempty"`
	Properties []CycloneDXProperty `json:"properties,omitempty"`
}

// CycloneDXOrg models a supplier/manufacturer/author entity.
type CycloneDXOrg struct {
	BOMRef string `json:"bom-ref,omitempty"`
	Name   string `json:"name,omitempty"`
}

// CycloneDXComponent models a CycloneDX component (recursive).
type CycloneDXComponent struct {
	Type               string               `json:"type"`
	BOMRef             string               `json:"bom-ref,omitempty"`
	Group              string               `json:"group,omitempty"`
	Name               string               `json:"name"`
	Version            string               `json:"version,omitempty"`
	Description        string               `json:"description,omitempty"`
	Scope              string               `json:"scope,omitempty"`
	Supplier           *CycloneDXOrg        `json:"supplier,omitempty"`
	Publisher          string               `json:"publisher,omitempty"`
	CPE                string               `json:"cpe,omitempty"`
	PURL               string               `json:"purl,omitempty"`
	Hashes             []CycloneDXHash      `json:"hashes,omitempty"`
	Licenses           []json.RawMessage    `json:"licenses,omitempty"`
	Copyright          string               `json:"copyright,omitempty"`
	ExternalReferences []json.RawMessage    `json:"externalReferences,omitempty"`
	Properties         []CycloneDXProperty  `json:"properties,omitempty"`
	Components         []CycloneDXComponent `json:"components,omitempty"`
}

// CycloneDXHash models a CycloneDX hash entry.
type CycloneDXHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

// CycloneDXProperty models a CycloneDX name/value property entry.
type CycloneDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CycloneDXDependency models a CycloneDX dependency graph edge.
type CycloneDXDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

// DeterministicCycloneDXSerial computes a deterministic RFC 4122 UUID URN
// ("urn:uuid:...") from input provenance fields and specVersion.
func DeterministicCycloneDXSerial(specVersion string, input ProvenanceInput) string {
	att := input.Attestation
	seed := strings.Join([]string{
		"speculum/cyclonedx-serial/v1",
		specVersion,
		att.ArtifactName,
		att.ArtifactSHA256,
		att.SourceRevision,
		att.RecipeDigest,
		att.SignerID,
		att.CreatedAtUTC,
	}, "\x00")
	sum := sha256.Sum256([]byte(seed))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50 // version 5 style bits
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ExportCycloneDX16 builds a CycloneDX 1.6 JSON BOM from Speculum provenance
// and optional extra dependency packages.
func ExportCycloneDX16(input ProvenanceInput, extraPkgs ...CanonicalPackage) (CycloneDXBOM, error) {
	return ExportCycloneDX(CycloneDXSpecVersion16, input, extraPkgs...)
}

// ExportCycloneDX builds a CycloneDX 1.5 or 1.6 JSON BOM from Speculum
// provenance and optional extra dependency packages.
func ExportCycloneDX(specVersion string, input ProvenanceInput, extraPkgs ...CanonicalPackage) (CycloneDXBOM, error) {
	if specVersion != CycloneDXSpecVersion15 && specVersion != CycloneDXSpecVersion16 {
		return CycloneDXBOM{}, wrapUnsupported("CycloneDX specVersion must be 1.5 or 1.6, got %q", specVersion)
	}
	if err := validateProvenanceInput(input); err != nil {
		return CycloneDXBOM{}, err
	}
	att := input.Attestation

	primary := &CycloneDXComponent{
		Type:   "application",
		BOMRef: "speculum-primary-" + att.ArtifactSHA256[:12],
		Name:   att.ArtifactName,
		Hashes: []CycloneDXHash{
			{Alg: "SHA-256", Content: att.ArtifactSHA256},
		},
	}
	if att.BuilderLabel != "" {
		primary.Supplier = &CycloneDXOrg{Name: att.BuilderLabel}
	}

	components := make([]CycloneDXComponent, 0, len(extraPkgs))
	dependsOn := make([]string, 0, len(extraPkgs))
	sortedExtra := sortCanonicalPackages(extraPkgs)
	for i, ep := range sortedExtra {
		if err := validateSBOMPackageEntry(fmt.Sprintf("extra_pkg[%d]", i), ep); err != nil {
			return CycloneDXBOM{}, err
		}
		compType := "library"
		if ep.Kind == "application" || ep.Kind == "file" || ep.Kind == "container" {
			compType = ep.Kind
		}
		ref := ep.ID
		if ref == "" {
			ref = "pkg-" + deterministicPkgSuffix(ep)
		}
		dependsOn = append(dependsOn, ref)

		digests := cloneStringMap(ep.Digests)
		if digests == nil {
			digests = make(map[string]string)
		}
		if ep.SHA256 != "" {
			digests["sha256"] = ep.SHA256
		}
		var hashes []CycloneDXHash
		for _, alg := range sortedMapKeys(digests) {
			hashes = append(hashes, CycloneDXHash{
				Alg:     cdxAlgName(alg),
				Content: digests[alg],
			})
		}
		var sup *CycloneDXOrg
		if ep.Supplier != "" {
			sup = &CycloneDXOrg{Name: ep.Supplier}
		}
		components = append(components, CycloneDXComponent{
			Type:     compType,
			BOMRef:   ref,
			Name:     ep.Name,
			Version:  ep.Version,
			PURL:     ep.PURL,
			Supplier: sup,
			Hashes:   hashes,
		})
	}

	specProps := buildSpeculumPropertiesFromInput(input)
	var props []CycloneDXProperty
	for _, k := range sortedMapKeys(specProps) {
		props = append(props, CycloneDXProperty{Name: k, Value: specProps[k]})
	}

	var deps []CycloneDXDependency
	if len(dependsOn) > 0 {
		deps = []CycloneDXDependency{{Ref: primary.BOMRef, DependsOn: dependsOn}}
	}

	return CycloneDXBOM{
		BOMFormat:    CycloneDXBOMFormat,
		SpecVersion:  specVersion,
		SerialNumber: DeterministicCycloneDXSerial(specVersion, input),
		Version:      1,
		Metadata: &CycloneDXMetadata{
			Timestamp: att.CreatedAtUTC,
			Component: primary,
		},
		Components:   components,
		Dependencies: deps,
		Properties:   props,
	}, nil
}

// ParseCycloneDX strictly parses a CycloneDX 1.5 or 1.6 JSON BOM into CanonicalSBOM.
func ParseCycloneDX(raw []byte) (CanonicalSBOM, error) {
	var bom CycloneDXBOM
	if err := decodeStrictJSON(raw, &bom, true); err != nil {
		return CanonicalSBOM{}, err
	}
	if bom.BOMFormat != CycloneDXBOMFormat {
		return CanonicalSBOM{}, wrapUnsupported("bomFormat must be %q, got %q", CycloneDXBOMFormat, bom.BOMFormat)
	}
	var format SBOMFormat
	switch bom.SpecVersion {
	case CycloneDXSpecVersion15:
		format = SBOMFormatCycloneDX15
	case CycloneDXSpecVersion16:
		format = SBOMFormatCycloneDX16
	default:
		return CanonicalSBOM{}, wrapUnsupported("CycloneDX specVersion must be 1.5 or 1.6, got %q", bom.SpecVersion)
	}
	if bom.SerialNumber != "" {
		if err := validateUUIDURN("cyclonedx.serialNumber", bom.SerialNumber); err != nil {
			return CanonicalSBOM{}, err
		}
	}
	if bom.Version < 0 {
		return CanonicalSBOM{}, wrapInvalid("cyclonedx.version must be >= 0")
	}

	var createdAt string
	var docName string
	props := make(map[string]string)
	seenRefs := make(map[string]struct{})
	pkgs := make([]CanonicalPackage, 0, 1+len(bom.Components))

	if err := collectCycloneDXProps("bom.properties", bom.Properties, props); err != nil {
		return CanonicalSBOM{}, err
	}
	if bom.Metadata != nil {
		if err := validateRFC3339("cyclonedx.metadata.timestamp", bom.Metadata.Timestamp, true); err != nil {
			return CanonicalSBOM{}, err
		}
		createdAt = bom.Metadata.Timestamp
		if err := collectCycloneDXProps("metadata.properties", bom.Metadata.Properties, props); err != nil {
			return CanonicalSBOM{}, err
		}
		if bom.Metadata.Component != nil {
			docName = bom.Metadata.Component.Name
			if err := flattenCycloneDXComponent("metadata.component", *bom.Metadata.Component, true, seenRefs, &pkgs, props); err != nil {
				return CanonicalSBOM{}, err
			}
		}
	}
	for i, c := range bom.Components {
		if err := flattenCycloneDXComponent(fmt.Sprintf("components[%d]", i), c, false, seenRefs, &pkgs, props); err != nil {
			return CanonicalSBOM{}, err
		}
	}
	if len(pkgs) == 0 {
		return CanonicalSBOM{}, wrapMissing("CycloneDX BOM must contain metadata.component or components")
	}
	if len(pkgs) > MaxSBOMElements {
		return CanonicalSBOM{}, wrapInvalid("CycloneDX component count exceeds %d", MaxSBOMElements)
	}
	if docName == "" {
		docName = pkgs[0].Name
	}
	if len(props) == 0 {
		props = nil
	}

	docID := bom.SerialNumber
	if docID == "" {
		docID = docName
	}

	out := CanonicalSBOM{
		Format:       format,
		SpecVersion:  bom.SpecVersion,
		DocumentID:   docID,
		Name:         docName,
		CreatedAtUTC: createdAt,
		Packages:     pkgs,
		Properties:   props,
	}
	if err := finalizeCanonicalSBOM(&out, raw); err != nil {
		return CanonicalSBOM{}, err
	}
	return out, nil
}

func flattenCycloneDXComponent(label string, c CycloneDXComponent, isPrimary bool, seenRefs map[string]struct{}, pkgs *[]CanonicalPackage, props map[string]string) error {
	if len(*pkgs) >= MaxSBOMElements {
		return wrapInvalid("CycloneDX component count exceeds %d", MaxSBOMElements)
	}
	if !isValidCycloneDXComponentType(c.Type) {
		return wrapInvalid("%s has invalid CycloneDX component type %q", label, c.Type)
	}
	if err := validateCleanText(label+".name", c.Name, MaxNameBytes, false); err != nil {
		return err
	}
	if err := validateCleanText(label+".version", c.Version, MaxNameBytes, true); err != nil {
		return err
	}
	if err := validateCleanText(label+".purl", c.PURL, MaxPropertyValueBytes, true); err != nil {
		return err
	}
	if c.BOMRef != "" {
		if err := validateCleanText(label+".bom-ref", c.BOMRef, MaxNameBytes, false); err != nil {
			return err
		}
		if _, dup := seenRefs[c.BOMRef]; dup {
			return wrapInvalid("duplicate CycloneDX bom-ref %q", c.BOMRef)
		}
		seenRefs[c.BOMRef] = struct{}{}
	}
	if err := collectCycloneDXProps(label+".properties", c.Properties, props); err != nil {
		return err
	}

	var digests map[string]string
	if len(c.Hashes) > 0 {
		digests = make(map[string]string, len(c.Hashes))
		for i, h := range c.Hashes {
			normAlg, normHex, err := normalizeDigestEntry(fmt.Sprintf("%s.hashes[%d]", label, i), h.Alg, h.Content)
			if err != nil {
				return err
			}
			if prev, dup := digests[normAlg]; dup && prev != normHex {
				return wrapInvalid("%s has conflicting %s hashes", label, normAlg)
			}
			digests[normAlg] = normHex
		}
	}

	var supplier string
	if c.Supplier != nil {
		if err := validateCleanText(label+".supplier.name", c.Supplier.Name, MaxNameBytes, true); err != nil {
			return err
		}
		supplier = c.Supplier.Name
	}

	fullName := c.Name
	if c.Group != "" {
		if err := validateCleanText(label+".group", c.Group, MaxNameBytes, false); err != nil {
			return err
		}
		fullName = c.Group + "/" + c.Name
	}

	*pkgs = append(*pkgs, CanonicalPackage{
		ID:        c.BOMRef,
		Name:      fullName,
		Version:   c.Version,
		Kind:      c.Type,
		PURL:      c.PURL,
		SHA256:    digests["sha256"],
		Digests:   digests,
		Supplier:  supplier,
		IsPrimary: isPrimary,
	})

	for i, child := range c.Components {
		if err := flattenCycloneDXComponent(fmt.Sprintf("%s.components[%d]", label, i), child, false, seenRefs, pkgs, props); err != nil {
			return err
		}
	}
	return nil
}

func collectCycloneDXProps(label string, items []CycloneDXProperty, dst map[string]string) error {
	seenLocal := make(map[string]struct{})
	for i, p := range items {
		if err := validateCleanText(fmt.Sprintf("%s[%d].name", label, i), p.Name, MaxNameBytes, false); err != nil {
			return err
		}
		if err := validateCleanText(fmt.Sprintf("%s[%d].value", label, i), p.Value, MaxPropertyValueBytes, true); err != nil {
			return err
		}
		if strings.HasPrefix(p.Name, "speculum:") {
			if _, dup := seenLocal[p.Name]; dup {
				return wrapInvalid("%s has duplicate speculum property %q", label, p.Name)
			}
			seenLocal[p.Name] = struct{}{}
			if err := setUniqueSpeculumProp(dst, p.Name, p.Value); err != nil {
				return err
			}
		} else if _, exists := dst[p.Name]; !exists {
			dst[p.Name] = p.Value
		}
	}
	return nil
}

func isValidCycloneDXComponentType(t string) bool {
	switch t {
	case "application", "framework", "library", "container", "platform",
		"operating-system", "device", "device-driver", "firmware", "file",
		"machine-learning-model", "data", "cryptographic-asset":
		return true
	default:
		return false
	}
}

func validateUUIDURN(label, s string) error {
	if err := validateCleanText(label, s, 64, false); err != nil {
		return err
	}
	const prefix = "urn:uuid:"
	if !strings.HasPrefix(s, prefix) {
		return wrapInvalid("%s %q must start with \"urn:uuid:\"", label, s)
	}
	u := strings.TrimPrefix(s, prefix)
	// Standard 8-4-4-4-12 UUID format (36 chars).
	if len(u) != 36 || u[8] != '-' || u[13] != '-' || u[18] != '-' || u[23] != '-' {
		return wrapInvalid("%s %q is not a valid UUID", label, s)
	}
	for i := 0; i < len(u); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := u[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return wrapInvalid("%s %q contains non-hex UUID character", label, s)
		}
	}
	return nil
}

func cdxAlgName(normAlg string) string {
	switch normAlg {
	case "sha256":
		return "SHA-256"
	case "sha384":
		return "SHA-384"
	case "sha512":
		return "SHA-512"
	case "sha1":
		return "SHA-1"
	case "md5":
		return "MD5"
	default:
		return strings.ToUpper(normAlg)
	}
}
