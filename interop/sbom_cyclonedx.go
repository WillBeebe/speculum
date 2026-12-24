package interop

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	interopfari "github.com/WillBeebe/speculum/internal/fari5wave4/interop"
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
	for i, ep := range extraPkgs {
		if err := validateSBOMPackageEntry(fmt.Sprintf("extra_pkg[%d]", i), ep); err != nil {
			return CycloneDXBOM{}, err
		}
	}
	sortedExtra, err := sortCanonicalPackages(extraPkgs)
	if err != nil {
		return CycloneDXBOM{}, err
	}
	for _, ep := range sortedExtra {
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
	uok := utf8.ValidString(bom.BOMFormat) && utf8.ValidString(bom.SpecVersion) && utf8.ValidString(bom.SerialNumber)
	hdr, ferr := interopfari.TryValidateCdxHeader(bom.BOMFormat, bom.SpecVersion, bom.SerialNumber, int64(bom.Version), uok)
	if err := checkInteropResult("cyclonedx", interopfari.InteropErr{Ok: hdr.Ok, Kind: hdr.Kind, Message: hdr.Message}, ferr); err != nil {
		return CanonicalSBOM{}, err
	}
	props := make(map[string]string)
	var createdAt, metaName string
	if err := mergeCDXProps(props, bom.Properties); err != nil {
		return CanonicalSBOM{}, err
	}
	var pkgs []CanonicalPackage
	seenRefs := make(map[string]bool)
	var walk func(c CycloneDXComponent, isPrimary bool) error
	walk = func(c CycloneDXComponent, isPrimary bool) error {
		if len(pkgs) >= MaxSBOMElements {
			return wrapInvalid("CycloneDX component count exceeds %d", MaxSBOMElements)
		}
		var sup string
		if c.Supplier != nil {
			sup = c.Supplier.Name
		}
		cu := utf8.ValidString(c.Type) && utf8.ValidString(c.BOMRef) && utf8.ValidString(c.Group) && utf8.ValidString(c.Name) && utf8.ValidString(c.Version) && utf8.ValidString(c.PURL) && utf8.ValidString(sup)
		cr, cerr := interopfari.TryValidateCdxComponent(c.Type, c.BOMRef, c.Group, c.Name, c.Version, c.PURL, sup, cu)
		if err := checkInteropResult("cyclonedx", interopfari.InteropErr{Ok: cr.Ok, Kind: cr.Kind, Message: cr.Message}, cerr); err != nil {
			return err
		}
		if c.BOMRef != "" {
			if seenRefs[c.BOMRef] {
				return fromInteropErr("invalid", "duplicate CycloneDX bom-ref "+c.BOMRef)
			}
			seenRefs[c.BOMRef] = true
		}
		if err := mergeCDXProps(props, c.Properties); err != nil {
			return err
		}
		kv := make([]interopfari.KVItem, len(c.Hashes))
		for i, h := range c.Hashes {
			kv[i] = interopfari.KVItem{Key: h.Alg, Value: h.Content}
		}
		digs, shaHex, err := parseDigestsKV(kv)
		if err != nil {
			return err
		}
		pkgs = append(pkgs, CanonicalPackage{
			ID: c.BOMRef, Name: cr.FullName, Version: c.Version, Kind: c.Type,
			PURL: c.PURL, SHA256: shaHex, Digests: digs, Supplier: sup, IsPrimary: isPrimary,
		})
		for _, ch := range c.Components {
			if err := walk(ch, false); err != nil {
				return err
			}
		}
		return nil
	}
	if bom.Metadata != nil {
		if err := validateRFC3339("cyclonedx.metadata.timestamp", bom.Metadata.Timestamp, true); err != nil {
			return CanonicalSBOM{}, err
		}
		createdAt = bom.Metadata.Timestamp
		if err := mergeCDXProps(props, bom.Metadata.Properties); err != nil {
			return CanonicalSBOM{}, err
		}
		if bom.Metadata.Component != nil {
			metaName = bom.Metadata.Component.Name
			if err := walk(*bom.Metadata.Component, true); err != nil {
				return CanonicalSBOM{}, err
			}
		}
	}
	for _, c := range bom.Components {
		if err := walk(c, false); err != nil {
			return CanonicalSBOM{}, err
		}
	}
	if len(pkgs) == 0 {
		return CanonicalSBOM{}, wrapMissing("CycloneDX BOM must contain metadata.component or components")
	}
	docName := metaName
	if docName == "" {
		docName = pkgs[0].Name
	}
	docID := bom.SerialNumber
	if docID == "" {
		docID = docName
	}
	out := CanonicalSBOM{
		Format: SBOMFormat(hdr.Format), SpecVersion: bom.SpecVersion, DocumentID: docID,
		Name: docName, CreatedAtUTC: createdAt, Packages: pkgs, Properties: props,
	}
	if err := finalizeCanonicalSBOM(&out, raw); err != nil {
		return CanonicalSBOM{}, err
	}
	return out, nil
}

func mergeCDXProps(props map[string]string, items []CycloneDXProperty) error {
	localSpec := make(map[string]bool)
	for _, p := range items {
		res, err := interopfari.TryValidateCdxProperty(p.Name, p.Value, utf8.ValidString(p.Name) && utf8.ValidString(p.Value))
		if err != nil {
			return wrapInvalid("cyclonedx: %v", err)
		}
		if !res.Ok {
			return fromInteropErr(res.Kind, res.Message)
		}
		if strings.HasPrefix(p.Name, "speculum:") {
			if localSpec[p.Name] {
				return fromInteropErr("invalid", "duplicate speculum property "+p.Name)
			}
			localSpec[p.Name] = true
			if err := recordSpeculumProp(props, p.Name, p.Value); err != nil {
				return err
			}
		} else if _, exists := props[p.Name]; !exists {
			props[p.Name] = p.Value
		}
	}
	return nil
}

func cdxAlgName(normAlg string) string {
	s, err := interopfari.TryCdxAlgName(normAlg)
	if err != nil {
		return strings.ToUpper(normAlg)
	}
	return s
}
