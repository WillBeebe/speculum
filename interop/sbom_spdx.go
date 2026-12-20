package interop

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/WillBeebe/speculum"
)

const (
	SPDX23Version     = "SPDX-2.3"
	SPDXDataLicense   = "CC0-1.0"
	SPDXDocumentID    = "SPDXRef-DOCUMENT"
	SPDX30ContextV300 = "https://spdx.org/rdf/3.0.0/spdx-context.jsonld"
)

// SPDX23Document models an SPDX 2.3 JSON SBOM document.
type SPDX23Document struct {
	SPDXVersion                string               `json:"spdxVersion"`
	DataLicense                string               `json:"dataLicense"`
	SPDXID                     string               `json:"SPDXID"`
	Name                       string               `json:"name"`
	DocumentNamespace          string               `json:"documentNamespace"`
	CreationInfo               SPDX23CreationInfo   `json:"creationInfo"`
	Comment                    string               `json:"comment,omitempty"`
	DocumentDescribes          []string             `json:"documentDescribes,omitempty"`
	Packages                   []SPDX23Package      `json:"packages,omitempty"`
	Files                      []SPDX23File         `json:"files,omitempty"`
	Snippets                   []json.RawMessage    `json:"snippets,omitempty"`
	Relationships              []SPDX23Relationship `json:"relationships,omitempty"`
	Annotations                []SPDX23Annotation   `json:"annotations,omitempty"`
	HasExtractedLicensingInfos []json.RawMessage    `json:"hasExtractedLicensingInfos,omitempty"`
	ExternalDocumentRefs       []json.RawMessage    `json:"externalDocumentRefs,omitempty"`
}

// SPDX23CreationInfo models creationInfo in SPDX 2.3.
type SPDX23CreationInfo struct {
	Created            string   `json:"created"`
	Creators           []string `json:"creators"`
	LicenseListVersion string   `json:"licenseListVersion,omitempty"`
	Comment            string   `json:"comment,omitempty"`
}

// SPDX23Package models a package entry in SPDX 2.3.
type SPDX23Package struct {
	Name                  string              `json:"name"`
	SPDXID                string              `json:"SPDXID"`
	VersionInfo           string              `json:"versionInfo,omitempty"`
	DownloadLocation      string              `json:"downloadLocation,omitempty"`
	FilesAnalyzed         *bool               `json:"filesAnalyzed,omitempty"`
	Supplier              string              `json:"supplier,omitempty"`
	Originator            string              `json:"originator,omitempty"`
	Checksums             []SPDX23Checksum    `json:"checksums,omitempty"`
	ExternalRefs          []SPDX23ExternalRef `json:"externalRefs,omitempty"`
	PrimaryPackagePurpose string              `json:"primaryPackagePurpose,omitempty"`
	LicenseConcluded      string              `json:"licenseConcluded,omitempty"`
	LicenseDeclared       string              `json:"licenseDeclared,omitempty"`
	CopyrightText         string              `json:"copyrightText,omitempty"`
	Description           string              `json:"description,omitempty"`
	Comment               string              `json:"comment,omitempty"`
	Annotations           []SPDX23Annotation  `json:"annotations,omitempty"`
}

// SPDX23File models a file entry in SPDX 2.3.
type SPDX23File struct {
	FileName         string             `json:"fileName"`
	SPDXID           string             `json:"SPDXID"`
	Checksums        []SPDX23Checksum   `json:"checksums,omitempty"`
	FileTypes        []string           `json:"fileTypes,omitempty"`
	LicenseConcluded string             `json:"licenseConcluded,omitempty"`
	CopyrightText    string             `json:"copyrightText,omitempty"`
	Comment          string             `json:"comment,omitempty"`
	Annotations      []SPDX23Annotation `json:"annotations,omitempty"`
}

// SPDX23Checksum models an SPDX 2.3 checksum entry.
type SPDX23Checksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

// SPDX23ExternalRef models an SPDX 2.3 external reference (e.g. PURL).
type SPDX23ExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
	Comment           string `json:"comment,omitempty"`
}

// SPDX23Relationship models an SPDX 2.3 relationship entry.
type SPDX23Relationship struct {
	SpdxElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSpdxElement string `json:"relatedSpdxElement"`
	Comment            string `json:"comment,omitempty"`
}

// SPDX23Annotation models an SPDX 2.3 annotation entry.
type SPDX23Annotation struct {
	Annotator      string `json:"annotator"`
	AnnotationDate string `json:"annotationDate"`
	AnnotationType string `json:"annotationType"`
	Comment        string `json:"comment"`
}

// SPDX30Document models an SPDX 3.0 JSON-LD document.
type SPDX30Document struct {
	Context json.RawMessage `json:"@context"`
	Graph   []SPDX30Element `json:"@graph"`
}

// SPDX30CreationInfo models an SPDX 3.0 CreationInfo node or inline struct.
type SPDX30CreationInfo struct {
	Type               string   `json:"type,omitempty"`
	AtType             string   `json:"@type,omitempty"`
	ID                 string   `json:"@id,omitempty"`
	SpdxID             string   `json:"spdxId,omitempty"`
	SpecVersion        string   `json:"specVersion"`
	Created            string   `json:"created"`
	CreatedBy          []string `json:"createdBy"`
	CreatedUsing       []string `json:"createdUsing,omitempty"`
	ProfileConformance []string `json:"profileConformance,omitempty"`
	Comment            string   `json:"comment,omitempty"`
}

// SPDX30IntegrityMethod models an SPDX 3.0 verifiedUsing Hash entry.
type SPDX30IntegrityMethod struct {
	Type      string `json:"type,omitempty"`
	AtType    string `json:"@type,omitempty"`
	Algorithm string `json:"algorithm"`
	HashValue string `json:"hashValue"`
	Comment   string `json:"comment,omitempty"`
}

// SPDX30ExternalIdentifier models an SPDX 3.0 externalIdentifier entry.
type SPDX30ExternalIdentifier struct {
	Type                   string   `json:"type,omitempty"`
	AtType                 string   `json:"@type,omitempty"`
	ExternalIdentifierType string   `json:"externalIdentifierType"`
	Identifier             string   `json:"identifier"`
	IdentifierLocator      []string `json:"identifierLocator,omitempty"`
	IssuingAuthority       string   `json:"issuingAuthority,omitempty"`
	Comment                string   `json:"comment,omitempty"`
}

// SPDX30Element models a node in an SPDX 3.0 JSON-LD @graph.
type SPDX30Element struct {
	Type                   string                     `json:"type,omitempty"`
	AtType                 string                     `json:"@type,omitempty"`
	SpdxID                 string                     `json:"spdxId,omitempty"`
	AtID                   string                     `json:"@id,omitempty"`
	CreationInfo           json.RawMessage            `json:"creationInfo,omitempty"`
	SpecVersion            string                     `json:"specVersion,omitempty"`
	Created                string                     `json:"created,omitempty"`
	CreatedBy              []string                   `json:"createdBy,omitempty"`
	CreatedUsing           []string                   `json:"createdUsing,omitempty"`
	ProfileConformance     []string                   `json:"profileConformance,omitempty"`
	DataLicense            string                     `json:"dataLicense,omitempty"`
	Name                   string                     `json:"name,omitempty"`
	Summary                string                     `json:"summary,omitempty"`
	Description            string                     `json:"description,omitempty"`
	Comment                string                     `json:"comment,omitempty"`
	RootElement            []string                   `json:"rootElement,omitempty"`
	Element                []string                   `json:"element,omitempty"`
	VerifiedUsing          []SPDX30IntegrityMethod    `json:"verifiedUsing,omitempty"`
	ExternalIdentifier     []SPDX30ExternalIdentifier `json:"externalIdentifier,omitempty"`
	SoftwarePackageVersion string                     `json:"software_packageVersion,omitempty"`
	PackageVersion         string                     `json:"packageVersion,omitempty"`
	SoftwarePackageURL     string                     `json:"software_packageUrl,omitempty"`
	PackageURL             string                     `json:"packageUrl,omitempty"`
	SoftwarePrimaryPurpose string                     `json:"software_primaryPurpose,omitempty"`
	PrimaryPurpose         string                     `json:"primaryPurpose,omitempty"`
	SoftwareDownloadLoc    string                     `json:"software_downloadLocation,omitempty"`
	SuppliedBy             string                     `json:"suppliedBy,omitempty"`
	From                   string                     `json:"from,omitempty"`
	To                     []string                   `json:"to,omitempty"`
	RelationshipType       string                     `json:"relationshipType,omitempty"`
}

// ExportSPDX23 builds a valid SPDX 2.3 JSON document from Speculum provenance
// and optional additional packages.
func ExportSPDX23(input ProvenanceInput, extraPkgs ...CanonicalPackage) (SPDX23Document, error) {
	if err := validateProvenanceInput(input); err != nil {
		return SPDX23Document{}, err
	}
	att := input.Attestation
	filesAnalyzed := false

	primary := SPDX23Package{
		Name:                  att.ArtifactName,
		SPDXID:                "SPDXRef-Package-primary",
		DownloadLocation:      "NOASSERTION",
		FilesAnalyzed:         &filesAnalyzed,
		PrimaryPackagePurpose: "APPLICATION",
		Checksums: []SPDX23Checksum{
			{Algorithm: "SHA256", ChecksumValue: att.ArtifactSHA256},
		},
	}
	if att.BuilderLabel != "" {
		primary.Supplier = "Organization: " + att.BuilderLabel
	}

	pkgs := make([]SPDX23Package, 0, 1+len(extraPkgs))
	pkgs = append(pkgs, primary)
	sortedExtra := sortCanonicalPackages(extraPkgs)
	for i, ep := range sortedExtra {
		if err := validateSBOMPackageEntry(fmt.Sprintf("extra_pkg[%d]", i), ep); err != nil {
			return SPDX23Document{}, err
		}
		spdxID := ep.ID
		if spdxID == "" || !strings.HasPrefix(spdxID, "SPDXRef-") {
			spdxID = "SPDXRef-Package-" + deterministicPkgSuffix(ep)
		}
		pkg := SPDX23Package{
			Name:             ep.Name,
			SPDXID:           spdxID,
			VersionInfo:      ep.Version,
			DownloadLocation: "NOASSERTION",
			FilesAnalyzed:    &filesAnalyzed,
			Supplier:         ep.Supplier,
		}
		if ep.PURL != "" {
			pkg.ExternalRefs = append(pkg.ExternalRefs, SPDX23ExternalRef{
				ReferenceCategory: "PACKAGE-MANAGER",
				ReferenceType:     "purl",
				ReferenceLocator:  ep.PURL,
			})
		}
		digests := cloneStringMap(ep.Digests)
		if digests == nil {
			digests = make(map[string]string)
		}
		if ep.SHA256 != "" {
			digests["sha256"] = ep.SHA256
		}
		for _, alg := range sortedMapKeys(digests) {
			pkg.Checksums = append(pkg.Checksums, SPDX23Checksum{
				Algorithm:     spdx23AlgName(alg),
				ChecksumValue: digests[alg],
			})
		}
		pkgs = append(pkgs, pkg)
	}

	props := buildSpeculumPropertiesFromInput(input)
	var annotations []SPDX23Annotation
	for _, k := range sortedMapKeys(props) {
		annotations = append(annotations, SPDX23Annotation{
			Annotator:      "Tool: speculum-interop/1.0",
			AnnotationDate: att.CreatedAtUTC,
			AnnotationType: "OTHER",
			Comment:        k + "=" + props[k],
		})
	}

	docNS := fmt.Sprintf("https://catena.dev/speculum/spdx/%s/%s", att.ArtifactSHA256[:16], att.SignerID[:16])
	return SPDX23Document{
		SPDXVersion:       SPDX23Version,
		DataLicense:       SPDXDataLicense,
		SPDXID:            SPDXDocumentID,
		Name:              att.ArtifactName,
		DocumentNamespace: docNS,
		CreationInfo: SPDX23CreationInfo{
			Created:  att.CreatedAtUTC,
			Creators: []string{"Tool: speculum-interop/1.0", "Person: " + att.SignerID},
		},
		DocumentDescribes: []string{"SPDXRef-Package-primary"},
		Packages:          pkgs,
		Annotations:       annotations,
	}, nil
}

// ParseSPDX23 strictly parses an SPDX 2.3 JSON document into a CanonicalSBOM.
func ParseSPDX23(raw []byte) (CanonicalSBOM, error) {
	var doc SPDX23Document
	if err := decodeStrictJSON(raw, &doc, true); err != nil {
		return CanonicalSBOM{}, err
	}
	if doc.SPDXVersion != SPDX23Version {
		return CanonicalSBOM{}, wrapUnsupported("spdxVersion must be %q, got %q", SPDX23Version, doc.SPDXVersion)
	}
	if doc.DataLicense != SPDXDataLicense {
		return CanonicalSBOM{}, wrapInvalid("SPDX 2.3 dataLicense must be %q, got %q", SPDXDataLicense, doc.DataLicense)
	}
	if doc.SPDXID != SPDXDocumentID {
		return CanonicalSBOM{}, wrapInvalid("SPDX 2.3 root SPDXID must be %q, got %q", SPDXDocumentID, doc.SPDXID)
	}
	if err := validateCleanText("spdx.name", doc.Name, MaxNameBytes, false); err != nil {
		return CanonicalSBOM{}, err
	}
	if err := validateCleanText("spdx.documentNamespace", doc.DocumentNamespace, MaxNameBytes, false); err != nil {
		return CanonicalSBOM{}, err
	}
	if err := validateRFC3339("spdx.creationInfo.created", doc.CreationInfo.Created, false); err != nil {
		return CanonicalSBOM{}, err
	}
	if len(doc.CreationInfo.Creators) == 0 {
		return CanonicalSBOM{}, wrapMissing("spdx.creationInfo.creators must not be empty")
	}
	for i, c := range doc.CreationInfo.Creators {
		if err := validateCleanText(fmt.Sprintf("spdx.creationInfo.creators[%d]", i), c, MaxNameBytes, false); err != nil {
			return CanonicalSBOM{}, err
		}
	}
	if len(doc.Packages) == 0 && len(doc.Files) == 0 {
		return CanonicalSBOM{}, wrapMissing("SPDX 2.3 document must contain at least one package or file")
	}
	if len(doc.Packages)+len(doc.Files) > MaxSBOMElements {
		return CanonicalSBOM{}, wrapInvalid("SPDX 2.3 element count exceeds %d", MaxSBOMElements)
	}

	seenIDs := map[string]struct{}{doc.SPDXID: {}}
	describesSet := make(map[string]struct{}, len(doc.DocumentDescribes))
	for _, id := range doc.DocumentDescribes {
		describesSet[id] = struct{}{}
	}
	primaryAssigned := false
	pkgs := make([]CanonicalPackage, 0, len(doc.Packages)+len(doc.Files))
	props := make(map[string]string)

	if err := collectSPDX23Annotations(doc.Annotations, props); err != nil {
		return CanonicalSBOM{}, err
	}

	for i, p := range doc.Packages {
		label := fmt.Sprintf("spdx.packages[%d]", i)
		if err := validateCleanText(label+".name", p.Name, MaxNameBytes, false); err != nil {
			return CanonicalSBOM{}, err
		}
		if err := validateSPDXID(label+".SPDXID", p.SPDXID, seenIDs); err != nil {
			return CanonicalSBOM{}, err
		}
		if err := validateCleanText(label+".versionInfo", p.VersionInfo, MaxNameBytes, true); err != nil {
			return CanonicalSBOM{}, err
		}
		if err := validateCleanText(label+".supplier", p.Supplier, MaxNameBytes, true); err != nil {
			return CanonicalSBOM{}, err
		}
		digests, err := parseSPDX23Checksums(label, p.Checksums)
		if err != nil {
			return CanonicalSBOM{}, err
		}
		var purl string
		for j, ref := range p.ExternalRefs {
			if err := validateCleanText(fmt.Sprintf("%s.externalRefs[%d].referenceType", label, j), ref.ReferenceType, MaxNameBytes, false); err != nil {
				return CanonicalSBOM{}, err
			}
			if err := validateCleanText(fmt.Sprintf("%s.externalRefs[%d].referenceLocator", label, j), ref.ReferenceLocator, MaxPropertyValueBytes, false); err != nil {
				return CanonicalSBOM{}, err
			}
			if ref.ReferenceType == "purl" && purl == "" {
				purl = ref.ReferenceLocator
			} else if strings.HasPrefix(ref.ReferenceType, "speculum:") {
				if err := setUniqueSpeculumProp(props, ref.ReferenceType, ref.ReferenceLocator); err != nil {
					return CanonicalSBOM{}, err
				}
			}
		}
		if err := collectSPDX23Annotations(p.Annotations, props); err != nil {
			return CanonicalSBOM{}, err
		}
		_, isDescribed := describesSet[p.SPDXID]
		isPrimary := !primaryAssigned && (isDescribed || len(describesSet) == 0 && i == 0)
		if isPrimary {
			primaryAssigned = true
		}
		pkgs = append(pkgs, CanonicalPackage{
			ID:        p.SPDXID,
			Name:      p.Name,
			Version:   p.VersionInfo,
			Kind:      "package",
			PURL:      purl,
			SHA256:    digests["sha256"],
			Digests:   digests,
			Supplier:  p.Supplier,
			IsPrimary: isPrimary,
		})
	}

	for i, f := range doc.Files {
		label := fmt.Sprintf("spdx.files[%d]", i)
		if err := validateCleanText(label+".fileName", f.FileName, MaxNameBytes, false); err != nil {
			return CanonicalSBOM{}, err
		}
		if err := validateSPDXID(label+".SPDXID", f.SPDXID, seenIDs); err != nil {
			return CanonicalSBOM{}, err
		}
		digests, err := parseSPDX23Checksums(label, f.Checksums)
		if err != nil {
			return CanonicalSBOM{}, err
		}
		if err := collectSPDX23Annotations(f.Annotations, props); err != nil {
			return CanonicalSBOM{}, err
		}
		_, isDescribed := describesSet[f.SPDXID]
		isPrimary := !primaryAssigned && isDescribed
		if isPrimary {
			primaryAssigned = true
		}
		pkgs = append(pkgs, CanonicalPackage{
			ID:        f.SPDXID,
			Name:      f.FileName,
			Kind:      "file",
			SHA256:    digests["sha256"],
			Digests:   digests,
			IsPrimary: isPrimary,
		})
	}

	if len(props) == 0 {
		props = nil
	}
	out := CanonicalSBOM{
		Format:       SBOMFormatSPDX23,
		SpecVersion:  doc.SPDXVersion,
		DocumentID:   doc.DocumentNamespace,
		Name:         doc.Name,
		CreatedAtUTC: doc.CreationInfo.Created,
		Packages:     pkgs,
		Properties:   props,
	}
	if err := finalizeCanonicalSBOM(&out, raw); err != nil {
		return CanonicalSBOM{}, err
	}
	return out, nil
}

// ExportSPDX30 builds a valid SPDX 3.0 JSON-LD document from Speculum
// provenance and optional additional packages.
func ExportSPDX30(input ProvenanceInput, extraPkgs ...CanonicalPackage) (SPDX30Document, error) {
	if err := validateProvenanceInput(input); err != nil {
		return SPDX30Document{}, err
	}
	att := input.Attestation
	ciID := "_:creationinfo_0"
	ciRaw, err := canonicalJSON(ciID)
	if err != nil {
		return SPDX30Document{}, err
	}

	pkgBase := fmt.Sprintf("https://catena.dev/speculum/spdx3/pkg/%s/%s", att.ArtifactSHA256[:16], att.SignerID[:16])
	primaryID := pkgBase + "/primary"
	docID := fmt.Sprintf("https://catena.dev/speculum/spdx3/doc/%s/%s", att.ArtifactSHA256[:16], att.SignerID[:16])

	elementIDs := []string{primaryID}
	pkgElements := make([]SPDX30Element, 0, 1+len(extraPkgs))
	pkgElements = append(pkgElements, SPDX30Element{
		Type:                   "software_Package",
		SpdxID:                 primaryID,
		CreationInfo:           json.RawMessage(ciRaw),
		Name:                   att.ArtifactName,
		SoftwarePrimaryPurpose: "application",
		VerifiedUsing: []SPDX30IntegrityMethod{
			{Type: "Hash", Algorithm: "sha256", HashValue: att.ArtifactSHA256},
		},
	})

	sortedExtra := sortCanonicalPackages(extraPkgs)
	for i, ep := range sortedExtra {
		if err := validateSBOMPackageEntry(fmt.Sprintf("extra_pkg[%d]", i), ep); err != nil {
			return SPDX30Document{}, err
		}
		elID := ep.ID
		if elID == "" {
			elID = fmt.Sprintf("%s/dep-%s", pkgBase, deterministicPkgSuffix(ep))
		}
		elementIDs = append(elementIDs, elID)
		var hashes []SPDX30IntegrityMethod
		digests := cloneStringMap(ep.Digests)
		if digests == nil {
			digests = make(map[string]string)
		}
		if ep.SHA256 != "" {
			digests["sha256"] = ep.SHA256
		}
		for _, alg := range sortedMapKeys(digests) {
			hashes = append(hashes, SPDX30IntegrityMethod{
				Type:      "Hash",
				Algorithm: alg,
				HashValue: digests[alg],
			})
		}
		pkgElements = append(pkgElements, SPDX30Element{
			Type:                   "software_Package",
			SpdxID:                 elID,
			CreationInfo:           json.RawMessage(ciRaw),
			Name:                   ep.Name,
			SoftwarePackageVersion: ep.Version,
			SoftwarePackageURL:     ep.PURL,
			SuppliedBy:             ep.Supplier,
			VerifiedUsing:          hashes,
		})
	}

	props := buildSpeculumPropertiesFromInput(input)
	var extIDs []SPDX30ExternalIdentifier
	for _, k := range sortedMapKeys(props) {
		extIDs = append(extIDs, SPDX30ExternalIdentifier{
			Type:                   "ExternalIdentifier",
			ExternalIdentifierType: "other",
			Identifier:             k + "=" + props[k],
		})
	}

	ctxRaw, _ := canonicalJSON(SPDX30ContextV300)
	graph := make([]SPDX30Element, 0, 2+len(pkgElements))
	graph = append(graph, SPDX30Element{
		Type:               "CreationInfo",
		AtID:               ciID,
		SpecVersion:        "3.0.0",
		Created:            att.CreatedAtUTC,
		CreatedBy:          []string{SpeculumBuilderPrefix + att.SignerID},
		ProfileConformance: []string{"core", "software"},
	})
	graph = append(graph, SPDX30Element{
		Type:               "SpdxDocument",
		SpdxID:             docID,
		CreationInfo:       json.RawMessage(ciRaw),
		Name:               att.ArtifactName,
		DataLicense:        SPDXDataLicense,
		RootElement:        []string{primaryID},
		Element:            elementIDs,
		ExternalIdentifier: extIDs,
	})
	graph = append(graph, pkgElements...)

	return SPDX30Document{
		Context: json.RawMessage(ctxRaw),
		Graph:   graph,
	}, nil
}

// ParseSPDX30 strictly parses an SPDX 3.0 JSON-LD document into CanonicalSBOM.
func ParseSPDX30(raw []byte) (CanonicalSBOM, error) {
	var topKeys map[string]json.RawMessage
	if err := decodeStrictJSON(raw, &topKeys, false); err != nil {
		return CanonicalSBOM{}, err
	}
	for k := range topKeys {
		if k != "@context" && k != "@graph" {
			return CanonicalSBOM{}, wrapMalformedJSON("unexpected top-level key %q in SPDX 3.0 JSON-LD document", k)
		}
	}
	var doc SPDX30Document
	if err := decodeStrictJSON(raw, &doc, false); err != nil {
		return CanonicalSBOM{}, err
	}
	if err := validateSPDX30Context(doc.Context); err != nil {
		return CanonicalSBOM{}, err
	}
	if len(doc.Graph) == 0 {
		return CanonicalSBOM{}, wrapMissing("SPDX 3.0 @graph must not be empty")
	}
	if len(doc.Graph) > MaxSBOMElements {
		return CanonicalSBOM{}, wrapInvalid("SPDX 3.0 @graph exceeds %d elements", MaxSBOMElements)
	}

	creationInfos := make(map[string]SPDX30CreationInfo)
	seenElementIDs := make(map[string]struct{})

	// First pass: index CreationInfo nodes and check element ID uniqueness.
	for i, el := range doc.Graph {
		elType := firstNonEmpty(el.Type, el.AtType)
		if elType == "" {
			return CanonicalSBOM{}, wrapMissing("SPDX 3.0 @graph[%d] missing type/@type", i)
		}
		elID := firstNonEmpty(el.SpdxID, el.AtID)
		if elID != "" {
			if err := validateCleanText(fmt.Sprintf("spdx3.@graph[%d].id", i), elID, MaxNameBytes, false); err != nil {
				return CanonicalSBOM{}, err
			}
			if _, dup := seenElementIDs[elID]; dup {
				return CanonicalSBOM{}, wrapInvalid("duplicate SPDX 3.0 element ID %q", elID)
			}
			seenElementIDs[elID] = struct{}{}
		}
		if elType == "CreationInfo" {
			if elID == "" {
				return CanonicalSBOM{}, wrapMissing("SPDX 3.0 CreationInfo node at @graph[%d] missing @id/spdxId", i)
			}
			ci := SPDX30CreationInfo{
				Type:               el.Type,
				AtType:             el.AtType,
				ID:                 el.AtID,
				SpdxID:             el.SpdxID,
				SpecVersion:        el.SpecVersion,
				Created:            el.Created,
				CreatedBy:          el.CreatedBy,
				CreatedUsing:       el.CreatedUsing,
				ProfileConformance: el.ProfileConformance,
			}
			if err := validateSPDX30CreationInfo(fmt.Sprintf("spdx3.@graph[%d]", i), ci); err != nil {
				return CanonicalSBOM{}, err
			}
			creationInfos[elID] = ci
		}
	}

	var docElem *SPDX30Element
	var docCreatedAt string
	var docSpecVersion string
	rootSet := make(map[string]struct{})
	props := make(map[string]string)

	for i := range doc.Graph {
		el := &doc.Graph[i]
		elType := firstNonEmpty(el.Type, el.AtType)
		if elType == "CreationInfo" {
			continue
		}
		ci, err := resolveSPDX30CreationInfo(fmt.Sprintf("spdx3.@graph[%d]", i), el.CreationInfo, creationInfos)
		if err != nil {
			return CanonicalSBOM{}, err
		}
		if elType == "SpdxDocument" {
			if docElem != nil {
				return CanonicalSBOM{}, wrapInvalid("SPDX 3.0 @graph contains multiple SpdxDocument elements")
			}
			elID := firstNonEmpty(el.SpdxID, el.AtID)
			if elID == "" {
				return CanonicalSBOM{}, wrapMissing("SPDX 3.0 SpdxDocument missing spdxId/@id")
			}
			docElem = el
			docCreatedAt = ci.Created
			docSpecVersion = ci.SpecVersion
			for _, r := range el.RootElement {
				rootSet[r] = struct{}{}
			}
			if err := collectSPDX30SpeculumProps(el, props); err != nil {
				return CanonicalSBOM{}, err
			}
		}
	}

	if docElem == nil {
		return CanonicalSBOM{}, wrapMissing("SPDX 3.0 @graph missing SpdxDocument element")
	}

	pkgs := make([]CanonicalPackage, 0)
	primaryAssigned := false

	for i := range doc.Graph {
		el := &doc.Graph[i]
		elType := firstNonEmpty(el.Type, el.AtType)
		kind, isPkg := spdx30PackageKind(elType)
		if !isPkg {
			continue
		}
		label := fmt.Sprintf("spdx3.@graph[%d]", i)
		elID := firstNonEmpty(el.SpdxID, el.AtID)
		if elID == "" {
			return CanonicalSBOM{}, wrapMissing("%s missing spdxId/@id", label)
		}
		if err := validateCleanText(label+".name", el.Name, MaxNameBytes, false); err != nil {
			return CanonicalSBOM{}, err
		}
		version := firstNonEmpty(el.SoftwarePackageVersion, el.PackageVersion)
		if err := validateCleanText(label+".version", version, MaxNameBytes, true); err != nil {
			return CanonicalSBOM{}, err
		}
		purl := firstNonEmpty(el.SoftwarePackageURL, el.PackageURL)
		if err := validateCleanText(label+".purl", purl, MaxPropertyValueBytes, true); err != nil {
			return CanonicalSBOM{}, err
		}
		if err := validateCleanText(label+".suppliedBy", el.SuppliedBy, MaxNameBytes, true); err != nil {
			return CanonicalSBOM{}, err
		}
		digests, err := parseSPDX30Hashes(label, el.VerifiedUsing)
		if err != nil {
			return CanonicalSBOM{}, err
		}
		if err := collectSPDX30SpeculumProps(el, props); err != nil {
			return CanonicalSBOM{}, err
		}
		_, inRoot := rootSet[elID]
		isPrimary := !primaryAssigned && (inRoot || len(rootSet) == 0 && len(pkgs) == 0)
		if isPrimary {
			primaryAssigned = true
		}
		pkgs = append(pkgs, CanonicalPackage{
			ID:        elID,
			Name:      el.Name,
			Version:   version,
			Kind:      kind,
			PURL:      purl,
			SHA256:    digests["sha256"],
			Digests:   digests,
			Supplier:  el.SuppliedBy,
			IsPrimary: isPrimary,
		})
	}

	if len(pkgs) == 0 {
		return CanonicalSBOM{}, wrapMissing("SPDX 3.0 @graph must contain at least one Package or File element")
	}
	if len(props) == 0 {
		props = nil
	}

	docID := firstNonEmpty(docElem.SpdxID, docElem.AtID)
	out := CanonicalSBOM{
		Format:       SBOMFormatSPDX30,
		SpecVersion:  docSpecVersion,
		DocumentID:   docID,
		Name:         docElem.Name,
		CreatedAtUTC: docCreatedAt,
		Packages:     pkgs,
		Properties:   props,
	}
	if err := finalizeCanonicalSBOM(&out, raw); err != nil {
		return CanonicalSBOM{}, err
	}
	return out, nil
}

func validateSPDXID(label, id string, seen map[string]struct{}) error {
	if err := validateCleanText(label, id, MaxNameBytes, false); err != nil {
		return err
	}
	if !strings.HasPrefix(id, "SPDXRef-") {
		return wrapInvalid("%s %q must start with \"SPDXRef-\"", label, id)
	}
	if _, dup := seen[id]; dup {
		return wrapInvalid("duplicate SPDXID %q", id)
	}
	seen[id] = struct{}{}
	return nil
}

func parseSPDX23Checksums(label string, checksums []SPDX23Checksum) (map[string]string, error) {
	if len(checksums) == 0 {
		return nil, nil
	}
	digests := make(map[string]string, len(checksums))
	for j, cs := range checksums {
		normAlg, normHex, err := normalizeDigestEntry(fmt.Sprintf("%s.checksums[%d]", label, j), cs.Algorithm, cs.ChecksumValue)
		if err != nil {
			return nil, err
		}
		if prev, dup := digests[normAlg]; dup && prev != normHex {
			return nil, wrapInvalid("%s has conflicting %s checksums", label, normAlg)
		}
		digests[normAlg] = normHex
	}
	return digests, nil
}

func collectSPDX23Annotations(anns []SPDX23Annotation, props map[string]string) error {
	for i, a := range anns {
		if err := validateRFC3339(fmt.Sprintf("annotation[%d].annotationDate", i), a.AnnotationDate, true); err != nil {
			return err
		}
		if err := validateCleanText(fmt.Sprintf("annotation[%d].comment", i), a.Comment, MaxPropertyValueBytes, true); err != nil {
			return err
		}
		if strings.HasPrefix(a.Comment, "speculum:") {
			k, v, ok := strings.Cut(a.Comment, "=")
			if !ok {
				return wrapInvalid("speculum annotation %q must have format speculum:<key>=<value>", a.Comment)
			}
			if err := setUniqueSpeculumProp(props, k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func setUniqueSpeculumProp(props map[string]string, key, val string) error {
	if err := validateCleanText("speculum_property.key", key, speculum.MaxLabelBytes, false); err != nil {
		return err
	}
	if err := validateCleanText("speculum_property.value", val, MaxPropertyValueBytes, true); err != nil {
		return err
	}
	if prev, exists := props[key]; exists {
		if prev != val {
			return wrapInvalid("conflicting duplicate property %q", key)
		}
		return wrapInvalid("duplicate property %q", key)
	}
	props[key] = val
	return nil
}

func spdx23AlgName(normAlg string) string {
	switch normAlg {
	case "sha256":
		return "SHA256"
	case "sha384":
		return "SHA384"
	case "sha512":
		return "SHA512"
	case "sha1":
		return "SHA1"
	case "md5":
		return "MD5"
	default:
		return strings.ToUpper(normAlg)
	}
}

func validateSPDX30Context(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return wrapMissing("SPDX 3.0 @context is required")
	}
	var ctxStr string
	if err := json.Unmarshal(trimmed, &ctxStr); err == nil {
		if !isSPDX30ContextURL(ctxStr) {
			return wrapUnsupported("unsupported SPDX 3.0 @context %q", ctxStr)
		}
		return nil
	}
	var ctxArr []any
	if err := json.Unmarshal(trimmed, &ctxArr); err == nil {
		for _, item := range ctxArr {
			if s, ok := item.(string); ok && isSPDX30ContextURL(s) {
				return nil
			}
		}
		return wrapUnsupported("SPDX 3.0 @context array does not reference spdx.org/rdf/3.0")
	}
	return wrapInvalid("SPDX 3.0 @context must be a string or array")
}

func isSPDX30ContextURL(s string) bool {
	return strings.HasPrefix(s, "https://spdx.org/rdf/3.0") || strings.HasPrefix(s, "http://spdx.org/rdf/3.0")
}

func validateSPDX30CreationInfo(label string, ci SPDX30CreationInfo) error {
	if !strings.HasPrefix(ci.SpecVersion, "3.0") {
		return wrapUnsupported("%s specVersion must start with \"3.0\", got %q", label, ci.SpecVersion)
	}
	if err := validateRFC3339(label+".created", ci.Created, false); err != nil {
		return err
	}
	if len(ci.CreatedBy) == 0 {
		return wrapMissing("%s.createdBy must not be empty", label)
	}
	for i, c := range ci.CreatedBy {
		if err := validateCleanText(fmt.Sprintf("%s.createdBy[%d]", label, i), c, MaxNameBytes, false); err != nil {
			return err
		}
	}
	return nil
}

func resolveSPDX30CreationInfo(label string, raw json.RawMessage, refs map[string]SPDX30CreationInfo) (SPDX30CreationInfo, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return SPDX30CreationInfo{}, wrapMissing("%s.creationInfo is required", label)
	}
	if trimmed[0] == '"' {
		var refID string
		if err := json.Unmarshal(trimmed, &refID); err != nil {
			return SPDX30CreationInfo{}, wrapMalformedJSON("%s.creationInfo: %v", label, err)
		}
		ci, ok := refs[refID]
		if !ok {
			return SPDX30CreationInfo{}, wrapMissing("%s.creationInfo reference %q not found in @graph", label, refID)
		}
		return ci, nil
	}
	var inline SPDX30CreationInfo
	if err := decodeStrictJSON(trimmed, &inline, true); err != nil {
		return SPDX30CreationInfo{}, err
	}
	if err := validateSPDX30CreationInfo(label+".creationInfo", inline); err != nil {
		return SPDX30CreationInfo{}, err
	}
	return inline, nil
}

func spdx30PackageKind(t string) (string, bool) {
	switch t {
	case "software_Package", "Package", "software:Package":
		return "package", true
	case "software_File", "File", "software:File":
		return "file", true
	default:
		return "", false
	}
}

func parseSPDX30Hashes(label string, methods []SPDX30IntegrityMethod) (map[string]string, error) {
	if len(methods) == 0 {
		return nil, nil
	}
	digests := make(map[string]string, len(methods))
	for j, m := range methods {
		t := firstNonEmpty(m.Type, m.AtType)
		if t != "" && t != "Hash" && t != "IntegrityMethod" {
			continue
		}
		normAlg, normHex, err := normalizeDigestEntry(fmt.Sprintf("%s.verifiedUsing[%d]", label, j), m.Algorithm, m.HashValue)
		if err != nil {
			return nil, err
		}
		if prev, dup := digests[normAlg]; dup && prev != normHex {
			return nil, wrapInvalid("%s has conflicting %s digests", label, normAlg)
		}
		digests[normAlg] = normHex
	}
	return digests, nil
}

func collectSPDX30SpeculumProps(el *SPDX30Element, props map[string]string) error {
	for _, eid := range el.ExternalIdentifier {
		if err := validateCleanText("externalIdentifier.identifier", eid.Identifier, MaxPropertyValueBytes, true); err != nil {
			return err
		}
		if strings.HasPrefix(eid.Identifier, "speculum:") {
			k, v, ok := strings.Cut(eid.Identifier, "=")
			if !ok {
				return wrapInvalid("speculum externalIdentifier %q must have format speculum:<key>=<value>", eid.Identifier)
			}
			if err := setUniqueSpeculumProp(props, k, v); err != nil {
				return err
			}
		}
	}
	if el.Comment != "" {
		for _, line := range strings.Split(el.Comment, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "speculum:") {
				k, v, ok := strings.Cut(line, "=")
				if !ok {
					return wrapInvalid("speculum comment line %q must have format speculum:<key>=<value>", line)
				}
				if err := setUniqueSpeculumProp(props, k, v); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
