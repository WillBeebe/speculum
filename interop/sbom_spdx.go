package interop

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	interopfari "github.com/WillBeebe/speculum/internal/fari5wave4/interop"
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
	for i, ep := range extraPkgs {
		if err := validateSBOMPackageEntry(fmt.Sprintf("extra_pkg[%d]", i), ep); err != nil {
			return SPDX23Document{}, err
		}
	}
	sortedExtra, err := sortCanonicalPackages(extraPkgs)
	if err != nil {
		return SPDX23Document{}, err
	}
	for _, ep := range sortedExtra {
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
	if len(doc.Packages)+len(doc.Files) > MaxSBOMElements {
		return CanonicalSBOM{}, wrapInvalid("SPDX 2.3 element count exceeds %d", MaxSBOMElements)
	}
	createdErr := validateRFC3339("spdx.creationInfo.created", doc.CreationInfo.Created, false)
	uok := utf8.ValidString(doc.SPDXVersion) && utf8.ValidString(doc.DataLicense) && utf8.ValidString(doc.SPDXID) && utf8.ValidString(doc.Name) && utf8.ValidString(doc.DocumentNamespace)
	hdr, ferr := interopfari.TryValidateSpdx23Header(doc.SPDXVersion, doc.DataLicense, doc.SPDXID, doc.Name, doc.DocumentNamespace, createdErr == nil, uint64(len(doc.CreationInfo.Creators)), uok)
	if ferr != nil {
		return CanonicalSBOM{}, wrapInvalid("spdx23: %v", ferr)
	}
	if !hdr.Ok {
		if createdErr != nil && hdr.Message == "spdx.creationInfo.created invalid" {
			return CanonicalSBOM{}, createdErr
		}
		return CanonicalSBOM{}, fromInteropErr(hdr.Kind, hdr.Message)
	}
	for _, c := range doc.CreationInfo.Creators {
		if err := validateCleanText("spdx.creationInfo.creators", c, MaxNameBytes, false); err != nil {
			return CanonicalSBOM{}, err
		}
	}
	if len(doc.Packages)+len(doc.Files) == 0 {
		return CanonicalSBOM{}, wrapMissing("SPDX 2.3 document must contain at least one package or file")
	}
	props := make(map[string]string)
	if err := mergeSPDX23Anns(props, doc.Annotations); err != nil {
		return CanonicalSBOM{}, err
	}
	seenIDs := map[string]bool{doc.SPDXID: true}
	descSet := make(map[string]bool, len(doc.DocumentDescribes))
	for _, id := range doc.DocumentDescribes {
		descSet[id] = true
	}
	pkgs := make([]CanonicalPackage, 0, len(doc.Packages)+len(doc.Files))
	primDone := false
	for i, p := range doc.Packages {
		pu := utf8.ValidString(p.Name) && utf8.ValidString(p.SPDXID) && utf8.ValidString(p.VersionInfo) && utf8.ValidString(p.Supplier)
		pr, perr := interopfari.TryValidateSpdx23Pkg(p.Name, p.SPDXID, p.VersionInfo, p.Supplier, pu)
		if err := checkInteropResult("spdx23", pr, perr); err != nil {
			return CanonicalSBOM{}, err
		}
		if seenIDs[p.SPDXID] {
			return CanonicalSBOM{}, fromInteropErr("invalid", "invalid or duplicate SPDXID")
		}
		seenIDs[p.SPDXID] = true
		digs, shaHex, err := parseDigestsKV(packSPDX23Checksums(p.Checksums))
		if err != nil {
			return CanonicalSBOM{}, err
		}
		var purl string
		for _, r := range p.ExternalRefs {
			er, eerr := interopfari.TryValidateSpdx23ExtRef(r.ReferenceType, r.ReferenceLocator, utf8.ValidString(r.ReferenceType) && utf8.ValidString(r.ReferenceLocator))
			if eerr = checkInteropResult("spdx23", interopfari.InteropErr{Ok: er.Ok, Kind: er.Kind, Message: er.Message}, eerr); eerr != nil {
				return CanonicalSBOM{}, eerr
			}
			if er.IsPurl && purl == "" {
				purl = er.Value
			} else if er.IsSpeculum {
				if err := recordSpeculumProp(props, er.Key, er.Value); err != nil {
					return CanonicalSBOM{}, err
				}
			}
		}
		if err := mergeSPDX23Anns(props, p.Annotations); err != nil {
			return CanonicalSBOM{}, err
		}
		isPrim := !primDone && (descSet[p.SPDXID] || (len(doc.DocumentDescribes) == 0 && i == 0))
		primDone = primDone || isPrim
		pkgs = append(pkgs, CanonicalPackage{
			ID: p.SPDXID, Name: p.Name, Version: p.VersionInfo, Kind: "package",
			PURL: purl, SHA256: shaHex, Digests: digs, Supplier: p.Supplier, IsPrimary: isPrim,
		})
	}
	for _, f := range doc.Files {
		fu := utf8.ValidString(f.FileName) && utf8.ValidString(f.SPDXID)
		fr, ferr := interopfari.TryValidateSpdx23File(f.FileName, f.SPDXID, fu)
		if err := checkInteropResult("spdx23", fr, ferr); err != nil {
			return CanonicalSBOM{}, err
		}
		if seenIDs[f.SPDXID] {
			return CanonicalSBOM{}, fromInteropErr("invalid", "invalid or duplicate SPDXID")
		}
		seenIDs[f.SPDXID] = true
		digs, shaHex, err := parseDigestsKV(packSPDX23Checksums(f.Checksums))
		if err != nil {
			return CanonicalSBOM{}, err
		}
		if err := mergeSPDX23Anns(props, f.Annotations); err != nil {
			return CanonicalSBOM{}, err
		}
		isPrim := !primDone && descSet[f.SPDXID]
		primDone = primDone || isPrim
		pkgs = append(pkgs, CanonicalPackage{
			ID: f.SPDXID, Name: f.FileName, Kind: "file",
			SHA256: shaHex, Digests: digs, IsPrimary: isPrim,
		})
	}
	out := CanonicalSBOM{
		Format: SBOMFormatSPDX23, SpecVersion: doc.SPDXVersion, DocumentID: doc.DocumentNamespace,
		Name: doc.Name, CreatedAtUTC: doc.CreationInfo.Created, Packages: pkgs, Properties: props,
	}
	if err := finalizeCanonicalSBOM(&out, raw); err != nil {
		return CanonicalSBOM{}, err
	}
	return out, nil
}

func applySpeculumKV(props map[string]string, ctx string, r interopfari.KVParseResult, err error) error {
	if _, cerr := checkKVResult(ctx, r, err); cerr != nil {
		return cerr
	}
	if r.IsSpeculum {
		return recordSpeculumProp(props, r.Key, r.Value)
	}
	return nil
}

func mergeSPDX23Anns(props map[string]string, in []SPDX23Annotation) error {
	for _, a := range in {
		dateOK := validateRFC3339("annotationDate", a.AnnotationDate, true) == nil
		ar, err := interopfari.TryParseSpdx23Annotation(a.AnnotationDate != "", dateOK, a.Comment, utf8.ValidString(a.Comment))
		if err := applySpeculumKV(props, "spdx23", ar, err); err != nil {
			return err
		}
	}
	return nil
}

func packSPDX23Checksums(in []SPDX23Checksum) []interopfari.KVItem {
	out := make([]interopfari.KVItem, len(in))
	for i, c := range in {
		out[i] = interopfari.KVItem{Key: c.Algorithm, Value: c.ChecksumValue}
	}
	return out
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

	for i, ep := range extraPkgs {
		if err := validateSBOMPackageEntry(fmt.Sprintf("extra_pkg[%d]", i), ep); err != nil {
			return SPDX30Document{}, err
		}
	}
	sortedExtra, err := sortCanonicalPackages(extraPkgs)
	if err != nil {
		return SPDX30Document{}, err
	}
	for _, ep := range sortedExtra {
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
			if firstNonEmpty(el.SpdxID, el.AtID) == "" {
				return CanonicalSBOM{}, wrapMissing("SPDX 3.0 SpdxDocument missing spdxId/@id")
			}
			docElem = el
			docCreatedAt = ci.Created
			docSpecVersion = ci.SpecVersion
		}
	}

	if docElem == nil {
		return CanonicalSBOM{}, wrapMissing("SPDX 3.0 @graph missing SpdxDocument element")
	}

	props := make(map[string]string)
	if err := mergeSPDX30Props(props, docElem.ExternalIdentifier, docElem.Comment); err != nil {
		return CanonicalSBOM{}, err
	}
	rootSet := make(map[string]bool, len(docElem.RootElement))
	for _, r := range docElem.RootElement {
		rootSet[r] = true
	}
	var pkgs []CanonicalPackage
	primDone := false
	for i := range doc.Graph {
		el := &doc.Graph[i]
		elType := firstNonEmpty(el.Type, el.AtType)
		pk, perr := interopfari.TrySpdx30PackageKind(elType)
		if perr != nil || !pk.F1 {
			continue
		}
		elID := firstNonEmpty(el.SpdxID, el.AtID)
		ver := firstNonEmpty(el.SoftwarePackageVersion, el.PackageVersion)
		purl := firstNonEmpty(el.SoftwarePackageURL, el.PackageURL)
		eu := utf8.ValidString(elID) && utf8.ValidString(el.Name) && utf8.ValidString(ver) && utf8.ValidString(purl) && utf8.ValidString(el.SuppliedBy)
		vr, verr := interopfari.TryValidateSpdx30Pkg(elID, el.Name, ver, purl, el.SuppliedBy, eu)
		if err := checkInteropResult("spdx30", vr, verr); err != nil {
			return CanonicalSBOM{}, err
		}
		var hp []interopfari.KVItem
		for _, m := range el.VerifiedUsing {
			ht := firstNonEmpty(m.Type, m.AtType)
			if ht != "" && ht != "Hash" && ht != "IntegrityMethod" {
				continue
			}
			hp = append(hp, interopfari.KVItem{Key: m.Algorithm, Value: m.HashValue})
		}
		digs, shaHex, err := parseDigestsKV(hp)
		if err != nil {
			return CanonicalSBOM{}, err
		}
		if err := mergeSPDX30Props(props, el.ExternalIdentifier, el.Comment); err != nil {
			return CanonicalSBOM{}, err
		}
		isPrim := !primDone && (rootSet[elID] || (len(docElem.RootElement) == 0 && len(pkgs) == 0))
		primDone = primDone || isPrim
		pkgs = append(pkgs, CanonicalPackage{
			ID: elID, Name: el.Name, Version: ver, Kind: pk.F0,
			PURL: purl, SHA256: shaHex, Digests: digs, Supplier: el.SuppliedBy, IsPrimary: isPrim,
		})
	}
	if len(pkgs) == 0 {
		return CanonicalSBOM{}, wrapMissing("SPDX 3.0 @graph must contain at least one Package or File element")
	}
	out := CanonicalSBOM{
		Format: SBOMFormatSPDX30, SpecVersion: docSpecVersion,
		DocumentID: firstNonEmpty(docElem.SpdxID, docElem.AtID), Name: docElem.Name,
		CreatedAtUTC: docCreatedAt, Packages: pkgs, Properties: props,
	}
	if err := finalizeCanonicalSBOM(&out, raw); err != nil {
		return CanonicalSBOM{}, err
	}
	return out, nil
}

func mergeSPDX30Props(props map[string]string, extIDs []SPDX30ExternalIdentifier, comment string) error {
	for _, eid := range extIDs {
		er, err := interopfari.TryParseSpdx30ExtId(eid.Identifier, utf8.ValidString(eid.Identifier))
		if err := applySpeculumKV(props, "spdx30", er, err); err != nil {
			return err
		}
	}
	if comment != "" {
		for _, line := range strings.Split(comment, "\n") {
			cr, err := interopfari.TryParseSpdx30CommentLine(line, utf8.ValidString(line))
			if err := applySpeculumKV(props, "spdx30", cr, err); err != nil {
				return err
			}
		}
	}
	return nil
}

func spdx23AlgName(normAlg string) string {
	s, err := interopfari.TrySpdx23AlgName(normAlg)
	if err != nil {
		return strings.ToUpper(normAlg)
	}
	return s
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
	ok, err := interopfari.TryIsSpdx30ContextUrl(s)
	return err == nil && ok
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
