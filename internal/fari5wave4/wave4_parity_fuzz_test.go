package fari5wave4_test

import (
	"encoding/json"
	"fmt"
	"math"
	"path"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	corequorumfari "github.com/WillBeebe/speculum/internal/fari5wave4/corequorum"
	interopfari "github.com/WillBeebe/speculum/internal/fari5wave4/interop"
	methodfari "github.com/WillBeebe/speculum/internal/fari5wave4/method"
	"github.com/WillBeebe/speculum/interop"
)

func TestMethodFariBoundaryAndParity(t *testing.T) {
	for _, k := range []string{"byte", "structural", "behavioral", "numerical", "statistical", "environment", "provenance"} {
		if !methodfari.IsValidKind(k) {
			t.Fatalf("expected valid kind %q", k)
		}
	}
	if methodfari.IsValidKind("") || methodfari.IsValidKind("unknown") {
		t.Fatalf("unexpected valid kind for invalid inputs")
	}
	if got := math.Copysign(1, methodfari.NormalizeZeroFloat(math.Copysign(0, -1))); got < 0 {
		t.Fatalf("expected -0.0 normalized to +0.0")
	}
	if !math.IsNaN(methodfari.NormalizeZeroFloat(math.NaN())) || !math.IsInf(methodfari.NormalizeZeroFloat(math.Inf(1)), 1) {
		t.Fatalf("NaN/+Inf preservation failed")
	}
	adj := []bool{
		false, true, true, false,
		true, false, true, false,
		true, true, false, false,
		false, false, false, false,
	}
	cl, err := methodfari.TryEnumerateMaximalCliques([]int64{0, 1, 2, 3}, adj, 4, 16)
	if err != nil || !cl.Ok || len(cl.Cliques) != 2 {
		t.Fatalf("cliques mismatch: err=%v res=%+v", err, cl)
	}
	ex1, err := methodfari.TryClusterExactKeys([]string{"b", "a", "c"}, []string{"k1", "k1", "k2"})
	if err != nil || !ex1.HasConflict || len(ex1.Clusters) != 2 || len(ex1.Clusters[0].Builders) != 2 {
		t.Fatalf("unexpected exact cluster: err=%v res=%+v", err, ex1)
	}
}

func TestInteropFariBoundaryCapAndRegressions(t *testing.T) {
	// Blocker #2: Full A-Z ASCII lowercasing & unknown alg uppercasing + UTF-8 preservation
	if got := interopfari.NormalizeAlgName("BLAKE3"); got != "blake3" {
		t.Fatalf("NormalizeAlgName(BLAKE3) = %q, want blake3", got)
	}
	if got := interopfari.NormalizeAlgName("ABCDEFGHIJKLMNOPQRSTUVWXYZ"); got != "abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("full A-Z lowercasing broken: got %q", got)
	}
	if got := interopfari.NormalizeAlgName("SHA-256"); got != "sha256" {
		t.Fatalf("NormalizeAlgName(SHA-256) = %q", got)
	}
	if got := interopfari.NormalizeAlgName("git_commit"); got != "gitCommit" {
		t.Fatalf("NormalizeAlgName(git_commit) = %q", got)
	}
	if got := interopfari.CdxAlgName("blake3"); got != "BLAKE3" {
		t.Fatalf("CdxAlgName(blake3) = %q, want BLAKE3", got)
	}
	if got := interopfari.Spdx23AlgName("blake3"); got != "BLAKE3" {
		t.Fatalf("Spdx23AlgName(blake3) = %q, want BLAKE3", got)
	}
	if got := interopfari.NormalizeAlgName("Café-BLAKE3-日本語"); got != "café-blake3-日本語" {
		t.Fatalf("non-ASCII UTF-8 corrupted in NormalizeAlgName: got %q", got)
	}
	// Conflicting BLAKE3 vs blake3 values must be caught in TryValidateDigestMap
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)
	conflict, err := interopfari.TryValidateDigestMap("hashes", []interopfari.KVItem{
		{Key: "BLAKE3", Value: shaA},
		{Key: "blake3", Value: shaB},
	}, false, true)
	if err != nil || conflict.Ok {
		t.Fatalf("conflicting BLAKE3/blake3 must be rejected: err=%v res=%+v", err, conflict)
	}

	// Blocker #1 & #8: SBOM limits raised to 10,000; cap+1 (10,001) & >512-byte pkg name MUST error, NEVER silently drop deps!
	pkgs2049 := make([]interop.CanonicalPackage, 2049)
	for i := range pkgs2049 {
		h := fmt.Sprintf("%064x", i+1)
		pkgs2049[i] = interop.CanonicalPackage{
			ID:        fmt.Sprintf("pkg-%05d", i),
			Name:      fmt.Sprintf("dep-%05d", i),
			Version:   "1.0.0",
			IsPrimary: i == 0,
			SHA256:    h,
			Digests:   map[string]string{"sha256": h},
		}
	}
	sbom2049 := interop.CanonicalSBOM{Schema: interop.CanonicalSBOMSchema, Format: interop.SBOMFormatCycloneDX16, SpecVersion: "1.6", DocumentID: "doc-big", Name: "big", Packages: pkgs2049}
	d1, err := interop.ComputeCanonicalSBOMDigest(sbom2049)
	if err != nil || len(d1) != 64 {
		t.Fatalf("2049-package SBOM digest failed: err=%v digest=%q", err, d1)
	}
	prov := interop.ProvenanceInput{
		Attestation: speculum.Attestation{
			Schema:            speculum.AttestationSchema,
			ArtifactName:      "primary-app",
			ArtifactSHA256:    shaA,
			ArtifactSize:      42,
			SourceRevision:    "rev-1",
			RecipeDigest:      shaB,
			BuilderLabel:      "builder-1",
			SignerID:          shaA,
			SignerEd25519Hash: shaA,
			CreatedAtUTC:      "2026-01-01T00:00:00Z",
		},
	}
	cdxBig, err := interop.ExportCycloneDX16(prov, pkgs2049[1:]...)
	if err != nil || len(cdxBig.Components) != 2048 {
		t.Fatalf("2048 extra packages ExportCycloneDX16 failed: err=%v components=%d", err, len(cdxBig.Components))
	}
	// Cap check at exact 10,000 in TrySortCanonicalPackages, cap+1 at 10,001 MUST return explicit error
	f10k := make([]interopfari.CanonPkg, interop.MaxSBOMElements)
	for i := range f10k {
		f10k[i] = interopfari.CanonPkg{Id: fmt.Sprintf("p%05d", i), Name: fmt.Sprintf("n%05d", i), Version: "1"}
	}
	if sorted, err := interopfari.TrySortCanonicalPackages(f10k); err != nil || len(sorted) != interop.MaxSBOMElements {
		t.Fatalf("10000 packages at cap should pass: err=%v len=%d", err, len(sorted))
	}
	f10kPlus1 := append(append([]interopfari.CanonPkg(nil), f10k...), interopfari.CanonPkg{Id: "extra", Name: "extra", Version: "1"})
	if _, err := interopfari.TrySortCanonicalPackages(f10kPlus1); err == nil {
		t.Fatalf("10001 packages (cap+1) must return explicit error")
	}
	// End-to-end cap+1: >512-byte package name MUST fail Export*; >1025-byte (exceeding group/name) MUST fail ComputeCanonicalSBOMDigest, NEVER silently drop!
	overPkg := interop.CanonicalPackage{ID: "p1", Name: strings.Repeat("x", 513), Version: "1", SHA256: shaB, Digests: map[string]string{"sha256": shaB}}
	overCanonPkg := interop.CanonicalPackage{ID: "p1", Name: strings.Repeat("x", 1026), Version: "1", SHA256: shaB, Digests: map[string]string{"sha256": shaB}}
	overNameSBOM := interop.CanonicalSBOM{
		Schema: interop.CanonicalSBOMSchema, Format: interop.SBOMFormatCycloneDX16, SpecVersion: "1.6", DocumentID: "doc-over", Name: "over",
		Packages: []interop.CanonicalPackage{
			{ID: "p0", Name: "primary", Version: "1", IsPrimary: true, SHA256: shaA, Digests: map[string]string{"sha256": shaA}},
			overCanonPkg,
		},
	}
	if _, err := interop.ComputeCanonicalSBOMDigest(overNameSBOM); err == nil {
		t.Fatalf("ComputeCanonicalSBOMDigest with 1026-byte package name must return error, not hash empty list")
	}
	if _, err := interop.ExportCycloneDX16(prov, overPkg); err == nil {
		t.Fatalf("ExportCycloneDX16 with 513-byte package name must return error, not drop dependencies")
	}
	if _, err := interop.ExportSPDX23(prov, overPkg); err == nil {
		t.Fatalf("ExportSPDX23 with 513-byte package name must return error, not drop dependencies")
	}
	if _, err := interop.ExportSPDX30(prov, overPkg); err == nil {
		t.Fatalf("ExportSPDX30 with 513-byte package name must return error, not drop dependencies")
	}

	if !interopfari.IsSpdx30ContextUrl("https://spdx.org/rdf/3.0.0/spdx-context.jsonld") || interopfari.IsSpdx30ContextUrl("https://example.com") {
		t.Fatalf("unexpected IsSpdx30ContextUrl verdict")
	}
	refRes, err := interopfari.TryParseDigestRef("SHA-256:"+shaA, true)
	if err != nil || !refRes.Ok || refRes.Alg != "sha256" || refRes.HexVal != shaA {
		t.Fatalf("TryParseDigestRef valid failed: err=%v res=%+v", err, refRes)
	}
	uuidOK, _ := interopfari.TryValidateUuidUrn("sn", "urn:uuid:12345678-1234-5678-9abc-123456789abc", true)
	if !uuidOK.Ok {
		t.Fatalf("expected valid UUID URN: %+v", uuidOK)
	}
}

func TestCoreQuorumFariBoundaryCapAndRegressions(t *testing.T) {
	sha := strings.Repeat("b", 64)
	// Blocker #8a: 256-byte builder_id/operator_id/host_id/isolation_domain MUST pass; 257-byte MUST reject
	id256a := "a" + strings.Repeat("x", 255)
	id256b := "b" + strings.Repeat("y", 255)
	iss256, err := corequorumfari.TryValidateQuorumPolicyIssues("speculum/quorum-policy/v1", 2, 2, 2, 2, true, false, []corequorumfari.QuorumPinIn{
		{BuilderId: id256a, Role: "owner", KeyValid: true, KeyId: "k1", Ed25519Hex: "e1", OperatorId: id256a, HostId: id256a, IsolationDomain: id256a, Utf8Ok: true},
		{BuilderId: id256b, Role: "witness", KeyValid: true, KeyId: "k2", Ed25519Hex: "e2", OperatorId: id256b, HostId: id256b, IsolationDomain: id256b, Utf8Ok: true},
	})
	if err != nil || len(iss256) != 0 {
		t.Fatalf("256-byte IDs at cap must pass: err=%v issues=%+v", err, iss256)
	}
	id257 := strings.Repeat("z", 257)
	if _, err := corequorumfari.TryValidateQuorumPolicyIssues("speculum/quorum-policy/v1", 1, 1, 1, 1, false, false, []corequorumfari.QuorumPinIn{
		{BuilderId: id257, Role: "owner", KeyValid: true, KeyId: "k1", Ed25519Hex: "e1", OperatorId: "op1", HostId: "h1", Utf8Ok: true},
	}); err == nil {
		t.Fatalf("257-byte builder_id (cap+1) must return explicit error")
	}

	// Blocker #8b: 129+ active revocations MUST succeed (cap raised to 4096); 4097 (cap+1) MUST error!
	revs200 := make([]corequorumfari.ActiveRevItem, 200)
	for i := range revs200 {
		revs200[i] = corequorumfari.ActiveRevItem{
			TargetKind: "artifact_sha256", TargetValue: fmt.Sprintf("%064x", i+1),
			EffectiveAtUtc: "2026-01-01T00:00:00Z", Reason: "cve",
		}
	}
	lc200, err := corequorumfari.TryEvaluateLifecycleCore(corequorumfari.LifecycleEvalIn{
		BaseVerdict: "reproduced", ArtifactSha256: sha,
		HasCreated: true, CreatedSec: 10, NowSec: 20, ActiveRevs: revs200, NowUtc: "2026-01-01T00:00:20Z",
	})
	if err != nil || lc200.Verdict != "reproduced" {
		t.Fatalf("200 active revocations must not fail lifecycle: err=%v out=%+v", err, lc200)
	}
	revs4097 := make([]corequorumfari.ActiveRevItem, 4097)
	if _, err := corequorumfari.TryEvaluateLifecycleCore(corequorumfari.LifecycleEvalIn{
		BaseVerdict: "reproduced", ArtifactSha256: sha, ActiveRevs: revs4097,
	}); err == nil {
		t.Fatalf("4097 active revocations (cap+1) must return explicit error")
	}

	// Witness quorum core, capsule rel path, and farifile retention tests
	wOut, err := corequorumfari.TryEvaluateWitnessQuorumCore(
		2, 2, 2, "owner", "ok1", "oed1", sha, sha, "", "", true, false, false, false, 0,
		[]corequorumfari.WitnessMemberIn{
			{Id: "owner", KeyId: "ok1", EdFp: "oed1", OperatorId: "op1", HostId: "h1", IsOwner: true},
			{Id: "w1", KeyId: "wk1", EdFp: "wed1", OperatorId: "op2", HostId: "h2", IsOwner: false},
		},
		[]corequorumfari.WitnessEvalIn{
			{MemberId: "owner", KeyId: "ok1", EdFp: "oed1", OperatorId: "op1", HostId: "h1", ArtifactSha256: sha, EquivKey: sha},
			{MemberId: "w1", KeyId: "wk1", EdFp: "wed1", OperatorId: "op2", HostId: "h2", ArtifactSha256: sha, EquivKey: sha},
		},
		nil,
	)
	if err != nil || wOut.Verdict != "reproduced" || wOut.AgreeingCount != 2 || wOut.DistinctOperators != 2 {
		t.Fatalf("witness quorum reproduced failed: err=%v out=%+v", err, wOut)
	}
	if ok, err := corequorumfari.TryValidateCapsuleRelPath("artifacts/Café-日本語.bin", true); err != nil || !ok {
		t.Fatalf("valid UTF-8 capsule rel path rejected: ok=%v err=%v", ok, err)
	}
	if ok, _ := corequorumfari.TryValidateCapsuleRelPath("artifacts/../secret", true); ok {
		t.Fatalf("traversal capsule rel path must be rejected")
	}
}

func TestSpeculumGen3BlockingRegressions(t *testing.T) {
	shaA := strings.Repeat("a", 64)
	shaB := strings.Repeat("b", 64)

	// Blocking 1a: SPDX 2.3 and SPDX 3.0 must accept 200B and 4096B PURL/annotation/externalIdentifier, reject 4097B.
	for _, n := range []int{200, 4096} {
		longPURL := "pkg:generic/" + strings.Repeat("p", n-12)
		longAnn := "speculum:extra=" + strings.Repeat("v", n-15)
		spdx23Doc := interop.SPDX23Document{
			SPDXVersion:       interop.SPDX23Version,
			DataLicense:       interop.SPDXDataLicense,
			SPDXID:            interop.SPDXDocumentID,
			Name:              "app",
			DocumentNamespace: "https://example.com/spdx23",
			CreationInfo:      interop.SPDX23CreationInfo{Created: "2026-01-01T00:00:00Z", Creators: []string{"Tool: test/1.0"}},
			DocumentDescribes: []string{"SPDXRef-pkg"},
			Packages: []interop.SPDX23Package{{
				Name: "app", SPDXID: "SPDXRef-pkg", VersionInfo: "1.0", DownloadLocation: "NOASSERTION",
				Checksums:    []interop.SPDX23Checksum{{Algorithm: "SHA256", ChecksumValue: shaA}},
				ExternalRefs: []interop.SPDX23ExternalRef{{ReferenceCategory: "PACKAGE-MANAGER", ReferenceType: "purl", ReferenceLocator: longPURL}},
				Annotations:  []interop.SPDX23Annotation{{Annotator: "Tool: t", AnnotationDate: "2026-01-01T00:00:00Z", AnnotationType: "OTHER", Comment: longAnn}},
			}},
		}
		raw23, _ := json.Marshal(spdx23Doc)
		parsed23, err := interop.ParseSPDX23(raw23)
		if err != nil || len(parsed23.Packages) != 1 || parsed23.Packages[0].PURL != longPURL || len(parsed23.Properties["speculum:extra"]) != n-15 {
			t.Fatalf("ParseSPDX23 %dB failed: err=%v purlLen=%d", n, err, len(parsed23.Packages))
		}

		longExtID := "speculum:k=" + strings.Repeat("e", n-11)
		spdx30Doc := interop.SPDX30Document{
			Context: json.RawMessage(`"https://spdx.org/rdf/3.0.0/spdx-context.jsonld"`),
			Graph: []interop.SPDX30Element{
				{
					Type: "SpdxDocument", SpdxID: "doc-1", Name: "doc", RootElement: []string{"pkg-1"},
					CreationInfo:       json.RawMessage(`{"type":"CreationInfo","specVersion":"3.0.0","created":"2026-01-01T00:00:00Z","createdBy":["Tool: t"]}`),
					ExternalIdentifier: []interop.SPDX30ExternalIdentifier{{ExternalIdentifierType: "other", Identifier: longExtID}},
				},
				{
					Type: "software_Package", SpdxID: "pkg-1", Name: "app", PackageVersion: "1.0", PackageURL: longPURL,
					CreationInfo:  json.RawMessage(`{"type":"CreationInfo","specVersion":"3.0.0","created":"2026-01-01T00:00:00Z","createdBy":["Tool: t"]}`),
					VerifiedUsing: []interop.SPDX30IntegrityMethod{{Type: "Hash", Algorithm: "sha256", HashValue: shaA}},
				},
			},
		}
		raw30, _ := json.Marshal(spdx30Doc)
		parsed30, err := interop.ParseSPDX30(raw30)
		if err != nil || len(parsed30.Packages) != 1 || parsed30.Packages[0].PURL != longPURL || len(parsed30.Properties["speculum:k"]) != n-11 {
			t.Fatalf("ParseSPDX30 %dB failed: err=%v", n, err)
		}
	}
	overPURL := "pkg:generic/" + strings.Repeat("q", 4097-12)
	over23, _ := json.Marshal(interop.SPDX23Document{
		SPDXVersion: interop.SPDX23Version, DataLicense: interop.SPDXDataLicense, SPDXID: interop.SPDXDocumentID,
		Name: "app", DocumentNamespace: "https://example.com/spdx23-over",
		CreationInfo: interop.SPDX23CreationInfo{Created: "2026-01-01T00:00:00Z", Creators: []string{"Tool: test/1.0"}},
		Packages: []interop.SPDX23Package{{
			Name: "app", SPDXID: "SPDXRef-pkg", DownloadLocation: "NOASSERTION",
			ExternalRefs: []interop.SPDX23ExternalRef{{ReferenceCategory: "PACKAGE-MANAGER", ReferenceType: "purl", ReferenceLocator: overPURL}},
		}},
	})
	if _, err := interop.ParseSPDX23(over23); err == nil {
		t.Fatalf("ParseSPDX23 with 4097B referenceLocator must return error")
	}
	over30, _ := json.Marshal(interop.SPDX30Document{
		Context: json.RawMessage(`"https://spdx.org/rdf/3.0.0/spdx-context.jsonld"`),
		Graph: []interop.SPDX30Element{
			{
				Type: "SpdxDocument", SpdxID: "doc-1", Name: "doc", RootElement: []string{"pkg-1"},
				CreationInfo:       json.RawMessage(`{"type":"CreationInfo","specVersion":"3.0.0","created":"2026-01-01T00:00:00Z","createdBy":["Tool: t"]}`),
				ExternalIdentifier: []interop.SPDX30ExternalIdentifier{{ExternalIdentifierType: "other", Identifier: strings.Repeat("e", 4097)}},
			},
			{Type: "software_Package", SpdxID: "pkg-1", Name: "app", CreationInfo: json.RawMessage(`{"type":"CreationInfo","specVersion":"3.0.0","created":"2026-01-01T00:00:00Z","createdBy":["Tool: t"]}`)},
		},
	})
	if _, err := interop.ParseSPDX30(over30); err == nil {
		t.Fatalf("ParseSPDX30 with 4097B externalIdentifier must return error")
	}

	// Blocking 2 + #160: Timed 10,000-component ParseCycloneDX, group+name >512B, >512 properties & SBOMEnvironmentClaims.
	comps := make([]interop.CycloneDXComponent, 10000)
	for i := range comps {
		comps[i] = interop.CycloneDXComponent{
			Type: "library", BOMRef: fmt.Sprintf("c-%05d", i), Name: fmt.Sprintf("lib-%05d", i), Version: "1.0.0",
			Hashes: []interop.CycloneDXHash{{Alg: "SHA-256", Content: shaA}},
		}
	}
	bigProps := make([]interop.CycloneDXProperty, 0, 520)
	for i := 0; i < 515; i++ {
		bigProps = append(bigProps, interop.CycloneDXProperty{Name: fmt.Sprintf("custom:k%04d", i), Value: "v"})
	}
	bigProps = append(bigProps, interop.CycloneDXProperty{Name: "speculum:goos", Value: "linux"}, interop.CycloneDXProperty{Name: "speculum:env:FOO", Value: "bar"})
	bigCDX := interop.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, Components: comps, Properties: bigProps}
	rawBigCDX, _ := json.Marshal(bigCDX)
	start := time.Now()
	parsedBig, err := interop.ParseCycloneDX(rawBigCDX)
	elapsed := time.Since(start)
	t.Logf("ParseCycloneDX 10000 components + 517 properties took %s", elapsed)
	if err != nil || len(parsedBig.Packages) != 10000 || len(parsedBig.Properties) != 517 || elapsed > 5*time.Second {
		t.Fatalf("ParseCycloneDX 10k failed/too slow: err=%v pkgs=%d props=%d elapsed=%s", err, len(parsedBig.Packages), len(parsedBig.Properties), elapsed)
	}
	claims := interop.SBOMEnvironmentClaims(parsedBig)
	if len(claims) != 2 || claims[0].Key != "FOO" || claims[1].Key != "GOOS" {
		t.Fatalf("SBOMEnvironmentClaims with >512 properties failed: %+v", claims)
	}
	overCDX := interop.CycloneDXBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, Components: append(comps, interop.CycloneDXComponent{Type: "library", Name: "extra"})}
	rawOverCDX, _ := json.Marshal(overCDX)
	if _, err := interop.ParseCycloneDX(rawOverCDX); err == nil {
		t.Fatalf("ParseCycloneDX with 10001 components must fail")
	}

	g512, n512 := strings.Repeat("g", 512), strings.Repeat("n", 512)
	longNameCDX, _ := json.Marshal(interop.CycloneDXBOM{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		Metadata: &interop.CycloneDXMetadata{Component: &interop.CycloneDXComponent{
			Type: "application", BOMRef: "p0", Group: g512, Name: n512, Version: "1",
			Hashes: []interop.CycloneDXHash{{Alg: "SHA-256", Content: shaB}},
		}},
	})
	parsedLong, err := interop.ParseCycloneDX(longNameCDX)
	if err != nil || len(parsedLong.Packages) != 1 || parsedLong.Packages[0].Name != g512+"/"+n512 {
		t.Fatalf("CycloneDX group(512)+name(512) truncated: err=%v got=%d", err, len(parsedLong.Packages))
	}

	// Blocking 4 + #160: 2048-byte revocation reason (2049 errors) + baseline lifecycle summary + quorum handling.
	now := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	priv, pub, err := speculum.GenerateKeyPair("issuer", now)
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	rec, err := speculum.SignRevocation(priv.Identity, speculum.RevocationPayload{
		TargetKind: speculum.RevocationTargetArtifactSHA256, TargetValue: shaA,
		Reason: strings.Repeat("r", speculum.MaxRecipeNoteBytes), EffectiveAtUTC: "2026-01-01T00:00:00Z",
	}, now)
	if err != nil {
		t.Fatalf("SignRevocation with 2048B reason failed: %v", err)
	}
	if _, err := speculum.SignRevocation(priv.Identity, speculum.RevocationPayload{
		TargetKind: speculum.RevocationTargetArtifactSHA256, TargetValue: shaA,
		Reason: strings.Repeat("r", speculum.MaxRecipeNoteBytes+1), EffectiveAtUTC: "2026-01-01T00:00:00Z",
	}, now); err == nil {
		t.Fatalf("SignRevocation with 2049B reason must fail")
	}
	lc := speculum.EvaluateLifecycle(speculum.LifecycleOptions{
		BaseVerdict: speculum.VerdictReproduced, ArtifactSHA256: shaA,
		CreatedAtUTC: "2026-01-01T00:00:00Z", ExpiresAtUTC: "2026-01-02T00:00:00Z",
		Revocations: []speculum.RevocationRecord{rec}, RevocationKeys: []nex.Public{pub.Public}, Now: now,
	})
	if lc.Verdict != speculum.VerdictRevoked || len(lc.MatchedRevoked) != 1 {
		t.Fatalf("EvaluateLifecycle with 2048B revocation reason failed: %+v", lc)
	}
	lcExp := speculum.EvaluateLifecycle(speculum.LifecycleOptions{
		BaseVerdict: speculum.VerdictReproduced, ArtifactSHA256: shaA,
		CreatedAtUTC: "2026-01-01T00:00:00Z", ExpiresAtUTC: "2026-01-01T00:30:00Z",
		StaleReason: strings.Repeat("s", 4096), Now: now,
	})
	if lcExp.Verdict != speculum.VerdictExpired || !strings.Contains(lcExp.Summary, "ended at ") || len(lcExp.Issues) == 0 || !strings.Contains(lcExp.Issues[0].Detail, "expired at ") {
		t.Fatalf("EvaluateLifecycle expired summary/cap regression: %+v", lcExp)
	}
}

// Independent Go reference oracles for differential fuzzing.
func refLowerASCII(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func refUpperASCII(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}

func refNormalizeAlgName(raw string) string {
	s := refLowerASCII(strings.TrimSpace(raw))
	switch s {
	case "sha256", "sha-256", "sha2_256":
		return "sha256"
	case "sha384", "sha-384", "sha2_384":
		return "sha384"
	case "sha512", "sha-512", "sha2_512":
		return "sha512"
	case "sha1", "sha-1":
		return "sha1"
	case "md5":
		return "md5"
	case "gitcommit", "git_commit":
		return "gitCommit"
	default:
		return s
	}
}

func refCdxAlgName(alg string) string {
	switch alg {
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
		return refUpperASCII(alg)
	}
}

func refValidateCapsuleRelPath(p string) bool {
	if p == "" || p == "." || p == ".." || !utf8.ValidString(p) || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") || strings.ContainsRune(p, 0) {
		return false
	}
	if path.Clean(p) != p {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func FuzzSpeculumWave4Adapters(f *testing.F) {
	f.Add("BLAKE3", "reproduced", "artifacts/out.bin")
	f.Add("SHA-256", "revoked", "artifacts/../escape")
	f.Add("sha2_256", "expired", "ok/file.bin")
	f.Add("git_commit", "stale", "dir/sub/bin")
	f.Add("Café-XYZ-日本語", "bogus", "a//b")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, alg, verdict, relPath string) {
		if utf8.ValidString(alg) && len(alg) <= 64 {
			got, err := interopfari.TryNormalizeAlgName(alg)
			if err != nil {
				t.Fatalf("TryNormalizeAlgName(%q) unexpected err: %v", alg, err)
			}
			if want := refNormalizeAlgName(alg); got != want {
				t.Fatalf("NormalizeAlgName(%q) = %q, want %q", alg, got, want)
			}
			cdxGot, err := interopfari.TryCdxAlgName(got)
			if err != nil {
				t.Fatalf("TryCdxAlgName(%q) unexpected err: %v", got, err)
			}
			if cdxWant := refCdxAlgName(got); cdxGot != cdxWant {
				t.Fatalf("CdxAlgName(%q) = %q, want %q", got, cdxGot, cdxWant)
			}
		}
		if utf8.ValidString(verdict) && len(verdict) <= 32 {
			got, err := corequorumfari.TryIsValidVerdict(verdict)
			if err != nil {
				t.Fatalf("TryIsValidVerdict unexpected err: %v", err)
			}
			want := verdict == "reproduced" || verdict == "signed_mismatch" || verdict == "unavailable" ||
				verdict == "inconclusive" || verdict == "stale" || verdict == "unverifiable" ||
				verdict == "expired" || verdict == "revoked"
			if got != want {
				t.Fatalf("IsValidVerdict(%q) = %v, want %v", verdict, got, want)
			}
		}
		if utf8.ValidString(relPath) && len(relPath) <= 1024 {
			got, err := corequorumfari.TryValidateCapsuleRelPath(relPath, true)
			if err != nil {
				t.Fatalf("TryValidateCapsuleRelPath unexpected err: %v", err)
			}
			if want := refValidateCapsuleRelPath(relPath); got != want {
				t.Fatalf("ValidateCapsuleRelPath(%q) = %v, want %v", relPath, got, want)
			}
		}
	})
}
