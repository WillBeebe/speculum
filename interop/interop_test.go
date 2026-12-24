package interop_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/interop"
)

func testKeys(t *testing.T, label string) (nex.Identity, nex.Public) {
	t.Helper()
	priv, pub, err := speculum.GenerateKeyPair(label, time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("GenerateKeyPair(%s): %v", label, err)
	}
	return priv.Identity, pub.Public
}

func sampleProvenanceInput(t *testing.T, id nex.Identity, pub nex.Public, payload []byte) interop.ProvenanceInput {
	t.Helper()
	dir := t.TempDir()
	artPath := filepath.Join(dir, "speculum-bin")
	if err := os.WriteFile(artPath, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	recipePath := filepath.Join(dir, "recipe.txt")
	if err := os.WriteFile(recipePath, []byte("CGO_ENABLED=0 go build -trimpath ./cmd/speculum\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC)
	env, err := speculum.AttestFile(speculum.AttestOptions{
		Identity:       id,
		ArtifactPath:   artPath,
		ArtifactName:   "speculum-bin",
		SourceRevision: "git:0123456789abcdef0123456789abcdef01234567",
		RecipeFile:     recipePath,
		RecipeNote:     "hermetic go build",
		BuilderLabel:   "builder-alpha",
		Now:            now,
	})
	if err != nil {
		t.Fatalf("AttestFile: %v", err)
	}
	verified, _, err := speculum.VerifyAttestation(&env, pub)
	if err != nil {
		t.Fatalf("VerifyAttestation: %v", err)
	}
	methodPolicySum := sha256.Sum256([]byte(`{"method":"provenance","schema":"speculum/method-policy/v1"}`))
	return interop.ProvenanceInput{
		Attestation:        verified,
		Method:             "provenance",
		MethodPolicySHA256: hex.EncodeToString(methodPolicySum[:]),
		OperatorID:         "op-west-1",
		HostID:             "host-baremetal-01",
		IsolationDomain:    "rack-7a",
		ExpiresAtUTC:       "2026-12-27T01:02:03Z",
		Environment: map[string]string{
			"GOOS":   "linux",
			"GOARCH": "amd64",
		},
	}
}

func TestNoOSExecInInterop(t *testing.T) {
	forbidden := map[string]bool{
		"os/exec":  true,
		"syscall":  true,
		"net":      true,
		"net/http": true,
		"unsafe":   true,
		"plugin":   true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		checked++
		f, err := parser.ParseFile(fset, e.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if forbidden[p] {
				t.Fatalf("%s imports forbidden package %q", e.Name(), p)
			}
		}
	}
	if checked < 6 {
		t.Fatalf("expected >= 6 go files scanned, got %d", checked)
	}
}

func TestSLSAProvenanceAndInTotoRoundTrip(t *testing.T) {
	id, pub := testKeys(t, "builder-alpha")
	input := sampleProvenanceInput(t, id, pub, []byte("hello reproducible binary\n"))

	// Also attach an SBOM binding to ensure end-to-end provenance + SBOM binding round-trip.
	cdx, err := interop.ExportCycloneDX16(input, interop.CanonicalPackage{
		Name:    "github.com/WillBeebe/nexum/v3",
		Version: "v3.3.0",
		PURL:    "pkg:golang/github.com/WillBeebe/nexum/v3@v3.3.0",
		SHA256:  strings.Repeat("ab", 32),
	})
	if err != nil {
		t.Fatalf("ExportCycloneDX16: %v", err)
	}
	cdxBytes, err := json.Marshal(cdx)
	if err != nil {
		t.Fatal(err)
	}
	_, sbomBinding, err := interop.BindSBOMBytesToAttestation(cdxBytes, input.Attestation, interop.ProvenanceBindingRequest{
		RequirePrimaryArtifact:     true,
		RequireSpeculumProperties:  true,
		ExpectedMethod:             input.Method,
		ExpectedMethodPolicySHA256: input.MethodPolicySHA256,
		ExpectedEnv:                input.Environment,
	})
	if err != nil {
		t.Fatalf("BindSBOMBytesToAttestation: %v", err)
	}
	input.SBOMBindings = []interop.SBOMBinding{sbomBinding}

	// 1. SLSA Provenance v1.0 round-trip
	slsaStmt, err := interop.ExportSLSAProvenance(input)
	if err != nil {
		t.Fatalf("ExportSLSAProvenance: %v", err)
	}
	rawSLSA, err := interop.MarshalStatement(slsaStmt)
	if err != nil {
		t.Fatalf("MarshalStatement(SLSA): %v", err)
	}
	impSLSA, err := interop.ImportProvenanceBytes(rawSLSA, interop.ImportOptions{
		ExpectedSigner:             &pub,
		RequireArtifactSize:        true,
		ExpectedArtifactSHA256:     input.Attestation.ArtifactSHA256,
		ExpectedSourceRevision:     input.Attestation.SourceRevision,
		ExpectedRecipeDigest:       input.Attestation.RecipeDigest,
		ExpectedMethod:             input.Method,
		ExpectedMethodPolicySHA256: input.MethodPolicySHA256,
	})
	if err != nil {
		t.Fatalf("ImportProvenanceBytes(SLSA): %v", err)
	}
	if impSLSA.BuildType != interop.SpeculumBuildType {
		t.Fatalf("BuildType = %q, want %q", impSLSA.BuildType, interop.SpeculumBuildType)
	}
	if impSLSA.Attestation != input.Attestation {
		t.Fatalf("imported attestation mismatch:\ngot:  %+v\nwant: %+v", impSLSA.Attestation, input.Attestation)
	}
	if impSLSA.Method != input.Method || impSLSA.MethodPolicySHA256 != input.MethodPolicySHA256 {
		t.Fatalf("method fields mismatch: got (%q, %q)", impSLSA.Method, impSLSA.MethodPolicySHA256)
	}
	if impSLSA.OperatorID != input.OperatorID || impSLSA.HostID != input.HostID || impSLSA.IsolationDomain != input.IsolationDomain {
		t.Fatalf("independence fields mismatch: got op=%q host=%q iso=%q", impSLSA.OperatorID, impSLSA.HostID, impSLSA.IsolationDomain)
	}
	if impSLSA.ExpiresAtUTC != input.ExpiresAtUTC {
		t.Fatalf("ExpiresAtUTC = %q, want %q", impSLSA.ExpiresAtUTC, input.ExpiresAtUTC)
	}
	if impSLSA.Environment["GOOS"] != "linux" || impSLSA.Environment["GOARCH"] != "amd64" {
		t.Fatalf("Environment mismatch: %+v", impSLSA.Environment)
	}
	if len(impSLSA.SBOMBindings) != 1 || impSLSA.SBOMBindings[0].CanonicalSHA256 != sbomBinding.CanonicalSHA256 {
		t.Fatalf("SBOMBindings mismatch: %+v", impSLSA.SBOMBindings)
	}

	// 2. Speculum Reproduction in-toto Statement v1 round-trip
	reproStmt, err := interop.ExportInTotoStatement(input)
	if err != nil {
		t.Fatalf("ExportInTotoStatement: %v", err)
	}
	rawRepro, err := interop.MarshalStatement(reproStmt)
	if err != nil {
		t.Fatalf("MarshalStatement(Repro): %v", err)
	}
	impRepro, err := interop.ImportProvenanceBytes(rawRepro, interop.ImportOptions{
		ExpectedSigner: &pub,
	})
	if err != nil {
		t.Fatalf("ImportProvenanceBytes(Repro): %v", err)
	}
	if impRepro.PredicateType != interop.SpeculumReproductionPredicateType {
		t.Fatalf("PredicateType = %q", impRepro.PredicateType)
	}
	if impRepro.Attestation != input.Attestation {
		t.Fatalf("repro attestation mismatch")
	}
	if len(impRepro.SBOMBindings) != 1 || impRepro.SBOMBindings[0].CanonicalSHA256 != sbomBinding.CanonicalSHA256 {
		t.Fatalf("repro SBOMBindings mismatch: %+v", impRepro.SBOMBindings)
	}
}

func TestExportVerifiedAttestationAndLargeInt64Size(t *testing.T) {
	id, pub := testKeys(t, "builder-verified")
	dir := t.TempDir()
	artPath := filepath.Join(dir, "app.tar")
	if err := os.WriteFile(artPath, []byte("tarball"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipeSum := sha256.Sum256([]byte("make build"))
	env, err := speculum.AttestFile(speculum.AttestOptions{
		Identity:       id,
		ArtifactPath:   artPath,
		SourceRevision: "v1.2.3",
		RecipeDigest:   hex.EncodeToString(recipeSum[:]),
		Now:            time.Date(2026, 12, 20, 2, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	stmt, err := interop.ExportVerifiedAttestationSLSA(&env, pub, interop.ProvenanceInput{
		Method: "byte",
	})
	if err != nil {
		t.Fatalf("ExportVerifiedAttestationSLSA: %v", err)
	}
	imp, err := interop.ImportProvenance(stmt, interop.ImportOptions{ExpectedSigner: &pub})
	if err != nil {
		t.Fatalf("ImportProvenance: %v", err)
	}
	if imp.Method != "byte" || imp.Attestation.ArtifactSize != 7 {
		t.Fatalf("unexpected imported result: %+v", imp)
	}

	// Tampered envelope must be rejected by ExportVerifiedAttestationSLSA.
	tampered := env
	tampered.Payload.SourceRevision = "v9.9.9"
	if _, err := interop.ExportVerifiedAttestationSLSA(&tampered, pub, interop.ProvenanceInput{}); !errors.Is(err, speculum.ErrTamperedAttestation) {
		t.Fatalf("tampered envelope err = %v, want ErrTamperedAttestation", err)
	}

	// Large int64 (> 2^53) must preserve exact precision via json.Number.
	const hugeSize int64 = (1 << 55) + 987654321
	in := sampleProvenanceInput(t, id, pub, []byte("x"))
	in.Attestation.ArtifactSize = hugeSize
	hugeStmt, err := interop.ExportSLSAProvenance(in)
	if err != nil {
		t.Fatal(err)
	}
	rawHuge, err := interop.MarshalStatement(hugeStmt)
	if err != nil {
		t.Fatal(err)
	}
	impHuge, err := interop.ImportProvenanceBytes(rawHuge, interop.ImportOptions{RequireArtifactSize: true})
	if err != nil {
		t.Fatalf("ImportProvenanceBytes huge size: %v", err)
	}
	if impHuge.Attestation.ArtifactSize != hugeSize {
		t.Fatalf("huge artifact size precision lost: got %d, want %d", impHuge.Attestation.ArtifactSize, hugeSize)
	}
}

func TestExternalSLSAImportAndMalformedStatements(t *testing.T) {
	// External SLSA v1.0 without Speculum-specific annotations or signer IDs.
	extSLSA := []byte(`{
	  "_type": "https://in-toto.io/Statement/v1",
	  "subject": [{
	    "name": "external-bin",
	    "digest": {"sha256": "` + strings.Repeat("11", 32) + `"}
	  }],
	  "predicateType": "https://slsa.dev/provenance/v1",
	  "predicate": {
	    "buildDefinition": {
	      "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
	      "externalParameters": {
	        "sourceRevision": "refs/tags/v2.0.0",
	        "recipeDigest": "` + strings.Repeat("22", 32) + `"
	      }
	    },
	    "runDetails": {
	      "builder": {
	        "id": "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v2.0.0"
	      }
	    }
	  }
	}`)
	imp, err := interop.ImportProvenanceBytes(extSLSA, interop.ImportOptions{})
	if err != nil {
		t.Fatalf("external SLSA import failed: %v", err)
	}
	if imp.HasArtifactSize {
		t.Fatalf("expected HasArtifactSize=false for external SLSA without size")
	}
	if imp.Attestation.SourceRevision != "refs/tags/v2.0.0" {
		t.Fatalf("SourceRevision = %q", imp.Attestation.SourceRevision)
	}
	if _, err := interop.ImportProvenanceBytes(extSLSA, interop.ImportOptions{RequireSpeculumSigner: true}); !errors.Is(err, interop.ErrMissingData) {
		t.Fatalf("RequireSpeculumSigner err = %v, want ErrMissingData", err)
	}
	if _, err := interop.ImportProvenanceBytes(extSLSA, interop.ImportOptions{RequireArtifactSize: true}); !errors.Is(err, interop.ErrMissingData) {
		t.Fatalf("RequireArtifactSize err = %v, want ErrMissingData", err)
	}

	malformedCases := []struct {
		name string
		raw  string
		want error
	}{
		{
			name: "empty",
			raw:  "",
			want: interop.ErrMissingData,
		},
		{
			name: "duplicate_case_variant_key",
			raw:  `{"_type":"https://in-toto.io/Statement/v1","_Type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"` + strings.Repeat("a", 64) + `"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}`,
			want: interop.ErrMalformedJSON,
		},
		{
			name: "trailing_json",
			raw:  string(extSLSA) + ` {"extra":true}`,
			want: interop.ErrMalformedJSON,
		},
		{
			name: "unknown_field",
			raw:  `{"_type":"https://in-toto.io/Statement/v1","extraField":1,"subject":[{"name":"a","digest":{"sha256":"` + strings.Repeat("a", 64) + `"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}`,
			want: interop.ErrMalformedJSON,
		},
		{
			name: "wrong_type",
			raw:  `{"_type":"https://in-toto.io/Statement/v0.1","subject":[{"name":"a","digest":{"sha256":"` + strings.Repeat("a", 64) + `"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"b","externalParameters":{"sourceRevision":"s","recipeDigest":"` + strings.Repeat("a", 64) + `"}},"runDetails":{"builder":{"id":"x"}}}}`,
			want: interop.ErrUnsupportedFormat,
		},
		{
			name: "empty_sha256_with_nonzero_size",
			raw:  `{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},"annotations":{"speculum.artifactSize":10}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{"buildDefinition":{"buildType":"b","externalParameters":{"sourceRevision":"s","recipeDigest":"` + strings.Repeat("a", 64) + `"}},"runDetails":{"builder":{"id":"x"}}}}`,
			want: interop.ErrDigestMismatch,
		},
	}
	for _, tc := range malformedCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := interop.ImportProvenanceBytes([]byte(tc.raw), interop.ImportOptions{}); !errors.Is(err, tc.want) {
				t.Fatalf("case %s: err = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestDSSEPAEAndVerificationSecurity(t *testing.T) {
	pae := interop.DSSEPAE(interop.InTotoPayloadType, []byte("abc"))
	wantPAE := "DSSEv1 28 application/vnd.in-toto+json 3 abc"
	if string(pae) != wantPAE {
		t.Fatalf("DSSEPAE = %q, want %q", string(pae), wantPAE)
	}

	idA, pubA := testKeys(t, "signer-a")
	idB, pubB := testKeys(t, "signer-b")
	input := sampleProvenanceInput(t, idA, pubA, []byte("dsse-payload"))
	stmt, err := interop.ExportSLSAProvenance(input)
	if err != nil {
		t.Fatal(err)
	}
	env, err := interop.SignStatementDSSE(idA, stmt)
	if err != nil {
		t.Fatalf("SignStatementDSSE: %v", err)
	}
	verifiedStmt, err := interop.VerifyStatementDSSE(env, pubA)
	if err != nil {
		t.Fatalf("VerifyStatementDSSE: %v", err)
	}
	if verifiedStmt.Subject[0].Name != "speculum-bin" {
		t.Fatalf("unexpected verified statement subject: %+v", verifiedStmt.Subject)
	}

	// Wrong key must fail.
	if _, err := interop.VerifyStatementDSSE(env, pubB); !errors.Is(err, interop.ErrSignatureInvalid) {
		t.Fatalf("wrong key err = %v, want ErrSignatureInvalid", err)
	}

	// Tampered payloadType must fail PAE check.
	tamperedType := env
	tamperedType.PayloadType = "application/json"
	if _, err := interop.VerifyDSSE(tamperedType, pubA); !errors.Is(err, interop.ErrSignatureInvalid) {
		t.Fatalf("tampered payloadType err = %v, want ErrSignatureInvalid", err)
	}

	// Spoofed signature matching pinned KeyID must fail even if another signature exists.
	spoofed := env
	badSig := make([]byte, ed25519.SignatureSize)
	spoofed.Signatures = []interop.DSSESignature{
		{KeyID: pubA.ID(), Sig: base64.StdEncoding.EncodeToString(badSig)},
		{KeyID: pubB.ID(), Sig: env.Signatures[0].Sig},
	}
	if _, err := interop.VerifyDSSE(spoofed, pubA); !errors.Is(err, interop.ErrSignatureInvalid) {
		t.Fatalf("spoofed keyid err = %v, want ErrSignatureInvalid", err)
	}

	// Duplicate KeyID rejected.
	dup := env
	dup.Signatures = append(dup.Signatures, env.Signatures[0])
	if _, err := interop.VerifyDSSE(dup, pubA); !errors.Is(err, interop.ErrInteropInvalid) {
		t.Fatalf("duplicate keyid err = %v, want ErrInteropInvalid", err)
	}
	_ = idB
}

func TestSigstoreBundlesAndReferenceFormatting(t *testing.T) {
	id, pub := testKeys(t, "sigstore-signer")
	_, otherPub := testKeys(t, "other-signer")

	artifact := []byte("sigstore verified artifact bytes")
	sum := sha256.Sum256(artifact)
	artHex := hex.EncodeToString(sum[:])

	// DigestRef formatting / parsing round-trip.
	dref, err := interop.FormatDigestRef("SHA-256", strings.ToUpper(artHex))
	if err != nil {
		t.Fatalf("FormatDigestRef: %v", err)
	}
	if dref != "sha256:"+artHex {
		t.Fatalf("FormatDigestRef = %q", dref)
	}
	alg, parsedHex, raw32, err := interop.ParseDigestRef(dref)
	if err != nil || alg != "sha256" || parsedHex != artHex || !bytes.Equal(raw32, sum[:]) {
		t.Fatalf("ParseDigestRef failed: alg=%q hex=%q err=%v", alg, parsedHex, err)
	}
	if _, _, _, err := interop.ParseDigestRef("sha256:ZZZZ"); !errors.Is(err, interop.ErrInteropInvalid) {
		t.Fatalf("bad digest ref err = %v", err)
	}

	// 1. Offline MessageSignature digest bundle.
	msgBundle, err := interop.SignSigstoreMessageBundle(id, artHex)
	if err != nil {
		t.Fatalf("SignSigstoreMessageBundle: %v", err)
	}
	msgBytes, err := interop.MarshalSigstoreBundle(msgBundle)
	if err != nil {
		t.Fatalf("MarshalSigstoreBundle: %v", err)
	}
	ref, err := interop.FormatSigstoreReference(msgBundle)
	if err != nil {
		t.Fatalf("FormatSigstoreReference: %v", err)
	}
	if ref.ContentKind != "messageSignature" || ref.DigestRef != "sha256:"+artHex || !strings.HasPrefix(ref.SignatureRef, "ed25519-sha256:") {
		t.Fatalf("unexpected SigstoreReference: %+v", ref)
	}
	res, err := interop.VerifySigstoreBundleBytes(msgBytes, pub, interop.SigstoreVerifyOptions{
		ExpectedArtifactSHA256: artHex,
	})
	if err != nil {
		t.Fatalf("VerifySigstoreBundleBytes(messageSignature): %v", err)
	}
	if !res.Verified || res.ArtifactSHA256 != artHex || res.SignatureRef != ref.SignatureRef {
		t.Fatalf("unexpected messageSignature verify result: %+v", res)
	}

	// PureEd25519 over raw artifact bytes also works when ArtifactBytes are supplied.
	pureSig := ed25519.Sign(id.Signing, artifact)
	md, _ := interop.FormatSigstoreMessageDigest(artHex)
	pureBundle := interop.SigstoreBundle{
		MediaType: interop.SigstoreBundleMediaTypeV03,
		VerificationMaterial: interop.SigstoreVerificationMaterial{
			PublicKey: &interop.SigstorePublicKey{Hint: pub.ID()},
		},
		MessageSignature: &interop.SigstoreMessageSignature{
			MessageDigest: md,
			Signature:     base64.StdEncoding.EncodeToString(pureSig),
		},
	}
	if _, err := interop.VerifySigstoreBundle(pureBundle, pub, interop.SigstoreVerifyOptions{}); !errors.Is(err, interop.ErrSignatureInvalid) {
		t.Fatalf("pure message sig without ArtifactBytes err = %v, want ErrSignatureInvalid", err)
	}
	if _, err := interop.VerifySigstoreBundle(pureBundle, pub, interop.SigstoreVerifyOptions{ArtifactBytes: artifact}); err != nil {
		t.Fatalf("pure message sig with ArtifactBytes failed: %v", err)
	}

	// 2. DSSE SLSA bundle.
	input := sampleProvenanceInput(t, id, pub, artifact)
	dsseBundle, err := interop.ExportAttestationSigstoreBundle(id, input)
	if err != nil {
		t.Fatalf("ExportAttestationSigstoreBundle: %v", err)
	}
	dsseBytes, err := interop.MarshalSigstoreBundle(dsseBundle)
	if err != nil {
		t.Fatalf("MarshalSigstoreBundle(dsse): %v", err)
	}
	dsseRes, err := interop.VerifySigstoreBundleBytes(dsseBytes, pub, interop.SigstoreVerifyOptions{
		ExpectedArtifactSHA256: artHex,
		ArtifactBytes:          artifact,
		ExpectedPayloadType:    interop.InTotoPayloadType,
	})
	if err != nil {
		t.Fatalf("VerifySigstoreBundleBytes(dsse): %v", err)
	}
	if dsseRes.Provenance == nil || dsseRes.Provenance.Attestation != input.Attestation {
		t.Fatalf("DSSE bundle provenance mismatch: %+v", dsseRes.Provenance)
	}

	// Negative Sigstore security tests.
	if _, err := interop.VerifySigstoreBundle(msgBundle, otherPub, interop.SigstoreVerifyOptions{}); !errors.Is(err, interop.ErrSignatureInvalid) {
		t.Fatalf("wrong pinned key err = %v, want ErrSignatureInvalid", err)
	}
	if _, err := interop.VerifySigstoreBundle(msgBundle, pub, interop.SigstoreVerifyOptions{
		ExpectedArtifactSHA256: strings.Repeat("ff", 32),
	}); !errors.Is(err, interop.ErrDigestMismatch) {
		t.Fatalf("mismatched expected digest err = %v, want ErrDigestMismatch", err)
	}
	if _, err := interop.VerifySigstoreBundle(msgBundle, pub, interop.SigstoreVerifyOptions{
		ArtifactBytes: []byte("wrong bytes"),
	}); !errors.Is(err, interop.ErrDigestMismatch) {
		t.Fatalf("mismatched ArtifactBytes err = %v, want ErrDigestMismatch", err)
	}

	both := msgBundle
	both.DSSEEnvelope = dsseBundle.DSSEEnvelope
	if _, err := interop.VerifySigstoreBundle(both, pub, interop.SigstoreVerifyOptions{}); !errors.Is(err, interop.ErrInteropInvalid) {
		t.Fatalf("both content branches set err = %v, want ErrInteropInvalid", err)
	}
	x509Bundle := msgBundle
	x509Bundle.VerificationMaterial.X509CertificateChain = json.RawMessage(`{"certificates":[]}`)
	if _, err := interop.VerifySigstoreBundle(x509Bundle, pub, interop.SigstoreVerifyOptions{}); !errors.Is(err, interop.ErrUnsupportedFormat) {
		t.Fatalf("x509 material err = %v, want ErrUnsupportedFormat", err)
	}
	badAlg := msgBundle
	badAlg.MessageSignature.MessageDigest.Algorithm = "SHA1"
	if _, err := interop.VerifySigstoreBundle(badAlg, pub, interop.SigstoreVerifyOptions{}); !errors.Is(err, interop.ErrUnsupportedFormat) {
		t.Fatalf("bad alg err = %v, want ErrUnsupportedFormat", err)
	}
}

func TestSPDX23AndSPDX30RoundTripAndDeterminism(t *testing.T) {
	id, pub := testKeys(t, "sbom-signer")
	input := sampleProvenanceInput(t, id, pub, []byte("sbom artifact"))
	depA := interop.CanonicalPackage{
		Name:    "zeta-lib",
		Version: "1.0.0",
		PURL:    "pkg:golang/example.com/zeta@v1.0.0",
		SHA256:  strings.Repeat("aa", 32),
	}
	depB := interop.CanonicalPackage{
		Name:    "alpha-lib",
		Version: "2.1.0",
		PURL:    "pkg:golang/example.com/alpha@v2.1.0",
		SHA256:  strings.Repeat("bb", 32),
	}

	// SPDX 2.3 export & canonical digest invariance under package reordering.
	spdx23A, err := interop.ExportSPDX23(input, depA, depB)
	if err != nil {
		t.Fatalf("ExportSPDX23 A: %v", err)
	}
	spdx23B, err := interop.ExportSPDX23(input, depB, depA)
	if err != nil {
		t.Fatalf("ExportSPDX23 B: %v", err)
	}
	raw23A, _ := json.MarshalIndent(spdx23A, "", "  ")
	raw23B, _ := json.Marshal(spdx23B)

	canon23A, err := interop.ParseSBOM(raw23A)
	if err != nil {
		t.Fatalf("ParseSBOM(spdx23A): %v", err)
	}
	canon23B, err := interop.ParseSBOM(raw23B)
	if err != nil {
		t.Fatalf("ParseSBOM(spdx23B): %v", err)
	}
	if canon23A.Format != interop.SBOMFormatSPDX23 || len(canon23A.Packages) != 3 {
		t.Fatalf("unexpected canon23A: format=%q pkgs=%d", canon23A.Format, len(canon23A.Packages))
	}
	if canon23A.CanonicalSHA256 != canon23B.CanonicalSHA256 {
		t.Fatalf("SPDX 2.3 canonical digest differed on reordered packages: %s vs %s", canon23A.CanonicalSHA256, canon23B.CanonicalSHA256)
	}

	binding23, err := interop.BindSBOMToProvenance(canon23A, interop.ProvenanceBindingRequest{
		ExpectedArtifactSHA256:     input.Attestation.ArtifactSHA256,
		ExpectedArtifactName:       input.Attestation.ArtifactName,
		RequirePrimaryArtifact:     true,
		ExpectedSourceRevision:     input.Attestation.SourceRevision,
		ExpectedRecipeDigest:       input.Attestation.RecipeDigest,
		ExpectedMethod:             input.Method,
		ExpectedMethodPolicySHA256: input.MethodPolicySHA256,
		RequireSpeculumProperties:  true,
		ExpectedEnv:                input.Environment,
	})
	if err != nil {
		t.Fatalf("BindSBOMToProvenance(spdx23): %v", err)
	}
	if binding23.BoundArtifactSHA256 != input.Attestation.ArtifactSHA256 || len(binding23.EnvironmentClaims) != 2 {
		t.Fatalf("unexpected SPDX 2.3 binding: %+v", binding23)
	}

	// SPDX 3.0 export & canonical digest invariance under @graph reordering + inline CreationInfo.
	spdx30A, err := interop.ExportSPDX30(input, depA, depB)
	if err != nil {
		t.Fatalf("ExportSPDX30: %v", err)
	}
	spdx30B, err := interop.ExportSPDX30(input, depB, depA)
	if err != nil {
		t.Fatalf("ExportSPDX30 B: %v", err)
	}
	raw30A, _ := json.Marshal(spdx30A)
	raw30B, _ := json.MarshalIndent(spdx30B, "", " ")

	canon30A, err := interop.ParseSBOM(raw30A)
	if err != nil {
		t.Fatalf("ParseSBOM(spdx30A): %v", err)
	}
	canon30B, err := interop.ParseSBOM(raw30B)
	if err != nil {
		t.Fatalf("ParseSBOM(spdx30B): %v", err)
	}
	if canon30A.Format != interop.SBOMFormatSPDX30 || canon30A.CanonicalSHA256 != canon30B.CanonicalSHA256 {
		t.Fatalf("SPDX 3.0 canonical mismatch: fmt=%q %s vs %s", canon30A.Format, canon30A.CanonicalSHA256, canon30B.CanonicalSHA256)
	}
	if _, err := interop.BindSBOMToProvenance(canon30A, interop.ProvenanceBindingRequest{
		ExpectedArtifactSHA256:    input.Attestation.ArtifactSHA256,
		RequirePrimaryArtifact:    true,
		RequireSpeculumProperties: true,
		ExpectedSourceRevision:    input.Attestation.SourceRevision,
		ExpectedRecipeDigest:      input.Attestation.RecipeDigest,
		ExpectedEnv:               input.Environment,
	}); err != nil {
		t.Fatalf("BindSBOMToProvenance(spdx30): %v", err)
	}

	// SPDX 3.0 with array @context and inline creationInfo object.
	spdx30Inline := []byte(`{
	  "@context": ["https://spdx.org/rdf/3.0.1/spdx-context.jsonld"],
	  "@graph": [
	    {
	      "type": "SpdxDocument",
	      "spdxId": "https://example.org/doc",
	      "name": "inline-doc",
	      "creationInfo": {
	        "specVersion": "3.0.1",
	        "created": "2026-12-20T00:00:00Z",
	        "createdBy": ["https://example.org/tool"]
	      },
	      "rootElement": ["https://example.org/file1"]
	    },
	    {
	      "type": "software_File",
	      "spdxId": "https://example.org/file1",
	      "name": "inline-bin",
	      "creationInfo": {
	        "specVersion": "3.0.1",
	        "created": "2026-12-20T00:00:00Z",
	        "createdBy": ["https://example.org/tool"]
	      },
	      "verifiedUsing": [
	        {"type": "Hash", "algorithm": "sha256", "hashValue": "` + strings.ToUpper(input.Attestation.ArtifactSHA256) + `"}
	      ]
	    }
	  ]
	}`)
	canonInline, err := interop.ParseSPDX30(spdx30Inline)
	if err != nil {
		t.Fatalf("ParseSPDX30 inline: %v", err)
	}
	if canonInline.Packages[0].SHA256 != input.Attestation.ArtifactSHA256 {
		t.Fatalf("uppercase SPDX 3.0 hash was not normalized to lowercase")
	}
}

func TestCycloneDX15And16AndMalformedSBOMs(t *testing.T) {
	id, pub := testKeys(t, "cdx-signer")
	input := sampleProvenanceInput(t, id, pub, []byte("cyclonedx binary"))
	depA := interop.CanonicalPackage{Name: "pkg-a", Version: "1.0.0", SHA256: strings.Repeat("cc", 32)}
	depB := interop.CanonicalPackage{Name: "pkg-b", Version: "2.0.0", SHA256: strings.Repeat("dd", 32)}

	// CycloneDX 1.5 round-trip.
	bom15, err := interop.ExportCycloneDX(interop.CycloneDXSpecVersion15, input, depA, depB)
	if err != nil {
		t.Fatalf("ExportCycloneDX 1.5: %v", err)
	}
	raw15, _ := json.Marshal(bom15)
	canon15, err := interop.ParseSBOM(raw15)
	if err != nil {
		t.Fatalf("ParseSBOM(1.5): %v", err)
	}
	if canon15.Format != interop.SBOMFormatCycloneDX15 {
		t.Fatalf("format = %q, want cyclonedx-1.5", canon15.Format)
	}

	// CycloneDX 1.6 deterministic serialNumber + component reorder invariance.
	bom16A, err := interop.ExportCycloneDX16(input, depA, depB)
	if err != nil {
		t.Fatalf("ExportCycloneDX16 A: %v", err)
	}
	bom16B, err := interop.ExportCycloneDX16(input, depB, depA)
	if err != nil {
		t.Fatalf("ExportCycloneDX16 B: %v", err)
	}
	if bom16A.SerialNumber != bom16B.SerialNumber {
		t.Fatalf("deterministic serialNumber differed: %q vs %q", bom16A.SerialNumber, bom16B.SerialNumber)
	}
	raw16A, _ := json.Marshal(bom16A)
	raw16B, _ := json.MarshalIndent(bom16B, "", "  ")
	canon16A, err := interop.ParseSBOM(raw16A)
	if err != nil {
		t.Fatalf("ParseSBOM(1.6 A): %v", err)
	}
	canon16B, err := interop.ParseSBOM(raw16B)
	if err != nil {
		t.Fatalf("ParseSBOM(1.6 B): %v", err)
	}
	if canon16A.CanonicalSHA256 != canon16B.CanonicalSHA256 {
		t.Fatalf("CycloneDX 1.6 canonical digest differed under component reordering")
	}

	// Binding failures on mismatched provenance/environment.
	if _, err := interop.BindSBOMToProvenance(canon16A, interop.ProvenanceBindingRequest{
		ExpectedArtifactSHA256: strings.Repeat("ee", 32),
		RequirePrimaryArtifact: true,
	}); !errors.Is(err, interop.ErrDigestMismatch) {
		t.Fatalf("mismatched artifact err = %v, want ErrDigestMismatch", err)
	}
	if _, err := interop.BindSBOMToProvenance(canon16A, interop.ProvenanceBindingRequest{
		ExpectedSourceRevision: "git:wrong",
	}); !errors.Is(err, interop.ErrInteropInvalid) {
		t.Fatalf("mismatched source_revision err = %v, want ErrInteropInvalid", err)
	}
	if _, err := interop.BindSBOMToProvenance(canon16A, interop.ProvenanceBindingRequest{
		ExpectedEnv: map[string]string{"GOOS": "darwin"},
	}); !errors.Is(err, interop.ErrInteropInvalid) {
		t.Fatalf("mismatched env err = %v, want ErrInteropInvalid", err)
	}

	tamperedCanon := canon16A
	tamperedCanon.Packages[0].Name = "tampered"
	if _, err := interop.BindSBOMToProvenance(tamperedCanon, interop.ProvenanceBindingRequest{}); !errors.Is(err, interop.ErrDigestMismatch) {
		t.Fatalf("tampered canonical sbom err = %v, want ErrDigestMismatch", err)
	}

	// Malformed SBOM negative suite across SPDX 2.3, SPDX 3.0, and CycloneDX.
	badSBOMs := []struct {
		name string
		raw  string
		want error
	}{
		{
			name: "spdx23_bad_version",
			raw:  `{"spdxVersion":"SPDX-2.2","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"x","documentNamespace":"https://x","creationInfo":{"created":"2026-12-20T00:00:00Z","creators":["Tool: t"]},"packages":[{"name":"p","SPDXID":"SPDXRef-P"}]}`,
			want: interop.ErrUnsupportedFormat,
		},
		{
			name: "spdx23_dup_id",
			raw:  `{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"x","documentNamespace":"https://x","creationInfo":{"created":"2026-12-20T00:00:00Z","creators":["Tool: t"]},"packages":[{"name":"p1","SPDXID":"SPDXRef-P"},{"name":"p2","SPDXID":"SPDXRef-P"}]}`,
			want: interop.ErrInteropInvalid,
		},
		{
			name: "spdx23_bad_sha256",
			raw:  `{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"x","documentNamespace":"https://x","creationInfo":{"created":"2026-12-20T00:00:00Z","creators":["Tool: t"]},"packages":[{"name":"p1","SPDXID":"SPDXRef-P","checksums":[{"algorithm":"SHA256","checksumValue":"abcd"}]}]}`,
			want: interop.ErrInteropInvalid,
		},
		{
			name: "spdx30_bad_context",
			raw:  `{"@context":"https://example.org/other.jsonld","@graph":[{"type":"SpdxDocument","spdxId":"d","creationInfo":{"specVersion":"3.0.0","created":"2026-12-20T00:00:00Z","createdBy":["t"]}}]}`,
			want: interop.ErrUnsupportedFormat,
		},
		{
			name: "spdx30_dangling_creation_info",
			raw:  `{"@context":"https://spdx.org/rdf/3.0.0/spdx-context.jsonld","@graph":[{"type":"SpdxDocument","spdxId":"d","creationInfo":"_:missing"}]}`,
			want: interop.ErrMissingData,
		},
		{
			name: "spdx30_unexpected_top_key",
			raw:  `{"@context":"https://spdx.org/rdf/3.0.0/spdx-context.jsonld","@graph":[],"bogus":1}`,
			want: interop.ErrMalformedJSON,
		},
		{
			name: "cdx_bad_spec_version",
			raw:  `{"bomFormat":"CycloneDX","specVersion":"1.4","components":[{"type":"library","name":"a"}]}`,
			want: interop.ErrUnsupportedFormat,
		},
		{
			name: "cdx_bad_serial_uuid",
			raw:  `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"urn:uuid:not-valid","components":[{"type":"library","name":"a"}]}`,
			want: interop.ErrInteropInvalid,
		},
		{
			name: "cdx_dup_bom_ref",
			raw:  `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","bom-ref":"dup","name":"a","components":[{"type":"library","bom-ref":"dup","name":"b"}]}]}`,
			want: interop.ErrInteropInvalid,
		},
		{
			name: "cdx_dup_speculum_prop",
			raw:  `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a"}],"properties":[{"name":"speculum:source_revision","value":"v1"},{"name":"speculum:source_revision","value":"v2"}]}`,
			want: interop.ErrInteropInvalid,
		},
		{
			name: "cdx_bad_hash",
			raw:  `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"a","hashes":[{"alg":"SHA-256","content":"zzzz"}]}]}`,
			want: interop.ErrInteropInvalid,
		},
		{
			name: "unknown_sbom_format",
			raw:  `{"hello":"world"}`,
			want: interop.ErrUnsupportedFormat,
		},
	}
	for _, tc := range badSBOMs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := interop.ParseSBOM([]byte(tc.raw)); !errors.Is(err, tc.want) {
				t.Fatalf("case %s: err = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

func TestNestedCycloneDXMetadataPropsAndExternalReorder(t *testing.T) {
	artHex := strings.Repeat("12", 32)
	dep1Hex := strings.Repeat("34", 32)
	dep2Hex := strings.Repeat("56", 32)
	toolchainHex := strings.Repeat("78", 32)

	rawA := []byte(`{
	  "bomFormat": "CycloneDX",
	  "specVersion": "1.5",
	  "serialNumber": "urn:uuid:12345678-1234-5234-8234-1234567890ab",
	  "version": 1,
	  "metadata": {
	    "timestamp": "2026-12-20T00:00:00Z",
	    "component": {
	      "type": "application",
	      "bom-ref": "app-root",
	      "name": "my-app",
	      "hashes": [{"alg": "SHA-256", "content": "` + artHex + `"}]
	    },
	    "properties": [
	      {"name": "speculum:goos", "value": "linux"},
	      {"name": "speculum:goarch", "value": "arm64"},
	      {"name": "speculum:toolchain_digest", "value": "` + toolchainHex + `"},
	      {"name": "speculum:env:CGO_ENABLED", "value": "0"}
	    ]
	  },
	  "components": [
	    {
	      "type": "library",
	      "bom-ref": "lib-1",
	      "group": "example.org",
	      "name": "parent-lib",
	      "version": "1.0.0",
	      "hashes": [{"alg": "SHA-256", "content": "` + dep1Hex + `"}],
	      "components": [
	        {
	          "type": "library",
	          "bom-ref": "lib-2",
	          "name": "child-lib",
	          "version": "0.2.0",
	          "hashes": [{"alg": "SHA-256", "content": "` + dep2Hex + `"}]
	        }
	      ]
	    }
	  ]
	}`)

	// Same BOM with reordered properties, reordered components, and uppercase SHA-256 hex.
	rawB := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:12345678-1234-5234-8234-1234567890ab","version":1,"metadata":{"timestamp":"2026-12-20T00:00:00Z","properties":[{"name":"speculum:env:CGO_ENABLED","value":"0"},{"name":"speculum:toolchain_digest","value":"` + toolchainHex + `"},{"name":"speculum:goarch","value":"arm64"},{"name":"speculum:goos","value":"linux"}],"component":{"type":"application","bom-ref":"app-root","name":"my-app","hashes":[{"alg":"SHA-256","content":"` + strings.ToUpper(artHex) + `"}]}},"components":[{"type":"library","bom-ref":"lib-2","name":"child-lib","version":"0.2.0","hashes":[{"alg":"SHA-256","content":"` + dep2Hex + `"}]},{"type":"library","bom-ref":"lib-1","group":"example.org","name":"parent-lib","version":"1.0.0","hashes":[{"alg":"SHA-256","content":"` + dep1Hex + `"}]}]}`)

	cA, err := interop.ParseSBOM(rawA)
	if err != nil {
		t.Fatalf("ParseSBOM(rawA): %v", err)
	}
	cB, err := interop.ParseSBOM(rawB)
	if err != nil {
		t.Fatalf("ParseSBOM(rawB): %v", err)
	}
	if len(cA.Packages) != 3 {
		t.Fatalf("expected 3 flattened packages, got %d", len(cA.Packages))
	}
	if cA.CanonicalSHA256 != cB.CanonicalSHA256 {
		t.Fatalf("reordered external CycloneDX canonical digest mismatch: %s vs %s", cA.CanonicalSHA256, cB.CanonicalSHA256)
	}
	binding, err := interop.BindSBOMToProvenance(cA, interop.ProvenanceBindingRequest{
		ExpectedArtifactSHA256: artHex,
		ExpectedArtifactName:   "my-app",
		RequirePrimaryArtifact: true,
		ExpectedEnv: map[string]string{
			"GOOS":             "linux",
			"GOARCH":           "arm64",
			"CGO_ENABLED":      "0",
			"toolchain_digest": toolchainHex,
		},
	})
	if err != nil {
		t.Fatalf("BindSBOMToProvenance: %v", err)
	}
	if len(binding.EnvironmentClaims) != 4 {
		t.Fatalf("expected 4 env claims, got %d: %+v", len(binding.EnvironmentClaims), binding.EnvironmentClaims)
	}
}

func TestSigstoreAndDSSEMalformedJSON(t *testing.T) {
	id, pub := testKeys(t, "malformed-tester")
	dsse, err := interop.SignDSSE(id, "text/plain", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	rawDSSE, err := interop.MarshalDSSE(dsse)
	if err != nil {
		t.Fatal(err)
	}
	parsedDSSE, err := interop.ParseDSSE(rawDSSE)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := interop.VerifyDSSE(parsedDSSE, pub); err != nil || string(got) != "hello" {
		t.Fatalf("VerifyDSSE round-trip failed: got=%q err=%v", string(got), err)
	}

	if _, err := interop.ParseDSSE([]byte(`{"payloadType":"text/plain","PayloadType":"text/plain","payload":"aGk=","signatures":[{"sig":"AA=="}]}`)); !errors.Is(err, interop.ErrMalformedJSON) {
		t.Fatalf("duplicate key DSSE err = %v, want ErrMalformedJSON", err)
	}
	if _, err := interop.ParseDSSE(append(rawDSSE, []byte(" {}")...)); !errors.Is(err, interop.ErrMalformedJSON) {
		t.Fatalf("trailing DSSE err = %v, want ErrMalformedJSON", err)
	}
	if _, err := interop.ParseSigstoreBundle([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","verificationMaterial":{},"messageSignature":{"messageDigest":{"algorithm":"SHA2_256","digest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},"signature":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}`)); !errors.Is(err, interop.ErrMissingData) {
		t.Fatalf("missing publicKey sigstore err = %v, want ErrMissingData", err)
	}
	if _, err := interop.ParseSigstoreBundle([]byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.2+json","verificationMaterial":{"publicKey":{"hint":"` + pub.ID() + `"}}}`)); !errors.Is(err, interop.ErrUnsupportedFormat) {
		t.Fatalf("wrong mediaType sigstore err = %v, want ErrUnsupportedFormat", err)
	}
}

func TestBindSBOMPreservesSHA256Past64Digests(t *testing.T) {
	artHex := hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))
	digests := map[string]string{"sha256": artHex}
	for i := 0; i < 65; i++ {
		k := "custom-" + string([]byte{'0' + byte(i/10), '0' + byte(i%10)})
		digests[k] = hex.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, 32))
	}
	sbom := interop.CanonicalSBOM{
		Schema:      interop.CanonicalSBOMSchema,
		Format:      interop.SBOMFormatCycloneDX15,
		SpecVersion: "1.5",
		DocumentID:  "urn:uuid:12345678-1234-5234-8234-1234567890ab",
		Packages: []interop.CanonicalPackage{{
			ID:        "app-root",
			Name:      "my-app",
			IsPrimary: true,
			Digests:   digests, // SHA256 empty, >64 digest keys with "sha256" inside Digests
		}},
	}
	cd, err := interop.ComputeCanonicalSBOMDigest(sbom)
	if err != nil {
		t.Fatalf("ComputeCanonicalSBOMDigest: %v", err)
	}
	sbom.CanonicalSHA256 = cd
	binding, err := interop.BindSBOMToProvenance(sbom, interop.ProvenanceBindingRequest{
		ExpectedArtifactSHA256: artHex,
		ExpectedArtifactName:   "my-app",
		RequirePrimaryArtifact: true,
	})
	if err != nil {
		t.Fatalf("BindSBOMToProvenance with >64 digests failed: %v", err)
	}
	if binding.BoundArtifactSHA256 != artHex {
		t.Fatalf("BoundArtifactSHA256 = %q, want %q", binding.BoundArtifactSHA256, artHex)
	}
}
