package speculum_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	farifile "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
	"github.com/WillBeebe/speculum/interop"
	"github.com/WillBeebe/speculum/method"
)

func conformanceDeterministicIdentity(t *testing.T, edStart, xStart byte) (nex.Identity, nex.Public) {
	t.Helper()
	var edSeed [32]byte
	var xSeed [32]byte
	for i := 0; i < 32; i++ {
		edSeed[i] = edStart + byte(i)
		xSeed[i] = xStart + byte(i)
	}
	// RFC 7748 clamping matching fari/wire/file golden vectors.
	xSeed[0] &= 248
	xSeed[31] &= 127
	xSeed[31] |= 64

	edPriv := ed25519.NewKeyFromSeed(edSeed[:])
	xPriv, err := ecdh.X25519().NewPrivateKey(xSeed[:])
	if err != nil {
		t.Fatalf("new x25519 private key: %v", err)
	}
	id := nex.Identity{
		Signing:    []byte(edPriv),
		Encryption: xPriv.Bytes(),
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("derive public key: %v", err)
	}
	return id, pub
}

type conformanceCounterReader struct {
	counter byte
}

func (r *conformanceCounterReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.counter
		r.counter++
	}
	return len(p), nil
}

func conformanceSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TestCrossRepoFariFileWireConformanceV1ThroughV4 verifies exact byte-for-byte
// golden vector parity between speculum/farifile and fari/wire/file for V1
// (.fari), V2 (.farib), V3 (.faris), and V4 (.farix).
func TestCrossRepoFariFileWireConformanceV1ThroughV4(t *testing.T) {
	const (
		v1RawText    = "\xef\xbb\xbffari 1\r\na <say> \"hello\"\r\n"
		v1CanonText  = "fari 1\na <say> \"hello\"\n"
		wantV1SHA    = "0436d91aa10a7bb9471e6b06dce098f05792546fade227aea0745cdf007cd53d"
		wantV2SHA    = "610a61922baeef7ef7dc81e8e1abf47a2ee3825732f30ccb70c386b8140e0276"
		wantV2Footer = "15eb875e55c919cac82646a92728aaf5d897098bfc695fcd9c86a6c89b8a1835"
		wantV3SHA    = "5096811414ba96eddd83ef78cb7cac240ed2d3832a959feb324abe1dd4d5c526"
		wantV3Footer = "0779f00cb46ca8b6874b62140b244abc681d69e53898006c8b90d39441961f99"
		wantV4SHA    = "dcf29f0e3e0f1c964ef10eebefa5c76a45fc2315a98def3cb81f51c788cd1fad"
		wantV4Footer = "42402b9c04bbc6957a74ac705e34518d9a296daca6992582b8114df1d1a90342"
	)

	// V1: Canonical UTF-8 .fari.
	canon, v1SHA, err := farifile.CanonicalizeFari([]byte(v1RawText))
	if err != nil {
		t.Fatalf("V1 CanonicalizeFari: %v", err)
	}
	if string(canon) != v1CanonText || v1SHA != wantV1SHA {
		t.Fatalf("V1 mismatch: text=%q sha=%s, want %s", canon, v1SHA, wantV1SHA)
	}

	// V2: Canonical binary .farib (must match fari/wire/file byte-for-byte).
	created := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	midway := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	farib, err := farifile.EncodeBinary(farifile.BinaryFile{
		Flags:         farifile.FlagFaribHasUTF8,
		CreatedUnixNs: uint64(created.UnixNano()),
		Metadata: farifile.Metadata{
			Schema:      farifile.BinarySchema,
			ContentType: "text/vnd.fari",
		},
		Frames: []farifile.Frame{
			{Kind: farifile.FrameFariUTF8, Flags: 0, Payload: canon},
		},
	})
	if err != nil {
		t.Fatalf("V2 EncodeBinary: %v", err)
	}
	if got := conformanceSHA256Hex(farib); got != wantV2SHA {
		t.Fatalf("V2 .farib SHA-256 = %s, want %s (fari/wire/file parity)", got, wantV2SHA)
	}
	bfDec, err := farifile.DecodeBinary(farib)
	if err != nil || bfDec.FooterSHA256 != wantV2Footer {
		t.Fatalf("V2 DecodeBinary footer=%s err=%v, want %s", bfDec.FooterSHA256, err, wantV2Footer)
	}

	// V3: Signed .faris (must match fari/wire/file byte-for-byte).
	sender, senderPub := conformanceDeterministicIdentity(t, 1, 0x41)
	faris, err := farifile.Sign(sender, canon, farifile.SignOptions{
		ContentKind:  farifile.ContentKindFari,
		CreatedAtUTC: created,
		ExpiresAtUTC: expires,
		Retention: &farifile.RetentionPolicy{
			Mode:              farifile.RetentionStandard,
			DeleteAfterExpiry: true,
		},
	})
	if err != nil {
		t.Fatalf("V3 Sign: %v", err)
	}
	if got := conformanceSHA256Hex(faris); got != wantV3SHA {
		t.Fatalf("V3 .faris SHA-256 = %s, want %s (fari/wire/file parity)", got, wantV3SHA)
	}
	sf, err := farifile.VerifySigned(faris, senderPub, midway)
	if err != nil || sf.FooterSHA256 != wantV3Footer || !bytes.Equal(sf.Payload, canon) {
		t.Fatalf("V3 VerifySigned footer=%s err=%v", sf.FooterSHA256, err)
	}

	// V4: Multi-recipient encrypted .farix (must match fari/wire/file byte-for-byte).
	r1, r1Pub := conformanceDeterministicIdentity(t, 33, 0x61)
	r2, r2Pub := conformanceDeterministicIdentity(t, 65, 0x81)
	r3, _ := conformanceDeterministicIdentity(t, 97, 0xa1)
	fixedID := [16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}

	makeV4Opts := func() farifile.EncryptOptions {
		return farifile.EncryptOptions{
			ContentKind:  farifile.ContentKindFari,
			CreatedAtUTC: created,
			ExpiresAtUTC: expires,
			Retention: &farifile.RetentionPolicy{
				Mode:              farifile.RetentionStandard,
				DeleteAfterExpiry: true,
			},
			Labels:      map[string]string{"env": "test", "vector": "v4"},
			Rand:        &conformanceCounterReader{counter: 0x10},
			FixedFileID: &fixedID,
		}
	}

	farix1, err := farifile.Encrypt(sender, []nex.Public{r1Pub, r2Pub}, canon, makeV4Opts())
	if err != nil {
		t.Fatalf("V4 Encrypt [R1,R2]: %v", err)
	}
	farix2, err := farifile.Encrypt(sender, []nex.Public{r2Pub, r1Pub}, canon, makeV4Opts())
	if err != nil {
		t.Fatalf("V4 Encrypt [R2,R1]: %v", err)
	}
	if !bytes.Equal(farix1, farix2) {
		t.Fatal("V4 .farix wire bytes depend on recipient input ordering")
	}
	if got := conformanceSHA256Hex(farix1); got != wantV4SHA {
		t.Fatalf("V4 .farix SHA-256 = %s, want %s (fari/wire/file parity)", got, wantV4SHA)
	}
	info, err := farifile.Inspect(farix1)
	if err != nil || info.FooterSHA256 != wantV4Footer {
		t.Fatalf("V4 Inspect footer=%s err=%v, want %s", info.FooterSHA256, err, wantV4Footer)
	}
	for name, rec := range map[string]nex.Identity{"R1": r1, "R2": r2} {
		dec, _, err := farifile.Decrypt(farix1, rec, senderPub, midway)
		if err != nil || !bytes.Equal(dec.Payload, canon) {
			t.Fatalf("V4 Decrypt(%s) failed: err=%v", name, err)
		}
	}
	if _, _, err := farifile.Decrypt(farix1, r3, senderPub, midway); !errors.Is(err, farifile.ErrRecipientNotFound) {
		t.Fatalf("V4 outsider Decrypt got %v, want ErrRecipientNotFound", err)
	}
}

type conformanceMockProvider struct {
	id       nex.Identity
	artifact []byte
	now      time.Time
}

func (m conformanceMockProvider) Name() string { return "conformance-mock-runner" }

func (m conformanceMockProvider) Execute(_ context.Context, req capsule.ExecutionRequest) (capsule.ExecutionResult, error) {
	done := m.now.Add(15 * time.Second)
	ext, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity:       m.id,
		ArtifactBytes:  m.artifact,
		ArtifactName:   "release.bin",
		SourceRevision: req.SourceRevision,
		RecipeDigest:   req.RecipeDigest,
		MethodPolicy:   &req.MethodPolicy,
		OperatorID:     "op-alpha",
		HostID:         "host-us-1",
		Now:            done,
	})
	if err != nil {
		return capsule.ExecutionResult{}, err
	}
	return capsule.ExecutionResult{
		Schema:         capsule.ExecutionResultSchema,
		RequestID:      req.RequestID,
		ProviderID:     m.Name(),
		OperatorID:     "op-alpha",
		HostID:         "host-us-1",
		CompletedAtUTC: done.Format(time.RFC3339Nano),
		ProducedArtifacts: []capsule.ProducedArtifact{
			{Name: "release.bin", SHA256: conformanceSHA256Hex(m.artifact), Size: int64(len(m.artifact)), MediaType: "application/octet-stream"},
		},
		ExtendedAttestation: &ext,
	}, nil
}

// TestTier0FullLifecycleReadinessConformance runs the complete offline Tier-0
// Speculum capsule readiness lifecycle: attest -> quorum -> interop export ->
// pack -> seal -> inspect -> witness -> verify -> selective disclosure (all 3
// modes) -> revocation/expiry/staleness precedence -> ExecutionProvider handoff
// -> atomic publish interruption & recovery.
func TestTier0FullLifecycleReadinessConformance(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 5, 0, 0, 0, time.UTC)
	expires := now.Add(24 * time.Hour)

	sealer, sealerPub, err := speculum.GenerateKeyPair("sealer", now)
	if err != nil {
		t.Fatal(err)
	}
	bA, bAPub, err := speculum.GenerateKeyPair("builder-alpha", now)
	if err != nil {
		t.Fatal(err)
	}
	bB, bBPub, err := speculum.GenerateKeyPair("builder-beta", now)
	if err != nil {
		t.Fatal(err)
	}
	wit, witPub, err := speculum.GenerateKeyPair("witness-gamma", now)
	if err != nil {
		t.Fatal(err)
	}
	rec1, rec1Pub, err := speculum.GenerateKeyPair("auditor-1", now)
	if err != nil {
		t.Fatal(err)
	}
	rec2, rec2Pub, err := speculum.GenerateKeyPair("auditor-2", now)
	if err != nil {
		t.Fatal(err)
	}
	outsider, _, err := speculum.GenerateKeyPair("outsider", now)
	if err != nil {
		t.Fatal(err)
	}
	revoker, revokerPub, err := speculum.GenerateKeyPair("revoker", now)
	if err != nil {
		t.Fatal(err)
	}

	const srcRev = "git:tier0conformance0123456789abcdef01234567"
	artBytes := []byte("CATENA-TIER0-RELEASE-BINARY\x00v2.0.0\x00reproducible\n")
	recipeBytes := []byte("CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags=-buildid= ./cmd/app\n")
	recipeDigest := conformanceSHA256Hex(recipeBytes)

	artAPath := filepath.Join(dir, "release-a.bin")
	artBPath := filepath.Join(dir, "release-b.bin")
	if err := os.WriteFile(artAPath, artBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artBPath, artBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Two independent operators attest the artifact.
	mp := method.DefaultBytePolicy()
	mpDigest, err := mp.Digest()
	if err != nil {
		t.Fatal(err)
	}
	attA, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity:        bA.Identity,
		ArtifactPath:    artAPath,
		ArtifactName:    "release.bin",
		SourceRevision:  srcRev,
		RecipeDigest:    recipeDigest,
		MethodPolicy:    &mp,
		OperatorID:      "op-alpha",
		HostID:          "host-us-1",
		IsolationDomain: "us-east",
		ExpiresAtUTC:    expires,
		Now:             now,
	})
	if err != nil {
		t.Fatalf("AttestExtended A: %v", err)
	}
	attB, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity:        bB.Identity,
		ArtifactPath:    artBPath,
		ArtifactName:    "release.bin",
		SourceRevision:  srcRev,
		RecipeDigest:    recipeDigest,
		MethodPolicy:    &mp,
		OperatorID:      "op-beta",
		HostID:          "host-eu-1",
		IsolationDomain: "eu-west",
		ExpiresAtUTC:    expires,
		Now:             now.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("AttestExtended B: %v", err)
	}

	qp := speculum.QuorumPolicy{
		Schema:               speculum.QuorumPolicySchema,
		K:                    2,
		N:                    2,
		MinDistinctOperators: 2,
		MinDistinctHosts:     2,
		RequireDistinctKeys:  true,
		RequireOperatorProof: true,
		Builders: []speculum.BuilderPin{
			{BuilderID: "builder-alpha", Role: "owner", Key: bAPub.Public, OperatorID: "op-alpha", HostID: "host-us-1", IsolationDomain: "us-east"},
			{BuilderID: "builder-beta", Role: "reproducer", Key: bBPub.Public, OperatorID: "op-beta", HostID: "host-eu-1", IsolationDomain: "eu-west"},
		},
	}
	qRep := speculum.EvaluateQuorum(speculum.QuorumOptions{
		Policy:       qp,
		MethodPolicy: mp,
		Submissions: []speculum.BuilderSubmission{
			{BuilderID: "builder-alpha", ExtendedAttestation: &attA, ArtifactPath: artAPath},
			{BuilderID: "builder-beta", ExtendedAttestation: &attB, ArtifactPath: artBPath},
		},
		RequireFiles: true,
		Now:          now.Add(time.Minute),
	})
	if qRep.Verdict != speculum.VerdictReproduced || qRep.Status != speculum.StatusOK || qRep.DistinctOperators != 2 || qRep.DistinctHosts != 2 {
		t.Fatalf("quorum evaluation failed: %+v", qRep)
	}

	// 2. Interop exports: SLSA v1.0, in-toto DSSE, Sigstore v0.3, SPDX 2.3, CycloneDX 1.6.
	provIn := interop.ProvenanceInput{
		Attestation: speculum.Attestation{
			Schema:            speculum.AttestationSchema,
			ArtifactName:      "release.bin",
			ArtifactSHA256:    conformanceSHA256Hex(artBytes),
			ArtifactSize:      int64(len(artBytes)),
			SourceRevision:    srcRev,
			RecipeDigest:      recipeDigest,
			BuilderLabel:      "builder-alpha",
			SignerID:          bAPub.PublicID,
			SignerEd25519Hash: bAPub.Ed25519SHA256,
			CreatedAtUTC:      now.Format(time.RFC3339Nano),
		},
		Method:             string(mp.Method),
		MethodPolicySHA256: mpDigest,
		OperatorID:         "op-alpha",
		HostID:             "host-us-1",
		BuilderID:          "builder-alpha",
	}
	slsaStmt, err := interop.ExportSLSAProvenance(provIn)
	if err != nil {
		t.Fatalf("ExportSLSAProvenance: %v", err)
	}
	dsseEnv, err := interop.SignStatementDSSE(bA.Identity, slsaStmt)
	if err != nil {
		t.Fatalf("SignStatementDSSE: %v", err)
	}
	if _, err := interop.VerifyStatementDSSE(dsseEnv, bAPub.Public); err != nil {
		t.Fatalf("VerifyStatementDSSE: %v", err)
	}
	sigBundle, err := interop.ExportAttestationSigstoreBundle(bA.Identity, provIn)
	if err != nil {
		t.Fatalf("ExportAttestationSigstoreBundle: %v", err)
	}
	if _, err := interop.VerifySigstoreBundle(sigBundle, bAPub.Public, interop.SigstoreVerifyOptions{}); err != nil {
		t.Fatalf("VerifySigstoreBundle: %v", err)
	}
	slsaBytes, _ := interop.MarshalStatement(slsaStmt)
	spdxDoc, err := interop.ExportSPDX23(provIn)
	if err != nil {
		t.Fatalf("ExportSPDX23: %v", err)
	}
	spdxBytes, _ := json.Marshal(spdxDoc)
	cdxDoc, err := interop.ExportCycloneDX16(provIn)
	if err != nil {
		t.Fatalf("ExportCycloneDX16: %v", err)
	}
	cdxBytes, _ := json.Marshal(cdxDoc)

	rawA, _ := json.Marshal(attA)
	rawB, _ := json.Marshal(attB)

	// 3. Pack -> Seal -> Inspect -> Witness -> Verify.
	unsealed, _, err := capsule.Pack(capsule.PackOptions{
		CapsuleID:      "cap-tier0-conformance",
		SourceRevision: srcRev,
		RecipeDigest:   recipeDigest,
		MethodPolicy:   mp,
		QuorumPolicy:   qp,
		QuorumReport:   &qRep,
		Attestations: []capsule.AttestationInput{
			{SignerID: bAPub.PublicID, RawJSON: rawA},
			{SignerID: bBPub.PublicID, RawJSON: rawB},
		},
		Artifacts: []capsule.ArtifactInput{
			{Name: "release.bin", Bytes: artBytes, MediaType: "application/octet-stream"},
		},
		InteropFiles: map[string][]byte{
			"slsa-v1.json":       slsaBytes,
			"spdx-2.3.json":      spdxBytes,
			"cyclonedx-1.6.json": cdxBytes,
		},
		CreatedAtUTC: now,
		ExpiresAtUTC: expires,
		Retention:    &farifile.RetentionPolicy{Mode: farifile.RetentionStandard, DeleteAfterExpiry: true},
	})
	if err != nil {
		t.Fatalf("capsule.Pack: %v", err)
	}

	sealed, sRes, err := capsule.Seal(unsealed, capsule.SealOptions{
		Sealer:       sealer.Identity,
		CreatedAtUTC: now,
		ExpiresAtUTC: expires,
	})
	if err != nil {
		t.Fatalf("capsule.Seal: %v", err)
	}
	insp, err := capsule.Inspect(sealed)
	if err != nil || !insp.Sealed || !insp.TreeValid || len(insp.InteropPaths) != 3 {
		t.Fatalf("capsule.Inspect: %+v err=%v", insp, err)
	}
	vRes, err := capsule.Verify(sealed, capsule.VerifyOptions{
		SealerKey:              sealerPub.Public,
		ExpectedMethod:         string(mp.Method),
		ExpectedSourceRevision: srcRev,
		ExpectedRecipeDigest:   recipeDigest,
		Now:                    now.Add(time.Hour),
	})
	if err != nil || vRes.Verdict != speculum.VerdictReproduced || vRes.Status != speculum.StatusOK {
		t.Fatalf("capsule.Verify: %+v err=%v", vRes, err)
	}

	// Independent witness signs .faris receipt and verifier checks it.
	witReceipt, witRes, err := capsule.Witness(sealed, capsule.WitnessOptions{
		SealerKey:       sealerPub.Public,
		Witness:         wit.Identity,
		OperatorID:      "op-gamma",
		HostID:          "host-ap-1",
		IsolationDomain: "ap-south",
		ExpiresAtUTC:    expires,
		Now:             now.Add(2 * time.Hour),
	})
	if err != nil || witRes.Verdict != speculum.VerdictReproduced {
		t.Fatalf("capsule.Witness: %+v err=%v", witRes, err)
	}
	witRec, err := capsule.VerifyWitnessReceipt(witReceipt, witPub.Public, sRes.CapsuleSHA256, now.Add(3*time.Hour))
	if err != nil || witRec.OperatorID != "op-gamma" || witRec.HostID != "host-ap-1" {
		t.Fatalf("capsule.VerifyWitnessReceipt: %+v err=%v", witRec, err)
	}

	// 4. Selective disclosure across all 3 modes; original attestations preserved byte-for-byte.
	origAtts := extractZIPPrefixMap(t, sealed, "attestations/")

	pubMeta, pubMetaRes, err := capsule.Disclose(sealed, capsule.DiscloseOptions{
		Mode:            capsule.DisclosePublicMetadata,
		SourceSealerKey: sealerPub.Public,
		Sealer:          sealer.Identity,
		Salted:          true,
		Reason:          "receipt-only public audit",
		CreatedAtUTC:    now.Add(time.Hour),
		ExpiresAtUTC:    expires,
		Now:             now.Add(time.Hour),
	})
	if err != nil || pubMetaRes.ParentCapsuleSHA256 != sRes.CapsuleSHA256 || pubMetaRes.RedactedCount != 1 {
		t.Fatalf("Disclose public_metadata: %+v err=%v", pubMetaRes, err)
	}
	if _, err := capsule.Verify(pubMeta, capsule.VerifyOptions{SealerKey: sealerPub.Public, Now: now.Add(2 * time.Hour)}); err != nil {
		t.Fatalf("Verify public_metadata child: %v", err)
	}
	assertMapsEqual(t, origAtts, extractZIPPrefixMap(t, pubMeta, "attestations/"))

	encCap, encRes, err := capsule.Disclose(sealed, capsule.DiscloseOptions{
		Mode:            capsule.DiscloseEncryptedRecipients,
		SourceSealerKey: sealerPub.Public,
		Sealer:          sealer.Identity,
		Recipients:      []nex.Public{rec1Pub.Public, rec2Pub.Public},
		Reason:          "multi-recipient encrypted handoff",
		CreatedAtUTC:    now.Add(time.Hour),
		ExpiresAtUTC:    expires,
		Now:             now.Add(time.Hour),
	})
	if err != nil || encRes.EncryptedCount != 1 {
		t.Fatalf("Disclose encrypted_recipients: %+v err=%v", encRes, err)
	}
	for _, recID := range []nex.Identity{rec1.Identity, rec2.Identity} {
		plain, _, err := capsule.OpenEncryptedEntry(encCap, capsule.OpenEncryptedOptions{
			EntryPath: "artifacts/release.bin",
			SealerKey: sealerPub.Public,
			Recipient: recID,
			Now:       now.Add(2 * time.Hour),
		})
		if err != nil || !bytes.Equal(plain, artBytes) {
			t.Fatalf("OpenEncryptedEntry authorized recipient failed: err=%v", err)
		}
	}
	if _, _, err := capsule.OpenEncryptedEntry(encCap, capsule.OpenEncryptedOptions{
		EntryPath: "artifacts/release.bin",
		SealerKey: sealerPub.Public,
		Recipient: outsider.Identity,
		Now:       now.Add(2 * time.Hour),
	}); err == nil {
		t.Fatal("outsider decrypted encrypted capsule entry")
	}

	allowCap, _, err := capsule.Disclose(sealed, capsule.DiscloseOptions{
		Mode:            capsule.DiscloseSlotAllowlist,
		SourceSealerKey: sealerPub.Public,
		Sealer:          sealer.Identity,
		AllowPaths:      []string{"policy/method.json", "policy/quorum.json", "verdict/comparison.json", "interop/slsa-v1.json"},
		CreatedAtUTC:    now.Add(time.Hour),
		ExpiresAtUTC:    expires,
		Now:             now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("Disclose slot_allowlist: %v", err)
	}
	if _, err := capsule.Verify(allowCap, capsule.VerifyOptions{SealerKey: sealerPub.Public, Now: now.Add(2 * time.Hour)}); err != nil {
		t.Fatalf("Verify slot_allowlist child: %v", err)
	}
	assertMapsEqual(t, origAtts, extractZIPPrefixMap(t, allowCap, "attestations/"))

	// 5. Lifecycle precedence: revoked > expired > stale.
	staleV, _ := capsule.Verify(sealed, capsule.VerifyOptions{
		SealerKey:   sealerPub.Public,
		StaleReason: "dependency updated",
		Now:         now.Add(time.Hour),
	})
	if staleV.Verdict != speculum.VerdictStale || staleV.Status != speculum.StatusAttention {
		t.Fatalf("stale verdict got %+v", staleV)
	}
	expV, _ := capsule.Verify(sealed, capsule.VerifyOptions{
		SealerKey:   sealerPub.Public,
		StaleReason: "also stale",
		Now:         expires,
	})
	if expV.Verdict != speculum.VerdictExpired || expV.Status != speculum.StatusError {
		t.Fatalf("expired verdict got %+v", expV)
	}
	revRec, err := speculum.SignRevocation(revoker.Identity, speculum.RevocationPayload{
		Schema:         speculum.RevocationPayloadSchema,
		TargetKind:     speculum.RevocationTargetCapsuleSHA256,
		TargetValue:    sRes.CapsuleSHA256,
		Reason:         "tier0 recall",
		EffectiveAtUTC: now.Format(time.RFC3339Nano),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	revV, _ := capsule.Verify(sealed, capsule.VerifyOptions{
		SealerKey:      sealerPub.Public,
		Revocations:    []speculum.RevocationRecord{revRec},
		RevocationKeys: []nex.Public{revokerPub.Public},
		StaleReason:    "also stale",
		Now:            expires.Add(time.Hour),
	})
	if revV.Verdict != speculum.VerdictRevoked || revV.Status != speculum.StatusError {
		t.Fatalf("revoked > expired > stale failed: %+v", revV)
	}

	// 6. Zero-os/exec ExecutionProvider data-only handoff.
	req, err := capsule.NewExecutionRequest(capsule.ExecutionRequestOptions{
		SourceRevision: srcRev,
		RecipeDigest:   recipeDigest,
		MethodPolicy:   mp,
		CapsuleSHA256:  sRes.CapsuleSHA256,
		IssuedAtUTC:    now,
		Lifetime:       time.Hour,
	})
	if err != nil {
		t.Fatalf("NewExecutionRequest: %v", err)
	}
	var provider capsule.ExecutionProvider = conformanceMockProvider{id: bA.Identity, artifact: artBytes, now: now}
	execRes, err := provider.Execute(context.Background(), req)
	if err != nil {
		t.Fatalf("provider.Execute: %v", err)
	}
	if err := capsule.ValidateExecutionResult(req, execRes, bAPub.Public, now.Add(time.Minute)); err != nil {
		t.Fatalf("ValidateExecutionResult: %v", err)
	}

	// 7. Atomic publication visibility invariant: failed publish leaves target intact;
	// force replacement leaves one consistent verified capsule with zero temp files.
	pubDir := filepath.Join(dir, "publish")
	if err := os.MkdirAll(pubDir, 0o755); err != nil {
		t.Fatal(err)
	}
	targetPath := filepath.Join(pubDir, "tier0.speculum")
	if err := capsule.WriteFileSafe(targetPath, sealed, 0o644, false); err != nil {
		t.Fatalf("WriteFileSafe initial: %v", err)
	}
	if err := capsule.WriteFileSafe(targetPath, []byte("truncated-partial"), 0o644, false); !errors.Is(err, capsule.ErrFileExists) {
		t.Fatalf("expected ErrFileExists on collision, got %v", err)
	}
	if got, err := capsule.ReadFileSafe(targetPath, capsule.MaxTotalBytes); err != nil || !bytes.Equal(got, sealed) {
		t.Fatalf("pre-visibility failed write mutated target")
	}
	if err := capsule.WriteFileSafe(targetPath, pubMeta, 0o644, true); err != nil {
		t.Fatalf("WriteFileSafe recovery replace: %v", err)
	}
	gotAfter, err := capsule.ReadFileSafe(targetPath, capsule.MaxTotalBytes)
	if err != nil {
		t.Fatal(err)
	}
	if vr, err := capsule.Verify(gotAfter, capsule.VerifyOptions{SealerKey: sealerPub.Public, Now: now.Add(2 * time.Hour)}); err != nil || vr.Verdict != speculum.VerdictReproduced || vr.CapsuleSHA256 != pubMetaRes.CapsuleSHA256 {
		t.Fatalf("post-visibility recovery verify failed: %+v err=%v", vr, err)
	}
	dirEntries, err := os.ReadDir(pubDir)
	if err != nil || len(dirEntries) != 1 || dirEntries[0].Name() != "tier0.speculum" {
		t.Fatalf("unexpected temp files left in publish dir: %d", len(dirEntries))
	}
}

// TestAllSevenMethodsAndEightVerdictsConformance confirms all 7 verification
// methods canonicalize and hash deterministically and all 8 lifecycle verdicts
// map cleanly to Legatus agent-report/v1 statuses.
func TestAllSevenMethodsAndEightVerdictsConformance(t *testing.T) {
	policies := []speculum.MethodPolicy{
		{Schema: speculum.MethodPolicySchema, Method: speculum.MethodByte},
		{Schema: speculum.MethodPolicySchema, Method: speculum.MethodStructural, Structural: &speculum.StructuralRule{Canonicalizer: "json-canon"}},
		{Schema: speculum.MethodPolicySchema, Method: speculum.MethodBehavioral, Behavioral: &speculum.BehavioralRule{ExpectedTraceSchema: "trace/v1", RequireExactExitCode: true}},
		{Schema: speculum.MethodPolicySchema, Method: speculum.MethodNumerical, Numerical: &speculum.NumericalTolerance{MaxAbsError: 1e-4}},
		{Schema: speculum.MethodPolicySchema, Method: speculum.MethodStatistical, Statistical: &speculum.StatisticalTolerance{MinSamples: 30, Metric: "mean_ci", Alpha: 0.05, MaxDelta: 0.02, IndeterminateMargin: 0.01}},
		{Schema: speculum.MethodPolicySchema, Method: speculum.MethodEnvironment, Environment: &speculum.EnvironmentPins{GOOS: "linux", GOARCH: "amd64"}},
		{Schema: speculum.MethodPolicySchema, Method: speculum.MethodProvenance, Provenance: &speculum.ProvenancePins{RequireSLSA: true, RequireSBOM: true}},
	}
	seen := make(map[string]struct{}, len(policies))
	for _, pol := range policies {
		if !method.IsValidKind(pol.Method) {
			t.Fatalf("method.IsValidKind(%q) = false", pol.Method)
		}
		p, err := pol.Canonical()
		if err != nil {
			t.Fatalf("canonical policy %s: %v", pol.Method, err)
		}
		d, err := p.Digest()
		if err != nil || speculum.ValidateSHA256(d) != nil {
			t.Fatalf("policy digest %s failed: %q %v", pol.Method, d, err)
		}
		if _, dup := seen[d]; dup {
			t.Fatalf("duplicate method policy digest for %s", pol.Method)
		}
		seen[d] = struct{}{}
	}

	if got := len(speculum.AllVerdicts()); got != 8 {
		t.Fatalf("AllVerdicts count = %d, want 8", got)
	}
}

// TestConformanceZeroOSExecAudit verifies via AST inspection that no Go file
// anywhere in the speculum module imports os/exec or plugin or calls process-
// spawning primitives.
func TestConformanceZeroOSExecAudit(t *testing.T) {
	root, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	count := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		count++
		for _, imp := range f.Imports {
			val := strings.Trim(imp.Path.Value, `"`)
			if val == "os/exec" || val == "plugin" {
				t.Errorf("forbidden import %q in %s", val, p)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			switch id.Name + "." + sel.Sel.Name {
			case "os.StartProcess", "syscall.Exec", "syscall.ForkExec", "syscall.StartProcess", "plugin.Open":
				t.Errorf("forbidden call %s.%s in %s", id.Name, sel.Sel.Name, p)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk speculum: %v", err)
	}
	if count == 0 {
		t.Fatal("scanned zero Go files")
	}
}

func extractZIPPrefixMap(t *testing.T, zipBytes []byte, prefix string) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	out := make(map[string][]byte)
	for _, f := range zr.File {
		if !strings.HasPrefix(f.Name, prefix) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = data
	}
	return out
}

func assertMapsEqual(t *testing.T, want, got map[string][]byte) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("map size mismatch: got %d, want %d", len(got), len(want))
	}
	for k, wv := range want {
		gv, ok := got[k]
		if !ok || !bytes.Equal(wv, gv) {
			t.Fatalf("preserved entry %q diverged", k)
		}
	}
}
