package capsule

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	farifile "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/interop"
)

type capsuleFixture struct {
	now          time.Time
	expires      time.Time
	sealer       speculum.PrivateKeyFile
	sealerPub    speculum.PublicKeyFile
	builderA     speculum.PrivateKeyFile
	builderAPub  speculum.PublicKeyFile
	builderB     speculum.PrivateKeyFile
	builderBPub  speculum.PublicKeyFile
	recipient1   speculum.PrivateKeyFile
	recipient1Pb speculum.PublicKeyFile
	recipient2   speculum.PrivateKeyFile
	recipient2Pb speculum.PublicKeyFile
	outsider     speculum.PrivateKeyFile
	outsiderPub  speculum.PublicKeyFile
	revoker      speculum.PrivateKeyFile
	revokerPub   speculum.PublicKeyFile
	sourceRev    string
	recipeDigest string
	artifact     []byte
	methodPolicy speculum.MethodPolicy
	quorumPolicy speculum.QuorumPolicy
	quorumReport speculum.QuorumReport
	attestations []AttestationInput
	interopFiles map[string][]byte
}

func newCapsuleFixture(t *testing.T) capsuleFixture {
	t.Helper()
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	gen := func(label string) (speculum.PrivateKeyFile, speculum.PublicKeyFile) {
		t.Helper()
		pr, pu, err := speculum.GenerateKeyPair(label, now)
		if err != nil {
			t.Fatal(err)
		}
		return pr, pu
	}

	sealer, sealerPub := gen("sealer")
	bA, bAPub := gen("builder-a")
	bB, bBPub := gen("builder-b")
	r1, r1Pub := gen("recipient-1")
	r2, r2Pub := gen("recipient-2")
	out, outPub := gen("outsider")
	rev, revPub := gen("revoker")

	dir := t.TempDir()
	artBytes := []byte("SPECULUM-CAPSULE-RELEASE-BINARY-v1.0.0\n")
	artAPath := filepath.Join(dir, "app-a.bin")
	artBPath := filepath.Join(dir, "app-b.bin")
	if err := os.WriteFile(artAPath, artBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artBPath, artBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	srcRev := "git:4a7f9c12e8b031d6f5c2a9b4710e8d3f2c6a91b0"
	recipe := strings.Repeat("b", 64)

	mp := speculum.MethodPolicy{Schema: speculum.MethodPolicySchema, Method: speculum.MethodByte}
	qp := speculum.QuorumPolicy{
		Schema:               speculum.QuorumPolicySchema,
		K:                    2,
		N:                    2,
		MinDistinctOperators: 2,
		MinDistinctHosts:     2,
		RequireDistinctKeys:  true,
		RequireOperatorProof: true,
		Builders: []speculum.BuilderPin{
			{BuilderID: "builder-a", Role: "owner", Key: bAPub.Public, OperatorID: "op-alpha", HostID: "host-us-1"},
			{BuilderID: "builder-b", Role: "witness", Key: bBPub.Public, OperatorID: "op-beta", HostID: "host-eu-1"},
		},
	}

	attA, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity:       bA.Identity,
		ArtifactPath:   artAPath,
		ArtifactName:   "app.bin",
		SourceRevision: srcRev,
		RecipeDigest:   recipe,
		BuilderLabel:   "builder-a",
		MethodPolicy:   &mp,
		OperatorID:     "op-alpha",
		HostID:         "host-us-1",
		ExpiresAtUTC:   expires,
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	attB, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity:       bB.Identity,
		ArtifactPath:   artBPath,
		ArtifactName:   "app.bin",
		SourceRevision: srcRev,
		RecipeDigest:   recipe,
		BuilderLabel:   "builder-b",
		MethodPolicy:   &mp,
		OperatorID:     "op-beta",
		HostID:         "host-eu-1",
		ExpiresAtUTC:   expires,
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}

	qRep := speculum.EvaluateQuorum(speculum.QuorumOptions{
		Policy:                 qp,
		MethodPolicy:           mp,
		ExpectedSourceRevision: srcRev,
		ExpectedRecipeDigest:   recipe,
		Submissions: []speculum.BuilderSubmission{
			{BuilderID: "builder-a", ExtendedAttestation: &attA, ArtifactPath: artAPath},
			{BuilderID: "builder-b", ExtendedAttestation: &attB, ArtifactPath: artBPath},
		},
		RequireFiles: true,
		Now:          now.Add(time.Minute),
	})
	if qRep.Verdict != speculum.VerdictReproduced {
		t.Fatalf("fixture quorum failed: %+v", qRep)
	}

	rawA, _ := json.Marshal(attA)
	rawB, _ := json.Marshal(attB)

	mpDigest, _ := mp.Digest()
	provIn := interop.ProvenanceInput{
		Attestation: speculum.Attestation{
			Schema:            speculum.AttestationSchema,
			ArtifactName:      "app.bin",
			ArtifactSHA256:    sha256Hex(artBytes),
			ArtifactSize:      int64(len(artBytes)),
			SourceRevision:    srcRev,
			RecipeDigest:      recipe,
			BuilderLabel:      "builder-a",
			SignerID:          bAPub.PublicID,
			SignerEd25519Hash: bAPub.Ed25519SHA256,
			CreatedAtUTC:      now.Format(time.RFC3339Nano),
		},
		Method:             string(mp.Method),
		MethodPolicySHA256: mpDigest,
		OperatorID:         "op-alpha",
		HostID:             "host-us-1",
		BuilderID:          "builder-a",
	}
	slsaStmt, err := interop.ExportSLSAProvenance(provIn)
	if err != nil {
		t.Fatal(err)
	}
	slsaBytes, err := interop.MarshalStatement(slsaStmt)
	if err != nil {
		t.Fatal(err)
	}
	spdxDoc, err := interop.ExportSPDX23(provIn)
	if err != nil {
		t.Fatal(err)
	}
	spdxBytes, _ := json.Marshal(spdxDoc)
	cdxDoc, err := interop.ExportCycloneDX16(provIn)
	if err != nil {
		t.Fatal(err)
	}
	cdxBytes, _ := json.Marshal(cdxDoc)

	return capsuleFixture{
		now:          now,
		expires:      expires,
		sealer:       sealer,
		sealerPub:    sealerPub,
		builderA:     bA,
		builderAPub:  bAPub,
		builderB:     bB,
		builderBPub:  bBPub,
		recipient1:   r1,
		recipient1Pb: r1Pub,
		recipient2:   r2,
		recipient2Pb: r2Pub,
		outsider:     out,
		outsiderPub:  outPub,
		revoker:      rev,
		revokerPub:   revPub,
		sourceRev:    srcRev,
		recipeDigest: recipe,
		artifact:     artBytes,
		methodPolicy: mp,
		quorumPolicy: qp,
		quorumReport: qRep,
		attestations: []AttestationInput{
			{SignerID: bAPub.PublicID, RawJSON: rawA},
			{SignerID: bBPub.PublicID, RawJSON: rawB},
		},
		interopFiles: map[string][]byte{
			"slsa-v1.json":       slsaBytes,
			"spdx-2.3.json":      spdxBytes,
			"cyclonedx-1.6.json": cdxBytes,
		},
	}
}

func TestPackSealDeterminismInspectAndVerify(t *testing.T) {
	fx := newCapsuleFixture(t)
	packOpts := PackOptions{
		CapsuleID:      "cap-release-1",
		SourceRevision: fx.sourceRev,
		RecipeDigest:   fx.recipeDigest,
		MethodPolicy:   fx.methodPolicy,
		QuorumPolicy:   fx.quorumPolicy,
		QuorumReport:   &fx.quorumReport,
		Attestations:   fx.attestations,
		Artifacts: []ArtifactInput{
			{Name: "app.bin", Bytes: fx.artifact, MediaType: "application/octet-stream"},
			{Name: "notes.txt", Bytes: []byte("release notes\n"), MediaType: "text/plain"},
		},
		InteropFiles: fx.interopFiles,
		CreatedAtUTC: fx.now,
		ExpiresAtUTC: fx.expires,
		Retention:    &farifile.RetentionPolicy{Mode: farifile.RetentionStandard, DeleteAfterExpiry: true},
	}

	unsealed1, pRes1, err := Pack(packOpts)
	if err != nil {
		t.Fatalf("Pack 1: %v", err)
	}
	unsealed2, pRes2, err := Pack(packOpts)
	if err != nil {
		t.Fatalf("Pack 2: %v", err)
	}
	if !bytes.Equal(unsealed1, unsealed2) || pRes1.CapsuleSHA256 != pRes2.CapsuleSHA256 {
		t.Fatalf("Pack is not deterministic across identical calls")
	}

	// Unsealed capsule: Inspect reports Sealed=false, Verify fails closed with ErrCapsuleNotSealed.
	inspUnsealed, err := Inspect(unsealed1)
	if err != nil || inspUnsealed.Sealed || !inspUnsealed.TreeValid || len(inspUnsealed.InteropPaths) != 3 {
		t.Fatalf("Inspect unsealed: %+v %v", inspUnsealed, err)
	}
	if _, err := Verify(unsealed1, VerifyOptions{SealerKey: fx.sealerPub.Public, Now: fx.now.Add(time.Hour)}); !errors.Is(err, ErrCapsuleNotSealed) {
		t.Fatalf("Verify unsealed: got %v, want ErrCapsuleNotSealed", err)
	}

	// Deterministic Seal (embedded and detached).
	for _, detached := range []bool{false, true} {
		sealed1, sRes1, err := Seal(unsealed1, SealOptions{
			Sealer:       fx.sealer.Identity,
			Detached:     detached,
			CreatedAtUTC: fx.now,
			ExpiresAtUTC: fx.expires,
		})
		if err != nil {
			t.Fatalf("Seal (detached=%v): %v", detached, err)
		}
		sealed2, _, err := Seal(unsealed1, SealOptions{
			Sealer:       fx.sealer.Identity,
			Detached:     detached,
			CreatedAtUTC: fx.now,
			ExpiresAtUTC: fx.expires,
		})
		if err != nil || !bytes.Equal(sealed1, sealed2) {
			t.Fatalf("Seal (detached=%v) not deterministic: %v", detached, err)
		}

		insp, err := Inspect(sealed1)
		if err != nil || !insp.Sealed || insp.SealSignerID != fx.sealerPub.PublicID {
			t.Fatalf("Inspect sealed (detached=%v): %+v %v", detached, insp, err)
		}
		vRes, err := Verify(sealed1, VerifyOptions{
			SealerKey:              fx.sealerPub.Public,
			ExpectedMethod:         string(speculum.MethodByte),
			ExpectedSourceRevision: fx.sourceRev,
			ExpectedRecipeDigest:   fx.recipeDigest,
			Now:                    fx.now.Add(time.Hour),
		})
		if err != nil || vRes.Verdict != speculum.VerdictReproduced || vRes.Status != speculum.StatusOK ||
			vRes.SignerID != fx.sealerPub.PublicID || vRes.DistinctOperators != 2 || vRes.DistinctHosts != 2 ||
			vRes.AgreedArtifactSHA256 != sha256Hex(fx.artifact) {
			t.Fatalf("Verify sealed (detached=%v): %+v %v (seal=%+v)", detached, vRes, err, sRes1)
		}
	}
}

func TestSelectiveDisclosureModesPreservesAttestationsAndDecrypts(t *testing.T) {
	fx := newCapsuleFixture(t)
	sealedParent, pRes, err := Pack(PackOptions{
		CapsuleID:      "cap-parent",
		SourceRevision: fx.sourceRev,
		RecipeDigest:   fx.recipeDigest,
		MethodPolicy:   fx.methodPolicy,
		QuorumPolicy:   fx.quorumPolicy,
		QuorumReport:   &fx.quorumReport,
		Attestations:   fx.attestations,
		Artifacts: []ArtifactInput{
			{Name: "app.bin", Bytes: fx.artifact, MediaType: "application/octet-stream"},
			{Name: "debug.log", Bytes: []byte("sensitive build trace\n"), MediaType: "text/plain"},
		},
		InteropFiles: fx.interopFiles,
		CreatedAtUTC: fx.now,
		ExpiresAtUTC: fx.expires,
		Sealer:       &fx.sealer.Identity,
	})
	if err != nil {
		t.Fatal(err)
	}
	parentEntries, err := readCapsuleZIP(sealedParent)
	if err != nil {
		t.Fatal(err)
	}

	assertAttestationsUntouched := func(t *testing.T, childBytes []byte) {
		t.Helper()
		childEntries, err := readCapsuleZIP(childBytes)
		if err != nil {
			t.Fatal(err)
		}
		for name, orig := range parentEntries {
			if !strings.HasPrefix(name, "attestations/") {
				continue
			}
			got, ok := childEntries[name]
			if !ok || !bytes.Equal(orig, got) {
				t.Fatalf("Disclose altered or dropped original builder attestation %q", name)
			}
		}
	}

	// 1. public_metadata (unsalted and salted).
	for _, salted := range []bool{false, true} {
		redBytes, dRes, err := Disclose(sealedParent, DiscloseOptions{
			Mode:            DisclosePublicMetadata,
			SourceSealerKey: fx.sealerPub.Public,
			Sealer:          fx.sealer.Identity,
			Salted:          salted,
			Reason:          "strip confidential binaries",
			CreatedAtUTC:    fx.now.Add(time.Minute),
			ExpiresAtUTC:    fx.expires,
			Now:             fx.now.Add(time.Minute),
		})
		if err != nil {
			t.Fatalf("Disclose public_metadata (salted=%v): %v", salted, err)
		}
		if dRes.ParentCapsuleSHA256 != pRes.CapsuleSHA256 || dRes.DisclosureMode != DisclosureRedacted || dRes.RedactedCount != 2 {
			t.Fatalf("unexpected public_metadata result: %+v", dRes)
		}
		assertAttestationsUntouched(t, redBytes)
		childZip, _ := readCapsuleZIP(redBytes)
		if _, leaked := childZip["artifacts/app.bin"]; leaked {
			t.Fatal("redacted artifact leaked into child ZIP")
		}
		vRes, err := Verify(redBytes, VerifyOptions{SealerKey: fx.sealerPub.Public, Now: fx.now.Add(2 * time.Minute)})
		if err != nil || vRes.Verdict != speculum.VerdictReproduced || vRes.RedactedCount != 2 || vRes.ParentCapsuleSHA256 != pRes.CapsuleSHA256 {
			t.Fatalf("Verify public_metadata child: %+v %v", vRes, err)
		}
	}

	// 2. encrypted_recipients (.farix for R1 and R2; outsider R3 denied).
	encBytes, encRes, err := Disclose(sealedParent, DiscloseOptions{
		Mode:            DiscloseEncryptedRecipients,
		SourceSealerKey: fx.sealerPub.Public,
		Sealer:          fx.sealer.Identity,
		Recipients:      []nex.Public{fx.recipient1Pb.Public, fx.recipient2Pb.Public},
		Reason:          "encrypt artifacts for audit committee",
		CreatedAtUTC:    fx.now.Add(time.Minute),
		ExpiresAtUTC:    fx.expires,
		Now:             fx.now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("Disclose encrypted_recipients: %v", err)
	}
	if encRes.DisclosureMode != DisclosureEncrypted || encRes.EncryptedCount != 2 || encRes.ParentCapsuleSHA256 != pRes.CapsuleSHA256 {
		t.Fatalf("unexpected encrypted_recipients result: %+v", encRes)
	}
	assertAttestationsUntouched(t, encBytes)

	inspEnc, err := Inspect(encBytes)
	if err != nil || inspEnc.EncryptedCount != 2 || len(inspEnc.EncryptedRecipients["artifacts/app.bin"]) != 2 {
		t.Fatalf("Inspect encrypted child: %+v %v", inspEnc, err)
	}
	if vRes, err := Verify(encBytes, VerifyOptions{SealerKey: fx.sealerPub.Public, Now: fx.now.Add(2 * time.Minute)}); err != nil || vRes.Verdict != speculum.VerdictReproduced || vRes.EncryptedCount != 2 {
		t.Fatalf("Verify encrypted child: %+v %v", vRes, err)
	}

	// R1 and R2 decrypt exact plaintext; outsider fails with ErrDisclosureDenied.
	for _, rec := range []speculum.PrivateKeyFile{fx.recipient1, fx.recipient2} {
		plain, openRes, err := OpenEncryptedEntry(encBytes, OpenEncryptedOptions{
			EntryPath: "artifacts/app.bin",
			SealerKey: fx.sealerPub.Public,
			Recipient: rec.Identity,
			Now:       fx.now.Add(2 * time.Minute),
		})
		if err != nil || !bytes.Equal(plain, fx.artifact) || openRes.SHA256 != sha256Hex(fx.artifact) {
			t.Fatalf("OpenEncryptedEntry(%s): %+v %v", rec.Label, openRes, err)
		}
	}
	if _, _, err := OpenEncryptedEntry(encBytes, OpenEncryptedOptions{
		EntryPath: "artifacts/app.bin",
		SealerKey: fx.sealerPub.Public,
		Recipient: fx.outsider.Identity,
		Now:       fx.now.Add(2 * time.Minute),
	}); !errors.Is(err, ErrDisclosureDenied) {
		t.Fatalf("outsider OpenEncryptedEntry: got %v, want ErrDisclosureDenied", err)
	}

	// 3. slot_allowlist retains allowlisted artifact + proof skeleton and redacts the rest.
	allowBytes, allowRes, err := Disclose(sealedParent, DiscloseOptions{
		Mode:            DiscloseSlotAllowlist,
		SourceSealerKey: fx.sealerPub.Public,
		Sealer:          fx.sealer.Identity,
		AllowPaths:      []string{"artifacts/app.bin", "interop/slsa-v1.json"},
		CreatedAtUTC:    fx.now.Add(time.Minute),
		ExpiresAtUTC:    fx.expires,
		Now:             fx.now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("Disclose slot_allowlist: %v", err)
	}
	if allowRes.RedactedCount != 3 { // artifacts/debug.log + 2 non-allowlisted interop files
		t.Fatalf("expected 3 redacted entries in slot_allowlist, got %+v", allowRes)
	}
	assertAttestationsUntouched(t, allowBytes)
	allowZip, _ := readCapsuleZIP(allowBytes)
	if _, ok := allowZip["artifacts/app.bin"]; !ok {
		t.Fatal("allowlisted artifacts/app.bin missing")
	}
	if _, ok := allowZip["artifacts/debug.log"]; ok {
		t.Fatal("non-allowlisted artifacts/debug.log was not redacted")
	}
	if vRes, err := Verify(allowBytes, VerifyOptions{SealerKey: fx.sealerPub.Public, Now: fx.now.Add(2 * time.Minute)}); err != nil || vRes.Verdict != speculum.VerdictReproduced {
		t.Fatalf("Verify slot_allowlist: %+v %v", vRes, err)
	}
}

func TestCapsuleLifecycleRevokedExpiredStaleAndTamper(t *testing.T) {
	fx := newCapsuleFixture(t)
	rev, err := speculum.SignRevocation(fx.revoker.Identity, speculum.RevocationPayload{
		TargetKind:     speculum.RevocationTargetArtifactSHA256,
		TargetValue:    sha256Hex(fx.artifact),
		Reason:         "critical vulnerability discovered",
		EffectiveAtUTC: fx.now.Add(30 * time.Minute).Format(time.RFC3339Nano),
	}, fx.now)
	if err != nil {
		t.Fatal(err)
	}

	sealed, _, err := Pack(PackOptions{
		CapsuleID:      "cap-lifecycle",
		SourceRevision: fx.sourceRev,
		RecipeDigest:   fx.recipeDigest,
		MethodPolicy:   fx.methodPolicy,
		QuorumPolicy:   fx.quorumPolicy,
		QuorumReport:   &fx.quorumReport,
		Attestations:   fx.attestations,
		Artifacts:      []ArtifactInput{{Name: "app.bin", Bytes: fx.artifact}},
		Revocations:    []speculum.RevocationRecord{rev},
		CreatedAtUTC:   fx.now,
		ExpiresAtUTC:   fx.expires,
		Sealer:         &fx.sealer.Identity,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Before revocation EffectiveAtUTC -> reproduced.
	if vRes, err := Verify(sealed, VerifyOptions{
		SealerKey:      fx.sealerPub.Public,
		RevocationKeys: []nex.Public{fx.revokerPub.Public},
		Now:            fx.now.Add(15 * time.Minute),
	}); err != nil || vRes.Verdict != speculum.VerdictReproduced {
		t.Fatalf("before revocation effective time: %+v %v", vRes, err)
	}

	// At exact expiry WITH active revocation AND stale reason -> revoked takes precedence!
	if vRes, err := Verify(sealed, VerifyOptions{
		SealerKey:      fx.sealerPub.Public,
		RevocationKeys: []nex.Public{fx.revokerPub.Public},
		StaleReason:    "stale too",
		Now:            fx.expires,
	}); !errors.Is(err, ErrRevoked) || vRes.Verdict != speculum.VerdictRevoked {
		t.Fatalf("revoked precedence: %+v %v", vRes, err)
	}

	// Unpinned revocation key -> fail closed unverifiable.
	if vRes, err := Verify(sealed, VerifyOptions{
		SealerKey:      fx.sealerPub.Public,
		RevocationKeys: []nex.Public{fx.outsiderPub.Public},
		Now:            fx.now.Add(time.Hour),
	}); err == nil || vRes.Verdict != speculum.VerdictUnverifiable {
		t.Fatalf("unpinned revocation: %+v %v", vRes, err)
	}

	// Capsule without revocation: expired at exact boundary & stale when fresh.
	freshCap, _, err := Pack(PackOptions{
		CapsuleID:      "cap-fresh",
		SourceRevision: fx.sourceRev,
		RecipeDigest:   fx.recipeDigest,
		MethodPolicy:   fx.methodPolicy,
		QuorumPolicy:   fx.quorumPolicy,
		QuorumReport:   &fx.quorumReport,
		Attestations:   fx.attestations,
		Artifacts:      []ArtifactInput{{Name: "app.bin", Bytes: fx.artifact}},
		CreatedAtUTC:   fx.now,
		ExpiresAtUTC:   fx.expires,
		Sealer:         &fx.sealer.Identity,
	})
	if err != nil {
		t.Fatal(err)
	}
	if vRes, err := Verify(freshCap, VerifyOptions{SealerKey: fx.sealerPub.Public, Now: fx.expires}); !errors.Is(err, ErrExpired) || vRes.Verdict != speculum.VerdictExpired {
		t.Fatalf("exact expiry boundary: %+v %v", vRes, err)
	}
	if vRes, err := Verify(freshCap, VerifyOptions{SealerKey: fx.sealerPub.Public, MaxAgeSeconds: 60, Now: fx.now.Add(60 * time.Second)}); !errors.Is(err, ErrExpired) || vRes.Verdict != speculum.VerdictExpired {
		t.Fatalf("max_age expiry: %+v %v", vRes, err)
	}
	if vRes, err := Verify(freshCap, VerifyOptions{SealerKey: fx.sealerPub.Public, StaleReason: "toolchain updated", Now: fx.now.Add(time.Minute)}); err != nil || vRes.Verdict != speculum.VerdictStale {
		t.Fatalf("stale verdict: %+v %v", vRes, err)
	}

	// Negative tamper: undeclared ZIP entry, traversal path, wrong sealer key.
	entries, _ := readCapsuleZIP(freshCap)
	entries["sneaky.txt"] = []byte("injected")
	tamperedUndeclared, _ := writeDeterministicZIP(entries)
	if vRes, err := Verify(tamperedUndeclared, VerifyOptions{SealerKey: fx.sealerPub.Public, Now: fx.now.Add(time.Minute)}); err == nil || vRes.Verdict != speculum.VerdictUnverifiable {
		t.Fatalf("undeclared file accepted: %+v %v", vRes, err)
	}

	var travBuf bytes.Buffer
	zw := zip.NewWriter(&travBuf)
	w, _ := zw.Create("../escape.txt")
	_, _ = w.Write([]byte("evil"))
	_ = zw.Close()
	if _, err := Inspect(travBuf.Bytes()); err == nil {
		t.Fatal("path traversal ZIP accepted")
	}

	if vRes, err := Verify(freshCap, VerifyOptions{SealerKey: fx.outsiderPub.Public, Now: fx.now.Add(time.Minute)}); err == nil || vRes.Verdict != speculum.VerdictUnverifiable {
		t.Fatalf("wrong sealer key accepted: %+v %v", vRes, err)
	}
}

func TestWitnessAndExecutionProviderHandoff(t *testing.T) {
	fx := newCapsuleFixture(t)
	sealed, pRes, err := Pack(PackOptions{
		CapsuleID:      "cap-witness",
		SourceRevision: fx.sourceRev,
		RecipeDigest:   fx.recipeDigest,
		MethodPolicy:   fx.methodPolicy,
		QuorumPolicy:   fx.quorumPolicy,
		QuorumReport:   &fx.quorumReport,
		Attestations:   fx.attestations,
		Artifacts:      []ArtifactInput{{Name: "app.bin", Bytes: fx.artifact}},
		CreatedAtUTC:   fx.now,
		ExpiresAtUTC:   fx.expires,
		Sealer:         &fx.sealer.Identity,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Independent witness verifies capsule and signs .faris witness receipt.
	wFaris, wRes, err := Witness(sealed, WitnessOptions{
		SealerKey:       fx.sealerPub.Public,
		Witness:         fx.builderB.Identity,
		OperatorID:      "op-beta",
		HostID:          "host-eu-1",
		IsolationDomain: "eu-west",
		ExpiresAtUTC:    fx.expires,
		Now:             fx.now.Add(10 * time.Minute),
	})
	if err != nil || wRes.Verdict != speculum.VerdictReproduced || wRes.Record.CapsuleSHA256 != pRes.CapsuleSHA256 {
		t.Fatalf("Witness: %+v %v", wRes, err)
	}
	rec, err := VerifyWitnessReceipt(wFaris, fx.builderBPub.Public, pRes.CapsuleSHA256, fx.now.Add(20*time.Minute))
	if err != nil || rec.OperatorID != "op-beta" || rec.HostID != "host-eu-1" {
		t.Fatalf("VerifyWitnessReceipt: %+v %v", rec, err)
	}
	if _, err := VerifyWitnessReceipt(wFaris, fx.outsiderPub.Public, pRes.CapsuleSHA256, fx.now.Add(20*time.Minute)); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("VerifyWitnessReceipt wrong key: %v", err)
	}
	if _, err := VerifyWitnessReceipt(wFaris, fx.builderBPub.Public, strings.Repeat("0", 64), fx.now.Add(20*time.Minute)); !errors.Is(err, ErrCapsuleTampered) {
		t.Fatalf("VerifyWitnessReceipt wrong capsule hash: %v", err)
	}

	// Zero-os/exec ExecutionProvider data-only handoff round-trip.
	req, err := NewExecutionRequest(ExecutionRequestOptions{
		SourceRevision: fx.sourceRev,
		RecipeDigest:   fx.recipeDigest,
		MethodPolicy:   fx.methodPolicy,
		CapsuleSHA256:  pRes.CapsuleSHA256,
		IssuedAtUTC:    fx.now,
		Lifetime:       time.Hour,
	})
	if err != nil {
		t.Fatalf("NewExecutionRequest: %v", err)
	}

	provider := mockProvider{builder: fx.builderA, artifact: fx.artifact}
	execRes, err := provider.Execute(context.Background(), req)
	if err != nil {
		t.Fatalf("provider.Execute: %v", err)
	}
	if err := ValidateExecutionResult(req, execRes, fx.builderAPub.Public, fx.now.Add(5*time.Minute)); err != nil {
		t.Fatalf("ValidateExecutionResult: %v", err)
	}
	// Negative handoff checks: wrong pinned builder, expired request, mutated request_id.
	if err := ValidateExecutionResult(req, execRes, fx.outsiderPub.Public, fx.now.Add(5*time.Minute)); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("ValidateExecutionResult wrong builder: %v", err)
	}
	if err := ValidateExecutionResult(req, execRes, fx.builderAPub.Public, fx.now.Add(time.Hour)); !errors.Is(err, ErrExpired) {
		t.Fatalf("ValidateExecutionResult expired: %v", err)
	}
	badRes := execRes
	badRes.RequestID = "wrong-req-id"
	if err := ValidateExecutionResult(req, badRes, fx.builderAPub.Public, fx.now.Add(5*time.Minute)); !errors.Is(err, ErrHandoffInvalid) {
		t.Fatalf("ValidateExecutionResult mismatched request_id: %v", err)
	}
}

type mockProvider struct {
	builder  speculum.PrivateKeyFile
	artifact []byte
}

func (m mockProvider) Name() string { return "in-memory-mock" }

func (m mockProvider) Execute(_ context.Context, req ExecutionRequest) (ExecutionResult, error) {
	issued, _ := speculum.ParseTimestampUTC(req.IssuedAtUTC)
	done := issued.Add(time.Minute)
	sum := sha256.Sum256(m.artifact)
	hexSum := hex.EncodeToString(sum[:])
	att, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity:       m.builder.Identity,
		ArtifactBytes:  m.artifact,
		ArtifactName:   "app.bin",
		SourceRevision: req.SourceRevision,
		RecipeDigest:   req.RecipeDigest,
		MethodPolicy:   &req.MethodPolicy,
		OperatorID:     "op-alpha",
		HostID:         "host-us-1",
		Now:            done,
	})
	if err != nil {
		return ExecutionResult{}, err
	}
	return ExecutionResult{
		Schema:         ExecutionResultSchema,
		RequestID:      req.RequestID,
		ProviderID:     m.Name(),
		OperatorID:     "op-alpha",
		HostID:         "host-us-1",
		CompletedAtUTC: done.Format(time.RFC3339Nano),
		ProducedArtifacts: []ProducedArtifact{
			{Name: "app.bin", SHA256: hexSum, Size: int64(len(m.artifact)), MediaType: "application/octet-stream"},
		},
		ExtendedAttestation: &att,
	}, nil
}

func TestSafeFileIOAndSymlinkRejection(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "bundle.speculum")
	data := []byte("atomic-capsule-bytes")
	if err := WriteFileSafe(out, data, 0o644, false); err != nil {
		t.Fatalf("WriteFileSafe: %v", err)
	}
	if err := WriteFileSafe(out, []byte("new"), 0o644, false); !errors.Is(err, ErrFileExists) {
		t.Fatalf("WriteFileSafe without force: got %v, want ErrFileExists", err)
	}
	if err := WriteFileSafe(out, []byte("updated"), 0o644, true); err != nil {
		t.Fatalf("WriteFileSafe with force: %v", err)
	}
	got, err := ReadFileSafe(out, 1024)
	if err != nil || string(got) != "updated" {
		t.Fatalf("ReadFileSafe: %q %v", got, err)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.speculum")
		if err := os.Symlink(out, link); err == nil {
			if _, err := ReadFileSafe(link, 1024); err == nil {
				t.Fatal("ReadFileSafe accepted symlink")
			}
			if err := WriteFileSafe(link, data, 0o644, true); err == nil {
				t.Fatal("WriteFileSafe accepted symlink")
			}
		}
	}
}

func TestAtomicPublishInterruptionAndRecovery(t *testing.T) {
	fx := newCapsuleFixture(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "release.speculum")

	// Initial consistent published capsule.
	p1Bytes, _, err := Pack(PackOptions{
		CapsuleID:      "cap-atomic-1",
		SourceRevision: fx.sourceRev,
		RecipeDigest:   fx.recipeDigest,
		MethodPolicy:   fx.methodPolicy,
		QuorumPolicy:   fx.quorumPolicy,
		QuorumReport:   &fx.quorumReport,
		Attestations:   fx.attestations,
		Sealer:         &fx.sealer.Identity,
		CreatedAtUTC:   fx.now,
	})
	if err != nil {
		t.Fatalf("Pack initial: %v", err)
	}
	if err := WriteFileSafe(target, p1Bytes, 0o644, false); err != nil {
		t.Fatalf("WriteFileSafe initial: %v", err)
	}

	// Pre-visibility interruption 1: failed Seal (missing signer) must not alter target or leave temp files.
	if _, _, err := Seal(p1Bytes, SealOptions{CreatedAtUTC: fx.now}); err == nil {
		t.Fatal("expected Seal without identity to fail")
	}
	// Pre-visibility interruption 2: non-force write collision preserves exact initial bytes.
	if err := WriteFileSafe(target, []byte("corrupted-partial"), 0o644, false); !errors.Is(err, ErrFileExists) {
		t.Fatalf("expected ErrFileExists, got %v", err)
	}
	got1, err := ReadFileSafe(target, MaxTotalBytes)
	if err != nil {
		t.Fatalf("ReadFileSafe after failed overwrite: %v", err)
	}
	if !bytes.Equal(got1, p1Bytes) {
		t.Fatal("target bytes mutated after failed non-force write")
	}

	// Verify directory has zero leftover temp files before recovery publish.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "release.speculum" {
		t.Fatalf("unexpected directory entries after failed publish: %d", len(entries))
	}

	// Post-visibility atomic replacement via recovery publish (new capsule ID).
	p2Bytes, p2Res, err := Pack(PackOptions{
		CapsuleID:      "cap-atomic-2",
		SourceRevision: fx.sourceRev,
		RecipeDigest:   fx.recipeDigest,
		MethodPolicy:   fx.methodPolicy,
		QuorumPolicy:   fx.quorumPolicy,
		QuorumReport:   &fx.quorumReport,
		Attestations:   fx.attestations,
		Sealer:         &fx.sealer.Identity,
		CreatedAtUTC:   fx.now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("Pack recovery: %v", err)
	}
	if err := WriteFileSafe(target, p2Bytes, 0o644, true); err != nil {
		t.Fatalf("WriteFileSafe recovery: %v", err)
	}
	got2, err := ReadFileSafe(target, MaxTotalBytes)
	if err != nil {
		t.Fatalf("ReadFileSafe recovery: %v", err)
	}
	vr, err := Verify(got2, VerifyOptions{
		SealerKey: fx.sealerPub.Public,
		Now:       fx.now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("Verify recovery: %v", err)
	}
	if vr.Verdict != speculum.VerdictReproduced || vr.Manifest == nil || vr.Manifest.CapsuleID != "cap-atomic-2" || vr.CapsuleSHA256 != p2Res.CapsuleSHA256 {
		t.Fatalf("recovery capsule verification mismatch: %+v", vr)
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "release.speculum" {
		t.Fatalf("leftover temp files after atomic replace: %d", len(entries))
	}
}
