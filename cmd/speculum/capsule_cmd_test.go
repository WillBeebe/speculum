package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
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

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestCLICapsuleQuorumWitnessDiscloseAndHandoffEndToEnd(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()

	// 1. Keygen for builders A/B, sealer, witness, recipients 1/2, outsider, revoker.
	makeKey := func(name string) (string, string, speculum.PrivateKeyFile, speculum.PublicKeyFile) {
		privPath := filepath.Join(dir, name+".priv.json")
		pubPath := filepath.Join(dir, name+".pub.json")
		var out, errBuf bytes.Buffer
		if code := run([]string{"keygen", "--out-private", privPath, "--out-public", pubPath, "--label", name}, &out, &errBuf); code != exitOK {
			t.Fatalf("keygen %s exit=%d stdout=%s", name, code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
		priv, err := speculum.LoadPrivateKey(privPath)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := speculum.LoadPublicKey(pubPath)
		if err != nil {
			t.Fatal(err)
		}
		return privPath, pubPath, priv, pub
	}

	privAPath, pubAPath, privA, pubA := makeKey("builder-a")
	privBPath, pubBPath, _, pubB := makeKey("builder-b")
	sealerPrivPath, sealerPubPath, _, _ := makeKey("sealer")
	witPrivPath, witPubPath, _, _ := makeKey("witness")
	rec1PrivPath, rec1PubPath, _, _ := makeKey("recipient-1")
	rec2PrivPath, rec2PubPath, _, _ := makeKey("recipient-2")
	outPrivPath, _, _, _ := makeKey("outsider")
	_, revPubPath, revPriv, _ := makeKey("revoker")

	// 2. Write recipe, artifacts, method policy, quorum policy, and interop docs.
	const srcRev = "git:deadbeefcafebabe0123456789abcdef01234567"
	recipePath := filepath.Join(dir, "recipe.txt")
	if err := os.WriteFile(recipePath, []byte("CGO_ENABLED=0 go build -trimpath -buildvcs=false ./cmd/app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recipeFD, err := speculum.HashFile(recipePath)
	if err != nil {
		t.Fatal(err)
	}

	artBytes := []byte("SPECULUM-CLI-CAPSULE-APP-V2\x00deterministic-payload\n")
	artDivBytes := []byte("SPECULUM-CLI-CAPSULE-APP-V2\x00divergent----payload\n")
	artAPath := filepath.Join(dir, "app-a.bin")
	artBPath := filepath.Join(dir, "app-b.bin")
	artDivPath := filepath.Join(dir, "app-div.bin")
	notesPath := filepath.Join(dir, "notes.txt")
	for _, f := range []struct {
		p string
		b []byte
	}{
		{artAPath, artBytes},
		{artBPath, artBytes},
		{artDivPath, artDivBytes},
		{notesPath, []byte("release notes v2\n")},
	} {
		if err := os.WriteFile(f.p, f.b, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mp := method.DefaultBytePolicy()
	mpPath := filepath.Join(dir, "method-policy.json")
	mpBytes, _ := json.Marshal(mp)
	if err := os.WriteFile(mpPath, mpBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	mpDigest, err := mp.Digest()
	if err != nil {
		t.Fatal(err)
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
			{BuilderID: "builder-a", Role: "owner", Key: pubA.Public, OperatorID: "op-alpha", HostID: "host-us-1", IsolationDomain: "az-1"},
			{BuilderID: "builder-b", Role: "reproducer", Key: pubB.Public, OperatorID: "op-beta", HostID: "host-eu-1", IsolationDomain: "az-2"},
		},
	}
	qpPath := filepath.Join(dir, "quorum-policy.json")
	qpBytes, _ := json.Marshal(qp)
	if err := os.WriteFile(qpPath, qpBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Extended attest for builder A, builder B, and divergent builder B.
	attAPath := filepath.Join(dir, "ext-att-a.json")
	attBPath := filepath.Join(dir, "ext-att-b.json")
	attDivPath := filepath.Join(dir, "ext-att-div.json")

	for _, tc := range []struct {
		key, art, op, host, dom, out string
	}{
		{privAPath, artAPath, "op-alpha", "host-us-1", "az-1", attAPath},
		{privBPath, artBPath, "op-beta", "host-eu-1", "az-2", attBPath},
		{privBPath, artDivPath, "op-beta", "host-eu-1", "az-2", attDivPath},
	} {
		var out, errBuf bytes.Buffer
		code := run([]string{
			"attest",
			"--key", tc.key,
			"--artifact", tc.art,
			"--artifact-name", "app.bin",
			"--source-revision", srcRev,
			"--recipe-file", recipePath,
			"--method-policy", mpPath,
			"--operator-id", tc.op,
			"--host-id", tc.host,
			"--isolation-domain", tc.dom,
			"--expires-in", "48h",
			"--out", tc.out,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("extended attest %s exit=%d stdout=%s", tc.out, code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusOK {
			t.Fatalf("extended attest status=%q", rep.Status)
		}
	}

	// 4. Verify extended attestation: positive (exit 0), stale (exit 3), wrong method (exit 1).
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"verify",
			"--attestation", attAPath,
			"--key", pubAPath,
			"--artifact", artAPath,
			"--expect-source", srcRev,
			"--expect-recipe-file", recipePath,
			"--expect-method", "byte",
			"--expect-method-policy-sha256", mpDigest,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("verify extended exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"verify",
			"--attestation", attAPath,
			"--key", pubAPath,
			"--stale-reason", "base image updated",
		}, &out, &errBuf)
		if code != exitAttention {
			t.Fatalf("verify extended stale exit=%d, want 3; stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusAttention {
			t.Fatalf("verify extended stale status=%q, want attention", rep.Status)
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"verify",
			"--attestation", attAPath,
			"--key", pubAPath,
			"--expect-method", "numerical",
		}, &out, &errBuf)
		if code != exitError {
			t.Fatalf("verify extended wrong method exit=%d, want 1", code)
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}

	// 5. Multi-builder quorum compare: reproduced (0), signed_mismatch (2), unavailable (3), stale (3).
	quorumRepPath := filepath.Join(dir, "quorum-report.json")
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"compare",
			"--quorum-policy", qpPath,
			"--method-policy", mpPath,
			"--attestation", attAPath,
			"--attestation", attBPath,
			"--artifact-for", "builder-a=" + artAPath,
			"--artifact-for", "builder-b=" + artBPath,
			"--require-files",
			"--expect-source", srcRev,
			"--expect-recipe-file", recipePath,
			"--out", quorumRepPath,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("quorum compare reproduced exit=%d stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusOK {
			t.Fatalf("quorum compare status=%q", rep.Status)
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"compare",
			"--quorum-policy", qpPath,
			"--submission", "builder-a=" + attAPath,
			"--submission", "builder-b=" + attDivPath,
		}, &out, &errBuf)
		if code != exitSignedMismatch {
			t.Fatalf("quorum compare mismatch exit=%d, want 2; stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusAttention {
			t.Fatalf("quorum mismatch status=%q", rep.Status)
		}
	}
	{
		// Only 1 of 2 builders submitted -> unavailable -> exit 3.
		var out, errBuf bytes.Buffer
		code := run([]string{
			"compare",
			"--quorum-policy", qpPath,
			"--attestation", attAPath,
		}, &out, &errBuf)
		if code != exitAttention {
			t.Fatalf("quorum compare unavailable exit=%d, want 3; stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusAttention {
			t.Fatalf("quorum unavailable status=%q", rep.Status)
		}
	}
	{
		// Stale quorum -> exit 3.
		var out, errBuf bytes.Buffer
		code := run([]string{
			"compare",
			"--quorum-policy", qpPath,
			"--attestation", attAPath,
			"--attestation", attBPath,
			"--stale-reason", "toolchain refreshed",
		}, &out, &errBuf)
		if code != exitAttention {
			t.Fatalf("quorum compare stale exit=%d, want 3; stdout=%s", code, out.String())
		}
	}

	// 6. Export SLSA v1, SPDX 2.3, CycloneDX 1.6 interop files for pack.
	provIn := interop.ProvenanceInput{
		Attestation: speculum.Attestation{
			Schema:            speculum.AttestationSchema,
			ArtifactName:      "app.bin",
			ArtifactSHA256:    sha256HexBytes(artBytes),
			ArtifactSize:      int64(len(artBytes)),
			SourceRevision:    srcRev,
			RecipeDigest:      recipeFD.SHA256,
			BuilderLabel:      "builder-a",
			SignerID:          pubA.PublicID,
			SignerEd25519Hash: pubA.Ed25519SHA256,
			CreatedAtUTC:      now.Format(time.RFC3339Nano),
		},
		Method:             "byte",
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

	slsaPath := filepath.Join(dir, "slsa.json")
	spdxPath := filepath.Join(dir, "spdx.json")
	cdxPath := filepath.Join(dir, "cdx.json")
	_ = os.WriteFile(slsaPath, slsaBytes, 0o644)
	_ = os.WriteFile(spdxPath, spdxBytes, 0o644)
	_ = os.WriteFile(cdxPath, cdxBytes, 0o644)

	// 7. Pack unsealed capsule, inspect it, then seal it (embedded and detached).
	unsealedCapPath := filepath.Join(dir, "release-unsealed.speculum")
	sealedCapPath := filepath.Join(dir, "release.speculum")
	detachedCapPath := filepath.Join(dir, "release-detached.speculum")
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"pack",
			"--capsule-id", "cap-cli-v2",
			"--quorum-policy", qpPath,
			"--method-policy", mpPath,
			"--comparison", quorumRepPath,
			"--attestation", attAPath,
			"--attestation", attBPath,
			"--artifact", "app.bin=" + artAPath,
			"--artifact", notesPath,
			"--interop-slsa", slsaPath,
			"--interop-spdx", spdxPath,
			"--interop-cyclonedx", cdxPath,
			"--expires-in", "72h",
			"--retention", "standard",
			"--out", unsealedCapPath,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("pack unsealed exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	// Verify unsealed capsule fails closed (exit 1).
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"verify", "--capsule", unsealedCapPath, "--key", sealerPubPath}, &out, &errBuf); code != exitError {
			t.Fatalf("verify unsealed capsule exit=%d, want 1", code)
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	// Seal embedded and detached.
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"seal", "--capsule", unsealedCapPath, "--key", sealerPrivPath, "--out", sealedCapPath, "--retention", "archival"}, &out, &errBuf); code != exitOK {
			t.Fatalf("seal embedded exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"seal", "--capsule", unsealedCapPath, "--key", sealerPrivPath, "--detached", "--out", detachedCapPath}, &out, &errBuf); code != exitOK {
			t.Fatalf("seal detached exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}

	// 8. Inspect capsule (--capsule and --file) and verify both embedded and detached capsules.
	for _, args := range [][]string{
		{"inspect", "--capsule", sealedCapPath},
		{"inspect", "--file", sealedCapPath},
		{"verify", "--capsule", sealedCapPath, "--key", sealerPubPath, "--expect-method", "byte", "--expect-source", srcRev, "--expect-recipe-file", recipePath},
		{"verify", "--capsule", detachedCapPath, "--key", sealerPubPath},
	} {
		var out, errBuf bytes.Buffer
		if code := run(args, &out, &errBuf); code != exitOK {
			t.Fatalf("run(%v) exit=%d stdout=%s", args, code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusOK {
			t.Fatalf("run(%v) status=%q", args, rep.Status)
		}
	}

	// 9. Verify capsule lifecycle: stale (exit 3) and revoked (exit 1, overrides stale).
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"verify", "--capsule", sealedCapPath, "--key", sealerPubPath, "--stale-reason", "dep bump"}, &out, &errBuf); code != exitAttention {
			t.Fatalf("verify capsule stale exit=%d, want 3; stdout=%s", code, out.String())
		}
	}
	capFD, err := speculum.HashFile(sealedCapPath)
	if err != nil {
		t.Fatal(err)
	}
	revRec, err := speculum.SignRevocation(revPriv.Identity, speculum.RevocationPayload{
		Schema:         speculum.RevocationPayloadSchema,
		TargetKind:     speculum.RevocationTargetCapsuleSHA256,
		TargetValue:    capFD.SHA256,
		Reason:         "compromised build runner",
		EffectiveAtUTC: now.Add(-time.Minute).Format(time.RFC3339Nano),
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	revPath := filepath.Join(dir, "revocation.json")
	revBytes, _ := json.Marshal(revRec)
	_ = os.WriteFile(revPath, revBytes, 0o644)
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"verify",
			"--capsule", sealedCapPath,
			"--key", sealerPubPath,
			"--revocation", revPath,
			"--revocation-key", revPubPath,
			"--stale-reason", "also stale",
		}, &out, &errBuf)
		if code != exitError {
			t.Fatalf("verify capsule revoked exit=%d, want 1; stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusError {
			t.Fatalf("verify capsule revoked status=%q", rep.Status)
		}
	}

	// 10. Witness sign (.faris), inspect --file receipt.faris, verify receipt (pass + wrong key fail).
	receiptPath := filepath.Join(dir, "witness.faris")
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"witness",
			"--capsule", sealedCapPath,
			"--sealer-key", sealerPubPath,
			"--key", witPrivPath,
			"--operator-id", "op-witness-1",
			"--host-id", "host-wit-1",
			"--isolation-domain", "eu-west",
			"--expires-in", "24h",
			"--out", receiptPath,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("witness sign exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	// Inspect raw .faris receipt via inspect --file.
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"inspect", "--file", receiptPath}, &out, &errBuf); code != exitOK {
			t.Fatalf("inspect .faris exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	// Verify witness receipt (positive + wrong key negative).
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"witness", "--verify-receipt", receiptPath, "--witness-key", witPubPath, "--capsule", sealedCapPath}, &out, &errBuf); code != exitOK {
			t.Fatalf("witness verify exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"witness", "--verify-receipt", receiptPath, "--witness-key", pubAPath}, &out, &errBuf); code != exitError {
			t.Fatalf("witness verify wrong key exit=%d, want 1", code)
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}

	// 11. Selective disclosure: all 3 modes + decrypt .farix entry + outsider rejection.
	pubMetaCap := filepath.Join(dir, "child-public-meta.speculum")
	encCap := filepath.Join(dir, "child-encrypted.speculum")
	allowCap := filepath.Join(dir, "child-allowlist.speculum")
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"disclose",
			"--capsule", sealedCapPath,
			"--source-key", sealerPubPath,
			"--key", sealerPrivPath,
			"--mode", capsule.DisclosePublicMetadata,
			"--salted",
			"--reason", "public audit bundle",
			"--out", pubMetaCap,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("disclose public_metadata exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"verify", "--capsule", pubMetaCap, "--key", sealerPubPath}, &out, &errBuf); code != exitOK {
			t.Fatalf("verify public_metadata capsule exit=%d stdout=%s", code, out.String())
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"disclose",
			"--capsule", sealedCapPath,
			"--source-key", sealerPubPath,
			"--key", sealerPrivPath,
			"--mode", capsule.DiscloseEncryptedRecipients,
			"--recipient", rec1PubPath,
			"--recipient", rec2PubPath,
			"--reason", "customer encrypted distribution",
			"--out", encCap,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("disclose encrypted_recipients exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"verify", "--capsule", encCap, "--key", sealerPubPath}, &out, &errBuf); code != exitOK {
			t.Fatalf("verify encrypted capsule exit=%d stdout=%s", code, out.String())
		}
	}
	// Recipient 1 & Recipient 2 decrypt artifacts/app.bin; outsider fails.
	for _, tc := range []struct {
		name, keyPath string
		wantCode      int
	}{
		{"rec1", rec1PrivPath, exitOK},
		{"rec2", rec2PrivPath, exitOK},
		{"outsider", outPrivPath, exitError},
	} {
		decOut := filepath.Join(dir, "decrypted-"+tc.name+".bin")
		var out, errBuf bytes.Buffer
		code := run([]string{
			"disclose",
			"--open-entry", "artifacts/app.bin",
			"--capsule", encCap,
			"--sealer-key", sealerPubPath,
			"--recipient-key", tc.keyPath,
			"--out", decOut,
		}, &out, &errBuf)
		if code != tc.wantCode {
			t.Fatalf("open-entry %s exit=%d, want %d; stdout=%s", tc.name, code, tc.wantCode, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
		if tc.wantCode == exitOK {
			got, err := os.ReadFile(decOut)
			if err != nil || !bytes.Equal(got, artBytes) {
				t.Fatalf("decrypted bytes mismatch for %s", tc.name)
			}
		}
	}
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"disclose",
			"--capsule", sealedCapPath,
			"--source-key", sealerPubPath,
			"--key", sealerPrivPath,
			"--mode", capsule.DiscloseSlotAllowlist,
			"--allow", "policy/method.json",
			"--allow", "policy/quorum.json",
			"--allow", "verdict/comparison.json",
			"--allow", "interop/slsa-v1.json",
			"--out", allowCap,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("disclose slot_allowlist exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
		var vOut, vErr bytes.Buffer
		if vCode := run([]string{"verify", "--capsule", allowCap, "--key", sealerPubPath}, &vOut, &vErr); vCode != exitOK {
			t.Fatalf("verify allowlist capsule exit=%d stdout=%s", vCode, vOut.String())
		}
	}

	// 12. Data-only reproduce-handoff (--emit and --ingest, zero os/exec).
	reqPath := filepath.Join(dir, "handoff-req.json")
	resPath := filepath.Join(dir, "handoff-res.json")
	{
		var out, errBuf bytes.Buffer
		code := run([]string{
			"reproduce-handoff",
			"--emit",
			"--capsule", sealedCapPath,
			"--method-policy", mpPath,
			"--lifetime", "2h",
			"--out", reqPath,
		}, &out, &errBuf)
		if code != exitOK {
			t.Fatalf("reproduce-handoff --emit exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	reqRaw, err := os.ReadFile(reqPath)
	if err != nil {
		t.Fatal(err)
	}
	var req capsule.ExecutionRequest
	if err := json.Unmarshal(reqRaw, &req); err != nil {
		t.Fatal(err)
	}
	extAtt, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity:       privA.Identity,
		ArtifactBytes:  artBytes,
		ArtifactName:   "app.bin",
		SourceRevision: req.SourceRevision,
		RecipeDigest:   req.RecipeDigest,
		MethodPolicy:   &req.MethodPolicy,
		OperatorID:     "op-alpha",
		HostID:         "host-us-1",
		Now:            time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	execRes := capsule.ExecutionResult{
		Schema:         capsule.ExecutionResultSchema,
		RequestID:      req.RequestID,
		ProviderID:     "mock-external-runner",
		OperatorID:     "op-alpha",
		HostID:         "host-us-1",
		CompletedAtUTC: time.Now().UTC().Format(time.RFC3339Nano),
		ProducedArtifacts: []capsule.ProducedArtifact{
			{Name: "app.bin", SHA256: sha256HexBytes(artBytes), Size: int64(len(artBytes))},
		},
		ExtendedAttestation: &extAtt,
	}
	resBytes, _ := json.Marshal(execRes)
	_ = os.WriteFile(resPath, resBytes, 0o644)

	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"reproduce-handoff", "--ingest", "--request", reqPath, "--result", resPath, "--key", pubAPath}, &out, &errBuf); code != exitOK {
			t.Fatalf("reproduce-handoff --ingest exit=%d stdout=%s", code, out.String())
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}
	{
		// Wrong builder key must fail ingest.
		var out, errBuf bytes.Buffer
		if code := run([]string{"reproduce-handoff", "--ingest", "--request", reqPath, "--result", resPath, "--key", pubBPath}, &out, &errBuf); code != exitError {
			t.Fatalf("reproduce-handoff --ingest wrong key exit=%d, want 1", code)
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}

	// 13. Inspect .farix raw file directly via inspect --file.
	farixBytes, err := farifile.Encrypt(privA.Identity, []nex.Public{pubA.Public}, []byte("secret-payload"), farifile.EncryptOptions{
		ContentKind:  farifile.ContentKindRaw,
		CreatedAtUTC: now,
	})
	if err != nil {
		t.Fatalf("farifile.Encrypt: %v", err)
	}
	farixPath := filepath.Join(dir, "sample.farix")
	if err := os.WriteFile(farixPath, farixBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"inspect", "--file", farixPath}, &out, &errBuf); code != exitOK {
			t.Fatalf("inspect .farix exit=%d stdout=%s", code, out.String())
		}
		rep := decodeSingleAgentReport(t, out.Bytes())
		if rep.Status != speculum.StatusOK {
			t.Fatalf("inspect .farix status=%q", rep.Status)
		}
	}

	// Non-force overwrite protection on seal & disclose must fail closed without altering existing file.
	origSealed, err := os.ReadFile(sealedCapPath)
	if err != nil {
		t.Fatal(err)
	}
	{
		var out, errBuf bytes.Buffer
		if code := run([]string{"seal", "--capsule", unsealedCapPath, "--key", sealerPrivPath, "--out", sealedCapPath}, &out, &errBuf); code != exitError {
			t.Fatalf("seal overwrite without --force exit=%d, want 1", code)
		}
		afterSealed, err := os.ReadFile(sealedCapPath)
		if err != nil || !bytes.Equal(origSealed, afterSealed) {
			t.Fatal("existing sealed capsule mutated when --force was false")
		}
	}

	// Blank explicit flags on new subcommands must be rejected.
	for _, args := range [][]string{
		{"pack", "--quorum-policy", qpPath, "--attestation", attAPath, "--out", " "},
		{"seal", "--capsule", unsealedCapPath, "--key", sealerPrivPath, "--out", " "},
		{"inspect", "--capsule", " "},
		{"witness", "--capsule", sealedCapPath, "--sealer-key", " ", "--key", witPrivPath, "--operator-id", "op", "--host-id", "h", "--out", filepath.Join(dir, "w.faris")},
		{"disclose", "--capsule", sealedCapPath, "--source-key", sealerPubPath, "--key", sealerPrivPath, "--mode", " ", "--out", filepath.Join(dir, "d.speculum")},
		{"reproduce-handoff", "--emit", "--source-revision", " ", "--recipe-file", recipePath},
	} {
		var out, errBuf bytes.Buffer
		if code := run(args, &out, &errBuf); code != exitError {
			t.Fatalf("blank flag run(%v) exit=%d, want 1", args, code)
		}
		_ = decodeSingleAgentReport(t, out.Bytes())
	}

	if runtime.GOOS != "windows" {
		// Symlink rejection across new subcommands.
		capLink := filepath.Join(dir, "link.speculum")
		if err := os.Symlink(sealedCapPath, capLink); err == nil {
			for _, args := range [][]string{
				{"inspect", "--capsule", capLink},
				{"verify", "--capsule", capLink, "--key", sealerPubPath},
				{"seal", "--capsule", capLink, "--key", sealerPrivPath, "--out", filepath.Join(dir, "x.speculum")},
				{"disclose", "--capsule", capLink, "--source-key", sealerPubPath, "--key", sealerPrivPath, "--mode", capsule.DisclosePublicMetadata, "--out", filepath.Join(dir, "x2.speculum")},
				{"reproduce-handoff", "--emit", "--capsule", capLink},
			} {
				var out, errBuf bytes.Buffer
				if code := run(args, &out, &errBuf); code != exitError {
					t.Fatalf("symlink run(%v) exit=%d, want 1", args, code)
				}
			}
		}
	}

	// 14. Help text lists all new subcommands and exit code 3.
	var helpOut, helpErr bytes.Buffer
	if code := run([]string{"help"}, &helpOut, &helpErr); code != exitOK {
		t.Fatalf("help exit=%d", code)
	}
	for _, want := range []string{"speculum pack", "speculum seal", "speculum inspect", "speculum witness", "speculum disclose", "speculum reproduce-handoff", "3  Verdict"} {
		if !strings.Contains(helpOut.String(), want) {
			t.Fatalf("help missing %q:\n%s", want, helpOut.String())
		}
	}
}
