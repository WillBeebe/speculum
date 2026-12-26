package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	farifile "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
	"github.com/WillBeebe/speculum/tessera"
	"github.com/WillBeebe/speculum/witness"
)

func TestChallengeDemoAndQuorumCLIFlow(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	file := func(name string) string { return filepath.Join(dir, name) }
	write := func(name string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(file(name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	genKey := func(label string) speculum.PublicKeyFile {
		t.Helper()
		k, p, err := speculum.GenerateKeyPair(label, now)
		if err != nil {
			t.Fatal(err)
		}
		if err := speculum.WriteKeyPair(file(label+".key"), file(label+".pub"), k, p, false); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Challenge demo returns exit 0.
	var demoOut, demoErr bytes.Buffer
	if code := run([]string{"challenge", "demo"}, &demoOut, &demoErr); code != exitOK {
		t.Fatalf("challenge demo exit=%d out=%s", code, demoOut.String())
	}

	owner := genKey("owner")
	w1 := genKey("w1")
	w2 := genKey("w2")
	revokerPriv, revokerPub, err := speculum.GenerateKeyPair("revoker", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := speculum.WriteKeyPair(file("revoker.key"), file("revoker.pub"), revokerPriv, revokerPub, false); err != nil {
		t.Fatal(err)
	}

	mOwner, err := tessera.NewQuorumMember(tessera.RoleOwner, owner.Public, owner.PublicID, "op-1", "host-1", "")
	if err != nil {
		t.Fatal(err)
	}
	mW1, err := tessera.NewQuorumMember(tessera.RoleWitness, w1.Public, w1.PublicID, "op-2", "host-2", "")
	if err != nil {
		t.Fatal(err)
	}
	mW2, err := tessera.NewQuorumMember(tessera.RoleReproducer, w2.Public, w2.PublicID, "op-3", "host-3", "")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := tessera.NewQuorumConfig(2, 2, 2, mOwner, mW1, mW2)
	if err != nil {
		t.Fatal(err)
	}
	quorumWire, quorumPin, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	write("quorum.json", quorumWire)
	write("source.go", []byte("package main\nfunc main() {}\n"))
	write("recipe.json", []byte("{\"schema\":\"forma.recipe/v1\"}\n"))
	mpBytes := []byte(`{"schema":"speculum/method-policy/v1","method":"byte"}`)
	write("method.json", mpBytes)

	common := []string{
		"--quorum", file("quorum.json"),
		"--quorum-sha256", quorumPin,
		"--source", file("source.go"),
		"--recipe", file("recipe.json"),
		"--method", "byte",
		"--method-policy", file("method.json"),
		"--request", file("quorum-req.json"),
	}

	if _, _, err := runChallengeAt(append([]string{"quorum-request", "--key", file("owner.key")}, common...), now); err != nil {
		t.Fatalf("quorum-request: %v", err)
	}

	write("a.bin", []byte("identical-bytes"))
	write("b.bin", []byte("identical-bytes"))
	write("c.bin", []byte("mismatch-bytes"))

	for _, r := range []struct{ name, key, art, reply string }{
		{"owner", "owner.key", "a.bin", "owner.reply"},
		{"w1", "w1.key", "b.bin", "w1.reply"},
		{"w2", "w2.key", "c.bin", "w2.reply"},
	} {
		args := append([]string{"quorum-respond", "--key", file(r.key), "--artifact", file(r.art), "--reply", file(r.reply)}, common...)
		if _, _, err := runChallengeAt(args, now); err != nil {
			t.Fatalf("quorum-respond %s: %v", r.name, err)
		}
	}

	// 1. Reproduced -> exit 0.
	var out, errBuf bytes.Buffer
	code := run(append([]string{
		"challenge", "quorum-compare", "--require-files",
		"--now", now.Add(time.Minute).Format(time.RFC3339),
		"--submission", fmt.Sprintf("builder_id=%s,reply=%s,artifact=%s", owner.PublicID, file("owner.reply"), file("a.bin")),
		"--submission", fmt.Sprintf("builder_id=%s,reply=%s,artifact=%s", w1.PublicID, file("w1.reply"), file("b.bin")),
		"--submission", fmt.Sprintf("builder_id=%s,reply=%s,artifact=%s", w2.PublicID, file("w2.reply"), file("c.bin")),
	}, common...), &out, &errBuf)
	if code != exitOK {
		t.Fatalf("expected exit 0 for reproduced, got %d out=%s", code, out.String())
	}

	// 2. Unavailable -> exit 3.
	out.Reset()
	code = run(append([]string{
		"challenge", "quorum-compare",
		"--now", now.Add(time.Minute).Format(time.RFC3339),
		"--submission", fmt.Sprintf("builder_id=%s,reply=%s,artifact=%s", owner.PublicID, file("owner.reply"), file("a.bin")),
	}, common...), &out, &errBuf)
	if code != exitAttention {
		t.Fatalf("expected exit 3 for unavailable, got %d out=%s", code, out.String())
	}

	// 3. Expired -> exit 1.
	out.Reset()
	code = run(append([]string{
		"challenge", "quorum-compare",
		"--now", now.Add(witness.Lifetime).Format(time.RFC3339),
		"--submission", fmt.Sprintf("builder_id=%s,reply=%s,artifact=%s", owner.PublicID, file("owner.reply"), file("a.bin")),
		"--submission", fmt.Sprintf("builder_id=%s,reply=%s,artifact=%s", w1.PublicID, file("w1.reply"), file("b.bin")),
	}, common...), &out, &errBuf)
	if code != exitError {
		t.Fatalf("expected exit 1 for expired, got %d out=%s", code, out.String())
	}

	// 4. Revoked -> exit 1.
	recDigest := shaHexCLI([]byte("{\"schema\":\"forma.recipe/v1\"}\n"))
	rev, err := witness.SignRevocation(revokerPriv.Identity, "recipe_digest", recDigest, "revoked in CLI test", now, now)
	if err != nil {
		t.Fatal(err)
	}
	revJSON, _ := json.Marshal([]witness.RevocationRecord{rev})
	write("revocations.json", revJSON)
	out.Reset()
	code = run(append([]string{
		"challenge", "quorum-compare",
		"--now", now.Add(time.Minute).Format(time.RFC3339),
		"--revocations", file("revocations.json"),
		"--revocation-keys", file("revoker.pub"),
		"--submission", fmt.Sprintf("builder_id=%s,reply=%s,artifact=%s", owner.PublicID, file("owner.reply"), file("a.bin")),
		"--submission", fmt.Sprintf("builder_id=%s,reply=%s,artifact=%s", w1.PublicID, file("w1.reply"), file("b.bin")),
	}, common...), &out, &errBuf)
	if code != exitError {
		t.Fatalf("expected exit 1 for revoked, got %d out=%s", code, out.String())
	}

	// 5. Capsule witness -> exit 0, stale -> exit 3.
	ownerPriv, err := speculum.LoadPrivateKey(file("owner.key"))
	if err != nil {
		t.Fatal(err)
	}
	capBytes := buildChallengeCLITestCapsule(t, ownerPriv.Identity, now, shaHexCLI([]byte("package main\nfunc main() {}\n")), recDigest, shaHexCLI(mpBytes), quorumPin)
	write("bundle.speculum", capBytes)
	out.Reset()
	code = run(append([]string{
		"challenge", "capsule-witness",
		"--capsule", file("bundle.speculum"),
		"--sealer-key", file("owner.pub"),
		"--now", now.Add(time.Minute).Format(time.RFC3339),
	}, common...), &out, &errBuf)
	if code != exitOK {
		t.Fatalf("expected exit 0 for capsule-witness, got %d out=%s", code, out.String())
	}
	out.Reset()
	code = run(append([]string{
		"challenge", "capsule-witness",
		"--capsule", file("bundle.speculum"),
		"--stale-reason", "cli stale check",
		"--now", now.Add(time.Minute).Format(time.RFC3339),
	}, common...), &out, &errBuf)
	if code != exitAttention {
		t.Fatalf("expected exit 3 for stale capsule-witness, got %d out=%s", code, out.String())
	}

	// 6. Signed mismatch via 2-of-2 quorum -> exit 2.
	cfg2, err := tessera.NewQuorumConfig(2, 2, 2, mOwner, mW1)
	if err != nil {
		t.Fatal(err)
	}
	q2Wire, q2Pin, err := cfg2.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	write("quorum2.json", q2Wire)
	common2 := []string{
		"--quorum", file("quorum2.json"),
		"--quorum-sha256", q2Pin,
		"--source", file("source.go"),
		"--recipe", file("recipe.json"),
		"--method", "byte",
		"--method-policy", file("method.json"),
		"--request", file("quorum2-req.json"),
	}
	if _, _, err := runChallengeAt(append([]string{"quorum-request", "--key", file("owner.key")}, common2...), now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runChallengeAt(append([]string{"quorum-respond", "--key", file("owner.key"), "--artifact", file("a.bin"), "--reply", file("owner2.reply")}, common2...), now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runChallengeAt(append([]string{"quorum-respond", "--key", file("w1.key"), "--artifact", file("c.bin"), "--reply", file("w1_2.reply")}, common2...), now); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	code = run(append([]string{
		"challenge", "quorum-compare", "--require-files",
		"--now", now.Add(time.Minute).Format(time.RFC3339),
		"--submission", fmt.Sprintf("builder_id=%s,reply=%s,artifact=%s", owner.PublicID, file("owner2.reply"), file("a.bin")),
		"--submission", fmt.Sprintf("builder_id=%s,reply=%s,artifact=%s", w1.PublicID, file("w1_2.reply"), file("c.bin")),
	}, common2...), &out, &errBuf)
	if code != exitSignedMismatch {
		t.Fatalf("expected exit 2 for signed_mismatch, got %d out=%s", code, out.String())
	}
}

func shaHexCLI(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func buildChallengeCLITestCapsule(t *testing.T, signer nex.Identity, now time.Time, srcDigest, recDigest, mpDigest, qpDigest string) []byte {
	t.Helper()
	compBytes, _ := json.Marshal(map[string]any{
		"schema":               "speculum/quorum-report/v1",
		"verdict":              "reproduced",
		"method":               "byte",
		"method_policy_sha256": mpDigest,
		"source_revision":      srcDigest,
		"recipe_digest":        recDigest,
	})
	compSum := shaHexCLI(compBytes)
	entries := []capsule.CapsuleEntry{{
		Path:           "verdict/comparison.json",
		SHA256:         compSum,
		Size:           int64(len(compBytes)),
		MediaType:      "application/json",
		Classification: "public",
	}}
	manifestBytes, _ := json.Marshal(capsule.CapsuleManifest{
		Schema:             capsule.CapsuleSchema,
		CapsuleID:          "cli-cap-1",
		CreatedAtUTC:       now.UTC().Format(time.RFC3339Nano),
		ExpiresAtUTC:       now.Add(12 * time.Hour).UTC().Format(time.RFC3339Nano),
		DisclosureMode:     capsule.DisclosureFull,
		SourceRevision:     srcDigest,
		RecipeDigest:       recDigest,
		Method:             "byte",
		MethodPolicySHA256: mpDigest,
		QuorumPolicySHA256: qpDigest,
		Verdict:            "reproduced",
		ReportSchema:       speculum.QuorumReportSchema,
		TreeSHA256:         capsule.ComputeTreeSHA256(entries),
		Entries:            entries,
	})
	sealBytes, err := farifile.Sign(signer, manifestBytes, farifile.SignOptions{
		ContentKind:  farifile.ContentKindSpeculumCapsule,
		Detached:     true,
		CreatedAtUTC: now,
		ExpiresAtUTC: now.Add(12 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"manifest.json":           manifestBytes,
		"seal.faris":              sealBytes,
		"verdict/comparison.json": compBytes,
	}
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	names := make([]string, 0, len(files))
	for k := range files {
		names = append(names, k)
	}
	slices.Sort(names)
	fixed := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, n := range names {
		fh := &zip.FileHeader{Name: n, Method: zip.Store, Modified: fixed}
		fh.SetMode(0o644)
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return zipBuf.Bytes()
}
