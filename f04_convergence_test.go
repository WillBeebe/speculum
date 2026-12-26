package speculum_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	farifile "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
	legacyfarifile "github.com/WillBeebe/speculum/farifile"
	"github.com/WillBeebe/speculum/method"
	"github.com/WillBeebe/speculum/tessera"
	"github.com/WillBeebe/speculum/witness"
)

func f04SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TestF04ConvergedConsumersIndependentVerificationAndOutcomes verifies that
// converged Speculum consumers on github.com/WillBeebe/fari/file preserve:
//  1. Shared public API type identity with speculum/farifile shims.
//  2. Independent verification (anti-Sybil, pinned keys, witness receipts).
//  3. Distinct unsupported, unavailable, unverifiable, expired, and denied outcomes.
//  4. Zero local replace directives in go.mod.
func TestF04ConvergedConsumersIndependentVerificationAndOutcomes(t *testing.T) {
	// 1. Public API type assignability: upstream file.RetentionPolicy == legacyfarifile.RetentionPolicy.
	ret := &farifile.RetentionPolicy{Mode: farifile.RetentionStandard, DeleteAfterExpiry: true}
	var legacyRet *legacyfarifile.RetentionPolicy = ret
	if legacyRet.Mode != legacyfarifile.RetentionStandard {
		t.Fatalf("unexpected retention mode %q", legacyRet.Mode)
	}

	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	expires := now.Add(24 * time.Hour)

	bA, bAPub, err := speculum.GenerateKeyPair("builder-alpha", now)
	if err != nil {
		t.Fatal(err)
	}
	bB, bBPub, err := speculum.GenerateKeyPair("builder-beta", now)
	if err != nil {
		t.Fatal(err)
	}
	sealer, sealerPub, err := speculum.GenerateKeyPair("sealer", now)
	if err != nil {
		t.Fatal(err)
	}
	rec, recPub, err := speculum.GenerateKeyPair("recipient", now)
	if err != nil {
		t.Fatal(err)
	}
	outsider, outsiderPub, err := speculum.GenerateKeyPair("outsider", now)
	if err != nil {
		t.Fatal(err)
	}
	wit, witPub, err := speculum.GenerateKeyPair("witness", now)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	art := []byte("f04-converged-artifact")
	artAPath := filepath.Join(dir, "a.bin")
	artBPath := filepath.Join(dir, "b.bin")
	if err := os.WriteFile(artAPath, art, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artBPath, art, 0o600); err != nil {
		t.Fatal(err)
	}

	srcRev := "git:f040123456789abcdef0123456789abcdef01234"
	recipeDigest := strings.Repeat("2", 64)
	mp := method.DefaultBytePolicy()

	attA, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity: bA.Identity, ArtifactPath: artAPath, ArtifactName: "release.bin",
		SourceRevision: srcRev, RecipeDigest: recipeDigest, MethodPolicy: &mp,
		OperatorID: "op-alpha", HostID: "host-us-1", IsolationDomain: "us-east",
		ExpiresAtUTC: expires, Now: now,
	})
	if err != nil {
		t.Fatalf("AttestExtended A: %v", err)
	}
	attB, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity: bB.Identity, ArtifactPath: artBPath, ArtifactName: "release.bin",
		SourceRevision: srcRev, RecipeDigest: recipeDigest, MethodPolicy: &mp,
		OperatorID: "op-beta", HostID: "host-eu-1", IsolationDomain: "eu-west",
		ExpiresAtUTC: expires, Now: now,
	})
	if err != nil {
		t.Fatalf("AttestExtended B: %v", err)
	}

	qp := speculum.QuorumPolicy{
		Schema: speculum.QuorumPolicySchema, K: 2, N: 2,
		MinDistinctOperators: 2, MinDistinctHosts: 2,
		RequireDistinctKeys: true, RequireOperatorProof: true,
		Builders: []speculum.BuilderPin{
			{BuilderID: "builder-alpha", Role: "owner", Key: bAPub.Public, OperatorID: "op-alpha", HostID: "host-us-1", IsolationDomain: "us-east"},
			{BuilderID: "builder-beta", Role: "reproducer", Key: bBPub.Public, OperatorID: "op-beta", HostID: "host-eu-1", IsolationDomain: "eu-west"},
		},
	}

	// Independent verification fails closed when same signer/operator attests twice (anti-Sybil).
	sybilRep := speculum.EvaluateQuorum(speculum.QuorumOptions{
		Policy: qp, MethodPolicy: mp,
		Submissions: []speculum.BuilderSubmission{
			{BuilderID: "builder-alpha", ExtendedAttestation: &attA, ArtifactPath: artAPath},
			{BuilderID: "builder-beta", ExtendedAttestation: &attA, ArtifactPath: artAPath},
		},
		RequireFiles: true, Now: now.Add(time.Minute),
	})
	if sybilRep.Verdict != speculum.VerdictUnverifiable {
		t.Fatalf("same-signer quorum must be unverifiable, got %+v", sybilRep)
	}

	qRep := speculum.EvaluateQuorum(speculum.QuorumOptions{
		Policy: qp, MethodPolicy: mp,
		Submissions: []speculum.BuilderSubmission{
			{BuilderID: "builder-alpha", ExtendedAttestation: &attA, ArtifactPath: artAPath},
			{BuilderID: "builder-beta", ExtendedAttestation: &attB, ArtifactPath: artBPath},
		},
		RequireFiles: true, Now: now.Add(time.Minute),
	})
	if qRep.Verdict != speculum.VerdictReproduced || qRep.Status != speculum.StatusOK {
		t.Fatalf("EvaluateQuorum: %+v", qRep)
	}

	rawA, _ := json.Marshal(attA)
	rawB, _ := json.Marshal(attB)
	unsealed, _, err := capsule.Pack(capsule.PackOptions{
		CapsuleID: "cap-f04-convergence", SourceRevision: srcRev, RecipeDigest: recipeDigest,
		MethodPolicy: mp, QuorumPolicy: qp, QuorumReport: &qRep,
		Attestations: []capsule.AttestationInput{{SignerID: bAPub.PublicID, RawJSON: rawA}, {SignerID: bBPub.PublicID, RawJSON: rawB}},
		Artifacts:    []capsule.ArtifactInput{{Name: "release.bin", Bytes: art}},
		CreatedAtUTC: now, ExpiresAtUTC: expires, Retention: ret,
	})
	if err != nil {
		t.Fatalf("capsule.Pack: %v", err)
	}
	sealed, sRes, err := capsule.Seal(unsealed, capsule.SealOptions{Sealer: sealer.Identity, CreatedAtUTC: now, ExpiresAtUTC: expires, Retention: legacyRet})
	if err != nil {
		t.Fatalf("capsule.Seal: %v", err)
	}

	// Wrong pinned sealer key fails closed unverifiable.
	if vWrong, vErr := capsule.Verify(sealed, capsule.VerifyOptions{SealerKey: outsiderPub.Public, Now: now.Add(time.Minute)}); vErr == nil || vWrong.Verdict != speculum.VerdictUnverifiable {
		t.Fatalf("wrong sealer key must return unverifiable, got %+v err=%v", vWrong, vErr)
	}

	// Encrypted selective disclosure preserves distinct expiry/outsider/signer errors.
	encCap, _, err := capsule.Disclose(sealed, capsule.DiscloseOptions{
		Mode: capsule.DiscloseEncryptedRecipients, SourceSealerKey: sealerPub.Public, Sealer: sealer.Identity,
		Recipients: []nex.Public{recPub.Public}, CreatedAtUTC: now, ExpiresAtUTC: expires, Now: now,
	})
	if err != nil {
		t.Fatalf("Disclose encrypted_recipients: %v", err)
	}
	if _, _, err := capsule.OpenEncryptedEntry(encCap, capsule.OpenEncryptedOptions{
		EntryPath: "artifacts/release.bin", SealerKey: sealerPub.Public, Recipient: outsider.Identity, Now: now.Add(time.Minute),
	}); !errors.Is(err, capsule.ErrDisclosureDenied) {
		t.Fatalf("outsider decrypt got %v, want ErrDisclosureDenied", err)
	}
	if _, _, err := capsule.OpenEncryptedEntry(encCap, capsule.OpenEncryptedOptions{
		EntryPath: "artifacts/release.bin", SealerKey: sealerPub.Public, Recipient: rec.Identity, Now: expires,
	}); !errors.Is(err, capsule.ErrExpired) {
		t.Fatalf("expired decrypt got %v, want ErrExpired", err)
	}

	// Independent capsule witness receipt must fail on wrong expected digest or unpinned witness key.
	witBytes, _, err := capsule.Witness(sealed, capsule.WitnessOptions{
		SealerKey: sealerPub.Public, Witness: wit.Identity, OperatorID: "op-wit", HostID: "host-wit-1", ExpiresAtUTC: expires, Now: now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("capsule.Witness: %v", err)
	}
	if _, err := capsule.VerifyWitnessReceipt(witBytes, witPub.Public, strings.Repeat("f", 64), now.Add(2*time.Minute)); err == nil {
		t.Fatal("VerifyWitnessReceipt accepted mismatched capsule_sha256")
	}
	if _, err := capsule.VerifyWitnessReceipt(witBytes, outsiderPub.Public, sRes.CapsuleSHA256, now.Add(2*time.Minute)); err == nil {
		t.Fatal("VerifyWitnessReceipt accepted unpinned witness key")
	}

	// 2. Distinct unsupported vs unavailable vs unverifiable evidence outcomes:
	// (a) Unsupported binary wire container -> ErrInvalidMagic (distinct from malformed ErrInvalidFormat).
	if _, err := farifile.Inspect([]byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02, 0x03}); !errors.Is(err, farifile.ErrInvalidMagic) {
		t.Fatalf("unsupported wire magic err = %v, want ErrInvalidMagic", err)
	}
	// (b) Unsupported disclosure mode -> ErrDisclosureDenied.
	if _, _, err := capsule.Disclose(sealed, capsule.DiscloseOptions{
		Mode: "unsupported_disclosure_mode", SourceSealerKey: sealerPub.Public, Sealer: sealer.Identity, Now: now.Add(time.Minute),
	}); !errors.Is(err, capsule.ErrDisclosureDenied) {
		t.Fatalf("unsupported disclosure mode err = %v, want ErrDisclosureDenied", err)
	}
	// (c) Unsupported method & canonicalizer -> ErrInvalidPolicy / ErrUnsupportedCanonicalizer.
	if _, err := method.ParsePolicy([]byte(`{"schema":"speculum/method-policy/v1","method":"unknown_method"}`)); !errors.Is(err, method.ErrInvalidPolicy) {
		t.Fatalf("unsupported method err = %v, want ErrInvalidPolicy", err)
	}
	if _, err := method.ParsePolicy([]byte(`{"schema":"speculum/method-policy/v1","method":"structural","structural":{"canonicalizer":"unknown_canon"}}`)); !errors.Is(err, method.ErrUnsupportedCanonicalizer) {
		t.Fatalf("unsupported canonicalizer err = %v, want ErrUnsupportedCanonicalizer", err)
	}
	// (d) Unavailable evidence (owner submitted, witness reply absent) vs unverifiable (missing owner).
	mOwner, _ := tessera.NewQuorumMember(tessera.RoleOwner, bAPub.Public, bAPub.PublicID, "op-alpha", "host-us-1", "")
	mWit, _ := tessera.NewQuorumMember(tessera.RoleWitness, bBPub.Public, bBPub.PublicID, "op-beta", "host-eu-1", "")
	qCfg, err := tessera.NewQuorumConfig(2, 2, 2, mOwner, mWit)
	if err != nil {
		t.Fatal(err)
	}
	qIn := witness.QuorumInputs{
		Source: strings.Repeat("a", 64), Recipe: recipeDigest,
		Method: witness.MethodByte, MethodPolicySHA256: f04SHA256Hex([]byte(`{"schema":"speculum/method-policy/v1","method":"byte"}`)),
		CapsulePolicySHA256: strings.Repeat("c", 64),
	}
	pkt, err := witness.IssueQuorum(qCfg, qIn, bA.Identity, now)
	if err != nil {
		t.Fatal(err)
	}
	qJob, err := witness.OpenQuorum(qCfg, qIn, pkt, now)
	if err != nil {
		t.Fatal(err)
	}
	rOwner, err := qJob.Respond(witness.QuorumRespondOptions{Key: bA.Identity, ArtifactPath: artAPath, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	unavailRes := qJob.EvaluateQuorum(witness.QuorumEvalOptions{
		Submissions:  []witness.QuorumSubmission{{BuilderID: mOwner.ID, Reply: &rOwner, ArtifactPath: artAPath}},
		RequireFiles: true, Now: now.Add(time.Minute),
	})
	if unavailRes.Verdict != witness.VerdictUnavailable || len(unavailRes.UnavailableBuilders) != 1 || unavailRes.UnavailableBuilders[0] != mWit.ID {
		t.Fatalf("missing witness evidence must be VerdictUnavailable with UnavailableBuilders=[%s], got %+v", mWit.ID, unavailRes)
	}
	unverifMissingOwner := qJob.EvaluateQuorum(witness.QuorumEvalOptions{Now: now.Add(time.Minute)})
	if unverifMissingOwner.Verdict != witness.VerdictUnverifiable {
		t.Fatalf("missing owner evidence must be VerdictUnverifiable, got %+v", unverifMissingOwner)
	}

	// 3. No local replace directives in go.mod.
	rawGoMod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawGoMod), "replace ") || strings.Contains(string(rawGoMod), "=>") {
		t.Fatalf("go.mod must not contain replace directives:\n%s", rawGoMod)
	}
}
