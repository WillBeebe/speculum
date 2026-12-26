package speculum

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	farifile "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum/method"
)

// DemoNegativeCheck summarizes one verified rejection check in RunDemo.
type DemoNegativeCheck struct {
	Name        string       `json:"name"`
	Verdict     Verdict      `json:"verdict"`
	Status      ReportStatus `json:"status"`
	ReasonCodes []ReasonCode `json:"reason_codes"`
	Passed      bool         `json:"passed"`
}

// DemoScenarioSummary summarizes a positive or signed-mismatch scenario in RunDemo.
type DemoScenarioSummary struct {
	Verdict         Verdict      `json:"verdict"`
	Status          ReportStatus `json:"status"`
	ArtifactSHA256A string       `json:"artifact_sha256_a"`
	ArtifactSHA256B string       `json:"artifact_sha256_b"`
	FilesCompared   bool         `json:"files_compared"`
	FirstDiffOffset *int64       `json:"first_diff_offset,omitempty"`
}

// DemoFirstClassSummary summarizes the first-class Speculum capabilities
// demonstrated offline in RunDemo: k-of-n quorum & anti-Sybil independence,
// non-byte numerical verification, signed .faris / multi-recipient .farix
// envelopes, and 8-state lifecycle revocation precedence.
type DemoFirstClassSummary struct {
	QuorumVerdict                    Verdict `json:"quorum_verdict"`
	QuorumK                          int     `json:"quorum_k"`
	QuorumN                          int     `json:"quorum_n"`
	QuorumAgreeing                   int     `json:"quorum_agreeing"`
	QuorumDistinctOperators          int     `json:"quorum_distinct_operators"`
	QuorumDistinctHosts              int     `json:"quorum_distinct_hosts"`
	AntiSybilRejected                bool    `json:"anti_sybil_rejected"`
	NumericalVerdict                 Verdict `json:"numerical_verdict"`
	NumericalPolicySHA256            string  `json:"numerical_policy_sha256"`
	FarisVerified                    bool    `json:"faris_verified"`
	FarixRecipientCount              int     `json:"farix_recipient_count"`
	FarixOutsiderRejected            bool    `json:"farix_outsider_rejected"`
	LifecycleStaleVerdict            Verdict `json:"lifecycle_stale_verdict"`
	LifecycleRevokedOverridesExpired bool    `json:"lifecycle_revoked_overrides_expired"`
}

// DemoResult is the structured result payload emitted by `speculum demo` inside
// the Legatus-compatible agent-report/v1 envelope.
type DemoResult struct {
	NexumProofMode   string                 `json:"nexum_proof_mode"`
	SourceRevision   string                 `json:"source_revision"`
	RecipeDigest     string                 `json:"recipe_digest"`
	BuilderAPublicID string                 `json:"builder_a_public_id"`
	BuilderBPublicID string                 `json:"builder_b_public_id"`
	Reproduced       DemoScenarioSummary    `json:"reproduced"`
	SignedMismatch   DemoScenarioSummary    `json:"signed_mismatch"`
	NegativeChecks   []DemoNegativeCheck    `json:"negative_checks"`
	FirstClass       *DemoFirstClassSummary `json:"first_class,omitempty"`
}

// RunDemo runs a complete offline, zero-network, zero-command-execution
// demonstration of speculum using temporary files that are removed before
// returning.
func RunDemo() (DemoResult, error) {
	tmpDir, err := os.MkdirTemp("", "speculum-demo-*")
	if err != nil {
		return DemoResult{}, fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	now := time.Date(2026, 12, 13, 21, 30, 0, 0, time.UTC)

	privA, pubA, err := GenerateKeyPair("builder-alpha", now)
	if err != nil {
		return DemoResult{}, err
	}
	privB, pubB, err := GenerateKeyPair("builder-beta", now)
	if err != nil {
		return DemoResult{}, err
	}

	privAPath := filepath.Join(tmpDir, "builder-alpha.private.json")
	pubAPath := filepath.Join(tmpDir, "builder-alpha.public.json")
	privBPath := filepath.Join(tmpDir, "builder-beta.private.json")
	pubBPath := filepath.Join(tmpDir, "builder-beta.public.json")

	if err := WriteKeyPair(privAPath, pubAPath, privA, pubA, false); err != nil {
		return DemoResult{}, err
	}
	if err := WriteKeyPair(privBPath, pubBPath, privB, pubB, false); err != nil {
		return DemoResult{}, err
	}

	loadedPrivA, err := LoadPrivateKey(privAPath)
	if err != nil {
		return DemoResult{}, err
	}
	loadedPrivB, err := LoadPrivateKey(privBPath)
	if err != nil {
		return DemoResult{}, err
	}

	const sourceRev = "git:4a7f9c12e8b031d6f5c2a9b4710e8d3f2c6a91b0"
	recipePath := filepath.Join(tmpDir, "build-recipe.txt")
	recipeContent := "CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags=\"-buildid=\" ./cmd/example\n"
	if err := os.WriteFile(recipePath, []byte(recipeContent), 0o644); err != nil {
		return DemoResult{}, err
	}
	recipeDigest, err := HashFile(recipePath)
	if err != nil {
		return DemoResult{}, err
	}

	otherRecipePath := filepath.Join(tmpDir, "other-recipe.txt")
	if err := os.WriteFile(otherRecipePath, []byte("CGO_ENABLED=1 go build ./cmd/example\n"), 0o644); err != nil {
		return DemoResult{}, err
	}

	// Deterministic artifact bytes produced independently by builder A and builder B.
	artifactBytes := []byte("SPECULUM-DEMO-BINARY\x00v1.0.0\x00reproducible-payload-section-0001\n")
	divergentBytes := append([]byte(nil), artifactBytes...)
	divergentBytes[len(divergentBytes)-2] = '2' // 1-byte non-reproducible drift

	artAPath := filepath.Join(tmpDir, "example-alpha.bin")
	artBPath := filepath.Join(tmpDir, "example-beta.bin")
	artDivergentPath := filepath.Join(tmpDir, "example-beta-divergent.bin")
	artModifiedPath := filepath.Join(tmpDir, "example-modified.bin")

	if err := os.WriteFile(artAPath, artifactBytes, 0o644); err != nil {
		return DemoResult{}, err
	}
	if err := os.WriteFile(artBPath, artifactBytes, 0o644); err != nil {
		return DemoResult{}, err
	}
	if err := os.WriteFile(artDivergentPath, divergentBytes, 0o644); err != nil {
		return DemoResult{}, err
	}
	if err := os.WriteFile(artModifiedPath, append(append([]byte(nil), artifactBytes...), '!'), 0o644); err != nil {
		return DemoResult{}, err
	}

	attA, err := AttestFile(AttestOptions{
		Identity:       loadedPrivA.Identity,
		ArtifactPath:   artAPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		RecipeNote:     "go build -trimpath -buildvcs=false -ldflags=-buildid=",
		BuilderLabel:   "builder-alpha",
		Now:            now,
	})
	if err != nil {
		return DemoResult{}, err
	}
	attB, err := AttestFile(AttestOptions{
		Identity:       loadedPrivB.Identity,
		ArtifactPath:   artBPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		RecipeNote:     "go build -trimpath -buildvcs=false -ldflags=-buildid=",
		BuilderLabel:   "builder-beta",
		Now:            now.Add(5 * time.Second),
	})
	if err != nil {
		return DemoResult{}, err
	}
	attBDivergent, err := AttestFile(AttestOptions{
		Identity:       loadedPrivB.Identity,
		ArtifactPath:   artDivergentPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		RecipeNote:     "go build -trimpath -buildvcs=false -ldflags=-buildid=",
		BuilderLabel:   "builder-beta",
		Now:            now.Add(10 * time.Second),
	})
	if err != nil {
		return DemoResult{}, err
	}

	attAPath := filepath.Join(tmpDir, "attest-alpha.json")
	attBPath := filepath.Join(tmpDir, "attest-beta.json")
	attBDivPath := filepath.Join(tmpDir, "attest-beta-divergent.json")
	if err := WriteAttestation(attAPath, attA, false); err != nil {
		return DemoResult{}, err
	}
	if err := WriteAttestation(attBPath, attB, false); err != nil {
		return DemoResult{}, err
	}
	if err := WriteAttestation(attBDivPath, attBDivergent, false); err != nil {
		return DemoResult{}, err
	}

	// 1. Positive reproduction with actual files compared byte-for-byte.
	repro := CompareFiles(CompareFilesOptions{
		AttestationPathA:       attAPath,
		KeyPathA:               pubAPath,
		AttestationPathB:       attBPath,
		KeyPathB:               pubBPath,
		ArtifactPathA:          artAPath,
		ArtifactPathB:          artBPath,
		RequireFiles:           true,
		ExpectedSourceRevision: sourceRev,
		ExpectedRecipeFile:     recipePath,
	})
	if repro.Verdict != VerdictReproduced || repro.Status != StatusOK || !repro.FilesCompared {
		return DemoResult{}, fmt.Errorf("demo positive check failed: verdict=%s summary=%s", repro.Verdict, repro.Summary)
	}

	// 2. Signed mismatch: two valid distinct builders on identical source & recipe
	// produced divergent bytes (reported separately from unverifiable).
	mismatch := CompareFiles(CompareFilesOptions{
		AttestationPathA:       attAPath,
		KeyPathA:               pubAPath,
		AttestationPathB:       attBDivPath,
		KeyPathB:               pubBPath,
		ArtifactPathA:          artAPath,
		ArtifactPathB:          artDivergentPath,
		RequireFiles:           true,
		ExpectedSourceRevision: sourceRev,
		ExpectedRecipeFile:     recipePath,
	})
	if mismatch.Verdict != VerdictSignedMismatch || mismatch.Status != StatusAttention || mismatch.SignedMismatch == nil || mismatch.SignedMismatch.FirstDiffOffset == nil {
		return DemoResult{}, fmt.Errorf("demo signed_mismatch check failed: verdict=%s summary=%s", mismatch.Verdict, mismatch.Summary)
	}

	// 3. Negative checks verifying unverifiable classification.
	var negChecks []DemoNegativeCheck

	// 3a. Same signer rejected.
	sameSignerRep := CompareFiles(CompareFilesOptions{
		AttestationPathA: attAPath,
		KeyPathA:         pubAPath,
		AttestationPathB: attAPath,
		KeyPathB:         pubAPath,
	})
	negChecks = append(negChecks, evalNegativeCheck("same_signer", sameSignerRep, ReasonSameSigner))

	// 3b. Wrong source revision rejected.
	attWrongSrc, err := AttestFile(AttestOptions{
		Identity:       loadedPrivB.Identity,
		ArtifactPath:   artBPath,
		ArtifactName:   "example",
		SourceRevision: "git:0000000000000000000000000000000000000000",
		RecipeFile:     recipePath,
		Now:            now,
	})
	if err != nil {
		return DemoResult{}, err
	}
	wrongSrcRep := Compare(CompareOptions{
		AttestationA: &attA,
		KeyA:         pubA.Public,
		AttestationB: &attWrongSrc,
		KeyB:         pubB.Public,
	})
	negChecks = append(negChecks, evalNegativeCheck("wrong_source_revision", wrongSrcRep, ReasonSourceRevisionMismatch))

	// 3c. Wrong build recipe rejected.
	attWrongRecipe, err := AttestFile(AttestOptions{
		Identity:       loadedPrivB.Identity,
		ArtifactPath:   artBPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     otherRecipePath,
		Now:            now,
	})
	if err != nil {
		return DemoResult{}, err
	}
	wrongRecipeRep := Compare(CompareOptions{
		AttestationA: &attA,
		KeyA:         pubA.Public,
		AttestationB: &attWrongRecipe,
		KeyB:         pubB.Public,
	})
	negChecks = append(negChecks, evalNegativeCheck("wrong_recipe_digest", wrongRecipeRep, ReasonRecipeDigestMismatch))

	// 3d. Tampered attestation rejected.
	tampered := attB
	tampered.Payload.BuilderLabel = "tampered-builder"
	tamperRep := Compare(CompareOptions{
		AttestationA: &attA,
		KeyA:         pubA.Public,
		AttestationB: &tampered,
		KeyB:         pubB.Public,
	})
	negChecks = append(negChecks, evalNegativeCheck("tampered_attestation", tamperRep, ReasonTamperedAttestation))

	// 3e. Missing data rejected.
	missingRep := CompareFiles(CompareFilesOptions{
		AttestationPathA: attAPath,
		KeyPathA:         pubAPath,
		AttestationPathB: filepath.Join(tmpDir, "does-not-exist.json"),
		KeyPathB:         pubBPath,
	})
	negChecks = append(negChecks, evalNegativeCheck("missing_data", missingRep, ReasonMissingData))

	// 3f. Local artifact file mismatch rejected as unverifiable (not signed_mismatch).
	fileMismatchRep := CompareFiles(CompareFilesOptions{
		AttestationPathA: attAPath,
		KeyPathA:         pubAPath,
		AttestationPathB: attBPath,
		KeyPathB:         pubBPath,
		ArtifactPathA:    artAPath,
		ArtifactPathB:    artModifiedPath,
		RequireFiles:     true,
	})
	negChecks = append(negChecks, evalNegativeCheck("local_artifact_file_mismatch", fileMismatchRep, ReasonArtifactFileMismatch))

	for _, nc := range negChecks {
		if !nc.Passed {
			return DemoResult{}, fmt.Errorf("demo negative check %q failed (verdict=%s, codes=%v)", nc.Name, nc.Verdict, nc.ReasonCodes)
		}
	}

	firstClass, err := runFirstClassDemo(now, sourceRev, recipePath, artAPath, artBPath, artDivergentPath, loadedPrivA, pubA, loadedPrivB, pubB)
	if err != nil {
		return DemoResult{}, err
	}

	return DemoResult{
		NexumProofMode:   "nexum/v3.3.0 SignedPacket (PacketKindArtifact, Ed25519)",
		SourceRevision:   sourceRev,
		RecipeDigest:     recipeDigest.SHA256,
		BuilderAPublicID: pubA.PublicID,
		BuilderBPublicID: pubB.PublicID,
		Reproduced: DemoScenarioSummary{
			Verdict:         repro.Verdict,
			Status:          repro.Status,
			ArtifactSHA256A: repro.AttestationA.ArtifactSHA256,
			ArtifactSHA256B: repro.AttestationB.ArtifactSHA256,
			FilesCompared:   repro.FilesCompared,
		},
		SignedMismatch: DemoScenarioSummary{
			Verdict:         mismatch.Verdict,
			Status:          mismatch.Status,
			ArtifactSHA256A: mismatch.SignedMismatch.ArtifactSHA256A,
			ArtifactSHA256B: mismatch.SignedMismatch.ArtifactSHA256B,
			FilesCompared:   mismatch.FilesCompared,
			FirstDiffOffset: mismatch.SignedMismatch.FirstDiffOffset,
		},
		NegativeChecks: negChecks,
		FirstClass:     &firstClass,
	}, nil
}

func runFirstClassDemo(
	now time.Time,
	sourceRev, recipePath, artAPath, artBPath, artDivPath string,
	privA PrivateKeyFile, pubA PublicKeyFile,
	privB PrivateKeyFile, pubB PublicKeyFile,
) (DemoFirstClassSummary, error) {
	privC, pubC, err := GenerateKeyPair("builder-gamma", now)
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	outsider, _, err := GenerateKeyPair("outsider", now)
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	revoker, revokerPub, err := GenerateKeyPair("revoker", now)
	if err != nil {
		return DemoFirstClassSummary{}, err
	}

	// 1. 2-of-3 multi-builder quorum with explicit operator & host independence.
	byteMP := method.DefaultBytePolicy()
	extA, err := AttestExtended(ExtendedAttestOptions{
		Identity:       privA.Identity,
		ArtifactPath:   artAPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		MethodPolicy:   &byteMP,
		OperatorID:     "op-alpha",
		HostID:         "host-us-1",
		Now:            now,
	})
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	extB, err := AttestExtended(ExtendedAttestOptions{
		Identity:       privB.Identity,
		ArtifactPath:   artBPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		MethodPolicy:   &byteMP,
		OperatorID:     "op-beta",
		HostID:         "host-eu-1",
		Now:            now.Add(time.Second),
	})
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	extC, err := AttestExtended(ExtendedAttestOptions{
		Identity:       privC.Identity,
		ArtifactPath:   artDivPath,
		ArtifactName:   "example",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		MethodPolicy:   &byteMP,
		OperatorID:     "op-gamma",
		HostID:         "host-ap-1",
		Now:            now.Add(2 * time.Second),
	})
	if err != nil {
		return DemoFirstClassSummary{}, err
	}

	qp := QuorumPolicy{
		Schema:               QuorumPolicySchema,
		K:                    2,
		N:                    3,
		MinDistinctOperators: 2,
		MinDistinctHosts:     2,
		RequireDistinctKeys:  true,
		RequireOperatorProof: true,
		Builders: []BuilderPin{
			{BuilderID: "builder-alpha", Role: "owner", Key: pubA.Public, OperatorID: "op-alpha", HostID: "host-us-1"},
			{BuilderID: "builder-beta", Role: "reproducer", Key: pubB.Public, OperatorID: "op-beta", HostID: "host-eu-1"},
			{BuilderID: "builder-gamma", Role: "witness", Key: pubC.Public, OperatorID: "op-gamma", HostID: "host-ap-1"},
		},
	}
	qRep := EvaluateQuorum(QuorumOptions{
		Policy:       qp,
		MethodPolicy: byteMP,
		Submissions: []BuilderSubmission{
			{BuilderID: "builder-alpha", ExtendedAttestation: &extA, ArtifactPath: artAPath},
			{BuilderID: "builder-beta", ExtendedAttestation: &extB, ArtifactPath: artBPath},
			{BuilderID: "builder-gamma", ExtendedAttestation: &extC, ArtifactPath: artDivPath},
		},
		RequireFiles: true,
		Now:          now.Add(time.Minute),
	})
	if qRep.Verdict != VerdictReproduced || qRep.AgreeingCount != 2 || qRep.DistinctOperators < 2 || qRep.DistinctHosts < 2 {
		return DemoFirstClassSummary{}, fmt.Errorf("demo 2-of-3 quorum check failed: verdict=%s agreeing=%d", qRep.Verdict, qRep.AgreeingCount)
	}

	// Anti-Sybil negative check: distinct keys sharing one operator_id must be rejected.
	sybilQP := QuorumPolicy{
		Schema:               QuorumPolicySchema,
		K:                    2,
		N:                    2,
		MinDistinctOperators: 2,
		MinDistinctHosts:     2,
		RequireDistinctKeys:  true,
		RequireOperatorProof: true,
		Builders: []BuilderPin{
			{BuilderID: "sybil-1", Role: "owner", Key: pubA.Public, OperatorID: "same-op", HostID: "host-1"},
			{BuilderID: "sybil-2", Role: "reproducer", Key: pubB.Public, OperatorID: "same-op", HostID: "host-2"},
		},
	}
	antiSybilRejected := errors.Is(sybilQP.Validate(), ErrInsufficientIndependence)
	if !antiSybilRejected {
		return DemoFirstClassSummary{}, errors.New("demo anti-Sybil check failed: same-operator policy was not rejected")
	}

	// 2. Pre-agreed non-byte verification mode (numerical tolerance).
	numMP, err := (MethodPolicy{
		Schema: MethodPolicySchema,
		Method: MethodNumerical,
		Numerical: &NumericalTolerance{
			MaxAbsError: 0.001,
		},
	}).Canonical()
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	numMPHash, err := numMP.Digest()
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	numAttA, err := AttestExtended(ExtendedAttestOptions{
		Identity:       privA.Identity,
		ArtifactBytes:  []byte("model-weights-a-fp32"),
		ArtifactName:   "weights.bin",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		MethodPolicy:   &numMP,
		OperatorID:     "op-alpha",
		HostID:         "host-us-1",
		MethodEvidence: &MethodEvidence{
			NumericMetrics: []MetricEntry{{Name: "eval_accuracy", Value: 0.9841}},
		},
		Now: now,
	})
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	numAttB, err := AttestExtended(ExtendedAttestOptions{
		Identity:       privB.Identity,
		ArtifactBytes:  []byte("model-weights-b-fp32-different-bytes"),
		ArtifactName:   "weights.bin",
		SourceRevision: sourceRev,
		RecipeFile:     recipePath,
		MethodPolicy:   &numMP,
		OperatorID:     "op-beta",
		HostID:         "host-eu-1",
		MethodEvidence: &MethodEvidence{
			NumericMetrics: []MetricEntry{{Name: "eval_accuracy", Value: 0.9845}},
		},
		Now: now.Add(time.Second),
	})
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	numQP := QuorumPolicy{
		Schema:               QuorumPolicySchema,
		K:                    2,
		N:                    2,
		MinDistinctOperators: 2,
		MinDistinctHosts:     2,
		RequireDistinctKeys:  true,
		RequireOperatorProof: true,
		Builders: []BuilderPin{
			{BuilderID: "builder-alpha", Role: "owner", Key: pubA.Public, OperatorID: "op-alpha", HostID: "host-us-1"},
			{BuilderID: "builder-beta", Role: "reproducer", Key: pubB.Public, OperatorID: "op-beta", HostID: "host-eu-1"},
		},
	}
	numRep := EvaluateQuorum(QuorumOptions{
		Policy:       numQP,
		MethodPolicy: numMP,
		Submissions: []BuilderSubmission{
			{BuilderID: "builder-alpha", ExtendedAttestation: &numAttA},
			{BuilderID: "builder-beta", ExtendedAttestation: &numAttB},
		},
		Now: now.Add(time.Minute),
	})
	if numRep.Verdict != VerdictReproduced {
		return DemoFirstClassSummary{}, fmt.Errorf("demo numerical check failed: verdict=%s", numRep.Verdict)
	}

	// 3. Signed .faris and multi-recipient encrypted .farix round-trip.
	payload := []byte("speculum-first-class-evidence-payload")
	farisBytes, err := farifile.Sign(privA.Identity, payload, farifile.SignOptions{
		ContentKind:  farifile.ContentKindRaw,
		CreatedAtUTC: now,
		ExpiresAtUTC: now.Add(24 * time.Hour),
	})
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	sf, err := farifile.VerifySigned(farisBytes, pubA.Public, now.Add(time.Minute))
	if err != nil || !bytes.Equal(sf.Payload, payload) {
		return DemoFirstClassSummary{}, fmt.Errorf("demo .faris verification failed: %v", err)
	}
	farixBytes, err := farifile.Encrypt(privA.Identity, []nex.Public{pubB.Public, pubC.Public}, payload, farifile.EncryptOptions{
		ContentKind:  farifile.ContentKindRaw,
		CreatedAtUTC: now,
		ExpiresAtUTC: now.Add(24 * time.Hour),
	})
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	for _, rec := range []nex.Identity{privB.Identity, privC.Identity} {
		dec, _, err := farifile.Decrypt(farixBytes, rec, pubA.Public, now.Add(time.Minute))
		if err != nil || !bytes.Equal(dec.Payload, payload) {
			return DemoFirstClassSummary{}, fmt.Errorf("demo .farix recipient decrypt failed: %v", err)
		}
	}
	_, _, outsiderErr := farifile.Decrypt(farixBytes, outsider.Identity, pubA.Public, now.Add(time.Minute))
	if outsiderErr == nil {
		return DemoFirstClassSummary{}, errors.New("demo .farix outsider decryption unexpectedly succeeded")
	}

	// 4. 8-state lifecycle: stale and revoked > expired > stale precedence.
	staleLC := EvaluateLifecycle(LifecycleOptions{
		BaseVerdict:  VerdictReproduced,
		CreatedAtUTC: now.Format(time.RFC3339Nano),
		StaleReason:  "upstream dependency refreshed",
		Now:          now.Add(time.Minute),
	})
	if staleLC.Verdict != VerdictStale {
		return DemoFirstClassSummary{}, fmt.Errorf("demo stale lifecycle verdict=%s, want stale", staleLC.Verdict)
	}
	revRec, err := SignRevocation(revoker.Identity, RevocationPayload{
		Schema:         RevocationPayloadSchema,
		TargetKind:     RevocationTargetArtifactSHA256,
		TargetValue:    extA.Payload.ArtifactSHA256,
		Reason:         "demo security recall",
		EffectiveAtUTC: now.Format(time.RFC3339Nano),
	}, now)
	if err != nil {
		return DemoFirstClassSummary{}, err
	}
	revLC := EvaluateLifecycle(LifecycleOptions{
		BaseVerdict:    VerdictReproduced,
		ArtifactSHA256: extA.Payload.ArtifactSHA256,
		CreatedAtUTC:   now.Format(time.RFC3339Nano),
		ExpiresAtUTC:   now.Add(time.Minute).Format(time.RFC3339Nano),
		StaleReason:    "also stale",
		Revocations:    []RevocationRecord{revRec},
		RevocationKeys: []nex.Public{revokerPub.Public},
		Now:            now.Add(2 * time.Hour),
	})
	if revLC.Verdict != VerdictRevoked {
		return DemoFirstClassSummary{}, fmt.Errorf("demo revocation precedence verdict=%s, want revoked", revLC.Verdict)
	}

	return DemoFirstClassSummary{
		QuorumVerdict:                    qRep.Verdict,
		QuorumK:                          qp.K,
		QuorumN:                          qp.N,
		QuorumAgreeing:                   qRep.AgreeingCount,
		QuorumDistinctOperators:          qRep.DistinctOperators,
		QuorumDistinctHosts:              qRep.DistinctHosts,
		AntiSybilRejected:                antiSybilRejected,
		NumericalVerdict:                 numRep.Verdict,
		NumericalPolicySHA256:            numMPHash,
		FarisVerified:                    true,
		FarixRecipientCount:              2,
		FarixOutsiderRejected:            true,
		LifecycleStaleVerdict:            staleLC.Verdict,
		LifecycleRevokedOverridesExpired: revLC.Verdict == VerdictRevoked,
	}, nil
}

func evalNegativeCheck(name string, rep ComparisonReport, wantCode ReasonCode) DemoNegativeCheck {
	codes := make([]ReasonCode, 0, len(rep.Issues))
	found := false
	for _, iss := range rep.Issues {
		codes = append(codes, iss.Code)
		if iss.Code == wantCode {
			found = true
		}
	}
	return DemoNegativeCheck{
		Name:        name,
		Verdict:     rep.Verdict,
		Status:      rep.Status,
		ReasonCodes: codes,
		Passed:      rep.Verdict == VerdictUnverifiable && rep.Status == StatusError && found,
	}
}
