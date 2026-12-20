package speculum_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/method"
)

func testSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type quorumTestBuilder struct {
	id   string
	role string
	op   string
	host string
	priv speculum.PrivateKeyFile
	pub  speculum.PublicKeyFile
}

func newQuorumTestBuilders(t *testing.T, now time.Time) (quorumTestBuilder, quorumTestBuilder, quorumTestBuilder) {
	t.Helper()
	makeOne := func(id, role, op, host string) quorumTestBuilder {
		priv, pub, err := speculum.GenerateKeyPair(id, now)
		if err != nil {
			t.Fatal(err)
		}
		return quorumTestBuilder{id: id, role: role, op: op, host: host, priv: priv, pub: pub}
	}
	return makeOne("owner-1", "owner", "op-alpha", "host-us-1"),
		makeOne("wit-1", "witness", "op-beta", "host-eu-1"),
		makeOne("wit-2", "reproducer", "op-gamma", "host-ap-1")
}

func makePolicy2of3(b1, b2, b3 quorumTestBuilder) speculum.QuorumPolicy {
	return speculum.QuorumPolicy{
		Schema:               speculum.QuorumPolicySchema,
		K:                    2,
		N:                    3,
		MinDistinctOperators: 2,
		MinDistinctHosts:     2,
		RequireDistinctKeys:  true,
		RequireOperatorProof: true,
		Builders: []speculum.BuilderPin{
			{BuilderID: b1.id, Role: b1.role, Key: b1.pub.Public, OperatorID: b1.op, HostID: b1.host, IsolationDomain: "dom-a"},
			{BuilderID: b2.id, Role: b2.role, Key: b2.pub.Public, OperatorID: b2.op, HostID: b2.host, IsolationDomain: "dom-b"},
			{BuilderID: b3.id, Role: b3.role, Key: b3.pub.Public, OperatorID: b3.op, HostID: b3.host, IsolationDomain: "dom-c"},
		},
	}
}

func TestQuorumBackwardCompatibleV1AttestationsAndAllLifecycleStates(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	expires := now.Add(24 * time.Hour)
	b1, b2, b3 := newQuorumTestBuilders(t, now)
	policy := makePolicy2of3(b1, b2, b3)

	if err := policy.Validate(); err != nil {
		t.Fatalf("policy.Validate: %v", err)
	}
	d1, err := policy.Digest()
	if err != nil || len(d1) != 64 {
		t.Fatalf("policy.Digest: %q err=%v", d1, err)
	}

	artSame := filepath.Join(dir, "app.bin")
	artDiff := filepath.Join(dir, "app-diff.bin")
	artDiff2 := filepath.Join(dir, "app-diff2.bin")
	recipe := filepath.Join(dir, "recipe.txt")
	if err := os.WriteFile(artSame, []byte("REPRO-BIN-V1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artDiff, []byte("DRIFT-BIN-V2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(artDiff2, []byte("DRIFT-BIN-V3"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recipe, []byte("CGO_ENABLED=0 go build -trimpath\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	recDigest, err := speculum.HashFile(recipe)
	if err != nil {
		t.Fatal(err)
	}
	const srcRev = "git:20261220deadbeef"

	attestV1 := func(b quorumTestBuilder, path string) *speculum.AttestationEnvelope {
		env, err := speculum.AttestFile(speculum.AttestOptions{
			Identity:       b.priv.Identity,
			ArtifactPath:   path,
			ArtifactName:   "app.bin",
			SourceRevision: srcRev,
			RecipeFile:     recipe,
			BuilderLabel:   b.id,
			Now:            now,
		})
		if err != nil {
			t.Fatal(err)
		}
		return &env
	}

	att1 := attestV1(b1, artSame)
	att2 := attestV1(b2, artSame)
	att2Diff := attestV1(b2, artDiff)
	att3Diff2 := attestV1(b3, artDiff2)

	t.Run("reproduced_2_of_3_with_v1_attestations", func(t *testing.T) {
		rep := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy:                 policy,
			ExpectedSourceRevision: srcRev,
			ExpectedRecipeDigest:   recDigest.SHA256,
			RequireFiles:           true,
			Now:                    now.Add(time.Hour),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, Attestation: att1, ArtifactPath: artSame},
				{BuilderID: b2.id, Attestation: att2, ArtifactPath: artSame},
			},
		})
		if rep.Verdict != speculum.VerdictReproduced || rep.Status != speculum.StatusOK {
			t.Fatalf("got %s/%s issues=%+v", rep.Verdict, rep.Status, rep.Issues)
		}
		if rep.AgreeingCount != 2 || rep.DistinctOperators != 2 || rep.DistinctHosts != 2 || rep.AgreedArtifactSHA256 != att1.Payload.ArtifactSHA256 {
			t.Fatalf("unexpected quorum metrics: %+v", rep)
		}
	})

	t.Run("unavailable_when_only_1_of_3_submitted", func(t *testing.T) {
		rep := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy: policy,
			Now:    now.Add(time.Hour),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, Attestation: att1},
			},
		})
		if rep.Verdict != speculum.VerdictUnavailable || rep.Status != speculum.StatusAttention {
			t.Fatalf("got %s/%s, want unavailable/attention", rep.Verdict, rep.Status)
		}
		if !containsReason(rep.Issues, speculum.ReasonUnavailable) {
			t.Fatalf("expected ReasonUnavailable in %+v", rep.Issues)
		}
	})

	t.Run("inconclusive_on_2_of_3_split_with_absent_tiebreaker", func(t *testing.T) {
		rep := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy: policy,
			Now:    now.Add(time.Hour),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, Attestation: att1},
				{BuilderID: b2.id, Attestation: att2Diff},
			},
		})
		if rep.Verdict != speculum.VerdictInconclusive || rep.Status != speculum.StatusAttention {
			t.Fatalf("got %s/%s, want inconclusive/attention", rep.Verdict, rep.Status)
		}
		if !containsReason(rep.Issues, speculum.ReasonInconclusive) {
			t.Fatalf("expected ReasonInconclusive in %+v", rep.Issues)
		}
	})

	t.Run("signed_mismatch_on_3_way_conflict_no_absent", func(t *testing.T) {
		rep := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy: policy,
			Now:    now.Add(time.Hour),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, Attestation: att1},
				{BuilderID: b2.id, Attestation: att2Diff},
				{BuilderID: b3.id, Attestation: att3Diff2},
			},
		})
		if rep.Verdict != speculum.VerdictSignedMismatch || rep.Status != speculum.StatusAttention {
			t.Fatalf("got %s/%s, want signed_mismatch/attention", rep.Verdict, rep.Status)
		}
	})

	t.Run("stale_overrides_valid_quorum", func(t *testing.T) {
		rep := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy:      policy,
			StaleReason: "upstream base image changed",
			Now:         now.Add(time.Hour),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, Attestation: att1},
				{BuilderID: b2.id, Attestation: att2},
			},
		})
		if rep.Verdict != speculum.VerdictStale || rep.Status != speculum.StatusAttention {
			t.Fatalf("got %s/%s, want stale/attention", rep.Verdict, rep.Status)
		}
	})

	t.Run("expired_on_owner_or_quorum_shortfall", func(t *testing.T) {
		rep := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy: policy,
			Now:    expires, // exact boundary
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, Attestation: att1, ExpiresAtUTC: expires.Format(time.RFC3339Nano)},
				{BuilderID: b2.id, Attestation: att2, ExpiresAtUTC: expires.Add(time.Hour).Format(time.RFC3339Nano)},
			},
		})
		if rep.Verdict != speculum.VerdictExpired || rep.Status != speculum.StatusError {
			t.Fatalf("owner expired got %s/%s, want expired/error", rep.Verdict, rep.Status)
		}

		// MaxAgeSeconds expiration.
		repAge := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy:        policy,
			MaxAgeSeconds: 600,
			Now:           now.Add(600 * time.Second),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, Attestation: att1},
				{BuilderID: b2.id, Attestation: att2},
			},
		})
		if repAge.Verdict != speculum.VerdictExpired || repAge.Status != speculum.StatusError {
			t.Fatalf("max age expired got %s/%s, want expired/error", repAge.Verdict, repAge.Status)
		}
	})

	t.Run("revoked_on_owner_or_artifact_and_fail_closed_unpinned_revoker", func(t *testing.T) {
		revPriv, revPub, err := speculum.GenerateKeyPair("revoker", now)
		if err != nil {
			t.Fatal(err)
		}
		revOwner, err := speculum.SignRevocation(revPriv.Identity, speculum.RevocationPayload{
			TargetKind:     speculum.RevocationTargetSignerID,
			TargetValue:    b1.pub.PublicID,
			Reason:         "builder key leaked",
			EffectiveAtUTC: now.Add(30 * time.Minute).Format(time.RFC3339Nano),
		}, now)
		if err != nil {
			t.Fatal(err)
		}

		// Before effective time -> still reproduced!
		repBefore := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy:         policy,
			Revocations:    []speculum.RevocationRecord{revOwner},
			RevocationKeys: []nex.Public{revPub.Public},
			Now:            now.Add(15 * time.Minute),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, Attestation: att1},
				{BuilderID: b2.id, Attestation: att2},
			},
		})
		if repBefore.Verdict != speculum.VerdictReproduced {
			t.Fatalf("before revocation effective time got %s, want reproduced", repBefore.Verdict)
		}

		// At effective time -> revoked!
		repAfter := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy:         policy,
			Revocations:    []speculum.RevocationRecord{revOwner},
			RevocationKeys: []nex.Public{revPub.Public},
			Now:            now.Add(30 * time.Minute),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, Attestation: att1},
				{BuilderID: b2.id, Attestation: att2},
			},
		})
		if repAfter.Verdict != speculum.VerdictRevoked || repAfter.Status != speculum.StatusError {
			t.Fatalf("revoked owner got %s/%s, want revoked/error", repAfter.Verdict, repAfter.Status)
		}

		// Unpinned revoker key -> fails closed as unverifiable!
		repUnpinned := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy:         policy,
			Revocations:    []speculum.RevocationRecord{revOwner},
			RevocationKeys: []nex.Public{b3.pub.Public},
			Now:            now.Add(30 * time.Minute),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, Attestation: att1},
				{BuilderID: b2.id, Attestation: att2},
			},
		})
		if repUnpinned.Verdict != speculum.VerdictUnverifiable {
			t.Fatalf("unpinned revocation got %s, want unverifiable", repUnpinned.Verdict)
		}
	})
}

func TestAntiSybilIndependenceNeverEquatesKeysWithOperatorsOrHosts(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	b1, b2, b3 := newQuorumTestBuilders(t, now)
	recipeDigest := testSHA256("recipe")
	payload := []byte("SAME-BINARY")

	sign := func(b quorumTestBuilder, op, host string) *speculum.ExtendedAttestationEnvelope {
		env, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
			Identity:       b.priv.Identity,
			ArtifactBytes:  payload,
			ArtifactName:   "app.bin",
			SourceRevision: "git:abc",
			RecipeDigest:   recipeDigest,
			OperatorID:     op,
			HostID:         host,
			Now:            now,
		})
		if err != nil {
			t.Fatal(err)
		}
		return &env
	}

	t.Run("distinct_keys_same_operator_rejected", func(t *testing.T) {
		// Policy is satisfiable with b3 (op-gamma), but only b1 & b2 (both op-shared) respond!
		pol := speculum.QuorumPolicy{
			Schema:               speculum.QuorumPolicySchema,
			K:                    2,
			N:                    3,
			MinDistinctOperators: 2,
			MinDistinctHosts:     2,
			RequireDistinctKeys:  true,
			RequireOperatorProof: true,
			Builders: []speculum.BuilderPin{
				{BuilderID: b1.id, Role: "owner", Key: b1.pub.Public, OperatorID: "op-shared", HostID: "host-1"},
				{BuilderID: b2.id, Role: "witness", Key: b2.pub.Public, OperatorID: "op-shared", HostID: "host-2"},
				{BuilderID: b3.id, Role: "reproducer", Key: b3.pub.Public, OperatorID: "op-other", HostID: "host-3"},
			},
		}
		rep := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy: pol,
			Now:    now.Add(time.Minute),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, ExtendedAttestation: sign(b1, "op-shared", "host-1")},
				{BuilderID: b2.id, ExtendedAttestation: sign(b2, "op-shared", "host-2")},
			},
		})
		if rep.Verdict != speculum.VerdictUnverifiable || rep.Status != speculum.StatusError {
			t.Fatalf("same-operator Sybil got %s/%s, want unverifiable/error", rep.Verdict, rep.Status)
		}
		if !containsReason(rep.Issues, speculum.ReasonSameOperator) || !containsReason(rep.Issues, speculum.ReasonInsufficientIndependence) {
			t.Fatalf("expected ReasonSameOperator + ReasonInsufficientIndependence, got %+v", rep.Issues)
		}
	})

	t.Run("distinct_keys_distinct_operators_same_host_rejected", func(t *testing.T) {
		pol := speculum.QuorumPolicy{
			Schema:               speculum.QuorumPolicySchema,
			K:                    2,
			N:                    3,
			MinDistinctOperators: 2,
			MinDistinctHosts:     2,
			RequireDistinctKeys:  true,
			RequireOperatorProof: true,
			Builders: []speculum.BuilderPin{
				{BuilderID: b1.id, Role: "owner", Key: b1.pub.Public, OperatorID: "op-1", HostID: "host-shared"},
				{BuilderID: b2.id, Role: "witness", Key: b2.pub.Public, OperatorID: "op-2", HostID: "host-shared"},
				{BuilderID: b3.id, Role: "reproducer", Key: b3.pub.Public, OperatorID: "op-3", HostID: "host-other"},
			},
		}
		rep := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy: pol,
			Now:    now.Add(time.Minute),
			Submissions: []speculum.BuilderSubmission{
				{BuilderID: b1.id, ExtendedAttestation: sign(b1, "op-1", "host-shared")},
				{BuilderID: b2.id, ExtendedAttestation: sign(b2, "op-2", "host-shared")},
			},
		})
		if rep.Verdict != speculum.VerdictUnverifiable {
			t.Fatalf("same-host Sybil got %s, want unverifiable", rep.Verdict)
		}
		if !containsReason(rep.Issues, speculum.ReasonSameHost) || !containsReason(rep.Issues, speculum.ReasonInsufficientIndependence) {
			t.Fatalf("expected ReasonSameHost + ReasonInsufficientIndependence, got %+v", rep.Issues)
		}
	})

	t.Run("missing_operator_or_host_rejected", func(t *testing.T) {
		pol := speculum.QuorumPolicy{
			Schema:               speculum.QuorumPolicySchema,
			K:                    2,
			N:                    2,
			MinDistinctOperators: 2,
			MinDistinctHosts:     2,
			RequireDistinctKeys:  true,
			RequireOperatorProof: true,
			Builders: []speculum.BuilderPin{
				{BuilderID: b1.id, Role: "owner", Key: b1.pub.Public, OperatorID: "", HostID: "host-1"},
				{BuilderID: b2.id, Role: "witness", Key: b2.pub.Public, OperatorID: "op-2", HostID: "host-2"},
			},
		}
		if err := pol.Validate(); !errors.Is(err, speculum.ErrInsufficientIndependence) {
			t.Fatalf("missing operator_id err = %v, want ErrInsufficientIndependence", err)
		}
	})

	t.Run("shared_ed25519_with_different_x25519_rejected", func(t *testing.T) {
		altX, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		spoofKey := nex.Public{
			Signing:    append([]byte(nil), b1.pub.Public.Signing...),
			Encryption: altX.PublicKey().Bytes(),
		}
		pol := speculum.QuorumPolicy{
			Schema:               speculum.QuorumPolicySchema,
			K:                    2,
			N:                    2,
			MinDistinctOperators: 2,
			MinDistinctHosts:     2,
			RequireDistinctKeys:  true,
			RequireOperatorProof: true,
			Builders: []speculum.BuilderPin{
				{BuilderID: "b1", Role: "owner", Key: b1.pub.Public, OperatorID: "op-1", HostID: "host-1"},
				{BuilderID: "b2", Role: "witness", Key: spoofKey, OperatorID: "op-2", HostID: "host-2"},
			},
		}
		rep := speculum.EvaluateQuorum(speculum.QuorumOptions{Policy: pol, Now: now})
		if rep.Verdict != speculum.VerdictUnverifiable || !containsReason(rep.Issues, speculum.ReasonSameSigner) {
			t.Fatalf("shared Ed25519 key got %s issues=%+v, want unverifiable/same_signer", rep.Verdict, rep.Issues)
		}
	})
}

func TestQuorumNonByteMethodsAndExtendedAttestationDeepEquality(t *testing.T) {
	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	b1, b2, b3 := newQuorumTestBuilders(t, now)
	policy := makePolicy2of3(b1, b2, b3)
	recipeDigest := testSHA256("ml-eval-recipe")

	// Numerical tolerance quorum with non-nil *MethodEvidence pointer & slices!
	numPolicy := speculum.MethodPolicy{
		Schema: speculum.MethodPolicySchema,
		Method: speculum.MethodNumerical,
		Numerical: &speculum.NumericalTolerance{
			MaxAbsError:  0.005,
			NaNInfPolicy: method.NaNInfReject,
		},
	}

	att1, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity:       b1.priv.Identity,
		ArtifactBytes:  []byte("weights-gpu-a"),
		ArtifactName:   "model.bin",
		SourceRevision: "git:ml-v1",
		RecipeDigest:   recipeDigest,
		MethodPolicy:   &numPolicy,
		OperatorID:     b1.op,
		HostID:         b1.host,
		MethodEvidence: &speculum.MethodEvidence{
			NumericMetrics: []speculum.MetricEntry{{Name: "loss", Value: 0.410}, {Name: "f1", Value: 0.920}},
		},
		Now: now,
	})
	if err != nil {
		t.Fatalf("AttestExtended b1: %v", err)
	}
	att2, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity:       b2.priv.Identity,
		ArtifactBytes:  []byte("weights-gpu-b-different-bytes"),
		ArtifactName:   "model.bin",
		SourceRevision: "git:ml-v1",
		RecipeDigest:   recipeDigest,
		MethodPolicy:   &numPolicy,
		OperatorID:     b2.op,
		HostID:         b2.host,
		MethodEvidence: &speculum.MethodEvidence{
			NumericMetrics: []speculum.MetricEntry{{Name: "loss", Value: 0.413}, {Name: "f1", Value: 0.922}},
		},
		Now: now,
	})
	if err != nil {
		t.Fatalf("AttestExtended b2: %v", err)
	}

	// VerifyExtendedAttestation succeeds with deep structural + canonical JSON equality on non-nil MethodEvidence.
	if _, _, err := speculum.VerifyExtendedAttestation(&att1, b1.pub.Public); err != nil {
		t.Fatalf("VerifyExtendedAttestation with non-nil MethodEvidence failed: %v", err)
	}

	// Tampering a float inside MethodEvidence MUST fail ErrTamperedAttestation.
	tampered := att1
	tampered.Payload.MethodEvidence = &speculum.MethodEvidence{
		NumericMetrics: []speculum.MetricEntry{{Name: "loss", Value: 0.999}, {Name: "f1", Value: 0.920}},
	}
	if _, _, err := speculum.VerifyExtendedAttestation(&tampered, b1.pub.Public); !errors.Is(err, speculum.ErrTamperedAttestation) {
		t.Fatalf("tampered MethodEvidence err = %v, want ErrTamperedAttestation", err)
	}

	// Non-finite float rejected at AttestExtended.
	if _, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity:       b1.priv.Identity,
		ArtifactBytes:  []byte("x"),
		ArtifactName:   "x.bin",
		SourceRevision: "git:1",
		RecipeDigest:   recipeDigest,
		MethodPolicy:   &numPolicy,
		MethodEvidence: &speculum.MethodEvidence{NumericMetrics: []speculum.MetricEntry{{Name: "loss", Value: math.NaN()}}},
		Now:            now,
	}); !errors.Is(err, speculum.ErrInvalidInput) {
		t.Fatalf("NaN AttestExtended err = %v, want ErrInvalidInput", err)
	}

	// 2-of-3 numerical quorum reproduces despite different raw artifact bytes!
	rep := speculum.EvaluateQuorum(speculum.QuorumOptions{
		Policy:       policy,
		MethodPolicy: numPolicy,
		Now:          now.Add(time.Minute),
		Submissions: []speculum.BuilderSubmission{
			{BuilderID: b1.id, ExtendedAttestation: &att1},
			{BuilderID: b2.id, ExtendedAttestation: &att2},
		},
	})
	if rep.Verdict != speculum.VerdictReproduced || rep.Status != speculum.StatusOK {
		t.Fatalf("numerical quorum got %s/%s issues=%+v", rep.Verdict, rep.Status, rep.Issues)
	}

	// Pre-agreement rule: different MethodPolicySHA256 -> VerdictUnverifiable (ReasonMethodMismatch).
	stricterPolicy := speculum.MethodPolicy{
		Schema:    speculum.MethodPolicySchema,
		Method:    speculum.MethodNumerical,
		Numerical: &speculum.NumericalTolerance{MaxAbsError: 0.0001, NaNInfPolicy: method.NaNInfReject},
	}
	repMismatchPolicy := speculum.EvaluateQuorum(speculum.QuorumOptions{
		Policy:       policy,
		MethodPolicy: stricterPolicy,
		Now:          now.Add(time.Minute),
		Submissions: []speculum.BuilderSubmission{
			{BuilderID: b1.id, ExtendedAttestation: &att1},
			{BuilderID: b2.id, ExtendedAttestation: &att2},
		},
	})
	if repMismatchPolicy.Verdict != speculum.VerdictUnverifiable || !containsReason(repMismatchPolicy.Issues, speculum.ReasonMethodMismatch) {
		t.Fatalf("method policy mismatch got %s issues=%+v, want unverifiable/method_mismatch", repMismatchPolicy.Verdict, repMismatchPolicy.Issues)
	}

	// Statistical indeterminate band yields VerdictInconclusive.
	statPolicy := speculum.MethodPolicy{
		Schema: speculum.MethodPolicySchema,
		Method: speculum.MethodStatistical,
		Statistical: &speculum.StatisticalTolerance{
			MinSamples:          100,
			Metric:              method.StatMetricPassRateDelta,
			Alpha:               0.05,
			MaxDelta:            0.01,
			IndeterminateMargin: 0.02,
		},
	}
	sAtt1, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity: b1.priv.Identity, ArtifactBytes: []byte("eval-1"), ArtifactName: "eval.json",
		SourceRevision: "git:eval", RecipeDigest: recipeDigest, MethodPolicy: &statPolicy,
		OperatorID: b1.op, HostID: b1.host,
		MethodEvidence: &speculum.MethodEvidence{StatSampleCount: 200, StatMetrics: []speculum.MetricEntry{{Name: "pass_rate", Value: 0.90}}},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	sAtt2, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
		Identity: b2.priv.Identity, ArtifactBytes: []byte("eval-2"), ArtifactName: "eval.json",
		SourceRevision: "git:eval", RecipeDigest: recipeDigest, MethodPolicy: &statPolicy,
		OperatorID: b2.op, HostID: b2.host,
		MethodEvidence: &speculum.MethodEvidence{StatSampleCount: 200, StatMetrics: []speculum.MetricEntry{{Name: "pass_rate", Value: 0.92}}},
		Now:            now,
	})
	if err != nil {
		t.Fatal(err)
	}
	repIndet := speculum.EvaluateQuorum(speculum.QuorumOptions{
		Policy:       policy,
		MethodPolicy: statPolicy,
		Now:          now.Add(time.Minute),
		Submissions: []speculum.BuilderSubmission{
			{BuilderID: b1.id, ExtendedAttestation: &sAtt1},
			{BuilderID: b2.id, ExtendedAttestation: &sAtt2},
		},
	})
	if repIndet.Verdict != speculum.VerdictInconclusive || repIndet.Status != speculum.StatusAttention {
		t.Fatalf("statistical indeterminate quorum got %s/%s issues=%+v, want inconclusive/attention", repIndet.Verdict, repIndet.Status, repIndet.Issues)
	}
}

func TestQuorumExact2DCliqueReproducesK3Of6(t *testing.T) {
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	recipeDigest := testSHA256("2d-numerical-recipe")
	numPolicy := speculum.MethodPolicy{
		Schema:    speculum.MethodPolicySchema,
		Method:    speculum.MethodNumerical,
		Numerical: &speculum.NumericalTolerance{MaxAbsError: 1.0, NaNInfPolicy: method.NaNInfReject},
	}

	specs := []struct {
		id   string
		role string
		op   string
		host string
		x, y float64
	}{
		{"A1", "witness", "op-1", "host-1", -1, -1},
		{"A2", "witness", "op-2", "host-2", 2, -1},
		{"A3", "witness", "op-3", "host-3", -1, 2},
		{"B", "owner", "op-4", "host-4", 0, 0},
		{"C", "reproducer", "op-5", "host-5", 1, 0},
		{"D", "reproducer", "op-6", "host-6", 0, 1},
	}

	pins := make([]speculum.BuilderPin, 0, len(specs))
	subs := make([]speculum.BuilderSubmission, 0, len(specs))
	for _, s := range specs {
		priv, pub, err := speculum.GenerateKeyPair(s.id, now)
		if err != nil {
			t.Fatal(err)
		}
		pins = append(pins, speculum.BuilderPin{
			BuilderID:  s.id,
			Role:       s.role,
			Key:        pub.Public,
			OperatorID: s.op,
			HostID:     s.host,
		})
		env, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
			Identity:       priv.Identity,
			ArtifactBytes:  []byte("artifact-" + s.id),
			ArtifactName:   "metrics.bin",
			SourceRevision: "git:2d-clique",
			RecipeDigest:   recipeDigest,
			MethodPolicy:   &numPolicy,
			OperatorID:     s.op,
			HostID:         s.host,
			MethodEvidence: &speculum.MethodEvidence{
				NumericMetrics: []speculum.MetricEntry{{Name: "x", Value: s.x}, {Name: "y", Value: s.y}},
			},
			Now: now,
		})
		if err != nil {
			t.Fatal(err)
		}
		envCopy := env
		subs = append(subs, speculum.BuilderSubmission{
			BuilderID:           s.id,
			ExtendedAttestation: &envCopy,
		})
	}

	pol := speculum.QuorumPolicy{
		Schema:               speculum.QuorumPolicySchema,
		K:                    3,
		N:                    6,
		MinDistinctOperators: 3,
		MinDistinctHosts:     3,
		RequireDistinctKeys:  true,
		RequireOperatorProof: true,
		Builders:             pins,
	}

	rep := speculum.EvaluateQuorum(speculum.QuorumOptions{
		Policy:       pol,
		MethodPolicy: numPolicy,
		Submissions:  subs,
		Now:          now.Add(time.Minute),
	})
	if rep.Verdict != speculum.VerdictReproduced || rep.Status != speculum.StatusOK {
		t.Fatalf("2D K=3-of-6 quorum got %s/%s (agreeing=%d issues=%+v), want reproduced/ok", rep.Verdict, rep.Status, rep.AgreeingCount, rep.Issues)
	}
	if rep.AgreeingCount != 3 || rep.DistinctOperators != 3 || rep.DistinctHosts != 3 {
		t.Fatalf("unexpected K=3-of-6 metrics: agreeing=%d ops=%d hosts=%d", rep.AgreeingCount, rep.DistinctOperators, rep.DistinctHosts)
	}
}
