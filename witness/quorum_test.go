package witness

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum/tessera"
)

type testBuilder struct {
	id  nex.Identity
	pub nex.Public
	pin tessera.QuorumMember
}

func newTestBuilder(t *testing.T, role, op, host, iso string) testBuilder {
	t.Helper()
	id, err := nex.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatal(err)
	}
	m, err := tessera.NewQuorumMember(role, pub, pub.ID(), op, host, iso)
	if err != nil {
		t.Fatal(err)
	}
	return testBuilder{id: id, pub: pub, pin: m}
}

func shaHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func writeArtifact(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestQuorumAllEightVerdictsAndMethods(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	owner := newTestBuilder(t, tessera.RoleOwner, "op-1", "host-1", "zone-a")
	w1 := newTestBuilder(t, tessera.RoleWitness, "op-2", "host-2", "zone-b")
	w2 := newTestBuilder(t, tessera.RoleReproducer, "op-3", "host-3", "zone-c")
	revoker := newTestBuilder(t, tessera.RoleWitness, "op-rev", "host-rev", "")

	cfg, err := tessera.NewQuorumConfig(2, 2, 2, owner.pin, w1.pin, w2.pin)
	if err != nil {
		t.Fatal(err)
	}
	methodPolicy := []byte(`{"schema":"speculum/method-policy/v1","method":"byte"}`)
	in := QuorumInputs{
		Source:              strings.Repeat("a", 64),
		Recipe:              strings.Repeat("b", 64),
		Method:              MethodByte,
		MethodPolicySHA256:  shaHex(string(methodPolicy)),
		CapsulePolicySHA256: strings.Repeat("c", 64),
	}
	pkt, err := IssueQuorum(cfg, in, owner.id, now)
	if err != nil {
		t.Fatalf("IssueQuorum: %v", err)
	}
	job, err := OpenQuorum(cfg, in, pkt, now)
	if err != nil {
		t.Fatalf("OpenQuorum: %v", err)
	}

	dir := t.TempDir()
	fOwner := writeArtifact(t, dir, "owner.bin", "hello-artifact")
	fW1Same := writeArtifact(t, dir, "w1.bin", "hello-artifact")
	fW2Diff := writeArtifact(t, dir, "w2.bin", "hello-artifacX")

	rOwner, err := job.Respond(QuorumRespondOptions{Key: owner.id, ArtifactPath: fOwner, Now: now})
	if err != nil {
		t.Fatalf("owner respond: %v", err)
	}
	rW1Same, err := job.Respond(QuorumRespondOptions{Key: w1.id, ArtifactPath: fW1Same, Now: now})
	if err != nil {
		t.Fatalf("w1 respond: %v", err)
	}
	rW2Diff, err := job.Respond(QuorumRespondOptions{Key: w2.id, ArtifactPath: fW2Diff, Now: now})
	if err != nil {
		t.Fatalf("w2 respond: %v", err)
	}

	// 1. Reproduced (2-of-3 agree despite 3rd builder disagreeing).
	res := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner},
			{BuilderID: w1.pin.ID, Reply: &rW1Same, ArtifactPath: fW1Same},
			{BuilderID: w2.pin.ID, Reply: &rW2Diff, ArtifactPath: fW2Diff},
		},
		MethodPolicyBytes: methodPolicy,
		RequireFiles:      true,
		Now:               now.Add(time.Minute),
	})
	if res.Verdict != VerdictReproduced || res.AgreeingCount != 2 || res.DistinctOperators != 2 || res.DistinctHosts != 2 || len(res.DisagreeingBuilders) != 1 {
		t.Fatalf("expected reproduced 2-of-3, got %+v", res)
	}

	// 2. Unavailable (owner only, both witnesses absent).
	resUnavail := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions:  []QuorumSubmission{{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner}},
		RequireFiles: true,
		Now:          now.Add(time.Minute),
	})
	if resUnavail.Verdict != VerdictUnavailable || len(resUnavail.UnavailableBuilders) != 2 {
		t.Fatalf("expected unavailable, got %+v", resUnavail)
	}

	// 3. Inconclusive (below quorum: 2 valid conflicting replies and 1 absent witness that could break tie).
	resInc := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner},
			{BuilderID: w2.pin.ID, Reply: &rW2Diff, ArtifactPath: fW2Diff},
		},
		RequireFiles: true,
		Now:          now.Add(time.Minute),
	})
	if resInc.Verdict != VerdictInconclusive || resInc.FirstDifference == nil || *resInc.FirstDifference != 13 {
		t.Fatalf("expected inconclusive with diff offset 13, got %+v", resInc)
	}

	// 4. Signed mismatch (3-of-3 strict quorum where 2 disagree and absent=0 cannot reach k=3).
	cfg3, err := tessera.NewQuorumConfig(3, 3, 3, owner.pin, w1.pin, w2.pin)
	if err != nil {
		t.Fatal(err)
	}
	pkt3, err := IssueQuorum(cfg3, in, owner.id, now)
	if err != nil {
		t.Fatal(err)
	}
	job3, err := OpenQuorum(cfg3, in, pkt3, now)
	if err != nil {
		t.Fatal(err)
	}
	ro3, _ := job3.Respond(QuorumRespondOptions{Key: owner.id, ArtifactPath: fOwner, Now: now})
	rw13, _ := job3.Respond(QuorumRespondOptions{Key: w1.id, ArtifactPath: fW1Same, Now: now})
	rw23, _ := job3.Respond(QuorumRespondOptions{Key: w2.id, ArtifactPath: fW2Diff, Now: now})
	resMismatch := job3.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &ro3, ArtifactPath: fOwner},
			{BuilderID: w1.pin.ID, Reply: &rw13, ArtifactPath: fW1Same},
			{BuilderID: w2.pin.ID, Reply: &rw23, ArtifactPath: fW2Diff},
		},
		RequireFiles: true,
		Now:          now.Add(time.Minute),
	})
	if resMismatch.Verdict != VerdictSignedMismatch || resMismatch.FirstDifference == nil || *resMismatch.FirstDifference != 13 {
		t.Fatalf("expected signed_mismatch, got %+v", resMismatch)
	}

	// Multi-way 1-1-1 tie in 2-of-3 must classify as inconclusive.
	fW1Other := writeArtifact(t, dir, "w1_other.bin", "completely-different")
	rW1Other, err := job.Respond(QuorumRespondOptions{Key: w1.id, ArtifactPath: fW1Other, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	resTie := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner},
			{BuilderID: w1.pin.ID, Reply: &rW1Other, ArtifactPath: fW1Other},
			{BuilderID: w2.pin.ID, Reply: &rW2Diff, ArtifactPath: fW2Diff},
		},
		RequireFiles: true,
		Now:          now.Add(time.Minute),
	})
	if resTie.Verdict != VerdictInconclusive {
		t.Fatalf("expected 3-way tie inconclusive, got %+v", resTie)
	}

	// 5. Stale.
	resStale := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner},
			{BuilderID: w1.pin.ID, Reply: &rW1Same, ArtifactPath: fW1Same},
		},
		StaleReason: "upstream dependency changed",
		Now:         now.Add(time.Minute),
	})
	if resStale.Verdict != VerdictStale {
		t.Fatalf("expected stale, got %+v", resStale)
	}

	// 6. Expired (both request expiry and witness short expiry).
	resExp := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner},
			{BuilderID: w1.pin.ID, Reply: &rW1Same, ArtifactPath: fW1Same},
		},
		Now: now.Add(Lifetime),
	})
	if resExp.Verdict != VerdictExpired {
		t.Fatalf("expected expired at lifetime boundary, got %+v", resExp)
	}
	rW1Short, err := job.Respond(QuorumRespondOptions{
		Key:          w1.id,
		ArtifactPath: fW1Same,
		ExpiresAtUTC: now.Add(5 * time.Minute),
		Now:          now,
	})
	if err != nil {
		t.Fatal(err)
	}
	resShortExp := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner},
			{BuilderID: w1.pin.ID, Reply: &rW1Short, ArtifactPath: fW1Same},
		},
		Now: now.Add(6 * time.Minute),
	})
	if resShortExp.Verdict != VerdictExpired {
		t.Fatalf("expected expired witness reply, got %+v", resShortExp)
	}

	// 7. Revoked (recipe or owner or witness dropping below k).
	rev, err := SignRevocation(revoker.id, "recipe_digest", in.Recipe, "compromised recipe", now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	resRev := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner},
			{BuilderID: w1.pin.ID, Reply: &rW1Same, ArtifactPath: fW1Same},
		},
		Revocations:    []RevocationRecord{rev},
		RevocationKeys: []nex.Public{revoker.pub},
		Now:            now.Add(2 * time.Minute),
	})
	if resRev.Verdict != VerdictRevoked {
		t.Fatalf("expected revoked, got %+v", resRev)
	}
	// Future effective revocation does not revoke yet.
	resNotYetRev := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner},
			{BuilderID: w1.pin.ID, Reply: &rW1Same, ArtifactPath: fW1Same},
		},
		Revocations:    []RevocationRecord{rev},
		RevocationKeys: []nex.Public{revoker.pub},
		Now:            now.Add(30 * time.Second),
	})
	if resNotYetRev.Verdict != VerdictReproduced {
		t.Fatalf("expected reproduced before revocation effective time, got %+v", resNotYetRev)
	}

	// 8. Unverifiable (untrusted revocation key, aliased files).
	resBadRevKey := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner},
			{BuilderID: w1.pin.ID, Reply: &rW1Same, ArtifactPath: fW1Same},
		},
		Revocations: []RevocationRecord{rev},
		Now:         now.Add(2 * time.Minute),
	})
	if resBadRevKey.Verdict != VerdictUnverifiable {
		t.Fatalf("expected unverifiable without pinned revocation key, got %+v", resBadRevKey)
	}
	resSameFile := job.EvaluateQuorum(QuorumEvalOptions{
		Submissions: []QuorumSubmission{
			{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fOwner},
			{BuilderID: w1.pin.ID, Reply: &rW1Same, ArtifactPath: fOwner},
		},
		Now: now.Add(time.Minute),
	})
	if resSameFile.Verdict != VerdictUnverifiable {
		t.Fatalf("expected unverifiable on aliased local files, got %+v", resSameFile)
	}
}

func TestAllSevenMethodsAndAntiSybilIndependence(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	owner := newTestBuilder(t, tessera.RoleOwner, "op-shared", "host-shared", "z1")
	wSybil := newTestBuilder(t, tessera.RoleWitness, "op-shared", "host-shared", "z1")
	wIndep := newTestBuilder(t, tessera.RoleWitness, "op-indep", "host-indep", "z2")

	cfg, err := tessera.NewQuorumConfig(2, 2, 2, owner.pin, wSybil.pin, wIndep.pin)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	fA := writeArtifact(t, dir, "a.bin", "build-bytes-A")
	fB := writeArtifact(t, dir, "b.bin", "build-bytes-B-different-timestamp")

	for _, method := range []string{
		MethodStructural,
		MethodBehavioral,
		MethodNumerical,
		MethodStatistical,
		MethodEnvironment,
		MethodProvenance,
	} {
		t.Run(method, func(t *testing.T) {
			mp := []byte(`{"schema":"speculum/method-policy/v1","method":"` + method + `"}`)
			in := QuorumInputs{
				Source:             strings.Repeat("1", 64),
				Recipe:             strings.Repeat("2", 64),
				Method:             method,
				MethodPolicySHA256: shaHex(string(mp)),
			}
			pkt, err := IssueQuorum(cfg, in, owner.id, now)
			if err != nil {
				t.Fatal(err)
			}
			job, err := OpenQuorum(cfg, in, pkt, now)
			if err != nil {
				t.Fatal(err)
			}

			methodDigest := shaHex("canonical-" + method + "-equivalence")
			rOwner, err := job.Respond(QuorumRespondOptions{
				Key:          owner.id,
				ArtifactPath: fA,
				MethodDigest: methodDigest,
				Now:          now,
			})
			if err != nil {
				t.Fatal(err)
			}
			rSybil, err := job.Respond(QuorumRespondOptions{
				Key:          wSybil.id,
				ArtifactPath: fB,
				MethodDigest: methodDigest,
				Now:          now,
			})
			if err != nil {
				t.Fatal(err)
			}
			rIndep, err := job.Respond(QuorumRespondOptions{
				Key:          wIndep.id,
				ArtifactPath: fB,
				MethodDigest: methodDigest,
				Now:          now,
			})
			if err != nil {
				t.Fatal(err)
			}

			// Anti-Sybil: distinct keys sharing operator_id & host_id must fail closed.
			antiSybilRes := job.EvaluateQuorum(QuorumEvalOptions{
				Submissions: []QuorumSubmission{
					{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fA},
					{BuilderID: wSybil.pin.ID, Reply: &rSybil, ArtifactPath: fB},
				},
				MethodPolicyBytes: mp,
				Now:               now.Add(time.Minute),
			})
			if antiSybilRes.Verdict != VerdictUnverifiable {
				t.Fatalf("anti-sybil failed for %s: got %+v", method, antiSybilRes)
			}

			// Owner + wIndep have different raw bytes yet share MethodDigest -> reproduced.
			okRes := job.EvaluateQuorum(QuorumEvalOptions{
				Submissions: []QuorumSubmission{
					{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fA},
					{BuilderID: wIndep.pin.ID, Reply: &rIndep, ArtifactPath: fB},
				},
				MethodPolicyBytes: mp,
				RequireFiles:      true,
				Now:               now.Add(time.Minute),
			})
			if okRes.Verdict != VerdictReproduced {
				t.Fatalf("expected reproduced for %s, got %+v", method, okRes)
			}

			// Indeterminate margin classifies as inconclusive.
			marginRes := job.EvaluateQuorum(QuorumEvalOptions{
				Submissions: []QuorumSubmission{
					{BuilderID: owner.pin.ID, Reply: &rOwner, ArtifactPath: fA},
					{BuilderID: wIndep.pin.ID, Reply: &rIndep, ArtifactPath: fB},
				},
				IndeterminateMargin: true,
				Now:                 now.Add(time.Minute),
			})
			if marginRes.Verdict != VerdictInconclusive {
				t.Fatalf("expected inconclusive on margin for %s, got %+v", method, marginRes)
			}
		})
	}
}

func TestQuorumNegativeSecurityChecks(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	owner := newTestBuilder(t, tessera.RoleOwner, "op-1", "host-1", "")
	w1 := newTestBuilder(t, tessera.RoleWitness, "op-2", "host-2", "")
	stranger := newTestBuilder(t, tessera.RoleWitness, "op-3", "host-3", "")
	cfg, err := tessera.NewQuorumConfig(2, 2, 2, owner.pin, w1.pin)
	if err != nil {
		t.Fatal(err)
	}
	in := QuorumInputs{
		Source:             strings.Repeat("a", 64),
		Recipe:             strings.Repeat("b", 64),
		Method:             MethodByte,
		MethodPolicySHA256: strings.Repeat("c", 64),
	}
	capManifest := strings.Repeat("d", 64)
	pkt, err := IssueQuorumRequest(QuorumIssueOptions{
		Config:                cfg,
		Inputs:                in,
		Key:                   owner.id,
		CapsuleManifestDigest: capManifest,
		Now:                   now,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := OpenQuorum(cfg, in, pkt, now); err == nil {
		t.Fatal("opened capsule-bound request without confirming capsule_manifest_digest")
	}
	if _, err := OpenQuorumWithOptions(cfg, in, pkt, QuorumOpenOptions{
		CapsuleManifestDigest: capManifest,
		Now:                   now.Add(Lifetime),
	}); !errors.Is(err, ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
	badIn := in
	badIn.MethodPolicySHA256 = strings.Repeat("f", 64)
	if _, err := OpenQuorumWithOptions(cfg, badIn, pkt, QuorumOpenOptions{
		CapsuleManifestDigest: capManifest,
		Now:                   now,
	}); err == nil {
		t.Fatal("opened with mismatched method_policy_sha256")
	}
	if _, err := IssueQuorum(cfg, in, stranger.id, now); err == nil {
		t.Fatal("stranger issued quorum request")
	}

	job, err := OpenQuorumWithOptions(cfg, in, pkt, QuorumOpenOptions{
		CapsuleManifestDigest: capManifest,
		Now:                   now,
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fA := writeArtifact(t, dir, "a.bin", "payload")

	if _, err := job.Respond(QuorumRespondOptions{Key: owner.id, ArtifactPath: fA, Now: now}); err == nil {
		t.Fatal("responded without required capsule_sha256")
	}
	env, err := job.Respond(QuorumRespondOptions{
		Key:           owner.id,
		ArtifactPath:  fA,
		CapsuleSHA256: capManifest,
		Now:           now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := job.VerifyWitness(owner.pin.ID, &env, now); err != nil {
		t.Fatalf("VerifyWitness: %v", err)
	}

	forged := env
	forged.Payload.OperatorID = "forged-op"
	if _, err := job.VerifyWitness(owner.pin.ID, &forged, now); err == nil {
		t.Fatal("accepted forged operator_id")
	}
	if _, err := job.VerifyWitness(w1.pin.ID, &env, now); err == nil {
		t.Fatal("accepted owner reply as witness")
	}
	pkt2, err := IssueQuorumRequest(QuorumIssueOptions{
		Config:                cfg,
		Inputs:                in,
		Key:                   owner.id,
		CapsuleManifestDigest: capManifest,
		Now:                   now,
	})
	if err != nil {
		t.Fatal(err)
	}
	job2, err := OpenQuorumWithOptions(cfg, in, pkt2, QuorumOpenOptions{
		CapsuleManifestDigest: capManifest,
		Now:                   now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := job2.VerifyWitness(owner.pin.ID, &env, now); err == nil {
		t.Fatal("accepted replay across quorum requests")
	}
}
