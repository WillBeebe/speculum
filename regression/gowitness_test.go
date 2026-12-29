package regression_test

import (
	"strings"
	"testing"

	"github.com/WillBeebe/speculum/regression"
)

func ndjson(lines ...string) []byte {
	return []byte(strings.Join(lines, "\n") + "\n")
}

func sampleGoInput() regression.GoRegressionInput {
	pkg := "example.com/demo/pkg"
	return regression.GoRegressionInput{
		Package:        pkg,
		TargetTest:     "TestEdgeCase",
		BaseTreeSHA256: regression.SHA256([]byte("base-tree")),
		TestFileSHA256: regression.SHA256([]byte("test-file")),
		FixTreeSHA256:  regression.SHA256([]byte("fix-tree")),
		BaseLog: ndjson(
			`{"Action":"start","Package":"`+pkg+`"}`,
			`{"Action":"run","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"pass","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"pass","Package":"`+pkg+`"}`,
		),
		RedLog: ndjson(
			`{"Action":"start","Package":"`+pkg+`"}`,
			`{"Action":"run","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"pass","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"run","Package":"`+pkg+`","Test":"TestEdgeCase"}`,
			`{"Action":"fail","Package":"`+pkg+`","Test":"TestEdgeCase"}`,
			`{"Action":"fail","Package":"`+pkg+`"}`,
		),
		GreenLog: ndjson(
			`{"Action":"start","Package":"`+pkg+`"}`,
			`{"Action":"run","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"pass","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"run","Package":"`+pkg+`","Test":"TestEdgeCase"}`,
			`{"Action":"pass","Package":"`+pkg+`","Test":"TestEdgeCase"}`,
			`{"Action":"pass","Package":"`+pkg+`"}`,
		),
	}
}

func TestVerifyGoRegressionHappyPathAndChallenge(t *testing.T) {
	in := sampleGoInput()
	pkg := in.Package
	in.ChallengeTest = "TestIndependentChallenge"
	in.ChallengeFileSHA256 = regression.SHA256([]byte("challenge-file"))
	in.ChallengeRedLog = ndjson(
		`{"Action":"start","Package":"`+pkg+`"}`,
		`{"Action":"run","Package":"`+pkg+`","Test":"TestExisting"}`,
		`{"Action":"pass","Package":"`+pkg+`","Test":"TestExisting"}`,
		`{"Action":"run","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
		`{"Action":"fail","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
		`{"Action":"fail","Package":"`+pkg+`"}`,
	)
	in.ChallengeGreenLog = ndjson(
		`{"Action":"start","Package":"`+pkg+`"}`,
		`{"Action":"run","Package":"`+pkg+`","Test":"TestExisting"}`,
		`{"Action":"pass","Package":"`+pkg+`","Test":"TestExisting"}`,
		`{"Action":"run","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
		`{"Action":"pass","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
		`{"Action":"pass","Package":"`+pkg+`"}`,
	)

	rep := regression.VerifyGoRegression(in)
	if rep.Verdict != regression.GoVerdictVerified || len(rep.Issues) != 0 {
		t.Fatalf("expected verified report, got %+v", rep)
	}
	if rep.Base.ExecutedTests != 1 || rep.Red.FailedTests != 1 || rep.Green.PassedTests != 2 {
		t.Fatalf("unexpected counts: base=%+v red=%+v green=%+v", rep.Base, rep.Red, rep.Green)
	}

	witnessKey := key(t)
	signed, err := regression.SignGoWitness(rep, witnessKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := regression.VerifySignedGoWitness(signed, public(witnessKey), rep.Digest()); err != nil {
		t.Fatalf("valid witness rejected: %v", err)
	}
	signed.Report.Verdict = regression.GoVerdictNotReproduced
	if err := regression.VerifySignedGoWitness(signed, public(witnessKey), rep.Digest()); err == nil {
		t.Fatal("accepted tampered witness report")
	}
}

func TestVerifyGoRegressionDistinctHonestVerdicts(t *testing.T) {
	t.Run("base_unhealthy", func(t *testing.T) {
		in := sampleGoInput()
		in.BaseLog = ndjson(
			`{"Action":"run","Package":"`+in.Package+`","Test":"TestExisting"}`,
			`{"Action":"fail","Package":"`+in.Package+`","Test":"TestExisting"}`,
			`{"Action":"fail","Package":"`+in.Package+`"}`,
		)
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictBaseUnhealthy {
			t.Fatalf("got %q want %q", got.Verdict, regression.GoVerdictBaseUnhealthy)
		}
	})

	t.Run("build_failed", func(t *testing.T) {
		in := sampleGoInput()
		in.RedLog = ndjson(
			`{"Action":"build-fail"}`,
			`{"Action":"fail","Package":"`+in.Package+`"}`,
		)
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictBuildFailed {
			t.Fatalf("got %q want %q", got.Verdict, regression.GoVerdictBuildFailed)
		}
	})

	t.Run("not_reproduced_when_skipped", func(t *testing.T) {
		in := sampleGoInput()
		in.RedLog = ndjson(
			`{"Action":"run","Package":"`+in.Package+`","Test":"TestExisting"}`,
			`{"Action":"pass","Package":"`+in.Package+`","Test":"TestExisting"}`,
			`{"Action":"run","Package":"`+in.Package+`","Test":"TestEdgeCase"}`,
			`{"Action":"skip","Package":"`+in.Package+`","Test":"TestEdgeCase"}`,
			`{"Action":"pass","Package":"`+in.Package+`"}`,
		)
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictNotReproduced {
			t.Fatalf("got %q want %q", got.Verdict, regression.GoVerdictNotReproduced)
		}
	})

	t.Run("fix_incomplete_when_target_skipped", func(t *testing.T) {
		in := sampleGoInput()
		in.GreenLog = ndjson(
			`{"Action":"run","Package":"`+in.Package+`","Test":"TestExisting"}`,
			`{"Action":"pass","Package":"`+in.Package+`","Test":"TestExisting"}`,
			`{"Action":"run","Package":"`+in.Package+`","Test":"TestEdgeCase"}`,
			`{"Action":"skip","Package":"`+in.Package+`","Test":"TestEdgeCase"}`,
			`{"Action":"pass","Package":"`+in.Package+`"}`,
		)
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictFixIncomplete {
			t.Fatalf("got %q want %q", got.Verdict, regression.GoVerdictFixIncomplete)
		}
	})

	t.Run("unverifiable_on_noop_fix", func(t *testing.T) {
		in := sampleGoInput()
		in.FixTreeSHA256 = in.BaseTreeSHA256
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictUnverifiable {
			t.Fatalf("got %q want %q", got.Verdict, regression.GoVerdictUnverifiable)
		}
	})

	t.Run("unverifiable_on_preexisting_target_test", func(t *testing.T) {
		in := sampleGoInput()
		in.TargetTest = "TestExisting"
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictUnverifiable {
			t.Fatalf("got %q want %q", got.Verdict, regression.GoVerdictUnverifiable)
		}
	})

	t.Run("preamble_allowed_only_when_opted_in", func(t *testing.T) {
		in := sampleGoInput()
		in.BaseLog = append([]byte("START 2026-12-29T17:00:00Z\ngo version go1.26.0\n"), in.BaseLog...)
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictUnverifiable {
			t.Fatalf("strict mode accepted preamble: %+v", got)
		}
		in.AllowLeadingPreamble = true
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictVerified {
			t.Fatalf("preamble opt-in failed: %+v", got)
		}
	})

	t.Run("unverifiable_on_preexisting_challenge_test", func(t *testing.T) {
		in := sampleGoInput()
		in.ChallengeTest = "TestExisting"
		in.ChallengeFileSHA256 = regression.SHA256([]byte("ch"))
		in.ChallengeRedLog = in.RedLog
		in.ChallengeGreenLog = in.GreenLog
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictUnverifiable {
			t.Fatalf("got %q want %q", got.Verdict, regression.GoVerdictUnverifiable)
		}
	})

	t.Run("fix_incomplete_when_challenge_green_drops_baseline", func(t *testing.T) {
		in := sampleGoInput()
		pkg := in.Package
		in.ChallengeTest = "TestIndependentChallenge"
		in.ChallengeFileSHA256 = regression.SHA256([]byte("ch"))
		in.ChallengeRedLog = ndjson(
			`{"Action":"start","Package":"`+pkg+`"}`,
			`{"Action":"run","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"pass","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"run","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
			`{"Action":"fail","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
			`{"Action":"fail","Package":"`+pkg+`"}`,
		)
		in.ChallengeGreenLog = ndjson(
			`{"Action":"start","Package":"`+pkg+`"}`,
			`{"Action":"run","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
			`{"Action":"pass","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
			`{"Action":"pass","Package":"`+pkg+`"}`,
		)
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictFixIncomplete {
			t.Fatalf("got %q want %q", got.Verdict, regression.GoVerdictFixIncomplete)
		}
	})

	t.Run("build_failed_from_output_marker", func(t *testing.T) {
		in := sampleGoInput()
		in.RedLog = ndjson(
			`{"Action":"output","Package":"`+in.Package+`","Output":"FAIL\t`+in.Package+` [build failed]\n"}`,
			`{"Action":"fail","Package":"`+in.Package+`"}`,
		)
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictBuildFailed {
			t.Fatalf("got %q want %q", got.Verdict, regression.GoVerdictBuildFailed)
		}
	})

	t.Run("unverifiable_on_red_baseline_regression", func(t *testing.T) {
		in := sampleGoInput()
		in.RedLog = ndjson(
			`{"Action":"run","Package":"`+in.Package+`","Test":"TestExisting"}`,
			`{"Action":"fail","Package":"`+in.Package+`","Test":"TestExisting"}`,
			`{"Action":"run","Package":"`+in.Package+`","Test":"TestEdgeCase"}`,
			`{"Action":"fail","Package":"`+in.Package+`","Test":"TestEdgeCase"}`,
			`{"Action":"fail","Package":"`+in.Package+`"}`,
		)
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictUnverifiable {
			t.Fatalf("got %q want %q", got.Verdict, regression.GoVerdictUnverifiable)
		}
	})

	t.Run("unverifiable_on_invalid_inputs_and_malformed_json", func(t *testing.T) {
		in := sampleGoInput()
		in.Package = ""
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictUnverifiable {
			t.Fatalf("got %q want unverifiable", got.Verdict)
		}
		in = sampleGoInput()
		in.BaseTreeSHA256 = "not-a-hash"
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictUnverifiable {
			t.Fatalf("got %q want unverifiable", got.Verdict)
		}
		in = sampleGoInput()
		in.RedLog = []byte("{bad json\n")
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictUnverifiable {
			t.Fatalf("got %q want unverifiable", got.Verdict)
		}
		in = sampleGoInput()
		in.ChallengeTest = in.TargetTest
		in.ChallengeFileSHA256 = regression.SHA256([]byte("ch"))
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictUnverifiable {
			t.Fatalf("got %q want unverifiable", got.Verdict)
		}
	})

	t.Run("challenge_red_not_reproduced_and_baseline_regression", func(t *testing.T) {
		in := sampleGoInput()
		pkg := in.Package
		in.ChallengeTest = "TestIndependentChallenge"
		in.ChallengeFileSHA256 = regression.SHA256([]byte("ch"))
		in.ChallengeRedLog = ndjson(
			`{"Action":"run","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"pass","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"run","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
			`{"Action":"pass","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
			`{"Action":"pass","Package":"`+pkg+`"}`,
		)
		in.ChallengeGreenLog = in.ChallengeRedLog
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictNotReproduced {
			t.Fatalf("got %q want not_reproduced", got.Verdict)
		}
		in.ChallengeRedLog = ndjson(
			`{"Action":"run","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"fail","Package":"`+pkg+`","Test":"TestExisting"}`,
			`{"Action":"run","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
			`{"Action":"fail","Package":"`+pkg+`","Test":"TestIndependentChallenge"}`,
			`{"Action":"fail","Package":"`+pkg+`"}`,
		)
		if got := regression.VerifyGoRegression(in); got.Verdict != regression.GoVerdictUnverifiable {
			t.Fatalf("got %q want unverifiable", got.Verdict)
		}
	})
}

func TestParseGoTestJSONEdgeCases(t *testing.T) {
	if _, err := regression.ParseGoTestJSON(nil, "", false); err == nil {
		t.Fatal("accepted empty transcript")
	}
	if _, err := regression.ParseGoTestJSON([]byte("no json here\n"), "", true); err == nil {
		t.Fatal("accepted transcript with no json events")
	}
	if _, err := regression.ParseGoTestJSON([]byte(`{"Package":"a"}`+"\n"), "", false); err == nil {
		t.Fatal("accepted event missing Action")
	}
	multi := ndjson(
		`{"Action":"run","Package":"example.com/a","Test":"TestA"}`,
		`{"Action":"run","Package":"example.com/b","Test":"TestB"}`,
	)
	if _, err := regression.ParseGoTestJSON(multi, "", false); err == nil {
		t.Fatal("accepted multi-package transcript without package filter")
	}
	sub := ndjson(
		`{"Action":"run","Package":"example.com/a","Test":"TestParent"}`,
		`{"Action":"run","Package":"example.com/a","Test":"TestParent/sub"}`,
		`{"Action":"pass","Package":"example.com/a","Test":"TestParent/sub"}`,
		`{"Action":"pass","Package":"example.com/a","Test":"TestParent"}`,
		`{"Action":"run","Package":"example.com/a","Test":"TestStuck"}`,
		`{"Action":"fail","Package":"example.com/a"}`,
	)
	sum, err := regression.ParseGoTestJSON(sub, "example.com/a", false)
	if err != nil {
		t.Fatal(err)
	}
	if sum.ExecutedTests != 1 || sum.PassedTests != 1 || sum.Incomplete != 1 || sum.Tests["TestParent/sub"] != "pass" {
		t.Fatalf("unexpected subtest/incomplete summary: %+v", sum)
	}
}

func TestSignAndVerifyGoWitnessErrors(t *testing.T) {
	rep := regression.VerifyGoRegression(sampleGoInput())
	if _, err := regression.SignGoWitness(rep, nil); err == nil {
		t.Fatal("accepted nil witness key")
	}
	k1 := key(t)
	k2 := key(t)
	badSchema := rep
	badSchema.Schema = "other/v1"
	if _, err := regression.SignGoWitness(badSchema, k1); err == nil {
		t.Fatal("signed wrong schema")
	}
	signed, err := regression.SignGoWitness(rep, k1)
	if err != nil {
		t.Fatal(err)
	}
	if err := regression.VerifySignedGoWitness(signed, public(k2), rep.Digest()); err == nil {
		t.Fatal("accepted wrong witness key")
	}
	if err := regression.VerifySignedGoWitness(signed, public(k1), regression.SHA256([]byte("other"))); err == nil {
		t.Fatal("accepted wrong digest")
	}
}
