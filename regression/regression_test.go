package regression_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/WillBeebe/speculum/regression"
)

type evaluator func(string) (string, error)

func identity(s string) (string, error) { return s, nil }
func dissent(s string) (string, error)  { return s + "!", nil }

type fixture struct {
	plan                        regression.Plan
	owner, challenger, reviewer ed25519.PrivateKey
	claim                       regression.Claim
	pin                         string
}

func key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func public(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func setup(t *testing.T, cases ...regression.Case) fixture {
	t.Helper()
	if len(cases) == 0 {
		cases = []regression.Case{{Input: "", Expected: ""}, {Input: "x", Expected: "x"}}
	}
	f := fixture{
		plan:  regression.Plan{Rule: "echo", CandidateSHA256: regression.SHA256([]byte("candidate")), Cases: cases},
		owner: key(t), challenger: key(t), reviewer: key(t),
	}
	claim, err := regression.Open(f.plan, f.owner, public(f.challenger), public(f.reviewer))
	if err != nil {
		t.Fatal(err)
	}
	f.claim, f.pin = claim, claim.Digest()
	return f
}

func (f fixture) runner(fn evaluator) regression.Runner {
	return regression.Runner{Plan: f.plan, Evaluate: fn}
}

func (f fixture) evidence(t *testing.T, first, replay evaluator) regression.Evidence {
	t.Helper()
	ch, err := regression.Search(f.claim, f.pin, f.challenger, f.runner(first))
	if err != nil {
		t.Fatal(err)
	}
	e, err := regression.Replay(ch, f.pin, f.reviewer, f.runner(replay))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func roundTrip[T regression.Claim | regression.Challenge | regression.Evidence](t *testing.T, v T) T {
	t.Helper()
	got, err := regression.Decode[T](encode(t, v))
	if err != nil || !reflect.DeepEqual(got, v) {
		t.Fatalf("round trip of %T failed: %v", v, err)
	}
	return got
}

func TestSignedEvidence(t *testing.T) {
	f := setup(t)
	e := f.evidence(t, identity, identity)
	roundTrip(t, f.claim)
	roundTrip(t, e.Challenge)
	imported := roundTrip(t, e)
	if got := regression.SHA256(encode(t, f.claim)); got != f.pin ||
		e.Challenge.First.Run.ClaimSHA256 != got || e.Replay.Run.ClaimSHA256 != got ||
		e.Replay.Run.Predecessor != regression.SHA256(encode(t, e.Challenge.First)) {
		t.Fatal("wrong claim or predecessor digest")
	}
	var inputs []string
	got, err := regression.Verify(imported, f.pin, f.runner(func(s string) (string, error) {
		inputs = append(inputs, s)
		return identity(s)
	}))
	want := regression.Result{Verdict: regression.Survived, ClaimSHA256: f.pin, CandidateSHA256: f.plan.CandidateSHA256, Cases: 2}
	if err != nil || got != want || !reflect.DeepEqual(inputs, []string{"", "x"}) {
		t.Fatalf("result %+v, inputs %q, error %v", got, inputs, err)
	}
}

func TestSmallestFailingInput(t *testing.T) {
	f := setup(t,
		regression.Case{Input: "long", Expected: "LONG"},
		regression.Case{Input: "é", Expected: "É"},
		regression.Case{Input: "z", Expected: "Z"},
		regression.Case{Input: "", Expected: ""},
		regression.Case{Input: "a", Expected: "A"},
	)
	got, err := regression.Verify(f.evidence(t, identity, identity), f.pin, f.runner(identity))
	want := regression.Finding{Case: regression.Case{Input: "a", Expected: "A"}, Actual: "a"}
	if err != nil || got.Verdict != regression.Confirmed || got.Cases != 5 || got.Failures != 4 ||
		got.Smallest == nil || *got.Smallest != want {
		t.Fatalf("wrong counterexample: %+v, %v", got, err)
	}
}

func TestUnavailabilityAndDissent(t *testing.T) {
	f := setup(t, regression.Case{Input: "a", Expected: "A"})
	for name, runs := range map[string][3]evaluator{
		"challenger unavailable": {nil, identity, identity},
		"reviewer unavailable":   {identity, nil, identity},
		"local unavailable":      {identity, identity, nil},
		"challenger dissent":     {dissent, identity, identity},
		"reviewer dissent":       {identity, dissent, identity},
		"local dissent":          {identity, identity, dissent},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := regression.Verify(f.evidence(t, runs[0], runs[1]), f.pin, f.runner(runs[2]))
			if err != nil || got.Verdict != regression.Inconclusive || got.Failures != 0 || got.Smallest != nil {
				t.Fatalf("inconclusive run yielded %+v, %v", got, err)
			}
		})
	}
}

func TestDecodeRejectsNoncanonicalDocuments(t *testing.T) {
	f := setup(t)
	b := encode(t, f.evidence(t, identity, identity))
	replace := func(before, after string) []byte { return bytes.Replace(b, []byte(before), []byte(after), 1) }
	if _, err := regression.Decode[regression.Evidence](append(bytes.Clone(b), '\n')); err != nil {
		t.Fatalf("refused JSON framing whitespace: %v", err)
	}
	for name, bad := range map[string][]byte{
		"non-JSON whitespace": append(bytes.Clone(b), []byte("\u00a0")...),
		"empty":               nil, "null": []byte("null"),
		"truncated": b[:len(b)-1], "extra value": append(bytes.Clone(b), '0'),
		"invalid utf8":        replace("echo", "\xff"),
		"duplicate":           replace(`"rule":"echo"`, `"rule":"echo","rule":"echo"`),
		"unknown":             replace(`"rule":`, `"unknown":1,"rule":`),
		"alias":               replace(`"rule":`, `"Rule":`),
		"alternate escape":    replace("echo", `\u0065cho`),
		"interior whitespace": replace(`"rule":`, `"rule": `),
		"oversized":           append(b, bytes.Repeat([]byte{' '}, regression.MaxBytes+1-len(b))...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := regression.Decode[regression.Evidence](bad); err == nil {
				t.Fatal("accepted malformed or noncanonical evidence")
			}
		})
	}
}

func TestPlanBounds(t *testing.T) {
	f := setup(t)
	p := f.plan
	p.Cases = make([]regression.Case, regression.MaxCases)
	for i := range p.Cases {
		p.Cases[i].Input = fmt.Sprint(i)
	}
	p.Cases[0].Expected = strings.Repeat("é", 256)
	if err := p.Validate(); err != nil {
		t.Fatalf("valid boundary: %v", err)
	}
	for name, change := range map[string]func(*regression.Plan){
		"missing rule":     func(p *regression.Plan) { p.Rule = "" },
		"uppercase digest": func(p *regression.Plan) { p.CandidateSHA256 = strings.ToUpper(p.CandidateSHA256) },
		"short digest":     func(p *regression.Plan) { p.CandidateSHA256 = p.CandidateSHA256[:63] },
		"empty suite":      func(p *regression.Plan) { p.Cases = nil },
		"too many":         func(p *regression.Plan) { p.Cases = append(p.Cases, regression.Case{Input: "extra"}) },
		"duplicate input":  func(p *regression.Plan) { p.Cases[1].Input = p.Cases[0].Input },
		"long expected":    func(p *regression.Plan) { p.Cases[0].Expected += "x" },
		"invalid utf8":     func(p *regression.Plan) { p.Cases[0].Input = "\xff" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := p
			bad.Cases = append([]regression.Case(nil), p.Cases...)
			change(&bad)
			if _, err := regression.Open(bad, f.owner, public(f.challenger), public(f.reviewer)); err == nil {
				t.Fatal("signed malformed plan")
			}
		})
	}
}

func TestRejectBeforeEvaluation(t *testing.T) {
	f := setup(t)
	e := f.evidence(t, identity, identity)
	check := func(t *testing.T, pin string, plan regression.Plan) {
		t.Helper()
		runner := regression.Runner{Plan: plan, Evaluate: func(string) (string, error) {
			t.Fatal("runner invoked before validation completed")
			return "", nil
		}}
		if _, err := regression.Search(f.claim, pin, f.challenger, runner); err == nil {
			t.Error("search accepted a mismatch")
		}
		if _, err := regression.Replay(e.Challenge, pin, f.reviewer, runner); err == nil {
			t.Error("replay accepted a mismatch")
		}
		if _, err := regression.Verify(e, pin, runner); err == nil {
			t.Error("verification accepted a mismatch")
		}
	}
	check(t, regression.SHA256([]byte("other")), f.plan)
	for name, change := range map[string]func(*regression.Plan){
		"candidate": func(p *regression.Plan) { p.CandidateSHA256 = regression.SHA256([]byte("replacement")) },
		"rule":      func(p *regression.Plan) { p.Rule = "uppercase" },
		"input":     func(p *regression.Plan) { p.Cases[0].Input = "a" },
		"expected":  func(p *regression.Plan) { p.Cases[0].Expected = "a" },
		"order":     func(p *regression.Plan) { p.Cases[0], p.Cases[1] = p.Cases[1], p.Cases[0] },
	} {
		t.Run(name, func(t *testing.T) {
			plan := f.plan
			plan.Cases = append([]regression.Case(nil), plan.Cases...)
			change(&plan)
			check(t, f.pin, plan)
		})
	}
}

func TestSigningRoles(t *testing.T) {
	f := setup(t)
	e := f.evidence(t, identity, identity)
	for _, pair := range [][2]ed25519.PublicKey{
		{public(f.owner), public(f.reviewer)},
		{public(f.challenger), public(f.owner)},
		{public(f.challenger), public(f.challenger)},
		{public(f.challenger), nil},
	} {
		if _, err := regression.Open(f.plan, f.owner, pair[0], pair[1]); err == nil {
			t.Error("invalid role assignment accepted")
		}
	}
	broken := ed25519.PrivateKey(bytes.Clone(f.owner))
	broken[len(broken)-1] ^= 1
	if _, err := regression.Open(f.plan, broken, public(f.challenger), public(f.reviewer)); err == nil {
		t.Fatal("inconsistent owner key accepted")
	}
	r := f.runner(func(string) (string, error) { t.Fatal("invoked with wrong role"); return "", nil })
	if _, err := regression.Search(f.claim, f.pin, f.reviewer, r); err == nil {
		t.Fatal("reviewer signed challenge")
	}
	if _, err := regression.Replay(e.Challenge, f.pin, f.challenger, r); err == nil {
		t.Fatal("challenger signed replay")
	}
}

func TestEvidenceChain(t *testing.T) {
	f := setup(t)
	e := f.evidence(t, identity, identity)
	other := f.evidence(t, dissent, dissent)
	reissued, err := regression.Open(f.plan, f.owner, public(f.challenger), public(f.reviewer))
	if err != nil || reissued.Digest() == f.pin {
		t.Fatalf("expected a fresh claim: %v", err)
	}
	if err := f.claim.Check(reissued.Digest(), f.plan); err == nil {
		t.Fatal("old claim matched fresh pin")
	}
	for name, change := range map[string]func(*regression.Evidence){
		"schema":           func(e *regression.Evidence) { e.Challenge.Claim.Terms.Schema = "other" },
		"nonce":            func(e *regression.Evidence) { e.Challenge.Claim.Terms.Nonce = "" },
		"long observation": func(e *regression.Evidence) { e.Replay.Run.Actual[0] = strings.Repeat("x", 513) },
		"owner signature":  func(e *regression.Evidence) { e.Challenge.Claim.Signature[0] ^= 1 },
		"first signature":  func(e *regression.Evidence) { e.Challenge.First.Signature[0] ^= 1 },
		"replay signature": func(e *regression.Evidence) { e.Replay.Signature = nil },
		"first output":     func(e *regression.Evidence) { e.Challenge.First.Run.Actual[0] = "edited" },
		"replay output":    func(e *regression.Evidence) { e.Replay.Run.Actual[0] = "edited" },
		"replay count":     func(e *regression.Evidence) { e.Replay.Run.Actual = nil },
		"availability":     func(e *regression.Evidence) { e.Replay.Run.Available = false },
		"cross-run splice": func(e *regression.Evidence) { e.Replay = other.Replay },
		"swapped roles":    func(e *regression.Evidence) { e.Challenge.First, e.Replay = e.Replay, e.Challenge.First },
	} {
		t.Run(name, func(t *testing.T) {
			bad := roundTrip(t, e)
			change(&bad)
			r := f.runner(func(string) (string, error) { t.Fatal("evaluated unverified evidence"); return "", nil })
			if _, err := regression.Verify(bad, f.pin, r); err == nil {
				t.Fatal("accepted altered evidence")
			}
			// Rehashing an edited claim must not substitute for the owner's signature.
			if name == "owner signature" && bad.Challenge.Claim.Check(bad.Challenge.Claim.Digest(), f.plan) == nil {
				t.Fatal("accepted edited owner signature with recomputed pin")
			}
		})
	}
}

func TestRunnerFailureAborts(t *testing.T) {
	f := setup(t)
	e := f.evidence(t, identity, identity)
	for name, fn := range map[string]evaluator{
		"error":        func(string) (string, error) { return "", errors.New("runner error") },
		"oversize":     func(string) (string, error) { return strings.Repeat("a", 513), nil },
		"invalid utf8": func(string) (string, error) { return "\xff", nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := f.runner(fn)
			if _, err := regression.Search(f.claim, f.pin, f.challenger, r); err == nil {
				t.Error("search accepted failed runner")
			}
			if _, err := regression.Replay(e.Challenge, f.pin, f.reviewer, r); err == nil {
				t.Error("replay accepted failed runner")
			}
			if _, err := regression.Verify(e, f.pin, r); err == nil {
				t.Error("verification accepted failed runner")
			}
		})
	}
}

func TestRunnerCannotChangeCheckedPlan(t *testing.T) {
	f := setup(t)
	e := f.evidence(t, identity, identity)
	got, err := regression.Verify(e, f.pin, f.runner(func(s string) (string, error) {
		f.plan.Cases[1] = regression.Case{Input: "different", Expected: "edited"}
		return s, nil
	}))
	if err != nil || got.Verdict != regression.Survived {
		t.Fatalf("runner changed the checked plan: %+v, %v", got, err)
	}
	if f.claim.Digest() != f.pin {
		t.Fatal("Open retained an alias to the input plan")
	}
}

type stubResolver func(regression.Plan) (regression.Runner, error)

func (fn stubResolver) ResolvePlan(p regression.Plan) (regression.Runner, error) { return fn(p) }

func TestEvaluatorAndPlanResolver(t *testing.T) {
	if regression.Schema != "instantia/claim/v1" {
		t.Fatalf("unexpected schema %q", regression.Schema)
	}
	f := setup(t)
	e := f.evidence(t, identity, identity)

	// NewRunner with nil Evaluator produces an unavailable runner -> Inconclusive.
	nilRunner := regression.NewRunner(f.plan, nil)
	if nilRunner.Evaluate != nil {
		t.Fatal("expected nil Evaluate for nil Evaluator")
	}
	res, err := regression.VerifyWithResolver(e, f.pin, stubResolver(func(p regression.Plan) (regression.Runner, error) {
		return nilRunner, nil
	}))
	if err != nil || res.Verdict != regression.Inconclusive {
		t.Fatalf("nil evaluator got %+v, %v", res, err)
	}

	// NewRunner with EvaluatorFunc succeeds.
	okRunner := regression.NewRunner(f.plan, regression.EvaluatorFunc(identity))
	res, err = regression.VerifyWithResolver(e, f.pin, stubResolver(func(p regression.Plan) (regression.Runner, error) {
		return okRunner, nil
	}))
	if err != nil || res.Verdict != regression.Survived {
		t.Fatalf("EvaluatorFunc resolver got %+v, %v", res, err)
	}

	// Nil resolver fails closed.
	if _, err := regression.VerifyWithResolver(e, f.pin, nil); err == nil {
		t.Fatal("accepted nil resolver")
	}

	// Resolver error propagates.
	wantErr := errors.New("not installed")
	if _, err := regression.VerifyWithResolver(e, f.pin, stubResolver(func(regression.Plan) (regression.Runner, error) {
		return regression.Runner{}, wantErr
	})); !errors.Is(err, wantErr) {
		t.Fatalf("resolver error = %v, want %v", err, wantErr)
	}

	// Tampered evidence must be rejected BEFORE resolver is invoked.
	bad := roundTrip(t, e)
	bad.Replay.Signature[0] ^= 1
	if _, err := regression.VerifyWithResolver(bad, f.pin, stubResolver(func(regression.Plan) (regression.Runner, error) {
		t.Fatal("resolver invoked on unverified evidence")
		return regression.Runner{}, nil
	})); err == nil {
		t.Fatal("accepted tampered evidence with resolver")
	}

	// A resolver returning a mutated/subset plan must be rejected BEFORE Evaluate runs.
	if _, err := regression.VerifyWithResolver(e, f.pin, stubResolver(func(p regression.Plan) (regression.Runner, error) {
		subset := p
		subset.Cases = append([]regression.Case(nil), p.Cases[:1]...)
		return regression.Runner{
			Plan: subset,
			Evaluate: func(string) (string, error) {
				t.Fatal("evaluated mismatched resolver plan")
				return "", nil
			},
		}, nil
	})); err == nil {
		t.Fatal("accepted mutated plan from resolver")
	}
}

func TestRegressionPureStdlibAndNoCalendarHardcoding(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	goFiles := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") {
			continue
		}
		goFiles++
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if p == "github.com/WillBeebe/speculum/regression" && strings.HasSuffix(name, "_test.go") {
				continue
			}
			if strings.Contains(p, ".") {
				t.Errorf("regression package must remain stdlib-only, found %q in %s", p, name)
			}
		}
		if !strings.HasSuffix(name, "_test.go") {
			src, err := os.ReadFile(filepath.Clean(name))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(src, []byte("calendar")) {
				t.Errorf("unexpected calendar hardcoding in %s", name)
			}
		}
	}
	if goFiles == 0 {
		t.Fatal("found no Go files in regression")
	}
}
