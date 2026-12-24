// Package regression verifies finite behavioral claims (instantia/claim/v1)
// bound to a candidate digest and two separately signed runs.
//
// The caller installs the local Runner (or PlanResolver) and trusted claim pin.
// Verification runs entirely in-process using Go stdlib primitives without
// executing external commands or hardcoding any built-in domain rules.
package regression

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"
)

const (
	// Schema identifies the canonical instantia/claim/v1 wire format.
	Schema       = "instantia/claim/v1"
	MaxBytes     = 1 << 20
	MaxCases     = 64
	Confirmed    = "confirmed_counterexample"
	Survived     = "no_counterexample_in_suite"
	Inconclusive = "inconclusive"
)

type Case struct {
	Input    string `json:"input"`
	Expected string `json:"expected"`
}

type Plan struct {
	Rule            string `json:"rule"`
	CandidateSHA256 string `json:"candidate_sha256"`
	Cases           []Case `json:"cases"`
}

type Terms struct {
	Schema     string            `json:"schema"`
	Nonce      string            `json:"nonce"`
	Owner      ed25519.PublicKey `json:"owner"`
	Challenger ed25519.PublicKey `json:"challenger"`
	Reviewer   ed25519.PublicKey `json:"reviewer"`
	Plan       Plan              `json:"plan"`
}

type Claim struct {
	Terms     Terms  `json:"terms"`
	Signature []byte `json:"signature"`
}

type Run struct {
	ClaimSHA256 string   `json:"claim_sha256"`
	Predecessor string   `json:"predecessor"`
	Available   bool     `json:"available"`
	Actual      []string `json:"actual"`
}

type Observation struct {
	Run       Run    `json:"run"`
	Signature []byte `json:"signature"`
}

type Challenge struct {
	Claim Claim       `json:"claim"`
	First Observation `json:"first"`
}

type Evidence struct {
	Challenge Challenge   `json:"challenge"`
	Replay    Observation `json:"replay"`
}

type Finding struct {
	Case
	Actual string `json:"actual"`
}

type Result struct {
	Verdict         string   `json:"verdict"`
	ClaimSHA256     string   `json:"claim_sha256"`
	CandidateSHA256 string   `json:"candidate_sha256"`
	Cases           int      `json:"cases"`
	Failures        int      `json:"failures"`
	Smallest        *Finding `json:"smallest,omitempty"`
}

// Evaluator computes a deterministic output for a single case input.
type Evaluator interface {
	Evaluate(input string) (string, error)
}

// EvaluatorFunc adapts an ordinary function to Evaluator.
type EvaluatorFunc func(input string) (string, error)

// Evaluate calls f(input).
func (f EvaluatorFunc) Evaluate(input string) (string, error) { return f(input) }

// PlanResolver resolves an operator-installed Runner for a verified behavioral Plan.
// No proof or claim supplies executable code or command paths.
type PlanResolver interface {
	ResolvePlan(plan Plan) (Runner, error)
}

// Runner is installed by the local operator. Plan equality is checked before
// execution. A nil Evaluate function records unavailability. Errors abort.
type Runner struct {
	Plan     Plan
	Evaluate func(string) (string, error)
}

// NewRunner constructs a Runner from a Plan and an Evaluator. Passing a nil
// Evaluator creates an unavailable Runner (which yields Inconclusive).
func NewRunner(plan Plan, ev Evaluator) Runner {
	var fn func(string) (string, error)
	if ev != nil {
		fn = ev.Evaluate
	}
	return Runner{Plan: plan, Evaluate: fn}
}

// SHA256 returns the lowercase hexadecimal SHA-256 digest of b.
func SHA256(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

func validHash(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

func wire(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	} // only internal wire types of strings, slices and structs
	return b
}

func signingBytes(label string, v any) []byte {
	return append([]byte("instantia/v1/"+label+"\x00"), wire(v)...)
}

// Digest returns the lowercase SHA-256 digest of the canonical Claim JSON.
func (c Claim) Digest() string { return SHA256(wire(c)) }

// Decode requires the canonical encoding produced by json.Marshal. This also
// rejects duplicate names, case aliases, unknown fields and trailing values.
func Decode[T Claim | Challenge | Evidence](b []byte) (T, error) {
	var v T
	if len(b) > MaxBytes || !utf8.Valid(b) {
		return v, errors.New("invalid or oversized document")
	}
	b = bytes.Trim(b, " \t\r\n")
	if json.Unmarshal(b, &v) != nil || !bytes.Equal(b, wire(v)) {
		var zero T
		return zero, errors.New("expected canonical Instantia JSON")
	}
	return v, nil
}

func text(s string) bool { return len(s) <= 512 && utf8.ValidString(s) }

// Validate checks plan rule, candidate digest, and uniqueness/bounds of cases.
func (p Plan) Validate() error {
	if !text(p.Rule) || p.Rule == "" || !validHash(p.CandidateSHA256) || len(p.Cases) < 1 || len(p.Cases) > MaxCases {
		return errors.New("invalid plan")
	}
	seen := map[string]bool{}
	for _, tc := range p.Cases {
		if !text(tc.Input) || !text(tc.Expected) || seen[tc.Input] {
			return errors.New("invalid or repeated case")
		}
		seen[tc.Input] = true
	}
	return nil
}

func (t Terms) validate() error {
	if t.Schema != Schema || !validHash(t.Nonce) {
		return errors.New("invalid schema or nonce")
	}
	seen := map[string]bool{}
	for _, k := range []ed25519.PublicKey{t.Owner, t.Challenger, t.Reviewer} {
		if len(k) != ed25519.PublicKeySize || seen[string(k)] {
			return errors.New("three distinct role keys required")
		}
		seen[string(k)] = true
	}
	return t.Plan.Validate()
}

func validKey(k ed25519.PrivateKey) bool {
	return len(k) == ed25519.PrivateKeySize && bytes.Equal(ed25519.NewKeyFromSeed(k.Seed()), k)
}

// Open creates and signs a fresh Claim pinning plan to three distinct role keys.
func Open(plan Plan, owner ed25519.PrivateKey, challenger, reviewer ed25519.PublicKey) (Claim, error) {
	if !validKey(owner) {
		return Claim{}, errors.New("invalid owner key")
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Claim{}, err
	}
	t := Terms{
		Schema:     Schema,
		Nonce:      hex.EncodeToString(nonce[:]),
		Owner:      owner.Public().(ed25519.PublicKey),
		Challenger: bytes.Clone(challenger),
		Reviewer:   bytes.Clone(reviewer),
		Plan:       plan,
	}
	t.Plan.Cases = append([]Case(nil), plan.Cases...)
	if err := t.validate(); err != nil {
		return Claim{}, err
	}
	return Claim{t, ed25519.Sign(owner, signingBytes("claim", t))}, nil
}

// Check verifies the claim terms, digest pin, owner signature, and plan equality.
func (c Claim) Check(pin string, trusted Plan) error {
	if err := c.Terms.validate(); err != nil {
		return err
	}
	if !validHash(pin) || c.Digest() != pin || !ed25519.Verify(c.Terms.Owner, signingBytes("claim", c.Terms), c.Signature) {
		return errors.New("claim pin or signature mismatch")
	}
	if trusted.Validate() != nil || !bytes.Equal(wire(c.Terms.Plan), wire(trusted)) {
		return errors.New("local rule, candidate or cases differ from claim")
	}
	return nil
}

func evaluate(pin, prev string, r Runner) (Run, error) {
	run := Run{ClaimSHA256: pin, Predecessor: prev, Available: r.Evaluate != nil}
	if !run.Available {
		return run, nil
	}
	for i, tc := range append([]Case(nil), r.Plan.Cases...) {
		v, err := r.Evaluate(tc.Input)
		if err != nil || !text(v) {
			return Run{}, fmt.Errorf("runner failed at case %d", i)
		}
		run.Actual = append(run.Actual, v)
	}
	return run, nil
}

func observe(k ed25519.PrivateKey, want ed25519.PublicKey, pin, prev string, r Runner) (Observation, error) {
	if !validKey(k) || !bytes.Equal(k.Public().(ed25519.PublicKey), want) {
		return Observation{}, errors.New("unexpected signing role")
	}
	run, err := evaluate(pin, prev, r)
	if err != nil {
		return Observation{}, err
	}
	return Observation{run, ed25519.Sign(k, signingBytes("run", run))}, nil
}

func (o Observation) check(pub ed25519.PublicKey, pin, prev string, n int) error {
	r := o.Run
	if r.ClaimSHA256 != pin || r.Predecessor != prev || (r.Available && len(r.Actual) != n) || (!r.Available && r.Actual != nil) {
		return errors.New("run does not match pinned challenge")
	}
	for _, v := range r.Actual {
		if !text(v) {
			return errors.New("invalid output")
		}
	}
	if !ed25519.Verify(pub, signingBytes("run", r), o.Signature) {
		return errors.New("invalid observation signature")
	}
	return nil
}

// Search signs the challenger's initial observation over a pinned claim.
func Search(c Claim, pin string, k ed25519.PrivateKey, r Runner) (Challenge, error) {
	if err := c.Check(pin, r.Plan); err != nil {
		return Challenge{}, err
	}
	o, err := observe(k, c.Terms.Challenger, pin, "", r)
	if err != nil {
		return Challenge{}, err
	}
	return Challenge{c, o}, nil
}

// Check verifies the claim and the challenger's initial signed observation.
func (ch Challenge) Check(pin string, p Plan) error {
	if err := ch.Claim.Check(pin, p); err != nil {
		return err
	}
	return ch.First.check(ch.Claim.Terms.Challenger, pin, "", len(p.Cases))
}

// Replay signs the reviewer's independent observation chained to Challenge.First.
func Replay(ch Challenge, pin string, k ed25519.PrivateKey, r Runner) (Evidence, error) {
	if err := ch.Check(pin, r.Plan); err != nil {
		return Evidence{}, err
	}
	o, err := observe(k, ch.Claim.Terms.Reviewer, pin, SHA256(wire(ch.First)), r)
	if err != nil {
		return Evidence{}, err
	}
	return Evidence{ch, o}, nil
}

// Verify checks the entire signed chain and recomputes all outputs locally.
// The shortest failing input wins, with a bytewise tie-break, within this suite.
func Verify(e Evidence, pin string, r Runner) (Result, error) {
	ch := e.Challenge
	if err := ch.Check(pin, r.Plan); err != nil {
		return Result{}, err
	}
	if err := e.Replay.check(ch.Claim.Terms.Reviewer, pin, SHA256(wire(ch.First)), len(r.Plan.Cases)); err != nil {
		return Result{}, err
	}
	res := Result{Verdict: Inconclusive, ClaimSHA256: pin, CandidateSHA256: r.Plan.CandidateSHA256}
	if !ch.First.Run.Available || !e.Replay.Run.Available || r.Evaluate == nil {
		return res, nil
	}
	r.Plan.Cases = append([]Case(nil), r.Plan.Cases...)
	signed := wire(ch.First.Run.Actual)
	if !bytes.Equal(signed, wire(e.Replay.Run.Actual)) {
		return res, nil
	}
	local, err := evaluate(pin, "", r)
	if err != nil {
		return Result{}, err
	}
	if !bytes.Equal(wire(local.Actual), signed) {
		return res, nil
	}
	res.Verdict = Survived
	res.Cases = len(r.Plan.Cases)
	for i, tc := range r.Plan.Cases {
		if local.Actual[i] == tc.Expected {
			continue
		}
		res.Verdict = Confirmed
		res.Failures++
		best := res.Smallest
		if best == nil || len(tc.Input) < len(best.Input) || (len(tc.Input) == len(best.Input) && tc.Input < best.Input) {
			res.Smallest = &Finding{tc, local.Actual[i]}
		}
	}
	return res, nil
}

// VerifyWithResolver checks the signed evidence chain against pin before asking
// resolver to supply the installed local Runner, then verifies all outputs locally.
func VerifyWithResolver(e Evidence, pin string, resolver PlanResolver) (Result, error) {
	if resolver == nil {
		return Result{}, errors.New("regression resolver is required")
	}
	plan := e.Challenge.Claim.Terms.Plan
	if err := e.Challenge.Check(pin, plan); err != nil {
		return Result{}, err
	}
	if err := e.Replay.check(e.Challenge.Claim.Terms.Reviewer, pin, SHA256(wire(e.Challenge.First)), len(plan.Cases)); err != nil {
		return Result{}, err
	}
	runner, err := resolver.ResolvePlan(plan)
	if err != nil {
		return Result{}, err
	}
	return Verify(e, pin, runner)
}
