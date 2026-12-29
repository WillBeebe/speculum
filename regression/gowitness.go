package regression

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	// GoWitnessSchema identifies the canonical Go regression witness document.
	GoWitnessSchema = "speculum/go-regression-witness/v1"

	// Distinct honest verdicts for Go test-transcript regression verification.
	GoVerdictVerified      = "reproduced_and_fixed"
	GoVerdictBaseUnhealthy = "base_unhealthy"
	GoVerdictBuildFailed   = "build_failed"
	GoVerdictNotReproduced = "not_reproduced"
	GoVerdictFixIncomplete = "fix_incomplete"
	GoVerdictUnverifiable  = "unverifiable"
)

// GoTestSummary is the structured summary parsed from a `go test -json` stream.
type GoTestSummary struct {
	Package        string            `json:"package"`
	PackageStatus  string            `json:"package_status"`
	BuildFailed    bool              `json:"build_failed"`
	ExecutedTests  int               `json:"executed_tests"`
	PassedTests    int               `json:"passed_tests"`
	FailedTests    int               `json:"failed_tests"`
	SkippedTests   int               `json:"skipped_tests"`
	Incomplete     int               `json:"incomplete_tests"`
	Tests          map[string]string `json:"tests"`
	TranscriptHash string            `json:"transcript_sha256"`
}

// GoRegressionInput binds untouched base, failing regression (red), and fixed
// (green) artifacts plus their raw `go test -json` transcripts.
type GoRegressionInput struct {
	Package        string
	TargetTest     string
	BaseTreeSHA256 string
	TestFileSHA256 string
	FixTreeSHA256  string
	BaseLog        []byte
	RedLog         []byte
	GreenLog       []byte

	// Optional independent blind-challenge test that must also fail on base
	// and pass on the exact same FixTreeSHA256.
	ChallengeTest        string
	ChallengeFileSHA256  string
	ChallengeRedLog      []byte
	ChallengeGreenLog    []byte
	AllowLeadingPreamble bool
}

// GoRegressionReport captures the honest verdict, content-addressed transcript
// bindings, and diagnostic reasons for one Go regression witness check.
type GoRegressionReport struct {
	Schema               string         `json:"schema"`
	Verdict              string         `json:"verdict"`
	Package              string         `json:"package"`
	TargetTest           string         `json:"target_test"`
	ChallengeTest        string         `json:"challenge_test,omitempty"`
	BaseTreeSHA256       string         `json:"base_tree_sha256"`
	TestFileSHA256       string         `json:"test_file_sha256"`
	FixTreeSHA256        string         `json:"fix_tree_sha256"`
	BaseLogSHA256        string         `json:"base_log_sha256"`
	RedLogSHA256         string         `json:"red_log_sha256"`
	GreenLogSHA256       string         `json:"green_log_sha256"`
	ChallengeFileSHA256  string         `json:"challenge_file_sha256,omitempty"`
	ChallengeRedSHA256   string         `json:"challenge_red_sha256,omitempty"`
	ChallengeGreenSHA256 string         `json:"challenge_green_sha256,omitempty"`
	Base                 *GoTestSummary `json:"base,omitempty"`
	Red                  *GoTestSummary `json:"red,omitempty"`
	Green                *GoTestSummary `json:"green,omitempty"`
	ChallengeRed         *GoTestSummary `json:"challenge_red,omitempty"`
	ChallengeGreen       *GoTestSummary `json:"challenge_green,omitempty"`
	Issues               []string       `json:"issues,omitempty"`
}

// Digest returns the lowercase SHA-256 digest of the canonical GoRegressionReport JSON.
func (r GoRegressionReport) Digest() string { return SHA256(wire(r)) }

// SignedGoWitness binds a GoRegressionReport to an Ed25519 witness signature.
type SignedGoWitness struct {
	Report    GoRegressionReport `json:"report"`
	Witness   ed25519.PublicKey  `json:"witness"`
	Signature []byte             `json:"signature"`
}

type goTestEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
	Output  string `json:"Output"`
}

// ParseGoTestJSON parses a `go test -json` byte stream without executing any
// external commands. When allowPreamble is true, non-JSON header lines before
// the first JSON event (such as sandbox timestamps or SHA-256 manifests) are
// skipped; once JSON events begin, any malformed line is rejected.
func ParseGoTestJSON(raw []byte, expectedPkg string, allowPreamble bool) (GoTestSummary, error) {
	if len(raw) == 0 || !utf8.Valid(raw) {
		return GoTestSummary{}, errors.New("empty or non-UTF8 go test transcript")
	}
	sum := GoTestSummary{
		Tests:          map[string]string{},
		TranscriptHash: SHA256(raw),
	}
	started := map[string]bool{}
	seenJSON := false
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "{") {
			if allowPreamble && !seenJSON {
				continue
			}
			return GoTestSummary{}, fmt.Errorf("non-JSON line in go test transcript: %q", line)
		}
		seenJSON = true
		var ev goTestEvent
		if err := decodeGoEvent([]byte(line), &ev); err != nil {
			return GoTestSummary{}, fmt.Errorf("malformed go test JSON event: %w", err)
		}
		if ev.Action == "build-fail" || (ev.Action == "output" && (strings.Contains(ev.Output, "[build failed]") || strings.Contains(ev.Output, "[setup failed]"))) {
			sum.BuildFailed = true
			continue
		}
		if ev.Package != "" {
			if expectedPkg != "" && ev.Package != expectedPkg {
				continue
			}
			if sum.Package == "" {
				sum.Package = ev.Package
			} else if sum.Package != ev.Package && expectedPkg == "" {
				return GoTestSummary{}, fmt.Errorf("multiple packages in single-package transcript: %q and %q", sum.Package, ev.Package)
			}
		}
		if ev.Test != "" {
			// Track top-level and subtests cleanly; terminal states overwrite run.
			switch ev.Action {
			case "run":
				started[ev.Test] = true
			case "pass", "fail", "skip":
				started[ev.Test] = true
				sum.Tests[ev.Test] = ev.Action
			}
			continue
		}
		switch ev.Action {
		case "pass", "fail", "skip":
			if ev.Package != "" {
				sum.PackageStatus = ev.Action
			}
		}
	}
	if err := sc.Err(); err != nil {
		return GoTestSummary{}, err
	}
	if !seenJSON {
		return GoTestSummary{}, errors.New("no go test JSON events found")
	}
	for name := range started {
		status, ok := sum.Tests[name]
		if !ok {
			sum.Incomplete++
			continue
		}
		if strings.Contains(name, "/") {
			continue // count top-level tests in totals; subtests remain inspectable in Tests
		}
		sum.ExecutedTests++
		switch status {
		case "pass":
			sum.PassedTests++
		case "fail":
			sum.FailedTests++
		case "skip":
			sum.SkippedTests++
		}
	}
	return sum, nil
}

func decodeGoEvent(line []byte, out *goTestEvent) error {
	var raw map[string]any
	if err := unmarshalJSON(line, &raw); err != nil {
		return err
	}
	if v, ok := raw["Action"].(string); ok {
		out.Action = v
	}
	if v, ok := raw["Package"].(string); ok {
		out.Package = v
	}
	if v, ok := raw["Test"].(string); ok {
		out.Test = v
	}
	if v, ok := raw["Output"].(string); ok {
		out.Output = v
	}
	if out.Action == "" {
		return errors.New("missing Action field")
	}
	return nil
}

func unmarshalJSON(b []byte, out any) error {
	return json.NewDecoder(bytes.NewReader(b)).Decode(out)
}

// VerifyGoRegression evaluates base, red, green (and optional independent
// challenge) `go test -json` transcripts and returns a distinct honest verdict.
func VerifyGoRegression(in GoRegressionInput) GoRegressionReport {
	rep := GoRegressionReport{
		Schema:         GoWitnessSchema,
		Verdict:        GoVerdictUnverifiable,
		Package:        in.Package,
		TargetTest:     in.TargetTest,
		ChallengeTest:  in.ChallengeTest,
		BaseTreeSHA256: in.BaseTreeSHA256,
		TestFileSHA256: in.TestFileSHA256,
		FixTreeSHA256:  in.FixTreeSHA256,
		BaseLogSHA256:  SHA256(in.BaseLog),
		RedLogSHA256:   SHA256(in.RedLog),
		GreenLogSHA256: SHA256(in.GreenLog),
	}

	if strings.TrimSpace(in.Package) == "" || strings.TrimSpace(in.TargetTest) == "" {
		rep.Issues = append(rep.Issues, "package and target_test are required")
		return rep
	}
	if !validHash(in.BaseTreeSHA256) || !validHash(in.TestFileSHA256) || !validHash(in.FixTreeSHA256) {
		rep.Issues = append(rep.Issues, "base_tree_sha256, test_file_sha256, and fix_tree_sha256 must be lowercase SHA-256 hex")
		return rep
	}
	if in.BaseTreeSHA256 == in.FixTreeSHA256 {
		rep.Issues = append(rep.Issues, "fix_tree_sha256 equals base_tree_sha256 (no production change)")
		return rep
	}

	baseSum, err := ParseGoTestJSON(in.BaseLog, in.Package, in.AllowLeadingPreamble)
	if err != nil {
		rep.Issues = append(rep.Issues, "base transcript: "+err.Error())
		return rep
	}
	rep.Base = &baseSum

	redSum, err := ParseGoTestJSON(in.RedLog, in.Package, in.AllowLeadingPreamble)
	if err != nil {
		rep.Issues = append(rep.Issues, "red transcript: "+err.Error())
		return rep
	}
	rep.Red = &redSum

	greenSum, err := ParseGoTestJSON(in.GreenLog, in.Package, in.AllowLeadingPreamble)
	if err != nil {
		rep.Issues = append(rep.Issues, "green transcript: "+err.Error())
		return rep
	}
	rep.Green = &greenSum

	hasChallenge := in.ChallengeTest != "" || len(in.ChallengeRedLog) > 0 || len(in.ChallengeGreenLog) > 0
	var chRedSum, chGreenSum GoTestSummary
	if hasChallenge {
		if strings.TrimSpace(in.ChallengeTest) == "" || !validHash(in.ChallengeFileSHA256) {
			rep.Issues = append(rep.Issues, "challenge requires challenge_test and valid challenge_file_sha256")
			return rep
		}
		if in.ChallengeTest == in.TargetTest {
			rep.Issues = append(rep.Issues, "challenge_test must be distinct from target_test")
			return rep
		}
		rep.ChallengeFileSHA256 = in.ChallengeFileSHA256
		rep.ChallengeRedSHA256 = SHA256(in.ChallengeRedLog)
		rep.ChallengeGreenSHA256 = SHA256(in.ChallengeGreenLog)
		chRedSum, err = ParseGoTestJSON(in.ChallengeRedLog, in.Package, in.AllowLeadingPreamble)
		if err != nil {
			rep.Issues = append(rep.Issues, "challenge red transcript: "+err.Error())
			return rep
		}
		rep.ChallengeRed = &chRedSum
		chGreenSum, err = ParseGoTestJSON(in.ChallengeGreenLog, in.Package, in.AllowLeadingPreamble)
		if err != nil {
			rep.Issues = append(rep.Issues, "challenge green transcript: "+err.Error())
			return rep
		}
		rep.ChallengeGreen = &chGreenSum
	}

	// 1. Base must be healthy and must not already include or fail target_test.
	if baseSum.BuildFailed || baseSum.PackageStatus != "pass" || baseSum.ExecutedTests == 0 || baseSum.FailedTests > 0 || baseSum.Incomplete > 0 {
		rep.Verdict = GoVerdictBaseUnhealthy
		rep.Issues = append(rep.Issues, "untouched base suite did not pass cleanly")
		return rep
	}
	if _, exists := baseSum.Tests[in.TargetTest]; exists {
		rep.Verdict = GoVerdictUnverifiable
		rep.Issues = append(rep.Issues, "target_test already exists in untouched base suite")
		return rep
	}
	if hasChallenge {
		if _, exists := baseSum.Tests[in.ChallengeTest]; exists {
			rep.Verdict = GoVerdictUnverifiable
			rep.Issues = append(rep.Issues, "challenge_test already exists in untouched base suite")
			return rep
		}
	}

	// 2. Any compilation failure in red, green, or challenge is reported distinctly.
	if redSum.BuildFailed || greenSum.BuildFailed || (hasChallenge && (chRedSum.BuildFailed || chGreenSum.BuildFailed)) {
		rep.Verdict = GoVerdictBuildFailed
		rep.Issues = append(rep.Issues, "go test reported build-fail")
		return rep
	}

	// 3. Red must compile, preserve passing baseline tests, and fail target_test.
	if redSum.Incomplete > 0 || redSum.Tests[in.TargetTest] != "fail" || redSum.PackageStatus != "fail" {
		rep.Verdict = GoVerdictNotReproduced
		rep.Issues = append(rep.Issues, fmt.Sprintf("target_test %q did not fail on untouched base (status=%q)", in.TargetTest, redSum.Tests[in.TargetTest]))
		return rep
	}
	for name, baseStatus := range baseSum.Tests {
		if baseStatus == "pass" && redSum.Tests[name] != "pass" {
			rep.Verdict = GoVerdictUnverifiable
			rep.Issues = append(rep.Issues, fmt.Sprintf("baseline test %q regressed or vanished during red run", name))
			return rep
		}
	}
	if hasChallenge {
		if chRedSum.Incomplete > 0 || chRedSum.Tests[in.ChallengeTest] != "fail" || chRedSum.PackageStatus != "fail" {
			rep.Verdict = GoVerdictNotReproduced
			rep.Issues = append(rep.Issues, fmt.Sprintf("challenge_test %q did not fail on untouched base", in.ChallengeTest))
			return rep
		}
		for name, baseStatus := range baseSum.Tests {
			if baseStatus == "pass" && chRedSum.Tests[name] != "pass" {
				rep.Verdict = GoVerdictUnverifiable
				rep.Issues = append(rep.Issues, fmt.Sprintf("baseline test %q regressed or vanished during challenge red run", name))
				return rep
			}
		}
	}

	// 4. Green must pass target_test, all baseline tests, and zero failures.
	if greenSum.Incomplete > 0 || greenSum.PackageStatus != "pass" || greenSum.FailedTests > 0 || greenSum.Tests[in.TargetTest] != "pass" {
		rep.Verdict = GoVerdictFixIncomplete
		rep.Issues = append(rep.Issues, fmt.Sprintf("fix did not pass target_test %q cleanly (status=%q failed=%d)", in.TargetTest, greenSum.Tests[in.TargetTest], greenSum.FailedTests))
		return rep
	}
	for name, baseStatus := range baseSum.Tests {
		if baseStatus == "pass" && greenSum.Tests[name] != "pass" {
			rep.Verdict = GoVerdictFixIncomplete
			rep.Issues = append(rep.Issues, fmt.Sprintf("baseline test %q did not pass after fix", name))
			return rep
		}
	}
	if hasChallenge {
		if chGreenSum.Incomplete > 0 || chGreenSum.PackageStatus != "pass" || chGreenSum.FailedTests > 0 || chGreenSum.Tests[in.ChallengeTest] != "pass" {
			rep.Verdict = GoVerdictFixIncomplete
			rep.Issues = append(rep.Issues, fmt.Sprintf("fix did not pass independent challenge_test %q cleanly", in.ChallengeTest))
			return rep
		}
		for name, baseStatus := range baseSum.Tests {
			if baseStatus == "pass" && chGreenSum.Tests[name] != "pass" {
				rep.Verdict = GoVerdictFixIncomplete
				rep.Issues = append(rep.Issues, fmt.Sprintf("baseline test %q did not pass after fix during challenge run", name))
				return rep
			}
		}
	}

	rep.Verdict = GoVerdictVerified
	return rep
}

// SignGoWitness signs a GoRegressionReport with witnessKey under the
// speculum/go-regression-witness/v1 domain separator.
func SignGoWitness(report GoRegressionReport, witnessKey ed25519.PrivateKey) (SignedGoWitness, error) {
	if !validKey(witnessKey) {
		return SignedGoWitness{}, errors.New("invalid witness key")
	}
	if report.Schema != GoWitnessSchema {
		return SignedGoWitness{}, errors.New("unexpected go witness schema")
	}
	pub := witnessKey.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(witnessKey, signingBytes("go-regression-witness", report))
	return SignedGoWitness{
		Report:    report,
		Witness:   bytes.Clone(pub),
		Signature: sig,
	}, nil
}

// VerifySignedGoWitness verifies the Ed25519 signature and report digest pin.
func VerifySignedGoWitness(w SignedGoWitness, expectedWitness ed25519.PublicKey, expectedDigest string) error {
	if len(w.Witness) != ed25519.PublicKeySize || !bytes.Equal(w.Witness, expectedWitness) {
		return errors.New("witness key mismatch")
	}
	if w.Report.Schema != GoWitnessSchema {
		return errors.New("unexpected go witness schema")
	}
	if expectedDigest != "" && (!validHash(expectedDigest) || w.Report.Digest() != expectedDigest) {
		return errors.New("witness report digest mismatch")
	}
	if !ed25519.Verify(w.Witness, signingBytes("go-regression-witness", w.Report), w.Signature) {
		return errors.New("invalid witness signature")
	}
	return nil
}
