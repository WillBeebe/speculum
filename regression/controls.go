package regression

import (
	"errors"
	"fmt"
	"strings"
)

// Control describes a known wrong implementation. Declare ExpectedFailures
// as a nonempty set of plan inputs before recording Actual in plan order.
type Control struct {
	Name             string   `json:"name"`
	ExpectedFailures []string `json:"expected_failures"`
	Actual           []string `json:"actual"`
}

// ControlResult lists inputs in plan order. Missing inputs unexpectedly passed,
// Unexpected inputs unexpectedly failed, and Escaped means every case passed.
type ControlResult struct {
	Name       string   `json:"name"`
	Failures   []string `json:"failures"`
	Missing    []string `json:"missing"`
	Unexpected []string `json:"unexpected"`
	Escaped    bool     `json:"escaped"`
}

// CheckControls audits a plan before Open using recorded outputs. It runs no
// code from the caller, authenticates no records and changes no signed claims.
// The caller must establish provenance and supply one output per case in plan
// order. An empty string is data. Use nil for an unavailable output vector.
//
// Supply 1 to MaxCases uniquely named controls. Malformed or unavailable data
// and any disagreement between the reference and plan return nil results and
// an error. Otherwise results follow control order, with a non-nil error if
// any control failed on a different set of inputs than declared.
func CheckControls(plan Plan, reference []string, controls []Control) ([]ControlResult, error) {
	if len(plan.CandidateSHA256) != 64 { // Bound the input to hex decoding in Validate.
		return nil, errors.New("invalid candidate digest length")
	}
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	if len(controls) == 0 || len(controls) > MaxCases {
		return nil, errors.New("invalid control count")
	}
	if err := checkOutputs(reference, len(plan.Cases)); err != nil {
		return nil, fmt.Errorf("reference: %w", err)
	}
	inputs := make(map[string]bool, len(plan.Cases))
	for i, tc := range plan.Cases {
		if reference[i] != tc.Expected {
			return nil, fmt.Errorf("reference disagrees at case %d", i)
		}
		inputs[tc.Input] = true
	}

	seen := make(map[string]bool, len(controls))
	results := make([]ControlResult, len(controls))
	var mismatch error
	for i, c := range controls {
		if !text(c.Name) || strings.TrimSpace(c.Name) == "" || seen[c.Name] {
			return nil, fmt.Errorf("control %d has invalid or repeated name", i)
		}
		seen[c.Name] = true
		r, err := c.compare(plan.Cases, inputs)
		if err != nil {
			return nil, fmt.Errorf("control %d: %w", i, err)
		}
		if len(r.Missing)+len(r.Unexpected) > 0 && mismatch == nil {
			mismatch = fmt.Errorf("control %d failed on a different set of inputs than expected", i)
		}
		results[i] = r
	}
	return results, mismatch
}

func (c Control) compare(cases []Case, inputs map[string]bool) (ControlResult, error) {
	if err := checkOutputs(c.Actual, len(cases)); err != nil {
		return ControlResult{}, err
	}
	if len(c.ExpectedFailures) == 0 || len(c.ExpectedFailures) > len(cases) {
		return ControlResult{}, errors.New("invalid expected failure count")
	}
	want := make(map[string]bool, len(c.ExpectedFailures))
	for _, input := range c.ExpectedFailures {
		if !text(input) || !inputs[input] || want[input] {
			return ControlResult{}, errors.New("invalid or repeated expected failure")
		}
		want[input] = true
	}

	r := ControlResult{Name: c.Name}
	for i, tc := range cases {
		if c.Actual[i] != tc.Expected {
			r.Failures = append(r.Failures, tc.Input)
			if !want[tc.Input] {
				r.Unexpected = append(r.Unexpected, tc.Input)
			}
		} else if want[tc.Input] {
			r.Missing = append(r.Missing, tc.Input)
		}
	}
	r.Escaped = len(r.Failures) == 0
	return r, nil
}

func checkOutputs(actual []string, count int) error {
	if len(actual) != count {
		return errors.New("missing or extra outputs")
	}
	for i, output := range actual {
		if !text(output) {
			return fmt.Errorf("invalid output at case %d", i)
		}
	}
	return nil
}
