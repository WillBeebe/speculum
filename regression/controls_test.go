package regression_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/WillBeebe/speculum/regression"
)

func trimPlan() regression.Plan {
	return regression.Plan{
		Rule:            "strip surrounding spaces",
		CandidateSHA256: regression.SHA256([]byte("trim")),
		Cases: []regression.Case{
			{Input: " a", Expected: "a"},
			{Input: "b ", Expected: "b"},
			{Input: " ", Expected: ""},
		},
	}
}

func TestCheckControls(t *testing.T) {
	got, err := regression.CheckControls(trimPlan(), []string{"a", "b", ""}, []regression.Control{
		{Name: "left only", ExpectedFailures: []string{"b "}, Actual: []string{"a", "b ", ""}},
		{Name: "identity", ExpectedFailures: []string{" ", "b ", " a"}, Actual: []string{" a", "b ", " "}},
	})
	want := []regression.ControlResult{
		{Name: "left only", Failures: []string{"b "}},
		{Name: "identity", Failures: []string{" a", "b ", " "}},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("results %+v, error %v", got, err)
	}
}

func TestControlDifferences(t *testing.T) {
	reference := []string{"a", "b", ""}
	controls := []regression.Control{
		{Name: "escape", ExpectedFailures: []string{" a"}, Actual: reference},
		{Name: "partial", ExpectedFailures: []string{" a", "b "}, Actual: []string{" a", "b", ""}},
		{Name: "collateral", ExpectedFailures: []string{" a"}, Actual: []string{" a", "b ", ""}},
		{Name: "wrong input", ExpectedFailures: []string{" a"}, Actual: []string{"a", "b ", ""}},
		{Name: "exact", ExpectedFailures: []string{"b "}, Actual: []string{"a", "b ", ""}},
	}
	want := []regression.ControlResult{
		{Name: "escape", Missing: []string{" a"}, Escaped: true},
		{Name: "partial", Failures: []string{" a"}, Missing: []string{"b "}},
		{Name: "collateral", Failures: []string{" a", "b "}, Unexpected: []string{"b "}},
		{Name: "wrong input", Failures: []string{"b "}, Missing: []string{" a"}, Unexpected: []string{"b "}},
		{Name: "exact", Failures: []string{"b "}},
	}
	got, err := regression.CheckControls(trimPlan(), reference, controls)
	if err == nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("results %+v, error %v", got, err)
	}
	for _, control := range controls[:4] {
		if _, err := regression.CheckControls(trimPlan(), reference, []regression.Control{control}); err == nil {
			t.Errorf("accepted %s", control.Name)
		}
	}
}

func TestControlBounds(t *testing.T) {
	plan := trimPlan()
	ref := []string{"a", "b", ""}
	cs := make([]regression.Control, regression.MaxCases+1)
	for i := range cs {
		cs[i] = regression.Control{
			Name:             fmt.Sprintf("variant-%d", i),
			ExpectedFailures: []string{" a"},
			Actual:           []string{strings.Repeat("x", 512), "b", ""},
		}
	}
	if got, err := regression.CheckControls(plan, ref, cs[:regression.MaxCases]); err != nil || len(got) != regression.MaxCases {
		t.Fatalf("at limit got %d results, error %v", len(got), err)
	}
	if got, err := regression.CheckControls(plan, ref, cs); err == nil || got != nil {
		t.Fatal("accepted too many controls")
	}
}

func TestInvalidControlsReturnNoResults(t *testing.T) {
	reference := []string{"a", "b", ""}
	valid := regression.Control{Name: "right only", ExpectedFailures: []string{" a"}, Actual: []string{" a", "b", ""}}
	controls := []regression.Control{valid}
	reject := func(name string, plan regression.Plan, ref []string, cs []regression.Control) {
		t.Helper()
		if got, err := regression.CheckControls(plan, ref, cs); err == nil || got != nil {
			t.Errorf("%s returned %+v, error %v", name, got, err)
		}
	}

	badPlan := trimPlan()
	badPlan.Cases[0] = badPlan.Cases[1]
	reject("duplicate plan input", badPlan, reference, controls)
	badPlan = trimPlan()
	badPlan.CandidateSHA256 = ""
	reject("invalid digest", badPlan, reference, controls)
	reject("no controls", trimPlan(), reference, nil)
	reject("reference disagreement", trimPlan(), valid.Actual, controls)
	long := strings.Repeat("x", 513)
	for name, bad := range map[string][]string{
		"unavailable": nil,
		"short":       {"a", "b"},
		"long":        {"a", "b", "", ""},
		"oversized":   {long, "b", ""},
		"invalid":     {"\xff", "b", ""},
	} {
		reject(name+" reference", trimPlan(), bad, controls)
		c := valid
		c.Name, c.Actual = "invalid", bad
		reject(name+" control", trimPlan(), reference, []regression.Control{valid, c})
	}
	for _, bad := range []string{"", "  ", long, "\xff", valid.Name} {
		c := valid
		c.Name = bad
		reject("bad name", trimPlan(), reference, []regression.Control{valid, c})
	}
	for _, bad := range [][]string{nil, {" a", " a"}, {"unknown"}, {" a", "b ", " ", " a"}} {
		c := valid
		c.ExpectedFailures = bad
		reject("bad failure set", trimPlan(), reference, []regression.Control{c})
	}
}
