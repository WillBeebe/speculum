package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/WillBeebe/speculum"
)

func runPairReport(t *testing.T, wantCode int, args ...string) map[string]string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(append([]string{"pair"}, args...), &stdout, &stderr)
	if code != wantCode {
		t.Fatalf("speculum pair %v exit=%d want=%d out=%s", args, code, wantCode, stdout.String())
	}
	var env struct {
		Schema  string            `json:"schema"`
		Project string            `json:"project"`
		Status  string            `json:"status"`
		Result  map[string]string `json:"result"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &env); err != nil {
		t.Fatalf("decode report: %v (%s)", err, stdout.String())
	}
	if env.Schema != speculum.AgentReportSchema || env.Project != speculum.ProjectName {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	return env.Result
}

func TestPairAndQuorumCLI(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	gen := func(label string) (string, string) {
		t.Helper()
		priv, pub, err := speculum.GenerateKeyPair(label, now)
		if err != nil {
			t.Fatal(err)
		}
		pubPath := filepath.Join(dir, label+".pub.json")
		if err := speculum.WriteKeyPair(filepath.Join(dir, label+".priv.json"), pubPath, priv, pub, false); err != nil {
			t.Fatal(err)
		}
		return pubPath, pub.PublicID
	}

	// Demo succeeds.
	demoRes := runPairReport(t, exitOK, "demo")
	if demoRes["pair_sha256"] == "" {
		t.Fatalf("demo missing pair_sha256: %+v", demoRes)
	}

	a, aid := gen("owner")
	b, bid := gen("w1")
	c, cid := gen("w2")

	// Pair create, verify, rotate.
	pairPath := filepath.Join(dir, "pair.json")
	created := runPairReport(t, exitOK, "create", "--owner", a, "--owner-id", aid, "--witness", b, "--witness-id", bid, "--out", pairPath)
	pin := created["pair_sha256"]
	runPairReport(t, exitOK, "verify", "--pair", pairPath, "--pair-sha256", pin)

	rotPath := filepath.Join(dir, "pair-rot.json")
	rotated := runPairReport(t, exitOK, "rotate", "--pair", pairPath, "--pair-sha256", pin, "--role", "witness", "--replacement", c, "--replacement-id", cid, "--out", rotPath)
	runPairReport(t, exitOK, "verify", "--pair", rotPath, "--pair-sha256", rotated["pair_sha256"])
	runPairReport(t, exitError, "verify", "--pair", pairPath, "--pair-sha256", rotated["pair_sha256"])

	// Quorum pin and verify + anti-Sybil rejection.
	qOut := filepath.Join(dir, "quorum.json")
	qr := runPairReport(t, exitOK, "quorum",
		"--k", "2", "--min-operators", "2", "--min-hosts", "2",
		"--owner", a, "--owner-id", aid, "--owner-operator", "op-1", "--owner-host", "host-1",
		"--witness", fmt.Sprintf("file=%s,id=%s,operator=op-2,host=host-2,role=witness", b, bid),
		"--witness", fmt.Sprintf("file=%s,id=%s,operator=op-3,host=host-3,role=reproducer", c, cid),
		"--out", qOut,
	)
	if qr["k"] != "2" || qr["n"] != "3" || qr["quorum_sha256"] == "" {
		t.Fatalf("unexpected quorum output: %+v", qr)
	}
	runPairReport(t, exitOK, "quorum-verify", "--quorum", qOut, "--quorum-sha256", qr["quorum_sha256"])
	runPairReport(t, exitError, "quorum",
		"--k", "2", "--min-operators", "2", "--min-hosts", "2",
		"--owner", a, "--owner-id", aid, "--owner-operator", "op-1", "--owner-host", "host-1",
		"--witness", fmt.Sprintf("file=%s,id=%s,operator=op-1,host=host-2", b, bid),
		"--out", filepath.Join(dir, "bad.json"),
	)
	runPairReport(t, exitError, "quorum-verify", "--quorum", qOut, "--quorum-sha256", "0000000000000000000000000000000000000000000000000000000000000000")
}
