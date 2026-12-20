package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSpeculumSiteCheckAndBuild(t *testing.T) {
	srcSite := filepath.Join("..", "..", "site")
	var out, errBuf bytes.Buffer
	if code := run([]string{"--dir", srcSite, "--check"}, &out, &errBuf); code != 0 {
		t.Fatalf("site --check failed (code=%d): stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "OK (10 files verified)") {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	tmp := t.TempDir()
	for _, name := range append(assets(), configFile) {
		data, err := os.ReadFile(filepath.Join(srcSite, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmp, filepath.FromSlash(name)), data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Build writes dist/ with all 10 files.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--dir", tmp}, &out, &errBuf); code != 0 {
		t.Fatalf("site build failed: %s", errBuf.String())
	}
	for _, name := range assets() {
		if _, err := os.Stat(filepath.Join(tmp, "dist", filepath.FromSlash(name))); err != nil {
			t.Fatalf("missing built asset %s: %v", name, err)
		}
	}

	// Changing agents.md fails --check and is repaired by --sync.
	if err := os.WriteFile(filepath.Join(tmp, "agents.md"), []byte("# Updated brief <ok> & \"quoted\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--dir", tmp, "--check"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected --check to fail on out-of-sync brief")
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--dir", tmp, "--check", "--sync"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected --sync to repair brief: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--dir", tmp, "--check"}, &out, &errBuf); code != 0 {
		t.Fatalf("expected --check to pass after --sync: %s", errBuf.String())
	}
}

func TestValidateReport(t *testing.T) {
	tmp := t.TempDir()
	good := filepath.Join(tmp, "good.json")
	if err := os.WriteFile(good, []byte(`{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"all passed","result":{"a":1}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"--validate-report", good, "--project", "speculum"}, &out, &errBuf); code != 0 {
		t.Fatalf("valid report rejected: %s", errBuf.String())
	}

	for name, body := range map[string]string{
		"duplicate_key": `{"schema":"agent-report/v1","project":"speculum","status":"ok","status":"ok","summary":"x","result":{}}`,
		"bad_schema":    `{"schema":"other","project":"speculum","status":"ok","summary":"x","result":{}}`,
		"bad_project":   `{"schema":"agent-report/v1","project":"other","status":"ok","summary":"x","result":{}}`,
		"bad_status":    `{"schema":"agent-report/v1","project":"speculum","status":"unknown","summary":"x","result":{}}`,
		"empty_summary": `{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"   ","result":{}}`,
		"bad_result":    `{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"x","result":[]}`,
		"trailing":      `{"schema":"agent-report/v1","project":"speculum","status":"ok","summary":"x","result":{}}{}`,
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(tmp, name+".json")
			if err := os.WriteFile(p, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			errBuf.Reset()
			if code := run([]string{"--validate-report", p, "--project", "speculum"}, &out, &errBuf); code == 0 {
				t.Fatalf("expected invalid report %s to fail", name)
			}
		})
	}
}
