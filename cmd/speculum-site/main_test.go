package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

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
