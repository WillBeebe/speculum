package site_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestSitePolicySyncAndBindings(t *testing.T) {
	fariRaw, err := os.ReadFile("site_policy.fari")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(fariRaw)
	wantHeader := "// Source SHA256: " + hex.EncodeToString(sum[:])

	jsRaw, err := os.ReadFile("site.js")
	if err != nil {
		t.Fatal(err)
	}
	jsStr := string(jsRaw)
	if !strings.Contains(jsStr, "/* BEGIN faric app -experimental-app -profile js -global __speculumSitePolicy site_policy.fari */") ||
		!strings.Contains(jsStr, wantHeader) ||
		!strings.Contains(jsStr, "/* END faric app */") {
		t.Fatalf("site.js embedded site_policy.fari block out of sync (want %s)", wantHeader)
	}

	endIdx := strings.Index(jsStr, "/* END faric app */")
	handwritten := jsStr[endIdx:]
	for _, want := range []string{
		"var P = globalThis.__speculumSitePolicy;",
		"P.folio_step_label(",
		"P.check_digest_result(",
		"P.theme_toggle_label(",
		"P.next_theme(",
	} {
		if !strings.Contains(handwritten, want) {
			t.Fatalf("site.js handwritten wrapper missing Fari delegation %q", want)
		}
	}
	// Verify initThemeToggle has its own P binding inside the second IIFE.
	themeIdx := strings.Index(handwritten, "function initThemeToggle()")
	if themeIdx < 0 || !strings.Contains(handwritten[themeIdx-80:themeIdx], "var P = globalThis.__speculumSitePolicy;") {
		t.Fatalf("initThemeToggle missing local P binding inside second IIFE")
	}
}
