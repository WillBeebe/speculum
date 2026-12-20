package speculum_test

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
)

func TestAllEightLifecycleVerdictsAndStatusMapping(t *testing.T) {
	all := speculum.AllVerdicts()
	if len(all) != 8 {
		t.Fatalf("AllVerdicts len = %d, want 8", len(all))
	}
	wantStatus := map[speculum.Verdict]speculum.ReportStatus{
		speculum.VerdictReproduced:     speculum.StatusOK,
		speculum.VerdictSignedMismatch: speculum.StatusAttention,
		speculum.VerdictUnavailable:    speculum.StatusAttention,
		speculum.VerdictInconclusive:   speculum.StatusAttention,
		speculum.VerdictStale:          speculum.StatusAttention,
		speculum.VerdictUnverifiable:   speculum.StatusError,
		speculum.VerdictExpired:        speculum.StatusError,
		speculum.VerdictRevoked:        speculum.StatusError,
	}
	for _, v := range all {
		if !speculum.IsValidVerdict(v) {
			t.Errorf("IsValidVerdict(%q) = false", v)
		}
		if got := speculum.LifecycleStatusForVerdict(v); got != wantStatus[v] {
			t.Errorf("LifecycleStatusForVerdict(%q) = %q, want %q", v, got, wantStatus[v])
		}
	}
	if speculum.IsValidVerdict("bogus") {
		t.Fatalf("IsValidVerdict(bogus) = true, want false")
	}

	// Backward compatibility check: existing ReportStatusForVerdict unchanged.
	if speculum.ReportStatusForVerdict(speculum.VerdictReproduced) != speculum.StatusOK ||
		speculum.ReportStatusForVerdict(speculum.VerdictSignedMismatch) != speculum.StatusAttention ||
		speculum.ReportStatusForVerdict(speculum.VerdictUnverifiable) != speculum.StatusError {
		t.Fatalf("existing ReportStatusForVerdict behavior changed")
	}
}

func TestRevocationSignVerifyAndTamperVectors(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	issuerPriv, issuerPub, err := speculum.GenerateKeyPair("revoker", now)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPub, err := speculum.GenerateKeyPair("other", now)
	if err != nil {
		t.Fatal(err)
	}

	target := "0436d91aa10a7bb9471e6b06dce098f05792546fade227aea0745cdf007cd53d"
	rec, err := speculum.SignRevocation(issuerPriv.Identity, speculum.RevocationPayload{
		TargetKind:     speculum.RevocationTargetArtifactSHA256,
		TargetValue:    target,
		Reason:         "compromised build dependency",
		EffectiveAtUTC: now.Add(time.Hour).Format(time.RFC3339Nano),
	}, now)
	if err != nil {
		t.Fatalf("SignRevocation: %v", err)
	}

	verified, err := speculum.VerifyRevocation(rec, []nex.Public{issuerPub.Public})
	if err != nil {
		t.Fatalf("VerifyRevocation: %v", err)
	}
	if verified.TargetValue != target || verified.IssuerID != issuerPub.PublicID {
		t.Fatalf("unexpected verified revocation: %+v", verified)
	}

	// EffectiveAt boundary checks.
	if eff, err := speculum.IsRevocationEffective(verified, now.Add(time.Hour-time.Nanosecond)); err != nil || eff {
		t.Fatalf("expected not effective 1ns before EffectiveAtUTC, got eff=%v err=%v", eff, err)
	}
	if eff, err := speculum.IsRevocationEffective(verified, now.Add(time.Hour)); err != nil || !eff {
		t.Fatalf("expected effective at exact EffectiveAtUTC, got eff=%v err=%v", eff, err)
	}

	// Negative: unpinned issuer rejected.
	if _, err := speculum.VerifyRevocation(rec, []nex.Public{otherPub.Public}); !errors.Is(err, speculum.ErrInvalidRevocation) {
		t.Fatalf("unpinned issuer err = %v, want ErrInvalidRevocation", err)
	}
	// Negative: empty pinned list rejected.
	if _, err := speculum.VerifyRevocation(rec, nil); !errors.Is(err, speculum.ErrInvalidRevocation) {
		t.Fatalf("empty pinned keys err = %v, want ErrInvalidRevocation", err)
	}
	// Negative: payload reason tamper rejected.
	tampered := rec
	tampered.Payload.Reason = "mutated reason"
	if _, err := speculum.VerifyRevocation(tampered, []nex.Public{issuerPub.Public}); !errors.Is(err, speculum.ErrInvalidRevocation) {
		t.Fatalf("tampered payload err = %v, want ErrInvalidRevocation", err)
	}
	// Negative: signature bitflip rejected.
	badSig := rec
	badSig.Proof.Signature = append([]byte(nil), rec.Proof.Signature...)
	badSig.Proof.Signature[0] ^= 0x01
	if _, err := speculum.VerifyRevocation(badSig, []nex.Public{issuerPub.Public}); !errors.Is(err, speculum.ErrInvalidRevocation) {
		t.Fatalf("bad signature err = %v, want ErrInvalidRevocation", err)
	}
	// Negative: wrong packet kind rejected.
	badKind := rec
	badKind.Proof.Kind = nex.PacketKindArtifact
	if _, err := speculum.VerifyRevocation(badKind, []nex.Public{issuerPub.Public}); !errors.Is(err, speculum.ErrInvalidRevocation) {
		t.Fatalf("wrong packet kind err = %v, want ErrInvalidRevocation", err)
	}
}

func TestEvaluateLifecyclePrecedence(t *testing.T) {
	created := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	mid := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	artHash := "0436d91aa10a7bb9471e6b06dce098f05792546fade227aea0745cdf007cd53d"

	issuerPriv, issuerPub, err := speculum.GenerateKeyPair("revoker", created)
	if err != nil {
		t.Fatal(err)
	}
	revRec, err := speculum.SignRevocation(issuerPriv.Identity, speculum.RevocationPayload{
		TargetKind:     speculum.RevocationTargetArtifactSHA256,
		TargetValue:    artHash,
		Reason:         "CVE-2026-0001",
		EffectiveAtUTC: mid.Format(time.RFC3339Nano),
	}, created)
	if err != nil {
		t.Fatal(err)
	}

	// Active reproduced before expiry and before revocation effective time.
	r1 := speculum.EvaluateLifecycle(speculum.LifecycleOptions{
		BaseVerdict:    speculum.VerdictReproduced,
		ArtifactSHA256: artHash,
		CreatedAtUTC:   created.Format(time.RFC3339Nano),
		ExpiresAtUTC:   expires.Format(time.RFC3339Nano),
		Revocations:    []speculum.RevocationRecord{revRec},
		RevocationKeys: []nex.Public{issuerPub.Public},
		Now:            mid.Add(-time.Second),
	})
	if r1.Verdict != speculum.VerdictReproduced || r1.Status != speculum.StatusOK {
		t.Fatalf("before effective time got %+v, want reproduced/ok", r1)
	}

	// Revoked beats expired AND stale.
	r2 := speculum.EvaluateLifecycle(speculum.LifecycleOptions{
		BaseVerdict:    speculum.VerdictReproduced,
		ArtifactSHA256: artHash,
		CreatedAtUTC:   created.Format(time.RFC3339Nano),
		ExpiresAtUTC:   expires.Format(time.RFC3339Nano),
		Revocations:    []speculum.RevocationRecord{revRec},
		RevocationKeys: []nex.Public{issuerPub.Public},
		StaleReason:    "upstream recipe changed",
		Now:            expires.Add(time.Hour),
	})
	if r2.Verdict != speculum.VerdictRevoked || r2.Status != speculum.StatusError {
		t.Fatalf("revoked precedence got %+v, want revoked/error", r2)
	}

	// Expired beats stale (exact expiry boundary).
	r3 := speculum.EvaluateLifecycle(speculum.LifecycleOptions{
		BaseVerdict:  speculum.VerdictReproduced,
		CreatedAtUTC: created.Format(time.RFC3339Nano),
		ExpiresAtUTC: expires.Format(time.RFC3339Nano),
		StaleReason:  "upstream changed",
		Now:          expires,
	})
	if r3.Verdict != speculum.VerdictExpired || r3.Status != speculum.StatusError {
		t.Fatalf("expired precedence got %+v, want expired/error", r3)
	}

	// MaxAgeSeconds triggers VerdictExpired at exact boundary.
	rMaxAge := speculum.EvaluateLifecycle(speculum.LifecycleOptions{
		BaseVerdict:   speculum.VerdictReproduced,
		CreatedAtUTC:  created.Format(time.RFC3339Nano),
		MaxAgeSeconds: 3600,
		Now:           created.Add(3600 * time.Second),
	})
	if rMaxAge.Verdict != speculum.VerdictExpired || rMaxAge.Status != speculum.StatusError {
		t.Fatalf("max_age expiry got %+v, want expired/error", rMaxAge)
	}

	// Stale overrides reproduced when not revoked or expired.
	r4 := speculum.EvaluateLifecycle(speculum.LifecycleOptions{
		BaseVerdict:  speculum.VerdictReproduced,
		CreatedAtUTC: created.Format(time.RFC3339Nano),
		ExpiresAtUTC: expires.Format(time.RFC3339Nano),
		StaleReason:  "dependency digest rotated",
		Now:          mid,
	})
	if r4.Verdict != speculum.VerdictStale || r4.Status != speculum.StatusAttention {
		t.Fatalf("stale precedence got %+v, want stale/attention", r4)
	}

	// Unverified revocation record fails closed as VerdictUnverifiable.
	r5 := speculum.EvaluateLifecycle(speculum.LifecycleOptions{
		BaseVerdict:    speculum.VerdictReproduced,
		ArtifactSHA256: artHash,
		Revocations:    []speculum.RevocationRecord{revRec},
		RevocationKeys: nil,
		Now:            mid,
	})
	if r5.Verdict != speculum.VerdictUnverifiable || r5.Status != speculum.StatusError {
		t.Fatalf("unverified revocation got %+v, want unverifiable/error", r5)
	}
}

// TestNoOSExecInSpeculumCore enforces the core Speculum security invariant:
// NO production or test file in the speculum module may import os/exec or call
// os.StartProcess, syscall.Exec, syscall.ForkExec, syscall.StartProcess, or
// plugin.Open.
func TestNoOSExecInSpeculumCore(t *testing.T) {
	root, err := filepath.Abs(".")
	if err != nil {
		t.Fatalf("resolve speculum root: %v", err)
	}
	fset := token.NewFileSet()
	scanned := 0

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		// Skip self-inspection of string literals/AST checks inside this test file?
		// No — this test file itself does not import os/exec or call forbidden symbols!
		file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			t.Errorf("parse imports %s: %v", path, parseErr)
			return nil
		}
		for _, imp := range file.Imports {
			importPath := strings.Trim(imp.Path.Value, `"`)
			if importPath == "os/exec" || importPath == "plugin" {
				t.Errorf("forbidden import %q found in %s", importPath, path)
			}
		}

		// Also inspect call expressions in all non-test and test files (except
		// this exact AST checker test itself, which only holds string names).
		fullFile, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			t.Errorf("parse AST %s: %v", path, parseErr)
			return nil
		}
		scanned++
		ast.Inspect(fullFile, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			switch id.Name + "." + sel.Sel.Name {
			case "os.StartProcess", "syscall.Exec", "syscall.ForkExec", "syscall.StartProcess", "plugin.Open":
				t.Errorf("forbidden process-spawning call %s.%s in %s", id.Name, sel.Sel.Name, path)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk speculum module: %v", err)
	}
	if scanned == 0 {
		t.Fatalf("expected to scan speculum Go files, scanned 0")
	}
}
