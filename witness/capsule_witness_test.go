package witness

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	farifile "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum/capsule"
	"github.com/WillBeebe/speculum/tessera"
)

type testCapsuleFile struct {
	path           string
	data           []byte
	mediaType      string
	classification string
	redacted       bool
	encrypted      bool
	encryptedBytes []byte
	reason         string
}

func buildTestFaris(t *testing.T, signer nex.Identity, content []byte, created, expires time.Time, detached bool) []byte {
	t.Helper()
	b, err := farifile.Sign(signer, content, farifile.SignOptions{
		ContentKind:  farifile.ContentKindSpeculumCapsule,
		Detached:     detached,
		CreatedAtUTC: created,
		ExpiresAtUTC: expires,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func buildTestCapsule(
	t *testing.T,
	signer nex.Identity,
	created, sealExpires, manifestExpires time.Time,
	disclosureMode, redactionsMode string,
	verdict, reportSchema, sourceRev, recipeDigest, method, methodPolicySHA, quorumPolicySHA string,
	files []testCapsuleFile,
	detachedSeal bool,
) (zipBytes []byte, manifestBytes []byte) {
	t.Helper()

	zipContent := make(map[string][]byte)
	var manifestEntries []CapsuleEntry
	var redactionEntries []capsule.RedactionEntry

	for _, f := range files {
		sum := sha256.Sum256(f.data)
		sumHex := hex.EncodeToString(sum[:])
		ce := CapsuleEntry{
			Path:           f.path,
			SHA256:         sumHex,
			Size:           int64(len(f.data)),
			MediaType:      f.mediaType,
			Classification: f.classification,
		}
		if f.redacted {
			ce.Redacted = true
			redactionEntries = append(redactionEntries, capsule.RedactionEntry{
				Path:             f.path,
				OriginalSize:     int64(len(f.data)),
				CommitmentSHA256: sumHex,
				Mode:             "redacted",
				Reason:           f.reason,
			})
		} else if f.encrypted {
			ce.Encrypted = true
			ce.EncryptedPath = f.path + ".farix"
			esum := sha256.Sum256(f.encryptedBytes)
			ce.EncryptedSHA256 = hex.EncodeToString(esum[:])
			zipContent[ce.EncryptedPath] = f.encryptedBytes
			redactionEntries = append(redactionEntries, capsule.RedactionEntry{
				Path:             f.path,
				OriginalSize:     int64(len(f.data)),
				CommitmentSHA256: sumHex,
				Mode:             "encrypted",
				EncryptedPath:    ce.EncryptedPath,
				EncryptedSHA256:  ce.EncryptedSHA256,
				Reason:           f.reason,
			})
		} else {
			zipContent[f.path] = f.data
		}
		manifestEntries = append(manifestEntries, ce)
	}

	if len(redactionEntries) > 0 {
		rf := capsule.RedactionsFile{
			Schema:  capsule.RedactionsSchema,
			Mode:    redactionsMode,
			Entries: redactionEntries,
		}
		rfBytes, err := json.Marshal(rf)
		if err != nil {
			t.Fatal(err)
		}
		rfSum := sha256.Sum256(rfBytes)
		zipContent["disclosure/redactions.json"] = rfBytes
		manifestEntries = append(manifestEntries, CapsuleEntry{
			Path:           "disclosure/redactions.json",
			SHA256:         hex.EncodeToString(rfSum[:]),
			Size:           int64(len(rfBytes)),
			MediaType:      "application/json",
			Classification: "public",
		})
	}

	slices.SortFunc(manifestEntries, func(a, b CapsuleEntry) int {
		return strings.Compare(a.Path, b.Path)
	})

	m := CapsuleManifest{
		Schema:             capsule.CapsuleSchema,
		CapsuleID:          "cap-test-001",
		CreatedAtUTC:       created.UTC().Format(time.RFC3339Nano),
		DisclosureMode:     disclosureMode,
		SourceRevision:     sourceRev,
		RecipeDigest:       recipeDigest,
		Method:             method,
		MethodPolicySHA256: methodPolicySHA,
		QuorumPolicySHA256: quorumPolicySHA,
		Verdict:            verdict,
		ReportSchema:       reportSchema,
		TreeSHA256:         capsule.ComputeTreeSHA256(manifestEntries),
		Entries:            manifestEntries,
	}
	if !manifestExpires.IsZero() {
		m.ExpiresAtUTC = manifestExpires.UTC().Format(time.RFC3339Nano)
	}
	manifestBytes, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sealBytes := buildTestFaris(t, signer, manifestBytes, created, sealExpires, detachedSeal)
	zipContent["manifest.json"] = manifestBytes
	zipContent["seal.faris"] = sealBytes

	return packDeterministicZIP(t, zipContent), manifestBytes
}

func packDeterministicZIP(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	fixedTime := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, name := range names {
		fh := &zip.FileHeader{
			Name:     name,
			Method:   zip.Store,
			Modified: fixedTime,
		}
		fh.SetMode(0o644)
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestVerifyCapsuleWitnessFullRedactedEncryptedAndNegative(t *testing.T) {
	now := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	owner := newTestBuilder(t, tessera.RoleOwner, "op-1", "host-1", "")
	w1 := newTestBuilder(t, tessera.RoleWitness, "op-2", "host-2", "")
	revoker := newTestBuilder(t, tessera.RoleWitness, "op-rev", "host-rev", "")
	cfg, err := tessera.NewQuorumConfig(2, 2, 2, owner.pin, w1.pin)
	if err != nil {
		t.Fatal(err)
	}
	_, cfgPin, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	in := QuorumInputs{
		Source:             strings.Repeat("a", 64),
		Recipe:             strings.Repeat("b", 64),
		Method:             MethodStructural,
		MethodPolicySHA256: strings.Repeat("c", 64),
	}

	artifactBytes := []byte("secret-artifact-bytes")
	artifactDigest := shaHex(string(artifactBytes))
	comparisonBytes, _ := json.Marshal(map[string]any{
		"schema":                 "speculum/quorum-report/v1",
		"verdict":                VerdictReproduced,
		"method":                 MethodStructural,
		"method_policy_sha256":   in.MethodPolicySHA256,
		"source_revision":        in.Source,
		"recipe_digest":          in.Recipe,
		"agreed_artifact_sha256": artifactDigest,
	})

	// 1. Valid redacted capsule with detached seal.faris and bound capsule_manifest_digest.
	capZip, manifestBytes := buildTestCapsule(
		t,
		owner.id,
		now,
		now.Add(12*time.Hour),
		now.Add(12*time.Hour),
		"redacted",
		"public_metadata",
		VerdictReproduced,
		"speculum/quorum-report/v1",
		in.Source,
		in.Recipe,
		in.Method,
		in.MethodPolicySHA256,
		cfgPin,
		[]testCapsuleFile{
			{
				path:           "verdict/comparison.json",
				data:           comparisonBytes,
				mediaType:      "application/json",
				classification: "public",
			},
			{
				path:           "artifacts/build.bin",
				data:           artifactBytes,
				mediaType:      "application/octet-stream",
				classification: "redacted",
				redacted:       true,
				reason:         "proprietary binary redacted",
			},
		},
		true,
	)
	manifestDigest := shaHex(string(manifestBytes))

	pkt, err := IssueQuorumRequest(QuorumIssueOptions{
		Config:                cfg,
		Inputs:                in,
		Key:                   owner.id,
		CapsuleManifestDigest: manifestDigest,
		Now:                   now,
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := OpenQuorumWithOptions(cfg, in, pkt, QuorumOpenOptions{
		CapsuleManifestDigest: manifestDigest,
		Now:                   now,
	})
	if err != nil {
		t.Fatal(err)
	}

	res := job.VerifyCapsuleWitness(CapsuleWitnessOptions{
		CapsuleBytes:        capZip,
		SealerKey:           owner.pub,
		ExpectedArtifactSHA: artifactDigest,
		Now:                 now.Add(time.Minute),
	})
	if res.Verdict != VerdictReproduced || res.RedactedCount != 1 || res.ManifestSHA256 != manifestDigest {
		t.Fatalf("expected reproduced redacted capsule, got %+v", res)
	}

	// 2. Valid encrypted (.farix) capsule using real farifile.Encrypt.
	farixBytes, err := farifile.Encrypt(owner.id, []nex.Public{w1.pub}, artifactBytes, farifile.EncryptOptions{
		ContentKind:  farifile.ContentKindRaw,
		CreatedAtUTC: now,
		ExpiresAtUTC: now.Add(12 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	encZip, encManifestBytes := buildTestCapsule(
		t,
		owner.id,
		now,
		now.Add(12*time.Hour),
		now.Add(12*time.Hour),
		"encrypted",
		"encrypted_recipients",
		VerdictReproduced,
		"speculum/quorum-report/v1",
		in.Source,
		in.Recipe,
		in.Method,
		in.MethodPolicySHA256,
		cfgPin,
		[]testCapsuleFile{
			{
				path:           "verdict/comparison.json",
				data:           comparisonBytes,
				mediaType:      "application/json",
				classification: "public",
			},
			{
				path:           "artifacts/build.bin",
				data:           artifactBytes,
				mediaType:      "application/octet-stream",
				classification: "restricted",
				encrypted:      true,
				encryptedBytes: farixBytes,
				reason:         "encrypted for witnesses",
			},
		},
		false,
	)
	encManifestDigest := shaHex(string(encManifestBytes))
	pktEnc, _ := IssueQuorumRequest(QuorumIssueOptions{
		Config:                cfg,
		Inputs:                in,
		Key:                   owner.id,
		CapsuleManifestDigest: encManifestDigest,
		Now:                   now,
	})
	jobEnc, _ := OpenQuorumWithOptions(cfg, in, pktEnc, QuorumOpenOptions{
		CapsuleManifestDigest: encManifestDigest,
		Now:                   now,
	})
	encRes := jobEnc.VerifyCapsuleWitness(CapsuleWitnessOptions{
		CapsuleBytes: encZip,
		SealerKey:    owner.pub,
		Now:          now.Add(time.Minute),
	})
	if encRes.Verdict != VerdictReproduced || encRes.EncryptedCount != 1 {
		t.Fatalf("expected reproduced encrypted capsule, got %+v", encRes)
	}

	// 3. Capsule expiration and staleness.
	expRes := job.VerifyCapsuleWitness(CapsuleWitnessOptions{
		CapsuleBytes: capZip,
		SealerKey:    owner.pub,
		Now:          now.Add(12 * time.Hour),
	})
	if expRes.Verdict != VerdictExpired {
		t.Fatalf("expected expired capsule, got %+v", expRes)
	}
	staleRes := job.VerifyCapsuleWitness(CapsuleWitnessOptions{
		CapsuleBytes: capZip,
		SealerKey:    owner.pub,
		StaleReason:  "superseded by newer commit",
		Now:          now.Add(time.Minute),
	})
	if staleRes.Verdict != VerdictStale {
		t.Fatalf("expected stale capsule, got %+v", staleRes)
	}

	// 4. Embedded revocation inside capsule.
	capDigest := shaHex(string(capZip))
	revRec, err := SignRevocation(revoker.id, "capsule_sha256", capDigest, "leaked artifact", now, now)
	if err != nil {
		t.Fatal(err)
	}
	revBytes, _ := json.Marshal(revRec)
	revZip, revManifest := buildTestCapsule(
		t,
		owner.id,
		now,
		now.Add(12*time.Hour),
		now.Add(12*time.Hour),
		"full",
		"",
		VerdictReproduced,
		"speculum/quorum-report/v1",
		in.Source,
		in.Recipe,
		in.Method,
		in.MethodPolicySHA256,
		cfgPin,
		[]testCapsuleFile{
			{
				path:           "verdict/comparison.json",
				data:           comparisonBytes,
				mediaType:      "application/json",
				classification: "public",
			},
			{
				path:           "revocations/rev-1.json",
				data:           revBytes,
				mediaType:      "application/json",
				classification: "public",
			},
		},
		true,
	)
	pktRev, _ := IssueQuorumRequest(QuorumIssueOptions{
		Config:                cfg,
		Inputs:                in,
		Key:                   owner.id,
		CapsuleManifestDigest: shaHex(string(revManifest)),
		Now:                   now,
	})
	jobRev, _ := OpenQuorumWithOptions(cfg, in, pktRev, QuorumOpenOptions{
		CapsuleManifestDigest: shaHex(string(revManifest)),
		Now:                   now,
	})
	revTargetManifest, _ := SignRevocation(revoker.id, "capsule_sha256", shaHex(string(revManifest)), "manifest revoked", now, now)
	revRes := jobRev.VerifyCapsuleWitness(CapsuleWitnessOptions{
		CapsuleBytes:   revZip,
		SealerKey:      owner.pub,
		Revocations:    []RevocationRecord{revTargetManifest},
		RevocationKeys: []nex.Public{revoker.pub},
		Now:            now.Add(time.Minute),
	})
	if revRes.Verdict != VerdictRevoked {
		t.Fatalf("expected revoked capsule, got %+v", revRes)
	}
	untrustedRevRes := jobRev.VerifyCapsuleWitness(CapsuleWitnessOptions{
		CapsuleBytes: revZip,
		SealerKey:    owner.pub,
		Now:          now.Add(time.Minute),
	})
	if untrustedRevRes.Verdict != VerdictUnverifiable {
		t.Fatalf("expected unverifiable when embedded revocation lacks pinned key, got %+v", untrustedRevRes)
	}

	// 5. Negative security checks: wrong sealer key, undeclared ZIP entry, zip path traversal, manifest digest mismatch.
	wrongKeyRes := job.VerifyCapsuleWitness(CapsuleWitnessOptions{
		CapsuleBytes: capZip,
		SealerKey:    w1.pub,
		Now:          now.Add(time.Minute),
	})
	if wrongKeyRes.Verdict != VerdictUnverifiable {
		t.Fatalf("expected unverifiable for wrong sealer key, got %+v", wrongKeyRes)
	}

	extraMap := map[string][]byte{
		"manifest.json": manifestBytes,
		"seal.faris":    buildTestFaris(t, owner.id, manifestBytes, now, now.Add(12*time.Hour), true),
		"sneaky.txt":    []byte("undeclared"),
	}
	extraZip := packDeterministicZIP(t, extraMap)
	if r := job.VerifyCapsuleWitness(CapsuleWitnessOptions{CapsuleBytes: extraZip, SealerKey: owner.pub, Now: now.Add(time.Minute)}); r.Verdict != VerdictUnverifiable {
		t.Fatalf("expected unverifiable for undeclared zip file, got %+v", r)
	}

	travZip := packDeterministicZIP(t, map[string][]byte{
		"../evil":       []byte("x"),
		"manifest.json": manifestBytes,
	})
	if r := job.VerifyCapsuleWitness(CapsuleWitnessOptions{CapsuleBytes: travZip, SealerKey: owner.pub, Now: now.Add(time.Minute)}); r.Verdict != VerdictUnverifiable {
		t.Fatalf("expected unverifiable for path traversal zip, got %+v", r)
	}

	if r := jobEnc.VerifyCapsuleWitness(CapsuleWitnessOptions{CapsuleBytes: capZip, SealerKey: owner.pub, Now: now.Add(time.Minute)}); r.Verdict != VerdictUnverifiable {
		t.Fatalf("expected unverifiable on capsule_manifest_digest mismatch, got %+v", r)
	}
}
