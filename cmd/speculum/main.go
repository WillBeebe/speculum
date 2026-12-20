package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
	"github.com/WillBeebe/speculum/method"
)

const (
	exitOK             = 0
	exitError          = 1
	exitSignedMismatch = 2
	exitAttention      = 3
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return emitError(stdout, "Missing subcommand. Run 'speculum help' for usage.", map[string]any{
			"usage": "speculum <demo|keygen|digest|attest|verify|compare|pack|seal|inspect|witness|disclose|reproduce-handoff|pair|challenge|report-sign|report-verify|help>",
		})
	}

	switch args[0] {
	case "help", "-h", "--help":
		writeUsage(stdout)
		return exitOK
	case "demo":
		return runDemo(args[1:], stdout)
	case "keygen":
		return runKeygen(args[1:], stdout)
	case "digest":
		return runDigest(args[1:], stdout)
	case "attest":
		return runAttest(args[1:], stdout)
	case "verify":
		return runVerify(args[1:], stdout)
	case "compare":
		return runCompare(args[1:], stdout)
	case "pack":
		return runPack(args[1:], stdout)
	case "seal":
		return runSeal(args[1:], stdout)
	case "inspect":
		return runInspect(args[1:], stdout)
	case "witness":
		return runWitness(args[1:], stdout)
	case "disclose":
		return runDisclose(args[1:], stdout)
	case "reproduce-handoff":
		return runReproduceHandoff(args[1:], stdout)
	case "pair":
		return runPair(args[1:], stdout)
	case "challenge":
		return runChallenge(args[1:], stdout)
	case "report-sign":
		return runReportSign(args[1:], stdout)
	case "report-verify":
		return runReportVerify(args[1:], stdout)
	default:
		return emitError(stdout, fmt.Sprintf("Unknown subcommand %q. Run 'speculum help' for usage.", args[0]), map[string]any{
			"subcommand": args[0],
		})
	}
}

func runDemo(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid demo flags: %v", err), map[string]any{"command": "demo"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "demo accepts no positional arguments.", map[string]any{"command": "demo"})
	}

	res, err := speculum.RunDemo()
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Speculum demo failed: %v", err), map[string]any{"command": "demo"})
	}

	summary := fmt.Sprintf(
		"Verified independent reproduction (%s), separated signed mismatch (offset %d) from unverifiable inputs, and passed %d/%d negative checks offline.",
		res.Reproduced.ArtifactSHA256A[:12],
		*res.SignedMismatch.FirstDiffOffset,
		len(res.NegativeChecks),
		len(res.NegativeChecks),
	)
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: summary,
		Result:  res,
	}, false, exitOK)
}

func runKeygen(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	outPrivate := fs.String("out-private", "", "Output path for private identity JSON (0600)")
	outPublic := fs.String("out-public", "", "Output path for pinned public key JSON (0644)")
	label := fs.String("label", "", "Optional builder label")
	force := fs.Bool("force", false, "Overwrite existing key files")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid keygen flags: %v", err), map[string]any{"command": "keygen"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "keygen accepts no positional arguments.", map[string]any{"command": "keygen"})
	}
	if err := rejectBlankExplicitFlags(fs, "out-private", "out-public", "label"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "keygen"})
	}
	if strings.TrimSpace(*outPrivate) == "" || strings.TrimSpace(*outPublic) == "" {
		return emitError(stdout, "keygen requires both --out-private and --out-public.", map[string]any{"command": "keygen"})
	}

	priv, pub, err := speculum.GenerateKeyPair(*label, time.Now().UTC())
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to generate keypair: %v", err), map[string]any{"command": "keygen"})
	}
	if err := speculum.WriteKeyPair(*outPrivate, *outPublic, priv, pub, *force); err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to write keypair: %v", err), map[string]any{
			"command":     "keygen",
			"out_private": *outPrivate,
			"out_public":  *outPublic,
		})
	}

	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Generated Nexum v3.3.0 Ed25519 identity %s and wrote pinned public key.", pub.PublicID[:12]),
		Result: map[string]any{
			"command":        "keygen",
			"label":          pub.Label,
			"public_id":      pub.PublicID,
			"ed25519_sha256": pub.Ed25519SHA256,
			"private_path":   *outPrivate,
			"public_path":    *outPublic,
			"created_at_utc": pub.CreatedAtUTC,
		},
	}, *pretty, exitOK)
}

func runDigest(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("digest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	filePath := fs.String("file", "", "Path to local regular file to hash")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid digest flags: %v", err), map[string]any{"command": "digest"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "digest accepts no positional arguments.", map[string]any{"command": "digest"})
	}
	if err := rejectBlankExplicitFlags(fs, "file"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "digest"})
	}
	if strings.TrimSpace(*filePath) == "" {
		return emitError(stdout, "digest requires --file.", map[string]any{"command": "digest"})
	}

	fd, err := speculum.HashFile(*filePath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to hash file: %v", err), map[string]any{
			"command": "digest",
			"file":    *filePath,
		})
	}

	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Computed SHA-256 %s (%d bytes) for %s.", fd.SHA256[:12], fd.Size, filepath.Base(*filePath)),
		Result: map[string]any{
			"command": "digest",
			"file":    *filePath,
			"sha256":  fd.SHA256,
			"size":    fd.Size,
		},
	}, *pretty, exitOK)
}

func runAttest(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("attest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	keyPath := fs.String("key", "", "Path to builder private key JSON")
	artifactPath := fs.String("artifact", "", "Path to local built artifact file")
	artifactName := fs.String("artifact-name", "", "Optional logical artifact name (defaults to basename)")
	sourceRev := fs.String("source-revision", "", "Exact source revision identifier (e.g. git commit SHA)")
	recipeDigest := fs.String("recipe-digest", "", "64-char lowercase hex SHA-256 digest of build recipe")
	recipeFile := fs.String("recipe-file", "", "Path to local build recipe file to hash (mutually exclusive with --recipe-digest)")
	recipeNote := fs.String("recipe-note", "", "Optional human-readable build recipe note")
	builderLabel := fs.String("builder", "", "Optional builder label (defaults to key label)")
	methodKind := fs.String("method", "", "Optional verification method kind (byte|structural|behavioral|numerical|statistical|environment|provenance)")
	methodPolicyPath := fs.String("method-policy", "", "Optional path to speculum/method-policy/v1 JSON (emits extended attestation)")
	methodEvidencePath := fs.String("method-evidence", "", "Optional path to mode-specific MethodEvidence JSON (emits extended attestation)")
	operatorID := fs.String("operator-id", "", "Optional explicit operator identifier (emits extended attestation)")
	hostID := fs.String("host-id", "", "Optional explicit host identifier (emits extended attestation)")
	isolationDomain := fs.String("isolation-domain", "", "Optional isolation domain (emits extended attestation)")
	expiresIn := fs.String("expires-in", "", "Optional attestation validity duration (e.g. 720h; emits extended attestation)")
	expiresAt := fs.String("expires-at", "", "Optional RFC3339Nano UTC expiry timestamp (emits extended attestation)")
	outPath := fs.String("out", "", "Output path for signed attestation JSON")
	force := fs.Bool("force", false, "Overwrite existing attestation file")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid attest flags: %v", err), map[string]any{"command": "attest"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "attest accepts no positional arguments.", map[string]any{"command": "attest"})
	}
	if err := rejectBlankExplicitFlags(fs, "key", "artifact", "artifact-name", "source-revision", "recipe-digest", "recipe-file", "recipe-note", "builder", "method", "method-policy", "method-evidence", "operator-id", "host-id", "isolation-domain", "expires-in", "expires-at", "out"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "attest"})
	}
	if strings.TrimSpace(*outPath) == "" {
		return emitError(stdout, "attest requires --out.", map[string]any{"command": "attest"})
	}

	kf, err := speculum.LoadPrivateKey(*keyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load private key: %v", err), map[string]any{
			"command": "attest",
			"key":     *keyPath,
		})
	}

	label := *builderLabel
	if label == "" {
		label = kf.Label
	}

	isExtended := *methodKind != "" || *methodPolicyPath != "" || *methodEvidencePath != "" ||
		*operatorID != "" || *hostID != "" || *isolationDomain != "" ||
		*expiresIn != "" || *expiresAt != ""
	if isExtended {
		now := time.Now().UTC()
		mp := method.DefaultBytePolicy()
		if *methodPolicyPath != "" {
			if *methodKind != "" {
				return emitError(stdout, "specify either --method or --method-policy, not both.", map[string]any{"command": "attest"})
			}
			mp, err = loadMethodPolicyFile(*methodPolicyPath)
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Failed to load method policy: %v", err), map[string]any{"command": "attest"})
			}
		} else if *methodKind != "" {
			mp, err = (speculum.MethodPolicy{
				Schema: speculum.MethodPolicySchema,
				Method: speculum.MethodKind(*methodKind),
			}).Canonical()
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Invalid --method %q: %v", *methodKind, err), map[string]any{"command": "attest"})
			}
		}
		var ev *speculum.MethodEvidence
		if *methodEvidencePath != "" {
			ev, err = loadMethodEvidenceFile(*methodEvidencePath)
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Failed to load method evidence: %v", err), map[string]any{"command": "attest"})
			}
		}
		expires, err := parseOptionalExpiry(*expiresIn, *expiresAt, now)
		if err != nil {
			return emitError(stdout, err.Error(), map[string]any{"command": "attest"})
		}
		extEnv, err := speculum.AttestExtended(speculum.ExtendedAttestOptions{
			Identity:        kf.Identity,
			ArtifactPath:    *artifactPath,
			ArtifactName:    *artifactName,
			SourceRevision:  *sourceRev,
			RecipeDigest:    *recipeDigest,
			RecipeFile:      *recipeFile,
			RecipeNote:      *recipeNote,
			BuilderLabel:    label,
			MethodPolicy:    &mp,
			OperatorID:      *operatorID,
			HostID:          *hostID,
			IsolationDomain: *isolationDomain,
			ExpiresAtUTC:    expires,
			MethodEvidence:  ev,
			Now:             now,
		})
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to create extended attestation: %v", err), map[string]any{"command": "attest"})
		}
		if err := writeJSONFile(*outPath, extEnv, *pretty, *force); err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to write extended attestation: %v", err), map[string]any{"command": "attest", "out": *outPath})
		}
		pktHash, _ := extEnv.Proof.TryPacketHash()
		return emitReport(stdout, speculum.AgentReport{
			Schema:  speculum.AgentReportSchema,
			Project: speculum.ProjectName,
			Status:  speculum.StatusOK,
			Summary: fmt.Sprintf("Signed extended attestation (%s) for %s (%s, %d bytes) by %s.", extEnv.Payload.Method, extEnv.Payload.ArtifactName, extEnv.Payload.ArtifactSHA256[:12], extEnv.Payload.ArtifactSize, extEnv.Payload.SignerID[:12]),
			Result: map[string]any{
				"command":              "attest",
				"schema":               extEnv.Schema,
				"out":                  *outPath,
				"artifact_name":        extEnv.Payload.ArtifactName,
				"artifact_sha256":      extEnv.Payload.ArtifactSHA256,
				"artifact_size":        extEnv.Payload.ArtifactSize,
				"source_revision":      extEnv.Payload.SourceRevision,
				"recipe_digest":        extEnv.Payload.RecipeDigest,
				"method":               extEnv.Payload.Method,
				"method_policy_sha256": extEnv.Payload.MethodPolicySHA256,
				"operator_id":          extEnv.Payload.OperatorID,
				"host_id":              extEnv.Payload.HostID,
				"isolation_domain":     extEnv.Payload.IsolationDomain,
				"signer_id":            extEnv.Payload.SignerID,
				"packet_hash":          pktHash,
				"created_at_utc":       extEnv.Payload.CreatedAtUTC,
				"expires_at_utc":       extEnv.Payload.ExpiresAtUTC,
			},
		}, *pretty, exitOK)
	}

	env, err := speculum.AttestFile(speculum.AttestOptions{
		Identity:       kf.Identity,
		ArtifactPath:   *artifactPath,
		ArtifactName:   *artifactName,
		SourceRevision: *sourceRev,
		RecipeDigest:   *recipeDigest,
		RecipeFile:     *recipeFile,
		RecipeNote:     *recipeNote,
		BuilderLabel:   label,
		Now:            time.Now().UTC(),
	})
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to create attestation: %v", err), map[string]any{
			"command": "attest",
		})
	}

	if err := speculum.WriteAttestation(*outPath, env, *force); err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to write attestation: %v", err), map[string]any{
			"command": "attest",
			"out":     *outPath,
		})
	}

	pktHash, _ := env.Proof.TryPacketHash()
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Signed attestation for %s (%s, %d bytes) by %s.", env.Payload.ArtifactName, env.Payload.ArtifactSHA256[:12], env.Payload.ArtifactSize, env.Payload.SignerID[:12]),
		Result: map[string]any{
			"command":         "attest",
			"out":             *outPath,
			"artifact_name":   env.Payload.ArtifactName,
			"artifact_sha256": env.Payload.ArtifactSHA256,
			"artifact_size":   env.Payload.ArtifactSize,
			"source_revision": env.Payload.SourceRevision,
			"recipe_digest":   env.Payload.RecipeDigest,
			"signer_id":       env.Payload.SignerID,
			"packet_hash":     pktHash,
			"created_at_utc":  env.Payload.CreatedAtUTC,
		},
	}, *pretty, exitOK)
}

func runVerify(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	attPath := fs.String("attestation", "", "Path to signed attestation JSON (v1 or extended)")
	capPath := fs.String("capsule", "", "Path to sealed .speculum capsule")
	var keyPaths stringSliceFlag
	var revPaths stringSliceFlag
	var revKeyPaths stringSliceFlag
	fs.Var(&keyPaths, "key", "Path to separately pinned public key JSON (repeatable for --capsule)")
	fs.Var(&revPaths, "revocation", "Optional repeatable signed revocation JSON")
	fs.Var(&revKeyPaths, "revocation-key", "Optional repeatable pinned revocation issuer public key JSON")
	artifactPath := fs.String("artifact", "", "Optional path to local artifact file to check against attestation")
	expectSource := fs.String("expect-source", "", "Optional expected source revision")
	expectRecipeDigest := fs.String("expect-recipe-digest", "", "Optional expected 64-char lowercase hex recipe digest")
	expectRecipeFile := fs.String("expect-recipe-file", "", "Optional expected build recipe file")
	expectMethod := fs.String("expect-method", "", "Optional expected verification method kind")
	expectMethodPolicySHA := fs.String("expect-method-policy-sha256", "", "Optional expected method policy SHA-256")
	maxAgeStr := fs.String("max-age", "", "Optional maximum age duration (e.g. 24h)")
	staleReason := fs.String("stale-reason", "", "Optional staleness invalidation reason")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid verify flags: %v", err), map[string]any{"command": "verify"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "verify accepts no positional arguments.", map[string]any{"command": "verify"})
	}
	if err := rejectBlankExplicitFlags(fs, "attestation", "capsule", "artifact", "expect-source", "expect-recipe-digest", "expect-recipe-file", "expect-method", "expect-method-policy-sha256", "max-age", "stale-reason"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "verify"})
	}

	if *capPath != "" && *attPath != "" {
		return emitError(stdout, "verify accepts either --capsule or --attestation, not both.", map[string]any{"command": "verify"})
	}
	if *capPath != "" {
		return runVerifyCapsule(
			*capPath, keyPaths, revPaths, revKeyPaths,
			*expectMethod, *expectMethodPolicySHA, *expectSource, *expectRecipeDigest, *expectRecipeFile,
			*maxAgeStr, *staleReason, *pretty, stdout,
		)
	}
	if len(keyPaths) > 1 {
		return emitError(stdout, "verify --attestation accepts at most one --key.", map[string]any{"command": "verify"})
	}
	singleKey := ""
	if len(keyPaths) == 1 {
		singleKey = keyPaths[0]
	}

	// Auto-detect extended attestation envelopes without disturbing classic v1 flow.
	if *attPath != "" {
		if raw, err := capsule.ReadFileSafe(*attPath, maxCLIJSONBytes); err == nil {
			var probe struct {
				Schema string `json:"schema"`
			}
			if json.Unmarshal(raw, &probe) == nil && probe.Schema == speculum.ExtendedAttestationEnvelopeSchema {
				return runVerifyExtendedAttestation(
					*attPath, singleKey, *artifactPath, *expectSource, *expectRecipeDigest, *expectRecipeFile,
					*expectMethod, *expectMethodPolicySHA, *maxAgeStr, *staleReason,
					revPaths, revKeyPaths, *pretty, stdout,
				)
			}
		}
	}

	rep := speculum.VerifySingleFile(speculum.VerifySingleOptions{
		AttestationPath:        *attPath,
		KeyPath:                singleKey,
		ArtifactPath:           *artifactPath,
		ExpectedSourceRevision: *expectSource,
		ExpectedRecipeDigest:   *expectRecipeDigest,
		ExpectedRecipeFile:     *expectRecipeFile,
	})
	if !rep.Verified {
		msg := "Attestation verification failed."
		if len(rep.Issues) > 0 {
			msg = fmt.Sprintf("Attestation verification failed (%s): %s", rep.Issues[0].Code, rep.Issues[0].Detail)
		}
		return emitReport(stdout, speculum.AgentReport{
			Schema:  speculum.AgentReportSchema,
			Project: speculum.ProjectName,
			Status:  speculum.StatusError,
			Summary: msg,
			Result:  rep,
		}, *pretty, exitError)
	}

	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Verified attestation for %s (%s) signed by pinned key %s.", rep.Attestation.ArtifactName, rep.Attestation.ArtifactSHA256[:12], rep.Attestation.SignerID[:12]),
		Result:  rep,
	}, *pretty, exitOK)
}

func hasAnyFlag(args []string, names ...string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		for _, name := range names {
			if a == "--"+name || a == "-"+name || strings.HasPrefix(a, "--"+name+"=") || strings.HasPrefix(a, "-"+name+"=") {
				return true
			}
		}
	}
	return false
}

func runCompare(args []string, stdout io.Writer) int {
	if hasAnyFlag(args, "quorum-policy", "submission", "attestation", "artifact-for") {
		return runCompareQuorum(args, stdout)
	}
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	attA := fs.String("attestation-a", "", "Path to builder A signed attestation JSON")
	keyA := fs.String("key-a", "", "Path to separately pinned public key JSON for builder A")
	attB := fs.String("attestation-b", "", "Path to builder B signed attestation JSON")
	keyB := fs.String("key-b", "", "Path to separately pinned public key JSON for builder B")
	artifactA := fs.String("artifact-a", "", "Optional path to local artifact built by builder A")
	artifactB := fs.String("artifact-b", "", "Optional path to local artifact built by builder B")
	sharedArtifact := fs.String("artifact", "", "Optional single local artifact to check against both attestations")
	requireFiles := fs.Bool("require-files", false, "Require actual local artifact files to be supplied and verified")
	expectSource := fs.String("expect-source", "", "Optional expected source revision pinned by verifier")
	expectRecipeDigest := fs.String("expect-recipe-digest", "", "Optional expected 64-char lowercase hex recipe digest")
	expectRecipeFile := fs.String("expect-recipe-file", "", "Optional expected build recipe file")
	outPath := fs.String("out", "", "Optional path to write the agent-report/v1 JSON output")
	force := fs.Bool("force", false, "Overwrite --out if it already exists")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid compare flags: %v", err), map[string]any{"command": "compare"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "compare accepts no positional arguments.", map[string]any{"command": "compare"})
	}
	if err := rejectBlankExplicitFlags(fs, "attestation-a", "key-a", "attestation-b", "key-b", "artifact-a", "artifact-b", "artifact", "expect-source", "expect-recipe-digest", "expect-recipe-file", "out"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "compare"})
	}

	comp := speculum.CompareFiles(speculum.CompareFilesOptions{
		AttestationPathA:       *attA,
		KeyPathA:               *keyA,
		AttestationPathB:       *attB,
		KeyPathB:               *keyB,
		ArtifactPathA:          *artifactA,
		ArtifactPathB:          *artifactB,
		SharedArtifactPath:     *sharedArtifact,
		RequireFiles:           *requireFiles,
		ExpectedSourceRevision: *expectSource,
		ExpectedRecipeDigest:   *expectRecipeDigest,
		ExpectedRecipeFile:     *expectRecipeFile,
	})

	report := speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  comp.Status,
		Summary: comp.Summary,
		Result:  comp,
	}

	if strings.TrimSpace(*outPath) != "" {
		if err := writeReportFile(*outPath, report, *pretty, *force); err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to write report output: %v", err), map[string]any{
				"command": "compare",
				"out":     *outPath,
			})
		}
	}

	code := exitError
	switch comp.Verdict {
	case speculum.VerdictReproduced:
		code = exitOK
	case speculum.VerdictSignedMismatch:
		code = exitSignedMismatch
	default:
		code = exitError
	}
	return emitReport(stdout, report, *pretty, code)
}

func emitError(stdout io.Writer, summary string, result any) int {
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusError,
		Summary: summary,
		Result:  result,
	}, false, exitError)
}

func emitReport(w io.Writer, report speculum.AgentReport, pretty bool, exitCode int) int {
	var data []byte
	var err error
	if pretty {
		data, err = json.MarshalIndent(report, "", "  ")
	} else {
		data, err = json.Marshal(report)
	}
	if err != nil {
		fmt.Fprintf(w, "{\"schema\":%q,\"project\":%q,\"status\":\"error\",\"summary\":\"failed to encode JSON report\",\"result\":{}}\n", speculum.AgentReportSchema, speculum.ProjectName)
		return exitError
	}
	data = append(data, '\n')
	_, _ = w.Write(data)
	return exitCode
}

func rejectBlankExplicitFlags(fs *flag.FlagSet, names ...string) error {
	want := make(map[string]struct{}, len(names))
	for _, n := range names {
		want[n] = struct{}{}
	}
	var blankErr error
	fs.Visit(func(f *flag.Flag) {
		if blankErr != nil {
			return
		}
		if _, ok := want[f.Name]; !ok {
			return
		}
		if strings.TrimSpace(f.Value.String()) == "" {
			blankErr = fmt.Errorf("flag --%s must not be empty or whitespace", f.Name)
		}
	})
	return blankErr
}

func writeReportFile(path string, report speculum.AgentReport, pretty, force bool) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing to write through symlink: %s", speculum.ErrInvalidInput, path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: output path is not a regular file: %s", speculum.ErrInvalidInput, path)
		}
		if !force {
			return fmt.Errorf("%w: %s", speculum.ErrFileExists, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	var data []byte
	var err error
	if pretty {
		data, err = json.MarshalIndent(report, "", "  ")
	} else {
		data, err = json.Marshal(report)
	}
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%w: %s", speculum.ErrFileExists, path)
			}
			return err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(path)
			return err
		}
		return f.Close()
	}
	tmp, err := os.CreateTemp(dir, ".speculum-report-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeUsage(w io.Writer) {
	fmt.Fprintln(w, `speculum - independent build reproduction attestations, capsules, and verification

Usage:
  speculum demo
  speculum keygen  --out-private <priv.json> --out-public <pub.json> [--label <name>] [--force] [--pretty]
  speculum digest  --file <path> [--pretty]
  speculum attest  --key <priv.json> --artifact <file> --source-revision <rev>
                   (--recipe-digest <sha256> | --recipe-file <path>) --out <att.json>
                   [--artifact-name <name>] [--builder <label>] [--recipe-note <note>]
                   [--method <kind> | --method-policy <policy.json>] [--method-evidence <ev.json>]
                   [--operator-id <id>] [--host-id <id>] [--isolation-domain <dom>]
                   [--expires-in <dur> | --expires-at <rfc3339>] [--force] [--pretty]
  speculum verify  (--attestation <att.json> | --capsule <bundle.speculum>) --key <pub.json>
                   [--artifact <file>] [--expect-source <rev>]
                   [--expect-recipe-digest <sha256> | --expect-recipe-file <path>]
                   [--expect-method <kind>] [--expect-method-policy-sha256 <sha256>]
                   [--revocation <rev.json> --revocation-key <pub.json>]
                   [--max-age <dur>] [--stale-reason <reason>] [--pretty]
  speculum compare --attestation-a <a.json> --key-a <pub-a.json>
                   --attestation-b <b.json> --key-b <pub-b.json>
                   [--artifact-a <file-a> --artifact-b <file-b> | --artifact <file>]
                   [--require-files] [--expect-source <rev>]
                   [--expect-recipe-digest <sha256> | --expect-recipe-file <path>]
                   [--out <report.json>] [--force] [--pretty]
  speculum compare --quorum-policy <quorum.json> [--method-policy <method.json>]
                   (--submission <id>=<att.json> | --attestation <att.json>)...
                   [--artifact-for <id>=<file>]... [--require-files]
                   [--revocation <rev.json> --revocation-key <pub.json>]
                   [--max-age <dur>] [--stale-reason <reason>] [--out <report.json>] [--force] [--pretty]
  speculum pack    --quorum-policy <quorum.json> --attestation <att.json>... --out <bundle.speculum>
                   [--method-policy <method.json>] [--comparison <report.json>]
                   [--artifact <path|name=path>]... [--interop-slsa <file>] [--interop-spdx <file>]
                   [--interop-cyclonedx <file>] [--interop <name=path>]... [--revocation <rev.json>]...
                   [--key <sealer.priv.json> [--detached-seal]] [--expires-in <dur>] [--retention <mode>]
                   [--capsule-id <id>] [--force] [--pretty]
  speculum seal    --capsule <in.speculum> --key <sealer.priv.json> --out <out.speculum>
                   [--detached] [--expires-in <dur> | --expires-at <rfc3339>] [--retention <mode>] [--force] [--pretty]
  speculum inspect (--capsule <bundle.speculum> | --file <path>) [--pretty]
  speculum witness --capsule <bundle.speculum> --sealer-key <pub.json> --key <witness.priv.json>
                   --operator-id <id> --host-id <id> --out <receipt.faris> [--isolation-domain <dom>]
                   [--revocation <rev.json> --revocation-key <pub.json>] [--stale-reason <reason>] [--force] [--pretty]
  speculum witness --verify-receipt <receipt.faris> --witness-key <pub.json>
                   [--capsule <bundle.speculum> | --capsule-sha256 <sha256>] [--pretty]
  speculum disclose --capsule <in.speculum> --source-key <pub.json> --key <sealer.priv.json>
                   --mode <public_metadata|encrypted_recipients|slot_allowlist> --out <child.speculum>
                   [--recipient <pub.json>]... [--allow <path>]... [--encrypt-path <path>]...
                   [--salted] [--reason <text>] [--detached-seal] [--force] [--pretty]
  speculum disclose --open-entry <logical-path> --capsule <bundle.speculum> --sealer-key <pub.json>
                   --recipient-key <priv.json> --out <decrypted-file> [--sender-key <pub.json>] [--force] [--pretty]
  speculum reproduce-handoff --emit (--source-revision <rev> (--recipe-digest <sha256> | --recipe-file <path>) | --capsule <bundle.speculum>)
                   [--method-policy <method.json>] [--lifetime <dur>] [--out <req.json>] [--force] [--pretty]
  speculum reproduce-handoff --ingest --request <req.json> --result <res.json> --key <builder.pub.json> [--pretty]
  speculum pair    <demo|create|verify|rotate|quorum|quorum-verify> [flags]
  speculum challenge <demo|request|inspect|respond|verify|compare|quorum-request|quorum-respond|quorum-compare|capsule-witness> [flags]
  speculum report-sign   --report <report.json> --key <priv.json> --trust-bundle <bundle.json> --root-key <root.pub.json>
                         --domain <dom> --floor-seq <n> --floor-hash <sha256> --scope <scope> --audience <aud> --out-packet <pkt.json>
  speculum report-verify --report <report.json> [--packet <pkt.json> [--proof <timeproof.json>] --trust-bundle <bundle.json>
                         --root-key <root.pub.json> --domain <dom> --floor-seq <n> --floor-hash <sha256> --scope <scope> --audience <aud>]
                         [--time-policy <policy.json> --root-operator <op> --signer-operator <op> --as-of <rfc3339>]
                         [--out-verification <map.json>]

Exit codes:
  0  Success / Verdict "reproduced" (agent-report status "ok")
  1  Error / Verdict "unverifiable", "expired", or "revoked" (agent-report status "error")
  2  Verdict "signed_mismatch" (agent-report status "attention")
  3  Verdict "unavailable", "inconclusive", or "stale" (agent-report status "attention")

Security note:
  speculum never executes build commands or user-supplied binaries.`)
}
