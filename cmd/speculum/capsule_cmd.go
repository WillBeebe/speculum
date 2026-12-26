package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	farifile "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
	"github.com/WillBeebe/speculum/method"
)

func loadComparisonOrQuorumFile(path string) (*speculum.QuorumReport, *speculum.ComparisonReport, error) {
	raw, err := capsule.ReadFileSafe(path, maxCLIJSONBytes)
	if err != nil {
		return nil, nil, err
	}
	var probe struct {
		Schema string          `json:"schema"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, nil, fmt.Errorf("decode comparison %s: %w", path, err)
	}
	target := raw
	if probe.Schema == speculum.AgentReportSchema && len(probe.Result) > 0 {
		target = probe.Result
		var inner struct {
			Schema string `json:"schema"`
		}
		if err := json.Unmarshal(target, &inner); err != nil {
			return nil, nil, fmt.Errorf("decode nested report in %s: %w", path, err)
		}
		probe.Schema = inner.Schema
	}
	switch probe.Schema {
	case speculum.QuorumReportSchema:
		var qr speculum.QuorumReport
		if err := decodeStrictJSONBytes(target, &qr); err != nil {
			return nil, nil, fmt.Errorf("decode quorum report %s: %w", path, err)
		}
		return &qr, nil, nil
	case speculum.ComparisonReportSchema:
		var cr speculum.ComparisonReport
		if err := decodeStrictJSONBytes(target, &cr); err != nil {
			return nil, nil, fmt.Errorf("decode comparison report %s: %w", path, err)
		}
		return nil, &cr, nil
	default:
		return nil, nil, fmt.Errorf("unsupported comparison report schema %q in %s", probe.Schema, path)
	}
}

func runPack(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	outPath := fs.String("out", "", "Output path for packed .speculum capsule")
	capsuleID := fs.String("capsule-id", "", "Optional logical capsule identifier")
	sourceRev := fs.String("source-revision", "", "Source revision identifier (inferred from comparison if omitted)")
	recipeDigest := fs.String("recipe-digest", "", "64-char lowercase hex recipe digest")
	recipeFile := fs.String("recipe-file", "", "Path to build recipe file to hash")
	methodPolicyPath := fs.String("method-policy", "", "Optional path to speculum/method-policy/v1 JSON (defaults to byte)")
	quorumPolicyPath := fs.String("quorum-policy", "", "Path to speculum/quorum-policy/v1 JSON")
	comparisonPath := fs.String("comparison", "", "Optional path to QuorumReport, ComparisonReport, or AgentReport JSON")
	var attPaths stringSliceFlag
	var artSpecs stringSliceFlag
	var interopSpecs stringSliceFlag
	var revPaths stringSliceFlag
	fs.Var(&attPaths, "attestation", "Repeatable signed attestation JSON file")
	fs.Var(&artSpecs, "artifact", "Optional repeatable artifact file (<path> or <name>=<path>)")
	fs.Var(&interopSpecs, "interop", "Optional repeatable interop file (<filename>=<path>)")
	fs.Var(&revPaths, "revocation", "Optional repeatable signed revocation JSON file")
	slsaPath := fs.String("interop-slsa", "", "Optional SLSA v1 provenance JSON file (stored as interop/slsa-v1.json)")
	spdxPath := fs.String("interop-spdx", "", "Optional SPDX SBOM JSON file (stored as interop/spdx-2.3.json)")
	cdxPath := fs.String("interop-cyclonedx", "", "Optional CycloneDX SBOM JSON file (stored as interop/cyclonedx-1.6.json)")
	sealerKeyPath := fs.String("key", "", "Optional sealer private key JSON to immediately sign seal.faris")
	detachedSeal := fs.Bool("detached-seal", false, "Use detached seal.faris when --key is supplied")
	expiresIn := fs.String("expires-in", "", "Optional validity duration (e.g. 720h)")
	expiresAt := fs.String("expires-at", "", "Optional RFC3339Nano UTC expiry timestamp")
	retentionMode := fs.String("retention", "", "Optional retention mode (ephemeral|standard|archival|pinned)")
	force := fs.Bool("force", false, "Overwrite --out if it already exists")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid pack flags: %v", err), map[string]any{"command": "pack"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "pack accepts no positional arguments.", map[string]any{"command": "pack"})
	}
	if err := rejectBlankExplicitFlags(fs, "out", "capsule-id", "source-revision", "recipe-digest", "recipe-file", "method-policy", "quorum-policy", "comparison", "interop-slsa", "interop-spdx", "interop-cyclonedx", "key", "expires-in", "expires-at", "retention"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "pack"})
	}
	if *outPath == "" || *quorumPolicyPath == "" {
		return emitError(stdout, "pack requires --out and --quorum-policy.", map[string]any{"command": "pack"})
	}
	if len(attPaths) == 0 {
		return emitError(stdout, "pack requires at least one --attestation.", map[string]any{"command": "pack"})
	}

	now := time.Now().UTC()
	qp, err := loadQuorumPolicyFile(*quorumPolicyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load quorum policy: %v", err), map[string]any{"command": "pack"})
	}
	mp := method.DefaultBytePolicy()
	if *methodPolicyPath != "" {
		mp, err = loadMethodPolicyFile(*methodPolicyPath)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to load method policy: %v", err), map[string]any{"command": "pack"})
		}
	}

	parsedAtts := make([]parsedAttestationFile, 0, len(attPaths))
	attInputs := make([]capsule.AttestationInput, 0, len(attPaths))
	for _, p := range attPaths {
		pa, err := loadAnyAttestationFile(p)
		if err != nil {
			return emitError(stdout, err.Error(), map[string]any{"command": "pack"})
		}
		parsedAtts = append(parsedAtts, pa)
		attInputs = append(attInputs, capsule.AttestationInput{
			SignerID: pa.SignerID,
			RawJSON:  pa.RawJSON,
		})
	}

	var (
		qRep *speculum.QuorumReport
		cRep *speculum.ComparisonReport
	)
	if *comparisonPath != "" {
		qRep, cRep, err = loadComparisonOrQuorumFile(*comparisonPath)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to load comparison report: %v", err), map[string]any{"command": "pack"})
		}
	} else {
		// Automatically evaluate quorum over supplied attestations when --comparison is omitted.
		builderBySigner := make(map[string]string, len(qp.Builders))
		for _, bp := range qp.Builders {
			builderBySigner[bp.Key.ID()] = bp.BuilderID
		}
		subs := make([]speculum.BuilderSubmission, 0, len(parsedAtts))
		for _, pa := range parsedAtts {
			bid, ok := builderBySigner[pa.SignerID]
			if !ok {
				return emitError(stdout, fmt.Sprintf("Attestation signer %s not found in quorum policy; supply --comparison or matching policy.", pa.SignerID), map[string]any{"command": "pack"})
			}
			subs = append(subs, speculum.BuilderSubmission{
				BuilderID:           bid,
				Attestation:         pa.Classic,
				ExtendedAttestation: pa.Extended,
			})
		}
		evaluated := speculum.EvaluateQuorum(speculum.QuorumOptions{
			Policy:       qp,
			MethodPolicy: mp,
			Submissions:  subs,
			Now:          now,
		})
		qRep = &evaluated
	}

	src := *sourceRev
	if src == "" {
		if qRep != nil && qRep.SourceRevision != "" {
			src = qRep.SourceRevision
		} else if cRep != nil && cRep.SourceRevision != "" {
			src = cRep.SourceRevision
		} else if len(parsedAtts) > 0 {
			src = parsedAtts[0].SourceRev
		}
	}
	recDig, err := resolveRecipeArg(*recipeDigest, *recipeFile)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "pack"})
	}
	if recDig == "" {
		if qRep != nil && qRep.RecipeDigest != "" {
			recDig = qRep.RecipeDigest
		} else if cRep != nil && cRep.RecipeDigest != "" {
			recDig = cRep.RecipeDigest
		} else if len(parsedAtts) > 0 {
			recDig = parsedAtts[0].RecipeDig
		}
	}

	artifacts := make([]capsule.ArtifactInput, 0, len(artSpecs))
	for _, spec := range artSpecs {
		var name, p string
		if strings.Contains(spec, "=") {
			name, p, err = parseKeyValueArg(spec)
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Invalid --artifact: %v", err), map[string]any{"command": "pack"})
			}
		} else {
			p = spec
			name = filepath.Base(p)
		}
		artifacts = append(artifacts, capsule.ArtifactInput{
			Name: name,
			Path: p,
		})
	}

	interopFiles := make(map[string][]byte)
	addInterop := func(filename, path string) error {
		if path == "" {
			return nil
		}
		raw, err := capsule.ReadFileSafe(path, maxCLIJSONBytes)
		if err != nil {
			return fmt.Errorf("read interop file %s: %w", path, err)
		}
		interopFiles[filename] = raw
		return nil
	}
	if err := addInterop("slsa-v1.json", *slsaPath); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "pack"})
	}
	if err := addInterop("spdx-2.3.json", *spdxPath); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "pack"})
	}
	if err := addInterop("cyclonedx-1.6.json", *cdxPath); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "pack"})
	}
	for _, spec := range interopSpecs {
		fname, fpath, err := parseKeyValueArg(spec)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Invalid --interop: %v", err), map[string]any{"command": "pack"})
		}
		if err := addInterop(fname, fpath); err != nil {
			return emitError(stdout, err.Error(), map[string]any{"command": "pack"})
		}
	}

	revs, err := loadRevocations(revPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "pack"})
	}
	expires, err := parseOptionalExpiry(*expiresIn, *expiresAt, now)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "pack"})
	}
	retention, err := parseOptionalRetention(*retentionMode)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "pack"})
	}

	var sealer *nex.Identity
	if *sealerKeyPath != "" {
		kf, err := speculum.LoadPrivateKey(*sealerKeyPath)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to load sealer private key: %v", err), map[string]any{"command": "pack"})
		}
		id := kf.Identity
		sealer = &id
	}

	capBytes, packRes, err := capsule.Pack(capsule.PackOptions{
		CapsuleID:        *capsuleID,
		SourceRevision:   src,
		RecipeDigest:     recDig,
		MethodPolicy:     mp,
		QuorumPolicy:     qp,
		QuorumReport:     qRep,
		ComparisonReport: cRep,
		Attestations:     attInputs,
		Artifacts:        artifacts,
		InteropFiles:     interopFiles,
		Revocations:      revs,
		CreatedAtUTC:     now,
		ExpiresAtUTC:     expires,
		Retention:        retention,
		Sealer:           sealer,
		DetachedSeal:     *detachedSeal,
	})
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to pack capsule: %v", err), map[string]any{"command": "pack"})
	}
	if err := capsule.WriteFileSafe(*outPath, capBytes, 0o644, *force); err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to write capsule: %v", err), map[string]any{"command": "pack", "out": *outPath})
	}

	sealNote := "unsealed"
	if packRes.Sealed {
		sealNote = fmt.Sprintf("sealed by %s", packRes.SignerID[:12])
	}
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Packed .speculum capsule %s (%s, %d entries, %s).", packRes.Manifest.CapsuleID, packRes.CapsuleSHA256[:12], packRes.EntryCount, sealNote),
		Result: map[string]any{
			"command": "pack",
			"out":     *outPath,
			"capsule": packRes,
		},
	}, *pretty, exitOK)
}

func runSeal(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("seal", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	inPath := fs.String("capsule", "", "Path to packed .speculum capsule")
	keyPath := fs.String("key", "", "Path to sealer private key JSON")
	outPath := fs.String("out", "", "Output path for sealed .speculum capsule")
	detached := fs.Bool("detached", false, "Emit detached seal.faris referencing manifest.json digest")
	expiresIn := fs.String("expires-in", "", "Optional seal validity duration")
	expiresAt := fs.String("expires-at", "", "Optional RFC3339Nano UTC seal expiry timestamp")
	retentionMode := fs.String("retention", "", "Optional retention mode (ephemeral|standard|archival|pinned)")
	force := fs.Bool("force", false, "Overwrite --out if it already exists")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid seal flags: %v", err), map[string]any{"command": "seal"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "seal accepts no positional arguments.", map[string]any{"command": "seal"})
	}
	if err := rejectBlankExplicitFlags(fs, "capsule", "key", "out", "expires-in", "expires-at", "retention"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "seal"})
	}
	if *inPath == "" || *keyPath == "" || *outPath == "" {
		return emitError(stdout, "seal requires --capsule, --key, and --out.", map[string]any{"command": "seal"})
	}

	raw, err := capsule.ReadFileSafe(*inPath, capsule.MaxTotalBytes)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to read capsule: %v", err), map[string]any{"command": "seal"})
	}
	kf, err := speculum.LoadPrivateKey(*keyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load sealer key: %v", err), map[string]any{"command": "seal"})
	}
	now := time.Now().UTC()
	expires, err := parseOptionalExpiry(*expiresIn, *expiresAt, now)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "seal"})
	}
	retention, err := parseOptionalRetention(*retentionMode)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "seal"})
	}

	sealed, res, err := capsule.Seal(raw, capsule.SealOptions{
		Sealer:       kf.Identity,
		Detached:     *detached,
		CreatedAtUTC: now,
		ExpiresAtUTC: expires,
		Retention:    retention,
	})
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to seal capsule: %v", err), map[string]any{"command": "seal"})
	}
	if err := capsule.WriteFileSafe(*outPath, sealed, 0o644, *force); err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to write sealed capsule: %v", err), map[string]any{"command": "seal", "out": *outPath})
	}
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Sealed .speculum capsule (%s) with Ed25519 key %s.", res.CapsuleSHA256[:12], res.SignerID[:12]),
		Result: map[string]any{
			"command": "seal",
			"out":     *outPath,
			"seal":    res,
		},
	}, *pretty, exitOK)
}

func runInspect(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	capPath := fs.String("capsule", "", "Path to .speculum capsule to inspect offline")
	filePath := fs.String("file", "", "Path to .speculum, .fari, .farib, .faris, or .farix file to inspect offline")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid inspect flags: %v", err), map[string]any{"command": "inspect"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "inspect accepts no positional arguments.", map[string]any{"command": "inspect"})
	}
	if err := rejectBlankExplicitFlags(fs, "capsule", "file"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "inspect"})
	}
	if (*capPath == "" && *filePath == "") || (*capPath != "" && *filePath != "") {
		return emitError(stdout, "inspect requires exactly one of --capsule or --file.", map[string]any{"command": "inspect"})
	}

	target := *capPath
	forceCapsule := true
	if *filePath != "" {
		target = *filePath
		forceCapsule = false
	}

	raw, err := capsule.ReadFileSafe(target, capsule.MaxTotalBytes)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to read file: %v", err), map[string]any{"command": "inspect", "path": target})
	}

	isZIP := len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' && raw[2] == 0x03 && raw[3] == 0x04
	if forceCapsule || isZIP || strings.HasSuffix(strings.ToLower(target), ".speculum") {
		insp, err := capsule.Inspect(raw)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to inspect capsule: %v", err), map[string]any{"command": "inspect", "path": target})
		}
		return emitReport(stdout, speculum.AgentReport{
			Schema:  speculum.AgentReportSchema,
			Project: speculum.ProjectName,
			Status:  speculum.StatusOK,
			Summary: fmt.Sprintf("Inspected capsule %s (verdict=%s, mode=%s, sealed=%t, %d entries).", insp.CapsuleID, insp.Verdict, insp.DisclosureMode, insp.Sealed, insp.EntryCount),
			Result: map[string]any{
				"command": "inspect",
				"kind":    "speculum-capsule",
				"path":    target,
				"capsule": insp,
			},
		}, *pretty, exitOK)
	}

	sum, err := farifile.Inspect(raw)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to inspect Fari file: %v", err), map[string]any{"command": "inspect", "path": target})
	}
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Inspected %s file (%s, %d bytes).", sum.Format, sum.ContentKind, len(raw)),
		Result: map[string]any{
			"command": "inspect",
			"kind":    "fari-file",
			"path":    target,
			"file":    sum,
		},
	}, *pretty, exitOK)
}

func runVerifyCapsule(
	capPath string,
	keyPaths, revPaths, revKeyPaths []string,
	expectMethod, expectMethodPolicySHA256, expectSource, expectRecipeDigest, expectRecipeFile, maxAgeStr, staleReason string,
	pretty bool, stdout io.Writer,
) int {
	if len(keyPaths) == 0 {
		return emitError(stdout, "verify --capsule requires at least one --key (pinned sealer public key).", map[string]any{"command": "verify"})
	}
	raw, err := capsule.ReadFileSafe(capPath, capsule.MaxTotalBytes)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to read capsule: %v", err), map[string]any{"command": "verify", "capsule": capPath})
	}
	sealerKeys, err := loadPublicKeys(keyPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "verify"})
	}
	revs, err := loadRevocations(revPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "verify"})
	}
	revKeys, err := loadPublicKeys(revKeyPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "verify"})
	}
	expRecipe, err := resolveExpectedRecipe(expectRecipeDigest, expectRecipeFile)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "verify"})
	}
	maxAgeSec, err := parseOptionalDurationSeconds(maxAgeStr)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid --max-age: %v", err), map[string]any{"command": "verify"})
	}

	res, _ := capsule.Verify(raw, capsule.VerifyOptions{
		SealerKeys:                 sealerKeys,
		Revocations:                revs,
		RevocationKeys:             revKeys,
		ExpectedMethod:             expectMethod,
		ExpectedMethodPolicySHA256: expectMethodPolicySHA256,
		ExpectedSourceRevision:     expectSource,
		ExpectedRecipeDigest:       expRecipe,
		MaxAgeSeconds:              maxAgeSec,
		StaleReason:                staleReason,
		Now:                        time.Now().UTC(),
	})

	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  res.Status,
		Summary: res.Summary,
		Result:  res,
	}, pretty, exitCodeForVerdict(res.Verdict))
}

func runWitness(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("witness", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	capPath := fs.String("capsule", "", "Path to sealed .speculum capsule")
	var sealerKeyPaths stringSliceFlag
	var revPaths stringSliceFlag
	var revKeyPaths stringSliceFlag
	fs.Var(&sealerKeyPaths, "sealer-key", "Repeatable pinned sealer public key JSON (for witnessing)")
	fs.Var(&revPaths, "revocation", "Optional repeatable signed revocation JSON")
	fs.Var(&revKeyPaths, "revocation-key", "Optional repeatable pinned revocation issuer public key JSON")
	witnessKeyPath := fs.String("key", "", "Path to witness private key JSON (for signing witness receipt)")
	operatorID := fs.String("operator-id", "", "Explicit witness operator identifier")
	hostID := fs.String("host-id", "", "Explicit witness host identifier")
	isolationDomain := fs.String("isolation-domain", "", "Optional witness isolation domain")
	staleReason := fs.String("stale-reason", "", "Optional staleness reason")
	maxAgeStr := fs.String("max-age", "", "Optional maximum capsule age duration")
	expiresIn := fs.String("expires-in", "", "Optional witness receipt validity duration")
	expiresAt := fs.String("expires-at", "", "Optional witness receipt RFC3339Nano UTC expiry timestamp")
	retentionMode := fs.String("retention", "", "Optional retention mode (ephemeral|standard|archival|pinned)")
	outPath := fs.String("out", "", "Output path for signed .faris witness receipt")
	verifyReceiptPath := fs.String("verify-receipt", "", "Verify an existing signed .faris witness receipt instead of signing")
	verifyWitnessKey := fs.String("witness-key", "", "Pinned witness public key JSON (used with --verify-receipt)")
	expectCapsuleSHA := fs.String("capsule-sha256", "", "Optional expected capsule SHA-256 (used with --verify-receipt)")
	force := fs.Bool("force", false, "Overwrite --out if it already exists")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid witness flags: %v", err), map[string]any{"command": "witness"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "witness accepts no positional arguments.", map[string]any{"command": "witness"})
	}
	if err := rejectBlankExplicitFlags(fs, "capsule", "key", "operator-id", "host-id", "isolation-domain", "stale-reason", "max-age", "expires-in", "expires-at", "retention", "out", "verify-receipt", "witness-key", "capsule-sha256"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "witness"})
	}

	now := time.Now().UTC()

	// Verify receipt mode.
	if *verifyReceiptPath != "" {
		if *verifyWitnessKey == "" {
			return emitError(stdout, "witness --verify-receipt requires --witness-key.", map[string]any{"command": "witness"})
		}
		farisBytes, err := capsule.ReadFileSafe(*verifyReceiptPath, maxCLIJSONBytes)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to read witness receipt: %v", err), map[string]any{"command": "witness"})
		}
		pk, err := speculum.LoadPublicKey(*verifyWitnessKey)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to load witness public key: %v", err), map[string]any{"command": "witness"})
		}
		expSHA := *expectCapsuleSHA
		if expSHA == "" && *capPath != "" {
			fd, err := speculum.HashFile(*capPath)
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Failed to hash capsule: %v", err), map[string]any{"command": "witness"})
			}
			expSHA = fd.SHA256
		}
		rec, err := capsule.VerifyWitnessReceipt(farisBytes, pk.Public, expSHA, now)
		if err != nil {
			verdict := speculum.VerdictUnverifiable
			if errors.Is(err, capsule.ErrExpired) {
				verdict = speculum.VerdictExpired
			}
			return emitReport(stdout, speculum.AgentReport{
				Schema:  speculum.AgentReportSchema,
				Project: speculum.ProjectName,
				Status:  speculum.StatusError,
				Summary: fmt.Sprintf("Witness receipt verification failed: %v", err),
				Result: map[string]any{
					"command": "witness",
					"mode":    "verify",
					"verdict": verdict,
				},
			}, *pretty, exitError)
		}
		v := speculum.Verdict(rec.Verdict)
		return emitReport(stdout, speculum.AgentReport{
			Schema:  speculum.AgentReportSchema,
			Project: speculum.ProjectName,
			Status:  speculum.LifecycleStatusForVerdict(v),
			Summary: fmt.Sprintf("Verified witness receipt from %s (operator=%s, host=%s, verdict=%s).", rec.WitnessID[:12], rec.OperatorID, rec.HostID, rec.Verdict),
			Result: map[string]any{
				"command": "witness",
				"mode":    "verify",
				"record":  rec,
			},
		}, *pretty, exitCodeForVerdict(v))
	}

	// Sign witness receipt mode.
	if *capPath == "" || len(sealerKeyPaths) == 0 || *witnessKeyPath == "" || *operatorID == "" || *hostID == "" || *outPath == "" {
		return emitError(stdout, "witness signing requires --capsule, --sealer-key, --key, --operator-id, --host-id, and --out.", map[string]any{"command": "witness"})
	}
	raw, err := capsule.ReadFileSafe(*capPath, capsule.MaxTotalBytes)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to read capsule: %v", err), map[string]any{"command": "witness"})
	}
	sealerKeys, err := loadPublicKeys(sealerKeyPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "witness"})
	}
	wk, err := speculum.LoadPrivateKey(*witnessKeyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load witness key: %v", err), map[string]any{"command": "witness"})
	}
	revs, err := loadRevocations(revPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "witness"})
	}
	revKeys, err := loadPublicKeys(revKeyPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "witness"})
	}
	maxAgeSec, err := parseOptionalDurationSeconds(*maxAgeStr)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid --max-age: %v", err), map[string]any{"command": "witness"})
	}
	expires, err := parseOptionalExpiry(*expiresIn, *expiresAt, now)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "witness"})
	}
	retention, err := parseOptionalRetention(*retentionMode)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "witness"})
	}

	farisBytes, wRes, wErr := capsule.Witness(raw, capsule.WitnessOptions{
		SealerKeys:      sealerKeys,
		Witness:         wk.Identity,
		OperatorID:      *operatorID,
		HostID:          *hostID,
		IsolationDomain: *isolationDomain,
		Revocations:     revs,
		RevocationKeys:  revKeys,
		StaleReason:     *staleReason,
		MaxAgeSeconds:   maxAgeSec,
		ExpiresAtUTC:    expires,
		Retention:       retention,
		Now:             now,
	})
	if len(farisBytes) == 0 {
		return emitError(stdout, fmt.Sprintf("Capsule witness failed: %v", wErr), map[string]any{"command": "witness"})
	}
	if err := capsule.WriteFileSafe(*outPath, farisBytes, 0o644, *force); err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to write witness receipt: %v", err), map[string]any{"command": "witness", "out": *outPath})
	}
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  wRes.Status,
		Summary: fmt.Sprintf("Signed .faris witness receipt (%s) for capsule %s with verdict=%s.", wRes.ReceiptSHA256[:12], wRes.Record.CapsuleSHA256[:12], wRes.Verdict),
		Result: map[string]any{
			"command": "witness",
			"mode":    "sign",
			"out":     *outPath,
			"witness": wRes,
		},
	}, *pretty, exitCodeForVerdict(wRes.Verdict))
}

func runDisclose(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("disclose", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	capPath := fs.String("capsule", "", "Path to source sealed .speculum capsule")
	openEntry := fs.String("open-entry", "", "Decrypt one .farix-encrypted logical entry path (e.g. artifacts/app.bin) instead of deriving a child capsule")
	sourceKeyPath := fs.String("source-key", "", "Pinned source capsule sealer public key JSON (for derive mode)")
	sealerKeyPath := fs.String("sealer-key", "", "Pinned capsule sealer public key JSON (for --open-entry mode)")
	senderKeyPath := fs.String("sender-key", "", "Optional pinned .farix sender public key JSON (defaults to --sealer-key)")
	recipientKeyPath := fs.String("recipient-key", "", "Recipient private key JSON (for --open-entry mode)")
	keyPath := fs.String("key", "", "Sealer private key JSON for sealing the derived capsule")
	mode := fs.String("mode", "", "Disclosure mode: public_metadata | encrypted_recipients | slot_allowlist")
	var recipientPaths stringSliceFlag
	var allowPaths stringSliceFlag
	var encryptPaths stringSliceFlag
	fs.Var(&recipientPaths, "recipient", "Repeatable recipient public key JSON (encrypted_recipients mode)")
	fs.Var(&allowPaths, "allow", "Repeatable allowed canonical slot path (slot_allowlist mode)")
	fs.Var(&encryptPaths, "encrypt-path", "Optional repeatable logical path to encrypt (defaults to artifacts/*)")
	salted := fs.Bool("salted", false, "Use random 32-byte salted commitments for redacted entries")
	reason := fs.String("reason", "", "Optional disclosure/redaction reason recorded in disclosure/redactions.json")
	detachedSeal := fs.Bool("detached-seal", false, "Emit detached seal.faris on derived capsule")
	expiresIn := fs.String("expires-in", "", "Optional derived capsule validity duration")
	expiresAt := fs.String("expires-at", "", "Optional derived capsule RFC3339Nano UTC expiry timestamp")
	retentionMode := fs.String("retention", "", "Optional retention mode (ephemeral|standard|archival|pinned)")
	outPath := fs.String("out", "", "Output path for derived .speculum capsule or decrypted entry")
	force := fs.Bool("force", false, "Overwrite --out if it already exists")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid disclose flags: %v", err), map[string]any{"command": "disclose"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "disclose accepts no positional arguments.", map[string]any{"command": "disclose"})
	}
	if err := rejectBlankExplicitFlags(fs, "capsule", "open-entry", "source-key", "sealer-key", "sender-key", "recipient-key", "key", "mode", "reason", "expires-in", "expires-at", "retention", "out"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "disclose"})
	}
	if *capPath == "" || *outPath == "" {
		return emitError(stdout, "disclose requires --capsule and --out.", map[string]any{"command": "disclose"})
	}

	raw, err := capsule.ReadFileSafe(*capPath, capsule.MaxTotalBytes)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to read capsule: %v", err), map[string]any{"command": "disclose"})
	}
	now := time.Now().UTC()

	// Decrypt/open single .farix entry mode.
	if *openEntry != "" {
		skPath := *sealerKeyPath
		if skPath == "" {
			skPath = *sourceKeyPath
		}
		if skPath == "" || *recipientKeyPath == "" {
			return emitError(stdout, "disclose --open-entry requires --sealer-key (or --source-key) and --recipient-key.", map[string]any{"command": "disclose"})
		}
		sk, err := speculum.LoadPublicKey(skPath)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to load sealer key: %v", err), map[string]any{"command": "disclose"})
		}
		senderKey := sk.Public
		if *senderKeyPath != "" {
			spk, err := speculum.LoadPublicKey(*senderKeyPath)
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Failed to load sender key: %v", err), map[string]any{"command": "disclose"})
			}
			senderKey = spk.Public
		}
		rk, err := speculum.LoadPrivateKey(*recipientKeyPath)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to load recipient key: %v", err), map[string]any{"command": "disclose"})
		}
		plain, openRes, err := capsule.OpenEncryptedEntry(raw, capsule.OpenEncryptedOptions{
			EntryPath: *openEntry,
			SealerKey: sk.Public,
			SenderKey: senderKey,
			Recipient: rk.Identity,
			Now:       now,
		})
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to open encrypted capsule entry: %v", err), map[string]any{"command": "disclose"})
		}
		if err := capsule.WriteFileSafe(*outPath, plain, 0o600, *force); err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to write decrypted entry: %v", err), map[string]any{"command": "disclose", "out": *outPath})
		}
		return emitReport(stdout, speculum.AgentReport{
			Schema:  speculum.AgentReportSchema,
			Project: speculum.ProjectName,
			Status:  speculum.StatusOK,
			Summary: fmt.Sprintf("Decrypted and commitment-verified %s (%s, %d bytes) for recipient %s.", openRes.EntryPath, openRes.SHA256[:12], openRes.Size, openRes.RecipientID[:12]),
			Result: map[string]any{
				"command": "disclose",
				"mode":    "open_entry",
				"out":     *outPath,
				"entry":   openRes,
			},
		}, *pretty, exitOK)
	}

	// Derive child selective-disclosure capsule mode.
	if *sourceKeyPath == "" || *keyPath == "" || *mode == "" {
		return emitError(stdout, "disclose requires --source-key, --key, and --mode (public_metadata|encrypted_recipients|slot_allowlist).", map[string]any{"command": "disclose"})
	}
	srcKey, err := speculum.LoadPublicKey(*sourceKeyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load source key: %v", err), map[string]any{"command": "disclose"})
	}
	sealerKey, err := speculum.LoadPrivateKey(*keyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load sealer key: %v", err), map[string]any{"command": "disclose"})
	}
	recipients, err := loadPublicKeys(recipientPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "disclose"})
	}
	expires, err := parseOptionalExpiry(*expiresIn, *expiresAt, now)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "disclose"})
	}
	retention, err := parseOptionalRetention(*retentionMode)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "disclose"})
	}

	childBytes, dRes, err := capsule.Disclose(raw, capsule.DiscloseOptions{
		Mode:            *mode,
		SourceSealerKey: srcKey.Public,
		Sealer:          sealerKey.Identity,
		DetachedSeal:    *detachedSeal,
		Recipients:      recipients,
		EncryptPaths:    encryptPaths,
		AllowPaths:      allowPaths,
		Salted:          *salted,
		Reason:          *reason,
		CreatedAtUTC:    now,
		ExpiresAtUTC:    expires,
		Retention:       retention,
		Now:             now,
	})
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to derive disclosed capsule: %v", err), map[string]any{"command": "disclose"})
	}
	if err := capsule.WriteFileSafe(*outPath, childBytes, 0o644, *force); err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to write disclosed capsule: %v", err), map[string]any{"command": "disclose", "out": *outPath})
	}
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Derived %s capsule %s from parent %s (%d redacted, %d encrypted).", dRes.DisclosureMode, dRes.CapsuleSHA256[:12], dRes.ParentCapsuleSHA256[:12], dRes.RedactedCount, dRes.EncryptedCount),
		Result: map[string]any{
			"command":  "disclose",
			"mode":     *mode,
			"out":      *outPath,
			"disclose": dRes,
		},
	}, *pretty, exitOK)
}
