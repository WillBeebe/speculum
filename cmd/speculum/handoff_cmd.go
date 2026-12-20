package main

import (
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
	"github.com/WillBeebe/speculum/method"
)

func runReproduceHandoff(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("reproduce-handoff", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	emitMode := fs.Bool("emit", false, "Emit a data-only speculum/execution-request/v1 handoff JSON document")
	ingestMode := fs.Bool("ingest", false, "Validate an external speculum/execution-result/v1 against a request and pinned builder key")
	requestID := fs.String("request-id", "", "Optional explicit handoff request_id (random 128-bit hex when omitted)")
	sourceRev := fs.String("source-revision", "", "Source revision identifier (inferred from --capsule if omitted)")
	recipeDigest := fs.String("recipe-digest", "", "64-char lowercase hex recipe digest")
	recipeFile := fs.String("recipe-file", "", "Path to build recipe file to hash")
	methodPolicyPath := fs.String("method-policy", "", "Optional path to speculum/method-policy/v1 JSON (defaults to byte)")
	capPath := fs.String("capsule", "", "Optional reference .speculum capsule to bind source/recipe/capsule_sha256")
	capsuleSHA := fs.String("capsule-sha256", "", "Optional explicit reference capsule SHA-256")
	lifetimeStr := fs.String("lifetime", "24h", "Request validity duration (e.g. 24h)")
	requestPath := fs.String("request", "", "Path to speculum/execution-request/v1 JSON (for --ingest)")
	resultPath := fs.String("result", "", "Path to speculum/execution-result/v1 JSON (for --ingest)")
	keyPath := fs.String("key", "", "Path to pinned builder public key JSON (for --ingest)")
	outPath := fs.String("out", "", "Optional output path for emitted execution request JSON")
	force := fs.Bool("force", false, "Overwrite --out if it already exists")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid reproduce-handoff flags: %v", err), map[string]any{"command": "reproduce-handoff"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "reproduce-handoff accepts no positional arguments.", map[string]any{"command": "reproduce-handoff"})
	}
	if err := rejectBlankExplicitFlags(fs, "request-id", "source-revision", "recipe-digest", "recipe-file", "method-policy", "capsule", "capsule-sha256", "lifetime", "request", "result", "key", "out"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "reproduce-handoff"})
	}
	if *emitMode == *ingestMode {
		return emitError(stdout, "reproduce-handoff requires exactly one of --emit or --ingest.", map[string]any{"command": "reproduce-handoff"})
	}

	now := time.Now().UTC()

	if *emitMode {
		src := *sourceRev
		recDig, err := resolveRecipeArg(*recipeDigest, *recipeFile)
		if err != nil {
			return emitError(stdout, err.Error(), map[string]any{"command": "reproduce-handoff"})
		}
		capDigest := *capsuleSHA
		if *capPath != "" {
			raw, err := capsule.ReadFileSafe(*capPath, capsule.MaxTotalBytes)
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Failed to read capsule: %v", err), map[string]any{"command": "reproduce-handoff"})
			}
			insp, err := capsule.Inspect(raw)
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Failed to inspect capsule: %v", err), map[string]any{"command": "reproduce-handoff"})
			}
			if src == "" {
				src = insp.SourceRevision
			}
			if recDig == "" {
				recDig = insp.RecipeDigest
			}
			if capDigest == "" {
				capDigest = insp.CapsuleSHA256
			}
		}
		mp := method.DefaultBytePolicy()
		if *methodPolicyPath != "" {
			mp, err = loadMethodPolicyFile(*methodPolicyPath)
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Failed to load method policy: %v", err), map[string]any{"command": "reproduce-handoff"})
			}
		}
		lifetime, err := time.ParseDuration(*lifetimeStr)
		if err != nil || lifetime <= 0 {
			return emitError(stdout, fmt.Sprintf("Invalid --lifetime %q.", *lifetimeStr), map[string]any{"command": "reproduce-handoff"})
		}

		req, err := capsule.NewExecutionRequest(capsule.ExecutionRequestOptions{
			RequestID:      *requestID,
			SourceRevision: src,
			RecipeDigest:   recDig,
			MethodPolicy:   mp,
			CapsuleSHA256:  capDigest,
			IssuedAtUTC:    now,
			Lifetime:       lifetime,
		})
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to create execution handoff request: %v", err), map[string]any{"command": "reproduce-handoff"})
		}
		if *outPath != "" {
			if err := writeJSONFile(*outPath, req, *pretty, *force); err != nil {
				return emitError(stdout, fmt.Sprintf("Failed to write execution request: %v", err), map[string]any{"command": "reproduce-handoff", "out": *outPath})
			}
		}
		return emitReport(stdout, speculum.AgentReport{
			Schema:  speculum.AgentReportSchema,
			Project: speculum.ProjectName,
			Status:  speculum.StatusOK,
			Summary: fmt.Sprintf("Emitted data-only execution handoff request %s (method=%s, expires=%s); no build commands were executed.", req.RequestID, req.MethodPolicy.Method, req.ExpiresAtUTC),
			Result: map[string]any{
				"command": "reproduce-handoff",
				"mode":    "emit",
				"out":     *outPath,
				"request": req,
			},
		}, *pretty, exitOK)
	}

	// --ingest mode.
	if *requestPath == "" || *resultPath == "" || *keyPath == "" {
		return emitError(stdout, "reproduce-handoff --ingest requires --request, --result, and --key.", map[string]any{"command": "reproduce-handoff"})
	}
	reqRaw, err := capsule.ReadFileSafe(*requestPath, maxCLIJSONBytes)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to read request: %v", err), map[string]any{"command": "reproduce-handoff"})
	}
	var req capsule.ExecutionRequest
	if err := decodeStrictJSONBytes(reqRaw, &req); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid execution request JSON: %v", err), map[string]any{"command": "reproduce-handoff"})
	}
	resRaw, err := capsule.ReadFileSafe(*resultPath, maxCLIJSONBytes)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to read result: %v", err), map[string]any{"command": "reproduce-handoff"})
	}
	var res capsule.ExecutionResult
	if err := decodeStrictJSONBytes(resRaw, &res); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid execution result JSON: %v", err), map[string]any{"command": "reproduce-handoff"})
	}
	pk, err := speculum.LoadPublicKey(*keyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load builder public key: %v", err), map[string]any{"command": "reproduce-handoff"})
	}
	if err := capsule.ValidateExecutionResult(req, res, pk.Public, now); err != nil {
		return emitError(stdout, fmt.Sprintf("Execution handoff verification failed: %v", err), map[string]any{
			"command":    "reproduce-handoff",
			"mode":       "ingest",
			"request_id": req.RequestID,
		})
	}
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Verified execution handoff result for request %s from provider %s (operator=%s, host=%s).", res.RequestID, res.ProviderID, res.OperatorID, res.HostID),
		Result: map[string]any{
			"command":  "reproduce-handoff",
			"mode":     "ingest",
			"verified": true,
			"request":  req,
			"result":   res,
		},
	}, *pretty, exitOK)
}
