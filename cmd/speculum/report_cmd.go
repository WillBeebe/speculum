package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/contract/attest"
	"github.com/WillBeebe/nexum/v3/contract/trust"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
	"github.com/WillBeebe/speculum/reporter"
)

func runReportSign(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("report-sign", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	reportPath := fs.String("report", "", "Path to exact agent-report/v1 JSON file to sign")
	keyPath := fs.String("key", "", "Path to reporter private key JSON")
	bundlePath := fs.String("trust-bundle", "", "Path to pinned nexum/trust-bundle/v1 JSON")
	rootKeyPath := fs.String("root-key", "", "Path to independently provisioned root public key JSON")
	domain := fs.String("domain", "", "Trust domain identifier")
	floorSeq := fs.String("floor-seq", "", "Locally pinned monotonic floor sequence")
	floorHash := fs.String("floor-hash", "", "Locally pinned monotonic floor event hash")
	principal := fs.String("principal", speculum.ProjectName, "Reporter principal identifier")
	scope := fs.String("scope", "", "Scope identifier")
	audience := fs.String("audience", "", "Audience identifier")
	subject := fs.String("subject", "", "Optional expected report project subject")
	maxAgeStr := fs.String("trust-max-age", "48h", "Maximum trust checkpoint age duration")
	expiresInStr := fs.String("expires-in", "1h", "Attestation validity duration from now")
	nowStr := fs.String("now", "", "Optional explicit RFC3339Nano UTC time (defaults to current UTC)")
	outPacket := fs.String("out-packet", "", "Output path for detached signed packet JSON")
	force := fs.Bool("force", false, "Overwrite existing output file")
	pretty := fs.Bool("pretty", false, "Pretty-print stdout agent-report JSON")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid report-sign flags: %v", err), map[string]any{"command": "report-sign"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "report-sign accepts no positional arguments.", map[string]any{"command": "report-sign"})
	}
	if err := rejectBlankExplicitFlags(fs, "report", "key", "trust-bundle", "root-key", "domain", "floor-seq", "floor-hash", "principal", "scope", "audience", "subject", "trust-max-age", "expires-in", "now", "out-packet"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "report-sign"})
	}
	for name, val := range map[string]string{
		"--report": *reportPath, "--key": *keyPath, "--trust-bundle": *bundlePath, "--root-key": *rootKeyPath,
		"--domain": *domain, "--floor-seq": *floorSeq, "--floor-hash": *floorHash, "--scope": *scope, "--audience": *audience, "--out-packet": *outPacket,
	} {
		if strings.TrimSpace(val) == "" {
			return emitError(stdout, fmt.Sprintf("report-sign requires %s.", name), map[string]any{"command": "report-sign"})
		}
	}

	now, err := parseCLIUTC(*nowStr)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "report-sign"})
	}
	trustMaxAge, err := time.ParseDuration(*maxAgeStr)
	if err != nil || trustMaxAge <= 0 {
		return emitError(stdout, "invalid --trust-max-age duration.", map[string]any{"command": "report-sign"})
	}
	expiresIn, err := time.ParseDuration(*expiresInStr)
	if err != nil || expiresIn <= 0 {
		return emitError(stdout, "invalid --expires-in duration.", map[string]any{"command": "report-sign"})
	}

	reportBytes, err := capsule.ReadFileSafe(*reportPath, 16<<20)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to read report: %v", err), map[string]any{"command": "report-sign"})
	}
	kf, err := speculum.LoadPrivateKey(*keyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load reporter key: %v", err), map[string]any{"command": "report-sign"})
	}
	rootPub, err := speculum.LoadPublicKey(*rootKeyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load root public key: %v", err), map[string]any{"command": "report-sign"})
	}
	bundleBytes, err := capsule.ReadFileSafe(*bundlePath, 8<<20)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to read trust bundle: %v", err), map[string]any{"command": "report-sign"})
	}
	anchor := trust.Anchor{
		Root:   rootPub.Public,
		Domain: *domain,
		Floor:  trust.Head{Sequence: *floorSeq, Hash: *floorHash},
		MaxAge: trustMaxAge,
	}
	snap, err := trust.ReplayPinned(bundleBytes, anchor, now)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Trust bundle verification failed: %v", err), map[string]any{"command": "report-sign"})
	}
	sidecar, err := reporter.SignReportBytes(context.Background(), reportBytes, reporter.SignOptions{
		Identity:  kf.Identity,
		View:      snap,
		Domain:    *domain,
		Principal: *principal,
		Scope:     *scope,
		Audience:  *audience,
		Subject:   *subject,
		Lifetime:  expiresIn,
		Now:       now,
	})
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to sign report sidecar: %v", err), map[string]any{"command": "report-sign"})
	}
	if err := reporter.WriteSidecar(*outPacket, "", sidecar, *force); err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to write sidecar packet: %v", err), map[string]any{"command": "report-sign"})
	}

	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  speculum.StatusOK,
		Summary: fmt.Sprintf("Signed detached attestation %s for %s (%d bytes).", sidecar.PacketID[:12], *reportPath, sidecar.ReportSize),
		Result: map[string]any{
			"command":       "report-sign",
			"report_path":   *reportPath,
			"report_sha256": sidecar.ReportSHA256,
			"report_size":   sidecar.ReportSize,
			"packet_path":   *outPacket,
			"packet_id":     sidecar.PacketID,
			"domain":        sidecar.Attestation.Domain,
			"head":          sidecar.Attestation.Head,
			"expires":       sidecar.Attestation.Expires,
		},
	}, *pretty, exitOK)
}

func runReportVerify(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("report-verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	reportPath := fs.String("report", "", "Path to exact agent-report/v1 JSON file")
	packetPath := fs.String("packet", "", "Optional path to detached signed packet JSON (omit to classify as unsigned)")
	proofPath := fs.String("proof", "", "Optional path to detached nexum/time-proof/v1 JSON for historical review")
	bundlePath := fs.String("trust-bundle", "", "Path to pinned nexum/trust-bundle/v1 JSON")
	rootKeyPath := fs.String("root-key", "", "Path to independently provisioned root public key JSON")
	domain := fs.String("domain", "", "Trust domain identifier")
	floorSeq := fs.String("floor-seq", "", "Locally pinned monotonic floor sequence")
	floorHash := fs.String("floor-hash", "", "Locally pinned monotonic floor event hash")
	principal := fs.String("principal", speculum.ProjectName, "Expected reporter principal")
	scope := fs.String("scope", "", "Expected scope identifier")
	audience := fs.String("audience", "", "Expected audience identifier")
	subject := fs.String("subject", speculum.ProjectName, "Expected report subject")
	trustMaxAgeStr := fs.String("trust-max-age", "48h", "Maximum trust checkpoint age duration")
	reportMaxAgeStr := fs.String("max-age", "1h", "Maximum report age duration")
	timePolicyPath := fs.String("time-policy", "", "Optional independently pinned nexum/time-policy/v1 JSON")
	rootOperator := fs.String("root-operator", "", "Root operator identifier (required with --time-policy)")
	signerOperator := fs.String("signer-operator", "", "Signer operator identifier (required with --time-policy)")
	asOfStr := fs.String("as-of", "", "RFC3339Nano UTC time-authority status timestamp (required with --time-policy)")
	pinMaxAgeStr := fs.String("time-status-max-age", "10m", "Maximum age of time-authority status")
	nowStr := fs.String("now", "", "Optional explicit RFC3339Nano UTC verification time")
	outVerMap := fs.String("out-verification", "", "Optional path to write a legatus/verification-map/v1 file")
	force := fs.Bool("force", false, "Overwrite existing --out-verification file")
	pretty := fs.Bool("pretty", false, "Pretty-print stdout agent-report JSON")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid report-verify flags: %v", err), map[string]any{"command": "report-verify"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "report-verify accepts no positional arguments.", map[string]any{"command": "report-verify"})
	}
	if strings.TrimSpace(*reportPath) == "" {
		return emitError(stdout, "report-verify requires --report.", map[string]any{"command": "report-verify"})
	}

	now, err := parseCLIUTC(*nowStr)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "report-verify"})
	}
	reportBytes, err := capsule.ReadFileSafe(*reportPath, 16<<20)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to read report: %v", err), map[string]any{"command": "report-verify"})
	}

	var packetBytes, proofBytes, bundleBytes []byte
	var anchor trust.Anchor
	var reportMaxAge time.Duration
	var timePins *attest.TimePins

	if strings.TrimSpace(*packetPath) != "" {
		for name, val := range map[string]string{
			"--trust-bundle": *bundlePath, "--root-key": *rootKeyPath,
			"--domain": *domain, "--floor-seq": *floorSeq, "--floor-hash": *floorHash,
			"--scope": *scope, "--audience": *audience,
		} {
			if strings.TrimSpace(val) == "" {
				return emitError(stdout, fmt.Sprintf("report-verify with --packet requires %s.", name), map[string]any{"command": "report-verify"})
			}
		}
		trustMaxAge, err := time.ParseDuration(*trustMaxAgeStr)
		if err != nil || trustMaxAge <= 0 {
			return emitError(stdout, "invalid --trust-max-age duration.", map[string]any{"command": "report-verify"})
		}
		reportMaxAge, err = time.ParseDuration(*reportMaxAgeStr)
		if err != nil || reportMaxAge <= 0 {
			return emitError(stdout, "invalid --max-age duration.", map[string]any{"command": "report-verify"})
		}
		packetBytes, err = capsule.ReadFileSafe(*packetPath, 96<<10)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to read packet: %v", err), map[string]any{"command": "report-verify"})
		}
		if strings.TrimSpace(*proofPath) != "" {
			proofBytes, err = capsule.ReadFileSafe(*proofPath, 2<<20)
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Failed to read time proof: %v", err), map[string]any{"command": "report-verify"})
			}
		}
		bundleBytes, err = capsule.ReadFileSafe(*bundlePath, 8<<20)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to read trust bundle: %v", err), map[string]any{"command": "report-verify"})
		}
		rootPub, err := speculum.LoadPublicKey(*rootKeyPath)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to load root public key: %v", err), map[string]any{"command": "report-verify"})
		}
		anchor = trust.Anchor{
			Root:   rootPub.Public,
			Domain: *domain,
			Floor:  trust.Head{Sequence: *floorSeq, Hash: *floorHash},
			MaxAge: trustMaxAge,
		}
		if strings.TrimSpace(*timePolicyPath) != "" {
			tpBytes, err := capsule.ReadFileSafe(*timePolicyPath, 1<<20)
			if err != nil {
				return emitError(stdout, fmt.Sprintf("Failed to read time policy: %v", err), map[string]any{"command": "report-verify"})
			}
			var tp attest.TimePolicy
			if err := json.Unmarshal(tpBytes, &tp); err != nil {
				return emitError(stdout, fmt.Sprintf("Invalid time policy JSON: %v", err), map[string]any{"command": "report-verify"})
			}
			asOf, err := parseCLIUTC(*asOfStr)
			if err != nil || strings.TrimSpace(*asOfStr) == "" {
				return emitError(stdout, "valid --as-of RFC3339Nano UTC timestamp is required with --time-policy.", map[string]any{"command": "report-verify"})
			}
			pinMaxAge, err := time.ParseDuration(*pinMaxAgeStr)
			if err != nil || pinMaxAge <= 0 {
				return emitError(stdout, "invalid --time-status-max-age duration.", map[string]any{"command": "report-verify"})
			}
			timePins = &attest.TimePins{
				Policy:         tp,
				RootOperator:   *rootOperator,
				SignerOperator: *signerOperator,
				AsOf:           asOf,
				MaxAge:         pinMaxAge,
			}
		}
	}

	outcome := reporter.VerifyReportBytes(reportBytes, packetBytes, proofBytes, reporter.VerifyOptions{
		Anchor:      anchor,
		TrustBundle: bundleBytes,
		Principal:   *principal,
		Scope:       *scope,
		Audience:    *audience,
		Subject:     *subject,
		MaxAge:      reportMaxAge,
		Now:         now,
		TimePins:    timePins,
		Source:      *reportPath,
	})

	if strings.TrimSpace(*outVerMap) != "" {
		if err := reporter.WriteVerificationMap(*outVerMap, []reporter.Outcome{outcome}, now, *force); err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to write verification map: %v", err), map[string]any{"command": "report-verify"})
		}
	}

	status := speculum.StatusOK
	code := exitOK
	switch outcome.State {
	case reporter.StateCurrent, reporter.StateHistoricalOnly:
		status = speculum.StatusOK
		code = exitOK
	case reporter.StateUnsigned, reporter.StateTrustOutOfDate:
		status = speculum.StatusAttention
		code = exitAttention
	default:
		status = speculum.StatusError
		code = exitError
	}

	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  status,
		Summary: fmt.Sprintf("Report verification state=%s (%s).", outcome.State, outcome.Detail),
		Result:  outcome,
	}, *pretty, code)
}

func parseCLIUTC(raw string) (time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return time.Now().UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid UTC timestamp %q: %w", raw, err)
	}
	return t.UTC(), nil
}
