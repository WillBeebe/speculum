package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	farifile "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/capsule"
	"github.com/WillBeebe/speculum/method"
)

const maxCLIJSONBytes = 16 << 20 // 16 MiB

// stringSliceFlag supports repeatable non-empty string flags.
type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(value string) error {
	if strings.TrimSpace(value) == "" {
		return errors.New("flag value must not be empty or whitespace")
	}
	*s = append(*s, value)
	return nil
}

func exitCodeForVerdict(v speculum.Verdict) int {
	switch v {
	case speculum.VerdictReproduced:
		return exitOK
	case speculum.VerdictSignedMismatch:
		return exitSignedMismatch
	case speculum.VerdictUnavailable, speculum.VerdictInconclusive, speculum.VerdictStale:
		return exitAttention
	default:
		return exitError
	}
}

func decodeStrictJSONBytes(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func writeJSONFile(path string, v any, pretty, force bool) error {
	var (
		data []byte
		err  error
	)
	if pretty {
		data, err = json.MarshalIndent(v, "", "  ")
	} else {
		data, err = json.Marshal(v)
	}
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return capsule.WriteFileSafe(path, data, 0o644, force)
}

func parseOptionalExpiry(expiresIn, expiresAt string, now time.Time) (time.Time, error) {
	if expiresIn != "" && expiresAt != "" {
		return time.Time{}, errors.New("specify either --expires-in or --expires-at, not both")
	}
	if expiresIn != "" {
		d, err := time.ParseDuration(expiresIn)
		if err != nil {
			return time.Time{}, fmt.Errorf("invalid --expires-in %q: %w", expiresIn, err)
		}
		if d <= 0 {
			return time.Time{}, errors.New("--expires-in must be positive")
		}
		return now.UTC().Add(d), nil
	}
	if expiresAt != "" {
		t, err := speculum.ParseTimestampUTC(expiresAt)
		if err != nil {
			return time.Time{}, fmt.Errorf("invalid --expires-at: %w", err)
		}
		return t, nil
	}
	return time.Time{}, nil
}

func parseOptionalDurationSeconds(val string) (int64, error) {
	if val == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(val)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", val, err)
	}
	if d <= 0 {
		return 0, errors.New("duration must be positive")
	}
	sec := int64(d / time.Second)
	if sec <= 0 {
		sec = 1
	}
	return sec, nil
}

func parseOptionalRetention(mode string) (*farifile.RetentionPolicy, error) {
	if mode == "" {
		return nil, nil
	}
	switch mode {
	case farifile.RetentionEphemeral, farifile.RetentionStandard, farifile.RetentionArchival, farifile.RetentionPinned:
		return &farifile.RetentionPolicy{Mode: mode}, nil
	default:
		return nil, fmt.Errorf("invalid --retention %q (want ephemeral|standard|archival|pinned)", mode)
	}
}

func loadMethodPolicyFile(path string) (speculum.MethodPolicy, error) {
	raw, err := capsule.ReadFileSafe(path, maxCLIJSONBytes)
	if err != nil {
		return speculum.MethodPolicy{}, err
	}
	return method.ParsePolicy(raw)
}

func loadMethodEvidenceFile(path string) (*speculum.MethodEvidence, error) {
	raw, err := capsule.ReadFileSafe(path, maxCLIJSONBytes)
	if err != nil {
		return nil, err
	}
	var ev speculum.MethodEvidence
	if err := decodeStrictJSONBytes(raw, &ev); err != nil {
		return nil, fmt.Errorf("decode method evidence %s: %w", path, err)
	}
	return &ev, nil
}

func loadQuorumPolicyFile(path string) (speculum.QuorumPolicy, error) {
	raw, err := capsule.ReadFileSafe(path, maxCLIJSONBytes)
	if err != nil {
		return speculum.QuorumPolicy{}, err
	}
	var qp speculum.QuorumPolicy
	if err := decodeStrictJSONBytes(raw, &qp); err != nil {
		return speculum.QuorumPolicy{}, fmt.Errorf("decode quorum policy %s: %w", path, err)
	}
	if err := qp.Validate(); err != nil {
		return speculum.QuorumPolicy{}, err
	}
	return qp, nil
}

func loadPublicKeys(paths []string) ([]nex.Public, error) {
	out := make([]nex.Public, 0, len(paths))
	for _, p := range paths {
		pk, err := speculum.LoadPublicKey(p)
		if err != nil {
			return nil, fmt.Errorf("load public key %s: %w", p, err)
		}
		out = append(out, pk.Public)
	}
	return out, nil
}

func loadRevocations(paths []string) ([]speculum.RevocationRecord, error) {
	out := make([]speculum.RevocationRecord, 0, len(paths))
	for _, p := range paths {
		raw, err := capsule.ReadFileSafe(p, maxCLIJSONBytes)
		if err != nil {
			return nil, fmt.Errorf("read revocation %s: %w", p, err)
		}
		var rec speculum.RevocationRecord
		if err := decodeStrictJSONBytes(raw, &rec); err != nil {
			return nil, fmt.Errorf("decode revocation %s: %w", p, err)
		}
		out = append(out, rec)
	}
	return out, nil
}

type parsedAttestationFile struct {
	RawJSON   []byte
	SignerID  string
	Classic   *speculum.AttestationEnvelope
	Extended  *speculum.ExtendedAttestationEnvelope
	IsExt     bool
	SourceRev string
	RecipeDig string
}

func loadAnyAttestationFile(path string) (parsedAttestationFile, error) {
	raw, err := capsule.ReadFileSafe(path, maxCLIJSONBytes)
	if err != nil {
		return parsedAttestationFile{}, err
	}
	var probe struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return parsedAttestationFile{}, fmt.Errorf("decode attestation %s: %w", path, err)
	}
	switch probe.Schema {
	case speculum.ExtendedAttestationEnvelopeSchema:
		var env speculum.ExtendedAttestationEnvelope
		if err := decodeStrictJSONBytes(raw, &env); err != nil {
			return parsedAttestationFile{}, fmt.Errorf("decode extended attestation %s: %w", path, err)
		}
		return parsedAttestationFile{
			RawJSON:   raw,
			SignerID:  env.Payload.SignerID,
			Extended:  &env,
			IsExt:     true,
			SourceRev: env.Payload.SourceRevision,
			RecipeDig: env.Payload.RecipeDigest,
		}, nil
	case speculum.AttestationEnvelopeSchema, "":
		env, err := speculum.LoadAttestation(path)
		if err != nil {
			return parsedAttestationFile{}, err
		}
		return parsedAttestationFile{
			RawJSON:   raw,
			SignerID:  env.Payload.SignerID,
			Classic:   &env,
			SourceRev: env.Payload.SourceRevision,
			RecipeDig: env.Payload.RecipeDigest,
		}, nil
	default:
		return parsedAttestationFile{}, fmt.Errorf("unsupported attestation schema %q in %s", probe.Schema, path)
	}
}

func resolveExpectedRecipe(digest, file string) (string, error) {
	if digest != "" && file != "" {
		return "", errors.New("specify either --expect-recipe-digest or --expect-recipe-file, not both")
	}
	if file != "" {
		fd, err := speculum.HashFile(file)
		if err != nil {
			return "", fmt.Errorf("hash expected recipe file: %w", err)
		}
		return fd.SHA256, nil
	}
	if digest != "" {
		if err := speculum.ValidateSHA256(digest); err != nil {
			return "", fmt.Errorf("invalid --expect-recipe-digest: %w", err)
		}
		return digest, nil
	}
	return "", nil
}

func resolveRecipeArg(digest, file string) (string, error) {
	if digest != "" && file != "" {
		return "", errors.New("specify either --recipe-digest or --recipe-file, not both")
	}
	if file != "" {
		fd, err := speculum.HashFile(file)
		if err != nil {
			return "", fmt.Errorf("hash recipe file: %w", err)
		}
		return fd.SHA256, nil
	}
	if digest != "" {
		if err := speculum.ValidateSHA256(digest); err != nil {
			return "", fmt.Errorf("invalid --recipe-digest: %w", err)
		}
		return digest, nil
	}
	return "", nil
}

func parseKeyValueArg(spec string) (string, string, error) {
	idx := strings.IndexByte(spec, '=')
	if idx <= 0 || idx == len(spec)-1 {
		return "", "", fmt.Errorf("expected key=value format, got %q", spec)
	}
	k := strings.TrimSpace(spec[:idx])
	v := strings.TrimSpace(spec[idx+1:])
	if k == "" || v == "" {
		return "", "", fmt.Errorf("key and value must be non-empty in %q", spec)
	}
	return k, v, nil
}

func runCompareQuorum(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	quorumPolicyPath := fs.String("quorum-policy", "", "Path to speculum/quorum-policy/v1 JSON")
	methodPolicyPath := fs.String("method-policy", "", "Optional path to speculum/method-policy/v1 JSON (defaults to byte)")
	var submissions stringSliceFlag
	var attestations stringSliceFlag
	var artifactMap stringSliceFlag
	var revPaths stringSliceFlag
	var revKeyPaths stringSliceFlag
	fs.Var(&submissions, "submission", "Repeatable builder submission: <builder_id>=<att.json>")
	fs.Var(&attestations, "attestation", "Repeatable attestation JSON auto-matched to pinned builder signer_id")
	fs.Var(&artifactMap, "artifact-for", "Optional repeatable local artifact: <builder_id>=<artifact_path>")
	fs.Var(&revPaths, "revocation", "Optional repeatable signed revocation JSON")
	fs.Var(&revKeyPaths, "revocation-key", "Optional repeatable pinned revocation issuer public key JSON")
	requireFiles := fs.Bool("require-files", false, "Require local artifact files for all submitted builders")
	expectSource := fs.String("expect-source", "", "Optional expected source revision")
	expectRecipeDigest := fs.String("expect-recipe-digest", "", "Optional expected 64-char lowercase hex recipe digest")
	expectRecipeFile := fs.String("expect-recipe-file", "", "Optional expected build recipe file")
	policyExpiresAt := fs.String("policy-expires-at", "", "Optional RFC3339Nano UTC policy expiry timestamp")
	maxAgeStr := fs.String("max-age", "", "Optional maximum attestation age duration (e.g. 24h)")
	staleReason := fs.String("stale-reason", "", "Optional staleness invalidation reason")
	outPath := fs.String("out", "", "Optional path to write the agent-report/v1 JSON output")
	force := fs.Bool("force", false, "Overwrite --out if it already exists")
	pretty := fs.Bool("pretty", false, "Pretty-print JSON output")

	if err := fs.Parse(args); err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid compare flags: %v", err), map[string]any{"command": "compare"})
	}
	if fs.NArg() != 0 {
		return emitError(stdout, "compare accepts no positional arguments.", map[string]any{"command": "compare"})
	}
	if err := rejectBlankExplicitFlags(fs, "quorum-policy", "method-policy", "expect-source", "expect-recipe-digest", "expect-recipe-file", "policy-expires-at", "max-age", "stale-reason", "out"); err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "compare"})
	}
	if *quorumPolicyPath == "" {
		return emitError(stdout, "quorum compare requires --quorum-policy.", map[string]any{"command": "compare"})
	}

	qp, err := loadQuorumPolicyFile(*quorumPolicyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load quorum policy: %v", err), map[string]any{"command": "compare"})
	}
	mp := method.DefaultBytePolicy()
	if *methodPolicyPath != "" {
		mp, err = loadMethodPolicyFile(*methodPolicyPath)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to load method policy: %v", err), map[string]any{"command": "compare"})
		}
	}
	expRecipe, err := resolveExpectedRecipe(*expectRecipeDigest, *expectRecipeFile)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "compare"})
	}
	maxAgeSec, err := parseOptionalDurationSeconds(*maxAgeStr)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid --max-age: %v", err), map[string]any{"command": "compare"})
	}
	revs, err := loadRevocations(revPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "compare"})
	}
	revKeys, err := loadPublicKeys(revKeyPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "compare"})
	}

	artByBuilder := make(map[string]string, len(artifactMap))
	for _, spec := range artifactMap {
		bid, ap, err := parseKeyValueArg(spec)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Invalid --artifact-for: %v", err), map[string]any{"command": "compare"})
		}
		if _, dup := artByBuilder[bid]; dup {
			return emitError(stdout, fmt.Sprintf("Duplicate --artifact-for for builder %q.", bid), map[string]any{"command": "compare"})
		}
		artByBuilder[bid] = ap
	}

	builderBySigner := make(map[string]string, len(qp.Builders))
	for _, bp := range qp.Builders {
		builderBySigner[bp.Key.ID()] = bp.BuilderID
	}

	subs := make([]speculum.BuilderSubmission, 0, len(submissions)+len(attestations))
	for _, spec := range submissions {
		bid, attPath, err := parseKeyValueArg(spec)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Invalid --submission: %v", err), map[string]any{"command": "compare"})
		}
		parsed, err := loadAnyAttestationFile(attPath)
		if err != nil {
			return emitError(stdout, err.Error(), map[string]any{"command": "compare", "builder_id": bid})
		}
		subs = append(subs, speculum.BuilderSubmission{
			BuilderID:           bid,
			Attestation:         parsed.Classic,
			ExtendedAttestation: parsed.Extended,
			ArtifactPath:        artByBuilder[bid],
		})
	}
	for _, attPath := range attestations {
		parsed, err := loadAnyAttestationFile(attPath)
		if err != nil {
			return emitError(stdout, err.Error(), map[string]any{"command": "compare", "attestation": attPath})
		}
		bid, ok := builderBySigner[parsed.SignerID]
		if !ok {
			return emitError(stdout, fmt.Sprintf("Attestation %s signer %s does not match any pinned builder in quorum policy.", attPath, parsed.SignerID), map[string]any{"command": "compare"})
		}
		subs = append(subs, speculum.BuilderSubmission{
			BuilderID:           bid,
			Attestation:         parsed.Classic,
			ExtendedAttestation: parsed.Extended,
			ArtifactPath:        artByBuilder[bid],
		})
	}

	qRep := speculum.EvaluateQuorum(speculum.QuorumOptions{
		Policy:                 qp,
		MethodPolicy:           mp,
		Submissions:            subs,
		Revocations:            revs,
		RevocationKeys:         revKeys,
		StaleReason:            *staleReason,
		ExpectedSourceRevision: *expectSource,
		ExpectedRecipeDigest:   expRecipe,
		PolicyExpiresAtUTC:     *policyExpiresAt,
		MaxAgeSeconds:          maxAgeSec,
		RequireFiles:           *requireFiles,
		Now:                    time.Now().UTC(),
	})

	report := speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  qRep.Status,
		Summary: qRep.Summary,
		Result:  qRep,
	}
	if *outPath != "" {
		if err := writeReportFile(*outPath, report, *pretty, *force); err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to write report output: %v", err), map[string]any{
				"command": "compare",
				"out":     *outPath,
			})
		}
	}
	return emitReport(stdout, report, *pretty, exitCodeForVerdict(qRep.Verdict))
}

func runVerifyExtendedAttestation(
	attPath, keyPath, artifactPath, expectSource, expectRecipeDigest, expectRecipeFile,
	expectMethod, expectMethodPolicySHA256, maxAgeStr, staleReason string,
	revPaths, revKeyPaths []string,
	pretty bool, stdout io.Writer,
) int {
	parsed, err := loadAnyAttestationFile(attPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load attestation: %v", err), map[string]any{"command": "verify"})
	}
	pk, err := speculum.LoadPublicKey(keyPath)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Failed to load public key: %v", err), map[string]any{"command": "verify"})
	}
	att, pktHash, err := speculum.VerifyExtendedAttestation(parsed.Extended, pk.Public)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Extended attestation verification failed: %v", err), map[string]any{"command": "verify"})
	}
	if expectSource != "" && att.SourceRevision != expectSource {
		return emitError(stdout, fmt.Sprintf("Source revision %q disagrees with expected %q.", att.SourceRevision, expectSource), map[string]any{"command": "verify"})
	}
	expRecipe, err := resolveExpectedRecipe(expectRecipeDigest, expectRecipeFile)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "verify"})
	}
	if expRecipe != "" && att.RecipeDigest != expRecipe {
		return emitError(stdout, fmt.Sprintf("Recipe digest %s disagrees with expected %s.", att.RecipeDigest, expRecipe), map[string]any{"command": "verify"})
	}
	if expectMethod != "" && string(att.Method) != expectMethod {
		return emitError(stdout, fmt.Sprintf("Verification method %q disagrees with expected %q.", att.Method, expectMethod), map[string]any{"command": "verify"})
	}
	if expectMethodPolicySHA256 != "" && att.MethodPolicySHA256 != expectMethodPolicySHA256 {
		return emitError(stdout, fmt.Sprintf("Method policy SHA-256 %s disagrees with expected %s.", att.MethodPolicySHA256, expectMethodPolicySHA256), map[string]any{"command": "verify"})
	}
	if artifactPath != "" {
		fd, err := speculum.HashFile(artifactPath)
		if err != nil {
			return emitError(stdout, fmt.Sprintf("Failed to hash artifact: %v", err), map[string]any{"command": "verify"})
		}
		if fd.SHA256 != att.ArtifactSHA256 || fd.Size != att.ArtifactSize {
			return emitError(stdout, fmt.Sprintf("Local artifact %s does not match attested digest/size.", artifactPath), map[string]any{"command": "verify"})
		}
	}
	revs, err := loadRevocations(revPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "verify"})
	}
	revKeys, err := loadPublicKeys(revKeyPaths)
	if err != nil {
		return emitError(stdout, err.Error(), map[string]any{"command": "verify"})
	}
	maxAgeSec, err := parseOptionalDurationSeconds(maxAgeStr)
	if err != nil {
		return emitError(stdout, fmt.Sprintf("Invalid --max-age: %v", err), map[string]any{"command": "verify"})
	}

	lc := speculum.EvaluateLifecycle(speculum.LifecycleOptions{
		BaseVerdict:    speculum.VerdictReproduced,
		Now:            time.Now().UTC(),
		CreatedAtUTC:   att.CreatedAtUTC,
		ExpiresAtUTC:   att.ExpiresAtUTC,
		MaxAgeSeconds:  maxAgeSec,
		StaleReason:    staleReason,
		SignerIDs:      []string{att.SignerID},
		Ed25519SHA256s: []string{att.SignerEd25519Hash},
		ArtifactSHA256: att.ArtifactSHA256,
		RecipeDigest:   att.RecipeDigest,
		Revocations:    revs,
		RevocationKeys: revKeys,
	})
	return emitReport(stdout, speculum.AgentReport{
		Schema:  speculum.AgentReportSchema,
		Project: speculum.ProjectName,
		Status:  lc.Status,
		Summary: fmt.Sprintf("Extended attestation for %s (%s) verdict=%s.", att.ArtifactName, att.ArtifactSHA256[:12], lc.Verdict),
		Result: map[string]any{
			"command":     "verify",
			"verified":    lc.Verdict == speculum.VerdictReproduced,
			"verdict":     lc.Verdict,
			"packet_hash": pktHash,
			"attestation": att,
			"lifecycle":   lc,
		},
	}, pretty, exitCodeForVerdict(lc.Verdict))
}
