package method

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// PolicySchema is the canonical versioned schema identifier for MethodPolicy.
	PolicySchema = "speculum/method-policy/v1"

	// Canonicalizer identifiers for MethodStructural.
	CanonicalizerJSON            = "json-canon"
	CanonicalizerArchiveManifest = "archive-manifest"
	CanonicalizerELFSections     = "elf-sections"

	// NaN/Inf policy values for MethodNumerical.
	NaNInfReject        = "reject"
	NaNInfExactPosition = "exact_position"

	// Statistical metric identifiers for MethodStatistical.
	StatMetricMeanCI        = "mean_ci"
	StatMetricKSStat        = "ks_stat"
	StatMetricWasserstein   = "wasserstein"
	StatMetricPassRateDelta = "pass_rate_delta"

	// Bounds enforced on inputs and archives.
	MaxPolicyBytes        = 256 * 1024
	MaxRuleListLen        = 256
	MaxMetricsPerEvidence = 1024
	MaxEnvClaims          = 512
	MaxArchiveEntries     = 4096
	MaxArchiveBytes       = 64 << 20 // 64 MiB
)

// Kind identifies one of the 7 pre-agreed Speculum verification modes.
type Kind string

const (
	KindByte        Kind = "byte"
	KindStructural  Kind = "structural"
	KindBehavioral  Kind = "behavioral"
	KindNumerical   Kind = "numerical"
	KindStatistical Kind = "statistical"
	KindEnvironment Kind = "environment"
	KindProvenance  Kind = "provenance"
)

var (
	// ErrInvalidPolicy indicates a malformed, incomplete, or inconsistent MethodPolicy.
	ErrInvalidPolicy = errors.New("speculum/method: invalid method policy")

	// ErrInvalidEvidence indicates malformed, missing, or non-finite MethodEvidence.
	ErrInvalidEvidence = errors.New("speculum/method: invalid method evidence")

	// ErrUnsupportedCanonicalizer indicates an unknown structural canonicalizer.
	ErrUnsupportedCanonicalizer = errors.New("speculum/method: unsupported structural canonicalizer")
)

// AllKinds returns all 7 supported verification modes in canonical order.
func AllKinds() []Kind {
	return []Kind{
		KindByte,
		KindStructural,
		KindBehavioral,
		KindNumerical,
		KindStatistical,
		KindEnvironment,
		KindProvenance,
	}
}

// IsValidKind reports whether k is one of the 7 supported verification modes.
func IsValidKind(k Kind) bool {
	switch k {
	case KindByte, KindStructural, KindBehavioral, KindNumerical, KindStatistical, KindEnvironment, KindProvenance:
		return true
	default:
		return false
	}
}

// StructuralRule configures MethodStructural canonicalization.
type StructuralRule struct {
	AllowedDriftFields []string `json:"allowed_drift_fields,omitempty"`
	Canonicalizer      string   `json:"canonicalizer"` // json-canon|archive-manifest|elf-sections
}

// BehavioralRule configures MethodBehavioral trace comparison.
type BehavioralRule struct {
	InputVectorSHA256    string `json:"input_vector_sha256,omitempty"`
	ExpectedTraceSchema  string `json:"expected_trace_schema,omitempty"`
	RequireExactExitCode bool   `json:"require_exact_exit_code,omitempty"`
}

// NumericalTolerance configures MethodNumerical float comparison bounds.
//
// When MaxAbsError and/or MaxRelError are set, two finite values a and b match
// if |a - b| <= MaxAbsError + MaxRelError*max(|a|, |b|). When ULPTolerance > 0
// is also set, the IEEE-754 ULP distance must also be <= ULPTolerance. When
// only ULPTolerance > 0 is set, matching requires ulpDiff(a, b) <= ULPTolerance.
// When all three tolerances are zero, exact floating-point equality is required.
type NumericalTolerance struct {
	MaxAbsError  float64 `json:"max_abs_error,omitempty"`
	MaxRelError  float64 `json:"max_rel_error,omitempty"`
	ULPTolerance uint64  `json:"ulp_tolerance,omitempty"`
	NaNInfPolicy string  `json:"nan_inf_policy,omitempty"` // reject (default) | exact_position
}

// StatisticalTolerance configures MethodStatistical distributional checks.
type StatisticalTolerance struct {
	MinSamples          int     `json:"min_samples"`
	Metric              string  `json:"metric"` // mean_ci|ks_stat|wasserstein|pass_rate_delta
	Alpha               float64 `json:"alpha"`
	MaxDelta            float64 `json:"max_delta"`
	IndeterminateMargin float64 `json:"indeterminate_margin,omitempty"`
}

// EnvironmentPins configures MethodEnvironment toolchain and host pins.
type EnvironmentPins struct {
	GOOS            string   `json:"goos,omitempty"`
	GOARCH          string   `json:"goarch,omitempty"`
	CompilerDigest  string   `json:"compiler_digest,omitempty"`
	ToolchainDigest string   `json:"toolchain_digest,omitempty"`
	SysrootDigest   string   `json:"sysroot_digest,omitempty"`
	AllowedEnvVars  []string `json:"allowed_env_vars,omitempty"`
}

// ProvenancePins configures MethodProvenance attestation and SBOM pins.
type ProvenancePins struct {
	RequireSLSA       bool     `json:"require_slsa,omitempty"`
	RequireInToto     bool     `json:"require_intoto,omitempty"`
	RequireSBOM       bool     `json:"require_sbom,omitempty"`
	AllowedBuilderIDs []string `json:"allowed_builder_ids,omitempty"`
}

// Policy (also aliased as MethodSpec and MethodPolicy) defines the pre-agreed
// versioned verification contract pinned by builders and verifiers.
type Policy struct {
	Schema      string                `json:"schema"`
	Method      Kind                  `json:"method"`
	Structural  *StructuralRule       `json:"structural,omitempty"`
	Behavioral  *BehavioralRule       `json:"behavioral,omitempty"`
	Numerical   *NumericalTolerance   `json:"numerical,omitempty"`
	Statistical *StatisticalTolerance `json:"statistical,omitempty"`
	Environment *EnvironmentPins      `json:"environment,omitempty"`
	Provenance  *ProvenancePins       `json:"provenance,omitempty"`
}

// MethodSpec and MethodPolicy are canonical aliases for Policy.
type (
	MethodSpec   = Policy
	MethodPolicy = Policy
)

// MetricEntry is a single named floating-point observation.
type MetricEntry struct {
	Name  string  `json:"name"`
	Value float64 `json:"value"`
}

// EnvClaim is a single key-value build environment claim.
type EnvClaim struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Evidence carries mode-specific structured verification claims produced by a
// builder for non-byte verification modes.
type Evidence struct {
	StructuralDigest           string        `json:"structural_digest,omitempty"`
	BehavioralTranscriptSHA256 string        `json:"behavioral_transcript_sha256,omitempty"`
	BehavioralExitCode         *int          `json:"behavioral_exit_code,omitempty"`
	NumericMetrics             []MetricEntry `json:"numeric_metrics,omitempty"`
	StatSampleCount            int           `json:"stat_sample_count,omitempty"`
	StatMetrics                []MetricEntry `json:"stat_metrics,omitempty"`
	EnvironmentClaims          []EnvClaim    `json:"environment_claims,omitempty"`
	ToolchainDigest            string        `json:"toolchain_digest,omitempty"`
	ProvenanceDigest           string        `json:"provenance_digest,omitempty"`
	ProvenanceFormat           string        `json:"provenance_format,omitempty"`
	InputVectorSHA256          string        `json:"input_vector_sha256,omitempty"`
	TraceSchema                string        `json:"trace_schema,omitempty"`
	SLSAStatementDigest        string        `json:"slsa_statement_digest,omitempty"`
	InTotoStatementDigest      string        `json:"intoto_statement_digest,omitempty"`
	SBOMDigest                 string        `json:"sbom_digest,omitempty"`
	BuilderID                  string        `json:"builder_id,omitempty"`
}

// DefaultBytePolicy returns the canonical pre-agreed policy for exact byte
// verification.
func DefaultBytePolicy() Policy {
	return Policy{
		Schema: PolicySchema,
		Method: KindByte,
	}
}

// Canonical validates p and returns a deterministically normalized deep copy
// suitable for canonical JSON marshaling and SHA-256 hashing.
func (p Policy) Canonical() (Policy, error) {
	out := Policy{
		Schema: p.Schema,
		Method: p.Method,
	}
	if out.Schema == "" {
		out.Schema = PolicySchema
	}
	if out.Schema != PolicySchema {
		return Policy{}, fmt.Errorf("%w: unexpected schema %q", ErrInvalidPolicy, out.Schema)
	}
	if !IsValidKind(out.Method) {
		return Policy{}, fmt.Errorf("%w: unsupported method %q", ErrInvalidPolicy, out.Method)
	}

	// Fail closed if any rule belonging to a different method is populated.
	if out.Method != KindStructural && p.Structural != nil {
		return Policy{}, fmt.Errorf("%w: structural rule not allowed for method %q", ErrInvalidPolicy, out.Method)
	}
	if out.Method != KindBehavioral && p.Behavioral != nil {
		return Policy{}, fmt.Errorf("%w: behavioral rule not allowed for method %q", ErrInvalidPolicy, out.Method)
	}
	if out.Method != KindNumerical && p.Numerical != nil {
		return Policy{}, fmt.Errorf("%w: numerical rule not allowed for method %q", ErrInvalidPolicy, out.Method)
	}
	if out.Method != KindStatistical && p.Statistical != nil {
		return Policy{}, fmt.Errorf("%w: statistical rule not allowed for method %q", ErrInvalidPolicy, out.Method)
	}
	if out.Method != KindEnvironment && p.Environment != nil {
		return Policy{}, fmt.Errorf("%w: environment rule not allowed for method %q", ErrInvalidPolicy, out.Method)
	}
	if out.Method != KindProvenance && p.Provenance != nil {
		return Policy{}, fmt.Errorf("%w: provenance rule not allowed for method %q", ErrInvalidPolicy, out.Method)
	}

	switch out.Method {
	case KindByte:
		return out, nil

	case KindStructural:
		if p.Structural == nil {
			return Policy{}, fmt.Errorf("%w: structural policy requires structural rule", ErrInvalidPolicy)
		}
		switch p.Structural.Canonicalizer {
		case CanonicalizerJSON, CanonicalizerArchiveManifest, CanonicalizerELFSections:
		default:
			return Policy{}, fmt.Errorf("%w: %w: %q", ErrInvalidPolicy, ErrUnsupportedCanonicalizer, p.Structural.Canonicalizer)
		}
		fields, err := canonicalStringList("allowed_drift_fields", p.Structural.AllowedDriftFields)
		if err != nil {
			return Policy{}, err
		}
		out.Structural = &StructuralRule{
			AllowedDriftFields: fields,
			Canonicalizer:      p.Structural.Canonicalizer,
		}

	case KindBehavioral:
		if p.Behavioral == nil {
			return Policy{}, fmt.Errorf("%w: behavioral policy requires behavioral rule", ErrInvalidPolicy)
		}
		if p.Behavioral.InputVectorSHA256 != "" {
			if err := validateSHA256("input_vector_sha256", p.Behavioral.InputVectorSHA256); err != nil {
				return Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
			}
		}
		if p.Behavioral.ExpectedTraceSchema != "" {
			if err := validateCleanText("expected_trace_schema", p.Behavioral.ExpectedTraceSchema, 256); err != nil {
				return Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
			}
		}
		cp := *p.Behavioral
		out.Behavioral = &cp

	case KindNumerical:
		if p.Numerical == nil {
			return Policy{}, fmt.Errorf("%w: numerical policy requires numerical tolerance", ErrInvalidPolicy)
		}
		if math.IsNaN(p.Numerical.MaxAbsError) || math.IsInf(p.Numerical.MaxAbsError, 0) || p.Numerical.MaxAbsError < 0 {
			return Policy{}, fmt.Errorf("%w: max_abs_error must be finite and >= 0", ErrInvalidPolicy)
		}
		if math.IsNaN(p.Numerical.MaxRelError) || math.IsInf(p.Numerical.MaxRelError, 0) || p.Numerical.MaxRelError < 0 {
			return Policy{}, fmt.Errorf("%w: max_rel_error must be finite and >= 0", ErrInvalidPolicy)
		}
		nanPolicy := p.Numerical.NaNInfPolicy
		if nanPolicy == "" {
			nanPolicy = NaNInfReject
		}
		if nanPolicy != NaNInfReject && nanPolicy != NaNInfExactPosition {
			return Policy{}, fmt.Errorf("%w: unsupported nan_inf_policy %q", ErrInvalidPolicy, nanPolicy)
		}
		out.Numerical = &NumericalTolerance{
			MaxAbsError:  normalizeZeroFloat(p.Numerical.MaxAbsError),
			MaxRelError:  normalizeZeroFloat(p.Numerical.MaxRelError),
			ULPTolerance: p.Numerical.ULPTolerance,
			NaNInfPolicy: nanPolicy,
		}

	case KindStatistical:
		if p.Statistical == nil {
			return Policy{}, fmt.Errorf("%w: statistical policy requires statistical tolerance", ErrInvalidPolicy)
		}
		if p.Statistical.MinSamples < 1 {
			return Policy{}, fmt.Errorf("%w: min_samples must be >= 1", ErrInvalidPolicy)
		}
		switch p.Statistical.Metric {
		case StatMetricMeanCI, StatMetricKSStat, StatMetricWasserstein, StatMetricPassRateDelta:
		default:
			return Policy{}, fmt.Errorf("%w: unsupported statistical metric %q", ErrInvalidPolicy, p.Statistical.Metric)
		}
		if math.IsNaN(p.Statistical.Alpha) || math.IsInf(p.Statistical.Alpha, 0) || p.Statistical.Alpha <= 0 || p.Statistical.Alpha >= 1 {
			return Policy{}, fmt.Errorf("%w: alpha must be in (0, 1)", ErrInvalidPolicy)
		}
		if math.IsNaN(p.Statistical.MaxDelta) || math.IsInf(p.Statistical.MaxDelta, 0) || p.Statistical.MaxDelta < 0 {
			return Policy{}, fmt.Errorf("%w: max_delta must be finite and >= 0", ErrInvalidPolicy)
		}
		if math.IsNaN(p.Statistical.IndeterminateMargin) || math.IsInf(p.Statistical.IndeterminateMargin, 0) || p.Statistical.IndeterminateMargin < 0 {
			return Policy{}, fmt.Errorf("%w: indeterminate_margin must be finite and >= 0", ErrInvalidPolicy)
		}
		out.Statistical = &StatisticalTolerance{
			MinSamples:          p.Statistical.MinSamples,
			Metric:              p.Statistical.Metric,
			Alpha:               normalizeZeroFloat(p.Statistical.Alpha),
			MaxDelta:            normalizeZeroFloat(p.Statistical.MaxDelta),
			IndeterminateMargin: normalizeZeroFloat(p.Statistical.IndeterminateMargin),
		}

	case KindEnvironment:
		if p.Environment == nil {
			return Policy{}, fmt.Errorf("%w: environment policy requires environment pins", ErrInvalidPolicy)
		}
		if p.Environment.GOOS != "" {
			if err := validateCleanText("goos", p.Environment.GOOS, 64); err != nil {
				return Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
			}
		}
		if p.Environment.GOARCH != "" {
			if err := validateCleanText("goarch", p.Environment.GOARCH, 64); err != nil {
				return Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
			}
		}
		if p.Environment.CompilerDigest != "" {
			if err := validateSHA256("compiler_digest", p.Environment.CompilerDigest); err != nil {
				return Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
			}
		}
		if p.Environment.ToolchainDigest != "" {
			if err := validateSHA256("toolchain_digest", p.Environment.ToolchainDigest); err != nil {
				return Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
			}
		}
		if p.Environment.SysrootDigest != "" {
			if err := validateSHA256("sysroot_digest", p.Environment.SysrootDigest); err != nil {
				return Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
			}
		}
		allowed, err := canonicalStringList("allowed_env_vars", p.Environment.AllowedEnvVars)
		if err != nil {
			return Policy{}, err
		}
		if p.Environment.GOOS == "" && p.Environment.GOARCH == "" && p.Environment.CompilerDigest == "" && p.Environment.ToolchainDigest == "" && p.Environment.SysrootDigest == "" && len(allowed) == 0 {
			return Policy{}, fmt.Errorf("%w: environment pins must specify at least one pin", ErrInvalidPolicy)
		}
		out.Environment = &EnvironmentPins{
			GOOS:            p.Environment.GOOS,
			GOARCH:          p.Environment.GOARCH,
			CompilerDigest:  p.Environment.CompilerDigest,
			ToolchainDigest: p.Environment.ToolchainDigest,
			SysrootDigest:   p.Environment.SysrootDigest,
			AllowedEnvVars:  allowed,
		}

	case KindProvenance:
		if p.Provenance == nil {
			return Policy{}, fmt.Errorf("%w: provenance policy requires provenance pins", ErrInvalidPolicy)
		}
		builders, err := canonicalStringList("allowed_builder_ids", p.Provenance.AllowedBuilderIDs)
		if err != nil {
			return Policy{}, err
		}
		if !p.Provenance.RequireSLSA && !p.Provenance.RequireInToto && !p.Provenance.RequireSBOM && len(builders) == 0 {
			return Policy{}, fmt.Errorf("%w: provenance pins must enforce at least one requirement", ErrInvalidPolicy)
		}
		out.Provenance = &ProvenancePins{
			RequireSLSA:       p.Provenance.RequireSLSA,
			RequireInToto:     p.Provenance.RequireInToto,
			RequireSBOM:       p.Provenance.RequireSBOM,
			AllowedBuilderIDs: builders,
		}
	}

	return out, nil
}

// Validate verifies that p is a valid versioned MethodPolicy.
func (p Policy) Validate() error {
	_, err := p.Canonical()
	return err
}

// CanonicalJSON validates p and returns its deterministic compact JSON encoding.
func (p Policy) CanonicalJSON() ([]byte, error) {
	c, err := p.Canonical()
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal canonical policy: %v", ErrInvalidPolicy, err)
	}
	if len(raw) > MaxPolicyBytes {
		return nil, fmt.Errorf("%w: policy exceeds %d bytes", ErrInvalidPolicy, MaxPolicyBytes)
	}
	return raw, nil
}

// Digest returns the canonical lowercase hex SHA-256 digest of p.
func (p Policy) Digest() (string, error) {
	raw, err := p.CanonicalJSON()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ParsePolicy strictly decodes a JSON-serialized Policy, rejecting unknown
// fields, duplicate/case-variant keys, and trailing data.
func ParsePolicy(data []byte) (Policy, error) {
	if len(data) == 0 {
		return Policy{}, fmt.Errorf("%w: empty policy JSON", ErrInvalidPolicy)
	}
	if len(data) > MaxPolicyBytes {
		return Policy{}, fmt.Errorf("%w: policy JSON exceeds %d bytes", ErrInvalidPolicy, MaxPolicyBytes)
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return Policy{}, fmt.Errorf("%w: trailing JSON data", ErrInvalidPolicy)
	}
	return p.Canonical()
}

// CanonicalizeJSON parses raw JSON, removes any object keys matching
// allowedDriftFields (either bare key name or dot-separated path), and returns
// deterministic compact JSON with lexicographically sorted keys and its SHA-256.
func CanonicalizeJSON(raw []byte, allowedDriftFields []string) ([]byte, string, error) {
	if len(raw) == 0 {
		return nil, "", fmt.Errorf("%w: empty JSON input", ErrInvalidEvidence)
	}
	if len(raw) > MaxArchiveBytes {
		return nil, "", fmt.Errorf("%w: JSON input exceeds max size", ErrInvalidEvidence)
	}
	if err := rejectDuplicateJSONKeys(raw); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, "", fmt.Errorf("%w: decode JSON: %v", ErrInvalidEvidence, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, "", fmt.Errorf("%w: trailing JSON data", ErrInvalidEvidence)
	}

	driftSet := make(map[string]struct{}, len(allowedDriftFields))
	for _, f := range allowedDriftFields {
		driftSet[f] = struct{}{}
	}
	cleaned := stripJSONDrift(val, "", driftSet)
	out, err := json.Marshal(cleaned)
	if err != nil {
		return nil, "", fmt.Errorf("%w: marshal canonical JSON: %v", ErrInvalidEvidence, err)
	}
	sum := sha256.Sum256(out)
	return out, hex.EncodeToString(sum[:]), nil
}

func stripJSONDrift(v any, prefix string, drift map[string]struct{}) any {
	switch tv := v.(type) {
	case map[string]any:
		res := make(map[string]any, len(tv))
		for k, child := range tv {
			full := k
			if prefix != "" {
				full = prefix + "." + k
			}
			if _, dropKey := drift[k]; dropKey {
				continue
			}
			if _, dropPath := drift[full]; dropPath {
				continue
			}
			res[k] = stripJSONDrift(child, full, drift)
		}
		return res
	case []any:
		res := make([]any, len(tv))
		for i, elem := range tv {
			res[i] = stripJSONDrift(elem, prefix, drift)
		}
		return res
	default:
		return v
	}
}

// CanonicalizeArchiveManifest reads a ZIP archive deterministically (ignoring
// timestamps/modes/extra fields or explicit paths listed in allowedDriftFields)
// and computes a canonical entry manifest and its SHA-256 digest.
func CanonicalizeArchiveManifest(zipBytes []byte, allowedDriftFields []string) ([]byte, string, error) {
	if len(zipBytes) == 0 {
		return nil, "", fmt.Errorf("%w: empty ZIP archive", ErrInvalidEvidence)
	}
	if len(zipBytes) > MaxArchiveBytes {
		return nil, "", fmt.Errorf("%w: ZIP archive exceeds max size", ErrInvalidEvidence)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, "", fmt.Errorf("%w: open ZIP archive: %v", ErrInvalidEvidence, err)
	}
	if len(zr.File) > MaxArchiveEntries {
		return nil, "", fmt.Errorf("%w: ZIP archive exceeds %d entries", ErrInvalidEvidence, MaxArchiveEntries)
	}

	driftSet := make(map[string]struct{}, len(allowedDriftFields))
	for _, f := range allowedDriftFields {
		driftSet[f] = struct{}{}
	}
	_, ignoreMode := driftSet["mode"]
	_, ignoreMtime := driftSet["mtime"]

	type entryRow struct {
		name string
		line string
	}
	rows := make([]entryRow, 0, len(zr.File))
	seen := make(map[string]struct{}, len(zr.File))
	var totalRead int64

	for _, f := range zr.File {
		if strings.Contains(f.Name, "\\") || strings.ContainsRune(f.Name, 0) || strings.HasPrefix(f.Name, "/") {
			return nil, "", fmt.Errorf("%w: unsafe ZIP path %q", ErrInvalidEvidence, f.Name)
		}
		clean := path.Clean(f.Name)
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, "", fmt.Errorf("%w: path traversal in ZIP entry %q", ErrInvalidEvidence, f.Name)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if _, dup := seen[clean]; dup {
			return nil, "", fmt.Errorf("%w: duplicate ZIP entry %q", ErrInvalidEvidence, clean)
		}
		seen[clean] = struct{}{}
		if _, skip := driftSet[clean]; skip {
			continue
		}

		rc, err := f.Open()
		if err != nil {
			return nil, "", fmt.Errorf("%w: open ZIP entry %q: %v", ErrInvalidEvidence, clean, err)
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(rc, MaxArchiveBytes-totalRead+1))
		_ = rc.Close()
		if err != nil {
			return nil, "", fmt.Errorf("%w: read ZIP entry %q: %v", ErrInvalidEvidence, clean, err)
		}
		totalRead += n
		if totalRead > MaxArchiveBytes {
			return nil, "", fmt.Errorf("%w: uncompressed ZIP total exceeds %d bytes", ErrInvalidEvidence, MaxArchiveBytes)
		}

		modeStr := fmt.Sprintf("%04o", f.Mode().Perm())
		if ignoreMode {
			modeStr = "-"
		}
		mtimeStr := fmt.Sprintf("%d", f.Modified.UTC().Unix())
		if ignoreMtime {
			mtimeStr = "-"
		}
		rows = append(rows, entryRow{
			name: clean,
			line: fmt.Sprintf("%s:%s:%d:%s:%s", clean, hex.EncodeToString(h.Sum(nil)), n, modeStr, mtimeStr),
		})
	}

	slices.SortFunc(rows, func(a, b entryRow) int {
		return strings.Compare(a.name, b.name)
	})

	var buf bytes.Buffer
	buf.WriteString("speculum/archive-manifest/v1\n")
	for _, r := range rows {
		buf.WriteString(r.line)
		buf.WriteByte('\n')
	}
	out := buf.Bytes()
	sum := sha256.Sum256(out)
	return out, hex.EncodeToString(sum[:]), nil
}

// CanonicalizeELFSections parses an ELF binary using Go's stdlib debug/elf,
// strips sections matched by allowedDriftFields (exact match or trailing '*'
// prefix match such as ".debug_*"), and returns a deterministic section table
// digest without invoking any external tools.
func CanonicalizeELFSections(elfBytes []byte, allowedDriftFields []string) ([]byte, string, error) {
	if len(elfBytes) == 0 {
		return nil, "", fmt.Errorf("%w: empty ELF input", ErrInvalidEvidence)
	}
	if len(elfBytes) > MaxArchiveBytes {
		return nil, "", fmt.Errorf("%w: ELF input exceeds max size", ErrInvalidEvidence)
	}
	ef, err := elf.NewFile(bytes.NewReader(elfBytes))
	if err != nil {
		return nil, "", fmt.Errorf("%w: parse ELF: %v", ErrInvalidEvidence, err)
	}
	defer ef.Close()

	type secRow struct {
		sortKey string
		line    string
	}
	rows := make([]secRow, 0, len(ef.Sections))
	for i, s := range ef.Sections {
		if s == nil || s.Type == elf.SHT_NULL {
			continue
		}
		if matchesDriftPattern(s.Name, allowedDriftFields) {
			continue
		}
		var secDigest string
		if s.Type == elf.SHT_NOBITS {
			secDigest = "nobits"
		} else {
			if s.Size > MaxArchiveBytes {
				return nil, "", fmt.Errorf("%w: ELF section %q exceeds max size", ErrInvalidEvidence, s.Name)
			}
			data, err := s.Data()
			if err != nil {
				return nil, "", fmt.Errorf("%w: read ELF section %q: %v", ErrInvalidEvidence, s.Name, err)
			}
			sum := sha256.Sum256(data)
			secDigest = hex.EncodeToString(sum[:])
		}
		rows = append(rows, secRow{
			sortKey: fmt.Sprintf("%s#%06d", s.Name, i),
			line:    fmt.Sprintf("%s:%d:%d:%d:%s", s.Name, uint32(s.Type), uint64(s.Flags), s.Size, secDigest),
		})
	}
	slices.SortFunc(rows, func(a, b secRow) int {
		return strings.Compare(a.sortKey, b.sortKey)
	})

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "speculum/elf-sections/v1:%s:%s:%s\n", ef.Class, ef.Data, ef.Machine)
	for _, r := range rows {
		buf.WriteString(r.line)
		buf.WriteByte('\n')
	}
	out := buf.Bytes()
	sum := sha256.Sum256(out)
	return out, hex.EncodeToString(sum[:]), nil
}

func matchesDriftPattern(name string, patterns []string) bool {
	for _, p := range patterns {
		if strings.HasSuffix(p, "*") {
			if strings.HasPrefix(name, strings.TrimSuffix(p, "*")) {
				return true
			}
			continue
		}
		if name == p {
			return true
		}
	}
	return false
}

func canonicalStringList(field string, in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxRuleListLen {
		return nil, fmt.Errorf("%w: %s length %d exceeds max %d", ErrInvalidPolicy, field, len(in), MaxRuleListLen)
	}
	out := make([]string, len(in))
	copy(out, in)
	for _, s := range out {
		if err := validateCleanText(field, s, 256); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
		}
	}
	slices.Sort(out)
	for i := 1; i < len(out); i++ {
		if out[i] == out[i-1] {
			return nil, fmt.Errorf("%w: duplicate entry %q in %s", ErrInvalidPolicy, out[i], field)
		}
	}
	return out, nil
}

func normalizeZeroFloat(f float64) float64 {
	if f == 0 {
		return 0 // collapses -0.0 into +0.0
	}
	return f
}

func validateSHA256(field, s string) error {
	if len(s) != 64 {
		return fmt.Errorf("%s must be 64 lowercase hex characters, got %d", field, len(s))
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("%s must contain only lowercase hex characters", field)
		}
	}
	return nil
}

func validateCleanText(field, s string, maxLen int) error {
	if s == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if len(s) > maxLen {
		return fmt.Errorf("%s exceeds %d bytes", field, maxLen)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s must be valid UTF-8", field)
	}
	if strings.TrimSpace(s) != s {
		return fmt.Errorf("%s must not have leading/trailing whitespace", field)
	}
	for _, r := range s {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%s contains control characters", field)
		}
	}
	return nil
}

func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSONValue(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing token in JSON")
	}
	return nil
}

func walkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]string)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("non-string JSON object key")
			}
			lower := strings.ToLower(key)
			if prev, dup := seen[lower]; dup {
				return fmt.Errorf("duplicate or case-variant JSON key %q (conflicts with %q)", key, prev)
			}
			seen[lower] = key
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}
