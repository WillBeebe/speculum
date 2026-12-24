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
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	methodfari "github.com/WillBeebe/speculum/internal/fari5wave4/method"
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
	ok, err := methodfari.TryIsValidKind(string(k))
	return err == nil && ok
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
	in := methodfari.PolicyIn{Schema: p.Schema, Method: string(p.Method)}
	utf8OK := utf8.ValidString(p.Schema) && utf8.ValidString(string(p.Method))
	if p.Structural != nil {
		in.HasStructural, in.StructuralCanon, in.StructuralDrift = true, p.Structural.Canonicalizer, p.Structural.AllowedDriftFields
		utf8OK = utf8OK && utf8.ValidString(p.Structural.Canonicalizer) && sliceUTF8Valid(p.Structural.AllowedDriftFields)
	}
	if p.Behavioral != nil {
		in.HasBehavioral, in.BehInputSha, in.BehTraceSchema, in.BehReqExit = true, p.Behavioral.InputVectorSHA256, p.Behavioral.ExpectedTraceSchema, p.Behavioral.RequireExactExitCode
		utf8OK = utf8OK && utf8.ValidString(p.Behavioral.InputVectorSHA256) && utf8.ValidString(p.Behavioral.ExpectedTraceSchema)
	}
	if p.Numerical != nil {
		in.HasNumerical, in.NumMaxAbs, in.NumMaxRel, in.NumUlp, in.NumNanPolicy = true, p.Numerical.MaxAbsError, p.Numerical.MaxRelError, p.Numerical.ULPTolerance, p.Numerical.NaNInfPolicy
		utf8OK = utf8OK && utf8.ValidString(p.Numerical.NaNInfPolicy)
	}
	if p.Statistical != nil {
		in.HasStatistical, in.StatMinSamples, in.StatMetric, in.StatAlpha, in.StatMaxDelta, in.StatMargin = true, int64(p.Statistical.MinSamples), p.Statistical.Metric, p.Statistical.Alpha, p.Statistical.MaxDelta, p.Statistical.IndeterminateMargin
		utf8OK = utf8OK && utf8.ValidString(p.Statistical.Metric)
	}
	if p.Environment != nil {
		e := p.Environment
		in.HasEnvironment, in.EnvGoos, in.EnvGoarch, in.EnvCompiler, in.EnvToolchain, in.EnvSysroot, in.EnvAllowed = true, e.GOOS, e.GOARCH, e.CompilerDigest, e.ToolchainDigest, e.SysrootDigest, e.AllowedEnvVars
		utf8OK = utf8OK && utf8.ValidString(e.GOOS) && utf8.ValidString(e.GOARCH) && utf8.ValidString(e.CompilerDigest) && utf8.ValidString(e.ToolchainDigest) && utf8.ValidString(e.SysrootDigest) && sliceUTF8Valid(e.AllowedEnvVars)
	}
	if p.Provenance != nil {
		in.HasProvenance, in.ProvSlsa, in.ProvIntoto, in.ProvSbom, in.ProvBuilders = true, p.Provenance.RequireSLSA, p.Provenance.RequireInToto, p.Provenance.RequireSBOM, p.Provenance.AllowedBuilderIDs
		utf8OK = utf8OK && sliceUTF8Valid(p.Provenance.AllowedBuilderIDs)
	}
	res, err := methodfari.TryCanonicalizePolicy(in, utf8OK)
	if err != nil {
		return Policy{}, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	if !res.Ok {
		if res.UnsupportedCanon {
			return Policy{}, fmt.Errorf("%w: %w: %s", ErrInvalidPolicy, ErrUnsupportedCanonicalizer, res.Message)
		}
		return Policy{}, fmt.Errorf("%w: %s", ErrInvalidPolicy, res.Message)
	}
	out := Policy{Schema: res.Schema, Method: p.Method}
	sorted := res.SortedList
	if len(sorted) == 0 {
		sorted = nil
	}
	switch p.Method {
	case KindStructural:
		out.Structural = &StructuralRule{AllowedDriftFields: sorted, Canonicalizer: p.Structural.Canonicalizer}
	case KindBehavioral:
		cp := *p.Behavioral
		out.Behavioral = &cp
	case KindNumerical:
		out.Numerical = &NumericalTolerance{MaxAbsError: res.NormMaxAbs, MaxRelError: res.NormMaxRel, ULPTolerance: p.Numerical.ULPTolerance, NaNInfPolicy: res.NanPolicy}
	case KindStatistical:
		out.Statistical = &StatisticalTolerance{MinSamples: p.Statistical.MinSamples, Metric: p.Statistical.Metric, Alpha: res.NormAlpha, MaxDelta: res.NormMaxDelta, IndeterminateMargin: res.NormMargin}
	case KindEnvironment:
		cp := *p.Environment
		cp.AllowedEnvVars = sorted
		out.Environment = &cp
	case KindProvenance:
		cp := *p.Provenance
		cp.AllowedBuilderIDs = sorted
		out.Provenance = &cp
	}
	return out, nil
}

func sliceUTF8Valid(xs []string) bool {
	for _, s := range xs {
		if !utf8.ValidString(s) {
			return false
		}
	}
	return true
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
	ok, err := methodfari.TryMatchesDriftPattern(name, patterns)
	return err == nil && ok
}

func validateSHA256(field, s string) error {
	res, err := methodfari.TryValidateSha256(field, s)
	if err != nil {
		return fmt.Errorf("%s: %v", field, err)
	}
	if !res.Ok {
		return errors.New(res.Message)
	}
	return nil
}

func validateCleanText(field, s string, maxLen int) error {
	res, err := methodfari.TryValidateCleanText(field, s, uint64(maxLen), utf8.ValidString(s))
	if err != nil {
		return fmt.Errorf("%s: %v", field, err)
	}
	if !res.Ok {
		return errors.New(res.Message)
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
