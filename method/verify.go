package method

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	methodfari "github.com/WillBeebe/speculum/internal/fari5wave4/method"
)

// Outcome classifies the deterministic verification result for a pair or single input.
type Outcome string

const (
	OutcomeMatch        Outcome = "match"
	OutcomeMismatch     Outcome = "mismatch"
	OutcomeInconclusive Outcome = "inconclusive"
	OutcomeInvalid      Outcome = "invalid"
)

// Input binds a single builder's artifact digest/bytes and mode-specific
// Evidence for evaluation under a pre-agreed Policy.
type Input struct {
	BuilderID      string
	ArtifactSHA256 string
	ArtifactSize   int64
	ArtifactBytes  []byte // optional raw artifact bytes for structural canonicalization
	Evidence       *Evidence
}

// NormalizedInput is the validated, normalized view of one builder's Input
// under a Policy.
type NormalizedInput struct {
	BuilderID        string
	ArtifactSHA256   string
	ArtifactSize     int64
	EquivalenceKey   string
	Inconclusive     bool
	InconclusiveNote string
	Evidence         Evidence
}

// ComparisonResult captures deterministic pairwise verification under Policy.
type ComparisonResult struct {
	Method         Kind               `json:"method"`
	PolicySHA256   string             `json:"policy_sha256"`
	Outcome        Outcome            `json:"outcome"`
	Matched        bool               `json:"matched"`
	Inconclusive   bool               `json:"inconclusive,omitempty"`
	EquivalenceKey string             `json:"equivalence_key,omitempty"`
	Detail         string             `json:"detail"`
	ObservedDeltas map[string]float64 `json:"observed_deltas,omitempty"`
	Issues         []string           `json:"issues,omitempty"`
}

// ClusterGroup represents one equivalence cluster of builders under Policy.
type ClusterGroup struct {
	Key        string   `json:"key"`
	BuilderIDs []string `json:"builder_ids"`
}

// ClusterResult summarizes deterministic multi-builder equivalence clustering.
type ClusterResult struct {
	Method            Kind           `json:"method"`
	PolicySHA256      string         `json:"policy_sha256"`
	Clusters          []ClusterGroup `json:"clusters"`
	EquivalenceKeys   map[string]string
	HasConflict       bool
	HasIndeterminate  bool
	IndeterminateNote string
}

// ValidateEvidence validates that ev is well-formed for policy (without
// requiring a second builder).
func ValidateEvidence(policy Policy, ev Evidence) error {
	_, err := NormalizeInput(policy, Input{
		BuilderID:      "validate",
		ArtifactSHA256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		ArtifactSize:   0,
		Evidence:       &ev,
	})
	return err
}

// NormalizeInput validates a builder's Input against policy, enforces
// single-builder invariants (such as EnvironmentPins and ProvenancePins), and
// derives a canonical EquivalenceKey for exact-key modes.
func NormalizeInput(policy Policy, in Input) (NormalizedInput, error) {
	p, err := policy.Canonical()
	if err != nil {
		return NormalizedInput{}, err
	}
	if err := validateSHA256("artifact_sha256", in.ArtifactSHA256); err != nil {
		return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
	}
	if in.ArtifactSize < 0 {
		return NormalizedInput{}, fmt.Errorf("%w: artifact_size must be >= 0", ErrInvalidEvidence)
	}

	var ev Evidence
	if in.Evidence != nil {
		ev = *in.Evidence
	}

	norm := NormalizedInput{
		BuilderID:      in.BuilderID,
		ArtifactSHA256: in.ArtifactSHA256,
		ArtifactSize:   in.ArtifactSize,
		Evidence:       ev,
	}

	switch p.Method {
	case KindByte:
		norm.EquivalenceKey = fmt.Sprintf("byte:%s:%d", in.ArtifactSHA256, in.ArtifactSize)
		return norm, nil

	case KindStructural:
		digest := ev.StructuralDigest
		if len(in.ArtifactBytes) > 0 {
			computed, err := computeStructuralDigest(p.Structural, in.ArtifactBytes)
			if err != nil {
				return NormalizedInput{}, err
			}
			if digest != "" {
				if err := validateSHA256("structural_digest", digest); err != nil {
					return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
				}
				if digest != computed {
					return NormalizedInput{}, fmt.Errorf("%w: structural_digest %s does not match canonicalized artifact %s", ErrInvalidEvidence, digest, computed)
				}
			}
			digest = computed
		} else {
			if err := validateSHA256("structural_digest", digest); err != nil {
				return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
			}
		}
		norm.Evidence.StructuralDigest = digest
		norm.EquivalenceKey = fmt.Sprintf("structural:%s:%s", p.Structural.Canonicalizer, digest)
		return norm, nil

	case KindBehavioral:
		if err := validateSHA256("behavioral_transcript_sha256", ev.BehavioralTranscriptSHA256); err != nil {
			return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
		}
		if p.Behavioral.InputVectorSHA256 != "" {
			if ev.InputVectorSHA256 != "" && ev.InputVectorSHA256 != p.Behavioral.InputVectorSHA256 {
				return NormalizedInput{}, fmt.Errorf("%w: input_vector_sha256 %s != pinned %s", ErrInvalidEvidence, ev.InputVectorSHA256, p.Behavioral.InputVectorSHA256)
			}
		}
		if p.Behavioral.ExpectedTraceSchema != "" {
			if ev.TraceSchema != "" && ev.TraceSchema != p.Behavioral.ExpectedTraceSchema {
				return NormalizedInput{}, fmt.Errorf("%w: trace_schema %q != expected %q", ErrInvalidEvidence, ev.TraceSchema, p.Behavioral.ExpectedTraceSchema)
			}
		}
		exitPart := "*"
		if p.Behavioral.RequireExactExitCode {
			if ev.BehavioralExitCode == nil {
				return NormalizedInput{}, fmt.Errorf("%w: behavioral_exit_code is required by policy", ErrInvalidEvidence)
			}
			exitPart = fmt.Sprintf("%d", *ev.BehavioralExitCode)
		}
		norm.EquivalenceKey = fmt.Sprintf("behavioral:%s:%s", ev.BehavioralTranscriptSHA256, exitPart)
		return norm, nil

	case KindNumerical:
		allowNonFinite := p.Numerical.NaNInfPolicy == NaNInfExactPosition
		metrics, err := validateMetrics("numeric_metrics", ev.NumericMetrics, allowNonFinite)
		if err != nil {
			return NormalizedInput{}, err
		}
		norm.Evidence.NumericMetrics = metrics
		norm.EquivalenceKey = "numerical:" + hashMetrics(metrics)
		return norm, nil

	case KindStatistical:
		metrics, err := validateMetrics("stat_metrics", ev.StatMetrics, false)
		if err != nil {
			return NormalizedInput{}, err
		}
		if ev.StatSampleCount < 0 {
			return NormalizedInput{}, fmt.Errorf("%w: stat_sample_count must be >= 0", ErrInvalidEvidence)
		}
		norm.Evidence.StatMetrics = metrics
		norm.EquivalenceKey = "statistical:" + p.Statistical.Metric + ":" + hashMetrics(metrics)
		if ev.StatSampleCount < p.Statistical.MinSamples {
			norm.Inconclusive = true
			norm.InconclusiveNote = fmt.Sprintf("stat_sample_count %d < required min_samples %d", ev.StatSampleCount, p.Statistical.MinSamples)
		}
		return norm, nil

	case KindEnvironment:
		claims, err := validateEnvClaims(ev.EnvironmentClaims)
		if err != nil {
			return NormalizedInput{}, err
		}
		pins := p.Environment
		fClaims := make([]methodfari.EnvClaimItem, len(claims))
		for i, c := range claims {
			fClaims[i] = methodfari.EnvClaimItem{Key: c.Key, Value: c.Value}
		}
		res, err := methodfari.TryCheckEnvPinsAndAllowed(fClaims, ev.ToolchainDigest, pins.GOOS, pins.GOARCH, pins.CompilerDigest, pins.ToolchainDigest, pins.SysrootDigest, pins.AllowedEnvVars)
		if err != nil {
			return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
		}
		if !res.F0 {
			return NormalizedInput{}, fmt.Errorf("%w: %s", ErrInvalidEvidence, res.F1)
		}
		norm.Evidence.EnvironmentClaims = claims
		norm.Evidence.ToolchainDigest = res.F2
		norm.EquivalenceKey = fmt.Sprintf("environment:%s:%s:%s", in.ArtifactSHA256, res.F2, hashEnvClaims(claims))
		return norm, nil

	case KindProvenance:
		pins := p.Provenance
		res, err := methodfari.TryCheckProvenancePins(ev.ProvenanceDigest, ev.ProvenanceFormat, utf8.ValidString(ev.ProvenanceFormat), ev.SLSAStatementDigest, ev.InTotoStatementDigest, ev.SBOMDigest, ev.BuilderID, pins.RequireSLSA, pins.RequireInToto, pins.RequireSBOM, pins.AllowedBuilderIDs)
		if err != nil {
			return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
		}
		if !res.Ok {
			return NormalizedInput{}, fmt.Errorf("%w: %s", ErrInvalidEvidence, res.Message)
		}
		provSum := sha256.Sum256([]byte(fmt.Sprintf("provenance:%s:%s:%s:%s:%s:%s",
			in.ArtifactSHA256, ev.ProvenanceFormat, ev.ProvenanceDigest,
			ev.SLSAStatementDigest, ev.InTotoStatementDigest, ev.SBOMDigest)))
		norm.EquivalenceKey = "provenance:" + hex.EncodeToString(provSum[:])
		return norm, nil
	}

	return NormalizedInput{}, fmt.Errorf("%w: unsupported method %q", ErrInvalidPolicy, p.Method)
}

// ComparePair deterministically compares two builder inputs under policy.
func ComparePair(policy Policy, a, b Input) ComparisonResult {
	p, err := policy.Canonical()
	if err != nil {
		return ComparisonResult{
			Method:  policy.Method,
			Outcome: OutcomeInvalid,
			Detail:  err.Error(),
			Issues:  []string{err.Error()},
		}
	}
	digest, _ := p.Digest()

	normA, errA := NormalizeInput(p, a)
	normB, errB := NormalizeInput(p, b)
	if errA != nil || errB != nil {
		var issues []string
		if errA != nil {
			issues = append(issues, fmt.Sprintf("builder A (%s): %v", a.BuilderID, errA))
		}
		if errB != nil {
			issues = append(issues, fmt.Sprintf("builder B (%s): %v", b.BuilderID, errB))
		}
		return ComparisonResult{
			Method:       p.Method,
			PolicySHA256: digest,
			Outcome:      OutcomeInvalid,
			Detail:       strings.Join(issues, "; "),
			Issues:       issues,
		}
	}

	return compareNormalizedPair(p, digest, normA, normB)
}

func compareNormalizedPair(p Policy, policyDigest string, a, b NormalizedInput) ComparisonResult {
	switch p.Method {
	case KindByte, KindStructural, KindBehavioral, KindEnvironment, KindProvenance:
		if a.EquivalenceKey == b.EquivalenceKey {
			return ComparisonResult{
				Method:         p.Method,
				PolicySHA256:   policyDigest,
				Outcome:        OutcomeMatch,
				Matched:        true,
				EquivalenceKey: a.EquivalenceKey,
				Detail:         fmt.Sprintf("%s verification matched (%s)", p.Method, a.EquivalenceKey),
			}
		}
		return ComparisonResult{
			Method:       p.Method,
			PolicySHA256: policyDigest,
			Outcome:      OutcomeMismatch,
			Detail:       fmt.Sprintf("%s verification mismatch: %s vs %s", p.Method, a.EquivalenceKey, b.EquivalenceKey),
		}

	case KindNumerical:
		return compareNumerical(p.Numerical, policyDigest, a.Evidence.NumericMetrics, b.Evidence.NumericMetrics)

	case KindStatistical:
		return compareStatistical(p.Statistical, policyDigest, a, b)
	}

	return ComparisonResult{
		Method:       p.Method,
		PolicySHA256: policyDigest,
		Outcome:      OutcomeInvalid,
		Detail:       fmt.Sprintf("unsupported method %q", p.Method),
	}
}

func toFariMetrics(in []MetricEntry) []methodfari.MetricItem {
	out := make([]methodfari.MetricItem, len(in))
	for i, m := range in {
		out[i] = methodfari.MetricItem{Name: m.Name, Value: m.Value}
	}
	return out
}

func fromFariCompare(kind Kind, policyDigest string, r methodfari.CompareMetricsResult) ComparisonResult {
	var deltas map[string]float64
	if len(r.DeltaNames) > 0 {
		deltas = make(map[string]float64, len(r.DeltaNames))
		for i, k := range r.DeltaNames {
			deltas[k] = r.DeltaVals[i]
		}
	}
	return ComparisonResult{
		Method: kind, PolicySHA256: policyDigest, Outcome: Outcome(r.Outcome),
		Matched: r.Matched, Inconclusive: r.Inconclusive, EquivalenceKey: r.EqKey,
		Detail: r.Detail, ObservedDeltas: deltas,
	}
}

func compareNumerical(tol *NumericalTolerance, policyDigest string, a, b []MetricEntry) ComparisonResult {
	ulps := make([]uint64, len(a))
	if len(a) == len(b) {
		for i := range a {
			if !math.IsNaN(a[i].Value) && !math.IsInf(a[i].Value, 0) && !math.IsNaN(b[i].Value) && !math.IsInf(b[i].Value, 0) {
				ulps[i] = Float64ULPDistance(a[i].Value, b[i].Value)
			}
		}
	}
	r, err := methodfari.TryCompareNumericalMetrics(tol.MaxAbsError, tol.MaxRelError, tol.ULPTolerance, tol.NaNInfPolicy, toFariMetrics(a), toFariMetrics(b), ulps)
	if err != nil {
		return ComparisonResult{Method: KindNumerical, PolicySHA256: policyDigest, Outcome: OutcomeInvalid, Detail: err.Error()}
	}
	return fromFariCompare(KindNumerical, policyDigest, r)
}

func compareStatistical(tol *StatisticalTolerance, policyDigest string, a, b NormalizedInput) ComparisonResult {
	r, err := methodfari.TryCompareStatisticalMetrics(tol.Metric, tol.MaxDelta, tol.IndeterminateMargin, a.Inconclusive, a.InconclusiveNote, b.Inconclusive, b.InconclusiveNote, toFariMetrics(a.Evidence.StatMetrics), toFariMetrics(b.Evidence.StatMetrics))
	if err != nil {
		return ComparisonResult{Method: KindStatistical, PolicySHA256: policyDigest, Outcome: OutcomeInvalid, Detail: err.Error()}
	}
	return fromFariCompare(KindStatistical, policyDigest, r)
}

// Cluster deterministically groups valid builder inputs into equivalence
// clusters under policy. Input ordering does not affect cluster membership or
// ordering.
func Cluster(policy Policy, inputs []Input) (ClusterResult, error) {
	p, err := policy.Canonical()
	if err != nil {
		return ClusterResult{}, err
	}
	policyDigest, err := p.Digest()
	if err != nil {
		return ClusterResult{}, err
	}

	res := ClusterResult{
		Method:          p.Method,
		PolicySHA256:    policyDigest,
		EquivalenceKeys: make(map[string]string, len(inputs)),
	}
	if len(inputs) == 0 {
		return res, nil
	}

	norms := make([]NormalizedInput, len(inputs))
	for i, in := range inputs {
		n, err := NormalizeInput(p, in)
		if err != nil {
			return ClusterResult{}, fmt.Errorf("builder %q: %w", in.BuilderID, err)
		}
		norms[i] = n
	}
	// Canonical order by BuilderID so clustering is independent of input order.
	slices.SortFunc(norms, func(a, b NormalizedInput) int {
		return strings.Compare(a.BuilderID, b.BuilderID)
	})

	for _, n := range norms {
		res.EquivalenceKeys[n.BuilderID] = n.EquivalenceKey
		if n.Inconclusive {
			res.HasIndeterminate = true
			if res.IndeterminateNote == "" {
				res.IndeterminateNote = fmt.Sprintf("builder %s: %s", n.BuilderID, n.InconclusiveNote)
			}
		}
	}

	// Exact-key methods partition directly by EquivalenceKey via Fari 5.
	if p.Method != KindNumerical && p.Method != KindStatistical {
		ids, keys := make([]string, len(norms)), make([]string, len(norms))
		for i, n := range norms {
			ids[i], keys[i] = n.BuilderID, n.EquivalenceKey
		}
		ex, err := methodfari.TryClusterExactKeys(ids, keys)
		if err != nil {
			return ClusterResult{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
		}
		res.Clusters = make([]ClusterGroup, len(ex.Clusters))
		for i, c := range ex.Clusters {
			res.Clusters[i] = ClusterGroup{Key: c.Key, BuilderIDs: c.Builders}
		}
		res.HasConflict = ex.HasConflict
		return res, nil
	}

	// Metric-tolerance methods (numerical, statistical): compute full pairwise
	// compatibility matrix and extract deterministic maximal cliques via Fari 5.
	n := len(norms)
	flatAdj := make([]bool, n*n)
	initialP := make([]int64, 0, n)
	for i := 0; i < n; i++ {
		if !norms[i].Inconclusive {
			initialP = append(initialP, int64(i))
		}
		for j := i + 1; j < n; j++ {
			cmp := compareNormalizedPair(p, policyDigest, norms[i], norms[j])
			switch cmp.Outcome {
			case OutcomeMatch:
				if !norms[i].Inconclusive && !norms[j].Inconclusive {
					flatAdj[i*n+j] = true
					flatAdj[j*n+i] = true
				}
			case OutcomeInconclusive:
				res.HasIndeterminate = true
				if res.IndeterminateNote == "" {
					res.IndeterminateNote = cmp.Detail
				}
			case OutcomeMismatch:
				res.HasConflict = true
			case OutcomeInvalid:
				return ClusterResult{}, fmt.Errorf("%w: %s", ErrInvalidEvidence, cmp.Detail)
			}
		}
	}

	clRes, err := methodfari.TryEnumerateMaximalCliques(initialP, flatAdj, uint64(n), 4096)
	if err != nil {
		return ClusterResult{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
	}
	if !clRes.Ok {
		return ClusterResult{}, fmt.Errorf("%w: %s", ErrInvalidEvidence, clRes.Message)
	}

	res.Clusters = make([]ClusterGroup, 0, len(clRes.Cliques))
	for _, cliqueIdx := range clRes.Cliques {
		members := make([]string, len(cliqueIdx))
		for k, idx := range cliqueIdx {
			members[k] = norms[idx].BuilderID
		}
		slices.Sort(members)
		sig := strings.Join(members, ",")
		keySum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s", p.Method, sig)))
		clusterKey := fmt.Sprintf("%s-cluster:%s", p.Method, hex.EncodeToString(keySum[:8]))
		res.Clusters = append(res.Clusters, ClusterGroup{
			Key:        clusterKey,
			BuilderIDs: members,
		})
	}
	sortClusterGroups(res.Clusters)
	return res, nil
}

func sortClusterGroups(clusters []ClusterGroup) {
	slices.SortFunc(clusters, func(a, b ClusterGroup) int {
		if len(a.BuilderIDs) != len(b.BuilderIDs) {
			return len(b.BuilderIDs) - len(a.BuilderIDs) // descending size
		}
		if a.Key != b.Key {
			return strings.Compare(a.Key, b.Key)
		}
		return strings.Compare(strings.Join(a.BuilderIDs, ","), strings.Join(b.BuilderIDs, ","))
	})
}

// Float64ULPDistance returns the exact number of representable IEEE-754 float64
// values separating finite floats a and b. +0.0 and -0.0 have distance 0.
func Float64ULPDistance(a, b float64) uint64 {
	if a == b {
		return 0
	}
	oa := float64ToOrderedUint64(a)
	ob := float64ToOrderedUint64(b)
	if oa > ob {
		return oa - ob
	}
	return ob - oa
}

func float64ToOrderedUint64(f float64) uint64 {
	if f == 0 {
		f = 0 // map -0.0 to +0.0
	}
	bits := math.Float64bits(f)
	if bits&(1<<63) != 0 {
		// Negative float: invert all bits to preserve lexicographical order
		// and add 1 so -0.0 and +0.0 align seamlessly at 1<<63.
		return ^bits + 1
	}
	return bits | (1 << 63)
}

func computeStructuralDigest(rule *StructuralRule, raw []byte) (string, error) {
	switch rule.Canonicalizer {
	case CanonicalizerJSON:
		_, digest, err := CanonicalizeJSON(raw, rule.AllowedDriftFields)
		return digest, err
	case CanonicalizerArchiveManifest:
		_, digest, err := CanonicalizeArchiveManifest(raw, rule.AllowedDriftFields)
		return digest, err
	case CanonicalizerELFSections:
		_, digest, err := CanonicalizeELFSections(raw, rule.AllowedDriftFields)
		return digest, err
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedCanonicalizer, rule.Canonicalizer)
	}
}

func validateMetrics(field string, in []MetricEntry, allowNonFinite bool) ([]MetricEntry, error) {
	items, namesOK := make([]methodfari.MetricItem, len(in)), true
	for i, m := range in {
		if !utf8.ValidString(m.Name) {
			namesOK = false
		}
		items[i] = methodfari.MetricItem{Name: m.Name, Value: m.Value}
	}
	res, err := methodfari.TryValidateMetrics(field, items, allowNonFinite, namesOK)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
	}
	if !res.Ok {
		return nil, fmt.Errorf("%w: %s", ErrInvalidEvidence, res.Message)
	}
	out := make([]MetricEntry, len(res.Items))
	for i, m := range res.Items {
		out[i] = MetricEntry{Name: m.Name, Value: m.Value}
	}
	return out, nil
}

func validateEnvClaims(in []EnvClaim) ([]EnvClaim, error) {
	items, keysOK := make([]methodfari.EnvClaimItem, len(in)), true
	for i, c := range in {
		if !utf8.ValidString(c.Key) {
			keysOK = false
		}
		items[i] = methodfari.EnvClaimItem{Key: c.Key, Value: c.Value}
	}
	res, err := methodfari.TryValidateEnvClaims(items, keysOK)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
	}
	if !res.Ok {
		return nil, fmt.Errorf("%w: %s", ErrInvalidEvidence, res.Message)
	}
	out := make([]EnvClaim, len(res.Items))
	for i, c := range res.Items {
		out[i] = EnvClaim{Key: c.Key, Value: c.Value}
	}
	return out, nil
}

func hashMetrics(metrics []MetricEntry) string {
	h := sha256.New()
	for _, m := range metrics {
		fmt.Fprintf(h, "%s=%016x\n", m.Name, math.Float64bits(m.Value))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func hashEnvClaims(claims []EnvClaim) string {
	h := sha256.New()
	for _, c := range claims {
		fmt.Fprintf(h, "%s=%s\x00", c.Key, c.Value)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}
