package method

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strings"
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
		claims, claimMap, err := validateEnvClaims(ev.EnvironmentClaims)
		if err != nil {
			return NormalizedInput{}, err
		}
		pins := p.Environment
		if ev.ToolchainDigest != "" {
			if err := validateSHA256("toolchain_digest", ev.ToolchainDigest); err != nil {
				return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
			}
			if existing, ok := claimMap["toolchain_digest"]; ok && existing != ev.ToolchainDigest {
				return NormalizedInput{}, fmt.Errorf("%w: toolchain_digest conflicts with environment_claims", ErrInvalidEvidence)
			}
		}
		effectiveToolchain := ev.ToolchainDigest
		if effectiveToolchain == "" {
			effectiveToolchain = claimMap["toolchain_digest"]
		}
		if pins.GOOS != "" && claimMap["goos"] != pins.GOOS {
			return NormalizedInput{}, fmt.Errorf("%w: environment goos %q != pinned %q", ErrInvalidEvidence, claimMap["goos"], pins.GOOS)
		}
		if pins.GOARCH != "" && claimMap["goarch"] != pins.GOARCH {
			return NormalizedInput{}, fmt.Errorf("%w: environment goarch %q != pinned %q", ErrInvalidEvidence, claimMap["goarch"], pins.GOARCH)
		}
		if pins.CompilerDigest != "" && claimMap["compiler_digest"] != pins.CompilerDigest {
			return NormalizedInput{}, fmt.Errorf("%w: environment compiler_digest %q != pinned %q", ErrInvalidEvidence, claimMap["compiler_digest"], pins.CompilerDigest)
		}
		if pins.ToolchainDigest != "" && effectiveToolchain != pins.ToolchainDigest {
			return NormalizedInput{}, fmt.Errorf("%w: environment toolchain_digest %q != pinned %q", ErrInvalidEvidence, effectiveToolchain, pins.ToolchainDigest)
		}
		if pins.SysrootDigest != "" && claimMap["sysroot_digest"] != pins.SysrootDigest {
			return NormalizedInput{}, fmt.Errorf("%w: environment sysroot_digest %q != pinned %q", ErrInvalidEvidence, claimMap["sysroot_digest"], pins.SysrootDigest)
		}
		if len(pins.AllowedEnvVars) > 0 {
			allowedSet := make(map[string]struct{}, len(pins.AllowedEnvVars)+5)
			for _, k := range pins.AllowedEnvVars {
				allowedSet[k] = struct{}{}
			}
			for _, builtin := range []string{"goos", "goarch", "compiler_digest", "toolchain_digest", "sysroot_digest"} {
				allowedSet[builtin] = struct{}{}
			}
			for _, c := range claims {
				if _, ok := allowedSet[c.Key]; !ok {
					return NormalizedInput{}, fmt.Errorf("%w: environment claim %q is not in allowed_env_vars", ErrInvalidEvidence, c.Key)
				}
			}
		}
		norm.Evidence.EnvironmentClaims = claims
		norm.Evidence.ToolchainDigest = effectiveToolchain
		norm.EquivalenceKey = fmt.Sprintf("environment:%s:%s:%s", in.ArtifactSHA256, effectiveToolchain, hashEnvClaims(claims))
		return norm, nil

	case KindProvenance:
		if err := validateSHA256("provenance_digest", ev.ProvenanceDigest); err != nil {
			return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
		}
		if err := validateCleanText("provenance_format", ev.ProvenanceFormat, 64); err != nil {
			return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
		}
		if ev.SLSAStatementDigest != "" {
			if err := validateSHA256("slsa_statement_digest", ev.SLSAStatementDigest); err != nil {
				return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
			}
		}
		if ev.InTotoStatementDigest != "" {
			if err := validateSHA256("intoto_statement_digest", ev.InTotoStatementDigest); err != nil {
				return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
			}
		}
		if ev.SBOMDigest != "" {
			if err := validateSHA256("sbom_digest", ev.SBOMDigest); err != nil {
				return NormalizedInput{}, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
			}
		}
		pins := p.Provenance
		hasSLSA := ev.SLSAStatementDigest != "" || ev.ProvenanceFormat == "slsa-v1"
		hasInToto := ev.InTotoStatementDigest != "" || ev.ProvenanceFormat == "in-toto-v1" || ev.ProvenanceFormat == "slsa-v1"
		hasSBOM := ev.SBOMDigest != "" || ev.ProvenanceFormat == "spdx-2.3" || ev.ProvenanceFormat == "cyclonedx-1.6"
		if pins.RequireSLSA && !hasSLSA {
			return NormalizedInput{}, fmt.Errorf("%w: policy requires SLSA provenance", ErrInvalidEvidence)
		}
		if pins.RequireInToto && !hasInToto {
			return NormalizedInput{}, fmt.Errorf("%w: policy requires in-toto provenance", ErrInvalidEvidence)
		}
		if pins.RequireSBOM && !hasSBOM {
			return NormalizedInput{}, fmt.Errorf("%w: policy requires SBOM provenance", ErrInvalidEvidence)
		}
		if len(pins.AllowedBuilderIDs) > 0 {
			if ev.BuilderID == "" || !slices.Contains(pins.AllowedBuilderIDs, ev.BuilderID) {
				return NormalizedInput{}, fmt.Errorf("%w: builder_id %q is not in allowed_builder_ids", ErrInvalidEvidence, ev.BuilderID)
			}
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

func compareNumerical(tol *NumericalTolerance, policyDigest string, a, b []MetricEntry) ComparisonResult {
	if len(a) != len(b) {
		return ComparisonResult{
			Method:       KindNumerical,
			PolicySHA256: policyDigest,
			Outcome:      OutcomeMismatch,
			Detail:       fmt.Sprintf("numerical metric count mismatch: %d vs %d", len(a), len(b)),
		}
	}
	deltas := make(map[string]float64, len(a))
	for i := range a {
		if a[i].Name != b[i].Name {
			return ComparisonResult{
				Method:       KindNumerical,
				PolicySHA256: policyDigest,
				Outcome:      OutcomeMismatch,
				Detail:       fmt.Sprintf("numerical metric name mismatch at index %d: %q vs %q", i, a[i].Name, b[i].Name),
			}
		}
		va, vb := a[i].Value, b[i].Value
		if math.IsNaN(va) || math.IsNaN(vb) || math.IsInf(va, 0) || math.IsInf(vb, 0) {
			if tol.NaNInfPolicy != NaNInfExactPosition {
				return ComparisonResult{
					Method:       KindNumerical,
					PolicySHA256: policyDigest,
					Outcome:      OutcomeInvalid,
					Detail:       fmt.Sprintf("non-finite value in metric %q rejected by policy", a[i].Name),
				}
			}
			sameNonFinite := (math.IsNaN(va) && math.IsNaN(vb)) ||
				(math.IsInf(va, 1) && math.IsInf(vb, 1)) ||
				(math.IsInf(va, -1) && math.IsInf(vb, -1))
			if !sameNonFinite {
				return ComparisonResult{
					Method:       KindNumerical,
					PolicySHA256: policyDigest,
					Outcome:      OutcomeMismatch,
					Detail:       fmt.Sprintf("metric %q non-finite mismatch: %v vs %v", a[i].Name, va, vb),
				}
			}
			deltas[a[i].Name] = 0
			continue
		}

		absDiff := math.Abs(va - vb)
		deltas[a[i].Name] = absDiff
		if absDiff == 0 {
			continue
		}

		ulpDiff := Float64ULPDistance(va, vb)
		hasAbsOrRel := tol.MaxAbsError > 0 || tol.MaxRelError > 0
		hasULP := tol.ULPTolerance > 0

		if !hasAbsOrRel && !hasULP {
			return ComparisonResult{
				Method:         KindNumerical,
				PolicySHA256:   policyDigest,
				Outcome:        OutcomeMismatch,
				Detail:         fmt.Sprintf("metric %q differs (%g vs %g, abs=%g) under zero tolerance", a[i].Name, va, vb, absDiff),
				ObservedDeltas: deltas,
			}
		}
		if hasAbsOrRel {
			scale := math.Max(math.Abs(va), math.Abs(vb))
			bound := tol.MaxAbsError + tol.MaxRelError*scale
			if absDiff > bound {
				return ComparisonResult{
					Method:         KindNumerical,
					PolicySHA256:   policyDigest,
					Outcome:        OutcomeMismatch,
					Detail:         fmt.Sprintf("metric %q abs diff %g exceeds tolerance bound %g", a[i].Name, absDiff, bound),
					ObservedDeltas: deltas,
				}
			}
		}
		if hasULP && ulpDiff > tol.ULPTolerance {
			return ComparisonResult{
				Method:         KindNumerical,
				PolicySHA256:   policyDigest,
				Outcome:        OutcomeMismatch,
				Detail:         fmt.Sprintf("metric %q ULP diff %d exceeds ulp_tolerance %d", a[i].Name, ulpDiff, tol.ULPTolerance),
				ObservedDeltas: deltas,
			}
		}
	}

	return ComparisonResult{
		Method:         KindNumerical,
		PolicySHA256:   policyDigest,
		Outcome:        OutcomeMatch,
		Matched:        true,
		EquivalenceKey: "numerical:within-tolerance",
		Detail:         fmt.Sprintf("numerical verification matched across %d metric(s)", len(a)),
		ObservedDeltas: deltas,
	}
}

func compareStatistical(tol *StatisticalTolerance, policyDigest string, a, b NormalizedInput) ComparisonResult {
	if a.Inconclusive || b.Inconclusive {
		note := a.InconclusiveNote
		if note == "" {
			note = b.InconclusiveNote
		}
		return ComparisonResult{
			Method:       KindStatistical,
			PolicySHA256: policyDigest,
			Outcome:      OutcomeInconclusive,
			Inconclusive: true,
			Detail:       fmt.Sprintf("statistical verification inconclusive: %s", note),
		}
	}

	ma, mb := a.Evidence.StatMetrics, b.Evidence.StatMetrics
	if len(ma) != len(mb) {
		return ComparisonResult{
			Method:       KindStatistical,
			PolicySHA256: policyDigest,
			Outcome:      OutcomeMismatch,
			Detail:       fmt.Sprintf("statistical metric count mismatch: %d vs %d", len(ma), len(mb)),
		}
	}

	deltas := make(map[string]float64, len(ma))
	var maxDelta float64
	var worstName string
	for i := range ma {
		if ma[i].Name != mb[i].Name {
			return ComparisonResult{
				Method:       KindStatistical,
				PolicySHA256: policyDigest,
				Outcome:      OutcomeMismatch,
				Detail:       fmt.Sprintf("statistical metric name mismatch: %q vs %q", ma[i].Name, mb[i].Name),
			}
		}
		d := math.Abs(ma[i].Value - mb[i].Value)
		deltas[ma[i].Name] = d
		if d > maxDelta || worstName == "" {
			maxDelta = d
			worstName = ma[i].Name
		}
	}

	if maxDelta <= tol.MaxDelta {
		return ComparisonResult{
			Method:         KindStatistical,
			PolicySHA256:   policyDigest,
			Outcome:        OutcomeMatch,
			Matched:        true,
			EquivalenceKey: "statistical:" + tol.Metric + ":within-delta",
			Detail:         fmt.Sprintf("statistical %s verification matched (max_delta=%g <= %g, alpha=%g)", tol.Metric, maxDelta, tol.MaxDelta, tol.Alpha),
			ObservedDeltas: deltas,
		}
	}
	if tol.IndeterminateMargin > 0 && maxDelta <= tol.MaxDelta+tol.IndeterminateMargin {
		return ComparisonResult{
			Method:         KindStatistical,
			PolicySHA256:   policyDigest,
			Outcome:        OutcomeInconclusive,
			Inconclusive:   true,
			Detail:         fmt.Sprintf("statistical %s metric %q delta %g falls in indeterminate band (%g, %g]", tol.Metric, worstName, maxDelta, tol.MaxDelta, tol.MaxDelta+tol.IndeterminateMargin),
			ObservedDeltas: deltas,
		}
	}
	return ComparisonResult{
		Method:         KindStatistical,
		PolicySHA256:   policyDigest,
		Outcome:        OutcomeMismatch,
		Detail:         fmt.Sprintf("statistical %s metric %q delta %g exceeds max_delta+margin %g", tol.Metric, worstName, maxDelta, tol.MaxDelta+tol.IndeterminateMargin),
		ObservedDeltas: deltas,
	}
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

	// Exact-key methods partition directly by EquivalenceKey.
	if p.Method != KindNumerical && p.Method != KindStatistical {
		groups := make(map[string][]string)
		for _, n := range norms {
			groups[n.EquivalenceKey] = append(groups[n.EquivalenceKey], n.BuilderID)
		}
		res.Clusters = make([]ClusterGroup, 0, len(groups))
		for k, members := range groups {
			slices.Sort(members)
			res.Clusters = append(res.Clusters, ClusterGroup{Key: k, BuilderIDs: members})
		}
		sortClusterGroups(res.Clusters)
		res.HasConflict = len(res.Clusters) > 1
		return res, nil
	}

	// Metric-tolerance methods (numerical, statistical): compute full pairwise
	// compatibility matrix and extract deterministic maximal cliques.
	n := len(norms)
	matchAdj := make([][]bool, n)
	for i := 0; i < n; i++ {
		matchAdj[i] = make([]bool, n)
		matchAdj[i][i] = !norms[i].Inconclusive
	}
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			cmp := compareNormalizedPair(p, policyDigest, norms[i], norms[j])
			switch cmp.Outcome {
			case OutcomeMatch:
				matchAdj[i][j] = true
				matchAdj[j][i] = true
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

	// Enumerate exact maximal cliques via Bron-Kerbosch with pivoting over the
	// irreflexive compatibility graph (no self-loops) of non-inconclusive
	// builders so no qualifying >= K clique can be shadowed by earlier vertices.
	irreflexiveAdj := make([][]bool, n)
	initialP := make([]int, 0, n)
	for i := 0; i < n; i++ {
		irreflexiveAdj[i] = make([]bool, n)
		if !norms[i].Inconclusive {
			initialP = append(initialP, i)
			for j := 0; j < n; j++ {
				if i != j && !norms[j].Inconclusive && matchAdj[i][j] {
					irreflexiveAdj[i][j] = true
				}
			}
		}
	}

	const maxMaximalCliques = 16384
	cliques, err := enumerateMaximalCliques(initialP, irreflexiveAdj, maxMaximalCliques)
	if err != nil {
		return ClusterResult{}, err
	}

	res.Clusters = make([]ClusterGroup, 0, len(cliques))
	for _, cliqueIdx := range cliques {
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

// enumerateMaximalCliques runs deterministic Bron-Kerbosch with pivoting over
// sorted vertex indices initialP and symmetric irreflexive adjacency matrix
// adj (adj[u][u] MUST be false).
func enumerateMaximalCliques(initialP []int, adj [][]bool, maxCliques int) ([][]int, error) {
	if len(initialP) == 0 {
		return nil, nil
	}
	var cliques [][]int
	var limitErr error

	var bk func(r, p, x []int)
	bk = func(r, p, x []int) {
		if limitErr != nil {
			return
		}
		if len(p) == 0 && len(x) == 0 {
			if len(r) > 0 {
				if len(cliques) >= maxCliques {
					limitErr = fmt.Errorf("%w: maximal clique count exceeds bound %d", ErrInvalidEvidence, maxCliques)
					return
				}
				cp := make([]int, len(r))
				copy(cp, r)
				cliques = append(cliques, cp)
			}
			return
		}

		// Deterministic pivot selection: choose u in P union X maximizing |P intersect N(u)|.
		pivot := -1
		bestDeg := -1
		for _, u := range p {
			deg := countNeighborsInSet(u, p, adj)
			if deg > bestDeg {
				bestDeg = deg
				pivot = u
			}
		}
		for _, u := range x {
			deg := countNeighborsInSet(u, p, adj)
			if deg > bestDeg {
				bestDeg = deg
				pivot = u
			}
		}

		// Candidates: P \ N(pivot). Since adj[pivot][pivot] == false, pivot itself
		// remains in candidates when pivot is in P.
		cand := make([]int, 0, len(p))
		for _, v := range p {
			if pivot < 0 || !adj[pivot][v] {
				cand = append(cand, v)
			}
		}

		curP := append([]int(nil), p...)
		curX := append([]int(nil), x...)
		for _, v := range cand {
			if limitErr != nil {
				return
			}
			nextR := make([]int, len(r)+1)
			copy(nextR, r)
			nextR[len(r)] = v
			nextP := intersectNeighbors(curP, v, adj)
			nextX := intersectNeighbors(curX, v, adj)
			bk(nextR, nextP, nextX)
			curP = removeSortedVertex(curP, v)
			curX = insertSortedVertex(curX, v)
		}
	}

	bk(nil, initialP, nil)
	if limitErr != nil {
		return nil, limitErr
	}
	return cliques, nil
}

func countNeighborsInSet(u int, set []int, adj [][]bool) int {
	cnt := 0
	row := adj[u]
	for _, w := range set {
		if row[w] {
			cnt++
		}
	}
	return cnt
}

func intersectNeighbors(set []int, v int, adj [][]bool) []int {
	row := adj[v]
	out := make([]int, 0, len(set))
	for _, w := range set {
		if row[w] {
			out = append(out, w)
		}
	}
	return out
}

func removeSortedVertex(set []int, v int) []int {
	for i, w := range set {
		if w == v {
			out := make([]int, 0, len(set)-1)
			out = append(out, set[:i]...)
			out = append(out, set[i+1:]...)
			return out
		}
	}
	return set
}

func insertSortedVertex(set []int, v int) []int {
	idx := 0
	for idx < len(set) && set[idx] < v {
		idx++
	}
	if idx < len(set) && set[idx] == v {
		return set
	}
	out := make([]int, len(set)+1)
	copy(out[:idx], set[:idx])
	out[idx] = v
	copy(out[idx+1:], set[idx:])
	return out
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
	if len(in) == 0 {
		return nil, fmt.Errorf("%w: %s must not be empty", ErrInvalidEvidence, field)
	}
	if len(in) > MaxMetricsPerEvidence {
		return nil, fmt.Errorf("%w: %s exceeds %d metrics", ErrInvalidEvidence, field, MaxMetricsPerEvidence)
	}
	out := make([]MetricEntry, len(in))
	copy(out, in)
	for i := range out {
		if err := validateCleanText(field+".name", out[i].Name, 128); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
		}
		if !allowNonFinite && (math.IsNaN(out[i].Value) || math.IsInf(out[i].Value, 0)) {
			return nil, fmt.Errorf("%w: %s[%q] value must be finite", ErrInvalidEvidence, field, out[i].Name)
		}
		if !math.IsNaN(out[i].Value) && !math.IsInf(out[i].Value, 0) {
			out[i].Value = normalizeZeroFloat(out[i].Value)
		}
	}
	slices.SortFunc(out, func(a, b MetricEntry) int {
		return strings.Compare(a.Name, b.Name)
	})
	for i := 1; i < len(out); i++ {
		if out[i].Name == out[i-1].Name {
			return nil, fmt.Errorf("%w: duplicate metric name %q in %s", ErrInvalidEvidence, out[i].Name, field)
		}
	}
	return out, nil
}

func validateEnvClaims(in []EnvClaim) ([]EnvClaim, map[string]string, error) {
	if len(in) > MaxEnvClaims {
		return nil, nil, fmt.Errorf("%w: environment_claims exceeds %d entries", ErrInvalidEvidence, MaxEnvClaims)
	}
	out := make([]EnvClaim, len(in))
	copy(out, in)
	m := make(map[string]string, len(out))
	for _, c := range out {
		if err := validateCleanText("environment_claims.key", c.Key, 128); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalidEvidence, err)
		}
		if len(c.Value) > 1024 {
			return nil, nil, fmt.Errorf("%w: environment claim %q value exceeds 1024 bytes", ErrInvalidEvidence, c.Key)
		}
	}
	slices.SortFunc(out, func(a, b EnvClaim) int {
		return strings.Compare(a.Key, b.Key)
	})
	for i, c := range out {
		if i > 0 && c.Key == out[i-1].Key {
			return nil, nil, fmt.Errorf("%w: duplicate environment claim key %q", ErrInvalidEvidence, c.Key)
		}
		m[c.Key] = c.Value
	}
	return out, m, nil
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
