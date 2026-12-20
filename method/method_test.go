package method_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/WillBeebe/speculum/method"
)

func shaHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func makeMinimalELF64(t *testing.T, textPayload, buildIDPayload []byte) []byte {
	t.Helper()
	// Minimal valid 64-bit little-endian ELF with 4 sections:
	// [0] NULL, [1] .shstrtab, [2] .text, [3] .note.gnu.build-id
	shstrtab := []byte("\x00.shstrtab\x00.text\x00.note.gnu.build-id\x00")
	const (
		ehdrSize = 64
		shdrSize = 64
	)
	offShstr := uint64(ehdrSize)
	offText := offShstr + uint64(len(shstrtab))
	offBuildID := offText + uint64(len(textPayload))
	offShdrs := offBuildID + uint64(len(buildIDPayload))

	var buf bytes.Buffer
	// ELF64 header
	ehdr := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{
			0x7f, 'E', 'L', 'F',
			byte(elf.ELFCLASS64),
			byte(elf.ELFDATA2LSB),
			byte(elf.EV_CURRENT),
		},
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(elf.EM_X86_64),
		Version:   uint32(elf.EV_CURRENT),
		Shoff:     offShdrs,
		Ehsize:    ehdrSize,
		Shentsize: shdrSize,
		Shnum:     4,
		Shstrndx:  1,
	}
	if err := binary.Write(&buf, binary.LittleEndian, ehdr); err != nil {
		t.Fatal(err)
	}
	buf.Write(shstrtab)
	buf.Write(textPayload)
	buf.Write(buildIDPayload)

	shdrs := []elf.Section64{
		{}, // SHT_NULL
		{
			Name: 1, // ".shstrtab"
			Type: uint32(elf.SHT_STRTAB),
			Off:  offShstr,
			Size: uint64(len(shstrtab)),
		},
		{
			Name:  11, // ".text"
			Type:  uint32(elf.SHT_PROGBITS),
			Flags: uint64(elf.SHF_ALLOC | elf.SHF_EXECINSTR),
			Off:   offText,
			Size:  uint64(len(textPayload)),
		},
		{
			Name: 17, // ".note.gnu.build-id"
			Type: uint32(elf.SHT_NOTE),
			Off:  offBuildID,
			Size: uint64(len(buildIDPayload)),
		},
	}
	for _, sh := range shdrs {
		if err := binary.Write(&buf, binary.LittleEndian, sh); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestMethodPolicyCanonicalDigestAndStrictParsing(t *testing.T) {
	p1 := method.Policy{
		Method: method.KindStructural,
		Structural: &method.StructuralRule{
			Canonicalizer:      method.CanonicalizerJSON,
			AllowedDriftFields: []string{"build_time", "host_name"},
		},
	}
	p2 := method.Policy{
		Schema: method.PolicySchema,
		Method: method.KindStructural,
		Structural: &method.StructuralRule{
			Canonicalizer:      method.CanonicalizerJSON,
			AllowedDriftFields: []string{"host_name", "build_time"},
		},
	}
	d1, err := p1.Digest()
	if err != nil {
		t.Fatalf("p1.Digest: %v", err)
	}
	d2, err := p2.Digest()
	if err != nil {
		t.Fatalf("p2.Digest: %v", err)
	}
	if d1 != d2 || len(d1) != 64 {
		t.Fatalf("canonical digests diverged: %s vs %s", d1, d2)
	}

	raw, err := p1.CanonicalJSON()
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	parsed, err := method.ParsePolicy(raw)
	if err != nil {
		t.Fatalf("ParsePolicy: %v", err)
	}
	d3, err := parsed.Digest()
	if err != nil || d3 != d1 {
		t.Fatalf("round-trip digest mismatch: %s vs %s (err=%v)", d3, d1, err)
	}

	// Negative: unknown method, mismatched sub-rule, duplicate list entry, NaN tolerance, unknown JSON field.
	badPolicies := []method.Policy{
		{Method: "magic"},
		{Method: method.KindByte, Numerical: &method.NumericalTolerance{MaxAbsError: 0.1}},
		{Method: method.KindStructural, Structural: &method.StructuralRule{Canonicalizer: "unknown"}},
		{Method: method.KindStructural, Structural: &method.StructuralRule{Canonicalizer: method.CanonicalizerJSON, AllowedDriftFields: []string{"a", "a"}}},
		{Method: method.KindNumerical, Numerical: &method.NumericalTolerance{MaxAbsError: math.NaN()}},
		{Method: method.KindStatistical, Statistical: &method.StatisticalTolerance{MinSamples: 0, Metric: method.StatMetricMeanCI, Alpha: 0.05}},
		{Method: method.KindStatistical, Statistical: &method.StatisticalTolerance{MinSamples: 10, Metric: method.StatMetricMeanCI, Alpha: 1.5}},
		{Method: method.KindEnvironment, Environment: &method.EnvironmentPins{}},
		{Method: method.KindProvenance, Provenance: &method.ProvenancePins{}},
	}
	for i, bp := range badPolicies {
		if err := bp.Validate(); !errors.Is(err, method.ErrInvalidPolicy) {
			t.Errorf("badPolicy[%d] err = %v, want ErrInvalidPolicy", i, err)
		}
	}

	if _, err := method.ParsePolicy([]byte(`{"schema":"speculum/method-policy/v1","method":"byte","extra":1}`)); !errors.Is(err, method.ErrInvalidPolicy) {
		t.Fatalf("unknown JSON field err = %v, want ErrInvalidPolicy", err)
	}
	if _, err := method.ParsePolicy([]byte(`{"schema":"speculum/method-policy/v1","method":"byte","METHOD":"byte"}`)); !errors.Is(err, method.ErrInvalidPolicy) {
		t.Fatalf("case-variant JSON key err = %v, want ErrInvalidPolicy", err)
	}
}

func TestAllSevenVerificationModes(t *testing.T) {
	artA := shaHex("artifact-a")
	artB := shaHex("artifact-b")

	t.Run("1_byte", func(t *testing.T) {
		p := method.DefaultBytePolicy()
		eq := method.ComparePair(p,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 10},
			method.Input{BuilderID: "b", ArtifactSHA256: artA, ArtifactSize: 10},
		)
		if eq.Outcome != method.OutcomeMatch || !eq.Matched {
			t.Fatalf("byte equal failed: %+v", eq)
		}
		ne := method.ComparePair(p,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 10},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 10},
		)
		if ne.Outcome != method.OutcomeMismatch || ne.Matched {
			t.Fatalf("byte mismatch failed: %+v", ne)
		}
	})

	t.Run("2_structural_json_zip_elf", func(t *testing.T) {
		// JSON canonicalization ignoring allowed drift timestamp.
		jp := method.Policy{
			Method: method.KindStructural,
			Structural: &method.StructuralRule{
				Canonicalizer:      method.CanonicalizerJSON,
				AllowedDriftFields: []string{"built_at"},
			},
		}
		j1 := []byte(`{"b":2,"built_at":"2026-12-20T00:00:00Z","a":1}`)
		j2 := []byte(`{"a":1,"built_at":"2026-12-20T09:59:59Z","b":2}`)
		j3 := []byte(`{"a":1,"built_at":"2026-12-20T09:59:59Z","b":3}`)
		if r := method.ComparePair(jp,
			method.Input{BuilderID: "a", ArtifactSHA256: shaHex(string(j1)), ArtifactSize: int64(len(j1)), ArtifactBytes: j1},
			method.Input{BuilderID: "b", ArtifactSHA256: shaHex(string(j2)), ArtifactSize: int64(len(j2)), ArtifactBytes: j2},
		); r.Outcome != method.OutcomeMatch {
			t.Fatalf("structural JSON match failed: %+v", r)
		}
		if r := method.ComparePair(jp,
			method.Input{BuilderID: "a", ArtifactSHA256: shaHex(string(j1)), ArtifactSize: int64(len(j1)), ArtifactBytes: j1},
			method.Input{BuilderID: "b", ArtifactSHA256: shaHex(string(j3)), ArtifactSize: int64(len(j3)), ArtifactBytes: j3},
		); r.Outcome != method.OutcomeMismatch {
			t.Fatalf("structural JSON mismatch failed: %+v", r)
		}

		// Archive manifest ignoring mtime.
		var z1Buf, z2Buf bytes.Buffer
		for idx, pair := range []struct {
			buf *bytes.Buffer
			ts  time.Time
		}{
			{&z1Buf, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
			{&z2Buf, time.Date(2026, 12, 20, 12, 34, 56, 0, time.UTC)},
		} {
			zw := zip.NewWriter(pair.buf)
			order := []string{"b.txt", "a.txt"}
			if idx == 1 {
				order = []string{"a.txt", "b.txt"}
			}
			for _, name := range order {
				hdr := &zip.FileHeader{Name: name, Method: zip.Store, Modified: pair.ts}
				hdr.SetMode(0o644)
				w, err := zw.CreateHeader(hdr)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = w.Write([]byte("content-" + name))
			}
			_ = zw.Close()
		}
		zp := method.Policy{
			Method: method.KindStructural,
			Structural: &method.StructuralRule{
				Canonicalizer:      method.CanonicalizerArchiveManifest,
				AllowedDriftFields: []string{"mtime"},
			},
		}
		if r := method.ComparePair(zp,
			method.Input{BuilderID: "a", ArtifactSHA256: shaHex(z1Buf.String()), ArtifactSize: int64(z1Buf.Len()), ArtifactBytes: z1Buf.Bytes()},
			method.Input{BuilderID: "b", ArtifactSHA256: shaHex(z2Buf.String()), ArtifactSize: int64(len(z2Buf.Bytes())), ArtifactBytes: z2Buf.Bytes()},
		); r.Outcome != method.OutcomeMatch {
			t.Fatalf("structural archive-manifest match failed: %+v", r)
		}

		// ELF sections ignoring .note.gnu.build-id.
		elf1 := makeMinimalELF64(t, []byte{0x90, 0xc3, 0x90, 0xc3}, []byte("BUILD-ID-AAA"))
		elf2 := makeMinimalELF64(t, []byte{0x90, 0xc3, 0x90, 0xc3}, []byte("BUILD-ID-BBB"))
		elf3 := makeMinimalELF64(t, []byte{0x90, 0x90, 0x90, 0xc3}, []byte("BUILD-ID-BBB"))
		ep := method.Policy{
			Method: method.KindStructural,
			Structural: &method.StructuralRule{
				Canonicalizer:      method.CanonicalizerELFSections,
				AllowedDriftFields: []string{".note.gnu.build-id"},
			},
		}
		if r := method.ComparePair(ep,
			method.Input{BuilderID: "a", ArtifactSHA256: shaHex(string(elf1)), ArtifactSize: int64(len(elf1)), ArtifactBytes: elf1},
			method.Input{BuilderID: "b", ArtifactSHA256: shaHex(string(elf2)), ArtifactSize: int64(len(elf2)), ArtifactBytes: elf2},
		); r.Outcome != method.OutcomeMatch {
			t.Fatalf("structural elf-sections match failed: %+v", r)
		}
		if r := method.ComparePair(ep,
			method.Input{BuilderID: "a", ArtifactSHA256: shaHex(string(elf1)), ArtifactSize: int64(len(elf1)), ArtifactBytes: elf1},
			method.Input{BuilderID: "b", ArtifactSHA256: shaHex(string(elf3)), ArtifactSize: int64(len(elf3)), ArtifactBytes: elf3},
		); r.Outcome != method.OutcomeMismatch {
			t.Fatalf("structural elf-sections mismatch failed: %+v", r)
		}
	})

	t.Run("3_behavioral", func(t *testing.T) {
		exitZero := 0
		exitOne := 1
		traceHash := shaHex("stdout-trace-v1")
		inVecHash := shaHex("input-vector-1")
		bp := method.Policy{
			Method: method.KindBehavioral,
			Behavioral: &method.BehavioralRule{
				InputVectorSHA256:    inVecHash,
				ExpectedTraceSchema:  "speculum/trace/v1",
				RequireExactExitCode: true,
			},
		}
		if r := method.ComparePair(bp,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: &method.Evidence{
				BehavioralTranscriptSHA256: traceHash, BehavioralExitCode: &exitZero, InputVectorSHA256: inVecHash, TraceSchema: "speculum/trace/v1",
			}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 12, Evidence: &method.Evidence{
				BehavioralTranscriptSHA256: traceHash, BehavioralExitCode: &exitZero, InputVectorSHA256: inVecHash, TraceSchema: "speculum/trace/v1",
			}},
		); r.Outcome != method.OutcomeMatch {
			t.Fatalf("behavioral match failed: %+v", r)
		}
		if r := method.ComparePair(bp,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: &method.Evidence{
				BehavioralTranscriptSHA256: traceHash, BehavioralExitCode: &exitZero,
			}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 12, Evidence: &method.Evidence{
				BehavioralTranscriptSHA256: traceHash, BehavioralExitCode: &exitOne,
			}},
		); r.Outcome != method.OutcomeMismatch {
			t.Fatalf("behavioral exit code mismatch failed: %+v", r)
		}
		// Missing exit code when required -> invalid.
		if r := method.ComparePair(bp,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: &method.Evidence{BehavioralTranscriptSHA256: traceHash}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 12, Evidence: &method.Evidence{BehavioralTranscriptSHA256: traceHash, BehavioralExitCode: &exitZero}},
		); r.Outcome != method.OutcomeInvalid {
			t.Fatalf("behavioral missing exit code = %+v, want invalid", r)
		}
	})

	t.Run("4_numerical_abs_rel_ulp_nan", func(t *testing.T) {
		np := method.Policy{
			Method: method.KindNumerical,
			Numerical: &method.NumericalTolerance{
				MaxAbsError:  1e-6,
				MaxRelError:  1e-4,
				NaNInfPolicy: method.NaNInfReject,
			},
		}
		if r := method.ComparePair(np,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 1, Evidence: &method.Evidence{
				NumericMetrics: []method.MetricEntry{{Name: "loss", Value: 0.1234560}, {Name: "acc", Value: 0.9900}},
			}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 1, Evidence: &method.Evidence{
				NumericMetrics: []method.MetricEntry{{Name: "acc", Value: 0.99005}, {Name: "loss", Value: 0.1234565}},
			}},
		); r.Outcome != method.OutcomeMatch {
			t.Fatalf("numerical within tolerance failed: %+v", r)
		}
		// Exceed tolerance -> mismatch.
		if r := method.ComparePair(np,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 1, Evidence: &method.Evidence{
				NumericMetrics: []method.MetricEntry{{Name: "loss", Value: 0.10}},
			}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 1, Evidence: &method.Evidence{
				NumericMetrics: []method.MetricEntry{{Name: "loss", Value: 0.25}},
			}},
		); r.Outcome != method.OutcomeMismatch {
			t.Fatalf("numerical mismatch failed: %+v", r)
		}
		// NaN rejected under NaNInfReject -> invalid.
		if r := method.ComparePair(np,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 1, Evidence: &method.Evidence{
				NumericMetrics: []method.MetricEntry{{Name: "loss", Value: math.NaN()}},
			}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 1, Evidence: &method.Evidence{
				NumericMetrics: []method.MetricEntry{{Name: "loss", Value: math.NaN()}},
			}},
		); r.Outcome != method.OutcomeInvalid {
			t.Fatalf("numerical NaN reject = %+v, want invalid", r)
		}

		// ULP tolerance & IEEE-754 distance across +/-0 and exact ULP steps.
		if d := method.Float64ULPDistance(0.0, math.Copysign(0.0, -1)); d != 0 {
			t.Fatalf("ULP(+0, -0) = %d, want 0", d)
		}
		v1 := 1.0
		v2 := math.Nextafter(math.Nextafter(v1, 2.0), 2.0) // exactly 2 ULPs
		if d := method.Float64ULPDistance(v1, v2); d != 2 {
			t.Fatalf("ULP distance = %d, want 2", d)
		}
		ulpPolicy := method.Policy{
			Method:    method.KindNumerical,
			Numerical: &method.NumericalTolerance{ULPTolerance: 2},
		}
		if r := method.ComparePair(ulpPolicy,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 1, Evidence: &method.Evidence{NumericMetrics: []method.MetricEntry{{Name: "x", Value: v1}}}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 1, Evidence: &method.Evidence{NumericMetrics: []method.MetricEntry{{Name: "x", Value: v2}}}},
		); r.Outcome != method.OutcomeMatch {
			t.Fatalf("2-ULP match failed: %+v", r)
		}
		v3 := math.Nextafter(v2, 2.0) // 3 ULPs -> mismatch
		if r := method.ComparePair(ulpPolicy,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 1, Evidence: &method.Evidence{NumericMetrics: []method.MetricEntry{{Name: "x", Value: v1}}}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 1, Evidence: &method.Evidence{NumericMetrics: []method.MetricEntry{{Name: "x", Value: v3}}}},
		); r.Outcome != method.OutcomeMismatch {
			t.Fatalf("3-ULP mismatch failed: %+v", r)
		}
	})

	t.Run("5_statistical_match_inconclusive_mismatch", func(t *testing.T) {
		sp := method.Policy{
			Method: method.KindStatistical,
			Statistical: &method.StatisticalTolerance{
				MinSamples:          100,
				Metric:              method.StatMetricPassRateDelta,
				Alpha:               0.05,
				MaxDelta:            0.02,
				IndeterminateMargin: 0.01,
			},
		}
		// Within MaxDelta -> match.
		if r := method.ComparePair(sp,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 1, Evidence: &method.Evidence{StatSampleCount: 150, StatMetrics: []method.MetricEntry{{Name: "pass_rate", Value: 0.90}}}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 1, Evidence: &method.Evidence{StatSampleCount: 150, StatMetrics: []method.MetricEntry{{Name: "pass_rate", Value: 0.915}}}},
		); r.Outcome != method.OutcomeMatch {
			t.Fatalf("statistical match failed: %+v", r)
		}
		// Inside indeterminate band (0.02, 0.03] -> inconclusive.
		if r := method.ComparePair(sp,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 1, Evidence: &method.Evidence{StatSampleCount: 150, StatMetrics: []method.MetricEntry{{Name: "pass_rate", Value: 0.90}}}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 1, Evidence: &method.Evidence{StatSampleCount: 150, StatMetrics: []method.MetricEntry{{Name: "pass_rate", Value: 0.925}}}},
		); r.Outcome != method.OutcomeInconclusive || !r.Inconclusive {
			t.Fatalf("statistical indeterminate failed: %+v", r)
		}
		// Below MinSamples -> inconclusive.
		if r := method.ComparePair(sp,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 1, Evidence: &method.Evidence{StatSampleCount: 50, StatMetrics: []method.MetricEntry{{Name: "pass_rate", Value: 0.90}}}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 1, Evidence: &method.Evidence{StatSampleCount: 150, StatMetrics: []method.MetricEntry{{Name: "pass_rate", Value: 0.90}}}},
		); r.Outcome != method.OutcomeInconclusive {
			t.Fatalf("statistical min_samples inconclusive failed: %+v", r)
		}
		// Beyond MaxDelta + IndeterminateMargin -> mismatch.
		if r := method.ComparePair(sp,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 1, Evidence: &method.Evidence{StatSampleCount: 150, StatMetrics: []method.MetricEntry{{Name: "pass_rate", Value: 0.90}}}},
			method.Input{BuilderID: "b", ArtifactSHA256: artB, ArtifactSize: 1, Evidence: &method.Evidence{StatSampleCount: 150, StatMetrics: []method.MetricEntry{{Name: "pass_rate", Value: 0.80}}}},
		); r.Outcome != method.OutcomeMismatch {
			t.Fatalf("statistical mismatch failed: %+v", r)
		}
	})

	t.Run("6_environment", func(t *testing.T) {
		tcDigest := shaHex("go1.26.0")
		ep := method.Policy{
			Method: method.KindEnvironment,
			Environment: &method.EnvironmentPins{
				GOOS:            "linux",
				GOARCH:          "amd64",
				ToolchainDigest: tcDigest,
				AllowedEnvVars:  []string{"CGO_ENABLED"},
			},
		}
		validEv := &method.Evidence{
			ToolchainDigest: tcDigest,
			EnvironmentClaims: []method.EnvClaim{
				{Key: "CGO_ENABLED", Value: "0"},
				{Key: "goarch", Value: "amd64"},
				{Key: "goos", Value: "linux"},
			},
		}
		if r := method.ComparePair(ep,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: validEv},
			method.Input{BuilderID: "b", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: validEv},
		); r.Outcome != method.OutcomeMatch {
			t.Fatalf("environment match failed: %+v", r)
		}
		// Disallowed leaked env var rejected fail-closed as invalid.
		leakedEv := &method.Evidence{
			ToolchainDigest: tcDigest,
			EnvironmentClaims: []method.EnvClaim{
				{Key: "CGO_ENABLED", Value: "0"},
				{Key: "SECRET_UNPINNED", Value: "1"},
				{Key: "goarch", Value: "amd64"},
				{Key: "goos", Value: "linux"},
			},
		}
		if r := method.ComparePair(ep,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: validEv},
			method.Input{BuilderID: "b", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: leakedEv},
		); r.Outcome != method.OutcomeInvalid {
			t.Fatalf("disallowed env var = %+v, want invalid", r)
		}
	})

	t.Run("7_provenance", func(t *testing.T) {
		provDigest := shaHex("slsa-doc")
		sbomDigest := shaHex("spdx-doc")
		pp := method.Policy{
			Method: method.KindProvenance,
			Provenance: &method.ProvenancePins{
				RequireSLSA:       true,
				RequireInToto:     true,
				RequireSBOM:       true,
				AllowedBuilderIDs: []string{"https://catena.dev/speculum/builder/alpha", "https://catena.dev/speculum/builder/beta"},
			},
		}
		evA := &method.Evidence{
			ProvenanceDigest: provDigest,
			ProvenanceFormat: "slsa-v1",
			SBOMDigest:       sbomDigest,
			BuilderID:        "https://catena.dev/speculum/builder/alpha",
		}
		evB := &method.Evidence{
			ProvenanceDigest: provDigest,
			ProvenanceFormat: "slsa-v1",
			SBOMDigest:       sbomDigest,
			BuilderID:        "https://catena.dev/speculum/builder/beta",
		}
		if r := method.ComparePair(pp,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: evA},
			method.Input{BuilderID: "b", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: evB},
		); r.Outcome != method.OutcomeMatch {
			t.Fatalf("provenance match failed: %+v", r)
		}
		// Unapproved builder ID rejected as invalid.
		evRogue := *evB
		evRogue.BuilderID = "https://untrusted.example/builder"
		if r := method.ComparePair(pp,
			method.Input{BuilderID: "a", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: evA},
			method.Input{BuilderID: "b", ArtifactSHA256: artA, ArtifactSize: 10, Evidence: &evRogue},
		); r.Outcome != method.OutcomeInvalid {
			t.Fatalf("rogue builder provenance = %+v, want invalid", r)
		}
	})
}

func TestClusterDeterministicOrderIndependence(t *testing.T) {
	np := method.Policy{
		Method:    method.KindNumerical,
		Numerical: &method.NumericalTolerance{MaxAbsError: 0.05},
	}
	inA := method.Input{BuilderID: "b1", ArtifactSHA256: shaHex("1"), ArtifactSize: 1, Evidence: &method.Evidence{NumericMetrics: []method.MetricEntry{{Name: "score", Value: 1.00}}}}
	inB := method.Input{BuilderID: "b2", ArtifactSHA256: shaHex("2"), ArtifactSize: 1, Evidence: &method.Evidence{NumericMetrics: []method.MetricEntry{{Name: "score", Value: 1.02}}}}
	inC := method.Input{BuilderID: "b3", ArtifactSHA256: shaHex("3"), ArtifactSize: 1, Evidence: &method.Evidence{NumericMetrics: []method.MetricEntry{{Name: "score", Value: 2.00}}}}

	c1, err := method.Cluster(np, []method.Input{inA, inB, inC})
	if err != nil {
		t.Fatalf("Cluster 1: %v", err)
	}
	c2, err := method.Cluster(np, []method.Input{inC, inB, inA})
	if err != nil {
		t.Fatalf("Cluster 2: %v", err)
	}
	if len(c1.Clusters) != 2 || len(c2.Clusters) != 2 {
		t.Fatalf("expected 2 clusters, got %+v and %+v", c1.Clusters, c2.Clusters)
	}
	if c1.Clusters[0].Key != c2.Clusters[0].Key || len(c1.Clusters[0].BuilderIDs) != 2 {
		t.Fatalf("order-dependent clustering: %+v vs %+v", c1.Clusters, c2.Clusters)
	}
	if !c1.HasConflict {
		t.Fatalf("expected HasConflict=true with outlier b3")
	}
}

func TestClusterExactMaximalCliques2DCounterexample(t *testing.T) {
	// Non-transitive 2D tolerance graph counterexample:
	// A1=(-1,-1), A2=(2,-1), A3=(-1,2), B=(0,0), C=(1,0), D=(0,1) with MaxAbsError=1.0.
	// {B,C,D} is a valid size-3 clique; A1 matches only B, A2 only C, A3 only D.
	// A greedy alphabetical heuristic would attach A1->B, A2->C, A3->D and miss {B,C,D}.
	np := method.Policy{
		Method:    method.KindNumerical,
		Numerical: &method.NumericalTolerance{MaxAbsError: 1.0},
	}
	mk := func(id string, x, y float64) method.Input {
		return method.Input{
			BuilderID:      id,
			ArtifactSHA256: shaHex(id),
			ArtifactSize:   1,
			Evidence: &method.Evidence{
				NumericMetrics: []method.MetricEntry{
					{Name: "x", Value: x},
					{Name: "y", Value: y},
				},
			},
		}
	}
	inputs := []method.Input{
		mk("A1", -1, -1),
		mk("A2", 2, -1),
		mk("A3", -1, 2),
		mk("B", 0, 0),
		mk("C", 1, 0),
		mk("D", 0, 1),
	}

	res, err := method.Cluster(np, inputs)
	if err != nil {
		t.Fatalf("Cluster: %v", err)
	}
	if len(res.Clusters) != 4 {
		t.Fatalf("expected 4 maximal cliques, got %d: %+v", len(res.Clusters), res.Clusters)
	}
	top := res.Clusters[0]
	if len(top.BuilderIDs) != 3 || top.BuilderIDs[0] != "B" || top.BuilderIDs[1] != "C" || top.BuilderIDs[2] != "D" {
		t.Fatalf("expected top maximal clique [B C D], got %+v", top)
	}

	// Order independence: reversed input order must yield identical clusters.
	rev := make([]method.Input, len(inputs))
	for i := range inputs {
		rev[i] = inputs[len(inputs)-1-i]
	}
	resRev, err := method.Cluster(np, rev)
	if err != nil {
		t.Fatalf("Cluster(rev): %v", err)
	}
	if len(resRev.Clusters) != len(res.Clusters) || resRev.Clusters[0].Key != res.Clusters[0].Key {
		t.Fatalf("Bron-Kerbosch clustering not order-independent: %+v vs %+v", res.Clusters, resRev.Clusters)
	}
}
