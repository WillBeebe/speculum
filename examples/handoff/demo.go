package handoff

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/WillBeebe/nexum/v3/nex"
)

// DefaultDemoSlot is the named artifact slot used by the local demo.
const DefaultDemoSlot = "release-artifact"

// DefaultDemoArtifactFile is the filename written for the local demo artifact.
const DefaultDemoArtifactFile = "release-artifact.json"

// DefaultDemoHandoffFile is the filename written for the exported Nexum TaskHandoffV3 JSON.
const DefaultDemoHandoffFile = "handoff.json"

// SampleArtifact describes one synthetic artifact produced during a local
// Nexum task lifecycle.
type SampleArtifact struct {
	Slot      string
	Content   []byte
	MediaType string
}

// DemoConfig configures local Nexum V3 TaskHandoffV3 generation using native
// V3 Nexum APIs. Zero values select sensible defaults for an accepted
// single-slot Speculum build artifact handoff.
type DemoConfig struct {
	GoalNonce      string
	TaskNonce      string
	TaskPurpose    string
	TaskScope      string
	Outcome        nex.TaskOutcome // defaults to nex.TaskAccepted
	PrimarySlot    string          // defaults to DefaultDemoSlot
	PrimaryContent []byte          // defaults to synthetic build manifest JSON
	MediaType      string          // defaults to application/json
	ExtraArtifacts []SampleArtifact
}

// SampleBundle holds a real locally constructed Nexum V3 TaskHandoffV3 and
// the coordinator's separately recorded pins. In production, the pins are
// delivered over an authenticated coordination channel separate from the
// untrusted handoff bundle.
type SampleBundle struct {
	Handoff            nex.TaskHandoffV3
	HandoffJSON        []byte
	ExpectedTaskID     string
	ExpectedResultHash string
	Slot               string
	ArtifactBytes      []byte
	ArtifactSHA256     string
	Outcome            nex.TaskOutcome
}

// SampleExport describes files written to disk by ExportSampleToDir along with
// the separately recorded coordinator pins needed to invoke the verify CLI.
type SampleExport struct {
	ProvenanceScope    string `json:"provenance_scope"`
	HandoffPath        string `json:"handoff_path"`
	ArtifactPath       string `json:"artifact_path"`
	Slot               string `json:"slot"`
	ExpectedTaskID     string `json:"expected_task_id"`
	ExpectedResultHash string `json:"expected_result_hash"`
	ArtifactSHA256     string `json:"artifact_sha256"`
	Note               string `json:"note"`
}

type localActor struct {
	identity nex.Identity
	public   nex.Public
}

func newLocalActor() (localActor, error) {
	id, err := nex.NewIdentity()
	if err != nil {
		return localActor{}, err
	}
	pub, err := id.Public()
	if err != nil {
		return localActor{}, err
	}
	return localActor{identity: id, public: pub}, nil
}

func namedArtifact(a SampleArtifact) nex.NamedArtifact {
	sum := sha256.Sum256(a.Content)
	mediaType := a.MediaType
	if mediaType == "" {
		mediaType = "application/octet-stream"
	}
	return nex.NamedArtifact{
		Name: a.Slot,
		Ref: nex.ArtifactRef{
			Digest:    hex.EncodeToString(sum[:]),
			Size:      uint64(len(a.Content)),
			MediaType: mediaType,
		},
	}
}

// BuildLocalHandoff executes a real, local Nexum V3 coordination lifecycle
// (GoalStore, ProtocolV3Store, CoordinationStore, planner/worker/witness Ed25519
// identities, signed claim, signed StageReport/GradedReview transcript,
// TaskTerminalBindingV3 finalization, and ExportHandoffV3) using native V3 APIs.
func BuildLocalHandoff(storeDir string, cfg DemoConfig) (SampleBundle, error) {
	if storeDir == "" {
		return SampleBundle{}, errors.New("storeDir is required")
	}
	if err := os.MkdirAll(storeDir, 0o700); err != nil {
		return SampleBundle{}, fmt.Errorf("create store directory: %w", err)
	}
	if cfg.GoalNonce == "" {
		cfg.GoalNonce = "speculum-handoff-goal"
	}
	if cfg.TaskNonce == "" {
		cfg.TaskNonce = "reproducible-build"
	}
	if cfg.TaskPurpose == "" {
		cfg.TaskPurpose = "Produce deterministic release artifact for Speculum handoff verification"
	}
	if cfg.TaskScope == "" {
		cfg.TaskScope = "speculum/release-build"
	}
	if cfg.Outcome == "" {
		cfg.Outcome = nex.TaskAccepted
	}
	if cfg.PrimarySlot == "" {
		cfg.PrimarySlot = DefaultDemoSlot
	}
	if len(cfg.PrimaryContent) == 0 {
		cfg.PrimaryContent = []byte("{\"artifact\":\"speculum-demo-v0.1.0\",\"reproducible\":true,\"source_rev\":\"demo-fixture-0001\"}\n")
	}
	if cfg.MediaType == "" {
		cfg.MediaType = "application/json"
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return SampleBundle{}, fmt.Errorf("generate store key: %w", err)
	}

	planner, err := newLocalActor()
	if err != nil {
		return SampleBundle{}, fmt.Errorf("create planner identity: %w", err)
	}
	worker, err := newLocalActor()
	if err != nil {
		return SampleBundle{}, fmt.Errorf("create worker identity: %w", err)
	}
	witness, err := newLocalActor()
	if err != nil {
		return SampleBundle{}, fmt.Errorf("create witness identity: %w", err)
	}

	goals, err := nex.OpenGoalStore(filepath.Join(storeDir, "goals"), key)
	if err != nil {
		return SampleBundle{}, fmt.Errorf("open goal store: %w", err)
	}
	attempts, err := nex.OpenProtocolV3Store(filepath.Join(storeDir, "attempts"), key)
	if err != nil {
		return SampleBundle{}, fmt.Errorf("open protocol v3 store: %w", err)
	}
	tasks, err := nex.OpenCoordinationStore(filepath.Join(storeDir, "tasks"), key, goals, attempts)
	if err != nil {
		return SampleBundle{}, fmt.Errorf("open coordination store: %w", err)
	}

	goalID, err := goals.Create(nex.GoalSpec{
		Nonce:                cfg.GoalNonce,
		Purpose:              "Export verified Nexum V3 task proofs for offline Speculum verification",
		ConstraintsHash:      nex.Hash("Offline local fixture; no network or live exchange"),
		CompletionPolicyHash: nex.Hash("Require witness review and accepted task resolution"),
		Planners:             []nex.Public{planner.public},
	})
	if err != nil {
		return SampleBundle{}, fmt.Errorf("create goal: %w", err)
	}

	primary := SampleArtifact{
		Slot:      cfg.PrimarySlot,
		Content:   append([]byte(nil), cfg.PrimaryContent...),
		MediaType: cfg.MediaType,
	}
	allArtifacts := make([]SampleArtifact, 0, 1+len(cfg.ExtraArtifacts))
	allArtifacts = append(allArtifacts, primary)
	allArtifacts = append(allArtifacts, cfg.ExtraArtifacts...)

	outputNames := make([]string, 0, len(allArtifacts))
	namedOutputs := make([]nex.NamedArtifact, 0, len(allArtifacts))
	taskArtifacts := make([]nex.TaskArtifact, 0, len(allArtifacts))
	for _, a := range allArtifacts {
		na := namedArtifact(a)
		outputNames = append(outputNames, na.Name)
		namedOutputs = append(namedOutputs, na)
		taskArtifacts = append(taskArtifacts, nex.TaskArtifact{
			Slot:   na.Name,
			Digest: na.Ref.Digest,
		})
	}

	taskSpec := nex.TaskSpec{
		GoalID:            goalID,
		Nonce:             cfg.TaskNonce,
		Purpose:           cfg.TaskPurpose,
		Scope:             cfg.TaskScope,
		Authority:         planner.public,
		SpecificationHash: nex.Hash(cfg.TaskPurpose),
		AcceptanceHash:    nex.Hash("Witness verified artifact digest and schema"),
		FailurePolicyHash: nex.Hash("Preserve diagnostic artifacts on rejection or timeout"),
		Outputs:           outputNames,
		FailureOutputs:    outputNames,
	}

	rev := nex.PlanRevision{
		GoalID:    goalID,
		Head:      goalID,
		Planner:   planner.public.ID(),
		RequestID: "plan-1",
		Tasks:     []nex.TaskSpec{taskSpec},
	}
	if _, err := goals.Apply(rev, nex.Sign(planner.identity, nex.PlanSignatureDomain, rev)); err != nil {
		return SampleBundle{}, fmt.Errorf("apply plan revision: %w", err)
	}

	const startHeight uint64 = 1
	leaseUntilHeight := startHeight + 14
	protocolID := cfg.TaskNonce + "-gen-1"
	protoSpec := nex.ProtocolSpecV3{
		Version:      nex.ProtocolVersionV3,
		ProtocolID:   protocolID,
		Nonce:        protocolID,
		Purpose:      taskSpec.Purpose,
		Participants: []nex.Public{planner.public, worker.public, witness.public},
		Stages: []nex.StageSpec{{
			ID:               "execute",
			Name:             taskSpec.Scope,
			Kind:             nex.StageKindWork,
			Entry:            true,
			Terminal:         true,
			AllowedWorkers:   []string{worker.public.ID()},
			AllowedWitnesses: []string{witness.public.ID()},
			Quorum: &nex.WitnessQuorum{
				RequiredM:        1,
				TotalN:           1,
				RequiredFamilies: 1,
			},
		}},
		ReviewPolicy: nex.GradedReviewPolicy{
			BlockOnCritical: true,
			MaxAllowedMajor: 1,
			MinAverageScore: 0.50,
		},
	}
	specDigest, err := protoSpec.Digest()
	if err != nil {
		return SampleBundle{}, fmt.Errorf("protocol spec digest: %w", err)
	}

	claimReq := nex.ClaimRequest{
		GoalID:             goalID,
		TaskID:             taskSpec.ID(),
		WorkerID:           worker.public.ID(),
		RequestID:          protocolID,
		ProtocolID:         protocolID,
		ExpectedGeneration: 0,
		LeaseUntilHeight:   leaseUntilHeight,
	}
	claimSig := nex.Sign(planner.identity, nex.ClaimSignatureDomain, claimReq)
	lease, err := tasks.Claim(claimReq, claimSig, protoSpec, startHeight)
	if err != nil {
		return SampleBundle{}, fmt.Errorf("claim task: %w", err)
	}

	workHeight := startHeight + 1
	reportDigest := namedOutputs[0].Ref.Digest
	if len(namedOutputs) > 1 {
		reportDigest = nex.Hash(namedOutputs)
	}
	stageReport, err := nex.SignStageReport(worker.identity, nex.StageReport{
		ProtocolID:  protocolID,
		SpecDigest:  specDigest,
		StageID:     "execute",
		WorkerID:    worker.public.ID(),
		ModelFamily: "gemini",
		Digest:      reportDigest,
		Summary:     "produce " + cfg.PrimarySlot,
		SubmittedAt: int64(workHeight),
	})
	if err != nil {
		return SampleBundle{}, fmt.Errorf("sign stage report: %w", err)
	}

	finalizeHeight := workHeight
	var transcript nex.ProtocolV3Transcript
	var bindingReq nex.TaskTerminalBindingV3

	switch cfg.Outcome {
	case nex.TaskIncomplete:
		finalizeHeight = startHeight + 12
		transcript = nex.ProtocolV3Transcript{
			ProtocolID: protocolID,
			Stages: []nex.StageExecution{{
				StageID: "execute",
				Status:  nex.QuorumPending,
				Report:  &stageReport,
			}},
		}
		bindingReq = nex.TaskTerminalBindingV3{
			GoalID:               goalID,
			TaskID:               lease.TaskID,
			AuthorityID:          planner.public.ID(),
			WorkerID:             worker.public.ID(),
			ProtocolID:           protocolID,
			SpecDigest:           specDigest,
			Generation:           lease.Generation,
			FinalizedAtHeight:    finalizeHeight,
			SelectedStageID:      "execute",
			SelectedReportDigest: stageReport.Digest,
			WorkOutcome:          nex.WorkAttempted,
			ResolutionOutcome:    "incomplete",
			Outcome:              nex.TaskIncomplete,
			ProtocolPhase:        "incomplete",
			IncompleteArtifacts:  namedOutputs,
			Artifacts:            taskArtifacts,
			ReasonHash:           nex.Hash("required witness did not respond before return deadline"),
		}

	case nex.TaskAccepted:
		for i, a := range allArtifacts {
			if err := namedOutputs[i].Ref.Verify(bytes.NewReader(a.Content)); err != nil {
				return SampleBundle{}, fmt.Errorf("witness verify artifact %q: %w", a.Slot, err)
			}
		}
		challenge, err := nex.ComputeReviewChallengeDigestFromDigest(specDigest, "execute", stageReport.Digest)
		if err != nil {
			return SampleBundle{}, fmt.Errorf("review challenge digest: %w", err)
		}
		review, err := nex.SignGradedReview(witness.identity, nex.GradedReview{
			ProtocolID:      protocolID,
			StageID:         "execute",
			TargetDigest:    stageReport.Digest,
			ReviewerID:      witness.public.ID(),
			ModelFamily:     "anthropic",
			Severity:        nex.SeverityAdvisory,
			Approve:         true,
			Score:           0.95,
			Assessment:      "artifact digests verified locally",
			ChallengeDigest: challenge,
		})
		if err != nil {
			return SampleBundle{}, fmt.Errorf("sign graded review: %w", err)
		}
		transcript = nex.ProtocolV3Transcript{
			ProtocolID: protocolID,
			Stages: []nex.StageExecution{{
				StageID: "execute",
				Status:  nex.QuorumAccepted,
				Report:  &stageReport,
				Reviews: []nex.GradedReview{review},
			}},
		}
		bindingReq = nex.TaskTerminalBindingV3{
			GoalID:               goalID,
			TaskID:               lease.TaskID,
			AuthorityID:          planner.public.ID(),
			WorkerID:             worker.public.ID(),
			ProtocolID:           protocolID,
			SpecDigest:           specDigest,
			Generation:           lease.Generation,
			FinalizedAtHeight:    finalizeHeight,
			SelectedStageID:      "execute",
			SelectedReportDigest: stageReport.Digest,
			WorkOutcome:          nex.WorkCompleted,
			ResolutionOutcome:    "accept",
			Outcome:              nex.TaskAccepted,
			ProtocolPhase:        "complete",
			Disposition:          nex.DispositionContinue,
			Manifest: &nex.EvidenceManifest{
				Outputs:    namedOutputs,
				MethodHash: nex.Hash("local-nexum-v3-demo"),
			},
			Artifacts:  taskArtifacts,
			ReasonHash: nex.Hash("witness verified output"),
		}

	case nex.TaskRejected:
		challenge, err := nex.ComputeReviewChallengeDigestFromDigest(specDigest, "execute", stageReport.Digest)
		if err != nil {
			return SampleBundle{}, fmt.Errorf("review challenge digest: %w", err)
		}
		review, err := nex.SignGradedReview(witness.identity, nex.GradedReview{
			ProtocolID:      protocolID,
			StageID:         "execute",
			TargetDigest:    stageReport.Digest,
			ReviewerID:      witness.public.ID(),
			ModelFamily:     "anthropic",
			Severity:        nex.SeverityCritical,
			Approve:         false,
			Score:           0.20,
			Assessment:      "diagnostic failure recorded",
			ChallengeDigest: challenge,
		})
		if err != nil {
			return SampleBundle{}, fmt.Errorf("sign rejected review: %w", err)
		}
		transcript = nex.ProtocolV3Transcript{
			ProtocolID: protocolID,
			Stages: []nex.StageExecution{{
				StageID: "execute",
				Status:  nex.QuorumRejected,
				Report:  &stageReport,
				Reviews: []nex.GradedReview{review},
			}},
		}
		bindingReq = nex.TaskTerminalBindingV3{
			GoalID:               goalID,
			TaskID:               lease.TaskID,
			AuthorityID:          planner.public.ID(),
			WorkerID:             worker.public.ID(),
			ProtocolID:           protocolID,
			SpecDigest:           specDigest,
			Generation:           lease.Generation,
			FinalizedAtHeight:    finalizeHeight,
			SelectedStageID:      "execute",
			SelectedReportDigest: stageReport.Digest,
			WorkOutcome:          nex.WorkFailedSafely,
			ResolutionOutcome:    "reject",
			Outcome:              nex.TaskRejected,
			ProtocolPhase:        "complete",
			Disposition:          nex.DispositionRetry,
			Manifest: &nex.EvidenceManifest{
				Outputs:    namedOutputs,
				MethodHash: nex.Hash("local-nexum-v3-demo"),
			},
			Artifacts:  taskArtifacts,
			ReasonHash: nex.Hash("work failed safely"),
		}

	default:
		return SampleBundle{}, fmt.Errorf("unsupported demo outcome %q", cfg.Outcome)
	}

	if _, err := attempts.RecordTranscript(lease.ProtocolID, transcript, nil, nex.TrustedSoDContextV3{}); err != nil {
		return SampleBundle{}, fmt.Errorf("record protocol transcript: %w", err)
	}
	trDigest, err := nex.ComputeProtocolV3TranscriptDigest(protoSpec, transcript)
	if err != nil {
		return SampleBundle{}, fmt.Errorf("compute transcript digest: %w", err)
	}
	bindingReq.TranscriptDigest = trDigest
	terminal, err := nex.SignTaskTerminalBindingV3(planner.identity, bindingReq)
	if err != nil {
		return SampleBundle{}, fmt.Errorf("sign terminal binding: %w", err)
	}
	idx, err := attempts.Finalize(lease.ProtocolID, planner.public, terminal, nil, nex.TrustedSoDContextV3{})
	if err != nil {
		return SampleBundle{}, fmt.Errorf("finalize protocol v3: %w", err)
	}

	result, err := tasks.Finalize(lease, idx.TerminalHead, finalizeHeight)
	if err != nil {
		return SampleBundle{}, fmt.Errorf("finalize task: %w", err)
	}

	claimV3, err := nex.SignTaskClaimV3(planner.identity, nex.TaskClaimV3{
		GoalID:             goalID,
		TaskID:             lease.TaskID,
		AuthorityID:        planner.public.ID(),
		WorkerID:           worker.public.ID(),
		RequestID:          lease.RequestID,
		ProtocolID:         lease.ProtocolID,
		SpecDigest:         specDigest,
		ExpectedGeneration: lease.Generation - 1,
		Generation:         lease.Generation,
		LeaseUntilHeight:   lease.LeaseUntilHeight,
	})
	if err != nil {
		return SampleBundle{}, fmt.Errorf("sign task claim v3: %w", err)
	}
	exported, err := tasks.ExportHandoffV3(claimV3, result.Head, nex.TrustedSoDContextV3{})
	if err != nil {
		return SampleBundle{}, fmt.Errorf("export handoff v3: %w", err)
	}

	wire, err := json.MarshalIndent(exported, "", "  ")
	if err != nil {
		return SampleBundle{}, fmt.Errorf("marshal handoff JSON: %w", err)
	}
	wire = append(wire, '\n')

	primarySum := sha256.Sum256(primary.Content)
	return SampleBundle{
		Handoff:            exported,
		HandoffJSON:        wire,
		ExpectedTaskID:     result.Lease.TaskID,
		ExpectedResultHash: nex.Hash(result),
		Slot:               primary.Slot,
		ArtifactBytes:      primary.Content,
		ArtifactSHA256:     hex.EncodeToString(primarySum[:]),
		Outcome:            result.Outcome,
	}, nil
}

// RunDemo constructs a real local Nexum V3 accepted TaskHandoffV3 and local
// artifact in an isolated temporary directory, verifies them through
// VerifyFiles with the separately captured pins, and returns the validated
// agent-report/v1 report (project="speculum").
func RunDemo() (AgentReport, error) {
	tmpDir, err := os.MkdirTemp("", "speculum-nexum-handoff-demo-*")
	if err != nil {
		return AgentReport{}, fmt.Errorf("create temp demo directory: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	bundle, err := BuildLocalHandoff(filepath.Join(tmpDir, "store"), DemoConfig{})
	if err != nil {
		return AgentReport{}, err
	}

	exportDir := filepath.Join(tmpDir, "export")
	if err := os.MkdirAll(exportDir, 0o700); err != nil {
		return AgentReport{}, fmt.Errorf("create export directory: %w", err)
	}
	handoffPath := filepath.Join(exportDir, DefaultDemoHandoffFile)
	artifactPath := filepath.Join(exportDir, DefaultDemoArtifactFile)

	if err := os.WriteFile(handoffPath, bundle.HandoffJSON, 0o600); err != nil {
		return AgentReport{}, fmt.Errorf("write demo handoff: %w", err)
	}
	if err := os.WriteFile(artifactPath, bundle.ArtifactBytes, 0o600); err != nil {
		return AgentReport{}, fmt.Errorf("write demo artifact: %w", err)
	}

	return VerifyFiles(VerifyRequest{
		HandoffPath:        handoffPath,
		ArtifactPath:       artifactPath,
		Slot:               bundle.Slot,
		ExpectedTaskID:     bundle.ExpectedTaskID,
		ExpectedResultHash: bundle.ExpectedResultHash,
	})
}

// ExportSampleToDir writes a real locally constructed Nexum V3
// handoff.json and local artifact file into outDir (without placing the
// coordinator pins inside the handoff bundle) and returns the paths and
// separately recorded pins so operators can test the verify CLI directly.
func ExportSampleToDir(outDir string) (SampleExport, error) {
	if outDir == "" {
		return SampleExport{}, errors.New("output directory is required")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return SampleExport{}, fmt.Errorf("create output directory %q: %w", outDir, err)
	}

	storeDir, err := os.MkdirTemp("", "speculum-nexum-handoff-store-*")
	if err != nil {
		return SampleExport{}, fmt.Errorf("create temp store directory: %w", err)
	}
	defer os.RemoveAll(storeDir)

	bundle, err := BuildLocalHandoff(storeDir, DemoConfig{})
	if err != nil {
		return SampleExport{}, err
	}

	handoffPath := filepath.Join(outDir, DefaultDemoHandoffFile)
	artifactPath := filepath.Join(outDir, DefaultDemoArtifactFile)

	if err := writeFileExclusiveOrOverwrite(handoffPath, bundle.HandoffJSON); err != nil {
		return SampleExport{}, fmt.Errorf("write handoff file: %w", err)
	}
	if err := writeFileExclusiveOrOverwrite(artifactPath, bundle.ArtifactBytes); err != nil {
		return SampleExport{}, fmt.Errorf("write artifact file: %w", err)
	}

	return SampleExport{
		ProvenanceScope:    ProvenanceScopeOffline,
		HandoffPath:        filepath.Clean(handoffPath),
		ArtifactPath:       filepath.Clean(artifactPath),
		Slot:               bundle.Slot,
		ExpectedTaskID:     bundle.ExpectedTaskID,
		ExpectedResultHash: bundle.ExpectedResultHash,
		ArtifactSHA256:     bundle.ArtifactSHA256,
		Note:               "Pass expected_task_id and expected_result_hash separately to `handoff verify`; pins are intentionally excluded from handoff.json.",
	}, nil
}

func writeFileExclusiveOrOverwrite(path string, data []byte) error {
	if linfo, err := os.Lstat(path); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %q", filepath.Clean(path))
		}
		if !linfo.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %q", filepath.Clean(path))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".handoff-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
