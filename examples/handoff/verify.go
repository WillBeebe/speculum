package handoff

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/WillBeebe/nexum/v3/nex"
)

const maxJSONNestingDepth = nex.MaxWireNestingDepth

// VerifyFiles reads a bounded JSON nex.TaskHandoffV3 file and streams a bounded
// local artifact file from disk, verifies the handoff cryptographically using
// nex.VerifyTaskHandoffV3 against caller-supplied pins, enforces accepted
// outcome and exactly one binding for the chosen named slot, and checks the
// local artifact's SHA-256 digest against the verified slot digest.
//
// It always returns a valid agent-report/v1 AgentReport (project="speculum"):
// StatusOK with Verified=true on success, or StatusError with Verified=false
// and a non-nil *VerificationError on any failure.
func VerifyFiles(req VerifyRequest) (AgentReport, error) {
	receipt := baseReceipt(req)
	if strings.TrimSpace(req.HandoffPath) == "" {
		return failReport(receipt, &VerificationError{
			Code:   ReasonInvalidInput,
			Kind:   ErrInvalidInput,
			Detail: "handoff file path is required",
		})
	}
	if strings.TrimSpace(req.ArtifactPath) == "" {
		return failReport(receipt, &VerificationError{
			Code:   ReasonInvalidInput,
			Kind:   ErrInvalidInput,
			Detail: "artifact file path is required",
		})
	}
	receipt.HandoffPath = filepath.Clean(req.HandoffPath)
	receipt.ArtifactPath = filepath.Clean(req.ArtifactPath)

	maxHandoff, maxArtifact, vErr := validateRequestParams(req)
	if vErr != nil {
		return failReport(receipt, vErr)
	}

	handoffBytes, readErr := readBoundedRegularFile(req.HandoffPath, maxHandoff)
	if readErr != nil {
		return failReport(receipt, readErr)
	}

	// Open artifact file via handle before streaming hash so regular-file and
	// size checks operate on the opened descriptor rather than a racy path.
	artFile, artInfo, err := openRegularFile(req.ArtifactPath)
	if err != nil {
		return failReport(receipt, &VerificationError{
			Code:   ReasonArtifactReadError,
			Kind:   ErrInvalidInput,
			Detail: fmt.Sprintf("open artifact file %q: %v", receipt.ArtifactPath, err),
			Cause:  err,
		})
	}
	defer artFile.Close()

	if artInfo.Size() > maxArtifact {
		return failReport(receipt, &VerificationError{
			Code:   ReasonArtifactTooLarge,
			Kind:   ErrArtifactTooLarge,
			Detail: fmt.Sprintf("artifact file size %d exceeds limit %d bytes", artInfo.Size(), maxArtifact),
		})
	}

	return verifyCore(handoffBytes, artFile, req, receipt, maxHandoff, maxArtifact)
}

// VerifyBytes verifies a JSON nex.TaskHandoffV3 payload and an artifact byte
// stream in memory/streaming mode using the same strict trust boundaries as
// VerifyFiles.
func VerifyBytes(handoffJSON []byte, artifact io.Reader, req VerifyRequest) (AgentReport, error) {
	receipt := baseReceipt(req)
	if req.HandoffPath != "" {
		receipt.HandoffPath = filepath.Clean(req.HandoffPath)
	}
	if req.ArtifactPath != "" {
		receipt.ArtifactPath = filepath.Clean(req.ArtifactPath)
	}
	if artifact == nil {
		return failReport(receipt, &VerificationError{
			Code:   ReasonInvalidInput,
			Kind:   ErrInvalidInput,
			Detail: "artifact reader is required",
		})
	}

	maxHandoff, maxArtifact, vErr := validateRequestParams(req)
	if vErr != nil {
		return failReport(receipt, vErr)
	}
	if int64(len(handoffJSON)) > maxHandoff {
		return failReport(receipt, &VerificationError{
			Code:   ReasonHandoffTooLarge,
			Kind:   ErrHandoffTooLarge,
			Detail: fmt.Sprintf("handoff payload size %d exceeds limit %d bytes", len(handoffJSON), maxHandoff),
		})
	}

	return verifyCore(handoffJSON, artifact, req, receipt, maxHandoff, maxArtifact)
}

func verifyCore(
	handoffJSON []byte,
	artifact io.Reader,
	req VerifyRequest,
	receipt Receipt,
	maxHandoff int64,
	maxArtifact int64,
) (AgentReport, error) {
	if int64(len(handoffJSON)) > maxHandoff {
		return failReport(receipt, &VerificationError{
			Code:   ReasonHandoffTooLarge,
			Kind:   ErrHandoffTooLarge,
			Detail: fmt.Sprintf("handoff payload size %d exceeds limit %d bytes", len(handoffJSON), maxHandoff),
		})
	}

	hSize := int64(len(handoffJSON))
	hSum := sha256.Sum256(handoffJSON)
	receipt.HandoffSizeBytes = &hSize
	receipt.HandoffSHA256 = hex.EncodeToString(hSum[:])

	handoff, decodeErr := decodeStrictTaskHandoffV3(handoffJSON, maxHandoff)
	if decodeErr != nil {
		return failReport(receipt, decodeErr)
	}

	// Cryptographically verify the TaskHandoffV3 using ONLY caller-supplied pins.
	verifiedResult, _, err := nex.VerifyTaskHandoffV3(handoff, nex.TaskHandoffV3Pins{
		ExpectedTaskID:     req.ExpectedTaskID,
		ExpectedResultHash: req.ExpectedResultHash,
	})
	if err != nil {
		return failReport(receipt, &VerificationError{
			Code:   ReasonHandoffVerifyFailed,
			Kind:   ErrHandoffVerification,
			Detail: err.Error(),
			Cause:  err,
		})
	}

	// Populate verified metadata from the verified TaskResult and verified TaskSpec.
	receipt.GoalID = verifiedResult.Lease.GoalID
	receipt.TaskID = verifiedResult.Lease.TaskID
	receipt.ProtocolID = verifiedResult.Lease.ProtocolID
	receipt.WorkerID = verifiedResult.Lease.WorkerID
	receipt.AuthorityID = handoff.Task.Authority.ID()
	receipt.RequestID = verifiedResult.Lease.RequestID
	receipt.Generation = verifiedResult.Lease.Generation
	receipt.LeaseUntilHeight = verifiedResult.Lease.LeaseUntilHeight
	receipt.ProtocolHead = verifiedResult.Head
	receipt.ResultHash = nex.Hash(verifiedResult)
	receipt.Outcome = string(verifiedResult.Outcome)
	receipt.TaskPurpose = handoff.Task.Purpose
	receipt.TaskScope = handoff.Task.Scope
	receipt.AvailableSlots = collectSlotNames(verifiedResult.Artifacts)

	// Enforce accepted outcome explicitly.
	if verifiedResult.Outcome != nex.TaskAccepted {
		return failReport(receipt, &VerificationError{
			Code:   ReasonOutcomeNotAccepted,
			Kind:   ErrOutcomeNotAccepted,
			Detail: fmt.Sprintf("verified task outcome is %q, require %q", verifiedResult.Outcome, nex.TaskAccepted),
		})
	}

	// Enforce exactly one binding matching the chosen named slot.
	chosen, slotErr := selectUniqueSlot(verifiedResult.Artifacts, req.Slot)
	if slotErr != nil {
		return failReport(receipt, slotErr)
	}
	receipt.SlotDigest = chosen.Digest

	// Stream local artifact bytes through SHA-256 within configured bounds.
	actualSHA256, actualSize, artErr := hashBoundedStream(artifact, maxArtifact)
	if artErr != nil {
		return failReport(receipt, artErr)
	}
	receipt.ArtifactSHA256 = actualSHA256
	receipt.ArtifactSizeBytes = &actualSize

	if subtle.ConstantTimeCompare([]byte(actualSHA256), []byte(chosen.Digest)) != 1 {
		receipt.ArtifactDigestMatch = false
		return failReport(receipt, &VerificationError{
			Code:   ReasonArtifactDigestMismatch,
			Kind:   ErrArtifactDigestMismatch,
			Detail: fmt.Sprintf("local artifact SHA-256 %s does not match verified slot %q digest %s", actualSHA256, chosen.Slot, chosen.Digest),
		})
	}

	receipt.ArtifactDigestMatch = true
	receipt.Verified = true

	summary := fmt.Sprintf(
		"Verified offline Nexum V3 TaskHandoffV3 (task %s, slot %q, outcome accepted) and matching local artifact SHA-256 %s (%d bytes).",
		shortDigest(receipt.TaskID),
		receipt.ChosenSlot,
		shortDigest(receipt.ArtifactSHA256),
		actualSize,
	)

	return AgentReport{
		Schema:  AgentReportSchema,
		Project: ProjectName,
		Status:  StatusOK,
		Summary: summary,
		Result:  receipt,
	}, nil
}

func baseReceipt(req VerifyRequest) Receipt {
	return Receipt{
		Schema:             ReceiptSchema,
		Verified:           false,
		ProvenanceScope:    ProvenanceScopeOffline,
		ExpectedTaskID:     req.ExpectedTaskID,
		ExpectedResultHash: req.ExpectedResultHash,
		ChosenSlot:         req.Slot,
		Limitations:        defaultLimitations(),
	}
}

func failReport(receipt Receipt, vErr *VerificationError) (AgentReport, error) {
	receipt.Verified = false
	receipt.ReasonCode = vErr.Code
	receipt.Error = vErr.Detail
	if receipt.Error == "" {
		receipt.Error = vErr.Error()
	}
	summary := fmt.Sprintf("Nexum TaskHandoffV3 verification failed (%s): %s", vErr.Code, receipt.Error)
	return AgentReport{
		Schema:  AgentReportSchema,
		Project: ProjectName,
		Status:  StatusError,
		Summary: summary,
		Result:  receipt,
	}, vErr
}

func validateRequestParams(req VerifyRequest) (int64, int64, *VerificationError) {
	maxHandoff := req.MaxHandoffBytes
	if maxHandoff == 0 {
		maxHandoff = DefaultMaxHandoffBytes
	}
	if maxHandoff < 0 || maxHandoff > HardMaxHandoffBytes {
		return 0, 0, &VerificationError{
			Code:   ReasonInvalidInput,
			Kind:   ErrInvalidInput,
			Detail: fmt.Sprintf("max_handoff_bytes %d must be between 1 and %d", req.MaxHandoffBytes, HardMaxHandoffBytes),
		}
	}

	maxArtifact := req.MaxArtifactBytes
	if maxArtifact == 0 {
		maxArtifact = DefaultMaxArtifactBytes
	}
	if maxArtifact < 0 || maxArtifact > HardMaxArtifactBytes {
		return 0, 0, &VerificationError{
			Code:   ReasonInvalidInput,
			Kind:   ErrInvalidInput,
			Detail: fmt.Sprintf("max_artifact_bytes %d must be between 1 and %d", req.MaxArtifactBytes, HardMaxArtifactBytes),
		}
	}

	if !isLowerHexSHA256(req.ExpectedTaskID) {
		return 0, 0, &VerificationError{
			Code:   ReasonInvalidPin,
			Kind:   ErrInvalidPin,
			Detail: "expected_task_id must be a separately supplied 64-character lowercase hexadecimal SHA-256 digest",
		}
	}
	if !isLowerHexSHA256(req.ExpectedResultHash) {
		return 0, 0, &VerificationError{
			Code:   ReasonInvalidPin,
			Kind:   ErrInvalidPin,
			Detail: "expected_result_hash must be a separately supplied 64-character lowercase hexadecimal SHA-256 digest",
		}
	}
	if err := validateSlotName(req.Slot); err != nil {
		return 0, 0, &VerificationError{
			Code:   ReasonInvalidSlot,
			Kind:   ErrSlotSelection,
			Detail: err.Error(),
		}
	}

	return maxHandoff, maxArtifact, nil
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validateSlotName(slot string) error {
	if slot == "" {
		return errors.New("chosen slot name is required")
	}
	if len(slot) > MaxSlotNameBytes {
		return fmt.Errorf("chosen slot name length %d exceeds limit %d", len(slot), MaxSlotNameBytes)
	}
	if strings.TrimSpace(slot) != slot {
		return errors.New("chosen slot name must not have leading or trailing whitespace")
	}
	for _, r := range slot {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("chosen slot name must not contain whitespace or control characters")
		}
	}
	return nil
}

func decodeStrictTaskHandoffV3(data []byte, maxBytes int64) (nex.TaskHandoffV3, *VerificationError) {
	var h nex.TaskHandoffV3
	if err := nex.DecodeStrictJSON(data, int(maxBytes), &h); err != nil {
		switch {
		case errors.Is(err, nex.ErrWirePayloadTooLarge):
			return nex.TaskHandoffV3{}, &VerificationError{
				Code:   ReasonHandoffTooLarge,
				Kind:   ErrHandoffTooLarge,
				Detail: err.Error(),
				Cause:  err,
			}
		case errors.Is(err, nex.ErrWireTrailingData):
			return nex.TaskHandoffV3{}, &VerificationError{
				Code:   ReasonTrailingJSON,
				Kind:   ErrTrailingJSON,
				Detail: err.Error(),
				Cause:  err,
			}
		default:
			return nex.TaskHandoffV3{}, &VerificationError{
				Code:   ReasonInvalidJSON,
				Kind:   ErrInvalidJSON,
				Detail: fmt.Sprintf("decode TaskHandoffV3 JSON: %v", err),
				Cause:  err,
			}
		}
	}
	if err := nex.ValidateWireHeaderV3(h.WireGeneration, h.WireSchema, h.WireKind, nex.WireKindTaskHandoffV3); err != nil {
		return nex.TaskHandoffV3{}, &VerificationError{
			Code:   ReasonHandoffVerifyFailed,
			Kind:   ErrHandoffVerification,
			Detail: err.Error(),
			Cause:  err,
		}
	}
	return h, nil
}

func selectUniqueSlot(artifacts []nex.TaskArtifact, chosenSlot string) (nex.TaskArtifact, *VerificationError) {
	var matched nex.TaskArtifact
	matches := 0
	for _, a := range artifacts {
		if a.Slot == chosenSlot {
			matched = a
			matches++
		}
	}
	switch {
	case matches == 0:
		return nex.TaskArtifact{}, &VerificationError{
			Code:   ReasonSlotNotFound,
			Kind:   ErrSlotSelection,
			Detail: fmt.Sprintf("chosen slot %q not found in verified TaskResult artifacts (%d available)", chosenSlot, len(artifacts)),
		}
	case matches > 1:
		return nex.TaskArtifact{}, &VerificationError{
			Code:   ReasonDuplicateSlot,
			Kind:   ErrSlotSelection,
			Detail: fmt.Sprintf("chosen slot %q matched %d bindings; require exactly one", chosenSlot, matches),
		}
	}
	if !isLowerHexSHA256(matched.Digest) {
		return nex.TaskArtifact{}, &VerificationError{
			Code:   ReasonInvalidSlotDigest,
			Kind:   ErrSlotSelection,
			Detail: fmt.Sprintf("verified slot %q digest is not a valid 64-character lowercase SHA-256 hex digest", chosenSlot),
		}
	}
	return matched, nil
}

func collectSlotNames(artifacts []nex.TaskArtifact) []string {
	if len(artifacts) == 0 {
		return nil
	}
	names := make([]string, 0, len(artifacts))
	for _, a := range artifacts {
		names = append(names, a.Slot)
	}
	return names
}

func openRegularFile(path string) (*os.File, os.FileInfo, error) {
	clean := filepath.Clean(path)
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("path %q is a symlink; refusing to follow untrusted symlinks", clean)
	}
	if !linfo.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("path %q is not a regular file (mode %s)", clean, linfo.Mode().Type())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	finfo, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		f.Close()
		return nil, nil, fmt.Errorf("path %q changed during open or is not a regular file", clean)
	}
	return f, finfo, nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, *VerificationError) {
	clean := filepath.Clean(path)
	f, info, err := openRegularFile(path)
	if err != nil {
		return nil, &VerificationError{
			Code:   ReasonHandoffReadError,
			Kind:   ErrInvalidInput,
			Detail: fmt.Sprintf("open handoff file %q: %v", clean, err),
			Cause:  err,
		}
	}
	defer f.Close()

	if info.Size() > maxBytes {
		return nil, &VerificationError{
			Code:   ReasonHandoffTooLarge,
			Kind:   ErrHandoffTooLarge,
			Detail: fmt.Sprintf("handoff file size %d exceeds limit %d bytes", info.Size(), maxBytes),
		}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, &VerificationError{
			Code:   ReasonHandoffReadError,
			Kind:   ErrInvalidInput,
			Detail: fmt.Sprintf("read handoff file %q: %v", clean, err),
			Cause:  err,
		}
	}
	if int64(len(data)) > maxBytes {
		return nil, &VerificationError{
			Code:   ReasonHandoffTooLarge,
			Kind:   ErrHandoffTooLarge,
			Detail: fmt.Sprintf("handoff file exceeds limit %d bytes", maxBytes),
		}
	}
	return data, nil
}

func hashBoundedStream(r io.Reader, maxBytes int64) (string, int64, *VerificationError) {
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, maxBytes+1))
	if err != nil {
		return "", 0, &VerificationError{
			Code:   ReasonArtifactReadError,
			Kind:   ErrInvalidInput,
			Detail: fmt.Sprintf("read artifact stream: %v", err),
			Cause:  err,
		}
	}
	if n > maxBytes {
		return "", 0, &VerificationError{
			Code:   ReasonArtifactTooLarge,
			Kind:   ErrArtifactTooLarge,
			Detail: fmt.Sprintf("artifact size exceeds limit %d bytes", maxBytes),
		}
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func shortDigest(d string) string {
	if len(d) <= 12 {
		return d
	}
	return d[:12]
}
