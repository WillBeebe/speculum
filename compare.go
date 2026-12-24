package speculum

import (
	"errors"
	"fmt"
	"strings"

	"github.com/WillBeebe/nexum/v3/nex"
	corequorumfari "github.com/WillBeebe/speculum/internal/fari5wave4/corequorum"
)

// CompareOptions configures an in-memory or file-backed comparison of two
// independently signed attestations against separately pinned Ed25519 keys.
type CompareOptions struct {
	AttestationA           *AttestationEnvelope
	KeyA                   nex.Public
	AttestationB           *AttestationEnvelope
	KeyB                   nex.Public
	ArtifactPathA          string
	ArtifactPathB          string
	SharedArtifactPath     string
	RequireFiles           bool
	ExpectedSourceRevision string
	ExpectedRecipeDigest   string
	ExpectedRecipeFile     string
}

// CompareFilesOptions configures a file-path based comparison of two
// attestations and their separately pinned public key files.
type CompareFilesOptions struct {
	AttestationPathA       string
	KeyPathA               string
	AttestationPathB       string
	KeyPathB               string
	ArtifactPathA          string
	ArtifactPathB          string
	SharedArtifactPath     string
	RequireFiles           bool
	ExpectedSourceRevision string
	ExpectedRecipeDigest   string
	ExpectedRecipeFile     string
}

// VerifySingleOptions configures offline verification of one signed attestation
// against a separately pinned public key and optional local artifact/expectations.
type VerifySingleOptions struct {
	AttestationPath        string
	KeyPath                string
	ArtifactPath           string
	ExpectedSourceRevision string
	ExpectedRecipeDigest   string
	ExpectedRecipeFile     string
}

// SingleVerificationReport is the result of verifying one signed attestation.
type SingleVerificationReport struct {
	Verified    bool               `json:"verified"`
	Attestation AttestationSummary `json:"attestation"`
	FileCheck   *FileCheck         `json:"file_check,omitempty"`
	Issues      []Issue            `json:"issues,omitempty"`
}

// VerifySingleFile verifies a single attestation file against a pinned public
// key file and optional artifact file and expected source/recipe metadata.
func VerifySingleFile(opts VerifySingleOptions) SingleVerificationReport {
	var rep SingleVerificationReport

	expRecipe, err := resolveOptionalRecipeDigest(opts.ExpectedRecipeDigest, opts.ExpectedRecipeFile)
	if err != nil {
		rep.Issues = append(rep.Issues, Issue{Code: classifyError(err), Detail: err.Error()})
		return rep
	}
	if opts.ExpectedSourceRevision != "" {
		if err := validateTextField("expected_source_revision", opts.ExpectedSourceRevision, MaxSourceRevisionBytes); err != nil {
			rep.Issues = append(rep.Issues, Issue{Code: classifyError(err), Detail: err.Error()})
			return rep
		}
	}

	pubFile, err := LoadPublicKey(opts.KeyPath)
	if err != nil {
		rep.Issues = append(rep.Issues, Issue{Code: classifyKeyError(err), Detail: fmt.Sprintf("load pinned key: %v", err)})
		return rep
	}
	env, err := LoadAttestation(opts.AttestationPath)
	if err != nil {
		rep.Issues = append(rep.Issues, Issue{Code: classifyLoadError(err), Detail: fmt.Sprintf("load attestation: %v", err)})
		return rep
	}
	att, pktHash, err := VerifyAttestation(&env, pubFile.Public)
	if err != nil {
		rep.Issues = append(rep.Issues, Issue{Code: classifyVerifyError(err), Detail: err.Error()})
		return rep
	}

	rep.Attestation = summarizeAttestation(att, pktHash)

	if opts.ExpectedSourceRevision != "" && att.SourceRevision != opts.ExpectedSourceRevision {
		rep.Issues = append(rep.Issues, Issue{
			Code:   ReasonExpectedSourceMismatch,
			Detail: fmt.Sprintf("attested source_revision %q does not match expected %q", att.SourceRevision, opts.ExpectedSourceRevision),
		})
	}
	if expRecipe != "" && att.RecipeDigest != expRecipe {
		rep.Issues = append(rep.Issues, Issue{
			Code:   ReasonExpectedRecipeMismatch,
			Detail: fmt.Sprintf("attested recipe_digest %s does not match expected %s", att.RecipeDigest, expRecipe),
		})
	}

	if opts.ArtifactPath != "" {
		fc, issue := checkLocalArtifact("artifact", opts.ArtifactPath, att)
		rep.FileCheck = &fc
		if issue != nil {
			rep.Issues = append(rep.Issues, *issue)
		}
	}

	rep.Verified = len(rep.Issues) == 0
	return rep
}

// CompareFiles loads two separately pinned public keys and two attestations
// from disk and runs Compare.
func CompareFiles(opts CompareFilesOptions) ComparisonReport {
	var issues []Issue

	var keyA, keyB nex.Public
	var keyAOK, keyBOK bool

	if strings.TrimSpace(opts.KeyPathA) == "" {
		issues = append(issues, Issue{Side: "a", Code: ReasonMissingData, Detail: "pinned key path A is required"})
	} else if pk, err := LoadPublicKey(opts.KeyPathA); err != nil {
		issues = append(issues, Issue{Side: "a", Code: classifyKeyError(err), Detail: fmt.Sprintf("load pinned key A: %v", err)})
	} else {
		keyA = pk.Public
		keyAOK = true
	}

	if strings.TrimSpace(opts.KeyPathB) == "" {
		issues = append(issues, Issue{Side: "b", Code: ReasonMissingData, Detail: "pinned key path B is required"})
	} else if pk, err := LoadPublicKey(opts.KeyPathB); err != nil {
		issues = append(issues, Issue{Side: "b", Code: classifyKeyError(err), Detail: fmt.Sprintf("load pinned key B: %v", err)})
	} else {
		keyB = pk.Public
		keyBOK = true
	}

	var envA, envB *AttestationEnvelope
	if strings.TrimSpace(opts.AttestationPathA) == "" {
		issues = append(issues, Issue{Side: "a", Code: ReasonMissingData, Detail: "attestation path A is required"})
	} else if loaded, err := LoadAttestation(opts.AttestationPathA); err != nil {
		issues = append(issues, Issue{Side: "a", Code: classifyLoadError(err), Detail: fmt.Sprintf("load attestation A: %v", err)})
	} else {
		envA = &loaded
	}

	if strings.TrimSpace(opts.AttestationPathB) == "" {
		issues = append(issues, Issue{Side: "b", Code: ReasonMissingData, Detail: "attestation path B is required"})
	} else if loaded, err := LoadAttestation(opts.AttestationPathB); err != nil {
		issues = append(issues, Issue{Side: "b", Code: classifyLoadError(err), Detail: fmt.Sprintf("load attestation B: %v", err)})
	} else {
		envB = &loaded
	}

	if len(issues) > 0 {
		// Also surface same-signer immediately if both keys loaded cleanly.
		distinct := false
		if keyAOK && keyBOK {
			if SameSigner(keyA, keyB) {
				issues = append(issues, Issue{Code: ReasonSameSigner, Detail: "pinned keys A and B belong to the same Ed25519 signer"})
			} else {
				distinct = true
			}
		}
		return unverifiableReport(issues, distinct, AttestationSummary{}, AttestationSummary{}, opts.ExpectedSourceRevision, opts.ExpectedRecipeDigest)
	}

	return Compare(CompareOptions{
		AttestationA:           envA,
		KeyA:                   keyA,
		AttestationB:           envB,
		KeyB:                   keyB,
		ArtifactPathA:          opts.ArtifactPathA,
		ArtifactPathB:          opts.ArtifactPathB,
		SharedArtifactPath:     opts.SharedArtifactPath,
		RequireFiles:           opts.RequireFiles,
		ExpectedSourceRevision: opts.ExpectedSourceRevision,
		ExpectedRecipeDigest:   opts.ExpectedRecipeDigest,
		ExpectedRecipeFile:     opts.ExpectedRecipeFile,
	})
}

// Compare verifies two independently signed attestations against separately
// pinned Ed25519 keys, enforces distinct signers and matching source/recipe
// inputs, verifies and byte-compares actual artifact files when supplied, and
// strictly separates VerdictSignedMismatch from VerdictUnverifiable.
func Compare(opts CompareOptions) ComparisonReport {
	var pre []corequorumfari.IssueItem
	addPre := func(side string, code ReasonCode, detail string) {
		pre = append(pre, corequorumfari.IssueItem{Side: side, Code: string(code), Detail: detail})
	}
	expRecipe, err := resolveOptionalRecipeDigest(opts.ExpectedRecipeDigest, opts.ExpectedRecipeFile)
	if err != nil {
		addPre("", classifyError(err), fmt.Sprintf("expected recipe: %v", err))
	}
	if opts.ExpectedSourceRevision != "" {
		if err := validateTextField("expected_source_revision", opts.ExpectedSourceRevision, MaxSourceRevisionBytes); err != nil {
			addPre("", classifyError(err), err.Error())
		}
	}
	keyAOK := ValidatePublicKey(opts.KeyA) == nil
	if !keyAOK {
		addPre("a", ReasonInvalidKey, "pinned key A invalid")
	}
	keyBOK := ValidatePublicKey(opts.KeyB) == nil
	if !keyBOK {
		addPre("b", ReasonInvalidKey, "pinned key B invalid")
	}
	samePinned := keyAOK && keyBOK && SameSigner(opts.KeyA, opts.KeyB)

	var sumA, sumB AttestationSummary
	var attA, attB Attestation
	var attAOK, attBOK bool
	if opts.AttestationA == nil {
		addPre("a", ReasonMissingData, "attestation A is missing")
	} else if keyAOK {
		if v, ph, err := VerifyAttestation(opts.AttestationA, opts.KeyA); err != nil {
			addPre("a", classifyVerifyError(err), fmt.Sprintf("verify attestation A: %v", err))
		} else {
			attA, attAOK, sumA = v, true, summarizeAttestation(v, ph)
		}
	}
	if opts.AttestationB == nil {
		addPre("b", ReasonMissingData, "attestation B is missing")
	} else if keyBOK {
		if v, ph, err := VerifyAttestation(opts.AttestationB, opts.KeyB); err != nil {
			addPre("b", classifyVerifyError(err), fmt.Sprintf("verify attestation B: %v", err))
		} else {
			attB, attBOK, sumB = v, true, summarizeAttestation(v, ph)
		}
	}

	preOut, ferr := corequorumfari.TryEvaluateComparePre(corequorumfari.ComparePreIn{
		SharedPath: opts.SharedArtifactPath, PathA: opts.ArtifactPathA, PathB: opts.ArtifactPathB,
		RequireFiles: opts.RequireFiles, KeyAOk: keyAOK, KeyBOk: keyBOK, SamePinnedSigner: samePinned,
		AttAOk: attAOK, AttBOk: attBOK, SignerIdA: attA.SignerID, SignerIdB: attB.SignerID,
		EdA: attA.SignerEd25519Hash, EdB: attB.SignerEd25519Hash, SrcA: attA.SourceRevision, SrcB: attB.SourceRevision,
		RecA: attA.RecipeDigest, RecB: attB.RecipeDigest, ExpSrc: opts.ExpectedSourceRevision, ExpRec: expRecipe,
		PreIssues: pre,
	})
	if ferr != nil {
		return unverifiableReport([]Issue{{Code: ReasonInvalidInput, Detail: ferr.Error()}}, false, sumA, sumB, opts.ExpectedSourceRevision, expRecipe)
	}
	if len(preOut.Issues) > 0 {
		rep := unverifiableReport(fromFariIssues(preOut.Issues), preOut.DistinctSigners, sumA, sumB, opts.ExpectedSourceRevision, expRecipe)
		rep.SourceRevisionMatch, rep.RecipeDigestMatch = preOut.SourceMatch, preOut.RecipeMatch
		return rep
	}

	attestedMatch := attA.ArtifactSHA256 == attB.ArtifactSHA256 && attA.ArtifactSize == attB.ArtifactSize
	var issues []Issue
	var fileChecks []FileCheck
	var fileComp *FileComparison
	filesCompared := false
	postIn := corequorumfari.ComparePostIn{
		AttestedMatch: attestedMatch, AttShaA: attA.ArtifactSHA256, AttSizeA: attA.ArtifactSize,
		AttShaB: attB.ArtifactSHA256, AttSizeB: attB.ArtifactSize, SharedPath: opts.SharedArtifactPath,
		SourceRev: attA.SourceRevision, RecipeDigest: attA.RecipeDigest,
	}

	if opts.SharedArtifactPath != "" {
		fd, err := HashFile(opts.SharedArtifactPath)
		if err != nil {
			issues = append(issues, Issue{Side: "shared", Code: classifyFileError(err), Detail: fmt.Sprintf("hash shared artifact %s: %v", opts.SharedArtifactPath, err)})
		} else {
			postIn.HasShared, postIn.SharedSha, postIn.SharedSize = true, fd.SHA256, fd.Size
			filesCompared = true
			matchA := fd.SHA256 == attA.ArtifactSHA256 && fd.Size == attA.ArtifactSize
			matchB := fd.SHA256 == attB.ArtifactSHA256 && fd.Size == attB.ArtifactSize
			fileChecks = append(fileChecks,
				FileCheck{Side: "a", Path: opts.SharedArtifactPath, ActualSHA256: fd.SHA256, ActualSize: fd.Size, MatchesAttested: matchA, Detail: fileMatchDetail("A", matchA)},
				FileCheck{Side: "b", Path: opts.SharedArtifactPath, ActualSHA256: fd.SHA256, ActualSize: fd.Size, MatchesAttested: matchB, Detail: fileMatchDetail("B", matchB)},
			)
		}
	} else {
		if opts.ArtifactPathA != "" {
			fc, iss := checkLocalArtifact("a", opts.ArtifactPathA, attA)
			fileChecks = append(fileChecks, fc)
			if iss != nil {
				issues = append(issues, *iss)
			}
		}
		if opts.ArtifactPathB != "" {
			fc, iss := checkLocalArtifact("b", opts.ArtifactPathB, attB)
			fileChecks = append(fileChecks, fc)
			if iss != nil {
				issues = append(issues, *iss)
			}
		}
		if len(issues) == 0 && opts.ArtifactPathA != "" && opts.ArtifactPathB != "" {
			comp, err := CompareFilesStreaming(opts.ArtifactPathA, opts.ArtifactPathB)
			if err != nil {
				issues = append(issues, Issue{Code: classifyFileError(err), Detail: fmt.Sprintf("compare local artifacts: %v", err)})
			} else {
				postIn.HasComp, postIn.CompShaA, postIn.CompSizeA, postIn.CompShaB, postIn.CompSizeB, postIn.CompByteEqual = true, comp.SHA256A, comp.SizeA, comp.SHA256B, comp.SizeB, comp.ByteEqual
				fileComp, filesCompared = &comp, true
			}
		}
	}
	postIn.FilesCompared = filesCompared
	if fileComp != nil && fileComp.FirstDiffOffset != nil {
		postIn.HasFirstDiff, postIn.FirstDiff = true, *fileComp.FirstDiffOffset
	}
	postOut, ferr := corequorumfari.TryEvaluateComparePost(postIn)
	if ferr != nil {
		issues = append(issues, Issue{Code: ReasonInvalidInput, Detail: ferr.Error()})
	} else {
		issues = append(issues, fromFariIssues(postOut.Issues)...)
	}

	if len(issues) > 0 {
		rep := unverifiableReport(issues, preOut.DistinctSigners, sumA, sumB, opts.ExpectedSourceRevision, expRecipe)
		rep.SourceRevisionMatch, rep.RecipeDigestMatch = preOut.SourceMatch, preOut.RecipeMatch
		rep.SourceRevision, rep.RecipeDigest, rep.FileChecks, rep.FileComparison, rep.FilesCompared = attA.SourceRevision, attA.RecipeDigest, fileChecks, fileComp, filesCompared
		return rep
	}

	rep := ComparisonReport{
		Schema: ComparisonReportSchema, Verdict: Verdict(postOut.Verdict), Status: ReportStatus(postOut.Status),
		Summary: postOut.Summary, DistinctSigners: true, SourceRevisionMatch: true, RecipeDigestMatch: true,
		ArtifactDigestMatch: attestedMatch, FilesCompared: filesCompared, SourceRevision: attA.SourceRevision,
		RecipeDigest: attA.RecipeDigest, ExpectedSource: opts.ExpectedSourceRevision, ExpectedRecipeDigest: expRecipe,
		AttestationA: sumA, AttestationB: sumB, FileChecks: fileChecks, FileComparison: fileComp,
	}
	if !attestedMatch {
		var firstDiff *int64
		if fileComp != nil && fileComp.FirstDiffOffset != nil {
			v := *fileComp.FirstDiffOffset
			firstDiff = &v
		}
		rep.SignedMismatch = &SignedMismatchDetail{
			SourceRevision: attA.SourceRevision, RecipeDigest: attA.RecipeDigest,
			ArtifactSHA256A: attA.ArtifactSHA256, ArtifactSizeA: attA.ArtifactSize,
			ArtifactSHA256B: attB.ArtifactSHA256, ArtifactSizeB: attB.ArtifactSize,
			SignerIDA: attA.SignerID, SignerIDB: attB.SignerID, FirstDiffOffset: firstDiff,
		}
	}
	return rep
}

func unverifiableReport(issues []Issue, distinctSigners bool, sumA, sumB AttestationSummary, expSource, expRecipe string) ComparisonReport {
	items := make([]corequorumfari.IssueItem, len(issues))
	for i, iss := range issues {
		items[i] = corequorumfari.IssueItem{Side: iss.Side, Code: string(iss.Code)}
	}
	codes, err := corequorumfari.TryDedupIssueCodes(items)
	if err != nil || codes == "" {
		codes = string(issues[0].Code)
	}
	summary := fmt.Sprintf("Unverifiable reproduction inputs (%s): %s", codes, issues[0].Detail)
	return ComparisonReport{
		Schema: ComparisonReportSchema, Verdict: VerdictUnverifiable, Status: StatusError,
		Summary: summary, DistinctSigners: distinctSigners, ExpectedSource: expSource,
		ExpectedRecipeDigest: expRecipe, AttestationA: sumA, AttestationB: sumB, Issues: issues,
	}
}

func summarizeAttestation(att Attestation, pktHash string) AttestationSummary {
	return AttestationSummary{
		Verified:          true,
		SignerID:          att.SignerID,
		SignerEd25519Hash: att.SignerEd25519Hash,
		BuilderLabel:      att.BuilderLabel,
		ArtifactName:      att.ArtifactName,
		ArtifactSHA256:    att.ArtifactSHA256,
		ArtifactSize:      att.ArtifactSize,
		SourceRevision:    att.SourceRevision,
		RecipeDigest:      att.RecipeDigest,
		CreatedAtUTC:      att.CreatedAtUTC,
		PacketHash:        pktHash,
	}
}

func checkLocalArtifact(side, path string, att Attestation) (FileCheck, *Issue) {
	fd, err := HashFile(path)
	if err != nil {
		fc := FileCheck{
			Side:            side,
			Path:            path,
			MatchesAttested: false,
			Detail:          err.Error(),
		}
		iss := Issue{
			Side:   side,
			Code:   classifyFileError(err),
			Detail: fmt.Sprintf("artifact %s (%s): %v", strings.ToUpper(side), path, err),
		}
		return fc, &iss
	}
	match := fd.SHA256 == att.ArtifactSHA256 && fd.Size == att.ArtifactSize
	if !match {
		detail := fmt.Sprintf("local file sha256=%s size=%d does not match attested sha256=%s size=%d", fd.SHA256, fd.Size, att.ArtifactSHA256, att.ArtifactSize)
		fc := FileCheck{
			Side:            side,
			Path:            path,
			ActualSHA256:    fd.SHA256,
			ActualSize:      fd.Size,
			MatchesAttested: false,
			Detail:          detail,
		}
		iss := Issue{
			Side:   side,
			Code:   ReasonArtifactFileMismatch,
			Detail: fmt.Sprintf("artifact %s (%s): %s", strings.ToUpper(side), path, detail),
		}
		return fc, &iss
	}
	return FileCheck{
		Side:            side,
		Path:            path,
		ActualSHA256:    fd.SHA256,
		ActualSize:      fd.Size,
		MatchesAttested: true,
		Detail:          "matches signed attestation",
	}, nil
}

func fileMatchDetail(sideLabel string, matched bool) string {
	if matched {
		return fmt.Sprintf("matches attestation %s", sideLabel)
	}
	return fmt.Sprintf("does not match attestation %s", sideLabel)
}

func resolveOptionalRecipeDigest(digest, file string) (string, error) {
	if digest == "" && file == "" {
		return "", nil
	}
	return resolveRecipeDigest(digest, file)
}

func classifyReason(mode string, err error) ReasonCode {
	tag := "other"
	switch {
	case errors.Is(err, ErrMissingData):
		tag = "missing"
	case errors.Is(err, ErrInvalidKey):
		tag = "key"
	case errors.Is(err, ErrSignatureInvalid):
		tag = "sig"
	case errors.Is(err, ErrTamperedAttestation):
		tag = "tampered"
	case errors.Is(err, ErrInvalidInput):
		tag = "input"
	}
	if out, ferr := corequorumfari.TryClassifyErrReason(mode, tag); ferr == nil && out != "" {
		return ReasonCode(out)
	}
	return ReasonInvalidInput
}

func classifyError(err error) ReasonCode       { return classifyReason("base", err) }
func classifyKeyError(err error) ReasonCode    { return classifyReason("key", err) }
func classifyLoadError(err error) ReasonCode   { return classifyReason("load", err) }
func classifyVerifyError(err error) ReasonCode { return classifyReason("verify", err) }
func classifyFileError(err error) ReasonCode   { return classifyReason("file", err) }
