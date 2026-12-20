package capsule

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/farifile"
	"github.com/WillBeebe/speculum/method"
)

// Pack creates a deterministic zip.Store .speculum archive containing canonical
// policy/method.json, policy/quorum.json, attestations/*, verdict/comparison.json,
// optional interop/*, artifacts/*, revocations/*, manifest.json, and optional
// seal.faris (when opts.Sealer != nil).
func Pack(opts PackOptions) ([]byte, PackResult, error) {
	if err := validateTextField("source_revision", opts.SourceRevision, speculum.MaxSourceRevisionBytes, false); err != nil {
		return nil, PackResult{}, err
	}
	if err := speculum.ValidateSHA256(opts.RecipeDigest); err != nil {
		return nil, PackResult{}, fmt.Errorf("%w: recipe_digest: %v", ErrCapsuleInvalid, err)
	}
	mp := opts.MethodPolicy
	if mp.Method == "" {
		mp = speculum.MethodPolicy{Schema: speculum.MethodPolicySchema, Method: speculum.MethodByte}
	}
	canonMP, err := mp.Canonical()
	if err != nil {
		return nil, PackResult{}, fmt.Errorf("%w: method_policy: %v", ErrCapsuleInvalid, err)
	}
	mpBytes, err := json.Marshal(canonMP)
	if err != nil {
		return nil, PackResult{}, err
	}
	mpHash := sha256Hex(mpBytes)

	if err := opts.QuorumPolicy.Validate(); err != nil {
		return nil, PackResult{}, fmt.Errorf("%w: quorum_policy: %v", ErrCapsuleInvalid, err)
	}
	qpCanon := opts.QuorumPolicy
	if qpCanon.Schema == "" {
		qpCanon.Schema = speculum.QuorumPolicySchema
	}
	qpCanon.Builders = append([]speculum.BuilderPin(nil), opts.QuorumPolicy.Builders...)
	slices.SortFunc(qpCanon.Builders, func(a, b speculum.BuilderPin) int {
		return strings.Compare(a.BuilderID, b.BuilderID)
	})
	qpBytes, err := json.Marshal(qpCanon)
	if err != nil {
		return nil, PackResult{}, err
	}
	qpHash := sha256Hex(qpBytes)

	if (opts.QuorumReport == nil) == (opts.ComparisonReport == nil) {
		return nil, PackResult{}, fmt.Errorf("%w: specify either QuorumReport or ComparisonReport", ErrCapsuleInvalid)
	}
	var (
		verdict      string
		reportSchema string
		compBytes    []byte
	)
	if opts.QuorumReport != nil {
		rep := *opts.QuorumReport
		if rep.Schema == "" {
			rep.Schema = speculum.QuorumReportSchema
		}
		if rep.Schema != speculum.QuorumReportSchema {
			return nil, PackResult{}, fmt.Errorf("%w: unexpected quorum report schema %q", ErrCapsuleInvalid, rep.Schema)
		}
		if !speculum.IsValidVerdict(rep.Verdict) {
			return nil, PackResult{}, fmt.Errorf("%w: invalid verdict %q", ErrCapsuleInvalid, rep.Verdict)
		}
		if rep.Method != "" && rep.Method != canonMP.Method {
			return nil, PackResult{}, fmt.Errorf("%w: report method %q disagrees with method_policy %q", ErrCapsuleInvalid, rep.Method, canonMP.Method)
		}
		rep.Method = canonMP.Method
		if rep.MethodPolicySHA256 != "" && rep.MethodPolicySHA256 != mpHash {
			return nil, PackResult{}, fmt.Errorf("%w: report method_policy_sha256 disagrees with method_policy", ErrCapsuleInvalid)
		}
		rep.MethodPolicySHA256 = mpHash
		compBytes, err = json.Marshal(rep)
		if err != nil {
			return nil, PackResult{}, err
		}
		verdict = string(rep.Verdict)
		reportSchema = rep.Schema
	} else {
		rep := *opts.ComparisonReport
		if rep.Schema == "" {
			rep.Schema = speculum.ComparisonReportSchema
		}
		if rep.Schema != speculum.ComparisonReportSchema {
			return nil, PackResult{}, fmt.Errorf("%w: unexpected comparison report schema %q", ErrCapsuleInvalid, rep.Schema)
		}
		if !speculum.IsValidVerdict(rep.Verdict) {
			return nil, PackResult{}, fmt.Errorf("%w: invalid verdict %q", ErrCapsuleInvalid, rep.Verdict)
		}
		compBytes, err = json.Marshal(rep)
		if err != nil {
			return nil, PackResult{}, err
		}
		verdict = string(rep.Verdict)
		reportSchema = rep.Schema
	}

	created := opts.CreatedAtUTC
	if created.IsZero() {
		created = time.Now().UTC()
	} else {
		created = created.UTC()
	}
	var expiresStr string
	if !opts.ExpiresAtUTC.IsZero() {
		exp := opts.ExpiresAtUTC.UTC()
		if !exp.After(created) {
			return nil, PackResult{}, fmt.Errorf("%w: expires_at_utc must be strictly after created_at_utc", ErrCapsuleInvalid)
		}
		expiresStr = exp.Format(time.RFC3339Nano)
	}
	if err := validateRetentionPolicy(opts.Retention, created); err != nil {
		return nil, PackResult{}, err
	}

	files := make(map[string][]byte)
	var entries []CapsuleEntry
	addFile := func(relPath, mediaType, class string, data []byte) error {
		if err := ValidateRelPath(relPath); err != nil {
			return err
		}
		if _, dup := files[relPath]; dup {
			return fmt.Errorf("%w: duplicate entry path %q", ErrCapsuleInvalid, relPath)
		}
		if class == "" {
			class = ClassPublic
		}
		files[relPath] = append([]byte(nil), data...)
		entries = append(entries, CapsuleEntry{
			Path:           relPath,
			SHA256:         sha256Hex(data),
			Size:           int64(len(data)),
			MediaType:      mediaType,
			Classification: class,
		})
		return nil
	}

	if err := addFile("policy/method.json", "application/json", ClassPublic, mpBytes); err != nil {
		return nil, PackResult{}, err
	}
	if err := addFile("policy/quorum.json", "application/json", ClassPublic, qpBytes); err != nil {
		return nil, PackResult{}, err
	}
	if err := addFile("verdict/comparison.json", "application/json", ClassPublic, compBytes); err != nil {
		return nil, PackResult{}, err
	}

	// Preserve original builder attestations verbatim without re-signing.
	for idx, att := range opts.Attestations {
		if len(att.RawJSON) == 0 {
			return nil, PackResult{}, fmt.Errorf("%w: attestations[%d] has empty JSON", ErrCapsuleInvalid, idx)
		}
		if err := rejectDuplicateJSONKeys(att.RawJSON); err != nil {
			return nil, PackResult{}, fmt.Errorf("%w: attestations[%d]: %v", ErrCapsuleInvalid, idx, err)
		}
		tag := att.SignerID
		if len(tag) >= 12 {
			tag = tag[:12]
		} else if tag == "" {
			tag = sha256Hex(att.RawJSON)[:12]
		}
		p := fmt.Sprintf("attestations/%03d_%s.json", idx, tag)
		if err := addFile(p, "application/json", ClassPublic, att.RawJSON); err != nil {
			return nil, PackResult{}, err
		}
	}

	// Pack artifacts under artifacts/<name>.
	for idx, art := range opts.Artifacts {
		var raw []byte
		name := art.Name
		switch {
		case len(art.Bytes) > 0 && art.Path != "":
			return nil, PackResult{}, fmt.Errorf("%w: artifacts[%d]: specify either Bytes or Path", ErrCapsuleInvalid, idx)
		case art.Path != "":
			raw, err = ReadFileSafe(art.Path, MaxEntryBytes)
			if err != nil {
				return nil, PackResult{}, fmt.Errorf("%w: artifacts[%d]: %v", ErrCapsuleInvalid, idx, err)
			}
			if name == "" {
				name = filepath.Base(art.Path)
			}
		case art.Bytes != nil:
			raw = art.Bytes
		default:
			return nil, PackResult{}, fmt.Errorf("%w: artifacts[%d]: Bytes or Path required", ErrCapsuleInvalid, idx)
		}
		if err := validateTextField("artifact name", name, 256, false); err != nil || strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
			return nil, PackResult{}, fmt.Errorf("%w: invalid artifact name %q", ErrCapsuleInvalid, name)
		}
		mt := art.MediaType
		if mt == "" {
			mt = "application/octet-stream"
		}
		class := art.Classification
		if class == "" {
			class = ClassPublic
		}
		if class != ClassPublic && class != ClassRestricted {
			return nil, PackResult{}, fmt.Errorf("%w: invalid artifact classification %q", ErrCapsuleInvalid, class)
		}
		if err := addFile("artifacts/"+name, mt, class, raw); err != nil {
			return nil, PackResult{}, err
		}
	}

	// Pack optional interop documents under interop/<name>.
	interopNames := make([]string, 0, len(opts.InteropFiles))
	for name := range opts.InteropFiles {
		interopNames = append(interopNames, name)
	}
	slices.Sort(interopNames)
	for _, name := range interopNames {
		if err := validateTextField("interop filename", name, 256, false); err != nil || strings.ContainsAny(name, `/\`) {
			return nil, PackResult{}, fmt.Errorf("%w: invalid interop filename %q", ErrCapsuleInvalid, name)
		}
		data := opts.InteropFiles[name]
		if len(data) == 0 {
			return nil, PackResult{}, fmt.Errorf("%w: empty interop file %q", ErrCapsuleInvalid, name)
		}
		if err := addFile("interop/"+name, "application/json", ClassPublic, data); err != nil {
			return nil, PackResult{}, err
		}
	}

	// Pack optional revocations under revocations/<idx>_<hash12>.json.
	for idx, rec := range opts.Revocations {
		raw, err := json.Marshal(rec)
		if err != nil {
			return nil, PackResult{}, err
		}
		p := fmt.Sprintf("revocations/%03d_%s.json", idx, sha256Hex(raw)[:12])
		if err := addFile(p, "application/json", ClassPublic, raw); err != nil {
			return nil, PackResult{}, err
		}
	}

	slices.SortFunc(entries, func(a, b CapsuleEntry) int {
		return strings.Compare(a.Path, b.Path)
	})
	treeSHA := ComputeTreeSHA256(entries)

	capID := opts.CapsuleID
	if capID == "" {
		capID = "cap-" + treeSHA[:16]
	} else if err := validateTextField("capsule_id", capID, 256, false); err != nil {
		return nil, PackResult{}, err
	}

	var retCopy *farifile.RetentionPolicy
	if opts.Retention != nil {
		cp := *opts.Retention
		retCopy = &cp
	}
	manifest := CapsuleManifest{
		Schema:             CapsuleSchema,
		CapsuleID:          capID,
		CreatedAtUTC:       created.Format(time.RFC3339Nano),
		ExpiresAtUTC:       expiresStr,
		Retention:          retCopy,
		DisclosureMode:     DisclosureFull,
		SourceRevision:     opts.SourceRevision,
		RecipeDigest:       opts.RecipeDigest,
		Method:             string(canonMP.Method),
		MethodPolicySHA256: mpHash,
		QuorumPolicySHA256: qpHash,
		Verdict:            verdict,
		ReportSchema:       reportSchema,
		TreeSHA256:         treeSHA,
		Entries:            entries,
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return nil, PackResult{}, err
	}
	files["manifest.json"] = manifestBytes

	zipBytes, err := writeDeterministicZIP(files)
	if err != nil {
		return nil, PackResult{}, err
	}
	res := PackResult{
		CapsuleSHA256:  sha256Hex(zipBytes),
		ManifestSHA256: sha256Hex(manifestBytes),
		TreeSHA256:     treeSHA,
		EntryCount:     len(entries),
		Manifest:       manifest,
	}

	if opts.Sealer != nil {
		sealed, sealRes, err := Seal(zipBytes, SealOptions{
			Sealer:       *opts.Sealer,
			Detached:     opts.DetachedSeal,
			CreatedAtUTC: created,
			ExpiresAtUTC: opts.ExpiresAtUTC,
			Retention:    opts.Retention,
		})
		if err != nil {
			return nil, PackResult{}, err
		}
		res.CapsuleSHA256 = sealRes.CapsuleSHA256
		res.Sealed = true
		res.SignerID = sealRes.SignerID
		return sealed, res, nil
	}
	return zipBytes, res, nil
}

// Seal verifies the structural and digest integrity of a packed .speculum
// capsule and signs its exact manifest.json bytes into seal.faris using
// farifile.Sign ("speculum-capsule").
func Seal(capsuleBytes []byte, opts SealOptions) ([]byte, SealResult, error) {
	pub, err := speculum.ValidatePrivateKey(opts.Sealer)
	if err != nil {
		return nil, SealResult{}, fmt.Errorf("%w: sealer key: %v", ErrSignatureInvalid, err)
	}
	entries, err := readCapsuleZIP(capsuleBytes)
	if err != nil {
		return nil, SealResult{}, err
	}
	manifestBytes, ok := entries["manifest.json"]
	if !ok {
		return nil, SealResult{}, fmt.Errorf("%w: capsule missing manifest.json", ErrCapsuleInvalid)
	}
	var manifest CapsuleManifest
	if err := decodeStrictJSON(manifestBytes, &manifest); err != nil {
		return nil, SealResult{}, fmt.Errorf("%w: manifest.json: %v", ErrCapsuleInvalid, err)
	}
	created := opts.CreatedAtUTC
	if created.IsZero() {
		if ts, parseErr := speculum.ParseTimestampUTC(manifest.CreatedAtUTC); parseErr == nil {
			created = ts
		} else {
			created = time.Now().UTC()
		}
	} else {
		created = created.UTC()
	}
	if _, _, _, err := validateManifestAndEntries(manifest, entries, created); err != nil {
		return nil, SealResult{}, err
	}

	expires := opts.ExpiresAtUTC
	if expires.IsZero() && manifest.ExpiresAtUTC != "" {
		if exp, parseErr := speculum.ParseTimestampUTC(manifest.ExpiresAtUTC); parseErr == nil {
			expires = exp
		}
	}
	retention := opts.Retention
	if retention == nil {
		retention = manifest.Retention
	}

	sealBytes, err := farifile.Sign(opts.Sealer, manifestBytes, farifile.SignOptions{
		ContentKind:  farifile.ContentKindSpeculumCapsule,
		Detached:     opts.Detached,
		CreatedAtUTC: created,
		ExpiresAtUTC: expires,
		Retention:    retention,
		Labels:       opts.Labels,
	})
	if err != nil {
		return nil, SealResult{}, fmt.Errorf("%w: sign seal.faris: %v", ErrSignatureInvalid, err)
	}
	summary, err := farifile.Inspect(sealBytes)
	if err != nil {
		return nil, SealResult{}, err
	}

	outFiles := make(map[string][]byte, len(entries)+1)
	for k, v := range entries {
		outFiles[k] = v
	}
	outFiles["seal.faris"] = sealBytes

	zipBytes, err := writeDeterministicZIP(outFiles)
	if err != nil {
		return nil, SealResult{}, err
	}
	return zipBytes, SealResult{
		CapsuleSHA256:  sha256Hex(zipBytes),
		ManifestSHA256: sha256Hex(manifestBytes),
		TreeSHA256:     manifest.TreeSHA256,
		SignerID:       pub.ID(),
		Detached:       opts.Detached,
		SealFooterSHA:  summary.FooterSHA256,
		CreatedAtUTC:   summary.CreatedAtUTC,
		ExpiresAtUTC:   summary.ExpiresAtUTC,
	}, nil
}

// Inspect inspects a .speculum capsule offline without requiring pinned keys or
// decrypting .farix slots. It validates ZIP safety bounds, manifest.json,
// tree_sha256, redaction commitments, and seal.faris/.farix headers.
func Inspect(capsuleBytes []byte) (InspectResult, error) {
	entries, err := readCapsuleZIP(capsuleBytes)
	if err != nil {
		return InspectResult{}, err
	}
	manifestBytes, ok := entries["manifest.json"]
	if !ok {
		return InspectResult{}, fmt.Errorf("%w: capsule missing manifest.json", ErrCapsuleInvalid)
	}
	var manifest CapsuleManifest
	if err := decodeStrictJSON(manifestBytes, &manifest); err != nil {
		return InspectResult{}, fmt.Errorf("%w: manifest.json: %v", ErrCapsuleInvalid, err)
	}
	_, redactedCount, encryptedCount, err := validateManifestAndEntries(manifest, entries, time.Now().UTC())
	if err != nil {
		return InspectResult{}, err
	}

	res := InspectResult{
		CapsuleSHA256:       sha256Hex(capsuleBytes),
		ManifestSHA256:      sha256Hex(manifestBytes),
		TreeSHA256:          manifest.TreeSHA256,
		TreeValid:           true,
		CapsuleID:           manifest.CapsuleID,
		ParentCapsuleSHA256: manifest.ParentCapsuleSHA256,
		DisclosureMode:      manifest.DisclosureMode,
		SourceRevision:      manifest.SourceRevision,
		RecipeDigest:        manifest.RecipeDigest,
		Method:              manifest.Method,
		MethodPolicySHA256:  manifest.MethodPolicySHA256,
		QuorumPolicySHA256:  manifest.QuorumPolicySHA256,
		Verdict:             manifest.Verdict,
		ReportSchema:        manifest.ReportSchema,
		Retention:           manifest.Retention,
		EntryCount:          len(manifest.Entries),
		RedactedCount:       redactedCount,
		EncryptedCount:      encryptedCount,
		Manifest:            manifest,
	}
	if sealBytes, ok := entries["seal.faris"]; ok {
		sum, err := farifile.Inspect(sealBytes)
		if err != nil {
			return InspectResult{}, fmt.Errorf("%w: inspect seal.faris: %v", ErrCapsuleInvalid, err)
		}
		if sum.Format != "faris" {
			return InspectResult{}, fmt.Errorf("%w: seal.faris has format %q, want faris", ErrCapsuleInvalid, sum.Format)
		}
		res.Sealed = true
		res.SealSignerID = sum.SignerID
		res.SealCreatedAtUTC = sum.CreatedAtUTC
		res.SealExpiresAtUTC = sum.ExpiresAtUTC
		res.SealFooterSHA256 = sum.FooterSHA256
	}
	for _, e := range manifest.Entries {
		if strings.HasPrefix(e.Path, "interop/") {
			res.InteropPaths = append(res.InteropPaths, e.Path)
		}
		if strings.HasPrefix(e.Path, "revocations/") {
			res.RevocationCount++
		}
		if e.Encrypted {
			sum, err := farifile.Inspect(entries[e.EncryptedPath])
			if err != nil {
				return InspectResult{}, fmt.Errorf("%w: inspect %s: %v", ErrCapsuleInvalid, e.EncryptedPath, err)
			}
			if res.EncryptedRecipients == nil {
				res.EncryptedRecipients = make(map[string][]string)
			}
			res.EncryptedRecipients[e.Path] = sum.RecipientIDs
		}
	}
	slices.Sort(res.InteropPaths)
	return res, nil
}

// Verify performs complete offline fail-closed verification of a sealed
// .speculum capsule against pinned sealer key(s), checking ZIP bounds,
// seal.faris Ed25519 signature, manifest.json & tree_sha256, redactions &
// .farix envelopes, policy/method.json, policy/quorum.json, verdict/comparison.json,
// revocations, expiry, staleness, and expected bindings.
func Verify(capsuleBytes []byte, opts VerifyOptions) (VerifyResult, error) {
	res := VerifyResult{
		Verdict: speculum.VerdictUnverifiable,
		Status:  speculum.StatusError,
	}
	fail := func(code speculum.ReasonCode, err error) (VerifyResult, error) {
		res.Verdict = speculum.VerdictUnverifiable
		res.Status = speculum.StatusError
		res.Summary = err.Error()
		res.Issues = append(res.Issues, speculum.Issue{Code: code, Detail: err.Error()})
		return res, err
	}

	pinnedKeys := collectSealerKeys(opts.SealerKey, opts.SealerKeys)
	if len(pinnedKeys) == 0 {
		return fail(speculum.ReasonInvalidKey, fmt.Errorf("%w: at least one pinned sealer key is required", ErrSignatureInvalid))
	}
	for i, k := range pinnedKeys {
		if err := speculum.ValidatePublicKey(k); err != nil {
			return fail(speculum.ReasonInvalidKey, fmt.Errorf("%w: sealer key[%d]: %v", ErrSignatureInvalid, i, err))
		}
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	entries, err := readCapsuleZIP(capsuleBytes)
	if err != nil {
		return fail(speculum.ReasonCapsuleInvalid, err)
	}
	res.CapsuleSHA256 = sha256Hex(capsuleBytes)

	manifestBytes, ok := entries["manifest.json"]
	if !ok {
		return fail(speculum.ReasonCapsuleInvalid, fmt.Errorf("%w: missing manifest.json", ErrCapsuleInvalid))
	}
	res.ManifestSHA256 = sha256Hex(manifestBytes)

	sealBytes, ok := entries["seal.faris"]
	if !ok {
		return fail(speculum.ReasonCapsuleInvalid, fmt.Errorf("%w: missing seal.faris", ErrCapsuleNotSealed))
	}

	sealFile, sealExpired, err := verifyCapsuleSeal(sealBytes, manifestBytes, pinnedKeys, now)
	if err != nil {
		return fail(speculum.ReasonSignatureInvalid, err)
	}
	if sealFile.Header.ContentKind != farifile.ContentKindSpeculumCapsule {
		return fail(speculum.ReasonCapsuleInvalid, fmt.Errorf("%w: seal.faris content_kind %q must be %q", ErrCapsuleInvalid, sealFile.Header.ContentKind, farifile.ContentKindSpeculumCapsule))
	}
	res.SignerID = sealFile.Header.SignerID
	res.SignerEd25519SHA256 = sealFile.Header.SignerEd25519SHA256

	var manifest CapsuleManifest
	if err := decodeStrictJSON(manifestBytes, &manifest); err != nil {
		return fail(speculum.ReasonCapsuleInvalid, fmt.Errorf("%w: manifest.json: %v", ErrCapsuleInvalid, err))
	}
	manifestExpired, redactedCount, encryptedCount, err := validateManifestAndEntries(manifest, entries, now)
	if err != nil {
		return fail(speculum.ReasonCapsuleInvalid, err)
	}
	res.Manifest = &manifest
	res.TreeSHA256 = manifest.TreeSHA256
	res.DisclosureMode = manifest.DisclosureMode
	res.Method = manifest.Method
	res.MethodPolicySHA256 = manifest.MethodPolicySHA256
	res.QuorumPolicySHA256 = manifest.QuorumPolicySHA256
	res.SourceRevision = manifest.SourceRevision
	res.RecipeDigest = manifest.RecipeDigest
	res.ParentCapsuleSHA256 = manifest.ParentCapsuleSHA256
	res.RedactedCount = redactedCount
	res.EncryptedCount = encryptedCount

	// Bind caller expectations.
	if opts.ExpectedMethod != "" && manifest.Method != opts.ExpectedMethod {
		return fail(speculum.ReasonMethodMismatch, fmt.Errorf("%w: capsule method %q != expected %q", ErrCapsuleInvalid, manifest.Method, opts.ExpectedMethod))
	}
	if opts.ExpectedMethodPolicySHA256 != "" && manifest.MethodPolicySHA256 != opts.ExpectedMethodPolicySHA256 {
		return fail(speculum.ReasonMethodMismatch, fmt.Errorf("%w: capsule method_policy_sha256 %q != expected %q", ErrCapsuleInvalid, manifest.MethodPolicySHA256, opts.ExpectedMethodPolicySHA256))
	}
	if opts.ExpectedSourceRevision != "" && manifest.SourceRevision != opts.ExpectedSourceRevision {
		return fail(speculum.ReasonExpectedSourceMismatch, fmt.Errorf("%w: capsule source_revision %q != expected %q", ErrCapsuleInvalid, manifest.SourceRevision, opts.ExpectedSourceRevision))
	}
	if opts.ExpectedRecipeDigest != "" && manifest.RecipeDigest != opts.ExpectedRecipeDigest {
		return fail(speculum.ReasonExpectedRecipeMismatch, fmt.Errorf("%w: capsule recipe_digest %q != expected %q", ErrCapsuleInvalid, manifest.RecipeDigest, opts.ExpectedRecipeDigest))
	}

	// Verify policy/method.json, policy/quorum.json, and verdict/comparison.json when present.
	if mpBytes, ok := entries["policy/method.json"]; ok {
		var parsedMP speculum.MethodPolicy
		if err := decodeStrictJSON(mpBytes, &parsedMP); err != nil {
			return fail(speculum.ReasonCapsuleInvalid, fmt.Errorf("%w: policy/method.json: %v", ErrCapsuleInvalid, err))
		}
		mpDigest, err := parsedMP.Digest()
		if err != nil {
			return fail(speculum.ReasonCapsuleInvalid, fmt.Errorf("%w: policy/method.json: %v", ErrCapsuleInvalid, err))
		}
		if string(parsedMP.Method) != manifest.Method {
			return fail(speculum.ReasonMethodMismatch, fmt.Errorf("%w: policy/method.json method %q != manifest %q", ErrCapsuleTampered, parsedMP.Method, manifest.Method))
		}
		if mpDigest != manifest.MethodPolicySHA256 && sha256Hex(mpBytes) != manifest.MethodPolicySHA256 {
			return fail(speculum.ReasonMethodMismatch, fmt.Errorf("%w: policy/method.json digest disagrees with manifest", ErrCapsuleTampered))
		}
	}
	if qpBytes, ok := entries["policy/quorum.json"]; ok {
		var qp speculum.QuorumPolicy
		if err := decodeStrictJSON(qpBytes, &qp); err != nil {
			return fail(speculum.ReasonCapsuleInvalid, fmt.Errorf("%w: policy/quorum.json: %v", ErrCapsuleInvalid, err))
		}
		qpDigest, err := qp.Digest()
		if err != nil {
			return fail(speculum.ReasonCapsuleInvalid, fmt.Errorf("%w: policy/quorum.json: %v", ErrCapsuleInvalid, err))
		}
		if qpDigest != manifest.QuorumPolicySHA256 && sha256Hex(qpBytes) != manifest.QuorumPolicySHA256 {
			return fail(speculum.ReasonCapsuleInvalid, fmt.Errorf("%w: policy/quorum.json digest disagrees with manifest", ErrCapsuleTampered))
		}
		res.K = qp.K
		res.N = qp.N
	}
	var compSignerIDs []string
	if compBytes, ok := entries["verdict/comparison.json"]; ok {
		var err error
		compSignerIDs, err = verifyComparisonEntry(compBytes, manifest, &res)
		if err != nil {
			return fail(speculum.ReasonCapsuleInvalid, err)
		}
	}

	// Verify both embedded revocations/*.json and caller-supplied revocations.
	var allRevs []speculum.RevocationRecord
	allRevs = append(allRevs, opts.Revocations...)
	for _, e := range manifest.Entries {
		if !e.Redacted && !e.Encrypted && strings.HasPrefix(e.Path, "revocations/") && strings.HasSuffix(e.Path, ".json") {
			var rec speculum.RevocationRecord
			if err := decodeStrictJSON(entries[e.Path], &rec); err != nil {
				return fail(speculum.ReasonCapsuleInvalid, fmt.Errorf("%w: %s: %v", ErrCapsuleInvalid, e.Path, err))
			}
			allRevs = append(allRevs, rec)
		}
	}
	for idx, rec := range allRevs {
		verifiedPayload, err := speculum.VerifyRevocation(rec, opts.RevocationKeys)
		if err != nil {
			return fail(speculum.ReasonSignatureInvalid, fmt.Errorf("%w: revocation[%d]: %v", ErrSignatureInvalid, idx, err))
		}
		effective, err := speculum.IsRevocationEffective(verifiedPayload, now)
		if err != nil {
			return fail(speculum.ReasonCapsuleInvalid, err)
		}
		if effective && revocationMatchesCapsule(verifiedPayload, res, sealFile.Header, manifest, compSignerIDs) {
			res.Verdict = speculum.VerdictRevoked
			res.Status = speculum.LifecycleStatusForVerdict(speculum.VerdictRevoked)
			res.Summary = fmt.Sprintf("Capsule revoked (%s): %s", verifiedPayload.TargetKind, verifiedPayload.Reason)
			res.Issues = append(res.Issues, speculum.Issue{Code: speculum.ReasonRevoked, Detail: res.Summary})
			return res, fmt.Errorf("%w: %s", ErrRevoked, verifiedPayload.Reason)
		}
	}

	maxAgeExpired := false
	if opts.MaxAgeSeconds > 0 {
		createdAt, err := speculum.ParseTimestampUTC(manifest.CreatedAtUTC)
		if err != nil {
			return fail(speculum.ReasonCapsuleInvalid, err)
		}
		if now.Sub(createdAt) >= time.Duration(opts.MaxAgeSeconds)*time.Second {
			maxAgeExpired = true
		}
	}
	if sealExpired || manifestExpired || maxAgeExpired {
		res.Verdict = speculum.VerdictExpired
		res.Status = speculum.LifecycleStatusForVerdict(speculum.VerdictExpired)
		res.Summary = "Capsule seal, manifest, or max_age window has expired."
		res.Issues = append(res.Issues, speculum.Issue{Code: speculum.ReasonExpired, Detail: res.Summary})
		return res, fmt.Errorf("%w: capsule expired", ErrExpired)
	}
	if reason := strings.TrimSpace(opts.StaleReason); reason != "" {
		res.Verdict = speculum.VerdictStale
		res.Status = speculum.LifecycleStatusForVerdict(speculum.VerdictStale)
		res.Summary = fmt.Sprintf("Capsule marked stale: %s", reason)
		res.Issues = append(res.Issues, speculum.Issue{Code: speculum.ReasonStale, Detail: reason})
		return res, nil
	}

	res.Verdict = speculum.Verdict(manifest.Verdict)
	res.Status = speculum.LifecycleStatusForVerdict(res.Verdict)
	res.Summary = fmt.Sprintf("Verified %s capsule %s (%s, method=%s, verdict=%s).", manifest.DisclosureMode, manifest.CapsuleID, res.CapsuleSHA256[:12], manifest.Method, manifest.Verdict)
	return res, nil
}

// Witness independently verifies capsuleBytes against pinned sealer key(s) and
// emits a signed .faris witness receipt ("speculum/capsule-witness/v1") carrying
// explicit operator_id and host_id evidence.
func Witness(capsuleBytes []byte, opts WitnessOptions) ([]byte, WitnessResult, error) {
	pub, err := speculum.ValidatePrivateKey(opts.Witness)
	if err != nil {
		return nil, WitnessResult{}, fmt.Errorf("%w: witness key: %v", ErrSignatureInvalid, err)
	}
	if err := validateTextField("operator_id", opts.OperatorID, 256, false); err != nil {
		return nil, WitnessResult{}, err
	}
	if err := validateTextField("host_id", opts.HostID, 256, false); err != nil {
		return nil, WitnessResult{}, err
	}
	if err := validateTextField("isolation_domain", opts.IsolationDomain, 256, true); err != nil {
		return nil, WitnessResult{}, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	vRes, vErr := Verify(capsuleBytes, VerifyOptions{
		SealerKey:      opts.SealerKey,
		SealerKeys:     opts.SealerKeys,
		Revocations:    opts.Revocations,
		RevocationKeys: opts.RevocationKeys,
		StaleReason:    opts.StaleReason,
		MaxAgeSeconds:  opts.MaxAgeSeconds,
		Now:            now,
	})
	if vErr != nil && vRes.Verdict == speculum.VerdictUnverifiable {
		return nil, WitnessResult{Verdict: vRes.Verdict, Status: vRes.Status, Verify: vRes}, vErr
	}

	rec := CapsuleWitnessRecord{
		Schema:               WitnessRecordSchema,
		CapsuleSHA256:        vRes.CapsuleSHA256,
		ManifestSHA256:       vRes.ManifestSHA256,
		TreeSHA256:           vRes.TreeSHA256,
		Verdict:              string(vRes.Verdict),
		Method:               vRes.Method,
		MethodPolicySHA256:   vRes.MethodPolicySHA256,
		SourceRevision:       vRes.SourceRevision,
		RecipeDigest:         vRes.RecipeDigest,
		AgreedArtifactSHA256: vRes.AgreedArtifactSHA256,
		WitnessID:            pub.ID(),
		OperatorID:           opts.OperatorID,
		HostID:               opts.HostID,
		IsolationDomain:      opts.IsolationDomain,
		ObservedAtUTC:        now.Format(time.RFC3339Nano),
	}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		return nil, WitnessResult{}, err
	}
	farisBytes, err := farifile.Sign(opts.Witness, recBytes, farifile.SignOptions{
		ContentKind:  farifile.ContentKindAttestation,
		CreatedAtUTC: now,
		ExpiresAtUTC: opts.ExpiresAtUTC,
		Retention:    opts.Retention,
		Labels: map[string]string{
			"operator_id": opts.OperatorID,
			"host_id":     opts.HostID,
		},
	})
	if err != nil {
		return nil, WitnessResult{}, fmt.Errorf("%w: sign witness .faris: %v", ErrSignatureInvalid, err)
	}
	return farisBytes, WitnessResult{
		ReceiptSHA256: sha256Hex(farisBytes),
		Verdict:       vRes.Verdict,
		Status:        vRes.Status,
		Record:        rec,
		Verify:        vRes,
	}, vErr
}

// VerifyWitnessReceipt verifies a signed .faris witness receipt produced by
// Witness against a caller-pinned witness public key and optional expected capsule SHA-256.
func VerifyWitnessReceipt(farisBytes []byte, pinnedWitness nex.Public, expectedCapsuleSHA256 string, now time.Time) (CapsuleWitnessRecord, error) {
	sf, err := farifile.VerifySigned(farisBytes, pinnedWitness, now)
	if err != nil {
		if errors.Is(err, farifile.ErrExpired) {
			return CapsuleWitnessRecord{}, fmt.Errorf("%w: %v", ErrExpired, err)
		}
		return CapsuleWitnessRecord{}, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	var rec CapsuleWitnessRecord
	if err := decodeStrictJSON(sf.Payload, &rec); err != nil {
		return CapsuleWitnessRecord{}, err
	}
	if rec.Schema != WitnessRecordSchema {
		return CapsuleWitnessRecord{}, fmt.Errorf("%w: unexpected witness record schema %q", ErrCapsuleInvalid, rec.Schema)
	}
	if rec.WitnessID != pinnedWitness.ID() {
		return CapsuleWitnessRecord{}, fmt.Errorf("%w: witness_id disagrees with pinned witness key", ErrSignatureInvalid)
	}
	if err := validateTextField("operator_id", rec.OperatorID, 256, false); err != nil {
		return CapsuleWitnessRecord{}, err
	}
	if err := validateTextField("host_id", rec.HostID, 256, false); err != nil {
		return CapsuleWitnessRecord{}, err
	}
	if expectedCapsuleSHA256 != "" && rec.CapsuleSHA256 != expectedCapsuleSHA256 {
		return CapsuleWitnessRecord{}, fmt.Errorf("%w: witness capsule_sha256 %s != expected %s", ErrCapsuleTampered, rec.CapsuleSHA256, expectedCapsuleSHA256)
	}
	return rec, nil
}

func collectSealerKeys(single nex.Public, list []nex.Public) []nex.Public {
	var out []nex.Public
	if len(single.Signing) > 0 || len(single.Encryption) > 0 {
		out = append(out, single)
	}
	out = append(out, list...)
	return out
}

// verifyCapsuleSeal verifies seal.faris (embedded or detached) over manifestBytes
// against caller-pinned sealer keys, returning expired=true only after the Ed25519
// signature and payload digest pass.
func verifyCapsuleSeal(sealBytes, manifestBytes []byte, pinnedKeys []nex.Public, now time.Time) (farifile.SignedFile, bool, error) {
	if len(sealBytes) < len(farifile.MagicFaris)+2 || string(sealBytes[:8]) != farifile.MagicFaris {
		return farifile.SignedFile{}, false, fmt.Errorf("%w: seal.faris missing FARIS1 magic", ErrCapsuleInvalid)
	}
	flags := binary.BigEndian.Uint16(sealBytes[8:10])
	isDetached := flags == farifile.FlagFarisDetached

	var lastErr error
	for _, key := range pinnedKeys {
		var (
			sf  farifile.SignedFile
			err error
		)
		if isDetached {
			sf, err = farifile.VerifyDetached(sealBytes, manifestBytes, key, now)
		} else {
			sf, err = farifile.VerifySigned(sealBytes, key, now)
		}
		if err == nil {
			if !isDetached && !bytes.Equal(sf.Payload, manifestBytes) {
				return farifile.SignedFile{}, false, fmt.Errorf("%w: embedded seal.faris payload disagrees with manifest.json", ErrCapsuleTampered)
			}
			return sf, false, nil
		}
		if errors.Is(err, farifile.ErrExpired) {
			// Signature & payload digest already passed; re-read SignedFile at CreatedAtUTC
			// so caller can enforce revoked > expired precedence.
			sum, inspErr := farifile.Inspect(sealBytes)
			if inspErr != nil {
				return farifile.SignedFile{}, false, fmt.Errorf("%w: %v", ErrCapsuleInvalid, inspErr)
			}
			createdAt, parseErr := speculum.ParseTimestampUTC(sum.CreatedAtUTC)
			if parseErr != nil {
				return farifile.SignedFile{}, false, fmt.Errorf("%w: %v", ErrCapsuleInvalid, parseErr)
			}
			if isDetached {
				sf, err = farifile.VerifyDetached(sealBytes, manifestBytes, key, createdAt)
			} else {
				sf, err = farifile.VerifySigned(sealBytes, key, createdAt)
			}
			if err != nil {
				return farifile.SignedFile{}, false, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
			}
			if !isDetached && !bytes.Equal(sf.Payload, manifestBytes) {
				return farifile.SignedFile{}, false, fmt.Errorf("%w: embedded seal.faris payload disagrees with manifest.json", ErrCapsuleTampered)
			}
			return sf, true, nil
		}
		lastErr = err
	}
	return farifile.SignedFile{}, false, fmt.Errorf("%w: seal.faris failed pinned key verification: %v", ErrSignatureInvalid, lastErr)
}

func validateManifestAndEntries(m CapsuleManifest, entries map[string][]byte, now time.Time) (expired bool, redactedCount, encryptedCount int, err error) {
	if m.Schema != CapsuleSchema {
		return false, 0, 0, fmt.Errorf("%w: unexpected manifest schema %q", ErrCapsuleInvalid, m.Schema)
	}
	if err := validateTextField("capsule_id", m.CapsuleID, 256, false); err != nil {
		return false, 0, 0, err
	}
	if m.ParentCapsuleSHA256 != "" && speculum.ValidateSHA256(m.ParentCapsuleSHA256) != nil {
		return false, 0, 0, fmt.Errorf("%w: invalid parent_capsule_sha256", ErrCapsuleInvalid)
	}
	created, err := speculum.ParseTimestampUTC(m.CreatedAtUTC)
	if err != nil {
		return false, 0, 0, fmt.Errorf("%w: manifest created_at_utc: %v", ErrCapsuleInvalid, err)
	}
	if err := validateRetentionPolicy(m.Retention, created); err != nil {
		return false, 0, 0, err
	}
	if m.ExpiresAtUTC != "" {
		exp, err := speculum.ParseTimestampUTC(m.ExpiresAtUTC)
		if err != nil {
			return false, 0, 0, fmt.Errorf("%w: manifest expires_at_utc: %v", ErrCapsuleInvalid, err)
		}
		if !exp.After(created) {
			return false, 0, 0, fmt.Errorf("%w: manifest expires_at_utc must be after created_at_utc", ErrCapsuleInvalid)
		}
		if !now.Before(exp) {
			expired = true
		}
	}
	switch m.DisclosureMode {
	case DisclosureFull, DisclosureRedacted, DisclosureEncrypted:
	default:
		return false, 0, 0, fmt.Errorf("%w: invalid disclosure_mode %q", ErrCapsuleInvalid, m.DisclosureMode)
	}
	if err := validateTextField("source_revision", m.SourceRevision, speculum.MaxSourceRevisionBytes, false); err != nil {
		return false, 0, 0, err
	}
	if speculum.ValidateSHA256(m.RecipeDigest) != nil ||
		!method.IsValidKind(speculum.MethodKind(m.Method)) ||
		speculum.ValidateSHA256(m.MethodPolicySHA256) != nil ||
		speculum.ValidateSHA256(m.QuorumPolicySHA256) != nil ||
		speculum.ValidateSHA256(m.TreeSHA256) != nil {
		return false, 0, 0, fmt.Errorf("%w: invalid manifest digests or method", ErrCapsuleInvalid)
	}
	if !speculum.IsValidVerdict(speculum.Verdict(m.Verdict)) {
		return false, 0, 0, fmt.Errorf("%w: invalid manifest verdict %q", ErrCapsuleInvalid, m.Verdict)
	}
	if m.ReportSchema != speculum.QuorumReportSchema && m.ReportSchema != speculum.ComparisonReportSchema {
		return false, 0, 0, fmt.Errorf("%w: unexpected report_schema %q", ErrCapsuleInvalid, m.ReportSchema)
	}

	sortedEntries := append([]CapsuleEntry(nil), m.Entries...)
	slices.SortFunc(sortedEntries, func(a, b CapsuleEntry) int {
		return strings.Compare(a.Path, b.Path)
	})
	seen := make(map[string]struct{}, len(sortedEntries))
	expectedZip := make(map[string]CapsuleEntry, len(sortedEntries))
	for _, e := range sortedEntries {
		if err := ValidateRelPath(e.Path); err != nil {
			return false, 0, 0, err
		}
		if e.Path == "manifest.json" || e.Path == "seal.faris" {
			return false, 0, 0, fmt.Errorf("%w: manifest entries must exclude %q", ErrCapsuleInvalid, e.Path)
		}
		if _, dup := seen[e.Path]; dup {
			return false, 0, 0, fmt.Errorf("%w: duplicate manifest entry %q", ErrCapsuleInvalid, e.Path)
		}
		seen[e.Path] = struct{}{}
		if speculum.ValidateSHA256(e.SHA256) != nil || e.Size < 0 {
			return false, 0, 0, fmt.Errorf("%w: invalid entry digest or size for %q", ErrCapsuleInvalid, e.Path)
		}
		switch e.Classification {
		case ClassPublic, ClassRestricted, ClassRedacted:
		default:
			return false, 0, 0, fmt.Errorf("%w: invalid classification %q for %q", ErrCapsuleInvalid, e.Classification, e.Path)
		}
		if e.Redacted && e.Encrypted {
			return false, 0, 0, fmt.Errorf("%w: entry %q cannot be both redacted and encrypted", ErrCapsuleInvalid, e.Path)
		}
		switch {
		case e.Redacted:
			redactedCount++
			if m.DisclosureMode == DisclosureFull {
				return false, 0, 0, fmt.Errorf("%w: redacted entry disallowed in full disclosure_mode", ErrCapsuleInvalid)
			}
			if _, exists := entries[e.Path]; exists {
				return false, 0, 0, fmt.Errorf("%w: redacted plaintext %q must be absent from zip", ErrCapsuleTampered, e.Path)
			}
		case e.Encrypted:
			encryptedCount++
			if m.DisclosureMode == DisclosureFull {
				return false, 0, 0, fmt.Errorf("%w: encrypted entry disallowed in full disclosure_mode", ErrCapsuleInvalid)
			}
			if _, exists := entries[e.Path]; exists {
				return false, 0, 0, fmt.Errorf("%w: plaintext %q must be absent when encrypted", ErrCapsuleTampered, e.Path)
			}
			if e.EncryptedPath != e.Path+".farix" || speculum.ValidateSHA256(e.EncryptedSHA256) != nil {
				return false, 0, 0, fmt.Errorf("%w: invalid encrypted metadata for %q", ErrCapsuleInvalid, e.Path)
			}
			if _, dup := expectedZip[e.EncryptedPath]; dup {
				return false, 0, 0, fmt.Errorf("%w: duplicate zip path %q", ErrCapsuleInvalid, e.EncryptedPath)
			}
			expectedZip[e.EncryptedPath] = e
		default:
			if _, dup := expectedZip[e.Path]; dup {
				return false, 0, 0, fmt.Errorf("%w: duplicate zip path %q", ErrCapsuleInvalid, e.Path)
			}
			expectedZip[e.Path] = e
		}
	}

	if ComputeTreeSHA256(sortedEntries) != m.TreeSHA256 {
		return false, 0, 0, fmt.Errorf("%w: manifest tree_sha256 mismatch", ErrCapsuleTampered)
	}

	// Zero undeclared files in ZIP.
	for name := range entries {
		if name == "manifest.json" || name == "seal.faris" {
			continue
		}
		if _, ok := expectedZip[name]; !ok {
			return false, 0, 0, fmt.Errorf("%w: undeclared zip entry %q", ErrCapsuleTampered, name)
		}
	}
	for zipPath, e := range expectedZip {
		data, ok := entries[zipPath]
		if !ok {
			return false, 0, 0, fmt.Errorf("%w: missing expected zip entry %q", ErrCapsuleTampered, zipPath)
		}
		gotHex := sha256Hex(data)
		if e.Encrypted {
			sum, err := farifile.Inspect(data)
			if err != nil || sum.Format != "farix" {
				return false, 0, 0, fmt.Errorf("%w: encrypted entry %q is not a valid .farix file: %v", ErrCapsuleTampered, zipPath, err)
			}
			if gotHex != e.EncryptedSHA256 {
				return false, 0, 0, fmt.Errorf("%w: encrypted entry %q SHA-256 mismatch", ErrCapsuleTampered, zipPath)
			}
		} else if int64(len(data)) != e.Size || gotHex != e.SHA256 {
			return false, 0, 0, fmt.Errorf("%w: entry %q size or SHA-256 mismatch", ErrCapsuleTampered, zipPath)
		}
	}

	if redactedCount > 0 || encryptedCount > 0 || entries["disclosure/redactions.json"] != nil {
		redBytes, ok := entries["disclosure/redactions.json"]
		if !ok {
			return false, 0, 0, fmt.Errorf("%w: missing disclosure/redactions.json", ErrCapsuleInvalid)
		}
		var rf RedactionsFile
		if err := decodeStrictJSON(redBytes, &rf); err != nil {
			return false, 0, 0, fmt.Errorf("%w: disclosure/redactions.json: %v", ErrCapsuleInvalid, err)
		}
		if rf.Schema != RedactionsSchema {
			return false, 0, 0, fmt.Errorf("%w: unexpected redactions schema %q", ErrCapsuleInvalid, rf.Schema)
		}
		switch rf.Mode {
		case DisclosePublicMetadata, DiscloseEncryptedRecipients, DiscloseSlotAllowlist:
		default:
			return false, 0, 0, fmt.Errorf("%w: invalid redactions mode %q", ErrCapsuleInvalid, rf.Mode)
		}
		byPath := make(map[string]RedactionEntry, len(rf.Entries))
		for _, re := range rf.Entries {
			if _, dup := byPath[re.Path]; dup {
				return false, 0, 0, fmt.Errorf("%w: duplicate redaction entry %q", ErrCapsuleInvalid, re.Path)
			}
			byPath[re.Path] = re
		}
		for _, e := range sortedEntries {
			if !e.Redacted && !e.Encrypted {
				continue
			}
			re, ok := byPath[e.Path]
			if !ok {
				return false, 0, 0, fmt.Errorf("%w: missing redaction record for %q", ErrCapsuleInvalid, e.Path)
			}
			if re.CommitmentSHA256 != e.SHA256 || re.OriginalSize != e.Size {
				return false, 0, 0, fmt.Errorf("%w: redaction commitment mismatch for %q", ErrCapsuleTampered, e.Path)
			}
			if e.Redacted && re.Mode != "redacted" {
				return false, 0, 0, fmt.Errorf("%w: redaction mode mismatch for %q", ErrCapsuleInvalid, e.Path)
			}
			if e.Encrypted && (re.Mode != "encrypted" || re.EncryptedPath != e.EncryptedPath || re.EncryptedSHA256 != e.EncryptedSHA256) {
				return false, 0, 0, fmt.Errorf("%w: encrypted redaction metadata mismatch for %q", ErrCapsuleTampered, e.Path)
			}
		}
	}
	return expired, redactedCount, encryptedCount, nil
}

func verifyComparisonEntry(data []byte, manifest CapsuleManifest, res *VerifyResult) ([]string, error) {
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return nil, fmt.Errorf("%w: verdict/comparison.json: %v", ErrCapsuleInvalid, err)
	}
	var report struct {
		Schema               string `json:"schema"`
		Verdict              string `json:"verdict"`
		Method               string `json:"method"`
		MethodPolicySHA256   string `json:"method_policy_sha256"`
		SourceRevision       string `json:"source_revision"`
		RecipeDigest         string `json:"recipe_digest"`
		AgreedArtifactSHA256 string `json:"agreed_artifact_sha256"`
		K                    int    `json:"k"`
		N                    int    `json:"n"`
		AgreeingCount        int    `json:"agreeing_count"`
		DistinctOperators    int    `json:"distinct_operators"`
		DistinctHosts        int    `json:"distinct_hosts"`
		Builders             []struct {
			Attestation struct {
				SignerID string `json:"signer_id"`
			} `json:"attestation"`
		} `json:"builders"`
		AttestationA struct {
			SignerID       string `json:"signer_id"`
			ArtifactSHA256 string `json:"artifact_sha256"`
		} `json:"attestation_a"`
		AttestationB struct {
			SignerID string `json:"signer_id"`
		} `json:"attestation_b"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&report); err != nil {
		return nil, fmt.Errorf("%w: decode verdict/comparison.json: %v", ErrCapsuleInvalid, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing JSON in verdict/comparison.json", ErrCapsuleInvalid)
	}
	if report.Schema != manifest.ReportSchema {
		return nil, fmt.Errorf("%w: comparison schema %q != manifest %q", ErrCapsuleTampered, report.Schema, manifest.ReportSchema)
	}
	if report.Verdict != manifest.Verdict {
		return nil, fmt.Errorf("%w: comparison verdict %q != manifest %q", ErrCapsuleTampered, report.Verdict, manifest.Verdict)
	}
	if report.SourceRevision != "" && report.SourceRevision != manifest.SourceRevision {
		return nil, fmt.Errorf("%w: comparison source_revision disagrees with manifest", ErrCapsuleTampered)
	}
	if report.RecipeDigest != "" && report.RecipeDigest != manifest.RecipeDigest {
		return nil, fmt.Errorf("%w: comparison recipe_digest disagrees with manifest", ErrCapsuleTampered)
	}
	if report.Schema == speculum.QuorumReportSchema {
		if report.Method != manifest.Method || report.MethodPolicySHA256 != manifest.MethodPolicySHA256 {
			return nil, fmt.Errorf("%w: quorum report method or policy disagrees with manifest", ErrCapsuleTampered)
		}
	}
	agreed := report.AgreedArtifactSHA256
	if agreed == "" && manifest.Verdict == string(speculum.VerdictReproduced) && report.AttestationA.ArtifactSHA256 != "" {
		agreed = report.AttestationA.ArtifactSHA256
	}
	if agreed != "" && speculum.ValidateSHA256(agreed) != nil {
		return nil, fmt.Errorf("%w: invalid agreed_artifact_sha256", ErrCapsuleInvalid)
	}
	res.AgreedArtifactSHA256 = agreed
	if report.K > 0 {
		res.K = report.K
	}
	if report.N > 0 {
		res.N = report.N
	}
	res.AgreeingCount = report.AgreeingCount
	res.DistinctOperators = report.DistinctOperators
	res.DistinctHosts = report.DistinctHosts

	var signers []string
	for _, b := range report.Builders {
		if b.Attestation.SignerID != "" {
			signers = append(signers, b.Attestation.SignerID)
		}
	}
	if report.AttestationA.SignerID != "" {
		signers = append(signers, report.AttestationA.SignerID)
	}
	if report.AttestationB.SignerID != "" {
		signers = append(signers, report.AttestationB.SignerID)
	}
	return signers, nil
}

func revocationMatchesCapsule(payload speculum.RevocationPayload, res VerifyResult, seal farifile.SignedHeader, manifest CapsuleManifest, compSigners []string) bool {
	v := payload.TargetValue
	switch payload.TargetKind {
	case speculum.RevocationTargetCapsuleSHA256:
		return v == res.CapsuleSHA256 || v == res.ManifestSHA256 || v == manifest.TreeSHA256
	case speculum.RevocationTargetRecipeDigest:
		return v == manifest.RecipeDigest
	case speculum.RevocationTargetSignerID:
		if v == seal.SignerID {
			return true
		}
		return slices.Contains(compSigners, v)
	case speculum.RevocationTargetEd25519SHA256:
		return v == seal.SignerEd25519SHA256
	case speculum.RevocationTargetArtifactSHA256:
		return res.AgreedArtifactSHA256 != "" && v == res.AgreedArtifactSHA256
	default:
		return false
	}
}
