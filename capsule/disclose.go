package capsule

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/farifile"
)

const saltedRedactionDomain = "speculum/redaction-commit/v1\x00"

// Disclose derives a new sealed child .speculum capsule from a verified parent
// capsule using one of the three selective disclosure modes:
//   - "public_metadata": strips artifacts/* plaintext while keeping digest or salted commitments.
//   - "encrypted_recipients": encrypts designated slots (default artifacts/*) into .farix for Recipients.
//   - "slot_allowlist": retains only allowlisted paths plus required proof skeleton.
//
// Invariant: Disclose NEVER alters or re-signs original builder attestations/*.
// It sets ParentCapsuleSHA256, writes disclosure/redactions.json, recomputes
// tree_sha256, and seals the new manifest.json with opts.Sealer.
func Disclose(parentBytes []byte, opts DiscloseOptions) ([]byte, DiscloseResult, error) {
	switch opts.Mode {
	case DisclosePublicMetadata, DiscloseEncryptedRecipients, DiscloseSlotAllowlist:
	default:
		return nil, DiscloseResult{}, fmt.Errorf("%w: unsupported disclosure mode %q", ErrDisclosureDenied, opts.Mode)
	}
	if _, err := speculum.ValidatePrivateKey(opts.Sealer); err != nil {
		return nil, DiscloseResult{}, fmt.Errorf("%w: sealer key: %v", ErrSignatureInvalid, err)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	// Verify the parent capsule fail-closed before deriving a disclosed child.
	vRes, err := Verify(parentBytes, VerifyOptions{
		SealerKey: opts.SourceSealerKey,
		Now:       now,
	})
	if err != nil {
		return nil, DiscloseResult{}, fmt.Errorf("%w: parent capsule failed verification: %v", ErrDisclosureDenied, err)
	}
	parentEntries, err := readCapsuleZIP(parentBytes)
	if err != nil {
		return nil, DiscloseResult{}, err
	}
	parentManifest := *vRes.Manifest

	// Load existing redactions if parent was already disclosed.
	existingRedactions := make(map[string]RedactionEntry)
	if rawRed, ok := parentEntries["disclosure/redactions.json"]; ok {
		var rf RedactionsFile
		if err := decodeStrictJSON(rawRed, &rf); err != nil {
			return nil, DiscloseResult{}, err
		}
		for _, re := range rf.Entries {
			existingRedactions[re.Path] = re
		}
	}

	created := opts.CreatedAtUTC
	if created.IsZero() {
		created = now
	} else {
		created = created.UTC()
	}
	expires := opts.ExpiresAtUTC
	if expires.IsZero() && parentManifest.ExpiresAtUTC != "" {
		if exp, parseErr := speculum.ParseTimestampUTC(parentManifest.ExpiresAtUTC); parseErr == nil {
			expires = exp
		}
	}
	var expiresStr string
	if !expires.IsZero() {
		expires = expires.UTC()
		if !expires.After(created) {
			return nil, DiscloseResult{}, fmt.Errorf("%w: expires_at_utc must be after created_at_utc", ErrCapsuleInvalid)
		}
		expiresStr = expires.Format(time.RFC3339Nano)
	}
	retention := opts.Retention
	if retention == nil {
		retention = parentManifest.Retention
	}
	if err := validateRetentionPolicy(retention, created); err != nil {
		return nil, DiscloseResult{}, err
	}

	reason := strings.TrimSpace(opts.Reason)
	if reason == "" {
		switch opts.Mode {
		case DisclosePublicMetadata:
			reason = "redacted for public metadata disclosure"
		case DiscloseEncryptedRecipients:
			reason = "encrypted for designated recipients"
		case DiscloseSlotAllowlist:
			reason = "redacted outside slot allowlist"
		}
	}

	allowSet := make(map[string]struct{}, len(opts.AllowPaths))
	for _, p := range opts.AllowPaths {
		if err := ValidateRelPath(p); err != nil {
			return nil, DiscloseResult{}, fmt.Errorf("%w: allow path %q: %v", ErrDisclosureDenied, p, err)
		}
		allowSet[p] = struct{}{}
	}
	encryptSet := make(map[string]struct{}, len(opts.EncryptPaths))
	for _, p := range opts.EncryptPaths {
		if err := ValidateRelPath(p); err != nil {
			return nil, DiscloseResult{}, fmt.Errorf("%w: encrypt path %q: %v", ErrDisclosureDenied, p, err)
		}
		if isProofSkeletonPath(p) {
			return nil, DiscloseResult{}, fmt.Errorf("%w: cannot encrypt required proof skeleton path %q", ErrDisclosureDenied, p)
		}
		encryptSet[p] = struct{}{}
	}
	if opts.Mode == DiscloseEncryptedRecipients && len(opts.Recipients) == 0 {
		return nil, DiscloseResult{}, fmt.Errorf("%w: encrypted_recipients mode requires at least one recipient key", ErrDisclosureDenied)
	}

	rng := opts.Rand
	if rng == nil {
		rng = rand.Reader
	}

	outFiles := make(map[string][]byte, len(parentEntries)+1)
	var outEntries []CapsuleEntry
	var redactionList []RedactionEntry
	redactedCount := 0
	encryptedCount := 0

	for _, e := range parentManifest.Entries {
		if e.Path == "disclosure/redactions.json" {
			continue // regenerated below
		}

		// Preserve already-redacted or already-encrypted entries verbatim.
		if e.Redacted {
			redactedCount++
			outEntries = append(outEntries, e)
			if re, ok := existingRedactions[e.Path]; ok {
				redactionList = append(redactionList, re)
			}
			continue
		}
		if e.Encrypted {
			// If public_metadata or slot_allowlist strips an already-encrypted slot, redact it.
			if (opts.Mode == DisclosePublicMetadata && strings.HasPrefix(e.Path, "artifacts/")) ||
				(opts.Mode == DiscloseSlotAllowlist && !isProofSkeletonPath(e.Path) && !inSet(allowSet, e.Path)) {
				redactedCount++
				e.Encrypted = false
				e.EncryptedPath = ""
				e.EncryptedSHA256 = ""
				e.Redacted = true
				e.Classification = ClassRedacted
				outEntries = append(outEntries, e)
				redactionList = append(redactionList, RedactionEntry{
					Path:             e.Path,
					OriginalSize:     e.Size,
					CommitmentSHA256: e.SHA256,
					Mode:             "redacted",
					Reason:           reason,
				})
				continue
			}
			encryptedCount++
			outFiles[e.EncryptedPath] = append([]byte(nil), parentEntries[e.EncryptedPath]...)
			outEntries = append(outEntries, e)
			if re, ok := existingRedactions[e.Path]; ok {
				redactionList = append(redactionList, re)
			}
			continue
		}

		rawBytes := parentEntries[e.Path]

		// Proof skeleton (policy/*, attestations/*, verdict/comparison.json, revocations/*)
		// is ALWAYS preserved byte-for-byte untouched!
		if isProofSkeletonPath(e.Path) {
			outFiles[e.Path] = append([]byte(nil), rawBytes...)
			outEntries = append(outEntries, e)
			continue
		}

		shouldEncrypt := false
		shouldRedact := false
		switch opts.Mode {
		case DisclosePublicMetadata:
			if strings.HasPrefix(e.Path, "artifacts/") {
				shouldRedact = true
			}
		case DiscloseEncryptedRecipients:
			if len(encryptSet) > 0 {
				shouldEncrypt = inSet(encryptSet, e.Path)
			} else if strings.HasPrefix(e.Path, "artifacts/") {
				shouldEncrypt = true
			}
		case DiscloseSlotAllowlist:
			if len(encryptSet) > 0 && inSet(encryptSet, e.Path) {
				shouldEncrypt = true
			} else if !inSet(allowSet, e.Path) {
				shouldRedact = true
			}
		}

		switch {
		case shouldEncrypt:
			if len(opts.Recipients) == 0 {
				return nil, DiscloseResult{}, fmt.Errorf("%w: encryption of %q requires recipient keys", ErrDisclosureDenied, e.Path)
			}
			farixBytes, err := farifile.Encrypt(opts.Sealer, opts.Recipients, rawBytes, farifile.EncryptOptions{
				ContentKind:  farifile.ContentKindRaw,
				CreatedAtUTC: created,
				ExpiresAtUTC: expires,
				Retention:    retention,
				Rand:         rng,
			})
			if err != nil {
				return nil, DiscloseResult{}, fmt.Errorf("%w: encrypt %q: %v", ErrDisclosureDenied, e.Path, err)
			}
			encPath := e.Path + ".farix"
			encSHA := sha256Hex(farixBytes)
			outFiles[encPath] = farixBytes
			encryptedCount++
			newEntry := e
			newEntry.Classification = ClassRestricted
			newEntry.Encrypted = true
			newEntry.EncryptedPath = encPath
			newEntry.EncryptedSHA256 = encSHA
			newEntry.Redacted = false
			outEntries = append(outEntries, newEntry)
			redactionList = append(redactionList, RedactionEntry{
				Path:             e.Path,
				OriginalSize:     e.Size,
				CommitmentSHA256: e.SHA256,
				Mode:             "encrypted",
				EncryptedPath:    encPath,
				EncryptedSHA256:  encSHA,
				Reason:           reason,
			})

		case shouldRedact:
			commitment := e.SHA256
			var saltHex string
			if opts.Salted {
				var salt [16]byte
				if _, err := io.ReadFull(rng, salt[:]); err != nil {
					return nil, DiscloseResult{}, fmt.Errorf("%w: generate redaction salt: %v", ErrDisclosureDenied, err)
				}
				saltHex = hex.EncodeToString(salt[:])
				h := sha256.New()
				h.Write([]byte(saltedRedactionDomain))
				h.Write(salt[:])
				h.Write(rawBytes)
				commitment = hex.EncodeToString(h.Sum(nil))
			}
			redactedCount++
			newEntry := e
			newEntry.SHA256 = commitment
			newEntry.Classification = ClassRedacted
			newEntry.Redacted = true
			newEntry.Encrypted = false
			newEntry.EncryptedPath = ""
			newEntry.EncryptedSHA256 = ""
			outEntries = append(outEntries, newEntry)
			redactionList = append(redactionList, RedactionEntry{
				Path:             e.Path,
				OriginalSize:     e.Size,
				CommitmentSHA256: commitment,
				Salted:           opts.Salted,
				SaltHex:          saltHex,
				Mode:             "redacted",
				Reason:           reason,
			})

		default:
			outFiles[e.Path] = append([]byte(nil), rawBytes...)
			outEntries = append(outEntries, e)
		}
	}

	if redactedCount == 0 && encryptedCount == 0 {
		return nil, DiscloseResult{}, fmt.Errorf("%w: disclosure mode %q matched zero entries to redact or encrypt", ErrDisclosureDenied, opts.Mode)
	}

	slices.SortFunc(redactionList, func(a, b RedactionEntry) int {
		return strings.Compare(a.Path, b.Path)
	})
	rf := RedactionsFile{
		Schema:  RedactionsSchema,
		Mode:    opts.Mode,
		Entries: redactionList,
	}
	rfBytes, err := json.Marshal(rf)
	if err != nil {
		return nil, DiscloseResult{}, err
	}
	outFiles["disclosure/redactions.json"] = rfBytes
	outEntries = append(outEntries, CapsuleEntry{
		Path:           "disclosure/redactions.json",
		SHA256:         sha256Hex(rfBytes),
		Size:           int64(len(rfBytes)),
		MediaType:      "application/json",
		Classification: ClassPublic,
	})
	slices.SortFunc(outEntries, func(a, b CapsuleEntry) int {
		return strings.Compare(a.Path, b.Path)
	})

	disclosureMode := DisclosureRedacted
	if encryptedCount > 0 {
		disclosureMode = DisclosureEncrypted
	}

	var retCopy *farifile.RetentionPolicy
	if retention != nil {
		cp := *retention
		retCopy = &cp
	}
	childManifest := parentManifest
	childManifest.ParentCapsuleSHA256 = vRes.CapsuleSHA256
	childManifest.CreatedAtUTC = created.Format(time.RFC3339Nano)
	childManifest.ExpiresAtUTC = expiresStr
	childManifest.Retention = retCopy
	childManifest.DisclosureMode = disclosureMode
	childManifest.TreeSHA256 = ComputeTreeSHA256(outEntries)
	childManifest.Entries = outEntries

	childManifestBytes, err := json.Marshal(childManifest)
	if err != nil {
		return nil, DiscloseResult{}, err
	}
	outFiles["manifest.json"] = childManifestBytes

	unsealedChild, err := writeDeterministicZIP(outFiles)
	if err != nil {
		return nil, DiscloseResult{}, err
	}
	sealedChild, sealRes, err := Seal(unsealedChild, SealOptions{
		Sealer:       opts.Sealer,
		Detached:     opts.DetachedSeal,
		CreatedAtUTC: created,
		ExpiresAtUTC: expires,
		Retention:    retention,
	})
	if err != nil {
		return nil, DiscloseResult{}, err
	}
	return sealedChild, DiscloseResult{
		ParentCapsuleSHA256: vRes.CapsuleSHA256,
		CapsuleSHA256:       sealRes.CapsuleSHA256,
		ManifestSHA256:      sealRes.ManifestSHA256,
		TreeSHA256:          childManifest.TreeSHA256,
		DisclosureMode:      disclosureMode,
		RedactionsMode:      opts.Mode,
		RedactedCount:       redactedCount,
		EncryptedCount:      encryptedCount,
		SignerID:            sealRes.SignerID,
		Manifest:            childManifest,
	}, nil
}

// OpenEncryptedEntry verifies capsuleBytes against opts.SealerKey, locates the
// encrypted .farix slot for opts.EntryPath, decrypts it for opts.Recipient via
// farifile.Decrypt against opts.SenderKey, and verifies that the decrypted
// plaintext matches the manifest commitment SHA-256 and Size.
func OpenEncryptedEntry(capsuleBytes []byte, opts OpenEncryptedOptions) ([]byte, OpenEncryptedResult, error) {
	if err := ValidateRelPath(opts.EntryPath); err != nil {
		return nil, OpenEncryptedResult{}, err
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	vRes, err := Verify(capsuleBytes, VerifyOptions{
		SealerKey: opts.SealerKey,
		Now:       now,
	})
	if err != nil {
		return nil, OpenEncryptedResult{}, err
	}
	entries, err := readCapsuleZIP(capsuleBytes)
	if err != nil {
		return nil, OpenEncryptedResult{}, err
	}
	var target *CapsuleEntry
	for i := range vRes.Manifest.Entries {
		if vRes.Manifest.Entries[i].Path == opts.EntryPath {
			target = &vRes.Manifest.Entries[i]
			break
		}
	}
	if target == nil || !target.Encrypted {
		return nil, OpenEncryptedResult{}, fmt.Errorf("%w: entry %q is not an encrypted capsule slot", ErrDisclosureDenied, opts.EntryPath)
	}
	senderKey := opts.SenderKey
	if len(senderKey.Signing) == 0 && len(senderKey.Encryption) == 0 {
		senderKey = opts.SealerKey
	}
	recPub, err := speculum.ValidatePrivateKey(opts.Recipient)
	if err != nil {
		return nil, OpenEncryptedResult{}, fmt.Errorf("%w: recipient key: %v", ErrSignatureInvalid, err)
	}
	sf, _, err := farifile.Decrypt(entries[target.EncryptedPath], opts.Recipient, senderKey, now)
	if err != nil {
		if errors.Is(err, farifile.ErrExpired) {
			return nil, OpenEncryptedResult{}, fmt.Errorf("%w: %v", ErrExpired, err)
		}
		if errors.Is(err, farifile.ErrRecipientNotFound) {
			return nil, OpenEncryptedResult{}, fmt.Errorf("%w: %v", ErrDisclosureDenied, err)
		}
		return nil, OpenEncryptedResult{}, fmt.Errorf("%w: decrypt %s: %v", ErrSignatureInvalid, target.EncryptedPath, err)
	}
	if int64(len(sf.Payload)) != target.Size || sha256Hex(sf.Payload) != target.SHA256 {
		return nil, OpenEncryptedResult{}, fmt.Errorf("%w: decrypted %q disagrees with manifest commitment", ErrCapsuleTampered, target.Path)
	}
	return sf.Payload, OpenEncryptedResult{
		EntryPath:     target.Path,
		EncryptedPath: target.EncryptedPath,
		SHA256:        target.SHA256,
		Size:          target.Size,
		SenderID:      sf.Header.SignerID,
		RecipientID:   recPub.ID(),
	}, nil
}

func isProofSkeletonPath(p string) bool {
	if p == "policy/method.json" || p == "policy/quorum.json" || p == "verdict/comparison.json" {
		return true
	}
	return strings.HasPrefix(p, "attestations/") || strings.HasPrefix(p, "revocations/")
}

func inSet(m map[string]struct{}, k string) bool {
	_, ok := m[k]
	return ok
}
