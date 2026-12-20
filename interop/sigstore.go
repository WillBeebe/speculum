package interop

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
)

const (
	// SigstoreBundleMediaTypeV03 is the canonical Sigstore Bundle v0.3 media type.
	SigstoreBundleMediaTypeV03 = "application/vnd.dev.sigstore.bundle.v0.3+json"

	// SigstoreHashAlgSHA256 is the Sigstore HashAlgorithm enum for SHA-256.
	SigstoreHashAlgSHA256 = "SHA2_256"
)

// SigstorePublicKey identifies a pinned public key via hint in verificationMaterial.
type SigstorePublicKey struct {
	Hint string `json:"hint"`
}

// SigstoreVerificationMaterial carries offline verification key hints and
// optional transparency metadata. Offline Speculum verification requires
// PublicKey.Hint and rejects X.509 keyless certificate chains.
type SigstoreVerificationMaterial struct {
	PublicKey                 *SigstorePublicKey `json:"publicKey,omitempty"`
	Certificate               json.RawMessage    `json:"certificate,omitempty"`
	X509CertificateChain      json.RawMessage    `json:"x509CertificateChain,omitempty"`
	TlogEntries               []json.RawMessage  `json:"tlogEntries,omitempty"`
	TimestampVerificationData json.RawMessage    `json:"timestampVerificationData,omitempty"`
}

// SigstoreMessageDigest models a Sigstore HashOutput (algorithm + base64 raw digest).
type SigstoreMessageDigest struct {
	Algorithm string `json:"algorithm"`
	Digest    string `json:"digest"`
}

// SigstoreMessageSignature models a Sigstore MessageSignature payload.
type SigstoreMessageSignature struct {
	MessageDigest SigstoreMessageDigest `json:"messageDigest"`
	Signature     string                `json:"signature"`
}

// SigstoreBundle models an offline Sigstore Bundle v0.3 JSON document.
type SigstoreBundle struct {
	MediaType            string                       `json:"mediaType"`
	VerificationMaterial SigstoreVerificationMaterial `json:"verificationMaterial"`
	MessageSignature     *SigstoreMessageSignature    `json:"messageSignature,omitempty"`
	DSSEEnvelope         *DSSEEnvelope                `json:"dsseEnvelope,omitempty"`
}

// SigstoreReference is a formatted canonical summary of a bundle's digest and
// signature references suitable for reports, capsules, and CLI output.
type SigstoreReference struct {
	MediaType    string `json:"media_type"`
	ContentKind  string `json:"content_kind"` // "messageSignature" | "dsseEnvelope"
	DigestRef    string `json:"digest_ref"`   // e.g. "sha256:<64-hex>"
	KeyHint      string `json:"key_hint"`
	SignatureRef string `json:"signature_ref"` // e.g. "ed25519-sha256:<64-hex>"
	PayloadType  string `json:"payload_type,omitempty"`
	BundleSHA256 string `json:"bundle_sha256"`
}

// SigstoreVerifyOptions configures offline Sigstore Bundle v0.3 verification.
type SigstoreVerifyOptions struct {
	ExpectedArtifactSHA256 string
	ArtifactBytes          []byte
	ExpectedPayloadType    string
	ImportOptions          ImportOptions
}

// SigstoreVerifyResult captures verified digest/signature references and any
// extracted in-toto/SLSA provenance.
type SigstoreVerifyResult struct {
	Verified        bool                `json:"verified"`
	ContentKind     string              `json:"content_kind"`
	KeyHint         string              `json:"key_hint"`
	ArtifactSHA256  string              `json:"artifact_sha256,omitempty"`
	SignatureSHA256 string              `json:"signature_sha256"`
	DigestRef       string              `json:"digest_ref"`
	SignatureRef    string              `json:"signature_ref"`
	PayloadType     string              `json:"payload_type,omitempty"`
	Statement       *InTotoStatement    `json:"statement,omitempty"`
	Provenance      *ImportedProvenance `json:"provenance,omitempty"`
}

// FormatSigstoreMessageDigest formats a 64-hex SHA-256 digest as a Sigstore
// SHA2_256 MessageDigest object.
func FormatSigstoreMessageDigest(sha256Hex string) (SigstoreMessageDigest, error) {
	if err := speculum.ValidateSHA256(sha256Hex); err != nil {
		return SigstoreMessageDigest{}, wrapInvalid("artifact sha256: %v", err)
	}
	raw, err := hex.DecodeString(sha256Hex)
	if err != nil {
		return SigstoreMessageDigest{}, wrapInvalid("artifact sha256: %v", err)
	}
	return SigstoreMessageDigest{
		Algorithm: SigstoreHashAlgSHA256,
		Digest:    base64.StdEncoding.EncodeToString(raw),
	}, nil
}

// ParseSigstoreMessageDigest validates a SigstoreMessageDigest and returns its
// lowercase 64-hex SHA-256 digest and raw 32 bytes.
func ParseSigstoreMessageDigest(md SigstoreMessageDigest) (string, []byte, error) {
	if md.Algorithm != SigstoreHashAlgSHA256 {
		return "", nil, wrapUnsupported("sigstore messageDigest algorithm must be %q, got %q", SigstoreHashAlgSHA256, md.Algorithm)
	}
	raw, err := decodeBase64Strict("messageDigest.digest", md.Digest)
	if err != nil {
		return "", nil, err
	}
	if len(raw) != sha256.Size {
		return "", nil, wrapDigestMismatch("sigstore SHA2_256 digest must be %d bytes, got %d", sha256.Size, len(raw))
	}
	return hex.EncodeToString(raw), raw, nil
}

// FormatSigstoreSignatureRef formats a raw 64-byte Ed25519 signature as a
// canonical reference string "ed25519-sha256:<64-hex>".
func FormatSigstoreSignatureRef(sig []byte) (string, error) {
	if len(sig) != ed25519.SignatureSize {
		return "", wrapSignatureInvalid("ed25519 signature must be %d bytes, got %d", ed25519.SignatureSize, len(sig))
	}
	return "ed25519-sha256:" + sha256Hex(sig), nil
}

// SignSigstoreMessageBundle creates an offline Sigstore v0.3 bundle signing the
// 32-byte SHA-256 digest under id.
func SignSigstoreMessageBundle(id nex.Identity, artifactSHA256 string) (SigstoreBundle, error) {
	pub, err := speculum.ValidatePrivateKey(id)
	if err != nil {
		return SigstoreBundle{}, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	md, err := FormatSigstoreMessageDigest(artifactSHA256)
	if err != nil {
		return SigstoreBundle{}, err
	}
	raw32, _ := hex.DecodeString(artifactSHA256)
	sig := ed25519.Sign(id.Signing, raw32)
	return SigstoreBundle{
		MediaType: SigstoreBundleMediaTypeV03,
		VerificationMaterial: SigstoreVerificationMaterial{
			PublicKey: &SigstorePublicKey{Hint: pub.ID()},
		},
		MessageSignature: &SigstoreMessageSignature{
			MessageDigest: md,
			Signature:     base64.StdEncoding.EncodeToString(sig),
		},
	}, nil
}

// SignSigstoreDSSEBundle signs stmt into a DSSE envelope and wraps it inside a
// Sigstore v0.3 bundle bound to id.Public().ID().
func SignSigstoreDSSEBundle(id nex.Identity, stmt InTotoStatement) (SigstoreBundle, error) {
	pub, err := speculum.ValidatePrivateKey(id)
	if err != nil {
		return SigstoreBundle{}, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	dsse, err := SignStatementDSSE(id, stmt)
	if err != nil {
		return SigstoreBundle{}, err
	}
	return SigstoreBundle{
		MediaType: SigstoreBundleMediaTypeV03,
		VerificationMaterial: SigstoreVerificationMaterial{
			PublicKey: &SigstorePublicKey{Hint: pub.ID()},
		},
		DSSEEnvelope: &dsse,
	}, nil
}

// ExportAttestationSigstoreBundle exports input as a SLSA Provenance v1.0
// in-toto statement wrapped in a signed Sigstore v0.3 DSSE bundle.
func ExportAttestationSigstoreBundle(id nex.Identity, input ProvenanceInput) (SigstoreBundle, error) {
	pub, err := speculum.ValidatePrivateKey(id)
	if err != nil {
		return SigstoreBundle{}, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	if input.Attestation.SignerID != "" && input.Attestation.SignerID != pub.ID() {
		return SigstoreBundle{}, wrapSignatureInvalid("signing identity %s does not match attestation signer_id %s", pub.ID(), input.Attestation.SignerID)
	}
	stmt, err := ExportSLSAProvenance(input)
	if err != nil {
		return SigstoreBundle{}, err
	}
	return SignSigstoreDSSEBundle(id, stmt)
}

// ParseSigstoreBundle strictly decodes and validates the structural envelope of
// a Sigstore Bundle v0.3 JSON document.
func ParseSigstoreBundle(data []byte) (SigstoreBundle, error) {
	var b SigstoreBundle
	if err := decodeStrictJSON(data, &b, true); err != nil {
		return SigstoreBundle{}, err
	}
	if err := validateSigstoreBundleShape(b); err != nil {
		return SigstoreBundle{}, err
	}
	return b, nil
}

// MarshalSigstoreBundle validates and canonically marshals a SigstoreBundle.
func MarshalSigstoreBundle(b SigstoreBundle) ([]byte, error) {
	if err := validateSigstoreBundleShape(b); err != nil {
		return nil, err
	}
	return canonicalJSON(b)
}

// FormatSigstoreReference extracts formatted digest and signature references
// from b without performing signature verification.
func FormatSigstoreReference(b SigstoreBundle) (SigstoreReference, error) {
	if err := validateSigstoreBundleShape(b); err != nil {
		return SigstoreReference{}, err
	}
	rawBundle, err := canonicalJSON(b)
	if err != nil {
		return SigstoreReference{}, err
	}
	ref := SigstoreReference{
		MediaType:    b.MediaType,
		KeyHint:      b.VerificationMaterial.PublicKey.Hint,
		BundleSHA256: sha256Hex(rawBundle),
	}
	if b.MessageSignature != nil {
		hexDig, _, err := ParseSigstoreMessageDigest(b.MessageSignature.MessageDigest)
		if err != nil {
			return SigstoreReference{}, err
		}
		sigBytes, err := decodeBase64Strict("messageSignature.signature", b.MessageSignature.Signature)
		if err != nil {
			return SigstoreReference{}, err
		}
		sigRef, err := FormatSigstoreSignatureRef(sigBytes)
		if err != nil {
			return SigstoreReference{}, err
		}
		ref.ContentKind = "messageSignature"
		ref.DigestRef = "sha256:" + hexDig
		ref.SignatureRef = sigRef
		return ref, nil
	}

	payload, err := decodeBase64Strict("dsseEnvelope.payload", b.DSSEEnvelope.Payload)
	if err != nil {
		return SigstoreReference{}, err
	}
	var matchingSig []byte
	for i, s := range b.DSSEEnvelope.Signatures {
		sb, err := decodeBase64Strict(fmt.Sprintf("dsseEnvelope.signatures[%d].sig", i), s.Sig)
		if err != nil {
			return SigstoreReference{}, err
		}
		if len(sb) != ed25519.SignatureSize {
			return SigstoreReference{}, wrapSignatureInvalid("dsse signature[%d] must be %d bytes, got %d", i, ed25519.SignatureSize, len(sb))
		}
		if s.KeyID == ref.KeyHint || matchingSig == nil {
			matchingSig = sb
		}
	}
	sigRef, err := FormatSigstoreSignatureRef(matchingSig)
	if err != nil {
		return SigstoreReference{}, err
	}
	ref.ContentKind = "dsseEnvelope"
	ref.PayloadType = b.DSSEEnvelope.PayloadType
	ref.DigestRef = "sha256:" + sha256Hex(payload)
	ref.SignatureRef = sigRef
	if b.DSSEEnvelope.PayloadType == InTotoPayloadType {
		if stmt, err := ParseStatement(payload); err == nil && len(stmt.Subject) > 0 {
			if subHex := stmt.Subject[0].Digest["sha256"]; speculum.ValidateSHA256(subHex) == nil {
				ref.DigestRef = "sha256:" + subHex
			}
		}
	}
	return ref, nil
}

// VerifySigstoreBundle performs offline cryptographic verification of b against
// a separately pinned Nexum public key and optional digest/artifact checks.
func VerifySigstoreBundle(b SigstoreBundle, pinned nex.Public, opts SigstoreVerifyOptions) (SigstoreVerifyResult, error) {
	if err := speculum.ValidatePublicKey(pinned); err != nil {
		return SigstoreVerifyResult{}, fmt.Errorf("%w: %v", ErrSignatureInvalid, err)
	}
	if err := validateSigstoreBundleShape(b); err != nil {
		return SigstoreVerifyResult{}, err
	}
	if b.VerificationMaterial.PublicKey.Hint != pinned.ID() {
		return SigstoreVerifyResult{}, wrapSignatureInvalid("verificationMaterial.publicKey.hint %q does not match pinned key ID %q", b.VerificationMaterial.PublicKey.Hint, pinned.ID())
	}

	if opts.ExpectedArtifactSHA256 != "" {
		if err := speculum.ValidateSHA256(opts.ExpectedArtifactSHA256); err != nil {
			return SigstoreVerifyResult{}, wrapInvalid("expected_artifact_sha256: %v", err)
		}
	}
	var artifactBytesSHA string
	if len(opts.ArtifactBytes) > 0 {
		artifactBytesSHA = sha256Hex(opts.ArtifactBytes)
		if opts.ExpectedArtifactSHA256 != "" && artifactBytesSHA != opts.ExpectedArtifactSHA256 {
			return SigstoreVerifyResult{}, wrapDigestMismatch("supplied artifact bytes sha256 %s != expected %s", artifactBytesSHA, opts.ExpectedArtifactSHA256)
		}
	}

	if b.MessageSignature != nil {
		if opts.ExpectedPayloadType != "" {
			return SigstoreVerifyResult{}, wrapUnsupported("expected payloadType %q but bundle carries messageSignature", opts.ExpectedPayloadType)
		}
		digestHex, digest32, err := ParseSigstoreMessageDigest(b.MessageSignature.MessageDigest)
		if err != nil {
			return SigstoreVerifyResult{}, err
		}
		if opts.ExpectedArtifactSHA256 != "" && digestHex != opts.ExpectedArtifactSHA256 {
			return SigstoreVerifyResult{}, wrapDigestMismatch("bundle messageDigest %s != expected %s", digestHex, opts.ExpectedArtifactSHA256)
		}
		if artifactBytesSHA != "" && digestHex != artifactBytesSHA {
			return SigstoreVerifyResult{}, wrapDigestMismatch("bundle messageDigest %s != supplied artifact bytes sha256 %s", digestHex, artifactBytesSHA)
		}
		sigBytes, err := decodeBase64Strict("messageSignature.signature", b.MessageSignature.Signature)
		if err != nil {
			return SigstoreVerifyResult{}, err
		}
		if len(sigBytes) != ed25519.SignatureSize {
			return SigstoreVerifyResult{}, wrapSignatureInvalid("ed25519 signature must be %d bytes, got %d", ed25519.SignatureSize, len(sigBytes))
		}
		ok := ed25519.Verify(pinned.Signing, digest32, sigBytes)
		if !ok && len(opts.ArtifactBytes) > 0 {
			ok = ed25519.Verify(pinned.Signing, opts.ArtifactBytes, sigBytes)
		}
		if !ok {
			return SigstoreVerifyResult{}, wrapSignatureInvalid("sigstore messageSignature Ed25519 verification failed for key %s", pinned.ID())
		}
		sigHash := sha256Hex(sigBytes)
		return SigstoreVerifyResult{
			Verified:        true,
			ContentKind:     "messageSignature",
			KeyHint:         pinned.ID(),
			ArtifactSHA256:  digestHex,
			SignatureSHA256: sigHash,
			DigestRef:       "sha256:" + digestHex,
			SignatureRef:    "ed25519-sha256:" + sigHash,
		}, nil
	}

	if opts.ExpectedPayloadType != "" && b.DSSEEnvelope.PayloadType != opts.ExpectedPayloadType {
		return SigstoreVerifyResult{}, wrapUnsupported("bundle dsse payloadType %q != expected %q", b.DSSEEnvelope.PayloadType, opts.ExpectedPayloadType)
	}
	payload, err := VerifyDSSE(*b.DSSEEnvelope, pinned)
	if err != nil {
		return SigstoreVerifyResult{}, err
	}
	sigHash, sigRef, err := verifiedDSSESigRef(*b.DSSEEnvelope, pinned)
	if err != nil {
		return SigstoreVerifyResult{}, err
	}

	res := SigstoreVerifyResult{
		Verified:        true,
		ContentKind:     "dsseEnvelope",
		KeyHint:         pinned.ID(),
		SignatureSHA256: sigHash,
		SignatureRef:    sigRef,
		PayloadType:     b.DSSEEnvelope.PayloadType,
		DigestRef:       "sha256:" + sha256Hex(payload),
	}

	if b.DSSEEnvelope.PayloadType == InTotoPayloadType {
		stmt, err := ParseStatement(payload)
		if err != nil {
			return SigstoreVerifyResult{}, err
		}
		impOpts := opts.ImportOptions
		if impOpts.ExpectedArtifactSHA256 == "" {
			if opts.ExpectedArtifactSHA256 != "" {
				impOpts.ExpectedArtifactSHA256 = opts.ExpectedArtifactSHA256
			} else if artifactBytesSHA != "" {
				impOpts.ExpectedArtifactSHA256 = artifactBytesSHA
			}
		}
		prov, err := ImportProvenance(stmt, impOpts)
		if err != nil {
			return SigstoreVerifyResult{}, err
		}
		res.ArtifactSHA256 = prov.Attestation.ArtifactSHA256
		res.DigestRef = "sha256:" + prov.Attestation.ArtifactSHA256
		res.Statement = &stmt
		res.Provenance = &prov
	} else if opts.ExpectedArtifactSHA256 != "" || artifactBytesSHA != "" {
		want := opts.ExpectedArtifactSHA256
		if want == "" {
			want = artifactBytesSHA
		}
		if sha256Hex(payload) != want {
			return SigstoreVerifyResult{}, wrapDigestMismatch("bundle dsse payload sha256 %s != expected %s", sha256Hex(payload), want)
		}
		res.ArtifactSHA256 = want
	}
	return res, nil
}

// VerifySigstoreBundleBytes strictly parses and verifies raw Sigstore v0.3 JSON bytes.
func VerifySigstoreBundleBytes(data []byte, pinned nex.Public, opts SigstoreVerifyOptions) (SigstoreVerifyResult, error) {
	b, err := ParseSigstoreBundle(data)
	if err != nil {
		return SigstoreVerifyResult{}, err
	}
	return VerifySigstoreBundle(b, pinned, opts)
}

func validateSigstoreBundleShape(b SigstoreBundle) error {
	if b.MediaType != SigstoreBundleMediaTypeV03 {
		return wrapUnsupported("sigstore bundle mediaType must be %q, got %q", SigstoreBundleMediaTypeV03, b.MediaType)
	}
	if hasNonNullJSON(b.VerificationMaterial.Certificate) || hasNonNullJSON(b.VerificationMaterial.X509CertificateChain) {
		return wrapUnsupported("offline sigstore verification does not accept unpinned X.509 certificate material")
	}
	if b.VerificationMaterial.PublicKey == nil {
		return wrapMissing("sigstore verificationMaterial.publicKey is required")
	}
	if err := validateLowerHex("verificationMaterial.publicKey.hint", b.VerificationMaterial.PublicKey.Hint, 64); err != nil {
		return err
	}
	hasMsg := b.MessageSignature != nil
	hasDSSE := b.DSSEEnvelope != nil
	if hasMsg == hasDSSE {
		return wrapInvalid("sigstore bundle must set exactly one of messageSignature or dsseEnvelope")
	}
	if hasMsg {
		if _, _, err := ParseSigstoreMessageDigest(b.MessageSignature.MessageDigest); err != nil {
			return err
		}
		sigBytes, err := decodeBase64Strict("messageSignature.signature", b.MessageSignature.Signature)
		if err != nil {
			return err
		}
		if len(sigBytes) != ed25519.SignatureSize {
			return wrapSignatureInvalid("messageSignature.signature must be %d bytes, got %d", ed25519.SignatureSize, len(sigBytes))
		}
		return nil
	}
	if err := validateCleanText("dsseEnvelope.payloadType", b.DSSEEnvelope.PayloadType, MaxNameBytes, false); err != nil {
		return err
	}
	if _, err := decodeBase64Strict("dsseEnvelope.payload", b.DSSEEnvelope.Payload); err != nil {
		return err
	}
	if len(b.DSSEEnvelope.Signatures) == 0 {
		return wrapMissing("dsseEnvelope.signatures must not be empty")
	}
	return nil
}

func hasNonNullJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func verifiedDSSESigRef(env DSSEEnvelope, pinned nex.Public) (string, string, error) {
	payload, err := decodeBase64Strict("dsse.payload", env.Payload)
	if err != nil {
		return "", "", err
	}
	pae := DSSEPAE(env.PayloadType, payload)
	pinnedID := pinned.ID()
	for _, s := range env.Signatures {
		if s.KeyID != "" && s.KeyID != pinnedID {
			continue
		}
		sb, err := decodeBase64Strict("dsse.sig", s.Sig)
		if err != nil {
			continue
		}
		if len(sb) == ed25519.SignatureSize && ed25519.Verify(pinned.Signing, pae, sb) {
			return sha256Hex(sb), "ed25519-sha256:" + sha256Hex(sb), nil
		}
	}
	return "", "", wrapSignatureInvalid("unable to extract verified signature reference")
}
