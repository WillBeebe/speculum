package interop

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/speculum"
)

const (
	// MaxInteropBytes caps untrusted JSON envelopes, bundles, and SBOMs (16 MiB).
	MaxInteropBytes = 16 << 20

	// MaxDSSESignatures caps the number of signatures allowed on a single DSSE envelope.
	MaxDSSESignatures = 32

	// MaxSBOMElements caps total packages/components/files accepted from one SBOM.
	MaxSBOMElements = 10000

	// MaxNameBytes caps short identifier/name fields in interop payloads.
	MaxNameBytes = 512

	// MaxPropertyValueBytes caps property/annotation string values.
	MaxPropertyValueBytes = 4096
)

var (
	// ErrInteropInvalid indicates a general interoperability schema or binding failure.
	ErrInteropInvalid = errors.New("interop: invalid interoperability payload")

	// ErrUnsupportedFormat indicates an unrecognized or unsupported specification version/format.
	ErrUnsupportedFormat = errors.New("interop: unsupported format or version")

	// ErrMalformedJSON indicates malformed, truncated, trailing, or duplicate-key JSON.
	ErrMalformedJSON = errors.New("interop: malformed JSON")

	// ErrDigestMismatch indicates a digest syntax error or mismatch against expected values.
	ErrDigestMismatch = errors.New("interop: digest mismatch")

	// ErrSignatureInvalid indicates a DSSE or Sigstore Ed25519 signature or key binding failure.
	ErrSignatureInvalid = errors.New("interop: invalid signature")

	// ErrMissingData indicates required fields or payloads are empty or absent.
	ErrMissingData = errors.New("interop: missing required data")
)

func wrapInvalid(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	return fmt.Errorf("%w: %w: %s", ErrInteropInvalid, speculum.ErrInvalidInput, msg)
}

func wrapMissing(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	return fmt.Errorf("%w: %w: %s", ErrMissingData, speculum.ErrMissingData, msg)
}

func wrapMalformedJSON(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	return fmt.Errorf("%w: %w: %s", ErrMalformedJSON, speculum.ErrInvalidInput, msg)
}

func wrapUnsupported(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	return fmt.Errorf("%w: %w: %s", ErrUnsupportedFormat, speculum.ErrInvalidInput, msg)
}

func wrapDigestMismatch(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	return fmt.Errorf("%w: %w: %s", ErrDigestMismatch, speculum.ErrTamperedAttestation, msg)
}

func wrapSignatureInvalid(format string, args ...any) error {
	msg := fmt.Sprintf(format, args...)
	return fmt.Errorf("%w: %w: %s", ErrSignatureInvalid, speculum.ErrSignatureInvalid, msg)
}

// canonicalJSON marshals v deterministically without HTML escaping or trailing newline.
func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}

// decodeStrictJSON decodes data into dst while enforcing MaxInteropBytes, UTF-8,
// zero duplicate or case-variant JSON object keys at any nesting depth,
// DisallowUnknownFields (when disallowUnknown is true), and no trailing tokens.
func decodeStrictJSON(data []byte, dst any, disallowUnknown bool) error {
	if len(data) == 0 {
		return wrapMissing("JSON input is empty")
	}
	if len(data) > MaxInteropBytes {
		return wrapInvalid("JSON input exceeds %d bytes", MaxInteropBytes)
	}
	if !utf8.Valid(data) {
		return wrapMalformedJSON("input is not valid UTF-8")
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if disallowUnknown {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		return wrapMalformedJSON("%v", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return wrapMalformedJSON("trailing data after JSON value")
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
		return wrapMalformedJSON("trailing data after JSON value")
	}
	return nil
}

func walkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return wrapMalformedJSON("%v", err)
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
				return wrapMalformedJSON("%v", err)
			}
			key, ok := kTok.(string)
			if !ok {
				return wrapMalformedJSON("non-string JSON object key")
			}
			lower := strings.ToLower(key)
			if prev, exists := seen[lower]; exists {
				return wrapMalformedJSON("duplicate or case-variant JSON key %q (conflicts with %q)", key, prev)
			}
			seen[lower] = key
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return wrapMalformedJSON("%v", err)
		}
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return wrapMalformedJSON("%v", err)
		}
	}
	return nil
}

func validateCleanText(name, val string, maxLen int, allowEmpty bool) error {
	if val == "" {
		if allowEmpty {
			return nil
		}
		return wrapMissing("%s must not be empty", name)
	}
	if !utf8.ValidString(val) {
		return wrapInvalid("%s is not valid UTF-8", name)
	}
	if len(val) > maxLen {
		return wrapInvalid("%s exceeds %d bytes", name, maxLen)
	}
	if strings.TrimSpace(val) != val {
		return wrapInvalid("%s must not have leading or trailing whitespace", name)
	}
	for _, r := range val {
		if r == 0 || unicode.IsControl(r) {
			return wrapInvalid("%s contains disallowed control characters", name)
		}
	}
	return nil
}

func validateRFC3339(name, val string, allowEmpty bool) error {
	if val == "" {
		if allowEmpty {
			return nil
		}
		return wrapMissing("%s timestamp is required", name)
	}
	if err := validateCleanText(name, val, 128, false); err != nil {
		return err
	}
	if _, err := time.Parse(time.RFC3339Nano, val); err != nil {
		return wrapInvalid("%s is not valid RFC3339 timestamp: %v", name, err)
	}
	return nil
}

func validateLowerHex(name, val string, wantLen int) error {
	if val == "" {
		return wrapMissing("%s digest is empty", name)
	}
	if len(val) != wantLen {
		return wrapInvalid("%s must be %d lowercase hex characters, got %d", name, wantLen, len(val))
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return wrapInvalid("%s must contain only lowercase hex characters", name)
		}
	}
	return nil
}

// normalizeHexDigest validates a hex digest for a known hash algorithm and
// returns its canonical lowercase hex representation.
func normalizeHexDigest(alg, val string) (string, string, error) {
	normAlg := normalizeAlgName(alg)
	if normAlg == "" {
		return "", "", wrapInvalid("digest algorithm must not be empty")
	}
	wantLen, known := expectedHexLenForAlg(normAlg)
	if known {
		if len(val) != wantLen {
			return "", "", wrapInvalid("%s digest must be %d hex chars, got %d", normAlg, wantLen, len(val))
		}
	} else if len(val) == 0 || len(val)%2 != 0 {
		return "", "", wrapInvalid("%s digest has invalid hex length %d", normAlg, len(val))
	}
	lower := strings.ToLower(val)
	if _, err := hex.DecodeString(lower); err != nil {
		return "", "", wrapInvalid("%s digest is not valid hex: %v", normAlg, err)
	}
	return normAlg, lower, nil
}

func normalizeAlgName(alg string) string {
	s := strings.ToLower(strings.TrimSpace(alg))
	switch s {
	case "sha256", "sha-256", "sha2_256":
		return "sha256"
	case "sha384", "sha-384", "sha2_384":
		return "sha384"
	case "sha512", "sha-512", "sha2_512":
		return "sha512"
	case "sha1", "sha-1":
		return "sha1"
	case "md5":
		return "md5"
	case "gitcommit", "git_commit":
		return "gitCommit"
	default:
		return s
	}
}

func expectedHexLenForAlg(normAlg string) (int, bool) {
	switch normAlg {
	case "sha256":
		return 64, true
	case "sha384":
		return 96, true
	case "sha512":
		return 128, true
	case "sha1":
		return 40, true
	case "md5":
		return 32, true
	case "gitCommit":
		return 40, true
	default:
		return 0, false
	}
}

func decodeBase64Strict(name, encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, wrapMissing("%s is empty", name)
	}
	if strings.ContainsAny(encoded, " \t\r\n") {
		return nil, wrapInvalid("%s contains whitespace in base64", name)
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, wrapInvalid("%s invalid base64: %v", name, err)
	}
	return raw, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// FormatDigestRef formats an algorithm and lowercase hex digest as "<alg>:<hex>".
func FormatDigestRef(alg, hexDigest string) (string, error) {
	normAlg, normHex, err := normalizeHexDigest(alg, hexDigest)
	if err != nil {
		return "", err
	}
	return normAlg + ":" + normHex, nil
}

// ParseDigestRef parses a strict lowercase "<alg>:<hex>" digest reference and
// returns the normalized algorithm, lowercase hex string, and decoded bytes.
func ParseDigestRef(ref string) (alg string, hexDigest string, raw []byte, err error) {
	if err := validateCleanText("digest_ref", ref, MaxNameBytes, false); err != nil {
		return "", "", nil, err
	}
	parts := strings.Split(ref, ":")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", nil, wrapInvalid("digest_ref %q must have format <alg>:<hex>", ref)
	}
	normAlg := normalizeAlgName(parts[0])
	wantLen, known := expectedHexLenForAlg(normAlg)
	if !known {
		return "", "", nil, wrapUnsupported("unsupported digest algorithm %q", parts[0])
	}
	if err := validateLowerHex("digest_ref", parts[1], wantLen); err != nil {
		return "", "", nil, err
	}
	rawBytes, err := hex.DecodeString(parts[1])
	if err != nil {
		return "", "", nil, wrapInvalid("digest_ref invalid hex: %v", err)
	}
	return normAlg, parts[1], rawBytes, nil
}

func validateDigestMap(name string, digests map[string]string, requireSHA256 bool) error {
	if len(digests) == 0 {
		return wrapMissing("%s digest map must not be empty", name)
	}
	seenSHA256 := false
	for k, v := range digests {
		if err := validateCleanText(name+".digest.alg", k, 64, false); err != nil {
			return err
		}
		normAlg := normalizeAlgName(k)
		if normAlg == "sha256" {
			if err := speculum.ValidateSHA256(v); err != nil {
				return wrapInvalid("%s sha256 digest: %v", name, err)
			}
			seenSHA256 = true
			continue
		}
		if wantLen, known := expectedHexLenForAlg(normAlg); known {
			if err := validateLowerHex(name+".digest."+normAlg, v, wantLen); err != nil {
				return err
			}
		} else if err := validateCleanText(name+".digest."+k, v, 512, false); err != nil {
			return err
		}
	}
	if requireSHA256 && !seenSHA256 {
		return wrapMissing("%s must include a sha256 digest", name)
	}
	return nil
}
