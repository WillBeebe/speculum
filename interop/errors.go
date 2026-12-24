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
	"unicode/utf8"

	"github.com/WillBeebe/speculum"
	interopfari "github.com/WillBeebe/speculum/internal/fari5wave4/interop"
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

func fromInteropErr(kind, msg string) error {
	switch kind {
	case "missing":
		return wrapMissing("%s", msg)
	case "unsupported":
		return wrapUnsupported("%s", msg)
	case "digest_mismatch":
		return wrapDigestMismatch("%s", msg)
	case "malformed_json":
		return wrapMalformedJSON("%s", msg)
	case "signature_invalid":
		return wrapSignatureInvalid("%s", msg)
	default:
		return wrapInvalid("%s", msg)
	}
}

func checkInteropResult(ctx string, res interopfari.InteropErr, err error) error {
	if err != nil {
		return wrapInvalid("%s: %v", ctx, err)
	}
	if !res.Ok {
		return fromInteropErr(res.Kind, res.Message)
	}
	return nil
}

func checkKVResult(ctx string, r interopfari.KVParseResult, err error) (interopfari.KVParseResult, error) {
	return r, checkInteropResult(ctx, interopfari.InteropErr{Ok: r.Ok, Kind: r.Kind, Message: r.Message}, err)
}

func mapToFariKV(m map[string]string) ([]interopfari.KVItem, bool) {
	if len(m) == 0 {
		return nil, true
	}
	keys := sortedMapKeys(m)
	out := make([]interopfari.KVItem, len(keys))
	ok := true
	for i, k := range keys {
		v := m[k]
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			ok = false
		}
		out[i] = interopfari.KVItem{Key: k, Value: v}
	}
	return out, ok
}

func fariKVToMap(items []interopfari.KVItem) map[string]string {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]string, len(items))
	for _, it := range items {
		m[it.Key] = it.Value
	}
	return m
}

func validateCleanText(name, val string, maxLen int, allowEmpty bool) error {
	res, err := interopfari.TryValidateCleanText(name, val, uint64(maxLen), allowEmpty, utf8.ValidString(val))
	if err != nil {
		return wrapInvalid("%s: %v", name, err)
	}
	if !res.Ok {
		return fromInteropErr(res.Kind, res.Message)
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
	res, err := interopfari.TryValidateLowerHex(name, val, uint64(wantLen))
	if err != nil {
		return wrapInvalid("%s: %v", name, err)
	}
	if !res.Ok {
		return fromInteropErr(res.Kind, res.Message)
	}
	return nil
}

// normalizeHexDigest validates a hex digest for a known hash algorithm and
// returns its canonical lowercase hex representation.
func normalizeHexDigest(alg, val string) (string, string, error) {
	res, err := interopfari.TryNormalizeHexDigest(alg, val)
	if err != nil {
		return "", "", wrapInvalid("digest: %v", err)
	}
	if !res.Ok {
		return "", "", fromInteropErr(res.Kind, res.Message)
	}
	return res.Alg, res.HexVal, nil
}

func normalizeAlgName(alg string) string {
	s, err := interopfari.TryNormalizeAlgName(alg)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(alg))
	}
	return s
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
	res, ferr := interopfari.TryParseDigestRef(ref, utf8.ValidString(ref))
	if ferr != nil {
		return "", "", nil, wrapInvalid("digest_ref: %v", ferr)
	}
	if !res.Ok {
		return "", "", nil, fromInteropErr(res.Kind, res.Message)
	}
	rawBytes, err := hex.DecodeString(res.HexVal)
	if err != nil {
		return "", "", nil, wrapInvalid("digest_ref invalid hex: %v", err)
	}
	return res.Alg, res.HexVal, rawBytes, nil
}

func validateDigestMap(name string, digests map[string]string, requireSHA256 bool) error {
	items, utf8OK := mapToFariKV(digests)
	res, err := interopfari.TryValidateDigestMap(name, items, requireSHA256, utf8OK)
	if err != nil {
		return wrapInvalid("%s: %v", name, err)
	}
	if !res.Ok {
		return fromInteropErr(res.Kind, res.Message)
	}
	return nil
}
