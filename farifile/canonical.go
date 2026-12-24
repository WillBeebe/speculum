package farifile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
	corequorumfari "github.com/WillBeebe/speculum/internal/fari5wave4/corequorum"
)

// CanonicalizeFari converts a UTF-8 .fari text document into its canonical
// representation and returns the canonical bytes along with its lowercase hex
// SHA-256 digest.
//
// Rules:
//  1. Reject invalid UTF-8 or any NUL (0x00) byte.
//  2. Strip an optional leading UTF-8 BOM (0xEF 0xBB 0xBF).
//  3. Normalize CRLF (\r\n) and bare CR (\r) to LF (\n).
//  4. If non-empty and not ending with '\n', append a single '\n'.
//  5. Compute lowercase hex SHA-256 over the canonical bytes.
func CanonicalizeFari(src []byte) ([]byte, string, error) {
	if len(src) > MaxFileBytes {
		return nil, "", fmt.Errorf("%w: .fari exceeds max size %d bytes", ErrInvalidFormat, MaxFileBytes)
	}
	if !utf8.Valid(src) {
		return nil, "", fmt.Errorf("%w: .fari contains invalid UTF-8", ErrInvalidFormat)
	}
	if bytes.IndexByte(src, 0x00) >= 0 {
		return nil, "", fmt.Errorf("%w: .fari contains NUL byte", ErrInvalidFormat)
	}
	trimmed := src
	if bytes.HasPrefix(trimmed, []byte{0xef, 0xbb, 0xbf}) {
		trimmed = trimmed[3:]
	}
	out := make([]byte, 0, len(trimmed)+1)
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == '\r' {
			if i+1 < len(trimmed) && trimmed[i+1] == '\n' {
				i++
			}
			out = append(out, '\n')
			continue
		}
		out = append(out, trimmed[i])
	}
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	if len(out) > MaxFileBytes {
		return nil, "", fmt.Errorf("%w: canonical .fari exceeds max size %d bytes", ErrInvalidFormat, MaxFileBytes)
	}
	sum := sha256.Sum256(out)
	return out, hex.EncodeToString(sum[:]), nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func validateHexDigest(name, s string, wantLen int) error {
	if ok, err := corequorumfari.TryIsValidHexDigest(s, uint64(wantLen)); err == nil && ok {
		return nil
	}
	return fmt.Errorf("%w: %s must be %d lowercase hex characters", ErrInvalidFormat, name, wantLen)
}

func validateSHA256Hex(name, s string) error {
	return validateHexDigest(name, s, 64)
}

func validatePublicKey(pub nex.Public) error {
	if len(pub.Signing) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid ed25519 public key length %d", ErrInvalidFormat, len(pub.Signing))
	}
	if allZeroBytes(pub.Signing) {
		return fmt.Errorf("%w: ed25519 public key is all zeros", ErrInvalidFormat)
	}
	if err := pub.Validate(); err != nil {
		return fmt.Errorf("%w: invalid nexum public key: %v", ErrInvalidFormat, err)
	}
	return nil
}

func validateIdentity(id nex.Identity) (nex.Public, error) {
	if len(id.Signing) != ed25519.PrivateKeySize {
		return nex.Public{}, fmt.Errorf("%w: invalid ed25519 private key length %d", ErrInvalidFormat, len(id.Signing))
	}
	pub, err := id.Public()
	if err != nil {
		return nex.Public{}, fmt.Errorf("%w: derive public key: %v", ErrInvalidFormat, err)
	}
	if err := validatePublicKey(pub); err != nil {
		return nex.Public{}, err
	}
	return pub, nil
}

func allZeroBytes(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}

func validateContentKind(kind string) error {
	if ok, err := corequorumfari.TryIsValidFarifileContentKind(kind); err == nil && ok {
		return nil
	}
	return fmt.Errorf("%w: unsupported content_kind %q", ErrInvalidFormat, kind)
}

func formatUTC(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func parseStrictUTC(name, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, fmt.Errorf("%w: %s is required", ErrInvalidFormat, name)
	}
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, fmt.Errorf("%w: %s must end with UTC 'Z'", ErrInvalidFormat, name)
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: invalid %s: %v", ErrInvalidFormat, name, err)
	}
	if t.UTC().Format(time.RFC3339Nano) != s {
		return time.Time{}, fmt.Errorf("%w: %s is not canonical RFC3339Nano UTC", ErrInvalidFormat, name)
	}
	return t.UTC(), nil
}

func validateRetention(ret *RetentionPolicy, createdAt time.Time, expiresAt *time.Time) error {
	if ret == nil {
		return nil
	}
	var minS, minNS, maxS, maxNS, expS, expNS int64
	var hasMin, hasMax, hasExp bool
	if ret.MinRetainUntilUTC != "" {
		t, err := parseStrictUTC("min_retain_until_utc", ret.MinRetainUntilUTC)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrRetentionViolation, err)
		}
		minS, minNS, hasMin = t.Unix(), int64(t.Nanosecond()), true
	}
	if ret.MaxRetainUntilUTC != "" {
		t, err := parseStrictUTC("max_retain_until_utc", ret.MaxRetainUntilUTC)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrRetentionViolation, err)
		}
		maxS, maxNS, hasMax = t.Unix(), int64(t.Nanosecond()), true
	}
	if expiresAt != nil {
		expS, expNS, hasExp = expiresAt.UTC().Unix(), int64(expiresAt.UTC().Nanosecond()), true
	}
	cr := createdAt.UTC()
	res, err := corequorumfari.TryValidateRetentionPolicyCore(ret.Mode, hasMin, minS, minNS, hasMax, maxS, maxNS, cr.Unix(), int64(cr.Nanosecond()), ret.DeleteAfterExpiry, hasExp, expS, expNS)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrRetentionViolation, err)
	}
	if !res.Ok {
		return fmt.Errorf("%w: %s", ErrRetentionViolation, res.Message)
	}
	return nil
}

func retentionEqual(a, b *RetentionPolicy) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func cloneRetention(r *RetentionPolicy) *RetentionPolicy {
	if r == nil {
		return nil
	}
	cp := *r
	return &cp
}

func validateOptionalMetaText(field, s string, maxLen int) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: %s must be valid UTF-8", ErrInvalidFormat, field)
	}
	res, err := corequorumfari.TryValidateText1024(field, s, uint64(maxLen), true, true, true)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrInvalidFormat, field, err)
	}
	if !res.Ok {
		return fmt.Errorf("%w: %s", ErrInvalidFormat, res.Message)
	}
	return nil
}

func validateLabels(labels map[string]string) error {
	if len(labels) > MaxLabels {
		return fmt.Errorf("%w: labels count %d exceeds max %d", ErrInvalidFormat, len(labels), MaxLabels)
	}
	for k, v := range labels {
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return fmt.Errorf("%w: label key/value must be valid UTF-8", ErrInvalidFormat)
		}
		rk, err := corequorumfari.TryValidateText1024("label key", k, MaxLabelKeyBytes, false, true, true)
		if err != nil || !rk.Ok {
			return fmt.Errorf("%w: invalid label key %q", ErrInvalidFormat, k)
		}
		rv, err := corequorumfari.TryValidateText1024("label value", v, MaxLabelValueBytes, true, false, true)
		if err != nil || !rv.Ok {
			return fmt.Errorf("%w: invalid label value for key %q", ErrInvalidFormat, k)
		}
	}
	return nil
}

func cloneLabels(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// decodeStrictCanonicalJSON decodes data strictly (rejecting duplicate or
// case-variant object keys, unknown fields, and trailing tokens) and verifies
// that encoding/json.Marshal(dst) reproduces data byte-for-byte.
func decodeStrictCanonicalJSON(data []byte, dst any) error {
	if len(data) == 0 {
		return fmt.Errorf("%w: empty JSON header", ErrInvalidFormat)
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: decode JSON: %v", ErrInvalidFormat, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("%w: trailing data after JSON object", ErrInvalidFormat)
	}
	canon, err := json.Marshal(dst)
	if err != nil {
		return fmt.Errorf("%w: marshal canonical JSON: %v", ErrInvalidFormat, err)
	}
	if !bytes.Equal(data, canon) {
		return fmt.Errorf("%w: JSON header is not canonical compact encoding", ErrInvalidFormat)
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
		return fmt.Errorf("%w: trailing token in JSON", ErrInvalidFormat)
	}
	return nil
}

func walkJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: invalid JSON token: %v", ErrInvalidFormat, err)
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
				return fmt.Errorf("%w: invalid JSON key token: %v", ErrInvalidFormat, err)
			}
			key, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("%w: non-string JSON key", ErrInvalidFormat)
			}
			lower := strings.ToLower(key)
			if prev, dup := seen[lower]; dup {
				return fmt.Errorf("%w: duplicate or case-variant JSON key %q (conflicts with %q)", ErrInvalidFormat, key, prev)
			}
			seen[lower] = key
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("%w: unclosed JSON object: %v", ErrInvalidFormat, err)
		}
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("%w: unclosed JSON array: %v", ErrInvalidFormat, err)
		}
	}
	return nil
}
