package capsule

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum"
	"github.com/WillBeebe/speculum/farifile"
)

var deterministicZipEpoch = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

// ComputeTreeSHA256 computes the canonical manifest.tree_sha256 over entries
// (sorted ascending by Path) using domain "speculum/capsule-tree/v1\x00" and
// state tokens "present" | "redacted" | "encrypted:<encrypted_sha256>".
func ComputeTreeSHA256(entries []CapsuleEntry) string {
	sorted := append([]CapsuleEntry(nil), entries...)
	slices.SortFunc(sorted, func(a, b CapsuleEntry) int {
		return strings.Compare(a.Path, b.Path)
	})
	lines := make([]string, 0, len(sorted))
	for _, e := range sorted {
		lines = append(lines, fmt.Sprintf("%s:%s:%d:%s", e.Path, e.SHA256, e.Size, entryStateToken(e)))
	}
	sum := sha256.Sum256([]byte(TreeDomain + strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func entryStateToken(e CapsuleEntry) string {
	switch {
	case e.Redacted:
		return "redacted"
	case e.Encrypted:
		return "encrypted:" + e.EncryptedSHA256
	default:
		return "present"
	}
}

// writeDeterministicZIP encodes files using zip.Store (method 0), sorted clean
// POSIX paths, fixed 1980-01-01T00:00:00Z timestamps, and mode 0644.
func writeDeterministicZIP(files map[string][]byte) ([]byte, error) {
	if len(files) == 0 || len(files) > MaxEntries {
		return nil, fmt.Errorf("%w: zip entry count %d outside [1, %d]", ErrCapsuleInvalid, len(files), MaxEntries)
	}
	names := make([]string, 0, len(files))
	var total int64
	for name, data := range files {
		if err := ValidateRelPath(name); err != nil {
			return nil, err
		}
		if int64(len(data)) > MaxEntryBytes {
			return nil, fmt.Errorf("%w: entry %q exceeds max entry size %d", ErrCapsuleInvalid, name, MaxEntryBytes)
		}
		total += int64(len(data))
		if total > MaxTotalBytes {
			return nil, fmt.Errorf("%w: total uncompressed bytes %d exceeds max %d", ErrCapsuleInvalid, total, MaxTotalBytes)
		}
		names = append(names, name)
	}
	slices.Sort(names)

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		hdr := &zip.FileHeader{
			Name:     name,
			Method:   zip.Store,
			Modified: deterministicZipEpoch,
			NonUTF8:  false,
		}
		hdr.SetMode(0o644)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			return nil, fmt.Errorf("%w: create zip entry %q: %v", ErrCapsuleInvalid, name, err)
		}
		if _, err := w.Write(files[name]); err != nil {
			return nil, fmt.Errorf("%w: write zip entry %q: %v", ErrCapsuleInvalid, name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("%w: finalize zip: %v", ErrCapsuleInvalid, err)
	}
	return buf.Bytes(), nil
}

// readCapsuleZIP parses a .speculum ZIP archive enforcing all path, symlink,
// duplicate, entry count, per-entry size, and total uncompressed byte bounds.
func readCapsuleZIP(raw []byte) (map[string][]byte, error) {
	if len(raw) == 0 || len(raw) > MaxTotalBytes {
		return nil, fmt.Errorf("%w: capsule size %d outside [1, %d]", ErrCapsuleInvalid, len(raw), MaxTotalBytes)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("%w: open zip: %v", ErrCapsuleInvalid, err)
	}
	if len(zr.File) == 0 || len(zr.File) > MaxEntries {
		return nil, fmt.Errorf("%w: zip entry count %d outside [1, %d]", ErrCapsuleInvalid, len(zr.File), MaxEntries)
	}
	out := make(map[string][]byte, len(zr.File))
	var total int64
	for _, f := range zr.File {
		if f.NonUTF8 {
			return nil, fmt.Errorf("%w: non-utf8 zip entry %q", ErrCapsuleInvalid, f.Name)
		}
		if err := ValidateRelPath(f.Name); err != nil {
			return nil, err
		}
		if f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/") {
			return nil, fmt.Errorf("%w: unexpected directory entry %q", ErrCapsuleInvalid, f.Name)
		}
		if !f.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: non-regular zip entry %q", ErrCapsuleInvalid, f.Name)
		}
		if _, dup := out[f.Name]; dup {
			return nil, fmt.Errorf("%w: duplicate zip entry %q", ErrCapsuleInvalid, f.Name)
		}
		if f.UncompressedSize64 > MaxEntryBytes {
			return nil, fmt.Errorf("%w: entry %q exceeds max entry size", ErrCapsuleInvalid, f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%w: open zip entry %q: %v", ErrCapsuleInvalid, f.Name, err)
		}
		data, err := io.ReadAll(io.LimitReader(rc, MaxEntryBytes+1))
		closeErr := rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%w: read zip entry %q: %v", ErrCapsuleInvalid, f.Name, err)
		}
		if closeErr != nil {
			return nil, fmt.Errorf("%w: close zip entry %q: %v", ErrCapsuleInvalid, f.Name, closeErr)
		}
		if int64(len(data)) > MaxEntryBytes || uint64(len(data)) != f.UncompressedSize64 {
			return nil, fmt.Errorf("%w: entry %q size mismatch", ErrCapsuleTampered, f.Name)
		}
		total += int64(len(data))
		if total > MaxTotalBytes {
			return nil, fmt.Errorf("%w: capsule total uncompressed bytes exceeds %d", ErrCapsuleInvalid, MaxTotalBytes)
		}
		out[f.Name] = data
	}
	return out, nil
}

// ValidateRelPath rejects empty, absolute, backslash, NUL, noncanonical, or
// traversal ("..") capsule ZIP entry paths.
func ValidateRelPath(p string) error {
	if p == "" || p == "." || p == ".." {
		return fmt.Errorf("%w: invalid capsule path %q", ErrCapsuleInvalid, p)
	}
	if !utf8.ValidString(p) || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") || strings.ContainsRune(p, 0) {
		return fmt.Errorf("%w: invalid capsule path %q", ErrCapsuleInvalid, p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("%w: noncanonical capsule path %q", ErrCapsuleInvalid, p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: invalid path segment in %q", ErrCapsuleInvalid, p)
		}
	}
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func decodeStrictJSON(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: invalid UTF-8 JSON", ErrCapsuleInvalid)
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return fmt.Errorf("%w: %v", ErrCapsuleInvalid, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: decode JSON: %v", ErrCapsuleInvalid, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("%w: trailing JSON tokens", ErrCapsuleInvalid)
	}
	return nil
}

func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := checkJSONTokenNoDup(dec, 0); err != nil {
		return err
	}
	if tok, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing token %v", tok)
	}
	return nil
}

func checkJSONTokenNoDup(dec *json.Decoder, depth int) error {
	const maxDepth = 64
	if depth > maxDepth {
		return errors.New("JSON nesting depth exceeds limit")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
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
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("expected string JSON key")
			}
			lower := strings.ToLower(key)
			if prev, dup := seen[lower]; dup {
				return fmt.Errorf("duplicate JSON key %q (conflicts with %q)", key, prev)
			}
			seen[lower] = key
			if err := checkJSONTokenNoDup(dec, depth+1); err != nil {
				return err
			}
		}
		if end, err := dec.Token(); err != nil || end != json.Delim('}') {
			return errors.New("unclosed JSON object")
		}
	case '[':
		for dec.More() {
			if err := checkJSONTokenNoDup(dec, depth+1); err != nil {
				return err
			}
		}
		if end, err := dec.Token(); err != nil || end != json.Delim(']') {
			return errors.New("unclosed JSON array")
		}
	}
	return nil
}

func validateTextField(name, val string, maxLen int, allowEmpty bool) error {
	if val == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("%w: %s is required", ErrCapsuleInvalid, name)
	}
	if len(val) > maxLen {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrCapsuleInvalid, name, maxLen)
	}
	if !utf8.ValidString(val) || strings.TrimSpace(val) != val {
		return fmt.Errorf("%w: %s must be valid trimmed UTF-8", ErrCapsuleInvalid, name)
	}
	for _, r := range val {
		if r == 0 || unicode.IsControl(r) {
			return fmt.Errorf("%w: %s contains control characters", ErrCapsuleInvalid, name)
		}
	}
	return nil
}

func validateRetentionPolicy(r *farifile.RetentionPolicy, createdAt time.Time) error {
	if r == nil {
		return nil
	}
	switch r.Mode {
	case farifile.RetentionEphemeral, farifile.RetentionStandard, farifile.RetentionArchival, farifile.RetentionPinned:
	default:
		return fmt.Errorf("%w: invalid retention mode %q", ErrCapsuleInvalid, r.Mode)
	}
	var minT, maxT time.Time
	var err error
	if r.MinRetainUntilUTC != "" {
		if minT, err = speculum.ParseTimestampUTC(r.MinRetainUntilUTC); err != nil {
			return fmt.Errorf("%w: retention min_retain_until_utc: %v", ErrCapsuleInvalid, err)
		}
	}
	if r.MaxRetainUntilUTC != "" {
		if maxT, err = speculum.ParseTimestampUTC(r.MaxRetainUntilUTC); err != nil {
			return fmt.Errorf("%w: retention max_retain_until_utc: %v", ErrCapsuleInvalid, err)
		}
		if maxT.Before(createdAt) {
			return fmt.Errorf("%w: retention max_retain_until_utc precedes created_at_utc", ErrCapsuleInvalid)
		}
	}
	if !minT.IsZero() && !maxT.IsZero() && minT.After(maxT) {
		return fmt.Errorf("%w: retention min_retain_until_utc exceeds max_retain_until_utc", ErrCapsuleInvalid)
	}
	return nil
}

func publicEqual(a, b nex.Public) bool {
	return len(a.Signing) == len(b.Signing) &&
		len(a.Encryption) == len(b.Encryption) &&
		bytes.Equal(a.Signing, b.Signing) &&
		bytes.Equal(a.Encryption, b.Encryption)
}

// ReadFileSafe reads a local regular file (rejecting symlinks, directories,
// FIFOs, TOCTOU inode swaps, and files exceeding maxBytes).
func ReadFileSafe(filePath string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(filePath) == "" {
		return nil, fmt.Errorf("%w: file path is required", ErrCapsuleInvalid)
	}
	if maxBytes <= 0 {
		maxBytes = MaxTotalBytes
	}
	linfo, err := os.Lstat(filePath)
	if err != nil {
		return nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: refusing symlink %s", ErrCapsuleInvalid, filePath)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrCapsuleInvalid, filePath)
	}
	if linfo.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrCapsuleInvalid, filePath, maxBytes)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: file changed concurrently during open: %s", ErrCapsuleInvalid, filePath)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", ErrCapsuleInvalid, filePath, maxBytes)
	}
	return data, nil
}

// WriteFileSafe atomically publishes data to outPath via temp file + fsync +
// link/rename, rejecting symlinks and refusing overwrite unless force is true.
// Visibility invariant: outPath either does not exist or contains complete data.
func WriteFileSafe(outPath string, data []byte, perm os.FileMode, force bool) error {
	if strings.TrimSpace(outPath) == "" {
		return fmt.Errorf("%w: output path is required", ErrCapsuleInvalid)
	}
	if info, err := os.Lstat(outPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing to write through symlink %s", ErrCapsuleInvalid, outPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", ErrCapsuleInvalid, outPath)
		}
		if !force {
			return fmt.Errorf("%w: %s", ErrFileExists, outPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(outPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp, err := os.CreateTemp(dir, ".speculum-capsule-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if !force {
		if err := os.Link(tmpPath, outPath); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%w: %s", ErrFileExists, outPath)
			}
			return err
		}
		_ = os.Remove(tmpPath)
		cleanup = false
		return nil
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
