package farifile_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum/farifile"
)

// deterministicIdentity builds a reproducible Nexum identity from 32-byte
// Ed25519 seed and 32-byte X25519 private key bytes.
func deterministicIdentity(t *testing.T, edSeedByte, x25519Base byte) (nex.Identity, nex.Public) {
	t.Helper()
	var edSeed [32]byte
	var xPriv [32]byte
	for i := 0; i < 32; i++ {
		edSeed[i] = edSeedByte + byte(i)
		xPriv[i] = x25519Base + byte(i)
	}
	// RFC 7748 clamping for deterministic X25519 vector keys.
	xPriv[0] &= 248
	xPriv[31] &= 127
	xPriv[31] |= 64

	edKey := ed25519.NewKeyFromSeed(edSeed[:])
	xKey, err := ecdh.X25519().NewPrivateKey(xPriv[:])
	if err != nil {
		t.Fatalf("new X25519 key: %v", err)
	}
	id := nex.Identity{
		Signing:    []byte(edKey),
		Encryption: xKey.Bytes(),
	}
	pub, err := id.Public()
	if err != nil {
		t.Fatalf("derive public: %v", err)
	}
	return id, pub
}

// deterministicReader yields a repeatable byte stream for golden vector tests.
type deterministicReader struct {
	state uint64
}

func newDeterministicReader(seed uint64) *deterministicReader {
	return &deterministicReader{state: seed}
}

func (r *deterministicReader) Read(p []byte) (int, error) {
	for i := range p {
		// SplitMix64 step for deterministic non-degenerate entropy.
		r.state += 0x9e3779b97f4a7c15
		z := r.state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		p[i] = byte(z ^ (z >> 31))
	}
	return len(p), nil
}

func TestVectorV1CanonicalFari(t *testing.T) {
	raw := []byte("\xef\xbb\xbffari 1\r\na <say> \"hello\"\r\n")
	wantCanon := []byte("fari 1\na <say> \"hello\"\n")
	const wantSHA = "0436d91aa10a7bb9471e6b06dce098f05792546fade227aea0745cdf007cd53d"

	canon, sha, err := farifile.CanonicalizeFari(raw)
	if err != nil {
		t.Fatalf("CanonicalizeFari: %v", err)
	}
	if !bytes.Equal(canon, wantCanon) {
		t.Fatalf("canon = %q, want %q", canon, wantCanon)
	}
	if len(canon) != 23 {
		t.Fatalf("len(canon) = %d, want 23", len(canon))
	}
	if sha != wantSHA {
		t.Fatalf("sha256 = %s, want %s", sha, wantSHA)
	}

	// Bare CR and missing trailing LF must normalize identically.
	canon2, sha2, err := farifile.CanonicalizeFari([]byte("fari 1\ra <say> \"hello\""))
	if err != nil {
		t.Fatalf("CanonicalizeFari bare CR: %v", err)
	}
	if !bytes.Equal(canon2, wantCanon) || sha2 != wantSHA {
		t.Fatalf("bare CR normalization mismatch: %q %s", canon2, sha2)
	}

	// Inspect .fari.
	info, err := farifile.Inspect(raw)
	if err != nil {
		t.Fatalf("Inspect(.fari): %v", err)
	}
	if info.Format != "fari" || info.Schema != farifile.TextSchema || info.ContentSHA256 != wantSHA || info.ContentSize != 23 {
		t.Fatalf("unexpected Inspect(.fari): %+v", info)
	}

	// Negative: invalid UTF-8 and NUL byte.
	if _, _, err := farifile.CanonicalizeFari([]byte{0xff, 0xfe}); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("invalid UTF-8 err = %v, want ErrInvalidFormat", err)
	}
	if _, _, err := farifile.CanonicalizeFari([]byte("fari 1\x00\n")); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("NUL byte err = %v, want ErrInvalidFormat", err)
	}
}

func TestVectorV2FaribAndTamper(t *testing.T) {
	v1 := []byte("fari 1\na <say> \"hello\"\n")
	bf := farifile.BinaryFile{
		Flags:         farifile.FlagFaribHasUTF8,
		CreatedUnixNs: 1797724800000000000, // 2026-12-20T00:00:00Z
		Metadata: farifile.Metadata{
			Schema:      farifile.BinarySchema,
			ContentType: "text/vnd.fari",
		},
		Frames: []farifile.Frame{
			{
				Kind:    farifile.FrameFariUTF8,
				Flags:   0,
				Payload: v1,
			},
		},
	}

	wire1, err := farifile.EncodeBinary(bf)
	if err != nil {
		t.Fatalf("EncodeBinary: %v", err)
	}
	wire2, err := farifile.EncodeBinary(bf)
	if err != nil {
		t.Fatalf("EncodeBinary repeat: %v", err)
	}
	if !bytes.Equal(wire1, wire2) {
		t.Fatalf("EncodeBinary is not deterministic")
	}
	if string(wire1[:8]) != farifile.MagicFarib {
		t.Fatalf("magic = %x, want %x", wire1[:8], farifile.MagicFarib)
	}
	if got := binary.BigEndian.Uint64(wire1[24:32]); got != 23 {
		t.Fatalf("uncompressed_total_len = %d, want 23", got)
	}
	// Cross-repo byte-for-byte parity golden vector V2 against fari/wire/file.
	const wantV2SHA = "610a61922baeef7ef7dc81e8e1abf47a2ee3825732f30ccb70c386b8140e0276"
	const wantV2Footer = "15eb875e55c919cac82646a92728aaf5d897098bfc695fcd9c86a6c89b8a1835"
	v2Sum := sha256.Sum256(wire1)
	if len(wire1) != 190 || hex.EncodeToString(v2Sum[:]) != wantV2SHA {
		t.Fatalf("V2 golden parity mismatch: len=%d sha256=%x, want len=190 sha256=%s", len(wire1), v2Sum, wantV2SHA)
	}

	decoded, err := farifile.DecodeBinary(wire1)
	if err != nil {
		t.Fatalf("DecodeBinary: %v", err)
	}
	if decoded.FooterSHA256 != wantV2Footer {
		t.Fatalf("V2 footer = %s, want %s", decoded.FooterSHA256, wantV2Footer)
	}
	if decoded.Flags != farifile.FlagFaribHasUTF8 || decoded.CreatedUnixNs != 1797724800000000000 {
		t.Fatalf("decoded header mismatch: %+v", decoded)
	}
	if len(decoded.Frames) != 1 || !bytes.Equal(decoded.Frames[0].Payload, v1) {
		t.Fatalf("decoded frames mismatch: %+v", decoded.Frames)
	}

	// Default empty Metadata.Schema -> BinarySchema produces byte-identical wire.
	bfDefault := bf
	bfDefault.Metadata.Schema = ""
	wireDefault, err := farifile.EncodeBinary(bfDefault)
	if err != nil {
		t.Fatalf("EncodeBinary default schema: %v", err)
	}
	if !bytes.Equal(wire1, wireDefault) {
		t.Fatalf("default schema did not match explicit BinarySchema")
	}

	// Inspect .farib (V2 carries ContentType="text/vnd.fari", which Inspect surfaces as ContentKind).
	info, err := farifile.Inspect(wire1)
	if err != nil {
		t.Fatalf("Inspect(.farib): %v", err)
	}
	if info.Format != "farib" || info.Schema != farifile.BinarySchema || info.ContentKind != "text/vnd.fari" || info.ContentSize != 23 || info.CreatedAtUTC != "2026-12-20T00:00:00Z" {
		t.Fatalf("unexpected Inspect(.farib): %+v", info)
	}

	// 1-bit flip at every byte position MUST fail.
	for i := range wire1 {
		mut := append([]byte(nil), wire1...)
		mut[i] ^= 0x01
		if _, err := farifile.DecodeBinary(mut); err == nil {
			t.Fatalf("DecodeBinary accepted 1-bit flip at byte %d", i)
		}
	}

	// Reserved flag bit with recomputed footer MUST fail ErrInvalidFormat.
	badFlags := append([]byte(nil), wire1...)
	binary.BigEndian.PutUint16(badFlags[8:10], 0x0004)
	recomputeFooter(badFlags)
	if _, err := farifile.DecodeBinary(badFlags); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("reserved flags err = %v, want ErrInvalidFormat", err)
	}

	// Frame payload tamper with recomputed footer MUST fail ErrTampered.
	tamperedPayload := append([]byte(nil), wire1...)
	tamperedPayload[len(tamperedPayload)-33] ^= 0x01
	recomputeFooter(tamperedPayload)
	if _, err := farifile.DecodeBinary(tamperedPayload); !errors.Is(err, farifile.ErrTampered) {
		t.Fatalf("frame payload tamper err = %v, want ErrTampered", err)
	}

	// Trailing garbage before footer with recomputed footer MUST fail ErrInvalidFormat.
	body := append([]byte(nil), wire1[:len(wire1)-32]...)
	body = append(body, 0x42)
	sum := sha256.Sum256(body)
	trailing := append(body, sum[:]...)
	if _, err := farifile.DecodeBinary(trailing); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("trailing bytes err = %v, want ErrInvalidFormat", err)
	}
}

func TestVectorV3FarisSignedAndDetached(t *testing.T) {
	v1 := []byte("fari 1\na <say> \"hello\"\n")
	senderID, senderPub := deterministicIdentity(t, 0x01, 0x41)
	_, otherPub := deterministicIdentity(t, 0x80, 0x90)

	created := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

	opts := farifile.SignOptions{
		ContentKind:  farifile.ContentKindFari,
		CreatedAtUTC: created,
		ExpiresAtUTC: expires,
		Retention: &farifile.RetentionPolicy{
			Mode:              farifile.RetentionStandard,
			DeleteAfterExpiry: true,
		},
	}

	wire1, err := farifile.Sign(senderID, v1, opts)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	wire2, err := farifile.Sign(senderID, v1, opts)
	if err != nil {
		t.Fatalf("Sign repeat: %v", err)
	}
	if !bytes.Equal(wire1, wire2) {
		t.Fatalf("Sign is not deterministic")
	}
	// Cross-repo byte-for-byte parity golden vector V3 against fari/wire/file.
	const wantV3SHA = "5096811414ba96eddd83ef78cb7cac240ed2d3832a959feb324abe1dd4d5c526"
	const wantV3Footer = "0779f00cb46ca8b6874b62140b244abc681d69e53898006c8b90d39441961f99"
	v3Sum := sha256.Sum256(wire1)
	if len(wire1) != 751 || hex.EncodeToString(v3Sum[:]) != wantV3SHA {
		t.Fatalf("V3 golden parity mismatch: len=%d sha256=%x, want len=751 sha256=%s", len(wire1), v3Sum, wantV3SHA)
	}

	// Verify at 12:00:00Z passes.
	sf, err := farifile.VerifySigned(wire1, senderPub, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	if sf.FooterSHA256 != wantV3Footer {
		t.Fatalf("V3 footer = %s, want %s", sf.FooterSHA256, wantV3Footer)
	}
	if !bytes.Equal(sf.Payload, v1) || sf.Header.SignerID != senderPub.ID() {
		t.Fatalf("unexpected SignedFile: %+v", sf)
	}

	// Verify 1ns before expiry passes.
	if _, err := farifile.VerifySigned(wire1, senderPub, expires.Add(-time.Nanosecond)); err != nil {
		t.Fatalf("VerifySigned 1ns before expiry failed: %v", err)
	}

	// Verify at exact expiry boundary fails ErrExpired.
	if _, err := farifile.VerifySigned(wire1, senderPub, expires); !errors.Is(err, farifile.ErrExpired) {
		t.Fatalf("VerifySigned at exact expiry err = %v, want ErrExpired", err)
	}

	// Wrong pinned key fails ErrSignatureInvalid.
	if _, err := farifile.VerifySigned(wire1, otherPub, time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)); !errors.Is(err, farifile.ErrSignatureInvalid) {
		t.Fatalf("wrong pinned key err = %v, want ErrSignatureInvalid", err)
	}

	// Inspect .faris.
	info, err := farifile.Inspect(wire1)
	if err != nil {
		t.Fatalf("Inspect(.faris): %v", err)
	}
	if info.Format != "faris" || info.Schema != farifile.SignedSchema || info.SignerID != senderPub.ID() || info.ExpiresAtUTC != "2026-12-21T00:00:00Z" {
		t.Fatalf("unexpected Inspect(.faris): %+v", info)
	}

	// 1-bit flip across key regions MUST fail.
	for _, idx := range []int{0, 8, 10, 14, 24, len(wire1) - 100, len(wire1) - 64, len(wire1) - 1} {
		mut := append([]byte(nil), wire1...)
		mut[idx] ^= 0x01
		if _, err := farifile.VerifySigned(mut, senderPub, created.Add(time.Hour)); err == nil {
			t.Fatalf("VerifySigned accepted 1-bit flip at offset %d", idx)
		}
	}

	// Signature flip with recomputed footer -> ErrSignatureInvalid.
	sigTamper := append([]byte(nil), wire1...)
	sigTamper[len(sigTamper)-33] ^= 0x80
	recomputeFooter(sigTamper)
	if _, err := farifile.VerifySigned(sigTamper, senderPub, created.Add(time.Hour)); !errors.Is(err, farifile.ErrSignatureInvalid) {
		t.Fatalf("signature tamper err = %v, want ErrSignatureInvalid", err)
	}

	// Detached signing and verification.
	detOpts := opts
	detOpts.Detached = true
	detWire, err := farifile.Sign(senderID, v1, detOpts)
	if err != nil {
		t.Fatalf("Sign detached: %v", err)
	}
	if _, err := farifile.VerifySigned(detWire, senderPub, created.Add(time.Hour)); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("VerifySigned on detached err = %v, want ErrInvalidFormat", err)
	}
	if _, err := farifile.VerifyDetached(wire1, v1, senderPub, created.Add(time.Hour)); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("VerifyDetached on embedded err = %v, want ErrInvalidFormat", err)
	}
	detSF, err := farifile.VerifyDetached(detWire, v1, senderPub, created.Add(time.Hour))
	if err != nil {
		t.Fatalf("VerifyDetached: %v", err)
	}
	if detSF.Flags != farifile.FlagFarisDetached || len(detSF.Payload) != 0 {
		t.Fatalf("unexpected detached SignedFile: %+v", detSF)
	}
	if _, err := farifile.VerifyDetached(detWire, []byte("fari 1\nmodified\n"), senderPub, created.Add(time.Hour)); !errors.Is(err, farifile.ErrTampered) {
		t.Fatalf("VerifyDetached wrong payload err = %v, want ErrTampered", err)
	}

	// Non-canonical .fari payload rejected when ContentKind == "fari".
	if _, err := farifile.Sign(senderID, []byte("fari 1\r\n"), opts); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("Sign non-canonical .fari err = %v, want ErrInvalidFormat", err)
	}

	// Retention violations rejected.
	badRetOpts := opts
	badRetOpts.Retention = &farifile.RetentionPolicy{
		Mode:              farifile.RetentionArchival,
		MinRetainUntilUTC: "2026-12-25T00:00:00Z",
		MaxRetainUntilUTC: "2026-12-22T00:00:00Z",
	}
	if _, err := farifile.Sign(senderID, v1, badRetOpts); !errors.Is(err, farifile.ErrRetentionViolation) {
		t.Fatalf("retention min>max err = %v, want ErrRetentionViolation", err)
	}
}

func TestVectorV4FarixMultiRecipientAndNegativeSecurity(t *testing.T) {
	v1 := []byte("fari 1\na <say> \"hello\"\n")
	senderID, senderPub := deterministicIdentity(t, 0x01, 0x41)
	r1ID, r1Pub := deterministicIdentity(t, 0x21, 0x61)
	r2ID, r2Pub := deterministicIdentity(t, 0x41, 0x81)
	r3ID, r3Pub := deterministicIdentity(t, 0x61, 0xa1)

	created := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	fixedID := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

	encOpts := func() farifile.EncryptOptions {
		return farifile.EncryptOptions{
			ContentKind:  farifile.ContentKindFari,
			CreatedAtUTC: created,
			ExpiresAtUTC: expires,
			Retention: &farifile.RetentionPolicy{
				Mode:              farifile.RetentionStandard,
				DeleteAfterExpiry: true,
			},
			Rand:        newDeterministicReader(0xdecafbad),
			FixedFileID: &fixedID,
		}
	}

	// Encrypt with [R2, R1] and [R1, R2] MUST produce byte-identical output.
	wire1, err := farifile.Encrypt(senderID, []nex.Public{r1Pub, r2Pub}, v1, encOpts())
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	wire2, err := farifile.Encrypt(senderID, []nex.Public{r2Pub, r1Pub}, v1, encOpts())
	if err != nil {
		t.Fatalf("Encrypt reversed recipients: %v", err)
	}
	if !bytes.Equal(wire1, wire2) {
		t.Fatalf("Encrypt with reordered recipients is not byte-identical")
	}

	// Both R1 and R2 decrypt exact V1 bytes.
	evalNow := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for name, rec := range map[string]nex.Identity{"R1": r1ID, "R2": r2ID} {
		sf, ef, err := farifile.Decrypt(wire1, rec, senderPub, evalNow)
		if err != nil {
			t.Fatalf("Decrypt(%s): %v", name, err)
		}
		if !bytes.Equal(sf.Payload, v1) {
			t.Fatalf("Decrypt(%s) payload = %q, want %q", name, sf.Payload, v1)
		}
		if ef.Header.FileID != hex.EncodeToString(fixedID[:]) || len(ef.Header.Recipients) != 2 {
			t.Fatalf("Decrypt(%s) unexpected header: %+v", name, ef.Header)
		}
		if ef.Header.Recipients[0].RecipientID >= ef.Header.Recipients[1].RecipientID {
			t.Fatalf("recipients not strictly ascending")
		}
	}

	// Inspect .farix.
	info, err := farifile.Inspect(wire1)
	if err != nil {
		t.Fatalf("Inspect(.farix): %v", err)
	}
	if info.Format != "farix" || info.Schema != farifile.EncryptedSchema || len(info.RecipientIDs) != 2 {
		t.Fatalf("unexpected Inspect(.farix): %+v", info)
	}

	// Non-recipient R3 fails ErrRecipientNotFound.
	if _, _, err := farifile.Decrypt(wire1, r3ID, senderPub, evalNow); !errors.Is(err, farifile.ErrRecipientNotFound) {
		t.Fatalf("non-recipient err = %v, want ErrRecipientNotFound", err)
	}

	// Exact expiry boundary fails ErrExpired BEFORE key unwrap (even for R3!).
	if _, _, err := farifile.Decrypt(wire1, r3ID, senderPub, expires); !errors.Is(err, farifile.ErrExpired) {
		t.Fatalf("expired .farix err = %v, want ErrExpired", err)
	}

	// Wrong pinned sender fails ErrSignatureInvalid BEFORE ECDH (even for R3!).
	if _, _, err := farifile.Decrypt(wire1, r3ID, r3Pub, evalNow); !errors.Is(err, farifile.ErrSignatureInvalid) {
		t.Fatalf("wrong pinned sender err = %v, want ErrSignatureInvalid", err)
	}

	// Outer ciphertext tamper with recomputed footer fails ErrSignatureInvalid BEFORE ECDH/GCM.
	ctTamper := append([]byte(nil), wire1...)
	ctTamper[len(ctTamper)-100] ^= 0x01
	recomputeFooter(ctTamper)
	if _, _, err := farifile.Decrypt(ctTamper, r3ID, senderPub, evalNow); !errors.Is(err, farifile.ErrSignatureInvalid) {
		t.Fatalf("outer tamper with recomputed footer err = %v, want ErrSignatureInvalid (must verify outer sig before ECDH)", err)
	}

	// Duplicate Recipient.ID() rejected at Encrypt.
	if _, err := farifile.Encrypt(senderID, []nex.Public{r1Pub, r1Pub}, v1, encOpts()); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("duplicate recipient ID err = %v, want ErrInvalidFormat", err)
	}

	// Duplicate X25519 key with distinct Ed25519 key rejected at Encrypt.
	r1DupX25519 := nex.Public{
		Signing:    append([]byte(nil), r3Pub.Signing...),
		Encryption: append([]byte(nil), r1Pub.Encryption...),
	}
	if r1DupX25519.ID() == r1Pub.ID() {
		t.Fatalf("expected distinct RecipientID for different Ed25519 key")
	}
	if _, err := farifile.Encrypt(senderID, []nex.Public{r1Pub, r1DupX25519}, v1, encOpts()); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("duplicate X25519 key err = %v, want ErrInvalidFormat", err)
	}

	// Inner .faris signer swap MUST fail ErrSignerMismatch.
	swappedWire := forgeInnerSignerSwapFarix(t, senderID, r3ID, r1Pub, v1, created, expires)
	if _, _, err := farifile.Decrypt(swappedWire, r1ID, senderPub, evalNow); !errors.Is(err, farifile.ErrSignerMismatch) {
		t.Fatalf("inner signer swap err = %v, want ErrSignerMismatch", err)
	}

	// Production CSPRNG path (Rand == nil) produces unique ciphertexts that decrypt cleanly.
	prod1, err := farifile.Encrypt(senderID, []nex.Public{r1Pub}, v1, farifile.EncryptOptions{ContentKind: farifile.ContentKindFari, CreatedAtUTC: created})
	if err != nil {
		t.Fatalf("Encrypt prod1: %v", err)
	}
	prod2, err := farifile.Encrypt(senderID, []nex.Public{r1Pub}, v1, farifile.EncryptOptions{ContentKind: farifile.ContentKindFari, CreatedAtUTC: created})
	if err != nil {
		t.Fatalf("Encrypt prod2: %v", err)
	}
	if bytes.Equal(prod1, prod2) {
		t.Fatalf("production CSPRNG Encrypt produced identical ciphertexts")
	}
	if sf, _, err := farifile.Decrypt(prod1, r1ID, senderPub, evalNow); err != nil || !bytes.Equal(sf.Payload, v1) {
		t.Fatalf("Decrypt prod1 failed: err=%v payload=%q", err, sf.Payload)
	}

	// Cross-repo byte-for-byte parity golden vector V4 against fari/wire/file.
	gSender, gSenderPub := deterministicIdentity(t, 1, 0x41)
	gR1, gR1Pub := deterministicIdentity(t, 33, 0x61)
	gR2, gR2Pub := deterministicIdentity(t, 65, 0x81)
	gFixedID := [16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	gWire, err := farifile.Encrypt(gSender, []nex.Public{gR1Pub, gR2Pub}, v1, farifile.EncryptOptions{
		ContentKind:  farifile.ContentKindFari,
		CreatedAtUTC: created,
		ExpiresAtUTC: expires,
		Retention: &farifile.RetentionPolicy{
			Mode:              farifile.RetentionStandard,
			DeleteAfterExpiry: true,
		},
		Labels:      map[string]string{"env": "test", "vector": "v4"},
		Rand:        &counterReader{counter: 0x10},
		FixedFileID: &gFixedID,
	})
	if err != nil {
		t.Fatalf("Encrypt golden V4: %v", err)
	}
	const wantV4SHA = "dcf29f0e3e0f1c964ef10eebefa5c76a45fc2315a98def3cb81f51c788cd1fad"
	const wantV4Footer = "42402b9c04bbc6957a74ac705e34518d9a296daca6992582b8114df1d1a90342"
	v4Sum := sha256.Sum256(gWire)
	if hex.EncodeToString(v4Sum[:]) != wantV4SHA {
		t.Fatalf("V4 golden parity sha256 = %x, want %s", v4Sum, wantV4SHA)
	}
	gInfo, err := farifile.Inspect(gWire)
	if err != nil || gInfo.FooterSHA256 != wantV4Footer {
		t.Fatalf("V4 golden parity footer = %s (err=%v), want %s", gInfo.FooterSHA256, err, wantV4Footer)
	}
	for _, rec := range []nex.Identity{gR1, gR2} {
		if sf, _, err := farifile.Decrypt(gWire, rec, gSenderPub, evalNow); err != nil || !bytes.Equal(sf.Payload, v1) {
			t.Fatalf("Decrypt golden V4 failed: err=%v", err)
		}
	}
}

type counterReader struct {
	counter byte
}

func (r *counterReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.counter
		r.counter++
	}
	return len(p), nil
}

func TestStrictCanonicalJSONRejection(t *testing.T) {
	// Duplicate / case-variant JSON keys inside .farib metadata must be rejected.
	rawMeta := []byte(`{"schema":"fari/file/binary/v1","SCHEMA":"fari/file/binary/v1"}`)
	payload := []byte("abc")
	pSum := sha256.Sum256(payload)
	var out []byte
	out = append(out, farifile.MagicFarib...)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rawMeta)))
	out = binary.BigEndian.AppendUint32(out, 1)
	out = binary.BigEndian.AppendUint64(out, 0)
	out = binary.BigEndian.AppendUint64(out, uint64(len(payload)))
	out = append(out, rawMeta...)
	out = binary.BigEndian.AppendUint16(out, farifile.FrameRawBytes)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint32(out, uint32(len(payload)))
	out = append(out, pSum[:]...)
	out = append(out, payload...)
	fSum := sha256.Sum256(out)
	out = append(out, fSum[:]...)

	if _, err := farifile.DecodeBinary(out); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("case-variant JSON metadata err = %v, want ErrInvalidFormat", err)
	}

	// Non-compact whitespace JSON metadata must also be rejected.
	wsMeta := []byte(`{ "schema": "fari/file/binary/v1" }`)
	var outWS []byte
	outWS = append(outWS, farifile.MagicFarib...)
	outWS = binary.BigEndian.AppendUint16(outWS, 0)
	outWS = binary.BigEndian.AppendUint16(outWS, uint16(len(wsMeta)))
	outWS = binary.BigEndian.AppendUint32(outWS, 1)
	outWS = binary.BigEndian.AppendUint64(outWS, 0)
	outWS = binary.BigEndian.AppendUint64(outWS, uint64(len(payload)))
	outWS = append(outWS, wsMeta...)
	outWS = binary.BigEndian.AppendUint16(outWS, farifile.FrameRawBytes)
	outWS = binary.BigEndian.AppendUint16(outWS, 0)
	outWS = binary.BigEndian.AppendUint32(outWS, uint32(len(payload)))
	outWS = append(outWS, pSum[:]...)
	outWS = append(outWS, payload...)
	fSumWS := sha256.Sum256(outWS)
	outWS = append(outWS, fSumWS[:]...)

	if _, err := farifile.DecodeBinary(outWS); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("non-canonical whitespace metadata err = %v, want ErrInvalidFormat", err)
	}
}

func TestSiblingParityBoundsInspectAndMetadataValidation(t *testing.T) {
	// 1. Inspect empty .fari succeeds with empty SHA-256; arbitrary binary & invalid UTF-8 yield ErrInvalidMagic.
	const emptySHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	for _, emptyIn := range [][]byte{nil, {}} {
		info, err := farifile.Inspect(emptyIn)
		if err != nil {
			t.Fatalf("Inspect(empty) err = %v", err)
		}
		if info.Format != "fari" || info.Schema != farifile.TextSchema || info.ContentKind != farifile.ContentKindFari || info.ContentSHA256 != emptySHA || info.ContentSize != 0 {
			t.Fatalf("unexpected Inspect(empty): %+v", info)
		}
	}
	for _, binIn := range [][]byte{{0x00, 0x01, 0x02, 0x03}, {0xff, 0xfe, 0xfd}} {
		if _, err := farifile.Inspect(binIn); !errors.Is(err, farifile.ErrInvalidMagic) {
			t.Fatalf("Inspect(%x) err = %v, want ErrInvalidMagic", binIn, err)
		}
	}

	// Inspect .farib without ContentType falls back to ContentKindFarib ("farib").
	noCTWire, err := farifile.EncodeBinary(farifile.BinaryFile{
		Metadata: farifile.Metadata{Schema: farifile.BinarySchema},
		Frames:   []farifile.Frame{{Kind: farifile.FrameRawBytes, Payload: []byte("hi")}},
	})
	if err != nil {
		t.Fatalf("EncodeBinary without ContentType: %v", err)
	}
	noCTInfo, err := farifile.Inspect(noCTWire)
	if err != nil {
		t.Fatalf("Inspect(.farib no ContentType): %v", err)
	}
	if noCTInfo.ContentKind != farifile.ContentKindFarib {
		t.Fatalf("Inspect(.farib no ContentType) ContentKind = %q, want %q", noCTInfo.ContentKind, farifile.ContentKindFarib)
	}

	// 2. .farib Metadata text validation on both EncodeBinary and DecodeBinary.
	badMetas := []farifile.Metadata{
		{Schema: farifile.BinarySchema, ContentType: "bad\nline"},
		{Schema: farifile.BinarySchema, ContentType: " leading"},
		{Schema: farifile.BinarySchema, Profile: "bad\x00profile"},
		{Schema: farifile.BinarySchema, Codec: string(bytes.Repeat([]byte{'x'}, 257))},
	}
	for i, bm := range badMetas {
		if _, err := farifile.EncodeBinary(farifile.BinaryFile{
			Metadata: bm,
			Frames:   []farifile.Frame{{Kind: farifile.FrameRawBytes, Payload: []byte("ok")}},
		}); !errors.Is(err, farifile.ErrInvalidFormat) {
			t.Errorf("EncodeBinary(badMeta[%d]) err = %v, want ErrInvalidFormat", i, err)
		}

		// Craft raw wire with valid canonical JSON + valid footer to verify DecodeBinary also rejects it.
		rawMeta, err := json.Marshal(bm)
		if err != nil {
			t.Fatal(err)
		}
		payload := []byte("ok")
		pSum := sha256.Sum256(payload)
		var wire []byte
		wire = append(wire, farifile.MagicFarib...)
		wire = binary.BigEndian.AppendUint16(wire, 0)
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(rawMeta)))
		wire = binary.BigEndian.AppendUint32(wire, 1)
		wire = binary.BigEndian.AppendUint64(wire, 0)
		wire = binary.BigEndian.AppendUint64(wire, uint64(len(payload)))
		wire = append(wire, rawMeta...)
		wire = binary.BigEndian.AppendUint16(wire, farifile.FrameRawBytes)
		wire = binary.BigEndian.AppendUint16(wire, 0)
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(payload)))
		wire = append(wire, pSum[:]...)
		wire = append(wire, payload...)
		fSum := sha256.Sum256(wire)
		wire = append(wire, fSum[:]...)
		if _, err := farifile.DecodeBinary(wire); !errors.Is(err, farifile.ErrInvalidFormat) {
			t.Errorf("DecodeBinary(badMeta[%d]) err = %v, want ErrInvalidFormat", i, err)
		}
	}

	// 3. .farix total wire size > MaxFileBytes rejected in Encrypt, Decrypt, and Inspect.
	senderID, senderPub := deterministicIdentity(t, 1, 0x41)
	r1ID, r1Pub := deterministicIdentity(t, 33, 0x61)
	created := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

	nearMaxPayload := make([]byte, farifile.MaxFileBytes-1024)
	if _, err := farifile.Encrypt(senderID, []nex.Public{r1Pub}, nearMaxPayload, farifile.EncryptOptions{
		ContentKind:  farifile.ContentKindRaw,
		CreatedAtUTC: created,
	}); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("Encrypt(MaxFileBytes-1024) err = %v, want ErrInvalidFormat (wire > MaxFileBytes)", err)
	}

	oversizedFarix := make([]byte, farifile.MaxFileBytes+1)
	copy(oversizedFarix[:8], farifile.MagicFarix)
	if _, _, err := farifile.Decrypt(oversizedFarix, r1ID, senderPub, created); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("Decrypt(oversized .farix) err = %v, want ErrInvalidFormat", err)
	}
	if _, err := farifile.Inspect(oversizedFarix); !errors.Is(err, farifile.ErrInvalidFormat) {
		t.Fatalf("Inspect(oversized .farix) err = %v, want ErrInvalidFormat", err)
	}
}

func recomputeFooter(wire []byte) {
	body := wire[:len(wire)-32]
	sum := sha256.Sum256(body)
	copy(wire[len(wire)-32:], sum[:])
}

// forgeInnerSignerSwapFarix crafts a structurally valid .farix signed on the
// outside by outerSender, whose encrypted inner .faris is signed by innerSender.
func forgeInnerSignerSwapFarix(t *testing.T, outerSender, innerSender nex.Identity, recPub nex.Public, payload []byte, created, expires time.Time) []byte {
	t.Helper()
	outerPub, err := outerSender.Public()
	if err != nil {
		t.Fatal(err)
	}
	innerFaris, err := farifile.Sign(innerSender, payload, farifile.SignOptions{
		ContentKind:  farifile.ContentKindFari,
		CreatedAtUTC: created,
		ExpiresAtUTC: expires,
	})
	if err != nil {
		t.Fatal(err)
	}

	rng := newDeterministicReader(0x12345)
	var fileIDRaw [16]byte
	_, _ = rng.Read(fileIDRaw[:])
	fileID := hex.EncodeToString(fileIDRaw[:])
	cek := make([]byte, 32)
	_, _ = rng.Read(cek)
	payloadNonce := make([]byte, 12)
	_, _ = rng.Read(payloadNonce)

	ephPriv, err := ecdh.X25519().GenerateKey(rng)
	if err != nil {
		t.Fatal(err)
	}
	wrapNonce := make([]byte, 12)
	_, _ = rng.Read(wrapNonce)
	recX, err := ecdh.X25519().NewPublicKey(recPub.Encryption)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := ephPriv.ECDH(recX)
	if err != nil {
		t.Fatal(err)
	}

	ephPub := ephPriv.PublicKey().Bytes()
	senderID := outerPub.ID()
	recID := recPub.ID()
	createdStr := created.UTC().Format(time.RFC3339Nano)
	expiresStr := expires.UTC().Format(time.RFC3339Nano)

	salt := append(append([]byte(nil), ephPub...), recPub.Encryption...)
	kek, err := hkdf.Key(sha256.New, ss, salt, "fari/file/v1/cek-wrap\x00"+fileID+"\x00"+senderID+"\x00"+recID, 32)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := aes.NewCipher(kek)
	kg, _ := cipher.NewGCM(kb)
	wrapAAD := []byte("fari/file/v1/wrap-aad\x00" + fileID + "\x00" + senderID + "\x00" + recID + "\x00" + farifile.CipherSuite + "\x00" + createdStr + "\x00" + expiresStr)
	wrappedCEK := kg.Seal(nil, wrapNonce, cek, wrapAAD)

	senderEdSum := sha256.Sum256(outerPub.Signing)
	hdr := farifile.EncryptedHeader{
		Schema:              farifile.EncryptedSchema,
		FileID:              fileID,
		SenderID:            senderID,
		SenderEd25519SHA256: hex.EncodeToString(senderEdSum[:]),
		SenderPublic:        outerPub,
		CipherSuite:         farifile.CipherSuite,
		InnerKind:           farifile.InnerKindFaris,
		CreatedAtUTC:        createdStr,
		ExpiresAtUTC:        expiresStr,
		Recipients: []farifile.RecipientSlot{
			{
				RecipientID:     recID,
				EphemeralX25519: base64.StdEncoding.EncodeToString(ephPub),
				WrapNonce:       base64.StdEncoding.EncodeToString(wrapNonce),
				WrappedCEK:      base64.StdEncoding.EncodeToString(wrappedCEK),
			},
		},
	}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		t.Fatal(err)
	}
	hdrDigest := sha256.Sum256(hdrBytes)
	pKey, err := hkdf.Key(sha256.New, cek, payloadNonce, "fari/file/v1/payload-key\x00"+fileID+"\x00"+senderID, 32)
	if err != nil {
		t.Fatal(err)
	}
	pb, _ := aes.NewCipher(pKey)
	pg, _ := cipher.NewGCM(pb)
	pAAD := append(append([]byte("fari/file/v1/payload-aad\x00"), hdrDigest[:]...), payloadNonce...)
	ct := pg.Seal(nil, payloadNonce, innerFaris, pAAD)

	ctSum := sha256.Sum256(ct)
	var outerSigIn []byte
	outerSigIn = append(outerSigIn, "fari/file/encrypted/v1\x00"...)
	outerSigIn = binary.BigEndian.AppendUint16(outerSigIn, 0)
	outerSigIn = binary.BigEndian.AppendUint32(outerSigIn, uint32(len(hdrBytes)))
	outerSigIn = append(outerSigIn, hdrBytes...)
	outerSigIn = append(outerSigIn, payloadNonce...)
	outerSigIn = binary.BigEndian.AppendUint64(outerSigIn, uint64(len(ct)))
	outerSigIn = append(outerSigIn, ctSum[:]...)
	outerSig := ed25519.Sign(outerSender.Signing, outerSigIn)

	var wire []byte
	wire = append(wire, farifile.MagicFarix...)
	wire = binary.BigEndian.AppendUint16(wire, 0)
	wire = binary.BigEndian.AppendUint16(wire, 0)
	wire = binary.BigEndian.AppendUint32(wire, uint32(len(hdrBytes)))
	wire = append(wire, hdrBytes...)
	wire = append(wire, payloadNonce...)
	wire = binary.BigEndian.AppendUint64(wire, uint64(len(ct)))
	wire = append(wire, ct...)
	wire = append(wire, outerSig...)
	fSum := sha256.Sum256(wire)
	wire = append(wire, fSum[:]...)
	return wire
}
