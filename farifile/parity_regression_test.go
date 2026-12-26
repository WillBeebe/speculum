package farifile_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"reflect"
	"testing"
	"time"

	upstream "github.com/WillBeebe/fari/file"
	"github.com/WillBeebe/nexum/v3/nex"
	"github.com/WillBeebe/speculum/farifile"
)

func TestShimPreservesPublicTypesConstantsAndSentinels(t *testing.T) {
	// Verify exact Go type identity across every public alias exported by speculum/farifile.
	typePairs := []struct {
		name string
		shim reflect.Type
		up   reflect.Type
	}{
		{"Metadata", reflect.TypeOf(farifile.Metadata{}), reflect.TypeOf(upstream.Metadata{})},
		{"Frame", reflect.TypeOf(farifile.Frame{}), reflect.TypeOf(upstream.Frame{})},
		{"BinaryFile", reflect.TypeOf(farifile.BinaryFile{}), reflect.TypeOf(upstream.BinaryFile{})},
		{"RetentionPolicy", reflect.TypeOf(farifile.RetentionPolicy{}), reflect.TypeOf(upstream.RetentionPolicy{})},
		{"SignedHeader", reflect.TypeOf(farifile.SignedHeader{}), reflect.TypeOf(upstream.SignedHeader{})},
		{"SignOptions", reflect.TypeOf(farifile.SignOptions{}), reflect.TypeOf(upstream.SignOptions{})},
		{"SignedFile", reflect.TypeOf(farifile.SignedFile{}), reflect.TypeOf(upstream.SignedFile{})},
		{"RecipientSlot", reflect.TypeOf(farifile.RecipientSlot{}), reflect.TypeOf(upstream.RecipientSlot{})},
		{"EncryptedHeader", reflect.TypeOf(farifile.EncryptedHeader{}), reflect.TypeOf(upstream.EncryptedHeader{})},
		{"EncryptOptions", reflect.TypeOf(farifile.EncryptOptions{}), reflect.TypeOf(upstream.EncryptOptions{})},
		{"EncryptedFile", reflect.TypeOf(farifile.EncryptedFile{}), reflect.TypeOf(upstream.EncryptedFile{})},
		{"InspectSummary", reflect.TypeOf(farifile.InspectSummary{}), reflect.TypeOf(upstream.InspectSummary{})},
	}
	for _, tc := range typePairs {
		if tc.shim != tc.up {
			t.Fatalf("type %s diverged: shim=%v upstream=%v", tc.name, tc.shim, tc.up)
		}
	}

	// Verify Speculum-retained constants & shared schema/magic constants.
	if farifile.InnerKindFaris != "faris" || farifile.FlagFarixDefault != 0 || farifile.MaxLabelKeyBytes != 128 || farifile.MaxLabelValueBytes != 1024 {
		t.Fatalf("Speculum compatibility constants mismatch")
	}
	if farifile.MagicFarib != upstream.MagicFarib || farifile.MagicFaris != upstream.MagicFaris || farifile.MagicFarix != upstream.MagicFarix {
		t.Fatalf("wire magic mismatch between shim and upstream")
	}

	// Verify sentinel error identity.
	sentinels := []struct {
		name string
		shim error
		up   error
	}{
		{"ErrInvalidMagic", farifile.ErrInvalidMagic, upstream.ErrInvalidMagic},
		{"ErrInvalidFormat", farifile.ErrInvalidFormat, upstream.ErrInvalidFormat},
		{"ErrTampered", farifile.ErrTampered, upstream.ErrTampered},
		{"ErrSignatureInvalid", farifile.ErrSignatureInvalid, upstream.ErrSignatureInvalid},
		{"ErrExpired", farifile.ErrExpired, upstream.ErrExpired},
		{"ErrRecipientNotFound", farifile.ErrRecipientNotFound, upstream.ErrRecipientNotFound},
		{"ErrRetentionViolation", farifile.ErrRetentionViolation, upstream.ErrRetentionViolation},
		{"ErrSignerMismatch", farifile.ErrSignerMismatch, upstream.ErrSignerMismatch},
	}
	for _, s := range sentinels {
		if !errors.Is(s.shim, s.up) || s.shim != s.up {
			t.Fatalf("sentinel %s diverged: shim=%p upstream=%p", s.name, s.shim, s.up)
		}
	}
}

// TestPreviousReaderGoldenParityAndFailureSemantics compares frozen pre-F04
// speculum/farifile golden wire outputs and error-classification matrices
// side-by-side across github.com/WillBeebe/fari/file and the speculum/farifile shim.
func TestPreviousReaderGoldenParityAndFailureSemantics(t *testing.T) {
	// Frozen pre-F04 speculum/farifile golden digests (bdaf7fec5c46).
	const (
		rawV1Text    = "\xef\xbb\xbffari 1\r\na <say> \"hello\"\r\n"
		wantV1Text   = "fari 1\na <say> \"hello\"\n"
		wantV1SHA    = "0436d91aa10a7bb9471e6b06dce098f05792546fade227aea0745cdf007cd53d"
		wantV2Len    = 190
		wantV2SHA    = "610a61922baeef7ef7dc81e8e1abf47a2ee3825732f30ccb70c386b8140e0276"
		wantV2Footer = "15eb875e55c919cac82646a92728aaf5d897098bfc695fcd9c86a6c89b8a1835"
		wantV3Len    = 751
		wantV3SHA    = "5096811414ba96eddd83ef78cb7cac240ed2d3832a959feb324abe1dd4d5c526"
		wantV3Footer = "0779f00cb46ca8b6874b62140b244abc681d69e53898006c8b90d39441961f99"
		wantV4SHA    = "dcf29f0e3e0f1c964ef10eebefa5c76a45fc2315a98def3cb81f51c788cd1fad"
		wantV4Footer = "42402b9c04bbc6957a74ac705e34518d9a296daca6992582b8114df1d1a90342"
	)

	// V1 (.fari) parity.
	cUp, hUp, err := upstream.CanonicalizeFari([]byte(rawV1Text))
	if err != nil {
		t.Fatalf("upstream V1: %v", err)
	}
	cShim, hShim, err := farifile.CanonicalizeFari([]byte(rawV1Text))
	if err != nil {
		t.Fatalf("shim V1: %v", err)
	}
	if !bytes.Equal(cUp, cShim) || string(cUp) != wantV1Text || hUp != wantV1SHA || hShim != wantV1SHA {
		t.Fatalf("V1 mismatch: up=(%q,%s) shim=(%q,%s)", cUp, hUp, cShim, hShim)
	}

	created := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	expires := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	midway := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	// V2 (.farib) parity.
	bf := upstream.BinaryFile{
		Flags:         upstream.FlagFaribHasUTF8,
		CreatedUnixNs: uint64(created.UnixNano()),
		Metadata:      upstream.Metadata{Schema: upstream.BinarySchema, ContentType: "text/vnd.fari"},
		Frames:        []upstream.Frame{{Kind: upstream.FrameFariUTF8, Payload: cUp}},
	}
	bUp, err := upstream.EncodeBinary(bf)
	if err != nil {
		t.Fatalf("upstream V2 EncodeBinary: %v", err)
	}
	bShim, err := farifile.EncodeBinary(bf)
	if err != nil {
		t.Fatalf("shim V2 EncodeBinary: %v", err)
	}
	bSum := sha256.Sum256(bUp)
	if !bytes.Equal(bUp, bShim) || len(bUp) != wantV2Len || hex.EncodeToString(bSum[:]) != wantV2SHA {
		t.Fatalf("V2 wire mismatch: len=%d sha=%x", len(bUp), bSum)
	}
	decUp, err := upstream.DecodeBinary(bShim)
	if err != nil || decUp.FooterSHA256 != wantV2Footer {
		t.Fatalf("V2 DecodeBinary mismatch: footer=%s err=%v", decUp.FooterSHA256, err)
	}

	// V3 (.faris embedded & detached) parity.
	sender, senderPub := deterministicIdentity(t, 1, 0x41)
	_, otherPub := deterministicIdentity(t, 0x80, 0x90)
	sOpts := upstream.SignOptions{
		ContentKind:  upstream.ContentKindFari,
		CreatedAtUTC: created,
		ExpiresAtUTC: expires,
		Retention:    &upstream.RetentionPolicy{Mode: upstream.RetentionStandard, DeleteAfterExpiry: true},
	}
	sUp, err := upstream.Sign(sender, cUp, sOpts)
	if err != nil {
		t.Fatalf("upstream V3 Sign: %v", err)
	}
	sShim, err := farifile.Sign(sender, cShim, sOpts)
	if err != nil {
		t.Fatalf("shim V3 Sign: %v", err)
	}
	sSum := sha256.Sum256(sUp)
	if !bytes.Equal(sUp, sShim) || len(sUp) != wantV3Len || hex.EncodeToString(sSum[:]) != wantV3SHA {
		t.Fatalf("V3 wire mismatch: len=%d sha=%x", len(sUp), sSum)
	}
	sfUp, err := upstream.VerifySigned(sShim, senderPub, midway)
	if err != nil || sfUp.FooterSHA256 != wantV3Footer {
		t.Fatalf("V3 VerifySigned mismatch: footer=%s err=%v", sfUp.FooterSHA256, err)
	}

	detOpts := sOpts
	detOpts.Detached = true
	detUp, err := upstream.Sign(sender, cUp, detOpts)
	if err != nil {
		t.Fatalf("upstream detached Sign: %v", err)
	}
	detShim, err := farifile.Sign(sender, cShim, detOpts)
	if err != nil || !bytes.Equal(detUp, detShim) {
		t.Fatalf("detached Sign parity mismatch: err=%v", err)
	}
	if _, err := farifile.VerifyDetached(detUp, cUp, senderPub, midway); err != nil {
		t.Fatalf("shim VerifyDetached: %v", err)
	}

	// V4 (.farix) parity.
	r1, r1Pub := deterministicIdentity(t, 33, 0x61)
	r2, r2Pub := deterministicIdentity(t, 65, 0x81)
	r3, _ := deterministicIdentity(t, 97, 0xa1)
	fixedID := [16]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	eUp, err := upstream.Encrypt(sender, []nex.Public{r1Pub, r2Pub}, cUp, upstream.EncryptOptions{
		ContentKind:  upstream.ContentKindFari,
		CreatedAtUTC: created,
		ExpiresAtUTC: expires,
		Retention:    &upstream.RetentionPolicy{Mode: upstream.RetentionStandard, DeleteAfterExpiry: true},
		Labels:       map[string]string{"env": "test", "vector": "v4"},
		Rand:         &counterReader{counter: 0x10},
		FixedFileID:  &fixedID,
	})
	if err != nil {
		t.Fatalf("upstream V4 Encrypt: %v", err)
	}
	eShim, err := farifile.Encrypt(sender, []nex.Public{r1Pub, r2Pub}, cShim, farifile.EncryptOptions{
		ContentKind:  farifile.ContentKindFari,
		CreatedAtUTC: created,
		ExpiresAtUTC: expires,
		Retention:    &farifile.RetentionPolicy{Mode: farifile.RetentionStandard, DeleteAfterExpiry: true},
		Labels:       map[string]string{"env": "test", "vector": "v4"},
		Rand:         &counterReader{counter: 0x10},
		FixedFileID:  &fixedID,
	})
	if err != nil || !bytes.Equal(eUp, eShim) {
		t.Fatalf("V4 Encrypt parity mismatch: err=%v", err)
	}
	eSum := sha256.Sum256(eUp)
	if hex.EncodeToString(eSum[:]) != wantV4SHA {
		t.Fatalf("V4 golden sha=%x, want %s", eSum, wantV4SHA)
	}
	iUp, err := upstream.Inspect(eShim)
	if err != nil || iUp.FooterSHA256 != wantV4Footer {
		t.Fatalf("Inspect(eShim) footer=%s err=%v", iUp.FooterSHA256, err)
	}
	iShim, err := farifile.Inspect(eUp)
	if err != nil || !reflect.DeepEqual(iUp, iShim) {
		t.Fatalf("Inspect parity mismatch: up=%+v shim=%+v err=%v", iUp, iShim, err)
	}
	if sfDec, _, err := upstream.Decrypt(eShim, r2, senderPub, midway); err != nil || !bytes.Equal(sfDec.Payload, cUp) {
		t.Fatalf("upstream Decrypt(eShim): %v", err)
	}

	// Cross-reader negative failure-semantics matrix (must return identical error sentinel in both).
	badMagic := []byte{0x00, 0x01, 0x02, 0x03, 0xff, 0xfe, 0xfd, 0xfc}
	badUTF8 := []byte{0xff, 0xfe, 0xfd}
	faribBadFlag := append([]byte(nil), bUp...)
	binary.BigEndian.PutUint16(faribBadFlag[8:10], 0x0004)
	recomputeFooter(faribBadFlag)
	faribTamper := append([]byte(nil), bUp...)
	faribTamper[len(faribTamper)-33] ^= 0x01
	recomputeFooter(faribTamper)
	farisSigTamper := append([]byte(nil), sUp...)
	farisSigTamper[len(farisSigTamper)-33] ^= 0x80
	recomputeFooter(farisSigTamper)
	farixOuterTamper := append([]byte(nil), eUp...)
	farixOuterTamper[len(farixOuterTamper)-100] ^= 0x01
	recomputeFooter(farixOuterTamper)
	swappedWire := forgeInnerSignerSwapFarix(t, sender, r3, r1Pub, cUp, created, expires)

	negCases := []struct {
		name  string
		want  error
		runUp func() error
		runSh func() error
	}{
		{
			name:  "Inspect_unsupported_binary_magic",
			want:  upstream.ErrInvalidMagic,
			runUp: func() error { _, e := upstream.Inspect(badMagic); return e },
			runSh: func() error { _, e := farifile.Inspect(badMagic); return e },
		},
		{
			name:  "Inspect_invalid_utf8",
			want:  upstream.ErrInvalidMagic,
			runUp: func() error { _, e := upstream.Inspect(badUTF8); return e },
			runSh: func() error { _, e := farifile.Inspect(badUTF8); return e },
		},
		{
			name:  "Canonicalize_nul_byte",
			want:  upstream.ErrInvalidFormat,
			runUp: func() error { _, _, e := upstream.CanonicalizeFari([]byte("fari 1\x00")); return e },
			runSh: func() error { _, _, e := farifile.CanonicalizeFari([]byte("fari 1\x00")); return e },
		},
		{
			name:  "DecodeBinary_reserved_flag",
			want:  upstream.ErrInvalidFormat,
			runUp: func() error { _, e := upstream.DecodeBinary(faribBadFlag); return e },
			runSh: func() error { _, e := farifile.DecodeBinary(faribBadFlag); return e },
		},
		{
			name:  "DecodeBinary_frame_tamper",
			want:  upstream.ErrTampered,
			runUp: func() error { _, e := upstream.DecodeBinary(faribTamper); return e },
			runSh: func() error { _, e := farifile.DecodeBinary(faribTamper); return e },
		},
		{
			name:  "VerifySigned_expired",
			want:  upstream.ErrExpired,
			runUp: func() error { _, e := upstream.VerifySigned(sUp, senderPub, expires); return e },
			runSh: func() error { _, e := farifile.VerifySigned(sUp, senderPub, expires); return e },
		},
		{
			name:  "VerifySigned_wrong_key",
			want:  upstream.ErrSignatureInvalid,
			runUp: func() error { _, e := upstream.VerifySigned(sUp, otherPub, midway); return e },
			runSh: func() error { _, e := farifile.VerifySigned(sUp, otherPub, midway); return e },
		},
		{
			name:  "VerifySigned_sig_tamper",
			want:  upstream.ErrSignatureInvalid,
			runUp: func() error { _, e := upstream.VerifySigned(farisSigTamper, senderPub, midway); return e },
			runSh: func() error { _, e := farifile.VerifySigned(farisSigTamper, senderPub, midway); return e },
		},
		{
			name:  "VerifySigned_on_detached",
			want:  upstream.ErrInvalidFormat,
			runUp: func() error { _, e := upstream.VerifySigned(detUp, senderPub, midway); return e },
			runSh: func() error { _, e := farifile.VerifySigned(detUp, senderPub, midway); return e },
		},
		{
			name: "VerifyDetached_wrong_payload",
			want: upstream.ErrTampered,
			runUp: func() error {
				_, e := upstream.VerifyDetached(detUp, []byte("fari 1\nwrong\n"), senderPub, midway)
				return e
			},
			runSh: func() error {
				_, e := farifile.VerifyDetached(detUp, []byte("fari 1\nwrong\n"), senderPub, midway)
				return e
			},
		},
		{
			name: "Sign_retention_violation",
			want: upstream.ErrRetentionViolation,
			runUp: func() error {
				o := sOpts
				o.Retention = &upstream.RetentionPolicy{Mode: "invalid-mode"}
				_, e := upstream.Sign(sender, cUp, o)
				return e
			},
			runSh: func() error {
				o := sOpts
				o.Retention = &farifile.RetentionPolicy{Mode: "invalid-mode"}
				_, e := farifile.Sign(sender, cShim, o)
				return e
			},
		},
		{
			name:  "Decrypt_outsider_recipient",
			want:  upstream.ErrRecipientNotFound,
			runUp: func() error { _, _, e := upstream.Decrypt(eUp, r3, senderPub, midway); return e },
			runSh: func() error { _, _, e := farifile.Decrypt(eUp, r3, senderPub, midway); return e },
		},
		{
			name:  "Decrypt_expired_before_unwrap",
			want:  upstream.ErrExpired,
			runUp: func() error { _, _, e := upstream.Decrypt(eUp, r3, senderPub, expires); return e },
			runSh: func() error { _, _, e := farifile.Decrypt(eUp, r3, senderPub, expires); return e },
		},
		{
			name:  "Decrypt_outer_tamper_before_ECDH",
			want:  upstream.ErrSignatureInvalid,
			runUp: func() error { _, _, e := upstream.Decrypt(farixOuterTamper, r3, senderPub, midway); return e },
			runSh: func() error { _, _, e := farifile.Decrypt(farixOuterTamper, r3, senderPub, midway); return e },
		},
		{
			name:  "Decrypt_inner_signer_mismatch",
			want:  upstream.ErrSignerMismatch,
			runUp: func() error { _, _, e := upstream.Decrypt(swappedWire, r1, senderPub, midway); return e },
			runSh: func() error { _, _, e := farifile.Decrypt(swappedWire, r1, senderPub, midway); return e },
		},
	}

	for _, nc := range negCases {
		t.Run(nc.name, func(t *testing.T) {
			eu := nc.runUp()
			es := nc.runSh()
			if !errors.Is(eu, nc.want) || !errors.Is(es, nc.want) {
				t.Fatalf("%s failure mismatch: upstream=%v shim=%v, want errors.Is(_, %v)", nc.name, eu, es, nc.want)
			}
		})
	}
}
