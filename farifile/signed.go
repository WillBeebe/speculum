package farifile

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	farisFixedPrefixSize = 16 // Magic(8) + Flags(2) + Reserved(2) + HeaderLen(4)
	farisAllowedFlags    = FlagFarisDetached
	farisDomainPrefix    = "fari/file/signed/v1\x00"
)

// Sign produces a canonical Ed25519-signed .faris file (embedded or detached)
// over payload using signer.
func Sign(signer nex.Identity, payload []byte, opts SignOptions) ([]byte, error) {
	pub, err := validateIdentity(signer)
	if err != nil {
		return nil, err
	}
	if len(payload) > MaxFileBytes {
		return nil, fmt.Errorf("%w: payload length %d exceeds max %d", ErrInvalidFormat, len(payload), MaxFileBytes)
	}

	contentKind := opts.ContentKind
	if contentKind == "" {
		contentKind = ContentKindRaw
	}
	if err := validateContentKind(contentKind); err != nil {
		return nil, err
	}
	if err := validateTypedPayload(contentKind, payload); err != nil {
		return nil, err
	}

	createdAt := opts.CreatedAtUTC
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	} else {
		createdAt = createdAt.UTC()
	}

	var expiresAtPtr *time.Time
	var expiresAtStr string
	if !opts.ExpiresAtUTC.IsZero() {
		exp := opts.ExpiresAtUTC.UTC()
		if !exp.After(createdAt) {
			return nil, fmt.Errorf("%w: expires_at_utc must be after created_at_utc", ErrInvalidFormat)
		}
		expiresAtPtr = &exp
		expiresAtStr = formatUTC(exp)
	}

	if err := validateRetention(opts.Retention, createdAt, expiresAtPtr); err != nil {
		return nil, err
	}
	if err := validateLabels(opts.Labels); err != nil {
		return nil, err
	}

	payloadSum := sha256.Sum256(payload)
	header := SignedHeader{
		Schema:              SignedSchema,
		SignerID:            pub.ID(),
		SignerEd25519SHA256: sha256Hex(pub.Signing),
		SignerPublic:        pub,
		ContentKind:         contentKind,
		ContentSHA256:       hex.EncodeToString(payloadSum[:]),
		ContentSize:         int64(len(payload)),
		CreatedAtUTC:        formatUTC(createdAt),
		ExpiresAtUTC:        expiresAtStr,
		Retention:           cloneRetention(opts.Retention),
		Labels:              cloneLabels(opts.Labels),
	}

	headerBytes, err := json.Marshal(header)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal signed header: %v", ErrInvalidFormat, err)
	}
	if len(headerBytes) == 0 || len(headerBytes) > MaxSignedHeaderBytes {
		return nil, fmt.Errorf("%w: signed header length %d out of range 1..%d", ErrInvalidFormat, len(headerBytes), MaxSignedHeaderBytes)
	}

	flags := FlagFarisEmbedded
	wirePayload := payload
	if opts.Detached {
		flags = FlagFarisDetached
		wirePayload = nil
	}

	totalWire := farisFixedPrefixSize + len(headerBytes) + 8 + len(wirePayload) + ed25519.SignatureSize + footerSHA256Size
	if totalWire > MaxFileBytes {
		return nil, fmt.Errorf("%w: .faris wire size %d exceeds max %d", ErrInvalidFormat, totalWire, MaxFileBytes)
	}

	sigInput := buildSignedInput(flags, headerBytes, uint64(len(payload)), payloadSum)
	sig := ed25519.Sign(signer.Signing, sigInput)

	out := make([]byte, 0, totalWire)
	out = append(out, MagicFaris...)
	out = binary.BigEndian.AppendUint16(out, flags)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint32(out, uint32(len(headerBytes)))
	out = append(out, headerBytes...)
	out = binary.BigEndian.AppendUint64(out, uint64(len(wirePayload)))
	out = append(out, wirePayload...)
	out = append(out, sig...)
	footer := sha256.Sum256(out)
	out = append(out, footer[:]...)
	return out, nil
}

// VerifySigned verifies an embedded .faris file against a separately pinned
// Nexum v3 public key at UTC clock now (defaulting to time.Now().UTC()).
func VerifySigned(data []byte, pinned nex.Public, now time.Time) (SignedFile, error) {
	parsed, err := parseSignedFrame(data)
	if err != nil {
		return SignedFile{}, err
	}
	if parsed.flags != FlagFarisEmbedded {
		return SignedFile{}, fmt.Errorf("%w: expected embedded .faris, got detached flags 0x%04x", ErrInvalidFormat, parsed.flags)
	}
	return verifyParsedSigned(parsed, parsed.wirePayload, pinned, now)
}

// VerifyDetached verifies a detached .faris signature file over external
// payload bytes against a separately pinned Nexum v3 public key at UTC clock now.
func VerifyDetached(sigData []byte, payload []byte, pinned nex.Public, now time.Time) (SignedFile, error) {
	if len(payload) > MaxFileBytes {
		return SignedFile{}, fmt.Errorf("%w: detached payload length %d exceeds max %d", ErrInvalidFormat, len(payload), MaxFileBytes)
	}
	parsed, err := parseSignedFrame(sigData)
	if err != nil {
		return SignedFile{}, err
	}
	if parsed.flags != FlagFarisDetached {
		return SignedFile{}, fmt.Errorf("%w: expected detached .faris, got embedded flags 0x%04x", ErrInvalidFormat, parsed.flags)
	}
	if len(parsed.wirePayload) != 0 {
		return SignedFile{}, fmt.Errorf("%w: detached .faris must have payload_len == 0", ErrInvalidFormat)
	}
	return verifyParsedSigned(parsed, payload, pinned, now)
}

type parsedSigned struct {
	flags       uint16
	headerBytes []byte
	header      SignedHeader
	wirePayload []byte
	signature   []byte
	footerHex   string
	createdAt   time.Time
	expiresAt   *time.Time
	contentSum  [32]byte
}

func parseSignedFrame(data []byte) (parsedSigned, error) {
	minSize := farisFixedPrefixSize + 8 + ed25519.SignatureSize + footerSHA256Size
	if len(data) < minSize {
		if len(data) >= len(MagicFaris) && !bytes.Equal(data[:len(MagicFaris)], []byte(MagicFaris)) {
			return parsedSigned{}, fmt.Errorf("%w: expected %q", ErrInvalidMagic, MagicFaris)
		}
		return parsedSigned{}, fmt.Errorf("%w: .faris too short (%d bytes)", ErrInvalidFormat, len(data))
	}
	if !bytes.Equal(data[:len(MagicFaris)], []byte(MagicFaris)) {
		return parsedSigned{}, fmt.Errorf("%w: expected %q", ErrInvalidMagic, MagicFaris)
	}
	if len(data) > MaxFileBytes {
		return parsedSigned{}, fmt.Errorf("%w: .faris size %d exceeds max %d", ErrInvalidFormat, len(data), MaxFileBytes)
	}

	bodyLen := len(data) - footerSHA256Size
	wantFooter := sha256.Sum256(data[:bodyLen])
	if subtle.ConstantTimeCompare(wantFooter[:], data[bodyLen:]) != 1 {
		return parsedSigned{}, fmt.Errorf("%w: .faris footer SHA-256 mismatch", ErrTampered)
	}

	flags := binary.BigEndian.Uint16(data[8:10])
	if flags&^farisAllowedFlags != 0 {
		return parsedSigned{}, fmt.Errorf("%w: reserved .faris flag bits set: 0x%04x", ErrInvalidFormat, flags)
	}
	reserved := binary.BigEndian.Uint16(data[10:12])
	if reserved != 0 {
		return parsedSigned{}, fmt.Errorf("%w: .faris reserved field must be 0, got 0x%04x", ErrInvalidFormat, reserved)
	}
	headerLen := binary.BigEndian.Uint32(data[12:16])
	if headerLen == 0 || headerLen > MaxSignedHeaderBytes {
		return parsedSigned{}, fmt.Errorf("%w: .faris header_len %d out of range 1..%d", ErrInvalidFormat, headerLen, MaxSignedHeaderBytes)
	}

	sigOffset := bodyLen - ed25519.SignatureSize
	off := farisFixedPrefixSize
	if off+int(headerLen)+8 > sigOffset {
		return parsedSigned{}, fmt.Errorf("%w: .faris header truncated", ErrInvalidFormat)
	}
	headerBytes := data[off : off+int(headerLen)]
	off += int(headerLen)

	payloadLen := binary.BigEndian.Uint64(data[off : off+8])
	off += 8
	if payloadLen > MaxFileBytes {
		return parsedSigned{}, fmt.Errorf("%w: .faris payload_len %d exceeds max %d", ErrInvalidFormat, payloadLen, MaxFileBytes)
	}
	if uint64(sigOffset-off) != payloadLen {
		return parsedSigned{}, fmt.Errorf("%w: .faris payload_len %d does not match remaining frame bytes %d", ErrInvalidFormat, payloadLen, sigOffset-off)
	}

	var wirePayload []byte
	if payloadLen > 0 {
		wirePayload = make([]byte, payloadLen)
		copy(wirePayload, data[off:sigOffset])
	}
	sig := make([]byte, ed25519.SignatureSize)
	copy(sig, data[sigOffset:bodyLen])

	var header SignedHeader
	if err := decodeStrictCanonicalJSON(headerBytes, &header); err != nil {
		return parsedSigned{}, fmt.Errorf("%w: signed header: %v", ErrInvalidFormat, err)
	}
	if header.Schema != SignedSchema {
		return parsedSigned{}, fmt.Errorf("%w: unexpected signed header schema %q", ErrInvalidFormat, header.Schema)
	}
	if err := validateSHA256Hex("header.signer_id", header.SignerID); err != nil {
		return parsedSigned{}, err
	}
	if err := validateSHA256Hex("header.signer_ed25519_sha256", header.SignerEd25519SHA256); err != nil {
		return parsedSigned{}, err
	}
	if err := validatePublicKey(header.SignerPublic); err != nil {
		return parsedSigned{}, err
	}
	if header.SignerPublic.ID() != header.SignerID || sha256Hex(header.SignerPublic.Signing) != header.SignerEd25519SHA256 {
		return parsedSigned{}, fmt.Errorf("%w: signed header signer_public does not match signer_id/ed25519 hash", ErrTampered)
	}
	if err := validateContentKind(header.ContentKind); err != nil {
		return parsedSigned{}, err
	}
	if err := validateSHA256Hex("header.content_sha256", header.ContentSHA256); err != nil {
		return parsedSigned{}, err
	}
	if header.ContentSize < 0 || header.ContentSize > MaxFileBytes {
		return parsedSigned{}, fmt.Errorf("%w: signed header content_size %d out of range", ErrInvalidFormat, header.ContentSize)
	}
	if flags == FlagFarisEmbedded && int64(payloadLen) != header.ContentSize {
		return parsedSigned{}, fmt.Errorf("%w: embedded payload_len %d != content_size %d", ErrInvalidFormat, payloadLen, header.ContentSize)
	}
	if flags == FlagFarisDetached && payloadLen != 0 {
		return parsedSigned{}, fmt.Errorf("%w: detached .faris must have payload_len 0", ErrInvalidFormat)
	}

	createdAt, err := parseStrictUTC("created_at_utc", header.CreatedAtUTC)
	if err != nil {
		return parsedSigned{}, err
	}
	var expiresAtPtr *time.Time
	if header.ExpiresAtUTC != "" {
		exp, err := parseStrictUTC("expires_at_utc", header.ExpiresAtUTC)
		if err != nil {
			return parsedSigned{}, err
		}
		if !exp.After(createdAt) {
			return parsedSigned{}, fmt.Errorf("%w: expires_at_utc must be after created_at_utc", ErrInvalidFormat)
		}
		expiresAtPtr = &exp
	}
	if err := validateRetention(header.Retention, createdAt, expiresAtPtr); err != nil {
		return parsedSigned{}, err
	}
	if err := validateLabels(header.Labels); err != nil {
		return parsedSigned{}, err
	}

	rawSum, err := hex.DecodeString(header.ContentSHA256)
	if err != nil || len(rawSum) != 32 {
		return parsedSigned{}, fmt.Errorf("%w: decode content_sha256", ErrInvalidFormat)
	}
	var contentSum [32]byte
	copy(contentSum[:], rawSum)

	return parsedSigned{
		flags:       flags,
		headerBytes: append([]byte(nil), headerBytes...),
		header:      header,
		wirePayload: wirePayload,
		signature:   sig,
		footerHex:   hex.EncodeToString(wantFooter[:]),
		createdAt:   createdAt,
		expiresAt:   expiresAtPtr,
		contentSum:  contentSum,
	}, nil
}

func verifyParsedSigned(parsed parsedSigned, payload []byte, pinned nex.Public, now time.Time) (SignedFile, error) {
	if err := validatePublicKey(pinned); err != nil {
		return SignedFile{}, fmt.Errorf("%w: invalid pinned public key: %v", ErrSignatureInvalid, err)
	}
	if parsed.header.SignerID != pinned.ID() ||
		parsed.header.SignerEd25519SHA256 != sha256Hex(pinned.Signing) ||
		!bytes.Equal(parsed.header.SignerPublic.Signing, pinned.Signing) ||
		!bytes.Equal(parsed.header.SignerPublic.Encryption, pinned.Encryption) {
		return SignedFile{}, fmt.Errorf("%w: signer does not match pinned public key", ErrSignatureInvalid)
	}

	sigInput := buildSignedInput(parsed.flags, parsed.headerBytes, uint64(parsed.header.ContentSize), parsed.contentSum)
	if !ed25519.Verify(pinned.Signing, sigInput, parsed.signature) {
		return SignedFile{}, fmt.Errorf("%w: ed25519 signature verification failed", ErrSignatureInvalid)
	}

	if int64(len(payload)) != parsed.header.ContentSize {
		return SignedFile{}, fmt.Errorf("%w: payload size %d != signed content_size %d", ErrTampered, len(payload), parsed.header.ContentSize)
	}
	actualSum := sha256.Sum256(payload)
	if subtle.ConstantTimeCompare(actualSum[:], parsed.contentSum[:]) != 1 {
		return SignedFile{}, fmt.Errorf("%w: payload SHA-256 does not match signed content_sha256", ErrTampered)
	}
	if err := validateTypedPayload(parsed.header.ContentKind, payload); err != nil {
		return SignedFile{}, err
	}

	evalNow := now
	if evalNow.IsZero() {
		evalNow = time.Now().UTC()
	} else {
		evalNow = evalNow.UTC()
	}
	if parsed.expiresAt != nil && !evalNow.Before(*parsed.expiresAt) {
		return SignedFile{}, fmt.Errorf("%w: signed file expired at %s (now=%s)", ErrExpired, parsed.header.ExpiresAtUTC, formatUTC(evalNow))
	}

	var outPayload []byte
	if parsed.flags == FlagFarisEmbedded {
		outPayload = append([]byte(nil), payload...)
	}
	return SignedFile{
		Flags:        parsed.flags,
		Header:       parsed.header,
		Payload:      outPayload,
		Signature:    append([]byte(nil), parsed.signature...),
		FooterSHA256: parsed.footerHex,
	}, nil
}

func validateTypedPayload(kind string, payload []byte) error {
	switch kind {
	case ContentKindFari:
		canon, _, err := CanonicalizeFari(payload)
		if err != nil {
			return err
		}
		if !bytes.Equal(canon, payload) {
			return fmt.Errorf("%w: payload with content_kind=%q is not canonical .fari", ErrInvalidFormat, kind)
		}
	case ContentKindFarib:
		if _, err := DecodeBinary(payload); err != nil {
			return err
		}
	}
	return nil
}

func buildSignedInput(flags uint16, headerBytes []byte, contentSize uint64, contentSHA256 [32]byte) []byte {
	out := make([]byte, 0, len(farisDomainPrefix)+2+4+len(headerBytes)+8+32)
	out = append(out, farisDomainPrefix...)
	out = binary.BigEndian.AppendUint16(out, flags)
	out = binary.BigEndian.AppendUint32(out, uint32(len(headerBytes)))
	out = append(out, headerBytes...)
	out = binary.BigEndian.AppendUint64(out, contentSize)
	out = append(out, contentSHA256[:]...)
	return out
}
