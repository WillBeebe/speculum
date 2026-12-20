package farifile

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/WillBeebe/nexum/v3/nex"
)

const (
	farixFixedPrefixSize   = 16 // Magic(8) + Flags(2) + Reserved(2) + HeaderLen(4)
	farixNonceSize         = 12
	farixCEKSize           = 32
	farixWrappedCEKSize    = 48 // 32B CEK + 16B GCM tag
	farixOuterDomainPrefix = "fari/file/encrypted/v1\x00"
	farixCEKWrapInfoPrefix = "fari/file/v1/cek-wrap\x00"
	farixWrapAADPrefix     = "fari/file/v1/wrap-aad\x00"
	farixPayloadKeyPrefix  = "fari/file/v1/payload-key\x00"
	farixPayloadAADPrefix  = "fari/file/v1/payload-aad\x00"
)

// Encrypt creates a multi-recipient sign-then-encrypt .farix file.
//
// It signs an embedded inner .faris with sender, encrypts it under a fresh
// 256-bit CEK wrapped independently per recipient via X25519 + HKDF-SHA256 +
// AES-256-GCM, and signs the outer framing with sender's Ed25519 key.
// Duplicate Recipient.ID() or duplicate X25519 Encryption keys are rejected.
func Encrypt(sender nex.Identity, recipients []nex.Public, payload []byte, opts EncryptOptions) ([]byte, error) {
	senderPub, err := validateIdentity(sender)
	if err != nil {
		return nil, err
	}
	if len(recipients) == 0 || len(recipients) > MaxRecipients {
		return nil, fmt.Errorf("%w: recipient count must be in 1..%d, got %d", ErrInvalidFormat, MaxRecipients, len(recipients))
	}

	type recipEntry struct {
		id  string
		pub nex.Public
		key *ecdh.PublicKey
	}
	seenIDs := make(map[string]struct{}, len(recipients))
	seenX25519 := make(map[[32]byte]struct{}, len(recipients))
	sortedRecips := make([]recipEntry, 0, len(recipients))
	for i, r := range recipients {
		if err := validatePublicKey(r); err != nil {
			return nil, fmt.Errorf("%w: recipient[%d]: %v", ErrInvalidFormat, i, err)
		}
		rid := r.ID()
		if _, dup := seenIDs[rid]; dup {
			return nil, fmt.Errorf("%w: duplicate recipient_id %s", ErrInvalidFormat, rid)
		}
		seenIDs[rid] = struct{}{}
		var encArr [32]byte
		copy(encArr[:], r.Encryption)
		if _, dup := seenX25519[encArr]; dup {
			return nil, fmt.Errorf("%w: duplicate recipient X25519 encryption key", ErrInvalidFormat)
		}
		seenX25519[encArr] = struct{}{}

		ecdhPub, err := ecdh.X25519().NewPublicKey(r.Encryption)
		if err != nil {
			return nil, fmt.Errorf("%w: recipient[%d] X25519 key: %v", ErrInvalidFormat, i, err)
		}
		sortedRecips = append(sortedRecips, recipEntry{id: rid, pub: r, key: ecdhPub})
	}
	slices.SortFunc(sortedRecips, func(a, b recipEntry) int {
		return strings.Compare(a.id, b.id)
	})

	createdAt := opts.CreatedAtUTC
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	} else {
		createdAt = createdAt.UTC()
	}
	createdAtStr := formatUTC(createdAt)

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

	// Sign inner embedded .faris with identical lifecycle metadata.
	innerFaris, err := Sign(sender, payload, SignOptions{
		ContentKind:  opts.ContentKind,
		Detached:     false,
		CreatedAtUTC: createdAt,
		ExpiresAtUTC: opts.ExpiresAtUTC,
		Retention:    opts.Retention,
		Labels:       opts.Labels,
	})
	if err != nil {
		return nil, err
	}

	rng := opts.Rand
	if rng == nil {
		rng = rand.Reader
	}

	var fileIDRaw [16]byte
	if opts.Rand != nil && opts.FixedFileID != nil {
		fileIDRaw = *opts.FixedFileID
	} else {
		if _, err := io.ReadFull(rng, fileIDRaw[:]); err != nil {
			return nil, fmt.Errorf("%w: generate file_id: %v", ErrInvalidFormat, err)
		}
	}
	fileID := hex.EncodeToString(fileIDRaw[:])

	cek := make([]byte, farixCEKSize)
	defer clear(cek)
	if _, err := io.ReadFull(rng, cek); err != nil {
		return nil, fmt.Errorf("%w: generate CEK: %v", ErrInvalidFormat, err)
	}

	payloadNonce := make([]byte, farixNonceSize)
	if _, err := io.ReadFull(rng, payloadNonce); err != nil {
		return nil, fmt.Errorf("%w: generate payload nonce: %v", ErrInvalidFormat, err)
	}

	senderID := senderPub.ID()
	slots := make([]RecipientSlot, 0, len(sortedRecips))
	for _, r := range sortedRecips {
		var ephPriv *ecdh.PrivateKey
		if opts.Rand != nil {
			var ephRaw [32]byte
			if _, err := io.ReadFull(rng, ephRaw[:]); err != nil {
				return nil, fmt.Errorf("%w: generate ephemeral X25519 key: %v", ErrInvalidFormat, err)
			}
			ephPriv, err = ecdh.X25519().NewPrivateKey(ephRaw[:])
			clear(ephRaw[:])
		} else {
			ephPriv, err = ecdh.X25519().GenerateKey(rand.Reader)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: generate ephemeral X25519 key: %v", ErrInvalidFormat, err)
		}
		wrapNonce := make([]byte, farixNonceSize)
		if _, err := io.ReadFull(rng, wrapNonce); err != nil {
			return nil, fmt.Errorf("%w: generate wrap nonce: %v", ErrInvalidFormat, err)
		}

		ss, err := ephPriv.ECDH(r.key)
		if err != nil || len(ss) != 32 || allZeroBytes(ss) {
			clear(ss)
			return nil, fmt.Errorf("%w: X25519 ECDH failed for recipient %s", ErrInvalidFormat, r.id)
		}

		ephPubBytes := ephPriv.PublicKey().Bytes()
		salt := make([]byte, 0, 64)
		salt = append(salt, ephPubBytes...)
		salt = append(salt, r.pub.Encryption...)
		kekInfo := farixCEKWrapInfoPrefix + fileID + "\x00" + senderID + "\x00" + r.id
		kek, err := hkdf.Key(sha256.New, ss, salt, kekInfo, 32)
		clear(ss)
		if err != nil {
			clear(kek)
			return nil, fmt.Errorf("%w: derive KEK: %v", ErrInvalidFormat, err)
		}

		block, err := aes.NewCipher(kek)
		if err != nil {
			clear(kek)
			return nil, fmt.Errorf("%w: init AES-256 KEK cipher: %v", ErrInvalidFormat, err)
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			clear(kek)
			return nil, fmt.Errorf("%w: init GCM KEK cipher: %v", ErrInvalidFormat, err)
		}
		wrapAAD := buildWrapAAD(fileID, senderID, r.id, createdAtStr, expiresAtStr)
		wrappedCEK := gcm.Seal(nil, wrapNonce, cek, wrapAAD)
		clear(kek)

		slots = append(slots, RecipientSlot{
			RecipientID:     r.id,
			EphemeralX25519: base64.StdEncoding.EncodeToString(ephPubBytes),
			WrapNonce:       base64.StdEncoding.EncodeToString(wrapNonce),
			WrappedCEK:      base64.StdEncoding.EncodeToString(wrappedCEK),
		})
	}

	header := EncryptedHeader{
		Schema:              EncryptedSchema,
		FileID:              fileID,
		SenderID:            senderID,
		SenderEd25519SHA256: sha256Hex(senderPub.Signing),
		SenderPublic:        senderPub,
		CipherSuite:         CipherSuite,
		InnerKind:           InnerKindFaris,
		CreatedAtUTC:        createdAtStr,
		ExpiresAtUTC:        expiresAtStr,
		Retention:           cloneRetention(opts.Retention),
		Recipients:          slots,
	}

	headerBytes, err := json.Marshal(header)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal encrypted header: %v", ErrInvalidFormat, err)
	}
	if len(headerBytes) == 0 || len(headerBytes) > MaxEncryptedHeaderBytes {
		return nil, fmt.Errorf("%w: encrypted header length %d out of range 1..%d", ErrInvalidFormat, len(headerBytes), MaxEncryptedHeaderBytes)
	}

	headerDigest := sha256.Sum256(headerBytes)
	payloadKeyInfo := farixPayloadKeyPrefix + fileID + "\x00" + senderID
	payloadKey, err := hkdf.Key(sha256.New, cek, payloadNonce, payloadKeyInfo, 32)
	if err != nil {
		clear(payloadKey)
		return nil, fmt.Errorf("%w: derive payload key: %v", ErrInvalidFormat, err)
	}
	defer clear(payloadKey)

	pBlock, err := aes.NewCipher(payloadKey)
	if err != nil {
		return nil, fmt.Errorf("%w: init AES-256 payload cipher: %v", ErrInvalidFormat, err)
	}
	pGCM, err := cipher.NewGCM(pBlock)
	if err != nil {
		return nil, fmt.Errorf("%w: init GCM payload cipher: %v", ErrInvalidFormat, err)
	}
	payloadAAD := buildPayloadAAD(headerDigest, payloadNonce)
	ciphertext := pGCM.Seal(nil, payloadNonce, innerFaris, payloadAAD)
	if len(ciphertext) < 16 || len(ciphertext) > MaxFileBytes {
		return nil, fmt.Errorf("%w: ciphertext length %d out of range", ErrInvalidFormat, len(ciphertext))
	}

	ctSum := sha256.Sum256(ciphertext)
	outerSigInput := buildOuterSigInput(FlagFarixDefault, headerBytes, payloadNonce, uint64(len(ciphertext)), ctSum)
	outerSig := ed25519.Sign(sender.Signing, outerSigInput)

	totalWire := uint64(farixFixedPrefixSize) + uint64(len(headerBytes)) + farixNonceSize + 8 + uint64(len(ciphertext)) + ed25519.SignatureSize + footerSHA256Size
	if totalWire > MaxFileBytes {
		return nil, fmt.Errorf("%w: .farix wire size %d exceeds max %d", ErrInvalidFormat, totalWire, MaxFileBytes)
	}
	out := make([]byte, 0, int(totalWire))
	out = append(out, MagicFarix...)
	out = binary.BigEndian.AppendUint16(out, FlagFarixDefault)
	out = binary.BigEndian.AppendUint16(out, 0)
	out = binary.BigEndian.AppendUint32(out, uint32(len(headerBytes)))
	out = append(out, headerBytes...)
	out = append(out, payloadNonce...)
	out = binary.BigEndian.AppendUint64(out, uint64(len(ciphertext)))
	out = append(out, ciphertext...)
	out = append(out, outerSig...)
	footer := sha256.Sum256(out)
	out = append(out, footer[:]...)
	return out, nil
}

// Decrypt fail-closed verifies and decrypts a .farix file for recipient using
// a separately pinned senderPub at UTC clock now (defaulting to time.Now().UTC()).
//
// Fail-closed order:
//  1. Magic, bounds, zero flags, exact EOF, FooterSHA256.
//  2. Strict canonical EncryptedHeader (ascending unique Recipients).
//  3. Check ExpiresAtUTC at now (ErrExpired) BEFORE key unwrap.
//  4. Verify OuterSignature against pinned senderPub BEFORE ECDH/GCM.
//  5. Locate matching RecipientSlot (ErrRecipientNotFound).
//  6. Unwrap CEK via X25519+HKDF-SHA256+AES-256-GCM with wrapAAD.
//  7. Decrypt inner .faris via HKDF-SHA256+AES-256-GCM with payloadAAD.
//  8. Verify inner .faris against senderPub and cross-check inner/outer
//     SignerID, CreatedAtUTC, ExpiresAtUTC, and Retention (ErrSignerMismatch).
func Decrypt(data []byte, recipient nex.Identity, senderPub nex.Public, now time.Time) (SignedFile, EncryptedFile, error) {
	parsed, err := parseEncryptedFrame(data)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, err
	}

	evalNow := now
	if evalNow.IsZero() {
		evalNow = time.Now().UTC()
	} else {
		evalNow = evalNow.UTC()
	}

	// Step 3: Expiry check BEFORE key unwrap.
	if parsed.expiresAt != nil && !evalNow.Before(*parsed.expiresAt) {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: encrypted file expired at %s (now=%s)", ErrExpired, parsed.header.ExpiresAtUTC, formatUTC(evalNow))
	}

	// Step 4: Verify OuterSignature against pinned senderPub BEFORE ECDH/GCM.
	if err := validatePublicKey(senderPub); err != nil {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: invalid pinned sender public key: %v", ErrSignatureInvalid, err)
	}
	if parsed.header.SenderID != senderPub.ID() ||
		parsed.header.SenderEd25519SHA256 != sha256Hex(senderPub.Signing) ||
		!bytes.Equal(parsed.header.SenderPublic.Signing, senderPub.Signing) ||
		!bytes.Equal(parsed.header.SenderPublic.Encryption, senderPub.Encryption) {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: outer sender does not match pinned sender public key", ErrSignatureInvalid)
	}

	ctSum := sha256.Sum256(parsed.ciphertext)
	outerSigInput := buildOuterSigInput(FlagFarixDefault, parsed.headerBytes, parsed.payloadNonce, uint64(len(parsed.ciphertext)), ctSum)
	if !ed25519.Verify(senderPub.Signing, outerSigInput, parsed.outerSig) {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: outer ed25519 signature verification failed", ErrSignatureInvalid)
	}

	// Step 5: Validate recipient identity and find matching slot.
	recPub, err := validateIdentity(recipient)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, err
	}
	recPriv, err := ecdh.X25519().NewPrivateKey(recipient.Encryption)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: invalid recipient X25519 private key: %v", ErrInvalidFormat, err)
	}
	recID := recPub.ID()

	var slot *RecipientSlot
	for i := range parsed.header.Recipients {
		if parsed.header.Recipients[i].RecipientID == recID {
			slot = &parsed.header.Recipients[i]
			break
		}
	}
	if slot == nil {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: recipient %s not listed in .farix header", ErrRecipientNotFound, recID)
	}

	// Step 6: Unwrap CEK.
	ephPubBytes, err := decodeExactBase64("ephemeral_x25519_b64", slot.EphemeralX25519, 32)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, err
	}
	wrapNonce, err := decodeExactBase64("wrap_nonce_b64", slot.WrapNonce, farixNonceSize)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, err
	}
	wrappedCEK, err := decodeExactBase64("wrapped_cek_b64", slot.WrappedCEK, farixWrappedCEKSize)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, err
	}

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: invalid ephemeral X25519 key: %v", ErrInvalidFormat, err)
	}
	ss, err := recPriv.ECDH(ephPub)
	if err != nil || len(ss) != 32 || allZeroBytes(ss) {
		clear(ss)
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: X25519 ECDH failed", ErrTampered)
	}

	salt := make([]byte, 0, 64)
	salt = append(salt, ephPubBytes...)
	salt = append(salt, recPub.Encryption...)
	kekInfo := farixCEKWrapInfoPrefix + parsed.header.FileID + "\x00" + parsed.header.SenderID + "\x00" + recID
	kek, err := hkdf.Key(sha256.New, ss, salt, kekInfo, 32)
	clear(ss)
	if err != nil {
		clear(kek)
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: derive KEK: %v", ErrTampered, err)
	}

	kBlock, err := aes.NewCipher(kek)
	if err != nil {
		clear(kek)
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: init KEK cipher: %v", ErrTampered, err)
	}
	kGCM, err := cipher.NewGCM(kBlock)
	if err != nil {
		clear(kek)
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: init KEK GCM: %v", ErrTampered, err)
	}
	wrapAAD := buildWrapAAD(parsed.header.FileID, parsed.header.SenderID, recID, parsed.header.CreatedAtUTC, parsed.header.ExpiresAtUTC)
	cek, err := kGCM.Open(nil, wrapNonce, wrappedCEK, wrapAAD)
	clear(kek)
	if err != nil || len(cek) != farixCEKSize {
		clear(cek)
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: CEK unwrap failed", ErrTampered)
	}
	defer clear(cek)

	// Step 7: Decrypt inner .faris payload.
	headerDigest := sha256.Sum256(parsed.headerBytes)
	payloadKeyInfo := farixPayloadKeyPrefix + parsed.header.FileID + "\x00" + parsed.header.SenderID
	payloadKey, err := hkdf.Key(sha256.New, cek, parsed.payloadNonce, payloadKeyInfo, 32)
	if err != nil {
		clear(payloadKey)
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: derive payload key: %v", ErrTampered, err)
	}
	defer clear(payloadKey)

	pBlock, err := aes.NewCipher(payloadKey)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: init payload cipher: %v", ErrTampered, err)
	}
	pGCM, err := cipher.NewGCM(pBlock)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: init payload GCM: %v", ErrTampered, err)
	}
	payloadAAD := buildPayloadAAD(headerDigest, parsed.payloadNonce)
	innerFaris, err := pGCM.Open(nil, parsed.payloadNonce, parsed.ciphertext, payloadAAD)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: payload AEAD decryption failed", ErrTampered)
	}

	// Step 8: Parse inner .faris first so inner/outer signer mismatches
	// deterministically yield ErrSignerMismatch before VerifySigned rejects.
	innerParsed, err := parseSignedFrame(innerFaris)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, err
	}
	if innerParsed.flags != FlagFarisEmbedded {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: inner .faris must be embedded", ErrInvalidFormat)
	}
	if innerParsed.header.SignerID != parsed.header.SenderID ||
		innerParsed.header.SignerEd25519SHA256 != parsed.header.SenderEd25519SHA256 ||
		!bytes.Equal(innerParsed.header.SignerPublic.Signing, parsed.header.SenderPublic.Signing) ||
		!bytes.Equal(innerParsed.header.SignerPublic.Encryption, parsed.header.SenderPublic.Encryption) {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: inner .faris signer %s != outer sender %s", ErrSignerMismatch, innerParsed.header.SignerID, parsed.header.SenderID)
	}
	if innerParsed.header.CreatedAtUTC != parsed.header.CreatedAtUTC ||
		innerParsed.header.ExpiresAtUTC != parsed.header.ExpiresAtUTC ||
		!retentionEqual(innerParsed.header.Retention, parsed.header.Retention) {
		return SignedFile{}, EncryptedFile{}, fmt.Errorf("%w: %w: inner .faris lifecycle metadata does not match outer header", ErrSignerMismatch, ErrTampered)
	}

	signedFile, err := verifyParsedSigned(innerParsed, innerParsed.wirePayload, senderPub, evalNow)
	if err != nil {
		return SignedFile{}, EncryptedFile{}, err
	}

	encFile := EncryptedFile{
		Header:         parsed.header,
		PayloadNonce:   append([]byte(nil), parsed.payloadNonce...),
		CiphertextLen:  uint64(len(parsed.ciphertext)),
		OuterSignature: append([]byte(nil), parsed.outerSig...),
		FooterSHA256:   parsed.footerHex,
	}
	return signedFile, encFile, nil
}

type parsedEncrypted struct {
	headerBytes  []byte
	header       EncryptedHeader
	payloadNonce []byte
	ciphertext   []byte
	outerSig     []byte
	footerHex    string
	createdAt    time.Time
	expiresAt    *time.Time
}

func parseEncryptedFrame(data []byte) (parsedEncrypted, error) {
	minSize := farixFixedPrefixSize + farixNonceSize + 8 + 16 + ed25519.SignatureSize + footerSHA256Size
	if len(data) < len(MagicFarix) || !bytes.Equal(data[:len(MagicFarix)], []byte(MagicFarix)) {
		return parsedEncrypted{}, fmt.Errorf("%w: expected %q", ErrInvalidMagic, MagicFarix)
	}
	if len(data) > MaxFileBytes {
		return parsedEncrypted{}, fmt.Errorf("%w: .farix size %d exceeds max %d", ErrInvalidFormat, len(data), MaxFileBytes)
	}
	if len(data) < minSize {
		return parsedEncrypted{}, fmt.Errorf("%w: .farix too short (%d bytes)", ErrInvalidFormat, len(data))
	}

	bodyLen := len(data) - footerSHA256Size
	wantFooter := sha256.Sum256(data[:bodyLen])
	if subtle.ConstantTimeCompare(wantFooter[:], data[bodyLen:]) != 1 {
		return parsedEncrypted{}, fmt.Errorf("%w: .farix footer SHA-256 mismatch", ErrTampered)
	}

	flags := binary.BigEndian.Uint16(data[8:10])
	if flags != FlagFarixDefault {
		return parsedEncrypted{}, fmt.Errorf("%w: .farix flags must be 0, got 0x%04x", ErrInvalidFormat, flags)
	}
	reserved := binary.BigEndian.Uint16(data[10:12])
	if reserved != 0 {
		return parsedEncrypted{}, fmt.Errorf("%w: .farix reserved must be 0, got 0x%04x", ErrInvalidFormat, reserved)
	}
	headerLen := binary.BigEndian.Uint32(data[12:16])
	if headerLen == 0 || headerLen > MaxEncryptedHeaderBytes {
		return parsedEncrypted{}, fmt.Errorf("%w: .farix header_len %d out of range 1..%d", ErrInvalidFormat, headerLen, MaxEncryptedHeaderBytes)
	}

	sigOffset := bodyLen - ed25519.SignatureSize
	off := farixFixedPrefixSize
	if off+int(headerLen)+farixNonceSize+8 > sigOffset {
		return parsedEncrypted{}, fmt.Errorf("%w: .farix header truncated", ErrInvalidFormat)
	}
	headerBytes := data[off : off+int(headerLen)]
	off += int(headerLen)

	payloadNonce := make([]byte, farixNonceSize)
	copy(payloadNonce, data[off:off+farixNonceSize])
	off += farixNonceSize

	ctLen := binary.BigEndian.Uint64(data[off : off+8])
	off += 8
	if ctLen < 16 || ctLen > MaxFileBytes {
		return parsedEncrypted{}, fmt.Errorf("%w: .farix ciphertext_len %d out of range", ErrInvalidFormat, ctLen)
	}
	if uint64(sigOffset-off) != ctLen {
		return parsedEncrypted{}, fmt.Errorf("%w: .farix ciphertext_len %d does not match remaining bytes %d", ErrInvalidFormat, ctLen, sigOffset-off)
	}

	ciphertext := make([]byte, ctLen)
	copy(ciphertext, data[off:sigOffset])
	outerSig := make([]byte, ed25519.SignatureSize)
	copy(outerSig, data[sigOffset:bodyLen])

	var header EncryptedHeader
	if err := decodeStrictCanonicalJSON(headerBytes, &header); err != nil {
		return parsedEncrypted{}, fmt.Errorf("%w: encrypted header: %v", ErrInvalidFormat, err)
	}
	if header.Schema != EncryptedSchema {
		return parsedEncrypted{}, fmt.Errorf("%w: unexpected encrypted header schema %q", ErrInvalidFormat, header.Schema)
	}
	if err := validateHexDigest("header.file_id", header.FileID, 32); err != nil {
		return parsedEncrypted{}, err
	}
	if err := validateSHA256Hex("header.sender_id", header.SenderID); err != nil {
		return parsedEncrypted{}, err
	}
	if err := validateSHA256Hex("header.sender_ed25519_sha256", header.SenderEd25519SHA256); err != nil {
		return parsedEncrypted{}, err
	}
	if err := validatePublicKey(header.SenderPublic); err != nil {
		return parsedEncrypted{}, err
	}
	if header.SenderPublic.ID() != header.SenderID || sha256Hex(header.SenderPublic.Signing) != header.SenderEd25519SHA256 {
		return parsedEncrypted{}, fmt.Errorf("%w: encrypted header sender_public mismatch", ErrTampered)
	}
	if header.CipherSuite != CipherSuite {
		return parsedEncrypted{}, fmt.Errorf("%w: unsupported cipher_suite %q", ErrInvalidFormat, header.CipherSuite)
	}
	if header.InnerKind != InnerKindFaris {
		return parsedEncrypted{}, fmt.Errorf("%w: unsupported inner_kind %q", ErrInvalidFormat, header.InnerKind)
	}
	createdAt, err := parseStrictUTC("created_at_utc", header.CreatedAtUTC)
	if err != nil {
		return parsedEncrypted{}, err
	}
	var expiresAtPtr *time.Time
	if header.ExpiresAtUTC != "" {
		exp, err := parseStrictUTC("expires_at_utc", header.ExpiresAtUTC)
		if err != nil {
			return parsedEncrypted{}, err
		}
		if !exp.After(createdAt) {
			return parsedEncrypted{}, fmt.Errorf("%w: expires_at_utc must be after created_at_utc", ErrInvalidFormat)
		}
		expiresAtPtr = &exp
	}
	if err := validateRetention(header.Retention, createdAt, expiresAtPtr); err != nil {
		return parsedEncrypted{}, err
	}
	if len(header.Recipients) == 0 || len(header.Recipients) > MaxRecipients {
		return parsedEncrypted{}, fmt.Errorf("%w: recipient slot count %d out of range 1..%d", ErrInvalidFormat, len(header.Recipients), MaxRecipients)
	}
	prevID := ""
	for i, r := range header.Recipients {
		if err := validateSHA256Hex("recipient.recipient_id", r.RecipientID); err != nil {
			return parsedEncrypted{}, err
		}
		if i > 0 && r.RecipientID <= prevID {
			return parsedEncrypted{}, fmt.Errorf("%w: recipients must be strictly ascending and unique", ErrInvalidFormat)
		}
		prevID = r.RecipientID
		if _, err := decodeExactBase64("ephemeral_x25519_b64", r.EphemeralX25519, 32); err != nil {
			return parsedEncrypted{}, err
		}
		if _, err := decodeExactBase64("wrap_nonce_b64", r.WrapNonce, farixNonceSize); err != nil {
			return parsedEncrypted{}, err
		}
		if _, err := decodeExactBase64("wrapped_cek_b64", r.WrappedCEK, farixWrappedCEKSize); err != nil {
			return parsedEncrypted{}, err
		}
	}

	return parsedEncrypted{
		headerBytes:  append([]byte(nil), headerBytes...),
		header:       header,
		payloadNonce: payloadNonce,
		ciphertext:   ciphertext,
		outerSig:     outerSig,
		footerHex:    hex.EncodeToString(wantFooter[:]),
		createdAt:    createdAt,
		expiresAt:    expiresAtPtr,
	}, nil
}

func decodeExactBase64(field, s string, wantLen int) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("%w: %s invalid base64: %v", ErrInvalidFormat, field, err)
	}
	if base64.StdEncoding.EncodeToString(b) != s {
		return nil, fmt.Errorf("%w: %s non-canonical base64", ErrInvalidFormat, field)
	}
	if len(b) != wantLen {
		return nil, fmt.Errorf("%w: %s length %d != expected %d", ErrInvalidFormat, field, len(b), wantLen)
	}
	return b, nil
}

func buildWrapAAD(fileID, senderID, recipientID, createdAtUTC, expiresAtUTC string) []byte {
	return []byte(farixWrapAADPrefix + fileID + "\x00" + senderID + "\x00" + recipientID + "\x00" + CipherSuite + "\x00" + createdAtUTC + "\x00" + expiresAtUTC)
}

func buildPayloadAAD(headerDigest [32]byte, payloadNonce []byte) []byte {
	out := make([]byte, 0, len(farixPayloadAADPrefix)+32+len(payloadNonce))
	out = append(out, farixPayloadAADPrefix...)
	out = append(out, headerDigest[:]...)
	out = append(out, payloadNonce...)
	return out
}

func buildOuterSigInput(flags uint16, headerBytes, payloadNonce []byte, ciphertextLen uint64, ciphertextSHA256 [32]byte) []byte {
	out := make([]byte, 0, len(farixOuterDomainPrefix)+2+4+len(headerBytes)+len(payloadNonce)+8+32)
	out = append(out, farixOuterDomainPrefix...)
	out = binary.BigEndian.AppendUint16(out, flags)
	out = binary.BigEndian.AppendUint32(out, uint32(len(headerBytes)))
	out = append(out, headerBytes...)
	out = append(out, payloadNonce...)
	out = binary.BigEndian.AppendUint64(out, ciphertextLen)
	out = append(out, ciphertextSHA256[:]...)
	return out
}
