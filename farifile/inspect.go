package farifile

import (
	"bytes"
	"fmt"
	"time"
	"unicode/utf8"
)

// Inspect detects the fari/file/v1 wire format (.fari, .farib, .faris, .farix),
// validates framing/checksums without requiring any private key, and returns
// an InspectSummary.
func Inspect(data []byte) (InspectSummary, error) {
	if len(data) > MaxFileBytes {
		return InspectSummary{}, fmt.Errorf("%w: input size %d exceeds max %d", ErrInvalidFormat, len(data), MaxFileBytes)
	}
	if len(data) >= 8 {
		switch string(data[:8]) {
		case MagicFarib:
			bf, err := DecodeBinary(data)
			if err != nil {
				return InspectSummary{}, err
			}
			var total int64
			for _, f := range bf.Frames {
				total += int64(len(f.Payload))
			}
			contentKind := ContentKindFarib
			if bf.Metadata.ContentType != "" {
				contentKind = bf.Metadata.ContentType
			}
			var createdUTC string
			if bf.CreatedUnixNs > 0 {
				createdUTC = formatUTC(time.Unix(0, int64(bf.CreatedUnixNs)).UTC())
			}
			return InspectSummary{
				Format:        "farib",
				Schema:        bf.Metadata.Schema,
				ContentKind:   contentKind,
				ContentSHA256: bf.Metadata.SourceSHA256,
				ContentSize:   total,
				CreatedAtUTC:  createdUTC,
				FooterSHA256:  bf.FooterSHA256,
			}, nil

		case MagicFaris:
			parsed, err := parseSignedFrame(data)
			if err != nil {
				return InspectSummary{}, err
			}
			return InspectSummary{
				Format:        "faris",
				Schema:        parsed.header.Schema,
				SignerID:      parsed.header.SignerID,
				ContentKind:   parsed.header.ContentKind,
				ContentSHA256: parsed.header.ContentSHA256,
				ContentSize:   parsed.header.ContentSize,
				CreatedAtUTC:  parsed.header.CreatedAtUTC,
				ExpiresAtUTC:  parsed.header.ExpiresAtUTC,
				Retention:     cloneRetention(parsed.header.Retention),
				FooterSHA256:  parsed.footerHex,
			}, nil

		case MagicFarix:
			parsed, err := parseEncryptedFrame(data)
			if err != nil {
				return InspectSummary{}, err
			}
			recIDs := make([]string, len(parsed.header.Recipients))
			for i, r := range parsed.header.Recipients {
				recIDs[i] = r.RecipientID
			}
			return InspectSummary{
				Format:       "farix",
				Schema:       parsed.header.Schema,
				SignerID:     parsed.header.SenderID,
				ContentKind:  parsed.header.InnerKind,
				ContentSize:  int64(len(parsed.ciphertext)),
				CreatedAtUTC: parsed.header.CreatedAtUTC,
				ExpiresAtUTC: parsed.header.ExpiresAtUTC,
				Retention:    cloneRetention(parsed.header.Retention),
				RecipientIDs: recIDs,
				FooterSHA256: parsed.footerHex,
			}, nil
		}
	}

	// Reject binary inputs with unrecognized magic or non-UTF-8 / NUL bytes cleanly.
	if bytes.IndexByte(data, 0x00) >= 0 || !utf8.Valid(data) {
		return InspectSummary{}, fmt.Errorf("%w: unrecognized binary format", ErrInvalidMagic)
	}

	canon, digest, err := CanonicalizeFari(data)
	if err != nil {
		return InspectSummary{}, err
	}
	return InspectSummary{
		Format:        "fari",
		Schema:        TextSchema,
		ContentKind:   ContentKindFari,
		ContentSHA256: digest,
		ContentSize:   int64(len(canon)),
	}, nil
}
