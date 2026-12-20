package farifile

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

const (
	faribHeaderSize      = 32
	faribFrameHeaderSize = 40 // Kind(2) + Flags(2) + PayloadLen(4) + PayloadSHA256(32)
	footerSHA256Size     = 32
	faribAllowedFlags    = FlagFaribHasUTF8 | FlagFaribPacked
	maxMetaTextBytes     = 256
)

func validateMetadata(meta Metadata) error {
	if meta.Schema != BinarySchema {
		return fmt.Errorf("%w: unexpected .farib metadata schema %q", ErrInvalidFormat, meta.Schema)
	}
	if err := validateOptionalMetaText("metadata.content_type", meta.ContentType, maxMetaTextBytes); err != nil {
		return err
	}
	if meta.SourceSHA256 != "" {
		if err := validateSHA256Hex("metadata.source_sha256", meta.SourceSHA256); err != nil {
			return err
		}
	}
	if err := validateOptionalMetaText("metadata.profile", meta.Profile, maxMetaTextBytes); err != nil {
		return err
	}
	if err := validateOptionalMetaText("metadata.codec", meta.Codec, maxMetaTextBytes); err != nil {
		return err
	}
	return nil
}

// EncodeBinary serializes bf into the canonical .farib big-endian wire format.
func EncodeBinary(bf BinaryFile) ([]byte, error) {
	if bf.Flags&^faribAllowedFlags != 0 {
		return nil, fmt.Errorf("%w: unsupported .farib flags 0x%04x", ErrInvalidFormat, bf.Flags)
	}
	if len(bf.Frames) == 0 || len(bf.Frames) > MaxFrames {
		return nil, fmt.Errorf("%w: .farib frame count must be in 1..%d, got %d", ErrInvalidFormat, MaxFrames, len(bf.Frames))
	}

	meta := bf.Metadata
	if meta.Schema == "" {
		meta.Schema = BinarySchema
	}
	if err := validateMetadata(meta); err != nil {
		return nil, err
	}
	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("%w: marshal .farib metadata: %v", ErrInvalidFormat, err)
	}
	if len(metaBytes) == 0 || len(metaBytes) > MaxBinaryMetaBytes {
		return nil, fmt.Errorf("%w: .farib metadata length %d out of range 1..%d", ErrInvalidFormat, len(metaBytes), MaxBinaryMetaBytes)
	}

	var uncompressedTotal uint64
	totalWire := uint64(faribHeaderSize) + uint64(len(metaBytes)) + footerSHA256Size
	frameDigests := make([][32]byte, len(bf.Frames))

	for i, f := range bf.Frames {
		if f.Kind < FrameFariUTF8 || f.Kind > FrameRawBytes {
			return nil, fmt.Errorf("%w: frame[%d] unsupported kind %d", ErrInvalidFormat, i, f.Kind)
		}
		if f.Flags != 0 {
			return nil, fmt.Errorf("%w: frame[%d] flags must be 0, got 0x%04x", ErrInvalidFormat, i, f.Flags)
		}
		if len(f.Payload) > MaxFrameBytes {
			return nil, fmt.Errorf("%w: frame[%d] payload length %d exceeds max %d", ErrInvalidFormat, i, len(f.Payload), MaxFrameBytes)
		}
		sum := sha256.Sum256(f.Payload)
		if f.PayloadSHA256 != "" {
			if err := validateSHA256Hex("frame.payload_sha256", f.PayloadSHA256); err != nil {
				return nil, err
			}
			if hex.EncodeToString(sum[:]) != f.PayloadSHA256 {
				return nil, fmt.Errorf("%w: frame[%d] payload_sha256 does not match payload bytes", ErrInvalidFormat, i)
			}
		}
		frameDigests[i] = sum
		uncompressedTotal += uint64(len(f.Payload))
		if uncompressedTotal > MaxFileBytes {
			return nil, fmt.Errorf("%w: .farib uncompressed total %d exceeds max %d", ErrInvalidFormat, uncompressedTotal, MaxFileBytes)
		}
		totalWire += uint64(faribFrameHeaderSize) + uint64(len(f.Payload))
		if totalWire > MaxFileBytes {
			return nil, fmt.Errorf("%w: .farib wire size %d exceeds max %d", ErrInvalidFormat, totalWire, MaxFileBytes)
		}
	}

	out := make([]byte, 0, int(totalWire))
	out = append(out, MagicFarib...)
	out = binary.BigEndian.AppendUint16(out, bf.Flags)
	out = binary.BigEndian.AppendUint16(out, uint16(len(metaBytes)))
	out = binary.BigEndian.AppendUint32(out, uint32(len(bf.Frames)))
	out = binary.BigEndian.AppendUint64(out, bf.CreatedUnixNs)
	out = binary.BigEndian.AppendUint64(out, uncompressedTotal)
	out = append(out, metaBytes...)

	for i, f := range bf.Frames {
		out = binary.BigEndian.AppendUint16(out, f.Kind)
		out = binary.BigEndian.AppendUint16(out, 0)
		out = binary.BigEndian.AppendUint32(out, uint32(len(f.Payload)))
		out = append(out, frameDigests[i][:]...)
		out = append(out, f.Payload...)
	}

	footer := sha256.Sum256(out)
	out = append(out, footer[:]...)
	return out, nil
}

// DecodeBinary parses and fail-closed verifies a canonical .farib file.
func DecodeBinary(data []byte) (BinaryFile, error) {
	if len(data) < faribHeaderSize+footerSHA256Size {
		if len(data) >= len(MagicFarib) && !bytes.Equal(data[:len(MagicFarib)], []byte(MagicFarib)) {
			return BinaryFile{}, fmt.Errorf("%w: expected %q", ErrInvalidMagic, MagicFarib)
		}
		return BinaryFile{}, fmt.Errorf("%w: .farib too short (%d bytes)", ErrInvalidFormat, len(data))
	}
	if !bytes.Equal(data[:len(MagicFarib)], []byte(MagicFarib)) {
		return BinaryFile{}, fmt.Errorf("%w: expected %q", ErrInvalidMagic, MagicFarib)
	}
	if len(data) > MaxFileBytes {
		return BinaryFile{}, fmt.Errorf("%w: .farib size %d exceeds max %d", ErrInvalidFormat, len(data), MaxFileBytes)
	}

	bodyLen := len(data) - footerSHA256Size
	wantFooter := sha256.Sum256(data[:bodyLen])
	gotFooter := data[bodyLen:]
	if subtle.ConstantTimeCompare(wantFooter[:], gotFooter) != 1 {
		return BinaryFile{}, fmt.Errorf("%w: .farib footer SHA-256 mismatch", ErrTampered)
	}

	flags := binary.BigEndian.Uint16(data[8:10])
	if flags&^faribAllowedFlags != 0 {
		return BinaryFile{}, fmt.Errorf("%w: reserved .farib flag bits set: 0x%04x", ErrInvalidFormat, flags)
	}
	metaLen := int(binary.BigEndian.Uint16(data[10:12]))
	if metaLen == 0 || metaLen > MaxBinaryMetaBytes {
		return BinaryFile{}, fmt.Errorf("%w: .farib meta_len %d out of range 1..%d", ErrInvalidFormat, metaLen, MaxBinaryMetaBytes)
	}
	frameCount := binary.BigEndian.Uint32(data[12:16])
	if frameCount == 0 || frameCount > MaxFrames {
		return BinaryFile{}, fmt.Errorf("%w: .farib frame_count %d out of range 1..%d", ErrInvalidFormat, frameCount, MaxFrames)
	}
	createdUnixNs := binary.BigEndian.Uint64(data[16:24])
	uncompressedTotal := binary.BigEndian.Uint64(data[24:32])
	if uncompressedTotal > MaxFileBytes {
		return BinaryFile{}, fmt.Errorf("%w: .farib uncompressed_total_len %d exceeds max %d", ErrInvalidFormat, uncompressedTotal, MaxFileBytes)
	}

	off := faribHeaderSize
	if off+metaLen > bodyLen {
		return BinaryFile{}, fmt.Errorf("%w: .farib truncated metadata", ErrInvalidFormat)
	}
	var meta Metadata
	if err := decodeStrictCanonicalJSON(data[off:off+metaLen], &meta); err != nil {
		return BinaryFile{}, fmt.Errorf("%w: metadata: %v", ErrInvalidFormat, err)
	}
	if err := validateMetadata(meta); err != nil {
		return BinaryFile{}, err
	}
	off += metaLen

	frames := make([]Frame, 0, frameCount)
	var sumPayload uint64
	for i := uint32(0); i < frameCount; i++ {
		if bodyLen-off < faribFrameHeaderSize {
			return BinaryFile{}, fmt.Errorf("%w: .farib truncated frame[%d] header", ErrInvalidFormat, i)
		}
		kind := binary.BigEndian.Uint16(data[off : off+2])
		fflags := binary.BigEndian.Uint16(data[off+2 : off+4])
		plen := binary.BigEndian.Uint32(data[off+4 : off+8])
		wantHash := data[off+8 : off+40]
		off += faribFrameHeaderSize

		if kind < FrameFariUTF8 || kind > FrameRawBytes {
			return BinaryFile{}, fmt.Errorf("%w: frame[%d] unsupported kind %d", ErrInvalidFormat, i, kind)
		}
		if fflags != 0 {
			return BinaryFile{}, fmt.Errorf("%w: frame[%d] non-zero flags 0x%04x", ErrInvalidFormat, i, fflags)
		}
		if plen > MaxFrameBytes {
			return BinaryFile{}, fmt.Errorf("%w: frame[%d] payload_len %d exceeds max %d", ErrInvalidFormat, i, plen, MaxFrameBytes)
		}
		if bodyLen-off < int(plen) {
			return BinaryFile{}, fmt.Errorf("%w: .farib truncated frame[%d] payload", ErrInvalidFormat, i)
		}
		payload := make([]byte, plen)
		copy(payload, data[off:off+int(plen)])
		off += int(plen)

		actualHash := sha256.Sum256(payload)
		if subtle.ConstantTimeCompare(actualHash[:], wantHash) != 1 {
			return BinaryFile{}, fmt.Errorf("%w: frame[%d] payload SHA-256 mismatch", ErrTampered, i)
		}
		sumPayload += uint64(plen)
		if sumPayload > MaxFileBytes {
			return BinaryFile{}, fmt.Errorf("%w: .farib total payload exceeds max %d", ErrInvalidFormat, MaxFileBytes)
		}
		frames = append(frames, Frame{
			Kind:          kind,
			Flags:         fflags,
			PayloadSHA256: hex.EncodeToString(actualHash[:]),
			Payload:       payload,
		})
	}

	if off != bodyLen {
		return BinaryFile{}, fmt.Errorf("%w: .farib trailing %d bytes before footer", ErrInvalidFormat, bodyLen-off)
	}
	if sumPayload != uncompressedTotal {
		return BinaryFile{}, fmt.Errorf("%w: .farib uncompressed_total_len %d != sum %d", ErrInvalidFormat, uncompressedTotal, sumPayload)
	}

	return BinaryFile{
		Flags:         flags,
		CreatedUnixNs: createdUnixNs,
		Metadata:      meta,
		Frames:        frames,
		FooterSHA256:  hex.EncodeToString(wantFooter[:]),
	}, nil
}
