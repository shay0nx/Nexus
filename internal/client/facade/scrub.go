package facade

import (
	"bytes"
	"encoding/binary"
	"net/http"
)

var pngSignature = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

// ScrubMetadata strips EXIF/text metadata segments from JPEG and PNG files locally on the client
// before chunking and encryption. Non-image formats or malformed files are returned untouched.
func ScrubMetadata(_ string, data []byte) (cleaned []byte, strippedBytes int, mediaType string, scrubbed bool) {
	if len(data) == 0 {
		return data, 0, "application/octet-stream", false
	}
	mediaType = http.DetectContentType(data)

	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xD8 {
		if out, removed, ok := scrubJPEG(data); ok && removed > 0 {
			return out, removed, "image/jpeg", true
		}
		return data, 0, "image/jpeg", false
	}

	if len(data) >= len(pngSignature) && bytes.Equal(data[:len(pngSignature)], pngSignature) {
		if out, removed, ok := scrubPNG(data); ok && removed > 0 {
			return out, removed, "image/png", true
		}
		return data, 0, "image/png", false
	}

	return data, 0, mediaType, false
}

// scrubJPEG removes APP1..APP15 (0xFFE1..0xFFEF, including EXIF/XMP/IPTC) and COM (0xFFFE)
// marker segments prior to Start-of-Scan (0xFFDA).
func scrubJPEG(data []byte) ([]byte, int, bool) {
	var out bytes.Buffer
	out.Grow(len(data))
	out.Write(data[:2]) // SOI (0xFFD8)

	pos := 2
	removed := 0
	for pos < len(data) {
		if data[pos] != 0xFF {
			return nil, 0, false
		}
		// Skip fill 0xFF bytes.
		markerStart := pos
		for pos < len(data) && data[pos] == 0xFF {
			pos++
		}
		if pos >= len(data) {
			return nil, 0, false
		}
		marker := data[pos]
		pos++

		// SOS (0xDA) or EOI (0xD9): copy remainder verbatim.
		if marker == 0xDA || marker == 0xD9 {
			out.Write(data[markerStart:])
			return out.Bytes(), removed, true
		}
		// Standalone markers without length (RST0..RST7, TEM).
		if (marker >= 0xD0 && marker <= 0xD7) || marker == 0x01 {
			out.Write(data[markerStart:pos])
			continue
		}
		if pos+2 > len(data) {
			return nil, 0, false
		}
		segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
		if segLen < 2 || pos+segLen > len(data) {
			return nil, 0, false
		}
		segEnd := pos + segLen

		// Strip APP1..APP15 (EXIF/XMP/etc.) and COM (comments); keep APP0 (JFIF) and image tables.
		if (marker >= 0xE1 && marker <= 0xEF) || marker == 0xFE {
			removed += segEnd - markerStart
		} else {
			out.Write(data[markerStart:segEnd])
		}
		pos = segEnd
	}
	return out.Bytes(), removed, true
}

// scrubPNG removes ancillary metadata chunks (eXIf, tEXt, zTXt, iTXt, tIME).
func scrubPNG(data []byte) ([]byte, int, bool) {
	var out bytes.Buffer
	out.Grow(len(data))
	out.Write(pngSignature)

	pos := len(pngSignature)
	removed := 0
	sawIEND := false

	for pos < len(data) {
		if pos+12 > len(data) {
			return nil, 0, false
		}
		chunkLen := int(binary.BigEndian.Uint32(data[pos : pos+4]))
		chunkType := string(data[pos+4 : pos+8])
		totalChunk := 12 + chunkLen
		if chunkLen < 0 || pos+totalChunk > len(data) {
			return nil, 0, false
		}

		switch chunkType {
		case "eXIf", "tEXt", "zTXt", "iTXt", "tIME":
			removed += totalChunk
		default:
			out.Write(data[pos : pos+totalChunk])
		}
		pos += totalChunk
		if chunkType == "IEND" {
			sawIEND = true
			break
		}
	}
	if !sawIEND {
		return nil, 0, false
	}
	return out.Bytes(), removed, true
}
