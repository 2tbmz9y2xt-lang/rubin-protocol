package paircontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"
)

// A control file is 33 units of 512 bytes. A unit is the physical generation in eight little
// endian bytes and the next 504 bytes of the frame. The frame is magic, generation, record
// length, record and the SHA-256 of these four, then zeros.
const (
	frameMagicV1 = "RBNPAIR\x01"
	stampSizeV1  = 8
	unitSizeV1   = 512
	unitDataV1   = unitSizeV1 - stampSizeV1
	fileSizeV1   = 33 * unitSizeV1
	frameSizeV1  = 33 * unitDataV1
	recordAtV1   = len(frameMagicV1) + 16
)

// encodeFrameV1 returns the whole file for a record image of at most maxImageV1 bytes. A nil
// image gives the empty frame.
func encodeFrameV1(generation uint64, image []byte) []byte {
	frame := append(make([]byte, 0, frameSizeV1), frameMagicV1...)
	frame = binary.LittleEndian.AppendUint64(frame, generation)
	frame = binary.LittleEndian.AppendUint64(frame, uint64(len(image)))
	frame = append(frame, image...)
	digest := sha256.Sum256(frame)
	frame = append(frame, digest[:]...)
	file := make([]byte, 0, fileSizeV1)
	for data := range slices.Chunk(frame[:frameSizeV1], unitDataV1) {
		file = binary.LittleEndian.AppendUint64(file, generation)
		file = append(file, data...)
	}
	return file
}

// decodeFrameV1 returns the generation and the record image of a valid file. The image of an
// empty frame has no bytes. Generation 0 is valid only for an empty frame. The record itself is
// not decoded.
func decodeFrameV1(file []byte) (generation uint64, image []byte, valid bool) {
	generation, frame := unstampV1(file)
	if !bytes.HasPrefix(frame, []byte(frameMagicV1)) {
		return 0, nil, false
	}
	framed := binary.LittleEndian.Uint64(frame[len(frameMagicV1):])
	length := binary.LittleEndian.Uint64(frame[len(frameMagicV1)+8:])
	if framed != generation {
		return 0, nil, false
	}
	if generation == 0 && length != 0 {
		return 0, nil, false
	}
	if length > maxImageV1 {
		return 0, nil, false
	}
	end := recordAtV1 + int(length)
	digest := sha256.Sum256(frame[:end])
	rest := end + len(digest)
	if !bytes.Equal(frame[end:rest], digest[:]) || !zeroV1(frame[rest:]) {
		return 0, nil, false
	}
	return generation, frame[recordAtV1:end], true
}

// unstampV1 joins the frame of a file of exact size whose units carry one generation. Another file
// gives no frame.
func unstampV1(file []byte) (generation uint64, frame []byte) {
	if len(file) != fileSizeV1 {
		return 0, nil
	}
	generation = binary.LittleEndian.Uint64(file)
	frame = make([]byte, 0, frameSizeV1)
	for unit := range slices.Chunk(file, unitSizeV1) {
		if binary.LittleEndian.Uint64(unit) != generation {
			return 0, nil
		}
		frame = append(frame, unit[stampSizeV1:]...)
	}
	return generation, frame
}

// zeroV1 reports whether no byte is set.
func zeroV1(b []byte) bool {
	return len(bytes.Trim(b, "\x00")) == 0
}
