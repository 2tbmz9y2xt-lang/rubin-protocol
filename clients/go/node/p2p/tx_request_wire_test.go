package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
)

const (
	trwR             = 17_468_219
	trwInvCapBytes   = 278_528
	trwGetTxCap      = 80
	trwTxReplyCap    = 17_468_228
	trwTxCap         = 72_000_000
	trwGetDAChunkCap = 171
)

func trwLE(width int, v uint64) []byte {
	out := make([]byte, width)
	for i := range out {
		out[i] = byte(v >> (8 * i))
	}
	return out
}

func trwDigest(seed byte) [32]byte {
	var d [32]byte
	for i := range d {
		d[i] = seed ^ byte(i*7+1)
	}
	return d
}

func trwCat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func trwInvRecord(index int, rawLen uint64) []byte {
	txid, wtxid := trwDigest(byte(index)), trwDigest(byte(index)^0x80)
	txid[1], wtxid[1] = txid[1]^byte(index>>8), wtxid[1]^byte(index>>8)
	return trwCat(txid[:], wtxid[:], trwLE(4, rawLen))
}

// trwInv builds n records with distinct digests; last overrides the final raw_len when nonzero.
func trwInv(n int, last uint64) []byte {
	var out []byte
	for i := range n {
		rawLen := uint64(1 + i%2*(trwR-1))
		if i == n-1 && last != 0 {
			rawLen = last
		}
		out = append(out, trwInvRecord(i, rawLen)...)
	}
	return out
}

func trwRequireInvRecords(t *testing.T, payload []byte, records []invTxRecord) {
	t.Helper()
	requireEqual(t, len(records), len(payload)/68, "record count")
	for i, record := range records {
		wire := payload[68*i : 68*(i+1)]
		requireEqual(t, record, invTxRecord{txid: [32]byte(wire[:32]), wtxid: [32]byte(wire[32:64]), rawLen: binary.LittleEndian.Uint32(wire[64:68])}, fmt.Sprintf("record %d", i))
	}
}

func trwGetTx1(id uint64, maxRaw uint64) []byte {
	txid, wtxid := trwDigest(0x11), trwDigest(0x22)
	return trwCat(trwLE(8, id), []byte{1}, trwLE(4, maxRaw), txid[:], wtxid[:])
}

func trwGetTx2(id uint64, maxRaw uint64, chunk uint64, has byte, suffix []byte) []byte {
	daID := trwDigest(0x33)
	return trwCat(trwLE(8, id), []byte{2}, trwLE(4, maxRaw), daID[:], trwLE(2, chunk), []byte{has}, suffix)
}

func trwReply(id uint64, status byte, tail []byte) []byte {
	return trwCat(trwLE(8, id), []byte{status}, tail)
}

func trwTooLargeTail(requiredRaw uint64) []byte {
	wtxid := trwDigest(0x44)
	return trwCat(trwLE(4, requiredRaw), wtxid[:])
}

func trwBadInvPayloads() map[string][]byte {
	return map[string][]byte{
		"length 1":            {1},
		"length 69":           append(trwInv(1, 0), 0),
		"last raw_len 0":      trwCat(trwInv(4095, 0), trwInvRecord(0xfe, 0)),
		"last raw_len R+1":    trwInv(4096, trwR+1),
		"4097 records":        trwInv(4097, 0),
		"single raw_len zero": trwInvRecord(1, 0),
		"interior raw_len 0":  trwCat(trwInv(1, 0), trwInvRecord(9, 0), trwInvRecord(10, 1)),
	}
}

func trwBadGetTxPayloads() map[string][]byte {
	suffix := trwDigest(0x66)
	return map[string][]byte{
		"zero id selector 1":       trwGetTx1(0, 1),
		"zero id selector 2":       trwGetTx2(0, 1, 0, 0, nil),
		"max_raw 0 selector 1":     trwGetTx1(1, 0),
		"max_raw R+1 selector 1":   trwGetTx1(1, trwR+1),
		"max_raw 0 selector 2":     trwGetTx2(1, 0, 0, 0, nil),
		"max_raw R+1 selector 2":   trwGetTx2(1, trwR+1, 0, 0, nil),
		"selector 0":               append(trwGetTx1(1, 1)[:8:8], append([]byte{0}, trwGetTx1(1, 1)[9:]...)...),
		"selector 3":               append(trwGetTx2(1, 1, 0, 0, nil)[:8:8], append([]byte{3}, trwGetTx2(1, 1, 0, 0, nil)[9:]...)...),
		"selector 1 length 76":     trwGetTx1(1, 1)[:76],
		"selector 1 length 78":     append(trwGetTx1(1, 1), 0),
		"chunk_index 61":           trwGetTx2(1, 1, 61, 0, nil),
		"chunk_index 256":          trwGetTx2(1, 1, 256, 0, nil),
		"has_expected 2 length 48": trwGetTx2(1, 1, 0, 2, nil),
		"has_expected 2 length 80": trwGetTx2(1, 1, 0, 2, suffix[:]),
		"has_expected 1 length 48": trwGetTx2(1, 1, 0, 1, nil),
		"has_expected 0 length 80": trwGetTx2(1, 1, 0, 0, suffix[:]),
		"suffix length 79":         trwGetTx2(1, 1, 0, 1, suffix[:31]),
		"short common":             bytes.Clone(trwGetTx1(1, 1)[:12]),
		"short selector 2":         trwGetTx2(1, 1, 0, 0, nil)[:47],
		"empty":                    nil,
	}
}

// trwBadReplyPayloads are checksum-valid txreply payloads whose prefix or control tail fails.
func trwBadReplyPayloads() map[string][]byte {
	one := trwLE(8, 1)
	return map[string][]byte{
		"declared 0":       nil,
		"declared 8":       one,
		"zero id":          trwReply(0, 0, nil),
		"status 3":         trwReply(1, 3, nil),
		"unavailable 10":   trwReply(1, 0, []byte{0}),
		"tx 9":             trwReply(1, 1, nil),
		"too large 44":     trwReply(1, 2, trwTooLargeTail(1)[:35]),
		"too large 46":     trwReply(1, 2, append(trwTooLargeTail(1), 0)),
		"required_raw 0":   trwReply(1, 2, trwTooLargeTail(0)),
		"required_raw R+1": trwReply(1, 2, trwTooLargeTail(trwR+1)),
	}
}

func TestTxRequestWireGrammar(t *testing.T) {
	requireEqual(t, string(trwLE(4, trwR)), string([]byte{0x3b, 0x8b, 0x0a, 0x01}), "R little-endian bytes")
	asymID := []byte{0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01}
	const asym = uint64(0x0102030405060708)

	t.Run("invtx accepts whole payloads in source order", func(t *testing.T) {
		for _, n := range []int{0, 1, 2, 4096} {
			payload := trwInv(n, 0)
			requireEqual(t, len(payload), 68*n, "payload length")
			records, err := decodeInvTxPayload(payload)
			must(t, err, "decode")
			trwRequireInvRecords(t, payload, records)
		}
		requireEqual(t, len(trwInv(4096, 0)), trwInvCapBytes, "4096 records fill the cap")
	})

	t.Run("invtx rejects listed defects with no records", func(t *testing.T) {
		for name, payload := range trwBadInvPayloads() {
			records, err := decodeInvTxPayload(payload)
			require(t, errors.Is(err, errTxRelayShape) && records == nil, "%s: records=%d err=%v", name, len(records), err)
		}
	})

	t.Run("gettx selector 1 decodes and serializes exact literals", func(t *testing.T) {
		txid, wtxid := trwDigest(0x11), trwDigest(0x22)
		lit1 := trwCat([]byte{1, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0}, txid[:], wtxid[:])
		litR := trwCat([]byte{1, 0, 0, 0, 0, 0, 0, 0, 1, 0x3b, 0x8b, 0x0a, 0x01}, txid[:], wtxid[:])
		litAsym := trwCat(asymID, []byte{1, 0x3b, 0x8b, 0x0a, 0x01}, txid[:], wtxid[:])
		for _, tc := range []struct {
			lit    []byte
			id     uint64
			maxRaw uint32
		}{{lit1, 1, 1}, {litR, 1, trwR}, {litAsym, asym, trwR}} {
			requireEqual(t, len(tc.lit), 77, "literal length")
			req, err := decodeGetTxPayload(tc.lit)
			must(t, err, "decode selector 1")
			requireEqual(t, req, getTxRequest{requestID: tc.id, selector: 1, maxRaw: tc.maxRaw, txid: txid, wtxid: wtxid}, "decoded selector 1")
			out, err := encodeGetTxSelector1(tc.id, tc.maxRaw, txid, wtxid)
			must(t, err, "encode selector 1")
			other, err := encodeGetTxSelector1(tc.id+1, tc.maxRaw, wtxid, txid)
			must(t, err, "encode another selector 1")
			otherLit := trwCat(trwLE(8, tc.id+1), []byte{1}, trwLE(4, uint64(tc.maxRaw)), wtxid[:], txid[:])
			require(t, bytes.Equal(out, tc.lit) && bytes.Equal(other, otherLit), "encoded %x and %x, want %x and %x", out, other, tc.lit, otherLit)
		}
		for _, bad := range []struct {
			id     uint64
			maxRaw uint32
		}{{0, 1}, {1, 0}, {1, trwR + 1}} {
			out, err := encodeGetTxSelector1(bad.id, bad.maxRaw, txid, wtxid)
			require(t, err != nil && out == nil, "encode(%d,%d) out=%x err=%v", bad.id, bad.maxRaw, out, err)
		}
	})

	t.Run("gettx selector 2 decodes both layouts", func(t *testing.T) {
		daID, expected := trwDigest(0x33), trwDigest(0x55)
		var zero [32]byte
		for _, tc := range []struct {
			payload  []byte
			maxRaw   uint32
			chunk    uint16
			has      bool
			expected [32]byte
		}{
			{trwGetTx2(asym, 7, 0, 0, nil), 7, 0, false, zero},
			{trwGetTx2(asym, 1, 60, 0, nil), 1, 60, false, zero},
			{trwGetTx2(asym, 0x0201, 2, 1, zero[:]), 0x0201, 2, true, zero},
			{trwGetTx2(asym, trwR, 60, 1, expected[:]), trwR, 60, true, expected},
		} {
			req, err := decodeGetTxPayload(tc.payload)
			must(t, err, "decode selector 2")
			want := getTxRequest{requestID: asym, selector: 2, maxRaw: tc.maxRaw, daID: daID, chunkIndex: tc.chunk, hasExpected: tc.has, expectedWtxid: tc.expected}
			requireEqual(t, req, want, "decoded selector 2")
		}
	})

	t.Run("gettx rejects listed layout and domain defects", func(t *testing.T) {
		for name, payload := range trwBadGetTxPayloads() {
			req, err := decodeGetTxPayload(payload)
			require(t, errors.Is(err, errTxRelayShape) && req == (getTxRequest{}), "%s: req=%+v err=%v", name, req, err)
		}
	})

	t.Run("txreply prefix qualification", func(t *testing.T) {
		prefix := func(id []byte, status byte) []byte { return trwCat(id, []byte{status}) }
		one := []byte{1, 0, 0, 0, 0, 0, 0, 0}
		for _, tc := range []struct {
			name     string
			prefix   []byte
			declared uint32
			want     bool
		}{
			{"unavailable 9", prefix(asymID, 0), 9, true},
			{"tx 10", prefix(asymID, 1), 10, true},
			{"tx R+9", prefix(asymID, 1), trwTxReplyCap, true},
			{"too large 45", prefix(asymID, 2), 45, true},
			{"incomplete 8 of 9", prefix(asymID, 0)[:8], 9, false},
			{"declared 8", prefix(asymID, 0)[:8], 8, false},
			{"zero id", prefix(make([]byte, 8), 0), 9, false},
			{"status 3", prefix(one, 3), 9, false},
			{"unavailable 10", prefix(one, 0), 10, false},
			{"tx 9", prefix(one, 1), 9, false},
			{"tx R+10", prefix(one, 1), trwTxReplyCap + 1, false},
			{"too large 44", prefix(one, 2), 44, false},
			{"too large 46", prefix(one, 2), 46, false},
			{"ten observed bytes", append(prefix(one, 0), 0), 9, false},
			{"high word id", prefix([]byte{0, 0, 0, 0, 1, 0, 0, 0}, 0), 9, true},
			{"zero id tx", prefix(make([]byte, 8), 1), 10, false},
			{"zero id too large", prefix(make([]byte, 8), 2), 45, false},
		} {
			got, ok := qualifyTxReplyPrefix(tc.prefix, tc.declared)
			requireEqual(t, ok, tc.want, tc.name)
			if tc.want {
				requireEqual(t, got, txReplyPrefix{requestID: binary.LittleEndian.Uint64(tc.prefix[:8]), status: tc.prefix[8]}, tc.name)
				require(t, tc.name == "high word id" || got.requestID == asym, "%s: id=%x", tc.name, got.requestID)
			} else {
				requireEqual(t, got, txReplyPrefix{}, tc.name)
			}
		}
	})

	t.Run("txreply too large control tail", func(t *testing.T) {
		for _, requiredRaw := range []uint64{1, trwR} {
			got, wtxid, err := decodeTxReplyTooLargeTail(trwTooLargeTail(requiredRaw))
			must(t, err, "decode tail")
			requireEqual(t, uint64(got), requiredRaw, "required_raw")
			requireEqual(t, wtxid, trwDigest(0x44), "wtxid")
		}
		for name, tail := range map[string][]byte{
			"required_raw 0":   trwTooLargeTail(0),
			"required_raw R+1": trwTooLargeTail(trwR + 1),
			"length 35":        trwTooLargeTail(1)[:35],
			"length 37":        append(trwTooLargeTail(1), 0),
		} {
			got, _, err := decodeTxReplyTooLargeTail(tail)
			require(t, errors.Is(err, errTxRelayShape) && got == 0, "%s: got=%d err=%v", name, got, err)
		}
		_, ok := qualifyTxReplyPrefix(trwReply(1, 2, trwTooLargeTail(0))[:9], 45)
		require(t, ok, "a TOO_LARGE prefix qualifies independently of required_raw")
	})
}
