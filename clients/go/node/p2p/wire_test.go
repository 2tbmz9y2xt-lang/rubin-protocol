package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"runtime"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

type errReader struct {
	err         error
	zeroOnce    bool
	maxRequest  int
	maxCapacity int
}

func (r *errReader) Read(p []byte) (int, error) {
	r.maxRequest = max(r.maxRequest, len(p))
	r.maxCapacity = max(r.maxCapacity, cap(p))
	if r.zeroOnce {
		r.zeroOnce = false
		return 0, nil
	}
	return 0, r.err
}

func TestReadWriteFrameRoundtrip(t *testing.T) {
	msg := message{Command: messageInv, Payload: []byte{0x01, 0x02, 0x03}}
	magic := networkMagic("devnet")

	var buf bytes.Buffer
	if err := writeFrame(&buf, magic, msg, 1024*1024); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}

	got, err := readFrame(&buf, magic, 1024*1024)
	if err != nil {
		t.Fatalf("readFrame: %v", err)
	}
	if got.Command != msg.Command {
		t.Fatalf("command mismatch: %q vs %q", got.Command, msg.Command)
	}
	if !bytes.Equal(got.Payload, msg.Payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestReadFrameRejectsInvalidMagic(t *testing.T) {
	msg := message{Command: messageInv, Payload: []byte{0x01}}
	var buf bytes.Buffer
	if err := writeFrame(&buf, networkMagic("mainnet"), msg, 1024); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}
	if _, err := readFrame(&buf, networkMagic("devnet"), 1024); err == nil || err.Error() != "invalid envelope magic" {
		t.Fatalf("expected invalid envelope magic, got %v", err)
	}
}

func TestReadFrameRejectsChecksumMismatch(t *testing.T) {
	msg := message{Command: messageInv, Payload: []byte{0x01, 0x02}}
	var buf bytes.Buffer
	if err := writeFrame(&buf, networkMagic("devnet"), msg, 1024); err != nil {
		t.Fatalf("writeFrame: %v", err)
	}
	raw := buf.Bytes()
	raw[len(raw)-1] ^= 0xff
	if _, err := readFrame(bytes.NewReader(raw), networkMagic("devnet"), 1024); err == nil || err.Error() != "invalid envelope checksum" {
		t.Fatalf("expected invalid envelope checksum, got %v", err)
	}
}

func TestReadFrameMessageTooLarge(t *testing.T) {
	header, err := buildEnvelopeHeader(networkMagic("devnet"), messageTx, make([]byte, 2048))
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	buf := bytes.NewBuffer(header[:])
	buf.Write(make([]byte, 2048))
	_, err = readFrame(buf, networkMagic("devnet"), 1024)
	if err == nil || err.Error() != "message exceeds cap" {
		t.Fatalf("expected cap error, got %v", err)
	}
	var capErr inboundMessagePayloadCapError
	if !errors.As(err, &capErr) || capErr.command != messageTx {
		t.Fatalf("cap error=%T command=%q, want inbound message cap for %s", err, capErr.command, messageTx)
	}
}

func TestReadFrameShortBody(t *testing.T) {
	header, err := buildEnvelopeHeader(networkMagic("devnet"), messageTx, []byte{0x01, 0x02})
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	buf := bytes.NewBuffer(header[:])
	buf.WriteByte(0x01)
	_, err = readFrame(buf, networkMagic("devnet"), 1024)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected short body error, got %v", err)
	}
}

func TestReadFrameWithPayloadLimitRejectsOversizeVersionBeforePayloadRead(t *testing.T) {
	header, err := buildEnvelopeHeader(networkMagic("devnet"), messageVersion, make([]byte, versionPayloadBytes+1))
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	reader := io.MultiReader(
		bytes.NewReader(header[:]),
		&failingReader{err: errors.New("payload should not be read")},
	)
	_, err = readFrameWithPayloadLimit(reader, networkMagic("devnet"), 1024*1024, preHandshakePayloadCap)
	if err == nil || err.Error() != "message exceeds command cap" {
		t.Fatalf("expected command cap error, got %v", err)
	}
	var capErr commandPayloadCapError
	if !errors.As(err, &capErr) || capErr.command != messageVersion {
		t.Fatalf("cap error=%T command=%q, want command cap for %s", err, capErr.command, messageVersion)
	}
}

func TestReadFrameWithPayloadLimitRejectsOversizeInvBeforePayloadRead(t *testing.T) {
	header, err := buildEnvelopeHeader(networkMagic("devnet"), messageInv, make([]byte, inventoryPayloadCap()+1))
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	reader := io.MultiReader(
		bytes.NewReader(header[:]),
		&failingReader{err: errors.New("payload should not be read")},
	)
	_, err = readFrameWithPayloadLimit(reader, networkMagic("devnet"), 1024*1024, postHandshakePayloadCap(defaultLocatorLimit, 512))
	if err == nil || err.Error() != "message exceeds command cap" {
		t.Fatalf("expected command cap error, got %v", err)
	}
	var capErr commandPayloadCapError
	if !errors.As(err, &capErr) || capErr.command != messageInv {
		t.Fatalf("cap error=%T command=%q, want command cap for %s", err, capErr.command, messageInv)
	}
}

func TestReadFrameWithPayloadLimitReadsTxPayloadExact(t *testing.T) {
	payload := []byte{0x01, 0x02, 0x03, 0x04}
	header, err := buildEnvelopeHeader(networkMagic("devnet"), messageTx, payload)
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	reader := io.MultiReader(bytes.NewReader(header[:]), bytes.NewReader(payload))
	got, err := readFrameWithPayloadLimit(reader, networkMagic("devnet"), 1024*1024, postHandshakePayloadCap(defaultLocatorLimit, 512))
	if err != nil {
		t.Fatalf("readFrameWithPayloadLimit: %v", err)
	}
	if got.Command != messageTx {
		t.Fatalf("command=%q, want %q", got.Command, messageTx)
	}
	if !bytes.Equal(got.Payload, payload) {
		t.Fatalf("payload mismatch")
	}
}

func TestAbsoluteBudgetMSBoundaries(t *testing.T) {
	for _, tc := range [][2]uint64{{0, 15_000}, {9_000_000, 15_000}, {9_000_001, 15_001}, {32_000_000, 53_334}, {72_000_000, 120_000}, {96_000_000, 160_000}} {
		if got := absoluteBudgetMS(tc[0]); got != tc[1] {
			t.Errorf("absoluteBudgetMS(%d)=%d, want %d", tc[0], got, tc[1])
		}
	}
}

func TestReadPayloadWithChecksumChunkedRoundtrip(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab}, streamReadChunkBytes+17)
	checksum := wireChecksum(payload)
	got, err := readPayloadWithChecksum(bytes.NewReader(payload), uint32(len(payload)), checksum)
	if err != nil {
		t.Fatalf("readPayloadWithChecksum: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
	if cap(got) != len(got) {
		t.Fatalf("payload cap=%d, want exact allocation %d", cap(got), len(got))
	}
}

func TestReadPayloadWithChecksumRejectsBadChecksumAfterChunkedRead(t *testing.T) {
	payload := bytes.Repeat([]byte{0xcd}, 8<<20)
	checksum := wireChecksum(payload)
	checksum[0] ^= 0xff
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := readPayloadWithChecksum(bytes.NewReader(payload), uint32(len(payload)), checksum)
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if err == nil || err.Error() != "invalid envelope checksum" {
		t.Fatalf("expected invalid envelope checksum, got %v", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated >= uint64(3*len(payload)/2) {
		t.Fatalf("allocated %d bytes for %d-byte rejected payload, want less than %d", allocated, len(payload), 3*len(payload)/2)
	}
}

func TestReadPayloadWithChecksumNormalizesShortReadToUnexpectedEOF(t *testing.T) {
	payload := bytes.Repeat([]byte{0xef}, streamReadChunkBytes+5)
	checksum := wireChecksum(payload)
	short := payload[:len(payload)-3]
	_, err := readPayloadWithChecksum(bytes.NewReader(short), uint32(len(payload)), checksum)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected unexpected EOF, got %v", err)
	}
}

func TestReadPayloadWithChecksumRejectsZeroLengthBadChecksum(t *testing.T) {
	checksum := wireChecksum(nil)
	checksum[0] ^= 0xff
	_, err := readPayloadWithChecksum(bytes.NewReader(nil), 0, checksum)
	if err == nil || err.Error() != "invalid envelope checksum" {
		t.Fatalf("expected invalid envelope checksum, got %v", err)
	}
}

func TestReadPayloadWithChecksumZeroLengthReturnsEmptySlice(t *testing.T) {
	got, err := readPayloadWithChecksum(bytes.NewReader(nil), 0, wireChecksum(nil))
	if err != nil {
		t.Fatalf("readPayloadWithChecksum: %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("expected empty non-nil slice, got %#v", got)
	}
}

func TestReadPayloadPrefixHandlesBoundariesAndShortRead(t *testing.T) {
	const prefixLargerThanPayload = 32

	if got, err := readPayloadPrefix(bytes.NewReader(nil), 5, 0); err != nil || got != nil {
		t.Fatalf("zero prefix got=%v err=%v, want nil without read", got, err)
	}

	got, err := readPayloadPrefix(bytes.NewReader([]byte{0xaa, 0xbb}), 2, prefixLargerThanPayload)
	if err != nil || !bytes.Equal(got, []byte{0xaa, 0xbb}) {
		t.Fatalf("bounded prefix got=%x err=%v", got, err)
	}

	_, err = readPayloadPrefix(bytes.NewReader([]byte{0xaa}), 3, prefixLargerThanPayload)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short prefix err=%v, want unexpected EOF", err)
	}

	sentinel := errors.New("prefix co-error")
	prefix := bytes.Repeat([]byte{0xcc}, prefixLargerThanPayload)
	_, err = readPayloadPrefix(&transportProbeConn{steps: []transportReadStep{{data: prefix, err: sentinel}}}, 40, prefixLargerThanPayload)
	if !errors.Is(err, sentinel) {
		t.Fatalf("prefix co-error before the payload end err=%v, want the sentinel", err)
	}
	got, err = readPayloadPrefix(&transportProbeConn{steps: []transportReadStep{{data: prefix, err: io.EOF}}}, 32, prefixLargerThanPayload)
	if err != nil || !bytes.Equal(got, prefix) {
		t.Fatalf("prefix co-EOF at the payload end got=%x err=%v", got, err)
	}
}

func TestReadPayloadWithChecksumPropagatesNonEOFReadError(t *testing.T) {
	boom := errors.New("boom")
	for _, tc := range []struct {
		size     uint32
		zeroOnce bool
	}{{72_000_000, true}, {96_000_000, false}} {
		reader := &errReader{err: boom, zeroOnce: tc.zeroOnce}
		_, err := readPayloadWithChecksum(reader, tc.size, [4]byte{})
		if !errors.Is(err, boom) {
			t.Fatalf("size %d: expected boom, got %v", tc.size, err)
		}
		if reader.maxRequest != streamReadChunkBytes || reader.maxCapacity != streamReadChunkBytes {
			t.Fatalf("size %d: payload read len/cap=%d/%d, want %d", tc.size, reader.maxRequest, reader.maxCapacity, streamReadChunkBytes)
		}
	}
}

func TestWriteFrameErrors(t *testing.T) {
	t.Run("cap exceeded", func(t *testing.T) {
		err := writeFrame(io.Discard, networkMagic("devnet"), message{Command: messageInv, Payload: []byte{1, 2}}, 1)
		if err == nil {
			t.Fatal("expected cap error")
		}
	})

	t.Run("invalid command", func(t *testing.T) {
		err := writeFrame(io.Discard, networkMagic("devnet"), message{Command: "", Payload: []byte{1}}, 1024)
		if err == nil {
			t.Fatal("expected invalid command error")
		}
	})

	t.Run("header write fails", func(t *testing.T) {
		err := writeFrame(&failingWriter{failOnWrite: 1}, networkMagic("devnet"), message{Command: messageInv, Payload: []byte{1}}, 1024)
		if !errors.Is(err, errWriterFailed) {
			t.Fatalf("expected writer error, got %v", err)
		}
	})

	t.Run("payload write fails", func(t *testing.T) {
		err := writeFrame(&failingWriter{failOnWrite: 2}, networkMagic("devnet"), message{Command: messageInv, Payload: []byte{1}}, 1024)
		if !errors.Is(err, errWriterFailed) {
			t.Fatalf("expected writer error, got %v", err)
		}
	})

	t.Run("header short write fails", func(t *testing.T) {
		err := writeFrame(&shortWriter{shortOnWrite: 1}, networkMagic("devnet"), message{Command: messageInv, Payload: []byte{1}}, 1024)
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("expected short write error, got %v", err)
		}
	})

	t.Run("payload short write fails", func(t *testing.T) {
		err := writeFrame(&shortWriter{shortOnWrite: 2}, networkMagic("devnet"), message{Command: messageInv, Payload: []byte{1}}, 1024)
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("expected short write error, got %v", err)
		}
	})
}

func TestPayloadCapFunctions(t *testing.T) {
	if got := headersPayloadCap(0); got != uint32(512*consensus.BLOCK_HEADER_BYTES) {
		t.Fatalf("headersPayloadCap(0)=%d, want %d", got, 512*consensus.BLOCK_HEADER_BYTES)
	}
	if got := headersPayloadCap(100); got != uint32(100*consensus.BLOCK_HEADER_BYTES) {
		t.Fatalf("headersPayloadCap(100)=%d, want %d", got, 100*consensus.BLOCK_HEADER_BYTES)
	}
	if got := getBlocksPayloadCap(); got != 2_097_154 {
		t.Fatalf("getBlocksPayloadCap()=%d, want %d", got, 2_097_154)
	}
	for command, want := range map[string]uint32{"invtx": 278_528, "gettx": 80, "txreply": 17_468_228, "tx": 72_000_000, "getdachunk": 171} {
		if got, ok := profile3PayloadCap(command); !ok || got != want {
			t.Fatalf("profile3PayloadCap(%q)=%d,%v, want %d", command, got, ok, want)
		}
	}
	if got, ok := profile3PayloadCap("inv"); ok || got != 0 {
		t.Fatalf("profile3PayloadCap(inv)=%d,%v, want 0,false", got, ok)
	}
}

func TestPostHandshakePayloadCapAllCommands(t *testing.T) {
	fn := postHandshakePayloadCap(defaultLocatorLimit, 512)
	if got := fn(messageGetBlk); got != 2_097_154 {
		t.Fatalf("postHandshakePayloadCap(default)(%q)=%d, want %d", messageGetBlk, got, 2_097_154)
	}
	if got := postHandshakePayloadCap(1, 512)(messageGetBlk); got != 2_097_154 {
		t.Fatalf("postHandshakePayloadCap(1)(%q)=%d, want %d", messageGetBlk, got, 2_097_154)
	}
	cases := []struct {
		cmd         string
		wantNonZero bool
	}{
		{messageVersion, true},
		{messageVerAck, false},
		{messageGetAddr, false},
		{messagePing, false},
		{messagePong, false},
		{messageInv, true},
		{messageGetData, true},
		{messageAddr, true},
		{messageGetBlk, true},
		{messageHeaders, true},
		{messageBlock, true},
		{messageTx, true},
		{"unknown_cmd", false},
		{"invtx", false},
		{"gettx", false},
		{"txreply", false},
	}
	for _, tc := range cases {
		got := fn(tc.cmd)
		if tc.wantNonZero && got == 0 {
			t.Errorf("postHandshakePayloadCap(%q)=0, want >0", tc.cmd)
		}
		if !tc.wantNonZero && got != 0 {
			t.Errorf("postHandshakePayloadCap(%q)=%d, want 0", tc.cmd, got)
		}
	}
}

type failingReader struct {
	err error
}

func (r *failingReader) Read(_ []byte) (int, error) {
	return 0, r.err
}

type shortWriter struct {
	shortOnWrite int
	writes       int
}

func (w *shortWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.shortOnWrite > 0 && w.writes != w.shortOnWrite {
		return len(p), nil
	}
	if len(p) == 0 {
		return 0, nil
	}
	return len(p) - 1, nil
}

func TestEncodeDecodeVersionPayload(t *testing.T) {
	var chainID [32]byte
	var genesis [32]byte
	chainID[0] = 0x11
	genesis[0] = 0x22
	in := node.VersionPayloadV1{
		ProtocolVersion:   ProtocolVersion,
		TxRelay:           true,
		PrunedBelowHeight: 7,
		DaMempoolSize:     512,
		ChainID:           chainID,
		GenesisHash:       genesis,
		BestHeight:        123,
	}
	encoded, err := encodeVersionPayload(in)
	if err != nil {
		t.Fatalf("encodeVersionPayload: %v", err)
	}
	if len(encoded) != versionPayloadBytes {
		t.Fatalf("payload bytes=%d, want %d", len(encoded), versionPayloadBytes)
	}
	out, err := decodeVersionPayload(encoded)
	if err != nil {
		t.Fatalf("decodeVersionPayload: %v", err)
	}
	if out != in {
		t.Fatalf("roundtrip mismatch: %#v vs %#v", out, in)
	}
	for _, relay := range []bool{false, true} {
		in.TxRelay = relay
		encoded, err := encodeVersionPayload(in)
		if err != nil || len(encoded) != 89 {
			t.Fatalf("tx_relay=%v encoded %d bytes err=%v", relay, len(encoded), err)
		}
		if encoded[4] != map[bool]byte{false: 0, true: 1}[relay] {
			t.Fatalf("tx_relay=%v encoded byte 4=%x", relay, encoded[4])
		}
	}
	for b := range 256 {
		encoded[4] = byte(b)
		if out, err := decodeVersionPayload(encoded); err != nil || out.TxRelay != (b == 1) {
			t.Fatalf("tx_relay byte %d decoded as %v, err=%v", b, out.TxRelay, err)
		}
	}
}

func TestEncodeVersionPayloadRejectsShortWrite(t *testing.T) {
	err := encodeVersionPayloadTo(&shortWriter{}, node.VersionPayloadV1{ProtocolVersion: ProtocolVersion})
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected ErrShortWrite, got %v", err)
	}
}

func TestDecodeVersionPayloadErrors(t *testing.T) {
	t.Run("too short", func(t *testing.T) {
		_, err := decodeVersionPayload([]byte{0x01, 0x02})
		if err == nil || err.Error() != "version payload too short" {
			t.Fatalf("expected short payload error, got %v", err)
		}
	})

	t.Run("trailing bytes", func(t *testing.T) {
		payload, err := encodeVersionPayload(node.VersionPayloadV1{ProtocolVersion: ProtocolVersion})
		if err != nil {
			t.Fatalf("encodeVersionPayload: %v", err)
		}
		payload = append(payload, 0xff)
		_, err = decodeVersionPayload(payload)
		if err == nil || err.Error() != "trailing bytes in version payload" {
			t.Fatalf("expected trailing bytes error, got %v", err)
		}
	})
}

func TestEncodeDecodeInventoryVectors(t *testing.T) {
	vecs := []InventoryVector{
		{Type: MSG_BLOCK, Hash: [32]byte{0x01}},
		{Type: MSG_TX, Hash: [32]byte{0x02}},
	}

	encoded, err := encodeInventoryVectors(vecs)
	if err != nil {
		t.Fatalf("encodeInventoryVectors: %v", err)
	}
	decoded, err := decodeInventoryVectors(encoded)
	if err != nil {
		t.Fatalf("decodeInventoryVectors: %v", err)
	}
	if len(decoded) != len(vecs) {
		t.Fatalf("length mismatch: %d vs %d", len(decoded), len(vecs))
	}
	for i := range vecs {
		if decoded[i].Type != vecs[i].Type || decoded[i].Hash != vecs[i].Hash {
			t.Fatalf("vector %d mismatch", i)
		}
	}
}

func TestInventoryVectorEdgeCases(t *testing.T) {
	encoded, err := encodeInventoryVectors(nil)
	if err != nil {
		t.Fatalf("encodeInventoryVectors(nil): %v", err)
	}
	if len(encoded) != 0 {
		t.Fatalf("expected empty encoding, got %d bytes", len(encoded))
	}

	decoded, err := decodeInventoryVectors(nil)
	if err != nil {
		t.Fatalf("decodeInventoryVectors(nil): %v", err)
	}
	if decoded != nil {
		t.Fatalf("expected nil decoded slice, got %#v", decoded)
	}

	if _, err := encodeInventoryVectors([]InventoryVector{{Type: 0x7f}}); err == nil {
		t.Fatal("expected unsupported type error on encode")
	}

	payload := make([]byte, inventoryVectorSize)
	payload[0] = 0x7f
	if _, err := decodeInventoryVectors(payload); err == nil {
		t.Fatal("expected unsupported type error on decode")
	}
}

func TestDecodeInventoryVectorsInvalidLen(t *testing.T) {
	_, err := decodeInventoryVectors([]byte{0x01, 0x02})
	if err == nil {
		t.Fatal("expected error for invalid length")
	}
}

func TestDecodeInventoryVectorsRejectsCountOverLimit(t *testing.T) {
	payload := make([]byte, (maxInventoryVectors+1)*inventoryVectorSize)
	for offset := 0; offset < len(payload); offset += inventoryVectorSize {
		payload[offset] = MSG_BLOCK
	}
	if _, err := decodeInventoryVectors(payload); err == nil || err.Error() != "inventory count exceeds limit" {
		t.Fatalf("expected inventory count limit error, got %v", err)
	}
}

func TestEncodeDecodeGetBlocksPayload(t *testing.T) {
	p := GetBlocksPayload{
		LocatorHashes: [][32]byte{{0xaa}, {0xbb}},
		StopHash:      [32]byte{0xcc},
	}
	encoded, err := encodeGetBlocksPayload(p)
	if err != nil {
		t.Fatalf("encodeGetBlocksPayload: %v", err)
	}
	decoded, err := decodeGetBlocksPayload(encoded)
	if err != nil {
		t.Fatalf("decodeGetBlocksPayload: %v", err)
	}
	if len(decoded.LocatorHashes) != 2 {
		t.Fatalf("locator count mismatch: %d", len(decoded.LocatorHashes))
	}
	if decoded.StopHash != p.StopHash {
		t.Fatal("stop hash mismatch")
	}
}

func TestBuildEnvelopeHeaderEncodesLittleEndianLength(t *testing.T) {
	header, err := buildEnvelopeHeader(networkMagic("devnet"), messageBlock, []byte{0x01, 0x02, 0x03})
	if err != nil {
		t.Fatalf("buildEnvelopeHeader: %v", err)
	}
	if binary.LittleEndian.Uint32(header[16:20]) != 3 {
		t.Fatalf("payload_len=%d, want 3", binary.LittleEndian.Uint32(header[16:20]))
	}
}

var errWriterFailed = errors.New("writer failed")

type failingWriter struct {
	failOnWrite int
	writes      int
}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes == w.failOnWrite {
		return 0, errWriterFailed
	}
	return len(p), nil
}
