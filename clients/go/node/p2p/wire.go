package p2p

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

const (
	ProtocolVersion uint32 = 1

	messageVersion = "version"
	messageVerAck  = "verack"
	messageInv     = "inv"
	messageGetData = "getdata"
	messageBlock   = "block"
	messageTx      = "tx"
	messageGetBlk  = "getblocks"
	messageGetAddr = "getaddr"
	messageAddr    = "addr"
	messagePing    = "ping"
	messagePong    = "pong"
	messageHeaders = "headers"
	messageInvTx   = "invtx"
	messageGetTx   = "gettx"
	messageTxReply = "txreply"

	MSG_BLOCK byte = 0x01
	MSG_TX    byte = 0x02

	inventoryVectorSize     = 33
	addrPayloadEntrySize    = 18
	wireHeaderSize          = 24
	wireCommandSize         = 12
	versionPayloadBaseBytes = 17
	versionPayloadBytes     = versionPayloadBaseBytes + 32 + 32 + 8
	maxAddrPayloadEntries   = maxKnownAddrs
	maxInventoryVectors     = 4096
	maxCompactSizeBytes     = 9
	streamReadChunkBytes    = 32 * 1024
	frameMinimumBudgetMS    = uint64(15_000)
	frameBudgetNumeratorMS  = uint64(120_000)
	frameBudgetDenominator  = uint64(72_000_000)
)

func absoluteBudgetMS(length uint64) uint64 {
	const roundUp = frameBudgetDenominator - 1
	if length > (math.MaxUint64-roundUp)/frameBudgetNumeratorMS {
		return math.MaxUint64
	}
	budget := (frameBudgetNumeratorMS*length + roundUp) / frameBudgetDenominator
	if budget < frameMinimumBudgetMS {
		return frameMinimumBudgetMS
	}
	return budget
}

type message struct {
	Command        string
	Payload        []byte
	drainedImageID uint64
	txRelay        txRelayDisposition
}

type payloadLimitFn func(command string) uint32

type commandPayloadCapError struct {
	command string
}

func (e commandPayloadCapError) Error() string {
	return "message exceeds command cap"
}

type inboundMessagePayloadCapError struct {
	command string
}

func (e inboundMessagePayloadCapError) Error() string {
	return "message exceeds cap"
}

type frameHeader struct {
	Command  string
	Size     uint32
	Checksum [4]byte
}

type partialFrameTimeoutError struct {
	part string
	read int
	want int
	err  error
}

func (e partialFrameTimeoutError) Error() string {
	return fmt.Sprintf("%s timeout after partial frame read: %d/%d bytes", e.part, e.read, e.want)
}

func (e partialFrameTimeoutError) Unwrap() error {
	return e.err
}

func isPartialFrameTimeout(err error) bool {
	var partial partialFrameTimeoutError
	return errors.As(err, &partial)
}

func isReadTimeout(err error) bool {
	var netErr net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
}

type InventoryVector struct {
	Type byte
	Hash [32]byte
}

type GetBlocksPayload struct {
	LocatorHashes [][32]byte
	StopHash      [32]byte
}

func readFrame(r io.Reader, expectedMagic [4]byte, maxMessageSize uint32) (message, error) {
	return readFrameWithPayloadLimit(r, expectedMagic, maxMessageSize, nil)
}

func readFrameWithPayloadLimit(r io.Reader, expectedMagic [4]byte, maxMessageSize uint32, limit payloadLimitFn) (message, error) {
	var frame message
	header, err := readFrameHeader(r, expectedMagic, maxMessageSize)
	if err != nil {
		return frame, err
	}
	if limit != nil {
		if header.Size > limit(header.Command) {
			return frame, commandPayloadCapError{command: header.Command}
		}
	}
	payload, err := readPayloadWithChecksum(r, header.Size, header.Checksum)
	if err != nil {
		return frame, err
	}
	frame.Command = header.Command
	frame.Payload = payload
	return frame, nil
}

func readPayloadWithChecksum(r io.Reader, size uint32, wantChecksum [4]byte) ([]byte, error) {
	if size == 0 {
		return readZeroLengthPayload(wantChecksum)
	}
	return readAdmittedPayloadTail(r, nil, size, wantChecksum)
}

func readZeroLengthPayload(wantChecksum [4]byte) ([]byte, error) {
	if wantChecksum != wireChecksum(nil) {
		return nil, errors.New("invalid envelope checksum")
	}
	return make([]byte, 0), nil
}

// readImageReplyPayload reads one capped IMAGE reply, keeping single-window bodies in their first
// buffer and draining uncurrent or permanently over-budget larger bodies through fixed scratch
// (RUBIN_L1_P2P_AUX.md Sections 2 and 7.2).
func readImageReplyPayload(r io.Reader, size uint32, wantChecksum [4]byte, admitLarge func([]byte, uint32) (bool, uint64)) ([]byte, uint64, error) {
	if size == 0 {
		payload, err := readZeroLengthPayload(wantChecksum)
		return payload, 0, err
	}
	first := make([]byte, int(payloadWindowSize(size, 0)))
	if n, err := io.ReadFull(r, first); err != nil {
		return nil, 0, payloadReadError(size, 0, n, err)
	}
	if size <= streamReadChunkBytes {
		if wireChecksum(first) != wantChecksum {
			return nil, 0, errors.New("invalid envelope checksum")
		}
		return first, 0, nil
	}
	return readLargeImageReplyTail(r, first, size, wantChecksum, admitLarge)
}

// readLargeImageReplyTail routes an oversized IMAGE reply after its full first window to fixed-scratch
// draining or incremental chunked retention (RUBIN_L1_P2P_AUX.md Section 2.1).
func readLargeImageReplyTail(r io.Reader, first []byte, size uint32, wantChecksum [4]byte, admitLarge func([]byte, uint32) (bool, uint64)) ([]byte, uint64, error) {
	admit, drainedID := admitLarge(first, size)
	if !admit {
		if err := drainImageReplyTail(r, first, size, wantChecksum); err != nil {
			return nil, 0, err
		}
		return nil, drainedID, nil
	}
	payload, err := readAdmittedPayloadTail(r, first, size, wantChecksum)
	if err != nil {
		return nil, 0, err
	}
	return payload, 0, nil
}

// drainImageReplyTail hashes the full first window and consumes remaining original windows through
// the same scratch slice without retaining chunks (RUBIN_L1_P2P_AUX.md Section 2.1.1).
func drainImageReplyTail(r io.Reader, scratch []byte, size uint32, wantChecksum [4]byte) error {
	hasher := sha3.New256()
	_, _ = hasher.Write(scratch)
	for received := uint32(streamReadChunkBytes); received < size; {
		window := payloadWindowSize(size, received)
		n, err := io.ReadFull(r, scratch[:int(window)])
		if err != nil {
			return payloadReadError(size, int(received), n, err)
		}
		_, _ = hasher.Write(scratch[:int(window)])
		received += window
	}
	var sumBuf [32]byte
	sum := hasher.Sum(sumBuf[:0])
	if [4]byte{sum[0], sum[1], sum[2], sum[3]} != wantChecksum {
		return errors.New("invalid envelope checksum")
	}
	return nil
}

// readAdmittedPayloadTail streams remaining original windows, checks the envelope checksum, and
// materializes one contiguous payload slice only after checksum validation.
func readAdmittedPayloadTail(r io.Reader, first []byte, size uint32, wantChecksum [4]byte) ([]byte, error) {
	chunks, gotChecksum, err := readPayloadChunksFrom(r, size, first)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(wantChecksum[:], gotChecksum[:]) {
		return nil, errors.New("invalid envelope checksum")
	}
	payload := make([]byte, int(size))
	offset := 0
	for _, chunk := range chunks {
		offset += copy(payload[offset:], chunk)
	}
	return payload, nil
}

// payloadWindowSize returns the next original 32 KiB read window length at received.
func payloadWindowSize(size, received uint32) uint32 {
	return min(size-received, streamReadChunkBytes)
}

func readPayloadPrefix(r io.Reader, size uint32, prefixSize uint32) ([]byte, error) {
	if prefixSize > size {
		prefixSize = size
	}
	if prefixSize == 0 {
		return nil, nil
	}
	prefix := make([]byte, int(prefixSize))
	n, err := io.ReadFull(r, prefix)
	if err != nil {
		return nil, payloadReadError(size, 0, n, err)
	}
	return prefix, nil
}

// readPayloadChunksFrom reads and SHA3-hashes successive original windows from r, optionally
// starting after an already-read full first window.
func readPayloadChunksFrom(r io.Reader, size uint32, first []byte) ([][]byte, [4]byte, error) {
	hasher := sha3.New256()
	var chunks [][]byte
	var received uint32
	if len(first) == streamReadChunkBytes {
		_, _ = hasher.Write(first)
		chunks = [][]byte{first}
		received = streamReadChunkBytes
	}
	for received < size {
		window := payloadWindowSize(size, received)
		chunk := make([]byte, int(window))
		if err := readPayloadWindow(r, chunk, size, int(received)); err != nil {
			return nil, [4]byte{}, err
		}
		_, _ = hasher.Write(chunk)
		chunks = append(chunks, chunk)
		received += window
	}
	var sumBuf [32]byte
	sum := hasher.Sum(sumBuf[:0])
	return chunks, [4]byte{sum[0], sum[1], sum[2], sum[3]}, nil
}

// readPayloadWindow fills buf with the payload bytes that follow the first received bytes of a
// size-byte payload. A read error ends the fill, also one returned with bytes, unless those bytes
// complete the payload (RUBIN_L1_P2P_AUX.md Section 2.1.1).
func readPayloadWindow(r io.Reader, buf []byte, size uint32, received int) error {
	for got := 0; got < len(buf); {
		n, err := r.Read(buf[got:])
		got += n
		if err != nil && received+got < int(size) {
			return payloadReadError(size, received, got, err)
		}
	}
	return nil
}

func payloadReadError(size uint32, payloadLen int, n int, err error) error {
	read := wireHeaderSize + payloadLen + n
	if isReadTimeout(err) {
		return partialFrameTimeoutError{part: "payload", read: read, want: wireHeaderSize + int(size), err: err}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func readFrameHeader(r io.Reader, expectedMagic [4]byte, maxMessageSize uint32) (frameHeader, error) {
	var header frameHeader
	var raw [wireHeaderSize]byte
	n, err := io.ReadFull(r, raw[:])
	if err != nil {
		if isReadTimeout(err) && n > 0 {
			return header, partialFrameTimeoutError{part: "header", read: n, want: wireHeaderSize, err: err}
		}
		return header, err
	}
	if !bytes.Equal(raw[0:4], expectedMagic[:]) {
		return header, errors.New("invalid envelope magic")
	}
	command, err := decodeWireCommand(raw[4 : 4+wireCommandSize])
	if err != nil {
		return header, err
	}
	size := binary.LittleEndian.Uint32(raw[16:20])
	if size > maxMessageSize {
		return header, inboundMessagePayloadCapError{command: command}
	}
	header.Command = command
	header.Size = size
	copy(header.Checksum[:], raw[20:24])
	return header, nil
}

func writeFrame(w io.Writer, magic [4]byte, frame message, maxMessageSize uint32) error {
	if uint64(len(frame.Payload)) > uint64(maxMessageSize) {
		return errors.New("message exceeds cap")
	}
	header, err := buildEnvelopeHeader(magic, frame.Command, frame.Payload)
	if err != nil {
		return err
	}
	if err := writeFullBytes(w, header[:]); err != nil {
		return err
	}
	if len(frame.Payload) == 0 {
		return nil
	}
	return writeFullBytes(w, frame.Payload)
}

func encodeVersionPayload(v node.VersionPayloadV1) ([]byte, error) {
	return encodePayload(func(w io.Writer) error {
		return encodeVersionPayloadTo(w, v)
	})
}

func encodeVersionPayloadTo(w io.Writer, v node.VersionPayloadV1) error {
	if err := encodeVersionScalarFields(w, v); err != nil {
		return err
	}
	if err := writeFullBytes(w, v.ChainID[:]); err != nil {
		return err
	}
	if err := writeFullBytes(w, v.GenesisHash[:]); err != nil {
		return err
	}
	return binary.Write(w, binary.LittleEndian, v.BestHeight)
}

func encodeVersionScalarFields(w io.Writer, v node.VersionPayloadV1) error {
	var raw [versionPayloadBaseBytes]byte
	txRelay := byte(0)
	if v.TxRelay {
		txRelay = 1
	}
	binary.LittleEndian.PutUint32(raw[0:4], v.ProtocolVersion)
	raw[4] = txRelay
	binary.LittleEndian.PutUint64(raw[5:13], v.PrunedBelowHeight)
	binary.LittleEndian.PutUint32(raw[13:17], v.DaMempoolSize)
	return writeFullBytes(w, raw[:])
}

func writeFullBytes(w io.Writer, p []byte) error {
	n, err := w.Write(p)
	if err != nil {
		return err
	}
	if n != len(p) {
		return io.ErrShortWrite
	}
	return nil
}

func decodeVersionPayload(payload []byte) (node.VersionPayloadV1, error) {
	var out node.VersionPayloadV1
	if err := validateVersionPayloadLength(payload); err != nil {
		return out, err
	}
	decodeVersionPayloadFields(payload, &out)
	return out, nil
}

func validateVersionPayloadLength(payload []byte) error {
	if len(payload) == versionPayloadBytes {
		return nil
	}
	if len(payload) < versionPayloadBytes {
		return errors.New("version payload too short")
	}
	return errors.New("trailing bytes in version payload")
}

func decodeVersionPayloadFields(payload []byte, out *node.VersionPayloadV1) {
	out.ProtocolVersion = binary.LittleEndian.Uint32(payload[0:4])
	out.TxRelay = payload[4] == 1
	out.PrunedBelowHeight = binary.LittleEndian.Uint64(payload[5:13])
	out.DaMempoolSize = binary.LittleEndian.Uint32(payload[13:17])
	copy(out.ChainID[:], payload[17:49])
	copy(out.GenesisHash[:], payload[49:81])
	out.BestHeight = binary.LittleEndian.Uint64(payload[81:89])
}

func buildEnvelopeHeader(magic [4]byte, command string, payload []byte) ([wireHeaderSize]byte, error) {
	var header [wireHeaderSize]byte
	commandBytes, err := encodeWireCommand(command)
	if err != nil {
		return header, err
	}
	header[0], header[1], header[2], header[3] = magic[0], magic[1], magic[2], magic[3]
	copy(header[4:16], commandBytes[:])
	if len(payload) > math.MaxUint32 {
		return header, errors.New("payload length overflow")
	}
	binary.LittleEndian.PutUint32(header[16:20], uint32(len(payload))) // #nosec G115 -- len(payload) is checked against math.MaxUint32 above.
	checksum := wireChecksum(payload)
	copy(header[20:24], checksum[:])
	return header, nil
}

func wireChecksum(payload []byte) [4]byte {
	sum := sha3.Sum256(payload)
	return [4]byte{sum[0], sum[1], sum[2], sum[3]}
}

func encodeWireCommand(command string) ([wireCommandSize]byte, error) {
	var out [wireCommandSize]byte
	if len(command) == 0 || len(command) > wireCommandSize {
		return out, errors.New("invalid command length")
	}
	for i := 0; i < len(command); i++ {
		ch := command[i]
		if ch < 0x21 || ch > 0x7e {
			return out, errors.New("command is not ASCII printable")
		}
		out[i] = ch
	}
	return out, nil
}

func decodeWireCommand(raw []byte) (string, error) {
	if len(raw) != wireCommandSize {
		return "", errors.New("invalid command width")
	}
	end := wireCommandEnd(raw)
	if end == 0 {
		return "", errors.New("empty command")
	}
	if err := validateWireCommandPadding(raw[end:]); err != nil {
		return "", err
	}
	if err := validateWireCommandPrintable(raw[:end]); err != nil {
		return "", err
	}
	return string(raw[:end]), nil
}

func wireCommandEnd(raw []byte) int {
	for i, ch := range raw {
		if ch == 0 {
			return i
		}
	}
	return wireCommandSize
}

func validateWireCommandPadding(raw []byte) error {
	for _, ch := range raw {
		if ch != 0 {
			return errors.New("invalid NUL padding in command")
		}
	}
	return nil
}

func validateWireCommandPrintable(raw []byte) error {
	for _, ch := range raw {
		if ch < 0x21 || ch > 0x7e {
			return errors.New("command is not ASCII printable")
		}
	}
	return nil
}

func networkMagic(network string) [4]byte {
	network, _ = node.CanonicalNetworkName(network)
	// Low-level wire helpers keep a fixed isolation fallback for unknown or
	// custom/private transport names. Validated config flows typically reject
	// unknown names earlier, but runtime normalization is not the rejection point.
	switch network {
	case "mainnet":
		return [4]byte{'R', 'B', 'M', 'N'}
	case "testnet":
		return [4]byte{'R', 'B', 'T', 'N'}
	case "devnet":
		return [4]byte{'R', 'B', 'D', 'V'}
	default:
		return [4]byte{'R', 'B', 'O', 'P'}
	}
}

func encodePayload(encode func(io.Writer) error) ([]byte, error) {
	var buf bytes.Buffer
	if err := encode(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
