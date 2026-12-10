package p2p

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"io"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/node"
)

// Transaction-relay wire sizes and domains (RUBIN_L1_P2P_AUX.md Sections 2.1 and 4.10,
// RUBIN_COMPACT_BLOCKS.md Section 1).
const (
	profile3ProtocolVersion          = 3
	txRequestMaxRawBytes             = 17_468_219
	invTxRecordBytes                 = 68
	maxInvTxRecords                  = 4096
	getTxCommonBytes                 = 13
	getTxSelectorTx                  = 1
	getTxSelectorDAChunk             = 2
	getTxTxPayloadBytes              = 77
	getTxDAChunkPayloadBytes         = 48
	getTxDAChunkExpectedPayloadBytes = 80
	txReplyPrefixBytes               = 9
	txReplyStatusUnavailable         = 0
	txReplyStatusTx                  = 1
	txReplyStatusTooLarge            = 2
	txReplyTooLargeTailBytes         = 36
	txRequestDrainScratchBytes       = 32_768
	profile3GetDAChunkPayloadCap     = 171
)

var errTxRelayShape = errors.New("malformed transaction relay payload")

// txRelayDisposition is the ordered-dispatch outcome of one transaction-relay frame on a Profile 3
// session. txRelayNone marks a frame outside this path.
type txRelayDisposition uint8

const (
	txRelayNone txRelayDisposition = iota
	// txRelayDecode marks a complete checksum-valid enabled invtx or gettx payload awaiting decode.
	txRelayDecode
	// txRelayConsumed is a neutral drain with no retained work (RUBIN_L1_P2P_AUX.md Section 2.1.1).
	txRelayConsumed
	// txRelayMalformed is an evaluated shape fault, dropped with no peer consequence (RUBIN_L1_P2P_AUX.md Section 4.7).
	txRelayMalformed
	// txRelayAccepted is a valid invtx or a gettx with a fresh request_id.
	txRelayAccepted
	// txRelayStale is a valid gettx whose request_id is not above the last accepted one.
	txRelayStale
)

// txRelayReadMode selects how the reader consumes one post-handshake payload.
type txRelayReadMode uint8

const (
	txRelayReadLegacy txRelayReadMode = iota
	txRelayReadDrain
	txRelayReadReply
	txRelayReadDecode
)

// txRelaySession is one connection's Profile 3 transaction-relay state. qualified and enabled
// never change after construction. lastGetTxID and the callbacks belong to the connection's
// ordered reader; the callbacks are nil in production.
type txRelaySession struct {
	qualified     bool
	enabled       bool
	lastGetTxID   uint64
	onInvTxRecord func(invTxRecord)
	onGetTx       func(getTxRequest)
	onDisposition func(command string, disposition txRelayDisposition)
}

// newTxRelaySession derives the session state from the version this node sent and the completed
// handshake state. The session is qualified only for a completed handshake with local
// protocol_version 3 and remote protocol_version 3 or 4, and enabled only when qualified and both
// accepted tx_relay values are 1 (RUBIN_L1_P2P_AUX.md Sections 3.1 and 4.10).
func newTxRelaySession(local node.VersionPayloadV1, state node.PeerState) txRelaySession {
	remote := state.RemoteVersion.ProtocolVersion
	qualified := state.HandshakeComplete && local.ProtocolVersion == profile3ProtocolVersion &&
		(remote == profile3ProtocolVersion || remote == profile3ProtocolVersion+1)
	return txRelaySession{qualified: qualified, enabled: qualified && local.TxRelay && state.RemoteVersion.TxRelay}
}

// readMode reports how command is read on this session: unqualified sessions and other commands
// keep the legacy reader; tx, getdachunk and every disabled relay command take the neutral drain
// (RUBIN_L1_P2P_AUX.md Section 4.10).
func (s *txRelaySession) readMode(command string) txRelayReadMode {
	if !s.qualified {
		return txRelayReadLegacy
	}
	switch command {
	case messageTx, messageGetDAChunk:
		return txRelayReadDrain
	case messageInvTx, messageGetTx, messageTxReply:
		if !s.enabled {
			return txRelayReadDrain
		}
		if command == messageTxReply {
			return txRelayReadReply
		}
		return txRelayReadDecode
	default:
		return txRelayReadLegacy
	}
}

// dispatch decodes a complete checksum-valid enabled invtx or gettx payload. A shape fault returns
// txRelayMalformed before any callback. A valid invtx calls onInvTxRecord once per record in source
// order. A valid gettx with request_id above lastGetTxID advances lastGetTxID before calling onGetTx;
// any other gettx leaves lastGetTxID unchanged and calls nothing (RUBIN_L1_P2P_AUX.md Section 4.10).
func (s *txRelaySession) dispatch(command string, payload []byte) txRelayDisposition {
	if command == messageInvTx {
		records, err := decodeInvTxPayload(payload)
		if err != nil {
			return txRelayMalformed
		}
		for _, record := range records {
			if s.onInvTxRecord != nil {
				s.onInvTxRecord(record)
			}
		}
		return txRelayAccepted
	}
	req, err := decodeGetTxPayload(payload)
	if err != nil {
		return txRelayMalformed
	}
	if req.requestID <= s.lastGetTxID {
		return txRelayStale
	}
	s.lastGetTxID = req.requestID
	if s.onGetTx != nil {
		s.onGetTx(req)
	}
	return txRelayAccepted
}

type invTxRecord struct {
	txid   [32]byte
	wtxid  [32]byte
	rawLen uint32
}

// decodeInvTxPayload decodes a complete checksum-valid invtx payload: 0 to 4,096 concatenated
// 68-byte records with raw_len in 1..17,468,219 and no count prefix. It validates every record
// before returning any, and returns errTxRelayShape and no records for any defect
// (RUBIN_L1_P2P_AUX.md Section 4.10).
func decodeInvTxPayload(payload []byte) ([]invTxRecord, error) {
	if len(payload)%invTxRecordBytes != 0 || len(payload)/invTxRecordBytes > maxInvTxRecords {
		return nil, errTxRelayShape
	}
	records := make([]invTxRecord, len(payload)/invTxRecordBytes)
	for i := range records {
		raw := payload[i*invTxRecordBytes : (i+1)*invTxRecordBytes]
		copy(records[i].txid[:], raw[:32])
		copy(records[i].wtxid[:], raw[32:64])
		records[i].rawLen = binary.LittleEndian.Uint32(raw[64:])
		if records[i].rawLen == 0 || records[i].rawLen > txRequestMaxRawBytes {
			return nil, errTxRelayShape
		}
	}
	return records, nil
}

// getTxRequest is a decoded gettx. Selector 1 fills txid and wtxid; selector 2 fills daID,
// chunkIndex and, when hasExpected, expectedWtxid.
type getTxRequest struct {
	requestID     uint64
	selector      uint8
	maxRaw        uint32
	txid          [32]byte
	wtxid         [32]byte
	daID          [32]byte
	chunkIndex    uint16
	hasExpected   bool
	expectedWtxid [32]byte
}

// decodeGetTxPayload decodes a complete checksum-valid gettx payload in exactly one of the selector
// 1 (77 bytes) or selector 2 (48 or 80 bytes) layouts with full consumption, nonzero request_id,
// max_raw in 1..17,468,219, chunk_index below 61 and has_expected 0 or 1 with the 32-byte suffix
// present exactly for 1. Any defect returns errTxRelayShape (RUBIN_L1_P2P_AUX.md Section 4.10).
func decodeGetTxPayload(payload []byte) (getTxRequest, error) {
	if len(payload) < getTxCommonBytes {
		return getTxRequest{}, errTxRelayShape
	}
	req := getTxRequest{
		requestID: binary.LittleEndian.Uint64(payload[:8]),
		selector:  payload[8],
		maxRaw:    binary.LittleEndian.Uint32(payload[9:getTxCommonBytes]),
	}
	if req.requestID == 0 || req.maxRaw == 0 || req.maxRaw > txRequestMaxRawBytes {
		return getTxRequest{}, errTxRelayShape
	}
	switch req.selector {
	case getTxSelectorTx:
		if len(payload) != getTxTxPayloadBytes {
			return getTxRequest{}, errTxRelayShape
		}
		copy(req.txid[:], payload[13:45])
		copy(req.wtxid[:], payload[45:77])
		return req, nil
	case getTxSelectorDAChunk:
		return decodeGetTxDAChunk(req, payload)
	}
	return getTxRequest{}, errTxRelayShape
}

// decodeGetTxDAChunk completes a selector-2 gettx whose common fields req already holds.
func decodeGetTxDAChunk(req getTxRequest, payload []byte) (getTxRequest, error) {
	if len(payload) < getTxDAChunkPayloadBytes {
		return getTxRequest{}, errTxRelayShape
	}
	copy(req.daID[:], payload[13:45])
	req.chunkIndex = binary.LittleEndian.Uint16(payload[45:47])
	hasExpected := payload[47]
	if uint64(req.chunkIndex) >= consensus.MAX_DA_CHUNK_COUNT {
		return getTxRequest{}, errTxRelayShape
	}
	switch {
	case hasExpected == 0 && len(payload) == getTxDAChunkPayloadBytes:
	case hasExpected == 1 && len(payload) == getTxDAChunkExpectedPayloadBytes:
		req.hasExpected = true
		copy(req.expectedWtxid[:], payload[48:80])
	default:
		return getTxRequest{}, errTxRelayShape
	}
	return req, nil
}

// encodeGetTxSelector1 writes the 77-byte selector-1 gettx for exactly the supplied request_id,
// max_raw, txid and wtxid. It returns an error and no bytes for a zero request_id or max_raw outside
// 1..17,468,219, and performs no I/O (RUBIN_L1_P2P_AUX.md Section 4.10).
func encodeGetTxSelector1(requestID uint64, maxRaw uint32, txid, wtxid [32]byte) ([]byte, error) {
	if requestID == 0 || maxRaw == 0 || maxRaw > txRequestMaxRawBytes {
		return nil, errTxRelayShape
	}
	out := make([]byte, getTxTxPayloadBytes)
	binary.LittleEndian.PutUint64(out[:8], requestID)
	out[8] = getTxSelectorTx
	binary.LittleEndian.PutUint32(out[9:13], maxRaw)
	copy(out[13:45], txid[:])
	copy(out[45:77], wtxid[:])
	return out, nil
}

type txReplyPrefix struct {
	requestID uint64
	status    uint8
}

// qualifyTxReplyPrefix reports whether prefix is a complete 9-byte txreply prefix with a nonzero
// request_id, a known status and the declared payload length of that status (0: 9; 1: 10 through
// 17,468,228; 2: 45). It reads no request limit and no tail byte; false means drain without a claim
// (RUBIN_L1_P2P_AUX.md Sections 4.9 and 4.10).
func qualifyTxReplyPrefix(prefix []byte, declared uint32) (txReplyPrefix, bool) {
	if len(prefix) != txReplyPrefixBytes {
		return txReplyPrefix{}, false
	}
	p := txReplyPrefix{requestID: binary.LittleEndian.Uint64(prefix[:8]), status: prefix[8]}
	ok := false
	switch p.status {
	case txReplyStatusUnavailable:
		ok = declared == txReplyPrefixBytes
	case txReplyStatusTx:
		ok = declared > txReplyPrefixBytes && declared <= txReplyPrefixBytes+txRequestMaxRawBytes
	case txReplyStatusTooLarge:
		ok = declared == txReplyPrefixBytes+txReplyTooLargeTailBytes
	}
	if !ok || p.requestID == 0 {
		return txReplyPrefix{}, false
	}
	return p, true
}

// decodeTxReplyTooLargeTail decodes the 36-byte TOO_LARGE tail, required_raw u32le in
// 1..17,468,219 then wtxid, and returns errTxRelayShape for any other length or value
// (RUBIN_L1_P2P_AUX.md Section 4.10).
func decodeTxReplyTooLargeTail(tail []byte) (uint32, [32]byte, error) {
	var wtxid [32]byte
	if len(tail) != txReplyTooLargeTailBytes {
		return 0, wtxid, errTxRelayShape
	}
	requiredRaw := binary.LittleEndian.Uint32(tail[:4])
	if requiredRaw == 0 || requiredRaw > txRequestMaxRawBytes {
		return 0, wtxid, errTxRelayShape
	}
	copy(wtxid[:], tail[4:])
	return requiredRaw, wtxid, nil
}

// drainTxRelayPayload reads exactly size payload bytes through one scratch of min(size, 32,768)
// bytes in windows ending at absolute 32,768-byte boundaries, hashes each byte once, checks the
// checksum (also when empty) and retains nothing. A read error before the payload completes ends
// the drain, except an error returned with bytes for which recoverable reports a pending compact
// fallback; the next read then performs it. With inspectReply it first reads the 9-byte prefix and a
// qualifying TOO_LARGE tail: a short declaration, unqualified prefix or out-of-range required_raw
// yields txRelayMalformed, else txRelayConsumed. Failures return the transport error and no
// disposition (RUBIN_L1_P2P_AUX.md Sections 2.1.1, 2.1.2, 4.9 and 4.10).
func drainTxRelayPayload(r io.Reader, size uint32, wantChecksum [4]byte, inspectReply bool, recoverable func(error) bool) (txRelayDisposition, error) {
	hasher := sha3.New256()
	scratch := make([]byte, min(size, txRequestDrainScratchBytes))
	total, received := int(size), 0
	read := func(n int) ([]byte, error) {
		for got := 0; got < n; {
			k, err := r.Read(scratch[got:n])
			got += k
			if err != nil && received+got < total && (k == 0 || !recoverable(err)) {
				return nil, payloadReadError(size, received, got, err)
			}
		}
		_, _ = hasher.Write(scratch[:n])
		received += n
		return scratch[:n], nil
	}
	disposition := txRelayConsumed
	if inspectReply {
		var err error
		if disposition, err = inspectTxReplyPrefix(read, size); err != nil {
			return txRelayNone, err
		}
	}
	for received < total {
		if _, err := read(min(inboundBlockDiscardWindow(received, total), len(scratch))); err != nil {
			return txRelayNone, err
		}
	}
	var sumBuf [32]byte
	sum := hasher.Sum(sumBuf[:0])
	if [4]byte{sum[0], sum[1], sum[2], sum[3]} != wantChecksum {
		return txRelayNone, errors.New("invalid envelope checksum")
	}
	return disposition, nil
}

// inspectTxReplyPrefix reads through read the 9-byte txreply prefix and, for a qualifying TOO_LARGE
// prefix, its 36-byte control tail. A declared size below 9, an unqualified prefix or an
// out-of-range required_raw yields txRelayMalformed; a read error is returned as is
// (RUBIN_L1_P2P_AUX.md Sections 4.9 and 4.10).
func inspectTxReplyPrefix(read func(int) ([]byte, error), size uint32) (txRelayDisposition, error) {
	if size < txReplyPrefixBytes {
		return txRelayMalformed, nil
	}
	prefixBytes, err := read(txReplyPrefixBytes)
	if err != nil {
		return txRelayNone, err
	}
	prefix, ok := qualifyTxReplyPrefix(prefixBytes, size)
	if !ok {
		return txRelayMalformed, nil
	}
	if prefix.status != txReplyStatusTooLarge {
		return txRelayConsumed, nil
	}
	tail, err := read(txReplyTooLargeTailBytes)
	if err != nil {
		return txRelayNone, err
	}
	if _, _, err := decodeTxReplyTooLargeTail(tail); err == nil {
		return txRelayConsumed, nil
	}
	return txRelayMalformed, nil
}
