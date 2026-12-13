package p2p

import (
	"math"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

const (
	messageUTXOImage      = "utxoimg"
	messageUTXONotAvail   = "utxonotavail"
	imageChunkPayloadCap  = 2097152
	imageNegativeReplyCap = 120
)

func imageReplyPayloadCap(command string) uint32 {
	switch command {
	case messageUTXOImage:
		return imageChunkPayloadCap
	case messageUTXONotAvail:
		return imageNegativeReplyCap
	default:
		return 0
	}
}

func inventoryPayloadCap() uint32 {
	return uint32(maxInventoryVectors * inventoryVectorSize)
}

func addrPayloadCap() uint32 {
	return uint32(maxCompactSizeBytes + maxAddrPayloadEntries*addrPayloadEntrySize)
}

// getBlocksPayloadCap returns the fixed inbound getblocks framing cap for
// up to 65,535 locators and one trailing stop_hash (RUBIN_L1_P2P_AUX.md Section 6.2).
func getBlocksPayloadCap() uint32 {
	return uint32(2 + math.MaxUint16*32 + 32)
}

func headersPayloadCap(headerBatchLimit uint64) uint32 {
	if headerBatchLimit == 0 {
		headerBatchLimit = 512
	}
	return uint32(headerBatchLimit * consensus.BLOCK_HEADER_BYTES)
}

func compactRelayPayloadCap(command string) uint32 {
	if command == messageSendCmpct {
		return sendCmpctPayloadBytes
	}
	if command == messageGetBlockTxn {
		return uint32(32 + maxCompactSizeBytes + maxCompactRelayEntries*compactRelayIndexBytes)
	}
	if command == messageCmpctBlock {
		return uint32(consensus.MAX_RELAY_MSG_BYTES)
	}
	if command == messageBlockTxn {
		return uint32(consensus.MAX_BLOCK_BYTES + 32 + maxCompactSizeBytes + maxCompactRelayEntries*maxCompactSizeBytes)
	}
	if command == messageGetDAChunk {
		return getDAChunkPayloadCap()
	}
	return 0
}

func postHandshakePayloadCap(_ int, headerBatchLimit uint64) payloadLimitFn {
	return func(command string) uint32 {
		if cap, ok := fixedPostHandshakePayloadCap(command); ok {
			return cap
		}
		if cap := compactRelayPayloadCap(command); cap != 0 {
			return cap
		}
		return variablePostHandshakePayloadCap(command, 0, headerBatchLimit)
	}
}

func fixedPostHandshakePayloadCap(command string) (uint32, bool) {
	switch command {
	case messageVersion:
		return versionPayloadBytes, true
	case messageVerAck, messageGetAddr, messagePing, messagePong:
		return 0, true
	default:
		return 0, false
	}
}

func variablePostHandshakePayloadCap(command string, _ int, headerBatchLimit uint64) uint32 {
	switch command {
	case messageInv, messageGetData:
		return inventoryPayloadCap()
	case messageAddr:
		return addrPayloadCap()
	case messageGetBlk:
		return getBlocksPayloadCap()
	case messageHeaders:
		return headersPayloadCap(headerBatchLimit)
	case messageBlock, messageTx:
		return uint32(consensus.MAX_BLOCK_BYTES)
	default:
		return 0
	}
}

// profile3PayloadCap returns the fixed payload cap of invtx, gettx, txreply, tx and getdachunk on an
// accepted Profile 3 session, independent of tx_relay and compact mode (RUBIN_L1_P2P_AUX.md Section 2.1).
func profile3PayloadCap(command string) (uint32, bool) {
	switch command {
	case messageInvTx:
		return invTxRecordBytes * maxInvTxRecords, true
	case messageGetTx:
		return getTxDAChunkExpectedPayloadBytes, true
	case messageTxReply:
		return txReplyPrefixBytes + txRequestMaxRawBytes, true
	case messageTx:
		return uint32(consensus.MAX_BLOCK_BYTES), true
	case messageGetDAChunk:
		return profile3GetDAChunkPayloadCap, true
	default:
		return 0, false
	}
}
