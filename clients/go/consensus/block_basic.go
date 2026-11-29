package consensus

import (
	"bytes"
	"sort"
)

type ParsedBlock struct {
	HeaderBytes []byte
	Txs         []*Tx
	Txids       [][32]byte
	Wtxids      [][32]byte
	Header      BlockHeader
	TxCount     uint64
	// ChainID is the validating chain's id, set by the context-bearing
	// parse+validate entry so block-body covenant-genesis validation checks a
	// CORE_SIMPLICITY deployment descriptor's committed chain_id against the real
	// chain (matching the apply path), not a zero placeholder. Zero on the
	// pure-parse path, which carries no rotation and does no deployment check.
	ChainID [32]byte
}

type BlockBasicSummary struct {
	TxCount   uint64
	SumWeight uint64
	SumDa     uint64
	BlockHash [32]byte
}

type blockTxStats struct {
	sumWeight uint64
	sumDa     uint64
	sumAnchor uint64
}

func isCoinbasePrevout(in TxInput) bool {
	var zero [32]byte
	return in.PrevTxid == zero && in.PrevVout == ^uint32(0)
}

func isCoinbaseTx(tx *Tx) bool {
	if tx == nil {
		return false
	}
	if tx.TxKind != 0x00 {
		return false
	}
	if tx.TxNonce != 0 {
		return false
	}
	if len(tx.Inputs) != 1 || len(tx.Outputs) == 0 {
		return false
	}
	if len(tx.Witness) != 0 {
		return false
	}
	if len(tx.DaPayload) != 0 {
		return false
	}
	return isCoinbaseTxInput(tx.Inputs[0])
}

func isCoinbaseTxInput(in TxInput) bool {
	return isCoinbasePrevout(in) && len(in.ScriptSig) == 0 && in.Sequence == ^uint32(0)
}

func ParseBlockBytes(b []byte) (*ParsedBlock, error) {
	if len(b) < BLOCK_HEADER_BYTES+1 {
		return nil, txerr(BLOCK_ERR_PARSE, "block too short")
	}

	headerBytes := append([]byte(nil), b[:BLOCK_HEADER_BYTES]...)
	header, err := ParseBlockHeaderBytes(headerBytes)
	if err != nil {
		return nil, txerr(BLOCK_ERR_PARSE, "invalid block header")
	}

	off := BLOCK_HEADER_BYTES
	txCount, _, err := readCompactSize(b, &off)
	if err != nil {
		return nil, txerr(BLOCK_ERR_PARSE, "invalid tx_count")
	}
	if txCount == 0 {
		return nil, txerr(BLOCK_ERR_COINBASE_INVALID, "empty block tx list")
	}

	txs := make([]*Tx, 0)
	txids := make([][32]byte, 0)
	wtxids := make([][32]byte, 0)
	for i := uint64(0); i < txCount; i++ {
		tx, txid, wtxid, _, err := parseBlockTx(b, &off)
		if err != nil {
			return nil, err
		}
		txs = append(txs, tx)
		txids = append(txids, txid)
		wtxids = append(wtxids, wtxid)
	}

	if off != len(b) {
		return nil, txerr(BLOCK_ERR_PARSE, "trailing bytes after tx list")
	}

	return &ParsedBlock{
		Header:      header,
		HeaderBytes: headerBytes,
		TxCount:     txCount,
		Txs:         txs,
		Txids:       txids,
		Wtxids:      wtxids,
	}, nil
}

// ValidateStoredBlockCommitments checks an actual unmodified ParseBlockBytes result for the commitment part of complete
// body binding (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8), in order: txid root, strict singleton witness commitment,
// then both empty position-zero ranges. It does not check raw-byte parsing, the expected header identity, which its
// caller owns, or coinbase structure.
func ValidateStoredBlockCommitments(pb *ParsedBlock) error {
	if pb == nil {
		return txerr(BLOCK_ERR_PARSE, "nil parsed block")
	}
	if len(pb.Txs) == 0 || pb.Txs[0] == nil {
		return txerr(BLOCK_ERR_COINBASE_INVALID, "first tx must be canonical coinbase")
	}
	root, err := MerkleRootTxids(pb.Txids)
	if err != nil {
		return txerr(BLOCK_ERR_MERKLE_INVALID, "failed to compute merkle root")
	}
	if root != pb.Header.MerkleRoot {
		return txerr(BLOCK_ERR_MERKLE_INVALID, "merkle_root mismatch")
	}
	if err := validateCoinbaseWitnessCommitment(pb); err != nil {
		return err
	}
	return validateBindingPositionZeroPins(pb.Txs[0])
}

// parseBlockTx parses a single transaction from b at the given offset,
// advances off past the consumed bytes, and returns the parsed tx.
func parseBlockTx(b []byte, off *int) (*Tx, [32]byte, [32]byte, int, error) {
	return parseBlockTxWithRegistry(b, off, nil)
}

func parseBlockTxWithRegistry(b []byte, off *int, registry *SuiteRegistry) (*Tx, [32]byte, [32]byte, int, error) {
	if *off >= len(b) {
		return nil, [32]byte{}, [32]byte{}, 0, txerr(BLOCK_ERR_PARSE, "unexpected EOF in tx list")
	}
	tx, txid, wtxid, n, err := parseTxWithRegistry(b[*off:], registry)
	if err != nil {
		return nil, [32]byte{}, [32]byte{}, 0, err
	}
	*off += n
	return tx, txid, wtxid, n, nil
}

func ValidateBlockBasic(blockBytes []byte, expectedPrevHash *[32]byte, expectedTarget *[32]byte) (*BlockBasicSummary, error) {
	return ValidateBlockBasicAtHeight(blockBytes, expectedPrevHash, expectedTarget, 0)
}

func ValidateBlockBasicAtHeight(
	blockBytes []byte,
	expectedPrevHash *[32]byte,
	expectedTarget *[32]byte,
	blockHeight uint64,
) (*BlockBasicSummary, error) {
	return ValidateBlockBasicWithContextAtHeight(blockBytes, expectedPrevHash, expectedTarget, blockHeight, nil)
}

func ValidateBlockBasicWithContextAtHeight(
	blockBytes []byte,
	expectedPrevHash *[32]byte,
	expectedTarget *[32]byte,
	blockHeight uint64,
	prevTimestamps []uint64,
) (*BlockBasicSummary, error) {
	return ValidateBlockBasicWithContextAtHeightAndRotation(blockBytes, expectedPrevHash, expectedTarget, blockHeight, prevTimestamps, [32]byte{}, nil)
}

func ValidateBlockBasicWithContextAtHeightAndRotation(
	blockBytes []byte,
	expectedPrevHash *[32]byte,
	expectedTarget *[32]byte,
	blockHeight uint64,
	prevTimestamps []uint64,
	chainID [32]byte,
	rotation RotationProvider,
) (*BlockBasicSummary, error) {
	_, summary, err := parseAndValidateBlockBasicWithContextAtHeight(
		blockBytes,
		expectedPrevHash,
		expectedTarget,
		blockHeight,
		prevTimestamps,
		chainID,
		rotation,
	)
	return summary, err
}

func parseAndValidateBlockBasicWithContextAtHeight(
	blockBytes []byte,
	expectedPrevHash *[32]byte,
	expectedTarget *[32]byte,
	blockHeight uint64,
	prevTimestamps []uint64,
	chainID [32]byte,
	rotation RotationProvider,
) (*ParsedBlock, *BlockBasicSummary, error) {
	pb, err := ParseBlockBytes(blockBytes)
	if err != nil {
		return nil, nil, err
	}
	pb.ChainID = chainID
	summary, err := validateParsedBlockBasicWithContextAtHeight(pb, expectedPrevHash, expectedTarget, blockHeight, prevTimestamps, rotation)
	if err != nil {
		return nil, nil, err
	}
	return pb, summary, nil
}

// parseAndValidateBlockBasicForConnectWithContextAtHeight performs the shared
// block-global checks needed before connect-time transaction application. The
// per-non-coinbase checks deliberately remain in the connect loop so its first
// synchronous error is selected by transaction index.
func parseAndValidateBlockBasicForConnectWithContextAtHeight(
	blockBytes []byte,
	expectedPrevHash *[32]byte,
	expectedTarget *[32]byte,
	blockHeight uint64,
	prevTimestamps []uint64,
	chainID [32]byte,
	rotation RotationProvider,
) (*ParsedBlock, error) {
	pb, err := ParseBlockBytes(blockBytes)
	if err != nil {
		return nil, err
	}
	pb.ChainID = chainID
	if err := validateParsedBlockConnectWithContextAtHeight(pb, expectedPrevHash, expectedTarget, blockHeight, prevTimestamps, rotation); err != nil {
		return nil, err
	}
	return pb, nil
}

func validateParsedBlockBasicWithContextAtHeight(
	pb *ParsedBlock,
	expectedPrevHash *[32]byte,
	expectedTarget *[32]byte,
	blockHeight uint64,
	prevTimestamps []uint64,
	rotation RotationProvider,
) (*BlockBasicSummary, error) {
	blockHash, stats, err := validateParsedBlockChecks(pb, expectedPrevHash, expectedTarget, blockHeight, prevTimestamps, rotation)
	if err != nil {
		return nil, err
	}

	return &BlockBasicSummary{
		TxCount:   pb.TxCount,
		SumWeight: stats.sumWeight,
		SumDa:     stats.sumDa,
		BlockHash: blockHash,
	}, nil
}

func validateParsedBlockConnectWithContextAtHeight(
	pb *ParsedBlock,
	expectedPrevHash *[32]byte,
	expectedTarget *[32]byte,
	blockHeight uint64,
	prevTimestamps []uint64,
	rotation RotationProvider,
) error {
	if pb == nil {
		return txerr(BLOCK_ERR_PARSE, "nil parsed block")
	}
	if err := validateBlockHeaderChecks(pb, expectedPrevHash, expectedTarget, blockHeight, prevTimestamps); err != nil {
		return err
	}
	return validateBlockBodyConnectChecks(pb, blockHeight, rotation)
}

// validateParsedBlockChecks runs all basic block validation checks and returns
// the block hash and resource stats on success.
func validateParsedBlockChecks(
	pb *ParsedBlock,
	expectedPrevHash *[32]byte,
	expectedTarget *[32]byte,
	blockHeight uint64,
	prevTimestamps []uint64,
	rotation RotationProvider,
) ([32]byte, *blockTxStats, error) {
	if pb == nil {
		return [32]byte{}, nil, txerr(BLOCK_ERR_PARSE, "nil parsed block")
	}
	if err := validateBlockHeaderChecks(pb, expectedPrevHash, expectedTarget, blockHeight, prevTimestamps); err != nil {
		return [32]byte{}, nil, err
	}
	stats, err := validateBlockBodyChecks(pb, blockHeight, rotation)
	if err != nil {
		return [32]byte{}, nil, err
	}
	blockHash, err := BlockHash(pb.HeaderBytes)
	if err != nil {
		return [32]byte{}, nil, txerr(BLOCK_ERR_PARSE, "failed to hash block header")
	}
	return blockHash, stats, nil
}

func validateBlockHeaderChecks(pb *ParsedBlock, expectedPrevHash *[32]byte, expectedTarget *[32]byte, blockHeight uint64, prevTimestamps []uint64) error {
	if err := validateHeaderCommitments(pb, expectedPrevHash, expectedTarget); err != nil {
		return err
	}
	if err := validateCoinbaseWitnessCommitment(pb); err != nil {
		return err
	}
	return validateTimestampRules(pb.Header.Timestamp, blockHeight, prevTimestamps)
}

func validateBlockBodyChecks(pb *ParsedBlock, blockHeight uint64, rotation RotationProvider) (*blockTxStats, error) {
	stats, err := accumulateBlockResourceStats(pb)
	if err != nil {
		return nil, err
	}
	if err := validateBlockResourceLimits(stats); err != nil {
		return nil, err
	}
	if err := validateDASetIntegrity(pb.Txs); err != nil {
		return nil, err
	}
	if err := validateBlockTxSemantics(pb, blockHeight, rotation); err != nil {
		return nil, err
	}
	return stats, nil
}

func validateBlockBodyConnectChecks(pb *ParsedBlock, blockHeight uint64, rotation RotationProvider) error {
	stats, err := accumulateBlockResourceStats(pb)
	if err != nil {
		return err
	}
	if err := validateBlockResourceLimits(stats); err != nil {
		return err
	}
	if err := validateDASetIntegrity(pb.Txs); err != nil {
		return err
	}
	// Connect applies coinbase covenant creation in output order to its local
	// UTXO map. Keep only its block structure and locktime validation here;
	// standalone ValidateBlockBasic retains full coinbase semantics above.
	return validateCoinbaseStructure(pb, blockHeight)
}

// ValidateBlockBasicWithContextAndFeesAtHeight extends basic block validation with the
// coinbase subsidy/value bound (CANONICAL §19.2).
//
// sumFees MUST be the sum of (sum_in - sum_out) over all non-coinbase transactions in the block.
// alreadyGenerated MUST be already_generated(h) per CANONICAL §19.1 (subsidy-only, excluding fees).
//
// This does not compute fees; it only enforces the bound once fees are known.
func ValidateBlockBasicWithContextAndFeesAtHeight(
	blockBytes []byte,
	expectedPrevHash *[32]byte,
	expectedTarget *[32]byte,
	blockHeight uint64,
	prevTimestamps []uint64,
	alreadyGenerated Uint128,
	sumFees Uint128,
) (*BlockBasicSummary, error) {
	return ValidateBlockBasicWithContextAndFeesAtHeightAndRotation(blockBytes, expectedPrevHash, expectedTarget, blockHeight, prevTimestamps, alreadyGenerated, sumFees, [32]byte{}, nil)
}

func ValidateBlockBasicWithContextAndFeesAtHeightAndRotation(blockBytes []byte, expectedPrevHash *[32]byte, expectedTarget *[32]byte, blockHeight uint64, prevTimestamps []uint64, alreadyGenerated Uint128, sumFees Uint128, chainID [32]byte, rotation RotationProvider) (*BlockBasicSummary, error) {
	pb, s, err := parseAndValidateBlockBasicWithContextAtHeight(
		blockBytes,
		expectedPrevHash,
		expectedTarget,
		blockHeight,
		prevTimestamps,
		chainID,
		rotation,
	)
	if err != nil {
		return nil, err
	}
	if err := validateCoinbaseValueBound(pb, blockHeight, alreadyGenerated.Big(), sumFees); err != nil {
		return nil, err
	}
	return s, nil
}

type daCommitSet struct {
	tx         *Tx
	chunkCount uint16
}

// daSetStructure retains the first transaction for each DA identity while
// recording duplicate identities for the later deterministic step-11 checks.
// Collection itself must not select a step-11 error.
type daSetStructure struct {
	commits               map[[32]byte]daCommitSet
	chunks                map[[32]byte]map[uint16]*Tx
	duplicateCommitIDs    map[[32]byte]struct{}
	duplicateChunkIndexes map[[32]byte]map[uint16]struct{}
}

func validateBlockResourceLimits(stats *blockTxStats) error {
	if stats.sumWeight > MAX_BLOCK_WEIGHT {
		return txerr(BLOCK_ERR_WEIGHT_EXCEEDED, "block weight exceeded")
	}
	if stats.sumDa > MAX_DA_BYTES_PER_BLOCK {
		return txerr(BLOCK_ERR_WEIGHT_EXCEEDED, "DA bytes exceeded")
	}
	if stats.sumAnchor > MAX_ANCHOR_BYTES_PER_BLOCK {
		return txerr(BLOCK_ERR_ANCHOR_BYTES_EXCEEDED, "anchor bytes exceeded")
	}
	return nil
}

func validateDASetIntegrity(txs []*Tx) error {
	if err := validateDAChunkHashes(txs); err != nil {
		return err
	}
	sets, err := collectDASetStructure(txs)
	if err != nil {
		return err
	}
	if err := validateDASetStructure(sets); err != nil {
		return err
	}
	return validateDAPayloadCommitments(sets.commits, sets.chunks)
}

// validateDAChunkHashes completes the step-10 transaction-order pass before
// any DA-set structure or payload commitment is examined.
func validateDAChunkHashes(txs []*Tx) error {
	for _, tx := range txs {
		if tx == nil {
			return txerr(TX_ERR_PARSE, "nil transaction")
		}
		if tx.TxKind != 0x02 {
			continue
		}
		if tx.DaChunkCore == nil {
			return txerr(TX_ERR_PARSE, "missing da_chunk_core for tx_kind=0x02")
		}
		if sha3_256(tx.DaPayload) != tx.DaChunkCore.ChunkHash {
			return txerr(BLOCK_ERR_DA_CHUNK_HASH_INVALID, "chunk_hash mismatch")
		}
	}
	return nil
}

func collectDASetStructure(txs []*Tx) (daSetStructure, error) {
	sets := daSetStructure{
		commits:               make(map[[32]byte]daCommitSet),
		chunks:                make(map[[32]byte]map[uint16]*Tx),
		duplicateCommitIDs:    make(map[[32]byte]struct{}),
		duplicateChunkIndexes: make(map[[32]byte]map[uint16]struct{}),
	}
	for _, tx := range txs {
		if err := collectDATx(&sets, tx); err != nil {
			return daSetStructure{}, err
		}
	}
	return sets, nil
}

func collectDATx(sets *daSetStructure, tx *Tx) error {
	if tx == nil {
		return txerr(TX_ERR_PARSE, "nil transaction")
	}
	switch tx.TxKind {
	case 0x01:
		return collectDACommit(sets, tx)
	case 0x02:
		return collectDAChunk(sets, tx)
	default:
		return nil
	}
}

func collectDACommit(sets *daSetStructure, tx *Tx) error {
	if tx.DaCommitCore == nil {
		return txerr(TX_ERR_PARSE, "missing da_commit_core for tx_kind=0x01")
	}
	daID := tx.DaCommitCore.DaID
	if _, exists := sets.commits[daID]; exists {
		sets.duplicateCommitIDs[daID] = struct{}{}
		return nil
	}
	sets.commits[daID] = daCommitSet{tx: tx, chunkCount: tx.DaCommitCore.ChunkCount}
	return nil
}

func collectDAChunk(sets *daSetStructure, tx *Tx) error {
	if tx.DaChunkCore == nil {
		return txerr(TX_ERR_PARSE, "missing da_chunk_core for tx_kind=0x02")
	}
	daID := tx.DaChunkCore.DaID
	idx := tx.DaChunkCore.ChunkIndex
	set := sets.chunks[daID]
	if set == nil {
		set = make(map[uint16]*Tx)
		sets.chunks[daID] = set
	}
	if _, exists := set[idx]; exists {
		duplicates := sets.duplicateChunkIndexes[daID]
		if duplicates == nil {
			duplicates = make(map[uint16]struct{})
			sets.duplicateChunkIndexes[daID] = duplicates
		}
		duplicates[idx] = struct{}{}
		return nil
	}
	set[idx] = tx
	return nil
}

func validateDASetStructure(sets daSetStructure) error {
	if err := validateDACommitChunkOrphans(sets.commits, sets.chunks); err != nil {
		return err
	}
	if err := validateDADuplicateCommits(sets.duplicateCommitIDs); err != nil {
		return err
	}
	if err := validateDACommitChunkCompleteness(sets.commits, sets.chunks, sets.duplicateChunkIndexes); err != nil {
		return err
	}
	if err := validateDASetCount(sets.commits); err != nil {
		return err
	}
	return validateDACommitChunkBounds(sets.commits)
}

func validateDADuplicateCommits(duplicateCommitIDs map[[32]byte]struct{}) error {
	if len(duplicateCommitIDs) == 0 {
		return nil
	}
	return txerr(BLOCK_ERR_DA_SET_INVALID, "duplicate DA commit for da_id")
}

func validateDACommitChunkCompleteness(
	commits map[[32]byte]daCommitSet,
	chunks map[[32]byte]map[uint16]*Tx,
	duplicateChunkIndexes map[[32]byte]map[uint16]struct{},
) error {
	for _, daID := range sortedDAIDs(commits) {
		if len(duplicateChunkIndexes[daID]) != 0 {
			return txerr(BLOCK_ERR_DA_INCOMPLETE, "duplicate DA chunk index")
		}
		commit := commits[daID]
		set := chunks[daID]
		if len(set) != int(commit.chunkCount) {
			return txerr(BLOCK_ERR_DA_INCOMPLETE, "DA chunk count mismatch")
		}
		if err := validateDACommitChunkIndexes(set, commit.chunkCount); err != nil {
			return err
		}
	}
	return nil
}

func validateDASetCount(commits map[[32]byte]daCommitSet) error {
	if len(commits) > MAX_DA_BATCHES_PER_BLOCK {
		return txerr(BLOCK_ERR_DA_BATCH_EXCEEDED, "too many DA commits in block")
	}
	return nil
}

func validateDACommitChunkBounds(commits map[[32]byte]daCommitSet) error {
	for _, daID := range sortedDAIDs(commits) {
		if invalidDaCommitChunkCount(commits[daID].chunkCount) {
			return txerr(TX_ERR_PARSE, "chunk_count out of range for tx_kind=0x01")
		}
	}
	return nil
}

func collectDACommitsAndChunks(txs []*Tx) (map[[32]byte]daCommitSet, map[[32]byte]map[uint16]*Tx, error) {
	commits := make(map[[32]byte]daCommitSet)
	chunks := make(map[[32]byte]map[uint16]*Tx)
	for _, tx := range txs {
		switch tx.TxKind {
		case 0x01:
			if err := addDACommit(commits, tx); err != nil {
				return nil, nil, err
			}
		case 0x02:
			if err := addDAChunk(chunks, tx); err != nil {
				return nil, nil, err
			}
		}
	}
	return commits, chunks, nil
}

func addDACommit(commits map[[32]byte]daCommitSet, tx *Tx) error {
	if tx.DaCommitCore == nil {
		return txerr(TX_ERR_PARSE, "missing da_commit_core for tx_kind=0x01")
	}
	daID := tx.DaCommitCore.DaID
	if _, exists := commits[daID]; exists {
		return txerr(BLOCK_ERR_DA_SET_INVALID, "duplicate DA commit for da_id")
	}
	commits[daID] = daCommitSet{tx: tx, chunkCount: tx.DaCommitCore.ChunkCount}
	return nil
}

func addDAChunk(chunks map[[32]byte]map[uint16]*Tx, tx *Tx) error {
	if tx.DaChunkCore == nil {
		return txerr(TX_ERR_PARSE, "missing da_chunk_core for tx_kind=0x02")
	}
	daID := tx.DaChunkCore.DaID
	idx := tx.DaChunkCore.ChunkIndex
	if sha3_256(tx.DaPayload) != tx.DaChunkCore.ChunkHash {
		return txerr(BLOCK_ERR_DA_CHUNK_HASH_INVALID, "chunk_hash mismatch")
	}
	if chunks[daID] == nil {
		chunks[daID] = make(map[uint16]*Tx)
	}
	if _, exists := chunks[daID][idx]; exists {
		return txerr(BLOCK_ERR_DA_SET_INVALID, "duplicate DA chunk index")
	}
	chunks[daID][idx] = tx
	return nil
}

func validateDACommitCompleteness(commits map[[32]byte]daCommitSet, chunks map[[32]byte]map[uint16]*Tx) error {
	if len(commits) > MAX_DA_BATCHES_PER_BLOCK {
		return txerr(BLOCK_ERR_DA_BATCH_EXCEEDED, "too many DA commits in block")
	}
	if err := validateDACommitChunkOrphans(commits, chunks); err != nil {
		return err
	}
	return validateDACommitChunkIntegrity(commits, chunks)
}

func validateDACommitChunkOrphans(commits map[[32]byte]daCommitSet, chunks map[[32]byte]map[uint16]*Tx) error {
	for _, daID := range sortedDAIDs(chunks) {
		if _, exists := commits[daID]; !exists {
			return txerr(BLOCK_ERR_DA_SET_INVALID, "DA chunks without DA commit")
		}
	}
	return nil
}

func validateDACommitChunkIntegrity(commits map[[32]byte]daCommitSet, chunks map[[32]byte]map[uint16]*Tx) error {
	for _, daID := range sortedDAIDs(commits) {
		commit := commits[daID]
		if commit.chunkCount == 0 {
			return txerr(TX_ERR_PARSE, "chunk_count out of range for tx_kind=0x01")
		}
		if uint64(commit.chunkCount) > MAX_DA_CHUNK_COUNT {
			return txerr(TX_ERR_PARSE, "chunk_count out of range for tx_kind=0x01")
		}
		set := chunks[daID]
		if set == nil {
			return txerr(BLOCK_ERR_DA_INCOMPLETE, "DA commit without chunks")
		}
		if len(set) != int(commit.chunkCount) {
			return txerr(BLOCK_ERR_DA_INCOMPLETE, "DA chunk count mismatch")
		}
		if err := validateDACommitChunkIndexes(set, commit.chunkCount); err != nil {
			return err
		}
	}
	return nil
}

func validateDACommitChunkIndexes(set map[uint16]*Tx, chunkCount uint16) error {
	for i := uint16(0); i < chunkCount; i++ {
		if _, exists := set[i]; !exists {
			return txerr(BLOCK_ERR_DA_INCOMPLETE, "missing DA chunk index")
		}
	}
	return nil
}

func validateDAPayloadCommitments(commits map[[32]byte]daCommitSet, chunks map[[32]byte]map[uint16]*Tx) error {
	commitIDs := sortedDAIDs(commits)
	for _, daID := range commitIDs {
		commit := commits[daID]
		set := chunks[daID]
		var concat []byte
		for i := uint16(0); i < commit.chunkCount; i++ {
			concat = append(concat, set[i].DaPayload...)
		}
		payloadCommitment := sha3_256(concat)
		daCommitOutputs := 0
		var gotCommitment [32]byte
		for _, out := range commit.tx.Outputs {
			if out.CovenantType != COV_TYPE_DA_COMMIT {
				continue
			}
			daCommitOutputs++
			if len(out.CovenantData) != 32 {
				return txerr(BLOCK_ERR_DA_PAYLOAD_COMMIT_INVALID, "DA commitment output has invalid length")
			}
			copy(gotCommitment[:], out.CovenantData)
		}
		if daCommitOutputs != 1 {
			return txerr(BLOCK_ERR_DA_PAYLOAD_COMMIT_INVALID, "DA commitment output missing or duplicated")
		}
		if gotCommitment != payloadCommitment {
			return txerr(BLOCK_ERR_DA_PAYLOAD_COMMIT_INVALID, "payload commitment mismatch")
		}
	}
	return nil
}

func sortedDAIDs[T any](m map[[32]byte]T) [][32]byte {
	ids := make([][32]byte, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		return bytes.Compare(ids[i][:], ids[j][:]) < 0
	})
	return ids
}
