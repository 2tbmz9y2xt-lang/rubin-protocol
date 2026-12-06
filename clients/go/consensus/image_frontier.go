package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"reflect"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

var (
	errImageFrontierProjection = errors.New("image frontier entry projection outside 56..65596 bytes")
	errImageFrontierOrder      = errors.New("image frontier entry key not strictly greater than the previous key")
	errImageFrontierState      = errors.New("image frontier checkpoint state invalid")
	errImageFrontierClosed     = errors.New("image frontier closed")
	errImageFrontierFinalize   = errors.New("image frontier finalize mismatch")
)

// ImageFrontierV1 is a bounded ordered streaming canonical frontier for the
// IMAGE entry stream (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). It consumes
// one complete K-ordered StateEntryBytes projection at a time, keeps at most
// 288 unfinished branch levels, retains no entry bytes and no node list,
// emits canonical rank-8 node deltas as subtrees close, and independently
// reconstructs Root(U_b) at Finalize. A refusal latches: the frontier then
// accepts no further input and its state stays exactly as last observed.
type ImageFrontierV1 struct {
	stack          []imageFrontierFrame
	lastKey        [36]byte
	lastLeafDigest [32]byte
	fedCount       uint64
	emittedCount   uint64
	rejected       bool
	finalized      bool
}

// ImageFrontierNodeV1 is one canonical rank-8 tree node delta: a leaf or
// branch identity together with its complete node value.
type ImageFrontierNodeV1 struct {
	ID   mdbx.TreeNodeIDV1
	Node mdbx.TreeNodeV1
}

// NewImageFrontierV1 returns an empty canonical frontier. The zero value is
// an equivalent empty frontier.
func NewImageFrontierV1() *ImageFrontierV1 { return &ImageFrontierV1{} }

type imageFrontierFrame struct {
	depth          uint16
	firstKey       [36]byte
	leftChildDepth uint16
	leftDigest     [32]byte
}

// imageFrontierLeafID builds the leaf identity for a full routing key.
func imageFrontierLeafID(key [36]byte) mdbx.TreeNodeIDV1 {
	return mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, RoutingKey: key, Depth: 288}
}

// imageFrontierBranchID builds the branch identity at depth for a masked first key.
func imageFrontierBranchID(firstKey [36]byte, depth uint16) mdbx.TreeNodeIDV1 {
	return mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1, Depth: depth, Prefix: imageFrontierMaskKey(firstKey, depth)}
}

// imageFrontierMaskKey clears every bit at or above depth.
func imageFrontierMaskKey(key [36]byte, depth uint16) [36]byte {
	for bit := depth; bit < 288; bit++ {
		key[bit/8] &^= byte(1 << (7 - bit%8))
	}
	return key
}

// imageFrontierLeafDigest hashes one complete StateEntryBytes projection.
func imageFrontierLeafDigest(projection []byte) [32]byte {
	h := sha3.New256()
	_, _ = h.Write([]byte(canonicalUTXOLeafDomain))
	_, _ = h.Write(projection)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// imageFrontierLeftChildID rebuilds a frame's completed left-child identity.
func imageFrontierLeftChildID(frame imageFrontierFrame) mdbx.TreeNodeIDV1 {
	if frame.leftChildDepth == 288 {
		return imageFrontierLeafID(frame.firstKey)
	}
	return imageFrontierBranchID(frame.firstKey, frame.leftChildDepth)
}

// imageFrontierLeafNode builds the leaf delta for one entry digest.
func imageFrontierLeafNode(key [36]byte, digest [32]byte) ImageFrontierNodeV1 {
	return ImageFrontierNodeV1{ID: imageFrontierLeafID(key), Node: mdbx.TreeNodeV1{LeafDigest: digest}}
}

// imageFrontierBranchNode builds the branch delta joining completed child
// digests and returns the branch digest for the next right-child thread.
func imageFrontierBranchNode(frame imageFrontierFrame, rightID mdbx.TreeNodeIDV1, rightDigest [32]byte) (ImageFrontierNodeV1, [32]byte) {
	digest := canonicalUTXOBranchHash(frame.depth, frame.firstKey, frame.leftDigest, rightDigest)
	return ImageFrontierNodeV1{
		ID: imageFrontierBranchID(frame.firstKey, frame.depth),
		Node: mdbx.TreeNodeV1{
			Zero: &mdbx.TreeChildV1{ID: imageFrontierLeftChildID(frame), Digest: frame.leftDigest},
			One:  &mdbx.TreeChildV1{ID: rightID, Digest: rightDigest},
		},
	}, digest
}

// Feed consumes one complete K-ordered StateEntryBytes projection of 56..65596
// bytes; the ordering key K is derived from the projection as the 36-byte
// big-endian routing key (entry vout is little-endian). The projection must be
// strictly greater than the previous key; an equal or smaller key is refused
// with a latched refusal and no state change. Feed returns the node deltas of
// the subtrees this entry closed and never retains or mutates the projection.
func (f *ImageFrontierV1) Feed(projection []byte) ([]ImageFrontierNodeV1, error) {
	if f.rejected || f.finalized {
		return nil, errImageFrontierClosed
	}
	if len(projection) < int(minLogicalStateEntryBytes) || len(projection) > int(maxLogicalStateEntryBytes) {
		f.rejected = true
		return nil, errImageFrontierProjection
	}
	key := imageFrontierProjectionKey(projection)
	if f.fedCount > 0 && bytes.Compare(key[:], f.lastKey[:]) <= 0 {
		f.rejected = true
		return nil, errImageFrontierOrder
	}
	digest := imageFrontierLeafDigest(projection)
	if f.fedCount == 0 {
		f.lastKey = key
		f.lastLeafDigest = digest
		f.fedCount = 1
		return nil, nil
	}
	nodes := f.advance(key)
	f.lastKey = key
	f.lastLeafDigest = digest
	f.fedCount++
	f.emittedCount += uint64(len(nodes))
	return nodes, nil
}

// imageFrontierProjectionKey derives the 36-byte big-endian routing key K
// from one StateEntryBytes projection; the entry vout is little-endian.
func imageFrontierProjectionKey(projection []byte) [36]byte {
	var key [36]byte
	copy(key[:32], projection[:32])
	binary.BigEndian.PutUint32(key[32:], binary.LittleEndian.Uint32(projection[32:36]))
	return key
}

// advance closes the spine frames the new key diverges above and opens the
// frame for the new key, returning the closed node deltas.
func (f *ImageFrontierV1) advance(key [36]byte) []ImageFrontierNodeV1 {
	d := canonicalUTXOFirstDifferingBit(f.lastKey, key)
	rightID := imageFrontierLeafID(f.lastKey)
	rightDigest := f.lastLeafDigest
	var nodes []ImageFrontierNodeV1
	popped := false
	var bottomKey [36]byte
	var bottomDepth uint16
	for len(f.stack) > 0 && int(d) < int(f.stack[len(f.stack)-1].depth) {
		frame := f.stack[len(f.stack)-1]
		f.stack = f.stack[:len(f.stack)-1]
		if !popped {
			nodes = append(nodes, imageFrontierLeafNode(f.lastKey, f.lastLeafDigest))
		}
		node, branchDigest := imageFrontierBranchNode(frame, rightID, rightDigest)
		nodes = append(nodes, node)
		rightID = imageFrontierBranchID(frame.firstKey, frame.depth)
		rightDigest = branchDigest
		bottomKey, bottomDepth = frame.firstKey, frame.depth
		popped = true
	}
	if popped {
		f.stack = append(f.stack, imageFrontierFrame{depth: uint16(d), firstKey: bottomKey, leftChildDepth: bottomDepth, leftDigest: rightDigest})
	} else {
		nodes = append(nodes, imageFrontierLeafNode(f.lastKey, f.lastLeafDigest))
		f.stack = append(f.stack, imageFrontierFrame{depth: uint16(d), firstKey: f.lastKey, leftChildDepth: 288, leftDigest: f.lastLeafDigest})
	}
	return nodes
}

// Finalize closes the frontier and returns Root(U_b) together with the node
// deltas of the remaining spine. An empty stream finalizes to the empty-map
// root with no deltas; the exact 0/1/2N-1 node geometry is re-checked against
// the emitted-delta count, and a mismatch latches rejection without partial
// state. A closed frontier refuses further Finalize calls.
func (f *ImageFrontierV1) Finalize() ([32]byte, []ImageFrontierNodeV1, error) {
	if f.rejected || f.finalized {
		return [32]byte{}, nil, errImageFrontierClosed
	}
	if f.fedCount == 0 {
		f.finalized = true
		return sha3.Sum256([]byte(canonicalUTXOEmptyDomain)), nil, nil
	}
	rightID := imageFrontierLeafID(f.lastKey)
	rightDigest := f.lastLeafDigest
	nodes := []ImageFrontierNodeV1{imageFrontierLeafNode(f.lastKey, f.lastLeafDigest)}
	for len(f.stack) > 0 {
		frame := f.stack[len(f.stack)-1]
		f.stack = f.stack[:len(f.stack)-1]
		node, branchDigest := imageFrontierBranchNode(frame, rightID, rightDigest)
		nodes = append(nodes, node)
		rightID = imageFrontierBranchID(frame.firstKey, frame.depth)
		rightDigest = branchDigest
	}
	if uint64(len(nodes)) != 2*f.fedCount-1-f.emittedCount {
		f.rejected = true
		return [32]byte{}, nil, errImageFrontierFinalize
	}
	f.emittedCount += uint64(len(nodes))
	f.finalized = true
	return rightDigest, nodes, nil
}

// Checkpoint serializes the frontier state for chunked resume at an arbitrary
// entry boundary (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). The returned bytes
// are a fresh owned copy; ResumeImageFrontierV1 restores an equivalent frontier
// that continues the same stream. A closed frontier refuses Checkpoint.
func (f *ImageFrontierV1) Checkpoint() ([]byte, error) {
	if f.rejected || f.finalized {
		return nil, errImageFrontierClosed
	}
	stackLen := len(f.stack)
	if stackLen > math.MaxUint16 {
		return nil, errImageFrontierState
	}
	out := make([]byte, 0, 87+72*stackLen)
	out = append(out, 1)
	out = binary.BigEndian.AppendUint64(out, f.fedCount)
	out = binary.BigEndian.AppendUint64(out, f.emittedCount)
	out = binary.BigEndian.AppendUint16(out, uint16(stackLen))
	for _, frame := range f.stack {
		out = binary.BigEndian.AppendUint16(out, frame.depth)
		out = append(out, frame.firstKey[:]...)
		out = binary.BigEndian.AppendUint16(out, frame.leftChildDepth)
		out = append(out, frame.leftDigest[:]...)
	}
	if f.fedCount > 0 {
		out = append(out, f.lastKey[:]...)
		out = append(out, f.lastLeafDigest[:]...)
	}
	return out, nil
}

// ResumeImageFrontierV1 restores a frontier checkpointed mid-stream. It refuses
// malformed or out-of-order checkpoint state: a version or exact length
// mismatch, a stack above 288 levels, a branch depth above 287, non-increasing
// depths or first keys, a left-child depth at or below its frame depth, or
// delta counts outside the structural geometry (an empty stream carries zero
// deltas and no frames; one fed entry carries zero deltas and no frames; more
// entries carry at most 2N-1 deltas).
func ResumeImageFrontierV1(b []byte) (*ImageFrontierV1, error) {
	if len(b) < 19 || b[0] != 1 {
		return nil, errImageFrontierState
	}
	fedCount := binary.BigEndian.Uint64(b[1:9])
	emittedCount := binary.BigEndian.Uint64(b[9:17])
	stackLen := int(binary.BigEndian.Uint16(b[17:19]))
	if err := imageFrontierValidGeometry(fedCount, emittedCount, stackLen, len(b)); err != nil {
		return nil, err
	}
	frames, err := imageFrontierParseFrames(b, stackLen)
	if err != nil {
		return nil, err
	}
	f := &ImageFrontierV1{fedCount: fedCount, emittedCount: emittedCount, stack: frames}
	if fedCount > 0 {
		copy(f.lastKey[:], b[19+72*stackLen:19+72*stackLen+36])
		copy(f.lastLeafDigest[:], b[19+72*stackLen+36:19+72*stackLen+68])
		if stackLen > 0 && bytes.Compare(f.lastKey[:], frames[stackLen-1].firstKey[:]) <= 0 {
			return nil, errImageFrontierState
		}
	}
	return f, nil
}

// imageFrontierValidGeometry checks checkpoint delta-count geometry and exact length.
func imageFrontierValidGeometry(fedCount, emittedCount uint64, stackLen, length int) error {
	if stackLen > 288 {
		return errImageFrontierState
	}
	if fedCount == 0 {
		return imageFrontierEmptyStreamGeometry(emittedCount, stackLen, length)
	}
	if fedCount > math.MaxUint64/2 || length != 87+72*stackLen {
		return errImageFrontierState
	}
	if fedCount == 1 {
		return imageFrontierSingleEntryGeometry(emittedCount, stackLen)
	}
	return imageFrontierMultiEntryGeometry(emittedCount, fedCount)
}

// imageFrontierEmptyStreamGeometry checks the empty-stream checkpoint shape.
func imageFrontierEmptyStreamGeometry(emittedCount uint64, stackLen, length int) error {
	if emittedCount != 0 {
		return errImageFrontierState
	}
	if stackLen != 0 {
		return errImageFrontierState
	}
	if length != 19 {
		return errImageFrontierState
	}
	return nil
}

// imageFrontierSingleEntryGeometry checks the one-entry checkpoint shape.
func imageFrontierSingleEntryGeometry(emittedCount uint64, stackLen int) error {
	if emittedCount != 0 || stackLen != 0 {
		return errImageFrontierState
	}
	return nil
}

// imageFrontierMultiEntryGeometry checks the multi-entry delta-count bound.
func imageFrontierMultiEntryGeometry(emittedCount, fedCount uint64) error {
	if emittedCount == 0 || emittedCount > 2*fedCount-1 {
		return errImageFrontierState
	}
	return nil
}

// imageFrontierParseFrames decodes the frame stack, refusing non-increasing
// depths or first keys and out-of-order left-child depths.
func imageFrontierParseFrames(b []byte, stackLen int) ([]imageFrontierFrame, error) {
	frames := make([]imageFrontierFrame, stackLen)
	var prevKey [36]byte
	prevDepth := -1
	for i := 0; i < stackLen; i++ {
		frame, err := imageFrontierParseFrame(b, 19+72*i)
		if err != nil {
			return nil, err
		}
		outOfOrder := prevDepth >= 0 && (int(frame.depth) <= prevDepth || bytes.Compare(frame.firstKey[:], prevKey[:]) <= 0)
		if outOfOrder {
			return nil, errImageFrontierState
		}
		frames[i] = frame
		prevKey = frame.firstKey
		prevDepth = int(frame.depth)
	}
	return frames, nil
}

// imageFrontierParseFrame decodes one frame and checks its depth bounds.
func imageFrontierParseFrame(b []byte, off int) (imageFrontierFrame, error) {
	depth := binary.BigEndian.Uint16(b[off : off+2])
	var firstKey [36]byte
	copy(firstKey[:], b[off+2:off+38])
	leftChildDepth := binary.BigEndian.Uint16(b[off+38 : off+40])
	var leftDigest [32]byte
	copy(leftDigest[:], b[off+40:off+72])
	if depth > 287 {
		return imageFrontierFrame{}, errImageFrontierState
	}
	if leftChildDepth <= depth || leftChildDepth > 288 {
		return imageFrontierFrame{}, errImageFrontierState
	}
	return imageFrontierFrame{depth: depth, firstKey: firstKey, leftChildDepth: leftChildDepth, leftDigest: leftDigest}, nil
}

const imageEntryDataMax = 65536

// ImageEntryVerdictV1 classifies one admitted IMAGE entry against the
// original-height entry semantics (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageEntryVerdictV1 uint8

const (
	// ImageEntryAdmittedV1 admits the entry into the prefix.
	ImageEntryAdmittedV1 ImageEntryVerdictV1 = iota
	// ImageEntrySemanticImpossibleV1 is proved semantic impossibility: the
	// entry excludes the anchor for its current choice.
	ImageEntrySemanticImpossibleV1
	// ImageEntryEncodingRefusalV1 is the scalar encoding refusal: the
	// covenant data exceeds the container bound.
	ImageEntryEncodingRefusalV1
	// ImageEntryContextUnavailableV1 is unavailable historical context: the
	// entry neither admits nor excludes.
	ImageEntryContextUnavailableV1
)

// ValidateImageEntrySemanticsV1 enforces the original-height entry semantics
// over the closed spendable covenant set (RUBIN_MEMPOOL_POLICY.md Section
// 6.4.1.8): creation_height at most b, CORE_P2PK, CORE_MULTISIG, CORE_VAULT
// and CORE_HTLC at their valid creation forms, active-creation-height
// CORE_SIMPLICITY, immature coinbase admitted and no tip-suite or maturity
// filter. Coinbase CORE_VAULT, CORE_ANCHOR, CORE_DA_COMMIT, unknown types and
// future creation heights are proved semantic impossibility. Covenant data
// longer than 65536 bytes is the scalar encoding refusal, never semantic
// impossibility. It never panics on a nil rotation: a nil rotation with
// CORE_P2PK reports unavailable context instead of substituting the default
// rotation, and unavailable suite or deployment evidence stays unavailable.
func ValidateImageEntrySemanticsV1(entry UtxoEntry, baseHeight uint64, chainID [32]byte, rotation RotationProvider) ImageEntryVerdictV1 {
	if imageEntryDataTooLarge(entry) {
		return ImageEntryEncodingRefusalV1
	}
	if imageEntryFutureCreation(entry, baseHeight) {
		return ImageEntrySemanticImpossibleV1
	}
	if !imageEntryCovenantTypeAdmitted(entry.CovenantType) {
		return ImageEntrySemanticImpossibleV1
	}
	if imageEntryCoinbaseVault(entry) {
		return ImageEntrySemanticImpossibleV1
	}
	if imageEntryNilRotationP2PK(rotation, entry) {
		return ImageEntryContextUnavailableV1
	}
	return imageEntryGenesisVerdict(entry, chainID, rotation)
}

// imageEntryDataTooLarge reports covenant data beyond the container bound.
func imageEntryDataTooLarge(entry UtxoEntry) bool {
	return uint64(len(entry.CovenantData)) > imageEntryDataMax
}

// imageEntryFutureCreation reports a creation height above the base height.
func imageEntryFutureCreation(entry UtxoEntry, baseHeight uint64) bool {
	return entry.CreationHeight > baseHeight
}

// imageEntryCovenantTypeAdmitted reports membership in the closed spendable set.
func imageEntryCovenantTypeAdmitted(covenantType uint16) bool {
	switch covenantType {
	case COV_TYPE_P2PK, COV_TYPE_MULTISIG, COV_TYPE_VAULT, COV_TYPE_HTLC, COV_TYPE_CORE_SIMPLICITY:
		return true
	}
	return false
}

// imageEntryCoinbaseVault reports the impossible coinbase CORE_VAULT combination.
func imageEntryCoinbaseVault(entry UtxoEntry) bool {
	return entry.CreatedByCoinbase && entry.CovenantType == COV_TYPE_VAULT
}

// imageEntryNilRotationP2PK reports a nil rotation facing CORE_P2PK, which
// stays unavailable context instead of substituting a default rotation.
func imageEntryNilRotationP2PK(rotation RotationProvider, entry UtxoEntry) bool {
	return rotation == nil && entry.CovenantType == COV_TYPE_P2PK
}

// imageEntryGenesisVerdict maps the genesis validator outcome to the entry verdict.
func imageEntryGenesisVerdict(entry UtxoEntry, chainID [32]byte, rotation RotationProvider) ImageEntryVerdictV1 {
	out := TxOutput{CovenantData: entry.CovenantData, Value: entry.Value, CovenantType: entry.CovenantType}
	_, _, err := validateTxOutputCovenantGenesis(0, out, chainID, entry.CreationHeight, rotation, simplicityDeploymentFromRotation(rotation))
	if err == nil {
		return ImageEntryAdmittedV1
	}
	var txErr *TxError
	cause := TxErrorCauseUnspecified
	if errors.As(err, &txErr) {
		cause = txErr.Cause()
	}
	return imageEntryCauseVerdict(cause)
}

// imageEntryCauseVerdict maps each genesis refusal cause to its verdict class:
// undetermined evidence stays unavailable context, while candidate-intrinsic
// and anchor-verified outcomes are proved semantic impossibility.
func imageEntryCauseVerdict(cause TxErrorCause) ImageEntryVerdictV1 {
	verdict := ImageEntrySemanticImpossibleV1
	switch cause {
	case TxErrorCauseLocalCryptoBackendFault, TxErrorCauseSimplicityDeploymentUnavailable,
		TxErrorCauseSimplicityDeploymentEvidenceInvalid, TxErrorCauseNativeSuiteSetUnavailable,
		TxErrorCauseNativeSuiteRegistryEntryUnavailable:
		verdict = ImageEntryContextUnavailableV1
	case TxErrorCauseUnspecified, TxErrorCauseSimplicityDeploymentInactiveProvider,
		TxErrorCauseSimplicityDeploymentInactiveFrozen, TxErrorCauseSimplicityWitnessSuiteInvalid,
		TxErrorCausePermanentNonSpendableCovenant:
		verdict = ImageEntrySemanticImpossibleV1
	}
	return verdict
}

// ImagePrefixSessionV1 is the opaque same-process IMAGE prefix session handle.
// One handle is bound to one frozen checkpoint lineage and one live
// storage-instance comparable token; a prefix operation consumes it into the
// next single-use session of the same lineage, and any native attempt
// invalidates it irreversibly, so reopened storage or caller bytes can never
// manufacture or replay a session. The zero value is not a session.
type ImagePrefixSessionV1 struct {
	lineage *imagePrefixLineageV1
}

type imagePrefixLineageV1 struct {
	storageInstance any
	lineage         [32]byte
	live            bool
}

var (
	errImageSessionToken      = errors.New("IMAGE prefix session storage token is not a live comparable instance")
	errImageSessionCheckpoint = errors.New("IMAGE prefix session checkpoint is not valid")
	errImageSessionDead       = errors.New("IMAGE prefix session handle is consumed or invalidated")
	errImageSessionInstance   = errors.New("IMAGE prefix session storage instance mismatch")
)

// newImagePrefixSessionV1 mints the session for a validated checkpoint after
// a clean native commit. The storage instance token must be a live comparable
// value, and the lineage binds the canonical checkpoint encoding.
func newImagePrefixSessionV1(storageInstance any, checkpoint ImageCheckpointV1) (*ImagePrefixSessionV1, error) {
	if storageInstance == nil || !reflect.TypeOf(storageInstance).Comparable() {
		return nil, errImageSessionToken
	}
	if !imageCheckpointValidate(&checkpoint) {
		return nil, errImageSessionCheckpoint
	}
	encoded, err := checkpoint.Encode()
	if err != nil {
		return nil, err
	}
	lineage := sha3.Sum256(encoded)
	return &ImagePrefixSessionV1{lineage: &imagePrefixLineageV1{
		storageInstance: storageInstance,
		lineage:         lineage,
		live:            true,
	}}, nil
}

// Consume consumes the handle and returns the next single-use session of the
// same lineage on the same live storage instance. The consumed handle is
// invalid for reuse. A nil, zero, consumed, invalidated or mismatched-instance
// handle is refused without mutating valid state.
func (s *ImagePrefixSessionV1) Consume(storageInstance any) (*ImagePrefixSessionV1, error) {
	if s == nil || s.lineage == nil || !s.lineage.live {
		return nil, errImageSessionDead
	}
	if !imageTokensEqual(s.lineage.storageInstance, storageInstance) {
		return nil, errImageSessionInstance
	}
	s.lineage.live = false
	return &ImagePrefixSessionV1{lineage: &imagePrefixLineageV1{
		storageInstance: s.lineage.storageInstance,
		lineage:         s.lineage.lineage,
		live:            true,
	}}, nil
}

// Invalidate irreversibly invalidates the handle, for example before a native
// attempt; an invalidated handle can never be consumed or refreshed again.
func (s *ImagePrefixSessionV1) Invalidate() {
	if s != nil && s.lineage != nil {
		s.lineage.live = false
	}
}

func imageTokensEqual(a, b any) bool {
	if a == nil || b == nil {
		return false
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb || !ta.Comparable() {
		return false
	}
	return a == b
}
