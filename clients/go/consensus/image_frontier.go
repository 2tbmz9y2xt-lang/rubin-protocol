package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"math/bits"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

var (
	imageAllFFKey                   = [36]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	imageEmptyRoot                  = sha3.Sum256([]byte(canonicalUTXOEmptyDomain))
	errImageEntryEncoding           = errors.New("invalid IMAGE state entry encoding")
	errImageEntrySemantics          = errors.New("invalid IMAGE entry semantics")
	errImageEntryUnavailableContext = errors.New("unavailable historical context for IMAGE entry")
	errImageFrontierInvalid         = errors.New("invalid IMAGE frontier state")
	errImageFrontierOrder           = errors.New("non-increasing routing key in IMAGE frontier")
	errImageFrontierFinalized       = errors.New("IMAGE frontier already finalized")
)

// ImageEntryRejectKindV1 distinguishes valid entries, scalar encoding refusals, proved semantic impossibilities, and unavailable context.
type ImageEntryRejectKindV1 uint8

const (
	// ImageEntryValidV1 marks an entry admitted under original creation-height rules.
	ImageEntryValidV1 ImageEntryRejectKindV1 = iota
	// ImageEntryRejectEncodingV1 marks scalar StateEntryBytes encoding or length violations outside semantic impossibility.
	ImageEntryRejectEncodingV1
	// ImageEntryRejectSemanticsV1 marks a proved entry-local semantic impossibility under original creation-height rules.
	ImageEntryRejectSemanticsV1
	// ImageEntryRejectUnavailableContextV1 marks an undetermined semantic decision when required historical context is unavailable.
	ImageEntryRejectUnavailableContextV1
)

// Diagnostic returns the canonical IMAGE diagnostic token for k, or empty when no positive IMAGE failure applies.
func (k ImageEntryRejectKindV1) Diagnostic() string {
	if k == ImageEntryRejectEncodingV1 {
		return "image_encoding"
	}
	if k == ImageEntryRejectSemanticsV1 {
		return "image_semantics"
	}
	return ""
}

// ImageRoutingKey derives the 36-byte big-endian routing key txid || u32be(vout) for op (RUBIN_CONSENSUS_STATE_MACHINE.md Section 2.6).
func ImageRoutingKey(op Outpoint) [36]byte { return canonicalUTXORoutingKey(op) }

// CompareImageRoutingKeys compares two 36-byte routing keys strictly as unsigned big-endian byte strings.
func CompareImageRoutingKeys(a, b [36]byte) int { return bytes.Compare(a[:], b[:]) }

// ImageNextStartKey computes the checked 36-byte big-endian successor key without wrapping past 36 0xff bytes.
func ImageNextStartKey(lastKey [36]byte) ([36]byte, bool) { return UTXOImageSuccessor(lastKey) }

func imageKeyBit(key [36]byte, depth uint16) byte { return (key[depth/8] >> (7 - depth%8)) & 1 }

func imageMaskPrefix(key [36]byte, depth uint16) [36]byte {
	var p [36]byte
	q, r := depth/8, depth%8
	copy(p[:q], key[:q])
	if r != 0 {
		p[q] = key[q] & (0xff << (8 - r))
	}
	return p
}

func imageChildFitsZeroSide(depth uint16, rightKey [36]byte, child mdbx.TreeNodeIDV1) bool {
	if _, err := mdbx.TreeNodeKey(1, child); err != nil || child.Depth <= depth {
		return false
	}
	childKey := child.RoutingKey
	if child.Kind == mdbx.TreeNodeBranchV1 {
		childKey = child.Prefix
	}
	return imageMaskPrefix(childKey, depth) == imageMaskPrefix(rightKey, depth) && imageKeyBit(childKey, depth) == 0
}

func addImageChildMaxEntries(cur uint64, id mdbx.TreeNodeIDV1) uint64 {
	add := uint64(1)
	if id.Kind == mdbx.TreeNodeBranchV1 {
		if id.Depth <= 224 {
			return math.MaxUint64
		}
		add = uint64(1) << (288 - id.Depth)
	}
	if sum, carry := bits.Add64(cur, add, 0); carry == 0 {
		return sum
	}
	return math.MaxUint64
}

func validImageFrontierLevels(lastKey [36]byte, levels []ImageFrontierLevelV1) (uint64, uint64, bool) {
	if len(levels) == 0 || len(levels) > utxoImageMaxEdges {
		return 0, 0, false
	}
	prevDepth, minEntries, maxEntries := -1, uint64(1), uint64(1)
	for _, lvl := range levels {
		if int(lvl.Depth) <= prevDepth || lvl.Depth >= 288 {
			return 0, 0, false
		}
		if !allImageChecks(imageKeyBit(lastKey, lvl.Depth) == 1, imageChildFitsZeroSide(lvl.Depth, lastKey, lvl.Zero.ID)) {
			return 0, 0, false
		}
		prevDepth = int(lvl.Depth)
		minEntries += uint64(lvl.Zero.ID.Kind)
		maxEntries = addImageChildMaxEntries(maxEntries, lvl.Zero.ID)
	}
	return minEntries, maxEntries, true
}

func validImageRightEdgeSlice(lastKey [36]byte, edges []UTXOImageEdge) bool {
	prevDepth := -1
	for _, edge := range edges {
		if int(edge.Depth) <= prevDepth || edge.Depth >= 288 || imageKeyBit(lastKey, edge.Depth) != 0 {
			return false
		}
		prevDepth = int(edge.Depth)
	}
	return true
}

// possibleImageSize refuses the totals between the least and the greatest one that so many entries cannot have: one entry has neither 309 nor 310 bytes, and
// no entry is one or two bytes below the greatest length (RUBIN_CONSENSUS_STATE_MACHINE.md Section 2.5).
func possibleImageSize(entries, size uint64) bool {
	if entries == 1 && (size == 309 || size == 310) {
		return false
	}
	return size/maxLogicalStateEntryBytes+1 != entries || size%maxLogicalStateEntryBytes < maxLogicalStateEntryBytes-2
}

func validImageFrontierState(entryCount, logicalBytes uint64, lastKey *[36]byte, state ImageFrontierStateV1) bool {
	if logicalBytes >= logicalStateValidTotalLimit || !validLogicalStateResidualEnvelope(logicalBytes, entryCount) || !possibleImageSize(entryCount, logicalBytes) {
		return false
	}
	if entryCount == 0 {
		return allImageChecks(lastKey == nil, state.LeafDigest == ([32]byte{}), len(state.Levels) == 0)
	}
	if lastKey == nil {
		return false
	}
	if entryCount == 1 {
		return len(state.Levels) == 0
	}
	minEntries, maxEntries, ok := validImageFrontierLevels(*lastKey, state.Levels)
	return allImageChecks(ok, entryCount >= minEntries, entryCount <= maxEntries)
}

func validImageCheckpointFrontier(cp ImageCheckpointV1) bool {
	if !allImageChecks(
		cp.LogicalBytes <= maxCreatedLogicalStateBytes*(cp.OriginalSourceIntent.Base.Height+1),
		validImageFrontierState(cp.EntryCount, cp.LogicalBytes, cp.LastKey, cp.Frontier),
		validImageRightEdge(cp),
	) {
		return false
	}
	if cp.EntryCount == 0 {
		return !cp.Terminal || cp.OriginalSourceIntent.Base.UTXORoot == imageEmptyRoot
	}
	f := ImageFrontierV1{hasEntry: true, lastKey: *cp.LastKey, leafDigest: cp.Frontier.LeafDigest, levels: cp.Frontier.Levels}
	root, _ := f.RootWithRightEdge(cp.RightEdge)
	return root == cp.OriginalSourceIntent.Base.UTXORoot && root != imageEmptyRoot
}

func validImageRightEdge(cp ImageCheckpointV1) bool {
	if cp.Terminal || cp.EntryCount == 0 {
		return len(cp.RightEdge) == 0
	}
	return cp.LastKey != nil && len(cp.RightEdge) > 0 && len(cp.RightEdge) <= utxoImageMaxEdges && validImageRightEdgeSlice(*cp.LastKey, cp.RightEdge)
}

// DecodeImageStateEntryBytes decodes one canonical StateEntryBytes record without untrusted allocation, returning scalar encoding errors as ImageEntryRejectEncodingV1.
func DecodeImageStateEntryBytes(raw []byte) (UTXOImageEntry, [36]byte, ImageEntryRejectKindV1, error) {
	if len(raw) < int(minLogicalStateEntryBytes) || len(raw) > int(maxLogicalStateEntryBytes) {
		return UTXOImageEntry{}, [36]byte{}, ImageEntryRejectEncodingV1, errImageEntryEncoding
	}
	off := 46
	dataLen, _, err := readCompactSize(raw, &off)
	if err != nil || dataLen > MAX_COVENANT_DATA_PER_OUTPUT {
		return UTXOImageEntry{}, [36]byte{}, ImageEntryRejectEncodingV1, errImageEntryEncoding
	}
	n := int(dataLen) // #nosec G115 -- checked <= MAX_COVENANT_DATA_PER_OUTPUT (65536).
	if n > len(raw)-off || len(raw)-(off+n) != 9 || raw[off+n+8] > 1 {
		return UTXOImageEntry{}, [36]byte{}, ImageEntryRejectEncodingV1, errImageEntryEncoding
	}
	out := UTXOImageEntry{
		Outpoint: Outpoint{Txid: [32]byte(raw[:32]), Vout: binary.LittleEndian.Uint32(raw[32:36])},
		Entry: UtxoEntry{
			Value: binary.LittleEndian.Uint64(raw[36:44]), CovenantType: binary.LittleEndian.Uint16(raw[44:46]),
			CovenantData: append([]byte(nil), raw[off:off+n]...), CreationHeight: binary.LittleEndian.Uint64(raw[off+n : off+n+8]),
			CreatedByCoinbase: raw[off+n+8] == 1,
		},
	}
	return out, canonicalUTXORoutingKey(out.Outpoint), ImageEntryValidV1, nil
}

func unavailableEntryErrorCause(c TxErrorCause) bool {
	return c == TxErrorCauseNativeSuiteSetUnavailable ||
		c == TxErrorCauseSimplicityDeploymentUnavailable ||
		c == TxErrorCauseSimplicityDeploymentEvidenceInvalid
}

func checkImageSpendableWithRotation(entry UTXOImageEntry, rotation RotationProvider) (ImageEntryRejectKindV1, error) {
	if entry.Entry.CovenantType == COV_TYPE_P2PK {
		if !allImageChecks(entry.Entry.Value > 0, len(entry.Entry.CovenantData) == MAX_P2PK_COVENANT_DATA) {
			return ImageEntryRejectSemanticsV1, errImageEntrySemantics
		}
	} else if _, _, err := parseCoreSimplicityCovenantData(entry.Entry.Value, entry.Entry.CovenantData); err != nil {
		return ImageEntryRejectSemanticsV1, err
	}
	if !imageRotationPresent(rotation) {
		return ImageEntryRejectUnavailableContextV1, errImageEntryUnavailableContext
	}
	return ImageEntryValidV1, nil
}

func checkSpendableImageCovenant(entry UTXOImageEntry, rotation RotationProvider) (ImageEntryRejectKindV1, error) {
	switch entry.Entry.CovenantType {
	case COV_TYPE_P2PK, COV_TYPE_CORE_SIMPLICITY:
		return checkImageSpendableWithRotation(entry, rotation)
	case COV_TYPE_VAULT:
		if entry.Entry.CreatedByCoinbase {
			return ImageEntryRejectSemanticsV1, errImageEntrySemantics
		}
	case COV_TYPE_MULTISIG, COV_TYPE_HTLC:
	default:
		return ImageEntryRejectSemanticsV1, errImageEntrySemantics
	}
	return ImageEntryValidV1, nil
}

func checkImageEntryPreconditions(entry UTXOImageEntry, baseHeight uint64) (ImageEntryRejectKindV1, error) {
	if len(entry.Entry.CovenantData) > MAX_COVENANT_DATA_PER_OUTPUT {
		return ImageEntryRejectEncodingV1, errImageEntryEncoding
	}
	if baseHeight > math.MaxUint32 {
		return ImageEntryRejectUnavailableContextV1, errImageSupplyHeightDomain
	}
	if entry.Entry.CreationHeight > baseHeight || len(entry.Entry.CovenantData) == MAX_COVENANT_DATA_PER_OUTPUT {
		return ImageEntryRejectSemanticsV1, errImageEntrySemantics
	}
	return ImageEntryValidV1, nil
}

// ValidateImageEntrySemanticsV1 enforces original creation-height spendable covenant rules up to baseHeight without tip-suite or maturity filters.
// It distinguishes scalar length refusals, proved semantic impossibilities, and unavailable historical context without nil-rotation substitution.
func ValidateImageEntrySemanticsV1(entry UTXOImageEntry, baseHeight uint64, chainID [32]byte, rotation RotationProvider) (ImageEntryRejectKindV1, error) {
	if kind, err := checkImageEntryPreconditions(entry, baseHeight); err != nil {
		return kind, err
	}
	if kind, err := checkSpendableImageCovenant(entry, rotation); err != nil {
		return kind, err
	}
	out := TxOutput{Value: entry.Entry.Value, CovenantType: entry.Entry.CovenantType, CovenantData: entry.Entry.CovenantData}
	_, _, err := validateTxOutputCovenantGenesis(0x00, out, chainID, entry.Entry.CreationHeight, rotation, simplicityDeploymentFromRotation(rotation))
	if err == nil {
		return ImageEntryValidV1, nil
	}
	var txErr *TxError
	if errors.As(err, &txErr) && unavailableEntryErrorCause(txErr.Cause()) {
		return ImageEntryRejectUnavailableContextV1, err
	}
	return ImageEntryRejectSemanticsV1, err
}

// ValidateImageStateEntryBytesV1 decodes raw StateEntryBytes and validates original creation-height entry semantics under ValidateImageEntrySemanticsV1.
func ValidateImageStateEntryBytesV1(raw []byte, baseHeight uint64, chainID [32]byte, rotation RotationProvider) (UTXOImageEntry, ImageEntryRejectKindV1, error) {
	entry, _, kind, err := DecodeImageStateEntryBytes(raw)
	if err != nil {
		return UTXOImageEntry{}, kind, err
	}
	kind, err = ValidateImageEntrySemanticsV1(entry, baseHeight, chainID, rotation)
	if err != nil {
		return UTXOImageEntry{}, kind, err
	}
	return entry, ImageEntryValidV1, nil
}

// ImageTreeNodeDeltaV1 pairs one canonical rank-8 node identifier with its completed mdbx.TreeNodeV1 value.
type ImageTreeNodeDeltaV1 struct {
	ID   mdbx.TreeNodeIDV1
	Node mdbx.TreeNodeV1
}

// ImageFrontierV1 streams routing-key-ordered StateEntryBytes in O(<=288) branch stack memory, producing canonical rank-8 node deltas and Root(U_b).
// ImageFrontierV1 is pointer-owned and must not be copied by value after first use; snapshot via State and RestoreImageFrontierV1.
type ImageFrontierV1 struct {
	hasEntry     bool
	finalized    bool
	entryCount   uint64
	logicalBytes uint64
	lastKey      [36]byte
	leafDigest   [32]byte
	levels       []ImageFrontierLevelV1
}

// NewImageFrontierV1 constructs an empty streaming canonical UTXO tree frontier.
func NewImageFrontierV1() *ImageFrontierV1 { return &ImageFrontierV1{} }

func cloneFrontierLevels(levels []ImageFrontierLevelV1) []ImageFrontierLevelV1 {
	if len(levels) == 0 {
		return nil
	}
	return append([]ImageFrontierLevelV1(nil), levels...)
}

func cloneTreeChild(c mdbx.TreeChildV1) *mdbx.TreeChildV1 { return &c }

// RestoreImageFrontierV1 reconstructs a streaming frontier from checkpoint state after verifying count, size, ordering, prefix, and depth invariants.
func RestoreImageFrontierV1(entryCount, logicalBytes uint64, lastKey *[36]byte, state ImageFrontierStateV1) (*ImageFrontierV1, error) {
	if !validImageFrontierState(entryCount, logicalBytes, lastKey, state) {
		return nil, errImageFrontierInvalid
	}
	if entryCount == 0 {
		return NewImageFrontierV1(), nil
	}
	return &ImageFrontierV1{hasEntry: true, entryCount: entryCount, logicalBytes: logicalBytes, lastKey: *lastKey, leafDigest: state.LeafDigest, levels: cloneFrontierLevels(state.Levels)}, nil
}

// Count returns the number of streamed entries currently admitted to f.
func (f *ImageFrontierV1) Count() uint64 {
	if f == nil {
		return 0
	}
	return f.entryCount
}

// Bytes returns the exact sum of StateEntryBytes lengths streamed into f.
func (f *ImageFrontierV1) Bytes() uint64 {
	if f == nil {
		return 0
	}
	return f.logicalBytes
}

// LastKey returns the latest admitted 36-byte routing key and true, or zero and false when f is empty or nil.
func (f *ImageFrontierV1) LastKey() ([36]byte, bool) {
	if f == nil || !f.hasEntry {
		return [36]byte{}, false
	}
	return f.lastKey, true
}

// State returns a deep-copied ImageFrontierStateV1 snapshot suitable for durable checkpoint serialization.
func (f *ImageFrontierV1) State() ImageFrontierStateV1 {
	if f == nil || !f.hasEntry {
		return ImageFrontierStateV1{}
	}
	return ImageFrontierStateV1{LeafDigest: f.leafDigest, Levels: cloneFrontierLevels(f.levels)}
}

func leafDigestFromStateEntryBytes(raw []byte) [32]byte {
	h := sha3.New256()
	_, _ = h.Write([]byte(canonicalUTXOLeafDomain))
	_, _ = h.Write(raw)
	var digest [32]byte
	h.Sum(digest[:0])
	return digest
}

func popFrontierBranches(levels []ImageFrontierLevelV1, lastKey [36]byte, right mdbx.TreeChildV1, minDepth int) ([]ImageFrontierLevelV1, []ImageTreeNodeDeltaV1, mdbx.TreeChildV1) {
	var deltas []ImageTreeNodeDeltaV1
	for len(levels) > 0 && int(levels[len(levels)-1].Depth) > minDepth {
		top := levels[len(levels)-1]
		levels = levels[:len(levels)-1]
		branchID := mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1, Depth: top.Depth, Prefix: imageMaskPrefix(lastKey, top.Depth)}
		branchNode := mdbx.TreeNodeV1{Zero: cloneTreeChild(top.Zero), One: cloneTreeChild(right)}
		deltas = append(deltas, ImageTreeNodeDeltaV1{ID: branchID, Node: branchNode})
		right = mdbx.TreeChildV1{ID: branchID, Digest: canonicalUTXOBranchHash(top.Depth, lastKey, top.Zero.Digest, right.Digest)}
	}
	return levels, deltas, right
}

func (f *ImageFrontierV1) validatePushEntry(raw []byte) ([36]byte, error) {
	if f == nil || f.finalized {
		return [36]byte{}, errImageFrontierFinalized
	}
	_, key, _, err := DecodeImageStateEntryBytes(raw)
	if err != nil {
		return [36]byte{}, err
	}
	entryLen := uint64(len(raw))
	if f.logicalBytes >= logicalStateValidTotalLimit || entryLen >= logicalStateValidTotalLimit-f.logicalBytes {
		return [36]byte{}, errImageFrontierInvalid
	}
	if f.hasEntry && bytes.Compare(key[:], f.lastKey[:]) <= 0 {
		return [36]byte{}, errImageFrontierOrder
	}
	return key, nil
}

// PushStateEntryBytes validates one StateEntryBytes record in strictly ascending routing-key order and emits finalized canonical node deltas in zero-first postorder TreeNodeKey order.
func (f *ImageFrontierV1) PushStateEntryBytes(raw []byte) ([]ImageTreeNodeDeltaV1, error) {
	key, err := f.validatePushEntry(raw)
	if err != nil {
		return nil, err
	}
	entryLen, leafDigest := uint64(len(raw)), leafDigestFromStateEntryBytes(raw)
	leafDelta := ImageTreeNodeDeltaV1{ID: mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: key}, Node: mdbx.TreeNodeV1{LeafDigest: leafDigest}}
	if !f.hasEntry {
		f.hasEntry, f.entryCount, f.logicalBytes, f.lastKey, f.leafDigest = true, 1, entryLen, key, leafDigest
		return []ImageTreeNodeDeltaV1{leafDelta}, nil
	}
	split := canonicalUTXOFirstDifferingBit(f.lastKey, key)
	prevLeaf := mdbx.TreeChildV1{ID: mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: f.lastKey}, Digest: f.leafDigest}
	levels, branchDeltas, zeroChild := popFrontierBranches(f.levels, f.lastKey, prevLeaf, int(split))
	f.levels = append(levels, ImageFrontierLevelV1{Depth: split, Zero: zeroChild})
	f.entryCount++
	f.logicalBytes += entryLen
	f.lastKey, f.leafDigest = key, leafDigest
	return append(branchDeltas, leafDelta), nil
}

func foldRightEdgeStep(li, ri *int, f *ImageFrontierV1, rightEdge []UTXOImageEdge, cur [32]byte) [32]byte {
	if *ri < 0 || (*li >= 0 && f.levels[*li].Depth > rightEdge[*ri].Depth) {
		lvl := f.levels[*li]
		*li--
		return canonicalUTXOBranchHash(lvl.Depth, f.lastKey, lvl.Zero.Digest, cur)
	}
	edge := rightEdge[*ri]
	*ri--
	return canonicalUTXOBranchHash(edge.Depth, f.lastKey, cur, edge.Hash)
}

// RootWithRightEdge reconstructs the full tree root from the streamed prefix frontier and a verified partial RightEdge without mutating f.
func (f *ImageFrontierV1) RootWithRightEdge(rightEdge []UTXOImageEdge) ([32]byte, error) {
	if f == nil {
		return [32]byte{}, errImageFrontierInvalid
	}
	if !f.hasEntry {
		if len(rightEdge) != 0 {
			return [32]byte{}, errImageFrontierInvalid
		}
		return sha3.Sum256([]byte(canonicalUTXOEmptyDomain)), nil
	}
	if !allImageChecks(!f.finalized || len(rightEdge) == 0, validImageRightEdgeSlice(f.lastKey, rightEdge)) {
		return [32]byte{}, errImageFrontierInvalid
	}
	cur := f.leafDigest
	li, ri := len(f.levels)-1, len(rightEdge)-1
	for li >= 0 || ri >= 0 {
		cur = foldRightEdgeStep(&li, &ri, f, rightEdge, cur)
	}
	return cur, nil
}

func computeFrontierFinalize(f *ImageFrontierV1) ([32]byte, []ImageTreeNodeDeltaV1) {
	if !f.hasEntry {
		return sha3.Sum256([]byte(canonicalUTXOEmptyDomain)), nil
	}
	leaf := mdbx.TreeChildV1{ID: mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: f.lastKey}, Digest: f.leafDigest}
	_, deltas, top := popFrontierBranches(cloneFrontierLevels(f.levels), f.lastKey, leaf, -1)
	return top.Digest, deltas
}

// Finalize completes any remaining branch levels along the right spine and returns the exact Root(U_b) and final branch deltas.
func (f *ImageFrontierV1) Finalize() ([32]byte, []ImageTreeNodeDeltaV1, error) {
	if f == nil || f.finalized {
		return [32]byte{}, nil, errImageFrontierFinalized
	}
	root, deltas := computeFrontierFinalize(f)
	f.finalized = true
	return root, deltas, nil
}

// FinalizeExpected finalizes f only if the final Root(U_b), EntryCount, and LogicalBytes match the caller's frozen expectations.
func (f *ImageFrontierV1) FinalizeExpected(expectedRoot [32]byte, expectedCount, expectedBytes uint64) ([]ImageTreeNodeDeltaV1, error) {
	if f == nil || f.finalized {
		return nil, errImageFrontierFinalized
	}
	if f.entryCount != expectedCount || f.logicalBytes != expectedBytes {
		return nil, errImageFrontierInvalid
	}
	root, deltas := computeFrontierFinalize(f)
	if root != expectedRoot {
		return nil, errImageFrontierInvalid
	}
	f.finalized = true
	return deltas, nil
}
