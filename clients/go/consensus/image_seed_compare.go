package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	imageSeedUTXOKeyLen    = 44
	imageSeedRoutingKeyLen = 36
	imageSeedMaxValueLen   = int(maxLogicalStateEntryBytes) - imageSeedRoutingKeyLen
)

// ImageSeedRowPullV1 pulls the next persisted row in unsigned key order.
// A non-nil err takes precedence and any returned row is ignored; ok=false
// with err=nil signals stream exhaustion; ok=true yields one row, including
// a row with an empty key or value.
type ImageSeedRowPullV1 func() (key, value []byte, ok bool, err error)

// ImageSeedRoleV1 identifies one persisted IMAGE seed role.
type ImageSeedRoleV1 uint8

const (
	// ImageSeedRoleCurrentV1 identifies the CURRENT persisted seed role.
	ImageSeedRoleCurrentV1 ImageSeedRoleV1 = 1
	// ImageSeedRoleLagV1 identifies the LAG persisted seed role.
	ImageSeedRoleLagV1 ImageSeedRoleV1 = 2
)

// ImageSeedMismatchKindV1 classifies the first discrepancy observed between a
// persisted seed role and its independently derived canonical tree
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageSeedMismatchKindV1 uint8

const (
	// ImageSeedMismatchEntryMalformedV1 marks a persisted UTXO row whose key width, generation prefix, or value encoding is invalid, or whose frontier push fails other than on routing-key order.
	ImageSeedMismatchEntryMalformedV1 ImageSeedMismatchKindV1 = iota + 1
	// ImageSeedMismatchEntryOrderV1 marks a persisted UTXO row whose routing key does not strictly exceed the previous entry's routing key.
	ImageSeedMismatchEntryOrderV1
	// ImageSeedMismatchNodeMissingV1 marks an expected canonical tree node absent from the persisted node stream.
	ImageSeedMismatchNodeMissingV1
	// ImageSeedMismatchNodeExtraV1 marks an unexpected persisted tree node key before an expected node or after the final canonical node.
	ImageSeedMismatchNodeExtraV1
	// ImageSeedMismatchNodeUnequalV1 marks a persisted tree node at the expected key whose raw value bytes differ from the canonical encoding.
	ImageSeedMismatchNodeUnequalV1
	// ImageSeedMismatchCountV1 marks a reconstructed entry count unequal to the expected count.
	ImageSeedMismatchCountV1
	// ImageSeedMismatchBytesV1 marks reconstructed logical entry bytes unequal to the expected byte total.
	ImageSeedMismatchBytesV1
	// ImageSeedMismatchRootV1 marks a reconstructed canonical UTXO root unequal to the expected root.
	ImageSeedMismatchRootV1
	// ImageSeedMismatchBindingV1 marks a persisted role binding root unequal to the expected root.
	ImageSeedMismatchBindingV1
)

// ImageSeedMismatchV1 records the role, kind, and fresh-copied key of the first
// persisted-seed discrepancy; Key is nil for count, bytes, root, and binding
// mismatches and non-nil (empty slice when zero-length) for row and node kinds.
type ImageSeedMismatchV1 struct {
	Role ImageSeedRoleV1
	Kind ImageSeedMismatchKindV1
	Key  []byte
}

// ImageSeedExpectedV1 holds the expected base UTXO root, entry count, and
// logical state bytes shared by both persisted seed roles
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageSeedExpectedV1 struct {
	UTXORoot     [32]byte
	EntryCount   uint64
	LogicalBytes uint64
}

// ImageSeedRoleInputV1 binds one persisted seed role's nonzero generation,
// persisted binding root, and caller-supplied entry and node pull functions.
// Callers supply non-nil PullEntry and PullNode functions.
type ImageSeedRoleInputV1 struct {
	Generation  uint64
	BindingRoot [32]byte
	PullEntry   ImageSeedRowPullV1
	PullNode    ImageSeedRowPullV1
}

// ErrImageSeedCompareDomainV1 reports an invalid role identifier, a zero role
// generation, or equal CURRENT and LAG generations before any pull occurs.
var ErrImageSeedCompareDomainV1 = errors.New("invalid IMAGE seed comparison domain")

// CompareImageSeedRoleV1 streams one persisted seed role's UTXO rows and rank-8 tree-node rows in fixed pull order against the canonical tree independently derived from the entries (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8; RUBIN_CONSENSUS_STATE_MACHINE.md Sections 2.5 and 2.6).
// Domain validation: before any pull call, rejects role outside {ImageSeedRoleCurrentV1, ImageSeedRoleLagV1} or input.Generation == 0 with (nil, ErrImageSeedCompareDomainV1); callers supply non-nil input.PullEntry and input.PullNode.
// Entry pull loop: repeatedly calls input.PullEntry; any non-nil pull error returns (nil, err) immediately, unwrapped, ignoring any returned key, value, and ok, and ok == false with err == nil ends the entry stream.
// Per-entry validation and push order (ok == true): checks raw key length 44, then big-endian key[:8] == input.Generation, then len(value) <= 65560 (65,596-byte maximum StateEntryBytes width minus the 36-byte outpoint prefix), returning ImageSeedMismatchEntryMalformedV1 with a fresh copy of key on failure; otherwise encodes key[8:40] || u32le(big-endian key[40:44]) || value and calls ImageFrontierV1.PushStateEntryBytes (checking DecodeImageStateEntryBytes and the cumulative logical-byte bound before routing-key order), mapping non-ascending routing keys to ImageSeedMismatchEntryOrderV1 and any other push refusal to ImageSeedMismatchEntryMalformedV1, each with a fresh copy of key.
// Per-delta node pull and comparison: for each canonical rank-8 delta (ImageTreeNodeDeltaV1) emitted by ImageFrontierV1.PushStateEntryBytes in ascending mdbx.TreeNodeKey order, calls input.PullNode once; a non-nil pull error returns (nil, err) unwrapped, ignoring any returned row, ok == false returns ImageSeedMismatchNodeMissingV1 at expected mdbx.TreeNodeKey(input.Generation, delta.ID), and otherwise unsigned lexicographic bytes.Compare over full raw keys returns ImageSeedMismatchNodeExtraV1 (fresh-copied pulled key) when pulled < expected, ImageSeedMismatchNodeMissingV1 (expected key) when pulled > expected, or ImageSeedMismatchNodeUnequalV1 (expected key) when keys match and raw value bytes differ in content or length from delta.Node.Encode(delta.ID), and continues when both key and value match; persisted nodes are never decoded, stored digests are never treated as expected values, and no pulled node row is retained across deltas.
// Finalization and trailing node check: once input.PullEntry returns ok == false with err == nil, calls ImageFrontierV1.Finalize (never ImageFrontierV1.FinalizeExpected) and compares every remaining right-spine delta against input.PullNode by the same per-delta rules, then performs one trailing input.PullNode call where a non-nil error returns (nil, err) unwrapped, ignoring any returned row, and ok == true returns ImageSeedMismatchNodeExtraV1 with a fresh copy of the pulled key.
// Scalar checks (in exact order): compares reconstructed entry count against expected.EntryCount (ImageSeedMismatchCountV1), reconstructed logical bytes against expected.LogicalBytes (ImageSeedMismatchBytesV1), reconstructed root against expected.UTXORoot (ImageSeedMismatchRootV1), and persisted input.BindingRoot against expected.UTXORoot (ImageSeedMismatchBindingV1), each with Key == nil.
// Result, stop, and aliasing: stops pulling at the first mismatch or pull error, returns at most one non-nil result and (nil, nil) on accept, returns pull errors unwrapped, defines no diagnostic token, never mutates pulled slices or their backing arrays, retains no pulled slice past the next call of either pull function or past return, and returns mismatch keys as fresh copies (non-nil, empty slice when zero-length, for entry and node mismatches; nil for scalar mismatches).
func CompareImageSeedRoleV1(role ImageSeedRoleV1, input ImageSeedRoleInputV1, expected ImageSeedExpectedV1) (*ImageSeedMismatchV1, error) {
	if (role != ImageSeedRoleCurrentV1 && role != ImageSeedRoleLagV1) || input.Generation == 0 {
		return nil, ErrImageSeedCompareDomainV1
	}
	return compareImageSeedRole(role, input, expected)
}

// CompareImageSeedPairV1 compares the persisted CURRENT and LAG seed roles against one shared expected base state (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8; RUBIN_CONSENSUS_STATE_MACHINE.md Section 2.6).
// Domain validation: before any pull of either role, rejects current.Generation == 0, lag.Generation == 0, or current.Generation == lag.Generation with (nil, ErrImageSeedCompareDomainV1); callers supply non-nil pull functions in both inputs.
// Role order and stop rule: compares ImageSeedRoleCurrentV1 with current against expected using the full pull, validation, node-comparison, finalization, trailing-pull, and scalar-check order of CompareImageSeedRoleV1, then compares ImageSeedRoleLagV1 with lag against the same expected.
// Stops on the first mismatch or unwrapped pull error, makes zero lag pulls after any current mismatch or pull error, returns at most one non-nil result, and returns (nil, nil) only when both roles accept.
func CompareImageSeedPairV1(current, lag ImageSeedRoleInputV1, expected ImageSeedExpectedV1) (*ImageSeedMismatchV1, error) {
	if current.Generation == 0 || lag.Generation == 0 || current.Generation == lag.Generation {
		return nil, ErrImageSeedCompareDomainV1
	}
	mismatch, err := compareImageSeedRole(ImageSeedRoleCurrentV1, current, expected)
	if err != nil || mismatch != nil {
		return mismatch, err
	}
	return compareImageSeedRole(ImageSeedRoleLagV1, lag, expected)
}

type imageSeedRoleCheck struct {
	role       ImageSeedRoleV1
	generation uint64
	pullEntry  ImageSeedRowPullV1
	pullNode   ImageSeedRowPullV1
	frontier   *ImageFrontierV1
	entryBuf   [maxLogicalStateEntryBytes]byte
	mismatch   *ImageSeedMismatchV1
}

func cloneImageSeedKey(key []byte) []byte {
	out := make([]byte, len(key))
	copy(out, key)
	return out
}

func compareImageSeedRole(role ImageSeedRoleV1, input ImageSeedRoleInputV1, expected ImageSeedExpectedV1) (*ImageSeedMismatchV1, error) {
	c := imageSeedRoleCheck{
		role:       role,
		generation: input.Generation,
		pullEntry:  input.PullEntry,
		pullNode:   input.PullNode,
		frontier:   NewImageFrontierV1(),
	}
	if err := c.streamEntries(); err != nil || c.mismatch != nil {
		return c.mismatch, err
	}
	root, finalDeltas, _ := c.frontier.Finalize()
	if err := c.matchDeltas(finalDeltas); err != nil || c.mismatch != nil {
		return c.mismatch, err
	}
	if err := c.checkTrailingNode(); err != nil || c.mismatch != nil {
		return c.mismatch, err
	}
	return c.checkScalars(input.BindingRoot, root, expected), nil
}

func (c *imageSeedRoleCheck) streamEntries() error {
	for {
		key, value, ok, err := c.pullEntry()
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
		if err := c.consumeEntry(key, value); err != nil || c.mismatch != nil {
			return err
		}
	}
}

func (c *imageSeedRoleCheck) consumeEntry(key, value []byte) error {
	if len(key) != imageSeedUTXOKeyLen || binary.BigEndian.Uint64(key[:8]) != c.generation {
		c.mismatch = &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchEntryMalformedV1, Key: cloneImageSeedKey(key)}
		return nil
	}
	if len(value) > imageSeedMaxValueLen {
		c.mismatch = &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchEntryMalformedV1, Key: cloneImageSeedKey(key)}
		return nil
	}
	copy(c.entryBuf[:32], key[8:40])
	binary.LittleEndian.PutUint32(c.entryBuf[32:36], binary.BigEndian.Uint32(key[40:44]))
	copy(c.entryBuf[36:], value)
	deltas, err := c.frontier.PushStateEntryBytes(c.entryBuf[:imageSeedRoutingKeyLen+len(value)])
	if err != nil {
		kind := ImageSeedMismatchEntryMalformedV1
		if errors.Is(err, errImageFrontierOrder) {
			kind = ImageSeedMismatchEntryOrderV1
		}
		c.mismatch = &ImageSeedMismatchV1{Role: c.role, Kind: kind, Key: cloneImageSeedKey(key)}
		return nil
	}
	return c.matchDeltas(deltas)
}

func (c *imageSeedRoleCheck) matchDeltas(deltas []ImageTreeNodeDeltaV1) error {
	for _, delta := range deltas {
		if err := c.matchDelta(delta); err != nil || c.mismatch != nil {
			return err
		}
	}
	return nil
}

func (c *imageSeedRoleCheck) matchDelta(delta ImageTreeNodeDeltaV1) error {
	gotKey, gotVal, ok, err := c.pullNode()
	if err != nil {
		return err
	}
	wantKey, _ := mdbx.TreeNodeKey(c.generation, delta.ID)
	if !ok {
		c.mismatch = &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchNodeMissingV1, Key: wantKey}
		return nil
	}
	cmp := bytes.Compare(gotKey, wantKey)
	if cmp < 0 {
		c.mismatch = &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchNodeExtraV1, Key: cloneImageSeedKey(gotKey)}
		return nil
	}
	if cmp > 0 {
		c.mismatch = &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchNodeMissingV1, Key: wantKey}
		return nil
	}
	wantVal, _ := delta.Node.Encode(delta.ID)
	if !bytes.Equal(gotVal, wantVal) {
		c.mismatch = &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchNodeUnequalV1, Key: wantKey}
	}
	return nil
}

func (c *imageSeedRoleCheck) checkTrailingNode() error {
	gotKey, _, ok, err := c.pullNode()
	if err != nil {
		return err
	}
	if ok {
		c.mismatch = &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchNodeExtraV1, Key: cloneImageSeedKey(gotKey)}
	}
	return nil
}

func (c *imageSeedRoleCheck) checkScalars(bindingRoot, root [32]byte, expected ImageSeedExpectedV1) *ImageSeedMismatchV1 {
	if c.frontier.Count() != expected.EntryCount {
		return &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchCountV1}
	}
	if c.frontier.Bytes() != expected.LogicalBytes {
		return &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchBytesV1}
	}
	if root != expected.UTXORoot {
		return &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchRootV1}
	}
	if bindingRoot != expected.UTXORoot {
		return &ImageSeedMismatchV1{Role: c.role, Kind: ImageSeedMismatchBindingV1}
	}
	return nil
}
