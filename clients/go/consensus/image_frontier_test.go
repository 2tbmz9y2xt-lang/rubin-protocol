package consensus

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// imageFrontierTestProjection builds the canonical StateEntryBytes projection of an entry.
func imageFrontierTestProjection(op Outpoint, entry UtxoEntry) []byte {
	return logicalStateEntryBytes(op, entry)
}

// imageFrontierTestEntry builds a deterministic entry template.
func imageFrontierTestEntry(tag byte) UtxoEntry {
	return UtxoEntry{CovenantData: []byte{tag, 0xff}, Value: uint64(tag) + 1, CreationHeight: 15120, CovenantType: 0x0100}
}

// imageFrontierTestOp builds an outpoint whose routing key equals key.
func imageFrontierTestOp(key [36]byte) Outpoint {
	var op Outpoint
	copy(op.Txid[:], key[:32])
	op.Vout = binary.BigEndian.Uint32(key[32:])
	return op
}

// imageFrontierTestHex decodes a 36-byte routing key.
func imageFrontierTestHex(t *testing.T, s string) [36]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 36 {
		t.Fatalf("bad 36-byte hex %q", s)
	}
	var out [36]byte
	copy(out[:], b)
	return out
}

// imageFrontierTestRun feeds projections one at a time, collects deltas, and
// finalizes; the unfinished branch stack stays at most 288 levels.
func imageFrontierTestRun(t *testing.T, projections [][]byte) ([32]byte, []ImageFrontierNodeV1) {
	t.Helper()
	f := NewImageFrontierV1()
	var nodes []ImageFrontierNodeV1
	for _, p := range projections {
		got, err := f.Feed(p)
		if err != nil {
			t.Fatalf("feed: %v", err)
		}
		nodes = append(nodes, got...)
		if len(f.stack) > 288 {
			t.Fatalf("unfinished branch levels %d above 288", len(f.stack))
		}
	}
	root, rest, err := f.Finalize()
	if err != nil {
		t.Fatalf("finalize: %v", err)
	}
	return root, append(nodes, rest...)
}

// imageFrontierTestAssertDeltas asserts the delta count for n entries, unique
// rank-8 identities, and Encode plus ValidateTreeRow acceptance per delta.
func imageFrontierTestAssertDeltas(t *testing.T, nodes []ImageFrontierNodeV1, n int) {
	t.Helper()
	want := 0
	if n == 1 {
		want = 1
	} else if n > 1 {
		want = 2*n - 1
	}
	if len(nodes) != want {
		t.Fatalf("node deltas %d, want %d for %d entries", len(nodes), want, n)
	}
	seen := make(map[string]bool, want)
	for _, node := range nodes {
		key, err := mdbx.TreeNodeKey(1, node.ID)
		if err != nil {
			t.Fatalf("tree node key: %v", err)
		}
		value, err := node.Node.Encode(node.ID)
		if err != nil {
			t.Fatalf("encode node: %v", err)
		}
		if err := mdbx.ValidateTreeRow(mdbx.DBI{Name: "tree-node-v1", Rank: 8}, key, value); err != nil {
			t.Fatalf("validate tree row: %v", err)
		}
		if seen[string(key)] {
			t.Fatalf("duplicate node key %x", key)
		}
		seen[string(key)] = true
	}
}

// imageFrontierTestChunkedRun feeds projections one at a time, checkpointing
// and resuming between consecutive feeds, and finalizes the last resumed frontier.
func imageFrontierTestChunkedRun(t *testing.T, projections [][]byte) ([32]byte, []ImageFrontierNodeV1) {
	t.Helper()
	f := NewImageFrontierV1()
	var nodes []ImageFrontierNodeV1
	for _, p := range projections {
		got, err := f.Feed(p)
		if err != nil {
			t.Fatalf("feed: %v", err)
		}
		nodes = append(nodes, got...)
		cp, err := f.Checkpoint()
		if err != nil {
			t.Fatalf("checkpoint: %v", err)
		}
		f, err = ResumeImageFrontierV1(cp)
		if err != nil {
			t.Fatalf("resume: %v", err)
		}
	}
	root, rest, err := f.Finalize()
	if err != nil {
		t.Fatalf("finalize: %v", err)
	}
	return root, append(nodes, rest...)
}

// imageFrontierTestCheckpoint feeds projections one at a time and returns the
// checkpoint bytes after the last projection.
func imageFrontierTestCheckpoint(t *testing.T, projections ...[]byte) []byte {
	t.Helper()
	f := NewImageFrontierV1()
	for _, p := range projections {
		if _, err := f.Feed(p); err != nil {
			t.Fatalf("feed: %v", err)
		}
	}
	b, err := f.Checkpoint()
	if err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	return b
}

func TestImageFrontierSuccessorCarryLaw(t *testing.T) {
	for _, tc := range []struct {
		name      string
		key, want string
		ok        bool
	}{
		{"VoutIncrementStaysInTxid", strings.Repeat("00", 32) + "000000ff", strings.Repeat("00", 32) + "00000100", true},
		{"CarryCrossesVoutIntoTxid", strings.Repeat("00", 31) + "00" + "ffffffff", strings.Repeat("00", 31) + "01" + "00000000", true},
		{"TerminalKeyHasNoSuccessor", strings.Repeat("ff", 36), strings.Repeat("00", 36), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := imageFrontierTestHex(t, tc.key)
			before := key
			got, ok := UTXOImageSuccessor(key)
			want := imageFrontierTestHex(t, tc.want)
			if got != want || ok != tc.ok || key != before {
				t.Fatalf("successor of %x: got %x ok=%v, want %x ok=%v", tc.key, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestImageFrontierVoutBigEndianOrdering(t *testing.T) {
	var txid [32]byte
	for i := range txid {
		txid[i] = byte(i)
	}
	op255 := Outpoint{Txid: txid, Vout: 255}
	op256 := Outpoint{Txid: txid, Vout: 256}
	k255, k256 := canonicalUTXORoutingKey(op255), canonicalUTXORoutingKey(op256)
	if succ, ok := UTXOImageSuccessor(k255); !ok || succ != k256 {
		t.Fatalf("successor of vout 255: %x ok=%v, want %x", succ, ok, k256)
	}
	e255, e256 := imageFrontierTestEntry(1), imageFrontierTestEntry(2)
	root, nodes := imageFrontierTestRun(t, [][]byte{
		imageFrontierTestProjection(op255, e255),
		imageFrontierTestProjection(op256, e256),
	})
	imageFrontierTestAssertDeltas(t, nodes, 2)
	if want := canonicalUTXORoot(map[Outpoint]UtxoEntry{op255: e255, op256: e256}); root != want {
		t.Fatalf("root %x, want %x", root, want)
	}
	branch := nodes[2]
	if branch.ID.Kind != mdbx.TreeNodeBranchV1 || branch.ID.Depth != 279 {
		t.Fatalf("branch id kind=%v depth=%d, want branch depth 279", branch.ID.Kind, branch.ID.Depth)
	}
	if branch.Node.Zero.ID.RoutingKey != k255 || branch.Node.One.ID.RoutingKey != k256 {
		t.Fatalf("branch children %x/%x, want %x/%x", branch.Node.Zero.ID.RoutingKey, branch.Node.One.ID.RoutingKey, k255, k256)
	}
	f := NewImageFrontierV1()
	if _, err := f.Feed(imageFrontierTestProjection(op256, e256)); err != nil {
		t.Fatalf("first feed: %v", err)
	}
	if _, err := f.Feed(imageFrontierTestProjection(op255, e255)); !errors.Is(err, errImageFrontierOrder) {
		t.Fatalf("reversed feed: %v", err)
	}
	if _, err := f.Feed(imageFrontierTestProjection(op255, e255)); !errors.Is(err, errImageFrontierClosed) {
		t.Fatalf("feed after refusal: %v", err)
	}
}

func TestImageFrontierCanonicalDeltasAndRoot(t *testing.T) {
	var prefix [35]byte
	for i := range prefix {
		prefix[i] = 0x55
	}
	deep := [3][36]byte{{}, {}}
	for i := range deep {
		copy(deep[i][:35], prefix[:])
		deep[i][35] = []byte{0x00, 0x40, 0x80}[i]
	}
	maxWidth := UtxoEntry{CovenantData: bytes.Repeat([]byte{0xab}, 65536), Value: 1, CreationHeight: 15120, CovenantType: 0x0100}
	var wideOp Outpoint
	wideOp.Vout = 7
	cases := []struct {
		name    string
		entries map[Outpoint]UtxoEntry
	}{
		{"Empty", map[Outpoint]UtxoEntry{}},
		{"Singleton", map[Outpoint]UtxoEntry{{}: imageFrontierTestEntry(1)}},
		{"Pair", map[Outpoint]UtxoEntry{{Txid: [32]byte{1}}: imageFrontierTestEntry(2), {Txid: [32]byte{2}}: imageFrontierTestEntry(3)}},
		{"DeepPrefixShared", map[Outpoint]UtxoEntry{imageFrontierTestOp(deep[0]): imageFrontierTestEntry(4), imageFrontierTestOp(deep[1]): imageFrontierTestEntry(5), imageFrontierTestOp(deep[2]): imageFrontierTestEntry(6)}},
		{"ContainerMaxWidth", map[Outpoint]UtxoEntry{wideOp: maxWidth, {Txid: [32]byte{9}, Vout: 8}: imageFrontierTestEntry(7)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "ContainerMaxWidth" {
				if got := len(imageFrontierTestProjection(wideOp, maxWidth)); got != int(maxLogicalStateEntryBytes) {
					t.Fatalf("serialized width %d, want %d", got, int(maxLogicalStateEntryBytes))
				}
			}
			ordered := make([]Outpoint, 0, len(tc.entries))
			for op := range tc.entries {
				ordered = append(ordered, op)
			}
			sort.Slice(ordered, func(i, j int) bool { return logicalOutpointLess(ordered[i], ordered[j]) })
			projections := make([][]byte, 0, len(ordered))
			for _, op := range ordered {
				projections = append(projections, imageFrontierTestProjection(op, tc.entries[op]))
			}
			root, nodes := imageFrontierTestRun(t, projections)
			imageFrontierTestAssertDeltas(t, nodes, len(tc.entries))
			if want := canonicalUTXORoot(tc.entries); root != want {
				t.Fatalf("root %x, want %x", root, want)
			}
		})
	}
}

func TestImageFrontierChunkedResume(t *testing.T) {
	entries := map[Outpoint]UtxoEntry{}
	for i := 0; i < 5; i++ {
		var op Outpoint
		op.Txid[0] = byte(i + 1)
		op.Vout = uint32(i)
		entries[op] = imageFrontierTestEntry(byte(i))
	}
	ordered := make([]Outpoint, 0, 5)
	for op := range entries {
		ordered = append(ordered, op)
	}
	sort.Slice(ordered, func(i, j int) bool { return logicalOutpointLess(ordered[i], ordered[j]) })
	projections := make([][]byte, 0, 5)
	for _, op := range ordered {
		projections = append(projections, imageFrontierTestProjection(op, entries[op]))
	}
	root, nodes := imageFrontierTestChunkedRun(t, projections)
	imageFrontierTestAssertDeltas(t, nodes, 5)
	if want := canonicalUTXORoot(entries); root != want {
		t.Fatalf("root %x, want %x", root, want)
	}
	cp, err := NewImageFrontierV1().Checkpoint()
	if err != nil {
		t.Fatalf("empty checkpoint: %v", err)
	}
	empty, err := ResumeImageFrontierV1(cp)
	if err != nil {
		t.Fatalf("empty resume: %v", err)
	}
	root, nodes, err = empty.Finalize()
	if err != nil || len(nodes) != 0 || root != canonicalUTXORoot(nil) {
		t.Fatalf("empty finalize: root %x nodes %d err %v", root, len(nodes), err)
	}
	// A stream starting at the minimum K keeps a zero first key on the root frame; resume admits it.
	var k0, k1, k2 [36]byte
	k1[0] = 0x80
	k2[0] = 0xC0
	e0, e1, e2 := imageFrontierTestEntry(1), imageFrontierTestEntry(2), imageFrontierTestEntry(3)
	zeroEntries := map[Outpoint]UtxoEntry{imageFrontierTestOp(k0): e0, imageFrontierTestOp(k1): e1, imageFrontierTestOp(k2): e2}
	f := NewImageFrontierV1()
	var zeroNodes []ImageFrontierNodeV1
	for _, op := range []Outpoint{imageFrontierTestOp(k0), imageFrontierTestOp(k1)} {
		got, err := f.Feed(imageFrontierTestProjection(op, zeroEntries[op]))
		if err != nil {
			t.Fatalf("zero first key feed: %v", err)
		}
		zeroNodes = append(zeroNodes, got...)
	}
	cp, err = f.Checkpoint()
	if err != nil {
		t.Fatalf("zero first key checkpoint: %v", err)
	}
	f, err = ResumeImageFrontierV1(cp)
	if err != nil {
		t.Fatalf("zero first key resume: %v", err)
	}
	got, err := f.Feed(imageFrontierTestProjection(imageFrontierTestOp(k2), e2))
	if err != nil {
		t.Fatalf("zero first key feed after resume: %v", err)
	}
	zeroNodes = append(zeroNodes, got...)
	root, rest, err := f.Finalize()
	if err != nil {
		t.Fatalf("zero first key finalize: %v", err)
	}
	zeroNodes = append(zeroNodes, rest...)
	imageFrontierTestAssertDeltas(t, zeroNodes, 3)
	if want := canonicalUTXORoot(zeroEntries); root != want {
		t.Fatalf("zero first key root %x, want %x", root, want)
	}
}

func TestImageFrontierOrderAndShapeRejections(t *testing.T) {
	p1 := imageFrontierTestProjection(Outpoint{Txid: [32]byte{1}}, imageFrontierTestEntry(1))
	p2 := imageFrontierTestProjection(Outpoint{Txid: [32]byte{2}}, imageFrontierTestEntry(2))
	p3 := imageFrontierTestProjection(Outpoint{Txid: [32]byte{3}}, imageFrontierTestEntry(3))
	t.Run("DuplicateKey", func(t *testing.T) {
		f := NewImageFrontierV1()
		if _, err := f.Feed(p1); err != nil {
			t.Fatalf("first feed: %v", err)
		}
		if _, err := f.Feed(p1); !errors.Is(err, errImageFrontierOrder) {
			t.Fatalf("duplicate feed: %v", err)
		}
		if _, _, err := f.Finalize(); !errors.Is(err, errImageFrontierClosed) {
			t.Fatalf("finalize after refusal: %v", err)
		}
		if _, err := f.Checkpoint(); !errors.Is(err, errImageFrontierClosed) {
			t.Fatalf("checkpoint after refusal: %v", err)
		}
	})
	t.Run("DecreasingKey", func(t *testing.T) {
		f := NewImageFrontierV1()
		if _, err := f.Feed(p2); err != nil {
			t.Fatalf("first feed: %v", err)
		}
		if _, err := f.Feed(p1); !errors.Is(err, errImageFrontierOrder) {
			t.Fatalf("decreasing feed: %v", err)
		}
	})
	t.Run("ShortProjection", func(t *testing.T) {
		f := NewImageFrontierV1()
		if _, err := f.Feed(bytes.Repeat([]byte{0}, int(minLogicalStateEntryBytes)-1)); !errors.Is(err, errImageFrontierProjection) {
			t.Fatalf("short projection: %v", err)
		}
	})
	t.Run("LongProjection", func(t *testing.T) {
		f := NewImageFrontierV1()
		if _, err := f.Feed(bytes.Repeat([]byte{0}, int(maxLogicalStateEntryBytes)+1)); !errors.Is(err, errImageFrontierProjection) {
			t.Fatalf("long projection: %v", err)
		}
	})
	t.Run("FinalizeTwice", func(t *testing.T) {
		f := NewImageFrontierV1()
		if _, err := f.Feed(p1); err != nil {
			t.Fatalf("feed: %v", err)
		}
		if _, _, err := f.Finalize(); err != nil {
			t.Fatalf("finalize: %v", err)
		}
		if _, _, err := f.Finalize(); !errors.Is(err, errImageFrontierClosed) {
			t.Fatalf("second finalize: %v", err)
		}
	})
	t.Run("FeedAndCheckpointAfterFinalize", func(t *testing.T) {
		f := NewImageFrontierV1()
		if _, err := f.Feed(p1); err != nil {
			t.Fatalf("feed: %v", err)
		}
		if _, _, err := f.Finalize(); err != nil {
			t.Fatalf("finalize: %v", err)
		}
		if _, err := f.Feed(p2); !errors.Is(err, errImageFrontierClosed) {
			t.Fatalf("feed after finalize: %v", err)
		}
		if _, err := f.Checkpoint(); !errors.Is(err, errImageFrontierClosed) {
			t.Fatalf("checkpoint after finalize: %v", err)
		}
	})
	t.Run("FinalizeMismatch", func(t *testing.T) {
		// A resumed state whose delta count exceeds the 2N-1 geometry mismatches at finalize.
		f := NewImageFrontierV1()
		if _, err := f.Feed(p1); err != nil {
			t.Fatalf("feed: %v", err)
		}
		if _, err := f.Feed(p2); err != nil {
			t.Fatalf("feed: %v", err)
		}
		cp, err := f.Checkpoint()
		if err != nil {
			t.Fatalf("checkpoint: %v", err)
		}
		binary.BigEndian.PutUint64(cp[9:17], 3)
		f, err = ResumeImageFrontierV1(cp)
		if err != nil {
			t.Fatalf("resume: %v", err)
		}
		if _, err := f.Feed(p3); err != nil {
			t.Fatalf("feed: %v", err)
		}
		if _, _, err := f.Finalize(); !errors.Is(err, errImageFrontierFinalize) {
			t.Fatalf("mismatched finalize: %v", err)
		}
		if _, err := f.Feed(p3); !errors.Is(err, errImageFrontierClosed) {
			t.Fatalf("feed after mismatch: %v", err)
		}
	})
	t.Run("CheckpointAboveWireWidth", func(t *testing.T) {
		// The u16 wire field bounds the frame stack; a wider internal state is refused.
		f := &ImageFrontierV1{fedCount: 1, lastKey: [36]byte{1}, lastLeafDigest: [32]byte{2}}
		f.stack = make([]imageFrontierFrame, math.MaxUint16+1)
		if _, err := f.Checkpoint(); !errors.Is(err, errImageFrontierState) {
			t.Fatalf("wide stack checkpoint: %v", err)
		}
	})
}

func TestImageFrontierResumeRejections(t *testing.T) {
	p1 := imageFrontierTestProjection(Outpoint{Txid: [32]byte{1}}, imageFrontierTestEntry(1))
	p2 := imageFrontierTestProjection(Outpoint{Txid: [32]byte{2}}, imageFrontierTestEntry(2))
	p3 := imageFrontierTestProjection(Outpoint{Txid: [32]byte{3}}, imageFrontierTestEntry(3))
	base := imageFrontierTestCheckpoint(t, p1, p2, p3)
	emptyBase := imageFrontierTestCheckpoint(t)
	singleBase := imageFrontierTestCheckpoint(t, p1)
	// A short slice with insufficient capacity must be refused, not panicked on.
	shortCap := make([]byte, 5)
	shortCap[0] = 1
	patch := func(b []byte, off int, v ...byte) []byte {
		out := append([]byte(nil), b...)
		copy(out[off:], v)
		return out
	}
	for _, tc := range []struct {
		name string
		base []byte
		bad  []byte
	}{
		{"BadVersion", base, patch(base, 0, 0)},
		{"Truncated", base, base[:len(base)-1]},
		{"TrailingByte", base, append(append([]byte(nil), base...), 0)},
		{"StackAbove288", base, patch(base, 17, 1, 33)},
		{"DepthAbove287", base, patch(base, 19, 1, 32)},
		{"NonIncreasingDepths", base, patch(base, 91, 0, 0)},
		{"UnorderedFirstKeys", base, patch(base, 93, base[21:57]...)},
		{"LeftChildDepthNotAbove", base, patch(base, 57, 0, 0)},
		{"PendingKeyNotAbove", base, patch(base, 163, base[21:57]...)},
		{"FedCountOverflow", base, patch(base, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)},
		{"ZeroDeltasWithEntries", base, patch(base, 9, 0, 0, 0, 0, 0, 0, 0, 0)},
		{"DeltasAboveGeometry", base, patch(base, 9, 0, 0, 0, 0, 0, 0, 0, 7)},
		{"SingleEntryWithDeltas", singleBase, patch(singleBase, 9, 0, 0, 0, 0, 0, 0, 0, 1)},
		{"EmptyStreamWithDeltas", emptyBase, patch(emptyBase, 9, 0, 0, 0, 0, 0, 0, 0, 1)},
		{"SingleEntryWithStackFrames", base, patch(patch(base, 1, 0, 0, 0, 0, 0, 0, 0, 1), 9, 0, 0, 0, 0, 0, 0, 0, 0)},
		{"TooShortCheckpoint", base, shortCap},
		{"EmptyStreamTrailingByte", emptyBase, append(append([]byte(nil), emptyBase...), 0)},
		{"EmptyStreamStackLenNonZero", emptyBase, patch(emptyBase, 17, 0, 5)},
		{"LeftChildDepthAbove288", base, patch(base, 57, 1, 33)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ResumeImageFrontierV1(tc.bad); !errors.Is(err, errImageFrontierState) {
				t.Fatalf("resume: %v, want %v", err, errImageFrontierState)
			}
		})
	}
	f := NewImageFrontierV1()
	var nodes []ImageFrontierNodeV1
	for _, p := range [][]byte{p1, p2} {
		got, err := f.Feed(p)
		if err != nil {
			t.Fatalf("feed: %v", err)
		}
		nodes = append(nodes, got...)
	}
	cp, err := f.Checkpoint()
	if err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	f, err = ResumeImageFrontierV1(cp)
	if err != nil {
		t.Fatalf("valid resume: %v", err)
	}
	got, err := f.Feed(p3)
	if err != nil {
		t.Fatalf("feed after resume: %v", err)
	}
	nodes = append(nodes, got...)
	root, rest, err := f.Finalize()
	if err != nil {
		t.Fatalf("finalize: %v", err)
	}
	nodes = append(nodes, rest...)
	imageFrontierTestAssertDeltas(t, nodes, 3)
	if want := canonicalUTXORoot(map[Outpoint]UtxoEntry{{Txid: [32]byte{1}}: imageFrontierTestEntry(1), {Txid: [32]byte{2}}: imageFrontierTestEntry(2), {Txid: [32]byte{3}}: imageFrontierTestEntry(3)}); root != want {
		t.Fatalf("root %x, want %x", root, want)
	}
}

func TestImageFrontierBit287SiblingSplit(t *testing.T) {
	var k1, k2 [36]byte
	k2[35] = 0x01
	e1, e2 := imageFrontierTestEntry(1), imageFrontierTestEntry(2)
	op1, op2 := imageFrontierTestOp(k1), imageFrontierTestOp(k2)
	f := NewImageFrontierV1()
	got, err := f.Feed(imageFrontierTestProjection(op1, e1))
	if err != nil || len(got) != 0 {
		t.Fatalf("first feed: %v (%d nodes)", err, len(got))
	}
	cp, err := f.Checkpoint()
	if err != nil {
		t.Fatalf("checkpoint: %v", err)
	}
	resumed, err := ResumeImageFrontierV1(cp)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	got, err = resumed.Feed(imageFrontierTestProjection(op2, e2))
	if err != nil {
		t.Fatalf("second feed: %v", err)
	}
	root, rest, err := resumed.Finalize()
	if err != nil {
		t.Fatalf("finalize: %v", err)
	}
	nodes := append(got, rest...)
	imageFrontierTestAssertDeltas(t, nodes, 2)
	if want := canonicalUTXORoot(map[Outpoint]UtxoEntry{op1: e1, op2: e2}); root != want {
		t.Fatalf("root %x, want %x", root, want)
	}
	branch := nodes[2]
	if branch.ID.Kind != mdbx.TreeNodeBranchV1 || branch.ID.Depth != 287 || branch.ID.Prefix != imageFrontierMaskKey(k1, 287) {
		t.Fatalf("branch id kind=%v depth=%d prefix=%x, want branch depth 287", branch.ID.Kind, branch.ID.Depth, branch.ID.Prefix)
	}
	if branch.Node.Zero.ID.RoutingKey != k1 || branch.Node.One.ID.RoutingKey != k2 {
		t.Fatalf("branch children %x/%x, want %x/%x", branch.Node.Zero.ID.RoutingKey, branch.Node.One.ID.RoutingKey, k1, k2)
	}
	var kTerm [36]byte
	for i := range kTerm {
		kTerm[i] = 0xff
	}
	f2 := NewImageFrontierV1()
	if _, err := f2.Feed(imageFrontierTestProjection(op1, e1)); err != nil {
		t.Fatalf("feed: %v", err)
	}
	if _, err := f2.Feed(imageFrontierTestProjection(imageFrontierTestOp(kTerm), imageFrontierTestEntry(2))); err != nil {
		t.Fatalf("terminal feed: %v", err)
	}
	if succ, ok := UTXOImageSuccessor(kTerm); ok || succ != [36]byte{} {
		t.Fatalf("terminal successor: %x ok=%v, want zero false", succ, ok)
	}
	if _, err := f2.Feed(imageFrontierTestProjection(Outpoint{}, imageFrontierTestEntry(3))); !errors.Is(err, errImageFrontierOrder) {
		t.Fatalf("wrapped zero key: %v", err)
	}
}

func TestImageFrontierRandomizedEquivalence(t *testing.T) {
	rng := rand.New(rand.NewSource(2022))
	for _, size := range []int{1, 2, 3, 5, 8, 13, 40} {
		entries := map[Outpoint]UtxoEntry{}
		for len(entries) < size {
			var op Outpoint
			rng.Read(op.Txid[:])
			op.Vout = rng.Uint32()
			entries[op] = imageFrontierTestEntry(byte(len(entries)))
		}
		ordered := make([]Outpoint, 0, size)
		for op := range entries {
			ordered = append(ordered, op)
		}
		sort.Slice(ordered, func(i, j int) bool { return logicalOutpointLess(ordered[i], ordered[j]) })
		projections := make([][]byte, 0, size)
		for _, op := range ordered {
			projections = append(projections, imageFrontierTestProjection(op, entries[op]))
		}
		root, nodes := imageFrontierTestRun(t, projections)
		imageFrontierTestAssertDeltas(t, nodes, size)
		if want := canonicalUTXORoot(entries); root != want {
			t.Fatalf("size %d direct root %x, want %x", size, root, want)
		}
		root, chunked := imageFrontierTestChunkedRun(t, projections)
		imageFrontierTestAssertDeltas(t, chunked, size)
		if want := canonicalUTXORoot(entries); root != want {
			t.Fatalf("size %d chunked root %x, want %x", size, root, want)
		}
	}
}

var imageTestChainID = [32]byte{0x11}

type imageEntryRotation struct {
	createSuites func(height uint64) *NativeSuiteSet
	deployments  func() ([]SimplicityDeploymentDescriptor, [32]byte, bool, error)
}

func (r imageEntryRotation) NativeCreateSuites(height uint64) *NativeSuiteSet {
	return r.createSuites(height)
}

func (r imageEntryRotation) NativeSpendSuites(height uint64) *NativeSuiteSet {
	return r.createSuites(height)
}

func (r imageEntryRotation) PublishedSimplicityDeployments() ([]SimplicityDeploymentDescriptor, [32]byte, bool, error) {
	return r.deployments()
}

func imageDefaultRotation() imageEntryRotation {
	return imageEntryRotation{
		createSuites: func(uint64) *NativeSuiteSet { return mustNewNativeSuiteSet(SUITE_ID_ML_DSA_87) },
		deployments:  func() ([]SimplicityDeploymentDescriptor, [32]byte, bool, error) { return nil, [32]byte{}, false, nil },
	}
}

func imageDeploymentSet(chainID [32]byte, activationHeight uint64, badAnchor bool) func() ([]SimplicityDeploymentDescriptor, [32]byte, bool, error) {
	return func() ([]SimplicityDeploymentDescriptor, [32]byte, bool, error) {
		a := liveArtifactHashes()
		set := []SimplicityDeploymentDescriptor{{
			ChainID:             chainID,
			ActivationHeight:    activationHeight,
			WitnessABIVersion:   1,
			JetsRegistryHash:    a.jetsRegistry,
			CostModelHash:       a.costModel,
			ProgramEncodingHash: a.programEncoding,
			ContextSchemaHash:   a.contextSchema,
		}}
		anchor, err := SimplicityDeploymentSetAnchor(chainID, set)
		if err != nil {
			return nil, [32]byte{}, false, err
		}
		if badAnchor {
			anchor[0] ^= 0xff
		}
		return set, anchor, true, nil
	}
}

func imageP2PKCovenantData() []byte {
	data := make([]byte, MAX_P2PK_COVENANT_DATA)
	data[0] = SUITE_ID_ML_DSA_87
	return data
}

func imageMaxVaultCovenantData() []byte {
	whitelist := make([][32]byte, MAX_VAULT_WHITELIST_ENTRIES)
	for i := range whitelist {
		whitelist[i][0] = 0x40
		whitelist[i][30] = byte(i >> 8)
		whitelist[i][31] = byte(i)
	}
	return encodeVaultCovenantData([32]byte{0x10}, 1, makeKeys(12, 0x11), whitelist)
}

func imageHTLCCovenantData() []byte {
	data := make([]byte, MAX_HTLC_COVENANT_DATA)
	data[32] = LOCK_MODE_HEIGHT
	binary.LittleEndian.PutUint64(data[33:41], 1)
	data[73] = 1
	return data
}

func TestImageEntrySemanticsAdmission(t *testing.T) {
	if got := len(imageMaxVaultCovenantData()); got != 33188 {
		t.Fatalf("maximum vault covenant data: got %d, want 33188", got)
	}
	retiredAtTip := imageEntryRotation{
		createSuites: func(height uint64) *NativeSuiteSet {
			if height <= 1500 {
				return mustNewNativeSuiteSet(SUITE_ID_ML_DSA_87)
			}
			return &NativeSuiteSet{}
		},
		deployments: imageDefaultRotation().deployments,
	}
	cases := []struct {
		name  string
		entry UtxoEntry
		rot   RotationProvider
	}{
		{"p2pk at creation height", UtxoEntry{CovenantData: imageP2PKCovenantData(), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_P2PK}, imageDefaultRotation()},
		{"multisig", UtxoEntry{CovenantData: encodeMultisigCovenantData(1, makeKeys(2, 0x21)), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_MULTISIG}, imageDefaultRotation()},
		{"vault at maximum covenant data", UtxoEntry{CovenantData: imageMaxVaultCovenantData(), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_VAULT}, imageDefaultRotation()},
		{"htlc", UtxoEntry{CovenantData: imageHTLCCovenantData(), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_HTLC}, imageDefaultRotation()},
		{
			"core simplicity active at creation",
			UtxoEntry{CovenantData: encodeSimplicityCovenantData([32]byte{0x99}, []byte{0x01}), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_CORE_SIMPLICITY},
			imageEntryRotation{createSuites: imageDefaultRotation().createSuites, deployments: imageDeploymentSet(imageTestChainID, 500, false)},
		},
		{"immature coinbase", UtxoEntry{CovenantData: imageP2PKCovenantData(), Value: 1000, CreationHeight: 4319, CovenantType: COV_TYPE_P2PK, CreatedByCoinbase: true}, imageDefaultRotation()},
		{"suite retired at tip", UtxoEntry{CovenantData: imageP2PKCovenantData(), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_P2PK}, retiredAtTip},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ValidateImageEntrySemanticsV1(c.entry, 4320, imageTestChainID, c.rot); got != ImageEntryAdmittedV1 {
				t.Fatalf("verdict: got %d, want admitted", got)
			}
		})
	}
}

func TestImageEntrySemanticsRejections(t *testing.T) {
	future := UtxoEntry{CovenantData: imageP2PKCovenantData(), Value: 1000, CreationHeight: 4321, CovenantType: COV_TYPE_P2PK}
	wireBound := UtxoEntry{CovenantData: make([]byte, 65536), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_P2PK}
	aboveWireBound := UtxoEntry{CovenantData: make([]byte, 65537), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_P2PK}
	coinbaseVault := UtxoEntry{CovenantData: imageMaxVaultCovenantData(), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_VAULT, CreatedByCoinbase: true}
	zeroValue := UtxoEntry{CovenantData: imageP2PKCovenantData(), Value: 0, CreationHeight: 1000, CovenantType: COV_TYPE_P2PK}
	emptySet := imageEntryRotation{
		createSuites: func(uint64) *NativeSuiteSet { return &NativeSuiteSet{} },
		deployments:  imageDefaultRotation().deployments,
	}
	simplicity := UtxoEntry{CovenantData: encodeSimplicityCovenantData([32]byte{0x99}, []byte{0x01}), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_CORE_SIMPLICITY}
	cases := []struct {
		name  string
		entry UtxoEntry
		rot   RotationProvider
		want  ImageEntryVerdictV1
	}{
		{"future creation height", future, imageDefaultRotation(), ImageEntrySemanticImpossibleV1},
		{"container-valid data at the wire bound", wireBound, imageDefaultRotation(), ImageEntrySemanticImpossibleV1},
		{"covenant data above the wire bound", aboveWireBound, imageDefaultRotation(), ImageEntryEncodingRefusalV1},
		{"core anchor", UtxoEntry{CovenantData: []byte{0x01}, Value: 0, CreationHeight: 1000, CovenantType: COV_TYPE_ANCHOR}, imageDefaultRotation(), ImageEntrySemanticImpossibleV1},
		{"core da commit", UtxoEntry{CovenantData: make([]byte, 32), Value: 0, CreationHeight: 1000, CovenantType: COV_TYPE_DA_COMMIT}, imageDefaultRotation(), ImageEntrySemanticImpossibleV1},
		{"unknown covenant type", UtxoEntry{CovenantData: imageP2PKCovenantData(), Value: 1000, CreationHeight: 1000, CovenantType: 0x0105}, imageDefaultRotation(), ImageEntrySemanticImpossibleV1},
		{"coinbase vault", coinbaseVault, imageDefaultRotation(), ImageEntrySemanticImpossibleV1},
		{"zero value p2pk", zeroValue, imageDefaultRotation(), ImageEntrySemanticImpossibleV1},
		{"suite outside the creation set", UtxoEntry{CovenantData: imageP2PKCovenantData(), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_P2PK}, emptySet, ImageEntrySemanticImpossibleV1},
		{"core simplicity without rotation", simplicity, nil, ImageEntrySemanticImpossibleV1},
		{"core simplicity inactive at creation", simplicity, imageEntryRotation{createSuites: imageDefaultRotation().createSuites, deployments: imageDeploymentSet(imageTestChainID, 2000, false)}, ImageEntrySemanticImpossibleV1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ValidateImageEntrySemanticsV1(c.entry, 4320, imageTestChainID, c.rot); got != c.want {
				t.Fatalf("verdict: got %d, want %d", got, c.want)
			}
		})
	}
}

func TestImageEntrySemanticsUnavailableContext(t *testing.T) {
	simplicity := UtxoEntry{CovenantData: encodeSimplicityCovenantData([32]byte{0x99}, []byte{0x01}), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_CORE_SIMPLICITY}
	nilSet := imageEntryRotation{
		createSuites: func(uint64) *NativeSuiteSet { return nil },
		deployments:  imageDefaultRotation().deployments,
	}
	readFailure := imageEntryRotation{
		createSuites: imageDefaultRotation().createSuites,
		deployments: func() ([]SimplicityDeploymentDescriptor, [32]byte, bool, error) {
			return nil, [32]byte{}, false, errors.New("read failure")
		},
	}
	unobtainable := imageEntryRotation{
		createSuites: imageDefaultRotation().createSuites,
		deployments: func() ([]SimplicityDeploymentDescriptor, [32]byte, bool, error) {
			return nil, [32]byte{}, false, nil
		},
	}
	cases := []struct {
		name  string
		entry UtxoEntry
		rot   RotationProvider
	}{
		{"p2pk without rotation", UtxoEntry{CovenantData: imageP2PKCovenantData(), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_P2PK}, nil},
		{"p2pk with unavailable suite set", UtxoEntry{CovenantData: imageP2PKCovenantData(), Value: 1000, CreationHeight: 1000, CovenantType: COV_TYPE_P2PK}, nilSet},
		{"core simplicity deployment unobtainable", simplicity, unobtainable},
		{"core simplicity deployment evidence invalid", simplicity, imageEntryRotation{createSuites: imageDefaultRotation().createSuites, deployments: imageDeploymentSet(imageTestChainID, 500, true)}},
		{"core simplicity deployment read failure", simplicity, readFailure},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ValidateImageEntrySemanticsV1(c.entry, 4320, imageTestChainID, c.rot)
			if got != ImageEntryContextUnavailableV1 {
				t.Fatalf("verdict: got %d, want unavailable context", got)
			}
		})
	}
}

func TestImagePrefixSessionLineage(t *testing.T) {
	token := &struct{ id int }{1}
	other := &struct{ id int }{2}
	ck := imageCheckpointTestBase()
	session, err := newImagePrefixSessionV1(token, ck)
	if err != nil {
		t.Fatalf("mint session: %v", err)
	}
	next, err := session.Consume(token)
	if err != nil {
		t.Fatalf("consume session: %v", err)
	}
	if _, err := session.Consume(token); !errors.Is(err, errImageSessionDead) {
		t.Fatalf("consumed handle reuse: got %v, want dead", err)
	}
	if _, err := next.Consume(token); err != nil {
		t.Fatalf("consume refreshed session: %v", err)
	}
	fresh, err := newImagePrefixSessionV1(token, ck)
	if err != nil {
		t.Fatalf("mint fresh session: %v", err)
	}
	if _, err := fresh.Consume(other); !errors.Is(err, errImageSessionInstance) {
		t.Fatalf("mismatched instance: got %v, want instance mismatch", err)
	}
	if _, err := fresh.Consume(token); err != nil {
		t.Fatalf("valid session after mismatched attempt: %v", err)
	}
	nilInstance, err := newImagePrefixSessionV1(token, ck)
	if err != nil {
		t.Fatalf("mint session for nil instance: %v", err)
	}
	if _, err := nilInstance.Consume(nil); !errors.Is(err, errImageSessionInstance) {
		t.Fatalf("nil instance: got %v, want instance mismatch", err)
	}
	type oddToken struct{ id int }
	oddInstance, err := newImagePrefixSessionV1(token, ck)
	if err != nil {
		t.Fatalf("mint session for odd instance: %v", err)
	}
	if _, err := oddInstance.Consume(oddToken{id: 1}); !errors.Is(err, errImageSessionInstance) {
		t.Fatalf("differently typed instance: got %v, want instance mismatch", err)
	}
	inv, err := newImagePrefixSessionV1(token, ck)
	if err != nil {
		t.Fatalf("mint session for invalidation: %v", err)
	}
	inv.Invalidate()
	if _, err := inv.Consume(token); !errors.Is(err, errImageSessionDead) {
		t.Fatalf("invalidated handle: got %v, want dead", err)
	}
	var zero ImagePrefixSessionV1
	if _, err := zero.Consume(token); !errors.Is(err, errImageSessionDead) {
		t.Fatalf("zero-value handle: got %v, want dead", err)
	}
	var nilSession *ImagePrefixSessionV1
	if _, err := nilSession.Consume(token); !errors.Is(err, errImageSessionDead) {
		t.Fatalf("nil handle: got %v, want dead", err)
	}
	nilSession.Invalidate()
	zero.Invalidate()
	copied, err := newImagePrefixSessionV1(token, ck)
	if err != nil {
		t.Fatalf("mint session for alias: %v", err)
	}
	alias := *copied
	if _, err := alias.Consume(token); err != nil {
		t.Fatalf("alias consume: %v", err)
	}
	if _, err := copied.Consume(token); !errors.Is(err, errImageSessionDead) {
		t.Fatalf("alias and original diverged: got %v, want dead", err)
	}
	if _, err := newImagePrefixSessionV1(nil, ck); !errors.Is(err, errImageSessionToken) {
		t.Fatalf("nil token: got %v, want token refusal", err)
	}
	if _, err := newImagePrefixSessionV1([]byte{1}, ck); !errors.Is(err, errImageSessionToken) {
		t.Fatalf("non-comparable token: got %v, want token refusal", err)
	}
	if _, err := newImagePrefixSessionV1(token, ImageCheckpointV1{}); !errors.Is(err, errImageSessionCheckpoint) {
		t.Fatalf("invalid checkpoint: got %v, want checkpoint refusal", err)
	}
}
