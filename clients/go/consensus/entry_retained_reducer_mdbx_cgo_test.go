//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"syscall"
	"testing"
	"unsafe"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type entryTestRow struct {
	mdbx.EntryInventoryRowV1
	value []byte
}

func erRoot(t *testing.T, h uint64, applied bool, edit func(*mdbx.RootBindingV1)) []byte {
	t.Helper()
	root := mdbx.RootBindingV1{
		DatabaseID: [32]byte{0xdb}, CommitmentVersion: 1, ChainID: [32]byte{0xcc}, GenesisHash: [32]byte{6},
		RootDigest: sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")), Assurance: mdbx.TreeAssuranceV1{Kind: 1},
	}
	if applied {
		root.Endpoint = mdbx.TreeEndpointV1{Kind: 1, Height: h, BlockHash: [32]byte{1}}
		if h == 0 {
			root.Endpoint.BlockHash = root.GenesisHash
		}
		root.Endpoint.CumulativeChainwork[39] = 1
		node := mdbx.TreeNodeIDV1{Kind: 1, Depth: 288}
		root.Top = mdbx.TreeTopV1{Kind: 1, Node: &node}
		root.RootDigest = [32]byte{1}
	}
	if edit != nil {
		edit(&root)
	}
	out, err := root.Encode()
	logicalMDBXAssert(t, err == nil, "binding fixture: %v", err)
	return out
}

func erKey(g, h uint64, size int) []byte {
	key := make([]byte, size)
	binary.BigEndian.PutUint64(key, g)
	if size == 16 {
		binary.BigEndian.PutUint64(key[8:], h)
	}
	return key
}

func erRow(s uint8, g, h uint64, hash [32]byte, size uint64) entryTestRow {
	art := [...]uint8{0, 2, 11, 2, 11, 8, 6, 7, 7, 8, 8, 6, 7, 9, 7, 9, 3, 4, 5, 2, 6, 7, 8, 10, 11}
	row := mdbx.EntryInventoryRowV1{Source: s, Artifact: art[s], Generation: g, Height: h, Hash: hash, Present: true, Length: size}
	if s <= 10 {
		row.Role = 1
		if s == 3 || s == 4 {
			row.Role = 2
		}
	}
	switch s {
	case 1, 3, 19:
		row.Key = binary.BigEndian.AppendUint64([]byte{0x10}, g)
	case 2, 4, 24:
		row.Key = binary.BigEndian.AppendUint64([]byte{0x11}, g)
	case 6:
		row.Count, row.Length, row.Present = size, 0, false
	case 13, 15, 17:
		row.Key = erKey(g, h, 16)
		if s == 17 {
			row.Projection = 3
		}
	case 16:
		row.Key = erKey(g, 0, 44)
	case 18:
		row.Key = erKey(g, 0, 40)
		copy(row.Key[8:], hash[:])
		row.Hash = [32]byte{}
	case 23:
		row.Node = mdbx.TreeNodeIDV1{Kind: 1, Depth: 288}
		row.Key = erKey(g, 0, 46)
	default:
		row.Key = bytes.Clone(hash[:])
	}
	return entryTestRow{EntryInventoryRowV1: row}
}

func (row entryTestRow) with(value []byte) entryTestRow {
	row.Length, row.value = uint64(len(value)), value
	return row
}

func (row entryTestRow) absent() entryTestRow {
	row.Present, row.Length, row.value = false, 0, nil
	return row
}

func erUndo(s uint8, g, h uint64, hash [32]byte, covenantSizes ...int) []entryTestRow {
	base := erRow(s, g, h, hash, 0)
	manifest := make([]byte, 33)
	manifest[0] = 1
	binary.BigEndian.PutUint64(manifest[1:], h)
	binary.BigEndian.PutUint32(manifest[25:], 3)
	if h == 0 {
		binary.BigEndian.PutUint32(manifest[25:], 1)
	}
	binary.BigEndian.PutUint32(manifest[29:], uint32(len(covenantSizes)))
	b := base.with(manifest)
	b.Key = append(bytes.Clone(hash[:]), 0)
	out := []entryTestRow{b}
	for i, size := range covenantSizes {
		entry := base.with(erUTXO(size))
		entry.Key = make([]byte, 77)
		copy(entry.Key, hash[:])
		entry.Key[32], entry.Key[36], entry.Key[40], entry.Key[41] = 1, 1, byte(i), byte(i+1)
		out = append(out, entry)
	}
	return out
}

func erUTXO(covenantSize int) []byte {
	value, err := (mdbx.UTXOValue{CovenantData: make([]byte, covenantSize)}).Encode()
	if err != nil {
		panic(err)
	}
	return value
}

func erRoles(t *testing.T, g, lag, h uint64) []entryTestRow {
	t.Helper()
	z := [32]byte{}
	c, l := erRow(2, g, 0, z, 0).with(erRoot(t, h, true, nil)), erRow(4, lag, 0, z, 0).with(erRoot(t, 0, false, nil))
	c.IndexCount = h + 1
	return []entryTestRow{erRow(1, g, 0, z, 0).with(mdbx.LogicalCounterValue(56, 1)), c, erRow(3, lag, 0, z, 0).with(mdbx.LogicalCounterValue(0, 0)), l}
}

func erCapture(g, h uint64, hash [32]byte, length uint64, side bool) []entryTestRow {
	body := uint8(12)
	if side {
		body = 14
	}
	return []entryTestRow{erRow(11, g, h, hash, 148), erRow(body, g, h, hash, length), erRow(body+1, g, h, hash, 104)}
}

func erBase(t *testing.T, side uint64) []entryTestRow {
	t.Helper()
	one, genesis, captured := [32]byte{1}, [32]byte{6}, [32]byte{2}
	rows := append(erRoles(t, 1, 2, 1), erUndo(5, 1, 1, one, 0)...)
	rows = append(rows, erRow(6, 1, 0, [32]byte{}, 2), erRow(7, 1, 0, genesis, 148), erRow(7, 1, 1, one, 149))
	rows = append(rows, erUndo(9, 1, 0, genesis)...)
	return append(rows, erCapture(side, 1, captured, 150, false)...)
}

func erObsolete(t *testing.T, mode string) []entryTestRow {
	t.Helper()
	z, one, two, three := [32]byte{}, [32]byte{2}, [32]byte{3}, [32]byte{4}
	rows := append(erBase(t, 5), erRow(19, 3, 0, z, 0).absent())
	forward := erRow(17, 3, 1, one, 104)
	if mode == "invalid" {
		forward.Projection, forward.Height, forward.Hash = 1, 0, z
		return append(rows, forward, erRow(18, 3, 0, one, 8), erRow(24, 3, 0, z, 1))
	}
	if mode == "expanded" {
		rows = append(rows, erRow(16, 3, 0, z, 0).with(erUTXO(0)))
	}
	rows = append(rows, forward)
	rows = append(rows, erUndo(22, 3, 1, one, 1)...)
	if mode == "expanded" {
		for i, hash := range [2][32]byte{two, three} {
			h := uint64(i + 2)
			body := erRow(21, 3, h, hash, 150)
			if i == 1 {
				body = body.absent()
			}
			rows = append(rows, erRow(17, 3, h, hash, 104), erRow(20, 3, h, hash, 148), body, erUndo(22, 3, h, hash)[0].absent())
		}
	}
	rows = append(rows, erRow(18, 3, 0, one, 8))
	if mode == "expanded" {
		rows = append(rows, erRow(18, 3, 0, two, 8), erRow(18, 3, 0, three, 8))
		leaf, branch := erRow(23, 3, 0, z, 1), erRow(23, 3, 0, z, 0)
		branch.Node = mdbx.TreeNodeIDV1{Kind: 2}
		for i := 8; i < 44; i++ {
			branch.Key[i] = 255
		}
		binary.BigEndian.PutUint16(branch.Key[44:], 288)
		rows = append(rows, leaf, branch)
	}
	return append(rows, erRow(24, 3, 0, z, 1))
}

func erForkHash(height uint64, branch byte) [32]byte {
	hash := [32]byte{branch}
	binary.BigEndian.PutUint64(hash[24:], height)
	return hash
}

func erRolling(t *testing.T) []entryTestRow {
	t.Helper()
	rows := erRoles(t, 11, 13, 3)
	oldTip := erForkHash(3, 6)
	rows[1] = rows[1].with(erRoot(t, 3, true, func(b *mdbx.RootBindingV1) {
		b.Endpoint.BlockHash, b.Endpoint.CumulativeChainwork[39] = oldTip, 4
	}))
	rows = append(rows, erUndo(5, 11, 3, oldTip)...)
	rows = append(rows, erRow(6, 11, 0, [32]byte{}, 4))
	for h := uint64(0); h < 4; h++ {
		rows = append(rows, erRow(7, 11, h, erForkHash(h, 6), 148))
	}
	for h := uint64(0); h < 3; h++ {
		rows = append(rows, erUndo(9, 11, h, erForkHash(h, 6))...)
	}
	for h := uint64(3); h <= 1442; h++ {
		rows = append(rows, erCapture(21, h, erForkHash(h, 7), 148, h == 3)...)
	}
	return rows
}

func erFeed(t *testing.T, r *entryRetainedReducerV1, rows []entryTestRow) {
	t.Helper()
	var borrowed []byte
	for _, event := range rows {
		if event.Key != nil {
			borrowed = append(borrowed[:0], event.Key...)
			event.Key = borrowed
		}
		seen, err := erStep(r, event)
		logicalMDBXAssert(t, err == nil, "source %d at %d: %v", event.Source, event.Height, err)
		want := len(event.value)
		if event.Source == 24 {
			want = 0
		}
		logicalMDBXAssert(t, seen == want, "source %d read %d, want %d", event.Source, seen, want)
		if len(event.Key) != 0 {
			for i := range event.Key {
				event.Key[i] = 255
			}
		} else {
			borrowed = nil
		}
	}
}

func erStep(r *entryRetainedReducerV1, event entryTestRow) (int, error) {
	seen := 0
	var borrowed []byte
	err := r.stepV1(event.EntryInventoryRowV1, func(dst []byte, off uint64) (int, error) {
		want := min(65536, len(event.value)-seen)
		if off != uint64(seen) || want <= 0 || len(dst) != want {
			seen = -1
			return 0, errors.New("unexpected read arguments")
		}
		n := copy(dst, event.value[seen:])
		borrowed = dst
		seen += n
		return n, nil
	})
	clear(borrowed)
	return seen, err
}

func erWant(t *testing.T, rows []entryTestRow, limits LimitsV1, k, u uint64) {
	t.Helper()
	r := newEntryRetainedReducerV1(limits)
	erFeed(t, &r, rows)
	out, fail, raw := r.finalizeV1(nil, nil)
	got, complete := out.ValuesV1()
	logicalMDBXAssert(t, complete && fail == nil && raw == nil, "complete stream: %v / %+v / %v", complete, fail, raw)
	logicalMDBXAssert(t, got.KPair == k && got.UndoOld == u && got.QCurrentPlus == 0 && got.QLagPlus == 0 && got.Limits == limits, "metrics K=%d U=%d Q=%d/%d limits=%v; want K=%d U=%d Q=0/0 limits=%v", got.KPair, got.UndoOld, got.QCurrentPlus, got.QLagPlus, got.Limits, k, u, limits)
	for i, role := range []EntryRetainedRoleMetricsV1{got.Current, got.Lag} {
		c, b := rows[2*i], rows[2*i+1]
		want := EntryRetainedRoleMetricsV1{Generation: c.Generation, Role: mdbx.TreeOriginalRoleV1(i + 1), S: binary.BigEndian.Uint64(c.value), N: binary.BigEndian.Uint64(c.value[8:]), J: b.IndexCount, BindingLength: uint16(len(b.value))}
		copy(want.Binding[:], b.value)
		logicalMDBXAssert(t, role == want, "role %d evidence: %+v", i, role)
	}
	got.Current.Binding[0], got.KPair = 0xff, 0
	copyValue, stillComplete := out.ValuesV1()
	logicalMDBXAssert(t, stillComplete && copyValue.KPair == k && copyValue.Current.Binding[0] == rows[1].value[0], "edited copy reached metrics")
}

func erIndex(rows []entryTestRow, source uint8) int {
	return slices.IndexFunc(rows, func(e entryTestRow) bool { return e.Source == source })
}

func TestEntryRetainedReducerV1(t *testing.T) {
	t.Run("metrics", erMetrics)
	t.Run("layout", erLayout)
	t.Run("domain", erDomain)
	t.Run("bindings", erBindings)
	t.Run("order", erOrder)
	t.Run("undo", erUndoFailures)
	t.Run("spent output", erSpentOutput)
	t.Run("optional undo absence", erOptionalUndoAbsence)
	t.Run("undo family boundary", erUndoFamilyBoundary)
	t.Run("state-entry", erStateEntry)
	t.Run("arithmetic", erArithmetic)
	t.Run("reads", erReads)
}

func erMetrics(t *testing.T) {
	m1 := erBase(t, 3)
	logicalMDBXAssert(t, len(m1[1].value) == 247 && len(m1[3].value) == 133, "working bindings %d/%d", len(m1[1].value), len(m1[3].value))
	for _, limits := range []LimitsV1{DefaultLimitsV1(), NewLimitsV1(0, 0), NewLimitsV1(805306368, 805306367)} {
		erWant(t, m1, limits, 947, 56)
	}
	r := newEntryRetainedReducerV1(LimitsV1{})
	erFeed(t, &r, m1[:1])
	r.values.Current.Binding[327] = 9
	erFeed(t, &r, m1[1:])
	out, f, raw := r.finalizeV1(nil, nil)
	values, ok := out.ValuesV1()
	logicalMDBXAssert(t, ok && f == nil && raw == nil && values.Current.Binding[327] == 0, "working binding tail %d: %v / %v / %v", values.Current.Binding[327], ok, f, raw)
	for _, tc := range []struct {
		mode string
		k    uint64
	}{{"projected", 1148}, {"expanded", 2044}, {"invalid", 1091}} {
		t.Run(tc.mode, func(t *testing.T) { erWant(t, erObsolete(t, tc.mode), LimitsV1{}, tc.k, 56) })
	}
	erWant(t, erRolling(t), LimitsV1{}, 427424, 0)
	t.Run("owed bodies", func(t *testing.T) { erWant(t, erOwed(t, true), LimitsV1{}, 4477944, 0) })
	t.Run("owed undo", func(t *testing.T) { erWant(t, erOwed(t, false), LimitsV1{}, 4477796, 0) })
	t.Run("equal-roots", erEqualRoots)
	t.Run("second obsolete raw", func(t *testing.T) {
		rows := append(erObsolete(t, "expanded"), erRow(19, 7, 0, [32]byte{}, 0).absent(), erRow(16, 7, 0, [32]byte{}, 0).with(erUTXO(0)), erRow(24, 7, 0, [32]byte{}, 1))
		erWant(t, rows, LimitsV1{}, 2132, 56)
	})
	t.Run("single byte obsolete body", func(t *testing.T) {
		rows := erObsolete(t, "expanded")
		rows[erIndex(rows, 21)].Length = 1
		erWant(t, rows, LimitsV1{}, 1895, 56)
	})
	for _, s := range []uint8{19, 24} {
		t.Run(fmt.Sprintf("empty present %d", s), func(t *testing.T) {
			rows := erObsolete(t, "projected")
			i := erIndex(rows, s)
			rows[i].Present, rows[i].Length = true, 0
			erWant(t, rows, LimitsV1{}, 1148, 56)
		})
	}
	t.Run("obsolete spent output index", func(t *testing.T) {
		rows := erObsolete(t, "projected")
		binary.BigEndian.PutUint32(rows[erIndex(rows, 22)+1].Key[73:], 1024)
		erWant(t, rows, LimitsV1{}, 1148, 56)
	})
	for _, tc := range []struct {
		name     string
		covenant uint16
		coinbase byte
	}{{"projected height", COV_TYPE_P2PK, 1}, {"anchor", COV_TYPE_ANCHOR, 0}, {"DA commitment", COV_TYPE_DA_COMMIT, 0}} {
		t.Run("obsolete spend/"+tc.name, func(t *testing.T) {
			rows := erObsolete(t, "projected")
			value := rows[erIndex(rows, 22)+1].value
			binary.LittleEndian.PutUint16(value[8:], tc.covenant)
			value[len(value)-1] = tc.coinbase
			erWant(t, rows, LimitsV1{}, 1148, 56)
		})
	}
	z := [32]byte{}
	for _, tc := range []struct {
		mode string
		k    uint64
	}{{"full", 202}, {"leaf-root", 100}, {"leaf-only", 68}} {
		t.Run(tc.mode, func(t *testing.T) {
			rows := append(erBase(t, 5), erRow(19, 3, 0, z, 61))
			nodes := erObsolete(t, "expanded")
			i := erIndex(nodes, 23)
			switch tc.mode {
			case "full":
				rows = append(rows, nodes[i:i+2]...)
			case "leaf-root", "leaf-only":
				rows = append(rows, nodes[i])
			}
			root := erRow(24, 3, 0, z, 0).with([]byte{0})
			if tc.mode == "leaf-only" {
				root = root.absent()
			}
			rows = append(rows, root)
			erWant(t, rows, LimitsV1{}, 947+tc.k, 56)
		})
	}
}

func erEqualRoots(t *testing.T) {
	first := erRoot(t, 0, false, nil)
	second := erRoot(t, 1, true, func(b *mdbx.RootBindingV1) {
		b.Top = mdbx.TreeTopV1{}
		b.RootDigest = sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00"))
	})
	firstRoot, firstErr := mdbx.DecodeRootBindingV1(first)
	secondRoot, secondErr := mdbx.DecodeRootBindingV1(second)
	logicalMDBXAssert(t, firstErr == nil && secondErr == nil && firstRoot.RootDigest == secondRoot.RootDigest &&
		!bytes.Equal(first, second), "independent root bindings: %v / %v", firstErr, secondErr)
	z := [32]byte{}
	rows := append(erBase(t, 7),
		erRow(19, 3, 0, z, 0).absent(), erRow(24, 3, 0, z, 0).with(first),
		erRow(19, 5, 0, z, 0).absent(), erRow(24, 5, 0, z, 0).with(second),
	)
	erWant(t, rows, LimitsV1{}, 947+64, 56)
}

func erOwed(t *testing.T, bodies bool) []entryTestRow {
	t.Helper()
	const tip, u = 15125, 13686
	hash := func(h uint64) [32]byte { return erForkHash(h, 6) }
	z := [32]byte{}
	rows := erRoles(t, 11, 13, tip)
	rows[1] = rows[1].with(erRoot(t, tip, true, func(b *mdbx.RootBindingV1) {
		b.Endpoint.BlockHash = hash(tip)
		binary.BigEndian.PutUint64(b.Endpoint.CumulativeChainwork[32:], tip+1)
	}))
	rows[3] = rows[3].with(erRoot(t, 0, false, func(b *mdbx.RootBindingV1) {
		b.Endpoint = mdbx.TreeEndpointV1{Kind: 1, BlockHash: hash(0), CumulativeChainwork: [40]byte{39: 1}}
	}))
	rows[3].IndexCount = 1
	for h := uint64(tip); h > tip-2; h-- {
		rows = append(rows, erUndo(5, 11, h, hash(h))...)
	}
	rows = append(rows, erRow(6, 11, 0, z, tip+1))
	for h := uint64(1); h <= tip; h++ {
		rows = append(rows, erRow(7, 11, h, hash(h), 148))
	}
	firstUndo := uint64(u)
	if bodies {
		rows = append(rows, erRow(8, 11, 0, hash(0), 148))
		rows = append(rows, erUndo(9, 11, firstUndo, hash(firstUndo), 0)...)
		firstUndo++
	}
	for h := firstUndo; h <= tip-2; h++ {
		rows = append(rows, erUndo(9, 11, h, hash(h))...)
	}
	if !bodies {
		rows = append(rows, erUndo(10, 11, u-1, hash(u-1), 0)...)
	}
	rows = append(rows, erCapture(21, tip-1, erForkHash(tip-1, 7), 148, false)...)
	return append(rows, erCapture(21, tip, erForkHash(tip, 7), 148, false)...)
}

func erLayout(t *testing.T) {
	var reducer entryRetainedReducerV1
	// Ordering bytes are part of the fixed visit reservation.
	logicalMDBXAssert(t, unsafe.Sizeof(reducer.rawKey) == 32742, "inline ordering bytes %d", unsafe.Sizeof(reducer.rawKey))
	got := [...]uintptr{unsafe.Sizeof(EntryRetainedRoleMetricsV1{}), unsafe.Sizeof(EntryRetainedMetricsValuesV1{}), unsafe.Sizeof(EntryRetainedMetricsV1{}), unsafe.Sizeof(EntryRetainedMetricsDamageV1{}), unsafe.Sizeof(EntryRetainedMetricsFailureV1{})}
	logicalMDBXAssert(t, got == [5]uintptr{368, 784, 792, 64, 48}, "metrics layout %v", got)
	erZero(t, EntryRetainedMetricsV1{})
}

func erZero(t *testing.T, out EntryRetainedMetricsV1) {
	t.Helper()
	v, ok := out.ValuesV1()
	logicalMDBXAssert(t, !ok && v == (EntryRetainedMetricsValuesV1{}), "partial metrics: %v / %+v", ok, v)
}

func erCheck(t *testing.T, f *EntryRetainedMetricsFailureV1, want byte, cause error) {
	t.Helper()
	logicalMDBXAssert(t, f != nil && retainedCauseV1(f.Cause), "missing concrete failure: %+v", f)
	resource := map[byte]string{'c': "canonical_artifact_read", 'b': "branch_data", 's': "selected_damage", 'k': "storage_capacity"}[want]
	logicalMDBXAssert(t, f.Resource == resource && (f.Damage != nil) == (want == 's'), "failure class %+v, want %q", f, want)
	local, ok := any(f.Cause).(*logicalStateFailure)
	if want == 'i' || want == 'a' {
		kind := logicalStateFailureStoreIntegrity
		if want == 'a' {
			kind = logicalStateFailureLocalInvariant
		}
		logicalMDBXAssert(t, ok && local.kind == kind, "logical failure %T %v, want %v", f.Cause, f.Cause, kind)
		if want == 'i' && cause != nil {
			logicalMDBXAssert(t, any(local.cause) == any(cause), "wrapped cause %v, want exact %v", local.cause, cause)
		}
	} else if cause != nil {
		logicalMDBXAssert(t, any(f.Cause) == any(cause), "cause %v, want exact %v", f.Cause, cause)
	}
}

func erReject(t *testing.T, prefix []entryTestRow, row entryTestRow, want byte, access uint8, next ...entryTestRow) *EntryRetainedMetricsFailureV1 {
	t.Helper()
	key := row.Key
	row.Key = bytes.Clone(key)
	r := newEntryRetainedReducerV1(LimitsV1{})
	erFeed(t, &r, prefix)
	before := r.values
	reads, err := erStep(&r, row)
	logicalMDBXAssert(t, err != nil, "source %d unexpectedly accepted", row.Source)
	continuation := row
	if len(next) != 0 {
		continuation = next[0]
	}
	later, again := erStep(&r, continuation)
	logicalMDBXAssert(t, any(again) == any(err) && later == 0 && before == r.values, "refusal changed next callback or values: %v / %d", again, later)
	clear(row.Key)
	out, f, raw := r.finalizeV1(nil, nil)
	erZero(t, out)
	erCheck(t, f, want, nil)
	logicalMDBXAssert(t, raw == nil && any(f.Cause) == any(err), "refusal provenance: %+v / %v", f, raw)
	logicalMDBXAssert(t, r.arena == nil && r.undo.outpoints == nil && r.rawLength == 0,
		"release retained arena=%t undo=%t key length=%d", r.arena != nil, r.undo.outpoints != nil, r.rawLength)
	if access == 0 {
		logicalMDBXAssert(t, reads == 0 && f.Source == nil, "out-of-domain row produced a read or provenance: %+v / %d", f, reads)
		return f
	}
	expected := mdbx.EntryInventoryFailureV1{Source: row.Source, Artifact: row.Artifact, Role: row.Role, Access: access, Observation: 4, Generation: row.Generation, Height: row.Height, Hash: row.Hash, Key: key}
	if row.Source == 16 && access == 2 {
		logicalMDBXAssert(t, len(key) >= 8, "local state key width %d", len(key))
		expected.Prefix = key[:8]
	}
	logicalMDBXAssert(t, f.Source != nil && erSameSource(*f.Source, expected), "local source %+v, want %+v", f.Source, expected)
	if row.Source == 16 && access == 2 {
		s := f.Source
		logicalMDBXAssert(t, s != nil && len(s.Prefix) == 8 && len(s.Key) >= 8 && &s.Prefix[0] == &s.Key[0], "local state prefix lost its key backing")
	}
	wantReads := 0
	if access == 3 {
		wantReads = len(row.value)
	}
	logicalMDBXAssert(t, reads == wantReads, "read bytes %d, want %d", reads, wantReads)
	return f
}

func erDomain(t *testing.T) {
	rows := erObsolete(t, "expanded")
	rolling, blocks, undo := erRolling(t), erOwed(t, true), erOwed(t, false)
	keyFields := []struct {
		name    string
		offset  int
		sources []uint8
	}{
		{"key tag", 0, []uint8{1, 2, 3, 4, 19, 24}},
		{"key hash", 0, []uint8{7, 8, 11, 12, 14, 20, 21}},
		{"key generation", 8, []uint8{1, 2, 3, 4, 19, 24}},
		{"key generation", 7, []uint8{13, 15, 16, 17, 18, 23}},
		{"key height", 15, []uint8{13, 15, 17}},
	}
	for s := uint8(1); s <= 24; s++ {
		stream := rows
		switch s {
		case 8:
			stream = blocks
		case 10:
			stream = undo
		case 14, 15:
			stream = rolling
		}
		i := erIndex(stream, s)
		logicalMDBXAssert(t, i >= 0, "missing source %d", s)
		prefix, valid := stream[:i], stream[i]
		r := newEntryRetainedReducerV1(LimitsV1{})
		erFeed(t, &r, stream[:i+1])
		r.releaseV1()
		reject := func(name string, edit func(*entryTestRow)) {
			t.Run(fmt.Sprintf("%d/%s", s, name), func(t *testing.T) {
				event := valid
				event.Key = bytes.Clone(event.Key)
				edit(&event)
				erReject(t, prefix, event, 'a', 0, valid)
			})
		}
		otherArtifact := uint8(6)
		switch valid.Artifact {
		case 6:
			otherArtifact = 7
		case 9:
			otherArtifact = 8
		}
		for _, change := range []struct {
			name string
			edit func(*entryTestRow)
		}{
			{"artifact", func(e *entryTestRow) { e.Artifact = 12 }},
			{"role", func(e *entryTestRow) { e.Role = 3 }},
			{"other artifact", func(e *entryTestRow) { e.Artifact = otherArtifact }},
			{"other role", func(e *entryTestRow) { e.Role = (e.Role + 1) % 3 }},
			{"projection", func(e *entryTestRow) { e.Projection = 2 }},
			{"node", func(e *entryTestRow) { e.Node.Kind = 3 }},
			{"count", func(e *entryTestRow) { e.Count++ }},
			{"index count", func(e *entryTestRow) { e.IndexCount++ }},
		} {
			if s == 6 && change.name == "count" || (s == 2 || s == 4) && change.name == "index count" {
				continue
			}
			reject(change.name, change.edit)
		}
		for _, field := range keyFields {
			if slices.Contains(field.sources, s) {
				reject(field.name, func(e *entryTestRow) { e.Key[field.offset]++ })
			}
		}
		switch s {
		case 1, 2, 3, 4, 13, 15, 17, 19, 24:
			reject("key", func(e *entryTestRow) { e.Key = append(e.Key, 0) })
		case 7, 8, 11, 12, 14, 16, 18, 20, 21, 23:
			reject("key", func(e *entryTestRow) { e.Key = e.Key[:1] })
		}
		switch s {
		case 1, 2, 3, 4, 6, 16, 18, 19, 23, 24:
			erZeroRowIdentity(t, prefix, valid)
		}
		switch s {
		case 1, 2, 3, 4, 7, 8, 11, 12, 13, 14, 15, 17, 20:
			reject("presence", func(e *entryTestRow) { e.Present = false })
			reject("absent", func(e *entryTestRow) { *e = e.absent() })
		case 6:
			reject("presence", func(e *entryTestRow) { e.Present = true })
			reject("key", func(e *entryTestRow) { e.Key = []byte{} })
			reject("length", func(e *entryTestRow) { e.Length = 1 })
		case 19, 21, 24:
			t.Run(fmt.Sprintf("%d/absent value length", s), func(t *testing.T) {
				absent := valid.absent()
				r := newEntryRetainedReducerV1(LimitsV1{})
				erFeed(t, &r, prefix)
				erFeed(t, &r, []entryTestRow{absent})
				r.releaseV1()

				event := absent
				event.Length = 1
				erReject(t, prefix, event, 'a', 0, absent)
			})
		}
		switch s {
		case 1, 3:
			reject("length", func(e *entryTestRow) { e.Length = 15 })
			reject("length above", func(e *entryTestRow) { e.Length = 17 })
		case 2, 4:
			reject("length", func(e *entryTestRow) { e.Length = 132 })
			reject("length above", func(e *entryTestRow) { e.Length = 329 })
		case 7, 8, 12, 14:
			reject("length", func(e *entryTestRow) { e.Length = 147 })
			t.Run(fmt.Sprintf("%d/body limit", s), func(t *testing.T) { erBodyBound(t, prefix, valid) })
			if s == 7 {
				reject("height overflow", func(e *entryTestRow) { e.Height = uint64(math.MaxUint32) + 1 })
			}
		case 11, 20:
			reject("length", func(e *entryTestRow) { e.Length = 147 })
			reject("length above", func(e *entryTestRow) { e.Length = 149 })
			if s == 11 {
				reject("capture generation zero", func(e *entryTestRow) { e.Generation = 0 })
			}
		case 13, 15, 17:
			reject("length", func(e *entryTestRow) { e.Length = 103 })
			reject("length above", func(e *entryTestRow) { e.Length = 105 })
		case 23:
			branch := stream[i+1]
			branch.Present = false
			t.Run("absent node", func(t *testing.T) { erReject(t, stream[:i+1], branch, 'a', 0, stream[i+1]) })
			t.Run("node identity mismatch", func(t *testing.T) {
				r := newEntryRetainedReducerV1(LimitsV1{})
				erFeed(t, &r, stream[:i+2])
				r.releaseV1()

				event := stream[i]
				event.Node = stream[i+1].Node
				erReject(t, stream[:i], event, 'a', 0, stream[i])
			})
		}
	}
	t.Run("zero-length raw rows", erZeroLengthRawRows)
	t.Run("unlocated source 17 projection", func(t *testing.T) {
		invalid := erObsolete(t, "invalid")
		idx := erIndex(invalid, 17)
		logicalMDBXAssert(t, invalid[idx].Height == 0 && invalid[idx].Hash == ([32]byte{}), "source 17 invalid row located")
		for _, proj := range []uint8{0, 2} {
			event := invalid[idx]
			event.Projection = proj
			erReject(t, invalid[:idx], event, 'a', 0, invalid[idx])
		}
	})
	for _, s := range []uint8{0, 25, 26, 27, 28, 29} {
		row := rows[0]
		row.Source = s
		erReject(t, nil, row, 'a', 0, rows[0])
	}
}

func erZeroRowIdentity(t *testing.T, prefix []entryTestRow, row entryTestRow) {
	t.Helper()
	t.Run(fmt.Sprintf("%d/nonzero height", row.Source), func(t *testing.T) {
		event := row
		event.Height = 1
		erReject(t, prefix, event, 'a', 0, row)
	})
	t.Run(fmt.Sprintf("%d/nonzero hash", row.Source), func(t *testing.T) {
		event := row
		event.Hash[0] = 1
		erReject(t, prefix, event, 'a', 0, row)
	})
}

func erZeroLengthRawRows(t *testing.T) {
	for _, s := range []uint8{17, 18} {
		t.Run(fmt.Sprint(s), func(t *testing.T) {
			rows := erObsolete(t, "invalid")
			i := erIndex(rows, s)
			rows[i].Length = 0
			erWant(t, rows, LimitsV1{}, 1091, 56)

			absent := rows[i].absent()
			erReject(t, rows[:i], absent, 'a', 0, rows[i])
			if s == 17 {
				erZeroRowIdentity(t, rows[:i], rows[i])
				event := rows[i]
				event.Key = bytes.Clone(event.Key)
				event.Key[7]++
				t.Run("invalid key generation", func(t *testing.T) { erReject(t, rows[:i], event, 'a', 0, rows[i]) })
			} else {
				valid := rows[i]
				valid.Key = append(bytes.Clone(valid.Key), make([]byte, 32742-len(valid.Key))...)
				r := newEntryRetainedReducerV1(LimitsV1{})
				erFeed(t, &r, rows[:i])
				erFeed(t, &r, []entryTestRow{valid})
				r.releaseV1()
				event := valid
				event.Key = append(bytes.Clone(valid.Key), 0)
				t.Run("key above limit", func(t *testing.T) { erReject(t, rows[:i], event, 'a', 0, valid) })
			}
		})
	}
	t.Run("16", func(t *testing.T) {
		rows := erObsolete(t, "expanded")
		i := erIndex(rows, 16)
		present := rows[i].with(nil)
		erReject(t, rows[:i], present, 'k', 2, rows[i])

		absent := rows[i].absent()
		erReject(t, rows[:i], absent, 'a', 0, rows[i])
	})
}

func erBodyBound(t *testing.T, prefix []entryTestRow, row entryTestRow) {
	t.Helper()
	for _, length := range []uint64{148, 68000157} {
		r := newEntryRetainedReducerV1(LimitsV1{})
		erFeed(t, &r, prefix)
		row.Length = length
		before := r.values.KPair
		reads, err := erStep(&r, row)
		logicalMDBXAssert(t, err == nil && reads == 0, "body at size %d: %v / %d", length, err, reads)
		logicalMDBXAssert(t, r.values.KPair-before == length, "body charge at size %d: %d", length, r.values.KPair-before)
		r.releaseV1()
	}
	event := row
	event.Length++
	erReject(t, prefix, event, 'a', 0, row)
}

func erBindings(t *testing.T) {
	for _, i := range []int{1, 3} {
		t.Run(fmt.Sprintf("applied genesis identity/%d", i+1), func(t *testing.T) {
			rows := erRoles(t, 1, 2, 0)
			if i == 3 {
				rows = erOwed(t, false)
			}
			root, err := mdbx.DecodeRootBindingV1(rows[i].value)
			logicalMDBXAssert(t, err == nil, "binding decode: %v", err)
			root.Endpoint.BlockHash[0]++
			value, err := root.Encode()
			logicalMDBXAssert(t, err == nil, "binding encode: %v", err)
			erReject(t, rows[:i], rows[i].with(value), 'i', 3, rows[i])
		})
	}
	for _, tc := range []struct {
		index int
		depth uint16
		count uint64
		fits  bool
	}{{1, 287, 2, true}, {1, 287, 3, false}, {1, 286, 4, true}, {1, 286, 5, false}, {1, 224, 3, true}, {3, 287, 2, true}, {3, 287, 3, false}} {
		t.Run(fmt.Sprintf("branch depth %d count %d/%d", tc.depth, tc.count, tc.index+1), func(t *testing.T) {
			rows := erBase(t, 3)
			charge, undoOld := uint64(947), uint64(56)
			if tc.index == 3 {
				rows, charge, undoOld = erOwed(t, false), 4477796, 0
			}
			i := tc.index
			rows[i-1] = rows[i-1].with(mdbx.LogicalCounterValue(280, tc.count))
			rows[i] = rows[i].with(erRoot(t, rows[i].IndexCount-1, true, func(b *mdbx.RootBindingV1) {
				b.Top = mdbx.TreeTopV1{Kind: mdbx.TreeTopBranchV1, Node: &mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1, Depth: tc.depth}}
			}))
			if tc.fits {
				erWant(t, rows, LimitsV1{}, charge, undoOld)
			} else {
				erReject(t, rows[:i], rows[i], 'i', 3)
			}
		})
	}
	for _, count := range []uint64{0, 1, 2} {
		for _, kind := range []mdbx.TreeTopKindV1{mdbx.TreeTopEmptyV1, mdbx.TreeTopLeafV1, mdbx.TreeTopBranchV1} {
			rows := erBase(t, 3)
			rows[0] = rows[0].with(mdbx.LogicalCounterValue(count*56, count))
			rows[1] = rows[1].with(erRoot(t, 1, true, func(b *mdbx.RootBindingV1) {
				if count == 0 {
					b.RootDigest = canonicalUTXORoot(nil)
				}
				switch kind {
				case mdbx.TreeTopEmptyV1:
					b.Top = mdbx.TreeTopV1{}
				case mdbx.TreeTopLeafV1:
					return
				case mdbx.TreeTopBranchV1:
					b.Top = mdbx.TreeTopV1{Kind: kind, Node: &mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1}}
				}
			}))
			if uint64(kind) == count {
				erWant(t, rows, LimitsV1{}, 947, 56)
			} else {
				erReject(t, rows[:1], rows[1], 'i', 3)
			}
		}
	}
	rows := erBase(t, 3)
	rows[0] = rows[0].with(mdbx.LogicalCounterValue(0, 0))
	rows[1] = rows[1].with(erRoot(t, 1, true, func(b *mdbx.RootBindingV1) { b.Top = mdbx.TreeTopV1{} }))
	erReject(t, rows[:1], rows[1], 'i', 3)
	for _, i := range []int{1, 3} {
		rows := erBase(t, 3)
		valid := rows[i]
		t.Run(fmt.Sprintf("binding generation for role %d", valid.Role), func(t *testing.T) {
			other := valid
			other.Generation = 9
			other.Key = binary.BigEndian.AppendUint64([]byte{0x11}, other.Generation)
			erReject(t, rows[:i], other, 'i', 3, valid)
		})
	}
	for _, counters := range [][2]uint64{{10, 1}, {100, 0}, {65597, 1}} {
		for _, i := range []int{0, 2} {
			rows := erBase(t, 3)
			erReject(t, rows[:i], rows[i].with(mdbx.LogicalCounterValue(counters[0], counters[1])), 'i', 3)
		}
	}
	for _, field := range []string{"bytes", "current bytes", "pre-genesis map", "pre-genesis count", "applied count", "generation", "database", "chain", "genesis", "original current role", "original lag role", "original database", "original current", "original lag", "evidence", "shared import", "current only", "lag only"} {
		t.Run(field, func(t *testing.T) {
			rows := erBase(t, 3)
			i := 3
			switch field {
			case "bytes":
				rows[3] = rows[3].with(make([]byte, 133))
			case "current bytes":
				i = 1
				rows[0] = rows[0].with(mdbx.LogicalCounterValue(0, 0))
				rows[1] = rows[1].with(make([]byte, 133))
				rows[1].IndexCount = 0
			case "pre-genesis map":
				rows[2] = rows[2].with(mdbx.LogicalCounterValue(56, 1))
			case "pre-genesis count":
				rows[3].IndexCount = 1
			case "applied count":
				i = 1
				rows[1].IndexCount = 3
			case "generation":
				for _, j := range []int{2, 3} {
					rows[j].Generation = 1
					binary.BigEndian.PutUint64(rows[j].Key[1:], 1)
				}
			case "database", "chain", "genesis":
				rows[3] = rows[3].with(erRoot(t, 0, false, func(root *mdbx.RootBindingV1) {
					component := map[string]*[32]byte{"database": &root.DatabaseID, "chain": &root.ChainID, "genesis": &root.GenesisHash}[field]
					component[0]++
				}))
			default:
				erImport(t, rows, field)
				if field == "original current role" {
					i = 1
				}
			}
			switch field {
			case "shared import", "current only", "lag only":
				erWant(t, rows, LimitsV1{}, 947, 56)
			default:
				erReject(t, rows[:i], rows[i], 'i', 3)
			}
		})
	}
}

func erImport(t *testing.T, rows []entryTestRow, field string) {
	t.Helper()
	for _, i := range []int{1, 3} {
		if i == 1 && field == "lag only" || i == 3 && field == "current only" {
			continue
		}
		rows[i] = rows[i].with(erRoot(t, 1, i == 1, func(root *mdbx.RootBindingV1) {
			ref := mdbx.TreeImportReferenceV1{OriginalDatabaseID: [32]byte{7}, OriginalCurrentID: 8, OriginalLagID: 9, OriginalRole: mdbx.TreeOriginalRoleV1((i + 1) / 2), EvidenceID: [32]byte{10}}
			switch {
			case i == 1 && field == "original current role":
				ref.OriginalRole = 2
			case i == 3 && field == "original lag role":
				ref.OriginalRole = 1
			case i == 3 && field == "original database":
				ref.OriginalDatabaseID[0]++
			case i == 3 && field == "original current":
				ref.OriginalCurrentID--
			case i == 3 && field == "original lag":
				ref.OriginalLagID++
			case i == 3 && field == "evidence":
				ref.EvidenceID[0]++
			}
			root.Assurance = mdbx.TreeAssuranceV1{Kind: 2, Import: &ref}
		}))
	}
}

func erOrder(t *testing.T) {
	pre := erRoles(t, 1, 2, 0)
	zHash := [32]byte{}
	header := erRow(6, 1, 0, zHash, 1)
	genesis := append(slices.Clone(pre), header)
	genesis = append(genesis, erCapture(3, 1, [32]byte{2}, 150, false)...)
	erWant(t, genesis, LimitsV1{}, 148+148+150, 0)
	erReject(t, genesis[:5], erCapture(3, 0, [32]byte{2}, 150, false)[0], 'a', 0)
	erReject(t, pre, erUndo(5, 1, 0, [32]byte{1})[0], 'a', 0)
	pre[0] = pre[0].with(mdbx.LogicalCounterValue(0, 0))
	pre[1] = pre[1].with(erRoot(t, 0, false, nil))
	pre[1].IndexCount, header.Count = 0, 0
	erReject(t, pre, header, 'a', 0)
	rows := erObsolete(t, "expanded")
	z, h := [32]byte{}, [32]byte{9}
	s6, s7, s9, s11, s19, s17, s20 := erIndex(rows, 6), erIndex(rows, 7), erIndex(rows, 9), erIndex(rows, 11), erIndex(rows, 19), erIndex(rows, 17), erIndex(rows, 20)
	tooMany, tooFew := rows[s6], rows[s6]
	tooMany.Count++
	tooFew.Count--
	s23 := erIndex(rows, 23)
	fakeSide := erCapture(5, 2, h, 150, true)
	distinct := rows[s20]
	distinct.Hash = h
	distinct.Key = h[:]
	dependent := erRow(20, 3, 1, [32]byte{2}, 148)
	invalid := erObsolete(t, "invalid")
	i := erIndex(invalid, 17)
	rolling := erRolling(t)
	link := erIndex(rolling, 15)
	erReject(t, rolling[:link+1], erRow(19, 3, 0, z, 0).absent(), 'a', 0)
	sideOnly := newEntryRetainedReducerV1(LimitsV1{})
	erFeed(t, &sideOnly, rolling[:link+1])
	out, f, raw := sideOnly.finalizeV1(nil, nil)
	erZero(t, out)
	erCheck(t, f, 'a', nil)
	logicalMDBXAssert(t, f.Source == nil && raw == nil, "incomplete SIDE prefix provenance %+v / %v", f, raw)
	otherAggregate := rows[s6]
	otherAggregate.Generation++
	nextCapture := erCapture(5, 2, h, 150, false)
	s18 := erIndex(rows, 18)
	higherReverse := append(slices.Clone(rows[:s18]), rows[s18+1])
	for _, tc := range []struct {
		name        string
		before      []entryTestRow
		event, next entryTestRow
	}{
		{"aggregate generation", rows[:s6], otherAggregate, rows[s6]},
		{"capture generation", rows[:s19], erCapture(6, 2, h, 150, false)[0], nextCapture[0]},
		{"capture body identity", rows[:s11+1], erRow(12, 5, 1, h, 150), rows[s11+1]},
		{"capture link identity", rows[:s11+2], erRow(13, 5, 2, rows[s11].Hash, 104), rows[s11+2]},
		{"descending raw key", higherReverse, rows[s18], rows[s18+2]},
		{"backward raw family", rows[:s17+1], rows[s17-1], rows[s17+1]},
	} {
		t.Run(tc.name, func(t *testing.T) { erReject(t, tc.before, tc.event, 'a', 0, tc.next) })
	}
	for _, tc := range []struct {
		name   string
		before []entryTestRow
		event  entryTestRow
	}{
		{"role successor", nil, rows[1]},
		{"lag successor", rows[:2], rows[3]},
		{"omit aggregate", rows[:s6], rows[s7]},
		{"5 then 11", rows[:s6], rows[s11]},
		{"4 then 11", rows[:4], rows[s11]},
		{"aggregate count", rows[:s6], tooMany},
		{"aggregate count low", rows[:s6], tooFew},
		{"repeated aggregate", rows[:s6+1], rows[s6]},
		{"repeated closed old undo", rows[:s6], rows[4]},
		{"canonical body order", append(slices.Clone(rows[:s7]), erRow(8, 1, 0, h, 148)), rows[s7]},
		{"canonical undo order", append(slices.Clone(rows[:s9]), erUndo(10, 1, 0, h)[0]), rows[s9]},
		{"decreasing canonical height", append(slices.Clone(rows[:s7]), rows[s7+1]), rows[s7]},
		{"11 then 13", rows[:s11+1], rows[s11+2]},
		{"11 then 12 then 12", rows[:s11+2], rows[s11+1]},
		{"rolling 11 then 15", rolling[:link-1], rolling[link]},
		{"rolling 11 then 14 then 14", rolling[:link], rolling[link-1]},
		{"11 then 12 then 11", rows[:s11+2], nextCapture[0]},
		{"11 then 11", rows[:s11+1], nextCapture[0]},
		{"late SIDE body", append(slices.Clone(rows[:s19]), fakeSide[0]), fakeSide[1]},
		{"decreasing capture height", append(slices.Clone(rows[:s19]), nextCapture...), rows[s11]},
		{"repeated capture height", rows[:s19], rows[s11]},
		{"repeated obsolete", rows, erRow(19, 3, 0, z, 0).absent()},
		{"decreasing obsolete", rows, erRow(19, 2, 0, z, 0).absent()},
		{"second root", rows, rows[len(rows)-1]},
		{"obsolete other generation", rows[:s19+1], erRow(16, 4, 0, z, 0).with(erUTXO(0))},
		{"obsolete before counter", rows[:s19], rows[s19+1]},
		{"Source 23 branch before leaf", append(slices.Clone(rows[:s23]), rows[s23+1]), rows[s23]},
		{"Source 23 leaf twice", rows[:s23+1], rows[s23]},
		{"orphan header", rows[:s17], dependent},
		{"invalid forward header", invalid[:i+1], erRow(20, 3, 0, z, 148)},
		{"mismatched header", rows[:s20], distinct},
		{"mismatched header height", rows[:s20], erRow(20, 3, 3, rows[s20].Hash, 148)},
		{"late header", append(slices.Clone(rows[:s20]), rows[s20+1]), rows[s20]},
		{"repeated raw key", rows[:s17], rows[s17-1]},
	} {
		t.Run(tc.name, func(t *testing.T) { erReject(t, tc.before, tc.event, 'a', 0) })
	}
	proved, reverse := rows[:s17+1], invalid[i+1]
	body := erRow(21, 3, 1, [32]byte{2}, 150)
	undo := erUndo(22, 3, 1, body.Hash)[0]
	invalidAfterProved := invalid[i]
	invalidAfterProved.Key = erKey(3, 2, 16)
	stale := append(slices.Clone(proved), invalidAfterProved)
	for _, event := range []entryTestRow{dependent, body, undo} {
		t.Run(fmt.Sprintf("%d/stale projection", event.Source), func(t *testing.T) {
			erReject(t, stale, event, 'a', 0, reverse)
		})
	}
	afterUndo := append(slices.Clone(proved), undo)
	for _, family := range []struct {
		event, invalid, wrongHash, wrongHeight, next entryTestRow
		late                                         []entryTestRow
	}{
		{body, erRow(21, 3, 0, z, 150), erRow(21, 3, 1, h, 150), erRow(21, 3, 2, body.Hash, 150), reverse, afterUndo},
		{undo, erUndo(22, 3, 0, z)[0], erUndo(22, 3, 1, h)[0], erUndo(22, 3, 2, body.Hash)[0], invalid[i+2], append(slices.Clone(afterUndo), reverse)},
	} {
		for _, tc := range []struct {
			name        string
			before      []entryTestRow
			event, next entryTestRow
		}{
			{"orphan", rows[:s17], family.event, rows[s17]},
			{"after invalid", invalid[:i+1], family.invalid, reverse},
			{"mismatched hash", proved, family.wrongHash, family.event},
			{"mismatched height", proved, family.wrongHeight, family.event},
			{"late", family.late, family.event, family.next},
			{"repeated", append(slices.Clone(proved), family.event), family.event, reverse},
		} {
			t.Run(fmt.Sprintf("%d/%s dependent", family.event.Source, tc.name), func(t *testing.T) {
				erReject(t, tc.before, tc.event, 'a', 0, tc.next)
			})
		}
	}
	for _, cut := range []int{3, 5, s6, s11, s11 + 2, len(rows) - 1} {
		r := newEntryRetainedReducerV1(LimitsV1{})
		erFeed(t, &r, rows[:cut])
		out, f, raw := r.finalizeV1(nil, nil)
		erZero(t, out)
		erCheck(t, f, 'a', nil)
		logicalMDBXAssert(t, raw == nil && f.Source == nil, "incomplete stream provenance: %+v / %v", f, raw)
	}
}

func erUndoPrefix(t *testing.T, s uint8) ([]entryTestRow, uint64, uint64, [32]byte) {
	t.Helper()
	rows := erBase(t, 5)
	switch s {
	case 5:
		return rows[:4], 1, 1, [32]byte{1}
	case 9:
		rolling := erRolling(t)
		i := erIndex(rolling, 9) + 1
		return rolling[:i], rolling[i].Generation, rolling[i].Height, rolling[i].Hash
	case 10:
		owed := erOwed(t, false)
		i := erIndex(owed, 10)
		return owed[:i], owed[i].Generation, owed[i].Height, owed[i].Hash
	default:
		h := [32]byte{2}
		return append(rows, erRow(19, 3, 0, [32]byte{}, 0).absent(), erRow(17, 3, 1, h, 104)), 3, 1, h
	}
}

func erSpentOutput(t *testing.T) {
	for _, owner := range []struct {
		source uint8
		pair   uint64
		old    uint64
	}{{5, 4477796 + 89, 89}, {9, 4477944 + 33, 0}, {10, 4477796 + 33, 0}} {
		rows := erOwed(t, owner.source == 9)
		i := erIndex(rows, owner.source)
		manifest := rows[i]
		if owner.source == 5 {
			undo := erUndo(5, manifest.Generation, manifest.Height, manifest.Hash, 0)
			rows = slices.Replace(rows, i, i+1, undo...)
		}
		entry := rows[i+1]
		value, err := (mdbx.UTXOValue{Value: 1, CovenantType: COV_TYPE_P2PK, CovenantData: validP2PKCovenantData()}).Encode()
		logicalMDBXAssert(t, err == nil, "spent output encoding: %v", err)
		for _, tc := range []struct {
			name     string
			age      uint64
			coinbase byte
			covenant uint16
			valid    bool
		}{
			{"mature", 100, 1, COV_TYPE_P2PK, true},
			{"immature", 99, 1, COV_TYPE_P2PK, false},
			{"ordinary", 99, 0, COV_TYPE_P2PK, true},
			{"anchor", 99, 0, COV_TYPE_ANCHOR, false},
			{"DA commitment", 99, 0, COV_TYPE_DA_COMMIT, false},
		} {
			t.Run(fmt.Sprintf("%d/%s", owner.source, tc.name), func(t *testing.T) {
				row := entry.with(bytes.Clone(value))
				row.Key = bytes.Clone(entry.Key)
				binary.LittleEndian.PutUint16(row.value[8:], tc.covenant)
				binary.LittleEndian.PutUint64(row.value[len(row.value)-9:], row.Height-tc.age)
				row.value[len(row.value)-1] = tc.coinbase
				if tc.valid {
					rows[i+1] = row
					erWant(t, rows, LimitsV1{}, owner.pair, owner.old)
				} else {
					erReject(t, rows[:i+1], row, 'i', 3, entry)
				}
			})
		}
	}
}

func erUndoFailures(t *testing.T) {
	rows := erBase(t, 3)
	i := erIndex(rows, 9)
	for _, offset := range []int{9, 24, 28, 32} {
		row := rows[i].with(bytes.Clone(rows[i].value))
		row.value[offset]++
		erReject(t, rows[:i], row, 'i', 3, rows[i])
	}
	for _, imported := range []bool{false, true} {
		for _, vout := range []uint32{1023, 1024} {
			rows := erBase(t, 3)
			if imported {
				erImport(t, rows, "current only")
			}
			entry := erIndex(rows, 5) + 1
			binary.BigEndian.PutUint32(rows[entry].Key[37:], 1023)
			binary.BigEndian.PutUint32(rows[entry].Key[73:], vout)
			if imported || vout == 1023 {
				erWant(t, rows, LimitsV1{}, 947, 56)
			} else {
				erReject(t, rows[:entry], rows[entry], 'i', 3)
			}
		}
	}
	for _, s := range []uint8{5, 9, 10, 22} {
		t.Run(fmt.Sprint(s), func(t *testing.T) {
			base, g, h, hash := erUndoPrefix(t, s)
			empty := erUndo(s, g, h, hash)[0]
			binary.BigEndian.PutUint32(empty.value[25:], 1)
			closed := newEntryRetainedReducerV1(LimitsV1{})
			erFeed(t, &closed, append(slices.Clone(base), empty))
			logicalMDBXAssert(t, !closed.undoOpen, "empty undo remains open")
			maxInputs := erUndo(s, g, h, hash, 0)[0]
			binary.BigEndian.PutUint32(maxInputs.value[25:], 2)
			binary.BigEndian.PutUint32(maxInputs.value[29:], MAX_TX_INPUTS)
			openMax := newEntryRetainedReducerV1(LimitsV1{})
			erFeed(t, &openMax, append(slices.Clone(base), maxInputs))
			logicalMDBXAssert(t, openMax.undoOpen, "max-input undo did not stay open")
			openMax.releaseV1()
			for _, tc := range []struct {
				name        string
				at, advance int
				access      uint8
				change      func(*entryTestRow)
			}{
				{"open manifest", 0, 1, 2, func(*entryTestRow) {}},
				{"key width", 0, 0, 2, func(e *entryTestRow) { e.Key = e.Key[:31] }},
				{"entry key width", 1, 1, 2, func(e *entryTestRow) { e.Key = append(e.Key, 0) }},
				{"manifest tag", 0, 0, 2, func(e *entryTestRow) { e.Key[32] = 1 }},
				{"entry tag", 1, 1, 2, func(e *entryTestRow) { e.Key[32] = 0 }},
				{"hash", 0, 0, 2, func(e *entryTestRow) { e.Key[0]++ }},
				{"manifest width", 0, 0, 2, func(e *entryTestRow) { e.Length-- }},
				{"version", 0, 0, 3, func(e *entryTestRow) { e.value[0] = 2 }},
				{"height", 0, 0, 3, func(e *entryTestRow) { e.value[8]++ }},
				{"zero transactions", 0, 0, 3, func(e *entryTestRow) { clear(e.value[25:29]) }},
				{"transaction limit", 0, 0, 3, func(e *entryTestRow) { binary.BigEndian.PutUint32(e.value[25:], 1545455) }},
				{"spent limit", 0, 0, 3, func(e *entryTestRow) {
					binary.BigEndian.PutUint32(e.value[25:], 406)
					binary.BigEndian.PutUint32(e.value[29:], 414635)
				}},
				{"coinbase coordinate", 1, 1, 3, func(e *entryTestRow) { e.Key[36] = 0 }},
				{"transaction coordinate limit", 1, 1, 3, func(e *entryTestRow) { e.Key[36] = 3 }},
				{"duplicate coordinate", 2, 2, 3, func(e *entryTestRow) { e.Key[40] = 0 }},
				{"descending coordinate", 2, 2, 3, func(e *entryTestRow) { e.Key[40] = 0 }},
				{"duplicate outpoint", 3, 3, 3, func(e *entryTestRow) { e.Key[41] = 1 }},
				{"entry before manifest", 1, 0, 2, func(*entryTestRow) {}},
				{"entry too short", 1, 1, 2, func(e *entryTestRow) { e.Length = 19 }},
				{"entry too long", 1, 1, 2, func(e *entryTestRow) { e.Length = 65561 }},
				{"entry encoding", 1, 1, 3, func(e *entryTestRow) { e.value[19] = 2 }},
				{"input index", 1, 1, 3, func(e *entryTestRow) { binary.BigEndian.PutUint32(e.Key[37:], 1024) }},
				{"same block output", 1, 1, 3, func(e *entryTestRow) { binary.LittleEndian.PutUint64(e.value[11:], h) }},
				{"future output", 1, 1, 3, func(e *entryTestRow) { binary.LittleEndian.PutUint64(e.value[11:], h+1) }},
				{"coinbase only spends", 0, 0, 3, func(e *entryTestRow) { binary.BigEndian.PutUint32(e.value[25:], 1) }},
				{"too many inputs", 0, 0, 3, func(e *entryTestRow) {
					binary.BigEndian.PutUint32(e.value[25:], 2)
					binary.BigEndian.PutUint32(e.value[29:], 1025)
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					sizes := []int{0, 1}
					if tc.name == "duplicate outpoint" {
						sizes = append(sizes, 0)
					}
					undo := erUndo(s, g, h, hash, sizes...)
					event := undo[tc.at]
					if tc.name == "descending coordinate" {
						undo[1].Key[40] = 2
					}
					event.Key = bytes.Clone(event.Key)
					event.value = bytes.Clone(event.value)
					tc.change(&event)
					want := byte('i')
					if s == 22 {
						want = 'k'
					}
					erReject(t, append(slices.Clone(base), undo[:tc.advance]...), event, want, tc.access, undo[tc.at])
				})
			}
			for _, tc := range []struct {
				sizes  []int
				charge uint64
			}{{[]int{0, 1}, 113}, {[]int{65536}, 65596}, {nil, 0}} {
				r := newEntryRetainedReducerV1(LimitsV1{})
				erFeed(t, &r, base)
				k, u := r.values.KPair, r.values.UndoOld
				undo := erUndo(s, g, h, hash, tc.sizes...)
				erFeed(t, &r, undo)
				if s == 5 {
					u += tc.charge
				}
				logicalMDBXAssert(t, r.values.KPair == k+tc.charge && r.values.UndoOld == u && !r.undoOpen && r.undo.outpoints == nil, "closed undo K/U/open=%d/%d/%v", r.values.KPair, r.values.UndoOld, r.undoOpen)
				want := byte('i')
				if s == 22 {
					want = 'k'
				}
				if len(undo) > 1 {
					erReject(t, append(slices.Clone(base), undo...), undo[1], want, 2)
				}
			}
		})
	}
}

func erOptionalUndoAbsence(t *testing.T) {
	base, g, h, hash := erUndoPrefix(t, 22)
	undo := erUndo(22, g, h, hash, 0)
	manifest := undo[0].absent()
	t.Run("manifest", func(t *testing.T) {
		root := erRow(24, g, 0, [32]byte{}, 1)
		erWant(t, append(slices.Clone(base), manifest, root), LimitsV1{}, 1091, 56)
	})
	t.Run("entry", func(t *testing.T) {
		entry := undo[1].absent()
		erReject(t, append(slices.Clone(base), undo[0]), entry, 'a', 0, undo[1])
	})
	for _, tc := range []struct {
		name string
		edit func(*entryTestRow)
	}{
		{"wrong tag", func(e *entryTestRow) { e.Key[32] = 1 }},
		{"different hash", func(e *entryTestRow) { e.Key[0]++ }},
		{"short key", func(e *entryTestRow) { e.Key = e.Key[:32] }},
		{"nonzero length", func(e *entryTestRow) { e.Length = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := manifest
			row.Key = bytes.Clone(row.Key)
			tc.edit(&row)
			erReject(t, base, row, 'a', 0, manifest)
		})
	}
}

func erUndoFamilyBoundary(t *testing.T) {
	owed := erOwed(t, false)
	for _, source := range []uint8{5, 9, 10} {
		t.Run(fmt.Sprint(source), func(t *testing.T) {
			rows := owed
			i := erIndex(rows, source)
			switch source {
			case 9:
				rows = erRolling(t)
				i = erIndex(rows, source) + 1
			case 10:
				row := rows[i]
				earlier := erUndo(source, row.Generation, row.Height-1, erForkHash(row.Height-1, 6))[0]
				rows = slices.Insert(slices.Clone(rows), i, earlier)
			}
			erOpenUndoBoundary(t, rows[:i], rows[i], rows[i+1])
		})
	}
	t.Run("disposable", func(t *testing.T) {
		base, g, h, hash := erUndoPrefix(t, 22)
		undo := erUndo(22, g, h, hash, 0)
		other := erUndo(22, g, h+1, erForkHash(h+1, 7))[0]
		erReject(t, append(base, undo[0]), other, 'a', 0, undo[1])
	})
	t.Run("post-closure late entry", func(t *testing.T) {
		prefix := erBase(t, 3)[:6]
		closed := prefix[4]
		logicalMDBXAssert(t, closed.Source == 5 && prefix[5].Source == 5 && len(prefix[5].Key) == 77, "closed source 5 prefix shape")
		lateSrc9 := erUndo(9, closed.Generation, closed.Height, closed.Hash, 0)[1]
		f9 := erReject(t, prefix, lateSrc9, 'a', 0)
		logicalMDBXAssert(t, f9.Source == nil, "late source 9 entry carried native source: %+v", f9)
		lateOtherPoint := erUndo(5, closed.Generation, 2, [32]byte{0x99}, 0)[1]
		f5 := erReject(t, prefix, lateOtherPoint, 'a', 0)
		logicalMDBXAssert(t, f5.Source == nil, "late different-point entry carried native source: %+v", f5)
	})
}

func erOpenUndoBoundary(t *testing.T, base []entryTestRow, first, next entryTestRow) {
	t.Helper()
	r := newEntryRetainedReducerV1(LimitsV1{})
	erFeed(t, &r, append(slices.Clone(base), first, next))
	r.releaseV1()

	t.Run("required absent manifest", func(t *testing.T) {
		row := first.absent()
		erReject(t, base, row, 'a', 0, first)
	})
	open := erUndo(first.Source, first.Generation, first.Height, first.Hash, 0)
	prefix := append(slices.Clone(base), open[0])
	t.Run("next manifest", func(t *testing.T) {
		f := erReject(t, prefix, next, 'i', 2, open[1])
		logicalMDBXAssert(t, f.Cause.Error() == "invalid ENTRY undo manifest", "open-family cause %v", f.Cause)
	})
	for _, field := range []struct {
		name   string
		offset int
	}{{"manifest tag", 32}, {"manifest hash", 0}} {
		t.Run(field.name, func(t *testing.T) {
			row := next
			row.Key = bytes.Clone(row.Key)
			row.Key[field.offset]++
			f := erReject(t, prefix, row, 'i', 2, open[1])
			logicalMDBXAssert(t, f.Cause.Error() == "invalid ENTRY undo key", "undo key cause %v", f.Cause)
		})
	}
	group := uint8(9)
	if first.Source == 9 {
		group = 10
	}
	wrongHeight := first.Height + 1
	if first.Source != 5 {
		wrongHeight = first.Height - 1
	}
	for _, tc := range []struct {
		name string
		row  entryTestRow
	}{
		{"other generation", erUndo(first.Source, first.Generation+1, next.Height, next.Hash)[0]},
		{"other group", erUndo(group, next.Generation, next.Height, next.Hash)[0]},
		{"wrong height direction", erUndo(first.Source, next.Generation, wrongHeight, erForkHash(wrongHeight, 6))[0]},
		{"same height different hash", erUndo(first.Source, next.Generation, first.Height, next.Hash)[0]},
		{"different family entry", erUndo(first.Source, next.Generation, next.Height, next.Hash, 0)[1]},
		{"entry at another height", erUndo(first.Source, next.Generation, 7, first.Hash, 0)[1]},
	} {
		t.Run(tc.name, func(t *testing.T) { erReject(t, prefix, tc.row, 'a', 0, open[1]) })
	}
}

func erStateEntry(t *testing.T) {
	rows := erObsolete(t, "expanded")
	i := erIndex(rows, 16)
	valid := rows[i]
	for _, size := range []int{8, 43, 45, 2022, 32742} {
		row := valid
		row.Key = erKey(3, 0, size)
		f := erReject(t, rows[:i], row, 'k', 2)
		logicalMDBXAssert(t, f.Cause.Error() == "invalid ENTRY UTXO key width", "key diagnostic %v", f.Cause)
	}
	t.Run("key exceeds physical limit", func(t *testing.T) {
		row := valid
		row.Key = erKey(valid.Generation, 0, 32743)
		erReject(t, rows[:i], row, 'a', 0)
	})
	for _, size := range []uint64{19, 65561} {
		row := valid
		row.Length = size
		f := erReject(t, rows[:i], row, 'k', 2)
		logicalMDBXAssert(t, f.Cause.Error() == "invalid ENTRY UTXO value width", "value diagnostic %v", f.Cause)
	}
	row := valid
	row.Key = erKey(3, 0, 43)
	row.Length = 19
	f := erReject(t, rows[:i], row, 'k', 2)
	logicalMDBXAssert(t, f.Cause.Error() == "invalid ENTRY UTXO key width", "key and value diagnostic %v", f.Cause)
	for _, key := range [][]byte{make([]byte, 7), erKey(4, 0, 43)} {
		row.Key = key
		erReject(t, rows[:i], row, 'a', 0)
	}
	row = valid
	row.value = bytes.Clone(row.value)
	row.value[19] = 2
	_, cause := mdbx.DecodeUTXOValue(row.value)
	f = erReject(t, rows[:i], row, 'k', 3)
	logicalMDBXAssert(t, any(f.Cause) == any(cause), "decode cause %v, want exact %v", f.Cause, cause)
	rows[i] = valid.with(erUTXO(65536))
	erWant(t, rows, LimitsV1{}, 2044-56+65596, 56)
}

func erArithmetic(t *testing.T) {
	bound := uint64(math.MaxUint64) / 148
	charge, err := entryRetainedTariffV1(mdbx.EntryInventoryRowV1{Source: 6, Count: bound})
	logicalMDBXAssert(t, charge == 148*bound && err == nil, "header frontier %d / %v", charge, err)
	charge, err = entryRetainedTariffV1(mdbx.EntryInventoryRowV1{Source: 6, Count: bound + 1})
	logicalMDBXAssert(t, charge == 0 && any(err) == any(errRetainedArithmetic), "header overflow %d / %v", charge, err)
	rows := erBase(t, 3)
	for _, owner := range []string{"pair", "undo"} {
		for _, excess := range []uint64{0, 1} {
			r := newEntryRetainedReducerV1(LimitsV1{})
			erFeed(t, &r, rows[:5])
			target := &r.values.KPair
			if owner == "undo" {
				target = &r.values.UndoOld
			}
			*target = math.MaxUint64 - 56 + excess
			before := r.values
			read, e := erStep(&r, rows[5])
			logicalMDBXAssert(t, read == 20, "overflow input read %d", read)
			if excess == 0 {
				logicalMDBXAssert(t, e == nil && *target == math.MaxUint64, "addition frontier %d / %v", *target, e)
				continue
			}
			logicalMDBXAssert(t, any(e) == any(errRetainedArithmetic) && r.values == before, "addition overflow %d / %v", *target, e)
			out, f, _ := r.finalizeV1(nil, e)
			erZero(t, out)
			erCheck(t, f, 'k', e)
		}
	}
	s7 := erIndex(rows, 7)
	for _, excess := range []uint64{0, 1} {
		r := newEntryRetainedReducerV1(LimitsV1{})
		erFeed(t, &r, rows[:s7])
		r.values.KPair = math.MaxUint64 - 148 + excess
		before := r.values
		_, e := erStep(&r, rows[s7])
		if excess == 0 {
			logicalMDBXAssert(t, e == nil && r.values.KPair == math.MaxUint64, "tariff frontier %d / %v", r.values.KPair, e)
			continue
		}
		logicalMDBXAssert(t, any(e) == any(errRetainedArithmetic) && r.values == before, "tariff overflow %d / %v", r.values.KPair, e)
		out, f, _ := r.finalizeV1(nil, e)
		erZero(t, out)
		erCheck(t, f, 'k', e)
	}
}

func erReads(t *testing.T) {
	t.Run("reuse", erReadReuse)
	primitive := fmt.Errorf("direct read: %w", syscall.EIO)
	var typedNil *mdbx.EngineError
	wrapped := fmt.Errorf("visitor: %w", primitive)
	for _, tc := range []struct {
		name             string
		read, raw, cause error
		second           bool
	}{
		{"short", nil, nil, io.ErrUnexpectedEOF, false},
		{"end", io.EOF, io.EOF, io.EOF, false},
		{"ignored", primitive, nil, primitive, false},
		{"wrapped", wrapped, primitive, wrapped, false},
		{"typed nil", typedNil, typedNil, nil, false},
		{"second chunk", primitive, wrapped, primitive, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := erObsolete(t, "expanded")
			i := erIndex(rows, 16)
			row := rows[i]
			if tc.second {
				row = row.with(erUTXO(65536))
			}
			r := newEntryRetainedReducerV1(LimitsV1{})
			erFeed(t, &r, rows[:i])
			before, calls := r.values, 0
			err := r.stepV1(row.EntryInventoryRowV1, func(dst []byte, off uint64) (int, error) {
				calls++
				if tc.second && calls == 1 {
					logicalMDBXAssert(t, off == 0 && len(dst) == 65536, "first chunk %d/%d", off, len(dst))
					return copy(dst, row.value), nil
				}
				offset, length := uint64(0), 20
				if tc.second {
					offset, length = 65536, 24
				}
				logicalMDBXAssert(t, off == offset && len(dst) == length, "read request %d/%d, expected %d/%d", off, len(dst), offset, length)
				return len(dst) - 1, tc.read
			})
			reads, again := erStep(&r, rows[i+1])
			want := 1
			if tc.second {
				want = 2
			}
			logicalMDBXAssert(t, err != nil && any(again) == any(err) && reads == 0 && r.values == before && calls == want, "read refusal %v next %v/%d calls %d", err, again, reads, calls)
			out, f, raw := r.finalizeV1(nil, tc.raw)
			erZero(t, out)
			class := byte('e')
			if tc.cause == nil {
				class = 'a'
			}
			erCheck(t, f, class, tc.cause)
			logicalMDBXAssert(t, f.Source == nil && any(raw) == any(tc.raw), "read/API provenance %+v / %v", f, raw)
		})
	}
	t.Run("read contract", func(t *testing.T) {
		rows := erObsolete(t, "expanded")
		i := erIndex(rows, 16)
		for _, tc := range []struct {
			name  string
			read  func([]byte, uint64) (int, error)
			class byte
			cause error
		}{
			{"overread", func(dst []byte, _ uint64) (int, error) { return len(dst) + 1, nil }, 'e', io.ErrUnexpectedEOF},
			{"full with error", func(dst []byte, _ uint64) (int, error) { return copy(dst, rows[i].value), primitive }, 'e', primitive},
			{"nil reader", nil, 'a', nil},
		} {
			r := newEntryRetainedReducerV1(LimitsV1{})
			erFeed(t, &r, rows[:i])
			err := r.stepV1(rows[i].EntryInventoryRowV1, tc.read)
			logicalMDBXAssert(t, err != nil, "%s accepted", tc.name)
			out, f, _ := r.finalizeV1(nil, nil)
			erZero(t, out)
			erCheck(t, f, tc.class, tc.cause)
		}
	})
	for _, e := range []error{primitive, wrapped, errors.Join(primitive, io.EOF), typedNil} {
		r := newEntryRetainedReducerV1(LimitsV1{})
		erFeed(t, &r, erBase(t, 3))
		out, f, raw := r.finalizeV1(nil, e)
		erZero(t, out)
		class := byte('e')
		if any(e) == any(typedNil) {
			class = 'a'
		}
		erCheck(t, f, class, e)
		logicalMDBXAssert(t, any(raw) == any(e) && f.Source == nil, "raw refusal %+v / %v", f, raw)
		out2, f2, _ := r.finalizeV1(nil, nil)
		erZero(t, out2)
		logicalMDBXAssert(t, f2 != nil, "second finalize after raw refusal")
	}
	var zero entryRetainedReducerV1
	firstRow := erBase(t, 3)[0]
	readFirst := func(b []byte, o uint64) (int, error) { return copy(b, firstRow.value[o:]), nil }
	logicalMDBXAssert(t, zero.stepV1(firstRow.EntryInventoryRowV1, readFirst) != nil, "zero reducer step admitted")
	outZ, fZ, _ := zero.finalizeV1(nil, nil)
	erZero(t, outZ)
	erCheck(t, fZ, 'a', nil)
	released := newEntryRetainedReducerV1(LimitsV1{})
	erFeed(t, &released, erBase(t, 3))
	released.releaseV1()
	logicalMDBXAssert(t, released.stepV1(firstRow.EntryInventoryRowV1, readFirst) != nil, "released reducer step admitted")
	out, f, _ := released.finalizeV1(nil, nil)
	erZero(t, out)
	erCheck(t, f, 'a', nil)
	t.Run("native current read", func(t *testing.T) {
		for _, raw := range []error{nil, wrapped} {
			rows := erObsolete(t, "expanded")
			i := erIndex(rows, 16)
			r := newEntryRetainedReducerV1(LimitsV1{})
			erFeed(t, &r, rows[:i])
			side := erNative(16, 3, 0, 3, 1)
			e := rows[i]
			err := r.stepV1(e.EntryInventoryRowV1, func(buf []byte, offset uint64) (int, error) {
				logicalMDBXAssert(t, len(buf) == 20 && offset == 0, "current read %d/%d", len(buf), offset)
				side.Generation, side.Key, side.SourceError = e.Generation, bytes.Clone(e.Key), primitive
				return 0, primitive
			})
			logicalMDBXAssert(t, any(err) == any(primitive), "callback refusal %v", err)
			erNativeWant(t, &r, &side, raw, 'b', primitive)
		}
	})
}

func erReadReuse(t *testing.T) {
	rows := erObsolete(t, "expanded")
	i := erIndex(rows, 16)
	second := rows[i].with(erUTXO(1))
	second.Key = bytes.Clone(second.Key)
	second.Key[43] = 1
	r := newEntryRetainedReducerV1(LimitsV1{})
	erFeed(t, &r, rows[:i])

	var backing [2]*byte
	for index, row := range [2]entryTestRow{rows[i], second} {
		calls := 0
		err := r.stepV1(row.EntryInventoryRowV1, func(dst []byte, offset uint64) (int, error) {
			calls++
			logicalMDBXAssert(t, offset == 0 && len(dst) == 20+index, "state read %d at offset %d with length %d", index, offset, len(dst))
			backing[index] = &dst[0]
			return copy(dst, row.value), nil
		})
		logicalMDBXAssert(t, err == nil && calls == 1, "state read %d made %d callbacks: %v", index, calls, err)
	}
	logicalMDBXAssert(t, backing[0] != nil && backing[0] == backing[1], "current-row read backing changed")
	erFeed(t, &r, rows[i+1:])
	out, failure, raw := r.finalizeV1(nil, nil)
	values, complete := out.ValuesV1()
	logicalMDBXAssert(t, complete && failure == nil && raw == nil && values.KPair == 2101 && values.UndoOld == 56,
		"state reads produced complete=%v K=%d U=%d failure=%+v raw=%v", complete, values.KPair, values.UndoOld, failure, raw)
}

func erNative(s, a, role, access, obs uint8) mdbx.EntryInventoryFailureV1 {
	f := mdbx.EntryInventoryFailureV1{Source: s, Artifact: a, Role: role, Access: access, Observation: obs, Generation: 5, Height: 15, Hash: [32]byte{0x55}}
	if obs == 1 {
		f.SourceError = syscall.EIO
	}
	if a == 1 {
		f.Generation, f.Height, f.Hash, f.Key = 0, 0, [32]byte{}, []byte{2}
		return f
	}
	switch a {
	case 2, 11:
		f.Height, f.Hash = 0, [32]byte{}
		kind := byte(0x10)
		if a == 11 {
			kind = 0x11
		}
		f.Key = binary.BigEndian.AppendUint64([]byte{kind}, 5)
	case 3, 10:
		f.Height, f.Hash = 0, [32]byte{}
		f.Key = erKey(5, 0, 44)
	case 4, 9:
		f.Key = erKey(5, 15, 16)
		if s == 27 {
			f.Hash = [32]byte{}
		}
	case 5:
		if s == 28 {
			f.Height = 0
		}
		f.Key = erKey(5, 0, 40)
		copy(f.Key[8:], f.Hash[:])
	case 8:
		f.Key = append(bytes.Clone(f.Hash[:]), 0)
	case 12:
		f.Height, f.Hash = 0, [32]byte{}
		f.Key = append([]byte{0x12}, make([]byte, 32)...)
	default:
		f.Key = bytes.Clone(f.Hash[:])
	}
	if access == 2 {
		f.Prefix = erKey(5, 0, 8)
		if a == 8 {
			f.Prefix = bytes.Clone(f.Hash[:])
		} else {
			f.Height, f.Hash = 0, [32]byte{}
		}
		f.Key = bytes.Clone(f.Prefix)
		if obs == 4 {
			f.Key = append(f.Key, 0x6a)
		}
	}
	return f
}

func erNativeWant(t *testing.T, r *entryRetainedReducerV1, side *mdbx.EntryInventoryFailureV1, raw error, class byte, cause error) {
	t.Helper()
	before := *side
	before.Key, before.Prefix = bytes.Clone(side.Key), bytes.Clone(side.Prefix)
	out, f, err := r.finalizeV1(side, raw)
	erZero(t, out)
	erCheck(t, f, class, cause)
	logicalMDBXAssert(t, f.Source == side && any(err) == any(raw) && erSameSource(before, *side), "native source/call error changed: %+v / %v", f, err)
	again, f2, _ := r.finalizeV1(nil, nil)
	erZero(t, again)
	logicalMDBXAssert(t, f2 != nil, "second finalize after native refusal")
	if class == 's' {
		tag := "body"
		if side.Source == 11 {
			tag = "header"
		}
		want := EntryRetainedMetricsDamageV1{side.Generation, side.Height, side.Hash, tag}
		logicalMDBXAssert(t, *f.Damage == want, "selected identity %+v, want %+v", f.Damage, want)
	}
}

func erSameSource(a, b mdbx.EntryInventoryFailureV1) bool {
	request := a.Source == b.Source && a.Artifact == b.Artifact && a.Role == b.Role && a.Access == b.Access && a.Observation == b.Observation
	context := a.Generation == b.Generation && a.Height == b.Height && a.Hash == b.Hash && a.ProjectedHeaderCanonical == b.ProjectedHeaderCanonical
	key := bytes.Equal(a.Key, b.Key) && bytes.Equal(a.Prefix, b.Prefix) && (a.Prefix == nil) == (b.Prefix == nil)
	return request && context && key && any(a.SourceError) == any(b.SourceError)
}

func TestEntryRetainedFailureClassifierV1(t *testing.T) {
	t.Run("native requests", erNativeMatrix)
	t.Run("state seeks", erNativeStateSeeks)
	t.Run("node seeks", erNativeNodeSeeks)
	t.Run("undo seeks", erNativeUndoSeeks)
	t.Run("undo entry reads", erNativeUndoEntryReads)
	t.Run("required header", erNativeRequired)
	t.Run("reservation", erReservation)
}

func erNativeStateSeeks(t *testing.T) {
	base := erNative(16, 3, 0, 2, 1)
	primitive := fmt.Errorf("seek: %w", syscall.EIO)
	base.SourceError = primitive
	raw := fmt.Errorf("visit: %w", primitive)
	key := erKey(5, 0, 44)
	last := bytes.Repeat([]byte{0xff}, 44)
	copy(last, base.Prefix)
	short := append(bytes.Clone(base.Prefix), 0x6a)
	for _, tc := range []struct {
		name  string
		key   []byte
		class byte
	}{
		{"initial prefix", base.Prefix, 'b'},
		{"canonical successor", append(bytes.Clone(key), 0), 'b'},
		{"successor of last outpoint", append(last, 0), 'b'},
		{"short carry", short, 'a'},
		{"bare key", key, 'a'},
		{"nonzero successor suffix", append(bytes.Clone(key), 1), 'a'},
		{"wrong successor generation", append(erKey(6, 0, 44), 0), 'a'},
		{"terminal carry", erKey(6, 0, 8), 'a'},
	} {
		t.Run(tc.name, func(t *testing.T) {
			side := base
			side.Key = bytes.Clone(tc.key)
			var r entryRetainedReducerV1
			erNativeWant(t, &r, &side, raw, tc.class, primitive)
		})
	}
	t.Run("wrong declared prefix", func(t *testing.T) {
		side := base
		side.Prefix = erKey(6, 0, 8)
		var r entryRetainedReducerV1
		erNativeWant(t, &r, &side, raw, 'a', nil)
	})
	t.Run("raw index and reverse seeks", func(t *testing.T) {
		for _, owner := range []struct{ source, artifact uint8 }{{17, 4}, {18, 5}} {
			for _, key := range [][]byte{short, erKey(6, 0, 8)} {
				side := erNative(owner.source, owner.artifact, 0, 2, 1)
				side.Key, side.SourceError = bytes.Clone(key), primitive
				var r entryRetainedReducerV1
				erNativeWant(t, &r, &side, raw, 'b', primitive)
			}
		}
	})
	t.Run("terminal carry arithmetic", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			g     uint64
			key   []byte
			class byte
		}{
			{"carry 0x1ff", 0x1ff, []byte{0, 0, 0, 0, 0, 0, 2}, 'b'},
			{"overwide 0x1ff", 0x1ff, erKey(0x200, 0, 8), 'a'},
			{"carry 5 mismatch", 5, erKey(0x106, 0, 8), 'a'},
			{"max generation", math.MaxUint64, erKey(0, 0, 8), 'a'},
		} {
			side := erNative(17, 4, 0, 2, 1)
			side.Generation, side.Prefix, side.Key, side.SourceError = tc.g, erKey(tc.g, 0, 8), bytes.Clone(tc.key), primitive
			var r entryRetainedReducerV1
			erNativeWant(t, &r, &side, raw, tc.class, primitive)
		}
	})
	t.Run("native refusal after local width error", func(t *testing.T) {
		rows := erObsolete(t, "expanded")
		i := erIndex(rows, 16)
		r := newEntryRetainedReducerV1(LimitsV1{})
		erFeed(t, &r, rows[:i])
		row := rows[i]
		row.Key = bytes.Repeat([]byte{0xff}, 32742)
		binary.BigEndian.PutUint64(row.Key, row.Generation)
		row.Key[8] = 0x69
		reads, local := erStep(&r, row)
		logicalMDBXAssert(t, reads == 0 && retainedCauseV1(local), "local state refusal %v after %d read bytes", local, reads)
		erCheck(t, r.failure, 'k', local)
		want := mdbx.EntryInventoryFailureV1{
			Source: 16, Artifact: 3, Access: 2, Observation: 4, Generation: row.Generation,
			Key: row.Key, Prefix: row.Key[:8],
		}
		logicalMDBXAssert(t, r.failure.Source != nil && erSameSource(*r.failure.Source, want), "local state source %+v", r.failure.Source)

		side := base
		side.Generation = row.Generation
		side.Prefix = erKey(row.Generation, 0, 8)
		side.Key = append(bytes.Clone(side.Prefix), 0x6a)
		erNativeWant(t, &r, &side, raw, 'a', nil)
	})
}

func erNativeNodeSeeks(t *testing.T) {
	node := erKey(5, 0, 46)
	bad := bytes.Clone(node)
	binary.BigEndian.PutUint16(bad[44:], 289)
	for _, tc := range []struct {
		name  string
		key   []byte
		obs   uint8
		class byte
	}{
		{"out of generation positive", erKey(6, 0, 8), 4, 'a'},
		{"decoded node positive", node, 4, 'a'},
		{"bad node code positive", bad, 4, 'k'},
		{"malformed node at key limit", erKey(5, 0, 32742), 4, 'k'},
		{"malformed node above key limit", erKey(5, 0, 32743), 4, 'a'},
		{"after decoded node", append(bytes.Clone(node), 0), 1, 'b'},
		{"after malformed node", append(bytes.Clone(bad), 0), 1, 'a'},
		{"nonzero successor suffix", append(bytes.Clone(node), 1), 1, 'a'},
		{"short successor", append(erKey(5, 0, 8), 0x6a), 1, 'a'},
		{"out of generation transient", erKey(6, 0, 8), 1, 'a'},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := erNative(23, 10, 0, 2, tc.obs)
			f.Key = tc.key
			var r entryRetainedReducerV1
			erNativeWant(t, &r, &f, fmt.Errorf("visit: %w", syscall.EIO), tc.class, f.SourceError)
		})
	}
}

func erNativeUndoSeeks(t *testing.T) {
	raw := fmt.Errorf("visit: %w", syscall.EIO)
	for _, owner := range []struct{ source, role, transient, positive uint8 }{
		{5, 1, 'c', 'i'}, {9, 1, 'c', 'i'}, {10, 1, 'c', 'i'}, {22, 0, 'b', 'k'},
	} {
		prefix := erNative(owner.source, 8, owner.role, 2, 1)
		undo := erUndo(owner.source, prefix.Generation, prefix.Height, prefix.Hash, 0)
		manifest := append(bytes.Clone(undo[0].Key), 0)
		entry := append(bytes.Clone(undo[1].Key), 0)
		if owner.source != 5 {
			t.Run(fmt.Sprintf("%d/genesis entry successor", owner.source), func(t *testing.T) {
				f := prefix
				f.Key, f.Height = entry, 0
				erNativeWant(t, &entryRetainedReducerV1{}, &f, raw, 'a', f.SourceError)
			})
		}
		malformed := append(bytes.Clone(prefix.Prefix), 0x6a)
		outside := bytes.Clone(prefix.Prefix)
		outside[31]++
		badManifest := bytes.Clone(manifest)
		badManifest[32] = 1
		badEntry := bytes.Clone(entry)
		badEntry[32] = 0
		badInput := bytes.Clone(entry)
		binary.BigEndian.PutUint32(badInput[37:], 1024)
		lastInput := bytes.Clone(entry)
		binary.BigEndian.PutUint32(lastInput[37:], 1023)
		for _, tc := range []struct {
			name       string
			key        []byte
			obs, class uint8
		}{
			{"after manifest", manifest, 1, owner.transient},
			{"after entry", entry, 1, owner.transient},
			{"after last input", lastInput, 1, owner.transient},
			{"after invalid input", badInput, 1, 'a'},
			{"reached invalid input", badInput[:77], 4, owner.positive},
			{"manifest successor with wrong tag", badManifest, 1, 'a'},
			{"entry successor with wrong tag", badEntry, 1, 'a'},
			{"nonzero successor suffix", append(bytes.Clone(undo[0].Key), 1), 1, 'a'},
			{"short successor", malformed, 1, 'a'},
			{"outside prefix positive", outside, 4, 'a'},
			{"canonical manifest positive", undo[0].Key, 4, 'a'},
			{"malformed reached key", malformed, 4, owner.positive},
			{"reached undo entry", undo[1].Key, 4, owner.positive},
			{"exhausted after manifest", manifest, 4, owner.positive},
			{"exhausted after entry", entry, 4, owner.positive},
		} {
			t.Run(fmt.Sprintf("%d/%s", owner.source, tc.name), func(t *testing.T) {
				f := erNative(owner.source, 8, owner.role, 2, tc.obs)
				f.Key = tc.key
				var r entryRetainedReducerV1
				erNativeWant(t, &r, &f, raw, tc.class, f.SourceError)
			})
		}
		for _, tc := range []struct {
			txIndex  uint32
			admitted bool
		}{{0, false}, {1_545_453, true}, {1_545_454, false}} {
			key := bytes.Clone(entry)
			binary.BigEndian.PutUint32(key[33:37], tc.txIndex)
			t.Run(fmt.Sprintf("%d/entry successor tx %d", owner.source, tc.txIndex), func(t *testing.T) {
				f := erNative(owner.source, 8, owner.role, 2, 1)
				f.Key = key
				class := byte('a')
				if tc.admitted {
					class = owner.transient
				}
				var r entryRetainedReducerV1
				erNativeWant(t, &r, &f, raw, class, f.SourceError)
			})
			if !tc.admitted {
				t.Run(fmt.Sprintf("%d/reached entry tx %d", owner.source, tc.txIndex), func(t *testing.T) {
					f := erNative(owner.source, 8, owner.role, 2, 4)
					f.Key = key[:77]
					var r entryRetainedReducerV1
					erNativeWant(t, &r, &f, raw, owner.positive, nil)
				})
			}
		}
	}
}

func erNativeUndoEntryReads(t *testing.T) {
	raw := fmt.Errorf("visit: %w", syscall.EIO)
	for _, owner := range []struct{ source, role, class uint8 }{
		{5, 1, 'c'}, {9, 1, 'c'}, {10, 1, 'c'}, {22, 0, 'b'},
	} {
		f := erNative(owner.source, 8, owner.role, 3, 1)
		f.Key = erUndo(f.Source, f.Generation, f.Height, f.Hash, 0)[1].Key
		for _, tc := range []struct {
			name  string
			class byte
			edit  func(*mdbx.EntryInventoryFailureV1)
		}{
			{"entry", owner.class, func(*mdbx.EntryInventoryFailureV1) {}},
			{"genesis entry", 'a', func(f *mdbx.EntryInventoryFailureV1) { f.Height = 0 }},
			{"entry tx zero", owner.class, func(f *mdbx.EntryInventoryFailureV1) { clear(f.Key[33:37]) }},
			{"entry input above limit", owner.class, func(f *mdbx.EntryInventoryFailureV1) { binary.BigEndian.PutUint32(f.Key[37:], 1024) }},
			{"entry tx above limit", owner.class, func(f *mdbx.EntryInventoryFailureV1) { binary.BigEndian.PutUint32(f.Key[33:37], 1_545_454) }},
			{"wrong tag", 'a', func(f *mdbx.EntryInventoryFailureV1) { f.Key[32] = 0 }},
			{"different hash", 'a', func(f *mdbx.EntryInventoryFailureV1) { f.Key[0]++ }},
			{"short key", 'a', func(f *mdbx.EntryInventoryFailureV1) { f.Key = f.Key[:76] }},
			{"entry at point", 'a', func(f *mdbx.EntryInventoryFailureV1) { f.Access = 1 }},
		} {
			t.Run(fmt.Sprintf("%d/%s", owner.source, tc.name), func(t *testing.T) {
				side := f
				side.Key = bytes.Clone(f.Key)
				tc.edit(&side)
				var r entryRetainedReducerV1
				erNativeWant(t, &r, &side, raw, tc.class, syscall.EIO)
			})
		}
	}
}

func erNativeMatrix(t *testing.T) {
	raw := fmt.Errorf("visit: %w", syscall.EIO)
	engineIO := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "get"}
	wrappedIO := fmt.Errorf("read: %w", engineIO)
	integrity := fmt.Errorf("read: %w", &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get"})
	type request struct {
		s, a, r, access uint8
		classes         string
	}
	cases := []request{
		{1, 2, 1, 1, "ciai"},
		{2, 11, 1, 1, "ciai"},
		{3, 2, 2, 1, "ciai"},
		{4, 11, 2, 1, "ciai"},
		{5, 8, 1, 1, "ciai"},
		{6, 6, 1, 1, "aaaa"},
		{7, 7, 1, 1, "ciai"},
		{8, 7, 1, 1, "ciai"},
		{9, 8, 1, 1, "ciai"},
		{10, 8, 1, 1, "ciai"},
		{11, 6, 0, 1, "bsas"},
		{12, 7, 0, 1, "bsas"},
		{13, 9, 0, 1, "biai"},
		{14, 7, 0, 1, "bsas"},
		{15, 9, 0, 1, "biai"},
		{16, 3, 0, 2, "baaa"},
		{17, 5, 0, 1, "baba"},
		{18, 5, 0, 2, "baaa"},
		{19, 2, 0, 1, "baaa"},
		{20, 6, 0, 1, "baai"},
		{21, 7, 0, 1, "baaa"},
		{22, 8, 0, 1, "baak"},
		{23, 10, 0, 2, "baak"},
		{24, 11, 0, 1, "baaa"},
		{25, 1, 0, 1, "eiai"},
		{26, 12, 1, 1, "ciaa"},
		{27, 4, 1, 1, "ciai"},
		{28, 4, 1, 1, "caai"},
		{1, 2, 1, 3, "caaa"},
		{2, 11, 1, 3, "caaa"},
		{3, 2, 2, 3, "caaa"},
		{4, 11, 2, 3, "caaa"},
		{5, 8, 1, 2, "caai"},
		{5, 8, 1, 3, "caaa"},
		{9, 8, 1, 2, "caai"},
		{9, 8, 1, 3, "caaa"},
		{10, 8, 1, 2, "caai"},
		{10, 8, 1, 3, "caaa"},
		{16, 3, 0, 3, "baaa"},
		{17, 4, 0, 1, "baaa"},
		{17, 4, 0, 2, "baaa"},
		{22, 8, 0, 2, "baak"},
		{22, 8, 0, 3, "baaa"},
		{26, 12, 2, 1, "ciaa"},
		{27, 6, 1, 1, "ciai"},
		{28, 4, 2, 1, "caai"},
		{28, 5, 1, 1, "caai"},
		{28, 5, 2, 1, "caai"},
	}
	for _, test := range slices.Clone(cases) {
		for access := uint8(1); access <= 3; access++ {
			missing := request{test.s, test.a, test.r, access, "aaaa"}
			if !slices.ContainsFunc(cases, func(c request) bool {
				return c.s == missing.s && c.a == missing.a && c.r == missing.r && c.access == missing.access
			}) {
				cases = append(cases, missing)
			}
		}
	}
	for _, test := range cases {
		for i := range test.classes {
			t.Run(fmt.Sprintf("%d-%d-%d/%d-%d", test.s, test.a, test.r, test.access, i+1), func(t *testing.T) {
				f := erNative(test.s, test.a, test.r, test.access, uint8(i+1))
				if f.Source == 20 && f.Observation == 4 && f.Access == 1 {
					f.ProjectedHeaderCanonical = true
				}
				erNativeWant(t, &entryRetainedReducerV1{}, &f, raw, test.classes[i], f.SourceError)
				if f.Observation == 1 && test.classes[i] != 'a' {
					for _, ioErr := range []error{engineIO, wrappedIO} {
						g := f
						g.SourceError = ioErr
						erNativeWant(t, &entryRetainedReducerV1{}, &g, raw, test.classes[i], ioErr)
					}
				}
				if f.Observation != 1 {
					erNativeWant(t, &entryRetainedReducerV1{}, &f, nil, test.classes[i], f.SourceError)
				}
				if f.Observation == 1 && test.classes[i] == 'c' {
					t.Run("integrity", func(t *testing.T) {
						f.SourceError = integrity
						erNativeWant(t, &entryRetainedReducerV1{}, &f, raw, 'i', integrity)
					})
				}
			})
		}
	}
}

func erNativeRequired(t *testing.T) {
	t.Run("missing next captured link", func(t *testing.T) {
		r := newEntryRetainedReducerV1(LimitsV1{})
		erFeed(t, &r, erBase(t, 3))
		side := erNative(13, 9, 0, 1, 2)
		side.Generation, side.Height, side.Hash = 3, 2, [32]byte{3}
		side.Key = erKey(3, 2, 16)
		erNativeWant(t, &r, &side, nil, 'i', nil)
	})
	raw := fmt.Errorf("visitor: %w", syscall.EIO)
	for _, field := range []string{"height", "hash"} {
		t.Run("prewrite "+field, func(t *testing.T) {
			f := erNative(25, 1, 0, 1, 1)
			if field == "height" {
				f.Height = 1
			} else {
				f.Hash[0] = 1
			}
			erNativeWant(t, &entryRetainedReducerV1{}, &f, raw, 'a', f.SourceError)
		})
	}
	for _, owner := range []struct{ s, a, role, access, obs, class uint8 }{
		{5, 8, 1, 1, 2, 'a'},
		{5, 8, 1, 2, 1, 'a'},
		{5, 8, 1, 3, 1, 'a'},
		{9, 8, 1, 1, 2, 'i'},
		{9, 8, 1, 2, 1, 'c'},
		{10, 8, 1, 3, 1, 'c'},
		{11, 6, 0, 1, 2, 'a'},
		{12, 7, 0, 1, 2, 'a'},
		{13, 9, 0, 1, 2, 'a'},
		{14, 7, 0, 1, 2, 'a'},
		{15, 9, 0, 1, 2, 'a'},
		{7, 7, 1, 1, 2, 'i'},
	} {
		f := erNative(owner.s, owner.a, owner.role, owner.access, owner.obs)
		f.Height = 0
		if owner.a == 9 {
			binary.BigEndian.PutUint64(f.Key[8:], 0)
		}
		erNativeWant(t, &entryRetainedReducerV1{}, &f, raw, owner.class, f.SourceError)
	}
	ioCause := fmt.Errorf("read: %w", syscall.EIO)
	engineIO := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "get"}
	wrappedIO := fmt.Errorf("read: %w", engineIO)
	integrity := fmt.Errorf("read: %w", &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get"})
	for _, tc := range []struct {
		owner bool
		obs   uint8
		cause error
		class byte
	}{
		{true, 1, ioCause, 'c'},
		{true, 1, engineIO, 'c'},
		{true, 1, wrappedIO, 'c'},
		{false, 1, ioCause, 'b'},
		{true, 1, integrity, 'i'},
		{false, 1, integrity, 'b'},
		{true, 4, nil, 'i'},
		{false, 4, nil, 'a'},
	} {
		f := erNative(20, 6, 0, 1, tc.obs)
		f.Generation, f.Height, f.Hash = 3, 1, [32]byte{2}
		f.Key = bytes.Clone(f.Hash[:])
		f.ProjectedHeaderCanonical, f.SourceError = tc.owner, tc.cause
		for _, raw := range []error{nil, fmt.Errorf("visit: %w", ioCause)} {
			r := newEntryRetainedReducerV1(LimitsV1{})
			erFeed(t, &r, erObsolete(t, "projected"))
			bad := erRow(19, 3, 0, [32]byte{}, 0).absent()
			_, err := erStep(&r, bad)
			logicalMDBXAssert(t, err != nil, "local refusal was not recorded")
			erNativeWant(t, &r, &f, raw, tc.class, tc.cause)
		}
	}
	t.Run("invalid owner flag", func(t *testing.T) {
		f := erNative(28, 4, 1, 1, 1)
		probe := &candidateInspectionWrapper{error: syscall.EIO}
		f.SourceError = probe
		erNativeWant(t, &entryRetainedReducerV1{}, &f, ioCause, 'c', probe)
		logicalMDBXAssert(t, probe.calls > 0, "valid request did not inspect its cause")
		probe.calls = 0
		f.ProjectedHeaderCanonical = true
		erNativeWant(t, &entryRetainedReducerV1{}, &f, ioCause, 'a', nil)
		logicalMDBXAssert(t, probe.calls == 0, "invalid owner flag inspected its cause %d times", probe.calls)
	})
	for _, edit := range []func(*mdbx.EntryInventoryFailureV1){
		func(f *mdbx.EntryInventoryFailureV1) { f.Generation = 0 },
		func(f *mdbx.EntryInventoryFailureV1) { f.Height = math.MaxUint32 + 1 },
		func(f *mdbx.EntryInventoryFailureV1) { f.Source = 0 },
		func(f *mdbx.EntryInventoryFailureV1) { f.Source = 29 },
		func(f *mdbx.EntryInventoryFailureV1) { f.Access = 4 },
		func(f *mdbx.EntryInventoryFailureV1) { f.Observation = 0 },
		func(f *mdbx.EntryInventoryFailureV1) { f.Observation = 5 },
		func(f *mdbx.EntryInventoryFailureV1) { f.Artifact = 7 },
		func(f *mdbx.EntryInventoryFailureV1) { f.Role = 1 },
		func(f *mdbx.EntryInventoryFailureV1) { f.Key = []byte{1} },
		func(f *mdbx.EntryInventoryFailureV1) { f.Prefix = []byte{1} },
		func(f *mdbx.EntryInventoryFailureV1) { f.SourceError = nil },
		func(f *mdbx.EntryInventoryFailureV1) { f.SourceError = (*mdbx.EngineError)(nil) },
		func(f *mdbx.EntryInventoryFailureV1) { f.Observation = 4 },
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(27, 4, 1, 1, 4)
			f.Hash[0] = 1
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(28, 5, 1, 1, 4)
			f.Height = 1
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(16, 3, 0, 2, 1)
			f.ProjectedHeaderCanonical = true
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(1, 2, 1, 3, 1)
			f.ProjectedHeaderCanonical = true
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(16, 3, 0, 2, 4)
			f.Key = bytes.Clone(f.Prefix)
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(20, 6, 0, 1, 2)
			f.ProjectedHeaderCanonical = true
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(20, 6, 0, 1, 3)
			f.ProjectedHeaderCanonical = true
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(23, 10, 0, 1, 1)
			f.Key = bytes.Clone(f.Hash[:])
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(23, 10, 0, 3, 1)
			f.Key = bytes.Clone(f.Hash[:])
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(25, 1, 0, 2, 1)
			f.Prefix, f.Key = make([]byte, 8), make([]byte, 8)
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(25, 1, 0, 1, 1)
			f.Generation = 5
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(25, 1, 0, 1, 4)
			f.Key = []byte{1}
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(25, 1, 0, 1, 4)
			f.Key = nil
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(25, 1, 0, 1, 4)
			f.Key = []byte{2, 0}
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(1, 2, 1, 1, 1)
			f.Height = 1
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(3, 2, 2, 1, 2)
			f.Key[8]++
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(26, 12, 1, 1, 1)
			f.Key[0] = 0x13
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(26, 12, 1, 1, 1)
			f.Key = []byte{0x12}
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(26, 12, 1, 1, 1)
			f.Key = nil
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(26, 12, 1, 1, 1)
			f.Key = append(bytes.Clone(f.Key), 0)
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(28, 5, 1, 1, 4)
			f.Hash[0]++
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(18, 5, 0, 2, 1)
			f.Height = 1
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(18, 5, 0, 2, 1)
			f.Key[7] = 7
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(16, 3, 0, 3, 1)
			f.Height = 1
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(16, 3, 0, 3, 1)
			f.Key = f.Key[:43]
		},
		func(f *mdbx.EntryInventoryFailureV1) {
			*f = erNative(16, 3, 0, 3, 1)
			f.Generation = 7
			binary.BigEndian.PutUint64(f.Key[:8], 9)
		},
	} {
		f := erNative(11, 6, 0, 1, 1)
		edit(&f)
		erNativeWant(t, &entryRetainedReducerV1{}, &f, syscall.EIO, 'a', nil)
	}
	for _, row := range []struct{ source, artifact uint8 }{{11, 6}, {12, 7}, {14, 7}} {
		for _, obs := range []uint8{2, 4} {
			for _, field := range []string{"generation", "height"} {
				t.Run(fmt.Sprintf("selected %d/%d/%s", row.source, obs, field), func(t *testing.T) {
					f := erNative(row.source, row.artifact, 0, 1, obs)
					if field == "generation" {
						f.Generation = 0
					} else {
						f.Height = math.MaxUint32 + 1
					}
					erNativeWant(t, &entryRetainedReducerV1{}, &f, ioCause, 'a', nil)
				})
			}
		}
	}
	t.Run("authority integrity", func(t *testing.T) {
		f := erNative(25, 1, 0, 1, 1)
		f.SourceError = integrity
		erNativeWant(t, &entryRetainedReducerV1{}, &f, ioCause, 'i', integrity)
		for _, ioErr := range []error{engineIO, wrappedIO} {
			g := erNative(25, 1, 0, 1, 1)
			g.SourceError = ioErr
			erNativeWant(t, &entryRetainedReducerV1{}, &g, ioCause, 'e', ioErr)
		}
	})
	t.Run("max height and typed nil engine", func(t *testing.T) {
		f := erNative(7, 7, 1, 1, 1)
		f.Height = math.MaxUint32
		erNativeWant(t, &entryRetainedReducerV1{}, &f, ioCause, 'c', f.SourceError)
		g := erNative(1, 2, 1, 1, 1)
		g.SourceError = errors.Join((*mdbx.EngineError)(nil))
		erNativeWant(t, &entryRetainedReducerV1{}, &g, ioCause, 'c', g.SourceError)
	})
}

func erReservation(t *testing.T) {
	owner, err := mdbx.NewOperationReservationOwner(0)
	logicalMDBXAssert(t, err == nil, "reservation owner: %v", err)
	direct := owner.WithReservation(1, func() error { t.Fatal("capacity path ran callback"); return nil })
	input := owner.WithReservation(1, nil)
	for _, tc := range []struct {
		err   error
		class byte
	}{
		{direct, 'k'}, {fmt.Errorf("capacity: %w", direct), 'e'}, {input, 'e'}, {nil, 'a'}, {(*mdbx.EngineError)(nil), 'a'},
	} {
		f := classifyEntryReservationFailureV1(tc.err)
		erCheck(t, f, tc.class, tc.err)
		logicalMDBXAssert(t, f.Source == nil, "reservation acquired inventory provenance")
	}
}
