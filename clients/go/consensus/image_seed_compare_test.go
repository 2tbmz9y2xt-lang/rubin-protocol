package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	seedOracleEmptyDomain  = "RUBIN_UTXO_TREE_V1\x00"
	seedOracleLeafDomain   = "RUBIN_UTXO_TREE_V1\x01"
	seedOracleBranchDomain = "RUBIN_UTXO_TREE_V1\x02"
	seedSentinelPad        = 256
)

type seedRow struct {
	key   []byte
	value []byte
}

type seedPullStep struct {
	key   []byte
	value []byte
	ok    bool
	err   error
}

type seedOracleItem struct {
	routingKey      [36]byte
	stateEntryBytes []byte
	utxoRow         seedRow
}

type seedOracleFixture struct {
	generation uint64
	entries    []seedRow
	nodes      []seedRow
	expected   ImageSeedExpectedV1
}

func seedCloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func seedFlipByte(b []byte, index int) []byte {
	out := seedCloneBytes(b)
	out[index] ^= 0xff
	return out
}

func seedRowsToSteps(rows []seedRow) []seedPullStep {
	steps := make([]seedPullStep, len(rows))
	for i, row := range rows {
		steps[i] = seedPullStep{key: seedCloneBytes(row.key), value: seedCloneBytes(row.value), ok: true}
	}
	return steps
}

func seedSameErr(got, want error) bool {
	if !errors.Is(got, want) || errors.Unwrap(got) != nil {
		return false
	}
	return fmt.Sprintf("%T %p", got, got) == fmt.Sprintf("%T %p", want, want)
}

func seedOracleBit(key [36]byte, bit uint16) byte {
	return (key[bit/8] >> (7 - bit%8)) & 1
}

func seedOracleMask36(key [36]byte, depth uint16) [36]byte {
	var out [36]byte
	q, r := depth/8, depth%8
	copy(out[:q], key[:q])
	if r != 0 {
		out[q] = key[q] & (0xff << (8 - r))
	}
	return out
}

func buildSeedOracleNode(t *testing.T, generation uint64, items []seedOracleItem, out *[]seedRow) mdbx.TreeChildV1 {
	t.Helper()
	if len(items) == 1 {
		h := sha3.New256()
		_, _ = h.Write([]byte(seedOracleLeafDomain))
		_, _ = h.Write(items[0].stateEntryBytes)
		var digest [32]byte
		h.Sum(digest[:0])
		id := mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: items[0].routingKey}
		node := mdbx.TreeNodeV1{LeafDigest: digest}
		key, kErr := mdbx.TreeNodeKey(generation, id)
		val, vErr := node.Encode(id)
		if kErr != nil || vErr != nil {
			t.Fatalf("encode oracle leaf: keyErr=%v valErr=%v", kErr, vErr)
		}
		*out = append(*out, seedRow{key: key, value: val})
		return mdbx.TreeChildV1{ID: id, Digest: digest}
	}
	var split uint16
	found := false
	for bit := uint16(0); bit < 288; bit++ {
		if seedOracleBit(items[0].routingKey, bit) != seedOracleBit(items[len(items)-1].routingKey, bit) {
			split = bit
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("duplicate routing key in oracle map")
	}
	var zeroItems, oneItems []seedOracleItem
	for _, item := range items {
		if seedOracleBit(item.routingKey, split) == 0 {
			zeroItems = append(zeroItems, item)
		} else {
			oneItems = append(oneItems, item)
		}
	}
	if len(zeroItems) == 0 || len(oneItems) == 0 {
		t.Fatalf("degenerate oracle partition at depth %d", split)
	}
	zeroChild := buildSeedOracleNode(t, generation, zeroItems, out)
	oneChild := buildSeedOracleNode(t, generation, oneItems, out)
	prefix := seedOracleMask36(items[0].routingKey, split)
	var preimage [121]byte
	copy(preimage[:19], seedOracleBranchDomain)
	binary.BigEndian.PutUint16(preimage[19:21], split)
	copy(preimage[21:57], prefix[:])
	copy(preimage[57:89], zeroChild.Digest[:])
	copy(preimage[89:121], oneChild.Digest[:])
	digest := sha3.Sum256(preimage[:])
	id := mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1, Depth: split, Prefix: prefix}
	node := mdbx.TreeNodeV1{Zero: &zeroChild, One: &oneChild}
	key, kErr := mdbx.TreeNodeKey(generation, id)
	val, vErr := node.Encode(id)
	if kErr != nil || vErr != nil {
		t.Fatalf("encode oracle branch: keyErr=%v valErr=%v", kErr, vErr)
	}
	*out = append(*out, seedRow{key: key, value: val})
	return mdbx.TreeChildV1{ID: id, Digest: digest}
}

func buildSeedOracle(t *testing.T, generation uint64, utxos map[Outpoint]UtxoEntry) seedOracleFixture {
	t.Helper()
	items := make([]seedOracleItem, 0, len(utxos))
	for op, entry := range utxos {
		var rk [36]byte
		copy(rk[:32], op.Txid[:])
		binary.BigEndian.PutUint32(rk[32:], op.Vout)
		utxoKey, kErr := mdbx.UTXOKey(generation, op.Txid, op.Vout)
		utxoVal, vErr := mdbx.UTXOValue{
			Value:          entry.Value,
			CovenantType:   entry.CovenantType,
			CovenantData:   entry.CovenantData,
			CreationHeight: entry.CreationHeight,
			Coinbase:       entry.CreatedByCoinbase,
		}.Encode()
		if kErr != nil || vErr != nil {
			t.Fatalf("encode oracle entry: keyErr=%v valErr=%v", kErr, vErr)
		}
		stateEntry := make([]byte, 0, 36+len(utxoVal))
		stateEntry = append(stateEntry, op.Txid[:]...)
		stateEntry = binary.LittleEndian.AppendUint32(stateEntry, op.Vout)
		stateEntry = append(stateEntry, utxoVal...)
		items = append(items, seedOracleItem{
			routingKey:      rk,
			stateEntryBytes: stateEntry,
			utxoRow:         seedRow{key: utxoKey, value: utxoVal},
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return bytes.Compare(items[i].routingKey[:], items[j].routingKey[:]) < 0
	})
	entries := make([]seedRow, len(items))
	var logicalBytes uint64
	for i, item := range items {
		entries[i] = item.utxoRow
		logicalBytes += uint64(len(item.stateEntryBytes))
	}
	var root [32]byte
	var nodes []seedRow
	if len(items) == 0 {
		root = sha3.Sum256([]byte(seedOracleEmptyDomain))
	} else {
		root = buildSeedOracleNode(t, generation, items, &nodes).Digest
	}
	if canonicalRoot := canonicalUTXORoot(utxos); root != canonicalRoot {
		t.Fatalf("oracle root %x differs from canonicalUTXORoot %x", root, canonicalRoot)
	}
	wantNodes := 0
	if len(items) > 0 {
		wantNodes = 2*len(items) - 1
	}
	if len(nodes) != wantNodes {
		t.Fatalf("oracle node count = %d, want %d", len(nodes), wantNodes)
	}
	dbiNode := mdbx.TreeSchemaV1DBIs()[8]
	for i, row := range nodes {
		if err := mdbx.ValidateTreeRow(dbiNode, row.key, row.value); err != nil {
			t.Fatalf("oracle node %d invalid: %v", i, err)
		}
		if i > 0 && bytes.Compare(nodes[i-1].key, row.key) >= 0 {
			t.Fatalf("oracle node %d out of key order", i)
		}
	}
	return seedOracleFixture{
		generation: generation,
		entries:    entries,
		nodes:      nodes,
		expected: ImageSeedExpectedV1{
			UTXORoot:     root,
			EntryCount:   uint64(len(items)),
			LogicalBytes: logicalBytes,
		},
	}
}

func seedP2PKUtxo(value, height uint64, coinbase bool) UtxoEntry {
	cov := make([]byte, MAX_P2PK_COVENANT_DATA)
	cov[0] = SUITE_ID_ML_DSA_87
	cov[1] = byte(value)
	return UtxoEntry{
		Value:             value,
		CovenantType:      COV_TYPE_P2PK,
		CovenantData:      cov,
		CreationHeight:    height,
		CreatedByCoinbase: coinbase,
	}
}

func seedEmptyMap() map[Outpoint]UtxoEntry {
	return map[Outpoint]UtxoEntry{}
}

func seedSingleMap() map[Outpoint]UtxoEntry {
	return map[Outpoint]UtxoEntry{
		{Txid: [32]byte{0: 0x05, 31: 0x11}, Vout: 1}: seedP2PKUtxo(100, 7, false),
	}
}

func seedSingleMaxMap() map[Outpoint]UtxoEntry {
	return map[Outpoint]UtxoEntry{
		{Txid: [32]byte{0: 0x09, 31: 0x22}, Vout: 3}: {
			Value:          55,
			CovenantType:   COV_TYPE_VAULT,
			CovenantData:   bytes.Repeat([]byte{0x42}, MAX_COVENANT_DATA_PER_OUTPUT),
			CreationHeight: 9,
		},
	}
}

func seedTwoMap() map[Outpoint]UtxoEntry {
	return map[Outpoint]UtxoEntry{
		{Txid: [32]byte{31: 0x01}, Vout: 0}: seedP2PKUtxo(10, 1, false),
		{Txid: [32]byte{31: 0x01}, Vout: 1}: seedP2PKUtxo(20, 2, false),
	}
}

func seedSixMap() map[Outpoint]UtxoEntry {
	return map[Outpoint]UtxoEntry{
		{Txid: [32]byte{31: 0x01}, Vout: 0}:          seedP2PKUtxo(10, 1, false),
		{Txid: [32]byte{31: 0x01}, Vout: 1}:          seedP2PKUtxo(20, 2, false),
		{Txid: [32]byte{31: 0x02}, Vout: 0}:          seedP2PKUtxo(30, 3, false),
		{Txid: [32]byte{0: 0x40}, Vout: 7}:           seedP2PKUtxo(40, 4, false),
		{Txid: [32]byte{0: 0x80}, Vout: 256}:         seedP2PKUtxo(50, 5, false),
		{Txid: testHashByte(0xff), Vout: ^uint32(0)}: seedP2PKUtxo(60, 6, true),
	}
}

type seedFreshStream struct {
	steps []seedPullStep
	idx   int
	pulls int
}

func (s *seedFreshStream) pull() ([]byte, []byte, bool, error) {
	s.pulls++
	if s.idx >= len(s.steps) {
		return nil, nil, false, nil
	}
	step := s.steps[s.idx]
	s.idx++
	return seedCloneBytes(step.key), seedCloneBytes(step.value), step.ok, step.err
}

type seedSharedHarness struct {
	t        *testing.T
	buf      []byte
	prevSnap []byte
	prevEnd  int
	hasPrev  bool
	seq      byte
}

func newSeedSharedHarness(t *testing.T, groups ...[]seedPullStep) *seedSharedHarness {
	t.Helper()
	maxKey, maxVal := 0, 0
	for _, group := range groups {
		for _, step := range group {
			if len(step.key) > maxKey {
				maxKey = len(step.key)
			}
			if len(step.value) > maxVal {
				maxVal = len(step.value)
			}
		}
	}
	return &seedSharedHarness{
		t:   t,
		buf: make([]byte, maxKey+maxVal+2*seedSentinelPad+32),
	}
}

func (h *seedSharedHarness) verifyPrev(stage string) {
	h.t.Helper()
	if !h.hasPrev {
		return
	}
	if !bytes.Equal(h.buf[:h.prevEnd], h.prevSnap) {
		h.t.Fatalf("shared pull buffer mutated before %s", stage)
	}
}

func (h *seedSharedHarness) fillSentinel() {
	h.seq++
	fill := byte(0x5a) ^ (h.seq * 17)
	for i := range h.buf {
		h.buf[i] = fill
	}
}

func (h *seedSharedHarness) stream(steps []seedPullStep, pulls *int) ImageSeedRowPullV1 {
	idx := 0
	return func() ([]byte, []byte, bool, error) {
		h.verifyPrev("next pull")
		*pulls++
		h.fillSentinel()
		if idx >= len(steps) {
			h.hasPrev = false
			return nil, nil, false, nil
		}
		step := steps[idx]
		idx++
		if !step.ok && step.key == nil && step.value == nil {
			h.hasPrev = false
			return nil, nil, false, step.err
		}
		kLen := len(step.key)
		kCapEnd := kLen + seedSentinelPad
		var keyOut []byte
		if step.key != nil {
			copy(h.buf[:kLen], step.key)
			keyOut = h.buf[:kLen:kCapEnd]
		}
		vStart := kCapEnd
		vLen := len(step.value)
		vCapEnd := vStart + vLen + seedSentinelPad
		var valOut []byte
		if step.value != nil {
			copy(h.buf[vStart:vStart+vLen], step.value)
			valOut = h.buf[vStart : vStart+vLen : vCapEnd]
		}
		h.prevEnd = vCapEnd
		h.prevSnap = append(h.prevSnap[:0], h.buf[:vCapEnd]...)
		h.hasPrev = true
		return keyOut, valOut, step.ok, step.err
	}
}

func (h *seedSharedHarness) verifyAfterReturn(mismatch *ImageSeedMismatchV1) {
	h.t.Helper()
	h.verifyPrev("return")
	if mismatch == nil || mismatch.Key == nil {
		return
	}
	savedKey := seedCloneBytes(mismatch.Key)
	for i := range h.buf {
		h.buf[i] = 0xee
	}
	if !bytes.Equal(mismatch.Key, savedKey) {
		h.t.Fatalf("returned mismatch key aliased shared pull buffer")
	}
	if len(mismatch.Key) == 0 {
		probe := append(mismatch.Key, 0x11)
		if bytes.IndexByte(h.buf, probe[0]) >= 0 {
			h.t.Fatalf("returned empty mismatch key aliased shared pull buffer")
		}
	}
}

type seedRoleCase struct {
	role           ImageSeedRoleV1
	generation     uint64
	bindingRoot    [32]byte
	expected       ImageSeedExpectedV1
	entries        []seedPullStep
	nodes          []seedPullStep
	wantMismatch   bool
	wantRole       ImageSeedRoleV1
	wantKind       ImageSeedMismatchKindV1
	wantKey        []byte
	wantErr        error
	wantEntryPulls int
	wantNodePulls  int
}

func assertSeedOutcome(
	t *testing.T,
	mode string,
	got *ImageSeedMismatchV1,
	err error,
	wantMismatch bool,
	wantRole ImageSeedRoleV1,
	wantKind ImageSeedMismatchKindV1,
	wantKey []byte,
	wantErr error,
) {
	t.Helper()
	if wantErr != nil {
		if got != nil {
			t.Fatalf("%s: got mismatch %+v alongside error %v", mode, got, err)
		}
		if err == nil || !seedSameErr(err, wantErr) {
			t.Fatalf("%s: got err %v, want exact %v", mode, err, wantErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("%s: unexpected error %v", mode, err)
	}
	if !wantMismatch {
		if got != nil {
			t.Fatalf("%s: got mismatch %+v, want accept", mode, got)
		}
		return
	}
	if got == nil {
		t.Fatalf("%s: got accept, want mismatch role=%d kind=%d", mode, wantRole, wantKind)
	}
	if got.Role != wantRole || got.Kind != wantKind {
		t.Fatalf("%s: got role=%d kind=%d, want role=%d kind=%d", mode, got.Role, got.Kind, wantRole, wantKind)
	}
	if wantKey == nil {
		if got.Key != nil {
			t.Fatalf("%s: got key %x, want nil", mode, got.Key)
		}
		return
	}
	if got.Key == nil || !bytes.Equal(got.Key, wantKey) {
		t.Fatalf("%s: got key %x (nil=%v), want %x", mode, got.Key, got.Key == nil, wantKey)
	}
}

func checkSeedRoleCase(t *testing.T, tc seedRoleCase) {
	t.Helper()
	freshE := &seedFreshStream{steps: tc.entries}
	freshN := &seedFreshStream{steps: tc.nodes}
	gotFresh, errFresh := CompareImageSeedRoleV1(tc.role, ImageSeedRoleInputV1{
		Generation:  tc.generation,
		BindingRoot: tc.bindingRoot,
		PullEntry:   freshE.pull,
		PullNode:    freshN.pull,
	}, tc.expected)
	assertSeedOutcome(t, "fresh", gotFresh, errFresh, tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey, tc.wantErr)
	if freshE.pulls != tc.wantEntryPulls || freshN.pulls != tc.wantNodePulls {
		t.Fatalf("fresh pulls = (%d, %d), want (%d, %d)", freshE.pulls, freshN.pulls, tc.wantEntryPulls, tc.wantNodePulls)
	}

	shared := newSeedSharedHarness(t, tc.entries, tc.nodes)
	sharedEPulls, sharedNPulls := 0, 0
	gotShared, errShared := CompareImageSeedRoleV1(tc.role, ImageSeedRoleInputV1{
		Generation:  tc.generation,
		BindingRoot: tc.bindingRoot,
		PullEntry:   shared.stream(tc.entries, &sharedEPulls),
		PullNode:    shared.stream(tc.nodes, &sharedNPulls),
	}, tc.expected)
	shared.verifyAfterReturn(gotShared)
	assertSeedOutcome(t, "shared", gotShared, errShared, tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey, tc.wantErr)
	if sharedEPulls != tc.wantEntryPulls || sharedNPulls != tc.wantNodePulls {
		t.Fatalf("shared pulls = (%d, %d), want (%d, %d)", sharedEPulls, sharedNPulls, tc.wantEntryPulls, tc.wantNodePulls)
	}
}

type seedPairCase struct {
	currentGen   uint64
	currentBind  [32]byte
	currentE     []seedPullStep
	currentN     []seedPullStep
	lagGen       uint64
	lagBind      [32]byte
	lagE         []seedPullStep
	lagN         []seedPullStep
	expected     ImageSeedExpectedV1
	wantMismatch bool
	wantRole     ImageSeedRoleV1
	wantKind     ImageSeedMismatchKindV1
	wantKey      []byte
	wantErr      error
	wantCurE     int
	wantCurN     int
	wantLagE     int
	wantLagN     int
}

func guardSeedPairPulls(
	t *testing.T,
	mode string,
	curE, curN, lagE, lagN ImageSeedRowPullV1,
) (ImageSeedRowPullV1, ImageSeedRowPullV1, ImageSeedRowPullV1, ImageSeedRowPullV1) {
	t.Helper()
	lagPulled := false
	wrapCur := func(stream string, next ImageSeedRowPullV1) ImageSeedRowPullV1 {
		return func() ([]byte, []byte, bool, error) {
			t.Helper()
			if lagPulled {
				t.Fatalf("%s: CURRENT %s pull after LAG pull", mode, stream)
			}
			return next()
		}
	}
	wrapLag := func(next ImageSeedRowPullV1) ImageSeedRowPullV1 {
		return func() ([]byte, []byte, bool, error) {
			lagPulled = true
			return next()
		}
	}
	return wrapCur("entry", curE), wrapCur("node", curN), wrapLag(lagE), wrapLag(lagN)
}

func checkSeedPairCase(t *testing.T, tc seedPairCase) {
	t.Helper()
	curE, curN := &seedFreshStream{steps: tc.currentE}, &seedFreshStream{steps: tc.currentN}
	lagE, lagN := &seedFreshStream{steps: tc.lagE}, &seedFreshStream{steps: tc.lagN}
	fCurE, fCurN, fLagE, fLagN := guardSeedPairPulls(t, "pair-fresh", curE.pull, curN.pull, lagE.pull, lagN.pull)
	gotFresh, errFresh := CompareImageSeedPairV1(
		ImageSeedRoleInputV1{Generation: tc.currentGen, BindingRoot: tc.currentBind, PullEntry: fCurE, PullNode: fCurN},
		ImageSeedRoleInputV1{Generation: tc.lagGen, BindingRoot: tc.lagBind, PullEntry: fLagE, PullNode: fLagN},
		tc.expected,
	)
	assertSeedOutcome(t, "pair-fresh", gotFresh, errFresh, tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey, tc.wantErr)
	if curE.pulls != tc.wantCurE || curN.pulls != tc.wantCurN || lagE.pulls != tc.wantLagE || lagN.pulls != tc.wantLagN {
		t.Fatalf("pair-fresh pulls cur=(%d,%d) lag=(%d,%d), want cur=(%d,%d) lag=(%d,%d)",
			curE.pulls, curN.pulls, lagE.pulls, lagN.pulls, tc.wantCurE, tc.wantCurN, tc.wantLagE, tc.wantLagN)
	}

	shared := newSeedSharedHarness(t, tc.currentE, tc.currentN, tc.lagE, tc.lagN)
	sCurE, sCurN, sLagE, sLagN := 0, 0, 0, 0
	gCurE, gCurN, gLagE, gLagN := guardSeedPairPulls(
		t,
		"pair-shared",
		shared.stream(tc.currentE, &sCurE),
		shared.stream(tc.currentN, &sCurN),
		shared.stream(tc.lagE, &sLagE),
		shared.stream(tc.lagN, &sLagN),
	)
	gotShared, errShared := CompareImageSeedPairV1(
		ImageSeedRoleInputV1{Generation: tc.currentGen, BindingRoot: tc.currentBind, PullEntry: gCurE, PullNode: gCurN},
		ImageSeedRoleInputV1{Generation: tc.lagGen, BindingRoot: tc.lagBind, PullEntry: gLagE, PullNode: gLagN},
		tc.expected,
	)
	shared.verifyAfterReturn(gotShared)
	assertSeedOutcome(t, "pair-shared", gotShared, errShared, tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey, tc.wantErr)
	if sCurE != tc.wantCurE || sCurN != tc.wantCurN || sLagE != tc.wantLagE || sLagN != tc.wantLagN {
		t.Fatalf("pair-shared pulls cur=(%d,%d) lag=(%d,%d), want cur=(%d,%d) lag=(%d,%d)",
			sCurE, sCurN, sLagE, sLagN, tc.wantCurE, tc.wantCurN, tc.wantLagE, tc.wantLagN)
	}
}

func seedRoleCaseFromFixture(role ImageSeedRoleV1, fix seedOracleFixture) seedRoleCase {
	return seedRoleCase{
		role:           role,
		generation:     fix.generation,
		bindingRoot:    fix.expected.UTXORoot,
		expected:       fix.expected,
		entries:        seedRowsToSteps(fix.entries),
		nodes:          seedRowsToSteps(fix.nodes),
		wantEntryPulls: len(fix.entries) + 1,
		wantNodePulls:  len(fix.nodes) + 1,
	}
}

func TestSeedCompareAcceptedShapes(t *testing.T) {
	t.Run("empty_current", func(t *testing.T) {
		fix := buildSeedOracle(t, 7, seedEmptyMap())
		tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
		checkSeedRoleCase(t, tc)
	})
	t.Run("empty_lag", func(t *testing.T) {
		fix := buildSeedOracle(t, 9, seedEmptyMap())
		tc := seedRoleCaseFromFixture(ImageSeedRoleLagV1, fix)
		checkSeedRoleCase(t, tc)
	})
	t.Run("single_entry", func(t *testing.T) {
		fix := buildSeedOracle(t, 7, seedSingleMap())
		tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
		checkSeedRoleCase(t, tc)
	})
	t.Run("single_max_entry", func(t *testing.T) {
		fix := buildSeedOracle(t, 7, seedSingleMaxMap())
		if len(fix.entries[0].value) != int(maxLogicalStateEntryBytes)-36 {
			t.Fatalf("max entry value width = %d, want %d", len(fix.entries[0].value), int(maxLogicalStateEntryBytes)-36)
		}
		tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
		checkSeedRoleCase(t, tc)
	})
	t.Run("two_entries", func(t *testing.T) {
		fix := buildSeedOracle(t, 7, seedTwoMap())
		tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
		checkSeedRoleCase(t, tc)
	})
	t.Run("six_entries_bit287_bit0_maxkey", func(t *testing.T) {
		fix := buildSeedOracle(t, 7, seedSixMap())
		tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
		checkSeedRoleCase(t, tc)
	})
	t.Run("pair_empty", func(t *testing.T) {
		curFix := buildSeedOracle(t, 7, seedEmptyMap())
		lagFix := buildSeedOracle(t, 9, seedEmptyMap())
		checkSeedPairCase(t, seedPairCase{
			currentGen: curFix.generation, currentBind: curFix.expected.UTXORoot,
			currentE: seedRowsToSteps(curFix.entries), currentN: seedRowsToSteps(curFix.nodes),
			lagGen: lagFix.generation, lagBind: lagFix.expected.UTXORoot,
			lagE: seedRowsToSteps(lagFix.entries), lagN: seedRowsToSteps(lagFix.nodes),
			expected: curFix.expected,
			wantCurE: 1, wantCurN: 1, wantLagE: 1, wantLagN: 1,
		})
	})
	t.Run("pair_six_entries", func(t *testing.T) {
		curFix := buildSeedOracle(t, 7, seedSixMap())
		lagFix := buildSeedOracle(t, 9, seedSixMap())
		if curFix.expected != lagFix.expected {
			t.Fatalf("role fixtures disagreed on expected values")
		}
		checkSeedPairCase(t, seedPairCase{
			currentGen: curFix.generation, currentBind: curFix.expected.UTXORoot,
			currentE: seedRowsToSteps(curFix.entries), currentN: seedRowsToSteps(curFix.nodes),
			lagGen: lagFix.generation, lagBind: lagFix.expected.UTXORoot,
			lagE: seedRowsToSteps(lagFix.entries), lagN: seedRowsToSteps(lagFix.nodes),
			expected: curFix.expected,
			wantCurE: 7, wantCurN: 12, wantLagE: 7, wantLagN: 12,
		})
	})
	t.Run("pull_order_trace", func(t *testing.T) {
		fix := buildSeedOracle(t, 7, seedSixMap())
		eStream := &seedFreshStream{steps: seedRowsToSteps(fix.entries)}
		nStream := &seedFreshStream{steps: seedRowsToSteps(fix.nodes)}
		var trace []byte
		mismatch, err := CompareImageSeedRoleV1(ImageSeedRoleCurrentV1, ImageSeedRoleInputV1{
			Generation:  fix.generation,
			BindingRoot: fix.expected.UTXORoot,
			PullEntry: func() ([]byte, []byte, bool, error) {
				trace = append(trace, 'E')
				return eStream.pull()
			},
			PullNode: func() ([]byte, []byte, bool, error) {
				trace = append(trace, 'N')
				return nStream.pull()
			},
		}, fix.expected)
		if err != nil || mismatch != nil {
			t.Fatalf("trace compare failed: mismatch=%+v err=%v", mismatch, err)
		}
		const wantTrace = "ENENENNENNENNENENNN"
		if string(trace) != wantTrace {
			t.Fatalf("pull order trace = %q, want %q", string(trace), wantTrace)
		}
	})
}

func TestSeedCompareEntryAndNodeMismatches(t *testing.T) {
	fix := buildSeedOracle(t, 7, seedSixMap())
	emptyFix := buildSeedOracle(t, 7, seedEmptyMap())

	key43 := seedCloneBytes(fix.entries[0].key[:43])
	key45 := append(seedCloneBytes(fix.entries[0].key), 0x00)
	otherGenKey := seedCloneBytes(fix.entries[0].key)
	binary.BigEndian.PutUint64(otherGenKey[:8], 9)
	oversizedVal := make([]byte, int(maxLogicalStateEntryBytes)-36+1)
	badCoinbaseVal := seedCloneBytes(fix.entries[0].value)
	badCoinbaseVal[len(badCoinbaseVal)-1] = 2

	smallerNodeKey, err := mdbx.TreeNodeKey(7, mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288})
	if err != nil || bytes.Compare(smallerNodeKey, fix.nodes[0].key) >= 0 {
		t.Fatalf("build smaller node key: err=%v cmp=%d", err, bytes.Compare(smallerNodeKey, fix.nodes[0].key))
	}
	trailingNodeKey, err := mdbx.TreeNodeKey(8, mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288})
	if err != nil {
		t.Fatalf("build trailing node key: %v", err)
	}
	shortNodeKey := seedCloneBytes(fix.nodes[0].key[:len(fix.nodes[0].key)-1])
	longNodeKey := append(seedCloneBytes(fix.nodes[0].key), 0x00)

	cases := []struct {
		name string
		make func() seedRoleCase
	}{
		{"key_43_bytes", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.entries[0].key = key43
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, key43
			tc.wantEntryPulls, tc.wantNodePulls = 1, 0
			return tc
		}},
		{"key_45_bytes", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.entries[0].key = key45
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, key45
			tc.wantEntryPulls, tc.wantNodePulls = 1, 0
			return tc
		}},
		{"key_other_generation", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.entries[0].key = otherGenKey
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, otherGenKey
			tc.wantEntryPulls, tc.wantNodePulls = 1, 0
			return tc
		}},
		{"value_truncated", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.entries[0].value = seedCloneBytes(fix.entries[0].value[:19])
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, fix.entries[0].key
			tc.wantEntryPulls, tc.wantNodePulls = 1, 0
			return tc
		}},
		{"value_bad_coinbase", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.entries[0].value = badCoinbaseVal
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, fix.entries[0].key
			tc.wantEntryPulls, tc.wantNodePulls = 1, 0
			return tc
		}},
		{"value_oversized", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.entries[0].value = oversizedVal
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, fix.entries[0].key
			tc.wantEntryPulls, tc.wantNodePulls = 1, 0
			return tc
		}},
		{"order_duplicate", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.entries[1] = tc.entries[0]
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryOrderV1, fix.entries[0].key
			tc.wantEntryPulls, tc.wantNodePulls = 2, 1
			return tc
		}},
		{"order_decreasing", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.entries[0], tc.entries[1] = tc.entries[1], tc.entries[0]
			tc.nodes[0], tc.nodes[1] = tc.nodes[1], tc.nodes[0]
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryOrderV1, fix.entries[0].key
			tc.wantEntryPulls, tc.wantNodePulls = 2, 1
			return tc
		}},
		{"node_exhausted_stream", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes = tc.nodes[:2]
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeMissingV1, fix.nodes[2].key
			tc.wantEntryPulls, tc.wantNodePulls = 3, 3
			return tc
		}},
		{"node_exhausted_finalize", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes = tc.nodes[:10]
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeMissingV1, fix.nodes[10].key
			tc.wantEntryPulls, tc.wantNodePulls = 7, 11
			return tc
		}},
		{"node_key_greater", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes = append(tc.nodes[:2], tc.nodes[3:]...)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeMissingV1, fix.nodes[2].key
			tc.wantEntryPulls, tc.wantNodePulls = 3, 3
			return tc
		}},
		{"node_key_smaller", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes = append([]seedPullStep{{key: smallerNodeKey, value: make([]byte, 32), ok: true}}, tc.nodes...)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, smallerNodeKey
			tc.wantEntryPulls, tc.wantNodePulls = 1, 1
			return tc
		}},
		{"node_trailing_extra", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes = append(tc.nodes, seedPullStep{key: trailingNodeKey, value: make([]byte, 32), ok: true})
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, trailingNodeKey
			tc.wantEntryPulls, tc.wantNodePulls = 7, 12
			return tc
		}},
		{"node_value_byte_diff", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes[2].value = seedFlipByte(fix.nodes[2].value, len(fix.nodes[2].value)-1)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, fix.nodes[2].key
			tc.wantEntryPulls, tc.wantNodePulls = 3, 3
			return tc
		}},
		{"node_value_short", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes[2].value = seedCloneBytes(fix.nodes[2].value[:len(fix.nodes[2].value)-1])
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, fix.nodes[2].key
			tc.wantEntryPulls, tc.wantNodePulls = 3, 3
			return tc
		}},
		{"node_value_long", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes[2].value = append(seedCloneBytes(fix.nodes[2].value), 0x00)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, fix.nodes[2].key
			tc.wantEntryPulls, tc.wantNodePulls = 3, 3
			return tc
		}},
		{"scalar_count", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.expected.EntryCount++
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchCountV1, nil
			return tc
		}},
		{"scalar_bytes", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.expected.LogicalBytes++
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchBytesV1, nil
			return tc
		}},
		{"scalar_root", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			badRoot := fix.expected.UTXORoot
			badRoot[0] ^= 0xff
			tc.expected.UTXORoot = badRoot
			tc.bindingRoot = badRoot
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchRootV1, nil
			return tc
		}},
		{"scalar_binding", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.bindingRoot[0] ^= 0xff
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchBindingV1, nil
			return tc
		}},
		{"entry_empty_key_nonnil", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, emptyFix)
			tc.entries = []seedPullStep{{key: []byte{}, value: []byte{}, ok: true}}
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, []byte{}
			tc.wantEntryPulls, tc.wantNodePulls = 1, 0
			return tc
		}},
		{"entry_empty_key_nil", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, emptyFix)
			tc.entries = []seedPullStep{{key: nil, value: nil, ok: true}}
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, []byte{}
			tc.wantEntryPulls, tc.wantNodePulls = 1, 0
			return tc
		}},
		{"node_empty_key_on_empty_nonnil", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, emptyFix)
			tc.nodes = []seedPullStep{{key: []byte{}, value: []byte{}, ok: true}}
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, []byte{}
			tc.wantEntryPulls, tc.wantNodePulls = 1, 1
			return tc
		}},
		{"node_empty_key_on_empty_nil", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, emptyFix)
			tc.nodes = []seedPullStep{{key: nil, value: nil, ok: true}}
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, []byte{}
			tc.wantEntryPulls, tc.wantNodePulls = 1, 1
			return tc
		}},
		{"node_key_short_prefix", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes[0].key = shortNodeKey
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, shortNodeKey
			tc.wantEntryPulls, tc.wantNodePulls = 1, 1
			return tc
		}},
		{"node_key_long_prefix", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes[0].key = longNodeKey
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeMissingV1, fix.nodes[0].key
			tc.wantEntryPulls, tc.wantNodePulls = 1, 1
			return tc
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkSeedRoleCase(t, tc.make())
		})
	}
}

func TestSeedCompareTreeDamageClasses(t *testing.T) {
	fix := buildSeedOracle(t, 7, seedSixMap())
	emptyFix := buildSeedOracle(t, 7, seedEmptyMap())
	singleFix := buildSeedOracle(t, 7, seedSingleMap())
	highTwoFix := buildSeedOracle(t, 7, map[Outpoint]UtxoEntry{
		{Txid: [32]byte{0: 0x06, 31: 0x01}, Vout: 0}: seedP2PKUtxo(10, 1, false),
		{Txid: [32]byte{0: 0x06, 31: 0x01}, Vout: 1}: seedP2PKUtxo(20, 2, false),
	})
	highBranch := highTwoFix.nodes[2]
	if bytes.Compare(singleFix.nodes[0].key, highBranch.key) >= 0 {
		t.Fatalf("extra branch key does not sort after single leaf")
	}

	disconnectedKey, err := mdbx.TreeNodeKey(7, mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288})
	if err != nil || bytes.Compare(disconnectedKey, fix.nodes[0].key) >= 0 {
		t.Fatalf("build disconnected node key: err=%v", err)
	}

	histMap := seedTwoMap()
	opHist := Outpoint{Txid: [32]byte{31: 0x01}, Vout: 1}
	histEntry := histMap[opHist]
	histEntry.Value++
	histMap[opHist] = histEntry
	histFix := buildSeedOracle(t, 7, histMap)
	if !bytes.Equal(histFix.nodes[2].key, fix.nodes[2].key) || bytes.Equal(histFix.nodes[2].value, fix.nodes[2].value) {
		t.Fatalf("historical branch precondition failed")
	}

	foreignLowKey := seedCloneBytes(fix.nodes[0].key)
	binary.BigEndian.PutUint64(foreignLowKey[:8], 6)
	foreignHighKey := seedCloneBytes(fix.nodes[10].key)
	binary.BigEndian.PutUint64(foreignHighKey[:8], 8)

	cases := []struct {
		name string
		make func() seedRoleCase
	}{
		{"disconnected_node", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes = append([]seedPullStep{{key: disconnectedKey, value: make([]byte, 32), ok: true}}, tc.nodes...)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, disconnectedKey
			tc.wantEntryPulls, tc.wantNodePulls = 1, 1
			return tc
		}},
		{"duplicate_node_row", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			dup := tc.nodes[0]
			tc.nodes = append([]seedPullStep{tc.nodes[0], dup}, tc.nodes[1:]...)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, fix.nodes[0].key
			tc.wantEntryPulls, tc.wantNodePulls = 2, 2
			return tc
		}},
		{"historical_node_value", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes[2].value = seedCloneBytes(histFix.nodes[2].value)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, fix.nodes[2].key
			tc.wantEntryPulls, tc.wantNodePulls = 3, 3
			return tc
		}},
		{"deep_leaf_under_valid_root_branch", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes[0].value = seedFlipByte(fix.nodes[0].value, 0)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, fix.nodes[0].key
			tc.wantEntryPulls, tc.wantNodePulls = 1, 1
			return tc
		}},
		{"foreign_generation_lower", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes = append([]seedPullStep{{key: foreignLowKey, value: seedCloneBytes(fix.nodes[0].value), ok: true}}, tc.nodes...)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, foreignLowKey
			tc.wantEntryPulls, tc.wantNodePulls = 1, 1
			return tc
		}},
		{"foreign_generation_higher", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes[10].key = foreignHighKey
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeMissingV1, fix.nodes[10].key
			tc.wantEntryPulls, tc.wantNodePulls = 7, 11
			return tc
		}},
		{"empty_wrong_binding", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, emptyFix)
			tc.bindingRoot[31] ^= 0x01
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchBindingV1, nil
			tc.wantEntryPulls, tc.wantNodePulls = 1, 1
			return tc
		}},
		{"empty_stray_node", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, emptyFix)
			tc.nodes = []seedPullStep{{key: disconnectedKey, value: make([]byte, 32), ok: true}}
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, disconnectedKey
			tc.wantEntryPulls, tc.wantNodePulls = 1, 1
			return tc
		}},
		{"single_extra_branch", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, singleFix)
			tc.nodes = append(tc.nodes, seedPullStep{key: seedCloneBytes(highBranch.key), value: seedCloneBytes(highBranch.value), ok: true})
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, highBranch.key
			tc.wantEntryPulls, tc.wantNodePulls = 2, 2
			return tc
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkSeedRoleCase(t, tc.make())
		})
	}
}

func TestSeedComparePairRoles(t *testing.T) {
	curFix := buildSeedOracle(t, 7, seedSixMap())
	lagFix := buildSeedOracle(t, 9, seedSixMap())

	t.Run("lag_missing_deep_node", func(t *testing.T) {
		lagNodes := seedRowsToSteps(lagFix.nodes)
		lagNodes = lagNodes[1:]
		checkSeedPairCase(t, seedPairCase{
			currentGen: curFix.generation, currentBind: curFix.expected.UTXORoot,
			currentE: seedRowsToSteps(curFix.entries), currentN: seedRowsToSteps(curFix.nodes),
			lagGen: lagFix.generation, lagBind: lagFix.expected.UTXORoot,
			lagE: seedRowsToSteps(lagFix.entries), lagN: lagNodes,
			expected:     curFix.expected,
			wantMismatch: true, wantRole: ImageSeedRoleLagV1, wantKind: ImageSeedMismatchNodeMissingV1, wantKey: lagFix.nodes[0].key,
			wantCurE: 7, wantCurN: 12, wantLagE: 1, wantLagN: 1,
		})
	})
	t.Run("lag_wrong_binding", func(t *testing.T) {
		badLagBind := lagFix.expected.UTXORoot
		badLagBind[0] ^= 0xff
		checkSeedPairCase(t, seedPairCase{
			currentGen: curFix.generation, currentBind: curFix.expected.UTXORoot,
			currentE: seedRowsToSteps(curFix.entries), currentN: seedRowsToSteps(curFix.nodes),
			lagGen: lagFix.generation, lagBind: badLagBind,
			lagE: seedRowsToSteps(lagFix.entries), lagN: seedRowsToSteps(lagFix.nodes),
			expected:     curFix.expected,
			wantMismatch: true, wantRole: ImageSeedRoleLagV1, wantKind: ImageSeedMismatchBindingV1, wantKey: nil,
			wantCurE: 7, wantCurN: 12, wantLagE: 7, wantLagN: 12,
		})
	})
	t.Run("both_roles_damaged_current_wins", func(t *testing.T) {
		curNodes := seedRowsToSteps(curFix.nodes)
		curNodes[0].value = seedFlipByte(curFix.nodes[0].value, 0)
		lagEntries := seedRowsToSteps(lagFix.entries)
		lagEntries[0].key = seedCloneBytes(lagFix.entries[0].key[:43])
		checkSeedPairCase(t, seedPairCase{
			currentGen: curFix.generation, currentBind: curFix.expected.UTXORoot,
			currentE: seedRowsToSteps(curFix.entries), currentN: curNodes,
			lagGen: lagFix.generation, lagBind: lagFix.expected.UTXORoot,
			lagE: lagEntries, lagN: seedRowsToSteps(lagFix.nodes),
			expected:     curFix.expected,
			wantMismatch: true, wantRole: ImageSeedRoleCurrentV1, wantKind: ImageSeedMismatchNodeUnequalV1, wantKey: curFix.nodes[0].key,
			wantCurE: 1, wantCurN: 1, wantLagE: 0, wantLagN: 0,
		})
	})
}

func TestSeedCompareDomainRefusals(t *testing.T) {
	emptyFix := buildSeedOracle(t, 7, seedEmptyMap())
	singleFix := buildSeedOracle(t, 7, seedSingleMap())

	t.Run("role_zero", func(t *testing.T) {
		tc := seedRoleCaseFromFixture(ImageSeedRoleV1(0), emptyFix)
		tc.wantErr, tc.wantEntryPulls, tc.wantNodePulls = ErrImageSeedCompareDomainV1, 0, 0
		checkSeedRoleCase(t, tc)
	})
	t.Run("role_three", func(t *testing.T) {
		tc := seedRoleCaseFromFixture(ImageSeedRoleV1(3), emptyFix)
		tc.wantErr, tc.wantEntryPulls, tc.wantNodePulls = ErrImageSeedCompareDomainV1, 0, 0
		checkSeedRoleCase(t, tc)
	})
	t.Run("generation_zero_empty", func(t *testing.T) {
		tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, emptyFix)
		tc.generation = 0
		tc.wantErr, tc.wantEntryPulls, tc.wantNodePulls = ErrImageSeedCompareDomainV1, 0, 0
		checkSeedRoleCase(t, tc)
	})
	t.Run("generation_zero_single", func(t *testing.T) {
		tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, singleFix)
		tc.generation = 0
		tc.wantErr, tc.wantEntryPulls, tc.wantNodePulls = ErrImageSeedCompareDomainV1, 0, 0
		checkSeedRoleCase(t, tc)
	})
	t.Run("pair_current_zero", func(t *testing.T) {
		lagFix := buildSeedOracle(t, 9, seedEmptyMap())
		checkSeedPairCase(t, seedPairCase{
			currentGen: 0, currentBind: emptyFix.expected.UTXORoot,
			currentE: seedRowsToSteps(emptyFix.entries), currentN: seedRowsToSteps(emptyFix.nodes),
			lagGen: lagFix.generation, lagBind: lagFix.expected.UTXORoot,
			lagE: seedRowsToSteps(lagFix.entries), lagN: seedRowsToSteps(lagFix.nodes),
			expected: emptyFix.expected,
			wantErr:  ErrImageSeedCompareDomainV1,
		})
	})
	t.Run("pair_lag_zero_current_damaged", func(t *testing.T) {
		damagedCur := seedRowsToSteps(singleFix.entries)
		damagedCur[0].key = seedCloneBytes(singleFix.entries[0].key[:43])
		checkSeedPairCase(t, seedPairCase{
			currentGen: singleFix.generation, currentBind: singleFix.expected.UTXORoot,
			currentE: damagedCur, currentN: seedRowsToSteps(singleFix.nodes),
			lagGen: 0, lagBind: singleFix.expected.UTXORoot,
			lagE: seedRowsToSteps(singleFix.entries), lagN: seedRowsToSteps(singleFix.nodes),
			expected: singleFix.expected,
			wantErr:  ErrImageSeedCompareDomainV1,
		})
	})
	t.Run("pair_equal_generations", func(t *testing.T) {
		checkSeedPairCase(t, seedPairCase{
			currentGen: 5, currentBind: emptyFix.expected.UTXORoot,
			currentE: seedRowsToSteps(emptyFix.entries), currentN: seedRowsToSteps(emptyFix.nodes),
			lagGen: 5, lagBind: emptyFix.expected.UTXORoot,
			lagE: seedRowsToSteps(emptyFix.entries), lagN: seedRowsToSteps(emptyFix.nodes),
			expected: emptyFix.expected,
			wantErr:  ErrImageSeedCompareDomainV1,
		})
	})
}

func TestSeedCompareCoincidingFailures(t *testing.T) {
	fix := buildSeedOracle(t, 7, seedSixMap())
	trailingKey, err := mdbx.TreeNodeKey(8, mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288})
	if err != nil {
		t.Fatalf("build trailing key: %v", err)
	}

	cases := []struct {
		name string
		make func() seedRoleCase
	}{
		{"node_unequal_before_later_malformed_entry", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes[2].value = seedFlipByte(fix.nodes[2].value, 0)
			tc.entries[3].key = seedCloneBytes(fix.entries[3].key[:43])
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, fix.nodes[2].key
			tc.wantEntryPulls, tc.wantNodePulls = 3, 3
			return tc
		}},
		{"count_before_bytes", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.expected.EntryCount++
			tc.expected.LogicalBytes++
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchCountV1, nil
			return tc
		}},
		{"bytes_before_root", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.expected.LogicalBytes++
			tc.expected.UTXORoot[0] ^= 0xff
			tc.bindingRoot = tc.expected.UTXORoot
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchBytesV1, nil
			return tc
		}},
		{"root_before_binding", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.expected.UTXORoot[0] ^= 0xff
			tc.bindingRoot[1] ^= 0xff
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchRootV1, nil
			return tc
		}},
		{"malformed_value_before_duplicate_key_order", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.entries[1] = seedPullStep{
				key:   seedCloneBytes(fix.entries[0].key),
				value: seedCloneBytes(fix.entries[0].value[:19]),
				ok:    true,
			}
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, fix.entries[0].key
			tc.wantEntryPulls, tc.wantNodePulls = 2, 1
			return tc
		}},
		{"trailing_extra_node_before_count", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.nodes = append(tc.nodes, seedPullStep{key: trailingKey, value: make([]byte, 32), ok: true})
			tc.expected.EntryCount++
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, trailingKey
			tc.wantEntryPulls, tc.wantNodePulls = 7, 12
			return tc
		}},
		{"extra_entry_damaged_leaf_before_count", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.expected.EntryCount = 5
			tc.nodes[8].value = seedFlipByte(fix.nodes[8].value, 0)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, fix.nodes[8].key
			tc.wantEntryPulls, tc.wantNodePulls = 6, 9
			return tc
		}},
		{"finalize_top_branch_damaged_before_count", func() seedRoleCase {
			tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
			tc.expected.EntryCount = 5
			tc.nodes[10].value = seedFlipByte(fix.nodes[10].value, 0)
			tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, fix.nodes[10].key
			tc.wantEntryPulls, tc.wantNodePulls = 7, 11
			return tc
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			checkSeedRoleCase(t, tc.make())
		})
	}
}

func TestSeedComparePullErrors(t *testing.T) {
	curFix := buildSeedOracle(t, 7, seedSixMap())
	lagFix := buildSeedOracle(t, 9, seedSixMap())
	errPull := errors.New("persisted seed pull failure")

	nodesBeforeEntry := []int{0, 1, 2, 4, 6, 8, 9}
	entriesAtNode := []int{1, 2, 3, 3, 4, 4, 5, 5, 6, 7, 7, 7}

	t.Run("entry_positions", func(t *testing.T) {
		for pos := 0; pos <= len(curFix.entries); pos++ {
			t.Run(fmt.Sprintf("pos_%d", pos+1), func(t *testing.T) {
				tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, curFix)
				steps := append([]seedPullStep(nil), tc.entries[:pos]...)
				steps = append(steps, seedPullStep{err: errPull})
				steps = append(steps, tc.entries[pos:]...)
				tc.entries = steps
				tc.wantErr = errPull
				tc.wantEntryPulls = pos + 1
				tc.wantNodePulls = nodesBeforeEntry[pos]
				checkSeedRoleCase(t, tc)
			})
		}
	})
	t.Run("node_positions", func(t *testing.T) {
		for pos := 0; pos <= len(curFix.nodes); pos++ {
			t.Run(fmt.Sprintf("pos_%d", pos+1), func(t *testing.T) {
				tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, curFix)
				steps := append([]seedPullStep(nil), tc.nodes[:pos]...)
				steps = append(steps, seedPullStep{err: errPull})
				steps = append(steps, tc.nodes[pos:]...)
				tc.nodes = steps
				tc.wantErr = errPull
				tc.wantEntryPulls = entriesAtNode[pos]
				tc.wantNodePulls = pos + 1
				checkSeedRoleCase(t, tc)
			})
		}
	})
	t.Run("error_forms_entry", func(t *testing.T) {
		tcFalse := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, curFix)
		tcFalse.entries[0] = seedPullStep{ok: false, err: errPull}
		tcFalse.wantErr, tcFalse.wantEntryPulls, tcFalse.wantNodePulls = errPull, 1, 0
		checkSeedRoleCase(t, tcFalse)

		tcTrue := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, curFix)
		tcTrue.entries[0] = seedPullStep{
			key:   seedCloneBytes(curFix.entries[0].key[:43]),
			value: seedCloneBytes(curFix.entries[0].value),
			ok:    true,
			err:   errPull,
		}
		tcTrue.wantErr, tcTrue.wantEntryPulls, tcTrue.wantNodePulls = errPull, 1, 0
		checkSeedRoleCase(t, tcTrue)
	})
	t.Run("error_forms_node", func(t *testing.T) {
		tcFalse := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, curFix)
		tcFalse.nodes[0] = seedPullStep{ok: false, err: errPull}
		tcFalse.wantErr, tcFalse.wantEntryPulls, tcFalse.wantNodePulls = errPull, 1, 1
		checkSeedRoleCase(t, tcFalse)

		tcTrue := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, curFix)
		tcTrue.nodes[0] = seedPullStep{
			key:   seedCloneBytes(curFix.nodes[0].key),
			value: seedFlipByte(curFix.nodes[0].value, 0),
			ok:    true,
			err:   errPull,
		}
		tcTrue.wantErr, tcTrue.wantEntryPulls, tcTrue.wantNodePulls = errPull, 1, 1
		checkSeedRoleCase(t, tcTrue)
	})
	t.Run("trailing_error_before_count", func(t *testing.T) {
		tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, curFix)
		tc.nodes = append(tc.nodes, seedPullStep{ok: false, err: errPull})
		tc.expected.EntryCount++
		tc.wantErr, tc.wantEntryPulls, tc.wantNodePulls = errPull, 7, 12
		checkSeedRoleCase(t, tc)
	})
	t.Run("mismatch_stops_before_later_error", func(t *testing.T) {
		tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, curFix)
		tc.nodes[0].value = seedFlipByte(curFix.nodes[0].value, 0)
		tc.entries[1] = seedPullStep{err: errPull}
		tc.nodes[1] = seedPullStep{err: errPull}
		tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, curFix.nodes[0].key
		tc.wantEntryPulls, tc.wantNodePulls = 1, 1
		checkSeedRoleCase(t, tc)
	})
	t.Run("pair_current_entry_error", func(t *testing.T) {
		curE := seedRowsToSteps(curFix.entries)
		curE[0] = seedPullStep{err: errPull}
		checkSeedPairCase(t, seedPairCase{
			currentGen: curFix.generation, currentBind: curFix.expected.UTXORoot,
			currentE: curE, currentN: seedRowsToSteps(curFix.nodes),
			lagGen: lagFix.generation, lagBind: lagFix.expected.UTXORoot,
			lagE: seedRowsToSteps(lagFix.entries), lagN: seedRowsToSteps(lagFix.nodes),
			expected: curFix.expected,
			wantErr:  errPull, wantCurE: 1, wantCurN: 0, wantLagE: 0, wantLagN: 0,
		})
	})
	t.Run("pair_current_node_error", func(t *testing.T) {
		curN := seedRowsToSteps(curFix.nodes)
		curN[0] = seedPullStep{err: errPull}
		checkSeedPairCase(t, seedPairCase{
			currentGen: curFix.generation, currentBind: curFix.expected.UTXORoot,
			currentE: seedRowsToSteps(curFix.entries), currentN: curN,
			lagGen: lagFix.generation, lagBind: lagFix.expected.UTXORoot,
			lagE: seedRowsToSteps(lagFix.entries), lagN: seedRowsToSteps(lagFix.nodes),
			expected: curFix.expected,
			wantErr:  errPull, wantCurE: 1, wantCurN: 1, wantLagE: 0, wantLagN: 0,
		})
	})
	t.Run("pair_lag_entry_error", func(t *testing.T) {
		lagE := seedRowsToSteps(lagFix.entries)
		lagE[0] = seedPullStep{err: errPull}
		checkSeedPairCase(t, seedPairCase{
			currentGen: curFix.generation, currentBind: curFix.expected.UTXORoot,
			currentE: seedRowsToSteps(curFix.entries), currentN: seedRowsToSteps(curFix.nodes),
			lagGen: lagFix.generation, lagBind: lagFix.expected.UTXORoot,
			lagE: lagE, lagN: seedRowsToSteps(lagFix.nodes),
			expected: curFix.expected,
			wantErr:  errPull, wantCurE: 7, wantCurN: 12, wantLagE: 1, wantLagN: 0,
		})
	})
	t.Run("pair_lag_node_error", func(t *testing.T) {
		lagN := seedRowsToSteps(lagFix.nodes)
		lagN[0] = seedPullStep{err: errPull}
		checkSeedPairCase(t, seedPairCase{
			currentGen: curFix.generation, currentBind: curFix.expected.UTXORoot,
			currentE: seedRowsToSteps(curFix.entries), currentN: seedRowsToSteps(curFix.nodes),
			lagGen: lagFix.generation, lagBind: lagFix.expected.UTXORoot,
			lagE: seedRowsToSteps(lagFix.entries), lagN: lagN,
			expected: curFix.expected,
			wantErr:  errPull, wantCurE: 7, wantCurN: 12, wantLagE: 1, wantLagN: 1,
		})
	})
}

func TestSeedCompareBoundedPullsAndAliasing(t *testing.T) {
	fix := buildSeedOracle(t, 7, seedSixMap())
	entriesAtNode := []int{1, 2, 3, 3, 4, 4, 5, 5, 6, 7, 7}

	t.Run("stops_at_node_index", func(t *testing.T) {
		for idx := 0; idx < len(fix.nodes); idx++ {
			t.Run(fmt.Sprintf("node_%d", idx+1), func(t *testing.T) {
				tc := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
				tc.nodes[idx].value = seedFlipByte(fix.nodes[idx].value, 0)
				tc.wantMismatch, tc.wantRole, tc.wantKind, tc.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, fix.nodes[idx].key
				tc.wantEntryPulls = entriesAtNode[idx]
				tc.wantNodePulls = idx + 1
				checkSeedRoleCase(t, tc)
			})
		}
	})
	t.Run("shared_buffer_accept_and_key_isolation", func(t *testing.T) {
		acceptCase := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
		checkSeedRoleCase(t, acceptCase)

		smallerKey, err := mdbx.TreeNodeKey(7, mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288})
		if err != nil {
			t.Fatalf("build smaller key: %v", err)
		}
		nodeExtraCase := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
		nodeExtraCase.nodes = append([]seedPullStep{{key: smallerKey, value: make([]byte, 32), ok: true}}, nodeExtraCase.nodes...)
		nodeExtraCase.wantMismatch, nodeExtraCase.wantRole, nodeExtraCase.wantKind, nodeExtraCase.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, smallerKey
		nodeExtraCase.wantEntryPulls, nodeExtraCase.wantNodePulls = 1, 1
		checkSeedRoleCase(t, nodeExtraCase)

		badKey := seedCloneBytes(fix.entries[0].key[:43])
		entryMalformedCase := seedRoleCaseFromFixture(ImageSeedRoleCurrentV1, fix)
		entryMalformedCase.entries[0].key = badKey
		entryMalformedCase.wantMismatch, entryMalformedCase.wantRole, entryMalformedCase.wantKind, entryMalformedCase.wantKey = true, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, badKey
		entryMalformedCase.wantEntryPulls, entryMalformedCase.wantNodePulls = 1, 0
		checkSeedRoleCase(t, entryMalformedCase)
	})
}
