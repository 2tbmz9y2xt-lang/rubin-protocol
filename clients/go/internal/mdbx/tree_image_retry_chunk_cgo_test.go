//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"runtime"
	"sync"
	"testing"
)

func tircAssertEngineErr(t *testing.T, err error, class EngineClass, code int) {
	t.Helper()
	var ee *EngineError
	if !errors.As(err, &ee) || ee.Class != class || ee.Operation != string(operationUpdate) || ee.Code != code {
		t.Fatalf("err = %T(%v), want EngineError(%s,%s,%d)", err, err, class, operationUpdate, code)
	}
	if (code == codeKeyExist || code == codeNotFound) && ee.Diagnostic != nativeDiagnostic(code) {
		t.Fatalf("diagnostic = %q, want %q", ee.Diagnostic, nativeDiagnostic(code))
	}
}

func tircSeedRetryStore(t *testing.T, old TreeAuthorityV1) (*Store, string, *OperationReservationOwner) {
	t.Helper()
	s, path, o := prunedTreeSeed(t, old)
	return s, path, o
}

func tircRunPub(s *Store, o *OperationReservationOwner, hold uint64, tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw) tiOutcome {
	return tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) {
		return TreeImagePublicationV1{
			Tag:         tag,
			Authority:   auth,
			RecordLimit: limit,
			Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				for _, rec := range recs {
					if err := yield(tiLawToCgoRecord(rec)); err != nil {
						return err
					}
				}
				return nil
			},
		}, nil
	})
}

func TestTreeImageRetryAndChunkCommitV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	s, _, o := tircSeedRetryStore(t, oldRetry)
	zero16 := make([]byte, 16)
	one16 := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	two16 := []byte{0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2}
	utxoVal, nodeVal1, nodeVal2 := tircValidUTXOVal(), tircValidNodeVal(), tircValidNodeVal()
	nodeVal2[0] = 0x7b

	// Tag 1 retry commit.
	retryAuth := tircEncode(t, nextRetry)
	out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)})
	if out.r.err != nil || out.r.truth != CommitTruthNew || out.r.stage != UpdateStageCommitMayHaveCrossed || out.r.index != -1 {
		t.Fatalf("retry commit = (%d,%d,%d,%v), want (New,MayHaveCrossed,-1,nil)", out.r.truth, out.r.stage, out.r.index, out.r.err)
	}
	got02, present := tiMeta02(t, s)
	if !present || !bytes.Equal(got02, retryAuth) {
		t.Fatalf("meta 0x02 after retry mismatch: present=%v", present)
	}

	// Tag 2 chunk 1: insert UTXOs (tags 1, 3, 5) and nodes (tags 1, 2, 4).
	chunk1 := nextRetry
	chunk1.Progress.Payload = []byte("c1")
	chunk1Auth := tircEncode(t, chunk1)
	out = tircRunPub(s, o, 0, 2, chunk1Auth, 10, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal),
		tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal),
		tircUTXORec(5, 6, 5, false, treeImageAfterLiteral, utxoVal),
		tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal1),
		tircNodeRec(5, 6, 2, false, treeImageAfterLiteral, nodeVal1),
		tircNodeRec(5, 6, 4, false, treeImageAfterLiteral, nodeVal1),
	})
	if out.r.err != nil || out.r.truth != CommitTruthNew || out.r.stage != UpdateStageCommitMayHaveCrossed {
		t.Fatalf("chunk 1 commit = (%d,%d,%v)", out.r.truth, out.r.stage, out.r.err)
	}

	// Tag 2 chunk 2: interleaved UTXO insert (tag 2, 4), node replace (tag 2), node delete (tag 4), node insert (tag 5), leaving untouched keys (UTXO 1,3,5; node 1).
	chunk2 := chunk1
	chunk2.Progress.Payload = []byte("c2")
	chunk2Auth := tircEncode(t, chunk2)
	out = tircRunPub(s, o, 0, 2, chunk2Auth, 10, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, two16),
		tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal),
		tircUTXORec(5, 6, 4, false, treeImageAfterLiteral, utxoVal),
		tircNodeRec(5, 6, 2, true, treeImageAfterLiteral, nodeVal2),
		tircNodeRec(5, 6, 4, true, treeImageAfterDelete, nil),
		tircNodeRec(5, 6, 5, false, treeImageAfterLiteral, nodeVal1),
	})
	if out.r.err != nil || out.r.truth != CommitTruthNew || out.r.stage != UpdateStageCommitMayHaveCrossed {
		t.Fatalf("chunk 2 commit = (%d,%d,%v)", out.r.truth, out.r.stage, out.r.err)
	}

	// Verify untouched keys, replaced node, and deleted node via public Reader.
	mustEnvironment(t, s.View(func(r *Reader) error {
		v, ok, err := r.Get(TreeSchemaV1DBIs()[1], tircUTXOKey(5, 1))
		if err != nil || !ok || !bytes.Equal(v, utxoVal) {
			t.Fatalf("untouched utxo 1 = (%v,%v)", ok, err)
		}
		v, ok, err = r.Get(TreeSchemaV1DBIs()[8], tircNodeKey(5, 2))
		if err != nil || !ok || !bytes.Equal(v, nodeVal2) {
			t.Fatalf("replaced node 2 = (%v,%v)", ok, err)
		}
		_, ok, err = r.Get(TreeSchemaV1DBIs()[8], tircNodeKey(5, 4))
		if err != nil || ok {
			t.Fatalf("deleted node 4 = (%v,%v), want absent", ok, err)
		}
		return nil
	}))

	// Zero-entry identical-envelope Tag 2 chunk commits cleanly.
	out = tircRunPub(s, o, 0, 2, chunk2Auth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("zero-entry chunk = (%d,%v)", out.r.truth, out.r.err)
	}
}

func TestTreeImageRetryChunkRefusalsAndRetryV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	s, _, o := tircSeedRetryStore(t, oldRetry)
	zero16 := make([]byte, 16)
	one16 := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	utxoVal, nodeVal := tircValidUTXOVal(), tircValidNodeVal()

	// Commit Tag 1 retry and one UTXO + node.
	retryAuth := tircEncode(t, nextRetry)
	if out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
		t.Fatalf("seed retry: %v", out.r.err)
	}
	chunk1 := nextRetry
	chunk1.Progress.Payload = bytes.Repeat([]byte{'a'}, 70*1024)
	chunk1Auth := tircEncode(t, chunk1)
	if out := tircRunPub(s, o, 0, 2, chunk1Auth, 4, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal),
		tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal),
	}); out.r.err != nil {
		t.Fatalf("seed chunk 1: %v", out.r.err)
	}

	chunk2 := nextRetry
	chunk2.Progress.Payload = []byte("s")
	chunk2Auth := tircEncode(t, chunk2)

	// Presence synthesis: BeforePresent=false when key exists -> codeKeyExist.
	out := tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal),
	})
	tircAssertEngineErr(t, out.r.err, EngineStateMismatch, codeKeyExist)

	// Presence synthesis: BeforePresent=true when key absent -> codeNotFound.
	out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		tircNodeRec(5, 6, 9, true, treeImageAfterLiteral, nodeVal),
	})
	tircAssertEngineErr(t, out.r.err, EngineStateMismatch, codeNotFound)

	// RecordLimit exceeded -> Capacity/-30417.
	out = tircRunPub(s, o, 0, 2, chunk2Auth, 1, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal),
	})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)

	// Tag 3 and Tag 4 refused before Replay.
	for _, tag := range []uint8{3, 4} {
		replays := 0
		out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: tag, Authority: chunk2Auth, RecordLimit: 1, Replay: func(*Reader, func(TreeImageRecordV1) error) error {
				replays++
				return nil
			}}, nil
		})
		tiInvalidBatch(t, out.r.err)
		if replays != 0 {
			t.Fatalf("tag %d replays = %d, want 0", tag, replays)
		}
	}

	// Incomplete stream refusal precedes K02 capacity refusal when hold fits fixedBytes + records but not 2*len(OLD_0x02).
	fixed, _ := imageFixedBytesV1(uint64(len(chunk2Auth)))
	need := fixed + 2*uint64(len(chunk1Auth))
	holdTooBig := LaneMaxBytes - (need - 1)
	out = tircRunPub(s, o, holdTooBig, 2, chunk2Auth, 2, nil)
	tiInvalidBatch(t, out.r.err)

	// Exact-ceiling funding with 2*len(OLD_0x02) > imageRangeWindowBytesV1 > len(NEW_0x02).
	out = tircRunPub(s, o, holdTooBig, 2, chunk2Auth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)

	// Same-Store retry at exact funding ceiling succeeds without reopening.
	out = tircRunPub(s, o, LaneMaxBytes-need, 2, chunk2Auth, 2, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal),
	})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("same-store retry at exact ceiling = (%d,%v)", out.r.truth, out.r.err)
	}
}

func TestTreeImageRetryChunkCapacityBoundariesV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	s, _, o := tircSeedRetryStore(t, oldRetry)
	zero16 := make([]byte, 16)
	one16 := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	retryAuth := tircEncode(t, nextRetry)
	if out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
		t.Fatalf("seed retry: %v", out.r.err)
	}
	smallChunk := nextRetry
	smallChunk.Progress.Payload = []byte("ok")
	smallAuth := tircEncode(t, smallChunk)
	fixed, _ := imageFixedBytesV1(uint64(len(smallAuth)))

	// 1. Fixed hold boundary: 1 byte short -> EngineCapacity/-30417, OLD/Prewrite/-1, same-Store retry succeeds.
	out := tircRunPub(s, o, LaneMaxBytes-(fixed-1), 2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)

	// 2. Range window boundary (131208 dominates small OLD/NEW 0x02): 1 byte short fails, exact ceiling passes.
	winNeed := fixed + imageRangeWindowBytesV1
	out = tircRunPub(s, o, LaneMaxBytes-(winNeed-1), 2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
	out = tircRunPub(s, o, LaneMaxBytes-winNeed, 2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("exact window ceiling = (%d,%v)", out.r.truth, out.r.err)
	}

	// 3. Per-record funding boundary: observe exact refusing yield ordinal when UTXO literal (53B) exceeds remainder (>32B counter).
	utxoVal := tircValidUTXOVal()
	recNeed := fixed + uint64(len(utxoVal))
	var yieldErrs [2]error
	out = tiCall(s, o, LaneOperation, LaneMaxBytes-(recNeed-1), func(*Reader) (TreeImagePublicationV1, error) {
		return TreeImagePublicationV1{Tag: 2, Authority: smallAuth, RecordLimit: 4, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			yieldErrs[0] = yield(tiLawToCgoRecord(tircCounterRec(5, 6, true, one16)))
			yieldErrs[1] = yield(tiLawToCgoRecord(tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal)))
			return yieldErrs[1]
		}}, nil
	})
	if yieldErrs[0] != nil {
		t.Fatalf("first yield unexpectedly failed: %v", yieldErrs[0])
	}
	tircAssertEngineErr(t, yieldErrs[1], EngineCapacity, -30417)
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
	out = tircRunPub(s, o, LaneMaxBytes-winNeed, 2, smallAuth, 4, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal),
	})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("same-store retry after per-record capacity refusal = (%d,%v)", out.r.truth, out.r.err)
	}
}

func TestTreeImageRetryChunkLargeInterleavedMergeV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	s, _, o := tircSeedRetryStore(t, oldRetry)
	zero16 := make([]byte, 16)
	one16 := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	utxoVal, nodeVal1, nodeVal2 := tircValidUTXOVal(), tircValidNodeVal(), tircValidNodeVal()
	nodeVal2[0] = 0x7c

	retryAuth := tircEncode(t, nextRetry)
	if out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
		t.Fatalf("seed retry: %v", out.r.err)
	}
	const count = 256
	seedRecs := make([]treeImageRecordLaw, 0, 1+2*count)
	seedRecs = append(seedRecs, tircCounterRec(5, 6, true, one16))
	utxoKey := func(gen uint64, i int) []byte {
		var k [44]byte
		binary.BigEndian.PutUint64(k[:8], gen)
		binary.BigEndian.PutUint32(k[8:12], uint32(i*2))
		return k[:]
	}
	nodeKey := func(gen uint64, i int) []byte {
		var k [46]byte
		binary.BigEndian.PutUint64(k[:8], gen)
		binary.BigEndian.PutUint32(k[8:12], uint32(i*2))
		return k[:]
	}
	utxoDBI, nodeDBI := TreeSchemaV1DBIs()[1], TreeSchemaV1DBIs()[8]
	for i := range count {
		seedRecs = append(seedRecs, treeImageRecordLaw{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: utxoDBI, key: utxoKey(5, i), afterKind: treeImageAfterLiteral, literal: utxoVal},
			{dbi: utxoDBI, key: utxoKey(6, i), afterKind: treeImageAfterLiteral, literal: utxoVal},
		}})
	}
	for i := range count {
		seedRecs = append(seedRecs, treeImageRecordLaw{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: nodeDBI, key: nodeKey(5, i), afterKind: treeImageAfterLiteral, literal: nodeVal1},
			{dbi: nodeDBI, key: nodeKey(6, i), afterKind: treeImageAfterLiteral, literal: nodeVal1},
		}})
	}
	chunk1 := nextRetry
	chunk1.Progress.Payload = []byte("bulk1")
	if out := tircRunPub(s, o, 0, 2, tircEncode(t, chunk1), uint64(len(seedRecs)), seedRecs); out.r.err != nil {
		t.Fatalf("seed bulk chunk: %v", out.r.err)
	}

	// Interleave inserts, replaces, and deletes across the 256-key rank 1/8 ranges.
	oddUTXO := func(gen uint64, i int) []byte {
		var k [44]byte
		binary.BigEndian.PutUint64(k[:8], gen)
		binary.BigEndian.PutUint32(k[8:12], uint32(i*2+1))
		return k[:]
	}
	chunk2 := chunk1
	chunk2.Progress.Payload = []byte("bulk2")
	out := tircRunPub(s, o, 0, 2, tircEncode(t, chunk2), 16, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: utxoDBI, key: oddUTXO(5, 10), afterKind: treeImageAfterLiteral, literal: utxoVal},
			{dbi: utxoDBI, key: oddUTXO(6, 10), afterKind: treeImageAfterLiteral, literal: utxoVal},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: utxoDBI, key: oddUTXO(5, 200), afterKind: treeImageAfterLiteral, literal: utxoVal},
			{dbi: utxoDBI, key: oddUTXO(6, 200), afterKind: treeImageAfterLiteral, literal: utxoVal},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: nodeDBI, key: nodeKey(5, 50), beforePresent: true, afterKind: treeImageAfterLiteral, literal: nodeVal2},
			{dbi: nodeDBI, key: nodeKey(6, 50), beforePresent: true, afterKind: treeImageAfterLiteral, literal: nodeVal2},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: nodeDBI, key: nodeKey(5, 150), beforePresent: true, afterKind: treeImageAfterDelete},
			{dbi: nodeDBI, key: nodeKey(6, 150), beforePresent: true, afterKind: treeImageAfterDelete},
		}},
	})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("interleaved bulk chunk = (%d,%v)", out.r.truth, out.r.err)
	}
	mustEnvironment(t, s.View(func(r *Reader) error {
		for _, gen := range []uint64{5, 6} {
			if v, ok, err := r.Get(utxoDBI, utxoKey(gen, 128)); err != nil || !ok || !bytes.Equal(v, utxoVal) {
				t.Fatalf("untouched utxo gen %d = (%v,%v)", gen, ok, err)
			}
			if v, ok, err := r.Get(nodeDBI, nodeKey(gen, 50)); err != nil || !ok || !bytes.Equal(v, nodeVal2) {
				t.Fatalf("replaced node gen %d = (%v,%v)", gen, ok, err)
			}
			if _, ok, err := r.Get(nodeDBI, nodeKey(gen, 150)); err != nil || ok {
				t.Fatalf("deleted node gen %d = (%v,%v)", gen, ok, err)
			}
		}
		return nil
	}))

	// Verify bounded cursor merge allocates 0 bytes per 256-key drain (no map/slice key retention).
	keys := make([][]byte, count)
	for i := range count {
		keys[i] = utxoKey(5, i)
	}
	nextKey := func(_ uint8, _, seek []byte) ([]byte, bool, error) {
		for _, k := range keys {
			if bytes.Compare(k, seek) >= 0 {
				return k, true, nil
			}
		}
		return nil, false, nil
	}
	ops := treeImageMergeOpsV1{oldNextKey: nextKey, nextKey: nextKey, oldEqual: func(DBI, []byte) (bool, error) { return true, nil }}
	m := newImageRangeMergeV1(5, 6)
	allocs := testing.AllocsPerRun(20, func() {
		m = newImageRangeMergeV1(5, 6)
		if ok, err := m.drainCursorV1(&m.cursors[0][0], nil, ops); !ok || err != nil {
			t.Fatalf("drain = (%v,%v)", ok, err)
		}
	})
	if allocs != 0 {
		t.Fatalf("bounded cursor merge allocs = %v, want 0", allocs)
	}
}

func TestTreeImageRetryChunkHostileV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	s, _, o := tircSeedRetryStore(t, oldRetry)
	zero16 := make([]byte, 16)
	retryAuth := tircEncode(t, nextRetry)

	// Zero-alloc pre-funding descriptor/inspection path on valid-syntax Authority failing transition admission.
	oldRetryRaw := tircEncode(t, oldRetry)
	badAuth := tircEncode(t, func() TreeAuthorityV1 {
		a := nextRetry
		a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("wrong")}
		return a
	}())
	badPub := TreeImagePublicationV1{Tag: 1, Authority: badAuth, RecordLimit: 1, Replay: func(*Reader, func(TreeImageRecordV1) error) error { return nil }}
	allocs := testing.AllocsPerRun(50, func() {
		_, _, ok := publicationDescriptorV1(true, &badPub)
		_, _, _, admitted, oldErr := treeImageAdmitPresentRawPairV1(badPub.Tag, oldRetryRaw, badPub.Authority)
		if !ok || oldErr != nil || admitted {
			t.Fatal("expected pre-funding transition refusal")
		}
	})
	if allocs != 0 {
		t.Fatalf("pre-funding inspection allocs = %v, want 0", allocs)
	}

	// Public UpdateImageV1 with a MaxMetadataBytes OLD meta[0x02] must not copy OLD bytes before hold growth.
	bigOld := tircRetryNext(oldRetry)
	baseLen := len(tircEncode(t, bigOld))
	bigOld.Progress.Payload = bytes.Repeat([]byte("a"), len(bigOld.Progress.Payload)+(MaxMetadataBytes-baseLen))
	bigNext := bigOld
	bigNext.Progress.Payload = []byte("p2")
	bigNextRaw := tircEncode(t, bigNext)
	sBig, _, oBig := tircSeedRetryStore(t, bigOld)
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	for range 5 {
		res := tircRunPub(sBig, oBig, 0, 3, retryAuth, 1, nil)
		tiInvalidBatch(t, res.r.err)
		res = tircRunPub(sBig, oBig, LaneMaxBytes-100, 2, bigNextRaw, 1, nil)
		tircAssertEngineErr(t, res.r.err, EngineCapacity, -30417)
	}
	runtime.ReadMemStats(&m1)
	if avg := (m1.TotalAlloc - m0.TotalAlloc) / 10; avg >= 32768 {
		t.Fatalf("public UpdateImageV1 pre-funding avg alloc = %d B, want < 32768 B (MaxMetadataBytes OLD must not copy)", avg)
	}

	// Hostile Replay: yield after return, yield after first refusal, and Goexit mid-pass.
	var escapedYield func(TreeImageRecordV1) error
	var y1Err, y2Err error
	out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
		return TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			escapedYield = yield
			y1Err = yield(TreeImageRecordV1{Kind: 2})
			y2Err = yield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16)))
			return y1Err
		}}, nil
	})
	tiInvalidBatch(t, out.r.err)
	if y1Err == nil || !errors.Is(y2Err, y1Err) {
		t.Fatalf("second yield err = %v, want same refusal as first %v", y2Err, y1Err)
	}
	if err := escapedYield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16))); err == nil {
		t.Fatal("escaped yield succeeded after Replay exit")
	}

	// Goexit mid-pass cleans up cleanly without calling t.Fatal off test goroutine.
	var wg sync.WaitGroup
	var preflightReached bool
	var preflightOut tiOutcome
	wg.Add(1)
	go func() {
		defer wg.Done()
		preflightOut = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(*Reader, func(TreeImageRecordV1) error) error {
				preflightReached = true
				runtime.Goexit()
				return nil
			}}, nil
		})
	}()
	wg.Wait()
	if !preflightReached || preflightOut.returned {
		t.Fatalf("preflight Goexit probe reached=%v returned=%v, want (true,false)", preflightReached, preflightOut.returned)
	}

	// Fixed hold growth capacity refusal keeps Store OPEN.
	out = tircRunPub(s, o, LaneMaxBytes-100, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	tircAssertEngineErr(t, requireScaledReadV1(&treePairReadBudgetV1{}, math.MaxUint64, 0), EngineCapacity, -30417)

	// Goexit in section pass 2 cleans up section cleanly without calling t.Fatal off test goroutine.
	var sectionReached bool
	var sectionOut tiOutcome
	wg.Add(1)
	go func() {
		defer wg.Done()
		passes := 0
		sectionOut = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				passes++
				if passes == 2 {
					sectionReached = true
					runtime.Goexit()
				}
				return yield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16)))
			}}, nil
		})
	}()
	wg.Wait()
	if !sectionReached || sectionOut.returned {
		t.Fatalf("section Goexit probe reached=%v returned=%v, want (true,false)", sectionReached, sectionOut.returned)
	}

	// Oversized 47-byte native key in drainCursorV1 returns mismatch immediately without looping.
	merge := newImageRangeMergeV1(5, 6)
	oversized := append(tircUTXOKey(5, 1), 1, 2, 3)
	calls := 0
	nextOversized := func(uint8, []byte, []byte) ([]byte, bool, error) {
		calls++
		return oversized, true, nil
	}
	ok, err := merge.drainCursorV1(&merge.cursors[0][0], nil, treeImageMergeOpsV1{
		oldNextKey: nextOversized,
		nextKey:    nextOversized,
		oldEqual:   func(DBI, []byte) (bool, error) { return true, nil },
	})
	if !errors.Is(err, errTreeImageNativeKey) || ok || calls != 1 {
		t.Fatalf("oversized drainCursorV1 = (%v,%v,calls=%d), want (false,errTreeImageNativeKey,1)", ok, err, calls)
	}

	// Store remains OPEN and accepts a valid retry after hostile Goexit.
	out = tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("retry after Goexit = (%d,%v)", out.r.truth, out.r.err)
	}
}

func TestTreeImageRetryChunkErrorPathsV1(t *testing.T) {
	tircAssertEngineErr(t, imageMergeErrV1(false, errTreeImageNativeKey, "d"), EngineIntegrity, codeProblem)

	sentinel := errors.New("readback callback error")
	okOld := func(DBI, []byte) (bool, error) { return true, nil }
	okNew := func(DBI, []byte, []byte) (bool, error) { return true, nil }
	okAbs := func(DBI, []byte) (bool, error) { return true, nil }
	okEmpty := func(uint8, []byte) (bool, error) { return true, nil }

	st := &treeRetryChunkStateV1{mode: treeImageModeRetry, targetCur: 5, targetLag: 6, authorityBytes: []byte{1}}
	merge := newImageRangeMergeV1(5, 6)
	for _, ops := range []treeImageReadOpsV1{
		{oldEqual: func(DBI, []byte) (bool, error) { return false, sentinel }, newEqual: okNew, rangeEmpty: okEmpty},
		{oldEqual: okOld, newEqual: func(DBI, []byte, []byte) (bool, error) { return false, sentinel }, rangeEmpty: okEmpty},
		{oldEqual: okOld, newEqual: okNew, rangeEmpty: func(uint8, []byte) (bool, error) { return false, sentinel }},
	} {
		if _, _, err := st.evalTailP5V1(ops, &merge, true, true); !errors.Is(err, sentinel) {
			t.Fatalf("evalTailP5V1 err = %v, want %v", err, sentinel)
		}
	}

	litRec := tiLawToCgoRecord(tircCounterRec(5, 6, true, make([]byte, 16)))
	delRec := tiLawToCgoRecord(tircNodeRec(5, 6, 1, true, treeImageAfterDelete, nil))
	for _, tc := range []struct {
		rec TreeImageRecordV1
		ops treeImageReadOpsV1
	}{
		{litRec, treeImageReadOpsV1{oldEqual: func(DBI, []byte) (bool, error) { return false, sentinel }, newEqual: okNew, newAbsentEqual: okAbs}},
		{litRec, treeImageReadOpsV1{oldEqual: okOld, newEqual: func(DBI, []byte, []byte) (bool, error) { return false, sentinel }, newAbsentEqual: okAbs}},
		{delRec, treeImageReadOpsV1{oldEqual: okOld, newEqual: okNew, newAbsentEqual: func(DBI, []byte) (bool, error) { return false, sentinel }}},
	} {
		if _, _, err := evalRetryChunkRecordP5V1(tc.rec, tc.ops, true, true); !errors.Is(err, sentinel) {
			t.Fatalf("evalRetryChunkRecordP5V1 err = %v, want %v", err, sentinel)
		}
	}

	for _, nonEmpty := range [][2]uint64{{1, 5}, {8, 6}} {
		if ok, err := targetRangesEmptyV1(treeImageModeRetry, 5, 6, func(rank uint8, p []byte) (bool, error) {
			return uint64(rank) != nonEmpty[0] || binary.BigEndian.Uint64(p) != nonEmpty[1], nil
		}); ok || err != nil {
			t.Fatalf("targetRangesEmptyV1 nonEmpty=%v = (%v,%v), want (false,nil)", nonEmpty, ok, err)
		}
	}
	oldRetry := tircRetryOld(5)
	s, _, o := tircSeedRetryStore(t, oldRetry)
	tsRun(t, s, o, LaneOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[1], Key: tircUTXOKey(5, 1), AfterKind: AfterLiteral, Literal: tircValidUTXOVal()}}}})
	out := tircRunPub(s, o, 0, 1, tircEncode(t, tircRetryNext(oldRetry)), 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, make([]byte, 16))})
	tircAssertEngineErr(t, out.r.err, EngineStateMismatch, codeProblem)
	out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
}
