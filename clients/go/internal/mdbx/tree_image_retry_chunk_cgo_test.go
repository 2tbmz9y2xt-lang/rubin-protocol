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
	"time"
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

func tircRunPub(s *Store, o *OperationReservationOwner, hold uint64, tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw) tiOutcome {
	return tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) {
		return TreeImagePublicationV1{Tag: tag, Authority: auth, RecordLimit: limit, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			for _, rec := range recs {
				if err := yield(tiLawToCgoRecord(rec)); err != nil {
					return err
				}
			}
			return nil
		}}, nil
	})
}

func TestTreeImageRetryAndChunkCommitV1(t *testing.T) {
	oldRetry, zero16 := tircRetryOld(5), make([]byte, 16)
	nextRetry, one16, two16 := tircRetryNext(oldRetry), []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}, []byte{0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2}
	s, _, o := prunedTreeSeed(t, oldRetry)
	utxoVal, nodeVal1, nodeVal2 := tircValidUTXOVal(), tircValidNodeVal(), tircValidNodeVal()
	nodeVal2[0] = 0x7b
	meta := TreeSchemaV1DBIs()[0]
	activeRows := []Mutation{
		{DBI: meta, Key: tircCounterKey(1), AfterKind: AfterLiteral, Literal: []byte{7: 3, 15: 3}},
		{DBI: meta, Key: tircCounterKey(2), AfterKind: AfterLiteral, Literal: []byte{7: 4, 15: 4}},
	}
	seed := tsRun(t, s, o, LaneOperation, TreeOperationV1{Pair: TreePairV1{Mutations: activeRows}})
	seed.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, seed.err)
	retryAuth := tircEncode(t, nextRetry)
	out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)})
	if out.r.err != nil || out.r.truth != CommitTruthNew || out.r.stage != UpdateStageCommitMayHaveCrossed || out.r.index != -1 {
		t.Fatalf("retry commit = (%d,%d,%d,%v), want (New,MayHaveCrossed,-1,nil)", out.r.truth, out.r.stage, out.r.index, out.r.err)
	}
	mustEnvironment(t, s.View(func(r *Reader) error {
		for _, row := range []struct{ key, value []byte }{
			{[]byte{2}, retryAuth},
			{tircCounterKey(5), zero16},
			{tircCounterKey(6), zero16},
			{activeRows[0].Key, activeRows[0].Literal},
			{activeRows[1].Key, activeRows[1].Literal},
		} {
			got, present, err := r.Get(meta, row.key)
			if err != nil || !present || !bytes.Equal(got, row.value) {
				t.Fatalf("first View after retry: key=%x present=%v value=%x error=%v", row.key, present, got, err)
			}
		}
		return nil
	}))
	// Tag 2 chunk 1: insert UTXOs (tags 1, 3, 5) and nodes (tags 1, 2, 4).
	chunk1 := tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("c1") })
	out = tircRunPub(s, o, 0, 2, tircEncode(t, chunk1), 10, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal), tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal), tircUTXORec(5, 6, 5, false, treeImageAfterLiteral, utxoVal),
		tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal1), tircNodeRec(5, 6, 2, false, treeImageAfterLiteral, nodeVal1), tircNodeRec(5, 6, 4, false, treeImageAfterLiteral, nodeVal1),
	})
	if out.r.err != nil || out.r.truth != CommitTruthNew || out.r.stage != UpdateStageCommitMayHaveCrossed {
		t.Fatalf("chunk 1 commit = (%d,%d,%v)", out.r.truth, out.r.stage, out.r.err)
	}
	// Tag 2 chunk 2: interleaved UTXO insert (tag 2, 4), node replace (tag 2), node delete (tag 4), node insert (tag 5), leaving untouched keys (UTXO 1,3,5; node 1).
	chunk2Auth := tircEncode(t, tircMut(chunk1, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("c2") }))
	out = tircRunPub(s, o, 0, 2, chunk2Auth, 10, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, two16), tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal), tircUTXORec(5, 6, 4, false, treeImageAfterLiteral, utxoVal),
		tircNodeRec(5, 6, 2, true, treeImageAfterLiteral, nodeVal2), tircNodeRec(5, 6, 4, true, treeImageAfterDelete, nil), tircNodeRec(5, 6, 5, false, treeImageAfterLiteral, nodeVal1),
	})
	if out.r.err != nil || out.r.truth != CommitTruthNew || out.r.stage != UpdateStageCommitMayHaveCrossed {
		t.Fatalf("chunk 2 commit = (%d,%d,%v)", out.r.truth, out.r.stage, out.r.err)
	}
	mustEnvironment(t, s.View(func(r *Reader) error {
		for _, row := range activeRows {
			got, present, err := r.Get(meta, row.Key)
			if err != nil || !present || !bytes.Equal(got, row.Literal) {
				t.Fatalf("active counter %x after chunk = (%x,%v,%v), want %x", row.Key, got, present, err, row.Literal)
			}
		}
		if v, ok, err := r.Get(TreeSchemaV1DBIs()[1], tircUTXOKey(5, 1)); err != nil || !ok || !bytes.Equal(v, utxoVal) {
			t.Fatalf("untouched utxo 1 = (%v,%v)", ok, err)
		}
		if v, ok, err := r.Get(TreeSchemaV1DBIs()[8], tircNodeKey(5, 2)); err != nil || !ok || !bytes.Equal(v, nodeVal2) {
			t.Fatalf("replaced node 2 = (%v,%v)", ok, err)
		}
		if _, ok, err := r.Get(TreeSchemaV1DBIs()[8], tircNodeKey(5, 4)); err != nil || ok {
			t.Fatalf("deleted node 4 = (%v,%v), want absent", ok, err)
		}
		return nil
	}))
	if out = tircRunPub(s, o, 0, 2, chunk2Auth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)}); out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("zero-entry chunk = (%d,%v)", out.r.truth, out.r.err)
	}
}

func tircRetryUnchangedChunk(t *testing.T, s *Store, o *OperationReservationOwner, authority, counter []byte) {
	t.Helper()
	out := tircRunPub(s, o, 0, 2, authority, 1, []treeImageRecordLaw{tircCounterRec(5, 6, true, counter)})
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
}

func TestTreeImageRetryChunkRefusalsAndRetryV1(t *testing.T) {
	oldRetry, zero16, one16 := tircRetryOld(5), make([]byte, 16), []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	nextRetry, utxoVal, nodeVal := tircRetryNext(oldRetry), tircValidUTXOVal(), tircValidNodeVal()
	s, _, o := prunedTreeSeed(t, oldRetry)
	if out := tircRunPub(s, o, 0, 1, tircEncode(t, nextRetry), 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
		t.Fatalf("seed retry: %v", out.r.err)
	}
	chunk1Auth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = bytes.Repeat([]byte{'a'}, 70*1024) }))
	if out := tircRunPub(s, o, 0, 2, chunk1Auth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal), tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal)}); out.r.err != nil {
		t.Fatalf("seed chunk 1: %v", out.r.err)
	}
	chunk2Auth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("s") }))
	retryUnchanged := func(out tiOutcome) {
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tircRetryUnchangedChunk(t, s, o, chunk1Auth, one16)
	}
	// Presence synthesis: BeforePresent=false when key exists -> codeKeyExist; BeforePresent=true when absent -> codeNotFound.
	out := tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal)})
	tircAssertEngineErr(t, out.r.err, EngineStateMismatch, codeKeyExist)
	retryUnchanged(out)
	presentNode := []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircNodeRec(5, 6, 9, true, treeImageAfterLiteral, nodeVal)}
	for _, currentPresent := range []bool{false, true} {
		if currentPresent {
			seed := tsRun(t, s, o, LaneOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[8], Key: tircNodeKey(5, 9), AfterKind: AfterLiteral, Literal: nodeVal}}}})
			seed.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
			mustEnvironment(t, seed.err)
		}
		out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, presentNode)
		tircAssertEngineErr(t, out.r.err, EngineStateMismatch, codeNotFound)
		retryUnchanged(out)
	}
	// RecordLimit exceeded -> Capacity/-30417.
	out = tircRunPub(s, o, 0, 2, chunk2Auth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	retryUnchanged(out)
	// Tag 3 and Tag 4 refused before Replay.
	for _, tag := range []uint8{3, 4} {
		replays := 0
		out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: tag, Authority: chunk2Auth, RecordLimit: 1, Replay: func(*Reader, func(TreeImageRecordV1) error) error { replays++; return nil }}, nil
		})
		tiInvalidBatch(t, out.r.err)
		if replays != 0 {
			t.Fatalf("tag %d replays = %d, want 0", tag, replays)
		}
		retryUnchanged(out)
	}
	// Incomplete stream refusal precedes K02 capacity refusal when hold fits fixedBytes + records but not 2*len(OLD_0x02).
	fixed, _ := imageFixedBytesV1(uint64(len(chunk2Auth)))
	need := fixed + 2*uint64(len(chunk1Auth))
	holdTooBig := LaneMaxBytes - (need - 1)
	out = tircRunPub(s, o, holdTooBig, 2, chunk2Auth, 2, nil)
	tiInvalidBatch(t, out.r.err)
	retryUnchanged(out)
	// Exact-ceiling funding with 2*len(OLD_0x02) > imageRangeWindowBytesV1 > len(NEW_0x02), followed by same-Store retry.
	out = tircRunPub(s, o, holdTooBig, 2, chunk2Auth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
	out = tircRunPub(s, o, LaneMaxBytes-need, 2, chunk2Auth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal)})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("same-store retry at exact ceiling = (%d,%v)", out.r.truth, out.r.err)
	}
}

func tircTwoYields(s *Store, o *OperationReservationOwner, auth []byte, oldLen, rowBytes uint64, counter, second treeImageRecordLaw) (tiOutcome, [2]error) {
	var ye [2]error
	fixed := uint64(len(auth)) + 5280
	res := tiCallAccount(s, o, LaneOperation, LaneMaxBytes-(fixed+oldLen), func(a *OperationAccount) func(*Reader) (TreeImagePublicationV1, error) {
		return func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 2, Authority: auth, RecordLimit: 4, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				return a.WithReservation(oldLen-rowBytes, func() error {
					ye[0] = yield(tiLawToCgoRecord(counter))
					ye[1] = yield(tiLawToCgoRecord(second))
					return ye[1]
				})
			}}, nil
		}
	})
	return res, ye
}

func TestTreeImageRetryChunkCapacityBoundariesV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	s, _, o := prunedTreeSeed(t, oldRetry)
	zero16 := make([]byte, 16)
	one16 := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	retryAuth := tircEncode(t, nextRetry)
	if out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
		t.Fatalf("seed retry: %v", out.r.err)
	}
	smallChunk := nextRetry
	smallChunk.Progress.Payload = []byte("ok")
	smallAuth := tircEncode(t, smallChunk)
	fixed := uint64(len(smallAuth)) + 5280
	fixedAndOld := fixed + uint64(len(retryAuth))
	for _, tc := range []struct {
		free        uint64
		wantReplays int
	}{{fixedAndOld - 1, 0}, {fixedAndOld, 1}} {
		replays := 0
		out := tiCall(s, o, LaneOperation, LaneMaxBytes-tc.free, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 2, Authority: smallAuth, RecordLimit: 2, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				replays++
				return yield(tiLawToCgoRecord(tircCounterRec(5, 6, true, one16)))
			}}, nil
		})
		tircRetryUnchangedChunk(t, s, o, retryAuth, zero16)
		tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		if replays != tc.wantReplays {
			t.Fatalf("replays with %d bytes for fixed and OLD = %d, want %d", tc.free, replays, tc.wantReplays)
		}
	}
	// 2. Range window boundary (131208 dominates small OLD/NEW 0x02): 1 byte short fails, exact ceiling passes.
	winNeed := fixed + imageRangeWindowBytesV1
	out := tircRunPub(s, o, LaneMaxBytes-(winNeed-1), 2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
	out = tircRunPub(s, o, LaneMaxBytes-winNeed, 2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("exact window ceiling = (%d,%v)", out.r.truth, out.r.err)
	}
	// 3. Per-record funding boundaries (insert 53B, replace 64B, delete 64B): exact-1 refuses at yield 2, exact passes both yields then refuses at range window, and adequately funded retry commits on the same Store.
	utxoVal, nodeVal, nodeVal2 := tircValidUTXOVal(), tircValidNodeVal(), tircValidNodeVal()
	nodeVal2[0] = 0x7d
	if out := tircRunPub(s, o, 0, 2, smallAuth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal), tircNodeRec(5, 6, 2, false, treeImageAfterLiteral, nodeVal)}); out.r.err != nil {
		t.Fatalf("seed 32B nodes for replace/delete funding: %v", out.r.err)
	}
	for _, tc := range []struct {
		name string
		rec  treeImageRecordLaw
		need uint64
	}{
		{"insert_53B", tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal), uint64(len(utxoVal))},
		{"replace_64B", tircNodeRec(5, 6, 1, true, treeImageAfterLiteral, nodeVal2), 2 * uint64(len(nodeVal))},
		{"delete_64B", tircNodeRec(5, 6, 2, true, treeImageAfterDelete, nil), 2 * uint64(len(nodeVal))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			oldLen := uint64(len(smallAuth))
			if oldLen <= tc.need || oldLen >= 131208 {
				t.Fatalf("OLD width = %d, want above row %d and below range window", oldLen, tc.need)
			}
			counter := tircCounterRec(5, 6, true, one16)
			// exact - 1: counter yield succeeds, second yield refuses Capacity/-30417.
			resShort, yeShort := tircTwoYields(s, o, smallAuth, oldLen, tc.need-1, counter, tc.rec)
			if yeShort[0] != nil {
				t.Fatalf("short first yield err = %v", yeShort[0])
			}
			tircAssertEngineErr(t, yeShort[1], EngineCapacity, -30417)
			tircAssertEngineErr(t, resShort.r.err, EngineCapacity, -30417)
			resShort.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
			tircRetryUnchangedChunk(t, s, o, smallAuth, one16)
			// exact: both yields succeed, later range reservation refuses Capacity/-30417.
			resExact, yeExact := tircTwoYields(s, o, smallAuth, oldLen, tc.need, counter, tc.rec)
			if yeExact[0] != nil || yeExact[1] != nil {
				t.Fatalf("exact yield errs = (%v,%v), want (nil,nil)", yeExact[0], yeExact[1])
			}
			tircAssertEngineErr(t, resExact.r.err, EngineCapacity, -30417)
			resExact.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
			// Adequately funded retry on the same Store commits cleanly.
			resOK := tircRunPub(s, o, LaneMaxBytes-winNeed, 2, smallAuth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tc.rec})
			if resOK.r.err != nil || resOK.r.truth != CommitTruthNew {
				t.Fatalf("same-store retry = (%d,%v)", resOK.r.truth, resOK.r.err)
			}
		})
	}
	bigNewAuth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = bytes.Repeat([]byte("n"), 150*1024) }))
	bigFixed, _ := imageFixedBytesV1(uint64(len(bigNewAuth)))
	bigNeed := bigFixed + uint64(len(bigNewAuth))
	out = tircRunPub(s, o, LaneMaxBytes-(bigNeed-1), 2, bigNewAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
	tircRetryUnchangedChunk(t, s, o, smallAuth, one16)
	if out = tircRunPub(s, o, LaneMaxBytes-bigNeed, 2, bigNewAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)}); out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("exact big NEW_0x02 ceiling = (%d,%v)", out.r.truth, out.r.err)
	}
}

func TestTreeImageRetryGenerationOverflowV1(t *testing.T) {
	representable := tircEncode(t, tircRetryNext(tircRetryOld(math.MaxUint64-2)))
	for _, gen := range []uint64{math.MaxUint64 - 1, math.MaxUint64} {
		old := tircRetryOld(gen)
		if _, err := tircRetryNext(old).Encode(); !errors.Is(err, errSchema) {
			t.Fatalf("wrapped envelope for generation %d = %v, want schema refusal", gen, err)
		}
		s, _, o := prunedTreeSeed(t, old)
		replays := 0
		out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 1, Authority: representable, RecordLimit: 1, Replay: func(*Reader, func(TreeImageRecordV1) error) error { replays++; return nil }}, nil
		})
		if got, ok := tiMeta02(t, s); !ok || !bytes.Equal(got, tircEncode(t, old)) {
			t.Fatalf("generation %d: next View changed authority", gen)
		}
		tiInvalidBatch(t, out.r.err)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		if replays != 0 {
			t.Fatalf("generation %d: Replay called %d times", gen, replays)
		}
	}
}

func TestTreeImageRetryChunkLargeInterleavedMergeV1(t *testing.T) {
	oldRetry, zero16, one16 := tircRetryOld(5), make([]byte, 16), []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	nextRetry := tircRetryNext(oldRetry)
	s, _, o := prunedTreeSeed(t, oldRetry)
	utxoVal, nodeVal1, nodeVal2 := tircValidUTXOVal(), tircValidNodeVal(), tircValidNodeVal()
	nodeVal2[0] = 0x7c
	if out := tircRunPub(s, o, 0, 1, tircEncode(t, nextRetry), 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
		t.Fatalf("seed retry: %v", out.r.err)
	}
	const count = 256
	seedRecs := append(make([]treeImageRecordLaw, 0, 1+2*count), tircCounterRec(5, 6, true, one16))
	seqKey := func(n int, gen uint64, seq uint32) []byte {
		k := make([]byte, n)
		binary.BigEndian.PutUint64(k[:8], gen)
		binary.BigEndian.PutUint32(k[8:12], seq)
		return k
	}
	pairRec := func(dbi DBI, k0, k1 []byte, before bool, after uint8, val []byte) treeImageRecordLaw {
		return treeImageRecordLaw{kind: 1, rows: [4]treeImageRowLaw{{dbi: dbi, key: k0, beforePresent: before, afterKind: after, literal: val}, {dbi: dbi, key: k1, beforePresent: before, afterKind: after, literal: val}}}
	}
	utxoDBI, nodeDBI := TreeSchemaV1DBIs()[1], TreeSchemaV1DBIs()[8]
	for i := range count {
		seedRecs = append(seedRecs, pairRec(utxoDBI, seqKey(44, 5, uint32(i*2)), seqKey(44, 6, uint32(i*2)), false, treeImageAfterLiteral, utxoVal))
	}
	for i := range count {
		seedRecs = append(seedRecs, pairRec(nodeDBI, seqKey(46, 5, uint32(i*2)), seqKey(46, 6, uint32(i*2)), false, treeImageAfterLiteral, nodeVal1))
	}
	chunk1 := tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("bulk1") })
	if out := tircRunPub(s, o, 0, 2, tircEncode(t, chunk1), uint64(len(seedRecs)), seedRecs); out.r.err != nil {
		t.Fatalf("seed bulk chunk: %v", out.r.err)
	}
	out := tircRunPub(s, o, 0, 2, tircEncode(t, tircMut(chunk1, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("bulk2") })), 16, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), pairRec(utxoDBI, seqKey(44, 5, 21), seqKey(44, 6, 21), false, treeImageAfterLiteral, utxoVal), pairRec(utxoDBI, seqKey(44, 5, 401), seqKey(44, 6, 401), false, treeImageAfterLiteral, utxoVal), pairRec(nodeDBI, seqKey(46, 5, 100), seqKey(46, 6, 100), true, treeImageAfterLiteral, nodeVal2), pairRec(nodeDBI, seqKey(46, 5, 300), seqKey(46, 6, 300), true, treeImageAfterDelete, nil)})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("interleaved bulk chunk = (%d,%v)", out.r.truth, out.r.err)
	}
	mustEnvironment(t, s.View(func(r *Reader) error {
		for _, gen := range []uint64{5, 6} {
			if v, ok, err := r.Get(utxoDBI, seqKey(44, gen, 256)); err != nil || !ok || !bytes.Equal(v, utxoVal) {
				t.Fatalf("untouched utxo gen %d = (%v,%v)", gen, ok, err)
			}
			if v, ok, err := r.Get(nodeDBI, seqKey(46, gen, 100)); err != nil || !ok || !bytes.Equal(v, nodeVal2) {
				t.Fatalf("replaced node gen %d = (%v,%v)", gen, ok, err)
			}
			if _, ok, err := r.Get(nodeDBI, seqKey(46, gen, 300)); err != nil || ok {
				t.Fatalf("deleted node gen %d = (%v,%v)", gen, ok, err)
			}
		}
		return nil
	}))
	// Verify bounded cursor merge allocates 0 bytes per 256-key drain (no map/slice key retention).
	keys := make([][]byte, count)
	for i := range count {
		keys[i] = seqKey(44, 5, uint32(i*2))
	}
	nextKey := func(_ uint8, _, seek []byte, _ uint64) ([]byte, bool, error) {
		for _, k := range keys {
			if bytes.Compare(k, seek) >= 0 {
				return k, true, nil
			}
		}
		return nil, false, nil
	}
	ops := treeImageMergeOpsV1{nextKey, nextKey, func(DBI, []byte, uint64) (bool, error) { return true, nil }, math.MaxUint64}
	var m treeImageRangeMergeV1
	if allocs := testing.AllocsPerRun(20, func() {
		m = newImageRangeMergeV1(5, 6, 0)
		if ok, err := m.drainCursorV1(&m.cursors[0][0], nil, ops); !ok || err != nil {
			t.Fatalf("drain = (%v,%v)", ok, err)
		}
	}); allocs != 0 {
		t.Fatalf("bounded cursor merge allocs = %v, want 0", allocs)
	}
}

func TestTreeImageRetryChunkHostileV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	s, _, o := prunedTreeSeed(t, oldRetry)
	zero16 := make([]byte, 16)
	retryAuth := tircEncode(t, nextRetry)
	// Zero-alloc pre-funding descriptor/inspection path on valid-syntax Authority failing transition admission.
	oldRetryRaw := tircEncode(t, oldRetry)
	badAuth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) {
		a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("wrong")}
	}))
	badPub := TreeImagePublicationV1{Tag: 1, Authority: badAuth, RecordLimit: 1, Replay: func(*Reader, func(TreeImageRecordV1) error) error { return nil }}
	if allocs := testing.AllocsPerRun(50, func() {
		_, _, ok := publicationDescriptorV1(true, &badPub)
		_, _, _, admitted, oldErr := treeImageAdmitPresentRawPairV1(badPub.Tag, oldRetryRaw, badPub.Authority)
		if !ok || oldErr != nil || admitted {
			t.Fatal("expected pre-funding transition refusal")
		}
	}); allocs != 0 {
		t.Fatalf("pre-funding inspection allocs = %v, want 0", allocs)
	}
	// Public UpdateImageV1 with MaxMetadataBytes OLD and publication.Authority must not copy Authority before hold growth.
	bigOld := tircRetryNext(oldRetry)
	bigOld.Progress.Payload = bytes.Repeat([]byte("a"), len(bigOld.Progress.Payload)+(MaxMetadataBytes-len(tircEncode(t, bigOld))))
	bigNextRaw := tircEncode(t, tircMut(bigOld, func(a *TreeAuthorityV1) {
		p := bytes.Clone(a.Progress.Payload)
		p[len(p)-1] = 'b'
		a.Progress.Payload = p
	}))
	bigBadRaw := tircEncode(t, tircMut(bigOld, func(a *TreeAuthorityV1) {
		p := bytes.Clone(a.SourceIntent.Payload)
		p[0] = 'x'
		a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: p}
	}))
	if len(bigNextRaw) != MaxMetadataBytes || len(bigBadRaw) != MaxMetadataBytes {
		t.Fatalf("big auth len = (%d,%d), want %d", len(bigNextRaw), len(bigBadRaw), MaxMetadataBytes)
	}
	sBig, _, oBig := prunedTreeSeed(t, bigOld)
	noopReplay := func(*Reader, func(TreeImageRecordV1) error) error { return nil }
	bigOldRaw := tircEncode(t, bigOld)
	pub := TreeImagePublicationV1{Tag: 2, Authority: bigNextRaw, RecordLimit: 1, Replay: noopReplay}
	mustEnvironment(t, oBig.WithOperation(LaneOperation, func(a *OperationAccount) error {
		return a.withHold(func(hold *operationHold) error {
			e := treePublicEntryV1{hold: hold}
			mustEnvironment(t, hold.grow(uint64(len(bigOldRaw))))
			if allocs := testing.AllocsPerRun(30, func() {
				mode, cur, lag, err, infra := e.admitPresentImageV1(bigOldRaw, &pub)
				if err != nil || infra || mode != treeImageModeChunk || cur != 5 || lag != 6 {
					t.Fatalf("present authority admission = (%d,%d,%d,%v,%v)", mode, cur, lag, err, infra)
				}
				mustEnvironment(t, hold.shrink(uint64(len(pub.Authority))+5280))
			}); allocs != 0 {
				t.Fatalf("present authority admission allocations = %v, want 0", allocs)
			}
			refused := pub
			refused.Authority = bigBadRaw
			var rejection error
			baseline := testing.AllocsPerRun(30, func() { rejection = updateInvalidBatch() })
			tiInvalidBatch(t, rejection)
			allocs := testing.AllocsPerRun(30, func() {
				_, _, _, rejection, _ = e.admitPresentImageV1(bigOldRaw, &refused)
			})
			tiInvalidBatch(t, rejection)
			if allocs != baseline || hold.amount != uint64(len(bigOldRaw)) {
				t.Fatalf("authority refusal allocations = %v, invalid error alone = %v, held bytes = %d, want %d", allocs, baseline, hold.amount, len(bigOldRaw))
			}
			return nil
		})
	}))
	for _, bc := range []struct {
		name string
		hold uint64
		auth []byte
	}{{"envelope_refusal", 0, bigBadRaw}, {"capacity_refusal", LaneMaxBytes - 100, bigNextRaw}} {
		var opErr, checkErr, lastErr error
		called, wantClass, wantCode := 0, EngineInvalidInput, codeEINVAL
		if bc.hold != 0 {
			wantClass, wantCode = EngineCapacity, -30417
		}
		res := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := oBig.WithOperation(LaneOperation, func(a *OperationAccount) error {
					run := func() error {
						called++
						_, _, _, err := sBig.UpdateImageV1(a, func(*Reader) (TreeImagePublicationV1, error) {
							return TreeImagePublicationV1{Tag: 2, Authority: bc.auth, RecordLimit: 1, Replay: noopReplay}, nil
						})
						lastErr = err
						var ee *EngineError
						if !errors.As(err, &ee) || ee.Class != wantClass || ee.Operation != string(operationUpdate) || ee.Code != wantCode {
							checkErr = err
							if checkErr == nil {
								checkErr = errors.New("unexpected nil error")
							}
							b.Fatal(checkErr)
						}
						return nil
					}
					if bc.hold == 0 {
						return run()
					}
					return a.WithReservation(bc.hold, run)
				}); err != nil {
					opErr = err
					b.Fatal(err)
				}
			}
		})
		if opErr != nil || checkErr != nil || called == 0 || res.N == 0 {
			t.Fatalf("public UpdateImageV1 %s benchmark = (opErr=%v, checkErr=%v, called=%d, N=%d)", bc.name, opErr, checkErr, called, res.N)
		}
		if bc.hold != 0 {
			tircAssertEngineErr(t, lastErr, EngineCapacity, -30417)
		} else {
			tiInvalidBatch(t, lastErr)
		}
		if bpo := res.AllocedBytesPerOp(); bpo >= 65536 {
			t.Fatalf("public UpdateImageV1 %s alloc = %d B/op, want < 65536 B/op", bc.name, bpo)
		}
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
	// Goexit mid-pass (preflight pass 1 and section pass 2) cleans up cleanly without calling t.Fatal off test goroutine.
	for _, targetPass := range []int{1, 2} {
		var wg sync.WaitGroup
		var reached bool
		var goOut tiOutcome
		wg.Add(1)
		go func() {
			defer wg.Done()
			passes := 0
			goOut = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
				return TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					passes++
					if passes == targetPass {
						reached = true
						runtime.Goexit()
					}
					return yield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16)))
				}}, nil
			})
		}()
		wg.Wait()
		mustEnvironment(t, s.View(func(*Reader) error { return nil }))
		if !reached || goOut.returned || goOut.recovered != nil {
			t.Fatalf("pass %d Goexit probe reached=%v returned=%v recovered=%v, want (true,false,nil)", targetPass, reached, goOut.returned, goOut.recovered)
		}
	}
	// Fixed hold growth capacity refusal keeps Store OPEN.
	out = tircRunPub(s, o, LaneMaxBytes-100, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)})
	tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
	tircAssertEngineErr(t, requireScaledReadV1(&treePairReadBudgetV1{}, math.MaxUint64, 0), EngineCapacity, -30417)
	// Extra 47-byte candidate key in drainCursorV1 returns mismatch in bounded steps without looping.
	merge, oversized, calls := newImageRangeMergeV1(5, 6, 0), append(tircUTXOKey(5, 1), 1, 2, 3), 0
	nextOversized := func(_ uint8, _, seek []byte, _ uint64) ([]byte, bool, error) {
		calls++
		if bytes.Compare(oversized, seek) >= 0 {
			return oversized, true, nil
		}
		return nil, false, nil
	}
	ok, err := merge.drainCursorV1(&merge.cursors[0][0], nil, treeImageMergeOpsV1{func(uint8, []byte, []byte, uint64) ([]byte, bool, error) { return nil, false, nil }, nextOversized, func(DBI, []byte, uint64) (bool, error) { return true, nil }, math.MaxUint64})
	if err != nil || ok || calls != 2 {
		t.Fatalf("oversized candidate drainCursorV1 = (%v,%v,calls=%d), want (false,nil,2)", ok, err, calls)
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
	okOld, okNew := func(DBI, []byte) (bool, error) { return true, nil }, func(DBI, []byte, []byte) (bool, error) { return true, nil }
	okAbs, okEmpty := func(DBI, []byte) (bool, error) { return true, nil }, func(uint8, []byte) (bool, error) { return true, nil }
	st, merge := &treeRetryChunkStateV1{mode: treeImageModeRetry, targetCur: 5, targetLag: 6, authorityBytes: []byte{1}}, newImageRangeMergeV1(5, 6, 0)
	for _, ops := range []treeImageReadOpsV1{
		{oldEqual: func(DBI, []byte) (bool, error) { return false, sentinel }, newEqual: okNew, rangeEmpty: okEmpty},
		{oldEqual: okOld, newEqual: func(DBI, []byte, []byte) (bool, error) { return false, sentinel }, rangeEmpty: okEmpty},
		{oldEqual: okOld, newEqual: okNew, rangeEmpty: func(uint8, []byte) (bool, error) { return false, sentinel }},
	} {
		if _, _, err := st.evalTailP5V1(ops, &merge, true, true); !errors.Is(err, sentinel) {
			t.Fatalf("evalTailP5V1 err = %v, want %v", err, sentinel)
		}
	}
	litRec, delRec := tiLawToCgoRecord(tircCounterRec(5, 6, true, make([]byte, 16))), tiLawToCgoRecord(tircNodeRec(5, 6, 1, true, treeImageAfterDelete, nil))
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
	for _, tc := range []struct {
		mode     uint8
		nonEmpty [2]uint64
	}{{treeImageModeRetry, [2]uint64{1, 5}}, {treeImageModeRetry, [2]uint64{8, 6}}, {treeImageModeChunk, [2]uint64{2, 5}}, {treeImageModeChunk, [2]uint64{7, 6}}} {
		if ok, err := targetRangesEmptyV1(tc.mode, 5, 6, func(rank uint8, p []byte) (bool, error) {
			return uint64(rank) != tc.nonEmpty[0] || binary.BigEndian.Uint64(p) != tc.nonEmpty[1], nil
		}); ok || err != nil {
			t.Fatalf("targetRangesEmptyV1 mode=%d nonEmpty=%v = (%v,%v), want (false,nil)", tc.mode, tc.nonEmpty, ok, err)
		}
	}
	oldRetry := tircRetryOld(5)
	s, _, o := prunedTreeSeed(t, oldRetry)
	tsRun(t, s, o, LaneOperation, TreeOperationV1{Pair: TreePairV1{Mutations: []Mutation{{DBI: TreeSchemaV1DBIs()[1], Key: tircUTXOKey(5, 1), AfterKind: AfterLiteral, Literal: tircValidUTXOVal()}}}})
	out := tircRunPub(s, o, 0, 1, tircEncode(t, tircRetryNext(oldRetry)), 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, make([]byte, 16))})
	tircAssertEngineErr(t, out.r.err, EngineStateMismatch, codeProblem)
	out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
}

func TestTreeImageSinkAdmissionBoundaryV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	retryAuth, zero16 := tircEncode(t, tircRetryNext(oldRetry)), make([]byte, 16)
	rec, admitErr := tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16)), errors.New("admitted in-flight yield failure")
	for _, mode := range []string{"normal", "admit_err", "panic", "goexit"} {
		t.Run(mode, func(t *testing.T) {
			inAdmit, releaseAdmit := make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseAdmit) }) }
			defer release()
			reader := &Reader{tip: &canonicalTipCell{generation: 1}}
			reader.active.Store(true)
			sink := &treeImageSinkV1{stream: &treeImageRetryChunkStreamLaw{mode: treeImageModeRetry, targetCur: 5, targetLag: 6, limit: 1}, onAdmit: func(TreeImageRecordV1) (bool, error) {
				close(inAdmit)
				<-releaseAdmit
				if mode == "admit_err" {
					return false, admitErr
				}
				return false, nil
			}}
			sink.active.Store(true)
			var g1Err, waiterErr, lateErr, primary, goexitPrimary error
			goexitCalled, infra, g3Queued := false, false, false
			var unwind treeUnwindV1
			var escapedYield func(TreeImageRecordV1) error
			g1Done, waiterDone, passDone, lateDone := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
			pub := &TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				escapedYield = yield
				go func() { defer close(g1Done); g1Err = yield(rec) }()
				<-inAdmit
				go func() { defer close(waiterDone); waiterErr = yield(TreeImageRecordV1{Kind: 0}) }()
				g3Queued = waitImageCallLockedV1([]byte("(*treeImageSinkV1).yield("), waiterDone)
				if mode == "panic" {
					panic("boundary panic")
				}
				if mode == "goexit" {
					runtime.Goexit()
				}
				return nil
			}}
			go func() {
				defer close(passDone)
				unwind, primary, infra = runImageSinkPassV1(reader, sink, pub, func(p error, _ bool) { goexitCalled, goexitPrimary = true, p })
			}()
			deadline := time.NewTimer(500 * time.Millisecond)
			defer deadline.Stop()
			for sink.active.Load() || reader.active.Load() {
				select {
				case <-deadline.C:
					t.Fatal("sink/reader closure was not published while admitted yield held sink.mu")
				default:
					runtime.Gosched()
				}
			}
			reader.getMu.Lock()
			hasTip := reader.tip != nil
			reader.getMu.Unlock()
			if !hasTip {
				t.Fatal("reader retired before in-flight yield finished")
			}
			lateDeadline := time.NewTimer(500 * time.Millisecond)
			defer lateDeadline.Stop()
			go func() { defer close(lateDone); lateErr = escapedYield(TreeImageRecordV1{Kind: 0}) }()
			select {
			case <-lateDone:
			case <-lateDeadline.C:
				t.Fatal("late yield blocked after closure publication")
			}
			treeNativeError(t, lateErr, operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
			release()
			<-g1Done
			<-waiterDone
			<-passDone
			if !g3Queued {
				t.Fatal("queued yield never blocked on sink.mu before Replay exit")
			}
			if reader.active.Load() || reader.tip != nil {
				t.Fatal("reader remained active or unretired after pass exit")
			}
			treeNativeError(t, waiterErr, operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
			if mode == "normal" && (unwind.kind != 0 || primary != nil || infra || g1Err != nil) {
				t.Fatalf("normal pass = (unwind=%+v, primary=%v, infra=%v, g1=%v)", unwind, primary, infra, g1Err)
			}
			if mode == "admit_err" && (unwind.kind != 0 || !errors.Is(primary, admitErr) || !errors.Is(g1Err, admitErr)) {
				t.Fatalf("admit_err pass = (unwind=%+v, primary=%v, g1=%v)", unwind, primary, g1Err)
			}
			if mode == "panic" && (unwind.kind != 1 || unwind.value != "boundary panic" || primary != nil) {
				t.Fatalf("panic pass = (unwind=%+v, primary=%v)", unwind, primary)
			}
			if mode == "goexit" && (!goexitCalled || goexitPrimary != nil) {
				t.Fatalf("goexit pass = (called=%v, primary=%v)", goexitCalled, goexitPrimary)
			}
		})
	}
	t.Run("Reader excluded before admitted record work", func(t *testing.T) {
		reader := &Reader{}
		reader.active.Store(true)
		stream := &treeImageRetryChunkStreamLaw{mode: treeImageModeRetry, targetCur: 5, targetLag: 6, limit: 1}
		replay := &TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			return yield(rec)
		}}
		calls, acquired := 0, false
		unwind, err, infra := runImageStreamPassV1(stream, replay, reader, func(TreeImageRecordV1) (bool, error) {
			calls++
			acquired = reader.getMu.TryLock()
			if acquired {
				reader.getMu.Unlock()
			}
			return false, nil
		}, func(error, bool) {})
		if calls != 1 {
			t.Fatalf("record work calls = %d, want 1", calls)
		}
		if acquired {
			t.Fatal("Reader mutex was available at entry to admitted record work")
		}
		if unwind.kind != 0 || err != nil || infra {
			t.Fatalf("record pass = (unwind=%+v, error=%v, infrastructure=%v)", unwind, err, infra)
		}
	})
	s, _, o := prunedTreeSeed(t, oldRetry)
	if res := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); res.r.err != nil || res.r.truth != CommitTruthNew {
		t.Fatalf("public retry commit = (%d,%v)", res.r.truth, res.r.err)
	}
}

func waitImageCallLockedV1(frame []byte, returned <-chan struct{}) bool {
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	buf := make([]byte, 1<<17)
	for {
		n := runtime.Stack(buf, true)
		if n == len(buf) {
			buf = make([]byte, len(buf)*2)
			continue
		}
		for g := range bytes.SplitSeq(buf[:n], []byte("\ngoroutine ")) {
			prefix, _, found := bytes.Cut(g, frame)
			if !found {
				continue
			}
			lines := bytes.Split(prefix, []byte("\n"))
			if len(lines) < 3 {
				continue
			}
			caller := lines[len(lines)-3]
			if bytes.Contains(caller, []byte("sync.(*Mutex).Lock(")) || bytes.Contains(caller, []byte("sync.(*Mutex).lockSlow(")) {
				return true
			}
		}
		select {
		case <-timer.C:
			return false
		case <-returned:
			return false
		default:
			runtime.Gosched()
		}
	}
}
