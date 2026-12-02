//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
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
	if !errors.Is(out.r.err, errOperationReservationCapacity) {
		t.Fatalf("capacity refusal = %v, want errOperationReservationCapacity", out.r.err)
	}

	// Same-Store retry at exact funding ceiling succeeds without reopening.
	out = tircRunPub(s, o, LaneMaxBytes-need, 2, chunk2Auth, 2, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal),
	})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("same-store retry at exact ceiling = (%d,%v)", out.r.truth, out.r.err)
	}
}

func TestTreeImageRetryChunkHostileV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	s, _, o := tircSeedRetryStore(t, oldRetry)
	zero16 := make([]byte, 16)
	retryAuth := tircEncode(t, nextRetry)

	// Zero-alloc pre-funding refusal on invalid envelope.
	badAuth := tircEncode(t, func() TreeAuthorityV1 {
		a := nextRetry
		a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("wrong")}
		return a
	}())
	allocs := testing.AllocsPerRun(20, func() {
		if treeImageAdmitPresentRawV1(1, oldRetry, badAuth) {
			t.Fatal("expected refusal")
		}
	})
	if allocs != 0 {
		t.Fatalf("pre-funding envelope check allocs = %v, want 0", allocs)
	}

	// Hostile Replay: yield after return, yield after first refusal, and Goexit mid-pass.
	var escapedYield func(TreeImageRecordV1) error
	out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
		return TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			escapedYield = yield
			err1 := yield(TreeImageRecordV1{Kind: 2})
			err2 := yield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16)))
			if err1 == nil || !errors.Is(err2, err1) {
				return err2
			}
			return err1
		}}, nil
	})
	tiInvalidBatch(t, out.r.err)
	if err := escapedYield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16))); err == nil {
		t.Fatal("escaped yield succeeded after Replay exit")
	}

	// Goexit mid-pass cleans up cleanly without calling t.Fatal off test goroutine.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(*Reader, func(TreeImageRecordV1) error) error {
				runtime.Goexit()
				return nil
			}}, nil
		})
	}()
	wg.Wait()

	// Fixed hold growth capacity refusal keeps Store OPEN.
	if out := tircRunPub(s, o, LaneMaxBytes-100, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); !errors.Is(out.r.err, errOperationReservationCapacity) {
		t.Fatalf("fixed hold refusal = %v, want errOperationReservationCapacity", out.r.err)
	}
	if _, err := retryChunkRecordNeedV1(Mutation{BeforePresent: true}, math.MaxUint64, 0); err == nil {
		t.Fatal("expected overflow error from retryChunkRecordNeedV1")
	}

	// Goexit in section pass 2 cleans up section cleanly without calling t.Fatal off test goroutine.
	wg.Add(1)
	go func() {
		defer wg.Done()
		passes := 0
		_ = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				passes++
				if passes == 2 {
					runtime.Goexit()
				}
				return yield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16)))
			}}, nil
		})
	}()
	wg.Wait()

	// Oversized 47-byte native key in drainCursorV1 returns mismatch immediately without looping.
	merge := newImageRangeMergeV1(5, 6)
	oversized := make([]byte, 47)
	calls := 0
	nextOversized := func(uint8, []byte, []byte) ([]byte, bool, error) {
		calls++
		return oversized, true, nil
	}
	ok, err := merge.drainCursorV1(&merge.cursors[0][0], nil, treeImageReadOpsV1{
		oldNextKey: nextOversized,
		nextKey:    nextOversized,
		oldEqual:   func(DBI, []byte) (bool, error) { return true, nil },
	})
	if err != nil || ok || calls != 2 {
		t.Fatalf("oversized drainCursorV1 = (%v,%v,calls=%d), want (false,nil,2)", ok, err, calls)
	}

	// Store remains OPEN and accepts a valid retry after hostile Goexit.
	out = tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)})
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("retry after Goexit = (%d,%v)", out.r.truth, out.r.err)
	}
}
