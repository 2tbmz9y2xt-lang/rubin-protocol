//go:build cgo && rubin_mdbx_fixture && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
)

func TestTreeImageRetryChunkFixturePostCloneRevalidateV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	retryAuth := tircEncode(t, nextRetry)
	badNext := nextRetry
	badNext.Authority.NextGenerationID = 8
	badEnv := tircEncode(t, badNext)
	validSwap := nextRetry
	validSwap.Progress.Payload = []byte("p1")
	validSwapEnv := tircEncode(t, validSwap)
	zero16 := make([]byte, 16)

	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"decode_error", func(b []byte) { b[0] ^= 0xff }},
		{"envelope_error", func(b []byte) { copy(b, badEnv) }},
		{"valid_same_len_swap", func(b []byte) { copy(b, validSwapEnv) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, o := tircSeedRetryStore(t, oldRetry)
			buf := bytes.Clone(retryAuth)
			postPlan, mutated := false, false
			var out tiOutcome
			_, obsErr := FixturePairReadObservation(s, func(site uint32) {
				if site == 1 && postPlan && !mutated {
					mutated = true
					tc.mutate(buf)
				}
			}, func() {
				out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					postPlan = true
					return TreeImagePublicationV1{Tag: 1, Authority: buf, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
						return yield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16)))
					}}, nil
				})
			})
			mustEnvironment(t, obsErr)
			if !mutated {
				t.Fatal("observation hook did not fire")
			}
			tiInvalidBatch(t, out.r.err)
			if retryOut := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); retryOut.r.err != nil {
				t.Fatalf("same-store retry after post-clone refusal: %v", retryOut.r.err)
			}
		})
	}
}

func TestTreeImageRetryChunkFixtureTruthV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	retryAuth := tircEncode(t, nextRetry)
	zero16 := make([]byte, 16)
	one16 := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	utxoVal := tircValidUTXOVal()

	t.Run("retry pre-commit uncertain selects old", func(t *testing.T) {
		s, _, o := tircSeedRetryStore(t, oldRetry)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 7, 0, []byte{2}, func() {
			out = tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)})
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthOld, UpdateStageCommitMayHaveCrossed, -1)
	})

	t.Run("chunk crossed commit selects new", func(t *testing.T) {
		s, o, chunk1, chunk2Auth := tircSeedChunkFixture(t)
		if out := tircRunPub(s, o, 0, 2, tircEncode(t, chunk1), 4, []treeImageRecordLaw{
			tircCounterRec(5, 6, true, one16),
			tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, tircValidNodeVal()),
		}); out.r.err != nil {
			t.Fatalf("seed node for delete: %v", out.r.err)
		}
		var out tiOutcome
		_, err := fixtureLargeFault(s, 12, 0, []byte{2}, func() {
			out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{
				tircCounterRec(5, 6, true, one16),
				tircUTXORec(5, 6, 5, false, treeImageAfterLiteral, utxoVal),
				tircNodeRec(5, 6, 1, true, treeImageAfterDelete, nil),
			})
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	})

	t.Run("zero-entry identical chunk selects old first", func(t *testing.T) {
		s, _, o := tircSeedRetryStore(t, oldRetry)
		if out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
			t.Fatalf("seed retry: %v", out.r.err)
		}
		var out tiOutcome
		_, err := fixtureLargeFault(s, 12, 0, []byte{2}, func() {
			out = tircRunPub(s, o, 0, 2, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, true, zero16)})
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthOld, UpdateStageCommitMayHaveCrossed, -1)
	})

	t.Run("chunk unannounced rank 1 key drift selects unknown", func(t *testing.T) {
		s, _, o := tircSeedRetryStore(t, oldRetry)
		if out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
			t.Fatalf("seed retry: %v", out.r.err)
		}
		chunk := nextRetry
		chunk.Progress.Payload = []byte("c2")
		chunkAuth := tircEncode(t, chunk)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 6, 1, tircUTXOKey(5, 9), func() {
			out = tircRunPub(s, o, 0, 2, chunkAuth, 4, []treeImageRecordLaw{
				tircCounterRec(5, 6, true, one16),
				tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal),
			})
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
	})
}

func tircSeedChunkFixture(t *testing.T) (*Store, *OperationReservationOwner, TreeAuthorityV1, []byte) {
	t.Helper()
	s, _, o, _, chunk2, chunk2Auth := tircSeedChunkFixtureWithPath(t)
	return s, o, chunk2, chunk2Auth
}

func tircSeedChunkFixtureWithPath(t *testing.T) (*Store, string, *OperationReservationOwner, []byte, TreeAuthorityV1, []byte) {
	t.Helper()
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	s, path, o := tircSeedRetryStore(t, oldRetry)
	zero16 := make([]byte, 16)
	one16 := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	utxoVal, nodeVal := tircValidUTXOVal(), tircValidNodeVal()
	retryAuth := tircEncode(t, nextRetry)
	if out := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}); out.r.err != nil {
		t.Fatalf("seed retry: %v", out.r.err)
	}
	chunk1 := nextRetry
	chunk1.Progress.Payload = []byte("c1")
	chunk1Auth := tircEncode(t, chunk1)
	if out := tircRunPub(s, o, 0, 2, chunk1Auth, 8, []treeImageRecordLaw{
		tircCounterRec(5, 6, true, one16),
		tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal),
		tircUTXORec(5, 6, 4, false, treeImageAfterLiteral, utxoVal),
		tircNodeRec(5, 6, 2, false, treeImageAfterLiteral, nodeVal),
	}); out.r.err != nil {
		t.Fatalf("seed chunk 1: %v", out.r.err)
	}
	chunk2 := chunk1
	chunk2.Progress.Payload = []byte("c2")
	return s, path, o, chunk1Auth, chunk2, tircEncode(t, chunk2)
}

func tircAssertTerminalNext(t *testing.T, s *Store, want error) {
	t.Helper()
	err := s.View(func(*Reader) error { return nil })
	if err == nil || !errors.Is(err, want) {
		t.Fatalf("next public View = %v, want terminal %v", err, want)
	}
}

func TestTreeImageRetryChunkFixtureYieldClosedBeforeReaderWaitV1(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	retryAuth := tircEncode(t, nextRetry)
	s, _, o := tircSeedRetryStore(t, oldRetry)
	zero16 := make([]byte, 16)
	meta := TreeSchemaV1DBIs()[0]

	inGet := make(chan struct{})
	releaseGet := make(chan struct{})
	var getOnce sync.Once
	var wg sync.WaitGroup
	var lateErr error
	var escapedYield func(TreeImageRecordV1) error
	var keptReader *Reader
	var missedSite1 bool
	pass := 0

	var out tiOutcome
	_, obsErr := FixturePairReadObservation(s, func(site uint32) {
		if site == 1 && keptReader != nil {
			getOnce.Do(func() {
				close(inGet)
				<-releaseGet
			})
		}
	}, func() {
		defer wg.Wait()
		out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
				pass++
				if err := yield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16))); err != nil {
					return err
				}
				if pass == 1 {
					keptReader, escapedYield = r, yield
					getDone := make(chan struct{})
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer close(getDone)
						_, _, _ = r.Get(meta, []byte{2})
					}()
					select {
					case <-inGet:
					case <-getDone:
						missedSite1 = true
						return errors.New("Reader.Get returned before fixture site 1")
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer close(releaseGet)
						for r.active.Load() {
							runtime.Gosched()
						}
						lateErr = escapedYield(TreeImageRecordV1{Kind: 0})
					}()
				}
				return nil
			}}, nil
		})
	})
	mustEnvironment(t, obsErr)
	if missedSite1 {
		t.Fatal("Reader.Get returned before reaching fixture site 1 observation")
	}
	treeNativeError(t, lateErr, operationUpdate, "InvalidInput", 22, "image yield is not active", nil)
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("original publication failed after late yield: (%d,%v)", out.r.truth, out.r.err)
	}
}

func TestTreeImageRetryChunkFixtureSectionStagesV1(t *testing.T) {
	one16 := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	two16 := []byte{0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2}
	utxoVal := tircValidUTXOVal()

	t.Run("prewrite write snapshot drift in chunk", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rank uint8
			key  []byte
		}{
			{"untouched rank 1 key", 1, tircUTXOKey(5, 2)},
			{"declared counter key", 0, tircCounterKey(5)},
			{"meta authority key", 0, []byte{2}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, o, _, chunk2Auth := tircSeedChunkFixture(t)
				var out tiOutcome
				drift, err := FixtureWriteSnapshotDrift(s, tc.rank, tc.key, func() {
					out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)})
				})
				mustEnvironment(t, err)
				if drift != 1 {
					t.Fatalf("drift = %d, want 1", drift)
				}
				tircAssertEngineErr(t, out.r.err, EngineStateMismatch, codeProblem)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				tircAssertTerminalNext(t, s, out.r.err)
			})
		}
	})

	t.Run("preflight native read errors and write begin failure", func(t *testing.T) {
		oldRetry := tircRetryOld(5)
		retryAuth := tircEncode(t, tircRetryNext(oldRetry))
		zero16 := make([]byte, 16)
		recs := []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}

		s, _, o := tircSeedRetryStore(t, oldRetry)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 1, 0, []byte{2}, func() {
			out = tircRunPub(s, o, 0, 1, retryAuth, 1, recs)
		})
		mustEnvironment(t, err)
		tircAssertEngineErr(t, out.r.err, EngineIO, int(syscall.EIO))
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)

		s2, _, o2 := tircSeedRetryStore(t, oldRetry)
		_, err = FixtureSelectedDamage(s2, o2, SelectedDamageGetEIO, 0, tircCounterKey(5), func() {
			out = tircRunPub(s2, o2, 0, 1, retryAuth, 1, recs)
		})
		mustEnvironment(t, err)
		tircAssertEngineErr(t, out.r.err, EngineIO, int(syscall.EIO))
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)

		s3, _, o3 := tircSeedRetryStore(t, oldRetry)
		_, err = FixtureSelectedDamage(s3, o3, SelectedDamageWriteBeginTxnFull, 0, []byte{2}, func() {
			out = tircRunPub(s3, o3, 0, 1, retryAuth, 1, recs)
		})
		mustEnvironment(t, err)
		if out.r.err == nil {
			t.Fatal("expected write begin failure")
		}
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
	})

	t.Run("write failure before first mutation in p3", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		p3Err := errors.New("p3 pre-mutation replay failure")
		pass := 0
		out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 2, Authority: chunk2Auth, RecordLimit: 4, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				pass++
				if pass == 3 {
					return p3Err
				}
				return yield(tiLawToCgoRecord(tircCounterRec(5, 6, true, two16)))
			}}, nil
		})
		if !errors.Is(out.r.err, p3Err) {
			t.Fatalf("p3 pre-mutation err = %v, want %v", out.r.err, p3Err)
		}
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tircAssertTerminalNext(t, s, out.r.err)
	})

	t.Run("write failure at first mutation on chunk delete", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		var out tiOutcome
		_, err := FixtureSelectedDamage(s, o, SelectedDamageDeleteEIO, 0, nil, func() {
			out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)})
		})
		mustEnvironment(t, err)
		tircAssertEngineErr(t, out.r.err, EngineIO, int(syscall.EIO))
		out.r.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
		tircAssertTerminalNext(t, s, out.r.err)
	})

	t.Run("write failure after first mutation on chunk put", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		var out tiOutcome
		_, err := FixtureSelectedDamage(s, o, SelectedDamagePutEIO, 0, tircCounterKey(5), func() {
			out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)})
		})
		mustEnvironment(t, err)
		tircAssertEngineErr(t, out.r.err, EngineIO, int(syscall.EIO))
		out.r.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
		tircAssertTerminalNext(t, s, out.r.err)
	})

	t.Run("final verify catches undeclared target row before commit", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			key  []byte
		}{
			{"before yielded key", tircUTXOKey(5, 1)},
			{"after yielded key", tircUTXOKey(5, 9)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, path, o, chunk1Auth, _, chunk2Auth := tircSeedChunkFixtureWithPath(t)
				var out tiOutcome
				ev, err := fixtureLargeFault(s, 13, 1, tc.key, func() {
					out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{
						tircCounterRec(5, 6, true, two16),
						tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal),
					})
				})
				mustEnvironment(t, err)
				if ev.drift != 1 || ev.commits != 0 {
					t.Fatalf("evidence drift=%d commits=%d, want 1,0", ev.drift, ev.commits)
				}
				tircAssertEngineErr(t, out.r.err, EngineStateMismatch, codeProblem)
				out.r.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
				tircAssertTerminalNext(t, s, out.r.err)
				reopened, err := OpenTreeV1(path, environmentConfig(), [32]byte{7})
				mustEnvironment(t, err)
				t.Cleanup(func() { _ = reopened.Close() })
				meta, utxo := TreeSchemaV1DBIs()[0], TreeSchemaV1DBIs()[1]
				mustEnvironment(t, reopened.View(func(r *Reader) error {
					if v, ok, err := r.Get(meta, []byte{2}); err != nil || !ok || !bytes.Equal(v, chunk1Auth) {
						t.Fatalf("reopened meta 0x02 ok=%v err=%v match=%v", ok, err, bytes.Equal(v, chunk1Auth))
					}
					for _, gen := range [2]uint64{5, 6} {
						if v, ok, err := r.Get(meta, tircCounterKey(gen)); err != nil || !ok || !bytes.Equal(v, one16) {
							t.Fatalf("reopened counter gen %d ok=%v err=%v", gen, ok, err)
						}
						if _, ok, err := r.Get(utxo, tircUTXOKey(gen, 3)); err != nil || ok {
							t.Fatalf("reopened utxo(%d,3) ok=%v err=%v, want absent", gen, ok, err)
						}
					}
					return nil
				}))
			})
		}
	})

	t.Run("retained abort THREAD_MISMATCH poisons Store on chunk failure", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		defer func() { _ = fixtureLargeRelease(s) }()
		var keptReader *Reader
		var keptYield func(TreeImageRecordV1) error
		pass := 0
		var out tiOutcome
		_, err := fixtureLargeFault(s, 10, 0, []byte{2}, func() {
			out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
				return TreeImagePublicationV1{Tag: 2, Authority: chunk2Auth, RecordLimit: 4, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					keptReader, keptYield = r, yield
					if pass == 2 {
						return errors.New("section replay failure")
					}
					return yield(tiLawToCgoRecord(tircCounterRec(5, 6, true, one16)))
				}}, nil
			})
		})
		mustEnvironment(t, err)
		if out.r.err == nil {
			t.Fatal("expected poisoned abort error")
		}
		if s.state != storePOISONEDTHREAD || s.txn == nil {
			t.Fatalf("store state=%s retained=%v, want (%s,true)", s.state, s.txn != nil, storePOISONEDTHREAD)
		}
		tircAssertTerminalNext(t, s, out.r.err)
		tsExpiredReader(t, keptReader)
		tiCheckYieldExpired(t, s, o, keptYield, tiLawToCgoRecord(tircCounterRec(5, 6, true, one16)))
	})

	t.Run("truncated lower-bound key fails fast without infinite cursor loop", func(t *testing.T) {
		s, o, chunk1, chunk2Auth := tircSeedChunkFixture(t)
		if out := tircRunPub(s, o, 0, 2, tircEncode(t, chunk1), 4, []treeImageRecordLaw{
			tircCounterRec(5, 6, true, one16),
			tircUTXORec(5, 6, 0, false, treeImageAfterLiteral, utxoVal),
		}); out.r.err != nil {
			t.Fatalf("seed utxo 0: %v", out.r.err)
		}
		var out tiOutcome
		_, err := fixtureLargeFault(s, 26, 1, tircUTXOKey(5, 0), func() {
			out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)})
		})
		mustEnvironment(t, err)
		tircAssertEngineErr(t, out.r.err, EngineLocalInvariant, codeProblem)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tircAssertTerminalNext(t, s, out.r.err)
	})

	t.Run("untouched value mismatch continues to report later read eio", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		var out tiOutcome
		var drift uint32
		var driftErr error
		sdEv, sdErr := FixtureSelectedDamage(s, o, SelectedDamageGetEIO, 1, tircUTXOKey(5, 4), func() {
			drift, driftErr = FixtureWriteSnapshotDrift(s, 1, tircUTXOKey(5, 2), func() {
				out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)})
			})
		})
		mustEnvironment(t, sdErr)
		mustEnvironment(t, driftErr)
		if drift != 1 || sdEv.Faults != 1 {
			t.Fatalf("drift=%d faults=%d, want 1,1", drift, sdEv.Faults)
		}
		tircAssertEngineErr(t, out.r.err, EngineIO, int(syscall.EIO))
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tircAssertTerminalNext(t, s, out.r.err)
	})
}

func TestTreeImageRetryChunkFixtureReadbackCausesAndUnwindV1(t *testing.T) {
	two16 := []byte{0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2}

	for _, tc := range []struct {
		name     string
		mode     uint32
		driftKey []byte
	}{
		{"value mismatch before later eio", 3, tircUTXOKey(5, 2)},
		{"missing key before later eio", 4, tircUTXOKey(5, 2)},
		{"extra key before later eio", 6, tircUTXOKey(5, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, o, _, chunk2Auth := tircSeedChunkFixture(t)
			var out tiOutcome
			var liEv fixtureLargeEvidence
			var liErr error
			sdEv, sdErr := FixtureSelectedDamage(s, o, SelectedDamageCommitUnreadable, 1, tircUTXOKey(5, 4), func() {
				liEv, liErr = fixtureLargeFault(s, tc.mode, 1, tc.driftKey, func() {
					out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)})
				})
			})
			mustEnvironment(t, liErr)
			if sdErr == nil || !strings.Contains(sdErr.Error(), "not reached exactly as armed") {
				t.Fatalf("combined fault fixture unexpected sdErr = %v (want single readback fault when fixtureLargeFault intercepts commit)", sdErr)
			}
			if liEv.drift != 1 || sdEv.BeginRead != 1 || sdEv.Faults != 1 || sdEv.Commits != 0 {
				t.Fatalf("faults liDrift=%d sdBeginRead=%d sdFaults=%d sdCommits=%d, want 1,1,1,0", liEv.drift, sdEv.BeginRead, sdEv.Faults, sdEv.Commits)
			}
			out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
			var ce *CommitError
			if !errors.As(out.r.err, &ce) || ce.Cause == nil || ce.ReadbackCause == nil {
				t.Fatalf("expected CommitError with Cause and ReadbackCause, got %v", out.r.err)
			}
			tircAssertEngineErr(t, ce.ReadbackCause, EngineIO, int(syscall.EIO))
			tircAssertTerminalNext(t, s, out.r.err)
		})
	}

	t.Run("clean crossing snapshot readback eio", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		var out tiOutcome
		_, err := FixtureSelectedDamage(s, o, SelectedDamageCommitUnreadable, 1, tircUTXOKey(5, 2), func() {
			out = tircRunPub(s, o, 0, 2, chunk2Auth, 4, []treeImageRecordLaw{
				tircCounterRec(5, 6, true, two16),
				tircUTXORec(5, 6, 5, false, treeImageAfterLiteral, tircValidUTXOVal()),
			})
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
		var ce *CommitError
		if !errors.As(out.r.err, &ce) || ce.Cause == nil || ce.ReadbackCause == nil {
			t.Fatalf("expected CommitError with Cause and ReadbackCause, got %v", out.r.err)
		}
		tircAssertEngineErr(t, ce.ReadbackCause, EngineIO, int(syscall.EIO))
		tircAssertTerminalNext(t, s, out.r.err)
	})

	t.Run("crossing readback unwind releases snapshot once", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		var keptReader *Reader
		var keptYield func(TreeImageRecordV1) error
		pass := 0
		var out tiOutcome
		ev, err := fixtureLargeFault(s, 12, 0, []byte{2}, func() {
			out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
				return TreeImagePublicationV1{Tag: 2, Authority: chunk2Auth, RecordLimit: 4, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					keptReader, keptYield = r, yield
					if pass == 5 {
						panic("readback unwind")
					}
					return yield(tiLawToCgoRecord(tircCounterRec(5, 6, true, two16)))
				}}, nil
			})
		})
		mustEnvironment(t, err)
		if out.returned || out.recovered != "readback unwind" || ev.aborts != 1 {
			t.Fatalf("unwind returned=%v recovered=%v aborts=%d", out.returned, out.recovered, ev.aborts)
		}
		tsExpiredReader(t, keptReader)
		tiCheckYieldExpired(t, s, o, keptYield, tiLawToCgoRecord(tircCounterRec(5, 6, true, two16)))
		if err := s.View(func(*Reader) error { return nil }); err == nil {
			t.Fatal("expected consumed Store after readback unwind")
		}
	})

	t.Run("crossing readback goexit releases snapshot once", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		var keptReader *Reader
		var keptYield func(TreeImageRecordV1) error
		var reached bool
		var goexitOut tiOutcome
		pass := 0
		ev, err := fixtureLargeFault(s, 12, 0, []byte{2}, func() {
			done := make(chan struct{})
			go func() {
				defer close(done)
				goexitOut = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					return TreeImagePublicationV1{Tag: 2, Authority: chunk2Auth, RecordLimit: 4, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						keptReader, keptYield = r, yield
						if pass == 5 {
							reached = true
							runtime.Goexit()
						}
						return yield(tiLawToCgoRecord(tircCounterRec(5, 6, true, two16)))
					}}, nil
				})
			}()
			<-done
		})
		mustEnvironment(t, err)
		if !reached || goexitOut.returned {
			t.Fatalf("readback goexit reached=%v returned=%v, want (true,false)", reached, goexitOut.returned)
		}
		if ev.aborts != 1 {
			t.Fatalf("goexit unwind aborts=%d, want 1", ev.aborts)
		}
		tsExpiredReader(t, keptReader)
		tiCheckYieldExpired(t, s, o, keptYield, tiLawToCgoRecord(tircCounterRec(5, 6, true, two16)))
		if err := s.View(func(*Reader) error { return nil }); err == nil {
			t.Fatal("expected consumed Store after readback goexit")
		}
	})
}
