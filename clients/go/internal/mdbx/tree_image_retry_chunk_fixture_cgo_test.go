//go:build cgo && rubin_mdbx_fixture && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestTreeImageRetryChunkFixturePostCloneRevalidateV1(t *testing.T) {
	oldRetry, oldChunk := tircRetryOld(5), tircChunkOld()
	badEnv := tircEncode(t, tircMut(oldChunk, func(a *TreeAuthorityV1) { a.Authority.NextGenerationID = 8 }))
	retrySwap := tircEncode(t, tircMut(oldChunk, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("p1") }))
	chunkSwap := tircEncode(t, tircMut(oldChunk, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("c3") }))
	for _, tc := range []struct {
		name                        string
		tag                         uint8
		direct, sameDigest, charged bool
		replacement                 []byte
	}{
		{"pre_clone_decode_error", 1, false, false, false, nil},
		{"pre_clone_envelope_error", 1, false, false, false, badEnv},
		{"post_clone_valid_same_len_swap", 1, false, false, true, retrySwap},
		{"post_clone_semantic_decode_same_digest", 1, true, true, true, nil},
		{"post_clone_semantic_envelope_same_digest", 1, true, true, true, badEnv},
		{"chunk_public_valid_same_len_swap", 2, false, false, true, chunkSwap},
		{"chunk_post_grow_valid_same_len_swap", 2, true, false, true, chunkSwap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s *Store
			var o *OperationReservationOwner
			var old, next []byte
			literal := make([]byte, 16)
			if tc.tag == 1 {
				s, _, o = prunedTreeSeed(t, oldRetry)
				old, next = tircEncode(t, oldRetry), tircEncode(t, oldChunk)
			} else {
				s, _, o, old, _, next = tircSeedChunkFixtureWithPath(t)
				literal[7], literal[15] = 1, 1
			}
			if replacement := tc.replacement; replacement != nil && (len(next) != len(replacement) || bytes.Equal(next, replacement)) {
				t.Fatal("replacement must differ and preserve length")
			}
			counter := tircCounterRec(5, 6, tc.tag == 2, literal)
			buf, replays := bytes.Clone(next), 0
			mutate := func() {
				if tc.replacement == nil {
					buf[0] ^= 0xff
				} else {
					copy(buf, tc.replacement)
				}
			}
			pub := TreeImagePublicationV1{Tag: tc.tag, Authority: buf, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				replays++
				return yield(tiLawToCgoRecord(counter))
			}}
			oldLen, fixed := uint64(len(old)), uint64(len(next))+5280
			var result tsResult
			if tc.direct {
				result = tircPostGrowFinishV1(t, s, o, &pub, oldLen+fixed, tc.sameDigest, mutate)
			} else {
				wantHeld := oldLen
				if tc.charged {
					wantHeld += fixed
				}
				result = tircObserveAuthoritySwapV1(t, s, o, pub, wantHeld, mutate)
			}
			if replays != 0 {
				t.Fatalf("authority refusal ran Replay %d times", replays)
			}
			tiInvalidBatch(t, result.err)
			result.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
			retry := tircRunPub(s, o, 0, tc.tag, next, 1, []treeImageRecordLaw{counter})
			tircAssertCommittedV1(t, retry.r)
		})
	}
}

func tircObserveAuthoritySwapV1(t *testing.T, s *Store, o *OperationReservationOwner, pub TreeImagePublicationV1, wantHeld uint64, mutate func()) tsResult {
	t.Helper()
	postPlan, mutated := false, false
	var out tiOutcome
	var heldAtAbort uint64
	obs, err := FixturePairReadObservation(s, func(site uint32) {
		switch {
		case site == 1 && postPlan && !mutated:
			mutated = true
			mutate()
		case site == 4:
			heldAtAbort = FixtureReservationLive(o)
		}
	}, func() {
		out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			postPlan = true
			return pub, nil
		})
	})
	mustEnvironment(t, err)
	if !mutated || heldAtAbort != wantHeld || !out.after.everPositive || out.live != 0 || obs.Writes != 0 {
		t.Fatalf("mutated=%v held at abort=%d live after=%d writes=%d, want (true,%d,0,0)", mutated, heldAtAbort, out.live, obs.Writes, wantHeld)
	}
	return out.r
}

func tircPostGrowFinishV1(t *testing.T, s *Store, o *OperationReservationOwner, pub *TreeImagePublicationV1, wantHeld uint64, sameDigest bool, mutate func()) tsResult {
	t.Helper()
	fingerprint := sha3.Sum256(pub.Authority)
	var result tsResult
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		s.operations.Lock()
		defer s.operations.Unlock()
		result.truth, result.stage, result.index, _, result.err = s.treeOriginalOldV1(func(e *treePublicEntryV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
			return e.withAccountHoldV1(a, false, func(error) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
				oldRaw, _, err := e.imageOldAuthorityRawV1()
				if err != nil || oldRaw == nil {
					t.Fatalf("read old 0x02: value=%x error=%v", oldRaw, err)
				}
				mode, cur, lag, err, _ := e.admitPresentImageV1(oldRaw, pub)
				mustEnvironment(t, err)
				if e.hold.amount != wantHeld {
					t.Fatalf("post-admit held bytes = %d, want %d", e.hold.amount, wantHeld)
				}
				mutate()
				if sameDigest {
					fingerprint = sha3.Sum256(pub.Authority)
				}
				return e.finishPresentImageV1(oldRaw, fingerprint, mode, cur, lag, pub)
			})
		})
		return nil
	}))
	return result
}

func TestTreeImageRetryChunkFixtureOldAuthorityFundingV1(t *testing.T) {
	old := tircRetryOld(5)
	next := tircRetryNext(old)
	oldLen := uint64(len(tircEncode(t, old)))
	retryAuth := tircEncode(t, next)
	mismatch := tircEncode(t, tircMut(next, func(a *TreeAuthorityV1) {
		a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("different")}
	}))
	rec := tircCounterRec(5, 6, false, make([]byte, 16))
	for _, tc := range []struct {
		name        string
		tag         uint8
		free        uint64
		limitShared bool
	}{
		{"lane one byte short before comparison", 1, oldLen - 1, false},
		{"shared one byte short before comparison", 1, oldLen - 1, true},
		{"exact coverage reaches comparison", 1, oldLen, false},
		{"Tag 3 one byte short", 3, oldLen - 1, false},
		{"Tag 3 exact coverage", 3, oldLen, false},
		{"Tag 4 one byte short", 4, oldLen - 1, false},
		{"Tag 4 exact coverage", 4, oldLen, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, o := prunedTreeSeed(t, old)
			var out tiOutcome
			replays := 0
			base, atAbort := LaneMaxBytes-tc.free, uint64(0)
			run := func(hold uint64) {
				out = tircCallPublicationV1(s, o, hold, TreeImagePublicationV1{Tag: tc.tag, Authority: mismatch, RecordLimit: 1, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					replays++
					return yield(tiLawToCgoRecord(rec))
				}})
			}
			obs, err := FixturePairReadObservation(s, func(site uint32) {
				if site == 4 {
					atAbort = FixtureReservationLive(o)
				}
			}, func() {
				if tc.limitShared {
					base = specRMin - tc.free
					t.Run("with shared reservation", func(t *testing.T) {
						reservationFill(t, o, base)
						run(0)
					})
				} else {
					run(base)
				}
			})
			released := FixtureReservationLive(o)
			retry := tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{rec})
			mustEnvironment(t, err)
			wantAtAbort := base
			if tc.free < oldLen {
				treeNativeError(t, out.r.err, operationUpdate, EngineCapacity, -30417, "Update Batch exceeds bound", nil)
			} else {
				tiInvalidBatch(t, out.r.err)
				wantAtAbort += oldLen
			}
			out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
			if obs.Gets != 1 || replays != 0 || obs.Writes != 0 {
				t.Fatalf("OLD authority gets=%d replays=%d mutations=%d, want (1,0,0)", obs.Gets, replays, obs.Writes)
			}
			if atAbort != wantAtAbort || out.live != base || released != 0 {
				t.Fatalf("live bytes at abort/return/release = (%d,%d,%d), want (%d,%d,0)", atAbort, out.live, released, wantAtAbort, base)
			}
			tircAssertCommittedV1(t, retry.r)
		})
	}
}

func TestTreeImageRetryChunkFixtureOldAuthorityShapeV1(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mode        uint32
		length      int
		wantFunding bool
	}{
		{"present empty authority", 0, 0, false},
		{"present one-byte authority", 0, 1, false},
		{"authority one byte below minimum", 0, 66, false},
		{"minimum authority length reaches funding", 0, 67, true},
		{"null pointer with positive length", 17, 0, false},
		{"native width exceeds schema and Go int", 18, 0, false},
		{"native IO error before funding", 28, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := tircRetryOld(5)
			s, _, o := prunedTreeSeed(t, old)
			auth := tircEncode(t, tircRetryNext(old))
			var out tiOutcome
			var obs PairReadObservation
			var obsErr error
			run := func() {
				obs, obsErr = FixturePairReadObservation(s, nil, func() {
					out = tircRunPub(s, o, LaneMaxBytes, 1, auth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, make([]byte, 16))})
				})
			}
			var ev fixtureLargeEvidence
			var err error
			if tc.mode == 0 {
				mustEnvironment(t, FixtureSeedRawRow(s, 0, []byte{2}, make([]byte, tc.length)))
				run()
			} else {
				ev, err = fixtureLargeFault(s, tc.mode, 0, []byte{2}, run)
			}
			if tc.wantFunding {
				called := false
				nextErr := s.View(func(*Reader) error { called = true; return nil })
				if nextErr != nil || !called {
					t.Fatalf("View after capacity refusal = (%v, callback=%v), want (nil,true)", nextErr, called)
				}
				treeNativeError(t, out.r.err, operationUpdate, EngineCapacity, -30417, "Update Batch exceeds bound", nil)
			} else {
				tircAssertTerminalNext(t, s, out.r.err)
				switch tc.mode {
				case 17:
					treeNativeError(t, out.r.err, operationUpdate, EngineLocalInvariant, codeProblem, "mdbx_get returned invalid result shape", nil)
				case 28:
					treeNativeError(t, out.r.err, operationUpdate, EngineIO, 5, "error 5", nil)
				default:
					treeNativeIntegrity(t, out.r.err, operationUpdate, errSchema)
				}
			}
			mustEnvironment(t, err)
			mustEnvironment(t, obsErr)
			out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
			if tc.mode != 0 && ev.gets != 1 {
				t.Fatalf("native fault observations = %d, want 1", ev.gets)
			}
			if obs.Gets != 1 || ev.commits != 0 || obs.Writes != 0 {
				t.Fatalf("invalid authority gets=%d commits=%d mutations=%d, want (1,0,0)", obs.Gets, ev.commits, obs.Writes)
			}
		})
	}
}

func TestTreeImageRetryChunkFixtureTruthV1(t *testing.T) {
	oldRetry, zero16 := tircRetryOld(5), make([]byte, 16)
	nextRetry := tircRetryNext(oldRetry)
	retryAuth, one16, utxoVal := tircEncode(t, nextRetry), []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}, tircValidUTXOVal()
	assertCrossing := func(t *testing.T, s *Store, mode uint32, rank uint8, key []byte, truth CommitTruth, drift uint32, run func() tiOutcome) {
		t.Helper()
		var out tiOutcome
		ev, err := fixtureLargeFault(s, mode, rank, key, func() { out = run() })
		mustEnvironment(t, err)
		tircAssertCrossingCommitV1(t, s, out.r, truth, nil)
		if ev.drift != drift || ev.commits != 1 {
			t.Fatalf("evidence drift=%d commits=%d, want %d,1", ev.drift, ev.commits, drift)
		}
	}
	t.Run("retry pre-commit uncertain selects old", func(t *testing.T) {
		s, _, o := prunedTreeSeed(t, oldRetry)
		assertCrossing(t, s, 7, 0, []byte{2}, CommitTruthOld, 0, func() tiOutcome {
			return tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)})
		})
	})
	for _, tc := range []struct {
		name        string
		mode, drift uint32
		truth       CommitTruth
	}{{"chunk crossed commit selects new", 12, 0, CommitTruthNew}, {"declared deleted node reappears", 6, 1, CommitTruthUnknown}} {
		t.Run(tc.name, func(t *testing.T) {
			s, o, _, authority := tircSeedChunkFixture(t)
			mustEnvironment(t, tircRunPub(s, o, 0, 2, authority, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, tircValidNodeVal())}).r.err)
			assertCrossing(t, s, tc.mode, 8, tircNodeKey(5, 1), tc.truth, tc.drift, func() tiOutcome {
				return tircRunPub(s, o, 0, 2, authority, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 5, false, treeImageAfterLiteral, utxoVal), tircNodeRec(5, 6, 1, true, treeImageAfterDelete, nil)})
			})
		})
	}
	t.Run("zero-entry identical chunk selects old first", func(t *testing.T) {
		s, _, o := prunedTreeSeed(t, oldRetry)
		mustEnvironment(t, tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}).r.err)
		assertCrossing(t, s, 12, 0, []byte{2}, CommitTruthOld, 0, func() tiOutcome {
			return tircRunPub(s, o, 0, 2, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, true, zero16)})
		})
	})
	for _, tc := range []struct {
		name string
		rank uint8
		key  []byte
	}{{"unannounced CURRENT UTXO", 1, tircUTXOKey(5, 9)}, {"unannounced LAG node", 8, tircNodeKey(6, 9)}} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, o := prunedTreeSeed(t, oldRetry)
			mustEnvironment(t, tircRunPub(s, o, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}).r.err)
			assertCrossing(t, s, 6, tc.rank, tc.key, CommitTruthUnknown, 1, func() tiOutcome {
				return tircRunPub(s, o, 0, 2, tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("c2") })), 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal)})
			})
		})
	}
	t.Run("unannounced key before declared insert", func(t *testing.T) {
		s, o, _, authority := tircSeedChunkFixture(t)
		assertCrossing(t, s, 6, 1, tircUTXOKey(5, 1), CommitTruthUnknown, 1, func() tiOutcome {
			return tircRunPub(s, o, 0, 2, authority, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal)})
		})
	})
}

func tircAssertCrossingCommitV1(t *testing.T, s *Store, result tsResult, truth CommitTruth, readbackCause error) {
	t.Helper()
	tircAssertTerminalNext(t, s, result.err)
	result.tuple(t, truth, UpdateStageCommitMayHaveCrossed, -1)
	ce, ok := any(result.err).(*CommitError)
	if !ok || ce.Truth != truth || any(ce.ReadbackCause) != any(readbackCause) {
		t.Fatalf("crossing commit = %T %v, want truth %d and readback cause %v", result.err, result.err, truth, readbackCause)
	}
	treeNativeError(t, ce.Cause, operationUpdate, EngineCapacity, 28, expectedNativeDiagnostic(28), nil)
}

func TestTreeImageFirstInstallFixtureReadbackPhysicalBoundV1(t *testing.T) {
	s, _, dbID := treeNativeStore(t)
	auth, key := tiAuthoritySized(t, 512, nil), [16]byte{7: 5, 15: 1}
	pub := tiFirstInstallPub(auth, tiCgoStream(t, dbID, [32]byte{11}, [32]byte{12}), nil)
	mustEnvironment(t, FixtureSeedRawRow(s, 2, key[:], make([]byte, 65600)))
	st, result := treeImageStateV1{store: s, publication: &pub, authorityBytes: auth}, tsResult{index: -1}
	var sectionErr error
	ev, err := fixtureLargeFault(s, 12, 0, []byte{2}, func() {
		s.operations.Lock()
		defer s.operations.Unlock()
		var budget treeBudgetV1
		mustEnvironment(t, fixtureTreeSectionV1(s, budget.ledgerV1(), func(section *treeSectionV1) error {
			section.pairReadLimit, st.section = 131208, section
			sectionErr = checkImageRangesEmptyV1(section, "first install range mismatch")
			newReader := func() *Reader { return s.newUpdateReaderV1(section.old) }
			if st.runP3V1(newReader) {
				section.commitImageV1(&st.commitBox, func(ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
					return st.runP5TruthV1(newReader, ops)
				})
				st.outcome = st.commitBox.outcome
			}
			return nil
		}))
		result.truth, result.stage, result.err = s.applyUpdateOutcome(st.outcome, nil, nil, false)
	})
	mustEnvironment(t, err)
	tircAssertCrossingCommitV1(t, s, result, CommitTruthUnknown, errOperationReservationCapacity)
	if !errors.Is(sectionErr, errOperationReservationCapacity) || ev.commits != 1 {
		t.Fatalf("section range error = %v, native commits = %d, want capacity and 1", sectionErr, ev.commits)
	}
}

func tircFixtureChunkRunV1(out *tiOutcome, s *Store, o *OperationReservationOwner, auth []byte, records ...treeImageRecordLaw) func() {
	return func() { *out = tircRunPub(s, o, 0, 2, auth, 4, records) }
}

func tircSeedChunkFixture(t *testing.T) (*Store, *OperationReservationOwner, TreeAuthorityV1, []byte) {
	t.Helper()
	s, _, o, _, chunk2, chunk2Auth := tircSeedChunkFixtureWithPath(t)
	return s, o, chunk2, chunk2Auth
}

func tircSeedChunkFixtureWithPath(t *testing.T) (*Store, string, *OperationReservationOwner, []byte, TreeAuthorityV1, []byte) {
	t.Helper()
	oldRetry, zero16, one16 := tircRetryOld(5), make([]byte, 16), []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	nextRetry, utxoVal, nodeVal := tircRetryNext(oldRetry), tircValidUTXOVal(), tircValidNodeVal()
	s, path, o := prunedTreeSeed(t, oldRetry)
	mustEnvironment(t, tircRunPub(s, o, 0, 1, tircEncode(t, nextRetry), 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}).r.err)
	chunk1 := tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("c1") })
	chunk1Auth := tircEncode(t, chunk1)
	mustEnvironment(t, tircRunPub(s, o, 0, 2, chunk1Auth, 8, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal), tircUTXORec(5, 6, 4, false, treeImageAfterLiteral, utxoVal), tircNodeRec(5, 6, 2, false, treeImageAfterLiteral, nodeVal)}).r.err)
	chunk2 := tircMut(chunk1, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("c2") })
	return s, path, o, chunk1Auth, chunk2, tircEncode(t, chunk2)
}

func TestTreeImageRetryChunkFixtureLargerLagValueV1(t *testing.T) {
	s, _, o, old, _, next := tircSeedChunkFixtureWithPath(t)
	node := tircValidNodeVal()
	mustEnvironment(t, FixtureSeedRawRow(s, 8, tircNodeKey(6, 2), append(bytes.Clone(node), 1)))
	counter := tircCounterRec(5, 6, true, []byte{7: 1, 15: 1})
	replace := tircNodeRec(5, 6, 2, true, treeImageAfterLiteral, node)
	short, yielded := tircTwoYields(s, o, next, uint64(len(old)), 65, counter, replace)
	mustEnvironment(t, yielded[0])
	tircAssertEngineErr(t, yielded[1], EngineCapacity, -30417)
	tircAssertPrewriteErrV1(t, short.r, EngineCapacity, -30417)
	tircRetryUnchangedChunk(t, s, o, old, counter.rows[0].literal)
	exact, yielded := tircTwoYields(s, o, next, uint64(len(old)), 66, counter, replace)
	mustEnvironment(t, yielded[0])
	mustEnvironment(t, yielded[1])
	tircAssertPrewriteErrV1(t, exact.r, EngineCapacity, -30417)
	retry := tircRunPub(s, o, 0, 2, next, 4, []treeImageRecordLaw{counter, replace})
	tircAssertCommittedV1(t, retry.r)
	t.Run("current_node_present_lag_absent", func(t *testing.T) {
		mustEnvironment(t, FixtureSeedRawRow(s, 8, tircNodeKey(5, 9), node))
		out := tircRunPub(s, o, 0, 2, old, 4, []treeImageRecordLaw{counter, tircNodeRec(5, 6, 9, true, treeImageAfterLiteral, node)})
		tircAssertPrewriteErrV1(t, out.r, EngineStateMismatch, codeNotFound)
		tircRetryUnchangedChunk(t, s, o, next, counter.rows[0].literal)
	})
}

func TestTreeImageRetryChunkFixtureRangeBudgetV1(t *testing.T) {
	s, _, _ := prunedTreeSeed(t, tircRetryOld(5))
	value := make([]byte, 65560)
	mustEnvironment(t, FixtureSeedRawRow(s, 1, tircUTXOKey(5, 1), value))
	mustEnvironment(t, FixtureSeedRawRow(s, 1, append(tircUTXOKey(6, 1), 1, 2, 3, 4), value))
	mustEnvironment(t, FixtureSeedRawRow(s, 8, append(tircNodeKey(6, 1), 1, 2), []byte{1}))
	mustEnvironment(t, s.View(func(r *Reader) error {
		read, err := treeBeginV1(s.env, false)
		if read != nil {
			defer func() { cleanup, _ := updateAbortOld(read); mustEnvironment(t, cleanup) }()
		}
		if err != nil {
			return err
		}
		section := treeSectionV1{old: r.txn, handles: s.dbis}
		for _, tc := range []struct {
			rank, side int
			exact      uint64
		}{{0, 0, 131208}, {0, 1, 131216}, {1, 1, 145}} {
			for _, limit := range [2]uint64{tc.exact, tc.exact - 1} {
				section.pairReadLimit = limit
				m := newImageRangeMergeV1(5, 6, r.maxKey)
				c := &m.cursors[tc.rank][tc.side]
				ok, err := m.drainCursorV1(c, nil, section.imageMergeOpsV1(read))
				if limit == tc.exact && (!ok || err != nil) || limit < tc.exact && (ok || !errors.Is(err, errOperationReservationCapacity)) {
					t.Fatalf("rank %d, generation %d, window %d: merge = (%v,%v), exact window %d", c.rank, tc.side+5, limit, ok, err, tc.exact)
				}
			}
		}
		return nil
	}))
}

func TestTreeImageRetryChunkFixtureNativeMergeRetentionV1(t *testing.T) {
	small, large := tircNativeMergeLiveBytesV1(t, 256), tircNativeMergeLiveBytesV1(t, 4096)
	for slot, grown := range large {
		if grown > small[slot]+16*1024 {
			t.Fatalf("native merge rank %d generation %d retained Go heap growth: small=%d large=%d", 1+7*(slot/2), 5+slot%2, small[slot], grown)
		}
	}
}

func tircNativeMergeLiveBytesV1(t *testing.T, count int) [4]uint64 {
	t.Helper()
	s, _, _, records := tircInterleavedChunkV1(t, count)
	var growth [4]uint64
	var sampled [4]bool
	mustEnvironment(t, fixtureTreeSectionV1(s, new(treeBudgetV1).ledgerV1(), func(section *treeSectionV1) error {
		section.pairReadLimit = 131208
		for _, record := range records {
			for _, row := range record.rows[:2] {
				mustEnvironment(t, section.writeImageTargetV1(row.dbi, row.key, row.literal, row.beforePresent, row.afterKind == treeImageAfterLiteral))
			}
		}
		maxKey := uint64(limitsForPage(s.config.PageSize).maxKey)
		merge, ops := newImageRangeMergeV1(5, 6, maxKey), section.imageMergeOpsV1(section.write)
		equal, start := ops.oldEqual, tircLiveHeapBytesV1()
		ops.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
			if binary.BigEndian.Uint32(key[8:12]) == uint32(2*(count-2)) {
				slot := 2*int(dbi.Rank>>3) + int(binary.BigEndian.Uint64(key[:8])-5)
				growth[slot] = max(start, tircLiveHeapBytesV1()) - start
				sampled[slot] = true
			}
			return equal(dbi, key, limit)
		}
		for _, record := range records {
			ok, err := merge.advanceRecordV1(record.rows[0].dbi.Rank, record.rows[0].key, record.rows[1].key, ops)
			mustEnvironment(t, imageMergeErrV1(ok, err, "declared native merge"))
		}
		ok, err := merge.finishV1(ops)
		return imageMergeErrV1(ok, err, "trailing native merge")
	}))
	if sampled != ([4]bool{true, true, true, true}) {
		t.Fatalf("native merge with %d rows per range took live samples %v, want one from both generations of ranks 1 and 8", count, sampled)
	}
	return growth
}

func tircLiveHeapBytesV1() uint64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

func tircAssertTerminalStageV1(t *testing.T, s *Store, result tsResult, stage UpdateStage, class EngineClass, code int) {
	t.Helper()
	tircAssertEngineErr(t, result.err, class, code)
	result.tuple(t, CommitTruthOld, stage, -1)
	tircAssertTerminalNext(t, s, result.err)
}

func tircAssertTerminalNext(t *testing.T, s *Store, want error) {
	t.Helper()
	called := false
	err := s.View(func(*Reader) error { called = true; return nil })
	if called || err == nil || any(err) != any(want) {
		t.Fatalf("next public View = (%v, callback=%v), want terminal %v", err, called, want)
	}
}

func waitReaderInactiveV1(r *Reader, d *time.Timer) bool {
	for r.active.Load() {
		select {
		case <-d.C:
			return false
		default:
			runtime.Gosched()
		}
	}
	return true
}

func TestTreeImageRetryChunkFixtureYieldClosedBeforeReaderWaitV1(t *testing.T) {
	oldRetry, zero16, meta := tircRetryOld(5), make([]byte, 16), TreeSchemaV1DBIs()[0]
	retryAuth := tircEncode(t, tircRetryNext(oldRetry))
	s, _, o := prunedTreeSeed(t, oldRetry)
	inGet, releaseGet := make(chan struct{}), make(chan struct{})
	var getOnce, writeOnce sync.Once
	var wg, wg2 sync.WaitGroup
	var lateErr, rGetErr, yErr error
	var escapedYield func(TreeImageRecordV1) error
	var keptReader *Reader
	missedSite1, r1Inactive, y1TimedOut, pass, out := false, false, false, 0, tiOutcome{}
	_, obsErr := FixturePairReadObservation(s, func(site uint32) {
		if site == 1 && keptReader != nil {
			getOnce.Do(func() { close(inGet); <-releaseGet })
		}
	}, func() {
		defer wg.Wait()
		out = tircCallPublicationV1(s, o, 0, TreeImagePublicationV1{Tag: 1, Authority: retryAuth, RecordLimit: 1, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
			pass++
			if err := yield(tiLawToCgoRecord(tircCounterRec(5, 6, false, zero16))); err != nil {
				return err
			}
			if pass == 1 {
				keptReader, escapedYield = r, yield
				getDone := make(chan struct{})
				wg.Add(1)
				go func() { defer wg.Done(); defer close(getDone); _, _, _ = r.Get(meta, []byte{2}) }()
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
					d := time.NewTimer(500 * time.Millisecond)
					defer d.Stop()
					r1Inactive = waitReaderInactiveV1(r, d)
					if !r1Inactive {
						return
					}
					y1Done := make(chan struct{})
					wg.Add(1)
					go func() { defer wg.Done(); defer close(y1Done); lateErr = escapedYield(TreeImageRecordV1{Kind: 0}) }()
					select {
					case <-y1Done:
					case <-d.C:
						y1TimedOut = true
					}
				}()
			}
			return nil
		}})
	})
	mustEnvironment(t, obsErr)
	if missedSite1 || !r1Inactive || y1TimedOut {
		t.Fatalf("part 1 sync = (missedSite1=%v, r1Inactive=%v, y1TimedOut=%v)", missedSite1, r1Inactive, y1TimedOut)
	}
	treeNativeError(t, lateErr, operationUpdate, "InvalidInput", 22, "image yield is not active", nil)
	if out.r.err != nil || out.r.truth != CommitTruthNew {
		t.Fatalf("original publication failed after late yield: (%d,%v)", out.r.truth, out.r.err)
	}
	// Reader admission must also close before sink.expire waits on an in-flight P3 yield holding sink.mu.
	s2, o2, _, chunk2Auth := tircSeedChunkFixture(t)
	two16, inWrite, releaseWrite := []byte{0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2}, make(chan struct{}), make(chan struct{})
	var missedSite3, r2Inactive, getTimedOut, y2TimedOut bool
	pass2, out2 := 0, tiOutcome{}
	_, obsErr2 := FixturePairReadObservation(s2, func(site uint32) {
		if site == 3 {
			writeOnce.Do(func() { close(inWrite); <-releaseWrite })
		}
	}, func() {
		defer wg2.Wait()
		out2 = tircCallPublicationV1(s2, o2, 0, TreeImagePublicationV1{Tag: 2, Authority: chunk2Auth, RecordLimit: 4, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
			pass2++
			rec := tiLawToCgoRecord(tircCounterRec(5, 6, true, two16))
			if pass2 != 3 {
				return yield(rec)
			}
			yieldDone := make(chan struct{})
			wg2.Add(1)
			go func() { defer wg2.Done(); defer close(yieldDone); _ = yield(rec) }()
			select {
			case <-inWrite:
			case <-yieldDone:
				missedSite3 = true
				return errors.New("yield returned before fixture site 3")
			}
			wg2.Add(1)
			go func() {
				defer wg2.Done()
				defer close(releaseWrite)
				d := time.NewTimer(500 * time.Millisecond)
				defer d.Stop()
				r2Inactive = waitReaderInactiveV1(r, d)
				if !r2Inactive {
					return
				}
				d.Reset(500 * time.Millisecond)
				getDone := make(chan struct{})
				wg2.Add(1)
				go func() { defer wg2.Done(); defer close(getDone); _, _, rGetErr = r.Get(meta, []byte{0}) }()
				select {
				case <-getDone:
				case <-d.C:
					getTimedOut = true
					return
				}
				d.Reset(500 * time.Millisecond)
				y2Done := make(chan struct{})
				wg2.Add(1)
				go func() { defer wg2.Done(); defer close(y2Done); yErr = yield(TreeImageRecordV1{Kind: 0}) }()
				select {
				case <-y2Done:
				case <-d.C:
					y2TimedOut = true
				}
			}()
			return nil
		}})
	})
	mustEnvironment(t, obsErr2)
	if getTimedOut {
		t.Fatal("late Reader.Get blocked while a native write was in flight")
	}
	if missedSite3 || !r2Inactive || y2TimedOut {
		t.Fatalf("part 2 sync = (missedSite3=%v, r2Inactive=%v, y2TimedOut=%v)", missedSite3, r2Inactive, y2TimedOut)
	}
	treeNativeError(t, rGetErr, operationGet, "InvalidInput", 22, "Reader is not active", nil)
	treeNativeError(t, yErr, operationUpdate, "InvalidInput", 22, "image yield is not active", nil)
	if out2.r.err != nil || out2.r.truth != CommitTruthNew {
		t.Fatalf("P3 chunk publication failed after late Reader.Get: (%d,%v)", out2.r.truth, out2.r.err)
	}
}

func tircCheckP3ReadFailure(t *testing.T, key byte, afterWrite, overlapping bool) {
	t.Helper()
	s, o, _, authority := tircSeedChunkFixture(t)
	meta, readKey := TreeSchemaV1DBIs()[0], []byte{key}
	counter := tiLawToCgoRecord(tircCounterRec(5, 6, true, []byte{7: 2, 15: 2}))
	insert := tiLawToCgoRecord(tircUTXORec(5, 6, 9, false, treeImageAfterLiteral, tircValidUTXOVal()))
	var getErr, yieldErr error
	var out tiOutcome
	var obs PairReadObservation
	var obsErr, faultErr error
	var fault fixtureLargeEvidence
	var writes atomic.Uint64
	var writesAtRead uint64
	var startRead func()
	var readDone <-chan struct{}
	type readResult struct {
		err    error
		writes uint64
	}
	pass, getUnobserved, getTimedOut := 0, false, false
	run := func() {
		obs, obsErr = FixturePairReadObservation(s, func(site uint32) {
			if site == 3 && writes.Add(1) == 1 && startRead != nil {
				startRead()
			}
		}, func() {
			out = tircCallPublicationV1(s, o, 0, TreeImagePublicationV1{Tag: 2, Authority: authority, RecordLimit: 2, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
				pass++
				if pass != 3 {
					if err := yield(counter); err != nil {
						return err
					}
					return yield(insert)
				}
				read := func() { _, _, getErr = r.Get(meta, readKey) }
				if !afterWrite {
					read()
					yieldErr = yield(counter)
					return nil
				}
				var result chan readResult
				if overlapping {
					result = make(chan readResult, 1)
					startRead = func() {
						done := make(chan struct{})
						readDone = done
						go func() {
							defer close(done)
							_, _, err := r.Get(meta, readKey)
							result <- readResult{err, writes.Load()}
						}()
						if !waitImageCallLockedV1([]byte("(*Reader).Get("), done) {
							select {
							case <-done:
							default:
								getUnobserved = true
							}
						}
					}
				}
				counterErr := yield(counter)
				if overlapping {
					var observed readResult
					select {
					case observed = <-result:
					case <-time.After(500 * time.Millisecond):
						select {
						case observed = <-result:
						default:
							getTimedOut = true
							return errors.New("concurrent Reader.Get did not finish")
						}
					}
					getErr, writesAtRead = observed.err, observed.writes
				}
				if counterErr != nil {
					return counterErr
				}
				if !overlapping {
					read()
				}
				yieldErr = yield(insert)
				return nil
			}})
		})
	}
	scenario := SelectedDamageGetEIO
	if key == 2 {
		scenario = SelectedDamageProbeOnly
	}
	ev, err := FixtureSelectedDamage(s, o, scenario, 0, readKey, func() {
		if key == 2 {
			fault, faultErr = fixtureLargeFault(s, 30, 0, readKey, run)
			return
		}
		run()
	})
	if readDone != nil {
		select {
		case <-readDone:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("concurrent Reader.Get did not exit after update")
		}
	}
	if getTimedOut {
		t.Fatal("concurrent Reader.Get did not finish")
	}
	tircAssertTerminalNext(t, s, out.r.err)
	mustEnvironment(t, err)
	mustEnvironment(t, faultErr)
	mustEnvironment(t, obsErr)
	if key == 2 && (fault.gets != 3 || fault.commits != 0) {
		t.Fatalf("authority reads=%d commits=%d, want (3,0)", fault.gets, fault.commits)
	}
	if key == 0 && ev.Faults != 1 {
		t.Fatalf("native read faults = %d, want 1", ev.Faults)
	}
	wantWrites, wantDeletes, wantStage := uint64(0), uint64(0), UpdateStagePrewrite
	if afterWrite {
		wantWrites, wantDeletes, wantStage = 4, 2, UpdateStageWriteStartedDefinitelyPrecommit
	}
	if overlapping && (getUnobserved || writesAtRead != wantWrites) {
		t.Fatalf("native mutations before concurrent Reader.Get returned = %d, want %d (unobserved=%v)", writesAtRead, wantWrites, getUnobserved)
	}
	if pass != 3 || ev.Commits != 0 || obs.Writes != wantWrites || ev.Deletes != wantDeletes {
		t.Fatalf("native read failure: pass=%d commits=%d mutations=%d deletes=%d, want (3,0,%d,%d)", pass, ev.Commits, obs.Writes, ev.Deletes, wantWrites, wantDeletes)
	}
	treeNativeError(t, getErr, operationGet, EngineIO, int(syscall.EIO), "error 5", nil)
	if any(yieldErr) != any(getErr) || any(out.r.err) != any(getErr) {
		t.Fatalf("native read error identity: Reader.Get=%v yield=%v UpdateImageV1=%v", getErr, yieldErr, out.r.err)
	}
	out.r.tuple(t, CommitTruthOld, wantStage, -1)
}

func TestTreeImageFirstInstallFixtureReadFailureAfterNativePutsV1(t *testing.T) {
	s, _, dbID := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	stream := tiCgoStream(t, dbID, [32]byte{1}, [32]byte{2})
	publication := tiFirstInstallPub(tiFirstInstallAuthority(t, nil), stream, nil)
	meta, pass := TreeSchemaV1DBIs()[0], 0
	var getErr error
	var puts, putsBeforeGet uint64
	publication.Replay = func(r *Reader, yield func(TreeImageRecordV1) error) error {
		pass++
		if err := tiYieldStream(stream, yield); err != nil {
			return err
		}
		if pass == 3 {
			putsBeforeGet = puts
			_, _, getErr = r.Get(meta, []byte{2})
		}
		return nil
	}
	var out tiOutcome
	var obs PairReadObservation
	var obsErr error
	ev, err := fixtureLargeFault(s, 30, 0, []byte{2}, func() {
		obs, obsErr = FixturePairReadObservation(s, func(site uint32) {
			if site == 3 {
				puts++
			}
		}, func() {
			out = tircCallPublicationV1(s, o, 0, publication)
		})
	})
	tircAssertTerminalNext(t, s, out.r.err)
	mustEnvironment(t, err)
	mustEnvironment(t, obsErr)
	if pass != 3 || ev.gets != 3 || putsBeforeGet != 6 || obs.Writes != 6 || ev.commits != 0 {
		t.Fatalf("first-install passes=%d authority gets=%d puts before Get=%d total puts=%d commits=%d, want (3,3,6,6,0)", pass, ev.gets, putsBeforeGet, obs.Writes, ev.commits)
	}
	treeNativeError(t, getErr, operationGet, EngineIO, 5, "error 5", nil)
	if any(out.r.err) != any(getErr) {
		t.Fatalf("first-install error = %v, want the original Get error %v", out.r.err, getErr)
	}
	out.r.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
}

func TestTreeImageRetryChunkFixturePreflightReaderFailureV1(t *testing.T) {
	meta := TreeSchemaV1DBIs()[0]
	counter := tiLawToCgoRecord(tircCounterRec(5, 6, true, []byte{7: 2, 15: 2}))
	mismatch := tiLawToCgoRecord(tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, tircValidUTXOVal()))
	malformed := mismatch
	malformed.Kind = 0
	for _, tc := range []struct {
		name        string
		rec         TreeImageRecordV1
		priorRefuse bool
	}{
		{"failed Reader precedes malformed record", malformed, false},
		{"failed Reader precedes presence mismatch", mismatch, false},
		{"latched refusal precedes later Reader failure", mismatch, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, o, _, authority := tircSeedChunkFixture(t)
			var out tiOutcome
			var obs PairReadObservation
			var obsErr, getErr, previous, yielded error
			replays, gets, getsAtFailure := 0, 0, 0
			ev, err := fixtureLargeFault(s, 1, 0, []byte{2}, func() {
				obs, obsErr = FixturePairReadObservation(s, func(site uint32) {
					if site == 1 {
						gets++
					}
				}, func() {
					out = tircCallPublicationV1(s, o, 0, TreeImagePublicationV1{Tag: 2, Authority: authority, RecordLimit: 2, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
						replays++
						if tc.priorRefuse {
							previous = yield(malformed)
						} else if err := yield(counter); err != nil {
							return err
						}
						_, _, getErr = r.Get(meta, []byte{2})
						getsAtFailure = gets
						yielded = yield(tc.rec)
						return nil
					}})
				})
			})
			tircAssertTerminalNext(t, s, out.r.err)
			mustEnvironment(t, err)
			mustEnvironment(t, obsErr)
			treeNativeError(t, getErr, operationGet, EngineIO, 5, "error 5", nil)
			wantGets := 4
			if tc.priorRefuse {
				wantGets = 2
			}
			if replays != 1 || ev.gets != 2 || getsAtFailure != wantGets || obs.Gets != uint64(wantGets) || obs.Writes != 0 || ev.commits != 0 {
				t.Fatalf("preflight replays=%d authority gets=%d gets at failure=%d total gets=%d writes=%d commits=%d, want (1,2,%d,%d,0,0)", replays, ev.gets, getsAtFailure, obs.Gets, obs.Writes, ev.commits, wantGets, wantGets)
			}
			out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
			if !tc.priorRefuse {
				if any(yielded) != any(getErr) || any(out.r.err) != any(getErr) {
					t.Fatalf("failure identity: Get=%v yield=%v UpdateImageV1=%v", getErr, yielded, out.r.err)
				}
				return
			}
			tiInvalidBatch(t, previous)
			if any(yielded) != any(previous) {
				t.Fatalf("yield after Reader failure = %v, want prior refusal %v", yielded, previous)
			}
			tiCheckParts(t, out.r.err, []error{getErr, previous})
		})
	}
}

func TestTreeImageRetryChunkFixtureSectionStagesV1(t *testing.T) {
	one16, two16 := []byte{7: 1, 15: 1}, []byte{7: 2, 15: 2}
	utxoVal := tircValidUTXOVal()
	t.Run("prewrite write snapshot drift in chunk", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rank uint8
			key  []byte
		}{{"untouched rank 1 key", 1, tircUTXOKey(5, 2)}, {"declared counter key", 0, tircCounterKey(5)}, {"meta authority key", 0, []byte{2}}} {
			t.Run(tc.name, func(t *testing.T) {
				s, o, _, chunk2Auth := tircSeedChunkFixture(t)
				var out tiOutcome
				drift, err := FixtureWriteSnapshotDrift(s, tc.rank, tc.key, tircFixtureChunkRunV1(&out, s, o, chunk2Auth, tircCounterRec(5, 6, true, two16)))
				mustEnvironment(t, err)
				if drift != 1 {
					t.Fatalf("drift = %d, want 1", drift)
				}
				tircAssertTerminalStageV1(t, s, out.r, UpdateStagePrewrite, EngineStateMismatch, codeProblem)
			})
		}
		k16 := make([]byte, 16)
		binary.BigEndian.PutUint64(k16[:8], 5)
		binary.BigEndian.PutUint64(k16[8:], 1)
		for _, tag := range []uint8{1, 2} {
			t.Run("old_only_rank2_drift_tag_"+string('0'+tag), func(t *testing.T) {
				var s *Store
				var o *OperationReservationOwner
				var auth []byte
				var recs []treeImageRecordLaw
				if tag == 1 {
					oldRetry := tircRetryOld(5)
					s, _, o = prunedTreeSeed(t, oldRetry)
					auth, recs = tircEncode(t, tircRetryNext(oldRetry)), []treeImageRecordLaw{tircCounterRec(5, 6, false, make([]byte, 16))}
				} else {
					s, o, _, auth = tircSeedChunkFixture(t)
					recs = []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)}
				}
				mustEnvironment(t, FixtureSeedRawRow(s, 2, k16, make([]byte, 104)))
				var out tiOutcome
				ev, err := FixtureCanonicalTipStep(s, 4, k16, nil, false, func() { out = tircRunPub(s, o, 0, tag, auth, 4, recs) })
				mustEnvironment(t, err)
				if ev.Drift != 1 || ev.Commits != 0 {
					t.Fatalf("ev = (drift=%d, commits=%d), want (1,0)", ev.Drift, ev.Commits)
				}
				tircAssertTerminalStageV1(t, s, out.r, UpdateStagePrewrite, EngineStateMismatch, codeProblem)
			})
		}
	})
	t.Run("preflight native read errors and write begin failure", func(t *testing.T) {
		oldRetry, zero16 := tircRetryOld(5), make([]byte, 16)
		retryAuth, recs := tircEncode(t, tircRetryNext(oldRetry)), []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}
		s, _, o := prunedTreeSeed(t, oldRetry)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 28, 0, []byte{2}, func() { out = tircRunPub(s, o, 0, 1, retryAuth, 1, recs) })
		mustEnvironment(t, err)
		tircAssertPrewriteErrV1(t, out.r, EngineIO, int(syscall.EIO))
		sOne, _, oOne := prunedTreeSeed(t, oldRetry)
		mustEnvironment(t, tircRunPub(sOne, oOne, 0, 1, retryAuth, 1, recs).r.err)
		bigAuth := tircEncode(t, tircMut(tircRetryNext(oldRetry), func(a *TreeAuthorityV1) { a.Progress.Payload = bytes.Repeat([]byte{'b'}, 70*1024) }))
		mustEnvironment(t, tircRunPub(sOne, oOne, 0, 2, bigAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)}).r.err)
		smallAuth := tircEncode(t, tircMut(tircRetryNext(oldRetry), func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("x") }))
		fixed, _ := imageFixedBytesV1(uint64(len(smallAuth)))
		need := fixed + 2*uint64(len(bigAuth))
		evOne, err := fixtureLargeFault(sOne, 1, 0, []byte{2}, func() {
			out = tircRunPub(sOne, oOne, LaneMaxBytes-(need-1), 2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)})
		})
		mustEnvironment(t, err)
		if evOne.gets != 1 {
			t.Fatalf("0x02 observations before write begin = %d, want 1", evOne.gets)
		}
		tircAssertPrewriteErrV1(t, out.r, EngineCapacity, -30417)
		if retry := tircRunPub(sOne, oOne, LaneMaxBytes-need, 2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)}); retry.r.err != nil || retry.r.truth != CommitTruthNew {
			t.Fatalf("same-store retry after 1-byte-short refusal = (%d,%v)", retry.r.truth, retry.r.err)
		}
		s2, _, o2 := prunedTreeSeed(t, oldRetry)
		_, err = FixtureSelectedDamage(s2, o2, SelectedDamageGetEIO, 0, tircCounterKey(5), func() { out = tircRunPub(s2, o2, 0, 1, retryAuth, 1, recs) })
		mustEnvironment(t, err)
		tircAssertPrewriteErrV1(t, out.r, EngineIO, int(syscall.EIO))
		s3, _, o3 := prunedTreeSeed(t, oldRetry)
		_, err = FixtureSelectedDamage(s3, o3, SelectedDamageWriteBeginTxnFull, 0, []byte{2}, func() { out = tircRunPub(s3, o3, 0, 1, retryAuth, 1, recs) })
		mustEnvironment(t, err)
		if out.r.err == nil {
			t.Fatal("expected write begin failure")
		}
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
	})
	t.Run("write failure before first mutation in p3", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		p3Err, pass := errors.New("p3 pre-mutation replay failure"), 0
		out := tircCallPublicationV1(s, o, 0, TreeImagePublicationV1{Tag: 2, Authority: chunk2Auth, RecordLimit: 4, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			pass++
			if pass == 3 {
				return p3Err
			}
			return yield(tiLawToCgoRecord(tircCounterRec(5, 6, true, two16)))
		}})
		if !errors.Is(out.r.err, p3Err) {
			t.Fatalf("p3 pre-mutation err = %v, want %v", out.r.err, p3Err)
		}
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tircAssertTerminalNext(t, s, out.r.err)
		for _, tc := range []struct {
			name                    string
			key                     byte
			afterWrite, overlapping bool
		}{
			{"meta 0x00 read before counter", 0, false, false},
			{"meta 0x00 read after counter", 0, true, false},
			{"authority read before counter", 2, false, false},
			{"authority read during counter", 2, true, true},
		} {
			t.Run(tc.name, func(t *testing.T) { tircCheckP3ReadFailure(t, tc.key, tc.afterWrite, tc.overlapping) })
		}
	})
	for _, tc := range []struct {
		name     string
		scenario SelectedDamageScenario
		key      []byte
	}{{"write failure at first mutation on chunk delete", SelectedDamageDeleteEIO, nil}, {"write failure after first mutation on chunk put", SelectedDamagePutEIO, tircCounterKey(5)}} {
		t.Run(tc.name, func(t *testing.T) {
			s, o, _, chunk2Auth := tircSeedChunkFixture(t)
			var out tiOutcome
			_, err := FixtureSelectedDamage(s, o, tc.scenario, 0, tc.key, tircFixtureChunkRunV1(&out, s, o, chunk2Auth, tircCounterRec(5, 6, true, two16)))
			mustEnvironment(t, err)
			tircAssertTerminalStageV1(t, s, out.r, UpdateStageWriteStartedDefinitelyPrecommit, EngineIO, int(syscall.EIO))
		})
	}
	t.Run("final verify catches undeclared target row before commit", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rank uint8
			key  []byte
		}{{"before yielded key", 1, tircUTXOKey(5, 1)}, {"after yielded key", 1, tircUTXOKey(5, 9)}, {"oversized 47B extra key", 1, append(tircUTXOKey(5, 1), 1, 2, 3)}, {"unannounced LAG node", 8, tircNodeKey(6, 9)}} {
			t.Run(tc.name, func(t *testing.T) {
				s, path, o, chunk1Auth, _, chunk2Auth := tircSeedChunkFixtureWithPath(t)
				var out tiOutcome
				ev, err := fixtureLargeFault(s, 13, tc.rank, tc.key, tircFixtureChunkRunV1(&out, s, o, chunk2Auth, tircCounterRec(5, 6, true, two16), tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal)))
				mustEnvironment(t, err)
				if ev.drift != 1 || ev.commits != 0 {
					t.Fatalf("evidence drift=%d commits=%d, want 1,0", ev.drift, ev.commits)
				}
				tircAssertTerminalStageV1(t, s, out.r, UpdateStageWriteStartedDefinitelyPrecommit, EngineStateMismatch, codeProblem)
				tircAssertReopenedV1(t, path, chunk1Auth, one16, [][]byte{tircUTXOKey(5, 3), tircUTXOKey(6, 3)})
			})
		}
	})
	t.Run("retained abort THREAD_MISMATCH poisons Store on chunk failure", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		defer func() { _ = fixtureLargeRelease(s) }()
		var keptReader *Reader
		var keptYield func(TreeImageRecordV1) error
		replayErr := errors.New("section replay failure")
		pass, out := 0, tiOutcome{}
		_, err := fixtureLargeFault(s, 10, 0, []byte{2}, func() {
			out = tircCallPublicationV1(s, o, 0, TreeImagePublicationV1{Tag: 2, Authority: chunk2Auth, RecordLimit: 4, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
				pass++
				keptReader, keptYield = r, yield
				if pass == 2 {
					return replayErr
				}
				return yield(tiLawToCgoRecord(tircCounterRec(5, 6, true, one16)))
			}})
		})
		tircAssertTerminalNext(t, s, out.r.err)
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		joined, ok := out.r.err.(interface{ Unwrap() []error })
		if !ok {
			t.Fatalf("abort terminal = %T %v, want Replay and abort errors", out.r.err, out.r.err)
		}
		parts := joined.Unwrap()
		if len(parts) != 2 || slices.Index(parts, replayErr) != 0 {
			t.Fatalf("abort terminal causes = %v, want Replay cause first and abort cause second", parts)
		}
		abort := requireEnvironmentError(t, parts[1], EngineLocalInvariant, operationAbort, -30416, expectedNativeDiagnostic(-30416))
		if abort.Cause != nil || !abort.ReopenRequired {
			t.Fatalf("thread-mismatch abort cause=%v reopen=%v", abort.Cause, abort.ReopenRequired)
		}
		if pass != 2 || s.state != storePOISONEDTHREAD || s.txn == nil {
			t.Fatalf("poisoned abort err=%v state=%s retained=%v", out.r.err, s.state, s.txn != nil)
		}
		tsExpiredReader(t, keptReader)
		tiCheckYieldExpired(t, s, o, keptYield, tiLawToCgoRecord(tircCounterRec(5, 6, true, one16)))
	})
	t.Run("truncated lower-bound key fails fast without infinite cursor loop", func(t *testing.T) {
		s, o, chunk1, chunk2Auth := tircSeedChunkFixture(t)
		mustEnvironment(t, tircRunPub(s, o, 0, 2, tircEncode(t, chunk1), 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 0, false, treeImageAfterLiteral, utxoVal)}).r.err)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 26, 1, tircUTXOKey(5, 0), tircFixtureChunkRunV1(&out, s, o, chunk2Auth, tircCounterRec(5, 6, true, two16)))
		mustEnvironment(t, err)
		tircAssertTerminalStageV1(t, s, out.r, UpdateStagePrewrite, EngineLocalInvariant, codeProblem)
	})
	t.Run("untouched value mismatch continues to report later read eio", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		var out tiOutcome
		var drift uint32
		var driftErr error
		sdEv, sdErr := FixtureSelectedDamage(s, o, SelectedDamageGetEIO, 1, tircUTXOKey(5, 4), func() {
			drift, driftErr = FixtureWriteSnapshotDrift(s, 1, tircUTXOKey(5, 2), tircFixtureChunkRunV1(&out, s, o, chunk2Auth, tircCounterRec(5, 6, true, two16)))
		})
		mustEnvironment(t, sdErr)
		mustEnvironment(t, driftErr)
		if drift != 1 || sdEv.Faults != 1 {
			t.Fatalf("drift=%d faults=%d, want 1,1", drift, sdEv.Faults)
		}
		tircAssertTerminalStageV1(t, s, out.r, UpdateStagePrewrite, EngineIO, int(syscall.EIO))
	})
	t.Run("chunk checks rank 2 and rank 7 target emptiness", func(t *testing.T) {
		oldRetry := tircRetryOld(5)
		retryAuth := tircEncode(t, tircRetryNext(oldRetry))
		zero16 := make([]byte, 16)
		chunkNext := tircRetryNext(oldRetry)
		chunkNext.Progress.Payload = []byte("nonempty-check")
		chunkAuth := tircEncode(t, chunkNext)
		for _, tc := range []struct {
			rank       uint8
			gen        uint64
			klen, vlen int
		}{{2, 5, 16, 104}, {2, 6, 16, 104}, {7, 5, 40, 8}, {7, 6, 40, 8}, {2, 5, 16, 65600}, {2, 7, 16, 65600}} {
			t.Run(fmt.Sprintf("rank%d_gen%d_width%d", tc.rank, tc.gen, tc.vlen), func(t *testing.T) {
				sc, path, oc := prunedTreeSeed(t, oldRetry)
				mustEnvironment(t, tircRunPub(sc, oc, 0, 1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}).r.err)
				k := make([]byte, tc.klen)
				binary.BigEndian.PutUint64(k[:8], tc.gen)
				k[8] = 1
				mustEnvironment(t, FixtureSeedRawRow(sc, tc.rank, k, make([]byte, tc.vlen)))
				res := tircRunPub(sc, oc, 0, 2, chunkAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)})
				if tc.gen == 7 {
					tircAssertCommittedV1(t, res.r)
					if got, ok := tiMeta02(t, sc); !ok || !bytes.Equal(got, chunkAuth) {
						t.Fatalf("next View authority = (%x,%v), want committed chunk authority", got, ok)
					}
					return
				}
				tircAssertTerminalStageV1(t, sc, res.r, UpdateStagePrewrite, EngineStateMismatch, codeProblem)
				tircAssertReopenedV1(t, path, retryAuth, zero16, nil)
			})
		}
	})
}

func tircAssertReopenedV1(t *testing.T, path string, authority, counter []byte, absentUTXOs [][]byte) {
	t.Helper()
	reopened, err := OpenTreeV1(path, environmentConfig(), [32]byte{7})
	mustEnvironment(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	mustEnvironment(t, reopened.View(func(r *Reader) error {
		tircAssertRowsV1(t, r, TreeSchemaV1DBIs()[0], tircExpectedRow{[]byte{2}, authority}, tircExpectedRow{tircCounterKey(5), counter}, tircExpectedRow{tircCounterKey(6), counter})
		for _, key := range absentUTXOs {
			tircAssertRowsV1(t, r, TreeSchemaV1DBIs()[1], tircExpectedRow{key, nil})
		}
		return nil
	}))
}

func tircAssertReadbackIOV1(t *testing.T, s *Store, result tsResult) {
	t.Helper()
	result.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
	var ce *CommitError
	if !errors.As(result.err, &ce) || ce.Cause == nil || ce.ReadbackCause == nil {
		t.Fatalf("expected CommitError with Cause and ReadbackCause, got %v", result.err)
	}
	tircAssertEngineErr(t, ce.ReadbackCause, EngineIO, int(syscall.EIO))
	tircAssertTerminalNext(t, s, result.err)
}

func TestTreeImageRetryChunkFixtureReadbackCausesAndUnwindV1(t *testing.T) {
	two16 := []byte{0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2}
	for _, tc := range []struct {
		name     string
		mode     uint32
		driftKey []byte
	}{{"value mismatch before later eio", 3, tircUTXOKey(5, 2)}, {"missing key before later eio", 4, tircUTXOKey(5, 2)}, {"extra key before later eio", 6, tircUTXOKey(5, 1)}} {
		t.Run(tc.name, func(t *testing.T) {
			s, o, _, chunk2Auth := tircSeedChunkFixture(t)
			var out tiOutcome
			var liEv fixtureLargeEvidence
			var liErr error
			sdEv, sdErr := FixtureSelectedDamage(s, o, SelectedDamageCommitUnreadable, 1, tircUTXOKey(5, 4), func() {
				liEv, liErr = fixtureLargeFault(s, tc.mode, 1, tc.driftKey, tircFixtureChunkRunV1(&out, s, o, chunk2Auth, tircCounterRec(5, 6, true, two16)))
			})
			mustEnvironment(t, liErr)
			if sdErr == nil || !strings.Contains(sdErr.Error(), "not reached exactly as armed") {
				t.Fatalf("combined fault fixture unexpected sdErr = %v (want single readback fault when fixtureLargeFault intercepts commit)", sdErr)
			}
			if liEv.drift != 1 || sdEv.BeginRead != 1 || sdEv.Faults != 1 || sdEv.Commits != 0 {
				t.Fatalf("faults liDrift=%d sdBeginRead=%d sdFaults=%d sdCommits=%d, want 1,1,1,0", liEv.drift, sdEv.BeginRead, sdEv.Faults, sdEv.Commits)
			}
			tircAssertReadbackIOV1(t, s, out.r)
		})
	}
	t.Run("clean crossing snapshot readback eio", func(t *testing.T) {
		s, o, _, chunk2Auth := tircSeedChunkFixture(t)
		var out tiOutcome
		_, err := FixtureSelectedDamage(s, o, SelectedDamageCommitUnreadable, 1, tircUTXOKey(5, 2), tircFixtureChunkRunV1(&out, s, o, chunk2Auth, tircCounterRec(5, 6, true, two16), tircUTXORec(5, 6, 5, false, treeImageAfterLiteral, tircValidUTXOVal())))
		mustEnvironment(t, err)
		tircAssertReadbackIOV1(t, s, out.r)
	})
	for _, tc := range []struct {
		name      string
		mode      uint32
		useGoexit bool
	}{{"crossing readback panic clean abort", 12, false}, {"crossing readback goexit clean abort", 12, true}, {"crossing readback panic read_txn abort eio", 16, false}, {"crossing readback goexit read_txn abort eio", 16, true}} {
		t.Run(tc.name, func(t *testing.T) {
			s, o, _, chunk2Auth := tircSeedChunkFixture(t)
			var keptReader *Reader
			var keptYield func(TreeImageRecordV1) error
			reached, pass, preExitCalls, postCalls, out := false, 0, uint32(0), uint32(0), tiOutcome{}
			ev, err := fixtureLargeFault(s, tc.mode, 0, []byte{2}, func() {
				run := func() {
					out = tircCallPublicationV1(s, o, 0, TreeImagePublicationV1{Tag: 2, Authority: chunk2Auth, RecordLimit: 4, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						keptReader, keptYield = r, yield
						if pass == 5 {
							reached, preExitCalls = true, fixtureLargeNativeCalls()
							if tc.useGoexit {
								runtime.Goexit()
							}
							panic("readback unwind")
						}
						return yield(tiLawToCgoRecord(tircCounterRec(5, 6, true, two16)))
					}})
				}
				if tc.useGoexit {
					done := make(chan struct{})
					go func() { defer close(done); run() }()
					<-done
				} else {
					run()
				}
				postCalls = fixtureLargeNativeCalls()
			})
			called := false
			nextErr := s.View(func(*Reader) error { called = true; return nil })
			mustEnvironment(t, err)
			ce, ok := any(nextErr).(*CommitError)
			if called || !ok || ce.Truth != CommitTruthUnknown {
				t.Fatalf("next View after crossing = %T %v (callback=%v), want unknown CommitError without callback", nextErr, nextErr, called)
			}
			treeNativeError(t, ce.Cause, operationUpdate, EngineCapacity, 28, expectedNativeDiagnostic(28), nil)
			if tc.mode == 12 && ce.ReadbackCause != nil {
				t.Fatalf("mode 12 ReadbackCause = %v, want nil", ce.ReadbackCause)
			}
			if tc.mode == 16 {
				treeNativeError(t, ce.ReadbackCause, operationAbort, EngineIO, 5, "error 5", nil)
			}
			var wantRecovered any
			if !tc.useGoexit {
				wantRecovered = "readback unwind"
			}
			if !reached || out.returned || out.recovered != wantRecovered || ev.commits != 1 || ev.aborts != 1 || postCalls-preExitCalls != 3 {
				t.Fatalf("unwind reached=%v returned=%v recovered=%v commits=%d oldAborts=%d callsDelta=%d", reached, out.returned, out.recovered, ev.commits, ev.aborts, postCalls-preExitCalls)
			}
			if s.state != storeCLOSED || any(s.terminal) != any(nextErr) || s.terminalTruth != CommitTruthUnknown {
				t.Fatalf("crossing terminal state=%v cached=%v truth=%v", s.state, s.terminal, s.terminalTruth)
			}
			tsExpiredReader(t, keptReader)
			tiCheckYieldExpired(t, s, o, keptYield, tiLawToCgoRecord(tircCounterRec(5, 6, true, two16)))
		})
	}
}
