//go:build cgo && rubin_mdbx_fixture && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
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
				s, _, o = tircSeedEntryV1(t, oldRetry)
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
			pub := tircPublicationV1(tc.tag, buf, 1, []treeImageRecordLaw{counter}, &replays)
			wantHeld := uint64(len(old))
			if tc.direct || tc.charged {
				wantHeld += uint64(len(next)) + 5280
			}
			var result tsResult
			if tc.direct {
				result = tircPostGrowFinishV1(t, s, o, &pub, wantHeld, tc.sameDigest, mutate)
			} else {
				result = tircObserveAuthoritySwapV1(t, s, o, pub, wantHeld, mutate)
			}
			if replays != 0 {
				t.Fatalf("authority refusal ran Replay %d times", replays)
			}
			tiInvalidBatch(t, result.err)
			result.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
			tircAssertCommittedV1(t, tircRunPub(s, o, 0, tc.tag, next, 1, []treeImageRecordLaw{counter}).r)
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
			ownsOld := true
			defer func() {
				if ownsOld {
					mustEnvironment(t, s.abortReadLocked(e.old, nil, false))
				}
			}()
			return e.withAccountHoldV1(a, false, func(saved error) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
				mustEnvironment(t, saved)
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
				ownsOld = false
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
			s, _, o := tircSeedEntryV1(t, old)
			var out tiOutcome
			replays := 0
			base, atAbort := LaneMaxBytes-tc.free, uint64(0)
			pub := tircPublicationV1(tc.tag, mismatch, 1, []treeImageRecordLaw{rec}, &replays)
			run := func(hold uint64) {
				out = tircCallPublicationV1(s, o, hold, pub)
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
			s, _, o, _, auth := tircSeedRetryOldV1(t)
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
			mustEnvironment(t, errors.Join(err, obsErr))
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

func TestTreeImageRetryChunkFixturePresenceRefusalsV1(t *testing.T) {
	s, o, old, next := tircSeedRefusalChunkV1(t)
	tircAssertPresenceRefusalsV1(t, s, o, old, next, func(t *testing.T, s *Store, run func()) {
		obs, err := FixturePairReadObservation(s, nil, run)
		mustEnvironment(t, err)
		if obs.Writes != 0 {
			t.Errorf("refusal attempted %d native mutations, want 0", obs.Writes)
		}
	})
}

func TestTreeImageRetryChunkFixtureTruthV1(t *testing.T) {
	zero16, one16, utxoVal := make([]byte, 16), []byte{7: 1, 15: 1}, tircValidUTXOVal()
	assertCrossing := func(t *testing.T, s *Store, o *OperationReservationOwner, mode uint32, rank uint8, key []byte, truth CommitTruth, drift uint32, pub TreeImagePublicationV1) {
		t.Helper()
		var out tiOutcome
		ev, err := fixtureLargeFault(s, mode, rank, key, func() { out = tircCallPublicationV1(s, o, 0, pub) })
		mustEnvironment(t, err)
		tircAssertCrossingCommitV1(t, s, out.r, truth, nil)
		if ev.drift != drift || ev.commits != 1 {
			t.Fatalf("evidence drift=%d commits=%d, want %d,1", ev.drift, ev.commits, drift)
		}
	}
	t.Run("retry pre-commit uncertain selects old", func(t *testing.T) {
		s, _, o, _, retryAuth := tircSeedRetryOldV1(t)
		pub := tircPublicationV1(1, retryAuth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}, nil)
		assertCrossing(t, s, o, 7, 0, []byte{2}, CommitTruthOld, 0, pub)
	})
	for _, tc := range []struct {
		name        string
		mode, drift uint32
		truth       CommitTruth
	}{
		{"chunk crossed commit selects new", 12, 0, CommitTruthNew},
		{"declared deleted node reappears", 6, 1, CommitTruthUnknown},
		{"chunk pending node deletion selects old", 7, 0, CommitTruthOld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, o, _, authority := tircSeedChunkFixture(t)
			mustEnvironment(t, tircRunPub(s, o, 0, 2, authority, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, tircValidNodeVal())}).r.err)
			pub := tircPublicationV1(2, authority, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 5, false, treeImageAfterLiteral, utxoVal), tircNodeRec(5, 6, 1, true, treeImageAfterDelete, nil)}, nil)
			assertCrossing(t, s, o, tc.mode, 8, tircNodeKey(5, 1), tc.truth, tc.drift, pub)
		})
	}
	t.Run("zero-entry identical chunk selects old first", func(t *testing.T) {
		s, _, o, _, authority := tircSeedRetryV1(t)
		pub := tircPublicationV1(2, authority, 1, []treeImageRecordLaw{tircCounterRec(5, 6, true, zero16)}, nil)
		assertCrossing(t, s, o, 12, 0, []byte{2}, CommitTruthOld, 0, pub)
	})
	for _, tc := range []struct {
		name string
		rank uint8
		key  []byte
	}{{"unannounced CURRENT UTXO", 1, tircUTXOKey(5, 9)}, {"unannounced LAG node", 8, tircNodeKey(6, 9)}} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, o, nextRetry, _ := tircSeedRetryV1(t)
			auth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("c2") }))
			pub := tircPublicationV1(2, auth, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal)}, nil)
			assertCrossing(t, s, o, 6, tc.rank, tc.key, CommitTruthUnknown, 1, pub)
		})
	}
	t.Run("unannounced key before declared insert", func(t *testing.T) {
		s, o, _, authority := tircSeedChunkFixture(t)
		pub := tircPublicationV1(2, authority, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 3, false, treeImageAfterLiteral, utxoVal)}, nil)
		assertCrossing(t, s, o, 6, 1, tircUTXOKey(5, 1), CommitTruthUnknown, 1, pub)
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
	auth, key := tiQualified(t, StorageProfilePrunedV1), [16]byte{7: 5, 15: 1}
	pub := tiFirstInstallPub(auth, tiCgoStream(t, dbID, [32]byte{1}, [32]byte{2}), nil)
	mustEnvironment(t, FixtureSeedRawRow(s, 2, key[:], make([]byte, 65600)))
	st, result := treeImageStateV1{store: s, origin: treeImageOriginV1{[32]byte{1}, [32]byte{2}}, publication: &pub, authorityBytes: auth}, tsResult{index: -1}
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
	s, path, o, nextRetry, _ := tircSeedRetryV1(t)
	one16, utxoVal, nodeVal := []byte{7: 1, 15: 1}, tircValidUTXOVal(), tircValidNodeVal()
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
	tircAssertRowFundingV1(t, s, o, old, next, 66, counter, replace)
	tircAssertCommittedV1(t, tircRunPub(s, o, 0, 2, next, 4, []treeImageRecordLaw{counter, replace}).r)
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
			for _, limit := range [3]uint64{tc.exact, tc.exact - 1, 43} {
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

func waitReaderInactiveV1(r *Reader, deadline <-chan time.Time) bool {
	for r.active.Load() {
		select {
		case <-deadline:
			return false
		default:
			runtime.Gosched()
		}
	}
	return true
}

func TestTreeImageRetryChunkFixtureYieldClosedBeforeReaderWaitV1(t *testing.T) {
	for _, tc := range []struct {
		name       string
		tag        uint8
		pass, site uint32
	}{
		{"late yield during native read", 1, 1, 1},
		{"late Get and yield during native write", 2, 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) { tircYieldClosedWhileNativeCallV1(t, tc.tag, tc.pass, tc.site) })
	}
}

func tircYieldClosedWhileNativeCallV1(t *testing.T, tag uint8, targetPass, targetSite uint32) {
	t.Helper()
	var s *Store
	var o *OperationReservationOwner
	var auth []byte
	literal, limit := make([]byte, 16), uint64(1)
	if tag == 1 {
		s, _, o, _, auth = tircSeedRetryOldV1(t)
	} else {
		s, o, _, auth = tircSeedChunkFixture(t)
		literal, limit = []byte{7: 2, 15: 2}, 4
	}
	meta, rec := TreeSchemaV1DBIs()[0], tiLawToCgoRecord(tircCounterRec(5, 6, tag == 2, literal))
	stalled, release := make(chan struct{}), make(chan struct{})
	var armed atomic.Bool
	var wg sync.WaitGroup
	var pass uint32
	var out tiOutcome
	var syncErr error
	var lateObs tircClosedObs
	_, err := FixturePairReadObservation(s, func(site uint32) {
		if site == targetSite && armed.Swap(false) {
			close(stalled)
			<-release
		}
	}, func() {
		defer wg.Wait()
		out = tircCallPublicationV1(s, o, 0, TreeImagePublicationV1{Tag: tag, Authority: auth, RecordLimit: limit, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
			pass++
			if pass != targetPass {
				return yield(rec)
			}
			if tag == 1 {
				if err := yield(rec); err != nil {
					return err
				}
			}
			armed.Store(true)
			done := make(chan struct{})
			wg.Go(func() {
				defer close(done)
				if tag == 1 {
					_, _, _ = r.Get(meta, []byte{2})
					return
				}
				_ = yield(rec)
			})
			select {
			case <-stalled:
				wg.Go(func() {
					defer close(release)
					lateObs, syncErr = tircObserveClosedAdmissionV1(&wg, r, yield, tag == 2)
				})
			case <-done:
				close(release)
				syncErr = fmt.Errorf("call returned before fixture site %d", targetSite)
				return syncErr
			}
			return nil
		}})
	})
	mustEnvironment(t, errors.Join(err, syncErr))
	if tag == 2 {
		treeNativeError(t, lateObs.getErr, operationGet, "InvalidInput", 22, "Reader is not active", nil)
	}
	treeNativeError(t, lateObs.yieldErr, operationUpdate, "InvalidInput", 22, "image yield is not active", nil)
	tircAssertCommittedV1(t, out.r)
}

type tircClosedObs struct{ getErr, yieldErr error }

func tircObserveClosedAdmissionV1(wg *sync.WaitGroup, r *Reader, yield func(TreeImageRecordV1) error, lateGet bool) (tircClosedObs, error) {
	if !waitReaderInactiveV1(r, time.After(500*time.Millisecond)) {
		return tircClosedObs{}, errors.New("Reader admission stayed active while native work was in flight")
	}
	var obs tircClosedObs
	var finished bool
	if lateGet {
		obs.getErr, finished = tircBoundedImageCallV1(wg, func() error {
			_, _, err := r.Get(TreeSchemaV1DBIs()[0], []byte{0})
			return err
		})
		if !finished {
			return tircClosedObs{}, errors.New("late Reader.Get blocked while a native write was in flight")
		}
	}
	obs.yieldErr, finished = tircBoundedImageCallV1(wg, func() error { return yield(TreeImageRecordV1{Kind: 0}) })
	if !finished {
		return obs, errors.New("late yield blocked while native work was in flight")
	}
	return obs, nil
}

func tircBoundedImageCallV1(wg *sync.WaitGroup, call func() error) (error, bool) {
	result := make(chan error, 1)
	wg.Go(func() { result <- call() })
	select {
	case err := <-result:
		return err, true
	case <-time.After(500 * time.Millisecond):
		return nil, false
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
					return tiYieldStream([]TreeImageRecordV1{counter, insert}, yield)
				}
				read := func() { _, _, getErr = r.Get(meta, readKey) }
				if !afterWrite {
					read()
					yieldErr = yield(counter)
					return nil
				}
				if overlapping {
					startRead = func() {
						done := make(chan struct{})
						readDone = done
						go func() {
							defer close(done)
							_, _, getErr = r.Get(meta, readKey)
							writesAtRead = writes.Load()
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
				if overlapping && !tircImageCallDoneV1(readDone, time.After(500*time.Millisecond)) {
					getTimedOut = true
					return errors.New("concurrent Reader.Get did not finish")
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
	scenario, inject := SelectedDamageGetEIO, run
	if key == 2 {
		scenario = SelectedDamageProbeOnly
		inject = func() {
			fault, faultErr = fixtureLargeFault(s, 30, 0, readKey, run)
		}
	}
	ev, err := FixtureSelectedDamage(s, o, scenario, 0, readKey, inject)
	if readDone != nil && !tircImageCallDoneV1(readDone, time.After(500*time.Millisecond)) {
		t.Fatal("concurrent Reader.Get did not exit after update")
	}
	if getTimedOut {
		t.Fatal("concurrent Reader.Get did not finish")
	}
	tircAssertTerminalNext(t, s, out.r.err)
	mustEnvironment(t, errors.Join(err, faultErr, obsErr))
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
	publication := tiFirstInstallPub(tiQualified(t, StorageProfilePrunedV1), stream, nil)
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
	mustEnvironment(t, errors.Join(err, obsErr))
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
		wantGets    int
	}{
		{"failed Reader precedes malformed record", malformed, false, 4},
		{"failed Reader precedes presence mismatch", mismatch, false, 4},
		{"latched refusal precedes later Reader failure", mismatch, true, 2},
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
			mustEnvironment(t, errors.Join(err, obsErr))
			treeNativeError(t, getErr, operationGet, EngineIO, 5, "error 5", nil)
			if replays != 1 || ev.gets != 2 || getsAtFailure != tc.wantGets || obs.Gets != uint64(tc.wantGets) || obs.Writes != 0 || ev.commits != 0 {
				t.Fatalf("preflight replays=%d authority gets=%d gets at failure=%d total gets=%d writes=%d commits=%d, want (1,2,%d,%d,0,0)", replays, ev.gets, getsAtFailure, obs.Gets, obs.Writes, ev.commits, tc.wantGets, tc.wantGets)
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
					s, _, o, _, auth = tircSeedRetryOldV1(t)
					recs = []treeImageRecordLaw{tircCounterRec(5, 6, false, make([]byte, 16))}
				} else {
					s, o, _, auth = tircSeedChunkFixture(t)
					recs = []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)}
				}
				mustEnvironment(t, FixtureSeedRawRow(s, 2, k16, make([]byte, 104)))
				var out tiOutcome
				var pulls SelectedDamageEvidence
				var probeErr error
				run := func() { out = tircRunPub(s, o, 0, tag, auth, 4, recs) }
				ev, err := FixtureCanonicalTipStep(s, 4, k16, nil, false, func() {
					if tag == 1 {
						pulls, probeErr = FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, run)
						return
					}
					run()
				})
				if tag == 1 {
					entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStagePrewrite)
					treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
				}
				mustEnvironment(t, errors.Join(err, probeErr))
				if tag == 1 && (pulls.OldPulls != [8]uint64{1: 2, 2: 1} || pulls.NodePulls != 0) {
					t.Fatalf("OLD prefix reads after rank 2 mismatch: %v nodes=%d", pulls.OldPulls, pulls.NodePulls)
				}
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
		s, _, o := tircSeedEntryV1(t, oldRetry)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 28, 0, []byte{2}, func() { out = tircRunPub(s, o, 0, 1, retryAuth, 1, recs) })
		mustEnvironment(t, err)
		tircAssertPrewriteErrV1(t, out.r, EngineIO, int(syscall.EIO))
		sOne, _, oOne, nextRetry, _ := tircSeedRetryV1(t)
		bigAuth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = bytes.Repeat([]byte{'b'}, 70*1024) }))
		mustEnvironment(t, tircRunPub(sOne, oOne, 0, 2, bigAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)}).r.err)
		smallAuth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("x") }))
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
		tircAssertCommittedV1(t, tircRunPub(sOne, oOne, LaneMaxBytes-need, 2, smallAuth, 2, []treeImageRecordLaw{tircCounterRec(5, 6, true, two16)}).r)
		s2, _, o2 := tircSeedEntryV1(t, oldRetry)
		_, err = FixtureSelectedDamage(s2, o2, SelectedDamageGetEIO, 0, tircCounterKey(5), func() { out = tircRunPub(s2, o2, 0, 1, retryAuth, 1, recs) })
		mustEnvironment(t, err)
		tircAssertPrewriteErrV1(t, out.r, EngineIO, int(syscall.EIO))
		s3, _, o3 := tircSeedEntryV1(t, oldRetry)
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
		mustEnvironment(t, errors.Join(sdErr, driftErr))
		if drift != 1 || sdEv.Faults != 1 {
			t.Fatalf("drift=%d faults=%d, want 1,1", drift, sdEv.Faults)
		}
		tircAssertTerminalStageV1(t, s, out.r, UpdateStagePrewrite, EngineIO, int(syscall.EIO))
	})
	t.Run("chunk checks rank 2 and rank 7 target emptiness", func(t *testing.T) {
		for _, tc := range []struct {
			rank       uint8
			gen        uint64
			klen, vlen int
		}{{2, 5, 16, 104}, {2, 6, 16, 104}, {7, 5, 40, 8}, {7, 6, 40, 8}, {2, 5, 16, 65600}, {2, 7, 16, 65600}} {
			t.Run(fmt.Sprintf("rank%d_gen%d_width%d", tc.rank, tc.gen, tc.vlen), func(t *testing.T) {
				sc, path, oc, nextRetry, retryAuth := tircSeedRetryV1(t)
				chunkAuth := tircEncode(t, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("nonempty-check") }))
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
				tircAssertReopenedV1(t, path, retryAuth, make([]byte, 16), nil)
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
				done := make(chan struct{})
				go func() {
					defer close(done)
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
				}()
				<-done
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
			if tc.mode == 16 {
				treeNativeError(t, ce.ReadbackCause, operationAbort, EngineIO, 5, "error 5", nil)
			} else if ce.ReadbackCause != nil {
				t.Fatalf("clean abort ReadbackCause = %v, want nil", ce.ReadbackCause)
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

// entryTerminalV1 must be the first Store operation after a consumed attempt.
func entryTerminalV1(t *testing.T, s *Store, o *OperationReservationOwner, out tiOutcome, truth CommitTruth, stage UpdateStage) {
	t.Helper()
	called := false
	next := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
		called = true
		return TreeImagePublicationV1{}, errors.New("unexpected planner")
	})
	out.r.tuple(t, truth, stage, -1)
	if err := tiReturnedAt(t, next, truth); called || err == nil || !sameError(err, out.r.err) {
		t.Fatalf("next IMAGE error %v, want retained %v", err, out.r.err)
	}
	out.wantCharged = true
	tiAccountKept(t, out)
	if reservationLive(o) != 0 {
		t.Fatal("entry hold retained")
	}
}

func entryRawV1(t *testing.T, s *Store, rank uint8, key, value []byte) {
	t.Helper()
	ok, err := FixtureRawRowEqual(s, rank, key, value)
	if !ok || err != nil {
		t.Fatalf("physical rank %d key %x: not equal to %x (%v)", rank, key, value, err)
	}
}

// Compare both the actual meta family and the same key at rank 2 on reopen.
func entryDurableRetryV1(t *testing.T, path string, id [32]byte, key, value, old, next []byte, newSide bool, g uint64) {
	t.Helper()
	r, err := OpenTreeV1(path, environmentConfig(), id)
	mustEnvironment(t, err)
	defer func() { mustEnvironment(t, r.Close()) }()
	entryRawV1(t, r, 0, key, value)
	entryRawV1(t, r, 2, key, nil)
	var counter []byte
	if newSide {
		old, counter = next, make([]byte, 16)
	}
	entryRawV1(t, r, 0, []byte{2}, old)
	for _, gen := range []uint64{g, g + 1} {
		entryRawV1(t, r, 0, tircCounterKey(gen), counter)
	}
}

func TestTreeImageEntryRetryDestinationV1(t *testing.T) {
	for _, phase := range []string{"old", "new"} {
		for _, armed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/armed=%t", phase, armed), func(t *testing.T) {
				s, path, o, _, auth := tircSeedRetryOldV1(t)
				id := s.databaseID
				key := tiMetaKey9(0x11, 5)
				binding := tiPreGenesisBinding(t, id, [32]byte{1}, [32]byte{2})
				var out tiOutcome
				run := func() {
					out = tircRunPub(s, o, 0, 1, auth, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, make([]byte, 16))})
				}
				mode, truth := uint32(7), CommitTruthOld
				if phase == "new" {
					mode, truth = 12, CommitTruthNew
				}
				var ev fixtureLargeEvidence
				var err error
				var drift uint32
				if armed {
					if phase == "new" {
						mode = 3
					}
					truth, drift = CommitTruthUnknown, 1
					ev, err = fixtureImageMetaFaultV1(s, mode, key, binding, run)
				} else {
					ev, err = fixtureLargeFault(s, mode, 0, key, run)
				}
				entryTerminalV1(t, s, o, out, truth, UpdateStageCommitMayHaveCrossed)
				mustEnvironment(t, err)
				tircAssertCrossingCommitV1(t, s, out.r, truth, nil)
				if ev.commits != 1 || ev.drift != drift {
					t.Fatalf("commits=%d drift=%d, want 1,%d", ev.commits, ev.drift, drift)
				}
				var want []byte
				if armed {
					want = binding
				}
				entryDurableRetryV1(t, path, id, key, want, tircEncode(t, tircRetryOld(5)), auth, phase == "new", 5)
				t.Logf("truth=%s stage=%d index=%d primary=ENOSPC commits=%d drift=%d meta bytes=%d rank2 absent", out.r.truth, out.r.stage, out.r.index, ev.commits, ev.drift, len(want))
			})
		}
	}
}

// entryPairV1 seeds independent retained trees, including their point and node
// rows. Neither active ID is a first-install ID or an allocation target.
type entryPairV1 struct {
	s         *Store
	path      string
	o         *OperationReservationOwner
	id        [32]byte
	old, next []byte
	active    [2]*treeRoleTreeV1
}

func newEntryPairV1(t *testing.T) entryPairV1 {
	t.Helper()
	return entryPairCountsV1(t, [2]int{2, 1})
}

// Negative fixture heights stand for PRE only; no unsigned sentinel enters storage.
func entryEndpointV1(height int64, hash byte) TreeEndpointV1 {
	if height < 0 {
		return TreeEndpointV1{}
	}
	h := uint64(height)
	ep := testTreeApplied(h, hash, 1)
	ep.CumulativeChainwork = thcWork(h + 1)
	if h == 0 {
		ep.BlockHash = [32]byte{2}
	}
	return ep
}

func entryPairCountsV1(t *testing.T, counts [2]int, keys ...[36]byte) entryPairV1 {
	t.Helper()
	return entrySeedPairV1(t, counts, [2]int64{15840, 5}, keys...)
}

func entrySeedPairV1(t *testing.T, counts [2]int, heights [2]int64, keys ...[36]byte) entryPairV1 {
	t.Helper()
	return entryBuildPairV1(t, func(i int, gen uint64) *treeRoleTreeV1 {
		if keys == nil {
			keys = [][36]byte{{1}, {2}}
		}

		ep := entryEndpointV1(heights[i], byte(6-i))
		if heights[i] == 0 && counts[i] == 1 {
			return entryGrowthTreeV1(t, gen, ep, 311)
		}
		if heights[i] < 0 {
			counts[i] = 0
		}
		return treeRoleBuildV1(t, gen, ep, keys[:counts[i]]...)
	})
}

func entryBuildPairV1(t *testing.T, build func(int, uint64) *treeRoleTreeV1) entryPairV1 {
	t.Helper()
	a := tircRetryOld(13)
	a.Authority.ActiveGenerationID, a.LagGenerationID = 7, 8
	s, path, o := prunedTreeSeed(t, a)
	f := entryPairV1{s: s, path: path, o: o, id: s.databaseID, old: tircEncode(t, a), next: tircEncode(t, tircRetryNext(a))}
	for i, gen := range []uint64{7, 8} {
		tr := build(i, gen)
		tr.binding.ChainID, tr.binding.GenesisHash = [32]byte{1}, [32]byte{2}
		treeRoleSeedAllV1(t, s, o, tr)
		f.active[i] = tr
	}
	treeNativeSeed(t, s, 0, tircCounterKey(19), tsCounterLiteral(31, 2))
	return f
}

func (f entryPairV1) run() tiOutcome {
	return tircRunPub(f.s, f.o, 0, 1, f.next, 1, []treeImageRecordLaw{tircCounterRec(13, 14, false, make([]byte, 16))})
}

func TestTreeImageEntryRetryWriterRangeV1(t *testing.T) {
	for _, mode := range []uint32{14, 13} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			var calls [2]uint32
			for i, gen := range []uint64{13, 14} {
				f := newEntryPairV1(t)
				var out tiOutcome
				ev, err := fixtureLargeFault(f.s, mode, 1, tircUTXOKey(gen, 1), func() {
					out = f.run()
					entryTerminalV1(t, f.s, f.o, out, CommitTruthOld, entryPhaseStageV1(mode))
					calls[i] = fixtureLargeNativeCalls()
				})
				mustEnvironment(t, err)
				diag := "OLD/write snapshot mismatch"
				if mode == 13 {
					diag = "final update image mismatch"
				}
				treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
				if ev.drift != 1 || ev.commits != 0 || ev.aborts != 1 {
					t.Fatal(ev)
				}
			}
			if calls[0] == 0 || calls[1] != calls[0]+1 {
				t.Fatalf("rank 1 generation 13/14 native calls = %v, want one extra prefix read for 14", calls)
			}
		})
	}
}

func TestTreeImageEntryRetryRetainedV1(t *testing.T) {
	for _, phase := range []uint32{14, 13, 7, 3} {
		for _, site := range []string{"identity", "counter-cur", "counter-lag", "counter-size-cur", "counter-size-lag", "binding-cur", "binding-lag", "absent-lag", "evidence-delete", "evidence-replace", "target-cur", "target-lag"} {
			t.Run(fmt.Sprintf("phase%d/%s", phase, site), func(t *testing.T) {
				f := newEntryPairV1(t)
				i := 0
				if strings.HasSuffix(site, "-lag") {
					i = 1
				}
				tr := f.active[i]
				id := f.id
				var key, before, after []byte
				switch {
				case strings.HasPrefix(site, "evidence-"):
					key, before = entryAssuranceV1(t, f, 3, "")
					if site == "evidence-replace" {
						after = bytes.Clone(before)
						after[len(after)-1] ^= 1
					}
				case site == "identity":
					key, before, after = []byte{3}, id[:], bytes.Repeat([]byte{9}, 32)
				case strings.HasPrefix(site, "counter"):
					key = tircCounterKey(tr.g)
					before = tsCounterLiteral(tr.counters.LogicalStateBytes, tr.counters.UTXOCount)
					other := f.active[1-i].counters
					after = tsCounterLiteral(other.LogicalStateBytes, other.UTXOCount)
					if strings.HasPrefix(site, "counter-size-") {
						after = tsCounterLiteral(tr.counters.LogicalStateBytes+1, tr.counters.UTXOCount)
					}
				case strings.HasPrefix(site, "binding"):
					key = tiMetaKey9(0x11, tr.g)
					before = thcEncodeBinding(t, tr.binding)
					changed := tr.binding
					changed.Endpoint = entryEndpointV1([2]int64{15841, 6}[i], 8)
					after = thcEncodeBinding(t, changed)
				case site == "absent-lag":
					key, before = tiMetaKey9(0x11, tr.g), thcEncodeBinding(t, tr.binding)
				default:
					key = tiMetaKey9(0x11, uint64(13+i))
					after = thcEncodeBinding(t, tr.binding)
				}
				if bytes.Equal(before, after) || (before != nil && after != nil && len(before) != len(after)) {
					t.Fatal("not a distinct equal-width replacement")
				}
				entryRawV1(t, f.s, 0, key, before)
				var out tiOutcome
				ev, err := fixtureImageMetaFaultV1(f.s, phase, key, after, func() { out = f.run() })
				entryDriftOutcomeV1(t, f.s, f.o, out, phase, ev, err)
				durable := after
				if phase == 13 {
					durable = before
				} else if site == "identity" {
					id = [32]byte(after)
				}
				entryDurableRetryV1(t, f.path, id, key, durable, f.old, f.next, phase == 3, 13)
			})
		}
	}
}

func TestTreeImageEntryRetryOriginalV1(t *testing.T) {
	for _, site := range []string{"identity", "target", "counter-absent", "counter-short", "counter-long", "binding-absent", "binding-short", "binding-long", "binding-encoding", "binding-db", "binding-chain", "binding-genesis", "leaf-many", "branch-one", "deep-branch", "work-low", "work-high", "relative-low", "relative-high", "empty-bad-digest", "nonzero-empty", "wrong-target-chain", "wrong-target-genesis"} {
		for i := range 2 {
			if (i == 0 && site == "relative-low") || (i == 1 && (site == "relative-high" || site == "identity" || strings.HasPrefix(site, "wrong-target"))) {
				continue
			}
			t.Run(fmt.Sprintf("%s/role%d", site, i), func(t *testing.T) {
				counts := [2]int{2, 1}
				switch site {
				case "leaf-many":
					counts[i] = 1
				case "branch-one", "deep-branch":
					counts[i] = 2
				case "empty-bad-digest":
					counts[i] = 0
				}
				heights := [2]int64{15840, 5}
				if strings.HasPrefix(site, "relative-") {
					heights[0] = 15846 // gcd(10080,H+1)=1: isolate relative work.
				}
				f := entrySeedPairV1(t, counts, heights, [36]byte{}, [36]byte{35: 1})
				tr := f.active[i]
				key := tiMetaKey9(0x11, tr.g)
				var value []byte
				cause := error(nil)
				invalid := strings.HasPrefix(site, "wrong-target")
				switch site {
				case "identity":
					key, value = []byte{3}, bytes.Repeat([]byte{8}, 32)
				case "target":
					key, value = tiMetaKey9(0x11, uint64(13+i)), thcEncodeBinding(t, tr.binding)
				case "leaf-many", "branch-one", "deep-branch":
					n := uint64(3 + i)
					if site == "branch-one" {
						n = 1
					}
					key, value = tircCounterKey(tr.g), tsCounterLiteral(56*n, n)
				case "empty-bad-digest":
					b := tr.binding
					b.RootDigest[0] ^= 1
					value = thcEncodeBinding(t, b)
				case "nonzero-empty":
					value = tiPreGenesisBinding(t, f.id, [32]byte{1}, [32]byte{2})
				case "work-low", "work-high", "relative-low", "relative-high":
					b := tr.binding
					w := &b.Endpoint.CumulativeChainwork
					switch site {
					case "work-low":
						*w = thcWork(b.Endpoint.Height)
					case "work-high":
						*w = thcWork(1)
						binary.BigEndian.PutUint64(w[:8], b.Endpoint.Height+1)
					case "relative-low":
						// LAG is 6 blocks of work 4807; CURRENT alone admits w0=1,w1=6.
						// Their difference is exactly one below the suffix minimum.
						*w = thcWork(4807 * (b.Endpoint.Height + 1))
						cur := f.active[0].binding
						cur.Endpoint.CumulativeChainwork = thcWork(10080 + 6*(cur.Endpoint.Height+1-10080))
						treeNativeSeed(t, f.s, 0, tiMetaKey9(0x11, f.active[0].g), thcEncodeBinding(t, cur))
					case "relative-high":
						*w = thcWork(7)
						binary.BigEndian.PutUint64(w[:8], b.Endpoint.Height-f.active[1].binding.Endpoint.Height)
					}
					value = thcEncodeBinding(t, b)
				case "binding-db", "binding-chain", "binding-genesis":
					b := tr.binding
					switch site {
					case "binding-db":
						b.DatabaseID[0]++
					case "binding-chain":
						b.ChainID[0]++
					default:
						b.GenesisHash[0]++
					}
					value = thcEncodeBinding(t, b)
				case "wrong-target-chain", "wrong-target-genesis":
					next, err := DecodeTreeAuthorityV1(f.next)
					mustEnvironment(t, err)
					if site == "wrong-target-chain" {
						next.Authority.Replay.Target.ChainID[0]++
					} else {
						next.Authority.Replay.Target.GenesisHash[0]++
					}
					f.next = tircEncode(t, next)
				default:
					cause = errSchema
					if strings.HasPrefix(site, "counter") {
						key = tircCounterKey(tr.g)
					}
					switch {
					case strings.HasSuffix(site, "short"):
						value = []byte{1}
					case strings.HasSuffix(site, "long"):
						value = make([]byte, 100000)
					case site == "binding-encoding":
						value = make([]byte, 133)
					}
				}
				if !invalid {
					if value == nil {
						mustEnvironment(t, FixtureStartupDeleteRow(f.s, 0, key))
					} else {
						treeNativeSeed(t, f.s, 0, key, value)
					}
				}
				var out tiOutcome
				ev, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageProbeOnly, 0, nil, func() { out = f.run() })
				if invalid {
					tiNextPlannerV1(t, f.s, f.o)
					tiInvalidBatch(t, out.r.err)
				} else {
					entryTerminalV1(t, f.s, f.o, out, CommitTruthOld, UpdateStagePrewrite)
					treeNativeIntegrity(t, out.r.err, operationUpdate, cause)
				}
				mustEnvironment(t, err)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				if ev.BeginWrite != 0 || ev.Commits != 0 || ev.OldAborts != 1 {
					t.Fatalf("unexpected preflight evidence %+v", ev)
				}
			})
		}
	}
}

func TestTreeImageEntryRetryCleanPairV1(t *testing.T) {
	f := entryPairCountsV1(t, [2]int{2, 1}, [36]byte{}, [36]byte{35: 1}) // A real depth-287 branch.
	out := f.run()
	tiNextPlannerV1(t, f.s, f.o)
	tircAssertCommittedV1(t, out.r)
	out.wantCharged = true
	tiAccountKept(t, out)
	for _, tr := range f.active {
		for _, row := range tr.rows {
			entryRawV1(t, f.s, row.DBI.Rank, row.Key, row.Literal)
		}
		for name, value := range tr.nodes {
			key, err := hex.DecodeString(name[2:])
			mustEnvironment(t, err)
			entryRawV1(t, f.s, 8, key, value)
		}
	}
	entryRawV1(t, f.s, 0, tircCounterKey(19), tsCounterLiteral(31, 2))
	entryRawV1(t, f.s, 0, []byte{2}, f.next)
	for _, gen := range []uint64{13, 14} {
		entryRawV1(t, f.s, 0, tircCounterKey(gen), make([]byte, 16))
		entryRawV1(t, f.s, 0, tiMetaKey9(0x11, gen), nil)
	}
}

func TestTreeImageEntryReaderNoGetV1(t *testing.T) {
	f := newEntryPairV1(t)
	foreign := [32]byte{9}
	treeNativeSeed(t, f.s, 0, []byte{3}, foreign[:])
	var viewErr error
	obs, err := FixturePairReadObservation(f.s, nil, func() {
		viewErr = f.s.View(func(r *Reader) error {
			_, present, err := r.ReadTreeAuthorityV1()
			if err != nil || !present {
				t.Fatalf("authority presence=%v err=%v", present, err)
			}
			for _, id := range [][32]byte{foreign, f.id, {}} {
				ok, err := r.MatchesTreeDatabaseIDV1(id)
				if err != nil || ok != (id == f.id) {
					t.Fatalf("identity %x: %v %v", id, ok, err)
				}
			}
			return nil
		})
	})
	mustEnvironment(t, errors.Join(viewErr, err))
	if obs.Gets != 1 {
		t.Fatalf("authority + comparisons: %d gets, want 1", obs.Gets)
	}
}

func TestTreeImageEntryReadErrorsV1(t *testing.T) {
	for _, key := range [][]byte{{3}, tircCounterKey(8), tiMetaKey9(0x11, 8), tiMetaKey9(0x11, 14), {0x12}} {
		for _, cross := range []bool{false, true} {
			t.Run(fmt.Sprintf("%x/cross=%t", key, cross), func(t *testing.T) {
				f := newEntryPairV1(t)
				selected := key
				if key[0] == 0x12 {
					selected, _ = entryAssuranceV1(t, f, 3, "")
				}
				var out tiOutcome
				scenario, truth := SelectedDamageGetEIO, CommitTruthOld
				if cross {
					scenario, truth = SelectedDamageCommitUnreadable, CommitTruthUnknown
				}
				ev, err := FixtureSelectedDamage(f.s, f.o, scenario, 0, selected, func() { out = f.run() })
				stage := UpdateStagePrewrite
				if cross {
					stage = UpdateStageCommitMayHaveCrossed
				}
				entryTerminalV1(t, f.s, f.o, out, truth, stage)
				mustEnvironment(t, err)
				if cross {
					tircAssertReadbackIOV1(t, f.s, out.r)
					var ce *CommitError
					if !errors.As(out.r.err, &ce) {
						t.Fatal(out.r.err)
					}
					treeNativeError(t, ce.Cause, operationUpdate, EngineCapacity, 28, expectedNativeDiagnostic(28), nil)
					if ev.Commits != 1 || ev.BeginRead != 1 || ev.Faults != 2 {
						t.Fatal(ev)
					}
				} else {
					out.r.tuple(t, truth, UpdateStagePrewrite, -1)
					treeNativeError(t, out.r.err, operationUpdate, EngineIO, 5, "error 5", nil)
					if ev.BeginWrite != 0 || ev.Commits != 0 || ev.Faults != 1 {
						t.Fatal(ev)
					}
				}
			})
		}
	}
}

func TestTreeImageEntryArmBoundsV1(t *testing.T) {
	s, _, _ := treeNativeStore(t)
	for _, tc := range []struct {
		mode       uint32
		key, value []byte
	}{{13, nil, nil}, {14, []byte{2}, nil}, {7, []byte{3}, make([]byte, 31)}, {3, tircCounterKey(0), nil}, {3, tircCounterKey(5), make([]byte, 17)}, {7, tiMetaKey9(0x11, 1), make([]byte, 132)}, {7, tiMetaKey9(0x11, 1), make([]byte, 329)}, {7, tiMetaKey9(0x12, 1), nil}, {12, []byte{3}, nil}} {
		if _, err := fixtureImageMetaFaultV1(s, tc.mode, tc.key, tc.value, func() { t.Fatal("invalid fixture armed") }); err == nil {
			t.Fatalf("admitted %d/%x/%d", tc.mode, tc.key, len(tc.value))
		}
	}
}

func entryDriftOutcomeV1(t *testing.T, s *Store, o *OperationReservationOwner, out tiOutcome, mode uint32, ev fixtureLargeEvidence, err error) {
	t.Helper()
	want := CommitTruthOld
	if mode == 3 || mode == 7 {
		want = CommitTruthUnknown
	}
	entryTerminalV1(t, s, o, out, want, entryPhaseStageV1(mode))
	mustEnvironment(t, err)
	var commits uint32
	if want == CommitTruthUnknown {
		commits = 1
		tircAssertCrossingCommitV1(t, s, out.r, want, nil)
	} else {
		stage, diag := UpdateStagePrewrite, "OLD/write snapshot mismatch"
		if mode == 13 {
			stage, diag = UpdateStageWriteStartedDefinitelyPrecommit, "final update image mismatch"
		}
		out.r.tuple(t, want, stage, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
	}
	if ev.drift != 1 || ev.commits != commits {
		t.Fatalf("drift=%d commits=%d want 1,%d", ev.drift, ev.commits, commits)
	}
}

func entryPhaseStageV1(mode uint32) UpdateStage {
	switch mode {
	case 14:
		return UpdateStagePrewrite
	case 13:
		return UpdateStageWriteStartedDefinitelyPrecommit
	default:
		return UpdateStageCommitMayHaveCrossed
	}
}

// Mask bits select imported CURRENT and/or LAG. Both references resolve to the
// same physical historical record, independent of this database and its roles.
func entryAssuranceV1(t *testing.T, f entryPairV1, mask int, defect string) (key, value []byte) {
	t.Helper()
	e := TreeEvidenceV1{OriginalDatabaseID: testTreeHash(0x21), OriginalCurrentID: 41, OriginalLagID: 42, Payload: []byte{0xc1, 0xc2, 0xc3}}
	return entryEvidenceV1(t, f, mask, defect, e)
}

func entryEvidenceV1(t *testing.T, f entryPairV1, mask int, defect string, e TreeEvidenceV1) (key, value []byte) {
	t.Helper()
	if strings.HasPrefix(defect, "medium") {
		e.Payload = make([]byte, 256<<10)
	}
	if defect == "large" {
		e.Payload = make([]byte, MaxMetadataBytes-53)
	}
	value, err := e.Encode()
	mustEnvironment(t, err)
	if defect == "frame" || defect == "medium-frame" {
		value[52]++
	} // Wrong payload length under its own exact digest.
	ref := TreeImportReferenceV1{OriginalDatabaseID: e.OriginalDatabaseID, OriginalCurrentID: e.OriginalCurrentID, OriginalLagID: e.OriginalLagID, OriginalRole: TreeOriginalCurrentV1, EvidenceID: sha3.Sum256(value)}
	key = append([]byte{0x12}, ref.EvidenceID[:]...)
	treeNativeSeed(t, f.s, 0, key, value)
	for i, tr := range f.active {
		if mask&(1<<i) == 0 {
			continue
		}
		r := ref
		if i == 1 {
			r.OriginalRole = TreeOriginalLagV1
		}
		if defect == "role-current" {
			r.OriginalRole = TreeOriginalLagV1
		}
		if defect == "role" {
			r.OriginalRole = TreeOriginalCurrentV1
		}
		if defect == "conflict-evidence" && i == 1 {
			e.Payload = []byte{0xdd}
			other, err := e.Encode()
			mustEnvironment(t, err)
			r.EvidenceID = sha3.Sum256(other)
			treeNativeSeed(t, f.s, 0, append([]byte{0x12}, r.EvidenceID[:]...), other)
		}
		if defect == "conflict" && i == 1 {
			r.OriginalCurrentID += 2
			r.OriginalLagID += 2
		}
		if defect == "origin" {
			r.OriginalDatabaseID[0]++
		}
		b := tr.binding
		b.Assurance = TreeAssuranceV1{Kind: TreeAssuranceImportedBaseV1, Import: &r}
		treeNativeSeed(t, f.s, 0, tiMetaKey9(0x11, tr.g), thcEncodeBinding(t, b))
	}
	return
}

// An earlier refusal can prevent the fixed EIO. The selected-damage
// EIO wrapper requires a reached fault.
func (f entryPairV1) fixedGetFaultV1(key []byte) (out tiOutcome, obs SelectedDamageEvidence, fault fixtureLargeEvidence, err error) {
	var probeErr error
	fault, err = fixtureLargeFault(f.s, 28, 0, key, func() {
		obs, probeErr = FixtureSelectedDamage(f.s, f.o, SelectedDamageProbeOnly, 0, nil, func() { out = f.run() })
	})
	return out, obs, fault, errors.Join(err, probeErr)
}

func TestTreeImageEntryAssuranceV1(t *testing.T) {
	for _, tc := range []struct {
		name string
		mask int
	}{{"FF", 0}, {"FC", 2}, {"CF", 1}, {"CC", 3}, {"absent", 3}, {"encoding", 1}, {"frame", 1}, {"oversize", 2}, {"hash", 2}, {"origin", 1}, {"conflict", 3}, {"conflict-evidence", 3}, {"role", 2}, {"role-current", 1}, {"role-current-target", 1}, {"io", 1}, {"unreferenced", 0}, {"pre-cur-full", 0}, {"pre-lag-full", 0}, {"pre-cur-import", 1}, {"pre-lag-import", 2}, {"role-target", 2}, {"conflict-target", 3}, {"proposal-target", 3}} {
		t.Run(tc.name, func(t *testing.T) {
			heights := [2]int64{15840, 5}
			if strings.HasPrefix(tc.name, "pre-cur") {
				heights = [2]int64{-1, -1}
			} else if strings.HasPrefix(tc.name, "pre-lag") {
				heights[1] = -1
			}
			f := entrySeedPairV1(t, [2]int{2, 1}, heights)
			defect := strings.TrimSuffix(tc.name, "-target")
			key, value := entryAssuranceV1(t, f, tc.mask, defect)
			if strings.HasSuffix(tc.name, "-target") {
				next, err := DecodeTreeAuthorityV1(f.next)
				mustEnvironment(t, err)
				next.Authority.Replay.Target.GenesisHash[31] ^= 1
				f.next = tircEncode(t, next)
			}
			scenario := SelectedDamageProbeOnly
			switch tc.name {
			case "absent":
				mustEnvironment(t, FixtureStartupDeleteRow(f.s, 0, key))
			case "oversize":
				treeNativeSeed(t, f.s, 0, key, make([]byte, MaxMetadataBytes+1))
			case "encoding":
				treeNativeSeed(t, f.s, 0, key, make([]byte, len(value)))
			case "hash":
				value[len(value)-1] ^= 1
				treeNativeSeed(t, f.s, 0, key, value)
			case "unreferenced":
				value[0] = 0xff
				treeNativeSeed(t, f.s, 0, key, value)
			case "io":
				scenario = SelectedDamageGetEIO
			}
			var out tiOutcome
			ev, err := FixtureSelectedDamage(f.s, f.o, scenario, 0, key, func() { out = f.run() })
			switch tc.name {
			case "proposal-target":
				tiNextPlannerV1(t, f.s, f.o)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				tiInvalidBatch(t, out.r.err)
				out.wantCharged = true
				tiAccountKept(t, out)
				if ev.BeginWrite != 0 || ev.Commits != 0 || ev.OldAborts != 1 {
					t.Fatal(ev)
				}
			case "FF", "FC", "CF", "CC", "unreferenced", "pre-cur-full", "pre-lag-full":
				tiNextPlannerV1(t, f.s, f.o)
				tircAssertCommittedV1(t, out.r)
				if ev.Commits != 1 || ev.BeginWrite != 1 || ev.Faults != 0 {
					t.Fatal(ev)
				}
				entryRawV1(t, f.s, 0, key, value)
			default:
				entryTerminalV1(t, f.s, f.o, out, CommitTruthOld, UpdateStagePrewrite)
				if tc.name == "io" {
					treeNativeError(t, out.r.err, operationUpdate, EngineIO, 5, "error 5", nil)
				} else {
					var cause error
					switch tc.name {
					case "encoding", "absent", "oversize", "hash", "frame":
						cause = errSchema
					}
					treeNativeIntegrity(t, out.r.err, operationUpdate, cause)
				}
				if ev.Commits != 0 || ev.BeginWrite != 0 || ev.OldAborts != 1 {
					t.Fatal(ev)
				}
			}
			// No evidence read on local damage. A clean pair with a wrong proposal checks both targets first.
			want := map[string]uint64{"proposal-target": 10, "role-target": 8, "role-current": 6, "role-current-target": 6, "conflict-target": 8, "pre-cur-import": 6, "pre-lag-import": 8}[tc.name]
			if want != 0 && (ev.OldGets[0] != want || ev.Faults != 0) {
				t.Fatalf("meta reads=%d want %d", ev.OldGets[0], want)
			}
			mustEnvironment(t, err)
		})
	}
}

// Use a later, deliberate descriptor refusal as the arithmetic acceptance oracle.
// This does not publish counters for an artificial multi-million-entry tree.
func entryNumericBoundaryV1(t *testing.T, f entryPairV1, key, value []byte, feasible bool) {
	t.Helper()
	if feasible {
		next, err := DecodeTreeAuthorityV1(f.next)
		mustEnvironment(t, err)
		next.Authority.Replay.Target.GenesisHash[0] ^= 1
		f.next = tircEncode(t, next)
	}
	treeNativeSeed(t, f.s, 0, key, value)
	var out tiOutcome
	ev, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageProbeOnly, 0, nil, func() { out = f.run() })
	if feasible {
		tiNextPlannerV1(t, f.s, f.o)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tiInvalidBatch(t, out.r.err)
		out.wantCharged = true
		tiAccountKept(t, out)
		entryRawV1(t, f.s, 0, key, value)
	} else {
		entryTerminalV1(t, f.s, f.o, out, CommitTruthOld, UpdateStagePrewrite)
		treeNativeIntegrity(t, out.r.err, operationUpdate, nil)
	}
	mustEnvironment(t, err)
	if ev.BeginWrite != 0 || ev.Commits != 0 || ev.OldAborts != 1 || reservationLive(f.o) != 0 {
		t.Fatal(ev)
	}
}

func TestTreeImageEntryEnvelopeV1(t *testing.T) {
	for i := range 2 {
		for _, size := range []uint64{0, 55, 56, 308, 309, 310, 311, 65593, 65594, 65595, 65596, 65597, ^uint64(0)} {
			t.Run(fmt.Sprintf("role%d/S%d", i, size), func(t *testing.T) {
				f := entryPairCountsV1(t, [2]int{1, 1})
				key := tircCounterKey(f.active[i].g)
				value := tsCounterLiteral(size, 1)
				entryNumericBoundaryV1(t, f, key, value, size == 56 || size == 308 || size == 311 || size == 65593 || size == 65596)
			})
		}
	}
}

func TestTreeImageEntryEvidenceFundingV1(t *testing.T) {
	// The two native spans dominate other preflight windows for this referenced row.
	for _, tc := range []struct {
		name  string
		mask  int
		short bool
	}{{"FF", 0, true}, {"FC", 2, false}, {"CF", 1, false}, {"shared", 3, false}, {"shared-crossed", 3, false}, {"short", 3, true}, {"medium-fit", 3, false}, {"medium-short", 3, true}, {"medium-frame-fit", 3, false}, {"medium-frame-short", 3, true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEntryPairV1(t)
			scale := "large"
			if strings.HasPrefix(tc.name, "medium-") {
				scale = "medium"
			}
			if strings.HasPrefix(tc.name, "medium-frame") {
				scale = "medium-frame"
			}
			key, value := entryAssuranceV1(t, f, tc.mask, scale)
			fixed, err := imageFixedBytesV1(uint64(len(f.next)))
			mustEnvironment(t, err)
			remaining := fixed + uint64(2*len(value))
			if tc.short {
				remaining--
			}
			if tc.mask == 0 {
				remaining = fixed + max(uint64(len(f.next)), 2*uint64(len(f.old)), imageRangeWindowBytesV1, uint64(656))
			}
			if tc.name == "shared-crossed" {
				entryCrossedFundingV1(t, f, key, value, LaneMaxBytes-remaining)
				return
			}
			var out tiOutcome
			ev, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageProbeOnly, 0, key, func() {
				out = tircRunPub(f.s, f.o, LaneMaxBytes-remaining, 1, f.next, 1, []treeImageRecordLaw{tircCounterRec(13, 14, false, make([]byte, 16))})
			})
			if tc.name == "medium-frame-fit" {
				entryTerminalV1(t, f.s, f.o, out, CommitTruthOld, UpdateStagePrewrite)
				treeNativeIntegrity(t, out.r.err, operationUpdate, errSchema)
				mustEnvironment(t, err)
				if ev.BeginWrite != 0 || ev.Commits != 0 || ev.OldAborts != 1 || ev.OldGets[0] != 11 {
					t.Fatal(ev)
				}
				return
			}
			tiNextPlannerV1(t, f.s, f.o)
			mustEnvironment(t, err)
			out.wantCharged = true
			tiAccountKept(t, out)
			if reservationLive(f.o) != 0 || ev.OldAborts != 1 {
				t.Fatal(ev)
			}
			if out.allocated >= uint64(len(value)-53) {
				t.Fatalf("payload-sized allocation: %d bytes", out.allocated)
			}
			if tc.short && tc.mask != 0 {
				tircAssertPrewriteErrV1(t, out.r, EngineCapacity, -30417)
				if ev.BeginWrite != 0 || ev.Commits != 0 {
					t.Fatal(ev)
				}
			} else {
				tircAssertCommittedV1(t, out.r)
				if ev.BeginWrite != 1 || ev.Commits != 1 {
					t.Fatal(ev)
				}
			}
			// Beyond the 27 F/F reads: one original resolution, then the OLD
			// operand at both writer comparisons. Shared C/C is paid once.
			wantReads := uint64(30)
			if tc.mask == 0 {
				wantReads = 27
			} else if tc.short {
				wantReads = 11
			}
			if ev.OldGets[0] != wantReads {
				t.Fatalf("OLD meta reads=%d, want %d", ev.OldGets[0], wantReads)
			}
			entryRawV1(t, f.s, 0, key, value)
		})
	}
}

func entryCrossedFundingV1(t *testing.T, f entryPairV1, key, value []byte, hold uint64) {
	t.Helper()
	pub := tircPublicationV1(1, f.next, 1, []treeImageRecordLaw{tircCounterRec(13, 14, false, make([]byte, 16))}, nil)
	replay := pub.Replay
	var live []uint64
	pub.Replay = func(r *Reader, yield func(TreeImageRecordV1) error) error {
		live = append(live, FixtureReservationLive(f.o))
		return replay(r, yield)
	}
	var out tiOutcome
	ev, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageCommitNew, 0, key, func() {
		out = tircCallPublicationV1(f.s, f.o, hold, pub)
	})
	entryTerminalV1(t, f.s, f.o, out, CommitTruthNew, UpdateStageCommitMayHaveCrossed)
	mustEnvironment(t, err)
	tircAssertCrossingCommitV1(t, f.s, out.r, CommitTruthNew, nil)
	if len(live) != 5 || !slices.Equal(live[1:], []uint64{LaneMaxBytes, LaneMaxBytes, LaneMaxBytes, LaneMaxBytes}) {
		t.Fatalf("reservation during replay = %v, want %d from writer through readback", live, LaneMaxBytes)
	}
	if ev.BeginWrite != 1 || ev.Commits != 1 || ev.BeginRead != 1 || ev.OldAborts != 1 || ev.OldGets[0] != 41 || ev.ReadGets != 14 {
		t.Fatal(ev)
	}
	if out.allocated >= uint64(len(value)-53) {
		t.Fatalf("payload-sized allocation: %d bytes", out.allocated)
	}
	entryDurableRetryV1(t, f.path, f.id, key, value, f.old, f.next, true, 13)
}

func entryRoleHeightV1(t *testing.T, i int, h int64, counts [2]int) entryPairV1 {
	heights := [2]int64{15840, -1}
	heights[i] = h
	return entrySeedPairV1(t, counts, heights)
}

func TestTreeImageEntryHeightV1(t *testing.T) {
	for i := range 2 {
		for _, site := range []string{"edge", "size", "count"} {
			t.Run(fmt.Sprintf("role%d/%s", i, site), func(t *testing.T) {
				f := entryRoleHeightV1(t, i, 9, [2]int{2, 2})
				// Isolate the gross envelope: imported history does not start from local zero.
				entryAssuranceV1(t, f, 1<<i, "")
				tr := f.active[i]
				size, count := uint64(865454300), uint64(15454540)
				switch site {
				case "size":
					size++
				case "count":
					count++
				}
				key := tircCounterKey(tr.g)
				v := tsCounterLiteral(size, count)
				entryNumericBoundaryV1(t, f, key, v, site == "edge")
			})
		}
	}
}

func TestTreeImageEntryGenesisEndpointV1(t *testing.T) {
	for i := range 2 {
		for _, bad := range []bool{false, true} {
			t.Run(fmt.Sprintf("role%d/bad=%t", i, bad), func(t *testing.T) {
				for _, height := range []int64{0, 1} {
					for _, n := range []int{0, 1} {
						counts := [2]int{1, 1}
						counts[i] = n
						f := entryRoleHeightV1(t, i, height, counts)
						tr := f.active[i]
						b := tr.binding
						b.Endpoint.BlockHash = b.GenesisHash
						if bad != (height > 0) {
							b.Endpoint.BlockHash[31] ^= 1
						}
						key := tiMetaKey9(0x11, tr.g)
						v := thcEncodeBinding(t, b)
						treeNativeSeed(t, f.s, 0, key, v)
						entryPairOutcomeV1(t, f, !bad)
						if !bad {
							entryRawV1(t, f.s, 0, key, v)
						}
					}
				}
			})
		}
	}
}

// The mixed crossing has neither shape before the last equality. The public
// result alone cannot distinguish skipping 0x12, so compare readback gets
// with an otherwise identical F/F control. The separate keyed EIO test checks
// the error from this read; neither fixture changes shared readback behavior.
func TestTreeImageEntryRetryMixedEvidenceV1(t *testing.T) {
	for _, mode := range []uint32{7, 3} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			var fullGets uint64
			for _, mask := range []int{0, 3} {
				f := newEntryPairV1(t)
				entryAssuranceV1(t, f, mask, "")
				key := tiMetaKey9(0x11, 13)
				value := thcEncodeBinding(t, f.active[0].binding)
				var out tiOutcome
				var obs SelectedDamageEvidence
				var probeErr error
				ev, err := fixtureImageMetaFaultV1(f.s, mode, key, value, func() {
					obs, probeErr = FixtureSelectedDamage(f.s, f.o, SelectedDamageProbeOnly, 0, nil, func() { out = f.run() })
				})
				entryTerminalV1(t, f.s, f.o, out, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed)
				mustEnvironment(t, errors.Join(err, probeErr))
				tircAssertCrossingCommitV1(t, f.s, out.r, CommitTruthUnknown, nil)
				if ev.drift != 1 || ev.commits != 1 || obs.Faults != 0 || obs.BeginRead != 1 {
					t.Fatal(ev, obs)
				}
				if mask == 0 {
					fullGets = obs.ReadGets
				} else if obs.ReadGets != fullGets+1 {
					t.Fatalf("mixed conditional readback gets=%d; full history=%d", obs.ReadGets, fullGets)
				}
				entryDurableRetryV1(t, f.path, f.id, key, value, f.old, f.next, mode == 3, 13)
			}
		})
	}
}

func TestTreeImageEntryCounterBeforeBindingV1(t *testing.T) {
	for _, tc := range []struct {
		site string
		role int
	}{{"counter", 0}, {"counter", 1}, {"pre-import", 0}, {"pre-import", 1}, {"conflict", 1}} {
		i := tc.role
		for _, bad := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/role%d/bad=%t", tc.site, i, bad), func(t *testing.T) {
				heights := [2]int64{15840, 5}
				if tc.site == "pre-import" {
					heights[i], heights[1] = -1, -1
				}
				f := entrySeedPairV1(t, [2]int{1, 1}, heights)
				g := f.active[i].g
				fault := tiMetaKey9(0x11, 13)
				if tc.site == "counter" {
					fault = tiMetaKey9(0x11, g)
				}
				if bad {
					switch tc.site {
					case "counter":
						treeNativeSeed(t, f.s, 0, tircCounterKey(g), tsCounterLiteral(55, 1))
					case "pre-import":
						entryAssuranceV1(t, f, 1<<i, "")
					case "conflict":
						entryAssuranceV1(t, f, 3, "conflict")
					}
				}
				entryExpectFixedFaultV1(t, f, fault, bad)
			})
		}
	}
}

// A clean earlier observation reaches the armed get; a completed defect must
// latch integrity before it. In both cases the next public operation comes first.
func entryExpectFixedFaultV1(t *testing.T, f entryPairV1, fault []byte, bad bool) {
	t.Helper()
	out, obs, ev, err := f.fixedGetFaultV1(fault)
	entryTerminalV1(t, f.s, f.o, out, CommitTruthOld, UpdateStagePrewrite)
	mustEnvironment(t, err)
	want := uint32(1)
	if bad {
		want = 0
		treeNativeIntegrity(t, out.r.err, operationUpdate, nil)
	} else {
		treeNativeError(t, out.r.err, operationUpdate, EngineIO, codeEIO, expectedNativeDiagnostic(codeEIO), nil)
	}
	if ev.gets != want || obs.BeginWrite != 0 || ev.commits != 0 || ev.aborts != 1 {
		t.Fatal(ev, obs)
	}
}

func TestTreeImageEntryPairLawV1(t *testing.T) {
	for _, tc := range []struct {
		h, p int64
		ok   bool
	}{{-1, -1, true}, {-1, 5, false}, {6, -1, true}, {6, 5, false}, {15119, -1, true}, {15119, 0, false}, {15120, 0, true}, {16559, -1, true}, {16560, -1, false}, {20160, 3599, false}, {20160, 3600, true}, {20160, 4320, true}, {20160, 5040, true}, {20160, 5041, false}} {
		t.Run(fmt.Sprintf("%d/%d", tc.h, tc.p), func(t *testing.T) {
			f := entrySeedPairV1(t, [2]int{2, 1}, [2]int64{tc.h, tc.p})
			entryPairOutcomeV1(t, f, tc.ok)
		})
	}
}

func entryPairOutcomeV1(t *testing.T, f entryPairV1, ok bool) {
	t.Helper()
	var out tiOutcome
	ev, err := FixtureSelectedDamage(f.s, f.o, SelectedDamageProbeOnly, 0, nil, func() { out = f.run() })
	var writes uint64
	if ok {
		tiNextPlannerV1(t, f.s, f.o)
		tircAssertCommittedV1(t, out.r)
		writes = 1
	} else {
		entryTerminalV1(t, f.s, f.o, out, CommitTruthOld, UpdateStagePrewrite)
		treeNativeIntegrity(t, out.r.err, operationUpdate, nil)
	}
	mustEnvironment(t, err)
	if ev.BeginWrite != writes || ev.Commits != writes || ev.OldAborts != 1 {
		t.Fatal(ev)
	}
}

func TestTreeImageEntryPairHashV1(t *testing.T) {
	for _, same := range []bool{false, true} {
		t.Run(fmt.Sprintf("same=%t", same), func(t *testing.T) {
			f := newEntryPairV1(t)
			if same {
				tr := f.active[1]
				b := tr.binding
				b.Endpoint.BlockHash = f.active[0].binding.Endpoint.BlockHash
				treeNativeSeed(t, f.s, 0, tiMetaKey9(0x11, tr.g), thcEncodeBinding(t, b))
			}
			entryPairOutcomeV1(t, f, !same)
		})
	}
}

func TestTreeImageEntryHistoricalIDsV1(t *testing.T) {
	const last = ^uint64(0)
	for role := range 2 {
		for _, local := range []bool{false, true} {
			for _, tc := range []struct {
				cur, lag uint64
				possible bool
			}{
				{1, 2, false},
				{2, 3, false},
				{3, 4, true},
				{11, 12, true},
				{12, 13, !local},
				{13, 14, !local},
				{41, 42, !local},
				{3, 12, false},
				{12, 4, false},
				{42, 41, false},
				{last - 2, last - 1, !local},
				{last - 1, last, false},
				{last, 1, false},
			} {
				t.Run(fmt.Sprintf("role%d/%d-%d/local=%t", role, tc.cur, tc.lag, local), func(t *testing.T) {
					f := newEntryPairV1(t)
					db := testTreeHash(0x21)
					if local {
						db = f.id
					}
					e := TreeEvidenceV1{OriginalDatabaseID: db, OriginalCurrentID: tc.cur, OriginalLagID: tc.lag, Payload: []byte{1, 2, 3}}
					entryEvidenceV1(t, f, 1<<role, "", e)
					entryPairOutcomeV1(t, f, tc.possible)
				})
			}
		}
	}
}

// A leaf contributes its complete 36-byte outpoint and encoded value.
// Seed the points, branch/leaf nodes, binding and counter for the public control.
func entryGrowthTreeV1(t *testing.T, gen uint64, ep TreeEndpointV1, total int) *treeRoleTreeV1 {
	t.Helper()
	tr := &treeRoleTreeV1{g: gen, rows: map[string]Mutation{}, nodes: map[string][]byte{}}
	var entries []testTreeEntry
	for remaining := total; remaining > 0; {
		// Use three-byte CompactSize lengths throughout this fixture.
		size := min(remaining, 65593)
		if size-58 < 253 {
			t.Fatalf("unexpected leaf width %d", size)
		}
		k := [36]byte{byte(len(entries) + 1)}
		v := tdFormed(tdFrame(1, 0, make([]byte, size-58)), ep.Height, 0)
		entries = append(entries, testTreeEntry{k: k, v: v})
		tr.setV1(1, tdUTXOKey(gen, [32]byte(k[:32]), 0), v)
		tr.counters.LogicalStateBytes += uint64(len(k) + len(v))
		remaining -= size
	}
	tr.counters.UTXOCount = uint64(len(entries))
	root := testTreeBuild(gen, entries, tr.nodes)
	tr.binding = testTreeOldBinding(&root, ep)
	tr.binding.DatabaseID = [32]byte{7}
	if tr.counters.LogicalStateBytes != uint64(total) || len(tr.nodes) != 2*len(entries)-1 {
		t.Fatal("inconsistent physical growth fixture")
	}
	return tr
}

func TestTreeImageEntryFullHistoryGrowthV1(t *testing.T) {
	for role := range 2 {
		for _, height := range []int64{0, 1} {
			for _, tc := range []struct {
				name     string
				extra    int
				imported bool
			}{{"equal", 0, false}, {"over", 1, false}, {"import-over", 1, true}} {
				t.Run(fmt.Sprintf("role%d/h%d/%s", role, height, tc.name), func(t *testing.T) {
					f := entryBuildPairV1(t, func(i int, g uint64) *treeRoleTreeV1 {
						if i == role {
							return entryGrowthTreeV1(t, g, entryEndpointV1(height, 9), int(height+1)*773120+tc.extra)
						}
						if i == 0 {
							return treeRoleBuildV1(t, g, entryEndpointV1(15840, 6), [36]byte{1})
						}
						return treeRoleBuildV1(t, g, TreeEndpointV1{})
					})
					if tc.imported {
						entryAssuranceV1(t, f, 1<<role, "")
					}
					entryPairOutcomeV1(t, f, tc.imported || tc.extra == 0)
				})
			}
		}
	}
}

// Arithmetic edge only. The keyed EIO is the acceptance oracle, not a
// claim that a tree with quadrillions of physical leaves was constructed.
func TestTreeImageEntryUniversalCounterV1(t *testing.T) {
	const maxN = uint64(1545454) << 32
	const maxS = uint64(86545430) << 32
	for i := range 2 {
		for _, tc := range []struct {
			name string
			s, n uint64
			bad  bool
		}{
			{"count-edge", 56 * maxN, maxN, false},
			{"count-over", 56 * (maxN + 1), maxN + 1, true},
			{"size-edge", maxS, maxN, false},
			{"size-over", maxS + 1, maxN, true},
		} {
			t.Run(fmt.Sprintf("role%d/%s", i, tc.name), func(t *testing.T) {
				f := newEntryPairV1(t)
				g := f.active[i].g
				treeNativeSeed(t, f.s, 0, tircCounterKey(g), tsCounterLiteral(tc.s, tc.n))
				entryExpectFixedFaultV1(t, f, tiMetaKey9(0x11, g), tc.bad)
			})
		}
	}
}

func TestTreeImageEntryLocalOriginBeforeReadV1(t *testing.T) {
	for role := range 2 {
		for _, tc := range []struct {
			name  string
			lagID uint64
			bad   bool
		}{{"reserved", 2, true}, {"first-target", 4, false}, {"future=false", 12, false}, {"future=true", 13, true}} {
			t.Run(fmt.Sprintf("role%d/%s", role, tc.name), func(t *testing.T) {
				f := newEntryPairV1(t)
				entryEvidenceV1(t, f, 1<<role, "", TreeEvidenceV1{OriginalDatabaseID: f.id, OriginalCurrentID: tc.lagID - 1, OriginalLagID: tc.lagID, Payload: []byte{1}})
				// The next actual row is the LAG counter after CURRENT, or a target binding after LAG.
				key := tircCounterKey(f.active[1].g)
				if role == 1 {
					key = tiMetaKey9(0x11, 13)
				}
				entryExpectFixedFaultV1(t, f, key, tc.bad)
			})
		}
	}
}

// Synthetic large counters are only arithmetic discriminators. On an admissible
// pair the next target get must fire; this does not publish an 11 GB tree.
func TestTreeImageEntrySuffixGrowthV1(t *testing.T) {
	const lagS = uint64(4096)
	for _, p := range []int64{719, 720} {
		limit := lagS + uint64(15840-p)*773120
		for _, tc := range []struct {
			name string
			curS uint64
			mask int
			bad  bool
		}{
			{"below", limit - 1, 0, false},
			{"edge", limit, 0, false},
			{"over", limit + 1, 0, true},
			{"equal", lagS, 0, false},
			{"decrease", lagS - 1, 0, false},
			{"cur-import", limit + 1, 1, false},
			{"lag-import", limit + 1, 2, false},
			{"both-import", limit + 1, 3, true},
			{"shared-edge", limit, 3, false},
			{"shared-equal", lagS, 3, false},
			{"shared-decrease", lagS - 1, 3, false},
		} {
			t.Run(fmt.Sprintf("p%d/%s", p, tc.name), func(t *testing.T) {
				f := entrySeedPairV1(t, [2]int{2, 2}, [2]int64{15840, p})
				for i, size := range [2]uint64{tc.curS, lagS} {
					treeNativeSeed(t, f.s, 0, tircCounterKey(f.active[i].g), tsCounterLiteral(size, (size+1023)/1024))
				}
				if tc.mask != 0 {
					entryAssuranceV1(t, f, tc.mask, "")
				}
				entryExpectFixedFaultV1(t, f, tiMetaKey9(0x11, 13), tc.bad)
			})
		}
	}
}

// A legal CURRENT companion for an arithmetic LAG control. In the first
// window LAG fixes its entire summand. Later passing fixtures have w0=1
// and small w1, and CURRENT includes the whole second window.
func entryWindowCompanionV1(h, p int64, lag [40]byte, bad bool) (w [40]byte) {
	total := big.NewInt(h + 1)
	if !bad {
		blocks := p + 1
		q := new(big.Int).SetBytes(lag[:])
		if blocks > 10080 {
			q.Sub(q, big.NewInt(10080))
			blocks -= 10080
		}
		q.Quo(q, big.NewInt(blocks))
		q.Sub(q, big.NewInt(1))
		total.Add(total, q.Mul(q, big.NewInt(10080)))
	}
	total.FillBytes(w[:])
	return
}

func TestTreeImageEntryFirstWorkWindowV1(t *testing.T) {
	wide := func(hi, lo uint64) [40]byte {
		w := thcWork(lo)
		binary.BigEndian.PutUint64(w[:8], hi)
		return w
	}
	// A=2^256. A-1 is three copies of floor(A/3); A+2 is divisible by
	// three but asks for the adjacent, unrealizable work quotient.
	var aMinusOne [40]byte
	for i := 8; i < len(aMinusOne); i++ {
		aMinusOne[i] = 0xff
	}
	threeHalves := wide(1, 0)
	threeHalves[8] = 0x80 // 3*(A/2): truncating the top limb loses divisibility.
	for role := range 2 {
		for _, tc := range []struct {
			name   string
			height int64
			work   [40]byte
			bad    bool
		}{
			{"even", 1, thcWork(2), false},
			{"odd", 1, thcWork(3), true},
			{"wide-exact", 2, aMinusOne, false},
			{"wide-hole", 2, wide(1, 2), true},
			{"wide-residue", 2, wide(1, 3), true},
			{"import-exact", 2, aMinusOne, false},
			{"import-hole", 2, wide(1, 2), true},
			{"import-residue", 2, wide(1, 3), true},
			{"multi-limb", 2, threeHalves, false},
			{"target-one", 2, wide(3, 0), false},
			{"adjacent-to-max", 0, aMinusOne, true},
			{"last-exact", 10079, thcWork(10080), false},
			{"last-residue", 10079, thcWork(10081), true},
			{"retarget", 10080, thcWork(10082), false},
			{"after", 10081, thcWork(10083), true},
			{"after-even", 10081, thcWork(10082), false},
			{"partial-gcd", 10101, thcWork(10124), false},
			{"partial-odd", 10101, thcWork(10125), true},
			{"second-end", 20159, thcWork(20160), false},
			{"second-end-over", 20159, thcWork(20161), true},
		} {
			t.Run(fmt.Sprintf("role%d/%s", role, tc.name), func(t *testing.T) {
				heights := [2]int64{tc.height, int64(ordinaryEnvelopeLag(uint64(tc.height))) - 1}
				if role == 1 {
					heights = [2]int64{15120 + 720*((tc.height+719)/720), tc.height}
				}
				f := entrySeedPairV1(t, [2]int{1, 1}, heights)
				setWork := func(i int, work [40]byte) {
					tr := f.active[i]
					b := tr.binding
					b.Endpoint.CumulativeChainwork = work
					tr.binding = b
					treeNativeSeed(t, f.s, 0, tiMetaKey9(0x11, tr.g), thcEncodeBinding(t, b))
				}
				setWork(role, tc.work)
				key := tircCounterKey(f.active[1].g)
				if role == 1 {
					setWork(0, entryWindowCompanionV1(heights[0], tc.height, tc.work, tc.bad))
					key = tiMetaKey9(0x11, 13)
				}
				if strings.HasPrefix(tc.name, "import-") {
					entryAssuranceV1(t, f, 1<<role, "")
				}
				entryExpectFixedFaultV1(t, f, key, tc.bad)
			})
		}
	}
}

func TestTreeImageEntryWindowModelV1(t *testing.T) {
	for _, tc := range []struct {
		name        string
		h, p        int64
		c, l        uint64
		single, bad bool
	}{
		{"min", 15120, 0, 15121, 1, true, false},
		{"min-plus-one", 15120, 0, 15122, 1, true, true},
		{"prefix", 15120, 0, 20162, 1, false, false},
		{"prefix-lag-only", 15120, 0, 20162, 2, false, true},
		{"prefix-new-min", 15120, 0, 25201, 2, false, false},
		{"residue", 15120, 0, 35281, 3, false, false},
		{"residue-miss", 15120, 0, 35281, 2, false, true},
		{"intermediate", 30240, 15120, 40321, 20162, false, false},
		{"intermediate-miss", 30240, 15120, 35282, 20162, false, true},
		// n=26700,l=11040: excesses divisible by W. The shared cut and
		// trailing progressions change the quotient by 19 and 109. With no
		// whole window between them, 19 is reachable but 1 is not.
		{"bridge-step", 26699, 11039, 26700 + 1019*10080, 11040 + 1000*10080, false, false},
		{"bridge-hole", 26699, 11039, 26700 + 1001*10080, 11040 + 1000*10080, false, true},
		// Exactly W blocks in LAG: only the aligned suffix may pay the
		// excess. Its first partial-window increment is 5767, not one.
		{"aligned", 25926, 10079, 25927 + 10080*10080 + 5767, 10080 * 10081, false, false},
		{"aligned-hole", 25926, 10079, 25927 + 10080*10080 + 1, 10080 * 10081, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seed := func() entryPairV1 {
				f := entrySeedPairV1(t, [2]int{1, 1}, [2]int64{tc.h, tc.p})
				for i, v := range [2]uint64{tc.c, tc.l} {
					tr := f.active[i]
					b := tr.binding
					b.Endpoint.CumulativeChainwork = thcWork(v)
					treeNativeSeed(t, f.s, 0, tiMetaKey9(0x11, tr.g), thcEncodeBinding(t, b))
				}
				return f
			}
			t.Run("later-EIO", func(t *testing.T) {
				key := tiMetaKey9(0x11, 13)
				if tc.single {
					key = tircCounterKey(8)
				}
				entryExpectFixedFaultV1(t, seed(), key, tc.bad)
			})
			t.Run("no-fault", func(t *testing.T) { entryPairOutcomeV1(t, seed(), !tc.bad) })
			if tc.name == "prefix-lag-only" {
				t.Run("before-lag", func(t *testing.T) { entryExpectFixedFaultV1(t, seed(), tiMetaKey9(0x11, 8), false) })
			}
		})
	}
}

func TestTreeImageEntryWindowWidePairV1(t *testing.T) {
	// A=2^256. Near the upper edge the full-width deficit must itself be a
	// weighted sum. For the remaining cases both stored totals pass alone;
	// a first-window LAG of 3A uses work A for the 10080 initial blocks.
	a := new(big.Int).Lsh(big.NewInt(1), 256)
	for _, tc := range []struct {
		name                       string
		h, p, cHalf, lHalf, offset int64
		single, bad                bool
	}{
		{"upper", 15120, 0, 2 * 15121, 2, 0, true, false},
		{"upper-minus-one", 15120, 0, 2 * 15121, 2, -1, true, true},
		{"half", 15840, 2, 15841, 3, 0, false, false},
		{"half-lag-only", 15840, 2, 15841, 6, 0, false, true},
		{"whole-first-spent", 15840, 2, 20160, 6, 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := entrySeedPairV1(t, [2]int{1, 1}, [2]int64{tc.h, tc.p})
			for i, v := range [2]int64{tc.cHalf, tc.lHalf} {
				tr := f.active[i]
				b := tr.binding
				value := new(big.Int).Mul(a, big.NewInt(v))
				value.Rsh(value, 1)
				if i == 0 {
					value.Add(value, big.NewInt(tc.offset))
				}
				value.FillBytes(b.Endpoint.CumulativeChainwork[:])
				treeNativeSeed(t, f.s, 0, tiMetaKey9(0x11, tr.g), thcEncodeBinding(t, b))
			}
			key := tiMetaKey9(0x11, 13)
			if tc.single {
				key = tircCounterKey(8)
			}
			entryExpectFixedFaultV1(t, f, key, tc.bad)
		})
	}
}

func TestTreeImageEntryLateSourceV1(t *testing.T) {
	for _, mode := range []uint32{14, 13, 7, 3} {
		for _, site := range []string{"catalog-io", "headers", "meta-count", "extra-name", "evidence-io", "identity", "lag-binding"} {
			t.Run(fmt.Sprintf("%d/%s", mode, site), func(t *testing.T) {
				var s, arm, tip *Store
				var o *OperationReservationOwner
				var key, value, evidence []byte
				var pub TreeImagePublicationV1
				var wantOldGets uint64
				switch site {
				case "catalog-io", "headers", "meta-count", "extra-name":
					f := tiPrunedInstallV1(t)
					s, o, pub = f.store, f.owner, f.pub
					arm = tiCatalogArmV1(t, s)
					evidence = []byte(TreeSchemaV1DBIs()[8].Name)
					tip = &Store{env: s.env, dbis: s.dbis}
					switch site {
					case "meta-count":
						key, value = tiMetaKey9(0x10, 9), make([]byte, 16)
					case "headers":
						tip.dbis[2] = s.dbis[3]
						h := [32]byte{0x93}
						key, value = h[:], []byte{0x7f}
					case "extra-name":
						tip.dbis[2] = arm.dbis[0]
						key, value = []byte("unowned-catalog-row"), []byte{0x7f}
					}
				default:
					f := newEntryPairV1(t)
					s, o = f.s, f.o
					arm, tip = s, s
					evidence, _ = entryAssuranceV1(t, f, 3, "")
					pub = tircPublicationV1(1, f.next, 1, []treeImageRecordLaw{tircCounterRec(13, 14, false, make([]byte, 16))}, nil)
					comparisons := uint64(8)
					switch site {
					case "identity":
						key, value = []byte{3}, bytes.Repeat([]byte{9}, 32)
						comparisons = 1
					case "lag-binding":
						key, value = tiMetaKey9(0x11, 8), thcEncodeBinding(t, f.active[0].binding)
						comparisons = 6
					}
					// Preflight reads 11 rows. The initial writer check and readback
					// also compare two streamed counters and the authority against OLD.
					switch mode {
					case 14:
						wantOldGets = 11 + 3 + comparisons
					case 13:
						wantOldGets = 11 + 3 + 8 + comparisons
					default:
						wantOldGets = 11 + 3 + 8 + 8 + 3 + 8
					}
				}
				var out tiOutcome
				var obs SelectedDamageEvidence
				var probeErr error
				var ev fixtureLargeEvidence
				_, err := fixtureTipCursor(tip, 1, 999, 0, 0, func() {
					if site == "headers" || site == "extra-name" {
						mustEnvironment(t, fixtureTipDrift(key, value, true))
					} else if key != nil {
						mustEnvironment(t, fixtureImageMetaArmV1(s, key, value))
					}
					var lateErr error
					ev, lateErr = fixtureImageLateV1(arm, mode, evidence, func() {
						obs, probeErr = FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() { out = tircCallPublicationV1(s, o, 0, pub) })
					})
					mustEnvironment(t, lateErr)
				})
				truth, stage := CommitTruthOld, entryPhaseStageV1(mode)
				cross := mode == 3 || mode == 7
				if cross {
					truth = CommitTruthUnknown
				}
				entryTerminalV1(t, s, o, out, truth, stage)
				mustEnvironment(t, errors.Join(err, probeErr))
				drift := uint32(0)
				if key != nil {
					drift = 1
				}
				gets, commits := uint32(1), uint32(0)
				if cross {
					commits = 1
					ce := thcAssertCommitUnknown(t, out.r, true)
					treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, codeEIO, expectedNativeDiagnostic(codeEIO), nil)
					treeNativeError(t, ce.Cause, operationUpdate, EngineCapacity, 28, expectedNativeDiagnostic(28), nil)
				} else if drift == 1 {
					gets = 0
					diag := "OLD/write snapshot mismatch"
					if mode == 13 {
						diag = "final update image mismatch"
					}
					treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
				} else {
					treeNativeError(t, out.r.err, operationUpdate, EngineIO, codeEIO, expectedNativeDiagnostic(codeEIO), nil)
				}
				if ev.gets != gets || ev.commits != commits || ev.drift != drift || obs.BeginWrite != 1 || obs.BeginRead != uint64(commits) || ev.aborts != 1 {
					t.Fatalf("actual %+v write/read=%d/%d, want get/commit/drift=%d/%d/%d", ev, obs.BeginWrite, obs.BeginRead, gets, commits, drift)
				}
				if wantOldGets != 0 && obs.OldGets[0] != wantOldGets {
					t.Fatalf("OLD meta reads=%d, want %d", obs.OldGets[0], wantOldGets)
				}
			})
		}
	}
}
