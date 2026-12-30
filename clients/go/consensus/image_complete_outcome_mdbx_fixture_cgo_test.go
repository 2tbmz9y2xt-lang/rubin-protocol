//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

func outcomeExpectCommit(truth mdbx.CommitTruth, code int, op string) func(testing.TB, error) {
	return func(t testing.TB, got error) {
		t.Helper()
		ce, ok := any(got).(*mdbx.CommitError)
		logicalMDBXAssert(t, allImageChecks(ok, ce != nil), "expected commit error: got=%#v", got)
		logicalMDBXAssert(t, ce.Truth == truth, "commit truth mismatch: got=%v want=%v", ce.Truth, truth)
		e, ok := any(ce.Cause).(*mdbx.EngineError)
		logicalMDBXAssert(t, allImageChecks(ok, e != nil), "expected commit engine cause: got=%#v", ce.Cause)
		logicalMDBXAssert(t, allImageChecks(e.Code == code, e.Operation == op), "commit cause mismatch: got=(%s,%d) want=(%s,%d)", e.Operation, e.Code, op, code)
	}
}

func reopenOutcomeWorld(t *testing.T, w *historyTestWorld) *historyTestWorld {
	t.Helper()
	reopened := *w
	var err error
	reopened.store, err = mdbx.OpenTreeV1(w.dir, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "reopen store: %v", err)
	t.Cleanup(func() { _ = reopened.store.Close() })
	return &reopened
}

func assertOutcomeCorruptAuthorityReopen(t *testing.T, w *historyTestWorld) {
	t.Helper()
	opened, err := mdbx.OpenTreeV1(w.dir, w.cfg, w.dbID)
	if opened != nil {
		if closeErr := opened.Close(); closeErr != nil {
			t.Errorf("close unexpected reopened store: %v", closeErr)
		}
	}
	eng, ok := any(err).(*mdbx.EngineError)
	logicalMDBXAssert(t, allImageChecks(opened == nil, ok, eng != nil), "reopen malformed authority: opened=%v err=%#v", opened, err)
	logicalMDBXAssert(t, allImageChecks(eng.Class == mdbx.EngineIntegrity, eng.Operation == "open", eng.Code == -30796, eng.Diagnostic == "invalid tree native representation", eng.Cause != nil, !eng.ReopenRequired), "reopen malformed authority engine error: %#v", eng)
}

func assertOutcomeReopenedOld(t *testing.T, w *historyTestWorld, old completeOld) {
	t.Helper()
	got := readCompleteOld(t, reopenOutcomeWorld(t, w))
	logicalMDBXAssert(t, got == old, "reopened preimage differs: rows=%v want=%v", got.rows, old.rows)
}

func armOutcomeProbeAndPair(t *testing.T, r *completeRun) (*mdbx.SelectedDamageEvidence, *mdbx.PairReadObservation) {
	t.Helper()
	var ev mdbx.SelectedDamageEvidence
	var obs mdbx.PairReadObservation
	r.arm = func(run func()) {
		var sdErr, pairErr error
		ev, sdErr = mdbx.FixtureSelectedDamage(r.w.store, r.w.owner, mdbx.SelectedDamageProbeOnly, 0, nil, func() {
			obs, pairErr = mdbx.FixturePairReadObservation(r.w.store, nil, run)
		})
		logicalMDBXAssert(t, allImageChecks(sdErr == nil, pairErr == nil), "fixture arming failed: sd=%v pair=%v", sdErr, pairErr)
	}
	return &ev, &obs
}

// TestImageCompleteOutcomeSourceErrors verifies source-origin classification across passes 1 through 5 and the native write-snapshot drift.
func TestImageCompleteOutcomeSourceErrors(t *testing.T) {
	stored := completeBase720.world(t, 0xe6).keep(t)
	for pass := 1; pass <= 5; pass++ {
		t.Run(fmt.Sprintf("source_integrity_pass_%d", pass), func(t *testing.T) {
			testOutcomeSourceErrorPass(t, stored, pass, &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30793})
		})
	}
	read := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "get", Code: 5}
	t.Run("source_abort_form_pass_2", func(t *testing.T) {
		testOutcomeSourceErrorPass(t, stored, 2, &mdbx.EngineError{Class: mdbx.EngineLocalInvariant, Operation: "abort", Code: -30416, Cause: read})
	})
	t.Run("source_joined_pass_2", func(t *testing.T) {
		testOutcomeSourceErrorPass(t, stored, 2, errors.Join(read, errors.New("second part")))
	})
	t.Run("source_nan_with_parts_pass_2", func(t *testing.T) {
		testOutcomeSourceErrorPass(t, stored, 2, outcomeNumberErr{math.NaN(), []error{&mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30793}, read}})
	})
	t.Run("source_nan_without_parts_pass_3", func(t *testing.T) {
		testOutcomeSourceErrorPass(t, stored, 3, outcomeNumberErr{number: math.NaN()})
	})
	t.Run("write_snapshot_drift", func(t *testing.T) { testOutcomeWriteSnapshotDrift(t, stored) })
}

func testOutcomeSourceErrorPass(t *testing.T, stored *historyStored, targetPass int, srcErr error) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	old := r.begin(t)
	var counts *mdbx.SelectedDamageEvidence
	if targetPass == 5 {
		counts = r.selected(t, mdbx.SelectedDamageCommitNew, 0, []byte{2})
	} else {
		counts = r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
	}
	reachedPass, lookups := 0, 0
	use := outcomeWrapReplayPass(func(pass int) {
		reachedPass = pass
		if pass == targetPass {
			r.lookup = func() error {
				lookups++
				return srcErr
			}
		}
	}, nil)
	binding := outcomeBindingForWorld(w, fmt.Sprintf("src-pass-%d", targetPass), "owner-src", "scope-src", r.incarnation)
	got, view := runImageCompleteOutcome(t, r, binding, use, nil)
	logicalMDBXAssert(t, allImageChecks(reachedPass == targetPass, lookups == 1, sameOutcomeErr(view.firstErr, srcErr)), "pass %d trigger mismatch: reached=%d lookups=%d recorded=%v", targetPass, reachedPass, lookups, view.firstErr)
	assertOutcomeSourcePassOutcome(t, binding, targetPass, srcErr, got, *counts)
	assertOutcomeNextNativeCall(t, w, binding, got)
	assertOutcomeSourcePassPostimage(t, w, r, old, targetPass)
	assertHistoryLive(t, w.owner, 0)
}

func assertOutcomeSourcePassOutcome(t *testing.T, binding imageCompleteOutcomeBinding, pass int, srcErr error, got ImageCompleteOutcomeV1, counts mdbx.SelectedDamageEvidence) {
	t.Helper()
	switch pass {
	case 1:
		logicalMDBXAssert(t, allImageChecks(got.Category == testOutcomeRecoveryArtifact, got.LogicalTruth == testOutcomeTruthOld), "pass 1 category/truth mismatch: (%q,%q)", got.Category, got.LogicalTruth)
		want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, testOutcomeRecoveryArtifact, true)
		want.checkNative, want.checkPrimary = outcomeExpectSameErr(srcErr), outcomeExpectSameErr(srcErr)
		assertImageCompleteOutcome(t, got, want)
	case 2:
		logicalMDBXAssert(t, allImageChecks(got.Stage == mdbx.UpdateStagePrewrite, got.Category == testOutcomeRecoveryArtifact, got.LogicalTruth == testOutcomeTruthOld), "pass 2 stage/result mismatch: (%v,%q,%q)", got.Stage, got.Category, got.LogicalTruth)
		logicalMDBXAssert(t, !got.StoreUsable, "pass 2 store usability = %t, want false", got.StoreUsable)
		want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, testOutcomeRecoveryArtifact, false)
		want.checkNative, want.checkPrimary = outcomeExpectSameErr(srcErr), outcomeExpectSameErr(srcErr)
		assertImageCompleteOutcome(t, got, want)
	case 3, 4:
		want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, testOutcomePrecommit, false)
		want.checkNative, want.checkPrimary = outcomeExpectSameErr(srcErr), outcomeExpectSameErr(srcErr)
		assertImageCompleteOutcome(t, got, want)
	case 5:
		logicalMDBXAssert(t, allImageChecks(counts.Commits == 1, counts.BeginRead == 1), "pass 5 counts = %+v", counts)
		want := outcomeBuildExpect(binding, mdbx.CommitTruthUnknown, mdbx.UpdateStageCommitMayHaveCrossed, testOutcomePersistUnknown, false)
		want.checkNative = outcomeExpectCommit(mdbx.CommitTruthUnknown, 28, "update")
		want.checkPrimary = outcomeExpectEngine(mdbx.EngineCapacity, "update", 28)
		want.checkReadback = outcomeExpectSameErr(srcErr)
		assertImageCompleteOutcome(t, got, want)
	}
}

func assertOutcomeSourcePassPostimage(t *testing.T, w *historyTestWorld, r *completeRun, old completeOld, pass int) {
	t.Helper()
	switch pass {
	case 1:
		logicalMDBXAssert(t, readCompleteOld(t, w) == old, "pass 1 modified preimage")
	case 2, 3, 4:
		assertOutcomeReopenedOld(t, w, old)
	case 5:
		assertOutcomeCommittedRows(t, reopenOutcomeWorld(t, w), r, old)
	}
}

func testOutcomeWriteSnapshotDrift(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	r.begin(t)
	var drifts uint32
	var obs mdbx.PairReadObservation
	var pairErr error
	r.arm = func(run func()) {
		var err error
		drifts, err = mdbx.FixtureWriteSnapshotDrift(w.store, 0, []byte{2}, func() {
			obs, pairErr = mdbx.FixturePairReadObservation(w.store, func(uint32) {}, run)
		})
		logicalMDBXAssert(t, allImageChecks(err == nil, pairErr == nil), "write snapshot drift setup: drift=%v pair=%v", err, pairErr)
	}
	binding := outcomeBindingForWorld(w, "drift", "owner-drift", "scope-drift", r.incarnation)
	got, view := runImageCompleteOutcome(t, r, binding, nil, nil)
	logicalMDBXAssert(t, allImageChecks(drifts == 1, pairErr == nil, obs.Writes == 0, view.firstErr == nil), "drift=%d writes=%d pairErr=%v recorded=%v", drifts, obs.Writes, pairErr, view.firstErr)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, testOutcomeStalePlan, false)
	want.checkPrimary = func(t testing.TB, e error) {
		eng, ok := any(e).(*mdbx.EngineError)
		logicalMDBXAssert(t, allImageChecks(ok, eng != nil, eng != nil && eng.Class == mdbx.EngineStateMismatch, eng != nil && eng.Diagnostic == replayTreeSnapshotMismatch), "drift error mismatch: %#v", e)
	}
	want.checkNative = want.checkPrimary
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	assertOutcomeCorruptAuthorityReopen(t, w)
}

// TestImageCompleteOutcomeStageAndCause verifies guard revocation, changed protected header, source context errors, pass-5 readback stops, exact yield-indexed cancellations and abort-EIO preservation.
func TestImageCompleteOutcomeStageAndCause(t *testing.T) {
	stored := completeBase720.world(t, 0xe7).keep(t)
	t.Run("pass3_revoked_valid_header", func(t *testing.T) { testOutcomePass3GuardRevoked(t, stored, nil) })
	t.Run("pass3_revoked_unexpected_eof", func(t *testing.T) { testOutcomePass3GuardRevoked(t, stored, io.ErrUnexpectedEOF) })
	for _, pass := range []int{1, 3} {
		t.Run(fmt.Sprintf("changed_protected_header_pass_%d", pass), func(t *testing.T) { testOutcomeChangedProtectedHeader(t, stored, pass) })
	}
	for pass := 1; pass <= 4; pass++ {
		t.Run(fmt.Sprintf("source_context_pass_%d", pass), func(t *testing.T) { testOutcomeSourceContextPass(t, stored, pass) })
	}
	t.Run("yield_cancel_positions", func(t *testing.T) { testOutcomeYieldCancelPositions(t, stored) })
	t.Run("pass5_cancel_ignored", func(t *testing.T) { testOutcomePass5CancelIgnored(t, stored) })
	t.Run("pass5_source_context_unknown", func(t *testing.T) {
		testOutcomePass5ReadbackStop(t, stored, "pass5-src-ctx", fmt.Errorf("source context stop: %w", context.Canceled))
	})
	t.Run("pass5_guard_refusal_unknown", func(t *testing.T) { testOutcomePass5ReadbackStop(t, stored, "pass5-guard", nil) })
	t.Run("planner_cancel_with_abort_eio", func(t *testing.T) { testOutcomePlannerCancelAbortEIO(t, stored) })
	t.Run("authority_get_with_abort_eio", func(t *testing.T) { testOutcomeAuthorityGetAbortEIO(t, stored) })
	for _, abort := range []bool{false, true} {
		t.Run(fmt.Sprintf("recorded_read_failure_abort_eio_%t", abort), func(t *testing.T) { testOutcomeRecordedReadFailure(t, stored, abort) })
	}
}

// testOutcomeRecordedReadFailure refuses with the cause of a wrong target after the planner read a row of a wrong width.
func testOutcomeRecordedReadFailure(t *testing.T, stored *historyStored, abort bool) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	old := r.begin(t)
	key, keyErr := mdbx.CanonicalOwnerKey(w.generation(ImageSeedRoleCurrentV1), w.facts[0].Hash)
	logicalMDBXAssert(t, keyErr == nil, "owner key: %v", keyErr)
	seedHistoryRow(t, w, 7, key, make([]byte, 7))
	scenario, faults, cleanup := mdbx.SelectedDamageProbeOnly, uint64(0), outcomeExpectNilErr
	if abort {
		scenario, faults, cleanup = mdbx.SelectedDamageAbortEIO, 1, outcomeExpectEngine(mdbx.EngineIO, "abort", 5)
	}
	counts := r.selected(t, scenario, 0, nil)
	var cause, readErr error
	refused := false
	binding := outcomeBindingForWorld(w, "recorded-read", "owner-rr", "scope-rr", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, nil, func(reader *mdbx.Reader, _ *mdbx.OperationAccount, _ *imageCompleteSourceView) imageCompleteDecision {
		_, _, readErr = reader.Get(mdbx.TreeSchemaV1DBIs()[7], key)
		var decision imageCompleteDecision
		decision, refused = refuseImageCompleteTarget(imageCompleteTargetResult{verdict: imageCompleteTargetWrong}, nil, r.incarnation)
		cause = decision.cause
		return decision
	})
	logicalMDBXAssert(t, allImageChecks(refused, readErr != nil, counts.Faults == faults, counts.OldAborts == 1), "refused=%t, read failure %v, counts %+v", refused, readErr, *counts)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, testOutcomeStoreIntegrity, false)
	want.checkNative = func(t testing.TB, e error) {
		leaves := outcomeLeaves(e)
		logicalMDBXAssert(t, allImageChecks(len(leaves) == 2+int(faults), any(leaves[0]) == any(cause)), "native error does not start with the refusal: %v", e)
		logicalMDBXAssert(t, any(leaves[1]) == any(readErr), "native error lost the read failure: %v", e)
	}
	want.checkPrimary, want.checkCleanup = outcomeExpectSameErr(cause), cleanup
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	reopened := reopenOutcomeWorld(t, w)
	same, err := mdbx.FixtureRawRowEqual(reopened.store, 7, key, make([]byte, 7))
	logicalMDBXAssert(t, allImageChecks(err == nil, same), "the refusal changed the damaged row: %v", err)
	dropHistoryRow(t, reopened, 7, key)
	logicalMDBXAssert(t, readCompleteOld(t, reopened) == old, "the refusal changed the stored state")
}

func testOutcomePass3GuardRevoked(t *testing.T, stored *historyStored, lookupErr error) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	old := r.begin(t)
	triggered := false
	use := outcomeWrapReplayPass(func(pass int) {
		if pass == 3 {
			r.lookup = func() error {
				triggered = true
				r.revoked = true
				return lookupErr
			}
		}
	}, nil)
	binding := outcomeBindingForWorld(w, "pass3-guard", "owner-g", "scope-g", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, use, nil)
	logicalMDBXAssert(t, triggered, "pass 3 lookup fault did not run")
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, testOutcomeStalePlan, false)
	if lookupErr != nil {
		want.checkNative, want.checkPrimary = outcomeExpectSameErr(lookupErr), outcomeExpectSameErr(lookupErr)
	} else {
		want.checkPrimary = func(_ testing.TB, e error) { assertHistoryRefusal(t, e, imageHistoryStaleGuard, nil) }
		want.checkNative = want.checkPrimary
	}
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	assertOutcomeReopenedOld(t, w, old)
}

func testOutcomeChangedProtectedHeader(t *testing.T, stored *historyStored, targetPass int) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	old := r.begin(t)
	changed := 0
	use := outcomeWrapReplayPass(func(pass int) {
		if pass == targetPass {
			r.header = func(fact *ImageCompleteHeaderFactV1) {
				changed++
				fact.RawHeader[140]++ // the nonce
			}
		}
	}, nil)
	binding := outcomeBindingForWorld(w, "changed-hdr", "owner-h", "scope-h", r.incarnation)
	got, view := runImageCompleteOutcome(t, r, binding, use, nil)
	logicalMDBXAssert(t, allImageChecks(changed == 1, view.firstErr == nil), "changed headers = %d, source error %v", changed, view.firstErr)
	stage := map[int]mdbx.UpdateStage{1: mdbx.UpdateStagePrewrite, 3: mdbx.UpdateStageWriteStartedDefinitelyPrecommit}[targetPass]
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, stage, testOutcomeLocalInvariant, targetPass == 1)
	want.checkPrimary = func(t testing.TB, e error) {
		_, ok := any(e).(*imageHistoryFailure)
		logicalMDBXAssert(t, ok, "expected history contradiction failure, got %#v", e)
	}
	want.checkNative = want.checkPrimary
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	if targetPass == 1 {
		logicalMDBXAssert(t, readCompleteOld(t, w) == old, "the changed header changed the stored state")
		return
	}
	assertOutcomeReopenedOld(t, w, old)
}

func testOutcomeSourceContextPass(t *testing.T, stored *historyStored, targetPass int) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	old := r.begin(t)
	inner := context.Canceled
	if targetPass%2 == 0 {
		inner = context.DeadlineExceeded
	}
	srcErr := fmt.Errorf("source context stop: %w", inner)
	triggered := false
	use := outcomeWrapReplayPass(func(pass int) {
		if pass == targetPass {
			r.lookup = func() error {
				triggered = true
				r.revoked = true
				return srcErr
			}
		}
	}, nil)
	binding := outcomeBindingForWorld(w, fmt.Sprintf("src-ctx-%d", targetPass), "owner-c", "scope-c", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, use, nil)
	logicalMDBXAssert(t, triggered, "source context fault did not run on pass %d", targetPass)
	wantStage, wantUsable := mdbx.UpdateStagePrewrite, targetPass == 1
	if targetPass >= 3 {
		wantStage = mdbx.UpdateStageWriteStartedDefinitelyPrecommit
	}
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, wantStage, testOutcomeLocalCanceled, wantUsable)
	want.checkNative, want.checkPrimary = outcomeExpectSameErr(srcErr), outcomeExpectSameErr(srcErr)
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	if wantUsable {
		logicalMDBXAssert(t, readCompleteOld(t, w) == old, "pass 1 context stop mutated store")
		return
	}
	assertOutcomeReopenedOld(t, w, old)
}

func testOutcomeYieldCancelPositions(t *testing.T, stored *historyStored) {
	cases := []struct {
		name            string
		pass, at        int
		wantWrites      int64
		wantBeginWrite  uint64
		wantStage       mdbx.UpdateStage
		wantStoreUsable bool
	}{
		{"pass1_preflight_after_counters", 1, 3, 0, 0, mdbx.UpdateStagePrewrite, true},
		{"pass2_writer_old_after_counters", 2, 3, 0, 1, mdbx.UpdateStagePrewrite, false},
		{"pass3_write_after_counters_zero_writes", 3, 3, 0, 1, mdbx.UpdateStagePrewrite, false},
		{"pass3_write_after_binding_pair_two_writes", 3, 4, 2, 1, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, false},
		{"pass4_final_verify_before_commit", 4, 4, -1, 1, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := stored.open(t)
			r := newCompleteRun(w, uint64(completeBase720.records))
			old := r.begin(t)
			counts, obs := armOutcomeProbeAndPair(t, r)
			canceled := false
			use := r.native(nil, func(pass, at int, forward func() error) error {
				err := forward()
				if err == nil && pass == tc.pass && at == tc.at {
					canceled = true
					r.end(context.Canceled)
				}
				return err
			})
			binding := outcomeBindingForWorld(w, tc.name, "owner-y", "scope-y", r.incarnation)
			got, _ := runImageCompleteOutcome(t, r, binding, use, nil)
			logicalMDBXAssert(t, allImageChecks(canceled, counts.BeginWrite == tc.wantBeginWrite, counts.Commits == 0), "yield cancel counts mismatch: canceled=%t counts=%+v", canceled, *counts)
			if tc.wantWrites >= 0 {
				logicalMDBXAssert(t, int64(obs.Writes) == tc.wantWrites, "writes = %d, want %d", obs.Writes, tc.wantWrites)
			} else {
				logicalMDBXAssert(t, obs.Writes > 0, "expected writes before pass 4 cancellation, got 0")
			}
			logicalMDBXAssert(t, allImageChecks(got.RawTruth == mdbx.CommitTruthOld, got.Stage == tc.wantStage), "yield cancel tuple mismatch: (%v,%v)", got.RawTruth, got.Stage)
			logicalMDBXAssert(t, got.Category == testOutcomeLocalCanceled, "yield cancel category = %q, want %q", got.Category, testOutcomeLocalCanceled)
			want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, tc.wantStage, testOutcomeLocalCanceled, tc.wantStoreUsable)
			want.checkPrimary = func(_ testing.TB, e error) { assertHistoryRefusal(t, e, imageHistoryCanceled, context.Canceled) }
			want.checkNative = want.checkPrimary
			assertImageCompleteOutcome(t, got, want)
			assertOutcomeNextNativeCall(t, w, binding, got)
			if tc.wantStoreUsable {
				logicalMDBXAssert(t, readCompleteOld(t, w) == old, "preflight cancel mutated store")
				return
			}
			assertOutcomeReopenedOld(t, w, old)
		})
	}
}

func testOutcomePass5CancelIgnored(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	old := r.begin(t)
	counts := r.selected(t, mdbx.SelectedDamageCommitNew, 0, []byte{2})
	canceled := false
	use := r.native(nil, func(pass, at int, forward func() error) error {
		err := forward()
		if err == nil && pass == 5 && at == 0 {
			canceled = true
			r.end(context.Canceled)
		}
		return err
	})
	binding := outcomeBindingForWorld(w, "pass5-cancel", "owner-p5", "scope-p5", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, use, nil)
	logicalMDBXAssert(t, allImageChecks(canceled, counts.Commits == 1, counts.BeginRead == 1), "pass 5 cancel evidence: canceled=%t counts=%+v", canceled, *counts)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthNew, mdbx.UpdateStageCommitMayHaveCrossed, testOutcomePersistNew, false)
	want.checkNative = outcomeExpectCommit(mdbx.CommitTruthNew, 28, "update")
	want.checkPrimary = outcomeExpectEngine(mdbx.EngineCapacity, "update", 28)
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	assertOutcomeCommittedRows(t, reopenOutcomeWorld(t, w), r, old)
}

func testOutcomePass5ReadbackStop(t *testing.T, stored *historyStored, name string, srcErr error) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	old := r.begin(t)
	counts := r.selected(t, mdbx.SelectedDamageCommitNew, 0, []byte{2})
	reachedPass, lookups := 0, 0
	use := outcomeWrapReplayPass(func(pass int) {
		reachedPass = pass
		if pass == 5 {
			r.lookup = func() error {
				lookups++
				r.revoked = true
				return srcErr
			}
		}
	}, nil)
	binding := outcomeBindingForWorld(w, name, "owner-p5", "scope-p5", r.incarnation)
	got, view := runImageCompleteOutcome(t, r, binding, use, nil)
	logicalMDBXAssert(t, allImageChecks(reachedPass == 5, lookups == 1, counts.Commits == 1, counts.BeginRead == 1, counts.Faults == 1), "pass 5 %s trigger/counts mismatch: reached=%d lookups=%d counts=%+v", name, reachedPass, lookups, *counts)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthUnknown, mdbx.UpdateStageCommitMayHaveCrossed, testOutcomePersistUnknown, false)
	want.checkNative = outcomeExpectCommit(mdbx.CommitTruthUnknown, 28, "update")
	want.checkPrimary = outcomeExpectEngine(mdbx.EngineCapacity, "update", 28)
	if srcErr != nil {
		logicalMDBXAssert(t, allImageChecks(any(view.firstErr) == any(srcErr), !view.guardCurrent), "pass 5 %s view mismatch: recorded=%v current=%t", name, view.firstErr, view.guardCurrent)
		want.checkReadback = outcomeExpectSameErr(srcErr)
	} else {
		logicalMDBXAssert(t, view.firstErr == nil, "pass 5 %s recorded source error: %v", name, view.firstErr)
		want.checkReadback = func(_ testing.TB, e error) { assertHistoryRefusal(t, e, imageHistoryStaleGuard, nil) }
	}
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	assertOutcomeCommittedRows(t, reopenOutcomeWorld(t, w), r, old)
	assertHistoryLive(t, w.owner, 0)
}

func testOutcomePlannerCancelAbortEIO(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	old := r.begin(t)
	counts := r.selected(t, mdbx.SelectedDamageAbortEIO, 0, []byte{2})
	cancelErr := refuseImageHistory(imageHistoryCanceled, context.Canceled)
	decision := imageCompleteDecision{category: classifyImageCompleteRefusal(cancelErr), cause: cancelErr}
	binding := outcomeBindingForWorld(w, "plan-cancel-abort", "owner-pa", "scope-pa", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, nil, refuseOutcome(decision))
	logicalMDBXAssert(t, allImageChecks(counts.Faults == 1, counts.OldAborts == 1), "abort EIO counts = %+v", *counts)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, testOutcomeLocalCanceled, false)
	want.checkNative = func(t testing.TB, e error) {
		logicalMDBXAssert(t, allImageChecks(errors.Is(e, cancelErr), got.CleanupCause != nil, errors.Is(e, got.CleanupCause)), "joined cancel+abort error mismatch: %v", e)
	}
	want.checkPrimary = outcomeExpectSameErr(cancelErr)
	want.checkCleanup = outcomeExpectEngine(mdbx.EngineIO, "abort", 5)
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	assertOutcomeReopenedOld(t, w, old)
}

func testOutcomeAuthorityGetAbortEIO(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	old := r.begin(t)
	counts := r.selected(t, mdbx.SelectedDamageGetAbortEIO, 0, []byte{2})
	var getErr error
	binding := outcomeBindingForWorld(w, "auth-get-abort", "owner-ga", "scope-ga", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, nil, func(reader *mdbx.Reader, _ *mdbx.OperationAccount, _ *imageCompleteSourceView) imageCompleteDecision {
		_, _, getErr = reader.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{2})
		return imageCompleteDecision{category: testOutcomeStorageIO, cause: getErr}
	})
	logicalMDBXAssert(t, allImageChecks(counts.Faults == 2, counts.OldAborts == 1), "get+abort EIO counts = %+v", *counts)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, testOutcomeStorageIO, false)
	want.checkNative = func(t testing.TB, e error) {
		logicalMDBXAssert(t, allImageChecks(errors.Is(e, getErr), got.CleanupCause != nil, errors.Is(e, got.CleanupCause)), "joined get+abort error mismatch: %v", e)
	}
	want.checkPrimary = func(t testing.TB, e error) {
		outcomeExpectSameErr(getErr)(t, e)
		outcomeExpectEngine(mdbx.EngineIO, "get", 5)(t, e)
	}
	want.checkCleanup = outcomeExpectEngine(mdbx.EngineIO, "abort", 5)
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	assertOutcomeReopenedOld(t, w, old)
}

// TestImageCompleteOutcomeCrossing verifies crossing readback outcomes, unreadable genesis probes, post-commit OLD abort EIO, write-stage EIO and source unwind propagation.
func TestImageCompleteOutcomeCrossing(t *testing.T) {
	pruned := completeBase720.world(t, 0xe8).keep(t)
	archive := completeArchive.world(t, 0xe9).keep(t)
	for _, prof := range []struct {
		name   string
		stored *historyStored
		shape  completeShape
	}{{"pruned", pruned, completeBase720}, {"archive", archive, completeArchive}} {
		t.Run(prof.name+"/commit_controls", func(t *testing.T) { testOutcomeCrossingControls(t, prof.stored, prof.shape) })
		t.Run(prof.name+"/clean_commit_abort_eio", func(t *testing.T) { testOutcomeCleanCommitAbortEIO(t, prof.stored, prof.shape) })
		t.Run(prof.name+"/put_and_delete_eio", func(t *testing.T) { testOutcomePutAndDeleteEIO(t, prof.stored, prof.shape) })
	}
	t.Run("pruned_unreadable_rank3_genesis", func(t *testing.T) { testOutcomeUnreadableGenesisProbe(t, pruned, completeBase720, 3) })
	t.Run("archive_unreadable_rank4_genesis_body", func(t *testing.T) { testOutcomeUnreadableGenesisProbe(t, archive, completeArchive, 4) })
	t.Run("source_panic_and_goexit_propagate", func(t *testing.T) { testOutcomeSourceUnwind(t, pruned) })
}

func testOutcomeCrossingControls(t *testing.T, stored *historyStored, shape completeShape) {
	cases := []struct {
		name       string
		scenario   mdbx.SelectedDamageScenario
		wantTruth  mdbx.CommitTruth
		wantCat    string
		wantFaults uint64
	}{
		{"commit_old", mdbx.SelectedDamageCommitOld, mdbx.CommitTruthOld, testOutcomePersistOld, 1},
		{"commit_new", mdbx.SelectedDamageCommitNew, mdbx.CommitTruthNew, testOutcomePersistNew, 1},
		{"commit_third", mdbx.SelectedDamageCommitThird, mdbx.CommitTruthUnknown, testOutcomePersistUnknown, 1},
		{"commit_unreadable", mdbx.SelectedDamageCommitUnreadable, mdbx.CommitTruthUnknown, testOutcomePersistUnknown, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := stored.open(t)
			r := newCompleteRun(w, uint64(shape.records))
			old := r.begin(t)
			counts := r.selected(t, tc.scenario, 0, []byte{2})
			binding := outcomeBindingForWorld(w, tc.name, "owner-x", "scope-x", r.incarnation)
			got, _ := runImageCompleteOutcome(t, r, binding, nil, nil)
			logicalMDBXAssert(t, allImageChecks(counts.Commits == 1, counts.BeginRead == 1, counts.Faults == tc.wantFaults), "crossing counts = %+v", *counts)
			assertOutcomeCrossingFirstFailure(t, tc.scenario, got)
			want := outcomeBuildExpect(binding, tc.wantTruth, mdbx.UpdateStageCommitMayHaveCrossed, tc.wantCat, false)
			want.checkNative = outcomeExpectCommit(tc.wantTruth, 28, "update")
			want.checkPrimary = outcomeExpectEngine(mdbx.EngineCapacity, "update", 28)
			if tc.scenario == mdbx.SelectedDamageCommitUnreadable {
				want.checkReadback = outcomeExpectEngine(mdbx.EngineIO, "update", 5)
			}
			assertImageCompleteOutcome(t, got, want)
			assertOutcomeCrossingFollowup(t, w, r, old, binding, tc.scenario, got)
		})
	}
}

func assertOutcomeCrossingFirstFailure(t *testing.T, scenario mdbx.SelectedDamageScenario, got ImageCompleteOutcomeV1) {
	t.Helper()
	switch scenario {
	case mdbx.SelectedDamageCommitThird:
		logicalMDBXAssert(t, !got.PairAcknowledged, "CommitThird acknowledged pair")
	case mdbx.SelectedDamageCommitNew:
		logicalMDBXAssert(t, allImageChecks(got.PairAcknowledged, got.CursorRecorded), "CommitNew missed private proof/cursor: ack=%t rec=%t", got.PairAcknowledged, got.CursorRecorded)
		logicalMDBXAssert(t, !got.CursorUsable, "CommitNew marked recorded cursor usable")
	default:
	}
}

func assertOutcomeCrossingFollowup(t *testing.T, w *historyTestWorld, r *completeRun, old completeOld, binding imageCompleteOutcomeBinding, scenario mdbx.SelectedDamageScenario, got ImageCompleteOutcomeV1) {
	t.Helper()
	if scenario == mdbx.SelectedDamageCommitThird {
		noNative := newImageCompleteNoNativeOutcome(binding, w.store, imageCompleteDecision{category: classifyImageCompleteRefusal(context.Canceled), cause: context.Canceled})
		wantNoNative := outcomeExpect{
			binding: binding, category: testOutcomeLocalCanceled, publicResult: testOutcomeLocalCanceled, logicalTruth: testOutcomeTruthOld,
			checkNative: outcomeExpectNilErr, checkPrimary: outcomeExpectSameErr(context.Canceled),
			checkReadback: outcomeExpectNilErr, checkCleanup: outcomeExpectNilErr,
		}
		assertImageCompleteOutcome(t, noNative, wantNoNative)
	}
	assertOutcomeNextNativeCall(t, w, binding, got)
	switch scenario {
	case mdbx.SelectedDamageCommitOld:
		assertOutcomeReopenedOld(t, w, old)
	case mdbx.SelectedDamageCommitNew, mdbx.SelectedDamageCommitUnreadable:
		assertOutcomeCommittedRows(t, reopenOutcomeWorld(t, w), r, old)
	case mdbx.SelectedDamageCommitThird:
		assertOutcomeCorruptAuthorityReopen(t, w)
	default:
		t.Fatalf("unexpected crossing scenario %d", scenario)
	}
}

func testOutcomeUnreadableGenesisProbe(t *testing.T, stored *historyStored, shape completeShape, rank uint8) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(shape.records))
	old := r.begin(t)
	counts := r.selected(t, mdbx.SelectedDamageCommitUnreadable, rank, bytes.Clone(w.facts[0].Hash[:]))
	binding := outcomeBindingForWorld(w, fmt.Sprintf("unreadable-rank-%d", rank), "owner-u", "scope-u", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, nil, nil)
	logicalMDBXAssert(t, allImageChecks(counts.Commits == 1, counts.BeginRead == 1, counts.Faults == 2), "rank %d unreadable counts = %+v", rank, *counts)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthUnknown, mdbx.UpdateStageCommitMayHaveCrossed, testOutcomePersistUnknown, false)
	want.checkNative = outcomeExpectCommit(mdbx.CommitTruthUnknown, 28, "update")
	want.checkPrimary = outcomeExpectEngine(mdbx.EngineCapacity, "update", 28)
	want.checkReadback = outcomeExpectEngine(mdbx.EngineIO, "update", 5)
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	assertOutcomeCommittedRows(t, reopenOutcomeWorld(t, w), r, old)
}

func testOutcomeCleanCommitAbortEIO(t *testing.T, stored *historyStored, shape completeShape) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(shape.records))
	old := r.begin(t)
	counts := r.selected(t, mdbx.SelectedDamageAbortEIO, 0, []byte{2})
	passes := 0
	use := outcomeWrapReplayPass(func(pass int) { passes = pass }, nil)
	binding := outcomeBindingForWorld(w, "clean-abort-eio", "owner-ae", "scope-ae", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, use, nil)
	logicalMDBXAssert(t, allImageChecks(passes == 4, counts.Commits == 1, counts.BeginRead == 0, counts.OldAborts == 1, counts.Faults == 1), "clean commit abort EIO counts: passes=%d counts=%+v", passes, *counts)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthNew, mdbx.UpdateStageCommitMayHaveCrossed, testOutcomePersistNew, false)
	want.checkNative = outcomeExpectCommit(mdbx.CommitTruthNew, 5, "abort")
	want.checkPrimary = outcomeExpectNilErr
	want.checkCleanup = outcomeExpectEngine(mdbx.EngineIO, "abort", 5)
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	assertOutcomeCommittedRows(t, reopenOutcomeWorld(t, w), r, old)
}

func testOutcomePutAndDeleteEIO(t *testing.T, stored *historyStored, shape completeShape) {
	for _, tc := range []struct {
		name     string
		scenario mdbx.SelectedDamageScenario
		key      func(*historyTestWorld) []byte
	}{
		{"put_eio_first_binding", mdbx.SelectedDamagePutEIO, func(w *historyTestWorld) []byte { return btMeta(0x11, w.generation(ImageSeedRoleCurrentV1)) }},
		{"delete_eio_authority", mdbx.SelectedDamageDeleteEIO, func(*historyTestWorld) []byte { return []byte{2} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := stored.open(t)
			r := newCompleteRun(w, uint64(shape.records))
			old := r.begin(t)
			counts := r.selected(t, tc.scenario, 0, tc.key(w))
			binding := outcomeBindingForWorld(w, tc.name, "owner-wr", "scope-wr", r.incarnation)
			got, view := runImageCompleteOutcome(t, r, binding, nil, nil)
			wantDels := uint64(0)
			if tc.scenario == mdbx.SelectedDamageDeleteEIO {
				wantDels = 1
			}
			logicalMDBXAssert(t, allImageChecks(view.firstErr == nil, counts.Faults == 1, counts.Commits == 0, counts.BeginRead == 0, counts.Deletes == wantDels), "write EIO: source error %v, counts %+v", view.firstErr, *counts)
			want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, testOutcomePrecommit, false)
			want.checkNative = outcomeExpectEngine(mdbx.EngineIO, "update", 5)
			want.checkPrimary = outcomeExpectEngine(mdbx.EngineIO, "update", 5)
			assertImageCompleteOutcome(t, got, want)
			assertOutcomeNextNativeCall(t, w, binding, got)
			assertOutcomeReopenedOld(t, w, old)
		})
	}
}

func testOutcomeSourceUnwind(t *testing.T, stored *historyStored) {
	for _, exit := range []string{"panic", "goexit"} {
		t.Run(exit+"_propagates", func(t *testing.T) {
			w := stored.open(t)
			r := newCompleteRun(w, uint64(completeBase720.records))
			old := r.begin(t)
			binding := outcomeBindingForWorld(w, exit, "owner-u", "scope-u", r.incarnation)
			reached, built := false, false
			unwound(t, exit, func(child testing.TB, leave func()) {
				use := outcomeWrapReplayPass(func(pass int) {
					if pass == 1 {
						r.lookup = func() error {
							reached = true
							leave()
							return nil
						}
					}
				}, nil)
				_, _ = runImageCompleteOutcome(child, r, binding, use, nil)
				built = true
			})
			logicalMDBXAssert(t, allImageChecks(reached, !built), "unwind %s mismatch: reached=%t built=%t", exit, reached, built)
			assertOutcomeNextNativeCall(t, w, binding, ImageCompleteOutcomeV1{StoreUsable: true})
			assertHistoryLive(t, w.owner, 0)
			logicalMDBXAssert(t, readCompleteOld(t, w) == old, "unwind %s modified preimage", exit)
			opErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
				return acc.WithReservation(mdbx.LaneMaxBytes, func() error { return nil })
			})
			logicalMDBXAssert(t, opErr == nil, "owner usable after %s unwind: %v", exit, opErr)
			rtCharges(t, w.owner, mdbx.MinReservationLimit, func() {})
			logicalMDBXAssert(t, w.store.Close() == nil, "close store after %s unwind", exit)
		})
	}
}

// outcomeCleanupFault is one failure of the native cleanup with the state that it leaves and the errors that it adds.
type outcomeCleanupFault struct {
	name    string
	mode    uint32
	busy    bool // a foreign write transaction blocks the close
	state   string
	cleanup []outcomeEngine
}

var outcomeCleanupFaults = []outcomeCleanupFault{
	{"consumed_abort", 9, false, "CLOSED", []outcomeEngine{{mdbx.EngineIO, "abort", 5}}},
	{"retained_abort", 10, false, "POISONED_THREAD", []outcomeEngine{{mdbx.EngineLocalInvariant, "abort", -30416}}},
	{"blocked_close", 9, true, "CLOSE_BLOCKED", []outcomeEngine{{mdbx.EngineIO, "abort", 5}, {mdbx.EngineConcurrency, "close", -30778}}},
}

// expect requires the listed errors and, as outcomeExpectCleanup does, the native ones that they come from.
func (f outcomeCleanupFault) expect(wrapper *mdbx.EngineError, parts ...error) func(testing.TB, error) {
	return func(t testing.TB, got error) {
		t.Helper()
		outcomeExpectEngines(f.cleanup...)(t, got)
		outcomeExpectCleanup(wrapper, parts...)(t, got)
	}
}

// arm runs the next update of r under the fault and returns the state after it and the release of a retained handle.
func (f outcomeCleanupFault) arm(t *testing.T, r *completeRun) (*string, func()) {
	t.Helper()
	state := new(string)
	r.arm = func(run func()) {
		var err error
		*state, _, err = mdbx.FixtureStartupCleanup(r.w.store, f.mode, f.busy, run)
		logicalMDBXAssert(t, err == nil, "armed cleanup fault: %v", err)
	}
	release := sync.OnceValue(func() error { return mdbx.FixtureStartupRelease(r.w.store) })
	t.Cleanup(func() { _ = release() })
	return state, func() {
		t.Helper()
		logicalMDBXAssert(t, release() == nil, "release the retained handle")
	}
}

// TestImageCompleteOutcomeLostStore verifies outcomes whose store is lost by a failed begin or by the native cleanup.
func TestImageCompleteOutcomeLostStore(t *testing.T) {
	forOutcomeProfiles(t, 0xea, func(t *testing.T, stored *historyStored, shape completeShape) {
		t.Run("begin_old_eio", func(t *testing.T) { testOutcomeFailedBegin(t, stored, shape, false) })
		t.Run("begin_writer_full", func(t *testing.T) { testOutcomeFailedBegin(t, stored, shape, true) })
		for _, fault := range outcomeCleanupFaults {
			t.Run("conversion_"+fault.name, func(t *testing.T) { testOutcomeDecisionCleanupFault(t, stored, shape, fault) })
			if !fault.busy { // a foreign write transaction would block the writer of the update
				t.Run("crossed_"+fault.name, func(t *testing.T) { testOutcomeCrossedCleanupFault(t, stored, shape, fault) })
			}
			if shape.profile == mdbx.StorageProfilePrunedV1 { // an ARCHIVE pass makes no lookup
				t.Run("source_"+fault.name, func(t *testing.T) { testOutcomeSourceCleanupFault(t, stored, fault) })
			}
		}
	})
}

// testOutcomeFailedBegin fails the begin of OLD before the planner or that of the writer after the descriptor.
func testOutcomeFailedBegin(t *testing.T, stored *historyStored, shape completeShape, writer bool) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(shape.records))
	old := r.begin(t)
	scenario, category, begins := mdbx.SelectedDamageBeginEIO, testOutcomeStorageIO, uint64(0)
	failure := outcomeExpectEngine(mdbx.EngineIO, "update", 5)
	if writer {
		scenario, category, begins = mdbx.SelectedDamageWriteBeginTxnFull, testOutcomeStorageTxn, 1
		failure = outcomeExpectEngine(mdbx.EngineTransaction, "update", -30788)
	}
	counts, planned := r.selected(t, scenario, 0, nil), false
	binding := outcomeBindingForWorld(w, "failed-begin", "owner-fb", "scope-fb", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, func(pub mdbx.TreeImagePublicationV1, _ *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
		planned = true
		return pub, nil
	}, nil)
	logicalMDBXAssert(t, allImageChecks(planned == writer, counts.BeginOld == 1, counts.BeginWrite == begins, counts.Faults == 1, counts.Commits == 0), "failed begin: planned=%t counts=%+v", planned, *counts)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, category, false)
	want.checkNative, want.checkPrimary = failure, outcomeExpectSameErr(got.NativeErr)
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	assertOutcomeReopenedOld(t, w, old)
}

// testOutcomeDecisionCleanupFault loses the store after a decision with a conversion, which must stay as the planner made it.
func testOutcomeDecisionCleanupFault(t *testing.T, stored *historyStored, shape completeShape, fault outcomeCleanupFault) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(shape.records))
	old := r.begin(t)
	state, release := fault.arm(t, r)
	cause := errors.New("target damage")
	binding := outcomeBindingForWorld(w, fault.name, "owner-cf", "scope-cf", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, nil, refuseOutcome(imageCompleteDecision{category: testOutcomeRecoveryArtifact, cause: cause, conversion: outcomeConversion()}))
	assertOutcomeCleanupFault(t, w, binding, got, fault, *state, cause, outcomeConversion())
	release()
	assertOutcomeReopenedOld(t, w, old)
}

// testOutcomeSourceCleanupFault loses the store after a source error in the first pass, before the writer begins.
func testOutcomeSourceCleanupFault(t *testing.T, stored *historyStored, fault outcomeCleanupFault) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(completeBase720.records))
	old := r.begin(t)
	state, release := fault.arm(t, r)
	cause := &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30793}
	use := outcomeWrapReplayPass(func(int) { r.lookup = func() error { return cause } }, nil)
	binding := outcomeBindingForWorld(w, fault.name, "owner-sf", "scope-sf", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, use, nil)
	assertOutcomeCleanupFault(t, w, binding, got, fault, *state, cause, nil)
	release()
	assertOutcomeReopenedOld(t, w, old)
}

// assertOutcomeCleanupFault requires a refusal with cause as recovery_artifact on a store that fault left in state, and the retained error in the next call.
func assertOutcomeCleanupFault(t *testing.T, w *historyTestWorld, binding imageCompleteOutcomeBinding, got ImageCompleteOutcomeV1, fault outcomeCleanupFault, state string, cause error, conversion *imageCompleteConversion) {
	t.Helper()
	logicalMDBXAssert(t, state == fault.state, "store state %q, want %q", state, fault.state)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, testOutcomeRecoveryArtifact, false)
	want.checkNative = func(t testing.TB, e error) {
		logicalMDBXAssert(t, allImageChecks(any(e) != any(cause), errors.Is(e, cause)), "native error lost its first cause: %v", e)
	}
	inner, parts := got.NativeErr, []error(nil)
	wrapper, wrapped := any(inner).(*mdbx.EngineError)
	if wrapped {
		inner = wrapper.Cause
	}
	if joined, ok := any(inner).(interface{ Unwrap() []error }); ok {
		parts = joined.Unwrap()[1:]
	}
	want.checkPrimary, want.checkCleanup, want.conversion = outcomeExpectSameErr(cause), fault.expect(wrapper, parts...), conversion
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
}

// testOutcomeCrossedCleanupFault fails the abort of OLD behind a commit that reported an error after it stored the successor.
func testOutcomeCrossedCleanupFault(t *testing.T, stored *historyStored, shape completeShape, fault outcomeCleanupFault) {
	w := stored.open(t)
	r := newCompleteRun(w, uint64(shape.records))
	old := r.begin(t)
	state, release := fault.arm(t, r)
	passes := 0
	binding := outcomeBindingForWorld(w, fault.name, "owner-xf", "scope-xf", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, outcomeWrapReplayPass(func(pass int) { passes = pass }, nil), nil)
	logicalMDBXAssert(t, allImageChecks(passes == 5, *state == fault.state), "crossed commit: passes=%d state=%q", passes, *state)
	want := outcomeBuildExpect(binding, mdbx.CommitTruthNew, mdbx.UpdateStageCommitMayHaveCrossed, testOutcomePersistNew, false)
	want.checkNative = outcomeExpectCommit(mdbx.CommitTruthNew, 28, "update")
	want.checkPrimary = outcomeExpectEngine(mdbx.EngineCapacity, "update", 28)
	want.checkCleanup = func(t testing.TB, e error) {
		t.Helper()
		commit, ok := any(got.NativeErr).(*mdbx.CommitError)
		logicalMDBXAssert(t, ok, "native error = %#v, want a commit error", got.NativeErr)
		fault.expect(nil, commit.ReadbackCause)(t, e)
	}
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	release()
	assertOutcomeCommittedRows(t, reopenOutcomeWorld(t, w), r, old)
}
