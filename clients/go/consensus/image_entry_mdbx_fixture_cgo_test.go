//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const entryReadIO = "LOCAL_RESOURCE_UNAVAILABLE(storage_io)"

func imageEntryFixtureWorld(t *testing.T, retry bool) (*imageEntryWorld, *ImageEntryConfigV1) {
	t.Helper()
	w := newImageEntryWorld(t, 0x71)
	intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
	if retry {
		imageEntrySeedPending(t, w, intent.Profile, intent.Profile, 5, logicalMDBXMust(intent.Encode()), nil)
		return w, imageEntryConfigFor(nil, 1)
	}
	return w, imageEntryConfigFor(&intent, 1)
}

func imageEntryArmed(t *testing.T, w *imageEntryWorld, view *imageEntryView, cfg *ImageEntryConfigV1, scenario mdbx.SelectedDamageScenario, key []byte) (ImageEntryOutcomeV1, mdbx.SelectedDamageEvidence) {
	t.Helper()
	var out ImageEntryOutcomeV1
	ev, err := mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, 0, key, func() {
		out = w.run(t, context.Background(), view, cfg, 0)
	})
	logicalMDBXAssert(t, err == nil, "fixture scenario %d: %v", scenario, err)
	return out, ev
}

func (w *imageEntryWorld) assertClosedCorruptReopen(t *testing.T, label string) {
	t.Helper()
	reopened, err := mdbx.OpenTreeV1(w.path, w.cfg, w.dbID)
	_ = reopened.Close()
	logicalMDBXAssert(t, reopened == nil, "%s reopened corrupt store unexpectedly", label)
	replayEngineClass(t, err, mdbx.EngineIntegrity, label+" reopen after close")
}

func assertImageEntryTerminalClosedRefusal(t *testing.T, ctx context.Context, w *imageEntryWorld, cfg *ImageEntryConfigV1, wantTruth mdbx.CommitTruth, wantRes string, wantErr error) {
	t.Helper()
	view := &imageEntryView{version: 1}
	again := w.run(t, ctx, view, cfg, 0)
	prot, rel := view.counts()
	logicalMDBXAssert(t, again.Decision == ImageEntryDecisionNoneV1 && again.Result == wantRes && again.CanonicalTruth == "OLD" && again.Truth == wantTruth && again.Stage == mdbx.UpdateStagePrewrite && again.Checkpoint == nil && again.Session == nil && replaySameErr(again.Err, wantErr) && prot == 0 && rel == 0 && !view.held.Load(), "terminal-closed prewrite refusal: %+v wantRes=%q prot=%d rel=%d", again, wantRes, prot, rel)
}

func assertImageEntryJoinedAbortCauses(t *testing.T, err error) {
	t.Helper()
	causes := genesisMDBXCauses(err)
	logicalMDBXAssert(t, len(causes) == 2 && causes[0] != nil && causes[0].Error() == "image entry decision", "joined abort causes: %#v", causes)
	var ee *mdbx.EngineError
	logicalMDBXAssert(t, errors.As(causes[1], &ee) && reflect.TypeOf(causes[1]) == reflect.TypeOf(ee) && ee != nil && ee.Class == mdbx.EngineIO, "joined abort second cause: %#v", causes[1])
}

func assertImageEntryJoinedAbortRetained(t *testing.T, w *imageEntryWorld, cfg *ImageEntryConfigV1, wantErr error, wantResult string) {
	t.Helper()
	viewRan, updRan := false, false
	vErr := w.store.View(func(*mdbx.Reader) error { viewRan = true; return nil })
	logicalMDBXAssert(t, !viewRan && replaySameErr(vErr, wantErr), "retained View after abort EIO: ran=%v err=%v", viewRan, vErr)
	uTruth, uStage, uErr := w.store.Update(func(*mdbx.Reader) (mdbx.Batch, error) { updRan = true; return mdbx.Batch{}, nil })
	logicalMDBXAssert(t, !updRan && uTruth == mdbx.CommitTruthOld && uStage == mdbx.UpdateStagePrewrite && replaySameErr(uErr, wantErr), "retained Update after abort EIO: ran=%v %v %v %v", updRan, uTruth, uStage, uErr)
	assertImageEntryTerminalClosedRefusal(t, t.Context(), w, cfg, mdbx.CommitTruthOld, wantResult, wantErr)
}

func imageEntryModeName(retry bool) (string, ImageEntryDecisionV1) {
	if retry {
		return "retry", ImageEntryDecisionRetryV1
	}
	return "first_install", ImageEntryDecisionFirstInstallV1
}

func TestImageEntryFixtureCrossingAndTerminalRefusal(t *testing.T) {
	for _, retry := range []bool{false, true} {
		modeName, wantDec := imageEntryModeName(retry)
		control, ctrlCfg := imageEntryFixtureWorld(t, retry)
		ctrlOut := control.run(t, context.Background(), &imageEntryView{version: 1}, ctrlCfg, 0)
		logicalMDBXAssert(t, ctrlOut.Decision == wantDec && ctrlOut.Session != nil && ctrlOut.Checkpoint != nil, "%s control commit: %+v", modeName, ctrlOut)
		post := control.snapshot(t)
		for _, tc := range []struct {
			name     string
			scenario mdbx.SelectedDamageScenario
			truth    mdbx.CommitTruth
			result   string
			canon    string
			dec      ImageEntryDecisionV1
		}{
			{"crossed_old", mdbx.SelectedDamageCommitOld, mdbx.CommitTruthOld, "TERMINAL_PERSISTENCE(old)", "OLD", ImageEntryDecisionNoneV1},
			{"crossed_new", mdbx.SelectedDamageCommitNew, mdbx.CommitTruthNew, "TERMINAL_PERSISTENCE(new)", "NEW", wantDec},
			{"crossed_unknown_unreadable", mdbx.SelectedDamageCommitUnreadable, mdbx.CommitTruthUnknown, "TERMINAL_PERSISTENCE(neither_or_unreadable)", "UNKNOWN", ImageEntryDecisionNoneV1},
			{"crossed_unknown_third", mdbx.SelectedDamageCommitThird, mdbx.CommitTruthUnknown, "TERMINAL_PERSISTENCE(neither_or_unreadable)", "UNKNOWN", ImageEntryDecisionNoneV1},
		} {
			t.Run(modeName+"/"+tc.name, func(t *testing.T) {
				w, cfg := imageEntryFixtureWorld(t, retry)
				pre := w.snapshot(t)
				view := &imageEntryView{version: 1}
				out, ev := imageEntryArmed(t, w, view, cfg, tc.scenario, []byte{2})
				prot, rel := view.counts()
				logicalMDBXAssert(t, ev.Commits == 1 && ev.BeginRead == 1 && prot == 1 && rel == 1 && !view.held.Load(), "crossing evidence: %+v prot=%d rel=%d", ev, prot, rel)
				logicalMDBXAssert(t, out.Stage == mdbx.UpdateStageCommitMayHaveCrossed && out.Truth == tc.truth && out.Result == tc.result && out.CanonicalTruth == tc.canon && out.Decision == tc.dec && out.Err != nil && out.Session == nil, "crossing outcome: %+v", out)
				if tc.truth == mdbx.CommitTruthNew {
					logicalMDBXAssert(t, reflect.DeepEqual(out.Checkpoint, ctrlOut.Checkpoint), "crossed NEW checkpoint mismatch: got %+v want %+v", out.Checkpoint, ctrlOut.Checkpoint)
				} else {
					logicalMDBXAssert(t, out.Checkpoint == nil, "unexpected non-nil checkpoint on %s: %+v", tc.name, out.Checkpoint)
				}
				replayCrossedErr(t, out.Err, tc.truth, tc.scenario == mdbx.SelectedDamageCommitUnreadable)
				assertImageEntryTerminalClosedRefusal(t, t.Context(), w, cfg, tc.truth, selectedSideCapacity, out.Err)
				if tc.scenario == mdbx.SelectedDamageCommitThird {
					w.assertClosedCorruptReopen(t, tc.name)
				} else {
					w.reopenClosed(t)
					wantImg := pre
					if tc.scenario != mdbx.SelectedDamageCommitOld {
						wantImg = post
					}
					logicalMDBXAssert(t, reflect.DeepEqual(wantImg, w.snapshot(t)), "reopened image mismatch for %s", tc.name)
				}
			})
		}
	}
}

func TestImageEntryFixturePrewritePrecommitAndDriftFaults(t *testing.T) {
	for _, retry := range []bool{false, true} {
		modeName, _ := imageEntryModeName(retry)
		putKey := btMeta(0x10, 1+4*uint64(boolByte(retry)))
		for _, tc := range []struct {
			name             string
			scenario         mdbx.SelectedDamageScenario
			key              []byte
			stage            mdbx.UpdateStage
			class            mdbx.EngineClass
			result, retained string
			guards           int
		}{
			{"begin_eio", mdbx.SelectedDamageBeginEIO, nil, mdbx.UpdateStagePrewrite, mdbx.EngineIO, entryReadIO, entryReadIO, 0},
			{"write_begin_txn_full", mdbx.SelectedDamageWriteBeginTxnFull, nil, mdbx.UpdateStagePrewrite, mdbx.EngineTransaction, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", 1},
			{"put_eio_precommit", mdbx.SelectedDamagePutEIO, putKey, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, mdbx.EngineIO, selectedSidePrecommit, entryReadIO, 1},
			{"put_eio_precommit_authority", mdbx.SelectedDamagePutEIO, []byte{2}, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, mdbx.EngineIO, selectedSidePrecommit, entryReadIO, 1},
		} {
			t.Run(modeName+"/"+tc.name, func(t *testing.T) {
				w, cfg := imageEntryFixtureWorld(t, retry)
				pre, view := w.snapshot(t), &imageEntryView{version: 1}
				out, ev := imageEntryArmed(t, w, view, cfg, tc.scenario, tc.key)
				p, r := view.counts()
				logicalMDBXAssert(t, ev.Faults == 1 && ev.BeginWrite == uint64(tc.guards) && ev.Commits == 0 && p == tc.guards && r == tc.guards && !view.held.Load(), "evidence %+v guard=%d/%d", ev, p, r)
				logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == tc.result && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == tc.stage && out.Session == nil && out.Checkpoint == nil, "outcome %+v", out)
				replayEngineClass(t, out.Err, tc.class, tc.name)
				assertImageEntryTerminalClosedRefusal(t, t.Context(), w, cfg, mdbx.CommitTruthOld, tc.retained, out.Err)
				w.reopenClosed(t)
				logicalMDBXAssert(t, reflect.DeepEqual(pre, w.snapshot(t)), "preimage changed")
			})
		}
		t.Run(modeName+"/snapshot_drift_stale", func(t *testing.T) {
			w, cfg := imageEntryFixtureWorld(t, retry)
			view := &imageEntryView{version: 1}
			var out ImageEntryOutcomeV1
			drift, err := mdbx.FixtureWriteSnapshotDrift(w.store, 0, []byte{2}, func() {
				out = w.run(t, context.Background(), view, cfg, 0)
			})
			prot, rel := view.counts()
			var ee *mdbx.EngineError
			logicalMDBXAssert(t, err == nil && drift == 1 && prot == 1 && rel == 1 && !view.held.Load() && out.Decision == ImageEntryDecisionNoneV1 && out.Result == replayEntryStale && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil && out.Checkpoint == nil && errors.As(out.Err, &ee) && ee.Class == mdbx.EngineStateMismatch && ee.Diagnostic == replayTreeSnapshotMismatch, "drift: %v %+v", err, out)
			assertImageEntryTerminalClosedRefusal(t, t.Context(), w, cfg, mdbx.CommitTruthOld, replayEntryStale, out.Err)
			w.assertClosedCorruptReopen(t, modeName+"/snapshot_drift_stale")
		})
	}
	t.Run("abort_eio_joined_with_sentinel", func(t *testing.T) {
		for _, result := range []string{replayEntryRecovery, entryReadIO} {
			w, cfg := imageEntryFixtureWorld(t, false)
			if result == replayEntryRecovery {
				w.seedEnvelope(t, rtStable())
				cfg.OuterIntent = nil
			} else {
				logicalMDBXAssert(t, w.run(t, t.Context(), &imageEntryView{version: 1}, cfg, 0).Decision == ImageEntryDecisionFirstInstallV1, "seed restart")
			}
			pre, view := w.snapshot(t), &imageEntryView{version: 1}
			out, ev := imageEntryArmed(t, w, view, cfg, mdbx.SelectedDamageAbortEIO, nil)
			p, r := view.counts()
			logicalMDBXAssert(t, ev.Faults == 1, "abort not reached: %+v", ev)
			assertImageEntryRefusal(t, out, p, r, view.held.Load(), 0, 0, result, nil, "abort EIO")
			assertImageEntryJoinedAbortCauses(t, out.Err)
			assertImageEntryJoinedAbortRetained(t, w, cfg, out.Err, selectedSideInvariant)
			w.reopenClosed(t)
			logicalMDBXAssert(t, reflect.DeepEqual(pre, w.snapshot(t)), "joined abort changed image")
		}
	})
	t.Run("abort_eio_joined_with_native_first_install_capacity", func(t *testing.T) {
		w, cfg := imageEntryFixtureWorld(t, false)
		pre := w.snapshot(t)
		var out ImageEntryOutcomeV1
		var prot, rel int
		var held bool
		ev, err := mdbx.FixtureSelectedDamage(w.store, w.owner, mdbx.SelectedDamageAbortEIO, 0, nil, func() {
			out, prot, rel, held = w.runDrainOnProtect(t, context.Background(), 1, cfg)
		})
		logicalMDBXAssert(t, err == nil && ev.Faults == 1 && out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideCapacity && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil && out.Checkpoint == nil && prot == 1 && rel == 1 && !held, "abort eio native capacity: err=%v ev=%+v out=%+v (%d/%d held=%v)", err, ev, out, prot, rel, held)
		causes := genesisMDBXCauses(out.Err)
		var ee *mdbx.EngineError
		logicalMDBXAssert(t, len(causes) == 2 && mdbx.IsOperationReservationCapacity(causes[0]) && errors.As(causes[1], &ee) && reflect.TypeOf(causes[1]) == reflect.TypeOf(ee) && ee != nil && ee.Class == mdbx.EngineIO, "abort eio native capacity causes: %#v", causes)
		assertImageEntryJoinedAbortRetained(t, w, cfg, out.Err, selectedSideCapacity)
		w.reopenClosed(t)
		logicalMDBXAssert(t, reflect.DeepEqual(pre, w.snapshot(t)), "abort eio native capacity changed image")
	})
}

func TestImageEntryFixtureCorruptAuthorityAndReadPrecedence(t *testing.T) {
	wBase, _ := imageEntryFixtureWorld(t, true)
	validPending, present := wBase.readAuthority(t)
	logicalMDBXAssert(t, present, "valid pending authority absent")
	encodedPending := logicalMDBXMust(validPending.Encode())
	// Remove PendingTargetProfile while keeping the inner authority and carrier well-formed so DecodeTreeAuthorityV1 fails phase validation.
	innerStart := 22
	innerLen := int(binary.BigEndian.Uint32(encodedPending[18:22]))
	noPendIdx := innerStart + innerLen - 5
	logicalMDBXAssert(t, bytes.Equal(encodedPending[noPendIdx:innerStart+innerLen], []byte{1, byte(mdbx.StorageProfilePrunedV1), 0, 0, 0}), "unexpected outer options tail: %x", encodedPending[noPendIdx:innerStart+innerLen])
	rawNoPending := append(bytes.Clone(encodedPending[:noPendIdx]), 0)
	rawNoPending = append(rawNoPending, encodedPending[noPendIdx+2:]...)
	binary.BigEndian.PutUint32(rawNoPending[18:22], uint32(innerLen-1))
	_, decErr := mdbx.DecodeTreeAuthorityV1(rawNoPending)
	logicalMDBXAssert(t, decErr != nil, "NONE/RECOVERY_REQUIRED without PendingTargetProfile unexpectedly decoded")
	rawInnerVer2 := bytes.Clone(encodedPending)
	rawInnerVer2[innerStart] = 2
	_, innerDecErr := mdbx.DecodeTreeAuthorityV1(rawInnerVer2)
	logicalMDBXAssert(t, innerDecErr != nil, "inner version 2 unexpectedly decoded")
	for _, tc := range []struct {
		name  string
		bytes []byte
	}{
		{"unknown_envelope_tag_3", append([]byte{3}, encodedPending[1:]...)},
		{"valid_intent_corrupt_0x02", append([]byte{3}, encodedPending[1:]...)},
		{"inner_authority_version_2", rawInnerVer2},
		{"empty_0x02", []byte{}},
		{"oversized_0x02", make([]byte, mdbx.MaxMetadataBytes+1)},
		{"none_recovery_missing_pending_profile", rawNoPending},
	} {
		t.Run("corrupt_0x02_beats_H15119_and_stale_view/"+tc.name, func(t *testing.T) {
			w := newImageEntryWorld(t, 0x73)
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, []byte{2}, tc.bytes) == nil, "seed corrupt 0x02")
			lowIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
			if tc.name != "valid_intent_corrupt_0x02" {
				lowIntent.Target.TipHeight = 15119
			}
			view := &imageEntryView{version: 99}
			cfg := imageEntryConfigFor(&lowIntent, 1)
			out := w.run(t, context.Background(), view, cfg, 0)
			prot, rel := view.counts()
			assertImageEntryRefusal(t, out, prot, rel, view.held.Load(), 0, 0, selectedSideIntegrity, nil, tc.name)
			replayEngineClass(t, out.Err, mdbx.EngineIntegrity, tc.name)
			assertImageEntryTerminalClosedRefusal(t, t.Context(), w, cfg, mdbx.CommitTruthOld, selectedSideIntegrity, out.Err)
			w.assertClosedCorruptReopen(t, tc.name)
		})
	}
	for _, tc := range []struct {
		name    string
		retry   bool
		key     []byte
		wantDec ImageEntryDecisionV1
	}{
		{"get_eio_0x02", true, []byte{2}, ImageEntryDecisionRetryV1},
		{"census_eio_0x00", false, []byte{0}, ImageEntryDecisionFirstInstallV1},
		{"dbid_eio_0x03", true, []byte{3}, ImageEntryDecisionRetryV1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, cfg := imageEntryFixtureWorld(t, tc.retry)
			checkImageEntryRead(t, w, t.Context(), cfg, 1, tc.key, nil, entryReadIO, nil, 0)
			reopenedOut := w.run(t, context.Background(), &imageEntryView{version: 1}, cfg, 0)
			logicalMDBXAssert(t, reopenedOut.Decision == tc.wantDec && reopenedOut.CanonicalTruth == "NEW" && reopenedOut.Err == nil && reopenedOut.Session != nil && reopenedOut.Session.IsValid(), "%s reopened entry failed: %+v", tc.name, reopenedOut)
		})
	}
	t.Run("missing_meta_0x03_on_present_store", func(t *testing.T) {
		w, cfg := imageEntryFixtureWorld(t, true)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 0, []byte{3}) == nil, "delete meta 0x03")
		checkImageEntryRead(t, w, t.Context(), cfg, 1, nil, nil, selectedSideIntegrity, errImageEntryMissingDBID, 0)
		_, present := w.readAuthority(t)
		logicalMDBXAssert(t, present, "missing 0x03 closed store")
	})
	t.Run("zero_meta_0x03_on_present_and_empty_stores", func(t *testing.T) {
		pend := mdbx.StorageProfilePrunedV1
		wPendingNoCar := newImageEntryWorld(t, 0x74)
		imageEntrySeedPending(t, wPendingNoCar, pend, pend, 5, nil, nil)
		wGen := imageEntryWithEnvelope(t, 0x74, imageEntryGenReplayEnv(testValidImageSourceIntent(pend, false, 0).Target))
		wRetryCar, _ := imageEntryFixtureWorld(t, true)
		wReplayImg, cfgReplayImg := imageEntryFixtureWorld(t, false)
		logicalMDBXAssert(t, wReplayImg.run(t, context.Background(), &imageEntryView{version: 1}, cfgReplayImg, 0).Decision == ImageEntryDecisionFirstInstallV1, "seed replay zero 0x03")
		for _, tc := range []struct {
			name string
			w    *imageEntryWorld
		}{
			{"none_stable", imageEntryWithEnvelope(t, 0x74, rtStable())},
			{"prune_gc_stable", imageEntryWithEnvelope(t, 0x74, rtPrune())},
			{"prune_gc_recovery_no_carrier", imageEntryWithEnvelope(t, 0x74, imageEntryPruneRecoveryEnv(nil))},
			{"ordinary_apply", imageEntryWithEnvelope(t, 0x74, imageEntryOrdinaryEnv())},
			{"genesis_replay", wGen},
			{"none_recovery_no_carrier", wPendingNoCar},
			{"none_recovery_with_carrier", wRetryCar},
			{"replay_image_partial", wReplayImg},
		} {
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(tc.w.store, 0, []byte{3}, make([]byte, 32)) == nil, "seed zero 0x03 %s", tc.name)
			checkImageEntryRead(t, tc.w, t.Context(), imageEntryConfigFor(nil, 1), 1, nil, nil, selectedSideIntegrity, errImageEntryMissingDBID, 0)
			_, present := tc.w.readAuthority(t)
			logicalMDBXAssert(t, present, "zero 0x03 %s closed store", tc.name)
		}
		wEmpty, cfgEmpty := imageEntryFixtureWorld(t, false)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wEmpty.store, 0, []byte{3}, make([]byte, 32)) == nil, "seed zero 0x03 empty")
		emptyView := &imageEntryView{version: 1}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		emptyOut := wEmpty.run(t, &imageEntryCancelAfterPreflightCtx{Context: ctx, cancel: cancel}, emptyView, cfgEmpty, 0)
		eProt, eRel := emptyView.counts()
		assertImageEntryRefusal(t, emptyOut, eProt, eRel, emptyView.held.Load(), 0, 0, selectedSideIntegrity, nil, "zero 0x03 empty")
		replayEngineClass(t, emptyOut.Err, mdbx.EngineIntegrity, "zero 0x03 empty")
		assertImageEntryTerminalClosedRefusal(t, t.Context(), wEmpty, cfgEmpty, mdbx.CommitTruthOld, selectedSideIntegrity, emptyOut.Err)
		wEmpty.assertClosedCorruptReopen(t, "zero 0x03 empty")
	})
}

// checkImageEntryRead distinguishes a clean planner stop from a consumed Reader failure.
func checkImageEntryRead(t *testing.T, w *imageEntryWorld, ctx context.Context, cfg *ImageEntryConfigV1, version uint64, fault, badWidth []byte, result string, cause error, guards int) {
	t.Helper()
	pre, view := w.snapshot(t, badWidth), &imageEntryView{version: version}
	scenario := mdbx.SelectedDamageProbeOnly
	if fault != nil {
		scenario = mdbx.SelectedDamageGetEIO
	}
	var out ImageEntryOutcomeV1
	ev, err := mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, 0, fault, func() {
		out = w.run(t, ctx, view, cfg, 0)
	})
	calls := 0
	next := w.store.View(func(*mdbx.Reader) error { calls++; return nil })
	p, r := view.counts()
	assertImageEntryRefusal(t, out, p, r, view.held.Load(), guards, guards, result, cause, "read disposition")
	logicalMDBXAssert(t, ev.BeginOld == 1 && ev.OldAborts == 1 && ev.BeginWrite == 0 && ev.Commits == 0 && mdbx.FixtureReservationLive(w.owner) == 0, "read effects %+v", ev)
	if fault != nil && result != entryReadIO {
		logicalMDBXAssert(t, ev.Faults == 0 && err != nil && err.Error() == "selected damage fixture site was not reached exactly as armed", "later Get %x reached: %+v %v", fault, ev, err)
	} else {
		logicalMDBXAssert(t, err == nil && ev.Faults == uint64(boolByte(result == entryReadIO)), "Get %x evidence %+v %v", fault, ev, err)
	}
	if result == entryReadIO || badWidth != nil {
		class, code := mdbx.EngineIntegrity, -30796
		if result == entryReadIO {
			class, code = mdbx.EngineIO, 5
		}
		replayEngineClass(t, out.Err, class, "get")
		var ee *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(out.Err, &ee) && replaySameErr(out.Err, ee) && ee.Operation == "get" && ee.Code == code && calls == 0 && replaySameErr(next, out.Err), "retained Get %v next=%v calls=%d", out.Err, next, calls)
		assertImageEntryTerminalClosedRefusal(t, ctx, w, cfg, mdbx.CommitTruthOld, result, out.Err)
		if bytes.Equal(badWidth, []byte{3}) {
			w.assertClosedCorruptReopen(t, "invalid identity width")
			return
		}
		w.reopenClosed(t)
	} else {
		logicalMDBXAssert(t, replaySameErr(out.Err, cause) && next == nil && calls == 1, "planner stop %v View: %d %v", out.Err, calls, next)
	}
	logicalMDBXAssert(t, reflect.DeepEqual(pre, w.snapshot(t, badWidth)), "read changed stored image")
}

func TestImageEntryFixtureRetryReadOrder(t *testing.T) {
	intent := imageEntryIntentFor(testHashByte(0x71), mdbx.StorageProfilePrunedV1, false, 0)
	cfg := imageEntryConfigFor(nil, 1)
	rows := [][]byte{{3}, btMeta(0x10, 3), btMeta(0x11, 3), btMeta(0x10, 4), btMeta(0x11, 4), btMeta(0x11, 7), btMeta(0x11, 8), nil}
	pair, _ := readImageEntryActive(t, seedImageRetry(t, 7), 3, 4)
	cur, lag := pair[0], pair[1]
	empty := cur
	empty.Top, empty.RootDigest = mdbx.TreeTopV1{}, canonicalUTXORoot(nil)
	pre := empty
	pre.Endpoint = mdbx.TreeEndpointV1{}
	imported := func(root mdbx.RootBindingV1, db [32]byte, first uint64, role mdbx.TreeOriginalRoleV1, evidence byte) mdbx.RootBindingV1 {
		root.Assurance = mdbx.TreeAssuranceV1{Kind: mdbx.TreeAssuranceImportedBaseV1, Import: &mdbx.TreeImportReferenceV1{OriginalDatabaseID: db, OriginalCurrentID: first, OriginalLagID: first + 1, OriginalRole: role, EvidenceID: testHashByte(evidence)}}
		return root
	}
	badDigest, zeroTop := empty, cur
	badDigest.RootDigest, zeroTop.RootDigest = cur.RootDigest, empty.RootDigest
	binding := func(root mdbx.RootBindingV1) []byte { return logicalMDBXMust(root.Encode()) }
	_, schemaErr := (mdbx.RootBindingV1{}).Encode()
	logicalMDBXAssert(t, schemaErr != nil, "empty root encoded")
	counter := mdbx.LogicalCounterValue
	raw := func(t *testing.T, w *imageEntryWorld, key, value []byte) {
		t.Helper()
		var err error
		if value == nil {
			err = mdbx.FixtureStartupDeleteRow(w.store, 0, key)
		} else {
			err = mdbx.FixtureSeedRawRow(w.store, 0, key, value)
		}
		logicalMDBXAssert(t, err == nil, "seed %x: %v", key, err)
	}
	for _, damage := range imageLagCases(t) {
		for _, mode := range []string{"next", "damaged", "clean"} {
			t.Run(damage.name+"/"+mode, func(t *testing.T) {
				w := seedImageRetry(t, 7)
				if mode == "clean" {
					checkImageEntryRead(t, w, t.Context(), cfg, 1, damage.next, nil, entryReadIO, nil, 0)
					out := w.run(t, t.Context(), &imageEntryView{version: 1}, cfg, 0)
					assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionRetryV1, ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 3, ActiveLagID: 4, TargetCurrentID: 7, TargetLagID: 8}, true)
					return
				}
				raw(t, w, damage.key, damage.value)
				if mode == "damaged" {
					checkImageEntryRead(t, w, t.Context(), cfg, 1, damage.key, nil, entryReadIO, nil, 0)
				} else {
					checkImageEntryRead(t, w, t.Context(), cfg, 1, damage.next, nil, selectedSideIntegrity, errImageEnvelopeInvalid, 0)
					w.reopen(t)
				}
				checkImageEntryRead(t, w, t.Context(), cfg, 1, damage.next, nil, selectedSideIntegrity, errImageEnvelopeInvalid, 0)
			})
		}
	}
	db := intent.DatabaseID
	conditional := imported(cur, db, 3, mdbx.TreeOriginalCurrentV1, 0xaa)
	emptyLag, first, wrongGenesis, deep, shared, ahead := empty, cur, cur, cur, cur, lag
	emptyLag.Endpoint, first.Endpoint = lag.Endpoint, lag.Endpoint
	wrongGenesis.Endpoint.Height, wrongGenesis.Endpoint.CumulativeChainwork = 0, testWork40(1)
	deep.Top.Node = &mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1, Depth: 287}
	binary.BigEndian.PutUint64(shared.Endpoint.CumulativeChainwork[32:], 25921)
	ahead.Endpoint.Height = 721
	binary.BigEndian.PutUint64(ahead.Endpoint.CumulativeChainwork[32:], 722)
	badWork, badGenesis, equalHash := first, lag, lag
	badWork.Endpoint.CumulativeChainwork, badGenesis.Endpoint.BlockHash, equalHash.Endpoint.BlockHash = testWork40(7), lag.GenesisHash, cur.Endpoint.BlockHash
	t.Run("exhausted_pair", func(t *testing.T) {
		w := seedImageRetry(t, math.MaxUint64)
		duplicate := lag
		duplicate.Endpoint = cur.Endpoint
		raw(t, w, rows[4], binding(duplicate))
		checkImageEntryRead(t, w, t.Context(), cfg, 1, nil, nil, selectedSideIntegrity, errImageEnvelopeInvalid, 0)
	})
	for i, key := range rows[:7] {
		t.Run(fmt.Sprintf("get_%x", key), func(t *testing.T) {
			w := seedImageRetry(t, 7)
			if i < 6 {
				later := make([]byte, 133)
				if i == 0 || i == 2 {
					later = counter(1, 0)
				}
				raw(t, w, rows[i+1], later)
			}
			checkImageEntryRead(t, w, t.Context(), cfg, 1, key, nil, entryReadIO, nil, 0)
		})
	}
	caller := imageEntryOwnerConfig(&intent, 1, true)
	other := imageEntryLaterIntent(t, intent, 720, 0x67, 0x77)
	const suffix = 56 + 15835*773120
	damage := errImageEnvelopeInvalid
	for _, tc := range []struct {
		name         string
		fault, first int
		values       [][]byte
		cause        error
	}{
		{"applied_height_boundary_and_empty_lag", 5, 1, [][]byte{counter(15841*86545430, 15841*1545454), binding(conditional), counter(0, 0), binding(emptyLag)}, nil},
		{"current_work_7", 3, 2, [][]byte{binding(badWork), counter(0, 0), binding(pre)}, damage},
		{"current_work_6", 3, 2, [][]byte{binding(first), counter(0, 0), binding(pre)}, nil},
		{"shared_work", 5, 2, [][]byte{binding(shared)}, damage},
		{"shared_import", 5, 2, [][]byte{binding(imported(cur, db, 5, mdbx.TreeOriginalCurrentV1, 0xaa)), counter(56, 1), binding(imported(lag, db, 5, mdbx.TreeOriginalLagV1, 0xaa))}, nil},
		{"provenance", 5, 2, [][]byte{binding(conditional), counter(56, 1), binding(imported(lag, db, 3, mdbx.TreeOriginalLagV1, 0xab))}, damage},
		{"foreign_import", 3, 2, [][]byte{binding(imported(cur, testHashByte(0xbb), 6, mdbx.TreeOriginalCurrentV1, 0xaa))}, nil},
		{"suffix_limit", 5, 1, [][]byte{counter(suffix, 200000)}, nil},
		{"suffix_growth", 5, 1, [][]byte{counter(suffix+1, 200000)}, damage},
		{"absent_counter", 2, 1, [][]byte{nil}, damage},
		{"zero_entries_bytes", 2, 1, [][]byte{counter(1, 0)}, damage},
		{"short_sum", 2, 1, [][]byte{counter(111, 2)}, damage},
		{"long_sum", 2, 1, [][]byte{counter(131193, 2)}, damage},
		{"count_limit", 2, 1, [][]byte{counter(((1545454<<32)+1)*56, (1545454<<32)+1)}, damage},
		{"byte_limit", 2, 1, [][]byte{counter((86545430<<32)+1, 1545454<<32)}, damage},
		{"absent_binding", 3, 2, [][]byte{nil}, schemaErr},
		{"malformed_binding", 3, 2, [][]byte{make([]byte, 133)}, schemaErr},
		{"pre_genesis_count", 3, 2, [][]byte{binding(pre)}, damage},
		{"pre_genesis_assurance", 3, 1, [][]byte{counter(0, 0), binding(imported(pre, db, 3, mdbx.TreeOriginalCurrentV1, 0xaa))}, damage},
		{"wrong_role", 3, 2, [][]byte{binding(imported(cur, db, 3, mdbx.TreeOriginalLagV1, 0xaa))}, damage},
		{"future_import", 3, 2, [][]byte{binding(imported(cur, db, 6, mdbx.TreeOriginalCurrentV1, 0xaa))}, damage},
		{"future_lag_import", 5, 4, [][]byte{binding(imported(lag, db, 6, mdbx.TreeOriginalLagV1, 0xaa))}, damage},
		{"low_gap_310", 4, 3, [][]byte{counter(310, 1)}, damage},
		{"high_gap_65594", 4, 3, [][]byte{counter(65594, 1)}, damage},
		{"high_gap_65595", 4, 3, [][]byte{counter(65595, 1)}, damage},
		{"total_gap_131190", 2, 1, [][]byte{counter(131190, 2)}, damage},
		{"total_gap_131191", 2, 1, [][]byte{counter(131191, 2)}, damage},
		{"branch_depth", 3, 1, [][]byte{counter(168, 3), binding(deep)}, damage},
		{"growth", 3, 1, [][]byte{counter(6*773120+1, 100), binding(first)}, damage},
		{"genesis_at_height", 5, 4, [][]byte{binding(badGenesis)}, damage},
		{"wrong_genesis", 3, 2, [][]byte{binding(wrongGenesis)}, damage},
		{"lag_height", 5, 4, [][]byte{binding(ahead)}, damage},
		{"equal_hash", 5, 4, [][]byte{binding(equalHash)}, damage},
		{"height_entries", 3, 1, [][]byte{counter((15841*1545454+1)*56, 15841*1545454+1), binding(conditional)}, damage},
		{"height_bytes", 3, 1, [][]byte{counter(15841*86545430+1, 15841*1545454), binding(conditional)}, damage},
		{"zero_top", 3, 1, [][]byte{counter(0, 0), binding(zeroTop)}, damage},
		{"zero_digest", 3, 1, [][]byte{counter(0, 0), binding(badDigest)}, damage},
		{"one_top", 3, 1, [][]byte{counter(56, 1), binding(cur)}, damage},
		{"many_top", 5, 3, [][]byte{counter(112, 2), binding(lag)}, damage},
		{"lag_counter", 4, 3, [][]byte{nil}, damage},
		{"lag_binding", 5, 4, [][]byte{nil}, schemaErr},
		{"target_current", 6, 5, [][]byte{binding(pre)}, damage},
		{"target_lag", 7, 6, [][]byte{make([]byte, 133)}, damage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := seedImageRetry(t, 7)
			for i, value := range tc.values {
				raw(t, w, rows[tc.first+i], value)
			}
			result := selectedSideIntegrity
			if tc.cause == nil {
				result = entryReadIO
			}
			checkImageEntryRead(t, w, t.Context(), cfg, 1, rows[tc.fault], nil, result, tc.cause, 0)
			if tc.first >= 5 {
				checkImageEntryRead(t, w, t.Context(), caller, 9, rows[tc.fault], nil, selectedSideIntegrity, damage, 0)
				checkImageEntryRead(t, w, t.Context(), imageEntryConfigFor(&other, 1), 9, rows[tc.fault], nil, selectedSideIntegrity, damage, 0)
			}
		})
	}
	for n, field := range []string{"database", "chain", "genesis"} {
		for _, roles := range []string{"current", "lag", "both"} {
			t.Run(field+"/"+roles, func(t *testing.T) {
				w := seedImageRetry(t, 7)
				fault := rows[3]
				if roles == "lag" {
					fault = rows[5]
				}
				for i, root := range []mdbx.RootBindingV1{cur, lag} {
					if i == 0 && roles == "lag" || i == 1 && roles == "current" {
						continue
					}
					fields := []*[32]byte{&root.DatabaseID, &root.ChainID, &root.GenesisHash}
					*fields[n] = testHashByte(0xfa)
					raw(t, w, rows[2+i*2], binding(root))
				}
				checkImageEntryRead(t, w, t.Context(), caller, 9, fault, nil, selectedSideIntegrity, errImageEnvelopeInvalid, 0)
			})
		}
	}
	t.Run("bad_request", func(t *testing.T) {
		w := seedImageRetry(t, 7)
		raw(t, w, rows[2], nil)
		checkImageEntryRead(t, w, t.Context(), imageEntryConfigFor(&other, 1), 9, nil, nil, selectedSideIntegrity, schemaErr, 0)
	})
	for i := range rows[:7] {
		t.Run(fmt.Sprintf("width_%x", rows[i]), func(t *testing.T) {
			w := seedImageRetry(t, 7)
			raw(t, w, rows[i], []byte{1})
			checkImageEntryRead(t, w, t.Context(), cfg, 1, nil, rows[i], selectedSideIntegrity, nil, 0)
			if i != 0 {
				ok, err := mdbx.FixtureRawRowEqual(w.store, 0, rows[i], []byte{1})
				logicalMDBXAssert(t, ok && err == nil, "raw row %x changed: %v", rows[i], err)
			}
		})
	}
	checkImageEntryRead(t, seedImageRetry(t, math.MaxUint64-2), t.Context(), cfg, 9, btMeta(0x11, math.MaxUint64-1), nil, entryReadIO, nil, 0)
	for _, id := range []uint64{math.MaxUint64 - 1, math.MaxUint64} {
		w, key := seedImageRetry(t, math.MaxUint64-1), btMeta(0x11, id)
		raw(t, w, key, binding(pre))
		checkImageEntryRead(t, w, t.Context(), cfg, 1, key, nil, selectedSideInvariant, errImageEntrySeqExhausted, 1)
		raw(t, w, rows[4], nil)
		checkImageEntryRead(t, w, t.Context(), cfg, 1, nil, nil, selectedSideIntegrity, schemaErr, 0)
	}
}

func TestImageEntryFixtureReadDispatch(t *testing.T) {
	profile := mdbx.StorageProfilePrunedV1
	intent := imageEntryIntentFor(testHashByte(0x71), profile, false, ImageReplacementNoneV1)
	cfg := imageEntryConfigFor(nil, 1)
	counter := btMeta(0x10, 1)
	for _, tc := range append(imageCarrierMismatches(intent.DatabaseID, testHashByte(0x99)),
		imageCarrierCase{"missing", nil, replayEntryRecovery, errImageEntryMissingCarrier},
		imageCarrierCase{"invalid", []byte{0xff}, selectedSideIntegrity, errImageEnvelopeInvalid}) {
		t.Run(tc.name, func(t *testing.T) {
			w := newImageEntryWorld(t, 0x71)
			imageEntrySeedPending(t, w, profile, profile, 5, tc.carrier, nil)
			checkImageEntryRead(t, w, t.Context(), cfg, 1, counter, nil, tc.result, tc.cause, 0)
		})
	}
	w, _ := imageEntryFixtureWorld(t, true)
	checkImageEntryRead(t, w, t.Context(), cfg, 1, counter, nil, entryReadIO, nil, 0)
	w, _ = imageEntryFixtureWorld(t, false)
	checkImageEntryRead(t, w, t.Context(), cfg, 1, counter, nil, replayEntryRecovery, errImageEntryMissingIntent, 0)
	w.seedCheckpoint(t, testValidCheckpoint(intent, mdbx.TreeProgressCompleteV1, true, nil), true)
	checkImageEntryRead(t, w, t.Context(), cfg, 1, counter, nil, replayEntryRecovery, errImageEntryPhaseIllegal, 0)
	for _, env := range []mdbx.TreeAuthorityV1{rtStable(), imageEntryPruneRecoveryEnv(logicalMDBXMust(intent.Encode()))} {
		w := imageEntryWithEnvelope(t, 0x71, env)
		checkImageEntryRead(t, w, t.Context(), cfg, 1, counter, nil, replayEntryRecovery, errImageEntryPhaseIllegal, 0)
	}
	for _, replay := range []bool{false, true} {
		w := newImageEntryWorld(t, 0x71)
		foreign := imageEntryIntentFor(testHashByte(0x99), profile, false, ImageReplacementNoneV1)
		if replay {
			w.seedCheckpoint(t, testValidCheckpoint(foreign, mdbx.TreeProgressPartialV1, false, nil), true)
		} else {
			w.seedEnvelope(t, rtStable())
		}
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, []byte{3}, foreign.DatabaseID[:]) == nil, "seed foreign identity")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		request := imageEntryConfigFor(&foreign, 1)
		checkImageEntryRead(t, w, &imageEntryCancelAfterPreflightCtx{Context: ctx, cancel: cancel}, request, 1, []byte{3}, nil, wantImageEntryCancellation, context.Canceled, 0)
		checkImageEntryRead(t, w, t.Context(), request, 1, counter, nil, selectedSideIntegrity, errImageEntryDatabaseMismatch, 0)
	}
}

func TestImageEntryFixtureProtectWindowUnwindAndZeroWriteRestart(t *testing.T) {
	observe := func(t *testing.T, w *imageEntryWorld, ctx context.Context, view *imageEntryView, cfg *ImageEntryConfigV1, commit bool, abortRel int) ImageEntryOutcomeV1 {
		t.Helper()
		var out ImageEntryOutcomeV1
		var wrote, aborted, badHold atomic.Bool
		obs, err := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
			_, rel := view.counts()
			switch site {
			case 3:
				wrote.Store(true)
				if live := mdbx.FixtureReservationLive(w.owner); !view.held.Load() || rel != 0 || live < 2*mdbx.MaxMetadataBytes || live > mdbx.LaneMaxBytes {
					badHold.Store(true)
				}
			case 4, 5:
				aborted.Store(true)
				if view.held.Load() != (abortRel == 0) || rel != abortRel {
					badHold.Store(true)
				}
			}
		}, func() { out = w.run(t, ctx, view, cfg, 0) })
		logicalMDBXAssert(t, err == nil && (obs.Writes > 0) == commit && wrote.Load() == commit && aborted.Load() && !badHold.Load(), "protect window: %v %+v write=%v abort=%v bad hold=%v", err, obs, wrote.Load(), aborted.Load(), badHold.Load())
		return out
	}
	for _, retry := range []bool{false, true} {
		name, _ := imageEntryModeName(retry)
		t.Run("protect_held_across_commit/"+name, func(t *testing.T) {
			w, cfg := imageEntryFixtureWorld(t, retry)
			view := &imageEntryView{version: 1}
			out := observe(t, w, context.Background(), view, cfg, true, 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Err == nil && out.Session != nil && prot == 1 && rel == 1 && !view.held.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "protect window %s: %+v (%d/%d)", name, out, prot, rel)
		})
	}
	t.Run("unwind_releases_protect_and_caller_hold", func(t *testing.T) {
		w, cfg := imageEntryFixtureWorld(t, false)
		pre, view := w.snapshot(t), &imageEntryView{version: 1}
		marker := errors.New("injected write panic")
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			_, _ = mdbx.FixturePairReadObservation(w.store, func(site uint32) {
				if site == 3 {
					panic(marker)
				}
			}, func() { _ = w.run(t, context.Background(), view, cfg, 0) })
		}()
		prot, rel := view.counts()
		recoveredErr, ok := recovered.(error)
		logicalMDBXAssert(t, ok && errors.Is(recoveredErr, marker) && prot == 1 && rel == 1 && !view.held.Load() && mdbx.FixtureReservationLive(w.owner) == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "unwind cleanup: %v (%d/%d) live=%d", recovered, prot, rel, mdbx.FixtureReservationLive(w.owner))
	})
	t.Run("restart_reuse_performs_zero_native_writes", func(t *testing.T) {
		w, cfg := imageEntryFixtureWorld(t, false)
		logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 1}, cfg, 0).Decision == ImageEntryDecisionFirstInstallV1, "seed restart")
		pre, view := w.snapshot(t), &imageEntryView{version: 1}
		var out ImageEntryOutcomeV1
		ev, err := mdbx.FixtureSelectedDamage(w.store, w.owner, mdbx.SelectedDamageGetEIO, 0, btMeta(0x10, 1), func() { out = w.run(t, t.Context(), view, cfg, 0) })
		logicalMDBXAssert(t, err != nil && err.Error() == "selected damage fixture site was not reached exactly as armed", "restart read active counters: %v", err)
		prot, rel := view.counts()
		logicalMDBXAssert(t, out.Decision == ImageEntryDecisionRestartReuseV1 && out.Result == "" && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Err == nil && out.Checkpoint != nil && out.Session == nil && prot == 0 && rel == 0 && !view.held.Load() && ev.BeginWrite == 0 && ev.Commits == 0 && ev.Faults == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "restart native probe: %+v %+v (%d/%d)", out, ev, prot, rel)
	})
	for _, retry := range []bool{false, true} {
		modeName, _ := imageEntryModeName(retry)
		t.Run("protect_held_across_planner_refusal_abort/"+modeName, func(t *testing.T) {
			for _, tc := range []struct {
				result         string
				want           error
				version, limit uint64
				onAbort        int
			}{
				{selectedSideCapacity, errImageEntryAuthorityLimit, 1, 256, 0},
				{wantImageEntryCancellation, context.Canceled, 1, mdbx.MaxMetadataBytes, 0},
				{replayEntryStale, errImageEntryStaleView, 2, mdbx.MaxMetadataBytes, 1},
			} {
				w, cfg := imageEntryFixtureWorld(t, retry)
				pre, view := w.snapshot(t), &imageEntryView{version: tc.version}
				cfg.Limits.MaxAuthorityBytes = tc.limit
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if errors.Is(tc.want, context.Canceled) {
					view.onProt = cancel
				}
				errCalls, projected := 0, false
				guard := &imageEntryGuardCtx{Context: ctx, held: &view.held, onErr: func() {
					errCalls++
					if ctx.Err() != nil {
						live := mdbx.FixtureReservationLive(w.owner)
						projected = !view.held.Load() && live >= 2*mdbx.MaxMetadataBytes && live <= mdbx.LaneMaxBytes-imageEntryNativeHeadroom && live == imageEntryCallerHoldBytes
					}
				}}
				out := observe(t, w, guard, view, cfg, false, tc.onAbort)
				p, r := view.counts()
				assertImageEntryOldRefusal(t, w, pre, out, p, r, view.held.Load(), 1, 1, tc.result, tc.want, tc.result)
				_, present := w.readAuthority(t)
				logicalMDBXAssert(t, present == retry && !guard.errUnderHold.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "abort state %s presence=%v", tc.result, present)
				if errors.Is(tc.want, context.Canceled) {
					logicalMDBXAssert(t, errCalls == 2 && projected, "cancellation projection calls=%d active=%v", errCalls, projected)
				}
			}
		})
	}
}

func TestImageEntryFixtureCancelAtNativeWrite(t *testing.T) {
	for _, retry := range []bool{false, true} {
		name, wantDec := imageEntryModeName(retry)
		t.Run(name, func(t *testing.T) {
			w, cfg := imageEntryFixtureWorld(t, retry)
			view := &imageEntryView{version: 1}
			cctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gctx := &imageEntryGuardCtx{Context: cctx, held: &view.held}
			var out ImageEntryOutcomeV1
			var sawWrite atomic.Bool
			obs, err := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
				if site == 3 {
					sawWrite.Store(true)
					cancel()
				}
			}, func() { out = w.run(t, gctx, view, cfg, 0) })
			prot, rel := view.counts()
			logicalMDBXAssert(t, err == nil && obs.Writes > 0 && sawWrite.Load() && errors.Is(cctx.Err(), context.Canceled), "cancel at native write %s: err=%v obs=%+v saw=%v ctxErr=%v", name, err, obs, sawWrite.Load(), cctx.Err())
			g := uint64(3) + 2*uint64(boolByte(retry))
			assertImageEntryCleanCommit(t, w, out, wantDec, ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: g, TargetLagID: g + 1}, true)
			logicalMDBXAssert(t, prot == 1 && rel == 1 && !view.held.Load() && !gctx.errUnderHold.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "cancel at native write post-state %s: (%d/%d) held=%v errUnderHold=%v live=%d", name, prot, rel, view.held.Load(), gctx.errUnderHold.Load(), mdbx.FixtureReservationLive(w.owner))
		})
	}
}
