//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

func imageEntryFixtureWorld(t *testing.T, retry bool) (*imageEntryWorld, *ImageEntryConfigV1) {
	t.Helper()
	w := newImageEntryWorld(t, 0x71)
	intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
	if retry {
		carrier, err := intent.Encode()
		logicalMDBXAssert(t, err == nil, "encode fixture carrier: %v", err)
		imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, 5, carrier, nil)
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

func (w *imageEntryWorld) reopenClosed(t *testing.T) {
	t.Helper()
	reopened, err := mdbx.OpenTreeV1(w.path, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "OpenTreeV1 without prior Close failed: %v", err)
	w.store = reopened
}

func (w *imageEntryWorld) assertClosedCorruptReopen(t *testing.T, label string) {
	t.Helper()
	reopened, err := mdbx.OpenTreeV1(w.path, w.cfg, w.dbID)
	if reopened != nil {
		_ = reopened.Close()
	}
	logicalMDBXAssert(t, reopened == nil, "%s reopened corrupt store unexpectedly", label)
	replayEngineClass(t, err, mdbx.EngineIntegrity, label+" reopen after close")
}

func assertImageEntryTerminalClosedRefusal(t *testing.T, w *imageEntryWorld, cfg *ImageEntryConfigV1, wantTruth mdbx.CommitTruth, wantRes string, wantErr error) {
	t.Helper()
	view := &imageEntryView{version: 1}
	again := w.run(t, context.Background(), view, cfg, 0)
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
	view := &imageEntryView{version: 1}
	again := w.run(t, context.Background(), view, cfg, 0)
	prot, rel := view.counts()
	logicalMDBXAssert(t, again.Decision == ImageEntryDecisionNoneV1 && again.Result == wantResult && again.CanonicalTruth == "OLD" && again.Truth == mdbx.CommitTruthOld && again.Stage == mdbx.UpdateStagePrewrite && again.Checkpoint == nil && again.Session == nil && replaySameErr(again.Err, wantErr) && prot == 0 && rel == 0 && !view.held.Load(), "second entry after abort EIO: %+v wantRes=%q (%d/%d)", again, wantResult, prot, rel)
}

func TestImageEntryFixtureCrossingAndTerminalRefusal(t *testing.T) {
	for _, retry := range []bool{false, true} {
		modeName := "first_install"
		wantDec := ImageEntryDecisionFirstInstallV1
		if retry {
			modeName, wantDec = "retry", ImageEntryDecisionRetryV1
		}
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
				assertImageEntryTerminalClosedRefusal(t, w, cfg, tc.truth, selectedSideCapacity, out.Err)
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
		modeName, putKey := "first_install", btMeta(0x10, 1)
		if retry {
			modeName, putKey = "retry", btMeta(0x10, 5)
		}
		t.Run(modeName+"/begin_eio", func(t *testing.T) {
			w, cfg := imageEntryFixtureWorld(t, retry)
			pre := w.snapshot(t)
			view := &imageEntryView{version: 1}
			out, ev := imageEntryArmed(t, w, view, cfg, mdbx.SelectedDamageBeginEIO, nil)
			prot, rel := view.counts()
			logicalMDBXAssert(t, ev.Faults == 1 && ev.BeginWrite == 0 && prot == 0 && rel == 0 && !view.held.Load() && out.Decision == ImageEntryDecisionNoneV1 && out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)" && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil, "begin eio: %+v (%d/%d)", out, prot, rel)
			replayEngineClass(t, out.Err, mdbx.EngineIO, "begin eio")
			assertImageEntryTerminalClosedRefusal(t, w, cfg, mdbx.CommitTruthOld, "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", out.Err)
			w.reopenClosed(t)
			logicalMDBXAssert(t, reflect.DeepEqual(pre, w.snapshot(t)), "begin eio changed image")
		})
		t.Run(modeName+"/write_begin_txn_full", func(t *testing.T) {
			w, cfg := imageEntryFixtureWorld(t, retry)
			pre := w.snapshot(t)
			view := &imageEntryView{version: 1}
			out, ev := imageEntryArmed(t, w, view, cfg, mdbx.SelectedDamageWriteBeginTxnFull, nil)
			prot, rel := view.counts()
			logicalMDBXAssert(t, ev.Faults == 1 && ev.BeginWrite == 1 && ev.Commits == 0 && prot == 1 && rel == 1 && !view.held.Load() && out.Decision == ImageEntryDecisionNoneV1 && out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)" && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil, "write begin: %+v (%d/%d)", out, prot, rel)
			replayEngineClass(t, out.Err, mdbx.EngineTransaction, "write begin")
			assertImageEntryTerminalClosedRefusal(t, w, cfg, mdbx.CommitTruthOld, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", out.Err)
			w.reopenClosed(t)
			logicalMDBXAssert(t, reflect.DeepEqual(pre, w.snapshot(t)), "write begin changed image")
		})
		for _, pt := range []struct {
			name string
			key  []byte
		}{{"put_eio_precommit", putKey}, {"put_eio_precommit_authority", []byte{0x02}}} {
			t.Run(modeName+"/"+pt.name, func(t *testing.T) {
				w, cfg := imageEntryFixtureWorld(t, retry)
				pre := w.snapshot(t)
				view := &imageEntryView{version: 1}
				out, ev := imageEntryArmed(t, w, view, cfg, mdbx.SelectedDamagePutEIO, pt.key)
				prot, rel := view.counts()
				logicalMDBXAssert(t, ev.Faults == 1 && ev.Commits == 0 && prot == 1 && rel == 1 && !view.held.Load() && out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSidePrecommit && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit && out.Checkpoint == nil && out.Session == nil, "%s: %+v (%d/%d)", pt.name, out, prot, rel)
				replayEngineClass(t, out.Err, mdbx.EngineIO, pt.name)
				assertImageEntryTerminalClosedRefusal(t, w, cfg, mdbx.CommitTruthOld, "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", out.Err)
				w.reopenClosed(t)
				logicalMDBXAssert(t, reflect.DeepEqual(pre, w.snapshot(t)), "%s changed image", pt.name)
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
			assertImageEntryTerminalClosedRefusal(t, w, cfg, mdbx.CommitTruthOld, replayEntryStale, out.Err)
			w.assertClosedCorruptReopen(t, modeName+"/snapshot_drift_stale")
		})
	}
	// Abort EIO joined with planner decision preserves recovery_artifact vs storage_io for restart reuse, and retains the raw error on the closed Store.
	t.Run("abort_eio_joined_with_sentinel", func(t *testing.T) {
		wStable := newImageEntryWorld(t, 0x72)
		wStable.seedEnvelope(t, rtStable())
		preStable := wStable.snapshot(t)
		stableCfg := imageEntryConfigFor(nil, 1)
		viewRec := &imageEntryView{version: 1}
		outRec, evRec := imageEntryArmed(t, wStable, viewRec, stableCfg, mdbx.SelectedDamageAbortEIO, nil)
		protRec, relRec := viewRec.counts()
		logicalMDBXAssert(t, evRec.Faults == 1 && outRec.Decision == ImageEntryDecisionNoneV1 && outRec.Result == replayEntryRecovery && outRec.CanonicalTruth == "OLD" && outRec.Truth == mdbx.CommitTruthOld && outRec.Stage == mdbx.UpdateStagePrewrite && outRec.Session == nil && outRec.Checkpoint == nil && protRec == 0 && relRec == 0, "abort eio recovery: %+v (%d/%d)", outRec, protRec, relRec)
		assertImageEntryJoinedAbortCauses(t, outRec.Err)
		assertImageEntryJoinedAbortRetained(t, wStable, stableCfg, outRec.Err, selectedSideInvariant)
		wStable.reopenClosed(t)
		logicalMDBXAssert(t, reflect.DeepEqual(preStable, wStable.snapshot(t)), "abort eio recovery changed image")

		wRes, cfgRes := imageEntryFixtureWorld(t, false)
		logicalMDBXAssert(t, wRes.run(t, context.Background(), &imageEntryView{version: 1}, cfgRes, 0).Decision == ImageEntryDecisionFirstInstallV1, "seed restart")
		preRes := wRes.snapshot(t)
		viewRes := &imageEntryView{version: 1}
		outRes, evRes := imageEntryArmed(t, wRes, viewRes, cfgRes, mdbx.SelectedDamageAbortEIO, nil)
		protRes, relRes := viewRes.counts()
		logicalMDBXAssert(t, evRes.Faults == 1 && outRes.Decision == ImageEntryDecisionNoneV1 && outRes.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)" && outRes.CanonicalTruth == "OLD" && outRes.Truth == mdbx.CommitTruthOld && outRes.Stage == mdbx.UpdateStagePrewrite && outRes.Err != nil && outRes.Session == nil && outRes.Checkpoint == nil && protRes == 0 && relRes == 0, "abort eio restart: %+v (%d/%d)", outRes, protRes, relRes)
		assertImageEntryJoinedAbortCauses(t, outRes.Err)
		assertImageEntryJoinedAbortRetained(t, wRes, cfgRes, outRes.Err, selectedSideInvariant)
		wRes.reopenClosed(t)
		logicalMDBXAssert(t, reflect.DeepEqual(preRes, wRes.snapshot(t)), "abort eio restart changed image")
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
	encodedPending, err := validPending.Encode()
	logicalMDBXAssert(t, err == nil, "encode valid pending: %v", err)
	// Remove PendingTargetProfile while keeping the inner authority and carrier well-formed so DecodeTreeAuthorityV1 fails phase validation.
	innerStart := 22
	innerLen := int(binary.BigEndian.Uint32(encodedPending[18:22]))
	noPendIdx := innerStart + innerLen - 5
	logicalMDBXAssert(t, bytes.Equal(encodedPending[noPendIdx:innerStart+innerLen], []byte{1, byte(mdbx.StorageProfilePrunedV1), 0, 0, 0}), "unexpected outer options tail: %x", encodedPending[noPendIdx:innerStart+innerLen])
	rawNoPending := make([]byte, 0, len(encodedPending)-1)
	rawNoPending = append(rawNoPending, encodedPending[:noPendIdx]...)
	rawNoPending = append(rawNoPending, 0)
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
		{"inner_authority_version_2", rawInnerVer2},
		{"empty_0x02", []byte{}},
		{"oversized_0x02", make([]byte, mdbx.MaxMetadataBytes+1)},
		{"none_recovery_missing_pending_profile", rawNoPending},
	} {
		t.Run("corrupt_0x02_beats_H15119_and_stale_view/"+tc.name, func(t *testing.T) {
			w := newImageEntryWorld(t, 0x73)
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, []byte{2}, tc.bytes) == nil, "seed corrupt 0x02")
			lowIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
			lowIntent.Target.TipHeight = 15119
			view := &imageEntryView{version: 99}
			cfg := imageEntryConfigFor(&lowIntent, 1)
			out := w.run(t, context.Background(), view, cfg, 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideIntegrity && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil && prot == 0 && rel == 0 && !view.held.Load(), "corrupt 0x02 %s: %+v (%d/%d)", tc.name, out, prot, rel)
			replayEngineClass(t, out.Err, mdbx.EngineIntegrity, tc.name)
			assertImageEntryTerminalClosedRefusal(t, w, cfg, mdbx.CommitTruthOld, selectedSideIntegrity, out.Err)
			w.assertClosedCorruptReopen(t, tc.name)
		})
	}

	// Transient EngineIO on 0x02, empty census 0x00, and 0x03 preserves storage_io, closes Store without durable latch, and allows clean entry after reopen.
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
			pre := w.snapshot(t)
			view := &imageEntryView{version: 1}
			out, ev := imageEntryArmed(t, w, view, cfg, mdbx.SelectedDamageGetEIO, tc.key)
			prot, rel := view.counts()
			logicalMDBXAssert(t, ev.Faults == 1 && prot == 0 && rel == 0 && !view.held.Load() && out.Decision == ImageEntryDecisionNoneV1 && out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)" && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil, "%s: %+v (%d/%d)", tc.name, out, prot, rel)
			replayEngineClass(t, out.Err, mdbx.EngineIO, tc.name)
			assertImageEntryTerminalClosedRefusal(t, w, cfg, mdbx.CommitTruthOld, "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", out.Err)
			w.reopenClosed(t)
			logicalMDBXAssert(t, reflect.DeepEqual(pre, w.snapshot(t)), "%s mutated preimage after reopen", tc.name)
			reopenedOut := w.run(t, context.Background(), &imageEntryView{version: 1}, cfg, 0)
			logicalMDBXAssert(t, reopenedOut.Decision == tc.wantDec && reopenedOut.CanonicalTruth == "NEW" && reopenedOut.Err == nil && reopenedOut.Session != nil && reopenedOut.Session.IsValid(), "%s reopened entry failed: %+v", tc.name, reopenedOut)
		})
	}

	// Absent or zero-32-byte meta 0x03 on a present-0x02 store returns canonical integrity while leaving Store open.
	t.Run("missing_meta_0x03_on_present_store", func(t *testing.T) {
		w, cfg := imageEntryFixtureWorld(t, true)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 0, []byte{3}) == nil, "delete meta 0x03")
		pre := w.snapshot(t)
		view := &imageEntryView{version: 1}
		out := w.run(t, context.Background(), view, cfg, 0)
		prot, rel := view.counts()
		logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideIntegrity && errors.Is(out.Err, errImageEntryMissingDBID) && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil && prot == 0 && rel == 0 && !view.held.Load() && reflect.DeepEqual(pre, w.snapshot(t)), "missing 0x03: %+v (%d/%d)", out, prot, rel)
		_, present := w.readAuthority(t)
		logicalMDBXAssert(t, present, "missing 0x03 closed store")
	})

	t.Run("zero_meta_0x03_on_present_and_empty_stores", func(t *testing.T) {
		seedEnv := func(dbTag byte, env mdbx.TreeAuthorityV1) *imageEntryWorld {
			w := newImageEntryWorld(t, dbTag)
			w.seedEnvelope(t, env)
			return w
		}
		pend := mdbx.StorageProfilePrunedV1
		wPendingNoCar := newImageEntryWorld(t, 0x74)
		imageEntrySeedPending(t, wPendingNoCar, pend, pend, 5, nil, nil)
		wGen := newImageEntryWorld(t, 0x74)
		wGen.seedEnvelope(t, imageEntryGenReplayEnv(imageEntryIntentFor(wGen.dbID, pend, false, ImageReplacementNoneV1).Target))
		wRetryCar, _ := imageEntryFixtureWorld(t, true)
		wReplayImg, cfgReplayImg := imageEntryFixtureWorld(t, false)
		logicalMDBXAssert(t, wReplayImg.run(t, context.Background(), &imageEntryView{version: 1}, cfgReplayImg, 0).Decision == ImageEntryDecisionFirstInstallV1, "seed replay zero 0x03")
		for _, tc := range []struct {
			name string
			w    *imageEntryWorld
		}{
			{"none_stable", seedEnv(0x74, rtStable())},
			{"prune_gc_stable", seedEnv(0x74, rtPrune())},
			{"prune_gc_recovery_no_carrier", seedEnv(0x74, imageEntryPruneRecoveryEnv(nil))},
			{"ordinary_apply", seedEnv(0x74, imageEntryOrdinaryEnv())},
			{"genesis_replay", wGen},
			{"none_recovery_no_carrier", wPendingNoCar},
			{"none_recovery_with_carrier", wRetryCar},
			{"replay_image_partial", wReplayImg},
		} {
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(tc.w.store, 0, []byte{3}, make([]byte, 32)) == nil, "seed zero 0x03 %s", tc.name)
			pre := tc.w.snapshot(t)
			view := &imageEntryView{version: 1}
			out := tc.w.run(t, context.Background(), view, imageEntryConfigFor(nil, 1), 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideIntegrity && errors.Is(out.Err, errImageEntryMissingDBID) && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil && prot == 0 && rel == 0 && !view.held.Load() && reflect.DeepEqual(pre, tc.w.snapshot(t)), "zero 0x03 %s: %+v (%d/%d)", tc.name, out, prot, rel)
			_, present := tc.w.readAuthority(t)
			logicalMDBXAssert(t, present, "zero 0x03 %s closed store", tc.name)
		}
		// Zero 32-byte meta 0x03 on an empty store fails treeEmptyCensus with EngineIntegrity and closes Store.
		wEmpty, cfgEmpty := imageEntryFixtureWorld(t, false)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wEmpty.store, 0, []byte{3}, make([]byte, 32)) == nil, "seed zero 0x03 empty")
		emptyView := &imageEntryView{version: 1}
		emptyOut := wEmpty.run(t, context.Background(), emptyView, cfgEmpty, 0)
		eProt, eRel := emptyView.counts()
		logicalMDBXAssert(t, emptyOut.Decision == ImageEntryDecisionNoneV1 && emptyOut.Result == selectedSideIntegrity && emptyOut.CanonicalTruth == "OLD" && emptyOut.Truth == mdbx.CommitTruthOld && emptyOut.Stage == mdbx.UpdateStagePrewrite && emptyOut.Checkpoint == nil && emptyOut.Session == nil && eProt == 0 && eRel == 0 && !emptyView.held.Load(), "zero 0x03 empty: %+v (%d/%d)", emptyOut, eProt, eRel)
		replayEngineClass(t, emptyOut.Err, mdbx.EngineIntegrity, "zero 0x03 empty")
		assertImageEntryTerminalClosedRefusal(t, wEmpty, cfgEmpty, mdbx.CommitTruthOld, selectedSideIntegrity, emptyOut.Err)
		wEmpty.assertClosedCorruptReopen(t, "zero 0x03 empty")
	})
}

func TestImageEntryFixtureProtectWindowUnwindAndZeroWriteRestart(t *testing.T) {
	for _, retry := range []bool{false, true} {
		name := "first_install"
		if retry {
			name = "retry"
		}
		t.Run("protect_held_across_commit/"+name, func(t *testing.T) {
			w, cfg := imageEntryFixtureWorld(t, retry)
			view := &imageEntryView{version: 1}
			var out ImageEntryOutcomeV1
			var sawWrite, sawAbort, writeOK, abortOK atomic.Bool
			writeOK.Store(true)
			abortOK.Store(true)
			obs, err := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
				if site == 3 {
					sawWrite.Store(true)
					_, rel := view.counts()
					if live := mdbx.FixtureReservationLive(w.owner); !view.held.Load() || rel != 0 || live < 2*mdbx.MaxMetadataBytes || live > 6*mdbx.MaxMetadataBytes {
						writeOK.Store(false)
					}
				}
				if site == 4 || site == 5 {
					sawAbort.Store(true)
					_, rel := view.counts()
					if !view.held.Load() || rel != 0 {
						abortOK.Store(false)
					}
				}
			}, func() { out = w.run(t, context.Background(), view, cfg, 0) })
			prot, rel := view.counts()
			logicalMDBXAssert(t, err == nil && obs.Writes > 0 && sawWrite.Load() && writeOK.Load() && sawAbort.Load() && abortOK.Load() && out.Err == nil && out.Session != nil && prot == 1 && rel == 1 && !view.held.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "protect window %s: %v %+v saw=(%v,%v) ok=(%v,%v) (%d/%d)", name, err, obs, sawWrite.Load(), sawAbort.Load(), writeOK.Load(), abortOK.Load(), prot, rel)
		})
	}

	t.Run("unwind_releases_protect_and_caller_hold", func(t *testing.T) {
		w, cfg := imageEntryFixtureWorld(t, false)
		pre := w.snapshot(t)
		view := &imageEntryView{version: 1}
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
		pre := w.snapshot(t)
		view := &imageEntryView{version: 1}
		out, ev := imageEntryArmed(t, w, view, cfg, mdbx.SelectedDamageProbeOnly, nil)
		prot, rel := view.counts()
		logicalMDBXAssert(t, out.Decision == ImageEntryDecisionRestartReuseV1 && out.Result == "" && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Err == nil && out.Checkpoint != nil && out.Session == nil && prot == 0 && rel == 0 && !view.held.Load() && ev.BeginWrite == 0 && ev.Commits == 0 && ev.Faults == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "restart native probe: %+v %+v (%d/%d)", out, ev, prot, rel)
	})

	observeAbort := func(t *testing.T, w *imageEntryWorld, ctx context.Context, view *imageEntryView, cfg *ImageEntryConfigV1, wantHeld bool, wantAbortRel int, label string) ImageEntryOutcomeV1 {
		t.Helper()
		var out ImageEntryOutcomeV1
		var sawAbort, abortOK atomic.Bool
		abortOK.Store(true)
		_, err := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
			if site == 4 || site == 5 {
				sawAbort.Store(true)
				_, rel := view.counts()
				if view.held.Load() != wantHeld || rel != wantAbortRel {
					abortOK.Store(false)
				}
			}
		}, func() { out = w.run(t, ctx, view, cfg, 0) })
		logicalMDBXAssert(t, err == nil && sawAbort.Load() && abortOK.Load(), "%s abort protect window: err=%v saw=%v ok=%v", label, err, sawAbort.Load(), abortOK.Load())
		return out
	}

	for _, retry := range []bool{false, true} {
		modeName := "first_install"
		if retry {
			modeName = "retry"
		}
		t.Run("protect_held_across_planner_refusal_abort/"+modeName, func(t *testing.T) {
			// MaxAuthorityBytes refusal keeps current ProtectV1 held through native OLD abort.
			wAuth, cfgAuth := imageEntryFixtureWorld(t, retry)
			preAuth := wAuth.snapshot(t)
			cfgAuth.Limits.MaxAuthorityBytes = 256
			viewAuth := &imageEntryView{version: 1}
			gctxAuth := &imageEntryGuardCtx{Context: context.Background(), held: &viewAuth.held}
			outAuth := observeAbort(t, wAuth, gctxAuth, viewAuth, cfgAuth, true, 0, "authority "+modeName)
			protAuth, relAuth := viewAuth.counts()
			logicalMDBXAssert(t, outAuth.Decision == ImageEntryDecisionNoneV1 && outAuth.Result == selectedSideCapacity && outAuth.CanonicalTruth == "OLD" && outAuth.Truth == mdbx.CommitTruthOld && outAuth.Stage == mdbx.UpdateStagePrewrite && errors.Is(outAuth.Err, errImageEntryAuthorityLimit) && outAuth.Session == nil && outAuth.Checkpoint == nil && protAuth == 1 && relAuth == 1 && !viewAuth.held.Load() && !gctxAuth.errUnderHold.Load() && mdbx.FixtureReservationLive(wAuth.owner) == 0 && reflect.DeepEqual(preAuth, wAuth.snapshot(t)), "authority refusal post-state %s: %+v (%d/%d) live=%d", modeName, outAuth, protAuth, relAuth, mdbx.FixtureReservationLive(wAuth.owner))
			_, presentAuth := wAuth.readAuthority(t)
			logicalMDBXAssert(t, presentAuth == retry, "authority refusal authority presence %s: got=%v want=%v", modeName, presentAuth, retry)

			// Mid-flight cancel after ProtectV1 keeps guard held through OLD abort, releases before ctx.Err, and keeps caller hold live during projection.
			wCan, cfgCan := imageEntryFixtureWorld(t, retry)
			preCan := wCan.snapshot(t)
			cctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			viewCan := &imageEntryView{version: 1, onProt: cancel}
			var sawSentinelErr, sentinelErrOK bool
			var errCalls int
			gctxCan := &imageEntryGuardCtx{
				Context: cctx,
				held:    &viewCan.held,
				onErr: func() {
					errCalls++
					if cctx.Err() != nil {
						sawSentinelErr = true
						live := mdbx.FixtureReservationLive(wCan.owner)
						sentinelErrOK = !viewCan.held.Load() && live >= 2*mdbx.MaxMetadataBytes && live <= 6*mdbx.MaxMetadataBytes
					}
				},
			}
			outCan := observeAbort(t, wCan, gctxCan, viewCan, cfgCan, true, 0, "cancel "+modeName)
			protCan, relCan := viewCan.counts()
			logicalMDBXAssert(t, outCan.Decision == ImageEntryDecisionNoneV1 && outCan.Result == imageEntryCanceledResult && outCan.CanonicalTruth == "OLD" && outCan.Truth == mdbx.CommitTruthOld && outCan.Stage == mdbx.UpdateStagePrewrite && errors.Is(outCan.Err, context.Canceled) && outCan.Session == nil && outCan.Checkpoint == nil && protCan == 1 && relCan == 1 && !viewCan.held.Load() && !gctxCan.errUnderHold.Load() && errCalls == 2 && sawSentinelErr && sentinelErrOK && mdbx.FixtureReservationLive(wCan.owner) == 0 && reflect.DeepEqual(preCan, wCan.snapshot(t)), "cancel refusal post-state %s: %+v (%d/%d) errCalls=%d saw=%v ok=%v live=%d", modeName, outCan, protCan, relCan, errCalls, sawSentinelErr, sentinelErrOK, mdbx.FixtureReservationLive(wCan.owner))
			_, presentCan := wCan.readAuthority(t)
			logicalMDBXAssert(t, presentCan == retry, "cancel refusal authority presence %s: got=%v want=%v", modeName, presentCan, retry)

			// Stale ProtectV1 releases its guard before native OLD abort completes.
			wStale, cfgStale := imageEntryFixtureWorld(t, retry)
			preStale := wStale.snapshot(t)
			viewStale := &imageEntryView{version: 2}
			outStale := observeAbort(t, wStale, context.Background(), viewStale, cfgStale, false, 1, "stale "+modeName)
			protStale, relStale := viewStale.counts()
			logicalMDBXAssert(t, outStale.Decision == ImageEntryDecisionNoneV1 && outStale.Result == replayEntryStale && outStale.CanonicalTruth == "OLD" && outStale.Truth == mdbx.CommitTruthOld && outStale.Stage == mdbx.UpdateStagePrewrite && errors.Is(outStale.Err, errImageEntryStaleView) && outStale.Session == nil && outStale.Checkpoint == nil && protStale == 1 && relStale == 1 && !viewStale.held.Load() && mdbx.FixtureReservationLive(wStale.owner) == 0 && reflect.DeepEqual(preStale, wStale.snapshot(t)), "stale refusal post-state %s: %+v (%d/%d) live=%d", modeName, outStale, protStale, relStale, mdbx.FixtureReservationLive(wStale.owner))
			_, presentStale := wStale.readAuthority(t)
			logicalMDBXAssert(t, presentStale == retry, "stale refusal authority presence %s: got=%v want=%v", modeName, presentStale, retry)
		})
	}
}

func TestImageEntryFixtureCancelAtNativeWrite(t *testing.T) {
	for _, tc := range []struct {
		name    string
		retry   bool
		wantDec ImageEntryDecisionV1
		tCur    uint64
		tLag    uint64
	}{
		{"first_install", false, ImageEntryDecisionFirstInstallV1, 3, 4},
		{"retry", true, ImageEntryDecisionRetryV1, 5, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, cfg := imageEntryFixtureWorld(t, tc.retry)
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
			logicalMDBXAssert(t, err == nil && obs.Writes > 0 && sawWrite.Load() && errors.Is(cctx.Err(), context.Canceled), "cancel at native write %s: err=%v obs=%+v saw=%v ctxErr=%v", tc.name, err, obs, sawWrite.Load(), cctx.Err())
			wantDest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: tc.tCur, TargetLagID: tc.tLag}
			assertImageEntryCleanCommit(t, w, out, tc.wantDec, wantDest, true)
			logicalMDBXAssert(t, prot == 1 && rel == 1 && !view.held.Load() && !gctx.errUnderHold.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "cancel at native write post-state %s: (%d/%d) held=%v errUnderHold=%v live=%d", tc.name, prot, rel, view.held.Load(), gctx.errUnderHold.Load(), mdbx.FixtureReservationLive(w.owner))
		})
	}
}
