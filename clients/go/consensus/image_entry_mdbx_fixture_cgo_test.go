//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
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
		return w, imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 1)
	}
	return w, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1)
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

func assertImageEntryTerminalClosedRefusal(t *testing.T, w *imageEntryWorld, cfg *ImageEntryConfigV1, wantTruth mdbx.CommitTruth, wantErr error) {
	t.Helper()
	view := &imageEntryView{version: 1}
	again := w.run(t, context.Background(), view, cfg, 0)
	prot, rel := view.counts()
	logicalMDBXAssert(t, again.Decision == ImageEntryDecisionNoneV1 && again.CanonicalTruth == "OLD" && again.Truth == wantTruth && again.Stage == mdbx.UpdateStagePrewrite && again.Session == nil && replaySameErr(again.Err, wantErr) && prot == 0 && rel == 0, "terminal-closed prewrite refusal: %+v prot=%d", again, prot)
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
				assertImageEntryTerminalClosedRefusal(t, w, cfg, tc.truth, out.Err)
				if tc.scenario != mdbx.SelectedDamageCommitThird {
					w.reopen(t)
					wantImg := pre
					if tc.truth == mdbx.CommitTruthNew {
						wantImg = post
					}
					if tc.scenario != mdbx.SelectedDamageCommitUnreadable {
						logicalMDBXAssert(t, reflect.DeepEqual(wantImg, w.snapshot(t)), "reopened image mismatch for %s", tc.name)
					}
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
			prot, _ := view.counts()
			logicalMDBXAssert(t, ev.Faults == 1 && ev.BeginWrite == 0 && prot == 0 && out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)" && out.CanonicalTruth == "OLD" && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil, "begin eio: %+v", out)
			replayEngineClass(t, out.Err, mdbx.EngineIO, "begin eio")
			assertImageEntryTerminalClosedRefusal(t, w, cfg, mdbx.CommitTruthOld, out.Err)
			w.reopen(t)
			logicalMDBXAssert(t, reflect.DeepEqual(pre, w.snapshot(t)), "begin eio changed image")
		})
		t.Run(modeName+"/write_begin_txn_full", func(t *testing.T) {
			w, cfg := imageEntryFixtureWorld(t, retry)
			pre := w.snapshot(t)
			view := &imageEntryView{version: 1}
			out, ev := imageEntryArmed(t, w, view, cfg, mdbx.SelectedDamageWriteBeginTxnFull, nil)
			prot, rel := view.counts()
			logicalMDBXAssert(t, ev.Faults == 1 && ev.BeginWrite == 1 && ev.Commits == 0 && prot == 1 && rel == 1 && out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)" && out.CanonicalTruth == "OLD" && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil, "write begin: %+v", out)
			replayEngineClass(t, out.Err, mdbx.EngineTransaction, "write begin")
			w.reopen(t)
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
				logicalMDBXAssert(t, ev.Faults == 1 && ev.Commits == 0 && prot == 1 && rel == 1 && out.Result == selectedSidePrecommit && out.CanonicalTruth == "OLD" && out.Stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit && out.Session == nil, "%s: %+v", pt.name, out)
				replayEngineClass(t, out.Err, mdbx.EngineIO, pt.name)
				w.reopen(t)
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
			logicalMDBXAssert(t, err == nil && drift == 1 && prot == 1 && rel == 1 && out.Result == replayEntryStale && out.CanonicalTruth == "OLD" && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil, "drift: %v %+v", err, out)
			replayEngineClass(t, out.Err, mdbx.EngineStateMismatch, "drift")
		})
	}
	// Abort EIO joined with planner sentinel preserves recovery_artifact vs storage_io for restart reuse.
	t.Run("abort_eio_joined_with_sentinel", func(t *testing.T) {
		wEmpty := newImageEntryWorld(t, 0x72)
		outRec, evRec := imageEntryArmed(t, wEmpty, &imageEntryView{version: 1}, imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 1), mdbx.SelectedDamageAbortEIO, nil)
		logicalMDBXAssert(t, evRec.Faults == 1 && outRec.Result == replayEntryRecovery && outRec.CanonicalTruth == "OLD" && len(genesisMDBXCauses(outRec.Err)) == 2, "abort eio recovery: %+v", outRec)
		wRes, cfgRes := imageEntryFixtureWorld(t, false)
		logicalMDBXAssert(t, wRes.run(t, context.Background(), &imageEntryView{version: 1}, cfgRes, 0).Decision == ImageEntryDecisionFirstInstallV1, "seed restart")
		outRes, evRes := imageEntryArmed(t, wRes, &imageEntryView{version: 1}, cfgRes, mdbx.SelectedDamageAbortEIO, nil)
		logicalMDBXAssert(t, evRes.Faults == 1 && outRes.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)" && outRes.CanonicalTruth == "OLD" && len(genesisMDBXCauses(outRes.Err)) == 2, "abort eio restart: %+v", outRes)
	})
}

func TestImageEntryFixtureCorruptAuthorityAndReadPrecedence(t *testing.T) {
	wBase, _ := imageEntryFixtureWorld(t, true)
	validPending, present := wBase.readAuthority(t)
	logicalMDBXAssert(t, present, "valid pending authority absent")
	encodedPending, err := validPending.Encode()
	logicalMDBXAssert(t, err == nil, "encode valid pending: %v", err)
	// Mutate pending_target_profile presence tag inside NONE/RECOVERY_REQUIRED so DecodeTreeAuthorityV1 rejects it.
	rawNoPending := bytes.Clone(encodedPending)
	innerLen := int(rawNoPending[20])<<8 | int(rawNoPending[21])
	innerStart := 22
	noPendIdx := innerStart + innerLen - 5
	logicalMDBXAssert(t, rawNoPending[noPendIdx] == 1, "expected pending tag 1 at %d got %d", noPendIdx, rawNoPending[noPendIdx])
	rawNoPending[noPendIdx] = 0
	_, decErr := mdbx.DecodeTreeAuthorityV1(rawNoPending)
	logicalMDBXAssert(t, decErr != nil, "corrupted NONE/RECOVERY_REQUIRED unexpectedly decoded")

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
			cfg := imageEntryConfigFor(&lowIntent, mdbx.StorageProfilePrunedV1, 1)
			out := w.run(t, context.Background(), view, cfg, 0)
			prot, _ := view.counts()
			logicalMDBXAssert(t, out.Result == selectedSideIntegrity && out.CanonicalTruth == "OLD" && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil && prot == 0, "corrupt 0x02 %s: %+v prot=%d", tc.name, out, prot)
			replayEngineClass(t, out.Err, mdbx.EngineIntegrity, tc.name)
			assertImageEntryTerminalClosedRefusal(t, w, cfg, mdbx.CommitTruthOld, out.Err)
		})
	}

	// Transient EngineIO on 0x02, empty census 0x00, and 0x03 preserves storage_io and closes Store without integrity latch.
	for _, tc := range []struct {
		name  string
		retry bool
		key   []byte
	}{
		{"get_eio_0x02", true, []byte{2}},
		{"census_eio_0x00", false, []byte{0}},
		{"dbid_eio_0x03", true, []byte{3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, cfg := imageEntryFixtureWorld(t, tc.retry)
			view := &imageEntryView{version: 1}
			out, ev := imageEntryArmed(t, w, view, cfg, mdbx.SelectedDamageGetEIO, tc.key)
			prot, _ := view.counts()
			logicalMDBXAssert(t, ev.Faults == 1 && prot == 0 && out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)" && out.CanonicalTruth == "OLD" && out.Session == nil, "%s: %+v", tc.name, out)
			replayEngineClass(t, out.Err, mdbx.EngineIO, tc.name)
			assertImageEntryTerminalClosedRefusal(t, w, cfg, mdbx.CommitTruthOld, out.Err)
		})
	}

	// Absent or zero-32-byte meta 0x03 on a present-0x02 store returns canonical integrity while leaving Store open.
	t.Run("missing_meta_0x03_on_present_store", func(t *testing.T) {
		w, cfg := imageEntryFixtureWorld(t, true)
		logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, 0, []byte{3}) == nil, "delete meta 0x03")
		out := w.run(t, context.Background(), &imageEntryView{version: 1}, cfg, 0)
		logicalMDBXAssert(t, out.Result == selectedSideIntegrity && errors.Is(out.Err, errImageEntryMissingDBID) && out.CanonicalTruth == "OLD" && out.Session == nil, "missing 0x03: %+v", out)
	})

	t.Run("zero_meta_0x03_on_present_and_empty_stores", func(t *testing.T) {
		seedEnv := func(dbTag byte, env mdbx.TreeAuthorityV1) *imageEntryWorld {
			w := newImageEntryWorld(t, dbTag)
			lit, sErr := env.Encode()
			logicalMDBXAssert(t, sErr == nil, "encode zero-0x03 env: %v", sErr)
			w.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: lit})
			return w
		}
		p1, p2 := mdbx.AuthorityPointV1{Height: 1, BlockHash: testHashByte(0xd1)}, mdbx.AuthorityPointV1{Height: 2, BlockHash: testHashByte(0xd2)}
		pend := mdbx.StorageProfilePrunedV1
		wPendingNoCar := newImageEntryWorld(t, 0x74)
		imageEntrySeedPending(t, wPendingNoCar, pend, pend, 5, nil, nil)
		wGen := newImageEntryWorld(t, 0x74)
		genInt := imageEntryIntentFor(wGen.dbID, pend, false, ImageReplacementNoneV1)
		genLit, gErr := (mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pend, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &mdbx.ReplayV1{TargetProfile: pend, TargetGenerationID: 3, Target: genInt.Target, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorPreGenesisV1}}}, LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceGenesisReplayV1}).Encode()
		logicalMDBXAssert(t, gErr == nil, "encode genesis replay: %v", gErr)
		wGen.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: genLit})
		wRetryCar, _ := imageEntryFixtureWorld(t, true)
		wReplayImg, cfgReplayImg := imageEntryFixtureWorld(t, false)
		logicalMDBXAssert(t, wReplayImg.run(t, context.Background(), &imageEntryView{version: 1}, cfgReplayImg, 0).Decision == ImageEntryDecisionFirstInstallV1, "seed replay zero 0x03")
		for _, tc := range []struct {
			name string
			w    *imageEntryWorld
		}{
			{"none_stable", seedEnv(0x74, rtStable())},
			{"prune_gc_stable", seedEnv(0x74, rtPrune())},
			{"prune_gc_recovery_no_carrier", seedEnv(0x74, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pend, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, PendingTargetProfile: &pend, Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 3}}}}, LagGenerationID: 2})},
			{"ordinary_apply", seedEnv(0x74, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: mdbx.StorageProfileArchiveV1, ActiveGenerationID: 1, NextGenerationID: 4, Phase: mdbx.StoragePhaseOrdinaryApplyV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Ordinary: &mdbx.OrdinaryApplyV1{Stage: mdbx.OrdinaryStageConnectV1, Target: p2, NewSuffix: []mdbx.AuthorityPointV1{p1, p2}, CapturedSelectedSide: &mdbx.SelectedSideV1{GenerationID: 3, TipHeight: 2, TipHash: p2.BlockHash, CumulativeChainwork: testWork40(1), RowCount: 2, LogicalBytes: 2}}}, LagGenerationID: 2})},
			{"genesis_replay", wGen},
			{"none_recovery_no_carrier", wPendingNoCar},
			{"none_recovery_with_carrier", wRetryCar},
			{"replay_image_partial", wReplayImg},
		} {
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(tc.w.store, 0, []byte{3}, make([]byte, 32)) == nil, "seed zero 0x03 %s", tc.name)
			view := &imageEntryView{version: 1}
			out := tc.w.run(t, context.Background(), view, imageEntryConfigFor(nil, pend, 1), 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideIntegrity && errors.Is(out.Err, errImageEntryMissingDBID) && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil && prot == 0 && rel == 0, "zero 0x03 %s: %+v (%d/%d)", tc.name, out, prot, rel)
			_, present := tc.w.readAuthority(t)
			logicalMDBXAssert(t, present, "zero 0x03 %s closed store", tc.name)
		}
		// Zero 32-byte meta 0x03 on an empty store fails treeEmptyCensus with EngineIntegrity and closes Store.
		wEmpty, cfgEmpty := imageEntryFixtureWorld(t, false)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wEmpty.store, 0, []byte{3}, make([]byte, 32)) == nil, "seed zero 0x03 empty")
		emptyView := &imageEntryView{version: 1}
		emptyOut := wEmpty.run(t, context.Background(), emptyView, cfgEmpty, 0)
		eProt, eRel := emptyView.counts()
		logicalMDBXAssert(t, emptyOut.Result == selectedSideIntegrity && emptyOut.CanonicalTruth == "OLD" && emptyOut.Stage == mdbx.UpdateStagePrewrite && emptyOut.Session == nil && eProt == 0 && eRel == 0, "zero 0x03 empty: %+v", emptyOut)
		replayEngineClass(t, emptyOut.Err, mdbx.EngineIntegrity, "zero 0x03 empty")
		assertImageEntryTerminalClosedRefusal(t, wEmpty, cfgEmpty, mdbx.CommitTruthOld, emptyOut.Err)
	})

	// Corrupt 0x02 returns EngineIntegrity before ARCHIVE zero MaxArchiveHistoryBytes refusal.
	t.Run("corrupt_0x02_beats_archive_zero_history_limit", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x74)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, []byte{2}, rawNoPending) == nil, "seed corrupt 0x02")
		archIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		cfg := imageEntryConfigFor(&archIntent, mdbx.StorageProfileArchiveV1, 1)
		cfg.Limits.MaxArchiveHistoryBytes = 0
		view := &imageEntryView{version: 1}
		out := w.run(t, context.Background(), view, cfg, 0)
		prot, _ := view.counts()
		logicalMDBXAssert(t, out.Result == selectedSideIntegrity && out.CanonicalTruth == "OLD" && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil && prot == 0, "corrupt 0x02 archive zero history: %+v prot=%d", out, prot)
		replayEngineClass(t, out.Err, mdbx.EngineIntegrity, "corrupt 0x02 archive zero history")
		assertImageEntryTerminalClosedRefusal(t, w, cfg, mdbx.CommitTruthOld, out.Err)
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
					if !view.held.Load() || rel != 0 || mdbx.FixtureReservationLive(w.owner) < ImageEntryMinScratchBytesV1 {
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
		logicalMDBXAssert(t, ok && errors.Is(recoveredErr, marker) && prot == 1 && rel == 1 && !view.held.Load() && mdbx.FixtureReservationLive(w.owner) == 0, "unwind cleanup: %v (%d/%d) live=%d", recovered, prot, rel, mdbx.FixtureReservationLive(w.owner))
	})

	t.Run("restart_reuse_performs_zero_native_writes", func(t *testing.T) {
		w, cfg := imageEntryFixtureWorld(t, false)
		logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 1}, cfg, 0).Decision == ImageEntryDecisionFirstInstallV1, "seed restart")
		view := &imageEntryView{version: 1}
		out, ev := imageEntryArmed(t, w, view, cfg, mdbx.SelectedDamageProbeOnly, nil)
		logicalMDBXAssert(t, out.Decision == ImageEntryDecisionRestartReuseV1 && out.Session == nil && ev.BeginWrite == 0 && ev.Commits == 0 && ev.Faults == 0, "restart native probe: %+v %+v", out, ev)
	})

	for _, retry := range []bool{false, true} {
		modeName := "first_install"
		if retry {
			modeName = "retry"
		}
		t.Run("protect_held_across_planner_refusal_abort/"+modeName, func(t *testing.T) {
			// MaxAuthorityBytes refusal keeps current ProtectV1 held through native OLD abort.
			wAuth, cfgAuth := imageEntryFixtureWorld(t, retry)
			cfgAuth.Limits.MaxAuthorityBytes = 256
			viewAuth := &imageEntryView{version: 1}
			gctxAuth := &imageEntryGuardCtx{Context: context.Background(), held: &viewAuth.held}
			var outAuth ImageEntryOutcomeV1
			var sawAuthAbort, authAbortHeldOK atomic.Bool
			authAbortHeldOK.Store(true)
			_, err := mdbx.FixturePairReadObservation(wAuth.store, func(site uint32) {
				if site == 4 || site == 5 {
					sawAuthAbort.Store(true)
					_, rel := viewAuth.counts()
					if !viewAuth.held.Load() || rel != 0 {
						authAbortHeldOK.Store(false)
					}
				}
			}, func() { outAuth = wAuth.run(t, gctxAuth, viewAuth, cfgAuth, 0) })
			protAuth, relAuth := viewAuth.counts()
			logicalMDBXAssert(t, err == nil && sawAuthAbort.Load() && authAbortHeldOK.Load(), "authority abort protect window %s: err=%v saw=%v heldOK=%v", modeName, err, sawAuthAbort.Load(), authAbortHeldOK.Load())
			logicalMDBXAssert(t, outAuth.Decision == ImageEntryDecisionNoneV1 && outAuth.Result == selectedSideCapacity && outAuth.CanonicalTruth == "OLD" && outAuth.Session == nil && protAuth == 1 && relAuth == 1 && !viewAuth.held.Load() && !gctxAuth.errUnderHold.Load() && mdbx.FixtureReservationLive(wAuth.owner) == 0, "authority refusal post-state %s: %+v (%d/%d) live=%d", modeName, outAuth, protAuth, relAuth, mdbx.FixtureReservationLive(wAuth.owner))
			_, _ = wAuth.readAuthority(t)

			// Mid-flight cancel after ProtectV1 keeps guard held through OLD abort, releases before ctx.Err, and keeps caller hold live during projection.
			wCan, cfgCan := imageEntryFixtureWorld(t, retry)
			cctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			viewCan := &imageEntryView{version: 1, onProt: cancel}
			var outCan ImageEntryOutcomeV1
			var sawSentinelErr, sentinelErrOK bool
			var errCalls int
			var sawCanAbort, canAbortHeldOK atomic.Bool
			canAbortHeldOK.Store(true)
			gctxCan := &imageEntryGuardCtx{
				Context: cctx,
				held:    &viewCan.held,
				onErr: func() {
					errCalls++
					if cctx.Err() != nil {
						sawSentinelErr = true
						sentinelErrOK = !viewCan.held.Load() && mdbx.FixtureReservationLive(wCan.owner) >= ImageEntryMinScratchBytesV1
					}
				},
			}
			_, err = mdbx.FixturePairReadObservation(wCan.store, func(site uint32) {
				if site == 4 || site == 5 {
					sawCanAbort.Store(true)
					_, rel := viewCan.counts()
					if !viewCan.held.Load() || rel != 0 {
						canAbortHeldOK.Store(false)
					}
				}
			}, func() { outCan = wCan.run(t, gctxCan, viewCan, cfgCan, 0) })
			protCan, relCan := viewCan.counts()
			logicalMDBXAssert(t, err == nil && sawCanAbort.Load() && canAbortHeldOK.Load(), "cancel abort protect window %s: err=%v saw=%v heldOK=%v", modeName, err, sawCanAbort.Load(), canAbortHeldOK.Load())
			logicalMDBXAssert(t, outCan.Decision == ImageEntryDecisionNoneV1 && outCan.Result == imageEntryCanceledResult && outCan.CanonicalTruth == "OLD" && errors.Is(outCan.Err, context.Canceled) && outCan.Session == nil && protCan == 1 && relCan == 1 && !viewCan.held.Load() && !gctxCan.errUnderHold.Load() && errCalls == 2 && sawSentinelErr && sentinelErrOK && mdbx.FixtureReservationLive(wCan.owner) == 0, "cancel refusal post-state %s: %+v (%d/%d) errCalls=%d saw=%v ok=%v live=%d", modeName, outCan, protCan, relCan, errCalls, sawSentinelErr, sentinelErrOK, mdbx.FixtureReservationLive(wCan.owner))
			_, _ = wCan.readAuthority(t)

			// Stale ProtectV1 releases its guard before native OLD abort completes.
			wStale, cfgStale := imageEntryFixtureWorld(t, retry)
			viewStale := &imageEntryView{version: 2}
			var outStale ImageEntryOutcomeV1
			var sawStaleAbort, staleReleasedOK atomic.Bool
			staleReleasedOK.Store(true)
			_, err = mdbx.FixturePairReadObservation(wStale.store, func(site uint32) {
				if site == 4 || site == 5 {
					sawStaleAbort.Store(true)
					_, rel := viewStale.counts()
					if viewStale.held.Load() || rel != 1 {
						staleReleasedOK.Store(false)
					}
				}
			}, func() { outStale = wStale.run(t, context.Background(), viewStale, cfgStale, 0) })
			protStale, relStale := viewStale.counts()
			logicalMDBXAssert(t, err == nil && sawStaleAbort.Load() && staleReleasedOK.Load(), "stale abort protect release %s: err=%v saw=%v releasedOK=%v", modeName, err, sawStaleAbort.Load(), staleReleasedOK.Load())
			logicalMDBXAssert(t, outStale.Decision == ImageEntryDecisionNoneV1 && outStale.Result == replayEntryStale && outStale.CanonicalTruth == "OLD" && errors.Is(outStale.Err, errImageEntryStaleView) && outStale.Session == nil && protStale == 1 && relStale == 1 && !viewStale.held.Load() && mdbx.FixtureReservationLive(wStale.owner) == 0, "stale refusal post-state %s: %+v (%d/%d) live=%d", modeName, outStale, protStale, relStale, mdbx.FixtureReservationLive(wStale.owner))
			_, _ = wStale.readAuthority(t)
		})
	}
}
