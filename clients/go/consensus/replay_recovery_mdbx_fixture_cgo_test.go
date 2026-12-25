//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// recoveryUpdateTuple is the raw Store.Update tuple of one owned callback.
type recoveryUpdateTuple struct {
	truth mdbx.CommitTruth
	stage mdbx.UpdateStage
	err   error
}

func recoveryArmed(t *testing.T, w *replayWorld, scenario mdbx.SelectedDamageScenario, rank uint8, key []byte, callback func(*mdbx.Reader) (mdbx.Batch, error)) (recoveryUpdateTuple, mdbx.SelectedDamageEvidence) {
	t.Helper()
	var out recoveryUpdateTuple
	evidence, err := mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, rank, key, func() { out.truth, out.stage, out.err = w.store.Update(callback) })
	logicalMDBXAssert(t, err == nil, "fixture %d: %v", scenario, err)
	return out, evidence
}

// R62: a transient read of a target-only header is the raw EngineIO error with ReadResource recovery_artifact.
func TestReplayRecoveryFixtureTargetHeaderEIO(t *testing.T) {
	w, tg := recoveryWorld(t, nil)
	view := recoveryEmpty()
	var rep ReplayRecomputationV1
	var err error
	_, _ = recoveryArmed(t, w, mdbx.SelectedDamageGetEIO, 3, tg.hashes[5][:], func(r *mdbx.Reader) (mdbx.Batch, error) {
		rep, err = NewReplayEntryOwnerV1(view, w.genesis).RecomputeReplayTargetMDBX(r, mdbx.MaxOperationDataBytes)
		return mdbx.Batch{}, errRecoverySentinel
	})
	replayEngineClass(t, err, mdbx.EngineIO, "R62")
	logicalMDBXAssert(t, rep.ReadResource == replayEntryRecovery && recoveryClass(err, rep.ReadResource) == replayEntryRecovery && rep.Release == nil && len(view.versions) == 0, "R62: %+v", rep)
}

// result_boundary (every walk and target-stream read is recovery_artifact): a transient read of the active canonical
// row of a listed unsupplied tip shared with the target index, and a width-defective active row, each return the raw
// Reader error with ReadResource recovery_artifact, no report, no release and no ProtectV1.
func TestReplayRecoveryFixtureActiveReads(t *testing.T) {
	w, tg := recoveryWorld(t, nil)
	view := recoveryTips([][32]byte{tg.hashes[2]}, nil)
	var rep ReplayRecomputationV1
	var err error
	_, _ = recoveryArmed(t, w, mdbx.SelectedDamageGetEIO, 2, logicalMDBXMust(mdbx.HeightKey(1, 2)), func(r *mdbx.Reader) (mdbx.Batch, error) {
		rep, err = NewReplayEntryOwnerV1(view, w.genesis).RecomputeReplayTargetMDBX(r, mdbx.MaxOperationDataBytes)
		return mdbx.Batch{}, errRecoverySentinel
	})
	replayEngineClass(t, err, mdbx.EngineIO, "shared tip Get")
	logicalMDBXAssert(t, rep.Report == 0 && rep.Release == nil && rep.ReadResource == replayEntryRecovery && recoveryClass(err, rep.ReadResource) == replayEntryRecovery && len(view.versions) == 0,
		"shared tip Get: %+v", rep)
	w, _ = recoveryWorld(t, nil)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, logicalMDBXMust(mdbx.HeightKey(1, 2)), make([]byte, 103)) == nil, "seed")
	view = recoveryEmpty()
	rep, _, err, uerr := w.recompute(view, mdbx.MaxOperationDataBytes, false)
	replayEngineClass(t, err, mdbx.EngineIntegrity, "active width")
	logicalMDBXAssert(t, rep.Report == 0 && rep.Release == nil && rep.ReadResource == replayEntryRecovery && recoveryClass(err, rep.ReadResource) == selectedSideIntegrity && len(view.versions) == 0,
		"active width: %+v", rep)
	replayConsumed(t, w.store, uerr, "active width")
}

// R56: a target index value of width 103 is the Reader's integrity error, never TARGET_LOCAL; the Store is consumed.
func TestReplayRecoveryFixtureTargetWidth(t *testing.T) {
	w, _ := recoveryWorld(t, nil)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, logicalMDBXMust(mdbx.HeightKey(2, 4)), make([]byte, 103)) == nil, "R56 seed")
	view := recoveryEmpty()
	rep, _, err, uerr := w.recompute(view, mdbx.MaxOperationDataBytes, false)
	replayEngineClass(t, err, mdbx.EngineIntegrity, "R56")
	logicalMDBXAssert(t, rep.Report == 0 && rep.ReadResource == replayEntryRecovery && recoveryClass(err, rep.ReadResource) == selectedSideIntegrity && len(view.versions) == 0, "R56: %+v", rep)
	replayConsumed(t, w.store, uerr, "R56")
}

// R55: a RecoveryTargetV1 ChainID or GenesisHash other than the context's is the decided TERMINAL_STORE_INTEGRITY(canonical)
// with zero InventoryV1 calls and no index read: a width-defective target row is never reached and the Store stays usable.
func TestReplayRecoveryFixtureIdentityBeforeIndex(t *testing.T) {
	for _, c := range []struct {
		label string
		edit  func(*mdbx.RecoveryTargetV1)
	}{{"ChainID", func(r *mdbx.RecoveryTargetV1) { r.ChainID[0] ^= 1 }}, {"GenesisHash", func(r *mdbx.RecoveryTargetV1) { r.GenesisHash[0] ^= 1 }}} {
		w, _ := recoveryWorld(t, nil)
		w.setAuthority(func(a *mdbx.StorageAuthorityV1) { c.edit(&a.Replay.Target) })
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, logicalMDBXMust(mdbx.HeightKey(2, 4)), make([]byte, 103)) == nil, "R55 seed")
		view := recoveryEmpty()
		rep, _, err, uerr := w.recompute(view, mdbx.MaxOperationDataBytes, false)
		var decided *selectedSideFailure
		logicalMDBXAssert(t, errors.As(err, &decided) && decided.result == selectedSideIntegrity && rep.ReadResource == "" && rep.Report == 0 && view.calls == 0 && len(view.versions) == 0,
			"R55 %s: %+v %v", c.label, rep, err)
		logicalMDBXAssert(t, errors.Is(uerr, errRecoverySentinel), "R55 %s: the Update outcome %v", c.label, uerr)
		ran := false
		_, _, _ = w.store.Update(func(*mdbx.Reader) (mdbx.Batch, error) { ran = true; return mdbx.Batch{}, errRecoverySentinel })
		logicalMDBXAssert(t, ran, "R55 %s: Store not usable", c.label)
	}
}

// R44, R37: a width-defective g0 identity row after the capacity check is the Reader's integrity error with
// canonical_artifact_read; below the minimum share it is never read.
func TestReplayRecoveryFixtureIdentityWidth(t *testing.T) {
	for _, c := range []struct {
		limit  uint64
		result string
		read   string
	}{{mdbx.MaxOperationDataBytes, selectedSideIntegrity, selectedSideCanonical}, {replayRecoveryM - 1, selectedSideCapacity, ""}} {
		w := newReplayWorld(t, 5)
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, logicalMDBXMust(mdbx.HeightKey(1, 0)), make([]byte, 103)) == nil, "seed")
		view := recoveryEmpty()
		plan, release, err := recoveryDirect(w, view, c.limit, false)
		logicalMDBXAssert(t, err != nil && plan.ReadResource == c.read && recoveryClass(err, plan.ReadResource) == c.result && release == nil && view.calls == 0 && len(view.versions) == 0, "R44/R37 %d: %+v %v", c.limit, plan, err)
		if c.read == "" {
			ran := false
			_, _, _ = w.store.Update(func(*mdbx.Reader) (mdbx.Batch, error) { ran = true; return mdbx.Batch{}, errRecoverySentinel })
			logicalMDBXAssert(t, ran, "R37: Store not usable")
		}
	}
	logicalMDBXAssert(t, recoveryClass(&mdbx.EngineError{Class: mdbx.EngineIO}, selectedSideCanonical) == selectedSideCanonical, "R44 EngineIO class")
}

// R41b: a D2 width defect of an active canonical row above height 0 is the Reader's integrity error returned before
// the step is cleared, so it carries recovery_artifact; a defect at height 0 is R44's.
func TestReplayRecoveryFixtureDirectWalkWidth(t *testing.T) {
	w := newReplayWorld(t, 5)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 2, logicalMDBXMust(mdbx.HeightKey(1, 3)), make([]byte, 103)) == nil, "seed")
	view := recoveryEmpty()
	plan, release, err := recoveryDirect(w, view, mdbx.MaxOperationDataBytes, false)
	replayEngineClass(t, err, mdbx.EngineIntegrity, "R41b D2")
	logicalMDBXAssert(t, plan.ReadResource == replayEntryRecovery && recoveryClass(err, plan.ReadResource) == selectedSideIntegrity && release == nil && len(view.versions) == 0 && len(plan.Batch.Mutations) == 0, "R41b D2: %+v %v", plan, err)
}

// recoveryCrossed asserts H23-H25 for one world builder and plan callback: the raw tuple with its *mdbx.CommitError and
// the persisted image after reopen, as TestReplayEntryFixtureCrossed asserts them for the entry.
func recoveryCrossed(t *testing.T, label string, build func(*testing.T) (*replayWorld, func(*mdbx.Reader) (mdbx.Batch, error)), scenarios []mdbx.SelectedDamageScenario) {
	for _, scenario := range scenarios {
		control, plan := build(t)
		_, _, err := control.store.Update(plan)
		logicalMDBXAssert(t, err == nil, "%s control commit: %v", label, err)
		post := control.image()
		w, plan := build(t)
		pre := w.image()
		out, evidence := recoveryArmed(t, w, scenario, 0, []byte{2}, plan)
		truth := map[mdbx.SelectedDamageScenario]mdbx.CommitTruth{mdbx.SelectedDamageCommitOld: mdbx.CommitTruthOld, mdbx.SelectedDamageCommitNew: mdbx.CommitTruthNew}[scenario]
		unreadable := scenario == mdbx.SelectedDamageCommitUnreadable
		if scenario == mdbx.SelectedDamageCommitUnreadable || scenario == mdbx.SelectedDamageCommitThird {
			truth = mdbx.CommitTruthUnknown
		}
		logicalMDBXAssert(t, out.stage == mdbx.UpdateStageCommitMayHaveCrossed && out.truth == truth && evidence.BeginWrite == 1 && evidence.Commits == 1, "%s %d: %+v %+v", label, scenario, out, evidence)
		replayCrossedErr(t, out.err, truth, unreadable)
		w.store = w.reopen()
		want := map[mdbx.SelectedDamageScenario][]mdbx.PrefixRow{mdbx.SelectedDamageCommitOld: pre, mdbx.SelectedDamageCommitNew: post, mdbx.SelectedDamageCommitUnreadable: post, mdbx.SelectedDamageCommitThird: replayThirdImage(post)}[scenario]
		replaySameImage(t, want, w.image(), fmt.Sprintf("%s %d persisted", label, scenario))
	}
}

func TestReplayRecoveryFixtureCrossed(t *testing.T) {
	all := []mdbx.SelectedDamageScenario{mdbx.SelectedDamageCommitOld, mdbx.SelectedDamageCommitNew, mdbx.SelectedDamageCommitUnreadable, mdbx.SelectedDamageCommitThird}
	recoveryCrossed(t, "H23", func(t *testing.T) (*replayWorld, func(*mdbx.Reader) (mdbx.Batch, error)) {
		w := newReplayWorld(t, 4)
		w.setAuthority(func(a *mdbx.StorageAuthorityV1) {
			a.Phase, a.B, a.U = mdbx.StoragePhasePruneGCV1, 10, 13_690
			a.Cleanup = &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanBlocksV1, GenerationID: 1, FirstHeight: 1, LastHeight: 3, NextHeight: 2}}}
		})
		return w, func(r *mdbx.Reader) (mdbx.Batch, error) {
			plan, err := PlanRecoveryIntentMDBX(r)
			return plan.Batch, err
		}
	}, all)
	recoveryCrossed(t, "H24", func(t *testing.T) (*replayWorld, func(*mdbx.Reader) (mdbx.Batch, error)) {
		w := newReplayWorld(t, 5)
		headers, hashes := w.fork(3, 4, 0)
		view := &replayView{inv: replayComplete([][32]byte{hashes[3]}, headers)}
		w.watch = 2
		return w, func(r *mdbx.Reader) (mdbx.Batch, error) {
			plan, _, err := NewReplayEntryOwnerV1(view, w.genesis).PlanDirectReplayEntryMDBX(r, mdbx.MaxOperationDataBytes)
			return plan.Batch, err
		}
	}, all[:2])
	recoveryCrossed(t, "H25", func(t *testing.T) (*replayWorld, func(*mdbx.Reader) (mdbx.Batch, error)) {
		w, _ := recoveryWorld(t, nil)
		headers, hashes := w.fork(2, 7, 3)
		view := &replayView{inv: replayComplete([][32]byte{hashes[6]}, headers)}
		return w, func(r *mdbx.Reader) (mdbx.Batch, error) {
			rep, err := NewReplayEntryOwnerV1(view, w.genesis).RecomputeReplayTargetMDBX(r, mdbx.MaxOperationDataBytes)
			if err != nil || rep.Report != ReplayRecomputationPlanChangeV1 {
				return mdbx.Batch{}, errors.Join(err, errRecoverySentinel)
			}
			return PlanReplayTargetConversionMDBX(r, rep)
		}
	}, all[:2])
}

// R63, R34, R36: a malformed authority row is returned unchanged by every owned call; LANE_MAX + 1 refuses before reading it.
func TestReplayRecoveryMalformedAuthority(t *testing.T) {
	malformed := func() *replayWorld {
		w := newReplayWorld(t, 4)
		a := w.authority()
		encoded, err := a.Encode()
		a.NextGenerationID++
		bumped, err2 := a.Encode()
		logicalMDBXAssert(t, err == nil && err2 == nil && len(bumped) == len(encoded), "R63 seed: %v %v", err, err2)
		for i := range encoded { // next_generation_id := active_generation_id, rejected by ValidateStorageAuthorityV1 (validTop)
			if encoded[i] != bumped[i] {
				encoded[i] -= byte(a.NextGenerationID - 1 - uint64(a.ActiveGenerationID))
			}
		}
		_, derr := mdbx.DecodeStorageAuthorityV1(encoded)
		logicalMDBXAssert(t, derr != nil, "R63 premise: the literal is rejected")
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 0, []byte{2}, encoded) == nil, "R63 raw seed")
		return w
	}
	var want error
	_ = malformed().store.View(func(r *mdbx.Reader) error { _, want = r.ReadStorageAuthorityV1(); return nil })
	logicalMDBXAssert(t, want != nil, "R63 premise")
	same := func(err error) bool { return err != nil && err.Error() == want.Error() }
	view := recoveryEmpty()
	rep, _, err, _ := malformed().recompute(view, mdbx.MaxOperationDataBytes+1, false)
	logicalMDBXAssert(t, err != nil && recoveryClass(err, rep.ReadResource) == selectedSideInvariant && !same(err), "R34 (f): %v", err)
	plan, release, err := recoveryDirect(malformed(), view, mdbx.MaxOperationDataBytes+1, false)
	logicalMDBXAssert(t, err != nil && recoveryClass(err, plan.ReadResource) == selectedSideInvariant && !same(err) && release == nil, "R34 (h): %v", err)
	for _, call := range []string{"(f)", "(h)"} { // R36: the context check precedes the authority read
		w := malformed()
		w.genesis.ChainID = [32]byte{}
		if call == "(f)" {
			rep, _, err, _ = w.recompute(view, mdbx.MaxOperationDataBytes, false)
		} else {
			plan, release, err = recoveryDirect(w, view, mdbx.MaxOperationDataBytes, false)
			logicalMDBXAssert(t, release == nil && plan.ReadResource == "", "R36 %s: %+v", call, plan)
		}
		logicalMDBXAssert(t, err != nil && recoveryClass(err, "") == selectedSideInvariant && !same(err), "R36 %s: the authority was read first: %v", call, err)
	}
	rep, _, err, _ = malformed().recompute(view, mdbx.MaxOperationDataBytes, false)
	logicalMDBXAssert(t, same(err) && rep.ReadResource == "" && rep.Report == 0, "R63 (f): %+v %v", rep, err)
	plan, release, err = recoveryDirect(malformed(), view, mdbx.MaxOperationDataBytes, false)
	logicalMDBXAssert(t, same(err) && plan.ReadResource == "" && release == nil && len(plan.Batch.Mutations) == 0, "R63 (h): %+v %v", plan, err)
	var intent ReplayRecoveryPlanV1
	_, _, _ = malformed().store.Update(func(r *mdbx.Reader) (mdbx.Batch, error) {
		intent, err = PlanRecoveryIntentMDBX(r)
		return mdbx.Batch{}, errRecoverySentinel
	})
	logicalMDBXAssert(t, same(err) && intent.ReadResource == "" && len(intent.Batch.Mutations) == 0, "R63 (g): %+v %v", intent, err)
	logicalMDBXAssert(t, view.calls == 0 && len(view.versions) == 0, "R63 view calls %+v", view)
}

// R53: a target-only entry whose header row holds bytes hashing to another value is nonlocalizable (T4).
func TestReplayRecoveryFixtureTargetHeaderHash(t *testing.T) {
	w, tg := recoveryWorld(t, nil)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 3, tg.hashes[5][:], tg.headers[4][:]) == nil, "R53 seed")
	recoveryIntegrity(t, w, recoveryEmpty(), "R53 header hashes elsewhere")
}

// R46: the intent with a selected side returns the clear planner's own error and ReadResource, with no Batch, for a
// transient read of a leaving header (each planner on its own world); the decided refusal is TestPlanRecoveryIntentSide.
func TestReplayRecoveryFixtureIntentSideRefusals(t *testing.T) {
	type got struct {
		err      error
		resource string
		batch    int
	}
	run := func(arm func(w *sideWorld, call func())) (got, got) {
		var clear, intent got
		w := newSideWorld(t, sideFullSpec)
		arm(w, func() {
			_, _, _ = w.store.Update(func(r *mdbx.Reader) (mdbx.Batch, error) {
				p, err := PlanSelectedSideClearMDBX(r)
				clear = got{err, p.ReadResource, len(p.Batch.Mutations)}
				return mdbx.Batch{}, errRecoverySentinel
			})
		})
		w = newSideWorld(t, sideFullSpec)
		arm(w, func() {
			_, _, _ = w.store.Update(func(r *mdbx.Reader) (mdbx.Batch, error) {
				p, err := PlanRecoveryIntentMDBX(r)
				intent = got{err, p.ReadResource, len(p.Batch.Mutations)}
				return mdbx.Batch{}, errRecoverySentinel
			})
		})
		return clear, intent
	}
	for _, c := range []struct {
		label string
		arm   func(w *sideWorld, call func())
	}{
		{"GetEIO on a leaving header", func(w *sideWorld, call func()) {
			hash := w.sideAt[3]
			_, err := mdbx.FixtureSelectedDamage(w.store, w.owner, mdbx.SelectedDamageGetEIO, 3, hash[:], call)
			logicalMDBXAssert(t, err == nil, "R46 fixture: %v", err)
		}},
	} {
		clear, intent := run(c.arm)
		logicalMDBXAssert(t, clear.err != nil && intent.err != nil && intent.err.Error() == clear.err.Error() && intent.resource == clear.resource && intent.batch == 0,
			"R46 %s: intent %+v clear %+v", c.label, intent, clear)
		logicalMDBXAssert(t, recoveryClass(intent.err, intent.resource) == recoveryClass(clear.err, clear.resource), "R46 %s class", c.label)
	}
}

// D1 (format-3 intent): a meta key 2 row that is no decodable legal TreeAuthorityV1 is TERMINAL_STORE_INTEGRITY(canonical)
// with ReadResource empty, refused at PREWRITE before any write (the latched Store refuses every later read); no role
// is guessed.
func TestReplayTreeFixtureIntentUndecodable(t *testing.T) {
	legal, err := rtPrune().Encode()
	logicalMDBXAssert(t, err == nil, "encode: %v", err)
	damaged := map[string][]byte{"version 2": append([]byte{2}, legal[1:]...), "source kind 3": bytes.Clone(legal), "GENESIS_REPLAY at PRUNE_GC": bytes.Clone(legal), "target lag at PRUNE_GC": bytes.Clone(legal)}
	damaged["source kind 3"][1], damaged["GENESIS_REPLAY at PRUNE_GC"][1], damaged["target lag at PRUNE_GC"][17] = 3, 1, 3
	progress := bytes.Clone(legal)
	logicalMDBXAssert(t, bytes.Equal(progress[len(progress)-5:], make([]byte, 5)), "progress tail premise: %x", progress[len(progress)-5:])
	progress[len(progress)-5] = byte(mdbx.TreeProgressPartialV1)
	damaged["progress at PRUNE_GC"] = progress
	damaged["STABLE with pending"] = rtIllegalStablePending(t)
	replay := rtPrune()
	replay.Authority.Phase, replay.Authority.Lifecycle, replay.Authority.Cleanup = mdbx.StoragePhaseReplayV1, mdbx.StorageLifecycleRecoveryRequiredV1, nil
	replay.Authority.Replay = &mdbx.ReplayV1{TargetProfile: mdbx.StorageProfilePrunedV1, TargetGenerationID: 3, Target: mdbx.RecoveryTargetV1{TipHeight: 1, CumulativeChainwork: [40]byte{39: 1}}, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorPreGenesisV1}}
	replay.TargetLagGenerationID, replay.SourceKind = 4, mdbx.TreeSourceGenesisReplayV1
	replayLegal, err := replay.Encode()
	logicalMDBXAssert(t, err == nil && bytes.Equal(replayLegal[10:18], []byte{0, 0, 0, 0, 0, 0, 0, 4}), "REPLAY target lag premise: %v %x", err, replayLegal[10:18])
	logicalMDBXAssert(t, bytes.Equal(replayLegal[40:48], []byte{0, 0, 0, 0, 0, 0, 0, 1}), "REPLAY active premise: %x", replayLegal[40:48])
	lagZero, lagActive := bytes.Clone(replayLegal), bytes.Clone(replayLegal)
	lagZero[17], lagActive[47] = 0, 4 // the second row moves the active ID onto the target lag
	damaged["REPLAY target lag zero"], damaged["REPLAY target lag = active"] = lagZero, lagActive
	for label, value := range damaged {
		w := rtNew(t, rtPrune())
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.s, 0, []byte{2}, value) == nil, "%s seed", label)
		c := rtIntent(t, w)
		logicalMDBXAssert(t, c.planErr != nil && errors.Is(c.err, c.planErr) && reflect.ValueOf(c.plan).IsZero() && recoveryClass(c.planErr, c.plan.ReadResource) == selectedSideIntegrity && c.truth == mdbx.CommitTruthOld,
			"D1 %s: %+v %v %v", label, c.plan, c.planErr, c.err)
		logicalMDBXAssert(t, c.stage == mdbx.UpdateStagePrewrite && c.index == -1, "D1 %s: the refusal reached stage %d", label, c.stage)
	}
}

// D3 (format-3 intent): a transient native failure of the envelope get or of a control-row get inside the absence
// census is LOCAL_RESOURCE_UNAVAILABLE(storage_io) with ReadResource empty, never an empty plan, and nothing written.
func TestReplayTreeFixtureIntentEIO(t *testing.T) {
	for label, c := range map[string]struct {
		envelope mdbx.TreeAuthorityV1
		key      []byte
	}{"envelope get": {rtPrune(), []byte{2}}, "absence census": {mdbx.TreeAuthorityV1{}, []byte{0}}} {
		w := rtNew(t, c.envelope)
		image := rtImage(t, w)
		var out rtCommit
		evidence, err := mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageGetEIO, 0, c.key, func() { out = rtIntent(t, w) })
		logicalMDBXAssert(t, err == nil && evidence.Faults == 1, "D3 %s fixture: %v %+v", label, err, evidence)
		var engine *mdbx.EngineError
		logicalMDBXAssert(t, out.planErr != nil && errors.As(out.planErr, &engine) && engine.Class == mdbx.EngineIO && reflect.ValueOf(out.plan).IsZero() && out.truth == mdbx.CommitTruthOld &&
			recoveryClass(out.planErr, out.plan.ReadResource) == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", "D3 %s: %+v %v %v", label, out.plan, out.planErr, out.err)
		w.reopen(t)
		logicalMDBXAssert(t, reflect.DeepEqual(image, rtImage(t, w)), "D3 %s: image changed", label)
	}
}

// TestReplayTreeFixtureIntentCapacity commits the pending profile on the largest
// carrier-free recovery intent with a detached suffix.
func TestReplayTreeFixtureIntentCapacity(t *testing.T) {
	envelope := rtPrune()
	a := &envelope.Authority
	a.B, a.U, a.NextGenerationID = 1, 13681, 6
	a.Cleanup.Spans = []mdbx.CleanupSpanV1{
		{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 3},
		{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 4},
		{Kind: mdbx.CleanupSpanBlocksV1, GenerationID: 1},
		{Kind: mdbx.CleanupSpanUndoV1, GenerationID: 1},
		{Kind: mdbx.CleanupSpanSideV1, GenerationID: 5},
	}
	a.ExcludedInvalidBranch = &mdbx.InvalidBranchV1{FirstInvalidHeight: 9, FirstInvalidBlockHash: [32]byte{9}, ExactConsensusError: []byte(longestStorageConsensusErrorToken)}
	entries := make([]mdbx.DetachedSuffixEntryV1, 1440)
	for i := range entries {
		var hash [32]byte
		binary.BigEndian.PutUint64(hash[24:], uint64(i+1))
		entries[i] = mdbx.DetachedSuffixEntryV1{Height: uint64(1439 - i), Hash: hash, BlockBytesLen: 1}
	}
	a.DetachedSuffix = &mdbx.DetachedSuffixV1{Entries: entries, Cursor: mdbx.AuthorityPointV1{Height: 1439, BlockHash: entries[0].Hash}, EntryCount: 1440, LogicalBytes: 1440}
	raw, err := envelope.Encode()
	logicalMDBXAssert(t, err == nil && len(raw) == 69441, "maximal input intent envelope: %d/%v", len(raw), err)
	w := rtNew(t, envelope)
	image := rtImage(t, w)
	c := rtIntent(t, w)
	logicalMDBXAssert(t, c.planErr == nil && c.err == nil && c.truth == mdbx.CommitTruthNew && c.stage == mdbx.UpdateStageCommitMayHaveCrossed && c.index == -1, "intent commit: %+v", c)
	logicalMDBXAssert(t, len(c.plan.Batch.Mutations) == 1 && len(c.plan.Batch.Consulted) == 0, "intent plan shape: %+v", c.plan)
	mutation := c.plan.Batch.Mutations[0]
	logicalMDBXAssert(t, mutation.DBI == mdbx.TreeSchemaV1DBIs()[0] && bytes.Equal(mutation.Key, []byte{2}) && mutation.BeforePresent && mutation.AfterKind == mdbx.AfterLiteral, "intent plan meta row changed")
	profile := a.ActiveProfile
	a.Lifecycle, a.PendingTargetProfile = mdbx.StorageLifecycleRecoveryRequiredV1, &profile
	want, err := envelope.Encode()
	logicalMDBXAssert(t, err == nil && len(want) == 69442 && len(want) < mdbx.MaxMetadataBytes, "maximal planned intent envelope: %d/%v", len(want), err)
	logicalMDBXAssert(t, bytes.Equal(mutation.Literal, want) && reflect.DeepEqual(rtEnvelope(t, w), envelope), "intent changed preserved authority")
	after := rtImage(t, w)
	logicalMDBXAssert(t, len(after) == len(image), "intent durable image width changed")
	for i := range image {
		logicalMDBXAssert(t, i == 3 || bytes.Equal(image[i], after[i]), "intent changed durable sibling %d", i)
	}
	btReservationsReleased(t, w.owner)
}

// rtIllegalStablePending is a PRUNE_GC envelope whose lifecycle byte is STABLE while it carries a pending profile: the
// legal RECOVERY_REQUIRED+pending encoding compared with the PRUNE_GC/STABLE encoding without pending (rtPrune); the
// first differing byte after the 22-byte envelope header must be the lifecycle byte (asserted), and it is rewritten.
func rtIllegalStablePending(t *testing.T) []byte {
	t.Helper()
	profile := mdbx.StorageProfilePrunedV1
	required := rtPrune()
	required.Authority.Lifecycle, required.Authority.PendingTargetProfile = mdbx.StorageLifecycleRecoveryRequiredV1, &profile
	encoded, err := required.Encode()
	logicalMDBXAssert(t, err == nil, "required encode: %v", err)
	stable, err := rtPrune().Encode()
	logicalMDBXAssert(t, err == nil, "stable encode: %v", err)
	for i := 22; i < len(stable); i++ {
		if encoded[i] != stable[i] {
			logicalMDBXAssert(t, encoded[i] == byte(mdbx.StorageLifecycleRecoveryRequiredV1) && stable[i] == byte(mdbx.StorageLifecycleStableV1), "lifecycle byte premise at %d: %d/%d", i, encoded[i], stable[i])
			encoded[i] = byte(mdbx.StorageLifecycleStableV1)
			return encoded
		}
	}
	t.Fatal("no lifecycle byte")
	return nil
}

// D1, H1 (format-3 recomputation and conversion): a REPLAY meta key 2 row whose target lag equals the active id, the
// lag id or the target CURRENT id, or is zero, is TERMINAL_STORE_INTEGRITY(canonical) with ReadResource empty before
// Q6 (no inventory call), never a three-role conversion; nothing is written.
func TestReplayTreeFixtureRecomputeUndecodable(t *testing.T) {
	replay := rtReplayEnvelope(mdbx.StorageAuthorityV1{ActiveGenerationID: 1, Phase: mdbx.StoragePhaseReplayV1, Replay: &mdbx.ReplayV1{
		Target: mdbx.RecoveryTargetV1{ChainID: [32]byte{0xc1}, GenesisHash: [32]byte{0xc2}, TipHash: [32]byte{1}, TipHeight: 1, CumulativeChainwork: [40]byte{39: 1}}, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorAppliedV1, Height: 1, BlockHash: [32]byte{1}},
	}})
	legal, err := replay.Encode()
	logicalMDBXAssert(t, err == nil, "REPLAY encode: %v", err)
	logicalMDBXAssert(t, bytes.Equal(legal[10:18], []byte{0, 0, 0, 0, 0, 0, 0, 4}), "REPLAY target lag premise: %x", legal[10:18])
	logicalMDBXAssert(t, bytes.Equal(legal[2:10], []byte{0, 0, 0, 0, 0, 0, 0, 2}) && bytes.Equal(legal[40:48], []byte{0, 0, 0, 0, 0, 0, 0, 1}), "REPLAY active roles premise: %x %x", legal[2:10], legal[40:48])
	// A row is the changed byte and its value: the lag, the target lag or the active ID.
	for label, damage := range map[string][2]byte{"control": {17, 4}, "zero": {17, 0}, "= active": {47, 4}, "= target": {17, 3}, "= lag": {9, 4}} {
		damaged := bytes.Clone(legal)
		damaged[damage[0]] = damage[1]
		w := rtNew(t, rtStable())
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.s, 0, []byte{2}, damaged) == nil, "%s seed", label)
		view := &q148View{}
		c := rtRecompute(t, w, NewReplayEntryOwnerV1(view, PublishedGenesisContextV1{ChainID: [32]byte{0xc1}, GenesisHash: [32]byte{0xc2}}), false)
		if label == "control" {
			logicalMDBXAssert(t, recoveryClass(c.recErr, c.report.ReadResource) != selectedSideIntegrity && c.report.envelope.TargetLagGenerationID == 4 && len(view.limits) == 1,
				"H1 control: the legal envelope did not reach Q6: %+v %v", c.report, c.recErr)
			continue
		}
		logicalMDBXAssert(t, c.recErr != nil && errors.Is(c.err, c.recErr) && reflect.ValueOf(c.report).IsZero() && recoveryClass(c.recErr, c.report.ReadResource) == selectedSideIntegrity,
			"H1 %s: %+v %v", label, c.report, c.recErr)
		logicalMDBXAssert(t, c.truth == mdbx.CommitTruthOld && c.stage == mdbx.UpdateStagePrewrite && view.limits == nil && view.versions == nil, "H1 %s: %d/%d view %+v", label, c.truth, c.stage, view)
	}
}

// D3 (format-3 recomputation): a transient native failure of the envelope get or inside the absence census is
// LOCAL_RESOURCE_UNAVAILABLE(storage_io) with ReadResource empty before Q6, never NOT_APPLICABLE, and nothing written.
func TestReplayTreeFixtureRecomputeEIO(t *testing.T) {
	for label, c := range map[string]struct {
		envelope mdbx.TreeAuthorityV1
		key      []byte
	}{"envelope get": {rtStable(), []byte{2}}, "absence census": {mdbx.TreeAuthorityV1{}, []byte{0}}} {
		w := rtNew(t, c.envelope)
		image := rtImage(t, w)
		view := &q148View{}
		var out rtRecomputed
		evidence, err := mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageGetEIO, 0, c.key, func() {
			out = rtRecompute(t, w, NewReplayEntryOwnerV1(view, PublishedGenesisContextV1{ChainID: [32]byte{0xc1}, GenesisHash: [32]byte{0xc2}}), false)
		})
		logicalMDBXAssert(t, err == nil && evidence.Faults == 1, "D3 %s fixture: %v %+v", label, err, evidence)
		var engine *mdbx.EngineError
		logicalMDBXAssert(t, out.recErr != nil && errors.As(out.recErr, &engine) && engine.Class == mdbx.EngineIO && reflect.ValueOf(out.report).IsZero() && out.truth == mdbx.CommitTruthOld &&
			recoveryClass(out.recErr, out.report.ReadResource) == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)" && view.limits == nil, "D3 %s: %+v %v %v", label, out.report, out.recErr, out.err)
		w.reopen(t)
		logicalMDBXAssert(t, reflect.DeepEqual(image, rtImage(t, w)), "D3 %s: image changed", label)
	}
}

// R1: a raw meta key 2 row the decoder refuses (APPLIED cursor above the target tip; target lag ID 0, equal to the
// target CURRENT ID, equal to either active ID, or not below next_generation_id) makes the planner return the Reader's
// EngineIntegrity error unchanged, TERMINAL_STORE_INTEGRITY(canonical), before any input interpretation: the input
// also names another Reader and cause 0, and no Batch exists. The raw UpdateTreeV1 tuple projects to
// TERMINAL_STORE_INTEGRITY(canonical)/OLD. The control (the legal row) converts. Identity, not a value-equal copy: the
// Reader records its failure, and UpdateTreeV1 returns that recorded *EngineError itself only when the callback returned
// the same pointer (readPrimary), otherwise it joins both, so the raw error equals the planner's error only when the
// planner returned the Reader's error.
func TestReplayWholeTargetFixtureMalformed(t *testing.T) {
	legal, err := rtWhole().Encode()
	logicalMDBXAssert(t, err == nil && bytes.Equal(legal[10:18], []byte{0, 0, 0, 0, 0, 0, 0, 6}), "target lag premise: %v %x", err, legal[10:18])
	lower := rtWhole()
	lower.Authority.Replay.Cursor.Height = 35
	other, err := lower.Encode()
	logicalMDBXAssert(t, err == nil && len(other) == len(legal), "cursor encode: %v", err)
	cursorAbove := bytes.Clone(legal)
	for i := range legal {
		if legal[i] != other[i] {
			logicalMDBXAssert(t, legal[i] == 36 && other[i] == 35, "cursor height byte premise at %d: %d/%d", i, legal[i], other[i])
			cursorAbove[i] = 38
		}
	}
	logicalMDBXAssert(t, !bytes.Equal(cursorAbove, legal), "cursor height byte not found")
	logicalMDBXAssert(t, bytes.Equal(legal[2:10], []byte{0, 0, 0, 0, 0, 0, 0, 4}) && bytes.Equal(legal[40:48], []byte{0, 0, 0, 0, 0, 0, 0, 3}), "active roles premise: %x %x", legal[2:10], legal[40:48])
	damaged := map[string][]byte{"control": legal, "cursor above tip": cursorAbove}
	// A row is the changed byte and its value: the target lag, the active or the active lag ID.
	for label, damage := range map[string][2]byte{"target lag zero": {17, 0}, "target lag = target": {17, 5}, "target lag = active": {47, 6}, "target lag = active lag": {9, 6}, "target lag = next": {17, 7}, "target lag above next": {17, 8}} {
		value := bytes.Clone(legal)
		value[damage[0]] = damage[1]
		damaged[label] = value
	}
	for label, value := range damaged {
		w := rtNew(t, rtStable())
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.s, 0, []byte{2}, value) == nil, "%s seed", label)
		image := rtImage(t, w)
		var stale *mdbx.Reader
		logicalMDBXAssert(t, label == "control" || w.s.View(func(r *mdbx.Reader) error { stale = r; return nil }) == nil, "%s other Reader", label)
		run := rtWholePlan(t, w, func(r *mdbx.Reader) (*mdbx.Reader, ReplayTargetConversionInputV1) {
			if label == "control" {
				return r, ReplayTargetConversionInputV1{Reader: r, Envelope: rtWhole(), Cause: ReplayTargetConversionTargetLocalV1}
			}
			return r, ReplayTargetConversionInputV1{Reader: stale, Envelope: rtWhole()}
		}, nil)
		logicalMDBXAssert(t, label == "control" || stale != nil, "R1 %s: no other Reader", label)
		if label == "control" {
			rtWholeConverted(t, w, image, run, rtWholeDone(5, 6, nil), rtWholeConsulted(t, 3, 0, 1), "R1 control")
			continue
		}
		var engine *mdbx.EngineError
		logicalMDBXAssert(t, reflect.TypeOf(run.planErr) == reflect.TypeOf(engine) && errors.As(run.planErr, &engine) && engine.Class == mdbx.EngineIntegrity,
			"R1 %s: not the Reader's integrity error: %T %v", label, run.planErr, run.planErr)
		logicalMDBXAssert(t, run.err == run.planErr, "R1 %s: the raw error is not the planner's error itself (the Reader's recorded failure): %v vs %v", label, run.err, run.planErr)
		logicalMDBXAssert(t, errors.Is(run.err, run.planErr) && reflect.ValueOf(run.batch).IsZero() && recoveryClass(run.planErr, "") == "TERMINAL_STORE_INTEGRITY(canonical)" &&
			run.truth == mdbx.CommitTruthOld && run.stage == mdbx.UpdateStagePrewrite && run.index == -1, "R1 %s: %+v %d/%d %v", label, run.batch, run.truth, run.stage, run.err)
		rtWholeOutcome(t, ProjectReplayWholeTargetConversionMDBX(run.truth, run.stage, run.err), mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, run.err, "TERMINAL_STORE_INTEGRITY(canonical)", "OLD", "R1 "+label)
	}
}

// R4: a transient native failure of the envelope get is the Reader's EngineIO error unchanged,
// LOCAL_RESOURCE_UNAVAILABLE(storage_io), never an empty Batch with a nil error, and the raw UpdateTreeV1 tuple projects
// to LOCAL_RESOURCE_UNAVAILABLE(storage_io)/OLD; nothing is written. The raw error is the planner's error itself (the
// R1 identity argument).
func TestReplayWholeTargetFixtureReadEIO(t *testing.T) {
	w := rtNew(t, rtWhole())
	image := rtImage(t, w)
	envelope := rtEnvelope(t, w)
	var run rtWholeRun
	evidence, err := mdbx.FixtureSelectedDamage(w.s, w.owner, mdbx.SelectedDamageGetEIO, 0, []byte{2}, func() {
		run = rtWholePlan(t, w, rtWholeInput(envelope, ReplayTargetConversionTargetLocalV1, nil), nil)
	})
	logicalMDBXAssert(t, err == nil && evidence.Faults == 1, "R4 fixture: %v %+v", err, evidence)
	logicalMDBXAssert(t, run.err == run.planErr, "R4: the raw error is not the planner's error itself (the Reader's recorded failure): %v vs %v", run.err, run.planErr)
	var engine *mdbx.EngineError
	logicalMDBXAssert(t, reflect.TypeOf(run.planErr) == reflect.TypeOf(engine) && errors.As(run.planErr, &engine) && engine.Class == mdbx.EngineIO && reflect.ValueOf(run.batch).IsZero() &&
		recoveryClass(run.planErr, "") == "LOCAL_RESOURCE_UNAVAILABLE(storage_io)" && errors.Is(run.err, run.planErr) && run.truth == mdbx.CommitTruthOld, "R4: %+v %v %v", run.batch, run.planErr, run.err)
	rtWholeOutcome(t, ProjectReplayWholeTargetConversionMDBX(run.truth, run.stage, run.err), mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, run.err, "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", "OLD", "R4 EIO")
	w.reopen(t)
	logicalMDBXAssert(t, reflect.DeepEqual(image, rtImage(t, w)), "R4: image changed")
}

// C8, C13, H1: a possibly crossed conversion commit of each cause, classified by strict readback and projected:
// equality-old OLD, equality-new NEW, unreadable or a third image UNKNOWN, each TERMINAL_PERSISTENCE with the raw
// CommitError kept and no Decision or Replay. Reopen reads exactly the preimage (OLD) or the planned envelope (NEW,
// unreadable); a second planner call on the converted envelope is STALE_LOCAL_PLAN with no Batch.
func TestReplayWholeTargetFixtureCrossed(t *testing.T) {
	tuple := func() *mdbx.InvalidBranchV1 { return rtTuple(37, 0x37, "BLOCK_ERR_SUBSIDY_EXCEEDED") }
	for _, cause := range []ReplayTargetConversionCauseV1{ReplayTargetConversionTargetLocalV1, ReplayTargetConversionInvalidityV1, ReplayTargetConversionRecoveryCoreV1} {
		var invalidity, slot *mdbx.InvalidBranchV1
		if cause == ReplayTargetConversionInvalidityV1 {
			invalidity, slot = tuple(), tuple()
		}
		for _, c := range []struct {
			scenario      mdbx.SelectedDamageScenario
			truth         mdbx.CommitTruth
			result, canon string
		}{
			{mdbx.SelectedDamageCommitOld, mdbx.CommitTruthOld, "TERMINAL_PERSISTENCE(old)", "OLD"},
			{mdbx.SelectedDamageCommitNew, mdbx.CommitTruthNew, "TERMINAL_PERSISTENCE(new)", "NEW"},
			{mdbx.SelectedDamageCommitUnreadable, mdbx.CommitTruthUnknown, "TERMINAL_PERSISTENCE(neither_or_unreadable)", "UNKNOWN"},
			{mdbx.SelectedDamageCommitThird, mdbx.CommitTruthUnknown, "TERMINAL_PERSISTENCE(neither_or_unreadable)", "UNKNOWN"},
		} {
			label := fmt.Sprintf("cause %d scenario %d", cause, c.scenario)
			w := rtNew(t, rtWhole())
			pre := rtImage(t, w)
			envelope := rtEnvelope(t, w)
			var run rtWholeRun
			evidence, err := mdbx.FixtureSelectedDamage(w.s, w.owner, c.scenario, 0, []byte{2}, func() {
				run = rtWholePlan(t, w, rtWholeInput(envelope, cause, invalidity), nil)
			})
			logicalMDBXAssert(t, err == nil && evidence.BeginWrite == 1 && evidence.Commits == 1 && run.planErr == nil && len(run.batch.Mutations) == 1, "%s fixture: %v %+v %v", label, err, evidence, run.planErr)
			out := ProjectReplayWholeTargetConversionMDBX(run.truth, run.stage, run.err)
			rtWholeOutcome(t, out, c.truth, mdbx.UpdateStageCommitMayHaveCrossed, run.err, c.result, c.canon, label)
			replayCrossedErr(t, run.err, c.truth, c.scenario == mdbx.SelectedDamageCommitUnreadable)
			if c.scenario == mdbx.SelectedDamageCommitThird {
				continue // The 0x7f third image is no legal envelope; the store is not reopened.
			}
			w.reopen(t)
			if c.truth == mdbx.CommitTruthOld {
				logicalMDBXAssert(t, reflect.DeepEqual(pre, rtImage(t, w)), "%s: preimage changed", label)
				continue
			}
			want := rtWholeDone(5, 6, slot)
			logicalMDBXAssert(t, reflect.DeepEqual(rtEnvelope(t, w), want), "%s reopen: %+v", label, rtEnvelope(t, w))
			image := rtImage(t, w)
			again := rtWholePlan(t, w, rtWholeInput(want, ReplayTargetConversionRecoveryCoreV1, nil), nil)
			rtWholeRefused(t, w, image, again, "STALE_LOCAL_PLAN", "H1 repeat "+label)
		}
	}
}

// R5, C8, C13: native faults of the conversion transaction for every cause: a failed write begin (a definite abort) is
// LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)/OLD at PREWRITE, a failed put of the envelope is
// LOCAL_PERSISTENCE_ERROR(precommit)/OLD at WRITE_STARTED_DEFINITELY_PRECOMMIT; nothing is committed in either and the
// replay image is unchanged.
func TestReplayWholeTargetFixtureFaults(t *testing.T) {
	tuple := rtTuple(37, 0x37, "BLOCK_ERR_SUBSIDY_EXCEEDED")
	for _, c := range []struct {
		label    string
		scenario mdbx.SelectedDamageScenario
		key      []byte
		stage    mdbx.UpdateStage
		result   string
	}{
		{"write begin", mdbx.SelectedDamageWriteBeginTxnFull, nil, mdbx.UpdateStagePrewrite, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)"},
		{"envelope put", mdbx.SelectedDamagePutEIO, []byte{2}, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, "LOCAL_PERSISTENCE_ERROR(precommit)"},
	} {
		for cause, invalidity := range map[ReplayTargetConversionCauseV1]*mdbx.InvalidBranchV1{ReplayTargetConversionTargetLocalV1: nil, ReplayTargetConversionInvalidityV1: tuple, ReplayTargetConversionRecoveryCoreV1: nil} {
			label := fmt.Sprintf("%s cause %d", c.label, cause)
			w := rtNew(t, rtWhole())
			image := rtImage(t, w)
			envelope := rtEnvelope(t, w)
			var run rtWholeRun
			evidence, err := mdbx.FixtureSelectedDamage(w.s, w.owner, c.scenario, 0, c.key, func() {
				run = rtWholePlan(t, w, rtWholeInput(envelope, cause, invalidity), nil)
			})
			logicalMDBXAssert(t, err == nil && evidence.Faults == 1 && evidence.Commits == 0 && run.planErr == nil && len(run.batch.Mutations) == 1 && run.err != nil, "%s fixture: %v %+v %v", label, err, evidence, run.err)
			rtWholeOutcome(t, ProjectReplayWholeTargetConversionMDBX(run.truth, run.stage, run.err), mdbx.CommitTruthOld, c.stage, run.err, c.result, "OLD", label)
			w.reopen(t)
			logicalMDBXAssert(t, reflect.DeepEqual(image, rtImage(t, w)), "%s: image changed", label)
		}
	}
}

// R11: the consulted envelope row drifts after the planner read and before the UpdateTreeV1 write begins: raw
// OLD/PREWRITE with the write snapshot EngineStateMismatch kept, projected STALE_LOCAL_PLAN/OLD with an empty Decision
// and Replay nil.
func TestReplayWholeTargetFixtureSnapshotDrift(t *testing.T) {
	w := rtNew(t, rtWhole())
	envelope := rtEnvelope(t, w)
	var run rtWholeRun
	drift, err := mdbx.FixtureWriteSnapshotDrift(w.s, 0, []byte{2}, func() {
		run = rtWholePlan(t, w, rtWholeInput(envelope, ReplayTargetConversionTargetLocalV1, nil), nil)
	})
	logicalMDBXAssert(t, err == nil && drift == 1 && run.planErr == nil && len(run.batch.Mutations) == 1, "R11 drift: %d %v %v", drift, err, run.planErr)
	var mismatch *mdbx.EngineError
	logicalMDBXAssert(t, errors.As(run.err, &mismatch) && mismatch.Class == mdbx.EngineStateMismatch && mismatch.Diagnostic == "OLD/write snapshot mismatch", "R11 raw cause: %T %v", run.err, run.err)
	rtWholeOutcome(t, ProjectReplayWholeTargetConversionMDBX(run.truth, run.stage, run.err), mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, run.err, "STALE_LOCAL_PLAN", "OLD", "R11 drift")
}
