//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"encoding/binary"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const seedWalkUnreachedErr = "selected damage fixture site was not reached exactly as armed"

type seedWalkFixtureResult struct {
	out      ImageSeedWalkOutcomeV1
	truth    mdbx.CommitTruth
	stage    mdbx.UpdateStage
	uErr     error
	evidence mdbx.SelectedDamageEvidence
	hErr     error
}

type seedWalkFixtureSummary struct {
	truth     mdbx.CommitTruth
	stage     mdbx.UpdateStage
	uErr      error
	evidence  mdbx.SelectedDamageEvidence
	hErr      error
	nativeErr error
}

func (w *seedWalkWorld) runFixturePlanner(
	t *testing.T, ctx context.Context, cfg *ImageSeedWalkConfigV1, callerHold uint64,
	scenario mdbx.SelectedDamageScenario, rank uint8, key []byte,
	afterWalk func(r *mdbx.Reader, out ImageSeedWalkOutcomeV1),
	afterHold func(res seedWalkFixtureResult),
) seedWalkFixtureSummary {
	t.Helper()
	var sum seedWalkFixtureSummary
	plannerRan := false
	afterHoldRan := afterHold == nil
	opErr := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		return account.WithReservation(callerHold, func() error {
			var res seedWalkFixtureResult
			res.evidence, res.hErr = mdbx.FixtureSelectedDamage(w.store, w.owner, scenario, rank, key, func() {
				res.truth, res.stage, _, res.uErr = w.store.UpdateImageV1(account, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					plannerRan = true
					res.out = WalkImageSeedsMDBX(ctx, r, account, cfg)
					if afterWalk != nil {
						afterWalk(r, res.out)
					}
					if res.out.Origin == ImageSeedWalkOriginNativeV1 {
						return mdbx.TreeImagePublicationV1{}, res.out.Err
					}
					return mdbx.TreeImagePublicationV1{}, errSeedWalkTestStop
				})
			})
			if afterHold != nil {
				afterHoldRan = true
				afterHold(res)
			}
			sum = seedWalkFixtureSummary{
				truth:    res.truth,
				stage:    res.stage,
				uErr:     res.uErr,
				evidence: res.evidence,
				hErr:     res.hErr,
			}
			if res.out.Origin == ImageSeedWalkOriginNativeV1 {
				sum.nativeErr = res.out.Err
			}
			return nil
		})
	})
	logicalMDBXAssert(t, opErr == nil && plannerRan && afterHoldRan, "fixture planner wrapper err=%v planner=%v afterHold=%v", opErr, plannerRan, afterHoldRan)
	return sum
}

func seedWalkCaptureActiveReader(r *mdbx.Reader) ([]byte, bool, error) {
	raw, found, err := r.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{3})
	return bytes.Clone(raw), found, err
}

func seedWalkAssertCapturedActiveReader(t *testing.T, raw []byte, found bool, err error, dbID [32]byte) {
	t.Helper()
	logicalMDBXAssert(t, err == nil && found && bytes.Equal(raw, dbID[:]), "reader follow-up get failed: found=%v err=%v", found, err)
}

func seedWalkAssertUpdateDedupEngineErr(t *testing.T, uErr, outErr error) {
	t.Helper()
	uEE, uOK := any(uErr).(*mdbx.EngineError)
	logicalMDBXAssert(t, uOK && uEE != nil, "UpdateImageV1 joined error instead of deduplicating recorded EngineError: %T (%v)", uErr, uErr)
	outEE, outOK := any(outErr).(*mdbx.EngineError)
	logicalMDBXAssert(t, outOK && uEE == outEE, "UpdateImageV1 returned distinct EngineError: uErr=%v outErr=%v", uErr, outErr)
}

func seedWalkAssertUnreached(t *testing.T, ev mdbx.SelectedDamageEvidence, err error) {
	t.Helper()
	logicalMDBXAssert(t, ev.Faults == 0 && err != nil && err.Error() == seedWalkUnreachedErr, "unexpected armed site: faults=%d err=%v", ev.Faults, err)
}

func seedWalkAssertNoWrites(t *testing.T, ev mdbx.SelectedDamageEvidence) {
	t.Helper()
	logicalMDBXAssert(t, ev.BeginWrite == 0 && ev.Commits == 0 && ev.Deletes == 0, "unexpected write evidence: %+v", ev)
}

func seedWalkAssertZeroPullsActiveReader(t *testing.T, ev mdbx.SelectedDamageEvidence, label string) {
	t.Helper()
	logicalMDBXAssert(t, ev.OldPulls[1] == 0 && ev.NodePulls == 0 && ev.OldGets == [8]uint64{1} && ev.NodeGets == 0, "%s ev=%+v", label, ev)
	seedWalkAssertNoWrites(t, ev)
}

func seedWalkAssertTerminalStoreClosed(t *testing.T, w *seedWalkWorld, wantErr error) {
	t.Helper()
	logicalMDBXAssert(t, !w.store.IsOpenV1(), "store stayed open after native error")
	called := false
	next := w.store.View(func(*mdbx.Reader) error { called = true; return nil })
	logicalMDBXAssert(t, !called && any(next) == any(wantErr), "closed store view mismatch: called=%v got=%v want=%v", called, next, wantErr)
}

func seedWalkAssertFollowUpAccepts(t *testing.T, w *seedWalkWorld, limits ImageSeedWalkLimitsV1) {
	t.Helper()
	cfg := w.config(limits)
	truth, stage, uErr := w.runInPlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, nil, func(out ImageSeedWalkOutcomeV1, _ mdbx.CommitTruth, _ mdbx.UpdateStage, _ error) {
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1, "follow-up hold live=%d", mdbx.FixtureReservationLive(w.owner))
		seedWalkAssertAccepted(t, w, out)
	})
	logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStagePrewrite && any(uErr) == any(errSeedWalkTestStop), "follow-up planner abort mismatch: %v %v %v", truth, stage, uErr)
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "follow-up walk state live=%d open=%v", mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
}

func seedWalkExtraLeafKey(t *testing.T, gen uint64) []byte {
	t.Helper()
	id := mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: [36]byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	}}
	key, err := mdbx.TreeNodeKey(gen, id)
	logicalMDBXAssert(t, err == nil, "extra leaf key: %v", err)
	return key
}

func seedWalkRoleRows(t *testing.T, w *seedWalkWorld, gen uint64, rank uint8) []mdbx.PrefixRow {
	t.Helper()
	var rows []mdbx.PrefixRow
	err := w.store.View(func(r *mdbx.Reader) error {
		page, pErr := r.PrefixPage(mdbx.TreeSchemaV1DBIs()[rank], seedWalkU64Key(gen), nil, mdbx.MaxPrefixPageRows, 1<<20)
		logicalMDBXAssert(t, pErr == nil && page.Stop == mdbx.PrefixPageExhausted, "read seed rows rank=%d err=%v", rank, pErr)
		rows = page.Rows
		return nil
	})
	logicalMDBXAssert(t, err == nil, "view seed rows: %v", err)
	return rows
}

func seedWalkNewDepthOneTrailingWorld(t *testing.T) (*seedWalkWorld, []byte) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	extraKey := seedWalkExtraLeafKey(t, w.curGen)
	extraVal := bytes.Repeat([]byte{0x5a}, 32)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 8, extraKey, extraVal) == nil, "seed trailing extra leaf")
	return w, extraKey
}

func TestImageSeedWalkFixtureNativePullCountsAndNoWrites(t *testing.T) {
	cases := []struct {
		name      string
		entries   []UTXOImageEntry
		profile   string
		limits    ImageSeedWalkLimitsV1
		wantEntry uint64
		wantNode  uint64
	}{
		{"n0_pruned", nil, "pruned", ImageSeedWalkLimitsV1{10, 1 << 20, 10, 1 << 20, 16, 16 << 20}, 2, 2},
		{"n1_archive", seedWalkSixEntries()[:1], "archive", ImageSeedWalkLimitsV1{10, 1 << 20, 10, 1 << 20, 16, 16 << 20}, 4, 4},
		{"n6_rows_1_1", seedWalkSixEntries(), "pruned", ImageSeedWalkLimitsV1{1, 65_604, 1, 186, 64, 64 << 20}, 24, 44},
		{"n6_rows_1_2", seedWalkSixEntries(), "pruned", ImageSeedWalkLimitsV1{1, 65_604, 2, 4096, 64, 64 << 20}, 24, 34},
		{"n6_single_page", seedWalkSixEntries(), "archive", ImageSeedWalkLimitsV1{10, 1 << 20, 20, 1 << 20, 16, 16 << 20}, 14, 24},
		{"vault_byte_limits", seedWalkVaultEntries(), "pruned", ImageSeedWalkLimitsV1{10, 65_604, 10, 186, 64, 64 << 20}, 12, 18},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newSeedWalkTerminalWorld(t, tc.entries, tc.profile)
			before := w.image(t)
			cfg := w.config(tc.limits)
			sum := w.runFixturePlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(_ *mdbx.Reader, o ImageSeedWalkOutcomeV1) {
				seedWalkAssertAccepted(t, w, o)
			}, func(res seedWalkFixtureResult) {
				logicalMDBXAssert(t, res.hErr == nil, "probe harness error: %v", res.hErr)
				seedWalkAssertAccepted(t, w, res.out)
				seedWalkAssertNoWrites(t, res.evidence)
				logicalMDBXAssert(t, res.evidence.OldGets == [8]uint64{} && res.evidence.NodeGets == 0, "unexpected mdbx_get during walk: oldGets=%v nodeGets=%d", res.evidence.OldGets, res.evidence.NodeGets)
				logicalMDBXAssert(t, res.evidence.OldPulls[1] == tc.wantEntry && res.evidence.NodePulls == tc.wantNode, "pulls entry=%d node=%d want %d/%d", res.evidence.OldPulls[1], res.evidence.NodePulls, tc.wantEntry, tc.wantNode)
				logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1, "accepted hold live=%d", mdbx.FixtureReservationLive(w.owner))
			})
			logicalMDBXAssert(t, sum.hErr == nil && sum.truth == mdbx.CommitTruthOld && sum.stage == mdbx.UpdateStagePrewrite && any(sum.uErr) == any(errSeedWalkTestStop) && sum.evidence.Commits == 0, "accepted summary mismatch: %+v", sum)

			_ = w.runFixturePlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				seedWalkAssertActiveReader(t, r, w.dbID)
			}, func(resReader seedWalkFixtureResult) {
				logicalMDBXAssert(t, resReader.hErr == nil && resReader.evidence.OldGets[0] == 1 && resReader.evidence.NodeGets == 0, "reader probe gets old=%v node=%d hErr=%v", resReader.evidence.OldGets, resReader.evidence.NodeGets, resReader.hErr)
				seedWalkAssertAccepted(t, w, resReader.out)
				seedWalkAssertNoWrites(t, resReader.evidence)
			})
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1() && reflect.DeepEqual(before, w.image(t)), "post-walk state drifted")
		})
	}
}

func TestImageSeedWalkFixtureReservationLifecycle(t *testing.T) {
	t.Run("inter_role_release_and_live_observations", func(t *testing.T) {
		seedWalkFixtureCheckInterRoleRelease(t)
	})
	t.Run("combined_upper_bound_ceiling", func(t *testing.T) {
		seedWalkFixtureCheckCombinedCeiling(t)
	})
	t.Run("headroom_boundaries_zero_pulls", func(t *testing.T) {
		seedWalkFixtureCheckHeadroomZeroPulls(t)
	})
	t.Run("mid_walk_competing_growth_exact_live", func(t *testing.T) {
		seedWalkFixtureCheckMidWalkContentionLive(t)
	})
	t.Run("panic_and_goexit_release_live", func(t *testing.T) {
		seedWalkFixtureCheckUnwindLive(t)
	})
}

func seedWalkFixtureCheckInterRoleRelease(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries(), "pruned")
	callerHold := mdbx.LaneMaxBytes - seedWalkMinFrameBytes
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	// Current uses 6 entry + 11 node = 17 pages (34 role polls); poll 1 is preflight, poll 36 is inter-role.
	const interRolePoll int64 = 1 + 2*(6+11) + 1
	var observedInterRole uint64
	var observedReturn uint64
	var mismatchLive bool
	hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
		live := mdbx.FixtureReservationLive(w.owner)
		want := callerHold + seedWalkMinFrameBytes
		if call == 1 || call == interRolePoll {
			want = callerHold
		}
		if call == interRolePoll {
			observedInterRole = live
		}
		if live != want {
			mismatchLive = true
		}
		return nil
	}}
	_ = w.runFixturePlanner(t, hook, &cfg, callerHold, mdbx.SelectedDamageProbeOnly, 0, nil, func(_ *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		observedReturn = mdbx.FixtureReservationLive(w.owner)
	}, func(res seedWalkFixtureResult) {
		logicalMDBXAssert(t, res.hErr == nil && !mismatchLive, "live observation mismatch hErr=%v", res.hErr)
		seedWalkAssertAccepted(t, w, res.out)
		logicalMDBXAssert(t, observedInterRole == callerHold && observedReturn == callerHold && mdbx.FixtureReservationLive(w.owner) == callerHold, "live checkpoints inter=%d ret=%d hold=%d want=%d", observedInterRole, observedReturn, mdbx.FixtureReservationLive(w.owner), callerHold)
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0, "post-hold live=%d want 0", mdbx.FixtureReservationLive(w.owner))
}

func seedWalkFixtureCheckCombinedCeiling(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries()[:1], "pruned")
	cfg := w.config(ImageSeedWalkLimitsV1{1, 154_077_813, 1, 186, 4, 308_155_998})
	// N=1 takes 1 entry + 1 node page for current (polls 2..5); poll 6 is inter-role.
	const interRolePoll int64 = 6
	var badLive, sawInterRole bool
	var retLive uint64
	hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
		live := mdbx.FixtureReservationLive(w.owner)
		want := mdbx.LaneMaxBytes
		if call == 1 || call == interRolePoll {
			want = ImageSeedWalkResultBytesV1
		}
		if call == interRolePoll {
			sawInterRole = true
		}
		if live != want {
			badLive = true
		}
		return nil
	}}
	_ = w.runFixturePlanner(t, hook, &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(_ *mdbx.Reader, o ImageSeedWalkOutcomeV1) {
		retLive = mdbx.FixtureReservationLive(w.owner)
		seedWalkAssertAccepted(t, w, o)
	}, func(res seedWalkFixtureResult) {
		logicalMDBXAssert(t, res.hErr == nil && sawInterRole && !badLive, "ceiling live hErr=%v inter=%v bad=%v", res.hErr, sawInterRole, badLive)
		seedWalkAssertAccepted(t, w, res.out)
		logicalMDBXAssert(t, retLive == ImageSeedWalkResultBytesV1 && mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1, "ceiling live ret=%d hold=%d", retLive, mdbx.FixtureReservationLive(w.owner))
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0, "ceiling live after=%d", mdbx.FixtureReservationLive(w.owner))
}

func seedWalkFixtureCheckHeadroomZeroPulls(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries()[:1], "pruned")
	cfg := w.config(seedWalkMinimalLimits(16, 16<<20))
	// Out-of-contract capacity probe: owner limit below MinReservationLimit refuses positive caller holds.
	lowOwner, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit - 1)
	logicalMDBXAssert(t, err == nil, "low owner: %v", err)
	var lowOut ImageSeedWalkOutcomeV1
	var opErr error
	lowRan := false
	evLow, hErr := mdbx.FixtureSelectedDamage(w.store, lowOwner, mdbx.SelectedDamageProbeOnly, 0, nil, func() {
		opErr = lowOwner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			return w.store.View(func(r *mdbx.Reader) error {
				lowRan = true
				lowOut = WalkImageSeedsMDBX(t.Context(), r, acc, &cfg)
				return nil
			})
		})
	})
	logicalMDBXAssert(t, hErr == nil && opErr == nil && lowRan, "low owner wrapper hErr=%v opErr=%v ran=%v", hErr, opErr, lowRan)
	logicalMDBXAssert(t, evLow.OldPulls[1] == 0 && evLow.NodePulls == 0 && mdbx.FixtureReservationLive(lowOwner) == 0, "low owner pulls=%+v", evLow)
	seedWalkAssertRefused(t, lowOut, ImageSeedWalkOriginCapacityV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
	logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(lowOut.Err), "low owner capacity err=%v", lowOut.Err)

	laneHold := mdbx.LaneMaxBytes - seedWalkMinFrameBytes + 1
	_ = w.runFixturePlanner(t, t.Context(), &cfg, laneHold, mdbx.SelectedDamageProbeOnly, 0, nil, func(_ *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == laneHold, "lane deny leaked bytes")
	}, func(resLane seedWalkFixtureResult) {
		logicalMDBXAssert(t, resLane.hErr == nil && resLane.evidence.OldPulls[1] == 0 && resLane.evidence.NodePulls == 0, "lane deny pulls=%+v", resLane.evidence)
		seedWalkAssertRefused(t, resLane.out, ImageSeedWalkOriginCapacityV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
		logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(resLane.out.Err) && mdbx.FixtureReservationLive(w.owner) == laneHold, "lane deny err=%v live=%d", resLane.out.Err, mdbx.FixtureReservationLive(w.owner))
	})

	aggHold := mdbx.MinReservationLimit - ImageSeedWalkResultBytesV1 - seedWalkMinFrameBytes + 1
	rtCharges(t, w.owner, aggHold, func() {
		_ = w.runFixturePlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(_ *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == aggHold+ImageSeedWalkResultBytesV1, "aggregate deny leaked bytes")
		}, func(resAgg seedWalkFixtureResult) {
			logicalMDBXAssert(t, resAgg.hErr == nil && resAgg.evidence.OldPulls[1] == 0 && resAgg.evidence.NodePulls == 0, "agg deny pulls=%+v", resAgg.evidence)
			seedWalkAssertRefused(t, resAgg.out, ImageSeedWalkOriginCapacityV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(resAgg.out.Err) && mdbx.FixtureReservationLive(w.owner) == aggHold+ImageSeedWalkResultBytesV1, "agg deny err=%v live=%d", resAgg.out.Err, mdbx.FixtureReservationLive(w.owner))
		})
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0, "aggregate leaked after cleanup")
	seedWalkAssertFollowUpAccepts(t, w, seedWalkMinimalLimits(16, 16<<20))
}

func seedWalkFixtureCheckMidWalkContentionLive(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries(), "pruned")
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	aggHold := mdbx.MinReservationLimit - ImageSeedWalkResultBytesV1 - seedWalkMinFrameBytes
	preWalkLive := aggHold + ImageSeedWalkResultBytesV1
	aggRan := false
	rtCharges(t, w.owner, aggHold, func() {
		aggRan = true
		callerOpRan, callerResRan := false, false
		callerErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			callerOpRan = true
			return acc.WithReservation(ImageSeedWalkResultBytesV1, func() error {
				callerResRan = true
				seedWalkFixtureRunContentionScope(t, w, acc, &cfg, preWalkLive)
				afterCompExit := mdbx.FixtureReservationLive(w.owner)
				logicalMDBXAssert(t, afterCompExit == preWalkLive, "after competing exit live=%d want=%d", afterCompExit, preWalkLive)
				return nil
			})
		})
		logicalMDBXAssert(t, callerErr == nil && callerOpRan && callerResRan, "caller wrapper err=%v ran=%v/%v", callerErr, callerOpRan, callerResRan)
		afterCallerExit := mdbx.FixtureReservationLive(w.owner)
		logicalMDBXAssert(t, afterCallerExit == aggHold, "after caller exit live=%d want=%d", afterCallerExit, aggHold)
	})
	logicalMDBXAssert(t, aggRan && mdbx.FixtureReservationLive(w.owner) == 0, "final live nonzero aggRan=%v live=%d", aggRan, mdbx.FixtureReservationLive(w.owner))
	seedWalkAssertFollowUpAccepts(t, w, seedWalkMinimalLimits(64, 64<<20))
}

func seedWalkFixtureRunContentionScope(t *testing.T, w *seedWalkWorld, acc *mdbx.OperationAccount, cfg *ImageSeedWalkConfigV1, preWalkLive uint64) {
	t.Helper()
	const interRolePoll int64 = 1 + 2*(6+11) + 1
	compOpRan, compGrowRan := false, false
	compErr := w.owner.WithOperation(mdbx.LaneOperation, func(other *mdbx.OperationAccount) error {
		compOpRan = true
		return other.WithGrowingReservationV1(func(grow func(uint64) error) error {
			compGrowRan = true
			var growErr error
			var grew, plannerRan bool
			var interRoleLive, retLive uint64
			var res seedWalkFixtureResult
			hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
				if call == interRolePoll {
					grew = true
					interRoleLive = mdbx.FixtureReservationLive(w.owner)
					growErr = grow(1)
				}
				return nil
			}}
			res.evidence, res.hErr = mdbx.FixtureSelectedDamage(w.store, w.owner, mdbx.SelectedDamageProbeOnly, 0, nil, func() {
				res.truth, res.stage, _, res.uErr = w.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					plannerRan = true
					res.out = WalkImageSeedsMDBX(hook, r, acc, cfg)
					retLive = mdbx.FixtureReservationLive(w.owner)
					seedWalkAssertActiveReader(t, r, w.dbID)
					return mdbx.TreeImagePublicationV1{}, errSeedWalkTestStop
				})
			})
			logicalMDBXAssert(t, plannerRan && grew && growErr == nil, "contention hook planner=%v grew=%v grow=%v", plannerRan, grew, growErr)
			seedWalkAssertContentionOutcome(t, w, res, interRoleLive, retLive, preWalkLive)
			return nil
		})
	})
	logicalMDBXAssert(t, compErr == nil && compOpRan && compGrowRan, "competing wrapper err=%v ran=%v/%v", compErr, compOpRan, compGrowRan)
}

func seedWalkAssertContentionOutcome(t *testing.T, w *seedWalkWorld, res seedWalkFixtureResult, interRoleLive, retLive, preWalkLive uint64) {
	t.Helper()
	logicalMDBXAssert(t, res.hErr == nil, "contention harness err=%v", res.hErr)
	logicalMDBXAssert(t, res.truth == mdbx.CommitTruthOld && res.stage == mdbx.UpdateStagePrewrite && any(res.uErr) == any(errSeedWalkTestStop), "planner abort mismatch: %v %v %v", res.truth, res.stage, res.uErr)
	seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginCapacityV1, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1)
	logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(res.out.Err) && w.store.IsOpenV1(), "lag contention err=%v open=%v", res.out.Err, w.store.IsOpenV1())
	logicalMDBXAssert(t, res.evidence.OldPulls[1] == 12 && res.evidence.NodePulls == 22, "lag pulls ran on refusal: %+v", res.evidence)
	logicalMDBXAssert(t, interRoleLive == preWalkLive && retLive == preWalkLive+1, "live tracking interRole=%d ret=%d pre=%d", interRoleLive, retLive, preWalkLive)
}

func seedWalkFixtureCheckUnwindLive(t *testing.T) {
	t.Helper()
	seedWalkFixtureCheckPanicLive(t)
	seedWalkFixtureCheckGoexitLive(t)
}

func seedWalkFixtureCheckPanicLive(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries()[:1], "pruned")
	cfg := w.config(seedWalkMinimalLimits(16, 16<<20))
	var liveAtPanic uint64
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
			if call == 2 {
				liveAtPanic = mdbx.FixtureReservationLive(w.owner)
				panic("fixture panic unwind")
			}
			return nil
		}}
		_, _, _ = w.runInPlanner(t, hook, &cfg, ImageSeedWalkResultBytesV1, nil, nil)
	}()
	logicalMDBXAssert(t, recovered == "fixture panic unwind" && liveAtPanic == ImageSeedWalkResultBytesV1+seedWalkMinFrameBytes && mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "panic live=%d after=%d", liveAtPanic, mdbx.FixtureReservationLive(w.owner))
	seedWalkAssertFollowUpAccepts(t, w, seedWalkMinimalLimits(16, 16<<20))
}

func seedWalkFixtureCheckGoexitLive(t *testing.T) {
	t.Helper()
	w2 := newSeedWalkTerminalWorld(t, seedWalkSixEntries()[:1], "pruned")
	cleanup := w2.claimCleanup()
	cfg2 := w2.config(seedWalkMinimalLimits(16, 16<<20))
	done, abandoned := make(chan struct{}), make(chan struct{})
	var liveAtGoexit uint64
	var returnedNormal bool
	go func() {
		defer func() {
			select {
			case done <- struct{}{}:
			case <-abandoned:
				cleanup()
			}
		}()
		hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
			if call == 2 {
				liveAtGoexit = mdbx.FixtureReservationLive(w2.owner)
				runtime.Goexit()
			}
			return nil
		}}
		_ = w2.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			return acc.WithReservation(ImageSeedWalkResultBytesV1, func() error {
				_, _, _, _ = w2.store.UpdateImageV1(acc, func(r *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					_ = WalkImageSeedsMDBX(hook, r, acc, &cfg2)
					returnedNormal = true
					return mdbx.TreeImagePublicationV1{}, errSeedWalkTestStop
				})
				return nil
			})
		})
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-done:
		t.Cleanup(cleanup)
	case <-timer.C:
		close(abandoned)
		t.Fatal("fixture goexit worker timed out")
	}
	logicalMDBXAssert(t, !returnedNormal && liveAtGoexit == ImageSeedWalkResultBytesV1+seedWalkMinFrameBytes && mdbx.FixtureReservationLive(w2.owner) == 0 && w2.store.IsOpenV1(), "goexit returned=%v live=%d after=%d", returnedNormal, liveAtGoexit, mdbx.FixtureReservationLive(w2.owner))
	seedWalkAssertFollowUpAccepts(t, w2, seedWalkMinimalLimits(16, 16<<20))
}

func TestImageSeedWalkFixturePreflightAndBudgetPullCounts(t *testing.T) {
	t.Run("format2_and_failed_reader_zero_pulls", func(t *testing.T) {
		seedWalkFixtureCheckFormat2AndFailedReader(t)
	})
	t.Run("closed_gen_domain_and_ceiling_zero_pulls", func(t *testing.T) {
		seedWalkFixtureCheckPreflightZeroPulls(t)
	})
	t.Run("budget_exhaustion_exact_pulls_and_unreached_eio", func(t *testing.T) {
		seedWalkFixtureCheckBudgetPulls(t)
	})
	t.Run("trailing_node_page2_budget_and_cancel", func(t *testing.T) {
		seedWalkFixtureCheckTrailingNodePage2(t)
	})
	t.Run("mid_walk_cancel_exact_pulls", func(t *testing.T) {
		seedWalkFixtureCheckCancelPulls(t)
	})
}

func seedWalkFixtureCheckFormat2AndFailedReader(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries()[:1], "pruned")
	cfg := w.config(seedWalkMinimalLimits(16, 16<<20))
	seedWalkFixtureCheckFormat2ZeroPulls(t, w, &cfg)
	seedWalkFixtureCheckFailedReaderZeroPulls(t, w, &cfg)
}

func seedWalkFixtureCheckFormat2ZeroPulls(t *testing.T, w *seedWalkWorld, cfg *ImageSeedWalkConfigV1) {
	t.Helper()
	f2 := seedWalkOpenFormat2WithUTXO(t, w.curGen, w.lagGen)
	ran := false
	opErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		return acc.WithReservation(ImageSeedWalkResultBytesV1, func() error {
			var outF2 ImageSeedWalkOutcomeV1
			var viewErr error
			evF2, hErrF2 := mdbx.FixtureSelectedDamage(f2, w.owner, mdbx.SelectedDamageProbeOnly, 0, nil, func() {
				viewErr = f2.View(func(r *mdbx.Reader) error {
					ran = true
					outF2 = WalkImageSeedsMDBX(t.Context(), r, acc, cfg)
					logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1, "format-2 live changed")
					return nil
				})
			})
			logicalMDBXAssert(t, hErrF2 == nil && viewErr == nil && ran, "format-2 wrapper hErr=%v viewErr=%v ran=%v", hErrF2, viewErr, ran)
			logicalMDBXAssert(t, evF2.OldPulls[1] == 0 && evF2.NodePulls == 0 && mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1, "format-2 pulls=%+v live=%d", evF2, mdbx.FixtureReservationLive(w.owner))
			seedWalkAssertRefused(t, outF2, ImageSeedWalkOriginNativeV1, 0, ImageSeedWalkStreamNoneV1)
			seedWalkAssertEngineErr(t, outF2.Err, mdbx.EngineInvalidInput, "get", 0, "tree Reader required")
			return nil
		})
	})
	logicalMDBXAssert(t, opErr == nil && ran && mdbx.FixtureReservationLive(w.owner) == 0, "format-2 post-hold opErr=%v ran=%v live=%d", opErr, ran, mdbx.FixtureReservationLive(w.owner))
}

func seedWalkFixtureCheckFailedReaderZeroPulls(t *testing.T, w *seedWalkWorld, cfg *ImageSeedWalkConfigV1) {
	t.Helper()
	ran := false
	opErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		return acc.WithReservation(ImageSeedWalkResultBytesV1, func() error {
			var outFailed ImageSeedWalkOutcomeV1
			var viewErr error
			evFail, hErrFail := mdbx.FixtureSelectedDamage(w.store, w.owner, mdbx.SelectedDamageGetEIO, 0, []byte{3}, func() {
				viewErr = w.store.View(func(r *mdbx.Reader) error {
					ran = true
					_, _, getErr := r.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{3})
					logicalMDBXAssert(t, getErr != nil, "armed get EIO did not fire")
					outFailed = WalkImageSeedsMDBX(t.Context(), r, acc, cfg)
					logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1, "failed reader live changed")
					return getErr
				})
			})
			logicalMDBXAssert(t, hErrFail == nil && ran && viewErr != nil, "failed reader wrapper hErr=%v ran=%v viewErr=%v", hErrFail, ran, viewErr)
			logicalMDBXAssert(t, evFail.Faults == 1 && evFail.OldPulls[1] == 0 && evFail.NodePulls == 0, "failed reader ev=%+v", evFail)
			seedWalkAssertRefused(t, outFailed, ImageSeedWalkOriginNativeV1, 0, ImageSeedWalkStreamNoneV1)
			seedWalkAssertEngineErr(t, outFailed.Err, mdbx.EngineInvalidInput, "get", 0, "Reader is not active")
			return nil
		})
	})
	logicalMDBXAssert(t, opErr == nil && ran && mdbx.FixtureReservationLive(w.owner) == 0, "failed reader post-hold opErr=%v ran=%v live=%d", opErr, ran, mdbx.FixtureReservationLive(w.owner))
	w.reopenClosed(t)
	seedWalkAssertFollowUpAccepts(t, w, seedWalkMinimalLimits(16, 16<<20))
}

func seedWalkFixtureCheckPreflightZeroPulls(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkSixEntries()[:1], "pruned")
	baseCfg := w.config(seedWalkMinimalLimits(16, 16<<20))
	t.Run("closed_lane_account", func(t *testing.T) {
		seedWalkFixtureCheckClosedLaneZeroPulls(t, w, &baseCfg)
	})
	t.Run("generation_domain", func(t *testing.T) {
		seedWalkFixtureCheckGenDomainZeroPulls(t, w, baseCfg)
	})
	seedWalkFixtureCheckInvalidLimitsZeroPulls(t, w)
	seedWalkAssertFollowUpAccepts(t, w, seedWalkMinimalLimits(16, 16<<20))
}

func seedWalkFixtureCheckClosedLaneZeroPulls(t *testing.T, w *seedWalkWorld, baseCfg *ImageSeedWalkConfigV1) {
	t.Helper()
	var closedLane *mdbx.OperationAccount
	closedRan := false
	closedErr := w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		closedRan = true
		closedLane = a
		return nil
	})
	logicalMDBXAssert(t, closedErr == nil && closedRan, "closed lane setup err=%v ran=%v", closedErr, closedRan)
	wantClosedErr := closedLane.WithReservation(1, func() error { return nil })
	logicalMDBXAssert(t, wantClosedErr != nil && !mdbx.IsOperationReservationCapacity(wantClosedErr), "closed probe err=%v", wantClosedErr)
	var out ImageSeedWalkOutcomeV1
	var raw []byte
	var found, ran bool
	var viewErr, getErr error
	ev, hErr := mdbx.FixtureSelectedDamage(w.store, w.owner, mdbx.SelectedDamageProbeOnly, 0, nil, func() {
		viewErr = w.store.View(func(r *mdbx.Reader) error {
			ran = true
			out = WalkImageSeedsMDBX(t.Context(), r, closedLane, baseCfg)
			raw, found, getErr = seedWalkCaptureActiveReader(r)
			return nil
		})
	})
	logicalMDBXAssert(t, hErr == nil && viewErr == nil && ran, "closed probe wrapper hErr=%v viewErr=%v ran=%v", hErr, viewErr, ran)
	seedWalkAssertZeroPullsActiveReader(t, ev, "closed probe")
	seedWalkAssertRefused(t, out, ImageSeedWalkOriginDomainV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
	logicalMDBXAssert(t, any(out.Err) == any(wantClosedErr) && mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "closed probe err=%v want=%v live=%d open=%v", out.Err, wantClosedErr, mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
	seedWalkAssertCapturedActiveReader(t, raw, found, getErr, w.dbID)
}

func seedWalkFixtureCheckGenDomainZeroPulls(t *testing.T, w *seedWalkWorld, baseCfg ImageSeedWalkConfigV1) {
	t.Helper()
	for _, tc := range []struct {
		name     string
		cur, lag uint64
	}{
		{"zero_cur", 0, baseCfg.LagGeneration},
		{"zero_lag", baseCfg.CurrentGeneration, 0},
		{"equal_gens", baseCfg.CurrentGeneration, baseCfg.CurrentGeneration},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hook := &seedWalkHookCtx{Context: t.Context()}
			cfg := baseCfg
			cfg.CurrentGeneration, cfg.LagGeneration = tc.cur, tc.lag
			var (
				raw    []byte
				found  bool
				getErr error
			)
			_ = w.runFixturePlanner(t, hook, &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				raw, found, getErr = seedWalkCaptureActiveReader(r)
			}, func(res seedWalkFixtureResult) {
				logicalMDBXAssert(t, res.hErr == nil && hook.calls.Load() == 0, "gen probe hErr=%v ctxCalls=%d", res.hErr, hook.calls.Load())
				seedWalkAssertZeroPullsActiveReader(t, res.evidence, "gen probe")
				seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginDomainV1, 0, ImageSeedWalkStreamNoneV1)
				logicalMDBXAssert(t, any(res.out.Err) == any(ErrImageSeedCompareDomainV1) && mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1 && w.store.IsOpenV1(), "gen probe err=%v live=%d open=%v", res.out.Err, mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
				seedWalkAssertCapturedActiveReader(t, raw, found, getErr, w.dbID)
			})
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "gen probe post-hold live=%d open=%v", mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
		})
	}
}

func seedWalkFixtureCheckInvalidLimitsZeroPulls(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	cases := append(seedWalkInvalidLimitCases(), seedWalkLimitCase{
		name:   "combined_ceiling_active_ctx",
		limits: ImageSeedWalkLimitsV1{1, 154_077_814, 1, 186, 4, 308_156_000},
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seedWalkFixtureAssertInvalidLimitZeroPulls(t, w, tc.name, tc.limits)
		})
	}
}

func seedWalkFixtureAssertInvalidLimitZeroPulls(t *testing.T, w *seedWalkWorld, name string, limits ImageSeedWalkLimitsV1) {
	t.Helper()
	hook := &seedWalkHookCtx{Context: t.Context()}
	cfg := w.config(limits)
	var (
		raw    []byte
		found  bool
		getErr error
	)
	_ = w.runFixturePlanner(t, hook, &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		raw, found, getErr = seedWalkCaptureActiveReader(r)
	}, func(res seedWalkFixtureResult) {
		logicalMDBXAssert(t, res.hErr == nil && res.evidence.OldPulls[1] == 0 && res.evidence.NodePulls == 0 && res.evidence.OldGets == [8]uint64{1} && res.evidence.NodeGets == 0, "limit case %s ev=%+v hErr=%v", name, res.evidence, res.hErr)
		seedWalkAssertNoWrites(t, res.evidence)
		seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginLimitsV1, 0, ImageSeedWalkStreamNoneV1)
		logicalMDBXAssert(t, any(res.out.Err) == any(ErrImageSeedWalkLimitsV1) && hook.calls.Load() == 0 && mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1, "limit case %s err=%v ctxCalls=%d live=%d", name, res.out.Err, hook.calls.Load(), mdbx.FixtureReservationLive(w.owner))
		seedWalkAssertCapturedActiveReader(t, raw, found, getErr, w.dbID)
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "limit case %s post-hold live=%d open=%v", name, mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
}

func seedWalkFixtureCheckBudgetPulls(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	seedWalkFixtureCheckEntry2UnreachedEIO(t, w)
	seedWalkFixtureCheckBudgetProbes(t, w)
	seedWalkFixtureCheckInterRoleBudgetBeforeLagReserve(t, w)
	seedWalkAssertFollowUpAccepts(t, w, seedWalkMinimalLimits(64, 64<<20))
}

func seedWalkFixtureCheckEntry2UnreachedEIO(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	curRows := seedWalkRoleRows(t, w, w.curGen, 1)
	const eBytes, nBytes = uint64(65_604), uint64(186)
	row2Seek := append(bytes.Clone(curRows[1].Key), 0)
	for _, tc := range []struct {
		name      string
		pages     uint64
		readBytes uint64
	}{
		{"entry2_pages", 2, 64 << 20},
		{"entry2_bytes", 64, 2*eBytes + nBytes - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := w.config(seedWalkMinimalLimits(tc.pages, tc.readBytes))
			var afterRaw []byte
			var afterFound bool
			var afterErr error
			_ = w.runFixturePlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageStartupPullEIO, 1, row2Seek, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				afterRaw, afterFound, afterErr = seedWalkCaptureActiveReader(r)
			}, func(res seedWalkFixtureResult) {
				seedWalkAssertUnreached(t, res.evidence, res.hErr)
				seedWalkAssertNoWrites(t, res.evidence)
				seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginCapacityV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1)
				logicalMDBXAssert(t, any(res.out.Err) == any(ErrImageSeedWalkBudgetV1) && res.evidence.OldPulls[1] == 2 && res.evidence.NodePulls == 2 && res.evidence.OldGets == [8]uint64{1} && res.evidence.NodeGets == 0, "entry2 budget pulls=%+v", res.evidence)
				logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1 && w.store.IsOpenV1(), "entry2 budget hold live=%d open=%v", mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
				seedWalkAssertCapturedActiveReader(t, afterRaw, afterFound, afterErr, w.dbID)
			})
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "entry2 post-hold live=%d open=%v", mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
		})
	}
}

func seedWalkFixtureCheckBudgetProbes(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	const eBytes, nBytes = uint64(65_604), uint64(186)
	probeCases := []struct {
		name      string
		pages     uint64
		readBytes uint64
		role      ImageSeedRoleV1
		stream    ImageSeedWalkStreamV1
		wantEntry uint64
		wantNode  uint64
	}{
		{"before_cur_entry1_bytes", 64, eBytes - 1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1, 0, 0},
		{"before_cur_node1_pages", 1, 64 << 20, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1, 2, 0},
		{"before_cur_node1_bytes", 64, eBytes + nBytes - 1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1, 2, 0},
		{"inter_role_pages", 8, 64 << 20, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1, 6, 10},
		{"inter_role_bytes", 64, 3*eBytes + 5*nBytes + eBytes - 1, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1, 6, 10},
		{"inter_role_exact_entry_bytes_enters_lag", 64, 3*eBytes + 5*nBytes + eBytes, ImageSeedRoleLagV1, ImageSeedWalkStreamNodeV1, 8, 10},
		{"before_lag_node1_pages", 9, 64 << 20, ImageSeedRoleLagV1, ImageSeedWalkStreamNodeV1, 8, 10},
		{"before_lag_node1_bytes", 64, 4*eBytes + 5*nBytes + nBytes - 1, ImageSeedRoleLagV1, ImageSeedWalkStreamNodeV1, 8, 10},
	}
	for _, tc := range probeCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := w.config(seedWalkMinimalLimits(tc.pages, tc.readBytes))
			var afterRaw []byte
			var afterFound bool
			var afterErr error
			_ = w.runFixturePlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				afterRaw, afterFound, afterErr = seedWalkCaptureActiveReader(r)
			}, func(res seedWalkFixtureResult) {
				logicalMDBXAssert(t, res.hErr == nil && res.evidence.OldPulls[1] == tc.wantEntry && res.evidence.NodePulls == tc.wantNode && res.evidence.OldGets == [8]uint64{1} && res.evidence.NodeGets == 0, "budget probe pulls=%+v want %d/%d", res.evidence, tc.wantEntry, tc.wantNode)
				seedWalkAssertNoWrites(t, res.evidence)
				seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginCapacityV1, tc.role, tc.stream)
				logicalMDBXAssert(t, any(res.out.Err) == any(ErrImageSeedWalkBudgetV1) && mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1 && w.store.IsOpenV1(), "budget probe err=%v", res.out.Err)
				seedWalkAssertCapturedActiveReader(t, afterRaw, afterFound, afterErr, w.dbID)
			})
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "budget probe post-hold live=%d", mdbx.FixtureReservationLive(w.owner))
		})
	}
}

func seedWalkFixtureCheckInterRoleBudgetBeforeLagReserve(t *testing.T, w *seedWalkWorld) {
	t.Helper()
	// Grow aggregate by 1 byte on inter-role poll 18 so lag reservation would fail with owner capacity;
	// inter-role budget check still wins with ErrImageSeedWalkBudgetV1 before lag reservation.
	const eBytes, nBytes = uint64(65_604), uint64(186)
	aggHold := mdbx.MinReservationLimit - ImageSeedWalkResultBytesV1 - seedWalkMinFrameBytes
	for _, tc := range []struct {
		name      string
		pages     uint64
		readBytes uint64
	}{
		{"pages_exhausted", 8, 64 << 20},
		{"bytes_exhausted", 64, 3*eBytes + 5*nBytes + eBytes - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := w.config(seedWalkMinimalLimits(tc.pages, tc.readBytes))
			seedWalkFixtureRunInterRoleBudgetCase(t, w, &cfg, aggHold)
		})
	}
}

func seedWalkFixtureRunInterRoleBudgetCase(t *testing.T, w *seedWalkWorld, cfg *ImageSeedWalkConfigV1, aggHold uint64) {
	t.Helper()
	rtCharges(t, w.owner, aggHold, func() {
		compRan := false
		err := w.owner.WithOperation(mdbx.LaneOperation, func(other *mdbx.OperationAccount) error {
			return other.WithGrowingReservationV1(func(grow func(uint64) error) error {
				compRan = true
				var growErr, getErr error
				var raw []byte
				var grew, found bool
				hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
					if call == 18 {
						grew = true
						growErr = grow(1)
					}
					return nil
				}}
				_ = w.runFixturePlanner(t, hook, cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
					raw, found, getErr = seedWalkCaptureActiveReader(r)
				}, func(res seedWalkFixtureResult) {
					logicalMDBXAssert(t, res.hErr == nil && grew && growErr == nil, "inter-role grow hErr=%v grew=%v err=%v", res.hErr, grew, growErr)
					logicalMDBXAssert(t, res.evidence.OldPulls[1] == 6 && res.evidence.NodePulls == 10 && res.evidence.OldGets == [8]uint64{1} && res.evidence.NodeGets == 0, "inter-role budget order ev=%+v", res.evidence)
					seedWalkAssertNoWrites(t, res.evidence)
					seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginCapacityV1, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1)
					logicalMDBXAssert(t, any(res.out.Err) == any(ErrImageSeedWalkBudgetV1) && mdbx.FixtureReservationLive(w.owner) == aggHold+ImageSeedWalkResultBytesV1+1 && w.store.IsOpenV1(), "inter-role budget err=%v live=%d", res.out.Err, mdbx.FixtureReservationLive(w.owner))
					seedWalkAssertCapturedActiveReader(t, raw, found, getErr, w.dbID)
				})
				logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == aggHold+1 && w.store.IsOpenV1(), "inter-role post-hold live=%d", mdbx.FixtureReservationLive(w.owner))
				return nil
			})
		})
		logicalMDBXAssert(t, err == nil && compRan, "inter-role competing op err=%v ran=%v", err, compRan)
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "inter-role final live=%d", mdbx.FixtureReservationLive(w.owner))
}

func seedWalkFixtureCheckTrailingNodePage2(t *testing.T) {
	t.Helper()
	w, extraKey := seedWalkNewDepthOneTrailingWorld(t)
	// N=3 has 5 canonical nodes + 1 extra trailing leaf. NodePageRows=5 makes page 1 end with RowLimit after 6 node pulls.
	const eBytes, nBytes = uint64(65_604), uint64(4096)
	for _, tc := range []struct {
		name      string
		pages     uint64
		readBytes uint64
	}{
		{"budget_pages", 2, 64 << 20},
		{"budget_bytes", 64, eBytes + 2*nBytes - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := w.config(ImageSeedWalkLimitsV1{10, eBytes, 5, nBytes, tc.pages, tc.readBytes})
			seedWalkFixtureRunTrailingRefusal(t, w, t.Context(), &cfg, tc.name, ImageSeedWalkOriginCapacityV1, ErrImageSeedWalkBudgetV1)
		})
	}
	// Cancel before trailing node page 2 (poll 1 preflight, 2/3 entry page 1, 4/5 node page 1, 6 node page 2 before).
	cfgCancel := w.config(ImageSeedWalkLimitsV1{10, eBytes, 5, nBytes, 16, 16 << 20})
	t.Run("trailing_cancel", func(t *testing.T) {
		hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
			if call == 6 {
				return context.Canceled
			}
			return nil
		}}
		seedWalkFixtureRunTrailingRefusal(t, w, hook, &cfgCancel, "trailing_cancel", ImageSeedWalkOriginCanceledV1, context.Canceled)
		logicalMDBXAssert(t, hook.calls.Load() == 6, "trailing cancel calls=%d want 6", hook.calls.Load())
	})
	seedWalkFixtureCheckTrailingControl(t, w, &cfgCancel, extraKey)
}

func seedWalkFixtureRunTrailingRefusal(
	t *testing.T, w *seedWalkWorld, ctx context.Context, cfg *ImageSeedWalkConfigV1,
	label string, wantOrigin ImageSeedWalkOriginV1, wantErr error,
) {
	t.Helper()
	var (
		raw    []byte
		found  bool
		getErr error
	)
	_ = w.runFixturePlanner(t, ctx, cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		raw, found, getErr = seedWalkCaptureActiveReader(r)
	}, func(res seedWalkFixtureResult) {
		logicalMDBXAssert(t, res.hErr == nil && res.evidence.OldPulls[1] == 4 && res.evidence.NodePulls == 6 && res.evidence.OldGets == [8]uint64{1} && res.evidence.NodeGets == 0, "%s ev=%+v hErr=%v", label, res.evidence, res.hErr)
		seedWalkAssertNoWrites(t, res.evidence)
		seedWalkAssertRefused(t, res.out, wantOrigin, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1)
		logicalMDBXAssert(t, any(res.out.Err) == any(wantErr) && mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1 && w.store.IsOpenV1(), "%s err=%v live=%d open=%v", label, res.out.Err, mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
		seedWalkAssertCapturedActiveReader(t, raw, found, getErr, w.dbID)
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "%s post-hold live=%d open=%v", label, mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
}

func seedWalkFixtureCheckTrailingControl(t *testing.T, w *seedWalkWorld, cfg *ImageSeedWalkConfigV1, extraKey []byte) {
	t.Helper()
	// Control without budget limit or cancel reaches page 2 and returns NodeExtra at extraKey.
	var (
		raw    []byte
		found  bool
		getErr error
	)
	_ = w.runFixturePlanner(t, t.Context(), cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		raw, found, getErr = seedWalkCaptureActiveReader(r)
	}, func(resCtrl seedWalkFixtureResult) {
		logicalMDBXAssert(t, resCtrl.hErr == nil && resCtrl.evidence.OldPulls[1] == 4 && resCtrl.evidence.NodePulls == 8 && resCtrl.evidence.OldGets == [8]uint64{1} && resCtrl.evidence.NodeGets == 0, "trailing control ev=%+v hErr=%v", resCtrl.evidence, resCtrl.hErr)
		seedWalkAssertNoWrites(t, resCtrl.evidence)
		seedWalkAssertRefused(t, resCtrl.out, ImageSeedWalkOriginMismatchV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
		logicalMDBXAssert(t, resCtrl.out.Mismatch.Kind == ImageSeedMismatchNodeExtraV1 && bytes.Equal(resCtrl.out.Mismatch.Key, extraKey), "trailing control mismatch=%+v", resCtrl.out.Mismatch)
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1 && w.store.IsOpenV1(), "trailing control hold live=%d open=%v", mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
		seedWalkAssertCapturedActiveReader(t, raw, found, getErr, w.dbID)
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "trailing control post-hold live=%d open=%v", mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
}

func seedWalkFixtureCheckCancelPulls(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	// With 1 row/page on 3 entries (5 nodes): cur uses 3 entry + 5 node = 8 pages (16 polls), poll 18 is inter-role.
	cases := []struct {
		name      string
		atCall    int64
		role      ImageSeedRoleV1
		stream    ImageSeedWalkStreamV1
		wantEntry uint64
		wantNode  uint64
	}{
		{"before_cur_entry1", 2, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1, 0, 0},
		{"after_cur_entry1", 3, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1, 2, 0},
		{"before_cur_node1", 4, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1, 2, 0},
		{"after_cur_node1", 5, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1, 2, 2},
		{"before_cur_entry2", 6, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1, 2, 2},
		{"inter_role", 18, ImageSeedRoleLagV1, ImageSeedWalkStreamNoneV1, 6, 10},
	}
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
				if call >= tc.atCall {
					return context.Canceled
				}
				return nil
			}}
			var afterRaw []byte
			var afterFound bool
			var afterErr error
			_ = w.runFixturePlanner(t, hook, &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				afterRaw, afterFound, afterErr = seedWalkCaptureActiveReader(r)
			}, func(res seedWalkFixtureResult) {
				logicalMDBXAssert(t, res.hErr == nil && res.evidence.OldPulls[1] == tc.wantEntry && res.evidence.NodePulls == tc.wantNode && res.evidence.OldGets == [8]uint64{1} && res.evidence.NodeGets == 0, "cancel pulls=%+v want %d/%d", res.evidence, tc.wantEntry, tc.wantNode)
				seedWalkAssertNoWrites(t, res.evidence)
				seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginCanceledV1, tc.role, tc.stream)
				logicalMDBXAssert(t, any(res.out.Err) == any(context.Canceled) && mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1 && w.store.IsOpenV1(), "cancel state err=%v", res.out.Err)
				seedWalkAssertCapturedActiveReader(t, afterRaw, afterFound, afterErr, w.dbID)
			})
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "cancel post-hold live=%d", mdbx.FixtureReservationLive(w.owner))
		})
	}
	seedWalkFixtureCheckPostPageCancelBeforeDelivery(t)
	seedWalkAssertFollowUpAccepts(t, w, seedWalkMinimalLimits(64, 64<<20))
}

func seedWalkFixtureCheckPostPageCancelBeforeDelivery(t *testing.T) {
	t.Helper()
	wBad := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	rows := seedWalkRoleRows(t, wBad, wBad.curGen, 1)
	badVal := bytes.Clone(rows[0].Value)
	badVal[len(badVal)-1] = 2
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wBad.store, 1, rows[0].Key, badVal) == nil, "seed bad coinbase")
	cfgBad := wBad.config(seedWalkMinimalLimits(64, 64<<20))
	hookPost := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
		if call == 3 {
			return context.Canceled
		}
		return nil
	}}
	var (
		raw    []byte
		found  bool
		getErr error
	)
	_ = wBad.runFixturePlanner(t, hookPost, &cfgBad, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		raw, found, getErr = seedWalkCaptureActiveReader(r)
	}, func(resPost seedWalkFixtureResult) {
		logicalMDBXAssert(t, resPost.hErr == nil && resPost.evidence.OldPulls[1] == 2 && resPost.evidence.NodePulls == 0 && resPost.evidence.OldGets == [8]uint64{1} && resPost.evidence.NodeGets == 0, "post-page cancel pulls=%+v", resPost.evidence)
		seedWalkAssertNoWrites(t, resPost.evidence)
		seedWalkAssertRefused(t, resPost.out, ImageSeedWalkOriginCanceledV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1)
		logicalMDBXAssert(t, any(resPost.out.Err) == any(context.Canceled) && mdbx.FixtureReservationLive(wBad.owner) == ImageSeedWalkResultBytesV1 && wBad.store.IsOpenV1(), "post-page cancel err=%v live=%d open=%v", resPost.out.Err, mdbx.FixtureReservationLive(wBad.owner), wBad.store.IsOpenV1())
		seedWalkAssertCapturedActiveReader(t, raw, found, getErr, wBad.dbID)
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(wBad.owner) == 0 && wBad.store.IsOpenV1(), "post-page cancel post-hold live=%d", mdbx.FixtureReservationLive(wBad.owner))
	seedWalkAssertMismatchKeepsOpen(t, wBad, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, rows[0].Key)
}

func TestImageSeedWalkFixtureIntegrityVsMismatch(t *testing.T) {
	t.Run("prefix_page_integrity_closes_store", func(t *testing.T) {
		seedWalkFixtureCheckIntegrityCases(t)
	})
	t.Run("compare_mismatches_keep_reader_and_store_open", func(t *testing.T) {
		seedWalkFixtureCheckMismatchCases(t)
	})
	t.Run("damaged_lag_and_both_damaged_stop_order", func(t *testing.T) {
		seedWalkFixtureCheckLagAndBothDamaged(t)
	})
}

type seedWalkIntegrityCase struct {
	name   string
	rank   uint8
	stream ImageSeedWalkStreamV1
	seed   func(t *testing.T, w *seedWalkWorld) (key, val []byte)
}

func seedWalkIntegrityCases() []seedWalkIntegrityCase {
	return []seedWalkIntegrityCase{
		{"utxo_key_43b", 1, ImageSeedWalkStreamEntryV1, func(_ *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			return append(seedWalkU64Key(w.curGen), make([]byte, 35)...), make([]byte, 20)
		}},
		{"utxo_key_45b", 1, ImageSeedWalkStreamEntryV1, func(_ *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			return append(seedWalkU64Key(w.curGen), make([]byte, 37)...), make([]byte, 20)
		}},
		{"utxo_val_19b", 1, ImageSeedWalkStreamEntryV1, func(t *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			return seedWalkRoleRows(t, w, w.curGen, 1)[0].Key, make([]byte, 19)
		}},
		{"utxo_val_65561b", 1, ImageSeedWalkStreamEntryV1, func(t *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			return seedWalkRoleRows(t, w, w.curGen, 1)[0].Key, make([]byte, 65_561)
		}},
		{"node_key_45b", 8, ImageSeedWalkStreamNodeV1, func(_ *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			return append(seedWalkU64Key(w.curGen), make([]byte, 37)...), make([]byte, 32)
		}},
		{"node_key_47b", 8, ImageSeedWalkStreamNodeV1, func(_ *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			return append(seedWalkU64Key(w.curGen), make([]byte, 39)...), make([]byte, 32)
		}},
		{"node_code_289", 8, ImageSeedWalkStreamNodeV1, func(_ *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			k := make([]byte, 46)
			binary.BigEndian.PutUint64(k[:8], w.curGen)
			binary.BigEndian.PutUint16(k[44:], 289)
			return k, make([]byte, 140)
		}},
		{"node_unmasked_upper", 8, ImageSeedWalkStreamNodeV1, func(_ *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			k := make([]byte, 46)
			binary.BigEndian.PutUint64(k[:8], w.curGen)
			binary.BigEndian.PutUint16(k[44:], 1)
			return k, make([]byte, 140)
		}},
		{"leaf_val_31b", 8, ImageSeedWalkStreamNodeV1, func(t *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			return seedWalkRoleRows(t, w, w.curGen, 8)[0].Key, make([]byte, 31)
		}},
		{"leaf_val_33b", 8, ImageSeedWalkStreamNodeV1, func(t *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			return seedWalkRoleRows(t, w, w.curGen, 8)[0].Key, make([]byte, 33)
		}},
		{"branch_val_139b", 8, ImageSeedWalkStreamNodeV1, func(t *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			nodes := seedWalkRoleRows(t, w, w.curGen, 8)
			return nodes[len(nodes)-1].Key, make([]byte, 139)
		}},
		{"branch_val_141b", 8, ImageSeedWalkStreamNodeV1, func(t *testing.T, w *seedWalkWorld) ([]byte, []byte) {
			nodes := seedWalkRoleRows(t, w, w.curGen, 8)
			return nodes[len(nodes)-1].Key, make([]byte, 141)
		}},
	}
}

func seedWalkFixtureCheckIntegrityCases(t *testing.T) {
	t.Helper()
	for _, tc := range seedWalkIntegrityCases() {
		t.Run(tc.name, func(t *testing.T) {
			w := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
			badKey, badVal := tc.seed(t, w)
			logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, tc.rank, badKey, badVal) == nil, "seed corrupt row")
			cfg := w.config(ImageSeedWalkLimitsV1{16, 1 << 20, 16, 1 << 20, 32, 32 << 20})
			var readerAfterErr error
			sum := w.runFixturePlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
				_, _, readerAfterErr = r.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{3})
			}, func(res seedWalkFixtureResult) {
				logicalMDBXAssert(t, res.hErr == nil, "integrity probe hErr=%v", res.hErr)
				seedWalkAssertNoWrites(t, res.evidence)
				seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginNativeV1, ImageSeedRoleCurrentV1, tc.stream)
				seedWalkAssertUpdateDedupEngineErr(t, res.uErr, res.out.Err)
				seedWalkAssertEngineErr(t, res.out.Err, mdbx.EngineIntegrity, "prefix-page", -30793, "")
				seedWalkAssertEngineErr(t, readerAfterErr, mdbx.EngineInvalidInput, "get", 0, "Reader is not active")
				logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1, "integrity hold live=%d", mdbx.FixtureReservationLive(w.owner))
			})
			logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0, "integrity post-hold live=%d", mdbx.FixtureReservationLive(w.owner))
			seedWalkAssertTerminalStoreClosed(t, w, sum.nativeErr)
			w.reopenClosed(t)
			eq, eqErr := mdbx.FixtureRawRowEqual(w.store, tc.rank, badKey, badVal)
			logicalMDBXAssert(t, eqErr == nil && eq, "reopened corrupt row changed: eq=%v err=%v", eq, eqErr)
		})
	}
}

func seedWalkFixtureCheckMismatchCases(t *testing.T) {
	t.Helper()
	t.Run("entry_malformed_coinbase_and_compactsize", seedWalkFixtureCheckEntryMalformed)
	t.Run("node_missing_extra_utxo_and_selective_seed", seedWalkFixtureCheckNodeMissing)
	t.Run("node_extra_leaf_branch_and_deleted_utxo", seedWalkFixtureCheckNodeExtra)
	t.Run("node_unequal_deep_leaf_and_branch", seedWalkFixtureCheckNodeUnequal)
}

func seedWalkFixtureCheckEntryMalformed(t *testing.T) {
	for _, badKind := range []string{"coinbase", "compactsize"} {
		w := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
		rows := seedWalkRoleRows(t, w, w.curGen, 1)
		val := bytes.Clone(rows[0].Value)
		if badKind == "coinbase" {
			val[len(val)-1] = 2
		} else {
			val[10] = 0xff
		}
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 1, rows[0].Key, val) == nil, "seed bad entry")
		seedWalkAssertMismatchKeepsOpen(t, w, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, rows[0].Key)
	}
}

func seedWalkFixtureCheckNodeMissing(t *testing.T) {
	w := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	extraEntry := testP2PKEntry(Outpoint{Txid: [32]byte{0: 0x05}, Vout: 0}, SUITE_ID_ML_DSA_87, 50, 1, false)
	raw := chunkBytes(extraEntry)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 1, btUTXOKey(w.curGen, extraEntry.Outpoint), raw[36:]) == nil, "seed extra utxo")
	wantKey, keyErr := mdbx.TreeNodeKey(w.curGen, mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: chunkKey(extraEntry)})
	logicalMDBXAssert(t, keyErr == nil, "extra leaf key err: %v", keyErr)
	seedWalkAssertMismatchKeepsOpen(t, w, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeMissingV1, wantKey)

	entries := seedWalkDepthOneEntries()
	cw := newChunk(t, entries, "pruned")
	exp, top := seedWalkExpectedAndTop(entries)
	sw := &seedWalkWorld{chunkWorld: cw, curGen: cw.initial.Destination.TargetCurrentID, lagGen: cw.initial.Destination.TargetLagID, expected: exp, oracleTop: top}
	_, rows, nodes := cw.expected(len(entries))
	for _, r := range rows {
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(sw.store, 1, append(seedWalkU64Key(sw.curGen), r.Key...), bytes.Clone(r.Value)) == nil, "seed selective utxo")
	}
	for _, n := range nodes[:len(nodes)-1] {
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(sw.store, 8, append(seedWalkU64Key(sw.curGen), n.Key...), bytes.Clone(n.Value)) == nil, "seed selective node")
	}
	missingKey := append(seedWalkU64Key(sw.curGen), nodes[len(nodes)-1].Key...)
	seedWalkAssertMismatchKeepsOpen(t, sw, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeMissingV1, missingKey)

	// Trailing extra rank-1 UTXO on Page 2 after N=3 expected entries fill Page 1 (EntryPageRows=3).
	wTrail := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	trailEntry := testP2PKEntry(Outpoint{Txid: [32]byte{0: 0x80}, Vout: 0}, SUITE_ID_ML_DSA_87, 55, 1, false)
	trailRaw := chunkBytes(trailEntry)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wTrail.store, 1, btUTXOKey(wTrail.curGen, trailEntry.Outpoint), trailRaw[36:]) == nil, "seed trailing utxo")
	trailWantKey, trailKeyErr := mdbx.TreeNodeKey(wTrail.curGen, mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: chunkKey(trailEntry)})
	logicalMDBXAssert(t, trailKeyErr == nil, "trailing leaf key err: %v", trailKeyErr)
	trailCfg := wTrail.config(ImageSeedWalkLimitsV1{3, 1 << 20, 16, 1 << 20, 32, 32 << 20})
	var afterRaw []byte
	var afterFound bool
	var afterErr error
	_ = wTrail.runFixturePlanner(t, t.Context(), &trailCfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		afterRaw, afterFound, afterErr = seedWalkCaptureActiveReader(r)
	}, func(res seedWalkFixtureResult) {
		logicalMDBXAssert(t, res.hErr == nil && res.evidence.OldPulls[1] == 6 && res.evidence.NodePulls == 6, "trailing utxo page2 pulls=%+v want 6/6", res.evidence)
		seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginMismatchV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
		logicalMDBXAssert(t, res.out.Mismatch.Role == ImageSeedRoleCurrentV1 && res.out.Mismatch.Kind == ImageSeedMismatchNodeMissingV1 && bytes.Equal(res.out.Mismatch.Key, trailWantKey), "trailing utxo mismatch=%+v want key=%x", res.out.Mismatch, trailWantKey)
		seedWalkAssertCapturedActiveReader(t, afterRaw, afterFound, afterErr, wTrail.dbID)
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(wTrail.owner) == ImageSeedWalkResultBytesV1 && wTrail.store.IsOpenV1(), "trailing utxo hold state live=%d open=%v", mdbx.FixtureReservationLive(wTrail.owner), wTrail.store.IsOpenV1())
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(wTrail.owner) == 0 && wTrail.store.IsOpenV1(), "trailing utxo post-hold live=%d open=%v", mdbx.FixtureReservationLive(wTrail.owner), wTrail.store.IsOpenV1())
}

func seedWalkFixtureCheckNodeExtra(t *testing.T) {
	wLeaf, extraKey := seedWalkNewDepthOneTrailingWorld(t)
	seedWalkAssertMismatchKeepsOpen(t, wLeaf, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, extraKey)

	wBranch := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	branchID := mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1, Depth: 1, Prefix: [36]byte{0x80}}
	branchKey, keyErr := mdbx.TreeNodeKey(wBranch.curGen, branchID)
	logicalMDBXAssert(t, keyErr == nil, "extra branch key err: %v", keyErr)
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wBranch.store, 8, branchKey, make([]byte, 140)) == nil, "seed extra branch")
	seedWalkAssertMismatchKeepsOpen(t, wBranch, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, branchKey)

	wDel := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	rows := seedWalkRoleRows(t, wDel, wDel.curGen, 1)
	nodes := seedWalkRoleRows(t, wDel, wDel.curGen, 8)
	logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(wDel.store, 1, rows[0].Key) == nil, "delete utxo row")
	seedWalkAssertMismatchKeepsOpen(t, wDel, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, nodes[0].Key)
}

func seedWalkFixtureCheckNodeUnequal(t *testing.T) {
	for _, idx := range []int{0, 4} {
		w := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
		nodes := seedWalkRoleRows(t, w, w.curGen, 8)
		flipped := bytes.Clone(nodes[idx].Value)
		flipped[len(flipped)-1] ^= 0xff
		logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, 8, nodes[idx].Key, flipped) == nil, "flip node byte")
		seedWalkAssertMismatchKeepsOpen(t, w, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, nodes[idx].Key)
	}
}

func seedWalkAssertMismatchKeepsOpen(t *testing.T, w *seedWalkWorld, role ImageSeedRoleV1, kind ImageSeedMismatchKindV1, wantKey []byte) {
	t.Helper()
	cfg := w.config(ImageSeedWalkLimitsV1{16, 1 << 20, 16, 1 << 20, 32, 32 << 20})
	var liveAtReturn uint64
	_ = w.runFixturePlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		seedWalkAssertActiveReader(t, r, w.dbID)
		liveAtReturn = mdbx.FixtureReservationLive(w.owner)
	}, func(res seedWalkFixtureResult) {
		logicalMDBXAssert(t, res.hErr == nil, "mismatch probe hErr=%v", res.hErr)
		seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginMismatchV1, role, ImageSeedWalkStreamNoneV1)
		logicalMDBXAssert(t, res.out.Mismatch.Role == role && res.out.Mismatch.Kind == kind && bytes.Equal(res.out.Mismatch.Key, wantKey), "mismatch got=%+v want role=%d kind=%d key=%x", res.out.Mismatch, role, kind, wantKey)
		logicalMDBXAssert(t, liveAtReturn == ImageSeedWalkResultBytesV1 && mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1 && w.store.IsOpenV1(), "mismatch hold live=%d open=%v", liveAtReturn, w.store.IsOpenV1())
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0 && w.store.IsOpenV1(), "mismatch post-hold live=%d open=%v", mdbx.FixtureReservationLive(w.owner), w.store.IsOpenV1())
}

func seedWalkFixtureCheckLagAndBothDamaged(t *testing.T) {
	t.Helper()
	// Healthy current + damaged lag reports Role=Lag and zeroes Current/Lag verdicts.
	wLag := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	lagNodes := seedWalkRoleRows(t, wLag, wLag.lagGen, 8)
	badLagVal := bytes.Clone(lagNodes[0].Value)
	badLagVal[0] ^= 0xff
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wLag.store, 8, lagNodes[0].Key, badLagVal) == nil, "damage lag leaf")
	seedWalkAssertMismatchKeepsOpen(t, wLag, ImageSeedRoleLagV1, ImageSeedMismatchNodeUnequalV1, lagNodes[0].Key)

	// Both roles damaged stops on current without pulling lag (armed lag EIO stays unreached).
	wBoth := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	curNodes := seedWalkRoleRows(t, wBoth, wBoth.curGen, 8)
	bothLagNodes := seedWalkRoleRows(t, wBoth, wBoth.lagGen, 8)
	flipCur := bytes.Clone(curNodes[0].Value)
	flipCur[0] ^= 0xff
	flipLag := bytes.Clone(bothLagNodes[0].Value)
	flipLag[0] ^= 0xff
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wBoth.store, 8, curNodes[0].Key, flipCur) == nil, "damage cur leaf")
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(wBoth.store, 8, bothLagNodes[0].Key, flipLag) == nil, "damage lag leaf")
	cfg := wBoth.config(ImageSeedWalkLimitsV1{16, 1 << 20, 16, 1 << 20, 32, 32 << 20})
	var afterRaw []byte
	var afterFound bool
	var afterErr error
	_ = wBoth.runFixturePlanner(t, t.Context(), &cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageStartupPullEIO, 1, seedWalkU64Key(wBoth.lagGen), func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		afterRaw, afterFound, afterErr = seedWalkCaptureActiveReader(r)
	}, func(res seedWalkFixtureResult) {
		seedWalkAssertUnreached(t, res.evidence, res.hErr)
		seedWalkAssertNoWrites(t, res.evidence)
		seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginMismatchV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
		logicalMDBXAssert(t, res.out.Mismatch.Kind == ImageSeedMismatchNodeUnequalV1 && bytes.Equal(res.out.Mismatch.Key, curNodes[0].Key) && mdbx.FixtureReservationLive(wBoth.owner) == ImageSeedWalkResultBytesV1 && wBoth.store.IsOpenV1(), "both damaged mismatch=%+v live=%d open=%v", res.out.Mismatch, mdbx.FixtureReservationLive(wBoth.owner), wBoth.store.IsOpenV1())
		seedWalkAssertCapturedActiveReader(t, afterRaw, afterFound, afterErr, wBoth.dbID)
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(wBoth.owner) == 0 && wBoth.store.IsOpenV1(), "both damaged post-hold live=%d open=%v", mdbx.FixtureReservationLive(wBoth.owner), wBoth.store.IsOpenV1())
}

type seedWalkEIOCase struct {
	name      string
	limits    ImageSeedWalkLimitsV1
	rank      uint8
	seek      func(curRows, curNodes []mdbx.PrefixRow, curGen, lagGen uint64) []byte
	role      ImageSeedRoleV1
	stream    ImageSeedWalkStreamV1
	wantEntry uint64
	wantNode  uint64
}

func TestImageSeedWalkFixtureTransientReadEIO(t *testing.T) {
	oneRow := seedWalkMinimalLimits(64, 64<<20)
	wide := ImageSeedWalkLimitsV1{20, 1 << 20, 20, 1 << 20, 64, 64 << 20}
	cases := []seedWalkEIOCase{
		{"cur_entry_page1", oneRow, 1, func(_, _ []mdbx.PrefixRow, cur, _ uint64) []byte { return seedWalkU64Key(cur) }, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1, 1, 0},
		{"cur_entry_page1_lookahead", oneRow, 1, func(r, _ []mdbx.PrefixRow, _, _ uint64) []byte { return append(bytes.Clone(r[0].Key), 0) }, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1, 2, 0},
		{"cur_entry_page2", oneRow, 1, func(r, _ []mdbx.PrefixRow, _, _ uint64) []byte { return append(bytes.Clone(r[1].Key), 0) }, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1, 4, 2},
		{"cur_node_page1", oneRow, 8, func(_, _ []mdbx.PrefixRow, cur, _ uint64) []byte { return seedWalkU64Key(cur) }, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1, 2, 1},
		{"cur_node_page2", oneRow, 8, func(_, n []mdbx.PrefixRow, _, _ uint64) []byte { return append(bytes.Clone(n[1].Key), 0) }, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1, 4, 4},
		{"cur_node_exhaustion_lookahead", wide, 8, func(_, n []mdbx.PrefixRow, _, _ uint64) []byte { return append(bytes.Clone(n[len(n)-1].Key), 0) }, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1, 4, 6},
		{"lag_entry_page1", wide, 1, func(_, _ []mdbx.PrefixRow, _, lag uint64) []byte { return seedWalkU64Key(lag) }, ImageSeedRoleLagV1, ImageSeedWalkStreamEntryV1, 5, 6},
		{"lag_node_page1", wide, 8, func(_, _ []mdbx.PrefixRow, _, lag uint64) []byte { return seedWalkU64Key(lag) }, ImageSeedRoleLagV1, ImageSeedWalkStreamNodeV1, 8, 7},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
			before := w.image(t)
			curRows := seedWalkRoleRows(t, w, w.curGen, 1)
			curNodes := seedWalkRoleRows(t, w, w.curGen, 8)
			seek := tc.seek(curRows, curNodes, w.curGen, w.lagGen)
			cfg := w.config(tc.limits)
			seedWalkRunEIOFixture(t, w, t.Context(), &cfg, tc.rank, seek, tc.role, tc.stream, tc.wantEntry, tc.wantNode)
			w.reopenClosed(t)
			logicalMDBXAssert(t, reflect.DeepEqual(before, w.image(t)), "reopened DB changed after EIO")
			seedWalkAssertFollowUpAccepts(t, w, tc.limits)
		})
	}
	t.Run("cur_trailing_node_page2_eio_before_extra", func(t *testing.T) {
		w, extraKey := seedWalkNewDepthOneTrailingWorld(t)
		cfg := w.config(ImageSeedWalkLimitsV1{10, 65_604, 5, 4096, 16, 16 << 20})
		seek := append(bytes.Clone(extraKey), 0)
		seedWalkRunEIOFixture(t, w, t.Context(), &cfg, 8, seek, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1, 4, 8)
		w.reopenClosed(t)
		seedWalkAssertMismatchKeepsOpen(t, w, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeExtraV1, extraKey)
	})
}

func seedWalkRunEIOFixture(
	t *testing.T,
	w *seedWalkWorld,
	ctx context.Context,
	cfg *ImageSeedWalkConfigV1,
	rank uint8,
	seek []byte,
	role ImageSeedRoleV1,
	stream ImageSeedWalkStreamV1,
	wantEntry, wantNode uint64,
) {
	t.Helper()
	sum := w.runFixturePlanner(t, ctx, cfg, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageStartupPullEIO, rank, seek, nil, func(res seedWalkFixtureResult) {
		seedWalkAssertEIOOutcome(t, w, res, role, stream, wantEntry, wantNode)
	})
	logicalMDBXAssert(t, sum.hErr == nil && sum.truth == mdbx.CommitTruthOld && sum.stage == mdbx.UpdateStagePrewrite && any(sum.uErr) == any(sum.nativeErr) && sum.evidence.Faults == 1, "EIO summary mismatch: %+v", sum)
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == 0, "EIO post-hold live=%d", mdbx.FixtureReservationLive(w.owner))
	seedWalkAssertTerminalStoreClosed(t, w, sum.nativeErr)
}

func seedWalkAssertEIOOutcome(t *testing.T, w *seedWalkWorld, res seedWalkFixtureResult, role ImageSeedRoleV1, stream ImageSeedWalkStreamV1, wantEntry, wantNode uint64) {
	t.Helper()
	logicalMDBXAssert(t, res.hErr == nil && res.evidence.Faults == 1, "EIO harness faults=%d err=%v", res.evidence.Faults, res.hErr)
	seedWalkAssertNoWrites(t, res.evidence)
	logicalMDBXAssert(t, res.evidence.OldPulls[1] == wantEntry && res.evidence.NodePulls == wantNode, "EIO pulls=%d/%d want=%d/%d", res.evidence.OldPulls[1], res.evidence.NodePulls, wantEntry, wantNode)
	seedWalkAssertRefused(t, res.out, ImageSeedWalkOriginNativeV1, role, stream)
	seedWalkAssertUpdateDedupEngineErr(t, res.uErr, res.out.Err)
	seedWalkAssertEngineErr(t, res.out.Err, mdbx.EngineIO, "prefix-page", 5, "")
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w.owner) == ImageSeedWalkResultBytesV1, "EIO hold live=%d", mdbx.FixtureReservationLive(w.owner))
}

func TestImageSeedWalkFixtureLookaheadAndNativePrecedence(t *testing.T) {
	t.Run("rank1_lookahead_eio_and_width_beat_row1_mismatch", func(t *testing.T) {
		seedWalkFixtureCheckRank1LookaheadBeatsMismatch(t)
	})
	t.Run("rank8_lookahead_eio_and_width_beat_node1_mismatch", func(t *testing.T) {
		seedWalkFixtureCheckRank8LookaheadBeatsMismatch(t)
	})
	t.Run("page2_unread_damage_loses_to_row1_mismatch", func(t *testing.T) {
		seedWalkFixtureCheckUnreadPage2Damage(t)
	})
	t.Run("native_prefix_page_error_beats_late_cancel", func(t *testing.T) {
		seedWalkFixtureCheckNativeBeatsLateCancel(t)
	})
}

func seedWalkFixtureCheckRank1LookaheadBeatsMismatch(t *testing.T) {
	t.Helper()
	// Subcase 1: row1 coinbase=2 + Page-1 lookahead EIO on row1.Key || 0x00.
	w1 := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	rows1 := seedWalkRoleRows(t, w1, w1.curGen, 1)
	bad1 := bytes.Clone(rows1[0].Value)
	bad1[len(bad1)-1] = 2
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w1.store, 1, rows1[0].Key, bad1) == nil, "seed row1 mismatch")
	cfg1 := w1.config(seedWalkMinimalLimits(64, 64<<20))
	seedWalkRunEIOFixture(t, w1, t.Context(), &cfg1, 1, append(bytes.Clone(rows1[0].Key), 0), ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1, 2, 0)
	w1.reopenClosed(t)
	seedWalkAssertMismatchKeepsOpen(t, w1, ImageSeedRoleCurrentV1, ImageSeedMismatchEntryMalformedV1, rows1[0].Key)

	// Subcase 2: row1 coinbase=2 + row2 width 19B on Page-1 lookahead.
	w2 := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	rows2 := seedWalkRoleRows(t, w2, w2.curGen, 1)
	bad2 := bytes.Clone(rows2[0].Value)
	bad2[len(bad2)-1] = 2
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w2.store, 1, rows2[0].Key, bad2) == nil, "seed row1 mismatch")
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w2.store, 1, rows2[1].Key, make([]byte, 19)) == nil, "seed row2 19B")
	cfg2 := w2.config(seedWalkMinimalLimits(64, 64<<20))
	sum2 := w2.runFixturePlanner(t, t.Context(), &cfg2, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, nil, func(res2 seedWalkFixtureResult) {
		logicalMDBXAssert(t, res2.hErr == nil && res2.evidence.OldPulls[1] == 2 && res2.evidence.NodePulls == 0, "lookahead width pulls=%+v", res2.evidence)
		seedWalkAssertNoWrites(t, res2.evidence)
		seedWalkAssertRefused(t, res2.out, ImageSeedWalkOriginNativeV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1)
		seedWalkAssertUpdateDedupEngineErr(t, res2.uErr, res2.out.Err)
		seedWalkAssertEngineErr(t, res2.out.Err, mdbx.EngineIntegrity, "prefix-page", -30793, "")
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(w2.owner) == ImageSeedWalkResultBytesV1, "lookahead integrity hold live=%d", mdbx.FixtureReservationLive(w2.owner))
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w2.owner) == 0, "lookahead integrity post-hold live=%d", mdbx.FixtureReservationLive(w2.owner))
	seedWalkAssertTerminalStoreClosed(t, w2, sum2.nativeErr)
	w2.reopenClosed(t)
}

func seedWalkFixtureCheckRank8LookaheadBeatsMismatch(t *testing.T) {
	t.Helper()
	// Subcase 1: node1 byte-flipped + Page-1 lookahead EIO on node1.Key || 0x00.
	w1 := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	nodes1 := seedWalkRoleRows(t, w1, w1.curGen, 8)
	bad1 := bytes.Clone(nodes1[0].Value)
	bad1[0] ^= 0xff
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w1.store, 8, nodes1[0].Key, bad1) == nil, "flip node1")
	cfg1 := w1.config(seedWalkMinimalLimits(64, 64<<20))
	seedWalkRunEIOFixture(t, w1, t.Context(), &cfg1, 8, append(bytes.Clone(nodes1[0].Key), 0), ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1, 2, 2)
	w1.reopenClosed(t)
	seedWalkAssertMismatchKeepsOpen(t, w1, ImageSeedRoleCurrentV1, ImageSeedMismatchNodeUnequalV1, nodes1[0].Key)

	// Subcase 2: node1 byte-flipped + node2 leaf width 31B on Page-1 lookahead.
	w2 := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	nodes2 := seedWalkRoleRows(t, w2, w2.curGen, 8)
	bad2 := bytes.Clone(nodes2[0].Value)
	bad2[0] ^= 0xff
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w2.store, 8, nodes2[0].Key, bad2) == nil, "flip node1")
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w2.store, 8, nodes2[1].Key, make([]byte, 31)) == nil, "seed node2 31B")
	cfg2 := w2.config(seedWalkMinimalLimits(64, 64<<20))
	sum2 := w2.runFixturePlanner(t, t.Context(), &cfg2, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, nil, func(res2 seedWalkFixtureResult) {
		logicalMDBXAssert(t, res2.hErr == nil && res2.evidence.NodePulls == 2, "node lookahead width pulls=%+v", res2.evidence)
		seedWalkAssertNoWrites(t, res2.evidence)
		seedWalkAssertRefused(t, res2.out, ImageSeedWalkOriginNativeV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNodeV1)
		seedWalkAssertUpdateDedupEngineErr(t, res2.uErr, res2.out.Err)
		seedWalkAssertEngineErr(t, res2.out.Err, mdbx.EngineIntegrity, "prefix-page", -30793, "")
		logicalMDBXAssert(t, mdbx.FixtureReservationLive(w2.owner) == ImageSeedWalkResultBytesV1, "node lookahead hold live=%d", mdbx.FixtureReservationLive(w2.owner))
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w2.owner) == 0, "node lookahead post-hold live=%d", mdbx.FixtureReservationLive(w2.owner))
	seedWalkAssertTerminalStoreClosed(t, w2, sum2.nativeErr)
	w2.reopenClosed(t)
}

func seedWalkFixtureCheckUnreadPage2Damage(t *testing.T) {
	t.Helper()
	// Subcase 1: row1 coinbase=2, row2 valid, EIO on row2.Key || 0x00 (Page 2, unread).
	w1 := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	rows1 := seedWalkRoleRows(t, w1, w1.curGen, 1)
	bad1 := bytes.Clone(rows1[0].Value)
	bad1[len(bad1)-1] = 2
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w1.store, 1, rows1[0].Key, bad1) == nil, "seed row1 mismatch")
	cfg1 := w1.config(seedWalkMinimalLimits(64, 64<<20))
	var afterRaw1 []byte
	var afterFound1 bool
	var afterErr1 error
	_ = w1.runFixturePlanner(t, t.Context(), &cfg1, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageStartupPullEIO, 1, append(bytes.Clone(rows1[1].Key), 0), func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		afterRaw1, afterFound1, afterErr1 = seedWalkCaptureActiveReader(r)
	}, func(res1 seedWalkFixtureResult) {
		seedWalkAssertUnreached(t, res1.evidence, res1.hErr)
		seedWalkAssertNoWrites(t, res1.evidence)
		logicalMDBXAssert(t, res1.evidence.OldPulls[1] == 2 && mdbx.FixtureReservationLive(w1.owner) == ImageSeedWalkResultBytesV1 && w1.store.IsOpenV1(), "page2 EIO pulls=%+v live=%d open=%v", res1.evidence, mdbx.FixtureReservationLive(w1.owner), w1.store.IsOpenV1())
		seedWalkAssertRefused(t, res1.out, ImageSeedWalkOriginMismatchV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
		logicalMDBXAssert(t, res1.out.Mismatch.Kind == ImageSeedMismatchEntryMalformedV1 && bytes.Equal(res1.out.Mismatch.Key, rows1[0].Key), "page2 EIO mismatch=%+v", res1.out.Mismatch)
		seedWalkAssertCapturedActiveReader(t, afterRaw1, afterFound1, afterErr1, w1.dbID)
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w1.owner) == 0 && w1.store.IsOpenV1(), "page2 EIO post-hold live=%d open=%v", mdbx.FixtureReservationLive(w1.owner), w1.store.IsOpenV1())

	// Subcase 2: row1 coinbase=2, row2 valid, row3 width 19B (Page 2, unread).
	w2 := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	rows2 := seedWalkRoleRows(t, w2, w2.curGen, 1)
	bad2 := bytes.Clone(rows2[0].Value)
	bad2[len(bad2)-1] = 2
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w2.store, 1, rows2[0].Key, bad2) == nil, "seed row1 mismatch")
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w2.store, 1, rows2[2].Key, make([]byte, 19)) == nil, "seed row3 19B")
	cfg2 := w2.config(seedWalkMinimalLimits(64, 64<<20))
	var afterRaw2 []byte
	var afterFound2 bool
	var afterErr2 error
	_ = w2.runFixturePlanner(t, t.Context(), &cfg2, ImageSeedWalkResultBytesV1, mdbx.SelectedDamageProbeOnly, 0, nil, func(r *mdbx.Reader, _ ImageSeedWalkOutcomeV1) {
		afterRaw2, afterFound2, afterErr2 = seedWalkCaptureActiveReader(r)
	}, func(res2 seedWalkFixtureResult) {
		logicalMDBXAssert(t, res2.hErr == nil && res2.evidence.OldPulls[1] == 2 && mdbx.FixtureReservationLive(w2.owner) == ImageSeedWalkResultBytesV1 && w2.store.IsOpenV1(), "page2 width pulls=%+v live=%d open=%v", res2.evidence, mdbx.FixtureReservationLive(w2.owner), w2.store.IsOpenV1())
		seedWalkAssertNoWrites(t, res2.evidence)
		seedWalkAssertRefused(t, res2.out, ImageSeedWalkOriginMismatchV1, ImageSeedRoleCurrentV1, ImageSeedWalkStreamNoneV1)
		logicalMDBXAssert(t, res2.out.Mismatch.Kind == ImageSeedMismatchEntryMalformedV1 && bytes.Equal(res2.out.Mismatch.Key, rows2[0].Key), "page2 width mismatch=%+v", res2.out.Mismatch)
		seedWalkAssertCapturedActiveReader(t, afterRaw2, afterFound2, afterErr2, w2.dbID)
	})
	logicalMDBXAssert(t, mdbx.FixtureReservationLive(w2.owner) == 0 && w2.store.IsOpenV1(), "page2 width post-hold live=%d open=%v", mdbx.FixtureReservationLive(w2.owner), w2.store.IsOpenV1())
}

func seedWalkFixtureCheckNativeBeatsLateCancel(t *testing.T) {
	t.Helper()
	w := newSeedWalkTerminalWorld(t, seedWalkDepthOneEntries(), "pruned")
	cfg := w.config(seedWalkMinimalLimits(64, 64<<20))
	// Poll 1 (preflight) and poll 2 (before cur entry page 1) return nil; subsequent polls return Canceled.
	hook := &seedWalkHookCtx{Context: t.Context(), onErr: func(call int64) error {
		if call >= 3 {
			return context.Canceled
		}
		return nil
	}}
	seedWalkRunEIOFixture(t, w, hook, &cfg, 1, seedWalkU64Key(w.curGen), ImageSeedRoleCurrentV1, ImageSeedWalkStreamEntryV1, 1, 0)
	logicalMDBXAssert(t, hook.calls.Load() == 2, "ctx polled after failing PrefixPage: calls=%d", hook.calls.Load())
	w.reopenClosed(t)
	seedWalkAssertFollowUpAccepts(t, w, seedWalkMinimalLimits(64, 64<<20))
}
