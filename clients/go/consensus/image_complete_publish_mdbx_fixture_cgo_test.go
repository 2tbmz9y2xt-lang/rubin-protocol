//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"io"
	"math"
	"reflect"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type (
	// publishRead is a refused call with the check of its native reads.
	publishRead struct {
		publishCase
		counts func(*testing.T, *mdbx.SelectedDamageEvidence)
	}
	// publishStores holds stores of six entries. short and whole are ARCHIVE stores of 720 and 721 committed heights.
	publishStores struct{ pruned, short, whole *historyStored }
)

func newPublishStores(t *testing.T, tag byte) publishStores {
	t.Helper()
	archives := newHistoryArchives(t, tag+1, false, 720, 721)
	return publishStores{refusalStore(t, newHistoryWorld(t, tag, 6, mdbx.StorageProfilePrunedV1, false)), archives[720], archives[721]}
}

// assertPublishCalls requires the begun snapshots, writers and later reads and the commits of one call, in this order.
func assertPublishCalls(t *testing.T, counts *mdbx.SelectedDamageEvidence, snapshots, writers, rereads, commits uint64) {
	t.Helper()
	got, want := [4]uint64{counts.BeginOld, counts.BeginWrite, counts.BeginRead, counts.Commits}, [4]uint64{snapshots, writers, rereads, commits}
	logicalMDBXAssert(t, got == want, "native snapshots, writers, later reads and commits = %v, want %v", got, want)
}

// check counts the native reads of the refused call and requires that it began no writer, and a snapshot only with a raw truth. Beside a running update the
// one snapshot is that of the update. The call of then has the same counts.
func (tc publishRead) check(t *testing.T) {
	t.Helper()
	var counts *mdbx.SelectedDamageEvidence
	var snapshots uint64
	want, prepare, then := tc.want, tc.prepare, tc.then
	tc.want = func(t *testing.T, a *publishAttempt) publishWant {
		t.Helper()
		refusal := want(t, a)
		if refusal.native {
			snapshots = 1
		}
		return refusal
	}
	tc.prepare = func(t *testing.T, a *publishAttempt) {
		counts = a.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
		if prepare != nil {
			prepare(t, a)
		}
	}
	tc.then = func(t *testing.T, a *publishAttempt) publishWant {
		t.Helper()
		counts = a.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
		return then(t, a)
	}
	tc.seen = func(t *testing.T) {
		t.Helper()
		assertPublishCalls(t, counts, snapshots, 0, 0, 0)
		tc.counts(t, counts)
	}
	tc.publishCase.check(t)
}

// publishNative requires the Gets of ranks 0 and 3 and the pulls of entries and nodes.
func publishNative(controls, headers, entries, nodes uint64) func(*testing.T, *mdbx.SelectedDamageEvidence) {
	return func(t *testing.T, counts *mdbx.SelectedDamageEvidence) {
		t.Helper()
		got := [4]uint64{counts.OldGets[0], counts.OldGets[3], counts.OldPulls[1], counts.NodePulls}
		logicalMDBXAssert(t, got == [4]uint64{controls, headers, entries, nodes}, "native Gets of controls and headers and pulls of entries and nodes = %v, want %d %d %d %d", got, controls, headers, entries, nodes)
	}
}

// publishWritesOf returns the native writes of an attempt with six entries and no stored row of the index that reaches its commit: the authority, the evidence
// and two bindings, one delete and, for PRUNED, a quartet and a header at 721 heights.
func publishWritesOf(w *historyTestWorld) uint64 {
	if w.intent.Profile == mdbx.StorageProfileArchiveV1 {
		return 5
	}
	return 3_610
}

// assertPublishedOnce requires one snapshot, one writer and one commit with the given writes, one of them a delete, and no snapshot after it.
func assertPublishedOnce(t *testing.T, counts *mdbx.SelectedDamageEvidence, writes *mdbx.PairReadObservation, want uint64) {
	t.Helper()
	logicalMDBXAssert(t, allImageChecks(writes.Writes == want, counts.Deletes == 1), "writes %d, want %d, native calls %+v", writes.Writes, want, *counts)
	assertPublishCalls(t, counts, 1, 1, 0, 1)
}

// publishUntouched requires that no row was read.
func publishUntouched(t *testing.T, counts *mdbx.SelectedDamageEvidence) {
	t.Helper()
	logicalMDBXAssert(t, allImageChecks(counts.OldGets == [8]uint64{}, counts.NodeGets == 0, counts.OldPulls == [8]uint64{}, counts.NodePulls == 0), "native reads = %+v, want none", *counts)
}

// publishFinding requires the whole evidence of want as the first cause.
func publishFinding(want imageHistoryFailure) func(testing.TB, error) {
	return func(t testing.TB, err error) {
		t.Helper()
		finding, direct := any(err).(*imageHistoryFailure)
		logicalMDBXAssert(t, direct && reflect.DeepEqual([]any{*finding}, []any{want}), "first cause = %#v, want %#v", err, want)
	}
}

// TestPublishImageCompleteNativeReads covers refusals of the request, of the account, of the durable outer record, of the base, of unfinished progress,
// of the target and of the limits, damaged rows alone and beside a wrong target, duties, failed lookups, also beside a changed guard, and that guard alone,
// also in the third pass, with the native reads of the refused call. It commits beside stored genesis rows.
func TestPublishImageCompleteNativeReads(t *testing.T) {
	s := newPublishStores(t, 0x40)
	var base []publishRead
	for _, tc := range publishBaseCases(s.pruned, s.whole) {
		base = append(base, publishRead{tc, publishUntouched})
	}
	entered := refusalStore(t, newHistorySpecWorld(t, 0x43, historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1, entryOnly: true}))
	economy := refusalStore(t, completeEconomy.world(t, 0x44))
	unwalked, planned := publishNative(4, 0, 0, 0), publishNative(13, 721, 24, 44)
	request := publishCounted(publishRequestCases(s.pruned, economy), publishUntouched, publishUntouched, publishUntouched, publishUntouched, publishUntouched)
	progress := publishCounted(publishProgressCases(s.pruned, entered, s.short), unwalked, publishNative(4, 720, 0, 0), unwalked, unwalked)
	target := publishCounted(publishTargetCases(s.pruned, s.whole), planned, planned, planned, planned, planned, planned, planned, planned, planned)
	limits := publishCounted(publishLimitCases(s.pruned, s.whole), planned, planned, publishUntouched, publishNative(4, 0, 24, 44))
	for _, group := range []struct {
		name  string
		cases []publishRead
	}{
		{"request", request},
		{"account", publishCounted(publishAccountCases(s.pruned), publishUntouched, publishUntouched, publishUntouched)},
		{"outer_record", publishCounted(publishOuterCases(t, economy), unwalked, unwalked)},
		{"base", base},
		{"progress", progress},
		{"target", target},
		{"limits", limits},
		{"damage", publishDamageCases(t, s)},
		{"compared", publishComparedCases(t, s)},
		{"duties", publishDutyCases(t, s)},
		{"source", publishSourceCases(s)},
		{"guard", publishGuardCases(s)},
	} {
		t.Run(group.name, func(t *testing.T) {
			for _, tc := range group.cases {
				t.Run(tc.name, func(t *testing.T) { tc.check(t) })
			}
		})
	}
	t.Run("guard_in_the_third_pass", func(t *testing.T) { testPublishThirdPass(t, s.pruned) })
	t.Run("stored_genesis_rows", func(t *testing.T) { testPublishStoredGenesis(t, s.pruned) })
}

// publishCounted joins cases with the check of their native reads, in the same order.
func publishCounted(cases []publishCase, counts ...func(*testing.T, *mdbx.SelectedDamageEvidence)) (reads []publishRead) {
	for i, tc := range cases {
		reads = append(reads, publishRead{tc, counts[i]})
	}
	return reads
}

// publishLive reads the live charge beside the bytes of the caller in one numbered lookup.
func publishLive(live *uint64, number int) func(*testing.T, *publishAttempt) {
	return func(_ *testing.T, a *publishAttempt) {
		a.source = func(lookup int, _ *ImageCompleteHeaderFactV1) error {
			if lookup == number {
				*live = mdbx.FixtureReservationLive(a.w.owner) - a.held()
			}
			return nil
		}
	}
}

// publishComparedCases damages a leaf or a counter beside a stored and expected target that the path disproves. The comparison runs inside the decision,
// where the outcome of the walk is still held. One comparison ends with the context in its first lookup, and the
// next call finds the same wrong target.
func publishComparedCases(t *testing.T, s publishStores) (cases []publishRead) {
	t.Helper()
	leaf, counter := refusalFirstRow(t, s.pruned, 4, 8), refusalMeta(0x10, refusalCurrent)
	leaf.Value[0] ^= 0xff
	missing := historySum(publishPruned.walked(), historyPoints(5), completeMatchCost(&s.pruned.world), completeBase720.law)
	for _, row := range []struct {
		name   string
		damage refusalDamage
		spent  historyBudget
		counts func(*testing.T, *mdbx.SelectedDamageEvidence)
	}{
		{"lag_leaf_and_target", refusalSeed(8, leaf.Key, leaf.Value), publishPruned.walked(), publishNative(4, 0, 14, 24)},
		{"missing_counter_and_target", refusalDropControl(counter), missing, publishNative(9, 0, 24, 44)},
	} {
		live := new(uint64)
		cases = append(cases, publishRead{publishCase{
			name: row.name, stored: s.pruned, next: "native", item: publishTruePath(s.pruned), prepare: publishLive(live, 2),
			world: refusalAll(publishRewrite(publishHigherTarget), row.damage),
			want: publishWants(publishWant{
				category: testOutcomeStoreIntegrity, native: true, cause: outcomeExpectSameErr(errImageCompleteTargetWrong),
				spent: historySum(row.spent, publishLookup, publishLookup, publishLookup), heights: []uint64{720, 100, 15_839, 15_840},
			}),
		}, func(t *testing.T, counts *mdbx.SelectedDamageEvidence) {
			t.Helper()
			row.counts(t, counts)
			logicalMDBXAssert(t, *live == 512, "live in the first lookup of the comparison = %d beside the caller, want 512", *live)
		}})
	}
	return append(cases, publishRead{publishCase{
		name: "lag_leaf_and_canceled_comparison", stored: s.pruned, next: "renewed", item: publishTruePath(s.pruned), prepare: publishEnds(2),
		world: refusalAll(publishRewrite(publishHigherTarget), refusalSeed(8, leaf.Key, leaf.Value)),
		want:  publishWants(publishCanceled(historySum(publishPruned.walked(), publishUnread), 720, 100)),
		then:  publishWants(publishDisproved(publishPruned.walked(), 720)),
	}, publishNative(4, 0, 14, 24)})
}

// publishDamageCases damages one row for each of the history check, the walk and the plan, and the shared header of genesis. The native owner refuses the
// width of an entry in the walk and ends the use of the store.
func publishDamageCases(t *testing.T, s publishStores) []publishRead {
	t.Helper()
	leaf, entry, counter, short := refusalFirstRow(t, s.pruned, 4, 8), refusalFirstRow(t, s.pruned, 3, 1), refusalMeta(0x10, refusalCurrent), &s.short.world
	leaf.Value[0] ^= 0xff
	atWork := historySum(publishLookup, short.openingCost(), short.heightsCost(1), historyHeaderCost(), historyPoints(1), refusalHeader)
	derived := historySum(publishPruned.walked(), historyPoints(4), completeMatchCost(&s.pruned.world), completeBase720.law)
	converts := publishWant{category: testOutcomeRecoveryArtifact, native: true, converts: true}
	closed, tipped := converts, converts
	closed.unusable, tipped.tip = true, 2
	work := imageHistoryFailure{
		imageHistoryRow:     short.historyPoint(t, 2, refusalCurrent, 1),
		imageHistoryVerdict: imageHistoryVerdict{imageHistoryStoredRow, imageHistoryIndexWork, imageHistoryIntegrity, imageHistoryTargetIndex},
		value:               refusalWork(3)(short.indexRow(t, 2, refusalCurrent, 1).Value), want: short.indexRow(t, 2, refusalCurrent, 1).Value, below: imageCompleteWork40FromUint64(1),
	}
	pruned := &s.pruned.world
	header := imageHistoryFailure{
		imageHistoryRow:     pruned.historyPoint(t, 3, 0, 0),
		imageHistoryVerdict: imageHistoryVerdict{imageHistorySharedDamage, imageHistorySharedHeader, imageHistoryIntegrity, imageHistoryNonLocalizable},
		value:               bytes.Clone(pruned.facts[1].RawHeader[:]), want: bytes.Clone(pruned.facts[0].RawHeader[:]),
	}
	by := func(want publishWant, spent historyBudget, cause func(testing.TB, error), heights ...uint64) func(*testing.T, *publishAttempt) publishWant {
		want.spent, want.cause, want.heights = spent, cause, heights
		return publishWants(want)
	}
	return []publishRead{
		{publishCase{
			name: "index_work_of_height_1", stored: s.short, next: "native", change: func(q *ImageCompleteRequestV1) { *q.ActiveTip = 2 },
			world: refusalAll(refusalActivePair, refusalIndex(2, refusalCurrent, 1, refusalWork(3))),
			want:  by(tipped, atWork, publishFinding(work), 720, 0, 1),
		}, publishNative(4, 2, 0, 0)},
		{publishCase{
			name: "lag_leaf", stored: s.pruned, next: "native", world: refusalSeed(8, leaf.Key, leaf.Value),
			want: by(converts, publishPruned.walked(), refusalMismatch(refusalLag, ImageSeedMismatchNodeUnequalV1, leaf.Key), 720),
		}, publishNative(4, 0, 14, 24)},
		{publishCase{
			name: "entry_of_19_bytes", stored: s.pruned, next: "native", world: refusalSeed(1, entry.Key, make([]byte, 19)),
			want: by(closed, publishPruned.walked(), outcomeExpectEngine(mdbx.EngineIntegrity, "prefix-page", -30793), 720),
		}, publishNative(4, 0, 1, 0)},
		{publishCase{
			name: "missing_counter", stored: s.pruned, next: "native", world: refusalDropControl(counter),
			want: by(converts, historySum(derived, historyPoints(1)), publishFinding(imageHistoryFailure{imageHistoryRow: counter, imageHistoryVerdict: refusalMissing}), 720),
		}, publishNative(9, 0, 24, 44)},
		{publishCase{
			name: "other_header_of_genesis", stored: s.pruned, next: "native", world: refusalStoreHeader(0, 1),
			want: by(publishWant{category: testOutcomeStoreIntegrity, native: true}, historySum(derived, historyPoints(9), historyHeaderCost()), publishFinding(header), 720, 0),
		}, publishNative(12, 1, 24, 44)},
	}
}

// publishDutyCases gives a clean store one duty for a row that it does not hold.
func publishDutyCases(t *testing.T, s publishStores) []publishRead {
	t.Helper()
	derived := historySum(publishPruned.walked(), historyPoints(4), completeMatchCost(&s.pruned.world), completeBase720.law)
	cases := []publishRead{{publishCase{
		name: "genesis_header", stored: s.pruned, next: "native", item: refusalDuty(refusalHeaders, s.pruned.world.facts[0].Hash),
		want: publishWants(publishWant{
			category: testOutcomeStoreIntegrity, native: true, spent: historySum(derived, historyPoints(9), historyHeaderCost()),
			cause: publishFinding(imageHistoryFailure{
				imageHistoryRow:     s.pruned.world.historyPoint(t, 3, 0, 0),
				imageHistoryVerdict: imageHistoryVerdict{imageHistorySharedDamage, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryNonLocalizable},
			}), heights: []uint64{720, 0},
		}),
	}, publishNative(12, 1, 24, 44)}}
	for _, row := range []struct {
		stored  *historyStored
		shape   completeShape
		headers uint64
	}{{s.pruned, completeBase720, 721}, {s.whole, completeArchive, 721}} {
		id := refusalEvidenceID(t, row.stored)
		cases = append(cases, publishRead{publishCase{
			name: publishProfile(row.stored) + "_evidence", stored: row.stored, next: "native", item: refusalDuty(refusalRecords, id),
			want: func(_ *testing.T, a *publishAttempt) publishWant {
				cause := publishFinding(imageHistoryFailure{imageHistoryRow: imageHistoryRow{key: append([]byte{0x12}, id[:]...)}, imageHistoryVerdict: historyControlVerdict(imageHistoryMissingRow)})
				return publishWant{category: testOutcomeStoreIntegrity, native: true, cause: cause, spent: a.unbuilt(row.shape), heights: publishHeights(a.w)[:722]}
			},
		}, publishNative(13, row.headers, 24, 44)})
	}
	return cases
}

// publishFails lets the numbered lookup of the first call return err after change, if one is given.
func publishFails(number int, err error, change func(*publishAttempt)) func(*testing.T, *publishAttempt) {
	return func(_ *testing.T, a *publishAttempt) {
		a.source = func(lookup int, _ *ImageCompleteHeaderFactV1) error {
			if lookup != number {
				return nil
			}
			if change != nil {
				change(a)
			}
			return err
		}
	}
}

// publishSourceCases fails one lookup of the base, the history check, the plan, its constructor and the first pass. A guard that changed in the failed
// lookup makes the plan stale.
func publishSourceCases(s publishStores) (cases []publishRead) {
	damaged := &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30793}
	derived := historySum(publishPruned.walked(), historyPoints(8), completeMatchCost(&s.pruned.world), completeBase720.law)
	guard := publishGuardChanges()
	for _, row := range []struct {
		name   string
		stored *historyStored
		item   func(*ImageCompleteRequestV1)
		lookup int
		err    error
		spent  historyBudget
		change func(*publishAttempt)
		counts func(*testing.T, *mdbx.SelectedDamageEvidence)
	}{
		{"base_beside_a_header_duty", s.pruned, refusalDuty(refusalHeaders, s.pruned.world.facts[720].Hash), 1, io.ErrUnexpectedEOF, publishUnread, nil, publishUntouched},
		{"base_beside_changed_incarnation", s.pruned, nil, 1, io.ErrUnexpectedEOF, publishUnread, guard["changed_incarnation"], publishUntouched},
		{"base_beside_lost_guard", s.pruned, nil, 1, io.ErrUnexpectedEOF, publishUnread, guard["lost_guard"], publishUntouched},
		{"history", s.whole, nil, 2, damaged, historySum(publishLookup, s.whole.world.openingCost(), publishUnread), nil, publishNative(4, 0, 0, 0)},
		{"plan", s.pruned, nil, 2, damaged, historySum(derived, publishUnread), nil, publishNative(12, 0, 24, 44)},
		{"constructor", s.pruned, nil, 723, damaged, publishPruned.planned(), nil, publishNative(13, 721, 24, 44)},
		{"first_pass", s.pruned, nil, 1_444, damaged, publishPruned.whole(), nil, publishNative(22, 721, 24, 44)}, // of the update the authority and the eight rows of rank 0
	} {
		category := testOutcomeRecoveryArtifact
		if row.change != nil {
			category = testOutcomeStalePlan
		}
		cases = append(cases, publishRead{publishCase{
			name: row.name, stored: row.stored, next: "commit", item: row.item, prepare: publishFails(row.lookup, row.err, row.change),
			want: func(_ *testing.T, a *publishAttempt) publishWant {
				heights := publishHeights(a.w, 0)[:row.lookup]
				return publishWant{category: category, native: true, cause: outcomeExpectSameErr(row.err), spent: row.spent, heights: heights}
			},
		}, row.counts})
	}
	return cases
}

// publishGuardCases changes the incarnation or loses the guard after the last poll of the base lookup and after the walk.
func publishGuardCases(s publishStores) (cases []publishRead) {
	for _, at := range []struct {
		name   string
		number int
		spent  historyBudget
		counts func(*testing.T, *mdbx.SelectedDamageEvidence)
	}{{"before_the_history_check", 4, publishLookup, publishUntouched}, {"before_the_plan", 5, publishPruned.walked(), publishNative(4, 0, 24, 44)}} {
		for name, change := range publishGuardChanges() {
			cases = append(cases, publishRead{publishCase{
				name: name + "_" + at.name, stored: s.pruned, next: "commit", prepare: publishAtDone(at.number, change),
				want: publishWants(publishWant{category: testOutcomeStalePlan, native: true, cause: admissionRefusal(imageHistoryStaleGuard, nil), spent: at.spent, heights: []uint64{720}}),
			}, at.counts})
		}
	}
	return cases
}

func publishGuardChanges() map[string]func(*publishAttempt) {
	return map[string]func(*publishAttempt){
		"changed_incarnation": func(a *publishAttempt) { a.incarnation = 8 },
		"lost_guard":          func(a *publishAttempt) { a.revoked = true },
	}
}

// testPublishThirdPass changes the guard in the first lookup of the third pass, after the writer has stored the bindings. Until then the update reads the
// authority twice, the eight rows of rank 0 in the first pass and six of them in the second, and the 721 absent headers in both.
func testPublishThirdPass(t *testing.T, stored *historyStored) {
	for name, change := range publishGuardChanges() {
		t.Run(name, func(t *testing.T) {
			a := newPublishAttempt(refusalWorld(t, stored), historyUniformBudget(1<<30))
			old := a.begin(t)
			counts := a.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
			a.source = func(lookup int, _ *ImageCompleteHeaderFactV1) error {
				if lookup == 4_328 {
					change(a)
				}
				return nil
			}
			out := a.refuses(t, publishWant{
				category: testOutcomeStalePlan, native: true, stage: mdbx.UpdateStageWriteStartedDefinitelyPrecommit, unusable: true,
				cause: admissionRefusal(imageHistoryStaleGuard, nil), spent: publishPruned.whole(), heights: publishHeights(a.w, publishPasses(a.w, 3)...)[:4_328],
			})
			assertPublishCalls(t, counts, 1, 1, 0, 0)
			publishNative(29, 2_163, 24, 44)(t, counts)
			a.assertRetained(t, out)
			assertOutcomeReopenedOld(t, a.w, old)
		})
	}
}

// assertRetained calls again on a consumed store and requires its retained truth and the identical error, without a planner or a category.
func (a *publishAttempt) assertRetained(t *testing.T, prev ImageCompleteOutcomeV1) {
	t.Helper()
	a.restore()
	out := a.publish(t)
	assertImageCompleteOutcome(t, out, outcomeExpect{
		binding: a.binding(), hasRawTruth: true, rawTruth: prev.RawTruth, stage: mdbx.UpdateStagePrewrite, index: -1,
		checkNative: outcomeExpectSameErr(prev.NativeErr), checkPrimary: outcomeExpectSameErr(prev.NativeErr),
		checkReadback: outcomeExpectNilErr, checkCleanup: outcomeExpectNilErr,
	})
	a.assertSpent(t, historyBudget{}, nil)
}

// testPublishStoredGenesis commits beside an identical genesis quartet and header, which are not written again. The state before the attempt is taken
// before they are stored, because the comparison takes them back with the publication.
func testPublishStoredGenesis(t *testing.T, stored *historyStored) {
	a := newPublishAttempt(refusalWorld(t, stored), historyUniformBudget(1<<30))
	genesis := map[uint64]bool{0: true}
	a.present = completePresence{quartets: genesis, headers: genesis}
	old := a.begin(t)
	seedCompleteGenesisQuartet(t, a.w, true)
	counts, writes := armOutcomeProbeAndPair(t, a.completeRun)
	out := a.publish(t)
	a.assertAccepted(t, out, historySum(publishPruned.whole(), historyBudget{PointReads: 2, Comparisons: 6, Work: 6})) // of the two stored rows in each index
	assertPublishedOnce(t, counts, writes, 3_605)
	a.settle(t, out, old)
}

// TestPublishImageCompleteTariffs leaves the exact price of the attempt, one unit less and an overflowing price, and commits with the credit restored.
func TestPublishImageCompleteTariffs(t *testing.T) {
	s := newPublishStores(t, 0x50)
	for _, stored := range []*historyStored{s.pruned, s.whole} {
		t.Run(publishProfile(stored), func(t *testing.T) {
			t.Run("exact", func(t *testing.T) { testPublishFunded(t, stored, historyUniformBudget(1<<30), nil) })
			testPublishShort(t, stored)
			testPublishRowLimits(t, stored)
		})
	}
	t.Run("overflow", func(t *testing.T) { testPublishOverflow(t, s.pruned) })
	t.Run("compared_target", func(t *testing.T) { testPublishFundedComparison(t, s.pruned, false) })
	t.Run("compared_target_short_work", func(t *testing.T) { testPublishFundedComparison(t, s.pruned, true) })
}

// testPublishFunded makes the refused call first, if one is given, and then commits with exactly the price of an attempt left.
func testPublishFunded(t *testing.T, stored *historyStored, ceilings historyBudget, first func(*publishAttempt)) {
	t.Helper()
	a := newPublishAttempt(refusalWorld(t, stored), ceilings)
	old := a.begin(t)
	if first != nil {
		first(a)
		a.restore()
	}
	a.leave(publishCostsOf(a.w).whole())
	counts, writes := armOutcomeProbeAndPair(t, a.completeRun)
	out := a.publish(t)
	a.assertAccepted(t, out, publishCostsOf(a.w).whole())
	assertPublishedOnce(t, counts, writes, publishWritesOf(a.w))
	logicalMDBXAssert(t, a.alias.Remaining() == historyBudget{}, "left %+v", a.alias.Remaining())
	a.settle(t, out, old)
}

// testPublishShort takes one unit from one counter of the price of the walk or of the native update.
func testPublishShort(t *testing.T, stored *historyStored) {
	costs := publishCostsOf(&stored.world)
	planned := publishHeights(&stored.world)
	for _, row := range []struct {
		name                string
		price, before, left historyBudget
		heights             []uint64
		reads               [3]uint64
	}{
		{"walk", costs.walk, costs.history, costs.walked(), planned[:costs.history.HeaderLookups], [3]uint64{4, 0, 0}},
		{"update", costs.update, costs.planned(), costs.whole(), planned, [3]uint64{13, 24, 44}},
	} {
		for i, name := range []string{"point_reads", "range_pages", "cursor_pulls", "header_lookups", "body_visits", "page_bytes", "body_bytes", "hash_bytes", "comparisons", "work"} {
			if *row.price.counters()[i] == 0 {
				continue
			}
			t.Run(row.name+"_short_"+name, func(t *testing.T) {
				testPublishFunded(t, stored, historyUniformBudget(1<<30), func(a *publishAttempt) {
					left := row.left
					*left.counters()[i]--
					a.leave(left)
					a.refusesUnread(t, publishWant{category: testOutcomeStorageCapacity, native: true, cause: admissionRefusal(imageHistoryCapacity, nil), spent: row.before, heights: row.heights}, row.reads)
				})
			})
		}
	}
}

// refusesUnread makes one refused call that begins one snapshot alone and makes the given native Gets of controls and pulls of entries and nodes. A pass of an
// ARCHIVE descriptor shows only in the Gets.
func (a *publishAttempt) refusesUnread(t *testing.T, want publishWant, reads [3]uint64) ImageCompleteOutcomeV1 {
	t.Helper()
	counts := a.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
	out := a.refuses(t, want)
	logicalMDBXAssert(t, [3]uint64{counts.OldGets[0], counts.OldPulls[1], counts.NodePulls} == reads, "native calls = %+v, want %v Gets and pulls", *counts, reads)
	assertPublishCalls(t, counts, 1, 0, 0, 0)
	return out
}

// testPublishRowLimits prices the walk by the larger of the two row limits and walks by both. Beside the walk, the comparison after the writes pulls the six
// entries and eleven nodes of both roles and the end of each range once from the old snapshot.
func testPublishRowLimits(t *testing.T, stored *historyStored) {
	for _, row := range []struct {
		name   string
		change func(*ImageSeedWalkLimitsV1)
		walk   historyBudget
		pulls  [2]uint64 // of entries and nodes by the walk
	}{
		{"node_rows_11", func(limits *ImageSeedWalkLimitsV1) {
			limits.NodePageRows, limits.NodePageBytes, limits.MaxTotalPages = 11, 2_046, 14
		}, historyBudget{RangePages: 14, CursorPulls: 168, PageBytes: 791_340, HashBytes: 812_900, Comparisons: 176, Work: 344}, [2]uint64{24, 24}},
		{"entry_rows_3", func(limits *ImageSeedWalkLimitsV1) {
			limits.EntryPageRows, limits.EntryPageBytes, limits.MaxTotalPages = 3, 196_812, 26
		}, historyBudget{RangePages: 26, CursorPulls: 104, PageBytes: 791_340, HashBytes: 802_260, Comparisons: 112, Work: 216}, [2]uint64{16, 44}},
	} {
		t.Run(row.name, func(t *testing.T) {
			a := newPublishAttempt(refusalWorld(t, stored), historyUniformBudget(1<<30))
			costs := publishCostsOf(a.w)
			costs.walk = row.walk
			a.change = func(q *ImageCompleteRequestV1) { row.change(&q.WalkLimits) }
			old := a.begin(t)
			counts, writes := armOutcomeProbeAndPair(t, a.completeRun)
			out := a.publish(t)
			a.assertAccepted(t, out, costs.whole())
			assertPublishedOnce(t, counts, writes, publishWritesOf(a.w))
			pulls := [2]uint64{counts.OldPulls[1], counts.NodePulls}
			logicalMDBXAssert(t, pulls == [2]uint64{row.pulls[0] + 14, row.pulls[1] + 24}, "native pulls of entries and nodes = %v, want %v of the walk and 14 and 24 of the update", pulls, row.pulls)
			a.settle(t, out, old)
		})
	}
}

// testPublishOverflow gives the walk ceilings whose product or sum leaves 64 bits, under a grant that a wrapped price would fit.
func testPublishOverflow(t *testing.T, stored *historyStored) {
	for name, change := range map[string]func(*ImageSeedWalkLimitsV1){
		"pages": func(limits *ImageSeedWalkLimitsV1) { limits.MaxTotalPages = 1 << 63 },
		"bytes": func(limits *ImageSeedWalkLimitsV1) { limits.MaxReadBytes = math.MaxUint64 },
	} {
		t.Run(name, func(t *testing.T) {
			testPublishFunded(t, stored, historyUniformBudget(math.MaxUint64), func(a *publishAttempt) {
				a.change = func(q *ImageCompleteRequestV1) { change(&q.WalkLimits) }
				a.refusesUnread(t, publishWant{category: testOutcomeStorageCapacity, native: true, cause: admissionRefusal(imageHistoryOverflow, nil), spent: publishPruned.history, heights: []uint64{720}}, [3]uint64{4, 0, 0})
			})
		})
	}
}

// testPublishFundedComparison funds the update and the three lookups of the comparison on a store of its own. On another one it first leaves one unit of
// work less than the update alone needs. The comparison runs beside the descriptor, after the outcome of the walk was released.
func testPublishFundedComparison(t *testing.T, stored *historyStored, short bool) {
	w := refusalWorld(t, stored)
	publishRewrite(publishHigherTarget)(t, w)
	a, live := newPublishAttempt(w, historyUniformBudget(1<<30)), new(uint64)
	a.item = publishTruePath(stored)
	whole, before := publishPruned.whole(), w.image(t)
	compared := historySum(whole, publishLookup, publishLookup, publishLookup)
	if short {
		left := compared
		left.Work = whole.Work - 1
		a.leave(left)
		a.refusesUnread(t, publishWant{category: testOutcomeStorageCapacity, native: true, cause: admissionRefusal(imageHistoryCapacity, nil), spent: publishPruned.planned(), heights: publishHeights(a.w)}, [3]uint64{13, 24, 44})
	}
	a.leave(compared)
	publishLive(live, 1_444)(t, a)
	out := a.refusesUnread(t, publishWant{category: testOutcomeStoreIntegrity, native: true, cause: outcomeExpectSameErr(errImageCompleteTargetWrong), spent: compared, heights: publishHeights(a.w, 100, 15_839, 15_840)}, [3]uint64{13, 24, 44})
	logicalMDBXAssert(t, a.alias.Remaining() == historyBudget{}, "left %+v", a.alias.Remaining())
	logicalMDBXAssert(t, *live == completeHoldPruned, "live in the first lookup of the comparison = %d beside the caller, want %d", *live, completeHoldPruned)
	assertOutcomeNextNativeCall(t, a.w, a.binding(), out)
	logicalMDBXAssert(t, w.image(t) == before, "the refusals changed the stored bytes")
}

// TestPublishImageCompleteMemory holds a competing reservation through whole attempts and observes the live charge after them and in the first pass. It
// replaces the account of an attempt at the listed callbacks.
func TestPublishImageCompleteMemory(t *testing.T) {
	s := newPublishStores(t, 0x60)
	for _, row := range []struct {
		stored  *historyStored
		peak    uint64
		refused publishRefusedRoom
	}{
		{s.pruned, 12_714_496, publishRefusedRoom{publishPruned.planned(), 722, [3]uint64{13, 24, 44}}},                                                                  // of the descriptor
		{s.whole, 144_851_918, publishRefusedRoom{historySum(publishLookup, s.whole.world.openingCost(), historyHeaderCost(), historyPoints(5)), 2, [3]uint64{4, 0, 0}}}, // of the first body
	} {
		for _, lane := range []bool{true, false} {
			name := publishProfile(row.stored) + map[bool]string{true: "_same_lane", false: "_other_lanes"}[lane]
			t.Run(name+"/peak", func(t *testing.T) { testPublishMemory(t, row.stored, lane, row.peak, nil) })
			t.Run(name+"/one_byte_short", func(t *testing.T) { testPublishMemory(t, row.stored, lane, row.peak-1, &row.refused) })
		}
	}
	t.Run("first_pass", func(t *testing.T) { testPublishLiveInFirstPass(t, s.pruned) })
	for _, row := range publishReplacedAccounts(s.pruned) {
		t.Run("replaced_account/"+row.name, func(t *testing.T) { testPublishReplacedAccount(t, s.pruned, row) })
	}
}

// publishRefusedRoom is the balance, the number of lookups and the native reads up to the largest reservation of an attempt.
type publishRefusedRoom struct {
	spent   historyBudget
	lookups int
	reads   [3]uint64
}

// testPublishMemory leaves free bytes beside those of the caller. With refused set the call is refused there and commits without the competitor.
func testPublishMemory(t *testing.T, stored *historyStored, lane bool, free uint64, refused *publishRefusedRoom) {
	a := newPublishAttempt(refusalWorld(t, stored), historyUniformBudget(1<<30))
	old, live, competitor := a.begin(t), uint64(0), mdbx.MinReservationLimit-a.held()-free
	if lane {
		competitor = mdbx.LaneMaxBytes - a.held() - free
		a.beside = func(account *mdbx.OperationAccount, run func() error) error {
			return account.WithReservation(competitor, run)
		}
	}
	a.after = func() { live = mdbx.FixtureReservationLive(a.w.owner) }
	held := a.held() + competitor
	call := func(body func()) {
		if lane {
			body()
			return
		}
		rtCharges(t, a.w.owner, competitor, body)
	}
	var out ImageCompleteOutcomeV1
	call(func() {
		if refused == nil {
			out = a.publish(t)
			return
		}
		a.refusesUnread(t, publishWant{category: testOutcomeStorageCapacity, native: true, cause: refusalNoRoom, spent: refused.spent, heights: publishHeights(a.w)[:refused.lookups]}, refused.reads)
	})
	if refused == nil {
		a.assertAccepted(t, out, publishCostsOf(a.w).whole())
	}
	logicalMDBXAssert(t, live == held, "live after the call = %d, want %d", live, held)
	assertHistoryLive(t, a.w.owner, 0)
	if refused == nil {
		a.settle(t, out, old)
	} else {
		a.restore()
		a.commits(t, old, publishCostsOf(a.w).whole())
	}
	assertHistoryLive(t, a.w.owner, 0)
}

// testPublishLiveInFirstPass observes the descriptor and the native hold without the walk outcome.
func testPublishLiveInFirstPass(t *testing.T, stored *historyStored) {
	a := newPublishAttempt(refusalWorld(t, stored), historyUniformBudget(1<<30))
	old, live := a.begin(t), new(uint64)
	publishLive(live, 1_444)(t, a)
	out := a.publish(t)
	a.assertAccepted(t, out, publishPruned.whole())
	logicalMDBXAssert(t, *live == 4_333_695, "live in the first pass = %d beside the caller, want 4333695", *live)
	assertHistoryLive(t, a.w.owner, 0)
	a.settle(t, out, old)
}

// publishReplacedAccount replaces the account behind the pointer of the request at the first callback of site with the given lookups made, by one of another
// owner or, with zero set, by the zero value. Without a category in want the attempt commits. beside adds another obstruction to the attempt.
type publishReplacedAccount struct {
	name    string
	site    string
	lookups int
	calls   int // number of that callback in the call, or zero
	zero    bool
	want    publishWant
	counts  func(*testing.T, *mdbx.SelectedDamageEvidence)
	beside  func(*testing.T, *publishAttempt)
	damaged bool // by beside, so that the next call is a native one
}

// publishReplacedAccounts replaces by both values in the admission, in the lookup of the base, in the history check and in the walk, and by the other account
// in the first lookup of pass one. Three rows replace by the other account beside a refusal that keeps its result: at the last callback of an admission
// without room, in a lookup of the base that fails, and in the first lookup that compares a wrong target after the plan. Of a PRUNED call the admission
// makes callbacks 1 to 10 and the lookup of the base 11 to 29. In the history check, 30 to 182, callback 71 is the first poll after the second of its four
// Gets. Callback 183 is the first poll of the walk.
func publishReplacedAccounts(stored *historyStored) (rows []publishReplacedAccount) {
	invalid := publishWant{category: testOutcomeLocalInvariant, cause: admissionRefusal(imageHistoryInvalidInput, nil)}
	admitted, based, checked, walked := invalid, invalid, invalid, invalid
	admitted.calls = admissionPolled
	based.native, based.spent, based.heights = true, publishLookup, []uint64{720}
	checked.native, checked.spent, checked.heights = true, historySum(publishLookup, historyPoints(2)), []uint64{720}
	walked.native, walked.spent, walked.heights = true, publishPruned.walked(), []uint64{720}
	walked.cause = publishFinding(imageHistoryFailure{imageHistoryVerdict: imageHistoryVerdict{imageHistoryInputContradiction, imageHistoryReceipt, imageHistoryLocalInvariant, ""}})
	for _, row := range []publishReplacedAccount{
		{"in_the_admission", "incarnation", 0, 1, false, admitted, publishUntouched, nil, false},
		{"in_the_first_lookup", "lookup", 1, 20, false, based, publishUntouched, nil, false},
		{"in_the_history_check", "context", 1, 71, false, checked, publishNative(2, 0, 0, 0), nil, false},
		{"in_the_walk", "context", 1, 183, false, walked, publishNative(4, 0, 24, 44), nil, false},
	} {
		zero := row
		zero.name, zero.zero, zero.want.cause = "by_zero_"+row.name, true, invalid.cause // the plan refuses it at its entry, before the receipt
		rows = append(rows, row, zero)
	}
	short := publishWant{category: testOutcomeStorageCapacity, cause: admissionRefusal(imageHistoryCapacity, nil), calls: admissionPolled}
	failed := publishWant{category: testOutcomeRecoveryArtifact, native: true, cause: outcomeExpectSameErr(io.ErrUnexpectedEOF), spent: publishUnread, heights: []uint64{720}}
	wrong := publishDisproved(publishPruned.whole(), publishHeights(&stored.world)...)
	return append(rows,
		publishReplacedAccount{"after_the_plan", "lookup", 1_444, 0, false, publishWant{}, nil, nil, false},
		publishReplacedAccount{"in_an_admission_without_room", "incarnation", 0, 10, false, short, publishUntouched, func(_ *testing.T, a *publishAttempt) {
			a.change = func(q *ImageCompleteRequestV1) { q.Room.Proof.Physical.Available-- }
		}, false},
		publishReplacedAccount{"in_a_failed_first_lookup", "lookup", 1, 20, false, failed, publishUntouched, publishFails(1, io.ErrUnexpectedEOF, nil), false},
		publishReplacedAccount{"in_the_comparison_of_a_wrong_target", "lookup", 1_444, 0, false, wrong, publishNative(13, 721, 24, 44), func(t *testing.T, a *publishAttempt) {
			publishRewrite(publishHigherTarget)(t, a.world)
			a.item = publishTruePath(stored)
		}, true},
	)
}

// check requires the outcome of row and its native calls.
func (row *publishReplacedAccount) check(t *testing.T, a *publishAttempt, out ImageCompleteOutcomeV1, counts *mdbx.SelectedDamageEvidence) {
	t.Helper()
	if row.want.category == "" {
		a.assertAccepted(t, out, publishPruned.whole())
		assertPublishCalls(t, counts, 1, 1, 0, 1)
		return
	}
	a.assertRefused(t, out, row.want)
	assertPublishCalls(t, counts, map[bool]uint64{true: 1}[row.want.native], 0, 0, 0)
	row.counts(t, counts)
}

// testPublishReplacedAccount requires the outcome of row, no charge of the other owner at a callback and the bytes of the caller alone after the call. After
// a refusal the next call commits through the same pointer with the account value restored and without the other obstruction, or the store takes the next
// native call.
func testPublishReplacedAccount(t *testing.T, stored *historyStored, row publishReplacedAccount) {
	a := newPublishAttempt(refusalWorld(t, stored), historyUniformBudget(1<<30))
	old, next, replaced, charged := a.begin(t), a.request(t), false, uint64(0)
	if row.beside != nil {
		row.beside(t, a)
	}
	request := a.request(t)
	other, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "second owner: %v", err)
	var out ImageCompleteOutcomeV1
	err = other.WithOperation(mdbx.LaneOperation, func(replacement *mdbx.OperationAccount) error {
		if row.zero {
			replacement = new(mdbx.OperationAccount)
		}
		a.holding(t, func(account *mdbx.OperationAccount) {
			given := *account
			a.hook = func(called string) {
				if allImageChecks(!replaced, called == row.site, len(a.heights) == row.lookups, row.calls == 0 || len(a.calls) == row.calls) {
					replaced, given = true, *replacement
				}
				charged = max(charged, mdbx.FixtureReservationLive(other))
			}
			counts, armed := mdbx.FixtureSelectedDamage(a.w.store, a.w.owner, mdbx.SelectedDamageProbeOnly, 0, nil, func() { out = a.call(&given, request) })
			a.hook = nil
			logicalMDBXAssert(t, allImageChecks(armed == nil, replaced), "fixture: %v, replaced %t", armed, replaced)
			row.check(t, a, out, &counts)
			logicalMDBXAssert(t, charged == 0, "the other owner was charged with %d", charged)
			assertHistoryLive(t, other, 0)
			assertHistoryLive(t, a.w.owner, a.held())
			if row.want.category != "" && !row.damaged {
				a.restore()
				given = *account
				out = a.call(&given, next)
				a.assertAccepted(t, out, publishPruned.whole())
			}
		})
		return nil
	})
	logicalMDBXAssert(t, err == nil, "second operation: %v", err)
	assertHistoryLive(t, other, 0)
	assertHistoryLive(t, a.w.owner, 0)
	if row.damaged {
		assertOutcomeNextNativeCall(t, a.w, a.binding(), out)
		return
	}
	a.settle(t, out, old)
}

// publishStop ends the writer at the write of the given number, by a fault of the put of key or, without one, by the end of the context.
type publishStop struct {
	name, category string
	key            []byte
	number         uint64
	cause          func(testing.TB, error)
}

// TestPublishImageCompleteCrossing covers a commit whose return is an error, with the old, the new or a third authority stored, and an end of the writer at its
// first two writes, the root bindings of CURRENT and then of LAG.
func TestPublishImageCompleteCrossing(t *testing.T) {
	s, fault := newPublishStores(t, 0x70), outcomeExpectEngine(mdbx.EngineIO, "update", 5)
	for _, stored := range []*historyStored{s.pruned, s.whole} {
		t.Run(publishProfile(stored), func(t *testing.T) {
			t.Run("old", func(t *testing.T) { testPublishCrossed(t, stored, mdbx.SelectedDamageCommitOld) })
			t.Run("new", func(t *testing.T) { testPublishCrossed(t, stored, mdbx.SelectedDamageCommitNew) })
			t.Run("third", func(t *testing.T) { testPublishCrossed(t, stored, mdbx.SelectedDamageCommitThird) })
			for _, stop := range []publishStop{
				{"canceled_at_the_second_write", testOutcomeLocalCanceled, nil, 2, admissionRefusal(imageHistoryCanceled, context.Canceled)},
				{"fault_at_the_binding_of_current", testOutcomePrecommit, btMeta(0x11, 3), 1, fault},
				{"fault_at_the_binding_of_lag", testOutcomePrecommit, btMeta(0x11, 4), 2, fault},
			} {
				t.Run(stop.name, func(t *testing.T) { testPublishStoppedWrite(t, stored, stop) })
			}
		})
	}
}

func testPublishCrossed(t *testing.T, stored *historyStored, scenario mdbx.SelectedDamageScenario) {
	a := newPublishAttempt(refusalWorld(t, stored), historyUniformBudget(1<<30))
	old, proved := a.begin(t), scenario == mdbx.SelectedDamageCommitNew
	var truth mdbx.CommitTruth
	var category string
	switch scenario {
	case mdbx.SelectedDamageCommitOld:
		truth, category = mdbx.CommitTruthOld, testOutcomePersistOld
	case mdbx.SelectedDamageCommitNew:
		truth, category = mdbx.CommitTruthNew, testOutcomePersistNew
	case mdbx.SelectedDamageCommitThird:
		truth, category = mdbx.CommitTruthUnknown, testOutcomePersistUnknown
	default:
		t.Fatalf("no expectation for scenario %d", scenario)
	}
	counts, writes := a.selected(t, scenario, 0, []byte{2}), mdbx.PairReadObservation{}
	selected := a.arm
	a.arm = func(run func()) {
		selected(func() {
			var err error
			writes, err = mdbx.FixturePairReadObservation(a.w.store, nil, run)
			logicalMDBXAssert(t, err == nil, "observe the writes: %v", err)
		})
	}
	out := a.publish(t)
	logicalMDBXAssert(t, allImageChecks(out.PairAcknowledged == proved, out.CursorRecorded == proved, !out.CursorUsable, out.PublicResult == category), "acknowledged %t, cursor recorded %t and usable %t, result %q", out.PairAcknowledged, out.CursorRecorded, out.CursorUsable, out.PublicResult)
	want := outcomeBuildExpect(a.binding(), truth, mdbx.UpdateStageCommitMayHaveCrossed, category, false)
	want.checkNative, want.checkPrimary = outcomeExpectCommit(truth, 28, "update"), outcomeExpectEngine(mdbx.EngineCapacity, "update", 28)
	assertImageCompleteOutcome(t, out, want)
	commit, returned := any(out.NativeErr).(*mdbx.CommitError)
	logicalMDBXAssert(t, returned && any(out.PrimaryCause) == any(commit.Cause), "first cause = %#v, want the identical cause of %#v", out.PrimaryCause, out.NativeErr)
	a.assertSpent(t, publishCostsOf(a.w).whole(), publishHeights(a.w, publishPasses(a.w, 5)...))
	logicalMDBXAssert(t, allImageChecks(counts.Faults == 1, writes.Writes == publishWritesOf(a.w), counts.Deletes == 1), "writes %d, want %d, native calls %+v", writes.Writes, publishWritesOf(a.w), *counts)
	assertPublishCalls(t, counts, 1, 1, 1, 1)
	switch scenario {
	case mdbx.SelectedDamageCommitOld:
		a.assertRetained(t, out)
		assertOutcomeReopenedOld(t, a.w, old)
	case mdbx.SelectedDamageCommitNew:
		a.assertRetained(t, out)
		assertOutcomeCommittedRows(t, reopenOutcomeWorld(t, a.w), a.completeRun, old)
	case mdbx.SelectedDamageCommitThird:
		a.end(context.Canceled)
		a.refuses(t, publishWant{category: testOutcomeLocalCanceled, unusable: true, cause: admissionRefusal(imageHistoryCanceled, context.Canceled)})
		a.assertRetained(t, out)
		assertOutcomeCorruptAuthorityReopen(t, a.w)
	default:
		t.Fatalf("no next call for scenario %d", scenario)
	}
}

// testPublishStoppedWrite counts the writes up to the stop. A write is counted before its fault.
func testPublishStoppedWrite(t *testing.T, stored *historyStored, stop publishStop) {
	a := newPublishAttempt(refusalWorld(t, stored), historyUniformBudget(1<<30))
	old, sites, scenario := a.begin(t), uint64(0), mdbx.SelectedDamageProbeOnly
	if stop.key != nil {
		scenario = mdbx.SelectedDamagePutEIO
	}
	var counts mdbx.SelectedDamageEvidence
	var writes mdbx.PairReadObservation
	var errs [2]error
	a.arm = func(run func()) {
		counts, errs[0] = mdbx.FixtureSelectedDamage(a.w.store, a.w.owner, scenario, 0, stop.key, func() {
			writes, errs[1] = mdbx.FixturePairReadObservation(a.w.store, func(site uint32) {
				if site == 3 {
					if sites++; sites == stop.number && stop.key == nil {
						a.end(context.Canceled)
					}
				}
			}, run)
		})
	}
	out := a.publish(t)
	logicalMDBXAssert(t, allImageChecks(!out.PairAcknowledged, !out.CursorRecorded, !out.CursorUsable, out.PublicResult == stop.category), "acknowledged %t, cursor recorded %t and usable %t, result %q", out.PairAcknowledged, out.CursorRecorded, out.CursorUsable, out.PublicResult)
	a.assertRefused(t, out, publishWant{
		category: stop.category, native: true, stage: mdbx.UpdateStageWriteStartedDefinitelyPrecommit, unusable: true,
		cause: stop.cause, spent: publishCostsOf(a.w).whole(), heights: publishHeights(a.w, publishPasses(a.w, 2)...),
	})
	logicalMDBXAssert(t, allImageChecks(errs == [2]error{}, sites == stop.number, writes.Writes == stop.number), "armed %v, sites %d, writes %d, want %d", errs, sites, writes.Writes, stop.number)
	assertPublishCalls(t, &counts, 1, 1, 0, 0)
	a.assertRetained(t, out)
	assertOutcomeReopenedOld(t, a.w, old)
}

// publishCompetitor takes bytes on the account of an attempt at one numbered callback.
type publishCompetitor struct {
	at      int
	free    uint64    // beside the bytes of the caller, that of the walk outcome included
	reads   [3]uint64 // native Gets of controls and pulls of entries and nodes
	cause   func(testing.TB, error)
	site    string
	outcome uint64 // held for the walk outcome at that callback
}

// TestPublishImageCompleteRetry takes the room of the walk at its first poll or of its outcome one callback earlier. The call after the release of the
// competitor commits on the same grant.
func TestPublishImageCompleteRetry(t *testing.T) {
	s := newPublishStores(t, 0x80)
	unheld := func(t testing.TB, err error) {
		t.Helper()
		logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(err), "first cause = %#v, want the refused reservation itself", err)
	}
	for _, row := range []struct {
		stored *historyStored
		poll   int // the first of the walk among the callbacks of one call
	}{{s.pruned, 183}, {s.whole, 260_464}} {
		for name, competitor := range map[string]publishCompetitor{
			"walk_frame_one_byte_short": {row.poll, 598_973, [3]uint64{4, 0, 0}, unheld, "context", 512},
			"walk_outcome":              {row.poll - 1, 511, [3]uint64{4, 0, 0}, unheld, "incarnation", 0},
			"walk_frame":                {row.poll, 598_974, [3]uint64{4, 24, 44}, refusalNoRoom, "context", 512},
		} {
			t.Run(publishProfile(row.stored)+"/"+name, func(t *testing.T) { testPublishRetry(t, row.stored, competitor) })
		}
	}
}

func testPublishRetry(t *testing.T, stored *historyStored, c publishCompetitor) {
	a := newPublishAttempt(refusalWorld(t, stored), historyUniformBudget(1<<30))
	costs, old, requests := publishCostsOf(a.w), a.begin(t), [2]*ImageCompleteRequestV1{a.request(t), a.request(t)}
	var out ImageCompleteOutcomeV1
	a.holding(t, func(account *mdbx.OperationAccount) {
		var counts mdbx.SelectedDamageEvidence
		var live uint64
		var reached string
		var errs [2]error
		scope := account.WithGrowingReservationV1(func(grow func(uint64) error) error {
			a.hook = func(site string) {
				if len(a.calls) == c.at {
					reached, live = site, mdbx.FixtureReservationLive(a.w.owner)
					errs[0] = grow(mdbx.LaneMaxBytes - a.held() - c.free)
				}
			}
			counts, errs[1] = mdbx.FixtureSelectedDamage(a.w.store, a.w.owner, mdbx.SelectedDamageProbeOnly, 0, nil, func() { out = a.call(account, requests[0]) })
			return nil
		})
		a.hook = nil
		logicalMDBXAssert(t, allImageChecks(scope == nil, errs == [2]error{}), "competitor or fixture: %v %v", scope, errs)
		reads := [3]uint64{counts.OldGets[0], counts.OldPulls[1], counts.NodePulls}
		logicalMDBXAssert(t, reads == c.reads, "native Gets of controls and pulls of entries and nodes = %v, want %v", reads, c.reads)
		a.assertRefused(t, out, publishWant{category: testOutcomeStorageCapacity, native: true, cause: c.cause, spent: costs.walked(), heights: publishHeights(a.w)[:costs.history.HeaderLookups]})
		assertPublishCalls(t, &counts, 1, 0, 0, 0)
		logicalMDBXAssert(t, allImageChecks(reached == c.site, live == a.held()+c.outcome), "callback %d is %q with %d live beside %d, want %q with %d", c.at, reached, live-a.held(), a.held(), c.site, c.outcome)
		out = a.call(account, requests[1])
	})
	a.assertAccepted(t, out, costs.whole())
	logicalMDBXAssert(t, a.alias.Spent() == historySum(costs.walked(), costs.whole()), "spent by both calls %+v", a.alias.Spent())
	a.settle(t, out, old)
}

// TestPublishImageCompleteUnwind leaves the first lookup of the first pass by a panic and by Goexit. Neither returns an outcome.
func TestPublishImageCompleteUnwind(t *testing.T) {
	stored := refusalStore(t, newHistoryWorld(t, 0x90, 6, mdbx.StorageProfilePrunedV1, false))
	for _, exit := range []string{"panic", "goexit"} {
		t.Run(exit, func(t *testing.T) {
			a := newPublishAttempt(refusalWorld(t, stored), historyUniformBudget(1<<30))
			old, request, owner := a.begin(t), a.request(t), a.w.owner
			reached, live := false, [2]uint64{}
			unwound(t, exit, func(_ testing.TB, leave func()) {
				a.source = func(lookup int, _ *ImageCompleteHeaderFactV1) error {
					if lookup == 1_444 {
						reached = true
						leave()
					}
					return nil
				}
				_ = owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
					return account.WithReservation(a.held(), func() error {
						live[0] = mdbx.FixtureReservationLive(owner)
						defer func() { live[1] = mdbx.FixtureReservationLive(owner) }()
						_ = a.call(account, request)
						return nil
					})
				})
			})
			logicalMDBXAssert(t, allImageChecks(reached, live == [2]uint64{a.held(), a.held()}), "reached %t, live before and after the call = %v, want %d", reached, live, a.held())
			a.assertSpent(t, publishPruned.whole(), publishHeights(a.w, 0))
			assertHistoryLive(t, owner, 0)
			a.restore()
			a.commits(t, old, publishPruned.whole())
		})
	}
}
