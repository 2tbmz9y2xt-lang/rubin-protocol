//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type (
	// publishAttempt makes calls of PublishImageCompleteV1 on one stored world with one grant and the bytes of the caller held.
	publishAttempt struct {
		*completeRun
		world        *admissionWorld
		item, change func(*ImageCompleteRequestV1)                           // before and after the proof of room is made
		source       func(lookup int, fact *ImageCompleteHeaderFactV1) error // at each lookup of one call, numbered from one
		after        func()                                                  // directly after the call, with the bytes of the caller held
		committed    func(t *testing.T)                                      // on a committed store, after the second call
		heights      []uint64                                                // of the lookups of the last call
		balances     [2]historyBudget                                        // before and after the last call, also when it does not return
		sourceErr    error
	}
	// publishCosts are the debits of the base lookup with the history check, the walk, the plan and the native update.
	publishCosts struct{ history, walk, plan, update historyBudget }
	// publishWant is a refusal with the balance and the lookups of the one call.
	publishWant struct {
		category string
		native   bool // a native call was made
		stage    mdbx.UpdateStage
		unusable bool
		converts bool
		tip      uint64 // of the active pair in a conversion
		cause    func(testing.TB, error)
		spent    historyBudget
		heights  []uint64
		calls    []string // of the source, context and clock, nil when they are not compared
	}
	// publishCase is one refused call and the next call on the same store: "commit" without the obstruction, "same" for the same refusal,
	// "renewed" for that of then with the same input after the end of the context and the source of the first call, or "native".
	publishCase struct {
		name         string
		stored       *historyStored
		world        func(*testing.T, *admissionWorld)
		item, change func(*ImageCompleteRequestV1)
		prepare      func(*testing.T, *publishAttempt)
		want         func(*testing.T, *publishAttempt) publishWant
		call         func(*publishAttempt, *testing.T) ImageCompleteOutcomeV1 // in place of publish
		seen         func(*testing.T)                                         // after the refusal, before the next call
		then         func(*testing.T, *publishAttempt) publishWant
		next         string
	}
)

var (
	publishLookup = historyHeaderCost()
	publishUnread = historyBudget{HeaderLookups: 1, Work: 1} // of a lookup that the source refused

	publishWalk34  = historyBudget{RangePages: 34, CursorPulls: 68, PageBytes: 791_340, HashBytes: 796_100, Comparisons: 76, Work: 144}
	publishHistory = historyBudget{PointReads: 4, HeaderLookups: 1, HashBytes: 6_477, Comparisons: 6, Work: 262_152}
	publishPruned  = publishCosts{
		publishHistory, publishWalk34,
		historyBudget{PointReads: 3_614, RangePages: 4, CursorPulls: 8, HeaderLookups: 8_652, PageBytes: 336, HashBytes: 1_291_033, Comparisons: 27_408, Work: 305_453},
		historyBudget{PointReads: 36_276, CursorPulls: 11_704, PageBytes: 4_272, HashBytes: 774_976, Comparisons: 36_276, Work: 47_980},
	}
	publishArchive = publishCosts{
		historyBudget{PointReads: 6_493, RangePages: 2_884, CursorPulls: 5_768, HeaderLookups: 722, BodyVisits: 721, PageBytes: 242_256, BodyBytes: 214_858, HashBytes: 1_256_699, Comparisons: 9_379, Work: 278_735},
		publishWalk34,
		historyBudget{PointReads: 9, HashBytes: 10_553, Comparisons: 10, Work: 262_185},
		historyBudget{PointReads: 17_530, CursorPulls: 11_704, PageBytes: 4_272, BodyBytes: 859_432, HashBytes: 10_772, Comparisons: 17_530, Work: 29_234},
	}
	publishNone = publishCosts{
		historyBudget{PointReads: 4, HeaderLookups: 1, HashBytes: 4_588, Comparisons: 6, Work: 262_152},
		publishWalk34,
		historyBudget{PointReads: 3_614, RangePages: 4, CursorPulls: 8, HeaderLookups: 8_652, PageBytes: 336, HashBytes: 1_288_204, Comparisons: 27_408, Work: 305_453},
		historyBudget{PointReads: 36_140, CursorPulls: 11_568, HashBytes: 773_478, Comparisons: 36_140, Work: 47_708},
	}
	publishOne = publishCosts{
		historyBudget{PointReads: 4, HeaderLookups: 1, HashBytes: 5_142, Comparisons: 6, Work: 262_152},
		publishWalk34,
		historyBudget{PointReads: 3_614, RangePages: 4, CursorPulls: 8, HeaderLookups: 8_652, PageBytes: 336, HashBytes: 1_289_070, Comparisons: 27_408, Work: 305_453},
		historyBudget{PointReads: 36_156, CursorPulls: 11_584, PageBytes: 712, HashBytes: 773_968, Comparisons: 36_156, Work: 47_740},
	}
	publishReplacement = publishCosts{
		publishHistory, publishWalk34,
		historyBudget{PointReads: 3_614, RangePages: 4, CursorPulls: 8, HeaderLookups: 8_652, PageBytes: 336, HashBytes: 1_290_564, Comparisons: 27_408, Work: 305_453},
		historyBudget{PointReads: 36_276, CursorPulls: 11_704, PageBytes: 4_272, HashBytes: 771_693, Comparisons: 36_276, Work: 47_980},
	}
)

func (c publishCosts) walked() historyBudget  { return historySum(c.history, c.walk) }
func (c publishCosts) planned() historyBudget { return historySum(c.walked(), c.plan) }
func (c publishCosts) whole() historyBudget   { return historySum(c.planned(), c.update) }

// publishCostsOf returns the literal debits for six entries at base height 720 with a carrier.
func publishCostsOf(w *historyTestWorld) publishCosts {
	if w.intent.Profile == mdbx.StorageProfileArchiveV1 {
		return publishArchive
	}
	return publishPruned
}

func publishProfile(stored *historyStored) string {
	if stored.world.intent.Profile == mdbx.StorageProfileArchiveV1 {
		return "archive"
	}
	return "pruned"
}

// unbuilt is the balance when the plan has read its last row and no descriptor is priced.
func (a *publishAttempt) unbuilt(shape completeShape) historyBudget {
	shape.constructor = historyBudget{}
	plan, _ := shape.planCost(a.completeRun)
	return historySum(publishCostsOf(a.w).walked(), plan)
}

func newPublishAttempt(w *admissionWorld, ceilings historyBudget) *publishAttempt {
	a := &publishAttempt{completeRun: &completeRun{historyRun: newHistoryRead(w.historyTestWorld, ceilings), bound: 1}, world: w}
	a.header = func(fact *ImageCompleteHeaderFactV1) {
		a.heights, a.sourceErr = append(a.heights, fact.Height), nil
		if a.source != nil {
			a.sourceErr = a.source(len(a.heights), fact)
		}
	}
	a.lookup = func() error { return a.sourceErr }
	return a
}

// request returns a complete request without its account.
func (a *publishAttempt) request(t *testing.T) *ImageCompleteRequestV1 {
	t.Helper()
	request := a.world.call(t, a.historyRun, nil, func(request *ImageCompleteRequestV1) {
		request.WalkLimits.MaxTotalPages, request.WalkLimits.MaxReadBytes = refusalWalkPages, refusalWalkBytes
		if a.item != nil {
			a.item(request)
		}
	}).request
	if a.change != nil {
		a.change(request)
	}
	return request
}

// call makes one call on account and starts the numbers of the callbacks and the lookups anew.
func (a *publishAttempt) call(account *mdbx.OperationAccount, request *ImageCompleteRequestV1) ImageCompleteOutcomeV1 {
	a.calls, a.heights, a.balances[0], request.Input.Account = nil, nil, a.alias.Spent(), account
	defer func() { a.balances[1] = a.alias.Spent() }()
	return PublishImageCompleteV1(a.historyRun, request)
}

// armed makes run under the fault that the test armed.
func (a *publishAttempt) armed(run func()) {
	arm := a.arm
	if a.arm = nil; arm != nil {
		arm(run)
		return
	}
	run()
}

// holding runs use on a new account that holds the bytes of the caller, under the fault that the test armed.
func (a *publishAttempt) holding(t *testing.T, use func(*mdbx.OperationAccount)) {
	t.Helper()
	held := func(account *mdbx.OperationAccount) error {
		return account.WithReservation(a.held(), func() error {
			run := func() error { use(account); return nil }
			if a.beside != nil {
				return a.beside(account, run)
			}
			return run()
		})
	}
	a.armed(func() {
		logicalMDBXAssert(t, a.world.owner.WithOperation(mdbx.LaneOperation, held) == nil, "operation of the call")
	})
}

func (a *publishAttempt) publish(t *testing.T) (out ImageCompleteOutcomeV1) {
	t.Helper()
	request := a.request(t)
	a.holding(t, func(account *mdbx.OperationAccount) {
		out = a.call(account, request)
		if a.after != nil {
			a.after()
		}
	})
	return out
}

func (a *publishAttempt) binding() imageCompleteOutcomeBinding {
	return outcomeBindingForWorld(a.world.historyTestWorld, uint64(9), admissionOwner, admissionScope, 7)
}

// restore removes the obstruction of the last call.
func (a *publishAttempt) restore() {
	a.heal()
	a.hook, a.source, a.item, a.change, a.beside, a.after = nil, nil, nil, nil, nil, nil
}

// refuses makes one call that must end with want.
func (a *publishAttempt) refuses(t *testing.T, want publishWant) ImageCompleteOutcomeV1 {
	t.Helper()
	out := a.publish(t)
	a.assertRefused(t, out, want)
	return out
}

// assertSpent compares the debits and the lookups of the last call.
func (a *publishAttempt) assertSpent(t *testing.T, spent historyBudget, heights []uint64) {
	t.Helper()
	logicalMDBXAssert(t, a.balances[1] == historySum(a.balances[0], spent), "spent %+v after %+v, want %+v more", a.balances[1], a.balances[0], spent)
	logicalMDBXAssert(t, slices.Equal(a.heights, heights), "%d lookups end with %v, want %d", len(a.heights), a.heights[max(0, len(a.heights)-4):], len(heights))
}

// assertRefused checks the category, then the whole outcome with the identity of its errors, then the balance, the lookups and the callbacks.
func (a *publishAttempt) assertRefused(t *testing.T, out ImageCompleteOutcomeV1, want publishWant) {
	t.Helper()
	logicalMDBXAssert(t, allImageChecks(out.Category == want.category, out.LogicalTruth == testOutcomeTruthOld), "result = %q %q with %v, want %q", out.Category, out.LogicalTruth, out.PrimaryCause, want.category)
	expect := outcomeBuildExpect(a.binding(), 0, 0, want.category, !want.unusable)
	expect.hasRawTruth, expect.index, expect.checkNative, expect.checkPrimary = false, 0, outcomeExpectNilErr, want.cause
	if want.native {
		stage := want.stage
		if stage == 0 {
			stage = mdbx.UpdateStagePrewrite
		}
		expect = outcomeBuildExpect(a.binding(), mdbx.CommitTruthOld, stage, want.category, !want.unusable)
		expect.checkNative, expect.checkPrimary = outcomeExpectSameErr(out.PrimaryCause), want.cause
	}
	if want.converts {
		envelope, err := mdbx.DecodeTreeAuthorityV1(a.world.authority)
		logicalMDBXAssert(t, err == nil, "decode authority: %v", err)
		expect.conversion = &imageCompleteConversion{envelope: envelope, activeTip: want.tip, noInvalidityHandoffPending: true}
	}
	assertImageCompleteOutcome(t, out, expect)
	a.assertSpent(t, want.spent, want.heights)
	logicalMDBXAssert(t, want.calls == nil || slices.Equal(a.calls, want.calls), "callbacks = %v, want %v", a.calls, want.calls)
}

// assertAccepted requires the outcome of a clean commit with the debits spent and the lookups of four passes.
func (a *publishAttempt) assertAccepted(t *testing.T, out ImageCompleteOutcomeV1, spent historyBudget) {
	t.Helper()
	logicalMDBXAssert(t, allImageChecks(out.Category == "", out.PairAcknowledged, out.CursorUsable), "commit = %q with %v, acknowledged %t, cursor usable %t", out.Category, out.PrimaryCause, out.PairAcknowledged, out.CursorUsable)
	assertImageCompleteOutcome(t, out, outcomeExpect{
		binding: a.binding(), hasRawTruth: true, rawTruth: mdbx.CommitTruthNew, stage: mdbx.UpdateStageCommitMayHaveCrossed, index: -1,
		publicResult: testOutcomeRecoveryArtifact, logicalTruth: testOutcomeTruthOld,
		storeUsable: true, pairAck: true, cursorRec: true, cursorUsable: true,
		checkNative: outcomeExpectNilErr, checkPrimary: outcomeExpectNilErr, checkReadback: outcomeExpectNilErr, checkCleanup: outcomeExpectNilErr,
	})
	a.assertSpent(t, spent, publishHeights(a.w, publishPasses(a.w, 4)...))
}

// commits makes one call that must commit with the debits spent, then settles.
func (a *publishAttempt) commits(t *testing.T, old completeOld, spent historyBudget) {
	t.Helper()
	out := a.publish(t)
	a.assertAccepted(t, out, spent)
	a.settle(t, out, old)
}

// settle makes a second call for the same target, which must find the pair complete, and then reads the stored cursor and the committed rows. It funds the
// grant for that call and takes the publication back from the store.
func (a *publishAttempt) settle(t *testing.T, out ImageCompleteOutcomeV1, old completeOld) {
	t.Helper()
	a.restore()
	a.leave(historyUniformBudget(1 << 28))
	stored := uint64(len(a.fx.compCPBytes))
	a.refuses(t, publishWant{
		category: testOutcomeStalePlan, native: true, heights: []uint64{a.w.path.baseHeight},
		cause: publishLaw(historyLawError(ImageCompleteFailureAlreadyCompleteV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldProgressStatusV1, nil)),
		spent: historySum(publishLookup, historyPoints(4), historyBudget{HashBytes: 242 * (stored / 34), Comparisons: 1, Work: 1}),
	})
	tree, err := mdbx.DecodeTreeAuthorityV1(rtImageRow(t, &btWorld{s: a.w.store}, []byte{2}))
	logicalMDBXAssert(t, err == nil, "decode the stored authority: %v", err)
	checkpoint, err := DecodeImageCheckpointV1(tree.Progress.Payload)
	logicalMDBXAssert(t, allImageChecks(err == nil, checkpoint.TailCursor != nil), "stored checkpoint: %v %+v", err, checkpoint)
	logicalMDBXAssert(t, *checkpoint.TailCursor == out.CurrentCursor, "stored cursor = %+v, want %+v", *checkpoint.TailCursor, out.CurrentCursor)
	intent := checkpoint.OriginalSourceIntent
	logicalMDBXAssert(t, allImageChecks((tree.SourceIntent == nil) == a.w.intent.Replacement, intent == a.w.intent), "carrier %+v or original %+v", tree.SourceIntent, intent)
	if a.committed != nil {
		a.committed(t)
	}
	assertOutcomeCommittedRows(t, a.w, a.completeRun, old)
	assertCompleteDecodedOutputs(t, a.w, a.completeRun)
}

func publishLaw(want historyLaw) func(testing.TB, error) {
	return func(t testing.TB, err error) {
		t.Helper()
		law, direct := any(err).(*historyLaw)
		logicalMDBXAssert(t, direct && *law == want, "first cause = %v, want %+v", err, want)
	}
}

// publishAtDone runs change at the numbered Done of ctx. The poll of the admission calls the first, the base lookup two, the history check the fourth and
// the plan the fifth.
func publishAtDone(number int, change func(*publishAttempt)) func(*testing.T, *publishAttempt) {
	return func(_ *testing.T, a *publishAttempt) {
		seen := 0
		a.hook = func(site string) {
			if site == "done" {
				if seen++; seen == number {
					change(a)
				}
			}
		}
	}
}

// publishEnds ends the context in the numbered lookup.
func publishEnds(number int) func(*testing.T, *publishAttempt) {
	return func(_ *testing.T, a *publishAttempt) {
		a.source = func(lookup int, _ *ImageCompleteHeaderFactV1) error {
			if lookup == number {
				a.end(context.Canceled)
			}
			return nil
		}
	}
}

// publishCanceled is the refusal of a native call whose context ended.
func publishCanceled(spent historyBudget, heights ...uint64) publishWant {
	return publishWant{category: testOutcomeLocalCanceled, native: true, cause: admissionRefusal(imageHistoryCanceled, context.Canceled), spent: spent, heights: heights}
}

// publishDisproved is the refusal of a target that the path disproves with its three lookups, after the debits spent and the lookups of heights.
func publishDisproved(spent historyBudget, heights ...uint64) publishWant {
	return publishWant{
		category: testOutcomeStoreIntegrity, native: true, cause: outcomeExpectSameErr(errImageCompleteTargetWrong),
		spent: historySum(spent, publishLookup, publishLookup, publishLookup), heights: append(heights, 100, 15_839, 15_840),
	}
}

// publishHeights lists the lookups up to the end of the plan and those that follow it.
func publishHeights(w *historyTestWorld, more ...uint64) []uint64 {
	heights, runs := []uint64{720}, 2
	if w.intent.Profile == mdbx.StorageProfileArchiveV1 {
		runs = 1
	}
	for range runs {
		for height := range uint64(721) {
			heights = append(heights, height)
		}
	}
	return append(heights, more...)
}

// publishPasses lists the lookups of whole passes of the descriptor: the heights in order, then in the unsigned order of their hashes. ARCHIVE has none.
func publishPasses(w *historyTestWorld, passes int) (heights []uint64) {
	if w.intent.Profile == mdbx.StorageProfileArchiveV1 {
		return nil
	}
	var ascending []uint64
	for height := range uint64(721) {
		ascending = append(ascending, height)
	}
	hashed := slices.Clone(ascending)
	slices.SortFunc(hashed, func(a, b uint64) int { return bytes.Compare(w.facts[a].Hash[:], w.facts[b].Hash[:]) })
	for range passes {
		heights = append(append(heights, ascending...), hashed...)
	}
	return heights
}

func (tc *publishCase) check(t *testing.T) {
	t.Helper()
	w := refusalWorld(t, tc.stored)
	if tc.world != nil {
		tc.world(t, w)
	}
	a := newPublishAttempt(w, historyUniformBudget(1<<30))
	a.item, a.change = tc.item, tc.change
	var old completeOld
	if tc.next == "commit" {
		old = a.begin(t)
	}
	before, want := w.image(t), tc.want(t, a)
	if tc.prepare != nil {
		tc.prepare(t, a)
	}
	call := (*publishAttempt).publish
	if tc.call != nil {
		call = tc.call
	}
	out := call(a, t)
	a.assertRefused(t, out, want)
	if tc.seen != nil {
		tc.seen(t)
	}
	tc.follow(t, a, old, out, want)
	if tc.next != "commit" {
		logicalMDBXAssert(t, w.image(t) == before, "the refusal changed the stored bytes")
	}
}

// follow makes the next call after the refusal out of want.
func (tc *publishCase) follow(t *testing.T, a *publishAttempt, old completeOld, out ImageCompleteOutcomeV1, want publishWant) {
	t.Helper()
	switch tc.next {
	case "commit":
		a.restore()
		a.commits(t, old, publishCostsOf(a.w).whole())
	case "same":
		a.refuses(t, want)
	case "renewed":
		a.heal()
		a.source = nil
		out = a.refuses(t, tc.then(t, a))
		if tc.seen != nil {
			tc.seen(t)
		}
		fallthrough
	case "native":
		a.hook = nil
		assertOutcomeNextNativeCall(t, a.w, a.binding(), out)
	default:
		t.Fatalf("no next call for %s", tc.name)
	}
}

func checkPublishCases(t *testing.T, cases []publishCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.check(t) })
	}
}

// publishWants returns the same refusal for each world.
func publishWants(want publishWant) func(*testing.T, *publishAttempt) publishWant {
	return func(*testing.T, *publishAttempt) publishWant { return want }
}

// newPublishReaders493 is the world of one entry in a store that was created and opened with 493 readers.
func newPublishReaders493(t *testing.T, tag byte) *historyTestWorld {
	t.Helper()
	w := completeBase720One.world(t, tag)
	logicalMDBXAssert(t, w.store.Close() == nil, "close the store with 492 readers")
	w.dir, w.cfg.MaxReaders = filepath.Join(t.TempDir(), "image-tree"), 493
	var err error
	w.store, err = mdbx.CreateTreeV1(w.dir, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "create store: %v", err)
	t.Cleanup(func() { _ = w.store.Close() })
	w.importEntries(t, historyWorldSpec{count: 1, profile: mdbx.StorageProfilePrunedV1})
	return w
}

// assertPublishForeign compares the committed rows with the consistent set of another release, whole and beside the authority of the original.
func (a *publishAttempt) assertPublishForeign(t *testing.T) {
	t.Helper()
	w := *a.w
	w.intent.Context.ReleasePinDigest = testHashByte(0x56)
	w.checkpoint.OriginalSourceIntent = w.intent
	tree, err := mdbx.DecodeTreeAuthorityV1(a.world.authority)
	logicalMDBXAssert(t, err == nil, "decode authority: %v", err)
	foreign := newCompleteRun(&w, 1)
	foreign.oracle(t, logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(tree, w.checkpoint, true)))
	foreign.want = foreign.records(t)
	var whole, beside string
	readCompleteRows(t, a.w, func(get func(int, []byte) ([]byte, bool), _ *mdbx.Reader) {
		whole = outcomeRowMismatch(foreign, get)
		foreign.fx.wantAuth = a.fx.wantAuth
		beside = outcomeRowMismatch(foreign, get)
	})
	logicalMDBXAssert(t, allImageChecks(whole == "authority", beside == "offer 4 rank 0"), "first differences of the other release = %q and %q", whole, beside)
}

// TestPublishImageCompleteCommits commits clean pairs on reopened stores, compares the stored rows in both directions and calls again for the same target.
func TestPublishImageCompleteCommits(t *testing.T) {
	for i, tc := range []struct {
		name  string
		shape completeShape
		world func(*testing.T, byte) *historyTestWorld
		costs publishCosts
	}{
		{"no_entries", completeBase720None, completeBase720None.world, publishNone},
		{"one_entry_with_493_readers", completeBase720One, newPublishReaders493, publishOne},
		{"six_entries", completeBase720, completeBase720.world, publishPruned},
		{"archive", completeArchive, completeArchive.world, publishArchive},
		{"drained_pair", completeDrained, completeDrained.world, publishPruned},
		{"economy", completeEconomy, completeEconomy.world, publishReplacement},
		{"retained_old", completeRetainedOld, completeRetainedOld.world, publishReplacement},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newPublishAttempt(refusalWorld(t, refusalStore(t, tc.world(t, 0x20+byte(i)))), historyUniformBudget(1<<30))
			old := a.begin(t)
			logicalMDBXAssert(t, allImageChecks(len(a.fx.wantAuth) == tc.shape.authority, len(a.fx.wantEv) == tc.shape.evidence), "authority %d, evidence %d", len(a.fx.wantAuth), len(a.fx.wantEv))
			pair, destination := [2]uint64{3, 4}, a.w.checkpoint.Destination
			if tc.shape.drained {
				pair = [2]uint64{5, 6}
			}
			logicalMDBXAssert(t, allImageChecks([2]uint64{destination.TargetCurrentID, destination.TargetLagID} == pair, a.w.intent.ReplacementMode == tc.shape.mode), "pair %+v, mode %d", destination, a.w.intent.ReplacementMode)
			if a.world.archive {
				logicalMDBXAssert(t, *a.w.checkpoint.ArchiveBodyCount == 721, "committed bodies = %d", *a.w.checkpoint.ArchiveBodyCount)
				a.committed = a.assertPublishForeign
			} else {
				logicalMDBXAssert(t, allImageChecks(old.rows[4] == 0, old.rows[5] == 0), "bodies and undo rows = %v", old.rows)
			}
			a.commits(t, old, tc.costs.whole())
		})
	}
}

// TestPublishImageCompleteRefuses covers refusals of the request, the durable outer record, a missing and an ended account, a call beside a running update,
// the base, unfinished progress, the target and the limits, and a call without a request.
func TestPublishImageCompleteRefuses(t *testing.T) {
	pruned, archives := refusalStore(t, newHistoryWorld(t, 0x30, 6, mdbx.StorageProfilePrunedV1, false)), newHistoryArchives(t, 0x31, false, 720, 721)
	economy := refusalStore(t, completeEconomy.world(t, 0x32))
	entered := refusalStore(t, newHistorySpecWorld(t, 0x33, historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1, entryOnly: true}))
	t.Run("request", func(t *testing.T) { checkPublishCases(t, publishRequestCases(pruned, economy)) })
	t.Run("outer_record", func(t *testing.T) { checkPublishCases(t, publishOuterCases(t, economy)) })
	checkPublishCases(t, publishAccountCases(pruned))
	t.Run("no_request", func(t *testing.T) {
		want := outcomeBuildExpect(imageCompleteOutcomeBinding{}, 0, 0, testOutcomeLocalInvariant, false)
		want.hasRawTruth, want.index, want.checkNative, want.checkPrimary = false, 0, outcomeExpectNilErr, admissionRefusal(imageHistoryInvalidInput, nil)
		assertImageCompleteOutcome(t, PublishImageCompleteV1(context.Background(), nil), want)
	})
	t.Run("base", func(t *testing.T) { checkPublishCases(t, publishBaseCases(pruned, archives[721])) })
	t.Run("progress", func(t *testing.T) { checkPublishCases(t, publishProgressCases(pruned, entered, archives[720])) })
	t.Run("target", func(t *testing.T) { checkPublishCases(t, publishTargetCases(pruned, archives[721])) })
	t.Run("limits", func(t *testing.T) { checkPublishCases(t, publishLimitCases(pruned, archives[721])) })
}

func publishRequestCases(pruned, economy *historyStored) []publishCase {
	failed := admissionIOError()
	return []publishCase{
		{
			name: "no_handoff_statement", stored: pruned, next: "commit", change: func(q *ImageCompleteRequestV1) { q.NoInvalidityHandoffPending = false },
			want: publishWants(publishWant{category: testOutcomeLocalInvariant, cause: admissionRefusal(imageHistoryInvalidInput, nil), calls: []string{}}),
		},
		{
			name: "one_physical_byte_short", stored: pruned, next: "commit", change: func(q *ImageCompleteRequestV1) { q.Room.Proof.Physical.Available-- },
			want: publishWants(publishWant{category: testOutcomeStorageCapacity, cause: admissionRefusal(imageHistoryCapacity, nil), calls: admissionPolled}),
		},
		{
			name: "lawful_change", stored: pruned, next: "same", change: func(q *ImageCompleteRequestV1) { q.Current, q.Overtaken = false, true },
			want: publishWants(publishWant{category: testOutcomeStalePlan, cause: outcomeExpectSameErr(errImageCompleteOvertaken), calls: admissionRead}),
		},
		{
			name: "absent_outer_record", stored: economy, next: "native", change: func(q *ImageCompleteRequestV1) { q.Outer = &ImageCompleteOuterRecordV1{Absent: true} },
			want: publishWants(publishWant{category: testOutcomeStoreIntegrity, cause: outcomeExpectSameErr(errImageCompleteOuterAbsent), calls: admissionRead}),
		},
		{
			name: "unread_outer_record", stored: economy, next: "same",
			change: func(q *ImageCompleteRequestV1) {
				q.Outer = &ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStorageIO, Cause: failed}
			},
			want: publishWants(publishWant{category: testOutcomeStorageIO, cause: outcomeExpectSameErr(failed), calls: admissionRead}),
		},
	}
}

// publishQualified is the balance of a refusal by the first judgement of the stored authority.
func publishQualified(w *historyTestWorld) historyBudget {
	return historySum(publishLookup, historySum(w.openingCosts()[:2]...))
}

func publishOuterCases(t *testing.T, economy *historyStored) (cases []publishCase) {
	t.Helper()
	for _, row := range []struct {
		name   string
		change func(*ImageSourceIntentV1)
	}{
		{"release", func(intent *ImageSourceIntentV1) { intent.Context.ReleasePinDigest = testHashByte(0x99) }},
		{"database", func(intent *ImageSourceIntentV1) { intent.DatabaseID = testHashByte(0x99) }},
	} {
		cause := historyOuterCause(t, refusalWorld(t, economy).historyTestWorld, row.change)
		cases = append(cases, publishCase{
			name: "other_" + row.name, stored: economy, next: "native",
			change: func(q *ImageCompleteRequestV1) {
				intent := economy.world.intent
				row.change(&intent)
				q.Outer.Raw = logicalMDBXMust(intent.Encode())
			},
			want: func(_ *testing.T, a *publishAttempt) publishWant {
				law := historyLawError(ImageCompleteFailureContradictionV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, cause)
				return publishWant{category: testOutcomeStoreIntegrity, native: true, cause: publishLaw(law), spent: publishQualified(a.w), heights: []uint64{720}}
			},
		})
	}
	return cases
}

// publishAccountCases calls without an account, on a lane account after its operation has returned, and inside the planner of another update of the same store.
func publishAccountCases(stored *historyStored) []publishCase {
	var ended *mdbx.OperationAccount
	return []publishCase{
		{
			name: "no_account", stored: stored, next: "commit",
			want: publishWants(publishWant{category: testOutcomeLocalInvariant, cause: admissionRefusal(imageHistoryInvalidInput, nil), calls: []string{}}),
			call: func(a *publishAttempt, t *testing.T) (out ImageCompleteOutcomeV1) {
				request := a.request(t)
				a.armed(func() { out = a.call(nil, request) })
				return out
			},
		},
		{
			name: "ended_account", stored: stored, next: "native",
			want: func(t *testing.T, a *publishAttempt) publishWant {
				t.Helper()
				err := a.w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error { ended = account; return nil })
				logicalMDBXAssert(t, err == nil, "operation: %v", err)
				cause := ended.WithGrowingReservationV1(func(func(uint64) error) error { return nil })
				logicalMDBXAssert(t, cause != nil, "the ended account opened a scope")
				return publishWant{category: testOutcomeLocalInvariant, cause: outcomeExpectSameErr(cause), calls: admissionPolled}
			},
			call: func(a *publishAttempt, t *testing.T) (out ImageCompleteOutcomeV1) {
				request := a.request(t)
				a.armed(func() { out = a.call(ended, request) })
				return out
			},
		},
		{
			name: "running_update", stored: stored, next: "commit",
			want: publishWants(publishWant{category: testOutcomeStorageConcur, native: true, cause: outcomeExpectEngine(mdbx.EngineConcurrency, "update", -30778), calls: admissionPolled}),
			call: func(a *publishAttempt, t *testing.T) (out ImageCompleteOutcomeV1) {
				request := a.request(t)
				a.armed(func() { a.world.busy(t, func(account *mdbx.OperationAccount) { out = a.call(account, request) }) })
				return out
			},
		},
	}
}

// publishBaseCases gives the base height a header of another branch, a path whose base hash has one other bit, or an expected base above the target of the
// path, which is refused before the lookup.
func publishBaseCases(pruned, archive *historyStored) (cases []publishCase) {
	want := publishWants(publishWant{category: testOutcomeLocalInvariant, native: true, cause: outcomeExpectSameErr(errImageCompleteTargetLocal), spent: publishLookup, heights: []uint64{720}})
	for _, stored := range []*historyStored{pruned, archive} {
		name := publishProfile(stored)
		cases = append(cases, publishCase{
			name: name + "_header_of_another_branch", stored: stored, next: "native", want: want,
			prepare: func(t *testing.T, a *publishAttempt) {
				a.source = func(_ int, fact *ImageCompleteHeaderFactV1) error { completeRenonce(t, fact, true); return nil }
			},
		}, publishCase{
			name: name + "_other_base_hash", stored: stored, next: "native", want: want, change: func(q *ImageCompleteRequestV1) { q.Path.Base.BlockHash[0] ^= 1 },
		})
	}
	return append(cases, publishCase{
		name: "expected_base_above_the_target", stored: pruned, next: "native", item: func(q *ImageCompleteRequestV1) { q.Input.ExpectedOriginal.Intent.Base.Height = 15_841 },
		want: publishWants(publishWant{category: testOutcomeLocalInvariant, native: true, cause: outcomeExpectSameErr(errImageCompleteTargetLocal)}),
	})
}

func publishProgressCases(pruned, entered, short *historyStored) []publishCase {
	law := func(category string, law historyLaw, more ...historyBudget) func(*testing.T, *publishAttempt) publishWant {
		return func(_ *testing.T, a *publishAttempt) publishWant {
			spent := historySum(publishQualified(a.w), historySum(more...))
			return publishWant{category: category, native: true, cause: publishLaw(law), spent: spent, heights: []uint64{720}}
		}
	}
	return []publishCase{
		{
			name: "unfinished_entry", stored: entered, next: "same", item: admissionUnfinished,
			want: law(testOutcomeRecoveryArtifact, historyLawError(ImageCompleteFailureUnfinishedEntryV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldTerminalV1, nil)),
		},
		{
			name: "unfinished_history", stored: short, next: "same",
			want: func(_ *testing.T, a *publishAttempt) publishWant {
				spent, _ := a.coverageCost()
				return publishWant{category: testOutcomeRecoveryArtifact, native: true, cause: publishLaw(historyShortPrefix()), spent: historySum(publishLookup, spent), heights: publishHeights(a.w)[:721]}
			},
		},
		{
			name: "terminal_record_beside_unfinished_entry", stored: pruned, next: "same", item: admissionUnfinished,
			want: law(testOutcomeStalePlan, historySummaryConflict(ImageCompleteFieldEntryCountV1), historyBudget{HashBytes: 19, Work: 262_144}),
		},
		{
			name: "expected_original_of_another_release", stored: pruned, next: "native",
			item: func(q *ImageCompleteRequestV1) { q.Input.ExpectedOriginal.Intent.Context.ReleasePinDigest[0] ^= 1 },
			want: law(testOutcomeLocalInvariant, historyLawError(ImageCompleteFailureContradictionV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldReleasePinDigestV1, nil)),
		},
	}
}

// publishRewrite changes the original of an ordinary installation in the stored authority, and in the requests made for it, by one pair update.
func publishRewrite(change func(*ImageSourceIntentV1)) func(*testing.T, *admissionWorld) {
	return func(t *testing.T, w *admissionWorld) {
		t.Helper()
		change(&w.intent)
		w.checkpoint.OriginalSourceIntent = w.intent
		tree := rtEnvelope(t, &btWorld{s: w.store})
		tree.Authority.Replay.Target = w.intent.Target
		w.authority = logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(tree, w.checkpoint, true))
		authority := btMutation(0, []byte{2}, w.authority)
		authority.BeforePresent = true
		(&btWorld{s: w.store, owner: w.owner}).pair(t, authority)
	}
}

func publishHigherTarget(intent *ImageSourceIntentV1) {
	intent.Target.TipHeight, intent.Target.CumulativeChainwork = 15_841, imageCompleteWork40FromUint64(15_842)
}

// publishTruePath gives a request the path of the world where the original was rewritten.
func publishTruePath(stored *historyStored) func(*ImageCompleteRequestV1) {
	intent := stored.world.intent
	return func(q *ImageCompleteRequestV1) { q.Path.Context, q.Path.Target = intent.Context, intent.Target }
}

// publishLowerBase gives the path the header below the base of the original as its base. Both headers commit the same root.
func publishLowerBase(stored *historyStored) func(*ImageCompleteRequestV1) {
	below := stored.world.facts[719]
	return func(q *ImageCompleteRequestV1) {
		q.Path.Base.Height, q.Path.Base.BlockHash, q.Path.BaseHeader = 719, below.Hash, below.RawHeader
	}
}

// publishTargetCases changes the stored and the expected original alike and leaves the path, or changes the base of the path alone. One comparison ends
// with the context in its first lookup, and the next call finds the same wrong target.
func publishTargetCases(pruned, archive *historyStored) (cases []publishCase) {
	compared := []uint64{100, 15_839, 15_840}
	for _, stored := range []*historyStored{pruned, archive} {
		name := publishProfile(stored)
		for _, row := range []struct {
			name, category string
			change         func(*ImageSourceIntentV1)
			cause          error
			heights        []uint64
		}{
			{"height", testOutcomeStoreIntegrity, publishHigherTarget, errImageCompleteTargetWrong, compared},
			{"work", testOutcomeStoreIntegrity, func(intent *ImageSourceIntentV1) {
				intent.Target.CumulativeChainwork = imageCompleteWork40FromUint64(21_602)
			}, errImageCompleteTargetWrong, compared},
			{"release", testOutcomeLocalInvariant, func(intent *ImageSourceIntentV1) { intent.Context.ReleasePinDigest = testHashByte(0x56) }, errImageCompleteTargetLocal, nil},
		} {
			cases = append(cases, publishCase{
				name: name + "_" + row.name, stored: stored, next: "native", world: publishRewrite(row.change), item: publishTruePath(stored),
				want: func(_ *testing.T, a *publishAttempt) publishWant {
					spent := publishCostsOf(a.w).whole()
					for range row.heights {
						spent = historySum(spent, publishLookup)
					}
					return publishWant{category: row.category, native: true, cause: outcomeExpectSameErr(row.cause), spent: spent, heights: publishHeights(a.w, row.heights...)}
				},
			})
		}
		cases = append(cases, publishCase{
			name: name + "_lower_base_of_the_path", stored: stored, next: "native", item: publishLowerBase(stored),
			want: func(_ *testing.T, a *publishAttempt) publishWant {
				spent, heights := historySum(publishCostsOf(a.w).whole(), publishLookup, publishLookup, publishLookup), publishHeights(a.w, compared...)
				heights[0] = 719
				return publishWant{category: testOutcomeLocalInvariant, native: true, cause: outcomeExpectSameErr(errImageCompleteTargetLocal), spent: spent, heights: heights}
			},
		})
	}
	return append(cases, publishCase{
		name: "canceled_in_the_comparison", stored: pruned, next: "renewed", world: publishRewrite(publishHigherTarget), item: publishTruePath(pruned), prepare: publishEnds(1_444),
		want: func(_ *testing.T, a *publishAttempt) publishWant {
			return publishCanceled(historySum(publishPruned.whole(), publishUnread), publishHeights(a.w, 100)...)
		},
		then: func(_ *testing.T, a *publishAttempt) publishWant {
			return publishDisproved(publishPruned.whole(), publishHeights(a.w)...)
		},
	})
}

func publishLimitCases(pruned, archive *historyStored) (cases []publishCase) {
	for _, row := range []struct {
		stored *historyStored
		bound  uint64
		shape  completeShape
	}{{pruned, 1_447, completeBase720}, {archive, 5, completeArchive}} {
		cases = append(cases, publishCase{
			name: publishProfile(row.stored) + "_record_bound", stored: row.stored, next: "commit", change: func(q *ImageCompleteRequestV1) { q.RecordBound = row.bound },
			want: func(_ *testing.T, a *publishAttempt) publishWant {
				return publishWant{category: testOutcomeStorageCapacity, native: true, cause: admissionRefusal(imageHistoryCapacity, nil), spent: a.unbuilt(row.shape), heights: publishHeights(a.w)[:722]}
			},
		})
	}
	end := func(a *publishAttempt) { a.end(context.Canceled) }
	return append(cases,
		publishCase{name: "canceled_after_the_admission", stored: pruned, next: "commit", prepare: publishAtDone(2, end), want: publishWants(publishCanceled(historyBudget{}))},
		publishCase{name: "canceled_after_the_walk", stored: pruned, next: "commit", prepare: publishAtDone(5, end), want: publishWants(publishCanceled(publishPruned.walked(), 720))},
	)
}
