//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	refusalWalkPages uint64 = 34 // of the walk over six entries of both roles with one row per page
	refusalWalkBytes uint64 = 791_340
)

type (
	// refusalAttempt is one UpdateImageV1 on world whose planner admits a request, binds the base, makes the merged calls in their order and decides
	// their first refusal.
	refusalAttempt struct {
		*completeRun
		world   *admissionWorld
		request func(*ImageCompleteRequestV1)
		found   func() // runs between the refusal and its decision
		refusal *imageCompleteRefusal
		spent   historyBudget // before the decision
	}
	// refusalWant is the required outcome of one attempt. An empty category requires that no merged call refused.
	refusalWant struct {
		category string
		converts bool
		envelope func(*mdbx.TreeAuthorityV1) // edits the stored envelope into that of the request
		tip      uint64
		cause    func(testing.TB, error) // nil for the identical error of the refusing call
		spent    historyBudget           // by the decision
		unusable bool                    // the store takes no further native operation
		recorded bool                    // the native error holds the refused read behind another first cause
	}
	// refusalCase damages a copy of stored or changes one attempt on it. then is the outcome of the next attempt without that change.
	refusalCase struct {
		name     string
		stored   *historyStored
		damage   func(*testing.T, *admissionWorld)
		request  func(*ImageCompleteRequestV1)
		prepare  func(*testing.T, *refusalAttempt)
		evidence func(*testing.T, *refusalAttempt)
		want     refusalWant
		then     *refusalWant
	}
)

var (
	refusalAccepted = &refusalWant{}
	refusalUnended  = &refusalWant{category: testOutcomeRecoveryArtifact}
)

// refusalStore keeps w with the bytes of its stored authority.
func refusalStore(t *testing.T, w *historyTestWorld) *historyStored {
	t.Helper()
	w.authority = rtImageRow(t, &btWorld{s: w.store}, []byte{2})
	return w.keep(t)
}

func refusalWorld(t *testing.T, stored *historyStored) *admissionWorld {
	t.Helper()
	return &admissionWorld{historyTestWorld: stored.open(t), archive: stored.world.intent.Profile == mdbx.StorageProfileArchiveV1}
}

func newRefusalAttempt(w *admissionWorld) *refusalAttempt {
	return &refusalAttempt{completeRun: newCompleteRun(w.historyTestWorld, 1), world: w}
}

// refused makes the history check, the walk and the plan until one of them refuses and keeps its evidence. No descriptor of the plan is published.
func (a *refusalAttempt) refused(t *testing.T, reader *mdbx.Reader, account *mdbx.OperationAccount) bool {
	t.Helper()
	r, request, in := a.refusal, &a.refusal.admission.request, a.refusal.input
	var receipt ImageCompleteHistoryCoverageV1
	if receipt, r.failure, r.err = in.CheckHistoryMDBX(a.historyRun); r.err != nil {
		return true
	}
	destination, summary, duties := in.ExpectedOriginal.Destination, in.TerminalSummary, request.Retention.Duties
	walk := ImageSeedWalkConfigV1{
		CurrentGeneration: destination.TargetCurrentID, LagGeneration: destination.TargetLagID, Limits: request.WalkLimits,
		Expected: ImageSeedExpectedV1{UTXORoot: in.ExpectedOriginal.Intent.Base.UTXORoot, EntryCount: summary.EntryCount, LogicalBytes: summary.LogicalBytes},
	}
	out := WalkImageSeedsMDBX(a.historyRun, reader, account, &walk)
	if !out.Accepted {
		r.walk, r.err = &out, out.Err
		return true
	}
	view, err := NewImageCompleteOwnershipViewV1(reader, in.DatabaseID, in.Attempt, destination, duties.Headers, duties.Evidence)
	logicalMDBXAssert(t, err == nil, "ownership view: %v", err)
	_, r.failure, r.err = PlanImageCompleteMDBX(a.historyRun, &ImageCompletePlanRequestV1{
		Input: in, Receipt: receipt, WalkRequest: walk, WalkOutcome: out, Ownership: view, RecordBound: request.RecordBound,
		Grow: func(uint64) error { return nil },
	})
	return r.err != nil
}

// planner admits the request, binds the base once and decides the first refusal. Without one it ends the update with the error of the test.
func (a *refusalAttempt) planner(t *testing.T) outcomePlanner {
	return func(reader *mdbx.Reader, account *mdbx.OperationAccount, view *imageCompleteSourceView) (decision imageCompleteDecision) {
		call := a.world.call(t, a.historyRun, account, func(request *ImageCompleteRequestV1) {
			request.WalkLimits.MaxTotalPages, request.WalkLimits.MaxReadBytes = refusalWalkPages, refusalWalkBytes
			if a.request != nil {
				a.request(request)
			}
		})
		admission, refused := admitImageComplete(a.historyRun, call.request)
		logicalMDBXAssert(t, refused == nil, "the request was refused: %+v", refused)
		in, path := admission.request.Input, admission.request.Path
		in.Reader, in.OuterIntent, in.Source = reader, admission.outer, view
		record := targetRecordFromIntent(ImageSourceIntentV1{Context: path.Context, Base: path.Base, Target: path.Target})
		target, bound := bindImageCompleteTargetBase(a.historyRun, imageCompleteTargetPath{record: record, baseHeader: path.BaseHeader},
			in.ExpectedOriginal.Intent.Base.Height, view, admission.binding.startIncarnation, in.Grant)
		logicalMDBXAssert(t, bound.verdict == imageCompleteTargetMatch, "base of the path: %+v", bound)
		a.refusal = &imageCompleteRefusal{admission: admission, input: &in, target: target, view: view}
		decide := func() error {
			defer func() { // the store raises a panic again without its stack
				if value := recover(); value != nil {
					t.Fatalf("the decision panicked: %v\n%s", value, debug.Stack())
				}
			}()
			decision = a.refusal.decide(a.historyRun)
			return nil
		}
		err := account.WithReservation(ImageSeedWalkResultBytesV1, func() error {
			if !a.refused(t, reader, account) {
				decision.cause = errHistoryStop
				return nil
			}
			if a.found != nil {
				a.found()
			}
			a.spent = a.alias.Spent()
			if a.beside != nil {
				return a.beside(account, decide)
			}
			return decide()
		})
		logicalMDBXAssert(t, err == nil, "reservation of the walk outcome: %v", err)
		return decision
	}
}

// run makes the attempt and checks its outcome, the balance of the decision, the next native call and the stored bytes.
func (a *refusalAttempt) run(t *testing.T, want refusalWant) ImageCompleteOutcomeV1 {
	t.Helper()
	w := a.world.historyTestWorld
	before, binding := w.image(t), outcomeBindingForWorld(w, uint64(9), admissionOwner, admissionScope, 7)
	out, _ := runImageCompleteOutcome(t, a.completeRun, binding, nil, a.planner(t))
	expect := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, want.category, !want.unusable)
	expect.checkPrimary = want.cause
	if want.category == "" {
		expect.checkPrimary = outcomeExpectSameErr(errHistoryStop)
	} else if want.cause == nil {
		expect.checkPrimary = outcomeExpectSameErr(a.refusal.err)
	}
	parts := []error{out.PrimaryCause}
	if want.recorded {
		parts = append(parts, a.refusal.err)
	}
	expect.checkNative = outcomeExpectCleanup(nil, parts...)
	if want.converts {
		envelope, err := mdbx.DecodeTreeAuthorityV1(w.authority)
		logicalMDBXAssert(t, err == nil, "decode authority: %v", err)
		if want.envelope != nil {
			want.envelope(&envelope)
		}
		expect.conversion = &imageCompleteConversion{envelope: envelope, activeTip: want.tip, noInvalidityHandoffPending: true}
	}
	assertImageCompleteOutcome(t, out, expect)
	if want.category != "" {
		total := historySum(a.spent, want.spent)
		logicalMDBXAssert(t, a.alias.Spent() == total, "spent %+v, want %+v", a.alias.Spent(), total)
	}
	a.hook = nil
	assertOutcomeNextNativeCall(t, w, binding, out)
	logicalMDBXAssert(t, w.image(t) == before, "the refusal changed the stored bytes")
	return out
}

// prepared returns an attempt of tc on a fresh damaged copy.
func (tc *refusalCase) prepared(t *testing.T) *refusalAttempt {
	t.Helper()
	w := refusalWorld(t, tc.stored)
	if tc.damage != nil {
		tc.damage(t, w)
	}
	a := newRefusalAttempt(w)
	a.request = tc.request
	if tc.prepare != nil {
		tc.prepare(t, a)
	}
	return a
}

// check runs tc, compares the evidence after the end of its Reader and makes the next attempt on the same store.
func (tc *refusalCase) check(t *testing.T) *refusalAttempt {
	t.Helper()
	a := tc.prepared(t)
	a.run(t, tc.want)
	tc.evidence(t, a)
	if tc.then != nil {
		newRefusalAttempt(a.world).run(t, *tc.then)
	}
	return a
}

func checkRefusals(t *testing.T, cases []refusalCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { tc.check(t) })
	}
}

func refusalLaw(want historyLaw, disposition string) func(*testing.T, *refusalAttempt) {
	return func(t *testing.T, a *refusalAttempt) {
		t.Helper()
		assertHistoryLaw(t, a.refusal.failure, a.refusal.err, want, disposition)
	}
}

func refusalSource(height uint64) func(*testing.T, *refusalAttempt) {
	return func(t *testing.T, a *refusalAttempt) {
		t.Helper()
		verdict := imageHistoryVerdict{"source lookup", "", "incomplete read", ""}
		assertHistoryEvidence(t, a.refusal.failure, a.refusal.err, imageHistoryRow{known: true, height: height}, verdict, a.refusal.err)
	}
}

// refusalFacts gives a request the envelope, original and pair of another stored world in the same database.
func refusalFacts(t *testing.T, from *historyStored) func(*ImageCompleteRequestV1) {
	t.Helper()
	return func(request *ImageCompleteRequestV1) {
		tree, err := mdbx.DecodeTreeAuthorityV1(from.world.authority)
		logicalMDBXAssert(t, err == nil, "decode the other authority: %v", err)
		destination := from.world.checkpoint.Destination
		request.Authority, request.Outer = &tree, nil
		request.Input.ExpectedOriginal.Intent, request.Input.ExpectedOriginal.Destination = from.world.intent, destination
		request.Retention.Destination = destination
	}
}

func refusalUnfinished(summary func(*ImageCompleteTerminalSummaryV1)) func(*ImageCompleteRequestV1) {
	return func(request *ImageCompleteRequestV1) {
		request.EntryUnfinished = true
		summary(&request.Input.TerminalSummary)
	}
}

// TestImageCompleteRefusalEligibility covers intact records, contradictions of the caller and refused lookups of the source.
func TestImageCompleteRefusalEligibility(t *testing.T) {
	pruned := refusalStore(t, newHistoryWorld(t, 0xc1, 6, mdbx.StorageProfilePrunedV1, false))
	archives := newHistoryArchives(t, 0xc2, false, 720, 721)
	t.Run("records", func(t *testing.T) { testRefusalRecords(t, pruned, archives) })
	t.Run("already_complete", func(t *testing.T) { testRefusalAlreadyComplete(t, pruned) })
	t.Run("contradictions", func(t *testing.T) { testRefusalContradictions(t, pruned, archives) })
	t.Run("protected_headers", func(t *testing.T) { testRefusalProtectedHeaders(t, pruned, archives) })
	t.Run("stored_heights", testRefusalStoredHeights)
	t.Run("source", func(t *testing.T) { testRefusalSource(t, pruned, archives) })
	t.Run("bounds", func(t *testing.T) { testRefusalBounds(t, pruned) })
}

// testRefusalBounds stops the plan at the poll after its ninth Get, that of the CURRENT counter, and at its record bound.
func testRefusalBounds(t *testing.T, stored *historyStored) {
	stopped := func(row imageHistoryRow, kind imageHistoryRefusalKind) func(*testing.T, *refusalAttempt) {
		return func(t *testing.T, a *refusalAttempt) {
			t.Helper()
			assertHistoryStopped(t, a.refusal.failure, a.refusal.err, row, kind, nil)
		}
	}
	checkRefusals(t, []refusalCase{
		{
			name: "guard_lost_at_the_current_counter", stored: stored, want: refusalWant{category: testOutcomeStalePlan}, then: refusalAccepted,
			prepare: func(_ *testing.T, a *refusalAttempt) {
				a.hook = func(string) { a.revoked = a.revoked || a.alias.Spent().PointReads == 9 }
			},
			evidence: stopped(imageHistoryRow{role: ImageSeedRoleCurrentV1, generation: 3, key: btMeta(0x10, 3)}, "stale source guard"),
		},
		{
			name: "record_bound", stored: stored, want: refusalWant{category: testOutcomeStorageCapacity}, then: refusalAccepted,
			request:  func(request *ImageCompleteRequestV1) { request.RecordBound = 1_447 },
			evidence: stopped(imageHistoryRow{}, "insufficient capacity"),
		},
	})
}

func testRefusalRecords(t *testing.T, pruned *historyStored, archives map[uint64]*historyStored) {
	const tag, checkpoint, expected, outer, terminal = 0xc3, ImageCompleteSourceStoredCheckpointV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteSourceOuterIntentV1, ImageCompleteSourceTerminalSummaryV1
	world := func(spec historyWorldSpec) *historyStored {
		spec.profile = mdbx.StorageProfilePrunedV1
		return refusalStore(t, newHistorySpecWorld(t, tag, spec))
	}
	entered, first := world(historyWorldSpec{count: 6, entryOnly: true}), world(historyWorldSpec{count: 6})
	retried, reentered := world(historyWorldSpec{count: 6, drained: true}), world(historyWorldSpec{count: 6, drained: true, entryOnly: true})
	economy := world(historyWorldSpec{count: 6, mode: ImageReplacementEconomyV1})
	unfinished := historyLawError(ImageCompleteFailureUnfinishedEntryV1, checkpoint, ImageCompleteFieldTerminalV1, nil)
	none := func(summary *ImageCompleteTerminalSummaryV1) { *summary = ImageCompleteTerminalSummaryV1{} }
	recovery, stale := refusalWant{category: testOutcomeRecoveryArtifact}, refusalWant{category: testOutcomeStalePlan}
	checkRefusals(t, []refusalCase{
		{name: "unfinished_entry", stored: entered, request: refusalUnfinished(none), evidence: refusalLaw(unfinished, "recovery artifact"), want: recovery, then: refusalUnended},
		{name: "unfinished_history", stored: archives[720], evidence: refusalLaw(historyShortPrefix(), "recovery artifact"), want: recovery, then: refusalUnended},
		{name: "retired_pair_before_its_successor_ended", stored: reentered, request: refusalFacts(t, first), evidence: refusalLaw(unfinished, "recovery artifact"), want: recovery, then: refusalUnended},
		{
			name: "retired_pair_beside_a_terminal_successor", stored: retried, request: refusalFacts(t, first), want: stale, then: refusalAccepted,
			evidence: refusalLaw(historyLawError(ImageCompleteFailureContradictionV1, expected, ImageCompleteFieldDestinationPairV1, nil), "local invariant"),
		},
		{
			name: "ordinary_request_beside_a_replacement", stored: economy, request: refusalFacts(t, retried), want: recovery, then: refusalAccepted,
			evidence: refusalLaw(historyLawError(ImageCompleteFailureMissingQualificationV1, outer, ImageCompleteFieldOuterIntentV1, nil), "recovery artifact"),
		},
		{
			name: "terminal_record_beside_no_summary", stored: pruned, request: refusalUnfinished(none), want: stale, then: refusalAccepted,
			evidence: refusalLaw(historySummaryConflict(ImageCompleteFieldEntryCountV1), "local invariant"),
		},
		{
			name: "terminal_record_beside_a_summary_without_supply", stored: pruned, want: stale, then: refusalAccepted,
			request:  refusalUnfinished(func(summary *ImageCompleteTerminalSummaryV1) { summary.AfterBaseSupply = nil }),
			evidence: refusalLaw(historyLawError(ImageCompleteFailureMissingQualificationV1, terminal, ImageCompleteFieldAfterBaseSupplyV1, nil), "recovery artifact"),
		},
	})
	t.Run("replacement_of_another_release", func(t *testing.T) {
		other := func(intent *ImageSourceIntentV1) { intent.Context.ReleasePinDigest = testHashByte(0x99) }
		cause := historyOuterCause(t, refusalWorld(t, economy).historyTestWorld, other)
		tc := refusalCase{
			stored: economy, want: refusalWant{category: testOutcomeStoreIntegrity}, then: refusalAccepted,
			request: func(request *ImageCompleteRequestV1) {
				intent := economy.world.intent
				other(&intent)
				request.Outer.Raw = logicalMDBXMust(intent.Encode())
			},
			evidence: refusalLaw(historyLawError(ImageCompleteFailureContradictionV1, outer, ImageCompleteFieldOuterIntentV1, cause), "integrity"),
		}
		tc.check(t)
	})
}

// testRefusalAlreadyComplete commits the merged plan and presents the same request again.
func testRefusalAlreadyComplete(t *testing.T, stored *historyStored) {
	w := refusalWorld(t, stored)
	r := newCompleteRun(w.historyTestWorld, uint64(completeBase720.records))
	r.begin(t)
	out, _ := runImageCompleteOutcome(t, r, outcomeBindingForWorld(w.historyTestWorld, uint64(9), admissionOwner, admissionScope, 7), nil, nil)
	logicalMDBXAssert(t, allImageChecks(out.RawTruth == mdbx.CommitTruthNew, out.NativeErr == nil, out.PairAcknowledged), "completed pair: %+v", out)
	a := newRefusalAttempt(w)
	a.run(t, refusalWant{category: testOutcomeStalePlan})
	refusalLaw(historyLawError(ImageCompleteFailureAlreadyCompleteV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldProgressStatusV1, nil), "recovery artifact")(t, a)
}

func testRefusalContradictions(t *testing.T, pruned *historyStored, archives map[uint64]*historyStored) {
	local := refusalWant{category: testOutcomeLocalInvariant}
	checkRefusals(t, []refusalCase{
		{
			name: "release_pin", stored: pruned, want: local, then: refusalAccepted,
			request: func(request *ImageCompleteRequestV1) {
				request.Input.ExpectedOriginal.Intent.Context.ReleasePinDigest[0] ^= 1
			},
			evidence: refusalLaw(historyLawError(ImageCompleteFailureContradictionV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldReleasePinDigestV1, nil), "local invariant"),
		},
		{
			name: "pair_of_one_generation", stored: pruned, want: local, then: refusalAccepted,
			request: func(request *ImageCompleteRequestV1) {
				payload := request.Authority.Progress.Payload
				logicalMDBXAssert(t, binary.BigEndian.Uint64(payload[admissionGenerationsAt+24:]) == 4, "target LAG generation of the request")
				binary.BigEndian.PutUint64(payload[admissionGenerationsAt+24:], 3)
				request.Input.ExpectedOriginal.Destination.TargetLagID, request.Retention.Destination.TargetLagID = 3, 3
			},
			evidence: refusalLaw(historyLawError(ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldDestinationPairV1, nil), "local invariant"),
		},
		{
			name: "entry_count", stored: archives[721], want: local, then: refusalAccepted,
			request:  func(request *ImageCompleteRequestV1) { request.Input.TerminalSummary.EntryCount = 5 },
			evidence: refusalLaw(historySummaryConflict(ImageCompleteFieldEntryCountV1), "local invariant"),
		},
		{
			name: "reconstructed_root", stored: archives[721], want: local, then: refusalAccepted,
			request:  func(request *ImageCompleteRequestV1) { request.Input.TerminalSummary.UTXORoot[0] ^= 1 },
			evidence: refusalLaw(historySummaryConflict(ImageCompleteFieldExpectedRootV1), "local invariant"),
		},
	})
}

// testRefusalProtectedHeaders gives a wrong work or parent of a header beside intact rows.
func testRefusalProtectedHeaders(t *testing.T, pruned *historyStored, archives map[uint64]*historyStored) {
	local := refusalWant{category: testOutcomeLocalInvariant}
	protected := func(height uint64) func(*testing.T, *refusalAttempt) {
		return func(t *testing.T, a *refusalAttempt) {
			t.Helper()
			verdict := imageHistoryVerdict{"input contradiction", "protected header", "local invariant", ""}
			assertHistoryEvidence(t, a.refusal.failure, a.refusal.err, imageHistoryRow{known: true, height: height}, verdict, nil)
		}
	}
	wrong := func(height uint64, change func(*ImageCompleteHeaderFactV1)) func(*testing.T, *refusalAttempt) {
		return func(_ *testing.T, a *refusalAttempt) {
			a.header = func(fact *ImageCompleteHeaderFactV1) {
				if fact.Height == height {
					change(fact)
				}
			}
		}
	}
	work := func(fact *ImageCompleteHeaderFactV1) { fact.CumulativeChainwork[39]++ }
	checkRefusals(t, []refusalCase{
		{name: "work_of_height_1", stored: archives[720], prepare: wrong(1, work), evidence: protected(1), want: local, then: refusalUnended},
		{
			name: "parent_of_height_1", stored: archives[720], evidence: protected(1), want: local, then: refusalUnended,
			prepare: wrong(1, func(fact *ImageCompleteHeaderFactV1) { fact.Parent[0] ^= 1 }),
		},
		{name: "work_of_height_2_in_the_plan", stored: pruned, prepare: wrong(2, work), evidence: protected(2), want: local, then: refusalAccepted},
	})
}

// testRefusalStoredHeights stores the hash of the header at height 1 as the base, the pin and the target.
func testRefusalStoredHeights(t *testing.T) {
	for i, field := range []string{"base height", "pin height", "target height"} {
		kind := []string{"base_height", "pin_height", "target_height"}[i]
		tc := refusalCase{
			name: kind, stored: refusalStore(t, newCompleteSyntheticWorld(t, 0xc4+byte(i), kind)), want: refusalWant{category: testOutcomeStoreIntegrity},
			evidence: func(t *testing.T, a *refusalAttempt) {
				t.Helper()
				row := imageHistoryRow{known: true, height: 1, key: []byte{2}}
				assertHistoryEvidence(t, a.refusal.failure, a.refusal.err, row, imageHistoryVerdict{"control damage", field, "integrity", "nonlocalizable"}, nil)
			},
		}
		tc.request = func(request *ImageCompleteRequestV1) {
			path := tc.stored.world.path
			request.Path.Context.PinBlockHash, request.Path.Base.BlockHash, request.Path.Target.TipHash = path.pinHash100, path.baseHash, path.tipHash
		}
		checkRefusals(t, []refusalCase{tc})
	}
}

// refusalFails lets the at-th lookup of height fail with err after beside.
func refusalFails(height uint64, at int, err error, beside func(*refusalAttempt)) func(*testing.T, *refusalAttempt) {
	return func(_ *testing.T, a *refusalAttempt) {
		seen := 0
		a.header = func(fact *ImageCompleteHeaderFactV1) {
			if fact.Height != height {
				return
			}
			if seen++; seen == at {
				a.lookup = func() error {
					beside(a)
					return err
				}
			}
		}
	}
}

// testRefusalSource fails lookups of the source itself. The next attempt without the failure finds the same store usable.
func testRefusalSource(t *testing.T, pruned *historyStored, archives map[uint64]*historyStored) {
	quiet, read := func(*refusalAttempt) {}, fmt.Errorf("source read: %w", io.ErrUnexpectedEOF)
	for _, tc := range []struct {
		name, category string
		err            error
		beside         func(*refusalAttempt)
	}{
		{"canceled", testOutcomeLocalCanceled, fmt.Errorf("source stop: %w", context.Canceled), quiet},
		{"deadline", testOutcomeLocalCanceled, fmt.Errorf("source stop: %w", context.DeadlineExceeded), quiet},
		{"lost_guard", testOutcomeStalePlan, errors.New("source protection ended"), func(a *refusalAttempt) { a.revoked = true }},
		{"unread", testOutcomeRecoveryArtifact, read, quiet},
	} {
		checkRefusals(t, []refusalCase{{
			name: "archive_" + tc.name, stored: archives[720], prepare: refusalFails(0, 1, tc.err, tc.beside),
			evidence: refusalSource(0), want: refusalWant{category: tc.category, cause: outcomeExpectSameErr(tc.err)}, then: refusalUnended,
		}})
	}
	for _, tc := range []struct {
		name    string
		height  uint64
		at      int
		lookups uint64
	}{
		{"qualification", 0, 1, 1 + 1},  // the base of the path and height 0
		{"fill", 5, 2, 1 + 721 + 7_931}, // the base, the heights 0 to 720 and the price of the descriptor
	} {
		checkRefusals(t, []refusalCase{{
			name: "pruned_" + tc.name, stored: pruned, prepare: refusalFails(tc.height, tc.at, read, quiet), want: refusalWant{category: testOutcomeRecoveryArtifact, cause: outcomeExpectSameErr(read)}, then: refusalAccepted,
			evidence: func(t *testing.T, a *refusalAttempt) {
				t.Helper()
				refusalSource(tc.height)(t, a)
				logicalMDBXAssert(t, a.spent.HeaderLookups == tc.lookups, "header lookups before the refusal = %d, want %d", a.spent.HeaderLookups, tc.lookups)
			},
		}})
	}
}
