//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	testOutcomeLocalCanceled         = "LOCAL_CANCEL" + "LED"
	testOutcomeStalePlan             = "STALE_LOCAL_PLAN"
	testOutcomeCanonicalArtifactRead = "LOCAL_RESOURCE_UNAVAILABLE(canonical_artifact_read)"
	testOutcomeRecoveryArtifact      = "LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact)"
	testOutcomeStorageCapacity       = "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"
	testOutcomeStorageConcur         = "LOCAL_RESOURCE_UNAVAILABLE(storage_concurrency)"
	testOutcomeStorageTxn            = "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)"
	testOutcomeStorageIO             = "LOCAL_RESOURCE_UNAVAILABLE(storage_io)"
	testOutcomePrecommit             = "LOCAL_PERSISTENCE_ERROR(precommit)"
	testOutcomeLocalInvariant        = "TERMINAL_LOCAL_INVARIANT(evidence)"
	testOutcomeStoreIntegrity        = "TERMINAL_STORE_INTEGRITY(canonical)"
	testOutcomePersistOld            = "TERMINAL_PERSISTENCE(old)"
	testOutcomePersistNew            = "TERMINAL_PERSISTENCE(new)"
	testOutcomePersistUnknown        = "TERMINAL_PERSISTENCE(neither_or_unreadable)"
	testOutcomeCanonicalNone         = "none"
	testOutcomeTruthOld              = "OLD"
	testOutcomeTruthNew              = "NEW"
	testOutcomeTruthUnknown          = "UNKNOWN"
)

type (
	outcomeExpect struct {
		binding                                       imageCompleteOutcomeBinding
		hasRawTruth                                   bool
		rawTruth                                      mdbx.CommitTruth
		stage                                         mdbx.UpdateStage
		index                                         int
		category, publicResult, logicalTruth          string
		storeUsable, pairAck, cursorRec, cursorUsable bool
		closeAdm, withhold, quarantine                bool
		conversion                                    *imageCompleteConversion
		checkNative, checkPrimary                     func(testing.TB, error)
		checkReadback, checkCleanup                   func(testing.TB, error)
	}
	// outcomeEngine is the class, operation and code of one native error without a cause.
	outcomeEngine struct {
		class mdbx.EngineClass
		op    string
		code  int
	}
	// outcomePart is one error inside a returned error and the text of its value.
	outcomePart struct {
		err  error
		text string
	}
	// outcomePlanner refuses inside the planner. The planner returns the cause of its decision.
	outcomePlanner func(*mdbx.Reader, *mdbx.OperationAccount, *imageCompleteSourceView) imageCompleteDecision
)

func outcomeBindingForWorld(w *historyTestWorld, attempt, owner any, scope string, startIncarnation uint64) imageCompleteOutcomeBinding {
	return imageCompleteOutcomeBinding{
		attempt: attempt, owner: owner, databaseID: w.dbID, scope: scope,
		destination:      w.checkpoint.Destination,
		cursor:           ImageTailCursorV1{Height: w.path.baseHeight, BlockHash: w.path.baseHash},
		startIncarnation: startIncarnation,
	}
}

func outcomeExpectNilErr(t testing.TB, err error) {
	t.Helper()
	logicalMDBXAssert(t, err == nil, "unexpected error: %v", err)
}

// outcomeIdentity returns what makes err itself for ==. The types of this file that == cannot decide name it on their own.
func outcomeIdentity(err error) any {
	if own, ok := any(err).(interface{ identity() any }); ok {
		return [2]any{reflect.TypeOf(err), own.identity()}
	}
	return err
}

func sameOutcomeErr(a, b error) bool { return outcomeIdentity(a) == outcomeIdentity(b) }

func outcomeExpectSameErr(want error) func(testing.TB, error) {
	return func(t testing.TB, got error) {
		t.Helper()
		logicalMDBXAssert(t, sameOutcomeErr(got, want), "error identity mismatch: got=%#v want=%#v", got, want)
	}
}

func outcomeExpectEngine(class mdbx.EngineClass, op string, code int) func(testing.TB, error) {
	return func(t testing.TB, got error) {
		t.Helper()
		e, ok := any(got).(*mdbx.EngineError)
		logicalMDBXAssert(t, allImageChecks(ok, e != nil), "expected engine error: got=%#v", got)
		logicalMDBXAssert(t, allImageChecks(e.Class == class, e.Operation == op, e.Code == code, e.Cause == nil), "engine error mismatch: got=(%s,%s,%d,%v) want=(%s,%s,%d)", e.Class, e.Operation, e.Code, e.Cause, class, op, code)
	}
}

// outcomeExpectEngines requires the leaves of the joined error to be the listed native errors in order. A single one must stand without a join.
func outcomeExpectEngines(want ...outcomeEngine) func(testing.TB, error) {
	if len(want) == 1 {
		return outcomeExpectEngine(want[0].class, want[0].op, want[0].code)
	}
	return func(t testing.TB, got error) {
		t.Helper()
		leaves := outcomeLeaves(got)
		logicalMDBXAssert(t, len(leaves) == len(want), "joined errors = %v, want %v", leaves, want)
		for i, leaf := range leaves {
			outcomeExpectEngine(want[i].class, want[i].op, want[i].code)(t, leaf)
		}
	}
}

// outcomeExpectCleanup requires the identical parts in order and then, for a wrapper of the first cause, its copy that differs only in the empty Cause.
// A single error must stand without a join.
func outcomeExpectCleanup(wrapper *mdbx.EngineError, parts ...error) func(testing.TB, error) {
	return func(t testing.TB, got error) {
		t.Helper()
		leaves, count := []error{got}, len(parts)
		if wrapper != nil {
			count++
		}
		if count > 1 {
			leaves = outcomeLeaves(got)
		}
		logicalMDBXAssert(t, len(leaves) == count, "cleanup errors = %v, want %d", leaves, count)
		for i, part := range parts {
			logicalMDBXAssert(t, any(leaves[i]) == any(part), "cleanup error %d = %#v, want the identical %#v", i, leaves[i], part)
		}
		if wrapper == nil {
			return
		}
		bare, ok := any(leaves[len(parts)]).(*mdbx.EngineError)
		logicalMDBXAssert(t, ok, "wrapping cleanup error = %#v", leaves[len(parts)])
		want := *wrapper
		want.Cause = nil
		logicalMDBXAssert(t, *bare == want, "wrapping cleanup error = %#v, want %#v", *bare, want)
	}
}

// outcomeLeaves lists the parts of nested joined errors in order.
func outcomeLeaves(err error) []error {
	joined, ok := any(err).(interface{ Unwrap() []error })
	if !ok {
		return []error{err}
	}
	var leaves []error
	for _, part := range joined.Unwrap() {
		leaves = append(leaves, outcomeLeaves(part)...)
	}
	return leaves
}

// outcomeParts lists err and the errors inside it in order, each with its present contents.
func outcomeParts(err error) []outcomePart {
	if err == nil {
		return nil
	}
	value := reflect.ValueOf(err)
	if value.Kind() == reflect.Pointer {
		value = value.Elem()
	}
	part := outcomePart{err, fmt.Sprintf("%#v", value)}
	var inside []error
	switch holder := any(err).(type) {
	case *mdbx.CommitError:
		inside = []error{holder.Cause, holder.ReadbackCause}
	case *mdbx.EngineError:
		part.text += fmt.Sprintf("%+v", holder.TreeObservation)
		inside = []error{holder.Cause}
	case interface{ Unwrap() []error }:
		inside = holder.Unwrap()
	default:
		inside = []error{errors.Unwrap(err)}
	}
	parts := []outcomePart{part}
	for _, next := range inside {
		parts = append(parts, outcomeParts(next)...)
	}
	return parts
}

// holdsOutcomeErr reports whether err is nil or one of parts.
func holdsOutcomeErr(parts []outcomePart, err error) bool {
	return err == nil || slices.ContainsFunc(parts, func(part outcomePart) bool { return sameOutcomeErr(part.err, err) })
}

// joinsOutcomeErrs reports whether err is nil, one of parts or a join of them.
func joinsOutcomeErrs(parts []outcomePart, err error) bool {
	if holdsOutcomeErr(parts, err) {
		return true
	}
	joined, ok := any(err).(interface{ Unwrap() []error })
	return ok && !slices.ContainsFunc(joined.Unwrap(), func(part error) bool { return !joinsOutcomeErrs(parts, part) })
}

// withOutcomeCopies adds to parts the copy without its cause of each wrapping abort or close error, when leaves holds a copy equal to it.
func withOutcomeCopies(parts []outcomePart, leaves []error) []outcomePart {
	for _, part := range slices.Clone(parts) {
		wrapper, ok := any(part.err).(*mdbx.EngineError)
		if !ok || wrapper.Cause == nil || !slices.Contains([]string{"abort", "close"}, wrapper.Operation) {
			continue
		}
		bare := *wrapper
		bare.Cause = nil
		for _, leaf := range leaves {
			if engine, native := any(leaf).(*mdbx.EngineError); native && *engine == bare {
				parts = append(parts, outcomePart{err: leaf})
			}
		}
	}
	return parts
}

// projectOutcome projects native and requires the identical returned error, unchanged with the errors inside it. The primary cause must be one of these errors,
// the others also a join of them. Only a cleanup cause can hold the copy of a wrapping abort or close error without its cause.
func projectOutcome(t testing.TB, binding imageCompleteOutcomeBinding, view *imageCompleteSourceView, decision *imageCompleteDecision, native imageCompleteNativeReturn) ImageCompleteOutcomeV1 {
	t.Helper()
	before := outcomeParts(native.err)
	got := projectImageCompleteNativeOutcome(binding, view, decision, native)
	unchanged := slices.EqualFunc(before, outcomeParts(native.err), func(a, b outcomePart) bool { return sameOutcomeErr(a.err, b.err) && a.text == b.text })
	logicalMDBXAssert(t, unchanged, "the projection changed the returned error: %v", native.err)
	logicalMDBXAssert(t, sameOutcomeErr(got.NativeErr, native.err), "native error = %#v, want the identical %#v", got.NativeErr, native.err)
	logicalMDBXAssert(t, holdsOutcomeErr(before, got.PrimaryCause), "primary cause %#v is not in the returned error", got.PrimaryCause)
	logicalMDBXAssert(t, joinsOutcomeErrs(before, got.ReadbackCause), "readback cause %#v is not in the returned error", got.ReadbackCause)
	logicalMDBXAssert(t, joinsOutcomeErrs(withOutcomeCopies(before, outcomeLeaves(got.CleanupCause)), got.CleanupCause), "cleanup cause %#v is not in the returned error", got.CleanupCause)
	return got
}

func outcomeBuildExpect(b imageCompleteOutcomeBinding, rawTruth mdbx.CommitTruth, stage mdbx.UpdateStage, cat string, usable bool) outcomeExpect {
	w := outcomeExpect{
		binding: b, hasRawTruth: true, rawTruth: rawTruth, stage: stage, index: -1,
		category: cat, publicResult: cat, logicalTruth: testOutcomeTruthOld,
		storeUsable:   usable,
		checkReadback: outcomeExpectNilErr, checkCleanup: outcomeExpectNilErr,
	}
	switch cat {
	case testOutcomeLocalInvariant, testOutcomePersistOld:
		w.closeAdm = true
	case testOutcomeStoreIntegrity:
		w.closeAdm, w.quarantine = true, true
	case testOutcomePersistNew:
		w.logicalTruth, w.pairAck, w.cursorRec, w.closeAdm = testOutcomeTruthNew, true, true, true
	case testOutcomePersistUnknown:
		w.logicalTruth, w.closeAdm, w.withhold = testOutcomeTruthUnknown, true, true
	}
	return w
}

func assertImageCompleteOutcome(t testing.TB, got ImageCompleteOutcomeV1, want outcomeExpect) {
	t.Helper()
	assertOutcomeCore(t, got, want)
	assertOutcomeDirections(t, got, want)
	assertOutcomeCausesAndConversion(t, got, want)
}

func assertOutcomeCore(t testing.TB, got ImageCompleteOutcomeV1, want outcomeExpect) {
	t.Helper()
	logicalMDBXAssert(t, allImageChecks(got.Attempt == want.binding.attempt, got.Owner == want.binding.owner, got.DatabaseID == want.binding.databaseID, got.Scope == want.binding.scope), "binding mismatch: got=(%v,%v,%x,%q)", got.Attempt, got.Owner, got.DatabaseID, got.Scope)
	logicalMDBXAssert(t, allImageChecks(got.HasRawTruth == want.hasRawTruth, got.RawTruth == want.rawTruth, got.Stage == want.stage, got.Index == want.index), "native tuple mismatch: got=(%t,%v,%v,%d) want=(%t,%v,%v,%d)", got.HasRawTruth, got.RawTruth, got.Stage, got.Index, want.hasRawTruth, want.rawTruth, want.stage, want.index)
	logicalMDBXAssert(t, allImageChecks(got.PairAcknowledged == want.pairAck, got.CursorRecorded == want.cursorRec), "private effect mismatch: ack=%t rec=%t want=(%t,%t)", got.PairAcknowledged, got.CursorRecorded, want.pairAck, want.cursorRec)
	logicalMDBXAssert(t, got.CursorUsable == want.cursorUsable, "cursor usable = %t, want %t", got.CursorUsable, want.cursorUsable)
	logicalMDBXAssert(t, allImageChecks(got.Category == want.category, got.PublicResult == want.publicResult, got.LogicalTruth == want.logicalTruth), "result mismatch: got=(%q,%q,%q) want=(%q,%q,%q)", got.Category, got.PublicResult, got.LogicalTruth, want.category, want.publicResult, want.logicalTruth)
	logicalMDBXAssert(t, allImageChecks(got.StoreUsable == want.storeUsable, got.CanonicalEffect == testOutcomeCanonicalNone), "store/canonical mismatch: usable=%t effect=%q", got.StoreUsable, got.CanonicalEffect)
	var wantDest ImageDestinationV1
	var wantCur ImageTailCursorV1
	if want.pairAck {
		wantDest, wantCur = want.binding.destination, want.binding.cursor
	}
	logicalMDBXAssert(t, allImageChecks(got.AcknowledgedDestination == wantDest, got.CurrentCursor == wantCur), "destination/cursor mismatch: got=(%+v,%+v) want=(%+v,%+v)", got.AcknowledgedDestination, got.CurrentCursor, wantDest, wantCur)
}

func assertOutcomeDirections(t testing.TB, got ImageCompleteOutcomeV1, want outcomeExpect) {
	t.Helper()
	w := want.withhold
	logicalMDBXAssert(t, allImageChecks(!got.ObserverPermitted, got.CloseAdmissionAndDenyP8 == want.closeAdm, got.CloseAndQuarantine == want.quarantine, got.PriorDirectionsRemainInForce), "directions mismatch: adm=%t quar=%t prior=%t want=(%t,%t,true)", got.CloseAdmissionAndDenyP8, got.CloseAndQuarantine, got.PriorDirectionsRemainInForce, want.closeAdm, want.quarantine)
	logicalMDBXAssert(t, allImageChecks(got.WithholdImages == w, got.WithholdCanonical == w, got.WithholdStandard == w, got.WithholdDA == w, got.WithholdOwners == w, got.WithholdAttemptPair == w), "withhold flags mismatch: got=%+v want=%t", got, w)
	logicalMDBXAssert(t, allImageChecks(got.BarReaders == w, got.BarMutationAdmission == w, got.BarRelay == w, got.BarRPCMining == w, got.RetainUnresolvedOwners == w), "barring flags mismatch: got=%+v want=%t", got, w)
}

func assertOutcomeCausesAndConversion(t testing.TB, got ImageCompleteOutcomeV1, want outcomeExpect) {
	t.Helper()
	for i, pair := range []struct {
		check func(testing.TB, error)
		err   error
	}{{want.checkNative, got.NativeErr}, {want.checkPrimary, got.PrimaryCause}, {want.checkReadback, got.ReadbackCause}, {want.checkCleanup, got.CleanupCause}} {
		logicalMDBXAssert(t, pair.check != nil, "missing error assertion for slot %d", i)
		pair.check(t, pair.err)
	}
	conversion := imageCompleteConversion{}
	if want.conversion != nil {
		conversion = *want.conversion
	}
	logicalMDBXAssert(t, allImageChecks(got.HasConversion == (want.conversion != nil), got.ConversionActiveTip == conversion.activeTip, got.ConversionNoInvalidityHandoffPending == conversion.noInvalidityHandoffPending), "conversion mismatch: has=%t tip=%d handoff=%t", got.HasConversion, got.ConversionActiveTip, got.ConversionNoInvalidityHandoffPending)
	logicalMDBXAssert(t, reflect.DeepEqual(got.ConversionEnvelope, conversion.envelope), "conversion envelope mismatch")
}

// runImageCompleteOutcome drives Store.UpdateImageV1 with a forwarding source view and reads Store.IsOpenV1 directly before and after the native call.
// planner refuses inside the planner. Without it the merged check, walk and plan run there, and use can wrap their descriptor.
func runImageCompleteOutcome(t testing.TB, r *completeRun, binding imageCompleteOutcomeBinding, use completeUse, planner outcomePlanner) (ImageCompleteOutcomeV1, *imageCompleteSourceView) {
	t.Helper()
	view := newImageCompleteSourceView(r)
	r.editInput = func(in *historyInput) { in.Source = view }
	var decision *imageCompleteDecision
	var native imageCompleteNativeReturn
	call := func(account *mdbx.OperationAccount) error {
		return account.WithReservation(r.held(), func() error {
			return account.WithGrowingReservationV1(func(grow func(uint64) error) error {
				native.usableBefore = r.w.store.IsOpenV1()
				native.truth, native.stage, native.index, native.err = r.w.store.UpdateImageV1(account, func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					r.w.planner = reader
					if planner != nil {
						refused := planner(reader, account, view)
						decision = &refused
						return mdbx.TreeImagePublicationV1{}, refused.cause
					}
					pub, err := r.construct(t, reader, account, grow)
					if err != nil || use == nil {
						return pub, err
					}
					return use(pub, reader)
				})
				native.usableAfter = r.w.store.IsOpenV1()
				return nil
			})
		})
	}
	invoke := func() {
		defer r.assertReplay(t)
		logicalMDBXAssert(t, r.w.owner.WithOperation(mdbx.LaneOperation, call) == nil, "update operation failed")
	}
	if r.arm != nil {
		r.arm(invoke)
		r.arm = nil
	} else {
		invoke()
	}
	return projectOutcome(t, binding, view, decision, native), view
}

// refuseOutcome returns a planner that only returns decision.
func refuseOutcome(decision imageCompleteDecision) outcomePlanner {
	return func(*mdbx.Reader, *mdbx.OperationAccount, *imageCompleteSourceView) imageCompleteDecision {
		return decision
	}
}

// outcomeWrapReplayPass calls onPass before and afterPass behind the replay of a pass, numbered from one. Both can be nil.
func outcomeWrapReplayPass(onPass, afterPass func(pass int)) completeUse {
	passes := 0
	return func(pub mdbx.TreeImagePublicationV1, _ *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
		replay := pub.Replay
		pub.Replay = func(reader *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
			passes++
			if onPass != nil {
				onPass(passes)
			}
			err := replay(reader, yield)
			if afterPass != nil {
				afterPass(passes)
			}
			return err
		}
		return pub, nil
	}
}

// outcomeNextCall makes the next UpdateImageV1 on w.store and reports whether it entered its planner.
func outcomeNextCall(t *testing.T, w *historyTestWorld) (native imageCompleteNativeReturn, entered bool) {
	t.Helper()
	opErr := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		native.usableBefore = w.store.IsOpenV1()
		native.truth, native.stage, native.index, native.err = w.store.UpdateImageV1(account, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			entered = true
			return mdbx.TreeImagePublicationV1{}, errHistoryStop
		})
		native.usableAfter = w.store.IsOpenV1()
		return nil
	})
	logicalMDBXAssert(t, opErr == nil, "operation of the next call: %v", opErr)
	return native, entered
}

// assertOutcomeNextNativeCall makes the next UpdateImageV1 on w.store before a reopen or a diagnostic read. A usable store must enter its planner. A lost
// one must return the retained truth and error, whose outcome names no category, acknowledgement, cursor or direction and keeps that error undivided.
func assertOutcomeNextNativeCall(t *testing.T, w *historyTestWorld, binding imageCompleteOutcomeBinding, prev ImageCompleteOutcomeV1) {
	t.Helper()
	native, entered := outcomeNextCall(t, w)
	logicalMDBXAssert(t, allImageChecks(native.usableBefore == prev.StoreUsable, entered == prev.StoreUsable), "next call usability/planner mismatch: usableBefore=%t entered=%t prevUsable=%t", native.usableBefore, entered, prev.StoreUsable)
	if prev.StoreUsable {
		logicalMDBXAssert(t, allImageChecks(native.truth == mdbx.CommitTruthOld, native.stage == mdbx.UpdateStagePrewrite, native.index == -1, any(native.err) == any(errHistoryStop), native.usableAfter), "open store next call mismatch: %+v", native)
		return
	}
	logicalMDBXAssert(t, allImageChecks(native.truth == prev.RawTruth, native.stage == mdbx.UpdateStagePrewrite, native.index == -1, sameOutcomeErr(native.err, prev.NativeErr), !native.usableAfter), "unusable store retained return mismatch: got=%+v want=(%v,%#v)", native, prev.RawTruth, prev.NativeErr)
	assertImageCompleteOutcome(t, projectOutcome(t, binding, nil, nil, native), outcomeExpect{
		binding: binding, hasRawTruth: true, rawTruth: prev.RawTruth, stage: mdbx.UpdateStagePrewrite, index: -1,
		checkNative: outcomeExpectSameErr(prev.NativeErr), checkPrimary: outcomeExpectSameErr(prev.NativeErr),
		checkReadback: outcomeExpectNilErr, checkCleanup: outcomeExpectNilErr,
	})
}

// assertOutcomeCommittedRows requires the rows of the publication of r in w and, once they are taken back, the state old from before the attempt with the
// new evidence row alone. That state covers the stored keys, values and bodies and the number of rows in each family.
func assertOutcomeCommittedRows(t *testing.T, w *historyTestWorld, r *completeRun, old completeOld) {
	t.Helper()
	mismatch := "the rows were not read"
	readCompleteRows(t, w, func(get func(int, []byte) ([]byte, bool), _ *mdbx.Reader) { mismatch = outcomeRowMismatch(r, get) })
	logicalMDBXAssert(t, mismatch == "", "committed rows: %s", mismatch)
	authority := btMutation(0, []byte{2}, []byte(old.authority))
	authority.BeforePresent = true
	back := []mdbx.Mutation{authority}
	for _, record := range slices.Concat(r.want[4:5], r.want[6:]) { // the bindings, the quartets and the headers
		for _, row := range record.Rows {
			if row.Key != nil {
				back = append(back, mdbx.Mutation{DBI: row.DBI, Key: row.Key, BeforePresent: true, AfterKind: mdbx.AfterAbsent})
			}
		}
	}
	(&btWorld{s: w.store, owner: w.owner}).pair(t, back...)
	old.evidence, old.present = string(r.fx.wantEv), completePresence{evidence: true}.flags(w)
	old.rows[0]++
	got := readCompleteOld(t, w)
	logicalMDBXAssert(t, got == old, "the commit left another change than its publication: rows %v, want %v", got.rows, old.rows)
}

// outcomeRowMismatch names the first row that differs from the expected publication, or nothing.
func outcomeRowMismatch(r *completeRun, get func(int, []byte) ([]byte, bool)) string {
	if authority, present := get(0, []byte{2}); !present || !bytes.Equal(authority, r.fx.wantAuth) {
		return "authority"
	}
	for at, record := range r.want {
		for _, row := range record.Rows {
			if row.Key == nil {
				continue
			}
			if stored, present := get(int(row.DBI.Rank), row.Key); !present || !bytes.Equal(stored, row.Literal) {
				return fmt.Sprintf("offer %d rank %d", at, row.DBI.Rank)
			}
		}
	}
	return ""
}

func assertOutcomeConstants(t *testing.T) {
	t.Helper()
	pairs := [][2]string{
		{ImageCompleteResultLocalCancelledV1, testOutcomeLocalCanceled},
		{ImageCompleteResultStaleLocalPlanV1, testOutcomeStalePlan},
		{ImageCompleteResultCanonicalArtifactReadV1, testOutcomeCanonicalArtifactRead},
		{ImageCompleteResultRecoveryArtifactV1, testOutcomeRecoveryArtifact},
		{ImageCompleteResultStorageCapacityV1, testOutcomeStorageCapacity},
		{ImageCompleteResultStorageConcurrencyV1, testOutcomeStorageConcur},
		{ImageCompleteResultStorageTransactionV1, testOutcomeStorageTxn},
		{ImageCompleteResultStorageIOV1, testOutcomeStorageIO},
		{ImageCompleteResultPrecommitV1, testOutcomePrecommit},
		{ImageCompleteResultLocalInvariantV1, testOutcomeLocalInvariant},
		{ImageCompleteResultStoreIntegrityV1, testOutcomeStoreIntegrity},
		{ImageCompleteResultPersistenceOldV1, testOutcomePersistOld},
		{ImageCompleteResultPersistenceNewV1, testOutcomePersistNew},
		{ImageCompleteResultPersistenceUnknownV1, testOutcomePersistUnknown},
		{ImageCompleteCanonicalEffectNoneV1, testOutcomeCanonicalNone},
		{ImageCompleteLogicalTruthOldV1, testOutcomeTruthOld},
		{ImageCompleteLogicalTruthNewV1, testOutcomeTruthNew},
		{ImageCompleteLogicalTruthUnknownV1, testOutcomeTruthUnknown},
	}
	for _, p := range pairs {
		logicalMDBXAssert(t, p[0] == p[1], "exported constant mismatch: got=%q want=%q", p[0], p[1])
	}
}

func outcomeReservationCapacityError(t *testing.T, owner *mdbx.OperationReservationOwner) error {
	t.Helper()
	var capErr error
	opErr := owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		capErr = acc.WithReservation(mdbx.LaneMaxBytes+1, func() error { return nil })
		return nil
	})
	logicalMDBXAssert(t, allImageChecks(opErr == nil, mdbx.IsOperationReservationCapacity(capErr)), "expected reservation capacity error, got opErr=%v capErr=%v", opErr, capErr)
	return capErr
}

// TestImageCompleteOutcomeCleanCommit verifies clean PRUNED and ARCHIVE commits through the forwarding view, private acknowledgement, cursor usability and public recovery_artifact/OLD result.
func TestImageCompleteOutcomeCleanCommit(t *testing.T) {
	assertOutcomeConstants(t)
	for _, tc := range []struct {
		name  string
		shape completeShape
		tag   byte
	}{{"pruned", completeBase720, 0xe1}, {"archive", completeArchive, 0xe2}} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.shape.world(t, tc.tag)
			r := newCompleteRun(w, uint64(tc.shape.records))
			old := r.begin(t)
			binding := outcomeBindingForWorld(w, "attempt-clean-"+tc.name, "owner-clean", "scope-complete", r.incarnation)
			got, view := runImageCompleteOutcome(t, r, binding, nil, nil)
			logicalMDBXAssert(t, view.firstErr == nil, "clean commit recorded source error: %v", view.firstErr)
			logicalMDBXAssert(t, allImageChecks(got.RawTruth == mdbx.CommitTruthNew, got.PairAcknowledged, got.AcknowledgedDestination == binding.destination, got.CursorRecorded, got.CurrentCursor == binding.cursor, got.CursorUsable), "private commit effect mismatch: %+v", got)
			logicalMDBXAssert(t, allImageChecks(got.PublicResult == testOutcomeRecoveryArtifact, got.LogicalTruth == testOutcomeTruthOld), "public result mismatch: got=(%q,%q) want=(%q,%q)", got.PublicResult, got.LogicalTruth, testOutcomeRecoveryArtifact, testOutcomeTruthOld)
			want := outcomeExpect{
				binding: binding, hasRawTruth: true, rawTruth: mdbx.CommitTruthNew, stage: mdbx.UpdateStageCommitMayHaveCrossed, index: -1,
				publicResult: testOutcomeRecoveryArtifact, logicalTruth: testOutcomeTruthOld,
				storeUsable: true, pairAck: true, cursorRec: true, cursorUsable: true,
				checkNative: outcomeExpectNilErr, checkPrimary: outcomeExpectNilErr, checkReadback: outcomeExpectNilErr, checkCleanup: outcomeExpectNilErr,
			}
			assertImageCompleteOutcome(t, got, want)
			assertOutcomeNextNativeCall(t, w, binding, got)
			assertOutcomeCommittedRows(t, w, r, old)
			rtCharges(t, w.owner, mdbx.MinReservationLimit, func() {})
		})
	}
}

func testPopulatedTreeAuthority() mdbx.TreeAuthorityV1 {
	pending := mdbx.StorageProfileArchiveV1
	failedHash := testHashByte(0x41)
	cursor := mdbx.AuthorityPointV1{Height: 720, BlockHash: testHashByte(0x42)}
	sel := mdbx.SelectedSideV1{GenerationID: 5, F: 10, TipHeight: 720, TipHash: testHashByte(0x43), RowCount: 2, LogicalBytes: 128}
	return mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: mdbx.StorageAuthorityVersionV1, ActiveProfile: mdbx.StorageProfilePrunedV1, B: 720, U: 720,
			ActiveGenerationID: 1, NextGenerationID: 6, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 2, FirstHeight: 1, LastHeight: 5, NextHeight: 2}}},
			Replay:  &mdbx.ReplayV1{TargetProfile: mdbx.StorageProfilePrunedV1, TargetGenerationID: 3, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorAppliedV1, Height: 720, BlockHash: testHashByte(0x44)}},
			Ordinary: &mdbx.OrdinaryApplyV1{
				Stage: mdbx.OrdinaryStageConnectV1, Cursor: &cursor, Target: mdbx.AuthorityPointV1{Height: 721, BlockHash: testHashByte(0x45)},
				OldSuffix: []mdbx.AuthorityPointV1{{Height: 719, BlockHash: testHashByte(0x46)}}, NewSuffix: []mdbx.AuthorityPointV1{{Height: 720, BlockHash: testHashByte(0x47)}},
				CapturedSelectedSide: &sel, CarriedCleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanBlocksV1, GenerationID: 4}}},
				RecordedFailure: &mdbx.RecordedFailureV1{Kind: mdbx.RecordedFailureConsensusV1, FailedBlockHash: &failedHash, ExactResult: []byte("err"), Evidence: []byte("ev")},
			},
			PendingTargetProfile:  &pending,
			ExcludedInvalidBranch: &mdbx.InvalidBranchV1{FirstInvalidHeight: 710, FirstInvalidBlockHash: testHashByte(0x48), ExactConsensusError: []byte("bad")},
			SelectedSide:          &sel,
			DetachedSuffix:        &mdbx.DetachedSuffixV1{Entries: []mdbx.DetachedSuffixEntryV1{{Height: 720, Hash: testHashByte(0x49), BlockBytesLen: 256}}, Cursor: mdbx.AuthorityPointV1{Height: 720, BlockHash: testHashByte(0x49)}, EntryCount: 1, LogicalBytes: 256},
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceImageV1,
		Progress:     mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: []byte("progress")},
		SourceIntent: &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: []byte("intent")},
	}
}

func mutateTreeAuthorityInPlace(env *mdbx.TreeAuthorityV1) {
	a := &env.Authority
	a.Cleanup.Spans[0].GenerationID = 99
	a.Cleanup.Spans = nil
	a.Replay.TargetGenerationID = 99
	a.Ordinary.Stage = 99
	a.Ordinary.Cursor.Height = 99
	a.Ordinary.OldSuffix[0].Height = 99
	a.Ordinary.NewSuffix[0].Height = 99
	a.Ordinary.CapturedSelectedSide.GenerationID = 99
	a.Ordinary.CarriedCleanup.Spans[0].GenerationID = 99
	a.Ordinary.CarriedCleanup.Spans = nil
	a.Ordinary.RecordedFailure.Kind = mdbx.RecordedFailureNoncanonicalV1
	a.Ordinary.RecordedFailure.FailedBlockHash[0] += 1
	a.Ordinary.RecordedFailure.ExactResult[0] += 1
	a.Ordinary.RecordedFailure.Evidence[0] += 1
	*a.PendingTargetProfile = mdbx.StorageProfilePrunedV1
	a.ExcludedInvalidBranch.FirstInvalidHeight = 99
	a.ExcludedInvalidBranch.ExactConsensusError[0] += 1
	a.SelectedSide.GenerationID = 99
	a.DetachedSuffix.Entries[0].Height = 99
	a.DetachedSuffix.Cursor.Height = 99
	env.Progress.Payload[0] += 1
	env.SourceIntent.Kind = 99
	env.SourceIntent.Payload[0] += 1
}

// forOutcomeProfiles runs one test on the stored PRUNED and ARCHIVE worlds of six entries with their base at height 720.
func forOutcomeProfiles(t *testing.T, tag byte, run func(t *testing.T, stored *historyStored, shape completeShape)) {
	t.Helper()
	for i, shape := range []completeShape{completeBase720, completeArchive} {
		stored := shape.world(t, tag+byte(i)).keep(t)
		t.Run([]string{"pruned", "archive"}[i], func(t *testing.T) { run(t, stored, shape) })
	}
}

// TestImageCompleteOutcomePlannerRefusals verifies refusals without a descriptor, the owned conversion, the entry gate and refusals without a native call.
func TestImageCompleteOutcomePlannerRefusals(t *testing.T) {
	forOutcomeProfiles(t, 0xe3, func(t *testing.T, stored *historyStored, shape completeShape) {
		w := stored.open(t)
		old := readCompleteOld(t, w)
		t.Run("merged_refusals", func(t *testing.T) { testOutcomeMergedRefusals(t, w, shape, old) })
		t.Run("source_errors", func(t *testing.T) { testOutcomePlannerSourceErrors(t, w, shape, old) })
		t.Run("absent_source", func(t *testing.T) { testOutcomeAbsentSource(t, w, shape, old) })
		t.Run("decisions", func(t *testing.T) { testOutcomePlannerDecisions(t, w, shape, old) })
		t.Run("entry_gate", func(t *testing.T) { testOutcomeEntryGate(t, w, old) })
		t.Run("no_native_call", func(t *testing.T) { testOutcomeNoNativeCall(t, w, old) })
	})
}

// assertOutcomePlannerRefusal requires planner to end an attempt on the open store of w with category and the identical cause that the planner returned,
// and the next call to find old.
func assertOutcomePlannerRefusal(t *testing.T, r *completeRun, old completeOld, category string, conversion *imageCompleteConversion, planner outcomePlanner) ImageCompleteOutcomeV1 {
	t.Helper()
	binding := outcomeBindingForWorld(r.w, t.Name(), "owner-refusal", "scope-refusal", r.incarnation)
	var cause error
	got, _ := runImageCompleteOutcome(t, r, binding, nil, func(reader *mdbx.Reader, account *mdbx.OperationAccount, view *imageCompleteSourceView) imageCompleteDecision {
		decision := planner(reader, account, view)
		cause = decision.cause
		return decision
	})
	logicalMDBXAssert(t, got.Category == category, "planner refusal category = %q, want %q", got.Category, category)
	logicalMDBXAssert(t, cause != nil, "the planner refused without a cause")
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, category, true)
	want.checkNative, want.checkPrimary, want.conversion = outcomeExpectSameErr(cause), outcomeExpectSameErr(cause), conversion
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, r.w, binding, got)
	logicalMDBXAssert(t, readCompleteOld(t, r.w) == old, "the refusal changed the stored state")
	return got
}

func testOutcomeMergedRefusals(t *testing.T, w *historyTestWorld, shape completeShape, old completeOld) {
	for _, tc := range []struct {
		name  string
		cause error
		want  string
	}{
		{"canceled", refuseImageHistory(imageHistoryCanceled, context.Canceled), testOutcomeLocalCanceled},
		{"deadline", refuseImageHistory(imageHistoryCanceled, context.DeadlineExceeded), testOutcomeLocalCanceled},
		{"own_context_error", refuseImageHistory(imageHistoryCanceled, errHistoryCtx), testOutcomeLocalCanceled},
		{"raw_deadline", fmt.Errorf("wrapped: %w", context.DeadlineExceeded), testOutcomeLocalCanceled},
		{"stale_guard", refuseImageHistory(imageHistoryStaleGuard, nil), testOutcomeStalePlan},
		{"bound", refuseImageHistory(imageHistoryLimits, nil), testOutcomeStorageCapacity},
		{"overflow", refuseImageHistory(imageHistoryOverflow, nil), testOutcomeStorageCapacity},
		{"capacity", refuseImageHistory(imageHistoryCapacity, nil), testOutcomeStorageCapacity},
		{"reservation_capacity", outcomeReservationCapacityError(t, w.owner), testOutcomeStorageCapacity},
		{"walk_limits", ErrImageSeedWalkLimitsV1, testOutcomeStorageCapacity},
		{"walk_budget", ErrImageSeedWalkBudgetV1, testOutcomeStorageCapacity},
		{"invalid_input", refuseImageHistory(imageHistoryInvalidInput, nil), testOutcomeLocalInvariant},
		{"walk_input", ErrImageSeedWalkInputV1, testOutcomeLocalInvariant},
		{"compare_domain", ErrImageSeedCompareDomainV1, testOutcomeLocalInvariant},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decision := imageCompleteDecision{category: classifyImageCompleteRefusal(tc.cause), cause: tc.cause}
			got := assertOutcomePlannerRefusal(t, newCompleteRun(w, uint64(shape.records)), old, tc.want, nil, refuseOutcome(decision))
			outcomeExpectSameErr(tc.cause)(t, got.PrimaryCause)
		})
	}
}

func testOutcomePlannerSourceErrors(t *testing.T, w *historyTestWorld, shape completeShape, old completeOld) {
	for _, tc := range []struct {
		name            string
		sourceErr       error
		revoke, replace bool
		want            string
	}{
		{"context_before_guard", fmt.Errorf("source: %w", context.Canceled), true, false, testOutcomeLocalCanceled},
		{"deadline_before_incarnation", fmt.Errorf("source: %w", context.DeadlineExceeded), false, true, testOutcomeLocalCanceled},
		{"guard_revoked", io.ErrUnexpectedEOF, true, false, testOutcomeStalePlan},
		{"incarnation_changed", io.ErrUnexpectedEOF, false, true, testOutcomeStalePlan},
		{"integrity_under_guard", &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30793}, false, false, testOutcomeRecoveryArtifact},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, uint64(shape.records))
			start, refused := r.incarnation, false
			r.lookup = func() error {
				r.revoked = tc.revoke
				if tc.replace {
					r.incarnation = start + 1
				}
				return tc.sourceErr
			}
			got := assertOutcomePlannerRefusal(t, r, old, tc.want, nil, func(_ *mdbx.Reader, _ *mdbx.OperationAccount, view *imageCompleteSourceView) imageCompleteDecision {
				_, err := view.QualifiedHeaderAtV1(0)
				var decision imageCompleteDecision
				decision, refused = refuseImageCompleteTarget(imageCompleteTargetResult{verdict: imageCompleteTargetRefused, fromSource: true, cause: err}, view, start)
				return decision
			})
			logicalMDBXAssert(t, refused, "a comparison that lost its source was not refused")
			outcomeExpectSameErr(tc.sourceErr)(t, got.PrimaryCause)
		})
	}
}

// testOutcomeAbsentSource gives the real history check the view of a nil and of a typed nil source.
func testOutcomeAbsentSource(t *testing.T, w *historyTestWorld, shape completeShape, old completeOld) {
	var typedNil *completeRun
	for name, source := range map[string]ImageCompleteHistorySourceV1{"nil": nil, "typed_nil": typedNil} {
		t.Run(name, func(t *testing.T) {
			r := newCompleteRun(w, uint64(shape.records))
			got := assertOutcomePlannerRefusal(t, r, old, testOutcomeLocalInvariant, nil, func(reader *mdbx.Reader, account *mdbx.OperationAccount, _ *imageCompleteSourceView) imageCompleteDecision {
				in := r.input(reader, account)
				in.Source = newImageCompleteSourceView(source)
				_, _, err := in.CheckHistoryMDBX(r)
				return imageCompleteDecision{category: classifyImageCompleteRefusal(err), cause: err}
			})
			assertHistoryRefusal(t, got.PrimaryCause, imageHistoryInvalidInput, nil)
		})
	}
}

func testOutcomePlannerDecisions(t *testing.T, w *historyTestWorld, shape completeShape, old completeOld) {
	refuse := func(t *testing.T, want string, conversion *imageCompleteConversion, decision imageCompleteDecision) ImageCompleteOutcomeV1 {
		t.Helper()
		return assertOutcomePlannerRefusal(t, newCompleteRun(w, uint64(shape.records)), old, want, conversion, refuseOutcome(decision))
	}
	t.Run("target_match", func(t *testing.T) {
		_, refused := refuseImageCompleteTarget(imageCompleteTargetResult{verdict: imageCompleteTargetMatch}, nil, 1)
		logicalMDBXAssert(t, !refused, "a matching target was refused")
	})
	stale := refuseImageHistory(imageHistoryStaleGuard, nil)
	for _, tc := range []struct {
		name   string
		result imageCompleteTargetResult
		want   string
		names  string
	}{
		{"target_wrong", imageCompleteTargetResult{verdict: imageCompleteTargetWrong}, testOutcomeStoreIntegrity, "0x02"},
		{"target_local", imageCompleteTargetResult{verdict: imageCompleteTargetLocal}, testOutcomeLocalInvariant, "protected facts"},
		{"target_refused", imageCompleteTargetResult{verdict: imageCompleteTargetRefused, cause: stale}, testOutcomeStalePlan, "stale source guard"},
		{"target_canceled", imageCompleteTargetResult{verdict: imageCompleteTargetRefused, cause: refuseImageHistory(imageHistoryCanceled, context.Canceled)}, testOutcomeLocalCanceled, "canceled"},
		{"target_capacity", imageCompleteTargetResult{verdict: imageCompleteTargetRefused, cause: refuseImageHistory(imageHistoryCapacity, nil)}, testOutcomeStorageCapacity, "insufficient capacity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decision, refused := refuseImageCompleteTarget(tc.result, nil, 1)
			logicalMDBXAssert(t, refused, "a comparison without a match was not refused")
			got := refuse(t, tc.want, nil, decision)
			logicalMDBXAssert(t, strings.Contains(got.PrimaryCause.Error(), tc.names), "cause %q does not name %q", got.PrimaryCause, tc.names)
			logicalMDBXAssert(t, tc.result.cause == nil || any(got.PrimaryCause) == any(tc.result.cause), "the refused comparison lost its cause: %v", got.PrimaryCause)
		})
	}
	t.Run("overtaken", func(t *testing.T) { refuse(t, testOutcomeStalePlan, nil, newImageCompleteOvertakenDecision()) })
	t.Run("integrity_without_native_error", func(t *testing.T) {
		refuse(t, testOutcomeStoreIntegrity, nil, imageCompleteDecision{category: testOutcomeStoreIntegrity, cause: errors.New("persisted seed contradiction")})
	})
	t.Run("canonical_artifact_read", func(t *testing.T) {
		cause := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "get", Code: 5}
		refuse(t, testOutcomeCanonicalArtifactRead, nil, imageCompleteDecision{category: testOutcomeCanonicalArtifactRead, cause: cause})
	})
	t.Run("conversion_owns_envelope", func(t *testing.T) { testOutcomeConversionOwnership(t, w, shape, old) })
	t.Run("minimal_conversion", func(t *testing.T) {
		conversion := &imageCompleteConversion{activeTip: 720, envelope: mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: mdbx.StorageAuthorityVersionV1}, LagGenerationID: 2}}
		refuse(t, testOutcomeRecoveryArtifact, conversion, imageCompleteDecision{category: testOutcomeRecoveryArtifact, cause: errors.New("target damage"), conversion: conversion})
	})
}

// outcomeConversion returns a conversion that shares no memory with the one of another call.
func outcomeConversion() *imageCompleteConversion {
	return &imageCompleteConversion{envelope: testPopulatedTreeAuthority(), activeTip: 720, noInvalidityHandoffPending: true}
}

// testOutcomeConversionOwnership changes the envelope of the planner after the outcome was built.
func testOutcomeConversionOwnership(t *testing.T, w *historyTestWorld, shape completeShape, old completeOld) {
	r, cause, conversion := newCompleteRun(w, uint64(shape.records)), errors.New("target damage"), outcomeConversion()
	binding := outcomeBindingForWorld(w, "conversion", "owner-conversion", "scope-conversion", r.incarnation)
	got, _ := runImageCompleteOutcome(t, r, binding, nil, refuseOutcome(imageCompleteDecision{category: testOutcomeRecoveryArtifact, cause: cause, conversion: conversion}))
	mutateTreeAuthorityInPlace(&conversion.envelope)
	logicalMDBXAssert(t, !reflect.DeepEqual(conversion.envelope, testPopulatedTreeAuthority()), "the envelope of the planner did not change")
	want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, testOutcomeRecoveryArtifact, true)
	want.checkNative, want.checkPrimary, want.conversion = outcomeExpectSameErr(cause), outcomeExpectSameErr(cause), outcomeConversion()
	assertImageCompleteOutcome(t, got, want)
	assertOutcomeNextNativeCall(t, w, binding, got)
	logicalMDBXAssert(t, readCompleteOld(t, w) == old, "the conversion changed the stored state")
}

func testOutcomeEntryGate(t *testing.T, w *historyTestWorld, old completeOld) {
	binding := outcomeBindingForWorld(w, "entry-gate", "owner-gate", "scope-gate", 1)
	entered := false
	attempt := func(account *mdbx.OperationAccount) imageCompleteNativeReturn {
		native := imageCompleteNativeReturn{usableBefore: w.store.IsOpenV1()}
		native.truth, native.stage, native.index, native.err = w.store.UpdateImageV1(account, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			entered = true
			return mdbx.TreeImagePublicationV1{}, errHistoryStop
		})
		native.usableAfter = w.store.IsOpenV1()
		return native
	}
	check := func(t *testing.T, native imageCompleteNativeReturn, category string, refusal outcomeEngine) {
		t.Helper()
		got := projectOutcome(t, binding, nil, nil, native)
		logicalMDBXAssert(t, !entered, "the refused call entered its planner")
		want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, category, true)
		want.checkNative, want.checkPrimary = outcomeExpectEngines(refusal), outcomeExpectSameErr(got.NativeErr)
		assertImageCompleteOutcome(t, got, want)
		assertOutcomeNextNativeCall(t, w, binding, got)
		logicalMDBXAssert(t, readCompleteOld(t, w) == old, "the refused call changed the stored state")
	}
	t.Run("no_account", func(t *testing.T) {
		check(t, attempt(nil), testOutcomeLocalInvariant, outcomeEngine{mdbx.EngineInvalidInput, "update", 22})
	})
	t.Run("running_update", func(t *testing.T) {
		var inner imageCompleteNativeReturn
		var innerErr, outerErr error
		opErr := w.owner.WithOperation(mdbx.LaneOperation, func(outer *mdbx.OperationAccount) error {
			_, _, _, outerErr = w.store.UpdateImageV1(outer, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
				innerErr = w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
					inner = attempt(account)
					return nil
				})
				return mdbx.TreeImagePublicationV1{}, errHistoryStop
			})
			return nil
		})
		logicalMDBXAssert(t, allImageChecks(opErr == nil, innerErr == nil, any(outerErr) == any(errHistoryStop)), "running update: %v %v %v", opErr, innerErr, outerErr)
		check(t, inner, testOutcomeStorageConcur, outcomeEngine{mdbx.EngineConcurrency, "update", -30778})
	})
}

// testOutcomeNoNativeCall builds outcomes beside the open and the closed store of w and makes the next native call directly after each one.
func testOutcomeNoNativeCall(t *testing.T, w *historyTestWorld, old completeOld) {
	binding := outcomeBindingForWorld(w, "no-native", "owner-none", "scope-none", 1)
	check := func(label string, usable bool) {
		for _, category := range []string{testOutcomeLocalCanceled, testOutcomeStorageCapacity, testOutcomeLocalInvariant, testOutcomeStoreIntegrity} {
			t.Run(label+"/"+category, func(t *testing.T) {
				cause := errors.New("refused before the native call")
				want := outcomeBuildExpect(binding, 0, 0, category, usable)
				want.hasRawTruth, want.index = false, 0
				want.checkNative, want.checkPrimary = outcomeExpectNilErr, outcomeExpectSameErr(cause)
				got := newImageCompleteNoNativeOutcome(binding, w.store, imageCompleteDecision{category: category, cause: cause})
				assertImageCompleteOutcome(t, got, want)
				if usable {
					assertOutcomeNextNativeCall(t, w, binding, got)
					logicalMDBXAssert(t, readCompleteOld(t, w) == old, "the refusal changed the stored state")
					return
				}
				native, entered := outcomeNextCall(t, w)
				logicalMDBXAssert(t, allImageChecks(!entered, !native.usableBefore, !native.usableAfter), "the closed store took a call: entered=%t %+v", entered, native)
				logicalMDBXAssert(t, allImageChecks(native.truth == mdbx.CommitTruthOld, native.stage == mdbx.UpdateStagePrewrite, native.index == -1), "closed store tuple: %+v", native)
				outcomeExpectEngine(mdbx.EngineInvalidInput, "update", 22)(t, native.err)
			})
		}
	}
	check("open", true)
	logicalMDBXAssert(t, w.store.Close() == nil, "close store")
	check("closed", false)
}

// TestImageCompleteOutcomeSourceGuard verifies that the guard state read directly after a source error decides, not a later one.
func TestImageCompleteOutcomeSourceGuard(t *testing.T) {
	w := completeBase720.world(t, 0xe5)
	for _, tc := range []struct {
		name    string
		replace bool // change the incarnation instead of revoking the guard
		late    bool // after the pass ended with the error, before the native return
		want    string
	}{
		{"revoked_at_error", false, false, testOutcomeStalePlan},
		{"replaced_at_error", true, false, testOutcomeStalePlan},
		{"revoked_after_error", false, true, testOutcomeRecoveryArtifact},
		{"replaced_after_error", true, true, testOutcomeRecoveryArtifact},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newCompleteRun(w, uint64(completeBase720.records))
			old, start, changed := r.begin(t), r.incarnation, 0
			change := func(late bool) {
				if late != tc.late {
					return
				}
				changed++
				if tc.replace {
					r.incarnation = start + 1
				} else {
					r.revoked = true
				}
			}
			use := outcomeWrapReplayPass(func(int) {
				r.lookup = func() error {
					change(false)
					return io.ErrUnexpectedEOF
				}
			}, func(int) { change(true) })
			binding := outcomeBindingForWorld(w, tc.name, "owner-guard", "scope-guard", start)
			got, _ := runImageCompleteOutcome(t, r, binding, use, nil)
			logicalMDBXAssert(t, changed == 1, "guard changes = %d, want 1", changed)
			want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, tc.want, true)
			want.checkNative, want.checkPrimary = outcomeExpectSameErr(io.ErrUnexpectedEOF), outcomeExpectSameErr(io.ErrUnexpectedEOF)
			assertImageCompleteOutcome(t, got, want)
			assertOutcomeNextNativeCall(t, w, binding, got)
			logicalMDBXAssert(t, readCompleteOld(t, w) == old, "the source error changed the stored state")
		})
	}
}

// outcomeFixedBinding names an attempt whose outcome is projected without a store.
func outcomeFixedBinding() imageCompleteOutcomeBinding {
	return imageCompleteOutcomeBinding{
		attempt: "attempt-fixed", owner: "owner-fixed", databaseID: testHashByte(0xe6), scope: "scope-fixed", startIncarnation: 3,
		destination: ImageDestinationV1{DatabaseID: testHashByte(0xe6), ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4},
		cursor:      ImageTailCursorV1{Height: 720, BlockHash: testHashByte(0x72)},
	}
}

// outcomeLostReturn is a native return with index -1 that lost a store which was usable before it.
func outcomeLostReturn(truth mdbx.CommitTruth, stage mdbx.UpdateStage, err error) imageCompleteNativeReturn {
	return imageCompleteNativeReturn{usableBefore: true, truth: truth, stage: stage, index: -1, err: err}
}

// TestImageCompleteOutcomePrecommitMatrix projects typed native errors before and after the first write. It claims nothing about their producer.
func TestImageCompleteOutcomePrecommitMatrix(t *testing.T) {
	owner, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "create owner: %v", err)
	native := func(class mdbx.EngineClass, diagnostic string) error {
		return &mdbx.EngineError{Class: class, Operation: "update", Code: -1, Diagnostic: diagnostic}
	}
	for _, tc := range []struct {
		name                   string
		err                    error
		prewrite, writeStarted string
	}{
		{"integrity", native(mdbx.EngineIntegrity, ""), testOutcomeStoreIntegrity, testOutcomeStoreIntegrity},
		{"integrity_with_cause", &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "update", Code: -30796, Diagnostic: "invalid tree native representation", Cause: errors.New("schema")}, testOutcomeStoreIntegrity, testOutcomeStoreIntegrity},
		{"write_snapshot_mismatch", native(mdbx.EngineStateMismatch, "OLD/write snapshot mismatch"), testOutcomeStalePlan, testOutcomeLocalInvariant},
		{"other_state_mismatch", native(mdbx.EngineStateMismatch, "final update image mismatch"), testOutcomeLocalInvariant, testOutcomeLocalInvariant},
		{"foreign_class_with_snapshot_diagnostic", native(mdbx.EngineLocalInvariant, "OLD/write snapshot mismatch"), testOutcomeLocalInvariant, testOutcomeLocalInvariant},
		{"local_invariant", native(mdbx.EngineLocalInvariant, ""), testOutcomeLocalInvariant, testOutcomeLocalInvariant},
		{"invalid_input", native(mdbx.EngineInvalidInput, ""), testOutcomeLocalInvariant, testOutcomeLocalInvariant},
		{"capacity", native(mdbx.EngineCapacity, ""), testOutcomeStorageCapacity, testOutcomePrecommit},
		{"reservation_capacity", outcomeReservationCapacityError(t, owner), testOutcomeStorageCapacity, testOutcomePrecommit},
		{"concurrency", native(mdbx.EngineConcurrency, ""), testOutcomeStorageConcur, testOutcomePrecommit},
		{"transaction", native(mdbx.EngineTransaction, ""), testOutcomeStorageTxn, testOutcomePrecommit},
		{"io", native(mdbx.EngineIO, ""), testOutcomeStorageIO, testOutcomePrecommit},
	} {
		for stage, category := range map[mdbx.UpdateStage]string{mdbx.UpdateStagePrewrite: tc.prewrite, mdbx.UpdateStageWriteStartedDefinitelyPrecommit: tc.writeStarted} {
			t.Run(fmt.Sprintf("%s_stage_%d", tc.name, stage), func(t *testing.T) {
				binding := outcomeFixedBinding()
				want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, stage, category, false)
				want.checkNative, want.checkPrimary = outcomeExpectSameErr(tc.err), outcomeExpectSameErr(tc.err)
				assertImageCompleteOutcome(t, projectOutcome(t, binding, nil, nil, outcomeLostReturn(mdbx.CommitTruthOld, stage, tc.err)), want)
			})
		}
	}
}

type (
	outcomeSliceErr   struct{ data []byte }
	outcomePayloadErr struct{ payload any }
	outcomePairErr    [2]outcomePayloadErr
	outcomeFuncErr    func() string
	outcomeTableErr   map[string]error
	outcomeMultiErr   []error
	outcomeNumberErr  struct {
		number float64
		parts  []error
	}
	outcomeDeadline   struct{}
	outcomeStubSource struct {
		incarnation uint64
		revoked     bool
		errs        []error // by lookup
		reads       int     // of the guard and the incarnation
	}
)

func (outcomeSliceErr) Error() string        { return "slice error" }
func (outcomePayloadErr) Error() string      { return "payload error" }
func (outcomePairErr) Error() string         { return "pair error" }
func (e outcomeFuncErr) Error() string       { return e() }
func (outcomeTableErr) Error() string        { return "table error" }
func (outcomeMultiErr) Error() string        { return "multi error" }
func (e outcomeMultiErr) Unwrap() []error    { return e }
func (outcomeNumberErr) Error() string       { return "number error" }
func (e outcomeNumberErr) Unwrap() []error   { return e.parts }
func (outcomeDeadline) Error() string        { return "own deadline" }
func (outcomeDeadline) Is(target error) bool { return any(target) == any(context.DeadlineExceeded) }

// outcomeSpan names the elements that s refers to, its length and its capacity.
func outcomeSpan[T any](s []T) [3]uintptr {
	return [3]uintptr{reflect.ValueOf(s).Pointer(), uintptr(len(s)), uintptr(cap(s))}
}

func (e outcomeSliceErr) identity() any { return outcomeSpan(e.data) }
func (e outcomeMultiErr) identity() any { return outcomeSpan(e) }
func (e outcomePairErr) identity() any  { return [2]any{e[0].identity(), e[1].identity()} }
func (e outcomeFuncErr) identity() any  { return reflect.ValueOf(e).Pointer() }
func (e outcomeTableErr) identity() any { return reflect.ValueOf(e).Pointer() }
func (e outcomeNumberErr) identity() any {
	return [2]any{math.Float64bits(e.number), outcomeSpan(e.parts)}
}

func (e outcomePayloadErr) identity() any {
	switch held := e.payload.(type) {
	case error:
		return outcomeIdentity(held)
	case []byte:
		return outcomeSpan(held)
	case [0]func():
		return "no functions"
	case float32:
		return math.Float32bits(held)
	case float64:
		return math.Float64bits(held)
	case complex64:
		return [2]uint32{math.Float32bits(real(held)), math.Float32bits(imag(held))}
	case complex128:
		return [2]uint64{math.Float64bits(real(held)), math.Float64bits(imag(held))}
	default:
		return held
	}
}

func (s *outcomeStubSource) IncarnationV1() uint64 {
	s.reads++
	return s.incarnation
}

func (s *outcomeStubSource) GuardCurrentV1() bool {
	s.reads++
	return !s.revoked
}

func (s *outcomeStubSource) QualifiedHeaderAtV1(height uint64) (ImageCompleteHeaderFactV1, error) {
	err := s.errs[0]
	s.errs = s.errs[1:]
	return ImageCompleteHeaderFactV1{Height: height}, err
}

// failedOutcomeView returns the view of a source at the given incarnation whose first lookup returned err.
func failedOutcomeView(t *testing.T, incarnation uint64, err error) *imageCompleteSourceView {
	t.Helper()
	view := newImageCompleteSourceView(&outcomeStubSource{incarnation: incarnation, errs: []error{err}})
	_, got := view.QualifiedHeaderAtV1(0)
	logicalMDBXAssert(t, got != nil, "the view dropped the source error")
	return view
}

// TestImageCompleteOutcomeSourceView verifies unchanged forwarding, the first error and one read of the guard directly after it.
func TestImageCompleteOutcomeSourceView(t *testing.T) {
	first, second := errors.New("first"), errors.New("second")
	stub := &outcomeStubSource{incarnation: 4, errs: []error{nil, first, second}}
	view := newImageCompleteSourceView(stub)
	incarnation, current := view.IncarnationV1(), view.GuardCurrentV1()
	logicalMDBXAssert(t, allImageChecks(incarnation == 4, current, stub.reads == 2), "the view did not forward the guard")
	stub.incarnation, stub.revoked = 7, true
	incarnation, current = view.IncarnationV1(), view.GuardCurrentV1()
	logicalMDBXAssert(t, allImageChecks(incarnation == 7, !current, stub.reads == 4), "the view kept an earlier guard")
	stub.incarnation, stub.revoked = 4, false
	for i, tc := range []struct {
		err   error
		first error
		reads int
	}{{nil, nil, 4}, {first, first, 6}, {second, first, 6}} {
		fact, err := view.QualifiedHeaderAtV1(uint64(i) + 5)
		logicalMDBXAssert(t, allImageChecks(fact.Height == uint64(i)+5, any(err) == any(tc.err)), "lookup %d returned (%d,%v)", i, fact.Height, err)
		logicalMDBXAssert(t, allImageChecks(any(view.firstErr) == any(tc.first), stub.reads == tc.reads), "lookup %d kept %v after %d guard reads", i, view.firstErr, stub.reads)
		stub.incarnation, stub.revoked = 4+uint64(i), i > 0
	}
	logicalMDBXAssert(t, allImageChecks(view.guardCurrent, view.incarnation == 4), "a later state replaced the guard of the first error: %t %d", view.guardCurrent, view.incarnation)
}

// TestImageCompleteOutcomeCauses verifies the origin of the first cause and the split of joined and wrapped native errors on projected returns.
func TestImageCompleteOutcomeCauses(t *testing.T) {
	t.Run("undivided", testOutcomeUndividedCauses)
	t.Run("foreign_value", testOutcomeForeignValue)
	t.Run("context_inside_source", testOutcomeContextInsideSource)
	t.Run("commit_before_crossing", testOutcomeCommitBeforeCrossing)
	t.Run("crossed", testOutcomeCrossedCauses)
	t.Run("unusable_before", testOutcomeUnusableBefore)
}

// testOutcomeUndividedCauses gives errors of several forms to a source and to a decision, alone and with the cleanup errors that the native owner adds,
// and to a source that ends the readback after a possible crossing.
func testOutcomeUndividedCauses(t *testing.T) {
	inner := &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30793}
	bare := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "close", Code: 5}
	abortForm := &mdbx.EngineError{Class: mdbx.EngineLocalInvariant, Operation: "abort", Code: -30416, Cause: inner}
	commitForm := &mdbx.CommitError{Cause: bare, Truth: mdbx.CommitTruthNew, ReadbackCause: inner}
	nan := math.NaN()
	forms := []struct {
		name string
		err  error
	}{
		{"engine", inner},
		{"native_abort", abortForm},
		{"native_close", bare},
		{"native_commit", commitForm},
		{"joined", errors.Join(inner, bare)},
		{"joined_native_abort", errors.Join(inner, abortForm)},
		{"own_is_method", syscall.EIO},
		{"slice_field", outcomeSliceErr{[]byte("x")}},
		{"slice_payload", outcomePairErr{{1}, {outcomeSliceErr{[]byte("x")}}}},
		{"multi", outcomeMultiErr{inner, bare}},
		{"map", outcomeTableErr{"x": inner}},
		{"function", outcomeFuncErr(func() string { return "function error" })},
		{"empty_function_array", outcomePayloadErr{[0]func(){}}},
		{"nan_float32", outcomePayloadErr{float32(nan)}},
		{"nan_float64", outcomePayloadErr{nan}},
		{"nan_complex64", outcomePayloadErr{complex64(complex(nan, 1))}},
		{"nan_complex128", outcomePayloadErr{complex(1, nan)}},
		{"nan_in_array", outcomePairErr{{nan}, {inner}}},
		{"nan_with_parts", outcomeNumberErr{nan, []error{inner, bare}}},
		{"nan_without_parts", outcomeNumberErr{number: nan}},
	}
	abort := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "abort", Code: 5}
	otherAbort := &mdbx.EngineError{Class: mdbx.EngineTransaction, Operation: "abort", Code: -1}
	thread := &mdbx.EngineError{Class: mdbx.EngineLocalInvariant, Operation: "abort", Code: -30416, Diagnostic: "foreign thread", ReopenRequired: true, TreeObservation: &mdbx.TreeObservationV1{Generation: 3}}
	busy := &mdbx.EngineError{Class: mdbx.EngineConcurrency, Operation: "close", Code: -30778, Diagnostic: "blocked close", ReopenRequired: true}
	places := []struct {
		name    string
		wrapper *mdbx.EngineError // around the cause and the errors behind it
		behind  []error
	}{
		{"alone", nil, nil},
		{"before_abort", nil, []error{abort}},
		{"before_two_aborts", nil, []error{otherAbort, abort}},
		{"inside_abort", thread, nil},
		{"inside_close_before_abort", busy, []error{abort}},
	}
	t.Run("decided_without_source", func(t *testing.T) {
		binding, raw := outcomeFixedBinding(), errors.Join(inner, abort)
		want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, testOutcomeCanonicalArtifactRead, false)
		want.checkNative, want.checkPrimary, want.checkCleanup = outcomeExpectSameErr(raw), outcomeExpectSameErr(inner), outcomeExpectSameErr(abort)
		decision := &imageCompleteDecision{category: testOutcomeCanonicalArtifactRead, cause: inner}
		assertImageCompleteOutcome(t, projectOutcome(t, binding, nil, decision, outcomeLostReturn(mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, raw)), want)
	})
	for _, form := range forms {
		same := outcomeExpectSameErr(form.err)
		t.Run(form.name+"/readback_alone", func(t *testing.T) { testOutcomeUndividedReadback(t, form.err, form.err, same, outcomeExpectNilErr) })
		t.Run(form.name+"/readback_before_two_aborts", func(t *testing.T) {
			testOutcomeUndividedReadback(t, form.err, errors.Join(errors.Join(form.err, otherAbort), abort), same, outcomeExpectCleanup(nil, otherAbort, abort))
		})
		for _, place := range places {
			for _, decided := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/decided_%t", form.name, place.name, decided), func(t *testing.T) {
					binding, raw, category := outcomeFixedBinding(), form.err, testOutcomeRecoveryArtifact
					if place.behind != nil {
						raw = errors.Join(append([]error{form.err}, place.behind...)...)
					}
					if place.wrapper != nil {
						wrapper := *place.wrapper
						wrapper.Cause = raw
						raw = &wrapper
					}
					view, decision := failedOutcomeView(t, binding.startIncarnation, form.err), (*imageCompleteDecision)(nil)
					if decided {
						category = testOutcomeCanonicalArtifactRead
						view = failedOutcomeView(t, binding.startIncarnation, errors.New("source error before the decision"))
						decision = &imageCompleteDecision{category: category, cause: form.err}
					}
					want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, category, false)
					want.checkNative, want.checkPrimary = outcomeExpectSameErr(raw), same
					if place.wrapper != nil || place.behind != nil {
						want.checkCleanup = outcomeExpectCleanup(place.wrapper, place.behind...)
					}
					assertImageCompleteOutcome(t, projectOutcome(t, binding, view, decision, outcomeLostReturn(mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, raw)), want)
				})
			}
		}
	}
}

// testOutcomeUndividedReadback projects readback behind a commit error whose readback ended with source.
func testOutcomeUndividedReadback(t *testing.T, source, readback error, checkReadback, checkCleanup func(testing.TB, error)) {
	binding := outcomeFixedBinding()
	commit := &mdbx.EngineError{Class: mdbx.EngineCapacity, Operation: "update", Code: 28}
	raw := &mdbx.CommitError{Cause: commit, Truth: mdbx.CommitTruthUnknown, ReadbackCause: readback}
	want := outcomeBuildExpect(binding, mdbx.CommitTruthUnknown, mdbx.UpdateStageCommitMayHaveCrossed, testOutcomePersistUnknown, false)
	want.checkNative, want.checkPrimary = outcomeExpectSameErr(raw), outcomeExpectSameErr(commit)
	want.checkReadback, want.checkCleanup = checkReadback, checkCleanup
	native := outcomeLostReturn(mdbx.CommitTruthUnknown, mdbx.UpdateStageCommitMayHaveCrossed, raw)
	assertImageCompleteOutcome(t, projectOutcome(t, binding, failedOutcomeView(t, binding.startIncarnation, source), nil, native), want)
}

// testOutcomeForeignValue returns a cause of the type of the source error with another value. It is no source error.
func testOutcomeForeignValue(t *testing.T) {
	data, nan := []byte("xy"), math.NaN()
	for _, tc := range []struct {
		name            string
		source, foreign error
	}{
		{"engine", &mdbx.EngineError{Class: mdbx.EngineInvalidInput, Operation: "update", Code: 22}, &mdbx.EngineError{Class: mdbx.EngineInvalidInput, Operation: "update", Code: 22}},
		{"slice_field", outcomeSliceErr{[]byte("x")}, outcomeSliceErr{[]byte("x")}},
		{"slice_length", outcomeSliceErr{data}, outcomeSliceErr{data[:1]}},
		{"slice_payload", outcomePairErr{{1}, {[]byte("x")}}, outcomePairErr{{2}, {[]byte("x")}}},
		{"slice_capacity", outcomeSliceErr{data[:1:1]}, outcomeSliceErr{data[:1:2]}},
		{"map", outcomeTableErr{}, outcomeTableErr{}},
		{"payload_type", outcomePayloadErr{outcomePayloadErr{1}}, outcomePayloadErr{struct{ payload any }{1}}},
		{"nan_beside_other_part", outcomePairErr{{nan}, {1}}, outcomePairErr{{nan}, {2}}},
		{"nan_bits", outcomePayloadErr{math.Float64frombits(0x7ff8000000000001)}, outcomePayloadErr{math.Float64frombits(0x7ff8000000000002)}},
		{"zero_sign", outcomePayloadErr{0.0}, outcomePayloadErr{math.Copysign(0, -1)}},
		{"real_part", outcomePayloadErr{complex(1, 3)}, outcomePayloadErr{complex(2, 3)}},
		{"imaginary_part", outcomePayloadErr{complex(1, 2)}, outcomePayloadErr{complex(1, 3)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := outcomeFixedBinding()
			got := projectOutcome(t, binding, failedOutcomeView(t, binding.startIncarnation, tc.source), nil, outcomeLostReturn(mdbx.CommitTruthOld, mdbx.UpdateStagePrewrite, tc.foreign))
			logicalMDBXAssert(t, got.Category == testOutcomeLocalInvariant, "another value was taken for the source error: %q", got.Category)
		})
	}
}

// testOutcomeContextInsideSource finds a context error at a great depth, in one of several parts and through an own Is method, before the lost guard.
func testOutcomeContextInsideSource(t *testing.T) {
	deep := context.Canceled
	for range 100 {
		deep = fmt.Errorf("wrapped: %w", deep)
	}
	integrity := &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30793}
	for name, err := range map[string]error{
		"deep": deep, "joined": errors.Join(integrity, context.DeadlineExceeded), "own_is_method": outcomeDeadline{},
		"native_form": &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30793, Cause: context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			binding := outcomeFixedBinding()
			want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, testOutcomeLocalCanceled, false)
			want.checkNative, want.checkPrimary = outcomeExpectSameErr(err), outcomeExpectSameErr(err)
			native := outcomeLostReturn(mdbx.CommitTruthOld, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, err)
			assertImageCompleteOutcome(t, projectOutcome(t, binding, failedOutcomeView(t, binding.startIncarnation+1, err), nil, native), want)
		})
	}
}

// testOutcomeCommitBeforeCrossing projects two commit errors that exclude a crossing and have a failed abort behind them.
func testOutcomeCommitBeforeCrossing(t *testing.T) {
	abort := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "abort", Code: 5}
	for _, tc := range []struct {
		class mdbx.EngineClass
		want  string
	}{{mdbx.EngineTransaction, testOutcomePrecommit}, {mdbx.EngineIntegrity, testOutcomeStoreIntegrity}} {
		t.Run(string(tc.class), func(t *testing.T) {
			binding, cause := outcomeFixedBinding(), &mdbx.EngineError{Class: tc.class, Operation: "update", Code: -1}
			raw := &mdbx.CommitError{Cause: cause, Truth: mdbx.CommitTruthOld, ReadbackCause: abort}
			want := outcomeBuildExpect(binding, mdbx.CommitTruthOld, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, tc.want, false)
			want.checkNative, want.checkPrimary, want.checkCleanup = outcomeExpectSameErr(raw), outcomeExpectSameErr(cause), outcomeExpectSameErr(abort)
			native := outcomeLostReturn(mdbx.CommitTruthOld, mdbx.UpdateStageWriteStartedDefinitelyPrecommit, raw)
			assertImageCompleteOutcome(t, projectOutcome(t, binding, nil, nil, native), want)
		})
	}
}

// testOutcomeCrossedCauses separates the readback from the aborts of the readback and OLD snapshots and from the close of the store.
func testOutcomeCrossedCauses(t *testing.T) {
	commit := &mdbx.EngineError{Class: mdbx.EngineCapacity, Operation: "update", Code: 28}
	source := &mdbx.EngineError{Class: mdbx.EngineLocalInvariant, Operation: "abort", Code: -30416}
	read := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "update", Code: 5}
	readAbort := &mdbx.EngineError{Class: mdbx.EngineTransaction, Operation: "abort", Code: -1}
	oldAbort := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "abort", Code: 5}
	closed := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "close", Code: 6}
	blocked := &mdbx.EngineError{Class: mdbx.EngineConcurrency, Operation: "close", Code: -30778, Diagnostic: "blocked close", ReopenRequired: true, Cause: &mdbx.CommitError{Cause: commit, Truth: mdbx.CommitTruthOld}}
	aborts := outcomeExpectCleanup(nil, readAbort, oldAbort)
	for _, tc := range []struct {
		name              string
		raw               error
		truth             mdbx.CommitTruth
		category          string
		primary, readback error
		cleanup           func(testing.TB, error)
	}{
		{"source_in_abort_form", &mdbx.CommitError{Cause: commit, Truth: mdbx.CommitTruthUnknown, ReadbackCause: errors.Join(errors.Join(source, readAbort), oldAbort)}, mdbx.CommitTruthUnknown, testOutcomePersistUnknown, commit, source, aborts},
		{"failed_read", &mdbx.CommitError{Cause: commit, Truth: mdbx.CommitTruthUnknown, ReadbackCause: errors.Join(errors.Join(read, readAbort), oldAbort)}, mdbx.CommitTruthUnknown, testOutcomePersistUnknown, commit, read, aborts},
		{"complete_read", &mdbx.CommitError{Cause: commit, Truth: mdbx.CommitTruthNew, ReadbackCause: errors.Join(readAbort, oldAbort)}, mdbx.CommitTruthNew, testOutcomePersistNew, commit, nil, aborts},
		{"definite_commit", errors.Join(&mdbx.CommitError{Cause: oldAbort, Truth: mdbx.CommitTruthNew}, closed), mdbx.CommitTruthNew, testOutcomePersistNew, nil, nil, outcomeExpectCleanup(nil, oldAbort, closed)},
		{"blocked_close", blocked, mdbx.CommitTruthOld, testOutcomePersistOld, commit, nil, outcomeExpectCleanup(blocked)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding := outcomeFixedBinding()
			want := outcomeBuildExpect(binding, tc.truth, mdbx.UpdateStageCommitMayHaveCrossed, tc.category, false)
			want.checkNative, want.checkPrimary = outcomeExpectSameErr(tc.raw), outcomeExpectSameErr(tc.primary)
			want.checkReadback, want.checkCleanup = outcomeExpectSameErr(tc.readback), tc.cleanup
			native := outcomeLostReturn(tc.truth, mdbx.UpdateStageCommitMayHaveCrossed, tc.raw)
			assertImageCompleteOutcome(t, projectOutcome(t, binding, failedOutcomeView(t, binding.startIncarnation, source), nil, native), want)
		})
	}
}

// testOutcomeUnusableBefore projects retained errors of a store that was unusable before the call, also beside a decision and a source error.
func testOutcomeUnusableBefore(t *testing.T) {
	cause := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "get", Code: 5}
	abortForm := &mdbx.EngineError{Class: mdbx.EngineLocalInvariant, Operation: "abort", Code: -30416, Cause: cause}
	for name, retained := range map[string]error{
		"native_abort": abortForm, "joined": errors.Join(cause, abortForm),
		"commit": &mdbx.CommitError{Cause: cause, Truth: mdbx.CommitTruthNew, ReadbackCause: abortForm},
	} {
		t.Run(name, func(t *testing.T) {
			binding := outcomeFixedBinding()
			decision := &imageCompleteDecision{category: testOutcomeStoreIntegrity, cause: cause, conversion: outcomeConversion()}
			native := imageCompleteNativeReturn{truth: mdbx.CommitTruthNew, stage: mdbx.UpdateStagePrewrite, index: -1, err: retained}
			assertImageCompleteOutcome(t, projectOutcome(t, binding, failedOutcomeView(t, binding.startIncarnation, cause), decision, native), outcomeExpect{
				binding: binding, hasRawTruth: true, rawTruth: mdbx.CommitTruthNew, stage: mdbx.UpdateStagePrewrite, index: -1,
				checkNative: outcomeExpectSameErr(retained), checkPrimary: outcomeExpectSameErr(retained),
				checkReadback: outcomeExpectNilErr, checkCleanup: outcomeExpectNilErr,
			})
		})
	}
}
