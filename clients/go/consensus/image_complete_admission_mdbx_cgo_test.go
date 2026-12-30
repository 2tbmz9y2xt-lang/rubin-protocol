//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"math"
	"math/big"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	admissionOwner                = "admission-owner"
	admissionScope                = "admission-scope"
	admissionOtherRetained        = 1 << 20 // retained needs beside the seeds, indexes, headers and bodies
	admissionPrefixBytes          = 547     // 3 of status, 464 of the intent, 32 of the database and 6*8 of the generations and counts
	admissionIntentAt             = 3
	admissionDatabaseAt           = 467
	admissionGenerationsAt        = 499
	admissionOldPair              = "old pair"
	admissionOldRetained   uint64 = 5_000
	admissionOldPhysical   uint64 = 4_096
)

type (
	// admissionWorld is a stored world with a form of its requests. Its name is that of the stored shape, ordinary for PRUNED without a replacement, or the
	// one that archived gives. Its authority holds the bytes at key 0x02.
	admissionWorld struct {
		*historyTestWorld
		name    string
		archive bool // the original of a request has the profile ARCHIVE
	}
	// admissionTokenList holds the tokens of a request, which sameAdmissionToken compares.
	admissionTokenList []any
	// admissionNil, admissionNilFunc, admissionNilMap and admissionNilList are contexts, sources and errors of four nilable kinds that are no pointer.
	// Their nil values answer like a live one. Two nil values of one of the last three types cannot be compared with ==.
	admissionNil     chan struct{}
	admissionNilFunc func()
	admissionNilMap  map[int]int
	admissionNilList []byte
	// admissionCall is one call of the admission. Its run serves as context, source and clock and records their calls.
	admissionCall struct {
		t       *testing.T
		run     *historyRun
		ctx     context.Context
		request *ImageCompleteRequestV1
		after   *ImageCompleteRequestV1 // the request as the first callback left it, when the test changed it there
	}
	// admissionCase edits a complete request and names the required result. An empty category requires an admission.
	admissionCase struct {
		name     string
		item     func(*ImageCompleteRequestV1) // runs before the proof of room is made for the request
		lawful   func(*ImageCompleteRequestV1) // runs after it and stays in the repeated call
		change   func(*ImageCompleteRequestV1) // runs after lawful, before edit and within, and is left out of the repeated call
		edit     func(*admissionCall)
		within   func(c *admissionCall, judge func()) // runs judge once after edit
		unusable bool                                 // a refusal reports the store of the request as unusable
		category string
		cause    func(testing.TB, error)
		calls    []string
		record   *ImageSourceIntentV1          // the admitted outer record, when it is not that of the world
		kept     func(*ImageCompleteRequestV1) // edits the facts that the admitted copy must have, when they are not those given
	}
	// admissionLater adds a condition that a later step refuses, or none when it is alone. holds reports whether the finished call still has it.
	admissionLater struct {
		name  string
		edit  func(*admissionCall)
		holds func(*admissionCall) bool
	}
	admissionRow struct {
		name   string
		change func(*ImageCompleteRequestV1)
	}
)

var (
	admissionRead = []string{"incarnation"}
	// The incarnation read with the arguments and one poll.
	admissionPolled = []string{"incarnation", "done", "context", "guard", "incarnation", "context", "clock", "context", "guard", "incarnation"}

	admissionAlone     = admissionLater{"alone", func(*admissionCall) {}, func(*admissionCall) bool { return true }}
	admissionOvertaken = admissionLater{
		"before_lawful_change", func(c *admissionCall) { c.request.Current, c.request.Overtaken = false, true },
		func(c *admissionCall) bool { return c.request != nil && !c.request.Current && c.request.Overtaken },
	}
	admissionZeroBound = admissionLater{
		"before_zero_bound", func(c *admissionCall) { c.request.RecordBound = 0 },
		func(c *admissionCall) bool { return c.request != nil && c.request.RecordBound == 0 },
	}
	admissionZeroLimits = admissionLater{
		"before_zero_limits", func(c *admissionCall) {
			c.request.Input.Limits, c.request.WalkLimits = ImageCompleteHistoryLimitsV1{}, ImageSeedWalkLimitsV1{}
		},
		func(c *admissionCall) bool {
			return c.request != nil && c.request.Input.Limits == ImageCompleteHistoryLimitsV1{} && c.request.WalkLimits == ImageSeedWalkLimitsV1{}
		},
	}
	admissionCanceled = admissionLater{
		"before_canceled_context", func(c *admissionCall) { c.run.end(context.Canceled) },
		func(c *admissionCall) bool { return c.ctx == context.Context(c.run) && c.run.err != nil },
	}
	admissionShort = admissionLater{
		"before_short_physical", func(c *admissionCall) { c.request.Room.Proof.Physical.Available-- },
		func(c *admissionCall) bool {
			return c.request != nil && c.request.Room.Proof != nil && admissionUnion(c.request.Room.Proof.Physical.Needs).Available == c.request.Room.Proof.Physical.Available+1
		},
	}
	admissionNoSpace = admissionLater{
		"before_no_available_bytes", func(c *admissionCall) {
			c.request.Room.Proof.Retained.Available, c.request.Room.Proof.Physical.Available = 0, 0
		},
		func(c *admissionCall) bool {
			return c.request.Room.Proof.Retained.Available == 0 && c.request.Room.Proof.Physical.Available == 0
		},
	}
)

func (admissionNil) Deadline() (deadline time.Time, ok bool) { return deadline, false }
func (admissionNil) Done() <-chan struct{}                   { return nil }
func (admissionNil) Err() error                              { return nil }
func (admissionNil) Value(any) any                           { return nil }
func (admissionNil) IncarnationV1() uint64                   { return 7 }
func (admissionNil) GuardCurrentV1() bool                    { return true }
func (admissionNil) Error() string                           { return "nil channel" }
func (admissionNilFunc) Error() string                       { return "nil func" }
func (admissionNilMap) Error() string                        { return "nil map" }
func (admissionNilList) Error() string                       { return "nil list" }
func (admissionNil) QualifiedHeaderAtV1(uint64) (fact ImageCompleteHeaderFactV1, err error) {
	return fact, err
}

func (admissionNilFunc) Deadline() (deadline time.Time, ok bool) { return deadline, false }
func (admissionNilFunc) Done() <-chan struct{}                   { return nil }
func (admissionNilFunc) Err() error                              { return nil }
func (admissionNilFunc) Value(any) any                           { return nil }
func (admissionNilFunc) IncarnationV1() uint64                   { return 7 }
func (admissionNilFunc) GuardCurrentV1() bool                    { return true }
func (admissionNilFunc) QualifiedHeaderAtV1(uint64) (fact ImageCompleteHeaderFactV1, err error) {
	return fact, err
}

func (admissionNilMap) Deadline() (deadline time.Time, ok bool) { return deadline, false }
func (admissionNilMap) Done() <-chan struct{}                   { return nil }
func (admissionNilMap) Err() error                              { return nil }
func (admissionNilMap) Value(any) any                           { return nil }
func (admissionNilMap) IncarnationV1() uint64                   { return 7 }
func (admissionNilMap) GuardCurrentV1() bool                    { return true }
func (admissionNilMap) QualifiedHeaderAtV1(uint64) (fact ImageCompleteHeaderFactV1, err error) {
	return fact, err
}

func (admissionNilList) Deadline() (deadline time.Time, ok bool) { return deadline, false }
func (admissionNilList) Done() <-chan struct{}                   { return nil }
func (admissionNilList) Err() error                              { return nil }
func (admissionNilList) Value(any) any                           { return nil }
func (admissionNilList) IncarnationV1() uint64                   { return 7 }
func (admissionNilList) GuardCurrentV1() bool                    { return true }
func (admissionNilList) QualifiedHeaderAtV1(uint64) (fact ImageCompleteHeaderFactV1, err error) {
	return fact, err
}

func newAdmissionWorld(t *testing.T, shape completeShape, tag byte) *admissionWorld {
	t.Helper()
	w := &admissionWorld{historyTestWorld: shape.world(t, tag), name: shape.name}
	if !w.intent.Replacement && w.intent.Profile == mdbx.StorageProfilePrunedV1 {
		w.name = "ordinary"
	}
	w.archive = w.intent.Profile == mdbx.StorageProfileArchiveV1
	w.old = w.captureOld(t)
	readCompleteRows(t, w.historyTestWorld, func(get func(int, []byte) ([]byte, bool), _ *mdbx.Reader) {
		raw, present := get(0, []byte{2})
		logicalMDBXAssert(t, present, "the stored authority is absent")
		w.authority = bytes.Clone(raw)
	})
	return w
}

// newAdmissionWorlds builds a PRUNED installation, an ECONOMY and a RETAINED_OLD replacement with tag and the two tags after it. archives are the same
// stored worlds with the profile ARCHIVE in the original of a request.
func newAdmissionWorlds(t *testing.T, tag byte) (ordinary, economy, retained *admissionWorld, archives []*admissionWorld) {
	t.Helper()
	ordinary, economy, retained = newAdmissionWorld(t, completeBase720, tag), newAdmissionWorld(t, completeEconomy, tag+1), newAdmissionWorld(t, completeRetainedOld, tag+2)
	return ordinary, economy, retained, []*admissionWorld{ordinary.archived(), economy.archived(), retained.archived()}
}

// archived returns w for requests with the profile ARCHIVE in their original.
func (w *admissionWorld) archived() *admissionWorld {
	name := "archive"
	if w.intent.Replacement {
		name = w.name + "_archive"
	}
	return &admissionWorld{historyTestWorld: w.historyTestWorld, name: name, archive: true}
}

// takes reports whether the case called name has its result on w. It leaves out a case that needs an ordinary installation or a certain mode, or that
// changes nothing on w.
func (w *admissionWorld) takes(name string) bool {
	switch name {
	case "no_carrier", "outer_record", "outer_record_absent", "outer_record_damaged", "outer_record_failed", "carrier_with_changed_byte",
		"envelope_of_checkpoint_and_carrier_alone", "original_of_databases_and_pair_alone", "ordinary_installation_with_mode", "ordinary_installation_with_mode_of_retained_old":
		return !w.intent.Replacement
	case "refused_without_old_pair":
		return w.intent.ReplacementMode == ImageReplacementRetainedOldV1
	case "proof_with_needs_of_no_bytes", "checkpoint_intent_of_retained_old":
		return w.intent.ReplacementMode != ImageReplacementRetainedOldV1
	case "proof_for_economy":
		return w.intent.ReplacementMode != ImageReplacementEconomyV1
	case "proof_for_other_profile":
		return !w.archive
	}
	return true
}

// checkAdmissionOn runs tc alone on those of worlds that take it, under the name of the world.
func checkAdmissionOn(t *testing.T, tc admissionCase, worlds ...*admissionWorld) {
	t.Helper()
	name := tc.name
	for _, w := range worlds {
		if w.takes(name) {
			tc.name = w.name + "/" + name
			w.check(t, tc)
		}
	}
}

// call builds a complete request whose facts share no memory with another call, while its Store, account, Source and grant do, applies item and makes the proof of room for the result.
func (w *admissionWorld) call(t *testing.T, r *historyRun, account *mdbx.OperationAccount, item func(*ImageCompleteRequestV1)) *admissionCall {
	t.Helper()
	in, intent := r.input(nil, account), w.intent
	in.OuterIntent = nil
	tree, err := mdbx.DecodeTreeAuthorityV1(bytes.Clone(w.authority))
	logicalMDBXAssert(t, err == nil, "decode authority: %v", err)
	request := &ImageCompleteRequestV1{
		Input: in, Store: w.store, Owner: admissionOwner, Scope: admissionScope,
		Path: &ImageCompletePathV1{
			Context: intent.Context, Target: intent.Target, Base: intent.Base, BaseHeader: w.facts[intent.Base.Height].RawHeader,
		},
		Authority: &tree, ActiveTip: new(uint64), NoInvalidityHandoffPending: true, Current: true,
		Retention:   &ImageCompleteRetentionV1{DatabaseID: w.dbID, Attempt: in.Attempt, Destination: in.ExpectedOriginal.Destination},
		WalkLimits:  ImageSeedWalkLimitsV1{EntryPageRows: 1, EntryPageBytes: 65_604, NodePageRows: 1, NodePageBytes: 186, MaxTotalPages: 64, MaxReadBytes: 64 << 20},
		RecordBound: uint64(completeRecords(w.historyTestWorld)),
	}
	if intent.Replacement {
		request.Outer = &ImageCompleteOuterRecordV1{Found: true, Raw: logicalMDBXMust(intent.Encode())}
	}
	if w.archive {
		request.Input.ExpectedOriginal.Intent.Profile = mdbx.StorageProfileArchiveV1
	}
	if item != nil {
		item(request)
	}
	request.Room.Proof = w.proof(request)
	return &admissionCall{t: t, run: r, ctx: r, request: request}
}

// proof returns a proof for request whose unions fit exactly. The old pair is needed where the stored world preserves one, whatever request states. It has
// one identity and two amounts, 5000 retained and 4096 physical bytes.
func (w *admissionWorld) proof(request *ImageCompleteRequestV1) *ImageCompleteRoomProofV1 {
	original, summary, duties := request.Input.ExpectedOriginal, request.Input.TerminalSummary, request.Retention.Duties
	retained := []ImageCompleteRoomNeedV1{
		{Identity: "seeds", Bytes: 2_968}, {Identity: "indexes", Bytes: 161_504}, {Identity: "headers", Bytes: 106_708}, {Identity: "other", Bytes: admissionOtherRetained},
	}
	physical := []ImageCompleteRoomNeedV1{{Identity: "other", Bytes: 8_388_608}}
	if original.Intent.Profile == mdbx.StorageProfileArchiveV1 {
		retained = append(retained, ImageCompleteRoomNeedV1{Identity: "bodies", Bytes: 214_858})
	}
	if w.intent.ReplacementMode == ImageReplacementRetainedOldV1 {
		retained = append(retained, ImageCompleteRoomNeedV1{Identity: admissionOldPair, Bytes: admissionOldRetained, Old: true})
		physical = append(physical, ImageCompleteRoomNeedV1{Identity: admissionOldPair, Bytes: admissionOldPhysical, Old: true})
	}
	return &ImageCompleteRoomProofV1{
		ExpectedOriginal: original, EntryUnfinished: request.EntryUnfinished, EntryCount: summary.EntryCount, LogicalBytes: summary.LogicalBytes,
		Duties:   ImageCompleteDutiesV1{Headers: slices.Clone(duties.Headers), Bodies: slices.Clone(duties.Bodies), Evidence: slices.Clone(duties.Evidence)},
		Complete: true, Retained: admissionUnion(retained), Physical: admissionUnion(physical),
	}
}

func admissionUnion(needs []ImageCompleteRoomNeedV1) (union ImageCompleteRoomUnionV1) {
	union.Needs = needs
	for _, need := range needs {
		union.Available += need.Bytes
	}
	return union
}

// check runs tc beside the conditions of later, one at a time, and alone when later is empty.
func (w *admissionWorld) check(t *testing.T, tc admissionCase, later ...admissionLater) {
	t.Helper()
	if len(later) == 0 {
		t.Run(tc.name, func(t *testing.T) { w.attempt(t, tc, admissionAlone) })
		return
	}
	for _, condition := range later {
		t.Run(tc.name+"/"+condition.name, func(t *testing.T) { w.attempt(t, tc, condition) })
	}
}

// attempt judges tc, repeats the call at once with the same request object and requires its admission, both in busy. The repeated request has the item and
// the lawful part of tc. The rest of what tc or later changed is restored with the handles of the world. Where only the run was changed, the inner pointers stay too. The next native call must
// then find the store and its rows unchanged and the owner without a charge.
func (w *admissionWorld) attempt(t *testing.T, tc admissionCase, later admissionLater) {
	t.Helper()
	r := newHistoryRead(w.historyTestWorld, historyGenerousBudget())
	w.busy(t, func(account *mdbx.OperationAccount) {
		lawful := func() *admissionCall {
			call := w.call(t, r, account, tc.item)
			if tc.lawful != nil {
				tc.lawful(call.request)
			}
			return call
		}
		build := func() *admissionCall {
			call := lawful()
			later.edit(call)
			if tc.change != nil {
				tc.change(call.request)
			}
			return call
		}
		facts, call := build().request, build()
		request := call.request
		if tc.edit != nil {
			tc.edit(call)
		}
		logicalMDBXAssert(t, later.holds(call), "the call lost the condition %s", later.name)
		if tc.within != nil {
			tc.within(call, func() { call.judge(w, tc, *facts) })
		} else {
			call.judge(w, tc, *facts)
		}
		r.heal()
		r.hook, *r.grant = nil, r.alias
		if complete := lawful().request; !sameAdmissionRequest(*request, *complete) {
			*request = *complete
		}
		facts = lawful().request
		repeat, admitted := &admissionCall{t: t, run: r, ctx: r, request: request}, admissionCase{}
		if tc.category != "" {
			admitted.record = tc.record
		}
		repeat.judge(w, admitted, *facts)
	})
	binding := outcomeBindingForWorld(w.historyTestWorld, uint64(9), admissionOwner, admissionScope, 7)
	assertOutcomeNextNativeCall(t, w.historyTestWorld, binding, ImageCompleteOutcomeV1{StoreUsable: true})
	r.assertClean(t)
}

// busy runs run inside the planner of an update with the whole lane held. The running update makes the store refuse a read or an update of run, and the
// held lane leaves no byte that run could reserve on account. A refusal shows only in the result of run. TestImageCompleteAdmissionNativeCalls lists
// the methods of a context and the native functions and methods naming the store, the account, a reservation owner or a reader that the admission uses,
// also inside the functions of the package that it reaches.
func (w *admissionWorld) busy(t *testing.T, run func(*mdbx.OperationAccount)) {
	t.Helper()
	var held error
	err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		_, _, _, err := w.store.UpdateImageV1(account, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			held = account.WithReservation(mdbx.LaneMaxBytes, func() error {
				outcomeExpectEngine(mdbx.EngineConcurrency, "view", -30778)(t, w.store.View(func(*mdbx.Reader) error { return nil }))
				run(account)
				return nil
			})
			return mdbx.TreeImagePublicationV1{}, errHistoryStop
		})
		return err
	})
	logicalMDBXAssert(t, allImageChecks(held == nil, any(err) == any(errHistoryStop)), "running update: %v %v", held, err)
}

// admit calls the admission and reports its panic here, because the store would raise it again without its stack.
func (c *admissionCall) admit() (*imageCompleteAdmission, *ImageCompleteOutcomeV1) {
	defer func() {
		if value := recover(); value != nil {
			c.t.Fatalf("the admission panicked: %v\n%s", value, debug.Stack())
		}
	}()
	return admitImageComplete(c.ctx, c.request)
}

// judge calls the admission once and checks its result, the calls of the source, context and clock, the grant and the request of the caller. facts is a
// request built apart by the same steps. Its path, envelope, summary, lists and proof are in other memory. Handles, tokens and causes can be the same.
func (c *admissionCall) judge(w *admissionWorld, tc admissionCase, facts ImageCompleteRequestV1) {
	c.t.Helper()
	var given ImageCompleteRequestV1
	if c.request != nil {
		given = *c.request
	}
	var grant ImageCompleteHistoryGrantV1
	if given.Input.Grant != nil {
		grant = *given.Input.Grant
	}
	before := grant.snapshot()
	c.run.calls = nil
	admission, out := c.admit()
	calls, want := c.run.calls, tc.calls
	if tc.category == "" {
		assertAdmitted(c.t, w, admission, out, given, c.run.incarnation, tc.record)
		logicalMDBXAssert(c.t, admission.request.Input.Grant.state == grant.state, "the admitted grant has another balance")
		kept := facts
		if tc.kept != nil {
			tc.kept(&kept)
		}
		assertAdmissionFacts(c.t, "admitted request", admission.request, kept)
		want = admissionPolled
	} else {
		logicalMDBXAssert(c.t, allImageChecks(admission == nil, out != nil), "the request was admitted, want %s", tc.category)
		assertAdmissionRefused(c.t, *out, given, tc)
	}
	logicalMDBXAssert(c.t, slices.Equal(calls, want), "calls = %v, want %v", calls, want)
	logicalMDBXAssert(c.t, grant.snapshot() == before, "the balance of the grant = %+v, want %+v", grant.snapshot(), before)
	c.assertCallerRequest(given, facts, grant)
}

// assertCallerRequest requires the handles and pointers of given, or those that the test set in the first callback, and, unless the test set a hook, the
// balance of its grant and the facts of before the call.
func (c *admissionCall) assertCallerRequest(given, facts ImageCompleteRequestV1, grant ImageCompleteHistoryGrantV1) {
	c.t.Helper()
	if c.request == nil {
		return
	}
	left := given
	if c.after != nil {
		left = *c.after
	}
	logicalMDBXAssert(c.t, sameAdmissionPointers(*c.request, left), "the request of the caller has another handle or pointer")
	if c.run.hook == nil {
		logicalMDBXAssert(c.t, given.Input.Grant == nil || *given.Input.Grant == grant, "the grant of the caller has another balance")
		assertAdmissionFacts(c.t, "request of the caller", *c.request, facts)
	}
}

// sameAdmissionRequest compares the handles of two requests by identity and their facts as sameAdmissionFact does.
func sameAdmissionRequest(a, b ImageCompleteRequestV1) bool {
	return allImageChecks(a.Store == b.Store, a.Input.Account == b.Input.Account, a.Input.Source == b.Input.Source, a.Input.Grant == b.Input.Grant) &&
		slices.EqualFunc(admissionFacts(a), admissionFacts(b), sameAdmissionFact)
}

// sameAdmissionFact compares two token lists token by token and other facts by value.
func sameAdmissionFact(a, b any) bool {
	tokens, ok := a.(admissionTokenList)
	others, both := b.(admissionTokenList)
	if ok && both {
		return slices.EqualFunc(tokens, others, sameAdmissionToken)
	}
	return reflect.DeepEqual(a, b)
}

// sameAdmissionToken compares two valid tokens with == and others, on which == can panic, by value.
func sameAdmissionToken(a, b any) bool {
	if validImageHistoryAttempt(a) && validImageHistoryAttempt(b) {
		return a == b
	}
	return reflect.DeepEqual(admissionToken(a), admissionToken(b))
}

// sameAdmissionPointers compares the handles and pointers of two requests by identity, and their sources also where == would panic.
func sameAdmissionPointers(a, b ImageCompleteRequestV1) bool {
	in, other := &a.Input, &b.Input
	summary, rest := &in.TerminalSummary, &other.TerminalSummary
	return allImageChecks(a.Store == b.Store, in.Account == other.Account, in.Grant == other.Grant, in.Reader == other.Reader,
		sameImageCompleteValue(reflect.ValueOf(in.Source), reflect.ValueOf(other.Source)),
		in.OuterIntent == other.OuterIntent, summary.LastKey == rest.LastKey, summary.Top.Node == rest.Top.Node, summary.AfterBaseSupply == rest.AfterBaseSupply,
		a.Path == b.Path, a.Authority == b.Authority, a.ActiveTip == b.ActiveTip, a.Retention == b.Retention, a.Outer == b.Outer, a.Room.Proof == b.Room.Proof)
}

// assertAdmissionFacts compares the facts of got and want as sameAdmissionFact does. The handles of the attempt are compared by identity elsewhere.
func assertAdmissionFacts(t *testing.T, name string, got, want ImageCompleteRequestV1) {
	t.Helper()
	values := admissionFacts(want)
	for i, value := range admissionFacts(got) {
		logicalMDBXAssert(t, sameAdmissionFact(value, values[i]), "%s: fact %d = %+v, want %+v", name, i, value, values[i])
	}
}

// admissionFacts lists the fields of q without the Store, account, Source and grant. An absent outer record lists as an empty one beside its presence.
// The tokens list apart from the facts that hold them.
func admissionFacts(q ImageCompleteRequestV1) []any {
	in, room, outer := q.Input, q.Room, ImageCompleteOuterRecordV1{}
	in.Account, in.Source, in.Grant, in.Attempt = nil, nil, nil, nil
	retention, proof, tokens := admissionSplit(q)
	if q.Outer != nil {
		outer = *q.Outer
	}
	return append(historyValues(in), tokens, q.Scope, q.Path, q.EntryUnfinished, q.Authority, q.ActiveTip, q.NoInvalidityHandoffPending,
		q.Current, q.Overtaken, retention, q.WalkLimits, q.RecordBound, proof, room.AcquisitionFailed, room.Cause, room.PlanChanged,
		q.Outer != nil, outer.Found, outer.Absent, outer.Damaged, outer.ReadFailed, outer.Raw, outer.Result, outer.Cause)
}

// admissionToken returns value, or a text in the place of a NaN, which equals nothing.
func admissionToken(value any) any {
	if number, ok := value.(float64); ok && math.IsNaN(number) {
		return "NaN"
	}
	return value
}

// admissionSplit copies the retention and the proof of q without their tokens and lists the tokens of q.
func admissionSplit(q ImageCompleteRequestV1) (retention *ImageCompleteRetentionV1, proof *ImageCompleteRoomProofV1, tokens admissionTokenList) {
	tokens = admissionTokenList{q.Input.Attempt, q.Owner}
	take := func(token *any) { tokens, *token = append(tokens, *token), nil }
	duties := func(lists *ImageCompleteDutiesV1) {
		for _, list := range []*[]ImageCompleteOwnershipDutyV1{&lists.Headers, &lists.Bodies, &lists.Evidence} {
			*list = slices.Clone(*list)
			for i := range *list {
				take(&(*list)[i].Owner)
			}
		}
	}
	retention = cloneImageCompleteWith(q.Retention, func(r *ImageCompleteRetentionV1) {
		take(&r.Attempt)
		duties(&r.Duties)
	})
	proof = cloneImageCompleteWith(q.Room.Proof, func(p *ImageCompleteRoomProofV1) {
		duties(&p.Duties)
		for _, needs := range []*[]ImageCompleteRoomNeedV1{&p.Retained.Needs, &p.Physical.Needs} {
			*needs = slices.Clone(*needs)
			for i := range *needs {
				take(&(*needs)[i].Identity)
			}
		}
	})
	return retention, proof, tokens
}

func assertAdmitted(t *testing.T, w *admissionWorld, admission *imageCompleteAdmission, out *ImageCompleteOutcomeV1, given ImageCompleteRequestV1, incarnation uint64, record *ImageSourceIntentV1) {
	t.Helper()
	logicalMDBXAssert(t, admission != nil && out == nil, "the request was refused: %+v", out)
	binding, original := outcomeBindingForWorld(w.historyTestWorld, given.Input.Attempt, given.Owner, admissionScope, incarnation), given.Input.ExpectedOriginal
	binding.destination = original.Destination
	binding.cursor = ImageTailCursorV1{Height: original.Intent.Base.Height, BlockHash: original.Intent.Base.BlockHash}
	logicalMDBXAssert(t, admission.binding == binding, "admitted binding = %+v, want %+v", admission.binding, binding)
	got := admission.request
	logicalMDBXAssert(t, allImageChecks(got.Store == given.Store, got.Input.Account == given.Input.Account, got.Input.Source == given.Input.Source), "the admitted request has another Store, account or Source")
	if given.Outer == nil {
		logicalMDBXAssert(t, admission.outer == nil, "an ordinary installation got the outer record %+v", admission.outer)
		return
	}
	if record == nil {
		record = &w.intent
	}
	logicalMDBXAssert(t, admission.outer != nil && *admission.outer == *record, "admitted outer record = %+v, want %+v", admission.outer, record)
}

func assertAdmissionRefused(t *testing.T, got ImageCompleteOutcomeV1, given ImageCompleteRequestV1, tc admissionCase) {
	t.Helper()
	for _, token := range [][2]*any{{&got.Attempt, &given.Input.Attempt}, {&got.Owner, &given.Owner}} {
		if !validImageHistoryAttempt(*token[1]) { // == can panic on it
			logicalMDBXAssert(t, reflect.DeepEqual(admissionToken(*token[0]), admissionToken(*token[1])), "attempt or owner = %v, want %v", *token[0], *token[1])
			*token[0], *token[1] = nil, nil
		}
	}
	binding := imageCompleteOutcomeBinding{attempt: given.Input.Attempt, owner: given.Owner, databaseID: given.Input.DatabaseID, scope: given.Scope}
	want := outcomeBuildExpect(binding, 0, 0, tc.category, !tc.unusable)
	want.hasRawTruth, want.index = false, 0
	want.checkNative, want.checkPrimary = outcomeExpectNilErr, tc.cause
	assertImageCompleteOutcome(t, got, want)
}

func admissionRefusal(kind imageHistoryRefusalKind, cause error) func(testing.TB, error) {
	return func(t testing.TB, got error) {
		t.Helper()
		test, ok := t.(*testing.T)
		if !ok {
			t.Fatalf("a refusal is checked in %T", t)
		}
		assertHistoryRefusal(test, got, kind, cause)
	}
}

func admissionNoRoom(name string, change func(*ImageCompleteRequestV1)) admissionCase {
	return admissionCase{name: name, change: change, category: testOutcomeStorageCapacity, cause: admissionRefusal(imageHistoryCapacity, nil), calls: admissionPolled}
}

// admissionNoRoomBeside is admissionNoRoom for a request that also has lawful.
func admissionNoRoomBeside(name string, lawful, change func(*ImageCompleteRequestV1)) admissionCase {
	tc := admissionNoRoom(name, change)
	tc.lawful = lawful
	return tc
}

func admissionIOError() error {
	return &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "get", Code: 5}
}

func admissionDuty(digest byte, owner any) ImageCompleteOwnershipDutyV1 {
	return ImageCompleteOwnershipDutyV1{Digest: testHashByte(digest), Owner: owner}
}

func admissionDutyRows(duties ...ImageCompleteOwnershipDutyV1) []admissionRow {
	return []admissionRow{
		{"header", func(q *ImageCompleteRequestV1) { q.Retention.Duties.Headers = slices.Clone(duties) }},
		{"body", func(q *ImageCompleteRequestV1) { q.Retention.Duties.Bodies = slices.Clone(duties) }},
		{"evidence", func(q *ImageCompleteRequestV1) { q.Retention.Duties.Evidence = slices.Clone(duties) }},
	}
}

// admissionThreeDuties gives the three lists different duties in memory of their own.
func admissionThreeDuties(q *ImageCompleteRequestV1) {
	q.Retention.Duties = ImageCompleteDutiesV1{
		Headers:  []ImageCompleteOwnershipDutyV1{admissionDuty(0x31, "archive"), admissionDuty(0x32, "relay")},
		Bodies:   []ImageCompleteOwnershipDutyV1{admissionDuty(0x33, "body")},
		Evidence: []ImageCompleteOwnershipDutyV1{admissionDuty(0x34, "evidence")},
	}
}

func admissionUnfinished(q *ImageCompleteRequestV1) {
	q.EntryUnfinished, q.Input.TerminalSummary = true, ImageCompleteTerminalSummaryV1{}
}

// TestImageCompleteAdmissionAccepts admits complete requests on stored worlds after one read of the incarnation and one poll.
func TestImageCompleteAdmissionAccepts(t *testing.T) {
	for i, shape := range []completeShape{completeBase720, completeArchive, completeEconomy, completeRetainedOld} {
		t.Run(shape.name, func(t *testing.T) {
			w := newAdmissionWorld(t, shape, 0xa0+byte(i))
			w.check(t, admissionCase{name: "no_duty"})
			for _, row := range admissionDutyRows(admissionDuty(0x31, "archive")) {
				w.check(t, admissionCase{name: row.name + "_duty", item: row.change})
			}
		})
	}
	newAdmissionWorld(t, completeBase720None, 0xa4).check(t, admissionCase{name: "no_entries"})
	ordinary, economy, retained, archives := newAdmissionWorlds(t, 0xa5)
	for _, tc := range admissionLawfulCases() {
		ordinary.check(t, tc)
		checkAdmissionOn(t, tc, append(archives, economy, retained)...)
	}
}

// admissionPointerTokens makes token the attempt, the owner and the owner of three duties.
func admissionPointerTokens(token any) func(*ImageCompleteRequestV1) {
	return func(q *ImageCompleteRequestV1) {
		admissionThreeDuties(q)
		q.Input.Attempt, q.Retention.Attempt, q.Owner = token, token, token
		q.Retention.Duties.Headers[0].Owner, q.Retention.Duties.Bodies[0].Owner, q.Retention.Duties.Evidence[0].Owner = token, token, token
	}
}

// admissionLawfulCases returns requests that the admission accepts.
func admissionLawfulCases() []admissionCase {
	cases := []admissionCase{
		{name: "unfinished_entry", item: admissionUnfinished},
		{name: "unfinished_entry_beside_counts", item: admissionUnfinished, change: func(q *ImageCompleteRequestV1) {
			q.Input.TerminalSummary.EntryCount, q.Input.TerminalSummary.LogicalBytes = 2, 2 // no summary without its supply
			q.Room.Proof.EntryCount, q.Room.Proof.LogicalBytes = 1, 1
		}},
		{name: "three_duties", item: admissionThreeDuties},
		{name: "one_pointer_as_attempt_and_owners", item: admissionPointerTokens(new(historyTokenBox{X: 1}))},
		{name: "incarnation_of_zero", edit: func(c *admissionCall) { c.run.incarnation = 0 }},
	}
	for _, row := range slices.Concat(admissionBoundaryForms(), admissionLawfulForms()) {
		cases = append(cases, admissionCase{name: row.name, change: row.change})
	}
	for _, row := range admissionLawfulItems() {
		cases = append(cases, admissionCase{name: row.name, item: row.change})
	}
	for _, row := range admissionDutyRows(admissionDuty(0, "archive")) {
		cases = append(cases, admissionCase{name: row.name + "_duty_of_zero_digest", item: row.change})
	}
	return append(cases, admissionMarkedSummaries()...)
}

// admissionMarkedSummaries returns summaries at and beyond the limits of a supply and of a frontier. Beyond a limit the admitted copy has a mark: a supply
// of minus one, or one level past the maximum of 288.
func admissionMarkedSummaries() []admissionCase {
	supply := func(q *ImageCompleteRequestV1) { q.Input.TerminalSummary.AfterBaseSupply = big.NewInt(-1) }
	frontier := func(count int) func(*ImageCompleteRequestV1) {
		return func(q *ImageCompleteRequestV1) {
			levels := make([]ImageFrontierLevelV1, count)
			copy(levels, q.Input.TerminalSummary.Frontier.Levels)
			for i := 287; i < count; i++ {
				levels[i].Depth = uint16(i)
			}
			q.Input.TerminalSummary.Frontier.Levels = levels
		}
	}
	return []admissionCase{
		{name: "summary_with_largest_supply_of_128_bits", change: func(q *ImageCompleteRequestV1) {
			supply := new(big.Int).Lsh(big.NewInt(1), 128)
			q.Input.TerminalSummary.AfterBaseSupply = supply.Sub(supply, big.NewInt(1))
		}},
		{name: "summary_with_frontier_of_288_levels", change: frontier(288)},
		{name: "summary_with_frontier_of_289_levels", change: frontier(289)},
		{name: "summary_with_negative_supply", kept: supply, change: func(q *ImageCompleteRequestV1) { q.Input.TerminalSummary.AfterBaseSupply = big.NewInt(-5) }},
		{name: "summary_with_supply_of_129_bits", kept: supply, change: func(q *ImageCompleteRequestV1) {
			q.Input.TerminalSummary.AfterBaseSupply = new(big.Int).Lsh(big.NewInt(1), 128)
		}},
		{name: "summary_with_frontier_of_290_levels", change: frontier(290), kept: func(q *ImageCompleteRequestV1) {
			q.Input.TerminalSummary.Frontier.Levels = q.Input.TerminalSummary.Frontier.Levels[:289]
		}},
	}
}

// admissionBoundaryForms changes a fact that the admission still accepts.
func admissionBoundaryForms() []admissionRow {
	return []admissionRow{
		{"active_tip_above_target", func(q *ImageCompleteRequestV1) { *q.ActiveTip = q.Path.Target.TipHeight + 1 }},
		{"next_generation", func(q *ImageCompleteRequestV1) { q.Authority.Authority.NextGenerationID++ }},
		{"checkpoint_without_last_byte", func(q *ImageCompleteRequestV1) {
			progress := &q.Authority.Progress
			progress.Payload = progress.Payload[:len(progress.Payload)-1]
		}},
		{"checkpoint_of_fixed_prefix", func(q *ImageCompleteRequestV1) {
			q.Authority.Progress.Payload = q.Authority.Progress.Payload[:admissionPrefixBytes]
		}},
		{"zero_opening_config_and_law", func(q *ImageCompleteRequestV1) {
			q.Input.OpeningConfig, q.Path.Context.LawPinDigest = mdbx.ConfigV1{}, [32]byte{}
		}},
		{"pin_at_target", func(q *ImageCompleteRequestV1) { q.Path.Context.PinHeight = q.Path.Target.TipHeight }},
		{"base_at_target", func(q *ImageCompleteRequestV1) { q.Path.Base.Height = q.Path.Target.TipHeight }},
	}
}

// admissionLawfulItems changes an item before the proof of room is made for it. The admission accepts the result.
func admissionLawfulItems() []admissionRow {
	return append(admissionZeroGenerationRows(), []admissionRow{
		{"original_of_other_release", func(q *ImageCompleteRequestV1) { q.Input.ExpectedOriginal.Intent.Context.ReleasePinDigest[0] ^= 1 }},
		{"original_of_databases_and_pair_alone", func(q *ImageCompleteRequestV1) {
			original := &q.Input.ExpectedOriginal
			original.Intent, original.BaseWork = ImageSourceIntentV1{DatabaseID: original.Intent.DatabaseID}, [40]byte{}
		}},
		{"ordinary_installation_with_mode", func(q *ImageCompleteRequestV1) {
			q.Input.ExpectedOriginal.Intent.ReplacementMode = ImageReplacementEconomyV1
		}},
		{"ordinary_installation_with_mode_of_retained_old", func(q *ImageCompleteRequestV1) {
			q.Input.ExpectedOriginal.Intent.ReplacementMode = ImageReplacementRetainedOldV1
		}},
		{"pair_with_one_generation_twice", func(q *ImageCompleteRequestV1) {
			destination, generations := &q.Input.ExpectedOriginal.Destination, q.Authority.Progress.Payload[admissionGenerationsAt:]
			destination.TargetLagID = destination.TargetCurrentID
			copy(generations[24:32], generations[16:24])
			q.Retention.Destination = *destination
		}},
		{"summary_of_zero_parts", func(q *ImageCompleteRequestV1) {
			summary := &q.Input.TerminalSummary
			summary.LogicalBytes, summary.Frontier, summary.UTXORoot = 0, ImageFrontierStateV1{}, [32]byte{}
			summary.AfterBaseSupply.SetInt64(0)
			summary.Top.Kind = 0
		}},
		{"summary_without_entries_beside_stored_count", func(q *ImageCompleteRequestV1) {
			summary := &q.Input.TerminalSummary
			summary.EntryCount, summary.LastKey, summary.Top.Node = 0, nil, nil
		}},
		{"summary_without_entries_beside_key_and_node", func(q *ImageCompleteRequestV1) { q.Input.TerminalSummary.EntryCount = 0 }},
		{"unfinished_entry_beside_summary_without_supply", func(q *ImageCompleteRequestV1) {
			q.EntryUnfinished, q.Input.TerminalSummary.AfterBaseSupply = true, nil
		}},
	}...)
}

// admissionZeroGenerationRows clears one generation of the pair in the original, the checkpoint and the duties alike.
func admissionZeroGenerationRows() (rows []admissionRow) {
	for i, name := range []string{"active_current", "active_lag", "target_current", "target_lag"} {
		rows = append(rows, admissionRow{"pair_with_zero_" + name, func(q *ImageCompleteRequestV1) {
			pair := &q.Input.ExpectedOriginal.Destination
			*[]*uint64{&pair.ActiveCurrentID, &pair.ActiveLagID, &pair.TargetCurrentID, &pair.TargetLagID}[i] = 0
			clear(q.Authority.Progress.Payload[admissionGenerationsAt+8*i : admissionGenerationsAt+8*(i+1)])
			q.Retention.Destination = *pair
		}})
	}
	return rows
}

// admissionLawfulForms changes a fact that the proof of room does not name, or the proof itself.
func admissionLawfulForms() []admissionRow {
	return []admissionRow{
		{"summary_with_zero_last_key", func(q *ImageCompleteRequestV1) { *q.Input.TerminalSummary.LastKey = [36]byte{} }},
		{"summary_with_zero_top_node", func(q *ImageCompleteRequestV1) { *q.Input.TerminalSummary.Top.Node = mdbx.TreeNodeIDV1{} }},
		{"base_at_genesis", func(q *ImageCompleteRequestV1) { q.Path.Base.Height = 0 }},
		{"pin_at_genesis", func(q *ImageCompleteRequestV1) { q.Path.Context.PinHeight = 0 }},
		{"path_of_target_height_alone", func(q *ImageCompleteRequestV1) {
			*q.Path = ImageCompletePathV1{Target: mdbx.RecoveryTargetV1{TipHeight: 1}}
		}},
		{"path_with_other_copies_and_formats", func(q *ImageCompleteRequestV1) {
			q.Path.Target.ChainID[0] ^= 1
			q.Path.Target.GenesisHash[0] ^= 1
			q.Path.Context.CommitmentVersion++
			q.Path.Context.HeaderBytes++
		}},
		{"carrier_with_changed_byte", func(q *ImageCompleteRequestV1) { q.Authority.SourceIntent.Payload[0] ^= 1 }},
		{"envelope_of_checkpoint_and_carrier_alone", func(q *ImageCompleteRequestV1) {
			payload := q.Authority.Progress.Payload
			clear(payload[:admissionIntentAt])
			clear(payload[admissionPrefixBytes-16 : admissionPrefixBytes])
			*q.Authority = mdbx.TreeAuthorityV1{Progress: mdbx.TreeProgressV1{Payload: payload}, SourceIntent: new(mdbx.TreeSourceIntentV1)}
		}},
		{"checkpoint_intent_of_other_database", func(q *ImageCompleteRequestV1) { q.Authority.Progress.Payload[admissionIntentAt+5] ^= 1 }},
		{"checkpoint_intent_of_retained_old", func(q *ImageCompleteRequestV1) {
			intent := q.Authority.Progress.Payload[admissionIntentAt:]
			intent[1], intent[2] = 1, byte(ImageReplacementRetainedOldV1)
		}},
		{"proof_with_first_needs_marked_as_old_pair", func(q *ImageCompleteRequestV1) {
			q.Room.Proof.Retained.Needs[0].Old, q.Room.Proof.Physical.Needs[0].Old = true, true
		}},
		{"proof_with_needs_of_no_bytes", func(q *ImageCompleteRequestV1) {
			q.Room.Proof.Retained = ImageCompleteRoomUnionV1{Needs: []ImageCompleteRoomNeedV1{{Identity: 7}}}
			q.Room.Proof.Physical = ImageCompleteRoomUnionV1{Needs: []ImageCompleteRoomNeedV1{{Identity: 7}}}
		}},
		{"proof_beside_cause_without_failure", func(q *ImageCompleteRequestV1) { q.Room.Cause = admissionIOError() }},
		{"proof_beside_typed_nil_cause_without_failure", func(q *ImageCompleteRequestV1) { q.Room.Cause = (*mdbx.EngineError)(nil) }},
		{"proof_with_empty_lists", func(q *ImageCompleteRequestV1) {
			none := []ImageCompleteOwnershipDutyV1{}
			q.Room.Proof.Duties = ImageCompleteDutiesV1{Headers: none, Bodies: none, Evidence: none}
		}},
	}
}

// admissionPackage is the type-checked package of the admission with the bodies of its functions and the specifications of its variables.
type admissionPackage struct {
	info   *types.Info
	scope  *types.Scope
	local  map[string]*types.Package // the imports
	bodies map[types.Object]ast.Node
	native map[string]bool // the names of the functions and methods that admissionNative returned, set by methods
}

func newAdmissionPackage(t *testing.T) *admissionPackage {
	t.Helper()
	selected, err := build.Default.ImportDir(".", 0)
	logicalMDBXAssert(t, err == nil, "select the files of the package: %v", err)
	fset, files := token.NewFileSet(), []*ast.File(nil)
	for _, name := range slices.Concat(selected.GoFiles, selected.CgoFiles) {
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		logicalMDBXAssert(t, err == nil, "parse %s: %v", name, err)
		files = append(files, file)
	}
	imports := slices.DeleteFunc(slices.Clone(selected.Imports), func(path string) bool { return path == "C" || path == "unsafe" })
	exports, p := storageErrorCodeImporter(t, fset, slices.Clone(imports)), &admissionPackage{local: map[string]*types.Package{}, bodies: map[types.Object]ast.Node{}}
	for _, path := range imports {
		p.local[path], err = exports.Import(path)
		logicalMDBXAssert(t, err == nil, "import %s: %v", path, err)
	}
	info, pkg := imageEntryTypes(fset, "consensus", logicalMDBXStubImporter{local: p.local}, true, files...)
	p.info, p.scope = info, pkg.Scope()
	for _, file := range files {
		for _, decl := range file.Decls {
			p.declare(decl)
		}
	}
	return p
}

// declare records the body of a function or the specification of variables.
func (p *admissionPackage) declare(decl ast.Decl) {
	if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
		p.bodies[p.info.Defs[fn.Name]] = fn.Body
	}
	group, ok := decl.(*ast.GenDecl)
	if !ok || group.Tok != token.VAR {
		return
	}
	for _, spec := range group.Specs {
		values, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for _, name := range values.Names {
			p.bodies[p.info.Defs[name]] = values
		}
	}
}

// methods returns the methods of the store, the account, the reservation owner, a reader and a context, and the functions and methods of the package of the
// store that admissionNative returns.
func (p *admissionPackage) methods(t *testing.T) map[types.Object]bool {
	t.Helper()
	found, owners := map[types.Object]bool{}, []types.Object{}
	p.native = map[string]bool{}
	for _, name := range [][2]string{
		{logicalMDBXImport, "Store"}, {logicalMDBXImport, "OperationAccount"}, {logicalMDBXImport, "OperationReservationOwner"}, {logicalMDBXImport, "Reader"}, {"context", "Context"},
	} {
		pkg := p.local[name[0]]
		logicalMDBXAssert(t, pkg != nil && pkg.Scope().Lookup(name[1]) != nil, "type %v is missing", name)
		owner := pkg.Scope().Lookup(name[1])
		set := admissionMethodSet(owner)
		logicalMDBXAssert(t, set.Len() > 0, "type %v has no method", name)
		for method := range set.Methods() {
			found[method.Obj()] = true
		}
		if name[0] == logicalMDBXImport {
			owners = append(owners, owner)
		}
	}
	native := p.local[logicalMDBXImport].Scope()
	for _, fn := range admissionNative(native, owners) {
		found[fn], p.native[fn.Name()] = true, true
	}
	logicalMDBXAssert(t, allImageChecks(found[native.Lookup("OpenTreeV1")], found[native.Lookup("NewOperationReservationOwner")], p.native["IsOpenV1"], p.native["WithViewV1"]),
		"an opener, the constructor of a reservation owner or a method naming a store is not found")
	return found
}

func admissionMethodSet(named types.Object) *types.MethodSet {
	if types.IsInterface(named.Type()) {
		return types.NewMethodSet(named.Type())
	}
	return types.NewMethodSet(types.NewPointer(named.Type()))
}

// admissionNative returns the functions of native and the methods of its types whose signature names one of owners.
func admissionNative(native *types.Scope, owners []types.Object) (found []*types.Func) {
	for _, name := range native.Names() {
		object := native.Lookup(name)
		candidates := []types.Object{object}
		if _, ok := object.(*types.TypeName); ok {
			for method := range admissionMethodSet(object).Methods() {
				candidates = append(candidates, method.Obj())
			}
		}
		for _, candidate := range candidates {
			if fn, ok := candidate.(*types.Func); ok && admissionNames(fn.Signature(), owners) {
				found = append(found, fn)
			}
		}
	}
	return found
}

// admissionNames reports whether typ is the type of one of owners or reaches one through pointers, elements, or the receiver, parameters and results of a
// function type. It does not look into another named type.
func admissionNames(typ types.Type, owners []types.Object) bool {
	switch typ := types.Unalias(typ).(type) {
	case *types.Named:
		return slices.Contains(owners, types.Object(typ.Obj()))
	case *types.Signature:
		return slices.ContainsFunc(admissionParts(typ), func(part types.Type) bool { return admissionNames(part, owners) })
	case interface{ Elem() types.Type }:
		return admissionNames(typ.Elem(), owners)
	}
	return false
}

func admissionParts(signature *types.Signature) (parts []types.Type) {
	if receiver := signature.Recv(); receiver != nil {
		parts = append(parts, receiver.Type())
	}
	for _, tuple := range []*types.Tuple{signature.Params(), signature.Results()} {
		for i := range tuple.Len() {
			parts = append(parts, tuple.At(i).Type())
		}
	}
	return parts
}

// watched reports whether used is one of methods, or a method of some interface with a name in native.
func (p *admissionPackage) watched(used types.Object, methods map[types.Object]bool) bool {
	fn, ok := used.(*types.Func)
	if !ok || methods[used] {
		return ok
	}
	receiver := fn.Signature().Recv()
	return receiver != nil && types.IsInterface(receiver.Type()) && p.native[fn.Name()]
}

// objects returns the objects that the identifiers in node use, in their order, with nil for an identifier that uses none. A function or method of a
// generic instance is returned in its generic form.
func (p *admissionPackage) objects(node ast.Node) (objects []types.Object) {
	for inner := range ast.Preorder(node) {
		name, ok := inner.(*ast.Ident)
		if !ok {
			continue
		}
		used := p.info.Uses[name]
		if fn, ok := used.(*types.Func); ok {
			used = fn.Origin()
		}
		objects = append(objects, used)
	}
	return objects
}

// reached walks from root through the functions, methods, method values, literals and variables of the package and returns the functions, methods and
// variables that it finds. The walk does not follow a call through an interface or a function value of the caller.
func (p *admissionPackage) reached(root types.Object) (holders []types.Object) {
	queue, seen := []types.Object{root}, map[types.Object]bool{root: true}
	for len(queue) > 0 {
		holder := queue[0]
		queue, holders = queue[1:], append(holders, holder)
		for _, used := range p.objects(p.bodies[holder]) {
			if p.bodies[used] != nil && !seen[used] {
				queue, seen[used] = append(queue, used), true
			}
		}
	}
	return holders
}

// uses returns the names of what watched reports in holders.
func (p *admissionPackage) uses(holders []types.Object, methods map[types.Object]bool) (uses []string) {
	for _, holder := range holders {
		for _, used := range p.objects(p.bodies[holder]) {
			if p.watched(used, methods) {
				uses = append(uses, used.Name())
			}
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(uses)))
}

// openReads counts the places from which object comes to the state of a store, through the functions of the package that it uses, and keeps the counts.
// A place in a loop or in a function literal counts more than once, because it can run again.
func (p *admissionPackage) openReads(object types.Object, methods map[types.Object]bool, counts map[types.Object]int) int {
	if _, seen := counts[object]; !seen {
		counts[object] = 0
		if p.watched(object, methods) && object.Name() == "IsOpenV1" {
			counts[object] = 1
		}
		var places []types.Object
		if body := p.bodies[object]; body != nil {
			places = p.objects(body)
			for inner := range ast.Preorder(body) {
				switch inner.(type) {
				case *ast.ForStmt, *ast.RangeStmt, *ast.FuncLit:
					places = append(places, p.objects(inner)...)
				}
			}
		}
		for _, used := range places {
			reads := p.openReads(used, methods, counts)
			counts[object] += reads
		}
	}
	return counts[object]
}

// refusesAfterRead reports whether the innermost block in body that uses an object with a count returns a refusal after it and no admission.
func (p *admissionPackage) refusesAfterRead(body ast.Node, counts map[types.Object]int) (refuses bool) {
	var at token.Pos
	for node := range ast.Preorder(body) {
		if name, ok := node.(*ast.Ident); ok && counts[p.info.Uses[name]] > 0 {
			at = name.Pos()
		}
	}
	end := p.scope.Innermost(at).End()
	for node := range ast.Preorder(body) {
		if refusal := admissionRefusalIn(node, at, end); refusal != nil {
			if p.info.Types[refusal].IsNil() {
				return false
			}
			refuses = true
		}
	}
	return refuses
}

// admissionRefusalIn returns the second result of node when it is a return of two results that ends between from and to.
func admissionRefusalIn(node ast.Node, from, to token.Pos) ast.Expr {
	if result, ok := node.(*ast.ReturnStmt); ok && len(result.Results) == 2 && from < node.End() && node.End() <= to {
		return result.Results[1]
	}
	return nil
}

// state returns the variables of the package in holders that can keep more than their own value, and the package variables that holders write.
func (p *admissionPackage) state(holders []types.Object) (state []string) {
	for _, holder := range holders {
		for _, used := range p.objects(p.bodies[holder]) {
			if admissionVariable(used) && used.Parent() == p.scope && admissionKeeps(used.Type()) {
				state = append(state, admissionHolder(holder)+" uses "+used.Name())
			}
		}
		for _, target := range p.targets(p.bodies[holder]) {
			if written := p.root(target); admissionVariable(written) {
				state = append(state, admissionHolder(holder)+" writes "+written.Name())
			}
		}
	}
	return slices.Compact(slices.Sorted(slices.Values(state)))
}

func admissionVariable(object types.Object) bool {
	variable, ok := object.(*types.Var)
	return ok && variable.Pkg() != nil && variable.Parent() == variable.Pkg().Scope()
}

// admissionKeeps reports whether typ has a method that can change its value, or a part that is no number, text or flag. It leaves out the type error, whose
// variables only a write can change.
func admissionKeeps(typ types.Type) bool {
	if types.Identical(typ, types.Universe.Lookup("error").Type()) {
		return false
	}
	if types.NewMethodSet(types.NewPointer(typ)).Len() > types.NewMethodSet(typ).Len() {
		return true
	}
	switch typ := typ.Underlying().(type) {
	case *types.Basic:
		return typ.Info()&types.IsConstType == 0
	case *types.Array:
		return admissionKeeps(typ.Elem())
	case *types.Struct:
		return slices.ContainsFunc(slices.Collect(typ.Fields()), func(field *types.Var) bool { return admissionKeeps(field.Type()) })
	}
	return true
}

// root returns the variable of which expr is a part, or what else its first identifier beside a package name uses.
func (p *admissionPackage) root(expr ast.Expr) types.Object {
	for _, object := range p.objects(expr) {
		if _, ok := object.(*types.PkgName); !ok {
			return object
		}
	}
	return nil
}

// targets returns what node assigns, counts up or down, ranges into, clears or copies into, and what it slices or takes the address of. A slice that is
// only compared or copied from is left out.
func (p *admissionPackage) targets(node ast.Node) (targets []ast.Expr) {
	read := map[ast.Expr]bool{}
	for inner := range ast.Preorder(node) {
		written := admissionTargets(inner)
		if call, ok := inner.(*ast.CallExpr); ok {
			arguments := p.written(call)
			written = call.Args[:arguments]
			for _, argument := range call.Args[arguments:] {
				read[argument] = p.reads(call)
			}
		}
		if slice, ok := inner.(*ast.SliceExpr); ok && !read[slice] {
			written = []ast.Expr{slice.X}
		}
		targets = append(targets, slices.DeleteFunc(slices.Clone(written), func(target ast.Expr) bool { return target == nil })...)
	}
	return targets
}

// written returns the number of leading arguments that call writes into as a builtin.
func (p *admissionPackage) written(call *ast.CallExpr) int {
	if called, ok := p.root(call.Fun).(*types.Builtin); ok && (called.Name() == "copy" || called.Name() == "clear") {
		return min(1, len(call.Args))
	}
	return 0
}

// reads reports whether call only reads its further arguments: a copy or a comparison of bytes.
func (p *admissionPackage) reads(call *ast.CallExpr) bool {
	called, ok := p.root(call.Fun).(*types.Func)
	return p.written(call) == 1 || ok && called.Pkg() != nil && called.Pkg().Path() == "bytes" && (called.Name() == "Equal" || called.Name() == "Compare")
}

func admissionTargets(node ast.Node) []ast.Expr {
	switch node := node.(type) {
	case *ast.AssignStmt:
		return node.Lhs
	case *ast.IncDecStmt:
		return []ast.Expr{node.X}
	case *ast.RangeStmt:
		return []ast.Expr{node.Key, node.Value}
	case *ast.UnaryExpr:
		if node.Op == token.AND {
			return []ast.Expr{node.X}
		}
	}
	return nil
}

func admissionHolder(holder types.Object) string {
	if fn, ok := holder.(*types.Func); ok {
		return fn.FullName()
	}
	return holder.Name()
}

// TestImageCompleteAdmissionNativeCalls requires the listed names to be those that the admission uses of a method of a context and of a native function or
// method whose signature names the store, the account, a reservation owner or a reader, also through an interface with such a method name. The admission
// reads the state of the store at one place, after which it refuses, and reaches no package variable that can keep anything of an attempt.
func TestImageCompleteAdmissionNativeCalls(t *testing.T) {
	p := newAdmissionPackage(t)
	root := p.scope.Lookup("admitImageComplete")
	logicalMDBXAssert(t, root != nil && p.bodies[root] != nil, "the admission is not in the package")
	holders, methods, counts := p.reached(root), p.methods(t), map[types.Object]int{}
	uses := p.uses(holders, methods)
	logicalMDBXAssert(t, slices.Equal(uses, []string{"Done", "Err", "IsLaneOperationV1", "IsOpenV1"}),
		"the admission uses %q of a context and of the native functions naming the store, the account, a reservation owner or a reader", uses)
	reads := p.openReads(root, methods, counts)
	logicalMDBXAssert(t, reads == 1, "the admission can read the state of the store %d times", reads)
	logicalMDBXAssert(t, p.refusesAfterRead(p.bodies[root], counts), "the admission does not refuse after it read the state of the store")
	state := p.state(holders)
	logicalMDBXAssert(t, len(state) == 0, "the admission reaches package variables that can keep a fact: %q", state)
}

// TestImageCompleteAdmissionCallback requires the result for the request as it was before the first callback of the source changed it.
func TestImageCompleteAdmissionCallback(t *testing.T) {
	ordinary, economy, w, archives := newAdmissionWorlds(t, 0xba)
	others := slices.Concat(archives, []*admissionWorld{ordinary, economy})
	store := w.otherStore(t, 0xbe)
	for _, world := range append(others, w) {
		name := world.name
		if world == ordinary {
			name = completeBase720.name
		}
		world.check(t, admissionCase{
			name: name,
			item: admissionThreeDuties,
			edit: admissionInFirstCallback(spoilAdmissionRequest),
		})
		world.check(t, admissionCase{name: name + "_with_other_handles", edit: admissionInFirstCallback(world.otherHandles(store))})
	}
	for _, tc := range admissionCallbackRefusals() {
		w.check(t, tc)
		checkAdmissionOn(t, tc, others...)
	}
	logicalMDBXAssert(t, store.IsOpenV1() && store.Close() == nil, "close the other store")
	short := admissionNoRoom("refused_with_handles_of_closed_store", func(q *ImageCompleteRequestV1) { q.Room.Proof.Physical.Available-- })
	short.edit = admissionInFirstCallback(w.otherHandles(store))
	w.check(t, short)
	for _, world := range others {
		short.edit = admissionInFirstCallback(world.otherHandles(store))
		checkAdmissionOn(t, short, world)
	}
}

// otherHandles gives a request store, a copy of its account, and the Source and the grant of a new run in w.
func (w *admissionWorld) otherHandles(store *mdbx.Store) func(*ImageCompleteRequestV1) {
	return func(q *ImageCompleteRequestV1) {
		other := newHistoryRead(w.historyTestWorld, historyGenerousBudget())
		q.Store, q.Input.Account, q.Input.Source, q.Input.Grant = store, new(*q.Input.Account), other, other.grant
	}
}

func admissionCallbackRefusals() []admissionCase {
	cases := []admissionCase{{
		name: "refused_zero_walk_bound", category: testOutcomeStorageCapacity, cause: outcomeExpectSameErr(ErrImageSeedWalkLimitsV1), calls: admissionRead,
		change: func(q *ImageCompleteRequestV1) { q.WalkLimits.EntryPageRows = 0 },
		edit:   admissionInFirstCallback(func(q *ImageCompleteRequestV1) { q.WalkLimits.EntryPageRows = 1 }),
	}}
	for _, row := range []admissionRow{
		{"refused_without_old_pair", func(q *ImageCompleteRequestV1) { dropLastAdmissionNeed(&q.Room.Proof.Physical) }},
		{"refused_other_entry_count", func(q *ImageCompleteRequestV1) { q.Room.Proof.EntryCount++ }},
		{"refused_other_logical_bytes", func(q *ImageCompleteRequestV1) { q.Room.Proof.LogicalBytes++ }},
	} {
		tc := admissionNoRoom(row.name, row.change)
		tc.item, tc.edit = admissionThreeDuties, admissionInFirstCallback(spoilAdmissionRequest)
		cases = append(cases, tc)
	}
	return cases
}

// admissionInFirstCallback runs change on the request of the caller in the first callback of a call and then keeps a copy of that request in after.
func admissionInFirstCallback(change func(*ImageCompleteRequestV1)) func(*admissionCall) {
	return func(c *admissionCall) {
		q, changed := c.request, false
		c.run.hook = func(string) {
			if !changed {
				changed = true
				change(q)
				c.after = new(*q)
			}
		}
	}
}

// spoilAdmissionRequest changes the facts behind the lists and pointers of q and then its value fields.
func spoilAdmissionRequest(q *ImageCompleteRequestV1) {
	proof := q.Room.Proof
	for i, list := range [][]ImageCompleteOwnershipDutyV1{
		q.Retention.Duties.Headers, q.Retention.Duties.Bodies, q.Retention.Duties.Evidence, proof.Duties.Headers, proof.Duties.Bodies, proof.Duties.Evidence,
	} {
		list[0].Owner = i + 1
	}
	proof.Retained.Needs[0].Bytes, proof.Physical.Needs[0].Bytes = math.MaxUint64, math.MaxUint64
	*proof, *q.Retention, *q.Input.Grant = ImageCompleteRoomProofV1{}, ImageCompleteRetentionV1{}, ImageCompleteHistoryGrantV1{}
	summary, authority := &q.Input.TerminalSummary, q.Authority
	if q.Outer != nil {
		q.Outer.Raw[0] = 2
		*q.Outer = ImageCompleteOuterRecordV1{}
	}
	if carrier := authority.SourceIntent; carrier != nil {
		carrier.Payload[0] ^= 1
		*carrier = mdbx.TreeSourceIntentV1{}
	}
	summary.LastKey[0] ^= 1
	summary.Frontier.Levels[0].Depth++
	summary.AfterBaseSupply.SetInt64(5)
	*summary.Top.Node = mdbx.TreeNodeIDV1{}
	authority.Progress.Payload[0] ^= 1
	authority.Authority.Replay.TargetGenerationID++
	*authority, *q.Path, *q.ActiveTip = mdbx.TreeAuthorityV1{}, ImageCompletePathV1{}, 9
	spoilAdmissionFields(reflect.ValueOf(q).Elem())
}

// spoilAdmissionFields walks value by its type. It clears a field that is not zero, gives a nil error a value and changes another zero field as
// changeAdmissionField does. Pointers and the Source stay.
func spoilAdmissionFields(value reflect.Value) {
	if value.Kind() == reflect.Struct {
		for i := range value.NumField() {
			spoilAdmissionFields(value.Field(i))
		}
		return
	}
	switch {
	case value.Kind() == reflect.Pointer || value.Type() == reflect.TypeFor[ImageCompleteHistorySourceV1]():
	case !value.IsZero():
		value.SetZero()
	case value.Type() == reflect.TypeFor[error]():
		value.Set(reflect.ValueOf(admissionIOError()))
	default:
		changeAdmissionField(value)
	}
}

// admissionConditions lists the conditions of the later steps, alone first, without the named ones.
func admissionConditions(without ...admissionLater) []admissionLater {
	conditions := []admissionLater{admissionAlone, admissionOvertaken, admissionZeroBound, admissionZeroLimits, admissionCanceled, admissionShort}
	return slices.DeleteFunc(conditions, func(condition admissionLater) bool {
		return slices.ContainsFunc(without, func(left admissionLater) bool { return left.name == condition.name })
	})
}

// TestImageCompleteAdmissionArguments refuses a missing, malformed or foreign fact before a callback and before the conditions of later steps.
func TestImageCompleteAdmissionArguments(t *testing.T) {
	ordinary, economy, retained, archives := newAdmissionWorlds(t, 0xa7)
	refused := func(tc admissionCase) admissionCase {
		tc.category, tc.cause = testOutcomeLocalInvariant, admissionRefusal(imageHistoryInvalidInput, nil)
		return tc
	}
	before := func(w *admissionWorld, tc admissionCase, without ...admissionLater) {
		tc.name = w.name + "/" + tc.name
		w.check(t, refused(tc), admissionConditions(without...)...)
	}
	for _, argument := range admissionArguments() {
		before(ordinary, argument.admissionCase, argument.without...)
		checkAdmissionOn(t, refused(argument.admissionCase), append(archives, economy, retained)...)
	}
	for _, tc := range admissionModeCases() {
		before(economy, tc)
		before(retained, tc)
		checkAdmissionOn(t, refused(tc), archives[1:]...)
	}
	for _, row := range admissionOuterRows() {
		before(economy, admissionCase{name: row.name, change: row.change})
		checkAdmissionOn(t, refused(admissionCase{name: row.name, change: row.change}), append(archives[1:], retained)...)
	}
}

// admissionArgument is a case with the conditions that it overwrites.
type admissionArgument struct {
	admissionCase
	without []admissionLater
}

// admissionArguments returns cases that the first step refuses.
func admissionArguments() []admissionArgument {
	attempt, equal := new(historyTokenBox{X: 1}), new(historyTokenBox{X: 1})
	arguments := []admissionArgument{
		{admissionCase{
			name: "duties_of_attempt_with_equal_pointee", lawful: func(q *ImageCompleteRequestV1) { q.Input.Attempt, q.Retention.Attempt = attempt, attempt },
			change: func(q *ImageCompleteRequestV1) { q.Retention.Attempt = equal },
		}, nil},
		{admissionCase{
			name: "no_original", lawful: func(q *ImageCompleteRequestV1) { q.Input.OpeningConfig = mdbx.ConfigV1{} },
			change: func(q *ImageCompleteRequestV1) { q.Input.ExpectedOriginal = ImageCompleteExpectedOriginalV1{} },
		}, nil},
		{admissionCase{
			name: "path_at_genesis", lawful: func(q *ImageCompleteRequestV1) { q.Path.Context.PinHeight, q.Path.Base.Height = 0, 0 },
			change: func(q *ImageCompleteRequestV1) { q.Path.Target.TipHeight = 0 },
		}, nil},
		{admissionCase{name: "no_store", unusable: true, change: func(q *ImageCompleteRequestV1) { q.Store = nil }}, nil},
		{
			admissionCase{name: "nil_request", unusable: true, edit: func(c *admissionCall) { c.request = nil }},
			[]admissionLater{admissionOvertaken, admissionZeroBound, admissionZeroLimits, admissionShort},
		},
		{admissionCase{name: "tree_account", within: func(c *admissionCall, judge func()) {
			err := c.run.w.owner.WithOperation(mdbx.TreeOperation, func(account *mdbx.OperationAccount) error {
				c.request.Input.Account = account
				judge()
				return nil
			})
			logicalMDBXAssert(c.t, err == nil, "tree operation: %v", err)
		}}, nil},
	}
	for name, ctx := range map[string]context.Context{
		"nil": nil, "typed_nil": (*historyRun)(nil), "nil_channel": admissionNil(nil), "nil_func": admissionNilFunc(nil), "nil_map": admissionNilMap(nil), "nil_list": admissionNilList(nil),
	} {
		tc := admissionCase{name: name + "_context", edit: func(c *admissionCall) { c.ctx = ctx }}
		arguments = append(arguments, admissionArgument{tc, []admissionLater{admissionCanceled}})
	}
	add := func(rows []admissionRow, without ...admissionLater) {
		for _, row := range rows {
			arguments = append(arguments, admissionArgument{admissionCase{name: row.name, change: row.change}, without})
		}
	}
	add(slices.Concat(admissionNameRows(), admissionTokenRows(), admissionFactRows(), admissionEntryRows(), admissionPairRows(), admissionRoomRows()))
	add(admissionStatementRows(), admissionOvertaken)
	add(admissionLostRoomRows(), admissionShort)
	for _, tc := range admissionInvalidDutyCases() {
		arguments = append(arguments, admissionArgument{tc, nil})
	}
	return arguments
}

// admissionTokens lists values that are no nil interface and still no valid token.
func admissionTokens() map[string]any {
	return map[string]any{"typed_nil": (*int)(nil), "nested_slice": historyTokenBox{[]byte{1}}, "not_equal_to_itself": math.NaN()}
}

// admissionInvalidDutyCases makes one list of lawful duties invalid by their order or by an owner.
func admissionInvalidDutyCases() (cases []admissionCase) {
	lists := map[string][]ImageCompleteOwnershipDutyV1{
		"descending":           {admissionDuty(0x32, "archive"), admissionDuty(0x31, "archive")},
		"zero_owner":           {admissionDuty(0x31, 0)},
		"nil_owner":            {admissionDuty(0x31, nil)},
		"owner_not_comparable": {admissionDuty(0x31, []byte{1})},
	}
	for name, value := range admissionTokens() {
		lists["owner_"+name] = []ImageCompleteOwnershipDutyV1{admissionDuty(0x31, value)}
	}
	for name, duties := range lists {
		lawful := []ImageCompleteOwnershipDutyV1{admissionDuty(0x31, "archive")}
		if name == "descending" {
			lawful = append(lawful, admissionDuty(0x32, "archive"))
		}
		items := admissionDutyRows(lawful...)
		for i, row := range admissionDutyRows(duties...) {
			cases = append(cases, admissionCase{name: row.name + "_duties_" + name, item: items[i].change, change: row.change})
		}
	}
	return cases
}

// admissionTokenRows gives the attempt or the owner a value that is no valid token.
func admissionTokenRows() (rows []admissionRow) {
	for name, value := range admissionTokens() {
		rows = append(rows, admissionRow{"attempt_" + name, func(q *ImageCompleteRequestV1) { q.Input.Attempt, q.Retention.Attempt = value, value }},
			admissionRow{"owner_" + name, func(q *ImageCompleteRequestV1) { q.Owner = value }})
	}
	return rows
}

// otherStore creates an open store beside that of w with the same configuration and a database named by tag.
func (w *admissionWorld) otherStore(t *testing.T, tag byte) *mdbx.Store {
	t.Helper()
	store, err := mdbx.CreateTreeV1(filepath.Join(t.TempDir(), "other-tree"), w.cfg, testHashByte(tag))
	logicalMDBXAssert(t, err == nil, "create another store: %v", err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// TestImageCompleteAdmissionStore admits a request on a closed store and reports in a refusal whether its store is open after the last step.
func TestImageCompleteAdmissionStore(t *testing.T) {
	ordinary, economy, retained, archives := newAdmissionWorlds(t, 0xb3)
	for _, tc := range ordinary.storeCases(t) {
		ordinary.check(t, tc)
	}
	for _, w := range append(archives, economy, retained) {
		for _, tc := range w.storeCases(t) {
			checkAdmissionOn(t, tc, w)
		}
	}
}

// storeCases returns cases on stores other than that of w.
func (w *admissionWorld) storeCases(t *testing.T) (cases []admissionCase) {
	t.Helper()
	stores := [3]*mdbx.Store{}
	for i := range stores {
		stores[i] = w.otherStore(t, 0xb7+byte(i))
	}
	closed, open, last := stores[0], stores[1], stores[2]
	logicalMDBXAssert(t, closed.Close() == nil && !closed.IsOpenV1() && open.IsOpenV1() && last.IsOpenV1(), "one closed and two open stores")
	cases = append(cases, admissionCase{name: "closed_store", change: func(q *ImageCompleteRequestV1) { q.Store = closed }})
	cases = append(cases, admissionCase{
		name: "closed_store_without_scope", unusable: true, category: testOutcomeLocalInvariant, cause: admissionRefusal(imageHistoryInvalidInput, nil),
		lawful: func(q *ImageCompleteRequestV1) { q.Store = closed },
		change: func(q *ImageCompleteRequestV1) { q.Scope = "" },
	})
	cases = append(cases, admissionCase{
		name: "store_closed_by_callback", unusable: true, category: testOutcomeStorageCapacity, cause: admissionRefusal(imageHistoryLimits, nil), calls: admissionRead,
		lawful: func(q *ImageCompleteRequestV1) { q.Store = open },
		change: func(q *ImageCompleteRequestV1) { q.RecordBound = 0 },
		edit: func(c *admissionCall) {
			c.run.hook = func(string) { logicalMDBXAssert(c.t, open.Close() == nil, "close the store in the callback") }
		},
	})
	late := admissionNoRoom("store_closed_by_last_callback", func(q *ImageCompleteRequestV1) { q.Room.Proof.Physical.Available-- })
	late.lawful = func(q *ImageCompleteRequestV1) { q.Store = last }
	late.unusable, late.edit = true, func(c *admissionCall) {
		c.run.hook = func(string) {
			if len(c.run.calls) == len(admissionPolled) {
				logicalMDBXAssert(c.t, last.Close() == nil, "close the store in the last callback")
			}
		}
	}
	return append(cases, late)
}

// admissionStatementRows changes the two statements of which one names a lawful change.
func admissionStatementRows() []admissionRow {
	return []admissionRow{
		{"neither_current_nor_overtaken", func(q *ImageCompleteRequestV1) { q.Current, q.Overtaken = false, false }},
		{"current_and_overtaken", func(q *ImageCompleteRequestV1) { q.Current, q.Overtaken = true, true }},
	}
}

// admissionLostRoomRows gives a failed acquisition without a proof of room.
func admissionLostRoomRows() []admissionRow {
	return []admissionRow{
		{"failed_acquisition_without_cause", func(q *ImageCompleteRequestV1) { q.Room = ImageCompleteRoomV1{AcquisitionFailed: true} }},
		{"failed_acquisition_with_typed_nil", func(q *ImageCompleteRequestV1) {
			q.Room = ImageCompleteRoomV1{AcquisitionFailed: true, Cause: (*mdbx.EngineError)(nil)}
		}},
	}
}

func admissionNameRows() []admissionRow {
	return []admissionRow{
		{"no_database", func(q *ImageCompleteRequestV1) {
			original, retention := &q.Input.ExpectedOriginal, q.Retention
			for _, id := range []*[32]byte{
				&q.Input.DatabaseID, &original.Intent.DatabaseID, &original.Destination.DatabaseID, &retention.DatabaseID, &retention.Destination.DatabaseID,
			} {
				*id = [32]byte{}
			}
			clear(q.Authority.Progress.Payload[admissionDatabaseAt:admissionGenerationsAt])
			q.Room.Proof.ExpectedOriginal = *original
		}},
		{"no_attempt", func(q *ImageCompleteRequestV1) { q.Input.Attempt, q.Retention.Attempt = nil, nil }},
		{"attempt_of_zero_value", func(q *ImageCompleteRequestV1) { q.Input.Attempt, q.Retention.Attempt = uint64(0), uint64(0) }},
		{"attempt_not_comparable", func(q *ImageCompleteRequestV1) { q.Input.Attempt, q.Retention.Attempt = []byte{1}, []byte{1} }},
		{"no_grant", func(q *ImageCompleteRequestV1) { q.Input.Grant = nil }},
		{"grant_without_balance", func(q *ImageCompleteRequestV1) { q.Input.Grant = new(ImageCompleteHistoryGrantV1) }},
		{"no_account", func(q *ImageCompleteRequestV1) { q.Input.Account = nil }},
		{"no_source", func(q *ImageCompleteRequestV1) { q.Input.Source = nil }},
		{"nil_channel_source", func(q *ImageCompleteRequestV1) { q.Input.Source = admissionNil(nil) }},
		{"nil_func_source", func(q *ImageCompleteRequestV1) { q.Input.Source = admissionNilFunc(nil) }},
		{"nil_map_source", func(q *ImageCompleteRequestV1) { q.Input.Source = admissionNilMap(nil) }},
		{"nil_list_source", func(q *ImageCompleteRequestV1) { q.Input.Source = admissionNilList(nil) }},
		{"typed_nil_source", func(q *ImageCompleteRequestV1) { q.Input.Source = (*historyRun)(nil) }},
		{"no_owner", func(q *ImageCompleteRequestV1) { q.Owner = nil }},
		{"owner_of_zero_value", func(q *ImageCompleteRequestV1) { q.Owner = "" }},
		{"owner_not_comparable", func(q *ImageCompleteRequestV1) { q.Owner = []byte{1} }},
		{"no_scope", func(q *ImageCompleteRequestV1) { q.Scope = "" }},
		{"reader_set", func(q *ImageCompleteRequestV1) { q.Input.Reader = new(mdbx.Reader) }},
		{"outer_intent_set", func(q *ImageCompleteRequestV1) { q.Input.OuterIntent = new(q.Input.ExpectedOriginal.Intent) }},
	}
}

func admissionFactRows() []admissionRow {
	return []admissionRow{
		{"no_path", func(q *ImageCompleteRequestV1) { q.Path = nil }},
		{"no_authority", func(q *ImageCompleteRequestV1) { q.Authority = nil }},
		{"no_active_tip", func(q *ImageCompleteRequestV1) { q.ActiveTip = nil }},
		{"no_handoff_statement", func(q *ImageCompleteRequestV1) { q.NoInvalidityHandoffPending = false }},
		{"no_retention", func(q *ImageCompleteRequestV1) { q.Retention = nil }},
		{"pin_above_target", func(q *ImageCompleteRequestV1) { q.Path.Context.PinHeight = q.Path.Target.TipHeight + 1 }},
		{"base_above_target", func(q *ImageCompleteRequestV1) { q.Path.Base.Height = q.Path.Target.TipHeight + 1 }},
	}
}

func admissionEntryRows() []admissionRow {
	return []admissionRow{
		{"no_summary", func(q *ImageCompleteRequestV1) { q.Input.TerminalSummary = ImageCompleteTerminalSummaryV1{} }},
		{"summary_and_unfinished", func(q *ImageCompleteRequestV1) { q.EntryUnfinished = true }},
		{"summary_without_supply", func(q *ImageCompleteRequestV1) { q.Input.TerminalSummary.AfterBaseSupply = nil }},
		{"summary_without_last_key", func(q *ImageCompleteRequestV1) { q.Input.TerminalSummary.LastKey = nil }},
		{"summary_without_last_key_and_top_node", func(q *ImageCompleteRequestV1) {
			q.Input.TerminalSummary.LastKey, q.Input.TerminalSummary.Top.Node = nil, nil
		}},
		{"summary_without_top_node", func(q *ImageCompleteRequestV1) { q.Input.TerminalSummary.Top.Node = nil }},
	}
}

func admissionPairRows() []admissionRow {
	rows := []admissionRow{
		{"checkpoint_of_other_database", func(q *ImageCompleteRequestV1) { q.Authority.Progress.Payload[admissionDatabaseAt] ^= 1 }},
		{"checkpoint_below_prefix", func(q *ImageCompleteRequestV1) {
			q.Authority.Progress.Payload = q.Authority.Progress.Payload[:admissionPrefixBytes-1]
		}},
		{"checkpoint_with_refused_intent", func(q *ImageCompleteRequestV1) { q.Authority.Progress.Payload[admissionIntentAt] = 2 }},
		{"no_carrier", func(q *ImageCompleteRequestV1) { q.Authority.SourceIntent = nil }},
		{"duties_of_other_database", func(q *ImageCompleteRequestV1) { q.Retention.DatabaseID[0] ^= 1 }},
		{"duties_of_other_attempt", func(q *ImageCompleteRequestV1) { q.Retention.Attempt = uint64(10) }},
		{"duties_of_attempt_with_equal_text", func(q *ImageCompleteRequestV1) { q.Retention.Attempt = 9 }},
		{"original_intent_of_other_database", func(q *ImageCompleteRequestV1) { q.Input.ExpectedOriginal.Intent.DatabaseID[0] ^= 1 }},
		{"destination_of_other_database", func(q *ImageCompleteRequestV1) {
			q.Input.ExpectedOriginal.Destination.DatabaseID[0] ^= 1
			q.Retention.Destination.DatabaseID[0] ^= 1
			q.Authority.Progress.Payload[admissionDatabaseAt] ^= 1
		}},
		{"outer_record", func(q *ImageCompleteRequestV1) {
			q.Outer = &ImageCompleteOuterRecordV1{Found: true, Raw: bytes.Clone(q.Authority.SourceIntent.Payload)}
		}},
		{"outer_record_absent", func(q *ImageCompleteRequestV1) { q.Outer = &ImageCompleteOuterRecordV1{Absent: true} }},
		{"outer_record_damaged", func(q *ImageCompleteRequestV1) {
			q.Outer = &ImageCompleteOuterRecordV1{Damaged: true, Cause: admissionIOError()}
		}},
		{"outer_record_failed", func(q *ImageCompleteRequestV1) {
			q.Outer = &ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStorageIO, Cause: admissionIOError()}
		}},
	}
	for i, name := range []string{"active_current", "active_lag", "target_current", "target_lag"} {
		rows = append(rows, admissionRow{"checkpoint_of_other_" + name, func(q *ImageCompleteRequestV1) {
			q.Authority.Progress.Payload[admissionGenerationsAt+8*i+7] ^= 0x40
		}})
	}
	return append(rows, admissionFieldRows("duties_of_other", reflect.TypeFor[ImageDestinationV1](), "", func(q *ImageCompleteRequestV1) reflect.Value {
		return reflect.ValueOf(&q.Retention.Destination).Elem()
	})...)
}

func admissionRoomRows() []admissionRow {
	return []admissionRow{
		{"proof_intent_of_other_database", func(q *ImageCompleteRequestV1) { q.Room.Proof.ExpectedOriginal.Intent.DatabaseID[0] ^= 1 }},
		{"proof_destination_of_other_database", func(q *ImageCompleteRequestV1) { q.Room.Proof.ExpectedOriginal.Destination.DatabaseID[0] ^= 1 }},
		{"proof_of_other_database_beside_changed_plan", func(q *ImageCompleteRequestV1) {
			q.Room.Proof.ExpectedOriginal.Intent.DatabaseID[0] ^= 1
			q.Room.PlanChanged = true
		}},
		{"proof_of_other_database_beside_failed_acquisition", func(q *ImageCompleteRequestV1) {
			q.Room.Proof.ExpectedOriginal.Intent.DatabaseID[0] ^= 1
			q.Room.AcquisitionFailed, q.Room.Cause = true, admissionIOError()
		}},
		{"failed_acquisition_without_cause_beside_proof", func(q *ImageCompleteRequestV1) { q.Room.AcquisitionFailed = true }},
		{"failed_acquisition_with_nil_list_beside_proof", func(q *ImageCompleteRequestV1) {
			q.Room.AcquisitionFailed, q.Room.Cause = true, admissionNilList(nil)
		}},
		{"failed_acquisition_with_nil_channel_beside_proof", func(q *ImageCompleteRequestV1) {
			q.Room.AcquisitionFailed, q.Room.Cause = true, admissionNil(nil)
		}},
		{"failed_acquisition_with_nil_func_beside_proof", func(q *ImageCompleteRequestV1) {
			q.Room.AcquisitionFailed, q.Room.Cause = true, admissionNilFunc(nil)
		}},
		{"failed_acquisition_with_nil_map_beside_proof", func(q *ImageCompleteRequestV1) {
			q.Room.AcquisitionFailed, q.Room.Cause = true, admissionNilMap(nil)
		}},
		{"failed_acquisition_with_typed_nil_beside_proof", func(q *ImageCompleteRequestV1) {
			q.Room.AcquisitionFailed, q.Room.Cause = true, (*mdbx.EngineError)(nil)
		}},
	}
}

func admissionModeCases() []admissionCase {
	noMode := func(q *ImageCompleteRequestV1) {
		q.Input.ExpectedOriginal.Intent.ReplacementMode = ImageReplacementNoneV1
	}
	return []admissionCase{
		{name: "no_scope_beside_damaged_record", change: func(q *ImageCompleteRequestV1) { q.Scope, q.Outer.Raw = "", q.Outer.Raw[:463] }},
		{name: "no_outer_record", change: func(q *ImageCompleteRequestV1) { q.Outer = nil }},
		{name: "carrier", change: func(q *ImageCompleteRequestV1) {
			q.Authority.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: bytes.Clone(q.Outer.Raw)}
		}},
		{name: "ordinary_mode", item: noMode, change: func(q *ImageCompleteRequestV1) { q.Input.ExpectedOriginal.Intent.Replacement = false }},
		{name: "ordinary_mode_without_outer_record", item: noMode, change: func(q *ImageCompleteRequestV1) {
			q.Input.ExpectedOriginal.Intent.Replacement, q.Outer = false, nil
		}},
	}
}

func admissionOuterRows() []admissionRow {
	cause, raw := admissionIOError(), []byte{1}
	rows := []admissionRow{}
	for _, state := range []struct {
		name  string
		outer ImageCompleteOuterRecordV1
	}{
		{"no_state", ImageCompleteOuterRecordV1{}},
		{"found_and_absent", ImageCompleteOuterRecordV1{Found: true, Raw: raw, Absent: true}},
		{"found_and_damaged", ImageCompleteOuterRecordV1{Found: true, Raw: raw, Damaged: true, Cause: cause}},
		{"absent_and_damaged", ImageCompleteOuterRecordV1{Absent: true, Damaged: true, Cause: cause}},
		{"found_absent_and_damaged", ImageCompleteOuterRecordV1{Found: true, Raw: raw, Absent: true, Damaged: true, Cause: cause}},
		{"found_and_failed", ImageCompleteOuterRecordV1{Found: true, Raw: raw, ReadFailed: true, Result: testOutcomeStorageIO, Cause: cause}},
		{"absent_and_failed", ImageCompleteOuterRecordV1{Absent: true, ReadFailed: true, Result: testOutcomeStorageIO, Cause: cause}},
		{"damaged_and_failed", ImageCompleteOuterRecordV1{Damaged: true, ReadFailed: true, Result: testOutcomeStorageIO, Cause: cause}},
		{"damaged_without_cause", ImageCompleteOuterRecordV1{Damaged: true}},
		{"damaged_with_typed_nil", ImageCompleteOuterRecordV1{Damaged: true, Cause: (*mdbx.EngineError)(nil)}},
		{"damaged_with_nil_list", ImageCompleteOuterRecordV1{Damaged: true, Cause: admissionNilList(nil)}},
		{"failed_with_nil_list", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStorageIO, Cause: admissionNilList(nil)}},
		{"damaged_with_nil_channel", ImageCompleteOuterRecordV1{Damaged: true, Cause: admissionNil(nil)}},
		{"failed_with_nil_channel", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStorageIO, Cause: admissionNil(nil)}},
		{"damaged_with_nil_func", ImageCompleteOuterRecordV1{Damaged: true, Cause: admissionNilFunc(nil)}},
		{"failed_with_nil_func", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStorageIO, Cause: admissionNilFunc(nil)}},
		{"damaged_with_nil_map", ImageCompleteOuterRecordV1{Damaged: true, Cause: admissionNilMap(nil)}},
		{"failed_with_nil_map", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStorageIO, Cause: admissionNilMap(nil)}},
		{"failed_without_cause", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStorageIO}},
		{"failed_with_typed_nil", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStorageIO, Cause: (*mdbx.EngineError)(nil)}},
		{"failed_without_result", ImageCompleteOuterRecordV1{ReadFailed: true, Cause: cause}},
		{"failed_with_canonical_artifact_read", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeCanonicalArtifactRead, Cause: cause}},
		{"failed_with_recovery_artifact", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeRecoveryArtifact, Cause: cause}},
		{"failed_with_integrity", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStoreIntegrity, Cause: cause}},
		{"failed_with_precommit", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomePrecommit, Cause: cause}},
		{"failed_with_local_invariant", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeLocalInvariant, Cause: cause}},
		{"failed_with_persistence_old", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomePersistOld, Cause: cause}},
		{"failed_with_persistence_new", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomePersistNew, Cause: cause}},
		{"failed_with_persistence_unknown", ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomePersistUnknown, Cause: cause}},
	} {
		rows = append(rows, admissionRow{"outer_" + state.name, func(q *ImageCompleteRequestV1) {
			q.Outer = new(state.outer)
			q.Outer.Raw = bytes.Clone(state.outer.Raw)
		}})
	}
	return rows
}

// TestImageCompleteAdmissionChange ends an overtaken attempt before the conditions of later steps.
func TestImageCompleteAdmissionChange(t *testing.T) {
	const unfinished = "_with_unfinished_entry"
	overtaken := func(q *ImageCompleteRequestV1) { q.Current, q.Overtaken = false, true }
	ordinary, economy, retained, archives := newAdmissionWorlds(t, 0xa9)
	for _, w := range append(archives, ordinary, economy, retained) {
		rows := []admissionRow{{"", overtaken}, {unfinished, overtaken}}
		if w.intent.Replacement {
			rows = append(rows, []admissionRow{
				{"_damaged_bytes", func(q *ImageCompleteRequestV1) { overtaken(q); q.Outer.Raw = q.Outer.Raw[:463] }},
				{"_established_damage", func(q *ImageCompleteRequestV1) {
					overtaken(q)
					q.Outer = &ImageCompleteOuterRecordV1{Damaged: true, Cause: admissionIOError()}
				}},
				{"_failed_read", func(q *ImageCompleteRequestV1) {
					overtaken(q)
					q.Outer = &ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStorageIO, Cause: admissionIOError()}
				}},
			}...)
		}
		for _, row := range rows {
			tc := admissionCase{name: w.name + row.name, change: row.change, category: testOutcomeStalePlan, cause: outcomeExpectSameErr(errImageCompleteOvertaken), calls: admissionRead}
			if row.name == unfinished {
				tc.item = admissionUnfinished
			}
			w.check(t, tc, admissionConditions(admissionOvertaken)...)
		}
	}
}

// TestImageCompleteAdmissionOuterRecord judges the durable outer record of a replacement before the conditions of later steps.
func TestImageCompleteAdmissionOuterRecord(t *testing.T) {
	economy, retained := newAdmissionWorld(t, completeEconomy, 0xab), newAdmissionWorld(t, completeRetainedOld, 0xac)
	damage := errors.New("damaged outer record")
	unfinished := admissionCase{
		name: "established_damage_with_unfinished_entry", category: testOutcomeStoreIntegrity, cause: outcomeExpectSameErr(damage), calls: admissionRead, item: admissionUnfinished,
		change: func(q *ImageCompleteRequestV1) { q.Outer = &ImageCompleteOuterRecordV1{Damaged: true, Cause: damage} },
	}
	for _, w := range []*admissionWorld{economy, retained, economy.archived(), retained.archived()} {
		for _, tc := range append(w.outerRecordCases(), unfinished) {
			if w != economy {
				tc.name = w.name + "/" + tc.name
			}
			if tc.category == "" {
				w.check(t, tc)
			} else {
				w.check(t, tc, admissionConditions(admissionOvertaken)...)
			}
		}
	}
}

// outerRecordCases returns the cases of the outer record of a replacement on w.
func (w *admissionWorld) outerRecordCases() (cases []admissionCase) {
	release, database, mode, ordinary := w.intent, w.intent, w.intent, w.intent
	ordinary.Replacement, ordinary.ReplacementMode = false, ImageReplacementNoneV1
	release.Context.ReleasePinDigest, database.DatabaseID, mode.ReplacementMode = testHashByte(0x56), testHashByte(0x57), ImageReplacementEconomyV1+ImageReplacementRetainedOldV1-w.intent.ReplacementMode
	for _, row := range []struct {
		name   string
		record ImageSourceIntentV1
	}{{"exact", w.intent}, {"other_release", release}, {"other_database", database}, {"other_mode", mode}, {"ordinary_intent", ordinary}} {
		cases = append(cases, admissionCase{name: row.name, record: &row.record, change: func(q *ImageCompleteRequestV1) { q.Outer.Raw = logicalMDBXMust(row.record.Encode()) }})
	}
	cases = append(cases, admissionCase{name: "found_beside_cause_and_result", change: func(q *ImageCompleteRequestV1) {
		q.Outer.Cause, q.Outer.Result = admissionIOError(), testOutcomeStorageIO
	}})
	cases = append(cases, admissionCase{name: "found_beside_typed_nil_cause", change: func(q *ImageCompleteRequestV1) { q.Outer.Cause = (*mdbx.EngineError)(nil) }})
	refuse := func(name, category string, cause func(testing.TB, error), change func(*ImageCompleteRequestV1)) {
		cases = append(cases, admissionCase{name: name, change: change, category: category, cause: cause, calls: admissionRead})
	}
	undecodable, damage := outcomeExpectSameErr(errImageIntentInvalid), errors.New("damaged outer record")
	refuse("without_last_byte", testOutcomeStoreIntegrity, undecodable, func(q *ImageCompleteRequestV1) { q.Outer.Raw = q.Outer.Raw[:463] })
	refuse("other_version", testOutcomeStoreIntegrity, undecodable, func(q *ImageCompleteRequestV1) { q.Outer.Raw[0] = 2 })
	refuse("empty_bytes", testOutcomeStoreIntegrity, undecodable, func(q *ImageCompleteRequestV1) { q.Outer.Raw = nil })
	refuse("no_bytes_in_a_slice", testOutcomeStoreIntegrity, undecodable, func(q *ImageCompleteRequestV1) { q.Outer.Raw = []byte{} })
	refuse("established_absence", testOutcomeStoreIntegrity, outcomeExpectSameErr(errImageCompleteOuterAbsent), func(q *ImageCompleteRequestV1) { q.Outer = &ImageCompleteOuterRecordV1{Absent: true} })
	for _, tc := range admissionStrayOuterCases() {
		tc.calls = admissionRead
		cases = append(cases, tc)
	}
	refuse("established_damage", testOutcomeStoreIntegrity, outcomeExpectSameErr(damage), func(q *ImageCompleteRequestV1) {
		q.Outer = &ImageCompleteOuterRecordV1{Damaged: true, Cause: damage}
	})
	refuse("established_damage_by_cancellation", testOutcomeStoreIntegrity, outcomeExpectSameErr(context.Canceled), func(q *ImageCompleteRequestV1) {
		q.Outer = &ImageCompleteOuterRecordV1{Damaged: true, Cause: context.Canceled}
	})
	refuse("failed_read_storage_io_by_cancellation", testOutcomeStorageIO, outcomeExpectSameErr(context.Canceled), func(q *ImageCompleteRequestV1) {
		q.Outer = &ImageCompleteOuterRecordV1{ReadFailed: true, Result: testOutcomeStorageIO, Cause: context.Canceled}
	})
	for name, result := range map[string]string{
		"canceled": testOutcomeLocalCanceled, "stale_plan": testOutcomeStalePlan, "storage_capacity": testOutcomeStorageCapacity,
		"storage_concurrency": testOutcomeStorageConcur, "storage_transaction": testOutcomeStorageTxn, "storage_io": testOutcomeStorageIO,
	} {
		cause := errors.New("failed outer read")
		if result == testOutcomeStorageIO {
			cause = admissionIOError()
		}
		refuse("failed_read_"+name, result, outcomeExpectSameErr(cause), func(q *ImageCompleteRequestV1) {
			q.Outer = &ImageCompleteOuterRecordV1{ReadFailed: true, Result: result, Cause: cause}
		})
	}
	return cases
}

// admissionStrayOuterCases sets fields beside a state of the outer record that has no use for them. Bytes, where a row has them, are those of the complete request.
func admissionStrayOuterCases() []admissionCase {
	cause, absent := errors.New("cause of the owner"), outcomeExpectSameErr(errImageCompleteOuterAbsent)
	state := func(set func(*ImageCompleteOuterRecordV1)) func(*ImageCompleteRequestV1) {
		return func(q *ImageCompleteRequestV1) { q.Outer.Found = false; set(q.Outer) }
	}
	return []admissionCase{
		{name: "established_absence_beside_cause_and_result", category: testOutcomeStoreIntegrity, cause: absent, lawful: func(q *ImageCompleteRequestV1) {
			q.Outer.Cause, q.Outer.Result = admissionIOError(), testOutcomeStorageIO
		}, change: state(func(o *ImageCompleteOuterRecordV1) { o.Raw, o.Absent = nil, true })},
		{name: "established_absence_beside_typed_nil_cause", category: testOutcomeStoreIntegrity, cause: absent, lawful: func(q *ImageCompleteRequestV1) {
			q.Outer.Cause = (*mdbx.EngineError)(nil)
		}, change: state(func(o *ImageCompleteOuterRecordV1) { o.Absent = true })},
		{name: "established_absence_beside_bytes", category: testOutcomeStoreIntegrity, cause: absent, change: state(func(o *ImageCompleteOuterRecordV1) { o.Absent = true })},
		{name: "established_damage_beside_bytes_and_result", category: testOutcomeStoreIntegrity, cause: outcomeExpectSameErr(cause), lawful: func(q *ImageCompleteRequestV1) {
			q.Outer.Result = testOutcomeStorageIO
		}, change: state(func(o *ImageCompleteOuterRecordV1) { o.Damaged, o.Cause = true, cause })},
		{name: "failed_read_beside_bytes", category: testOutcomeStorageTxn, cause: outcomeExpectSameErr(cause), change: state(func(o *ImageCompleteOuterRecordV1) {
			o.ReadFailed, o.Cause, o.Result = true, cause, testOutcomeStorageTxn
		})},
	}
}

// admissionBound names one bound, the values that its predicate refuses and the last or free values that it accepts.
type admissionBound struct {
	name              string
	set               func(*ImageCompleteRequestV1, uint64)
	refused, accepted []uint64
}

func admissionPageBounds() []admissionBound {
	rows := []uint64{0, 1_441}
	return []admissionBound{
		{"index_rows", func(q *ImageCompleteRequestV1, v uint64) { q.Input.Limits.IndexPageRows = uint32(v) }, rows, []uint64{1, 1_440}},
		{"owner_rows", func(q *ImageCompleteRequestV1, v uint64) { q.Input.Limits.OwnerPageRows = uint32(v) }, rows, []uint64{1, 1_440}},
		{"index_bytes", func(q *ImageCompleteRequestV1, v uint64) { q.Input.Limits.IndexPageBytes = v }, []uint64{0, 119, 4_194_305}, []uint64{120, 4_194_304}},
		{"owner_bytes", func(q *ImageCompleteRequestV1, v uint64) { q.Input.Limits.OwnerPageBytes = v }, []uint64{0, 47, 4_194_305}, []uint64{48, 4_194_304}},
	}
}

// admissionWalkBounds derives its upper page bytes from the lane of 154611183 bytes. The result takes 512, the fixed frame 524288, one entry row 8192
// and two rows 2*96. The node page of 186 bytes leaves 154077813 for the entry page, and the entry page of 65604 bytes leaves 154012395 for the node page.
func admissionWalkBounds() []admissionBound {
	rows, free := []uint64{0, 1_441}, []uint64{1, math.MaxUint64}
	return []admissionBound{
		{"entry_rows", func(q *ImageCompleteRequestV1, v uint64) { q.WalkLimits.EntryPageRows = uint32(v) }, rows, []uint64{1, 1_440}},
		{"node_rows", func(q *ImageCompleteRequestV1, v uint64) { q.WalkLimits.NodePageRows = uint32(v) }, rows, []uint64{1, 1_440}},
		{"entry_bytes", func(q *ImageCompleteRequestV1, v uint64) { q.WalkLimits.EntryPageBytes = v }, []uint64{0, 65_603, 154_077_814, math.MaxUint64}, []uint64{65_604, 154_077_813}},
		{"node_bytes", func(q *ImageCompleteRequestV1, v uint64) { q.WalkLimits.NodePageBytes = v }, []uint64{0, 185, 154_012_396, math.MaxUint64}, []uint64{186, 154_012_395}},
		{"total_pages", func(q *ImageCompleteRequestV1, v uint64) { q.WalkLimits.MaxTotalPages = v }, []uint64{0}, free},
		{"read_bytes", func(q *ImageCompleteRequestV1, v uint64) { q.WalkLimits.MaxReadBytes = v }, []uint64{0}, free},
	}
}

// admissionGrant gives the request a grant with ceilings that expires at deadline on the clock of its run.
func admissionGrant(deadline time.Time, ceilings historyBudget) func(*ImageCompleteRequestV1) {
	return func(q *ImageCompleteRequestV1) {
		q.Input.Grant = newImageHistoryGrant(deadline, ceilings, q.Input.Grant.state.clock)
	}
}

// TestImageCompleteAdmissionBounds refuses a bound that its predicate refuses before the poll and admits its last accepted values.
func TestImageCompleteAdmissionBounds(t *testing.T) {
	ordinary, economy, retained, archives := newAdmissionWorlds(t, 0xac)
	for _, tc := range admissionBoundCases() {
		if tc.category == "" {
			ordinary.check(t, tc)
		} else {
			ordinary.check(t, tc, admissionAlone, admissionCanceled)
		}
		checkAdmissionOn(t, tc, append(archives, economy, retained)...)
	}
	for _, row := range []admissionRow{
		{"economy_with_no_index_rows", func(q *ImageCompleteRequestV1) { q.Input.Limits.IndexPageRows = 0 }},
		{"economy_with_no_records", func(q *ImageCompleteRequestV1) { q.RecordBound = 0 }},
		{"economy_with_no_entry_rows", func(q *ImageCompleteRequestV1) { q.WalkLimits.EntryPageRows = 0 }},
	} {
		tc := admissionCase{name: row.name, change: row.change, category: testOutcomeStorageCapacity, cause: admissionRefusal(imageHistoryLimits, nil), calls: admissionRead}
		if row.name == "economy_with_no_entry_rows" {
			tc.cause = outcomeExpectSameErr(ErrImageSeedWalkLimitsV1)
		}
		economy.check(t, tc, admissionCanceled)
	}
}

// admissionBoundCases returns the cases of the bounds and of the grant.
func admissionBoundCases() (cases []admissionCase) {
	history, walk := admissionRefusal(imageHistoryLimits, nil), outcomeExpectSameErr(ErrImageSeedWalkLimitsV1)
	refuse := func(name string, cause func(testing.TB, error), change func(*ImageCompleteRequestV1)) {
		cases = append(cases, admissionCase{name: name, change: change, category: testOutcomeStorageCapacity, cause: cause, calls: admissionRead})
	}
	judge := func(cause func(testing.TB, error), bounds ...admissionBound) {
		for _, bound := range bounds {
			for i, value := range slices.Concat(bound.refused, bound.accepted) {
				name, change := bound.name+"/"+strconv.FormatUint(value, 10), func(q *ImageCompleteRequestV1) { bound.set(q, value) }
				if i < len(bound.refused) {
					refuse(name, cause, change)
				} else {
					cases = append(cases, admissionCase{name: name, change: change})
				}
			}
		}
	}
	judge(history, admissionPageBounds()...)
	judge(walk, admissionWalkBounds()...)
	judge(history, admissionBound{"records", func(q *ImageCompleteRequestV1, v uint64) { q.RecordBound = v }, []uint64{0}, []uint64{1, math.MaxUint64}})
	granted := func(name string, change func(*ImageCompleteRequestV1)) {
		refuse(name, history, change)
		cases[len(cases)-1].lawful = admissionGrant(historyDeadline, historyGenerousBudget())
	}
	names := reflect.TypeFor[historyBudget]()
	for c := range names.NumField() {
		granted("zero_"+names.Field(c).Name, func(q *ImageCompleteRequestV1) { *q.Input.Grant.state.balance.initial.counters()[c] = 0 })
	}
	for _, value := range []uint64{1, math.MaxUint64} {
		cases = append(cases, admissionCase{name: "ceilings/" + strconv.FormatUint(value, 10), change: admissionGrant(historyDeadline, historyUniformBudget(value))})
	}
	cases = append(cases, admissionCase{name: "spent_grant", change: func(q *ImageCompleteRequestV1) {
		q.Input.Grant = newImageHistoryGrant(historyDeadline, historyUniformBudget(5), q.Input.Grant.state.clock)
		q.Input.Grant.state.balance.spent = historyUniformBudget(5)
	}})
	unfinished := func(name string, cause func(testing.TB, error), change func(*ImageCompleteRequestV1)) {
		cases = append(cases, admissionCase{name: name, item: admissionUnfinished, change: change, category: testOutcomeStorageCapacity, cause: cause, calls: admissionRead})
	}
	unfinished("unfinished_entry_with_no_entry_rows", walk, func(q *ImageCompleteRequestV1) { q.WalkLimits.EntryPageRows = 0 })
	unfinished("unfinished_entry_with_no_records", history, func(q *ImageCompleteRequestV1) { q.RecordBound = 0 })
	granted("no_deadline", func(q *ImageCompleteRequestV1) { q.Input.Grant.state.balance.deadline = time.Time{} })
	refuse("no_bounds", history, func(q *ImageCompleteRequestV1) {
		q.Input.Limits, q.WalkLimits, q.RecordBound, q.Room = ImageCompleteHistoryLimitsV1{}, ImageSeedWalkLimitsV1{}, 0, ImageCompleteRoomV1{}
	})
	return cases
}

// TestImageCompleteAdmissionPoll orders the context, the guard and the deadline before the storage room.
func TestImageCompleteAdmissionPoll(t *testing.T) {
	ordinary, economy, retained, archives := newAdmissionWorlds(t, 0xad)
	for _, tc := range admissionPollCases() {
		retained.check(t, tc, admissionAlone, admissionShort, admissionNoSpace)
		checkAdmissionOn(t, tc, append(archives, economy)...)
		tc.name = "ordinary/" + tc.name
		ordinary.check(t, tc, admissionAlone, admissionShort, admissionNoSpace)
	}
}

// admissionPollCases returns the refusals of the poll.
func admissionPollCases() (cases []admissionCase) {
	cancel := func(c *admissionCall) { c.run.end(context.Canceled) }
	revoke := func(c *admissionCall) { c.run.revoked = true }
	expire := func(c *admissionCall) { c.run.expire() }
	canceled, stale := admissionRefusal(imageHistoryCanceled, context.Canceled), admissionRefusal(imageHistoryStaleGuard, nil)
	expired := admissionRefusal(imageHistoryCanceled, context.DeadlineExceeded)
	for _, row := range []struct {
		name     string
		edits    []func(*admissionCall)
		category string
		cause    func(testing.TB, error)
		calls    int // of admissionPolled
	}{
		{"canceled", []func(*admissionCall){cancel}, testOutcomeLocalCanceled, canceled, 3},
		{"revoked", []func(*admissionCall){revoke}, testOutcomeStalePlan, stale, 4},
		{"replaced_after_arguments", []func(*admissionCall){func(c *admissionCall) {
			c.run.hook = func(site string) {
				if site == "done" {
					c.run.incarnation = 8
				}
			}
		}}, testOutcomeStalePlan, stale, 5},
		{"expired", []func(*admissionCall){expire}, testOutcomeLocalCanceled, expired, 7},
		{"canceled_and_revoked", []func(*admissionCall){cancel, revoke}, testOutcomeLocalCanceled, canceled, 3},
		{"canceled_and_expired", []func(*admissionCall){cancel, expire}, testOutcomeLocalCanceled, canceled, 3},
		{"revoked_and_expired", []func(*admissionCall){revoke, expire}, testOutcomeStalePlan, stale, 4},
		{"canceled_revoked_and_expired", []func(*admissionCall){cancel, revoke, expire}, testOutcomeLocalCanceled, canceled, 3},
	} {
		tc := admissionCase{name: row.name, category: row.category, cause: row.cause, calls: admissionPolled[:row.calls], edit: func(c *admissionCall) {
			for _, edit := range row.edits {
				edit(c)
			}
		}}
		cases = append(cases, tc)
	}
	unfinished := cases[0]
	unfinished.name, unfinished.item = "canceled_with_unfinished_entry", admissionUnfinished
	return append(cases, unfinished, admissionCanceledAtEnd(canceled))
}

// admissionCanceledAtEnd cancels the context in the last read of the guard. The end of the context is seen on its channel, after which the poll asks once
// more for its error.
func admissionCanceledAtEnd(cause func(testing.TB, error)) admissionCase {
	last := admissionCase{name: "canceled_in_last_guard_read", category: testOutcomeLocalCanceled, cause: cause, calls: append(slices.Clone(admissionPolled), "context")}
	last.edit = func(c *admissionCall) {
		reads := 0
		c.run.hook = func(site string) {
			if site == "incarnation" {
				reads++
			}
			if reads == 3 && c.run.err == nil {
				c.run.end(context.Canceled)
			}
		}
	}
	return last
}

// TestImageCompleteAdmissionRoom admits a proof that was made for the request and whose unions have room, and ends otherwise with the result of the room.
func TestImageCompleteAdmissionRoom(t *testing.T) {
	ordinary, economy, w, archives := newAdmissionWorlds(t, 0xae)
	check := func(tc admissionCase) {
		w.check(t, tc)
		checkAdmissionOn(t, tc, append(archives, ordinary, economy)...)
	}
	w.check(t, admissionCase{name: "physical/8392704", change: func(q *ImageCompleteRequestV1) { q.Room.Proof.Physical.Available = 8_392_704 }})
	w.check(t, admissionNoRoom("physical/8392703", func(q *ImageCompleteRequestV1) { q.Room.Proof.Physical.Available = 8_392_703 }))
	for _, row := range slices.Concat(admissionStateRows(), admissionOtherProofRows(), admissionOriginalRows()) {
		check(admissionNoRoom(row.name, row.change))
	}
	for _, tc := range slices.Concat(admissionStateCases(), admissionUnionCases()) {
		check(tc)
	}
	for _, union := range admissionUnions() {
		check(admissionCase{name: union.name + "/identity_twice", change: func(q *ImageCompleteRequestV1) {
			needs := &union.of(q).Needs
			*needs = append(*needs, (*needs)[0])
		}})
		w.check(t, admissionCase{name: union.name + "/old_pair_marked_at_repetition", change: func(q *ImageCompleteRequestV1) {
			of := union.of(q)
			marked := of.Needs[len(of.Needs)-1]
			of.Needs[len(of.Needs)-1].Old = false
			of.Needs = append(of.Needs, marked)
		}})
		check(admissionCase{name: union.name + "/number_twice", change: func(q *ImageCompleteRequestV1) {
			of := union.of(q)
			of.Needs = append(of.Needs, ImageCompleteRoomNeedV1{Identity: 7, Bytes: 1}, ImageCompleteRoomNeedV1{Identity: 7, Bytes: 1})
			of.Available++
		}})
		check(admissionCase{name: union.name + "/spare_byte", change: func(q *ImageCompleteRequestV1) { union.of(q).Available++ }})
		check(admissionCase{name: union.name + "/largest_sum", change: func(q *ImageCompleteRequestV1) {
			of := union.of(q)
			of.Needs, of.Available = append(of.Needs, ImageCompleteRoomNeedV1{Identity: "rest", Bytes: math.MaxUint64 - of.Available}), math.MaxUint64
		}})
		overflow := admissionNoRoomBeside(union.name+"/overflow", func(q *ImageCompleteRequestV1) { fundAdmissionUnion(union.of(q)) }, func(q *ImageCompleteRequestV1) {
			union.of(q).Needs[0].Bytes = math.MaxUint64
		})
		overflow.cause = admissionRefusal(imageHistoryOverflow, nil)
		check(overflow)
	}
	for _, tc := range slices.Concat(admissionLostProofCases(), admissionDutyProofCases()) {
		check(tc)
	}
}

// admissionLostProofCases returns refusals of the storage step with a result or an item of their own.
func admissionLostProofCases() (cases []admissionCase) {
	for name, cause := range map[string]error{
		"failed_acquisition": admissionIOError(), "failed_acquisition_by_cancellation": context.Canceled,
		"failed_acquisition_by_capacity": &mdbx.EngineError{Class: mdbx.EngineCapacity, Operation: "get", Code: 28},
	} {
		failed := admissionNoRoom(name, func(q *ImageCompleteRequestV1) { q.Room = ImageCompleteRoomV1{AcquisitionFailed: true, Cause: cause} })
		failed.category, failed.cause = testOutcomeStorageIO, outcomeExpectSameErr(cause)
		cases = append(cases, failed)
	}
	for name, cause := range map[string]error{
		"changed_plan": nil, "changed_plan_beside_cause": admissionIOError(), "changed_plan_beside_typed_nil_cause": (*mdbx.EngineError)(nil),
	} {
		changed := admissionNoRoomBeside(name, func(q *ImageCompleteRequestV1) { q.Room.Cause = cause }, func(q *ImageCompleteRequestV1) {
			q.Room.Proof, q.Room.PlanChanged = nil, true
		})
		changed.category, changed.cause = testOutcomeStalePlan, outcomeExpectSameErr(errImageCompleteOvertaken)
		cases = append(cases, changed)
	}
	for _, row := range []admissionRow{
		{"short_physical", func(q *ImageCompleteRequestV1) { q.Room.Proof.Physical.Available-- }},
		{"short_retained", func(q *ImageCompleteRequestV1) { q.Room.Proof.Retained.Available-- }},
		{"proof_without_completeness", func(q *ImageCompleteRequestV1) { q.Room.Proof.Complete = false }},
		{"proof_for_other_pair", func(q *ImageCompleteRequestV1) { q.Room.Proof.ExpectedOriginal.Destination.TargetCurrentID += 2 }},
		{"proof_for_header_duty", func(q *ImageCompleteRequestV1) {
			q.Room.Proof.Duties.Headers = []ImageCompleteOwnershipDutyV1{admissionDuty(0x31, "archive")}
		}},
	} {
		unfinished := admissionNoRoom("unfinished_entry_with_"+row.name, row.change)
		unfinished.item = admissionUnfinished
		cases = append(cases, unfinished)
	}
	return cases
}

// TestImageCompleteAdmissionOldPair requires the old pair in both unions of a request that preserves one, and counts a marked need in the other modes too.
func TestImageCompleteAdmissionOldPair(t *testing.T) {
	ordinary, economy, retained, archives := newAdmissionWorlds(t, 0xbe)
	for _, w := range append(archives, ordinary, economy, retained) {
		for _, tc := range w.oldPairCases() {
			checkAdmissionOn(t, tc, w)
		}
	}
	for _, w := range append(archives[:2], ordinary, economy) {
		for _, union := range admissionUnions() {
			checkAdmissionOn(t, admissionNoRoomBeside(union.name+"_short_with_marked_need", func(q *ImageCompleteRequestV1) {
				union.of(q).Needs[0].Old = true
			}, func(q *ImageCompleteRequestV1) { union.of(q).Available-- }), w)
		}
	}
	for _, union := range admissionUnions() {
		drop := func(q *ImageCompleteRequestV1) { dropLastAdmissionNeed(union.of(q)) }
		record := admissionNoRoomBeside(union.name+"_without_old_pair_beside_economy_record", func(q *ImageCompleteRequestV1) {
			q.Outer.Raw = logicalMDBXMust(economy.intent.Encode())
		}, drop)
		record.record = &economy.intent
		retained.check(t, record)
		retained.check(t, admissionNoRoomBeside(union.name+"_without_old_pair_beside_economy_checkpoint", func(q *ImageCompleteRequestV1) {
			q.Authority.Progress.Payload[admissionIntentAt+2] = byte(ImageReplacementEconomyV1)
		}, drop))
		retained.check(t, admissionCase{name: union.name + "_with_old_pair_of_no_bytes", change: func(q *ImageCompleteRequestV1) {
			of := union.of(q)
			old := &of.Needs[len(of.Needs)-1]
			of.Available -= old.Bytes
			old.Bytes = 0
		}})
	}
}

// oldPairCases combines modes, forms of entry and duties of a request on w with unions that hold an old pair or not.
func (w *admissionWorld) oldPairCases() (cases []admissionCase) {
	keep := func(q *ImageCompleteRequestV1) {}
	modes := []admissionRow{{"", keep}}
	if w.intent.ReplacementMode == ImageReplacementEconomyV1 {
		modes = append(modes, admissionRow{"no_mode/", func(q *ImageCompleteRequestV1) {
			q.Input.ExpectedOriginal.Intent.ReplacementMode = ImageReplacementNoneV1
		}})
	}
	for _, mode := range modes {
		for _, entry := range []admissionRow{{"terminal", keep}, {"unfinished", admissionUnfinished}, {"no_entries", func(q *ImageCompleteRequestV1) {
			q.Input.TerminalSummary.EntryCount, q.Input.TerminalSummary.LastKey, q.Input.TerminalSummary.Top.Node = 0, nil, nil
		}}} {
			for _, duties := range []admissionRow{{"no_duty", keep}, {"duties", admissionThreeDuties}} {
				item := func(q *ImageCompleteRequestV1) { mode.change(q); entry.change(q); duties.change(q) }
				for _, without := range []string{"none", "retained", "physical", "both"} {
					tc := admissionCase{name: mode.name + entry.name + "/" + duties.name + "/without_" + without}
					if w.intent.ReplacementMode == ImageReplacementRetainedOldV1 && without != "none" {
						tc = admissionNoRoomBeside(tc.name, admissionOldPairs("none"), nil)
					}
					tc.item, tc.change = item, admissionOldPairs(without)
					cases = append(cases, tc)
				}
			}
		}
	}
	return cases
}

// admissionOldPairs gives a union an old pair unless without is its name or both, and makes the unions fit exactly.
func admissionOldPairs(without string) func(*ImageCompleteRequestV1) {
	return func(q *ImageCompleteRequestV1) {
		for _, union := range admissionUnions() {
			of := union.of(q)
			needs := slices.DeleteFunc(of.Needs, func(need ImageCompleteRoomNeedV1) bool { return need.Old })
			if without != union.name && without != "both" {
				needs = append(needs, ImageCompleteRoomNeedV1{Identity: admissionOldPair, Bytes: admissionOldPhysical, Old: true})
			}
			*of = admissionUnion(needs)
		}
	}
}

// admissionDutyProofCases returns proofs whose duties differ from those of the request.
func admissionDutyProofCases() (cases []admissionCase) {
	duties := []ImageCompleteOwnershipDutyV1{admissionDuty(0x31, "archive"), admissionDuty(0x31, "relay")}
	lists := func(edit func([]ImageCompleteOwnershipDutyV1)) func(*ImageCompleteRequestV1) {
		return func(q *ImageCompleteRequestV1) {
			for _, list := range [][]ImageCompleteOwnershipDutyV1{q.Room.Proof.Duties.Headers, q.Room.Proof.Duties.Bodies, q.Room.Proof.Duties.Evidence} {
				edit(list)
			}
		}
	}
	for _, proof := range []admissionRow{
		{"proof_for_reordered_", lists(slices.Reverse[[]ImageCompleteOwnershipDutyV1])},
		{"proof_for_other_digest_of_", lists(func(list []ImageCompleteOwnershipDutyV1) {
			if len(list) > 0 {
				list[1].Digest[31] ^= 2
			}
		})},
		{"proof_with_owner_not_comparable_of_", lists(func(list []ImageCompleteOwnershipDutyV1) {
			if len(list) > 0 {
				list[0].Owner = []byte{1}
			}
		})},
		{"proof_without_", func(q *ImageCompleteRequestV1) { q.Room.Proof.Duties = ImageCompleteDutiesV1{} }},
	} {
		for _, row := range admissionDutyRows(duties...) {
			tc := admissionNoRoom(proof.name+row.name+"_duties", proof.change)
			tc.item = row.change
			cases = append(cases, tc)
		}
	}
	for name, pair := range map[string][2]any{"text": {7, uint64(7)}, "pointee": {new(historyTokenBox{X: 1}), new(historyTokenBox{X: 1})}} {
		for _, row := range admissionDutyRows(admissionDuty(0x31, pair[0])) {
			tc := admissionNoRoom("proof_with_owner_of_equal_"+name+"_in_"+row.name+"_duties", lists(func(list []ImageCompleteOwnershipDutyV1) {
				if len(list) > 0 {
					list[0].Owner = pair[1]
				}
			}))
			tc.item = row.change
			cases = append(cases, tc)
		}
	}
	return cases
}

// TestImageCompleteAdmissionRetained fits the retained needs of a profile exactly and refuses one byte less. The seeds, indexes and headers take
// 2968+161504+106708 = 271180 bytes. The bodies of ARCHIVE take 214858 more, together 486038.
func TestImageCompleteAdmissionRetained(t *testing.T) {
	for i, row := range []struct {
		shape        completeShape
		exact, short uint64
	}{{completeBase720, 271_180, 271_179}, {completeArchive, 486_038, 486_037}} {
		available := func(bytes uint64) func(*ImageCompleteRequestV1) {
			return func(q *ImageCompleteRequestV1) { q.Room.Proof.Retained.Available = admissionOtherRetained + bytes }
		}
		t.Run(row.shape.name, func(t *testing.T) {
			w := newAdmissionWorld(t, row.shape, 0xb0+byte(i))
			w.check(t, admissionCase{name: "exact", change: available(row.exact)})
			w.check(t, admissionNoRoom("short", available(row.short)))
			if w.archive {
				w.check(t, admissionNoRoom("short_physical", func(q *ImageCompleteRequestV1) { q.Room.Proof.Physical.Available-- }))
			}
		})
	}
}

type admissionUnionOf struct {
	name string
	of   func(*ImageCompleteRequestV1) *ImageCompleteRoomUnionV1
}

func admissionUnions() []admissionUnionOf {
	return []admissionUnionOf{
		{"retained", func(q *ImageCompleteRequestV1) *ImageCompleteRoomUnionV1 { return &q.Room.Proof.Retained }},
		{"physical", func(q *ImageCompleteRequestV1) *ImageCompleteRoomUnionV1 { return &q.Room.Proof.Physical }},
	}
}

// admissionUnionCases changes one union so that the storage step refuses it.
func admissionUnionCases() (cases []admissionCase) {
	for _, union := range admissionUnions() {
		add := func(name string, needs ...ImageCompleteRoomNeedV1) {
			last := len(needs) - 1
			cases = append(cases, admissionNoRoomBeside(union.name+"/"+name, func(q *ImageCompleteRequestV1) {
				of := union.of(q)
				of.Needs, of.Available = append(of.Needs, needs[:last]...), math.MaxUint64
			}, func(q *ImageCompleteRequestV1) { union.of(q).Needs = append(union.of(q).Needs, needs[last]) }))
		}
		add("need_without_identity", ImageCompleteRoomNeedV1{Bytes: 1})
		add("identity_of_zero_value", ImageCompleteRoomNeedV1{Identity: "", Bytes: 1})
		add("identity_not_comparable", ImageCompleteRoomNeedV1{Identity: []byte{1}, Bytes: 1})
		add("identity_with_two_amounts", ImageCompleteRoomNeedV1{Identity: "other", Bytes: 1})
		add("need_of_zero_value", ImageCompleteRoomNeedV1{})
		add("identity_with_second_amount_of_zero", ImageCompleteRoomNeedV1{Identity: "other"})
		add("identity_with_first_amount_of_zero", ImageCompleteRoomNeedV1{Identity: "late"}, ImageCompleteRoomNeedV1{Identity: "late", Bytes: 1})
		add("number_with_two_amounts", ImageCompleteRoomNeedV1{Identity: 7, Bytes: 1}, ImageCompleteRoomNeedV1{Identity: 7, Bytes: 2})
		add("identity_with_larger_amount", ImageCompleteRoomNeedV1{Identity: "other", Bytes: 1 << 40})
		for name, value := range admissionTokens() {
			add("identity_"+name, ImageCompleteRoomNeedV1{Identity: value, Bytes: 1})
		}
		for name, pair := range map[string][2]any{
			"short_with_equal_text": {7, uint64(7)}, "short_with_equal_pointees": {new(historyTokenBox{X: 1}), new(historyTokenBox{X: 1})},
		} {
			cases = append(cases, admissionNoRoomBeside(union.name+"/"+name, func(q *ImageCompleteRequestV1) {
				of := union.of(q)
				of.Needs = append(of.Needs, ImageCompleteRoomNeedV1{Identity: pair[0], Bytes: 1}, ImageCompleteRoomNeedV1{Identity: pair[1], Bytes: 1})
				of.Available += 2
			}, func(q *ImageCompleteRequestV1) { union.of(q).Available-- }))
		}
		cases = append(cases, admissionNoRoom(union.name+"/without_needs", func(q *ImageCompleteRequestV1) { union.of(q).Needs = nil }))
	}
	return append(cases, admissionNoRoom("retained/short", func(q *ImageCompleteRequestV1) { q.Room.Proof.Retained.Available-- }))
}

// fundAdmissionUnion adds a need of one byte to union and gives it as much room as there can be.
func fundAdmissionUnion(union *ImageCompleteRoomUnionV1) {
	union.Needs, union.Available = append(union.Needs, ImageCompleteRoomNeedV1{Identity: "rest", Bytes: 1}), math.MaxUint64
}

// dropLastAdmissionNeed leaves out the old pair of a union that was made for a RETAINED_OLD replacement.
func dropLastAdmissionNeed(union *ImageCompleteRoomUnionV1) {
	union.Needs = union.Needs[:len(union.Needs)-1]
}

// admissionStateCases returns rooms whose fault stands beside a cause or a need that is admitted without it.
func admissionStateCases() []admissionCase {
	cause := func(q *ImageCompleteRequestV1) { q.Room.Cause = admissionIOError() }
	return []admissionCase{
		admissionNoRoomBeside("proof_and_failure", cause, func(q *ImageCompleteRequestV1) { q.Room.AcquisitionFailed = true }),
		admissionNoRoomBeside("proof_failure_and_change", cause, func(q *ImageCompleteRequestV1) { q.Room.AcquisitionFailed, q.Room.PlanChanged = true, true }),
		admissionNoRoomBeside("retained_short_beside_physical_overflow", func(q *ImageCompleteRequestV1) { fundAdmissionUnion(&q.Room.Proof.Physical) }, func(q *ImageCompleteRequestV1) {
			q.Room.Proof.Retained.Available--
			q.Room.Proof.Physical.Needs[0].Bytes = math.MaxUint64
		}),
		admissionNoRoomBeside("proof_for_other_pair_beside_overflow", func(q *ImageCompleteRequestV1) { fundAdmissionUnion(&q.Room.Proof.Retained) }, func(q *ImageCompleteRequestV1) {
			q.Room.Proof.ExpectedOriginal.Destination.TargetCurrentID += 2
			q.Room.Proof.Retained.Needs[0].Bytes = math.MaxUint64
		}),
	}
}

func admissionStateRows() []admissionRow {
	return []admissionRow{
		{"no_state", func(q *ImageCompleteRequestV1) { q.Room = ImageCompleteRoomV1{} }},
		{"proof_and_change", func(q *ImageCompleteRequestV1) { q.Room.PlanChanged = true }},
		{"failure_and_change", func(q *ImageCompleteRequestV1) {
			q.Room = ImageCompleteRoomV1{AcquisitionFailed: true, Cause: admissionIOError(), PlanChanged: true}
		}},
		{"proof_without_completeness", func(q *ImageCompleteRequestV1) { q.Room.Proof.Complete = false }},
	}
}

func admissionOtherProofRows() []admissionRow {
	duty := []ImageCompleteOwnershipDutyV1{admissionDuty(0x31, "archive")}
	return []admissionRow{
		{"proof_for_economy", func(q *ImageCompleteRequestV1) {
			q.Room.Proof.ExpectedOriginal.Intent.ReplacementMode = ImageReplacementEconomyV1
		}},
		{"proof_for_other_profile", func(q *ImageCompleteRequestV1) {
			q.Room.Proof.ExpectedOriginal.Intent.Profile = mdbx.StorageProfileArchiveV1
		}},
		{"proof_for_other_base", func(q *ImageCompleteRequestV1) { q.Room.Proof.ExpectedOriginal.Intent.Base.Height += 720 }},
		{"proof_for_other_base_work", func(q *ImageCompleteRequestV1) { q.Room.Proof.ExpectedOriginal.BaseWork[39] ^= 1 }},
		{"proof_for_other_pair", func(q *ImageCompleteRequestV1) { q.Room.Proof.ExpectedOriginal.Destination.TargetCurrentID += 2 }},
		{"proof_for_other_entry_count", func(q *ImageCompleteRequestV1) { q.Room.Proof.EntryCount++ }},
		{"proof_for_other_logical_bytes", func(q *ImageCompleteRequestV1) { q.Room.Proof.LogicalBytes++ }},
		{"proof_for_smaller_entry_count", func(q *ImageCompleteRequestV1) { q.Room.Proof.EntryCount-- }},
		{"proof_for_smaller_logical_bytes", func(q *ImageCompleteRequestV1) { q.Room.Proof.LogicalBytes-- }},
		{"proof_for_unfinished_entry", func(q *ImageCompleteRequestV1) { q.Room.Proof.EntryUnfinished = true }},
		{"proof_for_summary_of_unfinished_entry", admissionUnfinished},
		{"proof_for_header_duty", func(q *ImageCompleteRequestV1) { q.Room.Proof.Duties.Headers = slices.Clone(duty) }},
		{"proof_for_body_duty", func(q *ImageCompleteRequestV1) { q.Room.Proof.Duties.Bodies = slices.Clone(duty) }},
		{"proof_for_evidence_duty", func(q *ImageCompleteRequestV1) { q.Room.Proof.Duties.Evidence = slices.Clone(duty) }},
	}
}

// admissionOriginalRows changes one field of the original of the proof in a row. A changed database makes the proof foreign instead.
func admissionOriginalRows() []admissionRow {
	return admissionFieldRows("proof_for_other", reflect.TypeFor[ImageCompleteExpectedOriginalV1](), "DatabaseID", func(q *ImageCompleteRequestV1) reflect.Value {
		return reflect.ValueOf(&q.Room.Proof.ExpectedOriginal).Elem()
	})
}

// admissionFieldRows changes one field of the value that of returns in a row, walking its type owner, and leaves out the fields called without.
func admissionFieldRows(prefix string, owner reflect.Type, without string, of func(*ImageCompleteRequestV1) reflect.Value) (rows []admissionRow) {
	var walk func(owner reflect.Type, name string, at []int)
	walk = func(owner reflect.Type, name string, at []int) {
		if owner.Kind() != reflect.Struct {
			rows = append(rows, admissionRow{prefix + name, func(q *ImageCompleteRequestV1) { changeAdmissionField(of(q).FieldByIndex(at)) }})
			return
		}
		for i := range owner.NumField() {
			if field := owner.Field(i); field.Name != without {
				walk(field.Type, name+"_"+field.Name, append(slices.Clone(at), i))
			}
		}
	}
	walk(owner, "", nil)
	return rows
}

// changeAdmissionField flips a flag or the low bit of a number or of the first byte of an array.
func changeAdmissionField(field reflect.Value) {
	if field.Kind() == reflect.Bool {
		field.SetBool(!field.Bool())
		return
	}
	if field.Kind() == reflect.Array {
		field = field.Index(0)
	}
	field.SetUint(field.Uint() ^ 1)
}
