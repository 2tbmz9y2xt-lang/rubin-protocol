//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// Results, truths and the canonical effect of ImageCompleteOutcomeV1 (RUBIN_MEMPOOL_POLICY.md Sections 6.4.1.8 and 6.4.1.9).
const (
	ImageCompleteResultLocalCancelledV1        = "LOCAL_CANCEL" + "LED"
	ImageCompleteResultStaleLocalPlanV1        = "STALE_LOCAL_PLAN"
	ImageCompleteResultCanonicalArtifactReadV1 = "LOCAL_RESOURCE_UNAVAILABLE(canonical_artifact_read)"
	ImageCompleteResultRecoveryArtifactV1      = "LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact)"
	ImageCompleteResultStorageCapacityV1       = "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"
	ImageCompleteResultStorageConcurrencyV1    = "LOCAL_RESOURCE_UNAVAILABLE(storage_concurrency)"
	ImageCompleteResultStorageTransactionV1    = "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)"
	ImageCompleteResultStorageIOV1             = "LOCAL_RESOURCE_UNAVAILABLE(storage_io)"
	ImageCompleteResultPrecommitV1             = "LOCAL_PERSISTENCE_ERROR(precommit)"
	ImageCompleteResultLocalInvariantV1        = "TERMINAL_LOCAL_INVARIANT(evidence)"
	ImageCompleteResultStoreIntegrityV1        = "TERMINAL_STORE_INTEGRITY(canonical)"
	ImageCompleteResultPersistenceOldV1        = "TERMINAL_PERSISTENCE(old)"
	ImageCompleteResultPersistenceNewV1        = "TERMINAL_PERSISTENCE(new)"
	ImageCompleteResultPersistenceUnknownV1    = "TERMINAL_PERSISTENCE(neither_or_unreadable)"
	ImageCompleteCanonicalEffectNoneV1         = "none"
	ImageCompleteLogicalTruthOldV1             = "OLD"
	ImageCompleteLogicalTruthNewV1             = "NEW"
	ImageCompleteLogicalTruthUnknownV1         = "UNKNOWN"
)

// First causes of the refusals that bring no error of their own.
var (
	errImageCompleteTargetWrong = errors.New("stored authority at key 0x02 contradicts the protected header path")
	errImageCompleteTargetLocal = errors.New("protected facts of the attempt do not establish its target")
	errImageCompleteOvertaken   = errors.New("a verified lawful change overtook the attempt")
)

// ImageCompleteOutcomeV1 is the owned result of one IMAGE COMPLETE publication attempt
// (RUBIN_MEMPOOL_POLICY.md Sections 6.4.1.8 and 6.4.1.9). No outcome publishes a canonical image or permits an observer.
// An attempt on a Store that was unusable before it reports the retained truth and error of that call, with the error undivided
// in PrimaryCause, and no Category, PublicResult, LogicalTruth, acknowledgement, cursor or direction of its own. A refusal without
// a native call has a Category on such a Store too. No outcome clears a direction of an earlier one, on a usable Store neither,
// so PriorDirectionsRemainInForce is true on every outcome.
type ImageCompleteOutcomeV1 struct {
	// The attempt, database, owner and scope that the caller named.
	Attempt, Owner any
	DatabaseID     [32]byte
	Scope          string

	// The return of the native call. HasRawTruth is false when none was made. RawTruth, Stage and Index then have no meaning.
	HasRawTruth bool
	RawTruth    mdbx.CommitTruth
	Stage       mdbx.UpdateStage
	Index       int
	NativeErr   error

	// The first cause, the failure of the readback after a possible crossing, and the abort and close errors of the native owner.
	// PrimaryCause is nil after a definite commit. Another error joined to NativeErr stays there alone.
	PrimaryCause, ReadbackCause, CleanupCause error

	// Category is empty after a clean commit. LogicalTruth beside a crossing category repeats RawTruth and is no canonical truth.
	Category, PublicResult        string
	LogicalTruth, CanonicalEffect string

	// The private effect that raw NEW proves. The cursor serves a tail only when CursorUsable is set.
	PairAcknowledged             bool
	AcknowledgedDestination      ImageDestinationV1
	CursorRecorded, CursorUsable bool
	CurrentCursor                ImageTailCursorV1

	// StoreUsable is Store.IsOpenV1 after the attempt. False means that the Store takes no further native operation.
	StoreUsable bool

	// Mandatory directions. UNKNOWN sets the withheld images, the barred observers and the retained owners together.
	CloseAdmissionAndDenyP8, CloseAndQuarantine              bool
	WithholdImages, WithholdAttemptPair                      bool
	WithholdCanonical, WithholdStandard                      bool
	WithholdDA, WithholdOwners                               bool
	BarReaders, BarMutationAdmission, BarRelay, BarRPCMining bool
	RetainUnresolvedOwners                                   bool
	ObserverPermitted, PriorDirectionsRemainInForce          bool

	// The whole-pair conversion that a decision of the planner required, with its own copy of the envelope.
	HasConversion                        bool
	ConversionEnvelope                   mdbx.TreeAuthorityV1
	ConversionActiveTip                  uint64
	ConversionNoInvalidityHandoffPending bool
}

type (
	// imageCompleteOutcomeBinding holds what the caller names for one attempt, with the guard incarnation of its start.
	imageCompleteOutcomeBinding struct {
		attempt, owner   any
		databaseID       [32]byte
		scope            string
		destination      ImageDestinationV1
		cursor           ImageTailCursorV1
		startIncarnation uint64
	}
	// imageCompleteConversion is a required whole-pair conversion with the statement that no invalidity handoff is pending.
	imageCompleteConversion struct {
		envelope                   mdbx.TreeAuthorityV1
		activeTip                  uint64
		noInvalidityHandoffPending bool
	}
	// imageCompleteDecision is a refusal with its category, its non-nil first cause and the conversion that it requires, if any.
	imageCompleteDecision struct {
		category   string
		cause      error
		conversion *imageCompleteConversion
	}
	// imageCompleteNativeReturn is one return of Store.UpdateImageV1 between two reads of Store.IsOpenV1. The caller holds the store exclusively from the first read to the second.
	imageCompleteNativeReturn struct {
		usableBefore, usableAfter bool
		truth                     mdbx.CommitTruth
		stage                     mdbx.UpdateStage
		index                     int
		err                       error
	}
	// imageCompleteSourceView forwards a protected source and keeps its first error with the guard state read directly after it.
	imageCompleteSourceView struct {
		ImageCompleteHistorySourceV1
		firstErr     error
		guardCurrent bool
		incarnation  uint64
	}
	// imageCompleteCauses collects the parts of one native error. own is the error of the source or the planner, which stays undivided.
	imageCompleteCauses struct {
		own, primary, readback, cleanup error
	}
)

// newImageCompleteSourceView returns nil for an absent source, which the history check refuses.
func newImageCompleteSourceView(source ImageCompleteHistorySourceV1) *imageCompleteSourceView {
	if !imageHistoryPresent(source) {
		return nil
	}
	return &imageCompleteSourceView{ImageCompleteHistorySourceV1: source}
}

// QualifiedHeaderAtV1 returns the answer of the source unchanged.
func (v *imageCompleteSourceView) QualifiedHeaderAtV1(height uint64) (ImageCompleteHeaderFactV1, error) {
	fact, err := v.ImageCompleteHistorySourceV1.QualifiedHeaderAtV1(height)
	if err != nil && v.firstErr == nil {
		v.firstErr, v.guardCurrent, v.incarnation = err, v.GuardCurrentV1(), v.IncarnationV1()
	}
	return fact, err
}

// sourceErr returns the first error of the source, or nil.
func (v *imageCompleteSourceView) sourceErr() error {
	if v == nil {
		return nil
	}
	return v.firstErr
}

// sameImageCompleteError reports whether a and b are one error, also when == refuses its type or finds it unequal to itself.
func sameImageCompleteError(a, b error) bool {
	return sameImageCompleteValue(reflect.ValueOf(a), reflect.ValueOf(b))
}

// sameImageCompleteValue compares structs and arrays part by part and other values as sameImageCompleteWhole does. Values of different types differ.
func sameImageCompleteValue(a, b reflect.Value) bool {
	count, left, right := a.Len, a.Index, b.Index
	switch {
	case a.Kind() != b.Kind() || a.IsValid() && a.Type() != b.Type():
		return false
	case a.Kind() == reflect.Struct:
		count, left, right = a.NumField, a.Field, b.Field
	case a.Kind() != reflect.Array:
		return sameImageCompleteWhole(a, b)
	}
	for i := range count() {
		if !sameImageCompleteValue(left(i), right(i)) {
			return false
		}
	}
	return true
}

// sameImageCompleteWhole compares interfaces by the held value as sameImageCompleteValue does, floats and both parts of complex numbers by their float64 bits, slices by address, length and capacity, maps by address, functions by their code alone and other kinds with ==.
func sameImageCompleteWhole(a, b reflect.Value) bool {
	switch a.Kind() {
	case reflect.Interface:
		return sameImageCompleteValue(a.Elem(), b.Elem())
	case reflect.Float32, reflect.Float64:
		return math.Float64bits(a.Float()) == math.Float64bits(b.Float())
	case reflect.Complex64, reflect.Complex128:
		return math.Float64bits(real(a.Complex())) == math.Float64bits(real(b.Complex())) && math.Float64bits(imag(a.Complex())) == math.Float64bits(imag(b.Complex()))
	case reflect.Slice, reflect.Map, reflect.Func:
		return a.Pointer() == b.Pointer() && (a.Kind() != reflect.Slice || allImageChecks(a.Len() == b.Len(), a.Cap() == b.Cap()))
	default:
		return a.Equal(b)
	}
}

// newImageCompleteOvertakenDecision refuses an attempt that a verified lawful change overtook.
func newImageCompleteOvertakenDecision() imageCompleteDecision {
	return imageCompleteDecision{category: ImageCompleteResultStaleLocalPlanV1, cause: errImageCompleteOvertaken}
}

// refuseImageCompleteTarget translates a comparison result into its decision. A match refuses nothing.
func refuseImageCompleteTarget(result imageCompleteTargetResult, view *imageCompleteSourceView, startIncarnation uint64) (imageCompleteDecision, bool) {
	switch result.verdict {
	case imageCompleteTargetMatch:
		return imageCompleteDecision{}, false
	case imageCompleteTargetWrong:
		return imageCompleteDecision{category: ImageCompleteResultStoreIntegrityV1, cause: errImageCompleteTargetWrong}, true
	case imageCompleteTargetRefused:
		category := classifyImageCompleteRefusal(result.cause)
		if result.fromSource {
			category = classifyImageCompleteSourceError(result.cause, view, startIncarnation)
		}
		return imageCompleteDecision{category: category, cause: result.cause}, true
	default:
		return imageCompleteDecision{category: ImageCompleteResultLocalInvariantV1, cause: errImageCompleteTargetLocal}, true
	}
}

// newImageCompleteNoNativeOutcome reports a refusal without a native call and reads the state of store once.
func newImageCompleteNoNativeOutcome(binding imageCompleteOutcomeBinding, store *mdbx.Store, decision imageCompleteDecision) ImageCompleteOutcomeV1 {
	out := binding.outcome(store.IsOpenV1())
	out.decide(decision)
	return out
}

// projectImageCompleteNativeOutcome joins one native return with the errors that view recorded and the decision that ended the planner, or nil.
func projectImageCompleteNativeOutcome(binding imageCompleteOutcomeBinding, view *imageCompleteSourceView, decision *imageCompleteDecision, native imageCompleteNativeReturn) ImageCompleteOutcomeV1 {
	out := binding.outcome(native.usableAfter)
	out.HasRawTruth, out.RawTruth, out.Stage, out.Index = true, native.truth, native.stage, native.index
	out.NativeErr = native.err
	if !native.usableBefore {
		out.PrimaryCause = native.err
		return out
	}
	causes := imageCompleteCauses{own: view.sourceErr()}
	if decision != nil {
		causes.own = decision.cause
	}
	causes.split(native.err)
	out.PrimaryCause, out.ReadbackCause, out.CleanupCause = causes.primary, causes.readback, causes.cleanup
	switch {
	case decision != nil:
		out.decide(*decision)
	case native.stage == mdbx.UpdateStageCommitMayHaveCrossed:
		out.cross(binding)
	default:
		category := classifyImageCompletePrecommit(causes.primary, view, binding.startIncarnation, native.stage)
		out.decide(imageCompleteDecision{category: category, cause: causes.primary})
	}
	return out
}

// outcome returns an outcome that names the attempt and the state of its Store, keeps earlier directions in force and claims nothing else.
func (b imageCompleteOutcomeBinding) outcome(usable bool) ImageCompleteOutcomeV1 {
	return ImageCompleteOutcomeV1{
		Attempt: b.attempt, DatabaseID: b.databaseID, Owner: b.owner, Scope: b.scope,
		StoreUsable: usable, PriorDirectionsRemainInForce: true,
		CanonicalEffect: ImageCompleteCanonicalEffectNoneV1,
	}
}

// decide applies a refusal before any possible commit.
func (o *ImageCompleteOutcomeV1) decide(decision imageCompleteDecision) {
	o.PrimaryCause, o.LogicalTruth = decision.cause, ImageCompleteLogicalTruthOldV1
	o.categorize(decision.category)
	if conversion := decision.conversion; conversion != nil {
		o.HasConversion = true
		o.ConversionEnvelope = cloneImageCompleteEnvelope(conversion.envelope)
		o.ConversionActiveTip = conversion.activeTip
		o.ConversionNoInvalidityHandoffPending = conversion.noInvalidityHandoffPending
	}
}

// cross applies the raw truth after a possible or definite commit. Only a commit without an error makes the cursor usable.
func (o *ImageCompleteOutcomeV1) cross(binding imageCompleteOutcomeBinding) {
	if o.RawTruth == mdbx.CommitTruthNew {
		o.PairAcknowledged, o.AcknowledgedDestination = true, binding.destination
		o.CursorRecorded, o.CurrentCursor = true, binding.cursor
	}
	if o.NativeErr == nil {
		o.CursorUsable = true
		o.PublicResult, o.LogicalTruth = ImageCompleteResultRecoveryArtifactV1, ImageCompleteLogicalTruthOldV1
		return
	}
	crossed := archiveSelectedSideCrossed(selectedSideOutcome{Truth: o.RawTruth, Stage: o.Stage, Err: o.NativeErr})
	o.LogicalTruth = crossed.CanonicalTruth
	o.categorize(crossed.Result)
}

// categorize sets the category with its mandatory directions.
func (o *ImageCompleteOutcomeV1) categorize(category string) {
	o.Category, o.PublicResult = category, category
	switch category {
	case ImageCompleteResultLocalInvariantV1, ImageCompleteResultPersistenceOldV1, ImageCompleteResultPersistenceNewV1:
		o.CloseAdmissionAndDenyP8 = true
	case ImageCompleteResultStoreIntegrityV1:
		o.CloseAdmissionAndDenyP8, o.CloseAndQuarantine = true, true
	case ImageCompleteResultPersistenceUnknownV1:
		o.CloseAdmissionAndDenyP8, o.RetainUnresolvedOwners = true, true
		o.WithholdImages, o.WithholdCanonical, o.WithholdStandard = true, true, true
		o.WithholdDA, o.WithholdOwners, o.WithholdAttemptPair = true, true, true
		o.BarReaders, o.BarMutationAdmission, o.BarRelay, o.BarRPCMining = true, true, true, true
	}
}

// classifyImageCompletePrecommit categorizes the first cause of a native return without a decision. Its origin comes before its form.
func classifyImageCompletePrecommit(cause error, view *imageCompleteSourceView, startIncarnation uint64, stage mdbx.UpdateStage) string {
	var category string
	if sameImageCompleteError(cause, view.sourceErr()) {
		category = classifyImageCompleteSourceError(cause, view, startIncarnation)
	} else if engine, ok := any(cause).(*mdbx.EngineError); ok {
		category = classifyImageCompleteEngineError(engine, stage)
	} else {
		category = classifyImageCompleteRefusal(cause)
	}
	if stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit && strings.HasPrefix(category, "LOCAL_RESOURCE_UNAVAILABLE(") {
		return ImageCompleteResultPrecommitV1
	}
	return category
}

// classifyImageCompleteSourceError puts a context error first and then a guard that was lost when the source failed.
func classifyImageCompleteSourceError(err error, view *imageCompleteSourceView, startIncarnation uint64) string {
	switch {
	case endsImageCompleteContext(err):
		return ImageCompleteResultLocalCancelledV1
	case !view.guardCurrent || view.incarnation != startIncarnation:
		return ImageCompleteResultStaleLocalPlanV1
	}
	return ImageCompleteResultRecoveryArtifactV1
}

// classifyImageCompleteEngineError categorizes an error of the native owner by its class.
func classifyImageCompleteEngineError(engine *mdbx.EngineError, stage mdbx.UpdateStage) string {
	if resource := selectedSideResource(engine.Class); resource != "" {
		return "LOCAL_RESOURCE_UNAVAILABLE(" + resource + ")"
	}
	switch {
	case engine.Class == mdbx.EngineIntegrity:
		return ImageCompleteResultStoreIntegrityV1
	case engine.Class == mdbx.EngineCapacity:
		return ImageCompleteResultStorageCapacityV1
	case stage == mdbx.UpdateStagePrewrite && engine.Class == mdbx.EngineStateMismatch && engine.Diagnostic == replayTreeSnapshotMismatch:
		return ImageCompleteResultStaleLocalPlanV1
	}
	return ImageCompleteResultLocalInvariantV1
}

// classifyImageCompleteRefusal categorizes a refusal of the merged history check, walk, plan and replay.
func classifyImageCompleteRefusal(err error) string {
	switch {
	case refusesImageComplete(err, imageHistoryCanceled), endsImageCompleteContext(err):
		return ImageCompleteResultLocalCancelledV1
	case refusesImageComplete(err, imageHistoryStaleGuard):
		return ImageCompleteResultStaleLocalPlanV1
	case refusesImageComplete(err, imageHistoryLimits, imageHistoryOverflow, imageHistoryCapacity), mdbx.IsOperationReservationCapacity(err),
		any(err) == any(ErrImageSeedWalkLimitsV1), any(err) == any(ErrImageSeedWalkBudgetV1):
		return ImageCompleteResultStorageCapacityV1
	}
	return ImageCompleteResultLocalInvariantV1
}

// refusesImageComplete reports whether err itself is a merged refusal of one of kinds.
func refusesImageComplete(err error, kinds ...imageHistoryRefusalKind) bool {
	refusal, ok := any(err).(*imageHistoryRefusal)
	return ok && slices.Contains(kinds, refusal.kind)
}

// endsImageCompleteContext reports a cancellation or deadline anywhere inside err.
func endsImageCompleteContext(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// split takes the first cause out of err and collects the abort and close errors around and behind it.
func (c *imageCompleteCauses) split(err error) {
	if sameImageCompleteError(err, c.own) {
		c.primary = err
		return
	}
	switch native := any(err).(type) {
	case *mdbx.CommitError:
		c.splitCommit(native)
	case *mdbx.EngineError:
		c.splitEngine(native)
	case interface{ Unwrap() []error }:
		parts := native.Unwrap()
		c.split(parts[0])
		for _, part := range parts[1:] {
			if isImageCompleteCleanup(part) {
				c.cleanup = joinImageCompleteCauses(c.cleanup, part)
			}
		}
	default:
		c.primary = err
	}
}

// splitCommit keeps the commit error apart from the readback. After a definite commit the only cause is the failed abort.
func (c *imageCompleteCauses) splitCommit(commit *mdbx.CommitError) {
	c.primary = commit.Cause
	if isImageCompleteCleanup(commit.Cause) {
		c.primary, c.cleanup = nil, commit.Cause
	}
	c.splitReadback(commit.ReadbackCause)
}

// splitEngine follows an abort or close error to the first cause that it wraps and keeps that error itself without it.
func (c *imageCompleteCauses) splitEngine(engine *mdbx.EngineError) {
	if engine.Cause == nil || !isImageCompleteCleanup(engine) {
		c.primary = engine
		return
	}
	c.split(engine.Cause)
	bare := *engine
	bare.Cause = nil
	c.cleanup = joinImageCompleteCauses(c.cleanup, &bare)
}

// splitReadback keeps the failure of the readback apart from the abort errors that the native owner joined to it.
func (c *imageCompleteCauses) splitReadback(err error) {
	joined, ok := any(err).(interface{ Unwrap() []error })
	whole := sameImageCompleteError(err, c.own)
	switch {
	case ok && !whole:
		for _, part := range joined.Unwrap() {
			c.splitReadback(part)
		}
	case !whole && isImageCompleteCleanup(err):
		c.cleanup = joinImageCompleteCauses(c.cleanup, err)
	case err != nil:
		c.readback = joinImageCompleteCauses(c.readback, err)
	}
}

// isImageCompleteCleanup reports an abort or close error of the native owner.
func isImageCompleteCleanup(err error) bool {
	engine, ok := any(err).(*mdbx.EngineError)
	return ok && (engine.Operation == "abort" || engine.Operation == "close")
}

func joinImageCompleteCauses(first, next error) error {
	if first == nil {
		return next
	}
	return errors.Join(first, next)
}

// cloneImageCompleteWith copies value and lets detach copy what it refers to. It keeps nil.
func cloneImageCompleteWith[T any](value *T, detach func(*T)) *T {
	owned := cloneImageHistoryPtr(value)
	if owned != nil {
		detach(owned)
	}
	return owned
}

// cloneImageCompleteEnvelope copies envelope with everything that it refers to.
func cloneImageCompleteEnvelope(envelope mdbx.TreeAuthorityV1) mdbx.TreeAuthorityV1 {
	authority := &envelope.Authority
	authority.Cleanup = cloneImageCompleteWith(authority.Cleanup, detachImageCompleteCleanup)
	authority.Replay = cloneImageHistoryPtr(authority.Replay)
	authority.Ordinary = cloneImageCompleteWith(authority.Ordinary, detachImageCompleteOrdinary)
	authority.PendingTargetProfile = cloneImageHistoryPtr(authority.PendingTargetProfile)
	authority.ExcludedInvalidBranch = cloneImageCompleteWith(authority.ExcludedInvalidBranch, func(branch *mdbx.InvalidBranchV1) {
		branch.ExactConsensusError = bytes.Clone(branch.ExactConsensusError)
	})
	authority.SelectedSide = cloneImageHistoryPtr(authority.SelectedSide)
	authority.DetachedSuffix = cloneImageCompleteWith(authority.DetachedSuffix, func(suffix *mdbx.DetachedSuffixV1) {
		suffix.Entries = slices.Clone(suffix.Entries)
	})
	envelope.Progress.Payload = bytes.Clone(envelope.Progress.Payload)
	envelope.SourceIntent = cloneImageCompleteWith(envelope.SourceIntent, func(intent *mdbx.TreeSourceIntentV1) {
		intent.Payload = bytes.Clone(intent.Payload)
	})
	return envelope
}

func detachImageCompleteCleanup(cleanup *mdbx.CleanupV1) { cleanup.Spans = slices.Clone(cleanup.Spans) }

func detachImageCompleteOrdinary(ordinary *mdbx.OrdinaryApplyV1) {
	ordinary.Cursor = cloneImageHistoryPtr(ordinary.Cursor)
	ordinary.OldSuffix, ordinary.NewSuffix = slices.Clone(ordinary.OldSuffix), slices.Clone(ordinary.NewSuffix)
	ordinary.CapturedSelectedSide = cloneImageHistoryPtr(ordinary.CapturedSelectedSide)
	ordinary.CarriedCleanup = cloneImageCompleteWith(ordinary.CarriedCleanup, detachImageCompleteCleanup)
	ordinary.RecordedFailure = cloneImageCompleteWith(ordinary.RecordedFailure, func(failure *mdbx.RecordedFailureV1) {
		failure.FailedBlockHash = cloneImageHistoryPtr(failure.FailedBlockHash)
		failure.ExactResult, failure.Evidence = bytes.Clone(failure.ExactResult), bytes.Clone(failure.Evidence)
	})
}
