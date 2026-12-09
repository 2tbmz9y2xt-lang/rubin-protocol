//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"reflect"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// Dormant IMAGE Tag 1 first-install and post-drain retry ENTRY producer
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). No production caller.

const (
	// imageEntryCallerHoldBytes reserves caller scratch for ReadTreeAuthorityV1 inside the
	// planner plus headroom for native e.hold.grow (authority + 5280 fixed overhead).
	imageEntryCallerHoldBytes = mdbx.LaneMaxBytes - mdbx.MaxMetadataBytes - 5280
	// imageEntryCancelled is the logical class of an already-canceled or absent context.
	imageEntryCancelled = "LOCAL_CANCELLED" //nolint:misspell // LOCAL_CANCELLED is the normative specification token spelling
)

// errImageEntryResume marks the lawful restart decision: zero writes, no latched class, no error.
var errImageEntryResume = errors.New("image entry restart resume")

// Compiles only if the caller hold plus the native fixed overhead fills LaneMaxBytes exactly.
const _ = mdbx.LaneMaxBytes - imageEntryCallerHoldBytes - mdbx.MaxMetadataBytes - 5280

// ImageEntryOutcomeV1 is the logical result of one IMAGE Tag 1 ENTRY attempt.
type ImageEntryOutcomeV1 struct {
	Result         string
	CanonicalTruth string
	Truth          mdbx.CommitTruth
	Stage          mdbx.UpdateStage
	Err            error
	Session        *ImagePrefixSessionV1
}

// ImageEntryConfigV1 carries the per-attempt configuration for one IMAGE Tag 1 ENTRY attempt
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageEntryConfigV1 struct {
	// OuterIntent is the optional outer intent. An absent outer intent (nil) proceeds from the
	// persisted retained intent on restart and retry. A present outer intent must satisfy the
	// D-table dispatch rules.
	OuterIntent *ImageSourceIntentV1
	// HasOuterOwner declares the entry's outer-owner route: false is required for
	// non-replacement first-install, restart, and retry, and true is required for replacement
	// first-install and restart. A replacement entry never persists an in-store carrier, so
	// post-drain retry is non-replacement only. A declaration disagreeing with the entry's
	// replacement mode refuses with recovery_artifact before the guard and any write.
	HasOuterOwner bool
	// ExpectedVersion is the caller's expected header-view version passed to the one ProtectV1
	// call on first install and retry. The entry reads no version from the view.
	ExpectedVersion uint64
	// MaxAuthorityBytes bounds the encoded authority envelope one Tag 1 transaction writes;
	// zero or a value above the native metadata bound refuses with storage_capacity.
	MaxAuthorityBytes uint64
}

// ImageEntryOwnerV1 is the IMAGE ENTRY owner. The owner carries no per-attempt state; all
// configuration is supplied through the entry parameters (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageEntryOwnerV1 struct{}

// NewImageEntryOwnerV1 creates an IMAGE ENTRY owner. The owner carries no per-attempt state;
// all configuration is supplied through the entry parameters (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func NewImageEntryOwnerV1() *ImageEntryOwnerV1 {
	return &ImageEntryOwnerV1{}
}

// imageEntryCall is one invocation's callback state.
type imageEntryCall struct {
	owner      *ImageEntryOwnerV1
	config     *ImageEntryConfigV1
	intent     ImageSourceIntentV1
	hasIntent  bool
	release    func()
	checkpoint ImageCheckpointV1
	store      *mdbx.Store
	ctx        context.Context
	plannerErr error
}

// EnterImageTargetMDBX executes one IMAGE Tag 1 first-install or post-drain retry attempt on
// store through one atomic Store.UpdateImageV1 transaction (reading ORIGINAL OLD inside the
// planner callback), or leaves the Store unchanged with the OLD projection
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
//
// Step 1 refusals, in order: step 1(a) argument members (a nil Store, a nil account, a nil
// context, a nil view, a nil config, a zero-value account or a TreeOperation account) refuse with
// TERMINAL_LOCAL_INVARIANT(evidence); then an unrepresentable MaxAuthorityBytes (zero or above the
// native bound) refuses with LOCAL_RESOURCE_UNAVAILABLE(storage_capacity); then an
// already-cancelled context refuses with LOCAL_CANCELLED. A nil context is a step 1(a) member,
// distinct from an already-cancelled context.
//
// A non-nil view interface holding a nil pointer is not a step 1 member; it follows its actual
// method behavior at the step where the view is consumed.
//
// D-table dispatch (before ProtectV1; the row is fixed by the envelope shape alone, and within a
// row the canonical integrity column is checked before the recovery_artifact column):
//   - D1 (empty Store): outer intent absent, failing Validate (including Base.Height unequal to
//     b(H) or Version equal to 2), DatabaseID unequal to meta 0x03, or an outer-owner declaration
//     unequal to the intent's Replacement: LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact), zero
//     ProtectV1; otherwise first install, step 5
//   - D2 (REPLAY with IMAGE source): persisted damage (ClassifyImageSourceAuthorityV1(envelope,
//     nil) returning InvalidAuthority, or a persisted intent DatabaseID unequal to meta 0x03), or a
//     replacement checkpoint with the declaration true and an outer intent present and unequal to
//     the checkpoint's OriginalSourceIntent: TERMINAL_STORE_INTEGRITY(canonical), zero ProtectV1; a
//     non-PARTIAL progress, a replacement checkpoint with the outer intent absent, a declaration
//     unequal to the checkpoint intent's Replacement, or every other unequal outer intent:
//     LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact); otherwise the restart resumes with zero writes
//   - D3 (NONE/RECOVERY_REQUIRED holding a carrier): persisted damage: TERMINAL_STORE_INTEGRITY(canonical),
//     zero ProtectV1; an outer-owner declaration true or an outer intent present and unequal to the
//     carrier: LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact); otherwise Tag 1 retry, step 5
//   - D4 (PRUNE_GC holding a carrier): persisted damage: TERMINAL_STORE_INTEGRITY(canonical); every
//     other input: LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact); no entry
//   - D5 (any other phase): cut on the envelope shape before any damage check; every input,
//     including a present outer intent: LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact), zero ProtectV1
//
// Projection boundary:
//   - A crossed CommitTruthNew with a non-nil err preserves NEW without rollback and withholds
//     any session.
//   - A crossed CommitTruthUnknown withholds acknowledgement and session.
//   - A session is bound to the live *mdbx.Store strictly on CommitTruthNew &&
//     UpdateStageCommitMayHaveCrossed && err == nil.
//   - Definite OLD with any Prewrite refusal (including retained NEW/UNKNOWN on an already
//     terminal-closed Store) projects OLD while keeping the raw (Truth, Stage, Err), applying
//     the step 7 class, with no session and an unchanged preimage.
//
// Step 7 (planner error classification):
//   - A planner decision joined with a native abort failure follows the merged replayEntryCauses
//     walk; the planner's class is kept under a joined integrity cause.
//   - Only exactly the planner's stop value (errImageEntryResume) counts as a restart. A joined
//     abort is not a restart.
//   - A native write-snapshot mismatch is STALE_LOCAL_PLAN at step 7.
//   - For an Err the planner did not decide, the refusal class equals
//     ProjectReplayWholeTargetConversionMDBX for the same tuple.
func (o *ImageEntryOwnerV1) EnterImageTargetMDBX(
	ctx context.Context,
	store *mdbx.Store,
	account *mdbx.OperationAccount,
	view ReplayHeaderCandidateView148V1,
	config *ImageEntryConfigV1,
) ImageEntryOutcomeV1 {
	out := ImageEntryOutcomeV1{CanonicalTruth: "OLD", Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite}
	if err := o.step1Refusal(store, account, ctx, view, config); err != nil {
		out.Result, out.Err = imageEntryRefusalClass(err), err
		return out
	}
	call := &imageEntryCall{
		owner: o, config: config, store: store, ctx: ctx,
		hasIntent: config.OuterIntent != nil,
	}
	if config.OuterIntent != nil {
		call.intent = *config.OuterIntent
	}
	defer call.runRelease()
	reservationErr := account.WithReservation(imageEntryCallerHoldBytes, func() error {
		truth, stage, _, callErr := store.UpdateImageV1(account, call.planner(view))
		call.runRelease()
		out = o.projectEntry(projectAttempt(out, call, truth, stage, callErr), call)
		return nil
	})
	if reservationErr != nil {
		out.Result, out.Err = imageEntryRefusalClass(reservationErr), reservationErr
	}
	return out
}

// step1Refusal validates the entry arguments in the contract's required order and returns the
// first refusal (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). Step 1(a) argument members refuse
// first with TERMINAL_LOCAL_INVARIANT(evidence); then the MaxAuthorityBytes ceiling refuses with
// storage_capacity; then an already-cancelled context refuses with LOCAL_CANCELLED. A nil context
// is a step 1(a) member, distinct from an already-cancelled context, which is step 1(c).
func (o *ImageEntryOwnerV1) step1Refusal(store *mdbx.Store, account *mdbx.OperationAccount, ctx context.Context, view ReplayHeaderCandidateView148V1, config *ImageEntryConfigV1) error {
	if err := entryArgumentRefusal(store, account, ctx, view, config); err != nil {
		return err
	}
	if config.MaxAuthorityBytes == 0 || config.MaxAuthorityBytes > mdbx.MaxMetadataBytes {
		return &selectedSideFailure{result: selectedSideCapacity, cause: errors.New("missing or unrepresentable local authority ceiling")}
	}
	if err := ctx.Err(); err != nil {
		return &selectedSideFailure{result: imageEntryCancelled, cause: err}
	}
	return nil
}

// entryArgumentRefusal checks the step 1(a) argument members, which refuse with
// TERMINAL_LOCAL_INVARIANT(evidence) (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). A nil Store, a
// nil account, a nil context, a nil view and a nil config are members; a zero-value account and a
// TreeOperation account are the accounts whose IsLaneOperationV1 is false. A non-nil view
// interface holding a nil pointer is not a member and follows its actual method behavior.
func entryArgumentRefusal(store *mdbx.Store, account *mdbx.OperationAccount, ctx context.Context, view ReplayHeaderCandidateView148V1, config *ImageEntryConfigV1) error {
	if store == nil {
		return entryInvariantRefusal("nil store")
	}
	if !account.IsLaneOperationV1() {
		return entryInvariantRefusal("nil, zero-value, or TreeOperation account")
	}
	if entryContextNil(ctx) {
		return entryInvariantRefusal("nil context")
	}
	if view == nil {
		return entryInvariantRefusal("nil view")
	}
	if config == nil {
		return entryInvariantRefusal("nil config")
	}
	return nil
}

// entryInvariantRefusal builds a step 1(a) TERMINAL_LOCAL_INVARIANT(evidence) refusal.
func entryInvariantRefusal(cause string) error {
	return &selectedSideFailure{result: selectedSideInvariant, cause: errors.New(cause)}
}

// entryContextNil reports whether ctx is a nil or a typed-nil context interface. A typed-nil
// context is a step 1(a) member and is detected before any method call, because a nil receiver
// dereferences in Err.
func entryContextNil(ctx context.Context) bool {
	if ctx == nil {
		return true
	}
	v := reflect.ValueOf(ctx)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// projectAttempt maps one UpdateImageV1 attempt result onto the outcome before the crossing
// projection (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func projectAttempt(out ImageEntryOutcomeV1, call *imageEntryCall, truth mdbx.CommitTruth, stage mdbx.UpdateStage, callErr error) ImageEntryOutcomeV1 {
	out.Truth, out.Stage, out.Err = truth, stage, callErr
	switch callErr {
	case nil:
	case errImageEntryResume:
		// Only exactly the planner's stop value is a restart; a joined abort is not.
		out.Err = nil
	default:
		out.Result = imageEntryRefusalClassFrom(call.plannerErr, callErr)
	}
	return out
}

// pollEntryContext is the non-blocking cancellation poll: it reports whether ctx.Done() is
// already closed and holds the only receive on that channel in the planner call graph
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func pollEntryContext(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

func (c *imageEntryCall) runRelease() {
	if release := c.release; release != nil {
		c.release = nil
		release()
	}
}

func (c *imageEntryCall) planner(view ReplayHeaderCandidateView148V1) func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
	return func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
		publication, err := c.runPlanner(reader, view)
		c.plannerErr = err
		return publication, err
	}
}

func (c *imageEntryCall) runPlanner(reader *mdbx.Reader, view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	envelope, present, err := reader.ReadTreeAuthorityV1()
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if pollEntryContext(c.ctx) {
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: imageEntryCancelled, cause: context.Canceled}
	}
	if present {
		return c.presentAuthority(reader, envelope, view)
	}
	return c.emptyAuthority(reader, view)
}

// emptyAuthority handles the D1 case (empty Store): first-install or refusal.
func (c *imageEntryCall) emptyAuthority(reader *mdbx.Reader, view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	// D1: outer intent absent or failing Validate refuses with recovery_artifact.
	if !c.hasIntent {
		return mdbx.TreeImagePublicationV1{}, entryRecoveryRefusal("outer intent absent on empty store")
	}
	if err := c.intent.Validate(); err != nil {
		// Outer intent failing Validate takes the missing-choice class (recovery_artifact).
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: replayEntryRecovery, cause: err}
	}
	if disagree, err := entryDatabaseIDDisagrees(reader, c.intent.DatabaseID); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	} else if disagree {
		return mdbx.TreeImagePublicationV1{}, entryRecoveryRefusal("outer intent database ID disagrees with meta 0x03")
	}
	if err := c.checkOuterOwner(c.intent.Replacement); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return c.firstInstall(view)
}

// checkOuterOwner refuses an outer-owner declaration that disagrees with the entry's
// replacement mode (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) checkOuterOwner(replacement bool) error {
	if replacement != c.config.HasOuterOwner {
		return &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("outer owner declaration does not match replacement mode")}
	}
	return nil
}

func (c *imageEntryCall) firstInstall(view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	binding, err := imageEntryPreGenesisBinding(c.intent.DatabaseID, c.intent.Context.ChainID, c.intent.Context.GenesisHash)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: selectedSideInvariant, cause: err}
	}
	if err := c.acquireGuard(view); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	cp := c.buildCheckpoint(ImageDestinationV1{
		DatabaseID: c.intent.DatabaseID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4,
	})
	c.checkpoint = cp
	authority, err := c.encodeEnvelope(c.buildFirstInstallTree(), cp, !cp.OriginalSourceIntent.Replacement)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return c.buildPublication(authority, firstInstallRecords(binding)), nil
}

// presentAuthority dispatches the step 4 D-table after a successful ReadTreeAuthorityV1 and the
// prologue cancellation poll, before ProtectV1 (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). The row
// is fixed by the envelope shape alone; D5 is cut before any damage check.
func (c *imageEntryCall) presentAuthority(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1, view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	switch {
	case isD2Row(envelope):
		return c.dispatchD2(reader, envelope)
	case isD3Row(envelope):
		return c.dispatchD3(reader, envelope, view)
	case isD4Row(envelope):
		return c.dispatchD4(reader, envelope)
	default:
		return mdbx.TreeImagePublicationV1{}, entryRecoveryRefusal("no entry on this Store state")
	}
}

// isD2Row reports the D2 row: REPLAY with IMAGE source.
func isD2Row(envelope mdbx.TreeAuthorityV1) bool {
	return envelope.SourceKind == mdbx.TreeSourceImageV1 && envelope.Authority.Phase == mdbx.StoragePhaseReplayV1
}

// isD3Row reports the D3 row: NONE/RECOVERY_REQUIRED holding a carrier.
func isD3Row(envelope mdbx.TreeAuthorityV1) bool {
	a := envelope.Authority
	return a.Phase == mdbx.StoragePhaseNoneV1 && a.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 && envelope.SourceIntent != nil
}

// isD4Row reports the D4 row: PRUNE_GC holding a carrier.
func isD4Row(envelope mdbx.TreeAuthorityV1) bool {
	return envelope.Authority.Phase == mdbx.StoragePhasePruneGCV1 && envelope.SourceIntent != nil
}

// dispatchD2 handles the D2 row: the canonical integrity column first, then the recovery_artifact
// column, then the restart resume with zero writes (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) dispatchD2(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1) (mdbx.TreeImagePublicationV1, error) {
	cp, err := c.d2PersistedDamage(reader, envelope)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if err := c.d2CanonicalCell(cp); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if err := c.d2RecoveryColumn(cp, envelope); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return mdbx.TreeImagePublicationV1{}, errImageEntryResume
}

// d2PersistedDamage reports the D2 canonical-integrity persisted damage and returns the decoded
// checkpoint: the baseline classifier with a nil outer intent returning InvalidAuthority, or a
// persisted intent DatabaseID unequal to meta 0x03 (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) d2PersistedDamage(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1) (ImageCheckpointV1, error) {
	classification, _ := ClassifyImageSourceAuthorityV1(envelope, nil)
	if classification.Route == ImageSourceRouteInvalidAuthorityV1 {
		return ImageCheckpointV1{}, entryIntegrityRefusal("persisted authority damage")
	}
	cp, decodeErr := DecodeImageCheckpointV1(envelope.Progress.Payload)
	if decodeErr != nil {
		return ImageCheckpointV1{}, entryIntegrityRefusal("persisted checkpoint does not decode")
	}
	if err := entryDatabaseIDMismatch(reader, cp.OriginalSourceIntent.DatabaseID); err != nil {
		return ImageCheckpointV1{}, err
	}
	return cp, nil
}

// d2CanonicalCell checks the one D2 canonical-integrity cell outside persisted damage: a
// replacement checkpoint with the declaration true and an outer intent present and unequal to the
// checkpoint's OriginalSourceIntent (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) d2CanonicalCell(cp ImageCheckpointV1) error {
	if cp.OriginalSourceIntent.Replacement && c.config.HasOuterOwner && c.hasIntent && cp.OriginalSourceIntent != c.intent {
		return entryIntegrityRefusal("outer intent conflicts with the replacement checkpoint intent")
	}
	return nil
}

// d2RecoveryColumn checks the D2 recovery_artifact members: a non-PARTIAL progress, an
// outer-owner declaration unequal to the checkpoint intent's Replacement, a replacement checkpoint
// with the outer intent absent, and every other outer intent present and unequal to the
// checkpoint intent (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) d2RecoveryColumn(cp ImageCheckpointV1, envelope mdbx.TreeAuthorityV1) error {
	if envelope.Progress.Kind != mdbx.TreeProgressPartialV1 {
		return entryRecoveryRefusal("progress status other than PARTIAL")
	}
	if err := c.checkOuterOwner(cp.OriginalSourceIntent.Replacement); err != nil {
		return err
	}
	if cp.OriginalSourceIntent.Replacement && !c.hasIntent {
		return entryRecoveryRefusal("replacement checkpoint with the outer intent absent")
	}
	if c.hasIntent && cp.OriginalSourceIntent != c.intent {
		return entryRecoveryRefusal("outer intent does not match the persisted checkpoint intent")
	}
	return nil
}

// dispatchD3 handles the D3 row: the canonical integrity column first, then the recovery_artifact
// column, then the Tag 1 retry (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) dispatchD3(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1, view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	carrier, err := c.d34PersistedDamage(reader, envelope)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if c.config.HasOuterOwner {
		return mdbx.TreeImagePublicationV1{}, entryRecoveryRefusal("outer owner declaration true on the retry route")
	}
	if c.hasIntent && carrier != c.intent {
		return mdbx.TreeImagePublicationV1{}, entryRecoveryRefusal("outer intent conflicts with retained carrier")
	}
	if !c.hasIntent {
		c.intent, c.hasIntent = carrier, true
	}
	return c.executeRetry(envelope, view)
}

// dispatchD4 handles the D4 row: persisted damage refuses with canonical integrity, every other
// input with recovery_artifact; no entry (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) dispatchD4(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1) (mdbx.TreeImagePublicationV1, error) {
	if _, err := c.d34PersistedDamage(reader, envelope); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return mdbx.TreeImagePublicationV1{}, entryRecoveryRefusal("no entry on the PRUNE_GC route")
}

// d34PersistedDamage reports the D3/D4 canonical-integrity persisted damage and returns the
// decoded carrier: the baseline classifier with a nil outer intent returning InvalidAuthority, or
// a carrier DatabaseID unequal to meta 0x03 (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) d34PersistedDamage(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1) (ImageSourceIntentV1, error) {
	classification, _ := ClassifyImageSourceAuthorityV1(envelope, nil)
	if classification.Route == ImageSourceRouteInvalidAuthorityV1 {
		return ImageSourceIntentV1{}, entryIntegrityRefusal("persisted authority damage")
	}
	carrier, decodeErr := DecodeImageSourceIntentV1(envelope.SourceIntent.Payload)
	if decodeErr != nil {
		return ImageSourceIntentV1{}, entryIntegrityRefusal("persisted carrier does not decode")
	}
	if err := entryDatabaseIDMismatch(reader, carrier.DatabaseID); err != nil {
		return ImageSourceIntentV1{}, err
	}
	return carrier, nil
}

// entryRecoveryRefusal builds one LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact) refusal.
func entryRecoveryRefusal(cause string) error {
	return &selectedSideFailure{result: replayEntryRecovery, cause: errors.New(cause)}
}

// entryIntegrityRefusal builds one TERMINAL_STORE_INTEGRITY(canonical) refusal.
func entryIntegrityRefusal(cause string) error {
	return &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New(cause)}
}

// entryDatabaseIDMismatch reports the canonical-integrity refusal of a persisted IMAGE intent
// whose DatabaseID is unequal to the required retained database-identity row 0x03.
func entryDatabaseIDMismatch(reader *mdbx.Reader, dbID [32]byte) error {
	disagree, err := entryDatabaseIDDisagrees(reader, dbID)
	if err != nil {
		return err
	}
	if disagree {
		return entryIntegrityRefusal("persisted intent database ID disagrees with meta 0x03")
	}
	return nil
}

// entryDatabaseIDDisagrees reports whether the given database ID disagrees with meta 0x03 of the
// Store. Loss of the required retained identity row is itself a disagreement: the row is written
// only by Store creation, so its absence latches canonical integrity
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func entryDatabaseIDDisagrees(reader *mdbx.Reader, dbID [32]byte) (bool, error) {
	meta := mdbx.TreeSchemaV1DBIs()[0]
	raw, present, err := reader.Get(meta, []byte{3})
	if err != nil {
		return false, err
	}
	if !present {
		return true, nil
	}
	return !bytes.Equal(raw, dbID[:]), nil
}

// executeRetry runs the Tag 1 retry pipeline after carrier and intent checks.
func (c *imageEntryCall) executeRetry(envelope mdbx.TreeAuthorityV1, view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	if err := c.acquireGuard(view); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if envelope.Authority.NextGenerationID > math.MaxUint64-2 {
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: selectedSideInvariant, cause: errors.New("generation sequence exhaustion")}
	}
	g := envelope.Authority.NextGenerationID
	cp := c.buildCheckpoint(ImageDestinationV1{
		DatabaseID:      c.intent.DatabaseID,
		ActiveCurrentID: envelope.Authority.ActiveGenerationID,
		ActiveLagID:     envelope.LagGenerationID,
		TargetCurrentID: g,
		TargetLagID:     g + 1,
	})
	c.checkpoint = cp
	authority, err := c.encodeEnvelope(c.buildRetryTree(envelope), cp, !cp.OriginalSourceIntent.Replacement)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return c.buildPublication(authority, retryRecords(envelope)), nil
}

func (c *imageEntryCall) acquireGuard(view ReplayHeaderCandidateView148V1) error {
	current, release := view.ProtectV1(c.config.ExpectedVersion)
	if release == nil {
		return &selectedSideFailure{result: selectedSideInvariant, cause: errors.New("protect release nil")}
	}
	c.release = release
	if !current {
		return &selectedSideFailure{result: replayEntryStale, cause: errors.New("header view guard stale")}
	}
	if pollEntryContext(c.ctx) {
		return &selectedSideFailure{result: imageEntryCancelled, cause: context.Canceled}
	}
	return nil
}

// buildCheckpoint assembles the initial PARTIAL checkpoint; EncodeImageAuthorityEnvelopeV1
// validates it through ImageCheckpointV1.Encode before any commit.
func (c *imageEntryCall) buildCheckpoint(dest ImageDestinationV1) ImageCheckpointV1 {
	profile := c.intent.Profile
	cp := ImageCheckpointV1{
		Version: 1, Status: mdbx.TreeProgressPartialV1,
		OriginalSourceIntent: c.intent,
		Destination:          dest,
		EntryCount:           0, LogicalBytes: 0,
	}
	if profile == mdbx.StorageProfileArchiveV1 {
		q := uint64(0)
		cp.ArchiveBodyCount = &q
	}
	return cp
}

// encodeEnvelope encodes the authority envelope and applies the local ceiling; a positively
// malformed envelope latches canonical integrity (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) encodeEnvelope(tree mdbx.TreeAuthorityV1, cp ImageCheckpointV1, includeCarrier bool) ([]byte, error) {
	authority, err := EncodeImageAuthorityEnvelopeV1(tree, cp, includeCarrier)
	if err != nil {
		return nil, &selectedSideFailure{result: selectedSideIntegrity, cause: err}
	}
	if uint64(len(authority)) > c.config.MaxAuthorityBytes {
		return nil, &selectedSideFailure{result: selectedSideCapacity, cause: errors.New("encoded authority exceeds the local ceiling")}
	}
	return authority, nil
}

func (c *imageEntryCall) buildFirstInstallTree() mdbx.TreeAuthorityV1 {
	target := c.intent.Target
	profile := c.intent.Profile
	replay := mdbx.ReplayV1{TargetProfile: profile, TargetGenerationID: 3, Target: target}
	return mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: profile, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			Replay: &replay,
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceImageV1,
		Progress: mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1},
	}
}

func (c *imageEntryCall) buildRetryTree(envelope mdbx.TreeAuthorityV1) mdbx.TreeAuthorityV1 {
	g := envelope.Authority.NextGenerationID
	profile := *envelope.Authority.PendingTargetProfile
	replay := mdbx.ReplayV1{TargetProfile: profile, TargetGenerationID: g, Target: c.intent.Target}
	next := envelope
	next.Authority.Phase = mdbx.StoragePhaseReplayV1
	next.Authority.Lifecycle = mdbx.StorageLifecycleRecoveryRequiredV1
	next.Authority.Replay = &replay
	next.Authority.NextGenerationID = g + 2
	next.Authority.PendingTargetProfile = nil
	next.TargetLagGenerationID = g + 1
	next.SourceKind = mdbx.TreeSourceImageV1
	next.Progress = mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1}
	return next
}

func (c *imageEntryCall) buildPublication(authority []byte, records []mdbx.TreeImageRecordV1) mdbx.TreeImagePublicationV1 {
	return mdbx.TreeImagePublicationV1{
		Tag: 1, Authority: authority, RecordLimit: uint64(len(records)),
		Replay: func(_ *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
			for _, rec := range records {
				if err := yield(rec); err != nil {
					return err
				}
			}
			return nil
		},
	}
}

func (o *ImageEntryOwnerV1) projectEntry(out ImageEntryOutcomeV1, call *imageEntryCall) ImageEntryOutcomeV1 {
	out.CanonicalTruth = projectEntryTruth(out.Stage, out.Truth)
	switch {
	case out.Stage == mdbx.UpdateStageCommitMayHaveCrossed && out.Err != nil:
		out.Result = imageEntryCrossedPersistence(out.Truth)
	case out.Stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit && out.Err != nil:
		out.Result = imageEntryPrecommitClass(out.Result)
	}
	// Session is bound to the live *mdbx.Store strictly on CommitTruthNew &&
	// UpdateStageCommitMayHaveCrossed && err == nil.
	if out.Stage == mdbx.UpdateStageCommitMayHaveCrossed && out.Truth == mdbx.CommitTruthNew && out.Err == nil {
		out = mintEntrySession(out, call)
	}
	return out
}

// projectEntryTruth maps the commit outcome stage and truth to the canonical
// projection: NEW on a CommitTruthNew crossing, UNKNOWN on a CommitTruthUnknown
// crossing, OLD otherwise.
func projectEntryTruth(stage mdbx.UpdateStage, truth mdbx.CommitTruth) string {
	if stage != mdbx.UpdateStageCommitMayHaveCrossed {
		return "OLD"
	}
	if truth == mdbx.CommitTruthNew {
		return "NEW"
	}
	if truth == mdbx.CommitTruthUnknown {
		return "UNKNOWN"
	}
	return "OLD"
}

// imageEntryCrossedPersistence maps a crossing that ended in an error to the exact
// TERMINAL_PERSISTENCE class of its commit truth (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryCrossedPersistence(truth mdbx.CommitTruth) string {
	switch truth {
	case mdbx.CommitTruthOld:
		return "TERMINAL_PERSISTENCE(old)"
	case mdbx.CommitTruthNew:
		return "TERMINAL_PERSISTENCE(new)"
	default:
		return "TERMINAL_PERSISTENCE(neither_or_unreadable)"
	}
}

// imageEntryPrecommitClass is the definite-precommit row: an integrity or invariant class is
// kept, else LOCAL_PERSISTENCE_ERROR(precommit) (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryPrecommitClass(result string) string {
	if result == selectedSideIntegrity || result == selectedSideInvariant {
		return result
	}
	return selectedSidePrecommit
}

// mintEntrySession attaches a prefix session to out when the new-crossing commit
// is clean and the checkpoint admits one; otherwise out is returned unchanged.
func mintEntrySession(out ImageEntryOutcomeV1, call *imageEntryCall) ImageEntryOutcomeV1 {
	if call.store == nil || call.checkpoint.Validate() != nil {
		return out
	}
	session, err := newImagePrefixSessionV1(out.Truth, out.Err, call.store, call.checkpoint)
	if err != nil {
		return out
	}
	out.Session = session
	return out
}

// imageEntryRefusalClass classifies a refusal ENTRY decided itself: the error is its own decided value.
func imageEntryRefusalClass(err error) string {
	return imageEntryRefusalClassFrom(err, err)
}

// imageEntryRefusalClassFrom follows the merged cause walk of replayEntryCauses over an Err the
// ENTRY planner did not decide: joins are flattened, the restart stop value is skipped, the first
// integrity or invariant cause wins, otherwise the first classified cause. A planner-decision cause
// keeps its class only when value-identical to decided, this invocation's own planner value; any
// other is TERMINAL_LOCAL_INVARIANT(evidence), an earlier invocation's planner value not being a
// value of this invocation (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, step 7, joined-abort bullet).
func imageEntryRefusalClassFrom(decided, err error) string {
	result := ""
	for _, part := range genesisMDBXCauses(err) {
		if errors.Is(part, errImageEntryResume) {
			continue
		}
		next := imageEntryCauseClass(decided, part)
		if next == selectedSideIntegrity || next == selectedSideInvariant {
			return next
		}
		if result == "" {
			result = next
		}
	}
	return result
}

// imageEntryCauseClass classifies one direct cause of a planner-refusal Err: this invocation's
// planner decision keeps its class and any other planner-decision cause is invariant, a
// reservation-capacity cause is capacity, an EngineError counts by its native class, a cancellation
// is LOCAL_CANCELLED, and any other cause is invariant (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryCauseClass(decided, part error) string {
	var sf *selectedSideFailure
	if errors.As(part, &sf) && sf != nil {
		if part == decided {
			return sf.result
		}
		return selectedSideInvariant
	}
	if mdbx.IsOperationReservationCapacity(part) {
		return selectedSideCapacity
	}
	var engine *mdbx.EngineError
	if errors.As(part, &engine) && engine != nil {
		return imageEntryEngineRefusal(engine)
	}
	if errors.Is(part, context.Canceled) {
		return imageEntryCancelled
	}
	return selectedSideInvariant
}

// imageEntryEngineRefusal maps a native engine class to its logical refusal: capacity, positive
// integrity damage, the exact transient storage suffix, or TERMINAL_LOCAL_INVARIANT(evidence) for
// every other native class (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryEngineRefusal(engine *mdbx.EngineError) string {
	switch engine.Class {
	case mdbx.EngineCapacity:
		return selectedSideCapacity
	case mdbx.EngineIntegrity:
		return selectedSideIntegrity
	case mdbx.EngineIO, mdbx.EngineTransaction, mdbx.EngineConcurrency:
		return "LOCAL_RESOURCE_UNAVAILABLE(" + selectedSideResource(engine.Class) + ")"
	default:
		return selectedSideInvariant
	}
}

// imageEntryMetaKey builds the 9-byte tree meta key: one tag byte plus a big-endian generation
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryMetaKey(tag byte, gen uint64) []byte {
	k := make([]byte, 9)
	k[0] = tag
	binary.BigEndian.PutUint64(k[1:], gen)
	return k
}

// imageEntryLiteralRow builds one literal mutation on the tree meta DBI.
func imageEntryLiteralRow(key, literal []byte) mdbx.Mutation {
	return mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: key, AfterKind: mdbx.AfterLiteral, Literal: literal}
}

func firstInstallRecords(binding []byte) []mdbx.TreeImageRecordV1 {
	zero16 := make([]byte, 16)
	return []mdbx.TreeImageRecordV1{
		{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{0}}},
		{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{1}}},
		{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{3}}},
		{Kind: 1, Rows: [4]mdbx.Mutation{imageEntryLiteralRow(imageEntryMetaKey(0x10, 1), zero16), imageEntryLiteralRow(imageEntryMetaKey(0x10, 2), bytes.Clone(zero16))}},
		{Kind: 1, Rows: [4]mdbx.Mutation{imageEntryLiteralRow(imageEntryMetaKey(0x10, 3), zero16), imageEntryLiteralRow(imageEntryMetaKey(0x10, 4), bytes.Clone(zero16))}},
		{Kind: 1, Rows: [4]mdbx.Mutation{imageEntryLiteralRow(imageEntryMetaKey(0x11, 1), binding), imageEntryLiteralRow(imageEntryMetaKey(0x11, 2), bytes.Clone(binding))}},
	}
}

func retryRecords(envelope mdbx.TreeAuthorityV1) []mdbx.TreeImageRecordV1 {
	g := envelope.Authority.NextGenerationID
	zero16 := make([]byte, 16)
	return []mdbx.TreeImageRecordV1{
		{Kind: 1, Rows: [4]mdbx.Mutation{imageEntryLiteralRow(imageEntryMetaKey(0x10, g), zero16), imageEntryLiteralRow(imageEntryMetaKey(0x10, g+1), zero16)}},
	}
}

// imageEntryPreGenesisBinding encodes the empty PRE_GENESIS FULL_HISTORY root binding of one
// active role (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryPreGenesisBinding(dbID, chainID, genesisHash [32]byte) ([]byte, error) {
	root := mdbx.RootBindingV1{
		DatabaseID: dbID, CommitmentVersion: 1, ChainID: chainID, GenesisHash: genesisHash,
		Endpoint: mdbx.TreeEndpointV1{Kind: mdbx.TreeEndpointPreGenesisV1}, RootDigest: sha3.Sum256([]byte(canonicalUTXOEmptyDomain)),
		Top: mdbx.TreeTopV1{Kind: mdbx.TreeTopEmptyV1}, Assurance: mdbx.TreeAssuranceV1{Kind: mdbx.TreeAssuranceFullHistoryV1},
	}
	return root.Encode()
}
