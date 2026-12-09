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

// Compiles only if the caller hold plus the native fixed overhead does not exceed LaneMaxBytes.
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
	// OuterIntent is the optional outer intent; nil proceeds from the persisted retained intent
	// on restart and retry (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	OuterIntent *ImageSourceIntentV1
	// HasOuterOwner declares the entry's outer-owner route; a declaration disagreeing with the
	// entry's replacement mode refuses with recovery_artifact before the guard and any write
	// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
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
// The step 1 refusal order, the D-table rows D1–D5 (dispatch before ProtectV1, the row fixed by
// the envelope shape alone, the canonical integrity column before the recovery_artifact column
// within a row), the projection boundary rules, and the step 7 planner-error classification are
// exactly as specified in RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8.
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
		config: config, store: store, ctx: ctx,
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

// step1Refusal validates the entry arguments in the required order and returns the first
// refusal (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, step 1).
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
// TERMINAL_LOCAL_INVARIANT(evidence) (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, step 1(a)). A
// nil or typed-nil context is detected before any method call, because a nil receiver
// dereferences in Err.
func entryArgumentRefusal(store *mdbx.Store, account *mdbx.OperationAccount, ctx context.Context, view ReplayHeaderCandidateView148V1, config *ImageEntryConfigV1) error {
	if store == nil {
		return entryInvariantRefusal("nil store")
	}
	if !account.IsLaneOperationV1() {
		return entryInvariantRefusal("nil, zero-value, or TreeOperation account")
	}
	if ctx == nil {
		return entryInvariantRefusal("nil context")
	}
	if v := reflect.ValueOf(ctx); v.Kind() == reflect.Pointer && v.IsNil() {
		return entryInvariantRefusal("nil context")
	}
	if view == nil || config == nil {
		return entryInvariantRefusal("nil view or config")
	}
	return nil
}

// entryInvariantRefusal builds a step 1(a) TERMINAL_LOCAL_INVARIANT(evidence) refusal.
func entryInvariantRefusal(cause string) error {
	return &selectedSideFailure{result: selectedSideInvariant, cause: errors.New(cause)}
}

// projectAttempt maps one UpdateImageV1 attempt result onto the outcome before the crossing
// projection (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func projectAttempt(out ImageEntryOutcomeV1, call *imageEntryCall, truth mdbx.CommitTruth, stage mdbx.UpdateStage, callErr error) ImageEntryOutcomeV1 {
	out.Truth, out.Stage, out.Err = truth, stage, callErr
	switch {
	case callErr == errImageEntryResume:
		// Only exactly the planner's stop value is a restart; a joined abort is not.
		out.Err = nil
	case callErr != nil:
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
		return mdbx.TreeImagePublicationV1{}, entryClassRefusal(replayEntryRecovery, "outer intent absent on empty store")
	}
	if err := c.intent.Validate(); err != nil {
		// Outer intent failing Validate takes the missing-choice class (recovery_artifact).
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: replayEntryRecovery, cause: err}
	}
	if err := entryDatabaseIDMismatch(reader, c.intent.DatabaseID, replayEntryRecovery, "outer intent database ID disagrees with meta 0x03"); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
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
		return entryClassRefusal(replayEntryRecovery, "outer owner declaration does not match replacement mode")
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
	case envelope.SourceKind == mdbx.TreeSourceImageV1 && envelope.Authority.Phase == mdbx.StoragePhaseReplayV1:
		return c.dispatchD2(reader, envelope)
	case envelope.Authority.Phase == mdbx.StoragePhaseNoneV1 && envelope.Authority.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 && envelope.SourceIntent != nil:
		return c.dispatchD3(reader, envelope, view)
	case envelope.Authority.Phase == mdbx.StoragePhasePruneGCV1 && envelope.SourceIntent != nil:
		return c.dispatchD4(reader, envelope)
	default:
		return mdbx.TreeImagePublicationV1{}, entryClassRefusal(replayEntryRecovery, "no entry on this Store state")
	}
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
// checkpoint (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, row D2).
func (c *imageEntryCall) d2PersistedDamage(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1) (ImageCheckpointV1, error) {
	classification, _ := ClassifyImageSourceAuthorityV1(envelope, nil)
	if classification.Route == ImageSourceRouteInvalidAuthorityV1 {
		return ImageCheckpointV1{}, entryClassRefusal(selectedSideIntegrity, "persisted authority damage")
	}
	// The classifier decoded this exact payload: a checkpoint that does not decode is
	// InvalidAuthority and was refused above, so this decode cannot fail.
	cp, _ := DecodeImageCheckpointV1(envelope.Progress.Payload)
	if err := entryDatabaseIDMismatch(reader, cp.OriginalSourceIntent.DatabaseID, selectedSideIntegrity, "persisted intent database ID disagrees with meta 0x03"); err != nil {
		return ImageCheckpointV1{}, err
	}
	return cp, nil
}

// d2CanonicalCell checks the one D2 canonical-integrity cell outside persisted damage
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, row D2).
func (c *imageEntryCall) d2CanonicalCell(cp ImageCheckpointV1) error {
	if cp.OriginalSourceIntent.Replacement && c.config.HasOuterOwner && c.hasIntent && cp.OriginalSourceIntent != c.intent {
		return entryClassRefusal(selectedSideIntegrity, "outer intent conflicts with the replacement checkpoint intent")
	}
	return nil
}

// d2RecoveryColumn checks the D2 recovery_artifact members
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, row D2).
func (c *imageEntryCall) d2RecoveryColumn(cp ImageCheckpointV1, envelope mdbx.TreeAuthorityV1) error {
	if envelope.Progress.Kind != mdbx.TreeProgressPartialV1 {
		return entryClassRefusal(replayEntryRecovery, "progress status other than PARTIAL")
	}
	if err := c.checkOuterOwner(cp.OriginalSourceIntent.Replacement); err != nil {
		return err
	}
	if cp.OriginalSourceIntent.Replacement && !c.hasIntent {
		return entryClassRefusal(replayEntryRecovery, "replacement checkpoint with the outer intent absent")
	}
	if c.hasIntent && cp.OriginalSourceIntent != c.intent {
		return entryClassRefusal(replayEntryRecovery, "outer intent does not match the persisted checkpoint intent")
	}
	return nil
}

// dispatchD3 handles the D3 row (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, row D3).
func (c *imageEntryCall) dispatchD3(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1, view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	carrier, err := c.d34PersistedDamage(reader, envelope)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if c.config.HasOuterOwner {
		return mdbx.TreeImagePublicationV1{}, entryClassRefusal(replayEntryRecovery, "outer owner declaration true on the retry route")
	}
	if c.hasIntent && carrier != c.intent {
		return mdbx.TreeImagePublicationV1{}, entryClassRefusal(replayEntryRecovery, "outer intent conflicts with retained carrier")
	}
	if !c.hasIntent {
		c.intent, c.hasIntent = carrier, true
	}
	return c.executeRetry(envelope, view)
}

// dispatchD4 handles the D4 row (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, row D4); no entry.
func (c *imageEntryCall) dispatchD4(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1) (mdbx.TreeImagePublicationV1, error) {
	if _, err := c.d34PersistedDamage(reader, envelope); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return mdbx.TreeImagePublicationV1{}, entryClassRefusal(replayEntryRecovery, "no entry on the PRUNE_GC route")
}

// d34PersistedDamage reports the D3/D4 canonical-integrity persisted damage and returns the
// decoded carrier (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, rows D3–D4).
func (c *imageEntryCall) d34PersistedDamage(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1) (ImageSourceIntentV1, error) {
	classification, _ := ClassifyImageSourceAuthorityV1(envelope, nil)
	if classification.Route == ImageSourceRouteInvalidAuthorityV1 {
		return ImageSourceIntentV1{}, entryClassRefusal(selectedSideIntegrity, "persisted authority damage")
	}
	// The classifier decoded this exact payload: a carrier that does not decode is
	// InvalidAuthority and was refused above, so this decode cannot fail.
	carrier, _ := DecodeImageSourceIntentV1(envelope.SourceIntent.Payload)
	if err := entryDatabaseIDMismatch(reader, carrier.DatabaseID, selectedSideIntegrity, "persisted intent database ID disagrees with meta 0x03"); err != nil {
		return ImageSourceIntentV1{}, err
	}
	return carrier, nil
}

// entryClassRefusal builds one logical-class refusal with a fresh cause.
func entryClassRefusal(result, cause string) error {
	return &selectedSideFailure{result: result, cause: errors.New(cause)}
}

// entryDatabaseIDMismatch reports the refusal of an IMAGE intent whose DatabaseID is unequal to
// the required retained database-identity row 0x03 with the caller's logical class and cause;
// the reader-error propagation is shared by the D1 and D2-D4 callers.
func entryDatabaseIDMismatch(reader *mdbx.Reader, dbID [32]byte, result, cause string) error {
	disagree, err := entryDatabaseIDDisagrees(reader, dbID)
	if err != nil {
		return err
	}
	if disagree {
		return entryClassRefusal(result, cause)
	}
	return nil
}

// entryDatabaseIDDisagrees reports whether the given database ID disagrees with meta 0x03 of the
// Store; loss of the retained identity row is itself a disagreement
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

// imageEntryErrStageClassifiers reclassifies a planner-refusal Err by the update stage that
// produced it; stages outside this table keep the decided class.
var imageEntryErrStageClassifiers = map[mdbx.UpdateStage]func(ImageEntryOutcomeV1) string{
	mdbx.UpdateStageCommitMayHaveCrossed: func(out ImageEntryOutcomeV1) string {
		return imageEntryCrossedPersistence(out.Truth)
	},
	mdbx.UpdateStageWriteStartedDefinitelyPrecommit: func(out ImageEntryOutcomeV1) string {
		return imageEntryPrecommitClass(out.Result)
	},
}

func (o *ImageEntryOwnerV1) projectEntry(out ImageEntryOutcomeV1, call *imageEntryCall) ImageEntryOutcomeV1 {
	out.CanonicalTruth = projectEntryTruth(out.Stage, out.Truth)
	if out.Err != nil {
		if reclassify, ok := imageEntryErrStageClassifiers[out.Stage]; ok {
			out.Result = reclassify(out)
		}
	} else if out.CanonicalTruth == "NEW" {
		// Session is bound to the live *mdbx.Store strictly on CommitTruthNew &&
		// UpdateStageCommitMayHaveCrossed && err == nil.
		out = mintEntrySession(out, call)
	}
	return out
}

// imageEntryCrossedTruthClasses maps the commit truth of a crossing to its canonical
// projection; any other truth projects OLD.
var imageEntryCrossedTruthClasses = map[mdbx.CommitTruth]string{
	mdbx.CommitTruthNew:     "NEW",
	mdbx.CommitTruthUnknown: "UNKNOWN",
}

// projectEntryTruth maps the commit outcome stage and truth to the canonical
// projection: NEW on a CommitTruthNew crossing, UNKNOWN on a CommitTruthUnknown
// crossing, OLD otherwise.
func projectEntryTruth(stage mdbx.UpdateStage, truth mdbx.CommitTruth) string {
	if stage != mdbx.UpdateStageCommitMayHaveCrossed {
		return "OLD"
	}
	if class, ok := imageEntryCrossedTruthClasses[truth]; ok {
		return class
	}
	return "OLD"
}

// imageEntryCrossedPersistenceClasses names the commit truths that carry their own crossing
// persistence class; any other truth takes the neither_or_unreadable class.
var imageEntryCrossedPersistenceClasses = map[mdbx.CommitTruth]string{
	mdbx.CommitTruthOld: "TERMINAL_PERSISTENCE(old)",
	mdbx.CommitTruthNew: "TERMINAL_PERSISTENCE(new)",
}

// imageEntryCrossedPersistence maps a crossing that ended in an error to the exact
// TERMINAL_PERSISTENCE class of its commit truth (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryCrossedPersistence(truth mdbx.CommitTruth) string {
	if class, ok := imageEntryCrossedPersistenceClasses[truth]; ok {
		return class
	}
	return "TERMINAL_PERSISTENCE(neither_or_unreadable)"
}

// imageEntryPrecommitClass is the definite-precommit row: an integrity or invariant class is
// kept, else LOCAL_PERSISTENCE_ERROR(precommit) (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryPrecommitClass(result string) string {
	switch result {
	case selectedSideIntegrity, selectedSideInvariant:
		return result
	}
	return selectedSidePrecommit
}

// mintEntrySession attaches a prefix session to out when the new-crossing commit
// is clean and the checkpoint admits one; otherwise out is returned unchanged. A nil
// store is rejected by the mint itself (an unusable instance token), so it needs no
// separate guard here.
func mintEntrySession(out ImageEntryOutcomeV1, call *imageEntryCall) ImageEntryOutcomeV1 {
	if call.checkpoint.Validate() != nil {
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

// imageEntryWinningClasses are the step 7 classes that win over the first non-resume cause
// instead of deferring to the first classified cause.
var imageEntryWinningClasses = map[string]bool{
	selectedSideIntegrity: true,
	selectedSideInvariant: true,
}

// imageEntryRefusalClassFrom follows the merged cause walk of replayEntryCauses over an Err the
// ENTRY planner did not decide (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, step 7, joined-abort bullet).
func imageEntryRefusalClassFrom(decided, err error) string {
	result := ""
	for _, part := range genesisMDBXCauses(err) {
		if errors.Is(part, errImageEntryResume) {
			continue
		}
		next := imageEntryCauseClass(decided, err, part)
		if imageEntryWinningClasses[next] {
			return next
		}
		if result == "" {
			result = next
		}
	}
	return result
}

// imageEntryCauseClass classifies one direct cause of a planner-refusal Err
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8, step 7). The typed unwraps carry no nil guard:
// errors.As assigns a matched concrete error, and no cause type in this leaf has a custom
// As method that could match with a nil target.
func imageEntryCauseClass(decided, err, part error) string {
	var sf *selectedSideFailure
	if errors.As(part, &sf) {
		if part == decided {
			return sf.result
		}
		return selectedSideInvariant
	}
	if mdbx.IsOperationReservationCapacity(part) {
		return selectedSideCapacity
	}
	var engine *mdbx.EngineError
	if errors.As(part, &engine) {
		if engine.Class == mdbx.EngineStateMismatch {
			return imageEntryStateMismatchClass(err)
		}
		return imageEntryEngineRefusal(engine)
	}
	if errors.Is(part, context.Canceled) {
		return imageEntryCancelled
	}
	return selectedSideInvariant
}

// imageEntryStateMismatchClass classifies an EngineStateMismatch cause of err: the write snapshot
// mismatch is the retryable stale class, any other diagnostic latches the invariant
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryStateMismatchClass(err error) string {
	for _, part := range genesisMDBXCauses(err) {
		var e *mdbx.EngineError
		if errors.As(part, &e) && reflect.TypeOf(part) == reflect.TypeOf(e) && e != nil && e.Class == mdbx.EngineStateMismatch && e.Diagnostic != replayTreeSnapshotMismatch {
			return selectedSideInvariant
		}
	}
	return replayEntryStale
}

// imageEntryEngineRefusalClasses maps each native engine class the step 7 exception classifies
// to its logical refusal class; every other class takes the default invariant class.
var imageEntryEngineRefusalClasses = map[mdbx.EngineClass]string{
	mdbx.EngineCapacity:    selectedSideCapacity,
	mdbx.EngineIntegrity:   selectedSideIntegrity,
	mdbx.EngineIO:          "LOCAL_RESOURCE_UNAVAILABLE(storage_io)",
	mdbx.EngineTransaction: "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)",
	mdbx.EngineConcurrency: "LOCAL_RESOURCE_UNAVAILABLE(storage_concurrency)",
}

// imageEntryEngineRefusal maps a native engine class to its logical refusal
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryEngineRefusal(engine *mdbx.EngineError) string {
	if class, ok := imageEntryEngineRefusalClasses[engine.Class]; ok {
		return class
	}
	return selectedSideInvariant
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
