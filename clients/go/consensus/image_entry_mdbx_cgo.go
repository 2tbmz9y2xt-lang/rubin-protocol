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

// ImageEntryLimitsV1 carries the client-local ceilings and the caller route declaration one
// IMAGE ENTRY attempt must satisfy (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageEntryLimitsV1 struct {
	// MaxAuthorityBytes bounds the encoded authority envelope one Tag 1 transaction writes;
	// zero or a value above the native metadata bound refuses with storage_capacity.
	MaxAuthorityBytes uint64
	// HasOuterOwner declares the entry's outer-owner route: false is required for
	// non-replacement first-install, restart, and retry, and true is required for replacement
	// first-install and restart. A replacement entry never persists an in-store carrier, so
	// post-drain retry is non-replacement only. A declaration disagreeing with the entry's
	// replacement mode refuses with recovery_artifact before the guard and any write.
	HasOuterOwner bool
}

// ImageEntryOwnerV1 fixes the header view for IMAGE ENTRY ProtectV1 guards and the local ceilings.
type ImageEntryOwnerV1 struct {
	view   ReplayHeaderCandidateView148V1
	limits *ImageEntryLimitsV1
}

// NewImageEntryOwnerV1 creates an IMAGE ENTRY owner bound to view and limits; limits carry
// the positive local authority ceiling and the outer-owner route declaration every attempt
// must satisfy (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func NewImageEntryOwnerV1(view ReplayHeaderCandidateView148V1, limits *ImageEntryLimitsV1) *ImageEntryOwnerV1 {
	return &ImageEntryOwnerV1{view: view, limits: limits}
}

// imageEntryCall is one invocation's callback state.
type imageEntryCall struct {
	owner           *ImageEntryOwnerV1
	intent          ImageSourceIntentV1
	expectedVersion uint64
	release         func()
	checkpoint      ImageCheckpointV1
	store           *mdbx.Store
	ctx             context.Context
}

// EnterImageTargetMDBX executes one IMAGE Tag 1 first-install or post-drain retry attempt on store
// through one atomic Store.UpdateImageV1 transaction, or leaves the Store unchanged with the OLD
// projection (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). Nil arguments, a missing or unrepresentable
// authority ceiling (storage_capacity), a nil or canceled ctx (the cancellation class) or an outer-owner
// declaration disagreeing with the replacement mode (recovery_artifact) refuse before the guard and any write; a lost,
// corrupt or intent-disagreeing retained identity row refuses canonical integrity; a lawful restart resumes with zero
// writes and no refusal class; a session comes strictly on clean CommitTruthNew; a crossing error projects
// TERMINAL_PERSISTENCE(old|new|neither_or_unreadable); precommit failures project LOCAL_PERSISTENCE_ERROR(precommit) unless integrity or invariant stands.
func (o *ImageEntryOwnerV1) EnterImageTargetMDBX(ctx context.Context, store *mdbx.Store, reservations *mdbx.OperationReservationOwner, intent ImageSourceIntentV1) ImageEntryOutcomeV1 {
	out := ImageEntryOutcomeV1{CanonicalTruth: "OLD", Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite}
	if err := o.validateEntry(ctx, store, reservations); err != nil {
		out.Result, out.Err = imageEntryRefusalClass(err), err
		return out
	}
	call := &imageEntryCall{owner: o, intent: intent, expectedVersion: o.view.VersionV1(), store: store, ctx: ctx}
	defer call.runRelease()
	var operationErr, reservationErr error
	operationErr = reservations.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		reservationErr = account.WithReservation(imageEntryCallerHoldBytes, func() error {
			truth, stage, _, callErr := store.UpdateImageV1(account, call.planner)
			call.runRelease()
			out = o.projectEntry(projectAttempt(out, truth, stage, callErr), call)
			return nil
		})
		return nil
	})
	switch {
	case operationErr != nil:
		// A refused charge never runs the callback: keep the canonical OLD/Prewrite
		// projection and surface the refusal class (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
		out.Result, out.Err = imageEntryRefusalClass(operationErr), operationErr
	case reservationErr != nil:
		out.Result, out.Err = imageEntryRefusalClass(reservationErr), reservationErr
	}
	return out
}

// projectAttempt maps one UpdateImageV1 attempt result onto the outcome before the crossing
// projection (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func projectAttempt(out ImageEntryOutcomeV1, truth mdbx.CommitTruth, stage mdbx.UpdateStage, callErr error) ImageEntryOutcomeV1 {
	out.Truth, out.Stage, out.Err = truth, stage, callErr
	switch {
	case callErr == nil:
	case errors.Is(callErr, errImageEntryResume):
		out.Err = nil
	default:
		out.Result = imageEntryRefusalClass(callErr)
	}
	return out
}

func (o *ImageEntryOwnerV1) validateEntry(ctx context.Context, store *mdbx.Store, reservations *mdbx.OperationReservationOwner) error {
	if err := o.checkOwnerArguments(store, reservations); err != nil {
		return err
	}
	if err := o.checkLocalLimits(); err != nil {
		return err
	}
	return checkEntryContext(ctx)
}

func (o *ImageEntryOwnerV1) checkOwnerArguments(store *mdbx.Store, reservations *mdbx.OperationReservationOwner) error {
	if store == nil || reservations == nil {
		return errors.New("nil store or reservation owner")
	}
	if o.view == nil {
		return errors.New("nil header view")
	}
	if reflect.ValueOf(o.view).Kind() == reflect.Pointer && reflect.ValueOf(o.view).IsNil() {
		return errors.New("nil header view")
	}
	return nil
}

func (o *ImageEntryOwnerV1) checkLocalLimits() error {
	if o.limits == nil || o.limits.MaxAuthorityBytes == 0 || o.limits.MaxAuthorityBytes > mdbx.MaxMetadataBytes {
		return &selectedSideFailure{result: selectedSideCapacity, cause: errors.New("missing or unrepresentable local authority ceiling")}
	}
	return nil
}

func checkEntryContext(ctx context.Context) error {
	if ctx == nil || (reflect.ValueOf(ctx).Kind() == reflect.Pointer && reflect.ValueOf(ctx).IsNil()) {
		return &selectedSideFailure{result: imageEntryCancelled, cause: context.Canceled}
	}
	if err := ctx.Err(); err != nil {
		return &selectedSideFailure{result: imageEntryCancelled, cause: err}
	}
	return nil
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

func (c *imageEntryCall) planner(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
	envelope, present, err := reader.ReadTreeAuthorityV1()
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if pollEntryContext(c.ctx) {
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: imageEntryCancelled, cause: context.Canceled}
	}
	if present {
		if err := c.checkRetainedIdentity(reader); err != nil {
			return mdbx.TreeImagePublicationV1{}, err
		}
		return c.presentAuthority(envelope)
	}
	if err := c.checkOuterOwner(c.intent.Replacement); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if err := c.checkEntryDomain(); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return c.firstInstall()
}

// checkRetainedIdentity validates the required retained database-identity row 0x03 of a
// non-empty Store: loss, positive corruption or a disagreement with the intent database ID
// latches canonical integrity as a pure planner refusal that leaves the Store open
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) checkRetainedIdentity(reader *mdbx.Reader) error {
	meta := mdbx.TreeSchemaV1DBIs()[0]
	raw, present, err := reader.Get(meta, []byte{3})
	if err != nil {
		return err
	}
	if !present {
		return &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("required retained identity row absent")}
	}
	if err := mdbx.ValidateTreeRow(meta, []byte{3}, raw); err != nil {
		return &selectedSideFailure{result: selectedSideIntegrity, cause: err}
	}
	if !bytes.Equal(raw, c.intent.DatabaseID[:]) {
		return &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("retained identity row disagrees with the intent database ID")}
	}
	return nil
}

// checkOuterOwner refuses an outer-owner declaration that disagrees with the entry's
// replacement mode (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) checkOuterOwner(replacement bool) error {
	if replacement != c.owner.limits.HasOuterOwner {
		return &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("outer owner declaration does not match replacement mode")}
	}
	return nil
}

// checkEntryDomain refuses a tip height outside the IMAGE base domain with recovery_artifact
// before any allocation, then validates the outer intent (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) checkEntryDomain() error {
	if _, err := ImageBaseHeightV1(c.intent.Target.TipHeight); err != nil {
		return &selectedSideFailure{result: replayEntryRecovery, cause: err}
	}
	return c.intent.Validate()
}

func (c *imageEntryCall) firstInstall() (mdbx.TreeImagePublicationV1, error) {
	binding, err := imageEntryPreGenesisBinding(c.intent.DatabaseID, c.intent.Context.ChainID, c.intent.Context.GenesisHash)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: selectedSideInvariant, cause: err}
	}
	if err := c.acquireGuard(); err != nil {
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

func (c *imageEntryCall) presentAuthority(envelope mdbx.TreeAuthorityV1) (mdbx.TreeImagePublicationV1, error) {
	if c.isRestartCase(envelope) {
		// A lawful restart resumes with the persisted checkpoint without consulting the expected view
		// version or calling ProtectV1, so a restart-style resume does not establish that the caller's
		// view version is current; first-install and retry pass the expected view version to ProtectV1
		// when they reach the protection step (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
		if err := c.verifyRestartAuthority(envelope); err != nil {
			return mdbx.TreeImagePublicationV1{}, err
		}
		return mdbx.TreeImagePublicationV1{}, errImageEntryResume
	}
	if !c.isRetryCase(envelope) {
		// A persisted domain that is neither a lawful restart nor a retry is not an eligible
		// entry domain: the dispatch table refuses it with recovery_artifact as a pure planner
		// refusal, before any allocation or guard (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("illegal phase or precondition mismatch")}
	}
	return c.executeRetry(envelope)
}

func (c *imageEntryCall) isRestartCase(envelope mdbx.TreeAuthorityV1) bool {
	a := envelope.Authority
	return a.Phase == mdbx.StoragePhaseReplayV1 && a.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 && envelope.SourceKind == mdbx.TreeSourceImageV1 && envelope.Progress.Kind == mdbx.TreeProgressPartialV1
}

func (c *imageEntryCall) isRetryCase(envelope mdbx.TreeAuthorityV1) bool {
	a := envelope.Authority
	return a.Phase == mdbx.StoragePhaseNoneV1 && a.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 && a.PendingTargetProfile != nil && envelope.SourceIntent != nil
}

// verifyRestartAuthority decodes the persisted checkpoint and verifies it against the envelope,
// the outer intent and the retained carrier before restart ID reuse; positive corruption,
// conflict or loss latches canonical integrity (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) verifyRestartAuthority(envelope mdbx.TreeAuthorityV1) error {
	cp, err := DecodeImageCheckpointV1(envelope.Progress.Payload)
	if err != nil {
		return &selectedSideFailure{result: selectedSideIntegrity, cause: err}
	}
	if err := c.checkOuterOwner(cp.OriginalSourceIntent.Replacement); err != nil {
		return err
	}
	if !checkpointMatchesTreeEnvelope(cp, envelope) || cp.OriginalSourceIntent != c.intent {
		return &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("persisted checkpoint does not match the authority and outer intent")}
	}
	return c.verifyRestartCarrier(envelope, cp)
}

func (c *imageEntryCall) verifyRestartCarrier(envelope mdbx.TreeAuthorityV1, cp ImageCheckpointV1) error {
	if envelope.SourceIntent == nil {
		if !cp.OriginalSourceIntent.Replacement {
			return &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("required first-install carrier absent")}
		}
		return nil
	}
	carrier, err := DecodeImageSourceIntentV1(envelope.SourceIntent.Payload)
	if err != nil || carrier != cp.OriginalSourceIntent || carrier.Replacement {
		return &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("retained carrier does not match the persisted checkpoint intent")}
	}
	return nil
}

// executeRetry runs the Tag 1 retry refusal pipeline in strict order: carrier integrity,
// then the outer-intent equality conflict, then guard acquisition, then generation-sequence
// exhaustion; the first refusal in that order wins (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
// The entry domain is not re-checked here: a decodable carrier has already passed the same
// intent validation (tip-height domain included) inside DecodeImageSourceIntentV1, and the
// equality check above binds the outer intent to that validated carrier.
func (c *imageEntryCall) executeRetry(envelope mdbx.TreeAuthorityV1) (mdbx.TreeImagePublicationV1, error) {
	carrier, err := c.resolveRetryCarrierIntegrity(envelope)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if carrier != c.intent {
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("outer intent conflicts with retained carrier")}
	}
	if err := c.acquireGuard(); err != nil {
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

func (c *imageEntryCall) acquireGuard() error {
	current, release := c.owner.view.ProtectV1(c.expectedVersion)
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

// resolveRetryCarrierIntegrity decodes the retained carrier and refuses a positively corrupt
// carrier or a persisted replacement carrier before the guard; the outer-owner declaration is
// checked on the carrier mode (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) resolveRetryCarrierIntegrity(envelope mdbx.TreeAuthorityV1) (ImageSourceIntentV1, error) {
	carrier, err := DecodeImageSourceIntentV1(envelope.SourceIntent.Payload)
	if err != nil {
		return ImageSourceIntentV1{}, &selectedSideFailure{result: selectedSideIntegrity, cause: err}
	}
	if carrier.Replacement {
		return ImageSourceIntentV1{}, &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("persisted replacement carrier on the retry route")}
	}
	if err := c.checkOuterOwner(carrier.Replacement); err != nil {
		return ImageSourceIntentV1{}, err
	}
	return carrier, nil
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
	if uint64(len(authority)) > c.owner.limits.MaxAuthorityBytes {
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

func imageEntryRefusalClass(err error) string {
	var sf *selectedSideFailure
	if errors.As(err, &sf) {
		return sf.result
	}
	if mdbx.IsOperationReservationCapacity(err) {
		return selectedSideCapacity
	}
	var engine *mdbx.EngineError
	if errors.As(err, &engine) && engine != nil {
		if class := imageEntryEngineRefusal(engine); class != "" {
			return class
		}
	}
	if errors.Is(err, context.Canceled) {
		return imageEntryCancelled
	}
	return selectedSideInvariant
}

// imageEntryEngineRefusal maps a native engine class to its logical refusal: capacity,
// positive integrity damage, or the exact transient storage suffix; "" keeps the default class
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func imageEntryEngineRefusal(engine *mdbx.EngineError) string {
	switch engine.Class {
	case mdbx.EngineCapacity:
		return selectedSideCapacity
	case mdbx.EngineIntegrity:
		return selectedSideIntegrity
	case mdbx.EngineIO, mdbx.EngineTransaction, mdbx.EngineConcurrency:
		return "LOCAL_RESOURCE_UNAVAILABLE(" + selectedSideResource(engine.Class) + ")"
	default:
		return ""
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
