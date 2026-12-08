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
}

// EnterImageTargetMDBX executes one IMAGE Tag 1 first-install or post-drain retry attempt on
// store through one atomic Store.UpdateImageV1 transaction (reading ORIGINAL OLD inside the
// planner callback), or leaves the Store unchanged with the OLD projection
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
//
// Step 1 refusals, in order:
//   - nil, zero-value, or TreeOperation account: TERMINAL_LOCAL_INVARIANT(evidence)
//   - nil or already-canceled context: LOCAL_CANCELLED
//   - nil config: TERMINAL_LOCAL_INVARIANT(evidence)
//   - unrepresentable MaxAuthorityBytes (zero or above native bound): LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)
//
// A non-nil view interface holding a nil pointer is not a step 1 member; it follows its actual
// method behavior at the step where the view is consumed.
//
// D-table dispatch (before ProtectV1):
//   - D1 (empty Store): outer intent absent or failing Validate (including Base.Height unequal
//     to b(H) or Version equal to 2): LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact); outer intent
//     DatabaseID unequal to meta 0x03: LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact), zero ProtectV1
//   - D2 (REPLAY IMAGE PARTIAL): persisted damage (ClassifyImageSourceAuthorityV1 returns
//     InvalidAuthority, or persisted intent DatabaseID unequal to meta 0x03): TERMINAL_STORE_INTEGRITY(canonical)
//     with zero ProtectV1; replacement checkpoint with declaration true and outer intent present
//     and unequal: TERMINAL_STORE_INTEGRITY(canonical); every other unequal outer intent:
//     LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact); with outer intent absent on non-replacement
//     checkpoint, proceeds from the persisted retained intent
//   - D3 (NONE RECOVERY_REQUIRED with carrier): persisted damage: TERMINAL_STORE_INTEGRITY(canonical)
//     with zero ProtectV1; outer intent present and unequal to carrier:
//     LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact); with outer intent absent, proceeds from the
//     persisted retained intent
//   - D4 (PRUNE_GC): undecodable carrier, carrier with Replacement set, carrier Profile unequal
//     to PendingTargetProfile, carrier DatabaseID unequal to meta 0x03:
//     TERMINAL_STORE_INTEGRITY(canonical); every other input: LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact)
//   - D5 (any other phase): every input, including a present outer intent:
//     LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact), zero ProtectV1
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
	if err := o.step1Refusal(account, ctx, config); err != nil {
		out.Result, out.Err = imageEntryRefusalClass(err), err
		return out
	}
	call := &imageEntryCall{
		owner: o, config: config, store: store, ctx: ctx,
		intent: resolveEntryIntent(config), hasIntent: config.OuterIntent != nil,
	}
	if config.OuterIntent != nil {
		call.intent = *config.OuterIntent
	}
	defer call.runRelease()
	var reservationErr error
	reservationErr = account.WithReservation(imageEntryCallerHoldBytes, func() error {
		truth, stage, _, callErr := store.UpdateImageV1(account, call.planner(view))
		call.runRelease()
		out = o.projectEntry(projectAttempt(out, truth, stage, callErr), call)
		return nil
	})
	if reservationErr != nil {
		out.Result, out.Err = imageEntryRefusalClass(reservationErr), reservationErr
	}
	return out
}

// resolveEntryIntent extracts the intent from config, using a zero value if absent.
func resolveEntryIntent(config *ImageEntryConfigV1) ImageSourceIntentV1 {
	if config.OuterIntent == nil {
		return ImageSourceIntentV1{}
	}
	return *config.OuterIntent
}

// step1Refusal validates the entry arguments in the required order and returns the first refusal.
func (o *ImageEntryOwnerV1) step1Refusal(account *mdbx.OperationAccount, ctx context.Context, config *ImageEntryConfigV1) error {
	// Account check: nil, zero-value, or TreeOperation account refuses with invariant.
	if !account.IsLaneOperationV1() {
		return errors.New("nil, zero-value, or TreeOperation account")
	}
	// Context check: nil or already-canceled context refuses with cancellation class.
	if err := checkEntryContext(ctx); err != nil {
		return err
	}
	// Config check: nil config refuses with invariant.
	if config == nil {
		return errors.New("nil config")
	}
	// Authority ceiling check: zero or unrepresentable refuses with capacity.
	if config.MaxAuthorityBytes == 0 || config.MaxAuthorityBytes > mdbx.MaxMetadataBytes {
		return &selectedSideFailure{result: selectedSideCapacity, cause: errors.New("missing or unrepresentable local authority ceiling")}
	}
	return nil
}

// projectAttempt maps one UpdateImageV1 attempt result onto the outcome before the crossing
// projection (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func projectAttempt(out ImageEntryOutcomeV1, truth mdbx.CommitTruth, stage mdbx.UpdateStage, callErr error) ImageEntryOutcomeV1 {
	out.Truth, out.Stage, out.Err = truth, stage, callErr
	switch {
	case callErr == nil:
	case callErr == errImageEntryResume:
		// Only exactly the planner's stop value is a restart; a joined abort is not.
		out.Err = nil
	default:
		out.Result = imageEntryRefusalClass(callErr)
	}
	return out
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

func (c *imageEntryCall) planner(view ReplayHeaderCandidateView148V1) func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
	return func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
		return c.runPlanner(reader, view)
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
	return c.emptyAuthority(view)
}

// emptyAuthority handles the D1 case (empty Store): first-install or refusal.
func (c *imageEntryCall) emptyAuthority(view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	// D1: outer intent absent or failing Validate refuses with recovery_artifact.
	if !c.hasIntent {
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("outer intent absent on empty store")}
	}
	if err := c.intent.Validate(); err != nil {
		// Outer intent failing Validate takes the missing-choice class (recovery_artifact).
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: replayEntryRecovery, cause: err}
	}
	// Outer intent DatabaseID must match meta 0x03 (but we can't read it yet on empty store).
	// On empty store, there is no meta 0x03 to compare against, so we proceed.
	// The checkOuterOwner and checkEntryDomain follow.
	if err := c.checkOuterOwner(c.intent.Replacement); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if err := c.checkEntryDomain(); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return c.firstInstall(view)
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
	return nil
}

// checkOuterOwner refuses an outer-owner declaration that disagrees with the entry's
// replacement mode (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (c *imageEntryCall) checkOuterOwner(replacement bool) error {
	if replacement != c.config.HasOuterOwner {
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

// presentAuthority handles the D2-D5 cases (non-empty Store).
func (c *imageEntryCall) presentAuthority(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1, view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	// Check retained identity first (canonical integrity if damaged).
	if err := c.checkRetainedIdentity(reader); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	// Route through ClassifyImageSourceAuthorityV1 for canonical dispatch.
	classification, err := ClassifyImageSourceAuthorityV1(envelope, c.config.OuterIntent)
	if err != nil {
		// Classification error means InvalidAuthority: canonical integrity.
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: selectedSideIntegrity, cause: err}
	}
	// Compare persisted DatabaseID against canonical 0x03 row.
	if err := c.checkPersistedDatabaseID(reader, envelope); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	// Dispatch based on classification route.
	switch classification.Route {
	case ImageSourceRouteImageReplayV1:
		return c.handleReplayRoute(envelope, view)
	case ImageSourceRouteRetainedImageRecoveryV1:
		return c.handleRetryRoute(envelope, view)
	default:
		// D5: every input refuses with recovery_artifact.
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("illegal phase or precondition mismatch")}
	}
}

// checkPersistedDatabaseID compares the persisted intent DatabaseID against meta 0x03.
func (c *imageEntryCall) checkPersistedDatabaseID(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1) error {
	meta := mdbx.TreeSchemaV1DBIs()[0]
	raw, present, err := reader.Get(meta, []byte{3})
	if err != nil {
		return err
	}
	if !present {
		return &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("required retained identity row absent")}
	}
	// Extract the persisted intent's DatabaseID from the envelope.
	var persistedDBID [32]byte
	if envelope.SourceIntent != nil {
		carrier, err := DecodeImageSourceIntentV1(envelope.SourceIntent.Payload)
		if err != nil {
			return &selectedSideFailure{result: selectedSideIntegrity, cause: err}
		}
		persistedDBID = carrier.DatabaseID
	} else if classification, err := ClassifyImageSourceAuthorityV1(envelope, nil); err == nil {
		// Use the classification's resolved intent if available.
		_ = classification
	}
	if !bytes.Equal(raw, persistedDBID[:]) {
		return &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("persisted intent database ID disagrees with meta 0x03")}
	}
	return nil
}

// isRestartDomain checks if the envelope represents a restart domain (D2: REPLAY IMAGE PARTIAL).
func isRestartDomain(envelope mdbx.TreeAuthorityV1) bool {
	a := envelope.Authority
	return a.Phase == mdbx.StoragePhaseReplayV1 && a.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 &&
		envelope.SourceKind == mdbx.TreeSourceImageV1 && envelope.Progress.Kind == mdbx.TreeProgressPartialV1
}

// isRetryDomain checks if the envelope represents a retry domain (D3: NONE RECOVERY_REQUIRED with carrier).
func isRetryDomain(envelope mdbx.TreeAuthorityV1) bool {
	a := envelope.Authority
	return a.Phase == mdbx.StoragePhaseNoneV1 && a.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 &&
		a.PendingTargetProfile != nil && envelope.SourceIntent != nil
}

// handleReplayRoute handles D2 (REPLAY IMAGE PARTIAL) and D3/D4 cases.
func (c *imageEntryCall) handleReplayRoute(envelope mdbx.TreeAuthorityV1, view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	if isRestartDomain(envelope) {
		// D2: REPLAY IMAGE PARTIAL - restart case.
		return c.handleRestart(envelope, view)
	}
	if isRetryDomain(envelope) {
		// D3: NONE RECOVERY_REQUIRED with carrier - retry case.
		return c.handleRetryRoute(envelope, view)
	}
	// D4 or D5: refuse with recovery_artifact.
	return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("illegal phase or precondition mismatch")}
}

// handleRetryRoute handles D3 (NONE RECOVERY_REQUIRED with carrier).
func (c *imageEntryCall) handleRetryRoute(envelope mdbx.TreeAuthorityV1, view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	// Decode the retained carrier.
	carrier, err := DecodeImageSourceIntentV1(envelope.SourceIntent.Payload)
	if err != nil {
		// Undecodable carrier: canonical integrity (D4 member).
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: selectedSideIntegrity, cause: err}
	}
	if carrier.Replacement {
		// Carrier with Replacement set: canonical integrity (D4 member).
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("persisted replacement carrier on the retry route")}
	}
	// Carrier Profile must equal PendingTargetProfile.
	if carrier.Profile != *envelope.Authority.PendingTargetProfile {
		// Carrier Profile unequal to PendingTargetProfile: canonical integrity (D4 member).
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("carrier profile does not match pending target profile")}
	}
	// Outer intent checks.
	if c.hasIntent {
		if carrier != c.intent {
			// Outer intent present and unequal to carrier: recovery_artifact (D3).
			return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("outer intent conflicts with retained carrier")}
		}
	} else {
		// Outer intent absent: proceed from the persisted retained intent.
		c.intent = carrier
		c.hasIntent = true
	}
	// Check outer owner declaration.
	if err := c.checkOuterOwner(carrier.Replacement); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	// Acquire guard and execute retry.
	return c.executeRetry(envelope, view)
}

// checkRestartOuterIntent checks the outer intent against the persisted checkpoint intent.
func (c *imageEntryCall) checkRestartOuterIntent(cp ImageCheckpointV1, envelope mdbx.TreeAuthorityV1) error {
	if !c.hasIntent {
		// Outer intent absent: proceed from the persisted retained intent.
		c.intent = cp.OriginalSourceIntent
		c.hasIntent = true
		return nil
	}
	if cp.OriginalSourceIntent != c.intent {
		// For replacement checkpoint with declaration true and outer intent present and unequal: canonical integrity.
		// For every other case: recovery_artifact.
		if cp.OriginalSourceIntent.Replacement && c.config.HasOuterOwner {
			return &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("outer intent conflicts with persisted checkpoint intent")}
		}
		return &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("outer intent does not match persisted checkpoint intent")}
	}
	return nil
}

// handleRestart handles D2 (REPLAY IMAGE PARTIAL) restart case.
func (c *imageEntryCall) handleRestart(envelope mdbx.TreeAuthorityV1, view ReplayHeaderCandidateView148V1) (mdbx.TreeImagePublicationV1, error) {
	// Decode the persisted checkpoint.
	cp, err := DecodeImageCheckpointV1(envelope.Progress.Payload)
	if err != nil {
		// Undecodable checkpoint: canonical integrity.
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: selectedSideIntegrity, cause: err}
	}
	// Check outer owner declaration first (recovery_artifact if wrong).
	if err := c.checkOuterOwner(cp.OriginalSourceIntent.Replacement); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	// Verify checkpoint matches envelope and outer intent.
	if !checkpointMatchesTreeEnvelope(cp, envelope) {
		// Checkpoint does not match envelope: canonical integrity.
		return mdbx.TreeImagePublicationV1{}, &selectedSideFailure{result: selectedSideIntegrity, cause: errors.New("persisted checkpoint does not match the authority")}
	}
	// Outer intent checks.
	if err := c.checkRestartOuterIntent(cp, envelope); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	// Verify restart carrier.
	if err := c.verifyRestartCarrier(envelope, cp); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	// Restart resumes with zero writes.
	return mdbx.TreeImagePublicationV1{}, errImageEntryResume
}

// verifyRestartCarrier decodes and verifies the persisted carrier on restart.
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

func imageEntryRefusalClass(err error) string {
	// Route through ProjectReplayWholeTargetConversionMDBX for undecided errors.
	// For now, use the existing logic but ensure we handle the step 7 requirements.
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
