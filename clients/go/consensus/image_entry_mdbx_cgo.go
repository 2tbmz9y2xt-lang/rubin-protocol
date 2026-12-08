//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"reflect"
	"slices"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	// ImageEntryMinScratchBytesV1 is the minimum caller scratch ceiling required across one Tag 1 ENTRY invocation (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageEntryMinScratchBytesV1 uint64 = 2*mdbx.MaxMetadataBytes + 4096

	imageEntryCanceledResult      string = "LOCAL_CANCELLED" //nolint:misspell // LOCAL_CANCELLED is the normative specification token spelling
	imageEntryFirstInstallRecords uint64 = 6
	imageEntryRetryRecords        uint64 = 1
)

// Compile-time check that caller scratch leaves headroom for native UpdateImageV1 Tag 1 holds inside LaneMaxBytes.
const _ = mdbx.LaneMaxBytes - (ImageEntryMinScratchBytesV1 + 3*mdbx.MaxMetadataBytes + 5280)

var (
	errImageEntryInvalidArg        = errors.New("invalid IMAGE entry argument")
	errImageEntryInvalidLimits     = errors.New("invalid IMAGE entry local limits")
	errImageEntryMissingDBID       = errors.New("missing or invalid tree database identity row")
	errImageEntryMissingIntent     = errors.New("missing explicit IMAGE source intent")
	errImageEntryMissingCarrier    = errors.New("missing retained IMAGE source intent carrier")
	errImageEntryOuterOwner        = errors.New("first-install IMAGE refused with existing outer owner")
	errImageEntryMissingOuterOwner = errors.New("replacement IMAGE refused without outer owner")
	errImageEntryProfile           = errors.New("invalid active profile for IMAGE first-install")
	errImageEntryDatabaseMismatch  = errors.New("IMAGE intent database identity mismatch")
	errImageEntryPhaseIllegal      = errors.New("store phase not eligible for IMAGE Tag 1 entry")
	errImageEntrySeqExhausted      = errors.New("generation sequence exhausted for IMAGE Tag 1 retry")
	errImageEntryNilRelease        = errors.New("header candidate view returned nil release")
	errImageEntryStaleView         = errors.New("protected header candidate view is stale")
	errImageEntryAuthorityLimit    = errors.New("IMAGE authority envelope exceeds allowed metadata bound")
)

// ImageEntryDecisionV1 identifies the logical Tag 1 ENTRY transition completed on a format-3 Store (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type ImageEntryDecisionV1 uint8

const (
	// ImageEntryDecisionNoneV1 indicates no Tag 1 installation, restart reuse, or post-drain retry completed.
	ImageEntryDecisionNoneV1 ImageEntryDecisionV1 = 0
	// ImageEntryDecisionFirstInstallV1 indicates a Tag 1 first-install commit on an exact-empty UNINITIALIZED Store.
	ImageEntryDecisionFirstInstallV1 ImageEntryDecisionV1 = 1
	// ImageEntryDecisionRestartReuseV1 indicates zero-write restart ID reuse on a matching REPLAY/RECOVERY_REQUIRED/IMAGE/PARTIAL Store.
	ImageEntryDecisionRestartReuseV1 ImageEntryDecisionV1 = 2
	// ImageEntryDecisionRetryV1 indicates a Tag 1 post-drain retry commit from NONE/RECOVERY_REQUIRED.
	ImageEntryDecisionRetryV1 ImageEntryDecisionV1 = 3
)

// ImageEntryLimitsV1 holds positive finite client-local admission ceilings validated before allocation or writes (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
// MaxEntries, MaxLogicalBytes, MaxChunkPayloadBytes, and MaxAggregateBytes must be positive and fit Go int, with MaxAggregateBytes at least MinReservationLimit.
// MaxScratchBytes must lie in ImageEntryMinScratchBytesV1..LaneMaxBytes; MaxAuthorityBytes must be positive and at most MaxMetadataBytes.
// MaxArchiveHistoryBytes must fit Go int and be positive whenever the resolved IMAGE profile is StorageProfileArchiveV1.
type ImageEntryLimitsV1 struct {
	MaxEntries, MaxLogicalBytes, MaxChunkPayloadBytes uint64
	MaxScratchBytes, MaxAuthorityBytes                uint64
	MaxAggregateBytes, MaxArchiveHistoryBytes         uint64
}

// ImageEntryConfigV1 configures one dormant Tag 1 IMAGE ENTRY attempt on a format-3 Store (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
// OuterIntent supplies the frozen explicit IMAGE intent (required for first-install and replacement restart; optional when a valid in-store carrier supplies it).
// ActiveProfile selects the explicit active profile written on first-install and is ignored in favor of the persisted active profile on restart or retry.
// HasOuterOwner marks an existing outer owner: false is required for non-replacement first-install, restart, and retry, and true is required for replacement first-install and restart.
// ExpectedViewVersion is passed once to ReplayHeaderCandidateView148V1.ProtectV1 on first-install and retry and held continuously across Store.UpdateImageV1 when they reach the protection step; ImageEntryDecisionRestartReuseV1 returns the persisted checkpoint without calling ProtectV1 and does not establish that the header view is current.
type ImageEntryConfigV1 struct {
	OuterIntent         *ImageSourceIntentV1
	ActiveProfile       mdbx.StorageProfileV1
	HasOuterOwner       bool
	ExpectedViewVersion uint64
	Limits              ImageEntryLimitsV1
}

// ImageEntryOutcomeV1 reports the logical IMAGE ENTRY result alongside the Store.UpdateImageV1 commit-truth fields (RUBIN_MEMPOOL_POLICY.md Sections 6.4.1.8 and 6.4.1.9).
// CanonicalTruth is "NEW" on proved CommitTruthNew at UpdateStageCommitMayHaveCrossed, "UNKNOWN" on CommitTruthUnknown at UpdateStageCommitMayHaveCrossed, and "OLD" on restart reuse, definite refusals, or any UpdateStagePrewrite refusal.
// Session is a fresh opaque ImagePrefixSessionV1 bound to the live Store strictly on clean CommitTruthNew with UpdateStageCommitMayHaveCrossed and nil Err; it is nil on restart reuse, crossed terminal-closed NEW, OLD, or UNKNOWN.
type ImageEntryOutcomeV1 struct {
	Decision       ImageEntryDecisionV1
	Result         string
	CanonicalTruth string
	Truth          mdbx.CommitTruth
	Stage          mdbx.UpdateStage
	Err            error
	Checkpoint     *ImageCheckpointV1
	Session        *ImagePrefixSessionV1
}

type imageEntryCall struct {
	ctxDone                  <-chan struct{}
	view                     ReplayHeaderCandidateView148V1
	cfg                      *ImageEntryConfigV1
	sentinel, decidedErr     error
	release                  func()
	decidedResult            string
	decidedDecision, planned ImageEntryDecisionV1
	resumedCP, plannedCP     *ImageCheckpointV1
}

// EnterImageMDBX executes one atomic Store.UpdateImageV1 Tag 1 first-install or post-drain retry transaction (reading ORIGINAL OLD inside the planner) or leaves the Store unchanged with OLD (RUBIN_MEMPOOL_POLICY.md Sections 6.4.1.8 and 6.4.1.9).
// Restart on a matching REPLAY/RECOVERY_REQUIRED/IMAGE/PARTIAL Store reuses persisted generation IDs with zero writes and never mints an ImagePrefixSessionV1.
// A fresh opaque ImagePrefixSessionV1 bound to the live *mdbx.Store is returned strictly on clean CommitTruthNew with UpdateStageCommitMayHaveCrossed and nil Err.
// Crossed CommitTruthNew (UpdateStageCommitMayHaveCrossed with non-nil Err and closed Store) preserves CanonicalTruth "NEW" without rollback and withholds any session (reopen and PARTIAL restart verification required).
// Crossed CommitTruthUnknown (UpdateStageCommitMayHaveCrossed) withholds acknowledgement and session.
// On a clean native planner abort (CommitTruthOld, UpdateStagePrewrite, internal planner sentinel), CanonicalTruth is "OLD" with Truth and Stage preserved, nil Session, and unchanged Store: ImageEntryDecisionRestartReuseV1 replaces the sentinel with nil Err and returns the resumed Checkpoint, while clean planner refusals (such as missing or conflicting intent, authority limit, generation exhaustion, stale view, recovery artifact, or local cancellation) replace the sentinel with the classified refusal error (or ctx.Err() on local cancellation).
// Preflight, reservation, and other definite OLD refusals or UpdateStagePrewrite/UpdateStageWriteStartedDefinitelyPrecommit failures (including native MDBX errors and retained CommitTruthNew or CommitTruthUnknown on an already terminal-closed Store) project CanonicalTruth "OLD" with Truth, Stage, and raw/native Err preserved, nil Session, and unchanged preimage, roles, counters, and source intent.
// Parameter account must be an open mdbx.LaneOperation account (LaneMaxBytes); nil, zero-value, and TreeOperation accounts fail closed in preflight.
func EnterImageMDBX(ctx context.Context, store *mdbx.Store, account *mdbx.OperationAccount, view ReplayHeaderCandidateView148V1, cfg *ImageEntryConfigV1) ImageEntryOutcomeV1 {
	if refused, stop := imageEntryPreflight(ctx, store, account, view, cfg); stop {
		return refused
	}
	out := imageEntryOldOutcome("", nil)
	call := &imageEntryCall{ctxDone: ctx.Done(), view: view, cfg: cfg, sentinel: errors.New("image entry decision")}
	ran := false
	resErr := account.WithReservation(ImageEntryMinScratchBytesV1, func() error {
		defer call.runRelease()
		ran = true
		out.Truth, out.Stage, _, out.Err = store.UpdateImageV1(account, call.plan)
		call.runRelease()
		out = projectImageEntryOutcome(out, call, store, ctx)
		return nil
	})
	if !ran {
		if mdbx.IsOperationReservationCapacity(resErr) {
			return imageEntryOldOutcome(selectedSideCapacity, resErr)
		}
		return imageEntryOldOutcome(selectedSideInvariant, resErr)
	}
	return out
}

func imageEntryOldOutcome(result string, err error) ImageEntryOutcomeV1 {
	return ImageEntryOutcomeV1{Result: result, CanonicalTruth: "OLD", Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite, Err: err}
}

func imageEntryInterfacePresent(v any) bool {
	if v == nil {
		return false
	}
	rv := reflect.ValueOf(v)
	return !slices.Contains([]reflect.Kind{reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice}, rv.Kind()) || !rv.IsNil()
}

func imageEntryPreflight(ctx context.Context, store *mdbx.Store, account *mdbx.OperationAccount, view ReplayHeaderCandidateView148V1, cfg *ImageEntryConfigV1) (ImageEntryOutcomeV1, bool) {
	if !allImageChecks(imageEntryInterfacePresent(ctx), store != nil, account != nil, imageEntryInterfacePresent(view), cfg != nil) {
		return imageEntryOldOutcome(selectedSideInvariant, errImageEntryInvalidArg), true
	}
	if err := ctx.Err(); err != nil {
		return imageEntryOldOutcome(imageEntryCanceledResult, err), true
	}
	if err := validateImageEntryLimits(cfg.Limits, false); err != nil {
		return imageEntryOldOutcome(selectedSideCapacity, err), true
	}
	if !account.IsLaneOperationV1() {
		return imageEntryOldOutcome(selectedSideInvariant, errImageEntryInvalidArg), true
	}
	return ImageEntryOutcomeV1{}, false
}

func validateImageEntryLimits(l ImageEntryLimitsV1, archiveRequired bool) error {
	maxI := uint64(math.MaxInt)
	if !allImageChecks(
		l.MaxEntries > 0, l.MaxEntries <= maxI, l.MaxLogicalBytes > 0, l.MaxLogicalBytes <= maxI,
		l.MaxChunkPayloadBytes > 0, l.MaxChunkPayloadBytes <= maxI, l.MaxScratchBytes >= ImageEntryMinScratchBytesV1, l.MaxScratchBytes <= mdbx.LaneMaxBytes,
		l.MaxAuthorityBytes > 0, l.MaxAuthorityBytes <= mdbx.MaxMetadataBytes, l.MaxAggregateBytes >= mdbx.MinReservationLimit, l.MaxAggregateBytes <= maxI,
		l.MaxArchiveHistoryBytes <= maxI, !archiveRequired || l.MaxArchiveHistoryBytes > 0,
	) {
		return errImageEntryInvalidLimits
	}
	return nil
}

func imageEntryValidProfile(p mdbx.StorageProfileV1) bool {
	return p == mdbx.StorageProfilePrunedV1 || p == mdbx.StorageProfileArchiveV1
}

func (c *imageEntryCall) canceled() bool {
	select {
	case <-c.ctxDone:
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

func (c *imageEntryCall) decide(decision ImageEntryDecisionV1, result string, err error) (mdbx.TreeImagePublicationV1, error) {
	c.decidedDecision, c.decidedResult, c.decidedErr = decision, result, err
	return mdbx.TreeImagePublicationV1{}, c.sentinel
}

func (c *imageEntryCall) isExactSentinel(err error) bool {
	return c.sentinel != nil && errors.Is(err, c.sentinel) && errors.Is(c.sentinel, err)
}

func (c *imageEntryCall) acquireProtect() error {
	current, release := c.view.ProtectV1(c.cfg.ExpectedViewVersion)
	if release == nil {
		return c.decideErr(selectedSideInvariant, errImageEntryNilRelease)
	}
	c.release = release
	if !current {
		c.runRelease()
		return c.decideErr(replayEntryStale, errImageEntryStaleView)
	}
	if c.canceled() {
		return c.decideErr(imageEntryCanceledResult, nil)
	}
	return nil
}

func (c *imageEntryCall) decideErr(result string, err error) error {
	_, sentinel := c.decide(ImageEntryDecisionNoneV1, result, err)
	return sentinel
}

func (c *imageEntryCall) plan(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
	envelope, present, err := reader.ReadTreeAuthorityV1()
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if c.canceled() {
		return c.decide(ImageEntryDecisionNoneV1, imageEntryCanceledResult, nil)
	}
	meta := mdbx.TreeSchemaV1DBIs()[0]
	rawID, idPresent, err := reader.Get(meta, []byte{3})
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if !idPresent || mdbx.ValidateTreeRow(meta, []byte{3}, rawID) != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideIntegrity, errImageEntryMissingDBID)
	}
	dbID := [32]byte(rawID)
	if !present {
		return c.planFirstInstall(dbID)
	}
	return c.planPresent(envelope, dbID)
}

func (c *imageEntryCall) planFirstInstall(dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	if c.cfg.OuterIntent == nil {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryMissingIntent)
	}
	intent := *c.cfg.OuterIntent
	if err := validateFirstInstallIntent(intent, c.cfg.ActiveProfile, c.cfg.HasOuterOwner, dbID); err != nil {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, err)
	}
	if err := validateImageEntryLimits(c.cfg.Limits, intent.Profile == mdbx.StorageProfileArchiveV1); err != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideCapacity, err)
	}
	if err := c.acquireProtect(); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return c.buildFirstInstallPub(intent, dbID)
}

func validateImageOuterOwner(replacement, hasOuterOwner bool) error {
	if replacement == hasOuterOwner {
		return nil
	}
	if hasOuterOwner {
		return errImageEntryOuterOwner
	}
	return errImageEntryMissingOuterOwner
}

func validateFirstInstallIntent(intent ImageSourceIntentV1, activeProfile mdbx.StorageProfileV1, hasOuterOwner bool, dbID [32]byte) error {
	if err := validateImageOuterOwner(intent.Replacement, hasOuterOwner); err != nil {
		return err
	}
	if !imageEntryValidProfile(activeProfile) {
		return errImageEntryProfile
	}
	if _, err := ImageBaseHeightV1(intent.Target.TipHeight); err != nil {
		return err
	}
	if err := intent.Validate(); err != nil {
		return err
	}
	if intent.DatabaseID != dbID {
		return errImageEntryDatabaseMismatch
	}
	return nil
}

func initialImageCheckpoint(intent ImageSourceIntentV1, dest ImageDestinationV1) ImageCheckpointV1 {
	cp := ImageCheckpointV1{Version: 1, Status: mdbx.TreeProgressPartialV1, OriginalSourceIntent: intent, Destination: dest}
	if intent.Profile == mdbx.StorageProfileArchiveV1 {
		q := uint64(0)
		cp.ArchiveBodyCount = &q
	}
	return cp
}

func (c *imageEntryCall) buildFirstInstallPub(intent ImageSourceIntentV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	cp := initialImageCheckpoint(intent, ImageDestinationV1{DatabaseID: dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4})
	tree := mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: c.cfg.ActiveProfile, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			Replay: &mdbx.ReplayV1{TargetProfile: intent.Profile, TargetGenerationID: 3, Target: intent.Target},
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceImageV1,
	}
	bindingBytes, err := (mdbx.RootBindingV1{
		DatabaseID: dbID, CommitmentVersion: 1, ChainID: intent.Context.ChainID, GenesisHash: intent.Context.GenesisHash,
		Endpoint: mdbx.TreeEndpointV1{Kind: mdbx.TreeEndpointPreGenesisV1}, RootDigest: sha3.Sum256([]byte(canonicalUTXOEmptyDomain)),
		Top: mdbx.TreeTopV1{Kind: mdbx.TreeTopEmptyV1}, Assurance: mdbx.TreeAssuranceV1{Kind: mdbx.TreeAssuranceFullHistoryV1},
	}).Encode()
	if err != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideInvariant, err)
	}
	return c.finishPlannedPub(tree, cp, !intent.Replacement, ImageEntryDecisionFirstInstallV1, imageEntryFirstInstallRecords, imageFirstInstallReplay(bindingBytes))
}

func (c *imageEntryCall) finishPlannedPub(tree mdbx.TreeAuthorityV1, cp ImageCheckpointV1, includeCarrier bool, decision ImageEntryDecisionV1, limit uint64, replay func(*mdbx.Reader, func(mdbx.TreeImageRecordV1) error) error) (mdbx.TreeImagePublicationV1, error) {
	authBytes, err := EncodeImageAuthorityEnvelopeV1(tree, cp, includeCarrier)
	if err != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideInvariant, err)
	}
	if uint64(len(authBytes)) > c.cfg.Limits.MaxAuthorityBytes {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideCapacity, errImageEntryAuthorityLimit)
	}
	c.planned, c.plannedCP = decision, &cp
	return mdbx.TreeImagePublicationV1{Tag: 1, Authority: authBytes, RecordLimit: limit, Replay: replay}, nil
}

func (c *imageEntryCall) planPresent(envelope mdbx.TreeAuthorityV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	switch envelope.Authority.Phase {
	case mdbx.StoragePhaseReplayV1:
		return c.planReplayRestart(envelope, dbID)
	case mdbx.StoragePhaseNoneV1:
		if envelope.Authority.Lifecycle != mdbx.StorageLifecycleRecoveryRequiredV1 {
			return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal)
		}
		return c.planRetry(envelope, dbID)
	case mdbx.StoragePhasePruneGCV1:
		return c.planPruneGC(envelope, dbID)
	default:
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal)
	}
}

func (c *imageEntryCall) planPruneGC(envelope mdbx.TreeAuthorityV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	if envelope.SourceIntent != nil {
		if _, err := decodePersistedImageCarrier(envelope.SourceIntent.Payload, dbID, envelope.Authority.PendingTargetProfile); err != nil {
			return c.decide(ImageEntryDecisionNoneV1, selectedSideIntegrity, err)
		}
		if result, outerErr := c.checkOuterIntent(envelope); outerErr != nil {
			return c.decide(ImageEntryDecisionNoneV1, result, outerErr)
		}
	}
	return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal)
}

func decodePersistedImageCarrier(payload []byte, dbID [32]byte, pending *mdbx.StorageProfileV1) (ImageSourceIntentV1, error) {
	carrier, err := DecodeImageSourceIntentV1(payload)
	if !allImageChecks(err == nil, !carrier.Replacement, carrier.DatabaseID == dbID, pending != nil && carrier.Profile == *pending) {
		return ImageSourceIntentV1{}, errImageEnvelopeInvalid
	}
	return carrier, nil
}

func (c *imageEntryCall) planReplayRestart(envelope mdbx.TreeAuthorityV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	if envelope.SourceKind == mdbx.TreeSourceGenesisReplayV1 {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal)
	}
	cp, err := DecodeImageCheckpointV1(envelope.Progress.Payload)
	if err != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideIntegrity, err)
	}
	if cp.Destination.DatabaseID != dbID {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideIntegrity, errImageEntryDatabaseMismatch)
	}
	if result, outerErr := c.checkReplayOuterIntent(envelope); outerErr != nil {
		return c.decide(ImageEntryDecisionNoneV1, result, outerErr)
	}
	if cp.Status != mdbx.TreeProgressPartialV1 {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal)
	}
	if err := validateImageOuterOwner(cp.OriginalSourceIntent.Replacement, c.cfg.HasOuterOwner); err != nil {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, err)
	}
	if err := validateImageEntryLimits(c.cfg.Limits, cp.OriginalSourceIntent.Profile == mdbx.StorageProfileArchiveV1); err != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideCapacity, err)
	}
	c.resumedCP = &cp
	return c.decide(ImageEntryDecisionRestartReuseV1, "", nil)
}

func (c *imageEntryCall) checkReplayOuterIntent(envelope mdbx.TreeAuthorityV1) (string, error) {
	cls, err := ClassifyImageSourceAuthorityV1(envelope, nil)
	if err != nil {
		if cls.Route != ImageSourceRouteMissingIntentV1 {
			return selectedSideIntegrity, err
		}
		if c.cfg.OuterIntent == nil {
			return replayEntryRecovery, err
		}
	}
	return c.checkOuterIntent(envelope)
}

func (c *imageEntryCall) planRetry(envelope mdbx.TreeAuthorityV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	if envelope.SourceIntent == nil {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryMissingCarrier)
	}
	carrier, err := decodePersistedImageCarrier(envelope.SourceIntent.Payload, dbID, envelope.Authority.PendingTargetProfile)
	if err != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideIntegrity, err)
	}
	if result, outerErr := c.checkOuterIntent(envelope); outerErr != nil {
		return c.decide(ImageEntryDecisionNoneV1, result, outerErr)
	}
	if err := validateImageOuterOwner(carrier.Replacement, c.cfg.HasOuterOwner); err != nil {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, err)
	}
	if err := validateImageEntryLimits(c.cfg.Limits, carrier.Profile == mdbx.StorageProfileArchiveV1); err != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideCapacity, err)
	}
	if err := c.acquireProtect(); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if envelope.Authority.NextGenerationID > math.MaxUint64-2 {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideInvariant, errImageEntrySeqExhausted)
	}
	return c.buildRetryPub(envelope, carrier, dbID)
}

func (c *imageEntryCall) checkOuterIntent(envelope mdbx.TreeAuthorityV1) (string, error) {
	if c.cfg.OuterIntent == nil {
		return "", nil
	}
	if _, err := ImageBaseHeightV1(c.cfg.OuterIntent.Target.TipHeight); err != nil {
		return replayEntryRecovery, err
	}
	if _, err := ClassifyImageSourceAuthorityV1(envelope, c.cfg.OuterIntent); err != nil {
		return selectedSideIntegrity, err
	}
	return "", nil
}

func (c *imageEntryCall) buildRetryPub(envelope mdbx.TreeAuthorityV1, intent ImageSourceIntentV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	g := envelope.Authority.NextGenerationID
	cp := initialImageCheckpoint(intent, ImageDestinationV1{
		DatabaseID: dbID, ActiveCurrentID: envelope.Authority.ActiveGenerationID, ActiveLagID: envelope.LagGenerationID,
		TargetCurrentID: g, TargetLagID: g + 1,
	})
	next := envelope
	next.Authority.Phase, next.Authority.Lifecycle, next.Authority.PendingTargetProfile = mdbx.StoragePhaseReplayV1, mdbx.StorageLifecycleRecoveryRequiredV1, nil
	next.Authority.NextGenerationID = g + 2
	next.Authority.Replay = &mdbx.ReplayV1{TargetProfile: intent.Profile, TargetGenerationID: g, Target: intent.Target}
	next.TargetLagGenerationID, next.SourceKind = g+1, mdbx.TreeSourceImageV1
	return c.finishPlannedPub(next, cp, true, ImageEntryDecisionRetryV1, imageEntryRetryRecords, imageRetryReplay(g))
}

func imagePairRecord(meta mdbx.DBI, tag byte, cur, lag uint64, literal []byte) mdbx.TreeImageRecordV1 {
	return mdbx.TreeImageRecordV1{Kind: 1, Rows: [4]mdbx.Mutation{
		{DBI: meta, Key: binary.BigEndian.AppendUint64([]byte{tag}, cur), AfterKind: mdbx.AfterLiteral, Literal: literal},
		{DBI: meta, Key: binary.BigEndian.AppendUint64([]byte{tag}, lag), AfterKind: mdbx.AfterLiteral, Literal: literal},
	}}
}

func imageFirstInstallReplay(bindingBytes []byte) func(*mdbx.Reader, func(mdbx.TreeImageRecordV1) error) error {
	meta, zero16 := mdbx.TreeSchemaV1DBIs()[0], [16]byte{}
	records := [6]mdbx.TreeImageRecordV1{
		{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: meta, Key: []byte{0x00}}},
		{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: meta, Key: []byte{0x01}}},
		{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: meta, Key: []byte{0x03}}},
		imagePairRecord(meta, 0x10, 1, 2, zero16[:]),
		imagePairRecord(meta, 0x10, 3, 4, zero16[:]),
		imagePairRecord(meta, 0x11, 1, 2, bindingBytes),
	}
	return func(_ *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
		for _, rec := range records {
			if err := yield(rec); err != nil {
				return err
			}
		}
		return nil
	}
}

func imageRetryReplay(g uint64) func(*mdbx.Reader, func(mdbx.TreeImageRecordV1) error) error {
	meta, zero16 := mdbx.TreeSchemaV1DBIs()[0], [16]byte{}
	rec := imagePairRecord(meta, 0x10, g, g+1, zero16[:])
	return func(_ *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error { return yield(rec) }
}

func projectImageEntryOutcome(out ImageEntryOutcomeV1, call *imageEntryCall, store *mdbx.Store, ctx context.Context) ImageEntryOutcomeV1 {
	switch {
	case out.Stage == mdbx.UpdateStageCommitMayHaveCrossed:
		return projectImageEntryCrossed(out, call, store)
	case out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && call.isExactSentinel(out.Err):
		return projectImageEntrySentinel(out, call, ctx)
	}
	out.CanonicalTruth = "OLD"
	if out.Stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit {
		out.Result = replayEntryPrecommit(imageEntryErrorCauses(out.Err, call))
		return out
	}
	out.Result = imageEntryErrorCauses(out.Err, call)
	return out
}

func projectImageEntryCrossed(out ImageEntryOutcomeV1, call *imageEntryCall, store *mdbx.Store) ImageEntryOutcomeV1 {
	crossed := archiveSelectedSideCrossed(selectedSideOutcome{Truth: out.Truth, Stage: out.Stage, Err: out.Err})
	out.Result, out.CanonicalTruth = crossed.Result, crossed.CanonicalTruth
	if out.Truth != mdbx.CommitTruthNew {
		return out
	}
	out.Decision, out.Checkpoint = call.planned, call.plannedCP
	if out.Err != nil {
		return out
	}
	sess, err := newImagePrefixSessionV1(out.Truth, out.Err, store, *call.plannedCP)
	if err != nil {
		out.Session = nil
		out.Result, out.Err = selectedSideInvariant, err
		return out
	}
	out.Session = sess
	return out
}

func projectImageEntrySentinel(out ImageEntryOutcomeV1, call *imageEntryCall, ctx context.Context) ImageEntryOutcomeV1 {
	out.CanonicalTruth = "OLD"
	out.Decision, out.Result, out.Err = call.decidedDecision, call.decidedResult, call.decidedErr
	if call.decidedDecision == ImageEntryDecisionRestartReuseV1 {
		out.Checkpoint = call.resumedCP
	}
	if call.decidedResult == imageEntryCanceledResult {
		out.Err = ctx.Err()
	}
	return out
}

func imageEntryErrorCauses(err error, call *imageEntryCall) string {
	result := ""
	for _, part := range genesisMDBXCauses(err) {
		next := imageEntryErrorPart(part, call)
		if next == selectedSideIntegrity || next == selectedSideInvariant {
			return next
		}
		if result == "" {
			result = next
		}
	}
	return result
}

func imageEntryErrorPart(part error, call *imageEntryCall) string {
	if call.isExactSentinel(part) {
		return call.decidedResult
	}
	if mdbx.IsOperationReservationCapacity(part) {
		return selectedSideCapacity
	}
	var ee *mdbx.EngineError
	if errors.As(part, &ee) && reflect.TypeOf(part) == reflect.TypeOf(ee) && ee != nil {
		return imageEntryEngineResult(ee, call)
	}
	return selectedSideInvariant
}

func imageEntryEngineResult(ee *mdbx.EngineError, call *imageEntryCall) string {
	switch ee.Class {
	case mdbx.EngineIntegrity:
		return selectedSideIntegrity
	case mdbx.EngineCapacity:
		return selectedSideCapacity
	case mdbx.EngineStateMismatch:
		if call.planned != ImageEntryDecisionNoneV1 && ee.Diagnostic == replayTreeSnapshotMismatch {
			return replayEntryStale
		}
		return selectedSideInvariant
	case mdbx.EngineConcurrency, mdbx.EngineTransaction, mdbx.EngineIO:
		return "LOCAL_RESOURCE_UNAVAILABLE(" + selectedSideResource(ee.Class) + ")"
	default:
		return selectedSideInvariant
	}
}
