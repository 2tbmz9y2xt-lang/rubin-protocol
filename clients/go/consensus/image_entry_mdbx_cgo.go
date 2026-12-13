//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"slices"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	imageEntryCallerHoldBytes     uint64 = 2*mdbx.MaxMetadataBytes + 262_144
	imageEntryCanceledResult      string = "LOCAL_CANCELLED" //nolint:misspell // LOCAL_CANCELLED is the normative specification token spelling
	imageEntryFirstInstallRecords uint64 = 6
	imageEntryRetryRecords        uint64 = 1
)

// Compile-time check that caller scratch leaves headroom for native UpdateImageV1 Tag 1 holds inside LaneMaxBytes.
const _ = mdbx.LaneMaxBytes - (imageEntryCallerHoldBytes + 3*mdbx.MaxMetadataBytes + 5280)

var (
	errImageEntryInvalidArg        = errors.New("invalid IMAGE entry argument")
	errImageEntryInvalidLimits     = errors.New("invalid IMAGE entry local limits")
	errImageEntryMissingDBID       = errors.New("missing or invalid tree database identity row")
	errImageEntryMissingIntent     = errors.New("missing explicit IMAGE source intent")
	errImageEntryMissingCarrier    = errors.New("missing retained IMAGE source intent carrier")
	errImageEntryOuterOwner        = errors.New("first-install IMAGE refused with existing outer owner")
	errImageEntryMissingOuterOwner = errors.New("replacement IMAGE refused without outer owner")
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

// ImageEntryLimitsV1 holds the client-local authority envelope publication ceiling (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
// MaxAuthorityBytes must lie in 1..MaxMetadataBytes; 0 or values above MaxMetadataBytes refuse in preflight with LOCAL_RESOURCE_UNAVAILABLE(storage_capacity), and an encoded authority exceeding MaxAuthorityBytes refuses before publication rather than capping temporary scratch allocation.
type ImageEntryLimitsV1 struct{ MaxAuthorityBytes uint64 }

// ImageEntryConfigV1 configures one dormant Tag 1 IMAGE ENTRY attempt on a format-3 Store (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
// OuterIntent supplies the optional frozen explicit IMAGE intent (required on first-install and replacement restart; nil proceeds from the persisted retained intent on non-replacement restart and retry).
// HasOuterOwner states whether an outer owner exists: false for non-replacement first-install, restart, and retry, and true for replacement first-install and restart.
// ExpectedViewVersion is the caller's expected header-view version passed to the single ReplayHeaderCandidateView148V1.ProtectV1 call on first-install and retry; ImageEntryDecisionRestartReuseV1 calls no header-view method.
// Limits holds MaxAuthorityBytes, the sole client-local ceiling validated by EnterImageMDBX.
type ImageEntryConfigV1 struct {
	OuterIntent         *ImageSourceIntentV1
	HasOuterOwner       bool
	ExpectedViewVersion uint64
	Limits              ImageEntryLimitsV1
}

// ImageEntryOutcomeV1 reports the logical IMAGE ENTRY result alongside the Store.UpdateImageV1 commit-truth fields (RUBIN_MEMPOOL_POLICY.md Sections 6.4.1.8 and 6.4.1.9).
// CanonicalTruth is "NEW" on proved CommitTruthNew at UpdateStageCommitMayHaveCrossed, "UNKNOWN" on CommitTruthUnknown at UpdateStageCommitMayHaveCrossed, and "OLD" on restart reuse, definite refusals, or any UpdateStagePrewrite refusal.
// ImageEntryDecisionRestartReuseV1 returns CanonicalTruth "OLD", an empty Result, nil Err, nil Session, and the persisted Checkpoint.
// Session is a fresh opaque ImagePrefixSessionV1 bound to the live Store strictly on clean CommitTruthNew with UpdateStageCommitMayHaveCrossed and nil Err; it is nil on restart reuse, crossed terminal-closed NEW, OLD, or UNKNOWN.
type ImageEntryOutcomeV1 struct {
	Decision               ImageEntryDecisionV1
	Result, CanonicalTruth string
	Truth                  mdbx.CommitTruth
	Stage                  mdbx.UpdateStage
	Err                    error
	Checkpoint             *ImageCheckpointV1
	Session                *ImagePrefixSessionV1
}

type imageEntryCall struct {
	ctxDone                  <-chan struct{}
	view                     ReplayHeaderCandidateView148V1
	cfg                      ImageEntryConfigV1
	sentinel, decidedErr     error
	release                  func()
	decidedResult            string
	decidedDecision, planned ImageEntryDecisionV1
	resumedCP, plannedCP     *ImageCheckpointV1
}

// EnterImageMDBX runs one atomic Store.UpdateImageV1 Tag 1 first-install or post-drain retry transaction (reading ORIGINAL OLD inside the planner), reporting the crossed commit's CanonicalTruth as described on ImageEntryOutcomeV1, or leaves persisted Store state unchanged with CanonicalTruth "OLD" on a definite refusal or restart reuse; entering Store.UpdateImageV1's native update gate can still end active serving eligibility even on an OLD outcome (including operation contention) (RUBIN_MEMPOOL_POLICY.md Sections 6.4.1.8 and 6.4.1.9).
// Inputs in cfg are optional OuterIntent (nil proceeds from the persisted retained intent on non-replacement restart and retry), HasOuterOwner, ExpectedViewVersion passed to the single ReplayHeaderCandidateView148V1.ProtectV1 call, and Limits.MaxAuthorityBytes.
// Preflight rejects nil ctx/store/view/cfg or non-LaneOperation account with TERMINAL_LOCAL_INVARIANT(evidence), Limits.MaxAuthorityBytes outside 1..MaxMetadataBytes with LOCAL_RESOURCE_UNAVAILABLE(storage_capacity), and pre-canceled ctx with local cancellation; a typed-nil view follows its actual method behavior.
// Restart on matching REPLAY/RECOVERY_REQUIRED/IMAGE/PARTIAL reuses persisted generation IDs with zero writes or header-view calls and returns CanonicalTruth "OLD", an empty Result, nil Err, nil Session, and the persisted Checkpoint.
// Fresh opaque ImagePrefixSessionV1 bound to the live Store is returned strictly on clean CommitTruthNew with UpdateStageCommitMayHaveCrossed and nil Err; crossed CommitTruthNew with non-nil Err (Store closed) preserves CanonicalTruth "NEW" without rollback and withholds Session, and crossed CommitTruthUnknown withholds acknowledgement and Session.
// Damage to the opened database identity, persisted authority, checkpoint, carrier, retry active counters or bindings, occupied retry target bindings, and a conflicting outer intent on a replacement checkpoint with HasOuterOwner true refuse with TERMINAL_STORE_INTEGRITY(canonical). Missing, invalid, or mismatched first-install intent, HasOuterOwner mismatch, non-PARTIAL progress, absent replacement outer intent, other unequal outer intents, and ineligible Store phases refuse with LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact).
// Definite OLD and UpdateStagePrewrite refusals (including retained CommitTruthNew or CommitTruthUnknown on a terminal-closed Store) return CanonicalTruth "OLD", nil Session, and unchanged preimage, roles, counters, and intent, preserving raw Truth, Stage, and Err except that clean planner refusals reported through the internal decision sentinel replace the sentinel with the classified refusal error (or ctx.Err() on local cancellation).
// Non-planner errors take ProjectReplayWholeTargetConversionMDBX(Truth, Stage, Err).Result, except at CommitTruthOld/UpdateStagePrewrite where a direct operation reservation capacity cause or this call's planner decision joined with an abort failure refuses with ImageEntryDecisionNoneV1 and nil Checkpoint, walking direct causes in order (counting direct reservation capacity as LOCAL_RESOURCE_UNAVAILABLE(storage_capacity) and skipping an empty restart result) with integrity or invariant precedence over the first classified cause.
func EnterImageMDBX(ctx context.Context, store *mdbx.Store, account *mdbx.OperationAccount, view ReplayHeaderCandidateView148V1, cfg *ImageEntryConfigV1) ImageEntryOutcomeV1 {
	cfgCopy, refused, stop := imageEntryPreflight(ctx, store, account, view, cfg)
	if stop {
		return refused
	}
	out := imageEntryOldOutcome("", nil)
	call := &imageEntryCall{ctxDone: ctx.Done(), view: view, cfg: cfgCopy, sentinel: errors.New("image entry decision")}
	ran := false
	resErr := account.WithReservation(imageEntryCallerHoldBytes, func() error {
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

func (c *imageEntryCall) decide(decision ImageEntryDecisionV1, result string, err error) (mdbx.TreeImagePublicationV1, error) {
	c.decidedDecision, c.decidedResult, c.decidedErr = decision, result, err
	return mdbx.TreeImagePublicationV1{}, c.sentinel
}

func (c *imageEntryCall) decideErr(result string, err error) error {
	_, sentinel := c.decide(ImageEntryDecisionNoneV1, result, err)
	return sentinel
}

func (c *imageEntryCall) isExactSentinel(err error) bool {
	return c.sentinel != nil && errors.Is(err, c.sentinel) && errors.Is(c.sentinel, err)
}

func (c *imageEntryCall) hasDirectPrewriteCause(causes []error) bool {
	return slices.ContainsFunc(causes, func(part error) bool {
		return c.isExactSentinel(part) || mdbx.IsOperationReservationCapacity(part)
	})
}

func imageEntryPrewriteCauses(causes []error, call *replayEntryCall) string {
	result := ""
	for _, part := range causes {
		next := selectedSideCapacity
		if !mdbx.IsOperationReservationCapacity(part) {
			next = replayEntryPart(part, call)
		}
		if next == selectedSideIntegrity || next == selectedSideInvariant {
			return next
		}
		if result == "" {
			result = next
		}
	}
	return result
}

func imageEntryPreflight(ctx context.Context, store *mdbx.Store, account *mdbx.OperationAccount, view ReplayHeaderCandidateView148V1, cfg *ImageEntryConfigV1) (ImageEntryConfigV1, ImageEntryOutcomeV1, bool) {
	if !allImageChecks(ctx != nil, store != nil, view != nil, cfg != nil, account.IsLaneOperationV1()) {
		return ImageEntryConfigV1{}, imageEntryOldOutcome(selectedSideInvariant, errImageEntryInvalidArg), true
	}
	cfgCopy := *cfg
	if cfgCopy.OuterIntent != nil {
		intentCopy := *cfgCopy.OuterIntent
		cfgCopy.OuterIntent = &intentCopy
	}
	if cfgCopy.Limits.MaxAuthorityBytes == 0 || cfgCopy.Limits.MaxAuthorityBytes > mdbx.MaxMetadataBytes {
		return ImageEntryConfigV1{}, imageEntryOldOutcome(selectedSideCapacity, errImageEntryInvalidLimits), true
	}
	if err := ctx.Err(); err != nil {
		return ImageEntryConfigV1{}, imageEntryOldOutcome(imageEntryCanceledResult, err), true
	}
	return cfgCopy, ImageEntryOutcomeV1{}, false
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

func (c *imageEntryCall) plan(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
	envelope, present, err := reader.ReadTreeAuthorityV1()
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if c.canceled() {
		return c.decide(ImageEntryDecisionNoneV1, imageEntryCanceledResult, nil)
	}
	meta := mdbx.TreeSchemaV1DBIs()[0]
	rawID, _, err := reader.Get(meta, []byte{3})
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if mdbx.ValidateTreeRow(meta, []byte{3}, rawID) != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideIntegrity, errImageEntryMissingDBID)
	}
	dbID := [32]byte(rawID)
	matches, err := reader.MatchesTreeDatabaseIDV1(dbID)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if !matches {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideIntegrity, errImageEntryDatabaseMismatch)
	}
	if !present {
		return c.planFirstInstall(dbID)
	}
	return c.planPresent(reader, envelope, dbID)
}

func (c *imageEntryCall) planFirstInstall(dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	if c.cfg.OuterIntent == nil {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryMissingIntent)
	}
	intent := *c.cfg.OuterIntent
	if err := validateFirstInstallIntent(intent, c.cfg.HasOuterOwner, dbID); err != nil {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, err)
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

func validateFirstInstallIntent(intent ImageSourceIntentV1, hasOuterOwner bool, dbID [32]byte) error {
	if err := validateImageOuterOwner(intent.Replacement, hasOuterOwner); err != nil {
		return err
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
			Version: 1, ActiveProfile: intent.Profile, ActiveGenerationID: 1, NextGenerationID: 5,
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

func (c *imageEntryCall) planPresent(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	switch envelope.Authority.Phase {
	case mdbx.StoragePhaseReplayV1:
		return c.planReplayRestart(envelope, dbID)
	case mdbx.StoragePhaseNoneV1:
		if envelope.Authority.Lifecycle != mdbx.StorageLifecycleRecoveryRequiredV1 {
			return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal)
		}
		return c.planRetry(reader, envelope, dbID)
	case mdbx.StoragePhasePruneGCV1:
		return c.planPruneGC(envelope, dbID)
	default:
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal)
	}
}

func (c *imageEntryCall) planPruneGC(envelope mdbx.TreeAuthorityV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	if envelope.SourceIntent != nil {
		if _, err := persistedImageCarrier(envelope, dbID); err != nil {
			return c.decide(ImageEntryDecisionNoneV1, selectedSideIntegrity, err)
		}
	}
	return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal)
}

func persistedImageCarrier(envelope mdbx.TreeAuthorityV1, dbID [32]byte) (ImageSourceIntentV1, error) {
	cls, err := ClassifyImageSourceAuthorityV1(envelope, nil)
	if err != nil || cls.Route == ImageSourceRouteInvalidAuthorityV1 || cls.Intent == nil {
		return ImageSourceIntentV1{}, errImageEnvelopeInvalid
	}
	if cls.Intent.DatabaseID != dbID {
		return ImageSourceIntentV1{}, errImageEntryDatabaseMismatch
	}
	return *cls.Intent, nil
}

func imageOuterIntentMismatch(outer *ImageSourceIntentV1, persisted ImageSourceIntentV1) bool {
	return outer != nil && *outer != persisted
}

func (c *imageEntryCall) validateReplayIntegrity(envelope mdbx.TreeAuthorityV1, dbID [32]byte) (ImageCheckpointV1, error) {
	cp, err := DecodeImageCheckpointV1(envelope.Progress.Payload)
	if err != nil {
		return ImageCheckpointV1{}, err
	}
	if cls, clsErr := ClassifyImageSourceAuthorityV1(envelope, nil); cls.Route == ImageSourceRouteInvalidAuthorityV1 {
		return ImageCheckpointV1{}, clsErr
	}
	if !allImageChecks(cp.Destination.DatabaseID == dbID, cp.OriginalSourceIntent.DatabaseID == dbID) {
		return ImageCheckpointV1{}, errImageEntryDatabaseMismatch
	}
	if allImageChecks(cp.OriginalSourceIntent.Replacement, c.cfg.HasOuterOwner, imageOuterIntentMismatch(c.cfg.OuterIntent, cp.OriginalSourceIntent)) {
		return ImageCheckpointV1{}, errImageEnvelopeInvalid
	}
	return cp, nil
}

func (c *imageEntryCall) validateReplayAdmission(cp ImageCheckpointV1) error {
	if cp.Status != mdbx.TreeProgressPartialV1 {
		return errImageEntryPhaseIllegal
	}
	if allImageChecks(cp.OriginalSourceIntent.Replacement, c.cfg.OuterIntent == nil) {
		return errImageIntentInvalid
	}
	if err := validateImageOuterOwner(cp.OriginalSourceIntent.Replacement, c.cfg.HasOuterOwner); err != nil {
		return err
	}
	if imageOuterIntentMismatch(c.cfg.OuterIntent, cp.OriginalSourceIntent) {
		return errImageEnvelopeInvalid
	}
	return nil
}

func (c *imageEntryCall) planReplayRestart(envelope mdbx.TreeAuthorityV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	if envelope.SourceKind == mdbx.TreeSourceGenesisReplayV1 {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal)
	}
	cp, err := c.validateReplayIntegrity(envelope, dbID)
	if err != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideIntegrity, err)
	}
	if err := c.validateReplayAdmission(cp); err != nil {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, err)
	}
	c.resumedCP = &cp
	return c.decide(ImageEntryDecisionRestartReuseV1, "", nil)
}

// checkRetryRows checks the retained pair before probing available target IDs.
func (c *imageEntryCall) checkRetryRows(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1, carrier *ImageSourceIntentV1) error {
	for _, id := range [...]uint64{envelope.Authority.ActiveGenerationID, envelope.LagGenerationID} {
		if err := c.checkRetryRole(reader, id, carrier); err != nil {
			return err
		}
	}
	g := envelope.Authority.NextGenerationID
	if g > math.MaxUint64-2 {
		return nil
	}
	for _, id := range [...]uint64{g, g + 1} {
		_, present, err := reader.Get(mdbx.TreeSchemaV1DBIs()[0], binary.BigEndian.AppendUint64([]byte{0x11}, id))
		if err != nil {
			return err
		}
		if present {
			return c.decideErr(selectedSideIntegrity, errImageEnvelopeInvalid)
		}
	}
	return nil
}

// checkRetryRole stops on invalid counters before reading the binding. Only Reader errors consume the Store on clean abort.
func (c *imageEntryCall) checkRetryRole(reader *mdbx.Reader, id uint64, carrier *ImageSourceIntentV1) error {
	meta := mdbx.TreeSchemaV1DBIs()[0]
	raw, _, err := reader.Get(meta, binary.BigEndian.AppendUint64([]byte{0x10}, id))
	if err != nil {
		return err
	}
	size, count, err := mdbx.DecodeLogicalCounterValue(raw)
	counters := logicalStateCounters{bytes: size, entries: count}
	if err != nil || !validLogicalStateCounterEnvelope(counters, 1<<32) {
		return c.decideErr(selectedSideIntegrity, errImageEnvelopeInvalid)
	}
	raw, _, err = reader.Get(meta, binary.BigEndian.AppendUint64([]byte{0x11}, id))
	if err != nil {
		return err
	}
	root, err := mdbx.DecodeRootBindingV1(raw)
	if err != nil {
		return c.decideErr(selectedSideIntegrity, err)
	}
	if !validImageRetryBinding(root, counters, carrier) {
		return c.decideErr(selectedSideIntegrity, errImageEnvelopeInvalid)
	}
	return nil
}

// validImageRetryBinding checks the decoded endpoint and top against the verified carrier and role counters.
func validImageRetryBinding(root mdbx.RootBindingV1, counters logicalStateCounters, carrier *ImageSourceIntentV1) bool {
	if !allImageChecks(root.DatabaseID == carrier.DatabaseID, root.ChainID == carrier.Context.ChainID, root.GenesisHash == carrier.Context.GenesisHash) {
		return false
	}
	if root.Endpoint.Kind == mdbx.TreeEndpointPreGenesisV1 {
		return counters == (logicalStateCounters{}) && root.Assurance.Kind == mdbx.TreeAssuranceFullHistoryV1
	}
	if !validLogicalStateCounterEnvelope(counters, root.Endpoint.Height+1) {
		return false
	}
	switch counters.entries {
	case 0:
		return root.Top.Kind == mdbx.TreeTopEmptyV1 && root.RootDigest == canonicalUTXORoot(nil)
	case 1:
		return root.Top.Kind == mdbx.TreeTopLeafV1
	default:
		return root.Top.Kind == mdbx.TreeTopBranchV1
	}
}

// planRetry verifies persisted metadata before admitting caller input or acquiring the guard.
func (c *imageEntryCall) planRetry(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	if envelope.SourceIntent == nil {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryMissingCarrier)
	}
	carrier, err := persistedImageCarrier(envelope, dbID)
	if err != nil {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideIntegrity, err)
	}
	if err := c.checkRetryRows(reader, envelope, &carrier); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if err := validateImageOuterOwner(carrier.Replacement, c.cfg.HasOuterOwner); err != nil {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, err)
	}
	if imageOuterIntentMismatch(c.cfg.OuterIntent, carrier) {
		return c.decide(ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEnvelopeInvalid)
	}
	if err := c.acquireProtect(); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if envelope.Authority.NextGenerationID > math.MaxUint64-2 {
		return c.decide(ImageEntryDecisionNoneV1, selectedSideInvariant, errImageEntrySeqExhausted)
	}
	return c.buildRetryPub(envelope, carrier, dbID)
}

func (c *imageEntryCall) buildRetryPub(envelope mdbx.TreeAuthorityV1, intent ImageSourceIntentV1, dbID [32]byte) (mdbx.TreeImagePublicationV1, error) {
	g := envelope.Authority.NextGenerationID
	cp := initialImageCheckpoint(intent, ImageDestinationV1{DatabaseID: dbID, ActiveCurrentID: envelope.Authority.ActiveGenerationID, ActiveLagID: envelope.LagGenerationID, TargetCurrentID: g, TargetLagID: g + 1})
	next := envelope
	next.Authority.Phase, next.Authority.Lifecycle, next.Authority.PendingTargetProfile = mdbx.StoragePhaseReplayV1, mdbx.StorageLifecycleRecoveryRequiredV1, nil
	next.Authority.NextGenerationID, next.TargetLagGenerationID, next.SourceKind = g+2, g+1, mdbx.TreeSourceImageV1
	next.Authority.Replay = &mdbx.ReplayV1{TargetProfile: intent.Profile, TargetGenerationID: g, Target: intent.Target}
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
		imagePairRecord(meta, 0x10, 1, 2, zero16[:]), imagePairRecord(meta, 0x10, 3, 4, zero16[:]), imagePairRecord(meta, 0x11, 1, 2, bindingBytes),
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
	if out.Stage == mdbx.UpdateStageCommitMayHaveCrossed {
		return projectImageEntryCrossed(out, call, store)
	}
	out.CanonicalTruth = "OLD"
	if out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite {
		if call.isExactSentinel(out.Err) {
			return projectImageEntrySentinel(out, call, ctx)
		}
		if causes := genesisMDBXCauses(out.Err); call.hasDirectPrewriteCause(causes) {
			out.Result = imageEntryPrewriteCauses(causes, &replayEntryCall{sentinel: call.sentinel, result: call.decidedResult, planned: replayTreeSnapshotOnly(out.Err)})
			return out
		}
	}
	out.Result = ProjectReplayWholeTargetConversionMDBX(out.Truth, out.Stage, out.Err).Result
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
		out.Session, out.Result, out.Err = nil, selectedSideInvariant, err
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
