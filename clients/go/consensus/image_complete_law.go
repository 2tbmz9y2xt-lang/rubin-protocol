//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"crypto/sha3"
	"fmt"
	"math/big"
	"reflect"
	"slices"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type (
	// ImageCompleteFailureKindV1 classifies the first refusal of DeriveImageCompleteV1 (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageCompleteFailureKindV1 uint8
	// ImageCompleteSourceV1 identifies the input or derived artifact owning the first failure of DeriveImageCompleteV1.
	ImageCompleteSourceV1 uint8
	// ImageCompleteFieldV1 identifies the field or derivation step where DeriveImageCompleteV1 stopped.
	ImageCompleteFieldV1 uint8
	// ImageCompleteErrorV1 records the first offending kind, source, field, role, and underlying Cause returned by DeriveImageCompleteV1.
	ImageCompleteErrorV1 struct {
		Kind   ImageCompleteFailureKindV1
		Source ImageCompleteSourceV1
		Field  ImageCompleteFieldV1
		Role   ImageSeedRoleV1
		Cause  error
	}
	// ImageCompleteExpectedOriginalV1 carries the independently authenticated original intent, destination generations, and checked base cumulative work.
	ImageCompleteExpectedOriginalV1 struct {
		Intent      ImageSourceIntentV1
		Destination ImageDestinationV1
		BaseWork    [40]byte
	}
	// ImageCompleteTerminalSummaryV1 carries the bounded terminal entry summary, reconstructed root, top node, and after-base supply.
	ImageCompleteTerminalSummaryV1 struct {
		EntryCount, LogicalBytes uint64
		LastKey                  *[36]byte
		Frontier                 ImageFrontierStateV1
		UTXORoot                 [32]byte
		Top                      mdbx.TreeTopV1
		AfterBaseSupply          *big.Int
	}
	// ImageCompleteInputV1 binds the borrowed PARTIAL authority, optional outer intent, expected original facts, terminal summary, and walk request and outcome.
	ImageCompleteInputV1 struct {
		StoredAuthority  mdbx.TreeAuthorityV1
		OuterIntent      *ImageSourceIntentV1
		ExpectedOriginal ImageCompleteExpectedOriginalV1
		TerminalSummary  ImageCompleteTerminalSummaryV1
		WalkRequest      ImageSeedWalkConfigV1
		WalkOutcome      ImageSeedWalkOutcomeV1
	}
	// ImageCompleteDerivedV1 holds owned canonical bytes for the COMPLETE authority, original evidence frame, EvidenceID, paired root bindings, and target generation IDs.
	ImageCompleteDerivedV1 struct {
		Authority, Evidence                []byte
		EvidenceID                         [32]byte
		CurrentRootBinding, LagRootBinding []byte
		OriginalCurrentID, OriginalLagID   uint64
	}
	imageCompleteCheck struct {
		ok    bool
		field ImageCompleteFieldV1
	}
)

const (
	ImageCompleteFailureInvalidStoredV1 ImageCompleteFailureKindV1 = iota + 1
	ImageCompleteFailureMissingQualificationV1
	ImageCompleteFailureAlreadyCompleteV1
	ImageCompleteFailureUnfinishedEntryV1
	ImageCompleteFailureUnfinishedHistoryV1
	ImageCompleteFailureInvalidExpectedV1
	ImageCompleteFailureContradictionV1
	ImageCompleteFailureCodecLimitV1
)

const (
	ImageCompleteSourceStoredEnvelopeV1 ImageCompleteSourceV1 = iota + 1
	ImageCompleteSourceStoredCheckpointV1
	ImageCompleteSourceOuterIntentV1
	ImageCompleteSourceExpectedFactsV1
	ImageCompleteSourceTerminalSummaryV1
	ImageCompleteSourceWalkRequestV1
	ImageCompleteSourceWalkOutcomeV1
	ImageCompleteSourceRoleVerdictV1
	ImageCompleteSourceDerivedCompleteV1
	ImageCompleteSourceDerivedEvidenceV1
	ImageCompleteSourceDerivedBindingV1
)

const (
	ImageCompleteFieldEnvelopeBytesV1 ImageCompleteFieldV1 = iota + 1
	ImageCompleteFieldPhaseLifecycleV1
	ImageCompleteFieldReplayCursorV1
	ImageCompleteFieldCarrierV1
	ImageCompleteFieldCheckpointV1
	ImageCompleteFieldProgressStatusV1
	ImageCompleteFieldTerminalV1
	ImageCompleteFieldOuterIntentV1
	ImageCompleteFieldExpectedIntentV1
	ImageCompleteFieldDestinationPairV1
	ImageCompleteFieldBaseWorkV1
	ImageCompleteFieldDatabaseIDV1
	ImageCompleteFieldReplacementModeV1
	ImageCompleteFieldProfileV1
	ImageCompleteFieldGenesisHashV1
	ImageCompleteFieldChainIDV1
	ImageCompleteFieldLawPinDigestV1
	ImageCompleteFieldReleasePinDigestV1
	ImageCompleteFieldPinHeightV1
	ImageCompleteFieldPinBlockHashV1
	ImageCompleteFieldMinChainWorkV1
	ImageCompleteFieldBaseHeightV1
	ImageCompleteFieldBaseBlockHashV1
	ImageCompleteFieldBaseUTXORootV1
	ImageCompleteFieldTargetHeightV1
	ImageCompleteFieldTargetHashV1
	ImageCompleteFieldTargetWorkV1
	ImageCompleteFieldEntryCountV1
	ImageCompleteFieldLogicalBytesV1
	ImageCompleteFieldLastKeyV1
	ImageCompleteFieldFrontierV1
	ImageCompleteFieldExpectedRootV1
	ImageCompleteFieldExpectedTopV1
	ImageCompleteFieldAfterBaseSupplyV1
	ImageCompleteFieldArchiveBodyCountV1
	ImageCompleteFieldWalkCurrentGenerationV1
	ImageCompleteFieldWalkLagGenerationV1
	ImageCompleteFieldWalkExpectedRootV1
	ImageCompleteFieldWalkExpectedCountV1
	ImageCompleteFieldWalkExpectedBytesV1
	ImageCompleteFieldWalkAcceptedV1
	ImageCompleteFieldWalkOriginV1
	ImageCompleteFieldWalkRoleV1
	ImageCompleteFieldWalkStreamV1
	ImageCompleteFieldWalkErrV1
	ImageCompleteFieldWalkMismatchV1
	ImageCompleteFieldVerdictVerifiedV1
	ImageCompleteFieldVerdictRoleV1
	ImageCompleteFieldVerdictGenerationV1
	ImageCompleteFieldVerdictEntryCountV1
	ImageCompleteFieldVerdictLogicalBytesV1
	ImageCompleteFieldVerdictRootV1
	ImageCompleteFieldVerdictTopKindV1
	ImageCompleteFieldVerdictTopNodeV1
	ImageCompleteFieldCompleteAuthorityV1
	ImageCompleteFieldEvidenceFrameV1
	ImageCompleteFieldRootBindingV1
)

// Error formats e without panicking on a nil receiver or a typed-nil Cause.
func (e *ImageCompleteErrorV1) Error() string {
	if e == nil {
		return "<nil>"
	}
	base := fmt.Sprintf("image complete failed: kind=%d source=%d field=%d role=%d", e.Kind, e.Source, e.Field, e.Role)
	if e.Cause == nil {
		return base
	}
	v := reflect.ValueOf(e.Cause)
	if slices.Contains([]reflect.Kind{reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice}, v.Kind()) && v.IsNil() {
		return fmt.Sprintf("%s: typed-nil %T", base, e.Cause)
	}
	return fmt.Sprintf("%s: %s", base, e.Cause.Error())
}

// Unwrap returns Cause when e is non-nil, or nil when e is nil.
func (e *ImageCompleteErrorV1) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// DeriveImageCompleteV1 validates input in deterministic order and derives the COMPLETE authority,
// local evidence frame, EvidenceID, and CURRENT and LAG imported-base root bindings without storage
// access or input mutation (RUBIN_L1_CANONICAL.md Section 23; RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func DeriveImageCompleteV1(input ImageCompleteInputV1) (ImageCompleteDerivedV1, error) {
	cp, err := validateImageCompleteStored(input.StoredAuthority, input.OuterIntent)
	if err != nil {
		return ImageCompleteDerivedV1{}, err
	}
	if err := validateImageCompleteOriginal(cp, input.ExpectedOriginal); err != nil {
		return ImageCompleteDerivedV1{}, err
	}
	wantTop, err := validateImageCompleteTerminal(cp, input.ExpectedOriginal, input.TerminalSummary)
	if err != nil {
		return ImageCompleteDerivedV1{}, err
	}
	if err := validateImageCompleteWalk(cp, input.ExpectedOriginal, wantTop, input.WalkRequest, input.WalkOutcome); err != nil {
		return ImageCompleteDerivedV1{}, err
	}
	return deriveImageCompleteOutputs(input.StoredAuthority, cp, input.ExpectedOriginal, wantTop)
}

// completeErr constructs a typed ImageCompleteErrorV1 value.
func completeErr(kind ImageCompleteFailureKindV1, src ImageCompleteSourceV1, field ImageCompleteFieldV1, role ImageSeedRoleV1, cause error) error {
	return &ImageCompleteErrorV1{Kind: kind, Source: src, Field: field, Role: role, Cause: cause}
}

// firstFieldMismatch returns the first contradiction in checks, or nil when all pass.
func firstFieldMismatch(src ImageCompleteSourceV1, role ImageSeedRoleV1, checks []imageCompleteCheck) error {
	for _, c := range checks {
		if !c.ok {
			return completeErr(ImageCompleteFailureContradictionV1, src, c.field, role, nil)
		}
	}
	return nil
}

// imageCompletePtrEqual compares two optional comparable pointees by value.
func imageCompletePtrEqual[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// imageCompleteTopEqual compares two TreeTopV1 values by kind, presence, and node value.
func imageCompleteTopEqual(a, b mdbx.TreeTopV1) bool {
	return a.Kind == b.Kind && imageCompletePtrEqual(a.Node, b.Node)
}

// storedEnvelopePhaseOK verifies REPLAY, RECOVERY_REQUIRED, IMAGE source kind, and non-nil Replay payload.
func storedEnvelopePhaseOK(tree mdbx.TreeAuthorityV1) bool {
	return tree.Authority.Phase == mdbx.StoragePhaseReplayV1 && tree.Authority.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 && tree.SourceKind == mdbx.TreeSourceImageV1 && tree.Authority.Replay != nil
}

// checkImageCompleteStoredHeader enforces metadata bounds, phase/lifecycle, and zero Replay.Cursor.
func checkImageCompleteStoredHeader(tree mdbx.TreeAuthorityV1) error {
	if len(tree.Progress.Payload) > mdbx.MaxMetadataBytes || (tree.SourceIntent != nil && len(tree.SourceIntent.Payload) > mdbx.MaxMetadataBytes) {
		return completeErr(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldEnvelopeBytesV1, 0, nil)
	}
	if !storedEnvelopePhaseOK(tree) {
		return completeErr(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldPhaseLifecycleV1, 0, nil)
	}
	if tree.Authority.Replay.Cursor != (mdbx.ReplayCursorV1{}) {
		return completeErr(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldReplayCursorV1, 0, nil)
	}
	return nil
}

// classifyInvalidStoredAuthority attributes an invalid stored envelope to carrier, envelope bytes, or checkpoint.
func classifyInvalidStoredAuthority(tree mdbx.TreeAuthorityV1, cause error) error {
	if tree.SourceIntent != nil && (tree.SourceIntent.Kind != mdbx.TreeSourceIntentImageV1 || len(tree.SourceIntent.Payload) == 0) {
		return completeErr(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldCarrierV1, 0, cause)
	}
	if _, err := tree.Encode(); err != nil {
		return completeErr(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldEnvelopeBytesV1, 0, err)
	}
	cp, err := DecodeImageCheckpointV1(tree.Progress.Payload)
	if err != nil {
		return completeErr(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldCheckpointV1, 0, err)
	}
	if !checkpointMatchesTreeEnvelope(cp, tree) {
		return completeErr(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldCheckpointV1, 0, nil)
	}
	return completeErr(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldCarrierV1, 0, cause)
}

// classifyImageCompleteOuter validates a non-nil outer intent and classifies tree against it.
func classifyImageCompleteOuter(tree mdbx.TreeAuthorityV1, outer *ImageSourceIntentV1) (ImageCheckpointV1, error) {
	if err := outer.Validate(); err != nil {
		return ImageCheckpointV1{}, completeErr(ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, 0, err)
	}
	cls, err := ClassifyImageSourceAuthorityV1(tree, outer)
	if err != nil {
		return ImageCheckpointV1{}, completeErr(ImageCompleteFailureContradictionV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, 0, err)
	}
	return *cls.Checkpoint, nil
}

// resolveImageCompleteStoredCP classifies tree independently of outer, then binds outer when required or supplied.
func resolveImageCompleteStoredCP(tree mdbx.TreeAuthorityV1, outer *ImageSourceIntentV1) (ImageCheckpointV1, error) {
	cls, clsErr := ClassifyImageSourceAuthorityV1(tree, nil)
	switch cls.Route {
	case ImageSourceRouteImageReplayV1:
		if outer == nil {
			return *cls.Checkpoint, nil
		}
		return classifyImageCompleteOuter(tree, outer)
	case ImageSourceRouteMissingIntentV1:
		if outer == nil {
			return ImageCheckpointV1{}, completeErr(ImageCompleteFailureMissingQualificationV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, 0, nil)
		}
		return classifyImageCompleteOuter(tree, outer)
	default:
		return ImageCheckpointV1{}, classifyInvalidStoredAuthority(tree, clsErr)
	}
}

// validateImageCompleteStored checks stored envelope coherence, outer intent, PARTIAL status, and terminal cover.
func validateImageCompleteStored(tree mdbx.TreeAuthorityV1, outer *ImageSourceIntentV1) (ImageCheckpointV1, error) {
	if err := checkImageCompleteStoredHeader(tree); err != nil {
		return ImageCheckpointV1{}, err
	}
	cp, err := resolveImageCompleteStoredCP(tree, outer)
	if err != nil {
		return ImageCheckpointV1{}, err
	}
	if cp.Status == mdbx.TreeProgressCompleteV1 {
		return ImageCheckpointV1{}, completeErr(ImageCompleteFailureAlreadyCompleteV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldProgressStatusV1, 0, nil)
	}
	if !cp.Terminal {
		return ImageCheckpointV1{}, completeErr(ImageCompleteFailureUnfinishedEntryV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldTerminalV1, 0, nil)
	}
	return cp, nil
}

// validateImageCompleteOriginal validates exp and compares checkpoint identity fields in canonical order.
func validateImageCompleteOriginal(cp ImageCheckpointV1, exp ImageCompleteExpectedOriginalV1) error {
	if err := exp.Intent.Validate(); err != nil {
		return completeErr(ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldExpectedIntentV1, 0, err)
	}
	if !validImageDestination(exp.Destination, exp.Intent.DatabaseID) {
		return completeErr(ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldDestinationPairV1, 0, nil)
	}
	if !validImageWork40(exp.BaseWork) || bytes.Compare(exp.BaseWork[:], exp.Intent.Target.CumulativeChainwork[:]) >= 0 {
		return completeErr(ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldBaseWorkV1, 0, nil)
	}
	return compareImageCompleteOriginal(cp, exp)
}

// compareImageCompleteOriginal compares validated checkpoint original facts against exp in fixed field order.
func compareImageCompleteOriginal(cp ImageCheckpointV1, exp ImageCompleteExpectedOriginalV1) error {
	got, want := cp.OriginalSourceIntent, exp.Intent
	return firstFieldMismatch(ImageCompleteSourceExpectedFactsV1, 0, []imageCompleteCheck{
		{got.DatabaseID == want.DatabaseID, ImageCompleteFieldDatabaseIDV1},
		{cp.Destination == exp.Destination, ImageCompleteFieldDestinationPairV1},
		{got.ReplacementMode == want.ReplacementMode, ImageCompleteFieldReplacementModeV1},
		{got.Profile == want.Profile, ImageCompleteFieldProfileV1},
		{got.Context.GenesisHash == want.Context.GenesisHash, ImageCompleteFieldGenesisHashV1},
		{got.Context.ChainID == want.Context.ChainID, ImageCompleteFieldChainIDV1},
		{got.Context.LawPinDigest == want.Context.LawPinDigest, ImageCompleteFieldLawPinDigestV1},
		{got.Context.ReleasePinDigest == want.Context.ReleasePinDigest, ImageCompleteFieldReleasePinDigestV1},
		{got.Context.PinHeight == want.Context.PinHeight, ImageCompleteFieldPinHeightV1},
		{got.Context.PinBlockHash == want.Context.PinBlockHash, ImageCompleteFieldPinBlockHashV1},
		{got.Context.MinChainWork == want.Context.MinChainWork, ImageCompleteFieldMinChainWorkV1},
		{got.Base.Height == want.Base.Height, ImageCompleteFieldBaseHeightV1},
		{got.Base.BlockHash == want.Base.BlockHash, ImageCompleteFieldBaseBlockHashV1},
		{got.Base.UTXORoot == want.Base.UTXORoot, ImageCompleteFieldBaseUTXORootV1},
		{got.Target.TipHeight == want.Target.TipHeight, ImageCompleteFieldTargetHeightV1},
		{got.Target.TipHash == want.Target.TipHash, ImageCompleteFieldTargetHashV1},
		{got.Target.CumulativeChainwork == want.Target.CumulativeChainwork, ImageCompleteFieldTargetWorkV1},
	})
}

// imageCompleteExpectedTop derives the exact canonical TreeTopV1 from a validated terminal checkpoint.
func imageCompleteExpectedTop(cp ImageCheckpointV1) mdbx.TreeTopV1 {
	switch cp.EntryCount {
	case 0:
		return mdbx.TreeTopV1{Kind: mdbx.TreeTopEmptyV1}
	case 1:
		id := mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: *cp.LastKey}
		return mdbx.TreeTopV1{Kind: mdbx.TreeTopLeafV1, Node: &id}
	default:
		depth := cp.Frontier.Levels[0].Depth
		id := mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1, Depth: depth, Prefix: imageMaskPrefix(*cp.LastKey, depth)}
		return mdbx.TreeTopV1{Kind: mdbx.TreeTopBranchV1, Node: &id}
	}
}

// validateImageCompleteTerminal checks terminal entry facts, expected top, after-base supply, and ARCHIVE history count.
func validateImageCompleteTerminal(cp ImageCheckpointV1, exp ImageCompleteExpectedOriginalV1, summary ImageCompleteTerminalSummaryV1) (mdbx.TreeTopV1, error) {
	wantTop := imageCompleteExpectedTop(cp)
	if err := firstFieldMismatch(ImageCompleteSourceTerminalSummaryV1, 0, []imageCompleteCheck{
		{summary.EntryCount == cp.EntryCount, ImageCompleteFieldEntryCountV1},
		{summary.LogicalBytes == cp.LogicalBytes, ImageCompleteFieldLogicalBytesV1},
		{imageCompletePtrEqual(cp.LastKey, summary.LastKey), ImageCompleteFieldLastKeyV1},
		{cp.Frontier.LeafDigest == summary.Frontier.LeafDigest && slices.Equal(cp.Frontier.Levels, summary.Frontier.Levels), ImageCompleteFieldFrontierV1},
		{summary.UTXORoot == exp.Intent.Base.UTXORoot, ImageCompleteFieldExpectedRootV1},
		{imageCompleteTopEqual(summary.Top, wantTop), ImageCompleteFieldExpectedTopV1},
	}); err != nil {
		return mdbx.TreeTopV1{}, err
	}
	if summary.AfterBaseSupply == nil {
		return mdbx.TreeTopV1{}, completeErr(ImageCompleteFailureMissingQualificationV1, ImageCompleteSourceTerminalSummaryV1, ImageCompleteFieldAfterBaseSupplyV1, 0, nil)
	}
	// exp.Intent.Validate already proved Base.Height fits within the u32 supply domain.
	wantSupply, _ := ImageAfterBaseSupplyV1(exp.Intent.Base.Height)
	if summary.AfterBaseSupply.Cmp(wantSupply) != 0 {
		return mdbx.TreeTopV1{}, completeErr(ImageCompleteFailureContradictionV1, ImageCompleteSourceTerminalSummaryV1, ImageCompleteFieldAfterBaseSupplyV1, 0, nil)
	}
	if exp.Intent.Profile == mdbx.StorageProfileArchiveV1 && *cp.ArchiveBodyCount < exp.Intent.Base.Height+1 {
		return mdbx.TreeTopV1{}, completeErr(ImageCompleteFailureUnfinishedHistoryV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldArchiveBodyCountV1, 0, nil)
	}
	return wantTop, nil
}

// validateImageCompleteWalk checks walk request bindings, outcome shape, and CURRENT then LAG verdicts.
func validateImageCompleteWalk(cp ImageCheckpointV1, exp ImageCompleteExpectedOriginalV1, wantTop mdbx.TreeTopV1, req ImageSeedWalkConfigV1, out ImageSeedWalkOutcomeV1) error {
	if err := firstFieldMismatch(ImageCompleteSourceWalkRequestV1, 0, []imageCompleteCheck{
		{req.CurrentGeneration == exp.Destination.TargetCurrentID, ImageCompleteFieldWalkCurrentGenerationV1},
		{req.LagGeneration == exp.Destination.TargetLagID, ImageCompleteFieldWalkLagGenerationV1},
		{req.Expected.UTXORoot == exp.Intent.Base.UTXORoot, ImageCompleteFieldWalkExpectedRootV1},
		{req.Expected.EntryCount == cp.EntryCount, ImageCompleteFieldWalkExpectedCountV1},
		{req.Expected.LogicalBytes == cp.LogicalBytes, ImageCompleteFieldWalkExpectedBytesV1},
	}); err != nil {
		return err
	}
	if err := validateImageCompleteWalkOutcome(out); err != nil {
		return err
	}
	if err := validateImageCompleteRoleVerdict(ImageSeedRoleCurrentV1, exp.Destination.TargetCurrentID, cp, exp, wantTop, out.Current); err != nil {
		return err
	}
	return validateImageCompleteRoleVerdict(ImageSeedRoleLagV1, exp.Destination.TargetLagID, cp, exp, wantTop, out.Lag)
}

// validateImageCompleteWalkOutcome requires an accepted walk outcome with zero failure fields and nil Err and Mismatch.
func validateImageCompleteWalkOutcome(out ImageSeedWalkOutcomeV1) error {
	for _, c := range []imageCompleteCheck{
		{out.Accepted, ImageCompleteFieldWalkAcceptedV1},
		{out.Origin == ImageSeedWalkOriginNoneV1, ImageCompleteFieldWalkOriginV1},
		{out.Role == 0, ImageCompleteFieldWalkRoleV1},
		{out.Stream == ImageSeedWalkStreamNoneV1, ImageCompleteFieldWalkStreamV1},
	} {
		if !c.ok {
			return completeErr(ImageCompleteFailureContradictionV1, ImageCompleteSourceWalkOutcomeV1, c.field, 0, out.Err)
		}
	}
	if out.Err != nil {
		return completeErr(ImageCompleteFailureContradictionV1, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkErrV1, 0, out.Err)
	}
	if out.Mismatch != nil {
		return completeErr(ImageCompleteFailureContradictionV1, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkMismatchV1, 0, nil)
	}
	return nil
}

// validateImageCompleteRoleVerdict verifies one role's persisted-seed verdict by value against original base facts.
func validateImageCompleteRoleVerdict(wantRole ImageSeedRoleV1, wantGen uint64, cp ImageCheckpointV1, exp ImageCompleteExpectedOriginalV1, wantTop mdbx.TreeTopV1, v ImageSeedRoleVerdictV1) error {
	return firstFieldMismatch(ImageCompleteSourceRoleVerdictV1, wantRole, []imageCompleteCheck{
		{v.Verified, ImageCompleteFieldVerdictVerifiedV1},
		{v.Role == wantRole, ImageCompleteFieldVerdictRoleV1},
		{v.Generation == wantGen, ImageCompleteFieldVerdictGenerationV1},
		{v.EntryCount == cp.EntryCount, ImageCompleteFieldVerdictEntryCountV1},
		{v.LogicalBytes == cp.LogicalBytes, ImageCompleteFieldVerdictLogicalBytesV1},
		{v.Root == exp.Intent.Base.UTXORoot, ImageCompleteFieldVerdictRootV1},
		{v.Top.Kind == wantTop.Kind, ImageCompleteFieldVerdictTopKindV1},
		{imageCompletePtrEqual(v.Top.Node, wantTop.Node), ImageCompleteFieldVerdictTopNodeV1},
	})
}

// encodeImageCompleteRootBinding encodes one ImportedBase Applied RootBindingV1 for role.
func encodeImageCompleteRootBinding(exp ImageCompleteExpectedOriginalV1, wantTop mdbx.TreeTopV1, evID [32]byte, role mdbx.TreeOriginalRoleV1) ([]byte, error) {
	top := mdbx.TreeTopV1{Kind: wantTop.Kind}
	if wantTop.Node != nil {
		node := *wantTop.Node
		top.Node = &node
	}
	imp := &mdbx.TreeImportReferenceV1{OriginalDatabaseID: exp.Destination.DatabaseID, OriginalCurrentID: exp.Destination.TargetCurrentID, OriginalLagID: exp.Destination.TargetLagID, OriginalRole: role, EvidenceID: evID}
	return (mdbx.RootBindingV1{
		DatabaseID: exp.Destination.DatabaseID, CommitmentVersion: exp.Intent.Context.CommitmentVersion,
		ChainID: exp.Intent.Context.ChainID, GenesisHash: exp.Intent.Context.GenesisHash,
		Endpoint:   mdbx.TreeEndpointV1{Kind: mdbx.TreeEndpointAppliedV1, Height: exp.Intent.Base.Height, BlockHash: exp.Intent.Base.BlockHash, CumulativeChainwork: exp.BaseWork},
		RootDigest: exp.Intent.Base.UTXORoot, Top: top,
		Assurance: mdbx.TreeAssuranceV1{Kind: mdbx.TreeAssuranceImportedBaseV1, Import: imp},
	}).Encode()
}

// deriveImageCompleteOutputs encodes COMPLETE authority, local original evidence, EvidenceID, and paired root bindings.
func deriveImageCompleteOutputs(tree mdbx.TreeAuthorityV1, cp ImageCheckpointV1, exp ImageCompleteExpectedOriginalV1, wantTop mdbx.TreeTopV1) (ImageCompleteDerivedV1, error) {
	cp.Status = mdbx.TreeProgressCompleteV1
	cp.TailCursor = &ImageTailCursorV1{Height: exp.Intent.Base.Height, BlockHash: exp.Intent.Base.BlockHash}
	authority, err := EncodeImageAuthorityEnvelopeV1(tree, cp, !exp.Intent.Replacement)
	if err != nil {
		return ImageCompleteDerivedV1{}, completeErr(ImageCompleteFailureCodecLimitV1, ImageCompleteSourceDerivedCompleteV1, ImageCompleteFieldCompleteAuthorityV1, 0, err)
	}
	evidence, err := (mdbx.TreeEvidenceV1{OriginalDatabaseID: exp.Destination.DatabaseID, OriginalCurrentID: exp.Destination.TargetCurrentID, OriginalLagID: exp.Destination.TargetLagID, Payload: authority}).Encode()
	if err != nil {
		return ImageCompleteDerivedV1{}, completeErr(ImageCompleteFailureCodecLimitV1, ImageCompleteSourceDerivedEvidenceV1, ImageCompleteFieldEvidenceFrameV1, 0, err)
	}
	evID := sha3.Sum256(evidence)
	curBinding, err := encodeImageCompleteRootBinding(exp, wantTop, evID, mdbx.TreeOriginalCurrentV1)
	if err != nil {
		return ImageCompleteDerivedV1{}, completeErr(ImageCompleteFailureCodecLimitV1, ImageCompleteSourceDerivedBindingV1, ImageCompleteFieldRootBindingV1, ImageSeedRoleCurrentV1, err)
	}
	lagBinding, err := encodeImageCompleteRootBinding(exp, wantTop, evID, mdbx.TreeOriginalLagV1)
	if err != nil {
		return ImageCompleteDerivedV1{}, completeErr(ImageCompleteFailureCodecLimitV1, ImageCompleteSourceDerivedBindingV1, ImageCompleteFieldRootBindingV1, ImageSeedRoleLagV1, err)
	}
	return ImageCompleteDerivedV1{Authority: authority, Evidence: evidence, EvidenceID: evID, CurrentRootBinding: curBinding, LagRootBinding: lagBinding, OriginalCurrentID: exp.Destination.TargetCurrentID, OriginalLagID: exp.Destination.TargetLagID}, nil
}
