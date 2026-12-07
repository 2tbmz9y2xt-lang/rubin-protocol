//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// Dormant IMAGE Tag 1 first-install and post-drain retry ENTRY producer
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). No production caller.

const (
	// imageEntryCallerHoldBytes reserves caller scratch for ReadTreeAuthorityV1 inside the
	// planner plus headroom for native e.hold.grow (authority + 5280 fixed overhead).
	imageEntryCallerHoldBytes = mdbx.LaneMaxBytes - mdbx.MaxMetadataBytes - 5280
)

// ImageEntryOutcomeV1 is the logical result of one IMAGE Tag 1 ENTRY attempt.
type ImageEntryOutcomeV1 struct {
	Result         string
	CanonicalTruth string
	Truth          mdbx.CommitTruth
	Stage          mdbx.UpdateStage
	Err            error
	Session        *ImagePrefixSessionV1
}

// ImageEntryOwnerV1 fixes the header view for IMAGE ENTRY ProtectV1 guards.
type ImageEntryOwnerV1 struct {
	view ReplayHeaderCandidateView148V1
}

// NewImageEntryOwnerV1 creates an IMAGE ENTRY owner bound to view.
func NewImageEntryOwnerV1(view ReplayHeaderCandidateView148V1) *ImageEntryOwnerV1 {
	return &ImageEntryOwnerV1{view: view}
}

// imageEntryCall is one invocation's callback state.
type imageEntryCall struct {
	owner      *ImageEntryOwnerV1
	intent     ImageSourceIntentV1
	release    func()
	checkpoint ImageCheckpointV1
	store      *mdbx.Store
}

// EnterImageTargetMDBX executes one IMAGE Tag 1 first-install or post-drain retry
// attempt on store through one atomic Store.UpdateImageV1 transaction, or leaves the
// Store unchanged with OLD (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (o *ImageEntryOwnerV1) EnterImageTargetMDBX(store *mdbx.Store, reservations *mdbx.OperationReservationOwner, intent ImageSourceIntentV1) ImageEntryOutcomeV1 {
	out := ImageEntryOutcomeV1{CanonicalTruth: "OLD", Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite}
	if err := o.validateEntry(store, reservations, intent); err != nil {
		out.Result, out.Err = imageEntryRefusalClass(err), err
		return out
	}
	call := &imageEntryCall{owner: o, intent: intent, store: store}
	defer call.runRelease()
	var truth mdbx.CommitTruth
	var stage mdbx.UpdateStage
	var index int
	var callErr error
	var reservationErr error
	_ = reservations.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		reservationErr = account.WithReservation(imageEntryCallerHoldBytes, func() error {
			truth, stage, index, callErr = store.UpdateImageV1(account, call.planner)
			return nil
		})
		return nil
	})
	_ = index
	if reservationErr != nil {
		// A refused charge never runs the callback: keep the canonical OLD/Prewrite
		// projection and surface the capacity refusal (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
		out.Result, out.Err = imageEntryRefusalClass(reservationErr), reservationErr
	} else {
		out.Truth, out.Stage, out.Err = truth, stage, callErr
	}
	call.runRelease()
	return o.projectEntry(out, call)
}

func (o *ImageEntryOwnerV1) validateEntry(store *mdbx.Store, reservations *mdbx.OperationReservationOwner, intent ImageSourceIntentV1) error {
	if store == nil || reservations == nil {
		return errors.New("nil store or reservation owner")
	}
	if o.view == nil {
		return errors.New("nil header view")
	}
	if intent.Target.TipHeight < ImageMinBaseTipHeightV1 {
		return &selectedSideFailure{result: replayEntryRecovery, cause: errors.New("tip height below IMAGE base domain")}
	}
	if err := intent.Validate(); err != nil {
		return err
	}
	return nil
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
	if !present {
		return c.firstInstall(reader)
	}
	return c.presentAuthority(reader, envelope)
}

func (c *imageEntryCall) firstInstall(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
	base, err := ImageBaseHeightV1(c.intent.Target.TipHeight)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if err := c.acquireGuard(reader); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	cp, err := c.buildCheckpoint(base)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	c.checkpoint = cp
	authority, err := EncodeImageAuthorityEnvelopeV1(c.buildFirstInstallTree(cp), cp, !cp.OriginalSourceIntent.Replacement)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return c.buildPublication(authority, firstInstallRecords(cp)), nil
}

func (c *imageEntryCall) presentAuthority(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1) (mdbx.TreeImagePublicationV1, error) {
	if err := c.checkRestartOrRetryPreconditions(envelope); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return c.executeRetry(reader, envelope)
}

func (c *imageEntryCall) checkRestartOrRetryPreconditions(envelope mdbx.TreeAuthorityV1) error {
	if c.isRestartCase(envelope) {
		return &selectedSideFailure{result: selectedSideInvariant, cause: errors.New("restart ID reuse: zero writes")}
	}
	if !c.isRetryCase(envelope) {
		return &selectedSideFailure{result: selectedSideInvariant, cause: errors.New("illegal phase or precondition mismatch")}
	}
	if envelope.Authority.NextGenerationID > math.MaxUint64-2 {
		return &selectedSideFailure{result: selectedSideInvariant, cause: errors.New("generation sequence exhaustion")}
	}
	return nil
}

func (c *imageEntryCall) isRestartCase(envelope mdbx.TreeAuthorityV1) bool {
	a := envelope.Authority
	return a.Phase == mdbx.StoragePhaseReplayV1 && a.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 && envelope.SourceKind == mdbx.TreeSourceImageV1 && envelope.Progress.Kind == mdbx.TreeProgressPartialV1
}

func (c *imageEntryCall) isRetryCase(envelope mdbx.TreeAuthorityV1) bool {
	a := envelope.Authority
	return a.Phase == mdbx.StoragePhaseNoneV1 && a.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 && a.PendingTargetProfile != nil && envelope.SourceIntent != nil
}

func (c *imageEntryCall) executeRetry(reader *mdbx.Reader, envelope mdbx.TreeAuthorityV1) (mdbx.TreeImagePublicationV1, error) {
	conflict, err := c.resolveRetryCarrier(envelope)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	base, err := ImageBaseHeightV1(c.intent.Target.TipHeight)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if err := c.acquireGuard(reader); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	if conflict {
		return mdbx.TreeImagePublicationV1{}, errors.New("outer intent conflicts with retained carrier")
	}
	cp, err := c.buildCheckpoint(base)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	c.checkpoint = cp
	authority, err := EncodeImageAuthorityEnvelopeV1(c.buildRetryTree(envelope, cp), cp, !cp.OriginalSourceIntent.Replacement)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return c.buildPublication(authority, retryRecords(envelope)), nil
}

func (c *imageEntryCall) acquireGuard(reader *mdbx.Reader) error {
	_ = reader
	version := c.owner.view.VersionV1()
	current, release := c.owner.view.ProtectV1(version)
	if release == nil {
		return &selectedSideFailure{result: selectedSideInvariant, cause: errors.New("protect release nil")}
	}
	c.release = release
	if !current {
		return &selectedSideFailure{result: replayEntryStale, cause: errors.New("header view guard stale")}
	}
	return nil
}

// resolveRetryCarrier decodes the retained carrier and reports whether it conflicts with the outer intent.
func (c *imageEntryCall) resolveRetryCarrier(envelope mdbx.TreeAuthorityV1) (bool, error) {
	carrier, err := DecodeImageSourceIntentV1(envelope.SourceIntent.Payload)
	if err != nil {
		return false, err
	}
	return carrier != c.intent, nil
}

func (c *imageEntryCall) buildCheckpoint(base uint64) (ImageCheckpointV1, error) {
	profile := c.intent.Profile
	cp := ImageCheckpointV1{
		Version: 1, Status: mdbx.TreeProgressPartialV1,
		OriginalSourceIntent: c.intent,
		Destination: ImageDestinationV1{
			DatabaseID: c.intent.DatabaseID, ActiveCurrentID: 1, ActiveLagID: 2,
			TargetCurrentID: 3, TargetLagID: 4,
		},
		EntryCount: 0, LogicalBytes: 0,
	}
	if profile == mdbx.StorageProfileArchiveV1 {
		q := uint64(0)
		cp.ArchiveBodyCount = &q
	}
	_ = base
	if err := cp.Validate(); err != nil {
		return ImageCheckpointV1{}, err
	}
	return cp, nil
}

func (c *imageEntryCall) buildFirstInstallTree(cp ImageCheckpointV1) mdbx.TreeAuthorityV1 {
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

func (c *imageEntryCall) buildRetryTree(envelope mdbx.TreeAuthorityV1, cp ImageCheckpointV1) mdbx.TreeAuthorityV1 {
	_ = cp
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
		return "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"
	}
	if errors.Is(err, context.Canceled) {
		return "LOCAL_CANCELLED"
	}
	return selectedSideInvariant
}

func firstInstallRecords(cp ImageCheckpointV1) []mdbx.TreeImageRecordV1 {
	meta := mdbx.TreeSchemaV1DBIs()[0]
	zero16 := make([]byte, 16)
	binding := imageEntryPreGenesisBinding(cp.Destination.DatabaseID, cp.OriginalSourceIntent.Context.ChainID, cp.OriginalSourceIntent.Context.GenesisHash)
	key := func(prefix byte, gen uint64) []byte {
		k := make([]byte, 9)
		k[0] = prefix
		binary.BigEndian.PutUint64(k[1:], gen)
		return k
	}
	row := func(k, lit []byte) mdbx.Mutation {
		return mdbx.Mutation{DBI: meta, Key: k, AfterKind: mdbx.AfterLiteral, Literal: lit}
	}
	return []mdbx.TreeImageRecordV1{
		{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: meta, Key: []byte{0}}},
		{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: meta, Key: []byte{1}}},
		{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: meta, Key: []byte{3}}},
		{Kind: 1, Rows: [4]mdbx.Mutation{row(key(0x10, 1), zero16), row(key(0x10, 2), bytes.Clone(zero16))}},
		{Kind: 1, Rows: [4]mdbx.Mutation{row(key(0x10, 3), bytes.Clone(zero16)), row(key(0x10, 4), bytes.Clone(zero16))}},
		{Kind: 1, Rows: [4]mdbx.Mutation{row(key(0x11, 1), binding), row(key(0x11, 2), bytes.Clone(binding))}},
	}
}

func retryRecords(envelope mdbx.TreeAuthorityV1) []mdbx.TreeImageRecordV1 {
	meta := mdbx.TreeSchemaV1DBIs()[0]
	g := envelope.Authority.NextGenerationID
	zero16 := make([]byte, 16)
	key := func(gen uint64) []byte {
		k := make([]byte, 9)
		k[0] = 0x10
		binary.BigEndian.PutUint64(k[1:], gen)
		return k
	}
	row := func(k []byte) mdbx.Mutation {
		return mdbx.Mutation{DBI: meta, Key: k, AfterKind: mdbx.AfterLiteral, Literal: zero16}
	}
	return []mdbx.TreeImageRecordV1{
		{Kind: 1, Rows: [4]mdbx.Mutation{row(key(g)), row(key(g + 1))}},
	}
}

func imageEntryPreGenesisBinding(dbID, chainID, genesisHash [32]byte) []byte {
	digest := sha3.Sum256([]byte(canonicalUTXOEmptyDomain))
	out := append(make([]byte, 0, 133), 1)
	out = append(out, dbID[:]...)
	out = append(out, 1)
	out = append(out, chainID[:]...)
	out = append(out, genesisHash[:]...)
	out = append(out, byte(mdbx.TreeEndpointPreGenesisV1))
	out = append(out, digest[:]...)
	out = append(out, byte(mdbx.TreeTopEmptyV1), byte(mdbx.TreeAssuranceFullHistoryV1))
	return out
}
