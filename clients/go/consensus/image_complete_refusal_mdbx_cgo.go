//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"fmt"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// imageCompleteRefusal is the first refusal of the history check, the walk or the plan beside the facts of its attempt. It serves inside the planner of
// that refusal. The base of target was looked up through view, which is also the Source of input. The evidence stays as the refusing call returned it.
type imageCompleteRefusal struct {
	admission *imageCompleteAdmission
	input     *ImageCompletePlanInputV1
	target    *imageCompleteTargetAttempt
	view      *imageCompleteSourceView

	failure *ImageCompleteHistoryFailureV1 // of the history check or the plan, nil for the walk
	walk    *ImageSeedWalkOutcomeV1        // nil for the history check and the plan
	err     error                          // nil only for a mismatch of the walk
}

// imageConfirmSource is the observing view for the scope of the confirming reads. A scope compares its polls with the incarnation that it reads at its entry,
// so this source names the start incarnation of the attempt there, and its guard is current only while the view still has that incarnation.
type imageConfirmSource struct {
	*imageCompleteSourceView
	start uint64
}

func (s *imageConfirmSource) GuardCurrentV1() bool {
	return s.imageCompleteSourceView.GuardCurrentV1() && s.imageCompleteSourceView.IncarnationV1() == s.start
}

func (s *imageConfirmSource) IncarnationV1() uint64 { return s.start }

// newImageCompleteTargetRecord returns the compared fields of an original context, base and target.
func newImageCompleteTargetRecord(origin ImageContextV1, base ImageBaseV1, target mdbx.RecoveryTargetV1) imageCompleteTargetRecord {
	return imageCompleteTargetRecord{
		identity: imageCompleteTargetIdentity{
			chainID: origin.ChainID, genesisHash: origin.GenesisHash, lawPinDigest: origin.LawPinDigest,
			releasePinDigest: origin.ReleasePinDigest, minChainWork: origin.MinChainWork,
		},
		pinHeight: origin.PinHeight, pinHash: origin.PinBlockHash,
		baseHeight: base.Height, baseHash: base.BlockHash, baseUTXORoot: base.UTXORoot,
		targetHeight: target.TipHeight, targetHash: target.TipHash, targetWork: target.CumulativeChainwork,
	}
}

// decide returns the decision for the refusal. Damage of the target pair alone requires its conversion only after the headers that the damaged index
// requires and after the comparison of the stored record with the protected path (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (r *imageCompleteRefusal) decide(ctx context.Context) imageCompleteDecision {
	category, cause := "", r.err
	switch {
	case r.failure != nil:
		category = r.evidenceCategory(r.failure, r.err)
	case r.walk.Mismatch != nil:
		cause = fmt.Errorf("persisted IMAGE seed mismatch: role %d, kind %d, key %x", r.walk.Mismatch.Role, r.walk.Mismatch.Kind, r.walk.Mismatch.Key)
	case r.walk.Origin == ImageSeedWalkOriginNativeV1:
		category = r.readCategory(r.err, imageHistoryRow{}, true)
	default:
		category = classifyImageCompleteRefusal(r.err)
	}
	if category == "" && r.failure != nil {
		category, cause = r.confirm(ctx)
	}
	if category != "" {
		return imageCompleteDecision{category: category, cause: cause}
	}
	return r.localize(ctx, cause)
}

// evidenceCategory categorizes a refusal by its evidence, but returns nothing for wrong contents of a target generation or a convertible refused key or width.
func (r *imageCompleteRefusal) evidenceCategory(f *ImageCompleteHistoryFailureV1, err error) string {
	switch {
	case f.origin == imageHistoryNativeRead:
		return r.readCategory(err, f.imageHistoryRow, f.convertible())
	case f.origin == imageHistorySourceLookup:
		return classifyImageCompleteSourceError(err, r.view, r.admission.binding.startIncarnation)
	case f.disposition == imageHistoryIntegrity && f.generation != 0:
		return ""
	case f.disposition == imageHistoryIntegrity:
		return ImageCompleteResultStoreIntegrityV1
	case r.overtaken(err):
		return ImageCompleteResultStaleLocalPlanV1
	case f.disposition == imageHistoryRecoveryArtifact:
		return ImageCompleteResultRecoveryArtifactV1
	}
	return classifyImageCompleteRefusal(err)
}

// overtaken reports whether err shows an intact record that a lawful change since the last IMAGE step explains.
func (r *imageCompleteRefusal) overtaken(err error) bool {
	law, _ := any(err).(*ImageCompleteErrorV1)
	if law == nil {
		return false
	}
	switch law.Source {
	case ImageCompleteSourceStoredEnvelopeV1:
		return law.Field == ImageCompleteFieldPhaseLifecycleV1
	case ImageCompleteSourceExpectedFactsV1:
		return law.Field == ImageCompleteFieldDestinationPairV1 && law.Kind == ImageCompleteFailureContradictionV1
	case ImageCompleteSourceTerminalSummaryV1:
		return r.admission.request.EntryUnfinished
	default:
		return law.Kind == ImageCompleteFailureAlreadyCompleteV1
	}
}

// convertible reports whether the evidence of a refused key or width at this row shows that the target index requires no header there. The refusal has
// ended the Reader, so a required header can no longer be confirmed.
func (row imageHistoryRow) convertible() bool {
	return row.generation != 0 && row.rank != 2 && (row.rank != 7 || !row.known)
}

// readCategory categorizes a failed read of row. It returns nothing for a refused key or width when convertible is set.
func (r *imageCompleteRefusal) readCategory(err error, row imageHistoryRow, convertible bool) string {
	engine, direct := any(err).(*mdbx.EngineError)
	if !direct {
		return r.unreadCategory(row)
	}
	control := row.rank == 0 && len(row.key) == 1
	switch {
	case convertible && refusedImageTargetRow(engine):
		return ""
	case control || selectedSideResource(engine.Class) == "":
		return classifyImageCompleteEngineError(engine, mdbx.UpdateStagePrewrite)
	}
	return r.unreadCategory(row)
}

// refusedImageTargetRow matches the refusal of a stored value width, or of a stored key by PrefixPage after it accepted the prefix of the row.
func refusedImageTargetRow(engine *mdbx.EngineError) bool {
	got := replayTreeRefusal{engine.Class, engine.Operation, engine.Code, engine.Diagnostic, engine.ReopenRequired}
	want := replayTreeRefusal{mdbx.EngineIntegrity, "prefix-page", -30793, "stored key outside SchemaV2 prefix-page domain", true}
	return imageHistoryRefusedWidth(engine) || got == want && engine.Cause == nil && engine.TreeObservation == nil
}

// unreadCategory categorizes an incomplete read of row by an independent retention duty for exactly this header, body or evidence.
func (r *imageCompleteRefusal) unreadCategory(row imageHistoryRow) string {
	owed, duties := false, &r.admission.request.Retention.Duties
	switch {
	case row.rank == 3:
		owed = hasImageOwnershipDuty(duties.Headers, row.hash)
	case row.rank == 4:
		owed = hasImageOwnershipDuty(duties.Bodies, row.hash)
	case row.rank == 0 && len(row.key) == 33:
		owed = hasImageOwnershipDuty(duties.Evidence, [32]byte(row.key[1:]))
	}
	if owed {
		return ImageCompleteResultCanonicalArtifactReadV1
	}
	return ImageCompleteResultRecoveryArtifactV1
}

// required lists the hashes of the stored headers that the index requires at the finding, in the order of their reads. With reread the stored row names
// the only one and its value is not in the evidence.
func (r *imageCompleteRefusal) required() (headers [][32]byte, reread bool) {
	f := r.failure
	if f.rank == 0 {
		return nil, false
	}
	switch f.field {
	case imageHistoryIndexParent, imageHistoryIndexWork:
		return [][32]byte{[32]byte(f.value)}, false
	case imageHistoryIndexHash:
		headers = [][32]byte{[32]byte(f.value), f.hash}
		if f.role == ImageSeedRoleCurrentV1 && r.input.ExpectedOriginal.Intent.Profile == mdbx.StorageProfilePrunedV1 {
			headers = headers[:1] // no right entry read so far requires the header of the path
		}
		return headers, false
	case imageHistoryMissingRow, imageHistoryOwnerHeight:
		return [][32]byte{f.hash}, false
	}
	return nil, f.field == imageHistorySurplusRow && f.rank == 2
}

// confirm reads the required headers, if there are any, under the temporary reservation. A poll against the start incarnation of the attempt comes before
// each read and after each one that did not fail. It returns no category once each is authentic. An absent or different one makes the damage nonlocalizable.
func (r *imageCompleteRefusal) confirm(ctx context.Context) (category string, cause error) {
	headers, reread := r.required()
	if len(headers) == 0 && !reread {
		return "", r.err
	}
	p, in := new(imageCompletePlanner), *r.input
	in.Source = &imageConfirmSource{imageCompleteSourceView: r.view, start: r.admission.binding.startIncarnation}
	err := imageHistorySteps(func() (err error) {
		p.imageHistoryScope, err = enterImageHistory(ctx, &in)
		return err
	}, func() error {
		return p.hold(func() error { return r.prove(p, headers, reread) })
	})
	switch {
	case err == nil:
		return "", r.err
	case any(err) == any(r.err):
		return ImageCompleteResultStoreIntegrityV1, r.err
	}
	_, failure, err := p.finish(mdbx.TreeImagePublicationV1{}, err)
	return r.evidenceCategory(failure, err), err
}

// prove admits the whole price first and then debits it read by read. It returns the error of the finding itself for a header that is not proved.
func (r *imageCompleteRefusal) prove(p *imageCompletePlanner, headers [][32]byte, reread bool) error {
	if err := p.dispatch(imageConfirmCost(len(headers), reread), false, func() error { return nil }); err != nil {
		return err
	}
	if reread {
		value, err := p.captured(r.failure.imageHistoryRow)
		if err != nil {
			return err
		}
		if value == nil {
			return r.err
		}
		headers = [][32]byte{[32]byte(value)}
	}
	for _, hash := range headers {
		if err := r.authenticate(p, hash); err != nil {
			return err
		}
	}
	return nil
}

// imageConfirmCost prices the reads of count headers with their hashes, or of one row and the header that it names.
func imageConfirmCost(count int, reread bool) ImageCompleteHistoryBudgetV1 {
	n, row := uint64(count), uint64(0) // #nosec G115 -- a finding requires at most two headers.
	if reread {
		n, row = 1, 1
	}
	return ImageCompleteHistoryBudgetV1{PointReads: n + row, HashBytes: n * mdbx.Initial148HeaderBytes, Comparisons: 2*n + row, Work: 2*n + row}
}

// captured returns the value of row after the trailing poll, or nil without the row.
func (p *imageCompletePlanner) captured(row imageHistoryRow) (value []byte, err error) {
	err = p.getOptional(row, func(stored []byte, _ bool) error {
		value = stored
		return nil
	})
	return value, err
}

// authenticate reads the stored header of hash and compares hash with its own hash.
func (r *imageCompleteRefusal) authenticate(p *imageCompletePlanner, hash [32]byte) error {
	raw, err := p.captured(sharedImageHistoryRow(3, r.failure.height, hash))
	if err != nil {
		return err
	}
	if raw == nil {
		return r.err
	}
	return p.dispatch(imageTargetJudgeCost, true, func() error {
		if own, err := Initial148BlockHash(raw); err != nil || own != hash {
			return r.err
		}
		return nil
	})
}

// localize compares the original of the attempt, which the history check found equal to the stored one, with the protected path. A match requires the
// conversion of the whole target pair with cause as the first cause.
func (r *imageCompleteRefusal) localize(ctx context.Context, cause error) imageCompleteDecision {
	intent, request := &r.input.ExpectedOriginal.Intent, &r.admission.request
	compared := r.target.compare(ctx, newImageCompleteTargetRecord(intent.Context, intent.Base, intent.Target))
	if refused, ended := refuseImageCompleteTarget(compared, r.view, r.admission.binding.startIncarnation); ended {
		return refused
	}
	return imageCompleteDecision{category: ImageCompleteResultRecoveryArtifactV1, cause: cause, conversion: &imageCompleteConversion{
		envelope: *request.Authority, activeTip: *request.ActiveTip, noInvalidityHandoffPending: request.NoInvalidityHandoffPending,
	}}
}
