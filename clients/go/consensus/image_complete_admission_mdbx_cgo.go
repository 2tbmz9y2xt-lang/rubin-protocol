//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// errImageCompleteOuterAbsent is the first cause of an established absence, which brings no error of its own.
var errImageCompleteOuterAbsent = errors.New("durable outer record of the replacement is absent")

type (
	// ImageCompleteRequestV1 is the protected input of one IMAGE COMPLETE attempt (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	// Its owners keep every fact current through last use. The admission reserves nothing. The caller holds on Account through last
	// use the bytes of the request and of whatever the admission allocates, what it returns included. The map of counted identities is a part of that, for
	// one union at a time.
	// A nil pointer or an unset statement is a missing fact, unless the comment of the field or of its type says otherwise.
	ImageCompleteRequestV1 struct {
		// Input holds the account, attempt, opening configuration, database, Source, grant, history limits, expected original and terminal summary.
		// Its Reader and OuterIntent are nil here. Its summary is given when AfterBaseSupply is.
		// LastKey and the top node of a summary are nil only without entries.
		Input ImageCompletePlanInputV1
		Store *mdbx.Store
		// Owner and the Attempt of Input are comparable and nonzero. Scope is not empty.
		Owner any
		Scope string

		Path *ImageCompletePathV1
		// EntryUnfinished states that entry has not ended. It excludes a terminal summary.
		EntryUnfinished bool
		// Authority is the envelope that the last committed IMAGE step or requalification established.
		Authority *mdbx.TreeAuthorityV1
		// ActiveTip is the established active tip, zero for an empty active pair.
		ActiveTip *uint64
		// NoInvalidityHandoffPending states that no invalidity handoff of this replay is pending.
		NoInvalidityHandoffPending bool
		// Exactly one is set: the facts above are current, or a verified lawful change overtook them.
		Current, Overtaken bool
		Retention          *ImageCompleteRetentionV1

		WalkLimits  ImageSeedWalkLimitsV1
		RecordBound uint64
		Room        ImageCompleteRoomV1

		// Outer is given for a replacement alone.
		Outer *ImageCompleteOuterRecordV1
	}
	// ImageCompletePathV1 holds the identities, pin, base and target of the qualified header path as its issuer states them, with the raw base header.
	ImageCompletePathV1 struct {
		Context    ImageContextV1
		Target     mdbx.RecoveryTargetV1
		Base       ImageBaseV1
		BaseHeader [mdbx.Initial148HeaderBytes]byte
	}
	// ImageCompleteDutiesV1 lists independent retention duties by header hash, body hash and evidence ID, each in nondecreasing unsigned order. Each owner is comparable and nonzero.
	ImageCompleteDutiesV1 struct {
		Headers, Bodies, Evidence []ImageCompleteOwnershipDutyV1
	}
	// ImageCompleteRetentionV1 binds the duties of the independent owners in one database to one attempt and destination. Empty lists state that there are none.
	ImageCompleteRetentionV1 struct {
		DatabaseID  [32]byte
		Attempt     any
		Destination ImageDestinationV1
		Duties      ImageCompleteDutiesV1
	}
	// ImageCompleteRoomV1 is in exactly one state: a proof of room, a failed acquisition with its cause, or a proved change of the protected plan.
	// Cause counts only with AcquisitionFailed.
	ImageCompleteRoomV1 struct {
		Proof             *ImageCompleteRoomProofV1
		AcquisitionFailed bool
		Cause             error
		PlanChanged       bool
	}
	// ImageCompleteRoomProofV1 names the plan that it was made for and holds the retained and the physical union of that plan (RUBIN_COMPACT_BLOCKS.md Section 10).
	// EntryCount and LogicalBytes count only without EntryUnfinished. Complete states that both unions hold every obligation.
	ImageCompleteRoomProofV1 struct {
		ExpectedOriginal         ImageCompleteExpectedOriginalV1
		EntryUnfinished          bool
		EntryCount, LogicalBytes uint64
		Duties                   ImageCompleteDutiesV1
		Complete                 bool
		Retained, Physical       ImageCompleteRoomUnionV1
	}
	// ImageCompleteRoomUnionV1 holds the available bytes and the needs of one union. An identity that repeats with the same bytes counts once.
	ImageCompleteRoomUnionV1 struct {
		Available uint64
		Needs     []ImageCompleteRoomNeedV1
	}
	// ImageCompleteRoomNeedV1 is one artifact or set with a comparable nonzero identity. Old marks the pair that a RETAINED_OLD replacement preserves.
	ImageCompleteRoomNeedV1 struct {
		Identity any
		Bytes    uint64
		Old      bool
	}
	// ImageCompleteOuterRecordV1 is the durable outer record of a replacement in exactly one state: Found with the encoded source intent in Raw,
	// Absent, Damaged with its Cause, or ReadFailed with the Result and Cause of its owner. A field without its state does not count.
	ImageCompleteOuterRecordV1 struct {
		Found, Absent, Damaged, ReadFailed bool
		Raw                                []byte
		Result                             string
		Cause                              error
	}

	// imageCompleteAdmission holds the request with its facts detached from caller memory, the names and incarnation of its attempt and the decoded outer record of a replacement.
	imageCompleteAdmission struct {
		request ImageCompleteRequestV1
		binding imageCompleteOutcomeBinding
		outer   *ImageSourceIntentV1
		refusal imageCompleteDecision // of a step whose category does not follow from its error
	}
)

// admitImageComplete returns either the admission of request or the outcome of its first refusal, with nothing reserved, debited, looked up or written.
// The order is: arguments, lawful change, outer record, bounds, one poll, storage room (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func admitImageComplete(ctx context.Context, request *ImageCompleteRequestV1) (*imageCompleteAdmission, *ImageCompleteOutcomeV1) {
	a := new(imageCompleteAdmission)
	if request != nil {
		a.request = *request
	}
	a.request.detach()
	a.bind()
	err := imageHistorySteps(
		func() error { return a.arguments(ctx) },
		a.change,
		a.outerRecord,
		a.request.bounds,
		func() error { return a.poll(ctx) },
		a.room,
	)
	if err == nil {
		return a, nil
	}
	if a.refusal.cause == nil {
		a.refusal = imageCompleteDecision{category: classifyImageCompleteRefusal(err), cause: err}
	}
	out := newImageCompleteNoNativeOutcome(a.binding, a.request.Store, a.refusal)
	return nil, &out
}

// detach copies the facts behind the pointers and lists out of caller memory. The Store, account and Source stay the handles of the caller, the copied
// grant shares its balance, and tokens and causes stay the same values. One level past the maximum of 288 and a
// supply of minus one mark a longer frontier and a supply outside 128 bits.
func (r *ImageCompleteRequestV1) detach() {
	r.Input.Grant, r.Input.TerminalSummary = cloneImageHistoryPtr(r.Input.Grant), freezeImageHistorySummary(r.Input.TerminalSummary)
	r.Path, r.ActiveTip = cloneImageHistoryPtr(r.Path), cloneImageHistoryPtr(r.ActiveTip)
	r.Authority = cloneImageCompleteWith(r.Authority, func(envelope *mdbx.TreeAuthorityV1) { *envelope = cloneImageCompleteEnvelope(*envelope) })
	r.Retention = cloneImageCompleteWith(r.Retention, func(retention *ImageCompleteRetentionV1) { retention.Duties.detach() })
	r.Outer = cloneImageCompleteWith(r.Outer, func(outer *ImageCompleteOuterRecordV1) { outer.Raw = bytes.Clone(outer.Raw) })
	r.Room.Proof = cloneImageCompleteWith(r.Room.Proof, func(proof *ImageCompleteRoomProofV1) {
		proof.Duties.detach()
		proof.Retained.Needs, proof.Physical.Needs = slices.Clone(proof.Retained.Needs), slices.Clone(proof.Physical.Needs)
	})
}

// detach copies the three lists.
func (d *ImageCompleteDutiesV1) detach() {
	d.Headers, d.Bodies, d.Evidence = slices.Clone(d.Headers), slices.Clone(d.Bodies), slices.Clone(d.Evidence)
}

// bind names the attempt for its outcome before the request is checked.
func (a *imageCompleteAdmission) bind() {
	in := &a.request.Input
	base := in.ExpectedOriginal.Intent.Base
	a.binding = imageCompleteOutcomeBinding{
		attempt: in.Attempt, owner: a.request.Owner, databaseID: in.DatabaseID, scope: a.request.Scope,
		destination: in.ExpectedOriginal.Destination, cursor: ImageTailCursorV1{Height: base.Height, BlockHash: base.BlockHash},
	}
}

// refuse keeps decision and returns its cause, which is never nil.
func (a *imageCompleteAdmission) refuse(decision imageCompleteDecision) error {
	a.refusal = decision
	return decision.cause
}

// arguments refuses a missing or foreign fact without a callback and then reads the incarnation once.
func (a *imageCompleteAdmission) arguments(ctx context.Context) error {
	r := &a.request
	if !imageHistoryPresent(ctx) || !r.named() || !r.present() || !r.entryStated() || !r.paired() || !r.observed() {
		return refuseImageHistory(imageHistoryInvalidInput, nil)
	}
	a.binding.startIncarnation = r.Input.Source.IncarnationV1()
	return nil
}

// named checks the handles and names of the attempt and that no outer intent is set. The match of the retention duties checks the token of the attempt and that no Reader is set.
func (r *ImageCompleteRequestV1) named() bool {
	in := &r.Input
	return allImageChecks(r.Store != nil, in.DatabaseID != [32]byte{}, validImageHistoryAttempt(r.Owner), r.Scope != "", in.Account.IsLaneOperationV1(),
		imageHistoryPresent(in.Source), in.Grant != nil && in.Grant.state != nil, in.OuterIntent == nil)
}

// present checks that path, envelope, tip, statements and duties are given and that pin and base lie on a path of positive height.
func (r *ImageCompleteRequestV1) present() bool {
	if !allImageChecks(r.Path != nil, r.Authority != nil, r.ActiveTip != nil, r.NoInvalidityHandoffPending, r.Current != r.Overtaken, r.Retention != nil) {
		return false
	}
	tip := r.Path.Target.TipHeight
	return allImageChecks(tip > 0, r.Path.Context.PinHeight <= tip, r.Path.Base.Height <= tip)
}

// entryStated requires a terminal summary or the statement of unfinished entry. Only a summary without entries may lack its last key or its top node.
func (r *ImageCompleteRequestV1) entryStated() bool {
	summary := &r.Input.TerminalSummary
	if (summary.AfterBaseSupply != nil) == r.EntryUnfinished {
		return false
	}
	return r.EntryUnfinished || summary.EntryCount == 0 || allImageChecks(summary.LastKey != nil, summary.Top.Node != nil)
}

// paired binds the expected original, the fixed prefix of the stored checkpoint and the retention duties to one database, attempt and pair. It also
// checks that a carrier is given for an ordinary installation alone, and the order and owners of the duties.
func (r *ImageCompleteRequestV1) paired() bool {
	in, retention, stored := &r.Input, r.Retention, ImageCheckpointV1{}
	prefix := imageReader{b: r.Authority.Progress.Payload, ok: true}
	decodeCheckpointPrefix(&prefix, &stored)
	view := ImageCompleteOwnershipViewV1{valid: true, databaseID: retention.DatabaseID, attempt: retention.Attempt, destination: retention.Destination}
	original := &in.ExpectedOriginal
	return allImageChecks(prefix.ok, stored.Destination == original.Destination, (r.Authority.SourceIntent == nil) == original.Intent.Replacement,
		in.names(original), view.matches(in), validImageOwnershipDuties(retention.Duties.Headers),
		validImageOwnershipDuties(retention.Duties.Bodies), validImageOwnershipDuties(retention.Duties.Evidence))
}

// names reports whether the intent and the destination of original are in the database of the attempt.
func (in *ImageCompletePlanInputV1) names(original *ImageCompleteExpectedOriginalV1) bool {
	return allImageChecks(original.Intent.DatabaseID == in.DatabaseID, original.Destination.DatabaseID == in.DatabaseID)
}

// observed checks the database of a proof of room, the cause of a failed acquisition, and the presence and state of the outer record.
func (r *ImageCompleteRequestV1) observed() bool {
	room := &r.Room
	if room.Proof != nil && !r.Input.names(&room.Proof.ExpectedOriginal) {
		return false
	}
	return allImageChecks(!room.AcquisitionFailed || imageHistoryPresent(room.Cause),
		(r.Outer != nil) == r.Input.ExpectedOriginal.Intent.Replacement, r.Outer == nil || r.Outer.stated())
}

// stated requires one state with the cause and the result that belong to it.
func (o *ImageCompleteOuterRecordV1) stated() bool {
	results := []string{
		ImageCompleteResultLocalCancelledV1, ImageCompleteResultStaleLocalPlanV1, ImageCompleteResultStorageCapacityV1,
		ImageCompleteResultStorageConcurrencyV1, ImageCompleteResultStorageTransactionV1, ImageCompleteResultStorageIOV1,
	}
	return allImageChecks(oneImageState(o.Found, o.Absent, o.Damaged, o.ReadFailed),
		!o.Damaged && !o.ReadFailed || imageHistoryPresent(o.Cause), !o.ReadFailed || slices.Contains(results, o.Result))
}

// oneImageState reports whether exactly one state is set.
func oneImageState(states ...bool) bool {
	first := slices.Index(states, true)
	return first >= 0 && !slices.Contains(states[first+1:], true)
}

// change refuses an attempt that a verified lawful change overtook.
func (a *imageCompleteAdmission) change() error {
	if a.request.Overtaken {
		return a.refuse(newImageCompleteOvertakenDecision())
	}
	return nil
}

// outerRecord decodes the outer record of a replacement. A failed read keeps the result and cause of its owner. Loss and damage are canonical integrity.
func (a *imageCompleteAdmission) outerRecord() error {
	outer := a.request.Outer
	switch {
	case outer == nil:
		return nil
	case outer.ReadFailed:
		return a.refuse(imageCompleteDecision{category: outer.Result, cause: outer.Cause})
	case outer.Damaged:
		return a.refuse(imageCompleteDecision{category: ImageCompleteResultStoreIntegrityV1, cause: outer.Cause})
	case outer.Absent:
		return a.refuse(imageCompleteDecision{category: ImageCompleteResultStoreIntegrityV1, cause: errImageCompleteOuterAbsent})
	}
	record, err := DecodeImageSourceIntentV1(outer.Raw)
	if err != nil {
		return a.refuse(imageCompleteDecision{category: ImageCompleteResultStoreIntegrityV1, cause: err})
	}
	a.outer = &record
	return nil
}

// bounds asks the predicates of the history input, the walk and the plan.
func (r *ImageCompleteRequestV1) bounds() error {
	if !r.Input.validBounds() {
		return refuseImageHistory(imageHistoryLimits, nil)
	}
	if _, err := imageSeedWalkFrameBytes(r.WalkLimits); err != nil {
		return err
	}
	return checkImageCompleteBound(r.RecordBound)
}

// poll makes one poll of the context, the guard and the deadline against the incarnation read with the arguments.
func (a *imageCompleteAdmission) poll(ctx context.Context) error {
	in := &a.request.Input
	return imageCompleteTargetPoll{source: in.Source, grant: in.Grant.state, incarnation: a.binding.startIncarnation}.check(ctx)
}

// room judges the one state of the room and then, for a proof, what it was made for, the retained and the physical union (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (a *imageCompleteAdmission) room() error {
	room := &a.request.Room
	switch {
	case !oneImageState(room.Proof != nil, room.AcquisitionFailed, room.PlanChanged):
		return refuseImageHistory(imageHistoryCapacity, nil)
	case room.AcquisitionFailed:
		return a.refuse(imageCompleteDecision{category: ImageCompleteResultStorageIOV1, cause: room.Cause})
	case room.PlanChanged:
		return a.refuse(newImageCompleteOvertakenDecision())
	case !room.Proof.covers(&a.request):
		return refuseImageHistory(imageHistoryCapacity, nil)
	}
	preservesOld := a.request.Input.ExpectedOriginal.Intent.Replacement && a.request.Input.ExpectedOriginal.Intent.ReplacementMode == ImageReplacementRetainedOldV1
	if err := room.Proof.Retained.fits(preservesOld); err != nil {
		return err
	}
	return room.Proof.Physical.fits(preservesOld)
}

// covers reports whether p states complete unions for the original, entry and duties of r. The duties of r have comparable owners.
func (p *ImageCompleteRoomProofV1) covers(r *ImageCompleteRequestV1) bool {
	summary, duties := &r.Input.TerminalSummary, &r.Retention.Duties
	return allImageChecks(p.Complete, p.ExpectedOriginal == r.Input.ExpectedOriginal, p.EntryUnfinished == r.EntryUnfinished,
		r.EntryUnfinished || p.EntryCount == summary.EntryCount, r.EntryUnfinished || p.LogicalBytes == summary.LogicalBytes,
		slices.Equal(p.Duties.Headers, duties.Headers), slices.Equal(p.Duties.Bodies, duties.Bodies), slices.Equal(p.Duties.Evidence, duties.Evidence))
}

// fits refuses a union without needs, without a required OLD pair or with more needed than available bytes.
func (u *ImageCompleteRoomUnionV1) fits(preservesOld bool) error {
	old := slices.ContainsFunc(u.Needs, func(need ImageCompleteRoomNeedV1) bool { return need.Old })
	needed, err := u.needed()
	if err != nil {
		return err
	}
	if len(u.Needs) == 0 || preservesOld && !old || needed > u.Available {
		return refuseImageHistory(imageHistoryCapacity, nil)
	}
	return nil
}

// needed returns the checked sum with each identity counted once. It refuses an invalid identity and one with two amounts.
func (u *ImageCompleteRoomUnionV1) needed() (sum uint64, err error) {
	counted := make(map[any]uint64, len(u.Needs))
	for _, need := range u.Needs {
		if !validImageHistoryAttempt(need.Identity) {
			return 0, refuseImageHistory(imageHistoryCapacity, nil)
		}
		if known, seen := counted[need.Identity]; seen {
			if known != need.Bytes {
				return 0, refuseImageHistory(imageHistoryCapacity, nil)
			}
			continue
		}
		counted[need.Identity] = need.Bytes
		var ok bool
		if sum, ok = retainedAddV1(sum, need.Bytes); !ok {
			return 0, refuseImageHistory(imageHistoryOverflow, nil)
		}
	}
	return sum, nil
}
