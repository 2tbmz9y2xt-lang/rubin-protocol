//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"slices"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type (
	// imageCompletePublisher makes the steps of one planner call. It lives no longer than that call, and neither do its Reader, receipt and grow function.
	imageCompletePublisher struct {
		ctx         context.Context
		start       mdbx.OperationAccount // the value at the start of the call, only compared
		facts       imageCompleteRefusal  // without evidence
		grow        func(uint64) error
		receipt     ImageCompleteHistoryCoverageV1
		bodies      uint64 // body bytes that the history check debited
		publication mdbx.TreeImagePublicationV1
	}
	// imageCompletePrice sums products for one debit and keeps an overflow.
	imageCompletePrice struct{ overflow bool }
)

// PublishImageCompleteV1 makes one attempt to commit the private COMPLETE of the protected terminal PARTIAL that request names: both original roles with their
// bindings and evidence, and one tail cursor of CURRENT at the base (RUBIN_MEMPOOL_POLICY.md Sections 6.4.1.8 and 6.4.1.9). It selects no pair, publishes no
// canonical image and calls Store.UpdateImageV1 at most once. The outcome names the first refusal and the mandatory directions, which the caller applies before
// the protection of the attempt ends. Debits stay spent, a retry is a new call, and a panic or Goexit of ctx, the Source or the clock of the grant passes
// through. The caller holds no lock that these could take, holds the Store exclusively and lets nothing else spend on the grant or a copy of it from before the
// call to its return, and keeps request and all facts behind it current and unchanged. An account that changes behind its pointer before the plan has returned
// ends the attempt. The caller holds on it through last use the bytes of request, of the copies that this call and its checks make of request and its facts, of
// the encoded opening configuration, the decoded authority row with its checkpoint and the receipt of the history check, and of the evidence and the outcome.
func PublishImageCompleteV1(ctx context.Context, request *ImageCompleteRequestV1) ImageCompleteOutcomeV1 {
	var start mdbx.OperationAccount // only compared, the calls take the pointer of request
	if request != nil && request.Input.Account != nil {
		start = *request.Input.Account
	}
	admission, refused := admitImageComplete(ctx, request)
	if refused != nil {
		return *refused
	}
	store, account, view := admission.request.Store, admission.request.Input.Account, newImageCompleteSourceView(admission.request.Input.Source)
	var native imageCompleteNativeReturn
	err := checkImageCompleteAccount(account, start)
	if err == nil {
		err = account.WithGrowingReservationV1(func(grow func(uint64) error) error {
			native.usableBefore = store.IsOpenV1()
			native.truth, native.stage, native.index, native.err = store.UpdateImageV1(account, func(reader *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
				return newImageCompletePublisher(ctx, admission, start, view, reader, grow).run()
			})
			native.usableAfter = store.IsOpenV1()
			return nil
		})
	}
	if err != nil {
		return newImageCompleteNoNativeOutcome(admission.binding, store, imageCompleteDecision{category: classifyImageCompleteRefusal(err), cause: err})
	}
	var decision *imageCompleteDecision
	if admission.refusal.cause != nil {
		decision = &admission.refusal
	}
	return projectImageCompleteNativeOutcome(admission.binding, view, decision, native)
}

// checkImageCompleteAccount refuses an account whose value is no longer start.
func checkImageCompleteAccount(account *mdbx.OperationAccount, start mdbx.OperationAccount) error {
	if *account != start {
		return refuseImageHistory(imageHistoryInvalidInput, nil)
	}
	return nil
}

// newImageCompletePublisher completes the admitted input with reader, the outer record and a source that keeps the start incarnation of the attempt.
func newImageCompletePublisher(ctx context.Context, admission *imageCompleteAdmission, start mdbx.OperationAccount, view *imageCompleteSourceView, reader *mdbx.Reader, grow func(uint64) error) *imageCompletePublisher {
	in := admission.request.Input
	in.Reader = reader
	in.OuterIntent = admission.outer
	in.Source = &imageConfirmSource{imageCompleteSourceView: view, start: admission.binding.startIncarnation}
	return &imageCompletePublisher{ctx: ctx, start: start, facts: imageCompleteRefusal{admission: admission, input: &in, view: view}, grow: grow}
}

// run makes the steps in order and returns the descriptor, or none with the first error. The admission holds the decision for an error that needed one,
// and the projection of the native return judges a changed account and a refused debit or reservation. The history check compares the account from its entry
// to its end, and the plan refuses a change since then before it reserves anything and compares the account until it returns. After that nothing goes
// through the pointer, so a later change has no effect.
func (p *imageCompletePublisher) run() (mdbx.TreeImagePublicationV1, error) {
	err := imageHistorySteps(
		p.bindBase,
		func() error { return checkImageCompleteAccount(p.facts.input.Account, p.start) },
		p.checkHistory,
		p.debitWalk,
		func() error { return p.facts.input.Account.WithReservation(ImageSeedWalkResultBytesV1, p.walkSeeds) },
		p.debitUpdate,
		p.compareTarget,
	)
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return p.publication, nil
}

// bindBase binds the base header of the protected path. Nothing of the path comes from the expected original.
func (p *imageCompletePublisher) bindBase() error {
	path, in := p.facts.admission.request.Path, p.facts.input
	bound := imageCompleteTargetPath{record: newImageCompleteTargetRecord(path.Context, path.Base, path.Target), baseHeader: path.BaseHeader}
	target, result := bindImageCompleteTargetBase(p.ctx, bound, in.ExpectedOriginal.Intent.Base.Height, in.Source, p.facts.admission.binding.startIncarnation, in.Grant)
	p.facts.target = target
	return p.judge(result)
}

// judge keeps the decision for a target result that is no match.
func (p *imageCompletePublisher) judge(result imageCompleteTargetResult) error {
	decision, refused := refuseImageCompleteTarget(result, p.facts.view, p.facts.admission.binding.startIncarnation)
	if refused {
		return p.facts.admission.refuse(decision)
	}
	return nil
}

// refuse decides on the evidence of refusal while the Reader is live.
func (p *imageCompletePublisher) refuse(refusal imageCompleteRefusal) error {
	return p.facts.admission.refuse(refusal.decide(p.ctx))
}

func (p *imageCompletePublisher) checkHistory() error {
	refusal, before := p.facts, p.facts.input.Grant.Spent().BodyBytes
	p.receipt, refusal.failure, refusal.err = p.facts.input.CheckHistoryMDBX(p.ctx)
	p.bodies = p.facts.input.Grant.Spent().BodyBytes - before
	if refusal.err != nil {
		return p.refuse(refusal)
	}
	return nil
}

// walkSeeds compares both stored seeds with the terminal summary and plans while the reservation of the walk outcome is held.
func (p *imageCompletePublisher) walkSeeds() error {
	in, limits := p.facts.input, p.facts.admission.request.WalkLimits
	destination, summary := in.ExpectedOriginal.Destination, &in.TerminalSummary
	walk := ImageSeedWalkConfigV1{
		CurrentGeneration: destination.TargetCurrentID, LagGeneration: destination.TargetLagID, Limits: limits,
		Expected: ImageSeedExpectedV1{UTXORoot: summary.UTXORoot, EntryCount: summary.EntryCount, LogicalBytes: summary.LogicalBytes},
	}
	out := WalkImageSeedsMDBX(p.ctx, in.Reader, in.Account, &walk)
	if !out.Accepted { // a mismatch has no error
		refusal := p.facts
		refusal.walk, refusal.err = &out, out.Err
		return p.refuse(refusal)
	}
	return p.plan(walk, out)
}

func (p *imageCompletePublisher) plan(walk ImageSeedWalkConfigV1, out ImageSeedWalkOutcomeV1) error {
	refusal, in, request := p.facts, p.facts.input, &p.facts.admission.request
	duties := &request.Retention.Duties
	ownership, err := NewImageCompleteOwnershipViewV1(in.Reader, in.DatabaseID, in.Attempt, in.ExpectedOriginal.Destination, duties.Headers, duties.Evidence)
	if err != nil {
		return err
	}
	p.publication, refusal.failure, refusal.err = PlanImageCompleteMDBX(p.ctx, &ImageCompletePlanRequestV1{
		Input: in, Receipt: p.receipt, WalkRequest: walk, WalkOutcome: out, Ownership: ownership, RecordBound: request.RecordBound, Grow: p.grow,
	})
	if refusal.err != nil {
		return p.refuse(refusal)
	}
	return nil
}

// compareTarget compares the expected original, which the history check found equal to the stored record, with the protected path.
func (p *imageCompletePublisher) compareTarget() error {
	intent := &p.facts.input.ExpectedOriginal.Intent
	return p.judge(p.facts.target.compare(p.ctx, newImageCompleteTargetRecord(intent.Context, intent.Base, intent.Target)))
}

// sum returns the sum of the products of terms, or zero after an overflow.
func (c *imageCompletePrice) sum(terms ...[2]uint64) (total uint64) {
	for _, term := range terms {
		product, err := mulU64(term[0], term[1])
		next, ok := retainedAddV1(total, product)
		if err != nil || !ok {
			c.overflow = true
			return 0
		}
		total = next
	}
	return total
}

// debit admits all counters of cost at once.
func (p *imageCompletePublisher) debit(price imageCompletePrice, cost ImageCompleteHistoryBudgetV1) error {
	if price.overflow {
		return refuseImageHistory(imageHistoryOverflow, nil)
	}
	return p.facts.input.Grant.state.admit(cost, true)
}

// debitWalk prices the walk by its page and byte ceilings and the larger of its two row limits (RUBIN_COMPACT_BLOCKS.md Section 10).
func (p *imageCompletePublisher) debitWalk() error {
	limits := p.facts.admission.request.WalkLimits
	rows, pages, bytes := uint64(max(limits.EntryPageRows, limits.NodePageRows)), limits.MaxTotalPages, limits.MaxReadBytes
	var price imageCompletePrice
	cost := ImageCompleteHistoryBudgetV1{
		RangePages: pages, PageBytes: bytes,
		CursorPulls: price.sum([2]uint64{pages, rows + 1}),
		HashBytes:   price.sum([2]uint64{bytes, 1}, [2]uint64{pages, 140 * rows}),
		Comparisons: price.sum([2]uint64{pages, rows + 1}, [2]uint64{8, 1}),
		Work:        price.sum([2]uint64{pages, 2 * (rows + 1)}, [2]uint64{8, 1}),
	}
	return p.debit(price, cost)
}

// debitUpdate prices the five passes of the native update over the prior and the planned image: accesses and pulls by the heights of the base, the entries
// and the tree nodes of one role, hashes by the authority and the index rows, compared entries and bodies by length (RUBIN_COMPACT_BLOCKS.md Section 10).
func (p *imageCompletePublisher) debitUpdate() error {
	intent, summary := &p.facts.input.ExpectedOriginal.Intent, &p.facts.input.TerminalSummary
	base, entries, authority := intent.Base.Height, summary.EntryCount, uint64(len(p.publication.Authority))
	branches := max(entries, 1) - 1
	accessed, hashed := uint64(50), uint64(1_060) // for one height
	if intent.Profile == mdbx.StorageProfileArchiveV1 {
		accessed, hashed = 24, 0
	}
	accesses := [][2]uint64{{90, 1}, {accessed, base}, {accessed, 1}, {16, entries}, {8, branches}}
	pulls := [][2]uint64{{48, 1}, {16, base}, {16, entries}, {8, branches}}
	var price imageCompletePrice
	count := price.sum(accesses...)
	cost := ImageCompleteHistoryBudgetV1{
		PointReads: count, Comparisons: count, CursorPulls: price.sum(pulls...), Work: price.sum(slices.Concat(accesses, pulls)...),
		HashBytes: price.sum([2]uint64{7, authority}, [2]uint64{265, 1}, [2]uint64{hashed, base}, [2]uint64{hashed, 1}),
		PageBytes: price.sum([2]uint64{8, summary.LogicalBytes}), BodyBytes: price.sum([2]uint64{4, p.bodies}),
	}
	return p.debit(price, cost)
}
