//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/imageorigin"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	imageHistoryTempHoldV1        uint64 = 8 * mdbx.MaxMetadataBytes
	imageHistoryMaxPageBytes      uint64 = 4 * mdbx.MaxMetadataBytes
	imageHistoryMinIndexPageBytes uint64 = 120
	imageHistoryMinOwnerPageBytes uint64 = 48
	imageHistoryBodyWindow        uint64 = 65_536
	imageHistoryMaxLevels                = 288

	imageHistoryInvalidInput imageHistoryRefusalKind = "invalid input"
	imageHistoryLimits       imageHistoryRefusalKind = "invalid bound"
	imageHistoryOverflow     imageHistoryRefusalKind = "charge overflow"
	imageHistoryCapacity     imageHistoryRefusalKind = "insufficient capacity"
	imageHistoryCanceled     imageHistoryRefusalKind = "canceled"
	imageHistoryStaleGuard   imageHistoryRefusalKind = "stale source guard"

	imageHistoryApplication  = "application"
	imageHistoryNativeRead   = "native read"
	imageHistoryStoredRow    = "stored row"
	imageHistorySharedDamage = "shared damage"

	imageHistoryMissingRow      = "missing row"
	imageHistoryRowWidth        = "row width"
	imageHistoryBodyHeader      = "body header binding"
	imageHistoryBodyCommitments = "body commitments"

	imageHistoryIntegrity       = "integrity"
	imageHistoryStorageCapacity = "storage capacity"
	imageHistoryLocalInvariant  = "local invariant"
	imageHistoryIncompleteRead  = "incomplete read"

	imageHistoryNonLocalizable = "nonlocalizable"
	imageHistoryTargetIndex    = "target index candidate"
)

type (
	// ImageCompleteHeaderFactV1 is one qualified header of the original path at Height (RUBIN_L1_CANONICAL.md Section 23).
	ImageCompleteHeaderFactV1 struct {
		Height              uint64
		Hash, Parent        [32]byte
		CumulativeChainwork [40]byte
		RawHeader           [mdbx.Initial148HeaderBytes]byte
	}
	// ImageCompleteHistorySourceV1 is the original header path that its issuer paired with one attempt and protects until the attempt hands off.
	// GuardCurrentV1 and IncarnationV1 observe that protection without reacquiring a caller lock. The incarnation is nonzero and fixed while the guard is current.
	ImageCompleteHistorySourceV1 interface {
		IncarnationV1() uint64
		GuardCurrentV1() bool
		QualifiedHeaderAtV1(height uint64) (ImageCompleteHeaderFactV1, error)
	}
	// ImageCompleteHistoryBudgetV1 holds ceilings, debits or remainders of the ten history counters (RUBIN_COMPACT_BLOCKS.md Section 10).
	ImageCompleteHistoryBudgetV1 struct {
		PointReads, RangePages, CursorPulls, HeaderLookups, BodyVisits uint64
		PageBytes, BodyBytes, HashBytes, Comparisons, Work             uint64
	}
	// ImageCompleteHistoryObservedV1 counts the rows and cursor pulls of returned pages, apart from their charged bounds.
	ImageCompleteHistoryObservedV1 struct{ CompletedRows, ObservedPulls uint64 }
	// ImageCompleteHistoryLimitsV1 bounds one rank 2 index page and one rank 7 owner page.
	ImageCompleteHistoryLimitsV1 struct {
		IndexPageRows, OwnerPageRows   uint32
		IndexPageBytes, OwnerPageBytes uint64
	}
	// ImageCompleteHistoryGrantV1 is a nonreplenishing budget with one original deadline. Copies share the balance (RUBIN_COMPACT_BLOCKS.md Section 10).
	ImageCompleteHistoryGrantV1 struct{ state *imageHistoryGrantState }
	// ImageCompletePlanInputV1 is the protected input of one attempt on ORIGINAL OLD. Reader and the Account pointer from WithOperation belong to one planner call.
	// The caller keeps the input and its referents live, and holds their bytes and those of the detached entry facts on Account, through last use.
	// OpeningConfig opened the store, the store had an authority, OuterIntent is nil or the record read back from the durable outer store, and Source serves
	// the original path. A wrong fact here can be reported as damage. A nil OuterIntent proves no loss: the caller judges a lost, damaged or unreadable record.
	ImageCompletePlanInputV1 struct {
		Reader           *mdbx.Reader
		Account          *mdbx.OperationAccount
		Attempt          any
		OpeningConfig    mdbx.ConfigV1
		DatabaseID       [32]byte
		OuterIntent      *ImageSourceIntentV1
		ExpectedOriginal ImageCompleteExpectedOriginalV1
		TerminalSummary  ImageCompleteTerminalSummaryV1
		Source           ImageCompleteHistorySourceV1
		Grant            *ImageCompleteHistoryGrantV1
		Limits           ImageCompleteHistoryLimitsV1
	}
	imageHistoryBalance struct {
		deadline       time.Time
		initial, spent ImageCompleteHistoryBudgetV1
		observed       ImageCompleteHistoryObservedV1
	}
	imageHistoryGrantState struct {
		clock   func() time.Time
		mu      sync.Mutex // guards spent and observed; the rest is immutable
		balance imageHistoryBalance
	}
	imageHistoryRefusalKind string
	// imageHistoryRefusal is an admission refusal with the exact reservation or context cause, if one exists.
	imageHistoryRefusal struct {
		kind  imageHistoryRefusalKind
		cause error
	}
	// imageHistoryScope dispatches effects on the handles captured at entry. The other facts are detached from caller memory. account is an equality witness only.
	imageHistoryScope struct {
		ctx         context.Context
		caller      *ImageCompletePlanInputV1
		facts       ImageCompletePlanInputV1
		account     mdbx.OperationAccount
		grant       *imageHistoryGrantState
		done        <-chan struct{} // of ctx, polled without a call
		incarnation uint64
		held        *bool // shared with copies of the scope, like invalid
		invalid     *bool
		missed      error // of the source lookup that ended the call
	}
	// imageHistoryBody admits one body read while its visit runs.
	imageHistoryBody struct {
		*imageHistoryScope
		open *bool // shared with copies of the body
	}
	// imageHistoryRow locates one stored row by its key, or one target generation by its key prefix.
	// role and generation are zero outside the target pair. height and hash count only when known is set.
	imageHistoryRow struct {
		rank       uint8
		role       ImageSeedRoleV1
		known      bool
		generation uint64
		height     uint64
		hash       [32]byte
		key        []byte
	}
	// imageHistoryVerdict classifies the first error of one read. The disposition and the localization of a missing row outside the bodies stay empty.
	imageHistoryVerdict struct{ origin, field, disposition, localization string }
	// imageHistoryFailure is the evidence for the first error of one read. cause is the exact error of the reader, the
	// consumer or the scope, or the validation error behind a damaged body.
	imageHistoryFailure struct {
		imageHistoryRow
		imageHistoryVerdict
		cause error

		value, want []byte   // stored and qualified value of a compared row that differs
		below       [40]byte // qualified work one height below that row, zero at genesis
		ordinal     uint64   // position of a surplus row in its generation
		status      error    // progress status of a checkpoint that names another database, or the error of a carrier under a pending phase
	}
)

func (r *imageHistoryRefusal) Error() string {
	return fmt.Sprintf("IMAGE history refused: %s: %v", r.kind, r.cause)
}
func (r *imageHistoryRefusal) Unwrap() error { return r.cause }

func refuseImageHistory(kind imageHistoryRefusalKind, cause error) error {
	return &imageHistoryRefusal{kind, cause}
}

// NewImageCompleteHistoryGrantV1 returns a grant with the given ceilings that expires at deadline on the system clock.
func NewImageCompleteHistoryGrantV1(deadline time.Time, ceilings ImageCompleteHistoryBudgetV1) *ImageCompleteHistoryGrantV1 {
	return newImageHistoryGrant(deadline, ceilings, time.Now)
}

func newImageHistoryGrant(deadline time.Time, ceilings ImageCompleteHistoryBudgetV1, clock func() time.Time) *ImageCompleteHistoryGrantV1 {
	balance := imageHistoryBalance{deadline: deadline, initial: ceilings}
	return &ImageCompleteHistoryGrantV1{state: &imageHistoryGrantState{clock: clock, balance: balance}}
}

func (g *ImageCompleteHistoryGrantV1) snapshot() imageHistoryBalance {
	if g == nil || g.state == nil {
		return imageHistoryBalance{}
	}
	g.state.mu.Lock()
	defer g.state.mu.Unlock()
	return g.state.balance
}

// Initial returns the ceilings fixed at construction, or zero for a nil or zero grant.
func (g *ImageCompleteHistoryGrantV1) Initial() ImageCompleteHistoryBudgetV1 {
	return g.snapshot().initial
}

// Deadline returns the deadline fixed at construction, or the zero time for a nil or zero grant.
func (g *ImageCompleteHistoryGrantV1) Deadline() time.Time { return g.snapshot().deadline }

// Spent returns the debits committed through this grant and its copies.
func (g *ImageCompleteHistoryGrantV1) Spent() ImageCompleteHistoryBudgetV1 { return g.snapshot().spent }

// Observed returns the row and pull counts of the pages the reader returned so far.
func (g *ImageCompleteHistoryGrantV1) Observed() ImageCompleteHistoryObservedV1 {
	return g.snapshot().observed
}

// Remaining returns Initial minus Spent.
func (g *ImageCompleteHistoryGrantV1) Remaining() ImageCompleteHistoryBudgetV1 {
	balance := g.snapshot()
	spent := balance.spent.counters()
	for i, counter := range balance.initial.counters() {
		*counter -= *spent[i]
	}
	return balance.initial
}

func (b *ImageCompleteHistoryBudgetV1) counters() [10]*uint64 {
	return [10]*uint64{
		&b.PointReads, &b.RangePages, &b.CursorPulls, &b.HeaderLookups, &b.BodyVisits,
		&b.PageBytes, &b.BodyBytes, &b.HashBytes, &b.Comparisons, &b.Work,
	}
}

// admit checks cost against each counter, overflow before ceiling, and debits all counters only when commit is set.
func (s *imageHistoryGrantState) admit(cost ImageCompleteHistoryBudgetV1, commit bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.balance.spent
	costs, ceilings := cost.counters(), s.balance.initial.counters()
	for i, counter := range next.counters() {
		if *counter += *costs[i]; *counter < *costs[i] {
			return refuseImageHistory(imageHistoryOverflow, nil)
		}
		if *counter > *ceilings[i] {
			return refuseImageHistory(imageHistoryCapacity, nil)
		}
	}
	if commit {
		s.balance.spent = next
	}
	return nil
}

// observe records one returned page. Its rows are at most the charged rows, so both sums stay within the debits.
func (s *imageHistoryGrantState) observe(rows uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.balance.observed.CompletedRows += rows
	s.balance.observed.ObservedPulls += rows + 1
}

// enterImageHistory validates in, captures its handles and detaches its facts before the first source, context or clock call. The live scope that it
// returns holds no reservation (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func enterImageHistory(ctx context.Context, in *ImageCompletePlanInputV1) (*imageHistoryScope, error) {
	if in == nil || !allImageChecks(imageHistoryPresent(ctx), in.Reader != nil, in.Account.IsLaneOperationV1(), imageHistoryPresent(in.Source),
		in.Grant != nil && in.Grant.state != nil, validImageHistoryAttempt(in.Attempt)) {
		return nil, refuseImageHistory(imageHistoryInvalidInput, nil)
	}
	if !in.validBounds() {
		return nil, refuseImageHistory(imageHistoryLimits, nil)
	}
	facts := *in
	facts.OuterIntent = cloneImageHistoryPtr(facts.OuterIntent)
	facts.TerminalSummary = freezeImageHistorySummary(facts.TerminalSummary)
	s := &imageHistoryScope{ctx: ctx, caller: in, facts: facts, account: *facts.Account, grant: facts.Grant.state, held: new(bool), invalid: new(bool)}
	s.done, s.incarnation = ctx.Done(), facts.Source.IncarnationV1()
	if err := s.live(); err != nil {
		return nil, err
	}
	if s.incarnation == 0 {
		return nil, refuseImageHistory(imageHistoryInvalidInput, nil)
	}
	return s, nil
}

func (in *ImageCompletePlanInputV1) validBounds() bool {
	l, balance := in.Limits, in.Grant.snapshot()
	ceilings := balance.initial.counters()
	return allImageChecks(!balance.deadline.IsZero(),
		!slices.ContainsFunc(ceilings[:], func(ceiling *uint64) bool { return *ceiling == 0 }),
		validImageHistoryPage(l.IndexPageRows, l.IndexPageBytes, imageHistoryMinIndexPageBytes),
		validImageHistoryPage(l.OwnerPageRows, l.OwnerPageBytes, imageHistoryMinOwnerPageBytes))
}

func validImageHistoryPage(rows uint32, bytes, minBytes uint64) bool {
	return allImageChecks(rows >= 1, rows <= mdbx.MaxPrefixPageRows, bytes >= minBytes, bytes <= imageHistoryMaxPageBytes)
}

func imageHistoryPresent(value any) bool {
	v := reflect.ValueOf(value)
	nilable := []reflect.Kind{reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice}
	return v.IsValid() && (!slices.Contains(nilable, v.Kind()) || !v.IsNil())
}

// validImageHistoryAttempt reports whether the token is nonzero, equal to itself and comparable without a panic.
func validImageHistoryAttempt(attempt any) bool {
	v, other := reflect.ValueOf(attempt), attempt
	return v.IsValid() && imageHistoryComparable(v) && !v.IsZero() && attempt == other
}

// imageHistoryComparable follows nested interface values. Value.Comparable accepts an empty array of a noncomparable element, whose comparison panics.
func imageHistoryComparable(v reflect.Value) bool {
	if !v.IsValid() {
		return true
	}
	if !v.Type().Comparable() {
		return false
	}
	count, at := 0, v.Field
	switch v.Kind() {
	case reflect.Interface:
		return imageHistoryComparable(v.Elem())
	case reflect.Struct:
		count = v.NumField()
	case reflect.Array:
		count, at = v.Len(), v.Index
	default:
		return true
	}
	for i := range count {
		if !imageHistoryComparable(at(i)) {
			return false
		}
	}
	return true
}

func cloneImageHistoryPtr[T any](value *T) *T {
	if value == nil {
		return nil
	}
	return new(*value)
}

// freezeImageHistorySummary detaches bounded copies. One level past the maximum and supply -1 mark a longer frontier and a supply outside 128 bits.
func freezeImageHistorySummary(summary ImageCompleteTerminalSummaryV1) ImageCompleteTerminalSummaryV1 {
	summary.LastKey = cloneImageHistoryPtr(summary.LastKey)
	summary.Top.Node = cloneImageHistoryPtr(summary.Top.Node)
	levels := summary.Frontier.Levels
	summary.Frontier.Levels = slices.Clone(levels[:min(len(levels), imageHistoryMaxLevels+1)])
	if supply := summary.AfterBaseSupply; supply != nil {
		summary.AfterBaseSupply = big.NewInt(-1)
		if supply.Sign() >= 0 && supply.BitLen() <= 128 {
			summary.AfterBaseSupply.Set(supply)
		}
	}
	return summary
}

// live observes the guard again after the last context and clock call, then compares the handles and polls what came with that guard.
func (s *imageHistoryScope) live() error {
	return imageHistorySteps(s.canceled, s.guarded, s.canceled, s.timely, s.canceled, s.guarded, s.unchanged, s.ended)
}

// imageHistorySteps runs steps in order and returns the first error as is.
func imageHistorySteps(steps ...func() error) error {
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

func (s *imageHistoryScope) canceled() error {
	if err := s.ctx.Err(); err != nil {
		return refuseImageHistory(imageHistoryCanceled, err)
	}
	return nil
}

func (s *imageHistoryScope) guarded() error {
	if !s.facts.Source.GuardCurrentV1() || s.facts.Source.IncarnationV1() != s.incarnation {
		return refuseImageHistory(imageHistoryStaleGuard, nil)
	}
	return nil
}

func (s *imageHistoryScope) timely() error {
	if !s.grant.clock().Before(s.grant.balance.deadline) {
		return refuseImageHistory(imageHistoryCanceled, context.DeadlineExceeded)
	}
	return nil
}

// unchanged compares the original handles with the values captured at entry. One mismatch ends the scope.
func (s *imageHistoryScope) unchanged() error {
	if *s.invalid || !allImageChecks(*s.facts.Account == s.account, s.facts.Grant.state == s.grant,
		s.caller.Reader == s.facts.Reader, s.caller.Account == s.facts.Account, s.caller.Grant == s.facts.Grant) {
		*s.invalid = true
		return refuseImageHistory(imageHistoryInvalidInput, nil)
	}
	return nil
}

// ended polls what can come with the last source call: the end of ctx and the deadline on the system clock. No foreign code runs between it and the effect.
func (s *imageHistoryScope) ended() error {
	select {
	case <-s.done:
		return refuseImageHistory(imageHistoryCanceled, s.ctx.Err())
	default:
	}
	if !time.Now().Before(s.grant.balance.deadline) {
		return refuseImageHistory(imageHistoryCanceled, context.DeadlineExceeded)
	}
	return nil
}

// hold runs run once under the temporary reservation and checks that the scope is live before and after it.
func (s *imageHistoryScope) hold(run func() error) error {
	if *s.held {
		return refuseImageHistory(imageHistoryInvalidInput, nil)
	}
	held := func() error {
		*s.held = true
		defer func() { *s.held = false }()
		return run()
	}
	return imageHistorySteps(s.live, func() error { return s.reserve(imageHistoryTempHoldV1, held) }, s.live)
}

func (s *imageHistoryScope) reserve(bytes uint64, run func() error) error {
	entered := false
	err := s.facts.Account.WithReservation(bytes, func() error {
		entered = true
		return run()
	})
	if entered {
		return err
	}
	if mdbx.IsOperationReservationCapacity(err) {
		return refuseImageHistory(imageHistoryCapacity, err)
	}
	return refuseImageHistory(imageHistoryInvalidInput, err)
}

// ready refuses a scope without its temporary hold or one that is not live.
func (s *imageHistoryScope) ready() error {
	if !*s.held {
		return refuseImageHistory(imageHistoryInvalidInput, nil)
	}
	return s.live()
}

// dispatch admits cost on a ready scope and runs action. A failed action keeps its debit and its exact error.
func (s *imageHistoryScope) dispatch(cost ImageCompleteHistoryBudgetV1, commit bool, action func() error) error {
	return imageHistorySteps(s.ready, func() error { return s.grant.admit(cost, commit) }, action, s.live)
}

// point admits one ordinary Get.
func (s *imageHistoryScope) point(get func(*mdbx.Reader) error) error {
	return s.dispatch(ImageCompleteHistoryBudgetV1{PointReads: 1, Comparisons: 1, Work: 1}, true, func() error { return get(s.facts.Reader) })
}

// header admits one source lookup, then the hash and comparison of the returned header before bind sees it.
func (s *imageHistoryScope) header(height uint64, bind func(ImageCompleteHeaderFactV1) error) error {
	var fact ImageCompleteHeaderFactV1
	lookup := func() (err error) {
		fact, err = s.facts.Source.QualifiedHeaderAtV1(height)
		s.missed = err
		return err
	}
	return imageHistorySteps(func() error {
		return s.dispatch(ImageCompleteHistoryBudgetV1{HeaderLookups: 1, Work: 1}, true, lookup)
	}, func() error {
		cost := ImageCompleteHistoryBudgetV1{HashBytes: mdbx.Initial148HeaderBytes, Comparisons: 1, Work: 1}
		return s.dispatch(cost, true, func() error { return bind(fact) })
	})
}

// authority admits the validation of one tree authority payload of the given length.
func (s *imageHistoryScope) authority(length uint64, validate func() error) error {
	hash := 2 * max(19, 121*min(imageHistoryMaxLevels, length/34))
	return s.dispatch(ImageCompleteHistoryBudgetV1{HashBytes: hash, Comparisons: 1, Work: 1}, true, validate)
}

// terminal admits the supply calculation of one terminal validation.
func (s *imageHistoryScope) terminal(validate func() error) error {
	return s.dispatch(ImageCompleteHistoryBudgetV1{Work: imageSupplyStride}, true, validate)
}

// checkpoint admits one digest over a checkpoint payload of the given length.
func (s *imageHistoryScope) checkpoint(length uint64, digest func() error) error {
	return s.dispatch(ImageCompleteHistoryBudgetV1{HashBytes: length, Work: 1}, true, digest)
}

// page admits one full rank 7 owner page or rank 2 index page with its lookahead pull, then records the rows of a returned page.
func (s *imageHistoryScope) page(owner bool, read func(reader *mdbx.Reader, maxRows uint32, maxBytes uint64) (mdbx.PrefixPage, error)) (page mdbx.PrefixPage, err error) {
	rows, bytes := s.facts.Limits.IndexPageRows, s.facts.Limits.IndexPageBytes
	if owner {
		rows, bytes = s.facts.Limits.OwnerPageRows, s.facts.Limits.OwnerPageBytes
	}
	pulls := uint64(rows) + 1
	cost := ImageCompleteHistoryBudgetV1{RangePages: 1, CursorPulls: pulls, PageBytes: bytes, Work: pulls}
	err = s.dispatch(cost, true, func() (readErr error) {
		if page, readErr = read(s.facts.Reader, rows, bytes); readErr != nil {
			return readErr
		}
		if uint64(len(page.Rows)) >= pulls {
			return refuseImageHistory(imageHistoryInvalidInput, nil)
		}
		s.grant.observe(uint64(len(page.Rows)))
		return nil
	})
	if err != nil {
		return mdbx.PrefixPage{}, err
	}
	return page, nil
}

// row admits the consumer of one delivered page row.
func (s *imageHistoryScope) row(consume func() error) error {
	return s.dispatch(ImageCompleteHistoryBudgetV1{Comparisons: 1, Work: 1}, true, consume)
}

// body reserves one body frame, admits the visit and passes visit a body that expires with it.
func (s *imageHistoryScope) body(visit func(*mdbx.Reader, *imageHistoryBody) error) error {
	opened := func() error {
		body := &imageHistoryBody{imageHistoryScope: s, open: new(true)}
		defer func() { *body.open = false }()
		return visit(s.facts.Reader, body)
	}
	framed := func() error {
		return s.dispatch(ImageCompleteHistoryBudgetV1{PointReads: 1, BodyVisits: 1, Work: 1}, true, opened)
	}
	return imageHistorySteps(s.ready, func() error { return s.reserve(retainedBodyFrameV1, framed) })
}

// admit runs effects once. The whole cost for length must fit before begin, and each later step commits only its own part.
func (b *imageHistoryBody) admit(length uint64, begin func() error, read func(offset, size uint64) error, bind, validate func() error) error {
	if !*b.open {
		return refuseImageHistory(imageHistoryInvalidInput, nil)
	}
	*b.open = false
	if length == 0 || length > mdbx.Initial148MaxBlockBytes {
		return refuseImageHistory(imageHistoryLimits, nil)
	}
	hash, windows := imageHistoryBodyHash(length), (length-1)/imageHistoryBodyWindow+1
	whole := ImageCompleteHistoryBudgetV1{PointReads: windows, BodyBytes: length, HashBytes: hash, Comparisons: 1, Work: windows}
	if err := b.dispatch(whole, false, begin); err != nil {
		return err
	}
	for offset := uint64(0); offset < length; offset += imageHistoryBodyWindow {
		size := min(imageHistoryBodyWindow, length-offset)
		cost := ImageCompleteHistoryBudgetV1{PointReads: 1, BodyBytes: size, Work: 1}
		if err := b.dispatch(cost, true, func() error { return read(offset, size) }); err != nil {
			return err
		}
	}
	if err := b.dispatch(ImageCompleteHistoryBudgetV1{Comparisons: 1}, true, bind); err != nil {
		return err
	}
	return b.dispatch(ImageCompleteHistoryBudgetV1{HashBytes: hash}, true, validate)
}

// imageHistoryBodyHash bounds the bytes hashed to validate a block body. A body under 170 bytes holds no complete transaction.
func imageHistoryBodyHash(length uint64) uint64 {
	if length < 170 {
		return 0
	}
	transactions := length - mdbx.Initial148HeaderBytes - 1
	return 2*transactions + 196*(transactions/21) - 84
}

func (f *imageHistoryFailure) Error() string {
	if f == nil {
		return "<nil>"
	}
	return fmt.Sprintf("IMAGE history read failed at rank %d: %s: %s: %v", f.rank, f.origin, f.field, f.cause)
}

func (f *imageHistoryFailure) Unwrap() error {
	if f == nil {
		return nil
	}
	return f.cause
}

// generationRow locates the rank 7 owner prefix or the rank 2 index prefix of the target generation of role.
func (s *imageHistoryScope) generationRow(owner bool, role ImageSeedRoleV1) imageHistoryRow {
	row, target := imageHistoryRow{rank: 2, role: role}, s.facts.ExpectedOriginal.Destination
	if owner {
		row.rank = 7
	}
	switch role {
	case ImageSeedRoleCurrentV1:
		row.generation = target.TargetCurrentID
	case ImageSeedRoleLagV1:
		row.generation = target.TargetLagID
	}
	row.key = binary.BigEndian.AppendUint64(nil, row.generation)
	return row
}

// indexRow locates the rank 7 owner row of hash or the rank 2 index row of height. The reader refuses the empty key of generation zero.
func (s *imageHistoryScope) indexRow(owner bool, role ImageSeedRoleV1, height uint64, hash [32]byte) imageHistoryRow {
	row := s.generationRow(owner, role)
	row.known, row.height, row.hash = true, height, hash
	if owner {
		row.key, _ = mdbx.CanonicalOwnerKey(row.generation, hash)
	} else {
		row.key, _ = mdbx.HeightKey(row.generation, height)
	}
	return row
}

// sharedImageHistoryRow locates the rank 3 header or the rank 4 body of the block with hash at height.
func sharedImageHistoryRow(rank uint8, height uint64, hash [32]byte) imageHistoryRow {
	return imageHistoryRow{rank: rank, known: true, height: height, hash: hash, key: hash[:]}
}

// get reads one required row and passes its owned bytes to consume. It refuses a body, the only row that can outgrow the temporary reservation.
// The evidence is nil exactly when the error is.
func (s *imageHistoryScope) get(row imageHistoryRow, consume func(value []byte) error) (*imageHistoryFailure, error) {
	row.key = bytes.Clone(row.key)
	f := &imageHistoryFailure{imageHistoryRow: row}
	if row.rank == 4 {
		return f.finish(refuseImageHistory(imageHistoryInvalidInput, nil))
	}
	return f.finish(s.point(func(reader *mdbx.Reader) error {
		value, present, err := reader.Get(mdbx.TreeSchemaV1DBIs()[row.rank], row.key)
		if err != nil {
			return f.native(err)
		}
		if !present {
			f.origin, f.field = imageHistoryStoredRow, imageHistoryMissingRow
			return f
		}
		return consume(value)
	}))
}

// stream passes every row of one target generation to consume in key order with its zero-based ordinal and stops at the first error.
func (s *imageHistoryScope) stream(owner bool, role ImageSeedRoleV1, consume func(ordinal uint64, row mdbx.PrefixRow) error) (*imageHistoryFailure, error) {
	f := &imageHistoryFailure{imageHistoryRow: s.generationRow(owner, role)}
	var after []byte
	for ordinal := uint64(0); ; {
		page, err := s.page(owner, func(reader *mdbx.Reader, maxRows uint32, maxBytes uint64) (mdbx.PrefixPage, error) {
			page, err := reader.PrefixPage(mdbx.TreeSchemaV1DBIs()[f.rank], f.key, after, maxRows, maxBytes)
			if err != nil {
				return page, f.native(err)
			}
			return page, nil
		})
		if err != nil {
			return f.finish(err)
		}
		for _, row := range page.Rows {
			after = append(after[:0], row.Key...)
			if err := s.row(func() error { return consume(ordinal, row) }); err != nil {
				return f.finish(err)
			}
			ordinal++
		}
		if page.Stop == mdbx.PrefixPageExhausted {
			return f.finish(nil)
		}
	}
}

// verifyBody reads the stored body of fact under one body frame. The body must start with the header of fact and meet its own commitments
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). fact must be a qualified header whose body is required: its hash is not recomputed, and an absent
// body is damage.
func (s *imageHistoryScope) verifyBody(fact ImageCompleteHeaderFactV1) (*imageHistoryFailure, error) {
	f := &imageHistoryFailure{imageHistoryRow: sharedImageHistoryRow(4, fact.Height, fact.Hash)}
	return f.finish(s.body(func(reader *mdbx.Reader, body *imageHistoryBody) error {
		visited := false
		err := reader.VisitLargeImageV1(mdbx.LargeImageSelectorV1{Kind: mdbx.LargeImageBlockBodyV1, Hash: fact.Hash}, func(row mdbx.LargeImageRowV1) error {
			visited = true
			return f.inspect(row, body, fact.RawHeader)
		})
		if err != nil && !visited {
			return f.native(err)
		}
		return err
	}))
}

// inspect allocates the body only after its width and its whole cost are admitted.
func (f *imageHistoryFailure) inspect(row mdbx.LargeImageRowV1, body *imageHistoryBody, header [mdbx.Initial148HeaderBytes]byte) error {
	if !row.Present() {
		return f.damaged(imageHistoryMissingRow, nil)
	}
	length := row.Length()
	if length < mdbx.Initial148HeaderBytes || length > mdbx.Initial148MaxBlockBytes {
		return f.damaged(imageHistoryRowWidth, nil)
	}
	var raw []byte
	return body.admit(length, func() error {
		raw = make([]byte, length)
		return nil
	}, func(offset, size uint64) error {
		return f.window(row.ReadAt, raw[offset:offset+size], offset)
	}, func() error {
		if [mdbx.Initial148HeaderBytes]byte(raw) != header {
			return f.damaged(imageHistoryBodyHeader, nil)
		}
		return nil
	}, func() error {
		if err := ValidateInitial148BlockBodyCommitments(raw); err != nil {
			return f.damaged(imageHistoryBodyCommitments, err)
		}
		return nil
	})
}

// window fills dst from offset. A read that leaves a part of dst unfilled is incomplete.
func (f *imageHistoryFailure) window(read func(dst []byte, offset uint64) (int, error), dst []byte, offset uint64) error {
	n, err := read(dst, offset)
	if err == nil && n != len(dst) {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return f.native(err)
	}
	return nil
}

func (f *imageHistoryFailure) damaged(field string, cause error) error {
	f.imageHistoryVerdict = imageHistoryVerdict{imageHistorySharedDamage, field, imageHistoryIntegrity, imageHistoryNonLocalizable}
	f.cause = cause
	return f
}

// native classifies an error of the reader itself and returns it as is. Only a direct engine error proves more than an incomplete read.
func (f *imageHistoryFailure) native(err error) error {
	f.origin, f.disposition, f.cause = imageHistoryNativeRead, imageHistoryIncompleteRead, err
	engine, direct := any(err).(*mdbx.EngineError)
	if !direct {
		return err
	}
	switch engine.Class {
	case mdbx.EngineIntegrity:
		f.disposition, f.localization = imageHistoryIntegrity, imageHistoryNonLocalizable
		if f.generation != 0 && imageHistoryRefusedWidth(engine) {
			f.field, f.localization = imageHistoryRowWidth, imageHistoryTargetIndex
		}
	case mdbx.EngineCapacity:
		f.disposition = imageHistoryStorageCapacity
	case mdbx.EngineLocalInvariant, mdbx.EngineInvalidInput:
		f.disposition = imageHistoryLocalInvariant
	case mdbx.EngineIO, mdbx.EngineConcurrency, mdbx.EngineTransaction, mdbx.EngineStateMismatch:
		// The read did not complete.
	}
	return err
}

// imageHistoryRefusedWidth matches the refusal of a stored value width by Get, or by PrefixPage after it accepted the prefix and the key of the row.
func imageHistoryRefusedWidth(engine *mdbx.EngineError) bool {
	got := replayTreeRefusal{engine.Class, engine.Operation, engine.Code, engine.Diagnostic, engine.ReopenRequired}
	want := replayTreeRefusal{mdbx.EngineIntegrity, "prefix-page", -30793, "stored value width outside SchemaV2 bound", true}
	return replayStepLagWidth148V1(engine) || got == want && engine.Cause == nil && engine.TreeObservation == nil
}

// finish attributes an error that no read or check has classified to the scope or the consumer.
func (f *imageHistoryFailure) finish(err error) (failure *imageHistoryFailure, _ error) {
	if err != nil {
		failure = f
		if f.origin == "" {
			f.origin, f.cause = imageHistoryApplication, err
		}
	}
	return failure, err
}

const (
	imageHistoryInputContradiction = "input contradiction"
	imageHistoryControlDamage      = "control damage"
	imageHistoryQualification      = "qualification"
	imageHistorySourceLookup       = "source lookup"

	imageHistorySchemaVersion   = "schema version"
	imageHistoryOpeningConfig   = "opening config"
	imageHistoryDatabaseID      = "database id"
	imageHistoryAuthority       = "tree authority"
	imageHistoryBaseRoot        = "base root"
	imageHistoryStoredHeight    = "stored height"
	imageHistoryTargetWork      = "target work"
	imageHistoryProtectedHeader = "protected header"
	imageHistoryIndexHash       = "index hash"
	imageHistoryIndexParent     = "index parent"
	imageHistoryIndexWork       = "index work"
	imageHistoryOwnerHeight     = "owner height"
	imageHistorySharedHeader    = "shared header"
	imageHistorySurplusRow      = "surplus row"
	imageHistoryRowCount        = "row count"

	imageHistoryRecoveryArtifact = "recovery artifact"
	imageHistoryLocalCanceled    = "local canceled"
	imageHistoryStaleLocalPlan   = "stale local plan"
)

type (
	// ImageCompleteHistoryFailureV1 is the evidence for the first refusal of CheckHistoryMDBX: its origin, location, disposition and exact cause.
	// It does not exclude unread damage: each height starts with the source header, and a target index candidate can come before the shared header and body.
	ImageCompleteHistoryFailureV1 = imageHistoryFailure
	// ImageCompleteHistoryCoverageV1 qualifies the opening controls and the committed history for one attempt inside its planner call.
	// Copies share one use state. A zero, expired or detached value matches nothing (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageCompleteHistoryCoverageV1 struct{ use *imageHistoryCoverage }
	imageHistoryCoverage           struct {
		scope  atomic.Pointer[imageHistoryScope] // nil after the use
		digest [32]byte                          // of the encoded checkpoint
	}
	imageHistoryCheck struct {
		*imageHistoryScope
		config  []byte
		tree    mdbx.TreeAuthorityV1
		stored  ImageCheckpointV1
		digest  [32]byte
		short   error                     // refusal of a committed prefix below the base, returned after the prefix is verified
		fact    ImageCompleteHeaderFactV1 // last bound header
		below   [40]byte                  // work of the header bound before fact
		failure *imageHistoryFailure
		carrier error // of the source intent that a pending phase keeps
		damaged bool  // the summary proves the stored checkpoint wrong
	}
)

// CheckHistoryMDBX qualifies the stored controls 0x00, 0x01, 0x03 and 0x02 and, for ARCHIVE, the committed heights and index rows for one attempt
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). It returns a live receipt only for complete coverage. A short committed prefix is refused as
// unfinished history after its rows are verified. A refusal returns the zero receipt, the evidence and the exact first error, and keeps its debits.
// The caller must not run another operation on the grant or the Reader until the call returns, and holds the bytes of the encoded configuration, the
// decoded authority row with its checkpoint, the evidence and the receipt on Account.
func (in *ImageCompletePlanInputV1) CheckHistoryMDBX(ctx context.Context) (ImageCompleteHistoryCoverageV1, *ImageCompleteHistoryFailureV1, error) {
	c := new(imageHistoryCheck)
	err := imageHistorySteps(func() (err error) {
		c.imageHistoryScope, err = enterImageHistory(ctx, in)
		return err
	}, c.opening, func() error { return c.hold(c.qualify) }, c.finished)
	if err != nil {
		_ = c.at(imageHistoryRow{}, err)
		c.classify()
		return ImageCompleteHistoryCoverageV1{}, c.failure, err
	}
	receipt := ImageCompleteHistoryCoverageV1{use: &imageHistoryCoverage{digest: c.digest}}
	receipt.use.scope.Store(c.imageHistoryScope)
	return receipt, nil, nil
}

// MatchesScope reports whether the live receipt was issued for the Reader, opening configuration, database, account, grant, attempt, expected original and
// source incarnation of in. It compares no outer intent, summary or limits and observes no deadline. For PRUNED no header has proved the base work.
func (c ImageCompleteHistoryCoverageV1) MatchesScope(in *ImageCompletePlanInputV1) bool {
	return in != nil && c.matches(func(s *imageHistoryScope) bool {
		source, same := in.Source, func() bool { // before and after the source calls, so that one state of in decides
			return allImageChecks(in.Reader == s.facts.Reader, in.Account == s.facts.Account, in.Grant == s.facts.Grant,
				in.DatabaseID == s.facts.DatabaseID, in.OpeningConfig == s.facts.OpeningConfig, in.ExpectedOriginal == s.facts.ExpectedOriginal,
				validImageHistoryAttempt(in.Attempt)) && in.Attempt == s.facts.Attempt
		}
		return imageHistoryPresent(source) && same() && source.GuardCurrentV1() && source.IncarnationV1() == s.incarnation && same()
	})
}

// MatchesCheckpoint reports whether the live receipt was issued for exactly this checkpoint. The caller admits the cost of encoding and hashing it.
func (c ImageCompleteHistoryCoverageV1) MatchesCheckpoint(checkpoint ImageCheckpointV1) bool {
	raw, err := checkpoint.Encode() // before the source calls, which can change what its pointers share
	digest := sha3.Sum256(raw)
	return err == nil && c.matches(func(*imageHistoryScope) bool { return digest == c.use.digest })
}

// expire ends the receipt and its copies and drops their entry scope. It returns true only for the first call.
func (c ImageCompleteHistoryCoverageV1) expire() bool {
	return c.use != nil && c.use.scope.Swap(nil) != nil
}

// matches reports whether the receipt is live and accept takes its scope. It asks the Reader, account, grant and use before, between and after the callbacks.
func (c ImageCompleteHistoryCoverageV1) matches(accept func(*imageHistoryScope) bool) bool {
	if c.use == nil {
		return false
	}
	s := c.use.scope.Load()
	held := func() bool {
		same, err := s.facts.Reader.MatchesTreeDatabaseIDV1(s.facts.DatabaseID)
		return err == nil && same && allImageChecks(*s.facts.Account == s.account, s.facts.Grant.state == s.grant, c.use.scope.Load() == s)
	}
	return s != nil && held() && s.guarded() == nil && held() && accept(s) && held()
}

func (c *imageHistoryCheck) at(row imageHistoryRow, err error) error {
	return c.note((&imageHistoryFailure{imageHistoryRow: row}).finish(err))
}

func (c *imageHistoryCheck) note(failure *imageHistoryFailure, err error) error {
	if own, direct := any(err).(*imageHistoryFailure); direct && failure.origin == imageHistoryApplication {
		failure = own
	}
	if c.failure == nil {
		c.failure = failure
	}
	return err
}

func (row imageHistoryRow) damage(field string, cause error) *imageHistoryFailure {
	verdict := imageHistoryVerdict{imageHistorySharedDamage, field, imageHistoryIntegrity, imageHistoryNonLocalizable}
	switch row.rank {
	case 0:
		verdict.origin = imageHistoryControlDamage
	case 2, 7:
		verdict.origin, verdict.localization = imageHistoryStoredRow, imageHistoryTargetIndex
	}
	return &imageHistoryFailure{imageHistoryRow: row, imageHistoryVerdict: verdict, cause: cause}
}

func imageHistoryContradiction(row imageHistoryRow, field string) *imageHistoryFailure {
	verdict := imageHistoryVerdict{origin: imageHistoryInputContradiction, field: field, disposition: imageHistoryLocalInvariant}
	return &imageHistoryFailure{imageHistoryRow: row, imageHistoryVerdict: verdict}
}

func imageHistoryControlRow(key byte) imageHistoryRow { return imageHistoryRow{key: []byte{key}} }

func (c *imageHistoryCheck) opening() (err error) {
	if c.config, err = c.facts.OpeningConfig.Encode(); err != nil {
		return refuseImageHistory(imageHistoryInvalidInput, err)
	}
	same, err := c.facts.Reader.MatchesTreeDatabaseIDV1(c.facts.DatabaseID)
	if err != nil {
		return refuseImageHistory(imageHistoryInvalidInput, err)
	}
	if !same {
		return imageHistoryContradiction(imageHistoryRow{}, imageHistoryDatabaseID)
	}
	return nil
}

func (c *imageHistoryCheck) qualify() error {
	return imageHistorySteps(c.controls, c.original, c.summary, c.digested, c.history)
}

func (c *imageHistoryCheck) finished() error { return c.at(imageHistoryControlRow(2), c.short) }

func (c *imageHistoryCheck) controls() error {
	return imageHistorySteps(func() error {
		return c.expect(imageHistoryControlRow(0), mdbx.TreeSchemaVersionValue(), imageHistorySchemaVersion)
	}, func() error {
		return c.expect(imageHistoryControlRow(1), c.config, imageHistoryOpeningConfig)
	}, func() error {
		return c.expect(imageHistoryControlRow(3), c.facts.DatabaseID[:], imageHistoryDatabaseID)
	}, func() error {
		row := imageHistoryControlRow(2)
		return c.note(c.get(row, func(value []byte) (err error) {
			if c.tree, err = mdbx.DecodeTreeAuthorityV1(value); err != nil {
				return row.damage(imageHistoryAuthority, err)
			}
			return nil
		}))
	})
}

// expect reads one required row that must equal want. fields name its consecutive 32-byte parts, the last one also the rest.
func (c *imageHistoryCheck) expect(row imageHistoryRow, want []byte, fields ...string) error {
	return c.note(c.get(row, func(value []byte) error {
		if bytes.Equal(value, want) {
			return nil
		}
		part := 0
		for part < len(fields)-1 && bytes.HasPrefix(value, want[:32*(part+1)]) {
			part++
		}
		f := row.damage(fields[part], nil)
		f.value, f.want, f.below = value, bytes.Clone(want), c.below
		return f
	}))
}

func (c *imageHistoryCheck) original() error {
	row := imageHistoryControlRow(2)
	return c.at(row, c.authority(uint64(len(c.tree.Progress.Payload)), func() (err error) {
		c.stored, err = validateImageCompleteStored(c.tree, c.facts.OuterIntent)
		if law, _ := any(err).(*ImageCompleteErrorV1); (law == nil || law.Kind != ImageCompleteFailureInvalidStoredV1) && imageHistoryImpossible(c.tree.Progress.Payload) {
			err = completeErr(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldCheckpointV1, 0, errImageCheckpointInvalid)
		}
		if allImageChecks(c.tree.SourceIntent != nil, !storedEnvelopePhaseOK(c.tree)) { // a pending phase keeps the carrier of its installation
			_, c.carrier = persistedImageCarrier(c.tree, c.facts.DatabaseID)
		}
		if imageHistoryIdentityDue(err) && c.storedDatabase() != c.facts.DatabaseID {
			f := row.damage(imageHistoryDatabaseID, nil)
			f.status = err
			return f
		}
		if err != nil {
			return err
		}
		return validateImageCompleteOriginal(c.stored, c.facts.ExpectedOriginal)
	}))
}

// imageHistoryIdentityDue reports whether the stored validator accepted the envelope and found at most a progress status.
func imageHistoryIdentityDue(err error) bool {
	law, _ := any(err).(*ImageCompleteErrorV1)
	return err == nil || law != nil && (law.Kind == ImageCompleteFailureAlreadyCompleteV1 || law.Kind == ImageCompleteFailureUnfinishedEntryV1)
}

// storedDatabase returns the database of a checkpoint payload that the stored validator has decoded.
func (c *imageHistoryCheck) storedDatabase() [32]byte {
	return *(*imageorigin.Prefix)(c.tree.Progress.Payload).Destination()
}

// summary validates the terminal facts and defers only the refusal of a lawful short ARCHIVE prefix. It first admits the fold that can prove damage.
func (c *imageHistoryCheck) summary() error {
	fold := max(19, 121*min(imageHistoryMaxLevels, uint64(len(c.facts.TerminalSummary.Frontier.Levels))))
	return c.at(imageHistoryControlRow(2), c.dispatch(ImageCompleteHistoryBudgetV1{HashBytes: fold}, true, func() error {
		return c.terminal(func() error {
			_, err := validateImageCompleteTerminal(c.stored, c.facts.ExpectedOriginal, c.facts.TerminalSummary)
			law, _ := any(err).(*ImageCompleteErrorV1)
			if law != nil && law.Kind == ImageCompleteFailureUnfinishedHistoryV1 {
				c.short, err = err, nil
			}
			c.damaged = imageHistoryDisproved(c.stored, c.facts.TerminalSummary)
			return err
		})
	}))
}

func (c *imageHistoryCheck) digested() error {
	payload := c.tree.Progress.Payload
	return c.at(imageHistoryControlRow(2), c.checkpoint(uint64(len(payload)), func() error {
		c.digest = sha3.Sum256(payload)
		return nil
	}))
}

func (c *imageHistoryCheck) history() error {
	if c.stored.ArchiveBodyCount == nil {
		return nil
	}
	committed := *c.stored.ArchiveBodyCount
	for height := range committed {
		if err := c.height(height); err != nil {
			return err
		}
	}
	return imageHistoryPairs(func(owner bool, role ImageSeedRoleV1) error { return c.exhaust(owner, role, committed) })
}

func imageHistoryPairs(visit func(owner bool, role ImageSeedRoleV1) error) error {
	for _, owner := range []bool{false, true} {
		for _, role := range []ImageSeedRoleV1{ImageSeedRoleCurrentV1, ImageSeedRoleLagV1} {
			if err := visit(owner, role); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *imageHistoryCheck) height(height uint64) error {
	return imageHistorySteps(func() error { return c.original148(height) }, func() error {
		return imageHistoryPairs(func(owner bool, role ImageSeedRoleV1) error {
			row := c.indexRow(owner, role, height, c.fact.Hash)
			if owner {
				return c.expect(row, mdbx.CanonicalOwnerValue(height), imageHistoryOwnerHeight)
			}
			want := mdbx.ChainValue(c.fact.Hash, c.fact.Parent, c.fact.CumulativeChainwork)
			return c.expect(row, want, imageHistoryIndexHash, imageHistoryIndexParent, imageHistoryIndexWork)
		})
	}, func() error {
		return c.expect(sharedImageHistoryRow(3, height, c.fact.Hash), c.fact.RawHeader[:], imageHistorySharedHeader)
	}, func() error { return c.note(c.verifyBody(c.fact)) })
}

// original148 binds the qualified header at height. An error of the lookup itself is an incomplete read.
func (c *imageHistoryCheck) original148(height uint64) error {
	f := &imageHistoryFailure{imageHistoryRow: imageHistoryRow{known: true, height: height}}
	err := c.header(height, func(fact ImageCompleteHeaderFactV1) error {
		if err := c.binds(height, fact); err != nil {
			return err
		}
		c.below, c.fact = c.fact.CumulativeChainwork, fact
		return nil
	})
	if c.missed != nil {
		f.imageHistoryVerdict, f.cause = imageHistoryVerdict{origin: imageHistorySourceLookup, disposition: imageHistoryIncompleteRead}, err
	}
	return c.note(f.finish(err))
}

// binds checks one header against its own bytes, the header below it, the genesis, the pin and the base. No rule binds the parent field of genesis
// (RUBIN_L1_CANONICAL.md Section 25). The stored base hash proves the root in its header, and a header linked to genesis proves the height of its hash.
// Another stored root, or height of the base, pin or target, is damage, whatever else the fact says. So is a target work that the bound base rules out.
func (c *imageHistoryCheck) binds(height uint64, fact ImageCompleteHeaderFactV1) error {
	original := c.facts.ExpectedOriginal
	pins, base, target, work := original.Intent.Context, original.Intent.Base, original.Intent.Target, fact.CumulativeChainwork
	hash, hashErr := Initial148BlockHash(fact.RawHeader[:])
	header, headerErr := ParseInitial148HeaderBytes(fact.RawHeader[:])
	if allImageChecks(hashErr == nil, headerErr == nil, hash == base.BlockHash, header.UtxoRoot != base.UTXORoot) {
		return imageHistoryControlRow(2).damage(imageHistoryBaseRoot, nil)
	}
	linked := allImageChecks(hashErr == nil, headerErr == nil, height == 0 || header.PrevBlockHash == c.fact.Hash, sameHashAtHeight(height, 0, hash, pins.GenesisHash))
	wrongBase, wrongPin := allImageChecks(hash == base.BlockHash, height != base.Height), allImageChecks(hash == pins.PinBlockHash, height != pins.PinHeight)
	wrongTarget := allImageChecks(hash == target.TipHash, height != target.TipHeight)
	if allImageChecks(linked, slices.Contains([]bool{wrongBase, wrongPin, wrongTarget}, true)) {
		return imageHistoryControlRow(2).damage(imageHistoryStoredHeight, nil)
	}
	sum, workErr := WorkFromTarget(header.Target)
	reached := bytes.Compare(work[:], original.BaseWork[:]) < 0
	if height == base.Height {
		reached = allImageChecks(work == original.BaseWork, hash == base.BlockHash)
	}
	if !allImageChecks(linked, fact.Height == height, hash == fact.Hash, header.PrevBlockHash == fact.Parent,
		sameHashAtHeight(height, pins.PinHeight, hash, pins.PinBlockHash), workErr == nil, reached) ||
		sum.Add(sum, new(big.Int).SetBytes(c.fact.CumulativeChainwork[:])).Cmp(new(big.Int).SetBytes(work[:])) != 0 {
		return imageHistoryContradiction(imageHistoryRow{known: true, height: height}, imageHistoryProtectedHeader)
	}
	if allImageChecks(height == base.Height, new(replayStartupCheck).targetTip(&startupIndexTipV1{Present: true, Height: height, Work: work}, &target) != nil) {
		return imageHistoryControlRow(2).damage(imageHistoryTargetWork, nil)
	}
	return nil
}

func (c *imageHistoryCheck) exhaust(owner bool, role ImageSeedRoleV1, committed uint64) error {
	rows := uint64(0)
	err := c.note(c.stream(owner, role, func(ordinal uint64, stored mdbx.PrefixRow) error {
		rows++
		height, hash := stored.Key[8:], stored.Value
		if owner {
			height, hash = stored.Value, stored.Key[8:]
		}
		return c.accounted(c.indexRow(owner, role, binary.BigEndian.Uint64(height), [32]byte(hash)), ordinal, committed)
	}))
	if err == nil && rows != committed {
		return c.at(imageHistoryRow{}, c.generationRow(owner, role).damage(imageHistoryRowCount, nil))
	}
	return err
}

// accounted requires a rank 2 row at its ordinal, and a rank 7 row whose hash the rank 2 row of its height names.
func (c *imageHistoryCheck) accounted(row imageHistoryRow, ordinal, committed uint64) error {
	surplus := row.damage(imageHistorySurplusRow, nil)
	surplus.ordinal = ordinal
	if row.height >= committed || row.rank == 2 && row.height != ordinal {
		return surplus
	}
	if row.rank == 2 {
		return nil
	}
	return c.note(c.get(c.indexRow(false, row.role, row.height, row.hash), func(value []byte) error {
		if !bytes.HasPrefix(value, row.hash[:]) {
			return surplus
		}
		return nil
	}))
}

// classify adds the disposition that a read, the scope or the law left open. The error and its cause stay as they are.
func (c *imageHistoryCheck) classify() {
	f := c.failure
	if f.origin == imageHistoryStoredRow && f.disposition == "" {
		f.imageHistoryVerdict = f.damage(f.field, nil).imageHistoryVerdict
	}
	if f.origin != imageHistoryApplication {
		return
	}
	switch cause := any(f.cause).(type) {
	case *imageHistoryRefusal:
		f.origin, f.disposition = string(cause.kind), imageHistoryRefusedAs(cause.kind)
	case *ImageCompleteErrorV1:
		f.origin, f.disposition, f.status = imageHistoryQualification, c.disqualified(cause), c.carrier
		if f.disposition == imageHistoryIntegrity {
			f.localization = imageHistoryNonLocalizable
		}
	}
}

func imageHistoryRefusedAs(kind imageHistoryRefusalKind) string {
	switch kind {
	case imageHistoryLimits, imageHistoryOverflow, imageHistoryCapacity:
		return imageHistoryStorageCapacity
	case imageHistoryCanceled:
		return imageHistoryLocalCanceled
	case imageHistoryStaleGuard:
		return imageHistoryStaleLocalPlan
	default:
		return imageHistoryLocalInvariant
	}
}

// disqualified returns the disposition of a law refusal. A decoded authority of another phase or source is legal, so its refusal alone proves no damage. A
// refusal of the outer intent follows a decoded checkpoint, whose foreign database is damage whatever that intent is.
func (c *imageHistoryCheck) disqualified(law *ImageCompleteErrorV1) string {
	switch {
	case c.damaged, c.carrier != nil, law.Kind == ImageCompleteFailureInvalidStoredV1 && law.Field != ImageCompleteFieldPhaseLifecycleV1,
		law.Source == ImageCompleteSourceOuterIntentV1 && c.storedDatabase() != c.facts.DatabaseID:
		return imageHistoryIntegrity
	case law.Source == ImageCompleteSourceOuterIntentV1:
		return c.outerDisposition(law.Kind)
	case law.Kind == ImageCompleteFailureInvalidExpectedV1, law.Kind == ImageCompleteFailureContradictionV1:
		return imageHistoryLocalInvariant
	default:
		return imageHistoryRecoveryArtifact
	}
}

// outerDisposition judges a missing, different or invalid outer intent. A stored carrier outranks an optional outer intent. A replacement has no carrier,
// so its outer intent is a required persisted source, and a conflicting one is damage whatever field differs. No record can hold an invalid one.
func (c *imageHistoryCheck) outerDisposition(kind ImageCompleteFailureKindV1) string {
	outer := c.facts.OuterIntent
	switch {
	case outer != nil && c.tree.SourceIntent == nil && kind != ImageCompleteFailureInvalidExpectedV1:
		return imageHistoryIntegrity
	case kind == ImageCompleteFailureInvalidExpectedV1, outer != nil && outer.DatabaseID != c.facts.DatabaseID:
		return imageHistoryLocalInvariant
	default:
		return imageHistoryRecoveryArtifact
	}
}

// imageHistoryDisproved reports whether the summary proves the stored frontier wrong. Both fold to the root of the base, so if that of the summary goes
// deeper, the stored leaf digest is the hash of a branch. No other fact of the summary decides which of the two is wrong. The cost of the fold is admitted.
func imageHistoryDisproved(stored ImageCheckpointV1, summary ImageCompleteTerminalSummaryV1) bool {
	levels := summary.Frontier.Levels
	tooDeep := func(level ImageFrontierLevelV1) bool { return level.Depth >= imageHistoryMaxLevels } // no key has this bit
	if summary.LastKey == nil || len(levels) > imageHistoryMaxLevels || len(levels) <= len(stored.Frontier.Levels) || slices.ContainsFunc(levels, tooDeep) {
		return false
	}
	root, err := (&ImageFrontierV1{hasEntry: true, lastKey: *summary.LastKey, leafDigest: summary.Frontier.LeafDigest, levels: levels}).RootWithRightEdge(nil)
	return err == nil && root == stored.OriginalSourceIntent.Base.UTXORoot
}

// imageHistoryImpossible reports whether no map has the size or the root of a decoded checkpoint payload. No entry is one or two bytes below the greatest
// length or has 309 or 310 bytes, and only the empty map has the root of the empty node (RUBIN_CONSENSUS_STATE_MACHINE.md Sections 2.5 and 2.6).
func imageHistoryImpossible(payload []byte) bool {
	prefix := (*imageorigin.Prefix)(payload)
	entries, size := prefix.Word(4), prefix.Word(5)
	return size/maxLogicalStateEntryBytes+1 == entries && size%maxLogicalStateEntryBytes >= maxLogicalStateEntryBytes-2 ||
		entries == 1 && (size == 309 || size == 310 || [32]byte(prefix.Intent()[432:]) == sha3.Sum256([]byte(canonicalUTXOEmptyDomain)))
}
