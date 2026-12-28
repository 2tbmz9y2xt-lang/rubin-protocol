//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"math/bits"
	"slices"
	"sync/atomic"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	imageCompletePasses       uint64 = 5 // four ordinary passes and one comparison after a possible crossing
	imageCompleteFixedBytes   uint64 = 4 * mdbx.MaxMetadataBytes
	imageCompleteVectorStep   uint64 = 65_536
	imageCompleteEvidencePad  uint64 = 93 // 53 fixed bytes of an evidence frame and the 40 of the tail cursor that COMPLETE adds to the stored authority
	imageCompleteMetaRecords  uint64 = 6
	imageCompleteHeaderChecks        = 1 + 2*imageCompletePasses // one at the fill, two in each pass

	imageHistoryReceipt        = "history receipt"
	imageHistoryLogicalCounter = "logical counter"
	imageHistoryRootBinding    = "root binding"
	imageHistoryEvidence       = "evidence"
)

type (
	// ImageCompleteOwnershipDutyV1 identifies one independent retention duty for a shared header hash or evidence ID with its owner (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageCompleteOwnershipDutyV1 struct {
		Digest [32]byte
		Owner  any
	}
	// ImageCompleteOwnershipViewV1 is an immutable authenticated view of independent shared-header and evidence retention duties bound to one Reader, database, attempt and pair (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageCompleteOwnershipViewV1 struct{ state *imageCompleteOwnershipState }
	imageCompleteOwnershipState  struct {
		reader            *mdbx.Reader
		databaseID        [32]byte
		attempt           any
		destination       ImageDestinationV1
		headers, evidence map[[32]byte][]any
	}
	// ImageCompletePlanRequestV1 carries the attempt input, history coverage receipt, walk request and outcome, ownership view, record bound and reservation grower for PlanImageCompleteMDBX (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	ImageCompletePlanRequestV1 struct {
		Input       *ImageCompletePlanInputV1
		Receipt     ImageCompleteHistoryCoverageV1
		WalkRequest ImageSeedWalkConfigV1
		WalkOutcome ImageSeedWalkOutcomeV1
		Ownership   ImageCompleteOwnershipViewV1
		RecordBound uint64
		Grow        func(uint64) error
	}
	imageCompletePlanner struct {
		imageHistoryCheck
		ownership *imageCompleteOwnershipState
		raw0x02   []byte
	}
	// imageCompleteStage collects the OLD presence of the COMPLETE rows while the temporary reservation of its scope is held.
	imageCompleteStage struct {
		*imageHistoryScope
		heights      uint64 // of PRUNED, zero for ARCHIVE
		flags        []byte // two bits per height, nil for ARCHIVE and when no vector fits
		evidence     bool
		missedHeight uint64 // height of a failed fill lookup, transient to preparation
		missed       error  // exact source error returned during fill
	}
	// imageCompleteStream owns every byte that Replay offers. Its scope has no Reader, no Account and no handle of the caller.
	imageCompleteStream struct {
		*imageHistoryScope
		passes       atomic.Uint64
		meta         [imageCompleteMetaRecords]mdbx.TreeImageRecordV1
		current, lag uint64
		hashes       [][32]byte // by height
		order        []uint32   // heights by unsigned hash
		flags        []byte
	}
	// imageCompletePass is one synchronous run of the stream with its own liveness poll.
	imageCompletePass struct {
		*imageCompleteStream
		poll  func() error
		yield func(mdbx.TreeImageRecordV1) error
	}
)

// checkImageCompleteBound refuses a zero record bound.
func checkImageCompleteBound(bound uint64) error {
	if bound == 0 {
		return refuseImageHistory(imageHistoryLimits, nil)
	}
	return nil
}

// stageComplete returns empty presence flags for the profile and base of the scope. A vector above its scratch share is not allocated: the publication of
// so many heights exceeds the lane.
func (s *imageHistoryScope) stageComplete() (*imageCompleteStage, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	stage, intent := &imageCompleteStage{imageHistoryScope: s}, s.facts.ExpectedOriginal.Intent
	if intent.Profile == mdbx.StorageProfileArchiveV1 {
		return stage, nil
	}
	if intent.Base.Height > math.MaxUint32 { // below it no size or cost of the publication can overflow
		return nil, refuseImageHistory(imageHistoryOverflow, nil)
	}
	stage.heights = intent.Base.Height + 1
	if size := (stage.heights + 3) / 4; size <= mdbx.MaxMetadataBytes {
		stage.flags = make([]byte, size)
	}
	return stage, nil
}

// mark records which checked rows of height OLD already holds: its index quartet and its shared header.
func (p *imageCompleteStage) mark(height uint64, quartet, header bool) {
	if p.flags == nil {
		return
	}
	if quartet {
		p.flags[height/4] |= 1 << (height % 4 * 2)
	}
	if header {
		p.flags[height/4] |= 2 << (height % 4 * 2)
	}
}

// prepayCompleteLaw admits one DeriveImageCompleteV1 call on the stored checkpoint payload and the stored authority: three frontier folds, one evidence
// frame and one supply calculation.
func (s *imageHistoryScope) prepayCompleteLaw(payload, authority []byte) error {
	fold := max(19, 121*min(imageHistoryMaxLevels, uint64(len(payload))/34))
	cost := ImageCompleteHistoryBudgetV1{HashBytes: 3*fold + uint64(len(authority)) + imageCompleteEvidencePad, Comparisons: 1, Work: imageSupplyStride + 1}
	return s.dispatch(cost, true, func() error { return nil })
}

func (p *imageCompleteStage) records() uint64 { return imageCompleteMetaRecords + 2*p.heights }

// reservation returns the bytes that the stream holds: a fixed part with the flags and payloads, the hashes and the permutation.
func (p *imageCompleteStage) reservation() uint64 {
	vector := func(bytes uint64) uint64 {
		return (bytes + imageCompleteVectorStep - 1) / imageCompleteVectorStep * imageCompleteVectorStep
	}
	return imageCompleteFixedBytes + vector(32*p.heights) + vector(4*p.heights)
}

// cost bounds the fill, the sort with its validation and five passes. Building the heap and taking n entries from it compare at most
// 2*n*bits.Len64(n) times. The work of the native update on the offers is not in it.
func (p *imageCompleteStage) cost() ImageCompleteHistoryBudgetV1 {
	n := p.heights
	checks, order := imageCompleteHeaderChecks*n, 2*n*uint64(bits.Len64(n))+n // #nosec G115 -- a bit length is at most 64.
	return ImageCompleteHistoryBudgetV1{
		HeaderLookups: checks, HashBytes: checks * mdbx.Initial148HeaderBytes,
		Comparisons: checks + order, Work: 2*checks + order + imageCompletePasses*p.records(),
	}
}

// publication returns the COMPLETE descriptor of derived (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). The caller must have bound the facts of the scope and
// derived to the stored checkpoint, which is not checked here. It refuses a bound below its record count, prepays its whole cost, calls grow once and only
// then copies derived and the stage and allocates by height. No callback may reach derived or the stage before the return. The descriptor owns its bytes,
// needs the grown reservation until its last pass, and keeps the source, the context and the grant balance. It serves one UpdateImageV1 call. Any failure
// returns the zero descriptor and keeps the debits.
func (p *imageCompleteStage) publication(bound uint64, derived ImageCompleteDerivedV1, grow func(uint64) error) (mdbx.TreeImagePublicationV1, error) {
	if p.records() > bound {
		return mdbx.TreeImagePublicationV1{}, refuseImageHistory(imageHistoryCapacity, nil)
	}
	stream := &imageCompleteStream{current: derived.OriginalCurrentID, lag: derived.OriginalLagID}
	var descriptor mdbx.TreeImagePublicationV1
	err := imageHistorySteps(func() error {
		return p.dispatch(p.cost(), true, func() error {
			err := grow(p.reservation())
			if err == nil {
				return nil
			}
			if mdbx.IsOperationReservationCapacity(err) {
				return refuseImageHistory(imageHistoryCapacity, err)
			}
			return refuseImageHistory(imageHistoryInvalidInput, err)
		})
	}, func() error {
		descriptor = stream.compose(p, derived)
		return stream.fill(p)
	}, func() error { return stream.sort(stream.less) })
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return descriptor, nil
}

// fill detaches the scope and binds the hash of every height to the qualified path.
func (d *imageCompleteStream) fill(p *imageCompleteStage) error {
	facts := ImageCompletePlanInputV1{ExpectedOriginal: p.facts.ExpectedOriginal, Source: p.facts.Source}
	d.imageHistoryScope = &imageHistoryScope{ctx: p.ctx, facts: facts, grant: p.grant, done: p.done, incarnation: p.incarnation}
	d.flags, d.hashes, d.order = bytes.Clone(p.flags), make([][32]byte, p.heights), make([]uint32, p.heights)
	check := imageHistoryCheck{imageHistoryScope: d.imageHistoryScope}
	for i := range d.order {
		height := uint64(i)
		fact, err := d.facts.Source.QualifiedHeaderAtV1(height)
		if err != nil {
			p.missedHeight, p.missed = height, err
			return err
		}
		if err := p.live(); err != nil {
			return err
		}
		if err := check.binds(height, fact); err != nil {
			return err
		}
		check.fact = fact
		d.hashes[i], d.order[i] = check.fact.Hash, uint32(height) // #nosec G115 -- stageComplete bounds the heights.
	}
	return nil
}

// bind looks up the header at height, polls and checks it against the header that check bound before.
func (d *imageCompleteStream) bind(check *imageHistoryCheck, height uint64, poll func() error) error {
	fact, err := d.lookup(height, poll)
	if err != nil {
		return err
	}
	if err := check.binds(height, fact); err != nil {
		return err
	}
	check.fact = fact
	return nil
}

// lookup returns an error of the source itself before it polls.
func (d *imageCompleteStream) lookup(height uint64, poll func() error) (ImageCompleteHeaderFactV1, error) {
	fact, err := d.facts.Source.QualifiedHeaderAtV1(height)
	if err != nil {
		return ImageCompleteHeaderFactV1{}, err
	}
	return fact, poll()
}

// sort orders the heights by less with an in-place heapsort and refuses two heights with one hash.
func (d *imageCompleteStream) sort(less func(a, b uint32) bool) error {
	for root := len(d.order) / 2; root > 0; root-- {
		siftImageHeights(d.order, root-1, less)
	}
	for last := len(d.order) - 1; last > 0; last-- {
		d.order[0], d.order[last] = d.order[last], d.order[0]
		siftImageHeights(d.order[:last], 0, less)
	}
	for i := 1; i < len(d.order); i++ {
		if !less(d.order[i-1], d.order[i]) {
			return changedImageHeader(uint64(d.order[i]))
		}
	}
	return nil
}

// siftImageHeights moves the entry at root down until no child in heap is above it.
func siftImageHeights(heap []uint32, root int, less func(a, b uint32) bool) {
	for {
		child := 2*root + 1
		if child >= len(heap) {
			return
		}
		if child+1 < len(heap) && less(heap[child], heap[child+1]) {
			child++
		}
		if !less(heap[root], heap[child]) {
			return
		}
		heap[root], heap[child] = heap[child], heap[root]
		root = child
	}
}

// less compares the unsigned hashes of two heights.
func (d *imageCompleteStream) less(a, b uint32) bool {
	return bytes.Compare(d.hashes[a][:], d.hashes[b][:]) < 0
}

func changedImageHeader(height uint64) error {
	return imageHistoryContradiction(imageHistoryRow{known: true, height: height}, imageHistoryProtectedHeader)
}

// compose copies derived into the rank 0 records (three consultations, the retained counters, the new root bindings and the evidence) and into the
// descriptor of d.
func (d *imageCompleteStream) compose(p *imageCompleteStage, derived ImageCompleteDerivedV1) mdbx.TreeImagePublicationV1 {
	meta, summary := mdbx.TreeSchemaV1DBIs()[0], p.facts.TerminalSummary
	for i, key := range []byte{0x00, 0x01, 0x03} {
		d.meta[i] = mdbx.TreeImageRecordV1{Kind: 4, Consulted: mdbx.ConsultedRow{DBI: meta, Key: []byte{key}}}
	}
	counters := imagePairRecord(meta, 0x10, d.current, d.lag, mdbx.LogicalCounterValue(summary.LogicalBytes, summary.EntryCount))
	counters.Rows[0].BeforePresent, counters.Rows[1].BeforePresent = true, true
	bindings := imagePairRecord(meta, 0x11, d.current, d.lag, bytes.Clone(derived.CurrentRootBinding))
	bindings.Rows[1].Literal = bytes.Clone(derived.LagRootBinding)
	evidence := append([]byte{0x12}, derived.EvidenceID[:]...)
	d.meta[3], d.meta[4], d.meta[5] = counters, bindings, imageCompleteShared(0, evidence, p.evidence, bytes.Clone(derived.Evidence))
	return mdbx.TreeImagePublicationV1{Tag: 4, Authority: bytes.Clone(derived.Authority), RecordLimit: p.records(), Replay: d.replay}
}

func imageCompleteRow(rank uint8, key []byte, present bool, literal []byte) mdbx.Mutation {
	return mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[rank], Key: key, BeforePresent: present, AfterKind: mdbx.AfterLiteral, Literal: literal}
}

func imageCompleteShared(rank uint8, key []byte, present bool, literal []byte) mdbx.TreeImageRecordV1 {
	return mdbx.TreeImageRecordV1{Kind: 3, Rows: [4]mdbx.Mutation{imageCompleteRow(rank, key, present, literal)}}
}

// replay offers the same records on each of five passes and refuses a sixth. An entered pass is spent, however it ends. The fifth pass can follow a commit
// that crossed, so the context and the deadline no longer stop it (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.9).
func (d *imageCompleteStream) replay(_ *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
	pass := imageCompletePass{d, d.alive, yield}
	switch entry := d.passes.Add(1); {
	case entry > imageCompletePasses:
		return refuseImageHistory(imageHistoryCapacity, nil)
	case entry == imageCompletePasses:
		pass.poll = d.guarded
	}
	return imageHistorySteps(pass.poll, pass.offerMeta, pass.offerQuartets, pass.offerHeaders)
}

// alive makes the checks of live except that of the caller handles, which end before Replay.
func (d *imageCompleteStream) alive() error {
	return imageHistorySteps(d.canceled, d.guarded, d.canceled, d.timely, d.canceled, d.guarded, d.ended)
}

// offer returns an error of yield as is and does nothing after it.
func (p *imageCompletePass) offer(record mdbx.TreeImageRecordV1) error {
	if err := p.yield(record); err != nil {
		return err
	}
	return p.poll()
}

func (p *imageCompletePass) offerMeta() error {
	for _, record := range p.meta {
		if err := p.offer(record); err != nil {
			return err
		}
	}
	return nil
}

// offerQuartets offers the rank 2 and rank 7 rows of each height for CURRENT and LAG.
func (p *imageCompletePass) offerQuartets() error {
	check := imageHistoryCheck{imageHistoryScope: p.imageHistoryScope}
	for i, hash := range p.hashes {
		height := uint64(i)
		if err := p.bind(&check, height, p.poll); err != nil {
			return err
		}
		if check.fact.Hash != hash {
			return changedImageHeader(height)
		}
		if err := p.offer(p.quartet(height, check.fact)); err != nil {
			return err
		}
	}
	return nil
}

// quartet joins the presence bit of height. The key codecs refuse only generation zero, which no qualified destination has.
func (p *imageCompletePass) quartet(height uint64, fact ImageCompleteHeaderFactV1) mdbx.TreeImageRecordV1 {
	present := p.flags[height/4]>>(height%4*2)&1 != 0
	record := mdbx.TreeImageRecordV1{Kind: 2}
	for i, generation := range []uint64{p.current, p.lag} {
		index, _ := mdbx.HeightKey(generation, height)
		owner, _ := mdbx.CanonicalOwnerKey(generation, fact.Hash)
		record.Rows[i] = imageCompleteRow(2, index, present, mdbx.ChainValue(fact.Hash, fact.Parent, fact.CumulativeChainwork))
		record.Rows[2+i] = imageCompleteRow(7, owner, present, mdbx.CanonicalOwnerValue(height))
	}
	return record
}

// offerHeaders offers the shared headers by unsigned hash and joins each presence bit by the height of its header.
func (p *imageCompletePass) offerHeaders() error {
	for _, at := range p.order {
		height := uint64(at)
		fact, err := p.lookup(height, p.poll)
		if err != nil {
			return err
		}
		hash, _ := Initial148BlockHash(fact.RawHeader[:]) // a raw header has the exact width
		if hash != p.hashes[at] || fact.Height != height {
			return changedImageHeader(height)
		}
		present := p.flags[height/4]>>(height%4*2)&2 != 0
		if err := p.offer(imageCompleteShared(3, bytes.Clone(p.hashes[at][:]), present, fact.RawHeader[:])); err != nil {
			return err
		}
	}
	return nil
}

// NewImageCompleteOwnershipViewV1 builds an immutable authenticated view of independent shared-header and evidence retention duties for one Reader, database, attempt and destination pair (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
// It refuses a nil reader, invalid attempt, invalid destination, or zero or noncomparable duty owner.
func NewImageCompleteOwnershipViewV1(reader *mdbx.Reader, databaseID [32]byte, attempt any, destination ImageDestinationV1, headers, evidence []ImageCompleteOwnershipDutyV1) (ImageCompleteOwnershipViewV1, error) {
	if !allImageChecks(reader != nil, validImageHistoryAttempt(attempt), validImageDestination(destination, databaseID)) {
		return ImageCompleteOwnershipViewV1{}, refuseImageHistory(imageHistoryInvalidInput, nil)
	}
	hdrMap, err := cloneImageOwnershipDuties(headers)
	if err == nil {
		var evMap map[[32]byte][]any
		if evMap, err = cloneImageOwnershipDuties(evidence); err == nil {
			return ImageCompleteOwnershipViewV1{state: &imageCompleteOwnershipState{reader, databaseID, attempt, destination, hdrMap, evMap}}, nil
		}
	}
	return ImageCompleteOwnershipViewV1{}, err
}

// cloneImageOwnershipDuties copies duties into an immutable map and refuses zero or noncomparable owners.
func cloneImageOwnershipDuties(duties []ImageCompleteOwnershipDutyV1) (out map[[32]byte][]any, err error) {
	if len(duties) > 0 {
		out = make(map[[32]byte][]any, len(duties))
		for _, d := range duties {
			if !validImageHistoryAttempt(d.Owner) {
				return nil, refuseImageHistory(imageHistoryInvalidInput, nil)
			}
			out[d.Digest] = append(out[d.Digest], d.Owner)
		}
	}
	return out, nil
}

// matches reports whether v is authenticated for the Reader, database, destination and attempt of in.
func (v ImageCompleteOwnershipViewV1) matches(in *ImageCompletePlanInputV1) bool {
	if v.state == nil {
		return false
	}
	s := v.state
	return allImageChecks(s.reader == in.Reader, s.databaseID == in.DatabaseID, s.destination == in.ExpectedOriginal.Destination, validImageHistoryAttempt(in.Attempt)) && s.attempt == in.Attempt
}

func validImageCompletePlanRequest(req *ImageCompletePlanRequestV1) bool {
	return req != nil && req.Input != nil && req.Grow != nil && req.Ownership.matches(req.Input)
}

// freezeImageCompleteWalkOutcome detaches Top nodes and Mismatch bytes before any external callback runs.
func freezeImageCompleteWalkOutcome(out ImageSeedWalkOutcomeV1) ImageSeedWalkOutcomeV1 {
	out.Current.Top.Node, out.Lag.Top.Node = cloneImageHistoryPtr(out.Current.Top.Node), cloneImageHistoryPtr(out.Lag.Top.Node)
	if out.Mismatch != nil {
		m := *out.Mismatch
		m.Key = bytes.Clone(m.Key)
		out.Mismatch = &m
	}
	return out
}

// PlanImageCompleteMDBX validates request, record bound, ownership view and detached walk inputs before context or source calls, then under temporary reservation re-reads controls 0x00, 0x01, 0x03 and 0x02, matches and consumes an eligible history receipt once, prepays and runs DeriveImageCompleteV1, verifies 0x10/0x11, profile rows and 0x12, and returns the funded Tag 4 descriptor with zero writes (RUBIN_L1_CANONICAL.md Section 23; RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
// Any refusal returns a zero descriptor, failure evidence and the exact first error while preserving spent debits; an eligible receipt remains unspent on earlier qualification refusals and expires across copies once consumed.
func PlanImageCompleteMDBX(ctx context.Context, req *ImageCompletePlanRequestV1) (mdbx.TreeImagePublicationV1, *ImageCompleteHistoryFailureV1, error) {
	p := new(imageCompletePlanner)
	if !validImageCompletePlanRequest(req) {
		return p.fail(refuseImageHistory(imageHistoryInvalidInput, nil))
	}
	if err := checkImageCompleteBound(req.RecordBound); err != nil {
		return p.fail(err)
	}
	receipt, walkReq, walkOut, bound, grow := req.Receipt, req.WalkRequest, freezeImageCompleteWalkOutcome(req.WalkOutcome), req.RecordBound, req.Grow
	p.ownership = req.Ownership.state
	var publication mdbx.TreeImagePublicationV1
	err := imageHistorySteps(func() (err error) { p.imageHistoryScope, err = enterImageHistory(ctx, req.Input); return err }, p.opening, func() error {
		return p.hold(func() error {
			if err := imageHistorySteps(p.planControls, func() error { return p.consumeReceipt(receipt) }, func() error {
				return p.at(imageHistoryControlRow(2), p.prepayCompleteLaw(p.tree.Progress.Payload, p.raw0x02))
			}); err != nil {
				return err
			}
			derived, err := DeriveImageCompleteV1(ImageCompleteInputV1{
				StoredAuthority: p.tree, OuterIntent: p.facts.OuterIntent, ExpectedOriginal: p.facts.ExpectedOriginal,
				TerminalSummary: p.facts.TerminalSummary, WalkRequest: walkReq, WalkOutcome: walkOut,
			})
			if err != nil {
				return p.at(imageHistoryControlRow(2), err)
			}
			publication, err = p.priorAndBuild(bound, derived, grow)
			return err
		})
	})
	if err != nil {
		return p.fail(err)
	}
	return publication, nil, nil
}

// fail classifies the first failure of PlanImageCompleteMDBX and returns a zero descriptor.
func (p *imageCompletePlanner) fail(err error) (mdbx.TreeImagePublicationV1, *ImageCompleteHistoryFailureV1, error) {
	_ = p.at(imageHistoryRow{}, err)
	p.classify()
	return mdbx.TreeImagePublicationV1{}, p.failure, err
}

// planControls re-reads 0x00, 0x01, 0x03 and 0x02 in order and captures raw 0x02 bytes and decoded authority.
func (p *imageCompletePlanner) planControls() error {
	steps := [3]struct {
		key   byte
		want  []byte
		field string
	}{{0, mdbx.TreeSchemaVersionValue(), imageHistorySchemaVersion}, {1, p.config, imageHistoryOpeningConfig}, {3, p.facts.DatabaseID[:], imageHistoryDatabaseID}}
	for _, s := range steps {
		if err := p.expect(imageHistoryControlRow(s.key), s.want, s.field); err != nil {
			return err
		}
	}
	row := imageHistoryControlRow(2)
	return p.note(p.get(row, func(value []byte) (err error) {
		p.raw0x02 = value
		if p.tree, err = mdbx.DecodeTreeAuthorityV1(value); err != nil {
			return row.damage(imageHistoryAuthority, err)
		}
		return nil
	}))
}

func (p *imageCompletePlanner) receiptRefused() error {
	row := imageHistoryControlRow(2)
	return p.at(row, imageHistoryContradiction(row, imageHistoryReceipt))
}

// eligibleIssued returns the live scope of receipt when bound to the same handles, attempt and incarnation.
func (p *imageCompletePlanner) eligibleIssued(receipt ImageCompleteHistoryCoverageV1) *imageHistoryScope {
	if receipt.use == nil {
		return nil
	}
	issued := receipt.use.scope.Load()
	if issued == nil || issued.issued == nil {
		return nil
	}
	if !allImageChecks(p.facts.Reader == issued.facts.Reader, p.facts.Account == issued.facts.Account,
		p.account == issued.account, p.facts.Grant == issued.facts.Grant, p.grant == issued.grant,
		p.incarnation == issued.incarnation) || p.facts.Attempt != issued.facts.Attempt {
		return nil
	}
	return issued
}

// consumeReceipt checks receipt identity and exact match, then spends the receipt once before derivation.
func (p *imageCompletePlanner) consumeReceipt(receipt ImageCompleteHistoryCoverageV1) error {
	issued := p.eligibleIssued(receipt)
	if issued == nil {
		return p.receiptRefused()
	}
	exact := allImageChecks(receipt.MatchesScope(&p.facts), imageCompletePtrEqual(p.facts.OuterIntent, issued.facts.OuterIntent),
		imageCompleteSummaryEqual(p.facts.TerminalSummary, issued.facts.TerminalSummary),
		imageTreeAuthorityEqual(p.tree, issued.issued.tree))
	if err := p.live(); err != nil {
		return p.at(imageHistoryControlRow(2), err)
	}
	if !exact {
		if err := imageHistorySteps(p.original, p.summary, p.finished); err != nil {
			return err
		}
		return p.receiptRefused()
	}
	return p.spendReceipt(receipt, issued)
}

// spendReceipt runs the funded checkpoint match and expires receipt once on exact match.
func (p *imageCompletePlanner) spendReceipt(receipt ImageCompleteHistoryCoverageV1, issued *imageHistoryScope) error {
	matched, err := p.matchCompleteCheckpoint(receipt, issued.issued.stored, issued.issued.tree.Progress.Payload)
	if err != nil {
		return p.at(imageHistoryControlRow(2), err)
	}
	if !matched || !receipt.expire() {
		return p.receiptRefused()
	}
	p.stored = issued.issued.stored
	return nil
}

// imageCompleteSummaryEqual compares every field of two terminal summaries by exact value.
func imageCompleteSummaryEqual(a, b ImageCompleteTerminalSummaryV1) bool {
	as, bs := a.AfterBaseSupply, b.AfterBaseSupply
	sameSupply := (as == nil) == (bs == nil)
	if sameSupply && as != nil {
		sameSupply = as.Cmp(bs) == 0
	}
	return allImageChecks(a.EntryCount == b.EntryCount, a.LogicalBytes == b.LogicalBytes, imageCompletePtrEqual(a.LastKey, b.LastKey),
		a.Frontier.LeafDigest == b.Frontier.LeafDigest, slices.Equal(a.Frontier.Levels, b.Frontier.Levels), a.UTXORoot == b.UTXORoot, imageCompleteTopEqual(a.Top, b.Top), sameSupply)
}

// imageTreeAuthorityEqual compares two decoded REPLAY authority envelopes and payloads by exact value.
func imageTreeAuthorityEqual(a, b mdbx.TreeAuthorityV1) bool {
	aa, ba := a.Authority, b.Authority
	sameBranch := (aa.ExcludedInvalidBranch == nil) == (ba.ExcludedInvalidBranch == nil)
	if sameBranch && aa.ExcludedInvalidBranch != nil {
		ab, bb := aa.ExcludedInvalidBranch, ba.ExcludedInvalidBranch
		sameBranch = allImageChecks(ab.FirstInvalidHeight == bb.FirstInvalidHeight, ab.FirstInvalidBlockHash == bb.FirstInvalidBlockHash, bytes.Equal(ab.ExactConsensusError, bb.ExactConsensusError))
	}
	sameIntent := (a.SourceIntent == nil) == (b.SourceIntent == nil)
	if sameIntent && a.SourceIntent != nil {
		sameIntent = a.SourceIntent.Kind == b.SourceIntent.Kind && bytes.Equal(a.SourceIntent.Payload, b.SourceIntent.Payload)
	}
	return allImageChecks(aa.Version == ba.Version, aa.ActiveProfile == ba.ActiveProfile, aa.B == ba.B, aa.U == ba.U,
		aa.ActiveGenerationID == ba.ActiveGenerationID, aa.NextGenerationID == ba.NextGenerationID, aa.Phase == ba.Phase, aa.Lifecycle == ba.Lifecycle,
		imageCompletePtrEqual(aa.Replay, ba.Replay), sameBranch, a.LagGenerationID == b.LagGenerationID, a.TargetLagGenerationID == b.TargetLagGenerationID,
		a.SourceKind == b.SourceKind, a.Progress.Kind == b.Progress.Kind, bytes.Equal(a.Progress.Payload, b.Progress.Payload), sameIntent)
}

// getOptional admits one point Get where only clean absence returns false and liveness is rechecked before return.
func (p *imageCompletePlanner) getOptional(row imageHistoryRow) (value []byte, present bool, err error) {
	row.key = bytes.Clone(row.key)
	f := &imageHistoryFailure{imageHistoryRow: row}
	err = p.point(func(reader *mdbx.Reader) error {
		var readErr error
		if value, present, readErr = reader.Get(mdbx.TreeSchemaV1DBIs()[row.rank], row.key); readErr != nil {
			err := f.native(readErr)
			if row.rank == 0 && f.localization == imageHistoryTargetIndex {
				f.localization = imageHistoryNonLocalizable
			}
			return err
		}
		return nil
	})
	if err != nil {
		return nil, false, p.note(f.finish(err))
	}
	return value, present, nil
}

// rowDamage records a damaged stored row with optional stored/qualified bytes and previous-height work.
func (p *imageCompletePlanner) rowDamage(row imageHistoryRow, field string, val, want []byte) error {
	f := row.damage(field, nil)
	f.value, f.want = val, bytes.Clone(want)
	if want != nil {
		f.below = p.below
	}
	return p.note(f, f)
}

// matchBytes compares val against want across consecutive 32-byte fields and records rowDamage on the first mismatch.
func (p *imageCompletePlanner) matchBytes(row imageHistoryRow, val, want []byte, fields ...string) error {
	if bytes.Equal(val, want) {
		return nil
	}
	part := 0
	for part < len(fields)-1 && bytes.HasPrefix(val, want[:32*(part+1)]) {
		part++
	}
	return p.rowDamage(row, fields[part], val, want)
}

// checkOptionalRow reads one optional shared header or evidence row and enforces exact equality or lawful absence.
func (p *imageCompletePlanner) checkOptionalRow(row imageHistoryRow, want []byte, field string, required bool) (bool, error) {
	val, present, err := p.getOptional(row)
	if err != nil {
		return false, err
	}
	if !present {
		if required {
			return false, p.rowDamage(row, imageHistoryMissingRow, nil, nil)
		}
		return false, nil
	}
	err = p.matchBytes(row, val, want, field)
	return err == nil, err
}

// priorAndBuild verifies prior counters, bindings, profile rows and evidence before constructing the funded Tag 4 publication.
func (p *imageCompletePlanner) priorAndBuild(bound uint64, derived ImageCompleteDerivedV1, grow func(uint64) error) (mdbx.TreeImagePublicationV1, error) {
	stage, err := p.stageComplete()
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, p.at(imageHistoryRow{}, err)
	}
	if err := imageHistorySteps(p.checkCounters, func() error {
		return p.checkTargetMeta(0x11, func(row imageHistoryRow, val []byte, present bool) error {
			if present {
				return p.rowDamage(row, imageHistoryRootBinding, val, nil)
			}
			return nil
		})
	}, func() error { return p.checkProfile(stage) }, func() error {
		p.below = [40]byte{}
		stage.evidence, err = p.checkOptionalRow(imageHistoryRow{key: append([]byte{0x12}, derived.EvidenceID[:]...)}, derived.Evidence, imageHistoryEvidence, len(p.ownership.evidence[derived.EvidenceID]) > 0)
		return err
	}); err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	publication, err := stage.publication(bound, derived, grow)
	if err != nil && stage.missed != nil {
		f := &imageHistoryFailure{imageHistoryRow: imageHistoryRow{known: true, height: stage.missedHeight}, imageHistoryVerdict: imageHistoryVerdict{origin: imageHistorySourceLookup, disposition: imageHistoryIncompleteRead}, cause: err}
		return mdbx.TreeImagePublicationV1{}, p.note(f, err)
	}
	return publication, p.at(imageHistoryRow{}, err)
}

// checkTargetMeta reads tag||BE(gen) for target CURRENT then LAG and applies check to each row.
func (p *imageCompletePlanner) checkTargetMeta(tag byte, check func(imageHistoryRow, []byte, bool) error) error {
	dest := p.facts.ExpectedOriginal.Destination
	for _, pair := range [2]struct {
		role ImageSeedRoleV1
		gen  uint64
	}{{ImageSeedRoleCurrentV1, dest.TargetCurrentID}, {ImageSeedRoleLagV1, dest.TargetLagID}} {
		row := imageHistoryRow{rank: 0, role: pair.role, generation: pair.gen, key: binary.BigEndian.AppendUint64([]byte{tag}, pair.gen)}
		val, present, err := p.getOptional(row)
		if err != nil {
			return err
		}
		if err := check(row, val, present); err != nil {
			return err
		}
	}
	return nil
}

// checkCounters requires 0x10 CURRENT then LAG equal to LogicalCounterValue(S, N); definite absence carries target-local candidate evidence.
func (p *imageCompletePlanner) checkCounters() error {
	want := mdbx.LogicalCounterValue(p.facts.TerminalSummary.LogicalBytes, p.facts.TerminalSummary.EntryCount)
	return p.checkTargetMeta(0x10, func(row imageHistoryRow, val []byte, present bool) error {
		if !present {
			f := &imageHistoryFailure{imageHistoryRow: row, imageHistoryVerdict: imageHistoryVerdict{imageHistoryStoredRow, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryTargetIndex}}
			return p.note(f, f)
		}
		return p.matchBytes(row, val, want, imageHistoryLogicalCounter)
	})
}

// checkProfile skips index scans for ARCHIVE and verifies PRUNED heights 0..b plus sparse prefix exhaustion.
func (p *imageCompletePlanner) checkProfile(stage *imageCompleteStage) error {
	if p.facts.ExpectedOriginal.Intent.Profile == mdbx.StorageProfileArchiveV1 {
		return nil
	}
	base := p.facts.ExpectedOriginal.Intent.Base.Height
	for height := range base + 1 {
		if err := p.checkPrunedHeight(stage, height); err != nil {
			return err
		}
	}
	return imageHistoryPairs(func(owner bool, role ImageSeedRoleV1) error { return p.exhaustSparse(owner, role, base) })
}

// checkPrunedHeight verifies the qualified header, quartet and shared header at height, then stages presence bits.
func (p *imageCompletePlanner) checkPrunedHeight(stage *imageCompleteStage, height uint64) error {
	if err := p.original148(height); err != nil {
		return err
	}
	quartet, err := p.checkQuartet(height)
	if err != nil {
		return err
	}
	header, err := p.checkOptionalRow(sharedImageHistoryRow(3, height, p.fact.Hash), p.fact.RawHeader[:], imageHistorySharedHeader, quartet || len(p.ownership.headers[p.fact.Hash]) > 0)
	if err == nil {
		stage.mark(height, quartet, header)
	}
	return err
}

// checkQuartet verifies rank 2 CURRENT/LAG and rank 7 CURRENT/LAG at height as one exact quartet or full absence.
func (p *imageCompletePlanner) checkQuartet(height uint64) (bool, error) {
	wantChain, wantOwner := mdbx.ChainValue(p.fact.Hash, p.fact.Parent, p.fact.CumulativeChainwork), mdbx.CanonicalOwnerValue(height)
	first, quartet := true, false
	err := imageHistoryPairs(func(owner bool, role ImageSeedRoleV1) error {
		row := p.indexRow(owner, role, height, p.fact.Hash)
		val, present, err := p.getOptional(row)
		if err != nil {
			return err
		}
		if first {
			first, quartet = false, present
		}
		return p.matchQuartetRow(row, val, present, quartet, wantChain, wantOwner)
	})
	return quartet, err
}

// matchQuartetRow checks presence consistency and exact bytes of one rank 2 or rank 7 quartet member.
func (p *imageCompletePlanner) matchQuartetRow(row imageHistoryRow, val []byte, present, quartet bool, wantChain, wantOwner []byte) error {
	if present != quartet {
		field := imageHistorySurplusRow
		if quartet {
			field = imageHistoryMissingRow
		}
		return p.rowDamage(row, field, nil, nil)
	}
	if !present {
		return nil
	}
	if row.rank == 7 {
		return p.matchBytes(row, val, wantOwner, imageHistoryOwnerHeight)
	}
	return p.matchBytes(row, val, wantChain, imageHistoryIndexHash, imageHistoryIndexParent, imageHistoryIndexWork)
}

// exhaustSparse drains one PRUNED rank 2 or rank 7 prefix, rejecting rows above base and inverse rows without matching rank 2 hashes.
func (p *imageCompletePlanner) exhaustSparse(owner bool, role ImageSeedRoleV1, base uint64) error {
	return p.note(p.stream(owner, role, func(ordinal uint64, stored mdbx.PrefixRow) error {
		height, hash := stored.Key[8:], stored.Value
		if owner {
			height, hash = stored.Value, stored.Key[8:]
		}
		row := p.indexRow(owner, role, binary.BigEndian.Uint64(height), [32]byte(hash))
		surplus := row.damage(imageHistorySurplusRow, nil)
		surplus.ordinal = ordinal
		if row.height > base {
			return surplus
		}
		if !owner {
			return nil
		}
		val, present, err := p.getOptional(p.indexRow(false, role, row.height, row.hash))
		if err != nil {
			return err
		}
		if !present || !bytes.HasPrefix(val, row.hash[:]) {
			return surplus
		}
		return nil
	}))
}
