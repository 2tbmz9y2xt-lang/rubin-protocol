//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"math"
	"math/bits"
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
)

type (
	// imageCompleteStage collects the OLD presence of the COMPLETE rows while the temporary reservation of its scope is held.
	imageCompleteStage struct {
		*imageHistoryScope
		heights  uint64 // of PRUNED, zero for ARCHIVE
		flags    []byte // two bits per height, nil for ARCHIVE and when no vector fits
		evidence bool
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
// derived to the stored checkpoint, which is not checked here. It refuses a bound below its record count, copies derived before the first foreign call,
// prepays its whole cost and calls grow once before it allocates by height. The descriptor owns its bytes, needs the grown reservation until its last pass,
// and keeps the source, the context and the grant balance. Any failure returns the zero descriptor and keeps the debits.
func (p *imageCompleteStage) publication(bound uint64, derived ImageCompleteDerivedV1, grow func(uint64) error) (mdbx.TreeImagePublicationV1, error) {
	if p.records() > bound {
		return mdbx.TreeImagePublicationV1{}, refuseImageHistory(imageHistoryCapacity, nil)
	}
	stream := &imageCompleteStream{current: derived.OriginalCurrentID, lag: derived.OriginalLagID}
	descriptor := stream.compose(p, derived)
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
	}, func() error { return stream.fill(p) }, func() error { return stream.sort(stream.less) })
	if err != nil {
		return mdbx.TreeImagePublicationV1{}, err
	}
	return descriptor, nil
}

// fill detaches the scope and binds the hash of every height to the qualified path. The scope of p keeps the error of a lookup that fails.
func (d *imageCompleteStream) fill(p *imageCompleteStage) error {
	facts := ImageCompletePlanInputV1{ExpectedOriginal: p.facts.ExpectedOriginal, Source: p.facts.Source}
	d.imageHistoryScope = &imageHistoryScope{ctx: p.ctx, facts: facts, grant: p.grant, done: p.done, incarnation: p.incarnation}
	d.flags, d.hashes, d.order = bytes.Clone(p.flags), make([][32]byte, p.heights), make([]uint32, p.heights)
	check := imageHistoryCheck{imageHistoryScope: d.imageHistoryScope}
	for i := range d.order {
		height := uint64(i)
		found := false
		if err := d.bind(&check, height, func() error { found = true; return p.live() }); err != nil {
			if !found {
				p.missed = err
			}
			return err
		}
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
// descriptor of d. The temporary reservation covers the copies until the growth.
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
