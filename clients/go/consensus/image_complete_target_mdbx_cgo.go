//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"math/big"
	"slices"
	"time"
)

type (
	// imageCompleteTargetVerdict names the four outcomes of comparing a stored original record against a protected header path.
	imageCompleteTargetVerdict uint8

	// imageCompleteTargetResult carries one verdict and, for a refused lookup, whether the source failed and the exact cause.
	imageCompleteTargetResult struct {
		verdict    imageCompleteTargetVerdict
		fromSource bool
		cause      error
	}

	// imageCompleteTargetIdentity holds the chain identities and minimum chainwork compared before any lookup (RUBIN_L1_CANONICAL.md Section 23).
	imageCompleteTargetIdentity struct {
		chainID, genesisHash, lawPinDigest, releasePinDigest [32]byte
		minChainWork                                         [40]byte
	}

	// imageCompleteTargetRecord holds the compared original identities, pin, base and target fields (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
	imageCompleteTargetRecord struct {
		identity               imageCompleteTargetIdentity
		pinHeight              uint64
		pinHash                [32]byte
		baseHeight             uint64
		baseHash, baseUTXORoot [32]byte
		targetHeight           uint64
		targetHash             [32]byte
		targetWork             [40]byte
	}

	// imageCompleteTargetPath holds the issuer's protected path facts together with the raw 148-byte base header.
	imageCompleteTargetPath struct {
		record     imageCompleteTargetRecord
		baseHeader [Initial148HeaderBytes]byte
	}

	// imageCompleteTargetPoll pairs the protected header source, attempt-start guard incarnation and nonreplenishing grant.
	imageCompleteTargetPoll struct {
		source      ImageCompleteHistorySourceV1
		grant       *imageHistoryGrantState
		incarnation uint64
	}

	// imageCompleteTargetCheck binds one poll call's context and done channel for step-ordered liveness checks.
	imageCompleteTargetCheck struct {
		imageCompleteTargetPoll
		ctx  context.Context
		done <-chan struct{}
	}

	// imageTargetBoundHeader is one verified header whose own hash matches the path facts and may disprove a stored record.
	imageTargetBoundHeader struct {
		height   uint64
		hash     [32]byte
		utxoRoot [32]byte
		hasWork  bool
		work     [40]byte
		workAt   uint64
	}

	// imageCompleteTargetAttempt holds immutable bound-base state established before history verification for reuse in comparison.
	imageCompleteTargetAttempt struct {
		path      imageCompleteTargetPath
		poll      imageCompleteTargetPoll
		baseFact  ImageCompleteHeaderFactV1
		baseHdr   Initial148Header
		boundBase imageTargetBoundHeader
	}

	// imageTargetCompareState holds per-comparison bound headers and the header below the tip height.
	imageTargetCompareState struct {
		path     imageCompleteTargetPath
		stored   imageCompleteTargetRecord
		bound    [3]imageTargetBoundHeader
		count    int
		prevHash [32]byte
		prevWork [40]byte
		prevErr  error
	}
)

const (
	imageCompleteTargetMatch imageCompleteTargetVerdict = iota + 1
	imageCompleteTargetWrong
	imageCompleteTargetLocal
	imageCompleteTargetRefused
)

var (
	imageTargetLookupCost = ImageCompleteHistoryBudgetV1{HeaderLookups: 1, Work: 1}
	imageTargetJudgeCost  = ImageCompleteHistoryBudgetV1{HashBytes: Initial148HeaderBytes, Comparisons: 1, Work: 1}
)

// imageTargetRefused constructs a refused lookup result preserving source origin and exact cause.
func imageTargetRefused(cause error, fromSource bool) imageCompleteTargetResult {
	return imageCompleteTargetResult{verdict: imageCompleteTargetRefused, fromSource: fromSource, cause: cause}
}

// check polls context cancellation, source guard liveness and incarnation, then grant deadline with post-callback rechecks (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (p imageCompleteTargetPoll) check(ctx context.Context) error {
	c := imageCompleteTargetCheck{imageCompleteTargetPoll: p, ctx: ctx, done: ctx.Done()}
	return imageHistorySteps(c.canceled, c.guarded, c.canceled, c.timely, c.canceled, c.guarded, c.ended)
}

// canceled refuses when ctx already carries a cancellation or deadline error.
func (c imageCompleteTargetCheck) canceled() error {
	if err := c.ctx.Err(); err != nil {
		return refuseImageHistory(imageHistoryCanceled, err)
	}
	return nil
}

// guarded refuses when the source guard is no longer current or its incarnation changed since attempt start.
func (c imageCompleteTargetCheck) guarded() error {
	if !c.source.GuardCurrentV1() || c.source.IncarnationV1() != c.incarnation {
		return refuseImageHistory(imageHistoryStaleGuard, nil)
	}
	return nil
}

// timely refuses when the grant clock has reached or passed the attempt deadline.
func (c imageCompleteTargetCheck) timely() error {
	if !c.grant.clock().Before(c.grant.balance.deadline) {
		return refuseImageHistory(imageHistoryCanceled, context.DeadlineExceeded)
	}
	return nil
}

// ended polls the pre-captured done channel and system clock after the final callback without calling foreign code unless done is closed.
func (c imageCompleteTargetCheck) ended() error {
	select {
	case <-c.done:
		return refuseImageHistory(imageHistoryCanceled, c.ctx.Err())
	default:
	}
	if !time.Now().Before(c.grant.balance.deadline) {
		return refuseImageHistory(imageHistoryCanceled, context.DeadlineExceeded)
	}
	return nil
}

// lookup executes one paid header lookup in fixed order: poll, first debit, source call, poll, second debit (RUBIN_COMPACT_BLOCKS.md Section 10).
func (p imageCompleteTargetPoll) lookup(ctx context.Context, height uint64) (ImageCompleteHeaderFactV1, imageCompleteTargetResult) {
	if err := p.check(ctx); err != nil {
		return ImageCompleteHeaderFactV1{}, imageTargetRefused(err, false)
	}
	if err := p.grant.admit(imageTargetLookupCost, true); err != nil {
		return ImageCompleteHeaderFactV1{}, imageTargetRefused(err, false)
	}
	fact, err := p.source.QualifiedHeaderAtV1(height)
	if err != nil {
		return ImageCompleteHeaderFactV1{}, imageTargetRefused(err, true)
	}
	if err := p.check(ctx); err != nil {
		return ImageCompleteHeaderFactV1{}, imageTargetRefused(err, false)
	}
	if err := p.grant.admit(imageTargetJudgeCost, true); err != nil {
		return ImageCompleteHeaderFactV1{}, imageTargetRefused(err, false)
	}
	return fact, imageCompleteTargetResult{}
}

// bindImageCompleteTargetBase verifies expectedBaseHeight against the tip height, performs one paid lookup at the path base height and binds the base header.
func bindImageCompleteTargetBase(
	ctx context.Context,
	path imageCompleteTargetPath,
	expectedBaseHeight uint64,
	source ImageCompleteHistorySourceV1,
	incarnation uint64,
	grant *ImageCompleteHistoryGrantV1,
) (*imageCompleteTargetAttempt, imageCompleteTargetResult) {
	if expectedBaseHeight > path.record.targetHeight {
		return nil, imageCompleteTargetResult{verdict: imageCompleteTargetLocal}
	}
	poll := imageCompleteTargetPoll{source: source, grant: grant.state, incarnation: incarnation}
	fact, refused := poll.lookup(ctx, path.record.baseHeight)
	if refused.verdict != 0 {
		return nil, refused
	}
	hdr, bound, ok := bindImageTargetBaseHeader(path, fact)
	if !ok {
		return nil, imageCompleteTargetResult{verdict: imageCompleteTargetLocal}
	}
	attempt := &imageCompleteTargetAttempt{
		path:      path,
		poll:      poll,
		baseFact:  fact,
		baseHdr:   hdr,
		boundBase: bound,
	}
	return attempt, imageCompleteTargetResult{verdict: imageCompleteTargetMatch}
}

// bindImageTargetBaseHeader checks that the looked-up base header matches the raw bytes, own hash and UTXO root of the path facts.
func bindImageTargetBaseHeader(path imageCompleteTargetPath, fact ImageCompleteHeaderFactV1) (Initial148Header, imageTargetBoundHeader, bool) {
	hash, hashErr := Initial148BlockHash(fact.RawHeader[:])
	hdr, hdrErr := ParseInitial148HeaderBytes(fact.RawHeader[:])
	if !allImageChecks(hashErr == nil, hdrErr == nil, fact.RawHeader == path.baseHeader, hash == path.record.baseHash, hdr.UtxoRoot == path.record.baseUTXORoot) {
		return Initial148Header{}, imageTargetBoundHeader{}, false
	}
	return hdr, imageTargetBoundHeader{height: path.record.baseHeight, hash: hash, utxoRoot: hdr.UtxoRoot}, true
}

// compare compares a stored original record against the bound attempt's path facts without mutating the attempt (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func (a *imageCompleteTargetAttempt) compare(ctx context.Context, stored imageCompleteTargetRecord) imageCompleteTargetResult {
	rec := a.path.record
	if stored.identity != rec.identity {
		return imageCompleteTargetResult{verdict: imageCompleteTargetLocal}
	}
	if stored == rec {
		return imageCompleteTargetResult{verdict: imageCompleteTargetMatch}
	}
	state := imageTargetCompareState{
		path:     a.path,
		stored:   stored,
		bound:    [3]imageTargetBoundHeader{a.boundBase},
		count:    1,
		prevHash: a.boundBase.hash,
		prevWork: a.baseFact.CumulativeChainwork,
	}
	if imageTargetBoundDisproves(state.bound[:state.count], stored) {
		return imageCompleteTargetResult{verdict: imageCompleteTargetWrong}
	}
	heights, n := imageTargetLookupHeights(rec.pinHeight, rec.baseHeight, rec.targetHeight)
	for _, height := range heights[:n] {
		fact, refused := a.poll.lookup(ctx, height)
		if refused.verdict != 0 {
			return refused
		}
		if done, verdict := state.apply(height, fact); done {
			return imageCompleteTargetResult{verdict: verdict}
		}
	}
	return state.finishBaseTip(a.baseHdr, a.baseFact)
}

// finishBaseTip validates cumulative tip work when the path base height equals the tip height, then returns wrong or local.
func (s *imageTargetCompareState) finishBaseTip(baseHdr Initial148Header, baseFact ImageCompleteHeaderFactV1) imageCompleteTargetResult {
	rec := s.path.record
	if rec.baseHeight != rec.targetHeight {
		return imageCompleteTargetResult{verdict: imageCompleteTargetLocal}
	}
	if !s.validTip(s.bound[0].hash, baseHdr, baseFact) {
		return imageCompleteTargetResult{verdict: imageCompleteTargetLocal}
	}
	s.markPrevWork()
	s.bound[0].hasWork, s.bound[0].work, s.bound[0].workAt = true, rec.targetWork, rec.targetHeight
	if imageTargetBoundDisproves(s.bound[:s.count], s.stored) {
		return imageCompleteTargetResult{verdict: imageCompleteTargetWrong}
	}
	return imageCompleteTargetResult{verdict: imageCompleteTargetLocal}
}

// imageTargetLookupHeights returns the sorted distinct heights among pin, targetHeight-1 and targetHeight excluding baseHeight.
func imageTargetLookupHeights(pinHeight, baseHeight, targetHeight uint64) ([3]uint64, int) {
	var heights [3]uint64
	n := 0
	for _, cand := range [3]uint64{pinHeight, targetHeight - 1, targetHeight} {
		if cand == baseHeight || slices.Contains(heights[:n], cand) {
			continue
		}
		heights[n] = cand
		n++
	}
	slices.Sort(heights[:n])
	return heights, n
}

// apply records the header below the tip height, binds pin or tip headers and judges all bound headers after each addition.
func (s *imageTargetCompareState) apply(height uint64, fact ImageCompleteHeaderFactV1) (bool, imageCompleteTargetVerdict) {
	rec := s.path.record
	hash, hashErr := Initial148BlockHash(fact.RawHeader[:])
	if height == rec.targetHeight-1 {
		s.prevHash, s.prevWork, s.prevErr = hash, fact.CumulativeChainwork, hashErr
	}
	if height != rec.pinHeight && height != rec.targetHeight {
		return false, 0
	}
	bh, ok := s.bindHeight(height, hash, hashErr, fact)
	if !ok {
		return true, imageCompleteTargetLocal
	}
	s.bound[s.count] = bh
	s.count++
	if imageTargetBoundDisproves(s.bound[:s.count], s.stored) {
		return true, imageCompleteTargetWrong
	}
	return false, 0
}

// bindHeight checks a looked-up header at the pin or tip height against the path facts before treating it as bound.
func (s *imageTargetCompareState) bindHeight(height uint64, hash [32]byte, hashErr error, fact ImageCompleteHeaderFactV1) (imageTargetBoundHeader, bool) {
	rec := s.path.record
	hdr, hdrErr := ParseInitial148HeaderBytes(fact.RawHeader[:])
	if !allImageChecks(hashErr == nil, hdrErr == nil, height != rec.pinHeight || hash == rec.pinHash) {
		return imageTargetBoundHeader{}, false
	}
	bh := imageTargetBoundHeader{height: height, hash: hash, utxoRoot: hdr.UtxoRoot}
	if height == rec.targetHeight {
		if !s.validTip(hash, hdr, fact) {
			return imageTargetBoundHeader{}, false
		}
		s.markPrevWork()
		bh.hasWork, bh.work, bh.workAt = true, rec.targetWork, rec.targetHeight
	}
	return bh, true
}

// markPrevWork records the checked cumulative work at targetHeight-1 on every already-bound header at or below targetHeight-1.
func (s *imageTargetCompareState) markPrevWork() {
	prevHeight := s.path.record.targetHeight - 1
	for i := range s.count {
		if s.bound[i].height <= prevHeight {
			s.bound[i].hasWork, s.bound[i].work, s.bound[i].workAt = true, s.prevWork, prevHeight
		}
	}
}

// validTip checks the tip header hash, parent link to targetHeight-1 and checked cumulative work against the path tip facts (RUBIN_L1_CANONICAL.md Section 23).
func (s *imageTargetCompareState) validTip(hash [32]byte, hdr Initial148Header, fact ImageCompleteHeaderFactV1) bool {
	rec := s.path.record
	blockWork, workErr := WorkFromTarget(hdr.Target)
	if !allImageChecks(
		hash == rec.targetHash, hdr.PrevBlockHash == s.prevHash, s.prevErr == nil, workErr == nil,
		validImageWork40(s.prevWork), possibleImageWork(rec.targetHeight-1, s.prevWork), fact.CumulativeChainwork == rec.targetWork,
	) {
		return false
	}
	total := new(big.Int).SetBytes(s.prevWork[:])
	total.Add(total, blockWork)
	return total.Cmp(new(big.Int).SetBytes(rec.targetWork[:])) == 0
}

// imageTargetBoundDisproves reports whether one bound header or an ordered pair of bound headers disproves stored.
func imageTargetBoundDisproves(bound []imageTargetBoundHeader, stored imageCompleteTargetRecord) bool {
	for _, hi := range bound {
		if hi.disproves(stored) {
			return true
		}
		for _, lo := range bound {
			if imageTargetPairDisproves(lo, hi, stored) {
				return true
			}
		}
	}
	return false
}

// imageTargetPairDisproves reports whether stored names the higher bound header's hash while naming another hash at the lower bound header's height.
func imageTargetPairDisproves(lo, hi imageTargetBoundHeader, stored imageCompleteTargetRecord) bool {
	return lo.height < hi.height && stored.hasHash(hi.hash) && stored.mismatchesAt(lo.height, lo.hash)
}

// disproves reports whether stored gives bh's hash with another height, UTXO root or checked cumulative work.
func (bh imageTargetBoundHeader) disproves(stored imageCompleteTargetRecord) bool {
	if stored.pinHash == bh.hash && stored.pinHeight != bh.height {
		return true
	}
	if stored.baseHash == bh.hash && (stored.baseHeight != bh.height || stored.baseUTXORoot != bh.utxoRoot) {
		return true
	}
	return bh.disprovesTarget(stored)
}

// disprovesTarget reports whether stored gives bh's hash as target with another height or cumulative work ruled out by bh's checked work.
func (bh imageTargetBoundHeader) disprovesTarget(stored imageCompleteTargetRecord) bool {
	if stored.targetHash != bh.hash {
		return false
	}
	if stored.targetHeight != bh.height {
		return true
	}
	return bh.hasWork && !bh.workAllows(stored.targetWork)
}

// workAllows reports whether targetWork at bh.height is consistent with bh's checked cumulative work at bh.workAt (RUBIN_L1_CANONICAL.md Sections 10.3 and 23).
func (bh imageTargetBoundHeader) workAllows(targetWork [40]byte) bool {
	if bh.workAt == bh.height {
		return targetWork == bh.work
	}
	if !possibleImageWork(bh.height, targetWork) {
		return false
	}
	gap := new(big.Int).SetUint64(bh.workAt - bh.height)
	lo := new(big.Int).SetBytes(targetWork[:])
	hi := new(big.Int).Add(lo, new(big.Int).Lsh(gap, 256))
	lo.Add(lo, gap)
	checked := new(big.Int).SetBytes(bh.work[:])
	return checked.Cmp(lo) >= 0 && checked.Cmp(hi) <= 0
}

// hasHash reports whether stored names hash in its pin, base or target slot.
func (r imageCompleteTargetRecord) hasHash(hash [32]byte) bool {
	return r.pinHash == hash || r.baseHash == hash || r.targetHash == hash
}

// mismatchesAt reports whether stored assigns a hash other than hash to height in its pin, base or target slot.
func (r imageCompleteTargetRecord) mismatchesAt(height uint64, hash [32]byte) bool {
	for _, pair := range [3]struct {
		height uint64
		hash   [32]byte
	}{{r.pinHeight, r.pinHash}, {r.baseHeight, r.baseHash}, {r.targetHeight, r.targetHash}} {
		if pair.height == height && pair.hash != hash {
			return true
		}
	}
	return false
}
