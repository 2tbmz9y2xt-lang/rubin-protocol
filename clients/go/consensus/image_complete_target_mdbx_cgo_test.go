//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

var (
	errTargetAboveTip = errors.New("target test source height above tip")
	errTargetInjected = errors.New("target test source lookup error")
	targetPart1Cost   = historyBudget{HeaderLookups: 1, Work: 1}
	targetFullCost    = historyBudget{HeaderLookups: 1, HashBytes: 148, Comparisons: 1, Work: 2}
)

type targetTestRun struct {
	context.Context
	t               *testing.T
	parentCtx       context.Context
	cancel          context.CancelFunc
	ctxErr          error
	facts           []ImageCompleteHeaderFactV1
	maxHeight       uint64
	grant           *ImageCompleteHistoryGrantV1
	alias           ImageCompleteHistoryGrantV1
	now             time.Time
	deadline        time.Time
	incarnation     uint64
	revoked         bool
	returnFactOnErr bool
	lookups         []uint64
	spentAtLookup   []historyBudget
	calls           []string
	onLookup        func(height uint64, fact *ImageCompleteHeaderFactV1) error
	onGuard         func()
	onIncarnation   func()
	onClock         func()
}

func targetOneLookupCost() historyBudget {
	return targetFullCost
}

func targetLookupCosts(count uint64) historyBudget {
	return historyBudget{
		HeaderLookups: count * targetFullCost.HeaderLookups,
		HashBytes:     count * targetFullCost.HashBytes,
		Comparisons:   count * targetFullCost.Comparisons,
		Work:          count * targetFullCost.Work,
	}
}

func newTargetTestRun(t *testing.T, facts []ImageCompleteHeaderFactV1, maxHeight uint64, ceilings historyBudget) *targetTestRun {
	t.Helper()
	parent := t.Context()
	ctx, cancel := context.WithCancel(parent)
	t.Cleanup(cancel)
	r := &targetTestRun{
		Context:     ctx,
		t:           t,
		parentCtx:   parent,
		cancel:      cancel,
		facts:       facts,
		maxHeight:   maxHeight,
		now:         historyNow,
		deadline:    historyDeadline,
		incarnation: 7,
	}
	r.grant = newImageHistoryGrant(r.deadline, ceilings, r.clock)
	r.alias = *r.grant
	return r
}

func (r *targetTestRun) checkGrantMutexFree(site string) {
	if !r.alias.state.mu.TryLock() {
		panic(site + " invoked while grant mutex held")
	}
	r.alias.state.mu.Unlock()
}

func (r *targetTestRun) Done() <-chan struct{} {
	r.checkGrantMutexFree("context.Done")
	r.calls = append(r.calls, "done")
	return r.Context.Done()
}

func (r *targetTestRun) Err() error {
	r.checkGrantMutexFree("context.Err")
	r.calls = append(r.calls, "context")
	return r.ctxErr
}

func (r *targetTestRun) GuardCurrentV1() bool {
	r.checkGrantMutexFree("GuardCurrentV1")
	r.calls = append(r.calls, "guard")
	if r.onGuard != nil {
		r.onGuard()
	}
	return !r.revoked
}

func (r *targetTestRun) IncarnationV1() uint64 {
	r.checkGrantMutexFree("IncarnationV1")
	r.calls = append(r.calls, "incarnation")
	if r.onIncarnation != nil {
		r.onIncarnation()
	}
	return r.incarnation
}

func (r *targetTestRun) clock() time.Time {
	r.checkGrantMutexFree("clock")
	r.calls = append(r.calls, "clock")
	if r.onClock != nil {
		r.onClock()
	}
	return r.now
}

func (r *targetTestRun) QualifiedHeaderAtV1(height uint64) (ImageCompleteHeaderFactV1, error) {
	r.checkGrantMutexFree("QualifiedHeaderAtV1")
	r.spentAtLookup = append(r.spentAtLookup, r.alias.Spent())
	r.lookups = append(r.lookups, height)
	r.calls = append(r.calls, fmt.Sprintf("lookup:%d", height))
	if height > r.maxHeight || height >= uint64(len(r.facts)) {
		return ImageCompleteHeaderFactV1{}, errTargetAboveTip
	}
	fact := r.facts[height]
	if r.onLookup != nil {
		if err := r.onLookup(height, &fact); err != nil {
			if r.returnFactOnErr {
				return fact, err
			}
			return ImageCompleteHeaderFactV1{}, err
		}
	}
	return fact, nil
}

func (r *targetTestRun) clearLog() {
	r.lookups = nil
	r.spentAtLookup = nil
	r.calls = nil
}

func (r *targetTestRun) restore(incarnation uint64) {
	if r.cancel != nil {
		r.cancel()
	}
	r.Context, r.cancel = context.WithCancel(r.parentCtx)
	r.t.Cleanup(r.cancel)
	r.ctxErr = nil
	r.revoked = false
	r.returnFactOnErr = false
	r.incarnation = incarnation
	r.now = historyNow
	r.onLookup = nil
	r.onGuard = nil
	r.onIncarnation = nil
	r.onClock = nil
	r.clearLog()
}

func (r *targetTestRun) setRemaining(rem historyBudget) {
	spent := r.alias.state.balance.initial
	left := rem.counters()
	for i, c := range spent.counters() {
		*c -= *left[i]
	}
	r.alias.state.balance.spent = spent
}

func targetRecordFromIntent(in ImageSourceIntentV1) imageCompleteTargetRecord {
	return imageCompleteTargetRecord{
		identity: imageCompleteTargetIdentity{
			chainID:          in.Context.ChainID,
			genesisHash:      in.Context.GenesisHash,
			lawPinDigest:     in.Context.LawPinDigest,
			releasePinDigest: in.Context.ReleasePinDigest,
			minChainWork:     in.Context.MinChainWork,
		},
		pinHeight:    in.Context.PinHeight,
		pinHash:      in.Context.PinBlockHash,
		baseHeight:   in.Base.Height,
		baseHash:     in.Base.BlockHash,
		baseUTXORoot: in.Base.UTXORoot,
		targetHeight: in.Target.TipHeight,
		targetHash:   in.Target.TipHash,
		targetWork:   in.Target.CumulativeChainwork,
	}
}

func targetFixtureForPin(t *testing.T, w *historyTestWorld, pinHeight uint64) (imageCompleteTargetPath, imageCompleteTargetRecord, ImageSourceIntentV1) {
	t.Helper()
	intent := w.checkpoint.OriginalSourceIntent
	intent.Context.PinHeight = pinHeight
	intent.Context.PinBlockHash = w.facts[pinHeight].Hash
	logicalMDBXAssert(t, intent.Validate() == nil, "intent for pin %d invalid", pinHeight)
	rec := targetRecordFromIntent(intent)
	path := imageCompleteTargetPath{
		record:     rec,
		baseHeader: w.facts[rec.baseHeight].RawHeader,
	}
	return path, rec, intent
}

func targetFlipBit(in [32]byte) [32]byte {
	in[0] ^= 0x01
	return in
}

func targetAlternateHeader(t *testing.T, src ImageCompleteHeaderFactV1) ImageCompleteHeaderFactV1 {
	t.Helper()
	hdr, err := ParseInitial148HeaderBytes(src.RawHeader[:])
	logicalMDBXAssert(t, err == nil, "parse source header: %v", err)
	hdr.Nonce++
	raw := EncodeInitial148Header(hdr)
	hash, err := Initial148BlockHash(raw[:])
	logicalMDBXAssert(t, err == nil && hash != src.Hash && Initial148PowCheck(raw[:], hdr.Target) == nil, "alternate header invalid: %v", err)
	out := src
	out.Hash = hash
	out.RawHeader = raw
	return out
}

func assertTargetBalanceDelta(t *testing.T, alias ImageCompleteHistoryGrantV1, before, wantDelta historyBudget) {
	t.Helper()
	gotSpent := alias.Spent()
	wantSpent := historySum(before, wantDelta)
	logicalMDBXAssert(t, gotSpent == wantSpent, "grant spent = %+v, want %+v", gotSpent, wantSpent)
	gotRem := alias.Remaining()
	logicalMDBXAssert(t, historySum(gotSpent, gotRem) == alias.Initial(), "grant spent+remaining mismatch: %+v + %+v", gotSpent, gotRem)
}

func assertTargetLookupPreDebits(t *testing.T, got []historyBudget, before historyBudget, wantCount int) {
	t.Helper()
	logicalMDBXAssert(t, len(got) == wantCount, "pre-lookup debit count = %d, want %d", len(got), wantCount)
	for i, spent := range got {
		want := historySum(before, targetLookupCosts(uint64(i)), targetPart1Cost)
		logicalMDBXAssert(t, spent == want, "pre-lookup debit[%d] = %+v, want %+v", i, spent, want)
	}
}

func assertTargetCompareOutcome(
	t *testing.T,
	r *targetTestRun,
	attempt *imageCompleteTargetAttempt,
	stored imageCompleteTargetRecord,
	wantLookups []uint64,
	wantVerdict imageCompleteTargetVerdict,
) {
	t.Helper()
	before := r.alias.Spent()
	res := attempt.compare(r, stored)
	logicalMDBXAssert(t, slices.Equal(r.lookups, wantLookups), "compare lookups = %v, want %v", r.lookups, wantLookups)
	logicalMDBXAssert(t, res.verdict == wantVerdict && res.cause == nil && !res.fromSource, "compare result = %+v, want verdict %d", res, wantVerdict)
	assertTargetBalanceDelta(t, r.alias, before, targetLookupCosts(uint64(len(wantLookups))))
	assertTargetLookupPreDebits(t, r.spentAtLookup, before, len(wantLookups))
}

func assertTargetUnobstructedRepeat(t *testing.T, r *targetTestRun, attempt *imageCompleteTargetAttempt, stored imageCompleteTargetRecord, wantLookups []uint64) {
	t.Helper()
	assertTargetCompareOutcome(t, r, attempt, stored, wantLookups, imageCompleteTargetWrong)
}

func bindTargetBaseline(t *testing.T, r *targetTestRun, path imageCompleteTargetPath) *imageCompleteTargetAttempt {
	t.Helper()
	before := r.alias.Spent()
	attempt, res := bindImageCompleteTargetBase(r, path, path.record.baseHeight, r, r.incarnation, r.grant)
	logicalMDBXAssert(t, slices.Equal(r.lookups, []uint64{path.record.baseHeight}), "base binding lookups = %v, want [%d]", r.lookups, path.record.baseHeight)
	logicalMDBXAssert(t, res.verdict == imageCompleteTargetMatch && res.cause == nil && !res.fromSource && attempt != nil, "base binding result = %+v, attempt=%v", res, attempt != nil)
	assertTargetBalanceDelta(t, r.alias, before, targetOneLookupCost())
	assertTargetLookupPreDebits(t, r.spentAtLookup, before, 1)
	r.clearLog()
	return attempt
}

// TestImageCompleteTargetMatch verifies base binding and zero-lookup match across both profiles and the five pin heights.
func TestImageCompleteTargetMatch(t *testing.T) {
	pruned := completeBase720.world(t, 0xe1)
	archive := completeArchive.world(t, 0xe2)
	pinHeights := []uint64{100, 720, 15_000, 15_839, 15_840}
	for _, profile := range []struct {
		name string
		w    *historyTestWorld
	}{
		{"pruned", pruned},
		{"archive", archive},
	} {
		t.Run(profile.name, func(t *testing.T) {
			for _, pin := range pinHeights {
				t.Run(fmt.Sprintf("pin_%d", pin), func(t *testing.T) {
					path, stored, _ := targetFixtureForPin(t, profile.w, pin)
					r := newTargetTestRun(t, profile.w.facts, path.record.targetHeight, historyGenerousBudget())
					attempt := bindTargetBaseline(t, r, path)
					beforeCompare := r.alias.Spent()
					res := attempt.compare(r, stored)
					logicalMDBXAssert(t, len(r.lookups) == 0, "match compare lookups = %v, want empty", r.lookups)
					logicalMDBXAssert(t, res.verdict == imageCompleteTargetMatch && res.cause == nil && !res.fromSource, "match verdict = %+v", res)
					assertTargetBalanceDelta(t, r.alias, beforeCompare, historyBudget{})
					assertTargetLookupPreDebits(t, r.spentAtLookup, beforeCompare, 0)
					assertTargetBalanceDelta(t, r.alias, historyBudget{}, targetOneLookupCost())
				})
			}
		})
	}
}

type targetStoredCase struct {
	name         string
	pinHeight    uint64
	validateEdit bool
	editIntent   func(*ImageSourceIntentV1)
	editStored   func(*imageCompleteTargetRecord)
	failHeight   *uint64
	failLookups  bool
	wantLookups  []uint64
	wantVerdict  imageCompleteTargetVerdict
}

// TestImageCompleteTargetStoredRecord verifies stored-record comparison verdicts, lookup order and stopping rules.
func TestImageCompleteTargetStoredRecord(t *testing.T) {
	w := completeBase720.world(t, 0xe3)
	genHdr, genErr := ParseInitial148HeaderBytes(w.facts[0].RawHeader[:])
	logicalMDBXAssert(t, genErr == nil && genHdr.UtxoRoot != w.entries.root, "genesis root parse or distinctiveness: %v", genErr)
	pinHdr, pinErr := ParseInitial148HeaderBytes(w.facts[15_000].RawHeader[:])
	logicalMDBXAssert(t, pinErr == nil && pinHdr.UtxoRoot == w.entries.root, "pin 15000 root match: %v", pinErr)
	pin100Hdr, pin100Err := ParseInitial148HeaderBytes(w.facts[100].RawHeader[:])
	logicalMDBXAssert(t, pin100Err == nil && pin100Hdr.UtxoRoot == w.entries.root, "pin 100 root match: %v", pin100Err)
	tipHdr, tipErr := ParseInitial148HeaderBytes(w.facts[15_840].RawHeader[:])
	logicalMDBXAssert(t, tipErr == nil && tipHdr.UtxoRoot != [32]byte{}, "tip 15840 root parse or nonzero: %v", tipErr)
	work999 := imageCompleteWork40FromUint64(999)
	work15999 := imageCompleteWork40FromUint64(15_999)
	logicalMDBXAssert(t, w.facts[720].CumulativeChainwork != work999 && w.facts[15_000].CumulativeChainwork != work15999, "distinct unchecked work preconditions failed")
	work15842 := imageCompleteWork40FromUint64(15_842)
	work21602 := imageCompleteWork40FromUint64(21_602)
	work15840 := imageCompleteWork40FromUint64(15_840)
	work16561 := imageCompleteWork40FromUint64(16_561)
	work30961 := imageCompleteWork40FromUint64(30_961)
	height15839 := uint64(15_839)
	targetHeightWorkEdit := func(in *ImageSourceIntentV1) {
		in.Target.TipHeight = 15_841
		in.Target.CumulativeChainwork = work15842
	}
	targetWorkEdit := func(in *ImageSourceIntentV1) {
		in.Target.CumulativeChainwork = work21602
	}
	cases := []targetStoredCase{
		{
			name: "target_height_work_pin_100", pinHeight: 100, validateEdit: true,
			editIntent: targetHeightWorkEdit, wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "target_height_work_pin_720", pinHeight: 720, validateEdit: true,
			editIntent: targetHeightWorkEdit, wantLookups: []uint64{15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "target_height_work_pin_15000", pinHeight: 15_000, validateEdit: true,
			editIntent: targetHeightWorkEdit, wantLookups: []uint64{15_000, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "target_height_work_pin_15839", pinHeight: 15_839, validateEdit: true,
			editIntent: targetHeightWorkEdit, wantLookups: []uint64{15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "target_work_pin_15840", pinHeight: 15_840, validateEdit: true,
			editIntent: targetWorkEdit, wantLookups: []uint64{15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "target_work_pin_100", pinHeight: 100, validateEdit: true,
			editIntent: targetWorkEdit, wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "pin_hash_mismatch_pin_15000", pinHeight: 15_000,
			editStored:  func(rec *imageCompleteTargetRecord) { rec.pinHash = targetFlipBit(rec.pinHash) },
			wantLookups: []uint64{15_000, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "pin_height_mismatch_pin_15000", pinHeight: 15_000, validateEdit: true,
			editIntent:  func(in *ImageSourceIntentV1) { in.Context.PinHeight = 15_001 },
			failHeight:  &height15839,
			wantLookups: []uint64{15_000}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "base_height_mismatch", pinHeight: 100,
			editStored:  func(rec *imageCompleteTargetRecord) { rec.baseHeight = 721 },
			wantLookups: nil, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "base_root_mismatch", pinHeight: 100,
			editStored:  func(rec *imageCompleteTargetRecord) { rec.baseUTXORoot = targetFlipBit(rec.baseUTXORoot) },
			wantLookups: nil, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "base_hash_mismatch", pinHeight: 100,
			editStored:  func(rec *imageCompleteTargetRecord) { rec.baseHash = targetFlipBit(rec.baseHash) },
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "pin_other_valid_height_200", pinHeight: 100, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Context.PinHeight = 200
				in.Context.PinBlockHash = w.facts[200].Hash
			},
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "target_hash_mismatch", pinHeight: 100,
			editStored:  func(rec *imageCompleteTargetRecord) { rec.targetHash = targetFlipBit(rec.targetHash) },
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "target_hash_other_path_block_above_base", pinHeight: 100,
			editStored:  func(rec *imageCompleteTargetRecord) { rec.targetHash = w.facts[15_000].Hash },
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "target_hash_prev_block_not_bound", pinHeight: 100,
			editStored:  func(rec *imageCompleteTargetRecord) { rec.targetHash = w.facts[15_839].Hash },
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "identity_chain_id", pinHeight: 100,
			editStored:  func(rec *imageCompleteTargetRecord) { rec.identity.chainID = targetFlipBit(rec.identity.chainID) },
			wantLookups: nil, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "identity_genesis_hash", pinHeight: 100,
			editStored: func(rec *imageCompleteTargetRecord) {
				rec.identity.genesisHash = targetFlipBit(rec.identity.genesisHash)
			},
			wantLookups: nil, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "identity_law_pin_digest", pinHeight: 100, validateEdit: true,
			editIntent:  func(in *ImageSourceIntentV1) { in.Context.LawPinDigest = targetFlipBit(in.Context.LawPinDigest) },
			wantLookups: nil, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "identity_release_pin_digest", pinHeight: 100, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Context.ReleasePinDigest = targetFlipBit(in.Context.ReleasePinDigest)
			},
			wantLookups: nil, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "identity_min_chain_work", pinHeight: 100, validateEdit: true,
			editIntent:  func(in *ImageSourceIntentV1) { in.Context.MinChainWork = work15840 },
			wantLookups: nil, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "identity_before_target_mismatch", pinHeight: 100,
			editStored: func(rec *imageCompleteTargetRecord) {
				rec.identity.lawPinDigest = targetFlipBit(rec.identity.lawPinDigest)
				rec.targetHeight = 15_841
				rec.targetWork = work15842
			},
			failLookups: true, wantLookups: nil, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "identity_before_base_mismatch", pinHeight: 100,
			editStored: func(rec *imageCompleteTargetRecord) {
				rec.identity.lawPinDigest = targetFlipBit(rec.identity.lawPinDigest)
				rec.baseHeight = 721
				rec.baseUTXORoot = targetFlipBit(rec.baseUTXORoot)
			},
			failLookups: true, wantLookups: nil, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "target_height_only_mismatch", pinHeight: 100,
			editStored:  func(rec *imageCompleteTargetRecord) { rec.targetHeight = 15_841 },
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "pin_below_base_wrong_hash_proves_early", pinHeight: 100,
			editStored:  func(rec *imageCompleteTargetRecord) { rec.pinHash = targetFlipBit(rec.pinHash) },
			failHeight:  &height15839,
			wantLookups: []uint64{100}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "pin_bound_monotonic_work_disproves_target_work", pinHeight: 15_000,
			editStored: func(rec *imageCompleteTargetRecord) {
				rec.targetHeight = 15_000
				rec.targetHash = w.facts[15_000].Hash
				rec.targetWork = work15999
			},
			wantLookups: []uint64{15_000, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "base_bound_monotonic_work_disproves_target_work", pinHeight: 100,
			editStored: func(rec *imageCompleteTargetRecord) {
				rec.targetHeight = 720
				rec.targetHash = w.facts[720].Hash
				rec.targetWork = work999
			},
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "pin_genesis_root_matches_stored_base", pinHeight: 0,
			editStored: func(rec *imageCompleteTargetRecord) {
				rec.baseHeight = 0
				rec.baseHash = w.facts[0].Hash
				rec.baseUTXORoot = genHdr.UtxoRoot
				rec.targetHash = targetFlipBit(rec.targetHash)
			},
			wantLookups: []uint64{0, 15_839, 15_840}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "pin_genesis_root_mismatch_disproves_stored_base", pinHeight: 0,
			editStored: func(rec *imageCompleteTargetRecord) {
				rec.baseHeight = 0
				rec.baseHash = w.facts[0].Hash
			},
			failHeight:  &height15839,
			wantLookups: []uint64{0}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "pair_higher_in_pin_and_lower_mismatch_in_target", pinHeight: 15_840,
			editStored: func(rec *imageCompleteTargetRecord) {
				rec.targetHeight = 720
				rec.targetHash = targetFlipBit(rec.baseHash)
			},
			wantLookups: []uint64{15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "pin_hash_at_tip_wrong_height_disproves_stored_pin", pinHeight: 15_000, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Context.PinHeight = 15_001
				in.Context.PinBlockHash = w.facts[15_840].Hash
				in.Target.TipHash = targetFlipBit(w.facts[15_840].Hash)
			},
			wantLookups: []uint64{15_000, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "target_hash_at_pin_wrong_height_disproves_early", pinHeight: 15_000, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Context.PinHeight = 15_001
				in.Context.PinBlockHash = w.facts[15_001].Hash
				in.Target.TipHash = w.facts[15_000].Hash
			},
			failHeight:  &height15839,
			wantLookups: []uint64{15_000}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "base_hash_at_pin_wrong_height_disproves_early", pinHeight: 15_000,
			editStored: func(rec *imageCompleteTargetRecord) {
				rec.pinHeight = 15_001
				rec.pinHash = w.facts[15_001].Hash
				rec.baseHeight = 721
				rec.baseHash = w.facts[15_000].Hash
				rec.targetHash = targetFlipBit(rec.targetHash)
			},
			failHeight:  &height15839,
			wantLookups: []uint64{15_000}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "pin_hash_at_base_matching_path_pin_height_disproves_without_lookup", pinHeight: 15_000, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Context.PinBlockHash = w.facts[720].Hash
				in.Base.BlockHash = targetFlipBit(w.facts[720].Hash)
				in.Target.TipHash = targetFlipBit(w.facts[15_840].Hash)
			},
			failLookups: true, wantLookups: nil, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "base_hash_at_pin_matching_path_base_height_disproves_early", pinHeight: 100, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Context.PinBlockHash = targetFlipBit(w.facts[100].Hash)
				in.Base.BlockHash = w.facts[100].Hash
				in.Target.TipHash = targetFlipBit(w.facts[15_840].Hash)
			},
			failHeight:  &height15839,
			wantLookups: []uint64{100}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "base_hash_at_tip_matching_root_is_local", pinHeight: 100, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Base.Height = 15_840
				in.Base.BlockHash = w.facts[15_840].Hash
				in.Base.UTXORoot = tipHdr.UtxoRoot
				in.Target.TipHeight = 30_960
				in.Target.TipHash = targetFlipBit(w.facts[15_840].Hash)
				in.Target.CumulativeChainwork = work30961
			},
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "base_hash_at_tip_wrong_root_disproves", pinHeight: 100, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Base.Height = 15_840
				in.Base.BlockHash = w.facts[15_840].Hash
				in.Base.UTXORoot = targetFlipBit(tipHdr.UtxoRoot)
				in.Target.TipHeight = 30_960
				in.Target.TipHash = targetFlipBit(w.facts[15_840].Hash)
				in.Target.CumulativeChainwork = work30961
			},
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "base_hash_at_tip_wrong_height_disproves", pinHeight: 100, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Base.Height = 1_440
				in.Base.BlockHash = w.facts[15_840].Hash
				in.Base.UTXORoot = tipHdr.UtxoRoot
				in.Target.TipHeight = 16_560
				in.Target.TipHash = targetFlipBit(w.facts[15_840].Hash)
				in.Target.CumulativeChainwork = work16561
			},
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "pair_higher_in_pin_above_base_disproves_early", pinHeight: 15_000, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Base.BlockHash = targetFlipBit(w.facts[720].Hash)
				in.Target.TipHash = targetFlipBit(w.facts[15_840].Hash)
			},
			failHeight:  &height15839,
			wantLookups: []uint64{15_000}, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "lower_mismatch_without_higher_bound_hash_is_local", pinHeight: 100, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Base.BlockHash = targetFlipBit(w.facts[720].Hash)
				in.Target.TipHash = targetFlipBit(w.facts[15_840].Hash)
			},
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "target_hash_at_base_wrong_height_disproves_without_lookup", pinHeight: 100, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Base.BlockHash = targetFlipBit(w.facts[720].Hash)
				in.Target.TipHash = w.facts[720].Hash
			},
			failLookups: true, wantLookups: nil, wantVerdict: imageCompleteTargetWrong,
		},
		{
			name: "base_root_differs_without_matching_base_hash_is_local", pinHeight: 100, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Base.BlockHash = targetFlipBit(w.facts[720].Hash)
				in.Base.UTXORoot = targetFlipBit(w.entries.root)
				in.Target.TipHash = targetFlipBit(w.facts[15_840].Hash)
			},
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "target_work_differs_without_matching_target_hash_is_local", pinHeight: 100, validateEdit: true,
			editIntent: func(in *ImageSourceIntentV1) {
				in.Target.TipHash = targetFlipBit(w.facts[15_840].Hash)
				in.Target.CumulativeChainwork = work21602
			},
			wantLookups: []uint64{100, 15_839, 15_840}, wantVerdict: imageCompleteTargetLocal,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runTargetStoredCase(t, w, tc)
		})
	}
	t.Run("base_equals_tip_height", func(t *testing.T) {
		testTargetBaseAtTipAndBelowTip(t, w)
	})
	t.Run("identity_min_chain_work_higher_than_path", func(t *testing.T) {
		testTargetHigherMinChainWork(t, w)
	})
}

func runTargetStoredCase(t *testing.T, w *historyTestWorld, tc targetStoredCase) {
	t.Helper()
	path, stored, intent := targetFixtureForPin(t, w, tc.pinHeight)
	if tc.editIntent != nil {
		tc.editIntent(&intent)
		if tc.validateEdit {
			logicalMDBXAssert(t, intent.Validate() == nil, "edited intent invalid for %s", tc.name)
		}
		stored = targetRecordFromIntent(intent)
	}
	if tc.editStored != nil {
		tc.editStored(&stored)
	}
	r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
	attempt := bindTargetBaseline(t, r, path)
	if tc.failLookups {
		r.onLookup = func(uint64, *ImageCompleteHeaderFactV1) error { return errTargetInjected }
	} else if tc.failHeight != nil {
		failAt := *tc.failHeight
		r.onLookup = func(h uint64, _ *ImageCompleteHeaderFactV1) error {
			if h == failAt {
				return errTargetInjected
			}
			return nil
		}
	}
	before := r.alias.Spent()
	res := attempt.compare(r, stored)
	logicalMDBXAssert(t, slices.Equal(r.lookups, tc.wantLookups), "lookups = %v, want %v", r.lookups, tc.wantLookups)
	logicalMDBXAssert(t, res.verdict == tc.wantVerdict && res.cause == nil && !res.fromSource, "result = %+v, want verdict %d", res, tc.wantVerdict)
	assertTargetBalanceDelta(t, r.alias, before, targetLookupCosts(uint64(len(tc.wantLookups))))
	assertTargetLookupPreDebits(t, r.spentAtLookup, before, len(tc.wantLookups))
}

func testTargetBaseAtTipAndBelowTip(t *testing.T, w *historyTestWorld) {
	t.Helper()
	basePath, _, _ := targetFixtureForPin(t, w, 100)
	baseAtTip := basePath
	baseAtTip.record.targetHeight = 720
	baseAtTip.record.targetHash = w.facts[720].Hash
	baseAtTip.record.targetWork = w.facts[720].CumulativeChainwork
	r := newTargetTestRun(t, w.facts, 720, historyGenerousBudget())
	attempt := bindTargetBaseline(t, r, baseAtTip)
	wrongWork := baseAtTip.record
	wrongWork.targetWork = imageCompleteWork40FromUint64(900)
	assertTargetCompareOutcome(t, r, attempt, wrongWork, []uint64{100, 719}, imageCompleteTargetWrong)
	r.clearLog()
	otherPin := baseAtTip.record
	otherPin.pinHeight = 200
	otherPin.pinHash = w.facts[200].Hash
	assertTargetCompareOutcome(t, r, attempt, otherPin, []uint64{100, 719}, imageCompleteTargetLocal)

	baseBelowTip := basePath
	baseBelowTip.record.targetHeight = 721
	baseBelowTip.record.targetHash = w.facts[721].Hash
	baseBelowTip.record.targetWork = w.facts[721].CumulativeChainwork
	r2 := newTargetTestRun(t, w.facts, 721, historyGenerousBudget())
	attempt2 := bindTargetBaseline(t, r2, baseBelowTip)
	badWork := baseBelowTip.record
	badWork.targetWork = imageCompleteWork40FromUint64(900)
	assertTargetCompareOutcome(t, r2, attempt2, badWork, []uint64{100, 721}, imageCompleteTargetWrong)
}

func testTargetHigherMinChainWork(t *testing.T, w *historyTestWorld) {
	t.Helper()
	pathIntent := w.checkpoint.OriginalSourceIntent
	pathIntent.Context.PinHeight = 100
	pathIntent.Context.PinBlockHash = w.facts[100].Hash
	pathIntent.Context.MinChainWork = imageCompleteWork40FromUint64(15_840)
	logicalMDBXAssert(t, pathIntent.Validate() == nil, "path intent with lower min chain work invalid")
	path := imageCompleteTargetPath{
		record:     targetRecordFromIntent(pathIntent),
		baseHeader: w.facts[pathIntent.Base.Height].RawHeader,
	}
	storedIntent := pathIntent
	storedIntent.Context.MinChainWork = w.facts[15_840].CumulativeChainwork
	storedIntent.Target.TipHeight = 15_841
	storedIntent.Target.CumulativeChainwork = imageCompleteWork40FromUint64(15_842)
	logicalMDBXAssert(t, storedIntent.Validate() == nil, "stored intent with higher min chain work invalid")
	r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
	attempt := bindTargetBaseline(t, r, path)
	r.onLookup = func(uint64, *ImageCompleteHeaderFactV1) error { return errTargetInjected }
	assertTargetCompareOutcome(t, r, attempt, targetRecordFromIntent(storedIntent), nil, imageCompleteTargetLocal)
}

// TestImageCompleteTargetPathFacts verifies local contradictions in base binding and path-fact validation.
func TestImageCompleteTargetPathFacts(t *testing.T) {
	w := completeBase720.world(t, 0xe4)
	t.Run("base_binding", func(t *testing.T) {
		testTargetBaseBindingContradictions(t, w)
	})
	t.Run("pin_hash_bit_flipped", func(t *testing.T) {
		path, stored, _ := targetFixtureForPin(t, w, 100)
		badPath := path
		badPath.record.pinHash = targetFlipBit(badPath.record.pinHash)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, badPath)
		before := r.alias.Spent()
		res := attempt.compare(r, stored)
		logicalMDBXAssert(t, slices.Equal(r.lookups, []uint64{100}), "flipped pin hash lookups = %v, want [100]", r.lookups)
		logicalMDBXAssert(t, res.verdict == imageCompleteTargetLocal && res.cause == nil && !res.fromSource, "flipped pin hash result = %+v", res)
		assertTargetBalanceDelta(t, r.alias, before, targetOneLookupCost())
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 1)
	})
	t.Run("pin_at_prev_hash_bit_flipped", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 15_839)
		badPath := path
		badPath.record.pinHash = targetFlipBit(badPath.record.pinHash)
		stored := targetWrongTargetRecord(rec)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, badPath)
		before := r.alias.Spent()
		res := attempt.compare(r, stored)
		logicalMDBXAssert(t, slices.Equal(r.lookups, []uint64{15_839}), "pin==tip-1 flipped lookups = %v, want [15839]", r.lookups)
		logicalMDBXAssert(t, res.verdict == imageCompleteTargetLocal && res.cause == nil && !res.fromSource, "pin==tip-1 flipped result = %+v", res)
		assertTargetBalanceDelta(t, r.alias, before, targetOneLookupCost())
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 1)
	})
	t.Run("pin_at_tip_hash_bit_flipped", func(t *testing.T) {
		path, stored, _ := targetFixtureForPin(t, w, 15_840)
		badPath := path
		badPath.record.pinHash = targetFlipBit(badPath.record.pinHash)
		stored.targetWork = imageCompleteWork40FromUint64(21_602)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, badPath)
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{15_839, 15_840}, imageCompleteTargetLocal)
	})
	t.Run("tip_work_contradiction", func(t *testing.T) {
		testTargetTipWorkContradictions(t, w)
	})
	t.Run("source_other_header_at_target", func(t *testing.T) {
		path, stored, _ := targetFixtureForPin(t, w, 100)
		stored.targetHeight = 15_841
		stored.targetWork = imageCompleteWork40FromUint64(15_842)
		altTip := targetAlternateHeader(t, w.facts[15_840])
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 15_840 {
				*fact = altTip
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
		r.restore(r.incarnation)
		assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{100, 15_839, 15_840})
	})
	t.Run("source_other_header_at_target_matching_stored_hash", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		altTip := targetAlternateHeader(t, w.facts[15_840])
		stored := targetWrongTargetRecord(rec)
		stored.targetHash = altTip.Hash
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 15_840 {
				*fact = altTip
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
		r.restore(r.incarnation)
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
	})
	t.Run("source_raw_header_mismatch_at_tip", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		altTip := targetAlternateHeader(t, w.facts[15_840])
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 15_840 {
				fact.RawHeader = altTip.RawHeader
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
	})
	t.Run("source_raw_header_mismatch_at_pin", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		altPin := targetAlternateHeader(t, w.facts[100])
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 100 {
				fact.RawHeader = altPin.RawHeader
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100}, imageCompleteTargetLocal)
	})
	t.Run("tip_validation_guards", func(t *testing.T) {
		testTargetTipValidationGuards(t, w)
	})
	t.Run("tip_distinct_utxo_root_disproves_stored_base", func(t *testing.T) {
		testTargetTipDistinctUTXORoot(t, w)
	})
}

func testTargetBaseBindingContradictions(t *testing.T, w *historyTestWorld) {
	t.Helper()
	alt720 := targetAlternateHeader(t, w.facts[720])
	cases := []struct {
		name               string
		expectedBaseHeight uint64
		editPath           func(*imageCompleteTargetPath)
		onLookup           func(uint64, *ImageCompleteHeaderFactV1) error
		wantLookups        []uint64
		wantVerdict        imageCompleteTargetVerdict
	}{
		{
			name: "base_hash_bit_flipped", expectedBaseHeight: 720,
			editPath:    func(p *imageCompleteTargetPath) { p.record.baseHash = targetFlipBit(p.record.baseHash) },
			wantLookups: []uint64{720}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "source_other_header_at_base", expectedBaseHeight: 720,
			onLookup: func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				if h == 720 {
					*fact = alt720
				}
				return nil
			},
			wantLookups: []uint64{720}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "source_raw_header_mismatch_at_base", expectedBaseHeight: 720,
			editPath: func(p *imageCompleteTargetPath) { p.baseHeader = alt720.RawHeader },
			onLookup: func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				if h == 720 {
					fact.RawHeader = alt720.RawHeader
				}
				return nil
			},
			wantLookups: []uint64{720}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "path_base_header_bytes_mismatch", expectedBaseHeight: 720,
			editPath:    func(p *imageCompleteTargetPath) { p.baseHeader[0] ^= 0x01 },
			wantLookups: []uint64{720}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "path_base_root_mismatch", expectedBaseHeight: 720,
			editPath:    func(p *imageCompleteTargetPath) { p.record.baseUTXORoot = targetFlipBit(p.record.baseUTXORoot) },
			wantLookups: []uint64{720}, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "expected_base_height_16560", expectedBaseHeight: 16_560,
			wantLookups: nil, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "expected_base_height_above_tip_by_one", expectedBaseHeight: 15_841,
			wantLookups: nil, wantVerdict: imageCompleteTargetLocal,
		},
		{
			name: "expected_base_height_equals_tip", expectedBaseHeight: 15_840,
			wantLookups: []uint64{720}, wantVerdict: imageCompleteTargetMatch,
		},
		{
			name: "expected_base_height_below_base", expectedBaseHeight: 0,
			wantLookups: []uint64{720}, wantVerdict: imageCompleteTargetMatch,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, _, _ := targetFixtureForPin(t, w, 100)
			if tc.editPath != nil {
				tc.editPath(&path)
			}
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			r.onLookup = tc.onLookup
			before := r.alias.Spent()
			attempt, res := bindImageCompleteTargetBase(r, path, tc.expectedBaseHeight, r, r.incarnation, r.grant)
			logicalMDBXAssert(t, slices.Equal(r.lookups, tc.wantLookups), "base binding lookups = %v, want %v", r.lookups, tc.wantLookups)
			logicalMDBXAssert(t, res.verdict == tc.wantVerdict && res.cause == nil && !res.fromSource, "base binding result = %+v, want %d", res, tc.wantVerdict)
			logicalMDBXAssert(t, (attempt != nil) == (tc.wantVerdict == imageCompleteTargetMatch), "attempt presence mismatch: %v", attempt != nil)
			assertTargetBalanceDelta(t, r.alias, before, targetLookupCosts(uint64(len(tc.wantLookups))))
			assertTargetLookupPreDebits(t, r.spentAtLookup, before, len(tc.wantLookups))
			if attempt != nil && tc.expectedBaseHeight != path.record.baseHeight {
				assertTargetBoundBaseHeight(t, r, attempt, path)
			}
		})
	}
}

func assertTargetBoundBaseHeight(t *testing.T, r *targetTestRun, attempt *imageCompleteTargetAttempt, path imageCompleteTargetPath) {
	t.Helper()
	r.clearLog()
	stored := path.record
	stored.targetHash = targetFlipBit(stored.targetHash)
	assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
}

func targetTipHeaderWithWork(t *testing.T, src ImageCompleteHeaderFactV1, wantWork int64) ([Initial148HeaderBytes]byte, [32]byte) {
	t.Helper()
	hdr, err := ParseInitial148HeaderBytes(src.RawHeader[:])
	logicalMDBXAssert(t, err == nil, "parse tip header: %v", err)
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)
	targetInt := new(big.Int).Div(two256, big.NewInt(wantWork))
	var targetBytes [32]byte
	targetInt.FillBytes(targetBytes[:])
	blockWork, wErr := WorkFromTarget(targetBytes)
	logicalMDBXAssert(t, wErr == nil && blockWork.Cmp(big.NewInt(wantWork)) == 0, "work for target = %v (%v), want %d", blockWork, wErr, wantWork)
	hdr.Target = targetBytes
	raw := EncodeInitial148Header(hdr)
	for Initial148PowCheck(raw[:], targetBytes) != nil {
		hdr.Nonce++
		raw = EncodeInitial148Header(hdr)
	}
	hash, hErr := Initial148BlockHash(raw[:])
	logicalMDBXAssert(t, hErr == nil, "hash crafted tip header: %v", hErr)
	return raw, hash
}

func targetTipHeaderWithUTXORoot(t *testing.T, src ImageCompleteHeaderFactV1, utxoRoot [32]byte) ([Initial148HeaderBytes]byte, [32]byte) {
	t.Helper()
	hdr, err := ParseInitial148HeaderBytes(src.RawHeader[:])
	logicalMDBXAssert(t, err == nil, "parse tip header: %v", err)
	hdr.UtxoRoot = utxoRoot
	raw := EncodeInitial148Header(hdr)
	for Initial148PowCheck(raw[:], hdr.Target) != nil {
		hdr.Nonce++
		raw = EncodeInitial148Header(hdr)
	}
	hash, hErr := Initial148BlockHash(raw[:])
	logicalMDBXAssert(t, hErr == nil, "hash tip header with root: %v", hErr)
	return raw, hash
}

func testTargetTipDistinctUTXORoot(t *testing.T, w *historyTestWorld) {
	t.Helper()
	altRoot := targetFlipBit(w.entries.root)
	rawTip, hashTip := targetTipHeaderWithUTXORoot(t, w.facts[15_840], altRoot)
	path, rec, _ := targetFixtureForPin(t, w, 100)
	path.record.targetHash = hashTip
	cases := []struct {
		name        string
		baseRoot    [32]byte
		wantVerdict imageCompleteTargetVerdict
	}{
		{"wrong_root", w.entries.root, imageCompleteTargetWrong},
		{"matching_root", altRoot, imageCompleteTargetLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := rec
			stored.baseHeight = 15_840
			stored.baseHash = hashTip
			stored.baseUTXORoot = tc.baseRoot
			stored.targetHash = targetFlipBit(hashTip)
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				if h == 15_840 {
					fact.RawHeader = rawTip
					fact.Hash = hashTip
				}
				return nil
			}
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, tc.wantVerdict)
		})
	}
}

func testTargetTipWorkContradictions(t *testing.T, w *historyTestWorld) {
	t.Helper()
	work21602 := imageCompleteWork40FromUint64(21_602)
	raw2, hash2 := targetTipHeaderWithWork(t, w.facts[15_840], 2)
	hi1 := new(big.Int).Lsh(big.NewInt(1), 64)
	wide15840 := imageCompleteWork40FromBig(new(big.Int).Add(hi1, big.NewInt(15_840)))
	wide15841 := imageCompleteWork40FromBig(new(big.Int).Add(hi1, big.NewInt(15_841)))
	logicalMDBXAssert(t, validImageWork40(wide15840) && validImageWork40(wide15841), "wide chainwork encodings invalid")
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)
	prevWide := imageCompleteWork40FromBig(new(big.Int).Add(two256, big.NewInt(15_840)))
	tipWide := imageCompleteWork40FromBig(new(big.Int).Add(two256, big.NewInt(15_841)))
	logicalMDBXAssert(t, allImageChecks(validImageWork40(prevWide), validImageWork40(tipWide), possibleImageWork(15_839, prevWide)), "wide 256-bit chainwork encodings invalid")
	maxPrev := new(big.Int).Lsh(big.NewInt(15_840), 256)
	overPrev := imageCompleteWork40FromBig(new(big.Int).Add(maxPrev, big.NewInt(1)))
	overTip := imageCompleteWork40FromBig(new(big.Int).Add(maxPrev, big.NewInt(2)))
	logicalMDBXAssert(t, allImageChecks(validImageWork40(overPrev), validImageWork40(overTip), possibleImageWork(15_840, overTip), !possibleImageWork(15_839, overPrev)), "upper-bound chainwork encodings invalid")
	t.Run("path_work_21602", func(t *testing.T) {
		path, stored, _ := targetFixtureForPin(t, w, 100)
		badPath := path
		badPath.record.targetWork = work21602
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, badPath)
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
	})
	t.Run("checked_sum_mismatch_with_matching_fact_work", func(t *testing.T) {
		path, stored, _ := targetFixtureForPin(t, w, 100)
		badPath := path
		badPath.record.targetWork = work21602
		stored.targetHeight = 15_841
		stored.targetWork = imageCompleteWork40FromUint64(15_842)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, badPath)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 15_840 {
				fact.CumulativeChainwork = work21602
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
	})
	t.Run("source_fact_work_mismatch", func(t *testing.T) {
		path, stored, _ := targetFixtureForPin(t, w, 100)
		stored.targetHeight = 15_841
		stored.targetWork = imageCompleteWork40FromUint64(15_842)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 15_840 {
				fact.CumulativeChainwork = work21602
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
	})
	for _, tc := range []struct {
		name        string
		pathWork    [40]byte
		prevWork    [40]byte
		useWork2Hdr bool
		wantVerdict imageCompleteTargetVerdict
	}{
		{"block_work_two_matches", imageCompleteWork40FromUint64(15_842), imageCompleteWork40FromUint64(15_840), true, imageCompleteTargetWrong},
		{"impossible_prev_work_below_block_count", imageCompleteWork40FromUint64(15_841), imageCompleteWork40FromUint64(15_839), true, imageCompleteTargetLocal},
		{"impossible_prev_work_above_max", overTip, overPrev, false, imageCompleteTargetLocal},
		{"block_work_two_exceeds_target_work", imageCompleteWork40FromUint64(15_841), imageCompleteWork40FromUint64(15_840), true, imageCompleteTargetLocal},
		{"wide_work_high_bytes_mismatch", wide15841, imageCompleteWork40FromUint64(15_840), false, imageCompleteTargetLocal},
		{"wide_work_byte7_mismatch", tipWide, imageCompleteWork40FromUint64(15_840), false, imageCompleteTargetLocal},
		{"wide_work_exact_match", wide15841, wide15840, false, imageCompleteTargetWrong},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.wantVerdict == imageCompleteTargetWrong {
				logicalMDBXAssert(t, possibleImageWork(15_839, tc.prevWork), "prev work %x impossible at 15839", tc.prevWork)
			}
			path, rec, _ := targetFixtureForPin(t, w, 100)
			path.record.targetWork = tc.pathWork
			stored := targetWrongTargetRecord(rec)
			if stored.targetWork == tc.pathWork {
				stored.targetWork = imageCompleteWork40FromUint64(15_843)
			}
			logicalMDBXAssert(t, stored.targetWork != tc.pathWork, "stored work matches path work %x", tc.pathWork)
			if tc.useWork2Hdr {
				path.record.targetHash = hash2
				stored.targetHash = hash2
			}
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				if h == 15_839 {
					fact.CumulativeChainwork = tc.prevWork
				}
				if h == 15_840 {
					if tc.useWork2Hdr {
						fact.RawHeader = raw2
						fact.Hash = hash2
					}
					fact.CumulativeChainwork = tc.pathWork
				}
				return nil
			}
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, tc.wantVerdict)
		})
	}
	t.Run("wide_work_exact_same_height_high_byte_disproves", func(t *testing.T) {
		testTargetWideWorkExactHighByteDisproves(t, w, prevWide, tipWide)
	})
	t.Run("prev_pin_work_two_tip_disproves", func(t *testing.T) {
		testTargetPrevPinWorkTwoTipDisproves(t, w, raw2, hash2)
	})
	t.Run("stored_target_work_below_tip_work_disproves", func(t *testing.T) {
		testTargetLowerStoredWorkDisproves(t, w, raw2, hash2)
	})
	t.Run("source_fact_work_below_path_work", func(t *testing.T) {
		testTargetSourceFactWorkBelowPath(t, w)
	})
}

func testTargetWideWorkExactHighByteDisproves(t *testing.T, w *historyTestWorld, prevWide, tipWide [40]byte) {
	t.Helper()
	low15841 := imageCompleteWork40FromUint64(15_841)
	logicalMDBXAssert(t, allImageChecks(
		slices.Equal(tipWide[:7], low15841[:7]),
		tipWide[7] == 1 && low15841[7] == 0,
		slices.Equal(tipWide[8:], low15841[8:]),
	), "wide exact-work high-byte preconditions invalid")
	path, rec, _ := targetFixtureForPin(t, w, 100)
	path.record.targetWork = tipWide
	stored := rec
	stored.targetHeight = 15_840
	stored.targetHash = rec.targetHash
	stored.targetWork = low15841
	r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
	attempt := bindTargetBaseline(t, r, path)
	r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
		switch h {
		case 15_839:
			fact.CumulativeChainwork = prevWide
		case 15_840:
			fact.CumulativeChainwork = tipWide
		}
		return nil
	}
	assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetWrong)
}

func testTargetPrevPinWorkTwoTipDisproves(t *testing.T, w *historyTestWorld, raw2 [Initial148HeaderBytes]byte, hash2 [32]byte) {
	t.Helper()
	work15840 := imageCompleteWork40FromUint64(15_840)
	work15842 := imageCompleteWork40FromUint64(15_842)
	logicalMDBXAssert(t, w.facts[15_839].CumulativeChainwork == work15840, "prev height 15839 work = %x, want %x", w.facts[15_839].CumulativeChainwork, work15840)
	path, rec, _ := targetFixtureForPin(t, w, 15_839)
	path.record.targetHash = hash2
	path.record.targetWork = work15842
	cases := []struct {
		name        string
		storedWork  uint64
		wantVerdict imageCompleteTargetVerdict
	}{
		{"work_15841_disproves", 15_841, imageCompleteTargetWrong},
		{"work_15840_allows", 15_840, imageCompleteTargetLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := rec
			stored.targetHeight = 15_839
			stored.targetHash = w.facts[15_839].Hash
			stored.targetWork = imageCompleteWork40FromUint64(tc.storedWork)
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				if h == 15_840 {
					fact.RawHeader = raw2
					fact.Hash = hash2
					fact.CumulativeChainwork = work15842
				}
				return nil
			}
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{15_839, 15_840}, tc.wantVerdict)
		})
	}
}

func testTargetLowerStoredWorkDisproves(t *testing.T, w *historyTestWorld, raw2 [Initial148HeaderBytes]byte, hash2 [32]byte) {
	t.Helper()
	path, _, pathIntent := targetFixtureForPin(t, w, 100)
	path.record.targetHeight = 15_840
	path.record.targetHash = hash2
	path.record.targetWork = imageCompleteWork40FromUint64(15_842)
	storedIntent := pathIntent
	storedIntent.Target.TipHeight = 15_840
	storedIntent.Target.TipHash = hash2
	storedIntent.Target.CumulativeChainwork = w.facts[15_840].CumulativeChainwork
	logicalMDBXAssert(t, storedIntent.Validate() == nil, "stored intent with lower tip work invalid")
	r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
	attempt := bindTargetBaseline(t, r, path)
	r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
		if h == 15_839 {
			fact.CumulativeChainwork = imageCompleteWork40FromUint64(15_840)
		}
		if h == 15_840 {
			fact.RawHeader = raw2
			fact.Hash = hash2
			fact.CumulativeChainwork = imageCompleteWork40FromUint64(15_842)
		}
		return nil
	}
	assertTargetCompareOutcome(t, r, attempt, targetRecordFromIntent(storedIntent), []uint64{100, 15_839, 15_840}, imageCompleteTargetWrong)
}

func testTargetSourceFactWorkBelowPath(t *testing.T, w *historyTestWorld) {
	t.Helper()
	path, stored, _ := targetFixtureForPin(t, w, 100)
	stored.targetHeight = 15_841
	stored.targetWork = imageCompleteWork40FromUint64(15_842)
	r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
	attempt := bindTargetBaseline(t, r, path)
	r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
		if h == 15_840 {
			fact.CumulativeChainwork = imageCompleteWork40FromUint64(15_840)
		}
		return nil
	}
	assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
}

func testTargetTipValidationGuards(t *testing.T, w *historyTestWorld) {
	t.Helper()
	t.Run("parent_link_mismatch", func(t *testing.T) {
		path, stored, _ := targetFixtureForPin(t, w, 100)
		stored.targetHeight = 15_841
		stored.targetWork = imageCompleteWork40FromUint64(15_842)
		altPrev := targetAlternateHeader(t, w.facts[15_839])
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 15_839 {
				*fact = altPrev
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
	})
	t.Run("parent_link_raw_header_mismatch_with_matching_fact_parent", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		altPrev := targetAlternateHeader(t, w.facts[15_839])
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 15_839 {
				*fact = altPrev
			}
			if h == 15_840 {
				fact.Parent = altPrev.Hash
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
	})
	t.Run("zero_target_work_error", func(t *testing.T) {
		path, stored, _ := targetFixtureForPin(t, w, 100)
		hdr, err := ParseInitial148HeaderBytes(w.facts[15_840].RawHeader[:])
		logicalMDBXAssert(t, err == nil, "parse tip header: %v", err)
		hdr.Target = [32]byte{}
		raw := EncodeInitial148Header(hdr)
		hash, err := Initial148BlockHash(raw[:])
		logicalMDBXAssert(t, err == nil, "hash zero target header: %v", err)
		path.record.targetHash = hash
		stored.targetHash = hash
		stored.targetHeight = 15_841
		stored.targetWork = imageCompleteWork40FromUint64(15_842)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 15_840 {
				fact.RawHeader = raw
				fact.Hash = hash
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
	})
	t.Run("zero_prev_work_rejected", func(t *testing.T) {
		path, stored, _ := targetFixtureForPin(t, w, 100)
		hdr, err := ParseInitial148HeaderBytes(w.facts[15_840].RawHeader[:])
		logicalMDBXAssert(t, err == nil, "parse tip header: %v", err)
		two256 := new(big.Int).Lsh(big.NewInt(1), 256)
		targetInt := new(big.Int).Div(two256, big.NewInt(15_841))
		var targetBytes [32]byte
		targetInt.FillBytes(targetBytes[:])
		blockWork, wErr := WorkFromTarget(targetBytes)
		logicalMDBXAssert(t, wErr == nil && blockWork.Cmp(big.NewInt(15_841)) == 0, "work for crafted target = %v (%v)", blockWork, wErr)
		hdr.Target = targetBytes
		raw := EncodeInitial148Header(hdr)
		hash, err := Initial148BlockHash(raw[:])
		logicalMDBXAssert(t, err == nil, "hash crafted target header: %v", err)
		path.record.targetHash = hash
		stored.targetHash = hash
		stored.targetHeight = 15_841
		stored.targetWork = imageCompleteWork40FromUint64(15_842)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 15_839 {
				fact.CumulativeChainwork = [40]byte{}
			}
			if h == 15_840 {
				fact.RawHeader = raw
				fact.Hash = hash
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
	})
	t.Run("base_equals_tip_contradiction", func(t *testing.T) {
		path, _, _ := targetFixtureForPin(t, w, 100)
		path.record.targetHeight = 720
		path.record.targetHash = w.facts[720].Hash
		path.record.targetWork = imageCompleteWork40FromUint64(900)
		stored := path.record
		stored.targetWork = w.facts[720].CumulativeChainwork
		r := newTargetTestRun(t, w.facts, 720, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 719}, imageCompleteTargetLocal)
	})
	t.Run("base_equals_tip_invalid_prev_header", func(t *testing.T) {
		testTargetBaseEqualsTipInvalidPrevHeader(t, w)
	})
	t.Run("source_raw_header_mismatch_at_prev", func(t *testing.T) {
		testTargetRawHeaderMismatchAtPrev(t, w)
	})
}

func testTargetBaseEqualsTipInvalidPrevHeader(t *testing.T, w *historyTestWorld) {
	t.Helper()
	altPrev := targetAlternateHeader(t, w.facts[719])
	work999 := imageCompleteWork40FromUint64(999)
	cases := []struct {
		name     string
		editPrev func(*ImageCompleteHeaderFactV1)
	}{
		{"prev_header_mismatch", func(fact *ImageCompleteHeaderFactV1) { *fact = altPrev }},
		{"prev_work_mismatch", func(fact *ImageCompleteHeaderFactV1) { fact.CumulativeChainwork = work999 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, _, _ := targetFixtureForPin(t, w, 100)
			path.record.targetHeight = 720
			path.record.targetHash = w.facts[720].Hash
			path.record.targetWork = w.facts[720].CumulativeChainwork
			stored := path.record
			stored.targetWork = imageCompleteWork40FromUint64(900)
			r := newTargetTestRun(t, w.facts, 720, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				if h == 719 {
					tc.editPrev(fact)
				}
				return nil
			}
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 719}, imageCompleteTargetLocal)
			r.restore(r.incarnation)
			assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{100, 719})
		})
	}
}

func testTargetRawHeaderMismatchAtPrev(t *testing.T, w *historyTestWorld) {
	t.Helper()
	path, rec, _ := targetFixtureForPin(t, w, 100)
	stored := targetWrongTargetRecord(rec)
	altPrev := targetAlternateHeader(t, w.facts[15_839])
	r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
	attempt := bindTargetBaseline(t, r, path)
	r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
		if h == 15_839 {
			fact.RawHeader = altPrev.RawHeader
		}
		return nil
	}
	assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal)
	r.restore(r.incarnation)
	assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{100, 15_839, 15_840})
}

// TestImageCompleteTargetRefusedLookups verifies source errors, poll priority, two-part accounting and unobstructed repeats.
func TestImageCompleteTargetRefusedLookups(t *testing.T) {
	w := completeBase720.world(t, 0xe5)
	t.Run("source_errors", func(t *testing.T) {
		testTargetSourceErrors(t, w)
	})
	t.Run("poll_during_target_lookup", func(t *testing.T) {
		testTargetPollDuringLookup(t, w)
	})
	t.Run("poll_callback_rechecks", func(t *testing.T) {
		testTargetPollCallbackRechecks(t, w)
	})
	t.Run("guard_lost_before_first_lookup", func(t *testing.T) {
		testTargetGuardLostBeforeFirstLookup(t, w)
	})
	t.Run("budget_shortfall", func(t *testing.T) {
		testTargetBudgetShortfall(t, w)
	})
	t.Run("budget_overflow", func(t *testing.T) {
		testTargetBudgetOverflow(t, w)
	})
}

func targetWrongTargetRecord(base imageCompleteTargetRecord) imageCompleteTargetRecord {
	base.targetHeight = 15_841
	base.targetWork = imageCompleteWork40FromUint64(15_842)
	return base
}

func testTargetSourceErrors(t *testing.T, w *historyTestWorld) {
	t.Helper()
	for _, tc := range []struct {
		name       string
		returnFact bool
	}{
		{"base_binding_720", false},
		{"base_binding_720_with_populated_fact", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, rec, _ := targetFixtureForPin(t, w, 15_000)
			stored := targetWrongTargetRecord(rec)
			wantErr := fmt.Errorf("source lookup at 720: %w", io.ErrUnexpectedEOF)
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			r.returnFactOnErr = tc.returnFact
			r.onLookup = func(h uint64, _ *ImageCompleteHeaderFactV1) error {
				if h == 720 {
					return wantErr
				}
				return nil
			}
			before := r.alias.Spent()
			attempt, res := bindImageCompleteTargetBase(r, path, path.record.baseHeight, r, r.incarnation, r.grant)
			logicalMDBXAssert(t, slices.Equal(r.lookups, []uint64{720}), "base error lookups = %v, want [720]", r.lookups)
			logicalMDBXAssert(t, attempt == nil && res.verdict == imageCompleteTargetRefused && res.fromSource, "base error result = %+v", res)
			logicalMDBXAssert(t, any(res.cause) == any(wantErr) && errors.Is(res.cause, io.ErrUnexpectedEOF), "base error cause = %v, want %v", res.cause, wantErr)
			logicalMDBXAssert(t, len(r.calls) > 0 && r.calls[len(r.calls)-1] == "lookup:720", "poll followed failed base lookup: %v", r.calls)
			assertTargetBalanceDelta(t, r.alias, before, targetPart1Cost)
			assertTargetLookupPreDebits(t, r.spentAtLookup, before, 1)
			r.restore(r.incarnation)
			attempt = bindTargetBaseline(t, r, path)
			assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{15_000, 15_839, 15_840})
		})
	}
	for _, tc := range []struct {
		name        string
		failAt      uint64
		wantLookups []uint64
		priorFull   uint64
		directRef   bool
		returnFact  bool
	}{
		{"lookup_15000", 15_000, []uint64{15_000}, 0, false, false},
		{"lookup_15839", 15_839, []uint64{15_000, 15_839}, 1, false, false},
		{"lookup_15840", 15_840, []uint64{15_000, 15_839, 15_840}, 2, false, false},
		{"lookup_15840_with_populated_fact", 15_840, []uint64{15_000, 15_839, 15_840}, 2, false, true},
		{"source_returns_refusal_type", 15_000, []uint64{15_000}, 0, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, rec, _ := targetFixtureForPin(t, w, 15_000)
			stored := targetWrongTargetRecord(rec)
			wantErr := fmt.Errorf("source lookup at %d: %w", tc.failAt, io.ErrUnexpectedEOF)
			if tc.directRef {
				wantErr = refuseImageHistory(imageHistoryStaleGuard, io.ErrUnexpectedEOF)
			}
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			r.returnFactOnErr = tc.returnFact
			r.onLookup = func(h uint64, _ *ImageCompleteHeaderFactV1) error {
				if h == tc.failAt {
					return wantErr
				}
				return nil
			}
			before := r.alias.Spent()
			res := attempt.compare(r, stored)
			logicalMDBXAssert(t, slices.Equal(r.lookups, tc.wantLookups), "source fail lookups = %v, want %v", r.lookups, tc.wantLookups)
			logicalMDBXAssert(t, res.verdict == imageCompleteTargetRefused && res.fromSource, "source fail result = %+v", res)
			logicalMDBXAssert(t, any(res.cause) == any(wantErr) && errors.Is(res.cause, io.ErrUnexpectedEOF), "source fail cause = %v, want %v", res.cause, wantErr)
			logicalMDBXAssert(t, len(r.calls) > 0 && r.calls[len(r.calls)-1] == fmt.Sprintf("lookup:%d", tc.failAt), "poll followed failed lookup: %v", r.calls)
			assertTargetBalanceDelta(t, r.alias, before, historySum(targetLookupCosts(tc.priorFull), targetPart1Cost))
			assertTargetLookupPreDebits(t, r.spentAtLookup, before, len(tc.wantLookups))
			r.restore(r.incarnation)
			assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{15_000, 15_839, 15_840})
		})
	}
}

func testTargetPollDuringLookup(t *testing.T, w *historyTestWorld) {
	t.Helper()
	cases := []struct {
		name      string
		apply     func(*targetTestRun)
		wantKind  imageHistoryRefusalKind
		wantCause error
	}{
		{"guard_lost", func(r *targetTestRun) { r.revoked = true }, imageHistoryStaleGuard, nil},
		{"incarnation_changed", func(r *targetTestRun) { r.incarnation++ }, imageHistoryStaleGuard, nil},
		{"incarnation_decreased", func(r *targetTestRun) { r.incarnation-- }, imageHistoryStaleGuard, nil},
		{"context_canceled", func(r *targetTestRun) { r.ctxErr = errHistoryCtx; r.cancel() }, imageHistoryCanceled, errHistoryCtx},
		{"deadline_expired", func(r *targetTestRun) { r.now = r.deadline }, imageHistoryCanceled, context.DeadlineExceeded},
		{"deadline_past", func(r *targetTestRun) { r.now = r.deadline.Add(time.Second) }, imageHistoryCanceled, context.DeadlineExceeded},
		{
			"context_before_guard_and_deadline",
			func(r *targetTestRun) {
				r.ctxErr = errHistoryCtx
				r.cancel()
				r.revoked = true
				r.incarnation++
				r.now = r.deadline
			},
			imageHistoryCanceled, errHistoryCtx,
		},
		{
			"guard_before_deadline",
			func(r *targetTestRun) { r.revoked = true; r.now = r.deadline },
			imageHistoryStaleGuard, nil,
		},
		{
			"incarnation_before_deadline",
			func(r *targetTestRun) { r.incarnation++; r.now = r.deadline },
			imageHistoryStaleGuard, nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, rec, _ := targetFixtureForPin(t, w, 100)
			stored := targetWrongTargetRecord(rec)
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			startIncarnation := r.incarnation
			attempt := bindTargetBaseline(t, r, path)
			r.onLookup = func(h uint64, _ *ImageCompleteHeaderFactV1) error {
				if h == 15_840 {
					tc.apply(r)
				}
				return nil
			}
			before := r.alias.Spent()
			res := attempt.compare(r, stored)
			logicalMDBXAssert(t, slices.Equal(r.lookups, []uint64{100, 15_839, 15_840}), "poll during lookup heights = %v", r.lookups)
			logicalMDBXAssert(t, res.verdict == imageCompleteTargetRefused && !res.fromSource, "poll during lookup result = %+v, want refused", res)
			assertHistoryRefusal(t, res.cause, tc.wantKind, tc.wantCause)
			assertTargetBalanceDelta(t, r.alias, before, historySum(targetLookupCosts(2), targetPart1Cost))
			assertTargetLookupPreDebits(t, r.spentAtLookup, before, 3)
			r.restore(startIncarnation)
			assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{100, 15_839, 15_840})
		})
	}
	t.Run("guard_lost_before_part2_capacity", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		rem := targetLookupCosts(3)
		rem.HashBytes--
		r.setRemaining(rem)
		r.onLookup = func(h uint64, _ *ImageCompleteHeaderFactV1) error {
			if h == 15_840 {
				r.revoked = true
			}
			return nil
		}
		before := r.alias.Spent()
		res := attempt.compare(r, stored)
		logicalMDBXAssert(t, slices.Equal(r.lookups, []uint64{100, 15_839, 15_840}), "guard lost before part2 lookups = %v", r.lookups)
		logicalMDBXAssert(t, res.verdict == imageCompleteTargetRefused && !res.fromSource, "guard lost before part2 result = %+v, want refused", res)
		assertHistoryRefusal(t, res.cause, imageHistoryStaleGuard, nil)
		assertTargetBalanceDelta(t, r.alias, before, historySum(targetLookupCosts(2), targetPart1Cost))
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 3)
		funded := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		fundedAttempt := bindTargetBaseline(t, funded, path)
		assertTargetUnobstructedRepeat(t, funded, fundedAttempt, stored, []uint64{100, 15_839, 15_840})
	})
}

func testTargetPollCallbackRechecks(t *testing.T, w *historyTestWorld) {
	t.Helper()
	for _, tc := range []struct {
		name string
		arm  func(*targetTestRun, *bool)
	}{
		{
			"ctx_canceled_in_guard_before_deadline",
			func(r *targetTestRun, hit *bool) {
				r.onGuard = func() { *hit = true; r.ctxErr = errHistoryCtx; r.cancel() }
			},
		},
		{
			"ctx_canceled_in_incarnation_before_deadline",
			func(r *targetTestRun, hit *bool) {
				r.onIncarnation = func() { *hit = true; r.ctxErr = errHistoryCtx; r.cancel() }
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, rec, _ := targetFixtureForPin(t, w, 100)
			stored := targetWrongTargetRecord(rec)
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			startIncarnation := r.incarnation
			attempt := bindTargetBaseline(t, r, path)
			r.now = r.deadline
			hit := false
			tc.arm(r, &hit)
			before := r.alias.Spent()
			res := attempt.compare(r, stored)
			logicalMDBXAssert(t, hit && len(r.lookups) == 0, "callback hit=%t lookups=%v", hit, r.lookups)
			logicalMDBXAssert(t, res.verdict == imageCompleteTargetRefused && !res.fromSource, "callback cancel result = %+v", res)
			assertHistoryRefusal(t, res.cause, imageHistoryCanceled, errHistoryCtx)
			assertTargetBalanceDelta(t, r.alias, before, historyBudget{})
			assertTargetLookupPreDebits(t, r.spentAtLookup, before, 0)
			r.restore(startIncarnation)
			assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{100, 15_839, 15_840})
		})
	}
	for _, tc := range []struct {
		name      string
		armAtTip  func(*targetTestRun, *int)
		wantHits  int
		wantKind  imageHistoryRefusalKind
		wantCause error
	}{
		{
			"guard_revoked_in_clock_during_target_lookup",
			func(r *targetTestRun, hits *int) { r.onClock = func() { *hits++; r.revoked = true } },
			1, imageHistoryStaleGuard, nil,
		},
		{
			"incarnation_changed_in_clock_during_target_lookup",
			func(r *targetTestRun, hits *int) { r.onClock = func() { *hits++; r.incarnation++ } },
			1, imageHistoryStaleGuard, nil,
		},
		{
			"ctx_canceled_in_clock_during_target_lookup",
			func(r *targetTestRun, hits *int) {
				r.onClock = func() { *hits++; r.ctxErr = errHistoryCtx; r.cancel() }
			},
			1, imageHistoryCanceled, errHistoryCtx,
		},
		{
			"ctx_canceled_and_guard_revoked_in_clock",
			func(r *targetTestRun, hits *int) {
				r.onClock = func() { *hits++; r.ctxErr = errHistoryCtx; r.cancel(); r.revoked = true }
			},
			1, imageHistoryCanceled, errHistoryCtx,
		},
		{
			"ctx_canceled_in_second_guard_during_target_lookup",
			func(r *targetTestRun, hits *int) {
				r.onGuard = func() {
					*hits++
					if *hits == 2 {
						r.ctxErr = errHistoryCtx
						r.cancel()
					}
				}
			},
			2, imageHistoryCanceled, errHistoryCtx,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, rec, _ := targetFixtureForPin(t, w, 100)
			stored := targetWrongTargetRecord(rec)
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			startIncarnation := r.incarnation
			attempt := bindTargetBaseline(t, r, path)
			hits := 0
			r.onLookup = func(h uint64, _ *ImageCompleteHeaderFactV1) error {
				if h == 15_840 {
					tc.armAtTip(r, &hits)
				}
				return nil
			}
			before := r.alias.Spent()
			res := attempt.compare(r, stored)
			logicalMDBXAssert(t, hits == tc.wantHits && slices.Equal(r.lookups, []uint64{100, 15_839, 15_840}), "recheck hits=%d (want %d) lookups=%v", hits, tc.wantHits, r.lookups)
			logicalMDBXAssert(t, res.verdict == imageCompleteTargetRefused && !res.fromSource, "recheck result = %+v", res)
			assertHistoryRefusal(t, res.cause, tc.wantKind, tc.wantCause)
			assertTargetBalanceDelta(t, r.alias, before, historySum(targetLookupCosts(2), targetPart1Cost))
			assertTargetLookupPreDebits(t, r.spentAtLookup, before, 3)
			r.restore(startIncarnation)
			assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{100, 15_839, 15_840})
		})
	}
	t.Run("system_clock_deadline_before_base_binding", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		pastDeadline := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		r.now = pastDeadline.Add(-time.Hour)
		r.deadline = pastDeadline
		r.grant = newImageHistoryGrant(pastDeadline, historyGenerousBudget(), r.clock)
		r.alias = *r.grant
		attempt, res := bindImageCompleteTargetBase(r, path, path.record.baseHeight, r, r.incarnation, r.grant)
		logicalMDBXAssert(t, len(r.lookups) == 0 && attempt == nil && res.verdict == imageCompleteTargetRefused && !res.fromSource, "system deadline result = %+v", res)
		assertHistoryRefusal(t, res.cause, imageHistoryCanceled, context.DeadlineExceeded)
		assertTargetBalanceDelta(t, r.alias, historyBudget{}, historyBudget{})
		assertTargetLookupPreDebits(t, r.spentAtLookup, historyBudget{}, 0)
		fresh := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		freshAttempt := bindTargetBaseline(t, fresh, path)
		assertTargetUnobstructedRepeat(t, fresh, freshAttempt, stored, []uint64{100, 15_839, 15_840})
	})
	t.Run("ctx_canceled_and_system_clock_deadline_in_second_guard", func(t *testing.T) {
		testTargetSecondGuardCancelBeforeSystemDeadline(t, w)
	})
	t.Run("system_clock_deadline_exact_boundary_in_second_guard", func(t *testing.T) {
		testTargetSecondGuardSystemDeadlineBoundary(t, w)
	})
}

func testTargetSecondGuardCancelBeforeSystemDeadline(t *testing.T, w *historyTestWorld) {
	t.Helper()
	path, rec, _ := targetFixtureForPin(t, w, 100)
	stored := targetWrongTargetRecord(rec)
	pastDeadline := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
	r.now = pastDeadline.Add(-time.Hour)
	r.deadline = pastDeadline
	r.grant = newImageHistoryGrant(pastDeadline, historyGenerousBudget(), r.clock)
	r.alias = *r.grant
	hits := 0
	r.onGuard = func() {
		hits++
		if hits == 2 {
			r.ctxErr = errHistoryCtx
			r.cancel()
		}
	}
	attempt, res := bindImageCompleteTargetBase(r, path, path.record.baseHeight, r, r.incarnation, r.grant)
	logicalMDBXAssert(t, hits == 2 && len(r.lookups) == 0 && attempt == nil && res.verdict == imageCompleteTargetRefused && !res.fromSource, "second guard cancel+deadline hits=%d lookups=%v result=%+v", hits, r.lookups, res)
	assertHistoryRefusal(t, res.cause, imageHistoryCanceled, errHistoryCtx)
	assertTargetBalanceDelta(t, r.alias, historyBudget{}, historyBudget{})
	assertTargetLookupPreDebits(t, r.spentAtLookup, historyBudget{}, 0)
	fresh := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
	freshAttempt := bindTargetBaseline(t, fresh, path)
	assertTargetUnobstructedRepeat(t, fresh, freshAttempt, stored, []uint64{100, 15_839, 15_840})
}

func testTargetSecondGuardSystemDeadlineBoundary(t *testing.T, w *historyTestWorld) {
	t.Helper()
	path, rec, _ := targetFixtureForPin(t, w, 100)
	stored := targetWrongTargetRecord(rec)
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		deadline := now.Add(time.Hour)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		r.now = now
		r.deadline = deadline
		r.grant = newImageHistoryGrant(deadline, historyGenerousBudget(), r.clock)
		r.alias = *r.grant
		hits := 0
		r.onGuard = func() {
			hits++
			if hits == 2 {
				synctest.Sleep(time.Hour)
			}
		}
		attempt, res := bindImageCompleteTargetBase(r, path, path.record.baseHeight, r, r.incarnation, r.grant)
		logicalMDBXAssert(t, hits == 2 && len(r.lookups) == 0 && attempt == nil && res.verdict == imageCompleteTargetRefused && !res.fromSource, "system deadline boundary hits=%d lookups=%v result=%+v", hits, r.lookups, res)
		assertHistoryRefusal(t, res.cause, imageHistoryCanceled, context.DeadlineExceeded)
		assertTargetBalanceDelta(t, r.alias, historyBudget{}, historyBudget{})
		assertTargetLookupPreDebits(t, r.spentAtLookup, historyBudget{}, 0)
		fresh := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		fresh.now = time.Now()
		fresh.deadline = fresh.now.Add(time.Hour)
		fresh.grant = newImageHistoryGrant(fresh.deadline, historyGenerousBudget(), fresh.clock)
		fresh.alias = *fresh.grant
		freshAttempt := bindTargetBaseline(t, fresh, path)
		assertTargetUnobstructedRepeat(t, fresh, freshAttempt, stored, []uint64{100, 15_839, 15_840})
	})
}

func testTargetGuardLostBeforeFirstLookup(t *testing.T, w *historyTestWorld) {
	t.Helper()
	t.Run("before_base_binding", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		startIncarnation := r.incarnation
		r.revoked = true
		before := r.alias.Spent()
		attempt, res := bindImageCompleteTargetBase(r, path, path.record.baseHeight, r, startIncarnation, r.grant)
		logicalMDBXAssert(t, len(r.lookups) == 0, "lost guard base lookups = %v, want empty", r.lookups)
		logicalMDBXAssert(t, attempt == nil && res.verdict == imageCompleteTargetRefused && !res.fromSource, "lost guard base result = %+v", res)
		assertHistoryRefusal(t, res.cause, imageHistoryStaleGuard, nil)
		assertTargetBalanceDelta(t, r.alias, before, historyBudget{})
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 0)
		r.restore(startIncarnation)
		attempt = bindTargetBaseline(t, r, path)
		assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{100, 15_839, 15_840})
	})
	t.Run("before_compare", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		startIncarnation := r.incarnation
		attempt := bindTargetBaseline(t, r, path)
		r.revoked = true
		before := r.alias.Spent()
		res := attempt.compare(r, stored)
		logicalMDBXAssert(t, len(r.lookups) == 0, "lost guard compare lookups = %v, want empty", r.lookups)
		logicalMDBXAssert(t, res.verdict == imageCompleteTargetRefused && !res.fromSource, "lost guard compare result = %+v", res)
		assertHistoryRefusal(t, res.cause, imageHistoryStaleGuard, nil)
		assertTargetBalanceDelta(t, r.alias, before, historyBudget{})
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 0)
		r.restore(startIncarnation)
		assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{100, 15_839, 15_840})
	})
	t.Run("incarnation_changed_before_base_binding", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		startIncarnation := r.incarnation
		r.incarnation = startIncarnation + 1
		before := r.alias.Spent()
		attempt, res := bindImageCompleteTargetBase(r, path, path.record.baseHeight, r, startIncarnation, r.grant)
		logicalMDBXAssert(t, len(r.lookups) == 0, "stale incarnation base lookups = %v, want empty", r.lookups)
		logicalMDBXAssert(t, attempt == nil && res.verdict == imageCompleteTargetRefused && !res.fromSource, "stale incarnation base result = %+v", res)
		assertHistoryRefusal(t, res.cause, imageHistoryStaleGuard, nil)
		assertTargetBalanceDelta(t, r.alias, before, historyBudget{})
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 0)
		r.restore(startIncarnation)
		attempt = bindTargetBaseline(t, r, path)
		assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{100, 15_839, 15_840})
	})
	t.Run("incarnation_changed_before_compare", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		startIncarnation := r.incarnation
		attempt := bindTargetBaseline(t, r, path)
		r.incarnation = startIncarnation + 1
		before := r.alias.Spent()
		res := attempt.compare(r, stored)
		logicalMDBXAssert(t, len(r.lookups) == 0, "stale incarnation compare lookups = %v, want empty", r.lookups)
		logicalMDBXAssert(t, res.verdict == imageCompleteTargetRefused && !res.fromSource, "stale incarnation compare result = %+v", res)
		assertHistoryRefusal(t, res.cause, imageHistoryStaleGuard, nil)
		assertTargetBalanceDelta(t, r.alias, before, historyBudget{})
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 0)
		r.restore(startIncarnation)
		assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{100, 15_839, 15_840})
	})
	t.Run("guard_lost_before_part1_capacity", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.setRemaining(historyBudget{})
		r.revoked = true
		before := r.alias.Spent()
		res := attempt.compare(r, stored)
		logicalMDBXAssert(t, len(r.lookups) == 0, "guard lost before part1 lookups = %v, want empty", r.lookups)
		logicalMDBXAssert(t, res.verdict == imageCompleteTargetRefused && !res.fromSource, "guard lost before part1 result = %+v, want refused", res)
		assertHistoryRefusal(t, res.cause, imageHistoryStaleGuard, nil)
		assertTargetBalanceDelta(t, r.alias, before, historyBudget{})
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 0)
		funded := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		fundedAttempt := bindTargetBaseline(t, funded, path)
		assertTargetUnobstructedRepeat(t, funded, fundedAttempt, stored, []uint64{100, 15_839, 15_840})
	})
	for _, tc := range []struct {
		name        string
		stored      func(imageCompleteTargetRecord) imageCompleteTargetRecord
		wantVerdict imageCompleteTargetVerdict
	}{
		{
			"identity_mismatch_without_poll_when_guard_lost",
			func(rec imageCompleteTargetRecord) imageCompleteTargetRecord {
				stored := targetWrongTargetRecord(rec)
				stored.identity.lawPinDigest = targetFlipBit(stored.identity.lawPinDigest)
				return stored
			},
			imageCompleteTargetLocal,
		},
		{
			"exact_match_without_poll_when_guard_lost",
			func(rec imageCompleteTargetRecord) imageCompleteTargetRecord { return rec },
			imageCompleteTargetMatch,
		},
		{
			"base_disproof_without_poll_when_guard_lost",
			func(rec imageCompleteTargetRecord) imageCompleteTargetRecord {
				rec.baseHeight = 721
				return rec
			},
			imageCompleteTargetWrong,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, rec, _ := targetFixtureForPin(t, w, 100)
			stored := tc.stored(rec)
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			r.revoked = true
			r.incarnation++
			r.ctxErr = errHistoryCtx
			r.cancel()
			r.now = r.deadline
			r.clearLog()
			before := r.alias.Spent()
			res := attempt.compare(r, stored)
			logicalMDBXAssert(t, len(r.lookups) == 0 && len(r.calls) == 0, "zero-lookup compare lookups = %v, calls = %v, want empty", r.lookups, r.calls)
			logicalMDBXAssert(t, res.verdict == tc.wantVerdict && res.cause == nil && !res.fromSource, "zero-lookup compare result = %+v, want verdict %d", res, tc.wantVerdict)
			assertTargetBalanceDelta(t, r.alias, before, historyBudget{})
			assertTargetLookupPreDebits(t, r.spentAtLookup, before, 0)
		})
	}
	t.Run("expected_base_above_tip_without_poll_when_guard_lost", func(t *testing.T) {
		path, _, _ := targetFixtureForPin(t, w, 100)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		startIncarnation := r.incarnation
		r.revoked = true
		r.incarnation++
		r.ctxErr = errHistoryCtx
		r.cancel()
		r.now = r.deadline
		r.clearLog()
		before := r.alias.Spent()
		attempt, res := bindImageCompleteTargetBase(r, path, 16_560, r, startIncarnation, r.grant)
		logicalMDBXAssert(t, attempt == nil && len(r.lookups) == 0 && len(r.calls) == 0, "above-tip base binding lookups = %v, calls = %v, attempt = %v, want empty", r.lookups, r.calls, attempt != nil)
		logicalMDBXAssert(t, res.verdict == imageCompleteTargetLocal && res.cause == nil && !res.fromSource, "above-tip base binding result = %+v, want local", res)
		assertTargetBalanceDelta(t, r.alias, before, historyBudget{})
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 0)
	})
}

func testTargetBudgetShortfall(t *testing.T, w *historyTestWorld) {
	t.Helper()
	exactThree := targetLookupCosts(3)
	t.Run("exact_remaining_price", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.setRemaining(exactThree)
		before := r.alias.Spent()
		res := attempt.compare(r, stored)
		logicalMDBXAssert(t, slices.Equal(r.lookups, []uint64{100, 15_839, 15_840}), "exact price lookups = %v", r.lookups)
		logicalMDBXAssert(t, res.verdict == imageCompleteTargetWrong && res.cause == nil && !res.fromSource, "exact price result = %+v", res)
		assertTargetBalanceDelta(t, r.alias, before, exactThree)
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 3)
		logicalMDBXAssert(t, r.alias.Remaining() == (historyBudget{}), "remaining after exact price = %+v, want zero", r.alias.Remaining())
	})
	cases := []struct {
		name        string
		editRem     func(*historyBudget)
		wantLookups []uint64
		wantDebit   historyBudget
	}{
		{
			name: "header_lookups_short", editRem: func(b *historyBudget) { b.HeaderLookups-- },
			wantLookups: []uint64{100, 15_839}, wantDebit: targetLookupCosts(2),
		},
		{
			name: "work_two_short", editRem: func(b *historyBudget) { b.Work -= 2 },
			wantLookups: []uint64{100, 15_839}, wantDebit: targetLookupCosts(2),
		},
		{
			name: "hash_bytes_short", editRem: func(b *historyBudget) { b.HashBytes-- },
			wantLookups: []uint64{100, 15_839, 15_840}, wantDebit: historySum(targetLookupCosts(2), targetPart1Cost),
		},
		{
			name: "comparisons_short", editRem: func(b *historyBudget) { b.Comparisons-- },
			wantLookups: []uint64{100, 15_839, 15_840}, wantDebit: historySum(targetLookupCosts(2), targetPart1Cost),
		},
		{
			name: "work_one_short", editRem: func(b *historyBudget) { b.Work-- },
			wantLookups: []uint64{100, 15_839, 15_840}, wantDebit: historySum(targetLookupCosts(2), targetPart1Cost),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, rec, _ := targetFixtureForPin(t, w, 100)
			stored := targetWrongTargetRecord(rec)
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			rem := exactThree
			tc.editRem(&rem)
			r.setRemaining(rem)
			before := r.alias.Spent()
			res := attempt.compare(r, stored)
			logicalMDBXAssert(t, slices.Equal(r.lookups, tc.wantLookups), "shortfall lookups = %v, want %v", r.lookups, tc.wantLookups)
			logicalMDBXAssert(t, res.verdict == imageCompleteTargetRefused && !res.fromSource, "shortfall result = %+v, want refused", res)
			assertHistoryRefusal(t, res.cause, imageHistoryCapacity, nil)
			assertTargetBalanceDelta(t, r.alias, before, tc.wantDebit)
			assertTargetLookupPreDebits(t, r.spentAtLookup, before, len(tc.wantLookups))

			funded := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			fundedAttempt := bindTargetBaseline(t, funded, path)
			assertTargetUnobstructedRepeat(t, funded, fundedAttempt, stored, []uint64{100, 15_839, 15_840})
		})
	}
	t.Run("base_binding_part1_and_part2_short", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		r1 := newTargetTestRun(t, w.facts, path.record.targetHeight, historyBudget{HashBytes: 148, Comparisons: 1, Work: 2})
		attempt1, res1 := bindImageCompleteTargetBase(r1, path, path.record.baseHeight, r1, r1.incarnation, r1.grant)
		logicalMDBXAssert(t, len(r1.lookups) == 0 && attempt1 == nil && res1.verdict == imageCompleteTargetRefused && !res1.fromSource, "base part1 short = %+v", res1)
		assertHistoryRefusal(t, res1.cause, imageHistoryCapacity, nil)
		assertTargetBalanceDelta(t, r1.alias, historyBudget{}, historyBudget{})
		assertTargetLookupPreDebits(t, r1.spentAtLookup, historyBudget{}, 0)

		r2 := newTargetTestRun(t, w.facts, path.record.targetHeight, historyBudget{HeaderLookups: 1, HashBytes: 147, Comparisons: 1, Work: 2})
		attempt2, res2 := bindImageCompleteTargetBase(r2, path, path.record.baseHeight, r2, r2.incarnation, r2.grant)
		logicalMDBXAssert(t, slices.Equal(r2.lookups, []uint64{720}) && attempt2 == nil && res2.verdict == imageCompleteTargetRefused && !res2.fromSource, "base part2 short = %+v", res2)
		assertHistoryRefusal(t, res2.cause, imageHistoryCapacity, nil)
		assertTargetBalanceDelta(t, r2.alias, historyBudget{}, targetPart1Cost)
		assertTargetLookupPreDebits(t, r2.spentAtLookup, historyBudget{}, 1)

		funded := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		fundedAttempt := bindTargetBaseline(t, funded, path)
		assertTargetUnobstructedRepeat(t, funded, fundedAttempt, stored, []uint64{100, 15_839, 15_840})
	})
}

func testTargetBudgetOverflow(t *testing.T, w *historyTestWorld) {
	t.Helper()
	t.Run("part1_overflow", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyUniformBudget(math.MaxUint64))
		attempt := bindTargetBaseline(t, r, path)
		r.alias.state.balance.spent.HeaderLookups = math.MaxUint64
		before := r.alias.Spent()
		res := attempt.compare(r, stored)
		logicalMDBXAssert(t, len(r.lookups) == 0 && res.verdict == imageCompleteTargetRefused && !res.fromSource, "part1 overflow = %+v, lookups=%v", res, r.lookups)
		assertHistoryRefusal(t, res.cause, imageHistoryOverflow, nil)
		assertTargetBalanceDelta(t, r.alias, before, historyBudget{})
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 0)
		funded := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		fundedAttempt := bindTargetBaseline(t, funded, path)
		assertTargetUnobstructedRepeat(t, funded, fundedAttempt, stored, []uint64{100, 15_839, 15_840})
	})
	t.Run("part2_overflow", func(t *testing.T) {
		path, rec, _ := targetFixtureForPin(t, w, 100)
		stored := targetWrongTargetRecord(rec)
		r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyUniformBudget(math.MaxUint64))
		attempt := bindTargetBaseline(t, r, path)
		r.alias.state.balance.spent.HashBytes = math.MaxUint64 - 147
		before := r.alias.Spent()
		res := attempt.compare(r, stored)
		logicalMDBXAssert(t, slices.Equal(r.lookups, []uint64{100}) && res.verdict == imageCompleteTargetRefused && !res.fromSource, "part2 overflow = %+v, lookups=%v", res, r.lookups)
		assertHistoryRefusal(t, res.cause, imageHistoryOverflow, nil)
		assertTargetBalanceDelta(t, r.alias, before, targetPart1Cost)
		assertTargetLookupPreDebits(t, r.spentAtLookup, before, 1)
		funded := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
		fundedAttempt := bindTargetBaseline(t, funded, path)
		assertTargetUnobstructedRepeat(t, funded, fundedAttempt, stored, []uint64{100, 15_839, 15_840})
	})
}

func targetExtendFacts(t *testing.T, facts []ImageCompleteHeaderFactV1) []ImageCompleteHeaderFactV1 {
	t.Helper()
	return targetExtendFactsTo(t, facts, 15_841)
}

func targetExtendFactsTo(t *testing.T, facts []ImageCompleteHeaderFactV1, tipHeight uint64) []ImageCompleteHeaderFactV1 {
	t.Helper()
	logicalMDBXAssert(t, len(facts) == 15_841 && tipHeight >= 15_841, "extend facts len=%d tip=%d", len(facts), tipHeight)
	out := slices.Clone(facts)
	for h := uint64(len(facts)); h <= tipHeight; h++ {
		prev := out[h-1]
		hdr, err := ParseInitial148HeaderBytes(prev.RawHeader[:])
		logicalMDBXAssert(t, err == nil, "parse height %d header: %v", h-1, err)
		hdr.PrevBlockHash = prev.Hash
		hdr.Timestamp += 121
		hdr.Nonce++
		blockWork, workErr := WorkFromTarget(hdr.Target)
		logicalMDBXAssert(t, workErr == nil && blockWork.Cmp(big.NewInt(1)) == 0, "height %d work = %v (%v), want 1", h, blockWork, workErr)
		raw := EncodeInitial148Header(hdr)
		for Initial148PowCheck(raw[:], hdr.Target) != nil {
			hdr.Nonce++
			raw = EncodeInitial148Header(hdr)
		}
		hash, hashErr := Initial148BlockHash(raw[:])
		logicalMDBXAssert(t, hashErr == nil, "hash height %d header: %v", h, hashErr)
		next := prev
		next.Height = h
		next.Hash = hash
		next.Parent = prev.Hash
		next.RawHeader = raw
		next.CumulativeChainwork = imageCompleteWork40FromUint64(h + 1)
		out = append(out, next)
	}
	return out
}

func targetPrevTipIntent(t *testing.T, w *historyTestWorld, ext []ImageCompleteHeaderFactV1, pin, tip, work uint64) ImageSourceIntentV1 {
	t.Helper()
	in := w.checkpoint.OriginalSourceIntent
	in.Context.PinHeight = pin
	in.Context.PinBlockHash = ext[pin].Hash
	in.Target.TipHeight = tip
	in.Target.TipHash = ext[tip].Hash
	in.Target.CumulativeChainwork = imageCompleteWork40FromUint64(work)
	logicalMDBXAssert(t, in.Validate() == nil, "prev-tip intent invalid (pin=%d tip=%d work=%d)", pin, tip, work)
	return in
}

func targetPrevTipPath(t *testing.T, w *historyTestWorld, ext []ImageCompleteHeaderFactV1, pin uint64) imageCompleteTargetPath {
	t.Helper()
	rec := targetRecordFromIntent(targetPrevTipIntent(t, w, ext, pin, 15_841, 15_842))
	return imageCompleteTargetPath{record: rec, baseHeader: ext[rec.baseHeight].RawHeader}
}

// TestImageCompleteTargetPinAtPrevTip verifies checked previous-tip cumulative work on bound headers at targetHeight-1.
func TestImageCompleteTargetPinAtPrevTip(t *testing.T) {
	pruned := completeBase720.world(t, 0xe6)
	archive := completeArchive.world(t, 0xe7)
	prunedExt := targetExtendFacts(t, pruned.facts)
	archiveExt := targetExtendFacts(t, archive.facts)
	t.Run("pruned", func(t *testing.T) {
		testTargetPrevTipProfileCases(t, pruned, prunedExt)
		testTargetPrevTipEdgeCases(t, pruned, prunedExt)
	})
	t.Run("archive", func(t *testing.T) {
		testTargetPrevTipProfileCases(t, archive, archiveExt)
		testTargetPrevTipEdgeCases(t, archive, archiveExt)
	})
	testTargetBaseNearTipPrevWork(t, pruned)
	t.Run("stored_target_height_below_tip_disproves", func(t *testing.T) {
		testTargetLowerStoredHeightDisproves(t, pruned, prunedExt)
	})
	t.Run("prev_pin_below_checked_work_disproves", func(t *testing.T) {
		testTargetPrevPinBelowCheckedWork(t, pruned, prunedExt)
	})
}

func testTargetPrevTipProfileCases(t *testing.T, w *historyTestWorld, ext []ImageCompleteHeaderFactV1) {
	t.Helper()
	path := targetPrevTipPath(t, w, ext, 15_840)
	cases := []struct {
		name        string
		storedWork  uint64
		wantVerdict imageCompleteTargetVerdict
	}{
		{"wrong_stored_target_work_at_bound_prev_pin", 21_602, imageCompleteTargetWrong},
		{"matching_stored_target_work_at_bound_prev_pin", 15_841, imageCompleteTargetLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := targetRecordFromIntent(targetPrevTipIntent(t, w, ext, 15_840, 15_840, tc.storedWork))
			r := newTargetTestRun(t, ext, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{15_840, 15_841}, tc.wantVerdict)
		})
	}
}

func testTargetPrevTipEdgeCases(t *testing.T, w *historyTestWorld, ext []ImageCompleteHeaderFactV1) {
	t.Helper()
	t.Run("unproven_tip_does_not_mark_prev_pin_work", func(t *testing.T) {
		path := targetPrevTipPath(t, w, ext, 15_840)
		stored := targetRecordFromIntent(targetPrevTipIntent(t, w, ext, 15_840, 15_840, 21_602))
		altTip := targetAlternateHeader(t, ext[15_841])
		r := newTargetTestRun(t, ext, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
			if h == 15_841 {
				*fact = altTip
			}
			return nil
		}
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{15_840, 15_841}, imageCompleteTargetLocal)
		r.restore(r.incarnation)
		assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{15_840, 15_841})
	})
	t.Run("unbound_prev_does_not_disprove_target_work", func(t *testing.T) {
		path := targetPrevTipPath(t, w, ext, 100)
		stored := targetRecordFromIntent(targetPrevTipIntent(t, w, ext, 100, 15_840, 21_602))
		r := newTargetTestRun(t, ext, path.record.targetHeight, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 15_840, 15_841}, imageCompleteTargetLocal)
	})
}

func testTargetBaseNearTipPrevWork(t *testing.T, w *historyTestWorld) {
	t.Helper()
	t.Run("base_at_prev_tip_wrong_target_work", func(t *testing.T) {
		path, _, _ := targetFixtureForPin(t, w, 100)
		path.record.targetHeight = 721
		path.record.targetHash = w.facts[721].Hash
		path.record.targetWork = w.facts[721].CumulativeChainwork
		stored := path.record
		stored.targetHeight = 720
		stored.targetHash = w.facts[720].Hash
		stored.targetWork = imageCompleteWork40FromUint64(900)
		r := newTargetTestRun(t, w.facts, 721, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 721}, imageCompleteTargetWrong)
		r.clearLog()
		stored.targetWork = w.facts[720].CumulativeChainwork
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 721}, imageCompleteTargetLocal)
	})
	t.Run("base_at_tip_pin_at_prev_wrong_target_work", func(t *testing.T) {
		path, _, _ := targetFixtureForPin(t, w, 719)
		path.record.targetHeight = 720
		path.record.targetHash = w.facts[720].Hash
		path.record.targetWork = w.facts[720].CumulativeChainwork
		stored := path.record
		stored.targetHeight = 719
		stored.targetHash = w.facts[719].Hash
		stored.targetWork = imageCompleteWork40FromUint64(900)
		r := newTargetTestRun(t, w.facts, 720, historyGenerousBudget())
		attempt := bindTargetBaseline(t, r, path)
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{719}, imageCompleteTargetWrong)
		r.clearLog()
		stored.targetWork = w.facts[719].CumulativeChainwork
		assertTargetCompareOutcome(t, r, attempt, stored, []uint64{719}, imageCompleteTargetLocal)
	})
}

func testTargetLowerStoredHeightDisproves(t *testing.T, w *historyTestWorld, ext []ImageCompleteHeaderFactV1) {
	t.Helper()
	pathIntent := w.checkpoint.OriginalSourceIntent
	pathIntent.Context.PinHeight = 100
	pathIntent.Context.PinBlockHash = w.facts[100].Hash
	pathIntent.Target.TipHeight = 15_841
	pathIntent.Target.TipHash = ext[15_841].Hash
	pathIntent.Target.CumulativeChainwork = ext[15_841].CumulativeChainwork
	logicalMDBXAssert(t, pathIntent.Validate() == nil, "path intent at height 15841 invalid")
	path := imageCompleteTargetPath{
		record:     targetRecordFromIntent(pathIntent),
		baseHeader: ext[pathIntent.Base.Height].RawHeader,
	}
	storedIntent := pathIntent
	storedIntent.Target.TipHeight = 15_840
	logicalMDBXAssert(t, storedIntent.Validate() == nil, "stored intent with lower tip height invalid")
	r := newTargetTestRun(t, ext, path.record.targetHeight, historyGenerousBudget())
	attempt := bindTargetBaseline(t, r, path)
	assertTargetCompareOutcome(t, r, attempt, targetRecordFromIntent(storedIntent), []uint64{100, 15_840, 15_841}, imageCompleteTargetWrong)
}

func testTargetPrevPinBelowCheckedWork(t *testing.T, w *historyTestWorld, ext []ImageCompleteHeaderFactV1) {
	t.Helper()
	work15850 := imageCompleteWork40FromUint64(15_850)
	work15851 := imageCompleteWork40FromUint64(15_851)
	pathIntent := targetPrevTipIntent(t, w, ext, 15_840, 15_841, 15_851)
	path := imageCompleteTargetPath{record: targetRecordFromIntent(pathIntent), baseHeader: ext[pathIntent.Base.Height].RawHeader}
	cases := []struct {
		name        string
		storedWork  uint64
		wantVerdict imageCompleteTargetVerdict
	}{
		{"below_checked_work_15849_disproves", 15_849, imageCompleteTargetWrong},
		{"exact_checked_work_15850_allows", 15_850, imageCompleteTargetLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := targetRecordFromIntent(targetPrevTipIntent(t, w, ext, 15_840, 15_840, tc.storedWork))
			r := newTargetTestRun(t, ext, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				switch h {
				case 15_840:
					fact.CumulativeChainwork = work15850
				case 15_841:
					fact.CumulativeChainwork = work15851
				}
				return nil
			}
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{15_840, 15_841}, tc.wantVerdict)
		})
	}
}

func targetMonotonicIntent(t *testing.T, w *historyTestWorld, ext []ImageCompleteHeaderFactV1, pin, tip uint64, work [40]byte) ImageSourceIntentV1 {
	t.Helper()
	in := w.checkpoint.OriginalSourceIntent
	in.Context.MinChainWork = imageCompleteWork40FromUint64(15_841)
	in.Context.PinHeight = pin
	in.Context.PinBlockHash = ext[pin].Hash
	in.Target.TipHeight = tip
	in.Target.TipHash = ext[tip].Hash
	in.Target.CumulativeChainwork = work
	logicalMDBXAssert(t, in.Validate() == nil, "monotonic intent invalid (pin=%d tip=%d)", pin, tip)
	return in
}

// TestImageCompleteTargetMonotonicWork verifies downward monotonic checked cumulative-work bounds for already-bound ancestors below targetHeight-1 (RUBIN_L1_CANONICAL.md Sections 10.3 and 23).
func TestImageCompleteTargetMonotonicWork(t *testing.T) {
	pruned := completeBase720.world(t, 0xe8)
	archive := completeArchive.world(t, 0xe9)
	prunedExt := targetExtendFactsTo(t, pruned.facts, 15_842)
	archiveExt := targetExtendFactsTo(t, archive.facts, 15_842)
	t.Run("pruned", func(t *testing.T) {
		testTargetMonotonicProfileCases(t, pruned, prunedExt)
	})
	t.Run("archive", func(t *testing.T) {
		testTargetMonotonicProfileCases(t, archive, archiveExt)
	})
	t.Run("corrupted_source_work_at_15840", func(t *testing.T) {
		testTargetMonotonicCorruptedSource15840(t, pruned, prunedExt)
	})
	t.Run("wide_lower_bound_15842", func(t *testing.T) {
		testTargetMonotonicWideLowerBound(t, pruned, prunedExt)
	})
	t.Run("wide_lower_bound_15843_gap2", func(t *testing.T) {
		testTargetMonotonicWideLowerBoundGap2(t, pruned)
	})
	t.Run("base_15840_below_possible", func(t *testing.T) {
		testTargetMonotonicBase15840BelowPossible(t, pruned)
	})
	t.Run("base_15840_corrupted_source", func(t *testing.T) {
		testTargetMonotonicBase15840CorruptedSource(t, pruned)
	})
	t.Run("genesis_upper_bound", func(t *testing.T) {
		testTargetMonotonicGenesisUpperBound(t, pruned)
	})
	t.Run("base_equals_tip_pin_below_prev", func(t *testing.T) {
		testTargetMonotonicBaseEqualsTipPin(t, pruned)
	})
	t.Run("unproven_tip_15840", func(t *testing.T) {
		testTargetMonotonicUnprovenTip15840(t, pruned)
	})
}

func testTargetMonotonicProfileCases(t *testing.T, w *historyTestWorld, ext []ImageCompleteHeaderFactV1) {
	t.Helper()
	pathIntent := targetMonotonicIntent(t, w, ext, 15_840, 15_842, imageCompleteWork40FromUint64(15_843))
	path := imageCompleteTargetPath{record: targetRecordFromIntent(pathIntent), baseHeader: ext[pathIntent.Base.Height].RawHeader}
	cases := []struct {
		name        string
		storedWork  uint64
		wantVerdict imageCompleteTargetVerdict
	}{
		{"work_21602_disproves", 21_602, imageCompleteTargetWrong},
		{"work_15842_disproves", 15_842, imageCompleteTargetWrong},
		{"work_15841_allows", 15_841, imageCompleteTargetLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := targetRecordFromIntent(targetMonotonicIntent(t, w, ext, 15_840, 15_840, imageCompleteWork40FromUint64(tc.storedWork)))
			r := newTargetTestRun(t, ext, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{15_840, 15_841, 15_842}, tc.wantVerdict)
		})
	}
}

func testTargetMonotonicCorruptedSource15840(t *testing.T, w *historyTestWorld, ext []ImageCompleteHeaderFactV1) {
	t.Helper()
	work99999 := imageCompleteWork40FromUint64(99_999)
	work15851 := imageCompleteWork40FromUint64(15_851)
	work15852 := imageCompleteWork40FromUint64(15_852)
	pathIntent := targetMonotonicIntent(t, w, ext, 15_840, 15_842, work15852)
	path := imageCompleteTargetPath{record: targetRecordFromIntent(pathIntent), baseHeader: ext[pathIntent.Base.Height].RawHeader}
	cases := []struct {
		name        string
		storedWork  uint64
		wantVerdict imageCompleteTargetVerdict
	}{
		{"work_15851_disproves", 15_851, imageCompleteTargetWrong},
		{"work_15850_allows", 15_850, imageCompleteTargetLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := targetRecordFromIntent(targetMonotonicIntent(t, w, ext, 15_840, 15_840, imageCompleteWork40FromUint64(tc.storedWork)))
			r := newTargetTestRun(t, ext, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			corrupted15840 := false
			r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				switch h {
				case 15_840:
					fact.CumulativeChainwork = work99999
					corrupted15840 = true
				case 15_841:
					fact.CumulativeChainwork = work15851
				case 15_842:
					fact.CumulativeChainwork = work15852
				}
				return nil
			}
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{15_840, 15_841, 15_842}, tc.wantVerdict)
			logicalMDBXAssert(t, corrupted15840, "corrupted source work at 15840 not observed")
		})
	}
}

func testTargetMonotonicWideLowerBound(t *testing.T, w *historyTestWorld, ext []ImageCompleteHeaderFactV1) {
	t.Helper()
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)
	prevWide := imageCompleteWork40FromBig(new(big.Int).Add(two256, big.NewInt(15_842)))
	tipWide := imageCompleteWork40FromBig(new(big.Int).Add(two256, big.NewInt(15_843)))
	logicalMDBXAssert(t, allImageChecks(validImageWork40(prevWide), validImageWork40(tipWide), possibleImageWork(15_841, prevWide)), "wide monotonic chainwork encodings invalid")
	pathIntent := targetMonotonicIntent(t, w, ext, 15_840, 15_842, tipWide)
	path := imageCompleteTargetPath{record: targetRecordFromIntent(pathIntent), baseHeader: ext[pathIntent.Base.Height].RawHeader}
	cases := []struct {
		name        string
		storedWork  uint64
		wantVerdict imageCompleteTargetVerdict
	}{
		{"below_lower_bound_15841_disproves", 15_841, imageCompleteTargetWrong},
		{"exact_lower_bound_15842_allows", 15_842, imageCompleteTargetLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := targetRecordFromIntent(targetMonotonicIntent(t, w, ext, 15_840, 15_840, imageCompleteWork40FromUint64(tc.storedWork)))
			r := newTargetTestRun(t, ext, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				switch h {
				case 15_841:
					fact.CumulativeChainwork = prevWide
				case 15_842:
					fact.CumulativeChainwork = tipWide
				}
				return nil
			}
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{15_840, 15_841, 15_842}, tc.wantVerdict)
		})
	}
}

func testTargetMonotonicWideLowerBoundGap2(t *testing.T, w *historyTestWorld) {
	t.Helper()
	ext := targetExtendFactsTo(t, w.facts, 15_843)
	twoMul256 := new(big.Int).Lsh(big.NewInt(2), 256)
	prevWide := imageCompleteWork40FromBig(new(big.Int).Add(twoMul256, big.NewInt(15_842)))
	tipWide := imageCompleteWork40FromBig(new(big.Int).Add(twoMul256, big.NewInt(15_843)))
	logicalMDBXAssert(t, allImageChecks(validImageWork40(prevWide), validImageWork40(tipWide), possibleImageWork(15_842, prevWide)), "wide gap-2 monotonic chainwork encodings invalid")
	pathIntent := targetMonotonicIntent(t, w, ext, 15_840, 15_843, tipWide)
	path := imageCompleteTargetPath{record: targetRecordFromIntent(pathIntent), baseHeader: ext[pathIntent.Base.Height].RawHeader}
	cases := []struct {
		name        string
		storedWork  uint64
		wantVerdict imageCompleteTargetVerdict
	}{
		{"below_lower_bound_15841_disproves", 15_841, imageCompleteTargetWrong},
		{"exact_lower_bound_15842_allows", 15_842, imageCompleteTargetLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := targetRecordFromIntent(targetMonotonicIntent(t, w, ext, 15_840, 15_840, imageCompleteWork40FromUint64(tc.storedWork)))
			r := newTargetTestRun(t, ext, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				switch h {
				case 15_842:
					fact.CumulativeChainwork = prevWide
				case 15_843:
					fact.CumulativeChainwork = tipWide
				}
				return nil
			}
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{15_840, 15_842, 15_843}, tc.wantVerdict)
		})
	}
}

func testTargetMonotonicBase15840BelowPossible(t *testing.T, w *historyTestWorld) {
	t.Helper()
	cases := []struct {
		name         string
		pinHeight    uint64
		targetHeight uint64
		storedWork   uint64
		wantLookups  []uint64
	}{
		{"pin_15000_work_15000", 15_000, 15_000, 15_000, []uint64{15_000, 15_839, 15_840}},
		{"base_720_work_720", 100, 720, 720, []uint64{100, 15_839, 15_840}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			work := imageCompleteWork40FromUint64(tc.storedWork)
			logicalMDBXAssert(t, !possibleImageWork(tc.targetHeight, work), "work %d unexpectedly possible at height %d", tc.storedWork, tc.targetHeight)
			path, stored, _ := targetFixtureForPin(t, w, tc.pinHeight)
			stored.targetHeight = tc.targetHeight
			stored.targetHash = w.facts[tc.targetHeight].Hash
			stored.targetWork = work
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			assertTargetCompareOutcome(t, r, attempt, stored, tc.wantLookups, imageCompleteTargetWrong)
		})
	}
}

func targetCorruptSource15840Hook(targetHeight uint64, observed *bool) func(uint64, *ImageCompleteHeaderFactV1) error {
	work99999 := imageCompleteWork40FromUint64(99_999)
	work15849 := imageCompleteWork40FromUint64(15_849)
	work15850 := imageCompleteWork40FromUint64(15_850)
	return func(h uint64, fact *ImageCompleteHeaderFactV1) error {
		switch h {
		case 720, 15_000:
			fact.CumulativeChainwork = work99999
			if h == targetHeight {
				*observed = true
			}
		case 15_839:
			fact.CumulativeChainwork = work15849
		case 15_840:
			fact.CumulativeChainwork = work15850
		}
		return nil
	}
}

func testTargetMonotonicBase15840CorruptedSource(t *testing.T, w *historyTestWorld) {
	t.Helper()
	work99999 := imageCompleteWork40FromUint64(99_999)
	work15850 := imageCompleteWork40FromUint64(15_850)
	cases := []struct {
		name         string
		pinHeight    uint64
		targetHeight uint64
		storedWork   uint64
		wantLookups  []uint64
		wantVerdict  imageCompleteTargetVerdict
	}{
		{"pin_15000_work_15010_allows", 15_000, 15_000, 15_010, []uint64{15_000, 15_839, 15_840}, imageCompleteTargetLocal},
		{"pin_15000_work_15011_disproves", 15_000, 15_000, 15_011, []uint64{15_000, 15_839, 15_840}, imageCompleteTargetWrong},
		{"base_720_work_730_allows", 100, 720, 730, []uint64{100, 15_839, 15_840}, imageCompleteTargetLocal},
		{"base_720_work_731_disproves", 100, 720, 731, []uint64{100, 15_839, 15_840}, imageCompleteTargetWrong},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, _, _ := targetFixtureForPin(t, w, tc.pinHeight)
			path.record.targetWork = work15850
			stored := path.record
			stored.targetHeight = tc.targetHeight
			stored.targetHash = w.facts[tc.targetHeight].Hash
			stored.targetWork = imageCompleteWork40FromUint64(tc.storedWork)
			r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
			corruptedTarget := false
			r.onLookup = targetCorruptSource15840Hook(tc.targetHeight, &corruptedTarget)
			attempt := bindTargetBaseline(t, r, path)
			logicalMDBXAssert(t, attempt.baseFact.CumulativeChainwork == work99999, "base fact unchecked work not corrupted")
			assertTargetCompareOutcome(t, r, attempt, stored, tc.wantLookups, tc.wantVerdict)
			logicalMDBXAssert(t, corruptedTarget, "corrupted source work at %d not observed", tc.targetHeight)
		})
	}
}

func testTargetMonotonicGenesisUpperBound(t *testing.T, w *historyTestWorld) {
	t.Helper()
	genHdr, genErr := ParseInitial148HeaderBytes(w.facts[0].RawHeader[:])
	logicalMDBXAssert(t, genErr == nil, "parse genesis header: %v", genErr)
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)
	workMax0 := imageCompleteWork40FromBig(two256)
	workOver0 := imageCompleteWork40FromBig(new(big.Int).Add(two256, big.NewInt(1)))
	prevWork := imageCompleteWork40FromBig(new(big.Int).Lsh(big.NewInt(2), 256))
	tipWork := imageCompleteWork40FromBig(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(2), 256), big.NewInt(1)))
	logicalMDBXAssert(t, allImageChecks(validImageWork40(prevWork), validImageWork40(tipWork), possibleImageWork(0, workMax0), !possibleImageWork(0, workOver0)), "genesis upper-bound work preconditions invalid")
	path, _, _ := targetFixtureForPin(t, w, 0)
	path.record.baseHeight, path.record.baseHash, path.record.baseUTXORoot = 0, w.facts[0].Hash, genHdr.UtxoRoot
	path.baseHeader = w.facts[0].RawHeader
	path.record.targetHeight, path.record.targetHash, path.record.targetWork = 2, w.facts[2].Hash, tipWork
	cases := []struct {
		name        string
		storedWork  [40]byte
		wantVerdict imageCompleteTargetVerdict
	}{
		{"above_max_genesis_work_disproves", workOver0, imageCompleteTargetWrong},
		{"exact_max_genesis_work_allows", workMax0, imageCompleteTargetLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := path.record
			stored.targetHeight, stored.targetHash, stored.targetWork = 0, w.facts[0].Hash, tc.storedWork
			r := newTargetTestRun(t, w.facts, 2, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
				switch h {
				case 1:
					fact.CumulativeChainwork = prevWork
				case 2:
					fact.CumulativeChainwork = tipWork
				}
				return nil
			}
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{1, 2}, tc.wantVerdict)
		})
	}
}

func testTargetMonotonicBaseEqualsTipPin(t *testing.T, w *historyTestWorld) {
	t.Helper()
	path, _, _ := targetFixtureForPin(t, w, 100)
	path.record.targetHeight = 720
	path.record.targetHash = w.facts[720].Hash
	path.record.targetWork = w.facts[720].CumulativeChainwork
	cases := []struct {
		name        string
		storedWork  uint64
		wantVerdict imageCompleteTargetVerdict
	}{
		{"work_102_disproves", 102, imageCompleteTargetWrong},
		{"work_101_allows", 101, imageCompleteTargetLocal},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stored := path.record
			stored.targetHeight = 100
			stored.targetHash = w.facts[100].Hash
			stored.targetWork = imageCompleteWork40FromUint64(tc.storedWork)
			r := newTargetTestRun(t, w.facts, 720, historyGenerousBudget())
			attempt := bindTargetBaseline(t, r, path)
			assertTargetCompareOutcome(t, r, attempt, stored, []uint64{100, 719}, tc.wantVerdict)
		})
	}
}

func testTargetMonotonicUnprovenTip15840(t *testing.T, w *historyTestWorld) {
	t.Helper()
	path, stored, _ := targetFixtureForPin(t, w, 15_000)
	stored.targetHeight = 15_000
	stored.targetHash = w.facts[15_000].Hash
	stored.targetWork = imageCompleteWork40FromUint64(15_999)
	altTip := targetAlternateHeader(t, w.facts[15_840])
	r := newTargetTestRun(t, w.facts, path.record.targetHeight, historyGenerousBudget())
	attempt := bindTargetBaseline(t, r, path)
	r.onLookup = func(h uint64, fact *ImageCompleteHeaderFactV1) error {
		if h == 15_840 {
			*fact = altTip
		}
		return nil
	}
	assertTargetCompareOutcome(t, r, attempt, stored, []uint64{15_000, 15_839, 15_840}, imageCompleteTargetLocal)
	r.restore(r.incarnation)
	assertTargetUnobstructedRepeat(t, r, attempt, stored, []uint64{15_000, 15_839, 15_840})
}
