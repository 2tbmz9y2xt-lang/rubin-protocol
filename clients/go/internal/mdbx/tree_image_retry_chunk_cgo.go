//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"encoding/binary"
	"sync"
)

const (
	_ uint8 = uint8(AfterAbsent) - treeImageAfterDelete
	_ uint8 = treeImageAfterDelete - uint8(AfterAbsent)
)

var (
	imageChunkEmptyRanks          = [2]uint8{2, 7}
	testHookBeforeRetryChunkClone func()
)

// dispatchPresentImageV1 validates Tag 1 retry or Tag 2 chunk against present OLD key 0x02,
// grows fixed hold bytes, clones and re-validates Authority, and runs preflight and commit.
func (e *treePublicEntryV1) dispatchPresentImageV1(old TreeAuthorityV1, publication *TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	if !treeImageAdmitPresentRawV1(publication.Tag, old, publication.Authority) {
		publication.Authority = nil
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	fixedBytes, err := imageFixedBytesV1(uint64(len(publication.Authority)))
	if err != nil {
		publication.Authority = nil
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	if err := e.hold.grow(fixedBytes); err != nil {
		publication.Authority = nil
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	if testHookBeforeRetryChunkClone != nil {
		testHookBeforeRetryChunkClone()
	}
	authorityBytes := bytes.Clone(publication.Authority)
	publication.Authority = nil
	if !treeImageAdmitPresentRawV1(publication.Tag, old, authorityBytes) {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	mode, targetCur, targetLag := retryChunkTargetRolesV1(publication.Tag, old)
	w, unwind, err := e.runRetryChunkPreflightV1(mode, targetCur, targetLag, publication, authorityBytes)
	if err != nil || unwind.kind != 0 {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	return e.commitRetryChunkV1(mode, targetCur, targetLag, publication, authorityBytes, w)
}

// retryChunkTargetRolesV1 derives the stream mode and target CURRENT/LAG generation IDs from old.
func retryChunkTargetRolesV1(tag uint8, old TreeAuthorityV1) (uint8, uint64, uint64) {
	if tag == 1 {
		g := old.Authority.NextGenerationID
		return treeImageModeRetry, g, g + 1
	}
	return treeImageModeChunk, old.Authority.Replay.TargetGenerationID, old.TargetLagGenerationID
}

// runRetryChunkPreflightV1 runs preflight on ORIGINAL OLD, checking presence synthesis and work-read funding.
func (e *treePublicEntryV1) runRetryChunkPreflightV1(mode uint8, targetCur, targetLag uint64, publication *TreeImagePublicationV1, authorityBytes []byte) (uint64, treeUnwindV1, error) {
	s := e.store
	budget := &treePairReadBudgetV1{ledger: treeAccountLedgerV1{e.hold}}
	if err := e.fundRetryChunkMeta02V1(budget, uint64(len(authorityBytes))); err != nil {
		return 0, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	newReader := func() *Reader { return s.newUpdateReaderV1(e.old) }
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return e.fundRetryChunkRecordV1(mu, budget, rec)
	}
	unwind, primary, infra := runRetryChunkReplayPassV1(mode, targetCur, targetLag, publication, newReader, onAdmit, func(p error, goInfra bool) {
		_ = s.abortReadLocked(e.old, p, goInfra)
	})
	if unwind.kind != 0 || primary != nil {
		return 0, unwind, s.abortReadLocked(e.old, primary, infra)
	}
	if err := budget.requireV1(imageRangeWindowBytesV1); err != nil {
		return 0, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	return budget.extra, treeUnwindV1{}, nil
}

// fundRetryChunkMeta02V1 funds max(2*len(OLD_0x02), len(NEW_0x02)) for meta key 0x02 verification.
func (e *treePublicEntryV1) fundRetryChunkMeta02V1(budget *treePairReadBudgetV1, newLen uint64) error {
	_, oldLen, err := imageOldPresenceV1(e.old, e.store.dbis, TreeSchemaV1DBIs()[0], []byte{2})
	if err != nil {
		return err
	}
	twoOld, err := treePairReadSizeV1(oldLen, 0, true)
	if err != nil {
		return err
	}
	return budget.requireV1(max(twoOld, newLen))
}

// fundRetryChunkRecordV1 checks presence synthesis and funds per-record work-read bytes on ORIGINAL OLD.
func (e *treePublicEntryV1) fundRetryChunkRecordV1(mu *sync.Mutex, budget *treePairReadBudgetV1, rec TreeImageRecordV1) (bool, error) {
	var oldLens [2]uint64
	for i := range 2 {
		row := rec.Rows[i]
		present, length, err := e.observeOldPresenceMuV1(mu, row.DBI, row.Key)
		if err != nil {
			return true, err
		}
		if err := checkImagePresenceV1(row.BeforePresent, present); err != nil {
			return false, err
		}
		oldLens[i] = length
	}
	need, err := retryChunkRecordNeedV1(rec.Rows[0], oldLens[0], oldLens[1])
	if err != nil {
		return false, err
	}
	return false, budget.requireV1(need)
}

// observeOldPresenceMuV1 queries ORIGINAL OLD presence and length under mu.
func (e *treePublicEntryV1) observeOldPresenceMuV1(mu *sync.Mutex, dbi DBI, key []byte) (bool, uint64, error) {
	var present bool
	var length uint64
	err := withOldMuV1(mu, func() error {
		var readErr error
		present, length, readErr = imageOldPresenceV1(e.old, e.store.dbis, dbi, key)
		return readErr
	})
	return present, length, err
}

// checkImagePresenceV1 enforces BeforePresent against ORIGINAL OLD presence.
func checkImagePresenceV1(beforePresent, oldPresent bool) error {
	if !beforePresent && oldPresent {
		return adapterError(operationUpdate, EngineStateMismatch, codeKeyExist, "image target key already exists", nil)
	}
	if beforePresent && !oldPresent {
		return adapterError(operationUpdate, EngineStateMismatch, codeNotFound, "image target key not found", nil)
	}
	return nil
}

// retryChunkRecordNeedV1 computes the work-read high-water requirement for one insert, replace, or delete pair.
func retryChunkRecordNeedV1(row Mutation, oldCurLen, oldLagLen uint64) (uint64, error) {
	if !row.BeforePresent {
		return uint64(len(row.Literal)), nil
	}
	twoCur, err := treePairReadSizeV1(oldCurLen, 0, true)
	if err != nil {
		return 0, err
	}
	twoLag, err := treePairReadSizeV1(oldLagLen, 0, true)
	if err != nil {
		return 0, err
	}
	need := max(twoCur, twoLag)
	if row.AfterKind == AfterLiteral {
		need = max(need, uint64(len(row.Literal)))
	}
	return need, nil
}

type treeRetryChunkStateV1 struct {
	store          *Store
	mode           uint8
	targetCur      uint64
	targetLag      uint64
	publication    *TreeImagePublicationV1
	authorityBytes []byte
	limit          uint64
	section        *treeSectionV1
	outcome        updateNativeOutcome
	unwind         treeUnwindV1
	recorded       error
	commitBox      treeImageCommitBoxV1
	done           bool
	committed      bool
}

// commitRetryChunkV1 executes section passes, commit, crossing readback, and Store outcome projection.
func (e *treePublicEntryV1) commitRetryChunkV1(mode uint8, targetCur, targetLag uint64, publication *TreeImagePublicationV1, authorityBytes []byte, w uint64) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	newReader := func() *Reader { return s.newUpdateReaderV1(e.old) }
	st := &treeRetryChunkStateV1{store: s, mode: mode, targetCur: targetCur, targetLag: targetLag, publication: publication, authorityBytes: authorityBytes, limit: w}
	_, unwind := runTreeLockedV1(func(out *transactionOutcome) treeUnwindV1 {
		defer st.cleanupV1(out)
		st.runV1(e, newReader)
		return st.unwind
	})
	cleanup, oldRetained := updateAbortOld(e.old)
	if unwind.kind != 0 && st.outcome.primary == nil {
		return st.outcome.truth, st.outcome.stage, -1, unwind, s.treeUnwoundV1(st.outcome, e.old, cleanup, oldRetained)
	}
	truth, stage, err := s.applyUpdateOutcome(st.outcome, e.old, cleanup, oldRetained)
	return truth, stage, -1, unwind, err
}

// cleanupV1 finalizes outcome and poisoned flags on exit and clears retained references.
func (st *treeRetryChunkStateV1) cleanupV1(out *transactionOutcome) {
	if !st.done && st.committed {
		st.outcome = st.commitBox.outcome
	} else if !st.done && !st.committed && st.section != nil {
		st.outcome = st.section.abortV1(st.recorded)
	}
	out.err = st.outcome.primary
	out.poisoned = st.outcome.retainedWrite != nil || st.outcome.retainedRead != nil
	st.publication.Tag, st.publication.Authority, st.publication.RecordLimit, st.publication.Replay = 0, nil, 0, nil
	st.publication, st.authorityBytes, st.section, st.commitBox = nil, nil, nil, treeImageCommitBoxV1{}
}

// runV1 begins the write section, runs prewrite, write, and final verify passes, then commits.
func (st *treeRetryChunkStateV1) runV1(e *treePublicEntryV1, newReader func() *Reader) {
	var empty treeBudgetV1
	t, outcome := beginTreeSectionV1(st.store.env, st.store.dbis, e.old, empty.ledgerV1())
	if t == nil {
		st.outcome, st.done = outcome, true
		return
	}
	st.section, t.pairReadLimit = t, st.limit
	if !st.runVerifyPassV1(newReader, false, "OLD/write snapshot mismatch") ||
		!st.runP3V1(newReader) ||
		!st.runVerifyPassV1(newReader, true, "final update image mismatch") {
		return
	}
	st.committed = true
	t.commitImageV1(&st.commitBox, func(ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
		return st.runP5TruthV1(newReader, ops)
	})
	st.outcome, st.unwind, st.done = st.commitBox.outcome, st.commitBox.unwind, true
}

// runPassV1 runs one Replay pass in treeSectionV1, aborts on unwind or failure, and returns whether it passed.
func (st *treeRetryChunkStateV1) runPassV1(newReader func() *Reader, onAdmit func(*sync.Mutex, TreeImageRecordV1) (bool, error), tail func() error) bool {
	unwind, err, _ := runRetryChunkReplayPassV1(st.mode, st.targetCur, st.targetLag, st.publication, newReader, onAdmit, func(p error, _ bool) {
		st.recorded = p
	})
	if unwind.kind == 0 && err == nil {
		err = tail()
	}
	if unwind.kind != 0 || err != nil {
		st.unwind, st.outcome, st.done = unwind, st.section.abortV1(err), true
		return false
	}
	return true
}

// runVerifyPassV1 runs P2 (final=false) or P4 (final=true) verification against write_txn.
func (st *treeRetryChunkStateV1) runVerifyPassV1(newReader func() *Reader, final bool, diag string) bool {
	t := st.section
	merge := newImageRangeMergeV1(st.targetCur, st.targetLag)
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		if st.mode == treeImageModeChunk {
			ok, err := merge.advanceRecordV1(rec, sectionMergeOpsV1(t, mu, diag))
			if err != nil {
				return true, err
			}
			if !ok {
				return true, adapterError(operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
			}
		}
		return st.verifyRecordSectionV1(mu, rec, final, diag)
	}
	tail := func() error {
		if err := st.verifyMeta02SectionV1(final, diag); err != nil {
			return err
		}
		if st.mode == treeImageModeChunk {
			ok, err := merge.finishV1(sectionMergeOpsV1(t, nil, diag))
			if err != nil {
				return err
			}
			if !ok {
				return adapterError(operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
			}
		}
		return checkTargetRangesEmptyV1(st.mode, st.targetCur, st.targetLag, t.rangeEmptyV1, diag)
	}
	return st.runPassV1(newReader, onAdmit, tail)
}

// verifyRecordSectionV1 checks one admitted pair against OLD (P2) or expected target rows (P4).
func (st *treeRetryChunkStateV1) verifyRecordSectionV1(mu *sync.Mutex, rec TreeImageRecordV1, final bool, diag string) (bool, error) {
	t := st.section
	for i := range 2 {
		r := rec.Rows[i]
		var err error
		if final {
			err = t.matchImageRowV1(r.DBI, r.Key, r.Literal, r.AfterKind == AfterLiteral, diag)
		} else {
			err = withOldMuV1(mu, func() error { return t.oldMatchV1(r.DBI, r.Key, diag) })
		}
		if err != nil {
			return true, err
		}
	}
	return false, nil
}

// verifyMeta02SectionV1 checks meta key 0x02 against OLD (P2) or authorityBytes (P4).
func (st *treeRetryChunkStateV1) verifyMeta02SectionV1(final bool, diag string) error {
	meta := TreeSchemaV1DBIs()[0]
	if final {
		return st.section.matchLiteralV1(meta, []byte{2}, st.authorityBytes, diag)
	}
	return st.section.oldMatchV1(meta, []byte{2}, diag)
}

// runP3V1 writes admitted insert/replace/delete pairs and replaces meta key 0x02 with the Authority clone.
func (st *treeRetryChunkStateV1) runP3V1(newReader func() *Reader) bool {
	t := st.section
	onAdmit := func(_ *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		for i := range 2 {
			r := rec.Rows[i]
			if err := t.writeImageTargetV1(r.DBI, r.Key, r.Literal, r.BeforePresent, r.AfterKind == AfterLiteral); err != nil {
				return true, err
			}
		}
		return false, nil
	}
	tail := func() error {
		return t.writeImageTargetV1(TreeSchemaV1DBIs()[0], []byte{2}, st.authorityBytes, true, true)
	}
	return st.runPassV1(newReader, onAdmit, tail)
}

// runP5TruthV1 evaluates BOTH OLD and NEW predicates over one crossing read snapshot, selecting OLD first.
func (st *treeRetryChunkStateV1) runP5TruthV1(newReader func() *Reader, ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
	oldOK, newOK := true, true
	merge := newImageRangeMergeV1(st.targetCur, st.targetLag)
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		guarded := guardRetryChunkOpsV1(mu, ops)
		if st.mode == treeImageModeChunk {
			untouchedOK, err := merge.advanceRecordV1(rec, guarded)
			if err != nil {
				return true, err
			}
			oldOK, newOK = oldOK && untouchedOK, newOK && untouchedOK
		}
		var err error
		oldOK, newOK, err = evalRetryChunkRecordP5V1(rec, guarded, oldOK, newOK)
		return err != nil, err
	}
	unwind, primary, _ := runRetryChunkReplayPassV1(st.mode, st.targetCur, st.targetLag, st.publication, newReader, onAdmit, func(p error, _ bool) {
		st.commitBox.recorded = p
	})
	if unwind.kind != 0 || primary != nil {
		return CommitTruthUnknown, unwind, primary
	}
	oldOK, newOK, err := st.evalTailP5V1(ops, &merge, oldOK, newOK)
	if err != nil {
		return CommitTruthUnknown, treeUnwindV1{}, err
	}
	return selectImageTruthV1(oldOK, newOK), treeUnwindV1{}, nil
}

// evalTailP5V1 evaluates key 0x02, untouched target keys, and empty target ranges in crossing readback.
func (st *treeRetryChunkStateV1) evalTailP5V1(ops treeImageReadOpsV1, merge *treeImageRangeMergeV1, oldOK, newOK bool) (bool, bool, error) {
	meta := TreeSchemaV1DBIs()[0]
	eqOld, err := ops.oldEqual(meta, []byte{2})
	if err != nil {
		return false, false, err
	}
	eqNew, err := ops.newRowEqual(meta, []byte{2}, st.authorityBytes, true)
	if err != nil {
		return false, false, err
	}
	oldOK, newOK = all(oldOK, eqOld), all(newOK, eqNew)
	if st.mode == treeImageModeChunk {
		untouchedOK, err := merge.finishV1(ops)
		if err != nil {
			return false, false, err
		}
		oldOK, newOK = all(oldOK, untouchedOK), all(newOK, untouchedOK)
	}
	emptyOK, err := targetRangesEmptyV1(st.mode, st.targetCur, st.targetLag, ops.rangeEmpty)
	if err != nil {
		return false, false, err
	}
	return all(oldOK, emptyOK), all(newOK, emptyOK), nil
}

// evalRetryChunkRecordP5V1 folds OLD and NEW equality for one Kind 1 pair without short-circuiting.
func evalRetryChunkRecordP5V1(rec TreeImageRecordV1, ops treeImageReadOpsV1, oldOK, newOK bool) (bool, bool, error) {
	for i := range 2 {
		r := rec.Rows[i]
		eqOld, err := ops.oldEqual(r.DBI, r.Key)
		if err != nil {
			return false, false, err
		}
		eqNew, err := ops.newRowEqual(r.DBI, r.Key, r.Literal, r.AfterKind == AfterLiteral)
		if err != nil {
			return false, false, err
		}
		oldOK, newOK = oldOK && eqOld, newOK && eqNew
	}
	return oldOK, newOK, nil
}

// sectionMergeOpsV1 adapts treeSectionV1 into treeImageReadOpsV1 for bounded cursor merge in P2/P4.
func sectionMergeOpsV1(t *treeSectionV1, mu *sync.Mutex, diag string) treeImageReadOpsV1 {
	ops := treeImageReadOpsV1{
		oldNextKey: t.oldNextKeyInPrefixV1,
		nextKey:    t.nextKeyInPrefixV1,
		oldEqual: func(dbi DBI, key []byte) (bool, error) {
			err := t.oldMatchV1(dbi, key, diag)
			return err == nil, err
		},
	}
	if mu != nil {
		return guardRetryChunkOpsV1(mu, ops)
	}
	return ops
}

// guardRetryChunkOpsV1 serializes ORIGINAL OLD readback operations with Reader reads under mu.
func guardRetryChunkOpsV1(mu *sync.Mutex, ops treeImageReadOpsV1) treeImageReadOpsV1 {
	ops = guardOldEqualV1(mu, ops)
	baseNext := ops.oldNextKey
	ops.oldNextKey = func(rank uint8, prefix, seek []byte) ([]byte, bool, error) {
		var key []byte
		var found bool
		err := withOldMuV1(mu, func() error {
			var readErr error
			key, found, readErr = baseNext(rank, prefix, seek)
			return readErr
		})
		return key, found, err
	}
	return ops
}

// targetRangesEmptyV1 checks target emptiness on ranks {1,2,7,8} for retry or {2,7} for chunk.
func targetRangesEmptyV1(mode uint8, targetCur, targetLag uint64, rangeEmpty func(uint8, []byte) (bool, error)) (bool, error) {
	ranks := imageOwnedRanks[:]
	if mode == treeImageModeChunk {
		ranks = imageChunkEmptyRanks[:]
	}
	allEmpty := true
	var prefix [8]byte
	for _, rank := range ranks {
		for _, gen := range [2]uint64{targetCur, targetLag} {
			binary.BigEndian.PutUint64(prefix[:], gen)
			empty, err := rangeEmpty(rank, prefix[:])
			if err != nil {
				return false, err
			}
			allEmpty = allEmpty && empty
		}
	}
	return allEmpty, nil
}

// checkTargetRangesEmptyV1 rejects non-empty target ranges with EngineStateMismatch and diag.
func checkTargetRangesEmptyV1(mode uint8, targetCur, targetLag uint64, rangeEmpty func(uint8, []byte) (bool, error), diag string) error {
	empty, err := targetRangesEmptyV1(mode, targetCur, targetLag, rangeEmpty)
	if err != nil {
		return err
	}
	if !empty {
		return adapterError(operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
	}
	return nil
}

// treeImageRangeCursorV1 tracks O(1) bounded cursor progress over one (rank, generation) prefix.
type treeImageRangeCursorV1 struct {
	rank   uint8
	prefix [8]byte
	seek   [47]byte
	slen   int
}

// setAfter advances the cursor strictly past key.
func (c *treeImageRangeCursorV1) setAfter(key []byte) {
	n := copy(c.seek[:46], key)
	c.seek[n] = 0
	c.slen = n + 1
}

// treeImageRangeMergeV1 coordinates bounded lockstep cursor merges on ranks 1 and 8 for targetCur and targetLag.
type treeImageRangeMergeV1 struct {
	cursors [2][2]treeImageRangeCursorV1
}

// newImageRangeMergeV1 initializes cursors for ranks 1 and 8 across targetCur and targetLag.
func newImageRangeMergeV1(targetCur, targetLag uint64) treeImageRangeMergeV1 {
	var m treeImageRangeMergeV1
	ranks, gens := [2]uint8{1, 8}, [2]uint64{targetCur, targetLag}
	for r := range 2 {
		for g := range 2 {
			c := &m.cursors[r][g]
			c.rank = ranks[r]
			binary.BigEndian.PutUint64(c.prefix[:], gens[g])
			c.slen = copy(c.seek[:], c.prefix[:])
		}
	}
	return m
}

// advanceRecordV1 verifies untouched keys strictly before rec on ranks 1 and 8 using O(1) RAM.
func (m *treeImageRangeMergeV1) advanceRecordV1(rec TreeImageRecordV1, ops treeImageReadOpsV1) (bool, error) {
	rank := rec.Rows[0].DBI.Rank
	if rank == 0 {
		return true, nil
	}
	idx := 0
	if rank == 8 {
		idx = 1
	}
	allOK := true
	for side := range 2 {
		c := &m.cursors[idx][side]
		ok, err := m.drainCursorV1(c, rec.Rows[side].Key, ops)
		if err != nil {
			return false, err
		}
		allOK = allOK && ok
		c.setAfter(rec.Rows[side].Key)
	}
	return allOK, nil
}

// finishV1 drains all remaining untouched keys on ranks 1 and 8 after Replay exits.
func (m *treeImageRangeMergeV1) finishV1(ops treeImageReadOpsV1) (bool, error) {
	allOK := true
	for r := range 2 {
		for side := range 2 {
			ok, err := m.drainCursorV1(&m.cursors[r][side], nil, ops)
			if err != nil {
				return false, err
			}
			allOK = allOK && ok
		}
	}
	return allOK, nil
}

// drainCursorV1 walks ORIGINAL OLD and candidate keys strictly before limitKey in lockstep using O(1) RAM.
func (m *treeImageRangeMergeV1) drainCursorV1(c *treeImageRangeCursorV1, limitKey []byte, ops treeImageReadOpsV1) (bool, error) {
	dbi := TreeSchemaV1DBIs()[c.rank]
	for {
		okOld, kOld, err := nextBeforeLimitV1(c, limitKey, ops.oldNextKey)
		if err != nil {
			return false, err
		}
		okCur, kCur, err := nextBeforeLimitV1(c, limitKey, ops.nextKey)
		if err != nil {
			return false, err
		}
		if all(!okOld, !okCur) {
			return true, nil
		}
		if !all(okOld == okCur, bytes.Equal(kOld, kCur)) {
			return false, nil
		}
		eq, err := ops.oldEqual(dbi, kOld)
		if !all(err == nil, eq) {
			return false, err
		}
		c.setAfter(kOld)
	}
}

// nextBeforeLimitV1 returns the next key in c's prefix strictly less than limitKey (or any if limitKey == nil).
func nextBeforeLimitV1(c *treeImageRangeCursorV1, limitKey []byte, next func(uint8, []byte, []byte) ([]byte, bool, error)) (bool, []byte, error) {
	k, ok, err := next(c.rank, c.prefix[:], c.seek[:c.slen])
	if err != nil || !ok {
		return false, nil, err
	}
	if limitKey != nil && bytes.Compare(k, limitKey) >= 0 {
		return false, nil, nil
	}
	return true, k, nil
}

// runRetryChunkReplayPassV1 runs one Replay pass with fresh expiring Reader and retry/chunk sink guards.
func runRetryChunkReplayPassV1(
	mode uint8,
	targetCur, targetLag uint64,
	publication *TreeImagePublicationV1,
	newReader func() *Reader,
	onAdmit func(*sync.Mutex, TreeImageRecordV1) (bool, error),
	onGoexit func(error, bool),
) (treeUnwindV1, error, bool) {
	stream := &treeImageRetryChunkStreamLaw{mode: mode, targetCur: targetCur, targetLag: targetLag, limit: publication.RecordLimit}
	return runImageStreamPassV1(stream, publication, newReader, onAdmit, onGoexit)
}
