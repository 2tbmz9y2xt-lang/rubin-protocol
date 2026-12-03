//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"sync"
)

const _, _ uint8 = uint8(AfterAbsent) - treeImageAfterDelete, treeImageAfterDelete - uint8(AfterAbsent)

var imageChunkEmptyRanks = [2]uint8{2, 7}

// mapImageCapacityErrV1 translates reservation-capacity refusal into public Capacity/update/-30417 while preserving other errors.
func mapImageCapacityErrV1(err error) error {
	if any(err) == any(errOperationReservationCapacity) {
		return updateBoundError()
	}
	return err
}

// admitPresentImageV1 inspects borrowed OLD and NEW Authority bytes without copying and grows fixed hold bytes.
func (e *treePublicEntryV1) admitPresentImageV1(oldRaw []byte, publication *TreeImagePublicationV1) (uint8, uint64, uint64, error, bool) {
	mode, targetCur, targetLag, admitted, oldErr := treeImageAdmitPresentRawPairV1(publication.Tag, oldRaw, publication.Authority)
	if oldErr != nil {
		return 0, 0, 0, treeIntegrity(operationUpdate, oldErr), true
	}
	if !admitted {
		return 0, 0, 0, updateInvalidBatch(), false
	}
	fixedBytes, err := imageFixedBytesV1(uint64(len(publication.Authority)))
	if err == nil {
		err = e.hold.grow(fixedBytes)
	}
	return mode, targetCur, targetLag, mapImageCapacityErrV1(err), false
}

// dispatchPresentImageV1 admits and funds present-key-0x02 retry/chunk publications, then runs finishPresentImageV1.
func (e *treePublicEntryV1) dispatchPresentImageV1(oldRaw []byte, inspectedHash [32]byte, publication *TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	mode, targetCur, targetLag, err, infra := e.admitPresentImageV1(oldRaw, publication)
	if err != nil {
		publication.Authority = nil
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, e.store.abortReadLocked(e.old, err, infra)
	}
	return e.finishPresentImageV1(oldRaw, inspectedHash, mode, targetCur, targetLag, publication)
}

// finishPresentImageV1 clones publication.Authority after fixed hold growth, re-validates against inspectedHash and OLD, and commits.
func (e *treePublicEntryV1) finishPresentImageV1(oldRaw []byte, inspectedHash [32]byte, mode uint8, targetCur, targetLag uint64, publication *TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	authorityBytes := bytes.Clone(publication.Authority)
	publication.Authority = nil
	_, _, _, ok, recheckErr := treeImageAdmitPresentRawPairV1(publication.Tag, oldRaw, authorityBytes)
	if sha3.Sum256(authorityBytes) != inspectedHash || recheckErr != nil || !ok {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, e.store.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	w, maxKey, unwind, err := e.runRetryChunkPreflightV1(mode, targetCur, targetLag, uint64(len(oldRaw)), publication, authorityBytes)
	if err != nil || unwind.kind != 0 {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	return e.commitRetryChunkV1(mode, targetCur, targetLag, publication, authorityBytes, w, maxKey)
}

// runRetryChunkPreflightV1 runs preflight on ORIGINAL OLD, checking presence synthesis and work-read funding.
func (e *treePublicEntryV1) runRetryChunkPreflightV1(mode uint8, targetCur, targetLag, oldMetaLen uint64, publication *TreeImagePublicationV1, authorityBytes []byte) (uint64, uint64, treeUnwindV1, error) {
	s, budget, maxKey := e.store, &treePairReadBudgetV1{ledger: treeAccountLedgerV1{e.hold}}, uint64(0)
	stream := &treeImageRetryChunkStreamLaw{mode: mode, targetCur: targetCur, targetLag: targetLag, limit: publication.RecordLimit}
	unwind, primary, infra := runImageStreamPassV1(stream, publication, func() *Reader { r := s.newUpdateReaderV1(e.old); maxKey = r.maxKey; return r }, func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return e.fundRetryChunkRecordV1(mu, budget, rec)
	}, false, func(p error, goInfra bool) { _ = s.abortReadLocked(e.old, p, goInfra) })
	if unwind.kind != 0 || primary != nil {
		return 0, 0, unwind, s.abortReadLocked(e.old, primary, infra)
	}
	if err := requireScaledReadV1(budget, oldMetaLen, max(uint64(len(authorityBytes)), imageRangeWindowBytesV1)); err != nil {
		return 0, 0, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	return budget.extra, maxKey, treeUnwindV1{}, nil
}

// fundRetryChunkRecordV1 checks presence synthesis and funds per-record work-read bytes on ORIGINAL OLD.
func (e *treePublicEntryV1) fundRetryChunkRecordV1(mu *sync.Mutex, budget *treePairReadBudgetV1, rec TreeImageRecordV1) (bool, error) {
	var oldLens [2]uint64
	for i := range 2 {
		row := rec.Rows[i]
		var present bool
		var length uint64
		if err := withOldMuV1(mu, func() error {
			var e2 error
			present, length, e2 = imageOldPresenceV1(e.old, e.store.dbis, row.DBI, row.Key)
			return e2
		}); err != nil {
			return true, err
		}
		if err := checkImagePresenceV1(row.BeforePresent, present); err != nil {
			return false, err
		}
		oldLens[i] = length
	}
	row := rec.Rows[0]
	if !row.BeforePresent {
		return false, mapImageCapacityErrV1(budget.requireV1(uint64(len(row.Literal))))
	}
	var floor uint64
	if row.AfterKind == AfterLiteral {
		floor = uint64(len(row.Literal))
	}
	return false, requireScaledReadV1(budget, max(oldLens[0], oldLens[1]), floor)
}

// requireScaledReadV1 funds max(2*oldMax, floor), mapping overflow or capacity refusal to EngineCapacity.
func requireScaledReadV1(budget *treePairReadBudgetV1, oldMax, floor uint64) error {
	twoOld, err := treePairReadSizeV1(oldMax, 0, true)
	if err == nil {
		err = budget.requireV1(max(twoOld, floor))
	}
	return mapImageCapacityErrV1(err)
}

// checkImagePresenceV1 enforces BeforePresent against ORIGINAL OLD presence.
func checkImagePresenceV1(beforePresent, oldPresent bool) error {
	if beforePresent == oldPresent {
		return nil
	}
	code := codeKeyExist
	if beforePresent {
		code = codeNotFound
	}
	return adapterError(operationUpdate, EngineStateMismatch, code, nativeDiagnostic(code), nil)
}

type treeRetryChunkStateV1 struct {
	store                               *Store
	mode                                uint8
	targetCur, targetLag, limit, maxKey uint64
	publication                         *TreeImagePublicationV1
	authorityBytes                      []byte
	section                             *treeSectionV1
	outcome                             updateNativeOutcome
	unwind                              treeUnwindV1
	recorded                            error
	commitBox                           treeImageCommitBoxV1
	done, committed                     bool
}

// commitRetryChunkV1 executes section passes, commit, crossing readback, and Store outcome projection.
func (e *treePublicEntryV1) commitRetryChunkV1(mode uint8, targetCur, targetLag uint64, publication *TreeImagePublicationV1, authorityBytes []byte, w, maxKey uint64) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s, newReader := e.store, func() *Reader { return e.store.newUpdateReaderV1(e.old) }
	st := &treeRetryChunkStateV1{store: s, mode: mode, targetCur: targetCur, targetLag: targetLag, publication: publication, authorityBytes: authorityBytes, limit: w, maxKey: maxKey}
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
	out.err, out.poisoned = st.outcome.primary, st.outcome.retainedWrite != nil || st.outcome.retainedRead != nil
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
	if !st.runVerifyPassV1(newReader, false, "OLD/write snapshot mismatch") || !st.runP3V1(newReader) || !st.runVerifyPassV1(newReader, true, "final update image mismatch") {
		return
	}
	st.committed = true
	t.commitImageV1(&st.commitBox, func(ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
		return st.runP5TruthV1(newReader, ops)
	})
	st.outcome, st.unwind, st.done = st.commitBox.outcome, st.commitBox.unwind, true
}

// runPassV1 runs one Replay pass in treeSectionV1, aborts on unwind or failure, and returns whether it passed.
func (st *treeRetryChunkStateV1) runPassV1(newReader func() *Reader, onAdmit func(*sync.Mutex, TreeImageRecordV1) (bool, error), writePass bool, tail func() error) bool {
	stream := &treeImageRetryChunkStreamLaw{mode: st.mode, targetCur: st.targetCur, targetLag: st.targetLag, limit: st.publication.RecordLimit}
	unwind, err, _ := runImageStreamPassV1(stream, st.publication, newReader, onAdmit, writePass, func(p error, _ bool) { st.recorded = p })
	if unwind.kind == 0 && err == nil {
		err = tail()
	}
	if unwind.kind != 0 || err != nil {
		st.unwind, st.outcome, st.done = unwind, st.section.abortV1(err), true
		return false
	}
	return true
}

// imageMergeErrV1 maps native key integrity errors or mismatch into EngineError.
func imageMergeErrV1(ok bool, err error, diag string) error {
	if errors.Is(err, errTreeImageNativeKey) {
		return adapterError(operationUpdate, EngineIntegrity, codeProblem, errTreeImageNativeKey.Error(), nil)
	}
	if err != nil || ok {
		return err
	}
	return adapterError(operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
}

// runVerifyPassV1 runs prewrite (final=false) or final (final=true) verification against write_txn.
func (st *treeRetryChunkStateV1) runVerifyPassV1(newReader func() *Reader, final bool, diag string) bool {
	t, merge := st.section, newImageRangeMergeV1(st.targetCur, st.targetLag, st.maxKey)
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		if st.mode == treeImageModeChunk {
			ops := sectionMergeOpsV1(t, mu)
			ok, err := merge.advanceRecordV1(rec.Rows[0].DBI.Rank, rec.Rows[0].Key, rec.Rows[1].Key, treeImageMergeOpsV1{ops.oldNextKey, ops.nextKey, ops.oldEqual})
			if err := imageMergeErrV1(ok, err, diag); err != nil {
				return true, err
			}
		}
		return st.verifyRecordSectionV1(mu, rec, final, diag)
	}
	tail := func() error {
		var err error
		if final {
			err = t.matchLiteralV1(TreeSchemaV1DBIs()[0], []byte{2}, st.authorityBytes, diag)
		} else {
			err = t.oldMatchV1(TreeSchemaV1DBIs()[0], []byte{2}, diag)
		}
		if err != nil {
			return err
		}
		if st.mode == treeImageModeChunk {
			ops := sectionMergeOpsV1(t, nil)
			ok, err := merge.finishV1(treeImageMergeOpsV1{ops.oldNextKey, ops.nextKey, ops.oldEqual})
			if err := imageMergeErrV1(ok, err, diag); err != nil {
				return err
			}
		}
		return st.verifyTargetEmptyV1(final, diag)
	}
	return st.runPassV1(newReader, onAdmit, false, tail)
}

// verifyTargetEmptyV1 checks target emptiness on write_txn and, in prewrite verification, ORIGINAL OLD.
func (st *treeRetryChunkStateV1) verifyTargetEmptyV1(final bool, diag string) error {
	empty, err := targetRangesEmptyV1(st.mode, st.targetCur, st.targetLag, st.section.rangeEmptyV1)
	if err == nil && !final {
		oldEmpty, oldErr := targetRangesEmptyV1(st.mode, st.targetCur, st.targetLag, func(rank uint8, p []byte) (bool, error) {
			_, found, e := st.section.oldNextKeyInPrefixV1(rank, p, p)
			return !found && e == nil, e
		})
		empty, err = empty && oldEmpty, oldErr
	}
	return imageMergeErrV1(empty, err, diag)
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

// runP3V1 serializes pair writes with Reader calls, then replaces meta key 0x02 with the Authority clone.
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
	return st.runPassV1(newReader, onAdmit, true, func() error {
		return t.writeImageTargetV1(TreeSchemaV1DBIs()[0], []byte{2}, st.authorityBytes, true, true)
	})
}

// runP5TruthV1 evaluates BOTH OLD and NEW predicates over one crossing read snapshot, selecting OLD first.
func (st *treeRetryChunkStateV1) runP5TruthV1(newReader func() *Reader, ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
	oldOK, newOK, merge := true, true, newImageRangeMergeV1(st.targetCur, st.targetLag, st.maxKey)
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		guarded := guardRetryChunkOpsV1(mu, ops)
		if st.mode == treeImageModeChunk {
			untouchedOK, err := merge.advanceRecordV1(rec.Rows[0].DBI.Rank, rec.Rows[0].Key, rec.Rows[1].Key, treeImageMergeOpsV1{guarded.oldNextKey, guarded.nextKey, guarded.oldEqual})
			if err != nil {
				return true, imageMergeErrV1(false, err, "")
			}
			oldOK, newOK = oldOK && untouchedOK, newOK && untouchedOK
		}
		var err error
		oldOK, newOK, err = evalRetryChunkRecordP5V1(rec, guarded, oldOK, newOK)
		return err != nil, err
	}
	stream := &treeImageRetryChunkStreamLaw{mode: st.mode, targetCur: st.targetCur, targetLag: st.targetLag, limit: st.publication.RecordLimit}
	unwind, primary, _ := runImageStreamPassV1(stream, st.publication, newReader, onAdmit, false, func(p error, _ bool) { st.commitBox.recorded = p })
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
	eqNew, err := ops.newEqual(meta, []byte{2}, st.authorityBytes)
	if err != nil {
		return false, false, err
	}
	oldOK, newOK = all(oldOK, eqOld), all(newOK, eqNew)
	if st.mode == treeImageModeChunk {
		untouchedOK, err := merge.finishV1(treeImageMergeOpsV1{ops.oldNextKey, ops.nextKey, ops.oldEqual})
		if err != nil {
			return false, false, imageMergeErrV1(false, err, "")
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
		var eqNew bool
		if r.AfterKind == AfterLiteral {
			eqNew, err = ops.newEqual(r.DBI, r.Key, r.Literal)
		} else {
			eqNew, err = ops.newAbsentEqual(r.DBI, r.Key)
		}
		if err != nil {
			return false, false, err
		}
		oldOK, newOK = oldOK && eqOld, newOK && eqNew
	}
	return oldOK, newOK, nil
}

// sectionMergeOpsV1 adapts treeSectionV1 into treeImageReadOpsV1 for bounded cursor merge.
func sectionMergeOpsV1(t *treeSectionV1, mu *sync.Mutex) treeImageReadOpsV1 {
	ops := treeImageReadOpsV1{oldNextKey: t.oldNextKeyInPrefixV1, nextKey: t.nextKeyInPrefixV1, oldEqual: t.oldEqualV1}
	if mu != nil {
		return guardRetryChunkOpsV1(mu, ops)
	}
	return ops
}

// guardRetryChunkOpsV1 serializes ORIGINAL OLD readback operations with Reader reads under mu.
func guardRetryChunkOpsV1(mu *sync.Mutex, ops treeImageReadOpsV1) treeImageReadOpsV1 {
	ops, baseNext := guardOldEqualV1(mu, ops), ops.oldNextKey
	ops.oldNextKey = func(rank uint8, prefix, seek []byte) (key []byte, found bool, err error) {
		err = withOldMuV1(mu, func() error { var e error; key, found, e = baseNext(rank, prefix, seek); return e })
		return key, found, err
	}
	return ops
}

// targetRangesEmptyV1 checks target emptiness on ranks {1,2,7,8} for retry or {2,7} for chunk.
func targetRangesEmptyV1(mode uint8, targetCur, targetLag uint64, rangeEmpty func(uint8, []byte) (bool, error)) (bool, error) {
	ranks, allEmpty := imageOwnedRanks[:], true
	if mode == treeImageModeChunk {
		ranks = imageChunkEmptyRanks[:]
	}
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
