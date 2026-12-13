//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math/bits"
)

const _, _ uint8 = uint8(AfterAbsent) - treeImageAfterDelete, treeImageAfterDelete - uint8(AfterAbsent)

var imageChunkEmptyRanks = [2]uint8{2, 7}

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
	_, roles, ok, recheckErr := treeImageInspectPresentPairV1(publication.Tag, oldRaw, authorityBytes)
	if sha3.Sum256(authorityBytes) != inspectedHash || recheckErr != nil || !ok {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, e.store.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	oldLen := uint64(len(oldRaw))
	_ = e.hold.shrink(oldLen)
	w, maxKey, unwind, err := e.runRetryChunkPreflightV1(mode, targetCur, targetLag, oldLen, publication, authorityBytes, &roles)
	if err != nil || unwind.kind != 0 {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	return e.commitRetryChunkV1(mode, targetCur, targetLag, publication, authorityBytes, w, maxKey, roles)
}

// Seal the largest comparison window after replay and before opening a writer.
func (e *treePublicEntryV1) runRetryChunkPreflightV1(mode uint8, targetCur, targetLag, oldMetaLen uint64, publication *TreeImagePublicationV1, authorityBytes []byte, roles *treeRetryRolesV1) (uint64, uint64, treeUnwindV1, error) {
	s := e.store
	reader, budget := s.newUpdateReaderV1(e.old), &treePairReadBudgetV1{ledger: treeAccountLedgerV1{e.hold}}
	stream := &treeImageRetryChunkStreamLaw{mode: mode, targetCur: targetCur, targetLag: targetLag, limit: publication.RecordLimit}
	unwind, primary, infra := runImageStreamPassV1(stream, publication, reader, func(rec TreeImageRecordV1) (bool, error) {
		return e.fundRetryChunkRecordV1(budget, rec)
	}, func(p error, goInfra bool) { _ = s.abortReadLocked(e.old, p, goInfra) })
	if unwind.kind != 0 || primary != nil {
		return 0, 0, unwind, s.abortReadLocked(e.old, primary, infra)
	}
	if err := requireScaledReadV1(budget, oldMetaLen, max(uint64(len(authorityBytes)), imageRangeWindowBytesV1)); err != nil {
		return 0, 0, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	if mode == treeImageModeRetry {
		if infra, err := e.admitRetryRowsV1(budget, roles); err != nil {
			return 0, 0, treeUnwindV1{}, s.abortReadLocked(e.old, err, infra)
		}
	}
	return budget.extra, reader.maxKey, treeUnwindV1{}, nil
}

func (e *treePublicEntryV1) fundRetryChunkRecordV1(budget *treePairReadBudgetV1, rec TreeImageRecordV1) (bool, error) {
	var oldLens [2]uint64
	for i := range 2 {
		row := rec.Rows[i]
		present, length, err := imageOldPresenceV1(e.old, e.store.dbis, row.DBI, row.Key)
		if err != nil {
			return true, err
		}
		if err := checkImagePresenceV1(row.BeforePresent, present); err != nil {
			return false, err
		}
		oldLens[i] = length
	}
	return false, requireScaledReadV1(budget, max(oldLens[0], oldLens[1]), uint64(len(rec.Rows[0].Literal)))
}

func requireScaledReadV1(budget *treePairReadBudgetV1, oldMax, floor uint64) error {
	twoOld, err := treePairReadSizeV1(oldMax, 0, true)
	if err == nil {
		err = budget.requireV1(max(twoOld, floor))
	}
	return mapImageCapacityErrV1(err)
}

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
	roles                               treeRetryRolesV1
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

// Retain the original transaction through write verification and any crossing readback.
func (e *treePublicEntryV1) commitRetryChunkV1(mode uint8, targetCur, targetLag uint64, publication *TreeImagePublicationV1, authorityBytes []byte, w, maxKey uint64, roles treeRetryRolesV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s, newReader := e.store, func() *Reader { return e.store.newUpdateReaderV1(e.old) }
	st := &treeRetryChunkStateV1{roles: roles, store: s, mode: mode, targetCur: targetCur, targetLag: targetLag, publication: publication, authorityBytes: authorityBytes, limit: w, maxKey: maxKey}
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

func (st *treeRetryChunkStateV1) runPassV1(newReader func() *Reader, onAdmit func(TreeImageRecordV1) (bool, error), tail func() error) bool {
	stream := &treeImageRetryChunkStreamLaw{mode: st.mode, targetCur: st.targetCur, targetLag: st.targetLag, limit: st.publication.RecordLimit}
	unwind, err, _ := runImageStreamPassV1(stream, st.publication, newReader(), onAdmit, func(p error, _ bool) { st.recorded = p })
	if unwind.kind == 0 && err == nil {
		err = tail()
	}
	if unwind.kind != 0 || err != nil {
		st.unwind, st.outcome, st.done = unwind, st.section.abortV1(err), true
		return false
	}
	return true
}

func imageMergeErrV1(ok bool, err error, diag string) error {
	if errors.Is(err, errTreeImageNativeKey) {
		return adapterError(operationUpdate, EngineIntegrity, codeProblem, errTreeImageNativeKey.Error(), nil)
	}
	if err != nil || ok {
		return err
	}
	return adapterError(operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
}

func (st *treeRetryChunkStateV1) runVerifyPassV1(newReader func() *Reader, final bool, diag string) bool {
	t, merge := st.section, newImageRangeMergeV1(st.targetCur, st.targetLag, st.maxKey)
	mergeOps := t.imageMergeOpsV1(t.write)
	onAdmit := func(rec TreeImageRecordV1) (bool, error) {
		if st.mode == treeImageModeChunk {
			ok, err := merge.advanceRecordV1(rec.Rows[0].DBI.Rank, rec.Rows[0].Key, rec.Rows[1].Key, mergeOps)
			if err := imageMergeErrV1(ok, err, diag); err != nil {
				return true, err
			}
		}
		return st.verifyRecordSectionV1(rec, final, diag)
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
			ok, err := merge.finishV1(mergeOps)
			if err := imageMergeErrV1(ok, err, diag); err != nil {
				return err
			}
		}
		return st.verifyTargetEmptyV1(final, diag)
	}
	return st.runPassV1(newReader, onAdmit, tail)
}

func (st *treeRetryChunkStateV1) verifyTargetEmptyV1(final bool, diag string) error {
	writeRange, oldRange := st.section.keyRangeEmptyV1, st.section.oldRangeEmptyV1
	if st.mode == treeImageModeRetry {
		writeRange, oldRange = imageWriterRangeV1(writeRange, diag), imageWriterRangeV1(oldRange, diag)
	}
	empty, err := targetRangesEmptyV1(st.mode, st.targetCur, st.targetLag, writeRange)
	if err == nil && !final {
		oldEmpty, oldErr := targetRangesEmptyV1(st.mode, st.targetCur, st.targetLag, oldRange)
		empty, err = empty && oldEmpty, oldErr
	}
	if err := imageMergeErrV1(empty, err, diag); err != nil || st.mode != treeImageModeRetry {
		return err
	}
	ok, err := st.roles.unchangedV1(st.section.newImageReadOpsV1(st.section.write).oldEqual, false)
	return imageMergeErrV1(ok, err, diag)
}

func (st *treeRetryChunkStateV1) verifyRecordSectionV1(rec TreeImageRecordV1, final bool, diag string) (bool, error) {
	t := st.section
	for i := range 2 {
		r := rec.Rows[i]
		var err error
		if final {
			err = t.matchImageRowV1(r.DBI, r.Key, r.Literal, r.AfterKind == AfterLiteral, diag)
		} else {
			err = t.oldMatchV1(r.DBI, r.Key, diag)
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
	onAdmit := func(rec TreeImageRecordV1) (bool, error) {
		for i := range 2 {
			r := rec.Rows[i]
			if err := t.writeImageTargetV1(r.DBI, r.Key, r.Literal, r.BeforePresent, r.AfterKind == AfterLiteral); err != nil {
				return true, err
			}
		}
		return false, nil
	}
	return st.runPassV1(newReader, onAdmit, func() error {
		return t.writeImageTargetV1(TreeSchemaV1DBIs()[0], []byte{2}, st.authorityBytes, true, true)
	})
}

// runP5TruthV1 evaluates BOTH OLD and NEW predicates over one crossing read snapshot, selecting OLD first.
func (st *treeRetryChunkStateV1) runP5TruthV1(newReader func() *Reader, ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
	oldOK, newOK, merge := true, true, newImageRangeMergeV1(st.targetCur, st.targetLag, st.maxKey)
	onAdmit := func(rec TreeImageRecordV1) (bool, error) {
		if st.mode == treeImageModeChunk {
			untouchedOK, err := merge.advanceRecordV1(rec.Rows[0].DBI.Rank, rec.Rows[0].Key, rec.Rows[1].Key, ops.merge)
			if err != nil {
				return true, imageMergeErrV1(false, err, "")
			}
			oldOK, newOK = oldOK && untouchedOK, newOK && untouchedOK
		}
		var err error
		oldOK, newOK, err = evalRetryChunkRecordP5V1(rec, ops, oldOK, newOK)
		return err != nil, err
	}
	stream := &treeImageRetryChunkStreamLaw{mode: st.mode, targetCur: st.targetCur, targetLag: st.targetLag, limit: st.publication.RecordLimit}
	unwind, primary, _ := runImageStreamPassV1(stream, st.publication, newReader(), onAdmit, func(p error, _ bool) { st.commitBox.recorded = p })
	if unwind.kind != 0 || primary != nil {
		return CommitTruthUnknown, unwind, primary
	}
	oldOK, newOK, err := st.evalTailP5V1(ops, &merge, oldOK, newOK)
	if err != nil {
		return CommitTruthUnknown, treeUnwindV1{}, err
	}
	return selectImageTruthV1(oldOK, newOK), treeUnwindV1{}, nil
}

func (st *treeRetryChunkStateV1) evalTailP5V1(ops treeImageReadOpsV1, merge *treeImageRangeMergeV1, oldOK, newOK bool) (bool, bool, error) {
	oldOK, newOK, err := ops.authorityP5V1(st.authorityBytes, oldOK, newOK)
	if err != nil {
		return false, false, err
	}
	if st.mode == treeImageModeChunk {
		untouchedOK, err := merge.finishV1(ops.merge)
		if err != nil {
			return false, false, imageMergeErrV1(false, err, "")
		}
		oldOK, newOK = all(oldOK, untouchedOK), all(newOK, untouchedOK)
	}
	emptyOK, err := targetRangesEmptyV1(st.mode, st.targetCur, st.targetLag, ops.keyRangeEmpty)
	if err != nil {
		return false, false, err
	}
	if st.mode == treeImageModeRetry {
		same, err := st.roles.unchangedV1(ops.oldEqual, true)
		if err != nil {
			return false, false, err
		}
		emptyOK = emptyOK && same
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

func targetRangesEmptyV1(mode uint8, targetCur, targetLag uint64, rangeEmpty func(uint8, []byte) (bool, error)) (bool, error) {
	ranks := imageOwnedRanks[:]
	if mode == treeImageModeChunk {
		ranks = imageChunkEmptyRanks[:]
	}
	return imageRangesEmptyV1(ranks, []uint64{targetCur, targetLag}, rangeEmpty)
}

func retryRoleKeyV1(kind byte, gen uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{kind}, gen)
}

// Read and fund exactly the admitted bytes, rejecting bad widths before borrowing.
func (e *treePublicEntryV1) retryMetaV1(budget *treePairReadBudgetV1, key []byte) ([]byte, bool, error) {
	row, err := updateNativeImage(e.old, e.store.dbis[0], key)
	if err != nil {
		return nil, true, err
	}
	lo, hi := treeMetaBounds(key[0])
	n := uint64(row.length)
	if !row.present || !validRawValueLength(n, lo, hi) {
		return nil, true, treeIntegrity(operationUpdate, errSchema)
	}
	if err := requireScaledReadV1(budget, n, 0); err != nil {
		return nil, false, err
	}
	view, err := treeBorrowV1(row)
	return view.value, true, err
}

// From a prefix with work prev, n more blocks contribute between n and
// n*2^256 inclusive. The endpoints are uint320 big-endian integers: at
// the upper edge the high limb is n and all four lower limbs are zero.
func retryWorkStepOKV1(next, prev [40]byte, n uint64) bool {
	var low, high [40]byte
	binary.BigEndian.PutUint64(low[32:], n)
	binary.BigEndian.PutUint64(high[:8], n)
	var borrow uint64
	for off := 32; off >= 0; off -= 8 {
		word, b := bits.Sub64(binary.BigEndian.Uint64(next[off:]), binary.BigEndian.Uint64(prev[off:]), borrow)
		binary.BigEndian.PutUint64(next[off:], word)
		borrow = b
	}
	return borrow == 0 && bytes.Compare(next[:], low[:]) >= 0 && bytes.Compare(next[:], high[:]) <= 0
}

// A stable pair may carry positive debt within the permitted lag interval.
func retryLagOKV1(cur, lag TreeEndpointV1) bool {
	if cur.Kind == TreeEndpointPreGenesisV1 || cur.Height < 15120 {
		return lag.Kind == TreeEndpointPreGenesisV1
	}
	b := ordinaryEnvelopeLag(cur.Height) - 1
	if lag.Kind == TreeEndpointPreGenesisV1 {
		return b < 1440
	}
	// Every legal APPLIED prefix here has a strictly lower height than CURRENT.
	return cur.BlockHash != lag.BlockHash && lag.Height <= b && b-lag.Height <= 1440 && retrySharedWorkV1(cur, lag)
}

// These two bounded observations live only during retry admission. Later phases
// compare the original bytes, not a reconstruction from these scalars.
type retryMemberV1 struct {
	treeRoleBoundV1
	counters TreeRoleCountersV1
}

// TreeImageRetryCountersV1 checks the decoded size and count before the binding read.
func TreeImageRetryCountersV1(size, count uint64) bool {
	return retryCounterSizeOKV1(size, count)
}

// TreeImageRetryBindingV1 checks a decoded active binding against its counters, role and original allocation.
func TreeImageRetryBindingV1(root RootBindingV1, counters TreeRoleCountersV1, role TreeRoleSelectorV1, nextID uint64) bool {
	if !retryBindingFeasibleV1(&root, &counters) {
		return false
	}
	ref, ok := treePairConditionalV1(&treeRoleBoundV1{role: role, binding: root})
	return ok && retryImportPossibleV1(ref, &root, nextID)
}

// TreeImageRetryPairV1 checks admitted CURRENT and LAG metadata without resolving import evidence.
func TreeImageRetryPairV1(current RootBindingV1, currentCounters TreeRoleCountersV1, lag RootBindingV1, lagCounters TreeRoleCountersV1) bool {
	cur := retryMemberV1{treeRoleBoundV1{role: TreeRoleCurrentV1, binding: current}, currentCounters}
	prev := retryMemberV1{treeRoleBoundV1{role: TreeRoleLagV1, binding: lag}, lagCounters}
	_, err := retryPairReferenceV1(&cur, &prev)
	return err == nil
}

// Classify durable defects before comparing the proposed origin or resolving evidence.
func (e *treePublicEntryV1) admitRetryRowsV1(budget *treePairReadBudgetV1, roles *treeRetryRolesV1) (bool, error) {
	if infra, err := e.checkRetryIdentityV1(budget); err != nil {
		return infra, err
	}
	var members [2]retryMemberV1
	members[0].role, members[1].role = TreeRoleCurrentV1, TreeRoleLagV1
	// The first target holds the checked next generation ID.
	for i, gen := range roles.active {
		if infra, err := e.admitRetryRoleV1(budget, gen, roles.target[0], &members[i]); err != nil {
			return infra, err
		}
	}
	cur, lag := &members[0], &members[1]
	ref, err := retryPairReferenceV1(cur, lag)
	if err != nil {
		return true, err
	}
	if err := e.checkRetryTargetsV1(roles); err != nil {
		return true, err
	}
	if cur.binding.ChainID != roles.chain || cur.binding.GenesisHash != roles.genesis {
		return false, updateInvalidBatch()
	}
	return e.admitRetryEvidenceV1(budget, roles, ref)
}

// A well-formed foreign database ID still contradicts the opened Store.
func (e *treePublicEntryV1) checkRetryIdentityV1(budget *treePairReadBudgetV1) (bool, error) {
	id, infra, err := e.retryMetaV1(budget, []byte{3})
	if err != nil {
		return infra, err
	}
	if !bytes.Equal(id, e.store.databaseID[:]) {
		return true, treeIntegrity(operationUpdate, nil)
	}
	return false, nil
}

// Validate what the completed counter establishes before doing the binding get.
func (e *treePublicEntryV1) admitRetryRoleV1(budget *treePairReadBudgetV1, gen, nextID uint64, member *retryMemberV1) (bool, error) {
	counter, infra, err := e.retryMetaV1(budget, retryRoleKeyV1(0x10, gen))
	if err != nil {
		return infra, err
	}
	size, count, err := DecodeLogicalCounterValue(counter)
	if err != nil || !retryCounterSizeOKV1(size, count) {
		return true, treeIntegrity(operationUpdate, err)
	}
	member.counters = TreeRoleCountersV1{LogicalStateBytes: size, UTXOCount: count}
	raw, infra, err := e.retryMetaV1(budget, retryRoleKeyV1(0x11, gen))
	if err != nil {
		return infra, err
	}
	err = admitRetryBindingV1(raw, e.store.databaseID, nextID, &member.counters, &member.treeRoleBoundV1)
	return err != nil, err
}

// Reject a completed binding defect before the next role or target read.
func admitRetryBindingV1(raw []byte, dbID [32]byte, nextID uint64, counters *TreeRoleCountersV1, member *treeRoleBoundV1) error {
	root, err := DecodeRootBindingV1(raw)
	if err != nil {
		return treeIntegrity(operationUpdate, err)
	}
	if root.DatabaseID != dbID || !retryBindingFeasibleV1(&root, counters) {
		return treeIntegrity(operationUpdate, nil)
	}
	member.binding = root
	ref, roleOK := treePairConditionalV1(member)
	if !roleOK || !retryImportPossibleV1(ref, &root, nextID) {
		return treeIntegrity(operationUpdate, nil)
	}
	return nil
}

// Imported roles require a block anchor and a consecutive original allocation.
func retryImportPossibleV1(ref *TreeImportReferenceV1, root *RootBindingV1, nextID uint64) bool {
	if ref == nil {
		return true
	}
	if root.Endpoint.Kind == TreeEndpointPreGenesisV1 {
		return false
	}
	// The sequence advances on allocation (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.3).
	// Even a foreign pair must leave room for the increment after LAG.
	// Initial active roles 1/2 were never COMPLETE targets.
	if ref.OriginalCurrentID < 3 || ref.OriginalLagID == ^uint64(0) || ref.OriginalLagID-1 != ref.OriginalCurrentID {
		return false
	}
	// Only the opened database owns this allocation sequence.
	return ref.OriginalDatabaseID != root.DatabaseID || (ref.OriginalCurrentID < nextID && ref.OriginalLagID < nextID)
}

// Check top shape and key capacity using only the two retained metadata rows.
func retryBindingFeasibleV1(root *RootBindingV1, c *TreeRoleCountersV1) bool {
	if !treeRoleShapeOKV1(root, c) {
		return false
	}
	if root.Top.Kind == TreeTopBranchV1 && !retryBranchCountOKV1(root.Top.Node.Depth, c.UTXOCount) {
		return false
	}
	return retryEndpointFeasibleV1(root, c)
}

// Maximum logical growth per validated block (RUBIN_L1_CANONICAL.md Section 25).
const retryNetGrowthPerBlockV1 uint64 = 773_120

// Use the retained endpoint height for its counters, genesis hash and work.
func retryEndpointFeasibleV1(root *RootBindingV1, c *TreeRoleCountersV1) bool {
	ep := root.Endpoint
	if ep.Kind != TreeEndpointAppliedV1 {
		return true
	}
	// Only FULL_HISTORY accumulates from zero at genesis.
	if root.Assurance.Kind == TreeAssuranceFullHistoryV1 && c.LogicalStateBytes > (ep.Height+1)*retryNetGrowthPerBlockV1 {
		return false
	}
	return (ep.Height == 0) == (ep.BlockHash == root.GenesisHash) && retryHeightCountersOKV1(ep.Height, c.LogicalStateBytes, c.UTXOCount) && retryEndpointWorkOKV1(ep)
}

// The first window has one attainable work value. Later windows share a bounded sum.
func retryEndpointWorkOKV1(ep TreeEndpointV1) bool {
	blocks := ep.Height + 1
	if !retryWorkStepOKV1(ep.CumulativeChainwork, [40]byte{}, blocks) {
		return false
	}
	work := retryWorkValueV1(ep.CumulativeChainwork)
	if blocks <= retryWindowSizeV1 {
		q, rem := work.quo(blocks)
		return rem == 0 && retryAttainableWorkV1(q)
	}
	excess, _ := work.minus(retryWorkWordsV1{blocks}) // lower bound checked above
	_, ok := retryWindowsV1().cut(blocks, excess)
	return ok
}

// Fixed little-endian limbs, including the bit at position 256. No varying
// workspace, heap-backed bignums, or retained borrowed bytes.
type retryWorkWordsV1 [5]uint64

// Convert the complete big-endian work value into little-endian limbs.
func retryWorkValueV1(raw [40]byte) (x retryWorkWordsV1) {
	for i := range x {
		x[4-i] = binary.BigEndian.Uint64(raw[8*i:])
	}
	return
}

// Divide from the high limb so the carried remainder stays below the divisor.
func (x retryWorkWordsV1) quo(d uint64) (q retryWorkWordsV1, rem uint64) {
	for i := len(x) - 1; i >= 0; i-- {
		q[i], rem = bits.Div64(rem, x[i], d)
	}
	return
}

// Append the next bit of the quotient or remainder during long division.
func (x *retryWorkWordsV1) shiftIn(bit uint64) {
	for i, word := range x {
		x[i], bit = word<<1|bit, word>>63
	}
}

func (x retryWorkWordsV1) minus(y retryWorkWordsV1) (diff retryWorkWordsV1, borrow uint64) {
	for i := range x {
		diff[i], borrow = bits.Sub64(x[i], y[i], borrow)
	}
	return
}

// A=2^256, 1 <= q <= A by the endpoint bounds. For q>=2 the largest
// candidate target is t=floor(A/q); floor(A/t)==q iff A-q*t < t.
// For q < 2^128 the remainder is already < q <= t (q=1 uses T=A-1).
func retryAttainableWorkV1(q retryWorkWordsV1) bool {
	if q[2]|q[3]|q[4] == 0 {
		return true
	}
	// Binary long division of the single set bit followed by 256 zeroes.
	// Before shifting, rem < q; even twice that fits the five limbs.
	rem := retryWorkWordsV1{1}
	var target retryWorkWordsV1
	for range 256 {
		rem.shiftIn(0)
		diff, borrow := rem.minus(q)
		if borrow == 0 {
			rem = diff
		}
		target.shiftIn(1 - borrow)
	}
	_, borrow := rem.minus(target)
	return borrow != 0
}

// Called after the pair provenance and lag checks: two conditional roles
// here share their original base; the APPLIED suffix above LAG was validated.
func retrySuffixGrowthOKV1(cur, lag *retryMemberV1) bool {
	if cur.binding.Endpoint.Kind != TreeEndpointAppliedV1 || lag.binding.Endpoint.Kind != TreeEndpointAppliedV1 {
		return true
	}
	if cur.binding.Assurance.Kind != lag.binding.Assurance.Kind {
		return true
	}
	end, start := cur.counters.LogicalStateBytes, lag.counters.LogicalStateBytes
	distance := cur.binding.Endpoint.Height - lag.binding.Endpoint.Height
	return end <= start || end-start <= distance*retryNetGrowthPerBlockV1
}

// Both roles have been read. None of these pair defects can be resolved by a
// target probe, a proposed origin, or an evidence lookup.
func retryPairReferenceV1(cur, lag *retryMemberV1) (*TreeImportReferenceV1, error) {
	if cur.binding.ChainID != lag.binding.ChainID || cur.binding.GenesisHash != lag.binding.GenesisHash {
		return nil, treeIntegrity(operationUpdate, nil)
	}
	stage := treePairStageV1{current: &cur.treeRoleBoundV1, lag: &lag.treeRoleBoundV1}
	ref, _ := treePairRuleV1(&stage)
	if stage.status == TreePairDefectiveV1 || !retryLagOKV1(cur.binding.Endpoint, lag.binding.Endpoint) || !retrySuffixGrowthOKV1(cur, lag) {
		return nil, treeIntegrity(operationUpdate, nil)
	}
	return ref, nil
}

// Each fresh target needs an absent root binding as well as an absent counter.
func (e *treePublicEntryV1) checkRetryTargetsV1(roles *treeRetryRolesV1) error {
	for _, gen := range roles.target {
		present, _, err := imageOldPresenceV1(e.old, e.store.dbis, TreeSchemaV1DBIs()[0], retryRoleKeyV1(0x11, gen))
		if err != nil {
			return err
		}
		if present {
			return treeIntegrity(operationUpdate, nil)
		}
	}
	return nil
}

// Resolve one funded reference and retain only its key for later equality checks.
func (e *treePublicEntryV1) admitRetryEvidenceV1(budget *treePairReadBudgetV1, roles *treeRetryRolesV1, ref *TreeImportReferenceV1) (bool, error) {
	if ref == nil {
		return false, nil
	}
	roles.evidenceKey[0] = 0x12
	copy(roles.evidenceKey[1:], ref.EvidenceID[:])
	raw, infra, err := e.retryMetaV1(budget, roles.evidenceKey[:])
	if err != nil {
		return infra, err
	}
	// Inspect the outer frame in place. Writer and readback use the sealed
	// two-span window for equality against this immutable OLD snapshot.
	evidence, err := inspectTreeEvidenceV1(raw)
	if err != nil || sha3.Sum256(raw) != ref.EvidenceID {
		return true, treeIntegrity(operationUpdate, errSchema)
	}
	if !treeEvidenceOrigin(evidence, *ref) {
		return true, treeIntegrity(operationUpdate, nil)
	}
	return false, nil
}

// The tree-delta cap bounds the envelope's ceiling division. CompactSize
// skips two lengths at each width transition; the high gap also excludes
// totals one or two below an all-maximal set. Never multiply count by 65596.
func retryCounterSizeOKV1(size, count uint64) bool {
	// Even the largest decoded height cannot
	// support a larger counter. No binding (or assurance) is needed yet.
	if !retryHeightCountersOKV1(maxAuthorityHeight, size, count) {
		return false
	}
	if !treeCounterEnvelopeV1(size, count, 1<<59) || (count == 1 && (size == 309 || size == 310)) {
		return false
	}
	return count != size/65596+1 || size%65596 < 65594
}

// A decoded branch with N >= 2 needs ceil(log2(N)) remaining routing bits.
func retryBranchCountOKV1(depth uint16, count uint64) bool {
	return bits.Len64(count-1) <= 288-int(depth)
}

// The decoded APPLIED endpoint has h <= 0xffffffff, so both products fit
// uint64, as in treeDeltaV1.counterRecordOKV1 for an end-of-block state.
func retryHeightCountersOKV1(height, size, count uint64) bool {
	blocks := height + 1
	return size <= blocks*86_545_430 && count <= blocks*maxUpdateOutputs
}

// A writer stops on the first measured miss. An actual
// read failure ends either one with the original error.
func retryComparisonDoneV1(equal, exhaustive bool, err error) bool {
	return err != nil || (!equal && !exhaustive)
}

// Compare both active rows and the absent target binding against the original snapshot.
func retryRoleRowsMatchV1(eq func(DBI, []byte) (bool, error), meta DBI, active, target uint64, exhaustive bool) (bool, error) {
	same := true
	for _, key := range [][]byte{retryRoleKeyV1(0x10, active), retryRoleKeyV1(0x11, active), retryRoleKeyV1(0x11, target)} {
		ok, err := eq(meta, key)
		if retryComparisonDoneV1(ok, exhaustive, err) {
			return false, err
		}
		same = same && ok
	}
	return same, nil
}

// Both crossed images require the same identity, retained roots and referenced evidence.
func (roles treeRetryRolesV1) unchangedV1(eq func(DBI, []byte) (bool, error), exhaustive bool) (bool, error) {
	meta := TreeSchemaV1DBIs()[0]
	same, err := eq(meta, []byte{3})
	if retryComparisonDoneV1(same, exhaustive, err) {
		return false, err
	}
	for i, gen := range roles.active {
		ok, err := retryRoleRowsMatchV1(eq, meta, gen, roles.target[i], exhaustive)
		if retryComparisonDoneV1(ok, exhaustive, err) {
			return false, err
		}
		same = same && ok
	}
	if roles.evidenceKey[0] != 0 {
		ok, err := eq(meta, roles.evidenceKey[:])
		return same && ok, err
	}
	return same, nil
}

// Model excess over unit work per block: every window contributes one integer
// in [0,2^256-1], times its observed length. Sums over k entire windows fill
// every integer from 0 to k*cap before multiplication by the window length.
const retryWindowSizeV1 = 10_080

type retryWindowModelV1 struct {
	window uint64
	cap    retryWorkWordsV1
}

// Subtract unit work per block to represent the remaining range with 256 bits.
func retryWindowsV1() retryWindowModelV1 {
	const limb = ^uint64(0)
	return retryWindowModelV1{retryWindowSizeV1, retryWorkWordsV1{limb, limb, limb, limb}}
}

// Small-factor products and sums below are exact: decoded n <= 2^32,
// cap < 2^256. Aggregate window contributions are <= n*cap; even raw
// offsets of two bounded cut variables add at most 2*10080*cap. Clipping
// adds at most one period (<=10080). No arithmetic near the uint320 ceiling.
func (x retryWorkWordsV1) times(f uint64) (z retryWorkWordsV1) {
	var carry uint64
	for i, word := range x {
		hi, lo := bits.Mul64(word, f)
		var c uint64
		z[i], c = bits.Add64(lo, carry, 0)
		carry = hi + c
	}
	return
}

func (x retryWorkWordsV1) plus(y retryWorkWordsV1) (z retryWorkWordsV1) {
	var carry uint64
	for i := range x {
		z[i], carry = bits.Add64(x[i], y[i], carry)
	}
	return
}

func (x retryWorkWordsV1) less(y retryWorkWordsV1) bool {
	_, borrow := x.minus(y)
	return borrow != 0
}

// All x = first + step*i, 0 <= i <= span. A zero coefficient has no
// effect on the endpoint; its unused representative is zero.
type retryProgressionV1 struct {
	first, span retryWorkWordsV1
	step        uint64
}

// Solve a*x = residue (mod b); b>0. Euclid only sees window-size numbers.
func retryResidueClassV1(a, b, residue uint64) (uint64, uint64, bool) {
	// Track the Bezout coefficient of a modulo b. Its residue suffices since
	// the solution period b/g divides b. With 0 < b <= W and a <= W,
	// q*y and residue*x fit in uint64; the reduced term is < b before subtraction.
	g, v := a, b
	x, y := uint64(1), uint64(0)
	for v != 0 {
		q := g / v
		g, v = v, g%v
		x, y = y, (x+b-(q*y)%b)%b
	}
	if residue%g != 0 {
		return 0, 0, false
	}
	step := b / g
	return (residue / g * x) % step, step, true
}

// Clip BOTH ends of the congruence class to the interval. A nonempty
// interval and a soluble congruence separately do not imply a solution.
func retryClipClassV1(lo, hi retryWorkWordsV1, res, step uint64) (retryProgressionV1, bool) {
	_, rem := lo.quo(step)
	first := lo.plus(retryWorkWordsV1{(res + step - rem) % step})
	width, borrow := hi.minus(first)
	if borrow != 0 {
		return retryProgressionV1{}, false
	}
	span, _ := width.quo(step)
	return retryProgressionV1{first, span, step}, true
}

// Project a*x+b*y=total onto x, 0<=x<=mx, 0<=y<=my. b is positive.
func retryLinearCutV1(total retryWorkWordsV1, a uint64, mx retryWorkWordsV1, b uint64, my retryWorkWordsV1) (retryProgressionV1, bool) {
	q, rem := total.quo(b)
	if a == 0 {
		return retryProgressionV1{step: 1}, rem == 0 && !my.less(q)
	}
	res, step, ok := retryResidueClassV1(a, b, rem)
	if !ok {
		return retryProgressionV1{}, false
	}
	hi, _ := total.quo(a)
	if mx.less(hi) {
		hi = mx
	}
	var lo retryWorkWordsV1
	if d, borrow := total.minus(my.times(b)); borrow == 0 {
		lo, rem = d.quo(a)
		if rem != 0 {
			lo = lo.plus(retryWorkWordsV1{1})
		}
	}
	return retryClipClassV1(lo, hi, res, step)
}

// Project the total onto the last partial window after grouping complete windows.
func (m retryWindowModelV1) cut(n uint64, total retryWorkWordsV1) (retryProgressionV1, bool) {
	return retryLinearCutV1(total, n%m.window, m.cap, m.window, m.cap.times(n/m.window))
}

// On this path lag admission has established p<H with H-p>=15120. Each
// endpoint has passed its own absolute bounds; compare excess over unit work
// so a negative difference is exactly a suffix below the absolute minimum.
func retrySharedWorkV1(cur, lag TreeEndpointV1) bool {
	n, l := cur.Height+1, lag.Height+1
	if !retryWorkStepOKV1(cur.CumulativeChainwork, lag.CumulativeChainwork, n-l) {
		return false
	}
	c, _ := retryWorkValueV1(cur.CumulativeChainwork).minus(retryWorkWordsV1{n})
	p, _ := retryWorkValueV1(lag.CumulativeChainwork).minus(retryWorkWordsV1{l})
	return retryWindowsV1().shared(n, l, c, p)
}

// n and l are block counts in different windows (or l ends at a boundary).
// If LAG ends on a boundary there is no shared partial window. Otherwise x
// supplied the final l%W blocks of LAG and supplies the next W-l%W.
func (m retryWindowModelV1) shared(n, l uint64, c, p retryWorkWordsV1) bool {
	delta, borrow := c.minus(p)
	if borrow != 0 {
		return false
	}
	if l%m.window == 0 {
		_, ok := m.cut(n-l, delta)
		return ok
	}
	// With l=kW+s, n=mW+r, the prefix pays W*U+s*x. The suffix pays
	// (W-s)*x + W*V + r*y, with m-k-1 entire middle windows in V.
	// The projected endpoint ranges enforce all bounds on U and the total
	// of full windows at CURRENT. Only the displayed suffix equation remains.
	x, xOK := m.cut(l, p)
	y, yOK := m.cut(n, c)
	if !xOK || !yOK {
		return false
	}
	tail, r := m.window-l%m.window, n%m.window
	used := x.first.times(tail).plus(y.first.times(r))
	rest, borrow := delta.minus(used)
	if borrow != 0 {
		return false
	}
	total, rem := rest.quo(m.window)
	// The endpoint congruences make both step coefficients multiples of W
	// before division, including r=0 (no final partial window).
	a, b := tail*x.step/m.window, r*y.step/m.window
	return rem == 0 && m.bridge(total, a, x.span, b, y.span, n/m.window-l/m.window-1)
}

// After removing the two first representatives, total=a*i+b*j+v,
// i,j start at zero and v spans [0,middle*cap]. Without a whole middle
// window, solve the exact bounded equation. Otherwise along a monotone path
// from (0,0) to (imax,jmax), successive sums differ by at most W. Since
// cap >= W-1, their v intervals cover every integer between the extremes.
func (m retryWindowModelV1) bridge(total retryWorkWordsV1, a uint64, imax retryWorkWordsV1, b uint64, jmax retryWorkWordsV1, middle uint64) bool {
	if middle == 0 {
		_, ok := retryLinearCutV1(total, b, jmax, a, imax)
		return ok
	}
	upper := imax.times(a).plus(jmax.times(b)).plus(m.cap.times(middle))
	return !upper.less(total)
}
