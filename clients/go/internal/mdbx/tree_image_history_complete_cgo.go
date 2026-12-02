//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"sync"
)

// runHistoryCompleteV1 grows fixed hold bytes from Authority length, clones Authority strictly
// after growth, re-validates the owned copy against oldAuth, runs preflight, and executes P2-P5.
func (e *treePublicEntryV1) runHistoryCompleteV1(oldAuth TreeAuthorityV1, publication *TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	fixedBytes, err := imageFixedBytesV1(uint64(len(publication.Authority)))
	if err != nil {
		publication.Authority = nil
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	if err := e.hold.grow(fixedBytes); err != nil {
		publication.Authority = nil
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	authorityBytes := bytes.Clone(publication.Authority)
	publication.Authority = nil
	ownedAuth, err := DecodeTreeAuthorityV1(authorityBytes)
	if err != nil || !treeImageAdmitHistoryCompleteEnvelopeV1(publication.Tag, oldAuth, ownedAuth) {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	w, unwind, err := e.runHCPreflightV1(oldAuth, publication, authorityBytes)
	if err != nil || unwind.kind != 0 {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	return e.commitHistoryCompleteV1(oldAuth, publication, authorityBytes, w)
}

// runHCPreflightV1 runs P1 on ORIGINAL OLD, funding consulted rows, D2320 window-n row checks,
// D2305 presence synthesis, and D2326 K02 budget before section begin.
func (e *treePublicEntryV1) runHCPreflightV1(oldAuth TreeAuthorityV1, publication *TreeImagePublicationV1, authorityBytes []byte) (uint64, treeUnwindV1, error) {
	s := e.store
	budget := &treePairReadBudgetV1{ledger: treeAccountLedgerV1{e.hold}}
	newReader := func() *Reader { return s.newUpdateReaderV1(e.old) }
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return e.fundHCRecordP1V1(mu, budget, rec)
	}
	stream := newTreeImageHCStreamLaw(publication.Tag, s.databaseID, oldAuth, publication.RecordLimit)
	unwind, primary, infra := runImageStreamPassV1(&stream, publication, newReader, onAdmit, func(p error, goInfra bool) {
		_ = s.abortReadLocked(e.old, p, goInfra)
	})
	if unwind.kind != 0 || primary != nil {
		return 0, unwind, s.abortReadLocked(e.old, primary, infra)
	}
	if sealInfra, err := e.sealHCBudgetV1(budget, uint64(len(authorityBytes))); err != nil {
		return 0, treeUnwindV1{}, s.abortReadLocked(e.old, err, sealInfra)
	}
	return budget.extra, treeUnwindV1{}, nil
}

// sealHCBudgetV1 funds max(2*len(OLD_0x02), len(NEW_0x02), imageRangeWindowBytesV1) before section begin.
func (e *treePublicEntryV1) sealHCBudgetV1(budget *treePairReadBudgetV1, newLen uint64) (bool, error) {
	oldLen, err := imageOldLenV1(e.old, e.store.dbis, []byte{2})
	if err != nil {
		return true, err
	}
	needOld, err := treePairReadSizeV1(oldLen, 0, true)
	if err != nil {
		return false, err
	}
	return false, budget.requireV1(max(needOld, newLen, imageRangeWindowBytesV1))
}

// hcRecordRowCount returns the number of active Mutation slots in rec for its Kind.
func hcRecordRowCount(kind uint8) int {
	switch kind {
	case 1:
		return 2
	case 2:
		return 4
	case 3:
		return 1
	default:
		return 0
	}
}

// fundHCRecordP1V1 checks ORIGINAL OLD presence/equality and funds window-n budgets for one record.
func (e *treePublicEntryV1) fundHCRecordP1V1(mu *sync.Mutex, budget *treePairReadBudgetV1, rec TreeImageRecordV1) (bool, error) {
	if rec.Kind == 4 {
		return e.fundImageRecordP1V1(mu, budget, rec)
	}
	for i := range hcRecordRowCount(rec.Kind) {
		infra, err := e.fundHCRowP1V1(mu, budget, rec.Rows[i])
		if err != nil {
			return infra, err
		}
	}
	return false, nil
}

// fundHCRowP1V1 strictly enforces row.BeforePresent with D2305 synthesis and D2320 window-n compare.
func (e *treePublicEntryV1) fundHCRowP1V1(mu *sync.Mutex, budget *treePairReadBudgetV1, row Mutation) (bool, error) {
	var present bool
	if err := withOldMuV1(mu, func() error {
		var readErr error
		present, _, readErr = imageOldPresenceV1(e.old, e.store.dbis, row.DBI, row.Key)
		return readErr
	}); err != nil {
		return true, err
	}
	if !row.BeforePresent {
		if present {
			return false, imageKeyExistErrorV1()
		}
		return false, budget.requireV1(uint64(len(row.Literal)))
	}
	if !present {
		return false, imageNotFoundErrorV1()
	}
	if err := budget.requireV1(uint64(len(row.Literal))); err != nil {
		return false, err
	}
	var eq bool
	if err := withOldMuV1(mu, func() error {
		var readErr error
		eq, readErr = imageOldMatchLiteralV1(e.old, e.store.dbis, row.DBI, row.Key, row.Literal, budget)
		return readErr
	}); err != nil {
		return true, err
	}
	if !eq {
		return false, adapterError(operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
	}
	return false, nil
}

type treeImageHCStateV1 struct {
	store          *Store
	oldAuth        TreeAuthorityV1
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

// commitHistoryCompleteV1 executes P2-P5, commit, crossing readback, and Store projection.
func (e *treePublicEntryV1) commitHistoryCompleteV1(oldAuth TreeAuthorityV1, publication *TreeImagePublicationV1, authorityBytes []byte, w uint64) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	newReader := func() *Reader { return s.newUpdateReaderV1(e.old) }
	st := &treeImageHCStateV1{store: s, oldAuth: oldAuth, publication: publication, authorityBytes: authorityBytes, limit: w}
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

// cleanupV1 finalizes outcome, err, and poisoned flags on exit and clears retained references.
func (st *treeImageHCStateV1) cleanupV1(out *transactionOutcome) {
	if !st.done && st.committed {
		st.outcome = st.commitBox.outcome
	} else if !st.done && !st.committed && st.section != nil {
		st.outcome = st.section.abortV1(st.recorded)
	}
	out.err = st.outcome.primary
	out.poisoned = st.outcome.retainedWrite != nil || st.outcome.retainedRead != nil
	st.publication.Tag, st.publication.Authority, st.publication.RecordLimit, st.publication.Replay = 0, nil, 0, nil
	st.publication = nil
	st.authorityBytes = nil
	st.section = nil
	st.commitBox = treeImageCommitBoxV1{}
}

// runV1 begins the write section, runs P2, P3, and P4, then commits with P5 crossing readback.
func (st *treeImageHCStateV1) runV1(e *treePublicEntryV1, newReader func() *Reader) {
	var empty treeBudgetV1
	t, outcome := beginTreeSectionV1(st.store.env, st.store.dbis, e.old, empty.ledgerV1())
	if t == nil {
		st.outcome, st.done = outcome, true
		return
	}
	st.section = t
	t.pairReadLimit = st.limit
	if !st.runP2V1(newReader) || !st.runP3V1(newReader) || !st.runP4V1(newReader) {
		return
	}
	st.committed = true
	t.commitImageV1(&st.commitBox, func(ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
		return st.runP5TruthV1(newReader, ops)
	})
	st.outcome, st.unwind, st.done = st.commitBox.outcome, st.commitBox.unwind, true
}

// runHCSectionPassV1 runs one Replay pass in treeSectionV1 and aborts on unwind or failure.
func (st *treeImageHCStateV1) runHCSectionPassV1(newReader func() *Reader, onAdmit func(*sync.Mutex, TreeImageRecordV1) (bool, error), tail func() error) bool {
	stream := newTreeImageHCStreamLaw(st.publication.Tag, st.store.databaseID, st.oldAuth, st.publication.RecordLimit)
	unwind, err, _ := runImageStreamPassV1(&stream, st.publication, newReader, onAdmit, func(p error, _ bool) {
		st.recorded = p
	})
	if unwind.kind == 0 && err == nil {
		err = tail()
	}
	if unwind.kind != 0 || err != nil {
		st.unwind = unwind
		st.outcome = st.section.abortV1(err)
		st.done = true
		return false
	}
	return true
}

// runP2V1 verifies write_txn against ORIGINAL OLD or window-n Literal, key 0x02, and reverse-owner rank 7 shape.
func (st *treeImageHCStateV1) runP2V1(newReader func() *Reader) bool {
	const diag = "OLD/write snapshot mismatch"
	t := st.section
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return st.checkHCRecordP2V1(mu, rec, diag)
	}
	tail := func() error {
		if err := t.oldMatchV1(TreeSchemaV1DBIs()[0], []byte{2}, diag); err != nil {
			return err
		}
		return t.checkReverseOwnerV1(st.oldAuth.Authority.Replay.TargetGenerationID, st.oldAuth.TargetLagGenerationID, diag)
	}
	return st.runHCSectionPassV1(newReader, onAdmit, tail)
}

// checkHCRecordP2V1 checks one record in P2 using window-n compare for BeforePresent rows and oldMatchV1 for absent rows.
func (st *treeImageHCStateV1) checkHCRecordP2V1(mu *sync.Mutex, rec TreeImageRecordV1, diag string) (bool, error) {
	t := st.section
	if rec.Kind == 4 {
		return true, withOldMuV1(mu, func() error { return t.oldMatchV1(rec.Consulted.DBI, rec.Consulted.Key, diag) })
	}
	for i := range hcRecordRowCount(rec.Kind) {
		row := rec.Rows[i]
		if row.BeforePresent {
			if err := t.matchLiteralV1(row.DBI, row.Key, row.Literal, diag); err != nil {
				return true, err
			}
			continue
		}
		if err := withOldMuV1(mu, func() error { return t.oldMatchV1(row.DBI, row.Key, diag) }); err != nil {
			return true, err
		}
	}
	return false, nil
}

// runP3V1 writes only BeforePresent==false rows (zero put/delete on BeforePresent==true rows)
// and rewrites existing meta key 0x02 with prior=true.
func (st *treeImageHCStateV1) runP3V1(newReader func() *Reader) bool {
	t := st.section
	onAdmit := func(_ *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return st.writeHCRecordP3V1(rec)
	}
	tail := func() error {
		return t.writeLiteralPriorV1(TreeSchemaV1DBIs()[0], []byte{2}, st.authorityBytes, true)
	}
	return st.runHCSectionPassV1(newReader, onAdmit, tail)
}

// writeHCRecordP3V1 skips BeforePresent==true rows and writes only BeforePresent==false rows.
func (st *treeImageHCStateV1) writeHCRecordP3V1(rec TreeImageRecordV1) (bool, error) {
	if rec.Kind == 4 {
		return false, nil
	}
	t := st.section
	for i := range hcRecordRowCount(rec.Kind) {
		row := rec.Rows[i]
		if row.BeforePresent {
			continue
		}
		if err := t.writeLiteralPriorV1(row.DBI, row.Key, row.Literal, false); err != nil {
			return true, err
		}
	}
	return false, nil
}

// runP4V1 verifies candidate write_txn against expected images, key 0x02, and reverse-owner rank 7 shape.
func (st *treeImageHCStateV1) runP4V1(newReader func() *Reader) bool {
	const diag = "final update image mismatch"
	t := st.section
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return st.matchHCRecordP4V1(mu, rec, diag)
	}
	tail := func() error {
		if err := t.matchLiteralV1(TreeSchemaV1DBIs()[0], []byte{2}, st.authorityBytes, diag); err != nil {
			return err
		}
		return t.checkReverseOwnerV1(st.oldAuth.Authority.Replay.TargetGenerationID, st.oldAuth.TargetLagGenerationID, diag)
	}
	return st.runHCSectionPassV1(newReader, onAdmit, tail)
}

// matchHCRecordP4V1 verifies one record in P4 using old=false window-n compare on literal rows.
func (st *treeImageHCStateV1) matchHCRecordP4V1(mu *sync.Mutex, rec TreeImageRecordV1, diag string) (bool, error) {
	t := st.section
	if rec.Kind == 4 {
		return true, withOldMuV1(mu, func() error { return t.oldMatchV1(rec.Consulted.DBI, rec.Consulted.Key, diag) })
	}
	for i := range hcRecordRowCount(rec.Kind) {
		row := rec.Rows[i]
		if err := t.matchLiteralV1(row.DBI, row.Key, row.Literal, diag); err != nil {
			return true, err
		}
	}
	return false, nil
}

// runP5TruthV1 evaluates BOTH OLD and NEW predicates completely over one crossing read snapshot,
// folding no-rewrite window-n equality and reverse-owner rank 7 checks into both oldOK and newOK.
func (st *treeImageHCStateV1) runP5TruthV1(newReader func() *Reader, ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
	oldOK, newOK := true, true
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		var err error
		oldOK, newOK, err = st.evalHCRecordP5V1(rec, guardOldEqualV1(mu, ops), oldOK, newOK)
		return err != nil, err
	}
	stream := newTreeImageHCStreamLaw(st.publication.Tag, st.store.databaseID, st.oldAuth, st.publication.RecordLimit)
	unwind, primary, _ := runImageStreamPassV1(&stream, st.publication, newReader, onAdmit, func(p error, _ bool) {
		st.commitBox.recorded = p
	})
	if unwind.kind != 0 || primary != nil {
		return CommitTruthUnknown, unwind, primary
	}
	oldOK, newOK, err := st.evalHCTailP5V1(ops, oldOK, newOK)
	if err != nil {
		return CommitTruthUnknown, treeUnwindV1{}, err
	}
	return selectImageTruthV1(oldOK, newOK), treeUnwindV1{}, nil
}

// evalHCTailP5V1 checks key 0x02 OLD/NEW equality and reverse-owner rank 7 shape in P5.
func (st *treeImageHCStateV1) evalHCTailP5V1(ops treeImageReadOpsV1, oldOK, newOK bool) (bool, bool, error) {
	meta := TreeSchemaV1DBIs()[0]
	eqOld, err := ops.oldEqual(meta, []byte{2})
	if err != nil {
		return false, false, err
	}
	eqNew, err := ops.newEqual(meta, []byte{2}, st.authorityBytes)
	if err != nil {
		return false, false, err
	}
	revOK, err := ops.reverseOwnerOK(st.oldAuth.Authority.Replay.TargetGenerationID, st.oldAuth.TargetLagGenerationID)
	if err != nil {
		return false, false, err
	}
	return oldOK && eqOld && revOK, newOK && eqNew && revOK, nil
}

// evalHCRecordP5V1 folds OLD and NEW equality for one record without short-circuiting.
func (st *treeImageHCStateV1) evalHCRecordP5V1(rec TreeImageRecordV1, ops treeImageReadOpsV1, oldOK, newOK bool) (bool, bool, error) {
	if rec.Kind == 4 {
		eq, err := ops.oldEqual(rec.Consulted.DBI, rec.Consulted.Key)
		if err != nil {
			return false, false, err
		}
		return oldOK && eq, newOK && eq, nil
	}
	for i := range hcRecordRowCount(rec.Kind) {
		var err error
		oldOK, newOK, err = evalHCRowP5V1(rec.Rows[i], ops, oldOK, newOK)
		if err != nil {
			return false, false, err
		}
	}
	return oldOK, newOK, nil
}

// evalHCRowP5V1 folds window-n Literal equality into both predicates for BeforePresent rows.
func evalHCRowP5V1(row Mutation, ops treeImageReadOpsV1, oldOK, newOK bool) (bool, bool, error) {
	if row.BeforePresent {
		eq, err := ops.newEqual(row.DBI, row.Key, row.Literal)
		if err != nil {
			return false, false, err
		}
		return oldOK && eq, newOK && eq, nil
	}
	return evalImageRowP5V1(row, ops, oldOK, newOK)
}
