//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
)

var (
	hcRowCounts = [5]int{0, 2, 4, 1, 0}
	hcPassDiags = [3]string{"OLD/write snapshot mismatch", "", "final update image mismatch"}
)

// hcRecordRowCount returns the number of active Mutation slots in a record for its Kind.
func hcRecordRowCount(kind uint8) int {
	return hcRowCounts[kind]
}

// admitHistoryCompleteV1 inspects borrowed OLD and NEW Authority bytes without copying and grows fixed hold bytes.
func (e *treePublicEntryV1) admitHistoryCompleteV1(oldRaw []byte, publication *TreeImagePublicationV1) (treeImageHCTargetV1, error, bool) {
	admitted, oldErr := treeImageAdmitHistoryCompleteRawPairV1(publication.Tag, oldRaw, publication.Authority)
	if oldErr != nil {
		return treeImageHCTargetV1{}, treeIntegrity(operationUpdate, oldErr), true
	}
	target, ok := treeImageHCReplayTargetV1(oldRaw)
	if anyTrue(!admitted, !ok) {
		return treeImageHCTargetV1{}, updateInvalidBatch(), false
	}
	fixedBytes, err := imageFixedBytesV1(uint64(len(publication.Authority)))
	if err == nil {
		err = e.hold.grow(fixedBytes)
	}
	return target, mapImageCapacityErrV1(err), false
}

// dispatchHistoryCompleteV1 admits Tag 3/4 against borrowed OLD 0x02, then clones, re-validates, runs preflight, and commits.
func (e *treePublicEntryV1) dispatchHistoryCompleteV1(oldRaw []byte, inspectedHash [32]byte, publication *TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	target, err, infra := e.admitHistoryCompleteV1(oldRaw, publication)
	if err != nil {
		publication.Authority = nil
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, e.store.abortReadLocked(e.old, err, infra)
	}
	return e.finishHistoryCompleteV1(oldRaw, inspectedHash, target, publication)
}

// finishHistoryCompleteV1 clones Authority after fixed hold growth, re-validates SHA3-256 and envelope rules in place,
// releases borrowed 0x02 bytes, runs preflight, and commits.
func (e *treePublicEntryV1) finishHistoryCompleteV1(oldRaw []byte, inspectedHash [32]byte, target treeImageHCTargetV1, publication *TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	authorityBytes := bytes.Clone(publication.Authority)
	publication.Authority = nil
	recheckOK, _ := treeImageAdmitHistoryCompleteRawPairV1(publication.Tag, oldRaw, authorityBytes)
	if anyTrue(sha3.Sum256(authorityBytes) != inspectedHash, !recheckOK) {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	oldLen := uint64(len(oldRaw))
	_ = e.hold.shrink(oldLen)
	w, maxKey, unwind, err := e.runHCPreflightV1(target, oldLen, publication, authorityBytes)
	if anyTrue(err != nil, unwind.kind != 0) {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	return e.commitImageStateV1(&treeImageStateV1{
		store:          s,
		hc:             true,
		hcTarget:       target,
		maxKey:         maxKey,
		publication:    publication,
		authorityBytes: authorityBytes,
		limit:          w,
	})
}

// runHCPreflightV1 validates records against ORIGINAL OLD and funds the high-water read window before section begin.
func (e *treePublicEntryV1) runHCPreflightV1(target treeImageHCTargetV1, oldLen uint64, publication *TreeImagePublicationV1, authorityBytes []byte) (uint64, uint64, treeUnwindV1, error) {
	s := e.store
	reader, budget := s.newUpdateReaderV1(e.old), &treePairReadBudgetV1{ledger: treeAccountLedgerV1{e.hold}}
	stream := newTreeImageHCStreamLaw(publication.Tag, s.databaseID, target, publication.RecordLimit)
	onAdmit := func(rec TreeImageRecordV1) (bool, error) {
		if rec.Kind == 4 {
			length, err := imageOldLenV1(e.old, s.dbis, rec.Consulted.Key)
			if err != nil {
				return true, err
			}
			return false, requireScaledReadV1(budget, length, 0)
		}
		for i := range hcRecordRowCount(rec.Kind) {
			if infra, err := e.imageOldCheckRowV1(budget, rec.Rows[i]); err != nil {
				return infra, err
			}
		}
		return false, nil
	}
	unwind, primary, infra := runImageStreamPassV1(&stream, publication, reader, onAdmit, func(p error, goInfra bool) {
		_ = s.abortReadLocked(e.old, p, goInfra)
	})
	if anyTrue(unwind.kind != 0, primary != nil) {
		return 0, 0, unwind, s.abortReadLocked(e.old, primary, infra)
	}
	err := requireScaledReadV1(budget, oldLen, max(uint64(len(authorityBytes)), imageRangeWindowBytesV1))
	if err != nil {
		return 0, 0, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	return budget.extra, reader.maxKey, treeUnwindV1{}, nil
}

// isPrunedTag4V1 reports whether the active state is a Tag 4 PRUNED publication.
func (st *treeImageStateV1) isPrunedTag4V1() bool {
	return st.publication.Tag == 4 && st.hcTarget.profile == StorageProfilePrunedV1
}

// runHCPassV1 executes one verify (phase 0/2) or write (phase 1) stream pass and its meta 0x02 / PRUNED completeness tail.
func (st *treeImageStateV1) runHCPassV1(e *treePublicEntryV1, phase uint8) bool {
	t, diag := st.section, hcPassDiags[phase]
	onAdmit := func(rec TreeImageRecordV1) (bool, error) {
		if all(rec.Kind == 4, phase != 1) {
			return true, t.oldMatchV1(rec.Consulted.DBI, rec.Consulted.Key, diag)
		}
		for i := range hcRecordRowCount(rec.Kind) {
			row := rec.Rows[i]
			var err error
			switch {
			case phase == 1:
				if !row.BeforePresent {
					err = t.writeImageTargetV1(row.DBI, row.Key, row.Literal, false, true)
				}
			case anyTrue(phase == 2, row.BeforePresent):
				err = t.matchLiteralV1(row.DBI, row.Key, row.Literal, diag)
			default:
				err = t.oldMatchV1(row.DBI, row.Key, diag)
			}
			if err != nil {
				return true, err
			}
		}
		return false, nil
	}
	stream := newTreeImageHCStreamLaw(st.publication.Tag, st.store.databaseID, st.hcTarget, st.publication.RecordLimit)
	unwind, err, _ := runImageStreamPassV1(&stream, st.publication, st.store.newUpdateReaderV1(e.old), onAdmit, func(p error, _ bool) {
		st.recorded = p
	})
	if all(unwind.kind == 0, err == nil) {
		err = st.runHCPassTailV1(phase, &stream, diag)
	}
	if anyTrue(unwind.kind != 0, err != nil) {
		st.unwind, st.outcome, st.done = unwind, t.abortV1(err), true
		return false
	}
	return true
}

// runHCPassTailV1 verifies or writes meta key 0x02 and checks Tag 4 PRUNED 4-prefix completeness.
func (st *treeImageStateV1) runHCPassTailV1(phase uint8, stream *treeImageHCStreamLaw, diag string) error {
	t, meta := st.section, TreeSchemaV1DBIs()[0]
	if phase == 1 {
		return t.writeImageTargetV1(meta, []byte{2}, st.authorityBytes, true, true)
	}
	var err error
	if phase == 2 {
		err = t.matchLiteralV1(meta, []byte{2}, st.authorityBytes, diag)
	} else {
		err = t.oldMatchV1(meta, []byte{2}, diag)
	}
	if err != nil || !st.isPrunedTag4V1() {
		return err
	}
	want, checkOld := stream.quartetCount, phase == 0
	if checkOld {
		want = stream.oldQuartetCount
	}
	return t.checkPrunedReverseCountsV1(st.hcTarget.cur, st.hcTarget.lag, st.maxKey, want, checkOld, diag)
}

// runHCTruthPassV1 evaluates BOTH OLD and NEW predicates completely over one crossing read snapshot,
// folding no-rewrite equality and Tag 4 PRUNED 4-prefix completeness checks into both predicates.
func (st *treeImageStateV1) runHCTruthPassV1(e *treePublicEntryV1, ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
	oldOK, newOK := true, true
	onAdmit := func(rec TreeImageRecordV1) (bool, error) {
		var err error
		if rec.Kind == 4 {
			oldOK, newOK, err = evalImageRecordP5V1(rec, ops, oldOK, newOK)
			return err != nil, err
		}
		for i := range hcRecordRowCount(rec.Kind) {
			oldOK, newOK, err = evalHCRowP5V1(rec.Rows[i], ops, oldOK, newOK)
			if err != nil {
				return true, err
			}
		}
		return false, nil
	}
	stream := newTreeImageHCStreamLaw(st.publication.Tag, st.store.databaseID, st.hcTarget, st.publication.RecordLimit)
	unwind, primary, _ := runImageStreamPassV1(&stream, st.publication, st.store.newUpdateReaderV1(e.old), onAdmit, func(p error, _ bool) {
		st.commitBox.recorded = p
	})
	if anyTrue(unwind.kind != 0, primary != nil) {
		return CommitTruthUnknown, unwind, primary
	}
	meta := TreeSchemaV1DBIs()[0]
	eqOld, err := ops.oldEqual(meta, []byte{2})
	if err != nil {
		return CommitTruthUnknown, treeUnwindV1{}, err
	}
	eqNew, err := ops.newEqual(meta, []byte{2}, st.authorityBytes)
	if err != nil {
		return CommitTruthUnknown, treeUnwindV1{}, err
	}
	revOldOK, revNewOK, err := st.checkPrunedTruthCountsV1(&stream, ops)
	if err != nil {
		return CommitTruthUnknown, treeUnwindV1{}, err
	}
	return selectImageTruthV1(all(oldOK, eqOld, revOldOK), all(newOK, eqNew, revNewOK)), treeUnwindV1{}, nil
}

// checkPrunedTruthCountsV1 checks Tag 4 PRUNED 4-prefix counts against OLD and NEW quartet counts.
func (st *treeImageStateV1) checkPrunedTruthCountsV1(stream *treeImageHCStreamLaw, ops treeImageReadOpsV1) (bool, bool, error) {
	if !st.isPrunedTag4V1() {
		return true, true, nil
	}
	counts, err := ops.reversePrefixCounts(st.hcTarget.cur, st.hcTarget.lag, st.maxKey)
	if err != nil {
		return false, false, err
	}
	oldQ, newQ := stream.oldQuartetCount, stream.quartetCount
	return counts == [4]uint64{oldQ, oldQ, oldQ, oldQ}, counts == [4]uint64{newQ, newQ, newQ, newQ}, nil
}

// evalHCRowP5V1 folds literal equality into both predicates for BeforePresent rows.
func evalHCRowP5V1(row Mutation, ops treeImageReadOpsV1, oldOK, newOK bool) (bool, bool, error) {
	if !row.BeforePresent {
		return evalImageRowP5V1(row, ops, oldOK, newOK)
	}
	eq, err := ops.newEqual(row.DBI, row.Key, row.Literal)
	if err != nil {
		return false, false, err
	}
	return all(oldOK, eq), all(newOK, eq), nil
}
