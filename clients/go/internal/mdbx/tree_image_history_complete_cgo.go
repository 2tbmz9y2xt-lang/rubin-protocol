//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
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
	if err := hcPreflightSealV1(budget, publication.Tag, target.profile, oldLen, uint64(len(authorityBytes))); err != nil {
		return 0, 0, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	return budget.extra, reader.maxKey, treeUnwindV1{}, nil
}

// hcPreflightSealV1 funds the greatest simultaneous read demand for authority and unchanged-range comparisons.
func hcPreflightSealV1(budget *treePairReadBudgetV1, tag uint8, profile StorageProfileV1, oldLen, authLen uint64) error {
	floor := max(authLen, imageRangeWindowBytesV1)
	var err error
	if tag == 4 && profile == StorageProfileArchiveV1 {
		var archiveWindow uint64
		archiveWindow, err = treePairReadSizeV1(Initial148MaxBlockBytes, imageRangeWindowBytesV1, true)
		floor = max(floor, archiveWindow)
	}
	if err == nil {
		err = requireScaledReadV1(budget, oldLen, floor)
	}
	return mapImageCapacityErrV1(err)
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

// runHCPassTailV1 verifies or writes meta key 0x02, checks Tag 4 PRUNED 4-prefix completeness,
// and runs Tag 4 final unchanged-range comparison before commit.
func (st *treeImageStateV1) runHCPassTailV1(phase uint8, stream *treeImageHCStreamLaw, diag string) error {
	t, meta := st.section, TreeSchemaV1DBIs()[0]
	if phase == 1 {
		return t.writeImageTargetV1(meta, []byte{2}, st.authorityBytes, true, true)
	}
	if err := st.verifyHCMetaV1(phase, diag); err != nil {
		return err
	}
	if err := st.verifyHCPrunedCountsV1(phase, stream, diag); err != nil {
		return err
	}
	if phase == 2 && st.publication.Tag == 4 {
		ok, err := st.compareTag4UnchangedV1(t.imageMergeOpsV1(t.write), diag)
		return imageMergeErrV1(ok, err, diag)
	}
	return nil
}

// verifyHCMetaV1 compares meta key 0x02 against ORIGINAL OLD (phase 0) or the captured Authority clone (phase 2).
func (st *treeImageStateV1) verifyHCMetaV1(phase uint8, diag string) error {
	t, meta := st.section, TreeSchemaV1DBIs()[0]
	if phase == 2 {
		return t.matchLiteralV1(meta, []byte{2}, st.authorityBytes, diag)
	}
	return t.oldMatchV1(meta, []byte{2}, diag)
}

// verifyHCPrunedCountsV1 checks Tag 4 PRUNED 4-prefix completeness against the stream quartet count.
func (st *treeImageStateV1) verifyHCPrunedCountsV1(phase uint8, stream *treeImageHCStreamLaw, diag string) error {
	if !st.isPrunedTag4V1() {
		return nil
	}
	want, checkOld := stream.quartetCount, phase == 0
	if checkOld {
		want = stream.oldQuartetCount
	}
	return st.section.checkPrunedReverseCountsV1(st.hcTarget.cur, st.hcTarget.lag, st.maxKey, want, checkOld, diag)
}

// runHCTruthPassV1 evaluates BOTH OLD and NEW predicates completely over one crossing read snapshot,
// folding no-rewrite equality, Tag 4 PRUNED 4-prefix completeness, and Tag 4 unchanged-domain equality.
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
	truth, err := st.evalHCTruthTailV1(&stream, ops, oldOK, newOK)
	return truth, treeUnwindV1{}, err
}

// evalHCTruthTailV1 completes meta 0x02, Tag 4 PRUNED reverse counts, and Tag 4 unchanged-domain equality
// on the single crossing snapshot, selecting OLD first, else NEW, else UNKNOWN.
func (st *treeImageStateV1) evalHCTruthTailV1(stream *treeImageHCStreamLaw, ops treeImageReadOpsV1, oldOK, newOK bool) (CommitTruth, error) {
	meta := TreeSchemaV1DBIs()[0]
	eqOld, err := ops.oldEqual(meta, []byte{2})
	if err != nil {
		return CommitTruthUnknown, err
	}
	eqNew, err := ops.newEqual(meta, []byte{2}, st.authorityBytes)
	if err != nil {
		return CommitTruthUnknown, err
	}
	revOldOK, revNewOK, err := st.checkPrunedTruthCountsV1(stream, ops)
	if err != nil {
		return CommitTruthUnknown, err
	}
	unchangedOK := true
	if st.publication.Tag == 4 {
		unchangedOK, err = st.compareTag4UnchangedV1(ops.merge, "")
		if err != nil {
			return CommitTruthUnknown, imageMergeErrV1(false, err, "")
		}
	}
	return selectImageTruthV1(all(oldOK, eqOld, revOldOK, unchangedOK), all(newOK, eqNew, revNewOK, unchangedOK)), nil
}

// hcRangeCursorV1 initializes a bounded range cursor at the 8-byte big-endian generation prefix.
func hcRangeCursorV1(rank uint8, gen uint64) treeImageRangeCursorV1 {
	c := treeImageRangeCursorV1{rank: rank, slen: 8}
	binary.BigEndian.PutUint64(c.prefix[:], gen)
	copy(c.seek[:], c.prefix[:])
	return c
}

// compareTag4UnchangedV1 compares target generations in ranks 1 and 8 (plus ARCHIVE ranks 2, 7, 3, and 4)
// against ORIGINAL OLD; writer final verification (non-empty diag) stops on the first measured mismatch,
// while crossing readback (empty diag) completes remaining ranges and shared checks after boolean mismatches
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8 and Section 6.4.1.9).
func (st *treeImageStateV1) compareTag4UnchangedV1(ops treeImageMergeOpsV1, diag string) (bool, error) {
	merge := newImageRangeMergeV1(st.hcTarget.cur, st.hcTarget.lag, st.maxKey)
	allOK, err := compareTag4BaseRangesV1(&merge, ops, diag)
	if err != nil || (diag != "" && !allOK) || st.hcTarget.profile != StorageProfileArchiveV1 {
		return allOK, err
	}
	archiveOK, err := st.compareTag4ArchiveIndexesV1(&merge, ops, diag)
	return allOK && archiveOK, err
}

// compareTag4BaseRangesV1 drains target ranks 1 and 8 for both generations, stopping at the first
// mismatch during writer final verification and exhausting both ranks during crossing readback.
func compareTag4BaseRangesV1(merge *treeImageRangeMergeV1, ops treeImageMergeOpsV1, diag string) (bool, error) {
	if diag == "" {
		return merge.finishV1(ops)
	}
	for r := range 2 {
		for side := range 2 {
			ok, err := drainTag4CursorV1(merge, &merge.cursors[r][side], ops, false, diag)
			if err != nil || !ok {
				return false, err
			}
		}
	}
	return true, nil
}

// compareTag4ArchiveIndexesV1 drains ARCHIVE target ranks 2 and 7 for both generations and compares
// each ORIGINAL OLD CURRENT rank 7 hash's shared rank 3 header and rank 4 body once.
func (st *treeImageStateV1) compareTag4ArchiveIndexesV1(merge *treeImageRangeMergeV1, ops treeImageMergeOpsV1, diag string) (bool, error) {
	allOK := true
	for _, spec := range [4]struct {
		rank   uint8
		gen    uint64
		shared bool
	}{
		{2, st.hcTarget.cur, false},
		{2, st.hcTarget.lag, false},
		{7, st.hcTarget.cur, true},
		{7, st.hcTarget.lag, false},
	} {
		cursor := hcRangeCursorV1(spec.rank, spec.gen)
		ok, err := drainTag4CursorV1(merge, &cursor, ops, spec.shared, diag)
		if err != nil {
			return false, err
		}
		if diag != "" && !ok {
			return false, nil
		}
		allOK = allOK && ok
	}
	return allOK, nil
}

// drainTag4CursorV1 drains one target range prefix; when shared is true it validates each ORIGINAL OLD
// CURRENT rank 7 40-byte key and compares its shared rank 3 header and rank 4 body once, and when diag
// is non-empty it halts writer final verification at the first measured mismatch.
func drainTag4CursorV1(merge *treeImageRangeMergeV1, cursor *treeImageRangeCursorV1, ops treeImageMergeOpsV1, shared bool, diag string) (bool, error) {
	sharedOK := true
	var state int
	var mismatchErr error
	if diag != "" {
		mismatchErr = adapterError(operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
		ops.oldEqual = wrapTag4WriterEqualV1(ops.oldEqual, cursor.rank, &state, mismatchErr)
	}
	if shared {
		ops.oldNextKey = wrapTag4SharedNextV1(ops.oldNextKey, ops.oldEqual, &sharedOK)
	}
	if diag != "" {
		ops = wrapTag4WriterNextV1(ops, &state, mismatchErr)
	}
	rangeOK, err := merge.drainCursorV1(cursor, nil, ops)
	return rangeOK && sharedOK, err
}

// wrapTag4WriterEqualV1 resets key-step state on cursor rank matches and converts boolean mismatches into mismatchErr.
func wrapTag4WriterEqualV1(base func(DBI, []byte, uint64) (bool, error), rank uint8, state *int, mismatchErr error) func(DBI, []byte, uint64) (bool, error) {
	return func(dbi DBI, key []byte, limit uint64) (bool, error) {
		if dbi.Rank == rank {
			*state = 0
		}
		ok, err := base(dbi, key, limit)
		if err == nil && !ok {
			return false, mismatchErr
		}
		return ok, err
	}
}

// wrapTag4SharedNextV1 compares each pulled ORIGINAL OLD CURRENT rank 7 key's shared rank 3 header and rank 4 body once.
func wrapTag4SharedNextV1(baseOldNext treeImageMergeNextV1, oldEqual func(DBI, []byte, uint64) (bool, error), sharedOK *bool) treeImageMergeNextV1 {
	return func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
		k, ok, err := baseOldNext(rank, prefix, seek, limit)
		if err != nil || !ok {
			return nil, false, err
		}
		eq, err := compareTag4SharedHashV1(prefix, seek, k, limit, oldEqual)
		if err != nil {
			return nil, false, err
		}
		*sharedOK = *sharedOK && eq
		return k, true, nil
	}
}

// wrapTag4WriterNextV1 halts writer final verification with mismatchErr before pulling another key after a disjoint key pair.
func wrapTag4WriterNextV1(ops treeImageMergeOpsV1, state *int, mismatchErr error) treeImageMergeOpsV1 {
	baseOld, baseCur := ops.oldNextKey, ops.nextKey
	ops.oldNextKey = func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
		if *state != 0 {
			return nil, false, mismatchErr
		}
		k, ok, err := baseOld(rank, prefix, seek, limit)
		if err == nil {
			*state = 1
		}
		return k, ok, err
	}
	ops.nextKey = func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
		if *state != 1 {
			return nil, false, mismatchErr
		}
		k, ok, err := baseCur(rank, prefix, seek, limit)
		if err == nil {
			*state = 2
		}
		return k, ok, err
	}
	return ops
}

// hcValidArchiveOwnerKeyV1 requires the 8-byte generation prefix, 40-byte key width, and monotone seek order.
func hcValidArchiveOwnerKeyV1(prefix, seek, key []byte) bool {
	return len(key) == 40 && bytes.HasPrefix(key, prefix) && bytes.Compare(key, seek) >= 0
}

// hcSharedReadLimitV1 charges the live seek and borrowed rank 7 key against the remaining pair read limit.
func hcSharedReadLimitV1(limit uint64, seek, key []byte) (uint64, error) {
	used := uint64(len(key)) + uint64(len(seek))
	if used > limit {
		return 0, errOperationReservationCapacity
	}
	return limit - used, nil
}

// compareTag4SharedHashV1 validates one ORIGINAL OLD CURRENT rank 7 key and compares its shared rank 3 header
// and rank 4 body against ORIGINAL OLD, stopping before rank 4 only on a non-nil oldEqual error.
func compareTag4SharedHashV1(prefix, seek, key []byte, limit uint64, oldEqual func(DBI, []byte, uint64) (bool, error)) (bool, error) {
	if !hcValidArchiveOwnerKeyV1(prefix, seek, key) {
		return false, errTreeImageNativeKey
	}
	avail, err := hcSharedReadLimitV1(limit, seek, key)
	if err != nil {
		return false, err
	}
	hash := key[8:40:40]
	dbis := TreeSchemaV1DBIs()
	hdrOK, err := oldEqual(dbis[3], hash, avail)
	if err != nil {
		return false, err
	}
	bodyOK, err := oldEqual(dbis[4], hash, avail)
	if err != nil {
		return false, err
	}
	return hdrOK && bodyOK, nil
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
