//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"sync/atomic"
)

const (
	_ uint8 = uint8(AfterLiteral) - treeImageAfterLiteral
	_ uint8 = treeImageAfterLiteral - uint8(AfterLiteral)

	imageFixedOverheadBytesV1 uint64 = treeFixedBytesV1 + treeReaderBytesV1
	imageRangeWindowBytesV1   uint64 = 2 * (44 + 65560)
)

// TreeImagePublicationV1 is the result of the UpdateImageV1 planner. Tag 1 is first-install or retry, Tag 2 is chunk,
// Tag 3 is HISTORY, and Tag 4 is COMPLETE. The planner and each Replay pass receive a fresh Reader on ORIGINAL OLD.
// The synchronous yield latches its first refusal; Replay exit closes admission before draining active yields.
type TreeImagePublicationV1 struct {
	// Tag selects the IMAGE mode: 1 (first-install or retry), 2 (chunk), 3 (HISTORY), or 4 (COMPLETE).
	Tag uint8
	// Authority must remain stable during engine reads and pass DecodeTreeAuthorityV1.
	// All modes bind the funded copy to the first SHA3-256 observation. On first install the retained intent and initial checkpoint must identify this Store.
	Authority []byte
	// RecordLimit is admitted when positive and bounds the number of yielded records per pass.
	RecordLimit uint64
	// Replay is non-nil and yields the same ordered Kind 1..4 records and bytes on each pass. It may reuse record buffers between yields.
	Replay func(*Reader, func(TreeImageRecordV1) error) error
}

// TreeImageRecordV1 is the closed 4-kind record union passed to the yield callback of TreeImagePublicationV1.Replay:
// Kind 1 carries a role or meta Mutation pair in Rows[0..1] (Tag 1 and Tag 2 pairs; Tag 4 0x10 counters and 0x11 bindings) with Rows[2..3] and Consulted Go-zero;
// Kind 2 carries a rank 2 and rank 7 quartet in Rows[0..3] with Consulted Go-zero (Tag 3 and Tag 4 StorageProfilePrunedV1; rejected on Tag 4 StorageProfileArchiveV1);
// Kind 3 carries one shared row in Rows[0] with Rows[1..3] and Consulted Go-zero (Tag 3 rank 3 headers and rank 4 bodies; Tag 4 StorageProfilePrunedV1 0x12 evidence and rank 3 headers; Tag 4 StorageProfileArchiveV1 admits only 0x12 evidence);
// Kind 4 carries Consulted with Rows[0..3] Go-zero (Tag 1 first-install, Tag 3, and Tag 4; rejected on Tag 1 retry and Tag 2).
type TreeImageRecordV1 struct {
	Kind      uint8
	Rows      [4]Mutation
	Consulted ConsultedRow
}

// UpdateImageV1 executes one IMAGE publication on a format-3 Store using a LaneOperation account.
// Tag 1 installs on an empty tree store or retries from a recovery-required source intent; Tag 2 extends partial IMAGE replay; Tag 3 runs HISTORY; Tag 4 runs COMPLETE.
// Argument InvalidInput precedes Concurrency. Store state then yields LocalInvariant, a retained terminal, or InvalidInput on a closed Store.
// Format StateMismatch precedes snapshot begin and planner errors. After a clean planner, descriptor InvalidInput precedes saved account refusal.
// OLD 0x02 native result and length checks precede funding OLD 0x02, which can return EngineCapacity (-30417) before OLD 0x02 decoding returns EngineIntegrity (-30796).
// On absent OLD 0x02, Tag 1 first-install checks descriptor and authority (InvalidInput) before fixed hold and record/read funding (EngineCapacity); Tags 2, 3, and 4 return InvalidInput/update/EINVAL.
// On present OLD 0x02 (Tags 1 retry, 2, 3, and 4), OLD 0x02 integrity decoding (EngineIntegrity) and envelope admission (InvalidInput) precede fixed hold growth, RecordLimit, and record/read funding (EngineCapacity -30417).
// With present OLD 0x02, Tags 3 and 4 require OLD REPLAY/RECOVERY_REQUIRED/IMAGE/PARTIAL and zero Replay.Cursor (with OLD StorageProfileArchiveV1 for Tag 3); NEW keeps TreeProgressPartialV1 for Tag 3 and transitions to TreeProgressCompleteV1 for Tag 4;
// incompatible envelopes or post-clone fingerprint or envelope changes return InvalidInput/update/EINVAL.
// In present-authority modes (Tags 1 retry, 2, 3, and 4), unexpected presence of a BeforePresent == false row returns EngineStateMismatch (-30799) and unexpected absence of a BeforePresent == true row returns EngineStateMismatch (-30798);
// in Tags 3 and 4, content mismatch on a BeforePresent == true row also returns EngineStateMismatch (-30799).
// Results default to OLD/Prewrite/-1. State refusal preserves retained truth. Clean commit returns NEW/CommitMayHaveCrossed/-1.
// Definite commit refusal returns OLD/WriteStartedDefinitelyPrecommit/-1 without readback. Crossing readback prefers OLD when both images match, returns NEW when only NEW matches, else UNKNOWN on mismatch or readback failure (retained on CommitError).
// A clean commit, or a planner or admission refusal with clean abort, leaves the Store open; snapshot, section, commit, and cleanup failures retain a terminal error even if close is busy.
// Thread mismatch can poison the Store with a retained transaction. Original panic or Goexit resumes after callbacks expire, snapshots are cleaned up, and the hold is released.
// Only a clean precommit unwind with no primary failure leaves the Store open.
// RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8 and Section 6.4.1.9. RUBIN_COMPACT_BLOCKS.md Section 10.
func (s *Store) UpdateImageV1(account *OperationAccount, planner func(*Reader) (TreeImagePublicationV1, error)) (CommitTruth, UpdateStage, int, error) {
	return s.treeEntryGateV1(account, planner == nil, "nil UpdateImageV1 callback", func() (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
		return s.treeImageLockedV1(account, planner)
	})
}

// treeImageLockedV1 captures the LaneOperation ceiling before planner runs, enters the operation
// hold via withAccountHoldV1, and executes under ORIGINAL OLD while s.operations is held.
func (s *Store) treeImageLockedV1(account *OperationAccount, planner func(*Reader) (TreeImagePublicationV1, error)) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	lane := account != nil && account.shared != nil && account.shared.ceiling == LaneMaxBytes
	return s.treeOriginalOldV1(func(e *treePublicEntryV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
		return e.withAccountHoldV1(account, false, func(saved error) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
			return e.publicationV1(lane, saved, planner)
		})
	})
}

// publicationV1 runs planner through treeCallbackV1 with a preserve function that keeps no canonical
// tip. After planner exits without error or unwind, publicationDispatchV1 continues on ORIGINAL OLD.
func (e *treePublicEntryV1) publicationV1(lane bool, saved error, planner func(*Reader) (TreeImagePublicationV1, error)) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	publication, unwind, err := treeCallbackV1(e, planner, func(TreeImagePublicationV1) bool { return false })
	defer func() { publication = TreeImagePublicationV1{} }()
	if err != nil || unwind.kind != 0 {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	return e.publicationDispatchV1(lane, saved, &publication)
}

func (e *treePublicEntryV1) publicationDispatchV1(lane bool, saved error, publication *TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	destination, inspectedHash, ok := publicationDescriptorV1(lane, publication)
	if !ok {
		publication.Authority = nil
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	if saved != nil {
		publication.Authority = nil
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, saved, false)
	}
	oldRaw, infra, err := e.imageOldAuthorityRawV1()
	if err != nil {
		publication.Authority = nil
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, err, infra)
	}
	if oldRaw != nil {
		if publication.Tag > 2 {
			return e.dispatchHistoryCompleteV1(oldRaw, inspectedHash, publication)
		}
		return e.dispatchPresentImageV1(oldRaw, inspectedHash, publication)
	}
	return e.dispatchAbsentImageV1(destination == s.databaseID, inspectedHash, publication)
}

func (e *treePublicEntryV1) dispatchAbsentImageV1(firstInstallOK bool, inspectedHash [32]byte, publication *TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	if publication.Tag == 1 {
		match, err := imageCatalogMatchesV1(e.old, s.dbis, false)
		if !match || err != nil {
			if err == nil {
				err = treeIntegrity(operationUpdate, nil)
			}
			return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, err, true)
		}
	}
	if firstInstallOK {
		return e.runFirstInstallV1(publication, inspectedHash)
	}
	publication.Authority = nil
	return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
}

// publicationDescriptorV1 checks Tag 1..4, non-nil Replay, positive RecordLimit, lane ceiling,
// and borrowed Authority validation without heap allocation or Store/account reads.
func publicationDescriptorV1(lane bool, publication *TreeImagePublicationV1) ([32]byte, [32]byte, bool) {
	if publication.Tag < 1 || publication.Tag > 4 || publication.Replay == nil || publication.RecordLimit == 0 || !lane {
		return [32]byte{}, [32]byte{}, false
	}
	if !validRawValueLength(uint64(len(publication.Authority)), 67, MaxMetadataBytes) {
		return [32]byte{}, [32]byte{}, false
	}
	inspectedHash := sha3.Sum256(publication.Authority)
	destination, ok := admitImageDescriptorRawV1(publication.Tag, publication.Authority)
	if !ok {
		return [32]byte{}, [32]byte{}, false
	}
	return destination, inspectedHash, true
}

// imageFixedBytesV1 returns authorityBytes + 4096 + 1184 fixed hold bytes, or capacity failure on uint64 wrap.
func imageFixedBytesV1(authorityBytes uint64) (uint64, error) {
	if authorityBytes > math.MaxUint64-imageFixedOverheadBytesV1 {
		return 0, errOperationReservationCapacity
	}
	return authorityBytes + imageFixedOverheadBytesV1, nil
}

// runFirstInstallV1 grows fixed hold bytes from Authority length, clones Authority strictly after growth,
// checks that the admitted bytes survived transfer, re-validates the owned copy, runs preflight, and proceeds to section execution.
func (e *treePublicEntryV1) runFirstInstallV1(publication *TreeImagePublicationV1, inspectedHash [32]byte) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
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
	origin, destination, ok := inspectImageAuthorityV1(1, authorityBytes)
	if sha3.Sum256(authorityBytes) != inspectedHash || !ok || destination != s.databaseID {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	w, unwind, err := e.runFirstInstallPreflightV1(publication, authorityBytes, origin)
	if err != nil || unwind.kind != 0 {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	return e.commitImageStateV1(&treeImageStateV1{store: s, origin: origin, publication: publication, authorityBytes: authorityBytes, limit: w})
}

type treeImageStateV1 struct {
	store          *Store
	hc             bool
	hcTarget       treeImageHCTargetV1
	maxKey         uint64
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
	origin         treeImageOriginV1
}

var imageOwnedRanks = [4]uint8{1, 2, 7, 8}

// commitImageStateV1 executes section passes, commit, strict readback, and Store outcome projection.
func (e *treePublicEntryV1) commitImageStateV1(st *treeImageStateV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	newReader := func() *Reader { return s.newUpdateReaderV1(e.old) }
	_, unwind := runTreeLockedV1(func(out *transactionOutcome) treeUnwindV1 {
		defer st.cleanupV1(out)
		st.runV1(e, newReader)
		return st.unwind
	})
	cleanup, oldRetained := updateAbortOld(e.old)
	if all(unwind.kind != 0, st.outcome.primary == nil) {
		return st.outcome.truth, st.outcome.stage, -1, unwind, s.treeUnwoundV1(st.outcome, e.old, cleanup, oldRetained)
	}
	truth, stage, err := s.applyUpdateOutcome(st.outcome, e.old, cleanup, oldRetained)
	return truth, stage, -1, unwind, err
}

// cleanupV1 finalizes outcome, err, and poisoned flags on runTreeLockedV1 exit and clears retained references.
func (st *treeImageStateV1) cleanupV1(out *transactionOutcome) {
	if !st.done && st.committed {
		st.outcome = st.commitBox.outcome
	} else if !st.done && !st.committed && st.section != nil {
		st.outcome = st.section.abortV1(st.recorded)
	}
	out.err = st.outcome.primary
	out.poisoned = st.outcome.retainedWrite != nil || st.outcome.retainedRead != nil
	st.publication.Tag, st.publication.Authority, st.publication.RecordLimit, st.publication.Replay = 0, nil, 0, nil
	st.publication = nil
	st.hcTarget = treeImageHCTargetV1{}
	st.authorityBytes = nil
	st.section = nil
	st.commitBox = treeImageCommitBoxV1{}
}

// runV1 begins the write section, runs prewrite, write, and final verify passes, then commits.
func (st *treeImageStateV1) runV1(e *treePublicEntryV1, newReader func() *Reader) {
	var empty treeBudgetV1
	t, outcome := beginTreeSectionV1(st.store.env, st.store.dbis, e.old, empty.ledgerV1())
	if t == nil {
		st.outcome, st.done = outcome, true
		return
	}
	st.section, t.pairReadLimit = t, st.limit
	if !st.runSectionPassesV1(e, newReader) {
		return
	}
	st.committed = true
	t.commitImageV1(&st.commitBox, func(ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
		if st.hc {
			return st.runHCTruthPassV1(e, ops)
		}
		return st.runP5TruthV1(newReader, ops)
	})
	st.outcome, st.unwind, st.done = st.commitBox.outcome, st.commitBox.unwind, true
}

func (st *treeImageStateV1) runSectionPassesV1(e *treePublicEntryV1, newReader func() *Reader) bool {
	if st.hc {
		for phase := range uint8(3) {
			if !st.runHCPassV1(e, phase) {
				return false
			}
		}
		return true
	}
	return st.runP2V1(newReader) && st.runP3V1(newReader) && st.runP4V1(newReader)
}

// runImageSectionPassV1 runs one Replay pass in treeSectionV1, aborts on unwind or failure, and returns whether it passed.
func (st *treeImageStateV1) runImageSectionPassV1(newReader func() *Reader, onAdmit imageRowAdmissionV1, tail func() error) bool {
	unwind, err, _ := st.origin.runImageReplayPassV1(st.publication, newReader, onAdmit, func(p error, _ bool) {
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

// runP2V1 verifies write_txn matches ORIGINAL OLD for records, absent authority and target bindings, and 16 owned ranges.
func (st *treeImageStateV1) runP2V1(newReader func() *Reader) bool {
	const diag = "OLD/write snapshot mismatch"
	t := st.section
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return st.checkPairOldV1(mu, rec, diag)
	}
	tail := func() error {
		if err := t.oldMatchV1(TreeSchemaV1DBIs()[0], []byte{2}, diag); err != nil {
			return err
		}
		return checkFirstInstallTailV1(t, false, diag)
	}
	return st.runImageSectionPassV1(newReader, onAdmit, tail)
}

// First-install allocates targets 3 and 4 for construction, without root bindings.
var firstInstallTargetBindingKeysV1 = [2][9]byte{{0x11, 8: 3}, {0x11, 8: 4}}

func checkFirstInstallTailV1(t *treeSectionV1, final bool, diag string) error {
	meta := TreeSchemaV1DBIs()[0]
	for i := range firstInstallTargetBindingKeysV1 {
		if err := t.matchImageRowV1(meta, firstInstallTargetBindingKeysV1[i][:], nil, false, diag); err != nil {
			return err
		}
	}
	if err := checkImageRangesEmptyV1(t, diag); err != nil {
		return err
	}
	expected := uint64(3)
	if final {
		expected = 10
	}
	old, next, err := imageFamilyCountsV1(t.write, t.handles, expected)
	return imageMergeErrV1(!final && old || final && next, err, diag)
}

// checkPairOldV1 checks write_txn against ORIGINAL OLD under mu for one admitted record's keys.
func (st *treeImageStateV1) checkPairOldV1(mu *sync.Mutex, rec TreeImageRecordV1, diag string) (bool, error) {
	t := st.section
	oldMatch := func(dbi DBI, key []byte) error {
		return withOldMuV1(mu, func() error { return t.oldMatchV1(dbi, key, diag) })
	}
	if rec.Kind == 4 {
		return true, oldMatch(rec.Consulted.DBI, rec.Consulted.Key)
	}
	for i := range 2 {
		if err := oldMatch(rec.Rows[i].DBI, rec.Rows[i].Key); err != nil {
			return true, err
		}
	}
	return false, nil
}

// runP3V1 writes admitted literal rows and the captured Authority clone into meta key 0x02.
func (st *treeImageStateV1) runP3V1(newReader func() *Reader) bool {
	t := st.section
	onAdmit := func(_ *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return st.writePairV1(rec)
	}
	tail := func() error {
		return t.writeLiteralV1(TreeSchemaV1DBIs()[0], []byte{2}, st.authorityBytes)
	}
	return st.runImageSectionPassV1(newReader, onAdmit, tail)
}

// writePairV1 puts CURRENT then LAG literal rows of one Kind 1 record with fused equality.
func (st *treeImageStateV1) writePairV1(rec TreeImageRecordV1) (bool, error) {
	if rec.Kind == 4 {
		return false, nil
	}
	t := st.section
	for i := range 2 {
		if err := t.writeLiteralV1(rec.Rows[i].DBI, rec.Rows[i].Key, rec.Rows[i].Literal); err != nil {
			return true, err
		}
	}
	return false, nil
}

// runP4V1 verifies candidate write_txn matches expected records, key 0x02, absent target bindings and 16 empty ranges.
func (st *treeImageStateV1) runP4V1(newReader func() *Reader) bool {
	const diag = "final update image mismatch"
	t := st.section
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return st.matchPairFinalV1(mu, rec, diag)
	}
	tail := func() error {
		if err := t.matchLiteralV1(TreeSchemaV1DBIs()[0], []byte{2}, st.authorityBytes, diag); err != nil {
			return err
		}
		return checkFirstInstallTailV1(t, true, diag)
	}
	return st.runImageSectionPassV1(newReader, onAdmit, tail)
}

// matchPairFinalV1 verifies candidate write_txn against one admitted record's expected images.
func (st *treeImageStateV1) matchPairFinalV1(mu *sync.Mutex, rec TreeImageRecordV1, diag string) (bool, error) {
	t := st.section
	if rec.Kind == 4 {
		return true, withOldMuV1(mu, func() error { return t.oldMatchV1(rec.Consulted.DBI, rec.Consulted.Key, diag) })
	}
	for i := range 2 {
		if err := t.matchLiteralV1(rec.Rows[i].DBI, rec.Rows[i].Key, rec.Rows[i].Literal, diag); err != nil {
			return true, err
		}
	}
	return false, nil
}

// runP5TruthV1 evaluates BOTH OLD and NEW predicates completely over one crossing read snapshot.
func (st *treeImageStateV1) runP5TruthV1(newReader func() *Reader, ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
	oldOK, newOK := true, true
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		var err error
		oldOK, newOK, err = evalImageRecordP5V1(rec, guardOldEqualV1(mu, ops), oldOK, newOK)
		return err != nil, err
	}
	unwind, primary, _ := st.origin.runImageReplayPassV1(st.publication, newReader, onAdmit, func(p error, _ bool) {
		st.commitBox.recorded = p
	})
	if unwind.kind != 0 || primary != nil {
		return CommitTruthUnknown, unwind, primary
	}
	oldOK, newOK, err := evalImageTailP5V1(st.authorityBytes, ops, oldOK, newOK)
	if err != nil {
		return CommitTruthUnknown, treeUnwindV1{}, err
	}
	return selectImageTruthV1(oldOK, newOK), treeUnwindV1{}, nil
}

// selectImageTruthV1 picks CommitTruthOld, else CommitTruthNew, else CommitTruthUnknown.
func selectImageTruthV1(oldOK, newOK bool) CommitTruth {
	if oldOK {
		return CommitTruthOld
	}
	if newOK {
		return CommitTruthNew
	}
	return CommitTruthUnknown
}

// evalImageRecordP5V1 folds OLD and NEW equality for one admitted record without short-circuiting.
func evalImageRecordP5V1(rec TreeImageRecordV1, ops treeImageReadOpsV1, oldOK, newOK bool) (bool, bool, error) {
	if rec.Kind == 4 {
		eq, err := ops.oldEqual(rec.Consulted.DBI, rec.Consulted.Key)
		if err != nil {
			return false, false, err
		}
		return oldOK && eq, newOK && eq, nil
	}
	for i := range 2 {
		var err error
		oldOK, newOK, err = evalImageRowP5V1(rec.Rows[i], ops, oldOK, newOK)
		if err != nil {
			return false, false, err
		}
	}
	return oldOK, newOK, nil
}

// evalImageRowP5V1 checks both OLD and NEW equality on one target mutation row.
func evalImageRowP5V1(row Mutation, ops treeImageReadOpsV1, oldOK, newOK bool) (bool, bool, error) {
	eqOld, err := ops.oldEqual(row.DBI, row.Key)
	if err != nil {
		return false, false, err
	}
	eqNew, err := ops.newEqual(row.DBI, row.Key, row.Literal)
	if err != nil {
		return false, false, err
	}
	return oldOK && eqOld, newOK && eqNew, nil
}

// evalImageTailP5V1 compares authority, target absences, ranges, family counts and catalog on one snapshot.
func evalImageTailP5V1(authorityBytes []byte, ops treeImageReadOpsV1, oldOK, newOK bool) (bool, bool, error) {
	oldOK, newOK, err := ops.authorityP5V1(authorityBytes, oldOK, newOK)
	if err != nil {
		return false, false, err
	}
	empty, err := firstInstallEmptyP5V1(TreeSchemaV1DBIs()[0], ops)
	if err != nil {
		return false, false, err
	}
	oldCounts, newCounts, err := ops.familyCounts()
	return oldOK && empty && oldCounts, newOK && empty && newCounts, err
}

// Compare both authority images on the single readback transaction, even if
// an earlier row has already ruled out one or both shapes.
func (ops treeImageReadOpsV1) authorityP5V1(authorityBytes []byte, oldOK, newOK bool) (bool, bool, error) {
	meta := TreeSchemaV1DBIs()[0]
	eqOld, err := ops.oldEqual(meta, []byte{2})
	if err != nil {
		return false, false, err
	}
	eqNew, err := ops.newEqual(meta, []byte{2}, authorityBytes)
	if err != nil {
		return false, false, err
	}
	return oldOK && eqOld, newOK && eqNew, nil
}

// Both truths require the same empty construction bindings and ranges. An
// inequality rules out equality, not a native error on a later observation.
func firstInstallEmptyP5V1(meta DBI, ops treeImageReadOpsV1) (bool, error) {
	targetsOK := true
	for i := range firstInstallTargetBindingKeysV1 {
		absent, err := ops.newAbsentEqual(meta, firstInstallTargetBindingKeysV1[i][:])
		if err != nil {
			return false, err
		}
		targetsOK = targetsOK && absent
	}
	rangesOK, err := allImageRangesEmptyV1(ops.rangeEmpty)
	return targetsOK && rangesOK, err
}

// allImageRangesEmptyV1 scans ranks 1, 2, 7, and 8 for generations 1..4 without early exit.
func allImageRangesEmptyV1(rangeEmpty func(rank uint8, prefix []byte) (bool, error)) (bool, error) {
	return imageRangesEmptyV1(imageOwnedRanks[:], []uint64{1, 2, 3, 4}, rangeEmpty)
}

// imageRangesEmptyV1 reads the listed prefixes in order, even after finding a nonempty one.
func imageRangesEmptyV1(ranks []uint8, generations []uint64, rangeEmpty func(uint8, []byte) (bool, error)) (bool, error) {
	allEmpty := true
	var prefix [8]byte
	for _, rank := range ranks {
		for _, gen := range generations {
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

// checkImageRangesEmptyV1 rejects non-empty owned ranges with EngineStateMismatch and diag.
func checkImageRangesEmptyV1(t *treeSectionV1, diag string) error {
	_, err := allImageRangesEmptyV1(imageWriterRangeV1(t.rangeEmptyV1, diag))
	return err
}

// Only the writer converts a measured range inequality into a stopping error.
func imageWriterRangeV1(read func(uint8, []byte) (bool, error), diag string) func(uint8, []byte) (bool, error) {
	return func(rank uint8, prefix []byte) (bool, error) {
		empty, err := read(rank, prefix)
		if !empty && err == nil {
			err = adapterError(operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
		}
		return empty, err
	}
}

// withOldMuV1 runs fn under mu.
func withOldMuV1(mu *sync.Mutex, fn func() error) error {
	mu.Lock()
	defer mu.Unlock()
	return fn()
}

// guardOldEqualV1 serializes ORIGINAL OLD readback checks with Reader reads.
func guardOldEqualV1(mu *sync.Mutex, ops treeImageReadOpsV1) treeImageReadOpsV1 {
	base := ops.oldEqual
	ops.oldEqual = func(dbi DBI, key []byte) (bool, error) {
		var eq bool
		err := withOldMuV1(mu, func() error {
			var readErr error
			eq, readErr = base(dbi, key)
			return readErr
		})
		return eq, err
	}
	return ops
}

// runFirstInstallPreflightV1 runs preflight on ORIGINAL OLD, funding consulted OLD images and
// target literals as the work-read high-water bound, then finishes with meta key 0x02 and the 16-range window before sealing it.
func (e *treePublicEntryV1) runFirstInstallPreflightV1(publication *TreeImagePublicationV1, authorityBytes []byte, origin treeImageOriginV1) (uint64, treeUnwindV1, error) {
	s := e.store
	budget := &treePairReadBudgetV1{ledger: treeAccountLedgerV1{e.hold}}
	newReader := func() *Reader { return s.newUpdateReaderV1(e.old) }
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return e.fundImageRecordP1V1(mu, budget, rec)
	}
	unwind, primary, infra := origin.runImageReplayPassV1(publication, newReader, onAdmit, func(p error, goInfra bool) {
		_ = s.abortReadLocked(e.old, p, goInfra)
	})
	if unwind.kind != 0 || primary != nil {
		return 0, unwind, s.abortReadLocked(e.old, primary, infra)
	}
	if err := sealImageBudgetV1(budget, uint64(len(authorityBytes))); err != nil {
		return 0, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	return budget.extra, treeUnwindV1{}, nil
}

// fundImageRecordP1V1 observes OLD length only for kind 4 under mu and requires 2*len(OLD) or len(literal).
func (e *treePublicEntryV1) fundImageRecordP1V1(mu *sync.Mutex, budget *treePairReadBudgetV1, rec TreeImageRecordV1) (bool, error) {
	if rec.Kind != 4 {
		return false, budget.requireV1(uint64(len(rec.Rows[0].Literal)))
	}
	var length uint64
	if err := withOldMuV1(mu, func() error {
		var readErr error
		length, readErr = imageOldLenV1(e.old, e.store.dbis, rec.Consulted.Key)
		return readErr
	}); err != nil {
		return true, err
	}
	need, err := treePairReadSizeV1(length, 0, true)
	if err != nil {
		return false, err
	}
	return false, budget.requireV1(need)
}

// sealImageBudgetV1 grows the work-read high-water budget to cover key 0x02 verification and the 16-range emptiness window.
func sealImageBudgetV1(budget *treePairReadBudgetV1, authorityLen uint64) error {
	if err := budget.requireV1(authorityLen); err != nil {
		return err
	}
	return budget.requireV1(imageRangeWindowBytesV1)
}

// treeImageStreamV1 is the stream law validator used by treeImageSinkV1.
type treeImageStreamV1 interface {
	admitRecord(treeImageRecordLaw) error
	finish() error
}

// runImageReplayPassV1 runs one Tag 1 Replay pass with fresh expiring Reader and sink admission guards.
func (origin treeImageOriginV1) runImageReplayPassV1(publication *TreeImagePublicationV1, newReader func() *Reader, onAdmit imageRowAdmissionV1, onGoexit func(error, bool)) (treeUnwindV1, error, bool) {
	reader := newReader()
	stream := &treeImageStreamLaw{databaseID: reader.databaseID, origin: origin, limit: publication.RecordLimit}
	sink := &treeImageSinkV1{stream: stream, onAdmit: func(rec TreeImageRecordV1) (bool, error) {
		return onAdmit(&reader.getMu, rec)
	}}
	return runImageSinkPassV1(reader, sink, publication, onGoexit)
}

// runImageStreamPassV1 serializes stream record admission with Reader calls.
func runImageStreamPassV1(stream treeImageStreamV1, publication *TreeImagePublicationV1, reader *Reader, onAdmit func(TreeImageRecordV1) (bool, error), onGoexit func(error, bool)) (treeUnwindV1, error, bool) {
	sink := &treeImageSinkV1{reader: reader, stream: stream, onAdmit: onAdmit}
	return runImageSinkPassV1(reader, sink, publication, onGoexit)
}

// runImageSinkPassV1 runs one Replay pass over reader and sink, closing yield and Reader admission in the Replay defer before draining in-flight yields and retiring reader.
func runImageSinkPassV1(reader *Reader, sink *treeImageSinkV1, publication *TreeImagePublicationV1, onGoexit func(error, bool)) (treeUnwindV1, error, bool) {
	sink.active.Store(true)
	returned, sinkInfra, refusal := false, false, error(nil)
	defer func() {
		if !returned {
			primary, infra := finishImagePassV1(reader, refusal, sinkInfra, nil)
			onGoexit(primary, infra)
		}
	}()
	unwind, providerErr := treeCallV1(func() error {
		defer func() { sink.active.Store(false); reader.active.Store(false); refusal, sinkInfra = sink.expire() }()
		return publication.Replay(reader, sink.yield)
	})
	returned = true
	primary, infra := finishImagePassV1(reader, refusal, sinkInfra, providerErr)
	if unwind.kind != 0 || primary != nil {
		return unwind, primary, infra
	}
	if err := sink.finish(); err != nil {
		return treeUnwindV1{}, mapTreeImageLawError(err), false
	}
	return treeUnwindV1{}, nil, false
}

type imageRowAdmissionV1 func(*sync.Mutex, TreeImageRecordV1) (bool, error)

// finishImagePassV1 retires Reader after Replay closure and combines provider, Reader, and sink failures without duplicating identical Reader failures.
func finishImagePassV1(reader *Reader, refusal error, sinkInfra bool, providerErr error) (error, bool) {
	reader.expire().retire()
	failure := reader.failure
	if treeExactV1(failure, refusal) {
		refusal = nil
	}
	return treePrimaryV1(providerErr, failure, refusal), failure != nil || sinkInfra
}

// treeImageSinkV1 owns synchronized record admission and first-refusal latching for one Replay call.
type treeImageSinkV1 struct {
	active  atomic.Bool
	mu      sync.Mutex
	reader  *Reader
	stream  treeImageStreamV1
	refusal error
	infra   bool
	onAdmit func(TreeImageRecordV1) (bool, error)
}

// yield validates one synchronous record view, latching and returning the first refusal.
func (s *treeImageSinkV1) yield(rec TreeImageRecordV1) error {
	if !s.active.Load() {
		return adapterError(operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active.Load() {
		return adapterError(operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
	}
	if s.refusal != nil {
		return s.refusal
	}
	if reader := s.reader; reader != nil {
		reader.getMu.Lock()
		defer reader.getMu.Unlock()
		if err := reader.failure; err != nil {
			return s.refuse(err, true)
		}
	}
	if err := s.stream.admitRecord(treeImageRecordToLaw(rec)); err != nil {
		return s.refuse(mapTreeImageLawError(err), false)
	}
	if infra, err := s.onAdmit(rec); err != nil {
		return s.refuse(err, infra)
	}
	return nil
}

func (s *treeImageSinkV1) refuse(err error, infra bool) error {
	s.refusal, s.infra = err, infra
	s.releaseCallbacksLocked()
	return err
}

// releaseCallbacksLocked drops captured pass callbacks and the Reader under s.mu.
func (s *treeImageSinkV1) releaseCallbacksLocked() {
	s.onAdmit = nil
	s.reader = nil
}

// expire publishes closure before waiting for any in-flight yield and returns the latched refusal and infra flag.
func (s *treeImageSinkV1) expire() (error, bool) {
	s.active.Store(false)
	s.mu.Lock()
	s.releaseCallbacksLocked()
	refusal, infra := s.refusal, s.infra
	s.mu.Unlock()
	return refusal, infra
}

func (s *treeImageSinkV1) finish() error {
	s.active.Store(false)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.releaseCallbacksLocked()
	return s.stream.finish()
}

// treeImageRecordToLaw adapts rec into a zero-copy untagged law view without retaining slices.
func treeImageRecordToLaw(rec TreeImageRecordV1) treeImageRecordLaw {
	out := treeImageRecordLaw{kind: rec.Kind, consulted: treeImageConsultedLaw{dbi: rec.Consulted.DBI, key: rec.Consulted.Key}}
	for i := range rec.Rows {
		m := rec.Rows[i]
		out.rows[i] = treeImageRowLaw{dbi: m.DBI, refDBI: m.RefDBI, key: m.Key, literal: m.Literal, refKey: m.RefKey, beforePresent: m.BeforePresent, afterKind: uint8(m.AfterKind)}
	}
	return out
}

// mapTreeImageLawError converts untagged stream law errors to native update engine errors.
func mapTreeImageLawError(err error) error {
	if errors.Is(err, errTreeImageBound) {
		return updateBoundError()
	}
	return updateInvalidBatch()
}
