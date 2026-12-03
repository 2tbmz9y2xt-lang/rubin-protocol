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

// TreeImagePublicationV1 is the result of the UpdateImageV1 planner, run once with a Reader that expires when it exits.
// Pre-commit ORIGINAL OLD aborts select the first primary of: the planner error joined before a failure the planner's Reader
// recorded (the failure alone for a nil or identical error); "invalid Update Batch" (InvalidInput/update/EINVAL, no Cause)
// if a descriptor field is not admitted or the account ceiling captured before the planner runs is not LaneMaxBytes; the saved input refusal if the account closed
// before hold entry; a meta key 0x02 read error for update, of its get, of the exact-empty census if absent, or Integrity
// "invalid tree native representation" caused by the DecodeTreeAuthorityV1 error if present; "invalid Update Batch" when Tag
// or Authority is outside admitted first-install (Tag 1, absent key 0x02), retry (Tag 1, present key 0x02), or chunk (Tag 2,
// present key 0x02) envelope rules; the fixed/window reservation refusal (matched by IsOperationReservationCapacity on first
// install; Capacity/update/-30417 on retry and chunk) or preflight pass primary (Capacity/update/-30417 on RecordLimit excess or
// retry/chunk reservation refusal, "invalid Update Batch" on malformed record or incomplete stream, EngineStateMismatch on
// target presence synthesis failure, or Replay error joined before Reader-recorded failure and latched yield refusal, omitting
// failures equal to the Replay return error).
//
// Each pass runs Replay once with a fresh expiring Reader on ORIGINAL OLD and a synchronous yield closure that latches its first refusal,
// publishes yield and Reader admission closure on Replay exit (return, panic, or runtime.Goexit) before waiting for any in-flight yield or
// retiring the Reader, rejects post-closure yield/Reader calls as inactive without altering the publication outcome, and never retains slices.
// A clean pre-section abort returns primary (or consumes the Store if a Reader or native read failed); THREAD_MISMATCH poisons the Store;
// other abort failures join primary before the abort error and consume the Store. Panic/Goexit resumes after cleanup and projection.
type TreeImagePublicationV1 struct {
	// Tag is admitted from 1 through 4 (Tag 1 first install/retry and Tag 2 chunk execute; Tag 3 and Tag 4 refuse before Replay).
	Tag uint8
	// Authority is admitted when DecodeTreeAuthorityV1 accepts it. The caller keeps its bytes stable during engine reads.
	// Retry and chunk require the owned copy to match the first fingerprint.
	Authority []byte
	// RecordLimit is admitted when positive and bounds the number of yielded records per pass.
	RecordLimit uint64
	// Replay is admitted when non-nil and called across preflight, section compare/write/verify, and crossing readback for admitted Tag 1 and Tag 2 publications.
	// Each call during one UpdateImageV1 invocation must yield the same ordered records and bytes; transient record buffers may be reused between yield calls.
	Replay func(*Reader, func(TreeImageRecordV1) error) error
}

// TreeImageRecordV1 is the record union passed to the yield callback of TreeImagePublicationV1.Replay:
// Kind 1 carries a role Mutation pair in Rows[0..1] with Rows[2..3] and Consulted Go-zero.
// Only first-install also admits Kind 4, which carries Consulted with Rows[0..3] Go-zero.
type TreeImageRecordV1 struct {
	Kind      uint8
	Rows      [4]Mutation
	Consulted ConsultedRow
}

// UpdateImageV1 executes one IMAGE publication under the Store operation owner on a format-3 Store with one LaneOperation
// OperationAccount hold; returns default to UpdateStagePrewrite, index -1 and, unless stated, CommitTruthOld. First match,
// where quoted errors have no Cause: "nil Store", "nil UpdateImageV1 callback" for a nil planner, "nil operation account",
// or "closed operation account" for a zero or closed account (InvalidInput/update/EINVAL) before the serving mark; Concurrency/
// update/-30778 "store operation in progress" if another operation holds the Store; state refusals with the Store's retained
// truth if valid: "invalid Store state" or "invalid Store resource shape" (LocalInvariant/update/-30779), the cached terminal,
// or "Store is closed" (InvalidInput/update/EINVAL) for a closed Store with none; StateMismatch/update/-30779 "typed tree
// operation requires tree store" for format != 3; ORIGINAL OLD begin errors consume the Store. Consuming closes the Store,
// or blocks it on a busy close, and returns its new terminal: the error joined before close and lock-release errors, or as
// Cause of the busy close error.
//
// In exact order after planner returns cleanly: descriptor checks (Tag 1..4, Replay != nil, RecordLimit > 0, LaneOperation
// ceiling captured before planner runs, borrowed Authority envelope inspection without copying payloads, refusing "invalid
// Update Batch"); saved hold-entry closure refusal; meta key 0x02 admission read and exact-empty census; Tag 1 absent-key-0x02
// first-install envelope admission (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8 and Section 6.4.1.3: roles (ActiveGenerationID,
// LagGenerationID, Replay.TargetGenerationID, TargetLagGenerationID, NextGenerationID) = (1, 2, 3, 4, 5), B = U = 0,
// Replay != nil, ExcludedInvalidBranch == nil, SourceKind TreeSourceImageV1, Progress.Kind TreeProgressPartialV1); fixed
// hold growth len(Authority)+5280 followed strictly by cloning Authority bytes, clearing the descriptor slice, and
// re-validating the owned copy against descriptor/envelope rules; preflight Replay pass on ORIGINAL OLD (Kind 4 keys
// {0x00, 0x01, 0x03} with Go-zero Rows[0..3] and Consulted.DBI == TreeSchemaV1DBIs()[0] read OLD and fund 2*len(OLD); Kind 1
// CURRENT/LAG meta pairs (0x10||1..4 16 zero bytes; 0x11||1..2 DecodeRootBindingV1 holding DatabaseID,
// TreeEndpointPreGenesisV1, TreeAssuranceFullHistoryV1) with zero Rows[2..3] and Consulted, BeforePresent == false, AfterKind ==
// AfterLiteral, zero RefDBI, RefKey == nil, valid ValidateTreeRow, equal Literal bytes read zero OLD and fund len(Literal);
// strictly increasing lead (DBI.Rank, Key); RecordLimit excess yields Capacity/update/-30417 "Update Batch exceeds bound",
// malformed or incomplete six-record stream yields "invalid Update Batch"), len(Authority), and the 131,208-byte range
// window sealed before section begin with zero post-begin account calls.
//
// Within one native write transaction (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8 and Section 6.4.1.9): prewrite compare pass
// checks write vs ORIGINAL OLD for six admitted record keys, absent key 0x02, and 16 owned ranges (ranks 1, 2, 7, 8 x
// generations 1..4) empty ("OLD/write snapshot mismatch", UpdateStagePrewrite); write pass puts each Kind 1 CURRENT then LAG
// row and cloned key 0x02 bytes with fused equality; final compare pass verifies six admitted records, key 0x02, and 16 owned
// ranges ("final update image mismatch", UpdateStageWriteStartedDefinitelyPrecommit); commit returns (CommitTruthNew,
// UpdateStageCommitMayHaveCrossed, -1, nil) cleanly; MDBX_RESULT_TRUE and definite commit error codes return CommitError
// with CommitTruthOld at UpdateStageWriteStartedDefinitelyPrecommit without readback, consuming Store or on THREAD_MISMATCH
// retaining the write transaction and poisoning Store; other commit failures evaluate one crossing readback snapshot over BOTH
// OLD and NEW without short-circuiting, returning CommitError and consuming or poisoning Store: any readback error returns
// CommitTruthUnknown with that ReadbackCause, otherwise crossing selects CommitTruthOld if both predicates match, else
// CommitTruthNew, else CommitTruthUnknown. Unwind aborts the active snapshot once and leaves Store OPEN only on clean
// pre-commit unwind with nil primary; hold releases once on exit and original panic or runtime.Goexit resumes.
//
// For present meta key 0x02, the full OLD length is reserved before zero-copy comparison and through revalidation of the NEW clone.
// Tag 1 retry (NONE/RECOVERY_REQUIRED with SourceIntent -> REPLAY/RECOVERY_REQUIRED/IMAGE/PARTIAL, NextGenerationID=OLD+2,
// one zero Kind 1 counter pair) and Tag 2 chunk (preserving envelope except Progress.Payload, Kind 1 counter/UTXO/node pairs)
// enforce presence synthesis (KEYEXIST/NOTFOUND), map reservation refusals (fixed, 2*len(OLD_0x02), per-record, 131,208B
// window) to Capacity/update/-30417, merge untouched rank 1/8 keys in O(1) RAM (ranks 2/7 empty), and run non-short-circuiting
// OLD-first crossing readback.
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

// publicationDispatchV1 gates descriptor checks, saved hold closure refusal, meta key 0x02 read,
// and Tag 1 first-install, Tag 1 retry, or Tag 2 chunk dispatch before Authority copy or Replay.
func (e *treePublicEntryV1) publicationDispatchV1(lane bool, saved error, publication *TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	firstInstallOK, inspectedHash, ok := publicationDescriptorV1(lane, publication)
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
		return e.dispatchPresentImageV1(oldRaw, inspectedHash, publication)
	}
	if firstInstallOK {
		return e.runFirstInstallV1(publication)
	}
	publication.Authority = nil
	return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
}

// publicationDescriptorV1 checks Tag 1..4, non-nil Replay, positive RecordLimit, lane ceiling,
// and borrowed Authority validation without heap allocation or Store/account reads.
func publicationDescriptorV1(lane bool, publication *TreeImagePublicationV1) (bool, [32]byte, bool) {
	if publication.Tag < 1 || publication.Tag > 4 || publication.Replay == nil || publication.RecordLimit == 0 || !lane {
		return false, [32]byte{}, false
	}
	if !validRawValueLength(uint64(len(publication.Authority)), 67, MaxMetadataBytes) {
		return false, [32]byte{}, false
	}
	inspectedHash := sha3.Sum256(publication.Authority)
	firstInstallOK, ok := admitImageDescriptorRawV1(publication.Tag, publication.Authority)
	if !ok {
		return false, [32]byte{}, false
	}
	return firstInstallOK, inspectedHash, true
}

// imageFixedBytesV1 returns authorityBytes + 4096 + 1184 fixed hold bytes, or capacity failure on uint64 wrap.
func imageFixedBytesV1(authorityBytes uint64) (uint64, error) {
	if authorityBytes > math.MaxUint64-imageFixedOverheadBytesV1 {
		return 0, errOperationReservationCapacity
	}
	return authorityBytes + imageFixedOverheadBytesV1, nil
}

// runFirstInstallV1 grows fixed hold bytes from Authority length, clones Authority strictly after growth,
// re-validates the owned copy, runs preflight, and proceeds to section execution.
func (e *treePublicEntryV1) runFirstInstallV1(publication *TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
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
	if fiOK, ok := admitImageDescriptorRawV1(1, authorityBytes); !ok || !fiOK {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	w, unwind, err := e.runFirstInstallPreflightV1(publication, authorityBytes)
	if err != nil || unwind.kind != 0 {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	return e.commitFirstInstallV1(publication, authorityBytes, w)
}

type treeImageStateV1 struct {
	store          *Store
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

var imageOwnedRanks = [4]uint8{1, 2, 7, 8}

// commitFirstInstallV1 executes section passes, commit, strict readback, and Store outcome projection.
func (e *treePublicEntryV1) commitFirstInstallV1(publication *TreeImagePublicationV1, authorityBytes []byte, w uint64) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	newReader := func() *Reader { return s.newUpdateReaderV1(e.old) }
	st := &treeImageStateV1{store: s, publication: publication, authorityBytes: authorityBytes, limit: w}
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

// runImageSectionPassV1 runs one Replay pass in treeSectionV1, aborts on unwind or failure, and returns whether it passed.
func (st *treeImageStateV1) runImageSectionPassV1(newReader func() *Reader, onAdmit func(*sync.Mutex, TreeImageRecordV1) (bool, error), tail func() error) bool {
	unwind, err, _ := runImageReplayPassV1(st.store.databaseID, st.publication, newReader, onAdmit, func(p error, _ bool) {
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

// runP2V1 verifies write_txn matches ORIGINAL OLD for records, absent key 0x02, and 16 owned ranges.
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
		return checkImageRangesEmptyV1(t, diag)
	}
	return st.runImageSectionPassV1(newReader, onAdmit, tail)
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

// runP4V1 verifies candidate write_txn matches expected records, key 0x02, and 16 empty ranges.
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
		return checkImageRangesEmptyV1(t, diag)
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
	unwind, primary, _ := runImageReplayPassV1(st.store.databaseID, st.publication, newReader, onAdmit, func(p error, _ bool) {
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

// evalImageTailP5V1 checks BOTH predicates on meta key 0x02 and across 16 owned ranges.
func evalImageTailP5V1(authorityBytes []byte, ops treeImageReadOpsV1, oldOK, newOK bool) (bool, bool, error) {
	meta := TreeSchemaV1DBIs()[0]
	eqOld, err := ops.oldEqual(meta, []byte{2})
	if err != nil {
		return false, false, err
	}
	eqNew, err := ops.newEqual(meta, []byte{2}, authorityBytes)
	if err != nil {
		return false, false, err
	}
	oldOK, newOK = oldOK && eqOld, newOK && eqNew
	rangesOK, err := allImageRangesEmptyV1(ops.rangeEmpty)
	if err != nil {
		return false, false, err
	}
	return oldOK && rangesOK, newOK && rangesOK, nil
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
	empty, err := allImageRangesEmptyV1(t.rangeEmptyV1)
	if err != nil {
		return err
	}
	if !empty {
		return adapterError(operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
	}
	return nil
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
func (e *treePublicEntryV1) runFirstInstallPreflightV1(publication *TreeImagePublicationV1, authorityBytes []byte) (uint64, treeUnwindV1, error) {
	s := e.store
	budget := &treePairReadBudgetV1{ledger: treeAccountLedgerV1{e.hold}}
	newReader := func() *Reader { return s.newUpdateReaderV1(e.old) }
	onAdmit := func(mu *sync.Mutex, rec TreeImageRecordV1) (bool, error) {
		return e.fundImageRecordP1V1(mu, budget, rec)
	}
	unwind, primary, infra := runImageReplayPassV1(s.databaseID, publication, newReader, onAdmit, func(p error, goInfra bool) {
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

// treeImageStreamV1 is the synchronous stream validator contract shared by first-install, retry, and chunk passes.
type treeImageStreamV1 interface {
	admitRecord(treeImageRecordLaw) error
	finish() error
}

// runImageReplayPassV1 runs one Replay pass with fresh expiring Reader and first-install sink guards.
func runImageReplayPassV1(dbID [32]byte, publication *TreeImagePublicationV1, newReader func() *Reader, onAdmit func(*sync.Mutex, TreeImageRecordV1) (bool, error), onGoexit func(error, bool)) (treeUnwindV1, error, bool) {
	reader := newReader()
	stream := &treeImageStreamLaw{databaseID: dbID, limit: publication.RecordLimit}
	sink := &treeImageSinkV1{stream: stream, onAdmit: func(rec TreeImageRecordV1) (bool, error) {
		return onAdmit(&reader.getMu, rec)
	}}
	return runImageSinkPassV1(reader, sink, publication, onGoexit)
}

// runImageStreamPassV1 serializes retry and chunk record admission with Reader calls.
func runImageStreamPassV1(stream *treeImageRetryChunkStreamLaw, publication *TreeImagePublicationV1, reader *Reader, onAdmit func(TreeImageRecordV1) (bool, error), onGoexit func(error, bool)) (treeUnwindV1, error, bool) {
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

// refuse latches the failure and releases the callback captures under s.mu.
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

// finish closes admission if still open and checks stream completeness after a clean Replay return.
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
