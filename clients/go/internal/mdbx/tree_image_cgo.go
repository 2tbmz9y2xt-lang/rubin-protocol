//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"errors"
	"math"
	"sync"
)

const (
	_ uint8 = uint8(AfterLiteral) - treeImageAfterLiteral
	_ uint8 = treeImageAfterLiteral - uint8(AfterLiteral)

	imageFixedOverheadBytesV1 uint64 = treeFixedBytesV1 + treeReaderBytesV1
	imageRangeWindowBytesV1   uint64 = 2 * (44 + 65560)
)

// TreeImagePublicationV1 is the result of the UpdateImageV1 planner, run once with a Reader that expires when it exits. One ORIGINAL OLD
// abort takes the first primary of: the planner error joined before a failure the planner's Reader recorded (the failure alone for a nil or
// identical error); "invalid Update Batch" (InvalidInput/update/EINVAL, no Cause) if a field is not admitted or the account ceiling read
// before the planner runs is not LaneMaxBytes; a meta key 0x02 read error for update, of its get, of the exact-empty census if absent, or
// Integrity "invalid tree native representation" caused by the DecodeTreeAuthorityV1 error if present; "invalid Update Batch" when Tag is
// not 1, meta key 0x02 is present, or Authority is outside first-install envelope rules; or the read-only Replay pass primary (the Replay
// return error joined in order before a Reader-recorded failure and latched yield refusal, omitting failures equal to the Replay return
// error, or "invalid Update Batch" on failed completeness or clean prewrite refusal). Exceeding RecordLimit yields Capacity/update/-30417
// "Update Batch exceeds bound". Replay runs once with a fresh expiring Reader on ORIGINAL OLD and a synchronous yield closure that latches
// and re-returns its first refusal, rejects calls after Replay exits with "image yield is not active", and borrows record slices only
// during the yield call. A clean abort returns the primary, or consumes the Store with it if a Reader recorded a failure or the primary is
// the key 0x02 read error; a THREAD_MISMATCH abort error with the primary as Cause is returned and poisons the Store as its terminal; another
// failed abort consumes the Store with the primary joined before the abort error. A panic or Goexit resumes after the abort, with recorded
// failures as primary.
type TreeImagePublicationV1 struct {
	// Tag is admitted from 1 through 4.
	Tag uint8
	// Authority is admitted when DecodeTreeAuthorityV1 accepts it.
	Authority []byte
	// RecordLimit is admitted when positive and bounds the number of yielded records.
	RecordLimit uint64
	// Replay is admitted when non-nil and called once with an expiring Reader and yield callback for Tag 1 when meta key 0x02 is absent with a first-install Authority.
	Replay func(*Reader, func(TreeImageRecordV1) error) error
}

// TreeImageRecordV1 is the record union passed to the yield callback of TreeImagePublicationV1.Replay:
// Kind 1 carries a role Mutation pair in Rows[0..1] with Rows[2..3] and Consulted Go-zero; Kind 4 carries
// Consulted with Rows[0..3] Go-zero.
type TreeImageRecordV1 struct {
	Kind      uint8
	Rows      [4]Mutation
	Consulted ConsultedRow
}

// UpdateImageV1 writes no native row; returns have UpdateStagePrewrite, index -1 and, unless stated, CommitTruthOld. First match, where
// errors quoted here have no Cause: "nil Store", "nil UpdateImageV1 callback" for a nil planner, "nil operation account", or "closed
// operation account" for a zero or closed account (InvalidInput/update/EINVAL) before the serving mark; Concurrency/update/-30778 "store
// operation in progress" if another operation holds the Store; state refusals with the Store's retained truth if valid: "invalid Store state"
// or "invalid Store resource shape" (LocalInvariant/update/-30779), the cached terminal, or "Store is closed" (InvalidInput/update/EINVAL)
// for a closed Store with none; StateMismatch/update/-30779 "typed tree operation requires tree store" for a format other than 3; an ORIGINAL
// OLD begin error for update, consuming the Store; then TreeImagePublicationV1 applies. Consuming closes the Store, or blocks it on a busy
// close, and returns its new terminal: the error joined before any close and lock-release errors, or as Cause of the busy close error.
//
// First-install Replay admission (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8 and Section 6.4.1.3, empty active / N=S=0 target) requires
// Tag 1, absent meta key 0x02, and a decoded TreeAuthorityV1 with roles (ActiveGenerationID, LagGenerationID, Replay.TargetGenerationID,
// TargetLagGenerationID, NextGenerationID) = (1, 2, 3, 4, 5), B = U = 0, Replay != nil, ExcludedInvalidBranch == nil, SourceKind
// TreeSourceImageV1, and Progress.Kind TreeProgressPartialV1. Up to RecordLimit yielded records (excess returns Capacity/update/-30417),
// each TreeImageRecordV1 has strictly increasing lead (DBI.Rank, Key) in the TreeSchemaV1DBIs()[0] meta DBI and Kind 1 or 4: Kind 4 has
// Go-zero Rows[0..3] and Consulted.Key in {0x00, 0x01, 0x03}; Kind 1 has Go-zero Rows[2..3] and Consulted, meta-DBI Rows[0] (CURRENT) and
// Rows[1] (LAG) with BeforePresent == false, AfterKind == AfterLiteral, zero RefDBI, RefKey == nil, valid ValidateTreeRow, and equal
// Literal bytes matching (0x10||1, 0x10||2) or (0x10||3, 0x10||4) with 16 zero counter bytes or (0x11||1, 0x11||2) with DecodeRootBindingV1
// holding this Store's DatabaseID, Endpoint.Kind TreeEndpointPreGenesisV1, and Assurance.Kind TreeAssuranceFullHistoryV1. Clean Replay
// exit requires all six records (0x00, 0x01, 0x03, 0x10||1/2, 0x10||3/4, 0x11||1/2) and still returns prewrite "invalid Update Batch" with no native writes.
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
	if err != nil || unwind.kind != 0 {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	return e.publicationDispatchV1(lane, saved, publication)
}

// publicationDispatchV1 gates descriptor checks, saved hold closure refusal, meta key 0x02 read,
// and Tag 1 first-install law dispatch before reservation growth or Replay.
func (e *treePublicEntryV1) publicationDispatchV1(lane bool, saved error, publication TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	authority, ok := publicationDescriptorV1(lane, publication)
	if !ok {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	if saved != nil {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, saved, false)
	}
	_, present, err := treeAuthorityRead(e.old, s.dbis, s.config, s.databaseID, operationUpdate)
	if err != nil {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, err, true)
	}
	if publication.Tag != 1 || present || !treeImageAdmitEnvelopeV1(authority) {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	return e.runFirstInstallV1(publication)
}

// publicationDescriptorV1 checks Tag 1..4, non-nil Replay, positive RecordLimit, lane ceiling,
// and DecodeTreeAuthorityV1 without reading Store or account state.
func publicationDescriptorV1(lane bool, publication TreeImagePublicationV1) (TreeAuthorityV1, bool) {
	if publication.Tag < 1 || publication.Tag > 4 || publication.Replay == nil || publication.RecordLimit == 0 || !lane {
		return TreeAuthorityV1{}, false
	}
	authority, err := DecodeTreeAuthorityV1(publication.Authority)
	if err != nil {
		return TreeAuthorityV1{}, false
	}
	return authority, true
}

// imageFixedBytesV1 returns F = authorityBytes + 4096 + 1184 or capacity failure on uint64 wrap.
func imageFixedBytesV1(authorityBytes uint64) (uint64, error) {
	if authorityBytes > math.MaxUint64-imageFixedOverheadBytesV1 {
		return 0, errOperationReservationCapacity
	}
	return authorityBytes + imageFixedOverheadBytesV1, nil
}

// runFirstInstallV1 grows F, captures an owned Authority slice, runs preflight and W seal,
// and proceeds to section execution.
func (e *treePublicEntryV1) runFirstInstallV1(publication TreeImagePublicationV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	s := e.store
	fixedBytes, err := imageFixedBytesV1(uint64(len(publication.Authority)))
	if err != nil {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	if err := e.hold.grow(fixedBytes); err != nil {
		return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	authorityBytes := bytes.Clone(publication.Authority)
	_, unwind, err := e.runFirstInstallPreflightV1(publication, authorityBytes)
	if err != nil || unwind.kind != 0 {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	return CommitTruthOld, UpdateStagePrewrite, -1, treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
}

// runFirstInstallPreflightV1 runs preflight on ORIGINAL OLD, funding consulted OLD images and
// target literals as high-water W, then finishes with meta key 0x02 and the 16-range window before sealing W.
func (e *treePublicEntryV1) runFirstInstallPreflightV1(publication TreeImagePublicationV1, authorityBytes []byte) (uint64, treeUnwindV1, error) {
	s := e.store
	budget := &treePairReadBudgetV1{ledger: treeAccountLedgerV1{e.hold}}
	newReader := func() *Reader { return s.newUpdateReaderV1(e.old) }
	onAdmit := func(rec TreeImageRecordV1) (bool, error) {
		return e.fundImageRecordP1V1(budget, rec)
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
	w, err := budget.availableV1()
	if err != nil {
		return 0, treeUnwindV1{}, s.abortReadLocked(e.old, err, false)
	}
	return w, treeUnwindV1{}, nil
}

// fundImageRecordP1V1 observes OLD length only for kind 4 and requires 2*len(OLD) or len(literal).
func (e *treePublicEntryV1) fundImageRecordP1V1(budget *treePairReadBudgetV1, rec TreeImageRecordV1) (bool, error) {
	if rec.Kind != 4 {
		return false, budget.requireV1(uint64(len(rec.Rows[0].Literal)))
	}
	length, err := imageOldLenV1(e.old, e.store.dbis, rec.Consulted.Key)
	if err != nil {
		return true, err
	}
	need, err := treePairReadSizeV1(length, 0, true)
	if err != nil {
		return false, err
	}
	return false, budget.requireV1(need)
}

// sealImageBudgetV1 grows W to cover key 0x02 verification and the 16-range emptiness window.
func sealImageBudgetV1(budget *treePairReadBudgetV1, authorityLen uint64) error {
	if err := budget.requireV1(authorityLen); err != nil {
		return err
	}
	return budget.requireV1(imageRangeWindowBytesV1)
}

// runImageReplayPassV1 runs one Replay pass with fresh expiring Reader and sink admission guards.
func runImageReplayPassV1(dbID [32]byte, publication TreeImagePublicationV1, newReader func() *Reader, onAdmit func(TreeImageRecordV1) (bool, error), onGoexit func(error, bool)) (treeUnwindV1, error, bool) {
	reader := newReader()
	sink := &treeImageSinkV1{active: true, stream: treeImageStreamLaw{databaseID: dbID, limit: publication.RecordLimit}, onAdmit: onAdmit}
	returned := false
	defer func() {
		if !returned {
			primary, infra := finishImagePassV1(reader, sink, nil)
			onGoexit(primary, infra)
		}
	}()
	unwind, providerErr := treeCallV1(func() error { return publication.Replay(reader, sink.yield) })
	returned = true
	primary, infra := finishImagePassV1(reader, sink, providerErr)
	if unwind.kind != 0 || primary != nil {
		return unwind, primary, infra
	}
	if err := sink.finish(); err != nil {
		return treeUnwindV1{}, mapTreeImageLawError(err), false
	}
	return treeUnwindV1{}, nil, false
}

// finishImagePassV1 expires Reader and yield sink, composes primary, and reports infrastructure error.
func finishImagePassV1(reader *Reader, sink *treeImageSinkV1, providerErr error) (error, bool) {
	reader.expire().retire()
	failure := readerFailureV1(reader)
	refusal, sinkInfra := sink.expire()
	return treePrimaryV1(providerErr, failure, refusal), failure != nil || sinkInfra
}

// readerFailureV1 reads the Reader's recorded failure under its read lock.
func readerFailureV1(r *Reader) error {
	r.getMu.Lock()
	defer r.getMu.Unlock()
	return r.failure
}

// treeImageSinkV1 owns synchronized record admission and first-refusal latching for one Replay call.
type treeImageSinkV1 struct {
	mu      sync.Mutex
	active  bool
	stream  treeImageStreamLaw
	refusal error
	infra   bool
	onAdmit func(TreeImageRecordV1) (bool, error)
}

// yield validates one synchronous record view, latching and returning the first refusal.
func (s *treeImageSinkV1) yield(rec TreeImageRecordV1) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active {
		return adapterError(operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
	}
	if s.refusal != nil {
		return s.refusal
	}
	if err := s.stream.admitRecord(treeImageRecordToLaw(rec)); err != nil {
		s.refusal = mapTreeImageLawError(err)
		return s.refusal
	}
	if s.onAdmit != nil {
		if infra, err := s.onAdmit(rec); err != nil {
			s.refusal, s.infra = err, infra
			return s.refusal
		}
	}
	return nil
}

// expire deactivates yield calls and returns the latched first refusal and infrastructure flag.
func (s *treeImageSinkV1) expire() (error, bool) {
	s.mu.Lock()
	s.active = false
	refusal, infra := s.refusal, s.infra
	s.mu.Unlock()
	return refusal, infra
}

// finish verifies six-record first-install completeness after a clean Replay return.
func (s *treeImageSinkV1) finish() error {
	s.mu.Lock()
	defer s.mu.Unlock()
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
