//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"errors"
	"sync"
)

const (
	_ uint8 = uint8(AfterLiteral) - treeImageAfterLiteral
	_ uint8 = treeImageAfterLiteral - uint8(AfterLiteral)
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
		lane := account.shared.ceiling == LaneMaxBytes
		return s.treeOriginalOldV1(func(e *treePublicEntryV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
			return e.publicationV1(lane, planner)
		})
	})
}

// publicationV1 runs planner through treeCallbackV1 with a preserve function that keeps no canonical
// tip. When treeCallbackV1 returns an error or a panic unwind, publicationV1 returns that result; after a
// planner Goexit, treeCallbackV1 aborts ORIGINAL OLD and the Goexit continues, so publicationV1 does not
// return. Otherwise publicationDispatchV1 runs descriptor, key 0x02 read, and law dispatch on ORIGINAL OLD.
func (e *treePublicEntryV1) publicationV1(lane bool, planner func(*Reader) (TreeImagePublicationV1, error)) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	publication, unwind, err := treeCallbackV1(e, planner, func(TreeImagePublicationV1) bool { return false })
	if err != nil || unwind.kind != 0 {
		return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
	}
	unwind, err = e.publicationDispatchV1(lane, publication)
	return CommitTruthOld, UpdateStagePrewrite, -1, unwind, err
}

// publicationDispatchV1 gates descriptor checks, reads meta key 0x02 on ORIGINAL OLD, and admits
// Tag 1 with absent key 0x02 and a valid first-install Authority to the read-only Replay pass.
func (e *treePublicEntryV1) publicationDispatchV1(lane bool, publication TreeImagePublicationV1) (treeUnwindV1, error) {
	authority, ok := publicationDescriptorV1(lane, publication)
	if !ok {
		return treeUnwindV1{}, e.store.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	s := e.store
	_, present, err := treeAuthorityRead(e.old, s.dbis, s.config, s.databaseID, operationUpdate)
	if err != nil {
		return treeUnwindV1{}, s.abortReadLocked(e.old, err, true)
	}
	if publication.Tag != 1 || present || !treeImageAdmitEnvelopeV1(authority) {
		return treeUnwindV1{}, s.abortReadLocked(e.old, updateInvalidBatch(), false)
	}
	return e.runFirstInstallPassV1(publication)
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

// runFirstInstallPassV1 runs publication.Replay once over a fresh expiring Reader on ORIGINAL OLD,
// expires the Reader and yield sink on exit or unwind, composes outcomes via treePrimaryV1, and
// aborts ORIGINAL OLD once. Clean passing streams finish and return prewrite "invalid Update Batch".
func (e *treePublicEntryV1) runFirstInstallPassV1(publication TreeImagePublicationV1) (treeUnwindV1, error) {
	reader := e.store.newUpdateReaderV1(e.old)
	sink := &treeImageSinkV1{active: true, stream: treeImageStreamLaw{databaseID: e.store.databaseID, limit: publication.RecordLimit}}
	returned := false
	defer func() {
		if !returned {
			reader.expire().retire()
			failure := readerFailureV1(reader)
			primary := treePrimaryV1(nil, failure, sink.expire())
			_ = e.store.abortReadLocked(e.old, primary, failure != nil)
		}
	}()
	unwind, providerErr := treeCallV1(func() error { return publication.Replay(reader, sink.yield) })
	returned = true
	reader.expire().retire()
	failure := readerFailureV1(reader)
	primary, infrastructure := treePrimaryV1(providerErr, failure, sink.expire()), failure != nil
	if unwind.kind != 0 {
		return unwind, e.store.abortReadLocked(e.old, primary, infrastructure)
	}
	if primary != nil {
		return treeUnwindV1{}, e.store.abortReadLocked(e.old, primary, infrastructure)
	}
	if err := sink.finish(); err != nil {
		return treeUnwindV1{}, e.store.abortReadLocked(e.old, mapTreeImageLawError(err), false)
	}
	return treeUnwindV1{}, e.store.abortReadLocked(e.old, updateInvalidBatch(), false)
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
	return nil
}

// expire deactivates yield calls and returns the latched first refusal, if any.
func (s *treeImageSinkV1) expire() error {
	s.mu.Lock()
	s.active = false
	refusal := s.refusal
	s.mu.Unlock()
	return refusal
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
