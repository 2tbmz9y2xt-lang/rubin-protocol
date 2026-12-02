package mdbx

import (
	"bytes"
	"encoding/binary"
	"math"
)

const (
	treeImageAfterDelete uint8 = 1

	treeImageModeRetry uint8 = 2
	treeImageModeChunk uint8 = 3
)

// treeImageAdmitPresentInspectV1 validates a pre-decoded authority and borrowed intent carrier
// against old for Tag 1 retry or Tag 2 chunk (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8 and Section 6.4.1.4).
func treeImageAdmitPresentInspectV1(tag uint8, old, next TreeAuthorityV1, nextCarrier []byte) bool {
	switch tag {
	case 1:
		return treeImageAdmitRetryEnvelopeV1(old, next, nextCarrier)
	case 2:
		return treeImageAdmitChunkEnvelopeV1(old, next, nextCarrier)
	default:
		return false
	}
}

// treeImageAdmitPresentRawV1 validates raw without heap allocation against old for Tag 1 retry or Tag 2 chunk
// (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8 and Section 6.4.1.4).
func treeImageAdmitPresentRawV1(tag uint8, old TreeAuthorityV1, raw []byte) bool {
	if tag != 1 && tag != 2 {
		return false
	}
	var control authorityDecodeControl
	control.ordinary.Cursor = &control.cursor
	control.ordinary.CapturedSelectedSide = &control.selected
	control.ordinary.CarriedCleanup = &control.cleanup
	control.ordinary.RecordedFailure = &control.failure
	control.failure.FailedBlockHash = &control.hash
	var inspection authorityInspection
	next, err := decodeTreeAuthorityV1(raw, &control, &inspection)
	if err != nil {
		return false
	}
	r := authorityReader{b: raw, ok: true, tree: true}
	_, _, carrier := decodeTreeEnvelope(&r)
	if !r.ok {
		return false
	}
	return treeImageAdmitPresentInspectV1(tag, old, next, carrier)
}

// treeImageAdmitRetryEnvelopeV1 checks Tag 1 retry transition from NONE/RECOVERY_REQUIRED with SourceIntent
// to REPLAY/RECOVERY_REQUIRED/IMAGE/PARTIAL allocating target generations G, G+1, and next G+2.
func treeImageAdmitRetryEnvelopeV1(old, next TreeAuthorityV1, nextCarrier []byte) bool {
	oa, na := old.Authority, next.Authority
	if !all(oa.Phase == StoragePhaseNoneV1, oa.Lifecycle == StorageLifecycleRecoveryRequiredV1, old.SourceIntent != nil, oa.PendingTargetProfile != nil, oa.NextGenerationID <= math.MaxUint64-2) {
		return false
	}
	if !all(na.Phase == StoragePhaseReplayV1, na.Lifecycle == StorageLifecycleRecoveryRequiredV1, na.Replay != nil, na.PendingTargetProfile == nil) {
		return false
	}
	g := oa.NextGenerationID
	return all(
		next.SourceKind == TreeSourceImageV1,
		next.Progress.Kind == TreeProgressPartialV1,
		na.Replay.TargetProfile == *oa.PendingTargetProfile,
		na.Replay.TargetGenerationID == g,
		next.TargetLagGenerationID == g+1,
		na.NextGenerationID == g+2,
		treeImageCommonPreservedV1(old, next, nextCarrier),
	)
}

// treeImageAdmitChunkEnvelopeV1 checks Tag 2 chunk transition from REPLAY/RECOVERY_REQUIRED/IMAGE/PARTIAL
// preserving all authority fields other than Progress.Payload.
func treeImageAdmitChunkEnvelopeV1(old, next TreeAuthorityV1, nextCarrier []byte) bool {
	oa, na := old.Authority, next.Authority
	if !all(oa.Phase == StoragePhaseReplayV1, oa.Lifecycle == StorageLifecycleRecoveryRequiredV1, oa.Replay != nil, old.SourceKind == TreeSourceImageV1, old.Progress.Kind == TreeProgressPartialV1) {
		return false
	}
	if !all(na.Phase == StoragePhaseReplayV1, na.Lifecycle == StorageLifecycleRecoveryRequiredV1, na.Replay != nil, next.SourceKind == TreeSourceImageV1, next.Progress.Kind == TreeProgressPartialV1) {
		return false
	}
	return all(
		*na.Replay == *oa.Replay,
		next.TargetLagGenerationID == old.TargetLagGenerationID,
		na.NextGenerationID == oa.NextGenerationID,
		treeImageCommonPreservedV1(old, next, nextCarrier),
	)
}

// treeImageCommonPreservedV1 verifies active roles, profile, B/U, exclusion, and SourceIntent equality.
func treeImageCommonPreservedV1(old, next TreeAuthorityV1, nextCarrier []byte) bool {
	oa, na := old.Authority, next.Authority
	if oa.ActiveGenerationID != na.ActiveGenerationID || old.LagGenerationID != next.LagGenerationID {
		return false
	}
	if oa.ActiveProfile != na.ActiveProfile || oa.B != na.B || oa.U != na.U {
		return false
	}
	if !treeImageExclusionSameV1(oa.ExcludedInvalidBranch, na.ExcludedInvalidBranch) {
		return false
	}
	return treeImageIntentSameV1(old.SourceIntent, nextCarrier)
}

// treeImageExclusionSameV1 reports whether two optional ExcludedInvalidBranch values are equal.
func treeImageExclusionSameV1(a, b *InvalidBranchV1) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.FirstInvalidHeight == b.FirstInvalidHeight &&
		a.FirstInvalidBlockHash == b.FirstInvalidBlockHash &&
		bytes.Equal(a.ExactConsensusError, b.ExactConsensusError)
}

// treeImageIntentSameV1 reports whether old SourceIntent matches the borrowed next carrier payload.
func treeImageIntentSameV1(old *TreeSourceIntentV1, nextCarrier []byte) bool {
	if old == nil {
		return nextCarrier == nil
	}
	return nextCarrier != nil && bytes.Equal(old.Payload, nextCarrier)
}

// treeImageRetryChunkStreamLaw validates Tag 1 retry or Tag 2 chunk streams without retaining slices.
type treeImageRetryChunkStreamLaw struct {
	mode         uint8
	targetCur    uint64
	targetLag    uint64
	limit, count uint64
	seenCounter  bool
	havePrev     bool
	prevRank     uint8
	prevLen      int
	prevKey      [46]byte
}

// admitRecord enforces RecordLimit, closed Kind 1 union, row rules, and strict lead order.
func (s *treeImageRetryChunkStreamLaw) admitRecord(rec treeImageRecordLaw) error {
	if s.count >= s.limit {
		return errTreeImageBound
	}
	rank, key, err := s.classifyRecord(rec)
	if err != nil {
		return err
	}
	if s.havePrev && !treeImageLeadOrdered(s.prevRank, s.prevKey[:s.prevLen], rank, key) {
		return errTreeImageInvalid
	}
	s.havePrev, s.prevRank, s.prevLen = true, rank, copy(s.prevKey[:], key)
	s.count++
	return nil
}

// finish verifies mandatory target counter presence and Tag 1 retry single-record completeness.
func (s *treeImageRetryChunkStreamLaw) finish() error {
	if !s.seenCounter {
		return errTreeImageInvalid
	}
	if s.mode == treeImageModeRetry && s.count != 1 {
		return errTreeImageInvalid
	}
	return nil
}

// classifyRecord admits only Kind 1 pairs with zero Rows[2..3] and Consulted.
func (s *treeImageRetryChunkStreamLaw) classifyRecord(rec treeImageRecordLaw) (uint8, []byte, error) {
	r0, r1 := rec.rows[0], rec.rows[1]
	if !all(rec.kind == 1, treeImageRowZero(rec.rows[2]), treeImageRowZero(rec.rows[3]), treeImageConsultedZero(rec.consulted), r0.dbi == r1.dbi, r0.refDBI == (DBI{}), r0.refKey == nil, r1.refDBI == (DBI{}), r1.refKey == nil) {
		return 0, nil, errTreeImageInvalid
	}
	dbis := TreeSchemaV1DBIs()
	switch r0.dbi {
	case dbis[0]:
		return s.classifyCounterPair(r0, r1)
	case dbis[1]:
		return s.classifyUTXOPair(r0, r1)
	case dbis[8]:
		return s.classifyNodePair(r0, r1)
	default:
		return 0, nil, errTreeImageInvalid
	}
}

// classifyCounterPair validates the single target counter pair on meta rank 0.
func (s *treeImageRetryChunkStreamLaw) classifyCounterPair(r0, r1 treeImageRowLaw) (uint8, []byte, error) {
	wantBefore := s.mode == treeImageModeChunk
	var wantCur, wantLag [9]byte
	wantCur[0], wantLag[0] = 0x10, 0x10
	binary.BigEndian.PutUint64(wantCur[1:], s.targetCur)
	binary.BigEndian.PutUint64(wantLag[1:], s.targetLag)
	if !all(!s.seenCounter, r0.beforePresent == wantBefore, r1.beforePresent == wantBefore, r0.afterKind == treeImageAfterLiteral, r1.afterKind == treeImageAfterLiteral, bytes.Equal(r0.key, wantCur[:]), bytes.Equal(r1.key, wantLag[:]), bytes.Equal(r0.literal, r1.literal), ValidateTreeRow(r0.dbi, r0.key, r0.literal) == nil, ValidateTreeRow(r1.dbi, r1.key, r1.literal) == nil) {
		return 0, nil, errTreeImageInvalid
	}
	var zero16 [16]byte
	if s.mode == treeImageModeRetry && !bytes.Equal(r0.literal, zero16[:]) {
		return 0, nil, errTreeImageInvalid
	}
	s.seenCounter = true
	return 0, r0.key, nil
}

// classifyUTXOPair validates a Tag 2 chunk UTXO insert pair on rank 1.
func (s *treeImageRetryChunkStreamLaw) classifyUTXOPair(r0, r1 treeImageRowLaw) (uint8, []byte, error) {
	if !all(s.mode == treeImageModeChunk, !r0.beforePresent, !r1.beforePresent, r0.afterKind == treeImageAfterLiteral, r1.afterKind == treeImageAfterLiteral, s.pairKeysMatchTarget(r0.key, r1.key), bytes.Equal(r0.literal, r1.literal), ValidateTreeRow(r0.dbi, r0.key, r0.literal) == nil, ValidateTreeRow(r1.dbi, r1.key, r1.literal) == nil) {
		return 0, nil, errTreeImageInvalid
	}
	return 1, r0.key, nil
}

// classifyNodePair validates a Tag 2 chunk node insert, replace, or delete pair on rank 8.
func (s *treeImageRetryChunkStreamLaw) classifyNodePair(r0, r1 treeImageRowLaw) (uint8, []byte, error) {
	if !all(s.mode == treeImageModeChunk, r0.beforePresent == r1.beforePresent, r0.afterKind == r1.afterKind, s.pairKeysMatchTarget(r0.key, r1.key)) {
		return 0, nil, errTreeImageInvalid
	}
	switch r0.afterKind {
	case treeImageAfterLiteral:
		if !all(bytes.Equal(r0.literal, r1.literal), ValidateTreeRow(r0.dbi, r0.key, r0.literal) == nil, ValidateTreeRow(r1.dbi, r1.key, r1.literal) == nil) {
			return 0, nil, errTreeImageInvalid
		}
		return 8, r0.key, nil
	case treeImageAfterDelete:
		if !all(r0.beforePresent, r0.literal == nil, r1.literal == nil, treeValidKey(8, r0.key), treeValidKey(8, r1.key)) {
			return 0, nil, errTreeImageInvalid
		}
		return 8, r0.key, nil
	default:
		return 0, nil, errTreeImageInvalid
	}
}

// pairKeysMatchTarget checks 8-byte targetCur/targetLag prefixes and identical key suffixes.
func (s *treeImageRetryChunkStreamLaw) pairKeysMatchTarget(curKey, lagKey []byte) bool {
	if len(curKey) < 8 || len(lagKey) != len(curKey) {
		return false
	}
	if binary.BigEndian.Uint64(curKey[:8]) != s.targetCur || binary.BigEndian.Uint64(lagKey[:8]) != s.targetLag {
		return false
	}
	return bytes.Equal(curKey[8:], lagKey[8:])
}
