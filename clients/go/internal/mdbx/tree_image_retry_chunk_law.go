package mdbx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
)

var errTreeImageNativeKey = errors.New("invalid tree native key length")

const (
	treeImageAfterDelete uint8 = 1

	treeImageModeRetry uint8 = 2
	treeImageModeChunk uint8 = 3
)

// admitImageDescriptorRawV1 validates raw without heap allocation and checks Tag 1 first-install law.
func admitImageDescriptorRawV1(tag uint8, raw []byte) (bool, bool) {
	var control authorityDecodeControl
	control.ordinary.Cursor, control.ordinary.CapturedSelectedSide = &control.cursor, &control.selected
	control.ordinary.CarriedCleanup, control.ordinary.RecordedFailure = &control.cleanup, &control.failure
	control.failure.FailedBlockHash = &control.hash
	var inspection authorityInspection
	next, err := decodeTreeAuthorityV1(raw, &control, &inspection)
	if err != nil {
		return false, false
	}
	return tag == 1 && treeImageAdmitEnvelopeV1(next), true
}

// treeImageAdmitPresentRawPairV1 validates borrowed OLD and NEW Authority bytes without heap allocation
// and derives target mode and generation roles for Tag 1 retry or Tag 2 chunk.
func treeImageAdmitPresentRawPairV1(tag uint8, oldRaw, newRaw []byte) (uint8, uint64, uint64, bool, error) {
	var oldCtrl, newCtrl authorityDecodeControl
	oldCtrl.ordinary.Cursor, oldCtrl.ordinary.CapturedSelectedSide = &oldCtrl.cursor, &oldCtrl.selected
	oldCtrl.ordinary.CarriedCleanup, oldCtrl.ordinary.RecordedFailure = &oldCtrl.cleanup, &oldCtrl.failure
	oldCtrl.failure.FailedBlockHash = &oldCtrl.hash
	var oldInsp, newInsp authorityInspection
	old, err := decodeTreeAuthorityV1(oldRaw, &oldCtrl, &oldInsp)
	if err != nil {
		return 0, 0, 0, false, err
	}
	if tag != 1 && tag != 2 {
		return 0, 0, 0, false, nil
	}
	newCtrl.ordinary.Cursor, newCtrl.ordinary.CapturedSelectedSide = &newCtrl.cursor, &newCtrl.selected
	newCtrl.ordinary.CarriedCleanup, newCtrl.ordinary.RecordedFailure = &newCtrl.cleanup, &newCtrl.failure
	newCtrl.failure.FailedBlockHash = &newCtrl.hash
	if next, newErr := decodeTreeAuthorityV1(newRaw, &newCtrl, &newInsp); newErr == nil {
		return admitPresentDecodedV1(tag, old, oldRaw, next, newRaw)
	}
	return 0, 0, 0, false, nil
}

// admitPresentDecodedV1 checks borrowed carriers and transition rules for Tag 1 retry or Tag 2 chunk.
func admitPresentDecodedV1(tag uint8, old TreeAuthorityV1, oldRaw []byte, next TreeAuthorityV1, newRaw []byte) (uint8, uint64, uint64, bool, error) {
	ro, rn := authorityReader{b: oldRaw, ok: true, tree: true}, authorityReader{b: newRaw, ok: true, tree: true}
	_, _, oldCarrier := decodeTreeEnvelope(&ro)
	_, _, nextCarrier := decodeTreeEnvelope(&rn)
	if tag == 1 {
		g := old.Authority.NextGenerationID
		return treeImageModeRetry, g, g + 1, ro.ok && rn.ok && treeImageAdmitRetryEnvelopeV1(old, oldCarrier, next, nextCarrier), nil
	}
	if !all(ro.ok, rn.ok, treeImageAdmitChunkEnvelopeV1(old, oldCarrier, next, nextCarrier)) {
		return 0, 0, 0, false, nil
	}
	return treeImageModeChunk, old.Authority.Replay.TargetGenerationID, old.TargetLagGenerationID, true, nil
}

// treeImageAdmitRetryEnvelopeV1 checks Tag 1 retry transition from NONE/RECOVERY_REQUIRED with SourceIntent
// to REPLAY/RECOVERY_REQUIRED/IMAGE/PARTIAL allocating target generations G, G+1, and next G+2.
func treeImageAdmitRetryEnvelopeV1(old TreeAuthorityV1, oldCarrier []byte, next TreeAuthorityV1, nextCarrier []byte) bool {
	oa, na := old.Authority, next.Authority
	if !all(oa.Phase == StoragePhaseNoneV1, oa.Lifecycle == StorageLifecycleRecoveryRequiredV1, oldCarrier != nil, oa.PendingTargetProfile != nil, oa.NextGenerationID <= math.MaxUint64-2) {
		return false
	}
	if !all(na.Phase == StoragePhaseReplayV1, na.Lifecycle == StorageLifecycleRecoveryRequiredV1, na.Replay != nil, na.PendingTargetProfile == nil) {
		return false
	}
	g := oa.NextGenerationID
	return all(next.SourceKind == TreeSourceImageV1, next.Progress.Kind == TreeProgressPartialV1, na.Replay.TargetProfile == *oa.PendingTargetProfile, na.Replay.TargetGenerationID == g, next.TargetLagGenerationID == g+1, na.NextGenerationID == g+2, treeImageCommonPreservedV1(old, oldCarrier, next, nextCarrier))
}

// treeImageAdmitChunkEnvelopeV1 checks Tag 2 chunk transition from REPLAY/RECOVERY_REQUIRED/IMAGE/PARTIAL
// preserving all authority fields other than Progress.Payload.
func treeImageAdmitChunkEnvelopeV1(old TreeAuthorityV1, oldCarrier []byte, next TreeAuthorityV1, nextCarrier []byte) bool {
	oa, na := old.Authority, next.Authority
	if !all(oa.Phase == StoragePhaseReplayV1, oa.Lifecycle == StorageLifecycleRecoveryRequiredV1, oa.Replay != nil, old.SourceKind == TreeSourceImageV1, old.Progress.Kind == TreeProgressPartialV1) {
		return false
	}
	if !all(na.Phase == StoragePhaseReplayV1, na.Lifecycle == StorageLifecycleRecoveryRequiredV1, na.Replay != nil, next.SourceKind == TreeSourceImageV1, next.Progress.Kind == TreeProgressPartialV1) {
		return false
	}
	return all(*na.Replay == *oa.Replay, next.TargetLagGenerationID == old.TargetLagGenerationID, na.NextGenerationID == oa.NextGenerationID, treeImageCommonPreservedV1(old, oldCarrier, next, nextCarrier))
}

// treeImageCommonPreservedV1 verifies active roles, profile, B/U, exclusion, and SourceIntent equality.
func treeImageCommonPreservedV1(old TreeAuthorityV1, oldCarrier []byte, next TreeAuthorityV1, nextCarrier []byte) bool {
	oa, na := old.Authority, next.Authority
	return all(oa.ActiveGenerationID == na.ActiveGenerationID, old.LagGenerationID == next.LagGenerationID, oa.ActiveProfile == na.ActiveProfile, oa.B == na.B, oa.U == na.U, treeImageExclusionSameV1(oa.ExcludedInvalidBranch, na.ExcludedInvalidBranch), treeImageIntentSameV1(oldCarrier, nextCarrier))
}

// treeImageExclusionSameV1 reports whether two optional ExcludedInvalidBranch values are equal.
func treeImageExclusionSameV1(a, b *InvalidBranchV1) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.FirstInvalidHeight == b.FirstInvalidHeight && a.FirstInvalidBlockHash == b.FirstInvalidBlockHash && bytes.Equal(a.ExactConsensusError, b.ExactConsensusError)
}

// treeImageIntentSameV1 reports whether borrowed OLD and NEW SourceIntent carriers are equal.
func treeImageIntentSameV1(oldCarrier, nextCarrier []byte) bool {
	if oldCarrier == nil {
		return nextCarrier == nil
	}
	return nextCarrier != nil && bytes.Equal(oldCarrier, nextCarrier)
}

// treeImageRetryChunkStreamLaw validates Tag 1 retry or Tag 2 chunk streams without retaining slices.
type treeImageRetryChunkStreamLaw struct {
	mode, prevRank        uint8
	targetCur, targetLag  uint64
	limit, count          uint64
	seenCounter, havePrev bool
	prevLen               int
	prevKey               [46]byte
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

// validMatchingPairLiterals bounds literal widths via ValidateTreeRow before comparing bytes.
func validMatchingPairLiterals(r0, r1 treeImageRowLaw) bool {
	if len(r0.literal) != len(r1.literal) {
		return false
	}
	if ValidateTreeRow(r0.dbi, r0.key, r0.literal) != nil || ValidateTreeRow(r1.dbi, r1.key, r1.literal) != nil {
		return false
	}
	return bytes.Equal(r0.literal, r1.literal)
}

// classifyCounterPair validates the single target counter pair on meta rank 0.
func (s *treeImageRetryChunkStreamLaw) classifyCounterPair(r0, r1 treeImageRowLaw) (uint8, []byte, error) {
	wantBefore := s.mode == treeImageModeChunk
	if !all(!s.seenCounter, r0.beforePresent == wantBefore, r1.beforePresent == wantBefore, r0.afterKind == treeImageAfterLiteral, r1.afterKind == treeImageAfterLiteral, len(r0.key) == 9, len(r1.key) == 9, len(r0.literal) == 16, len(r1.literal) == 16) {
		return 0, nil, errTreeImageInvalid
	}
	var wantCur, wantLag [9]byte
	wantCur[0], wantLag[0] = 0x10, 0x10
	binary.BigEndian.PutUint64(wantCur[1:], s.targetCur)
	binary.BigEndian.PutUint64(wantLag[1:], s.targetLag)
	if !bytes.Equal(r0.key, wantCur[:]) || !bytes.Equal(r1.key, wantLag[:]) || !validMatchingPairLiterals(r0, r1) {
		return 0, nil, errTreeImageInvalid
	}
	var zero16 [16]byte
	if s.mode == treeImageModeRetry && !bytes.Equal(r0.literal, zero16[:]) {
		return 0, nil, errTreeImageInvalid
	}
	s.seenCounter = true
	return 0, r0.key, nil
}

// classifyUTXOPair validates a Tag 2 chunk UTXO insert pair on rank 1, bounding key and value widths before byte comparison.
func (s *treeImageRetryChunkStreamLaw) classifyUTXOPair(r0, r1 treeImageRowLaw) (uint8, []byte, error) {
	if !all(s.mode == treeImageModeChunk, !r0.beforePresent, !r1.beforePresent, r0.afterKind == treeImageAfterLiteral, r1.afterKind == treeImageAfterLiteral) {
		return 0, nil, errTreeImageInvalid
	}
	if !s.pairKeysMatchTarget(44, r0.key, r1.key) || !validMatchingPairLiterals(r0, r1) {
		return 0, nil, errTreeImageInvalid
	}
	return 1, r0.key, nil
}

// classifyNodePair validates a Tag 2 chunk node insert, replace, or delete pair on rank 8.
func (s *treeImageRetryChunkStreamLaw) classifyNodePair(r0, r1 treeImageRowLaw) (uint8, []byte, error) {
	if !all(s.mode == treeImageModeChunk, r0.beforePresent == r1.beforePresent, r0.afterKind == r1.afterKind) || !s.pairKeysMatchTarget(46, r0.key, r1.key) {
		return 0, nil, errTreeImageInvalid
	}
	switch r0.afterKind {
	case treeImageAfterLiteral:
		if !validMatchingPairLiterals(r0, r1) {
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

// pairKeysMatchTarget enforces exact rank key width, 8-byte targetCur/targetLag prefixes, and identical suffixes.
func (s *treeImageRetryChunkStreamLaw) pairKeysMatchTarget(wantLen int, curKey, lagKey []byte) bool {
	if len(curKey) != wantLen || len(lagKey) != wantLen {
		return false
	}
	if binary.BigEndian.Uint64(curKey[:8]) != s.targetCur || binary.BigEndian.Uint64(lagKey[:8]) != s.targetLag {
		return false
	}
	return bytes.Equal(curKey[8:], lagKey[8:])
}

// treeImageMergeOpsV1 provides bounded next-key and equality callbacks for range cursor merges.
type treeImageMergeOpsV1 struct {
	oldNextKey func(rank uint8, prefix, seek []byte) ([]byte, bool, error)
	nextKey    func(rank uint8, prefix, seek []byte) ([]byte, bool, error)
	oldEqual   func(dbi DBI, key []byte) (bool, error)
}

// treeImageRangeCursorV1 tracks bounded cursor progress over one (rank, generation) prefix.
type treeImageRangeCursorV1 struct {
	rank   uint8
	prefix [8]byte
	seek   [47]byte
	slen   int
}

// setAfter advances the cursor strictly past key.
func (c *treeImageRangeCursorV1) setAfter(key []byte) {
	n := copy(c.seek[:46], key)
	c.seek[n], c.slen = 0, n+1
}

type treeImageMergeCursorStateV1 struct {
	cur treeImageRangeCursorV1
	buf [46]byte
	ok  bool
	n   int
}

// step advances one merge side past its current key into buf.
func (s *treeImageMergeCursorStateV1) step(limitKey []byte, next func(uint8, []byte, []byte) ([]byte, bool, error)) (err error) {
	if s.ok {
		s.cur.setAfter(s.buf[:s.n])
	}
	s.ok, s.n, err = stepMergeCursorV1(&s.cur, limitKey, next, &s.buf)
	return err
}

// treeImageRangeMergeV1 coordinates bounded lockstep cursor merges on ranks 1 and 8 for targetCur and targetLag.
type treeImageRangeMergeV1 struct {
	cursors      [2][2]treeImageRangeCursorV1
	oldSt, newSt treeImageMergeCursorStateV1
}

// newImageRangeMergeV1 initializes cursors for ranks 1 and 8 across targetCur and targetLag.
func newImageRangeMergeV1(targetCur, targetLag uint64) treeImageRangeMergeV1 {
	var m treeImageRangeMergeV1
	ranks, gens := [2]uint8{1, 8}, [2]uint64{targetCur, targetLag}
	for r := range 2 {
		for g := range 2 {
			c := &m.cursors[r][g]
			c.rank = ranks[r]
			binary.BigEndian.PutUint64(c.prefix[:], gens[g])
			c.slen = copy(c.seek[:], c.prefix[:])
		}
	}
	return m
}

// advanceRecordV1 verifies untouched keys strictly before (curKey, lagKey) on ranks 1 and 8 in O(1) RAM.
func (m *treeImageRangeMergeV1) advanceRecordV1(rank uint8, curKey, lagKey []byte, ops treeImageMergeOpsV1) (bool, error) {
	if rank == 0 {
		return true, nil
	}
	idx := 0
	if rank == 8 {
		idx = 1
	}
	keys := [2][]byte{curKey, lagKey}
	allOK := true
	for side := range 2 {
		c := &m.cursors[idx][side]
		ok, err := m.drainCursorV1(c, keys[side], ops)
		if err != nil {
			return false, err
		}
		allOK = allOK && ok
		c.setAfter(keys[side])
	}
	return allOK, nil
}

// finishV1 drains all remaining untouched keys on ranks 1 and 8 after Replay exits.
func (m *treeImageRangeMergeV1) finishV1(ops treeImageMergeOpsV1) (bool, error) {
	allOK := true
	for r := range 2 {
		for side := range 2 {
			ok, err := m.drainCursorV1(&m.cursors[r][side], nil, ops)
			if err != nil {
				return false, err
			}
			allOK = allOK && ok
		}
	}
	return allOK, nil
}

// drainCursorV1 walks ORIGINAL OLD and candidate keys strictly before limitKey without short-circuiting mismatches.
func (m *treeImageRangeMergeV1) drainCursorV1(c *treeImageRangeCursorV1, limitKey []byte, ops treeImageMergeOpsV1) (bool, error) {
	dbi := TreeSchemaV1DBIs()[c.rank]
	m.oldSt.cur, m.oldSt.ok, m.oldSt.n = *c, false, 0
	m.newSt.cur, m.newSt.ok, m.newSt.n = *c, false, 0
	if err := m.stepMergeSidesV1(0, limitKey, ops); err != nil {
		return false, err
	}
	allOK := true
	for m.oldSt.ok || m.newSt.ok {
		ok, err := m.drainMergeStepV1(dbi, limitKey, ops)
		if err != nil {
			return false, err
		}
		allOK = allOK && ok
	}
	return allOK, nil
}

// drainMergeStepV1 compares the current merge pair and advances the side(s) at the lesser key.
func (m *treeImageRangeMergeV1) drainMergeStepV1(dbi DBI, limitKey []byte, ops treeImageMergeOpsV1) (bool, error) {
	cmp := compareMergeKeysV1(m.oldSt.ok, m.oldSt.buf[:m.oldSt.n], m.newSt.ok, m.newSt.buf[:m.newSt.n])
	stepOK := false
	if cmp == 0 {
		eq, err := ops.oldEqual(dbi, m.oldSt.buf[:m.oldSt.n])
		if err != nil {
			return false, err
		}
		stepOK = eq
	}
	if err := m.stepMergeSidesV1(cmp, limitKey, ops); err != nil {
		return false, err
	}
	return stepOK, nil
}

// stepMergeSidesV1 advances OLD when cmp <= 0 and candidate when cmp >= 0.
func (m *treeImageRangeMergeV1) stepMergeSidesV1(cmp int, limitKey []byte, ops treeImageMergeOpsV1) error {
	if cmp <= 0 {
		if err := m.oldSt.step(limitKey, ops.oldNextKey); err != nil {
			return err
		}
	}
	if cmp >= 0 {
		return m.newSt.step(limitKey, ops.nextKey)
	}
	return nil
}

// stepMergeCursorV1 fetches the next key strictly before limitKey into buf without retaining borrowed slices.
func stepMergeCursorV1(c *treeImageRangeCursorV1, limitKey []byte, next func(uint8, []byte, []byte) ([]byte, bool, error), buf *[46]byte) (bool, int, error) {
	k, ok, err := next(c.rank, c.prefix[:], c.seek[:c.slen])
	if err != nil || !ok {
		return false, 0, err
	}
	if !all(bytes.Compare(k, c.seek[:c.slen]) >= 0, bytes.HasPrefix(k, c.prefix[:]), len(k) <= len(buf)) {
		return false, 0, errTreeImageNativeKey
	}
	if limitKey != nil && bytes.Compare(k, limitKey) >= 0 {
		return false, 0, nil
	}
	return true, copy(buf[:], k), nil
}

// compareMergeKeysV1 orders two optional cursor keys with exhausted streams sorting last.
func compareMergeKeysV1(okOld bool, kOld []byte, okCur bool, kCur []byte) int {
	if !okOld {
		return 1
	}
	if !okCur {
		return -1
	}
	return bytes.Compare(kOld, kCur)
}
