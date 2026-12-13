package mdbx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/imageorigin"
)

var errTreeImageNativeKey = errors.New("invalid tree native key length")

const treeImageAfterDelete, treeImageModeRetry, treeImageModeChunk uint8 = 1, 2, 3

// admitImageDescriptorRawV1 validates raw without heap allocation and checks Tag 1 first-install law.
func admitImageDescriptorRawV1(tag uint8, raw []byte) ([32]byte, bool) {
	_, destination, ok := inspectImageAuthorityV1(tag, raw)
	return destination, ok
}

func inspectImageAuthorityV1(tag uint8, raw []byte) (treeImageOriginV1, [32]byte, bool) {
	var control authorityDecodeControl
	var inspection authorityInspection
	control.ordinary.Cursor, control.ordinary.CapturedSelectedSide, control.ordinary.CarriedCleanup, control.ordinary.RecordedFailure, control.failure.FailedBlockHash = &control.cursor, &control.selected, &control.cleanup, &control.failure, &control.hash
	next, err := decodeTreeAuthorityV1(raw, &control, &inspection)
	if err != nil || tag != 1 || !treeImageAdmitEnvelopeV1(next) {
		return treeImageOriginV1{}, [32]byte{}, err == nil
	}
	target := next.Authority.Replay.Target
	// Borrow the carrier via the same envelope reader as the validation above.
	r := authorityReader{b: raw, ok: true, tree: true}
	_, _, carrier := decodeTreeEnvelope(&r)
	profile := next.Authority.Replay.TargetProfile
	destination := imageorigin.InitialDestination(carrier, next.Progress.Payload, byte(profile), profile == StorageProfileArchiveV1, imageorigin.Target(target))
	return treeImageOriginV1{target.ChainID, target.GenesisHash}, destination, true
}

// treeImageAdmitPresentRawPairV1 validates borrowed OLD/NEW Authority bytes without heap allocation and derives target mode/roles.
func treeImageAdmitPresentRawPairV1(tag uint8, oldRaw, newRaw []byte) (uint8, uint64, uint64, bool, error) {
	mode, roles, ok, err := treeImageInspectPresentPairV1(tag, oldRaw, newRaw)
	return mode, roles.target[0], roles.target[1], ok, err
}

// Keep only the admitted identities and typed replay origin after decoding.
func treeImageInspectPresentPairV1(tag uint8, oldRaw, newRaw []byte) (uint8, treeRetryRolesV1, bool, error) {
	var oldCtrl, newCtrl authorityDecodeControl
	var oldInsp, newInsp authorityInspection
	oldCtrl.ordinary.Cursor, oldCtrl.ordinary.CapturedSelectedSide, oldCtrl.ordinary.CarriedCleanup, oldCtrl.ordinary.RecordedFailure, oldCtrl.failure.FailedBlockHash = &oldCtrl.cursor, &oldCtrl.selected, &oldCtrl.cleanup, &oldCtrl.failure, &oldCtrl.hash
	old, err := decodeTreeAuthorityV1(oldRaw, &oldCtrl, &oldInsp)
	if err != nil || (tag != 1 && tag != 2) {
		return 0, treeRetryRolesV1{}, false, err
	}
	newCtrl.ordinary.Cursor, newCtrl.ordinary.CapturedSelectedSide, newCtrl.ordinary.CarriedCleanup, newCtrl.ordinary.RecordedFailure, newCtrl.failure.FailedBlockHash = &newCtrl.cursor, &newCtrl.selected, &newCtrl.cleanup, &newCtrl.failure, &newCtrl.hash
	if next, newErr := decodeTreeAuthorityV1(newRaw, &newCtrl, &newInsp); newErr == nil {
		mode, g, lag, ok, err := admitPresentDecodedV1(tag, old, oldRaw, next, newRaw)
		roles := treeRetryRolesV1{target: [2]uint64{g, lag}}
		if ok && mode == treeImageModeRetry {
			roles.active = [2]uint64{old.Authority.ActiveGenerationID, old.LagGenerationID}
			roles.chain, roles.genesis = next.Authority.Replay.Target.ChainID, next.Authority.Replay.Target.GenesisHash
		}
		return mode, roles, ok, err
	}
	return 0, treeRetryRolesV1{}, false, nil
}

func admitPresentDecodedV1(tag uint8, old TreeAuthorityV1, oldRaw []byte, next TreeAuthorityV1, newRaw []byte) (uint8, uint64, uint64, bool, error) {
	ro, rn := authorityReader{b: oldRaw, ok: true, tree: true}, authorityReader{b: newRaw, ok: true, tree: true}
	_, _, oldCarrier := decodeTreeEnvelope(&ro)
	_, _, nextCarrier := decodeTreeEnvelope(&rn)
	if tag == 1 {
		g := old.Authority.NextGenerationID
		if !ro.ok || !rn.ok || !treeImageAdmitRetryEnvelopeV1(old, oldCarrier, next, nextCarrier) {
			return treeImageModeRetry, 0, 0, false, nil
		}
		return treeImageModeRetry, g, g + 1, true, nil
	}
	if !all(ro.ok, rn.ok, treeImageAdmitChunkEnvelopeV1(old, oldCarrier, next, nextCarrier)) {
		return 0, 0, 0, false, nil
	}
	return treeImageModeChunk, old.Authority.Replay.TargetGenerationID, old.TargetLagGenerationID, true, nil
}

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

func treeImageCommonPreservedV1(old TreeAuthorityV1, oldCarrier []byte, next TreeAuthorityV1, nextCarrier []byte) bool {
	oa, na := old.Authority, next.Authority
	return all(oa.ActiveGenerationID == na.ActiveGenerationID, old.LagGenerationID == next.LagGenerationID, oa.ActiveProfile == na.ActiveProfile, oa.B == na.B, oa.U == na.U, treeImageExclusionSameV1(oa.ExcludedInvalidBranch, na.ExcludedInvalidBranch), treeImageIntentSameV1(oldCarrier, nextCarrier))
}

func treeImageExclusionSameV1(a, b *InvalidBranchV1) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.FirstInvalidHeight == b.FirstInvalidHeight && a.FirstInvalidBlockHash == b.FirstInvalidBlockHash && bytes.Equal(a.ExactConsensusError, b.ExactConsensusError)
}

func treeImageIntentSameV1(oldCarrier, nextCarrier []byte) bool {
	return (oldCarrier == nil) == (nextCarrier == nil) && bytes.Equal(oldCarrier, nextCarrier)
}

// treeImageRetryChunkStreamLaw validates Tag 1 retry or Tag 2 chunk streams without retaining slices.
type treeImageRetryChunkStreamLaw struct {
	mode, prevRank                     uint8
	targetCur, targetLag, limit, count uint64
	seenCounter, havePrev              bool
	prevLen                            int
	prevKey                            [46]byte
}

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

func (s *treeImageRetryChunkStreamLaw) finish() error {
	if !s.seenCounter || (s.mode == treeImageModeRetry && s.count != 1) {
		return errTreeImageInvalid
	}
	return nil
}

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
	}
	return 0, nil, errTreeImageInvalid
}

// validMatchingPairLiterals bounds literal widths via ValidateTreeRow before comparing bytes.
func validMatchingPairLiterals(r0, r1 treeImageRowLaw) bool {
	return len(r0.literal) == len(r1.literal) && ValidateTreeRow(r0.dbi, r0.key, r0.literal) == nil && ValidateTreeRow(r1.dbi, r1.key, r1.literal) == nil && bytes.Equal(r0.literal, r1.literal)
}

func (s *treeImageRetryChunkStreamLaw) classifyCounterPair(r0, r1 treeImageRowLaw) (uint8, []byte, error) {
	wantBefore := s.mode == treeImageModeChunk
	if !all(!s.seenCounter, r0.beforePresent == wantBefore, r1.beforePresent == wantBefore, r0.afterKind == treeImageAfterLiteral, r1.afterKind == treeImageAfterLiteral, len(r0.key) == 9, len(r1.key) == 9, len(r0.literal) == 16, len(r1.literal) == 16) {
		return 0, nil, errTreeImageInvalid
	}
	wantCur, wantLag, zero16 := [9]byte{0x10}, [9]byte{0x10}, [16]byte{}
	binary.BigEndian.PutUint64(wantCur[1:], s.targetCur)
	binary.BigEndian.PutUint64(wantLag[1:], s.targetLag)
	if !bytes.Equal(r0.key, wantCur[:]) || !bytes.Equal(r1.key, wantLag[:]) || !validMatchingPairLiterals(r0, r1) || (s.mode == treeImageModeRetry && !bytes.Equal(r0.literal, zero16[:])) {
		return 0, nil, errTreeImageInvalid
	}
	s.seenCounter = true
	return 0, r0.key, nil
}

func (s *treeImageRetryChunkStreamLaw) classifyUTXOPair(r0, r1 treeImageRowLaw) (uint8, []byte, error) {
	if !all(s.mode == treeImageModeChunk, !r0.beforePresent, !r1.beforePresent, r0.afterKind == treeImageAfterLiteral, r1.afterKind == treeImageAfterLiteral) || !s.pairKeysMatchTarget(44, r0.key, r1.key) || !validMatchingPairLiterals(r0, r1) {
		return 0, nil, errTreeImageInvalid
	}
	return 1, r0.key, nil
}

func (s *treeImageRetryChunkStreamLaw) classifyNodePair(r0, r1 treeImageRowLaw) (uint8, []byte, error) {
	if !all(s.mode == treeImageModeChunk, r0.beforePresent == r1.beforePresent, r0.afterKind == r1.afterKind) || !s.pairKeysMatchTarget(46, r0.key, r1.key) {
		return 0, nil, errTreeImageInvalid
	}
	if r0.afterKind == treeImageAfterLiteral && validMatchingPairLiterals(r0, r1) {
		return 8, r0.key, nil
	}
	if r0.afterKind == treeImageAfterDelete && all(r0.beforePresent, r0.literal == nil, r1.literal == nil, treeValidKey(8, r0.key), treeValidKey(8, r1.key)) {
		return 8, r0.key, nil
	}
	return 0, nil, errTreeImageInvalid
}

func (s *treeImageRetryChunkStreamLaw) pairKeysMatchTarget(wantLen int, curKey, lagKey []byte) bool {
	return len(curKey) == wantLen && len(lagKey) == wantLen && binary.BigEndian.Uint64(curKey[:8]) == s.targetCur && binary.BigEndian.Uint64(lagKey[:8]) == s.targetLag && bytes.Equal(curKey[8:], lagKey[8:])
}

// treeImageMergeNextV1 returns a key borrowed until its transaction is updated or ends.
type treeImageMergeNextV1 func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error)

type treeImageMergeOpsV1 struct {
	oldNextKey, nextKey treeImageMergeNextV1
	oldEqual            func(dbi DBI, key []byte, limit uint64) (bool, error)
	limit               uint64
}

// treeImageRangeCursorV1 keeps the fixed lower bound between drains of one prefix.
type treeImageRangeCursorV1 struct {
	rank   uint8
	slen   int
	prefix [8]byte
	seek   [47]byte
}

type treeImageRangeMergeV1 struct {
	cursors [2][2]treeImageRangeCursorV1
	seek    [47]byte
	maxKey  uint64
}

func newImageRangeMergeV1(targetCur, targetLag, maxKey uint64) treeImageRangeMergeV1 {
	if maxKey == 0 {
		maxKey = math.MaxUint64
	}
	m := treeImageRangeMergeV1{maxKey: maxKey}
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

func (m *treeImageRangeMergeV1) advanceRecordV1(rank uint8, curKey, lagKey []byte, ops treeImageMergeOpsV1) (bool, error) {
	if rank == 0 {
		return true, nil
	}
	idx := int(rank >> 3)
	keys, allOK := [2][]byte{curKey, lagKey}, true
	for side := range 2 {
		c := &m.cursors[idx][side]
		ok, err := m.drainCursorV1(c, keys[side], ops)
		if err != nil {
			return false, err
		}
		allOK = allOK && ok
		n := copy(c.seek[:], keys[side])
		c.seek[n], c.slen = 0, n+1
	}
	return allOK, nil
}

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

// drainCursorV1 keeps the two keys only during this read-only walk. Mismatches do not stop later reads.
func (m *treeImageRangeMergeV1) drainCursorV1(c *treeImageRangeCursorV1, limitKey []byte, ops treeImageMergeOpsV1) (bool, error) {
	dbi := TreeSchemaV1DBIs()[c.rank]
	var keys [2][]byte
	cmp, allOK := 0, true
	for {
		if err := m.advanceKeysV1(c, limitKey, ops, cmp, &keys); err != nil {
			return false, err
		}
		if keys[0] == nil && keys[1] == nil {
			return allOK, nil
		}
		cmp = compareMergeKeysV1(keys[0], keys[1])
		if cmp != 0 {
			allOK = false
			continue
		}
		ok, err := ops.oldEqual(dbi, keys[0], ops.limit-uint64(len(keys[0]))-uint64(len(keys[1])))
		if err != nil {
			return false, err
		}
		allOK = allOK && ok
	}
}

// advanceKeysV1 advances the lower side, or OLD then candidate when the keys match.
func (m *treeImageRangeMergeV1) advanceKeysV1(c *treeImageRangeCursorV1, limitKey []byte, ops treeImageMergeOpsV1, cmp int, keys *[2][]byte) error {
	first, last := 0, 1
	if cmp < 0 {
		last = 0
	}
	if cmp > 0 {
		first = 1
	}
	next := [2]treeImageMergeNextV1{ops.oldNextKey, ops.nextKey}
	for side := first; side <= last; side++ {
		previous := keys[side]
		keys[side] = nil
		var err error
		keys[side], err = m.stepKeyV1(c, previous, limitKey, next[side], ops.limit-uint64(len(keys[1-side])))
		if err != nil {
			return err
		}
	}
	return nil
}

// seekAfterV1 copies a strict successor while key is still live. The embedded scratch covers short seeks.
func (m *treeImageRangeMergeV1) seekAfterV1(key []byte, prefixLen int, free uint64) ([]byte, error) {
	n := len(key) + 1
	if uint64(len(key)) >= m.maxKey {
		n = len(key)
		for n > prefixLen && key[n-1] == 0xff {
			n--
		}
		if n == prefixLen {
			return nil, nil
		}
	}
	var seek []byte
	if n <= len(m.seek) {
		seek = m.seek[:n]
	} else {
		if uint64(n) > free {
			return nil, errOperationReservationCapacity
		}
		seek = make([]byte, n)
	}
	copy(seek, key)
	if n > len(key) {
		seek[n-1] = 0
	} else {
		seek[n-1]++
	}
	return seek, nil
}

// keySeekV1 reuses the departed key's credit after forming the seek, while the other key remains held.
func (m *treeImageRangeMergeV1) keySeekV1(c *treeImageRangeCursorV1, key []byte, limit uint64) ([]byte, uint64, error) {
	if key == nil {
		return c.seek[:c.slen], limit, nil
	}
	seek, err := m.seekAfterV1(key, len(c.prefix), limit-uint64(len(key)))
	if len(seek) > len(m.seek) {
		limit -= uint64(len(seek))
	}
	return seek, limit, err
}

func (m *treeImageRangeMergeV1) stepKeyV1(c *treeImageRangeCursorV1, key, limitKey []byte, next treeImageMergeNextV1, limit uint64) ([]byte, error) {
	seek, limit, err := m.keySeekV1(c, key, limit)
	if err != nil || seek == nil {
		return nil, err
	}
	k, ok, err := next(c.rank, c.prefix[:], seek, limit)
	if err != nil || !ok {
		return nil, err
	}
	if !all(len(k) > 0, bytes.Compare(k, seek) >= 0, bytes.HasPrefix(k, c.prefix[:])) {
		return nil, errTreeImageNativeKey
	}
	if limitKey != nil && bytes.Compare(k, limitKey) >= 0 {
		return nil, nil
	}
	return k, nil
}

func compareMergeKeysV1(kOld, kCur []byte) int {
	if kOld == nil {
		return 1
	}
	if kCur == nil {
		return -1
	}
	return bytes.Compare(kOld, kCur)
}

// treeRetryRolesV1 contains only admitted generation IDs and recovery origin;
// the original read transaction retains the exact row bytes for the later comparisons.
type treeRetryRolesV1 struct {
	evidenceKey    [33]byte // zero for two full histories, otherwise 0x12 || EvidenceID
	active, target [2]uint64
	chain, genesis [32]byte
}
