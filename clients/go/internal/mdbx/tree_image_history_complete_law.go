package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"math/bits"
)

type treeImageHCTargetV1 struct {
	cur, lag    uint64
	profile     StorageProfileV1
	chainID     [32]byte
	genesisHash [32]byte
}

// treeImageHCStreamLaw validates a Tag 3 (HISTORY) or Tag 4 (COMPLETE) record stream
// without retaining caller slices (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
type treeImageHCStreamLaw struct {
	tag             uint8
	target          treeImageHCTargetV1
	databaseID      [32]byte
	limit, count    uint64
	havePrev        bool
	prevRank        uint8
	prevLen         int
	prevKey         [46]byte
	quartetCount    uint64
	oldQuartetCount uint64
	headerCount     uint64
	quartetHash     [32]byte
	quartetHashSum  [4]uint64
	headerHashSum   [4]uint64
	prevHash        [32]byte
	prevWork        [40]byte
	endpointHeight  uint64
	endpointHash    [32]byte
	endpointWork    [40]byte
	seenHeader      bool
	seenBody        bool
	seenCounters    bool
	seenBindings    bool
	seenEvidence    bool
	evidenceID      [32]byte
	origDatabaseID  [32]byte
	origCurrentID   uint64
	origLagID       uint64
}

// treeImageAdmitHistoryCompleteRawPairV1 validates borrowed OLD and NEW Authority bytes
// without heap allocation and checks Tag 3 or Tag 4 envelope compatibility.
func treeImageAdmitHistoryCompleteRawPairV1(tag uint8, oldRaw, newRaw []byte) (admitted bool, oldErr error) {
	var oldCtrl, newCtrl authorityDecodeControl
	var oldInsp, newInsp authorityInspection
	oldCtrl.ordinary.Cursor, oldCtrl.ordinary.CapturedSelectedSide, oldCtrl.ordinary.CarriedCleanup, oldCtrl.ordinary.RecordedFailure, oldCtrl.failure.FailedBlockHash = &oldCtrl.cursor, &oldCtrl.selected, &oldCtrl.cleanup, &oldCtrl.failure, &oldCtrl.hash
	oldAuth, oldErr := decodeTreeAuthorityV1(oldRaw, &oldCtrl, &oldInsp)
	if oldErr != nil {
		return false, oldErr
	}
	newCtrl.ordinary.Cursor, newCtrl.ordinary.CapturedSelectedSide, newCtrl.ordinary.CarriedCleanup, newCtrl.ordinary.RecordedFailure, newCtrl.failure.FailedBlockHash = &newCtrl.cursor, &newCtrl.selected, &newCtrl.cleanup, &newCtrl.failure, &newCtrl.hash
	newAuth, newErr := decodeTreeAuthorityV1(newRaw, &newCtrl, &newInsp)
	if newErr == nil {
		ro, rn := authorityReader{b: oldRaw, ok: true, tree: true}, authorityReader{b: newRaw, ok: true, tree: true}
		_, _, oldCarrier := decodeTreeEnvelope(&ro)
		_, _, newCarrier := decodeTreeEnvelope(&rn)
		return all(ro.ok, rn.ok, treeImageAdmitHCEnvelopeV1(tag, oldAuth, oldCarrier, newAuth, newCarrier)), nil
	}
	return false, nil
}

// treeImageHCReplayTargetV1 extracts scalar target parameters from borrowed oldRaw.
func treeImageHCReplayTargetV1(oldRaw []byte) (treeImageHCTargetV1, bool) {
	var control authorityDecodeControl
	var inspection authorityInspection
	control.ordinary.Cursor, control.ordinary.CapturedSelectedSide, control.ordinary.CarriedCleanup, control.ordinary.RecordedFailure, control.failure.FailedBlockHash = &control.cursor, &control.selected, &control.cleanup, &control.failure, &control.hash
	oldAuth, err := decodeTreeAuthorityV1(oldRaw, &control, &inspection)
	if err != nil || oldAuth.Authority.Replay == nil {
		return treeImageHCTargetV1{}, false
	}
	r := oldAuth.Authority.Replay
	return treeImageHCTargetV1{
		cur:         r.TargetGenerationID,
		lag:         oldAuth.TargetLagGenerationID,
		profile:     r.TargetProfile,
		chainID:     r.Target.ChainID,
		genesisHash: r.Target.GenesisHash,
	}, true
}

// treeImageAdmitHCEnvelopeV1 checks Tag 3 (HISTORY) and Tag 4 (COMPLETE) envelope delta laws
// including borrowed zero-copy SourceIntent carriers (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
func treeImageAdmitHCEnvelopeV1(tag uint8, oldAuth TreeAuthorityV1, oldCarrier []byte, newAuth TreeAuthorityV1, newCarrier []byte) bool {
	return all(
		treeImageHistoryCompleteBaseOK(tag, oldAuth, newAuth),
		treeImageSameStorageAuthority(oldAuth.Authority, newAuth.Authority),
		oldAuth.LagGenerationID == newAuth.LagGenerationID,
		oldAuth.TargetLagGenerationID == newAuth.TargetLagGenerationID,
		oldAuth.SourceKind == newAuth.SourceKind,
		(oldCarrier == nil) == (newCarrier == nil),
		bytes.Equal(oldCarrier, newCarrier),
	)
}

// treeImageHistoryCompleteBaseOK checks tag, OLD REPLAY/RECOVERY_REQUIRED/IMAGE/PARTIAL state,
// zero Replay.Cursor, Tag 3 ARCHIVE profile, and NEW Progress.Kind.
func treeImageHistoryCompleteBaseOK(tag uint8, oldAuth, newAuth TreeAuthorityV1) bool {
	oa := oldAuth.Authority
	if oa.Replay == nil {
		return false
	}
	return all(
		oa.Phase == StoragePhaseReplayV1,
		oa.Lifecycle == StorageLifecycleRecoveryRequiredV1,
		oldAuth.SourceKind == TreeSourceImageV1,
		oldAuth.Progress.Kind == TreeProgressPartialV1,
		oa.Replay.Cursor == (ReplayCursorV1{}),
		oa.Replay.TargetGenerationID != 0,
		oldAuth.TargetLagGenerationID != 0,
		oa.Replay.TargetGenerationID != oldAuth.TargetLagGenerationID,
		anyTrue(
			all(tag == 3, oa.Replay.TargetProfile == StorageProfileArchiveV1, newAuth.Progress.Kind == TreeProgressPartialV1),
			all(tag == 4, newAuth.Progress.Kind == TreeProgressCompleteV1),
		),
	)
}

// treeImageSameStorageAuthority reports whether a and b match across StorageAuthorityV1 fields.
func treeImageSameStorageAuthority(a, b StorageAuthorityV1) bool {
	ac, bc := a, b
	ac.Replay, bc.Replay = nil, nil
	ac.PendingTargetProfile, bc.PendingTargetProfile = nil, nil
	ac.SelectedSide, bc.SelectedSide = nil, nil
	ac.ExcludedInvalidBranch, bc.ExcludedInvalidBranch = nil, nil
	return all(
		ac == bc,
		a.Cleanup == nil, b.Cleanup == nil,
		a.Ordinary == nil, b.Ordinary == nil,
		a.DetachedSuffix == nil, b.DetachedSuffix == nil,
		treeImageSamePtr(a.Replay, b.Replay),
		treeImageSamePtr(a.PendingTargetProfile, b.PendingTargetProfile),
		treeImageSamePtr(a.SelectedSide, b.SelectedSide),
		treeImageSameInvalidBranch(a.ExcludedInvalidBranch, b.ExcludedInvalidBranch),
	)
}

// treeImageSamePtr reports whether two comparable pointer fields are both nil or point to equal values.
func treeImageSamePtr[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// treeImageSameInvalidBranch reports whether two ExcludedInvalidBranch pointers match across fields and ExactConsensusError.
func treeImageSameInvalidBranch(a, b *InvalidBranchV1) bool {
	if a == nil || b == nil {
		return a == b
	}
	return all(
		a.FirstInvalidHeight == b.FirstInvalidHeight,
		a.FirstInvalidBlockHash == b.FirstInvalidBlockHash,
		bytes.Equal(a.ExactConsensusError, b.ExactConsensusError),
	)
}

// newTreeImageHCStreamLaw constructs a Tag 3 or Tag 4 stream validator bound to target scalar parameters.
func newTreeImageHCStreamLaw(tag uint8, databaseID [32]byte, target treeImageHCTargetV1, limit uint64) treeImageHCStreamLaw {
	return treeImageHCStreamLaw{
		tag:        tag,
		target:     target,
		databaseID: databaseID,
		limit:      limit,
	}
}

// admitRecord enforces RecordLimit, closed 4-kind union, row rules, and strict lead order.
func (s *treeImageHCStreamLaw) admitRecord(rec treeImageRecordLaw) error {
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

// addHash256 accumulates the SHA3-256 digest of h modulo 2^256 without allocation.
func addHash256(acc *[4]uint64, h [32]byte) {
	d := sha3.Sum256(h[:])
	var carry uint64
	for i := range 4 {
		acc[i], carry = bits.Add64(acc[i], binary.LittleEndian.Uint64(d[i*8:(i+1)*8]), carry)
	}
}

// finish verifies Tag 3 or Tag 4 stream completeness after a clean Replay return.
func (s *treeImageHCStreamLaw) finish() error {
	tag4Base := all(s.tag == 4, s.seenCounters, s.seenBindings, s.seenEvidence)
	prunedDone := s.target.profile == StorageProfilePrunedV1 &&
		s.quartetCount > 0 &&
		s.quartetCount-1 == s.endpointHeight &&
		s.headerCount == s.quartetCount &&
		s.headerHashSum == s.quartetHashSum
	if !anyTrue(
		all(s.tag == 3, s.quartetCount == 1, s.seenHeader, s.seenBody),
		all(tag4Base, anyTrue(s.target.profile == StorageProfileArchiveV1, prunedDone)),
	) {
		return errTreeImageInvalid
	}
	return nil
}

// classifyRecord dispatches on the closed 4-kind TreeImageRecordV1 union.
func (s *treeImageHCStreamLaw) classifyRecord(rec treeImageRecordLaw) (uint8, []byte, error) {
	switch rec.kind {
	case 1:
		return s.classifyKind1(rec)
	case 2:
		return s.classifyKind2(rec)
	case 3:
		return s.classifyKind3(rec)
	case 4:
		_, rank, key, err := classifyConsulted(rec)
		return rank, key, err
	default:
		return 0, nil, errTreeImageInvalid
	}
}

// admitImageRowBase checks literal mode, zero references, expected DBI, and ValidateTreeRow.
func admitImageRowBase(want DBI, r treeImageRowLaw) bool {
	return all(
		r.afterKind == treeImageAfterLiteral,
		r.refDBI == (DBI{}),
		r.refKey == nil,
		r.dbi == want,
		ValidateTreeRow(r.dbi, r.key, r.literal) == nil,
	)
}

// classifyKind1 admits Tag 4 target counter pairs (0x10) and paired root bindings (0x11).
func (s *treeImageHCStreamLaw) classifyKind1(rec treeImageRecordLaw) (uint8, []byte, error) {
	meta := TreeSchemaV1DBIs()[0]
	if !all(s.tag == 4, treeImageRowZero(rec.rows[2]), treeImageRowZero(rec.rows[3]),
		treeImageConsultedZero(rec.consulted), admitImageRowBase(meta, rec.rows[0]), admitImageRowBase(meta, rec.rows[1])) {
		return 0, nil, errTreeImageInvalid
	}
	return meta.Rank, rec.rows[0].key, s.classifyTag4Pair(rec.rows[0], rec.rows[1])
}

// classifyTag4Pair matches either 0x10 target counters (no-rewrite) or 0x11 root bindings (absent).
func (s *treeImageHCStreamLaw) classifyTag4Pair(cur, lag treeImageRowLaw) error {
	if !all(len(cur.key) == 9, len(lag.key) == 9) {
		return errTreeImageInvalid
	}
	if !all(cur.key[0] == lag.key[0],
		binary.BigEndian.Uint64(cur.key[1:]) == s.target.cur, binary.BigEndian.Uint64(lag.key[1:]) == s.target.lag) {
		return errTreeImageInvalid
	}
	if all(cur.key[0] == 0x10, cur.beforePresent, lag.beforePresent, !s.seenCounters, bytes.Equal(cur.literal, lag.literal)) {
		s.seenCounters = true
		return nil
	}
	if !all(cur.key[0] == 0x11, !cur.beforePresent, !lag.beforePresent, !s.seenBindings) {
		return errTreeImageInvalid
	}
	return s.admitTag4Bindings(cur.literal, lag.literal)
}

// admitTag4Bindings verifies paired ImportedBase Applied root bindings and records EvidenceID, height, and origin.
func (s *treeImageHCStreamLaw) admitTag4Bindings(curLit, lagLit []byte) error {
	var curCtrl, lagCtrl rootDecodeControl
	cur, err1 := decodeRootBindingV1(curLit, &curCtrl)
	lag, err2 := decodeRootBindingV1(lagLit, &lagCtrl)
	if !all(err1 == nil, err2 == nil,
		cur.DatabaseID == s.databaseID, lag.DatabaseID == s.databaseID,
		cur.ChainID == s.target.chainID, cur.GenesisHash == s.target.genesisHash,
		cur.ChainID == lag.ChainID, cur.GenesisHash == lag.GenesisHash,
		cur.Endpoint.Kind == TreeEndpointAppliedV1, lag.Endpoint.Kind == TreeEndpointAppliedV1,
		anyTrue(cur.Endpoint.Height != 0, cur.Endpoint.BlockHash == s.target.genesisHash),
		cur.Assurance.Kind == TreeAssuranceImportedBaseV1, lag.Assurance.Kind == TreeAssuranceImportedBaseV1,
		cur.Assurance.Import != nil, lag.Assurance.Import != nil,
		cur.Endpoint == lag.Endpoint, cur.RootDigest == lag.RootDigest,
		cur.Top.Kind == lag.Top.Kind, treeImageSamePtr(cur.Top.Node, lag.Top.Node)) {
		return errTreeImageInvalid
	}
	ci, li := cur.Assurance.Import, lag.Assurance.Import
	if !all(ci.OriginalRole == TreeOriginalCurrentV1, li.OriginalRole == TreeOriginalLagV1,
		ci.OriginalDatabaseID == s.databaseID, ci.OriginalCurrentID == s.target.cur, ci.OriginalLagID == s.target.lag,
		ci.OriginalDatabaseID == li.OriginalDatabaseID, ci.OriginalCurrentID == li.OriginalCurrentID,
		ci.OriginalLagID == li.OriginalLagID, ci.EvidenceID == li.EvidenceID) {
		return errTreeImageInvalid
	}
	s.endpointHeight, s.endpointHash, s.endpointWork = cur.Endpoint.Height, cur.Endpoint.BlockHash, cur.Endpoint.CumulativeChainwork
	s.evidenceID, s.origDatabaseID, s.origCurrentID, s.origLagID = ci.EvidenceID, ci.OriginalDatabaseID, ci.OriginalCurrentID, ci.OriginalLagID
	s.seenBindings = true
	return nil
}

// classifyKind2 admits rank 2 / rank 7 bijection quartets for targetCur and targetLag.
func (s *treeImageHCStreamLaw) classifyKind2(rec treeImageRecordLaw) (uint8, []byte, error) {
	if s.tag == 4 && s.target.profile != StorageProfilePrunedV1 {
		return 0, nil, errTreeImageInvalid
	}
	dbis := TreeSchemaV1DBIs()
	r0, r1, r2, r3 := rec.rows[0], rec.rows[1], rec.rows[2], rec.rows[3]
	if !all(treeImageConsultedZero(rec.consulted),
		admitImageRowBase(dbis[2], r0), admitImageRowBase(dbis[2], r1),
		admitImageRowBase(dbis[7], r2), admitImageRowBase(dbis[7], r3),
		s.admitKind2Presence(r0.beforePresent, r1.beforePresent, r2.beforePresent, r3.beforePresent)) {
		return 0, nil, errTreeImageInvalid
	}
	hash, ok := s.admitKind2Bijection(r0, r1, r2, r3)
	h := binary.BigEndian.Uint64(r0.key[8:16])
	parent, work := [32]byte(r0.literal[32:64]), [40]byte(r0.literal[64:104])
	if !all(ok, s.admitKind2Order(h), s.admitKind2Domain(h, hash, parent, work)) {
		return 0, nil, errTreeImageInvalid
	}
	s.quartetHash = hash
	s.prevHash, s.prevWork = hash, work
	if s.tag == 4 {
		addHash256(&s.quartetHashSum, hash)
	}
	s.quartetCount++
	if r0.beforePresent {
		s.oldQuartetCount++
	}
	return dbis[2].Rank, r0.key, nil
}

// admitKind2Order checks Tag 3 single-quartet limit and Tag 4 PRUNED contiguous 0..b height coverage.
func (s *treeImageHCStreamLaw) admitKind2Order(height uint64) bool {
	if s.tag == 3 {
		return s.quartetCount == 0
	}
	return all(s.seenBindings, height == s.quartetCount, height <= s.endpointHeight)
}

// admitKind2Domain verifies height, cumulative work, height-0 genesis anchor,
// and Tag 4 PRUNED parent/work linkage and endpoint equality.
func (s *treeImageHCStreamLaw) admitKind2Domain(height uint64, hash, parent [32]byte, work [40]byte) bool {
	if !all(height <= maxAuthorityHeight, validWork(work)) {
		return false
	}
	if height == 0 && !all(parent == ([32]byte{}), hash == s.target.genesisHash) {
		return false
	}
	if s.tag != 4 {
		return true
	}
	return all(
		anyTrue(height == 0, all(parent == s.prevHash, bytes.Compare(work[:], s.prevWork[:]) > 0)),
		anyTrue(height != s.endpointHeight, all(hash == s.endpointHash, work == s.endpointWork)),
	)
}

// admitKind2Presence enforces Tag 3 absent and Tag 4 PRUNED uniform quartet presence.
func (s *treeImageHCStreamLaw) admitKind2Presence(p0, p1, p2, p3 bool) bool {
	return all(p0 == p1, p0 == p2, p0 == p3, anyTrue(s.tag != 3, !p0))
}

// admitKind2Bijection checks (targetCur, targetLag), equal height/literal, and rank 2 <-> rank 7 bijection.
func (s *treeImageHCStreamLaw) admitKind2Bijection(r0, r1, r2, r3 treeImageRowLaw) ([32]byte, bool) {
	var hash [32]byte
	copy(hash[:], r0.literal[:32])
	ok := all(
		binary.BigEndian.Uint64(r0.key[:8]) == s.target.cur,
		binary.BigEndian.Uint64(r1.key[:8]) == s.target.lag,
		bytes.Equal(r0.key[8:16], r1.key[8:16]),
		bytes.Equal(r0.literal, r1.literal),
		binary.BigEndian.Uint64(r2.key[:8]) == s.target.cur,
		binary.BigEndian.Uint64(r3.key[:8]) == s.target.lag,
		bytes.Equal(r2.key[8:40], hash[:]),
		bytes.Equal(r3.key[8:40], hash[:]),
		bytes.Equal(r2.literal, r0.key[8:16]),
		bytes.Equal(r3.literal, r0.key[8:16]),
	)
	return hash, ok
}

// classifyKind3 admits shared rows: Tag 3 header/body for quartetHash, Tag 4 0x12 evidence and headers.
func (s *treeImageHCStreamLaw) classifyKind3(rec treeImageRecordLaw) (uint8, []byte, error) {
	r := rec.rows[0]
	if !all(treeImageRowZero(rec.rows[1]), treeImageRowZero(rec.rows[2]), treeImageRowZero(rec.rows[3]),
		treeImageConsultedZero(rec.consulted), r.afterKind == treeImageAfterLiteral,
		r.refDBI == (DBI{}), r.refKey == nil, ValidateTreeRow(r.dbi, r.key, r.literal) == nil) {
		return 0, nil, errTreeImageInvalid
	}
	return r.dbi.Rank, r.key, s.classifyKind3Target(r)
}

// classifyKind3Target enforces Tag 3 header/body hash match and Tag 4 0x12 evidence / header rules.
func (s *treeImageHCStreamLaw) classifyKind3Target(r treeImageRowLaw) error {
	dbis := TreeSchemaV1DBIs()
	if s.tag == 3 {
		return s.classifyKind3Tag3(dbis, r)
	}
	if all(r.dbi == dbis[0], len(r.key) == 33, s.seenBindings, !s.seenEvidence) {
		return s.admitTag4Evidence(r.key, r.literal)
	}
	if all(r.dbi == dbis[3], s.target.profile == StorageProfilePrunedV1, s.headerCount < s.quartetCount) {
		addHash256(&s.headerHashSum, [32]byte(r.key))
		s.headerCount++
		return nil
	}
	return errTreeImageInvalid
}

// admitTag4Evidence verifies Tag 4 0x12 evidence ID and origin bindings using zero-copy inspection.
func (s *treeImageHCStreamLaw) admitTag4Evidence(key, literal []byte) error {
	ev, err := inspectTreeEvidenceV1(literal)
	if !all(key[0] == 0x12, bytes.Equal(key[1:], s.evidenceID[:]), err == nil,
		ev.OriginalDatabaseID == s.origDatabaseID, ev.OriginalCurrentID == s.origCurrentID, ev.OriginalLagID == s.origLagID) {
		return errTreeImageInvalid
	}
	s.seenEvidence = true
	return nil
}

// classifyKind3Tag3 admits one rank 3 header and one rank 4 body matching quartetHash.
func (s *treeImageHCStreamLaw) classifyKind3Tag3(dbis [9]DBI, r treeImageRowLaw) error {
	if !all(s.quartetCount == 1, bytes.Equal(r.key, s.quartetHash[:])) {
		return errTreeImageInvalid
	}
	if all(r.dbi == dbis[3], !s.seenHeader) {
		s.seenHeader = true
		return nil
	}
	if all(r.dbi == dbis[4], !s.seenBody) {
		s.seenBody = true
		return nil
	}
	return errTreeImageInvalid
}
