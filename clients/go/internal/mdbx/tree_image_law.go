package mdbx

import (
	"bytes"
	"errors"
)

const (
	treeImageAfterLiteral uint8 = 2
	firstInstallSeenMask  uint8 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5)
)

var (
	errTreeImageInvalid = errors.New("invalid tree image batch")
	errTreeImageBound   = errors.New("tree image batch exceeds bound")
)

// treeImageRowLaw is a synchronous zero-copy view of one Mutation in the image stream.
type treeImageRowLaw struct {
	dbi, refDBI          DBI
	key, literal, refKey []byte
	beforePresent        bool
	afterKind            uint8
}

// treeImageConsultedLaw is a synchronous zero-copy view of one ConsultedRow in the image stream.
type treeImageConsultedLaw struct {
	dbi DBI
	key []byte
}

// treeImageRecordLaw is a synchronous zero-copy view of one record yielded by Replay.
type treeImageRecordLaw struct {
	kind      uint8
	rows      [4]treeImageRowLaw
	consulted treeImageConsultedLaw
}

// treeImageFirstInstallPair pairs one allowed first-install CURRENT/LAG meta key pair.
type treeImageFirstInstallPair struct {
	bit      uint8
	cur, lag [9]byte
	binding  bool
}

var firstInstallPairs = [3]treeImageFirstInstallPair{
	{bit: 3, cur: [9]byte{0x10, 0, 0, 0, 0, 0, 0, 0, 1}, lag: [9]byte{0x10, 0, 0, 0, 0, 0, 0, 0, 2}},
	{bit: 4, cur: [9]byte{0x10, 0, 0, 0, 0, 0, 0, 0, 3}, lag: [9]byte{0x10, 0, 0, 0, 0, 0, 0, 0, 4}},
	{bit: 5, cur: [9]byte{0x11, 0, 0, 0, 0, 0, 0, 0, 1}, lag: [9]byte{0x11, 0, 0, 0, 0, 0, 0, 0, 2}, binding: true},
}

// treeImageAdmitEnvelopeV1 reports whether tree satisfies the first-install IMAGE envelope
// conditions (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8 and Section 6.4.1.3).
func treeImageAdmitEnvelopeV1(tree TreeAuthorityV1) bool {
	a := tree.Authority
	if a.Replay == nil || a.ExcludedInvalidBranch != nil || a.B != 0 || a.U != 0 {
		return false
	}
	if tree.SourceKind != TreeSourceImageV1 || tree.Progress.Kind != TreeProgressPartialV1 {
		return false
	}
	roles := [5]uint64{a.ActiveGenerationID, tree.LagGenerationID, a.Replay.TargetGenerationID, tree.TargetLagGenerationID, a.NextGenerationID}
	return roles == [5]uint64{1, 2, 3, 4, 5}
}

// treeImageLeadOrdered reports whether (prevRank, prevKey) strictly precedes (rank, key).
func treeImageLeadOrdered(prevRank uint8, prevKey []byte, rank uint8, key []byte) bool {
	if prevRank != rank {
		return prevRank < rank
	}
	return bytes.Compare(prevKey, key) < 0
}

// treeImageRowZero reports whether r is strictly Go-zero, rejecting non-nil empty slices.
func treeImageRowZero(r treeImageRowLaw) bool {
	return r.dbi == (DBI{}) && r.key == nil && !r.beforePresent && r.afterKind == 0 && r.literal == nil && r.refDBI == (DBI{}) && r.refKey == nil
}

// treeImageConsultedZero reports whether c is strictly Go-zero, rejecting non-nil empty slices.
func treeImageConsultedZero(c treeImageConsultedLaw) bool {
	return c.dbi == (DBI{}) && c.key == nil
}

// treeImageAllRowsZero reports whether all four row slots in rows are Go-zero.
func treeImageAllRowsZero(rows [4]treeImageRowLaw) bool {
	for i := range rows {
		if !treeImageRowZero(rows[i]) {
			return false
		}
	}
	return true
}

// treeImageStreamLaw validates a Tag 1 first-install record stream without retaining caller slices.
type treeImageStreamLaw struct {
	databaseID     [32]byte
	limit, count   uint64
	seen, prevRank uint8
	havePrev       bool
	prevLen        int
	prevKey        [46]byte
	err            error
}

// admitRecord enforces RecordLimit, closed union, row rules, strict lead order, and first-refusal latching.
func (s *treeImageStreamLaw) admitRecord(rec treeImageRecordLaw) error {
	if s.err != nil {
		return s.err
	}
	if s.count >= s.limit {
		s.err = errTreeImageBound
		return s.err
	}
	bit, rank, key, err := s.classifyRecord(rec)
	if err != nil {
		s.err = err
		return err
	}
	if s.havePrev && !treeImageLeadOrdered(s.prevRank, s.prevKey[:s.prevLen], rank, key) {
		s.err = errTreeImageInvalid
		return s.err
	}
	s.havePrev, s.prevRank, s.prevLen = true, rank, copy(s.prevKey[:], key)
	s.seen |= 1 << bit
	s.count++
	return nil
}

// finish returns any latched refusal or checks six-record first-install completeness.
func (s *treeImageStreamLaw) finish() error {
	if s.err != nil {
		return s.err
	}
	if s.seen != firstInstallSeenMask {
		return errTreeImageInvalid
	}
	return nil
}

// classifyRecord dispatches on the closed first-install record kind union.
func (s *treeImageStreamLaw) classifyRecord(rec treeImageRecordLaw) (uint8, uint8, []byte, error) {
	switch rec.kind {
	case 1:
		return s.classifyPair(rec)
	case 4:
		return classifyConsulted(rec)
	default:
		return 0, 0, nil, errTreeImageInvalid
	}
}

// classifyConsulted admits Kind 4 consulted meta control keys 0x00, 0x01, and 0x03.
func classifyConsulted(rec treeImageRecordLaw) (uint8, uint8, []byte, error) {
	meta := TreeSchemaV1DBIs()[0]
	if !treeImageAllRowsZero(rec.rows) || rec.consulted.dbi != meta || len(rec.consulted.key) != 1 {
		return 0, 0, nil, errTreeImageInvalid
	}
	k := rec.consulted.key[0]
	if k > 3 || k == 2 {
		return 0, 0, nil, errTreeImageInvalid
	}
	bits := [4]uint8{0, 1, 0, 2}
	return bits[k], meta.Rank, rec.consulted.key, nil
}

// classifyPair admits Kind 1 CURRENT/LAG meta counter and binding pairs.
func (s *treeImageStreamLaw) classifyPair(rec treeImageRecordLaw) (uint8, uint8, []byte, error) {
	if !treeImageRowZero(rec.rows[2]) || !treeImageRowZero(rec.rows[3]) || !treeImageConsultedZero(rec.consulted) {
		return 0, 0, nil, errTreeImageInvalid
	}
	meta := TreeSchemaV1DBIs()[0]
	if !admitPairRow(meta, rec.rows[0]) || !admitPairRow(meta, rec.rows[1]) || !bytes.Equal(rec.rows[1].literal, rec.rows[0].literal) {
		return 0, 0, nil, errTreeImageInvalid
	}
	bit, err := classifyPairContent(s.databaseID, rec.rows[0].key, rec.rows[1].key, rec.rows[0].literal)
	if err != nil {
		return 0, 0, nil, err
	}
	return bit, meta.Rank, rec.rows[0].key, nil
}

// admitPairRow verifies static domain, zero references, meta family, and ValidateTreeRow on one row.
func admitPairRow(meta DBI, r treeImageRowLaw) bool {
	if r.beforePresent || r.afterKind != treeImageAfterLiteral || r.refDBI != (DBI{}) || r.refKey != nil || r.dbi != meta {
		return false
	}
	return ValidateTreeRow(r.dbi, r.key, r.literal) == nil
}

// classifyPairContent matches one allowed CURRENT/LAG key pair and checks its counter or binding content.
func classifyPairContent(databaseID [32]byte, curKey, lagKey, lit []byte) (uint8, error) {
	for i := range firstInstallPairs {
		p := &firstInstallPairs[i]
		if !bytes.Equal(curKey, p.cur[:]) || !bytes.Equal(lagKey, p.lag[:]) {
			continue
		}
		if p.binding {
			return p.bit, admitFirstInstallBinding(databaseID, lit)
		}
		var zero16 [16]byte
		if !bytes.Equal(lit, zero16[:]) {
			return 0, errTreeImageInvalid
		}
		return p.bit, nil
	}
	return 0, errTreeImageInvalid
}

// admitFirstInstallBinding requires PRE_GENESIS FULL_HISTORY RootBindingV1 bound to databaseID.
func admitFirstInstallBinding(databaseID [32]byte, lit []byte) error {
	binding, err := DecodeRootBindingV1(lit)
	if err != nil || binding.DatabaseID != databaseID || binding.Endpoint.Kind != TreeEndpointPreGenesisV1 || binding.Assurance.Kind != TreeAssuranceFullHistoryV1 {
		return errTreeImageInvalid
	}
	return nil
}
