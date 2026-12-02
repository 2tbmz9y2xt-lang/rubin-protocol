package mdbx

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"testing"
)

func thcReplayAuthority(profile StorageProfileV1, progress TreeProgressKindV1, payload []byte, intent *TreeSourceIntentV1) TreeAuthorityV1 {
	return TreeAuthorityV1{
		Authority: StorageAuthorityV1{
			Version:            1,
			ActiveProfile:      profile,
			ActiveGenerationID: 1,
			NextGenerationID:   5,
			Phase:              StoragePhaseReplayV1,
			Lifecycle:          StorageLifecycleRecoveryRequiredV1,
			Replay: &ReplayV1{
				TargetProfile:      profile,
				TargetGenerationID: 3,
				Target:             RecoveryTargetV1{ChainID: [32]byte{2}, GenesisHash: [32]byte{3}, TipHash: [32]byte{1}, TipHeight: 1, CumulativeChainwork: [40]byte{39: 1}},
			},
		},
		LagGenerationID:       2,
		TargetLagGenerationID: 4,
		SourceKind:            TreeSourceImageV1,
		Progress:              TreeProgressV1{Kind: progress, Payload: payload},
		SourceIntent:          intent,
	}
}

func thcEncodeAuthority(t *testing.T, auth TreeAuthorityV1) []byte {
	t.Helper()
	raw, err := auth.Encode()
	if err != nil {
		t.Fatalf("encode authority: %v", err)
	}
	return raw
}

func thcHeaderAndHash(salt byte) ([]byte, [32]byte) {
	hdr := make([]byte, 148)
	hdr[0] = 1
	hdr[140] = salt
	return hdr, sha3.Sum256(hdr)
}

func thcBodyForHeader(hdr []byte, extra int) []byte {
	body := make([]byte, len(hdr)+1+extra)
	copy(body, hdr)
	body[len(hdr)] = 0x01
	return body
}

func thcMetaKey(prefix byte, gen uint64) []byte {
	k := make([]byte, 9)
	k[0] = prefix
	binary.BigEndian.PutUint64(k[1:], gen)
	return k
}

func thcRank2Key(gen, height uint64) []byte {
	k := make([]byte, 16)
	binary.BigEndian.PutUint64(k[:8], gen)
	binary.BigEndian.PutUint64(k[8:], height)
	return k
}

func thcRank2Val(hash, parent [32]byte) []byte {
	v := make([]byte, 104)
	copy(v[:32], hash[:])
	copy(v[32:64], parent[:])
	v[103] = 1
	return v
}

func thcRank7Key(gen uint64, hash [32]byte) []byte {
	k := make([]byte, 40)
	binary.BigEndian.PutUint64(k[:8], gen)
	copy(k[8:], hash[:])
	return k
}

func thcHeightVal(height uint64) []byte {
	v := make([]byte, 8)
	binary.BigEndian.PutUint64(v, height)
	return v
}

func thcBindingLit(t *testing.T, dbID [32]byte, hash [32]byte, role TreeOriginalRoleV1, evID [32]byte) []byte {
	t.Helper()
	b := RootBindingV1{
		DatabaseID:        dbID,
		CommitmentVersion: 1,
		ChainID:           [32]byte{2},
		GenesisHash:       [32]byte{3},
		Endpoint:          TreeEndpointV1{Kind: TreeEndpointAppliedV1, Height: 1, BlockHash: hash, CumulativeChainwork: [40]byte{39: 1}},
		RootDigest:        [32]byte{4},
		Top:               TreeTopV1{Kind: TreeTopEmptyV1},
		Assurance: TreeAssuranceV1{
			Kind: TreeAssuranceImportedBaseV1,
			Import: &TreeImportReferenceV1{
				OriginalDatabaseID: [32]byte{9},
				OriginalCurrentID:  11,
				OriginalLagID:      12,
				OriginalRole:       role,
				EvidenceID:         evID,
			},
		},
	}
	raw, err := b.Encode()
	if err != nil {
		t.Fatalf("encode root binding: %v", err)
	}
	return raw
}

func thcEvidenceLit(t *testing.T) ([]byte, [32]byte) {
	t.Helper()
	ev := TreeEvidenceV1{OriginalDatabaseID: [32]byte{9}, OriginalCurrentID: 11, OriginalLagID: 12, Payload: []byte{0xaa}}
	raw, err := ev.Encode()
	if err != nil {
		t.Fatalf("encode evidence: %v", err)
	}
	return raw, sha3.Sum256(raw)
}

func thcQuartetRecord(height uint64, hash [32]byte, beforePresent bool) treeImageRecordLaw {
	dbis := TreeSchemaV1DBIs()
	r2v := thcRank2Val(hash, [32]byte{5})
	hv := thcHeightVal(height)
	return treeImageRecordLaw{
		kind: 2,
		rows: [4]treeImageRowLaw{
			{dbi: dbis[2], key: thcRank2Key(3, height), beforePresent: beforePresent, afterKind: treeImageAfterLiteral, literal: r2v},
			{dbi: dbis[2], key: thcRank2Key(4, height), beforePresent: beforePresent, afterKind: treeImageAfterLiteral, literal: r2v},
			{dbi: dbis[7], key: thcRank7Key(3, hash), beforePresent: beforePresent, afterKind: treeImageAfterLiteral, literal: hv},
			{dbi: dbis[7], key: thcRank7Key(4, hash), beforePresent: beforePresent, afterKind: treeImageAfterLiteral, literal: hv},
		},
	}
}

func thcTag3Records(salt byte, bodyExtra int, sharedPresent bool) []treeImageRecordLaw {
	dbis := TreeSchemaV1DBIs()
	hdr, hash := thcHeaderAndHash(salt)
	body := thcBodyForHeader(hdr, bodyExtra)
	return []treeImageRecordLaw{
		{kind: 4, consulted: treeImageConsultedLaw{dbi: dbis[0], key: []byte{0}}},
		thcQuartetRecord(1, hash, false),
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[3], key: hash[:], beforePresent: sharedPresent, afterKind: treeImageAfterLiteral, literal: hdr}}},
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[4], key: hash[:], beforePresent: sharedPresent, afterKind: treeImageAfterLiteral, literal: body}}},
	}
}

func thcTag4Records(t *testing.T, dbID [32]byte, salt byte, quartetPresent bool) []treeImageRecordLaw {
	t.Helper()
	dbis := TreeSchemaV1DBIs()
	hdr, hash := thcHeaderAndHash(salt)
	evRaw, evID := thcEvidenceLit(t)
	evKey := append([]byte{0x12}, evID[:]...)
	zero16 := make([]byte, 16)
	return []treeImageRecordLaw{
		{kind: 4, consulted: treeImageConsultedLaw{dbi: dbis[0], key: []byte{0}}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: dbis[0], key: thcMetaKey(0x10, 3), beforePresent: true, afterKind: treeImageAfterLiteral, literal: zero16},
			{dbi: dbis[0], key: thcMetaKey(0x10, 4), beforePresent: true, afterKind: treeImageAfterLiteral, literal: zero16},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: dbis[0], key: thcMetaKey(0x11, 3), beforePresent: false, afterKind: treeImageAfterLiteral, literal: thcBindingLit(t, dbID, hash, TreeOriginalCurrentV1, evID)},
			{dbi: dbis[0], key: thcMetaKey(0x11, 4), beforePresent: false, afterKind: treeImageAfterLiteral, literal: thcBindingLit(t, dbID, hash, TreeOriginalLagV1, evID)},
		}},
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[0], key: evKey, beforePresent: false, afterKind: treeImageAfterLiteral, literal: evRaw}}},
		thcQuartetRecord(1, hash, quartetPresent),
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[3], key: hash[:], beforePresent: false, afterKind: treeImageAfterLiteral, literal: hdr}}},
	}
}

func TestTreeImageHistoryCompleteLawEnvelope(t *testing.T) {
	intent := &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{1, 2}}
	oldArchive := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, intent)
	newTag3 := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent)
	newTag4 := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{3}, intent)
	if !treeImageAdmitHistoryCompleteEnvelopeV1(3, oldArchive, newTag3) {
		t.Fatal("valid Tag 3 envelope rejected")
	}
	if !treeImageAdmitHistoryCompleteEnvelopeV1(4, oldArchive, newTag4) {
		t.Fatal("valid Tag 4 envelope rejected")
	}
	// Cover non-nil PendingTargetProfile and ExcludedInvalidBranch equality paths.
	p1, p2 := StorageProfilePrunedV1, StorageProfileArchiveV1
	if !treeImageSamePtr(&p1, &p1) || treeImageSamePtr(&p1, &p2) {
		t.Fatal("treeImageSamePtr mismatch")
	}
	ib1 := &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("err1")}
	ib2 := &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("err2")}
	if !treeImageSameInvalidBranch(ib1, ib1, true) || treeImageSameInvalidBranch(ib1, ib2, true) || treeImageSameInvalidBranch(ib1, nil, true) {
		t.Fatal("treeImageSameInvalidBranch mismatch")
	}
	cases := []struct {
		name   string
		tag    uint8
		oldA   TreeAuthorityV1
		mutate func(*TreeAuthorityV1)
	}{
		{"tag 3 pruned profile", 3, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressPartialV1, []byte{1}, nil), func(a *TreeAuthorityV1) {}},
		{"tag 3 complete progress", 3, oldArchive, func(a *TreeAuthorityV1) { a.Progress.Kind = TreeProgressCompleteV1 }},
		{"tag 4 partial progress", 4, oldArchive, func(a *TreeAuthorityV1) { a.Progress.Kind = TreeProgressPartialV1 }},
		{"mutated source intent", 3, oldArchive, func(a *TreeAuthorityV1) {
			a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{9}}
		}},
		{"dropped source intent", 4, oldArchive, func(a *TreeAuthorityV1) { a.SourceIntent = nil }},
		{"nonzero replay cursor", 3, func() TreeAuthorityV1 {
			a := oldArchive
			r := *a.Authority.Replay
			r.Cursor = ReplayCursorV1{Height: 1, BlockHash: [32]byte{1}}
			a.Authority.Replay = &r
			return a
		}(), func(a *TreeAuthorityV1) {}},
		{"changed B counter", 4, oldArchive, func(a *TreeAuthorityV1) { a.Authority.B = 1 }},
		{"wrong tag 2", 2, oldArchive, func(a *TreeAuthorityV1) {}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cand := tc.oldA
			if tc.tag == 4 {
				cand.Progress.Kind = TreeProgressCompleteV1
			}
			tc.mutate(&cand)
			if treeImageAdmitHistoryCompleteEnvelopeV1(tc.tag, tc.oldA, cand) {
				t.Fatalf("case %s unexpectedly admitted", tc.name)
			}
		})
	}
}

func TestTreeImageHistoryCompleteLawStream(t *testing.T) {
	dbID := [32]byte{7}
	oldArchive := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil)
	oldPruned := thcReplayAuthority(StorageProfilePrunedV1, TreeProgressPartialV1, []byte{1}, nil)

	runStream := func(tag uint8, oldA TreeAuthorityV1, limit uint64, recs []treeImageRecordLaw) (int, error) {
		st := newTreeImageHCStreamLaw(tag, dbID, oldA, limit)
		for i, rec := range recs {
			if err := st.admitRecord(rec); err != nil {
				return i, err
			}
		}
		return -1, st.finish()
	}

	if idx, err := runStream(3, oldArchive, 8, thcTag3Records(0x11, 4, false)); err != nil {
		t.Fatalf("valid Tag 3 stream failed at %d: %v", idx, err)
	}
	if idx, err := runStream(4, oldArchive, 8, thcTag4Records(t, dbID, 0x22, true)); err != nil {
		t.Fatalf("valid Tag 4 ARCHIVE stream failed at %d: %v", idx, err)
	}
	if idx, err := runStream(4, oldPruned, 8, thcTag4Records(t, dbID, 0x33, false)); err != nil {
		t.Fatalf("valid Tag 4 PRUNED stream failed at %d: %v", idx, err)
	}

	badBijection := thcTag3Records(0x11, 4, false)
	badBijection[1].rows[2].literal = thcHeightVal(99)
	badRole := thcTag4Records(t, dbID, 0x22, true)
	_, h22 := thcHeaderAndHash(0x22)
	_, evID := thcEvidenceLit(t)
	badRole[2].rows[1].literal = thcBindingLit(t, dbID, h22, TreeOriginalCurrentV1, evID)
	badEv := thcTag4Records(t, dbID, 0x22, true)
	badEv[3].rows[0].key = append([]byte{0x12}, make([]byte, 32)...)
	outOfOrder := thcTag3Records(0x11, 4, false)
	outOfOrder[2], outOfOrder[3] = outOfOrder[3], outOfOrder[2]
	nonZeroSlot := thcTag3Records(0x11, 4, false)
	nonZeroSlot[2].rows[1].key = []byte{}
	badCounterFlag := thcTag4Records(t, dbID, 0x22, true)
	badCounterFlag[1].rows[0].beforePresent = false
	badBindingFlag := thcTag4Records(t, dbID, 0x22, true)
	badBindingFlag[2].rows[0].beforePresent = true
	badPairGen := thcTag4Records(t, dbID, 0x22, true)
	badPairGen[1].rows[0].key = thcMetaKey(0x10, 99)
	badCounterDiff := thcTag4Records(t, dbID, 0x22, true)
	badCounterDiff[1].rows[1].literal = append(make([]byte, 15), 1)
	badBindDigest := thcTag4Records(t, dbID, 0x22, true)
	bLag, err := DecodeRootBindingV1(badBindDigest[2].rows[1].literal)
	if err != nil {
		t.Fatalf("decode binding: %v", err)
	}
	bLag.RootDigest[0] ^= 0xff
	badBindDigest[2].rows[1].literal, err = bLag.Encode()
	if err != nil {
		t.Fatalf("encode binding: %v", err)
	}
	badEvOrigin := thcTag4Records(t, dbID, 0x22, true)
	evBad := TreeEvidenceV1{OriginalDatabaseID: [32]byte{9}, OriginalCurrentID: 99, OriginalLagID: 12, Payload: []byte{0xaa}}
	evBadRaw, err := evBad.Encode()
	if err != nil {
		t.Fatalf("encode bad evidence: %v", err)
	}
	badEvOrigin[3].rows[0].literal = evBadRaw
	shortMetaPair := thcTag4Records(t, dbID, 0x22, true)
	shortMetaPair[1].rows[0].key = []byte{0x00}
	shortMetaPair[1].rows[0].literal = TreeSchemaVersionValue()
	shortMetaPair[1].rows[1].key = []byte{0x00}
	shortMetaPair[1].rows[1].literal = TreeSchemaVersionValue()

	cases := []struct {
		name    string
		tag     uint8
		oldA    TreeAuthorityV1
		limit   uint64
		recs    []treeImageRecordLaw
		failIdx int
		wantErr error
	}{
		{"unknown kind 5", 3, oldArchive, 8, []treeImageRecordLaw{{kind: 5}}, 0, errTreeImageInvalid},
		{"record limit exceeded", 3, oldArchive, 2, thcTag3Records(0x11, 4, false), 2, errTreeImageBound},
		{"bijection mismatch", 3, oldArchive, 8, badBijection, 1, errTreeImageInvalid},
		{"duplicate original role", 4, oldArchive, 8, badRole, 2, errTreeImageInvalid},
		{"mismatched evidence id", 4, oldArchive, 8, badEv, 3, errTreeImageInvalid},
		{"out of order lead", 3, oldArchive, 8, outOfOrder, 3, errTreeImageInvalid},
		{"non-nil empty unused slot", 3, oldArchive, 8, nonZeroSlot, 2, errTreeImageInvalid},
		{"tag 4 counter absent flag", 4, oldArchive, 8, badCounterFlag, 1, errTreeImageInvalid},
		{"tag 4 binding present flag", 4, oldArchive, 8, badBindingFlag, 2, errTreeImageInvalid},
		{"tag 4 wrong counter gen", 4, oldArchive, 8, badPairGen, 1, errTreeImageInvalid},
		{"tag 4 unequal counter literals", 4, oldArchive, 8, badCounterDiff, 1, errTreeImageInvalid},
		{"tag 4 mismatched binding digest", 4, oldArchive, 8, badBindDigest, 2, errTreeImageInvalid},
		{"tag 4 mismatched evidence origin", 4, oldArchive, 8, badEvOrigin, 3, errTreeImageInvalid},
		{"tag 4 short 1-byte meta pair", 4, oldArchive, 8, shortMetaPair, 1, errTreeImageInvalid},
		{"tag 3 missing body", 3, oldArchive, 8, thcTag3Records(0x11, 4, false)[:3], -1, errTreeImageInvalid},
		{"tag 4 missing evidence", 4, oldArchive, 8, thcTag4Records(t, dbID, 0x22, true)[:3], -1, errTreeImageInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idx, err := runStream(tc.tag, tc.oldA, tc.limit, tc.recs)
			if idx != tc.failIdx || !errors.Is(err, tc.wantErr) {
				t.Fatalf("got (%d, %v), want (%d, %v)", idx, err, tc.failIdx, tc.wantErr)
			}
		})
	}
}
