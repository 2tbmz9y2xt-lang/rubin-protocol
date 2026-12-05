package mdbx

import (
	"bytes"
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

func thcBindingStruct(dbID [32]byte, hash [32]byte, role TreeOriginalRoleV1, evID [32]byte) RootBindingV1 {
	return RootBindingV1{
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
}

func thcEncodeBinding(t *testing.T, b RootBindingV1) []byte {
	t.Helper()
	raw, err := b.Encode()
	if err != nil {
		t.Fatalf("encode root binding: %v", err)
	}
	return raw
}

func thcBindingLit(t *testing.T, dbID [32]byte, hash [32]byte, role TreeOriginalRoleV1, evID [32]byte) []byte {
	t.Helper()
	return thcEncodeBinding(t, thcBindingStruct(dbID, hash, role, evID))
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
	oldRaw := thcEncodeAuthority(t, oldArchive)
	newTag3Raw := thcEncodeAuthority(t, newTag3)
	newTag4Raw := thcEncodeAuthority(t, newTag4)

	if admitted, oldErr, newErr := treeImageAdmitHistoryCompleteRawPairV1(3, oldRaw, newTag3Raw); !admitted || oldErr != nil || newErr != nil {
		t.Fatalf("valid Tag 3 raw pair rejected: (%v, %v, %v)", admitted, oldErr, newErr)
	}
	if admitted, oldErr, newErr := treeImageAdmitHistoryCompleteRawPairV1(4, oldRaw, newTag4Raw); !admitted || oldErr != nil || newErr != nil {
		t.Fatalf("valid Tag 4 raw pair rejected: (%v, %v, %v)", admitted, oldErr, newErr)
	}
	if cur, lag, prof, ok := treeImageHCReplayTargetV1(oldRaw); !ok || cur != 3 || lag != 4 || prof != StorageProfileArchiveV1 {
		t.Fatalf("treeImageHCReplayTargetV1 = (%d, %d, %d, %v), want (3, 4, %d, true)", cur, lag, prof, ok, StorageProfileArchiveV1)
	}
	if _, _, _, ok := treeImageHCReplayTargetV1([]byte{1, 2}); ok {
		t.Fatal("malformed bytes unexpectedly yielded replay target")
	}
	if admitted, oldErr, newErr := treeImageAdmitHistoryCompleteRawPairV1(3, []byte{1, 2}, newTag3Raw); admitted || oldErr == nil || newErr != nil {
		t.Fatalf("corrupt oldRaw = (%v, %v, %v), want oldErr != nil", admitted, oldErr, newErr)
	}
	if admitted, oldErr, newErr := treeImageAdmitHistoryCompleteRawPairV1(3, oldRaw, []byte{1, 2}); admitted || oldErr != nil || newErr == nil {
		t.Fatalf("corrupt newRaw = (%v, %v, %v), want newErr != nil", admitted, oldErr, newErr)
	}
	if !treeImageAdmitHCEnvelopeV1(3, oldArchive, intent.Payload, newTag3, intent.Payload) {
		t.Fatal("valid Tag 3 envelope rejected")
	}
	if !treeImageAdmitHCEnvelopeV1(4, oldArchive, intent.Payload, newTag4, intent.Payload) {
		t.Fatal("valid Tag 4 envelope rejected")
	}
	if allocs := testing.AllocsPerRun(20, func() {
		admitted, oldErr, newErr := treeImageAdmitHistoryCompleteRawPairV1(3, oldRaw, newTag3Raw)
		if !admitted || oldErr != nil || newErr != nil {
			t.Fatalf("zero-alloc raw pair check failed: (%v, %v, %v)", admitted, oldErr, newErr)
		}
	}); allocs != 0 {
		t.Fatalf("treeImageAdmitHistoryCompleteRawPairV1 allocs = %v, want 0", allocs)
	}

	p1, p2 := StorageProfilePrunedV1, StorageProfileArchiveV1
	if !treeImageSamePtr(&p1, &p1) || treeImageSamePtr(&p1, &p2) {
		t.Fatal("treeImageSamePtr mismatch")
	}
	ib1 := &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	ib2 := &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("TX_ERR_SIG_INVALID")}
	if !treeImageSameInvalidBranch(ib1, ib1) || treeImageSameInvalidBranch(ib1, ib2) || treeImageSameInvalidBranch(ib1, nil) {
		t.Fatal("treeImageSameInvalidBranch mismatch")
	}

	ibOld := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, intent)
	ibOld.Authority.ExcludedInvalidBranch = ib1
	ibNewSame := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent)
	ibNewSame.Authority.ExcludedInvalidBranch = &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	ibNewDiff := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent)
	ibNewDiff.Authority.ExcludedInvalidBranch = ib2
	if admitted, oldErr, newErr := treeImageAdmitHistoryCompleteRawPairV1(3, thcEncodeAuthority(t, ibOld), thcEncodeAuthority(t, ibNewSame)); !admitted || oldErr != nil || newErr != nil {
		t.Fatalf("matching ExcludedInvalidBranch = (%v, %v, %v), want (true, nil, nil)", admitted, oldErr, newErr)
	}
	if admitted, oldErr, newErr := treeImageAdmitHistoryCompleteRawPairV1(3, thcEncodeAuthority(t, ibOld), thcEncodeAuthority(t, ibNewDiff)); admitted || oldErr != nil || newErr != nil {
		t.Fatalf("mismatched ExactConsensusError = (%v, %v, %v), want (false, nil, nil)", admitted, oldErr, newErr)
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
		{"non-replay old authority", 3, func() TreeAuthorityV1 {
			a := oldArchive
			a.Authority.Phase = StoragePhaseNoneV1
			a.Authority.Lifecycle = StorageLifecycleStableV1
			a.Authority.Replay = nil
			a.SourceKind = TreeSourceNoneV1
			a.TargetLagGenerationID = 0
			a.Progress = TreeProgressV1{}
			return a
		}(), func(a *TreeAuthorityV1) {}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cand := tc.oldA
			if tc.tag == 4 {
				cand.Progress.Kind = TreeProgressCompleteV1
			}
			tc.mutate(&cand)
			var oldCarrier, newCarrier []byte
			if tc.oldA.SourceIntent != nil {
				oldCarrier = tc.oldA.SourceIntent.Payload
			}
			if cand.SourceIntent != nil {
				newCarrier = cand.SourceIntent.Payload
			}
			if treeImageAdmitHCEnvelopeV1(tc.tag, tc.oldA, oldCarrier, cand, newCarrier) {
				t.Fatalf("case %s unexpectedly admitted", tc.name)
			}
		})
	}
}

func TestTreeImageHistoryCompleteLawEvidenceInspection(t *testing.T) {
	evRaw, _ := thcEvidenceLit(t)
	if allocs := testing.AllocsPerRun(20, func() {
		ev, err := inspectTreeEvidenceV1(evRaw)
		if err != nil || len(ev.Payload) != 1 || ev.Payload[0] != 0xaa {
			t.Fatalf("inspectTreeEvidenceV1 failed: (%+v, %v)", ev, err)
		}
	}); allocs != 0 {
		t.Fatalf("inspectTreeEvidenceV1 allocs = %v, want 0", allocs)
	}
	copied, err := DecodeTreeEvidenceV1(evRaw)
	if err != nil {
		t.Fatalf("DecodeTreeEvidenceV1: %v", err)
	}
	mutated := bytes.Clone(evRaw)
	inspected, err := inspectTreeEvidenceV1(mutated)
	if err != nil {
		t.Fatalf("inspectTreeEvidenceV1(mutated): %v", err)
	}
	mutated[len(mutated)-1] ^= 0xff
	if inspected.Payload[0] != 0x55 || copied.Payload[0] != 0xaa {
		t.Fatalf("aliasing/cloning mismatch: inspected=%x copied=%x", inspected.Payload, copied.Payload)
	}
	for _, bad := range [][]byte{
		evRaw[:53],
		append([]byte{2}, evRaw[1:]...),
		func() []byte {
			b := bytes.Clone(evRaw)
			b[len(b)-2] = 0 // zero u32 payload length while trailing byte remains
			return b
		}(),
		func() []byte {
			b := bytes.Clone(evRaw)
			b[len(b)-2] = 2 // u32 payload length exceeds remaining bytes
			return b
		}(),
	} {
		if _, err := inspectTreeEvidenceV1(bad); err == nil {
			t.Fatalf("expected error for malformed evidence len=%d", len(bad))
		}
		if _, err := DecodeTreeEvidenceV1(bad); err == nil {
			t.Fatalf("expected DecodeTreeEvidenceV1 error for len=%d", len(bad))
		}
	}
}

func TestTreeImageHistoryCompleteLawStream(t *testing.T) {
	dbID := [32]byte{7}

	runStream := func(tag uint8, profile StorageProfileV1, limit uint64, recs []treeImageRecordLaw) (int, error) {
		st := newTreeImageHCStreamLaw(tag, dbID, 3, 4, profile, limit)
		for i, rec := range recs {
			if err := st.admitRecord(rec); err != nil {
				return i, err
			}
		}
		return -1, st.finish()
	}

	if idx, err := runStream(3, StorageProfileArchiveV1, 8, thcTag3Records(0x11, 4, false)); err != nil {
		t.Fatalf("valid Tag 3 stream failed at %d: %v", idx, err)
	}
	if idx, err := runStream(4, StorageProfileArchiveV1, 8, thcTag4Records(t, dbID, 0x22, true)); err != nil {
		t.Fatalf("valid Tag 4 ARCHIVE stream failed at %d: %v", idx, err)
	}
	if idx, err := runStream(4, StorageProfilePrunedV1, 8, thcTag4Records(t, dbID, 0x33, false)); err != nil {
		t.Fatalf("valid Tag 4 PRUNED stream failed at %d: %v", idx, err)
	}

	_, h22 := thcHeaderAndHash(0x22)
	_, evID := thcEvidenceLit(t)

	badBijection := thcTag3Records(0x11, 4, false)
	badBijection[1].rows[2].literal = thcHeightVal(99)
	badRole := thcTag4Records(t, dbID, 0x22, true)
	badRole[2].rows[1].literal = thcBindingLit(t, dbID, h22, TreeOriginalCurrentV1, evID)
	badCurRole := thcTag4Records(t, dbID, 0x22, true)
	badCurRole[2].rows[0].literal = thcBindingLit(t, dbID, h22, TreeOriginalLagV1, evID)
	badEv := thcTag4Records(t, dbID, 0x22, true)
	badEv[3].rows[0].key = append([]byte{0x12}, make([]byte, 32)...)

	// Valid 0x12 evidence passing SHA3 ValidateTreeRow but differing from 0x11 EvidenceID.
	otherEvRaw, err := (TreeEvidenceV1{OriginalDatabaseID: [32]byte{9}, OriginalCurrentID: 11, OriginalLagID: 12, Payload: []byte{0xbb}}).Encode()
	if err != nil {
		t.Fatalf("encode other evidence: %v", err)
	}
	otherEvHash := sha3.Sum256(otherEvRaw)
	badEvIDMatchSHA := thcTag4Records(t, dbID, 0x22, true)
	badEvIDMatchSHA[3].rows[0].key = append([]byte{0x12}, otherEvHash[:]...)
	badEvIDMatchSHA[3].rows[0].literal = otherEvRaw

	// Keep 0x12 key == sha3(literal) == 0x11 EvidenceID while varying origin fields individually.
	makeEvMismatch := func(ev TreeEvidenceV1) []treeImageRecordLaw {
		raw, err := ev.Encode()
		if err != nil {
			t.Fatalf("encode mismatch evidence: %v", err)
		}
		h := sha3.Sum256(raw)
		recs := thcTag4Records(t, dbID, 0x22, true)
		recs[2].rows[0].literal = thcBindingLit(t, dbID, h22, TreeOriginalCurrentV1, h)
		recs[2].rows[1].literal = thcBindingLit(t, dbID, h22, TreeOriginalLagV1, h)
		recs[3].rows[0].key = append([]byte{0x12}, h[:]...)
		recs[3].rows[0].literal = raw
		return recs
	}
	badEvDB := makeEvMismatch(TreeEvidenceV1{OriginalDatabaseID: [32]byte{88}, OriginalCurrentID: 11, OriginalLagID: 12, Payload: []byte{0xaa}})
	badEvCur := makeEvMismatch(TreeEvidenceV1{OriginalDatabaseID: [32]byte{9}, OriginalCurrentID: 99, OriginalLagID: 12, Payload: []byte{0xaa}})
	badEvLag := makeEvMismatch(TreeEvidenceV1{OriginalDatabaseID: [32]byte{9}, OriginalCurrentID: 11, OriginalLagID: 99, Payload: []byte{0xaa}})

	// Vary ImportedBase fields between CUR and LAG 0x11 bindings.
	makePairBindMismatch := func(edit func(*RootBindingV1)) []treeImageRecordLaw {
		recs := thcTag4Records(t, dbID, 0x22, true)
		b := thcBindingStruct(dbID, h22, TreeOriginalLagV1, evID)
		edit(&b)
		recs[2].rows[1].literal = thcEncodeBinding(t, b)
		return recs
	}
	badBindOrigDB := makePairBindMismatch(func(b *RootBindingV1) { b.Assurance.Import.OriginalDatabaseID = [32]byte{55} })
	badBindOrigCur := makePairBindMismatch(func(b *RootBindingV1) { b.Assurance.Import.OriginalCurrentID = 55 })
	badBindOrigLag := makePairBindMismatch(func(b *RootBindingV1) { b.Assurance.Import.OriginalLagID = 55 })
	badBindEvID := makePairBindMismatch(func(b *RootBindingV1) { b.Assurance.Import.EvidenceID = [32]byte{55} })
	badBindDigest := makePairBindMismatch(func(b *RootBindingV1) { b.RootDigest[0] ^= 0xff })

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
	shortMetaPair := thcTag4Records(t, dbID, 0x22, true)
	shortMetaPair[1].rows[0].key = []byte{0x00}
	shortMetaPair[1].rows[0].literal = TreeSchemaVersionValue()
	shortMetaPair[1].rows[1].key = []byte{0x00}
	shortMetaPair[1].rows[1].literal = TreeSchemaVersionValue()

	duplicateQuartet := thcTag3Records(0x11, 4, false)
	_, h12 := thcHeaderAndHash(0x12)
	duplicateQuartet = append([]treeImageRecordLaw{duplicateQuartet[0], duplicateQuartet[1], thcQuartetRecord(2, h12, false)}, duplicateQuartet[2:]...)
	tag3Kind1 := []treeImageRecordLaw{thcTag4Records(t, dbID, 0x22, true)[1]}
	tag3HeaderBeforeQuartet := thcTag3Records(0x11, 4, false)[2:3]
	tag3DuplicateHeader := append(thcTag3Records(0x11, 4, false)[:3], thcTag3Records(0x11, 4, false)[2])
	tag4BodyKind3 := append(thcTag4Records(t, dbID, 0x22, true), thcTag3Records(0x22, 4, false)[3])
	tag3PresentQuartet := thcTag3Records(0x11, 4, false)
	tag3PresentQuartet[1] = thcQuartetRecord(1, h12, true)

	cases := []struct {
		name    string
		tag     uint8
		profile StorageProfileV1
		limit   uint64
		recs    []treeImageRecordLaw
		failIdx int
		wantErr error
	}{
		{"unknown kind 5", 3, StorageProfileArchiveV1, 8, []treeImageRecordLaw{{kind: 5}}, 0, errTreeImageInvalid},
		{"record limit exceeded", 3, StorageProfileArchiveV1, 2, thcTag3Records(0x11, 4, false), 2, errTreeImageBound},
		{"bijection mismatch", 3, StorageProfileArchiveV1, 8, badBijection, 1, errTreeImageInvalid},
		{"duplicate original role lag", 4, StorageProfileArchiveV1, 8, badRole, 2, errTreeImageInvalid},
		{"wrong original role cur", 4, StorageProfileArchiveV1, 8, badCurRole, 2, errTreeImageInvalid},
		{"mismatched evidence id", 4, StorageProfileArchiveV1, 8, badEv, 3, errTreeImageInvalid},
		{"valid 0x12 hash mismatched 0x11 evidence id", 4, StorageProfileArchiveV1, 8, badEvIDMatchSHA, 3, errTreeImageInvalid},
		{"out of order lead", 3, StorageProfileArchiveV1, 8, outOfOrder, 3, errTreeImageInvalid},
		{"non-nil empty unused slot", 3, StorageProfileArchiveV1, 8, nonZeroSlot, 2, errTreeImageInvalid},
		{"tag 4 counter absent flag", 4, StorageProfileArchiveV1, 8, badCounterFlag, 1, errTreeImageInvalid},
		{"tag 4 binding present flag", 4, StorageProfileArchiveV1, 8, badBindingFlag, 2, errTreeImageInvalid},
		{"tag 4 wrong counter gen", 4, StorageProfileArchiveV1, 8, badPairGen, 1, errTreeImageInvalid},
		{"tag 4 unequal counter literals", 4, StorageProfileArchiveV1, 8, badCounterDiff, 1, errTreeImageInvalid},
		{"tag 4 mismatched binding digest", 4, StorageProfileArchiveV1, 8, badBindDigest, 2, errTreeImageInvalid},
		{"tag 4 binding original database mismatch", 4, StorageProfileArchiveV1, 8, badBindOrigDB, 2, errTreeImageInvalid},
		{"tag 4 binding original current mismatch", 4, StorageProfileArchiveV1, 8, badBindOrigCur, 2, errTreeImageInvalid},
		{"tag 4 binding original lag mismatch", 4, StorageProfileArchiveV1, 8, badBindOrigLag, 2, errTreeImageInvalid},
		{"tag 4 binding evidence id mismatch", 4, StorageProfileArchiveV1, 8, badBindEvID, 2, errTreeImageInvalid},
		{"tag 4 evidence original database mismatch", 4, StorageProfileArchiveV1, 8, badEvDB, 3, errTreeImageInvalid},
		{"tag 4 evidence original current mismatch", 4, StorageProfileArchiveV1, 8, badEvCur, 3, errTreeImageInvalid},
		{"tag 4 evidence original lag mismatch", 4, StorageProfileArchiveV1, 8, badEvLag, 3, errTreeImageInvalid},
		{"tag 4 short 1-byte meta pair", 4, StorageProfileArchiveV1, 8, shortMetaPair, 1, errTreeImageInvalid},
		{"tag 3 missing body", 3, StorageProfileArchiveV1, 8, thcTag3Records(0x11, 4, false)[:3], -1, errTreeImageInvalid},
		{"tag 3 duplicate quartet", 3, StorageProfileArchiveV1, 8, duplicateQuartet, 2, errTreeImageInvalid},
		{"tag 3 present quartet", 3, StorageProfileArchiveV1, 8, tag3PresentQuartet, 1, errTreeImageInvalid},
		{"tag 3 rejects kind 1", 3, StorageProfileArchiveV1, 8, tag3Kind1, 0, errTreeImageInvalid},
		{"tag 3 header before quartet", 3, StorageProfileArchiveV1, 8, tag3HeaderBeforeQuartet, 0, errTreeImageInvalid},
		{"tag 3 duplicate header", 3, StorageProfileArchiveV1, 8, tag3DuplicateHeader, 3, errTreeImageInvalid},
		{"tag 4 rejects rank 4 body kind 3", 4, StorageProfileArchiveV1, 8, tag4BodyKind3, 6, errTreeImageInvalid},
		{"tag 4 missing evidence", 4, StorageProfileArchiveV1, 8, thcTag4Records(t, dbID, 0x22, true)[:3], -1, errTreeImageInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idx, err := runStream(tc.tag, tc.profile, tc.limit, tc.recs)
			if idx != tc.failIdx || !errors.Is(err, tc.wantErr) {
				t.Fatalf("got (%d, %v), want (%d, %v)", idx, err, tc.failIdx, tc.wantErr)
			}
		})
	}
}
