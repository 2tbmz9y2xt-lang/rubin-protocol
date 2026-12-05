package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"testing"
)

func thcMaxEvRecs(t *testing.T, dbID, hash [32]byte) ([]byte, []byte, []treeImageRecordLaw) {
	t.Helper()
	raw, err := (TreeEvidenceV1{OriginalDatabaseID: [32]byte{9}, OriginalCurrentID: 11, OriginalLagID: 12, Payload: bytes.Repeat([]byte{0xab}, MaxMetadataBytes-53)}).Encode()
	if err != nil || len(raw) != MaxMetadataBytes {
		t.Fatalf("encode 1 MiB evidence = (%d, %v), want %d", len(raw), err, MaxMetadataBytes)
	}
	h := sha3.Sum256(raw)
	evKey := append([]byte{0x12}, h[:]...)
	recs := thcTag4Records(t, dbID, 0x22, false)
	recs[2].rows[0].literal = thcBindingLit(t, dbID, hash, TreeOriginalCurrentV1, h)
	recs[2].rows[1].literal = thcBindingLit(t, dbID, hash, TreeOriginalLagV1, h)
	recs[3].rows[0].key, recs[3].rows[0].literal = evKey, raw
	return raw, evKey, recs
}

func thcReplayAuthority(profile StorageProfileV1, progress TreeProgressKindV1, payload []byte, intent *TreeSourceIntentV1) TreeAuthorityV1 {
	return TreeAuthorityV1{
		Authority: StorageAuthorityV1{
			Version: 1, ActiveProfile: profile, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: StoragePhaseReplayV1, Lifecycle: StorageLifecycleRecoveryRequiredV1,
			Replay: &ReplayV1{
				TargetProfile: profile, TargetGenerationID: 3,
				Target: RecoveryTargetV1{ChainID: [32]byte{2}, GenesisHash: [32]byte{3}, TipHash: [32]byte{1}, TipHeight: 1, CumulativeChainwork: [40]byte{39: 1}},
			},
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: TreeSourceImageV1,
		Progress: TreeProgressV1{Kind: progress, Payload: payload}, SourceIntent: intent,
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

func thcBindingStruct(dbID, hash [32]byte, role TreeOriginalRoleV1, evID [32]byte) RootBindingV1 {
	return RootBindingV1{
		DatabaseID: dbID, CommitmentVersion: 1, ChainID: [32]byte{2}, GenesisHash: [32]byte{3},
		Endpoint:   TreeEndpointV1{Kind: TreeEndpointAppliedV1, Height: 1, BlockHash: hash, CumulativeChainwork: [40]byte{39: 1}},
		RootDigest: [32]byte{4}, Top: TreeTopV1{Kind: TreeTopEmptyV1},
		Assurance: TreeAssuranceV1{
			Kind:   TreeAssuranceImportedBaseV1,
			Import: &TreeImportReferenceV1{OriginalDatabaseID: [32]byte{9}, OriginalCurrentID: 11, OriginalLagID: 12, OriginalRole: role, EvidenceID: evID},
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
	oldRaw, newTag3Raw, newTag4Raw := thcEncodeAuthority(t, oldArchive), thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent)), thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{3}, intent))
	newTag3, newTag4 := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent), thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{3}, intent)

	if admitted, oldErr := treeImageAdmitHistoryCompleteRawPairV1(3, oldRaw, newTag3Raw); !admitted || oldErr != nil {
		t.Fatalf("valid Tag 3 raw pair rejected: (%v, %v)", admitted, oldErr)
	}
	if admitted, oldErr := treeImageAdmitHistoryCompleteRawPairV1(4, oldRaw, newTag4Raw); !admitted || oldErr != nil {
		t.Fatalf("valid Tag 4 raw pair rejected: (%v, %v)", admitted, oldErr)
	}
	if cur, lag, prof, ok := treeImageHCReplayTargetV1(oldRaw); !ok || cur != 3 || lag != 4 || prof != StorageProfileArchiveV1 {
		t.Fatalf("treeImageHCReplayTargetV1 = (%d, %d, %d, %v), want (3, 4, %d, true)", cur, lag, prof, ok, StorageProfileArchiveV1)
	}
	if _, _, _, ok := treeImageHCReplayTargetV1([]byte{1, 2}); ok {
		t.Fatal("malformed bytes unexpectedly yielded replay target")
	}
	if admitted, oldErr := treeImageAdmitHistoryCompleteRawPairV1(3, []byte{1, 2}, newTag3Raw); admitted || oldErr == nil {
		t.Fatalf("corrupt oldRaw = (%v, %v), want oldErr != nil", admitted, oldErr)
	}
	if admitted, oldErr := treeImageAdmitHistoryCompleteRawPairV1(3, oldRaw, []byte{1, 2}); admitted || oldErr != nil {
		t.Fatalf("corrupt newRaw = (%v, %v), want (false, nil)", admitted, oldErr)
	}
	if !treeImageAdmitHCEnvelopeV1(3, oldArchive, intent.Payload, newTag3, intent.Payload) {
		t.Fatal("valid Tag 3 envelope rejected")
	}
	if !treeImageAdmitHCEnvelopeV1(4, oldArchive, intent.Payload, newTag4, intent.Payload) {
		t.Fatal("valid Tag 4 envelope rejected")
	}
	if allocs := testing.AllocsPerRun(20, func() {
		admitted, oldErr := treeImageAdmitHistoryCompleteRawPairV1(3, oldRaw, newTag3Raw)
		if !admitted || oldErr != nil {
			t.Fatalf("zero-alloc raw pair check failed: (%v, %v)", admitted, oldErr)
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
	if admitted, oldErr := treeImageAdmitHistoryCompleteRawPairV1(3, thcEncodeAuthority(t, ibOld), thcEncodeAuthority(t, ibNewSame)); !admitted || oldErr != nil {
		t.Fatalf("matching ExcludedInvalidBranch = (%v, %v), want (true, nil)", admitted, oldErr)
	}
	if admitted, oldErr := treeImageAdmitHistoryCompleteRawPairV1(3, thcEncodeAuthority(t, ibOld), thcEncodeAuthority(t, ibNewDiff)); admitted || oldErr != nil {
		t.Fatalf("mismatched ExactConsensusError = (%v, %v), want (false, nil)", admitted, oldErr)
	}

	cloneReplay := func(a *TreeAuthorityV1) *ReplayV1 {
		r := *a.Authority.Replay
		a.Authority.Replay = &r
		return &r
	}
	cases := []struct {
		name   string
		tag    uint8
		oldA   TreeAuthorityV1
		mutate func(*TreeAuthorityV1)
	}{
		{"tag 3 pruned profile", 3, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressPartialV1, []byte{1}, nil), func(*TreeAuthorityV1) {}},
		{"tag 3 complete progress", 3, oldArchive, func(a *TreeAuthorityV1) { a.Progress.Kind = TreeProgressCompleteV1 }},
		{"tag 4 partial progress", 4, oldArchive, func(a *TreeAuthorityV1) { a.Progress.Kind = TreeProgressPartialV1 }},
		{"mutated source intent", 3, oldArchive, func(a *TreeAuthorityV1) {
			a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{9}}
		}},
		{"dropped source intent", 4, oldArchive, func(a *TreeAuthorityV1) { a.SourceIntent = nil }},
		{"nonzero replay cursor", 3, func() TreeAuthorityV1 {
			a := oldArchive
			cloneReplay(&a).Cursor = ReplayCursorV1{Height: 1, BlockHash: [32]byte{1}}
			return a
		}(), func(*TreeAuthorityV1) {}},
		{"new replay target profile", 3, oldArchive, func(a *TreeAuthorityV1) { cloneReplay(a).TargetProfile = StorageProfilePrunedV1 }},
		{"new replay target generation", 3, oldArchive, func(a *TreeAuthorityV1) { cloneReplay(a).TargetGenerationID = 99 }},
		{"new replay target tip", 3, oldArchive, func(a *TreeAuthorityV1) { cloneReplay(a).Target.TipHeight = 99 }},
		{"new replay cursor", 3, oldArchive, func(a *TreeAuthorityV1) { cloneReplay(a).Cursor = ReplayCursorV1{Height: 1, BlockHash: [32]byte{1}} }},
		{"changed lag generation", 3, oldArchive, func(a *TreeAuthorityV1) { a.LagGenerationID = 9 }},
		{"changed target lag generation", 3, oldArchive, func(a *TreeAuthorityV1) { a.TargetLagGenerationID = 9 }},
		{"changed B counter", 4, oldArchive, func(a *TreeAuthorityV1) { a.Authority.B = 1 }},
		{"wrong tag 2", 2, oldArchive, func(*TreeAuthorityV1) {}},
		{"old in complete progress", 4, func() TreeAuthorityV1 { a := oldArchive; a.Progress.Kind = TreeProgressCompleteV1; return a }(), func(*TreeAuthorityV1) {}},
		{"old in genesis replay", 3, func() TreeAuthorityV1 { a := oldArchive; a.SourceKind = TreeSourceGenesisReplayV1; return a }(), func(*TreeAuthorityV1) {}},
		{"non-replay old authority", 3, func() TreeAuthorityV1 {
			a := oldArchive
			a.Authority.Phase, a.Authority.Lifecycle, a.Authority.Replay = StoragePhaseNoneV1, StorageLifecycleStableV1, nil
			a.SourceKind, a.TargetLagGenerationID, a.Progress = TreeSourceNoneV1, 0, TreeProgressV1{}
			return a
		}(), func(*TreeAuthorityV1) {}},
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
	mutateEv := func(v byte) []byte { b := bytes.Clone(evRaw); b[len(b)-2] = v; return b }
	for _, bad := range [][]byte{
		evRaw[:53],
		append([]byte{2}, evRaw[1:]...),
		mutateEv(0),
		mutateEv(2),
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

	_, h11 := thcHeaderAndHash(0x11)
	_, h12 := thcHeaderAndHash(0x12)
	_, h22 := thcHeaderAndHash(0x22)
	_, h99 := thcHeaderAndHash(0x99)
	_, evID := thcEvidenceLit(t)

	mut3 := func(edit func([]treeImageRecordLaw)) []treeImageRecordLaw {
		r := thcTag3Records(0x11, 4, false)
		edit(r)
		return r
	}
	mut4 := func(edit func([]treeImageRecordLaw)) []treeImageRecordLaw {
		r := thcTag4Records(t, dbID, 0x22, true)
		edit(r)
		return r
	}
	makeEvMismatch := func(origDB [32]byte, cur, lag uint64) []treeImageRecordLaw {
		raw, err := (TreeEvidenceV1{OriginalDatabaseID: origDB, OriginalCurrentID: cur, OriginalLagID: lag, Payload: []byte{0xaa}}).Encode()
		if err != nil {
			t.Fatalf("encode mismatch evidence: %v", err)
		}
		h := sha3.Sum256(raw)
		return mut4(func(recs []treeImageRecordLaw) {
			recs[2].rows[0].literal = thcBindingLit(t, dbID, h22, TreeOriginalCurrentV1, h)
			recs[2].rows[1].literal = thcBindingLit(t, dbID, h22, TreeOriginalLagV1, h)
			recs[3].rows[0].key, recs[3].rows[0].literal = append([]byte{0x12}, h[:]...), raw
		})
	}
	makePairBindMismatch := func(edit func(*RootBindingV1)) []treeImageRecordLaw {
		return mut4(func(recs []treeImageRecordLaw) {
			b := thcBindingStruct(dbID, h22, TreeOriginalLagV1, evID)
			edit(&b)
			recs[2].rows[1].literal = thcEncodeBinding(t, b)
		})
	}
	makeBothBindMismatch := func(edit func(*RootBindingV1, TreeOriginalRoleV1)) []treeImageRecordLaw {
		return mut4(func(recs []treeImageRecordLaw) {
			for idx, role := range [2]TreeOriginalRoleV1{TreeOriginalCurrentV1, TreeOriginalLagV1} {
				b := thcBindingStruct(dbID, h22, role, evID)
				edit(&b, role)
				recs[2].rows[idx].literal = thcEncodeBinding(t, b)
			}
		})
	}
	otherEvRaw, err := (TreeEvidenceV1{OriginalDatabaseID: [32]byte{9}, OriginalCurrentID: 11, OriginalLagID: 12, Payload: []byte{0xbb}}).Encode()
	if err != nil {
		t.Fatalf("encode other evidence: %v", err)
	}
	otherEvHash := sha3.Sum256(otherEvRaw)
	t4Base := thcTag4Records(t, dbID, 0x22, true)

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
		{"bijection r0 wrong gen", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[0].key = thcRank2Key(9, 1) }), 1, errTreeImageInvalid},
		{"bijection r1 wrong gen", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[1].key = thcRank2Key(9, 1) }), 1, errTreeImageInvalid},
		{"bijection r2 wrong gen", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[2].key = thcRank7Key(9, h11) }), 1, errTreeImageInvalid},
		{"bijection r3 wrong gen", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[3].key = thcRank7Key(9, h11) }), 1, errTreeImageInvalid},
		{"bijection r1 height mismatch", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[1].key = thcRank2Key(4, 2) }), 1, errTreeImageInvalid},
		{"bijection r1 literal mismatch", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[1].literal = thcRank2Val(h12, [32]byte{9}) }), 1, errTreeImageInvalid},
		{"bijection r2 hash mismatch", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[2].key = thcRank7Key(3, h99) }), 1, errTreeImageInvalid},
		{"bijection r3 hash mismatch", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[3].key = thcRank7Key(4, h99) }), 1, errTreeImageInvalid},
		{"bijection r2 height mismatch", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[2].literal = thcHeightVal(99) }), 1, errTreeImageInvalid},
		{"bijection r3 height mismatch", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[3].literal = thcHeightVal(99) }), 1, errTreeImageInvalid},
		{"mixed presence in quartet", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[1].beforePresent = true }), 1, errTreeImageInvalid},
		{"mixed presence in quartet r2", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[2].beforePresent = true }), 1, errTreeImageInvalid},
		{"mixed presence in quartet r3", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].rows[3].beforePresent = true }), 1, errTreeImageInvalid},
		{"tag 4 archive absent quartet", 4, StorageProfileArchiveV1, 8, thcTag4Records(t, dbID, 0x22, false), 4, errTreeImageInvalid},
		{"duplicate original role lag", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) {
			r[2].rows[1].literal = thcBindingLit(t, dbID, h22, TreeOriginalCurrentV1, evID)
		}), 2, errTreeImageInvalid},
		{"wrong original role cur", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) {
			r[2].rows[0].literal = thcBindingLit(t, dbID, h22, TreeOriginalLagV1, evID)
		}), 2, errTreeImageInvalid},
		{"tag 4 binding wrong databaseID", 4, StorageProfileArchiveV1, 8, makeBothBindMismatch(func(b *RootBindingV1, _ TreeOriginalRoleV1) { b.DatabaseID = [32]byte{88} }), 2, errTreeImageInvalid},
		{"tag 4 binding non-applied endpoint", 4, StorageProfileArchiveV1, 8, makeBothBindMismatch(func(b *RootBindingV1, _ TreeOriginalRoleV1) {
			b.Endpoint, b.RootDigest = TreeEndpointV1{Kind: TreeEndpointPreGenesisV1}, sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00"))
		}), 2, errTreeImageInvalid},
		{"tag 4 binding non-imported-base", 4, StorageProfileArchiveV1, 8, makeBothBindMismatch(func(b *RootBindingV1, _ TreeOriginalRoleV1) {
			b.Assurance = TreeAssuranceV1{Kind: TreeAssuranceFullHistoryV1}
		}), 2, errTreeImageInvalid},
		{"tag 4 binding chainID mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(func(b *RootBindingV1) { b.ChainID = [32]byte{88} }), 2, errTreeImageInvalid},
		{"tag 4 binding genesisHash mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(func(b *RootBindingV1) { b.GenesisHash = [32]byte{88} }), 2, errTreeImageInvalid},
		{"tag 4 binding endpoint mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(func(b *RootBindingV1) { b.Endpoint.Height = 99 }), 2, errTreeImageInvalid},
		{"tag 4 binding top mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(func(b *RootBindingV1) {
			b.Top = TreeTopV1{Kind: TreeTopLeafV1, Node: &TreeNodeIDV1{Kind: TreeNodeLeafV1, Depth: 288}}
		}), 2, errTreeImageInvalid},
		{"tag 4 binding top node mismatch", 4, StorageProfileArchiveV1, 8, makeBothBindMismatch(func(b *RootBindingV1, role TreeOriginalRoleV1) {
			b.Top = TreeTopV1{Kind: TreeTopLeafV1, Node: &TreeNodeIDV1{Kind: TreeNodeLeafV1, Depth: 288, RoutingKey: [36]byte{byte(role)}}}
		}), 2, errTreeImageInvalid},
		{"mismatched evidence id", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) { r[3].rows[0].key = append([]byte{0x12}, make([]byte, 32)...) }), 3, errTreeImageInvalid},
		{"valid 0x12 hash mismatched 0x11 evidence id", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) {
			r[3].rows[0].key, r[3].rows[0].literal = append([]byte{0x12}, otherEvHash[:]...), otherEvRaw
		}), 3, errTreeImageInvalid},
		{"out of order lead", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[2], r[3] = r[3], r[2] }), 3, errTreeImageInvalid},
		{"non-nil empty unused slot", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[2].rows[1].key = []byte{} }), 2, errTreeImageInvalid},
		{"tag 4 counter absent flag", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) { r[1].rows[0].beforePresent = false }), 1, errTreeImageInvalid},
		{"tag 4 lag counter absent flag", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) { r[1].rows[1].beforePresent = false }), 1, errTreeImageInvalid},
		{"tag 4 binding present flag", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) { r[2].rows[0].beforePresent = true }), 2, errTreeImageInvalid},
		{"tag 4 lag binding present flag", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) { r[2].rows[1].beforePresent = true }), 2, errTreeImageInvalid},
		{"tag 4 wrong counter gen", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) { r[1].rows[0].key = thcMetaKey(0x10, 99) }), 1, errTreeImageInvalid},
		{"tag 4 wrong lag counter gen", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) { r[1].rows[1].key = thcMetaKey(0x10, 99) }), 1, errTreeImageInvalid},
		{"tag 4 wrong lag binding gen", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) { r[2].rows[1].key = thcMetaKey(0x11, 99) }), 2, errTreeImageInvalid},
		{"tag 4 unequal counter literals", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) { r[1].rows[1].literal = append(make([]byte, 15), 1) }), 1, errTreeImageInvalid},
		{"tag 4 mismatched binding digest", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(func(b *RootBindingV1) { b.RootDigest[0] ^= 0xff }), 2, errTreeImageInvalid},
		{"tag 4 binding original database mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(func(b *RootBindingV1) { b.Assurance.Import.OriginalDatabaseID = [32]byte{55} }), 2, errTreeImageInvalid},
		{"tag 4 binding original current mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(func(b *RootBindingV1) { b.Assurance.Import.OriginalCurrentID = 55 }), 2, errTreeImageInvalid},
		{"tag 4 binding original lag mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(func(b *RootBindingV1) { b.Assurance.Import.OriginalLagID = 55 }), 2, errTreeImageInvalid},
		{"tag 4 binding evidence id mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(func(b *RootBindingV1) { b.Assurance.Import.EvidenceID = [32]byte{55} }), 2, errTreeImageInvalid},
		{"tag 4 evidence original database mismatch", 4, StorageProfileArchiveV1, 8, makeEvMismatch([32]byte{88}, 11, 12), 3, errTreeImageInvalid},
		{"tag 4 evidence original current mismatch", 4, StorageProfileArchiveV1, 8, makeEvMismatch([32]byte{9}, 99, 12), 3, errTreeImageInvalid},
		{"tag 4 evidence original lag mismatch", 4, StorageProfileArchiveV1, 8, makeEvMismatch([32]byte{9}, 11, 99), 3, errTreeImageInvalid},
		{"tag 4 short 1-byte meta pair", 4, StorageProfileArchiveV1, 8, mut4(func(r []treeImageRecordLaw) {
			for i := range 2 {
				r[1].rows[i].key, r[1].rows[i].literal = []byte{0x00}, TreeSchemaVersionValue()
			}
		}), 1, errTreeImageInvalid},
		{"tag 3 missing quartet", 3, StorageProfileArchiveV1, 8, thcTag3Records(0x11, 4, false)[:1], -1, errTreeImageInvalid},
		{"tag 3 missing header", 3, StorageProfileArchiveV1, 8, func() []treeImageRecordLaw {
			r := thcTag3Records(0x11, 4, false)
			return []treeImageRecordLaw{r[0], r[1], r[3]}
		}(), -1, errTreeImageInvalid},
		{"tag 3 header hash mismatch", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[2] = thcTag3Records(0x99, 4, false)[2] }), 2, errTreeImageInvalid},
		{"tag 3 missing body", 3, StorageProfileArchiveV1, 8, thcTag3Records(0x11, 4, false)[:3], -1, errTreeImageInvalid},
		{"tag 3 duplicate quartet", 3, StorageProfileArchiveV1, 8, func() []treeImageRecordLaw {
			r := thcTag3Records(0x11, 4, false)
			return append([]treeImageRecordLaw{r[0], r[1], thcQuartetRecord(2, h12, false)}, r[2:]...)
		}(), 2, errTreeImageInvalid},
		{"tag 3 present quartet", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1] = thcQuartetRecord(1, h12, true) }), 1, errTreeImageInvalid},
		{"tag 3 rejects kind 1", 3, StorageProfileArchiveV1, 8, []treeImageRecordLaw{t4Base[1]}, 0, errTreeImageInvalid},
		{"tag 3 header before quartet", 3, StorageProfileArchiveV1, 8, thcTag3Records(0x11, 4, false)[2:3], 0, errTreeImageInvalid},
		{"tag 3 duplicate header", 3, StorageProfileArchiveV1, 8, append(thcTag3Records(0x11, 4, false)[:3], thcTag3Records(0x11, 4, false)[2]), 3, errTreeImageInvalid},
		{"tag 4 missing counters", 4, StorageProfileArchiveV1, 8, append([]treeImageRecordLaw{t4Base[0]}, t4Base[2:]...), -1, errTreeImageInvalid},
		{"tag 4 evidence before bindings", 4, StorageProfileArchiveV1, 8, []treeImageRecordLaw{t4Base[0], t4Base[1], t4Base[3]}, 2, errTreeImageInvalid},
		{"tag 4 rejects rank 4 body kind 3", 4, StorageProfileArchiveV1, 8, append(thcTag4Records(t, dbID, 0x22, true), thcTag3Records(0x22, 4, false)[3]), 6, errTreeImageInvalid},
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

	t.Run("1 MiB 0x12 evidence validates without payload copy", func(t *testing.T) {
		maxEvRaw, evKey, recs := thcMaxEvRecs(t, dbID, h22)
		meta := TreeSchemaV1DBIs()[0]
		var benchErr error
		res := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				st := newTreeImageHCStreamLaw(4, dbID, 3, 4, StorageProfileArchiveV1, 8)
				for i, rec := range recs[:4] {
					if i == 3 && benchErr == nil {
						benchErr = ValidateTreeRow(meta, evKey, maxEvRaw)
					}
					if benchErr == nil {
						benchErr = st.admitRecord(rec)
					}
				}
			}
		})
		if benchErr != nil || res.N == 0 || res.AllocedBytesPerOp() >= 65536 {
			t.Fatalf("1 MiB 0x12 evidence bench = (err=%v, N=%d, B/op=%d)", benchErr, res.N, res.AllocedBytesPerOp())
		}
	})
}
