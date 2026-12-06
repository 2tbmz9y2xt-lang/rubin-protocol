package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"testing"
)

func thcTarget(profile StorageProfileV1) treeImageHCTargetV1 {
	_, genHash := thcGenesisHeader()
	return treeImageHCTargetV1{
		cur:         3,
		lag:         4,
		profile:     profile,
		chainID:     [32]byte{2},
		genesisHash: genHash,
	}
}

func thcGenesisHeader() ([]byte, [32]byte) {
	return thcHeaderAndHashRaw(0xfe, 2)
}

func thcWork(n uint64) [40]byte {
	var w [40]byte
	binary.BigEndian.PutUint64(w[32:], n)
	return w
}

func thcMaxEvRecs(t *testing.T, dbID [32]byte) ([]byte, []byte, []treeImageRecordLaw) {
	t.Helper()
	raw, err := (TreeEvidenceV1{OriginalDatabaseID: dbID, OriginalCurrentID: 3, OriginalLagID: 4, Payload: bytes.Repeat([]byte{0xab}, MaxMetadataBytes-53)}).Encode()
	if err != nil || len(raw) != MaxMetadataBytes {
		t.Fatalf("encode 1 MiB evidence = (%d, %v), want %d", len(raw), err, MaxMetadataBytes)
	}
	h := sha3.Sum256(raw)
	evKey := append([]byte{0x12}, h[:]...)
	recs := thcTag4ArchiveRecords(t, dbID, 0x22)
	_, hash := thcHeaderAndHash(0x22)
	recs[2].rows[0].literal = thcBindingLit(t, dbID, hash, 1, TreeOriginalCurrentV1, h)
	recs[2].rows[1].literal = thcBindingLit(t, dbID, hash, 1, TreeOriginalLagV1, h)
	recs[3].rows[0].key, recs[3].rows[0].literal = evKey, raw
	return raw, evKey, recs
}

func thcReplayAuthority(profile StorageProfileV1, progress TreeProgressKindV1, payload []byte, intent *TreeSourceIntentV1) TreeAuthorityV1 {
	_, genHash := thcGenesisHeader()
	return TreeAuthorityV1{
		Authority: StorageAuthorityV1{
			Version: 1, ActiveProfile: profile, ActiveGenerationID: 1, NextGenerationID: 5,
			Phase: StoragePhaseReplayV1, Lifecycle: StorageLifecycleRecoveryRequiredV1,
			Replay: &ReplayV1{
				TargetProfile: profile, TargetGenerationID: 3,
				Target: RecoveryTargetV1{ChainID: [32]byte{2}, GenesisHash: genHash, TipHash: [32]byte{1}, TipHeight: 1, CumulativeChainwork: thcWork(1)},
			},
		},
		LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: TreeSourceImageV1,
		Progress: TreeProgressV1{Kind: progress, Payload: payload}, SourceIntent: intent,
	}
}

func thcAuthRaw(t *testing.T, profile StorageProfileV1, progress TreeProgressKindV1, payload []byte, intent *TreeSourceIntentV1) []byte {
	t.Helper()
	return thcEncodeAuthority(t, thcReplayAuthority(profile, progress, payload, intent))
}

func thcEncodeAuthority(t *testing.T, auth TreeAuthorityV1) []byte {
	t.Helper()
	raw, err := auth.Encode()
	if err != nil {
		t.Fatalf("encode authority: %v", err)
	}
	return raw
}

func thcHeaderAndHashRaw(salt, ver byte) ([]byte, [32]byte) {
	hdr := make([]byte, 148)
	hdr[0] = ver
	hdr[140] = salt
	return hdr, sha3.Sum256(hdr)
}

func thcHeaderAndHash(salt byte) ([]byte, [32]byte) {
	return thcHeaderAndHashRaw(salt, 1)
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

func thcRank2ValWith(hash, parent [32]byte, work [40]byte) []byte {
	v := make([]byte, 104)
	copy(v[:32], hash[:])
	copy(v[32:64], parent[:])
	copy(v[64:104], work[:])
	return v
}

func thcRank2Val(hash, parent [32]byte) []byte {
	return thcRank2ValWith(hash, parent, thcWork(1))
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

func thcBindingStruct(dbID, hash [32]byte, height uint64, role TreeOriginalRoleV1, evID [32]byte) RootBindingV1 {
	_, genHash := thcGenesisHeader()
	return RootBindingV1{
		DatabaseID: dbID, CommitmentVersion: 1, ChainID: [32]byte{2}, GenesisHash: genHash,
		Endpoint:   TreeEndpointV1{Kind: TreeEndpointAppliedV1, Height: height, BlockHash: hash, CumulativeChainwork: thcWork(height + 1)},
		RootDigest: [32]byte{4}, Top: TreeTopV1{Kind: TreeTopEmptyV1},
		Assurance: TreeAssuranceV1{
			Kind:   TreeAssuranceImportedBaseV1,
			Import: &TreeImportReferenceV1{OriginalDatabaseID: dbID, OriginalCurrentID: 3, OriginalLagID: 4, OriginalRole: role, EvidenceID: evID},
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

func thcBindingLit(t *testing.T, dbID, hash [32]byte, height uint64, role TreeOriginalRoleV1, evID [32]byte) []byte {
	t.Helper()
	return thcEncodeBinding(t, thcBindingStruct(dbID, hash, height, role, evID))
}

func thcEvidenceLit(t *testing.T, dbID [32]byte) ([]byte, [32]byte) {
	t.Helper()
	ev := TreeEvidenceV1{OriginalDatabaseID: dbID, OriginalCurrentID: 3, OriginalLagID: 4, Payload: []byte{0xaa}}
	raw, err := ev.Encode()
	if err != nil {
		t.Fatalf("encode evidence: %v", err)
	}
	return raw, sha3.Sum256(raw)
}

func thcHdrRow(hash [32]byte, beforePresent bool, hdr []byte) treeImageRecordLaw {
	return treeImageRecordLaw{kind: 3, rows: [4]treeImageRowLaw{{dbi: TreeSchemaV1DBIs()[3], key: hash[:], beforePresent: beforePresent, afterKind: treeImageAfterLiteral, literal: hdr}}}
}

func thcHeaderPair(hdrA, hdrB []byte, hashA, hashB [32]byte) (treeImageRecordLaw, treeImageRecordLaw) {
	a, b := thcHdrRow(hashA, false, hdrA), thcHdrRow(hashB, false, hdrB)
	if bytes.Compare(hashB[:], hashA[:]) < 0 {
		return b, a
	}
	return a, b
}

func thcQuartetRecordWith(height uint64, hash, parent [32]byte, work [40]byte, beforePresent bool) treeImageRecordLaw {
	dbis := TreeSchemaV1DBIs()
	r2v := thcRank2ValWith(hash, parent, work)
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

func thcQuartetRecord(height uint64, hash [32]byte, beforePresent bool) treeImageRecordLaw {
	return thcQuartetRecordWith(height, hash, [32]byte{5}, thcWork(1), beforePresent)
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

func thcTag4PrefixRecords(t *testing.T, dbID, hash [32]byte, height uint64, evPresent bool) []treeImageRecordLaw {
	t.Helper()
	dbis := TreeSchemaV1DBIs()
	evRaw, evID := thcEvidenceLit(t, dbID)
	evKey := append([]byte{0x12}, evID[:]...)
	zero16 := make([]byte, 16)
	return []treeImageRecordLaw{
		{kind: 4, consulted: treeImageConsultedLaw{dbi: dbis[0], key: []byte{0}}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: dbis[0], key: thcMetaKey(0x10, 3), beforePresent: true, afterKind: treeImageAfterLiteral, literal: zero16},
			{dbi: dbis[0], key: thcMetaKey(0x10, 4), beforePresent: true, afterKind: treeImageAfterLiteral, literal: zero16},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: dbis[0], key: thcMetaKey(0x11, 3), beforePresent: false, afterKind: treeImageAfterLiteral, literal: thcBindingLit(t, dbID, hash, height, TreeOriginalCurrentV1, evID)},
			{dbi: dbis[0], key: thcMetaKey(0x11, 4), beforePresent: false, afterKind: treeImageAfterLiteral, literal: thcBindingLit(t, dbID, hash, height, TreeOriginalLagV1, evID)},
		}},
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[0], key: evKey, beforePresent: evPresent, afterKind: treeImageAfterLiteral, literal: evRaw}}},
	}
}

func thcTag4ArchiveRecords(t *testing.T, dbID [32]byte, salt byte) []treeImageRecordLaw {
	t.Helper()
	_, hash := thcHeaderAndHash(salt)
	return thcTag4PrefixRecords(t, dbID, hash, 1, false)
}

func thcTag4PrunedRecords(t *testing.T, dbID [32]byte, salt byte, quartetPresent []bool, hdrPresent bool) []treeImageRecordLaw {
	t.Helper()
	dbis := TreeSchemaV1DBIs()
	b := uint64(len(quartetPresent) - 1)
	genHdr, genHash := thcGenesisHeader()
	quartets := make([]treeImageRecordLaw, len(quartetPresent))
	headers := make([]treeImageRecordLaw, len(quartetPresent))
	var prevHash [32]byte
	for h, present := range quartetPresent {
		hdr, hash := genHdr, genHash
		if h > 0 {
			hdr, hash = thcHeaderAndHash(salt + byte(h))
		}
		quartets[h] = thcQuartetRecordWith(uint64(h), hash, prevHash, thcWork(uint64(h)+1), present)
		headers[h] = treeImageRecordLaw{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[3], key: hash[:], beforePresent: hdrPresent, afterKind: treeImageAfterLiteral, literal: hdr}}}
		prevHash = hash
	}
	recs := thcTag4PrefixRecords(t, dbID, prevHash, b, false)
	recs = append(recs, quartets...)
	slices.SortFunc(headers, func(a, b treeImageRecordLaw) int {
		return bytes.Compare(a.rows[0].key, b.rows[0].key)
	})
	return append(recs, headers...)
}

func TestTreeImageHistoryCompleteLawEnvelope(t *testing.T) {
	intent := &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{1, 2}}
	oldArchive := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, intent)
	oldRaw := thcEncodeAuthority(t, oldArchive)
	newTag3Raw := thcAuthRaw(t, StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent)
	newTag4Raw := thcAuthRaw(t, StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{3}, intent)
	newTag3 := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent)
	newTag4 := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{3}, intent)

	if admitted, oldErr := treeImageAdmitHistoryCompleteRawPairV1(3, oldRaw, newTag3Raw); !admitted || oldErr != nil {
		t.Fatalf("valid Tag 3 raw pair rejected: (%v, %v)", admitted, oldErr)
	}
	if admitted, oldErr := treeImageAdmitHistoryCompleteRawPairV1(4, oldRaw, newTag4Raw); !admitted || oldErr != nil {
		t.Fatalf("valid Tag 4 raw pair rejected: (%v, %v)", admitted, oldErr)
	}
	target, ok := treeImageHCReplayTargetV1(oldRaw)
	if !ok || target != thcTarget(StorageProfileArchiveV1) {
		t.Fatalf("treeImageHCReplayTargetV1 = (%+v, %v), want (%+v, true)", target, ok, thcTarget(StorageProfileArchiveV1))
	}
	if _, ok := treeImageHCReplayTargetV1([]byte{1, 2}); ok {
		t.Fatal("malformed bytes unexpectedly yielded replay target")
	}
	nonReplayAuth := oldArchive
	nonReplayAuth.Authority.Phase, nonReplayAuth.Authority.Lifecycle, nonReplayAuth.Authority.Replay = StoragePhaseNoneV1, StorageLifecycleStableV1, nil
	nonReplayAuth.SourceKind, nonReplayAuth.TargetLagGenerationID, nonReplayAuth.Progress, nonReplayAuth.SourceIntent = TreeSourceNoneV1, 0, TreeProgressV1{}, nil
	if _, ok := treeImageHCReplayTargetV1(thcEncodeAuthority(t, nonReplayAuth)); ok {
		t.Fatal("non-replay authority unexpectedly yielded replay target")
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
	ibDiffHeight := &InvalidBranchV1{FirstInvalidHeight: 6, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	ibDiffHash := &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{2}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	if !treeImageSameInvalidBranch(ib1, ib1) || treeImageSameInvalidBranch(ib1, ib2) ||
		treeImageSameInvalidBranch(ib1, ibDiffHeight) || treeImageSameInvalidBranch(ib1, ibDiffHash) ||
		treeImageSameInvalidBranch(ib1, nil) || treeImageSameInvalidBranch(nil, ib1) {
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
		{"zero target generation", 3, func() TreeAuthorityV1 { a := oldArchive; cloneReplay(&a).TargetGenerationID = 0; return a }(), func(*TreeAuthorityV1) {}},
		{"zero target lag generation", 3, func() TreeAuthorityV1 { a := oldArchive; a.TargetLagGenerationID = 0; return a }(), func(*TreeAuthorityV1) {}},
		{"equal target current and lag generation", 3, func() TreeAuthorityV1 { a := oldArchive; a.TargetLagGenerationID = 3; return a }(), func(*TreeAuthorityV1) {}},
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
	dbID := [32]byte{7}
	evRaw, _ := thcEvidenceLit(t, dbID)
	if allocs := testing.AllocsPerRun(20, func() {
		ev, err := inspectTreeEvidenceV1(evRaw)
		if err != nil || len(ev.Payload) != 1 || ev.Payload[0] != 0xaa {
			t.Fatalf("inspectTreeEvidenceV1 failed: (%+v, %v)", ev, err)
		}
	}); allocs != 0 {
		t.Fatalf("inspectTreeEvidenceV1 allocs = %v, want 0", allocs)
	}
	sharedBuf := bytes.Clone(evRaw)
	copied, err := DecodeTreeEvidenceV1(sharedBuf)
	if err != nil {
		t.Fatalf("DecodeTreeEvidenceV1: %v", err)
	}
	inspected, err := inspectTreeEvidenceV1(sharedBuf)
	if err != nil {
		t.Fatalf("inspectTreeEvidenceV1(sharedBuf): %v", err)
	}
	sharedBuf[len(sharedBuf)-1] ^= 0xff
	if inspected.Payload[0] != 0x55 || copied.Payload[0] != 0xaa {
		t.Fatalf("aliasing/cloning mismatch: inspected=%x copied=%x", inspected.Payload, copied.Payload)
	}
	tooLarge := make([]byte, MaxMetadataBytes+1)
	tooLarge[0], tooLarge[1] = 1, 9
	binary.BigEndian.PutUint64(tooLarge[33:41], 3)
	binary.BigEndian.PutUint64(tooLarge[41:49], 4)
	binary.BigEndian.PutUint32(tooLarge[49:53], uint32(len(tooLarge)-53))
	mutateEv := func(v byte) []byte { b := bytes.Clone(evRaw); b[len(b)-2] = v; return b }
	for _, bad := range [][]byte{
		evRaw[:53],
		append([]byte{2}, evRaw[1:]...),
		mutateEv(0),
		mutateEv(2),
		tooLarge,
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
		st := newTreeImageHCStreamLaw(tag, dbID, thcTarget(profile), limit)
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
	genHdr, genHash := thcGenesisHeader()
	tag3GenRecs := []treeImageRecordLaw{
		{kind: 4, consulted: treeImageConsultedLaw{dbi: TreeSchemaV1DBIs()[0], key: []byte{0}}},
		thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), false),
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: TreeSchemaV1DBIs()[3], key: genHash[:], afterKind: treeImageAfterLiteral, literal: genHdr}}},
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: TreeSchemaV1DBIs()[4], key: genHash[:], afterKind: treeImageAfterLiteral, literal: thcBodyForHeader(genHdr, 4)}}},
	}
	if idx, err := runStream(3, StorageProfileArchiveV1, 8, tag3GenRecs); err != nil {
		t.Fatalf("valid Tag 3 genesis anchor stream failed at %d: %v", idx, err)
	}
	if idx, err := runStream(4, StorageProfileArchiveV1, 8, thcTag4ArchiveRecords(t, dbID, 0x22)); err != nil {
		t.Fatalf("valid Tag 4 ARCHIVE stream failed at %d: %v", idx, err)
	}
	if idx, err := runStream(4, StorageProfilePrunedV1, 8, thcTag4PrunedRecords(t, dbID, 0x33, []bool{false}, false)); err != nil {
		t.Fatalf("valid Tag 4 PRUNED b=0 stream failed at %d: %v", idx, err)
	}
	if idx, err := runStream(4, StorageProfilePrunedV1, 16, thcTag4PrunedRecords(t, dbID, 0x34, []bool{true, false, true}, true)); err != nil {
		t.Fatalf("valid Tag 4 PRUNED b=2 mixed stream failed at %d: %v", idx, err)
	}

	_, h11 := thcHeaderAndHash(0x11)
	hdr12, h12 := thcHeaderAndHash(0x12)
	hdr22, h22 := thcHeaderAndHash(0x22)
	_, h99 := thcHeaderAndHash(0x99)
	_, evID := thcEvidenceLit(t, dbID)
	mut4P := func(salt byte, n int, edit func([]treeImageRecordLaw)) []treeImageRecordLaw {
		r := thcTag4PrunedRecords(t, dbID, salt, make([]bool, n), false)
		edit(r)
		return r
	}
	hA, hB := thcHeaderPair(genHdr, hdr12, genHash, h12)
	zeroWork := [40]byte{}
	overWork := [40]byte{0: 1}

	mut3 := func(edit func([]treeImageRecordLaw)) []treeImageRecordLaw {
		r := thcTag3Records(0x11, 4, false)
		edit(r)
		return r
	}
	mut4A := func(edit func([]treeImageRecordLaw)) []treeImageRecordLaw {
		r := thcTag4ArchiveRecords(t, dbID, 0x22)
		edit(r)
		return r
	}
	makePairBindMismatch := func(role TreeOriginalRoleV1, edit func(*RootBindingV1)) []treeImageRecordLaw {
		return mut4A(func(recs []treeImageRecordLaw) {
			b := thcBindingStruct(dbID, h22, 1, role, evID)
			edit(&b)
			idx := 0
			if role == TreeOriginalLagV1 {
				idx = 1
			}
			recs[2].rows[idx].literal = thcEncodeBinding(t, b)
		})
	}
	makeBothBindMismatch := func(edit func(*RootBindingV1, TreeOriginalRoleV1)) []treeImageRecordLaw {
		return mut4A(func(recs []treeImageRecordLaw) {
			for idx, role := range [2]TreeOriginalRoleV1{TreeOriginalCurrentV1, TreeOriginalLagV1} {
				b := thcBindingStruct(dbID, h22, 1, role, evID)
				edit(&b, role)
				recs[2].rows[idx].literal = thcEncodeBinding(t, b)
			}
		})
	}
	makeOriginMismatch := func(atEvidence bool, origDB [32]byte, cur, lag uint64) []treeImageRecordLaw {
		raw, err := (TreeEvidenceV1{OriginalDatabaseID: origDB, OriginalCurrentID: cur, OriginalLagID: lag, Payload: []byte{0xaa}}).Encode()
		if err != nil {
			t.Fatalf("encode origin mismatch evidence: %v", err)
		}
		h := sha3.Sum256(raw)
		return mut4A(func(recs []treeImageRecordLaw) {
			for idx, role := range [2]TreeOriginalRoleV1{TreeOriginalCurrentV1, TreeOriginalLagV1} {
				b := thcBindingStruct(dbID, h22, 1, role, h)
				if !atEvidence {
					b.Assurance.Import.OriginalDatabaseID, b.Assurance.Import.OriginalCurrentID, b.Assurance.Import.OriginalLagID = origDB, cur, lag
				}
				recs[2].rows[idx].literal = thcEncodeBinding(t, b)
			}
			recs[3].rows[0].key, recs[3].rows[0].literal = append([]byte{0x12}, h[:]...), raw
		})
	}
	otherEvRaw, err := (TreeEvidenceV1{OriginalDatabaseID: dbID, OriginalCurrentID: 3, OriginalLagID: 4, Payload: []byte{0xbb}}).Encode()
	if err != nil {
		t.Fatalf("encode other evidence: %v", err)
	}
	otherEvHash := sha3.Sum256(otherEvRaw)
	t4A := thcTag4ArchiveRecords(t, dbID, 0x22)
	t4P1 := thcTag4PrunedRecords(t, dbID, 0x35, []bool{false, false}, false)
	dbis := TreeSchemaV1DBIs()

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
		{"tag 4 archive rejects absent quartet", 4, StorageProfileArchiveV1, 8, append(thcTag4PrefixRecords(t, dbID, genHash, 0, false), thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), false)), 4, errTreeImageInvalid},
		{"tag 4 archive rejects present quartet", 4, StorageProfileArchiveV1, 8, append(thcTag4PrefixRecords(t, dbID, genHash, 0, false), thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), true)), 4, errTreeImageInvalid},
		{"tag 4 archive rejects absent rank 3 header", 4, StorageProfileArchiveV1, 8, append(thcTag4ArchiveRecords(t, dbID, 0x22), treeImageRecordLaw{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[3], key: h22[:], afterKind: treeImageAfterLiteral, literal: hdr22}}}), 4, errTreeImageInvalid},
		{"tag 4 archive rejects present rank 3 header", 4, StorageProfileArchiveV1, 8, append(thcTag4ArchiveRecords(t, dbID, 0x22), treeImageRecordLaw{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[3], key: h22[:], beforePresent: true, afterKind: treeImageAfterLiteral, literal: hdr22}}}), 4, errTreeImageInvalid},
		{"tag 4 pruned hole skips height 1", 4, StorageProfilePrunedV1, 16, func() []treeImageRecordLaw {
			r := thcTag4PrunedRecords(t, dbID, 0x41, []bool{false, false, false}, false)
			hdr2, h2 := thcHeaderAndHash(0x41 + 2)
			q2 := thcQuartetRecordWith(2, h2, genHash, thcWork(3), false)
			hdrA, hdrB := thcHeaderPair(genHdr, hdr2, genHash, h2)
			return append(r[:5], q2, hdrA, hdrB)
		}(), 5, errTreeImageInvalid},
		{"tag 4 pruned hole starts at height 1", 4, StorageProfilePrunedV1, 16, func() []treeImageRecordLaw {
			r := thcTag4PrunedRecords(t, dbID, 0x42, []bool{false, false}, false)
			return append(r[:4], r[5:]...)
		}(), 4, errTreeImageInvalid},
		{"tag 4 pruned empty quartet stream", 4, StorageProfilePrunedV1, 8, thcTag4PrefixRecords(t, dbID, h22, 1, false), -1, errTreeImageInvalid},
		{"tag 4 pruned missing tail height 1", 4, StorageProfilePrunedV1, 8, append(thcTag4PrunedRecords(t, dbID, 0x43, []bool{false, false}, false)[:5], thcHdrRow(genHash, false, genHdr)), -1, errTreeImageInvalid},
		{"tag 4 pruned height exceeds b", 4, StorageProfilePrunedV1, 8, func() []treeImageRecordLaw {
			r := thcTag4PrunedRecords(t, dbID, 0x44, []bool{false}, false)
			return append(r[:5], thcQuartetRecordWith(1, h12, genHash, thcWork(2), false))
		}(), 5, errTreeImageInvalid},
		{"tag 4 pruned duplicate height 0", 4, StorageProfilePrunedV1, 8, func() []treeImageRecordLaw {
			r := thcTag4PrunedRecords(t, dbID, 0x45, []bool{false, false}, false)
			r[5] = thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), false)
			return r
		}(), 5, errTreeImageInvalid},
		{"tag 4 pruned zero rank 3 headers", 4, StorageProfilePrunedV1, 8, thcTag4PrunedRecords(t, dbID, 0x46, []bool{false}, false)[:5], -1, errTreeImageInvalid},
		{"tag 4 pruned missing one of two headers", 4, StorageProfilePrunedV1, 8, thcTag4PrunedRecords(t, dbID, 0x47, []bool{false, false}, false)[:7], -1, errTreeImageInvalid},
		{"tag 4 pruned extra rank 3 header", 4, StorageProfilePrunedV1, 16, func() []treeImageRecordLaw {
			r := thcTag4PrunedRecords(t, dbID, 0x48, []bool{false}, false)
			extra := treeImageRecordLaw{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[3], key: h22[:], afterKind: treeImageAfterLiteral, literal: hdr22}}}
			if bytes.Compare(h22[:], genHash[:]) < 0 {
				return []treeImageRecordLaw{r[0], r[1], r[2], r[3], r[4], extra, r[5]}
			}
			return append(r, extra)
		}(), 6, errTreeImageInvalid},
		{"tag 4 pruned swapped unrelated header hash", 4, StorageProfilePrunedV1, 8, func() []treeImageRecordLaw {
			r := thcTag4PrunedRecords(t, dbID, 0x49, []bool{false}, false)
			r[5] = treeImageRecordLaw{kind: 3, rows: [4]treeImageRowLaw{{dbi: dbis[3], key: h22[:], afterKind: treeImageAfterLiteral, literal: hdr22}}}
			return r
		}(), -1, errTreeImageInvalid},
		{"tag 4 pruned duplicate quartet hash across heights fails multiset check", 4, StorageProfilePrunedV1, 16, append(thcTag4PrefixRecords(t, dbID, genHash, 1, false),
			thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), false),
			thcQuartetRecordWith(1, genHash, genHash, thcWork(2), false), hA, hB), -1, errTreeImageInvalid},
		{"tag 3 height above maxAuthorityHeight", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) {
			r[1] = thcQuartetRecordWith(maxAuthorityHeight+1, h11, [32]byte{5}, thcWork(1), false)
		}), 1, errTreeImageInvalid},
		{"tag 3 zero work", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) {
			r[1] = thcQuartetRecordWith(1, h11, [32]byte{5}, zeroWork, false)
		}), 1, errTreeImageInvalid},
		{"tag 3 over-bound work", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) {
			r[1] = thcQuartetRecordWith(1, h11, [32]byte{5}, overWork, false)
		}), 1, errTreeImageInvalid},
		{"tag 3 height 0 nonzero parent", 3, StorageProfileArchiveV1, 8, func() []treeImageRecordLaw {
			r := slices.Clone(tag3GenRecs)
			r[1] = thcQuartetRecordWith(0, genHash, [32]byte{5}, thcWork(1), false)
			return r
		}(), 1, errTreeImageInvalid},
		{"tag 3 height 0 hash mismatch genesis", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) {
			r[1] = thcQuartetRecordWith(0, h11, [32]byte{}, thcWork(1), false)
		}), 1, errTreeImageInvalid},
		{"tag 4 0x11 height 0 wrong genesis blockHash", 4, StorageProfilePrunedV1, 8, func() []treeImageRecordLaw {
			r := thcTag4PrefixRecords(t, dbID, h22, 0, false)
			return r
		}(), 2, errTreeImageInvalid},
		{"tag 4 pruned zero work", 4, StorageProfilePrunedV1, 8, mut4P(0x4a, 1, func(r []treeImageRecordLaw) {
			r[4] = thcQuartetRecordWith(0, genHash, [32]byte{}, zeroWork, false)
		}), 4, errTreeImageInvalid},
		{"tag 4 pruned over-bound work", 4, StorageProfilePrunedV1, 8, mut4P(0x4b, 1, func(r []treeImageRecordLaw) {
			r[4] = thcQuartetRecordWith(0, genHash, [32]byte{}, overWork, false)
		}), 4, errTreeImageInvalid},
		{"tag 4 pruned height 0 nonzero parent", 4, StorageProfilePrunedV1, 8, mut4P(0x4c, 1, func(r []treeImageRecordLaw) {
			r[4] = thcQuartetRecordWith(0, genHash, [32]byte{5}, thcWork(1), false)
		}), 4, errTreeImageInvalid},
		{"tag 4 pruned height 0 hash mismatch genesis", 4, StorageProfilePrunedV1, 8, append(thcTag4PrefixRecords(t, dbID, h12, 1, false), thcQuartetRecordWith(0, h12, [32]byte{}, thcWork(1), false)), 4, errTreeImageInvalid},
		{"tag 4 pruned broken parent linkage", 4, StorageProfilePrunedV1, 16, mut4P(0x4d, 2, func(r []treeImageRecordLaw) {
			_, h1 := thcHeaderAndHash(0x4d + 1)
			r[5] = thcQuartetRecordWith(1, h1, [32]byte{0x99}, thcWork(2), false)
		}), 5, errTreeImageInvalid},
		{"tag 4 pruned equal work at height 1", 4, StorageProfilePrunedV1, 16, mut4P(0x4e, 2, func(r []treeImageRecordLaw) {
			_, h1 := thcHeaderAndHash(0x4e + 1)
			r[5] = thcQuartetRecordWith(1, h1, genHash, thcWork(1), false)
		}), 5, errTreeImageInvalid},
		{"tag 4 pruned decreasing work at height 2", 4, StorageProfilePrunedV1, 16, func() []treeImageRecordLaw {
			r := thcTag4PrefixRecords(t, dbID, h12, 2, false)
			r[2].rows[0].literal = thcBindingLit(t, dbID, h12, 2, TreeOriginalCurrentV1, evID)
			r[2].rows[1].literal = thcBindingLit(t, dbID, h12, 2, TreeOriginalLagV1, evID)
			_, h1 := thcHeaderAndHash(0x4f)
			q0 := thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), false)
			q1 := thcQuartetRecordWith(1, h1, genHash, thcWork(4), false)
			q2 := thcQuartetRecordWith(2, h12, h1, thcWork(3), false)
			return append(r, q0, q1, q2)
		}(), 6, errTreeImageInvalid},
		{"tag 4 pruned endpoint blockHash mismatch at b", 4, StorageProfilePrunedV1, 16, func() []treeImageRecordLaw {
			r := thcTag4PrefixRecords(t, dbID, h99, 1, false)
			q0 := thcQuartetRecordWith(0, genHash, [32]byte{}, thcWork(1), false)
			q1 := thcQuartetRecordWith(1, h12, genHash, thcWork(2), false)
			return append(r, q0, q1)
		}(), 5, errTreeImageInvalid},
		{"tag 4 pruned endpoint work mismatch at b", 4, StorageProfilePrunedV1, 16, func() []treeImageRecordLaw {
			r := thcTag4PrunedRecords(t, dbID, 0x50, []bool{false, false}, false)
			for idx, role := range [2]TreeOriginalRoleV1{TreeOriginalCurrentV1, TreeOriginalLagV1} {
				b := thcBindingStruct(dbID, h12, 1, role, evID)
				b.Endpoint.BlockHash = [32]byte(r[5].rows[0].literal[:32])
				b.Endpoint.CumulativeChainwork = thcWork(99)
				r[2].rows[idx].literal = thcEncodeBinding(t, b)
			}
			return r
		}(), 5, errTreeImageInvalid},
		{"tag 4 pruned quartet without prior 0x11 bindings", 4, StorageProfilePrunedV1, 8, []treeImageRecordLaw{t4P1[0], t4P1[1], t4P1[4]}, 2, errTreeImageInvalid},
		{"duplicate original role lag", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) {
			r[2].rows[1].literal = thcBindingLit(t, dbID, h22, 1, TreeOriginalCurrentV1, evID)
		}), 2, errTreeImageInvalid},
		{"wrong original role cur", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) {
			r[2].rows[0].literal = thcBindingLit(t, dbID, h22, 1, TreeOriginalLagV1, evID)
		}), 2, errTreeImageInvalid},
		{"swapped original roles cur and lag", 4, StorageProfileArchiveV1, 8, makeBothBindMismatch(func(b *RootBindingV1, role TreeOriginalRoleV1) {
			if role == TreeOriginalCurrentV1 {
				b.Assurance.Import.OriginalRole = TreeOriginalLagV1
			} else {
				b.Assurance.Import.OriginalRole = TreeOriginalCurrentV1
			}
		}), 2, errTreeImageInvalid},
		{"tag 4 cur binding wrong databaseID", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalCurrentV1, func(b *RootBindingV1) { b.DatabaseID = [32]byte{88} }), 2, errTreeImageInvalid},
		{"tag 4 lag binding wrong databaseID", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalLagV1, func(b *RootBindingV1) { b.DatabaseID = [32]byte{88} }), 2, errTreeImageInvalid},
		{"tag 4 both bindings wrong chainID vs target", 4, StorageProfileArchiveV1, 8, makeBothBindMismatch(func(b *RootBindingV1, _ TreeOriginalRoleV1) { b.ChainID = [32]byte{88} }), 2, errTreeImageInvalid},
		{"tag 4 both bindings wrong genesisHash vs target", 4, StorageProfileArchiveV1, 8, makeBothBindMismatch(func(b *RootBindingV1, _ TreeOriginalRoleV1) { b.GenesisHash = [32]byte{88} }), 2, errTreeImageInvalid},
		{"tag 4 binding original database mismatch vs store", 4, StorageProfileArchiveV1, 8, makeOriginMismatch(false, [32]byte{88}, 3, 4), 2, errTreeImageInvalid},
		{"tag 4 binding original current mismatch vs target", 4, StorageProfileArchiveV1, 8, makeOriginMismatch(false, dbID, 99, 4), 2, errTreeImageInvalid},
		{"tag 4 binding original lag mismatch vs target", 4, StorageProfileArchiveV1, 8, makeOriginMismatch(false, dbID, 3, 99), 2, errTreeImageInvalid},
		{"tag 4 binding original current and lag swapped", 4, StorageProfileArchiveV1, 8, makeOriginMismatch(false, dbID, 4, 3), 2, errTreeImageInvalid},
		{"tag 4 binding non-applied endpoint", 4, StorageProfileArchiveV1, 8, makeBothBindMismatch(func(b *RootBindingV1, _ TreeOriginalRoleV1) {
			b.Endpoint, b.RootDigest = TreeEndpointV1{Kind: TreeEndpointPreGenesisV1}, sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00"))
		}), 2, errTreeImageInvalid},
		{"tag 4 binding non-imported-base", 4, StorageProfileArchiveV1, 8, makeBothBindMismatch(func(b *RootBindingV1, _ TreeOriginalRoleV1) {
			b.Assurance = TreeAssuranceV1{Kind: TreeAssuranceFullHistoryV1}
		}), 2, errTreeImageInvalid},
		{"tag 4 binding chainID mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalLagV1, func(b *RootBindingV1) { b.ChainID = [32]byte{88} }), 2, errTreeImageInvalid},
		{"tag 4 binding genesisHash mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalLagV1, func(b *RootBindingV1) { b.GenesisHash = [32]byte{88} }), 2, errTreeImageInvalid},
		{"tag 4 binding endpoint mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalLagV1, func(b *RootBindingV1) { b.Endpoint.Height = 99 }), 2, errTreeImageInvalid},
		{"tag 4 binding top mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalLagV1, func(b *RootBindingV1) {
			b.Top = TreeTopV1{Kind: TreeTopLeafV1, Node: &TreeNodeIDV1{Kind: TreeNodeLeafV1, Depth: 288}}
		}), 2, errTreeImageInvalid},
		{"tag 4 binding top node mismatch", 4, StorageProfileArchiveV1, 8, makeBothBindMismatch(func(b *RootBindingV1, role TreeOriginalRoleV1) {
			b.Top = TreeTopV1{Kind: TreeTopLeafV1, Node: &TreeNodeIDV1{Kind: TreeNodeLeafV1, Depth: 288, RoutingKey: [36]byte{byte(role)}}}
		}), 2, errTreeImageInvalid},
		{"mismatched evidence id", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[3].rows[0].key = append([]byte{0x12}, make([]byte, 32)...) }), 3, errTreeImageInvalid},
		{"valid 0x12 hash mismatched 0x11 evidence id", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) {
			r[3].rows[0].key, r[3].rows[0].literal = append([]byte{0x12}, otherEvHash[:]...), otherEvRaw
		}), 3, errTreeImageInvalid},
		{"out of order lead", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[2], r[3] = r[3], r[2] }), 3, errTreeImageInvalid},
		{"kind 1 non-nil empty rows[2]", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[1].rows[2].key = []byte{} }), 1, errTreeImageInvalid},
		{"kind 1 non-nil empty rows[3]", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[1].rows[3].literal = []byte{} }), 1, errTreeImageInvalid},
		{"kind 1 non-nil empty consulted", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[1].consulted.key = []byte{} }), 1, errTreeImageInvalid},
		{"kind 2 non-nil empty consulted", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[1].consulted.key = []byte{} }), 1, errTreeImageInvalid},
		{"kind 3 non-nil empty rows[1]", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[2].rows[1].key = []byte{} }), 2, errTreeImageInvalid},
		{"kind 3 non-nil empty rows[2]", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[2].rows[2].literal = []byte{} }), 2, errTreeImageInvalid},
		{"kind 3 non-nil empty rows[3]", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[2].rows[3].refKey = []byte{} }), 2, errTreeImageInvalid},
		{"kind 3 non-nil empty consulted", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[2].consulted.key = []byte{} }), 2, errTreeImageInvalid},
		{"kind 4 non-nil empty rows[0]", 3, StorageProfileArchiveV1, 8, mut3(func(r []treeImageRecordLaw) { r[0].rows[0].refKey = []byte{} }), 0, errTreeImageInvalid},
		{"tag 4 counter absent flag", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[1].rows[0].beforePresent = false }), 1, errTreeImageInvalid},
		{"tag 4 lag counter absent flag", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[1].rows[1].beforePresent = false }), 1, errTreeImageInvalid},
		{"tag 4 binding present flag", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[2].rows[0].beforePresent = true }), 2, errTreeImageInvalid},
		{"tag 4 lag binding present flag", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[2].rows[1].beforePresent = true }), 2, errTreeImageInvalid},
		{"tag 4 wrong counter gen", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[1].rows[0].key = thcMetaKey(0x10, 99) }), 1, errTreeImageInvalid},
		{"tag 4 wrong lag counter gen", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[1].rows[1].key = thcMetaKey(0x10, 99) }), 1, errTreeImageInvalid},
		{"tag 4 wrong lag binding gen", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[2].rows[1].key = thcMetaKey(0x11, 99) }), 2, errTreeImageInvalid},
		{"tag 4 mixed 0x10 and 0x11 keys", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) {
			r[1].rows[1].key, r[1].rows[1].literal = r[2].rows[1].key, r[2].rows[1].literal
		}), 1, errTreeImageInvalid},
		{"tag 4 duplicate 0x12 evidence", 4, StorageProfileArchiveV1, 8, append(thcTag4ArchiveRecords(t, dbID, 0x22), t4A[3]), 4, errTreeImageInvalid},
		{"tag 4 unequal counter literals", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) { r[1].rows[1].literal = append(make([]byte, 15), 1) }), 1, errTreeImageInvalid},
		{"tag 4 mismatched binding digest", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalLagV1, func(b *RootBindingV1) { b.RootDigest[0] ^= 0xff }), 2, errTreeImageInvalid},
		{"tag 4 binding pair original database mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalLagV1, func(b *RootBindingV1) { b.Assurance.Import.OriginalDatabaseID = [32]byte{55} }), 2, errTreeImageInvalid},
		{"tag 4 binding pair original current mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalLagV1, func(b *RootBindingV1) { b.Assurance.Import.OriginalCurrentID = 55 }), 2, errTreeImageInvalid},
		{"tag 4 binding pair original lag mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalLagV1, func(b *RootBindingV1) { b.Assurance.Import.OriginalLagID = 55 }), 2, errTreeImageInvalid},
		{"tag 4 binding evidence id mismatch", 4, StorageProfileArchiveV1, 8, makePairBindMismatch(TreeOriginalLagV1, func(b *RootBindingV1) { b.Assurance.Import.EvidenceID = [32]byte{55} }), 2, errTreeImageInvalid},
		{"tag 4 evidence original database mismatch", 4, StorageProfileArchiveV1, 8, makeOriginMismatch(true, [32]byte{88}, 3, 4), 3, errTreeImageInvalid},
		{"tag 4 evidence original current mismatch", 4, StorageProfileArchiveV1, 8, makeOriginMismatch(true, dbID, 99, 4), 3, errTreeImageInvalid},
		{"tag 4 evidence original lag mismatch", 4, StorageProfileArchiveV1, 8, makeOriginMismatch(true, dbID, 3, 99), 3, errTreeImageInvalid},
		{"tag 4 short 1-byte meta pair", 4, StorageProfileArchiveV1, 8, mut4A(func(r []treeImageRecordLaw) {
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
		{"tag 3 rejects kind 1", 3, StorageProfileArchiveV1, 8, []treeImageRecordLaw{t4A[1]}, 0, errTreeImageInvalid},
		{"tag 3 header before quartet", 3, StorageProfileArchiveV1, 8, thcTag3Records(0x11, 4, false)[2:3], 0, errTreeImageInvalid},
		{"tag 3 duplicate header", 3, StorageProfileArchiveV1, 8, append(thcTag3Records(0x11, 4, false)[:3], thcTag3Records(0x11, 4, false)[2]), 3, errTreeImageInvalid},
		{"tag 4 missing counters", 4, StorageProfileArchiveV1, 8, append([]treeImageRecordLaw{t4A[0]}, t4A[2:]...), -1, errTreeImageInvalid},
		{"tag 4 evidence before bindings", 4, StorageProfileArchiveV1, 8, []treeImageRecordLaw{t4A[0], t4A[1], t4A[3]}, 2, errTreeImageInvalid},
		{"tag 4 rejects rank 4 body kind 3", 4, StorageProfilePrunedV1, 16, append(thcTag4PrunedRecords(t, dbID, 0x22, []bool{false}, false), thcTag3Records(0x22, 4, false)[3]), 6, errTreeImageInvalid},
		{"tag 4 missing evidence", 4, StorageProfileArchiveV1, 8, t4A[:3], -1, errTreeImageInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idx, err := runStream(tc.tag, tc.profile, tc.limit, tc.recs)
			if idx != tc.failIdx || !errors.Is(err, tc.wantErr) {
				t.Fatalf("got (%d, %v), want (%d, %v)", idx, err, tc.failIdx, tc.wantErr)
			}
		})
	}

	t.Run("finish rejects maxUint64 endpoint height with zero quartets and invalid profile", func(t *testing.T) {
		stMax := newTreeImageHCStreamLaw(4, dbID, thcTarget(StorageProfilePrunedV1), 8)
		stMax.seenCounters, stMax.seenBindings, stMax.seenEvidence, stMax.endpointHeight = true, true, true, math.MaxUint64
		if !errors.Is(stMax.finish(), errTreeImageInvalid) {
			t.Fatalf("got %v, want errTreeImageInvalid for maxUint64 endpointHeight with 0 quartets", stMax.finish())
		}
		stProf := newTreeImageHCStreamLaw(4, dbID, thcTarget(0), 8)
		stProf.seenCounters, stProf.seenBindings, stProf.seenEvidence, stProf.quartetCount = true, true, true, 1
		if !errors.Is(stProf.finish(), errTreeImageInvalid) {
			t.Fatalf("got %v, want errTreeImageInvalid for invalid profile 0", stProf.finish())
		}
	})

	t.Run("classifyTag4Pair rejects mixed 0x10 and 0x11 prefixes", func(t *testing.T) {
		stMix := newTreeImageHCStreamLaw(4, dbID, thcTarget(StorageProfileArchiveV1), 8)
		mixLag := t4A[2].rows[1]
		mixLag.key = thcMetaKey(0x10, 4)
		if err := stMix.classifyTag4Pair(t4A[2].rows[0], mixLag); !errors.Is(err, errTreeImageInvalid) {
			t.Fatalf("got %v, want errTreeImageInvalid for mixed 0x11 and 0x10 pair", err)
		}
	})

	t.Run("1 MiB 0x12 evidence validates without payload copy", func(t *testing.T) {
		maxEvRaw, evKey, recs := thcMaxEvRecs(t, dbID)
		meta := TreeSchemaV1DBIs()[0]
		stBase := newTreeImageHCStreamLaw(4, dbID, thcTarget(StorageProfileArchiveV1), 8)
		for _, rec := range recs[:3] {
			if err := stBase.admitRecord(rec); err != nil {
				t.Fatalf("admit prefix record: %v", err)
			}
		}
		allocs := testing.AllocsPerRun(20, func() {
			st := stBase
			if err := ValidateTreeRow(meta, evKey, maxEvRaw); err != nil {
				t.Fatalf("ValidateTreeRow 1 MiB evidence: %v", err)
			}
			if err := st.admitRecord(recs[3]); err != nil {
				t.Fatalf("admitRecord 1 MiB evidence: %v", err)
			}
		})
		if allocs != 0 {
			t.Fatalf("1 MiB 0x12 evidence allocs = %v, want 0", allocs)
		}
	})

	t.Run("Tag 4 PRUNED stream validation allocates zero heap bytes", func(t *testing.T) {
		prunedRecs := thcTag4PrunedRecords(t, dbID, 0x51, []bool{false, false}, false)
		target := thcTarget(StorageProfilePrunedV1)
		allocs := testing.AllocsPerRun(20, func() {
			st := newTreeImageHCStreamLaw(4, dbID, target, 16)
			for _, rec := range prunedRecs {
				if err := st.admitRecord(rec); err != nil {
					t.Fatalf("admitRecord PRUNED: %v", err)
				}
			}
			if err := st.finish(); err != nil {
				t.Fatalf("finish PRUNED: %v", err)
			}
		})
		if allocs != 0 {
			t.Fatalf("Tag 4 PRUNED stream allocs = %v, want 0", allocs)
		}
	})
}
