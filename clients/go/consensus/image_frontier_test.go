package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"math/big"
	"math/bits"
	"slices"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type testImageRotation struct {
	DefaultRotationProvider
	createFn func(uint64) *NativeSuiteSet
	dep      SimplicityDeploymentProvider
}

func (r testImageRotation) NativeCreateSuites(h uint64) *NativeSuiteSet {
	if r.createFn != nil {
		return r.createFn(h)
	}
	return defaultNativeSuiteSet.Clone()
}

func (r testImageRotation) PublishedSimplicityDeployments() ([]SimplicityDeploymentDescriptor, [32]byte, bool, error) {
	if r.dep != nil {
		return r.dep.PublishedSimplicityDeployments()
	}
	return nil, [32]byte{}, true, nil
}

func testP2PKEntry(op Outpoint, suite byte, val, height uint64, coinbase bool) UTXOImageEntry {
	return UTXOImageEntry{Outpoint: op, Entry: UtxoEntry{Value: val, CovenantType: COV_TYPE_P2PK, CovenantData: append([]byte{suite}, make([]byte, MAX_P2PK_COVENANT_DATA-1)...), CreationHeight: height, CreatedByCoinbase: coinbase}}
}

func testMaxVaultCovData() []byte {
	out, owner := make([]byte, 34, 33188), testHashByte(0xff)
	copy(out, owner[:])
	out[32], out[33] = 1, MAX_VAULT_KEYS
	for k, cnt := range []int{MAX_VAULT_KEYS, MAX_VAULT_WHITELIST_ENTRIES} {
		if k == 1 {
			out = AppendU16le(out, MAX_VAULT_WHITELIST_ENTRIES)
		}
		for i := 1; i <= cnt; i++ {
			out = binary.BigEndian.AppendUint64(append(out, make([]byte, 24)...), uint64(i))
		}
	}
	return out
}

func testHTLCCovData() []byte {
	out := make([]byte, MAX_HTLC_COVENANT_DATA)
	out[0], out[32], out[41], out[73] = 0x01, LOCK_MODE_HEIGHT, 0xaa, 0xbb
	binary.LittleEndian.PutUint64(out[33:41], 1)
	return out
}

func testCanonicalMapDeltasCheck(t *testing.T, deltas []ImageTreeNodeDeltaV1, expectCount int) {
	t.Helper()
	if len(deltas) != expectCount {
		t.Fatalf("delta count = %d, want %d", len(deltas), expectCount)
	}
	dbi, prevKey := mdbx.TreeSchemaV1DBIs()[8], []byte(nil)
	for i, d := range deltas {
		key, kErr := mdbx.TreeNodeKey(1, d.ID)
		val, vErr := d.Node.Encode(d.ID)
		if kErr != nil || vErr != nil || mdbx.ValidateTreeRow(dbi, key, val) != nil || (prevKey != nil && bytes.Compare(prevKey, key) >= 0) {
			t.Fatalf("delta %d invalid/order: %v / %v", i, kErr, vErr)
		}
		prevKey = key
	}
}

func TestImageRoutingKeyOrderAndSuccessor(t *testing.T) {
	txid := testHashByte(0xaa)
	k255, k256 := ImageRoutingKey(Outpoint{Txid: txid, Vout: 255}), ImageRoutingKey(Outpoint{Txid: txid, Vout: 256})
	raw255, raw256 := logicalStateEntryBytes(Outpoint{Txid: txid, Vout: 255}, UtxoEntry{CovenantType: COV_TYPE_P2PK, CovenantData: make([]byte, 33)}), logicalStateEntryBytes(Outpoint{Txid: txid, Vout: 256}, UtxoEntry{CovenantType: COV_TYPE_P2PK, CovenantData: make([]byte, 33)})
	succ255, ok255 := ImageNextStartKey(k255)
	succCarry, okCarry := ImageNextStartKey(ImageRoutingKey(Outpoint{Txid: testHashByte(0x00), Vout: 0xffffffff}))
	succFF, okFF := ImageNextStartKey(imageAllFFKey)
	if CompareImageRoutingKeys(k255, k256) >= 0 || !bytes.Equal(raw255[32:36], []byte{0xff, 0, 0, 0}) || !bytes.Equal(raw256[32:36], []byte{0, 0x01, 0, 0}) || !ok255 || succ255 != k256 || !okCarry || succCarry != ImageRoutingKey(Outpoint{Txid: [32]byte{31: 0x01}}) || okFF || succFF != ([36]byte{}) {
		t.Fatalf("routing/successor mismatch: (%v,%v,%v)", ok255, okCarry, okFF)
	}
}

func TestDecodeImageStateEntryBytes(t *testing.T) {
	minRaw := logicalStateEntryBytes(Outpoint{Txid: testHashByte(0x01), Vout: 1}, UtxoEntry{Value: 5, CovenantType: COV_TYPE_P2PK})
	maxRaw := logicalStateEntryBytes(Outpoint{Txid: testHashByte(0x02), Vout: 2}, UtxoEntry{Value: 9, CovenantType: COV_TYPE_VAULT, CovenantData: make([]byte, 65536)})
	if len(minRaw) != 56 || len(maxRaw) != 65596 || !bytes.Equal(maxRaw[46:51], []byte{0xfe, 0x00, 0x00, 0x01, 0x00}) {
		t.Fatalf("boundary = (%d, %d, %x)", len(minRaw), len(maxRaw), maxRaw[46:51])
	}
	for _, raw := range [][]byte{minRaw, maxRaw} {
		if dec, _, kind, err := DecodeImageStateEntryBytes(raw); err != nil || kind != ImageEntryValidV1 || kind.Diagnostic() != "" || len(dec.Entry.CovenantData) > 65536 {
			t.Fatalf("valid failed: (%v, %v)", kind, err)
		}
	}
	badCoinbase := slices.Clone(minRaw)
	badCoinbase[len(badCoinbase)-1] = 2
	for _, bad := range [][]byte{minRaw[:55], append(slices.Clone(maxRaw), 0), append(slices.Clone(minRaw), 0), badCoinbase, append(append(make([]byte, 46), 100), make([]byte, 9)...), append(append(make([]byte, 46), 0xfd, 0x05, 0x00), make([]byte, 14)...), append(append(make([]byte, 46), 0xfe, 0x01, 0x00, 0x01, 0x00), make([]byte, 9)...), append(make([]byte, 46), 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0)} {
		if _, _, kind, err := DecodeImageStateEntryBytes(bad); err == nil || kind != ImageEntryRejectEncodingV1 || kind.Diagnostic() != "image_encoding" {
			t.Fatalf("bad StateEntryBytes = (%v, %q, %v)", kind, kind.Diagnostic(), err)
		}
	}
}

func TestValidateImageEntrySemanticsV1(t *testing.T) {
	chainID, baseH, defRot := testHashByte(0x11), uint64(5040), DefaultRotationProvider{}
	rotSuite2At500 := testImageRotation{createFn: func(h uint64) *NativeSuiteSet {
		if h == 500 {
			return mustNewNativeSuiteSet(0x02)
		}
		return defaultNativeSuiteSet.Clone()
	}}
	vaultMax, gov := testMaxVaultCovData(), []SimplicityDeploymentDescriptor{liveValidDescriptor(chainID, 100)}
	vaultRaw := logicalStateEntryBytes(Outpoint{Vout: 1}, UtxoEntry{Value: 100, CovenantType: COV_TYPE_VAULT, CovenantData: vaultMax, CreationHeight: 50})
	govAnchor, _ := SimplicityDeploymentSetAnchor(chainID, gov)
	rotSimpActive := testImageRotation{dep: stubDeploymentProvider{set: gov, setAnchor: govAnchor, ok: true}}
	if len(vaultMax) != 33188 || !bytes.Equal(vaultRaw[46:49], []byte{0xfd, 0xa4, 0x81}) {
		t.Fatalf("unexpected VAULT max: %d %x", len(vaultMax), vaultRaw[46:49])
	}
	covE := func(ct uint16, cd []byte, ch uint64, cb bool) UTXOImageEntry {
		return UTXOImageEntry{Entry: UtxoEntry{Value: 10, CovenantType: ct, CovenantData: cd, CreationHeight: ch, CreatedByCoinbase: cb}}
	}
	okE := func(n string, e UTXOImageEntry, r RotationProvider) {
		if _, k, err := ValidateImageStateEntryBytesV1(logicalStateEntryBytes(e.Outpoint, e.Entry), baseH, chainID, r); err != nil || k != ImageEntryValidV1 {
			t.Fatalf("%s rejected: kind=%v err=%v", n, k, err)
		}
	}
	okE("retP2PK", testP2PKEntry(Outpoint{Vout: 1}, 0x02, 10, 500, false), rotSuite2At500)
	okE("immCB", testP2PKEntry(Outpoint{Vout: 2}, SUITE_ID_ML_DSA_87, 10, baseH, true), &defRot)
	okE("MULTISIG", covE(COV_TYPE_MULTISIG, append([]byte{1, 1}, make([]byte, 32)...), 0, false), defRot)
	okE("VAULT", covE(COV_TYPE_VAULT, vaultMax, 0, false), defRot)
	okE("HTLC", covE(COV_TYPE_HTLC, testHTLCCovData(), 0, false), defRot)
	okE("SIMP", covE(COV_TYPE_CORE_SIMPLICITY, make([]byte, 33), 100, false), rotSimpActive)
	future := []SimplicityDeploymentDescriptor{liveValidDescriptor(chainID, 5000)}
	futureAnchor, _ := SimplicityDeploymentSetAnchor(chainID, future)
	badAnchor := govAnchor
	badAnchor[0] ^= 0xff
	simpEntry, p0, z32, nilRot := covE(COV_TYPE_CORE_SIMPLICITY, make([]byte, 33), 100, false), testP2PKEntry(Outpoint{}, SUITE_ID_ML_DSA_87, 10, 10, false), make([]byte, 32), (*DefaultRotationProvider)(nil)
	sem, enc, unavail := ImageEntryRejectSemanticsV1, ImageEntryRejectEncodingV1, ImageEntryRejectUnavailableContextV1
	if sem.Diagnostic() != "image_semantics" || enc.Diagnostic() != "image_encoding" || unavail.Diagnostic() != "" {
		t.Fatalf("diagnostics = (%q,%q,%q)", sem.Diagnostic(), enc.Diagnostic(), unavail.Diagnostic())
	}
	type rejTC struct {
		n string
		e UTXOImageEntry
		b uint64
		r RotationProvider
		k ImageEntryRejectKindV1
	}
	for _, tc := range append([]rejTC{{"h>b", testP2PKEntry(Outpoint{}, SUITE_ID_ML_DSA_87, 10, baseH+1, false), baseH, defRot, sem}},
		rejTC{"65536V", covE(COV_TYPE_VAULT, make([]byte, 65536), 0, false), baseH, defRot, sem}, rejTC{"65536P", covE(COV_TYPE_P2PK, make([]byte, 65536), 0, false), baseH, nil, sem}, rejTC{"ANCHOR", UTXOImageEntry{Entry: UtxoEntry{CovenantType: COV_TYPE_ANCHOR, CovenantData: z32}}, baseH, defRot, sem},
		rejTC{"DACOMM", UTXOImageEntry{Entry: UtxoEntry{CovenantType: COV_TYPE_DA_COMMIT, CovenantData: z32}}, baseH, defRot, sem}, rejTC{"unkCov", covE(0x9999, nil, 0, false), baseH, defRot, sem}, rejTC{"cbVault", covE(COV_TYPE_VAULT, vaultMax, 0, true), baseH, defRot, sem},
		rejTC{"p2pk0", testP2PKEntry(Outpoint{}, SUITE_ID_ML_DSA_87, 0, 10, false), baseH, nil, sem}, rejTC{"p2pkLen", covE(COV_TYPE_P2PK, make([]byte, 10), 10, false), baseH, nil, sem}, rejTC{"p2pkS", testP2PKEntry(Outpoint{}, 0x09, 10, 10, false), baseH, defRot, sem},
		rejTC{"simpF", simpEntry, baseH, defRot, sem}, rejTC{"simpP", simpEntry, baseH, testImageRotation{dep: stubDeploymentProvider{set: future, setAnchor: futureAnchor, ok: true}}, sem}, rejTC{"simpBadNil", covE(COV_TYPE_CORE_SIMPLICITY, make([]byte, 10), 100, false), baseH, nil, sem},
		rejTC{"simpNil", simpEntry, baseH, nil, unavail}, rejTC{"p2pkNil", p0, baseH, nil, unavail}, rejTC{"simpTypedNil", simpEntry, baseH, nilRot, unavail}, rejTC{"p2pkTypedNil", p0, baseH, nilRot, unavail},
		rejTC{"nilSet", p0, baseH, testImageRotation{createFn: func(uint64) *NativeSuiteSet { return nil }}, unavail}, rejTC{"simpUnav", simpEntry, baseH, testImageRotation{dep: stubDeploymentProvider{ok: false}}, unavail},
		rejTC{"simpAnch", simpEntry, baseH, testImageRotation{dep: stubDeploymentProvider{set: gov, setAnchor: badAnchor, ok: true}}, unavail}, rejTC{"b>u32", p0, uint64(math.MaxUint32) + 1, defRot, unavail}, rejTC{"cov>65536", covE(COV_TYPE_VAULT, make([]byte, 65537), 0, false), baseH, defRot, enc}) {
		if kind, err := ValidateImageEntrySemanticsV1(tc.e, tc.b, chainID, tc.r); err == nil || kind != tc.k {
			t.Fatalf("%s = (%v, %q, %v)", tc.n, kind, kind.Diagnostic(), err)
		}
	}
	badCBRaw := logicalStateEntryBytes(Outpoint{}, UtxoEntry{Value: 10, CovenantType: COV_TYPE_P2PK, CovenantData: make([]byte, 33)})
	badCBRaw[len(badCBRaw)-1] = 2
	_, wk1, we1 := ValidateImageStateEntryBytesV1(badCBRaw, baseH, chainID, defRot)
	if _, wk2, we2 := ValidateImageStateEntryBytesV1(logicalStateEntryBytes(Outpoint{}, UtxoEntry{CovenantType: COV_TYPE_ANCHOR, CovenantData: make([]byte, 32)}), baseH, chainID, defRot); wk1 != enc || we1 == nil || wk2 != sem || we2 == nil {
		t.Fatalf("wire cb/anchor = (%v,%v) (%v,%v)", wk1, we1, wk2, we2)
	}
}

func TestImageFrontierV1StreamingResumeAndErrors(t *testing.T) {
	emptyF := NewImageFrontierV1()
	rEmptyEdge, errRE := emptyF.RootWithRightEdge(nil)
	rootEmpty, deltasEmpty, errEmpty := emptyF.Finalize()
	if errRE != nil || rEmptyEdge != sha3.Sum256([]byte(canonicalUTXOEmptyDomain)) || errEmpty != nil || len(deltasEmpty) != 0 || rootEmpty != canonicalUTXORoot(nil) {
		t.Fatalf("empty frontier mismatch: (%v, %v)", errRE, errEmpty)
	}
	opBitA, opBitB := Outpoint{Txid: [32]byte{0: 0x01}, Vout: 0xfffffffe}, Outpoint{Txid: [32]byte{0: 0x01}, Vout: 0xffffffff}
	op255, op256, opWide, opFF := Outpoint{Txid: [32]byte{0: 0x02}, Vout: 255}, Outpoint{Txid: [32]byte{0: 0x02}, Vout: 256}, Outpoint{Txid: [32]byte{0: 0x10}, Vout: 1}, Outpoint{Txid: testHashByte(0xff), Vout: 0xffffffff}
	entries := []UTXOImageEntry{
		testP2PKEntry(opBitA, SUITE_ID_ML_DSA_87, 10, 1, false), testP2PKEntry(opBitB, SUITE_ID_ML_DSA_87, 20, 2, false),
		testP2PKEntry(op255, SUITE_ID_ML_DSA_87, 30, 3, false), testP2PKEntry(op256, SUITE_ID_ML_DSA_87, 40, 4, false),
		{Outpoint: opWide, Entry: UtxoEntry{Value: 50, CovenantType: COV_TYPE_VAULT, CovenantData: make([]byte, 65536), CreationHeight: 5}},
		testP2PKEntry(opFF, SUITE_ID_ML_DSA_87, 60, 6, true),
	}
	utxoMap, rawEntries, wantBytes := make(map[Outpoint]UtxoEntry, len(entries)), make([][]byte, len(entries)), uint64(0)
	for i, e := range entries {
		utxoMap[e.Outpoint], rawEntries[i] = e.Entry, logicalStateEntryBytes(e.Outpoint, e.Entry)
		wantBytes += uint64(len(rawEntries[i]))
	}
	wantRoot, wantCount, singleF, f2, f1 := canonicalUTXORoot(utxoMap), uint64(len(rawEntries)), NewImageFrontierV1(), NewImageFrontierV1(), NewImageFrontierV1()
	dSingle, errS := singleF.PushStateEntryBytes(rawEntries[0])
	testCanonicalMapDeltasCheck(t, dSingle, 1)
	dFinS, errFinS := singleF.FinalizeExpected(canonicalUTXORoot(map[Outpoint]UtxoEntry{opBitA: entries[0].Entry}), 1, uint64(len(rawEntries[0])))
	d2a, e2a := f2.PushStateEntryBytes(rawEntries[0])
	d2b, e2b := f2.PushStateEntryBytes(rawEntries[1])
	r2, d2Fin, e2f := f2.Finalize()
	testCanonicalMapDeltasCheck(t, append(append(d2a, d2b...), d2Fin...), 3)
	gotR2, e2R := f2.RootWithRightEdge(nil)
	if errS != nil || errFinS != nil || len(dFinS) != 0 || e2a != nil || e2b != nil || e2f != nil || e2R != nil || gotR2 != r2 || r2 != canonicalUTXORoot(map[Outpoint]UtxoEntry{opBitA: entries[0].Entry, opBitB: entries[1].Entry}) || len(f2.State().Levels) != 1 {
		t.Fatalf("single/f2 failure: (%v,%v,%v,%v,%v,%v)", errS, errFinS, e2a, e2b, e2f, e2R)
	}
	streamDeltas, err1 := f1.PushStateEntryBytes(rawEntries[0])
	lk0, has0 := f1.LastKey()
	splitDepth := canonicalUTXOFirstDifferingBit(ImageRoutingKey(opBitA), ImageRoutingKey(opBitB))
	rightEdge := []UTXOImageEdge{
		{Depth: 0, Hash: canonicalUTXORoot(map[Outpoint]UtxoEntry{opFF: entries[5].Entry})},
		{Depth: 3, Hash: canonicalUTXORoot(map[Outpoint]UtxoEntry{opWide: entries[4].Entry})},
		{Depth: 6, Hash: canonicalUTXORoot(map[Outpoint]UtxoEntry{op255: entries[2].Entry, op256: entries[3].Entry})},
		{Depth: splitDepth, Hash: canonicalUTXORoot(map[Outpoint]UtxoEntry{opBitB: entries[1].Entry})},
	}
	midRoot, errMid := f1.RootWithRightEdge(rightEdge)
	intent := testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
	intent.Base.UTXORoot = wantRoot
	cp := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil)
	cp.EntryCount, cp.LogicalBytes, cp.LastKey, cp.Frontier, cp.RightEdge = f1.Count(), f1.Bytes(), &lk0, f1.State(), rightEdge
	rawCP, errEnc := cp.Encode()
	decCP, errDec := DecodeImageCheckpointV1(rawCP)
	resumed, errRes := RestoreImageFrontierV1(decCP.EntryCount, decCP.LogicalBytes, decCP.LastKey, decCP.Frontier)
	if err1 != nil || !has0 || splitDepth != 287 || errMid != nil || midRoot != wantRoot || errEnc != nil || errDec != nil || errRes != nil {
		t.Fatalf("f1/restore failure: (%v,%v,%d,%v,%v,%v,%v)", err1, has0, splitDepth, errMid, errEnc, errDec, errRes)
	}
	for i := 1; i < len(rawEntries); i++ {
		ds, err := resumed.PushStateEntryBytes(rawEntries[i])
		if err != nil || len(resumed.State().Levels) > utxoImageMaxEdges {
			t.Fatalf("push %d err=%v levels=%d", i, err, len(resumed.State().Levels))
		}
		streamDeltas = append(streamDeltas, ds...)
		if i == 2 {
			dMid := canonicalUTXOFirstDifferingBit(ImageRoutingKey(op255), ImageRoutingKey(op256))
			if rMid, err := resumed.RootWithRightEdge([]UTXOImageEdge{rightEdge[0], rightEdge[1], {Depth: dMid, Hash: canonicalUTXORoot(map[Outpoint]UtxoEntry{op256: entries[3].Entry})}}); err != nil || rMid != wantRoot {
				t.Fatalf("mid edge = (%x, %v)", rMid, err)
			}
		}
	}
	entries[len(entries)-1].Entry.Value++
	_, errBadRoot := resumed.FinalizeExpected(testHashByte(0xee), wantCount, wantBytes)
	_, errBadCnt := resumed.FinalizeExpected(wantRoot, wantCount-1, wantBytes)
	_, errBadLen := resumed.FinalizeExpected(wantRoot, wantCount, wantBytes-1)
	_, errOrd := resumed.PushStateEntryBytes(rawEntries[0])
	_, errDup := resumed.PushStateEntryBytes(rawEntries[len(rawEntries)-1])
	_, errDupVal := resumed.PushStateEntryBytes(logicalStateEntryBytes(entries[len(entries)-1].Outpoint, entries[len(entries)-1].Entry))
	_, errBadBytes := resumed.PushStateEntryBytes(rawEntries[0][:10])
	finDeltas, errFinExp := resumed.FinalizeExpected(wantRoot, wantCount, wantBytes)
	if !errors.Is(errBadRoot, errImageFrontierInvalid) || !errors.Is(errBadCnt, errImageFrontierInvalid) || !errors.Is(errBadLen, errImageFrontierInvalid) || !errors.Is(errOrd, errImageFrontierOrder) || !errors.Is(errDup, errImageFrontierOrder) || !errors.Is(errDupVal, errImageFrontierOrder) || errBadBytes == nil || errFinExp != nil {
		t.Fatalf("finalize failures: (%v,%v,%v,%v,%v,%v,%v,%v)", errBadRoot, errBadCnt, errBadLen, errOrd, errDup, errDupVal, errBadBytes, errFinExp)
	}
	testCanonicalMapDeltasCheck(t, append(streamDeltas, finDeltas...), 2*len(entries)-1)
	lkFin, _ := resumed.LastKey()
	termCP := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, true, nil)
	termCP.EntryCount, termCP.LogicalBytes, termCP.LastKey, termCP.Frontier = resumed.Count(), resumed.Bytes(), &lkFin, resumed.State()
	termRaw, errTE := termCP.Encode()
	termDec, errTD := DecodeImageCheckpointV1(termRaw)
	termRestored, errTR := RestoreImageFrontierV1(termDec.EntryCount, termDec.LogicalBytes, termDec.LastKey, termDec.Frontier)
	rFinNil, errFinNil := resumed.RootWithRightEdge(nil)
	rRestNil, errRestNil := termRestored.RootWithRightEdge(nil)
	_, errFinNonEmpty := resumed.RootWithRightEdge(rightEdge[:1])
	var nilF *ImageFrontierV1
	for _, fr := range []*ImageFrontierV1{resumed, nilF} {
		_, _, eF := fr.Finalize()
		_, eP := fr.PushStateEntryBytes(rawEntries[0])
		if _, eE := fr.FinalizeExpected(wantRoot, wantCount, wantBytes); !errors.Is(eF, errImageFrontierFinalized) || !errors.Is(eP, errImageFrontierFinalized) || !errors.Is(eE, errImageFrontierFinalized) {
			t.Fatalf("finalized/nil errs = (%v,%v,%v)", eF, eP, eE)
		}
	}
	_, errNilEdge := nilF.RootWithRightEdge(nil)
	_, errEmptyEdge := emptyF.RootWithRightEdge(rightEdge)
	_, errEdge288 := f1.RootWithRightEdge([]UTXOImageEdge{{Depth: 288}})
	_, errEdgeDup := f1.RootWithRightEdge([]UTXOImageEdge{{Depth: 3}, {Depth: 3}})
	_, errEdgeOrd := f1.RootWithRightEdge([]UTXOImageEdge{{Depth: 3}, {Depth: 0}})
	gotEmpty, errEmptyRest := RestoreImageFrontierV1(0, 0, nil, ImageFrontierStateV1{})
	if errTE != nil || errTD != nil || errTR != nil || errFinNil != nil || rFinNil != wantRoot || errRestNil != nil || rRestNil != wantRoot || !errors.Is(errFinNonEmpty, errImageFrontierInvalid) || func() bool { _, ok := nilF.LastKey(); return ok }() || nilF.Count() != 0 || nilF.Bytes() != 0 || nilF.State().LeafDigest != ([32]byte{}) || !errors.Is(errNilEdge, errImageFrontierInvalid) || !errors.Is(errEmptyEdge, errImageFrontierInvalid) || !errors.Is(errEdge288, errImageFrontierInvalid) || !errors.Is(errEdgeDup, errImageFrontierInvalid) || !errors.Is(errEdgeOrd, errImageFrontierInvalid) || errEmptyRest != nil || gotEmpty.Count() != 0 {
		t.Fatalf("post-finalize/edge/nil/empty checks failed: (%v,%v,%v,%v,%v,%v,%v,%v,%v,%v,%v,%v)", errTE, errTD, errTR, errFinNil, errRestNil, errFinNonEmpty, errNilEdge, errEmptyEdge, errEdge288, errEdgeDup, errEdgeOrd, errEmptyRest)
	}
	kBranch, kLast3, kBit1, kSat, kFE, kFC := [36]byte{0x00}, [36]byte{0xa0}, [36]byte{0x80}, [36]byte{0xc0}, imageAllFFKey, imageAllFFKey
	kFE[35], kFC[35] = 0xfe, 0xfc
	mkLeaf := func(d uint16, k [36]byte) ImageFrontierLevelV1 {
		return ImageFrontierLevelV1{Depth: d, Zero: mdbx.TreeChildV1{ID: mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: k}}}
	}
	mkBr := func(d, cd uint16, p [36]byte) ImageFrontierLevelV1 {
		return ImageFrontierLevelV1{Depth: d, Zero: mdbx.TreeChildV1{ID: mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1, Depth: cd, Prefix: p}}}
	}
	lvlLeaf0, lvlLeaf1, lvlBranch0 := mkLeaf(0, kBranch), mkLeaf(2, kBit1), mkBr(0, 1, kBranch)
	lvlLeaf287, lvlBr287, lvlSat0, lvlSat1 := mkLeaf(287, kFE), mkBr(286, 287, kFC), mkBr(0, 225, kBranch), mkBr(1, 225, kBit1)
	type restTC struct {
		n, s uint64
		lk   *[36]byte
		lv   []ImageFrontierLevelV1
	}
	for _, tc := range append([]restTC{{0, 1, nil, nil}, {0, 0, &lk0, nil}, {1, 56, nil, nil}, {1, 56, &lk0, []ImageFrontierLevelV1{lvlLeaf0}}, {2, 112, &lk0, nil}},
		restTC{2, 112, &kLast3, []ImageFrontierLevelV1{lvlLeaf0, lvlLeaf1}}, restTC{3, 168, &kLast3, []ImageFrontierLevelV1{lvlBranch0, lvlLeaf1}}, restTC{3, 168, &imageAllFFKey, []ImageFrontierLevelV1{lvlLeaf287}}, restTC{1_000_000, 1_000_000 * 56, &imageAllFFKey, []ImageFrontierLevelV1{lvlLeaf287}},
		restTC{4, 224, &imageAllFFKey, []ImageFrontierLevelV1{lvlBr287}}, restTC{1_000_000, 1_000_000 * 56, &imageAllFFKey, []ImageFrontierLevelV1{lvlBr287}}, restTC{logicalStateValidTotalLimit / 56, logicalStateValidTotalLimit, &lk0, nil}, restTC{2, 112, &imageAllFFKey, []ImageFrontierLevelV1{mkLeaf(288, kFE)}},
		restTC{2, 112, &imageAllFFKey, []ImageFrontierLevelV1{mkLeaf(289, kFE)}}, restTC{300, 300 * 56, &imageAllFFKey, make([]ImageFrontierLevelV1, utxoImageMaxEdges+1)}, restTC{3, 168, &kBit1, []ImageFrontierLevelV1{lvlLeaf0, lvlLeaf0}}, restTC{2, 112, &kBit1, []ImageFrontierLevelV1{mkLeaf(1, kBit1)}}, restTC{2, 112, &kBit1, []ImageFrontierLevelV1{{Depth: 0}}}) {
		if _, err := RestoreImageFrontierV1(tc.n, tc.s, tc.lk, ImageFrontierStateV1{Levels: tc.lv}); !errors.Is(err, errImageFrontierInvalid) {
			t.Fatalf("bad restore (%d,%d) succeeded", tc.n, tc.s)
		}
	}
	_, eCap3 := RestoreImageFrontierV1(3, 168, &imageAllFFKey, ImageFrontierStateV1{Levels: []ImageFrontierLevelV1{lvlBr287}})
	_, eCap100 := RestoreImageFrontierV1(100, 5600, &kSat, ImageFrontierStateV1{Levels: []ImageFrontierLevelV1{lvlSat0, lvlSat1}})
	nearLimit, errNear := RestoreImageFrontierV1(9_000_000_000_000, logicalStateValidTotalLimit-10, &kBit1, ImageFrontierStateV1{Levels: []ImageFrontierLevelV1{lvlBranch0}})
	if _, err := nearLimit.PushStateEntryBytes(rawEntries[1]); eCap3 != nil || eCap100 != nil || errNear != nil || !errors.Is(err, errImageFrontierInvalid) {
		t.Fatalf("cap/total limit = (%v,%v,%v,%v)", eCap3, eCap100, errNear, err)
	}
}

// TestImageFrontierEntryTotals compares the totals of one and of two entries with the sums of the lengths of an entry (RUBIN_CONSENSUS_STATE_MACHINE.md Section 2.5).
func TestImageFrontierEntryTotals(t *testing.T) {
	before := imageAllFFKey
	before[35] = 0xfe
	level := ImageFrontierLevelV1{Depth: 287, Zero: mdbx.TreeChildV1{ID: mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: before}}}
	missing := map[uint64][]uint64{1: {309, 310, 65_594, 65_595}, 2: {131_190, 131_191}}
	possible, shifted := big.NewInt(1), new(big.Int) // bit n stands for n bytes
	for count := uint64(1); count <= 2; count++ {
		sums := new(big.Int)
		for data := range uint64(MAX_COVENANT_DATA_PER_OUTPUT + 1) {
			sums.Or(sums, shifted.Lsh(possible, uint(55+data+uint64(len(AppendCompactSize(nil, data))))))
		}
		possible = sums
		state := ImageFrontierStateV1{LeafDigest: testHashByte(1), Levels: slices.Repeat([]ImageFrontierLevelV1{level}, int(count-1))}
		var refused []uint64
		for size := 56 * count; size <= 65_596*count; size++ {
			want, held := error(nil), [2]uint64{count, size}
			if possible.Bit(int(size)) == 0 {
				refused = append(refused, size)
				want, held = errImageFrontierInvalid, [2]uint64{}
			}
			f, err := RestoreImageFrontierV1(count, size, &imageAllFFKey, state)
			if any(err) != any(want) || [2]uint64{f.Count(), f.Bytes()} != held {
				t.Fatalf("%d entries of %d bytes = (%+v, %v), want %v", count, size, f, err, want)
			}
		}
		if !slices.Equal(refused, missing[count]) {
			t.Fatalf("no %d entries have %v bytes, want %v", count, refused, missing[count])
		}
	}
}

func TestImageFrontierLargeTotals(t *testing.T) {
	const wrapped, many uint64 = 281_457_797_889_985, 1_000_000_000_000
	if high, low := bits.Mul64(wrapped, 65_596); high != 1 || low != 15_761_636_681_904_444 {
		t.Fatalf("greatest total = %d * 2^64 + %d", high, low)
	}
	zero := mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1, Depth: 1} // room for more entries than a uint64 counts
	state := ImageFrontierStateV1{LeafDigest: testHashByte(1), Levels: []ImageFrontierLevelV1{{Zero: mdbx.TreeChildV1{ID: zero}}}}
	for _, tc := range []struct {
		entries, size uint64
		want          error
	}{
		{wrapped, 15_761_636_681_904_443, nil},
		{many, 65_595_999_999_999_997, nil},
		{many, 65_595_999_999_999_998, errImageFrontierInvalid},
		{many, 65_595_999_999_999_999, errImageFrontierInvalid},
		{many, 65_596_000_000_000_000, nil},
		{9_000_000_000_000, 576_460_752_303_423_488, errImageFrontierInvalid}, // no total reaches 2^59
	} {
		f, err := RestoreImageFrontierV1(tc.entries, tc.size, &[36]byte{0x80}, state)
		if any(err) != any(tc.want) || (f == nil) != (tc.want != nil) {
			t.Fatalf("%d entries of %d bytes = (%+v, %v), want %v", tc.entries, tc.size, f, err, tc.want)
		}
	}
}
