//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type imageCompleteEntryFixture struct {
	entries      []UTXOImageEntry
	entryCount   uint64
	logicalBytes uint64
	lastKey      *[36]byte
	frontier     ImageFrontierStateV1
	root         [32]byte
	top          mdbx.TreeTopV1
	altBranch    mdbx.TreeNodeIDV1
}

type imageCompletePathFixture struct {
	tipHeight   uint64
	baseHeight  uint64
	chainID     [32]byte
	genesisHash [32]byte
	pinHash100  [32]byte
	baseHash    [32]byte
	tipHash     [32]byte
	baseWork    [40]byte
	tipWork     [40]byte
	afterSupply *big.Int
}

type imageCompleteLengthSpec struct {
	partCP  int
	compCP  int
	oldAuth int
	newAuth int
	ev      int
}

type imageCompleteFixtureSpec struct {
	count         int
	entries       []UTXOImageEntry
	genesisBase   bool
	tipHeight     uint64
	activeProfile mdbx.StorageProfileV1
	profile       mdbx.StorageProfileV1
	replacement   bool
	mode          ImageReplacementModeV1
	qPtr          *uint64
	pinHeight     uint64
	dest          ImageDestinationV1
	nextGen       uint64
	releaseByte   byte
	excluded      *mdbx.InvalidBranchV1
}

type imageCompleteFixture struct {
	entries      imageCompleteEntryFixture
	path         imageCompletePathFixture
	spec         imageCompleteFixtureSpec
	input        ImageCompleteInputV1
	oldRaw       []byte
	partCPBytes  []byte
	compCPBytes  []byte
	wantAuth     []byte
	wantEv       []byte
	wantEvID     [32]byte
	wantCurBind  []byte
	wantLagBind  []byte
	wantComplete ImageCheckpointV1
}

type imageCompleteOrdinarySnapshot struct {
	stage               mdbx.OrdinaryStageV1
	hasCursor           bool
	cursor              mdbx.AuthorityPointV1
	target              mdbx.AuthorityPointV1
	oldSuffix           []mdbx.AuthorityPointV1
	newSuffix           []mdbx.AuthorityPointV1
	hasCapturedSide     bool
	capturedSide        mdbx.SelectedSideV1
	hasCarriedCleanup   bool
	carriedCleanupSpans []mdbx.CleanupSpanV1
	hasRecordedFailure  bool
	recordedFailureKind mdbx.RecordedFailureKindV1
	hasFailedBlockHash  bool
	failedBlockHash     [32]byte
	recordedExactResult []byte
	recordedEvidence    []byte
}

type imageCompleteStoredSnapshot struct {
	treeEncodeOK    bool
	treeRaw         []byte
	authorityVal    mdbx.StorageAuthorityV1
	lagGenID        uint64
	targetLagGenID  uint64
	sourceKind      mdbx.TreeSourceKindV1
	progressKind    mdbx.TreeProgressKindV1
	progressPayload []byte
	hasCarrier      bool
	carrierKind     mdbx.TreeSourceIntentKindV1
	carrierPayload  []byte
	hasCleanup      bool
	cleanupSpans    []mdbx.CleanupSpanV1
	hasReplay       bool
	replay          mdbx.ReplayV1
	hasOrdinary     bool
	ordinary        imageCompleteOrdinarySnapshot
	hasPending      bool
	pending         mdbx.StorageProfileV1
	hasExcluded     bool
	excluded        mdbx.InvalidBranchV1
	hasSelected     bool
	selected        mdbx.SelectedSideV1
	hasDetached     bool
	detached        mdbx.DetachedSuffixV1
}

type imageCompleteInputSnapshot struct {
	stored         imageCompleteStoredSnapshot
	hasOuter       bool
	outer          ImageSourceIntentV1
	expected       ImageCompleteExpectedOriginalV1
	entryCount     uint64
	logicalBytes   uint64
	hasLastKey     bool
	lastKey        [36]byte
	frontierLeaf   [32]byte
	frontierLevels []ImageFrontierLevelV1
	summaryRoot    [32]byte
	summaryTopKind mdbx.TreeTopKindV1
	hasSummaryNode bool
	summaryNode    mdbx.TreeNodeIDV1
	hasSupply      bool
	supplyText     string
	walkReq        ImageSeedWalkConfigV1
	walkAccepted   bool
	walkOrigin     ImageSeedWalkOriginV1
	walkRole       ImageSeedRoleV1
	walkStream     ImageSeedWalkStreamV1
	curVerdict     ImageSeedRoleVerdictV1
	hasCurNode     bool
	curNode        mdbx.TreeNodeIDV1
	lagVerdict     ImageSeedRoleVerdictV1
	hasLagNode     bool
	lagNode        mdbx.TreeNodeIDV1
	hasMismatch    bool
	mismatchRole   ImageSeedRoleV1
	mismatchKind   ImageSeedMismatchKindV1
	mismatchKey    []byte
}

type imageCompletePanicErr struct{ msg string }

func (e *imageCompletePanicErr) Error() string { return e.msg }

type imageCompleteValueErr string

func (e imageCompleteValueErr) Error() string { return string(e) }

func imageCompleteWork40FromUint64(v uint64) [40]byte {
	var out [40]byte
	binary.BigEndian.PutUint64(out[32:], v)
	return out
}

func imageCompleteWork40FromBig(v *big.Int) [40]byte {
	var out [40]byte
	b := v.Bytes()
	copy(out[40-len(b):], b)
	return out
}

func imageCompleteCloneKeyPtr(k *[36]byte) *[36]byte {
	if k == nil {
		return nil
	}
	v := *k
	return &v
}

func imageCompleteCloneTop(top mdbx.TreeTopV1) mdbx.TreeTopV1 {
	if top.Node == nil {
		return mdbx.TreeTopV1{Kind: top.Kind}
	}
	v := *top.Node
	return mdbx.TreeTopV1{Kind: top.Kind, Node: &v}
}

func imageCompleteCloneFrontier(f ImageFrontierStateV1) ImageFrontierStateV1 {
	return ImageFrontierStateV1{LeafDigest: f.LeafDigest, Levels: slices.Clone(f.Levels)}
}

func imageCompleteIndependentSubsidy(baseHeight uint64) *big.Int {
	ag, step := new(big.Int), new(big.Int)
	for h := uint64(1); h <= baseHeight; h++ {
		ag.Add(ag, step.SetUint64(BlockSubsidyBig(h, ag)))
	}
	return ag
}

func buildImageCompleteEntryFixture(t *testing.T, entries []UTXOImageEntry) imageCompleteEntryFixture {
	t.Helper()
	utxoMap := make(map[Outpoint]UtxoEntry, len(entries))
	f := NewImageFrontierV1()
	leaves, branches := 0, 0
	for i, e := range entries {
		utxoMap[e.Outpoint] = e.Entry
		deltas, err := f.PushStateEntryBytes(logicalStateEntryBytes(e.Outpoint, e.Entry))
		if err != nil {
			t.Fatalf("push entry %d: %v", i, err)
		}
		leaves, branches = countImageCompleteDeltas(deltas, leaves, branches)
	}
	root, finalDeltas, err := f.Finalize()
	if err != nil {
		t.Fatalf("finalize frontier: %v", err)
	}
	leaves, branches = countImageCompleteDeltas(finalDeltas, leaves, branches)
	return verifyImageCompleteEntries(t, entries, utxoMap, f, root, leaves, branches)
}

func buildImageCompleteEntries(t *testing.T, count int) imageCompleteEntryFixture {
	t.Helper()
	entries := make([]UTXOImageEntry, count)
	for i := range count {
		tx0 := byte(1 + 80*(i/2))
		entries[i] = testP2PKEntry(Outpoint{Txid: [32]byte{0: tx0}, Vout: uint32(i % 2)}, SUITE_ID_ML_DSA_87, 10, 1, false)
	}
	return buildImageCompleteEntryFixture(t, entries)
}

func buildImageCompleteGenesisEntries(t *testing.T) imageCompleteEntryFixture {
	t.Helper()
	genesis := initial148Hex(t, initial148GenesisBlockHex)
	if len(genesis) != 298 {
		t.Fatalf("genesis block length = %d, want 298", len(genesis))
	}
	tx, _, _, consumed, err := ParseTx(genesis[149:])
	if err != nil || consumed != 149 || len(tx.Outputs) == 0 || len(tx.Outputs[0].CovenantData) != 33 {
		t.Fatalf("genesis coinbase shape invalid: err=%v consumed=%d", err, consumed)
	}
	entry := UTXOImageEntry{
		Outpoint: Outpoint{Txid: initial148Array(t, initial148GenesisTxidHex), Vout: 0},
		Entry: UtxoEntry{
			Value: tx.Outputs[0].Value, CovenantType: tx.Outputs[0].CovenantType,
			CovenantData: tx.Outputs[0].CovenantData, CreatedByCoinbase: true,
		},
	}
	fx := buildImageCompleteEntryFixture(t, []UTXOImageEntry{entry})
	wantRoot := initial148Array(t, initial148GenesisRootHex)
	if !allImageChecks(fx.root == wantRoot, fx.entryCount == 1, fx.logicalBytes == 89, fx.top.Kind == mdbx.TreeTopLeafV1) {
		t.Fatalf("genesis entry oracle mismatch: count=%d bytes=%d top=%d root=%x", fx.entryCount, fx.logicalBytes, fx.top.Kind, fx.root)
	}
	return fx
}

func selectImageCompleteEntries(t *testing.T, spec imageCompleteFixtureSpec) imageCompleteEntryFixture {
	t.Helper()
	if spec.genesisBase {
		return buildImageCompleteGenesisEntries(t)
	}
	if spec.entries != nil {
		return buildImageCompleteEntryFixture(t, spec.entries)
	}
	return buildImageCompleteEntries(t, spec.count)
}

func countImageCompleteDeltas(deltas []ImageTreeNodeDeltaV1, leaves, branches int) (int, int) {
	for _, d := range deltas {
		if d.ID.Kind == mdbx.TreeNodeLeafV1 {
			leaves++
		} else {
			branches++
		}
	}
	return leaves, branches
}

func verifyImageCompleteEntries(t *testing.T, entries []UTXOImageEntry, utxoMap map[Outpoint]UtxoEntry, f *ImageFrontierV1, root [32]byte, leaves, branches int) imageCompleteEntryFixture {
	t.Helper()
	exp, top := seedWalkExpectedAndTop(entries)
	mapRoot := canonicalUTXORoot(utxoMap)
	if !allImageChecks(root == mapRoot, root == exp.UTXORoot, f.Count() == exp.EntryCount, f.Bytes() == exp.LogicalBytes) {
		t.Fatalf("entry oracle mismatch: count=%d/%d bytes=%d/%d", f.Count(), exp.EntryCount, f.Bytes(), exp.LogicalBytes)
	}
	verifyImageCompleteEntryStats(t, len(entries), f.Bytes(), leaves, branches, top.Kind)
	var lkPtr *[36]byte
	if lk, ok := f.LastKey(); ok {
		lkCopy := lk
		lkPtr = &lkCopy
	}
	if (lkPtr == nil) != (len(entries) == 0) {
		t.Fatalf("last key presence mismatch for count %d", len(entries))
	}
	var altBranch mdbx.TreeNodeIDV1
	if len(entries) == 6 {
		altBranch = chunkOracle(entries).left.child.ID
	}
	return imageCompleteEntryFixture{
		entries: entries, entryCount: f.Count(), logicalBytes: f.Bytes(),
		lastKey: lkPtr, frontier: f.State(), root: root, top: top, altBranch: altBranch,
	}
}

func verifyImageCompleteEntryStats(t *testing.T, count int, logicalBytes uint64, leaves, branches int, topKind mdbx.TreeTopKindV1) {
	t.Helper()
	wantByCount := map[int][4]uint64{
		0: {0, 0, 0, uint64(mdbx.TreeTopEmptyV1)},
		1: {89, 1, 0, uint64(mdbx.TreeTopLeafV1)},
		3: {267, 3, 2, uint64(mdbx.TreeTopBranchV1)},
		6: {534, 6, 5, uint64(mdbx.TreeTopBranchV1)},
	}
	want, ok := wantByCount[count]
	if !allImageChecks(ok, logicalBytes == want[0], uint64(leaves) == want[1], uint64(branches) == want[2], uint64(topKind) == want[3]) {
		t.Fatalf("entry stats for count %d: bytes=%d leaves=%d branches=%d top=%d", count, logicalBytes, leaves, branches, topKind)
	}
}

func buildImageCompletePath(t *testing.T, tipHeight uint64, utxoRoot [32]byte) imageCompletePathFixture {
	t.Helper()
	genBlock := initial148Hex(t, initial148GenesisBlockHex)
	if len(genBlock) != 298 {
		t.Fatalf("genesis block length = %d, want 298", len(genBlock))
	}
	genRaw := genBlock[:Initial148HeaderBytes]
	genHdr, err := ParseInitial148HeaderBytes(genRaw)
	genHash, hErr := Initial148BlockHash(genRaw)
	work0, wErr := WorkFromTarget(genHdr.Target)
	baseH, bErr := ImageBaseHeightV1(tipHeight)
	var preimage [16 + 298]byte
	copy(preimage[:16], "RUBIN-GENESIS-v1")
	copy(preimage[16:], genBlock)
	chainID := sha3.Sum256(preimage[:])
	wantChainID := initial148Array(t, "a0843219272b9068c0318fd1ba86c17ce1a119c69dbeb5d9f7d1a88dfeb4c039")
	ctxErr := replayEntryContext148(PublishedGenesisContextV1{ChainID: chainID, GenesisHash: genHash, Published: genBlock})
	wantBase := uint64(720)
	switch tipHeight {
	case 15120:
		wantBase = 0
	case 16560:
		wantBase = 1440
	}
	if !allImageChecks(err == nil, hErr == nil, wErr == nil, bErr == nil, ctxErr == nil, chainID == wantChainID, genHash == initial148Array(t, initial148GenesisHashHex), Initial148PowCheck(genRaw, genHdr.Target) == nil, baseH == wantBase) {
		t.Fatalf("genesis path setup failed: %v / %v / %v / %v / %v / %d", err, hErr, wErr, bErr, ctxErr, baseH)
	}
	return chainImageCompletePath(t, tipHeight, baseH, chainID, genHdr, genHash, utxoRoot, work0)
}

func checkImageCompleteHeaderSchedule(t *testing.T, ring, window []uint64, target [32]byte, h, ts uint64) {
	t.Helper()
	var prev11 [11]uint64
	k := int(min(h, 11))
	for i := range k {
		prev11[i] = ring[(h-1-uint64(i))%WINDOW_SIZE]
	}
	if err := validateTimestampRules(ts, h, prev11[:k]); err != nil {
		t.Fatalf("timestamp rules at height %d failed: %v", h, err)
	}
	if h%WINDOW_SIZE == 0 {
		for i := uint64(0); i < WINDOW_SIZE; i++ {
			window[i] = ring[(h-WINDOW_SIZE+i)%WINDOW_SIZE]
		}
		gotTarget, err := ReplayExpectedTargetV1(h, target, window)
		if err != nil || gotTarget != target {
			t.Fatalf("retarget at height %d failed: err=%v target=%x", h, err, gotTarget)
		}
	}
}

func stepImageCompletePathHeader(t *testing.T, genHdr Initial148Header, prev, utxoRoot [32]byte, h, ts uint64) ([32]byte, *big.Int) {
	t.Helper()
	raw := initial148BlockHeaderBytes(initial148BlockHead{
		version: genHdr.Version, parent: prev, merkle: genHdr.MerkleRoot,
		target: genHdr.Target, root: utxoRoot, timestamp: ts, nonce: h,
	})
	parsed, pErr := ParseInitial148HeaderBytes(raw)
	hash, hErr := Initial148BlockHash(raw)
	w, wErr := WorkFromTarget(parsed.Target)
	if !allImageChecks(pErr == nil, hErr == nil, wErr == nil, parsed.PrevBlockHash == prev, parsed.UtxoRoot == utxoRoot, Initial148PowCheck(raw, genHdr.Target) == nil) {
		t.Fatalf("header at height %d invalid: %v / %v / %v", h, pErr, hErr, wErr)
	}
	return hash, w
}

func chainImageCompletePath(t *testing.T, tipHeight, baseHeight uint64, chainID [32]byte, genHdr Initial148Header, genHash, utxoRoot [32]byte, work0 *big.Int) imageCompletePathFixture {
	t.Helper()
	prev, cum := genHash, new(big.Int).Set(work0)
	ring, window := make([]uint64, WINDOW_SIZE), make([]uint64, WINDOW_SIZE)
	ring[0] = genHdr.Timestamp
	var pin100, baseHash, tipHash [32]byte
	var baseWork, tipWork [40]byte
	if baseHeight == 0 {
		baseHash, baseWork = genHash, imageCompleteWork40FromBig(cum)
	}
	for h := uint64(1); h <= tipHeight; h++ {
		ts := genHdr.Timestamp + 121*h
		checkImageCompleteHeaderSchedule(t, ring, window, genHdr.Target, h, ts)
		hash, w := stepImageCompletePathHeader(t, genHdr, prev, utxoRoot, h, ts)
		cum.Add(cum, w)
		prev, ring[h%WINDOW_SIZE] = hash, ts
		if h == 100 {
			pin100 = hash
		}
		if h == baseHeight {
			baseHash, baseWork = hash, imageCompleteWork40FromBig(cum)
		}
		if h == tipHeight {
			tipHash, tipWork = hash, imageCompleteWork40FromBig(cum)
		}
	}
	return finishImageCompletePath(t, tipHeight, baseHeight, chainID, genHash, pin100, baseHash, tipHash, baseWork, tipWork, cum)
}

func finishImageCompletePath(t *testing.T, tipHeight, baseHeight uint64, chainID, genHash, pin100, baseHash, tipHash [32]byte, baseWork, tipWork [40]byte, cum *big.Int) imageCompletePathFixture {
	t.Helper()
	indSupply := imageCompleteIndependentSubsidy(baseHeight)
	gotSupply, err := ImageAfterBaseSupplyV1(baseHeight)
	wantSupply := big.NewInt(3363409724476)
	switch baseHeight {
	case 0:
		wantSupply = big.NewInt(0)
	case 1440:
		wantSupply = big.NewInt(6724510770385)
	}
	if !allImageChecks(err == nil, indSupply.Cmp(wantSupply) == 0, gotSupply.Cmp(wantSupply) == 0, cum.Uint64() == tipHeight+1, baseWork == imageCompleteWork40FromUint64(baseHeight+1), tipWork == imageCompleteWork40FromUint64(tipHeight+1)) {
		t.Fatalf("path invariants failed: base=%d tip=%d supply=%v/%v work=%v", baseHeight, tipHeight, indSupply, gotSupply, cum)
	}
	return imageCompletePathFixture{
		tipHeight: tipHeight, baseHeight: baseHeight, chainID: chainID,
		genesisHash: genHash, pinHash100: pin100, baseHash: baseHash, tipHash: tipHash,
		baseWork: baseWork, tipWork: tipWork, afterSupply: gotSupply,
	}
}

func imageCompleteDefaultSpec(count int, profile mdbx.StorageProfileV1) imageCompleteFixtureSpec {
	var qPtr *uint64
	if profile == mdbx.StorageProfileArchiveV1 {
		q := uint64(721)
		qPtr = &q
	}
	return imageCompleteFixtureSpec{
		count: count, tipHeight: 15840, activeProfile: mdbx.StorageProfilePrunedV1,
		profile: profile, replacement: false, mode: ImageReplacementNoneV1,
		qPtr: qPtr, pinHeight: 100,
		dest:    ImageDestinationV1{DatabaseID: testHashByte(0x33), ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4},
		nextGen: 5, releaseByte: 0x55,
	}
}

func imageCompleteGenesisSpec(profile mdbx.StorageProfileV1) imageCompleteFixtureSpec {
	spec := imageCompleteDefaultSpec(1, profile)
	spec.genesisBase, spec.tipHeight, spec.activeProfile = true, 15120, profile
	if profile == mdbx.StorageProfileArchiveV1 {
		q := uint64(1)
		spec.qPtr = &q
	}
	return spec
}

func normalizeImageCompleteSpec(spec imageCompleteFixtureSpec) imageCompleteFixtureSpec {
	if spec.activeProfile == 0 {
		spec.activeProfile = mdbx.StorageProfilePrunedV1
	}
	if spec.tipHeight == 0 {
		if spec.genesisBase {
			spec.tipHeight = 15120
		} else {
			spec.tipHeight = 15840
		}
	}
	return spec
}

func imageCompletePinHash(p imageCompletePathFixture, pinHeight uint64) [32]byte {
	switch pinHeight {
	case p.baseHeight:
		return p.baseHash
	case p.tipHeight:
		return p.tipHash
	default:
		return p.pinHash100
	}
}

func buildImageCompleteFixture(t *testing.T, spec imageCompleteFixtureSpec) imageCompleteFixture {
	t.Helper()
	spec = normalizeImageCompleteSpec(spec)
	entries := selectImageCompleteEntries(t, spec)
	path := buildImageCompletePath(t, spec.tipHeight, entries.root)
	intent := testValidImageSourceIntent(spec.profile, spec.replacement, spec.mode)
	intent.DatabaseID = spec.dest.DatabaseID
	intent.Context.ChainID, intent.Target.ChainID = path.chainID, path.chainID
	intent.Context.GenesisHash, intent.Target.GenesisHash = path.genesisHash, path.genesisHash
	intent.Context.ReleasePinDigest = testHashByte(spec.releaseByte)
	intent.Context.PinHeight, intent.Context.PinBlockHash = spec.pinHeight, imageCompletePinHash(path, spec.pinHeight)
	intent.Context.MinChainWork = path.tipWork
	intent.Target.TipHeight, intent.Target.TipHash, intent.Target.CumulativeChainwork = path.tipHeight, path.tipHash, path.tipWork
	intent.Base = ImageBaseV1{Height: path.baseHeight, BlockHash: path.baseHash, UTXORoot: entries.root}
	return assembleImageCompleteFixture(t, spec, entries, path, intent)
}

func assembleImageCompleteFixture(t *testing.T, spec imageCompleteFixtureSpec, entries imageCompleteEntryFixture, path imageCompletePathFixture, intent ImageSourceIntentV1) imageCompleteFixture {
	t.Helper()
	cp := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, true, spec.qPtr)
	cp.Destination = spec.dest
	cp.EntryCount, cp.LogicalBytes = entries.entryCount, entries.logicalBytes
	cp.LastKey, cp.Frontier, cp.RightEdge = imageCompleteCloneKeyPtr(entries.lastKey), imageCompleteCloneFrontier(entries.frontier), nil
	partCPBytes, err := cp.Encode()
	tree := testReplayTreeForCheckpoint(cp)
	tree.Authority.ActiveProfile = spec.activeProfile
	tree.Authority.NextGenerationID = spec.nextGen
	tree.Authority.ExcludedInvalidBranch = spec.excluded
	oldRaw, oErr := EncodeImageAuthorityEnvelopeV1(tree, cp, !spec.replacement)
	stored, dErr := mdbx.DecodeTreeAuthorityV1(oldRaw)
	if !allImageChecks(err == nil, oErr == nil, dErr == nil) {
		t.Fatalf("build stored partial fixture: %v / %v / %v", err, oErr, dErr)
	}
	return buildImageCompleteOracle(t, spec, entries, path, cp, tree, stored, oldRaw, partCPBytes)
}

func buildImageCompleteOracle(t *testing.T, spec imageCompleteFixtureSpec, entries imageCompleteEntryFixture, path imageCompletePathFixture, cp ImageCheckpointV1, tree, stored mdbx.TreeAuthorityV1, oldRaw, partCPBytes []byte) imageCompleteFixture {
	t.Helper()
	compCP := cp
	compCP.Status = mdbx.TreeProgressCompleteV1
	compCP.LastKey, compCP.Frontier = imageCompleteCloneKeyPtr(cp.LastKey), imageCompleteCloneFrontier(cp.Frontier)
	compCP.TailCursor = &ImageTailCursorV1{Height: cp.OriginalSourceIntent.Base.Height, BlockHash: cp.OriginalSourceIntent.Base.BlockHash}
	compCPBytes, err := compCP.Encode()
	wantAuth, aErr := EncodeImageAuthorityEnvelopeV1(tree, compCP, !spec.replacement)
	wantEv, eErr := (mdbx.TreeEvidenceV1{OriginalDatabaseID: spec.dest.DatabaseID, OriginalCurrentID: spec.dest.TargetCurrentID, OriginalLagID: spec.dest.TargetLagID, Payload: wantAuth}).Encode()
	if !allImageChecks(err == nil, aErr == nil, eErr == nil) {
		t.Fatalf("build oracle outputs: %v / %v / %v", err, aErr, eErr)
	}
	evID := sha3.Sum256(wantEv)
	wantCur := buildImageCompleteOracleBinding(t, cp.OriginalSourceIntent, spec.dest, path.baseWork, entries.top, evID, mdbx.TreeOriginalCurrentV1)
	wantLag := buildImageCompleteOracleBinding(t, cp.OriginalSourceIntent, spec.dest, path.baseWork, entries.top, evID, mdbx.TreeOriginalLagV1)
	return imageCompleteFixture{
		entries: entries, path: path, spec: spec, input: buildImageCompleteInput(t, spec, entries, path, cp.OriginalSourceIntent, stored),
		oldRaw: oldRaw, partCPBytes: partCPBytes, compCPBytes: compCPBytes,
		wantAuth: wantAuth, wantEv: wantEv, wantEvID: evID, wantCurBind: wantCur, wantLagBind: wantLag, wantComplete: compCP,
	}
}

func buildImageCompleteOracleBinding(t *testing.T, intent ImageSourceIntentV1, dest ImageDestinationV1, baseWork [40]byte, top mdbx.TreeTopV1, evID [32]byte, role mdbx.TreeOriginalRoleV1) []byte {
	t.Helper()
	raw, err := (mdbx.RootBindingV1{
		DatabaseID: dest.DatabaseID, CommitmentVersion: intent.Context.CommitmentVersion,
		ChainID: intent.Context.ChainID, GenesisHash: intent.Context.GenesisHash,
		Endpoint:   mdbx.TreeEndpointV1{Kind: mdbx.TreeEndpointAppliedV1, Height: intent.Base.Height, BlockHash: intent.Base.BlockHash, CumulativeChainwork: baseWork},
		RootDigest: intent.Base.UTXORoot, Top: imageCompleteCloneTop(top),
		Assurance: mdbx.TreeAssuranceV1{
			Kind:   mdbx.TreeAssuranceImportedBaseV1,
			Import: &mdbx.TreeImportReferenceV1{OriginalDatabaseID: dest.DatabaseID, OriginalCurrentID: dest.TargetCurrentID, OriginalLagID: dest.TargetLagID, OriginalRole: role, EvidenceID: evID},
		},
	}).Encode()
	if err != nil {
		t.Fatalf("encode oracle binding: %v", err)
	}
	return raw
}

func assertImageCompleteWalkBudget(t *testing.T, entryCount uint64, limits ImageSeedWalkLimitsV1) {
	t.Helper()
	entryPages, nodePages := uint64(1), uint64(1)
	if entryCount > 1 {
		entryPages, nodePages = entryCount, 2*entryCount-1
	}
	minPages := 2 * (entryPages + nodePages)
	minBytes := 2 * (entryPages*65_604 + nodePages*186)
	if _, err := imageSeedWalkFrameBytes(limits); err != nil || limits.MaxTotalPages < minPages || limits.MaxReadBytes < minBytes {
		t.Fatalf("walk limits insufficient for %d entries: err=%v pages=%d<%d bytes=%d<%d", entryCount, err, limits.MaxTotalPages, minPages, limits.MaxReadBytes, minBytes)
	}
}

func buildImageCompleteInput(t *testing.T, spec imageCompleteFixtureSpec, entries imageCompleteEntryFixture, path imageCompletePathFixture, intent ImageSourceIntentV1, stored mdbx.TreeAuthorityV1) ImageCompleteInputV1 {
	t.Helper()
	limits := seedWalkMinimalLimits(64, 64<<20)
	assertImageCompleteWalkBudget(t, entries.entryCount, limits)
	var outer *ImageSourceIntentV1
	if spec.replacement {
		copyIntent := intent
		outer = &copyIntent
	}
	return ImageCompleteInputV1{
		StoredAuthority:  stored,
		OuterIntent:      outer,
		ExpectedOriginal: ImageCompleteExpectedOriginalV1{Intent: intent, Destination: spec.dest, BaseWork: path.baseWork},
		TerminalSummary: ImageCompleteTerminalSummaryV1{
			EntryCount: entries.entryCount, LogicalBytes: entries.logicalBytes,
			LastKey: imageCompleteCloneKeyPtr(entries.lastKey), Frontier: imageCompleteCloneFrontier(entries.frontier),
			UTXORoot: entries.root, Top: imageCompleteCloneTop(entries.top), AfterBaseSupply: new(big.Int).Set(path.afterSupply),
		},
		WalkRequest: ImageSeedWalkConfigV1{
			CurrentGeneration: spec.dest.TargetCurrentID, LagGeneration: spec.dest.TargetLagID,
			Expected: ImageSeedExpectedV1{UTXORoot: entries.root, EntryCount: entries.entryCount, LogicalBytes: entries.logicalBytes},
			Limits:   limits,
		},
		WalkOutcome: ImageSeedWalkOutcomeV1{
			Accepted: true, Origin: ImageSeedWalkOriginNoneV1,
			Current: ImageSeedRoleVerdictV1{Role: ImageSeedRoleCurrentV1, Generation: spec.dest.TargetCurrentID, Verified: true, Root: entries.root, EntryCount: entries.entryCount, LogicalBytes: entries.logicalBytes, Top: imageCompleteCloneTop(entries.top)},
			Lag:     ImageSeedRoleVerdictV1{Role: ImageSeedRoleLagV1, Generation: spec.dest.TargetLagID, Verified: true, Root: entries.root, EntryCount: entries.entryCount, LogicalBytes: entries.logicalBytes, Top: imageCompleteCloneTop(entries.top)},
		},
	}
}

func snapshotImageCompleteInput(in ImageCompleteInputV1) imageCompleteInputSnapshot {
	snap := imageCompleteInputSnapshot{
		stored:         snapshotImageCompleteStored(in.StoredAuthority),
		expected:       in.ExpectedOriginal,
		entryCount:     in.TerminalSummary.EntryCount,
		logicalBytes:   in.TerminalSummary.LogicalBytes,
		frontierLeaf:   in.TerminalSummary.Frontier.LeafDigest,
		frontierLevels: slices.Clone(in.TerminalSummary.Frontier.Levels),
		summaryRoot:    in.TerminalSummary.UTXORoot,
		summaryTopKind: in.TerminalSummary.Top.Kind,
		walkReq:        in.WalkRequest,
		walkAccepted:   in.WalkOutcome.Accepted,
		walkOrigin:     in.WalkOutcome.Origin,
		walkRole:       in.WalkOutcome.Role,
		walkStream:     in.WalkOutcome.Stream,
		curVerdict:     in.WalkOutcome.Current,
		lagVerdict:     in.WalkOutcome.Lag,
	}
	snap.curVerdict.Top.Node, snap.lagVerdict.Top.Node = nil, nil
	snapshotImageCompleteSummaryPtrs(in, &snap)
	snapshotImageCompleteWalkPtrs(in, &snap)
	return snap
}

func snapshotImageCompleteStored(tree mdbx.TreeAuthorityV1) imageCompleteStoredSnapshot {
	treeRaw, err := tree.Encode()
	authVal := tree.Authority
	authVal.Cleanup, authVal.Replay, authVal.Ordinary = nil, nil, nil
	authVal.PendingTargetProfile, authVal.ExcludedInvalidBranch = nil, nil
	authVal.SelectedSide, authVal.DetachedSuffix = nil, nil
	snap := imageCompleteStoredSnapshot{
		treeEncodeOK:    err == nil,
		treeRaw:         treeRaw,
		authorityVal:    authVal,
		lagGenID:        tree.LagGenerationID,
		targetLagGenID:  tree.TargetLagGenerationID,
		sourceKind:      tree.SourceKind,
		progressKind:    tree.Progress.Kind,
		progressPayload: slices.Clone(tree.Progress.Payload),
	}
	if tree.SourceIntent != nil {
		snap.hasCarrier, snap.carrierKind, snap.carrierPayload = true, tree.SourceIntent.Kind, slices.Clone(tree.SourceIntent.Payload)
	}
	snapshotImageCompleteAuthorityPhasePtrs(tree.Authority, &snap)
	snapshotImageCompleteAuthorityDescPtrs(tree.Authority, &snap)
	return snap
}

func snapshotImageCompleteAuthorityPhasePtrs(a mdbx.StorageAuthorityV1, snap *imageCompleteStoredSnapshot) {
	if a.Cleanup != nil {
		snap.hasCleanup, snap.cleanupSpans = true, slices.Clone(a.Cleanup.Spans)
	}
	if a.Replay != nil {
		snap.hasReplay, snap.replay = true, *a.Replay
	}
	if a.Ordinary != nil {
		snap.hasOrdinary, snap.ordinary = true, snapshotImageCompleteOrdinary(a.Ordinary)
	}
	if a.PendingTargetProfile != nil {
		snap.hasPending, snap.pending = true, *a.PendingTargetProfile
	}
}

func snapshotImageCompleteAuthorityDescPtrs(a mdbx.StorageAuthorityV1, snap *imageCompleteStoredSnapshot) {
	if a.ExcludedInvalidBranch != nil {
		snap.hasExcluded = true
		snap.excluded = mdbx.InvalidBranchV1{
			FirstInvalidHeight:    a.ExcludedInvalidBranch.FirstInvalidHeight,
			FirstInvalidBlockHash: a.ExcludedInvalidBranch.FirstInvalidBlockHash,
			ExactConsensusError:   slices.Clone(a.ExcludedInvalidBranch.ExactConsensusError),
		}
	}
	if a.SelectedSide != nil {
		snap.hasSelected, snap.selected = true, *a.SelectedSide
	}
	if a.DetachedSuffix != nil {
		snap.hasDetached = true
		snap.detached = mdbx.DetachedSuffixV1{
			Entries:      slices.Clone(a.DetachedSuffix.Entries),
			Cursor:       a.DetachedSuffix.Cursor,
			EntryCount:   a.DetachedSuffix.EntryCount,
			LogicalBytes: a.DetachedSuffix.LogicalBytes,
		}
	}
}

func snapshotImageCompleteOrdinary(o *mdbx.OrdinaryApplyV1) imageCompleteOrdinarySnapshot {
	out := imageCompleteOrdinarySnapshot{
		stage:     o.Stage,
		target:    o.Target,
		oldSuffix: slices.Clone(o.OldSuffix),
		newSuffix: slices.Clone(o.NewSuffix),
	}
	if o.Cursor != nil {
		out.hasCursor, out.cursor = true, *o.Cursor
	}
	if o.CapturedSelectedSide != nil {
		out.hasCapturedSide, out.capturedSide = true, *o.CapturedSelectedSide
	}
	if o.CarriedCleanup != nil {
		out.hasCarriedCleanup, out.carriedCleanupSpans = true, slices.Clone(o.CarriedCleanup.Spans)
	}
	if o.RecordedFailure != nil {
		snapshotImageCompleteRecordedFailure(o.RecordedFailure, &out)
	}
	return out
}

func snapshotImageCompleteRecordedFailure(rf *mdbx.RecordedFailureV1, out *imageCompleteOrdinarySnapshot) {
	out.hasRecordedFailure = true
	out.recordedFailureKind = rf.Kind
	out.recordedExactResult = slices.Clone(rf.ExactResult)
	out.recordedEvidence = slices.Clone(rf.Evidence)
	if rf.FailedBlockHash != nil {
		out.hasFailedBlockHash, out.failedBlockHash = true, *rf.FailedBlockHash
	}
}

func snapshotImageCompleteSummaryPtrs(in ImageCompleteInputV1, snap *imageCompleteInputSnapshot) {
	if in.OuterIntent != nil {
		snap.hasOuter, snap.outer = true, *in.OuterIntent
	}
	if in.TerminalSummary.LastKey != nil {
		snap.hasLastKey, snap.lastKey = true, *in.TerminalSummary.LastKey
	}
	if in.TerminalSummary.Top.Node != nil {
		snap.hasSummaryNode, snap.summaryNode = true, *in.TerminalSummary.Top.Node
	}
	if in.TerminalSummary.AfterBaseSupply != nil {
		snap.hasSupply, snap.supplyText = true, in.TerminalSummary.AfterBaseSupply.String()
	}
}

func snapshotImageCompleteWalkPtrs(in ImageCompleteInputV1, snap *imageCompleteInputSnapshot) {
	if in.WalkOutcome.Current.Top.Node != nil {
		snap.hasCurNode, snap.curNode = true, *in.WalkOutcome.Current.Top.Node
	}
	if in.WalkOutcome.Lag.Top.Node != nil {
		snap.hasLagNode, snap.lagNode = true, *in.WalkOutcome.Lag.Top.Node
	}
	if in.WalkOutcome.Mismatch != nil {
		snap.hasMismatch, snap.mismatchRole, snap.mismatchKind, snap.mismatchKey = true, in.WalkOutcome.Mismatch.Role, in.WalkOutcome.Mismatch.Kind, slices.Clone(in.WalkOutcome.Mismatch.Key)
	}
}

func assertImageCompleteInputPreserved(t *testing.T, before imageCompleteInputSnapshot, in ImageCompleteInputV1) {
	t.Helper()
	if !reflect.DeepEqual(before, snapshotImageCompleteInput(in)) {
		t.Fatal("input mutated during derivation")
	}
}

func assertImageCompleteSuccess(t *testing.T, fx imageCompleteFixture, got ImageCompleteDerivedV1, err error, lens imageCompleteLengthSpec) {
	t.Helper()
	if err != nil {
		t.Fatalf("DeriveImageCompleteV1 returned error: %v", err)
	}
	gotCur, cErr := mdbx.DecodeRootBindingV1(got.CurrentRootBinding)
	gotLag, lErr := mdbx.DecodeRootBindingV1(got.LagRootBinding)
	gotEv, eErr := mdbx.DecodeTreeEvidenceV1(got.Evidence)
	if !allImageChecks(cErr == nil, lErr == nil, eErr == nil) {
		t.Fatalf("decode derived outputs failed: %v / %v / %v", cErr, lErr, eErr)
	}
	if !allImageChecks(gotCur.Assurance.Kind == mdbx.TreeAssuranceImportedBaseV1, gotCur.Assurance.Import != nil) || gotCur.Assurance.Import.EvidenceID != fx.wantEvID {
		t.Fatalf("CURRENT EvidenceID mismatch: got %+v want %x", gotCur.Assurance, fx.wantEvID)
	}
	assertImageCompleteRoleBindings(t, fx, got, gotCur, gotLag)
	assertImageCompleteEvidenceAndAuthority(t, fx, got, gotEv, lens)
}

func assertImageCompleteRoleBindings(t *testing.T, fx imageCompleteFixture, got ImageCompleteDerivedV1, cur, lag mdbx.RootBindingV1) {
	t.Helper()
	if !allImageChecks(got.EvidenceID == fx.wantEvID, lag.Assurance.Kind == mdbx.TreeAssuranceImportedBaseV1, lag.Assurance.Import != nil) || lag.Assurance.Import.EvidenceID != fx.wantEvID {
		t.Fatalf("LAG or derived EvidenceID mismatch: got=%x lag=%+v want=%x", got.EvidenceID, lag.Assurance, fx.wantEvID)
	}
	wantCurRef := mdbx.TreeImportReferenceV1{OriginalDatabaseID: fx.spec.dest.DatabaseID, OriginalCurrentID: fx.spec.dest.TargetCurrentID, OriginalLagID: fx.spec.dest.TargetLagID, OriginalRole: mdbx.TreeOriginalCurrentV1, EvidenceID: fx.wantEvID}
	wantLagRef := wantCurRef
	wantLagRef.OriginalRole = mdbx.TreeOriginalLagV1
	if *cur.Assurance.Import != wantCurRef {
		t.Fatalf("CURRENT import reference mismatch: got %+v want %+v", *cur.Assurance.Import, wantCurRef)
	}
	if *lag.Assurance.Import != wantLagRef {
		t.Fatalf("LAG import reference mismatch: got %+v want %+v", *lag.Assurance.Import, wantLagRef)
	}
	assertImageCompleteEndpointsAndHeaders(t, fx, got, cur, lag)
}

func assertImageCompleteEndpointsAndHeaders(t *testing.T, fx imageCompleteFixture, got ImageCompleteDerivedV1, cur, lag mdbx.RootBindingV1) {
	t.Helper()
	wantEp := mdbx.TreeEndpointV1{Kind: mdbx.TreeEndpointAppliedV1, Height: fx.path.baseHeight, BlockHash: fx.path.baseHash, CumulativeChainwork: fx.path.baseWork}
	if cur.Endpoint != wantEp {
		t.Fatalf("CURRENT endpoint mismatch: got %+v want %+v", cur.Endpoint, wantEp)
	}
	if lag.Endpoint != wantEp {
		t.Fatalf("LAG endpoint mismatch: got %+v want %+v", lag.Endpoint, wantEp)
	}
	intent := fx.wantComplete.OriginalSourceIntent
	for idx, b := range []mdbx.RootBindingV1{cur, lag} {
		if !allImageChecks(b.DatabaseID == fx.spec.dest.DatabaseID, b.CommitmentVersion == intent.Context.CommitmentVersion, b.ChainID == intent.Context.ChainID, b.GenesisHash == intent.Context.GenesisHash, b.RootDigest == fx.entries.root, b.Top.Kind == fx.entries.top.Kind, imageCompletePtrEqual(b.Top.Node, fx.entries.top.Node)) {
			t.Fatalf("binding %d identity or top mismatch: %+v", idx, b)
		}
	}
	if !allImageChecks(got.OriginalCurrentID == fx.spec.dest.TargetCurrentID, got.OriginalLagID == fx.spec.dest.TargetLagID) {
		t.Fatalf("generation IDs = (%d,%d), want (%d,%d)", got.OriginalCurrentID, got.OriginalLagID, fx.spec.dest.TargetCurrentID, fx.spec.dest.TargetLagID)
	}
}

func assertImageCompleteEvidenceAndAuthority(t *testing.T, fx imageCompleteFixture, got ImageCompleteDerivedV1, gotEv mdbx.TreeEvidenceV1, lens imageCompleteLengthSpec) {
	t.Helper()
	if !allImageChecks(bytes.Equal(got.CurrentRootBinding, fx.wantCurBind), bytes.Equal(got.LagRootBinding, fx.wantLagBind), bytes.Equal(got.Evidence, fx.wantEv), bytes.Equal(got.Authority, fx.wantAuth)) {
		t.Fatal("derived canonical bytes differ from independent oracle")
	}
	if !allImageChecks(gotEv.OriginalDatabaseID == fx.spec.dest.DatabaseID, gotEv.OriginalCurrentID == fx.spec.dest.TargetCurrentID, gotEv.OriginalLagID == fx.spec.dest.TargetLagID, bytes.Equal(gotEv.Payload, fx.wantAuth), sha3.Sum256(got.Evidence) == fx.wantEvID) {
		t.Fatal("evidence frame fields or digest mismatch")
	}
	assertImageCompleteDecodedAuthority(t, fx, got, lens)
}

func assertImageCompleteDecodedAuthority(t *testing.T, fx imageCompleteFixture, got ImageCompleteDerivedV1, lens imageCompleteLengthSpec) {
	t.Helper()
	gotTree, tErr := mdbx.DecodeTreeAuthorityV1(got.Authority)
	gotCP, cErr := DecodeImageCheckpointV1(gotTree.Progress.Payload)
	if !allImageChecks(tErr == nil, cErr == nil, reflect.DeepEqual(gotCP, fx.wantComplete)) {
		t.Fatalf("decoded COMPLETE authority/checkpoint mismatch: %v / %v", tErr, cErr)
	}
	if !allImageChecks(
		gotTree.Authority.ActiveProfile == fx.spec.activeProfile,
		gotTree.Progress.Kind == mdbx.TreeProgressCompleteV1,
		gotTree.Authority.Replay.Cursor == (mdbx.ReplayCursorV1{}),
		(gotTree.SourceIntent != nil) == (!fx.spec.replacement),
		gotTree.Authority.ActiveGenerationID == fx.spec.dest.ActiveCurrentID,
		gotTree.LagGenerationID == fx.spec.dest.ActiveLagID,
		gotTree.Authority.Replay.TargetGenerationID == fx.spec.dest.TargetCurrentID,
		gotTree.TargetLagGenerationID == fx.spec.dest.TargetLagID,
		gotTree.Authority.NextGenerationID == fx.spec.nextGen,
		reflect.DeepEqual(gotTree.Authority.ExcludedInvalidBranch, fx.spec.excluded),
	) {
		t.Fatalf("decoded COMPLETE envelope fields invalid: active=%d kind=%d carrier=%t", gotTree.Authority.ActiveProfile, gotTree.Progress.Kind, gotTree.SourceIntent != nil)
	}
	assertImageCompleteIntentOffsetsAndLengths(t, fx, got, gotTree.Progress.Payload, lens)
}

func assertImageCompleteIntentOffsetsAndLengths(t *testing.T, fx imageCompleteFixture, got ImageCompleteDerivedV1, cpRaw []byte, lens imageCompleteLengthSpec) {
	t.Helper()
	intentRaw := cpRaw[3:467]
	var wantTip [80]byte
	copy(wantTip[0:32], fx.path.tipHash[:])
	binary.BigEndian.PutUint64(wantTip[32:40], fx.path.tipHeight)
	copy(wantTip[40:80], fx.path.tipWork[:])
	var wantBase [72]byte
	binary.BigEndian.PutUint64(wantBase[0:8], fx.path.baseHeight)
	copy(wantBase[8:40], fx.path.baseHash[:])
	copy(wantBase[40:72], fx.entries.root[:])
	if !bytes.Equal(intentRaw[312:392], wantTip[:]) || !bytes.Equal(intentRaw[392:464], wantBase[:]) {
		t.Fatal("embedded intent target or base byte ranges differ from big-endian layout")
	}
	if !allImageChecks(len(fx.partCPBytes) == lens.partCP, len(cpRaw) == lens.compCP, len(fx.oldRaw) == lens.oldAuth, len(got.Authority) == lens.newAuth, len(got.Evidence) == lens.ev) {
		t.Fatalf("byte lengths = (%d,%d,%d,%d,%d), want (%d,%d,%d,%d,%d)", len(fx.partCPBytes), len(cpRaw), len(fx.oldRaw), len(got.Authority), len(got.Evidence), lens.partCP, lens.compCP, lens.oldAuth, lens.newAuth, lens.ev)
	}
}

func assertImageCompleteCause(t *testing.T, ce *ImageCompleteErrorV1, wantCause error, wantText string) {
	t.Helper()
	if any(ce.Cause) != any(wantCause) || any(ce.Unwrap()) != any(ce.Cause) {
		t.Fatalf("cause/unwrap mismatch: cause=%#v unwrap=%#v want=%#v", ce.Cause, ce.Unwrap(), wantCause)
	}
	wantMsg := fmt.Sprintf("image complete failed: kind=%d source=%d field=%d role=%d", ce.Kind, ce.Source, ce.Field, ce.Role)
	if wantCause != nil {
		if wantText == "" {
			wantText = wantCause.Error()
		}
		wantMsg += ": " + wantText
	}
	if ce.Error() != wantMsg {
		t.Fatalf("error text = %q, want %q", ce.Error(), wantMsg)
	}
}

func assertImageCompleteRefused(t *testing.T, in ImageCompleteInputV1, wantKind ImageCompleteFailureKindV1, wantSrc ImageCompleteSourceV1, wantField ImageCompleteFieldV1, wantRole ImageSeedRoleV1, wantCause error, wantText string) {
	t.Helper()
	before := snapshotImageCompleteInput(in)
	got, err := DeriveImageCompleteV1(in)
	if err == nil {
		t.Fatalf("expected refusal (%d/%d/%d/%d), got success", wantKind, wantSrc, wantField, wantRole)
	}
	var ce *ImageCompleteErrorV1
	if !errors.As(err, &ce) || ce == nil {
		t.Fatalf("expected *ImageCompleteErrorV1, got %T (%v)", err, err)
	}
	if !allImageChecks(ce.Kind == wantKind, ce.Source == wantSrc, ce.Field == wantField, ce.Role == wantRole) {
		t.Fatalf("refusal = (%d/%d/%d/%d), want (%d/%d/%d/%d)", ce.Kind, ce.Source, ce.Field, ce.Role, wantKind, wantSrc, wantField, wantRole)
	}
	assertImageCompleteCause(t, ce, wantCause, wantText)
	if !reflect.DeepEqual(got, ImageCompleteDerivedV1{}) {
		t.Fatalf("non-zero derived output on refusal: %+v", got)
	}
	assertImageCompleteInputPreserved(t, before, in)
}

func runImageCompletePositiveFixture(t *testing.T, fx imageCompleteFixture, lens imageCompleteLengthSpec) {
	t.Helper()
	if fx.input.StoredAuthority.Authority.ActiveProfile != fx.spec.activeProfile {
		t.Fatalf("stored active profile = %d, want %d", fx.input.StoredAuthority.Authority.ActiveProfile, fx.spec.activeProfile)
	}
	before := snapshotImageCompleteInput(fx.input)
	got, err := DeriveImageCompleteV1(fx.input)
	assertImageCompleteSuccess(t, fx, got, err, lens)
	assertImageCompleteInputPreserved(t, before, fx.input)
}

func TestImageCompleteLawPruned(t *testing.T) {
	cases := []struct {
		name      string
		count     int
		pinHeight uint64
		lens      imageCompleteLengthSpec
	}{
		{"count_0", 0, 100, imageCompleteLengthSpec{549, 589, 1239, 1279, 1332}},
		{"count_1", 1, 100, imageCompleteLengthSpec{619, 659, 1309, 1349, 1402}},
		{"count_6", 6, 100, imageCompleteLengthSpec{763, 803, 1453, 1493, 1546}},
		{"count_6_pin_at_base", 6, 720, imageCompleteLengthSpec{763, 803, 1453, 1493, 1546}},
		{"count_6_pin_at_tip", 6, 15840, imageCompleteLengthSpec{763, 803, 1453, 1493, 1546}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := imageCompleteDefaultSpec(tc.count, mdbx.StorageProfilePrunedV1)
			spec.pinHeight = tc.pinHeight
			runImageCompletePositiveFixture(t, buildImageCompleteFixture(t, spec), tc.lens)
		})
	}
	t.Run("high_prefix_branch", func(t *testing.T) {
		spec := imageCompleteDefaultSpec(3, mdbx.StorageProfilePrunedV1)
		spec.entries = seedWalkHighPrefixEntries()
		fx := buildImageCompleteFixture(t, spec)
		if fx.entries.top.Kind != mdbx.TreeTopBranchV1 || fx.entries.top.Node == nil || fx.entries.top.Node.Depth != 1 || fx.entries.top.Node.Prefix != ([36]byte{0x80}) {
			t.Fatalf("high-prefix top mismatch: %+v", fx.entries.top)
		}
		runImageCompletePositiveFixture(t, fx, imageCompleteLengthSpec{691, 731, 1381, 1421, 1474})
	})
	t.Run("genesis_base_h15120", func(t *testing.T) {
		fx := buildImageCompleteFixture(t, imageCompleteGenesisSpec(mdbx.StorageProfilePrunedV1))
		runImageCompletePositiveFixture(t, fx, imageCompleteLengthSpec{619, 659, 1309, 1349, 1402})
	})
}

func TestImageCompleteLawArchive(t *testing.T) {
	cases := []struct {
		name string
		spec imageCompleteFixtureSpec
		lens imageCompleteLengthSpec
	}{
		{"count_0", imageCompleteDefaultSpec(0, mdbx.StorageProfileArchiveV1), imageCompleteLengthSpec{557, 597, 1247, 1287, 1340}},
		{"count_1", imageCompleteDefaultSpec(1, mdbx.StorageProfileArchiveV1), imageCompleteLengthSpec{627, 667, 1317, 1357, 1410}},
		{"count_6", imageCompleteDefaultSpec(6, mdbx.StorageProfileArchiveV1), imageCompleteLengthSpec{771, 811, 1461, 1501, 1554}},
		{"active_archive_first_install", func() imageCompleteFixtureSpec {
			s := imageCompleteDefaultSpec(6, mdbx.StorageProfileArchiveV1)
			s.activeProfile = mdbx.StorageProfileArchiveV1
			return s
		}(), imageCompleteLengthSpec{771, 811, 1461, 1501, 1554}},
		{"genesis_base_h15120_q1", imageCompleteGenesisSpec(mdbx.StorageProfileArchiveV1), imageCompleteLengthSpec{627, 667, 1317, 1357, 1410}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runImageCompletePositiveFixture(t, buildImageCompleteFixture(t, tc.spec), tc.lens)
		})
	}
}

func TestImageCompleteLawIntent(t *testing.T) {
	runImageCompleteIntentPositive(t)
	runImageCompleteStoredRefusals(t)
	runImageCompleteReplacementOuterRefusals(t)
	runImageCompleteProgressAndHistoryRefusals(t)
	runImageCompleteExpectedDomainRefusals(t)
}

func runImageCompleteIntentPositive(t *testing.T) {
	t.Helper()
	cases := []struct {
		name   string
		config func(*imageCompleteFixtureSpec)
		edit   func(*imageCompleteFixture)
		lens   *imageCompleteLengthSpec
	}{
		{"economy_replacement", func(s *imageCompleteFixtureSpec) { s.replacement, s.mode = true, ImageReplacementEconomyV1 }, nil, &imageCompleteLengthSpec{763, 803, 984, 1024, 1077}},
		{"retained_old_replacement", func(s *imageCompleteFixtureSpec) { s.replacement, s.mode = true, ImageReplacementRetainedOldV1 }, nil, &imageCompleteLengthSpec{763, 803, 984, 1024, 1077}},
		{"ordinary_pair_5_6", func(s *imageCompleteFixtureSpec) {
			s.dest = ImageDestinationV1{DatabaseID: testHashByte(0x33), ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 5, TargetLagID: 6}
			s.nextGen = 7
		}, nil, &imageCompleteLengthSpec{763, 803, 1453, 1493, 1546}},
		{"ordinary_matching_outer_intent", nil, func(fx *imageCompleteFixture) {
			outer := fx.input.ExpectedOriginal.Intent
			fx.input.OuterIntent = &outer
		}, &imageCompleteLengthSpec{763, 803, 1453, 1493, 1546}},
		{"preserves_excluded_invalid_branch", func(s *imageCompleteFixtureSpec) {
			s.excluded = &mdbx.InvalidBranchV1{FirstInvalidHeight: 9, FirstInvalidBlockHash: testHashByte(0xab), ExactConsensusError: []byte("BLOCK_ERR_POW_INVALID")}
		}, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1)
			if tc.config != nil {
				tc.config(&spec)
			}
			fx := buildImageCompleteFixture(t, spec)
			if tc.edit != nil {
				tc.edit(&fx)
			}
			lens := imageCompleteLengthSpec{len(fx.partCPBytes), len(fx.compCPBytes), len(fx.oldRaw), len(fx.wantAuth), len(fx.wantEv)}
			if tc.lens != nil {
				lens = *tc.lens
			}
			runImageCompletePositiveFixture(t, fx, lens)
		})
	}
}

type imageCompleteStoredCase struct {
	name      string
	mutate    func(*imageCompleteFixture)
	src       ImageCompleteSourceV1
	field     ImageCompleteFieldV1
	wantCause error
}

func imageCompleteMustFailEncode(t *testing.T, tree mdbx.TreeAuthorityV1) error {
	t.Helper()
	if _, err := tree.Encode(); err != nil {
		return err
	}
	t.Fatal("expected TreeAuthorityV1.Encode to fail")
	return nil
}

func runImageCompleteStoredCases(t *testing.T, cases []imageCompleteStoredCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := buildImageCompleteFixture(t, imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1))
			tc.mutate(&fx)
			assertImageCompleteRefused(t, fx.input, ImageCompleteFailureInvalidStoredV1, tc.src, tc.field, 0, tc.wantCause, "")
		})
	}
}

func runImageCompleteStoredRefusals(t *testing.T) {
	t.Helper()
	runImageCompleteStoredCases(t, []imageCompleteStoredCase{
		{"oversized_progress", func(fx *imageCompleteFixture) {
			fx.input.StoredAuthority.Progress.Payload = make([]byte, mdbx.MaxMetadataBytes+1)
		}, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldEnvelopeBytesV1, nil},
		{"oversized_carrier", func(fx *imageCompleteFixture) {
			fx.input.StoredAuthority.SourceIntent.Payload = make([]byte, mdbx.MaxMetadataBytes+1)
		}, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldEnvelopeBytesV1, nil},
		{"phase_non_replay", func(fx *imageCompleteFixture) { fx.input.StoredAuthority.Authority.Phase = mdbx.StoragePhaseNoneV1 }, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"lifecycle_stable", func(fx *imageCompleteFixture) {
			fx.input.StoredAuthority.Authority.Lifecycle = mdbx.StorageLifecycleStableV1
		}, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"source_genesis_replay", func(fx *imageCompleteFixture) { fx.input.StoredAuthority.SourceKind = mdbx.TreeSourceGenesisReplayV1 }, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"replay_nil", func(fx *imageCompleteFixture) { fx.input.StoredAuthority.Authority.Replay = nil }, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"replay_cursor_nonzero", func(fx *imageCompleteFixture) {
			fx.input.StoredAuthority.Authority.Replay.Cursor.Kind = mdbx.ReplayCursorPreGenesisV1
		}, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldReplayCursorV1, nil},
		{"replay_cursor_height_nonzero", func(fx *imageCompleteFixture) {
			fx.input.StoredAuthority.Authority.Replay.Cursor.Height = 1
		}, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldReplayCursorV1, nil},
		{"replay_cursor_hash_nonzero", func(fx *imageCompleteFixture) {
			fx.input.StoredAuthority.Authority.Replay.Cursor.BlockHash[0] = 1
		}, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldReplayCursorV1, nil},
		{"carrier_wrong_kind", func(fx *imageCompleteFixture) {
			fx.input.StoredAuthority.SourceIntent.Kind = mdbx.TreeSourceIntentNoneV1
		}, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldCarrierV1, errImageEnvelopeInvalid},
		{"carrier_empty_payload", func(fx *imageCompleteFixture) { fx.input.StoredAuthority.SourceIntent.Payload = nil }, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldCarrierV1, errImageEnvelopeInvalid},
	})
	runImageCompleteStoredPayloadRefusals(t)
}

func runImageCompleteStoredPayloadRefusals(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		mutate func(*imageCompleteFixture)
	}{
		{"envelope_encode_empty_progress", func(fx *imageCompleteFixture) { fx.input.StoredAuthority.Progress.Payload = nil }},
		{"envelope_encode_bad_next_gen", func(fx *imageCompleteFixture) { fx.input.StoredAuthority.Authority.NextGenerationID = 4 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := buildImageCompleteFixture(t, imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1))
			tc.mutate(&fx)
			wantEncErr := imageCompleteMustFailEncode(t, fx.input.StoredAuthority)
			assertImageCompleteRefused(t, fx.input, ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldEnvelopeBytesV1, 0, wantEncErr, "")
		})
	}
	runImageCompleteStoredCases(t, []imageCompleteStoredCase{
		{"checkpoint_corrupt_bytes", func(fx *imageCompleteFixture) { fx.input.StoredAuthority.Progress.Payload = []byte{1, 2, 3} }, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"checkpoint_trailing_tail_bytes", func(fx *imageCompleteFixture) {
			fx.input.StoredAuthority.Progress.Payload = append(slices.Clone(fx.input.StoredAuthority.Progress.Payload), make([]byte, 40)...)
		}, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"work_below_height_in_all_copies", func(fx *imageCompleteFixture) {
			tree := &fx.input.StoredAuthority
			tree.Authority.Replay.Target.CumulativeChainwork[39]--
			for _, at := range []int{247, 391} { // the least work and the work of the target
				tree.SourceIntent.Payload[at]--
				tree.Progress.Payload[3+at]--
			}
		}, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"checkpoint_tree_mismatch", func(fx *imageCompleteFixture) { fx.input.StoredAuthority.Progress.Kind = mdbx.TreeProgressCompleteV1 }, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldCheckpointV1, nil},
		{"ordinary_carrier_absent", func(fx *imageCompleteFixture) { fx.input.StoredAuthority.SourceIntent = nil }, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldCarrierV1, errImageEnvelopeInvalid},
		{"ordinary_carrier_corrupt", func(fx *imageCompleteFixture) { fx.input.StoredAuthority.SourceIntent.Payload = []byte{9, 9, 9} }, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldCarrierV1, errImageEnvelopeInvalid},
		{"ordinary_carrier_different_intent", func(fx *imageCompleteFixture) {
			alt := fx.input.ExpectedOriginal.Intent
			alt.Context.ReleasePinDigest = testHashByte(0x99)
			raw, err := alt.Encode()
			if err != nil {
				t.Fatalf("encode alt carrier: %v", err)
			}
			fx.input.StoredAuthority.SourceIntent.Payload = raw
		}, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldCarrierV1, errImageEnvelopeInvalid},
	})
}

func imageCompleteMustEncodeIntent(t *testing.T, intent ImageSourceIntentV1) []byte {
	t.Helper()
	raw, err := intent.Encode()
	if err != nil {
		t.Fatalf("encode intent: %v", err)
	}
	return raw
}

func runImageCompleteReplacementOuterRefusals(t *testing.T) {
	t.Helper()
	cases := []struct {
		name      string
		mode      ImageReplacementModeV1
		mutate    func(*testing.T, *imageCompleteFixture)
		kind      ImageCompleteFailureKindV1
		src       ImageCompleteSourceV1
		field     ImageCompleteFieldV1
		wantCause error
	}{
		{"replacement_missing_outer", ImageReplacementEconomyV1, func(_ *testing.T, fx *imageCompleteFixture) { fx.input.OuterIntent = nil }, ImageCompleteFailureMissingQualificationV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, nil},
		{"replacement_conflicting_outer_release", ImageReplacementEconomyV1, func(_ *testing.T, fx *imageCompleteFixture) {
			c := *fx.input.OuterIntent
			c.Context.ReleasePinDigest = testHashByte(0xaa)
			fx.input.OuterIntent = &c
		}, ImageCompleteFailureContradictionV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, errImageEnvelopeInvalid},
		{"replacement_invalid_outer", ImageReplacementRetainedOldV1, func(_ *testing.T, fx *imageCompleteFixture) {
			b := *fx.input.OuterIntent
			b.Context.MinChainWork = [40]byte{}
			fx.input.OuterIntent = &b
		}, ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, errImageIntentInvalid},
		{"replacement_unexpected_carrier", ImageReplacementEconomyV1, func(t *testing.T, fx *imageCompleteFixture) {
			raw := imageCompleteMustEncodeIntent(t, fx.input.ExpectedOriginal.Intent)
			fx.input.StoredAuthority.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: raw}
		}, ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredEnvelopeV1, ImageCompleteFieldCarrierV1, errImageEnvelopeInvalid},
		{"replacement_corrupt_checkpoint_beats_missing_outer", ImageReplacementEconomyV1, func(_ *testing.T, fx *imageCompleteFixture) {
			fx.input.StoredAuthority.Progress.Payload, fx.input.OuterIntent = []byte{0x01, 0x02}, nil
		}, ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldCheckpointV1, errImageCodecTruncated},
		{"ordinary_invalid_outer", ImageReplacementNoneV1, func(_ *testing.T, fx *imageCompleteFixture) {
			b := fx.input.ExpectedOriginal.Intent
			b.Context.MinChainWork, fx.input.OuterIntent = [40]byte{}, &b
		}, ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, errImageIntentInvalid},
		{"ordinary_outer_with_one_hash_at_two_heights", ImageReplacementNoneV1, func(_ *testing.T, fx *imageCompleteFixture) {
			b := fx.input.ExpectedOriginal.Intent
			b.Target.TipHash, fx.input.OuterIntent = b.Base.BlockHash, &b
		}, ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, errImageIntentInvalid},
		{"ordinary_conflicting_outer", ImageReplacementNoneV1, func(_ *testing.T, fx *imageCompleteFixture) {
			c := fx.input.ExpectedOriginal.Intent
			c.Context.ReleasePinDigest, fx.input.OuterIntent = testHashByte(0xbb), &c
		}, ImageCompleteFailureContradictionV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, errImageEnvelopeInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1)
			spec.replacement, spec.mode = tc.mode != ImageReplacementNoneV1, tc.mode
			fx := buildImageCompleteFixture(t, spec)
			tc.mutate(t, &fx)
			assertImageCompleteRefused(t, fx.input, tc.kind, tc.src, tc.field, 0, tc.wantCause, "")
		})
	}
}

func runImageCompleteProgressAndHistoryRefusals(t *testing.T) {
	t.Helper()
	t.Run("nonterminal_empty_pruned", func(t *testing.T) {
		fx := buildImageCompleteFixture(t, imageCompleteDefaultSpec(0, mdbx.StorageProfilePrunedV1))
		cp := testValidCheckpoint(fx.input.ExpectedOriginal.Intent, mdbx.TreeProgressPartialV1, false, nil)
		raw, err := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, true)
		stored, dErr := mdbx.DecodeTreeAuthorityV1(raw)
		if err != nil || dErr != nil {
			t.Fatalf("build nonterminal fixture: %v / %v", err, dErr)
		}
		fx.input.StoredAuthority = stored
		assertImageCompleteRefused(t, fx.input, ImageCompleteFailureUnfinishedEntryV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldTerminalV1, 0, nil, "")
	})
	for _, repl := range []bool{false, true} {
		name := "already_complete_ordinary"
		mode := ImageReplacementNoneV1
		if repl {
			name, mode = "already_complete_replacement", ImageReplacementEconomyV1
		}
		t.Run(name, func(t *testing.T) {
			spec := imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1)
			spec.replacement, spec.mode = repl, mode
			fx := buildImageCompleteFixture(t, spec)
			stored, err := mdbx.DecodeTreeAuthorityV1(fx.wantAuth)
			if err != nil {
				t.Fatalf("decode complete fixture: %v", err)
			}
			fx.input.StoredAuthority = stored
			assertImageCompleteRefused(t, fx.input, ImageCompleteFailureAlreadyCompleteV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldProgressStatusV1, 0, nil, "")
		})
	}
	runImageCompleteArchiveQRefusals(t)
}

func runImageCompleteArchiveQRefusals(t *testing.T) {
	t.Helper()
	for _, tc := range []struct {
		name string
		spec imageCompleteFixtureSpec
		q    uint64
	}{
		{"archive_q_0", imageCompleteDefaultSpec(6, mdbx.StorageProfileArchiveV1), 0},
		{"archive_q_720", imageCompleteDefaultSpec(6, mdbx.StorageProfileArchiveV1), 720},
		{"archive_genesis_base_q_0", imageCompleteGenesisSpec(mdbx.StorageProfileArchiveV1), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := buildImageCompleteFixture(t, tc.spec)
			cp, err := DecodeImageCheckpointV1(fx.input.StoredAuthority.Progress.Payload)
			if err != nil {
				t.Fatalf("decode archive partial: %v", err)
			}
			q := tc.q
			cp.ArchiveBodyCount = &q
			raw, eErr := EncodeImageAuthorityEnvelopeV1(fx.input.StoredAuthority, cp, true)
			stored, dErr := mdbx.DecodeTreeAuthorityV1(raw)
			if eErr != nil || dErr != nil {
				t.Fatalf("re-encode archive partial q=%d: %v / %v", q, eErr, dErr)
			}
			fx.input.StoredAuthority = stored
			if fx.input.StoredAuthority.Authority.ActiveProfile != fx.spec.activeProfile {
				t.Fatalf("stored active profile = %d, want %d", fx.input.StoredAuthority.Authority.ActiveProfile, fx.spec.activeProfile)
			}
			assertImageCompleteRefused(t, fx.input, ImageCompleteFailureUnfinishedHistoryV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldArchiveBodyCountV1, 0, nil, "")
		})
	}
}

func runImageCompleteExpectedDomainRefusals(t *testing.T) {
	t.Helper()
	cases := []struct {
		name      string
		mutate    func(*ImageCompleteInputV1)
		field     ImageCompleteFieldV1
		wantCause error
	}{
		{"zero_min_chain_work", func(in *ImageCompleteInputV1) { in.ExpectedOriginal.Intent.Context.MinChainWork = [40]byte{} }, ImageCompleteFieldExpectedIntentV1, errImageIntentInvalid},
		{"work_below_min_chain_work", func(in *ImageCompleteInputV1) {
			in.ExpectedOriginal.Intent.Context.MinChainWork = imageCompleteWork40FromUint64(15842)
		}, ImageCompleteFieldExpectedIntentV1, errImageIntentInvalid},
		{"pre_genesis_tip_height", func(in *ImageCompleteInputV1) { in.ExpectedOriginal.Intent.Target.TipHeight = 15119 }, ImageCompleteFieldExpectedIntentV1, errImageIntentInvalid},
		{"one_hash_at_two_heights", func(in *ImageCompleteInputV1) {
			in.ExpectedOriginal.Intent.Target.TipHash = in.ExpectedOriginal.Intent.Base.BlockHash
		}, ImageCompleteFieldExpectedIntentV1, errImageIntentInvalid},
		{"destination_zero_target", func(in *ImageCompleteInputV1) { in.ExpectedOriginal.Destination.TargetLagID = 0 }, ImageCompleteFieldDestinationPairV1, nil},
		{"destination_duplicate_id", func(in *ImageCompleteInputV1) {
			in.ExpectedOriginal.Destination.TargetLagID = in.ExpectedOriginal.Destination.TargetCurrentID
		}, ImageCompleteFieldDestinationPairV1, nil},
		{"destination_db_mismatch", func(in *ImageCompleteInputV1) { in.ExpectedOriginal.Destination.DatabaseID = testHashByte(0xee) }, ImageCompleteFieldDestinationPairV1, nil},
		{"base_work_zero", func(in *ImageCompleteInputV1) { in.ExpectedOriginal.BaseWork = [40]byte{} }, ImageCompleteFieldBaseWorkV1, nil},
		{"base_work_over_range", func(in *ImageCompleteInputV1) { in.ExpectedOriginal.BaseWork = [40]byte{3: 2} }, ImageCompleteFieldBaseWorkV1, nil},
		{"base_work_equal_target", func(in *ImageCompleteInputV1) {
			in.ExpectedOriginal.BaseWork = in.ExpectedOriginal.Intent.Target.CumulativeChainwork
		}, ImageCompleteFieldBaseWorkV1, nil},
		{"base_work_above_target", func(in *ImageCompleteInputV1) { in.ExpectedOriginal.BaseWork = imageCompleteWork40FromUint64(15842) }, ImageCompleteFieldBaseWorkV1, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := buildImageCompleteFixture(t, imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1))
			tc.mutate(&fx.input)
			assertImageCompleteRefused(t, fx.input, ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceExpectedFactsV1, tc.field, 0, tc.wantCause, "")
		})
	}
}

func TestImageCompleteLawProof(t *testing.T) {
	var nilErr *ImageCompleteErrorV1
	if nilErr.Error() != "<nil>" || nilErr.Unwrap() != nil {
		t.Fatalf("nil error methods = (%q, %v)", nilErr.Error(), nilErr.Unwrap())
	}
	runImageCompleteWalkRequestAndOutcomeProofs(t)
	runImageCompleteRoleVerdictProofs(t)
}

type imageCompleteWalkProofCase struct {
	name      string
	mutate    func(*ImageCompleteInputV1)
	src       ImageCompleteSourceV1
	field     ImageCompleteFieldV1
	wantCause error
	wantText  string
}

func runImageCompleteWalkProofCases(t *testing.T, cases []imageCompleteWalkProofCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := buildImageCompleteFixture(t, imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1))
			tc.mutate(&fx.input)
			assertImageCompleteRefused(t, fx.input, ImageCompleteFailureContradictionV1, tc.src, tc.field, 0, tc.wantCause, tc.wantText)
		})
	}
}

func runImageCompleteWalkRequestAndOutcomeProofs(t *testing.T) {
	t.Helper()
	walkBoom := errors.New("walk boom")
	var typedNilEngine *mdbx.EngineError
	var typedNilPanic *imageCompletePanicErr
	valErr := imageCompleteValueErr("value err")
	runImageCompleteWalkProofCases(t, []imageCompleteWalkProofCase{
		{"req_current_gen", func(in *ImageCompleteInputV1) { in.WalkRequest.CurrentGeneration = 9 }, ImageCompleteSourceWalkRequestV1, ImageCompleteFieldWalkCurrentGenerationV1, nil, ""},
		{"req_lag_gen", func(in *ImageCompleteInputV1) { in.WalkRequest.LagGeneration = 9 }, ImageCompleteSourceWalkRequestV1, ImageCompleteFieldWalkLagGenerationV1, nil, ""},
		{"req_root", func(in *ImageCompleteInputV1) { in.WalkRequest.Expected.UTXORoot[0] ^= 1 }, ImageCompleteSourceWalkRequestV1, ImageCompleteFieldWalkExpectedRootV1, nil, ""},
		{"req_count", func(in *ImageCompleteInputV1) { in.WalkRequest.Expected.EntryCount = 5 }, ImageCompleteSourceWalkRequestV1, ImageCompleteFieldWalkExpectedCountV1, nil, ""},
		{"req_bytes", func(in *ImageCompleteInputV1) { in.WalkRequest.Expected.LogicalBytes = 533 }, ImageCompleteSourceWalkRequestV1, ImageCompleteFieldWalkExpectedBytesV1, nil, ""},
		{"out_not_accepted", func(in *ImageCompleteInputV1) { in.WalkOutcome.Accepted = false }, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkAcceptedV1, nil, ""},
		{"out_origin_nonzero", func(in *ImageCompleteInputV1) { in.WalkOutcome.Origin = ImageSeedWalkOriginDomainV1 }, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkOriginV1, nil, ""},
		{"out_role_nonzero", func(in *ImageCompleteInputV1) { in.WalkOutcome.Role = ImageSeedRoleCurrentV1 }, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkRoleV1, nil, ""},
		{"out_stream_nonzero", func(in *ImageCompleteInputV1) { in.WalkOutcome.Stream = ImageSeedWalkStreamEntryV1 }, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkStreamV1, nil, ""},
		{"out_err_real", func(in *ImageCompleteInputV1) { in.WalkOutcome.Err = walkBoom }, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkErrV1, walkBoom, "walk boom"},
		{"out_err_typed_nil_engine", func(in *ImageCompleteInputV1) { in.WalkOutcome.Err = typedNilEngine }, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkErrV1, typedNilEngine, "typed-nil *mdbx.EngineError"},
		{"out_err_typed_nil_panic", func(in *ImageCompleteInputV1) { in.WalkOutcome.Err = typedNilPanic }, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkErrV1, typedNilPanic, "typed-nil *consensus.imageCompletePanicErr"},
		{"out_err_value_type", func(in *ImageCompleteInputV1) { in.WalkOutcome.Err = valErr }, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkErrV1, valErr, "value err"},
		{"out_mismatch_non_nil", func(in *ImageCompleteInputV1) {
			in.WalkOutcome.Mismatch = &ImageSeedMismatchV1{Role: ImageSeedRoleCurrentV1, Kind: ImageSeedMismatchRootV1}
		}, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkMismatchV1, nil, ""},
		{"out_real_walk_budget_refusal", func(in *ImageCompleteInputV1) {
			in.WalkOutcome = ImageSeedWalkOutcomeV1{Accepted: false, Origin: ImageSeedWalkOriginCapacityV1, Role: ImageSeedRoleLagV1, Stream: ImageSeedWalkStreamNoneV1, Err: ErrImageSeedWalkBudgetV1}
		}, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkAcceptedV1, ErrImageSeedWalkBudgetV1, ErrImageSeedWalkBudgetV1.Error()},
		{"out_real_walk_typed_nil_native", func(in *ImageCompleteInputV1) {
			in.WalkOutcome = ImageSeedWalkOutcomeV1{Accepted: false, Origin: ImageSeedWalkOriginNativeV1, Role: ImageSeedRoleCurrentV1, Stream: ImageSeedWalkStreamEntryV1, Err: typedNilEngine}
		}, ImageCompleteSourceWalkOutcomeV1, ImageCompleteFieldWalkAcceptedV1, typedNilEngine, "typed-nil *mdbx.EngineError"},
	})
}

func runImageCompleteRoleVerdictProofs(t *testing.T) {
	t.Helper()
	roleSpecs := []struct {
		prefix string
		role   ImageSeedRoleV1
		pick   func(*ImageCompleteInputV1) *ImageSeedRoleVerdictV1
	}{
		{"current", ImageSeedRoleCurrentV1, func(in *ImageCompleteInputV1) *ImageSeedRoleVerdictV1 { return &in.WalkOutcome.Current }},
		{"lag", ImageSeedRoleLagV1, func(in *ImageCompleteInputV1) *ImageSeedRoleVerdictV1 { return &in.WalkOutcome.Lag }},
	}
	for _, rs := range roleSpecs {
		runImageCompleteSingleRoleVerdictProofs(t, rs.prefix, rs.role, rs.pick)
	}
	t.Run("both_roles_wrong_prefers_current", func(t *testing.T) {
		fx := buildImageCompleteFixture(t, imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1))
		alt1, alt2 := fx.entries.altBranch, fx.entries.altBranch
		fx.input.WalkOutcome.Current.Top.Node = &alt1
		fx.input.WalkOutcome.Lag.Top.Node = &alt2
		assertImageCompleteRefused(t, fx.input, ImageCompleteFailureContradictionV1, ImageCompleteSourceRoleVerdictV1, ImageCompleteFieldVerdictTopNodeV1, ImageSeedRoleCurrentV1, nil, "")
	})
}

func runImageCompleteSingleRoleVerdictProofs(t *testing.T, prefix string, role ImageSeedRoleV1, pick func(*ImageCompleteInputV1) *ImageSeedRoleVerdictV1) {
	t.Helper()
	cases := []struct {
		name   string
		count  int
		mutate func(*imageCompleteFixture, *ImageSeedRoleVerdictV1)
		field  ImageCompleteFieldV1
	}{
		{"verified_false", 6, func(_ *imageCompleteFixture, v *ImageSeedRoleVerdictV1) { v.Verified = false }, ImageCompleteFieldVerdictVerifiedV1},
		{"wrong_role", 6, func(_ *imageCompleteFixture, v *ImageSeedRoleVerdictV1) { v.Role = 3 - role }, ImageCompleteFieldVerdictRoleV1},
		{"wrong_generation", 6, func(_ *imageCompleteFixture, v *ImageSeedRoleVerdictV1) { v.Generation = 99 }, ImageCompleteFieldVerdictGenerationV1},
		{"wrong_entry_count", 6, func(_ *imageCompleteFixture, v *ImageSeedRoleVerdictV1) { v.EntryCount = 5 }, ImageCompleteFieldVerdictEntryCountV1},
		{"wrong_logical_bytes", 6, func(_ *imageCompleteFixture, v *ImageSeedRoleVerdictV1) { v.LogicalBytes = 533 }, ImageCompleteFieldVerdictLogicalBytesV1},
		{"wrong_root", 6, func(_ *imageCompleteFixture, v *ImageSeedRoleVerdictV1) { v.Root[0] ^= 1 }, ImageCompleteFieldVerdictRootV1},
		{"wrong_top_kind", 6, func(_ *imageCompleteFixture, v *ImageSeedRoleVerdictV1) { v.Top.Kind = mdbx.TreeTopLeafV1 }, ImageCompleteFieldVerdictTopKindV1},
		{"missing_top_node", 6, func(_ *imageCompleteFixture, v *ImageSeedRoleVerdictV1) { v.Top.Node = nil }, ImageCompleteFieldVerdictTopNodeV1},
		{"different_branch_node", 6, func(fx *imageCompleteFixture, v *ImageSeedRoleVerdictV1) {
			alt := fx.entries.altBranch
			v.Top.Node = &alt
		}, ImageCompleteFieldVerdictTopNodeV1},
		{"empty_tree_non_nil_top_node", 0, func(_ *imageCompleteFixture, v *ImageSeedRoleVerdictV1) {
			id := mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288}
			v.Top.Node = &id
		}, ImageCompleteFieldVerdictTopNodeV1},
	}
	for _, tc := range cases {
		t.Run(prefix+"_"+tc.name, func(t *testing.T) {
			fx := buildImageCompleteFixture(t, imageCompleteDefaultSpec(tc.count, mdbx.StorageProfilePrunedV1))
			tc.mutate(&fx, pick(&fx.input))
			assertImageCompleteRefused(t, fx.input, ImageCompleteFailureContradictionV1, ImageCompleteSourceRoleVerdictV1, tc.field, role, nil, "")
		})
	}
}

func TestImageCompleteLawBindings(t *testing.T) {
	runImageCompleteExpectedIdentityContradictions(t)
	runImageCompleteExpectedDestinationAndModeContradictions(t)
	runImageCompleteExpectedPinAndTargetContradictions(t)
	runImageCompleteTerminalContradictions(t)
	runImageCompleteForeignControlAndIsolation(t)
}

type imageCompleteExpectedCase struct {
	name   string
	mutate func(*imageCompleteFixture)
	field  ImageCompleteFieldV1
}

func runImageCompleteExpectedCases(t *testing.T, cases []imageCompleteExpectedCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := buildImageCompleteFixture(t, imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1))
			tc.mutate(&fx)
			assertImageCompleteRefused(t, fx.input, ImageCompleteFailureContradictionV1, ImageCompleteSourceExpectedFactsV1, tc.field, 0, nil, "")
		})
	}
}

func runImageCompleteExpectedIdentityContradictions(t *testing.T) {
	t.Helper()
	runImageCompleteExpectedCases(t, []imageCompleteExpectedCase{
		{"database_id", func(fx *imageCompleteFixture) {
			db := testHashByte(0x34)
			fx.input.ExpectedOriginal.Intent.DatabaseID, fx.input.ExpectedOriginal.Destination.DatabaseID = db, db
		}, ImageCompleteFieldDatabaseIDV1},
		{"replacement_mode", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Intent.Replacement, fx.input.ExpectedOriginal.Intent.ReplacementMode = true, ImageReplacementEconomyV1
		}, ImageCompleteFieldReplacementModeV1},
		{"profile", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Intent.Profile = mdbx.StorageProfileArchiveV1
		}, ImageCompleteFieldProfileV1},
		{"genesis_hash", func(fx *imageCompleteFixture) {
			g := testHashByte(0x23)
			fx.input.ExpectedOriginal.Intent.Context.GenesisHash, fx.input.ExpectedOriginal.Intent.Target.GenesisHash = g, g
		}, ImageCompleteFieldGenesisHashV1},
		{"chain_id", func(fx *imageCompleteFixture) {
			c := fx.input.ExpectedOriginal.Intent.Context.ChainID
			c[0] ^= 1
			fx.input.ExpectedOriginal.Intent.Context.ChainID, fx.input.ExpectedOriginal.Intent.Target.ChainID = c, c
		}, ImageCompleteFieldChainIDV1},
		{"law_pin_digest", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Intent.Context.LawPinDigest = testHashByte(0x45)
		}, ImageCompleteFieldLawPinDigestV1},
		{"release_pin_digest", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Intent.Context.ReleasePinDigest = testHashByte(0x56)
		}, ImageCompleteFieldReleasePinDigestV1},
	})
}

func runImageCompleteExpectedDestinationAndModeContradictions(t *testing.T) {
	t.Helper()
	runImageCompleteExpectedCases(t, []imageCompleteExpectedCase{
		{"destination_pair", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Destination.TargetLagID = 9
			fx.input.WalkRequest.LagGeneration = 9
			fx.input.WalkOutcome.Lag.Generation = 9
		}, ImageCompleteFieldDestinationPairV1},
		{"destination_active_current", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Destination.ActiveCurrentID = 11
		}, ImageCompleteFieldDestinationPairV1},
		{"destination_active_lag", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Destination.ActiveLagID = 12
		}, ImageCompleteFieldDestinationPairV1},
		{"destination_target_current", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Destination.TargetCurrentID = 13
			fx.input.WalkRequest.CurrentGeneration = 13
			fx.input.WalkOutcome.Current.Generation = 13
		}, ImageCompleteFieldDestinationPairV1},
	})
	t.Run("replacement_mode_economy_vs_retained_old", func(t *testing.T) {
		spec := imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1)
		spec.replacement, spec.mode = true, ImageReplacementEconomyV1
		fx := buildImageCompleteFixture(t, spec)
		fx.input.ExpectedOriginal.Intent.ReplacementMode = ImageReplacementRetainedOldV1
		assertImageCompleteRefused(t, fx.input, ImageCompleteFailureContradictionV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldReplacementModeV1, 0, nil, "")
	})
}

func runImageCompleteExpectedPinAndTargetContradictions(t *testing.T) {
	t.Helper()
	runImageCompleteExpectedCases(t, []imageCompleteExpectedCase{
		{"pin_height", func(fx *imageCompleteFixture) { fx.input.ExpectedOriginal.Intent.Context.PinHeight = 101 }, ImageCompleteFieldPinHeightV1},
		{"pin_block_hash", func(fx *imageCompleteFixture) { fx.input.ExpectedOriginal.Intent.Context.PinBlockHash[0] ^= 1 }, ImageCompleteFieldPinBlockHashV1},
		{"min_chain_work_lower_base_work", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Intent.Context.MinChainWork = fx.path.baseWork
		}, ImageCompleteFieldMinChainWorkV1},
		{"base_height", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Intent.Target.TipHeight, fx.input.ExpectedOriginal.Intent.Base.Height = 16560, 1440
			fx.input.ExpectedOriginal.Intent.Target.CumulativeChainwork = imageCompleteWork40FromUint64(16561)
		}, ImageCompleteFieldBaseHeightV1},
		{"base_block_hash", func(fx *imageCompleteFixture) { fx.input.ExpectedOriginal.Intent.Base.BlockHash[0] ^= 1 }, ImageCompleteFieldBaseBlockHashV1},
		{"base_utxo_root", func(fx *imageCompleteFixture) { fx.input.ExpectedOriginal.Intent.Base.UTXORoot[0] ^= 1 }, ImageCompleteFieldBaseUTXORootV1},
		{"target_height", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Intent.Target.TipHeight = 15841
			fx.input.ExpectedOriginal.Intent.Target.CumulativeChainwork = imageCompleteWork40FromUint64(15842)
		}, ImageCompleteFieldTargetHeightV1},
		{"target_hash", func(fx *imageCompleteFixture) { fx.input.ExpectedOriginal.Intent.Target.TipHash[0] ^= 1 }, ImageCompleteFieldTargetHashV1},
		{"target_work", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Intent.Target.CumulativeChainwork = imageCompleteWork40FromUint64(15842) // on no chain at this height, only the comparison is tested
		}, ImageCompleteFieldTargetWorkV1},
		{"release_mismatch_beats_lag_top", func(fx *imageCompleteFixture) {
			fx.input.ExpectedOriginal.Intent.Context.ReleasePinDigest = testHashByte(0x56)
			alt := fx.entries.altBranch
			fx.input.WalkOutcome.Lag.Top.Node = &alt
		}, ImageCompleteFieldReleasePinDigestV1},
	})
	// The stored records are on a chain. The expected ones have the work of the stored one at height 15840, which no chain has: only the comparison is tested.
	for _, tc := range []struct {
		name   string
		stored uint64
		field  ImageCompleteFieldV1
	}{{"base_height_with_equal_work", 16560, ImageCompleteFieldBaseHeightV1}, {"target_height_with_equal_work", 15841, ImageCompleteFieldTargetHeightV1}} {
		t.Run(tc.name, func(t *testing.T) {
			spec := imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1)
			spec.tipHeight = tc.stored
			fx := buildImageCompleteFixture(t, spec)
			fx.input.ExpectedOriginal.Intent.Target.TipHeight, fx.input.ExpectedOriginal.Intent.Base.Height = 15840, 720
			assertImageCompleteRefused(t, fx.input, ImageCompleteFailureContradictionV1, ImageCompleteSourceExpectedFactsV1, tc.field, 0, nil, "")
		})
	}
}

func runImageCompleteTerminalContradictions(t *testing.T) {
	t.Helper()
	cases := []struct {
		name   string
		count  int
		mutate func(*imageCompleteFixture)
		kind   ImageCompleteFailureKindV1
		field  ImageCompleteFieldV1
	}{
		{"entry_count", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.EntryCount = 5 }, ImageCompleteFailureContradictionV1, ImageCompleteFieldEntryCountV1},
		{"logical_bytes", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.LogicalBytes = 533 }, ImageCompleteFailureContradictionV1, ImageCompleteFieldLogicalBytesV1},
		{"last_key_nil", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.LastKey = nil }, ImageCompleteFailureContradictionV1, ImageCompleteFieldLastKeyV1},
		{"last_key_value", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.LastKey[0] ^= 1 }, ImageCompleteFailureContradictionV1, ImageCompleteFieldLastKeyV1},
		{"empty_tree_last_key_non_nil", 0, func(fx *imageCompleteFixture) { k := [36]byte{1}; fx.input.TerminalSummary.LastKey = &k }, ImageCompleteFailureContradictionV1, ImageCompleteFieldLastKeyV1},
		{"frontier_leaf_digest", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.Frontier.LeafDigest[0] ^= 1 }, ImageCompleteFailureContradictionV1, ImageCompleteFieldFrontierV1},
		{"frontier_levels", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.Frontier.Levels[0].Zero.Digest[0] ^= 1 }, ImageCompleteFailureContradictionV1, ImageCompleteFieldFrontierV1},
		{"expected_root", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.UTXORoot[0] ^= 1 }, ImageCompleteFailureContradictionV1, ImageCompleteFieldExpectedRootV1},
		{"expected_top_kind", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.Top.Kind = mdbx.TreeTopLeafV1 }, ImageCompleteFailureContradictionV1, ImageCompleteFieldExpectedTopV1},
		{"expected_top_node_nil", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.Top.Node = nil }, ImageCompleteFailureContradictionV1, ImageCompleteFieldExpectedTopV1},
		{"expected_top_different_branch", 6, func(fx *imageCompleteFixture) { alt := fx.entries.altBranch; fx.input.TerminalSummary.Top.Node = &alt }, ImageCompleteFailureContradictionV1, ImageCompleteFieldExpectedTopV1},
		{"empty_tree_top_node_non_nil", 0, func(fx *imageCompleteFixture) {
			id := mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288}
			fx.input.TerminalSummary.Top.Node = &id
		}, ImageCompleteFailureContradictionV1, ImageCompleteFieldExpectedTopV1},
		{"after_base_supply_nil", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.AfterBaseSupply = nil }, ImageCompleteFailureMissingQualificationV1, ImageCompleteFieldAfterBaseSupplyV1},
		{"after_base_supply_wrong", 6, func(fx *imageCompleteFixture) { fx.input.TerminalSummary.AfterBaseSupply = big.NewInt(1) }, ImageCompleteFailureContradictionV1, ImageCompleteFieldAfterBaseSupplyV1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := buildImageCompleteFixture(t, imageCompleteDefaultSpec(tc.count, mdbx.StorageProfilePrunedV1))
			tc.mutate(&fx)
			assertImageCompleteRefused(t, fx.input, tc.kind, ImageCompleteSourceTerminalSummaryV1, tc.field, 0, nil, "")
		})
	}
}

func runImageCompleteForeignControlAndIsolation(t *testing.T) {
	t.Helper()
	t.Run("foreign_coherent_frame_and_buffer_isolation", func(t *testing.T) {
		lens := imageCompleteLengthSpec{763, 803, 1453, 1493, 1546}
		fx1 := buildImageCompleteFixture(t, imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1))
		got1, err1 := DeriveImageCompleteV1(fx1.input)
		assertImageCompleteSuccess(t, fx1, got1, err1, lens)

		foreignSpec := imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1)
		foreignSpec.releaseByte = 0x56
		fx2 := buildImageCompleteFixture(t, foreignSpec)
		got2, err2 := DeriveImageCompleteV1(fx2.input)
		assertImageCompleteSuccess(t, fx2, got2, err2, lens)
		if !allImageChecks(got2.EvidenceID != got1.EvidenceID, !bytes.Equal(got2.Evidence, got1.Evidence), !bytes.Equal(got2.CurrentRootBinding, got1.CurrentRootBinding), !bytes.Equal(got2.LagRootBinding, got1.LagRootBinding)) {
			t.Fatal("foreign coherent release frame collided with original frame")
		}
		assertImageCompleteBufferIsolation(t, fx1, got1, lens)
	})
}

func assertImageCompleteDerivedSlicesEqual(t *testing.T, label string, got ImageCompleteDerivedV1, saved [4][]byte) {
	t.Helper()
	if !allImageChecks(bytes.Equal(got.Authority, saved[0]), bytes.Equal(got.Evidence, saved[1]), bytes.Equal(got.CurrentRootBinding, saved[2]), bytes.Equal(got.LagRootBinding, saved[3])) {
		t.Fatalf("%s: derived output buffers diverged", label)
	}
}

func assertImageCompleteBufferIsolation(t *testing.T, fx imageCompleteFixture, got ImageCompleteDerivedV1, lens imageCompleteLengthSpec) {
	t.Helper()
	saved := [4][]byte{slices.Clone(got.Authority), slices.Clone(got.Evidence), slices.Clone(got.CurrentRootBinding), slices.Clone(got.LagRootBinding)}
	fx.input.StoredAuthority.Authority.Replay.Target.TipHash[0] ^= 0xff
	fx.input.StoredAuthority.Progress.Payload[0] ^= 0xff
	fx.input.StoredAuthority.SourceIntent.Payload[0] ^= 0xff
	fx.input.TerminalSummary.LastKey[0] ^= 0xff
	fx.input.TerminalSummary.Frontier.Levels[0].Zero.Digest[0] ^= 0xff
	fx.input.TerminalSummary.Top.Node.Prefix[0] ^= 0xff
	fx.input.TerminalSummary.AfterBaseSupply.SetInt64(7)
	fx.input.WalkOutcome.Current.Top.Node.Prefix[0] ^= 0xff
	fx.input.WalkOutcome.Lag.Top.Node.Prefix[0] ^= 0xff
	assertImageCompleteDerivedSlicesEqual(t, "after borrowed input mutation", got, saved)

	bufs := [4][]byte{got.Authority, got.Evidence, got.CurrentRootBinding, got.LagRootBinding}
	for i := range bufs {
		bufs[i][0] ^= 0xff
		for j := range bufs {
			if j != i && !bytes.Equal(bufs[j], saved[j]) {
				t.Fatalf("mutating output buffer %d affected sibling buffer %d", i, j)
			}
		}
		bufs[i][0] ^= 0xff
	}
	assertImageCompleteFreshOutputIsolation(t, bufs, saved, lens)
}

func assertImageCompleteFreshOutputIsolation(t *testing.T, bufs, saved [4][]byte, lens imageCompleteLengthSpec) {
	t.Helper()
	for i := range bufs {
		bufs[i][0] ^= 0xff
	}
	fresh := buildImageCompleteFixture(t, imageCompleteDefaultSpec(6, mdbx.StorageProfilePrunedV1))
	gotFresh, err := DeriveImageCompleteV1(fresh.input)
	assertImageCompleteSuccess(t, fresh, gotFresh, err, lens)
	assertImageCompleteDerivedSlicesEqual(t, "fresh invocation", gotFresh, saved)
	for i := range bufs {
		if bufs[i][0] != saved[i][0]^0xff {
			t.Fatalf("fresh invocation overwrote prior output buffer %d: got 0x%02x want 0x%02x", i, bufs[i][0], saved[i][0]^0xff)
		}
	}
}
