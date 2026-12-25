package consensus

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/big"
	"reflect"
	"slices"
	"sync"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/imageorigin"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

func testHashByte(b byte) [32]byte { return [32]byte(bytes.Repeat([]byte{b}, 32)) }
func testWork40(val byte) [40]byte { return [40]byte{39: val} }
func testImageEntryAt(tx0 byte, vout uint32, covLen int) UTXOImageEntry {
	return UTXOImageEntry{Outpoint: Outpoint{Txid: [32]byte{0: tx0}, Vout: vout}, Entry: UtxoEntry{Value: 10, CovenantType: COV_TYPE_P2PK, CovenantData: make([]byte, covLen), CreationHeight: 1}}
}

func testValidImageSourceIntent(profile mdbx.StorageProfileV1, replacement bool, mode ImageReplacementModeV1) ImageSourceIntentV1 {
	c, g := testHashByte(0x11), testHashByte(0x22)
	return ImageSourceIntentV1{Version: 1, Replacement: replacement, ReplacementMode: mode, Profile: profile, LagDisposition: ImageLagAuthenticatedSeedAndPrefixV1, DatabaseID: testHashByte(0x33), Context: ImageContextV1{CommitmentVersion: 1, HeaderBytes: mdbx.Initial148HeaderBytes, ChainID: c, GenesisHash: g, LawPinDigest: testHashByte(0x44), ReleasePinDigest: testHashByte(0x55), PinHeight: 100, PinBlockHash: testHashByte(0x66), MinChainWork: testWork40(1)}, Target: mdbx.RecoveryTargetV1{ChainID: c, GenesisHash: g, TipHash: testHashByte(0x77), TipHeight: 20160, CumulativeChainwork: [40]byte{38: 0x4e, 39: 0xc2}}, Base: ImageBaseV1{Height: 5040, BlockHash: testHashByte(0x88), UTXORoot: canonicalUTXORoot(nil)}}
}

func testBuildStreamCP(t *testing.T, intent ImageSourceIntentV1, prefix []UTXOImageEntry, rightEdge []UTXOImageEdge, root [32]byte, status mdbx.TreeProgressKindV1, terminal bool, qPtr *uint64) ImageCheckpointV1 {
	t.Helper()
	intent.Base.UTXORoot = root
	cp, f := testValidCheckpoint(intent, status, terminal, qPtr), NewImageFrontierV1()
	for _, e := range prefix {
		if _, err := f.PushStateEntryBytes(logicalStateEntryBytes(e.Outpoint, e.Entry)); err != nil {
			t.Fatalf("push fixture: %v", err)
		}
	}
	lk, _ := f.LastKey()
	cp.EntryCount, cp.LogicalBytes, cp.LastKey, cp.Frontier, cp.RightEdge = f.Count(), f.Bytes(), &lk, f.State(), rightEdge
	return cp
}

func assertSessionAdvanceFails(t *testing.T, tok any, prev, next ImageCheckpointV1, tr mdbx.CommitTruth, cErr, wantErr error) {
	t.Helper()
	s, err := newImagePrefixSessionV1(mdbx.CommitTruthNew, nil, tok, prev)
	alias := *s
	if nxt, done, aErr := s.advance(tr, cErr, tok, prev, next); err != nil || nxt != nil || done || !errors.Is(aErr, wantErr) || s.IsValid() || alias.IsValid() || !errors.Is(s.MatchesLineage(tok, prev), errImageSessionInvalid) {
		t.Fatalf("bad advance = (%v, %+v, %v, %v, %v/%v)", err, nxt, done, aErr, s.IsValid(), alias.IsValid())
	}
}

func testValidCheckpoint(intent ImageSourceIntentV1, status mdbx.TreeProgressKindV1, terminal bool, qPtr *uint64) ImageCheckpointV1 {
	cp := ImageCheckpointV1{Version: 1, Status: status, OriginalSourceIntent: intent, Terminal: terminal, ArchiveBodyCount: qPtr, Destination: ImageDestinationV1{DatabaseID: intent.DatabaseID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}}
	if status == mdbx.TreeProgressCompleteV1 {
		cp.TailCursor = &ImageTailCursorV1{Height: intent.Base.Height, BlockHash: intent.Base.BlockHash}
	}
	return cp
}

func testReplayTreeForCheckpoint(cp ImageCheckpointV1) mdbx.TreeAuthorityV1 {
	return mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: mdbx.StorageProfilePrunedV1, ActiveGenerationID: cp.Destination.ActiveCurrentID, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &mdbx.ReplayV1{TargetProfile: cp.OriginalSourceIntent.Profile, TargetGenerationID: cp.Destination.TargetCurrentID, Target: cp.OriginalSourceIntent.Target}}, LagGenerationID: cp.Destination.ActiveLagID, TargetLagGenerationID: cp.Destination.TargetLagID, SourceKind: mdbx.TreeSourceImageV1}
}

func assertCodecMutationsFail(t *testing.T, raw []byte, offsets []int, decode func([]byte) error) {
	t.Helper()
	for i := range raw {
		if err := decode(raw[:i]); err == nil {
			t.Fatalf("prefix %d/%d succeeded", i, len(raw))
		}
	}
	if err := decode(append(slices.Clone(raw), 0)); err == nil {
		t.Fatalf("trailing byte accepted")
	}
	for _, off := range offsets {
		for bit := range 8 {
			mut := slices.Clone(raw)
			mut[off] ^= byte(1 << bit)
			if err := decode(mut); err == nil {
				t.Fatalf("bit flip at offset %d bit %d accepted", off, bit)
			}
		}
	}
}

func assertRouteResult(t *testing.T, name string, got ImageSourceClassificationV1, err error, wantRoute ImageSourceRouteV1, wantErr bool) {
	t.Helper()
	if got.Route != wantRoute || (err != nil) != wantErr {
		t.Fatalf("%s = (%+v, %v), want route=%v err=%v", name, got, err, wantRoute, wantErr)
	}
}

func TestImageBaseHeightV1(t *testing.T) {
	for _, tc := range []struct{ tip, want uint64 }{{15120, 0}, {15839, 0}, {15840, 720}, {20159, 4320}, {20160, 5040}, {math.MaxUint32, 4294951920}} {
		if got, err := ImageBaseHeightV1(tc.tip); err != nil || got != tc.want {
			t.Fatalf("b(%d) = (%d, %v)", tc.tip, got, err)
		}
	}
	for _, tip := range []uint64{0, 15119, uint64(math.MaxUint32) + 1, math.MaxUint64} {
		if got, err := ImageBaseHeightV1(tip); !errors.Is(err, errImageBaseHeightDomain) || got != 0 {
			t.Fatalf("b(%d) = (%d, %v)", tip, got, err)
		}
	}
}

func TestImageAfterBaseSupplyV1(t *testing.T) {
	ag, step, tailStart, checks := new(big.Int), new(big.Int), uint64(0), map[uint64]*big.Int{0: new(big.Int)}
	for h := uint64(1); ; h++ {
		sub := BlockSubsidyBig(h, ag)
		if sub == TAIL_EMISSION_PER_BLOCK {
			tailStart, checks[h-1] = h, new(big.Int).Set(ag)
			for d := range uint64(3) {
				ag.Add(ag, step.SetUint64(BlockSubsidyBig(h+d, ag)))
				checks[h+d] = new(big.Int).Set(ag)
			}
			break
		}
		ag.Add(ag, step.SetUint64(sub))
		if h <= 25 || h == 720 || (h+1)%262144 <= 2 {
			checks[h] = new(big.Int).Set(ag)
		}
	}
	if tailStart != 5771107 || step.Cmp(big.NewInt(19025875)) != 0 ||
		checks[5771106].Cmp(big.NewInt(4880049936696791)) != 0 || checks[262144].Cmp(big.NewInt(1083876617751836)) != 0 {
		t.Fatalf("unexpected subsidy sums at 262144 and %d = %v, %v", tailStart-1, checks[262144], checks[tailStart-1])
	}
	checks[4294951920], checks[math.MaxUint32] = big.NewInt(86485467956259041), big.NewInt(86485760479087166)
	for _, h := range slices.Sorted(maps.Keys(checks)) {
		want := checks[h]
		if got, err := ImageAfterBaseSupplyV1(h); err != nil || got == nil || got.Cmp(want) != 0 {
			t.Fatalf("b=%d got (%v, %v) want %v", h, got, err, want)
		}
	}
	for _, h := range []uint64{math.MaxUint32 + 1, math.MaxUint64} {
		if got, err := ImageAfterBaseSupplyV1(h); got != nil || any(err) != any(errImageSupplyHeightDomain) {
			t.Fatalf("b=%d got (%v, %v), want nil and height error", h, got, err)
		}
		if got, err := ImageAfterBaseSupplyV1(0); err != nil || got == nil || got.Sign() != 0 {
			t.Fatalf("b=0 after %d got (%v, %v)", h, got, err)
		}
	}
	a, errA := ImageAfterBaseSupplyV1(720)
	b, errB := ImageAfterBaseSupplyV1(720)
	want := big.NewInt(3363409724476)
	if a == b || errA != nil || errB != nil || a == nil || b == nil || a.Cmp(want) != 0 || b.Cmp(want) != 0 {
		t.Fatalf("b=720 got (%v, %v), (%v, %v), want distinct results of %v", a, errA, b, errB, want)
	}
	a.SetUint64(1)
	c, err := ImageAfterBaseSupplyV1(720)
	if a.Cmp(big.NewInt(1)) != 0 || b.Cmp(want) != 0 || err != nil || c == nil || c.Cmp(want) != 0 || a == c || b == c {
		t.Fatalf("b=720 after update got %v, %v, (%v, %v), want independent results", a, b, c, err)
	}
}

func TestImageSourceIntentCodecAndValidation(t *testing.T) {
	first, econ, retOld := testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1), testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1), testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, true, ImageReplacementRetainedOldV1)
	zeroBase := first
	zeroBase.Target.TipHeight, zeroBase.Base.Height, zeroBase.Base.BlockHash, zeroBase.Context.PinHeight, zeroBase.Context.PinBlockHash = 15120, 0, zeroBase.Context.GenesisHash, 0, zeroBase.Context.GenesisHash
	zeroBase.Context.MinChainWork = zeroBase.Target.CumulativeChainwork
	least, most, minAtWork, minBelowWork := first, zeroBase, first, first
	least.Target.CumulativeChainwork = [40]byte{38: 0x4e, 39: 0xc1} // 20161
	most.Target.TipHeight, most.Base = math.MaxUint32, first.Base
	most.Base.Height = 4294951920
	most.Target.CumulativeChainwork = [40]byte{7: 1, 8: 0xd8, 9: 0x80, 35: 1} // 2^32 + 3 * 10080 * 2^242
	most.Context.MinChainWork = most.Target.CumulativeChainwork               // above the 2^256 of a pin at genesis
	minAtWork.Context.MinChainWork, minBelowWork.Context.MinChainWork = first.Target.CumulativeChainwork, least.Target.CumulativeChainwork
	intentTagOffsets := []int{0, 1, 2, 3, 4, 37, 38, 39, 208, 209, 210, 211, 352, 353, 354, 355} // the last eight are the top bytes of both works
	// A chain can have the heights and works of all these records.
	for idx, intent := range []ImageSourceIntentV1{first, econ, retOld, zeroBase, least, most, minAtWork, minBelowWork} {
		enc, err := intent.Encode()
		dec, dErr := DecodeImageSourceIntentV1(enc)
		if err != nil || len(enc) != imageSourceIntentEncodedLen || dErr != nil || dec != intent {
			t.Fatalf("case %d = (%d, %v, %v)", idx, len(enc), err, dErr)
		}
		assertCodecMutationsFail(t, enc, intentTagOffsets, func(b []byte) error { _, e := DecodeImageSourceIntentV1(b); return e })
	}
	badIn := func(name string, mut func(*ImageSourceIntentV1)) {
		bad := first
		mut(&bad)
		if _, err := bad.Encode(); !errors.Is(err, errImageIntentInvalid) {
			t.Fatalf("%s got %v", name, err)
		}
	}
	badIn("version", func(in *ImageSourceIntentV1) { in.Version = 2 })
	badIn("lag", func(in *ImageSourceIntentV1) { in.LagDisposition = 2 })
	badIn("profile", func(in *ImageSourceIntentV1) { in.Profile = 9 })
	badIn("mode first", func(in *ImageSourceIntentV1) { in.ReplacementMode = ImageReplacementEconomyV1 })
	badIn("mode rep none", func(in *ImageSourceIntentV1) { in.Replacement, in.ReplacementMode = true, ImageReplacementNoneV1 })
	badIn("mode oob", func(in *ImageSourceIntentV1) { in.Replacement, in.ReplacementMode = true, 3 })
	for _, pair := range [][2]int{{0, 0}, {1, 6}, {2, 7}, {3, 3}, {4, 4}, {5, 5}, {8, 8}, {9, 9}, {10, 10}} {
		badIn("zero32", func(in *ImageSourceIntentV1) {
			// Exercise the semantic fields independently of the codec's packing groups.
			p := [...]*[32]byte{&in.DatabaseID, &in.Context.ChainID, &in.Context.GenesisHash, &in.Context.LawPinDigest, &in.Context.ReleasePinDigest, &in.Context.PinBlockHash, &in.Target.ChainID, &in.Target.GenesisHash, &in.Target.TipHash, &in.Base.BlockHash, &in.Base.UTXORoot}
			*p[pair[0]], *p[pair[1]] = [32]byte{}, [32]byte{}
		})
	}
	badIn("commit ver", func(in *ImageSourceIntentV1) { in.Context.CommitmentVersion = 2 })
	badIn("header", func(in *ImageSourceIntentV1) { in.Context.HeaderBytes = 149 })
	for _, h := range []uint64{first.Target.TipHeight + 1, 0, first.Base.Height, first.Target.TipHeight} {
		badIn("pinH", func(in *ImageSourceIntentV1) { in.Context.PinHeight = h })
	}
	for _, w := range [][40]byte{{}, {0, 0, 0, 1, 1}, {0: 1, 39: 1}, {1: 1, 39: 1}, {2: 1, 39: 1}, {3: 2, 39: 1}, {38: 0x4e, 39: 0xc3}, {31: 1}} {
		badIn("minWork", func(in *ImageSourceIntentV1) { in.Context.MinChainWork = w })
	}
	for i, w := range [][40]byte{{0: 1, 39: 5}, {3: 2, 39: 5}, {0, 0, 0, 1, 1}, {38: 0x4e, 39: 0xc0}, {6: 0x4e, 7: 0xc1, 39: 1}, {3: 1}} {
		badIn("cumWork", func(in *ImageSourceIntentV1) { in.Target.CumulativeChainwork = w })
		if validImageWork40(w) != (i > 2) { // the first three are above 2^288, the others only impossible for the height
			t.Fatalf("work %x is in the range of the field: %v", w, i <= 2)
		}
	}
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {0, 3}, {1, 2}, {1, 3}, {2, 3}} {
		badIn("one hash at two heights", func(in *ImageSourceIntentV1) {
			p := [...]*[32]byte{&in.Context.PinBlockHash, &in.Base.BlockHash, &in.Target.TipHash, &in.Context.GenesisHash}
			*p[pair[0]] = *p[pair[1]]
		})
	}
	badIn("chain", func(in *ImageSourceIntentV1) { in.Target.ChainID = testHashByte(0xee) })
	badIn("genesis", func(in *ImageSourceIntentV1) { in.Target.GenesisHash = testHashByte(0xee) })
	badIn("base!=b(H)", func(in *ImageSourceIntentV1) { in.Base.Height = 720 })
	badIn("base0 hash", func(in *ImageSourceIntentV1) { in.Target.TipHeight, in.Base.Height = 15120, 0 })
	badIn("tip<15120", func(in *ImageSourceIntentV1) {
		*in = zeroBase
		in.Target.TipHeight, in.Context.MinChainWork, in.Target.CumulativeChainwork = 15119, first.Context.MinChainWork, [40]byte{38: 0x3b, 39: 0x10}
	})
	if !possibleImageWork(15120, [40]byte{6: 0x3b, 7: 0x11}) || !possibleImageWork(math.MaxUint32, [40]byte{3: 1}) || !validImageWork40([40]byte{3: 1}) {
		t.Fatal("the exact upper bound is refused")
	}
	// Values of the fields only, no examples of a chain: with the top value 2^288 every block would need the hash 0, and the pair of wide works has a different number in each of the lower 36 bytes of both fields.
	top, wideMin, wideWork := most, [40]byte{}, [40]byte{}
	for i := 4; i < len(wideMin); i++ {
		wideMin[i], wideWork[i] = byte(i), byte(0x40+i)
	}
	for _, works := range [][2][40]byte{{{3: 1}, {3: 1}}, {wideMin, wideWork}, {wideMin, {3: 1}}} {
		top.Context.MinChainWork, top.Target.CumulativeChainwork = works[0], works[1]
		enc, err := top.Encode()
		if err != nil || !bytes.Equal(enc[208:248], works[0][:]) || !bytes.Equal(enc[352:392], works[1][:]) {
			t.Fatalf("encoding of the works %x = (%x, %v)", works, enc, err)
		}
		if dec, dErr := DecodeImageSourceIntentV1(enc); dErr != nil || dec != top {
			t.Fatalf("round trip of the works %x = %v", works, dErr)
		}
	}
	if !possibleImageWork(math.MaxUint64, [40]byte{31: 1}) {
		t.Fatal("2^64 blocks with work 1 each are refused")
	}
}

func TestImageCheckpointCodecAndValidation(t *testing.T) {
	prunedIntent, archIntent := testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1), testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
	archIntent.Context.PinHeight, archIntent.Context.PinBlockHash = archIntent.Base.Height+10, testHashByte(0x69)
	e0, e1, e2, e3, e4 := testImageEntryAt(0x00, 0, 0), testImageEntryAt(0x40, 0, 0), testImageEntryAt(0x80, 0, 0), testImageEntryAt(0xa0, 0, 0), testImageEntryAt(0xc0, 0, 0)
	rootRich := canonicalUTXORoot(map[Outpoint]UtxoEntry{e0.Outpoint: e0.Entry, e1.Outpoint: e1.Entry, e2.Outpoint: e2.Entry, e3.Outpoint: e3.Entry, e4.Outpoint: e4.Entry})
	eFF := UTXOImageEntry{Outpoint: Outpoint{Txid: testHashByte(0xff), Vout: 0xffffffff}, Entry: UtxoEntry{Value: 10, CovenantType: COV_TYPE_P2PK, CreationHeight: 1}}
	kLeaf, qZero, qMid, qFull := [36]byte{0x10}, uint64(0), uint64(5), archIntent.Base.Height+1
	emptyPruned := testValidCheckpoint(prunedIntent, mdbx.TreeProgressPartialV1, false, nil)
	emptyPruned.OriginalSourceIntent.Base.UTXORoot = testHashByte(0x99)
	partialRich := testBuildStreamCP(t, archIntent, []UTXOImageEntry{e0, e1, e2, e3}, []UTXOImageEdge{{Depth: 1, Hash: canonicalUTXOLeafHash(e4.Outpoint, e4.Entry)}}, rootRich, mdbx.TreeProgressPartialV1, false, &qZero)
	partialTermFF := testBuildStreamCP(t, archIntent, []UTXOImageEntry{eFF}, nil, canonicalUTXOLeafHash(eFF.Outpoint, eFF.Entry), mdbx.TreeProgressPartialV1, true, &qMid)
	completeArch, completeMid := testValidCheckpoint(archIntent, mdbx.TreeProgressCompleteV1, true, &qFull), testValidCheckpoint(archIntent, mdbx.TreeProgressCompleteV1, true, &qFull)
	completeArch.TailCursor, completeMid.TailCursor = &ImageTailCursorV1{Height: archIntent.Target.TipHeight, BlockHash: archIntent.Target.TipHash}, &ImageTailCursorV1{Height: archIntent.Base.Height + 1, BlockHash: testHashByte(0xab)}
	completePin := completeArch
	completePin.TailCursor = &ImageTailCursorV1{Height: archIntent.Context.PinHeight, BlockHash: archIntent.Context.PinBlockHash}
	completePruned, zeroIntent := testValidCheckpoint(prunedIntent, mdbx.TreeProgressCompleteV1, true, nil), prunedIntent
	zeroIntent.Target.TipHeight, zeroIntent.Base.Height, zeroIntent.Base.BlockHash = 15120, 0, zeroIntent.Context.GenesisHash
	completeZero := testValidCheckpoint(zeroIntent, mdbx.TreeProgressCompleteV1, true, nil) // the cursor is at genesis
	for _, cp := range []ImageCheckpointV1{emptyPruned, partialRich, partialTermFF, completeArch, completeMid, completePin, completePruned, completeZero} {
		enc, err := cp.Encode()
		dec, dErr := DecodeImageCheckpointV1(enc)
		reEnc, rErr := dec.Encode()
		if err != nil || dErr != nil || rErr != nil || !bytes.Equal(reEnc, enc) || !reflect.DeepEqual(dec, cp) {
			t.Fatalf("roundtrip = (%v, %v, %v, %+v)", err, dErr, rErr, dec)
		}
		offs := []int{0, 1, 2, 3, 4, 5, 6, 7, 40, 41, 42, 547, 548}
		if cp.EntryCount > 0 {
			offs = []int{0, 1, 2, 3, 4, 5, 6, 7, 40, 41, 42, 615, 616, 617 + len(cp.Frontier.Levels)*imageFrontierLevelBytes, 618 + len(cp.Frontier.Levels)*imageFrontierLevelBytes}
		}
		assertCodecMutationsFail(t, enc, offs, func(b []byte) error { _, e := DecodeImageCheckpointV1(b); return e })
	}
	rawRich, _ := partialRich.Encode()
	rawEmptyTerm, _ := completePruned.Encode()
	if _, errOver := DecodeImageCheckpointV1(make([]byte, mdbx.MaxMetadataBytes+1)); !errors.Is(errOver, errImageCodecTruncated) {
		t.Fatalf("bounds decode = %v", errOver)
	}
	badLvlCnt, badLvlDepth, badKey, badEdgeCnt, badLeaf, badEmptyRoot := slices.Clone(rawRich), slices.Clone(rawRich), slices.Clone(rawRich), slices.Clone(rawRich), slices.Clone(rawRich), slices.Clone(rawEmptyTerm)
	binary.BigEndian.PutUint16(badLvlCnt[615:617], 289)
	binary.BigEndian.PutUint16(badLvlDepth[617:619], 288)
	binary.BigEndian.PutUint16(badKey[655:657], 289)
	binary.BigEndian.PutUint16(badEdgeCnt[617+len(partialRich.Frontier.Levels)*imageFrontierLevelBytes:], 289)
	badLeaf[583], badEmptyRoot[435] = badLeaf[583]^1, badEmptyRoot[435]^1
	for _, b := range [][]byte{make([]byte, mdbx.MaxMetadataBytes), badLvlCnt, badLvlDepth, badKey, badEdgeCnt, badLeaf, badEmptyRoot} {
		if _, err := DecodeImageCheckpointV1(b); !errors.Is(err, errImageCheckpointInvalid) {
			t.Fatalf("corrupt frontier/root decode got %v", err)
		}
	}
	badQ, overS, tail := qFull+1, maxCreatedLogicalStateBytes*(archIntent.Base.Height+1)+1, func(h uint64, b [32]byte) *ImageTailCursorV1 { return &ImageTailCursorV1{Height: h, BlockHash: b} }
	badCP := func(name string, base ImageCheckpointV1, mut func(*ImageCheckpointV1)) {
		c := base
		c.Frontier.Levels, c.RightEdge = slices.Clone(base.Frontier.Levels), slices.Clone(base.RightEdge)
		mut(&c)
		if _, err := c.Encode(); !errors.Is(err, errImageCheckpointInvalid) {
			t.Fatalf("%s got %v", name, err)
		}
	}
	badCP("ver", emptyPruned, func(c *ImageCheckpointV1) { c.Version = 2 })
	badCP("status", emptyPruned, func(c *ImageCheckpointV1) { c.Status = 0 })
	badCP("comp!t", completePruned, func(c *ImageCheckpointV1) { c.Terminal = false })
	badCP("dest", emptyPruned, func(c *ImageCheckpointV1) { c.Destination.DatabaseID = testHashByte(0xff) })
	for _, ids := range [][4]uint64{{0, 2, 3, 4}, {1, 0, 3, 4}, {1, 2, 0, 4}, {1, 2, 3, 0}, {1, 1, 3, 4}, {1, 2, 1, 4}, {1, 2, 3, 1}, {1, 2, 2, 4}, {1, 2, 3, 2}, {1, 2, 3, 3}} {
		d := ImageDestinationV1{emptyPruned.Destination.DatabaseID, ids[0], ids[1], ids[2], ids[3]}
		badCP("roleIDs", emptyPruned, func(c *ImageCheckpointV1) { c.Destination = d })
	}
	badCP("n0S", emptyPruned, func(c *ImageCheckpointV1) { c.LogicalBytes = 56 })
	badCP("n0K", emptyPruned, func(c *ImageCheckpointV1) { c.LastKey = &kLeaf })
	badCP("n0Leaf", emptyPruned, func(c *ImageCheckpointV1) { c.Frontier.LeafDigest = testHashByte(1) })
	badCP("n0Lvl", emptyPruned, func(c *ImageCheckpointV1) { c.Frontier.Levels = slices.Clone(partialRich.Frontier.Levels) })
	badCP("n0Edge", emptyPruned, func(c *ImageCheckpointV1) { c.RightEdge = []UTXOImageEdge{{Depth: 0}} })
	badCP("emptyTRoot", emptyPruned, func(c *ImageCheckpointV1) { c.Terminal = true })
	badCP("nilK", partialRich, func(c *ImageCheckpointV1) { c.LastKey = nil })
	for _, ns := range [][2]uint64{{partialRich.EntryCount, 100}, {overS / 56, overS}, {3, 168}} {
		badCP("NS", partialRich, func(c *ImageCheckpointV1) { c.EntryCount, c.LogicalBytes = ns[0], ns[1] })
	}
	badCP("!tFF", partialTermFF, func(c *ImageCheckpointV1) { c.Terminal = false })
	badCP("n1L", partialTermFF, func(c *ImageCheckpointV1) { c.Frontier.Levels = slices.Clone(partialRich.Frontier.Levels) })
	badCP("n2L", partialRich, func(c *ImageCheckpointV1) { c.Frontier.Levels = nil })
	badCP("lbit0", partialRich, func(c *ImageCheckpointV1) { c.Frontier.Levels[0].Depth = 1 })
	badCP("ldepth288", partialRich, func(c *ImageCheckpointV1) { c.Frontier.Levels[0].Depth = 288 })
	badCP("unsort", partialRich, func(c *ImageCheckpointV1) { slices.Reverse(c.Frontier.Levels) })
	badCP("cd<=d", partialRich, func(c *ImageCheckpointV1) { c.Frontier.Levels[0].Zero.ID.Depth = 0 })
	badCP("cpref", partialRich, func(c *ImageCheckpointV1) { c.Frontier.Levels[1].Zero.ID.RoutingKey = [36]byte{0xc0} })
	badCP("czbit", partialRich, func(c *ImageCheckpointV1) { c.Frontier.Levels[1].Zero.ID.RoutingKey = [36]byte{0xa0} })
	badCP("rootLeaf", partialRich, func(c *ImageCheckpointV1) { c.Frontier.LeafDigest[0] ^= 1 })
	badCP("rootBase", partialTermFF, func(c *ImageCheckpointV1) { c.OriginalSourceIntent.Base.UTXORoot[0] ^= 1 })
	badCP("tEdge", partialTermFF, func(c *ImageCheckpointV1) { c.RightEdge = []UTXOImageEdge{{Depth: 0}} })
	badCP("!tEdge", partialRich, func(c *ImageCheckpointV1) { c.RightEdge = nil })
	badCP("ebit1", partialRich, func(c *ImageCheckpointV1) { c.RightEdge = []UTXOImageEdge{{Depth: 0}} })
	badCP("prQ", emptyPruned, func(c *ImageCheckpointV1) { c.ArchiveBodyCount = &qZero })
	badCP("nilQ", partialRich, func(c *ImageCheckpointV1) { c.ArchiveBodyCount = nil })
	badCP("q>0!t", partialRich, func(c *ImageCheckpointV1) { c.ArchiveBodyCount = &qMid })
	badCP("q>b+1", completeArch, func(c *ImageCheckpointV1) { c.ArchiveBodyCount = &badQ })
	badCP("cq", completeArch, func(c *ImageCheckpointV1) { c.ArchiveBodyCount = &qMid })
	badCP("ptail", emptyPruned, func(c *ImageCheckpointV1) { c.TailCursor = tail(prunedIntent.Base.Height, prunedIntent.Base.BlockHash) })
	for _, tc := range []*ImageTailCursorV1{nil, tail(archIntent.Base.Height-1, testHashByte(1)), tail(archIntent.Target.TipHeight+1, testHashByte(1)), tail(archIntent.Base.Height+1, [32]byte{}), tail(archIntent.Base.Height, testHashByte(1)), tail(archIntent.Context.PinHeight, testHashByte(1)), tail(archIntent.Target.TipHeight, testHashByte(1))} {
		badCP("tail", completeArch, func(c *ImageCheckpointV1) { c.TailCursor = tc })
	}
	for _, hash := range [][32]byte{archIntent.Context.GenesisHash, archIntent.Context.PinBlockHash, archIntent.Base.BlockHash, archIntent.Target.TipHash} {
		badCP("tail hash of another height", completeArch, func(c *ImageCheckpointV1) { c.TailCursor = tail(archIntent.Base.Height+1, hash) })
	}
	badCP("!tFFEdge", partialTermFF, func(c *ImageCheckpointV1) { c.Terminal, c.RightEdge = false, partialRich.RightEdge })
}

// assertStoredCheckpoint requires want from the encoder for cp and from the decoder for raw. An accepted cp has exactly the bytes raw, a refused one no result.
func assertStoredCheckpoint(t *testing.T, cp ImageCheckpointV1, raw []byte, want error) {
	t.Helper()
	enc, err := cp.Encode()
	dec, decErr := DecodeImageCheckpointV1(raw)
	if any(err) != any(want) || any(decErr) != any(want) {
		t.Fatalf("encoded with %v and decoded with %v, want %v", err, decErr, want)
	}
	if want != nil {
		raw, cp = nil, ImageCheckpointV1{}
	}
	again, err := dec.Encode()
	if !allImageChecks(bytes.Equal(enc, raw), bytes.Equal(again, raw), reflect.DeepEqual(dec, cp)) {
		t.Fatalf("round trip = (%x, %x, %+v, %v), want %x", enc, again, dec, err, raw)
	}
}

func TestImageCheckpointEntryTotals(t *testing.T) {
	intent := testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
	for _, tc := range []struct {
		data []int // the length of the covenant data of each entry
		size uint64
		want error
	}{
		{[]int{252}, 308, nil},
		{[]int{252}, 309, errImageCheckpointInvalid},
		{[]int{253}, 310, errImageCheckpointInvalid},
		{[]int{253}, 311, nil},
		{[]int{65_535}, 65_593, nil},
		{[]int{65_535}, 65_594, errImageCheckpointInvalid},
		{[]int{65_536}, 65_595, errImageCheckpointInvalid},
		{[]int{65_536}, 65_596, nil},
		{[]int{65_536, 65_536, 65_536, 65_535}, 262_381, nil},
		{[]int{65_536, 65_536, 65_536, 65_535}, 262_382, errImageCheckpointInvalid},
		{[]int{65_536, 65_536, 65_536, 65_536}, 262_383, errImageCheckpointInvalid},
		{[]int{65_536, 65_536, 65_536, 65_536}, 262_384, nil},
	} {
		t.Run(fmt.Sprintf("%d_entries_of_%d_bytes", len(tc.data), tc.size), func(t *testing.T) {
			rows, entries := map[Outpoint]UtxoEntry{}, make([]UTXOImageEntry, len(tc.data))
			for i, n := range tc.data {
				entries[i] = testImageEntryAt([]byte{0x00, 0x40, 0x80, 0xa0}[i], 0, n)
				rows[entries[i].Outpoint] = entries[i].Entry
			}
			cp := testBuildStreamCP(t, intent, entries, nil, canonicalUTXORoot(rows), mdbx.TreeProgressPartialV1, true, nil)
			raw, err := cp.Encode()
			if err != nil || (cp.LogicalBytes == tc.size) != (tc.want == nil) {
				t.Fatalf("checkpoint at its own total of %d bytes: %v", cp.LogicalBytes, err)
			}
			cp.LogicalBytes = tc.size
			binary.BigEndian.PutUint64(raw[539:547], tc.size)
			assertStoredCheckpoint(t, cp, raw, tc.want)
		})
	}
}

func TestImageCheckpointEmptyRootBesideEntry(t *testing.T) {
	intent := testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
	empty := initial148Array(t, "0a978e2cf0e03934b2ec7c369b301f8f3a687aed501227a7af76730a8e64f8bb")
	entry, next := []UTXOImageEntry{testP2PKEntry(Outpoint{}, SUITE_ID_ML_DSA_87, 10, 1, false)}, testP2PKEntry(Outpoint{Txid: [32]byte{0x80}}, SUITE_ID_ML_DSA_87, 10, 1, false)
	t.Run("root", func(t *testing.T) {
		leaf := canonicalUTXOLeafHash(entry[0].Outpoint, entry[0].Entry)
		cp := testBuildStreamCP(t, intent, entry, nil, leaf, mdbx.TreeProgressPartialV1, true, nil)
		raw, err := cp.Encode()
		if err != nil || bytes.Count(raw, leaf[:]) != 2 {
			t.Fatalf("checkpoint of the entry = (%x, %v)", raw, err)
		}
		assertStoredCheckpoint(t, cp, raw, nil)
		cp.Frontier.LeafDigest, cp.OriginalSourceIntent.Base.UTXORoot = empty, empty
		assertStoredCheckpoint(t, cp, bytes.ReplaceAll(raw, leaf[:], empty[:]), errImageCheckpointInvalid)
	})
	t.Run("leaf_below_another_root", func(t *testing.T) {
		edge := []UTXOImageEdge{{Depth: 0, Hash: canonicalUTXOLeafHash(next.Outpoint, next.Entry)}}
		root := canonicalUTXOBranchHash(0, ImageRoutingKey(entry[0].Outpoint), empty, edge[0].Hash)
		cp := testBuildStreamCP(t, intent, entry, edge, root, mdbx.TreeProgressPartialV1, false, nil)
		cp.Frontier.LeafDigest = empty
		raw, err := cp.Encode()
		if err != nil || bytes.Count(raw, empty[:]) != 1 {
			t.Fatalf("checkpoint with the leaf = (%x, %v)", raw, err)
		}
		assertStoredCheckpoint(t, cp, raw, nil)
		f, err := RestoreImageFrontierV1(cp.EntryCount, cp.LogicalBytes, cp.LastKey, cp.Frontier)
		if err != nil || !reflect.DeepEqual(f.State(), cp.Frontier) {
			t.Fatalf("restored frontier = (%+v, %v)", f, err)
		}
		if got, err := f.RootWithRightEdge(edge); err != nil || got != root {
			t.Fatalf("root of the restored frontier = (%x, %v), want %x", got, err, root)
		}
	})
}

func TestImageAuthorityEnvelopeAndClassification(t *testing.T) {
	first, repIntent := testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1), testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, true, ImageReplacementEconomyV1)
	cp, repCP := testValidCheckpoint(first, mdbx.TreeProgressPartialV1, false, nil), testValidCheckpoint(repIntent, mdbx.TreeProgressPartialV1, false, nil)
	tree := testReplayTreeForCheckpoint(cp)
	env, errEnv := EncodeImageAuthorityEnvelopeV1(tree, cp, true)
	got, errCls := ClassifyImageAuthorityBytesV1(env, &first)
	assertRouteResult(t, "carrier", got, errCls, ImageSourceRouteImageReplayV1, false)
	firstEnc, _ := first.Encode()
	diffEnc := slices.Clone(firstEnc)
	diffEnc[5] ^= 1
	decTree := func(b []byte) mdbx.TreeAuthorityV1 { tr, _ := mdbx.DecodeTreeAuthorityV1(b); return tr }
	noCarrierTree := decTree(env)
	noCarrierTree.SourceIntent = nil
	noCarrierEnv, _ := noCarrierTree.Encode()
	staleTree := testReplayTreeForCheckpoint(repCP)
	staleTree.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: firstEnc}
	repEnv, errRep := EncodeImageAuthorityEnvelopeV1(staleTree, repCP, false)
	decRep, errDecRep := mdbx.DecodeTreeAuthorityV1(repEnv)
	gotRep, errRepCls := ClassifyImageAuthorityBytesV1(repEnv, &repIntent)
	assertRouteResult(t, "replacement outer", gotRep, errRepCls, ImageSourceRouteImageReplayV1, false)
	gotRepMiss, errRepMiss := ClassifyImageAuthorityBytesV1(repEnv, nil)
	assertRouteResult(t, "replacement missing outer", gotRepMiss, errRepMiss, ImageSourceRouteMissingIntentV1, true)
	if errEnv != nil || got.Checkpoint == nil || got.Intent == nil || !ImageSourceIntentsEqualV1(firstEnc, cp) || ImageSourceIntentsEqualV1(diffEnc, cp) || ImageSourceIntentsEqualV1([]byte{1}, cp) || ImageSourceIntentsEqualV1(firstEnc, ImageCheckpointV1{}) || errRep != nil || errDecRep != nil || decRep.SourceIntent != nil {
		t.Fatalf("envelope/equality/strip = (%v,%v,%v)", errEnv, errRep, errDecRep)
	}
	badEnvMut := func(mut func(*mdbx.TreeAuthorityV1)) {
		tr := testReplayTreeForCheckpoint(cp)
		mut(&tr)
		if _, err := EncodeImageAuthorityEnvelopeV1(tr, cp, true); !errors.Is(err, errImageEnvelopeInvalid) {
			t.Fatalf("encode mut got %v", err)
		}
	}
	badEnvMut(func(a *mdbx.TreeAuthorityV1) { a.Authority.Replay.Cursor.Kind = mdbx.ReplayCursorPreGenesisV1 })
	badEnvMut(func(a *mdbx.TreeAuthorityV1) { a.Authority.Phase, a.Authority.Replay = mdbx.StoragePhaseNoneV1, nil })
	badEnvMut(func(a *mdbx.TreeAuthorityV1) { a.SourceKind = mdbx.TreeSourceGenesisReplayV1 })
	badEnvMut(func(a *mdbx.TreeAuthorityV1) { a.Authority.Replay.TargetProfile = mdbx.StorageProfileArchiveV1 })
	badEnvMut(func(a *mdbx.TreeAuthorityV1) { a.Authority.Replay.Target.TipHeight++ })
	badEnvMut(func(a *mdbx.TreeAuthorityV1) { a.Authority.ActiveGenerationID = 99 })
	badEnvMut(func(a *mdbx.TreeAuthorityV1) { a.LagGenerationID = 99 })
	badEnvMut(func(a *mdbx.TreeAuthorityV1) { a.Authority.Replay.TargetGenerationID = 99 })
	badEnvMut(func(a *mdbx.TreeAuthorityV1) { a.TargetLagGenerationID = 99 })
	_, eNoCar := EncodeImageAuthorityEnvelopeV1(tree, cp, false)
	_, eRepCar := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(repCP), repCP, true)
	if _, eBadCP := EncodeImageAuthorityEnvelopeV1(tree, ImageCheckpointV1{}, true); !errors.Is(eNoCar, errImageEnvelopeInvalid) || !errors.Is(eRepCar, errImageEnvelopeInvalid) || !errors.Is(eBadCP, errImageCheckpointInvalid) {
		t.Fatalf("encode edge errs = (%v,%v,%v)", eNoCar, eRepCar, eBadCP)
	}
	f288, first288 := NewImageFrontierV1(), first
	for d := range utxoImageMaxEdges {
		lk := imageAllFFKey
		lk[d/8] &^= byte(1 << (7 - d%8))
		_, _ = f288.PushStateEntryBytes(logicalStateEntryBytes(Outpoint{Txid: [32]byte(lk[:32]), Vout: binary.BigEndian.Uint32(lk[32:])}, UtxoEntry{Value: 1, CovenantType: COV_TYPE_P2PK}))
	}
	_, _ = f288.PushStateEntryBytes(logicalStateEntryBytes(Outpoint{Txid: testHashByte(0xff), Vout: 0xffffffff}, UtxoEntry{Value: 1, CovenantType: COV_TYPE_P2PK}))
	first288.Base.UTXORoot, _, _ = f288.Finalize()
	maxGeomCP := testValidCheckpoint(first288, mdbx.TreeProgressPartialV1, true, nil)
	maxGeomCP.EntryCount, maxGeomCP.LogicalBytes, maxGeomCP.LastKey, maxGeomCP.Frontier = f288.Count(), f288.Bytes(), &imageAllFFKey, f288.State()
	maxGeomEnv, err288 := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(maxGeomCP), maxGeomCP, true)
	got288, err288Cls := ClassifyImageAuthorityBytesV1(maxGeomEnv, &first288)
	assertRouteResult(t, "288-level replay", got288, err288Cls, ImageSourceRouteImageReplayV1, false)
	cpEnc, exactTree := func() []byte { b, _ := cp.Encode(); return b }(), testReplayTreeForCheckpoint(cp)
	exactTree.SourceIntent, exactTree.Progress = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: firstEnc}, mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: make([]byte, 70000)}
	baseExact, _ := exactTree.Encode()
	exactTree.Progress.Payload = append(slices.Clone(cpEnc), make([]byte, 70000+mdbx.MaxMetadataBytes-len(baseExact)-len(cpEnc))...)
	exactEnv, errExact := exactTree.Encode()
	decExact, errDecExact := mdbx.DecodeTreeAuthorityV1(exactEnv)
	exactTree.Progress.Payload = append(exactTree.Progress.Payload, 0)
	_, errOverEnc := exactTree.Encode()
	if _, errOverDec := mdbx.DecodeTreeAuthorityV1(append(slices.Clone(exactEnv), 0)); err288 != nil || len(maxGeomEnv) > mdbx.MaxMetadataBytes || errExact != nil || len(exactEnv) != mdbx.MaxMetadataBytes || errDecExact != nil || !ImageSourceIntentsEqualV1(decExact.SourceIntent.Payload, cp) || errOverEnc == nil || errOverDec == nil {
		t.Fatalf("288/MaxMetadataBytes = (%v,%d,%v,%d,%v,%v)", err288, len(maxGeomEnv), errExact, len(exactEnv), errDecExact, errOverEnc)
	}
	pending, archProf := mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1
	mkAuth := func(ph mdbx.StoragePhaseV1, lc mdbx.StorageLifecycleV1, pend *mdbx.StorageProfileV1, car *mdbx.TreeSourceIntentV1) mdbx.TreeAuthorityV1 {
		a := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pending, ActiveGenerationID: 1, NextGenerationID: 5, Phase: ph, Lifecycle: lc, PendingTargetProfile: pend}, LagGenerationID: 2, SourceIntent: car}
		if ph == mdbx.StoragePhasePruneGCV1 {
			a.Authority.Cleanup = &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 4}}}
		}
		return a
	}
	firstCar, repCar := &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: firstEnc}, &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: func() []byte { b, _ := repIntent.Encode(); return b }()}
	genTree, p1, p2 := testReplayTreeForCheckpoint(cp), mdbx.AuthorityPointV1{Height: 1, BlockHash: testHashByte(0xd1)}, mdbx.AuthorityPointV1{Height: 2, BlockHash: testHashByte(0xd2)}
	genTree.SourceKind, genTree.Authority.Replay.Cursor = mdbx.TreeSourceGenesisReplayV1, mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorPreGenesisV1}
	ordTree := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: archProf, ActiveGenerationID: 1, NextGenerationID: 4, Phase: mdbx.StoragePhaseOrdinaryApplyV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Ordinary: &mdbx.OrdinaryApplyV1{Stage: mdbx.OrdinaryStageConnectV1, Target: p2, NewSuffix: []mdbx.AuthorityPointV1{p1, p2}, CapturedSelectedSide: &mdbx.SelectedSideV1{GenerationID: 3, TipHeight: 2, TipHash: p2.BlockHash, CumulativeChainwork: testWork40(1), RowCount: 2, LogicalBytes: 2}}}, LagGenerationID: 2}
	badCarrierTree, repCarReplay, badProgTree, kindMisTree := decTree(env), decTree(repEnv), decTree(noCarrierEnv), decTree(env)
	badCarrierTree.SourceIntent.Payload[0], repCarReplay.SourceIntent, badProgTree.Progress.Payload[len(badProgTree.Progress.Payload)-1], kindMisTree.Progress.Kind = 9, repCar, badProgTree.Progress.Payload[len(badProgTree.Progress.Payload)-1]^0xff, mdbx.TreeProgressCompleteV1
	phN, phP, lcR, lcS := mdbx.StoragePhaseNoneV1, mdbx.StoragePhasePruneGCV1, mdbx.StorageLifecycleRecoveryRequiredV1, mdbx.StorageLifecycleStableV1
	inv, mis, oob, ret := ImageSourceRouteInvalidAuthorityV1, ImageSourceRouteMissingIntentV1, ImageSourceRouteNonRecoveryV1, ImageSourceRouteRetainedImageRecoveryV1
	chk := func(tr mdbx.TreeAuthorityV1, o *ImageSourceIntentV1, w ImageSourceRouteV1) {
		g, err := ClassifyImageSourceAuthorityV1(tr, o)
		assertRouteResult(t, "route", g, err, w, w == inv || w == mis)
	}
	for _, ph := range []mdbx.StoragePhaseV1{phN, phP} {
		chk(mkAuth(ph, lcR, &pending, firstCar), nil, ret)
		chk(mkAuth(ph, lcR, &archProf, firstCar), nil, inv)
		chk(mkAuth(ph, lcR, &pending, nil), &first, inv)
		chk(mkAuth(ph, lcR, &pending, nil), &repIntent, ret)
		chk(mkAuth(ph, lcR, &pending, repCar), nil, inv)
	}
	type rtTC struct {
		tr mdbx.TreeAuthorityV1
		o  *ImageSourceIntentV1
		w  ImageSourceRouteV1
	}
	for _, tc := range append([]rtTC{{genTree, nil, ImageSourceRouteOrdinaryGenesisReplayV1}, {genTree, &first, inv}, {mkAuth(phN, lcR, &pending, nil), nil, mis}},
		rtTC{mkAuth(phN, lcR, &archProf, nil), &repIntent, inv}, rtTC{repCarReplay, &repIntent, inv}, rtTC{mkAuth(phN, lcS, nil, nil), &first, inv},
		rtTC{mkAuth(phN, lcS, nil, nil), &repIntent, oob}, rtTC{ordTree, nil, oob}, rtTC{ordTree, &repIntent, inv},
		rtTC{mdbx.TreeAuthorityV1{}, nil, inv}, rtTC{badCarrierTree, nil, inv}, rtTC{badProgTree, &first, inv}, rtTC{kindMisTree, &first, inv}) {
		chk(tc.tr, tc.o, tc.w)
	}
	for _, rawTC := range []struct {
		r []byte
		o *ImageSourceIntentV1
	}{{noCarrierEnv, nil}, {noCarrierEnv, &first}, {[]byte{0x01}, nil}, {env, &ImageSourceIntentV1{}}, {env, &repIntent}, {repEnv, &first}} {
		got, errCls = ClassifyImageAuthorityBytesV1(rawTC.r, rawTC.o)
		assertRouteResult(t, "raw", got, errCls, inv, true)
	}
}

func TestImagePrefixSessionV1Lifecycle(t *testing.T) {
	emptyInt, archInt := testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1), testValidImageSourceIntent(mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
	sE0, sE1, sE2 := testImageEntryAt(0x01, 0, 144), testImageEntryAt(0x80, 0, 0), testImageEntryAt(0xc0, 0, 0)
	root3, intent, qZero, qOne, qFull := canonicalUTXORoot(map[Outpoint]UtxoEntry{sE0.Outpoint: sE0.Entry, sE1.Outpoint: sE1.Entry, sE2.Outpoint: sE2.Entry}), emptyInt, uint64(0), uint64(1), archInt.Base.Height+1
	intent.Base.UTXORoot = root3
	cp0 := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil)
	cp1 := testBuildStreamCP(t, intent, []UTXOImageEntry{sE0}, []UTXOImageEdge{{Depth: 0, Hash: canonicalUTXORoot(map[Outpoint]UtxoEntry{sE1.Outpoint: sE1.Entry, sE2.Outpoint: sE2.Entry})}}, root3, mdbx.TreeProgressPartialV1, false, nil)
	cp2 := testBuildStreamCP(t, intent, []UTXOImageEntry{sE0, sE1}, []UTXOImageEdge{{Depth: 1, Hash: canonicalUTXOLeafHash(sE2.Outpoint, sE2.Entry)}}, root3, mdbx.TreeProgressPartialV1, false, nil)
	cp3Term := testBuildStreamCP(t, intent, []UTXOImageEntry{sE0, sE1, sE2}, nil, root3, mdbx.TreeProgressPartialV1, true, nil)
	cp1Tamper, cp1ZeroTerm := cp1, cp1
	cp1Tamper.LogicalBytes, cp1ZeroTerm.Frontier.LeafDigest, cp1ZeroTerm.Terminal, cp1ZeroTerm.RightEdge = cp1.LogicalBytes+1, root3, true, nil
	cpEmpty0, cpEmpty0Term, cpComp := testValidCheckpoint(emptyInt, mdbx.TreeProgressPartialV1, false, nil), testValidCheckpoint(emptyInt, mdbx.TreeProgressPartialV1, true, nil), testValidCheckpoint(emptyInt, mdbx.TreeProgressCompleteV1, true, nil)
	cpArchZero, cpArchQ1, cpArchComp := testValidCheckpoint(archInt, mdbx.TreeProgressPartialV1, false, &qZero), testValidCheckpoint(archInt, mdbx.TreeProgressPartialV1, true, &qOne), testValidCheckpoint(archInt, mdbx.TreeProgressCompleteV1, true, &qFull)
	tokA, tokB, typedNil, wrapUncomp, arrUncomp := new(int), new(int), (*int)(nil), struct{ X any }{[]int{1}}, [1]any{[]int{1}}
	tOld, tNew, tUnk := mdbx.CommitTruthOld, mdbx.CommitTruthNew, mdbx.CommitTruthUnknown
	type mintBad struct {
		tr  mdbx.CommitTruth
		err error
		tok any
		cp  ImageCheckpointV1
	}
	for i, mc := range append([]mintBad{{tOld, nil, tokA, cp0}, {tNew, errors.New("io"), tokA, cp0}},
		mintBad{tNew, nil, nil, cp0}, mintBad{tNew, nil, []int{1}, cp0}, mintBad{tNew, nil, typedNil, cp0}, mintBad{tNew, nil, wrapUncomp, cp0}, mintBad{tNew, nil, arrUncomp, cp0},
		mintBad{tNew, nil, tokA, ImageCheckpointV1{}}, mintBad{tNew, nil, tokA, cpEmpty0Term}, mintBad{tNew, nil, tokA, cpComp}, mintBad{tNew, nil, tokA, cpArchQ1}) {
		if s, err := newImagePrefixSessionV1(mc.tr, mc.err, mc.tok, mc.cp); err == nil || s != nil {
			t.Fatalf("mint refused[%d]: (%+v, %v)", i, s, err)
		}
	}
	nilSess, zeroSess := (*ImagePrefixSessionV1)(nil), ImagePrefixSessionV1{}
	nilSess.Invalidate()
	_, _, eNilAdv := nilSess.advance(tNew, nil, tokA, cp0, cp1)
	_, _, eZeroAdv := zeroSess.advance(tNew, nil, tokA, cp0, cp1)
	s0, errMint := newImagePrefixSessionV1(tNew, nil, tokA, cp0)
	s1, done1, errAdv1 := s0.advance(tNew, nil, tokA, cp0, cp1)
	if nilSess.IsValid() || zeroSess.IsValid() || !errors.Is(zeroSess.MatchesLineage(tokA, cp0), errImageSessionInvalid) || !errors.Is(eNilAdv, errImageSessionInvalid) || !errors.Is(eZeroAdv, errImageSessionInvalid) || errMint != nil || errAdv1 != nil || done1 || s1 == nil || !s1.IsValid() || s0.IsValid() || s1.MatchesLineage(tokA, cp1) != nil {
		t.Fatalf("nil/zero/advance fail: (%v,%v,%v)", errMint, done1, errAdv1)
	}
	cp2Low, cp2High, cp2BadDest, cp2DiffInt, cp2DropBytes := cp2, cp2, cp2, cp2, cp2
	cp2Low.LogicalBytes, cp2High.LogicalBytes, cp2BadDest.Destination.ActiveCurrentID, cp2BadDest.Destination.ActiveLagID, cp2DiffInt.OriginalSourceIntent.Replacement, cp2DiffInt.OriginalSourceIntent.ReplacementMode, cp2DropBytes.LogicalBytes = cp1.LogicalBytes+55, cp1.LogicalBytes+maxLogicalStateEntryBytes+1, 2, 1, true, ImageReplacementEconomyV1, 112
	assertSessionAdvanceFails(t, tokA, cp1, ImageCheckpointV1{}, tNew, nil, errImageSessionInvalid)
	for _, bn := range []ImageCheckpointV1{cp0, cp1, cp1ZeroTerm, cp2Low, cp2High, cp2BadDest, cp2DiffInt, cp2DropBytes, cpComp, cpArchZero} {
		if _, encErr := bn.Encode(); encErr != nil {
			t.Fatalf("bad next encode: %v", encErr)
		}
		assertSessionAdvanceFails(t, tokA, cp1, bn, tNew, nil, errImageSessionInvalid)
	}
	kE0, kE1, kE2 := testImageEntryAt(0x00, 0, 0), testImageEntryAt(0x01, 0, 0), testImageEntryAt(0x80, 0, 0)
	rootK := canonicalUTXORoot(map[Outpoint]UtxoEntry{kE0.Outpoint: kE0.Entry, kE1.Outpoint: kE1.Entry, kE2.Outpoint: kE2.Entry})
	cpK2 := testBuildStreamCP(t, emptyInt, []UTXOImageEntry{kE0, kE1}, []UTXOImageEdge{{Depth: 0, Hash: canonicalUTXOLeafHash(kE2.Outpoint, kE2.Entry)}}, rootK, mdbx.TreeProgressPartialV1, false, nil)
	cpK1 := cpK2
	cpK1.EntryCount, cpK1.LogicalBytes, cpK1.Frontier = 1, 56, ImageFrontierStateV1{LeafDigest: canonicalUTXORoot(map[Outpoint]UtxoEntry{kE0.Outpoint: kE0.Entry, kE1.Outpoint: kE1.Entry})}
	assertSessionAdvanceFails(t, tokA, cpK1, cpK2, tNew, nil, errImageSessionInvalid)
	_, _, eMisTok := s1.advance(tNew, nil, tokB, cp1, cp2)
	_, _, eMisCP := s1.advance(tNew, nil, tokA, cp1Tamper, cp2)
	if !errors.Is(s1.MatchesLineage(tokB, cp1), errImageSessionInvalid) || !errors.Is(s1.MatchesLineage(wrapUncomp, cp1), errImageSessionInvalid) || !errors.Is(s1.MatchesLineage(arrUncomp, cp1), errImageSessionInvalid) || !errors.Is(s1.MatchesLineage(tokA, cp1Tamper), errImageSessionInvalid) || !errors.Is(s1.MatchesLineage(tokA, ImageCheckpointV1{}), errImageSessionInvalid) || !errors.Is(eMisTok, errImageSessionInvalid) || !errors.Is(eMisCP, errImageSessionInvalid) || !s1.IsValid() {
		t.Fatalf("active lineage mismatch or mutated valid session")
	}
	s2, done2, errAdv2 := s1.advance(tNew, nil, tokA, cp1, cp2)
	if errAdv2 != nil || done2 || s2 == nil || !s2.IsValid() || s1.IsValid() {
		t.Fatalf("advance cp2 fail: (%v,%v,%+v)", done2, errAdv2, s2)
	}
	alias := *s2
	sDone, doneTerm, errDone := s2.advance(tNew, nil, tokA, cp2, cp3Term)
	_, doneAlias, eAlias := (&alias).advance(tNew, nil, tokA, cp2, cp3Term)
	for _, p := range [][2]ImageCheckpointV1{{cpArchZero, cpArchQ1}, {cpArchZero, cpArchComp}, {cpEmpty0, cpEmpty0}, {cpEmpty0, cpComp}} {
		assertSessionAdvanceFails(t, tokA, p[0], p[1], tNew, nil, errImageSessionInvalid)
	}
	assertSessionAdvanceFails(t, tokA, cp0, ImageCheckpointV1{}, tOld, nil, errImageSessionMintRefused)
	assertSessionAdvanceFails(t, tokA, cp0, ImageCheckpointV1{}, tUnk, nil, errImageSessionMintRefused)
	assertSessionAdvanceFails(t, tokA, cp0, ImageCheckpointV1{}, tNew, errors.New("io"), errImageSessionMintRefused)
	sEmpty, _ := newImagePrefixSessionV1(tNew, nil, tokA, cpEmpty0)
	sEnd, doneEnd, errEnd := sEmpty.advance(tNew, nil, tokA, cpEmpty0, cpEmpty0Term)
	if errDone != nil || !doneTerm || sDone != nil || s2.IsValid() || alias.IsValid() || doneAlias || !errors.Is(eAlias, errImageSessionInvalid) || errEnd != nil || !doneEnd || sEnd != nil || sEmpty.IsValid() {
		t.Fatalf("terminal/empty = (%v,%v,%v,%v,%v,%v)", doneTerm, errDone, doneAlias, eAlias, doneEnd, errEnd)
	}
	sRace, _ := newImagePrefixSessionV1(tNew, nil, tokA, cp1)
	raceAlias, start, resCh, wins, errs := *sRace, make(chan struct{}), make(chan error, 2), 0, 0
	var wg sync.WaitGroup
	for _, h := range []*ImagePrefixSessionV1{sRace, &raceAlias} {
		wg.Go(func() {
			<-start
			nxt, done, err := h.advance(tNew, nil, tokA, cp1, cp2)
			if (err == nil && (done || nxt == nil || !nxt.IsValid() || nxt.MatchesLineage(tokA, cp2) != nil)) || (err != nil && (done || nxt != nil)) {
				err = errors.New("unexpected advance result")
			}
			resCh <- err
		})
	}
	close(start)
	wg.Wait()
	for range 2 {
		if err := <-resCh; err == nil {
			wins++
		} else if errors.Is(err, errImageSessionInvalid) {
			errs++
		}
	}
	if wins != 1 || errs != 1 || sRace.IsValid() || raceAlias.IsValid() {
		t.Fatalf("concurrent advance = (%d,%d,%v,%v)", wins, errs, sRace.IsValid(), raceAlias.IsValid())
	}
	sInv, _ := newImagePrefixSessionV1(tNew, nil, tokA, cp0)
	invAlias := *sInv
	zeroSess.Invalidate()
	sInv.Invalidate()
	if _, _, eInv := (&invAlias).advance(tNew, nil, tokA, cp0, cp1); sInv.IsValid() || invAlias.IsValid() || !errors.Is(invAlias.MatchesLineage(tokA, cp0), errImageSessionInvalid) || !errors.Is(eInv, errImageSessionInvalid) {
		t.Fatalf("invalidate failed: (%v,%v,%v)", sInv.IsValid(), invAlias.IsValid(), eInv)
	}
}

func TestImageFirstInstallWireV1(t *testing.T) {
	for _, profile := range []mdbx.StorageProfileV1{mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1} {
		intent := testValidImageSourceIntent(profile, false, ImageReplacementNoneV1)
		intent.DatabaseID = [32]byte{7}
		intent.Context.ChainID = [32]byte{1}
		intent.Context.GenesisHash = [32]byte{2}
		intent.Target.ChainID, intent.Target.GenesisHash = intent.Context.ChainID, intent.Context.GenesisHash
		var q *uint64
		if profile == mdbx.StorageProfileArchiveV1 {
			q = new(uint64)
		}
		cp := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, q)
		raw, err := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = ClassifyImageAuthorityBytesV1(raw, nil); err != nil {
			t.Fatal(err)
		}
		tree, err := mdbx.DecodeTreeAuthorityV1(raw)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := DecodeImageCheckpointV1(tree.Progress.Payload)
		if err != nil || !reflect.DeepEqual(decoded, cp) {
			t.Fatalf("checkpoint round trip: %+v, %v", decoded, err)
		}
		if got := imageorigin.InitialDestination(tree.SourceIntent.Payload, tree.Progress.Payload, byte(profile), q != nil, imageorigin.Target(intent.Target)); got != intent.DatabaseID {
			t.Fatalf("projection %x want %x", got, intent.DatabaseID)
		}
		want := map[mdbx.StorageProfileV1]string{mdbx.StorageProfilePrunedV1: "e114a73f6c0ae8cf6aa9e8c36a4ef5fb4ec60376fe44da453e00f882966e9879", mdbx.StorageProfileArchiveV1: "5127b1028c97cb9bf5a944c5756cc1a70d31cd4972db0656dfe3c60e77b8b93f"}
		if got := fmt.Sprintf("%x", sha3.Sum256(raw)); got != want[profile] {
			t.Fatalf("profile %v wire digest %s", profile, got)
		}
		// Layout only: with the work 5 in all three copies the record has these digests. No chain has work 5 at this height.
		layout := map[mdbx.StorageProfileV1]string{mdbx.StorageProfilePrunedV1: "6317868e091283a8d2fb2007246835bcd3d9e4f1dc098d463af05a27ee40e251", mdbx.StorageProfileArchiveV1: "6a1747f720c9b163c061955be41ec41cf2717ee775cc45e23bf79854be0f7611"}
		work, earlier := intent.Target.CumulativeChainwork, testWork40(5)
		if got := fmt.Sprintf("%x", sha3.Sum256(bytes.ReplaceAll(raw, work[:], earlier[:]))); bytes.Count(raw, work[:]) != 3 || got != layout[profile] {
			t.Fatalf("profile %v layout digest %s", profile, got)
		}
	}
}

func TestImageRestartTargetAgreementV1(t *testing.T) {
	intent := testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
	cp := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil)
	raw, err := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"chain", "genesis", "tip", "height", "work", "context-chain", "context-genesis", "unchanged"} {
		t.Run(field, func(t *testing.T) {
			tree, err := mdbx.DecodeTreeAuthorityV1(raw)
			if err != nil {
				t.Fatal(err)
			}
			target := &tree.Authority.Replay.Target
			switch field {
			case "chain":
				target.ChainID[31] ^= 1
			case "genesis":
				target.GenesisHash[31] ^= 1
			case "tip":
				target.TipHash[31] ^= 1
			case "height":
				target.TipHeight++
			case "work":
				target.CumulativeChainwork[39] ^= 1
			case "context-chain", "context-genesis":
				intent := (*imageorigin.Intent)(tree.SourceIntent.Payload)
				fieldBytes := intent.ContextChainID()
				if field == "context-genesis" {
					fieldBytes = intent.ContextGenesisHash()
				}
				fieldBytes[31] ^= 1
				copy((*imageorigin.Prefix)(tree.Progress.Payload).Intent(), intent[:])
			}
			proposal, err := tree.Encode()
			if err != nil {
				t.Fatal(err)
			}
			_, err = ClassifyImageAuthorityBytesV1(proposal, nil)
			dest := imageorigin.InitialDestination(tree.SourceIntent.Payload, tree.Progress.Payload, byte(intent.Profile), false, imageorigin.Target(*target))
			if field == "unchanged" {
				if err != nil || dest != intent.DatabaseID {
					t.Fatal(err, dest)
				}
				return
			}
			if !errors.Is(err, errImageEnvelopeInvalid) || dest != ([32]byte{}) {
				t.Fatal(err, dest)
			}
		})
	}
}
