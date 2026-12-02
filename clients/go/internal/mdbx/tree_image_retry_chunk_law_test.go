package mdbx

import (
	"encoding/binary"
	"errors"
	"math"
	"testing"
)

func tircEncode(t *testing.T, a TreeAuthorityV1) []byte {
	t.Helper()
	raw, err := a.Encode()
	if err != nil {
		t.Fatalf("encode authority: %v", err)
	}
	return raw
}

func tircRetryOld(gen uint64) TreeAuthorityV1 {
	pending := StorageProfileArchiveV1
	return TreeAuthorityV1{
		Authority: StorageAuthorityV1{
			Version:              1,
			ActiveProfile:        StorageProfileArchiveV1,
			PendingTargetProfile: &pending,
			ActiveGenerationID:   1,
			NextGenerationID:     gen,
			Phase:                StoragePhaseNoneV1,
			Lifecycle:            StorageLifecycleRecoveryRequiredV1,
		},
		LagGenerationID: 2,
		SourceIntent:    &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("intent-v1")},
	}
}

func tircRetryNext(old TreeAuthorityV1) TreeAuthorityV1 {
	g := old.Authority.NextGenerationID
	next := old
	next.Authority.Phase = StoragePhaseReplayV1
	next.Authority.PendingTargetProfile = nil
	next.Authority.Replay = &ReplayV1{
		TargetProfile:      *old.Authority.PendingTargetProfile,
		TargetGenerationID: g,
		Target:             RecoveryTargetV1{ChainID: [32]byte{1}, GenesisHash: [32]byte{2}, TipHash: [32]byte{3}, TipHeight: 10, CumulativeChainwork: [40]byte{39: 1}},
	}
	next.TargetLagGenerationID = g + 1
	next.Authority.NextGenerationID = g + 2
	next.SourceKind = TreeSourceImageV1
	next.Progress = TreeProgressV1{Kind: TreeProgressPartialV1, Payload: []byte("p0")}
	return next
}

func tircChunkOld() TreeAuthorityV1 {
	return tircRetryNext(tircRetryOld(5))
}

func tircCounterKey(gen uint64) []byte {
	var k [9]byte
	k[0] = 0x10
	binary.BigEndian.PutUint64(k[1:], gen)
	return k[:]
}

func tircUTXOKey(gen uint64, tag byte) []byte {
	var k [44]byte
	binary.BigEndian.PutUint64(k[:8], gen)
	k[8] = tag
	return k[:]
}

func tircNodeKey(gen uint64, tag byte) []byte {
	var k [46]byte
	binary.BigEndian.PutUint64(k[:8], gen)
	k[8] = tag
	return k[:]
}

func tircValidUTXOVal() []byte {
	return []byte{
		0x00, 0x40, 0x7a, 0x10, 0xf3, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x21, 0x01,
		0x84, 0x48, 0xb9, 0x1b, 0x88, 0xd1, 0xa6, 0xfb, 0xb6, 0x5e, 0x87, 0x2b,
		0x72, 0xc3, 0x81, 0xb2, 0xa9, 0xf3, 0xce, 0x28, 0x6a, 0x23, 0x2f, 0x56,
		0x30, 0x96, 0x67, 0xf6, 0x39, 0xdd, 0x72, 0x79, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x01,
	}
}

func tircValidNodeVal() []byte {
	v := make([]byte, 32)
	v[0] = 0x5a
	return v
}

func tircCounterRec(cur, lag uint64, before bool, val []byte) treeImageRecordLaw {
	meta := TreeSchemaV1DBIs()[0]
	return treeImageRecordLaw{
		kind: 1,
		rows: [4]treeImageRowLaw{
			{dbi: meta, key: tircCounterKey(cur), beforePresent: before, afterKind: treeImageAfterLiteral, literal: val},
			{dbi: meta, key: tircCounterKey(lag), beforePresent: before, afterKind: treeImageAfterLiteral, literal: val},
		},
	}
}

func tircUTXORec(cur, lag uint64, tag byte, before bool, after uint8, lit []byte) treeImageRecordLaw {
	utxo := TreeSchemaV1DBIs()[1]
	return treeImageRecordLaw{
		kind: 1,
		rows: [4]treeImageRowLaw{
			{dbi: utxo, key: tircUTXOKey(cur, tag), beforePresent: before, afterKind: after, literal: lit},
			{dbi: utxo, key: tircUTXOKey(lag, tag), beforePresent: before, afterKind: after, literal: lit},
		},
	}
}

func tircNodeRec(cur, lag uint64, tag byte, before bool, after uint8, lit []byte) treeImageRecordLaw {
	node := TreeSchemaV1DBIs()[8]
	return treeImageRecordLaw{
		kind: 1,
		rows: [4]treeImageRowLaw{
			{dbi: node, key: tircNodeKey(cur, tag), beforePresent: before, afterKind: after, literal: lit},
			{dbi: node, key: tircNodeKey(lag, tag), beforePresent: before, afterKind: after, literal: lit},
		},
	}
}

func TestTreeImageRetryChunkEnvelopeLaw(t *testing.T) {
	oldRetry := tircRetryOld(5)
	nextRetry := tircRetryNext(oldRetry)
	oldRetryMax := tircRetryOld(math.MaxUint64 - 2)
	nextRetryMax := tircRetryNext(oldRetryMax)
	oldChunk := tircChunkOld()
	nextChunk := oldChunk
	nextChunk.Progress.Payload = []byte("p1")

	branchA := &InvalidBranchV1{FirstInvalidHeight: 3, FirstInvalidBlockHash: [32]byte{9}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	branchB := &InvalidBranchV1{FirstInvalidHeight: 4, FirstInvalidBlockHash: [32]byte{9}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	branchC := &InvalidBranchV1{FirstInvalidHeight: 3, FirstInvalidBlockHash: [32]byte{9}, ExactConsensusError: []byte("TX_ERR_SIG_INVALID")}
	branchD := &InvalidBranchV1{FirstInvalidHeight: 3, FirstInvalidBlockHash: [32]byte{10}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	oldPruned := oldRetry
	oldPruned.Authority.ActiveProfile, oldPruned.Authority.B, oldPruned.Authority.U = StorageProfilePrunedV1, 1, 13681
	oldChunkG9 := oldChunk
	oldChunkG9.Authority.NextGenerationID = 9

	cases := []struct {
		name string
		tag  uint8
		old  TreeAuthorityV1
		next func() TreeAuthorityV1
		want bool
	}{
		{"retry valid", 1, oldRetry, func() TreeAuthorityV1 { return nextRetry }, true},
		{"retry max gen boundary", 1, oldRetryMax, func() TreeAuthorityV1 { return nextRetryMax }, true},
		{"retry overflow max-1", 1, tircRetryOld(math.MaxUint64 - 1), func() TreeAuthorityV1 { return nextRetry }, false},
		{"retry overflow max", 1, tircRetryOld(math.MaxUint64), func() TreeAuthorityV1 { return nextRetry }, false},
		{"retry old nil intent", 1, func() TreeAuthorityV1 { a := oldRetry; a.SourceIntent = nil; return a }(), func() TreeAuthorityV1 { return nextRetry }, false},
		{"retry old wrong phase", 1, oldChunk, func() TreeAuthorityV1 { return nextRetry }, false},
		{"retry old stable lifecycle", 1, func() TreeAuthorityV1 {
			a := oldRetry
			a.Authority.Lifecycle, a.Authority.PendingTargetProfile, a.SourceIntent = StorageLifecycleStableV1, nil, nil
			return a
		}(), func() TreeAuthorityV1 { return nextRetry }, false},
		{"retry changed intent payload", 1, oldRetry, func() TreeAuthorityV1 {
			a := nextRetry
			a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("other")}
			return a
		}, false},
		{"retry changed active gen", 1, oldRetry, func() TreeAuthorityV1 { a := nextRetry; a.Authority.ActiveGenerationID = 3; return a }, false},
		{"retry changed lag gen", 1, oldRetry, func() TreeAuthorityV1 { a := nextRetry; a.LagGenerationID = 3; return a }, false},
		{"retry changed U", 1, oldRetry, func() TreeAuthorityV1 { a := nextRetry; a.Authority.U = 1; return a }, false},
		{"retry changed B", 1, oldPruned, func() TreeAuthorityV1 {
			a := tircRetryNext(oldPruned)
			a.Authority.B, a.Authority.U = 2, 13682
			return a
		}, false},
		{"retry changed exclusion", 1, func() TreeAuthorityV1 { a := oldRetry; a.Authority.ExcludedInvalidBranch = branchA; return a }(), func() TreeAuthorityV1 { a := nextRetry; a.Authority.ExcludedInvalidBranch = branchB; return a }, false},
		{"retry changed exclusion err token", 1, func() TreeAuthorityV1 { a := oldRetry; a.Authority.ExcludedInvalidBranch = branchA; return a }(), func() TreeAuthorityV1 { a := nextRetry; a.Authority.ExcludedInvalidBranch = branchC; return a }, false},
		{"retry exclusion nil to non-nil", 1, oldRetry, func() TreeAuthorityV1 { a := nextRetry; a.Authority.ExcludedInvalidBranch = branchA; return a }, false},
		{"retry changed exclusion block hash", 1, func() TreeAuthorityV1 { a := oldRetry; a.Authority.ExcludedInvalidBranch = branchA; return a }(), func() TreeAuthorityV1 { a := nextRetry; a.Authority.ExcludedInvalidBranch = branchD; return a }, false},
		{"retry exclusion non-nil to nil", 1, func() TreeAuthorityV1 { a := oldRetry; a.Authority.ExcludedInvalidBranch = branchA; return a }(), func() TreeAuthorityV1 { return nextRetry }, false},
		{"retry wrong replay target profile", 1, oldRetry, func() TreeAuthorityV1 {
			a := nextRetry
			r := *a.Authority.Replay
			r.TargetProfile = StorageProfilePrunedV1
			a.Authority.Replay = &r
			return a
		}, false},
		{"retry wrong target gen", 1, oldRetry, func() TreeAuthorityV1 {
			a := nextRetry
			r := *nextRetry.Authority.Replay
			r.TargetGenerationID = 6
			a.Authority.Replay = &r
			a.TargetLagGenerationID = 7
			a.Authority.NextGenerationID = 8
			return a
		}, false},
		{"retry wrong target lag gen only", 1, oldRetry, func() TreeAuthorityV1 { a := nextRetry; a.TargetLagGenerationID = 4; return a }, false},
		{"retry wrong next gen only", 1, oldRetry, func() TreeAuthorityV1 { a := nextRetry; a.Authority.NextGenerationID = 8; return a }, false},
		{"retry next progress complete", 1, oldRetry, func() TreeAuthorityV1 { a := nextRetry; a.Progress.Kind = TreeProgressCompleteV1; return a }, false},
		{"chunk valid updated payload", 2, oldChunk, func() TreeAuthorityV1 { return nextChunk }, true},
		{"chunk valid identical payload", 2, oldChunk, func() TreeAuthorityV1 { return oldChunk }, true},
		{"chunk old wrong phase", 2, oldRetry, func() TreeAuthorityV1 { return nextChunk }, false},
		{"chunk changed intent payload", 2, oldChunk, func() TreeAuthorityV1 {
			a := nextChunk
			a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("mutated")}
			return a
		}, false},
		{"chunk changed active gen", 2, oldChunk, func() TreeAuthorityV1 { a := nextChunk; a.Authority.ActiveGenerationID = 3; return a }, false},
		{"chunk changed lag gen", 2, oldChunk, func() TreeAuthorityV1 { a := nextChunk; a.LagGenerationID = 3; return a }, false},
		{"chunk changed active profile", 2, oldChunk, func() TreeAuthorityV1 { a := nextChunk; a.Authority.ActiveProfile = StorageProfilePrunedV1; return a }, false},
		{"chunk changed U", 2, oldChunk, func() TreeAuthorityV1 { a := nextChunk; a.Authority.U = 1; return a }, false},
		{"chunk changed replay target", 2, oldChunk, func() TreeAuthorityV1 {
			a := nextChunk
			r := *a.Authority.Replay
			r.Target.TipHeight = 11
			a.Authority.Replay = &r
			return a
		}, false},
		{"chunk changed target lag gen only", 2, oldChunkG9, func() TreeAuthorityV1 { a := oldChunkG9; a.TargetLagGenerationID = 7; return a }, false},
		{"chunk changed exclusion", 2, func() TreeAuthorityV1 { a := oldChunk; a.Authority.ExcludedInvalidBranch = branchA; return a }(), func() TreeAuthorityV1 { a := nextChunk; a.Authority.ExcludedInvalidBranch = branchB; return a }, false},
		{"chunk changed next gen", 2, oldChunk, func() TreeAuthorityV1 { a := nextChunk; a.Authority.NextGenerationID = 9; return a }, false},
		{"chunk next progress complete", 2, oldChunk, func() TreeAuthorityV1 { a := nextChunk; a.Progress.Kind = TreeProgressCompleteV1; return a }, false},
		{"chunk old progress complete", 2, func() TreeAuthorityV1 { a := oldChunk; a.Progress.Kind = TreeProgressCompleteV1; return a }(), func() TreeAuthorityV1 { return nextChunk }, false},
		{"retry next wrong phase", 1, oldRetry, func() TreeAuthorityV1 { return oldRetry }, false},
		{"retry changed active profile", 1, oldRetry, func() TreeAuthorityV1 { a := nextRetry; a.Authority.ActiveProfile = StorageProfilePrunedV1; return a }, false},
		{"chunk valid nil intent", 2, func() TreeAuthorityV1 { a := oldChunk; a.SourceIntent = nil; return a }(), func() TreeAuthorityV1 { a := nextChunk; a.SourceIntent = nil; return a }, true},
		{"chunk next wrong phase", 2, oldChunk, func() TreeAuthorityV1 { return oldRetry }, false},
		{"tag 3 refused", 3, oldChunk, func() TreeAuthorityV1 { return nextChunk }, false},
		{"tag 4 refused", 4, oldChunk, func() TreeAuthorityV1 { return nextChunk }, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldRaw := tircEncode(t, tc.old)
			raw := tircEncode(t, tc.next())
			_, _, _, got, oldErr := treeImageAdmitPresentRawPairV1(tc.tag, oldRaw, raw)
			if oldErr != nil || got != tc.want {
				t.Fatalf("admit = (%v, %v), want (%v, nil)", got, oldErr, tc.want)
			}
		})
	}
	if _, _, _, got, oldErr := treeImageAdmitPresentRawPairV1(1, []byte{0}, tircEncode(t, nextRetry)); got || oldErr == nil {
		t.Fatalf("corrupt oldRaw = (%v, %v), want (false, non-nil)", got, oldErr)
	}
	if _, _, _, got, oldErr := treeImageAdmitPresentRawPairV1(1, tircEncode(t, oldRetry), []byte{0}); got || oldErr != nil {
		t.Fatalf("corrupt newRaw = (%v, %v), want (false, nil)", got, oldErr)
	}

	// Consistent wrapped-generation overflow controls where only NextGenerationID <= MaxUint64-2 rejects.
	for _, g := range []uint64{math.MaxUint64 - 1, math.MaxUint64} {
		oldOv := tircRetryOld(g)
		nextOv := tircRetryNext(oldOv)
		if treeImageAdmitRetryEnvelopeV1(oldOv, oldOv.SourceIntent.Payload, nextOv, oldOv.SourceIntent.Payload) {
			t.Fatalf("wrapped overflow gen %d admitted", g)
		}
	}
	bDiff := nextRetry
	bDiff.Authority.B = 1
	if treeImageCommonPreservedV1(oldRetry, oldRetry.SourceIntent.Payload, bDiff, oldRetry.SourceIntent.Payload) {
		t.Fatal("treeImageCommonPreservedV1 admitted differing B with equal U")
	}
	srcDiff := nextRetry
	srcDiff.SourceKind = TreeSourceGenesisReplayV1
	if treeImageAdmitRetryEnvelopeV1(oldRetry, oldRetry.SourceIntent.Payload, srcDiff, oldRetry.SourceIntent.Payload) {
		t.Fatal("treeImageAdmitRetryEnvelopeV1 admitted non-IMAGE SourceKind")
	}
}

func TestTreeImageRetryChunkStreamLaw(t *testing.T) {
	zero16 := make([]byte, 16)
	one16 := []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	utxoVal, nodeVal := tircValidUTXOVal(), tircValidNodeVal()

	cases := []struct {
		name    string
		mode    uint8
		limit   uint64
		records []treeImageRecordLaw
		wantErr error
	}{
		{"retry valid single counter", treeImageModeRetry, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16)}, nil},
		{"retry non-zero counter", treeImageModeRetry, 1, []treeImageRecordLaw{tircCounterRec(5, 6, false, one16)}, errTreeImageInvalid},
		{"retry empty stream", treeImageModeRetry, 1, nil, errTreeImageInvalid},
		{"retry extra utxo record", treeImageModeRetry, 2, []treeImageRecordLaw{
			tircCounterRec(5, 6, false, zero16),
			tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal),
		}, errTreeImageInvalid},
		{"chunk valid counter only", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16)}, nil},
		{"chunk valid mixed utxo and node", treeImageModeChunk, 8, []treeImageRecordLaw{
			tircCounterRec(5, 6, true, one16),
			tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal),
			tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal),
			tircNodeRec(5, 6, 2, true, treeImageAfterLiteral, nodeVal),
			tircNodeRec(5, 6, 3, true, treeImageAfterDelete, nil),
		}, nil},
		{"chunk missing counter", treeImageModeChunk, 4, []treeImageRecordLaw{
			tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal),
		}, errTreeImageInvalid},
		{"chunk zero records", treeImageModeChunk, 4, nil, errTreeImageInvalid},
		{"chunk counter beforePresent false", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, false, one16)}, errTreeImageInvalid},
		{"chunk duplicate counter", treeImageModeChunk, 4, []treeImageRecordLaw{
			tircCounterRec(5, 6, true, one16),
			tircCounterRec(5, 6, true, one16),
		}, errTreeImageInvalid},
		{"chunk kind 0 rejected", treeImageModeChunk, 4, []treeImageRecordLaw{func() treeImageRecordLaw { r := tircCounterRec(5, 6, true, one16); r.kind = 0; return r }()}, errTreeImageInvalid},
		{"chunk kind 2 rejected", treeImageModeChunk, 4, []treeImageRecordLaw{func() treeImageRecordLaw { r := tircCounterRec(5, 6, true, one16); r.kind = 2; return r }()}, errTreeImageInvalid},
		{"chunk kind 3 rejected", treeImageModeChunk, 4, []treeImageRecordLaw{func() treeImageRecordLaw { r := tircCounterRec(5, 6, true, one16); r.kind = 3; return r }()}, errTreeImageInvalid},
		{"chunk kind 4 rejected", treeImageModeChunk, 4, []treeImageRecordLaw{func() treeImageRecordLaw { r := tircCounterRec(5, 6, true, one16); r.kind = 4; return r }()}, errTreeImageInvalid},
		{"chunk kind 5 rejected", treeImageModeChunk, 4, []treeImageRecordLaw{func() treeImageRecordLaw { r := tircCounterRec(5, 6, true, one16); r.kind = 5; return r }()}, errTreeImageInvalid},
		{"chunk utxo beforePresent true", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 1, true, treeImageAfterLiteral, utxoVal)}, errTreeImageInvalid},
		{"chunk utxo delete rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 1, false, treeImageAfterDelete, nil)}, errTreeImageInvalid},
		{"chunk present utxo delete rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 1, true, treeImageAfterDelete, nil)}, errTreeImageInvalid},
		{"chunk node absent delete rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircNodeRec(5, 6, 1, false, treeImageAfterDelete, nil)}, errTreeImageInvalid},
		{"chunk out of order utxo keys", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 2, false, treeImageAfterLiteral, utxoVal), tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal)}, errTreeImageInvalid},
		{"chunk record limit exceeded", treeImageModeChunk, 1, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal)}, errTreeImageBound},
		{"chunk unsupported dbi rank rejected", treeImageModeChunk, 4, []treeImageRecordLaw{
			tircCounterRec(5, 6, true, one16),
			{kind: 1, rows: [4]treeImageRowLaw{
				{dbi: TreeSchemaV1DBIs()[2], key: tircUTXOKey(5, 1), beforePresent: false, afterKind: treeImageAfterLiteral, literal: utxoVal},
				{dbi: TreeSchemaV1DBIs()[2], key: tircUTXOKey(6, 1), beforePresent: false, afterKind: treeImageAfterLiteral, literal: utxoVal},
			}},
		}, errTreeImageInvalid},
		{"chunk wrong counter key generation rejected", treeImageModeChunk, 4, []treeImageRecordLaw{
			tircCounterRec(99, 6, true, one16),
		}, errTreeImageInvalid},
		{"retry wrong counter cur gen rejected", treeImageModeRetry, 1, []treeImageRecordLaw{tircCounterRec(99, 6, false, zero16)}, errTreeImageInvalid},
		{"retry wrong counter lag gen rejected", treeImageModeRetry, 1, []treeImageRecordLaw{tircCounterRec(5, 99, false, zero16)}, errTreeImageInvalid},
		{"chunk wrong counter lag gen rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 99, true, one16)}, errTreeImageInvalid},
		{"chunk counter mismatched same-len literals", treeImageModeChunk, 4, []treeImageRecordLaw{func() treeImageRecordLaw {
			r := tircCounterRec(5, 6, true, one16)
			r.rows[1].literal = zero16
			return r
		}()}, errTreeImageInvalid},
		{"chunk node invalid after kind rejected", treeImageModeChunk, 4, []treeImageRecordLaw{
			tircCounterRec(5, 6, true, one16),
			tircNodeRec(5, 6, 1, true, 99, nil),
		}, errTreeImageInvalid},
		{"chunk utxo wrong generation prefix rejected", treeImageModeChunk, 4, []treeImageRecordLaw{
			tircCounterRec(5, 6, true, one16),
			tircUTXORec(99, 6, 1, false, treeImageAfterLiteral, utxoVal),
		}, errTreeImageInvalid},
		{"chunk utxo wrong lag gen rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircUTXORec(5, 99, 1, false, treeImageAfterLiteral, utxoVal)}, errTreeImageInvalid},
		{"chunk utxo mismatched suffix rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), func() treeImageRecordLaw {
			r := tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal)
			r.rows[1].key = tircUTXOKey(6, 2)
			return r
		}()}, errTreeImageInvalid},
		{"chunk utxo mismatched same-len literals", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), func() treeImageRecordLaw {
			r := tircUTXORec(5, 6, 1, false, treeImageAfterLiteral, utxoVal)
			alt := append([]byte(nil), utxoVal...)
			alt[0] ^= 1
			r.rows[1].literal = alt
			return r
		}()}, errTreeImageInvalid},
		{"chunk node wrong cur gen rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircNodeRec(99, 6, 1, false, treeImageAfterLiteral, nodeVal)}, errTreeImageInvalid},
		{"chunk node wrong lag gen rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircNodeRec(5, 99, 1, false, treeImageAfterLiteral, nodeVal)}, errTreeImageInvalid},
		{"chunk node mismatched suffix rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), func() treeImageRecordLaw {
			r := tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal)
			r.rows[1].key = tircNodeKey(6, 2)
			return r
		}()}, errTreeImageInvalid},
		{"chunk node mismatched same-len literals", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), func() treeImageRecordLaw {
			r := tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal)
			alt := append([]byte(nil), nodeVal...)
			alt[0] ^= 1
			r.rows[1].literal = alt
			return r
		}()}, errTreeImageInvalid},
		{"chunk node delete wrong lag gen rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), tircNodeRec(5, 99, 1, true, treeImageAfterDelete, nil)}, errTreeImageInvalid},
		{"retry node rejected", treeImageModeRetry, 2, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16), tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal)}, errTreeImageInvalid},
		{"chunk node mismatched beforePresent rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), func() treeImageRecordLaw {
			r := tircNodeRec(5, 6, 1, false, treeImageAfterLiteral, nodeVal)
			r.rows[1].beforePresent = true
			return r
		}()}, errTreeImageInvalid},
		{"chunk node mismatched afterKind rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, true, one16), func() treeImageRecordLaw {
			r := tircNodeRec(5, 6, 1, true, treeImageAfterLiteral, nodeVal)
			r.rows[1].afterKind, r.rows[1].literal = treeImageAfterDelete, nil
			return r
		}()}, errTreeImageInvalid},
		{"chunk utxo mismatched literal lengths rejected", treeImageModeChunk, 4, []treeImageRecordLaw{
			tircCounterRec(5, 6, true, one16),
			{kind: 1, rows: [4]treeImageRowLaw{
				{dbi: TreeSchemaV1DBIs()[1], key: tircUTXOKey(5, 1), beforePresent: false, afterKind: treeImageAfterLiteral, literal: utxoVal},
				{dbi: TreeSchemaV1DBIs()[1], key: tircUTXOKey(6, 1), beforePresent: false, afterKind: treeImageAfterLiteral, literal: utxoVal[:10]},
			}},
		}, errTreeImageInvalid},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := treeImageRetryChunkStreamLaw{mode: tc.mode, targetCur: 5, targetLag: 6, limit: tc.limit}
			var got error
			for _, rec := range tc.records {
				if err := s.admitRecord(rec); err != nil {
					got = err
					break
				}
			}
			if got == nil {
				got = s.finish()
			}
			if !errors.Is(got, tc.wantErr) {
				t.Fatalf("got err %v, want %v", got, tc.wantErr)
			}
		})
	}
	if err := (&treeImageRetryChunkStreamLaw{mode: treeImageModeRetry, seenCounter: true, count: 2}).finish(); !errors.Is(err, errTreeImageInvalid) {
		t.Fatalf("retry count 2 finish = %v, want errTreeImageInvalid", err)
	}

	// Oversized equal-length keys and values are rejected by width bounds before byte comparison.
	bigKeyA := make([]byte, 1<<16)
	bigKeyB := make([]byte, 1<<16)
	binary.BigEndian.PutUint64(bigKeyA[:8], 5)
	binary.BigEndian.PutUint64(bigKeyB[:8], 6)
	bigValA, bigValB := make([]byte, 1<<16), make([]byte, 1<<16)
	for _, rec := range []treeImageRecordLaw{
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: TreeSchemaV1DBIs()[0], key: tircCounterKey(5), beforePresent: true, afterKind: treeImageAfterLiteral, literal: bigValA},
			{dbi: TreeSchemaV1DBIs()[0], key: tircCounterKey(6), beforePresent: true, afterKind: treeImageAfterLiteral, literal: bigValB},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: TreeSchemaV1DBIs()[1], key: bigKeyA, beforePresent: false, afterKind: treeImageAfterLiteral, literal: utxoVal},
			{dbi: TreeSchemaV1DBIs()[1], key: bigKeyB, beforePresent: false, afterKind: treeImageAfterLiteral, literal: utxoVal},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: TreeSchemaV1DBIs()[1], key: tircUTXOKey(5, 7), beforePresent: false, afterKind: treeImageAfterLiteral, literal: bigValA},
			{dbi: TreeSchemaV1DBIs()[1], key: tircUTXOKey(6, 7), beforePresent: false, afterKind: treeImageAfterLiteral, literal: bigValB},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: TreeSchemaV1DBIs()[8], key: bigKeyA, beforePresent: false, afterKind: treeImageAfterLiteral, literal: nodeVal},
			{dbi: TreeSchemaV1DBIs()[8], key: bigKeyB, beforePresent: false, afterKind: treeImageAfterLiteral, literal: nodeVal},
		}},
		{kind: 1, rows: [4]treeImageRowLaw{
			{dbi: TreeSchemaV1DBIs()[8], key: tircNodeKey(5, 7), beforePresent: false, afterKind: treeImageAfterLiteral, literal: bigValA},
			{dbi: TreeSchemaV1DBIs()[8], key: tircNodeKey(6, 7), beforePresent: false, afterKind: treeImageAfterLiteral, literal: bigValB},
		}},
	} {
		s := treeImageRetryChunkStreamLaw{mode: treeImageModeChunk, targetCur: 5, targetLag: 6, limit: 2}
		if err := s.admitRecord(rec); !errors.Is(err, errTreeImageInvalid) {
			t.Fatalf("oversized pair = %v, want errTreeImageInvalid", err)
		}
	}
}

func TestTreeImageRangeMergeContinuesToLateErrorV1(t *testing.T) {
	k0, k1, k2 := tircUTXOKey(5, 1), tircUTXOKey(5, 2), tircUTXOKey(5, 3)
	sentinel := errors.New("late readback eio")
	nextFrom := func(keys [][]byte) func(uint8, []byte, []byte) ([]byte, bool, error) {
		return func(_ uint8, _, seek []byte) ([]byte, bool, error) {
			for _, k := range keys {
				if string(k) >= string(seek) {
					return k, true, nil
				}
			}
			return nil, false, nil
		}
	}
	for _, tc := range []struct {
		name    string
		oldKeys [][]byte
		curKeys [][]byte
		badKey  []byte
	}{
		{"value mismatch before eio", [][]byte{k1, k2}, [][]byte{k1, k2}, k1},
		{"missing key before eio", [][]byte{k1, k2}, [][]byte{k2}, nil},
		{"extra key before eio", [][]byte{k2}, [][]byte{k0, k2}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newImageRangeMergeV1(5, 6)
			ops := treeImageMergeOpsV1{
				oldNextKey: nextFrom(tc.oldKeys),
				nextKey:    nextFrom(tc.curKeys),
				oldEqual: func(_ DBI, key []byte) (bool, error) {
					if string(key) == string(k2) {
						return false, sentinel
					}
					if tc.badKey != nil && string(key) == string(tc.badKey) {
						return false, nil
					}
					return true, nil
				},
			}
			ok, err := m.drainCursorV1(&m.cursors[0][0], nil, ops)
			if ok || !errors.Is(err, sentinel) {
				t.Fatalf("drain = (%v, %v), want (false, %v)", ok, err, sentinel)
			}
		})
	}

	// Trailing missing key in candidate exercises exhausted-candidate ordering without short-circuiting.
	mMiss := newImageRangeMergeV1(5, 6)
	ok, err := mMiss.drainCursorV1(&mMiss.cursors[0][0], nil, treeImageMergeOpsV1{
		oldNextKey: nextFrom([][]byte{k1, k2}),
		nextKey:    nextFrom([][]byte{k1}),
		oldEqual:   func(DBI, []byte) (bool, error) { return true, nil },
	})
	if ok || err != nil {
		t.Fatalf("trailing missing key drain = (%v, %v), want (false, nil)", ok, err)
	}

	// Initial and late cursor errors propagate cleanly from advanceRecordV1 and drainCursorV1.
	errNext := func(uint8, []byte, []byte) ([]byte, bool, error) { return nil, false, sentinel }
	mAdv := newImageRangeMergeV1(5, 6)
	if ok, err := mAdv.advanceRecordV1(1, k2, tircUTXOKey(6, 3), treeImageMergeOpsV1{
		oldNextKey: errNext,
		nextKey:    nextFrom(nil),
		oldEqual:   func(DBI, []byte) (bool, error) { return true, nil },
	}); ok || !errors.Is(err, sentinel) {
		t.Fatalf("advanceRecordV1 initial old error = (%v, %v), want (false, %v)", ok, err, sentinel)
	}
	mInitCur := newImageRangeMergeV1(5, 6)
	if ok, err := mInitCur.drainCursorV1(&mInitCur.cursors[0][0], nil, treeImageMergeOpsV1{
		oldNextKey: nextFrom(nil),
		nextKey:    errNext,
		oldEqual:   func(DBI, []byte) (bool, error) { return true, nil },
	}); ok || !errors.Is(err, sentinel) {
		t.Fatalf("drainCursorV1 initial candidate error = (%v, %v), want (false, %v)", ok, err, sentinel)
	}
	mLate := newImageRangeMergeV1(5, 6)
	lateCalls := 0
	if ok, err := mLate.drainCursorV1(&mLate.cursors[0][0], nil, treeImageMergeOpsV1{
		oldNextKey: func(_ uint8, _, seek []byte) ([]byte, bool, error) {
			lateCalls++
			if lateCalls > 1 {
				return nil, false, sentinel
			}
			return k1, true, nil
		},
		nextKey:  nextFrom([][]byte{k1}),
		oldEqual: func(DBI, []byte) (bool, error) { return true, nil },
	}); ok || !errors.Is(err, sentinel) {
		t.Fatalf("drainCursorV1 late step error = (%v, %v), want (false, %v)", ok, err, sentinel)
	}

	// Non-monotonic (k < seek), wrong-prefix, and oversized keys return errTreeImageNativeKey immediately without looping.
	for _, tc := range []struct {
		name string
		key  []byte
		seek []byte
	}{
		{"non-monotonic key", tircUTXOKey(5, 1), tircUTXOKey(5, 2)},
		{"wrong prefix key", tircUTXOKey(6, 1), tircUTXOKey(5, 1)},
		{"oversized key with valid prefix", append(tircUTXOKey(5, 1), 1, 2, 3), tircUTXOKey(5, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mBad := newImageRangeMergeV1(5, 6)
			c := &mBad.cursors[0][0]
			c.slen = copy(c.seek[:], tc.seek)
			calls := 0
			badNext := func(uint8, []byte, []byte) ([]byte, bool, error) {
				calls++
				return tc.key, true, nil
			}
			if ok, err := mBad.drainCursorV1(c, nil, treeImageMergeOpsV1{
				oldNextKey: badNext,
				nextKey:    nextFrom(nil),
				oldEqual:   func(DBI, []byte) (bool, error) { return true, nil },
			}); ok || !errors.Is(err, errTreeImageNativeKey) || calls != 1 {
				t.Fatalf("drain = (%v, %v, calls=%d), want (false, errTreeImageNativeKey, 1)", ok, err, calls)
			}
		})
	}

	// Trailing extra candidate key and early mismatch followed by late match without read error.
	mExtra := newImageRangeMergeV1(5, 6)
	if ok, err := mExtra.drainCursorV1(&mExtra.cursors[0][0], nil, treeImageMergeOpsV1{nextFrom([][]byte{k1}), nextFrom([][]byte{k1, k2}), func(DBI, []byte) (bool, error) { return true, nil }}); ok || err != nil {
		t.Fatalf("trailing extra key = (%v,%v), want (false,nil)", ok, err)
	}
	mEarly := newImageRangeMergeV1(5, 6)
	if ok, err := mEarly.drainCursorV1(&mEarly.cursors[0][0], nil, treeImageMergeOpsV1{nextFrom([][]byte{k1, k2}), nextFrom([][]byte{k1, k2}), func(_ DBI, k []byte) (bool, error) { return string(k) != string(k1), nil }}); ok || err != nil {
		t.Fatalf("early mismatch late match = (%v,%v), want (false,nil)", ok, err)
	}

	// advanceRecordV1 propagates mismatch on either side and inspects keys strictly before limitKey.
	kLag1, kLag2 := tircUTXOKey(6, 1), tircUTXOKey(6, 2)
	nextByPrefix := func(keys [][]byte) func(uint8, []byte, []byte) ([]byte, bool, error) {
		return func(_ uint8, prefix, seek []byte) ([]byte, bool, error) {
			for _, k := range keys {
				if len(k) >= len(prefix) && string(k[:len(prefix)]) == string(prefix) && string(k) >= string(seek) {
					return k, true, nil
				}
			}
			return nil, false, nil
		}
	}
	for _, bad := range [][]byte{k1, kLag1} {
		mA := newImageRangeMergeV1(5, 6)
		nx := nextByPrefix([][]byte{k1, kLag1})
		if ok, err := mA.advanceRecordV1(1, k2, kLag2, treeImageMergeOpsV1{nx, nx, func(_ DBI, k []byte) (bool, error) { return string(k) != string(bad), nil }}); ok || err != nil {
			t.Fatalf("advanceRecordV1 bad=%x = (%v,%v), want (false,nil)", bad[:9], ok, err)
		}
	}

	// finishV1 propagates mismatch on early or final cursor without masking.
	nLag1 := tircNodeKey(6, 1)
	for _, bad := range [][]byte{k1, nLag1} {
		mF := newImageRangeMergeV1(5, 6)
		nx := func(rank uint8, prefix, seek []byte) ([]byte, bool, error) {
			if rank == 1 {
				return nextByPrefix([][]byte{k1})(rank, prefix, seek)
			}
			return nextByPrefix([][]byte{nLag1})(rank, prefix, seek)
		}
		if ok, err := mF.finishV1(treeImageMergeOpsV1{nx, nx, func(_ DBI, k []byte) (bool, error) { return string(k) != string(bad), nil }}); ok || err != nil {
			t.Fatalf("finishV1 bad=%x = (%v,%v), want (false,nil)", bad[:9], ok, err)
		}
	}
}
