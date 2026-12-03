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
		Authority:       StorageAuthorityV1{Version: 1, ActiveProfile: StorageProfileArchiveV1, PendingTargetProfile: &pending, ActiveGenerationID: 1, NextGenerationID: gen, Phase: StoragePhaseNoneV1, Lifecycle: StorageLifecycleRecoveryRequiredV1},
		LagGenerationID: 2,
		SourceIntent:    &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("intent-v1")},
	}
}

func tircRetryNext(old TreeAuthorityV1) TreeAuthorityV1 {
	g, next := old.Authority.NextGenerationID, old
	next.Authority.Phase, next.Authority.PendingTargetProfile = StoragePhaseReplayV1, nil
	next.Authority.Replay = &ReplayV1{TargetProfile: *old.Authority.PendingTargetProfile, TargetGenerationID: g, Target: RecoveryTargetV1{ChainID: [32]byte{1}, GenesisHash: [32]byte{2}, TipHash: [32]byte{3}, TipHeight: 10, CumulativeChainwork: [40]byte{39: 1}}}
	next.TargetLagGenerationID, next.Authority.NextGenerationID = g+1, g+2
	next.SourceKind, next.Progress = TreeSourceImageV1, TreeProgressV1{Kind: TreeProgressPartialV1, Payload: []byte("p0")}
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
	return []byte{0x00, 0x40, 0x7a, 0x10, 0xf3, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x21, 0x01, 0x84, 0x48, 0xb9, 0x1b, 0x88, 0xd1, 0xa6, 0xfb, 0xb6, 0x5e, 0x87, 0x2b, 0x72, 0xc3, 0x81, 0xb2, 0xa9, 0xf3, 0xce, 0x28, 0x6a, 0x23, 0x2f, 0x56, 0x30, 0x96, 0x67, 0xf6, 0x39, 0xdd, 0x72, 0x79, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
}

func tircValidNodeVal() []byte {
	v := make([]byte, 32)
	v[0] = 0x5a
	return v
}

func tircCounterRec(cur, lag uint64, before bool, val []byte) treeImageRecordLaw {
	meta := TreeSchemaV1DBIs()[0]
	return treeImageRecordLaw{kind: 1, rows: [4]treeImageRowLaw{{dbi: meta, key: tircCounterKey(cur), beforePresent: before, afterKind: 2, literal: val}, {dbi: meta, key: tircCounterKey(lag), beforePresent: before, afterKind: 2, literal: val}}}
}

func tircUTXORec(cur, lag uint64, tag byte, before bool, after uint8, lit []byte) treeImageRecordLaw {
	utxo := TreeSchemaV1DBIs()[1]
	return treeImageRecordLaw{kind: 1, rows: [4]treeImageRowLaw{{dbi: utxo, key: tircUTXOKey(cur, tag), beforePresent: before, afterKind: after, literal: lit}, {dbi: utxo, key: tircUTXOKey(lag, tag), beforePresent: before, afterKind: after, literal: lit}}}
}

func tircNodeRec(cur, lag uint64, tag byte, before bool, after uint8, lit []byte) treeImageRecordLaw {
	node := TreeSchemaV1DBIs()[8]
	return treeImageRecordLaw{kind: 1, rows: [4]treeImageRowLaw{{dbi: node, key: tircNodeKey(cur, tag), beforePresent: before, afterKind: after, literal: lit}, {dbi: node, key: tircNodeKey(lag, tag), beforePresent: before, afterKind: after, literal: lit}}}
}

func tircMut(a TreeAuthorityV1, fn func(*TreeAuthorityV1)) TreeAuthorityV1 { fn(&a); return a }

func TestTreeImageRetryChunkEnvelopeLaw(t *testing.T) {
	oldRetry, oldRetryMax, oldChunk := tircRetryOld(5), tircRetryOld(math.MaxUint64-2), tircChunkOld()
	nextRetry, nextRetryMax := tircRetryNext(oldRetry), tircRetryNext(oldRetryMax)
	nextChunk := tircMut(oldChunk, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("p1") })
	branchA := &InvalidBranchV1{FirstInvalidHeight: 3, FirstInvalidBlockHash: [32]byte{9}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	branchB := &InvalidBranchV1{FirstInvalidHeight: 4, FirstInvalidBlockHash: [32]byte{9}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	branchC := &InvalidBranchV1{FirstInvalidHeight: 3, FirstInvalidBlockHash: [32]byte{9}, ExactConsensusError: []byte("TX_ERR_SIG_INVALID")}
	branchD := &InvalidBranchV1{FirstInvalidHeight: 3, FirstInvalidBlockHash: [32]byte{10}, ExactConsensusError: []byte("TX_ERR_PARSE")}
	oldPruned := tircMut(oldRetry, func(a *TreeAuthorityV1) {
		a.Authority.ActiveProfile, a.Authority.B, a.Authority.U = StorageProfilePrunedV1, 1, 13681
	})
	oldChunkG9, oldRetryEx := tircMut(oldChunk, func(a *TreeAuthorityV1) { a.Authority.NextGenerationID = 9 }), tircMut(oldRetry, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchA })
	oldPrunedEx := tircMut(oldPruned, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchA })
	nextPrunedEx := tircRetryNext(oldPrunedEx)
	cases := []struct {
		name      string
		tag       uint8
		old, next TreeAuthorityV1
		want      bool
	}{
		{"retry valid", 1, oldRetry, nextRetry, true},
		{"retry max gen boundary", 1, oldRetryMax, nextRetryMax, true},
		{"retry overflow max-1", 1, tircRetryOld(math.MaxUint64 - 1), nextRetry, false},
		{"retry overflow max", 1, tircRetryOld(math.MaxUint64), nextRetry, false},
		{"retry old nil intent", 1, tircMut(oldRetry, func(a *TreeAuthorityV1) { a.SourceIntent = nil }), nextRetry, false},
		{"retry both nil intent", 1, tircMut(oldRetry, func(a *TreeAuthorityV1) { a.SourceIntent = nil }), tircMut(nextRetry, func(a *TreeAuthorityV1) { a.SourceIntent = nil }), false},
		{"retry old prune_gc phase", 1, tircMut(oldRetry, func(a *TreeAuthorityV1) {
			a.Authority.Phase, a.Authority.Cleanup = StoragePhasePruneGCV1, &CleanupV1{Spans: []CleanupSpanV1{{Kind: CleanupSpanGenerationV1, GenerationID: 3}}}
		}), nextRetry, false},
		{"retry valid pruned to archive with exclusion", 1, oldPrunedEx, nextPrunedEx, true},
		{"chunk valid pruned to archive with exclusion", 2, nextPrunedEx, tircMut(nextPrunedEx, func(a *TreeAuthorityV1) { a.Progress.Payload = []byte("p1") }), true},
		{"retry target profile wrongly equals active", 1, oldPrunedEx, tircMut(nextPrunedEx, func(a *TreeAuthorityV1) {
			r := *a.Authority.Replay
			r.TargetProfile = StorageProfilePrunedV1
			a.Authority.Replay = &r
		}), false},
		{"retry old wrong phase", 1, oldChunk, nextRetry, false},
		{"retry old stable lifecycle", 1, tircMut(oldRetry, func(a *TreeAuthorityV1) {
			a.Authority.Lifecycle, a.Authority.PendingTargetProfile, a.SourceIntent = StorageLifecycleStableV1, nil, nil
		}), nextRetry, false},
		{"retry changed intent payload", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) {
			a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("other")}
		}), false},
		{"retry changed active gen", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Authority.ActiveGenerationID = 3 }), false},
		{"retry changed lag gen", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.LagGenerationID = 3 }), false},
		{"retry changed U", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Authority.U = 1 }), false},
		{"retry changed B", 1, oldPruned, tircMut(tircRetryNext(oldPruned), func(a *TreeAuthorityV1) { a.Authority.B, a.Authority.U = 2, 13682 }), false},
		{"retry changed exclusion", 1, oldRetryEx, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchB }), false},
		{"retry changed exclusion err token", 1, oldRetryEx, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchC }), false},
		{"retry exclusion nil to non-nil", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchA }), false},
		{"retry changed exclusion block hash", 1, oldRetryEx, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchD }), false},
		{"retry exclusion non-nil to nil", 1, oldRetryEx, nextRetry, false},
		{"retry wrong replay target profile", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) {
			r := *a.Authority.Replay
			r.TargetProfile = StorageProfilePrunedV1
			a.Authority.Replay = &r
		}), false},
		{"retry wrong target gen only", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) { r := *a.Authority.Replay; r.TargetGenerationID = 3; a.Authority.Replay = &r }), false},
		{"retry wrong target lag gen only", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.TargetLagGenerationID = 4 }), false},
		{"retry wrong next gen only", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Authority.NextGenerationID = 8 }), false},
		{"retry next progress complete", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Progress.Kind = TreeProgressCompleteV1 }), false},
		{"chunk valid updated payload", 2, oldChunk, nextChunk, true},
		{"chunk valid identical payload", 2, oldChunk, oldChunk, true},
		{"chunk old wrong phase", 2, oldRetry, nextChunk, false},
		{"chunk changed intent payload", 2, oldChunk, tircMut(nextChunk, func(a *TreeAuthorityV1) {
			a.SourceIntent = &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte("mutated")}
		}), false},
		{"chunk changed active gen", 2, oldChunk, tircMut(nextChunk, func(a *TreeAuthorityV1) { a.Authority.ActiveGenerationID = 3 }), false},
		{"chunk changed lag gen", 2, oldChunk, tircMut(nextChunk, func(a *TreeAuthorityV1) { a.LagGenerationID = 3 }), false},
		{"chunk changed active profile", 2, oldChunk, tircMut(nextChunk, func(a *TreeAuthorityV1) { a.Authority.ActiveProfile = StorageProfilePrunedV1 }), false},
		{"chunk changed U", 2, oldChunk, tircMut(nextChunk, func(a *TreeAuthorityV1) { a.Authority.U = 1 }), false},
		{"chunk changed replay target", 2, oldChunk, tircMut(nextChunk, func(a *TreeAuthorityV1) { r := *a.Authority.Replay; r.Target.TipHeight = 11; a.Authority.Replay = &r }), false},
		{"chunk changed target lag gen only", 2, oldChunkG9, tircMut(oldChunkG9, func(a *TreeAuthorityV1) { a.TargetLagGenerationID = 7 }), false},
		{"chunk changed exclusion", 2, tircMut(oldChunk, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchA }), tircMut(nextChunk, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchB }), false},
		{"chunk changed next gen", 2, oldChunk, tircMut(nextChunk, func(a *TreeAuthorityV1) { a.Authority.NextGenerationID = 9 }), false},
		{"chunk next progress complete", 2, oldChunk, tircMut(nextChunk, func(a *TreeAuthorityV1) { a.Progress.Kind = TreeProgressCompleteV1 }), false},
		{"chunk old progress complete", 2, tircMut(oldChunk, func(a *TreeAuthorityV1) { a.Progress.Kind = TreeProgressCompleteV1 }), nextChunk, false},
		{"retry next wrong phase", 1, oldRetry, oldRetry, false},
		{"retry changed active profile", 1, oldRetry, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Authority.ActiveProfile = StorageProfilePrunedV1 }), false},
		{"chunk valid nil intent", 2, tircMut(oldChunk, func(a *TreeAuthorityV1) { a.SourceIntent = nil }), tircMut(nextChunk, func(a *TreeAuthorityV1) { a.SourceIntent = nil }), true},
		{"chunk next wrong phase", 2, oldChunk, oldRetry, false},
		{"tag 3 refused", 3, oldChunk, nextChunk, false},
		{"tag 4 refused", 4, oldChunk, nextChunk, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, got, oldErr := treeImageAdmitPresentRawPairV1(tc.tag, tircEncode(t, tc.old), tircEncode(t, tc.next))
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
	if treeImageCommonPreservedV1(oldRetry, oldRetry.SourceIntent.Payload, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.Authority.B = 1 }), oldRetry.SourceIntent.Payload) {
		t.Fatal("treeImageCommonPreservedV1 admitted differing B with equal U")
	}
	if treeImageAdmitRetryEnvelopeV1(oldRetry, oldRetry.SourceIntent.Payload, tircMut(nextRetry, func(a *TreeAuthorityV1) { a.SourceKind = TreeSourceGenesisReplayV1 }), oldRetry.SourceIntent.Payload) {
		t.Fatal("treeImageAdmitRetryEnvelopeV1 admitted non-IMAGE SourceKind")
	}
}

func tircRecMut(r treeImageRecordLaw, fn func(*treeImageRecordLaw)) treeImageRecordLaw {
	fn(&r)
	return r
}

func TestTreeImageRetryChunkStreamLaw(t *testing.T) {
	zero16, one16 := make([]byte, 16), []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	utxoVal, nodeVal := tircValidUTXOVal(), tircValidNodeVal()
	altUTXO, altNode := append([]byte(nil), utxoVal...), append([]byte(nil), nodeVal...)
	altUTXO[0] ^= 1
	altNode[0] ^= 1
	c56 := tircCounterRec(5, 6, true, one16)
	u56 := tircUTXORec(5, 6, 1, false, 2, utxoVal)
	n56 := tircNodeRec(5, 6, 1, false, 2, nodeVal)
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
		{"retry extra utxo record", treeImageModeRetry, 2, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16), u56}, errTreeImageInvalid},
		{"chunk valid counter only", treeImageModeChunk, 4, []treeImageRecordLaw{c56}, nil},
		{"chunk valid mixed utxo and node", treeImageModeChunk, 8, []treeImageRecordLaw{c56, u56, n56, tircNodeRec(5, 6, 2, true, 2, nodeVal), tircNodeRec(5, 6, 3, true, 1, nil)}, nil},
		{"chunk missing counter", treeImageModeChunk, 4, []treeImageRecordLaw{u56}, errTreeImageInvalid},
		{"chunk zero records", treeImageModeChunk, 4, nil, errTreeImageInvalid},
		{"chunk counter beforePresent false", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 6, false, one16)}, errTreeImageInvalid},
		{"chunk counter CURRENT beforePresent false", treeImageModeChunk, 4, []treeImageRecordLaw{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[0].beforePresent = false })}, errTreeImageInvalid},
		{"chunk duplicate counter", treeImageModeChunk, 4, []treeImageRecordLaw{c56, c56}, errTreeImageInvalid},
		{"chunk utxo beforePresent true", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircUTXORec(5, 6, 1, true, 2, utxoVal)}, errTreeImageInvalid},
		{"chunk utxo CURRENT beforePresent true", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircRecMut(u56, func(r *treeImageRecordLaw) { r.rows[0].beforePresent = true })}, errTreeImageInvalid},
		{"chunk utxo delete rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircUTXORec(5, 6, 1, false, 1, nil)}, errTreeImageInvalid},
		{"chunk present utxo delete rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircUTXORec(5, 6, 1, true, 1, nil)}, errTreeImageInvalid},
		{"chunk node absent delete rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircNodeRec(5, 6, 1, false, 1, nil)}, errTreeImageInvalid},
		{"chunk out of order utxo keys", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircUTXORec(5, 6, 2, false, 2, utxoVal), u56}, errTreeImageInvalid},
		{"chunk record limit exceeded", treeImageModeChunk, 1, []treeImageRecordLaw{c56, u56}, errTreeImageBound},
		{"chunk unsupported dbi rank rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircRecMut(u56, func(r *treeImageRecordLaw) {
			r.rows[0].dbi, r.rows[1].dbi = TreeSchemaV1DBIs()[2], TreeSchemaV1DBIs()[2]
		})}, errTreeImageInvalid},
		{"chunk wrong counter key generation rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(99, 6, true, one16)}, errTreeImageInvalid},
		{"retry wrong counter cur gen rejected", treeImageModeRetry, 1, []treeImageRecordLaw{tircCounterRec(99, 6, false, zero16)}, errTreeImageInvalid},
		{"retry wrong counter lag gen rejected", treeImageModeRetry, 1, []treeImageRecordLaw{tircCounterRec(5, 99, false, zero16)}, errTreeImageInvalid},
		{"chunk wrong counter lag gen rejected", treeImageModeChunk, 4, []treeImageRecordLaw{tircCounterRec(5, 99, true, one16)}, errTreeImageInvalid},
		{"chunk counter mismatched same-len literals", treeImageModeChunk, 4, []treeImageRecordLaw{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].literal = zero16 })}, errTreeImageInvalid},
		{"chunk node invalid after kind rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircNodeRec(5, 6, 1, true, 99, nil)}, errTreeImageInvalid},
		{"chunk utxo wrong generation prefix rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircUTXORec(99, 6, 1, false, 2, utxoVal)}, errTreeImageInvalid},
		{"chunk utxo wrong lag gen rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircUTXORec(5, 99, 1, false, 2, utxoVal)}, errTreeImageInvalid},
		{"chunk utxo mismatched suffix rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircRecMut(u56, func(r *treeImageRecordLaw) { r.rows[1].key = tircUTXOKey(6, 2) })}, errTreeImageInvalid},
		{"chunk utxo mismatched same-len literals", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircRecMut(u56, func(r *treeImageRecordLaw) { r.rows[1].literal = altUTXO })}, errTreeImageInvalid},
		{"chunk node wrong cur gen rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircNodeRec(99, 6, 1, false, 2, nodeVal)}, errTreeImageInvalid},
		{"chunk node wrong lag gen rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircNodeRec(5, 99, 1, false, 2, nodeVal)}, errTreeImageInvalid},
		{"chunk node mismatched suffix rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircRecMut(n56, func(r *treeImageRecordLaw) { r.rows[1].key = tircNodeKey(6, 2) })}, errTreeImageInvalid},
		{"chunk node mismatched same-len literals", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircRecMut(n56, func(r *treeImageRecordLaw) { r.rows[1].literal = altNode })}, errTreeImageInvalid},
		{"chunk node delete wrong lag gen rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircNodeRec(5, 99, 1, true, 1, nil)}, errTreeImageInvalid},
		{"retry node rejected", treeImageModeRetry, 2, []treeImageRecordLaw{tircCounterRec(5, 6, false, zero16), n56}, errTreeImageInvalid},
		{"chunk node mismatched beforePresent rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircRecMut(n56, func(r *treeImageRecordLaw) { r.rows[1].beforePresent = true })}, errTreeImageInvalid},
		{"chunk node mismatched afterKind rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircRecMut(tircNodeRec(5, 6, 1, true, 2, nodeVal), func(r *treeImageRecordLaw) { r.rows[1].afterKind, r.rows[1].literal = 1, nil })}, errTreeImageInvalid},
		{"chunk utxo mismatched literal lengths rejected", treeImageModeChunk, 4, []treeImageRecordLaw{c56, tircRecMut(u56, func(r *treeImageRecordLaw) { r.rows[1].literal = utxoVal[:10] })}, errTreeImageInvalid},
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
	bigKeyA, bigKeyB := make([]byte, 1<<16), make([]byte, 1<<16)
	binary.BigEndian.PutUint64(bigKeyA[:8], 5)
	binary.BigEndian.PutUint64(bigKeyB[:8], 6)
	bigValA, bigValB := make([]byte, 1<<16), make([]byte, 1<<16)
	dbis := TreeSchemaV1DBIs()
	pair := func(d DBI, k0, k1, v0, v1 []byte, before bool) treeImageRecordLaw {
		return treeImageRecordLaw{kind: 1, rows: [4]treeImageRowLaw{{dbi: d, key: k0, beforePresent: before, afterKind: 2, literal: v0}, {dbi: d, key: k1, beforePresent: before, afterKind: 2, literal: v1}}}
	}
	for _, rec := range []treeImageRecordLaw{
		pair(dbis[0], tircCounterKey(5), tircCounterKey(6), bigValA, bigValB, true),
		pair(dbis[1], bigKeyA, bigKeyB, utxoVal, utxoVal, false),
		pair(dbis[1], tircUTXOKey(5, 7), tircUTXOKey(6, 7), bigValA, bigValB, false),
		pair(dbis[8], bigKeyA, bigKeyB, nodeVal, nodeVal, false),
		pair(dbis[8], tircNodeKey(5, 7), tircNodeKey(6, 7), bigValA, bigValB, false),
	} {
		s := treeImageRetryChunkStreamLaw{mode: treeImageModeChunk, targetCur: 5, targetLag: 6, limit: 2}
		if err := s.admitRecord(rec); !errors.Is(err, errTreeImageInvalid) {
			t.Fatalf("oversized pair = %v, want errTreeImageInvalid", err)
		}
	}
	// Non-Kind-1, non-zero Rows[2..3]/Consulted, mismatched DBI, RefDBI/RefKey, and invalid AfterDelete pairs.
	newDel := func() treeImageRecordLaw { return tircNodeRec(5, 6, 1, true, 1, nil) }
	badDelCode := tircRecMut(newDel(), func(r *treeImageRecordLaw) { r.rows[0].key[44], r.rows[1].key[44] = 2, 2 })
	badDelMask := tircRecMut(newDel(), func(r *treeImageRecordLaw) { r.rows[0].key[45], r.rows[1].key[45] = 1, 1 })
	for _, k := range []uint8{0, 2, 3, 4, 5} {
		s := treeImageRetryChunkStreamLaw{mode: treeImageModeChunk, targetCur: 5, targetLag: 6, limit: 4}
		if err := s.admitRecord(tircRecMut(c56, func(r *treeImageRecordLaw) { r.kind = k })); !errors.Is(err, errTreeImageInvalid) {
			t.Fatalf("kind %d = %v, want errTreeImageInvalid", k, err)
		}
	}
	for i, recs := range [][]treeImageRecordLaw{
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[2].beforePresent = true })},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[3].beforePresent = true })},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.consulted.dbi = dbis[0] })},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.consulted.key = []byte{1} })},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].dbi = dbis[1] })},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[0].refDBI = dbis[0] })},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[0].refKey = []byte{1} })},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].refDBI = dbis[0] })},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].refKey = []byte{1} })},
		{c56, tircRecMut(newDel(), func(r *treeImageRecordLaw) { r.rows[0].literal = []byte{} })},
		{c56, tircRecMut(newDel(), func(r *treeImageRecordLaw) { r.rows[1].literal = []byte{} })},
		{c56, tircNodeRec(5, 6, 1, true, 1, nodeVal)},
		{c56, tircNodeRec(5, 6, 1, true, 99, nodeVal)},
		{c56, badDelCode},
		{c56, badDelMask},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].beforePresent = false })},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[0].afterKind = 1 })},
		{tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].afterKind = 1 })},
		{c56, tircRecMut(u56, func(r *treeImageRecordLaw) { r.rows[1].beforePresent = true })},
		{c56, tircRecMut(u56, func(r *treeImageRecordLaw) { r.rows[0].afterKind = 1 })},
		{c56, tircRecMut(u56, func(r *treeImageRecordLaw) { r.rows[1].afterKind = 1 })},
	} {
		s := treeImageRetryChunkStreamLaw{mode: treeImageModeChunk, targetCur: 5, targetLag: 6, limit: 4}
		var err error
		for _, rec := range recs {
			if err = s.admitRecord(rec); err != nil {
				break
			}
		}
		if !errors.Is(err, errTreeImageInvalid) {
			t.Fatalf("guard case %d = %v, want errTreeImageInvalid", i, err)
		}
	}
}

func TestTreeImageRangeMergeContinuesToLateErrorV1(t *testing.T) {
	k0, k1, k2 := tircUTXOKey(5, 1), tircUTXOKey(5, 2), tircUTXOKey(5, 3)
	sentinel := errors.New("late readback eio")
	okEq := func(DBI, []byte, uint64) (bool, error) { return true, nil }
	nextFrom := func(keys [][]byte) treeImageMergeNextV1 {
		return func(_ uint8, _, seek []byte, _ uint64) ([]byte, bool, error) {
			for _, k := range keys {
				if string(k) >= string(seek) {
					return k, true, nil
				}
			}
			return nil, false, nil
		}
	}
	for _, tc := range []struct {
		name             string
		oldKeys, curKeys [][]byte
		badKey           []byte
	}{
		{"value mismatch before eio", [][]byte{k1, k2}, [][]byte{k1, k2}, k1},
		{"missing key before eio", [][]byte{k1, k2}, [][]byte{k2}, nil},
		{"extra key before eio", [][]byte{k2}, [][]byte{k0, k2}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newImageRangeMergeV1(5, 6, 0)
			ops := treeImageMergeOpsV1{nextFrom(tc.oldKeys), nextFrom(tc.curKeys), func(_ DBI, key []byte, _ uint64) (bool, error) {
				if string(key) == string(k2) {
					return false, sentinel
				}
				return tc.badKey == nil || string(key) != string(tc.badKey), nil
			}, math.MaxUint64}
			if ok, err := m.drainCursorV1(&m.cursors[0][0], nil, ops); ok || !errors.Is(err, sentinel) {
				t.Fatalf("drain = (%v, %v), want (false, %v)", ok, err, sentinel)
			}
		})
	}
	// Trailing missing/extra candidate keys and early mismatch followed by late match without read error.
	for _, tc := range []struct {
		name             string
		oldKeys, curKeys [][]byte
		eq               func(DBI, []byte, uint64) (bool, error)
	}{
		{"trailing missing key", [][]byte{k1, k2}, [][]byte{k1}, okEq},
		{"trailing extra key", [][]byte{k1}, [][]byte{k1, k2}, okEq},
		{"early mismatch late match", [][]byte{k1, k2}, [][]byte{k1, k2}, func(_ DBI, k []byte, _ uint64) (bool, error) { return string(k) != string(k1), nil }},
		{"extra 47B candidate key", nil, [][]byte{append(tircUTXOKey(5, 1), 1, 2, 3)}, okEq},
	} {
		m := newImageRangeMergeV1(5, 6, 0)
		if ok, err := m.drainCursorV1(&m.cursors[0][0], nil, treeImageMergeOpsV1{nextFrom(tc.oldKeys), nextFrom(tc.curKeys), tc.eq, math.MaxUint64}); ok || err != nil {
			t.Fatalf("%s = (%v,%v), want (false,nil)", tc.name, ok, err)
		}
	}
	// Initial and late cursor errors propagate cleanly from advanceRecordV1 and drainCursorV1.
	errNext := func(uint8, []byte, []byte, uint64) ([]byte, bool, error) { return nil, false, sentinel }
	mAdv := newImageRangeMergeV1(5, 6, 0)
	if ok, err := mAdv.advanceRecordV1(1, k2, tircUTXOKey(6, 3), treeImageMergeOpsV1{errNext, nextFrom(nil), okEq, math.MaxUint64}); ok || !errors.Is(err, sentinel) {
		t.Fatalf("advanceRecordV1 initial old error = (%v, %v), want (false, %v)", ok, err, sentinel)
	}
	mInitCur := newImageRangeMergeV1(5, 6, 0)
	if ok, err := mInitCur.drainCursorV1(&mInitCur.cursors[0][0], nil, treeImageMergeOpsV1{nextFrom(nil), errNext, okEq, math.MaxUint64}); ok || !errors.Is(err, sentinel) {
		t.Fatalf("drainCursorV1 initial candidate error = (%v, %v), want (false, %v)", ok, err, sentinel)
	}
	mLate, lateCalls := newImageRangeMergeV1(5, 6, 0), 0
	if ok, err := mLate.drainCursorV1(&mLate.cursors[0][0], nil, treeImageMergeOpsV1{
		func(_ uint8, _, _ []byte, _ uint64) ([]byte, bool, error) {
			lateCalls++
			if lateCalls > 1 {
				return nil, false, sentinel
			}
			return k1, true, nil
		}, nextFrom([][]byte{k1}), okEq, math.MaxUint64,
	}); ok || !errors.Is(err, sentinel) {
		t.Fatalf("drainCursorV1 late step error = (%v, %v), want (false, %v)", ok, err, sentinel)
	}
	// Non-monotonic (k < seek) and wrong-prefix keys return errTreeImageNativeKey immediately without looping.
	for _, tc := range []struct {
		name      string
		key, seek []byte
	}{
		{"non-monotonic key", tircUTXOKey(5, 1), tircUTXOKey(5, 2)},
		{"wrong prefix key", tircUTXOKey(6, 1), tircUTXOKey(5, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mBad, calls := newImageRangeMergeV1(5, 6, 0), 0
			c := &mBad.cursors[0][0]
			c.slen = copy(c.seek[:], tc.seek)
			badNext := func(uint8, []byte, []byte, uint64) ([]byte, bool, error) { calls++; return tc.key, true, nil }
			if ok, err := mBad.drainCursorV1(c, nil, treeImageMergeOpsV1{badNext, nextFrom(nil), okEq, math.MaxUint64}); ok || !errors.Is(err, errTreeImageNativeKey) || calls != 1 {
				t.Fatalf("drain = (%v, %v, calls=%d), want (false, errTreeImageNativeKey, 1)", ok, err, calls)
			}
		})
	}
	// Bounded maxKey advance increments lexically and marks exhausted when suffix bytes are 0xff.
	maxKey47, maxKeyFF := append(tircUTXOKey(5, 1), 1, 2, 3), append(tircUTXOKey(5, 0xff)[:8], make([]byte, 39)...)
	for i := 8; i < len(maxKeyFF); i++ {
		maxKeyFF[i] = 0xff
	}
	for _, extra := range [][]byte{maxKey47, maxKeyFF} {
		mMax := newImageRangeMergeV1(5, 6, 47)
		boundedNext := func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
			if len(seek) > 47 {
				t.Fatalf("seek len %d > 47", len(seek))
			}
			return nextFrom([][]byte{extra})(rank, prefix, seek, limit)
		}
		if ok, err := mMax.drainCursorV1(&mMax.cursors[0][0], nil, treeImageMergeOpsV1{nextFrom(nil), boundedNext, okEq, math.MaxUint64}); ok || err != nil {
			t.Fatalf("maxKey=47 extra = (%v,%v), want (false,nil)", ok, err)
		}
	}
	// advanceRecordV1 propagates mismatch on either side and inspects keys strictly before limitKey.
	kLag1, kLag2 := tircUTXOKey(6, 1), tircUTXOKey(6, 2)
	nextByPrefix := func(keys [][]byte) treeImageMergeNextV1 {
		return func(_ uint8, prefix, seek []byte, _ uint64) ([]byte, bool, error) {
			for _, k := range keys {
				if len(k) >= len(prefix) && string(k[:len(prefix)]) == string(prefix) && string(k) >= string(seek) {
					return k, true, nil
				}
			}
			return nil, false, nil
		}
	}
	for _, bad := range [][]byte{k1, kLag1} {
		mA, nx := newImageRangeMergeV1(5, 6, 0), nextByPrefix([][]byte{k1, kLag1})
		if ok, err := mA.advanceRecordV1(1, k2, kLag2, treeImageMergeOpsV1{nx, nx, func(_ DBI, k []byte, _ uint64) (bool, error) { return string(k) != string(bad), nil }, math.MaxUint64}); ok || err != nil {
			t.Fatalf("advanceRecordV1 bad=%x = (%v,%v), want (false,nil)", bad[:9], ok, err)
		}
	}
	// finishV1 propagates mismatch on early or final cursor without masking.
	nLag1 := tircNodeKey(6, 1)
	for _, bad := range [][]byte{k1, nLag1} {
		mF := newImageRangeMergeV1(5, 6, 0)
		nx := func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
			if rank == 1 {
				return nextByPrefix([][]byte{k1})(rank, prefix, seek, limit)
			}
			return nextByPrefix([][]byte{nLag1})(rank, prefix, seek, limit)
		}
		if ok, err := mF.finishV1(treeImageMergeOpsV1{nx, nx, func(_ DBI, k []byte, _ uint64) (bool, error) { return string(k) != string(bad), nil }, math.MaxUint64}); ok || err != nil {
			t.Fatalf("finishV1 bad=%x = (%v,%v), want (false,nil)", bad[:9], ok, err)
		}
	}
}
