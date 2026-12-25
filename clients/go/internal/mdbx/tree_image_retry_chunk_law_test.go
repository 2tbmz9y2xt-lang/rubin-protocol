package mdbx

import (
	"bytes"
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

func tircChunkOld() TreeAuthorityV1 { return tircRetryNext(tircRetryOld(5)) }

func tircCounterKey(gen uint64) []byte {
	var k [9]byte
	k[0] = 0x10
	binary.BigEndian.PutUint64(k[1:], gen)
	return k[:]
}

func tircUTXOKey(gen uint64, tag byte) []byte { return tircSequenceKeyV1(44, gen, uint32(tag)<<24) }

func tircNodeKey(gen uint64, tag byte) []byte { return tircSequenceKeyV1(46, gen, uint32(tag)<<24) }

func tircSequenceKeyV1(n int, gen uint64, seq uint32) []byte {
	key := make([]byte, n)
	binary.BigEndian.PutUint64(key[:8], gen)
	binary.BigEndian.PutUint32(key[8:12], seq)
	return key
}

func tircValidUTXOVal() []byte {
	return []byte{0x00, 0x40, 0x7a, 0x10, 0xf3, 0x5a, 0x00, 0x00, 0x00, 0x00, 0x21, 0x01, 0x84, 0x48, 0xb9, 0x1b, 0x88, 0xd1, 0xa6, 0xfb, 0xb6, 0x5e, 0x87, 0x2b, 0x72, 0xc3, 0x81, 0xb2, 0xa9, 0xf3, 0xce, 0x28, 0x6a, 0x23, 0x2f, 0x56, 0x30, 0x96, 0x67, 0xf6, 0x39, 0xdd, 0x72, 0x79, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
}

func tircValidNodeVal() []byte { return []byte{0x5a, 31: 0} }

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
	oldRetryEx := tircMut(oldRetry, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchA })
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
		{"retry target pair above old next", 1, oldRetry, tircMut(nextRetry, treeNextTargetPair), false},
		{"retry target pair below old next", 1, oldRetry, tircRetryNext(tircRetryOld(3)), false},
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
		{"chunk target pair above old pair", 2, oldChunk, tircMut(nextChunk, treeNextTargetPair), false},
		{"chunk target pair below old pair", 2, tircMut(oldChunk, treeNextTargetPair), nextChunk, false},
		{"chunk changed exclusion", 2, tircMut(oldChunk, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchA }), tircMut(nextChunk, func(a *TreeAuthorityV1) { a.Authority.ExcludedInvalidBranch = branchB }), false},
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
	carrier := oldRetry.SourceIntent.Payload
	for name, edit := range map[string]func(*TreeAuthorityV1){ // the encoder refuses a change of one ID
		"target CURRENT": func(a *TreeAuthorityV1) {
			r := *a.Authority.Replay
			r.TargetGenerationID = 3
			a.Authority.Replay = &r
		},
		"target LAG": func(a *TreeAuthorityV1) { a.TargetLagGenerationID = 4 },
		"next":       func(a *TreeAuthorityV1) { a.Authority.NextGenerationID = 8 },
	} {
		if treeImageAdmitRetryEnvelopeV1(oldRetry, carrier, tircMut(nextRetry, edit), carrier) {
			t.Fatalf("retry with another %s ID admitted", name)
		}
		if treeImageAdmitChunkEnvelopeV1(oldChunk, carrier, tircMut(nextChunk, edit), carrier) {
			t.Fatalf("chunk with another %s ID admitted", name)
		}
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

func tircWithKind(r treeImageRecordLaw, kind uint8) treeImageRecordLaw { r.kind = kind; return r }

func TestTreeImageRetryChunkStreamLaw(t *testing.T) {
	zero16, one16 := make([]byte, 16), []byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1}
	utxoVal, nodeVal := tircValidUTXOVal(), tircValidNodeVal()
	altUTXO, altNode := append([]byte(nil), utxoVal...), append([]byte(nil), nodeVal...)
	altUTXO[0] ^= 1
	altNode[0] ^= 1
	c56 := tircCounterRec(5, 6, true, one16)
	u56 := tircUTXORec(5, 6, 1, false, 2, utxoVal)
	n56 := tircNodeRec(5, 6, 1, false, 2, nodeVal)
	t.Run("chunk descending rank", func(t *testing.T) {
		s := treeImageRetryChunkStreamLaw{mode: treeImageModeChunk, targetCur: 5, targetLag: 6, limit: 3}
		for i, rec := range []treeImageRecordLaw{c56, n56} {
			if err := s.admitRecord(rec); err != nil {
				t.Fatalf("admit record %d: %v", i+1, err)
			}
		}
		if err := s.admitRecord(u56); !errors.Is(err, errTreeImageInvalid) {
			t.Fatalf("admit rank 1 after rank 8 = %v, want errTreeImageInvalid", err)
		}
	})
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
	bigKeyA, bigKeyB := make([]byte, 1<<16), make([]byte, 1<<16)
	binary.BigEndian.PutUint64(bigKeyA[:8], 5)
	binary.BigEndian.PutUint64(bigKeyB[:8], 6)
	bigValA, bigValB := make([]byte, 1<<16), make([]byte, 1<<16)
	dbis := TreeSchemaV1DBIs()
	pair := func(d DBI, k0, k1, v0, v1 []byte, before bool) treeImageRecordLaw {
		return treeImageRecordLaw{kind: 1, rows: [4]treeImageRowLaw{{dbi: d, key: k0, beforePresent: before, afterKind: 2, literal: v0}, {dbi: d, key: k1, beforePresent: before, afterKind: 2, literal: v1}}}
	}
	newDel := func() treeImageRecordLaw { return tircNodeRec(5, 6, 1, true, 1, nil) }
	badDelCode := tircRecMut(newDel(), func(r *treeImageRecordLaw) { r.rows[0].key[44], r.rows[1].key[44] = 2, 2 })
	badDelMask := tircRecMut(newDel(), func(r *treeImageRecordLaw) { r.rows[0].key[45], r.rows[1].key[45] = 1, 1 })
	for _, tc := range []struct {
		name        string
		withCounter bool
		record      treeImageRecordLaw
	}{
		{"oversized counter literal", false, pair(dbis[0], tircCounterKey(5), tircCounterKey(6), bigValA, bigValB, true)},
		{"oversized UTXO key", false, pair(dbis[1], bigKeyA, bigKeyB, utxoVal, utxoVal, false)},
		{"oversized UTXO literal", false, pair(dbis[1], tircUTXOKey(5, 7), tircUTXOKey(6, 7), bigValA, bigValB, false)},
		{"oversized node key", false, pair(dbis[8], bigKeyA, bigKeyB, nodeVal, nodeVal, false)},
		{"oversized node literal", false, pair(dbis[8], tircNodeKey(5, 7), tircNodeKey(6, 7), bigValA, bigValB, false)},
		{"kind 0", false, tircWithKind(c56, 0)},
		{"kind 2", false, tircWithKind(c56, 2)},
		{"kind 3", false, tircWithKind(c56, 3)},
		{"kind 4", false, tircWithKind(c56, 4)},
		{"kind 5", false, tircWithKind(c56, 5)},
		{"used row 2", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[2].beforePresent = true })},
		{"used row 3", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[3].beforePresent = true })},
		{"consulted rank", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.consulted.dbi = dbis[0] })},
		{"consulted key", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.consulted.key = []byte{1} })},
		{"mismatched rank", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].dbi = dbis[1] })},
		{"CURRENT ref rank", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[0].refDBI = dbis[0] })},
		{"CURRENT ref key", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[0].refKey = []byte{1} })},
		{"LAG ref rank", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].refDBI = dbis[0] })},
		{"LAG ref key", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].refKey = []byte{1} })},
		{"CURRENT empty delete literal", true, tircRecMut(newDel(), func(r *treeImageRecordLaw) { r.rows[0].literal = []byte{} })},
		{"LAG empty delete literal", true, tircRecMut(newDel(), func(r *treeImageRecordLaw) { r.rows[1].literal = []byte{} })},
		{"nonempty delete literals", true, tircNodeRec(5, 6, 1, true, 1, nodeVal)},
		{"unknown node after kind with literals", true, tircNodeRec(5, 6, 1, true, 99, nodeVal)},
		{"delete key code", true, badDelCode},
		{"delete key mask", true, badDelMask},
		{"LAG counter absent", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].beforePresent = false })},
		{"CURRENT counter delete", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[0].afterKind = 1 })},
		{"LAG counter delete", false, tircRecMut(c56, func(r *treeImageRecordLaw) { r.rows[1].afterKind = 1 })},
		{"LAG UTXO present", true, tircRecMut(u56, func(r *treeImageRecordLaw) { r.rows[1].beforePresent = true })},
		{"CURRENT UTXO delete", true, tircRecMut(u56, func(r *treeImageRecordLaw) { r.rows[0].afterKind = 1 })},
		{"LAG UTXO delete", true, tircRecMut(u56, func(r *treeImageRecordLaw) { r.rows[1].afterKind = 1 })},
	} {
		s := treeImageRetryChunkStreamLaw{mode: treeImageModeChunk, targetCur: 5, targetLag: 6, limit: 4}
		if tc.withCounter {
			if err := s.admitRecord(c56); err != nil {
				t.Fatalf("%s: valid counter refused: %v", tc.name, err)
			}
		}
		if err := s.admitRecord(tc.record); !errors.Is(err, errTreeImageInvalid) {
			t.Fatalf("%s admitted with %v, want errTreeImageInvalid", tc.name, err)
		}
	}
}

func tircMergeKeysV1(keys [][]byte) treeImageMergeNextV1 {
	return func(_ uint8, prefix, seek []byte, _ uint64) ([]byte, bool, error) {
		for _, k := range keys {
			if bytes.HasPrefix(k, prefix) && bytes.Compare(k, seek) >= 0 {
				return k, true, nil
			}
		}
		return nil, false, nil
	}
}

func TestTreeImageRangeMergeContinuesToLateErrorV1(t *testing.T) {
	k0, k1, k2 := tircUTXOKey(5, 1), tircUTXOKey(5, 2), tircUTXOKey(5, 3)
	sentinel := errors.New("late readback eio")
	okEq := func(DBI, []byte, uint64) (bool, error) { return true, nil }
	maxKey47 := append(tircUTXOKey(5, 1), 1, 2, 3)
	maxKeyFF := append(tircUTXOKey(5, 0xff)[:8], bytes.Repeat([]byte{0xff}, 39)...)
	for _, tc := range []struct {
		name             string
		oldKeys, curKeys [][]byte
		badKey           []byte
		wantErr          error
		maxKey           uint64
	}{
		{"value mismatch before eio", [][]byte{k1, k2}, [][]byte{k1, k2}, k1, sentinel, 0},
		{"missing key before eio", [][]byte{k1, k2}, [][]byte{k2}, nil, sentinel, 0},
		{"extra key before eio", [][]byte{k2}, [][]byte{k0, k2}, nil, sentinel, 0},
		{"trailing missing key", [][]byte{k1, k2}, [][]byte{k1}, nil, nil, 0},
		{"trailing extra key", [][]byte{k1}, [][]byte{k1, k2}, nil, nil, 0},
		{"early mismatch late match", [][]byte{k1, k2}, [][]byte{k1, k2}, k1, nil, 0},
		{"extra 47B candidate key", nil, [][]byte{append(tircUTXOKey(5, 1), 1, 2, 3)}, nil, nil, 0},
		{"largest key size with successor", nil, [][]byte{maxKey47}, nil, nil, 47},
		{"largest key size at prefix end", nil, [][]byte{maxKeyFF}, nil, nil, 47},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newImageRangeMergeV1(5, 6, tc.maxKey)
			next := tircMergeKeysV1(tc.curKeys)
			candidateNext := func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
				if tc.maxKey != 0 && uint64(len(seek)) > tc.maxKey {
					t.Fatalf("seek len %d > %d", len(seek), tc.maxKey)
				}
				return next(rank, prefix, seek, limit)
			}
			ops := treeImageMergeOpsV1{tircMergeKeysV1(tc.oldKeys), candidateNext, func(_ DBI, key []byte, _ uint64) (bool, error) {
				if tc.wantErr != nil && bytes.Equal(key, k2) {
					return false, tc.wantErr
				}
				return !bytes.Equal(key, tc.badKey), nil
			}, math.MaxUint64}
			if ok, err := m.drainCursorV1(&m.cursors[0][0], nil, ops); ok || !errors.Is(err, tc.wantErr) {
				t.Fatalf("drain = (%v, %v), want (false, %v)", ok, err, tc.wantErr)
			}
		})
	}
	nextFrom := tircMergeKeysV1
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
	kLag1, kLag2 := tircUTXOKey(6, 1), tircUTXOKey(6, 2)
	for _, bad := range [][]byte{k1, kLag1} {
		mA, nx := newImageRangeMergeV1(5, 6, 0), nextFrom([][]byte{k1, kLag1})
		if ok, err := mA.advanceRecordV1(1, k2, kLag2, treeImageMergeOpsV1{nx, nx, func(_ DBI, k []byte, _ uint64) (bool, error) { return string(k) != string(bad), nil }, math.MaxUint64}); ok || err != nil {
			t.Fatalf("advanceRecordV1 bad=%x = (%v,%v), want (false,nil)", bad[:9], ok, err)
		}
	}
	nLag1 := tircNodeKey(6, 1)
	for _, bad := range [][]byte{k1, nLag1} {
		mF := newImageRangeMergeV1(5, 6, 0)
		nx := func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
			if rank == 1 {
				return nextFrom([][]byte{k1})(rank, prefix, seek, limit)
			}
			return nextFrom([][]byte{nLag1})(rank, prefix, seek, limit)
		}
		if ok, err := mF.finishV1(treeImageMergeOpsV1{nx, nx, func(_ DBI, k []byte, _ uint64) (bool, error) { return string(k) != string(bad), nil }, math.MaxUint64}); ok || err != nil {
			t.Fatalf("finishV1 bad=%x = (%v,%v), want (false,nil)", bad[:9], ok, err)
		}
	}
}
