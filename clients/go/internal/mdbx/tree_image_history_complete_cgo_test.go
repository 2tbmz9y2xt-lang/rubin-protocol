//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"runtime"
	"testing"
)

func thcSeedStore(t *testing.T, profile StorageProfileV1, payload []byte, intent *TreeSourceIntentV1, extra []Mutation) (*Store, string, *OperationReservationOwner, []byte) {
	t.Helper()
	return thcSeedStoreWithAuthority(t, thcReplayAuthority(profile, TreeProgressPartialV1, payload, intent), extra)
}

func thcSeedStoreWithAuthority(t *testing.T, auth TreeAuthorityV1, extra []Mutation) (*Store, string, *OperationReservationOwner, []byte) {
	t.Helper()
	s, path, _ := treeNativeStore(t)
	o := reservationOwner(t, 805_306_368)
	raw := thcEncodeAuthority(t, auth)
	zero16 := make([]byte, 16)
	muts := []Mutation{
		{DBI: TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: AfterLiteral, Literal: raw},
		{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 3), AfterKind: AfterLiteral, Literal: zero16},
		{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 4), AfterKind: AfterLiteral, Literal: zero16},
	}
	muts = append(muts, extra...)
	r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: muts}})
	r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, r.err)
	return s, path, o, raw
}

func thcRunImage(s *Store, o *OperationReservationOwner, tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw, replays *int) tiOutcome {
	return thcRunImageWithHold(s, o, 0, tag, auth, limit, recs, replays)
}

func thcRunImageWithHold(s *Store, o *OperationReservationOwner, hold uint64, tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw, replays *int) tiOutcome {
	return tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) {
		return TreeImagePublicationV1{
			Tag:         tag,
			Authority:   auth,
			RecordLimit: limit,
			Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				if replays != nil {
					*replays++
				}
				for _, lr := range recs {
					if err := yield(tiLawToCgoRecord(lr)); err != nil {
						return err
					}
				}
				return nil
			},
		}, nil
	})
}

func thcCommitValidTag3(t *testing.T, s *Store, o *OperationReservationOwner, auth []byte, salt byte) {
	t.Helper()
	tiRequireOpen(t, s)
	out := thcRunImage(s, o, 3, auth, 8, thcTag3Records(salt, 4, false), nil)
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
}

func thcCommitValidTag4(t *testing.T, s *Store, o *OperationReservationOwner, auth []byte, recs []treeImageRecordLaw) {
	t.Helper()
	tiRequireOpen(t, s)
	out := thcRunImage(s, o, 4, auth, 8, recs, nil)
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
}

func TestTreeImageHistoryCompleteTag3HappyAndReopen(t *testing.T) {
	intent := &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x55}}
	// Seed an unrelated header key to verify point-only admission without range walks.
	unrelatedHdr, unrelatedHash := thcHeaderAndHash(0xee)
	s, path, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, intent, []Mutation{
		{DBI: TreeSchemaV1DBIs()[3], Key: unrelatedHash[:], AfterKind: AfterLiteral, Literal: unrelatedHdr},
	})
	newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent))
	recs := thcTag3Records(0x11, 8, false)
	replays := 0
	out := thcRunImage(s, o, 3, newRaw, 8, recs, &replays)
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
	if replays == 0 {
		t.Fatal("expected Replay calls on Tag 3 commit")
	}
	reopened := tsReopen(t, s, path)
	tsRead(t, reopened, TreeSchemaV1DBIs()[0], []byte{2}, newRaw)
	for i := range 4 {
		tsRead(t, reopened, recs[1].rows[i].dbi, recs[1].rows[i].key, recs[1].rows[i].literal)
	}
	tsRead(t, reopened, TreeSchemaV1DBIs()[3], recs[2].rows[0].key, recs[2].rows[0].literal)
	tsRead(t, reopened, TreeSchemaV1DBIs()[4], recs[3].rows[0].key, recs[3].rows[0].literal)
	tsRead(t, reopened, TreeSchemaV1DBIs()[3], unrelatedHash[:], unrelatedHdr)
}

func TestTreeImageHistoryCompleteTag4ArchiveAndPruned(t *testing.T) {
	dbID := [32]byte{7}
	for _, tc := range []struct {
		name           string
		profile        StorageProfileV1
		seedQuartet    bool
		quartetPresent bool
	}{
		{"archive no-rewrite quartet", StorageProfileArchiveV1, true, true},
		{"pruned absent quartet", StorageProfilePrunedV1, false, false},
		{"pruned present identical quartet", StorageProfilePrunedV1, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recs := thcTag4Records(t, dbID, 0x22, tc.quartetPresent)
			var extra []Mutation
			if tc.seedQuartet {
				for i := range 4 {
					r := recs[4].rows[i]
					extra = append(extra, Mutation{DBI: r.dbi, Key: r.key, AfterKind: AfterLiteral, Literal: r.literal})
				}
			}
			s, path, o, _ := thcSeedStore(t, tc.profile, []byte{1}, nil, extra)
			newRaw := thcEncodeAuthority(t, thcReplayAuthority(tc.profile, TreeProgressCompleteV1, []byte{9}, nil))
			out := thcRunImage(s, o, 4, newRaw, 8, recs, nil)
			out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
			mustEnvironment(t, out.r.err)
			reopened := tsReopen(t, s, path)
			tsRead(t, reopened, TreeSchemaV1DBIs()[0], []byte{2}, newRaw)
			for i := range 2 {
				tsRead(t, reopened, recs[1].rows[i].dbi, recs[1].rows[i].key, recs[1].rows[i].literal)
				tsRead(t, reopened, recs[2].rows[i].dbi, recs[2].rows[i].key, recs[2].rows[i].literal)
			}
			tsRead(t, reopened, recs[3].rows[0].dbi, recs[3].rows[0].key, recs[3].rows[0].literal)
			for i := range 4 {
				tsRead(t, reopened, recs[4].rows[i].dbi, recs[4].rows[i].key, recs[4].rows[i].literal)
			}
			tsRead(t, reopened, recs[5].rows[0].dbi, recs[5].rows[0].key, recs[5].rows[0].literal)
		})
	}
}

func TestTreeImageHistoryCompleteLargeSharedBody(t *testing.T) {
	// 68MB shared block body fits window n <= LaneMaxBytes while 2n overflows LaneMaxBytes.
	hdr, hash := thcHeaderAndHash(0x77)
	largeBody := thcBodyForHeader(hdr, int(Initial148MaxBlockBytes)-len(hdr)-1)
	s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, []Mutation{
		{DBI: TreeSchemaV1DBIs()[3], Key: hash[:], AfterKind: AfterLiteral, Literal: hdr},
		{DBI: TreeSchemaV1DBIs()[4], Key: hash[:], AfterKind: AfterLiteral, Literal: largeBody},
	})
	newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
	recs := []treeImageRecordLaw{
		{kind: 4, consulted: treeImageConsultedLaw{dbi: TreeSchemaV1DBIs()[0], key: []byte{0}}},
		thcQuartetRecord(1, hash, false),
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: TreeSchemaV1DBIs()[3], key: hash[:], beforePresent: true, afterKind: treeImageAfterLiteral, literal: hdr}}},
		{kind: 3, rows: [4]treeImageRowLaw{{dbi: TreeSchemaV1DBIs()[4], key: hash[:], beforePresent: true, afterKind: treeImageAfterLiteral, literal: largeBody}}},
	}
	// Hold enough bytes so c + n <= LaneMaxBytes fits, while c + 2n > LaneMaxBytes would fail.
	hold := LaneMaxBytes - uint64(len(largeBody)) - 1<<20
	out := thcRunImageWithHold(s, o, hold, 3, newRaw, 8, recs, nil)
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
}

func TestTreeImageHistoryCompleteRefusalsAndRetry(t *testing.T) {
	dbID := [32]byte{7}
	t.Run("missing no-rewrite row yields NOTFOUND then retry succeeds", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
		recs := thcTag4Records(t, dbID, 0x33, true)
		out := thcRunImage(s, o, 4, newRaw, 8, recs, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeNotFound, nativeDiagnostic(codeNotFound), nil)
		retryRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{3}, nil))
		thcCommitValidTag3(t, s, o, retryRaw, 0x34)
	})

	t.Run("present absent-only row yields KEYEXIST then retry succeeds", func(t *testing.T) {
		recs := thcTag3Records(0x41, 4, false)
		var extra []Mutation
		for i := range 4 {
			r := recs[1].rows[i]
			extra = append(extra, Mutation{DBI: r.dbi, Key: r.key, AfterKind: AfterLiteral, Literal: r.literal})
		}
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, extra)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		out := thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeKeyExist, nativeDiagnostic(codeKeyExist), nil)
		retryRecs := thcTag3Records(0x42, 4, false)
		_, h42 := thcHeaderAndHash(0x42)
		retryRecs[1] = thcQuartetRecord(2, h42, false)
		tiRequireOpen(t, s)
		retryOut := thcRunImage(s, o, 3, newRaw, 8, retryRecs, nil)
		retryOut.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, retryOut.r.err)
	})

	t.Run("mismatched shared row yields KEYEXIST then retry succeeds", func(t *testing.T) {
		recs := thcTag3Records(0x51, 4, true)
		badBody := bytes.Clone(recs[3].rows[0].literal)
		badBody[len(badBody)-1] ^= 0xff
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, []Mutation{
			{DBI: recs[2].rows[0].dbi, Key: recs[2].rows[0].key, AfterKind: AfterLiteral, Literal: recs[2].rows[0].literal},
			{DBI: recs[3].rows[0].dbi, Key: recs[3].rows[0].key, AfterKind: AfterLiteral, Literal: badBody},
		})
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		out := thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeKeyExist, nativeDiagnostic(codeKeyExist), nil)
		thcCommitValidTag3(t, s, o, newRaw, 0x5a)
	})

	t.Run("strict BeforePresent checks on Kind 3 and Tag 4 PRUNED Kind 2", func(t *testing.T) {
		// Kind 3 (false, Literal) when present -> KEYEXIST.
		recs3 := thcTag3Records(0x55, 4, false)
		s1, _, o1, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, []Mutation{
			{DBI: recs3[2].rows[0].dbi, Key: recs3[2].rows[0].key, AfterKind: AfterLiteral, Literal: recs3[2].rows[0].literal},
		})
		newRaw3 := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		out := thcRunImage(s1, o1, 3, newRaw3, 8, recs3, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeKeyExist, nativeDiagnostic(codeKeyExist), nil)
		thcCommitValidTag3(t, s1, o1, newRaw3, 0x5b)

		// Kind 3 (true, Literal) when absent -> NOTFOUND.
		s2, _, o2, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		out = thcRunImage(s2, o2, 3, newRaw3, 8, thcTag3Records(0x56, 4, true), nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeNotFound, nativeDiagnostic(codeNotFound), nil)
		thcCommitValidTag3(t, s2, o2, newRaw3, 0x5c)

		// Tag 4 PRUNED Kind 2 (false, Literal) when present -> KEYEXIST.
		recs4 := thcTag4Records(t, dbID, 0x57, false)
		var qMuts []Mutation
		for i := range 4 {
			r := recs4[4].rows[i]
			qMuts = append(qMuts, Mutation{DBI: r.dbi, Key: r.key, AfterKind: AfterLiteral, Literal: r.literal})
		}
		s3, _, o3, _ := thcSeedStore(t, StorageProfilePrunedV1, []byte{1}, nil, qMuts)
		newRaw4 := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressCompleteV1, []byte{2}, nil))
		out = thcRunImage(s3, o3, 4, newRaw4, 8, recs4, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeKeyExist, nativeDiagnostic(codeKeyExist), nil)
		retryRecs4 := thcTag4Records(t, dbID, 0x5d, false)
		_, h5d := thcHeaderAndHash(0x5d)
		retryRecs4[4] = thcQuartetRecord(2, h5d, false)
		thcCommitValidTag4(t, s3, o3, newRaw4, retryRecs4)

		// Tag 4 PRUNED Kind 2 (true, Literal) when absent -> NOTFOUND.
		s4, _, o4, _ := thcSeedStore(t, StorageProfilePrunedV1, []byte{1}, nil, nil)
		out = thcRunImage(s4, o4, 4, newRaw4, 8, thcTag4Records(t, dbID, 0x58, true), nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeNotFound, nativeDiagnostic(codeNotFound), nil)
		thcCommitValidTag4(t, s4, o4, newRaw4, thcTag4Records(t, dbID, 0x5e, false))
	})

	t.Run("owned envelope re-validation rejects mutated SourceIntent then retry succeeds", func(t *testing.T) {
		intent := &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x55}}
		badIntent := &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x66}}
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, intent, nil)
		badRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, badIntent))
		replays := 0
		out := thcRunImage(s, o, 3, badRaw, 8, thcTag3Records(0x52, 4, false), &replays)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tiInvalidBatch(t, out.r.err)
		if replays != 0 {
			t.Fatalf("replays %d, want 0", replays)
		}
		goodRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent))
		thcCommitValidTag3(t, s, o, goodRaw, 0x53)
	})

	t.Run("mismatched ExactConsensusError precedes fixed hold capacity", func(t *testing.T) {
		oldAuth := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil)
		oldAuth.Authority.ExcludedInvalidBranch = &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("TX_ERR_PARSE")}
		s, _, o, oldRaw := thcSeedStoreWithAuthority(t, oldAuth, nil)
		badNew := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil)
		badNew.Authority.ExcludedInvalidBranch = &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("TX_ERR_SIG_INVALID")}
		badNewRaw := thcEncodeAuthority(t, badNew)
		goodNew := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil)
		goodNew.Authority.ExcludedInvalidBranch = oldAuth.Authority.ExcludedInvalidBranch
		goodNewRaw := thcEncodeAuthority(t, goodNew)

		// Leave enough room for oldRaw so imageOldAuthorityRawV1 succeeds while fixedBytes growth would fail.
		hold := LaneMaxBytes - uint64(len(oldRaw)) - 100
		replays := 0
		out := thcRunImageWithHold(s, o, hold, 3, badNewRaw, 8, thcTag3Records(0x5f, 4, false), &replays)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tiInvalidBatch(t, out.r.err)
		if replays != 0 {
			t.Fatalf("replays %d, want 0", replays)
		}
		thcCommitValidTag3(t, s, o, goodNewRaw, 0x60)
	})

	t.Run("stream record rejections surface yield error at ordinal and keep Store OPEN", func(t *testing.T) {
		badKind := thcTag3Records(0x65, 4, false)
		badKind[1] = treeImageRecordLaw{kind: 5}
		outOfOrder := thcTag3Records(0x66, 4, false)
		outOfOrder[2], outOfOrder[3] = outOfOrder[3], outOfOrder[2]
		tag3Recs := thcTag3Records(0x67, 4, false)
		tag4Recs := thcTag4Records(t, dbID, 0x68, false)

		for _, tc := range []struct {
			name    string
			tag     uint8
			limit   uint64
			recs    []treeImageRecordLaw
			failIdx int
			wantCap bool
		}{
			{"tag 3 unknown record kind at ordinal 1", 3, 8, badKind, 1, false},
			{"tag 3 out of order record at ordinal 3", 3, 8, outOfOrder, 3, false},
			{"tag 3 record limit exceeded at ordinal 2", 3, 2, tag3Recs, 2, true},
			{"tag 4 record limit exceeded at ordinal 3", 4, 3, tag4Recs, 3, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				profile := StorageProfileArchiveV1
				kind := TreeProgressPartialV1
				if tc.tag == 4 {
					profile = StorageProfilePrunedV1
					kind = TreeProgressCompleteV1
				}
				s, _, o, _ := thcSeedStore(t, profile, []byte{1}, nil, nil)
				newRaw := thcEncodeAuthority(t, thcReplayAuthority(profile, kind, []byte{2}, nil))
				replays, failIdx := 0, -1
				var yieldErr error
				out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					return TreeImagePublicationV1{
						Tag: tc.tag, Authority: newRaw, RecordLimit: tc.limit,
						Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
							replays++
							for i, lr := range tc.recs {
								if err := yield(tiLawToCgoRecord(lr)); err != nil {
									failIdx, yieldErr = i, err
									return err
								}
							}
							return nil
						},
					}, nil
				})
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				if replays != 1 || failIdx != tc.failIdx {
					t.Fatalf("replays=%d failIdx=%d, want (1, %d)", replays, failIdx, tc.failIdx)
				}
				if tc.wantCap {
					tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
					tircAssertEngineErr(t, yieldErr, EngineCapacity, -30417)
				} else {
					tiInvalidBatch(t, out.r.err)
					tiInvalidBatch(t, yieldErr)
				}
				if any(yieldErr) != any(out.r.err) {
					t.Fatalf("yield error %v differs from public UpdateImageV1 error %v", yieldErr, out.r.err)
				}
				if tc.tag == 3 {
					thcCommitValidTag3(t, s, o, newRaw, 0x69)
				} else {
					thcCommitValidTag4(t, s, o, newRaw, thcTag4Records(t, dbID, 0x6a, false))
				}
			})
		}
	})
}

func TestTreeImageHistoryCompleteSinkExpiryAndBudget(t *testing.T) {
	dbID := [32]byte{7}

	t.Run("yield after Replay exit returns inactive error", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0x61, 4, false)
		var escaped func(TreeImageRecordV1) error
		out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{
				Tag: 3, Authority: newRaw, RecordLimit: 8,
				Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					escaped = yield
					for _, lr := range recs {
						if err := yield(tiLawToCgoRecord(lr)); err != nil {
							return err
						}
					}
					return nil
				},
			}, nil
		})
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, out.r.err)
		if escaped == nil {
			t.Fatal("yield callback not captured")
		}
		treeNativeError(t, escaped(TreeImageRecordV1{}), operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
	})

	t.Run("authority budget covers 2*len(OLD_0x02) when larger than len(NEW_0x02)", func(t *testing.T) {
		bigPayload := bytes.Repeat([]byte{0xab}, 4096)
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, bigPayload, nil, nil)
		smallRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil))
		out := thcRunImage(s, o, 3, smallRaw, 8, thcTag3Records(0x62, 4, false), nil)
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, out.r.err)
	})

	t.Run("old authority, fixed hold, and authority budget capacity refusals keep Store OPEN", func(t *testing.T) {
		bigPayload := bytes.Repeat([]byte{0xab}, 70*1024)
		smallPartial := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil))
		smallComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressCompleteV1, []byte{1}, nil))
		tag3Recs := thcTag3Records(0x63, 4, false)
		tag4Recs := thcTag4Records(t, dbID, 0x6b, false)
		fixed3, _ := imageFixedBytesV1(uint64(len(smallPartial)))
		fixed4, _ := imageFixedBytesV1(uint64(len(smallComplete)))

		for _, tc := range []struct {
			name        string
			tag         uint8
			profile     StorageProfileV1
			auth        []byte
			recs        []treeImageRecordLaw
			hold        func(oldLen uint64) uint64
			wantReplays int
		}{
			{"tag 3 old 0x02 grow capacity", 3, StorageProfileArchiveV1, smallPartial, tag3Recs, func(uint64) uint64 { return LaneMaxBytes - 100 }, 0},
			{"tag 3 fixed hold grow capacity", 3, StorageProfileArchiveV1, smallPartial, tag3Recs, func(oldLen uint64) uint64 { return LaneMaxBytes - oldLen - 100 }, 0},
			{"tag 3 authority budget capacity", 3, StorageProfileArchiveV1, smallPartial, tag3Recs, func(uint64) uint64 { return LaneMaxBytes - fixed3 - 135*1024 }, 1},
			{"tag 4 fixed hold grow capacity", 4, StorageProfilePrunedV1, smallComplete, tag4Recs, func(oldLen uint64) uint64 { return LaneMaxBytes - oldLen - 100 }, 0},
			{"tag 4 authority budget capacity", 4, StorageProfilePrunedV1, smallComplete, tag4Recs, func(uint64) uint64 { return LaneMaxBytes - fixed4 - 135*1024 }, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, o, old02 := thcSeedStore(t, tc.profile, bigPayload, nil, nil)
				replays := 0
				out := thcRunImageWithHold(s, o, tc.hold(uint64(len(old02))), tc.tag, tc.auth, 8, tc.recs, &replays)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
				if replays != tc.wantReplays {
					t.Fatalf("replays=%d, want %d", replays, tc.wantReplays)
				}
				if tc.tag == 3 {
					thcCommitValidTag3(t, s, o, tc.auth, 0x6c)
				} else {
					thcCommitValidTag4(t, s, o, tc.auth, thcTag4Records(t, dbID, 0x6d, false))
				}
			})
		}
		t.Run("tag 3 record row literal budget capacity", func(t *testing.T) {
			s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
			smallAuth := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
			fixedSmall, _ := imageFixedBytesV1(uint64(len(smallAuth)))
			largeBodyRecs := thcTag3Records(0x92, 4096, false)
			replays := 0
			out := thcRunImageWithHold(s, o, LaneMaxBytes-fixedSmall-1024, 3, smallAuth, 8, largeBodyRecs, &replays)
			out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
			tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
			if replays != 1 {
				t.Fatalf("replays=%d, want 1", replays)
			}
			thcCommitValidTag3(t, s, o, smallAuth, 0x93)
		})
	})

	t.Run("Replay panic and Goexit in preflight and write unwind cleanly", func(t *testing.T) {
		if hcRecordRowCount(99) != 0 {
			t.Fatal("expected 0 rows for unknown kind")
		}
		tag3Raw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		tag4Raw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressCompleteV1, []byte{2}, nil))

		for _, tc := range []struct {
			name        string
			tag         uint8
			unwindPass  int
			afterRecord int
			useGoexit   bool
			panicMsg    string
		}{
			{"tag 3 preflight panic", 3, 1, -1, false, "preflight boom"},
			{"tag 3 write pre-put panic", 3, 3, -1, false, "write boom"},
			{"tag 3 preflight Goexit", 3, 1, -1, true, ""},
			{"tag 3 write pre-put Goexit", 3, 3, 0, true, ""},
			{"tag 3 write post-put Goexit", 3, 3, 1, true, ""},
			{"tag 4 write post-put Goexit", 4, 3, 1, true, ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				profile := StorageProfileArchiveV1
				auth := tag3Raw
				recs := thcTag3Records(0x64, 4, false)
				retryRecs := thcTag3Records(0x6e, 4, false)
				if tc.tag == 4 {
					profile = StorageProfilePrunedV1
					auth = tag4Raw
					recs = thcTag4Records(t, dbID, 0x6f, false)
					retryRecs = thcTag4Records(t, dbID, 0x70, false)
				}
				s, _, o, _ := thcSeedStore(t, profile, []byte{1}, nil, nil)
				pass := 0
				out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					return TreeImagePublicationV1{Tag: tc.tag, Authority: auth, RecordLimit: 8, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						if pass == tc.unwindPass && tc.afterRecord < 0 {
							if tc.useGoexit {
								runtime.Goexit()
							}
							panic(tc.panicMsg)
						}
						for i, lr := range recs {
							if err := yield(tiLawToCgoRecord(lr)); err != nil {
								return err
							}
							if pass == tc.unwindPass && i == tc.afterRecord {
								if tc.useGoexit {
									runtime.Goexit()
								}
								panic(tc.panicMsg)
							}
						}
						return nil
					}}, nil
				})
				out.wantCharged = true
				if out.returned {
					t.Fatal("unwinding Replay unexpectedly returned")
				}
				if tc.useGoexit {
					if out.recovered != nil {
						t.Fatalf("got recovered %v, want nil on Goexit", out.recovered)
					}
				} else if out.recovered != tc.panicMsg {
					t.Fatalf("got recovered %v, want %s", out.recovered, tc.panicMsg)
				}
				tiAccountKept(t, out)
				if tc.tag == 3 {
					thcCommitValidTag3(t, s, o, auth, 0x71)
				} else {
					thcCommitValidTag4(t, s, o, auth, retryRecs)
				}
			})
		}
	})
}
