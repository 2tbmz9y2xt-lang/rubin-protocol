//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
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
	muts := append([]Mutation{
		{DBI: TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: AfterLiteral, Literal: raw},
		{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 3), AfterKind: AfterLiteral, Literal: zero16},
		{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 4), AfterKind: AfterLiteral, Literal: zero16},
	}, extra...)
	r := tsRun(t, s, o, TreeOperation, TreeOperationV1{Pair: TreePairV1{Mutations: muts}})
	r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, r.err)
	return s, path, o, raw
}

func thcPub(tag uint8, auth []byte, limit uint64, replay func(*Reader, func(TreeImageRecordV1) error) error) TreeImagePublicationV1 {
	return TreeImagePublicationV1{Tag: tag, Authority: auth, RecordLimit: limit, Replay: replay}
}

func thcRunImage(s *Store, o *OperationReservationOwner, tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw, replays *int) tiOutcome {
	return thcRunImageWithHold(s, o, 0, tag, auth, limit, recs, replays)
}

func thcYieldRecs(recs []treeImageRecordLaw, replays *int) func(*Reader, func(TreeImageRecordV1) error) error {
	return func(_ *Reader, yield func(TreeImageRecordV1) error) error {
		if replays != nil {
			*replays++
		}
		for _, lr := range recs {
			if err := yield(tiLawToCgoRecord(lr)); err != nil {
				return err
			}
		}
		return nil
	}
}

func thcRunImageWithHold(s *Store, o *OperationReservationOwner, hold uint64, tag uint8, auth []byte, limit uint64, recs []treeImageRecordLaw, replays *int) tiOutcome {
	return tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) {
		return thcPub(tag, auth, limit, thcYieldRecs(recs, replays)), nil
	})
}

func thcQuartetMuts(rows [4]treeImageRowLaw) []Mutation {
	out := make([]Mutation, 4)
	for i, r := range rows {
		out[i] = Mutation{DBI: r.dbi, Key: r.key, AfterKind: AfterLiteral, Literal: r.literal}
	}
	return out
}

func thcAssertCommitUnknown(t *testing.T, res tsResult, wantCause bool) *CommitError {
	t.Helper()
	res.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
	ce, ok := any(res.err).(*CommitError)
	if !ok || ce.Truth != CommitTruthUnknown || (ce.ReadbackCause != nil) != wantCause {
		t.Fatalf("got err %T (%v), want CommitError(CommitTruthUnknown, cause=%v)", res.err, res.err, wantCause)
	}
	return ce
}

func thcCommitValid(t *testing.T, s *Store, o *OperationReservationOwner, tag uint8, auth []byte, recs []treeImageRecordLaw) {
	t.Helper()
	tiRequireOpen(t, s)
	out := thcRunImage(s, o, tag, auth, 8, recs, nil)
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
}

func thcCommitValidTag3(t *testing.T, s *Store, o *OperationReservationOwner, auth []byte, salt byte) {
	t.Helper()
	thcCommitValid(t, s, o, 3, auth, thcTag3Records(salt, 4, false))
}

func thcCommitValidTag4(t *testing.T, s *Store, o *OperationReservationOwner, auth []byte, recs []treeImageRecordLaw) {
	t.Helper()
	thcCommitValid(t, s, o, 4, auth, recs)
}

func TestTreeImageHistoryCompleteTag3HappyAndReopen(t *testing.T) {
	intent := &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x55}}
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
				extra = thcQuartetMuts(recs[4].rows)
			}
			s, path, o, _ := thcSeedStore(t, tc.profile, []byte{1}, nil, extra)
			newRaw := thcEncodeAuthority(t, thcReplayAuthority(tc.profile, TreeProgressCompleteV1, []byte{9}, nil))
			thcCommitValidTag4(t, s, o, newRaw, recs)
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
		out := thcRunImage(s, o, 4, newRaw, 8, thcTag4Records(t, dbID, 0x33, true), nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeNotFound, nativeDiagnostic(codeNotFound), nil)
		thcCommitValidTag3(t, s, o, thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{3}, nil)), 0x34)
	})

	t.Run("present absent-only row yields KEYEXIST then retry succeeds", func(t *testing.T) {
		recs := thcTag3Records(0x41, 4, false)
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, thcQuartetMuts(recs[1].rows))
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		out := thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeKeyExist, nativeDiagnostic(codeKeyExist), nil)
		retryRecs := thcTag3Records(0x42, 4, false)
		_, h42 := thcHeaderAndHash(0x42)
		retryRecs[1] = thcQuartetRecord(2, h42, false)
		thcCommitValid(t, s, o, 3, newRaw, retryRecs)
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
		recs3Absent, recs3Present := thcTag3Records(0x55, 4, false), thcTag3Records(0x56, 4, true)
		recs4Absent, recs4Present := thcTag4Records(t, dbID, 0x57, false), thcTag4Records(t, dbID, 0x58, true)
		for _, tc := range []struct {
			name    string
			tag     uint8
			profile StorageProfileV1
			extra   []Mutation
			recs    []treeImageRecordLaw
			code    int
			salt    byte
		}{
			{"Kind 3 present yields KEYEXIST", 3, StorageProfileArchiveV1, []Mutation{{DBI: recs3Absent[2].rows[0].dbi, Key: recs3Absent[2].rows[0].key, AfterKind: AfterLiteral, Literal: recs3Absent[2].rows[0].literal}}, recs3Absent, codeKeyExist, 0x5b},
			{"Kind 3 absent yields NOTFOUND", 3, StorageProfileArchiveV1, nil, recs3Present, codeNotFound, 0x5c},
			{"Tag 4 PRUNED Kind 2 present yields KEYEXIST", 4, StorageProfilePrunedV1, thcQuartetMuts(recs4Absent[4].rows), recs4Absent, codeKeyExist, 0x5d},
			{"Tag 4 PRUNED Kind 2 absent yields NOTFOUND", 4, StorageProfilePrunedV1, nil, recs4Present, codeNotFound, 0x5e},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, o, _ := thcSeedStore(t, tc.profile, []byte{1}, nil, tc.extra)
				kind := TreeProgressPartialV1
				if tc.tag == 4 {
					kind = TreeProgressCompleteV1
				}
				newRaw := thcEncodeAuthority(t, thcReplayAuthority(tc.profile, kind, []byte{2}, nil))
				out := thcRunImage(s, o, tc.tag, newRaw, 8, tc.recs, nil)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, tc.code, nativeDiagnostic(tc.code), nil)
				if tc.tag == 3 {
					thcCommitValidTag3(t, s, o, newRaw, tc.salt)
					return
				}
				retryRecs := thcTag4Records(t, dbID, tc.salt, false)
				_, hs := thcHeaderAndHash(tc.salt)
				retryRecs[4] = thcQuartetRecord(2, hs, false)
				thcCommitValidTag4(t, s, o, newRaw, retryRecs)
			})
		}
	})

	t.Run("owned envelope re-validation rejects mutated SourceIntent then retry succeeds", func(t *testing.T) {
		intent := &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x55}}
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, intent, nil)
		badRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x66}}))
		replays := 0
		out := thcRunImage(s, o, 3, badRaw, 8, thcTag3Records(0x52, 4, false), &replays)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tiInvalidBatch(t, out.r.err)
		if replays != 0 {
			t.Fatalf("replays %d, want 0", replays)
		}
		thcCommitValidTag3(t, s, o, thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent)), 0x53)
	})

	t.Run("mismatched ExactConsensusError precedes fixed hold capacity", func(t *testing.T) {
		oldAuth := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil)
		oldAuth.Authority.ExcludedInvalidBranch = &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("TX_ERR_PARSE")}
		s, _, o, oldRaw := thcSeedStoreWithAuthority(t, oldAuth, nil)
		badNew := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil)
		badNew.Authority.ExcludedInvalidBranch = &InvalidBranchV1{FirstInvalidHeight: 5, FirstInvalidBlockHash: [32]byte{1}, ExactConsensusError: []byte("TX_ERR_SIG_INVALID")}
		goodNew := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil)
		goodNew.Authority.ExcludedInvalidBranch = oldAuth.Authority.ExcludedInvalidBranch
		replays := 0
		out := thcRunImageWithHold(s, o, LaneMaxBytes-uint64(len(oldRaw))-100, 3, thcEncodeAuthority(t, badNew), 8, thcTag3Records(0x5f, 4, false), &replays)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tiInvalidBatch(t, out.r.err)
		if replays != 0 {
			t.Fatalf("replays %d, want 0", replays)
		}
		thcCommitValidTag3(t, s, o, thcEncodeAuthority(t, goodNew), 0x60)
	})

	t.Run("stream record rejections surface yield error at ordinal and keep Store OPEN", func(t *testing.T) {
		badKind := thcTag3Records(0x65, 4, false)
		badKind[1] = treeImageRecordLaw{kind: 5}
		outOfOrder := thcTag3Records(0x66, 4, false)
		outOfOrder[2], outOfOrder[3] = outOfOrder[3], outOfOrder[2]
		tag3Recs, tag4Recs := thcTag3Records(0x67, 4, false), thcTag4Records(t, dbID, 0x68, false)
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
				profile, kind := StorageProfileArchiveV1, TreeProgressPartialV1
				if tc.tag == 4 {
					profile, kind = StorageProfilePrunedV1, TreeProgressCompleteV1
				}
				s, _, o, _ := thcSeedStore(t, profile, []byte{1}, nil, nil)
				newRaw := thcEncodeAuthority(t, thcReplayAuthority(profile, kind, []byte{2}, nil))
				replays, failIdx := 0, -1
				var yieldErr error
				out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					return thcPub(tc.tag, newRaw, tc.limit, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
						replays++
						for i, lr := range tc.recs {
							if err := yield(tiLawToCgoRecord(lr)); err != nil {
								failIdx, yieldErr = i, err
								return err
							}
						}
						return nil
					}), nil
				})
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				if replays != 1 || failIdx != tc.failIdx || any(yieldErr) != any(out.r.err) {
					t.Fatalf("replays=%d failIdx=%d yield=%v public=%v", replays, failIdx, yieldErr, out.r.err)
				}
				if tc.wantCap {
					tircAssertEngineErr(t, out.r.err, EngineCapacity, -30417)
				} else {
					tiInvalidBatch(t, out.r.err)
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
			return thcPub(3, newRaw, 8, func(r *Reader, yield func(TreeImageRecordV1) error) error {
				escaped = yield
				return thcYieldRecs(recs, nil)(r, yield)
			}), nil
		})
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, out.r.err)
		if escaped == nil {
			t.Fatal("yield callback not captured")
		}
		treeNativeError(t, escaped(TreeImageRecordV1{}), operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
	})

	t.Run("authority budget covers 2*len(OLD_0x02) above range window", func(t *testing.T) {
		bigPayload := bytes.Repeat([]byte{0xab}, 70*1024)
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, bigPayload, nil, nil)
		smallRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil))
		thcCommitValidTag3(t, s, o, smallRaw, 0x62)
	})

	t.Run("old authority, fixed hold, record row, and authority budget capacity refusals keep Store OPEN", func(t *testing.T) {
		bigPayload := bytes.Repeat([]byte{0xab}, 70*1024)
		smallPartial := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil))
		smallComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressCompleteV1, []byte{1}, nil))
		tag3Recs, tag4Recs := thcTag3Records(0x63, 4, false), thcTag4Records(t, dbID, 0x6b, false)
		fixed3, _ := imageFixedBytesV1(uint64(len(smallPartial)))
		fixed4, _ := imageFixedBytesV1(uint64(len(smallComplete)))
		for _, tc := range []struct {
			name        string
			tag         uint8
			profile     StorageProfileV1
			oldPayload  []byte
			auth        []byte
			recs        []treeImageRecordLaw
			hold        func(oldLen uint64) uint64
			wantReplays int
		}{
			{"tag 3 old 0x02 grow capacity", 3, StorageProfileArchiveV1, bigPayload, smallPartial, tag3Recs, func(uint64) uint64 { return LaneMaxBytes - 100 }, 0},
			{"tag 3 fixed hold grow capacity", 3, StorageProfileArchiveV1, bigPayload, smallPartial, tag3Recs, func(oldLen uint64) uint64 { return LaneMaxBytes - oldLen - 100 }, 0},
			{"tag 3 authority budget capacity", 3, StorageProfileArchiveV1, bigPayload, smallPartial, tag3Recs, func(uint64) uint64 { return LaneMaxBytes - fixed3 - 135*1024 }, 1},
			{"tag 3 record row literal budget capacity", 3, StorageProfileArchiveV1, []byte{1}, smallPartial, thcTag3Records(0x92, 4096, false), func(uint64) uint64 { return LaneMaxBytes - fixed3 - 1024 }, 1},
			{"tag 4 fixed hold grow capacity", 4, StorageProfilePrunedV1, bigPayload, smallComplete, tag4Recs, func(oldLen uint64) uint64 { return LaneMaxBytes - oldLen - 100 }, 0},
			{"tag 4 authority budget capacity", 4, StorageProfilePrunedV1, bigPayload, smallComplete, tag4Recs, func(uint64) uint64 { return LaneMaxBytes - fixed4 - 135*1024 }, 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, o, old02 := thcSeedStore(t, tc.profile, tc.oldPayload, nil, nil)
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
				profile, auth, recs, retryRecs := StorageProfileArchiveV1, tag3Raw, thcTag3Records(0x64, 4, false), thcTag3Records(0x6e, 4, false)
				if tc.tag == 4 {
					profile, auth, recs, retryRecs = StorageProfilePrunedV1, tag4Raw, thcTag4Records(t, dbID, 0x6f, false), thcTag4Records(t, dbID, 0x70, false)
				}
				s, _, o, _ := thcSeedStore(t, profile, []byte{1}, nil, nil)
				pass := 0
				unwind := func() {
					if tc.useGoexit {
						runtime.Goexit()
					}
					panic(tc.panicMsg)
				}
				out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					return thcPub(tc.tag, auth, 8, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						if pass == tc.unwindPass && tc.afterRecord < 0 {
							unwind()
						}
						for i, lr := range recs {
							if err := yield(tiLawToCgoRecord(lr)); err != nil {
								return err
							}
							if pass == tc.unwindPass && i == tc.afterRecord {
								unwind()
							}
						}
						return nil
					}), nil
				})
				out.wantCharged = true
				if out.returned || (tc.useGoexit && out.recovered != nil) || (!tc.useGoexit && out.recovered != tc.panicMsg) {
					t.Fatalf("returned=%v recovered=%v, want unwind=%v", out.returned, out.recovered, tc.panicMsg)
				}
				tiAccountKept(t, out)
				thcCommitValid(t, s, o, tc.tag, auth, retryRecs)
			})
		}
	})
}

func TestTreeImageHistoryCompleteAllocBounds(t *testing.T) {
	dbID := [32]byte{7}
	basePartial := thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil)
	baseLen := len(thcEncodeAuthority(t, basePartial))
	pad := bytes.Repeat([]byte{0x42}, MaxMetadataBytes-baseLen+1)
	maxPartial := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, pad, nil))
	maxComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressCompleteV1, pad, nil))
	badPartial := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, pad, nil))
	badComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressPartialV1, pad, nil))
	if len(maxPartial) != MaxMetadataBytes || len(maxComplete) != MaxMetadataBytes || len(badPartial) != MaxMetadataBytes || len(badComplete) != MaxMetadataBytes {
		t.Fatalf("max authority lengths = (%d,%d,%d,%d), want %d", len(maxPartial), len(maxComplete), len(badPartial), len(badComplete), MaxMetadataBytes)
	}

	maxEvRaw, err := (TreeEvidenceV1{OriginalDatabaseID: [32]byte{9}, OriginalCurrentID: 11, OriginalLagID: 12, Payload: bytes.Repeat([]byte{0xab}, MaxMetadataBytes-53)}).Encode()
	mustEnvironment(t, err)
	maxEvHash := sha3.Sum256(maxEvRaw)
	_, h22 := thcHeaderAndHash(0x22)
	maxEvRecs := thcTag4Records(t, dbID, 0x22, false)
	maxEvRecs[2].rows[0].literal = thcBindingLit(t, dbID, h22, TreeOriginalCurrentV1, maxEvHash)
	maxEvRecs[2].rows[1].literal = thcBindingLit(t, dbID, h22, TreeOriginalLagV1, maxEvHash)
	maxEvRecs[3].rows[0].key, maxEvRecs[3].rows[0].literal = append([]byte{0x12}, maxEvHash[:]...), maxEvRaw
	smallComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfilePrunedV1, TreeProgressCompleteV1, []byte{2}, nil))
	fixedSmall, _ := imageFixedBytesV1(uint64(len(smallComplete)))

	for _, bc := range []struct {
		name     string
		tag      uint8
		profile  StorageProfileV1
		auth     []byte
		recs     []treeImageRecordLaw
		holdFrom func(oldLen uint64) uint64
		wantCap  bool
	}{
		{"tag 3 max envelope refusal", 3, StorageProfileArchiveV1, badPartial, nil, func(uint64) uint64 { return 0 }, false},
		{"tag 3 max fixed hold refusal", 3, StorageProfileArchiveV1, maxPartial, nil, func(oldLen uint64) uint64 { return LaneMaxBytes - oldLen - 100 }, true},
		{"tag 4 max envelope refusal", 4, StorageProfilePrunedV1, badComplete, nil, func(uint64) uint64 { return 0 }, false},
		{"tag 4 max fixed hold refusal", 4, StorageProfilePrunedV1, maxComplete, nil, func(oldLen uint64) uint64 { return LaneMaxBytes - oldLen - 100 }, true},
		{"tag 4 1 MiB evidence tight hold refusal", 4, StorageProfilePrunedV1, smallComplete, maxEvRecs, func(uint64) uint64 { return LaneMaxBytes - fixedSmall - 1024 }, true},
	} {
		t.Run(bc.name, func(t *testing.T) {
			s, _, o, old02 := thcSeedStore(t, bc.profile, []byte{1}, nil, nil)
			hold := bc.holdFrom(uint64(len(old02)))
			var opErr, lastErr error
			called := 0
			res := testing.Benchmark(func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if err := o.WithOperation(LaneOperation, func(a *OperationAccount) error {
						run := func() error {
							called++
							_, _, _, lastErr = s.UpdateImageV1(a, func(*Reader) (TreeImagePublicationV1, error) {
								return thcPub(bc.tag, bc.auth, 8, thcYieldRecs(bc.recs, nil)), nil
							})
							return nil
						}
						if hold == 0 {
							return run()
						}
						return a.WithReservation(hold, run)
					}); err != nil {
						opErr = err
						return
					}
				}
			})
			if opErr != nil || called == 0 || res.N == 0 || res.AllocedBytesPerOp() >= 65536 {
				t.Fatalf("bench %s = (opErr=%v, called=%d, N=%d, B/op=%d)", bc.name, opErr, called, res.N, res.AllocedBytesPerOp())
			}
			if bc.wantCap {
				tircAssertEngineErr(t, lastErr, EngineCapacity, -30417)
			} else {
				tiInvalidBatch(t, lastErr)
			}
		})
	}
}
