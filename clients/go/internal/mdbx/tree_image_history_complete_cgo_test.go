//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"testing"
)

func thcSeedStore(t *testing.T, profile StorageProfileV1, payload []byte, intent *TreeSourceIntentV1, extra []Mutation) (*Store, string, *OperationReservationOwner, []byte) {
	t.Helper()
	s, path, _ := treeNativeStore(t)
	o := reservationOwner(t, 805_306_368)
	auth := thcReplayAuthority(profile, TreeProgressPartialV1, payload, intent)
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
	return tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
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
			tsRead(t, reopened, TreeSchemaV1DBIs()[0], recs[2].rows[0].key, recs[2].rows[0].literal)
			tsRead(t, reopened, TreeSchemaV1DBIs()[0], recs[3].rows[0].key, recs[3].rows[0].literal)
		})
	}
}

func TestTreeImageHistoryCompleteD2320LargeSharedBody(t *testing.T) {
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
	out := tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) {
		return TreeImagePublicationV1{
			Tag: 3, Authority: newRaw, RecordLimit: 8,
			Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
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
}

func TestTreeImageHistoryCompleteD2305AndRetry(t *testing.T) {
	dbID := [32]byte{7}
	t.Run("missing no-rewrite row yields NOTFOUND then retry succeeds", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
		recs := thcTag4Records(t, dbID, 0x33, true)
		out := thcRunImage(s, o, 4, newRaw, 8, recs, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		if out.r.err == nil {
			t.Fatal("expected NOTFOUND error")
		}
		tiRequireOpen(t, s)
		// Retry on the same Store with a valid Tag 3 publication.
		retryRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{3}, nil))
		retryOut := thcRunImage(s, o, 3, retryRaw, 8, thcTag3Records(0x34, 4, false), nil)
		retryOut.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, retryOut.r.err)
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
		if out.r.err == nil {
			t.Fatal("expected KEYEXIST error")
		}
		tiRequireOpen(t, s)
		retryRecs := thcTag3Records(0x42, 4, false)
		_, h42 := thcHeaderAndHash(0x42)
		retryRecs[1] = thcQuartetRecord(2, h42, false)
		retryOut := thcRunImage(s, o, 3, newRaw, 8, retryRecs, nil)
		retryOut.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, retryOut.r.err)
	})

	t.Run("mismatched shared row yields EngineStateMismatch", func(t *testing.T) {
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
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
		tiRequireOpen(t, s)
	})

	t.Run("D2305 strict BeforePresent synthesis on Kind 3 and Tag 4 PRUNED Kind 2", func(t *testing.T) {
		// Kind 3 (false, Literal) when present -> KEYEXIST.
		recs3 := thcTag3Records(0x55, 4, false)
		s1, _, o1, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, []Mutation{
			{DBI: recs3[2].rows[0].dbi, Key: recs3[2].rows[0].key, AfterKind: AfterLiteral, Literal: recs3[2].rows[0].literal},
		})
		newRaw3 := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		out := thcRunImage(s1, o1, 3, newRaw3, 8, recs3, nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeKeyExist, nativeDiagnostic(codeKeyExist), nil)
		tiRequireOpen(t, s1)

		// Kind 3 (true, Literal) when absent -> NOTFOUND.
		s2, _, o2, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		out = thcRunImage(s2, o2, 3, newRaw3, 8, thcTag3Records(0x56, 4, true), nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeNotFound, nativeDiagnostic(codeNotFound), nil)
		tiRequireOpen(t, s2)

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
		tiRequireOpen(t, s3)

		// Tag 4 PRUNED Kind 2 (true, Literal) when absent -> NOTFOUND.
		s4, _, o4, _ := thcSeedStore(t, StorageProfilePrunedV1, []byte{1}, nil, nil)
		out = thcRunImage(s4, o4, 4, newRaw4, 8, thcTag4Records(t, dbID, 0x58, true), nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeNotFound, nativeDiagnostic(codeNotFound), nil)
		tiRequireOpen(t, s4)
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
		tiRequireOpen(t, s)
		goodRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent))
		retryOut := thcRunImage(s, o, 3, goodRaw, 8, thcTag3Records(0x53, 4, false), &replays)
		retryOut.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, retryOut.r.err)
	})
}

func TestTreeImageHistoryCompleteSinkExpiryAndK02Budget(t *testing.T) {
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

	t.Run("K02 budget covers 2*len(OLD_0x02) when larger than len(NEW_0x02)", func(t *testing.T) {
		bigPayload := bytes.Repeat([]byte{0xab}, 4096)
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, bigPayload, nil, nil)
		smallRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil))
		out := thcRunImage(s, o, 3, smallRaw, 8, thcTag3Records(0x62, 4, false), nil)
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, out.r.err)
	})

	t.Run("fixed hold and K02 capacity refusals keep Store OPEN", func(t *testing.T) {
		bigPayload := bytes.Repeat([]byte{0xab}, 70*1024)
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, bigPayload, nil, nil)
		smallRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{1}, nil))
		recs := thcTag3Records(0x63, 4, false)
		// Fixed hold growth fails when hold leaves less than fixedBytes.
		out1 := tiCall(s, o, LaneOperation, LaneMaxBytes-100, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 3, Authority: smallRaw, RecordLimit: 8, Replay: func(*Reader, func(TreeImageRecordV1) error) error { return nil }}, nil
		})
		out1.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		if out1.r.err == nil {
			t.Fatal("expected fixed hold capacity error")
		}
		tiRequireOpen(t, s)
		// K02 budget fails when hold leaves room for fixedBytes + records but not 2*len(OLD_0x02).
		fixed, _ := imageFixedBytesV1(uint64(len(smallRaw)))
		out2 := tiCall(s, o, LaneOperation, LaneMaxBytes-fixed-135*1024, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 3, Authority: smallRaw, RecordLimit: 8, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				for _, lr := range recs {
					if err := yield(tiLawToCgoRecord(lr)); err != nil {
						return err
					}
				}
				return nil
			}}, nil
		})
		out2.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		if out2.r.err == nil {
			t.Fatal("expected K02 capacity error")
		}
		tiRequireOpen(t, s)
	})

	t.Run("Replay panic in P1 and P3 unwinds cleanly", func(t *testing.T) {
		if hcRecordRowCount(99) != 0 {
			t.Fatal("expected 0 rows for unknown kind")
		}
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		outP1 := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 3, Authority: newRaw, RecordLimit: 8, Replay: func(*Reader, func(TreeImageRecordV1) error) error {
				panic("p1 boom")
			}}, nil
		})
		if outP1.recovered != "p1 boom" {
			t.Fatalf("got recovered %v, want p1 boom", outP1.recovered)
		}
		tiRequireOpen(t, s)
		recs := thcTag3Records(0x64, 4, false)
		pass := 0
		outP3 := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{Tag: 3, Authority: newRaw, RecordLimit: 8, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				pass++
				if pass == 3 {
					panic("p3 boom")
				}
				for _, lr := range recs {
					if err := yield(tiLawToCgoRecord(lr)); err != nil {
						return err
					}
				}
				return nil
			}}, nil
		})
		if outP3.recovered != "p3 boom" {
			t.Fatalf("got recovered %v, want p3 boom", outP3.recovered)
		}
	})
}
