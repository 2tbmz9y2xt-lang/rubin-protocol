//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"testing"
)

func TestTreeImageHistoryCompleteFixtureWriteStages(t *testing.T) {
	t.Run("write pass failure before first put reports UpdateStagePrewrite", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0x81, 4, false)
		pass := 0
		boom := errors.New("write pre-first-put")
		out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{
				Tag: 3, Authority: newRaw, RecordLimit: 8,
				Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					if pass == 3 {
						// Fail on the initial consulted record before a write executes.
						if err := yield(tiLawToCgoRecord(recs[0])); err != nil {
							return err
						}
						return boom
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
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		if !errors.Is(out.r.err, boom) {
			t.Fatalf("got err %v, want %v", out.r.err, boom)
		}
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})

	t.Run("write pass failure after first put reports UpdateStageWriteStartedDefinitelyPrecommit", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0x82, 4, false)
		pass := 0
		boom := errors.New("write post-first-put")
		out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{
				Tag: 3, Authority: newRaw, RecordLimit: 8,
				Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					for i, lr := range recs {
						if err := yield(tiLawToCgoRecord(lr)); err != nil {
							return err
						}
						if pass == 3 && i == 1 {
							return boom
						}
					}
					return nil
				},
			}, nil
		})
		out.r.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
		if !errors.Is(out.r.err, boom) {
			t.Fatalf("got err %v, want %v", out.r.err, boom)
		}
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})

	t.Run("write pass failure after no-rewrite row and before first put reports UpdateStagePrewrite", func(t *testing.T) {
		dbID := [32]byte{7}
		recs := thcTag4Records(t, dbID, 0x84, true)
		var extra []Mutation
		for i := range 4 {
			r := recs[4].rows[i]
			extra = append(extra, Mutation{DBI: r.dbi, Key: r.key, AfterKind: AfterLiteral, Literal: r.literal})
		}
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, extra)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
		pass := 0
		boom := errors.New("write after no-rewrite")
		out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{
				Tag: 4, Authority: newRaw, RecordLimit: 8,
				Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					for i, lr := range recs {
						if err := yield(tiLawToCgoRecord(lr)); err != nil {
							return err
						}
						if pass == 3 && i == 1 {
							return boom
						}
					}
					return nil
				},
			}, nil
		})
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		if !errors.Is(out.r.err, boom) {
			t.Fatalf("got err %v, want %v", out.r.err, boom)
		}
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})
}

func TestTreeImageHistoryCompleteFixtureCrossingReadback(t *testing.T) {
	t.Run("no-rewrite mismatch folds into both OLD and NEW predicates", func(t *testing.T) {
		ops := treeImageReadOpsV1{
			newEqual: func(DBI, []byte, []byte) (bool, error) { return false, nil },
		}
		row := Mutation{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 3), BeforePresent: true, AfterKind: AfterLiteral, Literal: make([]byte, 16)}
		oldOK, newOK, err := evalHCRowP5V1(row, ops, true, true)
		if err != nil || oldOK || newOK || selectImageTruthV1(oldOK, newOK) != CommitTruthUnknown {
			t.Fatalf("got (%v,%v,%v), want (false,false,nil) -> CommitTruthUnknown", oldOK, newOK, err)
		}
	})

	t.Run("public Tag 4 crossing readback with corrupted no-rewrite 0x10 returns CommitTruthUnknown", func(t *testing.T) {
		dbID := [32]byte{7}
		recs := thcTag4Records(t, dbID, 0x85, true)
		var extra []Mutation
		for i := range 4 {
			r := recs[4].rows[i]
			extra = append(extra, Mutation{DBI: r.dbi, Key: r.key, AfterKind: AfterLiteral, Literal: r.literal})
		}
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, extra)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
		var out tiOutcome
		_, err := fixtureLargeFault(s, 6, 0, thcMetaKey(0x10, 3), func() {
			out = thcRunImage(s, o, 4, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
	})

	t.Run("Tag 4 ARCHIVE crossing readback with corrupted no-rewrite rank 2 row returns CommitTruthUnknown", func(t *testing.T) {
		dbID := [32]byte{7}
		recs := thcTag4Records(t, dbID, 0x8c, true)
		var extra []Mutation
		for i := range 4 {
			r := recs[4].rows[i]
			extra = append(extra, Mutation{DBI: r.dbi, Key: r.key, AfterKind: AfterLiteral, Literal: r.literal})
		}
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, extra)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
		changed104 := bytes.Clone(recs[4].rows[0].literal)
		changed104[103] ^= 0xff
		var out tiOutcome
		var largeEv fixtureLargeEvidence
		var largeErr, driftErr error
		_, tipErr := fixtureTipCursor(s, 1, 999, 0, 0, func() {
			driftErr = fixtureTipDrift(recs[4].rows[0].key, changed104, true)
			if driftErr != nil {
				return
			}
			largeEv, largeErr = fixtureLargeFault(s, 7, 0, []byte{0}, func() {
				out = thcRunImage(s, o, 4, newRaw, 8, recs, nil)
			})
		})
		mustEnvironment(t, errors.Join(tipErr, driftErr, largeErr))
		if largeEv.drift != 1 || largeEv.commits != 1 {
			t.Fatalf("unexpected crossing evidence: %+v", largeEv)
		}
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
	})

	t.Run("crossing readback with surviving rank 2 owner and missing rank 7 entry returns CommitTruthUnknown", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0x89, 4, false)
		r2Key, r2Val := thcRank2Key(3, 77), thcRank2Val([32]byte{0x77}, [32]byte{5})
		var out tiOutcome
		var largeErr, driftErr error
		_, tipErr := fixtureTipCursor(s, 1, 999, 0, 0, func() {
			driftErr = fixtureTipDrift(r2Key, r2Val, true)
			if driftErr != nil {
				return
			}
			_, largeErr = fixtureLargeFault(s, 6, 0, []byte{2}, func() {
				out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
			})
		})
		mustEnvironment(t, errors.Join(tipErr, driftErr, largeErr))
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
		ce, ok := any(out.r.err).(*CommitError)
		if !ok || ce.Truth != CommitTruthUnknown || ce.ReadbackCause != nil {
			t.Fatalf("got err %T (%v), want CommitError with CommitTruthUnknown and nil ReadbackCause", out.r.err, out.r.err)
		}
	})

	t.Run("crossing readback continues past reverse-owner mismatch to report later IO error in ReadbackCause", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0x8b, 4, false)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 29, 7, recs[1].rows[2].key, func() {
			out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
		ce, ok := any(out.r.err).(*CommitError)
		if !ok || ce.Truth != CommitTruthUnknown || ce.ReadbackCause == nil {
			t.Fatalf("got err %T (%v), want CommitError with CommitTruthUnknown and non-nil ReadbackCause", out.r.err, out.r.err)
		}
		treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
	})

	t.Run("orphan rank 7 key on targetCur rejected in prewrite verify and consumes Store", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		orphanKey := thcRank7Key(3, [32]byte{0x99})
		treeNativeSeed(t, s, 7, orphanKey, thcHeightVal(77))
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0x86, 4, false)
		var out tiOutcome
		obs, obsErr := FixturePairReadObservation(s, nil, func() {
			out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, obsErr)
		if obs.Writes != 0 {
			t.Fatalf("prewrite refusal performed %d writes, want 0", obs.Writes)
		}
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})

	t.Run("orphan rank 2 key on targetCur rejected in prewrite verify and consumes Store", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		orphanKey := thcRank2Key(3, 78)
		treeNativeSeed(t, s, 2, orphanKey, thcRank2Val([32]byte{0xab}, [32]byte{5}))
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0x8e, 4, false)
		var out tiOutcome
		obs, obsErr := FixturePairReadObservation(s, nil, func() {
			out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, obsErr)
		if obs.Writes != 0 {
			t.Fatalf("prewrite refusal performed %d writes, want 0", obs.Writes)
		}
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})

	t.Run("non-canonical rank 2 owner width rejected in prewrite verify and consumes Store", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			size int
		}{
			{"32-byte matching hash", 32},
			{"103-byte truncated owner", 103},
			{"105-byte oversized owner", 105},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
				ownerHash := [32]byte{0xaa}
				r7Key := thcRank7Key(3, ownerHash)
				r2Key := thcRank2Key(3, 77)
				r2Val := make([]byte, tc.size)
				copy(r2Val, ownerHash[:])
				treeNativeSeed(t, s, 7, r7Key, thcHeightVal(77))
				mustEnvironment(t, FixtureSeedRawRow(s, 2, r2Key, r2Val))
				newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
				recs := thcTag3Records(0x8a, 4, false)
				var out tiOutcome
				obs, obsErr := FixturePairReadObservation(s, nil, func() {
					out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
				})
				mustEnvironment(t, obsErr)
				if obs.Writes != 0 {
					t.Fatalf("prewrite refusal performed %d writes, want 0", obs.Writes)
				}
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
				tsConsumed(t, s, o, CommitTruthOld, out.r.err)
			})
		}
	})

	t.Run("concurrent Authority mutation between initial inspection and owned clone rejected cleanly", func(t *testing.T) {
		altComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
		altValidPayload := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{3}, nil))
		retryRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{4}, nil))

		for _, tc := range []struct {
			name string
			alt  []byte
		}{
			{"decode_error", nil},
			{"envelope_error", altComplete},
			{"valid_same_length_payload", altValidPayload},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
				raw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
				if tc.alt != nil && (len(tc.alt) != len(raw) || bytes.Equal(tc.alt, raw)) {
					t.Fatalf("replacement length %d, want %d and distinct", len(tc.alt), len(raw))
				}
				recs := thcTag3Records(0x87, 4, false)
				mutated := false
				replays := 0
				var out tiOutcome
				obs, obsErr := FixturePairReadObservation(s, func(site uint32) {
					if site == 1 && !mutated {
						mutated = true
						if tc.alt == nil {
							raw[0] = 0xff
						} else {
							copy(raw, tc.alt)
						}
					}
				}, func() {
					out = thcRunImage(s, o, 3, raw, 8, recs, &replays)
				})
				mustEnvironment(t, obsErr)
				if !mutated || obs.Writes != 0 || replays != 0 {
					t.Fatalf("mutated=%v writes=%d replays=%d, want (true,0,0)", mutated, obs.Writes, replays)
				}
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				tiInvalidBatch(t, out.r.err)
				thcCommitValidTag3(t, s, o, retryRaw, 0x88)
			})
		}
	})

	t.Run("68MB shared body crossing readback window commits truth new", func(t *testing.T) {
		hdr, hash := thcHeaderAndHash(0x78)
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
		var out tiOutcome
		_, err := FixtureSelectedDamage(s, o, SelectedDamageCommitNew, 0, []byte{2}, func() {
			out = thcRunImageWithHold(s, o, hold, 3, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		ce, ok := any(out.r.err).(*CommitError)
		if !ok || ce.Truth != CommitTruthNew || ce.ReadbackCause != nil {
			t.Fatalf("got err %T (%v), want CommitError with CommitTruthNew and nil ReadbackCause", out.r.err, out.r.err)
		}
	})

	t.Run("unrelated keys keep read counts bounded and survive reopen", func(t *testing.T) {
		evRaw, evID := thcEvidenceLit(t)
		runWithUnrelated := func(count int) (PairReadObservation, *Store, string, []Mutation) {
			extra := make([]Mutation, 0, 2+2*count)
			zero16 := make([]byte, 16)
			extra = append(extra, Mutation{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 99), AfterKind: AfterLiteral, Literal: zero16})
			extra = append(extra, Mutation{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x11, 99), AfterKind: AfterLiteral, Literal: thcBindingLit(t, [32]byte{7}, [32]byte{0xdd}, TreeOriginalCurrentV1, evID)})
			_ = evRaw
			for i := range count {
				hdr := make([]byte, 148)
				hdr[0] = 1
				hdr[140] = 0xa0
				hdr[141] = byte(i)
				h := sha3.Sum256(hdr)
				body := thcBodyForHeader(hdr, 8)
				extra = append(extra,
					Mutation{DBI: TreeSchemaV1DBIs()[3], Key: h[:], AfterKind: AfterLiteral, Literal: hdr},
					Mutation{DBI: TreeSchemaV1DBIs()[4], Key: h[:], AfterKind: AfterLiteral, Literal: body},
				)
			}
			slices.SortFunc(extra, func(a, b Mutation) int {
				if a.DBI.Rank != b.DBI.Rank {
					return int(a.DBI.Rank) - int(b.DBI.Rank)
				}
				return bytes.Compare(a.Key, b.Key)
			})
			s, path, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, extra)
			newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
			recs := thcTag3Records(0x91, 4, false)
			var out tiOutcome
			obs, obsErr := FixturePairReadObservation(s, nil, func() {
				out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
			})
			mustEnvironment(t, obsErr)
			out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
			mustEnvironment(t, out.r.err)
			return obs, s, path, extra
		}
		obs1, s1, path1, extra1 := runWithUnrelated(1)
		obs25, _, _, _ := runWithUnrelated(25)
		if obs1.Gets == 0 || obs1.Comparisons == 0 {
			t.Fatalf("expected positive read and comparison counts, got %+v", obs1)
		}
		if obs1.Gets != obs25.Gets || obs1.Comparisons != obs25.Comparisons {
			t.Fatalf("read counts grew with unrelated rows: 1-row=%+v 25-row=%+v", obs1, obs25)
		}
		reopened := tsReopen(t, s1, path1)
		for _, m := range extra1 {
			tsRead(t, reopened, m.DBI, m.Key, m.Literal)
		}
	})

	for _, tc := range []struct {
		name     string
		scenario SelectedDamageScenario
		want     CommitTruth
	}{
		{"ambiguous commit with OLD state returns CommitTruthOld", SelectedDamageCommitOld, CommitTruthOld},
		{"ambiguous commit with NEW state returns CommitTruthNew", SelectedDamageCommitNew, CommitTruthNew},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
			newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
			recs := thcTag3Records(0x83, 4, false)
			var out tiOutcome
			_, err := FixtureSelectedDamage(s, o, tc.scenario, 0, []byte{2}, func() {
				out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
			})
			mustEnvironment(t, err)
			out.r.tuple(t, tc.want, UpdateStageCommitMayHaveCrossed, -1)
			if out.r.err == nil {
				t.Fatal(fmt.Sprintf("expected CommitError on %s", tc.name))
			}
		})
	}
}

func TestTreeImageHistoryCompleteFixtureFaultBranches(t *testing.T) {
	dbID := [32]byte{7}

	t.Run("corrupt 67-byte old 0x02 fails dispatch decode with EngineIntegrity", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		mustEnvironment(t, FixtureSeedRawRow(s, 0, []byte{2}, make([]byte, 67)))
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		out := thcRunImage(s, o, 3, newRaw, 8, thcTag3Records(0xa1, 4, false), nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeIntegrity(t, out.r.err, operationUpdate, errSchema)
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})

	t.Run("preflight Kind 4 consulted read EIO consumes Store", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0xa2, 4, false)
		var out tiOutcome
		_, err := FixtureSelectedDamage(s, o, SelectedDamageGetEIO, 0, []byte{0}, func() {
			out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})

	t.Run("preflight record row read EIO consumes Store", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0xa3, 4, false)
		var out tiOutcome
		_, err := FixtureSelectedDamage(s, o, SelectedDamageGetEIO, 2, recs[1].rows[0].key, func() {
			out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})

	t.Run("final verify record row write-txn EIO consumes Store", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0xa4, 4, false)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 34, 2, recs[1].rows[0].key, func() {
			out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})

	t.Run("crossing readback no-rewrite row EIO returns CommitTruthUnknown with ReadbackCause", func(t *testing.T) {
		recs := thcTag4Records(t, dbID, 0xa5, true)
		var extra []Mutation
		for i := range 4 {
			r := recs[4].rows[i]
			extra = append(extra, Mutation{DBI: r.dbi, Key: r.key, AfterKind: AfterLiteral, Literal: r.literal})
		}
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, extra)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
		var out tiOutcome
		_, err := fixtureLargeFault(s, 8, 2, recs[4].rows[0].key, func() {
			out = thcRunImage(s, o, 4, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
		ce, ok := any(out.r.err).(*CommitError)
		if !ok || ce.Truth != CommitTruthUnknown || ce.ReadbackCause == nil {
			t.Fatalf("got err %T (%v), want CommitError with CommitTruthUnknown and ReadbackCause", out.r.err, out.r.err)
		}
		treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
		tsConsumed(t, s, o, CommitTruthUnknown, out.r.err)
	})

	t.Run("crossing readback Replay error returns CommitTruthUnknown with ReadbackCause", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0xa6, 4, false)
		boom := errors.New("crossing readback replay failure")
		pass := 0
		var out tiOutcome
		_, err := FixtureSelectedDamage(s, o, SelectedDamageCommitNew, 0, []byte{2}, func() {
			out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
				return TreeImagePublicationV1{
					Tag: 3, Authority: newRaw, RecordLimit: 8,
					Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						if pass == 5 {
							return boom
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
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
		ce, ok := any(out.r.err).(*CommitError)
		if !ok || ce.Truth != CommitTruthUnknown || !errors.Is(ce.ReadbackCause, boom) {
			t.Fatalf("got err %T (%v), want CommitError with ReadbackCause %v", out.r.err, out.r.err, boom)
		}
		tsConsumed(t, s, o, CommitTruthUnknown, out.r.err)
	})

	t.Run("crossing readback Replay Goexit records abort and closes Store", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0xa7, 4, false)
		pass := 0
		var out tiOutcome
		_, err := FixtureSelectedDamage(s, o, SelectedDamageCommitNew, 0, []byte{2}, func() {
			out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
				return TreeImagePublicationV1{
					Tag: 3, Authority: newRaw, RecordLimit: 8,
					Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						if pass == 5 {
							runtime.Goexit()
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
		})
		mustEnvironment(t, err)
		if out.returned || out.recovered != nil {
			t.Fatalf("unexpected unwind outcome returned=%v recovered=%v", out.returned, out.recovered)
		}
		ce, ok := any(s.terminal).(*CommitError)
		if !ok || ce.Truth != CommitTruthUnknown {
			t.Fatalf("terminal = %T (%v), want CommitError with CommitTruthUnknown", s.terminal, s.terminal)
		}
		tsConsumed(t, s, o, CommitTruthUnknown, s.terminal)
	})

	t.Run("crossing readback meta 0x02 OLD read EIO returns CommitTruthUnknown with ReadbackCause", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0xa8, 4, false)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 8, 0, []byte{2}, func() {
			out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
		ce, ok := any(out.r.err).(*CommitError)
		if !ok || ce.Truth != CommitTruthUnknown || ce.ReadbackCause == nil {
			t.Fatalf("got err %T (%v), want CommitError with CommitTruthUnknown and ReadbackCause", out.r.err, out.r.err)
		}
		treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
		tsConsumed(t, s, o, CommitTruthUnknown, out.r.err)
	})

	t.Run("crossing readback meta 0x02 NEW read error returns CommitTruthUnknown with ReadbackCause", func(t *testing.T) {
		s, _, _, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0xa9, 4, false)
		pub := TreeImagePublicationV1{
			Tag: 3, Authority: newRaw, RecordLimit: 8,
			Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				for _, lr := range recs {
					if err := yield(tiLawToCgoRecord(lr)); err != nil {
						return err
					}
				}
				return nil
			},
		}
		sentinel := errors.New("meta 0x02 newEqual readback failure")
		st := treeImageStateV1{
			store:          s,
			hc:             true,
			targetCur:      3,
			targetLag:      4,
			profile:        StorageProfileArchiveV1,
			publication:    &pub,
			authorityBytes: newRaw,
			limit:          131208,
		}
		result := tsResult{index: -1}
		var secErr error
		_, err := fixtureLargeFault(s, 12, 0, []byte{2}, func() {
			s.operations.Lock()
			defer s.operations.Unlock()
			var budget treeBudgetV1
			secErr = fixtureTreeSectionV1(s, budget.ledgerV1(), func(section *treeSectionV1) error {
				section.pairReadLimit, st.section = 131208, section
				entry := &treePublicEntryV1{store: s, old: section.old}
				if st.runHCPassV1(entry, 1) {
					section.commitImageV1(&st.commitBox, func(ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
						baseNew := ops.newEqual
						ops.newEqual = func(dbi DBI, key, literal []byte) (bool, error) {
							if dbi.Rank == 0 && bytes.Equal(key, []byte{2}) {
								return false, sentinel
							}
							return baseNew(dbi, key, literal)
						}
						return st.runHCTruthPassV1(entry, ops)
					})
					st.outcome = st.commitBox.outcome
				}
				return nil
			})
			result.truth, result.stage, result.err = s.applyUpdateOutcome(st.outcome, nil, nil, false)
		})
		mustEnvironment(t, errors.Join(err, secErr))
		result.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
		ce, ok := any(result.err).(*CommitError)
		if !ok || ce.Truth != CommitTruthUnknown || !errors.Is(ce.ReadbackCause, sentinel) {
			t.Fatalf("got err %T (%v), want CommitError with ReadbackCause %v", result.err, result.err, sentinel)
		}
	})

	t.Run("out-of-order cursor key below seek fails reverse-owner scan with LocalInvariant", func(t *testing.T) {
		s, _, _, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x11}), thcHeightVal(1))
		var checkErr error
		_, err := fixtureLargeFault(s, 26, 7, []byte{0}, func() {
			checkErr = fixtureTreeOldV1(s, func(old treeOldV1) error {
				_, revErr := treeCheckReversePairV1(old.(*treeAmendedV1).old, s.dbis, 3, 4, nil, math.MaxUint64)
				return revErr
			})
		})
		mustEnvironment(t, err)
		treeNativeError(t, checkErr, operationUpdate, EngineLocalInvariant, codeProblem, "mdbx_get returned invalid result shape", nil)
	})

	t.Run("reverse-owner peer lookup EIO in prewrite verify consumes Store", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		h := [32]byte{0x11}
		r7Key := thcRank7Key(3, h)
		r2Key := thcRank2Key(3, 77)
		treeNativeSeed(t, s, 7, r7Key, thcHeightVal(77))
		treeNativeSeed(t, s, 2, r2Key, thcRank2Val(h, [32]byte{5}))
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0xaa, 4, false)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 34, 2, r2Key, func() {
			out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})

	t.Run("65-byte rank 2 key exercises long-key seek advance and fails prewrite verify", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		longKey := append(thcRank2Key(3, 79), make([]byte, 49)...)
		treeNativeSeed(t, s, 2, longKey, make([]byte, 104))
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0xab, 4, false)
		var out tiOutcome
		obs, obsErr := FixturePairReadObservation(s, nil, func() {
			out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
		})
		mustEnvironment(t, obsErr)
		if obs.Writes != 0 {
			t.Fatalf("prewrite refusal performed %d writes, want 0", obs.Writes)
		}
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})
}
