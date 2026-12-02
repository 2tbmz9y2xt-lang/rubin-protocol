//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"errors"
	"testing"
)

func TestTreeImageHistoryCompleteFixtureP3Stages(t *testing.T) {
	t.Run("P3 failure before first put reports UpdateStagePrewrite", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0x81, 4, false)
		pass := 0
		boom := errors.New("p3 pre-first-put")
		out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			return TreeImagePublicationV1{
				Tag: 3, Authority: newRaw, RecordLimit: 8,
				Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					if pass == 3 {
						// Fail on Kind 4 before any Kind 2/3 put executes.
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

	t.Run("P3 failure after first put reports UpdateStageWriteStartedDefinitelyPrecommit", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		recs := thcTag3Records(0x82, 4, false)
		pass := 0
		boom := errors.New("p3 post-first-put")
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
	t.Run("P3 failure after no-rewrite row and before first put reports UpdateStagePrewrite", func(t *testing.T) {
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
		boom := errors.New("p3 after no-rewrite")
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

func TestTreeImageHistoryCompleteFixtureP5Readback(t *testing.T) {
	t.Run("no-rewrite mismatch folds into both oldOK and newOK", func(t *testing.T) {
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
	t.Run("orphan rank 7 key on targetCur rejected in P2", func(t *testing.T) {
		s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x99}), thcHeightVal(77))
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
		out := thcRunImage(s, o, 3, newRaw, 8, thcTag3Records(0x86, 4, false), nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
	})
	t.Run("O5-to-O9 concurrent Authority mutation rejected cleanly", func(t *testing.T) {
		for _, mode := range []string{"decode_error", "envelope_error"} {
			t.Run(mode, func(t *testing.T) {
				s, _, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
				raw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
				mutated := false
				var out tiOutcome
				_, obsErr := FixturePairReadObservation(s, func(site uint32) {
					if site == 1 && !mutated {
						mutated = true
						if mode == "decode_error" {
							raw[0] = 0xff
						} else {
							alt := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
							copy(raw, alt)
						}
					}
				}, func() {
					out = thcRunImage(s, o, 3, raw, 8, thcTag3Records(0x87, 4, false), nil)
				})
				mustEnvironment(t, obsErr)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				tiInvalidBatch(t, out.r.err)
				tiRequireOpen(t, s)
			})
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
				t.Fatal("expected CommitError on ambiguous commit failure")
			}
		})
	}
}
