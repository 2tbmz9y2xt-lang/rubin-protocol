//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"runtime"
	"slices"
	"testing"
)

func thcCommitCrossingSection(t *testing.T, s *Store, recs []treeImageRecordLaw, newRaw []byte, wrapOps func(treeImageReadOpsV1) treeImageReadOpsV1) tsResult {
	t.Helper()
	pub := thcPub(3, newRaw, 8, thcYieldRecs(recs, nil))
	st := treeImageStateV1{
		store: s, hc: true, targetCur: 3, targetLag: 4,
		profile: StorageProfileArchiveV1, publication: &pub, authorityBytes: newRaw, limit: 131208,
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
					if wrapOps != nil {
						ops = wrapOps(ops)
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
	return result
}

func thcPostGrowFinishV1(t *testing.T, s *Store, o *OperationReservationOwner, pub *TreeImagePublicationV1, wantHeld uint64, sameDigest bool, mutate func()) tsResult {
	t.Helper()
	fingerprint := sha3.Sum256(pub.Authority)
	var result tsResult
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		s.operations.Lock()
		defer s.operations.Unlock()
		result.truth, result.stage, result.index, _, result.err = s.treeOriginalOldV1(func(e *treePublicEntryV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
			ownsOld := true
			defer func() {
				if ownsOld {
					mustEnvironment(t, s.abortReadLocked(e.old, nil, false))
				}
			}()
			return e.withAccountHoldV1(a, false, func(saved error) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
				mustEnvironment(t, saved)
				oldRaw, _, err := e.imageOldAuthorityRawV1()
				if err != nil || oldRaw == nil {
					t.Fatalf("read old 0x02: value=%x error=%v", oldRaw, err)
				}
				cur, lag, prof, err, _ := e.admitHistoryCompleteV1(oldRaw, pub)
				mustEnvironment(t, err)
				if e.hold.amount != wantHeld {
					t.Fatalf("post-admit held bytes = %d, want %d", e.hold.amount, wantHeld)
				}
				mutate()
				if sameDigest {
					fingerprint = sha3.Sum256(pub.Authority)
				}
				ownsOld = false
				return e.finishHistoryCompleteV1(oldRaw, fingerprint, cur, lag, prof, pub)
			})
		})
		return nil
	}))
	return result
}

func thcAssertConsumedErr(t *testing.T, s *Store, o *OperationReservationOwner, out tiOutcome, stage UpdateStage, class EngineClass, code int, diag string) {
	t.Helper()
	out.r.tuple(t, CommitTruthOld, stage, -1)
	treeNativeError(t, out.r.err, operationUpdate, class, code, diag, nil)
	tsConsumed(t, s, o, CommitTruthOld, out.r.err)
}

func thcCaseSetup(tag uint8, salt byte, t4Recs []treeImageRecordLaw, t4Extra []Mutation) ([]Mutation, []treeImageRecordLaw, TreeProgressKindV1) {
	if tag == 4 {
		return t4Extra, t4Recs, TreeProgressCompleteV1
	}
	return nil, thcTag3Records(salt, 4, false), TreeProgressPartialV1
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

func TestTreeImageHistoryCompleteFixtureWriteStages(t *testing.T) {
	dbID := [32]byte{7}
	for _, tc := range []struct {
		name      string
		tag       uint8
		stopAfter int
		wantStage UpdateStage
	}{
		{"write pass failure before first put reports UpdateStagePrewrite", 3, 0, UpdateStagePrewrite},
		{"write pass failure after first put reports UpdateStageWriteStartedDefinitelyPrecommit", 3, 1, UpdateStageWriteStartedDefinitelyPrecommit},
		{"write pass failure after no-rewrite row and before first put reports UpdateStagePrewrite", 4, 1, UpdateStagePrewrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recs, kind := thcTag3Records(0x81+byte(tc.stopAfter), 4, false), TreeProgressPartialV1
			var extra []Mutation
			if tc.tag == 4 {
				extra, recs, kind = thcQuartetMuts(thcTag4Records(t, dbID, 0x84, true)[4].rows), thcTag4Records(t, dbID, 0x84, true), TreeProgressCompleteV1
			}
			s, o, newRaw := thcSeedNew(t, extra, kind)
			pass, boom := 0, errors.New("write stage failure")
			out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
				return thcPub(tc.tag, newRaw, 8, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					for i, lr := range recs {
						if err := yield(tiLawToCgoRecord(lr)); err != nil {
							return err
						}
						// Fail on the initial consulted record or post-put record as configured.
						if pass == 3 && i == tc.stopAfter {
							return boom
						}
					}
					return nil
				}), nil
			})
			out.r.tuple(t, CommitTruthOld, tc.wantStage, -1)
			if !errors.Is(out.r.err, boom) {
				t.Fatalf("got err %v, want %v", out.r.err, boom)
			}
			tsConsumed(t, s, o, CommitTruthOld, out.r.err)
		})
	}
}

func TestTreeImageHistoryCompleteFixtureCrossingReadback(t *testing.T) {
	dbID := [32]byte{7}
	t.Run("no-rewrite mismatch folds into both OLD and NEW predicates", func(t *testing.T) {
		ops := treeImageReadOpsV1{newEqual: func(DBI, []byte, []byte) (bool, error) { return false, nil }}
		row := Mutation{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 3), BeforePresent: true, AfterKind: AfterLiteral, Literal: make([]byte, 16)}
		oldOK, newOK, err := evalHCRowP5V1(row, ops, true, true)
		if err != nil || oldOK || newOK || selectImageTruthV1(oldOK, newOK) != CommitTruthUnknown {
			t.Fatalf("got (%v,%v,%v), want (false,false,nil) -> CommitTruthUnknown", oldOK, newOK, err)
		}
	})

	t.Run("public Tag 4 crossing readback with corrupted no-rewrite 0x10 returns CommitTruthUnknown", func(t *testing.T) {
		recs := thcTag4Records(t, dbID, 0x85, true)
		s, o, newRaw := thcSeedNew(t, thcQuartetMuts(recs[4].rows), TreeProgressCompleteV1)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 6, 0, thcMetaKey(0x10, 3), func() { out = thcRunImage(s, o, 4, newRaw, 8, recs, nil) })
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
	})

	tipDriftRun := func(t *testing.T, s *Store, o *OperationReservationOwner, driftKey, driftVal []byte, mode uint32, key []byte, tag uint8, newRaw []byte, recs []treeImageRecordLaw) (tiOutcome, fixtureLargeEvidence) {
		var out tiOutcome
		var largeEv fixtureLargeEvidence
		var largeErr, driftErr error
		_, tipErr := fixtureTipCursor(s, 1, 999, 0, 0, func() {
			if driftErr = fixtureTipDrift(driftKey, driftVal, true); driftErr == nil {
				largeEv, largeErr = fixtureLargeFault(s, mode, 0, key, func() { out = thcRunImage(s, o, tag, newRaw, 8, recs, nil) })
			}
		})
		mustEnvironment(t, errors.Join(tipErr, driftErr, largeErr))
		return out, largeEv
	}

	t.Run("Tag 4 ARCHIVE crossing readback with corrupted no-rewrite rank 2 row returns CommitTruthUnknown", func(t *testing.T) {
		recs := thcTag4Records(t, dbID, 0x8c, true)
		s, o, newRaw := thcSeedNew(t, thcQuartetMuts(recs[4].rows), TreeProgressCompleteV1)
		changed104 := bytes.Clone(recs[4].rows[0].literal)
		changed104[103] ^= 0xff
		out, largeEv := tipDriftRun(t, s, o, recs[4].rows[0].key, changed104, 7, []byte{0}, 4, newRaw, recs)
		if largeEv.drift != 1 || largeEv.commits != 1 {
			t.Fatalf("unexpected crossing evidence: %+v", largeEv)
		}
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
	})

	t.Run("crossing readback with surviving rank 2 owner and missing rank 7 entry returns CommitTruthUnknown", func(t *testing.T) {
		s, o, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
		out, _ := tipDriftRun(t, s, o, thcRank2Key(3, 77), thcRank2Val([32]byte{0x77}, [32]byte{5}), 6, []byte{2}, 3, newRaw, thcTag3Records(0x89, 4, false))
		_ = thcAssertCommitUnknown(t, out.r, false)
	})

	t.Run("crossing readback continues past reverse-owner mismatch to report later IO error in ReadbackCause", func(t *testing.T) {
		s, o, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
		recs := thcTag3Records(0x8b, 4, false)
		var out tiOutcome
		_, err := fixtureLargeFault(s, 29, 7, recs[1].rows[2].key, func() { out = thcRunImage(s, o, 3, newRaw, 8, recs, nil) })
		mustEnvironment(t, err)
		ce := thcAssertCommitUnknown(t, out.r, true)
		treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
	})

	seedLenVal := func(t *testing.T, s *Store, n int) {
		h := [32]byte{0xaa}
		v := make([]byte, n)
		copy(v, h[:])
		treeNativeSeed(t, s, 7, thcRank7Key(3, h), thcHeightVal(77))
		mustEnvironment(t, FixtureSeedRawRow(s, 2, thcRank2Key(3, 77), v))
	}
	for _, tc := range []struct {
		name string
		seed func(*testing.T, *Store)
	}{
		{"orphan rank 7 key on targetCur", func(t *testing.T, s *Store) {
			treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x99}), thcHeightVal(77))
		}},
		{"orphan rank 2 key on targetCur", func(t *testing.T, s *Store) {
			treeNativeSeed(t, s, 2, thcRank2Key(3, 78), thcRank2Val([32]byte{0xab}, [32]byte{5}))
		}},
		{"32-byte matching hash rank 2 owner", func(t *testing.T, s *Store) { seedLenVal(t, s, 32) }},
		{"103-byte truncated rank 2 owner", func(t *testing.T, s *Store) { seedLenVal(t, s, 103) }},
		{"105-byte oversized rank 2 owner", func(t *testing.T, s *Store) { seedLenVal(t, s, 105) }},
	} {
		t.Run(tc.name+" rejected in prewrite verify and consumes Store", func(t *testing.T) {
			s, o, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
			tc.seed(t, s)
			var out tiOutcome
			obs, obsErr := FixturePairReadObservation(s, nil, func() { out = thcRunImage(s, o, 3, newRaw, 8, thcTag3Records(0x8a, 4, false), nil) })
			mustEnvironment(t, obsErr)
			if obs.Writes != 0 {
				t.Fatalf("prewrite refusal performed %d writes, want 0", obs.Writes)
			}
			thcAssertConsumedErr(t, s, o, out, UpdateStagePrewrite, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch")
		})
	}

	t.Run("concurrent Authority mutation between initial inspection and owned clone rejected cleanly", func(t *testing.T) {
		altComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
		altValidPayload := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{3}, nil))
		retryRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{4}, nil))
		recs := thcTag3Records(0x87, 4, false)
		for _, tc := range []struct {
			name                        string
			direct, sameDigest, charged bool
			alt                         []byte
		}{
			{"pre_clone_decode_error", false, false, false, nil},
			{"pre_clone_envelope_error", false, false, false, altComplete},
			{"post_clone_valid_same_len_swap", false, false, true, altValidPayload},
			{"post_clone_semantic_decode_same_digest", true, true, true, nil},
			{"post_clone_semantic_envelope_same_digest", true, true, true, altComplete},
			{"post_clone_semantic_valid_same_len", true, false, true, altValidPayload},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, o, old02 := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
				raw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, nil))
				if tc.alt != nil && (len(tc.alt) != len(raw) || bytes.Equal(tc.alt, raw)) {
					t.Fatalf("replacement length %d, want %d and distinct", len(tc.alt), len(raw))
				}
				buf, replays := bytes.Clone(raw), 0
				mutate := func() {
					if tc.alt == nil {
						buf[0] = 0xff
					} else {
						copy(buf, tc.alt)
					}
				}
				pub := thcPub(3, buf, 8, thcYieldRecs(recs, &replays))
				wantHeld := uint64(len(old02))
				if tc.direct || tc.charged {
					wantHeld += uint64(len(raw)) + 5280
				}
				var res tsResult
				if tc.direct {
					res = thcPostGrowFinishV1(t, s, o, &pub, wantHeld, tc.sameDigest, mutate)
				} else {
					res = tircObserveAuthoritySwapV1(t, s, o, pub, wantHeld, mutate)
				}
				if replays != 0 {
					t.Fatalf("authority refusal ran Replay %d times", replays)
				}
				tiInvalidBatch(t, res.err)
				res.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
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
		_, err := FixtureSelectedDamage(s, o, SelectedDamageCommitNew, 0, []byte{2}, func() { out = thcRunImageWithHold(s, o, hold, 3, newRaw, 8, recs, nil) })
		mustEnvironment(t, err)
		out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		if ce, ok := any(out.r.err).(*CommitError); !ok || ce.Truth != CommitTruthNew || ce.ReadbackCause != nil {
			t.Fatalf("got err %T (%v), want CommitError with CommitTruthNew and nil ReadbackCause", out.r.err, out.r.err)
		}
	})

	t.Run("unrelated keys keep read counts bounded and survive reopen", func(t *testing.T) {
		_, evID := thcEvidenceLit(t)
		runWithUnrelated := func(count int) (PairReadObservation, *Store, string, []Mutation) {
			extra := []Mutation{
				{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 99), AfterKind: AfterLiteral, Literal: make([]byte, 16)},
				{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x11, 99), AfterKind: AfterLiteral, Literal: thcBindingLit(t, dbID, [32]byte{0xdd}, TreeOriginalCurrentV1, evID)},
			}
			for i := range count {
				hdr, h := thcHeaderAndHash(0xa0 + byte(i))
				extra = append(extra,
					Mutation{DBI: TreeSchemaV1DBIs()[3], Key: h[:], AfterKind: AfterLiteral, Literal: hdr},
					Mutation{DBI: TreeSchemaV1DBIs()[4], Key: h[:], AfterKind: AfterLiteral, Literal: thcBodyForHeader(hdr, 8)},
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
			var out tiOutcome
			obs, obsErr := FixturePairReadObservation(s, nil, func() { out = thcRunImage(s, o, 3, newRaw, 8, thcTag3Records(0x91, 4, false), nil) })
			mustEnvironment(t, obsErr)
			out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
			mustEnvironment(t, out.r.err)
			return obs, s, path, extra
		}
		obs1, s1, path1, extra1 := runWithUnrelated(1)
		obs25, _, _, _ := runWithUnrelated(25)
		if obs1.Gets == 0 || obs1.Comparisons == 0 || obs1.Gets != obs25.Gets || obs1.Comparisons != obs25.Comparisons {
			t.Fatalf("read counts unbounded or zero: 1-row=%+v 25-row=%+v", obs1, obs25)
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
			s, o, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
			var out tiOutcome
			_, err := FixtureSelectedDamage(s, o, tc.scenario, 0, []byte{2}, func() { out = thcRunImage(s, o, 3, newRaw, 8, thcTag3Records(0x83, 4, false), nil) })
			mustEnvironment(t, err)
			out.r.tuple(t, tc.want, UpdateStageCommitMayHaveCrossed, -1)
			if out.r.err == nil {
				t.Fatalf("expected CommitError on %s", tc.name)
			}
		})
	}
}

func TestTreeImageHistoryCompleteFixtureFaultBranches(t *testing.T) {
	dbID := [32]byte{7}
	t4Recs := thcTag4Records(t, dbID, 0xac, true)
	t4Extra := thcQuartetMuts(t4Recs[4].rows)

	t.Run("corrupt 67-byte old 0x02 fails dispatch decode with EngineIntegrity", func(t *testing.T) {
		s, o, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
		mustEnvironment(t, FixtureSeedRawRow(s, 0, []byte{2}, make([]byte, 67)))
		out := thcRunImage(s, o, 3, newRaw, 8, thcTag3Records(0xa1, 4, false), nil)
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		treeNativeIntegrity(t, out.r.err, operationUpdate, errSchema)
		tsConsumed(t, s, o, CommitTruthOld, out.r.err)
	})

	for _, tc := range []struct {
		name string
		rank uint8
		key  []byte
	}{
		{"preflight Kind 4 consulted read EIO", 0, []byte{0}},
		{"preflight record row read EIO", 2, thcTag3Records(0xa2, 4, false)[1].rows[0].key},
	} {
		t.Run(tc.name+" consumes Store", func(t *testing.T) {
			s, o, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
			var out tiOutcome
			_, err := FixtureSelectedDamage(s, o, SelectedDamageGetEIO, tc.rank, tc.key, func() { out = thcRunImage(s, o, 3, newRaw, 8, thcTag3Records(0xa2, 4, false), nil) })
			mustEnvironment(t, err)
			thcAssertConsumedErr(t, s, o, out, UpdateStagePrewrite, EngineIO, 5, expectedNativeDiagnostic(5))
		})
	}

	for _, tc := range []struct {
		name, diag string
		tag        uint8
		mode       uint32
		rank       uint8
		key        []byte
		stage      UpdateStage
	}{
		{"prewrite drift Kind 4 consulted", "OLD/write snapshot mismatch", 3, 14, 0, []byte{0}, UpdateStagePrewrite},
		{"prewrite drift BeforePresent false row", "OLD/write snapshot mismatch", 3, 14, 2, thcRank2Key(3, 1), UpdateStagePrewrite},
		{"prewrite drift BeforePresent true row", "OLD/write snapshot mismatch", 4, 14, 0, thcMetaKey(0x10, 3), UpdateStagePrewrite},
		{"prewrite drift meta 0x02", "OLD/write snapshot mismatch", 3, 14, 0, []byte{2}, UpdateStagePrewrite},
		{"final verify drift Kind 4 consulted", "final update image mismatch", 3, 13, 0, []byte{0}, UpdateStageWriteStartedDefinitelyPrecommit},
		{"final verify drift BeforePresent true row", "final update image mismatch", 4, 13, 0, thcMetaKey(0x10, 3), UpdateStageWriteStartedDefinitelyPrecommit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra, recs, kind := thcCaseSetup(tc.tag, 0xad, t4Recs, t4Extra)
			s, o, newRaw := thcSeedNew(t, extra, kind)
			var out tiOutcome
			_, err := fixtureLargeFault(s, tc.mode, tc.rank, tc.key, func() { out = thcRunImage(s, o, tc.tag, newRaw, 8, recs, nil) })
			mustEnvironment(t, err)
			thcAssertConsumedErr(t, s, o, out, tc.stage, EngineStateMismatch, codeProblem, tc.diag)
		})
	}

	for _, tc := range []struct {
		name string
		tag  uint8
		rank uint8
		key  []byte
	}{
		{"final verify Kind 4 EIO", 3, 0, []byte{0}},
		{"final verify BeforePresent true row EIO", 4, 2, t4Recs[4].rows[0].key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			extra, recs, kind := thcCaseSetup(tc.tag, 0xae, t4Recs, t4Extra)
			s, _, newRaw := thcSeedNew(t, extra, kind)
			pub := thcPub(tc.tag, newRaw, 8, thcYieldRecs(recs, nil))
			st := treeImageStateV1{store: s, hc: true, targetCur: 3, targetLag: 4, profile: StorageProfileArchiveV1, publication: &pub, authorityBytes: newRaw, limit: 131208}
			var secErr error
			_, err := fixtureLargeFault(s, 34, tc.rank, tc.key, func() {
				s.operations.Lock()
				defer s.operations.Unlock()
				var budget treeBudgetV1
				secErr = fixtureTreeSectionV1(s, budget.ledgerV1(), func(section *treeSectionV1) error {
					section.pairReadLimit, st.section = 131208, section
					entry := &treePublicEntryV1{store: s, old: section.old}
					if !st.runHCPassV1(entry, 1) {
						return errors.New("write pass unexpectedly failed")
					}
					st.runHCPassV1(entry, 2)
					return nil
				})
			})
			mustEnvironment(t, errors.Join(err, secErr))
			if st.outcome.truth != CommitTruthOld || st.outcome.stage != UpdateStageWriteStartedDefinitelyPrecommit {
				t.Fatalf("outcome = (%d,%d,%v), want (OLD,WriteStarted)", st.outcome.truth, st.outcome.stage, st.outcome.primary)
			}
			treeNativeError(t, st.outcome.primary, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
		})
	}

	for _, tc := range []struct {
		name string
		tag  uint8
		rank uint8
		key  func([]treeImageRecordLaw) []byte
	}{
		{"crossing readback no-rewrite row EIO", 4, 2, func(r []treeImageRecordLaw) []byte { return r[4].rows[0].key }},
		{"crossing readback meta 0x02 OLD read EIO", 3, 0, func([]treeImageRecordLaw) []byte { return []byte{2} }},
	} {
		t.Run(tc.name+" returns CommitTruthUnknown with ReadbackCause", func(t *testing.T) {
			extra, recs, kind := thcCaseSetup(tc.tag, 0xa8, t4Recs, t4Extra)
			s, o, newRaw := thcSeedNew(t, extra, kind)
			var out tiOutcome
			_, err := fixtureLargeFault(s, 8, tc.rank, tc.key(recs), func() { out = thcRunImage(s, o, tc.tag, newRaw, 8, recs, nil) })
			mustEnvironment(t, err)
			ce := thcAssertCommitUnknown(t, out.r, true)
			treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
			tsConsumed(t, s, o, CommitTruthUnknown, out.r.err)
		})
	}

	t.Run("crossing readback Replay error and Goexit", func(t *testing.T) {
		for _, useGoexit := range []bool{false, true} {
			s, o, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
			recs := thcTag3Records(0xa6, 4, false)
			pass, boom := 0, errors.New("crossing readback replay failure")
			var out tiOutcome
			_, err := FixtureSelectedDamage(s, o, SelectedDamageCommitNew, 0, []byte{2}, func() {
				out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					return thcPub(3, newRaw, 8, func(r *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						if pass == 5 {
							if useGoexit {
								runtime.Goexit()
							}
							return boom
						}
						return thcYieldRecs(recs, nil)(r, yield)
					}), nil
				})
			})
			mustEnvironment(t, err)
			if useGoexit {
				if out.returned || out.recovered != nil {
					t.Fatalf("unexpected unwind returned=%v recovered=%v", out.returned, out.recovered)
				}
				if ce, ok := any(s.terminal).(*CommitError); !ok || ce.Truth != CommitTruthUnknown {
					t.Fatalf("terminal = %T (%v), want CommitError with CommitTruthUnknown", s.terminal, s.terminal)
				}
				tsConsumed(t, s, o, CommitTruthUnknown, s.terminal)
				continue
			}
			ce := thcAssertCommitUnknown(t, out.r, true)
			if !errors.Is(ce.ReadbackCause, boom) {
				t.Fatalf("ReadbackCause = %v, want %v", ce.ReadbackCause, boom)
			}
			tsConsumed(t, s, o, CommitTruthUnknown, out.r.err)
		}
	})

	t.Run("crossing readback meta 0x02 NEW read error returns CommitTruthUnknown with ReadbackCause", func(t *testing.T) {
		s, _, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
		sentinel := errors.New("meta 0x02 newEqual readback failure")
		res := thcCommitCrossingSection(t, s, thcTag3Records(0xa9, 4, false), newRaw, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
			baseNew := ops.newEqual
			ops.newEqual = func(dbi DBI, key, literal []byte) (bool, error) {
				if dbi.Rank == 0 && bytes.Equal(key, []byte{2}) {
					return false, sentinel
				}
				return baseNew(dbi, key, literal)
			}
			return ops
		})
		ce := thcAssertCommitUnknown(t, res, true)
		if !errors.Is(ce.ReadbackCause, sentinel) {
			t.Fatalf("ReadbackCause = %v, want %v", ce.ReadbackCause, sentinel)
		}
	})

	checkReverse := func(s *Store, old treeOldV1, maxKey, limit uint64) error {
		amended, ok := old.(*treeAmendedV1)
		if !ok {
			return errors.New("unexpected treeOldV1 type")
		}
		_, revErr := treeCheckReversePairV1(amended.old, s.dbis, 3, 4, maxKey, nil, limit)
		return revErr
	}
	t.Run("out-of-order cursor key below seek fails reverse-owner scan with LocalInvariant", func(t *testing.T) {
		s, _, _, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x11}), thcHeightVal(1))
		var checkErr error
		_, err := fixtureLargeFault(s, 26, 7, []byte{0}, func() {
			checkErr = fixtureTreeOldV1(s, func(old treeOldV1) error { return checkReverse(s, old, 0, math.MaxUint64) })
		})
		mustEnvironment(t, err)
		treeNativeError(t, checkErr, operationUpdate, EngineLocalInvariant, codeProblem, "mdbx_get returned invalid result shape", nil)
	})

	for _, tc := range []struct {
		name  string
		limit uint64
		seed  func(*testing.T, *Store)
	}{
		{"key budget", 4, func(t *testing.T, s *Store) { treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x11}), thcHeightVal(1)) }},
		{"val budget", 16, func(t *testing.T, s *Store) {
			treeNativeSeed(t, s, 2, thcRank2Key(3, 77), thcRank2Val([32]byte{0x22}, [32]byte{5}))
		}},
		{"peer budget", 48, func(t *testing.T, s *Store) {
			treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x33}), thcHeightVal(77))
			treeNativeSeed(t, s, 2, thcRank2Key(3, 77), thcRank2Val([32]byte{0x33}, [32]byte{5}))
		}},
		{"seek budget", 65, func(t *testing.T, s *Store) {
			treeNativeSeed(t, s, 2, append(thcRank2Key(3, 79), make([]byte, 49)...), make([]byte, 104))
		}},
	} {
		t.Run("reverse-owner tight "+tc.name+" returns EngineCapacity", func(t *testing.T) {
			s, _, _, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
			tc.seed(t, s)
			checkErr := fixtureTreeOldV1(s, func(old treeOldV1) error { return checkReverse(s, old, 1024, tc.limit) })
			if !errors.Is(checkErr, errOperationReservationCapacity) {
				t.Fatalf("got err %v, want %v", checkErr, errOperationReservationCapacity)
			}
		})
	}
	t.Run("reverse-owner peer lookup EIO in prewrite verify consumes Store", func(t *testing.T) {
		s, o, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
		h, r2Key := [32]byte{0x11}, thcRank2Key(3, 77)
		treeNativeSeed(t, s, 7, thcRank7Key(3, h), thcHeightVal(77))
		treeNativeSeed(t, s, 2, r2Key, thcRank2Val(h, [32]byte{5}))
		var out tiOutcome
		_, err := fixtureLargeFault(s, 34, 2, r2Key, func() { out = thcRunImage(s, o, 3, newRaw, 8, thcTag3Records(0xaa, 4, false), nil) })
		mustEnvironment(t, err)
		thcAssertConsumedErr(t, s, o, out, UpdateStagePrewrite, EngineIO, 5, expectedNativeDiagnostic(5))
	})
	t.Run("65-byte rank 2 key exercises long-key seek advance and fails prewrite verify", func(t *testing.T) {
		s, o, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
		treeNativeSeed(t, s, 2, append(thcRank2Key(3, 79), make([]byte, 49)...), make([]byte, 104))
		var out tiOutcome
		obs, obsErr := FixturePairReadObservation(s, nil, func() { out = thcRunImage(s, o, 3, newRaw, 8, thcTag3Records(0xab, 4, false), nil) })
		mustEnvironment(t, obsErr)
		if obs.Writes != 0 {
			t.Fatalf("prewrite refusal performed %d writes, want 0", obs.Writes)
		}
		thcAssertConsumedErr(t, s, o, out, UpdateStagePrewrite, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch")
	})
	t.Run("maxKey and oversized reverse-owner entries return StateMismatch in prewrite and CommitTruthUnknown in crossing readback", func(t *testing.T) {
		maxKey := int(limitsForPage(environmentConfig().PageSize).maxKey)
		nonFFMax := make([]byte, maxKey)
		binary.BigEndian.PutUint64(nonFFMax[:8], 3)
		nonFFMax[len(nonFFMax)-1] = 0x55
		ffMax := bytes.Repeat([]byte{0xff}, maxKey)
		binary.BigEndian.PutUint64(ffMax[:8], 3)
		largeVal := make([]byte, 70_000)
		for _, tc := range []struct {
			name string
			seed func(*testing.T, *Store)
		}{
			{"maxKey non-ff suffix rank 2", func(t *testing.T, s *Store) { treeNativeSeed(t, s, 2, nonFFMax, make([]byte, 104)) }},
			{"maxKey 0xff suffix rank 2", func(t *testing.T, s *Store) { treeNativeSeed(t, s, 2, ffMax, make([]byte, 104)) }},
			{"70KB scan value rank 2", func(t *testing.T, s *Store) { treeNativeSeed(t, s, 2, thcRank2Key(3, 77), largeVal) }},
			{"70KB scan value rank 7", func(t *testing.T, s *Store) { treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x11}), largeVal) }},
			{"70KB peer lookup rank 2", func(t *testing.T, s *Store) {
				treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x22}), thcHeightVal(77))
				treeNativeSeed(t, s, 2, thcRank2Key(3, 77), largeVal)
			}},
			{"70KB peer lookup rank 7", func(t *testing.T, s *Store) {
				h := [32]byte{0x33}
				treeNativeSeed(t, s, 2, thcRank2Key(3, 78), thcRank2Val(h, [32]byte{5}))
				treeNativeSeed(t, s, 7, thcRank7Key(3, h), largeVal)
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sP2, oP2, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
				tc.seed(t, sP2)
				out := thcRunImage(sP2, oP2, 3, newRaw, 8, thcTag3Records(0xaf, 4, false), nil)
				thcAssertConsumedErr(t, sP2, oP2, out, UpdateStagePrewrite, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch")
				sP5, _, _ := thcSeedNew(t, nil, TreeProgressPartialV1)
				tc.seed(t, sP5)
				_ = thcAssertCommitUnknown(t, thcCommitCrossingSection(t, sP5, thcTag3Records(0xb0, 4, false), newRaw, nil), false)
			})
		}
	})
}
