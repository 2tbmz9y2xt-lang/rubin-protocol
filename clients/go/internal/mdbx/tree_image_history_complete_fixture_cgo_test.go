//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math"
	"runtime"
	"testing"
)

func thcRunFixtureSection(s *Store, fn func(*treeSectionV1) error) error {
	s.operations.Lock()
	defer s.operations.Unlock()
	var budget treeBudgetV1
	return fixtureTreeSectionV1(s, budget.ledgerV1(), fn)
}

func thcApplySectionOutcome(s *Store, st *treeImageStateV1) (CommitTruth, UpdateStage, error) {
	s.operations.Lock()
	defer s.operations.Unlock()
	return s.applyUpdateOutcome(st.outcome, nil, nil, false)
}

func thcCommitCrossingSection(t *testing.T, s *Store, tag uint8, profile StorageProfileV1, recs []treeImageRecordLaw, newRaw []byte, wrapOps func(treeImageReadOpsV1) treeImageReadOpsV1) tsResult {
	t.Helper()
	pub := thcPub(tag, newRaw, 16, thcYieldRecs(recs, nil))
	st := treeImageStateV1{
		store: s, hc: true, hcTarget: thcTarget(profile),
		maxKey:      uint64(limitsForPage(environmentConfig().PageSize).maxKey),
		publication: &pub, authorityBytes: newRaw, limit: 131208,
	}
	result := tsResult{index: -1}
	var secErr error
	_, err := fixtureLargeFault(s, 12, 0, []byte{2}, func() {
		secErr = thcRunFixtureSection(s, func(section *treeSectionV1) error {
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
		result.truth, result.stage, result.err = thcApplySectionOutcome(s, &st)
	})
	mustEnvironment(t, errors.Join(err, secErr))
	return result
}

func thcTipDriftRun(t *testing.T, s *Store, o *OperationReservationOwner, driftKey, driftVal []byte, mode uint32, rank uint8, key []byte, tag uint8, newRaw []byte, recs []treeImageRecordLaw, withDrift, absent bool) (tiOutcome, fixtureLargeEvidence) {
	t.Helper()
	var out tiOutcome
	var largeEv fixtureLargeEvidence
	var largeErr, driftErr error
	_, tipErr := fixtureTipCursor(s, 1, 999, 0, 0, func() {
		if withDrift {
			driftErr = fixtureTipDrift(driftKey, driftVal, !absent)
		}
		if driftErr == nil {
			largeEv, largeErr = fixtureLargeFault(s, mode, rank, key, func() { out = thcRunImage(s, o, tag, newRaw, 16, recs, nil) })
		}
	})
	mustEnvironment(t, errors.Join(tipErr, driftErr, largeErr))
	return out, largeEv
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
				target, err, _ := e.admitHistoryCompleteV1(oldRaw, pub)
				mustEnvironment(t, err)
				if e.hold.amount != wantHeld {
					t.Fatalf("post-admit held bytes = %d, want %d", e.hold.amount, wantHeld)
				}
				mutate()
				if sameDigest {
					fingerprint = sha3.Sum256(pub.Authority)
				}
				ownsOld = false
				return e.finishHistoryCompleteV1(oldRaw, fingerprint, target, pub)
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

func thcCaseSetup(tag uint8, salt byte, t4Recs []treeImageRecordLaw, t4Extra []Mutation) ([]Mutation, []treeImageRecordLaw, StorageProfileV1, TreeProgressKindV1) {
	if tag == 4 {
		return t4Extra, t4Recs, StorageProfilePrunedV1, TreeProgressCompleteV1
	}
	return nil, thcTag3Records(salt, 4, false), StorageProfileArchiveV1, TreeProgressPartialV1
}

func thcAssertCommitNew(t *testing.T, res tsResult) {
	t.Helper()
	res.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	ce, ok := any(res.err).(*CommitError)
	if !ok || ce.Truth != CommitTruthNew || ce.ReadbackCause != nil {
		t.Fatalf("got err %T (%v), want CommitError(CommitTruthNew, nil cause)", res.err, res.err)
	}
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
		{"tag 4 failure after no-rewrite row and before first put reports UpdateStagePrewrite", 4, 1, UpdateStagePrewrite},
		{"tag 4 failure after first put at 0x11 reports UpdateStageWriteStartedDefinitelyPrecommit", 4, 2, UpdateStageWriteStartedDefinitelyPrecommit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t4Recs := thcTag4PrunedRecords(t, dbID, 0x84, []bool{true}, false)
			extra, recs, profile, kind := thcCaseSetup(tc.tag, 0x81+byte(tc.stopAfter), t4Recs, thcQuartetMuts(t4Recs[4].rows))
			s, o, newRaw := thcSeedNewProfile(t, profile, extra, kind)
			pass, boom := 0, errors.New("write stage failure")
			out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
				return thcPub(tc.tag, newRaw, 8, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					for i, lr := range recs {
						if err := yield(tiLawToCgoRecord(lr)); err != nil {
							return err
						}
						// Fail on the configured ordinal before or after the first native put.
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

	t.Run("public Tag 4 ARCHIVE present identical 0x12 evidence zero-write and crossing readback", func(t *testing.T) {
		recs := thcTag4ArchiveRecords(t, dbID, 0x85)
		recs[3].rows[0].beforePresent = true
		s, path, o, _ := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, nil, nil)
		treeNativeSeed(t, s, 0, recs[3].rows[0].key, recs[3].rows[0].literal)
		newRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, nil))
		obs, obsErr := FixturePairReadObservation(s, nil, func() { thcCommitValidTag4(t, s, o, newRaw, recs) })
		mustEnvironment(t, obsErr)
		if obs.Writes != 4 {
			t.Fatalf("present 0x12 evidence writes = %d, want 4", obs.Writes)
		}
		reopened := tsReopen(t, s, path)
		tsRead(t, reopened, TreeSchemaV1DBIs()[0], recs[3].rows[0].key, recs[3].rows[0].literal)

		s2Ctrl, o2Ctrl, newRaw2Ctrl := thcSeedNew(t, nil, TreeProgressCompleteV1)
		treeNativeSeed(t, s2Ctrl, 0, recs[3].rows[0].key, recs[3].rows[0].literal)
		var ctrlOut tiOutcome
		_, ctrlErr := fixtureLargeFault(s2Ctrl, 12, 0, thcMetaKey(0x10, 3), func() { ctrlOut = thcRunImage(s2Ctrl, o2Ctrl, 4, newRaw2Ctrl, 8, recs, nil) })
		mustEnvironment(t, ctrlErr)
		thcAssertCommitNew(t, ctrlOut.r)

		s2, o2, newRaw2 := thcSeedNew(t, nil, TreeProgressCompleteV1)
		treeNativeSeed(t, s2, 0, recs[3].rows[0].key, recs[3].rows[0].literal)
		var out tiOutcome
		_, err := fixtureLargeFault(s2, 6, 0, thcMetaKey(0x10, 3), func() { out = thcRunImage(s2, o2, 4, newRaw2, 8, recs, nil) })
		mustEnvironment(t, err)
		_ = thcAssertCommitUnknown(t, out.r, false)
	})

	t.Run("Tag 4 PRUNED crossing readback with corrupted no-rewrite rank 2 row returns CommitTruthUnknown", func(t *testing.T) {
		recs := thcTag4PrunedRecords(t, dbID, 0x8c, []bool{true}, false)
		s, o, newRaw := thcSeedNewProfile(t, StorageProfilePrunedV1, thcQuartetMuts(recs[4].rows), TreeProgressCompleteV1)
		changed104 := bytes.Clone(recs[4].rows[0].literal)
		changed104[103] ^= 0xff
		out, largeEv := thcTipDriftRun(t, s, o, recs[4].rows[0].key, changed104, 7, 0, []byte{0}, 4, newRaw, recs, true, false)
		if largeEv.drift != 1 || largeEv.commits != 1 {
			t.Fatalf("unexpected crossing evidence: %+v", largeEv)
		}
		_ = thcAssertCommitUnknown(t, out.r, false)
	})

	t.Run("Tag 4 PRUNED extra stored rank 2 or rank 7 rows fail prewrite, final verify, and crossing readback", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rank uint8
			key  []byte
			val  []byte
		}{
			{"extra rank 2 on targetCur", 2, thcRank2Key(3, 77), thcRank2Val([32]byte{0x77}, [32]byte{5})},
			{"extra rank 2 on targetLag", 2, thcRank2Key(4, 77), thcRank2Val([32]byte{0x77}, [32]byte{5})},
			{"extra rank 7 on targetCur", 7, thcRank7Key(3, [32]byte{0x77}), thcHeightVal(77)},
			{"extra rank 7 on targetLag", 7, thcRank7Key(4, [32]byte{0x77}), thcHeightVal(77)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				recsP2 := thcTag4PrunedRecords(t, dbID, 0x8d, []bool{false}, false)
				sP2, oP2, newRawP2 := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
				treeNativeSeed(t, sP2, tc.rank, tc.key, tc.val)
				var outP2 tiOutcome
				obs, obsErr := FixturePairReadObservation(sP2, nil, func() { outP2 = thcRunImage(sP2, oP2, 4, newRawP2, 16, recsP2, nil) })
				mustEnvironment(t, obsErr)
				if obs.Writes != 0 {
					t.Fatalf("prewrite refusal performed %d writes, want 0", obs.Writes)
				}
				thcAssertConsumedErr(t, sP2, oP2, outP2, UpdateStagePrewrite, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch")

				sP4, oP4, newRawP4 := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
				var outP4 tiOutcome
				largeP4, errP4 := fixtureLargeFault(sP4, 13, tc.rank, tc.key, func() { outP4 = thcRunImage(sP4, oP4, 4, newRawP4, 16, recsP2, nil) })
				mustEnvironment(t, errP4)
				if largeP4.drift != 1 {
					t.Fatalf("final verify drift=%d, want 1", largeP4.drift)
				}
				thcAssertConsumedErr(t, sP4, oP4, outP4, UpdateStageWriteStartedDefinitelyPrecommit, EngineStateMismatch, codeProblem, "final update image mismatch")

				sCtrl, oCtrl, newRawCtrl := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
				if tc.rank == 2 {
					ctrlOut, ctrlEv := thcTipDriftRun(t, sCtrl, oCtrl, tc.key, tc.val, 7, 0, []byte{2}, 4, newRawCtrl, recsP2, false, false)
					if ctrlEv.drift != 0 {
						t.Fatalf("control drift=%d, want 0", ctrlEv.drift)
					}
					ctrlOut.r.tuple(t, CommitTruthOld, UpdateStageCommitMayHaveCrossed, -1)
				} else {
					var ctrlOut tiOutcome
					ctrlEv, ctrlErr := fixtureLargeFault(sCtrl, 6, tc.rank, thcRank7Key(99, [32]byte{0x77}), func() { ctrlOut = thcRunImage(sCtrl, oCtrl, 4, newRawCtrl, 16, recsP2, nil) })
					mustEnvironment(t, ctrlErr)
					if ctrlEv.drift != 1 {
						t.Fatalf("control drift=%d, want 1", ctrlEv.drift)
					}
					thcAssertCommitNew(t, ctrlOut.r)
				}

				sP5, oP5, newRawP5 := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
				var p5Out tiOutcome
				var p5Ev fixtureLargeEvidence
				if tc.rank == 2 {
					p5Out, p5Ev = thcTipDriftRun(t, sP5, oP5, tc.key, tc.val, 7, 0, []byte{2}, 4, newRawP5, recsP2, true, false)
				} else {
					var p5Err error
					p5Ev, p5Err = fixtureLargeFault(sP5, 6, tc.rank, tc.key, func() { p5Out = thcRunImage(sP5, oP5, 4, newRawP5, 16, recsP2, nil) })
					mustEnvironment(t, p5Err)
				}
				if p5Ev.drift != 1 {
					t.Fatalf("crossing drift=%d, want 1", p5Ev.drift)
				}
				_ = thcAssertCommitUnknown(t, p5Out.r, false)
			})
		}

		t.Run("old-only rank 2 extra key deleted before write_txn still rejected in prewrite verify", func(t *testing.T) {
			recs := thcTag4PrunedRecords(t, dbID, 0x8e, []bool{false}, false)
			extraKey := thcRank2Key(3, 77)
			s, o, newRaw := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
			treeNativeSeed(t, s, 2, extraKey, thcRank2Val([32]byte{0x77}, [32]byte{5}))
			out, largeEv := thcTipDriftRun(t, s, o, extraKey, nil, 14, 2, extraKey, 4, newRaw, recs, true, true)
			if largeEv.drift != 1 {
				t.Fatalf("old-only drift=%d, want 1", largeEv.drift)
			}
			thcAssertConsumedErr(t, s, o, out, UpdateStagePrewrite, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch")
		})
	})

	t.Run("Tag 4 PRUNED crossing readback continues past rank 2 mismatch to report later IO error in ReadbackCause", func(t *testing.T) {
		recs := thcTag4PrunedRecords(t, dbID, 0x8f, []bool{false}, false)
		s, o, newRaw := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
		var out tiOutcome
		ev, err := fixtureLargeFault(s, 29, 2, thcRank2Key(3, 77), func() { out = thcRunImage(s, o, 4, newRaw, 16, recs, nil) })
		mustEnvironment(t, err)
		if ev.drift != 1 {
			t.Fatalf("drift=%d, want 1", ev.drift)
		}
		ce := thcAssertCommitUnknown(t, out.r, true)
		treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
	})

	t.Run("Tag 3 and Tag 4 ARCHIVE perform zero rank 2 or rank 7 range reads across prewrite, final verify, and crossing readback", func(t *testing.T) {
		type readSignature struct {
			obs   PairReadObservation
			calls uint32
		}
		extraMuts := func() []Mutation {
			var extra []Mutation
			for h := uint64(10); h < 16; h++ {
				_, hash := thcHeaderAndHash(0xc0 + byte(h))
				extra = append(extra, thcQuartetMuts(thcQuartetRecord(h, hash, false).rows)...)
			}
			return thcSortMuts(extra)
		}
		tagSetup := func(tag uint8, salt byte) (TreeProgressKindV1, []treeImageRecordLaw) {
			if tag == 4 {
				return TreeProgressCompleteV1, thcTag4ArchiveRecords(t, dbID, salt)
			}
			return TreeProgressPartialV1, thcTag3Records(salt, 4, false)
		}
		measure := func(tag uint8, commitFault bool, seedExtra bool) readSignature {
			var extra []Mutation
			if seedExtra {
				extra = extraMuts()
			}
			kind, recs := tagSetup(tag, 0x90)
			s, o, newRaw := thcSeedNewProfile(t, StorageProfileArchiveV1, extra, kind)
			mode := uint32(1)
			if commitFault {
				mode = 12
			}
			var out tiOutcome
			var obs PairReadObservation
			var obsErr error
			var calls uint32
			_, largeErr := fixtureLargeFault(s, mode, 8, []byte{99}, func() {
				obs, obsErr = FixturePairReadObservation(s, nil, func() {
					out = thcRunImage(s, o, tag, newRaw, 8, recs, nil)
				})
				calls = fixtureLargeNativeCalls()
			})
			mustEnvironment(t, errors.Join(largeErr, obsErr))
			if commitFault {
				thcAssertCommitNew(t, out.r)
			} else {
				out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
				mustEnvironment(t, out.r.err)
			}
			return readSignature{obs: obs, calls: calls}
		}
		for _, tag := range []uint8{3, 4} {
			for _, crossing := range []bool{false, true} {
				sig0 := measure(tag, crossing, false)
				sigK := measure(tag, crossing, true)
				if sig0 != sigK || sig0.calls == 0 {
					t.Fatalf("tag %d crossing=%v read set varied: K=0=%+v K>0=%+v", tag, crossing, sig0, sigK)
				}
			}
			for _, probe := range []struct {
				mode uint32
				rank uint8
			}{{29, 0}, {20, 2}, {20, 7}} {
				kind, recs := tagSetup(tag, 0x92+byte(probe.rank))
				s, o, newRaw := thcSeedNewProfile(t, StorageProfileArchiveV1, extraMuts(), kind)
				var out tiOutcome
				ev, err := fixtureLargeFault(s, probe.mode, probe.rank, thcMetaKey(0x10, 99), func() {
					out = thcRunImage(s, o, tag, newRaw, 8, recs, nil)
				})
				mustEnvironment(t, err)
				if ev.gets != 0 {
					t.Fatalf("tag %d mode %d rank %d prefix gets = %d, want 0", tag, probe.mode, probe.rank, ev.gets)
				}
				thcAssertCommitNew(t, out.r)
			}
		}
	})

	t.Run("concurrent Authority mutation between initial inspection and owned clone rejected cleanly", func(t *testing.T) {
		intent := &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x55}}
		altComplete := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{2}, intent))
		altValidPayload := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{3}, intent))
		altWrongIntent := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, &TreeSourceIntentV1{Kind: TreeSourceIntentImageV1, Payload: []byte{0x66}}))
		retryRaw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{4}, intent))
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
			{"post_clone_semantic_intent_same_digest", true, true, true, altWrongIntent},
			{"post_clone_semantic_valid_same_len", true, false, true, altValidPayload},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, o, old02 := thcSeedStore(t, StorageProfileArchiveV1, []byte{1}, intent, nil)
				raw := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressPartialV1, []byte{2}, intent))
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
		_, evID := thcEvidenceLit(t, dbID)
		runWithUnrelated := func(count int) (PairReadObservation, *Store, string, []Mutation) {
			extra := []Mutation{
				{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x10, 99), AfterKind: AfterLiteral, Literal: make([]byte, 16)},
				{DBI: TreeSchemaV1DBIs()[0], Key: thcMetaKey(0x11, 99), AfterKind: AfterLiteral, Literal: thcBindingLit(t, dbID, [32]byte{0xdd}, 1, TreeOriginalCurrentV1, evID)},
			}
			for i := range count {
				hdr, h := thcHeaderAndHash(0xa0 + byte(i))
				extra = append(extra,
					Mutation{DBI: TreeSchemaV1DBIs()[3], Key: h[:], AfterKind: AfterLiteral, Literal: hdr},
					Mutation{DBI: TreeSchemaV1DBIs()[4], Key: h[:], AfterKind: AfterLiteral, Literal: thcBodyForHeader(hdr, 8)},
				)
			}
			extra = thcSortMuts(extra)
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
			ce, ok := any(out.r.err).(*CommitError)
			if !ok || ce.Truth != tc.want {
				t.Fatalf("got err %T (%v), want *CommitError with Truth=%d", out.r.err, out.r.err, tc.want)
			}
		})
	}
}

func TestTreeImageHistoryCompleteFixtureFaultBranches(t *testing.T) {
	dbID := [32]byte{7}
	t4Recs := thcTag4PrunedRecords(t, dbID, 0xac, []bool{true}, false)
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
			extra, recs, profile, kind := thcCaseSetup(tc.tag, 0xad, t4Recs, t4Extra)
			s, o, newRaw := thcSeedNewProfile(t, profile, extra, kind)
			var out tiOutcome
			_, err := fixtureLargeFault(s, tc.mode, tc.rank, tc.key, func() { out = thcRunImage(s, o, tc.tag, newRaw, 16, recs, nil) })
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
			extra, recs, profile, kind := thcCaseSetup(tc.tag, 0xae, t4Recs, t4Extra)
			s, _, newRaw := thcSeedNewProfile(t, profile, extra, kind)
			pub := thcPub(tc.tag, newRaw, 16, thcYieldRecs(recs, nil))
			st := treeImageStateV1{store: s, hc: true, hcTarget: thcTarget(profile), publication: &pub, authorityBytes: newRaw, limit: 131208}
			var secErr error
			_, err := fixtureLargeFault(s, 34, tc.rank, tc.key, func() {
				secErr = thcRunFixtureSection(s, func(section *treeSectionV1) error {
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
			extra, recs, profile, kind := thcCaseSetup(tc.tag, 0xa8, t4Recs, t4Extra)
			s, o, newRaw := thcSeedNewProfile(t, profile, extra, kind)
			var out tiOutcome
			_, err := fixtureLargeFault(s, 8, tc.rank, tc.key(recs), func() { out = thcRunImage(s, o, tc.tag, newRaw, 16, recs, nil) })
			mustEnvironment(t, err)
			ce := thcAssertCommitUnknown(t, out.r, true)
			treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
			tsConsumed(t, s, o, CommitTruthUnknown, out.r.err)
		})
	}

	t.Run("crossing readback Replay error, panic, and Goexit", func(t *testing.T) {
		for _, mode := range []string{"error", "goexit", "panic"} {
			s, o, newRaw := thcSeedNew(t, nil, TreeProgressPartialV1)
			recs := thcTag3Records(0xa6, 4, false)
			pass, boom := 0, errors.New("crossing readback replay failure")
			var out tiOutcome
			_, err := FixtureSelectedDamage(s, o, SelectedDamageCommitNew, 0, []byte{2}, func() {
				out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					return thcPub(3, newRaw, 8, func(r *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						if pass == 5 {
							switch mode {
							case "goexit":
								runtime.Goexit()
							case "panic":
								panic("crossing readback panic")
							default:
								return boom
							}
						}
						return thcYieldRecs(recs, nil)(r, yield)
					}), nil
				})
			})
			mustEnvironment(t, err)
			if mode == "goexit" || mode == "panic" {
				if out.returned {
					t.Fatalf("unexpected normal return for %s", mode)
				}
				if mode == "goexit" && out.recovered != nil {
					t.Fatalf("unexpected recover on goexit: %v", out.recovered)
				}
				if mode == "panic" && out.recovered != "crossing readback panic" {
					t.Fatalf("recovered = %v, want crossing readback panic", out.recovered)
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
		res := thcCommitCrossingSection(t, s, 3, StorageProfileArchiveV1, thcTag3Records(0xa9, 4, false), newRaw, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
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

	checkCount := func(s *Store, old treeOldV1, maxKey, limit uint64) ([4]uint64, error) {
		amended, ok := old.(*treeAmendedV1)
		if !ok {
			return [4]uint64{}, errors.New("unexpected treeOldV1 type")
		}
		return treeCountReversePairV1(amended.old, s.dbis, 3, 4, maxKey, nil, limit)
	}
	t.Run("out-of-order cursor key below seek fails prefix count with LocalInvariant", func(t *testing.T) {
		s, _, _, _ := thcSeedStore(t, StorageProfilePrunedV1, []byte{1}, nil, nil)
		treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x11}), thcHeightVal(1))
		var checkErr error
		_, err := fixtureLargeFault(s, 26, 7, []byte{0}, func() {
			checkErr = fixtureTreeOldV1(s, func(old treeOldV1) error {
				_, e := checkCount(s, old, 0, math.MaxUint64)
				return e
			})
		})
		mustEnvironment(t, err)
		treeNativeError(t, checkErr, operationUpdate, EngineLocalInvariant, codeProblem, "mdbx_get returned invalid result shape", nil)
	})

	t.Run("oversized key length above maxKey inside and outside prefix fails with LocalInvariant", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			key  []byte
		}{
			{"inside targetCur prefix", thcRank2Key(3, 77)},
			{"outside target prefixes", thcRank2Key(99, 1)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, o, newRaw := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
				treeNativeSeed(t, s, 2, tc.key, thcRank2Val([32]byte{0x77}, [32]byte{5}))
				recs := thcTag4PrunedRecords(t, dbID, 0xaa, []bool{false}, false)
				var out tiOutcome
				_, err := fixtureLargeFault(s, 27, 2, tc.key, func() { out = thcRunImage(s, o, 4, newRaw, 16, recs, nil) })
				mustEnvironment(t, err)
				thcAssertConsumedErr(t, s, o, out, UpdateStagePrewrite, EngineLocalInvariant, codeProblem, "mdbx_get returned invalid result shape")
			})
		}
	})

	t.Run("checkPrunedReverseCountsV1 write count error propagates before old scan", func(t *testing.T) {
		s, _, newRaw := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
		recs := thcTag4PrunedRecords(t, dbID, 0xbc, []bool{false}, false)
		pub := thcPub(4, newRaw, 16, thcYieldRecs(recs, nil))
		st := treeImageStateV1{store: s, hc: true, hcTarget: thcTarget(StorageProfilePrunedV1), maxKey: 2022, publication: &pub, authorityBytes: newRaw}
		var gotErr error
		mustEnvironment(t, thcRunFixtureSection(s, func(sec *treeSectionV1) error {
			sec.pairReadLimit, st.section = 131208, sec
			if !st.runHCPassV1(&treePublicEntryV1{store: s, old: sec.old}, 1) {
				return errors.New("write pass failed")
			}
			sec.pairReadLimit = 4
			gotErr = sec.checkPrunedReverseCountsV1(3, 4, st.maxKey, 1, false, "diag")
			return nil
		}))
		if !errors.Is(gotErr, errOperationReservationCapacity) {
			t.Fatalf("got err %v, want %v", gotErr, errOperationReservationCapacity)
		}
	})

	for _, tc := range []struct {
		name  string
		limit uint64
		seed  func(*testing.T, *Store)
	}{
		{"key budget", 4, func(t *testing.T, s *Store) { treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x11}), thcHeightVal(1)) }},
		{"simultaneous seek budget", 66, func(t *testing.T, s *Store) {
			treeNativeSeed(t, s, 2, append(thcRank2Key(3, 79), make([]byte, 49)...), make([]byte, 104))
		}},
		{"live seek plus next key budget", 131, func(t *testing.T, s *Store) {
			treeNativeSeed(t, s, 2, append(thcRank2Key(3, 79), make([]byte, 49)...), make([]byte, 104))
			treeNativeSeed(t, s, 2, append(thcRank2Key(5, 1), make([]byte, 50)...), make([]byte, 104))
		}},
	} {
		t.Run("prefix count tight "+tc.name+" returns EngineCapacity", func(t *testing.T) {
			s, _, _, _ := thcSeedStore(t, StorageProfilePrunedV1, []byte{1}, nil, nil)
			tc.seed(t, s)
			checkErr := fixtureTreeOldV1(s, func(old treeOldV1) error {
				_, e := checkCount(s, old, 1024, tc.limit)
				return e
			})
			if !errors.Is(checkErr, errOperationReservationCapacity) {
				t.Fatalf("got err %v, want %v", checkErr, errOperationReservationCapacity)
			}
		})
	}
	t.Run("prefix count succeeds at exact simultaneous k+seek and liveSeek+next bounds", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			limit uint64
			seed  func(*Store)
		}{
			{"single 65-byte key exact 131", 131, func(s *Store) {
				treeNativeSeed(t, s, 2, append(thcRank2Key(3, 79), make([]byte, 49)...), make([]byte, 104))
			}},
			{"65-byte key plus 66-byte next key exact 132", 132, func(s *Store) {
				treeNativeSeed(t, s, 2, append(thcRank2Key(3, 79), make([]byte, 49)...), make([]byte, 104))
				treeNativeSeed(t, s, 2, append(thcRank2Key(5, 1), make([]byte, 50)...), make([]byte, 104))
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, _, _ := thcSeedStore(t, StorageProfilePrunedV1, []byte{1}, nil, nil)
				tc.seed(s)
				var counts [4]uint64
				checkErr := fixtureTreeOldV1(s, func(old treeOldV1) error {
					var e error
					counts, e = checkCount(s, old, 1024, tc.limit)
					return e
				})
				mustEnvironment(t, checkErr)
				if counts[0] != 1 {
					t.Fatalf("counts = %v, want targetCur rank 2 = 1", counts)
				}
			})
		}
		if err := treeCoverSumV1(nil, math.MaxUint64, 1, math.MaxUint64); !errors.Is(err, errOperationReservationCapacity) {
			t.Fatalf("overflow sum err = %v, want %v", err, errOperationReservationCapacity)
		}
	})

	t.Run("65-byte rank 2 key exercises long-key seek advance and fails prewrite verify in Tag 4 PRUNED", func(t *testing.T) {
		s, o, newRaw := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
		treeNativeSeed(t, s, 2, append(thcRank2Key(3, 79), make([]byte, 49)...), make([]byte, 104))
		var out tiOutcome
		obs, obsErr := FixturePairReadObservation(s, nil, func() {
			out = thcRunImage(s, o, 4, newRaw, 16, thcTag4PrunedRecords(t, dbID, 0xab, []bool{false}, false), nil)
		})
		mustEnvironment(t, obsErr)
		if obs.Writes != 0 {
			t.Fatalf("prewrite refusal performed %d writes, want 0", obs.Writes)
		}
		thcAssertConsumedErr(t, s, o, out, UpdateStagePrewrite, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch")
	})

	t.Run("maxKey trailing 0xfe and 0xff keys visit exact successor and fail Tag 4 PRUNED prewrite and crossing readback", func(t *testing.T) {
		maxKey := int(limitsForPage(environmentConfig().PageSize).maxKey)
		feMax := bytes.Repeat([]byte{0xff}, maxKey)
		binary.BigEndian.PutUint64(feMax[:8], 3)
		feMax[len(feMax)-1] = 0xfe
		ffMax := bytes.Repeat([]byte{0xff}, maxKey)
		binary.BigEndian.PutUint64(ffMax[:8], 3)

		var buf [64]byte
		seekAfterFE, liveAfterFE, err := treeReverseSeekV1(&buf, feMax, 8, uint64(maxKey), nil, math.MaxUint64)
		if err != nil || liveAfterFE != uint64(maxKey) || !bytes.Equal(seekAfterFE, ffMax) {
			t.Fatalf("seek after 0xfe maxKey = (%x, live=%d, %v), want exact ffMax", seekAfterFE, liveAfterFE, err)
		}
		seekAfterFF, liveAfterFF, err := treeReverseSeekV1(&buf, ffMax, 8, uint64(maxKey), nil, math.MaxUint64)
		if err != nil || liveAfterFF != 0 || seekAfterFF != nil {
			t.Fatalf("seek after 0xff maxKey = (%x, live=%d, %v), want (nil, 0, nil)", seekAfterFF, liveAfterFF, err)
		}
		carryMax := make([]byte, maxKey)
		binary.BigEndian.PutUint64(carryMax[:8], 3)
		carryMax[maxKey-3], carryMax[maxKey-2], carryMax[maxKey-1] = 0x01, 0xff, 0xff
		seekCarry, liveCarry, err := treeReverseSeekV1(&buf, carryMax, 8, uint64(maxKey), nil, math.MaxUint64)
		wantCarry := bytes.Clone(carryMax[:maxKey-2])
		wantCarry[len(wantCarry)-1] = 0x02
		if err != nil || len(seekCarry) != maxKey-2 || liveCarry != uint64(maxKey-2) || !bytes.Equal(seekCarry, wantCarry) {
			t.Fatalf("seek carry maxKey = (%x, len=%d, live=%d, %v), want (%x, %d, %d, nil)", seekCarry, len(seekCarry), liveCarry, err, wantCarry, maxKey-2, maxKey-2)
		}

		sBoth, _, _, _ := thcSeedStore(t, StorageProfilePrunedV1, []byte{1}, nil, nil)
		treeNativeSeed(t, sBoth, 2, feMax, make([]byte, 104))
		treeNativeSeed(t, sBoth, 2, ffMax, make([]byte, 104))
		var counts [4]uint64
		countErr := fixtureTreeOldV1(sBoth, func(old treeOldV1) error {
			var e error
			counts, e = checkCount(sBoth, old, uint64(maxKey), math.MaxUint64)
			return e
		})
		mustEnvironment(t, countErr)
		if counts != [4]uint64{2, 0, 0, 0} {
			t.Fatalf("feMax + ffMax counts = %v, want [2 0 0 0]", counts)
		}

		nonFFMax := make([]byte, maxKey)
		binary.BigEndian.PutUint64(nonFFMax[:8], 3)
		nonFFMax[len(nonFFMax)-1] = 0x55
		largeVal := make([]byte, 70_000)
		for _, tc := range []struct {
			name string
			seed func(*testing.T, *Store)
		}{
			{"maxKey non-ff suffix rank 2", func(t *testing.T, s *Store) { treeNativeSeed(t, s, 2, nonFFMax, make([]byte, 104)) }},
			{"maxKey 0xfe and 0xff suffix rank 2", func(t *testing.T, s *Store) {
				treeNativeSeed(t, s, 2, feMax, make([]byte, 104))
				treeNativeSeed(t, s, 2, ffMax, make([]byte, 104))
			}},
			{"70KB extra value rank 2", func(t *testing.T, s *Store) { treeNativeSeed(t, s, 2, thcRank2Key(3, 77), largeVal) }},
			{"70KB extra value rank 7", func(t *testing.T, s *Store) { treeNativeSeed(t, s, 7, thcRank7Key(3, [32]byte{0x11}), largeVal) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sP2, oP2, newRaw := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
				tc.seed(t, sP2)
				out := thcRunImage(sP2, oP2, 4, newRaw, 16, thcTag4PrunedRecords(t, dbID, 0xaf, []bool{false}, false), nil)
				thcAssertConsumedErr(t, sP2, oP2, out, UpdateStagePrewrite, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch")
				sP5, _, _ := thcSeedNewProfile(t, StorageProfilePrunedV1, nil, TreeProgressCompleteV1)
				tc.seed(t, sP5)
				_ = thcAssertCommitUnknown(t, thcCommitCrossingSection(t, sP5, 4, StorageProfilePrunedV1, thcTag4PrunedRecords(t, dbID, 0xb0, []bool{false}, false), newRaw, nil), false)
			})
		}
	})
}
