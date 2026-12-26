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

func thcTag4SealLimit(profile StorageProfileV1) uint64 {
	if profile == StorageProfileArchiveV1 {
		return 2*Initial148MaxBlockBytes + imageRangeWindowBytesV1
	}
	return imageRangeWindowBytesV1
}

func thcCommitCrossingSection(t *testing.T, s *Store, tag uint8, profile StorageProfileV1, recs []treeImageRecordLaw, newRaw []byte, wrapOps func(treeImageReadOpsV1) treeImageReadOpsV1) tsResult {
	t.Helper()
	return thcCommitCrossingSectionMode(t, s, tag, profile, recs, newRaw, 12, 131208, nil, wrapOps)
}

func thcCommitCrossingSectionMode(t *testing.T, s *Store, tag uint8, profile StorageProfileV1, recs []treeImageRecordLaw, newRaw []byte, mode uint32, limit uint64, beforeCommit func(*treeSectionV1) error, wrapOps func(treeImageReadOpsV1) treeImageReadOpsV1) tsResult {
	t.Helper()
	recLimit := uint64(len(recs))
	if recLimit == 0 {
		recLimit = 16
	}
	pub := thcPub(tag, newRaw, recLimit, thcYieldRecs(recs, nil))
	st := treeImageStateV1{
		store: s, hc: true, hcTarget: thcTarget(profile),
		maxKey:      uint64(limitsForPage(environmentConfig().PageSize).maxKey),
		publication: &pub, authorityBytes: newRaw, limit: limit,
	}
	result := tsResult{index: -1}
	var secErr error
	_, err := fixtureLargeFault(s, mode, 0, []byte{2}, func() {
		secErr = thcRunFixtureSection(s, func(section *treeSectionV1) error {
			section.pairReadLimit, st.section = limit, section
			entry := &treePublicEntryV1{store: s, old: section.old}
			if !st.runHCPassV1(entry, 1) {
				return nil
			}
			if beforeCommit != nil {
				if err := beforeCommit(section); err != nil {
					return err
				}
			}
			section.commitImageV1(&st.commitBox, func(ops treeImageReadOpsV1) (CommitTruth, treeUnwindV1, error) {
				if wrapOps != nil {
					ops = wrapOps(ops)
				}
				return st.runHCTruthPassV1(entry, ops)
			})
			st.outcome = st.commitBox.outcome
			return nil
		})
		result.truth, result.stage, result.err = thcApplySectionOutcome(s, &st)
	})
	mustEnvironment(t, errors.Join(err, secErr))
	return result
}

func thcAssertCommitErr(t *testing.T, res tsResult, wantTruth CommitTruth, wantReadbackIO bool) *CommitError {
	t.Helper()
	res.tuple(t, wantTruth, UpdateStageCommitMayHaveCrossed, -1)
	ce, ok := any(res.err).(*CommitError)
	if !ok || ce.Truth != wantTruth {
		t.Fatalf("got err %T (%v), want *CommitError(Truth=%d)", res.err, res.err, wantTruth)
	}
	treeNativeError(t, ce.Cause, operationUpdate, EngineCapacity, codeENOSPC, expectedNativeDiagnostic(codeENOSPC), nil)
	if wantReadbackIO {
		treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, codeEIO, expectedNativeDiagnostic(codeEIO), nil)
	} else if ce.ReadbackCause != nil {
		t.Fatalf("ReadbackCause = %v, want nil", ce.ReadbackCause)
	}
	return ce
}

// thcAssertTag3ZeroPrefixCounts checks exact native transaction, GET, pull, and total call counts for Tag 3.
func thcAssertTag3ZeroPrefixCounts(t *testing.T, commitFault bool, state storeState, obs PairReadObservation, sdEv SelectedDamageEvidence, largeEv fixtureLargeEvidence, calls uint32) {
	t.Helper()
	type counts struct {
		txns     [6]uint64
		state    storeState
		io       [4]uint64
		node     [2]uint64
		oldGets  [8]uint64
		oldPulls [8]uint64
	}
	got := counts{
		txns:     [6]uint64{sdEv.BeginOld, sdEv.BeginWrite, sdEv.BeginRead, sdEv.Commits, uint64(largeEv.commits), uint64(largeEv.aborts)},
		state:    state,
		io:       [4]uint64{obs.Gets, obs.Writes, sdEv.Deletes, sdEv.ReadGets},
		node:     [2]uint64{sdEv.NodeGets, sdEv.NodePulls},
		oldGets:  sdEv.OldGets,
		oldPulls: sdEv.OldPulls,
	}
	want := counts{
		txns:    [6]uint64{1, 1, 0, 1, 0, 1},
		state:   storeOPEN,
		io:      [4]uint64{40, 8, 1, 0},
		oldGets: [8]uint64{5, 0, 4, 2, 2, 0, 0, 4},
	}
	nonPrefixCalls := sdEv.BeginOld + sdEv.BeginWrite + sdEv.Commits + uint64(largeEv.aborts) + obs.Gets + obs.Writes
	if commitFault {
		want = counts{
			txns:    [6]uint64{1, 1, 1, 0, 1, 1},
			state:   storeCLOSED,
			io:      [4]uint64{63, 8, 1, 15},
			oldGets: [8]uint64{7, 0, 6, 3, 3, 0, 0, 6},
		}
		// Consumed CommitError closes the MDBX environment once via mdbx_env_close_ex.
		nonPrefixCalls = sdEv.BeginOld + sdEv.BeginWrite + 2*sdEv.BeginRead + uint64(largeEv.commits) + uint64(largeEv.aborts) + 1 + obs.Gets + obs.Writes
	}
	if got != want {
		t.Fatalf("tag 3 crossing=%v counts = %+v, want %+v", commitFault, got, want)
	}
	if uint64(calls) != nonPrefixCalls {
		t.Fatalf("tag 3 crossing=%v native calls = %d, non-prefix = %d (prefix calls = %d)", commitFault, calls, nonPrefixCalls, int64(calls)-int64(nonPrefixCalls))
	}
}

// thcAssertPreFinalNativeCounts checks exact pre-final write, transaction, GET, pull, and non-prefix call counts.
func thcAssertPreFinalNativeCounts(t *testing.T, state storeState, obs PairReadObservation, sdEv SelectedDamageEvidence, largeEv fixtureLargeEvidence, calls uint32) {
	t.Helper()
	if obs.Writes != 5 || sdEv.Deletes != 1 {
		t.Fatalf("write pass did not complete Authority 0x02 tail before final verification: obs=%+v sd=%+v", obs, sdEv)
	}
	type counts struct {
		txns     [5]uint64
		state    storeState
		gets     [4]uint64
		oldGets  [8]uint64
		oldPulls [8]uint64
	}
	got := counts{
		txns:     [5]uint64{sdEv.BeginOld, sdEv.BeginWrite, uint64(largeEv.aborts), sdEv.Commits, sdEv.BeginRead},
		state:    state,
		gets:     [4]uint64{obs.Gets, sdEv.NodeGets, sdEv.ReadGets, sdEv.NodePulls},
		oldGets:  sdEv.OldGets,
		oldPulls: sdEv.OldPulls,
	}
	want := counts{
		txns:    [5]uint64{1, 1, 1, 0, 0},
		state:   storeCLOSED,
		gets:    [4]uint64{23, 0, 0, 0},
		oldGets: [8]uint64{12},
	}
	if got != want {
		t.Fatalf("pre-final native counts = %+v, want %+v", got, want)
	}
	// Consumed abort also closes the MDBX environment once via mdbx_env_close_ex.
	nonPrefixCalls := sdEv.BeginOld + 2*sdEv.BeginWrite + uint64(largeEv.aborts) + 1 + obs.Gets + obs.Writes
	if uint64(calls) != nonPrefixCalls {
		t.Fatalf("pre-final native calls = %d, non-prefix = %d (prefix calls = %d)", calls, nonPrefixCalls, int64(calls)-int64(nonPrefixCalls))
	}
}

// thcSeedSecondOrderedArchiveQuartet seeds a second ARCHIVE quartet and shared header/body and returns the two hashes in ascending byte order.
func thcSeedSecondOrderedArchiveQuartet(t *testing.T, b *thcTag4Base) ([32]byte, [32]byte) {
	t.Helper()
	hdr2, h2 := thcHeaderAndHash(0x23)
	body2 := thcBodyForHeader(hdr2, 64)
	if h2 == b.archiveHsh {
		t.Fatal("second ARCHIVE block hash collided with base hash")
	}
	r2Val := thcRank2ValWith(h2, b.archiveHsh, thcWork(2))
	mustEnvironment(t, FixtureSeedRawRow(b.s, 2, thcRank2Key(3, 2), r2Val))
	mustEnvironment(t, FixtureSeedRawRow(b.s, 2, thcRank2Key(4, 2), r2Val))
	mustEnvironment(t, FixtureSeedRawRow(b.s, 7, thcRank7Key(3, h2), thcHeightVal(2)))
	mustEnvironment(t, FixtureSeedRawRow(b.s, 7, thcRank7Key(4, h2), thcHeightVal(2)))
	mustEnvironment(t, FixtureSeedRawRow(b.s, 3, h2[:], hdr2))
	mustEnvironment(t, FixtureSeedRawRow(b.s, 4, h2[:], body2))
	firstHash, secondHash := b.archiveHsh, h2
	if bytes.Compare(secondHash[:], firstHash[:]) < 0 {
		firstHash, secondHash = secondHash, firstHash
	}
	return firstHash, secondHash
}

type thcMissingRank7Trace struct {
	firstRank3, firstRank4   int
	skippedFirst             int
	secondRank3, secondRank4 int
	firstBeforeSkip          bool
	skipBeforeSecond         bool
}

func (tr *thcMissingRank7Trace) recordSkip() {
	if tr.firstRank3 == 1 && tr.firstRank4 == 1 && tr.skippedFirst == 0 {
		tr.firstBeforeSkip = true
	}
	tr.skippedFirst++
}

func (tr *thcMissingRank7Trace) wrapNext(curPrefix []byte, firstHash [32]byte, base treeImageMergeNextV1) treeImageMergeNextV1 {
	return func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
		k, ok, err := base(rank, prefix, seek, limit)
		if err != nil || !ok || rank != 7 || !bytes.Equal(prefix, curPrefix) {
			return k, ok, err
		}
		if len(k) == 40 && bytes.Equal(k[8:], firstHash[:]) {
			tr.recordSkip()
			return base(rank, prefix, append(bytes.Clone(k), 0), limit)
		}
		return k, ok, err
	}
}

func (tr *thcMissingRank7Trace) noteFirst(rank uint8) {
	if rank == 3 {
		tr.firstRank3++
	} else if rank == 4 {
		tr.firstRank4++
	}
}

func (tr *thcMissingRank7Trace) noteSecond(rank uint8, withRank4IO bool) error {
	if rank == 3 {
		if tr.skippedFirst == 1 && tr.secondRank3 == 0 {
			tr.skipBeforeSecond = true
		}
		tr.secondRank3++
	} else if rank == 4 {
		tr.secondRank4++
		if withRank4IO {
			return nativeError(operationUpdate, codeEIO)
		}
	}
	return nil
}

func (tr *thcMissingRank7Trace) wrapOldEqual(firstHash, secondHash [32]byte, withRank4IO bool, base func(DBI, []byte, uint64) (bool, error)) func(DBI, []byte, uint64) (bool, error) {
	return func(dbi DBI, key []byte, limit uint64) (bool, error) {
		if bytes.Equal(key, firstHash[:]) {
			tr.noteFirst(dbi.Rank)
		} else if bytes.Equal(key, secondHash[:]) {
			if err := tr.noteSecond(dbi.Rank, withRank4IO); err != nil {
				return false, err
			}
		}
		return base(dbi, key, limit)
	}
}

func thcSeedUnrelatedGeneration(t *testing.T, s *Store) {
	t.Helper()
	utxoKey, err := UTXOKey(99, [32]byte{0xee}, 0)
	mustEnvironment(t, err)
	utxoVal, err := (UTXOValue{Value: 10, CreationHeight: 1, CovenantData: make([]byte, 69)}).Encode()
	mustEnvironment(t, err)
	leafKey, err := TreeNodeKey(99, TreeNodeIDV1{Kind: TreeNodeLeafV1, Depth: 288, RoutingKey: [36]byte{0xee}})
	mustEnvironment(t, err)
	_, h99 := thcHeaderAndHash(0xee)
	mustEnvironment(t, FixtureSeedRawRow(s, 1, utxoKey, utxoVal))
	mustEnvironment(t, FixtureSeedRawRow(s, 8, leafKey, bytes.Repeat([]byte{0x52}, 32)))
	mustEnvironment(t, FixtureSeedRawRow(s, 2, thcRank2Key(99, 1), thcRank2Val(h99, [32]byte{5})))
	mustEnvironment(t, FixtureSeedRawRow(s, 7, thcRank7Key(99, h99), thcHeightVal(1)))
}

func thcSeedUnrelatedSharedPair(t *testing.T, s *Store) {
	t.Helper()
	hdr, hUnref := thcHeaderAndHash(0xef)
	body := thcBodyForHeader(hdr, 64)
	mustEnvironment(t, FixtureSeedRawRow(s, 3, bytes.Clone(hUnref[:]), hdr))
	mustEnvironment(t, FixtureSeedRawRow(s, 4, bytes.Clone(hUnref[:]), body))
}

func thcNewSeededPrunedTag4Base(t *testing.T, dbID [32]byte) thcTag4Base {
	t.Helper()
	_, genHash := thcGenesisHeader()
	recs := thcTag4PrunedRecords(t, dbID, 0x22, []bool{true}, true)
	if !bytes.Equal(recs[5].rows[0].key, genHash[:]) {
		t.Fatalf("PRUNED genesis header key = %x, want %x", recs[5].rows[0].key, genHash[:])
	}
	hdrRow := recs[5].rows[0]
	extra := append(thcQuartetMuts(recs[4].rows), Mutation{
		DBI: hdrRow.dbi, Key: hdrRow.key, AfterKind: AfterLiteral, Literal: hdrRow.literal,
	})
	s, path, o, oldRaw := thcSeedStore(t, StorageProfilePrunedV1, []byte{1}, nil, nil)
	newRaw := thcAuthRaw(t, StorageProfilePrunedV1, TreeProgressCompleteV1, []byte{2}, nil)
	utxoKey3, err := UTXOKey(3, [32]byte{1}, 0)
	mustEnvironment(t, err)
	utxoKey4, err := UTXOKey(4, [32]byte{1}, 0)
	mustEnvironment(t, err)
	utxoVal, err := (UTXOValue{Value: 10, CreationHeight: 1, CovenantData: make([]byte, 69)}).Encode()
	mustEnvironment(t, err)
	leafID := TreeNodeIDV1{Kind: TreeNodeLeafV1, Depth: 288, RoutingKey: [36]byte{1}}
	leafKey3, err := TreeNodeKey(3, leafID)
	mustEnvironment(t, err)
	leafKey4, err := TreeNodeKey(4, leafID)
	mustEnvironment(t, err)
	b := thcTag4Base{
		s: s, path: path, o: o, oldRaw: bytes.Clone(oldRaw), newRaw: bytes.Clone(newRaw),
		recs: recs, limit: uint64(len(recs)),
		utxoKeys: [2][]byte{utxoKey3, utxoKey4}, utxoVal: utxoVal,
		leafKeys: [2][]byte{leafKey3, leafKey4}, leafVal: bytes.Repeat([]byte{0x41}, 32),
		populated: true, profile: StorageProfilePrunedV1,
	}
	thcPopulateTag4Base(t, &b)
	for _, m := range extra {
		mustEnvironment(t, FixtureSeedRawRow(b.s, m.DBI.Rank, bytes.Clone(m.Key), bytes.Clone(m.Literal)))
	}
	return b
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

	t.Run("Tag 4 final verification rejects mutated writer LAG leaf, ARCHIVE header, or ARCHIVE body last byte while positive twins pass", func(t *testing.T) {
		dbis := TreeSchemaV1DBIs()
		maxKey := uint64(limitsForPage(environmentConfig().PageSize).maxKey)
		runFinalVerify := func(t *testing.T, profile StorageProfileV1, mutate func(*treeSectionV1, *thcTag4Base) error) (thcTag4Base, treeImageStateV1, bool, SelectedDamageEvidence, error) {
			t.Helper()
			b := thcNewTag4Base(t, profile, true)
			limit := thcTag4SealLimit(profile)
			pub := thcPub(4, b.newRaw, b.limit, thcYieldRecs(b.recs, nil))
			st := treeImageStateV1{
				store: b.s, hc: true, hcTarget: thcTarget(profile),
				maxKey: maxKey, publication: &pub, authorityBytes: b.newRaw, limit: limit,
			}
			passed := false
			var secErr error
			sdEv, sdErr := FixtureSelectedDamage(b.s, b.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
				secErr = thcRunFixtureSection(b.s, func(section *treeSectionV1) error {
					section.pairReadLimit, st.section = limit, section
					entry := &treePublicEntryV1{store: b.s, old: section.old}
					if !st.runHCPassV1(entry, 1) {
						return errors.New("write pass failed unexpectedly")
					}
					if mutate != nil {
						if err := mutate(section, &b); err != nil {
							return err
						}
					}
					passed = st.runHCPassV1(entry, 2)
					return nil
				})
			})
			return b, st, passed, sdEv, errors.Join(sdErr, secErr)
		}
		for _, tc := range []struct {
			name    string
			profile StorageProfileV1
			mutate  func(*treeSectionV1, *thcTag4Base) error
		}{
			{"pruned mutated writer LAG leaf", StorageProfilePrunedV1, func(sec *treeSectionV1, b *thcTag4Base) error {
				mod := bytes.Clone(b.leafVal)
				mod[len(mod)-1] ^= 0xff
				return sec.writeImageTargetV1(dbis[8], b.leafKeys[1], mod, true, true)
			}},
			{"archive mutated writer LAG leaf", StorageProfileArchiveV1, func(sec *treeSectionV1, b *thcTag4Base) error {
				mod := bytes.Clone(b.leafVal)
				mod[len(mod)-1] ^= 0xff
				return sec.writeImageTargetV1(dbis[8], b.leafKeys[1], mod, true, true)
			}},
			{"archive mutated writer header last byte", StorageProfileArchiveV1, func(sec *treeSectionV1, b *thcTag4Base) error {
				mod := bytes.Clone(b.archiveHdr)
				mod[len(mod)-1] ^= 0xff
				return sec.writeImageTargetV1(dbis[3], bytes.Clone(b.archiveHsh[:]), mod, true, true)
			}},
			{"archive mutated writer body last byte", StorageProfileArchiveV1, func(sec *treeSectionV1, b *thcTag4Base) error {
				mod := bytes.Clone(b.archiveBdy)
				mod[len(mod)-1] ^= 0xff
				return sec.writeImageTargetV1(dbis[4], bytes.Clone(b.archiveHsh[:]), mod, true, true)
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b, st, passed, sdEv, runErr := runFinalVerify(t, tc.profile, tc.mutate)
				if passed {
					t.Fatal("mutated writer image passed final verification")
				}
				truth, stage, applyErr := thcApplySectionOutcome(b.s, &st)
				res := tsResult{truth: truth, stage: stage, index: -1, err: applyErr}
				res.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
				treeNativeError(t, applyErr, operationUpdate, EngineStateMismatch, codeProblem, "final update image mismatch", nil)
				thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthOld, applyErr)
				mustEnvironment(t, runErr)
				if sdEv.Commits != 0 || sdEv.BeginRead != 0 || sdEv.Faults != 0 {
					t.Fatalf("unexpected commit or readback on final verify abort: %+v", sdEv)
				}

				bPos, stPos, passedPos, sdEvPos, posErr := runFinalVerify(t, tc.profile, nil)
				if !passedPos || stPos.outcome.primary != nil {
					t.Fatalf("unchanged positive twin = (passed=%v, primary=%v), want (true, nil)", passedPos, stPos.outcome.primary)
				}
				thcAssertOpenSentinel(t, bPos.s, bPos.o)
				mustEnvironment(t, posErr)
				if sdEvPos.Commits != 0 || sdEvPos.BeginRead != 0 || sdEvPos.Faults != 0 {
					t.Fatalf("unexpected commit or readback on positive twin: %+v", sdEvPos)
				}
			})
		}
	})

	t.Run("Tag 4 writer final verification reports first mismatch before later native IO error", func(t *testing.T) {
		dbis := TreeSchemaV1DBIs()
		maxKey := uint64(limitsForPage(environmentConfig().PageSize).maxKey)
		utxo0Key, err := UTXOKey(3, [32]byte{0}, 0)
		mustEnvironment(t, err)
		utxo2Key, err := UTXOKey(3, [32]byte{2}, 0)
		mustEnvironment(t, err)
		ffMax := bytes.Repeat([]byte{0xff}, int(maxKey))
		binary.BigEndian.PutUint64(ffMax[:8], 3)

		runWithLateEIO := func(t *testing.T, preSeed func(*testing.T, *thcTag4Base), mutate func(*treeSectionV1, *thcTag4Base) error, eioRank uint8, eioKey func(*thcTag4Base) []byte) (thcTag4Base, treeImageStateV1, bool, fixtureLargeEvidence, error) {
			t.Helper()
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			if preSeed != nil {
				preSeed(t, &b)
			}
			limit := thcTag4SealLimit(StorageProfileArchiveV1)
			pub := thcPub(4, b.newRaw, b.limit, thcYieldRecs(b.recs, nil))
			st := treeImageStateV1{
				store: b.s, hc: true, hcTarget: thcTarget(StorageProfileArchiveV1),
				maxKey: maxKey, publication: &pub, authorityBytes: b.newRaw, limit: limit,
			}
			passed := false
			var secErr error
			ev, largeErr := fixtureLargeFault(b.s, 28, eioRank, eioKey(&b), func() {
				secErr = thcRunFixtureSection(b.s, func(section *treeSectionV1) error {
					section.pairReadLimit, st.section = limit, section
					entry := &treePublicEntryV1{store: b.s, old: section.old}
					if !st.runHCPassV1(entry, 1) {
						return errors.New("write pass failed unexpectedly")
					}
					if mutate != nil {
						if err := mutate(section, &b); err != nil {
							return err
						}
					}
					passed = st.runHCPassV1(entry, 2)
					return nil
				})
			})
			return b, st, passed, ev, errors.Join(largeErr, secErr)
		}

		for _, tc := range []struct {
			name    string
			preSeed func(*testing.T, *thcTag4Base)
			mutate  func(*treeSectionV1, *thcTag4Base) error
			eioRank uint8
			eioKey  func(*thcTag4Base) []byte
		}{
			{
				"mutated LAG leaf precedes ARCHIVE rank 4 body EIO",
				nil,
				func(sec *treeSectionV1, b *thcTag4Base) error {
					mod := bytes.Clone(b.leafVal)
					mod[len(mod)-1] ^= 0xff
					return sec.writeImageTargetV1(dbis[8], b.leafKeys[1], mod, true, true)
				},
				4,
				func(b *thcTag4Base) []byte { return bytes.Clone(b.archiveHsh[:]) },
			},
			{
				"mutated ARCHIVE rank 3 header precedes rank 4 body EIO",
				nil,
				func(sec *treeSectionV1, b *thcTag4Base) error {
					mod := bytes.Clone(b.archiveHdr)
					mod[len(mod)-1] ^= 0xff
					return sec.writeImageTargetV1(dbis[3], bytes.Clone(b.archiveHsh[:]), mod, true, true)
				},
				4,
				func(b *thcTag4Base) []byte { return bytes.Clone(b.archiveHsh[:]) },
			},
			{
				"mutated ARCHIVE CURRENT rank 2 precedes rank 4 body EIO",
				nil,
				func(sec *treeSectionV1, b *thcTag4Base) error {
					mod := bytes.Clone(b.tag3Recs[1].rows[0].literal)
					mod[len(mod)-1] ^= 0xff
					return sec.writeImageTargetV1(dbis[2], b.tag3Recs[1].rows[0].key, mod, true, true)
				},
				4,
				func(b *thcTag4Base) []byte { return bytes.Clone(b.archiveHsh[:]) },
			},
			{
				"missing writer CURRENT rank 1 key precedes later rank 1 key EIO",
				func(t *testing.T, b *thcTag4Base) {
					mustEnvironment(t, FixtureSeedRawRow(b.s, 1, bytes.Clone(utxo2Key), bytes.Clone(b.utxoVal)))
				},
				func(sec *treeSectionV1, b *thcTag4Base) error {
					return sec.writeImageTargetV1(dbis[1], b.utxoKeys[0], nil, true, false)
				},
				1,
				func(*thcTag4Base) []byte { return bytes.Clone(utxo2Key) },
			},
			{
				"extra leading writer CURRENT rank 1 key precedes base rank 1 key EIO",
				nil,
				func(sec *treeSectionV1, b *thcTag4Base) error {
					return sec.writeImageTargetV1(dbis[1], bytes.Clone(utxo0Key), bytes.Clone(b.utxoVal), false, true)
				},
				1,
				func(b *thcTag4Base) []byte { return bytes.Clone(b.utxoKeys[0]) },
			},
			{
				"extra maxKey 0xff-filled writer CURRENT rank 1 key precedes ARCHIVE rank 4 body EIO",
				nil,
				func(sec *treeSectionV1, b *thcTag4Base) error {
					return sec.writeImageTargetV1(dbis[1], bytes.Clone(ffMax), bytes.Clone(b.utxoVal), false, true)
				},
				4,
				func(b *thcTag4Base) []byte { return bytes.Clone(b.archiveHsh[:]) },
			},
			{
				"extra maxKey 0xff-filled writer CURRENT rank 1 key precedes LAG rank 1 key EIO",
				nil,
				func(sec *treeSectionV1, b *thcTag4Base) error {
					return sec.writeImageTargetV1(dbis[1], bytes.Clone(ffMax), bytes.Clone(b.utxoVal), false, true)
				},
				1,
				func(b *thcTag4Base) []byte { return bytes.Clone(b.utxoKeys[1]) },
			},
			{
				"extra maxKey 0xff-filled writer ARCHIVE CURRENT rank 2 key precedes ARCHIVE rank 4 body EIO",
				nil,
				func(sec *treeSectionV1, b *thcTag4Base) error {
					return sec.writeImageTargetV1(dbis[2], bytes.Clone(ffMax), make([]byte, 104), false, true)
				},
				4,
				func(b *thcTag4Base) []byte { return bytes.Clone(b.archiveHsh[:]) },
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b, st, passed, ev, runErr := runWithLateEIO(t, tc.preSeed, tc.mutate, tc.eioRank, tc.eioKey)
				if passed {
					t.Fatal("mutated writer image passed final verification")
				}
				truth, stage, applyErr := thcApplySectionOutcome(b.s, &st)
				res := tsResult{truth: truth, stage: stage, index: -1, err: applyErr}
				res.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
				treeNativeError(t, applyErr, operationUpdate, EngineStateMismatch, codeProblem, "final update image mismatch", nil)
				thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthOld, applyErr)
				mustEnvironment(t, runErr)
				if ev.gets != 0 {
					t.Fatalf("late EIO get count after earlier mismatch = %d, want 0", ev.gets)
				}

				bCtrl, stCtrl, passedCtrl, ctrlEv, ctrlRunErr := runWithLateEIO(t, tc.preSeed, nil, tc.eioRank, tc.eioKey)
				if passedCtrl {
					t.Fatal("unchanged control with armed EIO passed final verification")
				}
				ctrlTruth, ctrlStage, ctrlErr := thcApplySectionOutcome(bCtrl.s, &stCtrl)
				ctrlRes := tsResult{truth: ctrlTruth, stage: ctrlStage, index: -1, err: ctrlErr}
				ctrlRes.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
				treeNativeError(t, ctrlErr, operationUpdate, EngineIO, codeEIO, expectedNativeDiagnostic(codeEIO), nil)
				thcAssertConsumedSentinel(t, bCtrl.s, bCtrl.o, CommitTruthOld, ctrlErr)
				mustEnvironment(t, ctrlRunErr)
				if ctrlEv.gets != 1 {
					t.Fatalf("unchanged control late EIO get count = %d, want 1", ctrlEv.gets)
				}
			})
		}
	})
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

	t.Run("Tag 3 performs zero rank 2 or rank 7 range reads across prewrite, final verify, and crossing readback", func(t *testing.T) {
		type readSignature struct {
			obs   PairReadObservation
			sd    SelectedDamageEvidence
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
		measure := func(commitFault bool, seedExtra bool) readSignature {
			var extra []Mutation
			if seedExtra {
				extra = extraMuts()
			}
			recs := thcTag3Records(0x90, 4, false)
			s, o, newRaw := thcSeedNewProfile(t, StorageProfileArchiveV1, extra, TreeProgressPartialV1)
			mode := uint32(1)
			if commitFault {
				mode = 12
			}
			var out tiOutcome
			var obs PairReadObservation
			var obsErr error
			var sdEv SelectedDamageEvidence
			var sdErr error
			var calls uint32
			largeEv, largeErr := fixtureLargeFault(s, mode, 8, []byte{99}, func() {
				sdEv, sdErr = FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
					obs, obsErr = FixturePairReadObservation(s, nil, func() {
						out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
					})
				})
				calls = fixtureLargeNativeCalls()
			})
			if commitFault {
				_ = thcAssertCommitErr(t, out.r, CommitTruthNew, false)
				thcAssertConsumedSentinel(t, s, o, CommitTruthNew, out.r.err)
			} else {
				out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
				mustEnvironment(t, out.r.err)
				thcAssertOpenSentinel(t, s, o)
			}
			if out.live != 0 {
				t.Fatalf("tag 3 crossing=%v live = %d, want 0", commitFault, out.live)
			}
			mustEnvironment(t, errors.Join(largeErr, sdErr, obsErr))
			thcAssertTag3ZeroPrefixCounts(t, commitFault, s.state, obs, sdEv, largeEv, calls)
			return readSignature{obs: obs, sd: sdEv, calls: calls}
		}
		for _, crossing := range []bool{false, true} {
			sig0 := measure(crossing, false)
			sigK := measure(crossing, true)
			if sig0 != sigK || sig0.calls == 0 {
				t.Fatalf("tag 3 crossing=%v read set varied: K=0=%+v K>0=%+v", crossing, sig0, sigK)
			}
		}
		for _, probe := range []struct {
			mode uint32
			rank uint8
		}{{29, 0}, {20, 2}, {20, 7}} {
			recs := thcTag3Records(0x92+byte(probe.rank), 4, false)
			s, o, newRaw := thcSeedNewProfile(t, StorageProfileArchiveV1, extraMuts(), TreeProgressPartialV1)
			var out tiOutcome
			ev, err := fixtureLargeFault(s, probe.mode, probe.rank, thcMetaKey(0x10, 99), func() {
				out = thcRunImage(s, o, 3, newRaw, 8, recs, nil)
			})
			_ = thcAssertCommitErr(t, out.r, CommitTruthNew, false)
			thcAssertConsumedSentinel(t, s, o, CommitTruthNew, out.r.err)
			if out.live != 0 {
				t.Fatalf("tag 3 mode %d rank %d live = %d, want 0", probe.mode, probe.rank, out.live)
			}
			mustEnvironment(t, err)
			if ev.gets != 0 {
				t.Fatalf("tag 3 mode %d rank %d prefix gets = %d, want 0", probe.mode, probe.rank, ev.gets)
			}
		}
	})

	t.Run("Tag 4 ARCHIVE performs zero unchanged range or shared reads before final verification", func(t *testing.T) {
		boom := errors.New("stop on entry to final verification")
		seedExtraQuartets := func(s *Store) {
			for h := uint64(10); h < 16; h++ {
				_, hash := thcHeaderAndHash(0xc0 + byte(h))
				for _, m := range thcQuartetMuts(thcQuartetRecord(h, hash, false).rows) {
					mustEnvironment(t, FixtureSeedRawRow(s, m.DBI.Rank, m.Key, m.Literal))
				}
			}
		}
		runBeforeFinal := func(seedExtra bool) (PairReadObservation, SelectedDamageEvidence, uint32) {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			if seedExtra {
				seedExtraQuartets(b.s)
			}
			pass := 0
			var out tiOutcome
			var obs PairReadObservation
			var obsErr error
			var sdEv SelectedDamageEvidence
			var sdErr error
			var calls uint32
			largeEv, largeErr := fixtureLargeFault(b.s, 1, 8, []byte{99}, func() {
				sdEv, sdErr = FixtureSelectedDamage(b.s, b.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
					obs, obsErr = FixturePairReadObservation(b.s, nil, func() {
						out = tiCall(b.s, b.o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
							return thcPub(4, b.newRaw, b.limit, func(r *Reader, yield func(TreeImageRecordV1) error) error {
								pass++
								if pass == 4 {
									return boom
								}
								return thcYieldRecs(b.recs, nil)(r, yield)
							}), nil
						})
					})
				})
				calls = fixtureLargeNativeCalls()
			})
			out.r.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
			if !errors.Is(out.r.err, boom) {
				t.Fatalf("pre-final stop err = %v, want %v", out.r.err, boom)
			}
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthOld, out.r.err)
			if pass != 4 || out.live != 0 {
				t.Fatalf("pre-final stop diagnostics = (pass=%d, live=%d), want (4, 0)", pass, out.live)
			}
			mustEnvironment(t, errors.Join(largeErr, sdErr, obsErr))
			thcAssertPreFinalNativeCounts(t, b.s.state, obs, sdEv, largeEv, calls)
			return obs, sdEv, calls
		}
		obs0, sd0, calls0 := runBeforeFinal(false)
		obsK, sdK, callsK := runBeforeFinal(true)
		if obs0 != obsK || sd0 != sdK || calls0 != callsK || calls0 == 0 {
			t.Fatalf("pre-final signature varied with extra quartets: K=0=(%+v,%+v,%d) K>0=(%+v,%+v,%d)", obs0, sd0, calls0, obsK, sdK, callsK)
		}
		for _, rank := range []uint8{2, 7} {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			seedExtraQuartets(b.s)
			pass := 0
			var out tiOutcome
			ev, err := fixtureLargeFault(b.s, 20, rank, thcMetaKey(0x10, 99), func() {
				out = tiCall(b.s, b.o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					return thcPub(4, b.newRaw, b.limit, func(r *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						if pass == 4 {
							return boom
						}
						return thcYieldRecs(b.recs, nil)(r, yield)
					}), nil
				})
			})
			out.r.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
			if !errors.Is(out.r.err, boom) {
				t.Fatalf("pre-final rank %d err = %v, want %v", rank, out.r.err, boom)
			}
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthOld, out.r.err)
			if pass != 4 || out.live != 0 {
				t.Fatalf("pre-final rank %d diagnostics = (pass=%d, live=%d), want (4, 0)", rank, pass, out.live)
			}
			mustEnvironment(t, err)
			if ev.gets != 0 {
				t.Fatalf("pre-final rank %d prefix gets = %d, want 0", rank, ev.gets)
			}
		}
		for _, rank := range []uint8{3, 4} {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			pass := 0
			var out tiOutcome
			ev, err := fixtureLargeFault(b.s, 34, rank, bytes.Clone(b.archiveHsh[:]), func() {
				out = tiCall(b.s, b.o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
					return thcPub(4, b.newRaw, b.limit, func(r *Reader, yield func(TreeImageRecordV1) error) error {
						pass++
						if pass == 4 {
							return boom
						}
						return thcYieldRecs(b.recs, nil)(r, yield)
					}), nil
				})
			})
			out.r.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
			if !errors.Is(out.r.err, boom) {
				t.Fatalf("pre-final writer shared rank %d err = %v, want %v", rank, out.r.err, boom)
			}
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthOld, out.r.err)
			if pass != 4 || out.live != 0 {
				t.Fatalf("pre-final writer shared rank %d diagnostics = (pass=%d, live=%d), want (4, 0)", rank, pass, out.live)
			}
			mustEnvironment(t, err)
			if ev.gets != 0 {
				t.Fatalf("pre-final writer shared rank %d gets = %d, want 0", rank, ev.gets)
			}
		}
	})

	t.Run("Tag 4 empty and populated clean, CommitOld, and CommitNew crossing readback", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			profile   StorageProfileV1
			populated bool
		}{
			{"archive empty", StorageProfileArchiveV1, false},
			{"archive populated", StorageProfileArchiveV1, true},
			{"pruned empty", StorageProfilePrunedV1, false},
			{"pruned populated", StorageProfilePrunedV1, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bClean := thcNewTag4Base(t, tc.profile, tc.populated)
				replays := 0
				var outClean tiOutcome
				sdEv, sdErr := FixtureSelectedDamage(bClean.s, bClean.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
					outClean = thcRunImage(bClean.s, bClean.o, 4, bClean.newRaw, bClean.limit, bClean.recs, &replays)
				})
				outClean.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
				mustEnvironment(t, outClean.r.err)
				thcAssertOpenSentinel(t, bClean.s, bClean.o)
				if replays != 4 || outClean.live != 0 {
					t.Fatalf("clean Tag 4 = (replays=%d, live=%d), want (4, 0)", replays, outClean.live)
				}
				mustEnvironment(t, sdErr)
				if sdEv.BeginOld != 1 || sdEv.BeginWrite != 1 || sdEv.Commits != 1 || sdEv.BeginRead != 0 {
					t.Fatalf("clean Tag 4 native counts = %+v, want (old=1,write=1,commits=1,read=0)", sdEv)
				}

				for _, cross := range []struct {
					name     string
					scenario SelectedDamageScenario
					truth    CommitTruth
				}{
					{"CommitOld", SelectedDamageCommitOld, CommitTruthOld},
					{"CommitNew", SelectedDamageCommitNew, CommitTruthNew},
				} {
					t.Run(cross.name, func(t *testing.T) {
						bCross := thcNewTag4Base(t, tc.profile, tc.populated)
						crossReplays := 0
						var outCross tiOutcome
						cEv, cErr := FixtureSelectedDamage(bCross.s, bCross.o, cross.scenario, 0, []byte{2}, func() {
							outCross = thcRunImage(bCross.s, bCross.o, 4, bCross.newRaw, bCross.limit, bCross.recs, &crossReplays)
						})
						_ = thcAssertCommitErr(t, outCross.r, cross.truth, false)
						thcAssertConsumedSentinel(t, bCross.s, bCross.o, cross.truth, outCross.r.err)
						if crossReplays != 5 || outCross.live != 0 {
							t.Fatalf("crossing Tag 4 = (replays=%d, live=%d), want (5, 0)", crossReplays, outCross.live)
						}
						mustEnvironment(t, cErr)
						if cEv.Commits != 1 || cEv.BeginRead != 1 || cEv.Faults != 1 {
							t.Fatalf("crossing Tag 4 native counts = %+v, want (commits=1,read=1,faults=1)", cEv)
						}
					})
				}
			})
		}
	})

	t.Run("Tag 4 scopes final verification and crossing reads and excludes unrelated generations and shared rows", func(t *testing.T) {
		measure := func(t *testing.T, profile StorageProfileV1, scenario SelectedDamageScenario, wantTruth CommitTruth, seed func(*testing.T, *Store)) (PairReadObservation, SelectedDamageEvidence, uint32) {
			t.Helper()
			b := thcNewTag4Base(t, profile, true)
			if seed != nil {
				seed(t, b.s)
			}
			var out tiOutcome
			var obs PairReadObservation
			var obsErr error
			var sdEv SelectedDamageEvidence
			var sdErr error
			var calls uint32
			replays := 0
			_, largeErr := fixtureLargeFault(b.s, 1, 8, []byte{99}, func() {
				sdEv, sdErr = FixtureSelectedDamage(b.s, b.o, scenario, 0, []byte{2}, func() {
					obs, obsErr = FixturePairReadObservation(b.s, nil, func() {
						out = thcRunImage(b.s, b.o, 4, b.newRaw, b.limit, b.recs, &replays)
					})
				})
				calls = fixtureLargeNativeCalls()
			})
			if scenario == SelectedDamageProbeOnly {
				out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
				mustEnvironment(t, out.r.err)
				thcAssertOpenSentinel(t, b.s, b.o)
				if replays != 4 || out.live != 0 {
					t.Fatalf("clean scoped run = (replays=%d, live=%d), want (4, 0)", replays, out.live)
				}
			} else {
				_ = thcAssertCommitErr(t, out.r, wantTruth, false)
				thcAssertConsumedSentinel(t, b.s, b.o, wantTruth, out.r.err)
				if replays != 5 || out.live != 0 {
					t.Fatalf("crossing scoped run = (replays=%d, live=%d), want (5, 0)", replays, out.live)
				}
			}
			mustEnvironment(t, errors.Join(largeErr, sdErr, obsErr))
			return obs, sdEv, calls
		}
		for _, tc := range []struct {
			name     string
			profile  StorageProfileV1
			scenario SelectedDamageScenario
			truth    CommitTruth
			passes   uint64
		}{
			{"archive clean", StorageProfileArchiveV1, SelectedDamageProbeOnly, CommitTruthNew, 1},
			{"archive CommitOld", StorageProfileArchiveV1, SelectedDamageCommitOld, CommitTruthOld, 2},
			{"archive CommitNew", StorageProfileArchiveV1, SelectedDamageCommitNew, CommitTruthNew, 2},
			{"pruned clean", StorageProfilePrunedV1, SelectedDamageProbeOnly, CommitTruthNew, 1},
			{"pruned CommitOld", StorageProfilePrunedV1, SelectedDamageCommitOld, CommitTruthOld, 2},
			{"pruned CommitNew", StorageProfilePrunedV1, SelectedDamageCommitNew, CommitTruthNew, 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				obs0, sd0, calls0 := measure(t, tc.profile, tc.scenario, tc.truth, nil)
				obsGen, sdGen, callsGen := measure(t, tc.profile, tc.scenario, tc.truth, thcSeedUnrelatedGeneration)
				obsShared, sdShared, callsShared := measure(t, tc.profile, tc.scenario, tc.truth, thcSeedUnrelatedSharedPair)
				if calls0 == 0 || obs0 != obsGen || sd0 != sdGen || calls0 != callsGen {
					t.Fatalf("unrelated generation entered Tag 4 comparison: base=(%+v,%+v,%d) gen99=(%+v,%+v,%d)", obs0, sd0, calls0, obsGen, sdGen, callsGen)
				}
				if obs0 != obsShared || sd0 != sdShared || calls0 != callsShared {
					t.Fatalf("unrelated shared pair entered Tag 4 comparison: base=(%+v,%+v,%d) shared=(%+v,%+v,%d)", obs0, sd0, calls0, obsShared, sdShared, callsShared)
				}
				if sd0.OldPulls[1] != 4*tc.passes || sd0.NodePulls != 4*tc.passes || sd0.OldGets[1] != 2*tc.passes || sd0.NodeGets != 2*tc.passes {
					t.Fatalf("rank 1/8 scoped counts = %+v, want pulls=%d gets=%d", sd0, 4*tc.passes, 2*tc.passes)
				}
				if tc.profile == StorageProfileArchiveV1 {
					if sd0.OldGets[3] != tc.passes || sd0.OldGets[4] != tc.passes ||
						sd0.OldPulls[2] != 4*tc.passes || sd0.OldPulls[7] != 4*tc.passes ||
						sd0.OldGets[2] != 2*tc.passes || sd0.OldGets[7] != 2*tc.passes {
						t.Fatalf("ARCHIVE shared/index counts = %+v, want shared=%d pulls=%d gets=%d", sd0, tc.passes, 4*tc.passes, 2*tc.passes)
					}
				} else {
					got := [7]uint64{sd0.OldPulls[2], sd0.OldPulls[7], sd0.OldGets[2], sd0.OldGets[7], sd0.OldGets[3], sd0.OldGets[4], sd0.OldPulls[4]}
					want := [7]uint64{2, 2, 2 + 2*tc.passes, 2 + 2*tc.passes, 1 + tc.passes, 0, 0}
					if got != want {
						t.Fatalf("PRUNED scoped counts (pulls2,pulls7,gets2,gets7,gets3,gets4,pulls4) = %v, want %v", got, want)
					}
				}
			})
		}
	})

	t.Run("Tag 4 PRUNED performs zero rank 4 body gets on crossing and writer paths at genesis hash", func(t *testing.T) {
		genHdr, genHash := thcGenesisHeader()

		bCross := thcNewSeededPrunedTag4Base(t, dbID)
		var outCross tiOutcome
		var sdCross SelectedDamageEvidence
		var sdCrossErr error
		evCross, errCross := fixtureLargeFault(bCross.s, 8, 4, bytes.Clone(genHash[:]), func() {
			sdCross, sdCrossErr = FixtureSelectedDamage(bCross.s, bCross.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
				outCross = thcRunImage(bCross.s, bCross.o, 4, bCross.newRaw, bCross.limit, bCross.recs, nil)
			})
		})
		_ = thcAssertCommitErr(t, outCross.r, CommitTruthNew, false)
		thcAssertConsumedSentinel(t, bCross.s, bCross.o, CommitTruthNew, outCross.r.err)
		mustEnvironment(t, errors.Join(errCross, sdCrossErr))
		gotCross := [9]uint64{uint64(evCross.gets), uint64(evCross.commits), sdCross.OldGets[4], sdCross.OldPulls[4], sdCross.OldPulls[2], sdCross.OldPulls[7], sdCross.OldGets[2], sdCross.OldGets[7], sdCross.OldGets[3]}
		wantCross := [9]uint64{0, 1, 0, 0, 4, 4, 2, 2, 1}
		if gotCross != wantCross {
			t.Fatalf("PRUNED crossing rank 4 genesis evidence (gets,commits,oldGets4,oldPulls4,oldPulls2,oldPulls7,oldGets2,oldGets7,oldGets3) = %v, want %v", gotCross, wantCross)
		}

		bWrite := thcNewSeededPrunedTag4Base(t, dbID)
		mustEnvironment(t, FixtureSeedRawRow(bWrite.s, 4, bytes.Clone(genHash[:]), thcBodyForHeader(genHdr, 64)))
		var outWrite tiOutcome
		var sdEv SelectedDamageEvidence
		var sdErr error
		evWrite, largeErr := fixtureLargeFault(bWrite.s, 34, 4, bytes.Clone(genHash[:]), func() {
			sdEv, sdErr = FixtureSelectedDamage(bWrite.s, bWrite.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
				outWrite = thcRunImage(bWrite.s, bWrite.o, 4, bWrite.newRaw, bWrite.limit, bWrite.recs, nil)
			})
		})
		outWrite.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
		mustEnvironment(t, outWrite.r.err)
		thcAssertOpenSentinel(t, bWrite.s, bWrite.o)
		mustEnvironment(t, errors.Join(largeErr, sdErr))
		gotWrite := [8]uint64{uint64(evWrite.gets), sdEv.OldGets[4], sdEv.OldPulls[4], sdEv.OldPulls[2], sdEv.OldPulls[7], sdEv.OldGets[2], sdEv.OldGets[7], sdEv.OldGets[3]}
		wantWrite := [8]uint64{0, 0, 0, 4, 4, 2, 2, 1}
		if gotWrite != wantWrite {
			t.Fatalf("PRUNED writer rank 4 genesis evidence (writeGets,oldGets4,oldPulls4,oldPulls2,oldPulls7,oldGets2,oldGets7,oldGets3) = %v, want %v", gotWrite, wantWrite)
		}
	})

	t.Run("Tag 4 one-short preflight performs zero writes and holds exact sealed high water across later passes", func(t *testing.T) {
		fixed, err := imageFixedBytesV1(222)
		mustEnvironment(t, err)
		for _, tc := range []struct {
			name    string
			profile StorageProfileV1
		}{
			{"archive populated", StorageProfileArchiveV1},
			{"pruned populated", StorageProfilePrunedV1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wantHeld := fixed + thcTag4SealLimit(tc.profile)
				competitor := LaneMaxBytes - wantHeld

				bShort := thcNewTag4Base(t, tc.profile, true)
				replaysShort := 0
				var outShort tiOutcome
				var obsShort PairReadObservation
				var obsErr error
				sdShort, sdShortErr := FixtureSelectedDamage(bShort.s, bShort.o, SelectedDamageProbeOnly, 0, []byte{2}, func() {
					obsShort, obsErr = FixturePairReadObservation(bShort.s, nil, func() {
						outShort = thcRunImageWithHold(bShort.s, bShort.o, competitor+1, 4, bShort.newRaw, bShort.limit, bShort.recs, &replaysShort)
					})
				})
				outShort.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				treeNativeError(t, outShort.r.err, operationUpdate, EngineCapacity, codeTooLarge, "Update Batch exceeds bound", nil)
				retryReplays := 0
				retryOut := thcRunImage(bShort.s, bShort.o, 4, bShort.newRaw, bShort.limit, bShort.recs, &retryReplays)
				retryOut.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
				mustEnvironment(t, retryOut.r.err)
				thcAssertOpenSentinel(t, bShort.s, bShort.o)
				if replaysShort != 1 || outShort.live != competitor+1 || retryReplays != 4 || retryOut.live != 0 || FixtureReservationLive(bShort.o) != 0 {
					t.Fatalf("one-short refusal and retry = (shortReplays=%d, shortLive=%d, retryReplays=%d, retryLive=%d, final=%d), want (1, %d, 4, 0, 0)",
						replaysShort, outShort.live, retryReplays, retryOut.live, FixtureReservationLive(bShort.o), competitor+1)
				}
				mustEnvironment(t, errors.Join(sdShortErr, obsErr))
				if obsShort.Writes != 0 || sdShort.BeginOld != 1 || sdShort.BeginWrite != 0 || sdShort.BeginRead != 0 || sdShort.Commits != 0 || sdShort.OldAborts != 1 {
					t.Fatalf("one-short preflight native evidence = (writes=%d, sd=%+v), want (writes=0, old=1, write=0, read=0, commits=0, oldAborts=1)", obsShort.Writes, sdShort)
				}

				for _, scenario := range []SelectedDamageScenario{SelectedDamageProbeOnly, SelectedDamageCommitNew} {
					bHeld := thcNewTag4Base(t, tc.profile, true)
					var sawWrite, sawPostWriteCompare, sawAbort bool
					var writeHeld, compareHeld, abortHeld uint64
					var outHeld tiOutcome
					var pErr error
					sdEv, sdErr := FixtureSelectedDamage(bHeld.s, bHeld.o, scenario, 0, []byte{2}, func() {
						_, pErr = FixturePairReadObservation(bHeld.s, func(site uint32) {
							live := FixtureReservationLive(bHeld.o)
							switch site {
							case 3:
								sawWrite, writeHeld = true, live
							case 2:
								if sawWrite {
									sawPostWriteCompare, compareHeld = true, live
								}
							case 4:
								sawAbort, abortHeld = true, live
							}
						}, func() {
							outHeld = thcRunImage(bHeld.s, bHeld.o, 4, bHeld.newRaw, bHeld.limit, bHeld.recs, nil)
						})
					})
					if scenario == SelectedDamageProbeOnly {
						outHeld.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
						mustEnvironment(t, outHeld.r.err)
						thcAssertOpenSentinel(t, bHeld.s, bHeld.o)
					} else {
						_ = thcAssertCommitErr(t, outHeld.r, CommitTruthNew, false)
						thcAssertConsumedSentinel(t, bHeld.s, bHeld.o, CommitTruthNew, outHeld.r.err)
					}
					mustEnvironment(t, errors.Join(sdErr, pErr))
					if !sawWrite || !sawPostWriteCompare || !sawAbort || writeHeld != wantHeld || compareHeld != wantHeld || abortHeld != wantHeld || FixtureReservationLive(bHeld.o) != 0 {
						t.Fatalf("retained high water scenario=%d = (write=%v/%d, compare=%v/%d, abort=%v/%d, final=%d), want %d then 0",
							scenario, sawWrite, writeHeld, sawPostWriteCompare, compareHeld, sawAbort, abortHeld, FixtureReservationLive(bHeld.o), wantHeld)
					}
					if scenario == SelectedDamageCommitNew && sdEv.BeginRead != 1 {
						t.Fatalf("crossing high water BeginRead = %d, want 1", sdEv.BeginRead)
					}
				}
			})
		}
	})

	t.Run("Tag 4 crossing readback SelectedDamageCommitUnreadable across target and shared sites", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			profile StorageProfileV1
			rank    uint8
			key     func(*thcTag4Base) []byte
		}{
			{"pruned control 0x02", StorageProfilePrunedV1, 0, func(*thcTag4Base) []byte { return []byte{2} }},
			{"pruned LAG rank 1", StorageProfilePrunedV1, 1, func(b *thcTag4Base) []byte { return b.utxoKeys[1] }},
			{"pruned CURRENT rank 8", StorageProfilePrunedV1, 8, func(b *thcTag4Base) []byte { return b.leafKeys[0] }},
			{"pruned LAG rank 8", StorageProfilePrunedV1, 8, func(b *thcTag4Base) []byte { return b.leafKeys[1] }},
			{"archive control 0x02", StorageProfileArchiveV1, 0, func(*thcTag4Base) []byte { return []byte{2} }},
			{"archive LAG rank 1", StorageProfileArchiveV1, 1, func(b *thcTag4Base) []byte { return b.utxoKeys[1] }},
			{"archive CURRENT rank 8", StorageProfileArchiveV1, 8, func(b *thcTag4Base) []byte { return b.leafKeys[0] }},
			{"archive LAG rank 8", StorageProfileArchiveV1, 8, func(b *thcTag4Base) []byte { return b.leafKeys[1] }},
			{"archive CURRENT rank 2", StorageProfileArchiveV1, 2, func(b *thcTag4Base) []byte { return b.tag3Recs[1].rows[0].key }},
			{"archive LAG rank 2", StorageProfileArchiveV1, 2, func(b *thcTag4Base) []byte { return b.tag3Recs[1].rows[1].key }},
			{"archive LAG rank 7", StorageProfileArchiveV1, 7, func(b *thcTag4Base) []byte { return b.tag3Recs[1].rows[3].key }},
			{"archive referenced rank 3", StorageProfileArchiveV1, 3, func(b *thcTag4Base) []byte { return bytes.Clone(b.archiveHsh[:]) }},
			{"archive referenced rank 4", StorageProfileArchiveV1, 4, func(b *thcTag4Base) []byte { return bytes.Clone(b.archiveHsh[:]) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b := thcNewTag4Base(t, tc.profile, true)
				var out tiOutcome
				sdEv, sdErr := FixtureSelectedDamage(b.s, b.o, SelectedDamageCommitUnreadable, tc.rank, tc.key(&b), func() {
					out = thcRunImage(b.s, b.o, 4, b.newRaw, b.limit, b.recs, nil)
				})
				_ = thcAssertCommitErr(t, out.r, CommitTruthUnknown, true)
				thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, out.r.err)
				if out.live != 0 {
					t.Fatalf("unreadable crossing live = %d, want 0", out.live)
				}
				mustEnvironment(t, sdErr)
				if sdEv.Faults != 2 || sdEv.Commits != 1 || sdEv.BeginRead != 1 {
					t.Fatalf("unreadable crossing evidence = %+v, want (faults=2,commits=1,read=1)", sdEv)
				}
			})
		}
	})

	t.Run("Tag 4 crossing section strict ops mismatches, continuation, shared lookup on missing candidate rank 7, and invalid native rank 7 keys", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			profile StorageProfileV1
			mode    uint32
			want    CommitTruth
		}{
			{"archive clean CommitOld twin", StorageProfileArchiveV1, 7, CommitTruthOld},
			{"archive clean CommitNew twin", StorageProfileArchiveV1, 12, CommitTruthNew},
			{"pruned clean CommitOld twin", StorageProfilePrunedV1, 7, CommitTruthOld},
			{"pruned clean CommitNew twin", StorageProfilePrunedV1, 12, CommitTruthNew},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b := thcNewTag4Base(t, tc.profile, true)
				res := thcCommitCrossingSectionMode(t, b.s, 4, tc.profile, b.recs, b.newRaw, tc.mode, thcTag4SealLimit(tc.profile), nil, nil)
				_ = thcAssertCommitErr(t, res, tc.want, false)
				thcAssertConsumedSentinel(t, b.s, b.o, tc.want, res.err)
			})
		}

		for _, tc := range []struct {
			name    string
			profile StorageProfileV1
			mode    uint32
		}{
			{"archive exact OLD with false CURRENT rank 1 equality", StorageProfileArchiveV1, 7},
			{"archive exact NEW with false CURRENT rank 1 equality", StorageProfileArchiveV1, 12},
			{"pruned exact OLD with false CURRENT rank 1 equality", StorageProfilePrunedV1, 7},
			{"pruned exact NEW with false CURRENT rank 1 equality", StorageProfilePrunedV1, 12},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b := thcNewTag4Base(t, tc.profile, true)
				hits := 0
				res := thcCommitCrossingSectionMode(t, b.s, 4, tc.profile, b.recs, b.newRaw, tc.mode, thcTag4SealLimit(tc.profile), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
					baseEq := ops.merge.oldEqual
					ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
						if dbi.Rank == 1 && bytes.Equal(key, b.utxoKeys[0]) {
							hits++
							return false, nil
						}
						return baseEq(dbi, key, limit)
					}
					return ops
				})
				_ = thcAssertCommitErr(t, res, CommitTruthUnknown, false)
				thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
				if hits != 1 {
					t.Fatalf("false CURRENT rank 1 hits = %d, want 1", hits)
				}
			})
		}

		t.Run("additional final candidate key returns CommitTruthUnknown", func(t *testing.T) {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			extraKey, err := UTXOKey(3, [32]byte{2}, 0)
			mustEnvironment(t, err)
			injected := 0
			res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
				baseNext := ops.merge.nextKey
				ops.merge.nextKey = func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
					k, ok, err := baseNext(rank, prefix, seek, limit)
					if err == nil && !ok && rank == 1 && bytes.Equal(prefix, b.utxoKeys[0][:8]) && bytes.Compare(seek, extraKey) <= 0 {
						injected++
						return extraKey, true, nil
					}
					return k, ok, err
				}
				return ops
			})
			_ = thcAssertCommitErr(t, res, CommitTruthUnknown, false)
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
			if injected != 1 {
				t.Fatalf("extra trailing candidate key injections = %d, want 1", injected)
			}
		})

		t.Run("missing final candidate key returns CommitTruthUnknown", func(t *testing.T) {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			omitted := 0
			res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
				baseNext := ops.merge.nextKey
				ops.merge.nextKey = func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
					if rank == 1 && bytes.Equal(prefix, b.utxoKeys[0][:8]) {
						omitted++
						return nil, false, nil
					}
					return baseNext(rank, prefix, seek, limit)
				}
				return ops
			})
			_ = thcAssertCommitErr(t, res, CommitTruthUnknown, false)
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
			if omitted != 1 {
				t.Fatalf("missing candidate key hits = %d, want 1", omitted)
			}
		})

		t.Run("changed last byte of ARCHIVE body at unchanged length returns CommitTruthUnknown", func(t *testing.T) {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), func(sec *treeSectionV1) error {
				mod := bytes.Clone(b.archiveBdy)
				mod[len(mod)-1] ^= 0xff
				return sec.writeImageTargetV1(TreeSchemaV1DBIs()[4], bytes.Clone(b.archiveHsh[:]), mod, true, true)
			}, nil)
			_ = thcAssertCommitErr(t, res, CommitTruthUnknown, false)
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
		})

		t.Run("changed last byte of ARCHIVE header at unchanged length returns CommitTruthUnknown", func(t *testing.T) {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), func(sec *treeSectionV1) error {
				mod := bytes.Clone(b.archiveHdr)
				mod[len(mod)-1] ^= 0xff
				return sec.writeImageTargetV1(TreeSchemaV1DBIs()[3], bytes.Clone(b.archiveHsh[:]), mod, true, true)
			}, nil)
			_ = thcAssertCommitErr(t, res, CommitTruthUnknown, false)
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
		})

		t.Run("false shared rank 3 header continues to rank 4 body IO error", func(t *testing.T) {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			sawRank3, sawRank4 := 0, 0
			res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
				baseEq := ops.merge.oldEqual
				ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
					if dbi.Rank == 3 && bytes.Equal(key, b.archiveHsh[:]) {
						sawRank3++
						return false, nil
					}
					if dbi.Rank == 4 && bytes.Equal(key, b.archiveHsh[:]) {
						sawRank4++
						return false, nativeError(operationUpdate, codeEIO)
					}
					return baseEq(dbi, key, limit)
				}
				return ops
			})
			_ = thcAssertCommitErr(t, res, CommitTruthUnknown, true)
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
			if sawRank3 != 1 || sawRank4 != 1 {
				t.Fatalf("shared continuation hits = (rank3=%d, rank4=%d), want (1, 1)", sawRank3, sawRank4)
			}
		})

		t.Run("false ARCHIVE rank 2 and rank 7 index equalities fold into CommitTruthUnknown", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				rank uint8
				key  func(*thcTag4Base) []byte
			}{
				{"CURRENT rank 2", 2, func(b *thcTag4Base) []byte { return b.tag3Recs[1].rows[0].key }},
				{"LAG rank 2", 2, func(b *thcTag4Base) []byte { return b.tag3Recs[1].rows[1].key }},
				{"CURRENT rank 7", 7, func(b *thcTag4Base) []byte { return b.tag3Recs[1].rows[2].key }},
				{"LAG rank 7", 7, func(b *thcTag4Base) []byte { return b.tag3Recs[1].rows[3].key }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
					targetKey := tc.key(&b)
					hits := 0
					res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
						baseEq := ops.merge.oldEqual
						ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
							if dbi.Rank == tc.rank && bytes.Equal(key, targetKey) {
								hits++
								return false, nil
							}
							return baseEq(dbi, key, limit)
						}
						return ops
					})
					_ = thcAssertCommitErr(t, res, CommitTruthUnknown, false)
					thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
					if hits != 1 {
						t.Fatalf("ARCHIVE %s false hits = %d, want 1", tc.name, hits)
					}
				})
			}
		})

		t.Run("false ARCHIVE index equality continues to later ARCHIVE IO error", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				falseRank uint8
				falseKey  func(*thcTag4Base) []byte
				ioRank    uint8
				ioKey     func(*thcTag4Base) []byte
			}{
				{
					"CURRENT rank 2 false continues to rank 4 IO error",
					2, func(b *thcTag4Base) []byte { return b.tag3Recs[1].rows[0].key },
					4, func(b *thcTag4Base) []byte { return bytes.Clone(b.archiveHsh[:]) },
				},
				{
					"CURRENT rank 7 false continues to LAG rank 7 IO error",
					7, func(b *thcTag4Base) []byte { return b.tag3Recs[1].rows[2].key },
					7, func(b *thcTag4Base) []byte { return b.tag3Recs[1].rows[3].key },
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
					falseKey, ioKey := tc.falseKey(&b), tc.ioKey(&b)
					sawFalse, sawIO := 0, 0
					res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
						baseEq := ops.merge.oldEqual
						ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
							if dbi.Rank == tc.falseRank && bytes.Equal(key, falseKey) {
								sawFalse++
								return false, nil
							}
							if dbi.Rank == tc.ioRank && bytes.Equal(key, ioKey) {
								sawIO++
								return false, nativeError(operationUpdate, codeEIO)
							}
							return baseEq(dbi, key, limit)
						}
						return ops
					})
					_ = thcAssertCommitErr(t, res, CommitTruthUnknown, true)
					thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
					if sawFalse != 1 || sawIO != 1 {
						t.Fatalf("ARCHIVE continuation hits = (false=%d, io=%d), want (1, 1)", sawFalse, sawIO)
					}
				})
			}
		})

		t.Run("stream BeforePresent row 0x10 matching neither OLD nor NEW continues to ARCHIVE rank 4 IO error", func(t *testing.T) {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			counterKey := thcMetaKey(0x10, 3)
			hash := bytes.Clone(b.archiveHsh[:])
			saw0x10Calls, saw0x10False := 0, 0
			sawMetaOld, sawMetaNew, sawRank4 := 0, 0, 0
			res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), func(sec *treeSectionV1) error {
				return sec.writeImageTargetV1(TreeSchemaV1DBIs()[0], counterKey, bytes.Repeat([]byte{0x7f}, 16), true, true)
			}, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
				baseOldEq, baseNewEq, baseMergeEq := ops.oldEqual, ops.newEqual, ops.merge.oldEqual
				ops.oldEqual = func(dbi DBI, key []byte) (bool, error) {
					if dbi.Rank == 0 && bytes.Equal(key, []byte{2}) {
						sawMetaOld++
					}
					return baseOldEq(dbi, key)
				}
				ops.newEqual = func(dbi DBI, key, literal []byte) (bool, error) {
					eq, err := baseNewEq(dbi, key, literal)
					if dbi.Rank == 0 && bytes.Equal(key, counterKey) {
						saw0x10Calls++
						if !eq && err == nil {
							saw0x10False++
						}
					}
					if dbi.Rank == 0 && bytes.Equal(key, []byte{2}) {
						sawMetaNew++
					}
					return eq, err
				}
				ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
					if dbi.Rank == 4 && bytes.Equal(key, hash) {
						sawRank4++
						return false, nativeError(operationUpdate, codeEIO)
					}
					return baseMergeEq(dbi, key, limit)
				}
				return ops
			})
			_ = thcAssertCommitErr(t, res, CommitTruthUnknown, true)
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
			if saw0x10Calls != 1 || saw0x10False != 1 || sawMetaOld != 1 || sawMetaNew != 1 || sawRank4 != 1 {
				t.Fatalf("stream 0x10 continuation = (calls=%d, false=%d, metaOld=%d, metaNew=%d, rank4=%d), want (1, 1, 1, 1, 1)",
					saw0x10Calls, saw0x10False, sawMetaOld, sawMetaNew, sawRank4)
			}
		})

		t.Run("meta 0x02 matching neither OLD nor NEW continues to ARCHIVE rank 4 IO error", func(t *testing.T) {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			thirdAuth := thcEncodeAuthority(t, thcReplayAuthority(StorageProfileArchiveV1, TreeProgressCompleteV1, []byte{3}, nil))
			oldMetaCalls, oldMetaFalse := 0, 0
			newMetaCalls, newMetaFalse := 0, 0
			sawRank4 := 0
			res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), func(sec *treeSectionV1) error {
				return sec.writeImageTargetV1(TreeSchemaV1DBIs()[0], []byte{2}, thirdAuth, true, true)
			}, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
				baseOldEq, baseNewEq, baseMergeEq := ops.oldEqual, ops.newEqual, ops.merge.oldEqual
				ops.oldEqual = func(dbi DBI, key []byte) (bool, error) {
					eq, err := baseOldEq(dbi, key)
					if dbi.Rank == 0 && bytes.Equal(key, []byte{2}) {
						oldMetaCalls++
						if !eq && err == nil {
							oldMetaFalse++
						}
					}
					return eq, err
				}
				ops.newEqual = func(dbi DBI, key, literal []byte) (bool, error) {
					eq, err := baseNewEq(dbi, key, literal)
					if dbi.Rank == 0 && bytes.Equal(key, []byte{2}) {
						newMetaCalls++
						if !eq && err == nil {
							newMetaFalse++
						}
					}
					return eq, err
				}
				ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
					if dbi.Rank == 4 && bytes.Equal(key, b.archiveHsh[:]) {
						sawRank4++
						return false, nativeError(operationUpdate, codeEIO)
					}
					return baseMergeEq(dbi, key, limit)
				}
				return ops
			})
			_ = thcAssertCommitErr(t, res, CommitTruthUnknown, true)
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
			if oldMetaCalls != 1 || oldMetaFalse != 1 || newMetaCalls != 1 || newMetaFalse != 1 || sawRank4 != 1 {
				t.Fatalf("meta 0x02 continuation = (old=%d/%d, new=%d/%d, rank4=%d), want (1/1, 1/1, 1)",
					oldMetaCalls, oldMetaFalse, newMetaCalls, newMetaFalse, sawRank4)
			}
		})

		t.Run("PRUNED reverse counts matching neither OLD nor NEW continues to rank 8 IO error", func(t *testing.T) {
			b := thcNewTag4Base(t, StorageProfilePrunedV1, true)
			revCalls, sawRank8 := 0, 0
			res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfilePrunedV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfilePrunedV1), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
				baseMergeEq := ops.merge.oldEqual
				ops.reversePrefixCounts = func(uint64, uint64, uint64) ([4]uint64, error) {
					revCalls++
					return [4]uint64{9, 9, 9, 9}, nil
				}
				ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
					if dbi.Rank == 8 && bytes.Equal(key, b.leafKeys[1]) {
						sawRank8++
						return false, nativeError(operationUpdate, codeEIO)
					}
					return baseMergeEq(dbi, key, limit)
				}
				return ops
			})
			_ = thcAssertCommitErr(t, res, CommitTruthUnknown, true)
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
			if revCalls != 1 || sawRank8 != 1 {
				t.Fatalf("PRUNED count continuation = (rev=%d, rank8=%d), want (1, 1)", revCalls, sawRank8)
			}
		})

		t.Run("early false CURRENT rank 1 continues to later ARCHIVE rank 4 IO error", func(t *testing.T) {
			b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			sawRank1, sawRank4 := 0, 0
			res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
				baseEq := ops.merge.oldEqual
				ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
					if dbi.Rank == 1 && bytes.Equal(key, b.utxoKeys[0]) {
						sawRank1++
						return false, nil
					}
					if dbi.Rank == 4 && bytes.Equal(key, b.archiveHsh[:]) {
						sawRank4++
						return false, nativeError(operationUpdate, codeEIO)
					}
					return baseEq(dbi, key, limit)
				}
				return ops
			})
			_ = thcAssertCommitErr(t, res, CommitTruthUnknown, true)
			thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
			if sawRank1 != 1 || sawRank4 != 1 {
				t.Fatalf("continuation hits = (rank1=%d, rank4=%d), want (1, 1)", sawRank1, sawRank4)
			}
		})

		t.Run("early false CURRENT rank 1 continues to later LAG rank 8 IO error", func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				profile StorageProfileV1
			}{
				{"pruned", StorageProfilePrunedV1},
				{"archive", StorageProfileArchiveV1},
			} {
				t.Run(tc.name, func(t *testing.T) {
					b := thcNewTag4Base(t, tc.profile, true)
					sawRank1, sawRank8 := 0, 0
					res := thcCommitCrossingSectionMode(t, b.s, 4, tc.profile, b.recs, b.newRaw, 12, thcTag4SealLimit(tc.profile), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
						baseEq := ops.merge.oldEqual
						ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
							if dbi.Rank == 1 && bytes.Equal(key, b.utxoKeys[0]) {
								sawRank1++
								return false, nil
							}
							if dbi.Rank == 8 && bytes.Equal(key, b.leafKeys[1]) {
								sawRank8++
								return false, nativeError(operationUpdate, codeEIO)
							}
							return baseEq(dbi, key, limit)
						}
						return ops
					})
					_ = thcAssertCommitErr(t, res, CommitTruthUnknown, true)
					thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
					if sawRank1 != 1 || sawRank8 != 1 {
						t.Fatalf("base-range continuation hits = (rank1=%d, rank8=%d), want (1, 1)", sawRank1, sawRank8)
					}
				})
			}
		})

		for _, withRank4IO := range []bool{false, true} {
			name := "missing candidate rank 7 key keeps OLD shared lookup"
			if withRank4IO {
				name = "missing candidate rank 7 key keeps OLD shared lookup and surfaces rank 4 IO error"
			}
			t.Run(name, func(t *testing.T) {
				b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
				firstHash, secondHash := thcSeedSecondOrderedArchiveQuartet(t, &b)
				curPrefix := b.tag3Recs[1].rows[2].key[:8]
				var trace thcMissingRank7Trace
				res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
					ops.merge.nextKey = trace.wrapNext(curPrefix, firstHash, ops.merge.nextKey)
					ops.merge.oldEqual = trace.wrapOldEqual(firstHash, secondHash, withRank4IO, ops.merge.oldEqual)
					return ops
				})
				_ = thcAssertCommitErr(t, res, CommitTruthUnknown, withRank4IO)
				thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
				want := thcMissingRank7Trace{
					firstRank3:       1,
					firstRank4:       1,
					skippedFirst:     1,
					secondRank3:      1,
					secondRank4:      1,
					firstBeforeSkip:  true,
					skipBeforeSecond: true,
				}
				if trace != want {
					t.Fatalf("missing candidate rank 7 trace = %+v, want %+v", trace, want)
				}
			})
		}

		t.Run("malformed OLD CURRENT rank 7 key widths return invalid-native-key integrity error", func(t *testing.T) {
			for _, tc := range []struct {
				name string
				key  func(*thcTag4Base) []byte
			}{
				{"39-byte key", func(*thcTag4Base) []byte { return thcRank7Key(3, [32]byte{})[:39] }},
				{"41-byte key", func(b *thcTag4Base) []byte { return append(bytes.Clone(thcRank7Key(3, b.archiveHsh)), 0x00) }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					bPub := thcNewTag4Base(t, StorageProfileArchiveV1, true)
					mustEnvironment(t, FixtureSeedRawRow(bPub.s, 7, tc.key(&bPub), thcHeightVal(2)))
					outPub := thcRunImage(bPub.s, bPub.o, 4, bPub.newRaw, bPub.limit, bPub.recs, nil)
					outPub.r.tuple(t, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit, -1)
					treeNativeError(t, outPub.r.err, operationUpdate, EngineIntegrity, codeProblem, errTreeImageNativeKey.Error(), nil)
					thcAssertConsumedSentinel(t, bPub.s, bPub.o, CommitTruthOld, outPub.r.err)

					bCross := thcNewTag4Base(t, StorageProfileArchiveV1, true)
					mustEnvironment(t, FixtureSeedRawRow(bCross.s, 7, tc.key(&bCross), thcHeightVal(2)))
					resCross := thcCommitCrossingSectionMode(t, bCross.s, 4, StorageProfileArchiveV1, bCross.recs, bCross.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), nil, nil)
					ce := thcAssertCommitUnknown(t, resCross, true)
					treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIntegrity, codeProblem, errTreeImageNativeKey.Error(), nil)
					thcAssertConsumedSentinel(t, bCross.s, bCross.o, CommitTruthUnknown, resCross.err)
				})
			}
		})

		t.Run("multi-key OLD CURRENT rank 7 accumulates shared inequality and continues to second hash", func(t *testing.T) {
			hdr2, h2 := thcHeaderAndHash(0x23)
			body2 := thcBodyForHeader(hdr2, 64)
			for _, tc := range []struct {
				name      string
				secondEIO bool
			}{
				{"first hash false and second hash true yields CommitTruthUnknown", false},
				{"first hash false and second hash IO error surfaces ReadbackCause", true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
					if h2 == b.archiveHsh {
						t.Fatal("second ARCHIVE block hash collided with base hash")
					}
					r2Val := thcRank2ValWith(h2, b.archiveHsh, thcWork(2))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 2, thcRank2Key(3, 2), r2Val))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 2, thcRank2Key(4, 2), r2Val))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 7, thcRank7Key(3, h2), thcHeightVal(2)))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 7, thcRank7Key(4, h2), thcHeightVal(2)))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 3, h2[:], hdr2))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 4, h2[:], body2))

					firstHash, secondHash := b.archiveHsh, h2
					if bytes.Compare(secondHash[:], firstHash[:]) < 0 {
						firstHash, secondHash = secondHash, firstHash
					}
					sawFirst, sawSecond, secondTrue := 0, 0, 0
					firstBeforeSecond := false
					res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
						baseEq := ops.merge.oldEqual
						ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
							if dbi.Rank == 4 && bytes.Equal(key, firstHash[:]) {
								sawFirst++
								return false, nil
							}
							if dbi.Rank == 4 && bytes.Equal(key, secondHash[:]) {
								if sawFirst == 1 && sawSecond == 0 {
									firstBeforeSecond = true
								}
								sawSecond++
								if tc.secondEIO {
									return false, nativeError(operationUpdate, codeEIO)
								}
								eq, err := baseEq(dbi, key, limit)
								if err == nil && eq {
									secondTrue++
								}
								return eq, err
							}
							return baseEq(dbi, key, limit)
						}
						return ops
					})
					_ = thcAssertCommitErr(t, res, CommitTruthUnknown, tc.secondEIO)
					thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
					if sawFirst != 1 || sawSecond != 1 || !firstBeforeSecond || (!tc.secondEIO && secondTrue != 1) {
						t.Fatalf("multi-key rank 7 shared hits = (first=%d, second=%d, firstBeforeSecond=%v, secondTrue=%d), want (1, 1, true, %v)",
							sawFirst, sawSecond, firstBeforeSecond, secondTrue, !tc.secondEIO)
					}
				})
			}
		})

		t.Run("wrong-generation, below-seek, and IO-failing OLD CURRENT rank 7 pulls surface exact ReadbackCause", func(t *testing.T) {
			for _, tc := range []struct {
				name            string
				wantIO          bool
				wantSharedCalls int
				wrapOldKey      func(b *thcTag4Base, base treeImageMergeNextV1) treeImageMergeNextV1
			}{
				{"wrong generation 40-byte key", false, 0, func(b *thcTag4Base, base treeImageMergeNextV1) treeImageMergeNextV1 {
					return func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
						if rank == 7 && bytes.Equal(prefix, b.tag3Recs[1].rows[2].key[:8]) {
							return thcRank7Key(99, b.archiveHsh), true, nil
						}
						return base(rank, prefix, seek, limit)
					}
				}},
				{"below-seek 40-byte key on second pull", false, 2, func(b *thcTag4Base, base treeImageMergeNextV1) treeImageMergeNextV1 {
					pulls := 0
					return func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
						if rank == 7 && bytes.Equal(prefix, b.tag3Recs[1].rows[2].key[:8]) {
							pulls++
							if pulls == 2 {
								return bytes.Clone(b.tag3Recs[1].rows[2].key), true, nil
							}
						}
						return base(rank, prefix, seek, limit)
					}
				}},
				{"cursor IO error on OLD CURRENT rank 7 pull", true, 0, func(b *thcTag4Base, base treeImageMergeNextV1) treeImageMergeNextV1 {
					return func(rank uint8, prefix, seek []byte, limit uint64) ([]byte, bool, error) {
						if rank == 7 && bytes.Equal(prefix, b.tag3Recs[1].rows[2].key[:8]) {
							return nil, false, nativeError(operationUpdate, codeEIO)
						}
						return base(rank, prefix, seek, limit)
					}
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					b := thcNewTag4Base(t, StorageProfileArchiveV1, true)
					sharedCalls := 0
					res := thcCommitCrossingSectionMode(t, b.s, 4, StorageProfileArchiveV1, b.recs, b.newRaw, 12, thcTag4SealLimit(StorageProfileArchiveV1), nil, func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
						ops.merge.oldNextKey = tc.wrapOldKey(&b, ops.merge.oldNextKey)
						baseEq := ops.merge.oldEqual
						ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
							if dbi.Rank == 3 || dbi.Rank == 4 {
								sharedCalls++
							}
							return baseEq(dbi, key, limit)
						}
						return ops
					})
					if tc.wantIO {
						_ = thcAssertCommitErr(t, res, CommitTruthUnknown, true)
					} else {
						ce := thcAssertCommitUnknown(t, res, true)
						treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIntegrity, codeProblem, errTreeImageNativeKey.Error(), nil)
					}
					thcAssertConsumedSentinel(t, b.s, b.o, CommitTruthUnknown, res.err)
					if sharedCalls != tc.wantSharedCalls {
						t.Fatalf("shared calls = %d, want %d", sharedCalls, tc.wantSharedCalls)
					}
				})
			}
		})

		t.Run("ARCHIVE shared comparison charges live rank 7 key and seek down to one byte", func(t *testing.T) {
			bShort := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			exactLimit := 2*uint64(len(bShort.archiveBdy)) + 40 + 8
			resShort := thcCommitCrossingSectionMode(t, bShort.s, 4, StorageProfileArchiveV1, bShort.recs, bShort.newRaw, 12, exactLimit-1, nil, nil)
			ce := thcAssertCommitUnknown(t, resShort, true)
			if !errors.Is(ce.ReadbackCause, errOperationReservationCapacity) {
				t.Fatalf("tight shared limit ReadbackCause = %v, want %v", ce.ReadbackCause, errOperationReservationCapacity)
			}
			thcAssertConsumedSentinel(t, bShort.s, bShort.o, CommitTruthUnknown, resShort.err)

			bExact := thcNewTag4Base(t, StorageProfileArchiveV1, true)
			resExact := thcCommitCrossingSectionMode(t, bExact.s, 4, StorageProfileArchiveV1, bExact.recs, bExact.newRaw, 12, exactLimit, nil, nil)
			_ = thcAssertCommitErr(t, resExact, CommitTruthNew, false)
			thcAssertConsumedSentinel(t, bExact.s, bExact.o, CommitTruthNew, resExact.err)

			t.Run("second rank 7 key charges held candidate key, borrowed key, and 41-byte seek", func(t *testing.T) {
				hdr2, h2 := thcHeaderAndHash(0x23)
				seedSecond := func(b *thcTag4Base) {
					if h2 == b.archiveHsh {
						t.Fatal("second ARCHIVE block hash collided with base hash")
					}
					body2 := thcBodyForHeader(hdr2, len(b.archiveBdy)-len(hdr2)-1)
					if len(body2) != len(b.archiveBdy) {
						t.Fatalf("second ARCHIVE body length = %d, want %d", len(body2), len(b.archiveBdy))
					}
					r2Val := thcRank2ValWith(h2, b.archiveHsh, thcWork(2))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 2, thcRank2Key(3, 2), r2Val))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 2, thcRank2Key(4, 2), r2Val))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 7, thcRank7Key(3, h2), thcHeightVal(2)))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 7, thcRank7Key(4, h2), thcHeightVal(2)))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 3, bytes.Clone(h2[:]), bytes.Clone(hdr2)))
					mustEnvironment(t, FixtureSeedRawRow(b.s, 4, bytes.Clone(h2[:]), body2))
				}
				countRank4 := func(calls *int) func(treeImageReadOpsV1) treeImageReadOpsV1 {
					return func(ops treeImageReadOpsV1) treeImageReadOpsV1 {
						baseEq := ops.merge.oldEqual
						ops.merge.oldEqual = func(dbi DBI, key []byte, limit uint64) (bool, error) {
							if dbi.Rank == 4 {
								*calls++
							}
							return baseEq(dbi, key, limit)
						}
						return ops
					}
				}

				bShort2 := thcNewTag4Base(t, StorageProfileArchiveV1, true)
				seedSecond(&bShort2)
				exactLimit2 := 2*uint64(len(bShort2.archiveBdy)) + 40 + 40 + 41
				if exactLimit2 != 131_331 {
					t.Fatalf("second rank 7 key exact limit = %d, want 131331", exactLimit2)
				}
				shortRank4 := 0
				resShort2 := thcCommitCrossingSectionMode(t, bShort2.s, 4, StorageProfileArchiveV1, bShort2.recs, bShort2.newRaw, 12, exactLimit2-1, nil, countRank4(&shortRank4))
				ce2 := thcAssertCommitUnknown(t, resShort2, true)
				if !errors.Is(ce2.ReadbackCause, errOperationReservationCapacity) {
					t.Fatalf("second-key tight shared limit ReadbackCause = %v, want %v", ce2.ReadbackCause, errOperationReservationCapacity)
				}
				thcAssertConsumedSentinel(t, bShort2.s, bShort2.o, CommitTruthUnknown, resShort2.err)
				if shortRank4 != 2 {
					t.Fatalf("second-key tight shared limit rank 4 calls = %d, want 2", shortRank4)
				}

				bExact2 := thcNewTag4Base(t, StorageProfileArchiveV1, true)
				seedSecond(&bExact2)
				exactRank4 := 0
				resExact2 := thcCommitCrossingSectionMode(t, bExact2.s, 4, StorageProfileArchiveV1, bExact2.recs, bExact2.newRaw, 12, exactLimit2, nil, countRank4(&exactRank4))
				_ = thcAssertCommitErr(t, resExact2, CommitTruthNew, false)
				thcAssertConsumedSentinel(t, bExact2.s, bExact2.o, CommitTruthNew, resExact2.err)
				if exactRank4 != 2 {
					t.Fatalf("second-key exact shared limit rank 4 calls = %d, want 2", exactRank4)
				}
			})
		})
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
