//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha3"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// TestImageCompleteMDBXFixtureDamage writes prior and damaged rows past the ordinary update and checks PlanImageCompleteMDBX outcomes and untouched stored bytes.
func TestImageCompleteMDBXFixtureDamage(t *testing.T) {
	raw := func(t *testing.T, w *historyTestWorld, rows []mdbx.Mutation) {
		for _, row := range rows {
			seedHistoryRow(t, w, row.DBI.Rank, row.Key, row.Literal)
		}
	}
	kept := func(t *testing.T, w *historyTestWorld, rows []mdbx.Mutation) {
		for _, row := range rows {
			same, err := mdbx.FixtureRawRowEqual(w.store, row.DBI.Rank, row.Key, row.Literal)
			logicalMDBXAssert(t, err == nil && same, "prior row of rank %d: %v", row.DBI.Rank, err)
		}
	}
	stored := completeBase720.world(t, 0xd1).keep(t)
	testCompleteSeeds(t, stored, raw, kept)
	t.Run("counters_and_bindings", func(t *testing.T) { testCompleteFixtureCountersAndBindings(t, stored) })
	t.Run("indexes", func(t *testing.T) { testCompleteFixtureIndexes(t, stored) })
	t.Run("shared_header", func(t *testing.T) { testCompleteFixtureSharedHeader(t, stored) })
	t.Run("evidence_conflict", func(t *testing.T) { testCompleteFixtureEvidenceConflict(t, stored) })
	t.Run("damage_beats_late_cancel", func(t *testing.T) { testCompleteFixtureDamageBeatsLateCancel(t, stored) })
	t.Run("row_widths", func(t *testing.T) { testCompleteFixtureRowWidths(t, stored) })
}

func TestImageCompleteMDBXFixtureFaults(t *testing.T) {
	pruned, archive := completeBase720.world(t, 0xd2), completeArchive.world(t, 0xd3)
	live := func(t testing.TB, want uint64) {
		t.Helper()
		got := mdbx.FixtureReservationLive(pruned.owner)
		logicalMDBXAssert(t, got == want, "live hold = %d, want %d", got, want)
	}
	t.Run("pass_reads", func(t *testing.T) { testCompleteFixturePassReads(t, pruned, 1_448, 0, 6, 727) })
	t.Run("body_reads", func(t *testing.T) { testCompleteFixtureBodyReads(t, archive) })
	t.Run("body_third_read", func(t *testing.T) { testCompleteFixtureThirdRead(t, archive) })
	t.Run("growth", func(t *testing.T) { testCompleteFixtureGrowth(t, pruned, archive) })
	t.Run("access_limits", func(t *testing.T) { testCompleteFixtureAccessLimits(t, pruned) })
	stored := completeBase720.world(t, 0xd5).keep(t)
	t.Run("reader_eio", func(t *testing.T) { testCompleteFixtureReaderEIO(t, stored) })
	t.Run("foreign_reader_no_gets", func(t *testing.T) { testCompleteFixtureForeignReaderNoGets(t, stored) })
	t.Run("rejected_offer", func(t *testing.T) { testCompleteRejection(t, pruned, live) })
	t.Run("unwound_offer", func(t *testing.T) { testCompleteUnwoundOffer(t, pruned, live) })
	t.Run("commit", testCompleteFixtureCommit)
	t.Run("canceled_commit", func(t *testing.T) { testCompleteFixtureCanceledCommit(t, pruned) })
}

// probeCompleteReads observes keyed reads, range pulls and the separate canonical tip cursor during one update.
func probeCompleteReads(t *testing.T, r *completeRun) *mdbx.SelectedDamageEvidence {
	t.Helper()
	counts := r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
	selected := r.arm
	r.arm = func(run func()) {
		tip, err := mdbx.FixtureCanonicalTipStep(r.w.store, 1, nil, nil, false, func() { selected(run) })
		logicalMDBXAssert(t, err == nil && tip == (mdbx.CanonicalTipStepFixtureEvidence{}), "canonical tip cursor: %+v, %v", tip, err)
	}
	return counts
}

func completeTotalNativeGets(ev mdbx.SelectedDamageEvidence) uint64 {
	points := ev.NodeGets
	for _, gets := range ev.OldGets {
		points += gets
	}
	return points
}

func probeCompleteWalkBaseline(t *testing.T, w *historyTestWorld, bound uint64) (*completeRun, mdbx.SelectedDamageEvidence) {
	t.Helper()
	short := newCompleteRun(w, bound)
	short.stopAfterWalk = true
	none := probeCompleteReads(t, short)
	short.hook = func(string) {
		short.hook = nil
		assertHistoryLive(t, w.owner, short.held())
		short.assertSpent(t, historyBudget{}, ImageCompleteHistoryObservedV1{})
	}
	logicalMDBXAssert(t, any(short.refused(t)) == any(errHistoryStop) && len(short.grown) == 0, "the attempt went on after its walk")
	logicalMDBXAssert(t, short.hook == nil && none.BeginOld == 1 && none.OldGets[0] == 4, "native calls without planner %+v", *none)
	logicalMDBXAssert(t, short.alias.Spent().PointReads == completeTotalNativeGets(*none), "charged %d point reads for %d gets", short.alias.Spent().PointReads, completeTotalNativeGets(*none))
	return short, *none
}

func assertCompletePlanNativeDelta(t *testing.T, w *historyTestWorld, walkOnly, planned mdbx.SelectedDamageEvidence) {
	t.Helper()
	want := walkOnly
	want.OldGets[0] += 9
	if w.intent.Profile != mdbx.StorageProfileArchiveV1 {
		heights := w.path.baseHeight + 1
		want.OldGets[2] += 2 * heights
		want.OldGets[3] += heights
		want.OldGets[7] += 2 * heights
		want.OldPulls[2] += 2
		want.OldPulls[7] += 2
	}
	logicalMDBXAssert(t, planned == want && planned.BeginWrite == 0 && planned.Commits == 0, "native plan delta: got=%+v want=%+v walk=%+v", planned, want, walkOnly)
}

// testCompleteFixturePassReads verifies that Replay adds zero native reads beyond PlanImageCompleteMDBX across rejected, refused and repeated passes.
func testCompleteFixturePassReads(t *testing.T, w *historyTestWorld, bound uint64, rejected ...int) (*completeRun, mdbx.SelectedDamageEvidence) {
	t.Helper()
	_, walkCounts := probeCompleteWalkBaseline(t, w, bound)
	baseRun := newCompleteRun(w, bound)
	baseCounts := probeCompleteReads(t, baseRun)
	baseRun.direct(t, func(mdbx.TreeImagePublicationV1, *mdbx.Reader) {})
	assertCompletePlanNativeDelta(t, w, walkCounts, *baseCounts)
	logicalMDBXAssert(t, baseRun.alias.Spent().PointReads == completeTotalNativeGets(*baseCounts), "plan points %d vs gets %d", baseRun.alias.Spent().PointReads, completeTotalNativeGets(*baseCounts))
	attempt := func(name string, use func(r *completeRun, replay completeReplay, reader *mdbx.Reader)) (*completeRun, mdbx.SelectedDamageEvidence) {
		r := newCompleteRun(w, bound)
		counts := probeCompleteReads(t, r)
		r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) { use(r, publication.Replay, reader) })
		logicalMDBXAssert(t, *counts == *baseCounts, "native calls with %s %+v, baseline %+v", name, *counts, *baseCounts)
		return r, *counts
	}
	testCompleteFixturePassVariants(t, w, attempt, rejected...)
	return attempt("five passes and a sixth", func(r *completeRun, replay completeReplay, reader *mdbx.Reader) {
		for range 5 {
			r.whole(t, replay, reader)
		}
		r.exhausted(t, replay, reader)
	})
}

func testCompleteFixturePassVariants(t *testing.T, w *historyTestWorld, attempt func(string, func(*completeRun, completeReplay, *mdbx.Reader)) (*completeRun, mdbx.SelectedDamageEvidence), rejected ...int) {
	t.Helper()
	for _, stop := range rejected {
		attempt(fmt.Sprintf("the rejected offer %d", stop), func(r *completeRun, replay completeReplay, reader *mdbx.Reader) {
			count, err := r.pass(t, replay, reader, func(at int, _ mdbx.TreeImageRecordV1) error {
				if at == stop {
					return errHistoryEffect
				}
				return nil
			})
			logicalMDBXAssert(t, any(err) == any(errHistoryEffect) && count.offers == stop+1, "rejected offer: %v after %d offers", err, count.offers)
		})
	}
	refused := func(name string, fault func(r *completeRun) int) {
		attempt(name, func(r *completeRun, replay completeReplay, reader *mdbx.Reader) {
			want := fault(r)
			count, err := r.pass(t, replay, reader, nil)
			logicalMDBXAssert(t, err != nil && count.offers == want, "pass with %s: %v after %d offers, want %d", name, err, count.offers, want)
		})
	}
	refused("a canceled context", func(r *completeRun) int { r.end(context.Canceled); return 0 })
	refused("a revoked source", func(r *completeRun) int { r.revoked = true; return 0 })
	if w.intent.Profile == mdbx.StorageProfilePrunedV1 {
		renonce := func(fact *ImageCompleteHeaderFactV1) { completeRenonce(t, fact, false) }
		refused("a failed lookup", func(r *completeRun) int {
			return r.atHeight5(false, func(*ImageCompleteHeaderFactV1) { r.lookup = func() error { return errHistoryEffect } })
		})
		refused("a changed header before a quartet", func(r *completeRun) int { return r.atHeight5(false, renonce) })
		refused("a changed header before a shared header", func(r *completeRun) int { return r.atHeight5(true, renonce) })
	}
}

// testCompleteFixtureBodyReads compares the native reads and the body debits of a history check alone with those of a whole attempt.
func testCompleteFixtureBodyReads(t *testing.T, w *historyTestWorld) {
	history := newHistoryRead(w, historyUniformBudget(1<<30))
	reads, failure, err := history.probed(t, nil)
	logicalMDBXAssert(t, err == nil && failure == nil, "history check: %v", err)
	r, counts := testCompleteFixturePassReads(t, w, 6, 0, 5)
	for _, rank := range []int{2, 3, 4, 7} {
		logicalMDBXAssert(t, counts.OldGets[rank] == reads.gets[rank] && counts.OldPulls[rank] == reads.pulls[rank], "rank %d: %d gets and %d pulls, the check alone has %d and %d", rank, counts.OldGets[rank], counts.OldPulls[rank], reads.gets[rank], reads.pulls[rank])
	}
	logicalMDBXAssert(t, reads.gets[4] == 1_442 && counts.BeginWrite == 0 && counts.Commits == 0, "body gets %d, writes %d, commits %d", reads.gets[4], counts.BeginWrite, counts.Commits)
	alone, whole := history.alias.Spent(), r.alias.Spent()
	logicalMDBXAssert(t, alone.BodyBytes == 214_858 && whole.BodyBytes == alone.BodyBytes && whole.BodyVisits == alone.BodyVisits, "body debits: %+v and %+v", alone, whole)
}

// testCompleteFixtureThirdRead arms a fault on the third read of the genesis body, which no part of the attempt may reach.
func testCompleteFixtureThirdRead(t *testing.T, w *historyTestWorld) {
	r := newCompleteRun(w, 6)
	gets := r.bodyFault(t, true, w.facts[0].Hash)
	r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
		r.whole(t, publication.Replay, reader)
	})
	logicalMDBXAssert(t, *gets == 2, "genesis body gets = %d", *gets)
}

// testCompleteFixtureGrowth leaves the reservation of the descriptor one byte short or exactly free beside the source, what construct
// holds and both temporary holds.
func testCompleteFixtureGrowth(t *testing.T, pruned, archive *historyTestWorld) {
	const temporary uint64 = 8_389_120 // the hold of the scope and that of the walk
	for _, tc := range []struct {
		name        string
		w           *historyTestWorld
		shape       completeShape
		lane        bool // the competitor uses the account of the attempt
		limit, hold uint64
	}{
		{"pruned_lane", pruned, completeBase720, true, 154_611_183, 4_325_376},
		{"pruned_aggregate", pruned, completeBase720, false, 805_306_368, 4_325_376},
		{"archive_lane", archive, completeArchive, true, 154_611_183, 4_194_304},
		{"archive_aggregate", archive, completeArchive, false, 805_306_368, 4_194_304},
	} {
		source := completeHoldSource(tc.w)
		logicalMDBXAssert(t, source >= 15_841*264, "%d bytes are charged for 15841 headers", source)
		attempt := func(t *testing.T, missing, kept uint64) *completeRun {
			r, competitor := newCompleteRun(tc.w, uint64(tc.shape.records)), uint64(0)
			r.beside = func(account *mdbx.OperationAccount, run func() error) (err error) {
				competitor = tc.limit - temporary - r.held() - tc.hold + missing
				inside := func() error {
					err := run()
					assertHistoryLive(t, tc.w.owner, r.held()+competitor+ImageSeedWalkResultBytesV1+kept)
					return err
				}
				if tc.lane {
					return account.WithReservation(competitor, inside)
				}
				rtCharges(t, tc.w.owner, competitor, func() { err = inside() })
				return err
			}
			r.growth = func(grow func(uint64) error, bytes uint64) error {
				assertHistoryLive(t, tc.w.owner, r.held()+competitor+temporary)
				err := grow(bytes)
				assertHistoryLive(t, tc.w.owner, r.held()+competitor+temporary+kept)
				return err
			}
			return r
		}
		t.Run(tc.name+"/short", func(t *testing.T) {
			r := attempt(t, 1, 0)
			err := r.refused(t)
			assertHistoryRefusal(t, err, imageHistoryCapacity, errors.Unwrap(err))
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(errors.Unwrap(err)) && len(r.grown) == 1 && r.grown[0] == tc.hold, "requests for %v bytes: %v", r.grown, err)
			assertHistoryLive(t, tc.w.owner, 0)
			tc.shape.assertPaid(t, r, 1)
		})
		t.Run(tc.name+"/exact", func(t *testing.T) {
			r := attempt(t, 0, tc.hold)
			r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
				assertHistoryLive(t, tc.w.owner, r.held()+tc.hold)
				r.whole(t, publication.Replay, reader)
				assertHistoryLive(t, tc.w.owner, r.held()+tc.hold)
			})
			assertHistoryLive(t, tc.w.owner, 0)
			tc.shape.assertPaid(t, r, 1)
		})
	}
}

// testCompleteFixtureCommit commits, loses the result of the commit and ends the context before the comparison that follows. The store keeps the error, and
// after a new open the first update finds every row of the descriptor.
func testCompleteFixtureCommit(t *testing.T) {
	w := completeBase720.world(t, 0xd4)
	r, passes, accepted := newCompleteRun(w, 1_448), 0, 0
	r.begin(t)
	counts := r.selected(t, mdbx.SelectedDamageCommitNew, 0, nil)
	truth, stage, err := r.launch(t, r.native(func(publication *mdbx.TreeImagePublicationV1) {
		replay := publication.Replay
		publication.Replay = func(reader *mdbx.Reader, yield func(mdbx.TreeImageRecordV1) error) error {
			if passes++; passes == 5 {
				r.end(context.Canceled)
			}
			return replay(reader, yield)
		}
	}, func(_, _ int, forward func() error) error {
		err := forward()
		if err == nil {
			accepted++
		}
		return err
	}))
	logicalMDBXAssert(t, truth == mdbx.CommitTruthNew && stage == mdbx.UpdateStageCommitMayHaveCrossed, "update tuple: %v %v %v", truth, stage, err)
	lost, ok := any(err).(*mdbx.CommitError)
	logicalMDBXAssert(t, ok && lost.Truth == mdbx.CommitTruthNew && lost.ReadbackCause == nil, "commit error: %v", err)
	logicalMDBXAssert(t, passes == 5 && accepted == 7_240 && counts.Commits == 1 && counts.BeginRead == 1, "%d passes with %d offers, native counts %+v", passes, accepted, *counts)
	operation := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		truth, stage, index, next := w.store.UpdateImageV1(account, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
			logicalMDBXAssert(t, false, "the store entered a planner after the lost commit")
			return mdbx.TreeImagePublicationV1{}, errHistoryStop
		})
		logicalMDBXAssert(t, truth == mdbx.CommitTruthNew && stage == mdbx.UpdateStagePrewrite && index == -1 && any(next) == any(err), "next update: %v %v %d %v, want %v", truth, stage, index, next, err)
		return nil
	})
	logicalMDBXAssert(t, operation == nil, "next operation: %v", operation)
	assertHistoryLive(t, w.owner, 0)
	w.store, err = mdbx.OpenTreeV1(w.dir, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "open after the commit: %v", err)
	readCompleteRows(t, w, func(get func(int, []byte) ([]byte, bool), _ *mdbx.Reader) {
		authority, _ := get(0, []byte{2})
		logicalMDBXAssert(t, bytes.Equal(authority, r.fx.wantAuth), "authority after the commit %x", authority)
		for at, record := range r.want {
			for _, row := range record.Rows {
				if row.Key != nil {
					stored, present := get(int(row.DBI.Rank), row.Key)
					logicalMDBXAssert(t, present && bytes.Equal(stored, row.Literal), "row %x of offer %d after the commit: %x, want %x", row.Key, at, stored, row.Literal)
				}
			}
		}
	})
	assertHistoryLive(t, w.owner, 0)
}

// testCompleteFixtureCanceledCommit ends the context inside the last offer of the fourth pass, the last one before the commit. The writer has started then, so
// the store keeps the refusal, and the old state is read after a new open.
func testCompleteFixtureCanceledCommit(t *testing.T, w *historyTestWorld) {
	r, last := newCompleteRun(w, 1_448), 0
	old := r.begin(t)
	counts := r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
	truth, stage, err := r.launch(t, r.native(nil, func(pass, at int, forward func() error) error {
		last = pass
		err := forward()
		if pass == 4 && at == 1_447 {
			r.end(context.Canceled)
		}
		return err
	}))
	assertHistoryRefusal(t, err, imageHistoryCanceled, context.Canceled)
	logicalMDBXAssert(t, truth == mdbx.CommitTruthOld && stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit && last == 4 && counts.BeginWrite == 1 && counts.Commits == 0, "update tuple: %v %v in pass %d, native counts %+v", truth, stage, last, *counts)
	r.next(t, old, err)
	w.store, err = mdbx.OpenTreeV1(w.dir, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "open after the refusal: %v", err)
	r.next(t, old, nil)
	assertHistoryLive(t, w.owner, 0)
}

func buildCompleteAlternateEvidence(t *testing.T, w *historyTestWorld) (wantEvKey, wantEv, altEv []byte, altEvID [32]byte) {
	t.Helper()
	raw := rtImageRow(t, &btWorld{s: w.store}, []byte{2})
	r := newCompleteRun(w, 1)
	r.oracle(t, raw)
	wantEvKey = slices.Concat([]byte{0x12}, r.fx.wantEvID[:])
	altCP := r.fx.wantComplete
	altCP.OriginalSourceIntent.Context.ReleasePinDigest = testHashByte(0x56)
	tree := completeMust(mdbx.DecodeTreeAuthorityV1(r.fx.wantAuth))
	altAuth := logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(tree, altCP, !altCP.OriginalSourceIntent.Replacement))
	dest := altCP.Destination
	altEv = logicalMDBXMust((mdbx.TreeEvidenceV1{OriginalDatabaseID: dest.DatabaseID, OriginalCurrentID: dest.TargetCurrentID, OriginalLagID: dest.TargetLagID, Payload: altAuth}).Encode())
	altEvID = sha3.Sum256(altEv)
	return wantEvKey, r.fx.wantEv, altEv, altEvID
}

func seedCompleteGenesisQuartet(t *testing.T, w *historyTestWorld, withHeader bool) {
	t.Helper()
	for i, rank := range []uint8{2, 2, 7, 7} {
		row := w.indexRow(t, rank, historyRoles[i%2], 0)
		seedHistoryRow(t, w, rank, row.Key, row.Value)
	}
	if withHeader {
		seedHistoryRow(t, w, 3, w.facts[0].Hash[:], w.facts[0].RawHeader[:])
	}
}

func completeFixtureShortLane(r *completeRun) func(*mdbx.OperationAccount, func() error) error {
	return func(account *mdbx.OperationAccount, run func() error) error {
		competitor := uint64(154_611_183) - 8_389_120 - r.held() - completeHoldPruned + 1
		return account.WithReservation(competitor, run)
	}
}

func testCompleteFixtureCountersAndBindings(t *testing.T, stored *historyStored) {
	wrongCounter := mdbx.LogicalCounterValue(89, 1)
	wantCounter := mdbx.LogicalCounterValue(534, 6)
	counterRow := func(role ImageSeedRoleV1, gen uint64) imageHistoryRow {
		return imageHistoryRow{rank: 0, role: role, generation: gen, key: btMeta(0x10, gen)}
	}
	bindingRow := func(role ImageSeedRoleV1, gen uint64) imageHistoryRow {
		return imageHistoryRow{rank: 0, role: role, generation: gen, key: btMeta(0x11, gen)}
	}
	t.Run("both_wrong", func(t *testing.T) {
		w := stored.open(t)
		seedHistoryRow(t, w, 0, btMeta(0x10, 3), wrongCounter)
		seedHistoryRow(t, w, 0, btMeta(0x10, 4), wrongCounter)
		r := newCompleteRun(w, 1_448)
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, counterRow(ImageSeedRoleCurrentV1, 3), imageHistoryVerdict{imageHistoryControlDamage, imageHistoryLogicalCounter, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, allImageChecks(bytes.Equal(failure.value, wrongCounter), bytes.Equal(failure.want, wantCounter), len(r.grown) == 0), "both wrong counters")
	})
	t.Run("lag_wrong", func(t *testing.T) {
		w := stored.open(t)
		seedHistoryRow(t, w, 0, btMeta(0x10, 4), wrongCounter)
		r := newCompleteRun(w, 1_448)
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, counterRow(ImageSeedRoleLagV1, 4), imageHistoryVerdict{imageHistoryControlDamage, imageHistoryLogicalCounter, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, allImageChecks(bytes.Equal(failure.value, wrongCounter), bytes.Equal(failure.want, wantCounter), len(r.grown) == 0), "lag wrong counter")
	})
	for _, tc := range []struct {
		name string
		role ImageSeedRoleV1
		gen  uint64
	}{{"missing_current", ImageSeedRoleCurrentV1, 3}, {"missing_lag", ImageSeedRoleLagV1, 4}} {
		t.Run(tc.name, func(t *testing.T) {
			w := stored.open(t)
			dropHistoryRow(t, w, 0, btMeta(0x10, tc.gen))
			r := newCompleteRun(w, 1_448)
			failure, err := r.planRefused(t, false)
			assertHistoryEvidence(t, failure, err, counterRow(tc.role, tc.gen), imageHistoryVerdict{imageHistoryStoredRow, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
			logicalMDBXAssert(t, len(r.grown) == 0, "missing counter grew")
		})
	}
	testCompleteFixtureUnexpectedBindings(t, stored, bindingRow)
	testCompleteFixtureCounterPriority(t, stored, counterRow, bindingRow)
}

func testCompleteFixtureUnexpectedBindings(t *testing.T, stored *historyStored, bindingRow func(ImageSeedRoleV1, uint64) imageHistoryRow) {
	for _, tc := range []struct {
		name string
		role ImageSeedRoleV1
		gen  uint64
	}{{"unexpected_current_binding", ImageSeedRoleCurrentV1, 3}, {"unexpected_lag_binding", ImageSeedRoleLagV1, 4}} {
		t.Run(tc.name, func(t *testing.T) {
			w := stored.open(t)
			probe := newCompleteRun(w, 1)
			probe.oracle(t, rtImageRow(t, &btWorld{s: w.store}, []byte{2}))
			rawBind := probe.fx.wantCurBind
			if tc.role == ImageSeedRoleLagV1 {
				rawBind = probe.fx.wantLagBind
			}
			seedHistoryRow(t, w, 0, btMeta(0x11, tc.gen), rawBind)
			r := newCompleteRun(w, 1_448)
			failure, err := r.planRefused(t, false)
			assertHistoryEvidence(t, failure, err, bindingRow(tc.role, tc.gen), imageHistoryVerdict{imageHistoryControlDamage, imageHistoryRootBinding, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
			logicalMDBXAssert(t, allImageChecks(bytes.Equal(failure.value, rawBind), len(r.grown) == 0), "unexpected binding %s", tc.name)
		})
	}
}

func testCompleteFixtureCounterPriority(t *testing.T, stored *historyStored, counterRow, bindingRow func(ImageSeedRoleV1, uint64) imageHistoryRow) {
	t.Run("missing_current_beats_lag_binding", func(t *testing.T) {
		w := stored.open(t)
		probe := newCompleteRun(w, 1)
		probe.oracle(t, rtImageRow(t, &btWorld{s: w.store}, []byte{2}))
		dropHistoryRow(t, w, 0, btMeta(0x10, 3))
		seedHistoryRow(t, w, 0, btMeta(0x11, 4), probe.fx.wantLagBind)
		r := newCompleteRun(w, 1_448)
		var beforePoints uint64
		r.editPlan = func(*ImageCompletePlanRequestV1) { beforePoints = r.alias.Spent().PointReads }
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, counterRow(ImageSeedRoleCurrentV1, 3), imageHistoryVerdict{imageHistoryStoredRow, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
		logicalMDBXAssert(t, allImageChecks(r.alias.Spent().PointReads == beforePoints+5, len(r.grown) == 0), "missing counter read binding: %d", r.alias.Spent().PointReads-beforePoints)
	})
	t.Run("bad_binding_beats_evidence", func(t *testing.T) {
		w := stored.open(t)
		probe := newCompleteRun(w, 1)
		probe.oracle(t, rtImageRow(t, &btWorld{s: w.store}, []byte{2}))
		wantKey, _, altEv, _ := buildCompleteAlternateEvidence(t, w)
		seedHistoryRow(t, w, 0, btMeta(0x11, 3), probe.fx.wantCurBind)
		seedHistoryRow(t, w, 0, wantKey, altEv)
		r := newCompleteRun(w, 1_448)
		var beforePoints uint64
		r.editPlan = func(*ImageCompletePlanRequestV1) { beforePoints = r.alias.Spent().PointReads }
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, bindingRow(ImageSeedRoleCurrentV1, 3), imageHistoryVerdict{imageHistoryControlDamage, imageHistoryRootBinding, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, allImageChecks(r.alias.Spent().PointReads == beforePoints+7, len(r.grown) == 0), "bad binding read evidence: %d", r.alias.Spent().PointReads-beforePoints)
	})
}

func testCompleteFixtureIndexes(t *testing.T, stored *historyStored) {
	t.Run("partial_quartet_lag_surplus", func(t *testing.T) { testCompleteFixturePartialQuartetLag(t, stored) })
	t.Run("inverse_faults", func(t *testing.T) { testCompleteFixtureInverseFaults(t, stored) })
	t.Run("surplus_inverse_above_base", func(t *testing.T) { testCompleteFixtureSurplusInverseAboveBase(t, stored) })
	t.Run("surplus_inverse_nested_capacity", func(t *testing.T) { testCompleteFixtureSurplusInverseCapacity(t, stored) })
	t.Run("rank2_genesis_fields", func(t *testing.T) { testCompleteFixtureRank2Genesis(t, stored) })
	t.Run("rank2_above_base", func(t *testing.T) { testCompleteFixtureRank2AboveBase(t, stored) })
	t.Run("rank2_h1_below_genesis", func(t *testing.T) { testCompleteFixtureRank2H1Below(t, stored) })
	t.Run("missing_inverse_priority", func(t *testing.T) { testCompleteFixtureInversePriority(t, stored) })
	t.Run("h2_quartet_work", func(t *testing.T) { testCompleteFixtureH2QuartetWork(t, stored) })
}

func testCompleteFixturePartialQuartetLag(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	row := w.indexRow(t, 2, ImageSeedRoleLagV1, 0)
	seedHistoryRow(t, w, 2, row.Key, row.Value)
	r := newCompleteRun(w, 1_448)
	failure, err := r.planRefused(t, false)
	assertHistoryEvidence(t, failure, err, w.historyPoint(t, 2, ImageSeedRoleLagV1, 0), imageHistoryVerdict{imageHistoryStoredRow, imageHistorySurplusRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
	logicalMDBXAssert(t, len(r.grown) == 0, "surplus lag quartet row grew")
}

func testCompleteFixtureDanglingInverse(t *testing.T, stored *historyStored, role ImageSeedRoleV1) {
	w := stored.open(t)
	seedCompleteGenesisQuartet(t, w, true)
	gen, tipHash := w.generation(role), w.facts[w.path.tipHeight].Hash
	tipKey := logicalMDBXMust(mdbx.CanonicalOwnerKey(gen, tipHash))
	logicalMDBXAssert(t, bytes.Compare(tipKey, w.indexRow(t, 7, role, 0).Key) < 0, "dangling tip inverse must sort first")
	seedHistoryRow(t, w, 7, tipKey, mdbx.CanonicalOwnerValue(1))
	r := newCompleteRun(w, 1_448)
	failure, err := r.planRefused(t, false)
	wantRow := imageHistoryRow{rank: 7, role: role, known: true, generation: gen, height: 1, hash: tipHash, key: tipKey}
	assertHistoryEvidence(t, failure, err, wantRow, imageHistoryVerdict{imageHistoryStoredRow, imageHistorySurplusRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
	logicalMDBXAssert(t, allImageChecks(failure.ordinal == 0, len(r.grown) == 0), "dangling inverse ordinal=%d", failure.ordinal)
}

func testCompleteFixtureSurplusInverseAboveBase(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	gen, tipHash := w.generation(ImageSeedRoleCurrentV1), w.facts[w.path.tipHeight].Hash
	tipKey := logicalMDBXMust(mdbx.CanonicalOwnerKey(gen, tipHash))
	seedHistoryRow(t, w, 7, tipKey, mdbx.CanonicalOwnerValue(721))
	r := newCompleteRun(w, 1_448)
	counts := probeCompleteReads(t, r)
	r.editPlan = func(*ImageCompletePlanRequestV1) {
		left := historyUniformBudget(10_000_000)
		left.PointReads = 4 + 4 + 721*5
		r.leave(left)
	}
	failure, err := r.planRefused(t, false)
	wantRow := imageHistoryRow{rank: 7, role: ImageSeedRoleCurrentV1, known: true, generation: gen, height: 721, hash: tipHash, key: tipKey}
	assertHistoryEvidence(t, failure, err, wantRow, imageHistoryVerdict{imageHistoryStoredRow, imageHistorySurplusRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
	logicalMDBXAssert(t, allImageChecks(failure.ordinal == 0, counts.OldGets[2] == 1_442, len(r.grown) == 0), "above-base inverse ordinal=%d rank2=%d", failure.ordinal, counts.OldGets[2])
}

func testCompleteFixtureInverseFaults(t *testing.T, stored *historyStored) {
	for _, role := range historyRoles {
		tag := "current"
		if role == ImageSeedRoleLagV1 {
			tag = "lag"
		}
		t.Run("omit/"+tag, func(t *testing.T) {
			w := stored.open(t)
			seedCompleteGenesisQuartet(t, w, true)
			dropHistoryRow(t, w, 7, w.indexRow(t, 7, role, 0).Key)
			r := newCompleteRun(w, 1_448)
			failure, err := r.planRefused(t, false)
			assertHistoryEvidence(t, failure, err, w.historyPoint(t, 7, role, 0), imageHistoryVerdict{imageHistoryStoredRow, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
			logicalMDBXAssert(t, len(r.grown) == 0, "omitted inverse grew")
		})
		t.Run("wrong_height/"+tag, func(t *testing.T) {
			w := stored.open(t)
			seedCompleteGenesisQuartet(t, w, true)
			row := w.indexRow(t, 7, role, 0)
			seedHistoryRow(t, w, 7, row.Key, mdbx.CanonicalOwnerValue(1))
			r := newCompleteRun(w, 1_448)
			failure, err := r.planRefused(t, false)
			assertHistoryEvidence(t, failure, err, w.historyPoint(t, 7, role, 0), imageHistoryVerdict{imageHistoryStoredRow, imageHistoryOwnerHeight, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
			logicalMDBXAssert(t, allImageChecks(bytes.Equal(failure.value, mdbx.CanonicalOwnerValue(1)), bytes.Equal(failure.want, mdbx.CanonicalOwnerValue(0)), len(r.grown) == 0), "wrong inverse height")
		})
		t.Run("surplus_tip/"+tag, func(t *testing.T) {
			w := stored.open(t)
			seedCompleteGenesisQuartet(t, w, true)
			gen, tipHash := w.generation(role), w.facts[w.path.tipHeight].Hash
			tipKey := logicalMDBXMust(mdbx.CanonicalOwnerKey(gen, tipHash))
			logicalMDBXAssert(t, bytes.Compare(tipKey, w.indexRow(t, 7, role, 0).Key) < 0, "tip inverse must sort first")
			seedHistoryRow(t, w, 7, tipKey, mdbx.CanonicalOwnerValue(0))
			r := newCompleteRun(w, 1_448)
			failure, err := r.planRefused(t, false)
			wantRow := imageHistoryRow{rank: 7, role: role, known: true, generation: gen, height: 0, hash: tipHash, key: tipKey}
			assertHistoryEvidence(t, failure, err, wantRow, imageHistoryVerdict{imageHistoryStoredRow, imageHistorySurplusRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
			logicalMDBXAssert(t, allImageChecks(failure.ordinal == 0, len(r.grown) == 0), "surplus tip inverse ordinal=%d", failure.ordinal)
		})
		t.Run("dangling_absent_rank2/"+tag, func(t *testing.T) { testCompleteFixtureDanglingInverse(t, stored, role) })
	}
}

func testCompleteFixtureSurplusInverseCapacity(t *testing.T, stored *historyStored) {
	for _, role := range historyRoles {
		tag, extra, wantOldGets2 := "current", uint64(0), uint64(1_442)
		if role == ImageSeedRoleLagV1 {
			tag, extra, wantOldGets2 = "lag", 1, 1_443
		}
		t.Run(tag, func(t *testing.T) {
			w := stored.open(t)
			seedCompleteGenesisQuartet(t, w, true)
			gen, tipHash := w.generation(role), w.facts[w.path.tipHeight].Hash
			tipKey := logicalMDBXMust(mdbx.CanonicalOwnerKey(gen, tipHash))
			logicalMDBXAssert(t, bytes.Compare(tipKey, w.indexRow(t, 7, role, 0).Key) < 0, "tip inverse must sort first (%s)", tag)
			seedHistoryRow(t, w, 7, tipKey, mdbx.CanonicalOwnerValue(0))
			r := newCompleteRun(w, 1_448)
			counts := probeCompleteReads(t, r)
			r.editPlan = func(*ImageCompletePlanRequestV1) {
				left := historyUniformBudget(10_000_000)
				left.PointReads = 4 + 4 + 721*5 + extra
				r.leave(left)
			}
			failure, err := r.planRefused(t, false)
			wantKey := logicalMDBXMust(mdbx.HeightKey(gen, 0))
			wantRow := imageHistoryRow{rank: 2, role: role, known: true, generation: gen, height: 0, hash: tipHash, key: wantKey}
			assertHistoryStopped(t, failure, err, wantRow, imageHistoryCapacity, nil)
			logicalMDBXAssert(t, allImageChecks(counts.OldGets[2] == wantOldGets2, len(r.grown) == 0), "nested rank 2 get ran (%s): %d want %d", tag, counts.OldGets[2], wantOldGets2)
		})
	}
}

func testCompleteFixtureRank2Genesis(t *testing.T, stored *historyStored) {
	for _, tc := range []struct {
		name  string
		field string
		edit  func(val []byte)
	}{
		{"hash", imageHistoryIndexHash, func(v []byte) { v[0] ^= 0x01 }},
		{"parent", imageHistoryIndexParent, func(v []byte) { v[32] ^= 0x01 }},
		{"work", imageHistoryIndexWork, func(v []byte) { v[103] = 2 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := stored.open(t)
			seedCompleteGenesisQuartet(t, w, true)
			good := w.indexRow(t, 2, ImageSeedRoleCurrentV1, 0)
			bad := bytes.Clone(good.Value)
			tc.edit(bad)
			seedHistoryRow(t, w, 2, good.Key, bad)
			r := newCompleteRun(w, 1_448)
			failure, err := r.planRefused(t, false)
			assertHistoryEvidence(t, failure, err, w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0), imageHistoryVerdict{imageHistoryStoredRow, tc.field, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
			logicalMDBXAssert(t, allImageChecks(len(failure.value) == 104, len(failure.want) == 104, bytes.Equal(failure.value, bad), bytes.Equal(failure.want, good.Value), failure.below == ([40]byte{}), len(r.grown) == 0), "rank 2 genesis %s", tc.name)
		})
	}
}

func testCompleteFixtureRank2AboveBase(t *testing.T, stored *historyStored) {
	for _, role := range historyRoles {
		tag := "current"
		if role == ImageSeedRoleLagV1 {
			tag = "lag"
		}
		t.Run(tag, func(t *testing.T) {
			w := stored.open(t)
			gen, f := w.generation(role), w.facts[721]
			key := logicalMDBXMust(mdbx.HeightKey(gen, 721))
			val := mdbx.ChainValue(f.Hash, f.Parent, f.CumulativeChainwork)
			seedHistoryRow(t, w, 2, key, val)
			r := newCompleteRun(w, 1_448)
			failure, err := r.planRefused(t, false)
			wantRow := imageHistoryRow{rank: 2, role: role, known: true, generation: gen, height: 721, hash: f.Hash, key: key}
			assertHistoryEvidence(t, failure, err, wantRow, imageHistoryVerdict{imageHistoryStoredRow, imageHistorySurplusRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
			logicalMDBXAssert(t, allImageChecks(failure.ordinal == 0, len(r.grown) == 0), "surplus rank 2 above base %s", tag)
		})
	}
}

func testCompleteFixtureRank2H1Below(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	good := w.indexRow(t, 2, ImageSeedRoleCurrentV1, 1)
	bad := bytes.Clone(good.Value)
	bad[103] = 3
	seedHistoryRow(t, w, 2, good.Key, bad)
	r := newCompleteRun(w, 1_448)
	failure, err := r.planRefused(t, false)
	assertHistoryEvidence(t, failure, err, w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 1), imageHistoryVerdict{imageHistoryStoredRow, imageHistoryIndexWork, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
	logicalMDBXAssert(t, allImageChecks(len(failure.value) == 104, len(failure.want) == 104, bytes.Equal(failure.value, bad), bytes.Equal(failure.want, good.Value), failure.below == imageCompleteWork40FromUint64(1), len(r.grown) == 0), "rank 2 h1 below=%x", failure.below)
}

func testCompleteFixtureInversePriority(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	seedCompleteGenesisQuartet(t, w, true)
	dropHistoryRow(t, w, 7, w.indexRow(t, 7, ImageSeedRoleCurrentV1, 0).Key)
	wantKey, _, altEv, _ := buildCompleteAlternateEvidence(t, w)
	seedHistoryRow(t, w, 0, wantKey, altEv)
	r := newCompleteRun(w, 1_448)
	r.beside = completeFixtureShortLane(r)
	failure, err := r.planRefused(t, false)
	assertHistoryEvidence(t, failure, err, w.historyPoint(t, 7, ImageSeedRoleCurrentV1, 0), imageHistoryVerdict{imageHistoryStoredRow, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
	logicalMDBXAssert(t, len(r.grown) == 0, "missing inverse priority grew")
}

func testCompleteFixtureH2QuartetWork(t *testing.T, stored *historyStored) {
	for _, withHeader := range []bool{false, true} {
		name := "without_header"
		if withHeader {
			name = "with_header"
		}
		t.Run(name, func(t *testing.T) {
			w := stored.open(t)
			for i, rank := range []uint8{2, 2, 7, 7} {
				row := w.indexRow(t, rank, historyRoles[i%2], 2)
				val := bytes.Clone(row.Value)
				if i == 0 {
					val[103] = 2
				}
				seedHistoryRow(t, w, rank, row.Key, val)
			}
			if withHeader {
				seedHistoryRow(t, w, 3, w.facts[2].Hash[:], w.facts[2].RawHeader[:])
			}
			good := w.indexRow(t, 2, ImageSeedRoleCurrentV1, 2).Value
			bad := bytes.Clone(good)
			bad[103] = 2
			r := newCompleteRun(w, 1_448)
			counts := probeCompleteReads(t, r)
			failure, err := r.planRefused(t, false)
			assertHistoryEvidence(t, failure, err, w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 2), imageHistoryVerdict{imageHistoryStoredRow, imageHistoryIndexWork, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
			logicalMDBXAssert(t, allImageChecks(len(failure.value) == 104, len(failure.want) == 104, bytes.Equal(failure.value, bad), bytes.Equal(failure.want, good), failure.below == imageCompleteWork40FromUint64(2), counts.OldGets[3] == 2, len(r.grown) == 0), "h2 quartet work %s: rank3=%d", name, counts.OldGets[3])
		})
	}
}

func testCompleteFixtureSharedHeader(t *testing.T, stored *historyStored) {
	t.Run("missing_genesis_header", func(t *testing.T) {
		w := stored.open(t)
		seedCompleteGenesisQuartet(t, w, false)
		r := newCompleteRun(w, 1_448)
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, sharedImageHistoryRow(3, 0, w.facts[0].Hash), imageHistoryVerdict{imageHistorySharedDamage, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, len(r.grown) == 0, "missing shared header grew")
	})
	t.Run("wrong_genesis_header", func(t *testing.T) {
		w := stored.open(t)
		seedCompleteGenesisQuartet(t, w, false)
		seedHistoryRow(t, w, 3, w.facts[0].Hash[:], w.facts[1].RawHeader[:])
		r := newCompleteRun(w, 1_448)
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, sharedImageHistoryRow(3, 0, w.facts[0].Hash), imageHistoryVerdict{imageHistorySharedDamage, imageHistorySharedHeader, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, allImageChecks(bytes.Equal(failure.value, w.facts[1].RawHeader[:]), bytes.Equal(failure.want, w.facts[0].RawHeader[:]), len(r.grown) == 0), "wrong shared header")
	})
	t.Run("wrong_work_beats_missing_header", func(t *testing.T) {
		w := stored.open(t)
		seedCompleteGenesisQuartet(t, w, false)
		good := w.indexRow(t, 2, ImageSeedRoleCurrentV1, 0)
		bad := bytes.Clone(good.Value)
		bad[103] = 2
		seedHistoryRow(t, w, 2, good.Key, bad)
		r := newCompleteRun(w, 1_448)
		counts := probeCompleteReads(t, r)
		failure, err := r.planRefused(t, false)
		assertHistoryEvidence(t, failure, err, w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0), imageHistoryVerdict{imageHistoryStoredRow, imageHistoryIndexWork, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
		logicalMDBXAssert(t, allImageChecks(counts.OldGets[3] == 0, len(r.grown) == 0), "wrong work read shared header: %d", counts.OldGets[3])
	})
}

func testCompleteFixtureEvidenceConflict(t *testing.T, stored *historyStored) {
	for _, shortLane := range []bool{false, true} {
		name := "isolated"
		if shortLane {
			name = "before_p_shortage"
		}
		t.Run(name, func(t *testing.T) {
			w := stored.open(t)
			meta := mdbx.TreeSchemaV1DBIs()[0]
			wantKey, wantEv, altEv, altEvID := buildCompleteAlternateEvidence(t, w)
			logicalMDBXAssert(t, allImageChecks(len(altEv) == 1_546, mdbx.ValidateTreeRow(meta, slices.Concat([]byte{0x12}, altEvID[:]), altEv) == nil, mdbx.ValidateTreeRow(meta, wantKey, altEv) != nil), "alternate evidence oracle check")
			seedHistoryRow(t, w, 0, wantKey, altEv)
			r := newCompleteRun(w, 1_448)
			if shortLane {
				r.beside = completeFixtureShortLane(r)
			}
			failure, err := r.planRefused(t, false)
			assertHistoryEvidence(t, failure, err, imageHistoryRow{key: wantKey}, imageHistoryVerdict{imageHistoryControlDamage, imageHistoryEvidence, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
			logicalMDBXAssert(t, allImageChecks(bytes.Equal(failure.value, altEv), bytes.Equal(failure.want, wantEv), len(r.grown) == 0), "evidence conflict %s grew", name)
		})
	}
}

func testCompleteFixtureDamageBeatsLateCancel(t *testing.T, stored *historyStored) {
	armCancelAt := func(r *completeRun, delta uint64) (*uint64, *bool) {
		var target uint64
		var fired bool
		r.editPlan = func(*ImageCompletePlanRequestV1) {
			target = r.alias.Spent().PointReads + delta
			r.hook = func(site string) {
				if site == "context" && r.alias.Spent().PointReads == target {
					fired = true
					r.end(context.Canceled)
				}
			}
		}
		return &target, &fired
	}
	t.Run("missing_counter_0x10", func(t *testing.T) {
		w := stored.open(t)
		dropHistoryRow(t, w, 0, btMeta(0x10, 3))
		r := newCompleteRun(w, 1_448)
		target, fired := armCancelAt(r, 5)
		failure, err := r.planRefused(t, false)
		wantRow := imageHistoryRow{rank: 0, role: ImageSeedRoleCurrentV1, generation: 3, key: btMeta(0x10, 3)}
		assertHistoryEvidence(t, failure, err, wantRow, imageHistoryVerdict{imageHistoryStoredRow, imageHistoryMissingRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
		logicalMDBXAssert(t, !*fired && r.alias.Spent().PointReads == *target && len(r.grown) == 0, "missing counter cancel: fired=%t points=%d/%d", *fired, r.alias.Spent().PointReads, *target)
	})
	t.Run("forbidden_binding_0x11", func(t *testing.T) {
		w := stored.open(t)
		probe := newCompleteRun(w, 1)
		probe.oracle(t, rtImageRow(t, &btWorld{s: w.store}, []byte{2}))
		seedHistoryRow(t, w, 0, btMeta(0x11, 3), probe.fx.wantCurBind)
		r := newCompleteRun(w, 1_448)
		target, fired := armCancelAt(r, 7)
		failure, err := r.planRefused(t, false)
		wantRow := imageHistoryRow{rank: 0, role: ImageSeedRoleCurrentV1, generation: 3, key: btMeta(0x11, 3)}
		assertHistoryEvidence(t, failure, err, wantRow, imageHistoryVerdict{imageHistoryControlDamage, imageHistoryRootBinding, imageHistoryIntegrity, imageHistoryNonLocalizable}, nil)
		logicalMDBXAssert(t, allImageChecks(bytes.Equal(failure.value, probe.fx.wantCurBind), !*fired, r.alias.Spent().PointReads == *target, len(r.grown) == 0), "forbidden binding cancel: fired=%t points=%d/%d", *fired, r.alias.Spent().PointReads, *target)
	})
	t.Run("surplus_inverse_rank7", func(t *testing.T) {
		w := stored.open(t)
		seedCompleteGenesisQuartet(t, w, true)
		gen, tipHash := w.generation(ImageSeedRoleCurrentV1), w.facts[w.path.tipHeight].Hash
		tipKey := logicalMDBXMust(mdbx.CanonicalOwnerKey(gen, tipHash))
		logicalMDBXAssert(t, bytes.Compare(tipKey, w.indexRow(t, 7, ImageSeedRoleCurrentV1, 0).Key) < 0, "tip inverse must sort first")
		seedHistoryRow(t, w, 7, tipKey, mdbx.CanonicalOwnerValue(0))
		r := newCompleteRun(w, 1_448)
		target, fired := armCancelAt(r, 3_614)
		failure, err := r.planRefused(t, false)
		wantRow := imageHistoryRow{rank: 7, role: ImageSeedRoleCurrentV1, known: true, generation: gen, height: 0, hash: tipHash, key: tipKey}
		assertHistoryEvidence(t, failure, err, wantRow, imageHistoryVerdict{imageHistoryStoredRow, imageHistorySurplusRow, imageHistoryIntegrity, imageHistoryTargetIndex}, nil)
		logicalMDBXAssert(t, allImageChecks(failure.ordinal == 0, !*fired, r.alias.Spent().PointReads == *target, len(r.grown) == 0), "surplus inverse cancel: fired=%t points=%d/%d", *fired, r.alias.Spent().PointReads, *target)
	})
}

func testCompleteFixtureRowWidths(t *testing.T, stored *historyStored) {
	for _, tc := range []struct {
		name  string
		row   func(*historyTestWorld) imageHistoryRow
		width int
		want  imageHistoryVerdict
	}{
		{"counter_0x10", func(*historyTestWorld) imageHistoryRow {
			return imageHistoryRow{rank: 0, role: ImageSeedRoleCurrentV1, generation: 3, key: btMeta(0x10, 3)}
		}, 15, historyNative(imageHistoryRowWidth, imageHistoryIntegrity, imageHistoryNonLocalizable)},
		{"binding_0x11", func(*historyTestWorld) imageHistoryRow {
			return imageHistoryRow{rank: 0, role: ImageSeedRoleCurrentV1, generation: 3, key: btMeta(0x11, 3)}
		}, 10, historyNative(imageHistoryRowWidth, imageHistoryIntegrity, imageHistoryNonLocalizable)},
		{"index_rank2", func(w *historyTestWorld) imageHistoryRow {
			return w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0)
		}, 103, historyNative(imageHistoryRowWidth, imageHistoryIntegrity, imageHistoryTargetIndex)},
		{"owner_rank7", func(w *historyTestWorld) imageHistoryRow {
			return w.historyPoint(t, 7, ImageSeedRoleCurrentV1, 0)
		}, 7, historyNative(imageHistoryRowWidth, imageHistoryIntegrity, imageHistoryTargetIndex)},
		{"header_rank3", func(w *historyTestWorld) imageHistoryRow {
			return sharedImageHistoryRow(3, 0, w.facts[0].Hash)
		}, 147, historyNative("", imageHistoryIntegrity, imageHistoryNonLocalizable)},
		{"evidence_0x12", func(w *historyTestWorld) imageHistoryRow {
			return imageHistoryRow{key: bytes.Clone(completeEvidenceRow(t, w).Key)}
		}, 10, historyNative("", imageHistoryIntegrity, imageHistoryNonLocalizable)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := stored.open(t)
			row := tc.row(w)
			seedHistoryRow(t, w, row.rank, row.key, make([]byte, tc.width))
			r := newCompleteRun(w, 1_448)
			failure, err := r.planRefused(t, true)
			engine, direct := any(err).(*mdbx.EngineError)
			logicalMDBXAssert(t, direct && engine != nil && allImageChecks(engine.Class == mdbx.EngineIntegrity, engine.Operation == "get", engine.Code == -30_796, len(r.grown) == 0), "row width %s: %#v grown=%v", tc.name, err, r.grown)
			assertHistoryEvidence(t, failure, err, row, tc.want, err)
		})
	}
}

func testCompleteFixtureAccessLimits(t *testing.T, w *historyTestWorld) {
	ctrl, ctrlCounts := probeCompleteWalkBaseline(t, w, 1_448)
	ctrlLookups := completeCountLookups(ctrl.calls)
	baseMatchLaw := historySum(historyPoints(4), completeMatchCost(w), completeBase720.law)
	beforeHeaders := historySum(baseMatchLaw, historyPoints(4))
	beforePages := historySum(beforeHeaders, completePlanHeaderCost(721), historyPoints(5*721))
	t.Run("four_control_points", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		counts := probeCompleteReads(t, r)
		var alias ImageCompleteHistoryCoverageV1
		var firstSpent historyBudget
		var retried bool
		r.editPlan = func(req *ImageCompletePlanRequestV1) {
			alias = req.Receipt
			left := historySum(baseMatchLaw, historyUniformBudget(10_000))
			left.PointReads = baseMatchLaw.PointReads
			r.leave(left)
		}
		r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
			logicalMDBXAssert(t, !req.Receipt.MatchesScope(req.Input) && !alias.MatchesScope(req.Input), "control shortage left receipt unspent")
			firstSpent = r.alias.Spent()
			pub2, fail2, retryErr := PlanImageCompleteMDBX(r, req)
			logicalMDBXAssert(t, allImageChecks(reflect.DeepEqual(pub2, mdbx.TreeImagePublicationV1{}), r.alias.Spent() == firstSpent, r.alias.Remaining().PointReads == 0), "control retry changed balance: pub=%+v err=%v", pub2, retryErr)
			assertCompletePreHoldReceiptRefusal(t, fail2, retryErr)
			retried = true
		}
		failure, err := r.planRefused(t, false)
		wantRow := imageHistoryRow{rank: 0, role: ImageSeedRoleCurrentV1, generation: 3, key: btMeta(0x10, 3)}
		assertHistoryStopped(t, failure, err, wantRow, imageHistoryCapacity, nil)
		logicalMDBXAssert(t, allImageChecks(retried, counts.OldGets[0] == ctrlCounts.OldGets[0]+4, len(r.grown) == 0), "control gets = %d, want %d", counts.OldGets[0], ctrlCounts.OldGets[0]+4)
	})
	t.Run("one_pull_boundary", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		counts := probeCompleteReads(t, r)
		var firstSpent historyBudget
		var retried bool
		r.editPlan = func(*ImageCompletePlanRequestV1) {
			left := historySum(beforePages, historyUniformBudget(10_000))
			left.CursorPulls = beforePages.CursorPulls + 1
			r.leave(left)
		}
		r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
			firstSpent = r.alias.Spent()
			pub2, fail2, retryErr := PlanImageCompleteMDBX(r, req)
			logicalMDBXAssert(t, allImageChecks(reflect.DeepEqual(pub2, mdbx.TreeImagePublicationV1{}), r.alias.Spent() == firstSpent, r.alias.Remaining().CursorPulls == 1, r.alias.Observed() == (ImageCompleteHistoryObservedV1{})), "one pull retry: pub=%+v err=%v rem=%+v", pub2, retryErr, r.alias.Remaining())
			assertCompletePreHoldReceiptRefusal(t, fail2, retryErr)
			retried = true
		}
		failure, err := r.planRefused(t, false)
		assertHistoryStopped(t, failure, err, w.historyPrefix(2, ImageSeedRoleCurrentV1), imageHistoryCapacity, nil)
		logicalMDBXAssert(t, allImageChecks(retried, counts.OldPulls[2] == 0, len(r.grown) == 0), "rank 2 pulls = %d", counts.OldPulls[2])
	})
	t.Run("zero_header_lookup", func(t *testing.T) {
		r := newCompleteRun(w, 1_448)
		counts := probeCompleteReads(t, r)
		var firstSpent historyBudget
		var retried bool
		r.editPlan = func(*ImageCompletePlanRequestV1) {
			left := historySum(beforeHeaders, historyUniformBudget(10_000))
			left.HeaderLookups = beforeHeaders.HeaderLookups
			r.leave(left)
		}
		r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
			firstSpent = r.alias.Spent()
			pub2, fail2, retryErr := PlanImageCompleteMDBX(r, req)
			logicalMDBXAssert(t, allImageChecks(reflect.DeepEqual(pub2, mdbx.TreeImagePublicationV1{}), r.alias.Spent() == firstSpent, r.alias.Remaining().HeaderLookups == 0), "zero lookup retry: pub=%+v err=%v rem=%+v", pub2, retryErr, r.alias.Remaining())
			assertCompletePreHoldReceiptRefusal(t, fail2, retryErr)
			retried = true
		}
		failure, err := r.planRefused(t, false)
		assertHistoryStopped(t, failure, err, imageHistoryRow{known: true, height: 0}, imageHistoryCapacity, nil)
		logicalMDBXAssert(t, allImageChecks(retried, completeCountLookups(r.calls) == ctrlLookups, counts.OldGets[2] == 0, len(r.grown) == 0), "header lookups = %d", completeCountLookups(r.calls)-ctrlLookups)
	})
}

func testCompleteFixtureReaderEIO(t *testing.T, stored *historyStored) {
	for _, tc := range []struct {
		name string
		row  func(*historyTestWorld) imageHistoryRow
	}{
		{"current_counter_0x10", func(*historyTestWorld) imageHistoryRow {
			return imageHistoryRow{rank: 0, role: ImageSeedRoleCurrentV1, generation: 3, key: btMeta(0x10, 3)}
		}},
		{"current_binding_0x11", func(*historyTestWorld) imageHistoryRow {
			return imageHistoryRow{rank: 0, role: ImageSeedRoleCurrentV1, generation: 3, key: btMeta(0x11, 3)}
		}},
		{"genesis_header_rank3", func(w *historyTestWorld) imageHistoryRow {
			return sharedImageHistoryRow(3, 0, w.facts[0].Hash)
		}},
		{"expected_evidence_0x12", func(w *historyTestWorld) imageHistoryRow {
			return imageHistoryRow{key: bytes.Clone(completeEvidenceRow(t, w).Key)}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := stored.open(t)
			row := tc.row(w)
			r := newCompleteRun(w, 1_448)
			counts := r.selected(t, mdbx.SelectedDamageGetEIO, row.rank, row.key)
			failure, err := r.planRefused(t, true)
			assertHistoryIO(t, failure, err, row, "get")
			logicalMDBXAssert(t, allImageChecks(counts.Faults == 1, counts.BeginWrite == 0, counts.Commits == 0, len(r.grown) == 0), "reader eio %s: counts=%+v grown=%v", tc.name, *counts, r.grown)
		})
	}
}

func testCompleteFixtureForeignReaderNoGets(t *testing.T, stored *historyStored) {
	w1, w2 := stored.open(t), stored.open(t)
	r := newCompleteRun(w1, 1_448)
	var captured *ImageCompletePlanRequestV1
	var origIn historyInput
	var origReceipt ImageCompleteHistoryCoverageV1
	var before, planSpent historyBudget
	var counts2 mdbx.SelectedDamageEvidence
	var fixtureErr, secondErr error
	var eligible, distinctReader bool
	var secondTruth mdbx.CommitTruth
	var secondStage mdbx.UpdateStage
	var secondIndex int
	r.editPlan = func(req *ImageCompletePlanRequestV1) {
		captured, origIn, origReceipt, before = req, *req.Input, req.Receipt, r.alias.Spent()
	}
	r.beside = func(_ *mdbx.OperationAccount, run func() error) error {
		var planErr error
		counts2, fixtureErr = mdbx.FixtureSelectedDamage(w2.store, w2.owner, mdbx.SelectedDamageGetEIO, 0, []byte{0}, func() {
			secondErr = w2.owner.WithOperation(mdbx.LaneOperation, func(otherAcct *mdbx.OperationAccount) error {
				var err error
				secondTruth, secondStage, secondIndex, err = w2.store.UpdateImageV1(otherAcct, func(reader2 *mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					distinctReader = reader2 != origIn.Reader
					origReader, origOwn := captured.Input.Reader, captured.Ownership
					captured.Input.Reader = reader2
					captured.Ownership = completeMust(NewImageCompleteOwnershipViewV1(reader2, origIn.DatabaseID, origIn.Attempt, origIn.ExpectedOriginal.Destination, nil, nil))
					defer func() { captured.Input.Reader, captured.Ownership = origReader, origOwn }()
					planErr = run()
					return mdbx.TreeImagePublicationV1{}, errHistoryStop
				})
				return err
			})
		})
		return planErr
	}
	r.afterPlan = func(_ testing.TB, req *ImageCompletePlanRequestV1, _ mdbx.TreeImagePublicationV1, _ *ImageCompleteHistoryFailureV1, _ error) {
		planSpent, eligible = req.Input.Grant.Spent(), origReceipt.MatchesScope(&origIn)
	}
	failure, err := r.planRefused(t, false)
	assertCompletePreHoldReceiptRefusal(t, failure, err)
	unreached := fixtureErr != nil && fixtureErr.Error() == icbSiteNotReachedV1
	logicalMDBXAssert(t, allImageChecks(distinctReader, unreached, counts2.BeginOld == 1, counts2.OldGets == [8]uint64{}, counts2.NodeGets == 0, counts2.Faults == 0,
		counts2.BeginWrite == 0, counts2.Commits == 0, secondTruth == mdbx.CommitTruthOld, secondStage == mdbx.UpdateStagePrewrite, secondIndex == -1,
		any(secondErr) == any(errHistoryStop), planSpent == before, eligible, len(r.grown) == 0),
		"foreign reader no gets: distinct=%t fixture=%v counts=%+v second=(%v,%v,%d,%v) spent=%+v before=%+v eligible=%t grown=%v",
		distinctReader, fixtureErr, counts2, secondTruth, secondStage, secondIndex, secondErr, planSpent, before, eligible, r.grown)
	assertCompleteStorePlannerUsable(t, w2)
}
