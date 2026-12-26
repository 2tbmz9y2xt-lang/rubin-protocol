//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// TestImageCompleteMDBXFixtureDamage writes the prior rows past the ordinary update and compares the stored bytes of each after the attempts.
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
	testCompleteSeeds(t, completeBase720.world(t, 0xd1).keep(t), raw, kept)
}

func TestImageCompleteMDBXFixtureFaults(t *testing.T) {
	pruned, archive := completeBase720.world(t, 0xd2), completeArchive.world(t, 0xd3)
	live := func(w *historyTestWorld) func(*testing.T, uint64) {
		return func(t *testing.T, want uint64) { assertHistoryLive(t, w.owner, want) }
	}
	t.Run("pass_reads", func(t *testing.T) { testCompleteFixturePassReads(t, pruned, 1_448, 0, 6, 727) })
	t.Run("body_reads", func(t *testing.T) { testCompleteFixtureBodyReads(t, archive) })
	t.Run("body_third_read", func(t *testing.T) { testCompleteFixtureThirdRead(t, archive) })
	t.Run("growth", func(t *testing.T) { testCompleteFixtureGrowth(t, pruned, archive) })
	t.Run("rejected_offer", func(t *testing.T) { testCompleteRejection(t, pruned, live(pruned)) })
	t.Run("unwound_offer", func(t *testing.T) { testCompleteUnwoundOffer(t, pruned, live(pruned)) })
	t.Run("commit", testCompleteFixtureCommit)
	t.Run("canceled_commit", func(t *testing.T) { testCompleteFixtureCanceledCommit(t, pruned) })
}

// testCompleteFixturePassReads requires the constructor, a pass that ends at one of the rejected offers and five passes with a refused sixth to add nothing
// to the native calls of an attempt that a small bound ends before them. It returns the attempt with the five passes and its calls.
func testCompleteFixturePassReads(t *testing.T, w *historyTestWorld, bound uint64, rejected ...int) (*completeRun, mdbx.SelectedDamageEvidence) {
	t.Helper()
	short := newCompleteRun(w, bound-1)
	none := short.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
	assertHistoryRefusal(t, short.refused(t), imageHistoryCapacity, nil)
	logicalMDBXAssert(t, none.BeginOld == 1, "native calls without the constructor %+v", *none)
	attempt := func(name string, use func(r *completeRun, replay completeReplay, reader *mdbx.Reader)) (*completeRun, mdbx.SelectedDamageEvidence) {
		r := newCompleteRun(w, bound)
		counts := r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
		r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) { use(r, publication.Replay, reader) })
		logicalMDBXAssert(t, *counts == *none, "native calls with %s %+v, without the constructor %+v", name, *counts, *none)
		return r, *counts
	}
	attempt("no pass", func(*completeRun, completeReplay, *mdbx.Reader) {})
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
	return attempt("five passes and a sixth", func(r *completeRun, replay completeReplay, reader *mdbx.Reader) {
		for range 5 {
			r.whole(t, replay, reader)
		}
		r.exhausted(t, replay, reader)
	})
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

// testCompleteFixtureGrowth leaves the reservation of the descriptor one byte short or exactly free beside the source and both temporary holds.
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
		free := tc.limit - temporary - source - tc.hold
		attempt := func(t *testing.T, competitor, kept uint64) *completeRun {
			r := newCompleteRun(tc.w, uint64(tc.shape.records))
			r.beside = func(account *mdbx.OperationAccount, run func() error) (err error) {
				inside := func() error {
					err := run()
					assertHistoryLive(t, tc.w.owner, source+competitor+ImageSeedWalkResultBytesV1+kept)
					return err
				}
				if tc.lane {
					return account.WithReservation(competitor, inside)
				}
				rtCharges(t, tc.w.owner, competitor, func() { err = inside() })
				return err
			}
			r.growth = func(grow func(uint64) error, bytes uint64) error {
				assertHistoryLive(t, tc.w.owner, source+competitor+temporary)
				err := grow(bytes)
				assertHistoryLive(t, tc.w.owner, source+competitor+temporary+kept)
				return err
			}
			return r
		}
		t.Run(tc.name+"/short", func(t *testing.T) {
			r := attempt(t, free+1, 0)
			err := r.refused(t)
			assertHistoryRefusal(t, err, imageHistoryCapacity, errors.Unwrap(err))
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(errors.Unwrap(err)) && len(r.grown) == 1 && r.grown[0] == tc.hold, "requests for %v bytes: %v", r.grown, err)
			assertHistoryLive(t, tc.w.owner, 0)
			tc.shape.assertPaid(t, r, 1)
		})
		t.Run(tc.name+"/exact", func(t *testing.T) {
			r := attempt(t, free, tc.hold)
			r.direct(t, func(publication mdbx.TreeImagePublicationV1, reader *mdbx.Reader) {
				assertHistoryLive(t, tc.w.owner, source+tc.hold)
				r.whole(t, publication.Replay, reader)
				assertHistoryLive(t, tc.w.owner, source+tc.hold)
			})
			assertHistoryLive(t, tc.w.owner, 0)
			tc.shape.assertPaid(t, r, 1)
		})
	}
}

// testCompleteFixtureCommit commits, loses the result of the commit and ends the context before the comparison that follows.
func testCompleteFixtureCommit(t *testing.T) {
	w := completeBase720.world(t, 0xd4)
	r, passes, accepted := newCompleteRun(w, 1_448), 0, 0
	counts := r.selected(t, mdbx.SelectedDamageCommitNew, 0, nil)
	truth, stage, err := r.launch(t, r.native(t, func(publication *mdbx.TreeImagePublicationV1) {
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
	assertHistoryLive(t, w.owner, 0)
}

// testCompleteFixtureCanceledCommit ends the context inside the last offer of the fourth pass, the last one before the commit. The writer has started then, so
// the store keeps the refusal, and the old state is read after a new open.
func testCompleteFixtureCanceledCommit(t *testing.T, w *historyTestWorld) {
	r, old, last := newCompleteRun(w, 1_448), readCompleteOld(t, w), 0
	counts := r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
	truth, stage, err := r.launch(t, r.native(t, nil, func(pass, at int, forward func() error) error {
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
