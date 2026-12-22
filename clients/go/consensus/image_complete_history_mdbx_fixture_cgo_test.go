//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"errors"
	"runtime"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	historyHoldBytes  uint64 = 8_388_608
	historyFrameBytes uint64 = 136_463_310
)

func TestImageCompleteHistoryMDBXFixtureGrant(t *testing.T) {
	w := newHistoryWorld(t, 0x51, 6, mdbx.StorageProfilePrunedV1, false)
	for _, group := range []struct {
		name string
		run  func(*testing.T, *historyTestWorld)
	}{
		{"reservation_shortage", testHistoryFixtureReservations},
		{"body_byte_shortage", testHistoryFixtureBodyBytes},
		{"live_holds", testHistoryFixtureLiveHolds},
		{"account_redirect", testHistoryFixtureRedirect},
		{"unwind", testHistoryFixtureUnwind},
	} {
		t.Run(group.name, func(t *testing.T) { group.run(t, w) })
	}
}

func assertHistoryLive(t *testing.T, owner *mdbx.OperationReservationOwner, want uint64) {
	t.Helper()
	live := mdbx.FixtureReservationLive(owner)
	logicalMDBXAssert(t, live == want, "live hold = %d, want %d", live, want)
}

func testHistoryFixtureReservations(t *testing.T, w *historyTestWorld) {
	for _, tc := range []struct {
		name             string
		lane, competitor uint64
		body             bool
	}{
		{"hold_lane", historyLaneFreeForHold, 0, false},
		{"hold_aggregate", 0, historyAggregateFreeForHold, false},
		{"hold_aggregate_beside_lane", 1_000, historyAggregateFreeForHold - 1_000, false},
		{"body_lane", historyLaneFreeForBody, 0, true},
		{"body_aggregate", 0, historyAggregateFreeForBody, true},
		{"body_aggregate_beside_lane", 1_000, historyAggregateFreeForBody - 1_000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newHistoryRun(w, historyGenerousBudget())
			attempt := func(outside uint64) (rows, visits int, err error) {
				err = r.plan(t, nil, func(_ *historyInput, s *imageHistoryScope) error {
					err := s.hold(func() error {
						assertHistoryLive(t, w.owner, outside+historyHoldBytes)
						if err := s.row(func() error { rows++; return nil }); err != nil || !tc.body {
							return err
						}
						err := s.body(func(*mdbx.Reader, *imageHistoryBody) error {
							visits++
							assertHistoryLive(t, w.owner, outside+historyHoldBytes+historyFrameBytes)
							return nil
						})
						assertHistoryLive(t, w.owner, outside+historyHoldBytes)
						return err
					})
					assertHistoryLive(t, w.owner, outside)
					return err
				})
				assertHistoryLive(t, w.owner, 0)
				return rows, visits, err
			}
			want := 0
			if tc.body {
				want = 1
			}
			r.lane, r.competitor = tc.lane, tc.competitor
			if tc.competitor > 0 {
				r.competitor++
			} else {
				r.lane++
			}
			rows, visits, err := attempt(r.lane + r.competitor)
			assertHistoryRefusal(t, err, imageHistoryCapacity, errors.Unwrap(err))
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(errors.Unwrap(err)), "reservation cause: %v", err)
			spent := historyBudget{Comparisons: uint64(want), Work: uint64(want)}
			logicalMDBXAssert(t, rows == want && visits == 0 && r.alias.Spent() == spent, "refused hold: rows=%d visits=%d spent=%+v", rows, visits, r.alias.Spent())
			r.lane, r.competitor = tc.lane, tc.competitor
			rows, visits, err = attempt(tc.lane + tc.competitor)
			spent = historySum(spent, historyBudget{PointReads: uint64(want), BodyVisits: uint64(want), Comparisons: 1, Work: uint64(1 + want)})
			logicalMDBXAssert(t, err == nil && rows == 1 && visits == want && r.alias.Spent() == spent, "exact fit: %v rows=%d visits=%d spent=%+v", err, rows, visits, r.alias.Spent())
		})
	}
}

func testHistoryFixtureBodyBytes(t *testing.T, w *historyTestWorld) {
	ops := historyOps()
	for _, tc := range []struct {
		op   historyOp
		left uint64
	}{{ops[8], 297}, {ops[9], 65_536}} {
		t.Run(tc.op.name, func(t *testing.T) {
			r, left := newHistoryRun(w, historyUniformBudget(1<<26)), historyUniformBudget(1_000_000)
			left.BodyBytes = tc.left
			r.leave(left)
			prior := r.alias.Spent()
			reached, err := r.drive(t, tc.op, -1, nil)
			assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
			logicalMDBXAssert(t, reached == 1 && r.alias.Spent().BodyBytes == prior.BodyBytes, "short body reached %d effects", reached)
			assertHistoryLive(t, w.owner, 0)
		})
	}
}

func testHistoryFixtureLiveHolds(t *testing.T, w *historyTestWorld) {
	for _, op := range historyOps() {
		t.Run(op.name, func(t *testing.T) {
			r, effects := newHistoryRun(w, historyGenerousBudget()), 0
			r.lane = 4_096
			want := r.lane + historyHoldBytes
			if op.steps[0].label == "visit" {
				want += historyFrameBytes
			}
			err := r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
				return op.run(s, func(string) error {
					effects++
					assertHistoryLive(t, w.owner, want)
					return nil
				})
			}))
			logicalMDBXAssert(t, err == nil && effects == len(op.steps), "holds: %v effects=%d", err, effects)
			assertHistoryLive(t, w.owner, 0)
		})
	}
}

// testHistoryFixtureRedirect points the account value at another owner and requires that neither owner gains a hold.
func testHistoryFixtureRedirect(t *testing.T, w *historyTestWorld) {
	for _, stage := range []string{"hold", "body"} {
		for _, site := range []string{"context", "guard", "incarnation", "clock"} {
			t.Run(stage+"/"+site, func(t *testing.T) {
				other, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
				logicalMDBXAssert(t, err == nil, "second owner: %v", err)
				err = other.WithOperation(mdbx.LaneOperation, func(replacement *mdbx.OperationAccount) error {
					r := newHistoryRun(w, historyGenerousBudget())
					redirect := func(in *historyInput, live uint64, run func() error) error {
						r.hook = func(at string) {
							assertHistoryLive(t, other, 0)
							assertHistoryLive(t, w.owner, live)
							if at == site {
								*in.Account = *replacement
							}
						}
						err := run()
						assertHistoryLive(t, other, 0)
						assertHistoryLive(t, w.owner, live)
						return err
					}
					err := r.plan(t, nil, func(in *historyInput, s *imageHistoryScope) error {
						if stage == "hold" {
							return redirect(in, 0, func() error {
								return s.hold(func() error { t.Error("redirected hold ran"); return nil })
							})
						}
						return s.hold(func() error {
							return redirect(in, historyHoldBytes, func() error {
								return s.body(func(*mdbx.Reader, *imageHistoryBody) error { t.Error("redirected body ran"); return nil })
							})
						})
					})
					assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
					logicalMDBXAssert(t, r.alias.Spent() == historyBudget{}, "redirected scope spent %+v", r.alias.Spent())
					return nil
				})
				logicalMDBXAssert(t, err == nil, "second operation: %v", err)
				assertHistoryLive(t, w.owner, 0)
			})
		}
	}
}

func testHistoryFixtureUnwind(t *testing.T, w *historyTestWorld) {
	op := historyOps()[9]
	for at, step := range op.steps {
		for _, exit := range []struct {
			name string
			run  func() error
		}{
			{"error", func() error { return errHistoryEffect }},
			{"panic", func() error { panic(errHistoryEffect) }},
			{"goexit", func() error { runtime.Goexit(); return nil }},
		} {
			t.Run(step.label+"/"+exit.name, func(t *testing.T) {
				r, done, returned := newHistoryRun(w, historyTwoPassBudget()), make(chan struct{}), false
				var got any
				go func() {
					defer close(done)
					defer func() {
						if cause := recover(); cause != nil {
							got = cause
						}
					}()
					_, err := r.drive(t, op, at, exit.run)
					got, returned = err, true
				}()
				logicalMDBXAssert(t, waitImageEntryDone(t, done, "unwound worker"), "worker did not exit")
				want := any(errHistoryEffect)
				if exit.name == "goexit" {
					want = nil
				}
				logicalMDBXAssert(t, got == want && returned == (exit.name == "error"), "exit = %v returned=%t, want %v", got, returned, want)
				assertHistoryLive(t, w.owner, 0)
				r.assertUnwound(t, op, at)
			})
		}
	}
}
