//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"errors"
	"fmt"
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
			r, effects := newHistoryRun(w, historyTwoPassBudget()), 0
			r.lane = 4_096
			want := r.lane + historyHoldBytes
			if op.steps[0].label == "visit" {
				want += historyFrameBytes
			}
			run := func(s *imageHistoryScope) error {
				err := op.run(s, func(string) error {
					effects++
					assertHistoryLive(t, w.owner, want)
					return nil
				})
				assertHistoryLive(t, w.owner, r.lane+historyHoldBytes)
				return err
			}
			err := r.plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
				return imageHistorySteps(func() error { return run(s) }, func() error { return run(s) })
			}))
			logicalMDBXAssert(t, err == nil && effects == 2*len(op.steps), "holds: %v effects=%d", err, effects)
			assertHistoryLive(t, w.owner, 0)
		})
	}
	for failed := range 5 {
		t.Run(fmt.Sprintf("visitor_outlives_admission/%d", failed), func(t *testing.T) {
			steps := 0
			step := func() error {
				if steps++; steps > failed {
					return errHistoryEffect
				}
				return nil
			}
			err := newHistoryRun(w, historyTwoPassBudget()).plan(t, nil, historyHeld(func(s *imageHistoryScope) error {
				return s.body(func(_ *mdbx.Reader, body *imageHistoryBody) error {
					for _, op := range historyOps()[:8] {
						err := op.run(s, func(string) error { return nil })
						logicalMDBXAssert(t, err == nil, "%s inside the visitor: %v", op.name, err)
						assertHistoryLive(t, w.owner, historyHoldBytes+historyFrameBytes)
					}
					err := body.admit(1, step, func(uint64, uint64) error { return step() }, step, step)
					assertHistoryLive(t, w.owner, historyHoldBytes+historyFrameBytes)
					return err
				})
			}))
			logicalMDBXAssert(t, (err == nil) == (failed == 4) && (err == nil || any(err) == any(errHistoryEffect)), "admission after %d steps: %v", failed, err)
		})
	}
}

// testHistoryFixtureRedirect points the account value at another owner at each callback in turn and requires that neither owner gains a hold.
func testHistoryFixtureRedirect(t *testing.T, w *historyTestWorld) {
	for _, op := range historyOps() {
		t.Run(op.name, func(t *testing.T) {
			other, err := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
			logicalMDBXAssert(t, err == nil, "second owner: %v", err)
			err = other.WithOperation(mdbx.LaneOperation, func(replacement *mdbx.OperationAccount) error {
				for at, redirected := 1, true; redirected; at++ {
					r := newHistoryRun(w, historyGenerousBudget())
					r.edited, redirected = true, false
					var in *historyInput
					var held uint64
					var spent historyBudget
					calls := 0
					r.hook = func(site string) {
						live := mdbx.FixtureReservationLive(w.owner)
						if calls++; calls == at {
							redirected, held, spent, *in.Account = true, live, r.alias.Spent(), *replacement
						}
						logicalMDBXAssert(t, !redirected || live == held, "%s sees a hold of %d after the redirect, want %d", site, live, held)
						assertHistoryLive(t, other, 0)
					}
					err := r.plan(t, func(edited *historyInput) { in = edited }, historyHeld(func(s *imageHistoryScope) error {
						return op.run(s, func(label string) error {
							logicalMDBXAssert(t, !redirected, "%s ran after a redirect at callback %d", label, at)
							return nil
						})
					}))
					if redirected {
						assertHistoryRefusal(t, err, imageHistoryInvalidInput, nil)
						logicalMDBXAssert(t, r.alias.Spent() == spent, "redirect at callback %d: spent %+v, want %+v", at, r.alias.Spent(), spent)
						continue
					}
					logicalMDBXAssert(t, err == nil, "without a redirect: %v", err)
				}
				return nil
			})
			logicalMDBXAssert(t, err == nil, "second operation: %v", err)
			assertHistoryLive(t, w.owner, 0)
		})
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
