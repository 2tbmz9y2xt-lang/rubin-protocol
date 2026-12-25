//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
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

func TestImageCompleteHistoryMDBXFixtureReads(t *testing.T) {
	small, large := newHistoryArchives(t, 0x71, false, 720, 721), newHistoryArchives(t, 0x72, true, 2)
	for _, group := range []struct {
		name string
		run  func(t *testing.T, small, large map[uint64]*historyStored)
	}{
		{"native_reads", testHistoryFixtureNativeReads},
		{"refused_reads", testHistoryFixtureRefusedReads},
		{"body_reads", testHistoryFixtureBodyReads},
		{"missing_row", testHistoryFixtureMissingRow},
		{"first_failure", testHistoryFixtureFirstFailure},
		{"point_width", testHistoryFixturePointWidth},
		{"page_refusal", testHistoryFixturePageRefusal},
		{"extra_row", testHistoryFixtureExtraRow},
		{"frame_shortage", testHistoryFixtureFrameShortage},
		{"body_shortage", testHistoryFixtureBodyShortage},
		{"shared_damage", testHistoryFixtureSharedDamage},
		{"io", testHistoryFixtureIO},
		{"damaged_page", testHistoryFixtureDamagedPage},
	} {
		t.Run(group.name, func(t *testing.T) { group.run(t, small, large) })
	}
	t.Run("body_allocation", testHistoryFixtureBodyAllocation)
}

// selected runs the next UpdateImageV1 call of r under scenario and returns the native counts of that call.
func (r *historyRun) selected(t *testing.T, scenario mdbx.SelectedDamageScenario, rank uint8, key []byte) *mdbx.SelectedDamageEvidence {
	counts := new(mdbx.SelectedDamageEvidence)
	r.arm = func(run func()) {
		evidence, err := mdbx.FixtureSelectedDamage(r.w.store, r.w.owner, scenario, rank, key, run)
		logicalMDBXAssert(t, err == nil, "armed scenario %d: %v", scenario, err)
		*counts = evidence
	}
	return counts
}

// bodyFault fails the second or the third native Get of the body of hash in the next UpdateImageV1 call of r and returns the number of such Gets.
func (r *historyRun) bodyFault(t *testing.T, third bool, hash [32]byte) *uint32 {
	gets := new(uint32)
	r.arm = func(run func()) {
		var err error
		if third {
			*gets, err = mdbx.FixtureBodyThirdGetEIO(r.w.store, hash[:], run)
		} else {
			*gets, err = mdbx.FixtureBodySecondGetEIO(r.w.store, 4, hash[:], run)
		}
		logicalMDBXAssert(t, err == nil, "armed body fault: %v", err)
	}
	return gets
}

func seedHistoryRow(t *testing.T, w *historyTestWorld, rank uint8, key, value []byte) {
	t.Helper()
	logicalMDBXAssert(t, mdbx.FixtureSeedRawRow(w.store, rank, key, value) == nil, "seed rank %d", rank)
	same, err := mdbx.FixtureRawRowEqual(w.store, rank, key, value)
	logicalMDBXAssert(t, err == nil && same, "seeded rank %d: %v", rank, err)
}

func dropHistoryRow(t *testing.T, w *historyTestWorld, rank uint8, key []byte) {
	t.Helper()
	logicalMDBXAssert(t, mdbx.FixtureStartupDeleteRow(w.store, rank, key) == nil, "drop rank %d", rank)
	absent, err := mdbx.FixtureRawRowEqual(w.store, rank, key, nil)
	logicalMDBXAssert(t, err == nil && absent, "dropped rank %d: %v", rank, err)
}

// data returns the bytes of the data file.
func (w *historyTestWorld) data(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(w.dir, "mdbx.dat"))
	logicalMDBXAssert(t, err == nil, "read data file: %v", err)
	return data
}

// overwrite replaces the data file in place with data of the same length. The open store maps the file, so its next native read finds data.
func (w *historyTestWorld) overwrite(t *testing.T, data []byte) {
	t.Helper()
	file, err := os.OpenFile(filepath.Join(w.dir, "mdbx.dat"), os.O_WRONLY, 0)
	logicalMDBXAssert(t, err == nil, "open data file: %v", err)
	_, err = file.WriteAt(data, 0)
	logicalMDBXAssert(t, errors.Join(err, file.Close()) == nil, "overwrite data file: %v", err)
}

// changedCopies returns data after change of each copy of raw. A superseded page can still hold an old copy.
func changedCopies(t *testing.T, data, raw []byte, change func(changed []byte, at int)) []byte {
	t.Helper()
	changed, found := bytes.Clone(data), 0
	for at := 0; ; at++ {
		next := bytes.Index(data[at:], raw)
		if next < 0 {
			break
		}
		at += next
		change(changed, at)
		found++
	}
	logicalMDBXAssert(t, found > 0, "%x is not in the data file", raw[:8])
	return changed
}

func assertHistoryEngine(t *testing.T, err error, want replayTreeRefusal) *mdbx.EngineError {
	t.Helper()
	engine, ok := any(err).(*mdbx.EngineError)
	logicalMDBXAssert(t, ok && replayTreeRefusal{engine.Class, engine.Operation, engine.Code, engine.Diagnostic, engine.ReopenRequired} == want, "engine error = %#v, want %+v", err, want)
	return engine
}

func historyNative(field, disposition, localization string) imageHistoryVerdict {
	return imageHistoryVerdict{"native read", field, disposition, localization}
}

func refuseHistoryDelivery(t *testing.T) func([]byte) error {
	return func([]byte) error { t.Error("refused row reached its consumer"); return nil }
}

func testHistoryFixtureNativeReads(t *testing.T, small, _ map[uint64]*historyStored) {
	w := small[721].open(t)
	r := newHistoryRead(w, historyGenerousBudget())
	idle := r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
	_, err := r.read(t, false, func(*imageHistoryScope) (*imageHistoryFailure, error) { return historyReadDone() })
	logicalMDBXAssert(t, err == nil, "idle read: %v", err)
	counts, delivered := r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil), 0
	failure, err := r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
		for _, role := range historyRoles {
			for _, rank := range []uint8{2, 7} {
				if failure, err := s.stream(rank == 7, role, expectRows(t, w.indexRows(t, rank, role, 721), &delivered)); err != nil {
					return failure, err
				}
			}
		}
		return historyReadDone()
	})
	pulls := idle.OldPulls
	pulls[2], pulls[7] = pulls[2]+2_884, pulls[7]+2_884
	logicalMDBXAssert(t, err == nil && failure == nil && delivered == 721 && counts.OldPulls == pulls && counts.OldGets == idle.OldGets, "streams: %v counts=%+v idle=%+v", err, *counts, *idle)

	rows := []imageHistoryRow{{key: []byte{0}}, {key: []byte{1}}, {key: []byte{2}}, {key: []byte{3}}, w.historyPoint(t, 3, 0, 9)}
	for _, role := range historyRoles {
		rows = append(rows, w.historyPoint(t, 2, role, 9), w.historyPoint(t, 7, role, 9))
	}
	gets := idle.OldGets
	for _, row := range rows {
		gets[row.rank]++
	}
	counts = r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
	failure, err = r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
		for _, row := range rows {
			if failure, err := s.get(row, func([]byte) error { return nil }); err != nil {
				return failure, err
			}
		}
		return historyReadDone()
	})
	logicalMDBXAssert(t, err == nil && failure == nil && counts.OldGets == gets && counts.OldPulls == idle.OldPulls, "points: %v counts=%+v idle=%+v", err, *counts, *idle)
}

// testHistoryFixtureRefusedReads requires no native read from a read that its scope refuses, and none for a page before its admission.
func testHistoryFixtureRefusedReads(t *testing.T, small, _ map[uint64]*historyStored) {
	w, role := small[721].open(t), ImageSeedRoleLagV1
	old := w.captureOld(t)
	count := func(r *historyRun, run func(*imageHistoryScope) error, held bool) (*mdbx.SelectedDamageEvidence, error) {
		counts := r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
		err := r.attempt(t, nil, func(_ *historyInput, s *imageHistoryScope) error {
			if held {
				return s.hold(func() error { return run(s) })
			}
			return run(s)
		})
		r.next(t, old, nil)
		return counts, err
	}
	idle, err := count(newHistoryRead(w, historyGenerousBudget()), func(*imageHistoryScope) error { return errHistoryEffect }, true)
	logicalMDBXAssert(t, any(err) == any(errHistoryEffect), "idle read: %v", err)
	point := func(row imageHistoryRow) historyRead {
		return func(s *imageHistoryScope) (*imageHistoryFailure, error) { return s.get(row, refuseHistoryDelivery(t)) }
	}
	stream := func(consume func() error) historyRead {
		return func(s *imageHistoryScope) (*imageHistoryFailure, error) {
			return s.stream(false, role, func(uint64, mdbx.PrefixRow) error { return consume() })
		}
	}
	for _, tc := range []struct {
		name string
		read historyRead
	}{
		{"get", point(w.historyPoint(t, 2, role, 1))},
		{"stream", stream(func() error { t.Error("refused row reached its consumer"); return nil })},
		{"body_through_get", point(w.historyPoint(t, 4, 0, 0))},
	} {
		for _, refusal := range []struct {
			name  string
			apply func(*historyRun)
		}{
			{"unfunded", func(r *historyRun) { r.leave(historyBudget{}) }},
			{"canceled", func(r *historyRun) { r.end(errHistoryCtx) }},
			{"revoked", func(r *historyRun) { r.revoked = true }},
			{"unheld", func(*historyRun) {}},
		} {
			t.Run(tc.name+"/"+refusal.name, func(t *testing.T) {
				r := newHistoryRead(w, historyGenerousBudget())
				counts, err := count(r, func(s *imageHistoryScope) error {
					refusal.apply(r)
					_, err := tc.read(s)
					return err
				}, refusal.name != "unheld")
				_, refused := errors.AsType[*imageHistoryRefusal](err)
				logicalMDBXAssert(t, refused && counts.OldGets == idle.OldGets && counts.OldPulls == idle.OldPulls, "refused read: %v counts=%+v idle=%+v", err, *counts, *idle)
			})
		}
	}
	r := newHistoryRead(w, historyGenerousBudget())
	counts, err := count(r, func(s *imageHistoryScope) error {
		r.leave(historyBudget{RangePages: 1, CursorPulls: 2, PageBytes: 120, Comparisons: 1, Work: 3})
		_, err := stream(func() error { return nil })(s)
		return err
	}, true)
	assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
	pulls := idle.OldPulls
	pulls[2] += 2
	logicalMDBXAssert(t, counts.OldPulls == pulls, "refused second page: counts=%+v idle=%+v", *counts, *idle)
}

// testHistoryFixtureBodyReads observes the holds and the debit at every native Get of a body: the open, then one per window. The data file holds
// inverted body bytes except for the window whose turn it is, so only windows read in order give a valid body.
func testHistoryFixtureBodyReads(t *testing.T, small, large map[uint64]*historyStored) {
	open := historyBudget{PointReads: 1, BodyVisits: 1, Work: 1}
	for _, tc := range []struct {
		name   string
		stored *historyStored
		height uint64
		length uint64
		spent  []historyBudget
	}{
		{"one_window", small[721], 0, 298, []historyBudget{open, {PointReads: 2, BodyVisits: 1, BodyBytes: 298, Work: 2}}},
		{"two_windows", large[2], 1, 65_537, []historyBudget{open, {PointReads: 2, BodyVisits: 1, BodyBytes: 65_536, Work: 2}, {PointReads: 3, BodyVisits: 1, BodyBytes: 65_537, Work: 3}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.stored.open(t)
			r, reading := newHistoryRead(w, historyTwoPassBudget()), false
			r.lane = historyLaneFreeForBody
			r.leave(historyBodyCost(tc.length))
			prior, data, body := r.alias.Spent(), w.data(t), w.body(tc.height)
			var live []uint64
			var spent []historyBudget
			r.arm = func(run func()) {
				_, err := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
					if reading && site == 1 {
						window := len(spent) - 1
						w.overwrite(t, changedCopies(t, data, body, func(changed []byte, at int) {
							for i := range body {
								if i/65_536 != window {
									changed[at+i] ^= 0xff
								}
							}
						}))
						live, spent = append(live, mdbx.FixtureReservationLive(w.owner)), append(spent, r.alias.Spent())
					}
				}, run)
				logicalMDBXAssert(t, err == nil, "observe reads: %v", err)
			}
			failure, err := r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
				reading = true
				defer func() { reading = false }()
				failure, err := s.verifyBody(w.facts[tc.height])
				w.overwrite(t, data)
				assertHistoryLive(t, w.owner, r.lane+historyHoldBytes)
				return failure, err
			})
			assertHistoryLive(t, w.owner, 0)
			logicalMDBXAssert(t, err == nil && failure == nil && r.alias.Remaining() == historyBudget{}, "body: %v left=%+v", err, r.alias.Remaining())
			want := make([]historyBudget, 0, len(tc.spent))
			for _, step := range tc.spent {
				want = append(want, historySum(prior, step))
			}
			logicalMDBXAssert(t, slices.Equal(spent, want), "debits at the reads = %+v, want %+v", spent, want)
			logicalMDBXAssert(t, slices.Equal(live, slices.Repeat([]uint64{r.lane + historyHoldBytes + historyFrameBytes}, len(want))), "holds at the reads = %v", live)
		})
	}
}

func testHistoryFixtureMissingRow(t *testing.T, small, _ map[uint64]*historyStored) {
	for _, tc := range []struct {
		rank uint8
		role ImageSeedRoleV1
	}{{2, ImageSeedRoleCurrentV1}, {2, ImageSeedRoleLagV1}, {7, ImageSeedRoleCurrentV1}, {7, ImageSeedRoleLagV1}, {3, 0}, {0, 0}} {
		t.Run(fmt.Sprintf("rank_%d/role_%d", tc.rank, tc.role), func(t *testing.T) {
			w := small[720].open(t)
			row, r := w.historyPoint(t, tc.rank, tc.role, 0), newHistoryRead(w, historyTwoPassBudget())
			if tc.rank == 0 {
				row = imageHistoryRow{key: []byte{1}}
			}
			dropHistoryRow(t, w, tc.rank, row.key)
			for attempt := range uint64(2) {
				request := row
				request.key = bytes.Clone(row.key)
				failure, err := r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
					return s.get(request, refuseHistoryDelivery(t))
				})
				clear(request.key)
				assertHistoryEvidence(t, failure, err, row, imageHistoryVerdict{origin: "stored row", field: "missing row"}, nil)
				cost := historyBudget{PointReads: 1 + attempt, Comparisons: 1 + attempt, Work: 1 + attempt}
				logicalMDBXAssert(t, r.alias.Spent() == cost, "missing row: spent %+v", r.alias.Spent())
			}
		})
	}
	w, calls := small[720].open(t), 0
	seedHistoryRow(t, w, 0, []byte{2}, []byte{})
	failure, err := newHistoryRead(w, historyGenerousBudget()).read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
		return s.get(imageHistoryRow{key: []byte{2}}, func(value []byte) error { calls += 1 + len(value); return nil })
	})
	logicalMDBXAssert(t, err == nil && failure == nil && calls == 1, "empty row: %v calls=%d", err, calls)
}

// testHistoryFixtureFirstFailure revokes the guard at the last callback before the effect that fails. The read keeps the evidence of that effect.
func testHistoryFixtureFirstFailure(t *testing.T, small, _ map[uint64]*historyStored) {
	w, role := &small[720].world, ImageSeedRoleLagV1
	present, missing, prefix := w.historyPoint(t, 2, role, 0), w.historyPoint(t, 2, role, 720), w.historyPrefix(2, role)
	point := func(row imageHistoryRow) historyRead {
		return func(s *imageHistoryScope) (*imageHistoryFailure, error) { return s.get(row, refuseHistoryDelivery(t)) }
	}
	incomplete := historyNative("", "incomplete read", "")
	for _, tc := range []struct {
		name     string
		scenario mdbx.SelectedDamageScenario
		row      imageHistoryRow
		at       int
		want     imageHistoryVerdict
		read     historyRead
	}{
		{"missing_row", mdbx.SelectedDamageProbeOnly, missing, 8, imageHistoryVerdict{origin: "stored row", field: "missing row"}, point(missing)},
		{"missing_body", mdbx.SelectedDamageProbeOnly, w.historyPoint(t, 4, 0, 720), 16, imageHistoryVerdict{"shared damage", "missing row", "integrity", "nonlocalizable"}, verifyHistoryBody(w.facts[720])},
		{"point_error", mdbx.SelectedDamageGetEIO, present, 8, incomplete, point(present)},
		{"page_error", mdbx.SelectedDamageStartupPullEIO, prefix, 8, incomplete, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
			return s.stream(false, role, func(uint64, mdbx.PrefixRow) error { t.Error("row of a failed page"); return nil })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, calls, cause := newHistoryRead(small[720].open(t), historyGenerousBudget()), 0, error(nil)
			native := tc.want == incomplete
			r.selected(t, tc.scenario, tc.row.rank, tc.row.key)
			failure, err := r.read(t, native, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
				r.hook = func(string) { calls++; r.revoked = calls >= tc.at }
				defer func() { r.hook = nil }()
				return tc.read(s)
			})
			if native {
				cause = err
			}
			logicalMDBXAssert(t, r.revoked && calls == tc.at, "guard after %d callbacks: revoked=%t", calls, r.revoked)
			assertHistoryEvidence(t, failure, err, tc.row, tc.want, cause)
		})
	}
}

func testHistoryFixturePointWidth(t *testing.T, small, _ map[uint64]*historyStored) {
	target, damage := historyNative("row width", "integrity", "target index candidate"), historyNative("", "integrity", "nonlocalizable")
	w := &small[720].world
	for _, tc := range []struct {
		name  string
		row   imageHistoryRow
		width int
		want  imageHistoryVerdict
	}{
		{"index/current", w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0), 103, target},
		{"index/lag", w.historyPoint(t, 2, ImageSeedRoleLagV1, 0), 103, target},
		{"owner/current", w.historyPoint(t, 7, ImageSeedRoleCurrentV1, 0), 7, target},
		{"owner/lag", w.historyPoint(t, 7, ImageSeedRoleLagV1, 0), 7, target},
		{"schema", imageHistoryRow{key: []byte{0}}, 3, damage},
		{"header", w.historyPoint(t, 3, 0, 0), 147, damage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := small[720].open(t)
			seedHistoryRow(t, w, tc.row.rank, tc.row.key, make([]byte, tc.width))
			r := newHistoryRead(w, historyGenerousBudget())
			failure, err := r.read(t, true, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
				return s.get(tc.row, refuseHistoryDelivery(t))
			})
			engine := assertHistoryEngine(t, err, replayTreeRefusal{mdbx.EngineIntegrity, "get", -30796, "invalid tree native representation", false})
			logicalMDBXAssert(t, engine.Cause != nil && r.alias.Spent() == historyBudget{PointReads: 1, Comparisons: 1, Work: 1}, "width refusal: %v spent=%+v", engine.Cause, r.alias.Spent())
			assertHistoryEvidence(t, failure, err, tc.row, tc.want, err)
		})
	}
}

// testHistoryFixturePageRefusal damages one row of a prefix. The evidence names the prefix, because the reader does not return the damaged key.
func testHistoryFixturePageRefusal(t *testing.T, small, _ map[uint64]*historyStored) {
	target, damage := historyNative("row width", "integrity", "target index candidate"), historyNative("", "integrity", "nonlocalizable")
	w := &small[720].world
	index, owner := w.historyPrefix(2, ImageSeedRoleLagV1), w.historyPrefix(7, ImageSeedRoleCurrentV1)
	extra, err := mdbx.HeightKey(index.generation, 720)
	logicalMDBXAssert(t, err == nil, "extra key: %v", err)
	const width, domain = "stored value width outside SchemaV2 bound", "stored key outside SchemaV2 prefix-page domain"
	for _, tc := range []struct {
		name         string
		prefix       imageHistoryRow
		key          []byte
		width        int
		diagnostic   string
		want         imageHistoryVerdict
		rows, pulls  uint64 // delivered rows and native pulls
		pages, bytes uint64
	}{
		{"index_width_past_the_end", index, extra, 103, width, target, 719, 1_440, 720, 120},
		{"owner_width", owner, w.indexRows(t, 7, owner.role, 720)[0].Key, 7, width, target, 0, 1, 1, 48},
		{"index_key", index, append(bytes.Clone(index.key), 0), 104, domain, damage, 0, 1, 1, 120},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := small[720].open(t)
			seedHistoryRow(t, w, tc.prefix.rank, tc.key, make([]byte, tc.width))
			r, delivered := newHistoryRead(w, historyGenerousBudget()), 0
			counts := r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
			failure, err := r.read(t, true, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
				return s.stream(tc.prefix.rank == 7, tc.prefix.role, expectRows(t, w.indexRows(t, tc.prefix.rank, tc.prefix.role, 720), &delivered))
			})
			engine := assertHistoryEngine(t, err, replayTreeRefusal{mdbx.EngineIntegrity, "prefix-page", -30793, tc.diagnostic, true})
			logicalMDBXAssert(t, engine.Cause == nil && engine.TreeObservation == nil, "page refusal: %#v", engine)
			assertHistoryEvidence(t, failure, err, tc.prefix, tc.want, err)
			spent := historyBudget{RangePages: tc.pages, CursorPulls: 2 * tc.pages, PageBytes: tc.pages * tc.bytes, Comparisons: tc.rows, Work: 2*tc.pages + tc.rows}
			observed := ImageCompleteHistoryObservedV1{CompletedRows: tc.rows, ObservedPulls: 2 * tc.rows}
			logicalMDBXAssert(t, uint64(delivered) == tc.rows && counts.OldPulls[tc.prefix.rank] == tc.pulls, "refused page after %d rows and %d pulls", delivered, counts.OldPulls[tc.prefix.rank])
			logicalMDBXAssert(t, r.alias.Spent() == spent && r.alias.Observed() == observed, "refused page: spent %+v observed %+v, want %+v %+v", r.alias.Spent(), r.alias.Observed(), spent, observed)
		})
	}
}

// testHistoryFixtureExtraRow stores one valid row past the last height of the base in every prefix. A stream ends where the prefix ends, not at a count.
func testHistoryFixtureExtraRow(t *testing.T, small, _ map[uint64]*historyStored) {
	for _, rank := range []uint8{2, 7} {
		for _, role := range historyRoles {
			t.Run(fmt.Sprintf("rank_%d/role_%d", rank, role), func(t *testing.T) {
				w, delivered := small[721].open(t), 0
				extra := w.indexRow(t, rank, role, 721)
				seedHistoryRow(t, w, rank, extra.Key, extra.Value)
				failure, err := newHistoryRead(w, historyGenerousBudget()).read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
					return s.stream(rank == 7, role, expectRows(t, w.indexRows(t, rank, role, 722), &delivered))
				})
				logicalMDBXAssert(t, err == nil && failure == nil && delivered == 722, "extra row: %v rows=%d", err, delivered)
			})
		}
	}
}

// testHistoryFixtureFrameShortage arms a fault at the second body Get, so a read without the frame reservation cannot pass for a capacity refusal.
func testHistoryFixtureFrameShortage(t *testing.T, small, _ map[uint64]*historyStored) {
	for _, tc := range []struct {
		name             string
		lane, competitor uint64
	}{{"lane", historyLaneFreeForBody, 0}, {"aggregate", 0, historyAggregateFreeForBody}} {
		t.Run(tc.name, func(t *testing.T) {
			w := small[721].open(t)
			fact, r := w.facts[0], newHistoryRead(w, historyTwoPassBudget())
			r.lane, r.competitor = tc.lane, tc.competitor
			if tc.competitor > 0 {
				r.competitor++
			} else {
				r.lane++
			}
			gets := r.bodyFault(t, false, fact.Hash)
			failure, err := r.read(t, false, verifyHistoryBody(fact))
			assertHistoryRefusal(t, err, imageHistoryCapacity, errors.Unwrap(err))
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(errors.Unwrap(err)), "reservation cause: %v", err)
			verdict, cause := historyApplication(err)
			assertHistoryEvidence(t, failure, err, w.historyPoint(t, 4, 0, 0), verdict, cause)
			logicalMDBXAssert(t, *gets == 0 && r.alias.Spent() == historyBudget{}, "refused frame: gets=%d spent=%+v", *gets, r.alias.Spent())
			assertHistoryLive(t, w.owner, 0)
			r.lane, r.competitor = tc.lane, tc.competitor
			failure, err = r.read(t, false, verifyHistoryBody(fact))
			logicalMDBXAssert(t, err == nil && failure == nil && r.alias.Spent() == historyBodyCost(298), "exact frame: %v spent=%+v", err, r.alias.Spent())
			assertHistoryLive(t, w.owner, 0)
		})
	}
}

// testHistoryFixtureBodyShortage requires a body whose whole cost does not fit to stop after its one open Get, without a window. The whole update
// allocates less than the largest window, and the same for a body of 298 bytes as for a larger one.
func testHistoryFixtureBodyShortage(t *testing.T, small, large map[uint64]*historyStored) {
	least, most := uint64(65_536), uint64(0)
	for _, tc := range []struct {
		name   string
		stored *historyStored
		height uint64
		pad    int // stored width of a zero-padded genesis body
		left   func(*historyBudget)
	}{
		{"one_window_bytes", small[721], 0, 0, func(b *historyBudget) { b.BodyBytes = 297 }},
		{"one_window_hash", small[721], 0, 0, func(b *historyBudget) { b.HashBytes = 1_585 }},
		{"two_windows_bytes", large[2], 1, 0, func(b *historyBudget) { b.BodyBytes = 65_536 }},
		{"two_windows_hash", large[2], 1, 0, func(b *historyBudget) { b.HashBytes = 740_839 }},
		{"two_windows_reads", large[2], 1, 0, func(b *historyBudget) { b.PointReads = 2 }},
		{"widest", small[721], 0, 68_000_157, func(b *historyBudget) { b.BodyBytes, b.HashBytes = 67_108_864, 770_666_552 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.stored.open(t)
			fact := w.facts[tc.height]
			if tc.pad > 0 {
				seedHistoryRow(t, w, 4, fact.Hash[:], append(w.body(0), make([]byte, tc.pad-298)...))
			}
			ceilings, left := historyTwoPassBudget(), historyGenerousBudget()
			ceilings.HashBytes = 1 << 40
			tc.left(&left)
			allocated := uint64(1 << 63)
			for range 3 { // the counter covers the whole process, so the least of three reads is the one without foreign allocations
				r := newHistoryRead(w, ceilings)
				r.leave(left)
				prior := r.alias.Spent()
				gets := r.bodyFault(t, false, fact.Hash)
				fault := r.arm
				var start, end runtime.MemStats
				r.arm = func(run func()) {
					fault(func() { runtime.ReadMemStats(&start); run(); runtime.ReadMemStats(&end) })
				}
				failure, err := r.read(t, false, verifyHistoryBody(fact))
				allocated = min(allocated, end.TotalAlloc-start.TotalAlloc)
				assertHistoryRefusal(t, err, imageHistoryCapacity, nil)
				verdict, cause := historyApplication(err)
				assertHistoryEvidence(t, failure, err, w.historyPoint(t, 4, 0, tc.height), verdict, cause)
				spent := historySum(prior, historyBudget{PointReads: 1, BodyVisits: 1, Work: 1})
				logicalMDBXAssert(t, *gets == 1 && r.alias.Spent() == spent, "refused body: gets=%d spent=%+v, want %+v", *gets, r.alias.Spent(), spent)
			}
			least, most = min(least, allocated), max(most, allocated)
			logicalMDBXAssert(t, most < 65_536 && most-least < 298, "refused bodies allocated %d to %d bytes", least, most)
		})
	}
}

func testHistoryFixtureSharedDamage(t *testing.T, small, large map[uint64]*historyStored) {
	open := historyBudget{PointReads: 1, BodyVisits: 1, Work: 1}
	read := func(length, windows, hash uint64) historyBudget {
		return historySum(open, historyBudget{PointReads: windows, BodyBytes: length, HashBytes: hash, Comparisons: 1, Work: windows})
	}
	flip := func(body []byte, at int) []byte { body[at] ^= 1; return body }
	genesis := func(w *historyTestWorld) []byte { return w.body(0) }
	padded := func(width int) func(*historyTestWorld) []byte {
		return func(w *historyTestWorld) []byte { return append(w.body(0), make([]byte, width-298)...) }
	}
	const missing, width, header, commitments = "missing row", "row width", "body header binding", "body commitments"
	for _, tc := range []struct {
		name   string
		stored *historyStored
		height uint64
		value  func(*historyTestWorld) []byte
		field  string
		spent  historyBudget
	}{
		{"absent", small[721], 0, nil, missing, open},
		{"empty", small[721], 0, func(*historyTestWorld) []byte { return []byte{} }, width, open},
		{"below_header", small[721], 0, func(w *historyTestWorld) []byte { return genesis(w)[:147] }, width, open},
		{"above_block", small[721], 0, padded(68_000_158), width, open},
		{"header_only", small[721], 0, func(w *historyTestWorld) []byte { return genesis(w)[:148] }, commitments, read(148, 1, 0)},
		{"trailing_byte", small[721], 0, func(w *historyTestWorld) []byte { return append(genesis(w), 0) }, commitments, read(299, 1, 1_588)},
		{"last_byte", small[721], 0, func(w *historyTestWorld) []byte { return flip(genesis(w), 297) }, commitments, read(298, 1, 1_586)},
		{"other_block", small[721], 0, func(w *historyTestWorld) []byte { return w.body(1) }, header, read(298, 1, 0)},
		{"first_header_byte", small[721], 0, func(w *historyTestWorld) []byte { return flip(genesis(w), 0) }, header, read(298, 1, 0)},
		{"last_header_byte", small[721], 0, func(w *historyTestWorld) []byte { return flip(genesis(w), 147) }, header, read(298, 1, 0)},
		{"other_damaged_block", large[2], 0, func(w *historyTestWorld) []byte { return flip(w.body(1), 65_536) }, header, read(65_537, 2, 0)},
		{"second_window", large[2], 1, func(w *historyTestWorld) []byte { return flip(w.body(1), 65_536) }, commitments, read(65_537, 2, 740_840)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.stored.open(t)
			fact, r := w.facts[tc.height], newHistoryRead(w, historyTwoPassBudget())
			var value []byte
			if tc.value == nil {
				dropHistoryRow(t, w, 4, fact.Hash[:])
			} else {
				value = tc.value(w)
				seedHistoryRow(t, w, 4, fact.Hash[:], value)
			}
			left, opened := tc.spent, tc.spent == open
			if opened {
				left = historyGenerousBudget()
			} else if left.HashBytes == 0 {
				left.HashBytes = 740_840 // the whole cost is admitted, although the header is compared before the bytes are hashed
			}
			r.leave(left)
			prior, counts, faulted := r.alias.Spent(), new(mdbx.SelectedDamageEvidence), new(uint32)
			if opened {
				faulted = r.bodyFault(t, false, fact.Hash)
			} else {
				counts = r.selected(t, mdbx.SelectedDamageProbeOnly, 0, nil)
			}
			damaged := func(failure *imageHistoryFailure, err error) {
				var cause error
				if tc.field == commitments {
					var want *TxError
					logicalMDBXAssert(t, failure != nil && errors.As(ValidateInitial148BlockBodyCommitments(value), &want), "damaged body: %v", err)
					got, direct := any(failure.cause).(*TxError)
					logicalMDBXAssert(t, direct && *got == *want, "commitment cause = %#v, want %+v", failure.cause, want)
					logicalMDBXAssert(t, (tc.height == 1) == (got.Code == BLOCK_ERR_WITNESS_COMMITMENT), "commitment code = %s", got.Code)
					cause = failure.cause
				}
				assertHistoryEvidence(t, failure, err, w.historyPoint(t, 4, 0, tc.height), imageHistoryVerdict{"shared damage", tc.field, "integrity", "nonlocalizable"}, cause)
			}
			damaged(r.read(t, false, verifyHistoryBody(fact)))
			logicalMDBXAssert(t, r.alias.Spent() == historySum(prior, tc.spent), "damaged body: spent %+v, want %+v after %+v", r.alias.Spent(), tc.spent, prior)
			gets := uint64(*faulted) + counts.OldGets[4]
			logicalMDBXAssert(t, gets == tc.spent.PointReads, "body gets = %d", gets)

			r = newHistoryRead(w, historyTwoPassBudget())
			damaged(r.read(t, false, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
				damaged(s.verifyBody(fact))
				return s.verifyBody(fact)
			}))
			logicalMDBXAssert(t, r.alias.Spent() == historySum(tc.spent, tc.spent), "damaged body twice in one scope: spent %+v", r.alias.Spent())
		})
	}
}

func testHistoryFixtureIO(t *testing.T, small, large map[uint64]*historyStored) {
	w := &small[721].world
	point := func(row imageHistoryRow) historyRead {
		return func(s *imageHistoryScope) (*imageHistoryFailure, error) { return s.get(row, refuseHistoryDelivery(t)) }
	}
	read, open := historyBudget{PointReads: 1, Comparisons: 1, Work: 1}, historyBudget{PointReads: 1, BodyVisits: 1, Work: 1}
	index, owner := w.historyPrefix(2, ImageSeedRoleCurrentV1), w.historyPrefix(7, ImageSeedRoleLagV1)
	second := w.indexRows(t, 7, owner.role, 721)[1].Key
	for _, tc := range []struct {
		name     string
		stored   *historyStored
		scenario mdbx.SelectedDamageScenario
		window   int // the body window whose Get fails, in place of scenario
		row      imageHistoryRow
		seek     []byte      // a page seeks its prefix or the key after its last row, also for the lookahead
		read     historyRead // nil streams the prefix of row
		rows     uint64
		spent    historyBudget
	}{
		{"control", small[721], mdbx.SelectedDamageGetEIO, 0, imageHistoryRow{key: []byte{0}}, []byte{0}, point(imageHistoryRow{key: []byte{0}}), 0, read},
		{"index", small[721], mdbx.SelectedDamageGetEIO, 0, w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0), w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0).key, point(w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0)), 0, read},
		{"owner", small[721], mdbx.SelectedDamageGetEIO, 0, w.historyPoint(t, 7, ImageSeedRoleLagV1, 0), w.historyPoint(t, 7, ImageSeedRoleLagV1, 0).key, point(w.historyPoint(t, 7, ImageSeedRoleLagV1, 0)), 0, read},
		{"header", small[721], mdbx.SelectedDamageGetEIO, 0, w.historyPoint(t, 3, 0, 0), w.historyPoint(t, 3, 0, 0).key, point(w.historyPoint(t, 3, 0, 0)), 0, read},
		{"body_open", small[721], mdbx.SelectedDamageGetEIO, 0, w.historyPoint(t, 4, 0, 0), w.historyPoint(t, 4, 0, 0).key, verifyHistoryBody(w.facts[0]), 0, open},
		{"body_window", small[721], 0, 1, w.historyPoint(t, 4, 0, 0), nil, verifyHistoryBody(w.facts[0]), 0, historySum(open, historyBudget{PointReads: 1, BodyBytes: 298, Work: 1})},
		{"body_second_window", large[2], 0, 2, large[2].world.historyPoint(t, 4, 0, 1), nil, verifyHistoryBody(large[2].world.facts[1]), 0, historySum(open, historyBudget{PointReads: 2, BodyBytes: 65_537, Work: 2})},
		{"first_page", small[721], mdbx.SelectedDamageStartupPullEIO, 0, index, index.key, nil, 0, historyBudget{RangePages: 1, CursorPulls: 2, PageBytes: 120, Work: 2}},
		{"second_page", small[721], mdbx.SelectedDamageStartupPullEIO, 0, owner, append(bytes.Clone(second), 0), nil, 1, historyBudget{RangePages: 2, CursorPulls: 4, PageBytes: 96, Comparisons: 1, Work: 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.stored.open(t)
			r, delivered, operation, call := newHistoryRead(w, historyGenerousBudget()), 0, "get", tc.read
			if call == nil {
				operation = "prefix-page"
				rows := expectRows(t, w.indexRows(t, tc.row.rank, tc.row.role, 721), &delivered)
				call = func(s *imageHistoryScope) (*imageHistoryFailure, error) {
					return s.stream(tc.row.rank == 7, tc.row.role, rows)
				}
			}
			var counts *mdbx.SelectedDamageEvidence
			var gets *uint32
			if tc.window > 0 {
				gets = r.bodyFault(t, tc.window == 2, tc.row.hash)
			} else {
				counts = r.selected(t, tc.scenario, tc.row.rank, tc.seek)
			}
			failure, err := r.read(t, true, call)
			engine, ok := any(err).(*mdbx.EngineError)
			logicalMDBXAssert(t, ok && engine.Class == mdbx.EngineIO && engine.Operation == operation && engine.Code == 5, "input/output error = %#v", err)
			assertHistoryEvidence(t, failure, err, tc.row, historyNative("", "incomplete read", ""), err)
			observed := ImageCompleteHistoryObservedV1{CompletedRows: tc.rows, ObservedPulls: 2 * tc.rows}
			logicalMDBXAssert(t, uint64(delivered) == tc.rows && r.alias.Spent() == tc.spent && r.alias.Observed() == observed, "failed read: rows=%d spent=%+v observed=%+v", delivered, r.alias.Spent(), r.alias.Observed())
			switch {
			case gets != nil:
				logicalMDBXAssert(t, int(*gets) == tc.window+1, "body gets = %d", *gets)
			case tc.read != nil:
				logicalMDBXAssert(t, counts.OldGets[tc.row.rank] == 1, "gets = %+v", counts.OldGets)
			}
		})
	}
}

// testHistoryFixtureDamagedPage damages the number of every page that holds a row, so the engine refuses the page. Its error names no damaged row.
func testHistoryFixtureDamagedPage(t *testing.T, small, _ map[uint64]*historyStored) {
	w, role := &small[720].world, ImageSeedRoleCurrentV1
	control, header, body := imageHistoryRow{key: []byte{2}}, w.historyPoint(t, 3, 0, 5), w.historyPoint(t, 4, 0, 5)
	for _, tc := range []struct {
		name string
		row  imageHistoryRow
		raw  []byte // stored bytes on the damaged pages
		get  int    // the native Get that finds the damage
	}{
		{"control", control, w.authority, 1},
		{"index", w.historyPoint(t, 2, role, 5), w.historyPoint(t, 2, role, 5).key, 1},
		{"owner", w.historyPoint(t, 7, role, 5), w.historyPoint(t, 7, role, 5).key, 1},
		{"header", header, header.key, 1},
		{"body_open", body, body.key, 1},
		{"body_window", body, body.key, 2},
		{"index_page", w.historyPrefix(2, role), w.historyPoint(t, 2, role, 0).key, 0},
		{"owner_page", w.historyPrefix(7, role), w.indexRows(t, 7, role, 720)[0].Key, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := small[720].open(t)
			r, data, reading, gets, operation := newHistoryRead(w, historyGenerousBudget()), w.data(t), false, 0, "get"
			damage := func() {
				w.overwrite(t, changedCopies(t, data, tc.raw, func(changed []byte, at int) {
					copy(changed[at-at%4_096+16:], []byte{0xff, 0xff, 0xff, 0xff})
				}))
			}
			r.arm = func(run func()) {
				_, err := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
					if reading && site == 1 {
						if gets++; gets == tc.get {
							damage()
						}
					}
				}, run)
				logicalMDBXAssert(t, err == nil, "observe reads: %v", err)
			}
			if !tc.row.known && tc.row.rank != 0 {
				operation = "prefix-page"
			}
			failure, err := r.read(t, true, func(s *imageHistoryScope) (*imageHistoryFailure, error) {
				reading = true
				defer func() { reading = false; w.overwrite(t, data) }()
				switch {
				case tc.row.rank == 4:
					return s.verifyBody(w.facts[5])
				case operation == "get":
					return s.get(tc.row, refuseHistoryDelivery(t))
				}
				damage()
				return s.stream(tc.row.rank == 7, role, func(uint64, mdbx.PrefixRow) error { t.Error("row of a damaged page"); return nil })
			})
			engine := assertHistoryEngine(t, err, replayTreeRefusal{mdbx.EngineIntegrity, operation, -30796, "MDBX_CORRUPTED: Database is corrupted", true})
			logicalMDBXAssert(t, engine.Cause == nil && gets == tc.get, "damaged page: %#v after %d gets", engine, gets)
			assertHistoryEvidence(t, failure, err, tc.row, historyNative("", "integrity", "nonlocalizable"), err)
		})
	}
}

// testHistoryFixtureBodyAllocation requires the only body-sized allocation of a body reader inside the step that follows its admission. The exact lists
// of calls, literals, declared types, stores, sends and goroutines fix the read functions themselves, and a stream keeps only the last key. The exact set
// of the names that they reach excludes a new allocating call and a page or body that a helper, an alias or another method of the same name retains. The
// body_shortage cases measure the refused reads.
func testHistoryFixtureBodyAllocation(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "image_complete_history_mdbx_cgo.go", nil, parser.SkipObjectResolution)
	logicalMDBXAssert(t, err == nil, "parse: %v", err)
	calls := func(node ast.Node, literals bool) (names []string, nested []*ast.FuncLit) {
		ast.Inspect(node, func(n ast.Node) bool {
			if escape := historyEscape(n); escape != "" {
				names = append(names, escape)
			}
			switch n := n.(type) {
			case *ast.FuncLit:
				nested = append(nested, n)
				return literals
			case *ast.CallExpr:
				name := types.ExprString(n.Fun)
				if name == "append" {
					name = types.ExprString(n)
				}
				names = append(names, name)
			case *ast.AssignStmt:
				for _, target := range n.Lhs {
					if n.Tok != token.DEFINE {
						names = append(names, types.ExprString(target)+" "+n.Tok.String())
					}
				}
			case *ast.CompositeLit:
				names = append(names, "literal")
			case *ast.ValueSpec:
				names = append(names, types.ExprString(n.Type))
			}
			return true
		})
		return names, nested
	}
	found, admitted := 0, []*ast.FuncLit(nil)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		switch imageEntryASTFuncName(fn) {
		case "(*imageHistoryScope).verifyBody":
			names, _ := calls(fn.Body, true)
			want := []string{"literal", "sharedImageHistoryRow", "f.finish", "s.body", "reader.VisitLargeImageV1", "literal", "visited =", "f.inspect", "f.native"}
			logicalMDBXAssert(t, slices.Equal(names, want), "calls of the body reader = %q", names)
			found++
		case "(*imageHistoryFailure).inspect":
			names, steps := calls(fn.Body, false)
			admitted = steps
			want := [][]string{{"raw =", "make"}, {"f.window"}, {"[mdbx.Initial148HeaderBytes]byte", "f.damaged"}, {"ValidateInitial148BlockBodyCommitments", "f.damaged"}}
			logicalMDBXAssert(t, slices.Equal(names, []string{"row.Present", "f.damaged", "row.Length", "f.damaged", "[]byte", "body.admit"}) && len(steps) == len(want), "calls before the admission = %q", names)
			for i, step := range steps {
				names, _ = calls(step.Body, true)
				logicalMDBXAssert(t, slices.Equal(names, want[i]), "calls of step %d = %q", i, names)
			}
			found++
		case "(*imageHistoryBody).admit":
			names, _ := calls(fn.Body, true)
			want := []string{"refuseImageHistory", "*b.open =", "refuseImageHistory", "imageHistoryBodyHash", "literal", "b.dispatch"}
			logicalMDBXAssert(t, len(names) > len(want) && slices.Equal(names[:len(want)], want), "calls of the admission = %q", names)
			found++
		case "(*imageHistoryFailure).damaged":
			names, _ := calls(fn.Body, true)
			logicalMDBXAssert(t, slices.Equal(names, []string{"f.imageHistoryVerdict =", "literal", "f.cause ="}), "calls of the damage evidence = %q", names)
			found++
		case "(*imageHistoryFailure).window":
			names, _ := calls(fn.Body, true)
			logicalMDBXAssert(t, slices.Equal(names, []string{"read", "len", "err =", "f.native"}), "calls of the window = %q", names)
			found++
		case "imageHistoryBodyHash":
			names, _ := calls(fn.Body, true)
			logicalMDBXAssert(t, len(names) == 0, "calls of the hash bound = %q", names)
			found++
		case "(*imageHistoryScope).get":
			names, _ := calls(fn.Body, true)
			want := []string{"row.key =", "bytes.Clone", "literal", "f.finish", "refuseImageHistory", "f.finish", "s.point", "reader.Get"}
			want = append(want, "mdbx.TreeSchemaV1DBIs", "f.native", "f.origin =", "f.field =", "consume")
			logicalMDBXAssert(t, slices.Equal(names, want), "calls of the point read = %q", names)
			found++
		case "(*imageHistoryScope).stream":
			names, _ := calls(fn.Body, true)
			want := []string{"literal", "s.generationRow", "[]byte", "uint64", "s.page", "reader.PrefixPage", "mdbx.TreeSchemaV1DBIs", "f.native", "f.finish"}
			want = append(want, "after =", "append(after[:0], row.Key...)", "s.row", "consume", "f.finish", "f.finish")
			logicalMDBXAssert(t, slices.Equal(names, want), "calls of the stream = %q", names)
			found++
		}
	}
	logicalMDBXAssert(t, found == 8, "found %d of the read functions", found)
	var sized []string // the calls of these names in the whole file. They hold bytes, allocate by a length, encode, decode, validate, hash or change a shared state
	for node := range ast.Preorder(file) {
		if call, ok := node.(*ast.CallExpr); ok {
			name := types.ExprString(call.Fun)
			if verb := name[strings.LastIndex(name, ".")+1:]; strings.HasPrefix(verb, "validate") || slices.Contains(strings.Fields("make append Clone Collect Concat Encode Grow Repeat Sorted DecodeTreeAuthorityV1 DecodeImageCheckpointV1 CompareAndSwap Store Swap persistedImageCarrier reserve WithReservation WithGrowingReservationV1 Sum256 Initial148BlockHash ValidateInitial148BlockBodyCommitments canonicalUTXOBranchHash RootWithRightEdge imageHistoryDisproved WorkFromTarget"), verb) {
				sized = append(sized, types.ExprString(call))
			}
		}
	}
	logicalMDBXAssert(t, slices.Equal(sized, []string{
		"slices.Clone(levels[:min(len(levels), imageHistoryMaxLevels + 1)])",
		"s.reserve(imageHistoryTempHoldV1, held)", "s.facts.Account.WithReservation(bytes, (func() error literal))", "s.reserve(retainedBodyFrameV1, framed)",
		"bytes.Clone(row.key)", "append(after[:0], row.Key...)", "make([]byte, length)", "ValidateInitial148BlockBodyCommitments(raw)",
		"receipt.use.scope.Store(c.imageHistoryScope)", "checkpoint.Encode()", "sha3.Sum256(raw)", "c.use.scope.Swap(nil)", "c.facts.OpeningConfig.Encode()",
		"mdbx.DecodeTreeAuthorityV1(value)", "bytes.Clone(want)", "validateImageCompleteStored(c.tree, c.facts.OuterIntent)",
		"persistedImageCarrier(c.tree, c.facts.DatabaseID)", "validateImageCompleteOriginal(c.stored, c.facts.ExpectedOriginal)",
		"validateImageCompleteTerminal(c.stored, c.facts.ExpectedOriginal, c.facts.TerminalSummary)", "imageHistoryDisproved(c.stored, c.facts.TerminalSummary)", "sha3.Sum256(payload)",
		"Initial148BlockHash(fact.RawHeader[:])", "WorkFromTarget(header.Target)", "(&ImageFrontierV1{…}).RootWithRightEdge(nil)",
	}), "sized calls = %q", sized)
	want := strings.Fields(`
		*b.open= *body.open= *counter= *s.invalid= AppendUint64 Before BigEndian Cause Class Code DeadlineExceeded Diagnostic EngineCapacity
		EngineConcurrency EngineError EngineIO EngineIntegrity EngineInvalidInput EngineLocalInvariant EngineStateMismatch EngineTransaction Err
		GuardCurrentV1 Hash ImageCompleteHistoryBudgetV1 IncarnationV1 Initial148HeaderBytes Initial148MaxBlockBytes IsOperationReservationCapacity
		Key Kind LargeImageBlockBodyV1 LargeImageRowV1 LargeImageSelectorV1 Length Lock Now Operation PrefixPage PrefixPageExhausted Present Reader
		ReopenRequired Rows Stop TreeObservation TreeSchemaV1DBIs Unlock VisitLargeImageV1 WithReservation [10]*uint64 [10]*uint64{} []byte
		allImageChecks any append byte clock error f.cause= f.disposition= f.field= f.imageHistoryVerdict= f.localization= f.origin=
		imageHistoryBody imageHistoryFailure imageHistoryRefusal imageHistoryRow imageHistoryVerdict len min new replayStepLagWidth148V1
		replayTreeRefusal row.generation= row.key= row.rank= s.balance.observed.CompletedRows= s.balance.observed.ObservedPulls= s.balance.spent=
		uint32 uint64
	`)
	got := historyReach(t, fset, file, admitted, "verifyBody", "stream")
	logicalMDBXAssert(t, slices.Equal(got, want), "reached names = %q", got)
	point := slices.DeleteFunc(historyReach(t, fset, file, nil, "get"), func(name string) bool { return slices.Contains(want, name) })
	logicalMDBXAssert(t, slices.Equal(point, []string{"Clone", "Get"}), "names that only the point read reaches = %q", point)
	held := slices.DeleteFunc(historyReach(t, fset, file, nil, "qualify"), func(name string) bool { return slices.Contains(want, name) })
	logicalMDBXAssert(t, slices.Equal(held, strings.Fields(`
		Add CanonicalOwnerKey CanonicalOwnerValue ChainValue Clone Cmp Compare Contains ContainsFunc DecodeTreeAuthorityV1 Destination Equal
		ErrUnexpectedEOF Get HasPrefix HeightKey ImageCompleteErrorV1 ImageCompleteHeaderFactV1 ImageFrontierLevelV1 ImageFrontierV1 ImageSeedRoleV1
		Initial148BlockHash Int ParseInitial148HeaderBytes Payload Prefix PrefixRow Progress QualifiedHeaderAtV1 ReadAt RootWithRightEdge SetBytes
		SourceIntent Sum256 TipHash TipHeight TreeSchemaVersionValue Uint64 ValidateInitial148BlockBodyCommitments Value WorkFromTarget [32]byte
		[]ImageSeedRoleV1 []ImageSeedRoleV1{} []bool []bool{} []byte{} [mdbx.Initial148HeaderBytes]byte _ bool c.below= c.carrier= c.damaged= c.digest=
		c.fact= c.failure= c.short= c.stored= c.tree= f.below= f.status= f.value= f.want= make max
		persistedImageCarrier replayStartupCheck row.hash= row.height= row.known= s.missed= sameHashAtHeight startupIndexTipV1 storedEnvelopePhaseOK
		surplus.ordinal= targetTip validateImageCompleteOriginal validateImageCompleteStored validateImageCompleteTerminal verdict.localization= verdict.origin=
	`)), "names that only the rest of the held part reaches = %q", held)
}

// historyEscape names a statement other than an assignment that can keep a value after its function returns.
func historyEscape(n ast.Node) string {
	switch n := n.(type) {
	case *ast.SendStmt:
		return "send"
	case *ast.GoStmt:
		return "go"
	case *ast.RangeStmt:
		if n.Tok == token.ASSIGN {
			return "range ="
		}
	}
	return ""
}

// historyReach returns the sorted names that the check methods in roots use, directly or through other functions of file: builtins, types, package
// variables, function fields, stores to anything but a variable, sends, goroutines and whatever another file declares. It resolves each name in the
// whole package and follows the function that is really called. The literals in skip are left out.
func historyReach(t *testing.T, fset *token.FileSet, file *ast.File, skip []*ast.FuncLit, roots ...string) []string {
	t.Helper()
	files, _, _ := storageErrorCodeFiles(t, fset)
	for i, other := range files {
		if fset.Position(other.Package).Filename == fset.Position(file.Package).Filename {
			files[i] = file
		}
	}
	info, pkg := imageEntryTypes(fset, "consensus", logicalMDBXStubImporter{}, true, files...)
	bodies := map[types.Object]*ast.BlockStmt{}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			bodies[info.Defs[fn.Name]] = fn.Body
		}
	}
	names := map[string]bool{}
	var visit func(ast.Node) bool
	reach := func(fn types.Object) bool {
		body := bodies[fn]
		if body != nil {
			bodies[fn] = &ast.BlockStmt{} // read each function once
			ast.Inspect(body, visit)
		}
		return body != nil
	}
	visit = func(n ast.Node) bool {
		if escape := historyEscape(n); escape != "" {
			names[escape] = true
		}
		switch n := n.(type) {
		case *ast.FuncLit:
			return !slices.Contains(skip, n)
		case *ast.ArrayType:
			names[types.ExprString(n)] = true
		case *ast.MapType:
			names[types.ExprString(n)] = true
		case *ast.CompositeLit:
			if _, array := n.Type.(*ast.ArrayType); array {
				names[types.ExprString(n.Type)+"{}"] = true
			}
		case *ast.IncDecStmt:
			return visit(&ast.AssignStmt{Lhs: []ast.Expr{n.X}})
		case *ast.AssignStmt:
			for _, target := range n.Lhs {
				if imageEntryASTIdent(target) == "" {
					names[strings.ReplaceAll(types.ExprString(target), " ", "")+"="] = true
				}
			}
		case *ast.Ident:
			used := info.Uses[n]
			if _, defined := info.Defs[n]; !defined && !reach(used) && historyOutside(pkg, used) {
				names[n.Name] = true
			}
		}
		return true
	}
	for _, root := range roots {
		method, _, _ := types.LookupFieldOrMethod(types.NewPointer(pkg.Scope().Lookup("imageHistoryCheck").Type()), true, pkg, root)
		logicalMDBXAssert(t, reach(method), "method %s is not in the file", root)
	}
	return slices.Sorted(maps.Keys(names))
}

// historyOutside reports whether a name with no function body in the file under test can still bring in code or storage.
func historyOutside(pkg *types.Package, used types.Object) bool {
	switch used := used.(type) {
	case *types.Const, *types.Nil, *types.PkgName:
		return false
	case *types.Var:
		_, function := used.Type().Underlying().(*types.Signature)
		return used.Parent() == pkg.Scope() || used.IsField() && function
	}
	return true
}

var historyBodyOpen = historyBudget{PointReads: 1, BodyVisits: 1, Work: 1}

type historyReads struct{ gets, pulls [8]uint64 }

func (r *historyRun) counted(t *testing.T, scenario mdbx.SelectedDamageScenario, rank uint8, key []byte, edit func(*historyInput)) (reads historyReads, failure *imageHistoryFailure, err error) {
	t.Helper()
	counts := r.selected(t, scenario, rank, key)
	failure, err = r.check(t, scenario != mdbx.SelectedDamageProbeOnly, edit, func(*historyInput, historyReceipt) {
		assertHistoryLive(t, r.w.owner, r.lane+r.competitor)
	})
	logicalMDBXAssert(t, counts.BeginOld == 1 && counts.BeginWrite == 0 && counts.Commits == 0 && counts.Deletes == 0 && counts.NodeGets == 0 && counts.NodePulls == 0, "the update wrote or read nodes: %+v", *counts)
	return historyReads{counts.OldGets, counts.OldPulls}, failure, err
}

func (r *historyRun) probed(t *testing.T, edit func(*historyInput)) (historyReads, *imageHistoryFailure, error) {
	t.Helper()
	return r.counted(t, mdbx.SelectedDamageProbeOnly, 0, nil, edit)
}

func (r *historyRun) assertReads(t *testing.T, reads, want historyReads, spent historyBudget, observed ImageCompleteHistoryObservedV1) {
	t.Helper()
	logicalMDBXAssert(t, reads == want, "reads = %+v, want %+v", reads, want)
	r.assertSpent(t, spent, observed)
}

func (w *historyTestWorld) heightReads(count, points uint64) (reads historyReads) {
	reads.gets[0], reads.gets[2], reads.gets[3], reads.gets[7] = 4, 2*count, count, 2*count
	for i, rank := range []int{2, 2, 7, 7, 3} {
		if uint64(i) < points {
			reads.gets[rank]++
		}
	}
	for height := range count {
		reads.gets[4] += historyBodyCost(uint64(len(w.body(height)))).PointReads
	}
	return reads
}

func (w *historyTestWorld) historyControl(t *testing.T, key byte) []byte {
	t.Helper()
	return rtImageRow(t, &btWorld{s: w.store}, []byte{key})
}

func (w *historyTestWorld) reseal(t *testing.T, change func(*ImageCheckpointV1)) {
	t.Helper()
	tree := rtEnvelope(t, &btWorld{s: w.store})
	change(&w.checkpoint)
	seedHistoryRow(t, w, 0, []byte{2}, logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(tree, w.checkpoint, !w.intent.Replacement)))
}

// historySized changes the size in the raw bytes of the checkpoint, so no encoder has to accept it.
func historySized(size uint64) func(*mdbx.TreeAuthorityV1) {
	return func(tree *mdbx.TreeAuthorityV1) {
		tree.Progress.Payload = bytes.Clone(tree.Progress.Payload)
		binary.BigEndian.PutUint64(tree.Progress.Payload[539:], size)
	}
}

// historyEmptyRoot puts the root of the empty map into the raw bytes in place of the base root, also into the leaf digest of a single entry and into a carrier.
func historyEmptyRoot(t *testing.T) func(*mdbx.TreeAuthorityV1) {
	empty := initial148Array(t, "0a978e2cf0e03934b2ec7c369b301f8f3a687aed501227a7af76730a8e64f8bb")
	return func(tree *mdbx.TreeAuthorityV1) {
		root := bytes.Clone(tree.Progress.Payload[435:467])
		tree.Progress.Payload = bytes.ReplaceAll(tree.Progress.Payload, root, empty[:])
		if tree.SourceIntent != nil {
			tree.SourceIntent.Payload = bytes.ReplaceAll(tree.SourceIntent.Payload, root, empty[:])
		}
	}
}

func (w *historyTestWorld) repack(t *testing.T, change func(*mdbx.TreeAuthorityV1)) {
	t.Helper()
	tree := rtEnvelope(t, &btWorld{s: w.store})
	change(&tree)
	seedHistoryRow(t, w, 0, []byte{2}, logicalMDBXMust(tree.Encode()))
}

func TestImageCompleteHistoryMDBXFixtureDamage(t *testing.T) {
	pruned := newHistoryWorld(t, 0x78, 6, mdbx.StorageProfilePrunedV1, false).keep(t)
	small, large := newHistoryArchives(t, 0x79, false, 0, 2, 720, 721), newHistoryArchives(t, 0x7a, true, 2)
	t.Run("controls", func(t *testing.T) { testHistoryDamagedControls(t, pruned, small[720]) })
	t.Run("database_identity", func(t *testing.T) { testHistoryStoredIdentity(t, pruned, small[720]) })
	t.Run("progress_status", testHistoryStoredStatus)
	single := newHistorySpecWorld(t, 0x7d, historyWorldSpec{count: 1, profile: mdbx.StorageProfileArchiveV1}).archives(t, 721)[721]
	t.Run("stored_law", func(t *testing.T) { testHistoryStoredLaw(t, pruned, small[0], small[720], single) })
	t.Run("priority", func(t *testing.T) { testHistoryDamagePriority(t, small[720]) })
	t.Run("other_archives", func(t *testing.T) { testHistoryOtherArchives(t, small[2]) })
	t.Run("genesis_parent", testHistoryGenesisParent)
	t.Run("index_rows", func(t *testing.T) { testHistoryDamagedRows(t, small) })
	t.Run("shared_rows", func(t *testing.T) { testHistoryDamagedArtifacts(t, small[721], large[2]) })
	t.Run("surplus_rows", func(t *testing.T) { testHistorySurplusRows(t, small) })
	t.Run("row_count", func(t *testing.T) { testHistoryRowCount(t, small[720]) })
	t.Run("row_widths", func(t *testing.T) { testHistoryRefusedWidths(t, small[720]) })
}

func historyControlVerdict(field string) imageHistoryVerdict {
	return imageHistoryVerdict{"control damage", field, "integrity", "nonlocalizable"}
}

func testHistoryDamagedControls(t *testing.T, pruned, archive *historyStored) {
	other := pruned.world.cfg
	other.MaxReaders = 493
	seed := func(key byte, change func([]byte) []byte) func(*testing.T, *historyTestWorld) {
		return func(t *testing.T, w *historyTestWorld) {
			seedHistoryRow(t, w, 0, []byte{key}, change(w.historyControl(t, key)))
		}
	}
	config := seed(1, func([]byte) []byte { return logicalMDBXMust(other.Encode()) })
	drop := func(key byte) func(*testing.T, *historyTestWorld) {
		return func(t *testing.T, w *historyTestWorld) { dropHistoryRow(t, w, 0, []byte{key}) }
	}
	flip := func(raw []byte) []byte { raw[len(raw)-1] ^= 1; return raw }
	gap := func(raw []byte) []byte { // next ID 6 above the target pair 3 and 4, and a size that six entries cannot have
		tree, err := mdbx.DecodeTreeAuthorityV1(raw)
		logicalMDBXAssert(t, err == nil && binary.BigEndian.Uint64(raw[48:]) == 5, "authority before the damage: %v %x", err, raw)
		historySized(393_575)(&tree)
		raw = logicalMDBXMust(tree.Encode())
		raw[55] = 6
		return raw
	}
	for _, tc := range []struct {
		name   string
		damage func(*testing.T, *historyTestWorld)
		key    byte
		gets   uint64
		field  string
	}{
		{"schema", seed(0, flip), 0, 1, "schema version"},
		{"no_schema", drop(0), 0, 1, "missing row"},
		{"config", config, 1, 2, "opening config"},
		{"no_config", drop(1), 1, 2, "missing row"},
		{"config_and_counter", func(t *testing.T, w *historyTestWorld) {
			config(t, w)
			seedHistoryRow(t, w, 0, btMeta(0x10, 3), make([]byte, 16))
		}, 1, 2, "opening config"},
		{"database", seed(3, flip), 3, 3, "database id"},
		{"no_database", drop(3), 3, 3, "missing row"},
		{"no_authority", drop(2), 2, 4, "missing row"},
		{"short_authority", seed(2, func(raw []byte) []byte { return raw[:len(raw)-1] }), 2, 4, "tree authority"},
		{"empty_authority", seed(2, func([]byte) []byte { return []byte{} }), 2, 4, "tree authority"},
		{"next_above_pair", seed(2, gap), 2, 4, "tree authority"},
	} {
		for name, stored := range map[string]*historyStored{"pruned": pruned, "archive": archive} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				w := stored.open(t)
				if name == "pruned" {
					_, failure, err := newHistoryRead(w, historyGenerousBudget()).probed(t, nil)
					logicalMDBXAssert(t, err == nil && failure == nil, "intact controls: %v", err)
				}
				tc.damage(t, w)
				var cause error
				if tc.field == "tree authority" {
					_, cause = mdbx.DecodeTreeAuthorityV1(w.historyControl(t, 2))
					logicalMDBXAssert(t, cause != nil, "the damaged authority decodes")
				}
				r := newHistoryRead(w, historyGenerousBudget()).ending(t, historyPoints(tc.gets), 0)
				reads, failure, err := r.probed(t, nil)
				assertHistoryEvidence(t, failure, err, imageHistoryRow{key: []byte{tc.key}}, historyControlVerdict(tc.field), cause)
				r.assertReads(t, reads, historyReads{gets: [8]uint64{tc.gets}}, historyPoints(tc.gets), ImageCompleteHistoryObservedV1{})
			})
		}
	}
	t.Run("every_byte", func(t *testing.T) {
		w := pruned.open(t)
		for key, field := range map[byte]string{0: "schema version", 1: "opening config", 3: "database id"} {
			raw := w.historyControl(t, key)
			for at := range raw {
				changed := bytes.Clone(raw)
				changed[at] ^= 0x80
				seedHistoryRow(t, w, 0, []byte{key}, changed)
				failure, err := newHistoryRead(w, historyGenerousBudget()).verify(t, nil, nil)
				assertHistoryEvidence(t, failure, err, imageHistoryRow{key: []byte{key}}, historyControlVerdict(field), nil)
				logicalMDBXAssert(t, bytes.Equal(failure.value, changed) && bytes.Equal(failure.want, raw) && failure.below == [40]byte{}, "values of control %d = %x %x %x", key, failure.value, failure.want, failure.below)
			}
			seedHistoryRow(t, w, 0, []byte{key}, raw)
		}
	})
}

func historyRenamed(cp *ImageCheckpointV1) {
	cp.OriginalSourceIntent.DatabaseID[0] ^= 0x9a
	cp.Destination.DatabaseID = cp.OriginalSourceIntent.DatabaseID
}

func testHistoryStoredIdentity(t *testing.T, stores ...*historyStored) {
	economy := newHistorySpecWorld(t, 0x7b, historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1, mode: ImageReplacementEconomyV1}).keep(t)
	for i, stored := range append(stores, economy) {
		for _, facts := range []struct{ outer, agree, valid bool }{{false, false, false}, {false, false, true}, {false, true, true}, {true, false, false}, {true, false, true}, {true, true, true}} {
			if stored == economy && !facts.outer {
				continue // the stored validator needs the intent
			}
			t.Run(fmt.Sprintf("store_%d/outer_agrees_%t/expected_agrees_%t/expected_valid_%t", i, facts.outer, facts.agree, facts.valid), func(t *testing.T) {
				w := stored.open(t)
				w.reseal(t, historyRenamed)
				spent := historySum(w.openingCosts()[:2]...)
				r := newHistoryRead(w, historyGenerousBudget()).ending(t, spent, 0)
				reads, failure, err := r.probed(t, func(in *historyInput) {
					in.OuterIntent = nil
					in.ExpectedOriginal.Destination.DatabaseID = w.dbID
					if facts.outer {
						in.OuterIntent = new(w.checkpoint.OriginalSourceIntent)
					}
					if facts.agree {
						in.ExpectedOriginal.Intent.DatabaseID, in.ExpectedOriginal.Destination.DatabaseID = w.checkpoint.Destination.DatabaseID, w.checkpoint.Destination.DatabaseID
					} else if !facts.valid {
						in.ExpectedOriginal.Intent.Version = 0
					}
				})
				assertHistoryEvidence(t, failure, err, imageHistoryRow{key: []byte{2}}, historyControlVerdict("database id"), nil)
				logicalMDBXAssert(t, failure.status == nil && reads == historyReads{gets: [8]uint64{4}}, "status=%v reads=%+v", failure.status, reads)
				r.assertSpent(t, spent, ImageCompleteHistoryObservedV1{})
			})
		}
	}
	for _, mode := range []ImageReplacementModeV1{ImageReplacementNoneV1, ImageReplacementEconomyV1, ImageReplacementRetainedOldV1} { // the stored damage outranks the intent
		w := newHistorySpecWorld(t, 0x7b, historyWorldSpec{count: 6, profile: mdbx.StorageProfilePrunedV1, mode: mode})
		w.reseal(t, historyRenamed)
		differs := historyLawError(ImageCompleteFailureContradictionV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, historyOuterCause(t, w, func(*ImageSourceIntentV1) {}))
		for suffix, database := range map[string][32]byte{"": w.dbID, "_expected_agrees": w.checkpoint.Destination.DatabaseID} {
			pair := func(edit func(*historyInput)) func(*historyInput) {
				return func(in *historyInput) {
					in.ExpectedOriginal.Intent.DatabaseID, in.ExpectedOriginal.Destination.DatabaseID = database, database
					edit(in)
				}
			}
			cases := []historyLawCase{
				{fmt.Sprintf("outer_differs_%d%s", mode, suffix), pair(func(*historyInput) {}), differs, "integrity", 2},
				{fmt.Sprintf("outer_third_database_%d%s", mode, suffix), pair(func(in *historyInput) { in.OuterIntent.DatabaseID[0] ^= 0x55 }), differs, "integrity", 2},
				{fmt.Sprintf("outer_invalid_%d%s", mode, suffix), pair(func(in *historyInput) { in.OuterIntent.Version = 0 }), historyLawError(ImageCompleteFailureInvalidExpectedV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, errImageIntentInvalid), "integrity", 2},
			}
			if mode != ImageReplacementNoneV1 {
				cases = append(cases, historyLawCase{fmt.Sprintf("outer_absent_%d%s", mode, suffix), pair(func(in *historyInput) { in.OuterIntent = nil }), historyLawError(ImageCompleteFailureMissingQualificationV1, ImageCompleteSourceOuterIntentV1, ImageCompleteFieldOuterIntentV1, nil), "integrity", 2})
			}
			testHistoryLawCases(t, w, cases)
		}
		w.reseal(t, historyRenamed) // this database again
		testHistoryImpossibleRecords(t, w, mode)
	}
}

// testHistoryImpossibleRecords stores checkpoints that no map has. Their damage outranks the intent of the caller.
func testHistoryImpossibleRecords(t *testing.T, w *historyTestWorld, mode ImageReplacementModeV1) {
	impossible := historyLawError(ImageCompleteFailureInvalidStoredV1, ImageCompleteSourceStoredCheckpointV1, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid)
	w.repack(t, historySized(393_575)) // a size that six entries cannot have
	testHistoryLawCases(t, w, []historyLawCase{{fmt.Sprintf("impossible_size_%d", mode), func(in *historyInput) { in.OuterIntent.Version = 0 }, impossible, "integrity", 2}})
	entry, next := testP2PKEntry(Outpoint{}, SUITE_ID_ML_DSA_87, 10, 1, false), testP2PKEntry(Outpoint{Txid: [32]byte{0x80}}, SUITE_ID_ML_DSA_87, 10, 1, false)
	leaf, edge := canonicalUTXOLeafHash(entry.Outpoint, entry.Entry), canonicalUTXOLeafHash(next.Outpoint, next.Entry)
	w.reseal(t, func(cp *ImageCheckpointV1) { // the first entry of an unfinished map
		cp.Terminal, cp.EntryCount, cp.LogicalBytes, cp.LastKey = false, 1, 89, new(ImageRoutingKey(entry.Outpoint))
		cp.Frontier, cp.RightEdge = ImageFrontierStateV1{LeafDigest: leaf}, []UTXOImageEdge{{Hash: edge}}
		cp.OriginalSourceIntent.Base.UTXORoot = canonicalUTXOBranchHash(0, *cp.LastKey, leaf, edge)
	})
	w.repack(t, historySized(309)) // a size that no entry has
	testHistoryLawCases(t, w, []historyLawCase{{fmt.Sprintf("impossible_entry_%d", mode), func(in *historyInput) { in.OuterIntent = nil }, impossible, "integrity", 2}})
	w.reseal(t, func(cp *ImageCheckpointV1) { // the only entry of a map
		cp.Terminal, cp.RightEdge, cp.OriginalSourceIntent.Base.UTXORoot = true, nil, leaf
	})
	w.repack(t, historyEmptyRoot(t))
	testHistoryLawCases(t, w, []historyLawCase{{fmt.Sprintf("impossible_root_%d", mode), func(in *historyInput) { in.OuterIntent = nil }, impossible, "integrity", 2}})
}

func testHistoryStoredStatus(t *testing.T) {
	const checkpoint = ImageCompleteSourceStoredCheckpointV1
	complete := func(cp *ImageCheckpointV1) {
		base := cp.OriginalSourceIntent.Base
		cp.Status, cp.TailCursor = mdbx.TreeProgressCompleteV1, &ImageTailCursorV1{Height: base.Height, BlockHash: base.BlockHash}
	}
	for _, tc := range []struct {
		name string
		spec historyWorldSpec
		seal func(*ImageCheckpointV1)
		want historyLaw
		hash uint64
	}{
		{"unfinished_entry", historyWorldSpec{profile: mdbx.StorageProfilePrunedV1, entryOnly: true}, func(*ImageCheckpointV1) {}, historyLawError(ImageCompleteFailureUnfinishedEntryV1, checkpoint, ImageCompleteFieldTerminalV1, nil), 3_872},
		{"already_complete", historyWorldSpec{profile: mdbx.StorageProfilePrunedV1}, complete, historyLawError(ImageCompleteFailureAlreadyCompleteV1, checkpoint, ImageCompleteFieldProgressStatusV1, nil), 4_114},
	} {
		stored := newHistorySpecWorld(t, 0x7c, tc.spec).keep(t)
		for i, renamed := range []bool{false, false, true, true} {
			t.Run(fmt.Sprintf("%s/other_database_%t/expected_version_%d", tc.name, renamed, i%2), func(t *testing.T) {
				w := stored.open(t)
				w.reseal(t, tc.seal)
				if renamed {
					w.reseal(t, historyRenamed)
				}
				r := newHistoryRead(w, historyGenerousBudget())
				reads, failure, err := r.probed(t, func(in *historyInput) {
					in.OuterIntent = nil
					in.ExpectedOriginal.Destination.DatabaseID = w.dbID
					in.ExpectedOriginal.Intent.Version = uint8(i % 2)
				})
				if renamed {
					assertHistoryEvidence(t, failure, err, imageHistoryRow{key: []byte{2}}, historyControlVerdict("database id"), nil)
					status, direct := any(failure.status).(*historyLaw)
					logicalMDBXAssert(t, direct && *status == tc.want, "status = %+v", failure.status)
				} else {
					assertHistoryLaw(t, failure, err, tc.want, "recovery artifact")
					logicalMDBXAssert(t, failure.status == nil, "status = %+v", failure.status)
				}
				r.assertReads(t, reads, historyReads{gets: [8]uint64{4}}, historySum(historyPoints(4), historyBudget{HashBytes: tc.hash, Comparisons: 1, Work: 1}), ImageCompleteHistoryObservedV1{})
			})
		}
	}
}

func testHistoryStoredLaw(t *testing.T, stores ...*historyStored) {
	const envelope, checkpoint = ImageCompleteSourceStoredEnvelopeV1, ImageCompleteSourceStoredCheckpointV1
	payload := func(change func([]byte) []byte) func(*mdbx.TreeAuthorityV1) {
		return func(tree *mdbx.TreeAuthorityV1) { tree.Progress.Payload = change(bytes.Clone(tree.Progress.Payload)) }
	}
	carrier := func(change func(*ImageSourceIntentV1)) func(*mdbx.TreeAuthorityV1) {
		return func(tree *mdbx.TreeAuthorityV1) {
			intent, err := DecodeImageSourceIntentV1(tree.SourceIntent.Payload)
			logicalMDBXAssert(t, err == nil, "decode carrier: %v", err)
			change(&intent)
			tree.SourceIntent.Payload = logicalMDBXMust(intent.Encode())
		}
	}
	pending := func(phase mdbx.StoragePhaseV1, profile mdbx.StorageProfileV1, carried bool) func(*mdbx.TreeAuthorityV1) {
		return func(tree *mdbx.TreeAuthorityV1) {
			intent := tree.SourceIntent
			*tree = imageEntryPruneRecoveryEnv(nil)
			*tree.Authority.PendingTargetProfile = profile
			if carried {
				tree.SourceIntent = intent
			}
			if phase == mdbx.StoragePhaseNoneV1 {
				tree.Authority.Phase, tree.Authority.Cleanup = phase, nil
			}
		}
	}
	expected := func(in *historyInput) { in.ExpectedOriginal.Intent.Version, in.TerminalSummary.LastKey = 0, nil }
	callers := []func(*historyInput){
		func(in *historyInput) { in.OuterIntent.Version = 0; expected(in) },
		nil,
		func(in *historyInput) { in.TerminalSummary.LogicalBytes = 393_575 }, // agrees with size_393575
		expected,
		func(in *historyInput) { in.OuterIntent.Version = 0 },
	}
	due, bad := [2]error{nil, errImageEntryDatabaseMismatch}, [2]error{errImageEnvelopeInvalid, errImageEnvelopeInvalid}
	carriers := map[string][2][2]error{ // the error of a carrier from a PRUNED and from an ARCHIVE store, each for this and for another database
		"prune_gc": {due, bad}, "prune_gc_archive": {bad, due}, "other_phase": {bad, due}, "other_phase_pruned": {due, bad}, "short_carrier_pending": {bad, bad},
	}
	for _, tc := range []struct {
		name, disposition string
		change            func(*mdbx.TreeAuthorityV1)
		source            ImageCompleteSourceV1
		field             ImageCompleteFieldV1
		cause             error
	}{
		{"prune_gc", "recovery artifact", pending(mdbx.StoragePhasePruneGCV1, mdbx.StorageProfilePrunedV1, true), envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"prune_gc_archive", "recovery artifact", pending(mdbx.StoragePhasePruneGCV1, mdbx.StorageProfileArchiveV1, true), envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"other_phase", "recovery artifact", pending(mdbx.StoragePhaseNoneV1, mdbx.StorageProfileArchiveV1, true), envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"other_phase_pruned", "recovery artifact", pending(mdbx.StoragePhaseNoneV1, mdbx.StorageProfilePrunedV1, true), envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"short_carrier_pending", "integrity", func(tree *mdbx.TreeAuthorityV1) { *tree = imageEntryPruneRecoveryEnv(tree.SourceIntent.Payload[:463]) }, envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"without_carrier_pending", "recovery artifact", pending(mdbx.StoragePhasePruneGCV1, mdbx.StorageProfilePrunedV1, false), envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"without_carrier_pending_archive", "recovery artifact", pending(mdbx.StoragePhasePruneGCV1, mdbx.StorageProfileArchiveV1, false), envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"without_carrier_other_phase", "recovery artifact", pending(mdbx.StoragePhaseNoneV1, mdbx.StorageProfilePrunedV1, false), envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"without_carrier_other_phase_archive", "recovery artifact", pending(mdbx.StoragePhaseNoneV1, mdbx.StorageProfileArchiveV1, false), envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"without_carrier_stable", "recovery artifact", func(tree *mdbx.TreeAuthorityV1) { *tree = rtStable() }, envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"prune_gc_stable", "recovery artifact", func(tree *mdbx.TreeAuthorityV1) { *tree = rtPrune() }, envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"genesis_replay", "recovery artifact", func(tree *mdbx.TreeAuthorityV1) { *tree = imageEntryGenReplayEnv(tree.Authority.Replay.Target) }, envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"ordinary_apply", "recovery artifact", func(tree *mdbx.TreeAuthorityV1) { *tree = imageEntryOrdinaryEnv() }, envelope, ImageCompleteFieldPhaseLifecycleV1, nil},
		{"no_count", "integrity", payload(func(raw []byte) []byte { return raw[:len(raw)-8] }), checkpoint, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"count_722", "integrity", payload(func(raw []byte) []byte { return binary.BigEndian.AppendUint64(raw[:len(raw)-8], 722) }), checkpoint, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid}, // 771 bytes of an ARCHIVE store with six entries cost 5324 hash bytes
		{"hundred_bytes", "integrity", payload(func(raw []byte) []byte { return raw[:100] }), checkpoint, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"other_destination", "integrity", payload(func(raw []byte) []byte { raw[467] ^= 0x9a; return raw }), checkpoint, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"target_work_above_height", "integrity", payload(func(raw []byte) []byte { raw[361] = 255; return raw }), checkpoint, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"target_hash_of_genesis", "integrity", payload(func(raw []byte) []byte { copy(raw[315:], raw[283:315]); return raw }), checkpoint, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"size_393575", "integrity", historySized(393_575), checkpoint, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"size_309", "integrity", historySized(309), checkpoint, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"size_310_complete", "integrity", func(tree *mdbx.TreeAuthorityV1) {
			historySized(310)(tree)
			raw := tree.Progress.Payload
			raw[1] = byte(mdbx.TreeProgressCompleteV1)
			tree.Progress = mdbx.TreeProgressV1{Kind: mdbx.TreeProgressCompleteV1, Payload: append(raw, raw[395:435]...)} // the cursor at the base
		}, checkpoint, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"root_of_empty_map", "integrity", historyEmptyRoot(t), checkpoint, ImageCompleteFieldCheckpointV1, errImageCheckpointInvalid},
		{"other_pair", "integrity", payload(func(raw []byte) []byte {
			cp, err := DecodeImageCheckpointV1(raw)
			logicalMDBXAssert(t, err == nil, "decode checkpoint: %v", err)
			cp.Destination.TargetCurrentID, cp.Destination.TargetLagID = 5, 6
			return logicalMDBXMust(cp.Encode())
		}), checkpoint, ImageCompleteFieldCheckpointV1, nil},
		{"no_carrier", "integrity", func(tree *mdbx.TreeAuthorityV1) { tree.SourceIntent = nil }, envelope, ImageCompleteFieldCarrierV1, errImageEnvelopeInvalid},
		{"short_carrier", "integrity", func(tree *mdbx.TreeAuthorityV1) { tree.SourceIntent.Payload = tree.SourceIntent.Payload[:463] }, envelope, ImageCompleteFieldCarrierV1, errImageEnvelopeInvalid},
		{"other_carrier", "integrity", carrier(func(intent *ImageSourceIntentV1) { intent.Context.ReleasePinDigest = testHashByte(0x99) }), envelope, ImageCompleteFieldCarrierV1, errImageEnvelopeInvalid},
		{"replacement_carrier", "integrity", carrier(func(in *ImageSourceIntentV1) { in.Replacement, in.ReplacementMode = true, ImageReplacementEconomyV1 }), envelope, ImageCompleteFieldCarrierV1, errImageEnvelopeInvalid},
	} {
		for i, stored := range stores {
			for at := range 2 * len(callers) {
				t.Run(fmt.Sprintf("%s/store_%d/other_database_%t/caller_%d", tc.name, i, at%2 > 0, at/2), func(t *testing.T) {
					w, disposition, carrier := stored.open(t), tc.disposition, carriers[tc.name][min(i, 1)][at%2]
					if at%2 > 0 {
						w.reseal(t, historyRenamed)
					}
					if carrier != nil {
						disposition = "integrity"
					}
					w.repack(t, tc.change)
					hash := max(38, 242*(uint64(len(rtEnvelope(t, &btWorld{s: w.store}).Progress.Payload))/34))
					r := newHistoryRead(w, historyHashBudget(hash-1))
					reads, failure, err := r.probed(t, nil)
					assertHistoryStopped(t, failure, err, imageHistoryRow{key: []byte{2}}, "insufficient capacity", nil)
					r.assertReads(t, reads, historyReads{gets: [8]uint64{4}}, historyPoints(4), ImageCompleteHistoryObservedV1{})
					r = newHistoryRead(w, historyHashBudget(hash))
					reads, failure, err = r.probed(t, callers[at/2])
					assertHistoryLaw(t, failure, err, historyLawError(ImageCompleteFailureInvalidStoredV1, tc.source, tc.field, tc.cause), disposition)
					logicalMDBXAssert(t, reads == historyReads{gets: [8]uint64{4}} && any(failure.status) == any(carrier), "reads = %+v status = %v, want %v", reads, failure.status, carrier)
					r.assertSpent(t, historyBudget{PointReads: 4, HashBytes: hash, Comparisons: 5, Work: 5}, ImageCompleteHistoryObservedV1{})
				})
			}
		}
	}
}

func testHistoryDamagePriority(t *testing.T, stored *historyStored) {
	missing := func(t *testing.T) *historyTestWorld {
		w := stored.open(t)
		dropHistoryRow(t, w, 2, w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0).key)
		return w
	}
	refused := func(t *testing.T, w *historyTestWorld, edit func(*historyInput), want historyLaw, disposition string, paid int) {
		spent := historySum(w.openingCosts()[:paid]...)
		r := newHistoryRead(w, historyGenerousBudget()).ending(t, spent, 0)
		reads, failure, err := r.probed(t, edit)
		assertHistoryLaw(t, failure, err, want, disposition)
		r.assertReads(t, reads, historyReads{gets: [8]uint64{4}}, spent, ImageCompleteHistoryObservedV1{})
	}
	t.Run("release", func(t *testing.T) {
		refused(t, missing(t), func(in *historyInput) { in.ExpectedOriginal.Intent.Context.ReleasePinDigest = testHashByte(0x99) },
			historyLawError(ImageCompleteFailureContradictionV1, ImageCompleteSourceExpectedFactsV1, ImageCompleteFieldReleasePinDigestV1, nil), "local invariant", 2)
	})
	frontier, key := stored.world.entries.frontier, *stored.world.entries.lastKey
	last, cut := frontier.Levels[1], ImageFrontierStateV1{LeafDigest: stored.world.entries.root} // without its levels it still folds to the root
	upper := ImageFrontierStateV1{LeafDigest: canonicalUTXOBranchHash(last.Depth, key, last.Zero.Digest, frontier.LeafDigest), Levels: frontier.Levels[:1]}
	logicalMDBXAssert(t, len(frontier.Levels) == 2 && last.Depth == 287, "frontier of the store: %+v", frontier)
	for _, tc := range []struct {
		name        string
		damage      func(*ImageCheckpointV1)
		field       ImageCompleteFieldV1
		disposition string
	}{
		{"stored_size", func(cp *ImageCheckpointV1) { cp.LogicalBytes = 533 }, ImageCompleteFieldLogicalBytesV1, "local invariant"},
		{"stored_node", func(cp *ImageCheckpointV1) {
			cp.Frontier = imageCompleteCloneFrontier(frontier)
			cp.Frontier.Levels[0].Zero.ID.Depth++
		}, ImageCompleteFieldFrontierV1, "local invariant"},
		{"stored_count", func(cp *ImageCheckpointV1) { cp.EntryCount, cp.LogicalBytes, cp.Frontier = 1, 89, cut }, ImageCompleteFieldEntryCountV1, "integrity"},
		{"stored_levels", func(cp *ImageCheckpointV1) { cp.Frontier = upper }, ImageCompleteFieldFrontierV1, "integrity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := missing(t)
			w.reseal(t, tc.damage)
			refused(t, w, nil, historySummaryConflict(tc.field), tc.disposition, 3)
		})
	}
	t.Run("stored_cut", func(t *testing.T) { // the fold of the summary decides, whatever else of it is wrong
		w, count := missing(t), historySummaryConflict(ImageCompleteFieldEntryCountV1)
		w.reseal(t, func(cp *ImageCheckpointV1) { cp.EntryCount, cp.LogicalBytes, cp.Frontier = 1, 89, cut })
		agrees := func(in *historyInput) { in.TerminalSummary.EntryCount, in.TerminalSummary.LogicalBytes = 1, 89 }
		testHistoryLawCases(t, w, []historyLawCase{
			{"root", func(in *historyInput) { in.TerminalSummary.UTXORoot[0]++ }, count, "integrity", 3},
			{"top", func(in *historyInput) { in.TerminalSummary.Top.Node.Depth++ }, count, "integrity", 3},
			{"supply", func(in *historyInput) { in.TerminalSummary.AfterBaseSupply.SetInt64(0) }, count, "integrity", 3},
			{"no_supply", func(in *historyInput) { in.TerminalSummary.AfterBaseSupply = nil }, count, "integrity", 3},
			{"impossible_count", func(in *historyInput) { in.TerminalSummary.EntryCount = 2 }, count, "integrity", 3},
			{"impossible_size", func(in *historyInput) { agrees(in); in.TerminalSummary.LogicalBytes = 0 }, historySummaryConflict(ImageCompleteFieldLogicalBytesV1), "integrity", 3},
			{"count_and_size_of_the_store", agrees, historySummaryConflict(ImageCompleteFieldFrontierV1), "integrity", 3},
			{"impossible_node", func(in *historyInput) { in.TerminalSummary.Frontier.Levels[0].Zero.ID = mdbx.TreeNodeIDV1{} }, count, "integrity", 3},
			{"key_bit_of_the_last_level", func(in *historyInput) { agrees(in); in.TerminalSummary.LastKey[35]-- }, historySummaryConflict(ImageCompleteFieldLastKeyV1), "integrity", 3},
			{"key_bit_above_the_last_level", func(in *historyInput) { in.TerminalSummary.LastKey[35] += 2 }, count, "local invariant", 3},
			{"no_last_key", func(in *historyInput) { in.TerminalSummary.LastKey = nil }, count, "local invariant", 3},
			{"leaf", func(in *historyInput) { in.TerminalSummary.Frontier.LeafDigest[0]++ }, count, "local invariant", 3},
			{"level", func(in *historyInput) { in.TerminalSummary.Frontier.Levels[1].Zero.Digest[0]++ }, count, "local invariant", 3},
			{"level_depth", func(in *historyInput) { in.TerminalSummary.Frontier.Levels[1].Depth-- }, count, "local invariant", 3},
			{"levels_289", func(in *historyInput) { historyLevels(in, 289) }, count, "local invariant", 3},
		})
	})
	for levels, disposition := range map[int]string{288: "integrity", 289: "local invariant"} { // both frontiers fold to the root of another base, but no key has 289 levels
		w, deep, root := missing(t), slices.Repeat(frontier.Levels[:1], levels), frontier.LeafDigest
		for _, level := range deep {
			root = canonicalUTXOBranchHash(level.Depth, key, level.Zero.Digest, root)
		}
		w.intent.Base.UTXORoot = root
		w.reseal(t, func(cp *ImageCheckpointV1) {
			cp.OriginalSourceIntent = w.intent
			cp.EntryCount, cp.LogicalBytes, cp.Frontier = 1, 89, ImageFrontierStateV1{LeafDigest: root}
		})
		edit := func(in *historyInput) { in.TerminalSummary.Frontier.Levels = deep }
		testHistoryLawCases(t, w, []historyLawCase{{fmt.Sprintf("fold_of_%d_levels", levels), edit, historySummaryConflict(ImageCompleteFieldEntryCountV1), disposition, 3}})
	}
	t.Run("config", func(t *testing.T) {
		w, other := missing(t), stored.world.cfg
		other.MaxReaders = 493
		seedHistoryRow(t, w, 0, []byte{1}, logicalMDBXMust(other.Encode()))
		reads, failure, err := newHistoryRead(w, historyGenerousBudget()).probed(t, nil)
		assertHistoryEvidence(t, failure, err, imageHistoryRow{key: []byte{1}}, historyControlVerdict("opening config"), nil)
		logicalMDBXAssert(t, reads == historyReads{gets: [8]uint64{2}}, "reads = %+v", reads)
	})
	for _, tc := range []struct {
		name    string
		apply   func(*historyRun)
		verdict imageHistoryVerdict
		cause   error
		spent   historyBudget
		calls   int
	}{
		{"source_error", func(r *historyRun) { r.lookup = func() error { return errHistoryEffect } }, imageHistoryVerdict{"source lookup", "", "incomplete read", ""}, errHistoryEffect, historyBudget{HeaderLookups: 1, Work: 1}, 1},
		{"protected_header", func(r *historyRun) { r.header = func(fact *ImageCompleteHeaderFactV1) { fact.Height++ } }, imageHistoryVerdict{"input contradiction", "protected header", "local invariant", ""}, nil, historyHeaderCost(), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := missing(t)
			r := newHistoryRead(w, historyGenerousBudget()).ending(t, historySum(w.openingCost(), tc.spent), tc.calls)
			tc.apply(r)
			reads, failure, err := r.probed(t, nil)
			assertHistoryEvidence(t, failure, err, imageHistoryRow{known: true}, tc.verdict, tc.cause)
			r.assertReads(t, reads, historyReads{gets: [8]uint64{4}}, historySum(w.openingCost(), tc.spent), ImageCompleteHistoryObservedV1{})
		})
	}
}

// testHistoryOtherArchives requires of the other stores with two committed heights the reads and the debits above the opening of a first installation.
func testHistoryOtherArchives(t *testing.T, first *historyStored) {
	short := func(t *testing.T, w *historyTestWorld) {
		r := newHistoryRead(w, historyGenerousBudget())
		reads, failure, err := r.probed(t, nil)
		assertHistoryLaw(t, failure, err, historyShortPrefix(), "recovery artifact")
		r.assertSpent(t, historySum(w.openingCost(), historyBudget{
			PointReads: 18, RangePages: 8, CursorPulls: 16, HeaderLookups: 2, BodyVisits: 2, PageBytes: 672, BodyBytes: 596, HashBytes: 3_468, Comparisons: 26, Work: 46,
		}), ImageCompleteHistoryObservedV1{CompletedRows: 8, ObservedPulls: 16})
		logicalMDBXAssert(t, reads == historyReads{[8]uint64{0: 4, 2: 8, 3: 2, 4: 4, 7: 4}, [8]uint64{2: 8, 7: 8}}, "reads = %+v", reads)
	}
	t.Run("first_installation", func(t *testing.T) { short(t, first.open(t)) })
	for name, spec := range map[string]historyWorldSpec{
		"empty": {}, "economy": {count: 6, mode: ImageReplacementEconomyV1}, "retained_old": {count: 6, mode: ImageReplacementRetainedOldV1},
		"empty_economy": {mode: ImageReplacementEconomyV1}, "empty_retained_old": {mode: ImageReplacementRetainedOldV1},
	} {
		t.Run(name, func(t *testing.T) {
			spec.profile = mdbx.StorageProfileArchiveV1
			stored := newHistorySpecWorld(t, 0x7d, spec).archives(t, 2, 721)
			assertHistoryCovered(t, stored[721].open(t), historyRowLimits(1, 1, 120, 48), nil)
			w := stored[2].open(t)
			short(t, w)
			seedHistoryRow(t, w, 4, w.facts[1].Hash[:], w.body(0))
			failure, err := newHistoryRead(w, historyGenerousBudget()).check(t, false, nil, nil)
			assertHistoryEvidence(t, failure, err, w.historyPoint(t, 4, 0, 1), imageHistoryVerdict{"shared damage", "body header binding", "integrity", "nonlocalizable"}, nil)
		})
	}
}

// testHistoryGenesisParent covers a genesis with a nonzero parent field. No rule requires zero there (RUBIN_L1_CANONICAL.md Section 25).
func testHistoryGenesisParent(t *testing.T) {
	w := newHistoryWorld(t, 0x7b, 1, mdbx.StorageProfileArchiveV1, true)
	fact := &w.facts[0]
	fact.Parent = testHashByte(9)
	copy(fact.RawHeader[4:36], fact.Parent[:])
	fact.Hash = sha3_256(fact.RawHeader[:])
	target := w.intent.Target
	target.GenesisHash, target.ChainID = fact.Hash, sha3_256(append([]byte("RUBIN-GENESIS-v1"), w.body(0)...))
	w.repack(t, func(tree *mdbx.TreeAuthorityV1) { tree.Authority.Replay.Target = target })
	w.reseal(t, func(cp *ImageCheckpointV1) {
		in := &cp.OriginalSourceIntent
		in.Target, in.Base.BlockHash, in.Context.GenesisHash, in.Context.ChainID = target, fact.Hash, fact.Hash, target.ChainID
		w.intent, cp.ArchiveBodyCount = *in, new(uint64(1))
	})
	for _, role := range historyRoles {
		for _, rank := range []uint8{2, 7} {
			row := w.indexRow(t, rank, role, 0)
			seedHistoryRow(t, w, rank, row.Key, row.Value)
		}
	}
	seedHistoryRow(t, w, 3, fact.Hash[:], fact.RawHeader[:])
	seedHistoryRow(t, w, 4, fact.Hash[:], w.body(0))
	assertHistoryCovered(t, w, historyRowLimits(1, 1, 120, 48), nil)
}

func testHistoryDamagedRows(t *testing.T, small map[uint64]*historyStored) {
	const current, lag = ImageSeedRoleCurrentV1, ImageSeedRoleLagV1
	type change func(*testing.T, *historyTestWorld)
	drop := func(rank uint8, role ImageSeedRoleV1, height uint64) change {
		return func(t *testing.T, w *historyTestWorld) {
			dropHistoryRow(t, w, rank, w.historyPoint(t, rank, role, height).key)
		}
	}
	mix := func(rank uint8, role ImageSeedRoleV1, height uint64, from, start, end int) change { // from the next row
		return func(t *testing.T, w *historyTestWorld) {
			row, next := w.indexRow(t, rank, role, height), w.indexRow(t, rank, role, height+1)
			copy(row.Value[start:end], next.Value[from:])
			seedHistoryRow(t, w, rank, row.Key, row.Value)
		}
	}
	const missing, hash, parent, work, owner = "missing row", "index hash", "index parent", "index work", "owner height"
	type damaged struct {
		name      string
		committed uint64
		changes   []change
		height    uint64
		at        uint64 // position of the first damaged read at the height, from one
		field     string
	}
	cases := []damaged{
		{"current_whole_row", 720, []change{mix(2, current, 0, 0, 0, 104)}, 0, 1, hash},
		{"current_parent_and_work", 720, []change{mix(2, current, 0, 32, 32, 104)}, 0, 1, parent},
		{"work_without_header", 720, []change{mix(2, current, 0, 64, 64, 104), drop(3, 0, 0)}, 0, 1, work},
		{"lag_index_and_current_owner", 720, []change{mix(2, lag, 0, 64, 64, 104), drop(7, current, 0)}, 0, 2, work},
		{"owner_without_header", 720, []change{drop(7, current, 0), drop(3, 0, 0)}, 0, 3, missing},
		{"last_quartet", 721, []change{drop(2, current, 720), drop(2, lag, 720), drop(7, current, 720), drop(7, lag, 720)}, 720, 1, missing},
	}
	for at, role := range historyRoles {
		for _, height := range []uint64{0, 500, 719} {
			add := func(at int, field, form string, damage change) {
				name, committed := fmt.Sprintf("%s/%s/role_%d/%d", field, form, role, height), uint64(720+at%2)
				cases = append(cases, damaged{name, committed, []change{damage}, height, uint64(at + 1), field})
			}
			add(at, missing, "rank_2", drop(2, role, height))
			add(at+2, missing, "rank_7", drop(7, role, height))
			for _, part := range []struct {
				field            string
				rank             uint8
				from, start, end int
			}{{hash, 2, 0, 0, 32}, {parent, 2, 0, 32, 64}, {work, 2, 64, 64, 104}, {owner, 7, 0, 0, 8}} { // the parent becomes the hash of the next height
				at := at + 2*int(part.rank/7)
				add(at, part.field, "next", mix(part.rank, role, height, part.from, part.start, part.end))
				for _, bit := range []int{part.start, part.end - 1} {
					add(at, part.field, fmt.Sprintf("byte_%d", bit), func(t *testing.T, w *historyTestWorld) {
						row := w.indexRow(t, part.rank, role, height)
						row.Value[bit] ^= 0x80
						seedHistoryRow(t, w, part.rank, row.Key, row.Value)
					})
				}
			}
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := small[tc.committed].open(t)
			for _, damage := range tc.changes {
				damage(t, w)
			}
			spent := historySum(w.openingCost(), w.heightsCost(tc.height), historyHeaderCost(), historyPoints(tc.at))
			r := newHistoryRead(w, historyGenerousBudget()).ending(t, spent, 0)
			reads, failure, err := r.probed(t, nil)
			role, rank := historyRoles[(tc.at-1)%2], uint8(2)
			if tc.at > 2 {
				rank = 7
			}
			assertHistoryEvidence(t, failure, err, w.historyPoint(t, rank, role, tc.height), imageHistoryVerdict{"stored row", tc.field, "integrity", "target index candidate"}, nil)
			r.assertReads(t, reads, w.heightReads(tc.height, tc.at), spent, ImageCompleteHistoryObservedV1{})
			if tc.field != missing {
				same, err := mdbx.FixtureRawRowEqual(w.store, rank, failure.key, failure.value)
				want, below := w.indexRow(t, rank, role, tc.height).Value, imageCompleteWork40FromUint64(tc.height)
				logicalMDBXAssert(t, err == nil && same && bytes.Equal(failure.want, want) && failure.below == below, "values of the row = %x %x %x, %v", failure.value, failure.want, failure.below, err)
			}
		})
	}
}

func testHistoryDamagedArtifacts(t *testing.T, small, large *historyStored) {
	read := func(length, windows, hash uint64) historyBudget {
		return historySum(historyBodyOpen, historyBudget{PointReads: windows, BodyBytes: length, HashBytes: hash, Comparisons: 1, Work: windows})
	}
	flip := func(raw []byte) []byte { raw[len(raw)-1] ^= 1; return raw }
	const missing, width, header, commitments = "missing row", "row width", "body header binding", "body commitments"
	for _, tc := range []struct {
		name   string
		stored *historyStored
		rank   uint8
		height uint64
		value  func(*historyTestWorld) []byte // nil removes the row
		field  string
		spent  historyBudget // of the body read
	}{
		{"no_header", small, 3, 0, nil, missing, historyBudget{}},
		{"other_header", small, 3, 0, func(w *historyTestWorld) []byte { return w.facts[1].RawHeader[:] }, "shared header", historyBudget{}},
		{"header_last_bit", small, 3, 0, func(w *historyTestWorld) []byte { return flip(w.body(0)[:148]) }, "shared header", historyBudget{}},
		{"middle_header", small, 3, 500, func(w *historyTestWorld) []byte { return w.facts[1].RawHeader[:] }, "shared header", historyBudget{}},
		{"no_middle_header", small, 3, 500, nil, missing, historyBudget{}},
		{"later_header", small, 3, 720, func(w *historyTestWorld) []byte { return w.facts[1].RawHeader[:] }, "shared header", historyBudget{}},
		{"no_body", small, 4, 0, nil, missing, historyBodyOpen},
		{"no_middle_body", small, 4, 500, nil, missing, historyBodyOpen},
		{"middle_body", small, 4, 500, func(w *historyTestWorld) []byte { return flip(w.body(500)) }, commitments, read(298, 1, 1_586)},
		{"short_body", small, 4, 0, func(w *historyTestWorld) []byte { return w.body(0)[:147] }, width, historyBodyOpen},
		{"wide_body", small, 4, 0, func(w *historyTestWorld) []byte { return append(w.body(0), make([]byte, 68_000_158-298)...) }, width, historyBodyOpen},
		{"header_only_body", small, 4, 0, func(w *historyTestWorld) []byte { return w.body(0)[:148] }, commitments, read(148, 1, 0)},
		{"trailing_byte", small, 4, 0, func(w *historyTestWorld) []byte { return append(w.body(0), 0) }, commitments, read(299, 1, 1_588)},
		{"last_bit", small, 4, 0, func(w *historyTestWorld) []byte { return flip(w.body(0)) }, commitments, read(298, 1, 1_586)},
		{"other_block", small, 4, 0, func(w *historyTestWorld) []byte { return w.body(1) }, header, read(298, 1, 0)},
		{"last_height", small, 4, 720, func(w *historyTestWorld) []byte { return flip(w.body(720)) }, commitments, read(298, 1, 1_586)},
		{"two_windows", large, 4, 1, func(w *historyTestWorld) []byte { return flip(w.body(1)) }, commitments, read(65_537, 2, 740_840)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.stored.open(t)
			key := w.facts[tc.height].Hash
			dropHistoryRow(t, w, tc.rank, key[:])
			var value []byte
			if tc.value != nil {
				value = tc.value(w)
				seedHistoryRow(t, w, tc.rank, key[:], value)
			}
			before := historySum(w.openingCost(), w.heightsCost(tc.height), historyHeaderCost(), historyPoints(5))
			calls := 0
			if tc.name == "header_only_body" { // its commitments cost nothing, so two live checks see the last balance
				calls = 2 * 8
			}
			r := newHistoryRead(w, historyGenerousBudget()).ending(t, historySum(before, tc.spent), calls)
			reads, failure, err := r.probed(t, nil)
			logicalMDBXAssert(t, failure != nil && failure.field == tc.field, "damaged row: %v %+v", err, failure)
			var cause error
			if tc.field == commitments {
				want, _ := any(ValidateInitial148BlockBodyCommitments(value)).(*TxError)
				got, _ := any(failure.cause).(*TxError)
				logicalMDBXAssert(t, want != nil && got != nil && *got == *want && (tc.height == 1) == (got.Code == BLOCK_ERR_WITNESS_COMMITMENT), "commitment cause = %v, want %v", failure.cause, want)
				cause = failure.cause
			}
			assertHistoryEvidence(t, failure, err, w.historyPoint(t, tc.rank, 0, tc.height), imageHistoryVerdict{"shared damage", tc.field, "integrity", "nonlocalizable"}, cause)
			kept := bytes.Equal(failure.value, value) && bytes.Equal(failure.want, w.facts[tc.height].RawHeader[:]) && failure.below == imageCompleteWork40FromUint64(tc.height)
			logicalMDBXAssert(t, kept || tc.field != "shared header", "values of the header = %x %x %x", failure.value, failure.want, failure.below)
			want := w.heightReads(tc.height, 5)
			want.gets[4] += tc.spent.PointReads
			r.assertReads(t, reads, want, historySum(before, tc.spent), ImageCompleteHistoryObservedV1{})
			if tc.field == width {
				allocated := w.refusedAllocation(t, tc.height, 1, historyGenerousBudget(), before)
				logicalMDBXAssert(t, allocated < 65_536, "the refused width allocated %d bytes", allocated)
			}
		})
	}
}

func testHistorySurplusRows(t *testing.T, small map[uint64]*historyStored) {
	const current, lag = ImageSeedRoleCurrentV1, ImageSeedRoleLagV1
	single, wide := historyRowLimits(1, 1, 120, 48), historyRowLimits(64, 64, 16_384, 16_384)
	for _, tc := range []struct {
		name      string
		committed uint64
		rank      uint8
		role      ImageSeedRoleV1
		height    uint64
		near      int // byte of the hash that differs for a second owner of a height
		limits    ImageCompleteHistoryLimitsV1
	}{
		{"index/0", 0, 2, current, 0, 0, single},
		{"owner/0", 0, 7, lag, 0, 0, single},
		{"index/720", 720, 2, current, 720, 0, single},
		{"lag_owner/720", 720, 7, lag, 720, 0, single},
		{"index/721", 721, 2, current, 721, 0, single},
		{"lag_index/721", 721, 2, lag, 721, 0, single},
		{"owner/721", 721, 7, current, 721, 0, single},
		{"lag_owner/721", 721, 7, lag, 721, 0, single},
		{"index/721/wide_pages", 721, 2, current, 721, 0, wide},
		{"lag_index/721/wide_pages", 721, 2, lag, 721, 0, wide},
		{"owner/721/wide_pages", 721, 7, current, 721, 0, wide},
		{"distant_index", 721, 2, current, 5_000, 0, wide},
		{"distant_owner", 721, 7, lag, 5_000, 0, wide},
		{"second_owner_of_height", 720, 7, current, 5, 0, single},
		{"second_lag_owner_of_height", 721, 7, lag, 5, 31, wide},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := small[tc.committed].open(t)
			extra, row := w.indexRow(t, tc.rank, tc.role, tc.height), w.historyPoint(t, tc.rank, tc.role, tc.height)
			if tc.height < tc.committed {
				extra.Key[len(extra.Key)-32+tc.near] ^= 1
				row.key, row.hash = extra.Key, [32]byte(extra.Key[len(extra.Key)-32:])
			}
			seedHistoryRow(t, w, tc.rank, extra.Key, extra.Value)
			index, _ := slices.BinarySearchFunc(w.indexRows(t, tc.rank, tc.role, tc.committed), extra, func(a, b mdbx.PrefixRow) int { return bytes.Compare(a.Key, b.Key) })
			owner, ordinal, before := tc.rank == 7, uint64(index), slices.Index(historyRoles, tc.role)
			if owner { // the prefixes of rank 2 come first
				before += 2
			}
			prior, rows := historyPagesCost(tc.committed, before, tc.limits)
			part, partial := historyPrefixCost(owner, tc.committed+1, ordinal/historyPageRows(owner, tc.limits)+1, ordinal+1, tc.limits)
			spent := historySum(w.openingCost(), w.heightsCost(tc.committed), prior, part)
			if owner && tc.height >= tc.committed { // the row itself costs no point read
				spent.PointReads, spent.Comparisons, spent.Work = spent.PointReads-1, spent.Comparisons-1, spent.Work-1
			}
			rows.CompletedRows += partial.CompletedRows
			rows.ObservedPulls += partial.ObservedPulls
			r := newHistoryRead(w, historyGenerousBudget()).ending(t, spent, 0)
			r.limits = tc.limits
			reads, failure, err := r.probed(t, nil)
			assertHistoryEvidence(t, failure, err, row, imageHistoryVerdict{"stored row", "surplus row", "integrity", "target index candidate"}, nil)
			logicalMDBXAssert(t, failure.ordinal == ordinal, "ordinal = %d, want %d", failure.ordinal, ordinal)
			r.assertSpent(t, spent, rows)
			total := reads.gets[0] + reads.gets[2] + reads.gets[3] + reads.gets[4] + reads.gets[7]
			logicalMDBXAssert(t, total == spent.PointReads && (reads.pulls[7] == 0) == !owner, "reads = %+v for %+v", reads, spent)
		})
	}
}

func testHistoryRowCount(t *testing.T, stored *historyStored) {
	w, holed := stored.open(t), stored.open(t)
	exhaust := func(w *historyTestWorld, rank uint8, role ImageSeedRoleV1, committed uint64, row imageHistoryRow, verdict imageHistoryVerdict) (*historyRun, *imageHistoryCheck) {
		r, c := newHistoryRead(w, historyGenerousBudget()), new(imageHistoryCheck)
		err := r.attempt(t, nil, historyHeld(func(s *imageHistoryScope) error {
			c.imageHistoryScope = s
			return c.exhaust(rank == 7, role, committed)
		}))
		assertHistoryEvidence(t, c.failure, err, row, verdict, nil)
		return r, c
	}
	for i, role := range historyRoles {
		for _, rank := range []uint8{2, 7} {
			r, _ := exhaust(w, rank, role, 721, w.historyPrefix(rank, role), imageHistoryVerdict{"stored row", "row count", "integrity", "target index candidate"})
			cost, observed := historyPrefixCost(rank == 7, 720, 720, 720, r.limits)
			logicalMDBXAssert(t, r.alias.Spent() == cost && r.alias.Observed() == observed, "prefix %d: spent %+v", i, r.alias.Spent())
		}
		dropHistoryRow(t, holed, 2, holed.indexRow(t, 2, role, 5).Key)
		_, c := exhaust(holed, 2, role, 720, w.historyPoint(t, 2, role, 6), imageHistoryVerdict{"stored row", "surplus row", "integrity", "target index candidate"})
		logicalMDBXAssert(t, c.failure.ordinal == 5, "ordinal = %d", c.failure.ordinal)
		exhaust(holed, 7, role, 720, w.historyPoint(t, 2, role, 5), imageHistoryVerdict{origin: "stored row", field: "missing row"})
	}
}

func testHistoryRefusedWidths(t *testing.T, stored *historyStored) {
	target, damage := historyNative("row width", "integrity", "target index candidate"), historyNative("", "integrity", "nonlocalizable")
	w := &stored.world
	stray, err := mdbx.HeightKey(w.generation(ImageSeedRoleCurrentV1), 720)
	logicalMDBXAssert(t, err == nil, "stray key: %v", err)
	header := historySum(w.openingCost(), historyHeaderCost())
	pages, _ := historyPrefixCost(false, 720, 720, 719, historyRowLimits(1, 1, 120, 48))
	page, _ := historyPrefixCost(false, 720, 1, 0, historyRowLimits(1, 1, 120, 48))
	for _, tc := range []struct {
		name  string
		row   imageHistoryRow
		key   []byte
		width int
		want  imageHistoryVerdict
		spent historyBudget
	}{
		{"schema", imageHistoryRow{key: []byte{0}}, []byte{0}, 3, damage, historyPoints(1)},
		{"index", w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0), nil, 103, target, historySum(header, historyPoints(1))},
		{"lag_owner", w.historyPoint(t, 7, ImageSeedRoleLagV1, 0), nil, 7, target, historySum(header, historyPoints(4))},
		{"header", w.historyPoint(t, 3, 0, 0), nil, 147, damage, historySum(header, historyPoints(5))},
		{"key_outside_heights", w.historyPrefix(2, ImageSeedRoleCurrentV1), append(bytes.Clone(w.historyPrefix(2, ImageSeedRoleCurrentV1).key), 0), 104, damage, historySum(w.openingCost(), w.heightsCost(720), page)},
		{"stray_index", w.historyPrefix(2, ImageSeedRoleCurrentV1), stray, 103, target, historySum(w.openingCost(), w.heightsCost(720), pages)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, key := stored.open(t), tc.key
			if key == nil {
				key = tc.row.key
			}
			seedHistoryRow(t, w, tc.row.rank, key, make([]byte, tc.width))
			r := newHistoryRead(w, historyGenerousBudget()).ending(t, tc.spent, 0)
			failure, err := r.check(t, true, nil, nil)
			engine, direct := any(err).(*mdbx.EngineError)
			logicalMDBXAssert(t, direct && engine.Class == mdbx.EngineIntegrity, "width refusal = %#v", err)
			assertHistoryEvidence(t, failure, err, tc.row, tc.want, err)
			logicalMDBXAssert(t, r.alias.Spent() == tc.spent, "spent %+v, want %+v", r.alias.Spent(), tc.spent)
		})
	}
}

func TestImageCompleteHistoryMDBXFixtureFaults(t *testing.T) {
	pruned := newHistoryWorld(t, 0x7d, 6, mdbx.StorageProfilePrunedV1, false).keep(t)
	small, large := newHistoryArchives(t, 0x7e, false, 0, 720, 721), newHistoryArchives(t, 0x7f, true, 2)
	t.Run("native_counts", func(t *testing.T) { testHistoryNativeCounts(t, pruned, small, large[2]) })
	t.Run("holds", func(t *testing.T) { testHistoryCheckedHolds(t, small[721]) })
	t.Run("frame_shortage", func(t *testing.T) { testHistoryCheckedFrame(t, small[721]) })
	t.Run("body_shortage", func(t *testing.T) { testHistoryCheckedBodyShortage(t, small[721], large[2]) })
	t.Run("unread", func(t *testing.T) { testHistoryUnread(t, small[0]) })
	t.Run("io", func(t *testing.T) { testHistoryCheckedIO(t, large[2]) })
	t.Run("recheck_error", func(t *testing.T) { testHistoryRecheckError(t, large[2]) })
	t.Run("stops", func(t *testing.T) { testHistoryCheckedStops(t, large[2]) })
	t.Run("account_in_lookup", func(t *testing.T) { testHistoryAccountInLookup(t, small[721]) })
}

func testHistoryNativeCounts(t *testing.T, pruned *historyStored, small map[uint64]*historyStored, large *historyStored) {
	for _, tc := range []struct {
		name   string
		stored *historyStored
		want   historyReads
		short  bool
	}{
		{"pruned", pruned, historyReads{gets: [8]uint64{4}}, false},
		{"complete", small[721], historyReads{[8]uint64{0: 4, 2: 2_884, 3: 721, 4: 1_442, 7: 1_442}, [8]uint64{2: 2_884, 7: 2_884}}, false},
		{"empty_prefix", small[0], historyReads{[8]uint64{4}, [8]uint64{2: 2, 7: 2}}, true},
		{"short_prefix", small[720], historyReads{[8]uint64{0: 4, 2: 2_880, 3: 720, 4: 1_440, 7: 1_440}, [8]uint64{2: 2_880, 7: 2_880}}, true},
		{"two_windows", large, historyReads{[8]uint64{0: 4, 2: 8, 3: 2, 4: 5, 7: 4}, [8]uint64{2: 8, 7: 8}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.stored.open(t)
			if tc.stored == small[720] { // the next block is stored without its rows in the target generations
				seedHistoryRow(t, w, 3, w.facts[720].Hash[:], w.facts[720].RawHeader[:])
				seedHistoryRow(t, w, 4, w.facts[720].Hash[:], w.body(720))
			}
			spent, observed := newHistoryRead(w, historyGenerousBudget()).coverageCost()
			r := newHistoryRead(w, historyHashBudget(spent.HashBytes)) // exactly enough
			reads, failure, err := r.probed(t, nil)
			if tc.short {
				assertHistoryLaw(t, failure, err, historyShortPrefix(), "recovery artifact")
			} else {
				logicalMDBXAssert(t, err == nil && failure == nil, "complete call: %v", err)
			}
			r.assertReads(t, reads, tc.want, spent, observed)
		})
	}
}

func testHistoryCheckedHolds(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	r, seen, last := newHistoryRead(w, historyGenerousBudget()), map[uint64]bool{}, uint64(0)
	r.lane = 4_096
	r.hook = func(string) {
		last = mdbx.FixtureReservationLive(w.owner)
		seen[last] = true
	}
	r.accept(t, nil, func(in *historyInput, receipt historyReceipt) {
		want := map[uint64]bool{r.lane: true, r.lane + historyHoldBytes: true, r.lane + historyHoldBytes + historyFrameBytes: true}
		logicalMDBXAssert(t, maps.Equal(seen, want) && last == r.lane, "live holds = %v, last %d", seen, last)
		used := 0
		r.hook = func(string) { used++; assertHistoryLive(t, w.owner, r.lane) }
		logicalMDBXAssert(t, receipt.MatchesScope(in) && used > 0, "receipt use with %d callbacks", used)
	})
}

func testHistoryCheckedFrame(t *testing.T, stored *historyStored) {
	for _, tc := range []struct {
		name             string
		lane, competitor uint64
	}{{"lane", historyLaneFreeForBody, 0}, {"aggregate", 0, historyAggregateFreeForBody}, {"aggregate_beside_lane", 1_000, historyAggregateFreeForBody - 1_000}} {
		t.Run(tc.name, func(t *testing.T) {
			w := stored.open(t)
			refused := historySum(w.openingCost(), historyHeaderCost(), historyPoints(5))
			r := newHistoryRead(w, historyTwoPassBudget()).ending(t, refused, 2*8)
			r.lane, r.competitor = tc.lane, tc.competitor
			if tc.competitor > 0 { // one byte short
				r.competitor++
			} else {
				r.lane++
			}
			released := func(*historyInput, historyReceipt) { assertHistoryLive(t, w.owner, r.lane+r.competitor) }
			old, gets := w.captureOld(t), r.bodyFault(t, false, w.facts[0].Hash)
			failure, err := r.verify(t, nil, released)
			logicalMDBXAssert(t, *gets == 0, "body gets = %d", *gets)
			r.next(t, old, nil)
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(errors.Unwrap(err)), "reservation cause: %v", err)
			assertHistoryStopped(t, failure, err, w.historyPoint(t, 4, 0, 0), "insufficient capacity", errors.Unwrap(err))
			r.assertSpent(t, refused, ImageCompleteHistoryObservedV1{})

			r.arm, r.lane, r.competitor = nil, tc.lane, tc.competitor
			r.accept(t, nil, released)
			spent, observed := r.coverageCost()
			r.assertSpent(t, historySum(refused, spent), observed)
		})
	}
}

// refusedAllocation returns what a refused call allocates after the last callback at spent. The counter is process-wide, so the least of three calls counts.
func (w *historyTestWorld) refusedAllocation(t *testing.T, height, opened uint64, ceilings, spent historyBudget) uint64 {
	t.Helper()
	least := uint64(math.MaxUint64)
	for range 3 {
		var start, end runtime.MemStats
		r := newHistoryRead(w, ceilings)
		gets := r.bodyFault(t, false, w.facts[height].Hash)
		r.hook = func(string) {
			if r.alias.Spent() == spent {
				runtime.ReadMemStats(&start)
			}
		}
		_, err := r.check(t, false, nil, func(*historyInput, historyReceipt) { runtime.ReadMemStats(&end) })
		logicalMDBXAssert(t, err != nil && start.TotalAlloc != 0 && uint64(*gets) == opened, "refused call: %v, body gets = %d", err, *gets)
		least = min(least, end.TotalAlloc-start.TotalAlloc)
	}
	return least
}

func testHistoryCheckedBodyShortage(t *testing.T, small, large *historyStored) {
	for _, tc := range []struct {
		name    string
		stored  *historyStored
		pad     int // stored width of a zero-padded genesis body
		height  uint64
		limit   func(*historyBudget)
		visited uint64 // body visits at height
	}{
		{"one_window_bytes", small, 0, 0, func(b *historyBudget) { b.BodyBytes = 297 }, 1},
		{"padded_bytes", small, 65_537, 0, func(b *historyBudget) { b.BodyBytes = 65_536 }, 1},
		{"two_windows_bytes", large, 0, 1, func(b *historyBudget) { b.BodyBytes = 65_834 }, 1},
		{"two_windows_hash", large, 0, 1, func(b *historyBudget) { b.HashBytes = 749_058 }, 1},
		{"second_visit", small, 0, 1, func(b *historyBudget) { b.BodyVisits = 1 }, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := tc.stored.open(t)
			if tc.pad > 0 {
				seedHistoryRow(t, w, 4, w.facts[0].Hash[:], append(w.body(0), make([]byte, tc.pad-298)...))
			}
			ceilings := historyGenerousBudget()
			tc.limit(&ceilings)
			before := historySum(w.openingCost(), w.heightsCost(tc.height), historyHeaderCost(), historyPoints(5))
			spent := historySum(before, historyBudget{PointReads: tc.visited, BodyVisits: tc.visited, Work: tc.visited})
			r := newHistoryRead(w, ceilings)
			reads, failure, err := r.probed(t, nil)
			assertHistoryStopped(t, failure, err, w.historyPoint(t, 4, 0, tc.height), "insufficient capacity", nil)
			want := w.heightReads(tc.height, 5)
			want.gets[4] += tc.visited
			r.assertReads(t, reads, want, spent, ImageCompleteHistoryObservedV1{})
			if tc.stored == large {
				logicalMDBXAssert(t, spent.BodyBytes == 298 && spent.HashBytes == 8_219 && reads.gets[4] == 3, "second height: spent %+v reads %+v", spent, reads)
			}
			allocated := w.refusedAllocation(t, tc.height, tc.visited, ceilings, before)
			logicalMDBXAssert(t, allocated < 65_536, "the refused body allocated %d bytes", allocated)
		})
	}
}

func testHistoryUnread(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	for _, tc := range []struct {
		name          string
		ceiling, paid uint64
		row           imageHistoryRow
		kind          imageHistoryRefusalKind
	}{
		{"zero_ceiling", 0, 0, imageHistoryRow{}, "invalid bound"},
		{"overflow", math.MaxUint64, math.MaxUint64, imageHistoryRow{key: []byte{0}}, "charge overflow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newHistoryRead(w, historyGenerousBudget())
			r.alias.state.balance.initial.PointReads = tc.ceiling
			r.alias.state.balance.spent.PointReads = tc.paid
			reads, failure, err := r.probed(t, nil)
			assertHistoryStopped(t, failure, err, tc.row, tc.kind, nil)
			r.assertReads(t, reads, historyReads{}, historyBudget{PointReads: tc.paid}, ImageCompleteHistoryObservedV1{})
		})
	}
	r := newHistoryRead(w, historyGenerousBudget())
	r.alias.state.balance.initial.CursorPulls = 1 // half of the first page. The committed_0 case requires the location and the kind of its refusal
	reads, _, _ := r.probed(t, nil)
	r.assertReads(t, reads, historyReads{gets: [8]uint64{4}}, w.openingCost(), ImageCompleteHistoryObservedV1{})
	for _, tc := range historyOpeningFaults(w.planner) { // with the reader of the ended call
		t.Run(tc.name, func(t *testing.T) {
			r := newHistoryRead(w, historyGenerousBudget())
			reads, failure, err := r.probed(t, func(in *historyInput) { tc.apply(r, in) })
			tc.check(t, failure, err)
			logicalMDBXAssert(t, reads == historyReads{}, "reads = %+v", reads)
		})
	}
}

func testHistoryCheckedIO(t *testing.T, stored *historyStored) {
	w := &stored.world
	first := historySum(w.openingCost(), historyHeaderCost())
	opened := w.heightReads(0, 5)
	opened.gets[4]++
	pulled := w.heightReads(2, 0)
	pulled.pulls[2]++
	for _, tc := range []struct {
		name  string
		row   imageHistoryRow
		reads historyReads
		spent historyBudget
	}{
		{"control", imageHistoryRow{key: []byte{0}}, historyReads{gets: [8]uint64{1}}, historyPoints(1)},
		{"index", w.historyPoint(t, 2, ImageSeedRoleCurrentV1, 0), w.heightReads(0, 1), historySum(first, historyPoints(1))},
		{"lag_owner", w.historyPoint(t, 7, ImageSeedRoleLagV1, 0), w.heightReads(0, 4), historySum(first, historyPoints(4))},
		{"header", w.historyPoint(t, 3, 0, 0), w.heightReads(0, 5), historySum(first, historyPoints(5))},
		{"body", w.historyPoint(t, 4, 0, 0), opened, historySum(first, historyPoints(5), historyBodyOpen)},
		{"page", w.historyPrefix(2, ImageSeedRoleCurrentV1), pulled, historySum(w.openingCost(), w.heightsCost(2), historyBudget{RangePages: 1, CursorPulls: 2, PageBytes: 120, Work: 2})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scenario, operation := mdbx.SelectedDamageGetEIO, "get"
			if tc.name == "page" {
				scenario, operation = mdbx.SelectedDamageStartupPullEIO, "prefix-page"
			}
			r := newHistoryRead(stored.open(t), historyGenerousBudget()).ending(t, tc.spent, 0)
			reads, failure, err := r.counted(t, scenario, tc.row.rank, tc.row.key, nil)
			assertHistoryIO(t, failure, err, tc.row, operation)
			r.assertReads(t, reads, tc.reads, tc.spent, ImageCompleteHistoryObservedV1{})
		})
	}
	for _, height := range []uint64{0, 1} {
		t.Run(fmt.Sprintf("body_window/%d", height), func(t *testing.T) {
			window := historyBudget{PointReads: 1, BodyBytes: min(uint64(len(w.body(height))), 65_536), Work: 1}
			spent := historySum(first, w.heightsCost(height), historyPoints(5), historyBodyOpen, window)
			r := newHistoryRead(stored.open(t), historyGenerousBudget()).ending(t, spent, 0)
			gets := r.bodyFault(t, false, w.facts[height].Hash)
			failure, err := r.check(t, true, nil, nil)
			assertHistoryIO(t, failure, err, w.historyPoint(t, 4, 0, height), "get")
			logicalMDBXAssert(t, *gets == 2, "body gets = %d", *gets)
			r.assertSpent(t, spent, ImageCompleteHistoryObservedV1{})
		})
	}
}

func testHistoryRecheckError(t *testing.T, stored *historyStored) {
	for i := range 4 {
		w, role := stored.open(t), historyRoles[i/2]
		height := binary.BigEndian.Uint64(w.indexRows(t, 7, role, 2)[i%2].Value)
		r, row, data, gets := newHistoryRead(w, historyGenerousBudget()), w.historyPoint(t, 2, role, height), w.data(t), 0
		r.arm = func(run func()) {
			_, err := mdbx.FixturePairReadObservation(w.store, func(site uint32) {
				if site != 1 {
					return
				}
				if gets++; gets == 20+i { // 19 Gets come before the first owner row is compared with its index row
					w.overwrite(t, changedCopies(t, data, row.key, func(changed []byte, at int) {
						copy(changed[at-at%4_096+16:], []byte{0xff, 0xff, 0xff, 0xff})
					}))
				}
			}, run)
			w.overwrite(t, data)
			logicalMDBXAssert(t, err == nil && gets == 20+i, "observed %d gets: %v", gets, err)
		}
		failure, err := r.check(t, true, nil, nil)
		_ = assertHistoryEngine(t, err, replayTreeRefusal{mdbx.EngineIntegrity, "get", -30796, "MDBX_CORRUPTED: Database is corrupted", true})
		assertHistoryEvidence(t, failure, err, row, historyNative("", "integrity", "nonlocalizable"), err)
	}
}

func assertHistoryIO(t *testing.T, failure *imageHistoryFailure, err error, row imageHistoryRow, operation string) {
	t.Helper()
	engine, direct := any(err).(*mdbx.EngineError)
	logicalMDBXAssert(t, direct && engine.Class == mdbx.EngineIO && engine.Operation == operation && engine.Code == 5, "input/output error = %#v", err)
	assertHistoryEvidence(t, failure, err, row, historyNative("", "incomplete read", ""), err)
}

func testHistoryCheckedStops(t *testing.T, stored *historyStored) {
	w := &stored.world
	before := historySum(w.openingCost(), historyHeaderCost(), historyPoints(5))
	second := historySum(before, historyBodyCost(298), historyHeaderCost(), historyPoints(5))
	paged, rows := historySum(w.openingCost(), w.heightsCost(2), historyBudget{RangePages: 1, CursorPulls: 2, PageBytes: 120, Work: 2}), ImageCompleteHistoryObservedV1{CompletedRows: 1, ObservedPulls: 2}
	reads := func(height, bodies, pulls uint64) historyReads {
		want := w.heightReads(height, 5)
		want.gets[4] += bodies
		want.pulls[2] = pulls
		return want
	}
	complete := w.heightReads(2, 0)
	complete.pulls[2] = 2
	late, seen := historyPagesCost(2, 3, historyRowLimits(1, 1, 120, 48)) // up to the last row of the third prefix, without its point read
	late = historySum(w.openingCost(), w.heightsCost(2), late)
	late.PointReads, late.Comparisons, late.Work = late.PointReads-1, late.Comparisons-1, late.Work-1
	owners, recheck := w.indexRows(t, 7, ImageSeedRoleCurrentV1, 2), w.heightReads(2, 0)
	recheck.gets[2], recheck.pulls[2], recheck.pulls[7] = recheck.gets[2]+1, 8, 4
	for _, tc := range []struct {
		name     string
		spent    historyBudget
		observed ImageCompleteHistoryObservedV1
		framed   bool
		row      imageHistoryRow
		reads    historyReads
	}{
		{"after_shared_header", before, ImageCompleteHistoryObservedV1{}, false, w.historyPoint(t, 3, 0, 0), reads(0, 0, 0)},
		{"before_body_visit", before, ImageCompleteHistoryObservedV1{}, true, w.historyPoint(t, 4, 0, 0), reads(0, 0, 0)},
		{"before_body_admission", historySum(before, historyBodyOpen), ImageCompleteHistoryObservedV1{}, true, w.historyPoint(t, 4, 0, 0), reads(0, 1, 0)},
		{"between_windows", historySum(second, historyBodyOpen, historyBudget{PointReads: 1, BodyBytes: 65_536, Work: 1}), ImageCompleteHistoryObservedV1{}, true, w.historyPoint(t, 4, 0, 1), reads(1, 2, 0)},
		{"after_page", paged, rows, false, w.historyPrefix(2, ImageSeedRoleCurrentV1), complete},
		{"before_recheck", late, seen, false, w.historyPoint(t, 2, ImageSeedRoleCurrentV1, binary.BigEndian.Uint64(owners[1].Value)), recheck},
	} {
		for _, fault := range historySingleStops() {
			t.Run(tc.name+"/"+fault.name, func(t *testing.T) {
				w := stored.open(t)
				r, stopped := newHistoryRead(w, historyGenerousBudget()), false
				r.hook = func(string) {
					framed := mdbx.FixtureReservationLive(w.owner) == historyHoldBytes+historyFrameBytes
					if !stopped && r.alias.Spent() == tc.spent && framed == tc.framed {
						stopped = true
						fault.apply(r)
					}
				}
				got, failure, err := r.probed(t, nil)
				logicalMDBXAssert(t, stopped, "the call did not reach the stop")
				assertHistoryStopped(t, failure, err, tc.row, fault.kind, fault.cause)
				r.assertReads(t, got, tc.reads, tc.spent, tc.observed)
			})
		}
	}
	for _, fault := range historySingleStops() {
		t.Run("before_body_frame/"+fault.name, func(t *testing.T) { // the frame is refused too, and the stop wins
			w := stored.open(t)
			r, refused, last := newHistoryRead(w, historyGenerousBudget()), newHistoryRead(w, historyGenerousBudget()), 0
			r.lane, refused.lane = historyLaneFreeForBody+1, historyLaneFreeForBody+1
			refused.hook = func(site string) {
				if site == "clock" && refused.alias.Spent() == before {
					last = len(refused.calls)
				}
			}
			_, err := refused.verify(t, nil, nil)
			logicalMDBXAssert(t, last > 0 && mdbx.IsOperationReservationCapacity(errors.Unwrap(err)), "refused frame: %v", err)
			r.hook = func(string) {
				if len(r.calls) == last {
					fault.apply(r)
				}
			}
			got, failure, err := r.probed(t, nil)
			assertHistoryStopped(t, failure, err, w.historyPoint(t, 4, 0, 0), fault.kind, fault.cause)
			r.assertReads(t, got, reads(0, 0, 0), before, ImageCompleteHistoryObservedV1{})
		})
	}
}

func testHistoryAccountInLookup(t *testing.T, stored *historyStored) {
	w := stored.open(t)
	withOtherHistoryAccount(t, mdbx.LaneOperation, func(owner *mdbx.OperationReservationOwner, replacement *mdbx.OperationAccount) {
		r := newHistoryRead(w, historyGenerousBudget())
		r.lane, r.edited = historyLaneFreeForBody+1, true
		var in *historyInput
		r.hook = func(site string) {
			if site == "lookup" {
				*in.Account = *replacement
			}
			assertHistoryLive(t, owner, mdbx.LaneMaxBytes)
		}
		reads, failure, err := r.probed(t, func(edited *historyInput) { in = edited })
		assertHistoryStopped(t, failure, err, imageHistoryRow{known: true}, "invalid input", nil)
		r.assertReads(t, reads, historyReads{gets: [8]uint64{4}}, historySum(w.openingCost(), historyBudget{HeaderLookups: 1, Work: 1}), ImageCompleteHistoryObservedV1{})
	})
}
