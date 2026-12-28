//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"testing"
)

const (
	initNextView   = "View"
	initNextUpdate = "UpdateTreeV1"
)

func TestTreeInitialPairV1Fixture(t *testing.T) {
	t.Run("native-path", initNativePath)
	t.Run("funding", initFunding)
	t.Run("funding-refusal", initFundingRefusal)
	t.Run("closed-before-charge", initClosedBeforeCharge)
	t.Run("inner-capacity", initInnerCapacity)
	t.Run("present", initPresent)
	t.Run("damaged", initDamaged)
	t.Run("native-fault", initNativeFault)
	t.Run("reader-fault", initReaderFault)
	t.Run("write-drift", initWriteDrift)
	t.Run("crossing", initCrossing)
	t.Run("cached-terminal", initCachedTerminal)
	t.Run("cleanup", initCleanup)
}

// initDamage arms one native scenario on a meta key around run. Callers compare their result before fixtureErr.
func initDamage(s *Store, o *OperationReservationOwner, scenario SelectedDamageScenario, key []byte, run func()) (SelectedDamageEvidence, error) {
	return FixtureSelectedDamage(s, o, scenario, 0, key, run)
}

// initNative compares transaction counts: one OLD begin, then the writer, commit and strict-readback counts.
func initNative(t *testing.T, got SelectedDamageEvidence, fixtureErr error, writers, commits, reads uint64) {
	t.Helper()
	if fixtureErr != nil || got.BeginOld != 1 || got.BeginWrite != writers || got.Commits != commits || got.BeginRead != reads {
		t.Fatalf("native begins/commits = %+v/%v, want OLD 1, writer %d, commit %d, strict %d", got, fixtureErr, writers, commits, reads)
	}
}

// initOneCensus checks the four meta point reads of one absence census: 02, then 00, 01 and 03.
func initOneCensus(t *testing.T, got SelectedDamageEvidence) {
	t.Helper()
	if got.OldGets[0] != 4 {
		t.Fatalf("OLD meta reads = %d, want 4", got.OldGets[0])
	}
}

// initTerminalNext makes next the first public call on a terminal Store: no callback, the retained truth and error.
func initTerminalNext(t *testing.T, s *Store, o *OperationReservationOwner, next string, truth CommitTruth, want error) {
	t.Helper()
	calls := 0
	if next == initNextView {
		err := s.View(func(*Reader) error { calls++; return nil })
		if calls != 0 || !sameError(err, want) {
			t.Fatalf("terminal View callbacks=%d err=%v, want 0/%v", calls, err, want)
		}
		return
	}
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		r := tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { calls++; return TreeOperationV1{}, nil })
		r.tuple(t, truth, 1, -1)
		if calls != 0 || !sameError(r.err, want) {
			t.Fatalf("terminal UpdateTreeV1 callbacks=%d err=%v, want 0/%v", calls, r.err, want)
		}
		return nil
	}))
}

func initGenericNew(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow) {
	t.Helper()
	r := tsRun(t, s, o, LaneOperation, TreeOperationV1{Pair: initPair(rows, 0)})
	r.tuple(t, CommitTruthNew, 3, -1)
	mustEnvironment(t, r.err)
}

func initNativePath(t *testing.T) {
	for _, profile := range []StorageProfileV1{1, 2} {
		t.Run(fmt.Sprintf("profile-%d", profile), func(t *testing.T) {
			s, path, id := initStore(t, 6+byte(profile))
			o := reservationOwner(t, specRMin)
			var page PrefixPage
			var pageErr error
			q := &initQualifier{owner: o, act: func(r *Reader) error {
				page, pageErr = r.PrefixPage(SchemaV2DBIs()[2], []byte{0, 0, 0, 0, 0, 0, 0, 1}, nil, 1440, 172800)
				return pageErr
			}}
			var r initResult
			evidence, fixtureErr := initDamage(s, o, SelectedDamageProbeOnly, []byte{2}, func() { r = initRun(t, s, o, 0, profile, q.run) })
			r.require(t, CommitTruthNew, 3, true)
			mustEnvironment(t, r.err)
			stop := errors.New("verified stop")
			calls := 0
			var next tsResult
			again, againErr := initDamage(s, o, SelectedDamageProbeOnly, []byte{2}, func() {
				mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
					next = tsInvoke(s, a, func(reader *Reader) (TreeOperationV1, error) {
						calls++
						initGuard(t, reader, true)
						return TreeOperationV1{}, stop
					})
					return nil
				}))
			})
			next.tuple(t, CommitTruthOld, 1, -1)
			if calls != 1 || !sameError(next.err, stop) {
				t.Fatalf("update after initialization callbacks=%d err=%v", calls, next.err)
			}
			initNative(t, again, againErr, 0, 0, 0)
			initNative(t, evidence, fixtureErr, 1, 1, 0)
			q.requireOnce(t, 0)
			if pageErr != nil || len(page.Rows) != 0 || page.Stop != PrefixPageExhausted {
				t.Fatalf("empty generation page %+v/%v", page, pageErr)
			}
			rows := initRows(t, id, profile)
			initVerifiedImage(t, s, id, profile, rows)
			initReopened(t, s, path, id, rows)
		})
	}
}

// initHeld opens one lane account, holds lane bytes on it and, with remaining nonzero, two competing tree accounts
// that leave exactly remaining aggregate bytes; run sees the held base. after runs on the same account once they are released.
func initHeld(t *testing.T, o *OperationReservationOwner, lane, remaining uint64, run func(a *OperationAccount, base uint64), after func(*OperationAccount)) {
	t.Helper()
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		base := lane
		held := func() error { run(a, base); return nil }
		var err error
		if remaining == 0 {
			err = a.WithReservation(lane, held)
		} else {
			base = specRMin - remaining
			err = initPeers(o, base, held)
		}
		mustEnvironment(t, err)
		if live := reservationLive(o); live != 0 {
			t.Fatalf("released holds leave %d live bytes", live)
		}
		after(a)
		return nil
	}))
}

// initPeers holds one full tree ceiling and a second tree account for the rest of base around held.
func initPeers(o *OperationReservationOwner, base uint64, held func() error) error {
	return o.WithOperation(TreeOperation, func(first *OperationAccount) error {
		return first.WithReservation(specTreeLaneMax, func() error {
			return o.WithOperation(TreeOperation, func(second *OperationAccount) error {
				return second.WithReservation(base-specTreeLaneMax, held)
			})
		})
	})
}

type initSite struct {
	site uint32
	live uint64
}

// initLiveSites requires the complete debit at the native sites reached after qualification, a comparison and an OLD abort included.
func initLiveSites(t *testing.T, sites []initSite, want uint64) {
	t.Helper()
	seen := map[uint32]bool{}
	for i, got := range sites {
		if got.live != want {
			t.Fatalf("native site %d (kind %d) live = %d, want %d", i, got.site, got.live, want)
		}
		seen[got.site] = true
	}
	for _, kind := range []uint32{1, 2, 3, 4, 5} {
		if !seen[kind] {
			t.Fatalf("native site kind %d was not reached", kind)
		}
	}
}

func initFunding(t *testing.T) {
	for _, row := range []struct {
		name            string
		lane, remaining uint64
	}{{"lane", 1051483, 0}, {"competing-trees", 0, initTotal}} {
		for _, scenario := range []SelectedDamageScenario{SelectedDamageProbeOnly, SelectedDamageCommitNew} {
			t.Run(fmt.Sprintf("%s/scenario-%d", row.name, scenario), func(t *testing.T) {
				s, path, id := initStore(t, 7)
				rows := initRows(t, id, 1)
				o := reservationOwner(t, specRMin)
				crossed := scenario == SelectedDamageCommitNew
				initHeld(t, o, row.lane, row.remaining, func(a *OperationAccount, base uint64) {
					var sites []initSite
					qualified := 0
					q := &initQualifier{owner: o, act: func(*Reader) error { qualified = len(sites); return nil }}
					var r initResult
					var pairs PairReadObservation
					var pairErr error
					evidence, fixtureErr := initDamage(s, o, scenario, []byte{2}, func() {
						pairs, pairErr = FixturePairReadObservation(s, func(site uint32) {
							sites = append(sites, initSite{site, FixtureReservationLive(o)})
						}, func() { r = initInvoke(s, a, 1, q.run) })
					})
					r.require(t, CommitTruthNew, 3, true)
					if crossed {
						initCommitError(t, r.err, CommitTruthNew, false)
						initTerminalNext(t, s, o, initNextView, CommitTruthNew, r.err)
						initNative(t, evidence, fixtureErr, 1, 1, 1)
						if evidence.ReadGets != 13 {
							t.Fatalf("strict reads = %d, want 13", evidence.ReadGets)
						}
					} else {
						mustEnvironment(t, r.err)
						initVerifiedImage(t, s, id, 1, rows)
						initNative(t, evidence, fixtureErr, 1, 1, 0)
					}
					mustEnvironment(t, pairErr)
					if pairs.Writes != 5 {
						t.Fatalf("native writes = %d, want 5", pairs.Writes)
					}
					q.requireOnce(t, base)
					initLiveSites(t, sites[qualified:], base+initTotal)
					if live := reservationLive(o); live != base {
						t.Fatalf("live after exit = %d, want prior holds %d", live, base)
					}
					mustEnvironment(t, a.WithReservation(initTotal, func() error { return nil }))
				}, func(a *OperationAccount) {
					mustEnvironment(t, a.WithReservation(specLaneMax, func() error { return nil }))
				})
				if !s.canonicalOwnerVerified {
					t.Fatal("NEW left the handle unverified")
				}
				initReopened(t, s, path, id, rows)
			})
		}
	}
}

func initFundingRefusal(t *testing.T) {
	for _, row := range []struct {
		name            string
		lane, remaining uint64
		calls           int
	}{
		{"lane-grant", 1052673, 0, 0},
		{"lane-plan-copy-first-byte", 1052672, 0, 1},
		{"lane-plan-copy-last-byte", 1051484, 0, 1},
		{"competing-trees-grant", 0, 153558510, 0},
		{"competing-trees-plan-copy", 0, 153559699, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _, id := initStore(t, 7)
			o := reservationOwner(t, specRMin)
			initHeld(t, o, row.lane, row.remaining, func(a *OperationAccount, base uint64) {
				q := &initQualifier{owner: o}
				var r initResult
				evidence, fixtureErr := initDamage(s, o, SelectedDamageProbeOnly, []byte{2}, func() { r = initInvoke(s, a, 1, q.run) })
				if q.calls != row.calls {
					t.Fatalf("qualification calls = %d, want %d", q.calls, row.calls)
				}
				r.require(t, CommitTruthOld, 1, row.calls == 1)
				if !sameError(r.err, errOperationReservationCapacity) {
					t.Fatalf("refusal = %v, want the owner's capacity object", r.err)
				}
				initFirstView(t, s, false)
				initNative(t, evidence, fixtureErr, 0, 0, 0)
				initOneCensus(t, evidence)
				if row.calls == 1 {
					q.requireOnce(t, base)
				}
				if live := reservationLive(o); live != base {
					t.Fatalf("live after refusal = %d, want prior holds %d", live, base)
				}
				initImage(t, s, initControls(initRows(t, id, 1)))
			}, func(a *OperationAccount) { initSucceeds(t, s, a) })
		})
	}
}

// initClosedBeforeCharge enters the locked owner with an account that closed after the public input check.
func initClosedBeforeCharge(t *testing.T) {
	s, _, id := initStore(t, 7)
	o := reservationOwner(t, specRMin)
	var closed *OperationAccount
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error { closed = a; return nil }))
	q := &initQualifier{owner: o}
	call := &treeInitialCallV1{account: closed, profile: 1, chainID: initChain, genesisHash: initGenesis, qualify: q.run}
	var r initResult
	evidence, fixtureErr := initDamage(s, o, SelectedDamageProbeOnly, []byte{2}, func() {
		s.operations.Lock()
		defer s.operations.Unlock()
		r.truth, r.stage, r.index, _, r.err = s.initializeTreePairLockedV1(call)
		r.handed = call.handed
	})
	r.require(t, CommitTruthOld, 1, false)
	if !sameError(r.err, errOperationReservationInput) {
		t.Fatalf("closed account charge = %v, want the owner's input object", r.err)
	}
	initFirstView(t, s, false)
	if fixtureErr != nil || evidence.BeginOld != 0 || evidence.BeginWrite != 0 || q.calls != 0 {
		t.Fatalf("closed account begins=%d/%d calls=%d err=%v, want zero", evidence.BeginOld, evidence.BeginWrite, q.calls, fixtureErr)
	}
	initImage(t, s, initControls(initRows(t, id, 1)))
}

func initInnerCapacity(t *testing.T) {
	for _, wrapped := range []bool{false, true} {
		t.Run(fmt.Sprintf("wrapped-%v", wrapped), func(t *testing.T) {
			s, _, id := initStore(t, 7)
			o := reservationOwner(t, specRMin)
			mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
				var inner error
				q := &initQualifier{owner: o, act: func(*Reader) error {
					inner = a.WithReservation(initDeny, func() error { return nil })
					if wrapped {
						inner = fmt.Errorf("outer: %w", inner)
					}
					return inner
				}}
				var r initResult
				evidence, fixtureErr := initDamage(s, o, SelectedDamageProbeOnly, []byte{2}, func() { r = initInvoke(s, a, 1, q.run) })
				initNative(t, evidence, fixtureErr, 0, 0, 0)
				r.require(t, CommitTruthOld, 1, false)
				if !errors.Is(inner, errOperationReservationCapacity) || !sameError(r.err, inner) {
					t.Fatalf("inner refusal = %v, want the qualifier's object %v", r.err, inner)
				}
				initFirstView(t, s, false)
				initOneCensus(t, evidence)
				q.requireOnce(t, 0)
				initImage(t, s, initControls(initRows(t, id, 1)))
				initSucceeds(t, s, a)
				return nil
			}))
		})
	}
}

// initMaximumAuthority is a legal replay envelope of exactly the metadata limit.
func initMaximumAuthority(t *testing.T) []byte {
	t.Helper()
	tree := treeIntentImage()
	tree.Progress.Payload = make([]byte, 1048355)
	encoded, err := tree.Encode()
	if err != nil || len(encoded) != 1048576 {
		t.Fatalf("maximum authority width %d/%v", len(encoded), err)
	}
	return encoded
}

func initPresent(t *testing.T) {
	for _, row := range []struct {
		name     string
		verified bool
		seed     func(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow) []initRow
	}{
		{"authority-only", false, func(t *testing.T, s *Store, _ *OperationReservationOwner, rows []initRow) []initRow {
			treeNativeSeed(t, s, 0, rows[2].key, rows[2].value)
			return rows[:4]
		}},
		{"pair-without-lag-binding", false, func(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow) []initRow {
			initGenericNew(t, s, o, rows)
			mustEnvironment(t, FixtureStartupDeleteRow(s, 0, rows[7].key))
			return rows[:7]
		}},
		{"maximum-authority", false, func(t *testing.T, s *Store, _ *OperationReservationOwner, rows []initRow) []initRow {
			rows[2].value = initMaximumAuthority(t)
			mustEnvironment(t, FixtureSeedRawRow(s, 0, rows[2].key, rows[2].value))
			return rows[:4]
		}},
		{"initialized", true, func(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow) []initRow {
			r := initRun(t, s, o, 0, 1, func(*Reader, uint64) error { return nil })
			r.require(t, CommitTruthNew, 3, true)
			mustEnvironment(t, r.err)
			return rows
		}},
	} {
		for _, prehold := range []uint64{0, initDeny} {
			t.Run(fmt.Sprintf("%s/held-%d", row.name, prehold), func(t *testing.T) {
				s, path, id := initStore(t, 7)
				o := reservationOwner(t, specRMin)
				rows := row.seed(t, s, o, initRows(t, id, 1))
				q := &initQualifier{owner: o}
				var r initResult
				evidence, fixtureErr := initDamage(s, o, SelectedDamageProbeOnly, []byte{2}, func() { r = initRun(t, s, o, prehold, 1, q.run) })
				if q.calls != 0 {
					t.Fatalf("present authority qualified %d times", q.calls)
				}
				r.require(t, CommitTruthOld, 1, false)
				if !sameError(r.err, ErrTreePairAlreadyPresentV1) {
					t.Fatalf("present authority = %v, want the presence sentinel", r.err)
				}
				initFirstView(t, s, row.verified)
				initNative(t, evidence, fixtureErr, 0, 0, 0)
				initImage(t, s, rows)
				initReopened(t, s, path, id, rows)
			})
		}
	}
}

func initDamaged(t *testing.T) {
	for _, row := range []struct {
		name  string
		cause error
		seed  func(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow)
	}{
		{"counter-only", nil, func(t *testing.T, s *Store, _ *OperationReservationOwner, rows []initRow) {
			treeNativeSeed(t, s, 0, rows[4].key, rows[4].value)
		}},
		{"pair-without-authority", nil, func(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow) {
			initGenericNew(t, s, o, rows)
			mustEnvironment(t, FixtureStartupDeleteRow(s, 0, rows[2].key))
		}},
		{"malformed-authority", errSchema, func(t *testing.T, s *Store, _ *OperationReservationOwner, rows []initRow) {
			treeNativeSeed(t, s, 0, rows[2].key, []byte{0x7f})
		}},
		{"authority-over-limit", errSchema, func(t *testing.T, s *Store, _ *OperationReservationOwner, rows []initRow) {
			mustEnvironment(t, FixtureSeedRawRow(s, 0, rows[2].key, append(initMaximumAuthority(t), 0)))
		}},
	} {
		for _, prehold := range []uint64{0, initDeny} {
			for _, next := range []string{initNextView, initNextUpdate} {
				t.Run(fmt.Sprintf("%s/held-%d/%s", row.name, prehold, next), func(t *testing.T) {
					s, path, id := initStore(t, 7)
					o := reservationOwner(t, specRMin)
					row.seed(t, s, o, initRows(t, id, 1))
					q := &initQualifier{owner: o}
					var r initResult
					evidence, fixtureErr := initDamage(s, o, SelectedDamageProbeOnly, []byte{2}, func() { r = initRun(t, s, o, prehold, 1, q.run) })
					r.require(t, CommitTruthOld, 1, false)
					treeNativeIntegrity(t, r.err, operationGet, row.cause)
					initTerminalNext(t, s, o, next, CommitTruthOld, r.err)
					if q.calls != 0 || s.canonicalOwnerVerified {
						t.Fatalf("damaged Store qualified %d times, verified=%v", q.calls, s.canonicalOwnerVerified)
					}
					initNative(t, evidence, fixtureErr, 0, 0, 0)
					reopened, err := OpenTreeV1(path, environmentConfig(), id)
					if reopened != nil {
						t.Fatal("damaged image opened")
					}
					treeNativeIntegrity(t, err, operationOpen, row.cause)
				})
			}
		}
	}
}

func initNativeFault(t *testing.T) {
	for _, row := range []struct {
		name     string
		scenario SelectedDamageScenario
		op       engineOperation
		class    EngineClass
		code     int
	}{
		{"authority-get", SelectedDamageGetEIO, "get", "IO", 5},
		{"begin-full", SelectedDamageBeginTxnFull, "update", "Transaction", -30788},
		{"begin-io", SelectedDamageBeginEIO, "update", "IO", 5},
	} {
		for _, prehold := range []uint64{0, initDeny} {
			for _, next := range []string{initNextView, initNextUpdate} {
				t.Run(fmt.Sprintf("%s/held-%d/%s", row.name, prehold, next), func(t *testing.T) {
					s, path, id := initStore(t, 7)
					o := reservationOwner(t, specRMin)
					q := &initQualifier{owner: o}
					var r initResult
					evidence, fixtureErr := initDamage(s, o, row.scenario, []byte{2}, func() { r = initRun(t, s, o, prehold, 1, q.run) })
					r.require(t, CommitTruthOld, 1, false)
					treeNativeError(t, r.err, row.op, row.class, row.code, expectedNativeDiagnostic(row.code), nil)
					initTerminalNext(t, s, o, next, CommitTruthOld, r.err)
					if q.calls != 0 || s.canonicalOwnerVerified {
						t.Fatalf("failed read qualified %d times, verified=%v", q.calls, s.canonicalOwnerVerified)
					}
					initNative(t, evidence, fixtureErr, 0, 0, 0)
					initReopened(t, s, path, id, initControls(initRows(t, id, 1)))
				})
			}
		}
	}
}

func initReaderFault(t *testing.T) {
	stop := errors.New("stop after read")
	for _, row := range []struct {
		name   string
		joined bool
		result func(error) error
	}{
		{"ignored", false, func(error) error { return nil }},
		{"identical", false, func(err error) error { return err }},
		{"wrapped", true, func(err error) error { return fmt.Errorf("outer: %w", err) }},
		{"replaced", true, func(error) error { return stop }},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, path, id := initStore(t, 7)
			o := reservationOwner(t, specRMin)
			var page PrefixPage
			var readErr, returned error
			generation := []byte{0, 0, 0, 0, 0, 0, 0, 1}
			q := &initQualifier{owner: o, act: func(r *Reader) error {
				page, readErr = r.PrefixPage(SchemaV2DBIs()[2], generation, nil, 1440, 172800)
				returned = row.result(readErr)
				return returned
			}}
			var r initResult
			evidence, fixtureErr := FixtureSelectedDamage(s, o, SelectedDamageStartupPullEIO, 2, generation, func() { r = initRun(t, s, o, 0, 1, q.run) })
			r.require(t, CommitTruthOld, 1, false)
			treeNativeError(t, readErr, operationPrefixPage, "IO", 5, "error 5", nil)
			if row.joined {
				initJoined(t, r.err, returned, readErr)
			} else if !sameError(r.err, readErr) {
				t.Fatalf("recorded read failure = %v, want the one object %v", r.err, readErr)
			}
			initTerminalNext(t, s, o, initNextView, CommitTruthOld, r.err)
			initNative(t, evidence, fixtureErr, 0, 0, 0)
			if evidence.OldPulls[2] != 1 || evidence.Faults != 1 || page.Rows != nil || page.Stop != 0 {
				t.Fatalf("generation page pulls=%d faults=%d page=%+v, want 1/1/zero", evidence.OldPulls[2], evidence.Faults, page)
			}
			q.requireOnce(t, 0)
			if s.canonicalOwnerVerified {
				t.Fatal("recorded read failure verified the handle")
			}
			initReopened(t, s, path, id, initControls(initRows(t, id, 1)))
		})
	}
}

// initJoined requires exactly the two ordered causes first and second.
func initJoined(t *testing.T, err, first, second error) {
	t.Helper()
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok || len(joined.Unwrap()) != 2 {
		t.Fatalf("error = %v, want two ordered causes %v then %v", err, first, second)
	}
	if causes := joined.Unwrap(); !sameError(causes[0], first) || !sameError(causes[1], second) {
		t.Fatalf("ordered causes = %v, want %v then %v", causes, first, second)
	}
}

func initWriteDrift(t *testing.T) {
	lagRoot := []byte{0x11, 0, 0, 0, 0, 0, 0, 0, 2}
	for i, key := range [][]byte{{0}, {1}, {2}, {3}, lagRoot} {
		t.Run(fmt.Sprintf("key-%x", key), func(t *testing.T) {
			s, _, id := initStore(t, 7)
			o := reservationOwner(t, specRMin)
			q := &initQualifier{owner: o}
			var r initResult
			var pairs PairReadObservation
			var pairErr error
			drift, driftErr := FixtureWriteSnapshotDrift(s, 0, key, func() {
				pairs, pairErr = FixturePairReadObservation(s, func(uint32) {}, func() { r = initRun(t, s, o, 0, 1, q.run) })
			})
			r.require(t, CommitTruthOld, 1, true)
			treeNativeError(t, r.err, operationUpdate, EngineStateMismatch, -30779, "OLD/write snapshot mismatch", nil)
			next := initNextView
			if i%2 == 1 {
				next = initNextUpdate
			}
			initTerminalNext(t, s, o, next, CommitTruthOld, r.err)
			if driftErr != nil || pairErr != nil || drift != 1 || pairs.Writes != 0 {
				t.Fatalf("drift=%d writes=%d errors=%v/%v, want 1/0", drift, pairs.Writes, driftErr, pairErr)
			}
			q.requireOnce(t, 0)
			initPlan(t, id, 1, initRows(t, id, 1))
			if s.canonicalOwnerVerified {
				t.Fatal("drifted plan verified the handle")
			}
		})
	}
}

// initCommitError requires the injected commit refusal and, with readFault, one strict-read IO cause beside it.
func initCommitError(t *testing.T, err error, truth CommitTruth, readFault bool) {
	t.Helper()
	commit, ok := err.(*CommitError)
	if !ok || commit == nil || commit.Truth != truth {
		t.Fatalf("crossed error = %v, want CommitError %s", err, truth)
	}
	treeNativeError(t, commit.Cause, operationUpdate, EngineCapacity, 28, "error 28", nil)
	if readFault {
		treeNativeError(t, commit.ReadbackCause, operationUpdate, EngineIO, 5, "error 5", nil)
	} else if commit.ReadbackCause != nil {
		t.Fatalf("readback cause = %v, want none", commit.ReadbackCause)
	}
}

type initCrossingRow struct {
	name     string
	scenario SelectedDamageScenario
	key      byte
	truth    CommitTruth
	stage    UpdateStage
	class    EngineClass // class and code of the direct precommit error; empty after crossing
	code     int
	fault    bool
	crossed  uint64 // commit attempts and strict snapshots
	reads    uint64
}

func initCrossing(t *testing.T) {
	for _, row := range []initCrossingRow{
		{"writer-begin", SelectedDamageWriteBeginTxnFull, 2, CommitTruthOld, 1, EngineTransaction, -30788, false, 0, 0},
		{"authority-put", SelectedDamagePutEIO, 2, CommitTruthOld, 2, EngineIO, 5, false, 0, 0},
		{"commit-old", SelectedDamageCommitOld, 2, CommitTruthOld, 3, "", 0, false, 1, 13},
		{"commit-new", SelectedDamageCommitNew, 2, CommitTruthNew, 3, "", 0, false, 1, 13},
		{"commit-unreadable", SelectedDamageCommitUnreadable, 2, CommitTruthUnknown, 3, "", 0, true, 1, 1},
		{"commit-unreadable-last-consulted", SelectedDamageCommitUnreadable, 3, CommitTruthUnknown, 3, "", 0, true, 1, 13},
	} {
		for _, next := range []string{initNextView, initNextUpdate} {
			t.Run(row.name+"/"+next, func(t *testing.T) { initCross(t, row, next) })
		}
	}
}

func initCross(t *testing.T, row initCrossingRow, next string) {
	s, path, id := initStore(t, 7)
	rows := initRows(t, id, 1)
	o := reservationOwner(t, specRMin)
	q := &initQualifier{owner: o}
	var r initResult
	evidence, fixtureErr := initDamage(s, o, row.scenario, []byte{row.key}, func() { r = initRun(t, s, o, 0, 1, q.run) })
	r.require(t, row.truth, row.stage, true)
	if row.class != "" {
		treeNativeError(t, r.err, operationUpdate, row.class, row.code, expectedNativeDiagnostic(row.code), nil)
	} else {
		initCommitError(t, r.err, row.truth, row.fault)
	}
	initTerminalNext(t, s, o, next, row.truth, r.err)
	if verified := row.truth == CommitTruthNew; s.canonicalOwnerVerified != verified {
		t.Fatalf("handle verification after %s = %v, want %v", row.truth, s.canonicalOwnerVerified, verified)
	}
	initNative(t, evidence, fixtureErr, 1, row.crossed, row.crossed)
	if evidence.ReadGets != row.reads || s.state != storeCLOSED {
		t.Fatalf("strict reads=%d state=%s, want %d/CLOSED", evidence.ReadGets, s.state, row.reads)
	}
	q.requireOnce(t, 0)
	switch row.truth {
	case CommitTruthOld:
		initReopened(t, s, path, id, initControls(rows))
	case CommitTruthNew:
		initReopened(t, s, path, id, rows)
	}
}

func initCachedTerminal(t *testing.T) {
	for _, own := range []bool{false, true} {
		for _, prehold := range []uint64{0, initDeny} {
			t.Run(fmt.Sprintf("own-%v/held-%d", own, prehold), func(t *testing.T) {
				s, path, id := initStore(t, 7)
				rows := initRows(t, id, 1)
				o := reservationOwner(t, specRMin)
				var first tsResult
				_, fixtureErr := initDamage(s, o, SelectedDamageCommitNew, []byte{2}, func() {
					if own {
						first = initRun(t, s, o, 0, 1, func(*Reader, uint64) error { return nil }).tsResult
						return
					}
					first = tsRun(t, s, o, LaneOperation, TreeOperationV1{Pair: initPair(rows, 0)})
				})
				first.tuple(t, CommitTruthNew, 3, -1)
				initCommitError(t, first.err, CommitTruthNew, false)
				q := &initQualifier{owner: o}
				r := initRun(t, s, o, prehold, 1, q.run)
				r.require(t, CommitTruthNew, 1, false)
				if q.calls != 0 || !sameError(r.err, first.err) {
					t.Fatalf("cached terminal qualified %d times with %v, want %v", q.calls, r.err, first.err)
				}
				if s.canonicalOwnerVerified != own {
					t.Fatalf("cached terminal verification = %v, want %v", s.canonicalOwnerVerified, own)
				}
				mustEnvironment(t, fixtureErr)
				initReopened(t, s, path, id, rows)
			})
		}
	}
}

// initExit is one joined initialization: a normal result, or the panic value of an unwinding goroutine.
type initExit struct {
	result   initResult
	panicked any
	returned bool
}

func initJoin(run func() initResult) initExit {
	var exit initExit
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { exit.panicked = recover() }()
		exit.result = run()
		exit.returned = true
	}()
	<-done
	return exit
}

func initCleanup(t *testing.T) {
	for _, outcome := range []string{"success", "stop", "panic", "Goexit"} {
		for _, mode := range []uint32{0, 9, 10} {
			t.Run(fmt.Sprintf("%s/mode-%d", outcome, mode), func(t *testing.T) { initCleanupCase(t, outcome, mode) })
		}
	}
}

func initCleanupCase(t *testing.T, outcome string, mode uint32) {
	const prehold = uint64(77)
	s, path, id := initStore(t, 7)
	rows := initRows(t, id, 1)
	o := reservationOwner(t, specRMin)
	stop, marker := errors.New("cleanup stop"), &struct{ value int }{1}
	q := &initQualifier{owner: o, act: func(*Reader) error {
		switch outcome {
		case "stop":
			return stop
		case "panic":
			panic(marker)
		case "Goexit":
			runtime.Goexit()
		}
		return nil
	}}
	var exit initExit
	var state string
	var fixtureErr error
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		return a.WithReservation(prehold, func() error {
			state, _, fixtureErr = FixtureStartupCleanup(s, mode, false, func() {
				exit = initJoin(func() initResult { return initInvoke(s, a, 1, q.run) })
			})
			if live := reservationLive(o); live != prehold {
				t.Fatalf("live after %s = %d, want %d", outcome, live, prehold)
			}
			return a.WithReservation(specLaneMax-prehold, func() error { return nil })
		})
	}))
	verified := outcome == "success"
	initCleanupResult(t, exit, outcome, mode, stop, marker)
	if mode == 0 {
		initFirstView(t, s, verified)
	} else {
		initCleanupTerminal(t, s, exit, mode)
	}
	mustEnvironment(t, fixtureErr)
	q.requireOnce(t, prehold)
	if s.canonicalOwnerVerified != verified {
		t.Fatalf("verification after %s = %v, want %v", outcome, s.canonicalOwnerVerified, verified)
	}
	initCleanupResources(t, s, state, mode)
	if mode == 10 {
		mustEnvironment(t, FixtureStartupRelease(s))
	}
	if !verified {
		rows = initControls(rows)
	}
	initReopened(t, s, path, id, rows)
}

// initCleanupResult compares the returned tuple and causes, or the unchanged unwind without a result.
func initCleanupResult(t *testing.T, exit initExit, outcome string, mode uint32, stop error, marker any) {
	t.Helper()
	if outcome == "panic" || outcome == "Goexit" {
		if exit.returned || (outcome == "panic") != (exit.panicked == marker) || outcome == "Goexit" && exit.panicked != nil {
			t.Fatalf("%s exit returned=%v panic=%v", outcome, exit.returned, exit.panicked)
		}
		return
	}
	if !exit.returned || exit.panicked != nil {
		t.Fatalf("%s exit returned=%v panic=%v", outcome, exit.returned, exit.panicked)
	}
	r := exit.result
	if outcome == "stop" {
		r.require(t, CommitTruthOld, 1, false)
		initStopCauses(t, r.err, mode, stop)
		return
	}
	r.require(t, CommitTruthNew, 3, true)
	if mode == 0 {
		mustEnvironment(t, r.err)
		return
	}
	commit, ok := r.err.(*CommitError)
	if !ok || commit.Truth != CommitTruthNew {
		t.Fatalf("cleanup error = %v, want CommitError NEW", r.err)
	}
	treeNativeError(t, commit.Cause, operationUpdate, EngineCapacity, 28, "error 28", nil)
	initAbortError(t, commit.ReadbackCause, mode, nil)
}

func initStopCauses(t *testing.T, err error, mode uint32, stop error) {
	t.Helper()
	switch mode {
	case 0:
		if !sameError(err, stop) {
			t.Fatalf("stop = %v, want the returned object", err)
		}
	case 9:
		joined, ok := err.(interface{ Unwrap() []error })
		if !ok || len(joined.Unwrap()) != 2 || !sameError(joined.Unwrap()[0], stop) {
			t.Fatalf("stop and abort = %v, want two ordered causes", err)
		}
		initAbortError(t, joined.Unwrap()[1], mode, nil)
	default:
		initAbortError(t, err, mode, stop)
	}
}

// initAbortError requires the consumed IO abort of mode 9 or the retained thread mismatch of mode 10 over cause.
func initAbortError(t *testing.T, err error, mode uint32, cause error) {
	t.Helper()
	if mode == 9 {
		treeNativeError(t, err, operationAbort, EngineIO, 5, "error 5", cause)
		return
	}
	engine := requireEnvironmentError(t, err, EngineLocalInvariant, operationAbort, -30416, expectedNativeDiagnostic(-30416))
	if !sameError(engine.Cause, cause) || !engine.ReopenRequired {
		t.Fatalf("retained abort cause=%v reopen=%v, want %v/true", engine.Cause, engine.ReopenRequired, cause)
	}
}

// initCleanupTerminal makes View the next public call: the returned object, or after an unwind the abort error alone.
func initCleanupTerminal(t *testing.T, s *Store, exit initExit, mode uint32) {
	t.Helper()
	calls := 0
	err := s.View(func(*Reader) error { calls++; return nil })
	if calls != 0 {
		t.Fatalf("terminal View callbacks = %d, want 0", calls)
	}
	if !exit.returned {
		initAbortError(t, err, mode, nil)
		return
	}
	if !sameError(err, exit.result.err) {
		t.Fatalf("terminal View error = %v, want %v", err, exit.result.err)
	}
}

// initCleanupResources checks the consumed or retained native resources before the fixture release.
func initCleanupResources(t *testing.T, s *Store, state string, mode uint32) {
	t.Helper()
	want := map[uint32]string{0: "OPEN", 9: "CLOSED", 10: "POISONED_THREAD"}[mode]
	open, retained := mode != 9, mode == 10
	if state != want || (s.env != nil) != open || (s.writer != nil) != open || (s.txn != nil) != retained {
		t.Fatalf("state=%s env=%v writer=%v txn=%v, want %s", state, s.env != nil, s.writer != nil, s.txn != nil, want)
	}
	if retained && !bytes.Equal(s.databaseID[:], make([]byte, 32)) {
		t.Fatal("retained handle kept its database identity")
	}
}
