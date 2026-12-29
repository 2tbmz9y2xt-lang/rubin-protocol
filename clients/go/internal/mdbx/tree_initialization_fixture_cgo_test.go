//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strings"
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
	t.Run("admission-before-charge", initAdmissionBeforeCharge)
	t.Run("inner-capacity", initInnerCapacity)
	t.Run("returned-stop", initReturnedStop)
	t.Run("present", initPresent)
	t.Run("damaged", initDamaged)
	t.Run("census-abort", initCensusAbort)
	t.Run("native-fault", initNativeFault)
	t.Run("reader-fault", initReaderFault)
	t.Run("write-drift", initWriteDrift)
	t.Run("writer-image", initWriterImage)
	t.Run("crossing", initCrossing)
	t.Run("strict-image", initStrictImage)
	t.Run("generic-image", initGenericImage)
	t.Run("strict-counts", initStrictCounts)
	t.Run("strict-added-rows", initStrictAddedRows)
	t.Run("plan-beside-held-bytes", initPlanBesideHeld)
	t.Run("cached-terminal", initCachedTerminal)
	t.Run("cleanup", initCleanup)
}

// initDamage arms one native scenario on a meta key around run. fixtureErr also reports a site that run did not reach as armed.
func initDamage(s *Store, o *OperationReservationOwner, scenario SelectedDamageScenario, key []byte, run func()) (SelectedDamageEvidence, error) {
	return FixtureSelectedDamage(s, o, scenario, 0, key, run)
}

// initReads adds two counters to the native evidence of one call: cursor use on canonical-v1, the one table a Reader opens a
// cursor on, and the point reads of the whole environment, the unnamed main table included.
type initReads struct {
	SelectedDamageEvidence
	cursors fixtureTipEvidence
	points  uint64
}

// initCounted arms one native scenario on a key of the table rank around run and counts its reads.
func initCounted(s *Store, o *OperationReservationOwner, scenario SelectedDamageScenario, rank uint8, key []byte, run func()) (initReads, error) {
	var reads initReads
	var pairs PairReadObservation
	var pairErr, damageErr error
	cursors, cursorErr := fixtureTipCursor(s, 1, 1, 1, 0, func() {
		pairs, pairErr = FixturePairReadObservation(s, func(uint32) {}, func() {
			reads.SelectedDamageEvidence, damageErr = FixtureSelectedDamage(s, o, scenario, rank, key, run)
		})
	})
	reads.cursors, reads.points = cursors, pairs.Gets
	return reads, errors.Join(cursorErr, pairErr, damageErr)
}

// initNative compares transaction counts: one OLD begin, then the writer, commit and strict-readback counts.
func initNative(t *testing.T, got SelectedDamageEvidence, fixtureErr error, writers, commits, reads uint64) {
	t.Helper()
	if fixtureErr != nil || got.BeginOld != 1 || got.BeginWrite != writers || got.Commits != commits || got.BeginRead != reads {
		t.Fatalf("native begins/commits = %+v/%v, want OLD 1, writer %d, commit %d, strict %d", got, fixtureErr, writers, commits, reads)
	}
}

// The point reads of one absence census: the meta points 02, 00, 01 and 03, then the nine table names in the main table.
const (
	initCensusMeta  = 4
	initCensusReads = initCensusMeta + 9
)

// initOneCensus checks the reads of one absence census.
func initOneCensus(t *testing.T, got initReads) {
	t.Helper()
	initOldReads(t, got, initCensusMeta, initCensusReads)
}

// initOldReads compares the OLD point and ordered reads of the nine tables, the point reads of the whole environment and
// the cursors on canonical-v1: meta points in meta-v1, points in total, no ordered read and no cursor. Statistics are not counted.
func initOldReads(t *testing.T, got initReads, meta, points uint64) {
	t.Helper()
	if got.OldGets != [8]uint64{meta} || got.OldPulls != [8]uint64{} || got.NodeGets != 0 || got.NodePulls != 0 {
		t.Fatalf("OLD gets=%v/%d pulls=%v/%d, want %d meta gets only", got.OldGets, got.NodeGets, got.OldPulls, got.NodePulls, meta)
	}
	if got.points != points {
		t.Fatalf("environment point reads = %d, want %d", got.points, points)
	}
	if got.cursors != (fixtureTipEvidence{}) {
		t.Fatalf("canonical-v1 cursor use = %+v, want none", got.cursors)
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
	r := initGenericRun(t, s, o, rows)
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
			initReleased(t, o)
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

// initCensusSites requires exactly the reads of one absence census before qualification, with the evidence grant held.
func initCensusSites(t *testing.T, sites []initSite, want uint64) {
	t.Helper()
	if len(sites) != initCensusReads {
		t.Fatalf("native sites before qualification = %d, want %d", len(sites), initCensusReads)
	}
	for i, got := range sites {
		if got.site != 1 || got.live != want {
			t.Fatalf("census site %d (kind %d) live = %d, want read with %d", i, got.site, got.live, want)
		}
	}
}

// initLiveSites requires the complete debit at the native sites reached after qualification: reads and comparisons, the five
// writes and one OLD abort.
func initLiveSites(t *testing.T, sites []initSite, want uint64) {
	t.Helper()
	seen := map[uint32]int{}
	for i, got := range sites {
		if got.live != want {
			t.Fatalf("native site %d (kind %d) live = %d, want %d", i, got.site, got.live, want)
		}
		seen[got.site]++
	}
	if seen[1] == 0 || seen[2] == 0 || seen[3] != 5 || seen[4] != 1 || seen[5] != 1 {
		t.Fatalf("native sites by kind = %v, want reads, comparisons, 5 writes and one OLD abort before and after", seen)
	}
}

func initFunding(t *testing.T) {
	for _, row := range []struct {
		name            string
		lane, remaining uint64
		profile         StorageProfileV1
	}{
		{"lane", 1051483, 0, 1},
		{"competing-trees", 0, initTotal, 1},
		{"lane-archive", 1051483, 0, 2},
		{"competing-trees-archive", 0, initTotal, 2},
	} {
		for _, scenario := range []SelectedDamageScenario{SelectedDamageProbeOnly, SelectedDamageCommitNew} {
			t.Run(fmt.Sprintf("%s/scenario-%d", row.name, scenario), func(t *testing.T) {
				s, path, id := initStore(t, 6+byte(row.profile))
				o := reservationOwner(t, specRMin)
				initHeld(t, o, row.lane, row.remaining, func(a *OperationAccount, base uint64) {
					initFunded(t, s, o, a, base, initRows(t, id, row.profile), scenario)
				}, func(a *OperationAccount) {
					mustEnvironment(t, a.WithReservation(specLaneMax, func() error { return nil }))
				})
				if !s.canonicalOwnerVerified {
					t.Fatal("NEW left the handle unverified")
				}
				initReopened(t, s, path, id, initRows(t, id, row.profile))
			})
		}
	}
}

// initFunded runs one initialization at its exact funding boundary beside base held bytes. The controls
// and the authority of rows give the identity and the profile.
func initFunded(t *testing.T, s *Store, o *OperationReservationOwner, a *OperationAccount, base uint64, rows []initRow, scenario SelectedDamageScenario) {
	t.Helper()
	id, profile := [32]byte(rows[3].value), StorageProfileV1(rows[2].value[23])
	var sites []initSite
	qualified := 0
	q := &initQualifier{owner: o, act: func(*Reader) error { qualified = len(sites); return nil }}
	var r initResult
	var pairs PairReadObservation
	var pairErr error
	evidence, fixtureErr := initDamage(s, o, scenario, []byte{2}, func() {
		pairs, pairErr = FixturePairReadObservation(s, func(site uint32) {
			sites = append(sites, initSite{site, FixtureReservationLive(o)})
		}, func() { r = initInvoke(s, a, profile, q.run) })
	})
	r.require(t, CommitTruthNew, 3, true)
	if scenario == SelectedDamageCommitNew {
		initCommitError(t, r.err, CommitTruthNew, false)
		initTerminalNext(t, s, o, initNextView, CommitTruthNew, r.err)
		initNative(t, evidence, fixtureErr, 1, 1, 1)
		if evidence.ReadGets != 22 {
			t.Fatalf("strict reads = %d, want 22", evidence.ReadGets)
		}
	} else {
		mustEnvironment(t, r.err)
		initVerifiedImage(t, s, id, profile, rows)
		initNative(t, evidence, fixtureErr, 1, 1, 0)
	}
	mustEnvironment(t, pairErr)
	if pairs.Writes != 5 {
		t.Fatalf("native writes = %d, want 5", pairs.Writes)
	}
	q.requireOnce(t, base)
	initCensusSites(t, sites[:qualified], base+initGrant)
	initLiveSites(t, sites[qualified:], base+initTotal)
	initLive(t, o, base)
	mustEnvironment(t, a.WithReservation(initTotal, func() error { return nil }))
}

func initFundingRefusal(t *testing.T) {
	for _, row := range []struct {
		name            string
		lane, remaining uint64
		calls           int
		profile         StorageProfileV1
	}{
		{"lane-grant", 1052673, 0, 0, 1},
		{"lane-grant-archive", 1052673, 0, 0, 2},
		{"lane-plan-copy-first-byte", 1052672, 0, 1, 1},
		{"lane-plan-copy-last-byte", 1051484, 0, 1, 1},
		{"lane-plan-copy-archive", 1051484, 0, 1, 2},
		{"competing-trees-grant", 0, 153558510, 0, 1},
		{"competing-trees-plan-copy", 0, 153559699, 1, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _, id := initStore(t, 7)
			o := reservationOwner(t, specRMin)
			initHeld(t, o, row.lane, row.remaining, func(a *OperationAccount, base uint64) {
				q := &initQualifier{owner: o}
				var r initResult
				evidence, fixtureErr := initCounted(s, o, SelectedDamageProbeOnly, 0, []byte{2}, func() { r = initInvoke(s, a, row.profile, q.run) })
				if q.calls != row.calls {
					t.Fatalf("qualification calls = %d, want %d", q.calls, row.calls)
				}
				r.require(t, CommitTruthOld, 1, row.calls == 1)
				if !sameError(r.err, errOperationReservationCapacity) {
					t.Fatalf("refusal = %v, want the owner's capacity object", r.err)
				}
				initFirstView(t, s, false)
				initNative(t, evidence.SelectedDamageEvidence, fixtureErr, 0, 0, 0)
				initOneCensus(t, evidence)
				if row.calls == 1 {
					q.requireOnce(t, base)
				}
				initLive(t, o, base)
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
	before := precheckSnapshotV1(closed)
	evidence, fixtureErr := initDamage(s, o, SelectedDamageProbeOnly, []byte{2}, func() {
		s.operations.Lock()
		defer s.operations.Unlock()
		r.truth, r.stage, r.index, _, r.err = s.initializeTreePairLockedV1(call)
		r.handed = call.handed
	})
	after := precheckSnapshotV1(closed)
	r.require(t, CommitTruthOld, 1, false)
	if !sameError(r.err, errOperationReservationInput) {
		t.Fatalf("closed account charge = %v, want the owner's input object", r.err)
	}
	initFirstView(t, s, false)
	initUnchanged(t, before, after)
	initNoBegin(t, evidence, fixtureErr, q.calls)
	initLive(t, o, 0)
	initImage(t, s, initControls(initRows(t, id, 1)))
}

// initNoBegin requires a refusal before ORIGINAL OLD and before qualification.
func initNoBegin(t *testing.T, evidence SelectedDamageEvidence, fixtureErr error, calls int) {
	t.Helper()
	if fixtureErr != nil || evidence.BeginOld != 0 || evidence.BeginWrite != 0 || calls != 0 {
		t.Fatalf("early refusal begins=%d/%d calls=%d err=%v, want zero", evidence.BeginOld, evidence.BeginWrite, calls, fixtureErr)
	}
}

// initAdmissionBeforeCharge refuses a wrong kind and a wrong profile with a fitting and with a refused grant. Only the
// account without a prior hold shows a charge that was taken and returned.
func initAdmissionBeforeCharge(t *testing.T) {
	for _, row := range []struct {
		name       string
		kind       OperationKind
		ceiling    uint64
		profile    StorageProfileV1
		diagnostic string
	}{
		{"kind", TreeOperation, specTreeLaneMax, 1, "initialization requires lane"},
		{"profile", LaneOperation, specLaneMax, 3, "invalid initialization profile"},
	} {
		for _, held := range []uint64{0, initSmall, row.ceiling - initGrant + 1} {
			t.Run(fmt.Sprintf("%s/held-%d", row.name, held), func(t *testing.T) {
				s, _, id := initStore(t, 7)
				o := reservationOwner(t, specRMin)
				q := &initQualifier{owner: o}
				mustEnvironment(t, o.WithOperation(row.kind, func(a *OperationAccount) error {
					return a.WithReservation(held, func() error {
						var r initResult
						before := precheckSnapshotV1(a)
						evidence, fixtureErr := initDamage(s, o, SelectedDamageProbeOnly, []byte{2}, func() { r = initInvoke(s, a, row.profile, q.run) })
						after := precheckSnapshotV1(a)
						r.require(t, CommitTruthOld, 1, false)
						treeNativeError(t, r.err, operationUpdate, EngineInvalidInput, 22, row.diagnostic, nil)
						initFirstView(t, s, false)
						initUnchanged(t, before, after)
						initNoBegin(t, evidence, fixtureErr, q.calls)
						initLive(t, o, held)
						return nil
					})
				}))
				initImage(t, s, initControls(initRows(t, id, 1)))
			})
		}
	}
}

func initInnerCapacity(t *testing.T) {
	for _, wrapped := range []bool{false, true} {
		for _, prehold := range []uint64{0, initSmall} {
			t.Run(fmt.Sprintf("wrapped-%v/held-%d", wrapped, prehold), func(t *testing.T) { initInnerRefusal(t, wrapped, prehold) })
		}
	}
}

func initInnerRefusal(t *testing.T, wrapped bool, prehold uint64) {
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
		return a.WithReservation(prehold, func() error {
			var r initResult
			evidence, fixtureErr := initCounted(s, o, SelectedDamageProbeOnly, 0, []byte{2}, func() { r = initInvoke(s, a, 1, q.run) })
			initNative(t, evidence.SelectedDamageEvidence, fixtureErr, 0, 0, 0)
			r.require(t, CommitTruthOld, 1, false)
			if !errors.Is(inner, errOperationReservationCapacity) || !sameError(r.err, inner) {
				t.Fatalf("inner refusal = %v, want the qualifier's object %v", r.err, inner)
			}
			initFirstView(t, s, false)
			initOneCensus(t, evidence)
			q.requireOnce(t, prehold)
			initLive(t, o, prehold)
			initImage(t, s, initControls(initRows(t, id, 1)))
			initSucceeds(t, s, a)
			initLive(t, o, prehold)
			return nil
		})
	}))
}

func initReturnedStop(t *testing.T) {
	for _, row := range initStops() {
		t.Run(row.name, func(t *testing.T) {
			s, path, id := initStore(t, 7)
			o := reservationOwner(t, specRMin)
			q := &initQualifier{owner: o, act: func(*Reader) error { return row.err }}
			var r initResult
			evidence, fixtureErr := initCounted(s, o, SelectedDamageProbeOnly, 0, []byte{2}, func() { r = initRun(t, s, o, 0, 1, q.run) })
			r.require(t, CommitTruthOld, 1, false)
			if !sameError(r.err, row.err) {
				t.Fatalf("qualifier error = %v, want the returned object %v", r.err, row.err)
			}
			initFirstView(t, s, false)
			initNative(t, evidence.SelectedDamageEvidence, fixtureErr, 0, 0, 0)
			initOneCensus(t, evidence)
			q.requireOnce(t, 0)
			initReleased(t, o)
			initReopened(t, s, path, id, initControls(initRows(t, id, 1)))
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

type initPresentCase struct {
	name     string
	verified bool
	seed     func(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow) []initRow
}

func initPresentCases() []initPresentCase {
	return []initPresentCase{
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
		{"initialized", true, initVerifiedRows(8)},
		{"verified-authority-only", true, initVerifiedRows(4)},
		{"verified-pair-without-lag-binding", true, initVerifiedRows(7)},
	}
}

// initVerifiedRows initializes the store, so its handle is verified, and then keeps only the first kept rows.
func initVerifiedRows(kept int) func(*testing.T, *Store, *OperationReservationOwner, []initRow) []initRow {
	return func(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow) []initRow {
		t.Helper()
		r := initRun(t, s, o, 0, 1, func(*Reader, uint64) error { return nil })
		r.require(t, CommitTruthNew, 3, true)
		mustEnvironment(t, r.err)
		for _, row := range rows[kept:] {
			mustEnvironment(t, FixtureStartupDeleteRow(s, 0, row.key))
		}
		return rows[:kept]
	}
}

func initPresent(t *testing.T) {
	for _, row := range initPresentCases() {
		for _, prehold := range []uint64{0, initDeny} {
			t.Run(fmt.Sprintf("%s/held-%d", row.name, prehold), func(t *testing.T) {
				s, path, id := initStore(t, 7)
				o := reservationOwner(t, specRMin)
				rows := row.seed(t, s, o, initRows(t, id, 1))
				q := &initQualifier{owner: o}
				var r initResult
				var before, after precheckStateV1
				evidence, fixtureErr := initCounted(s, o, SelectedDamageProbeOnly, 0, []byte{2}, func() { r, before, after = initObserved(t, s, o, prehold, 1, q.run) })
				if q.calls != 0 {
					t.Fatalf("present authority qualified %d times", q.calls)
				}
				r.require(t, CommitTruthOld, 1, false)
				if !sameError(r.err, ErrTreePairAlreadyPresentV1) {
					t.Fatalf("present authority = %v, want the presence sentinel", r.err)
				}
				initFirstView(t, s, row.verified)
				initNative(t, evidence.SelectedDamageEvidence, fixtureErr, 0, 0, 0)
				initOldReads(t, evidence, 1, 1)
				initReleased(t, o)
				initCharged(t, before, after)
				initImage(t, s, rows)
				initReopened(t, s, path, id, rows)
			})
		}
	}
}

// initOnly is rows with the values of the listed positions; the other keys have none and stand for absent rows.
func initOnly(rows []initRow, kept ...int) []initRow {
	image := slices.Clone(rows)
	for i := range image {
		if !slices.Contains(kept, i) {
			image[i].value = nil
		}
	}
	return image
}

// initDiskRows compares the stored bytes of the eight keys at path without the tree census of an open, absent rows included.
func initDiskRows(t *testing.T, path string, rows []initRow) {
	t.Helper()
	raw := make([]fixtureRawRow, 0, len(rows))
	for _, row := range rows {
		raw = append(raw, fixtureRawRow{TreeSchemaV1DBIs()[0], row.key, row.value})
	}
	tiTargetDiskV1(t, path, rows[2].value, [2][]byte{}, raw...)
}

type initDamagedCase struct {
	name  string
	cause error
	seed  func(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow) []initRow
}

func initDamagedCases() []initDamagedCase {
	return []initDamagedCase{
		{"counter-only", nil, func(t *testing.T, s *Store, _ *OperationReservationOwner, rows []initRow) []initRow {
			treeNativeSeed(t, s, 0, rows[4].key, rows[4].value)
			return initOnly(rows, 0, 1, 3, 4)
		}},
		{"pair-without-authority", nil, func(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow) []initRow {
			initGenericNew(t, s, o, rows)
			mustEnvironment(t, FixtureStartupDeleteRow(s, 0, rows[2].key))
			return initOnly(rows, 0, 1, 3, 4, 5, 6, 7)
		}},
		{"malformed-authority", errSchema, func(t *testing.T, s *Store, _ *OperationReservationOwner, rows []initRow) []initRow {
			rows[2].value = []byte{0x7f}
			treeNativeSeed(t, s, 0, rows[2].key, rows[2].value)
			return initOnly(rows, 0, 1, 2, 3)
		}},
		{"authority-over-limit", errSchema, func(t *testing.T, s *Store, _ *OperationReservationOwner, rows []initRow) []initRow {
			rows[2].value = append(initMaximumAuthority(t), 0)
			mustEnvironment(t, FixtureSeedRawRow(s, 0, rows[2].key, rows[2].value))
			return initOnly(rows, 0, 1, 2, 3)
		}},
	}
}

func initDamaged(t *testing.T) {
	for _, row := range initDamagedCases() {
		for _, prehold := range []uint64{0, initDeny} {
			for _, next := range []string{initNextView, initNextUpdate} {
				t.Run(fmt.Sprintf("%s/held-%d/%s", row.name, prehold, next), func(t *testing.T) {
					s, path, id := initStore(t, 7)
					o := reservationOwner(t, specRMin)
					rows := row.seed(t, s, o, initRows(t, id, 1))
					q := &initQualifier{owner: o}
					var r initResult
					var before, after precheckStateV1
					evidence, fixtureErr := initCounted(s, o, SelectedDamageProbeOnly, 0, []byte{2}, func() { r, before, after = initObserved(t, s, o, prehold, 1, q.run) })
					r.require(t, CommitTruthOld, 1, false)
					treeNativeIntegrity(t, r.err, operationGet, row.cause)
					initTerminalNext(t, s, o, next, CommitTruthOld, r.err)
					if q.calls != 0 || s.canonicalOwnerVerified {
						t.Fatalf("damaged Store qualified %d times, verified=%v", q.calls, s.canonicalOwnerVerified)
					}
					initNative(t, evidence.SelectedDamageEvidence, fixtureErr, 0, 0, 0)
					initOldReads(t, evidence, 1, 1)
					initReleased(t, o)
					initCharged(t, before, after)
					reopened, err := OpenTreeV1(path, environmentConfig(), id)
					if reopened != nil {
						t.Fatal("damaged image opened")
					}
					treeNativeIntegrity(t, err, operationOpen, row.cause)
					initDiskRows(t, path, rows)
				})
			}
		}
	}
}

// initCensusAbort fails the ORIGINAL OLD abort after a refusal that the census decided.
func initCensusAbort(t *testing.T) {
	for _, row := range []struct {
		name    string
		present bool
		prehold uint64
		primary error
	}{
		{"absent-without-grant", false, initDeny, errOperationReservationCapacity},
		{"present-with-grant", true, 0, ErrTreePairAlreadyPresentV1},
		{"present-without-grant", true, initDeny, ErrTreePairAlreadyPresentV1},
	} {
		for _, mode := range []uint32{9, 10} {
			t.Run(fmt.Sprintf("%s/mode-%d", row.name, mode), func(t *testing.T) {
				initCensusAbortCase(t, row.present, row.prehold, row.primary, mode)
			})
		}
	}
}

func initCensusAbortCase(t *testing.T, present bool, prehold uint64, primary error, mode uint32) {
	s, path, id := initStore(t, 7)
	tiReleaseRetained(t, s)
	rows := initRows(t, id, 1)
	image := initControls(rows)
	if present {
		treeNativeSeed(t, s, 0, rows[2].key, rows[2].value)
		image = rows[:4]
	}
	o := reservationOwner(t, specRMin)
	q := &initQualifier{owner: o}
	var r initResult
	var before, after precheckStateV1
	state, _, fixtureErr := FixtureStartupCleanup(s, mode, false, func() { r, before, after = initObserved(t, s, o, prehold, 1, q.run) })
	r.require(t, CommitTruthOld, 1, false)
	initStopCauses(t, r.err, mode, primary)
	initTerminalNext(t, s, o, initNextView, CommitTruthOld, r.err)
	mustEnvironment(t, fixtureErr)
	if q.calls != 0 || s.canonicalOwnerVerified {
		t.Fatalf("census refusal qualified %d times, verified=%v", q.calls, s.canonicalOwnerVerified)
	}
	initReleased(t, o)
	initCharged(t, before, after)
	initCleanupResources(t, s, state, mode)
	if mode == 10 {
		mustEnvironment(t, FixtureStartupRelease(s))
	}
	initReopened(t, s, path, id, image)
}

func initNativeFault(t *testing.T) {
	for _, row := range []struct {
		name     string
		scenario SelectedDamageScenario
		op       engineOperation
		class    EngineClass
		code     int
		gets     uint64
	}{
		{"authority-get", SelectedDamageGetEIO, "get", "IO", 5, 1},
		{"begin-full", SelectedDamageBeginTxnFull, "update", "Transaction", -30788, 0},
		{"begin-io", SelectedDamageBeginEIO, "update", "IO", 5, 0},
	} {
		for _, prehold := range []uint64{0, initDeny} {
			for _, next := range []string{initNextView, initNextUpdate} {
				t.Run(fmt.Sprintf("%s/held-%d/%s", row.name, prehold, next), func(t *testing.T) {
					s, path, id := initStore(t, 7)
					o := reservationOwner(t, specRMin)
					q := &initQualifier{owner: o}
					var r initResult
					var before, after precheckStateV1
					evidence, fixtureErr := initCounted(s, o, row.scenario, 0, []byte{2}, func() { r, before, after = initObserved(t, s, o, prehold, 1, q.run) })
					r.require(t, CommitTruthOld, 1, false)
					treeNativeError(t, r.err, row.op, row.class, row.code, expectedNativeDiagnostic(row.code), nil)
					initTerminalNext(t, s, o, next, CommitTruthOld, r.err)
					if q.calls != 0 || s.canonicalOwnerVerified {
						t.Fatalf("failed read qualified %d times, verified=%v", q.calls, s.canonicalOwnerVerified)
					}
					initNative(t, evidence.SelectedDamageEvidence, fixtureErr, 0, 0, 0)
					initOldReads(t, evidence, row.gets, row.gets)
					initReleased(t, o)
					initCharged(t, before, after)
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
			evidence, fixtureErr := initCounted(s, o, SelectedDamageStartupPullEIO, 2, generation, func() { r = initRun(t, s, o, 0, 1, q.run) })
			r.require(t, CommitTruthOld, 1, false)
			treeNativeError(t, readErr, operationPrefixPage, "IO", 5, "error 5", nil)
			if row.joined {
				initJoined(t, r.err, returned, readErr)
			} else if !sameError(r.err, readErr) {
				t.Fatalf("recorded read failure = %v, want the one object %v", r.err, readErr)
			}
			initTerminalNext(t, s, o, initNextView, CommitTruthOld, r.err)
			initNative(t, evidence.SelectedDamageEvidence, fixtureErr, 0, 0, 0)
			if evidence.OldPulls[2] != 1 || evidence.Faults != 1 || page.Rows != nil || page.Stop != 0 {
				t.Fatalf("generation page pulls=%d faults=%d page=%+v, want 1/1/zero", evidence.OldPulls[2], evidence.Faults, page)
			}
			evidence.OldPulls[2] = 0
			initOneCensus(t, evidence)
			q.requireOnce(t, 0)
			initReleased(t, o)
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
	joined, ok := err.(interface{ Unwrap() []error }) // Require the direct join, not a wrapped one.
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
			initReleased(t, o)
			if s.canonicalOwnerVerified {
				t.Fatal("drifted plan verified the handle")
			}
			planned, _, _ := initStore(t, 7)
			var planner initResult
			var plan TreeOperationV1
			drift, driftErr = FixtureWriteSnapshotDrift(planned, 0, key, func() { planner, plan = initPlannerRun(t, planned, o, 1) })
			planner.require(t, CommitTruthOld, 1, true)
			if driftErr != nil || drift != 1 {
				t.Fatalf("planner run drift=%d error=%v, want 1", drift, driftErr)
			}
			initPlannerPlan(t, plan, initRows(t, id, 1))
		})
	}
}

// initMain stands beside the ranks 0 to 8 for the unnamed main table, which holds the nine table names.
const initMain uint8 = 9

// initTable names one table in a subtest: table-0 to table-8 by rank, or table-main.
func initTable(rank uint8) string {
	if rank == initMain {
		return "table-main"
	}
	return fmt.Sprintf("table-%d", rank)
}

// initNoise is the 40-byte key of a row that no part of an initialization names.
func initNoise() []byte { return bytes.Repeat([]byte{0xf0}, 40) }

// initLastName is the name row that a complete catalog comparison reads last.
func initLastName() []byte { return []byte("tree-node-v1") }

// initFault arms one large-image fixture mode around run on s, or on main, whose rank 0 is the main table of the same environment.
type initFault = func(s, main *Store, run func()) (fixtureLargeEvidence, error)

// initNoiseFault adds the unnamed row to one table at the point of the mode.
func initNoiseFault(mode uint32, rank uint8) initFault {
	return func(s, main *Store, run func()) (fixtureLargeEvidence, error) {
		if rank == initMain {
			return fixtureLargeFault(main, mode, 0, initNoise(), run)
		}
		return fixtureLargeFault(s, mode, rank, initNoise(), run)
	}
}

// initNameFault fails the read of the last catalog name at the point of the mode.
func initNameFault(mode uint32) initFault {
	return func(_, main *Store, run func()) (fixtureLargeEvidence, error) {
		return fixtureLargeFault(main, mode, 0, initLastName(), run)
	}
}

// initLateNameFault fails the read of the last catalog name in the writer once its first row is written.
func initLateNameFault(s, main *Store, run func()) (ev fixtureLargeEvidence, err error) {
	_, tipErr := fixtureTipCursor(s, 1, 999, 0, 0, func() { ev, err = fixtureImageLateV1(main, 13, initLastName(), run) })
	return ev, errors.Join(tipErr, err)
}

// initChanged arms one row change, a deletion without a value, that fault applies at the point of its mode: before the writer
// begins, after its first write, or between the commit attempt and the strict read.
func initChanged(s *Store, rank uint8, key, value []byte, fault func() (fixtureLargeEvidence, error)) (ev fixtureLargeEvidence, err error) {
	target := &Store{env: s.env, dbis: s.dbis}
	target.dbis[2] = s.dbis[rank]
	_, tipErr := fixtureTipCursor(target, 1, 999, 0, 0, func() {
		if err = fixtureTipDrift(key, value, value != nil); err == nil {
			ev, err = fault()
		}
	})
	return ev, errors.Join(tipErr, err)
}

// initChangedControl changes the value of control row 03 at the point of the mode and fails the writer's next read of the last
// catalog name, so a refusal by the row comparison shows that it came before the catalog comparison.
func initChangedControl(mode uint32) initFault {
	return func(s, main *Store, run func()) (fixtureLargeEvidence, error) {
		return initChanged(s, 0, []byte{3}, []byte{0x7f}, func() (fixtureLargeEvidence, error) {
			return fixtureImageLateV1(main, mode, initLastName(), run)
		})
	}
}

// initCrossedChange sets one row after a commit attempt, applied in mode 3 and without effect in mode 7.
func initCrossedChange(mode uint32, rank uint8, key, value []byte) initFault {
	return func(s, main *Store, run func()) (fixtureLargeEvidence, error) {
		target, targetRank := s, rank
		if rank == initMain {
			target, targetRank = main, 0
		}
		return initChanged(target, targetRank, key, value, func() (fixtureLargeEvidence, error) {
			return fixtureLargeFault(target, mode, targetRank, key, run)
		})
	}
}

// initSeedNoise commits count unnamed meta rows while the Store operation that runs qualify is still open.
func initSeedNoise(s *Store, count int) error {
	target := &Store{env: s.env, dbis: s.dbis}
	for i := range count {
		err := fixtureSeedPrefixRawRow(target, TreeSchemaV1DBIs()[0], append(initNoise(), byte(i)), []byte{0x7f})
		if err != nil {
			return err
		}
	}
	return nil
}

// initLagCounter is the key of the LAG counter row.
func initLagCounter() []byte { return []byte{0x10, 0, 0, 0, 0, 0, 0, 0, 2} }

// initDeletedCounter deletes the LAG counter after an applied commit, then fails the strict read of the last catalog name.
func initDeletedCounter(s, main *Store, run func()) (fixtureLargeEvidence, error) {
	return initChanged(s, 0, initLagCounter(), nil, func() (fixtureLargeEvidence, error) {
		return fixtureLargeFault(main, 8, 0, initLastName(), run)
	})
}

// initFaultReads is the native evidence of one call with one large-image fixture mode armed.
type initFaultReads struct {
	SelectedDamageEvidence
	large  fixtureLargeEvidence
	writes uint64
	err    error
}

func initFaulted(t *testing.T, s *Store, o *OperationReservationOwner, fault initFault, run func()) initFaultReads {
	t.Helper()
	main := tiCatalogArmV1(t, s)
	var got initFaultReads
	var largeErr, damageErr error
	pairs, pairErr := FixturePairReadObservation(s, func(uint32) {}, func() {
		got.SelectedDamageEvidence, damageErr = initDamage(s, o, SelectedDamageProbeOnly, []byte{2}, func() {
			got.large, largeErr = fault(s, main, run)
		})
	})
	got.writes, got.err = pairs.Writes, errors.Join(pairErr, damageErr, largeErr)
	return got
}

// requireFault compares the rows put by the call, the reads failed, the commit attempts seen by the large-image fixture and
// the rows it changed.
func (r initFaultReads) requireFault(t *testing.T, writes uint64, gets, commits, drift uint32) {
	t.Helper()
	if r.err != nil || r.writes != writes || r.large.gets != gets || r.large.commits != commits || r.large.drift != drift {
		t.Fatalf("writes=%d fault=%+v err=%v, want writes %d, failed reads %d, commits %d, changed rows %d", r.writes, r.large, r.err, writes, gets, commits, drift)
	}
}

type initWriterRow struct {
	name     string
	fault    initFault
	stage    UpdateStage
	mismatch string // diagnostic of a measured difference; empty for the failed catalog read
	writes   uint64
	gets     uint32 // failed catalog reads
	drift    uint32 // rows changed by the fault
	durable  bool   // the changed or added rows are committed before the writer begins
	added    int    // unnamed meta rows that qualify commits
}

func initWriterImage(t *testing.T) {
	const before, final = "OLD/write snapshot mismatch", "final update image mismatch"
	rows := []initWriterRow{
		{"before-write/catalog-read", initNameFault(34), 1, "", 0, 1, 0, false, 0},
		{"after-write/catalog-read", initLateNameFault, 2, "", 5, 1, 0, false, 0},
		{"before-write/changed-control", initChangedControl(14), 1, before, 0, 0, 1, true, 0},
		{"after-write/changed-control", initChangedControl(13), 2, final, 5, 0, 1, false, 0},
		// Three controls and five added rows have the row count of the finished pair. The armed key is not read.
		{"before-write/added-rows", initNoiseFault(34, initMain), 1, before, 0, 0, 0, true, 5},
	}
	for rank := range initMain + 1 {
		rows = append(rows,
			initWriterRow{"before-write/" + initTable(rank), initNoiseFault(14, rank), 1, before, 0, 0, 1, true, 0},
			initWriterRow{"after-write/" + initTable(rank), initNoiseFault(13, rank), 2, final, 5, 0, 1, false, 0})
	}
	for _, row := range rows {
		for _, next := range []string{initNextView, initNextUpdate} {
			t.Run(row.name+"/"+next, func(t *testing.T) { initWriterImageCase(t, row, next) })
		}
	}
}

func initWriterImageCase(t *testing.T, row initWriterRow, next string) {
	s, path, id := initStore(t, 7)
	o := reservationOwner(t, specRMin)
	q := &initQualifier{owner: o, act: func(*Reader) error { return initSeedNoise(s, row.added) }}
	var r initResult
	got := initFaulted(t, s, o, row.fault, func() { r = initRun(t, s, o, 0, 1, q.run) })
	r.require(t, CommitTruthOld, row.stage, true)
	if row.mismatch != "" {
		treeNativeError(t, r.err, operationUpdate, EngineStateMismatch, -30779, row.mismatch, nil)
	} else {
		treeNativeError(t, r.err, operationUpdate, EngineIO, 5, "error 5", nil)
	}
	initTerminalNext(t, s, o, next, CommitTruthOld, r.err)
	if s.canonicalOwnerVerified {
		t.Fatal("refused writer verified the handle")
	}
	initNative(t, got.SelectedDamageEvidence, got.err, 1, 0, 0)
	got.requireFault(t, row.writes, row.gets, 0, row.drift)
	q.requireOnce(t, 0)
	initReleased(t, o)
	if !row.durable {
		initReopened(t, s, path, id, initControls(initRows(t, id, 1)))
	}
}

type initStrictRow struct {
	name        string
	fault       initFault
	failed      bool   // the last catalog read fails
	reads       uint64 // strict point reads that reached the engine
	gets, drift uint32
}

// initStrictImage crosses a commit and changes the durable image or fails a catalog read before the strict comparison.
func initStrictImage(t *testing.T) {
	rows := []initStrictRow{
		{"applied/changed-counter", initCrossedChange(3, 0, initLagCounter(), append(make([]byte, 15), 1)), false, 22, 0, 1},
		{"applied/changed-control", initCrossedChange(3, 0, []byte{3}, bytes.Repeat([]byte{0x5a}, 32)), false, 22, 0, 1},
		{"unapplied/changed-control", initCrossedChange(7, 0, []byte{3}, bytes.Repeat([]byte{0x5a}, 32)), false, 22, 0, 1},
		{"applied/" + initTable(initMain), initNoiseFault(6, initMain), false, 22, 0, 1},
		{"applied/catalog-read", initNameFault(8), true, 21, 1, 0},
		{"applied/catalog-read-without-counter", initDeletedCounter, true, 21, 1, 1},
	}
	for rank := range initMain {
		rows = append(rows, initStrictRow{"applied/" + initTable(rank), initNoiseFault(3, rank), false, 22, 0, 1})
	}
	for _, rank := range []uint8{0, 2, 8, initMain} {
		rows = append(rows, initStrictRow{"unapplied/" + initTable(rank), initCrossedChange(7, rank, initNoise(), []byte{0x7f}), false, 22, 0, 1})
	}
	for _, row := range rows {
		for _, next := range []string{initNextView, initNextUpdate} {
			t.Run(row.name+"/"+next, func(t *testing.T) { initStrictImageCase(t, row, next) })
		}
	}
}

func initStrictImageCase(t *testing.T, row initStrictRow, next string) {
	s, _, _ := initStore(t, 7)
	o := reservationOwner(t, specRMin)
	q := &initQualifier{owner: o}
	var r initResult
	got := initFaulted(t, s, o, row.fault, func() { r = initRun(t, s, o, 0, 1, q.run) })
	r.require(t, CommitTruthUnknown, 3, true)
	initCommitError(t, r.err, CommitTruthUnknown, row.failed)
	initTerminalNext(t, s, o, next, CommitTruthUnknown, r.err)
	if s.canonicalOwnerVerified {
		t.Fatal("unknown durable image verified the handle")
	}
	initNative(t, got.SelectedDamageEvidence, got.err, 1, 0, 1)
	if got.ReadGets != row.reads {
		t.Fatalf("strict reads = %d, want %d", got.ReadGets, row.reads)
	}
	got.requireFault(t, 5, row.gets, 1, row.drift)
	q.requireOnce(t, 0)
	initReleased(t, o)
}

// initStrictCounts deletes the LAG counter after an applied commit, so neither hypothesis holds, and fails the count of the last
// table on the strict read in a child process built with that fault.
func initStrictCounts(t *testing.T) {
	const child = "RUBIN_TEST_INITIAL_STRICT_COUNTS"
	if os.Getenv(child) != "1" {
		const stat = "int(C.mdbx_dbi_stat(txn, dbi, &stat, C.size_t(unsafe.Sizeof(stat))))"
		tiNativeOverlayV1(t, child, "func treeFamilyCountsV1(", stat, `func() int {
			rc := `+stat+`
			if expectedMeta == 0 && rank == 8 && !old && !next && rc == codeSuccess {
				println("native-result-injected")
				return codeEIO
			}
			return rc
		}()`)
		return
	}
	initStrictImageCase(t, initStrictRow{"", initCrossedChange(3, 0, initLagCounter(), nil), true, 13, 0, 1}, initNextView)
}

// initStrictAddedRows adds five meta rows after a commit attempt that applied nothing and before the strict read, in a child
// process built with that step. The store then has the row count of the finished pair and the rows of the empty one.
func initStrictAddedRows(t *testing.T) {
	const child = "RUBIN_TEST_INITIAL_STRICT_ROWS"
	if os.Getenv(child) != "1" {
		const begin = "begun := C.rubin_mdbx_txn_begin(env, C.MDBX_TXN_RDONLY)"
		tiNativeOverlayV1(t, child, "func updateNativeReadback(", begin, `for i := range 5 {
			err := fixtureSeedPrefixRawRow(&Store{env: env, dbis: dbis}, TreeSchemaV1DBIs()[0], []byte{0xf0, byte(i)}, []byte{0x7f})
			if err != nil {
				panic(err)
			}
		}
		println("native-result-injected")
		`+begin)
		return
	}
	s, _, _ := initStore(t, 7)
	o := reservationOwner(t, specRMin)
	q := &initQualifier{owner: o}
	var r initResult
	evidence, fixtureErr := initDamage(s, o, SelectedDamageCommitOld, []byte{2}, func() { r = initRun(t, s, o, 0, 1, q.run) })
	r.require(t, CommitTruthUnknown, 3, true)
	initCommitError(t, r.err, CommitTruthUnknown, false)
	initTerminalNext(t, s, o, initNextView, CommitTruthUnknown, r.err)
	initTerminalNext(t, s, o, initNextUpdate, CommitTruthUnknown, r.err)
	if s.canonicalOwnerVerified {
		t.Fatal("unknown durable image verified the handle")
	}
	initNative(t, evidence, fixtureErr, 1, 1, 1)
	if evidence.ReadGets != 22 {
		t.Fatalf("strict reads = %d, want 22", evidence.ReadGets)
	}
	q.requireOnce(t, 0)
	initReleased(t, o)
}

// initPlanBesideHeld prints the plan members at the return of the planner inside the real method in a child process, on both
// profiles beside the largest held amount that still funds the call.
func initPlanBesideHeld(t *testing.T) {
	const child, prefix = "RUBIN_TEST_INITIAL_PLAN", "initial-plan "
	if os.Getenv(child) == "1" {
		for _, profile := range []StorageProfileV1{1, 2} {
			s, _, _ := initStore(t, 7)
			r := initRun(t, s, reservationOwner(t, specRMin), specLaneMax-initTotal, profile, func(*Reader, uint64) error { return nil })
			r.require(t, CommitTruthNew, 3, true)
			mustEnvironment(t, r.err)
		}
		return
	}
	const file, site = "tree_initialization_cgo.go", "\treturn op, err\n"
	raw, err := os.ReadFile(file)
	mustEnvironment(t, err)
	if bytes.Count(raw, []byte(site)) != 1 {
		t.Fatal("missing or ambiguous planner return")
	}
	probe := `	println("initial-plan", op.Pair.PrepaidReadBytes, op.Pair.exactEmpty, len(op.Pair.Mutations), len(op.Pair.Consulted))` + "\n" + site
	output := tiOverlayOutputV1(t, child, file, bytes.Replace(raw, []byte(site), []byte(probe), 1), "-tags=rubin_mdbx_fixture")
	var got []string
	for line := range strings.Lines(string(output)) {
		if strings.HasPrefix(line, prefix) {
			got = append(got, strings.TrimSpace(line))
		}
	}
	const want = "initial-plan 152505839 true 5 3"
	if !slices.Equal(got, []string{want, want}) {
		t.Fatalf("plans of the real calls = %q, want %q on both profiles", got, want)
	}
}

// initGenericImage adds the unnamed row at the three points of a generic operation with the same Pair, which compares its
// own rows only.
func initGenericImage(t *testing.T) {
	for _, mode := range []uint32{14, 13, 3} {
		t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
			s, _, id := initStore(t, 7)
			o := reservationOwner(t, specRMin)
			var r tsResult
			got := initFaulted(t, s, o, initNoiseFault(mode, 2), func() { r = initGenericRun(t, s, o, initRows(t, id, 1)) })
			r.tuple(t, CommitTruthNew, 3, -1)
			initCommitError(t, r.err, CommitTruthNew, false)
			initTerminalNext(t, s, o, initNextView, CommitTruthNew, r.err)
			if s.canonicalOwnerVerified {
				t.Fatal("generic operation verified the handle")
			}
			initNative(t, got.SelectedDamageEvidence, got.err, 1, 0, 1)
			if got.ReadGets != 13 {
				t.Fatalf("generic strict reads = %d, want 13", got.ReadGets)
			}
			got.requireFault(t, 5, 0, 1, 1)
			initReleased(t, o)
		})
	}
}

// initDirectCommit returns err only when it is itself a non-nil CommitError.
func initDirectCommit(err error) (*CommitError, bool) {
	var commit *CommitError
	ok := reflect.TypeOf(err) == reflect.TypeFor[*CommitError]() && errors.As(err, &commit)
	return commit, ok && commit != nil
}

// initCommitError requires the injected commit refusal and, with readFault, one strict-read IO cause beside it.
func initCommitError(t *testing.T, err error, truth CommitTruth, readFault bool) {
	t.Helper()
	commit, ok := initDirectCommit(err)
	if !ok || commit.Truth != truth {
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
		{"commit-old", SelectedDamageCommitOld, 2, CommitTruthOld, 3, "", 0, false, 1, 22},
		{"commit-new", SelectedDamageCommitNew, 2, CommitTruthNew, 3, "", 0, false, 1, 22},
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
	initReleased(t, o)
	switch row.truth {
	case CommitTruthOld:
		initReopened(t, s, path, id, initControls(rows))
	case CommitTruthNew:
		initReopened(t, s, path, id, rows)
	case CommitTruthUnknown: // The durable image is not established.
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
					first = initGenericRun(t, s, o, rows)
				})
				first.tuple(t, CommitTruthNew, 3, -1)
				initCommitError(t, first.err, CommitTruthNew, false)
				q := &initQualifier{owner: o}
				r, charging, charged := initObserved(t, s, o, prehold, 1, q.run)
				r.require(t, CommitTruthNew, 1, false)
				if q.calls != 0 || !sameError(r.err, first.err) {
					t.Fatalf("cached terminal qualified %d times with %v, want %v", q.calls, r.err, first.err)
				}
				initTerminalNext(t, s, o, initNextView, CommitTruthNew, first.err)
				if s.canonicalOwnerVerified != own {
					t.Fatalf("cached terminal verification = %v, want %v", s.canonicalOwnerVerified, own)
				}
				initReleased(t, o)
				initCharged(t, charging, charged)
				refused, before, after := initObserved(t, s, o, prehold, 0, q.run)
				refused.require(t, CommitTruthOld, 1, false)
				treeNativeError(t, refused.err, operationUpdate, EngineInvalidInput, 22, "invalid initialization profile", nil)
				initTerminalNext(t, s, o, initNextView, CommitTruthNew, first.err)
				initUnchanged(t, before, after)
				mustEnvironment(t, fixtureErr)
				initReopened(t, s, path, id, rows)
			})
		}
	}
}

func initCleanup(t *testing.T) {
	for _, outcome := range []string{"success", "stop", "panic", "Goexit"} {
		for _, mode := range []uint32{0, 9, 10} {
			t.Run(fmt.Sprintf("%s/mode-%d", outcome, mode), func(t *testing.T) { initCleanupCase(t, outcome, mode) })
		}
	}
}

// initCleanupAct ends qualification by the named outcome.
func initCleanupAct(outcome string, stop error, marker any) func(*Reader) error {
	return func(*Reader) error {
		switch outcome {
		case "stop":
			return stop
		case "panic":
			panic(marker)
		case "Goexit":
			runtime.Goexit()
		}
		return nil
	}
}

func initCleanupCase(t *testing.T, outcome string, mode uint32) {
	s, path, id := initStore(t, 7)
	tiReleaseRetained(t, s)
	rows := initRows(t, id, 1)
	o := reservationOwner(t, specRMin)
	verified := outcome == "success"
	stop, marker := errors.New("cleanup stop"), &struct{ value int }{1}
	q := &initQualifier{owner: o, act: initCleanupAct(outcome, stop, marker)}
	var state string
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		return a.WithReservation(initSmall, func() error {
			var exit initExit
			actual, _, fixtureErr := FixtureStartupCleanup(s, mode, false, func() {
				exit = initJoin(func() initResult { return initInvoke(s, a, 1, q.run) })
			})
			state = actual
			initCleanupResult(t, exit, outcome, mode, stop, marker)
			if mode == 0 {
				initFirstView(t, s, verified)
			} else {
				initCleanupTerminal(t, s, exit, mode)
			}
			mustEnvironment(t, fixtureErr)
			initLive(t, o, initSmall)
			return a.WithReservation(specLaneMax-initSmall, func() error { return nil })
		})
	}))
	q.requireOnce(t, initSmall)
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
	commit, ok := initDirectCommit(r.err)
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
		joined, ok := err.(interface{ Unwrap() []error }) // Require the direct join, not a wrapped one.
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
