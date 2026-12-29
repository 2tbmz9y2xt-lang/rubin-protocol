//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// The lane ceiling LANE_MAX is 154611183 bytes (RUBIN_COMPACT_BLOCKS.md Section 10).
const (
	initGrant   uint64 = 153558511 // LANE_MAX less the 1052672 bytes left outside the grant.
	initPrepaid uint64 = 152505839 // initGrant less the 1052672 bytes of the original Pair and other live caller data.
	initTotal   uint64 = 153559700 // initGrant plus the 1189-byte owned plan copy.
	initDeny    uint64 = 1052673   // One byte above the lane remainder beside initGrant.
	initSmall   uint64 = 77        // An unrelated prior hold that leaves room for initTotal.
)

var (
	initChain   = [32]byte{0xc1, 0x02, 31: 0x1c}
	initGenesis = [32]byte{0x9e, 0x03, 31: 0xe9}
)

type initResult struct {
	tsResult
	handed bool
}

func (r initResult) require(t *testing.T, truth CommitTruth, stage UpdateStage, handed bool) {
	t.Helper()
	if r.truth != truth || r.stage != stage || r.index != -1 || r.handed != handed {
		t.Fatalf("initialization result = (%d,%d,%d,%v,%v), want (%d,%d,-1,%v)", r.truth, r.stage, r.index, r.handed, r.err, truth, stage, handed)
	}
}

func initInvoke(s *Store, a *OperationAccount, profile StorageProfileV1, qualify func(*Reader, uint64) error) initResult {
	var r initResult
	r.truth, r.stage, r.index, r.handed, r.err = s.InitializeTreePairV1(a, profile, initChain, initGenesis, qualify)
	return r
}

// initRun is one initialization on a fresh lane account that already holds prehold bytes. Callers make their next public
// Store call before initReleased reads the grants.
func initRun(t *testing.T, s *Store, o *OperationReservationOwner, prehold uint64, profile StorageProfileV1, qualify func(*Reader, uint64) error) initResult {
	t.Helper()
	var r initResult
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		return a.WithReservation(prehold, func() error { r = initInvoke(s, a, profile, qualify); return nil })
	}))
	return r
}

// initLive compares the live aggregate with the holds that are still open.
func initLive(t *testing.T, o *OperationReservationOwner, want uint64) {
	t.Helper()
	if got := reservationLive(o); got != want {
		t.Fatalf("live after initialization = %d, want %d", got, want)
	}
}

func initReleased(t *testing.T, o *OperationReservationOwner) { t.Helper(); initLive(t, o, 0) }

// initUnchanged compares account states taken directly before and directly after one refused call. A charge that was
// taken and returned stays visible there on an account without an earlier positive charge.
func initUnchanged[T comparable](t *testing.T, before, after T) {
	t.Helper()
	if before != after {
		t.Fatalf("refused call changed the account state from %+v to %+v", before, after)
	}
}

// initQualifier records its one synchronous call and the permission of its Reader; act supplies the returned error.
type initQualifier struct {
	owner       *OperationReservationOwner
	act         func(*Reader) error
	calls       int
	bound, live uint64
	reader      *Reader
	permission  error
}

func (q *initQualifier) run(r *Reader, bound uint64) error {
	q.calls++
	q.bound, q.live, q.reader, q.permission = bound, reservationLive(q.owner), r, r.RequireCanonicalOwnerVerificationV1()
	if q.act == nil {
		return nil
	}
	return q.act(r)
}

// requireOnce checks one call under the live grant beside base held bytes, the refused permission of its Reader and the Reader's expiry.
func (q *initQualifier) requireOnce(t *testing.T, base uint64) {
	t.Helper()
	if q.calls != 1 || q.bound != initGrant || q.live != base+initGrant {
		t.Fatalf("qualification calls/bound/live = %d/%d/%d, want 1/%d/%d", q.calls, q.bound, q.live, initGrant, base+initGrant)
	}
	treeNativeError(t, q.permission, operationGet, EngineInvalidInput, 22, "canonical owner index is not verified", nil)
	tsExpiredReader(t, q.reader)
}

func initStore(t *testing.T, first byte) (*Store, string, [32]byte) {
	t.Helper()
	path, id := filepath.Join(t.TempDir(), "db"), [32]byte{first}
	s, err := CreateTreeV1(path, environmentConfig(), id)
	mustEnvironment(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s, path, id
}

type initRow struct{ key, value []byte }

// initRows is the complete eight-row meta image in key order: controls 00, 01, 03, authority 02, the generation
// counters and the generation root bindings, written out from the storage layout.
func initRows(t *testing.T, id [32]byte, profile StorageProfileV1) []initRow {
	t.Helper()
	const zero8, one8, two8, three8 = "0000000000000000", "0000000000000001", "0000000000000002", "0000000000000003"
	const emptyDigest = "0a978e2cf0e03934b2ec7c369b301f8f3a687aed501227a7af76730a8e64f8bb"
	authority := mustCodecHex(t, fmt.Sprintf("0100%s%s0000002801%02x%s%s%s%s0101000000000000000000", two8, zero8, uint8(profile), zero8, zero8, one8, three8))
	root := mustCodecHex(t, fmt.Sprintf("01%x01%x%x00%s0001", id, initChain, initGenesis, emptyDigest))
	if len(authority) != 67 || len(root) != 133 {
		t.Fatalf("literal widths %d/%d, want 67/133", len(authority), len(root))
	}
	return []initRow{
		{[]byte{0}, []byte{0, 0, 0, 3}},
		{[]byte{1}, mustConfigBytes(t, environmentConfig())},
		{[]byte{2}, authority},
		{[]byte{3}, id[:]},
		{mustCodecHex(t, "10"+one8), make([]byte, 16)},
		{mustCodecHex(t, "10"+two8), make([]byte, 16)},
		{mustCodecHex(t, "11"+one8), root},
		{mustCodecHex(t, "11"+two8), bytes.Clone(root)},
	}
}

func initControls(rows []initRow) []initRow { return []initRow{rows[0], rows[1], rows[3]} }

// initPair is the five-row Pair of rows with the three control keys consulted.
func initPair(rows []initRow, prepaid uint64) TreePairV1 {
	meta := DBI{Name: "meta-v1"}
	pair := TreePairV1{PrepaidReadBytes: prepaid}
	for _, i := range []int{2, 4, 5, 6, 7} {
		pair.Mutations = append(pair.Mutations, Mutation{DBI: meta, Key: rows[i].key, AfterKind: 2, Literal: rows[i].value})
	}
	for _, row := range initControls(rows) {
		pair.Consulted = append(pair.Consulted, ConsultedRow{DBI: meta, Key: row.key})
	}
	return pair
}

// initGenericRun hands the five-row Pair of rows to the generic entry on a fresh lane account, with the prepaid bytes of an
// initialization under the same held grant, and requires one callback. Unlike an initialization it does not bind the plan
// to the exact-empty store.
func initGenericRun(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow) tsResult {
	t.Helper()
	return initGenericFunded(t, s, o, rows, initGrant, initPrepaid)
}

// initGenericFunded is initGenericRun with the given held grant and declared prepaid bytes.
func initGenericFunded(t *testing.T, s *Store, o *OperationReservationOwner, rows []initRow, grant, prepaid uint64) tsResult {
	t.Helper()
	var r tsResult
	calls := 0
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		return a.WithReservation(grant, func() error {
			r = tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) {
				calls++
				return TreeOperationV1{Pair: initPair(rows, prepaid)}, nil
			})
			return nil
		})
	}))
	if calls != 1 {
		t.Fatalf("generic callbacks = %d, want 1", calls)
	}
	return r
}

// initPlannerRun calls the planner from the one callback of the generic entry on a Store of its own, under the same grant, and
// records what the planner returns there. Its call holds the admitted account by value like the call of InitializeTreePairV1, so
// a plan that depends on the account differs here too. It is another run and does not show the plan handed over by that method.
func initPlannerRun(t *testing.T, s *Store, o *OperationReservationOwner, profile StorageProfileV1) (initResult, TreeOperationV1) {
	t.Helper()
	call := &treeInitialCallV1{profile: profile, chainID: initChain, genesisHash: initGenesis, qualify: func(*Reader, uint64) error { return nil }}
	var r initResult
	var plan TreeOperationV1
	calls := 0
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		admitted := *a
		call.account = &admitted
		return a.WithReservation(initGrant, func() error {
			r.tsResult = tsInvoke(s, a, func(reader *Reader) (TreeOperationV1, error) {
				calls++
				op, err := call.planV1(reader)
				plan = op
				return op, err
			})
			return nil
		})
	}))
	if calls != 1 {
		t.Fatalf("planner callbacks = %d, want 1", calls)
	}
	r.handed = call.handed
	return r, plan
}

// initPlannerPlan compares the Pair members of a planner result with the independent Pair, requires its exact-empty binding
// and the zero value of the remaining members of the operation and its Pair.
func initPlannerPlan(t *testing.T, plan TreeOperationV1, rows []initRow) {
	t.Helper()
	want, rest := initPair(rows, initPrepaid), plan
	if !reflect.DeepEqual(plan.Pair.Mutations, want.Mutations) || !reflect.DeepEqual(plan.Pair.Consulted, want.Consulted) || plan.Pair.PrepaidReadBytes != want.PrepaidReadBytes || !plan.Pair.exactEmpty {
		t.Fatalf("planner Pair %+v, want %+v bound to the exact-empty store", plan.Pair, want)
	}
	rest.Pair.Mutations, rest.Pair.Consulted, rest.Pair.PrepaidReadBytes, rest.Pair.exactEmpty = nil, nil, 0, false
	if !reflect.ValueOf(rest).IsZero() {
		t.Fatalf("planner result sets members beside the Pair rows, prepaid bytes and binding: %+v", rest)
	}
}

func initGuard(t *testing.T, r *Reader, verified bool) {
	t.Helper()
	err := r.RequireCanonicalOwnerVerificationV1()
	if !verified {
		treeNativeError(t, err, operationGet, EngineInvalidInput, 22, "canonical owner index is not verified", nil)
		return
	}
	if err != nil {
		t.Fatalf("canonical-owner verification: %v", err)
	}
}

// initFirstView makes View the next public call and checks the permission its Reader captured.
func initFirstView(t *testing.T, s *Store, verified bool) {
	t.Helper()
	calls := 0
	mustEnvironment(t, s.View(func(r *Reader) error { calls++; initGuard(t, r, verified); return nil }))
	if calls != 1 {
		t.Fatalf("View callbacks = %d, want 1", calls)
	}
}

// initImage checks the meta rows by value and by count, and zero entries in the eight other families.
func initImage(t *testing.T, s *Store, rows []initRow) {
	t.Helper()
	mustEnvironment(t, s.View(func(r *Reader) error {
		for _, row := range rows {
			value, present, err := r.Get(DBI{Name: "meta-v1"}, row.key)
			if err != nil || !present || !bytes.Equal(value, row.value) {
				t.Fatalf("meta row %x present=%v err=%v width=%d, want width %d", row.key, present, err, len(value), len(row.value))
			}
		}
		return nil
	}))
	inspection, err := s.Inspect()
	mustEnvironment(t, err)
	for rank, dbi := range inspection.DBIs {
		want := uint64(0)
		if rank == 0 {
			want = uint64(len(rows))
		}
		if dbi.Entries != want {
			t.Fatalf("family %d entries = %d, want %d", rank, dbi.Entries, want)
		}
	}
}

// initVerifiedImage makes View the next public call: permission, both typed bindings, authority, then the raw image.
func initVerifiedImage(t *testing.T, s *Store, id [32]byte, profile StorageProfileV1, rows []initRow) {
	t.Helper()
	root := RootBindingV1{DatabaseID: id, CommitmentVersion: 1, ChainID: initChain, GenesisHash: initGenesis, Assurance: TreeAssuranceV1{Kind: 1}}
	copy(root.RootDigest[:], rows[6].value[99:131])
	authority := TreeAuthorityV1{LagGenerationID: 2, Authority: StorageAuthorityV1{Version: 1, ActiveProfile: profile, ActiveGenerationID: 1, NextGenerationID: 3, Phase: 1, Lifecycle: 1}}
	mustEnvironment(t, s.View(func(r *Reader) error {
		initGuard(t, r, true)
		for _, generation := range []uint64{1, 2} {
			got, present, err := r.ReadTreeRootBindingV1(generation)
			if err != nil || !present || got != root {
				t.Fatalf("root binding %d = %+v/%v/%v, want %+v", generation, got, present, err, root)
			}
		}
		got, present, err := r.ReadTreeAuthorityV1()
		if err != nil || !present || !reflect.DeepEqual(got, authority) {
			t.Fatalf("authority = %+v/%v/%v, want %+v", got, present, err, authority)
		}
		return nil
	}))
	initImage(t, s, rows)
}

// initReopened closes an open handle, opens the path again and requires an unverified handle over exactly rows.
func initReopened(t *testing.T, s *Store, path string, id [32]byte, rows []initRow) {
	t.Helper()
	if s.state == storeOPEN {
		mustEnvironment(t, s.Close())
	}
	opened, err := OpenTreeV1(path, environmentConfig(), id)
	mustEnvironment(t, err)
	t.Cleanup(func() { _ = opened.Close() })
	initFirstView(t, opened, false)
	initImage(t, opened, rows)
	mustEnvironment(t, opened.Close())
}

// initSucceeds initializes s on the still open account and requires the verified handle at once.
func initSucceeds(t *testing.T, s *Store, a *OperationAccount) {
	t.Helper()
	r := initInvoke(s, a, StorageProfilePrunedV1, func(*Reader, uint64) error { return nil })
	r.require(t, CommitTruthNew, 3, true)
	mustEnvironment(t, r.err)
	initFirstView(t, s, true)
}

func TestTreeInitialPairV1(t *testing.T) {
	t.Run("pruned-first-use", func(t *testing.T) { initFirstUse(t, 7, 1) })
	t.Run("archive-first-use", func(t *testing.T) { initFirstUse(t, 8, 2) })
	t.Run("generic-pair-stays-unverified", initGenericPair)
	t.Run("input-refusal", initInputRefusals)
	t.Run("busy-view", initBusyView)
	t.Run("legacy-format", initLegacyFormat)
	t.Run("qualifier-error", initQualifierErrors)
	t.Run("account-overwritten", initAccountOverwritten)
	t.Run("reentrant-entries", initReentrantEntries)
	t.Run("join-timeout", initJoinTimeout)
}

func initFirstUse(t *testing.T, first byte, profile StorageProfileV1) {
	s, path, id := initStore(t, first)
	rows := initRows(t, id, profile)
	initFirstView(t, s, false)
	initImage(t, s, initControls(rows))
	o := reservationOwner(t, specRMin)
	q := &initQualifier{owner: o}
	r := initRun(t, s, o, 0, profile, q.run)
	r.require(t, CommitTruthNew, 3, true)
	mustEnvironment(t, r.err)
	initVerifiedImage(t, s, id, profile, rows)
	q.requireOnce(t, 0)
	initReleased(t, o)
	planned, _, _ := initStore(t, first)
	planner, plan := initPlannerRun(t, planned, o, profile)
	planner.require(t, CommitTruthNew, 3, true)
	mustEnvironment(t, planner.err)
	initPlannerPlan(t, plan, rows)
	initReopened(t, s, path, id, rows)
}

// initGenericPair commits the same Pair through the generic entry, first funded like an initialization, then by the engine alone.
func initGenericPair(t *testing.T) {
	for _, funding := range []struct{ grant, prepaid uint64 }{{initGrant, initPrepaid}, {0, 0}} {
		s, path, id := initStore(t, 7)
		rows := initRows(t, id, StorageProfilePrunedV1)
		o := reservationOwner(t, specRMin)
		r := initGenericFunded(t, s, o, rows, funding.grant, funding.prepaid)
		r.tuple(t, CommitTruthNew, 3, -1)
		mustEnvironment(t, r.err)
		initFirstView(t, s, false)
		initReleased(t, o)
		initReopened(t, s, path, id, rows)
	}
}

type (
	initAccounts  struct{ lane, tree, closedLane, closedTree *OperationAccount }
	initQualify   = func(*Reader, uint64) error
	initInputCase struct {
		name, diagnostic string
		run              func(*Store, initAccounts, initQualify) initResult
	}
)

// states reads the two open and the two closed accounts.
func (a initAccounts) states() [4]precheckStateV1 {
	return [4]precheckStateV1{precheckSnapshotV1(a.lane), precheckSnapshotV1(a.tree), precheckSnapshotV1(a.closedLane), precheckSnapshotV1(a.closedTree)}
}

// initInputCases names the refusal that wins first; cases with two or more faulty inputs fix the order between them.
func initInputCases() []initInputCase {
	return []initInputCase{
		{"store-before-qualifier", "nil Store", func(*Store, initAccounts, initQualify) initResult { return initInvoke(nil, nil, 0, nil) }},
		{"store-before-kind", "nil Store", func(_ *Store, a initAccounts, q initQualify) initResult { return initInvoke(nil, a.tree, 1, q) }},
		{"qualifier-before-account", "nil initialization qualifier", func(s *Store, _ initAccounts, _ initQualify) initResult { return initInvoke(s, nil, 0, nil) }},
		{"qualifier-before-kind", "nil initialization qualifier", func(s *Store, a initAccounts, _ initQualify) initResult { return initInvoke(s, a.tree, 1, nil) }},
		{"account-before-profile", "nil operation account", func(s *Store, _ initAccounts, q initQualify) initResult { return initInvoke(s, nil, 0, q) }},
		{"zero-account-before-kind", "closed operation account", func(s *Store, _ initAccounts, q initQualify) initResult {
			return initInvoke(s, &OperationAccount{}, 0, q)
		}},
		{"closed-account-before-kind", "closed operation account", func(s *Store, a initAccounts, q initQualify) initResult { return initInvoke(s, a.closedTree, 0, q) }},
		{"closed-lane", "closed operation account", func(s *Store, a initAccounts, q initQualify) initResult { return initInvoke(s, a.closedLane, 1, q) }},
		{"kind-before-profile", "initialization requires lane", func(s *Store, a initAccounts, q initQualify) initResult { return initInvoke(s, a.tree, 0, q) }},
		{"tree-account", "initialization requires lane", func(s *Store, a initAccounts, q initQualify) initResult { return initInvoke(s, a.tree, 1, q) }},
		{"profile-zero", "invalid initialization profile", func(s *Store, a initAccounts, q initQualify) initResult { return initInvoke(s, a.lane, 0, q) }},
		{"profile-three", "invalid initialization profile", func(s *Store, a initAccounts, q initQualify) initResult { return initInvoke(s, a.lane, 3, q) }},
	}
}

func initInputRefusals(t *testing.T) {
	for _, row := range initInputCases() {
		t.Run(row.name, func(t *testing.T) {
			s, _, _ := initStore(t, 7)
			o := reservationOwner(t, specRMin)
			q := &initQualifier{owner: o}
			initWithAccounts(t, o, func(a initAccounts) {
				before := a.states()
				r := row.run(s, a, q.run)
				after := a.states()
				r.require(t, CommitTruthOld, 1, false)
				treeNativeError(t, r.err, operationUpdate, EngineInvalidInput, 22, row.diagnostic, nil)
				initFirstView(t, s, false)
				initUnchanged(t, before, after)
				if q.calls != 0 || reservationLive(o) != 0 {
					t.Fatalf("refused input qualified %d times and holds %d bytes", q.calls, reservationLive(o))
				}
				initSucceeds(t, s, a.lane)
				mustEnvironment(t, a.tree.WithReservation(specTreeLaneMax, func() error { return nil }))
			})
		})
	}
}

// initWithAccounts runs use with an open lane, an open tree and two closed accounts of one owner.
func initWithAccounts(t *testing.T, o *OperationReservationOwner, use func(initAccounts)) {
	t.Helper()
	var a initAccounts
	mustEnvironment(t, o.WithOperation(LaneOperation, func(closed *OperationAccount) error { a.closedLane = closed; return nil }))
	mustEnvironment(t, o.WithOperation(TreeOperation, func(closed *OperationAccount) error { a.closedTree = closed; return nil }))
	mustEnvironment(t, o.WithOperation(TreeOperation, func(tree *OperationAccount) error {
		return o.WithOperation(LaneOperation, func(lane *OperationAccount) error {
			a.lane, a.tree = lane, tree
			use(a)
			return nil
		})
	}))
}

func initBusyView(t *testing.T) {
	s, _, _ := initStore(t, 7)
	o := reservationOwner(t, specRMin)
	q := &initQualifier{owner: o}
	const busy = "store operation in progress"
	initWithAccounts(t, o, func(a initAccounts) {
		var before, after [][4]precheckStateV1
		mustEnvironment(t, s.View(func(*Reader) error {
			for _, row := range []struct {
				account    *OperationAccount
				profile    StorageProfileV1
				qualify    initQualify
				class      EngineClass
				code       int
				diagnostic string
			}{
				{a.lane, 1, q.run, EngineConcurrency, -30778, busy},
				{a.lane, 0, q.run, EngineConcurrency, -30778, busy},
				{a.tree, 1, q.run, EngineConcurrency, -30778, busy},
				{a.lane, 1, nil, EngineInvalidInput, 22, "nil initialization qualifier"},
				{nil, 1, q.run, EngineInvalidInput, 22, "nil operation account"},
				{a.closedLane, 1, q.run, EngineInvalidInput, 22, "closed operation account"},
			} {
				before = append(before, a.states())
				r := initInvoke(s, row.account, row.profile, row.qualify)
				after = append(after, a.states())
				r.require(t, CommitTruthOld, 1, false)
				treeNativeError(t, r.err, operationUpdate, row.class, row.code, row.diagnostic, nil)
			}
			return nil
		}))
		initFirstView(t, s, false)
		for i := range before {
			initUnchanged(t, before[i], after[i])
		}
		if q.calls != 0 {
			t.Fatalf("busy Store qualified %d times", q.calls)
		}
		initReleased(t, o)
		initSucceeds(t, s, a.lane)
	})
}

// initObserved is initRun with the account state directly before and directly after the call.
func initObserved(t *testing.T, s *Store, o *OperationReservationOwner, prehold uint64, profile StorageProfileV1, qualify initQualify) (r initResult, before, after precheckStateV1) {
	t.Helper()
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		return a.WithReservation(prehold, func() error {
			before = precheckSnapshotV1(a)
			r = initInvoke(s, a, profile, qualify)
			after = precheckSnapshotV1(a)
			return nil
		})
	}))
	return r, before, after
}

// initCharged requires that a refused call left no bytes and marked its account as charged. A held amount has marked it before.
func initCharged(t *testing.T, before, after precheckStateV1) {
	t.Helper()
	want := before
	want.positive = true
	if after != want {
		t.Fatalf("refused call left the account state %+v, want %+v after its taken and returned grant", after, want)
	}
}

func initLegacyFormat(t *testing.T) {
	for _, prehold := range []uint64{0, initDeny} {
		t.Run(fmt.Sprintf("held-%d", prehold), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "db")
			mustEnvironment(t, createAndClose(path, environmentConfig()))
			s, err := Open(path, environmentConfig())
			mustEnvironment(t, err)
			t.Cleanup(func() { _ = s.Close() })
			o := reservationOwner(t, specRMin)
			q := &initQualifier{owner: o}
			r, charging, charged := initObserved(t, s, o, prehold, 1, q.run)
			r.require(t, CommitTruthOld, 1, false)
			treeNativeError(t, r.err, operationUpdate, EngineStateMismatch, -30779, "typed tree operation requires tree store", nil)
			mustEnvironment(t, s.View(func(reader *Reader) error {
				initGuard(t, reader, false)
				value, present, getErr := reader.Get(DBI{Name: "meta-v1"}, []byte{2})
				if value != nil || present {
					t.Fatalf("legacy authority row %x after refusal", value)
				}
				return getErr
			}))
			initReleased(t, o)
			initCharged(t, charging, charged)
			refused, before, after := initObserved(t, s, o, prehold, 0, q.run)
			refused.require(t, CommitTruthOld, 1, false)
			treeNativeError(t, refused.err, operationUpdate, EngineInvalidInput, 22, "invalid initialization profile", nil)
			initFirstView(t, s, false)
			initUnchanged(t, before, after)
			if q.calls != 0 {
				t.Fatalf("legacy Store qualified %d times", q.calls)
			}
		})
	}
}

type initStop struct {
	name string
	err  error
}

func initStops() []initStop {
	var typedNil *EngineError
	return []initStop{{"distinct", errors.New("stop")}, {"typed-nil", typedNil}, {"wrapped", fmt.Errorf("outer: %w", errors.New("stop"))}}
}

func initQualifierErrors(t *testing.T) {
	for _, row := range initStops() {
		t.Run(row.name, func(t *testing.T) {
			s, _, id := initStore(t, 7)
			o := reservationOwner(t, specRMin)
			q := &initQualifier{owner: o, act: func(*Reader) error { return row.err }}
			mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
				r := initInvoke(s, a, 1, q.run)
				r.require(t, CommitTruthOld, 1, false)
				if !sameError(r.err, row.err) {
					t.Fatalf("qualifier error = %v, want the returned object %v", r.err, row.err)
				}
				initFirstView(t, s, false)
				q.requireOnce(t, 0)
				initReleased(t, o)
				initImage(t, s, initControls(initRows(t, id, 1)))
				initSucceeds(t, s, a)
				return nil
			}))
		})
	}
}

// initAccountOverwritten clears the caller's account variable inside qualify; the admitted account keeps funding the call.
func initAccountOverwritten(t *testing.T) {
	s, _, id := initStore(t, 7)
	o := reservationOwner(t, specRMin)
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		q := &initQualifier{owner: o, act: func(*Reader) error { *a = OperationAccount{}; return nil }}
		return a.WithReservation(initSmall, func() error {
			exit := initJoin(func() initResult { return initInvoke(s, a, 1, q.run) })
			if !exit.returned || exit.panicked != nil {
				t.Fatalf("overwritten account exit returned=%v panic=%v", exit.returned, exit.panicked)
			}
			exit.result.require(t, CommitTruthNew, 3, true)
			mustEnvironment(t, exit.result.err)
			initVerifiedImage(t, s, id, 1, initRows(t, id, 1))
			q.requireOnce(t, initSmall)
			initLive(t, o, initSmall)
			return nil
		})
	}))
	initReleased(t, o)
}

type initNested struct {
	op  engineOperation
	err error
}

// initReentrantEntries calls the listed Store entries from inside qualify; the operation lock stays held around it.
func initReentrantEntries(t *testing.T) {
	s, _, id := initStore(t, 7)
	o := reservationOwner(t, specRMin)
	calls := 0
	var nested []initNested
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		q := &initQualifier{owner: o, act: func(*Reader) error { nested = initNestedCalls(s, a, &calls); return nil }}
		exit := initJoin(func() initResult { return initInvoke(s, a, 1, q.run) })
		if !exit.returned || exit.panicked != nil {
			t.Fatalf("reentrant exit returned=%v panic=%v", exit.returned, exit.panicked)
		}
		exit.result.require(t, CommitTruthNew, 3, true)
		mustEnvironment(t, exit.result.err)
		initVerifiedImage(t, s, id, 1, initRows(t, id, 1))
		for _, got := range nested {
			treeNativeError(t, got.err, got.op, EngineConcurrency, -30778, "store operation in progress", nil)
		}
		if len(nested) != 8 || calls != 0 {
			t.Fatalf("nested entries=%d callbacks=%d, want 8/0", len(nested), calls)
		}
		q.requireOnce(t, 0)
		initReleased(t, o)
		return nil
	}))
}

// initNestedCalls stops at the first entry that is not refused as busy, so Close runs only behind refused entries.
func initNestedCalls(s *Store, a *OperationAccount, calls *int) []initNested {
	var nested []initNested
	for _, entry := range []struct {
		op  engineOperation
		run func() error
	}{
		{operationView, func() error { return s.View(func(*Reader) error { *calls++; return nil }) }},
		{operationView, func() error {
			err, _ := s.StartupVerifyCanonicalV1(func(*Reader) (StartupCanonicalCompletionV1, error) {
				*calls++
				return StartupCanonicalActiveAndReplayCompleteV1, nil
			})
			return err
		}},
		{operationInspect, func() error { _, err := s.Inspect(); return err }},
		{operationUpdate, func() error {
			_, _, err := s.Update(func(*Reader) (Batch, error) { *calls++; return Batch{}, nil })
			return err
		}},
		{operationUpdate, func() error {
			return tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { *calls++; return TreeOperationV1{}, nil }).err
		}},
		{operationUpdate, func() error {
			_, _, _, err := s.UpdateImageV1(a, func(*Reader) (TreeImagePublicationV1, error) { *calls++; return TreeImagePublicationV1{}, nil })
			return err
		}},
		{operationUpdate, func() error { return initInvoke(s, a, 1, func(*Reader, uint64) error { *calls++; return nil }).err }},
		{operationClose, s.Close},
	} {
		err := entry.run()
		nested = append(nested, initNested{entry.op, err})
		engine, direct := directTestEngineError(err)
		if !direct || engine.Code != -30778 {
			break
		}
	}
	return nested
}

// initExit is one joined initialization: a normal result, or the panic value of an unwinding goroutine.
type initExit struct {
	result   initResult
	panicked any
	returned bool
}

func initJoin(run func() initResult) initExit { return initJoinWithin(time.Minute, run) }

// initJoinWithin runs one initialization on its own goroutine and waits for its end or the bound, whichever the one select
// takes. Past the bound another goroutine ends the whole process while the waiting test stays parked: no deferred call or
// cleanup of that test runs, so the Store, its account, the armed fixture and the environment stay as they are for the call.
func initJoinWithin(bound time.Duration, run func() initResult) initExit {
	done := make(chan initExit, 1)
	go func() {
		var exit initExit
		defer func() {
			exit.panicked = recover()
			done <- exit
		}()
		exit.result = run()
		exit.returned = true
	}()
	select {
	case exit := <-done:
		return exit
	case <-time.After(bound):
	}
	go func() { panic("initialization did not end within its bound") }()
	select {}
}

// initJoinTimeout requires in a child process that a run past its bound ends the process before the cleanup of its test. A
// child that its bound does not end stops at its own test timeout, then at the command deadline, without the panic of the bound.
func initJoinTimeout(t *testing.T) {
	const child, released = "RUBIN_TEST_INITIAL_JOIN", "cleanup beside the running call"
	if os.Getenv(child) == "1" {
		t.Cleanup(func() { fmt.Fprintln(os.Stderr, released) })
		initJoinWithin(time.Millisecond, func() initResult { select {} })
		return
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTreeInitialPairV1$/^join-timeout$", "-test.count=1", "-test.timeout=40s")
	cmd.Env = append(os.Environ(), child+"=1")
	out, err := cmd.CombinedOutput()
	if err == nil || ctx.Err() != nil || !bytes.Contains(out, []byte("panic: initialization did not end within its bound")) || bytes.Contains(out, []byte(released)) {
		t.Fatalf("overdue run ended with %v, want the bound and no cleanup\n%s", err, out)
	}
}
