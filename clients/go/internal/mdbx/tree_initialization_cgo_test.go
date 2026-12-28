//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Section 10 literals of the lane partition; the grant and the read share are pinned apart from the production constants.
const (
	initGrant uint64 = 153558511
	initTotal uint64 = 153559700 // initGrant plus the 1189-byte owned plan copy.
	initDeny  uint64 = 1052673   // One byte above the lane remainder beside initGrant.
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

// initRun is one initialization on a fresh lane account that already holds prehold bytes.
func initRun(t *testing.T, s *Store, o *OperationReservationOwner, prehold uint64, profile StorageProfileV1, qualify func(*Reader, uint64) error) initResult {
	t.Helper()
	var r initResult
	before := reservationLive(o)
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		return a.WithReservation(prehold, func() error {
			r = initInvoke(s, a, profile, qualify)
			if got := reservationLive(o); got != before+prehold {
				t.Fatalf("live after initialization = %d, want %d", got, before+prehold)
			}
			return nil
		})
	}))
	return r
}

// initQualifier records its one synchronous call; act supplies the returned error.
type initQualifier struct {
	owner       *OperationReservationOwner
	act         func(*Reader) error
	calls       int
	bound, live uint64
	reader      *Reader
}

func (q *initQualifier) run(r *Reader, bound uint64) error {
	q.calls++
	q.bound, q.live, q.reader = bound, reservationLive(q.owner), r
	if q.act == nil {
		return nil
	}
	return q.act(r)
}

// requireOnce checks one call under the live grant beside base held bytes, and the Reader's expiry.
func (q *initQualifier) requireOnce(t *testing.T, base uint64) {
	t.Helper()
	if q.calls != 1 || q.bound != initGrant || q.live != base+initGrant {
		t.Fatalf("qualification calls/bound/live = %d/%d/%d, want 1/%d/%d", q.calls, q.bound, q.live, initGrant, base+initGrant)
	}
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

func initHex(t *testing.T, parts ...string) []byte {
	t.Helper()
	out, err := hex.DecodeString(strings.Join(parts, ""))
	mustEnvironment(t, err)
	return out
}

// initRows is the complete eight-row meta image in key order: controls 00, 01, 03, authority 02, the generation
// counters and the generation root bindings, written out from the storage layout.
func initRows(t *testing.T, id [32]byte, profile StorageProfileV1) []initRow {
	t.Helper()
	const zero8, one8, two8, three8 = "0000000000000000", "0000000000000001", "0000000000000002", "0000000000000003"
	const emptyDigest = "0a978e2cf0e03934b2ec7c369b301f8f3a687aed501227a7af76730a8e64f8bb"
	authority := initHex(t, "0100", two8, zero8, "00000028", "01", fmt.Sprintf("%02x", uint8(profile)), zero8, zero8, one8, three8, "0101", "00000000", "0000000000")
	root := initHex(t, "01", hex.EncodeToString(id[:]), "01", hex.EncodeToString(initChain[:]), hex.EncodeToString(initGenesis[:]), "00", emptyDigest, "0001")
	if len(authority) != 67 || len(root) != 133 {
		t.Fatalf("literal widths %d/%d, want 67/133", len(authority), len(root))
	}
	return []initRow{
		{[]byte{0}, []byte{0, 0, 0, 3}},
		{[]byte{1}, mustConfigBytes(t, environmentConfig())},
		{[]byte{2}, authority},
		{[]byte{3}, id[:]},
		{initHex(t, "10", one8), make([]byte, 16)},
		{initHex(t, "10", two8), make([]byte, 16)},
		{initHex(t, "11", one8), root},
		{initHex(t, "11", two8), bytes.Clone(root)},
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

// initPlan compares the plan of the entry's own builder with the independent Pair.
func initPlan(t *testing.T, id [32]byte, profile StorageProfileV1, rows []initRow) {
	t.Helper()
	op, err := (&treeInitialCallV1{profile: profile, chainID: initChain, genesisHash: initGenesis}).operationV1(id)
	if err != nil || !reflect.DeepEqual(op, TreeOperationV1{Pair: initPair(rows, 152505839)}) {
		t.Fatalf("admitted plan %+v/%v", op, err)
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
	initPlan(t, id, profile, rows)
	initReopened(t, s, path, id, rows)
}

func initGenericPair(t *testing.T) {
	s, path, id := initStore(t, 7)
	rows := initRows(t, id, StorageProfilePrunedV1)
	r := tsRun(t, s, reservationOwner(t, specRMin), LaneOperation, TreeOperationV1{Pair: initPair(rows, 0)})
	r.tuple(t, CommitTruthNew, 3, -1)
	mustEnvironment(t, r.err)
	initFirstView(t, s, false)
	initReopened(t, s, path, id, rows)
}

func initInputRefusals(t *testing.T) {
	type accounts struct{ lane, tree, closedLane, closedTree *OperationAccount }
	type qualifier = func(*Reader, uint64) error
	for _, row := range []struct {
		name, diagnostic string
		run              func(*Store, accounts, qualifier) initResult
	}{
		{"store-before-qualifier", "nil Store", func(*Store, accounts, qualifier) initResult { return initInvoke(nil, nil, 0, nil) }},
		{"qualifier-before-account", "nil initialization qualifier", func(s *Store, _ accounts, _ qualifier) initResult { return initInvoke(s, nil, 0, nil) }},
		{"account-before-profile", "nil operation account", func(s *Store, _ accounts, q qualifier) initResult { return initInvoke(s, nil, 0, q) }},
		{"zero-account-before-kind", "closed operation account", func(s *Store, _ accounts, q qualifier) initResult { return initInvoke(s, &OperationAccount{}, 0, q) }},
		{"closed-account-before-kind", "closed operation account", func(s *Store, a accounts, q qualifier) initResult { return initInvoke(s, a.closedTree, 0, q) }},
		{"closed-lane", "closed operation account", func(s *Store, a accounts, q qualifier) initResult { return initInvoke(s, a.closedLane, 1, q) }},
		{"kind-before-profile", "initialization requires lane", func(s *Store, a accounts, q qualifier) initResult { return initInvoke(s, a.tree, 0, q) }},
		{"tree-account", "initialization requires lane", func(s *Store, a accounts, q qualifier) initResult { return initInvoke(s, a.tree, 1, q) }},
		{"profile-zero", "invalid initialization profile", func(s *Store, a accounts, q qualifier) initResult { return initInvoke(s, a.lane, 0, q) }},
		{"profile-three", "invalid initialization profile", func(s *Store, a accounts, q qualifier) initResult { return initInvoke(s, a.lane, 3, q) }},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _, _ := initStore(t, 7)
			o := reservationOwner(t, specRMin)
			q := &initQualifier{owner: o}
			var a accounts
			mustEnvironment(t, o.WithOperation(LaneOperation, func(closed *OperationAccount) error { a.closedLane = closed; return nil }))
			mustEnvironment(t, o.WithOperation(TreeOperation, func(closed *OperationAccount) error { a.closedTree = closed; return nil }))
			mustEnvironment(t, o.WithOperation(TreeOperation, func(tree *OperationAccount) error {
				return o.WithOperation(LaneOperation, func(lane *OperationAccount) error {
					a.lane, a.tree = lane, tree
					r := row.run(s, a, q.run)
					r.require(t, CommitTruthOld, 1, false)
					treeNativeError(t, r.err, operationUpdate, EngineInvalidInput, 22, row.diagnostic, nil)
					if q.calls != 0 || reservationLive(o) != 0 {
						t.Fatalf("refused input qualified %d times and holds %d bytes", q.calls, reservationLive(o))
					}
					initSucceeds(t, s, lane)
					return tree.WithReservation(specTreeLaneMax, func() error { return nil })
				})
			}))
		})
	}
}

func initBusyView(t *testing.T) {
	s, _, _ := initStore(t, 7)
	o := reservationOwner(t, specRMin)
	q := &initQualifier{owner: o}
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		mustEnvironment(t, s.View(func(*Reader) error {
			for _, profile := range []StorageProfileV1{1, 0} {
				r := initInvoke(s, a, profile, q.run)
				r.require(t, CommitTruthOld, 1, false)
				treeNativeError(t, r.err, operationUpdate, EngineConcurrency, -30778, "store operation in progress", nil)
			}
			return nil
		}))
		if q.calls != 0 {
			t.Fatalf("busy Store qualified %d times", q.calls)
		}
		initSucceeds(t, s, a)
		return nil
	}))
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
			r := initRun(t, s, o, prehold, 1, q.run)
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
			if q.calls != 0 {
				t.Fatalf("legacy Store qualified %d times", q.calls)
			}
		})
	}
}

func initQualifierErrors(t *testing.T) {
	var typedNil *EngineError
	for _, row := range []struct {
		name string
		err  error
	}{
		{"distinct", errors.New("stop")},
		{"typed-nil", typedNil},
		{"wrapped", fmt.Errorf("outer: %w", errors.New("stop"))},
	} {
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
				initImage(t, s, initControls(initRows(t, id, 1)))
				initSucceeds(t, s, a)
				return nil
			}))
		})
	}
}
