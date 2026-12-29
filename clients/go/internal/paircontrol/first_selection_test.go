package paircontrol

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

func TestPairFirstSelectionV1(t *testing.T) {
	t.Run("publication", testFirstPublication)
	t.Run("repeat", testFirstRepeat)
	t.Run("shape", testFirstShape)
	t.Run("shape_before_cancellation", testFirstShapePriority)
	t.Run("shape_before_context_call", testFirstShapeBeforeContextCall)
	t.Run("codec_generations", testFirstCodecGenerations)
	t.Run("recoverable_admission", testFirstRecoverableAdmission)
	t.Run("closed_admission", testFirstClosedAdmission)
	t.Run("closed_latched_admission", testFirstClosedLatchedAdmission)
	t.Run("blocked_by_damage", testFirstBlockedByDamage)
	t.Run("stale_before_identity", testFirstStaleBeforeIdentity)
	t.Run("identity", testFirstIdentity)
	t.Run("identity_bytes", testFirstIdentityBytes)
	t.Run("other_selector", testFirstOtherSelector)
	t.Run("unselected_at_one", testFirstUnselectedAtOne)
	t.Run("stale_sequence", testFirstStaleSequence)
	t.Run("damaged_image", testFirstDamagedImage)
	t.Run("damaged_image_priority", testFirstDamagedImagePriority)
	t.Run("clean_write_failure", testFirstCleanWriteFailure)
	t.Run("latched", testFirstLatched)
	t.Run("lost_acknowledgement", testFirstLostAcknowledgement)
	t.Run("contention_and_late_cancellation", testFirstContention)
	t.Run("directory_lock", testFirstDirectoryLock)
	t.Run("single_context_decision", testFirstContextDecision)
	t.Run("next_protected_operation", testFirstNextProtected)
}

// distinctID returns 32 consecutive byte values that start at first and pass from 0xff to zero.
func distinctID(first byte) [32]byte {
	var id [32]byte
	for i := range id {
		id[i] = first + byte(i)
	}
	return id
}

// controlledIdentity differs from the shared fixture in installation, chain, genesis and root.
func controlledIdentity() IdentityV1 {
	id := identity()
	id.InstallationID = distinctID(0x01)
	id.ChainID = distinctID(0x21)
	id.GenesisHash = distinctID(0x41)
	id.DatabaseRoot = "/private/controlled"
	return id
}

func initialPair() PairBindingV1 {
	return PairBindingV1{
		Database:          DatabaseLocationV1{Form: 2, Location: "data", DatabaseID: distinctID(0x61)},
		CurrentGeneration: 1, LagGeneration: 2, AuthoritySequence: 5,
	}
}

// otherDatabase changes only the database ID of a pair.
func otherDatabase(p PairBindingV1) PairBindingV1 {
	p.Database.DatabaseID = distinctID(0x81)
	return p
}

func unselected(id IdentityV1) RecordV1 { return RecordV1{Identity: id, Selector: 1} }

func firstSelected(id IdentityV1, p PairBindingV1) RecordV1 {
	return RecordV1{Identity: id, Sequence: 1, Selector: 2, Selected: &p}
}

// created observes the actual unselected installation before attaching the file recorder.
func created(t *testing.T, id IdentityV1) (*Store, *observedFS, string) {
	t.Helper()
	dir := directory(t)
	s, err := CreateV1(dir, id, NewInstallationProofV1{Identity: id})
	require(t, err)
	t.Cleanup(func() { require(t, s.CloseV1()) })
	wantRecord(t, s, unselected(id))
	return s, installFaults(t, s), dir
}

func selectInitial(s *Store) (ResultV1, error) {
	return s.SelectFirstV1(context.Background(), controlledIdentity(), initialPair())
}

// holdMutex takes a free owner mutex and returns its single release.
func holdMutex(t *testing.T, s *Store) func() {
	t.Helper()
	if !s.mu.TryLock() {
		t.Fatal("owner mutex is not free")
	}
	release := sync.OnceFunc(s.mu.Unlock)
	t.Cleanup(release)
	return release
}

// joinSelection runs one selection on its own goroutine and bounds the wait for its result.
// Cleanup calls release before joining a selection that is still waiting.
func joinSelection(t *testing.T, release func(), call func() (ResultV1, error)) (ResultV1, error) {
	t.Helper()
	finished := make(chan struct{})
	var r ResultV1
	var err error
	go func() {
		defer close(finished)
		r, err = call()
	}()
	t.Cleanup(func() {
		release()
		await(t, finished)
	})
	await(t, finished)
	return r, err
}

// sameError compares two exact error values, including nil, without unwrapping either.
func sameError(got, want error) bool { return reflect.ValueOf(got).Equal(reflect.ValueOf(want)) }

// wantDirect requires the returned error itself to be the local error.
func wantDirect(t *testing.T, r ResultV1, err error, code string, want ResultV1) *ErrorV1 {
	t.Helper()
	e := wantLocal(t, r, err, "select_first", code, want)
	if !sameError(err, e) {
		t.Fatalf("local error is wrapped by %T", err)
	}
	if !sameError(errors.Unwrap(err), e.Cause) {
		t.Fatal("Unwrap differs from the recorded cause")
	}
	return e
}

func wantRefusal(t *testing.T, r ResultV1, err error, code string, want ResultV1, cause error) {
	t.Helper()
	e := wantDirect(t, r, err, code, want)
	if !sameError(e.Cause, cause) {
		t.Fatalf("cause %T %v; want %T %v", e.Cause, e.Cause, cause, cause)
	}
}

func wantEvents(t *testing.T, o *observedFS, want int) {
	t.Helper()
	if len(o.events) != want {
		t.Fatalf("file operations: got %v want count %d", o.events, want)
	}
}

func wantLeaf(t *testing.T, dir, leaf string, present bool) {
	t.Helper()
	_, err := os.Lstat(filepath.Join(dir, leaf))
	if present {
		require(t, err)
	} else if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unexpected leaf %s: %v", leaf, err)
	}
}

// wantControlEffects compares acknowledgements and opens of the control file so far.
func wantControlEffects(t *testing.T, o *observedFS, acks, opens int) {
	t.Helper()
	if o.count("ack") != acks || o.count("open:outer-control") != opens {
		t.Fatalf("control effects: %d acknowledgements, %d opens; want %d, %d", o.count("ack"), o.count("open:outer-control"), acks, opens)
	}
}

// wantRenames compares the renames so far and requires no link.
func wantRenames(t *testing.T, o *observedFS, want int) {
	t.Helper()
	if o.count("rename") != want || o.count("link") != 0 {
		t.Fatalf("publication attempts: %d renames, %d links; want %d, 0", o.count("rename"), o.count("link"), want)
	}
}

func wantOnePublication(t *testing.T, o *observedFS, dir string) {
	t.Helper()
	for event, want := range map[string]int{
		"open:outer-control.pending": 1, "open:outer-control.scratch": 1,
		"rename": 1, "ack": 1, "link": 0, "open:outer-control": 0,
	} {
		if o.count(event) != want {
			t.Fatalf("%s: got %d want %d", event, o.count(event), want)
		}
	}
	wantConsumed(t, o)
	wantLeaf(t, dir, "outer-control.pending", false)
	wantLeaf(t, dir, "outer-control.scratch", false)
}

// wantReopened closes the owner and returns the strictly reopened one with the exact record.
func wantReopened(t *testing.T, s *Store, dir string, want RecordV1) *Store {
	t.Helper()
	require(t, s.CloseV1())
	fresh, err := OpenV1(dir, want.Identity)
	require(t, err)
	t.Cleanup(func() { require(t, fresh.CloseV1()) })
	wantRecord(t, fresh, want)
	return fresh
}

// wantNoStore closes a store that an expected refusal returned before failing.
func wantNoStore(t *testing.T, s *Store, err error, code string) *ErrorV1 {
	t.Helper()
	if s != nil {
		if closeErr := s.CloseV1(); closeErr != nil {
			t.Error(closeErr)
		}
	}
	return wantNilStore(t, s, err, "open", code)
}

// wantRetained compares operation, code, direct cause and ordered leaves of an error after a
// later call.
func wantRetained(t *testing.T, e *ErrorV1, op, code string, direct error, causes ...error) {
	t.Helper()
	if e.Operation != op || e.Code != code {
		t.Fatalf("retained error is %s/%s, want %s/%s", e.Operation, e.Code, op, code)
	}
	if !sameError(e.Cause, direct) {
		t.Fatalf("direct retained cause is %T %v, want %T %v", e.Cause, e.Cause, direct, direct)
	}
	wantCauses(t, e, causes...)
}

// wantDirectoryBusy requires an independent open of the store directory to find it owned.
func wantDirectoryBusy(t *testing.T, s *Store) {
	t.Helper()
	other, err := OpenV1(s.dir, controlledIdentity())
	_ = wantNoStore(t, other, err, "busy")
}

// wantShapeFirst refuses the priority shapes on an owner whose state has its own refusal.
func wantShapeFirst(t *testing.T, s *Store) {
	t.Helper()
	for _, row := range priorityShapeRows() {
		id, binding := controlledIdentity(), initialPair()
		row.edit(&id, &binding)
		r, err := s.SelectFirstV1(context.Background(), id, binding)
		wantRefusal(t, r, err, "refused", ResultV1{}, errShapeV1)
	}
}

// setZeroBytes gives the three identity hashes the zero bytes that the row names.
func setZeroBytes(name string, id *IdentityV1) {
	switch name {
	case "leading_zero_byte":
		id.InstallationID[0], id.ChainID[0], id.GenesisHash[0] = 0, 0, 0
	case "first_byte_only":
		id.InstallationID, id.ChainID, id.GenesisHash = [32]byte{0x11}, [32]byte{0x22}, [32]byte{0x33}
	case "last_byte_only":
		id.InstallationID, id.ChainID, id.GenesisHash = [32]byte{31: 0x11}, [32]byte{31: 0x22}, [32]byte{31: 0x33}
	case "inner_zero_bytes":
		id.InstallationID, id.ChainID, id.GenesisHash = distinctID(0xf0), distinctID(0xf4), distinctID(0xf8)
	}
}

// testFirstPublication stores the given location bytes. The mixed-case locations also hold spaces
// and a decomposed letter, and end in a space.
func testFirstPublication(t *testing.T) {
	longRoot := "/" + strings.Repeat("r", 767)
	for _, row := range []struct {
		name, root string
		location   DatabaseLocationV1
		stamp      uint64
	}{
		{"relative_basename", "/private/controlled", DatabaseLocationV1{2, "data", distinctID(0x61)}, 5},
		{"relative_basename_wide_stamp", "/private/controlled", DatabaseLocationV1{2, "data", distinctID(0x61)}, 1<<32 + 5},
		{"absolute_path", "/private/controlled", DatabaseLocationV1{1, "/native/first", distinctID(0x81)}, 0},
		{"relative_basename_full_stamp", "/private/controlled", DatabaseLocationV1{2, "data", distinctID(0x61)}, distinctBytes},
		{"absolute_path_full_stamp", "/private/controlled", DatabaseLocationV1{1, "/native/first", distinctID(0x81)}, distinctBytes},
		{"mixed_case_basename", "/private/controlled", DatabaseLocationV1{2, " DaTe\u0301 ", distinctID(0x61)}, 5},
		{"mixed_case_path", "/private/controlled", DatabaseLocationV1{1, "/ Native/FirsTe\u0301 ", distinctID(0x81)}, 0},
		{"invalid_utf8_basename", "/private/controlled", DatabaseLocationV1{2, "data\xff", distinctID(0x61)}, 5},
		{"leading_zero_byte", "/private/controlled", DatabaseLocationV1{2, "data", distinctID(0x00)}, 5},
		{"first_byte_only", "/private/controlled", DatabaseLocationV1{1, "/native/first", [32]byte{0x44}}, 5},
		{"last_byte_only", "/private/controlled", DatabaseLocationV1{2, "data", [32]byte{31: 0x44}}, 5},
		{"inner_zero_bytes", "/private/controlled", DatabaseLocationV1{2, "data", distinctID(0xfc)}, 5},
		{"maximum_root_and_path", longRoot, DatabaseLocationV1{1, "/" + strings.Repeat("p", 767), distinctID(0xa1)}, ^uint64(0)},
		{"maximum_root_and_basename", longRoot, DatabaseLocationV1{2, strings.Repeat("b", 255), distinctID(0xc1)}, 5},
	} {
		t.Run(row.name, func(t *testing.T) {
			id := controlledIdentity()
			id.DatabaseRoot = row.root
			setZeroBytes(row.name, &id)
			binding := PairBindingV1{row.location, 1, 2, row.stamp}
			want := firstSelected(id, binding)
			s, o, dir := created(t, id)
			r, err := s.SelectFirstV1(context.Background(), id, binding)
			wantResult(t, r, err, ResultV1{2, 1, false}, "first selection")
			got, err := s.ObserveV1()
			require(t, err)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("first observation: got %+v %+v want %+v", got, got.Selected, want.Selected)
			}
			binding.Database.Location, binding.AuthoritySequence = "other", 99
			*got.Selected = binding
			got, err = s.ObserveV1()
			require(t, err)
			if !reflect.DeepEqual(got, want) {
				t.Fatal("selection aliases the supplied or returned pair")
			}
			if !bytes.Equal(diskBytes(t, dir), fixtureBytes(want)) {
				t.Fatal("durable selection bytes differ")
			}
			wantOnePublication(t, o, dir)
			wantReopened(t, s, dir, want)
		})
	}
}

func testFirstRepeat(t *testing.T) {
	for _, stamp := range []uint64{5, 6} {
		t.Run(fmt.Sprintf("stamp_%d", stamp), func(t *testing.T) {
			s, o, dir := created(t, controlledIdentity())
			r, err := selectInitial(s)
			wantResult(t, r, err, ResultV1{2, 1, false}, "first selection")
			n, again := len(o.events), initialPair()
			again.AuthoritySequence = stamp
			r, err = s.SelectFirstV1(context.Background(), controlledIdentity(), again)
			wantRefusal(t, r, err, "stale", ResultV1{1, 1, false}, nil)
			wantEvents(t, o, n)
			wantRecord(t, s, firstSelected(controlledIdentity(), initialPair()))
			wantOnePublication(t, o, dir)
		})
	}
}

// distinctBytes holds eight different nonzero bytes.
const distinctBytes uint64 = 0x0123456789abcdef

// shapeRow changes one part of an otherwise valid first selection.
type shapeRow struct {
	name string
	edit func(*IdentityV1, *PairBindingV1)
}

func identityShapeRows() []shapeRow {
	root := func(value string) func(*IdentityV1, *PairBindingV1) {
		return func(id *IdentityV1, _ *PairBindingV1) { id.DatabaseRoot = value }
	}
	return []shapeRow{
		{"zero_installation", func(id *IdentityV1, _ *PairBindingV1) { id.InstallationID = [32]byte{} }},
		{"zero_chain", func(id *IdentityV1, _ *PairBindingV1) { id.ChainID = [32]byte{} }},
		{"zero_genesis", func(id *IdentityV1, _ *PairBindingV1) { id.GenesisHash = [32]byte{} }},
		{"policy_profile_zero", func(id *IdentityV1, _ *PairBindingV1) { id.Profile = 0 }},
		{"policy_profile_two", func(id *IdentityV1, _ *PairBindingV1) { id.Profile = 2 }},
		{"relative_root", root("controlled")},
		{"root_length_769", root("/" + strings.Repeat("r", 768))},
	}
}

// locationShapeRows measures the given length. Without its last space an overlong location fits.
func locationShapeRows() []shapeRow {
	location := func(form uint8, value string) func(*IdentityV1, *PairBindingV1) {
		return func(_ *IdentityV1, p *PairBindingV1) { p.Database.Form, p.Database.Location = form, value }
	}
	return []shapeRow{
		{"location_form_zero", location(0, "data")},
		{"location_form_three", location(3, "data")},
		{"absolute_form_relative_path", location(1, "data")},
		{"absolute_form_inner_dot", location(1, "/native/./first")},
		{"absolute_form_length_769", location(1, "/"+strings.Repeat("p", 767)+" ")},
		{"basename_form_parent", location(2, "../data")},
		{"basename_form_leading_dot", location(2, "./data")},
		{"basename_form_length_256", location(2, strings.Repeat("b", 255)+" ")},
		{"zero_database", func(_ *IdentityV1, p *PairBindingV1) { p.Database.DatabaseID = [32]byte{} }},
	}
}

// generationShapeRows includes stored pairs that keep the initial order, distance or low bits.
func generationShapeRows() []shapeRow {
	var rows []shapeRow
	for _, pair := range [][2]uint64{
		{0, 2},
		{1, 0},
		{1, 1},
		{2, 1},
		{3, 2},
		{1, 3},
		{2, 3},
		{3, 4},
		{1<<32 + 1, 1<<32 + 2},
		{1<<32 + 1, 2},
		{1, 1<<32 + 2},
	} {
		rows = append(rows, shapeRow{fmt.Sprintf("generations_%d_%d", pair[0], pair[1]), func(_ *IdentityV1, p *PairBindingV1) {
			p.CurrentGeneration, p.LagGeneration = pair[0], pair[1]
		}})
	}
	return rows
}

func testFirstShape(t *testing.T) {
	for _, row := range slices.Concat(identityShapeRows(), locationShapeRows(), generationShapeRows()) {
		t.Run(row.name, func(t *testing.T) {
			s, o, _ := created(t, controlledIdentity())
			id, binding := controlledIdentity(), initialPair()
			row.edit(&id, &binding)
			r, err := s.SelectFirstV1(context.Background(), id, binding)
			wantRefusal(t, r, err, "refused", ResultV1{}, errShapeV1)
			wantEvents(t, o, 0)
			wantRecord(t, s, unselected(controlledIdentity()))
			r, err = selectInitial(s)
			wantResult(t, r, err, ResultV1{2, 1, false}, "valid request after shape refusal")
			wantRecord(t, s, firstSelected(controlledIdentity(), initialPair()))
			wantDirectoryBusy(t, s)
		})
	}
}

// endedContext separates the error of an ended context from its cancellation cause.
type endedContext struct {
	name string
	ctx  context.Context
	err  error
}

func endedContexts(t *testing.T) []endedContext {
	t.Helper()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	caused, cancelCause := context.WithCancelCause(context.Background())
	cancelCause(errors.New("cancellation cause"))
	expired, release := context.WithDeadlineCause(context.Background(), time.Unix(0, 0), errors.New("deadline cause"))
	t.Cleanup(release)
	return []endedContext{
		{"canceled", canceled, context.Canceled},
		{"canceled_with_cause", caused, context.Canceled},
		{"deadline_with_cause", expired, context.DeadlineExceeded},
	}
}

func priorityShapeRows() []shapeRow {
	return []shapeRow{
		{"relative_root", func(id *IdentityV1, _ *PairBindingV1) { id.DatabaseRoot = "controlled" }},
		{"zero_database", func(_ *IdentityV1, p *PairBindingV1) { p.Database.DatabaseID = [32]byte{} }},
		{"reversed_generations", func(_ *IdentityV1, p *PairBindingV1) { p.CurrentGeneration, p.LagGeneration = 2, 1 }},
	}
}

func testFirstShapePriority(t *testing.T) {
	for _, row := range priorityShapeRows() {
		t.Run(row.name, func(t *testing.T) {
			s, o, _ := created(t, controlledIdentity())
			id, binding := controlledIdentity(), initialPair()
			row.edit(&id, &binding)
			for _, ended := range endedContexts(t) {
				r, err := s.SelectFirstV1(ended.ctx, id, binding)
				wantRefusal(t, r, err, "refused", ResultV1{}, errShapeV1)
				r, err = s.SelectFirstV1(ended.ctx, controlledIdentity(), initialPair())
				wantRefusal(t, r, err, "precommit", ResultV1{}, ended.err)
			}
			wantEvents(t, o, 0)
			wantRecord(t, s, unselected(controlledIdentity()))
			r, err := selectInitial(s)
			wantResult(t, r, err, ResultV1{2, 1, false}, "valid request after cancellation")
			wantRecord(t, s, firstSelected(controlledIdentity(), initialPair()))
		})
	}
}

// testFirstShapeBeforeContextCall refuses the priority shapes before a context call, with a free
// and a held mutex, and then selects on the same owner.
func testFirstShapeBeforeContextCall(t *testing.T) {
	for _, row := range priorityShapeRows() {
		t.Run(row.name, func(t *testing.T) {
			s, o, _ := created(t, controlledIdentity())
			id, binding := controlledIdentity(), initialPair()
			row.edit(&id, &binding)
			free, held, ended := newExpiringContext(), newExpiringContext(), newExpiringContext()
			r, err := s.SelectFirstV1(free, id, binding)
			wantRefusal(t, r, err, "refused", ResultV1{}, errShapeV1)
			wantInspections(t, free)
			release := holdMutex(t, s)
			r, err = joinSelection(t, release, func() (ResultV1, error) { return s.SelectFirstV1(held, id, binding) })
			release()
			wantRefusal(t, r, err, "refused", ResultV1{}, errShapeV1)
			wantInspections(t, held)
			ended.cancel()
			r, err = s.SelectFirstV1(ended, controlledIdentity(), initialPair())
			wantRefusal(t, r, err, "precommit", ResultV1{}, context.Canceled)
			wantInspections(t, ended, "Err")
			wantEvents(t, o, 0)
			wantRecord(t, s, unselected(controlledIdentity()))
			r, err = selectInitial(s)
			wantResult(t, r, err, ResultV1{2, 1, false}, "valid request after held mutex and cancellation")
			wantRecord(t, s, firstSelected(controlledIdentity(), initialPair()))
		})
	}
}

// testFirstCodecGenerations keeps stored shape wider than the initial generation order.
func testFirstCodecGenerations(t *testing.T) {
	for _, pair := range [][2]uint64{{2, 1}, {3, 2}, {1, 3}, {3, 4}} {
		t.Run(fmt.Sprintf("%d_%d", pair[0], pair[1]), func(t *testing.T) {
			binding := initialPair()
			binding.CurrentGeneration, binding.LagGeneration = pair[0], pair[1]
			assertRecord(t, firstSelected(controlledIdentity(), binding), true)
		})
	}
}

func testFirstRecoverableAdmission(t *testing.T) {
	type admissionRow struct {
		name  string
		ctx   context.Context
		code  string
		cause error
		held  bool
	}
	rows := []admissionRow{
		{"nil_context", nil, "refused", errShapeV1, true},
		{"nil_context_free_owner", nil, "refused", errShapeV1, false},
		{"busy", context.Background(), "busy", nil, true},
	}
	for _, ended := range endedContexts(t) {
		rows = append(rows, admissionRow{ended.name, ended.ctx, "precommit", ended.err, true})
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s, o, _ := created(t, controlledIdentity())
			release := func() {}
			if row.held {
				release = holdMutex(t, s)
			}
			r, err := joinSelection(t, release, func() (ResultV1, error) {
				return s.SelectFirstV1(row.ctx, controlledIdentity(), initialPair())
			})
			release()
			wantRefusal(t, r, err, row.code, ResultV1{}, row.cause)
			wantEvents(t, o, 0)
			r, err = selectInitial(s)
			wantResult(t, r, err, ResultV1{2, 1, false}, "valid request after released holder")
			wantRecord(t, s, firstSelected(controlledIdentity(), initialPair()))
			wantDirectoryBusy(t, s)
		})
	}
}

func testFirstClosedAdmission(t *testing.T) {
	s, o, dir := created(t, controlledIdentity())
	require(t, s.CloseV1())
	n := len(o.events)
	for _, ended := range endedContexts(t) {
		r, err := s.SelectFirstV1(ended.ctx, controlledIdentity(), initialPair())
		wantRefusal(t, r, err, "precommit", ResultV1{}, ended.err)
	}
	for range 2 {
		r, err := selectInitial(s)
		wantRefusal(t, r, err, "closed", ResultV1{}, nil)
	}
	wantShapeFirst(t, s)
	wantClosed(t, s)
	wantEvents(t, o, n)
	if !bytes.Equal(diskBytes(t, dir), fixtureBytes(unselected(controlledIdentity()))) {
		t.Fatal("closed refusal changed durable bytes")
	}
}

// testFirstClosedLatchedAdmission closes an owner that is also latched and no longer at zero.
func testFirstClosedLatchedAdmission(t *testing.T) {
	s, o, _ := created(t, controlledIdentity())
	cause := errors.New("directory close")
	o.add(faultAt{"close:dir", 2, cause, false})
	r, err := selectInitial(s)
	wantCauses(t, wantDirect(t, r, err, "postcommit_new", ResultV1{2, 1, true}), cause)
	require(t, s.CloseV1())
	n := len(o.events)
	release := holdMutex(t, s)
	r, err = joinSelection(t, release, func() (ResultV1, error) { return selectInitial(s) })
	wantRefusal(t, r, err, "busy", ResultV1{}, nil)
	release()
	r, err = selectInitial(s)
	wantRefusal(t, r, err, "closed", ResultV1{}, nil)
	wantEvents(t, o, n)
}

// testFirstBlockedByDamage retains the complete result of another mutator that failed before or
// after its publication.
func testFirstBlockedByDamage(t *testing.T) {
	write, scratch, dir := errors.New("damage scratch write"), errors.New("damage scratch close"), errors.New("damage directory close")
	for _, row := range []struct {
		name, code string
		result     ResultV1
		faults     []faultAt
		causes     []error
	}{
		{"published", "postcommit_new", ResultV1{2, 2, true}, []faultAt{{"close:dir", 2, dir, false}}, []error{dir}},
		{"unpublished", "precommit", ResultV1{1, 1, true}, []faultAt{
			{"write:outer-control.scratch", 1, write, false},
			{"close:outer-control.scratch", 1, scratch, false},
		}, []error{write, scratch}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, o, _ := created(t, controlledIdentity())
			r, err := selectInitial(s)
			wantResult(t, r, err, ResultV1{2, 1, false}, "first selection")
			for _, f := range row.faults {
				f.nth += o.count(f.event)
				o.add(f)
			}
			r, err = s.RecordDamageV1(context.Background(), 1, initialPair(), reference())
			original := wantLocal(t, r, err, "damage", row.code, row.result)
			wantCauses(t, original, row.causes...)
			n, direct := len(o.events), original.Cause
			r, err = selectInitial(s)
			wantRefusal(t, r, err, "unresolved", row.result, original)
			wantRetained(t, original, "damage", row.code, direct, row.causes...)
			wantShapeFirst(t, s)
			wantEvents(t, o, n)
			wantDirectoryBusy(t, s)
		})
	}
}

func testFirstStaleBeforeIdentity(t *testing.T) {
	s, o, _ := created(t, controlledIdentity())
	r, err := selectInitial(s)
	wantResult(t, r, err, ResultV1{2, 1, false}, "first selection")
	n, other := len(o.events), controlledIdentity()
	other.ChainID[1] = 1
	r, err = s.SelectFirstV1(context.Background(), other, initialPair())
	wantRefusal(t, r, err, "stale", ResultV1{1, 1, false}, nil)
	r, err = selectInitial(s)
	wantRefusal(t, r, err, "stale", ResultV1{1, 1, false}, nil)
	wantShapeFirst(t, s)
	wantEvents(t, o, n)
	wantRecord(t, s, firstSelected(controlledIdentity(), initialPair()))
}

func testFirstIdentity(t *testing.T) {
	for _, row := range []struct {
		name string
		edit func(*IdentityV1)
	}{
		{"installation", func(id *IdentityV1) { id.InstallationID[1] = 1 }},
		{"chain", func(id *IdentityV1) { id.ChainID[1] = 1 }},
		{"genesis", func(id *IdentityV1) { id.GenesisHash[1] = 1 }},
		{"root", func(id *IdentityV1) { id.DatabaseRoot = "/private/other" }},
		{"root_case", func(id *IdentityV1) { id.DatabaseRoot = "/private/Controlled" }},
		{"root_shorter", func(id *IdentityV1) { id.DatabaseRoot = "/private" }},
		{"root_longer", func(id *IdentityV1) { id.DatabaseRoot += "2" }},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, o, _ := created(t, controlledIdentity())
			other := controlledIdentity()
			row.edit(&other)
			r, err := s.SelectFirstV1(context.Background(), other, initialPair())
			wantRefusal(t, r, err, "identity", ResultV1{1, 0, false}, errShapeV1)
			wantEvents(t, o, 0)
			wantRecord(t, s, unselected(controlledIdentity()))
			r, err = selectInitial(s)
			wantResult(t, r, err, ResultV1{2, 1, false}, "matching request after identity refusal")
			wantRecord(t, s, firstSelected(controlledIdentity(), initialPair()))
		})
	}
}

// testFirstIdentityBytes changes one byte at a time through a complete identity field. The root
// keeps its leading slash.
func testFirstIdentityBytes(t *testing.T) {
	size := len(controlledIdentity().DatabaseRoot)
	for _, row := range []struct {
		name     string
		from, to int
		edit     func(*IdentityV1, int)
	}{
		{"installation", 0, 32, func(id *IdentityV1, at int) { id.InstallationID[at] ^= 1 }},
		{"chain", 0, 32, func(id *IdentityV1, at int) { id.ChainID[at] ^= 1 }},
		{"genesis", 0, 32, func(id *IdentityV1, at int) { id.GenesisHash[at] ^= 1 }},
		{"root", 1, size, func(id *IdentityV1, at int) {
			id.DatabaseRoot = id.DatabaseRoot[:at] + "x" + id.DatabaseRoot[at+1:]
		}},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, o, _ := created(t, controlledIdentity())
			for at := row.from; at < row.to; at++ {
				other := controlledIdentity()
				row.edit(&other, at)
				r, err := s.SelectFirstV1(context.Background(), other, initialPair())
				wantRefusal(t, r, err, "identity", ResultV1{1, 0, false}, errShapeV1)
			}
			wantEvents(t, o, 0)
			wantRecord(t, s, unselected(controlledIdentity()))
			r, err := selectInitial(s)
			wantResult(t, r, err, ResultV1{2, 1, false}, "matching request after identity refusals")
		})
	}
}

func selectedAtZero() RecordV1 {
	v := firstSelected(controlledIdentity(), initialPair())
	v.Sequence = 0
	return v
}

func retiredAtZero() RecordV1 {
	v := unselected(controlledIdentity())
	v.Selector, v.Retired = 3, &RetirementV1{initialPair(), 3, reference()}
	return v
}

// withIntent adds a replacement intent whose old pair is the stored one.
func withIntent(v RecordV1) RecordV1 {
	i, old := replacement(), initialPair()
	i.Old = &old
	v.Intent = &i
	return v
}

// testFirstOtherSelector requests the stored pair itself, a pair with another stamp and a pair
// with another database.
func testFirstOtherSelector(t *testing.T) {
	stamped := initialPair()
	stamped.AuthoritySequence = 6
	for _, row := range []struct {
		name   string
		record RecordV1
	}{
		{"selected", selectedAtZero()},
		{"retired", retiredAtZero()},
		{"selected_intent", withIntent(selectedAtZero())},
		{"retired_intent", withIntent(retiredAtZero())},
	} {
		for _, request := range []struct {
			name string
			pair PairBindingV1
		}{
			{"stamp_5", initialPair()},
			{"stamp_6", stamped},
			{"other_database", otherDatabase(initialPair())},
		} {
			t.Run(row.name+"/"+request.name, func(t *testing.T) {
				s, _ := existing(t, row.record)
				o, other := installFaults(t, s), controlledIdentity()
				r, err := s.SelectFirstV1(context.Background(), controlledIdentity(), request.pair)
				wantRefusal(t, r, err, "refused", ResultV1{1, 0, false}, errShapeV1)
				wantEvents(t, o, 0)
				wantRecord(t, s, row.record)
				other.InstallationID[1] = 1
				r, err = s.SelectFirstV1(context.Background(), other, request.pair)
				wantRefusal(t, r, err, "identity", ResultV1{1, 0, false}, errShapeV1)
				wantEvents(t, o, 0)
				wantRecord(t, s, row.record)
			})
		}
	}
}

func testFirstUnselectedAtOne(t *testing.T) {
	v := unselected(controlledIdentity())
	v.Sequence = 1
	s, _ := existing(t, v)
	o := installFaults(t, s)
	r, err := selectInitial(s)
	wantRefusal(t, r, err, "stale", ResultV1{1, 1, false}, nil)
	wantEvents(t, o, 0)
	wantRecord(t, s, v)
}

func testFirstStaleSequence(t *testing.T) {
	for _, sequence := range []uint64{17, distinctBytes, ^uint64(0)} {
		t.Run(fmt.Sprintf("sequence_%d", sequence), func(t *testing.T) {
			v := firstSelected(controlledIdentity(), initialPair())
			v.Sequence = sequence
			s, _ := existing(t, v)
			o := installFaults(t, s)
			r, err := selectInitial(s)
			wantRefusal(t, r, err, "stale", ResultV1{1, sequence, false}, nil)
			wantEvents(t, o, 0)
			wantRecord(t, s, v)
		})
	}
}

func testFirstDamagedImage(t *testing.T) {
	image := fixtureBytes(unselected(controlledIdentity()))
	t.Run("durable", func(t *testing.T) {
		dir := directory(t)
		writeFixture(t, dir, image[:len(image)-1])
		s, err := OpenV1(dir, controlledIdentity())
		e := wantNoStore(t, s, err, "integrity")
		wantCauses(t, e, errShapeV1)
	})
	t.Run("owned", func(t *testing.T) {
		s, o, dir := created(t, controlledIdentity())
		s.image = bytes.Clone(image[:len(image)-1])
		r, err := selectInitial(s)
		wantRefusal(t, r, err, "integrity", ResultV1{1, 0, false}, errShapeV1)
		wantEvents(t, o, 0)
		_, err = s.ObserveV1()
		_ = wantLocal(t, ResultV1{}, err, "observe", "integrity", ResultV1{})
		wantReopened(t, s, dir, unselected(controlledIdentity()))
	})
	t.Run("owned_repeat", func(t *testing.T) {
		s, o, _ := created(t, controlledIdentity())
		s.image = bytes.Clone(image[:len(image)-1])
		for range 2 {
			r, err := selectInitial(s)
			wantRefusal(t, r, err, "integrity", ResultV1{1, 0, false}, errShapeV1)
		}
		r, err := s.RecoverV1()
		wantResult(t, r, err, ResultV1{}, "integrity refusal retained an attempt")
		wantEvents(t, o, 0)
	})
}

// testFirstDamagedImagePriority combines a truncated owned image with one neighboring refusal.
func testFirstDamagedImagePriority(t *testing.T) {
	t.Run("before_identity", func(t *testing.T) {
		s, o, _ := created(t, controlledIdentity())
		s.image = bytes.Clone(s.image[:len(s.image)-1])
		other := controlledIdentity()
		other.InstallationID[1] = 1
		r, err := s.SelectFirstV1(context.Background(), other, initialPair())
		wantRefusal(t, r, err, "integrity", ResultV1{1, 0, false}, errShapeV1)
		wantEvents(t, o, 0)
	})
	t.Run("after_stale", func(t *testing.T) {
		s, o, _ := created(t, controlledIdentity())
		r, err := selectInitial(s)
		wantResult(t, r, err, ResultV1{2, 1, false}, "first selection")
		n := len(o.events)
		s.image = bytes.Clone(s.image[:len(s.image)-1])
		r, err = selectInitial(s)
		wantRefusal(t, r, err, "stale", ResultV1{1, 1, false}, nil)
		wantEvents(t, o, n)
	})
}

// testFirstCleanWriteFailure keeps the recorder of the failed attempt through a retry on the same
// owner, so the files of both attempts stay counted. A reopened owner gets its own recorder.
func testFirstCleanWriteFailure(t *testing.T) {
	for _, next := range []string{"retry", "reopen"} {
		t.Run(next, func(t *testing.T) {
			s, o, dir := created(t, controlledIdentity())
			cause := errors.New("scratch write")
			o.add(faultAt{"write:outer-control.scratch", 1, cause, false})
			r, err := selectInitial(s)
			wantCauses(t, wantDirect(t, r, err, "precommit", ResultV1{1, 0, false}), cause)
			wantControlEffects(t, o, 0, 0)
			wantRenames(t, o, 0)
			owner, second := s, o
			if next == "retry" {
				wantRecord(t, s, unselected(controlledIdentity()))
			} else {
				owner = wantReopened(t, s, dir, unselected(controlledIdentity()))
				second = installFaults(t, owner)
			}
			wantConsumed(t, o)
			wantLeaf(t, dir, "outer-control.pending", false)
			o.faults = nil
			o.resetCounts()
			r, err = selectInitial(owner)
			wantResult(t, r, err, ResultV1{2, 1, false}, "selection after clean write failure")
			wantRecord(t, owner, firstSelected(controlledIdentity(), initialPair()))
			wantDirectoryBusy(t, owner)
			wantOnePublication(t, second, dir)
			wantConsumed(t, o)
		})
	}
}

// latchedRow arms one failure and returns its expected ordered leaves after the call.
type latchedRow struct {
	name, code string
	result     ResultV1
	published  bool
	renames    int
	arm        func(*Store, *observedFS) func() []error
}

func armFaults(faults ...faultAt) func(*Store, *observedFS) func() []error {
	return func(_ *Store, o *observedFS) func() []error {
		var causes []error
		for _, f := range faults {
			o.add(f)
			causes = append(causes, f.err)
		}
		return func() []error { return causes }
	}
}

// armReportedRename publishes through the recorded rename before reporting the error.
func armReportedRename(cause error) func(*Store, *observedFS) func() []error {
	return func(s *Store, _ *observedFS) func() []error {
		causes := []error{cause}
		rename, remove := s.ops.rename, s.ops.remove
		s.ops.rename = func(from, to string) error {
			if err := rename(from, to); err != nil {
				return err
			}
			return cause
		}
		s.ops.remove = func(path string) error {
			err := remove(path)
			if err != nil {
				causes = append(causes, err)
			}
			return err
		}
		return func() []error { return causes }
	}
}

func latchedRows() []latchedRow {
	before, after := fmt.Errorf("before rename: %w", syscall.EIO), fmt.Errorf("after rename: %w", syscall.EIO)
	return []latchedRow{
		{"write_and_scratch_close", "precommit", ResultV1{1, 0, true}, false, 0, armFaults(
			faultAt{"write:outer-control.scratch", 1, errors.New("scratch write"), false},
			faultAt{"close:outer-control.scratch", 1, errors.New("scratch close"), false})},
		{"publication_directory_close", "postcommit_new", ResultV1{2, 1, true}, true, 1, armFaults(
			faultAt{"close:dir", 2, errors.New("directory close"), false})},
		{"rename_eio_before_effect", "unresolved", ResultV1{3, 0, true}, false, 1, armFaults(
			faultAt{"rename", 1, before, false})},
		{"rename_eio_after_effect", "unresolved", ResultV1{3, 0, true}, true, 1, armReportedRename(after)},
	}
}

func testFirstLatched(t *testing.T) {
	for _, row := range latchedRows() {
		for _, next := range []string{"observe", "select"} {
			t.Run(row.name+"/"+next, func(t *testing.T) { checkFirstLatched(t, row, next) })
		}
	}
}

func checkFirstLatched(t *testing.T, row latchedRow, next string) {
	t.Helper()
	none, chosen := unselected(controlledIdentity()), firstSelected(controlledIdentity(), initialPair())
	s, o, dir := created(t, controlledIdentity())
	causes := row.arm(s, o)
	r, err := selectInitial(s)
	e := wantDirect(t, r, err, row.code, row.result)
	want := causes()
	wantCauses(t, e, want...)
	wantRenames(t, o, row.renames)
	if row.name == "rename_eio_after_effect" {
		wantScratchAbsent(t, want, s.dir)
	}
	n, direct := len(o.events), e.Cause
	if next == "select" {
		r, err = selectInitial(s)
		wantRefusal(t, r, err, "unresolved", row.result, e)
		wantRetained(t, e, "select_first", row.code, direct, want...)
		wantEvents(t, o, n)
	}
	checkBlockedNext(t, s, o, e, row.result, none, chosen)
	wantRetained(t, e, "select_first", row.code, direct, want...)
	wantDirectoryBusy(t, s)
	if o.count("ack") != 0 || o.count("open:outer-control") != 0 {
		t.Fatal("latched selection acknowledged or read back control")
	}
	wantConsumed(t, o)
	wantLeaf(t, dir, "outer-control.pending", true)
	durable := none
	if row.published {
		durable = chosen
	}
	if !bytes.Equal(diskBytes(t, dir), fixtureBytes(durable)) {
		t.Fatal("durable image differs from the actual rename effect")
	}
	require(t, s.CloseV1())
	fresh, err := OpenV1(dir, controlledIdentity())
	_ = wantNoStore(t, fresh, err, "unresolved")
}

// wantScratchAbsent requires the cleanup path error left by an already renamed scratch in the
// directory of the store.
func wantScratchAbsent(t *testing.T, causes []error, dir string) {
	t.Helper()
	if len(causes) != 2 {
		t.Fatalf("rename and cleanup causes: %v", causes)
	}
	var e *fs.PathError
	if !errors.As(causes[1], &e) || e.Op != "remove" || e.Path != filepath.Join(dir, "outer-control.scratch") || !errors.Is(e, syscall.ENOENT) {
		t.Fatalf("scratch cleanup cause: %T %v", causes[1], causes[1])
	}
}

// loseAcknowledgement completes publication and cleanup before losing only the acknowledgement.
// It returns the selection failure and the injected cause.
func loseAcknowledgement(t *testing.T) (*Store, *observedFS, string, *ErrorV1, error) {
	t.Helper()
	s, o, dir := created(t, controlledIdentity())
	cause := errors.New("acknowledgement lost")
	o.add(faultAt{"ack", 1, cause, false})
	r, err := selectInitial(s)
	e := wantDirect(t, r, err, "unresolved", ResultV1{3, 0, true})
	if !sameError(e.Cause, cause) {
		t.Fatalf("acknowledgement cause was replaced: %T %v", e.Cause, e.Cause)
	}
	return s, o, dir, e, cause
}

// wantObserved checks one unresolved observation, its exact record and its direct cause.
func wantObserved(t *testing.T, s *Store, want RecordV1, cause *ErrorV1) {
	t.Helper()
	got, err := s.ObserveV1()
	e := wantLocal(t, ResultV1{}, err, "observe", "unresolved", ResultV1{})
	if !reflect.DeepEqual(got, want) || !sameError(e.Cause, cause) {
		t.Fatalf("unresolved observation: %+v cause %v", got, e.Cause)
	}
}

func testFirstLostAcknowledgement(t *testing.T) {
	t.Run("select_again", func(t *testing.T) {
		s, o, dir, original, lost := loseAcknowledgement(t)
		n := len(o.events)
		r, err := selectInitial(s)
		wantRefusal(t, r, err, "unresolved", ResultV1{3, 0, true}, original)
		wantRetained(t, original, "select_first", "unresolved", lost, lost)
		wantEvents(t, o, n)
		wantOnePublication(t, o, dir)
	})
	for _, readable := range []bool{true, false} {
		t.Run(fmt.Sprintf("recover_readable_%t", readable), func(t *testing.T) { checkFirstRecovery(t, readable) })
	}
	t.Run("recover_after_refusal", testFirstRecoveryAfterRefusal)
}

func checkFirstRecovery(t *testing.T, readable bool) {
	t.Helper()
	chosen := firstSelected(controlledIdentity(), initialPair())
	s, o, dir, original, lost := loseAcknowledgement(t)
	wantObserved(t, s, RecordV1{}, original)
	wantOnePublication(t, o, dir)
	code, result, record := "postcommit_new", ResultV1{2, 1, true}, chosen
	refused := errors.New("control open refused")
	if !readable {
		o.add(faultAt{"open:outer-control", 1, refused, false})
		code, result, record = "unreadable", ResultV1{3, 0, true}, RecordV1{}
	}
	r, err := s.RecoverV1()
	e := wantLocal(t, r, err, "recover", code, result)
	retained, direct := original, lost
	if readable {
		if !sameError(e.Cause, original) {
			t.Fatal("recovery replaced the original selection failure")
		}
	} else {
		wantCauses(t, e, original, refused)
		retained, direct = e, e.Cause
	}
	if o.count("open:outer-control") != 1 {
		t.Fatalf("recovery control reads: %d", o.count("open:outer-control"))
	}
	n := len(o.events)
	wantObserved(t, s, record, retained)
	r, err = s.RecoverV1()
	e = wantLocal(t, r, err, "recover", "unresolved", result)
	if !sameError(e.Cause, retained) {
		t.Fatal("repeated recovery replaced the retained failure")
	}
	r, err = selectInitial(s)
	wantRefusal(t, r, err, "unresolved", result, retained)
	wantRetained(t, original, "select_first", "unresolved", lost, lost)
	if !readable {
		wantRetained(t, retained, "recover", "unreadable", direct, original, refused)
	}
	r, err = s.RecoverV1()
	e = wantLocal(t, r, err, "recover", "unresolved", result)
	if !sameError(e.Cause, retained) {
		t.Fatal("refused selection changed the retained recovery failure")
	}
	wantEvents(t, o, n)
	wantConsumed(t, o)
	wantReopened(t, s, dir, chosen)
}

// testFirstRecoveryAfterRefusal requires each listed refusal to leave the one recovery read available.
func testFirstRecoveryAfterRefusal(t *testing.T) {
	chosen, canceled := firstSelected(controlledIdentity(), initialPair()), endedContexts(t)[0]
	for _, row := range []struct {
		name, root, code string
		ctx              context.Context
		result           ResultV1
		cause            error
	}{
		{"shape", "relative", "refused", context.Background(), ResultV1{}, errShapeV1},
		{"nil_context", chosen.Identity.DatabaseRoot, "refused", nil, ResultV1{}, errShapeV1},
		{"canceled", chosen.Identity.DatabaseRoot, "precommit", canceled.ctx, ResultV1{}, canceled.err},
		{"busy", chosen.Identity.DatabaseRoot, "busy", context.Background(), ResultV1{}, nil},
		{"unresolved", chosen.Identity.DatabaseRoot, "unresolved", context.Background(), ResultV1{3, 0, true}, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, o, dir, original, lost := loseAcknowledgement(t)
			n, id := len(o.events), controlledIdentity()
			id.DatabaseRoot = row.root
			cause := row.cause
			if row.name == "unresolved" {
				cause = original
			}
			release := func() {}
			if row.name == "busy" {
				release = holdMutex(t, s)
			}
			r, err := joinSelection(t, release, func() (ResultV1, error) {
				return s.SelectFirstV1(row.ctx, id, initialPair())
			})
			release()
			wantRefusal(t, r, err, row.code, row.result, cause)
			wantRetained(t, original, "select_first", "unresolved", lost, lost)
			wantEvents(t, o, n)
			r, err = s.RecoverV1()
			e := wantLocal(t, r, err, "recover", "postcommit_new", ResultV1{2, 1, true})
			if !sameError(e.Cause, original) || o.count("open:outer-control") != 1 {
				t.Fatalf("recovery after refusal: cause %v, control reads %d", e.Cause, o.count("open:outer-control"))
			}
			wantObserved(t, s, chosen, original)
			wantReopened(t, s, dir, chosen)
		})
	}
}

func testFirstContention(t *testing.T) {
	s, o, dir := created(t, controlledIdentity())
	o.block = "write:outer-control.scratch"
	o.entered, o.resume = make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(o.resume) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan struct{})
	var first ResultV1
	var failure error
	go func() {
		defer close(finished)
		first, failure = s.SelectFirstV1(ctx, controlledIdentity(), initialPair())
	}()
	defer func() {
		resume()
		await(t, finished)
	}()
	await(t, o.entered)
	cancel()
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("admitted context is not canceled")
	}
	n := len(o.events)
	r, err := joinSelection(t, resume, func() (ResultV1, error) { return selectInitial(s) })
	wantRefusal(t, r, err, "busy", ResultV1{}, nil)
	wantEvents(t, o, n)
	resume()
	await(t, finished)
	wantResult(t, first, failure, ResultV1{2, 1, false}, "admitted selection after late cancellation")
	r, err = selectInitial(s)
	wantRefusal(t, r, err, "stale", ResultV1{1, 1, false}, nil)
	wantRecord(t, s, firstSelected(controlledIdentity(), initialPair()))
	wantOnePublication(t, o, dir)
}

// lockProbe is one independent open of the directory, the releases seen at that time and one
// observation of the selecting store.
type lockProbe struct {
	store       *Store
	err         error
	releases    int
	record      RecordV1
	observation error
}

// testFirstDirectoryLock opens the directory independently and observes the selecting store at the
// scratch write, at the acknowledgement and after the selection.
func testFirstDirectoryLock(t *testing.T) {
	s, o, dir := created(t, controlledIdentity())
	var probes []lockProbe
	probe := func() {
		other, err := OpenV1(dir, controlledIdentity())
		if other != nil {
			t.Cleanup(func() { require(t, other.CloseV1()) })
		}
		record, observation := s.ObserveV1()
		probes = append(probes, lockProbe{other, err, o.releases, record, observation})
	}
	write, ack := s.ops.write, s.ops.ack
	s.ops.write = func(f *os.File, b []byte) (int, error) {
		probe()
		return write(f, b)
	}
	s.ops.ack = func() error {
		probe()
		return ack()
	}
	r, err := selectInitial(s)
	probe()
	wantResult(t, r, err, ResultV1{2, 1, false}, "first selection")
	if len(probes) != 3 {
		t.Fatalf("independent opens: got %d want 3", len(probes))
	}
	for at, p := range probes {
		_ = wantNoStore(t, p.store, p.err, "busy")
		if p.releases != 0 {
			t.Fatalf("open %d saw %d directory releases", at, p.releases)
		}
	}
	for _, p := range probes[:2] {
		_ = wantLocal(t, ResultV1{}, p.observation, "observe", "busy", ResultV1{})
		if !reflect.DeepEqual(p.record, RecordV1{}) {
			t.Fatal("observation during file work exposed a record")
		}
	}
	require(t, probes[2].observation)
	got, want := probes[2].record, firstSelected(controlledIdentity(), initialPair())
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("observation after the selection: got %+v %+v want %+v", got, got.Selected, want.Selected)
	}
	wantOnePublication(t, o, dir)
	wantReopened(t, s, dir, want)
	if o.releases != 1 {
		t.Fatalf("directory releases after close: %d", o.releases)
	}
}

// expiringContext records the names of its called context methods in order and ends a real
// context at the first call. An Err that comes first reports the state before that end, a later
// Err reports the cancellation. Done and Value answer after the end. Deadline is a fixed past time.
type expiringContext struct {
	parent context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	calls  []string
	// ownerFree reports whether a call found the mutex of owner free.
	owner     *Store
	ownerFree bool
}

func newExpiringContext() *expiringContext {
	parent, cancel := context.WithCancel(context.Background())
	return &expiringContext{parent: parent, cancel: cancel}
}

// end records one inspection and ends the context. The caller holds the lock.
func (c *expiringContext) end(method string) {
	c.calls = append(c.calls, method)
	if c.owner != nil && c.owner.mu.TryLock() {
		c.owner.mu.Unlock()
		c.ownerFree = true
	}
	c.cancel()
}

func (c *expiringContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.parent.Err()
	c.end("Err")
	return err
}

func (c *expiringContext) Done() <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.end("Done")
	return c.parent.Done()
}

func (c *expiringContext) Deadline() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.end("Deadline")
	return time.Unix(0, 0), true
}

func (c *expiringContext) Value(key any) any {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.end("Value")
	return c.parent.Value(key)
}

// wantInspections compares the called context methods in order.
func wantInspections(t *testing.T, c *expiringContext, want ...string) {
	t.Helper()
	c.mu.Lock()
	calls := slices.Clone(c.calls)
	c.mu.Unlock()
	if !slices.Equal(calls, want) {
		t.Fatalf("context inspections: got %v want %v", calls, want)
	}
}

// outcome is one expected selection result. An empty code is success, and joined file
// failures are compared by ordered leaves instead of direct identity.
type outcome struct {
	code   string
	result ResultV1
	cause  error
	joined bool
}

// decisionRow gives the outcome under an expiring context and then under a live one.
// An unresolved next outcome carries the retained original error as its direct cause.
// The first call adds acks acknowledgements, renames renames and no open of the control file.
type decisionRow struct {
	name, root  string
	prepare     func(*testing.T, *Store, *observedFS) *ErrorV1
	first, next outcome
	acks        int
	renames     int
}

func armOne(event string, cause error, nth int) func(*testing.T, *Store, *observedFS) *ErrorV1 {
	return func(_ *testing.T, _ *Store, o *observedFS) *ErrorV1 {
		o.add(faultAt{event, nth, cause, false})
		return nil
	}
}

func admittedDecisionRows() []decisionRow {
	const root = "/private/controlled"
	cause := errors.New("file fault")
	selection := outcome{result: ResultV1{2, 1, false}}
	stale := outcome{code: "stale", result: ResultV1{1, 1, false}}
	identityRefusal := outcome{code: "identity", result: ResultV1{1, 0, false}, cause: errShapeV1}
	integrity := outcome{code: "integrity", result: ResultV1{1, 0, false}, cause: errShapeV1}
	unknown := outcome{code: "unresolved", result: ResultV1{3, 0, true}}
	truncate := func(_ *testing.T, s *Store, _ *observedFS) *ErrorV1 {
		s.image = bytes.Clone(s.image[:len(s.image)-1])
		return nil
	}
	return []decisionRow{
		{"published", root, nil, selection, stale, 1, 1},
		{"identity", "/private/other", nil, identityRefusal, selection, 0, 0},
		{"integrity", root, truncate, integrity, integrity, 0, 0},
		{
			"write_failure", root, armOne("write:outer-control.scratch", cause, 1),
			outcome{"precommit", ResultV1{1, 0, false}, cause, true},
			selection, 0, 0,
		},
		{
			"publication_directory_close", root, armOne("close:dir", cause, 2),
			outcome{"postcommit_new", ResultV1{2, 1, true}, cause, true},
			outcome{code: "unresolved", result: ResultV1{2, 1, true}},
			0, 1,
		},
		{
			"rename_eio", root, armOne("rename", syscall.EIO, 1),
			outcome{"unresolved", ResultV1{3, 0, true}, syscall.EIO, true},
			unknown, 0, 1,
		},
		{
			"lost_acknowledgement", root, armOne("ack", cause, 1),
			outcome{"unresolved", ResultV1{3, 0, true}, cause, false},
			unknown, 1, 1,
		},
	}
}

// refusedDecisionRows end after the context check but before the lock is transferred.
func refusedDecisionRows() []decisionRow {
	const root = "/private/controlled"
	busy, closed := outcome{code: "busy"}, outcome{code: "closed"}
	unknown := outcome{code: "unresolved", result: ResultV1{3, 0, true}}
	stale := outcome{code: "stale", result: ResultV1{1, 1, false}}
	return []decisionRow{
		{"busy", root, nil, busy, busy, 0, 0},
		{"closed", root, func(t *testing.T, s *Store, _ *observedFS) *ErrorV1 {
			require(t, s.CloseV1())
			return nil
		}, closed, closed, 0, 0},
		{"blocked", root, func(t *testing.T, s *Store, o *observedFS) *ErrorV1 {
			o.add(faultAt{"rename", 1, syscall.EIO, false})
			r, err := selectInitial(s)
			e := wantDirect(t, r, err, "unresolved", ResultV1{3, 0, true})
			wantCauses(t, e, syscall.EIO)
			return e
		}, outcome{"unresolved", ResultV1{3, 0, true}, syscall.EIO, false}, unknown, 0, 0},
		{"stale", root, func(t *testing.T, s *Store, _ *observedFS) *ErrorV1 {
			r, err := selectInitial(s)
			wantResult(t, r, err, ResultV1{2, 1, false}, "first selection")
			return nil
		}, stale, stale, 0, 0},
	}
}

// wantOutcome compares the complete outcome and rejects a cancellation leaf.
func wantOutcome(t *testing.T, r ResultV1, err error, want outcome) *ErrorV1 {
	t.Helper()
	if want.code == "" {
		wantResult(t, r, err, want.result, "selection")
		return nil
	}
	e := wantDirect(t, r, err, want.code, want.result)
	if errors.Is(err, context.Canceled) {
		t.Fatal("result carries a cancellation observed after the context check")
	}
	if want.joined {
		wantCauses(t, e, want.cause)
	} else if !sameError(e.Cause, want.cause) {
		t.Fatalf("cause %T %v; want %T %v", e.Cause, e.Cause, want.cause, want.cause)
	}
	return e
}

func testFirstContextDecision(t *testing.T) {
	for _, row := range slices.Concat(admittedDecisionRows(), refusedDecisionRows()) {
		t.Run(row.name, func(t *testing.T) {
			s, o, _ := created(t, controlledIdentity())
			var retained *ErrorV1
			if row.prepare != nil {
				retained = row.prepare(t, s, o)
			}
			checkContextDecision(t, s, o, row, retained)
		})
	}
	stored, otherSelected, otherRetired := otherDatabase(initialPair()), selectedAtZero(), retiredAtZero()
	otherSelected.Selected, otherRetired.Retired.Old = &stored, stored
	for _, row := range []struct {
		name   string
		record RecordV1
	}{
		{"selector_2", selectedAtZero()},
		{"selector_3", retiredAtZero()},
		{"selector_2_other_database", otherSelected},
		{"selector_3_other_database", otherRetired},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, _ := existing(t, row.record)
			o := installFaults(t, s)
			refused := outcome{code: "refused", result: ResultV1{1, 0, false}, cause: errShapeV1}
			checkContextDecision(t, s, o, decisionRow{root: row.record.Identity.DatabaseRoot, first: refused, next: refused}, nil)
		})
	}
}

// checkContextDecision takes the original error of an owner that is already blocked. Its code
// and injected cause are the first code and cause of the row. It holds the owner mutex through
// both calls of a busy row and then selects on the released owner. The directory of an open owner
// is opened independently after these calls.
func checkContextDecision(t *testing.T, s *Store, o *observedFS, row decisionRow, retained *ErrorV1) {
	t.Helper()
	ctx, id := newExpiringContext(), controlledIdentity()
	id.DatabaseRoot, ctx.owner = row.root, s
	injected := row.first.cause
	var direct error
	if retained != nil {
		row.first.cause, direct = retained, retained.Cause
	}
	release := func() {}
	if row.first.code == "busy" {
		release = holdMutex(t, s)
	}
	acks, opens, renames := o.count("ack"), o.count("open:outer-control"), o.count("rename")
	r, err := joinSelection(t, release, func() (ResultV1, error) { return s.SelectFirstV1(ctx, id, initialPair()) })
	e := wantOutcome(t, r, err, row.first)
	wantControlEffects(t, o, acks+row.acks, opens)
	wantRenames(t, o, renames+row.renames)
	wantInspections(t, ctx, "Err")
	if ctx.ownerFree == (row.first.code == "busy") {
		t.Fatalf("owner mutex free at the context check: %t", ctx.ownerFree)
	}
	if retained == nil && e != nil {
		retained, direct = e, e.Cause
	}
	if row.next.code == "unresolved" {
		row.next.cause = retained
	}
	r, err = joinSelection(t, release, func() (ResultV1, error) { return selectInitial(s) })
	_ = wantOutcome(t, r, err, row.next)
	if row.next.code == "unresolved" {
		wantRetained(t, retained, "select_first", row.first.code, direct, injected)
	}
	if row.first.code == "busy" {
		release()
		r, err = selectInitial(s)
		wantResult(t, r, err, ResultV1{2, 1, false}, "selection after released holder")
		wantRecord(t, s, firstSelected(controlledIdentity(), initialPair()))
	}
	if row.first.code != "closed" {
		wantDirectoryBusy(t, s)
	}
}

// initialH1 returns a policy store with a live incident and its intent for an initial pair.
func initialH1(t *testing.T) (*policycontrol.Store, IntentV1) {
	t.Helper()
	p, intent := h1Policy(t)
	pair := *intent.Old
	pair.CurrentGeneration, pair.LagGeneration, pair.AuthoritySequence = 1, 2, 5
	intent.Old = &pair
	return p, intent
}

// testFirstNextProtected runs the next operation that reads the retained identity or intent.
func testFirstNextProtected(t *testing.T) {
	t.Run("after_refusal", testFirstProtectedAfterRefusal)
	t.Run("after_selection", testFirstProtectedAfterSelection)
	t.Run("stored_intent", testFirstStoredIntentAfterRefusal)
}

// testFirstProtectedAfterRefusal requests another valid network wherever the refusal comes before
// the identity comparison.
func testFirstProtectedAfterRefusal(t *testing.T) {
	p, intent := initialH1(t)
	other, stamped := identity(), *intent.Old
	other.ChainID[1], stamped.AuthoritySequence = 1, 6
	invalid := other
	invalid.DatabaseRoot = "relative"
	old, live, canceled := ResultV1{1, 0, false}, context.Background(), endedContexts(t)[0]
	for _, row := range []struct {
		name   string
		ctx    context.Context
		id     IdentityV1
		pair   PairBindingV1
		code   string
		result ResultV1
		cause  error
	}{
		{"identity", live, other, *intent.Old, "identity", old, errShapeV1},
		{"selector", live, identity(), stamped, "refused", old, errShapeV1},
		{"other_database", live, identity(), otherDatabase(*intent.Old), "refused", old, errShapeV1},
		{"shape", live, invalid, *intent.Old, "refused", ResultV1{}, errShapeV1},
		{"nil_context", nil, other, *intent.Old, "refused", ResultV1{}, errShapeV1},
		{"canceled", canceled.ctx, other, *intent.Old, "precommit", ResultV1{}, canceled.err},
		{"busy", live, other, *intent.Old, "busy", ResultV1{}, nil},
	} {
		t.Run(row.name, func(t *testing.T) {
			v := firstSelected(identity(), *intent.Old)
			v.Sequence = 0
			s, _ := existing(t, v)
			o, release := installFaults(t, s), func() {}
			if row.name == "busy" {
				release = holdMutex(t, s)
			}
			r, err := joinSelection(t, release, func() (ResultV1, error) { return s.SelectFirstV1(row.ctx, row.id, row.pair) })
			release()
			wantRefusal(t, r, err, row.code, row.result, row.cause)
			wantEvents(t, o, 0)
			r, err = s.PersistIntentV1(live, 0, intent, p)
			wantResult(t, r, err, ResultV1{2, 1, false}, "intent after refused selection")
			v.Sequence, v.Intent = 1, &intent
			wantRecord(t, s, v)
		})
	}
}

func testFirstProtectedAfterSelection(t *testing.T) {
	p, intent := initialH1(t)
	for _, name := range []string{"published", "stale"} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := created(t, identity())
			r, err := s.SelectFirstV1(context.Background(), identity(), *intent.Old)
			wantResult(t, r, err, ResultV1{2, 1, false}, "first selection")
			if name == "stale" {
				other := identity()
				other.ChainID[1] = 1
				r, err = s.SelectFirstV1(context.Background(), other, *intent.Old)
				wantRefusal(t, r, err, "stale", ResultV1{1, 1, false}, nil)
			}
			r, err = s.PersistIntentV1(context.Background(), 1, intent, p)
			wantResult(t, r, err, ResultV1{2, 2, false}, "intent after selection")
			v := firstSelected(identity(), *intent.Old)
			v.Sequence, v.Intent = 2, &intent
			wantRecord(t, s, v)
		})
	}
}

// testFirstStoredIntentAfterRefusal repeats a stored intent after its policy store advanced. Only
// an owner that still holds the intent accepts the original observation.
func testFirstStoredIntentAfterRefusal(t *testing.T) {
	p, intent := initialH1(t)
	policyChange(t, p, originalOwner(intent), func(tx *policycontrol.Tx) error {
		return tx.PutRow(policycontrol.KindAudit, []byte("after"), []byte("unrelated"))
	})
	for _, row := range []struct {
		name string
		pair PairBindingV1
	}{
		{"stored_pair", *intent.Old},
		{"other_database", otherDatabase(*intent.Old)},
	} {
		t.Run(row.name, func(t *testing.T) {
			v := firstSelected(identity(), *intent.Old)
			v.Sequence, v.Intent = 0, &intent
			s, _ := existing(t, v)
			o := installFaults(t, s)
			r, err := s.SelectFirstV1(context.Background(), identity(), row.pair)
			wantRefusal(t, r, err, "refused", ResultV1{1, 0, false}, errShapeV1)
			r, err = s.PersistIntentV1(context.Background(), 0, intent, p)
			wantResult(t, r, err, ResultV1{1, 0, false}, "stored intent after refused selection")
			wantEvents(t, o, 0)
			wantRecord(t, s, v)
		})
	}
}
