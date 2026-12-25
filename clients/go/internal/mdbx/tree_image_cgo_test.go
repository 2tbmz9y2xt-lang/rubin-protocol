//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"weak"
)

// Only a directly observed schema mismatch is a comparable catalog fact.
func TestTreeImageCatalogObservationV1(t *testing.T) {
	ioErr := nativeError(operationUpdate, codeEIO)
	badDBI := nativeError(operationUpdate, codeBadDBI)
	corrupt := nativeError(operationUpdate, codeCorrupted)
	withCause := treeIntegrity(operationUpdate, ioErr)
	measured := treeIntegrity(operationGet, nil)
	wrapped := fmt.Errorf("catalog: %w", measured)
	for _, tc := range []struct {
		name                  string
		input, wantErr, cause error
		match                 bool
	}{
		{"equal", nil, nil, nil, true},
		{"measured", measured, nil, nil, false},
		{"measured-schema", treeIntegrity(operationUpdate, errSchema), nil, nil, false},
		{"native-io", ioErr, ioErr, nil, false},
		{"native-bad-dbi", badDBI, badDBI, nil, false},
		{"native-corruption", corrupt, corrupt, nil, false},
		{"unrelated-cause", withCause, withCause, ioErr, false},
		{"wrapped", wrapped, wrapped, measured, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			match, err := imageCatalogObservationV1(tc.input)
			if match != tc.match || !sameError(err, tc.wantErr) || !sameError(errors.Unwrap(err), tc.cause) {
				t.Fatalf("observation = (%t, %v), want (%t, %v) with original cause %v", match, err, tc.match, tc.wantErr, tc.cause)
			}
		})
	}
}

// tiOutcome is how one UpdateImageV1 call ended: returned with r, or unwound with the
// recovered panic value (nil for Goexit). The rest is observed on the caller's account a
// inside WithOperation, holding hold bytes (0 or 1), after the call returns or unwinds:
// original and account are *a before and after the call, before and after the state that
// original names, live the live sum, and reuse and reuseLive the result and live sum of a
// further one-byte a.WithReservation. inside holds the live sum read at the start of each
// planner call, and allocated the bytes the call allocated when it returned. wantZero marks
// a planner that zeroes *a.
type tiOutcome struct {
	r                 tsResult
	live              uint64
	returned          bool
	recovered         any
	original, account OperationAccount
	before, after     operationAccountState
	reuse             error
	reuseLive         uint64
	wantZero          bool
	wantCharged       bool
	baseLive          uint64
	hold              uint64
	inside            []uint64
	allocated         uint64
}

// tiPlanner counts calls and keeps the last Reader. From its second call on it
// reads meta key 0x02 through the kept Reader and meta keys 0x00 and 0x02
// through the live Reader before it calls outcome. replays counts the Replay
// calls of the publication that outcome returns. want02 and want02Present are the meta key
// 0x02 value and presence that the live Reader of a repeated call must read.
type tiPlanner struct {
	calls          int
	replays        *int
	kept           *Reader
	expiredValue   []byte
	expiredPresent bool
	expired        error
	live           []byte
	liveErr        error
	live02         []byte
	live02Present  bool
	live02Err      error
	want02         []byte
	want02Present  bool
	outcome        func(*Reader) (TreeImagePublicationV1, error)
}

func (p *tiPlanner) imagePlan(r *Reader) (TreeImagePublicationV1, error) {
	p.calls++
	if p.kept != nil {
		p.expiredValue, p.expiredPresent, p.expired = p.kept.Get(TreeSchemaV1DBIs()[0], []byte{2})
		p.live, _, p.liveErr = r.Get(TreeSchemaV1DBIs()[0], []byte{0})
		p.live02, p.live02Present, p.live02Err = r.Get(TreeSchemaV1DBIs()[0], []byte{2})
	}
	p.kept = r
	return p.outcome(r)
}

func tiInvoke(s *Store, a *OperationAccount, planner func(*Reader) (TreeImagePublicationV1, error)) tsResult {
	var r tsResult
	r.truth, r.stage, r.index, r.err = s.UpdateImageV1(a, planner)
	return r
}

// tiCall runs one UpdateImageV1 on a fresh goroutine inside WithOperation(kind) while the
// caller holds hold bytes (0 or 1) on the account.
func tiCall(s *Store, o *OperationReservationOwner, kind OperationKind, hold uint64, planner func(*Reader) (TreeImagePublicationV1, error)) tiOutcome {
	return tiCallAccount(s, o, kind, hold, func(*OperationAccount) func(*Reader) (TreeImagePublicationV1, error) { return planner })
}

// tiCallAccount is tiCall with the planner that bind returns for the account WithOperation
// passes.
func tiCallAccount(s *Store, o *OperationReservationOwner, kind OperationKind, hold uint64, bind func(*OperationAccount) func(*Reader) (TreeImagePublicationV1, error)) tiOutcome {
	out := tiOutcome{hold: hold}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { out.recovered = recover() }()
		_ = o.WithOperation(kind, func(a *OperationAccount) error {
			if hold == 0 {
				tiObserve(s, o, a, bind, &out)
				return nil
			}
			return a.WithReservation(hold, func() error { tiObserve(s, o, a, bind, &out); return nil })
		})
	}()
	<-done
	return out
}

// tiObserve runs one UpdateImageV1 on a and records the account observations into out.
func tiObserve(s *Store, o *OperationReservationOwner, a *OperationAccount, bind func(*OperationAccount) func(*Reader) (TreeImagePublicationV1, error), out *tiOutcome) {
	out.original, out.before = *a, *a.shared
	defer func() {
		out.account, out.after, out.live = *a, *out.original.shared, reservationLive(o)
		out.reuse = a.WithReservation(1, func() error { out.reuseLive = reservationLive(o); return nil })
	}()
	planner := bind(a)
	if planner != nil {
		inner := planner
		planner = func(r *Reader) (TreeImagePublicationV1, error) {
			out.inside = append(out.inside, reservationLive(o))
			return inner(r)
		}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	out.r = tiInvoke(s, a, planner)
	runtime.ReadMemStats(&after)
	out.returned, out.allocated = true, after.TotalAlloc-before.TotalAlloc
}

// tiPublication is Tag 1, RecordLimit 6, the tsEntry meta key 0x02 envelope and
// a Replay that counts its calls into replays.
func tiPublication(t *testing.T, replays *int) TreeImagePublicationV1 {
	t.Helper()
	replay := func(*Reader, func(TreeImageRecordV1) error) error { *replays++; return nil }
	return TreeImagePublicationV1{Tag: 1, Authority: tsEntry(t).Pair.Mutations[0].Literal, RecordLimit: 6, Replay: replay}
}

// tiCounted returns a planner that counts its calls into calls and returns the tiPublication
// publication with its Replay counting into replays.
func tiCounted(t *testing.T, calls, replays *int) func(*Reader) (TreeImagePublicationV1, error) {
	t.Helper()
	publication := tiPublication(t, replays)
	return func(*Reader) (TreeImagePublicationV1, error) { *calls++; return publication, nil }
}

func tiInvalidBatch(t *testing.T, err error) {
	t.Helper()
	treeNativeError(t, err, operationUpdate, "InvalidInput", 22, "invalid Update Batch", nil)
}

// tiReturned requires a returned (1, 1, -1) call with tiAccountKept and returns its error.
func tiReturned(t *testing.T, out tiOutcome) error {
	t.Helper()
	return tiReturnedAt(t, out, 1)
}

// tiReturnedCharged is tiReturned for calls that charged fixed hold bytes before returning.
func tiReturnedCharged(t *testing.T, out tiOutcome) error {
	t.Helper()
	out.wantCharged = true
	return tiReturnedAt(t, out, 1)
}

// tiReturnedAt is tiReturned for (truth, 1, -1).
func tiReturnedAt(t *testing.T, out tiOutcome, truth CommitTruth) error {
	t.Helper()
	if !out.returned || out.recovered != nil {
		t.Fatalf("UpdateImageV1 returned %v recovered %v", out.returned, out.recovered)
	}
	out.r.tuple(t, truth, 1, -1)
	tiAccountKept(t, out)
	return out.r.err
}

// tiAccountKept requires the caller's account state before the call to hold exactly the
// caller's hold (zero for a fresh account), the live sum at the start of each planner call and
// after the call equal to that hold, that state unchanged by the call, and the caller's account value either unchanged with a further one-byte
// WithReservation admitted at live sum hold+1, or, for wantZero, the zero value refused as
// invalid input.
func tiAccountKept(t *testing.T, out tiOutcome) {
	t.Helper()
	if out.before.held != out.hold || out.before.everPositive != (out.hold != 0) || out.before.closed {
		t.Fatalf("account before the call %+v, want caller hold %d", out.before, out.hold)
	}
	for _, live := range out.inside {
		if live != out.baseLive+out.hold {
			t.Fatalf("live sum inside the planner %d, want %d", live, out.baseLive+out.hold)
		}
	}
	expected := out.before
	if out.wantCharged {
		if !out.after.everPositive {
			t.Fatalf("charged account after %+v did not record a positive charge", out.after)
		}
		expected.everPositive = true
	}
	if out.live != out.baseLive+out.hold || out.after != expected {
		t.Fatalf("live sum %d, want %d; account before %+v after %+v", out.live, out.baseLive+out.hold, out.before, out.after)
	}
	if out.wantZero {
		if out.account != (OperationAccount{}) || any(out.reuse) != any(errOperationReservationInput) || out.reuseLive != out.baseLive {
			t.Fatalf("zeroed account %+v reuse returned %v with live sum %d", out.account, out.reuse, out.reuseLive)
		}
		return
	}
	if out.account != out.original || out.reuse != nil || out.reuseLive != out.baseLive+out.hold+1 {
		t.Fatalf("account %+v, want %+v; reuse returned %v with live sum %d", out.account, out.original, out.reuse, out.reuseLive)
	}
}

// tiMeta02 reads meta key 0x02 through a View.
func tiMeta02(t *testing.T, s *Store) ([]byte, bool) {
	t.Helper()
	var value []byte
	var present bool
	calls := 0
	mustEnvironment(t, s.View(func(r *Reader) error {
		var err error
		calls++
		value, present, err = r.Get(TreeSchemaV1DBIs()[0], []byte{2})
		return err
	}))
	if calls != 1 {
		t.Fatalf("View ran its callback %d times, want 1", calls)
	}
	return value, present
}

// tiOpenNext requires the Store OPEN, repeats the call with the same planner under caller hold
// hold and check, then requires the Store OPEN, the planner reads of the repeated call and its
// Reader expired, then a View that runs view when non-nil followed by viewed when non-nil, and
// last an UpdateTreeV1 that returns its callback error once.
func tiOpenNext(t *testing.T, s *Store, o *OperationReservationOwner, kind OperationKind, hold uint64, p *tiPlanner, check func(tiOutcome), view func(*Reader), viewed func()) {
	t.Helper()
	tiRequireOpen(t, s)
	calls := p.calls
	check(tiCallAccount(s, o, kind, hold, func(*OperationAccount) func(*Reader) (TreeImagePublicationV1, error) { return p.imagePlan }))
	tiRequireOpen(t, s)
	if p.calls != calls+1 || *p.replays != 0 {
		t.Fatalf("repeated planner calls %d, want %d, Replay calls %d", p.calls, calls+1, *p.replays)
	}
	if p.expiredValue != nil || p.expiredPresent {
		t.Fatalf("kept Reader returned %x present %v", p.expiredValue, p.expiredPresent)
	}
	treeNativeError(t, p.expired, operationGet, "InvalidInput", 22, "Reader is not active", nil)
	if p.liveErr != nil || !bytes.Equal(p.live, TreeSchemaVersionValue()) {
		t.Fatalf("live Reader meta key 0x00 = %x, %v", p.live, p.liveErr)
	}
	if p.live02Err != nil || p.live02Present != p.want02Present || !bytes.Equal(p.live02, p.want02) {
		t.Fatalf("meta key 0x02 in the repeated call %x present %v error %v", p.live02, p.live02Present, p.live02Err)
	}
	tsExpiredReader(t, p.kept)
	viewCalls := 0
	mustEnvironment(t, s.View(func(r *Reader) error {
		viewCalls++
		if view != nil {
			view(r)
		}
		return nil
	}))
	if viewCalls != 1 {
		t.Fatalf("View ran %d callbacks, want 1", viewCalls)
	}
	tiRequireOpen(t, s)
	if viewed != nil {
		viewed()
	}
	tiCheckTreeCallbackError(t, s, o)
}

func tiCheckTreeCallbackError(t *testing.T, s *Store, o *OperationReservationOwner) {
	t.Helper()
	app, treeCalls := errors.New("tree callback error"), 0
	var r tsResult
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		r = tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { treeCalls++; return TreeOperationV1{}, app })
		return nil
	}))
	r.tuple(t, 1, 1, -1)
	if any(r.err) != any(app) || treeCalls != 1 {
		t.Fatalf("UpdateTreeV1 returned %v with %d calls", r.err, treeCalls)
	}
}

// tiRequireOpen requires the Store OPEN with no terminal.
func tiRequireOpen(t *testing.T, s *Store) {
	t.Helper()
	if s.state != storeOPEN || s.terminal != nil {
		t.Fatalf("Store %s terminal %v, want OPEN", s.state, s.terminal)
	}
}

// tiTerminal requires, in this order and each observed before the next call, UpdateImageV1 under
// caller hold hold, UpdateTreeV1, View and Close to return terminal (the two updates at
// (truth, 1, -1), UpdateImageV1 with the caller's account kept), and after each of them the Store
// state, terminal, terminal truth, transaction and environment it had before, with every error in
// terminal's tree unchanged; then zero callback calls and live sum 0.
func tiTerminal(t *testing.T, s *Store, o *OperationReservationOwner, hold uint64, truth CommitTruth, terminal error) {
	t.Helper()
	if terminal == nil {
		t.Fatal("terminal Store check called with a nil terminal")
	}
	calls := 0
	state, txn, env, values := s.state, s.txn, s.env, tiErrorTree(terminal, nil)
	same := func(call string) {
		t.Helper()
		if s.state != state || any(s.terminal) != any(terminal) || s.terminalTruth != truth || s.txn != txn || s.env != env || !tiSameTree(values, tiErrorTree(terminal, nil)) {
			t.Fatalf("terminal %s left %s terminal %v truth %d, want %s with the same transaction, environment and terminal values", call, s.state, s.terminal, s.terminalTruth, state)
		}
	}
	same("Store")
	image := tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) { calls++; return TreeImagePublicationV1{}, nil })
	same("UpdateImageV1")
	if err := tiReturnedAt(t, image, truth); any(err) != any(terminal) || calls != 0 {
		t.Fatalf("terminal UpdateImageV1 returned %v with %d planner calls, want %v", err, calls, terminal)
	}
	var tree tsResult
	mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error {
		tree = tsInvoke(s, a, func(*Reader) (TreeOperationV1, error) { calls++; return TreeOperationV1{}, nil })
		return nil
	}))
	same("UpdateTreeV1")
	tree.tuple(t, truth, 1, -1)
	if any(tree.err) != any(terminal) || calls != 0 {
		t.Fatalf("terminal UpdateTreeV1 returned %v with %d callback calls, want %v", tree.err, calls, terminal)
	}
	if err := s.View(func(*Reader) error { calls++; return nil }); any(err) != any(terminal) || calls != 0 {
		t.Fatalf("terminal View returned %v with %d callback calls", err, calls)
	}
	same("View")
	if err := s.Close(); any(err) != any(terminal) {
		t.Fatalf("terminal Close returned %v", err)
	}
	same("Close")
	if reservationLive(o) != 0 {
		t.Fatalf("terminal Store live %d", reservationLive(o))
	}
}

// tiErrorTree appends err, and for a pointer to a comparable struct a copy of the struct, then
// the same for the ReadbackCause of a *CommitError and for each error that err unwraps to, depth
// first. It reads only the dynamic type of each node, so a nil pointer err is appended and none
// of its methods is called.
func tiErrorTree(err error, out []any) []any {
	if err == nil {
		return out
	}
	out = append(out, err)
	v := reflect.ValueOf(err)
	if v.Kind() == reflect.Pointer && v.IsNil() {
		return out
	}
	out = tiErrorValue(v, out)
	if c, ok := any(err).(*CommitError); ok {
		out = tiErrorTree(c.ReadbackCause, out)
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, inner := range joined.Unwrap() {
			out = tiErrorTree(inner, out)
		}
		return out
	}
	return tiErrorTree(errors.Unwrap(err), out)
}

// tiErrorValue appends a copy of the struct that v points to when that struct is comparable.
func tiErrorValue(v reflect.Value, out []any) []any {
	if v.Kind() == reflect.Pointer && v.Elem().Kind() == reflect.Struct && v.Elem().Comparable() {
		return append(out, v.Elem().Interface())
	}
	return out
}

// tiSameTree reports whether two tiErrorTree results hold equal elements in the same order.
func tiSameTree(a, b []any) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// tiNextAdmission runs the tiPublication publication on s once under caller hold hold and requires
// "invalid Update Batch" at (1, 1, -1) with live sum 0, one planner call, no Replay call, the
// Store OPEN and the planner's Reader expired.
func tiNextAdmission(t *testing.T, s *Store, o *OperationReservationOwner, hold uint64) {
	t.Helper()
	replays := 0
	publication := tiPublication(t, &replays)
	p := &tiPlanner{replays: &replays, outcome: func(*Reader) (TreeImagePublicationV1, error) { return publication, nil }}
	tiInvalidBatch(t, tiReturned(t, tiCall(s, o, LaneOperation, hold, p.imagePlan)))
	if p.calls != 1 || replays != 0 || reservationLive(o) != 0 {
		t.Fatalf("next admission planner %d replay %d live %d", p.calls, replays, reservationLive(o))
	}
	tiRequireOpen(t, s)
	tsExpiredReader(t, p.kept)
}

func TestTreeImageAdmissionV1(t *testing.T) {
	for _, present := range []bool{false, true} {
		name := "exact-empty Store with absent meta key 0x02 returns invalid Update Batch with the Store OPEN"
		if present {
			name = "decodable meta key 0x02 returns invalid Update Batch with the Store OPEN"
		}
		t.Run(name, func(t *testing.T) { tiAdmissionRead(t, present) })
	}
	for _, name := range []string{"nil", "closed", "zero"} {
		t.Run(name+" operation account refuses before the Store operation owner", func(t *testing.T) { tiAdmissionAccount(t, name) })
	}
	t.Run("nil Store refuses before the planner and account checks", func(t *testing.T) {
		o := reservationOwner(t, MinReservationLimit)
		calls, replays := 0, 0
		planner := tiCounted(t, &calls, &replays)
		var s *Store
		for _, call := range []func() error{
			func() error { return tiReturned(t, tiCall(s, o, LaneOperation, 1, planner)) },
			func() error { return tiReturned(t, tiCall(s, o, LaneOperation, 0, planner)) },
			func() error { return tiNilAll(t, s) },
		} {
			treeNativeError(t, call(), operationUpdate, "InvalidInput", 22, "nil Store", nil)
			if calls != 0 || replays != 0 || reservationLive(o) != 0 {
				t.Fatalf("nil Store planner %d Replay %d live %d", calls, replays, reservationLive(o))
			}
		}
	})
	for _, account := range []bool{true, false} {
		name := "nil planner with an open account refuses as nil UpdateImageV1 callback"
		if !account {
			name = "nil planner refuses before the nil account check"
		}
		t.Run(name, func(t *testing.T) { tiAdmissionNilPlanner(t, account) })
	}
	for _, name := range []string{"busy", "closed", "format2", "consumed"} {
		t.Run(name+" Store refusal", func(t *testing.T) { tiAdmissionStore(t, name) })
	}
	t.Run("first-install classification pass", tiAdmissionFirstInstallPass)
	t.Run("law dispatch", tiAdmissionDispatch)
	t.Run("envelope refusal", tiAdmissionEnvelopeRefusal)
	t.Run("record rejection", tiAdmissionRecordRejection)
	t.Run("stream completeness", tiAdmissionCompleteness)
	t.Run("record limit and first refusal precedence", tiAdmissionRecordLimit)
	t.Run("reused mutable record buffers", tiAdmissionBufferAliasing)
	t.Run("concurrent reader failure recording", tiAdmissionConcurrentReaderFailure)
	t.Run("planner ENTRY inventory refuses without entry binding", func(t *testing.T) {
		s, path, _ := treeNativeStore(t)
		o := reservationOwner(t, MinReservationLimit)
		auth := tiQualified(t, StorageProfilePrunedV1)
		var invErr error
		var liveInPlanner uint64
		out := tiCallAccount(s, o, TreeOperation, 0, func(a *OperationAccount) func(*Reader) (TreeImagePublicationV1, error) {
			return func(r *Reader) (TreeImagePublicationV1, error) {
				_, _, invErr = r.PrepareEntryInventoryV1(a, tsPair(1).Pair)
				liveInPlanner = reservationLive(o)
				return TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: 6, Replay: func(*Reader, func(TreeImageRecordV1) error) error { return nil }}, nil
			}
		})
		tiInvalidBatch(t, tiReturned(t, out))
		treeNativeError(t, invErr, operationUpdate, EngineInvalidInput, codeEINVAL, "invalid ENTRY inventory", nil)
		if liveInPlanner != 0 {
			t.Fatalf("ENTRY inventory charged live=%d", liveInPlanner)
		}
		tiRequireOpen(t, s)
		retryFirstInstall(t, s, path)
	})
}

func tiAdmissionRead(t *testing.T, present bool) {
	for _, hold := range []uint64{1, 0} {
		tiAdmissionReadHold(t, present, hold)
	}
}

// tiAdmissionReadHold runs the successful-read refusal under caller hold hold on a fresh Store,
// then the next public calls.
func tiAdmissionReadHold(t *testing.T, present bool, hold uint64) {
	s, _, _ := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	if present {
		s, _, o = prunedTreeSeed(t, prunedTreeEnvelope(StorageProfileArchiveV1, StoragePhaseNoneV1, StorageLifecycleStableV1, 0))
	}
	beforeValue, beforePresent := tiMeta02(t, s)
	if beforePresent != present {
		t.Fatalf("seeded meta key 0x02 present %v", beforePresent)
	}
	replays := 0
	publication := tiPublication(t, &replays)
	p := &tiPlanner{replays: &replays, want02: beforeValue, want02Present: beforePresent, outcome: func(*Reader) (TreeImagePublicationV1, error) { return publication, nil }}
	check := func(out tiOutcome) {
		out.wantCharged = present
		tiInvalidBatch(t, tiReturned(t, out))
	}
	check(tiCall(s, o, LaneOperation, hold, p.imagePlan))
	if p.calls != 1 || replays != 0 {
		t.Fatalf("planner %d replay %d", p.calls, replays)
	}
	tiRequireOpen(t, s)
	tsExpiredReader(t, p.kept)
	var afterValue []byte
	var afterPresent bool
	afterErr := errors.New("View did not read meta key 0x02")
	tiOpenNext(t, s, o, LaneOperation, hold, p, check, func(r *Reader) {
		afterValue, afterPresent, afterErr = r.Get(TreeSchemaV1DBIs()[0], []byte{2})
	}, func() {
		if afterErr != nil || afterPresent != beforePresent || !bytes.Equal(afterValue, beforeValue) {
			t.Fatalf("meta key 0x02 after the calls %x present %v error %v", afterValue, afterPresent, afterErr)
		}
	})
}

func tiAdmissionAccount(t *testing.T, name string) {
	s, _, _ := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	var account *OperationAccount
	diagnostic := "closed operation account"
	switch name {
	case "nil":
		diagnostic = "nil operation account"
	case "closed":
		mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error { account = a; return nil }))
	case "zero":
		account = &OperationAccount{}
	}
	for _, hold := range []uint64{1, 0} {
		tiAccountRefusal(t, s, o, account, diagnostic)
		tiNextAdmission(t, s, o, hold)
	}
}

// tiAccountRefusal runs UpdateImageV1 with account while the Store operation owner is held and
// requires the diagnostic refusal at (1, 1, -1), no planner or Replay call, live sum 0, the Store
// OPEN and account and its state unchanged, with a one-byte WithReservation on it refused.
func tiAccountRefusal(t *testing.T, s *Store, o *OperationReservationOwner, account *OperationAccount, diagnostic string) {
	t.Helper()
	value, state := tiAccountSnapshot(account)
	calls, replays := 0, 0
	var r tsResult
	tiHeld(t, s, func() { r = tiInvoke(s, account, tiCounted(t, &calls, &replays)) })
	r.tuple(t, 1, 1, -1)
	treeNativeError(t, r.err, operationUpdate, "InvalidInput", 22, diagnostic, nil)
	if calls != 0 || replays != 0 || reservationLive(o) != 0 {
		t.Fatalf("account refusal planner %d Replay %d live %d", calls, replays, reservationLive(o))
	}
	tiRequireOpen(t, s)
	if gotValue, gotState := tiAccountSnapshot(account); gotValue != value || gotState != state {
		t.Fatalf("refused account %+v state %+v, want %+v state %+v", gotValue, gotState, value, state)
	}
	ran := false
	if err := account.WithReservation(1, func() error { ran = true; return nil }); any(err) != any(errOperationReservationInput) || ran || reservationLive(o) != 0 {
		t.Fatalf("refused account WithReservation returned %v ran %v live %d", err, ran, reservationLive(o))
	}
}

// tiHeld runs call on a fresh goroutine while s.operations is held and waits for it at most
// five seconds. A call still running then fails the test after the owner is released and the
// call has finished.
func tiHeld(t *testing.T, s *Store, call func()) {
	t.Helper()
	done := make(chan struct{})
	s.operations.Lock()
	go func() {
		defer close(done)
		call()
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	returned := true
	select {
	case <-done:
	case <-timer.C:
		returned = false
	}
	s.operations.Unlock()
	<-done
	if !returned {
		t.Fatal("UpdateImageV1 did not return within five seconds while the Store operation owner was held")
	}
}

// tiAccountSnapshot copies the value of a and of the state it names (zero values when absent).
func tiAccountSnapshot(a *OperationAccount) (OperationAccount, operationAccountState) {
	if a == nil {
		return OperationAccount{}, operationAccountState{}
	}
	if a.shared == nil {
		return *a, operationAccountState{}
	}
	return *a, *a.shared
}

func tiAdmissionNilPlanner(t *testing.T, account bool) {
	s, _, _ := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	for _, hold := range []uint64{1, 0} {
		var err error
		if account {
			err = tiReturned(t, tiCall(s, o, LaneOperation, hold, nil))
		} else {
			err = tiNilAll(t, s)
		}
		treeNativeError(t, err, operationUpdate, "InvalidInput", 22, "nil UpdateImageV1 callback", nil)
		if reservationLive(o) != 0 {
			t.Fatalf("nil planner refusal live %d", reservationLive(o))
		}
		tiRequireOpen(t, s)
		tiNextAdmission(t, s, o, hold)
	}
}

// tiNilAll runs UpdateImageV1(nil, nil) on s and requires (1, 1, -1).
func tiNilAll(t *testing.T, s *Store) error {
	t.Helper()
	r := tiInvoke(s, nil, nil)
	r.tuple(t, 1, 1, -1)
	return r.err
}

func tiAdmissionStore(t *testing.T, name string) {
	s, _, _ := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	var terminal error
	switch name {
	case "format2":
		s = newUpdateStore(t)
		t.Cleanup(func() { _ = s.Close() })
	case "consumed":
		_, terminal = s.consume(nativeError(operationUpdate, 5))
		s.latchUpdateTerminalTruth()
		if terminal == nil {
			t.Fatal("consume returned no terminal")
		}
	case "closed":
		mustEnvironment(t, s.Close())
	}
	state, truth, values := s.state, s.terminalTruth, tiErrorTree(terminal, nil)
	calls, replays := 0, 0
	planner := tiCounted(t, &calls, &replays)
	refuse := func(hold uint64) {
		t.Helper()
		var out tiOutcome
		call := func() { out = tiCall(s, o, LaneOperation, hold, planner) }
		if name == "busy" {
			tiHeld(t, s, call)
		} else {
			call()
		}
		tiStoreRefusal(t, name, tiReturned(t, out), terminal)
		if calls != 0 || replays != 0 || reservationLive(o) != 0 || s.state != state || any(s.terminal) != any(terminal) || s.terminalTruth != truth || !tiSameTree(values, tiErrorTree(terminal, nil)) {
			t.Fatalf("Store refusal planner %d Replay %d live %d state %s terminal %v truth %d", calls, replays, reservationLive(o), s.state, s.terminal, s.terminalTruth)
		}
	}
	for _, hold := range []uint64{1, 0} {
		refuse(hold)
		switch name {
		case "busy":
			tiNextAdmission(t, s, o, hold)
		case "format2":
			viewCalls := 0
			mustEnvironment(t, s.View(func(*Reader) error { viewCalls++; return nil }))
			if viewCalls != 1 {
				t.Fatalf("format 2 View ran its callback %d times, want 1", viewCalls)
			}
			refuse(hold)
		case "closed":
			refuse(hold)
		case "consumed":
			tiTerminal(t, s, o, hold, 1, terminal)
		}
	}
}

// tiStoreRefusal checks the refusal of the named Store; a consumed Store returns terminal, the
// error consume returned.
func tiStoreRefusal(t *testing.T, name string, err, terminal error) {
	t.Helper()
	switch name {
	case "busy":
		treeNativeError(t, err, operationUpdate, "Concurrency", -30778, "store operation in progress", nil)
	case "format2":
		treeNativeError(t, err, operationUpdate, "StateMismatch", -30779, "typed tree operation requires tree store", nil)
	case "closed":
		treeNativeError(t, err, operationUpdate, "InvalidInput", 22, "Store is closed", nil)
	case "consumed":
		if any(err) != any(terminal) {
			t.Fatalf("consumed Store returned %v, want the terminal %v", err, terminal)
		}
	}
}

func tiLawToCgoRecord(rec treeImageRecordLaw) TreeImageRecordV1 {
	out := TreeImageRecordV1{Kind: rec.kind, Consulted: ConsultedRow{DBI: rec.consulted.dbi, Key: rec.consulted.key}}
	for i := range rec.rows {
		r := rec.rows[i]
		out.Rows[i] = Mutation{DBI: r.dbi, Key: r.key, BeforePresent: r.beforePresent, AfterKind: AfterKind(r.afterKind), Literal: r.literal, RefDBI: r.refDBI, RefKey: r.refKey}
	}
	return out
}

func tiCgoStream(t *testing.T, dbID, chainID, genesisHash [32]byte) []TreeImageRecordV1 {
	t.Helper()
	raw := tiLawStream(t, dbID, chainID, genesisHash)
	out := make([]TreeImageRecordV1, len(raw))
	for i := range raw {
		out[i] = tiLawToCgoRecord(raw[i])
	}
	return out
}

func tiCheckViewAndTree(t *testing.T, s *Store, o *OperationReservationOwner, want02 []byte, wantPresent bool) {
	t.Helper()
	tiRequireOpen(t, s)
	got02, present := tiMeta02(t, s)
	if present != wantPresent || (wantPresent && !bytes.Equal(got02, want02)) {
		t.Fatalf("meta key 0x02 present %v (want %v) match %v", present, wantPresent, bytes.Equal(got02, want02))
	}
	tiCheckTreeCallbackError(t, s, o)
}

func tiCheckRepeatViewAndTree(t *testing.T, s *Store, o *OperationReservationOwner) {
	t.Helper()
	tiCheckViewAndTree(t, s, o, nil, false)
}

func tiReadBaseMeta(t *testing.T, s *Store) (val00, val01, val03 []byte) {
	t.Helper()
	meta := TreeSchemaV1DBIs()[0]
	var vals [3][]byte
	mustEnvironment(t, s.View(func(r *Reader) error {
		for i, k := range [3]byte{0, 1, 3} {
			v, _, err := r.Get(meta, []byte{k})
			if err != nil {
				return err
			}
			vals[i] = bytes.Clone(v)
		}
		return nil
	}))
	return vals[0], vals[1], vals[2]
}

func tiCountRankRows(t *testing.T, r *Reader, rank uint8) int {
	t.Helper()
	count := 0
	var seek []byte
	for {
		key, _, ok, err := treeReadNextV1(r.txn, r.dbis[rank], seek)
		mustEnvironment(t, err)
		if !ok {
			return count
		}
		count++
		seek = append(bytes.Clone(key), 0)
	}
}

func tiVerifyBaseMetaAndEmptyRanks(t *testing.T, r *Reader, orig00, orig01, orig03 []byte, wantMetaRows int, dbID [32]byte) {
	t.Helper()
	meta := TreeSchemaV1DBIs()[0]
	for _, pair := range [3]struct {
		k byte
		w []byte
	}{{0, orig00}, {1, orig01}, {3, orig03}} {
		if got, present, err := r.Get(meta, []byte{pair.k}); err != nil || !present || !bytes.Equal(got, pair.w) {
			t.Fatalf("meta key %x = (%x, %v, %v), want %x", pair.k, got, present, err, pair.w)
		}
	}
	if orig03 != nil && !bytes.Equal(orig03, dbID[:]) {
		t.Fatalf("stored identity %x differs from %x", orig03, dbID)
	}
	if got := tiCountRankRows(t, r, 0); got != wantMetaRows {
		t.Fatalf("meta row count %d, want %d", got, wantMetaRows)
	}
	for rank := uint8(1); rank <= 8; rank++ {
		if got := tiCountRankRows(t, r, rank); got != 0 {
			t.Fatalf("rank %d row count %d, want 0", rank, got)
		}
	}
}

func tiVerifyReopenEmpty(t *testing.T, path string, dbID [32]byte, orig00, orig01, orig03 []byte) {
	t.Helper()
	reopened, err := OpenTreeV1(path, environmentConfig(), dbID)
	mustEnvironment(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	mustEnvironment(t, reopened.View(func(r *Reader) error {
		if _, present, err := r.Get(TreeSchemaV1DBIs()[0], []byte{2}); err != nil || present {
			t.Fatalf("empty reopen meta key 0x02 present=%v err=%v", present, err)
		}
		tiVerifyBaseMetaAndEmptyRanks(t, r, orig00, orig01, orig03, 3, dbID)
		return nil
	}))
}

func tiVerifyReopenFirstInstall(t *testing.T, path string, wantAuth []byte, dbID, chainID, genesisHash [32]byte, orig00, orig01, orig03 []byte) {
	t.Helper()
	wantAuthDecoded, err := DecodeTreeAuthorityV1(wantAuth)
	mustEnvironment(t, err)
	recs := tiCgoStream(t, dbID, chainID, genesisHash)
	reopened, err := OpenTreeV1(path, environmentConfig(), dbID)
	mustEnvironment(t, err)
	t.Cleanup(func() { _ = reopened.Close() })
	meta := TreeSchemaV1DBIs()[0]
	mustEnvironment(t, reopened.View(func(r *Reader) error {
		gotAuth, present, err := r.ReadTreeAuthorityV1()
		if err != nil || !present || !reflect.DeepEqual(gotAuth, wantAuthDecoded) {
			t.Fatalf("reopened ReadTreeAuthorityV1 = (%+v, %v, %v), want %+v", gotAuth, present, err, wantAuthDecoded)
		}
		got02, present02, err := r.Get(meta, []byte{2})
		if err != nil || !present02 || !bytes.Equal(got02, wantAuth) {
			t.Fatalf("reopened key 0x02 match=%v present=%v err=%v", bytes.Equal(got02, wantAuth), present02, err)
		}
		zero16 := make([]byte, 16)
		for g := uint64(1); g <= 4; g++ {
			if gotCounter, ok, err := r.Get(meta, tiMetaKey9(0x10, g)); err != nil || !ok || !bytes.Equal(gotCounter, zero16) {
				t.Fatalf("counter gen %d = (%x, %v, %v), want zero16", g, gotCounter, ok, err)
			}
			gotBinding, ok, err := r.ReadTreeRootBindingV1(g)
			if g <= 2 {
				wantBinding, decErr := DecodeRootBindingV1(recs[5].Rows[g-1].Literal)
				mustEnvironment(t, decErr)
				if err != nil || !ok || gotBinding != wantBinding {
					t.Fatalf("binding gen %d = (%+v, %v, %v), want %+v", g, gotBinding, ok, err, wantBinding)
				}
			} else if err != nil || ok || gotBinding != (RootBindingV1{}) {
				t.Fatalf("binding gen %d = (%+v, %v, %v), want absent", g, gotBinding, ok, err)
			}
		}
		tiVerifyBaseMetaAndEmptyRanks(t, r, orig00, orig01, orig03, 10, dbID)
		return nil
	}))
}

func tiRunZeroReplayRefusal(t *testing.T, s *Store, o *OperationReservationOwner, want02 []byte, wantPresent bool, tag uint8, auth []byte) {
	t.Helper()
	replays := 0
	pub := TreeImagePublicationV1{Tag: tag, Authority: auth, RecordLimit: 6, Replay: func(*Reader, func(TreeImageRecordV1) error) error { replays++; return nil }}
	p := &tiPlanner{replays: &replays, want02: want02, want02Present: wantPresent, outcome: func(*Reader) (TreeImagePublicationV1, error) { return pub, nil }}
	check := func(out tiOutcome) {
		out.wantCharged = wantPresent
		tiInvalidBatch(t, tiReturned(t, out))
	}
	check(tiCall(s, o, LaneOperation, 0, p.imagePlan))
	if p.calls != 1 || replays != 0 || reservationLive(o) != 0 {
		t.Fatalf("calls %d replays %d live %d", p.calls, replays, reservationLive(o))
	}
	tsExpiredReader(t, p.kept)
	tiOpenNext(t, s, o, LaneOperation, 1, p, check, nil, nil)
}

func tiRunFirstInstall(t *testing.T, s *Store, o *OperationReservationOwner, hold uint64, auth []byte, limit uint64, replay func(*Reader, func(TreeImageRecordV1) error) error) error {
	t.Helper()
	pub := TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: limit, Replay: replay}
	return tiReturnedCharged(t, tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil }))
}

func tiYieldTracked(recs []TreeImageRecordV1, yield func(TreeImageRecordV1) error, failIdx *int, yieldErr *error) error {
	for i, rec := range recs {
		if err := yield(rec); err != nil {
			if failIdx != nil && *failIdx < 0 {
				*failIdx, *yieldErr = i, err
			}
			return err
		}
	}
	return nil
}

func tiAdmissionFirstInstallPass(t *testing.T) {
	variants := []struct {
		name string
		raw  []byte
	}{
		{"pruned", tiQualified(t, StorageProfilePrunedV1)}, {"archive", tiQualified(t, StorageProfileArchiveV1)},
	}
	for _, v := range variants {
		for _, hold := range []uint64{1, 0} {
			t.Run(fmt.Sprintf("%s hold %d", v.name, hold), func(t *testing.T) {
				s, path, dbID := treeNativeStore(t)
				orig00, orig01, orig03 := tiReadBaseMeta(t, s)
				chainID, genesisHash := [32]byte{1}, [32]byte{2}
				o, records, replays, yieldIdx := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0, -1
				var yieldErr error
				pub := TreeImagePublicationV1{Tag: 1, Authority: v.raw, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					replays++
					return tiYieldTracked(records, yield, &yieldIdx, &yieldErr)
				}}
				out := tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
				if yieldErr != nil {
					t.Fatalf("yield[%d]=%v", yieldIdx, yieldErr)
				}
				tiAssertFirstInstallCommitted(t, s, o, path, out, replays, v.raw, dbID, chainID, genesisHash, orig00, orig01, orig03, false)
				tiInvalidBatch(t, tiReturnedCharged(t, tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })))
				if replays != 4 || reservationLive(o) != 0 {
					t.Fatalf("repeat replays=%d live=%d, want replays 4", replays, reservationLive(o))
				}
				mustEnvironment(t, s.Close())
				tiVerifyReopenFirstInstall(t, path, v.raw, dbID, chainID, genesisHash, orig00, orig01, orig03)
			})
		}
	}
}

func tiAdmissionDispatch(t *testing.T) {
	auth := tiQualified(t, StorageProfilePrunedV1)
	for _, row := range []struct {
		name    string
		present bool
		tag     uint8
	}{{"tag 1 present authority", true, 1}, {"tag 2 present authority", true, 2}, {"tag 2 empty store", false, 2}, {"tag 3 empty store", false, 3}, {"tag 3 stable authority", true, 3}, {"tag 4 empty store", false, 4}, {"tag 4 stable authority", true, 4}} {
		t.Run(row.name, func(t *testing.T) {
			s, path, _ := treeNativeStore(t)
			o := reservationOwner(t, MinReservationLimit)
			if row.present {
				s, _, o = prunedTreeSeed(t, prunedTreeEnvelope(StorageProfileArchiveV1, StoragePhaseNoneV1, StorageLifecycleStableV1, 0))
			}
			want02, wantPresent := tiMeta02(t, s)
			tiRunZeroReplayRefusal(t, s, o, want02, wantPresent, row.tag, auth)
			if !row.present {
				retryFirstInstall(t, s, path)
			}
		})
	}
}

func tiAdmissionEnvelopeRefusal(t *testing.T) {
	for _, row := range tiEnvelopeRejectionRows(t) {
		t.Run(row.name, func(t *testing.T) {
			a, err := DecodeTreeAuthorityV1(row.raw)
			mustEnvironment(t, err)
			if a.SourceKind == TreeSourceImageV1 {
				valid, err := DecodeTreeAuthorityV1(tiQualified(t, StorageProfilePrunedV1))
				mustEnvironment(t, err)
				a.SourceIntent = valid.SourceIntent
				a.Progress.Payload = valid.Progress.Payload
				a.Authority.Replay.Target = valid.Authority.Replay.Target
				row.raw, err = a.Encode()
				mustEnvironment(t, err)
			}
			s, path, _ := treeNativeStore(t)
			tiRunZeroReplayRefusal(t, s, reservationOwner(t, MinReservationLimit), nil, false, 1, row.raw)
			retryFirstInstall(t, s, path)
		})
	}
}

func tiAdmissionRecordRejection(t *testing.T) {
	auth, dbID := tiQualified(t, StorageProfilePrunedV1), [32]byte{7}
	for _, row := range tiRecordRejectionRows(t, dbID) {
		t.Run(row.name, func(t *testing.T) {
			s, path, gotDB := treeNativeStore(t)
			if gotDB != dbID {
				t.Fatalf("dbID %x, want %x", gotDB, dbID)
			}
			o, replays, gotIdx := reservationOwner(t, MinReservationLimit), 0, -1
			var yieldErr error
			tiInvalidBatch(t, tiRunFirstInstall(t, s, o, 0, auth, 6, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				replays++
				for i, lr := range row.records {
					if err := yield(tiLawToCgoRecord(lr)); err != nil {
						gotIdx, yieldErr = i, err
						return err
					}
				}
				return nil
			}))
			if replays != 1 || gotIdx != row.failIdx {
				t.Fatalf("replays %d failIdx %d want %d", replays, gotIdx, row.failIdx)
			}
			tiInvalidBatch(t, yieldErr)
			tiCheckRepeatViewAndTree(t, s, o)
			retryFirstInstall(t, s, path)
		})
	}
}

func tiAdmissionCompleteness(t *testing.T) {
	auth, dbID := tiQualified(t, StorageProfilePrunedV1), [32]byte{7}
	for _, row := range tiCompletenessRows(t, dbID) {
		t.Run(row.name, func(t *testing.T) {
			s, path, gotDB := treeNativeStore(t)
			if gotDB != dbID {
				t.Fatalf("dbID %x, want %x", gotDB, dbID)
			}
			o, replays, yieldIdx := reservationOwner(t, MinReservationLimit), 0, -1
			var yieldErr error
			tiInvalidBatch(t, tiRunFirstInstall(t, s, o, 1, auth, 6, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
				replays++
				for i, lr := range row.records {
					if err := yield(tiLawToCgoRecord(lr)); err != nil {
						yieldIdx, yieldErr = i, err
						return err
					}
				}
				return nil
			}))
			if yieldErr != nil {
				t.Fatalf("yield %d unexpected error: %v", yieldIdx, yieldErr)
			}
			if replays != 1 {
				t.Fatalf("replays %d want 1", replays)
			}
			tiCheckRepeatViewAndTree(t, s, o)
			retryFirstInstall(t, s, path)
		})
	}
}

func tiAdmissionRecordLimit(t *testing.T) {
	auth, dbID := tiQualified(t, StorageProfilePrunedV1), [32]byte{7}
	stream := tiCgoStream(t, dbID, [32]byte{1}, [32]byte{2})
	badRec := stream[0]
	badRec.Kind = 0

	runLimit := func(t *testing.T, limit uint64, recs []TreeImageRecordV1, failIdx int, retMode string, wantBound bool) {
		t.Helper()
		s, path, gotDB := treeNativeStore(t)
		if gotDB != dbID {
			t.Fatalf("dbID %x, want %x", gotDB, dbID)
		}
		o, replays := reservationOwner(t, MinReservationLimit), 0
		var firstYieldErr, providerErr error
		var mismatch string
		got := tiRunFirstInstall(t, s, o, 1, auth, limit, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			replays++
			for i, rec := range recs {
				err := yield(rec)
				if (i < failIdx && err != nil) || (i == failIdx && err == nil) || (i > failIdx && any(err) != any(firstYieldErr)) {
					if mismatch == "" {
						mismatch = fmt.Sprintf("record %d unexpected yield err %v (first %v)", i, err, firstYieldErr)
					}
					return err
				}
				if i == failIdx {
					firstYieldErr = err
				}
			}
			switch retMode {
			case "exact":
				providerErr = firstYieldErr
			case "wrapped":
				providerErr = fmt.Errorf("replay: %w", firstYieldErr)
			case "other":
				providerErr = errors.New("replay other error")
			}
			return providerErr
		})
		if mismatch != "" {
			t.Fatal(mismatch)
		}
		if replays != 1 {
			t.Fatalf("replays %d want 1", replays)
		}
		if wantBound {
			treeNativeError(t, firstYieldErr, operationUpdate, "Capacity", -30417, "Update Batch exceeds bound", nil)
		} else {
			tiInvalidBatch(t, firstYieldErr)
		}
		if retMode == "nil" || retMode == "exact" {
			if any(got) != any(firstYieldErr) {
				t.Fatalf("returned %v, want exact %v", got, firstYieldErr)
			}
		} else if joined, ok := got.(interface{ Unwrap() []error }); !ok || len(joined.Unwrap()) != 2 || any(joined.Unwrap()[0]) != any(providerErr) || any(joined.Unwrap()[1]) != any(firstYieldErr) {
			t.Fatalf("joined order %v, want (%v, %v)", got, providerErr, firstYieldErr)
		}
		tiCheckRepeatViewAndTree(t, s, o)
		retryFirstInstall(t, s, path)
	}
	t.Run("limit 5 stops sixth record", func(t *testing.T) { runLimit(t, 5, stream, 5, "exact", true) })
	t.Run("limit 6 precedes malformed seventh record", func(t *testing.T) {
		runLimit(t, 6, append(append([]TreeImageRecordV1(nil), stream...), badRec), 6, "exact", true)
	})
	for _, mode := range []string{"nil", "exact", "wrapped", "other"} {
		t.Run("ignored bound refusal "+mode, func(t *testing.T) {
			runLimit(t, 5, append(append([]TreeImageRecordV1(nil), stream...), badRec), 5, mode, true)
		})
		t.Run("ignored invalid refusal "+mode, func(t *testing.T) {
			runLimit(t, 6, append([]TreeImageRecordV1{badRec}, stream...), 0, mode, false)
		})
	}
}

func tiAssertAliasedReplay(t *testing.T, auth []byte, fill byte) {
	t.Helper()
	s, path, dbID := treeNativeStore(t)
	orig00, orig01, orig03 := tiReadBaseMeta(t, s)
	chainID, genesisHash := [32]byte{1}, [32]byte{2}
	o, stream := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash)
	keyBuf, litBuf, replays := make([]byte, 18), make([]byte, 266), 0
	pub := TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
		replays++
		for _, src := range stream {
			rec := TreeImageRecordV1{Kind: src.Kind}
			if src.Kind == 4 {
				rec.Consulted = ConsultedRow{DBI: src.Consulted.DBI, Key: keyBuf[:copy(keyBuf, src.Consulted.Key)]}
			} else {
				k0, k1 := copy(keyBuf[:9], src.Rows[0].Key), copy(keyBuf[9:], src.Rows[1].Key)
				l0, l1 := copy(litBuf[:133], src.Rows[0].Literal), copy(litBuf[133:], src.Rows[1].Literal)
				rec.Rows[0] = Mutation{DBI: src.Rows[0].DBI, Key: keyBuf[:k0], AfterKind: AfterLiteral, Literal: litBuf[:l0]}
				rec.Rows[1] = Mutation{DBI: src.Rows[1].DBI, Key: keyBuf[9 : 9+k1], AfterKind: AfterLiteral, Literal: litBuf[133 : 133+l1]}
			}
			err := yield(rec)
			clear(keyBuf)
			clear(litBuf)
			keyBuf[0], litBuf[0] = fill, fill
			if err != nil {
				return err
			}
		}
		return nil
	}}
	out := tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
	tiAssertFirstInstallCommitted(t, s, o, path, out, replays, auth, dbID, chainID, genesisHash, orig00, orig01, orig03, true)
}

func tiAdmissionBufferAliasing(t *testing.T) {
	auth := tiQualified(t, StorageProfilePrunedV1)

	t.Run("overwritten mutable key and literal buffers commit", func(t *testing.T) {
		tiAssertAliasedReplay(t, auth, 0xff)
	})
	t.Run("overwritten previous lead key preserves order check", func(t *testing.T) {
		s, path, _ := treeNativeStore(t)
		o := reservationOwner(t, MinReservationLimit)
		keyBuf, replays, gotIdx, meta := make([]byte, 1), 0, -1, TreeSchemaV1DBIs()[0]
		var yield0Err error
		tiInvalidBatch(t, tiRunFirstInstall(t, s, o, 1, auth, 6, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			replays++
			keyBuf[0] = 0x01
			if err := yield(TreeImageRecordV1{Kind: 4, Consulted: ConsultedRow{DBI: meta, Key: keyBuf}}); err != nil {
				yield0Err = err
				return err
			}
			keyBuf[0] = 0x00
			if err := yield(TreeImageRecordV1{Kind: 4, Consulted: ConsultedRow{DBI: meta, Key: []byte{0x01}}}); err != nil {
				gotIdx = 1
				return err
			}
			return nil
		}))
		if yield0Err != nil {
			t.Fatalf("yield 0 unexpected error: %v", yield0Err)
		}
		if replays != 1 || gotIdx != 1 {
			t.Fatalf("replays %d gotIdx %d", replays, gotIdx)
		}
		tiCheckRepeatViewAndTree(t, s, o)
		retryFirstInstall(t, s, path)
	})
}

func tiAdmissionConcurrentReaderFailure(t *testing.T) {
	// Isolate the selected drain because a stalled Reader can hold the Store lock.
	const child = "RUBIN_TEST_IMAGE_READER_DRAIN"
	for _, unwind := range []bool{false, true} {
		name := "return"
		if unwind {
			name = "goexit"
		}
		t.Run(name, func(t *testing.T) {
			if os.Getenv(child) != "1" {
				ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
				defer cancel()
				cpu := fmt.Sprint(runtime.GOMAXPROCS(0))
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.timeout=40s", "-test.cpu="+cpu,
					"-test.run=^"+strings.ReplaceAll(t.Name(), "/", "$/^")+"$")
				cmd.Env = append(cmd.Environ(), child+"=1")
				leafRun := []byte("=== RUN   " + strings.TrimSuffix(t.Name(), name))
				output, err := cmd.CombinedOutput()
				selected := bytes.Count(output, leafRun) == 1 && bytes.Contains(output, []byte("--- PASS: "+t.Name()+" "))
				if err != nil || !selected || !bytes.Contains(output, []byte("Reader drain GOMAXPROCS="+cpu+"\n")) {
					t.Fatalf("Reader drain child (GOMAXPROCS=%s): %v\n%s", cpu, err, output)
				}
				return
			}
			t.Logf("Reader drain GOMAXPROCS=%d", runtime.GOMAXPROCS(0))
			auth := tiQualified(t, StorageProfilePrunedV1)
			for round := range 16 {
				waitExpiry := round%2 == 1
				s, _, dbID := treeNativeStore(t)
				o := reservationOwner(t, MinReservationLimit)
				oTree := reservationOwner(t, MinReservationLimit)
				req, events, _ := trRequestV1(t, 0)
				req.Primitive.Coverage.DatabaseID = dbID
				events[0].FrameOffset = uint64(len(req.Primitive.Coverage.CurrentBody))
				started := make(chan struct{})
				done := make(chan struct{})
				var reqErr error
				req.Primitive.Source = tsSource(func(_ TreePositionV1, sourceReader *Reader, sink *TreeDeltaSinkV1) error {
					if err := sink.BeginV1(req.Primitive.Coverage.BlockMeta); err != nil {
						return err
					}
					if err := sink.EventV1(events[0]); err != nil {
						return err
					}
					close(started)
					if waitExpiry {
						deadline := time.Now().Add(10 * time.Second)
						for sourceReader.active.Load() {
							if time.Now().After(deadline) {
								return errors.New("Reader did not expire")
							}
							runtime.Gosched()
						}
					}
					return nil
				})
				var keptReader *Reader
				out := tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) {
					return TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: 6, Replay: func(r *Reader, _ func(TreeImageRecordV1) error) error {
						keptReader = r
						go func() {
							defer close(done)
							_ = oTree.WithOperation(TreeOperation, func(treeAcc *OperationAccount) error {
								_, reqErr = r.DeriveTreeRootV1(treeAcc, req)
								return nil
							})
						}()
						select {
						case <-started:
							if !waitExpiry {
								select {
								case <-done:
								case <-time.After(10 * time.Second):
									return errors.New("Reader did not drain before Replay return")
								}
							}
						case <-done:
							select {
							case <-started:
							default:
								t.Error("Reader missed source entry")
							}
						case <-time.After(10 * time.Second):
							return errors.New("reader failed to start")
						}
						if unwind {
							runtime.Goexit()
						}
						return nil
					}}, nil
				})
				if keptReader == nil {
					t.Fatalf("Replay never started: returned=%t result=%+v", out.returned, out.r)
				}
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Fatalf("reader failed to finish: returned=%t result=%+v", out.returned, out.r)
				}
				engine, direct := directTestEngineError(reqErr)
				expiredReq := direct && engine.Class == EngineInvalidInput
				if expiredReq != waitExpiry {
					t.Fatalf("waitExpiry=%t Reader error=%v", waitExpiry, reqErr)
				}
				if expiredReq {
					treeNativeError(t, reqErr, operationGet, EngineInvalidInput, codeEINVAL, "Reader is not active", nil)
				} else {
					treeNativeIntegrity(t, reqErr, operationUpdate, nil)
				}
				tsExpiredReader(t, keptReader)
				if unwind {
					if out.returned || out.recovered != nil {
						t.Fatalf("unexpected unwind state returned=%v recovered=%v", out.returned, out.recovered)
					}
					tiAccountKept(t, out)
					if expiredReq {
						tiRequireOpen(t, s)
					} else if s.state != storeCLOSED || any(s.terminal) != any(reqErr) {
						t.Fatalf("unexpected unwind state %s terminal %v, want CLOSED %v", s.state, s.terminal, reqErr)
					}
				} else {
					err := tiReturned(t, out)
					if expiredReq {
						tiRequireOpen(t, s)
						tiInvalidBatch(t, err)
					} else if s.state != storeCLOSED || any(s.terminal) != any(err) || any(err) != any(reqErr) {
						t.Fatalf("unexpected state %s err %v terminal %v, want CLOSED %v", s.state, err, s.terminal, reqErr)
					}
				}
				if expiredReq {
					tiCheckEmptyViewV1(t, s)
				} else if err := s.View(func(*Reader) error { t.Error("closed Store ran callback"); return nil }); !sameError(err, reqErr) {
					t.Fatalf("next View: %v", err)
				}
				if reservationLive(o) != 0 || reservationLive(oTree) != 0 {
					t.Fatalf("live reservation leaked: lane %d tree %d", reservationLive(o), reservationLive(oTree))
				}
			}
		})
	}
}

func tiYieldStream(stream []TreeImageRecordV1, yield func(TreeImageRecordV1) error) error {
	return tiYieldTracked(stream, yield, nil, nil)
}

func tiFirstInstallPub(auth []byte, recs []TreeImageRecordV1, replays *int) TreeImagePublicationV1 {
	return TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
		if replays != nil {
			*replays++
		}
		return tiYieldStream(recs, yield)
	}}
}

func tiAuthoritySized(t *testing.T, targetLen int, edit func(*TreeAuthorityV1)) []byte {
	t.Helper()
	base := tiFirstInstallAuthority(t, edit)
	pad := targetLen - len(base) + 1
	if pad <= 0 {
		t.Fatalf("base Authority length %d exceeds target %d", len(base), targetLen)
	}
	encoded := tiFirstInstallAuthority(t, func(a *TreeAuthorityV1) {
		if edit != nil {
			edit(a)
		}
		a.Progress.Payload = bytes.Repeat([]byte{0x42}, pad)
	})
	if len(encoded) != targetLen {
		t.Fatalf("sized Authority length %d, want %d", len(encoded), targetLen)
	}
	return encoded
}

func retryFirstInstall(t *testing.T, s *Store, path string) {
	t.Helper()
	k0, k1, k3 := tiReadBaseMeta(t, s)
	tiInstallAndReopenV1(t, s, path, k0, k1, k3)
}

func tiAssertFirstInstallCommitted(t *testing.T, s *Store, o *OperationReservationOwner, path string, out tiOutcome, replays int, auth []byte, dbID, chainID, genesisHash [32]byte, orig00, orig01, orig03 []byte, closeAndReopen bool) {
	t.Helper()
	marker := errors.New("next IMAGE planner after clean install")
	next := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) { return TreeImagePublicationV1{}, marker })
	next.baseLive = out.baseLive
	if !sameError(tiReturned(t, next), marker) {
		t.Fatal("first install consumed Store")
	}
	out.wantCharged = true
	if !out.returned || out.recovered != nil || replays != 4 {
		t.Fatalf("returned=%v recovered=%v replays=%d, want 4", out.returned, out.recovered, replays)
	}
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
	tiAccountKept(t, out)
	tiCheckViewAndTree(t, s, o, auth, true)
	if closeAndReopen {
		mustEnvironment(t, s.Close())
		tiVerifyReopenFirstInstall(t, path, auth, dbID, chainID, genesisHash, orig00, orig01, orig03)
	}
}

func TestTreeImagePublicationV1(t *testing.T) {
	archiveActive, err := DecodeTreeAuthorityV1(tiQualified(t, StorageProfilePrunedV1))
	mustEnvironment(t, err)
	archiveActive.Authority.ActiveProfile = StorageProfileArchiveV1
	archiveActiveRaw, err := archiveActive.Encode()
	mustEnvironment(t, err)
	variants := []struct {
		name string
		raw  []byte
	}{
		{"pruned", tiQualified(t, StorageProfilePrunedV1)}, {"archive", tiQualified(t, StorageProfileArchiveV1)}, {"active ARCHIVE targeting PRUNED", archiveActiveRaw},
	}
	chainID, genesisHash := [32]byte{1}, [32]byte{2}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			s, path, dbID := treeNativeStore(t)
			orig00, orig01, orig03 := tiReadBaseMeta(t, s)
			o, recs, replays, repeatReplays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0, 0
			wantSectionLive := 1 + uint64(len(v.raw)) + 5280 + max(uint64(len(v.raw)), imageRangeWindowBytesV1)
			var p *tiPlanner
			p = &tiPlanner{replays: &repeatReplays, want02: v.raw, want02Present: true, outcome: func(*Reader) (TreeImagePublicationV1, error) {
				if p.calls == 1 {
					return TreeImagePublicationV1{Tag: 1, Authority: v.raw, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
						replays++
						if replays >= 2 && reservationLive(o) != wantSectionLive {
							return fmt.Errorf("pass %d live=%d want %d", replays, reservationLive(o), wantSectionLive)
						}
						return tiYieldStream(recs, yield)
					}}, nil
				}
				return TreeImagePublicationV1{Tag: 1, Authority: v.raw, RecordLimit: 6, Replay: func(*Reader, func(TreeImageRecordV1) error) error {
					repeatReplays++
					return nil
				}}, nil
			}}
			out := tiCall(s, o, LaneOperation, 1, p.imagePlan)
			tiAssertFirstInstallCommitted(t, s, o, path, out, replays, v.raw, dbID, chainID, genesisHash, orig00, orig01, orig03, false)
			if p.calls != 1 {
				t.Fatalf("calls=%d, want 1", p.calls)
			}
			tiOpenNext(t, s, o, LaneOperation, 1, p, func(nextOut tiOutcome) { tiInvalidBatch(t, tiReturnedCharged(t, nextOut)) }, nil, nil)
			if p.calls != 2 || repeatReplays != 0 {
				t.Fatalf("repeat planner calls=%d replays=%d", p.calls, repeatReplays)
			}
			mustEnvironment(t, s.Close())
			tiVerifyReopenFirstInstall(t, path, v.raw, dbID, chainID, genesisHash, orig00, orig01, orig03)
		})
	}
	t.Run("concurrent reader Get across passes", func(t *testing.T) {
		s, path, dbID := treeNativeStore(t)
		orig00, orig01, orig03 := tiReadBaseMeta(t, s)
		o, recs, replays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0
		var passGets [4]int64
		pub := TreeImagePublicationV1{Tag: 1, Authority: variants[0].raw, RecordLimit: 6, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
			pass := replays
			replays++
			stop, firstRead, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			var gets atomic.Int64
			var once sync.Once
			var stopOnce sync.Once
			stopReader := func() { stopOnce.Do(func() { close(stop) }) }
			defer stopReader()
			go func() {
				var err error
				for err == nil {
					select {
					case <-stop:
						done <- nil
						return
					default:
						_, _, err = r.Get(TreeSchemaV1DBIs()[0], []byte{0})
						if err == nil {
							gets.Add(1)
							once.Do(func() { close(firstRead) })
						}
					}
				}
				done <- err
			}()
			yieldErr := yield(recs[0])
			var getErr error
			var drained bool
			select {
			case <-firstRead:
			case getErr = <-done:
				drained = true
			}
			if yieldErr == nil && getErr == nil {
				yieldErr = tiYieldStream(recs[1:], yield)
			}
			stopReader()
			if !drained {
				getErr = <-done
			}
			if pass < len(passGets) {
				passGets[pass] = gets.Load()
			}
			if getErr != nil {
				return getErr
			}
			return yieldErr
		}}
		out := tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
		tiAssertFirstInstallCommitted(t, s, o, path, out, replays, variants[0].raw, dbID, chainID, genesisHash, orig00, orig01, orig03, true)
		for i, n := range passGets {
			if n <= 0 {
				t.Fatalf("pass %d concurrent r.Get count=%d, want > 0", i+1, n)
			}
		}
	})
}

func TestTreeImageCaptureV1(t *testing.T) {
	chainID, genesisHash := [32]byte{1}, [32]byte{2}

	t.Run("caller authority slice mutated in preflight keeps captured bytes", func(t *testing.T) {
		s, path, dbID := treeNativeStore(t)
		orig00, orig01, orig03 := tiReadBaseMeta(t, s)
		wantAuth := tiQualified(t, StorageProfilePrunedV1)
		mutAuth := bytes.Clone(wantAuth)
		o, recs, replays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0
		pub := TreeImagePublicationV1{Tag: 1, Authority: mutAuth, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			replays++
			if replays == 1 {
				mutAuth[len(mutAuth)-1] ^= 0xff
			}
			return tiYieldStream(recs, yield)
		}}
		out := tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
		tiAssertFirstInstallCommitted(t, s, o, path, out, replays, wantAuth, dbID, chainID, genesisHash, orig00, orig01, orig03, true)
	})

	t.Run("reused key and literal buffers commit exact yielded bytes", func(t *testing.T) {
		tiAssertAliasedReplay(t, tiQualified(t, StorageProfilePrunedV1), 0xee)
	})

	t.Run("later-pass divergence and section bounds consume Store", func(t *testing.T) {
		auth := tiQualified(t, StorageProfilePrunedV1)
		for _, row := range []struct {
			name, mode, wantDiag            string
			failPass, wantCode, wantReplays int
			wantClass                       EngineClass
			wantStage                       UpdateStage
		}{
			{"origin divergence rejected before writing binding", "binding", "invalid Update Batch", 3, codeEINVAL, 3, EngineInvalidInput, UpdateStageWriteStartedDefinitelyPrecommit},
			{"counter mutation in write pass rejected by record guard", "counter", "invalid Update Batch", 3, codeEINVAL, 3, EngineInvalidInput, UpdateStageWriteStartedDefinitelyPrecommit},
			{"pre-put counter mutation in write pass rejected at prewrite stage", "prewrite-counter", "invalid Update Batch", 3, codeEINVAL, 3, EngineInvalidInput, UpdateStagePrewrite},
			{"seventh record in prewrite compare triggers bound", "seventh", "Update Batch exceeds bound", 2, -30417, 2, EngineCapacity, UpdateStagePrewrite},
			{"incomplete stream in prewrite compare rejected at finish", "short", "invalid Update Batch", 2, codeEINVAL, 2, EngineInvalidInput, UpdateStagePrewrite},
			{"incomplete stream in section write rejected at finish", "short", "invalid Update Batch", 3, codeEINVAL, 3, EngineInvalidInput, UpdateStageWriteStartedDefinitelyPrecommit},
			{"incomplete stream in final verify rejected at finish", "short", "invalid Update Batch", 4, codeEINVAL, 4, EngineInvalidInput, UpdateStageWriteStartedDefinitelyPrecommit},
		} {
			t.Run(row.name, func(t *testing.T) {
				s, path, dbID := treeNativeStore(t)
				orig00, orig01, orig03 := tiReadBaseMeta(t, s)
				o, replays, recs, altRecs := reservationOwner(t, MinReservationLimit), 0, tiCgoStream(t, dbID, chainID, genesisHash), tiCgoStream(t, dbID, [32]byte{99}, [32]byte{88})
				pub := TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					replays++
					cur := recs
					if replays == row.failPass {
						cur = append([]TreeImageRecordV1(nil), recs...)
						switch row.mode {
						case "binding":
							cur[5] = altRecs[5]
						case "counter", "prewrite-counter":
							idx := 4
							if row.mode == "prewrite-counter" {
								idx = 3
							}
							lit := make([]byte, 16)
							lit[0] = 1
							cur[idx].Rows[0].Literal, cur[idx].Rows[1].Literal = lit, lit
						case "seventh":
							cur = append(cur, recs[0])
						case "short":
							cur = cur[:5]
						}
					}
					return tiYieldStream(cur, yield)
				}}
				out := tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
				out.wantCharged = true
				if !out.returned || out.recovered != nil || replays != row.wantReplays {
					t.Fatalf("returned=%v recovered=%v replays=%d, want %d", out.returned, out.recovered, replays, row.wantReplays)
				}
				out.r.tuple(t, CommitTruthOld, row.wantStage, -1)
				tiAccountKept(t, out)
				treeNativeError(t, out.r.err, operationUpdate, row.wantClass, row.wantCode, row.wantDiag, nil)
				if s.state != storeCLOSED || any(s.terminal) != any(out.r.err) || s.terminalTruth != CommitTruthOld || reservationLive(o) != 0 {
					t.Fatalf("state=%s terminal=%v truth=%d live=%d", s.state, s.terminal, s.terminalTruth, reservationLive(o))
				}
				tiTerminal(t, s, o, 1, CommitTruthOld, out.r.err)
				tiVerifyReopenEmpty(t, path, dbID, orig00, orig01, orig03)
			})
		}
	})

	t.Run("sink expiry and deactivation clear retained callbacks", tiSinkExpiryClearsRetention)
}

func TestTreeImageReservationV1(t *testing.T) {
	authPruned := tiQualified(t, StorageProfilePrunedV1)
	authArchive := tiQualified(t, StorageProfileArchiveV1)
	fixed := uint64(len(authPruned)) + 5280
	archiveFixed := uint64(len(authArchive)) + 5280
	full := fixed + imageRangeWindowBytesV1
	archiveFull := archiveFixed + imageRangeWindowBytesV1
	dbID := [32]byte{7}
	recs := tiCgoStream(t, dbID, [32]byte{1}, [32]byte{2})
	runBounded := func(t *testing.T, s *Store, remaining, hold uint64, charged bool, tag uint8, auth []byte, stream []TreeImageRecordV1) (tiOutcome, int, int, error) {
		t.Helper()
		o := reservationFilled(t, remaining)
		baseLive, replays, failIdx := specRMin-remaining, 0, -1
		var firstYieldErr error
		pub := TreeImagePublicationV1{Tag: tag, Authority: auth, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			replays++
			return tiYieldTracked(stream, yield, &failIdx, &firstYieldErr)
		}}
		out := tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
		out.baseLive, out.wantCharged = baseLive, charged
		return out, replays, failIdx, firstYieldErr
	}

	t.Run("capacity boundaries", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			auth []byte
		}{{"PRUNED", authPruned}, {"ARCHIVE", authArchive}} {
			width := uint64(len(tc.auth))
			floor := width + 5280
			limit := floor + imageRangeWindowBytesV1
			for _, row := range []struct {
				name                     string
				remaining, hold          uint64
				charged                  bool
				wantReplays, wantFailIdx int
			}{
				{"fixed minus one", floor - 1, 0, false, 0, -1},
				{"record one minus one", floor + 7, 0, true, 1, 0},
				{"fixed exact refuses record one", floor, 0, true, 1, 0},
				{"record one window", floor + 8, 0, true, 1, 1},
				{"record two minus one", floor + 95, 0, true, 1, 1},
				{"record two exact", floor + 96, 0, true, 1, 5},
				{"binding minus one", floor + 132, 0, true, 1, 5},
				{"binding exact refuses authority window", floor + 133, 0, true, 1, -1},
				{"authority window minus one", floor + width - 1, 0, true, 1, -1},
				{"authority exact refuses range", floor + width, 0, true, 1, -1},
				{"range minus one", limit - 1, 0, true, 1, -1},
				{"fixed plus one", floor + 1, 0, true, 1, 0},
				{"record one plus one", floor + 9, 0, true, 1, 1},
				{"record two plus one", floor + 97, 0, true, 1, 5},
				{"binding plus one", floor + 134, 0, true, 1, -1},
				{"authority plus one", floor + width + 1, 0, true, 1, -1},
				{"caller hold minus one", limit + 1024 - 1, 1024, true, 1, -1},
			} {
				t.Run(tc.name+"/"+row.name, func(t *testing.T) {
					s, path, _ := treeNativeStore(t)
					out, replays, failIdx, yieldErr := runBounded(t, s, row.remaining, row.hold, row.charged, 1, tc.auth, recs)
					got := tiReturned(t, out)
					if any(got) != any(errOperationReservationCapacity) || replays != row.wantReplays || failIdx != row.wantFailIdx {
						t.Fatalf("got=%v replays=%d failIdx=%d (yield=%v)", got, replays, failIdx, yieldErr)
					}
					if row.wantFailIdx >= 0 && any(yieldErr) != any(errOperationReservationCapacity) {
						t.Fatalf("yield refusal=%v, want capacity", yieldErr)
					}
					tiRequireOpen(t, s)
					mustEnvironment(t, s.View(func(*Reader) error { return nil }))
					retryFirstInstall(t, s, path)
				})
			}
		}
		for _, profile := range []StorageProfileV1{StorageProfilePrunedV1, StorageProfileArchiveV1} {
			auth := tiQualified(t, profile)
			limit := uint64(len(auth)) + 5280 + imageRangeWindowBytesV1
			t.Run(fmt.Sprintf("lane ceiling one below exact refuses %d", profile), func(t *testing.T) {
				s, path, _ := treeNativeStore(t)
				o, replays := reservationOwner(t, MinReservationLimit), 0
				pub := tiFirstInstallPub(auth, recs, &replays)
				out := tiCall(s, o, LaneOperation, LaneMaxBytes-(limit-1), func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
				out.wantCharged = true
				if got := tiReturned(t, out); any(got) != any(errOperationReservationCapacity) || replays != 1 {
					t.Fatalf("ceiling remainder below exact got=%v replays=%d", got, replays)
				}
				tiRequireOpen(t, s)
				retryFirstInstall(t, s, path)
			})
		}
		for _, row := range []struct {
			name            string
			remaining, hold uint64
			ceiling         bool
			auth            []byte
			reopen          bool
		}{
			{"PRUNED exact", full, 0, false, authPruned, true},
			{"ARCHIVE exact", archiveFull, 0, false, authArchive, true},
			{"PRUNED plus one", full + 1, 0, false, authPruned, true},
			{"ARCHIVE plus one", archiveFull + 1, 0, false, authArchive, true},
			{"caller hold exact", full + 1024, 1024, false, authPruned, false},
			{"lane ceiling exact", specRMin, LaneMaxBytes - full, true, authPruned, false},
			{"ARCHIVE lane exact", specRMin, LaneMaxBytes - archiveFull, true, authArchive, false},
			{"PRUNED lane plus one", specRMin, LaneMaxBytes - full - 1, true, authPruned, false},
			{"ARCHIVE lane plus one", specRMin, LaneMaxBytes - archiveFull - 1, true, authArchive, false},
		} {
			t.Run(row.name, func(t *testing.T) {
				s, path, dbID := treeNativeStore(t)
				orig00, orig01, orig03 := tiReadBaseMeta(t, s)
				o, baseLive := reservationOwner(t, MinReservationLimit), uint64(0)
				if !row.ceiling {
					o, baseLive = reservationFilled(t, row.remaining), specRMin-row.remaining
				}
				replays, wantSectionLive := 0, baseLive+row.hold+uint64(len(row.auth))+5280+imageRangeWindowBytesV1

				pub := TreeImagePublicationV1{Tag: 1, Authority: row.auth, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					replays++
					if replays >= 2 && reservationLive(o) != wantSectionLive {
						return fmt.Errorf("pass %d live=%d want %d", replays, reservationLive(o), wantSectionLive)
					}
					return tiYieldStream(recs, yield)
				}}
				out := tiCall(s, o, LaneOperation, row.hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
				out.baseLive = baseLive
				tiAssertFirstInstallCommitted(t, s, o, path, out, replays, row.auth, dbID, [32]byte{1}, [32]byte{2}, orig00, orig01, orig03, row.reopen)
			})
		}
		t.Run("closing account during prewrite compare still commits", func(t *testing.T) {
			s, path, dbID := treeNativeStore(t)
			orig00, orig01, orig03 := tiReadBaseMeta(t, s)
			o, replays := reservationOwner(t, MinReservationLimit), 0
			out := tiCallAccount(s, o, LaneOperation, 1, func(a *OperationAccount) func(*Reader) (TreeImagePublicationV1, error) {
				return func(*Reader) (TreeImagePublicationV1, error) {
					return TreeImagePublicationV1{Tag: 1, Authority: authPruned, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
						replays++
						if replays == 2 {
							a.shared.origin.close(a.shared)
						}
						return tiYieldStream(recs, yield)
					}}, nil
				}
			})
			if !out.returned || out.recovered != nil || out.live != 1 || replays != 4 {
				t.Fatalf("returned=%v recovered=%v live=%d replays=%d", out.returned, out.recovered, out.live, replays)
			}
			out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
			mustEnvironment(t, out.r.err)
			if any(out.reuse) != any(errOperationReservationInput) || out.reuseLive != 0 || reservationLive(o) != 0 {
				t.Fatalf("after closed hold reuse=%v reuseLive=%d live=%d", out.reuse, out.reuseLive, reservationLive(o))
			}
			tiRequireOpen(t, s)
			mustEnvironment(t, s.Close())
			tiVerifyReopenFirstInstall(t, path, authPruned, dbID, [32]byte{1}, [32]byte{2}, orig00, orig01, orig03)
		})
	})

	t.Run("checked formula boundaries", func(t *testing.T) {
		for _, c := range []struct{ in, want uint64 }{{512, 5792}, {MaxMetadataBytes, 1053856}, {math.MaxUint64 - 5280, math.MaxUint64}} {
			if got, err := imageFixedBytesV1(c.in); err != nil || got != c.want {
				t.Fatalf("imageFixedBytesV1(%d) = (%d, %v), want %d", c.in, got, err, c.want)
			}
		}
		if imageRangeWindowBytesV1 != 131208 {
			t.Fatalf("imageRangeWindowBytesV1 = %d, want 131208", imageRangeWindowBytesV1)
		}
		for _, n := range []uint64{math.MaxUint64 - 5279, math.MaxUint64} {
			if got, err := imageFixedBytesV1(n); any(err) != any(errOperationReservationCapacity) || got != 0 {
				t.Fatalf("overflow input %d = (%d, %v), want capacity", n, got, err)
			}
		}
	})

	t.Run("pre-funding ordering", func(t *testing.T) {
		for _, row := range []struct {
			name    string
			present bool
			tag     uint8
			auth    []byte
		}{
			{"tag 1 present authority on 5791", true, 1, authPruned},
			{"tag 2 on 5791", false, 2, authPruned},
			{"tag 3 on 5791", false, 3, authPruned},
			{"tag 4 on 5791", false, 4, authPruned},
			{"envelope refusal on 5791", false, 1, tiQualifiedNextPair(t)},
		} {
			t.Run(row.name, func(t *testing.T) {
				s, path, _ := treeNativeStore(t)
				if row.present {
					s, _, _ = prunedTreeSeed(t, prunedTreeEnvelope(StorageProfileArchiveV1, StoragePhaseNoneV1, StorageLifecycleStableV1, 0))
				}
				out, replays, _, _ := runBounded(t, s, 5791, 0, row.present, row.tag, row.auth, recs)
				tiInvalidBatch(t, tiReturned(t, out))
				if replays != 0 {
					t.Fatalf("replays=%d, want 0", replays)
				}
				tiRequireOpen(t, s)
				mustEnvironment(t, s.View(func(*Reader) error { return nil }))
				if !row.present {
					retryFirstInstall(t, s, path)
				}
			})
		}
		for _, row := range []struct {
			name    string
			badAt   int
			wantCap bool
		}{
			{"malformed record 1 precedes record 1 funding at fixed hold", 0, false},
			{"record 1 funding precedes malformed record 2 at fixed hold", 1, true},
		} {
			t.Run(row.name, func(t *testing.T) {
				s, path, _ := treeNativeStore(t)
				badRecs := append([]TreeImageRecordV1(nil), recs...)
				badRecs[row.badAt].Kind = 0
				out, replays, failIdx, yieldErr := runBounded(t, s, fixed, 0, true, 1, authPruned, badRecs)
				got := tiReturned(t, out)
				if replays != 1 || failIdx != 0 {
					t.Fatalf("replays=%d failIdx=%d got=%v", replays, failIdx, got)
				}
				if row.wantCap {
					if any(got) != any(errOperationReservationCapacity) || any(yieldErr) != any(errOperationReservationCapacity) {
						t.Fatalf("got=%v yield=%v, want capacity", got, yieldErr)
					}
				} else {
					tiInvalidBatch(t, got)
					tiInvalidBatch(t, yieldErr)
				}
				tiRequireOpen(t, s)
				retryFirstInstall(t, s, path)
			})
		}
		t.Run("completeness precedes authority window at fixed hold plus 133", func(t *testing.T) {
			s, path, _ := treeNativeStore(t)
			out, replays, failIdx, _ := runBounded(t, s, fixed+133, 0, true, 1, authPruned, recs[:5])
			tiInvalidBatch(t, tiReturned(t, out))
			if replays != 1 || failIdx != -1 {
				t.Fatalf("replays=%d failIdx=%d", replays, failIdx)
			}
			tiRequireOpen(t, s)
			out2, replays2, _, _ := runBounded(t, s, fixed+133, 0, true, 1, authPruned, recs)
			if got := tiReturned(t, out2); any(got) != any(errOperationReservationCapacity) || replays2 != 1 {
				t.Fatalf("6-record stream got=%v replays=%d", got, replays2)
			}
			tiRequireOpen(t, s)
			retryFirstInstall(t, s, path)
		})
	})

	t.Run("post-precheck account closure", func(t *testing.T) {
		t.Run("closed inside planner refuses at fixed grow", func(t *testing.T) {
			s, path, _ := treeNativeStore(t)
			o, replays := reservationOwner(t, MinReservationLimit), 0
			pub := tiFirstInstallPub(authPruned, recs, &replays)
			out := tiCallAccount(s, o, LaneOperation, 0, func(a *OperationAccount) func(*Reader) (TreeImagePublicationV1, error) {
				return func(*Reader) (TreeImagePublicationV1, error) {
					a.shared.origin.close(a.shared)
					return pub, nil
				}
			})
			out.r.tuple(t, 1, 1, -1)
			if !out.returned || out.recovered != nil || out.live != 0 || replays != 0 || out.after.everPositive || !out.after.closed || any(out.r.err) != any(errOperationReservationInput) {
				t.Fatalf("returned=%v recovered=%v live=%d replays=%d after=%+v err=%v", out.returned, out.recovered, out.live, replays, out.after, out.r.err)
			}
			tiRequireOpen(t, s)
			retryFirstInstall(t, s, path)
		})
		for _, badDesc := range []bool{false, true} {
			name, tag := "closed before hold returns saved refusal before key 0x02 read", uint8(1)
			if badDesc {
				name, tag = "closed before hold preserves descriptor refusal precedence", 0
			}
			t.Run(name, func(t *testing.T) {
				s, _, _ := treeNativeStore(t)
				o := reservationOwner(t, MinReservationLimit)
				// Seed a rank-6 row so key 0x02 census would consume the Store if reached.
				mustEnvironment(t, tsRun(t, s, o, TreeOperation, tsPair(1)).err)
				var closed *OperationAccount
				mustEnvironment(t, o.WithOperation(LaneOperation, func(a *OperationAccount) error { closed = a; return nil }))
				calls, replays := 0, 0
				var r tsResult
				var unwind treeUnwindV1
				s.operations.Lock()
				r.truth, r.stage, r.index, unwind, r.err = s.treeImageLockedV1(closed, func(*Reader) (TreeImagePublicationV1, error) {
					calls++
					return TreeImagePublicationV1{Tag: tag, Authority: authPruned, RecordLimit: 6, Replay: func(*Reader, func(TreeImageRecordV1) error) error { replays++; return nil }}, nil
				})
				s.operations.Unlock()
				r.tuple(t, 1, 1, -1)
				if unwind.kind != 0 || calls != 1 || replays != 0 || reservationLive(o) != 0 {
					t.Fatalf("unwind=%+v calls=%d replays=%d live=%d", unwind, calls, replays, reservationLive(o))
				}
				if badDesc {
					tiInvalidBatch(t, r.err)
				} else if any(r.err) != any(errOperationReservationInput) {
					t.Fatalf("closed before hold err=%v, want input refusal", r.err)
				}
				tiRequireOpen(t, s)
				mustEnvironment(t, s.View(func(*Reader) error { return nil }))
			})
		}
	})
}

func makeRetainingImageSink(dbID [32]byte, latchMode string) (*treeImageSinkV1, func(TreeImageRecordV1) error, weak.Pointer[[1024]byte], weak.Pointer[Reader]) {
	retained := new([1024]byte)
	admitErr := errors.New("admit failure")
	reader := &Reader{}
	sink := &treeImageSinkV1{
		reader: reader,
		stream: &treeImageStreamLaw{databaseID: dbID, limit: 6},
		onAdmit: func(TreeImageRecordV1) (bool, error) {
			runtime.KeepAlive(reader)
			if retained[0] == 0xff || latchMode == "onAdmit" {
				return false, admitErr
			}
			return false, nil
		},
	}
	sink.active.Store(true)
	return sink, sink.yield, weak.Make(retained), weak.Make(reader)
}

func tiAssertSinkReleased(t *testing.T, sink *treeImageSinkV1, keptYield func(TreeImageRecordV1) error, wpRetained weak.Pointer[[1024]byte], wpReader weak.Pointer[Reader], rec TreeImageRecordV1, wantInactive bool) {
	t.Helper()
	if sink.onAdmit != nil || sink.reader != nil {
		t.Fatal("deactivation retained sink callback or Reader")
	}
	if wantInactive {
		treeNativeError(t, keptYield(rec), operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
	}
	runtime.GC()
	runtime.GC()
	if wpRetained.Value() != nil {
		t.Fatal("kept yield closure retained payload")
	}
	if wpReader.Value() != nil {
		t.Fatal("kept yield closure retained Reader")
	}
	runtime.KeepAlive(keptYield)
}

func tiSinkExpiryClearsRetention(t *testing.T) {
	dbID := [32]byte{7}
	rec := TreeImageRecordV1{Kind: 4, Consulted: ConsultedRow{DBI: TreeSchemaV1DBIs()[0], Key: []byte{0}}}
	for _, mode := range []string{"expire", "record", "onAdmit", "finish"} {
		t.Run(mode, func(t *testing.T) {
			sink, keptYield, wpRetained, wpReader := makeRetainingImageSink(dbID, mode)
			if wpReader.Value() == nil {
				t.Fatal("sink did not capture Reader")
			}
			switch mode {
			case "expire":
				_, _ = sink.expire()
				tiAssertSinkReleased(t, sink, keptYield, wpRetained, wpReader, rec, true)
				return
			case "record":
				tiInvalidBatch(t, keptYield(TreeImageRecordV1{Kind: 0}))
			case "onAdmit":
				if err := keptYield(rec); err == nil {
					t.Fatal("expected onAdmit refusal")
				}
			case "finish":
				if err := keptYield(rec); err != nil {
					t.Fatalf("unexpected yield refusal: %v", err)
				}
				_ = sink.finish()
			}
			tiAssertSinkReleased(t, sink, keptYield, wpRetained, wpReader, rec, mode == "finish")
			_, _ = sink.expire()
			treeNativeError(t, keptYield(rec), operationUpdate, EngineInvalidInput, codeEINVAL, "image yield is not active", nil)
			runtime.KeepAlive(keptYield)
		})
	}
}

// These exact vectors are emitted by the consensus codec: TestImageFirstInstallWireV1 pins the same digests.
// MDBX cannot import its consumer. Do not construct checkpoints in this package.
func tiQualified(t *testing.T, profile StorageProfileV1) []byte {
	t.Helper()
	s, want := tiQualifiedPruned, "e114a73f6c0ae8cf6aa9e8c36a4ef5fb4ec60376fe44da453e00f882966e9879"
	if profile == StorageProfileArchiveV1 {
		s, want = tiQualifiedArchive, "5127b1028c97cb9bf5a944c5756cc1a70d31cd4972db0656dfe3c60e77b8b93f"
	}
	b, err := base64.StdEncoding.DecodeString(s)
	mustEnvironment(t, err)
	if got := fmt.Sprintf("%x", sha3.Sum256(b)); got != want {
		t.Fatalf("profile %v vector digest %s", profile, got)
	}
	return b
}

// tiQualifiedNextPair returns the qualified pruned Authority with target IDs 4 and 5 and
// next ID 6, so the first-install IDs alone refuse it. The length stays the same.
func tiQualifiedNextPair(t *testing.T) []byte {
	t.Helper()
	a, err := DecodeTreeAuthorityV1(tiQualified(t, StorageProfilePrunedV1))
	mustEnvironment(t, err)
	treeNextTargetPair(&a)
	raw, err := a.Encode()
	mustEnvironment(t, err)
	return raw
}

const tiQualifiedPruned = "AgIAAAAAAAAAAgAAAAAAAAAEAAAAwgEBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAUDAgEAAAAAAAAAAwEAAAAA" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB3d3d3d3d3d3d3d3d3" +
	"d3d3d3d3d3d3d3d3d3d3d3d3dwAAAAAAAE7AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABOwgAAAAAA" +
	"AQAAAiUBAQABAAABAQcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQCUAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAERERERERERERERERERERERERERERERERERERERERERE" +
	"VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUAAAAAAAAAZGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZm" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAAAAAE7A" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABOwgAAAAAAABOwiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI" +
	"iIiIiIiIiIgKl44s8OA5NLLsfDabMB+POmh67VASJ6evdnMKjmT4uwcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAEAAAAAAAAAAgAAAAAAAAADAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAABAAAB0AEAAAEBBwAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAABAJQBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAAARERERERERERERERERERERERERERERERERERERERERERVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV" +
	"VVVVVVVVVQAAAAAAAABkZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAABAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAHd3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3AAAAAAAATsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAE7CAAAAAAAAE7CIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiAqXjizw4Dk0sux8NpswH486" +
	"aHrtUBInp692cwqOZPi7"

const tiQualifiedArchive = "AgIAAAAAAAAAAgAAAAAAAAAEAAAAwgEBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAUDAgIAAAAAAAAAAwEAAAAA" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB3d3d3d3d3d3d3d3d3" +
	"d3d3d3d3d3d3d3d3d3d3d3d3dwAAAAAAAE7AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABOwgAAAAAA" +
	"AQAAAi0BAQABAAACAQcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQCUAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAERERERERERERERERERERERERERERERERERERERERERE" +
	"VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUAAAAAAAAAZGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZm" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAAAAAE7A" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABOwgAAAAAAABOwiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI" +
	"iIiIiIiIiIgKl44s8OA5NLLsfDabMB+POmh67VASJ6evdnMKjmT4uwcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAEAAAAAAAAAAgAAAAAAAAADAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAAAHQAQAAAgEHAAAA" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAlAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAABERERERERERERERERERERERERERERERERERERERERERFVVVVVVVVVVVVVVVVVVVVVV" +
	"VVVVVVVVVVVVVVVVVVVVAAAAAAAAAGRmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZgAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAAAd3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3cAAAAAAABOwAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAATsIAAAAAAAATsIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiICpeOLPDgOTSy" +
	"7Hw2mzAfjzpoeu1QEienr3ZzCo5k+Ls="

// Arbitrary widths are accounting inputs, not alternative qualified authorities.
func TestTreeImageLegacyBudgetV1(t *testing.T) {
	for _, tc := range []struct{ n, fixed, total uint64 }{{512, 5792, 137000}, {MaxMetadataBytes, 1053856, 2102432}} {
		for _, remaining := range []uint64{tc.fixed - 1, tc.fixed, tc.total - 1, tc.total, tc.total + 1} {
			t.Run(fmt.Sprintf("%d/%d", tc.n, remaining), func(t *testing.T) {
				o := reservationFilled(t, remaining)
				base := specRMin - remaining
				err := o.WithOperation(LaneOperation, func(a *OperationAccount) error {
					return a.withHold(func(h *operationHold) error {
						fixed, err := imageFixedBytesV1(tc.n)
						if err != nil || fixed != tc.fixed {
							t.Fatalf("fixed %d %v", fixed, err)
						}
						if err = h.grow(fixed); err != nil {
							if remaining >= tc.fixed || reservationLive(o) != base {
								t.Fatal(remaining, err)
							}
							return err
						}
						budget := treePairReadBudgetV1{ledger: treeAccountLedgerV1{h}}
						err = sealImageBudgetV1(&budget, tc.n)
						if err == nil && reservationLive(o) != base+tc.total {
							t.Fatal("wrong live window", reservationLive(o))
						}
						return err
					})
				})
				if remaining < tc.total {
					if !sameError(err, errOperationReservationCapacity) {
						t.Fatal(err)
					}
				} else if err != nil {
					t.Fatal(err)
				}
				if reservationLive(o) != base {
					t.Fatal("unreleased window")
				}
			})
		}
	}
}

// Observe the actual copy expression in a child test binary. Mark its source
// AFTER cloning. A funded control proves the probe ran; fixed-minus-one must
// leave the source untouched. Isolate allocation counters in this child.
func TestTreeImageFundBeforeCloneV1(t *testing.T) {
	const child = "RUBIN_TEST_IMAGE_FIXED_CLONE"
	if os.Getenv(child) != "1" {
		tiObserveCloneChildV1(t, child)
		return
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	tiRefusedCloneMatrixV1(t)
	tiCloneFundingV1(t)
	s, _, id := treeNativeStore(t)
	a := tiMaxSizedFirstInstallAuthority(t)
	first := a[0]
	n := 0
	pub := tiFirstInstallPub(a, tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &n)
	out := tircCallPublicationV1(s, reservationOwner(t, MinReservationLimit), 0, pub)
	tiCheckEmptyViewV1(t, s)
	tiInvalidBatch(t, tiReturned(t, out))
	if n != 0 || a[0] != first || out.allocated >= MaxMetadataBytes {
		t.Fatalf("malformed authority: copied=%t passes=%d allocated=%d", a[0] != first, n, out.allocated)
	}
}

func tiCloneFundingV1(t *testing.T) {
	t.Helper()
	for _, growth := range []uint64{0, 1 + imageRangeWindowBytesV1} {
		s, _, id := treeNativeStore(t)
		a := tiQualified(t, StorageProfilePrunedV1)
		before := bytes.Clone(a)
		remaining := uint64(len(a)) + 5280 - 1 + growth
		o := reservationFilled(t, remaining)
		n := 0
		pub := tiFirstInstallPub(a, tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &n)
		out := tircCallPublicationV1(s, o, 0, pub)
		out.baseLive = specRMin - remaining
		if growth != 0 {
			out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
			mustEnvironment(t, out.r.err)
			if n != 4 || a[0] == before[0] {
				t.Fatalf("funded copy was not observed: passes=%d", n)
			}
			continue
		}
		tiCheckEmptyViewV1(t, s)
		if got := tiReturned(t, out); !sameError(got, errOperationReservationCapacity) || n != 0 || !bytes.Equal(a, before) {
			t.Fatalf("unfunded copy=%t passes=%d err=%v", !bytes.Equal(a, before), n, got)
		}
	}
}

func tiRefusedCloneMatrixV1(t *testing.T) {
	authPruned := tiQualified(t, StorageProfilePrunedV1)
	authMax := tiMaxSizedFirstInstallAuthority(t)
	nextPairMax := tiAuthoritySized(t, MaxMetadataBytes, treeNextTargetPair)
	for _, row := range []struct {
		name      string
		closeHold bool
		tag       uint8
		auth      []byte
	}{
		{"unqualified maximum", false, 1, authMax},
		{"closed inside planner", true, 1, authPruned},
		{"tag 2 dispatch refusal", false, 2, authMax},
		{"unqualified maximum with the next target pair", false, 1, nextPairMax},
		{"envelope refusal", false, 1, tiQualifiedNextPair(t)},
	} {
		t.Run(row.name, func(t *testing.T) {
			s, path, _ := treeNativeStore(t)
			o, replays := reservationOwner(t, MinReservationLimit), 0
			first := row.auth[0]
			pub := tiFirstInstallPub(row.auth, nil, &replays)
			pub.Tag = row.tag
			out := tiCallAccount(s, o, LaneOperation, 0, func(a *OperationAccount) func(*Reader) (TreeImagePublicationV1, error) {
				return func(*Reader) (TreeImagePublicationV1, error) {
					if row.closeHold {
						a.shared.origin.close(a.shared)
					}
					return pub, nil
				}
			})
			tiCheckEmptyViewV1(t, s)
			tiCloneRefusalV1(t, out, row.closeHold, row.tag, row.auth)
			if replays != 0 || row.auth[0] != first {
				t.Fatalf("refused authority: replays=%d copied=%t", replays, row.auth[0] != first)
			}
			tiRequireOpen(t, s)
			retryFirstInstall(t, s, path)
		})
	}
}

func tiInstallAndReopenV1(t *testing.T, s *Store, path string, orig00, orig01, orig03 []byte) {
	t.Helper()
	id := s.databaseID
	o := reservationOwner(t, MinReservationLimit)
	n := 0
	auth := tiQualified(t, StorageProfilePrunedV1)
	expected := bytes.Clone(auth)
	pub := tiFirstInstallPub(auth, tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &n)
	out := tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
	tiAssertFirstInstallCommitted(t, s, o, path, out, n, expected, id, [32]byte{1}, [32]byte{2}, orig00, orig01, orig03, true)
}

func tiObserveCloneChildV1(t *testing.T, child string) {
	t.Helper()
	const source = "tree_image_cgo.go"
	raw, err := os.ReadFile(source)
	mustEnvironment(t, err)
	const clone = "bytes.Clone(publication.Authority)"
	if bytes.Count(raw, []byte(clone)) != 1 {
		t.Fatal("expected one first-install clone site")
	}
	probe := "func() []byte { owned := " + clone + "; publication.Authority[0]^=1;return owned }()"
	tiRunOverlayChildV1(t, child, source, bytes.Replace(raw, []byte(clone), []byte(probe), 1))
}

func tiRunOverlayChildV1(t *testing.T, child, source string, raw []byte, extra ...string) {
	t.Helper()
	_ = tiOverlayOutputV1(t, child, source, raw, extra...)
}

func tiOverlayOutputV1(t *testing.T, child, source string, raw []byte, extra ...string) []byte {
	t.Helper()
	dir := t.TempDir()
	replacement, overlay := filepath.Join(dir, source), filepath.Join(dir, "overlay.json")
	mustEnvironment(t, os.WriteFile(replacement, raw, 0o600))
	data, err := json.Marshal(map[string]map[string]string{"Replace": {source: replacement}})
	mustEnvironment(t, err)
	mustEnvironment(t, os.WriteFile(overlay, data, 0o600))
	args := append([]string{"test", "-timeout=90s", "-count=1", "-v", "-run", "^" + strings.ReplaceAll(t.Name(), "/", "$/^") + "$", "-overlay=" + overlay}, extra...)
	cmd := tiBoundedCommandV1(t, "go", append(args, ".")...)
	cmd.Env = append(cmd.Environ(), child+"=1", "GOPROXY=off")
	output, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(output, []byte("--- PASS: "+t.Name()+" ")) {
		t.Fatalf("child observation: %v\n%s", err, output)
	}
	return output
}

// Observe the incoming high water at each real requireV1 call. A missing
// authority request must not be hidden by the later, larger range refusal.
func TestTreeImagePublicBudgetSequenceV1(t *testing.T) {
	const child = "RUBIN_TEST_IMAGE_BUDGET_SEQUENCE"
	if os.Getenv(child) == "1" {
		for _, profile := range []StorageProfileV1{StorageProfilePrunedV1, StorageProfileArchiveV1} {
			tiPublicBudgetSequenceV1(t, tiQualified(t, profile))
		}
		return
	}
	const file = "tree_engine.go"
	raw, err := os.ReadFile(file)
	mustEnvironment(t, err)
	const site = "func (b *treePairReadBudgetV1) requireV1(n uint64) error {"
	if bytes.Count(raw, []byte(site)) != 1 {
		t.Fatal("missing budget observation site")
	}
	probe := site + ` if b != nil && n > 133 { println("image-window", b.extra, n) };`
	output := tiOverlayOutputV1(t, child, file, bytes.Replace(raw, []byte(site), []byte(probe), 1))
	var got []string
	for _, line := range strings.Split(string(output), "\n") {
		if strings.HasPrefix(line, "image-window ") {
			got = append(got, line)
		}
	}
	var want []string
	for _, width := range []int{1239, 1247} {
		authority := fmt.Sprintf("image-window 133 %d", width)
		grow := fmt.Sprintf("image-window %d %d", width, imageRangeWindowBytesV1)
		want = append(want, authority, authority, grow, authority, grow)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("budget sequence %v, want %v", got, want)
	}
}

func tiPublicBudgetSequenceV1(t *testing.T, auth []byte) {
	t.Helper()
	width := uint64(len(auth))
	for _, window := range []uint64{width - 1, width, imageRangeWindowBytesV1 - 1} {
		s, _, id := treeNativeStore(t)
		remaining := width + 5280 + window
		o := reservationFilled(t, remaining)
		n := 0
		pub := tiFirstInstallPub(auth, tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &n)
		out := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
		out.baseLive, out.wantCharged = specRMin-remaining, true
		if got := tiReturned(t, out); any(got) != any(errOperationReservationCapacity) || n != 1 {
			t.Fatalf("window %d: %v replays=%d", window, got, n)
		}
		tiCheckEmptyViewV1(t, s)
	}
}

func TestTreeImageQualifiedInspectionV1(t *testing.T) {
	for _, profile := range []StorageProfileV1{StorageProfilePrunedV1, StorageProfileArchiveV1} {
		raw := tiQualified(t, profile)
		if allocs := testing.AllocsPerRun(50, func() {
			_, destination, ok := inspectImageAuthorityV1(1, raw)
			if !ok || destination != ([32]byte{7}) {
				t.Fatal("unqualified first-install vector")
			}
		}); allocs != 0 {
			t.Fatalf("profile %v: inspection allocated %v times", profile, allocs)
		}
	}
}

func tiCheckEmptyViewV1(t *testing.T, s *Store) {
	t.Helper()
	called := false
	mustEnvironment(t, s.View(func(r *Reader) error {
		called = true
		_, present, err := r.ReadTreeAuthorityV1()
		if present {
			return errors.New("unexpected authority after refusal")
		}
		return err
	}))
	if !called {
		t.Fatal("next View never ran")
	}
}

// Keep the bytes and their fingerprint intact; vary only the result of
// inspecting the owned copy to isolate both defensive revalidation guards.
func TestTreeImageOwnedQualificationV1(t *testing.T) {
	const child = "RUBIN_TEST_IMAGE_OWNED_RESULT"
	if os.Getenv(child) != "1" {
		const file = "tree_image_cgo.go"
		raw, err := os.ReadFile(file)
		mustEnvironment(t, err)
		const site = "origin, destination, ok := inspectImageAuthorityV1(1, authorityBytes)"
		if bytes.Count(raw, []byte(site)) != 1 {
			t.Fatal("owned inspection site")
		}
		probe := site + `; switch len(authorityBytes) { case 1239: ok=false; case 1247: destination[31]^=1 }`
		tiRunOverlayChildV1(t, child, file, bytes.Replace(raw, []byte(site), []byte(probe), 1))
		return
	}
	for _, profile := range []StorageProfileV1{StorageProfilePrunedV1, StorageProfileArchiveV1} {
		s, _, id := treeNativeStore(t)
		n := 0
		pub := tiFirstInstallPub(tiQualified(t, profile), tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &n)
		out := tiCall(s, reservationOwner(t, MinReservationLimit), LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
		tiInvalidBatch(t, tiReturnedCharged(t, out))
		if n != 0 {
			t.Fatalf("unqualified owned copy reached Replay %d times", n)
		}
		tiCheckEmptyViewV1(t, s)
	}
}

// Check the first public refusal before warming the direct inspection probe.
func tiCloneRefusalV1(t *testing.T, out tiOutcome, closed bool, tag uint8, raw []byte) {
	t.Helper()
	if closed {
		out.r.tuple(t, 1, 1, -1)
		if !out.returned || out.recovered != nil || any(out.r.err) != any(errOperationReservationInput) {
			t.Fatalf("closed hold returned=%v recovered=%v err=%v", out.returned, out.recovered, out.r.err)
		}
		return
	}
	tiInvalidBatch(t, tiReturned(t, out))
	if len(raw) != MaxMetadataBytes {
		return
	}
	if out.allocated >= MaxMetadataBytes {
		t.Fatalf("first pre-funding refusal allocated %d bytes", out.allocated)
	}
	if allocs := testing.AllocsPerRun(10, func() { _, _, _ = inspectImageAuthorityV1(tag, raw) }); allocs != 0 {
		t.Fatalf("maximum decoder allocations: %v", allocs)
	}
}

func tiBoundedCommandV1(t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 5 * time.Second
	return cmd
}
