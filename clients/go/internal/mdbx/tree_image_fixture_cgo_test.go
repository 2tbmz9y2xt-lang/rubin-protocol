//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"weak"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/imageorigin"
)

func TestTreeImageLifecycleV1(t *testing.T) {
	// OpenTreeV1 checks the meta 03 identity before it reads meta key 0x02.
	t.Run("bound and PRUNED B 1 U 0 Authority bytes decode as built", tiAuthorityDecodes)
	t.Run("malformed exclusion", tiMalformedExclusion)
	t.Run("OpenTreeV1 refuses meta 03 identity mismatch before one-byte key 0x02 decode", func(t *testing.T) {
		store, path, identity := treeNativeStore(t)
		treeNativeSeed(t, store, 0, []byte{2}, []byte{0})
		treeNativeSeed(t, store, 0, []byte{3}, bytes.Repeat([]byte{8}, 32))
		mustEnvironment(t, store.Close())
		for range 2 {
			got, err := OpenTreeV1(path, environmentConfig(), identity)
			if got != nil {
				t.Fatal("tree open published a Store")
			}
			treeNativeIntegrity(t, err, operationOpen, nil)
		}
	})
	for _, row := range tiDescriptorRows(t) {
		for _, mode := range row.modes {
			t.Run(fmt.Sprintf("publication with %s refuses before the meta key 0x02 read and %s", row.name, tiAbortName(mode, false)), func(t *testing.T) {
				tiSeededCase(t, row, mode)
			})
		}
	}
	t.Run("descriptor refusals on empty store accept first install", func(t *testing.T) {
		for _, row := range tiDescriptorRows(t) {
			t.Run(row.name, func(t *testing.T) {
				s, path, _ := treeNativeStore(t)
				tiPublicationCase(t, s, reservationOwner(t, MinReservationLimit), row, 0, 1)
				retryFirstInstall(t, s, path)
			})
		}
	})
	t.Run("foreign meta 03 identity beside decodable meta key 0x02 returns invalid Update Batch with the Store OPEN", tiForeignIdentity)
	for _, row := range tiReadRows(t) {
		for _, mode := range row.modes {
			t.Run(fmt.Sprintf("meta key 0x02 read %s %s", row.name, tiAbortName(mode, true)), func(t *testing.T) {
				tiSeededCase(t, row, mode)
			})
		}
	}
	for _, row := range []struct {
		scenario SelectedDamageScenario
		class    EngineClass
		code     int
	}{{SelectedDamageBeginEIO, "IO", 5}, {SelectedDamageBeginTxnFull, "Transaction", -30788}} {
		t.Run(fmt.Sprintf("ORIGINAL OLD begin failure %d consumes the Store", row.code), func(t *testing.T) {
			for _, hold := range []uint64{1, 0} {
				tiBeginFailure(t, row.scenario, row.class, row.code, hold)
			}
		})
	}
	t.Run("NEW cached terminal returns truth 2", tiNewTerminal)
	for _, outcome := range []string{"nil", "error", "typed-nil", "wrapped", "panic", "panic-nil", "goexit"} {
		for _, mode := range []uint32{0, 9, 2, 10} {
			t.Run(fmt.Sprintf("planner outcome %s %s", outcome, tiAbortName(mode, false)), func(t *testing.T) {
				for _, hold := range []uint64{1, 0} {
					tiPlannerCase(t, outcome, mode, hold)
				}
			})
		}
	}
	for _, source := range tiRecordedSources() {
		for _, mode := range []string{"ignored", "returned", "wrapped", "other", "panic", "goexit"} {
			t.Run("Reader-recorded "+source.name+" with planner outcome "+mode+" consumes the Store", func(t *testing.T) {
				for _, hold := range []uint64{1, 0} {
					tiRecordedCase(t, source, mode, hold)
				}
			})
		}
	}
	t.Run("first-install classification probe", tiFirstInstallProbe)
	for _, outcome := range []string{"pass", "bound", "record", "error", "typed-nil", "wrapped", "panic", "panic-nil", "goexit", "record-panic", "record-goexit"} {
		for _, mode := range []uint32{0, 9, 10} {
			t.Run(fmt.Sprintf("first-install Replay outcome %s %s", outcome, tiAbortName(mode, false)), func(t *testing.T) {
				for _, hold := range []uint64{1, 0} {
					tiReplayLifecycleCase(t, outcome, mode, hold)
				}
			})
		}
	}
	for _, source := range tiReplayRecordedSources() {
		for _, mode := range []string{"ignored", "returned", "wrapped", "other", "panic", "goexit"} {
			t.Run("first-install Replay Reader failure "+source.name+" outcome "+mode, func(t *testing.T) {
				for _, hold := range []uint64{1, 0} {
					tiReplayRecordedCase(t, source, mode, false, hold)
				}
			})
		}
	}
	for _, mode := range []string{"ignored", "other", "panic", "goexit"} {
		t.Run("first-install Replay Reader failure with yield refusal "+mode, func(t *testing.T) {
			tiReplayRecordedCase(t, tiReplayRecordedSources()[0], mode, true, 1)
		})
	}
	t.Run("section and crossing lifecycle", tiSectionLifecycle)
}

// tiAbortName names the Store state that tiDisposition requires for mode and consumed.
func tiAbortName(mode uint32, consumed bool) string {
	switch {
	case mode == 0 && !consumed:
		return "keeps the Store OPEN"
	case mode == 0:
		return "consumes the Store"
	case mode == 9:
		return "consumes the Store on fault mode 9 abort EIO"
	}
	return fmt.Sprintf("leaves the Store POISONED_THREAD on fault mode %d abort THREAD_MISMATCH", mode)
}

// tiProbe runs call under SelectedDamageProbeOnly. The returned function requires one
// ORIGINAL OLD begin and abort with no write or read transaction, delete, commit or fault,
// and gets meta DBI gets on ORIGINAL OLD.
func tiProbe(t *testing.T, s *Store, o *OperationReservationOwner, gets uint64, call func()) (SelectedDamageEvidence, func()) {
	t.Helper()
	evidence, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, call)
	mustEnvironment(t, err)
	return evidence, func() {
		t.Helper()
		if evidence.BeginOld != 1 || evidence.BeginWrite != 0 || evidence.BeginRead != 0 || evidence.Deletes != 0 || evidence.Commits != 0 || evidence.Faults != 0 || evidence.OldAborts != 1 {
			t.Fatalf("native evidence %+v", evidence)
		}
		if evidence.OldGets[0] != gets {
			t.Fatalf("meta gets on ORIGINAL OLD %d, want %d", evidence.OldGets[0], gets)
		}
	}
}

// tiNative runs call under tiProbe for mode 0 and under fixtureLargeFault mode at rank and key
// otherwise. The returned function checks the native evidence: tiProbe's for mode 0; otherwise no
// commit, one ORIGINAL OLD abort and exactly the native calls of the ORIGINAL OLD begin, gets
// gets, the abort and, when the call left the Store CLOSED, the environment close, so a write
// transaction begin or commit changes the count.
func tiNative(t *testing.T, s *Store, o *OperationReservationOwner, mode uint32, rank uint8, key []byte, gets uint64, call func()) func() {
	t.Helper()
	if mode == 0 {
		_, check := tiProbe(t, s, o, gets, call)
		return check
	}
	var calls uint32
	evidence := ctxTreeFault(t, s, mode, rank, key, func() { call(); calls = fixtureLargeNativeCalls() })
	return func() {
		t.Helper()
		want := gets + 2
		if s.state == storeCLOSED {
			want++
		}
		if evidence.commits != 0 || evidence.aborts != 1 || uint64(calls) != want {
			t.Fatalf("fault mode %d evidence %+v native calls %d, want %d", mode, evidence, calls, want)
		}
	}
}

// tiDisposition requires the Store state for mode (0 no abort fault, 9 abort
// EIO, 2 or 10 abort THREAD_MISMATCH) with err returned or cached, consumed
// telling whether the call consumes the Store under mode 0. It returns the
// primary that the result carries (nil when there is none).
func tiDisposition(t *testing.T, s *Store, mode uint32, consumed bool, err error, hasPrimary bool) error {
	t.Helper()
	switch {
	case mode == 0 && !consumed:
		if s.state != storeOPEN || s.terminal != nil {
			t.Fatalf("Store %s terminal %v, want OPEN", s.state, s.terminal)
		}
		return err
	case mode == 0:
		if s.state != storeCLOSED || any(s.terminal) != any(err) || err == nil {
			t.Fatalf("Store %s terminal %v, want CLOSED with %v", s.state, s.terminal, err)
		}
		return err
	case mode == 9:
		if s.state != storeCLOSED || any(s.terminal) != any(err) {
			t.Fatalf("Store %s terminal %v, want CLOSED with %v", s.state, s.terminal, err)
		}
		if !hasPrimary {
			treeNativeError(t, err, operationAbort, "IO", 5, "error 5", nil)
			return nil
		}
		parts, ok := err.(interface{ Unwrap() []error })
		if !ok || len(parts.Unwrap()) != 2 {
			t.Fatalf("primary and abort EIO join %v", err)
		}
		treeNativeError(t, parts.Unwrap()[1], operationAbort, "IO", 5, "error 5", nil)
		return parts.Unwrap()[0]
	}
	if s.state != storePOISONEDTHREAD || any(s.terminal) != any(err) {
		t.Fatalf("Store %s terminal %v, want POISONED_THREAD with %v", s.state, s.terminal, err)
	}
	engine := requireEnvironmentError(t, err, "LocalInvariant", operationAbort, -30416, expectedNativeDiagnostic(-30416))
	if !engine.ReopenRequired || (engine.Cause != nil) != hasPrimary {
		t.Fatalf("retained abort reopen %v cause %v", engine.ReopenRequired, engine.Cause)
	}
	return engine.Cause
}

// tiAfter observes the next public calls under caller hold hold: the repeated call and the Store
// operations for an OPEN Store, with view and viewed run around its View, the cached terminal
// otherwise, and only then releases a retained transaction. terminal is the error the call
// returned, or the cached terminal when the planner unwound.
func tiAfter(t *testing.T, s *Store, o *OperationReservationOwner, kind OperationKind, hold uint64, p *tiPlanner, terminal error, check func(tiOutcome), view func(*Reader), viewed func()) {
	t.Helper()
	if s.state == storeOPEN {
		tiOpenNext(t, s, o, kind, hold, p, check, view, viewed)
		return
	}
	retained := s.state == storePOISONEDTHREAD
	tiTerminal(t, s, o, hold, 1, terminal)
	if retained {
		mustEnvironment(t, fixtureLargeRelease(s))
	}
}

// tiRow is one publication on a seeded Store: seed prepares the Store, edit
// changes the Tag 1 publication, zero has the planner replace the caller
// account with the zero value, want checks the returned primary, consumed
// tells whether a successful abort consumes the Store, gets is the number
// of meta DBI gets on ORIGINAL OLD and uncopied requires the call to allocate
// fewer bytes than one copy of the seeded 1048577-byte meta key 0x02 value.
type tiRow struct {
	name     string
	kind     OperationKind
	seed     func(*testing.T, *Store)
	edit     func(*TreeImagePublicationV1)
	zero     bool
	modes    []uint32
	fault    uint32
	faultKey []byte
	want     func(*testing.T, error)
	consumed bool
	gets     uint64
	uncopied bool
}

// tiReleaseRetained registers a cleanup, run before the earlier registered Store.Close, that
// releases the native transaction of a Store left POISONED_THREAD.
func tiReleaseRetained(t *testing.T, s *Store) {
	t.Helper()
	t.Cleanup(func() {
		if s.state == storePOISONEDTHREAD {
			_ = fixtureLargeRelease(s)
		}
	})
}

func tiRankOne(t *testing.T, s *Store) { treeNativeSeed(t, s, 1, []byte{0xfe}, []byte{1}) }

func tiMalformedExclusion(t *testing.T) {
	for _, row := range []struct {
		name        string
		badNext     bool
		presentOld  bool
		badOld      bool
		wantOldGets uint64
	}{
		{"legal NEXT", false, false, false, 1},
		{"malformed NEXT", true, false, false, 0},
		{"legal OLD", false, true, false, 1},
		{"malformed OLD", false, true, true, 1},
	} {
		t.Run(row.name, func(t *testing.T) {
			tiExclusionCase(t, row.badNext, row.presentOld, row.badOld, row.wantOldGets)
		})
	}
}

func tiExclusionCase(t *testing.T, badNext, presentOld, badOld bool, oldGets uint64) {
	t.Helper()
	s, path, _ := treeNativeStore(t)
	var legal []byte
	if presentOld {
		_, legal = seedLegalTreeExclusion(t, s)
		old := legal
		if badOld {
			old = replaceTreeAuthorityToken(t, legal, "TX_ERR_PARSE", []byte("UX_ERR_PARSE"))
		}
		treeNativeSeed(t, s, 0, []byte{2}, old)
	} else {
		tiRankOne(t, s)
		legal = wantTreeAuthority(t, consensusTokenTree(2, &InvalidBranchV1{FirstInvalidHeight: 1, ExactConsensusError: []byte("TX_ERR_PARSE")}))
	}
	before, err := os.ReadFile(filepath.Join(path, "mdbx.dat"))
	mustEnvironment(t, err)
	o := reservationOwner(t, MinReservationLimit)
	plans, replays := 0, 0
	p := tiPublication(t, &replays)
	p.Authority = legal
	if badNext {
		p.Authority = replaceTreeAuthorityToken(t, legal, "TX_ERR_PARSE", []byte("UX_ERR_PARSE"))
	}
	var out tiOutcome
	evidence, native := tiProbe(t, s, o, oldGets, func() {
		out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
			plans++
			return p, nil
		})
	})
	out.wantCharged = presentOld && !badNext
	got := tiReturned(t, out)
	switch {
	case badOld:
		tiSchemaFailure(t, got)
		assertCachedSlotError(t, s, got, got)
	case badNext || presentOld:
		tiInvalidBatch(t, got)
		called := false
		next := s.View(func(*Reader) error { called = true; return nil })
		if !called || next != nil {
			t.Fatalf("IMAGE batch refusal left View callback called=%v, error=%v", called, next)
		}
	default:
		tiCensusFailure(t, got)
		assertCachedSlotError(t, s, got, got)
	}
	native()
	if evidence.OldGets != ([8]uint64{0: oldGets}) || evidence.OldPulls != ([8]uint64{}) || evidence.NodeGets != 0 || evidence.NodePulls != 0 {
		t.Fatalf("IMAGE exclusion read frontier = %+v", evidence)
	}
	if plans != 1 || replays != 0 || reservationLive(o) != 0 {
		t.Fatalf("IMAGE exclusion plans=%d, replays=%d, live=%d", plans, replays, reservationLive(o))
	}
	assertTreeExclusionFile(t, path, before)
}

func tiDescriptorRows(t *testing.T) []tiRow {
	t.Helper()
	oversized, pruned := tiAuthorityOverBound(t), tiPrunedB1U0(t)
	rows := []tiRow{
		{name: "Tag 0", edit: func(p *TreeImagePublicationV1) { p.Tag = 0 }, modes: []uint32{0, 9, 10}},
		{name: "Tag 5", edit: func(p *TreeImagePublicationV1) { p.Tag = 5 }},
		{name: "nil Replay", edit: func(p *TreeImagePublicationV1) { p.Replay = nil }},
		{name: "RecordLimit 0", edit: func(p *TreeImagePublicationV1) { p.RecordLimit = 0 }},
		{name: "a TreeOperation account", kind: TreeOperation},
		{name: "nil Authority", edit: func(p *TreeImagePublicationV1) { p.Authority = nil }},
		{name: "an Authority of 1048577 bytes", edit: func(p *TreeImagePublicationV1) { p.Tag, p.RecordLimit, p.Authority = 4, 1, oversized }, uncopied: true},
		{name: "a PRUNED B 1 U 0 Authority", edit: func(p *TreeImagePublicationV1) { p.Authority = pruned }},
	}
	for i := range rows {
		rows[i].seed, rows[i].want = tiRankOne, tiInvalidBatch
		if rows[i].modes == nil {
			rows[i].modes = []uint32{0}
		}
	}
	if len(oversized) != 1048577 {
		t.Fatalf("oversized Authority %d bytes", len(oversized))
	}
	return rows
}

// tiAuthorityAtBound encodes a REPLAY/IMAGE envelope at the metadata limit.
func tiAuthorityAtBound(t *testing.T) []byte {
	t.Helper()
	const carrierBytes = 1048576 - 194 - 84 - 32 - 1
	a := consensusTokenTree(2, &InvalidBranchV1{FirstInvalidHeight: 1, ExactConsensusError: []byte(longestConsensusErrorToken)})
	a.SourceIntent.Payload = bytes.Repeat([]byte{0x61}, carrierBytes)
	bound := wantTreeAuthority(t, a)
	if len(bound) != 1048576 || binary.BigEndian.Uint32(bound[18:22]) != 278 || binary.BigEndian.Uint32(bound[307:311]) != carrierBytes {
		t.Fatalf("bound Authority framing has length %d", len(bound))
	}
	return bound
}

// tiAuthorityOverBound adds a byte to the trailing IMAGE carrier.
func tiAuthorityOverBound(t *testing.T) []byte {
	t.Helper()
	bound := tiAuthorityAtBound(t)
	over := append(bytes.Clone(bound), 0x61)
	const carrierLengthOffset = 307
	length := binary.BigEndian.Uint32(bound[carrierLengthOffset:])
	binary.BigEndian.PutUint32(over[carrierLengthOffset:], length+1)
	if len(over) != 1048577 || int(binary.BigEndian.Uint32(over[carrierLengthOffset:])) != len(over)-carrierLengthOffset-4 {
		t.Fatalf("over-cap Authority framing has length %d", len(over))
	}
	return over
}

// tiAuthorityDecodes requires the decoder to accept the bound Authority, to refuse the PRUNED
// B 1 U 0 bytes, and to accept those bytes with U 13681 in bytes 32..39.
func tiAuthorityDecodes(t *testing.T) {
	if _, err := DecodeTreeAuthorityV1(tiAuthorityAtBound(t)); err != nil {
		t.Fatalf("bound Authority decode %v", err)
	}
	pruned := tiPrunedB1U0(t)
	if _, err := DecodeTreeAuthorityV1(pruned); !errors.Is(err, errSchema) {
		t.Fatalf("B 1 U 0 decode %v", err)
	}
	fixed := bytes.Clone(pruned)
	fixed[38], fixed[39] = 0x35, 0x71
	if _, err := DecodeTreeAuthorityV1(fixed); err != nil {
		t.Fatalf("B 1 U 13681 decode %v", err)
	}
}

// tiPrunedB1U0 is the tsEntry envelope (PRUNED, B 0, U 0) with B set to 1 in
// envelope bytes 24..31.
func tiPrunedB1U0(t *testing.T) []byte {
	t.Helper()
	b := bytes.Clone(tsEntry(t).Pair.Mutations[0].Literal)
	if b[22] != 1 || b[23] != byte(StorageProfilePrunedV1) || !bytes.Equal(b[24:40], make([]byte, 16)) {
		t.Fatalf("envelope layout %x", b[:40])
	}
	b[31] = 1
	return b
}

// tiSeededCase runs the row on a fresh exact-empty tree Store after its seed.
// tiSeededCase runs tiPublicationCase on a freshly seeded Store under caller hold 1, then on
// another under caller hold 0.
func tiSeededCase(t *testing.T, row tiRow, mode uint32) {
	for _, hold := range []uint64{1, 0} {
		s, _, _ := treeNativeStore(t)
		row.seed(t, s)
		tiPublicationCase(t, s, reservationOwner(t, MinReservationLimit), row, mode, hold)
	}
}

// tiPublicationCase runs the row's publication once with caller hold hold, under the row's fault at its key when it
// has one, under SelectedDamageProbeOnly for mode 0 and under fault mode at rank 0 key 0x00
// otherwise, and checks the result against mode, the planner, Replay and Reader, then the next
// public calls.
func tiPublicationCase(t *testing.T, s *Store, o *OperationReservationOwner, row tiRow, mode uint32, hold uint64) {
	t.Helper()
	replays := 0
	publication := tiPublication(t, &replays)
	if row.edit != nil {
		row.edit(&publication)
	}
	var returned error
	kind := row.kind
	if kind == 0 {
		kind = LaneOperation
	}
	p := &tiPlanner{replays: &replays, outcome: func(*Reader) (TreeImagePublicationV1, error) { return publication, nil }}
	check := func(out tiOutcome) {
		out.wantZero = row.zero
		returned = tiReturned(t, out)
		row.want(t, tiDisposition(t, s, mode, row.consumed, returned, true))
	}
	bind := func(a *OperationAccount) func(*Reader) (TreeImagePublicationV1, error) {
		if !row.zero {
			return p.imagePlan
		}
		return func(r *Reader) (TreeImagePublicationV1, error) { *a = OperationAccount{}; return p.imagePlan(r) }
	}
	var out tiOutcome
	fault, rank, key := mode, uint8(0), []byte{0}
	if row.fault != 0 {
		fault, key = row.fault, row.faultKey
	}
	tiReleaseRetained(t, s)
	native := tiNative(t, s, o, fault, rank, key, row.gets, func() { out = tiCallAccount(s, o, kind, hold, bind) })
	check(out)
	if p.calls != 1 || replays != 0 || reservationLive(o) != 0 {
		t.Fatalf("planner %d replay %d live %d", p.calls, replays, reservationLive(o))
	}
	if row.uncopied && out.allocated >= 1048577 {
		t.Fatalf("UpdateImageV1 allocated %d bytes, a copy of the seeded meta key 0x02 value", out.allocated)
	}
	native()
	tsExpiredReader(t, p.kept)
	tiAfter(t, s, o, kind, hold, p, returned, check, nil, nil)
}

func tiForeignIdentity(t *testing.T) {
	for _, hold := range []uint64{1, 0} {
		tiForeignIdentityHold(t, hold)
	}
}

// tiForeignIdentityHold runs the foreign meta 03 identity publication under caller hold hold on a fresh
// Store, then the next public calls.
func tiForeignIdentityHold(t *testing.T, hold uint64) {
	envelope := prunedTreeEnvelope(StorageProfileArchiveV1, StoragePhaseNoneV1, StorageLifecycleStableV1, 0)
	s, _, o := prunedTreeSeed(t, envelope)
	treeNativeSeed(t, s, 0, []byte{3}, bytes.Repeat([]byte{8}, 32))
	encoded, err := envelope.Encode()
	mustEnvironment(t, err)
	want, err := DecodeTreeAuthorityV1(encoded)
	mustEnvironment(t, err)
	replays := 0
	publication := tiPublication(t, &replays)
	p := &tiPlanner{replays: &replays, want02: encoded, want02Present: true, outcome: func(*Reader) (TreeImagePublicationV1, error) { return publication, nil }}
	check := func(out tiOutcome) { tiInvalidBatch(t, tiDisposition(t, s, 0, false, tiReturnedCharged(t, out), true)) }
	var out tiOutcome
	tiReleaseRetained(t, s)
	native := tiNative(t, s, o, 0, 0, nil, 1, func() { out = tiCall(s, o, LaneOperation, hold, p.imagePlan) })
	check(out)
	if p.calls != 1 || replays != 0 {
		t.Fatalf("planner %d replay %d", p.calls, replays)
	}
	native()
	tsExpiredReader(t, p.kept)
	var got TreeAuthorityV1
	var present, usable bool
	readErr := errors.New("View did not read the authority")
	tiAfter(t, s, o, LaneOperation, hold, p, nil, check, func(r *Reader) {
		got, present, readErr = r.ReadTreeAuthorityV1()
		usable = r.usable()
	}, func() {
		if readErr != nil || !present || !reflect.DeepEqual(got, want) || !usable {
			t.Fatalf("seeded authority after the refusal = %+v, %v, %v usable %v", got, present, readErr, usable)
		}
	})
}

func tiCensusFailure(t *testing.T, err error) { treeNativeIntegrity(t, err, operationUpdate, nil) }

func tiSchemaFailure(t *testing.T, err error) {
	treeNativeIntegrity(t, err, operationUpdate, errSchema)
}

func tiReadRows(t *testing.T) []tiRow {
	t.Helper()
	bound := tiAuthorityAtBound(t)
	foreign := func(t *testing.T, s *Store) { treeNativeSeed(t, s, 0, []byte{3}, bytes.Repeat([]byte{8}, 32)) }
	empty := func(*testing.T, *Store) {}
	rows := []tiRow{
		{name: "census failure from a rank-1 row", seed: tiRankOne, modes: []uint32{0, 9, 10}, want: tiCensusFailure, gets: 1},
		{name: "census failure from a rank-1 row after Tag 2 and RecordLimit 2^64-1 pass", seed: tiRankOne, edit: func(p *TreeImagePublicationV1) { p.Tag, p.RecordLimit = 2, math.MaxUint64 }, want: tiCensusFailure, gets: 1},
		{name: "census failure from a rank-1 row after Tag 3 passes", seed: tiRankOne, edit: func(p *TreeImagePublicationV1) { p.Tag = 3 }, want: tiCensusFailure, gets: 1},
		{name: "census failure from a rank-1 row after Tag 4 and a 1048576-byte Authority pass", seed: tiRankOne, edit: func(p *TreeImagePublicationV1) { p.Tag, p.RecordLimit, p.Authority = 4, 1, bound }, want: tiCensusFailure, gets: 1},
		{name: "census failure from a foreign meta 03", seed: foreign, want: tiCensusFailure, gets: 4},
		{name: "census failure from a rank-1 row after the planner zeroes the caller account", seed: tiRankOne, zero: true, want: tiCensusFailure, gets: 1},
		{name: "get EIO at key 0x02", seed: empty, fault: 28, faultKey: []byte{2}, gets: 1, want: func(t *testing.T, err error) {
			treeNativeError(t, err, operationUpdate, "IO", 5, "error 5", nil)
		}},
		{name: "invalid get result shape at census key 0x00", seed: empty, fault: 17, faultKey: []byte{0}, gets: 2, want: func(t *testing.T, err error) {
			treeNativeError(t, err, operationUpdate, "LocalInvariant", -30779, "mdbx_get returned invalid result shape", nil)
		}},
		{name: "decode failure of a one-byte key 0x02", seed: func(t *testing.T, s *Store) { treeNativeSeed(t, s, 0, []byte{2}, []byte{0}) }, want: tiSchemaFailure, gets: 1},
		{name: "width failure of a 1048577-byte key 0x02", seed: func(t *testing.T, s *Store) { treeNativeSeed(t, s, 0, []byte{2}, make([]byte, 1048577)) }, want: tiSchemaFailure, gets: 1, uncopied: true},
	}
	for i := range rows {
		rows[i].consumed = true
		if rows[i].modes == nil {
			rows[i].modes = []uint32{0}
		}
	}
	return rows
}

// tiBeginFailure runs one UpdateImageV1 with caller hold hold under the begin fault scenario.
func tiBeginFailure(t *testing.T, scenario SelectedDamageScenario, class EngineClass, code int, hold uint64) {
	s, _, _ := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	calls, replays := 0, 0
	var out tiOutcome
	tiReleaseRetained(t, s)
	evidence, err := FixtureSelectedDamage(s, o, scenario, 0, []byte{0}, func() {
		out = tiCall(s, o, LaneOperation, hold, tiCounted(t, &calls, &replays))
	})
	mustEnvironment(t, err)
	result := tiReturned(t, out)
	treeNativeError(t, result, operationUpdate, class, code, expectedNativeDiagnostic(code), nil)
	if calls != 0 || replays != 0 || evidence.BeginOld != 1 || evidence.Faults != 1 || evidence.BeginWrite != 0 || evidence.BeginRead != 0 || evidence.OldAborts != 0 {
		t.Fatalf("begin evidence %+v planner %d", evidence, calls)
	}
	tiDisposition(t, s, 0, true, result, true)
	tiTerminal(t, s, o, hold, 1, result)
}

func tiNewTerminal(t *testing.T) {
	s, o, w := ctxTreePairScene(t)
	tiReleaseRetained(t, s)
	var r tsResult
	evidence := ctxTreeFault(t, s, 12, 0, []byte{9}, func() { r = tsRun(t, s, o, TreeOperation, ctxTreeOp(60, w)) })
	r.tuple(t, 2, 3, -1)
	if r.err == nil {
		t.Fatal("crossed producer returned (2, 3, -1) with a nil error")
	}
	if evidence.commits != 1 || evidence.drift != 0 {
		t.Fatalf("crossed producer evidence %+v err %v", evidence, r.err)
	}
	if s.state != storeCLOSED || any(s.terminal) != any(r.err) || s.terminalTruth != 2 {
		t.Fatalf("crossed producer left %s terminal %v truth %d", s.state, s.terminal, s.terminalTruth)
	}
	calls, replays, values := 0, 0, tiErrorTree(r.err, nil)
	planner := tiCounted(t, &calls, &replays)
	for _, hold := range []uint64{1, 0} {
		out := tiCall(s, o, LaneOperation, hold, planner)
		if any(tiReturnedAt(t, out, 2)) != any(r.err) || calls != 0 || replays != 0 || s.state != storeCLOSED || any(s.terminal) != any(r.err) || s.terminalTruth != 2 || !tiSameTree(values, tiErrorTree(r.err, nil)) {
			t.Fatalf("NEW terminal returned %v planner %d Replay %d state %s truth %d", out.r.err, calls, replays, s.state, s.terminalTruth)
		}
		tiTerminal(t, s, o, hold, 2, r.err)
	}
}

// tiPlannerCase runs one planner outcome under SelectedDamageProbeOnly for mode 0 and under mode
// at rank 0 key 0x00 otherwise, then checks the end, the planner, Replay and Reader and the next
// public calls, with caller hold hold on the first call.
func tiPlannerCase(t *testing.T, outcome string, mode uint32, hold uint64) {
	s, path, _ := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	replays := 0
	publication := tiPublication(t, &replays)
	value, marker := new(int), errors.New("planner error")
	var nilValue any
	var application error = marker
	switch outcome {
	case "wrapped":
		application = fmt.Errorf("planner context: %w", marker)
	case "typed-nil":
		var typed *tiFieldError
		application = typed
	}
	if outcome != "nil" {
		tiRankOne(t, s)
	}
	p := &tiPlanner{replays: &replays, outcome: func(*Reader) (TreeImagePublicationV1, error) {
		switch outcome {
		case "nil":
			return publication, nil
		case "panic":
			panic(value)
		case "panic-nil":
			panic(nilValue)
		case "goexit":
			runtime.Goexit()
		}
		return TreeImagePublicationV1{}, application
	}}
	var returned error
	check := func(out tiOutcome) { returned = tiPlannerEnd(t, s, outcome, mode, out, value, application) }
	gets := uint64(0)
	if outcome == "nil" {
		gets = 4
		if mode != 0 {
			gets += 9
		} // Native counts also include nine named catalog lookups.
	}
	var out tiOutcome
	tiReleaseRetained(t, s)
	native := tiNative(t, s, o, mode, 0, []byte{0}, gets, func() { out = tiCall(s, o, LaneOperation, hold, p.imagePlan) })
	check(out)
	if p.calls != 1 || replays != 0 || reservationLive(o) != 0 {
		t.Fatalf("planner %d replay %d live %d", p.calls, replays, reservationLive(o))
	}
	native()
	tsExpiredReader(t, p.kept)
	tiAfter(t, s, o, LaneOperation, hold, p, returned, check, nil, nil)
	if mode == 0 && outcome == "nil" {
		retryFirstInstall(t, s, path)
	}
}

// tiFieldError reads its text field in Error and Unwrap, so a call through a nil
// *tiFieldError panics.
type tiFieldError struct{ text string }

func (e *tiFieldError) Error() string { return e.text }
func (e *tiFieldError) Unwrap() error { return errors.New(e.text) }

// tiPlannerEnd checks how the call ended for outcome and the primary the abort of mode carries.
// It returns the error the call returned, or the cached terminal when the planner unwound.
func tiPlannerEnd(t *testing.T, s *Store, outcome string, mode uint32, out tiOutcome, value *int, application error) error {
	t.Helper()
	result := s.terminal
	switch outcome {
	case "panic", "panic-nil", "goexit":
		if out.returned {
			t.Fatal("unwinding planner returned")
		}
		tiAccountKept(t, out)
		tiDisposition(t, s, mode, false, result, false)
	default:
		result = tiReturned(t, out)
	}
	switch outcome {
	case "nil":
		tiInvalidBatch(t, tiDisposition(t, s, mode, false, result, true))
	case "panic":
		if out.recovered != value {
			t.Fatalf("panic value %v", out.recovered)
		}
	case "panic-nil":
		if panicNil, ok := out.recovered.(*runtime.PanicNilError); !ok || panicNil == nil {
			t.Fatalf("nil panic resumed as %T %v", out.recovered, out.recovered)
		}
	case "goexit":
		if out.recovered != nil {
			t.Fatalf("Goexit resumed as panic %v", out.recovered)
		}
	default:
		if primary := tiDisposition(t, s, mode, false, result, true); any(primary) != any(application) {
			t.Fatalf("planner error identity %T", primary)
		}
	}
	return result
}

// tiRecordedSource is one failure of the planner's ReadTreeAuthorityV1: seed prepares the
// Store, fault is the fixture mode armed at meta key 0x02 (0 for none) and want checks the
// recorded failure.
type tiRecordedSource struct {
	name  string
	seed  func(*testing.T, *Store)
	fault uint32
	want  func(*testing.T, error)
}

// tiRecordedSources lists a census failure of an absent meta key 0x02, a get EIO and a width
// failure at its get, and a decode failure of a present one-byte value.
func tiRecordedSources() []tiRecordedSource {
	return []tiRecordedSource{
		{name: "census failure", seed: tiRankOne, want: func(t *testing.T, err error) { treeNativeIntegrity(t, err, operationGet, nil) }},
		{name: "get EIO at key 0x02", seed: func(*testing.T, *Store) {}, fault: 28, want: func(t *testing.T, err error) {
			treeNativeError(t, err, operationGet, "IO", 5, "error 5", nil)
		}},
		{name: "width failure of a 1048577-byte key 0x02", seed: func(t *testing.T, s *Store) { treeNativeSeed(t, s, 0, []byte{2}, make([]byte, 1048577)) }, want: func(t *testing.T, err error) {
			treeNativeIntegrity(t, err, operationGet, errSchema)
		}},
		{name: "decode failure of a one-byte key 0x02", seed: func(t *testing.T, s *Store) { treeNativeSeed(t, s, 0, []byte{2}, []byte{0}) }, want: func(t *testing.T, err error) {
			treeNativeIntegrity(t, err, operationGet, errSchema)
		}},
	}
}

// tiRecordedCase: the planner's ReadTreeAuthorityV1 returns the zero authority, false and the
// failure f of source, which it records; readPrimary composes f with the error the planner
// returns, nil when it returns nil, panics or calls Goexit. The call runs with caller hold hold.
func tiRecordedCase(t *testing.T, source tiRecordedSource, mode string, hold uint64) {
	s, _, _ := treeNativeStore(t)
	source.seed(t, s)
	o := reservationOwner(t, MinReservationLimit)
	var f, application error
	var authority TreeAuthorityV1
	present := true
	value := new(int)
	p := &tiPlanner{outcome: func(r *Reader) (TreeImagePublicationV1, error) {
		authority, present, f = r.ReadTreeAuthorityV1()
		switch mode {
		case "panic":
			panic(value)
		case "goexit":
			runtime.Goexit()
		case "returned":
			application = f
		case "wrapped":
			application = fmt.Errorf("planner: %w", f)
		case "other":
			application = errors.New("planner error")
		}
		return TreeImagePublicationV1{}, application
	}}
	var out tiOutcome
	tiReleaseRetained(t, s)
	native := tiNative(t, s, o, source.fault, 0, []byte{2}, 1, func() { out = tiCall(s, o, LaneOperation, hold, p.imagePlan) })
	source.want(t, f)
	if !reflect.DeepEqual(authority, TreeAuthorityV1{}) || present {
		t.Fatalf("failed meta key 0x02 read returned authority %+v present %v", authority, present)
	}
	terminal := f
	switch mode {
	case "panic", "goexit":
		tiCheckUnwind(t, out, mode, value)
	case "ignored", "returned":
		if any(tiReturned(t, out)) != any(f) {
			t.Fatalf("recorded failure identity %v", out.r.err)
		}
	default:
		terminal = tiReturned(t, out)
		tiCheckParts(t, terminal, []error{application, f})
	}
	tiDisposition(t, s, 0, true, terminal, true)
	if p.calls != 1 || reservationLive(o) != 0 {
		t.Fatalf("planner %d live %d", p.calls, reservationLive(o))
	}
	native()
	tsExpiredReader(t, p.kept)
	tiTerminal(t, s, o, hold, 1, terminal)
}

func tiCheckYieldExpired(t *testing.T, s *Store, o *OperationReservationOwner, yield func(TreeImageRecordV1) error, rec TreeImageRecordV1) {
	t.Helper()
	if yield == nil {
		t.Fatal("yield callback was not captured")
	}
	state, terminal, truth := s.state, s.terminal, s.terminalTruth
	treeNativeError(t, yield(rec), operationUpdate, "InvalidInput", 22, "image yield is not active", nil)
	if s.state != state || any(s.terminal) != any(terminal) || s.terminalTruth != truth || reservationLive(o) != 0 {
		t.Fatalf("expired yield mutated Store %s terminal %v live %d", s.state, s.terminal, reservationLive(o))
	}
}

func tiReplayFaultCall(t *testing.T, s *Store, o *OperationReservationOwner, mode uint32, key []byte, gets, hold, limit uint64, replay func(*Reader, func(TreeImageRecordV1) error) error) (tiOutcome, *Reader, func(TreeImageRecordV1) error) {
	t.Helper()
	var keptReader *Reader
	var keptYield func(TreeImageRecordV1) error
	replays := 0
	pub := TreeImagePublicationV1{Tag: 1, Authority: tiQualified(t, StorageProfilePrunedV1), RecordLimit: limit, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
		replays++
		keptReader, keptYield = r, yield
		return replay(r, yield)
	}}
	var out tiOutcome
	tiReleaseRetained(t, s)
	if mode != 0 {
		gets += 9
	} // Probe-only counts meta; the native counter also sees main.
	native := tiNative(t, s, o, mode, 0, key, gets, func() {
		out = tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
	})
	if replays != 1 || reservationLive(o) != 0 {
		t.Fatalf("replays %d live %d", replays, reservationLive(o))
	}
	native()
	return out, keptReader, keptYield
}

func tiCheckUnwind(t *testing.T, out tiOutcome, outcome string, value *int) {
	t.Helper()
	if out.returned {
		t.Fatal("unwind call returned normally")
	}
	panicked := outcome == "panic" || outcome == "record-panic" || outcome == "recorded-panic"
	exited := outcome == "goexit" || outcome == "record-goexit" || outcome == "recorded-goexit"
	if (panicked && out.recovered != any(value)) || (exited && out.recovered != nil) {
		t.Fatalf("unwind %v returned %v", out.recovered, out.returned)
	}
	if panicNil, ok := out.recovered.(*runtime.PanicNilError); outcome == "panic-nil" && (!ok || panicNil == nil) {
		t.Fatalf("nil panic resumed as %T %v", out.recovered, out.recovered)
	}
	tiAccountKept(t, out)
}

func tiCheckParts(t *testing.T, got error, want []error) {
	t.Helper()
	parts := tiFlattenJoin(got, nil)
	if len(parts) != len(want) {
		t.Fatalf("composed failure %v (%d parts), want %v", got, len(parts), want)
	}
	for i := range want {
		if any(parts[i]) != any(want[i]) {
			t.Fatalf("composed part %d = %v, want %v", i, parts[i], want[i])
		}
	}
}

func tiFirstInstallProbe(t *testing.T) { tiReplayLifecyclePass(t, 0, 1) }

func tiReplayLifecyclePass(t *testing.T, mode uint32, hold uint64) {
	s, path, dbID := treeNativeStore(t)
	orig00, orig01, orig03 := tiReadBaseMeta(t, s)
	chainID, genesisHash := [32]byte{1}, [32]byte{2}
	auth := tiQualified(t, StorageProfilePrunedV1)
	o, stream := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash)
	var keptReader *Reader
	var keptYield func(TreeImageRecordV1) error
	replays := 0
	pub := TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: 6, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
		replays++
		keptReader, keptYield = r, yield
		return tiYieldStream(stream, yield)
	}}
	var out tiOutcome
	wantReplays := 4
	tiReleaseRetained(t, s)
	if mode == 0 {
		evidence, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() {
			out = tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
		})
		mustEnvironment(t, err)
		if evidence.BeginOld != 1 || evidence.BeginWrite != 1 || evidence.BeginRead != 0 || evidence.Deletes != 0 || evidence.Commits != 1 || evidence.Faults != 0 || evidence.OldAborts != 1 || evidence.OldGets[0] != 20 {
			t.Fatalf("pass probe evidence %+v", evidence)
		}
		mustEnvironment(t, out.r.err)
	} else {
		wantReplays = 5
		evidence, err := fixtureLargeFault(s, mode, 0, []byte{0}, func() {
			out = tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
		})
		mustEnvironment(t, err)
		if evidence.commits != 1 || evidence.aborts != 1 {
			t.Fatalf("pass mode %d evidence %+v", mode, evidence)
		}
		ce, ok := any(out.r.err).(*CommitError)
		if !ok || ce.Truth != CommitTruthNew {
			t.Fatalf("pass mode %d error %T %v", mode, out.r.err, out.r.err)
		}
		treeNativeError(t, ce.Cause, operationUpdate, EngineCapacity, 28, expectedNativeDiagnostic(28), nil)
		if mode == 9 {
			treeNativeError(t, ce.ReadbackCause, operationAbort, EngineIO, 5, "error 5", nil)
		} else if engine := requireEnvironmentError(t, ce.ReadbackCause, EngineLocalInvariant, operationAbort, -30416, expectedNativeDiagnostic(-30416)); !engine.ReopenRequired || engine.Cause != nil {
			t.Fatalf("retained abort identity %+v", engine)
		}
	}
	out.wantCharged = true
	if !out.returned || out.recovered != nil || replays != wantReplays {
		t.Fatalf("pass returned=%v recovered=%v replays=%d", out.returned, out.recovered, replays)
	}
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	tiAccountKept(t, out)
	tsExpiredReader(t, keptReader)
	tiCheckYieldExpired(t, s, o, keptYield, stream[0])
	if mode == 0 {
		tiCheckViewAndTree(t, s, o, auth, true)
		mustEnvironment(t, s.Close())
	} else {
		retained := s.state == storePOISONEDTHREAD
		tiTerminal(t, s, o, hold, CommitTruthNew, out.r.err)
		if retained {
			mustEnvironment(t, fixtureLargeRelease(s))
		}
	}
	tiVerifyReopenFirstInstall(t, path, auth, dbID, chainID, genesisHash, orig00, orig01, orig03)
}

func tiRetryFirstInstall(t *testing.T, s *Store, path string, dbID, chainID, genesisHash [32]byte, orig00, orig01, orig03 []byte) {
	t.Helper()
	auth := tiQualified(t, StorageProfilePrunedV1)
	oRetry, recs, replays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0
	pub := tiFirstInstallPub(auth, recs, &replays)
	out := tiCall(s, oRetry, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
	tiAssertFirstInstallCommitted(t, s, oRetry, path, out, replays, auth, dbID, chainID, genesisHash, orig00, orig01, orig03, true)
}

func tiReplayLifecycleCase(t *testing.T, outcome string, mode uint32, hold uint64) {
	if outcome == "pass" {
		tiReplayLifecyclePass(t, mode, hold)
		return
	}
	s, path, dbID := treeNativeStore(t)
	orig00, orig01, orig03 := tiReadBaseMeta(t, s)
	chainID, genesisHash := [32]byte{1}, [32]byte{2}
	o, stream := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash)
	value, marker := new(int), errors.New("replay error")
	var nilValue any
	var application error = marker
	var yieldErr error
	if outcome == "wrapped" {
		application = fmt.Errorf("replay context: %w", marker)
	} else if outcome == "typed-nil" {
		var typed *tiFieldError
		application = typed
	}
	limit := uint64(6)
	gets := uint64(4)
	if outcome == "bound" {
		limit, gets = 5, 7
	}
	out, keptReader, keptYield := tiReplayFaultCall(t, s, o, mode, []byte{0}, gets, hold, limit, func(_ *Reader, yield func(TreeImageRecordV1) error) error {
		switch outcome {
		case "bound":
			return tiYieldStream(stream, yield)
		case "record":
			bad := stream[0]
			bad.Kind = 0
			return yield(bad)
		case "record-panic", "record-goexit":
			bad := stream[0]
			bad.Kind = 0
			yieldErr = yield(bad)
			if outcome == "record-panic" {
				panic(value)
			}
			runtime.Goexit()
		case "panic":
			panic(value)
		case "panic-nil":
			panic(nilValue)
		case "goexit":
			runtime.Goexit()
		}
		return application
	})
	result := tiReplayEnd(t, s, outcome, mode, out, value, application, yieldErr)
	tsExpiredReader(t, keptReader)
	tiCheckYieldExpired(t, s, o, keptYield, stream[0])
	if s.state == storeOPEN {
		tiCheckRepeatViewAndTree(t, s, o)
		tiRetryFirstInstall(t, s, path, dbID, chainID, genesisHash, orig00, orig01, orig03)
		return
	}
	retained := s.state == storePOISONEDTHREAD
	tiTerminal(t, s, o, hold, 1, result)
	if retained {
		mustEnvironment(t, fixtureLargeRelease(s))
	}
}

func tiReplayEnd(t *testing.T, s *Store, outcome string, mode uint32, out tiOutcome, value *int, application, yieldErr error) error {
	t.Helper()
	out.wantCharged = true
	switch outcome {
	case "panic", "panic-nil", "goexit", "record-panic", "record-goexit":
		tiCheckUnwind(t, out, outcome, value)
		hasRefusal := outcome == "record-panic" || outcome == "record-goexit"
		if hasRefusal {
			tiInvalidBatch(t, yieldErr)
		}
		primary := tiDisposition(t, s, mode, false, s.terminal, hasRefusal)
		if hasRefusal && mode != 0 && any(primary) != any(yieldErr) {
			t.Fatalf("latched refusal primary %v, want %v", primary, yieldErr)
		}
		return s.terminal
	}
	result := tiReturned(t, out)
	primary := tiDisposition(t, s, mode, false, result, true)
	switch outcome {
	case "record":
		tiInvalidBatch(t, primary)
	case "bound":
		treeNativeError(t, primary, operationUpdate, "Capacity", -30417, "Update Batch exceeds bound", nil)
	default:
		if any(primary) != any(application) {
			t.Fatalf("Replay error identity %T", primary)
		}
	}
	return result
}

type tiReplayRecordedSource struct {
	name  string
	fault uint32
	key   []byte
	read  func(*Reader) error
}

func tiReplayRecordedSources() []tiReplayRecordedSource {
	meta := TreeSchemaV1DBIs()[0]
	return []tiReplayRecordedSource{
		{"get meta 0x00 mode 1", 1, []byte{0}, func(r *Reader) error { _, _, err := r.Get(meta, []byte{0}); return err }},
		{"ReadTreeAuthorityV1 meta 0x02 mode 1", 1, []byte{2}, func(r *Reader) error { _, _, err := r.ReadTreeAuthorityV1(); return err }},
		{"get meta 0x10 gen 1 mode 28", 28, tiMetaKey9(0x10, 1), func(r *Reader) error { _, _, err := r.Get(meta, tiMetaKey9(0x10, 1)); return err }},
	}
}

func tiReplayRecordedCase(t *testing.T, source tiReplayRecordedSource, mode string, withYield bool, hold uint64) {
	s, _, dbID := treeNativeStore(t)
	o, stream := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, [32]byte{1}, [32]byte{2})
	var f, application, yieldErr error
	value := new(int)
	out, keptReader, keptYield := tiReplayFaultCall(t, s, o, source.fault, source.key, 5, hold, 6, func(r *Reader, yield func(TreeImageRecordV1) error) error {
		f = source.read(r)
		if withYield {
			bad := stream[0]
			bad.Kind = 0
			yieldErr = yield(bad)
		}
		switch mode {
		case "panic":
			panic(value)
		case "goexit":
			runtime.Goexit()
		case "returned":
			application = f
		case "wrapped":
			application = fmt.Errorf("replay: %w", f)
		case "other":
			application = errors.New("replay error")
		}
		return application
	})
	treeNativeError(t, f, operationGet, "IO", 5, "error 5", nil)
	if withYield {
		tiInvalidBatch(t, yieldErr)
	}
	terminal := tiCheckReplayRecordedResult(t, s, mode, withYield, out, value, f, application, yieldErr)
	tiDisposition(t, s, 0, true, terminal, true)
	tsExpiredReader(t, keptReader)
	tiCheckYieldExpired(t, s, o, keptYield, stream[0])
	tiTerminal(t, s, o, hold, 1, terminal)
}

func tiCheckReplayRecordedResult(t *testing.T, s *Store, mode string, withYield bool, out tiOutcome, value *int, f, application, yieldErr error) error {
	t.Helper()
	out.wantCharged = true
	var got error
	var want []error
	if mode == "panic" || mode == "goexit" {
		tiCheckUnwind(t, out, mode, value)
		got = s.terminal
	} else {
		got = tiReturned(t, out)
		if mode == "wrapped" || mode == "other" {
			want = append(want, application)
		}
	}
	want = append(want, f)
	if withYield {
		want = append(want, yieldErr)
	}
	tiCheckParts(t, got, want)
	return got
}

func tiFlattenJoin(err error, out []error) []error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, inner := range joined.Unwrap() {
			out = tiFlattenJoin(inner, out)
		}
		return out
	}
	return append(out, err)
}

func TestTreeImageTruthV1(t *testing.T) {
	authPruned := tiQualified(t, StorageProfilePrunedV1)
	chainID, genesisHash := [32]byte{1}, [32]byte{2}

	t.Run("crossing evaluation", func(t *testing.T) {
		var rank1RangeCalls, rank8RangeCalls uint32
		for _, row := range []struct {
			name        string
			mode        uint32
			rank        uint8
			key         []byte
			wantTruth   CommitTruth
			wantReplays int
			wantReadIO  bool
		}{
			{"mode 7 pre-commit capacity preserves empty", 7, 0, []byte{0}, CommitTruthOld, 5, false},
			{"mode 12 crossed commit selects new truth", 12, 0, []byte{0}, CommitTruthNew, 5, false},
			{"mode 6 meta 0x00 drift selects unknown", 6, 0, []byte{0}, CommitTruthUnknown, 5, false},
			{"mode 6 counter gen 1 drift selects unknown", 6, 0, tiMetaKey9(0x10, 1), CommitTruthUnknown, 5, false},
			{"mode 6 counter gen 4 drift selects unknown", 6, 0, tiMetaKey9(0x10, 4), CommitTruthUnknown, 5, false},
			{"mode 6 meta 0x02 drift selects unknown", 6, 0, []byte{2}, CommitTruthUnknown, 5, false},
			{"mode 6 rank 1 gen 1 owned range drift selects unknown", 6, 1, tdUTXOKey(1, [32]byte{0xbb}, 7), CommitTruthUnknown, 5, false},
			{"mode 6 rank 8 gen 4 owned range drift selects unknown", 6, 8, append(tiMetaKey9(0, 4)[1:], 1), CommitTruthUnknown, 5, false},
			{"mode 8 binding gen 2 read IO preserves unknown", 8, 0, tiMetaKey9(0x11, 2), CommitTruthUnknown, 5, true},
			{"mode 29 range walk IO preserves unknown", 29, 0, tiMetaKey9(0x10, 4), CommitTruthUnknown, 5, true},
			{"mode 23 crossed read begin IO returns unknown", 23, 0, []byte{0}, CommitTruthUnknown, 4, true},
		} {
			t.Run(row.name, func(t *testing.T) {
				s, path, dbID := treeNativeStore(t)
				orig00, orig01, orig03 := tiReadBaseMeta(t, s)
				o, recs, replays, p4Gets, p5Gets := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0, 0, 0
				var activeReader *Reader
				var inReplay bool
				var lockStats [6][2]int
				pub := TreeImagePublicationV1{Tag: 1, Authority: authPruned, RecordLimit: 6, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
					replays++
					if want := uint64(len(authPruned)) + 5280 + imageRangeWindowBytesV1 + 1; replays >= 2 && reservationLive(o) != want {
						return fmt.Errorf("pass %d live=%d want %d", replays, reservationLive(o), want)
					}
					activeReader, inReplay = r, true
					defer func() { inReplay = false }()
					return tiYieldStream(recs, yield)
				}}
				var out tiOutcome
				var evidence fixtureLargeEvidence
				var faultErr error
				var calls uint32
				_, obsErr := FixturePairReadObservation(s, func(site uint32) {
					if site != 1 {
						return
					}
					switch replays {
					case 4:
						p4Gets++
					case 5:
						p5Gets++
					}
					if (row.mode == 7 || row.mode == 12) && inReplay {
						idx := 0
						if !activeReader.getMu.TryLock() {
							idx = 1
						} else {
							activeReader.getMu.Unlock()
						}
						lockStats[replays][idx]++
					}
				}, func() {
					evidence, faultErr = fixtureLargeFault(s, row.mode, row.rank, row.key, func() {
						out = tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
						calls = fixtureLargeNativeCalls()
					})
				})
				mustEnvironment(t, obsErr)
				mustEnvironment(t, faultErr)
				out.wantCharged = true
				if !out.returned || out.recovered != nil || replays != row.wantReplays || evidence.commits != 1 {
					t.Fatalf("returned=%v recovered=%v replays=%d evidence=%+v", out.returned, out.recovered, replays, evidence)
				}
				if row.mode == 6 && row.rank == 1 {
					rank1RangeCalls = calls
				} else if row.mode == 6 && row.rank == 8 {
					rank8RangeCalls = calls
				}
				if row.mode == 7 || row.mode == 12 {
					wantLock := [6][2]int{1: {0, 3}, 2: {0, 18}, 3: {6, 0}, 4: {6, 6}, 5: {6, 18}}
					if p4Gets != 24 || p5Gets != 38 || lockStats != wantLock {
						t.Fatalf("mode %d gets=%d/%d lockStats=%v want 24/38/%v", row.mode, p4Gets, p5Gets, lockStats, wantLock)
					}
				}
				if row.mode == 6 && p5Gets != 38 || row.mode == 29 && p5Gets != 29 {
					t.Fatalf("mode %d readback gets=%d, want 38 after complete catalog or 29 before range EIO", row.mode, p5Gets)
				}
				out.r.tuple(t, row.wantTruth, UpdateStageCommitMayHaveCrossed, -1)
				tiAccountKept(t, out)
				ce, ok := any(out.r.err).(*CommitError)
				if !ok || ce.Truth != row.wantTruth || s.state != storeCLOSED || s.terminalTruth != row.wantTruth || reservationLive(o) != 0 {
					t.Fatalf("err=%T(%v) state=%s terminalTruth=%d live=%d", out.r.err, out.r.err, s.state, s.terminalTruth, reservationLive(o))
				}
				treeNativeError(t, ce.Cause, operationUpdate, EngineCapacity, 28, expectedNativeDiagnostic(28), nil)
				if row.wantReadIO {
					treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, 5, expectedNativeDiagnostic(5), nil)
				} else if ce.ReadbackCause != nil {
					t.Fatalf("unexpected ReadbackCause %v", ce.ReadbackCause)
				}
				tiTerminal(t, s, o, 1, row.wantTruth, out.r.err)
				switch row.mode {
				case 7:
					tiVerifyReopenEmpty(t, path, dbID, orig00, orig01, orig03)
				case 12:
					tiVerifyReopenFirstInstall(t, path, authPruned, dbID, chainID, genesisHash, orig00, orig01, orig03)
				case 6:
					if evidence.drift != 1 {
						t.Fatalf("mode 6 drift=%d, want 1", evidence.drift)
					}
					reopened, openErr := OpenTreeV1(path, environmentConfig(), dbID)
					if row.rank == 0 && len(row.key) == 1 {
						if reopened != nil {
							t.Fatal("mode 6 corrupted control key published a Store")
						}
						treeNativeIntegrity(t, openErr, operationOpen, errSchema)
						return
					}
					mustEnvironment(t, openErr)
					t.Cleanup(func() { _ = reopened.Close() })
					equalDrift, rawErr := FixtureRawRowEqual(reopened, row.rank, row.key, []byte{0x7f})
					if rawErr != nil || !equalDrift {
						t.Fatalf("reopened raw rank %d key %x = (%v, %v), want 7f", row.rank, row.key, equalDrift, rawErr)
					}
				}
			})
		}
		if rank1RangeCalls == 0 || rank1RangeCalls != rank8RangeCalls {
			t.Fatalf("owned range walk calls mismatch rank1=%d rank8=%d", rank1RangeCalls, rank8RangeCalls)
		}
		t.Run("mode 7 rank 2 gen 4 owned range drift selects unknown", func(t *testing.T) {
			s, _, dbID := treeNativeStore(t)
			o, recs, replays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0
			pub := tiFirstInstallPub(authPruned, recs, &replays)
			driftKey := append(tiMetaKey9(0, 4)[1:], 1)
			var out tiOutcome
			var evidence fixtureLargeEvidence
			var faultErr error
			_, tipErr := fixtureTipCursor(s, 1, 999, 0, 0, func() {
				mustEnvironment(t, fixtureTipDrift(driftKey, []byte{0x7f}, true))
				evidence, faultErr = fixtureLargeFault(s, 7, 0, []byte{0}, func() {
					out = tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
				})
			})
			mustEnvironment(t, tipErr)
			mustEnvironment(t, faultErr)
			out.wantCharged = true
			if !out.returned || out.recovered != nil || replays != 5 || evidence.commits != 1 || evidence.drift != 1 {
				t.Fatalf("returned=%v recovered=%v replays=%d evidence=%+v", out.returned, out.recovered, replays, evidence)
			}
			out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
			tiAccountKept(t, out)
			ce, ok := any(out.r.err).(*CommitError)
			if !ok || ce.Truth != CommitTruthUnknown || ce.ReadbackCause != nil || s.state != storeCLOSED || s.terminalTruth != CommitTruthUnknown {
				t.Fatalf("err=%T(%v) state=%s truth=%d", out.r.err, out.r.err, s.state, s.terminalTruth)
			}
			treeNativeError(t, ce.Cause, operationUpdate, EngineCapacity, 28, expectedNativeDiagnostic(28), nil)
			tiTerminal(t, s, o, 1, CommitTruthUnknown, out.r.err)
		})
	})

	t.Run("range emptiness preserves read capacity error", func(t *testing.T) {
		var empty treeBudgetV1
		s, _, _ := treeNativeStore(t)
		mustEnvironment(t, FixtureSeedRawRow(s, 1, tdUTXOKey(1, [32]byte{0xbb}, 7), []byte{1}))
		err := fixtureTreeSectionV1(s, empty.ledgerV1(), func(sec *treeSectionV1) error {
			return checkImageRangesEmptyV1(sec, "OLD/write snapshot mismatch")
		})
		if any(err) != any(errOperationReservationCapacity) {
			t.Fatalf("range emptiness err=%v, want capacity", err)
		}
	})

	t.Run("partial OLD drift selects unknown across record kinds and tail", func(t *testing.T) {
		for _, row := range []struct {
			name string
			key  []byte
			val  []byte
		}{
			{"kind 4 OLD drift", []byte{0}, []byte{0x7f}},
			{"key 0x02 OLD drift", []byte{2}, authPruned},
			{"kind 1 OLD drift", tiMetaKey9(0x10, 1), []byte{0x7f}},
		} {
			t.Run(row.name, func(t *testing.T) {
				s, _, dbID := treeNativeStore(t)
				recs := tiCgoStream(t, dbID, chainID, genesisHash)
				var truth CommitTruth
				mustEnvironment(t, fixtureTreeOldV1(s, func(oldAcc treeOldV1) error {
					if err := FixtureSeedRawRow(s, 0, row.key, row.val); err != nil {
						return err
					}
					return s.View(func(r *Reader) error {
						amended, ok := oldAcc.(*treeAmendedV1)
						if !ok {
							return fmt.Errorf("unexpected old accessor %T", oldAcc)
						}
						sec := &treeSectionV1{old: amended.old, handles: s.dbis, pairReadLimit: specRMin}
						ops := sec.newImageReadOpsV1(r.txn)
						oldOK, newOK := true, true
						for _, rec := range recs {
							var err error
							oldOK, newOK, err = evalImageRecordP5V1(rec, ops, oldOK, newOK)
							if err != nil {
								return err
							}
						}
						oldOK, newOK, err := evalImageTailP5V1(authPruned, ops, oldOK, newOK)
						if err != nil {
							return err
						}
						truth = selectImageTruthV1(oldOK, newOK)
						return nil
					})
				}))
				if truth != CommitTruthUnknown {
					t.Fatalf("truth=%d, want UNKNOWN", truth)
				}
			})
		}
	})

	t.Run("both predicates false before late 0x11||2 IO preserves error", func(t *testing.T) {
		s, _, dbID := treeNativeStore(t)
		recs, replays := tiCgoStream(t, dbID, chainID, genesisHash), 0
		pub := tiFirstInstallPub(authPruned, recs, &replays)
		ioErr := nativeError(operationUpdate, 5)
		var gotTruth CommitTruth
		var gotUnwind treeUnwindV1
		var gotErr error
		mustEnvironment(t, fixtureTreeOldV1(s, func(oldAcc treeOldV1) error {
			if err := FixtureSeedRawRow(s, 0, tiMetaKey9(0x10, 1), []byte{0x7f}); err != nil {
				return err
			}
			return s.View(func(r *Reader) error {
				amended, ok := oldAcc.(*treeAmendedV1)
				if !ok {
					return fmt.Errorf("unexpected old accessor %T", oldAcc)
				}
				sec := &treeSectionV1{old: amended.old, handles: s.dbis, pairReadLimit: specRMin}
				ops := sec.newImageReadOpsV1(r.txn)
				baseOld := ops.oldEqual
				ops.oldEqual = func(dbi DBI, key []byte) (bool, error) {
					if bytes.Equal(key, tiMetaKey9(0x11, 2)) {
						return false, ioErr
					}
					return baseOld(dbi, key)
				}
				st := &treeImageStateV1{store: s, origin: treeImageOriginV1{[32]byte{1}, [32]byte{2}}, publication: &pub, authorityBytes: authPruned}
				gotTruth, gotUnwind, gotErr = st.runP5TruthV1(func() *Reader { return s.newUpdateReaderV1(amended.old) }, ops)
				return nil
			})
		}))
		if replays != 1 || gotTruth != CommitTruthUnknown || gotUnwind.kind != 0 || any(gotErr) != any(ioErr) {
			t.Fatalf("replays=%d truth=%d unwind=%+v err=%v, want 1/UNKNOWN/%v", replays, gotTruth, gotUnwind, gotErr, ioErr)
		}
	})

	t.Run("write transaction begin failure closes Store", func(t *testing.T) {
		s, path, dbID := treeNativeStore(t)
		orig00, orig01, orig03 := tiReadBaseMeta(t, s)
		o, recs, replays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0
		pub := tiFirstInstallPub(authPruned, recs, &replays)
		var out tiOutcome
		evidence, err := FixtureSelectedDamage(s, o, SelectedDamageWriteBeginTxnFull, 0, []byte{0}, func() {
			out = tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
		})
		mustEnvironment(t, err)
		out.wantCharged = true
		if !out.returned || out.recovered != nil || replays != 1 || evidence.BeginOld != 1 || evidence.BeginWrite != 1 || evidence.BeginRead != 0 || evidence.Faults != 1 || evidence.Commits != 0 || evidence.OldAborts != 1 {
			t.Fatalf("returned=%v recovered=%v replays=%d evidence=%+v", out.returned, out.recovered, replays, evidence)
		}
		out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
		tiAccountKept(t, out)
		treeNativeError(t, out.r.err, operationUpdate, EngineTransaction, -30788, expectedNativeDiagnostic(-30788), nil)
		if s.state != storeCLOSED || any(s.terminal) != any(out.r.err) || s.terminalTruth != CommitTruthOld || reservationLive(o) != 0 {
			t.Fatalf("state=%s terminal=%v truth=%d live=%d", s.state, s.terminal, s.terminalTruth, reservationLive(o))
		}
		tiTerminal(t, s, o, 1, CommitTruthOld, out.r.err)
		tiVerifyReopenEmpty(t, path, dbID, orig00, orig01, orig03)
	})

	t.Run("mode 15 Goexit releases Replay and Authority and parks locked worker", func(t *testing.T) {
		for _, mode := range []string{"clean", "record", "bound"} {
			t.Run(mode, func(t *testing.T) {
				s, path, dbID := treeNativeStore(t)
				orig00, orig01, orig03 := tiReadBaseMeta(t, s)
				o, recs := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash)
				tiReleaseRetained(t, s)
				beforeWorkers := tiParkedLockedWorkers()
				makeMode15Pub := func() (TreeImagePublicationV1, weak.Pointer[byte], weak.Pointer[[1024]byte], *int) {
					auth := bytes.Clone(authPruned)
					guard := new([1024]byte)
					replays := 0
					pub := TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
						_ = guard[0]
						replays++
						if replays < 5 {
							return tiYieldStream(recs, yield)
						}
						switch mode {
						case "clean":
							_ = tiYieldStream(recs, yield)
						case "record":
							bad := recs[0]
							bad.Kind = 0
							_ = yield(bad)
						case "bound":
							_ = tiYieldStream(recs, yield)
							_ = yield(recs[0])
						}
						runtime.Goexit()
						return nil
					}}
					return pub, weak.Make(&auth[0]), weak.Make(guard), &replays
				}
				runMode15 := func() (weak.Pointer[byte], weak.Pointer[[1024]byte], tiOutcome, fixtureLargeEvidence) {
					pub, wpAuth, wpGuard, replays := makeMode15Pub()
					var out tiOutcome
					evidence, faultErr := fixtureLargeFault(s, 15, 0, []byte{0}, func() {
						out = tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
					})
					mustEnvironment(t, faultErr)
					if *replays != 5 {
						t.Fatalf("replays=%d, want 5", *replays)
					}
					return wpAuth, wpGuard, out, evidence
				}
				wpAuth, wpGuard, out, evidence := runMode15()
				runtime.Gosched()
				runtime.GC()
				runtime.GC()
				if wpAuth.Value() != nil || wpGuard.Value() != nil {
					t.Fatalf("mode %s Goexit retained auth=%v replay=%v", mode, wpAuth.Value() != nil, wpGuard.Value() != nil)
				}
				if gotWorkers := tiParkedLockedWorkers(); gotWorkers != beforeWorkers+1 {
					t.Fatalf("parked locked workers=%d, want %d", gotWorkers, beforeWorkers+1)
				}
				out.wantCharged = true
				tiCheckUnwind(t, out, "goexit", nil)
				if evidence.commits != 1 || s.state != storePOISONEDTHREAD || s.terminalTruth != CommitTruthUnknown {
					t.Fatalf("evidence=%+v state=%s truth=%d", evidence, s.state, s.terminalTruth)
				}
				tiTerminal(t, s, o, 1, CommitTruthUnknown, s.terminal)
				mustEnvironment(t, fixtureLargeRelease(s))
				runtime.GC()
				runtime.GC()
				if wpAuth.Value() != nil || wpGuard.Value() != nil {
					t.Fatalf("after release retained auth=%v replay=%v", wpAuth.Value() != nil, wpGuard.Value() != nil)
				}
				tiVerifyReopenFirstInstall(t, path, authPruned, dbID, chainID, genesisHash, orig00, orig01, orig03)
			})
		}
	})

	t.Run("section drift", func(t *testing.T) {
		gen4Canonical := append(tiMetaKey9(0, 4)[1:], bytes.Repeat([]byte{0x44}, 32)...)
		for _, row := range []struct {
			name, wantDiag string
			mode           uint32
			rank           uint8
			key            []byte
			wantStage      UpdateStage
		}{
			{"mode 14 meta 0x02", "OLD/write snapshot mismatch", 14, 0, []byte{2}, UpdateStagePrewrite},
			{"mode 14 counter gen 1", "OLD/write snapshot mismatch", 14, 0, tiMetaKey9(0x10, 1), UpdateStagePrewrite},
			{"mode 14 rank 1 gen 3", "OLD/write snapshot mismatch", 14, 1, tdUTXOKey(3, [32]byte{0xaa}, 7), UpdateStagePrewrite},
			{"mode 14 rank 7 gen 1", "OLD/write snapshot mismatch", 14, 7, tiMetaKey9(0, 1)[1:], UpdateStagePrewrite},
			{"mode 13 meta 0x01", "final update image mismatch", 13, 0, []byte{1}, UpdateStageWriteStartedDefinitelyPrecommit},
			{"mode 13 rank 2 gen 4", "final update image mismatch", 13, 2, gen4Canonical, UpdateStageWriteStartedDefinitelyPrecommit},
			{"mode 13 rank 8 gen 2", "final update image mismatch", 13, 8, append(tiMetaKey9(0, 2)[1:], 1), UpdateStageWriteStartedDefinitelyPrecommit},
		} {
			t.Run(row.name, func(t *testing.T) {
				s, path, dbID := treeNativeStore(t)
				orig00, orig01, orig03 := tiReadBaseMeta(t, s)
				o, recs := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash)
				pub := tiFirstInstallPub(authPruned, recs, nil)
				var out tiOutcome
				evidence, err := fixtureLargeFault(s, row.mode, row.rank, row.key, func() {
					out = tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
				})
				mustEnvironment(t, err)
				out.wantCharged = true
				if !out.returned || out.recovered != nil || evidence.commits != 0 || evidence.drift != 1 {
					t.Fatalf("returned=%v recovered=%v evidence=%+v", out.returned, out.recovered, evidence)
				}
				out.r.tuple(t, CommitTruthOld, row.wantStage, -1)
				tiAccountKept(t, out)
				treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, row.wantDiag, nil)
				if s.state != storeCLOSED || s.terminalTruth != CommitTruthOld || reservationLive(o) != 0 {
					t.Fatalf("state=%s terminalTruth=%d live=%d", s.state, s.terminalTruth, reservationLive(o))
				}
				tiTerminal(t, s, o, 1, CommitTruthOld, out.r.err)
				if row.mode == 14 {
					reopened, openErr := OpenTreeV1(path, environmentConfig(), dbID)
					if reopened != nil {
						t.Fatal("mode 14 reopen published a Store")
					}
					var wantCause error
					if row.rank == 0 && len(row.key) == 1 && row.key[0] == 2 {
						wantCause = errSchema
					}
					treeNativeIntegrity(t, openErr, operationOpen, wantCause)
				} else {
					tiVerifyReopenEmpty(t, path, dbID, orig00, orig01, orig03)
				}
			})
		}
	})

	t.Run("mode 28 confirms zero preflight target read", func(t *testing.T) {
		s, path, dbID := treeNativeStore(t)
		orig00, orig01, orig03 := tiReadBaseMeta(t, s)
		o := reservationFilled(t, uint64(len(authPruned))+5280+imageRangeWindowBytesV1-1)
		baseLive := specRMin - (uint64(len(authPruned)) + 5280 + imageRangeWindowBytesV1 - 1)
		recs, replays := tiCgoStream(t, dbID, chainID, genesisHash), 0
		pub := tiFirstInstallPub(authPruned, recs, &replays)
		var out tiOutcome
		evidence, err := fixtureLargeFault(s, 28, 0, tiMetaKey9(0x10, 1), func() {
			out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
		})
		mustEnvironment(t, err)
		out.baseLive, out.wantCharged = baseLive, true
		if got := tiReturned(t, out); any(got) != any(errOperationReservationCapacity) || replays != 1 || evidence.gets != 0 || evidence.commits != 0 {
			t.Fatalf("got=%v replays=%d evidence=%+v", got, replays, evidence)
		}
		tiCheckViewAndTree(t, s, o, nil, false)
		tiRetryFirstInstall(t, s, path, dbID, chainID, genesisHash, orig00, orig01, orig03)
	})

	t.Run("Authority mutation between admission and grow is rejected after grow", func(t *testing.T) {
		decoded, err := DecodeTreeAuthorityV1(authPruned)
		mustEnvironment(t, err)
		progress := decoded.Progress.Payload
		if len(progress) == 0 || bytes.Count(authPruned, progress) != 1 {
			t.Fatal("expected unique PRUNED progress payload")
		}
		progressEnd := bytes.Index(authPruned, progress) + len(progress)
		badEnv := tiAuthoritySized(t, len(authPruned), func(a *TreeAuthorityV1) { a.Authority.NextGenerationID = 6 })
		for _, row := range []struct {
			name   string
			mutate func([]byte)
		}{
			{"progress_byte", func(b []byte) { b[progressEnd-1] ^= 1 }},
			{"decode_error", func(b []byte) { b[0] ^= 0xff }},
			{"envelope_error", func(b []byte) { copy(b, badEnv) }},
		} {
			t.Run(row.name, func(t *testing.T) {
				s, path, dbID := treeNativeStore(t)
				orig00, orig01, orig03 := tiReadBaseMeta(t, s)
				o, recs, replays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0
				mutAuth := bytes.Clone(authPruned)
				var postPlan, mutated bool
				pub := tiFirstInstallPub(mutAuth, recs, &replays)
				var out tiOutcome
				_, obsErr := FixturePairReadObservation(s, func(site uint32) {
					if site == 1 && postPlan && !mutated {
						mutated = true
						row.mutate(mutAuth)
					}
				}, func() {
					out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) {
						postPlan = true
						return pub, nil
					})
				})
				mustEnvironment(t, obsErr)
				if !mutated || replays != 0 {
					t.Fatalf("mutated=%v replays=%d, want true/0", mutated, replays)
				}
				tiInvalidBatch(t, tiReturnedCharged(t, out))
				tiRequireOpen(t, s)
				tiRetryFirstInstall(t, s, path, dbID, chainID, genesisHash, orig00, orig01, orig03)
			})
		}
	})

	t.Run("owned Authority clone follows hold grow and ignores pass 1 mutation", func(t *testing.T) {
		s, path, dbID := treeNativeStore(t)
		orig00, orig01, orig03 := tiReadBaseMeta(t, s)
		o, recs, replays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0
		mutAuth := bytes.Clone(authPruned)
		var wantAuth []byte
		var postPlan, mutated bool
		pub := TreeImagePublicationV1{Tag: 1, Authority: mutAuth, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			replays++
			if replays == 1 {
				mutAuth[len(mutAuth)-1] ^= 0xff
			}
			return tiYieldStream(recs, yield)
		}}
		var out tiOutcome
		_, obsErr := FixturePairReadObservation(s, func(site uint32) {
			if site == 1 && postPlan && !mutated {
				mutated = true
				// Unchanged until the funded clone. P1 still changes borrowed payload bytes.
				wantAuth = bytes.Clone(mutAuth)
			}
		}, func() {
			out = tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) {
				postPlan = true
				return pub, nil
			})
		})
		mustEnvironment(t, obsErr)
		if !mutated {
			t.Fatal("meta key 0x02 read probe did not fire")
		}
		tiAssertFirstInstallCommitted(t, s, o, path, out, replays, wantAuth, dbID, chainID, genesisHash, orig00, orig01, orig03, true)
	})

	t.Run("mode 1 preflight kind4 read IO consumes Store", func(t *testing.T) {
		s, path, dbID := treeNativeStore(t)
		orig00, orig01, orig03 := tiReadBaseMeta(t, s)
		o, recs, replays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0
		pub := tiFirstInstallPub(authPruned, recs, &replays)
		var out tiOutcome
		evidence, err := fixtureLargeFault(s, 1, 0, []byte{0}, func() {
			out = tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
		})
		mustEnvironment(t, err)
		got := tiReturnedCharged(t, out)
		treeNativeError(t, got, operationUpdate, EngineIO, 5, "error 5", nil)
		if replays != 1 || evidence.gets != 2 || evidence.commits != 0 || s.state != storeCLOSED || any(s.terminal) != any(got) {
			t.Fatalf("replays=%d evidence=%+v state=%s", replays, evidence, s.state)
		}
		tiTerminal(t, s, o, 1, CommitTruthOld, got)
		tiVerifyReopenEmpty(t, path, dbID, orig00, orig01, orig03)
	})
}

type tiLifecycleCell struct {
	pass    int
	outcome string
	mode    uint32
	hold    uint64
	p3Pre   bool
	p3Count int
}

func tiSectionLifecycle(t *testing.T) {
	var cells []tiLifecycleCell
	appModes := []string{"error", "typed-nil", "wrapped", "panic", "panic-nil", "goexit"}
	cleanModes := append(append([]string(nil), appModes...), "recorded-panic", "recorded-goexit", "record", "bound", "incomplete")
	abortModes := append(append([]string(nil), appModes...), "recorded-goexit")
	addRound := func(pass int, p3Pre bool, count int) {
		for _, out := range cleanModes {
			if !p3Pre || out != "bound" {
				cells = append(cells, tiLifecycleCell{pass: pass, outcome: out, hold: 1, p3Pre: p3Pre, p3Count: count})
			}
		}
		for _, mode := range []uint32{9, 10} {
			for _, out := range abortModes {
				cells = append(cells, tiLifecycleCell{pass: pass, outcome: out, mode: mode, hold: 1, p3Pre: p3Pre, p3Count: count})
			}
		}
		for _, out := range []string{"panic", "goexit"} {
			cells = append(cells, tiLifecycleCell{pass: pass, outcome: out, mode: 2, hold: 1, p3Pre: p3Pre, p3Count: count})
		}
	}
	for _, pass := range []int{2, 3, 4} {
		addRound(pass, false, 0)
	}
	for _, count := range []int{0, 3} {
		addRound(3, true, count)
	}
	readbackApps := append(append([]string(nil), appModes...), "recorded-goexit", "record", "bound", "incomplete")
	for _, mode := range []uint32{12, 16, 15, 19} {
		for _, out := range readbackApps {
			cells = append(cells, tiLifecycleCell{pass: 5, outcome: out, mode: mode, hold: 1})
		}
	}
	cells = append(cells,
		tiLifecycleCell{3, "panic", 0, 0, true, 0},
		tiLifecycleCell{3, "error", 9, 0, true, 3},
		tiLifecycleCell{3, "goexit", 10, 0, true, 3},
		tiLifecycleCell{3, "panic", 0, 0, false, 0},
		tiLifecycleCell{3, "error", 9, 0, false, 0},
		tiLifecycleCell{4, "goexit", 10, 0, false, 0},
		tiLifecycleCell{5, "goexit", 12, 0, false, 0},
		tiLifecycleCell{5, "panic", 16, 0, false, 0},
		tiLifecycleCell{5, "error", 15, 0, false, 0},
	)
	for _, c := range cells {
		name := fmt.Sprintf("pass%d/%s/mode%d/hold%d", c.pass, c.outcome, c.mode, c.hold)
		if c.p3Pre {
			name = fmt.Sprintf("pass3/pre%d/%s/mode%d/hold%d", c.p3Count, c.outcome, c.mode, c.hold)
		}
		t.Run(name, func(t *testing.T) { tiRunSectionLifecycleCell(t, c) })
	}
}

func tiPrepBadDerivation(t *testing.T, dbID [32]byte) (*OperationReservationOwner, TreeRootReadV1) {
	t.Helper()
	oTree := reservationOwner(t, MinReservationLimit)
	req, events, _ := trRequestV1(t, 0)
	req.Primitive.Coverage.DatabaseID = dbID
	events[0].FrameOffset = uint64(len(req.Primitive.Coverage.CurrentBody))
	req.Primitive.Source = tsSource(func(_ TreePositionV1, _ *Reader, sink *TreeDeltaSinkV1) error {
		if err := sink.BeginV1(req.Primitive.Coverage.BlockMeta); err != nil {
			return err
		}
		return sink.EventV1(events[0])
	})
	return oTree, req
}

func tiRunSectionLifecycleCell(t *testing.T, c tiLifecycleCell) {
	s, path, dbID := treeNativeStore(t)
	orig00, orig01, orig03 := tiReadBaseMeta(t, s)
	chainID, genesisHash := [32]byte{1}, [32]byte{2}
	auth := tiQualified(t, StorageProfilePrunedV1)
	o, stream := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash)
	var oTree *OperationReservationOwner
	var deriveReq TreeRootReadV1
	if c.outcome == "recorded-panic" || c.outcome == "recorded-goexit" {
		oTree, deriveReq = tiPrepBadDerivation(t, dbID)
	}
	value, marker := new(int), errors.New("section replay error")
	var nilValue any
	appErr := marker
	switch c.outcome {
	case "wrapped":
		appErr = fmt.Errorf("section context: %w", marker)
	case "typed-nil":
		var typed *tiFieldError
		appErr = typed
	}
	replays, preExitCalls, postCalls, deriveLive := 0, uint32(0), uint32(0), uint64(0)
	var keptReader *Reader
	var keptYield func(TreeImageRecordV1) error
	var yieldErr, deriveHoldErr, recordedErr error
	pub := TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: 6, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
		replays++
		keptReader, keptYield = r, yield
		if replays < c.pass {
			return tiYieldStream(stream, yield)
		}
		if c.pass == 3 || c.outcome == "bound" || c.outcome == "incomplete" {
			n := len(stream)
			if c.pass == 3 && c.p3Pre {
				n = c.p3Count
			} else if c.pass == 3 && c.outcome != "bound" {
				n = 4
			} else if c.outcome == "incomplete" {
				n = 5
			}
			for i := range n {
				if err := yield(stream[i]); err != nil {
					yieldErr = err
					return err
				}
			}
			if c.outcome == "bound" {
				yieldErr = yield(stream[0])
				return yieldErr
			}
			if c.outcome == "incomplete" {
				return nil
			}
		}
		switch c.outcome {
		case "record":
			idx := 0
			if c.pass == 3 && c.p3Pre {
				idx = c.p3Count
			}
			bad := stream[idx]
			bad.Kind = 0
			yieldErr = yield(bad)
			return yieldErr
		case "panic":
			panic(value)
		case "panic-nil":
			panic(nilValue)
		case "goexit":
			if c.pass == 5 && c.mode == 12 {
				preExitCalls = fixtureLargeNativeCalls()
			}
			runtime.Goexit()
		case "recorded-panic", "recorded-goexit":
			deriveHoldErr = oTree.WithOperation(TreeOperation, func(treeAcc *OperationAccount) error {
				_, recordedErr = r.DeriveTreeRootV1(treeAcc, deriveReq)
				return nil
			})
			deriveLive = reservationLive(oTree)
			if c.outcome == "recorded-panic" {
				panic(value)
			}
			runtime.Goexit()
		}
		return appErr
	}}
	var out tiOutcome
	tiReleaseRetained(t, s)
	run := func() {
		out = tiCall(s, o, LaneOperation, c.hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
	}
	var evidence fixtureLargeEvidence
	if c.mode == 0 {
		run()
	} else {
		key := []byte{0}
		if c.mode == 2 {
			key = []byte{4}
		}
		var faultErr error
		evidence, faultErr = fixtureLargeFault(s, c.mode, 0, key, func() {
			run()
			postCalls = fixtureLargeNativeCalls()
		})
		mustEnvironment(t, faultErr)
	}
	if replays != c.pass || reservationLive(o) != 0 {
		t.Fatalf("replays=%d (want %d) live=%d", replays, c.pass, reservationLive(o))
	}
	if oTree != nil {
		mustEnvironment(t, deriveHoldErr)
		treeNativeIntegrity(t, recordedErr, operationUpdate, nil)
		if deriveLive != 0 || reservationLive(oTree) != 0 {
			t.Fatalf("derive tree reservation leaked %d/%d", deriveLive, reservationLive(oTree))
		}
	}
	tsExpiredReader(t, keptReader)
	tiCheckYieldExpired(t, s, o, keptYield, stream[0])
	out.wantCharged = true
	tiVerifyLifecycleUnwindAndState(t, c, s, o, out, value, appErr, recordedErr, yieldErr, evidence, preExitCalls, postCalls)
	switch {
	case c.pass < 5 || c.mode == 19:
		tiVerifyReopenEmpty(t, path, dbID, orig00, orig01, orig03)
	default:
		tiVerifyReopenFirstInstall(t, path, auth, dbID, chainID, genesisHash, orig00, orig01, orig03)
	}
}

func tiExpectedPrimary(c tiLifecycleCell, appErr, recordedErr, yieldErr error) (error, bool) {
	switch c.outcome {
	case "bound", "incomplete", "record":
		return yieldErr, true
	case "recorded-panic", "recorded-goexit":
		return recordedErr, true
	case "panic", "panic-nil", "goexit":
		return nil, false
	}
	return appErr, true
}

func tiCheckAbortFooter(t *testing.T, s *Store, err, primary error, mode uint32, outcome string, ioMode, poisonMode1, poisonMode2 uint32, hasPrimary bool) {
	t.Helper()
	parts := tiFlattenJoin(err, nil)
	wantParts := 1
	if hasPrimary {
		wantParts = 2
		tiCheckOutcomePart(t, outcome, parts[0], primary)
	}
	if len(parts) != wantParts {
		t.Fatalf("mode %d parts=%d want %d (%v)", mode, len(parts), wantParts, err)
	}
	switch mode {
	case ioMode:
		treeNativeError(t, parts[wantParts-1], operationAbort, EngineIO, 5, "error 5", nil)
	case poisonMode1, poisonMode2:
		if s.txn == nil {
			t.Fatal("retained handle nil")
		}
		if engine := requireEnvironmentError(t, parts[wantParts-1], EngineLocalInvariant, operationAbort, -30416, expectedNativeDiagnostic(-30416)); !engine.ReopenRequired || engine.Cause != nil {
			t.Fatalf("retained abort identity %+v", engine)
		}
	}
}

func tiVerifyLifecycleUnwindAndState(t *testing.T, c tiLifecycleCell, s *Store, o *OperationReservationOwner, out tiOutcome, value *int, appErr, recordedErr, yieldErr error, evidence fixtureLargeEvidence, preExitCalls, postCalls uint32) {
	t.Helper()
	unwound := c.outcome == "panic" || c.outcome == "panic-nil" || c.outcome == "goexit" || c.outcome == "recorded-panic" || c.outcome == "recorded-goexit"
	primary, hasPrimary := tiExpectedPrimary(c, appErr, recordedErr, yieldErr)
	hasWrite := c.pass == 4 || (c.pass == 3 && !c.p3Pre)
	wantTruth, wantStage, wantCommits := CommitTruthOld, UpdateStagePrewrite, uint32(0)
	if c.pass == 5 {
		wantTruth, wantStage, wantCommits = CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, 1
	} else if hasWrite {
		wantStage = UpdateStageWriteStartedDefinitelyPrecommit
	}
	if evidence.commits != wantCommits {
		t.Fatalf("pass %d commits=%d, want %d", c.pass, evidence.commits, wantCommits)
	}
	errToCheck := s.terminal
	if unwound {
		tiCheckUnwind(t, out, c.outcome, value)
	} else {
		if !out.returned || out.recovered != nil {
			t.Fatalf("returned=%v recovered=%v", out.returned, out.recovered)
		}
		out.r.tuple(t, wantTruth, wantStage, -1)
		tiAccountKept(t, out)
		errToCheck = out.r.err
	}
	wantState := storeCLOSED
	if c.mode == 10 || c.mode == 2 || c.mode == 15 || c.mode == 19 {
		wantState = storePOISONEDTHREAD
	}
	if c.pass < 5 && !unwound && c.mode == 0 {
		tiCheckOutcomePart(t, c.outcome, errToCheck, appErr)
	}
	if c.pass < 5 && c.mode == 0 && !hasPrimary {
		if s.state != storeOPEN || s.terminal != nil {
			t.Fatalf("clean unwind state=%s terminal=%v", s.state, s.terminal)
		}
		tiCheckViewAndTree(t, s, o, nil, false)
		mustEnvironment(t, s.Close())
		return
	}
	if s.state != wantState || any(s.terminal) != any(errToCheck) || s.terminalTruth != wantTruth {
		t.Fatalf("state=%s (want %s) terminal=%v err=%v truth=%d", s.state, wantState, s.terminal, errToCheck, s.terminalTruth)
	}
	if c.pass < 5 {
		if c.mode == 0 {
			tiCheckOutcomePart(t, c.outcome, errToCheck, primary)
		} else {
			tiCheckAbortFooter(t, s, errToCheck, primary, c.mode, c.outcome, 9, 10, 2, hasPrimary)
		}
	} else {
		if c.mode == 12 && c.outcome == "goexit" && (postCalls-preExitCalls != 3 || evidence.aborts != 1) {
			t.Fatalf("crossing goexit calls delta=%d (want 3) aborts=%d", postCalls-preExitCalls, evidence.aborts)
		}
		ce, ok := any(errToCheck).(*CommitError)
		if !ok || ce.Truth != CommitTruthUnknown {
			t.Fatalf("crossing terminal=%T %v", errToCheck, errToCheck)
		}
		treeNativeError(t, ce.Cause, operationUpdate, EngineCapacity, 28, expectedNativeDiagnostic(28), nil)
		if c.mode != 12 {
			tiCheckAbortFooter(t, s, ce.ReadbackCause, primary, c.mode, c.outcome, 16, 15, 19, hasPrimary)
		} else if !hasPrimary && ce.ReadbackCause != nil {
			t.Fatalf("mode 12 unwind ReadbackCause=%v", ce.ReadbackCause)
		} else if hasPrimary {
			tiCheckOutcomePart(t, c.outcome, ce.ReadbackCause, primary)
		}
	}
	retained := s.state == storePOISONEDTHREAD
	tiTerminal(t, s, o, c.hold, wantTruth, errToCheck)
	if retained {
		mustEnvironment(t, fixtureLargeRelease(s))
	}
}

func tiParkedLockedWorkers() int {
	buf := make([]byte, 1<<18)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			count := 0
			for g := range bytes.SplitSeq(buf[:n], []byte("\ngoroutine ")) {
				if bytes.Contains(g, []byte("runTreeLockedV1")) {
					count++
				}
			}
			return count
		}
		buf = make([]byte, len(buf)*2)
	}
}

func tiCheckOutcomePart(t *testing.T, outcome string, got, wantPrimary error) {
	t.Helper()
	switch outcome {
	case "bound":
		treeNativeError(t, got, operationUpdate, EngineCapacity, -30417, "Update Batch exceeds bound", nil)
	case "incomplete", "record":
		tiInvalidBatch(t, got)
	default:
		if any(got) != any(wantPrimary) {
			t.Fatalf("outcome=%s got=%v want=%v", outcome, got, wantPrimary)
		}
	}
}

func TestTreeImageEntryFirstOriginV1(t *testing.T) {
	for _, component := range []string{"chain", "genesis"} {
		for phase := 1; phase <= 5; phase++ {
			t.Run(fmt.Sprintf("%s/P%d", component, phase), func(t *testing.T) {
				s, path, id := treeNativeStore(t)
				o := reservationOwner(t, MinReservationLimit)
				auth, _, target := tiOriginDescriptorV1(t, "unchanged")
				chain, genesis := target.ChainID, target.GenesisHash
				good := tiCgoStream(t, id, chain, genesis)
				if component == "chain" {
					chain[31]++
				} else {
					genesis[31]++
				}
				bad := tiCgoStream(t, id, chain, genesis)
				pass := 0
				pub := tiFirstInstallPub(auth, good, nil)
				pub.Replay = func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					if pass == phase {
						return tiYieldStream(bad, yield)
					}
					return tiYieldStream(good, yield)
				}
				var out tiOutcome
				run := func() { out = tircCallPublicationV1(s, o, 0, pub) }
				if phase == 5 {
					ev, err := fixtureLargeFault(s, 12, 0, []byte{2}, run)
					entryTerminalV1(t, s, o, out, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed)
					mustEnvironment(t, err)
					if ev.commits != 1 || ev.drift != 0 {
						t.Fatal(ev)
					}
					ce := thcAssertCommitUnknown(t, out.r, true)
					tiInvalidBatch(t, ce.ReadbackCause)
					tircAssertCrossingCommitV1(t, s, out.r, CommitTruthUnknown, ce.ReadbackCause)
					r, err := OpenTreeV1(path, environmentConfig(), id)
					mustEnvironment(t, err)
					defer r.Close()
					entryRawV1(t, r, 0, []byte{2}, auth)
				} else {
					ev, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, run)
					if phase == 1 {
						clean := tircCallPublicationV1(s, o, 0, tiFirstInstallPub(auth, good, nil))
						tircAssertCommittedV1(t, clean.r)
						out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
						out.wantCharged = true
						tiAccountKept(t, out)
						entryRawV1(t, s, 0, []byte{2}, auth)
						for i := range 2 {
							entryRawV1(t, s, 0, tiMetaKey9(0x11, uint64(i+1)), good[5].Rows[i].Literal)
						}
					} else {
						stage := UpdateStagePrewrite
						if phase > 2 {
							stage = UpdateStageWriteStartedDefinitelyPrecommit
						}
						entryTerminalV1(t, s, o, out, CommitTruthOld, stage)
					}
					tiInvalidBatch(t, out.r.err)
					mustEnvironment(t, err)
					wantWrite := uint64(1)
					if phase == 1 {
						wantWrite = 0
					}
					if ev.BeginWrite != wantWrite || ev.Commits != 0 {
						t.Fatal(ev)
					}
				}
				if pass != phase {
					t.Fatalf("passes=%d, want %d", pass, phase)
				}
			})
		}
	}
}

// Offline EncodeImageAuthorityEnvelopeV1 output from the consensus classification test's
// PRUNED first-install carrier, with DatabaseID {7}. Its initial classification was IMAGE replay.
// This literal keeps the producer's checkpoint opaque to the native implementation.
const firstOriginCarrierV1 = "AgIAAAAAAAAAAgAAAAAAAAAEAAAAwgEBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAUDAgEAAAAAAAAAAxERERER" +
	"ERERERERERERERERERERERERERERERERERERIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiJ3d3d3d3d3d3d3d3d3" +
	"d3d3d3d3d3d3d3d3d3d3d3d3dwAAAAAAAE7AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABQAAAAAA" +
	"AQAAAiUBAQABAAABAQcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQCUERERERERERERERERERERERERERERERER" +
	"EREREREREREiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIkRERERERERERERERERERERERERERERERERERERERERE" +
	"VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUAAAAAAAAAZGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZm" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAARERERERERERERERERERERERERERERERERERERERERER" +
	"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiJ3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3dwAAAAAAAE7A" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABQAAAAAAABOwiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI" +
	"iIiIiIiIiIgKl44s8OA5NLLsfDabMB+POmh67VASJ6evdnMKjmT4uwcAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAEAAAAAAAAAAgAAAAAAAAADAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAABAAAB0AEAAAEBBwAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAAAAAAAAAABAJQRERERERERERERERERERERERERERERERERERERERERESIiIiIiIiIiIiIiIiIiIiIi" +
	"IiIiIiIiIiIiIiIiIiIiRERERERERERERERERERERERERERERERERERERERERERVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV" +
	"VVVVVVVVVQAAAAAAAABkZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAABEREREREREREREREREREREREREREREREREREREREREREiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIi" +
	"IiIiIiIiInd3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3AAAAAAAATsAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" +
	"AAAAAAAAAAAAAAAAAAAFAAAAAAAAE7CIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiAqXjizw4Dk0sux8NpswH486" +
	"aHrtUBInp692cwqOZPi7"

func tiOriginDescriptorV1(t *testing.T, field string) (original, changed []byte, target RecoveryTargetV1) {
	t.Helper()
	original, err := base64.StdEncoding.DecodeString(firstOriginCarrierV1)
	mustEnvironment(t, err)
	a, err := DecodeTreeAuthorityV1(original)
	mustEnvironment(t, err)
	switch field {
	case "chain":
		a.Authority.Replay.Target.ChainID[31] ^= 1
	case "genesis", "genesis-original-roles":
		a.Authority.Replay.Target.GenesisHash[31] ^= 1
	case "active-profile":
		a.Authority.ActiveProfile = StorageProfileArchiveV1
	case "source":
		a.SourceIntent.Payload[len(a.SourceIntent.Payload)-1] ^= 1
	case "source-both":
		// Both copies still agree on the source material: qualification alone cannot detect this swap.
		a.SourceIntent.Payload[len(a.SourceIntent.Payload)-1] ^= 1
		copy((*imageorigin.Prefix)(a.Progress.Payload).Intent(), a.SourceIntent.Payload)
	}
	changed, err = a.Encode()
	mustEnvironment(t, err)
	if len(original) != len(changed) || (field == "unchanged") != bytes.Equal(original, changed) {
		t.Fatal("unexpected carrier edit", field)
	}
	return original, changed, a.Authority.Replay.Target
}

func tiNextPlannerV1(t *testing.T, s *Store, o *OperationReservationOwner) {
	t.Helper()
	marker := errors.New("next planner")
	next := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) { return TreeImagePublicationV1{}, marker })
	if !sameError(tiReturned(t, next), marker) {
		t.Fatal("next planner not reached")
	}
}

func TestTreeImageEntryCloneOriginV1(t *testing.T) {
	for _, field := range []string{"unchanged", "chain", "genesis", "genesis-original-roles", "source", "source-both", "active-profile"} {
		t.Run(field, func(t *testing.T) {
			s, path, id := treeNativeStore(t)
			o := reservationOwner(t, MinReservationLimit)
			a, replacement, target := tiOriginDescriptorV1(t, field)
			if field == "active-profile" {
				// Both proposals independently qualify; only the full clone fingerprint rejects the swap.
				if destination, ok := admitImageDescriptorRawV1(1, replacement); !ok || destination != id {
					t.Fatal(destination, ok)
				}
			}
			if field == "genesis-original-roles" {
				orig, err := DecodeTreeAuthorityV1(a)
				mustEnvironment(t, err)
				target = orig.Authority.Replay.Target
			}
			replays := 0
			recs := tiCgoStream(t, id, target.ChainID, target.GenesisHash)
			pub := tiFirstInstallPub(a, recs, &replays)
			var out tiOutcome
			var post, swapped bool
			ev, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() {
				_, err := FixturePairReadObservation(s, func(site uint32) {
					if site == 1 && post && !swapped {
						swapped = true
						copy(a, replacement)
					}
				}, func() {
					out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) { post = true; return pub, nil })
				})
				mustEnvironment(t, err)
			})
			tiNextPlannerV1(t, s, o)
			mustEnvironment(t, err)
			if !swapped {
				t.Fatal("missed ownership boundary")
			}
			r := tsReopen(t, s, path)
			if field == "unchanged" {
				tircAssertCommittedV1(t, out.r)
				entryRawV1(t, r, 0, []byte{2}, replacement)
				for i := range 2 {
					entryRawV1(t, r, 0, tiMetaKey9(0x11, uint64(i+1)), recs[5].Rows[i].Literal)
				}
				if replays != 4 || ev.Commits != 1 {
					t.Fatal(replays, ev)
				}
				return
			}
			tiInvalidBatch(t, tiReturnedCharged(t, out))
			if replays != 0 || ev.BeginWrite != 0 || ev.Commits != 0 {
				t.Fatal(replays, ev)
			}
			entryRawV1(t, r, 0, []byte{2}, nil)
			for g := uint64(1); g <= 4; g++ {
				entryRawV1(t, r, 0, tiMetaKey9(0x11, g), nil)
				entryRawV1(t, r, 0, tiMetaKey9(0x10, g), nil)
			}
		})
	}
}

func TestTreeImageEntryOriginAfterCloneV1(t *testing.T) {
	for _, field := range []string{"chain", "genesis"} {
		for _, follow := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/follow=%t", field, follow), func(t *testing.T) {
				s, path, id := treeNativeStore(t)
				o := reservationOwner(t, MinReservationLimit)
				a, changed, target := tiOriginDescriptorV1(t, field)
				owned := bytes.Clone(a)
				desc, err := DecodeTreeAuthorityV1(owned)
				mustEnvironment(t, err)
				orig := desc.Authority.Replay.Target
				good := tiCgoStream(t, id, orig.ChainID, orig.GenesisHash)
				other := tiCgoStream(t, id, target.ChainID, target.GenesisHash)
				pass := 0
				pub := tiFirstInstallPub(a, good, nil)
				pub.Replay = func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					if pass == 1 {
						defer copy(a, changed)
					} else if follow {
						return tiYieldStream(other, yield)
					}
					return tiYieldStream(good, yield)
				}
				var out tiOutcome
				ev, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() { out = tircCallPublicationV1(s, o, 0, pub) })
				mustEnvironment(t, err)
				if follow {
					entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStagePrewrite)
					tiInvalidBatch(t, out.r.err)
					if pass != 2 || ev.BeginWrite != 1 || ev.Commits != 0 {
						t.Fatal(pass, ev)
					}
					return
				}
				tiNextPlannerV1(t, s, o)
				tircAssertCommittedV1(t, out.r)
				r := tsReopen(t, s, path)
				entryRawV1(t, r, 0, []byte{2}, owned)
				for i := range 2 {
					entryRawV1(t, r, 0, tiMetaKey9(0x11, uint64(i+1)), good[5].Rows[i].Literal)
				}
			})
		}
	}
}

func TestTreeImageEntryRoleOriginV1(t *testing.T) {
	for _, field := range []string{"database", "chain", "genesis", "zero-database", "zero-chain", "zero-genesis"} {
		for _, role := range []string{"current", "lag", "both"} {
			t.Run(field+"/"+role, func(t *testing.T) {
				s, _, id := treeNativeStore(t)
				o := reservationOwner(t, MinReservationLimit)
				a := tiQualified(t, StorageProfilePrunedV1)
				db, chain, genesis := id, [32]byte{1}, [32]byte{2}
				recs := tiCgoStream(t, id, chain, genesis)
				switch field {
				case "zero-database": // Also forbidden by the root-binding codec.
					db = [32]byte{}
				case "zero-chain":
					chain = [32]byte{}
				case "zero-genesis":
					genesis = [32]byte{}
				case "database":
					db[31] ^= 1
				case "chain":
					chain[31] ^= 1
				case "genesis":
					genesis[31] ^= 1
				}
				lit := tiPreGenesisBinding(t, db, chain, genesis)
				pair := &recs[5]
				if role != "lag" {
					pair.Rows[0].Literal = lit
				}
				if role != "current" {
					pair.Rows[1].Literal = bytes.Clone(lit)
				}
				pub := tiFirstInstallPub(a, recs, nil)
				var atBinding bool
				var bindingErr error
				pub.Replay = func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					if err := tiYieldStream(recs[:5], yield); err != nil {
						return err
					}
					atBinding = true
					bindingErr = yield(*pair)
					return bindingErr
				}
				var out tiOutcome
				ev, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() { out = tircCallPublicationV1(s, o, 0, pub) })
				mustEnvironment(t, err)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				tiInvalidBatch(t, out.r.err)
				tiInvalidBatch(t, bindingErr)
				if !atBinding || ev.BeginWrite != 0 || ev.Commits != 0 {
					t.Fatalf("binding=%t events=%+v", atBinding, ev)
				}
				tiNextPlannerV1(t, s, o)
			})
		}
	}
}

func TestTreeImageEntryOriginBeforeBindingPutV1(t *testing.T) {
	for _, equalForeign := range []bool{false, true} {
		t.Run(fmt.Sprintf("equal-foreign=%t", equalForeign), func(t *testing.T) { tiOriginBeforeBindingPutV1(t, equalForeign) })
	}
}

func tiOriginBeforeBindingPutV1(t *testing.T, equalForeign bool) {
	s, _, id := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	a := tiQualified(t, StorageProfilePrunedV1)
	good := tiCgoStream(t, id, [32]byte{1}, [32]byte{2})
	bad := tiCgoStream(t, id, [32]byte{1}, [32]byte{2, 31: 1})
	if !equalForeign {
		bad[5].Rows[0] = good[5].Rows[0]
	} // Otherwise both literals agree but are foreign.
	pub := tiFirstInstallPub(a, good, nil)
	pass := 0
	var writes, before, after uint64
	var bindingErr error
	pub.Replay = func(_ *Reader, yield func(TreeImageRecordV1) error) error {
		pass++
		if pass != 3 {
			return tiYieldStream(good, yield)
		}
		if err := tiYieldStream(good[:5], yield); err != nil {
			return err
		}
		before = writes
		bindingErr = yield(bad[5])
		after = writes
		if again := yield(good[5]); bindingErr == nil || !sameError(again, bindingErr) {
			t.Errorf("corrected yield = %v, first refusal %v", again, bindingErr)
		}
		return nil // Provider swallows the refusal; the sink must not.
	}
	var out tiOutcome
	var observed PairReadObservation
	var obsErr error
	ev, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() {
		observed, obsErr = FixturePairReadObservation(s, func(site uint32) {
			if site == 3 {
				writes++
			}
		}, func() { out = tircCallPublicationV1(s, o, 0, pub) })
	})
	mustEnvironment(t, err)
	mustEnvironment(t, obsErr)
	entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit)
	tiInvalidBatch(t, out.r.err)
	tiInvalidBatch(t, bindingErr)
	if !sameError(bindingErr, out.r.err) {
		t.Fatal("P3 replaced the original binding refusal")
	}
	if pass != 3 || before != 4 || after != 4 || observed.Writes != 4 || ev.Commits != 0 {
		t.Fatalf("P%d: puts before/after binding=%d/%d total=%d commits=%d", pass, before, after, observed.Writes, ev.Commits)
	}
}

// Check the selected binding yield itself, not just eventual rollback. The matching
// control reaches the competing failure on exactly the same record.
func TestTreeImageEntryOriginPrecedenceV1(t *testing.T) {
	for _, tc := range []struct {
		name  string
		phase int
		mode  uint32
	}{{"P1", 1, 0}, {"P2", 2, 14}, {"P2-get", 2, 28}, {"P5", 5, 8}} {
		phase := tc.phase
		for _, variant := range []string{"matching", "lag-only", "equal-foreign"} {
			t.Run(tc.name+"/"+variant, func(t *testing.T) {
				s, _, id := treeNativeStore(t)
				o := reservationOwner(t, MinReservationLimit)
				auth := tiQualified(t, StorageProfilePrunedV1)
				remaining := uint64(len(auth)) + 5280 + 96
				if phase == 1 {
					o = reservationFilled(t, remaining)
				}
				good := tiCgoStream(t, id, [32]byte{1}, [32]byte{2})
				pair := tiFinalBindingPairV1(t, id, good, variant)
				pass := 0
				var refusal error
				pub := tiFirstInstallPub(auth, good, nil)
				pub.Replay = func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					pass++
					if pass != phase {
						return tiYieldStream(good, yield)
					}
					if err := tiYieldStream(good[:5], yield); err != nil {
						return err
					}
					refusal = yield(pair)
					if variant != "matching" {
						if again := yield(good[5]); refusal == nil || !sameError(refusal, again) {
							t.Errorf("corrected pair got %v, first refusal %v", again, refusal)
						}
					}
					return refusal
				}
				var out tiOutcome
				run := func() { out = tircCallPublicationV1(s, o, 0, pub) }
				key := good[5].Rows[0].Key
				if phase == 1 {
					run()
					out.baseLive = specRMin - remaining
					if got := tiReturnedCharged(t, out); !sameError(got, refusal) {
						t.Fatalf("yield %v vs operation %v", refusal, got)
					}
					tiRequireOpen(t, s)
					tiCheckEmptyViewV1(t, s)
				} else {
					ev, err := fixtureLargeFault(s, tc.mode, 0, key, run)
					mustEnvironment(t, err)
					tiOriginPhaseOutcomeV1(t, s, o, out, phase, refusal)
					if tc.mode == 28 {
						var want uint32
						if variant == "matching" {
							want = 1
						}
						if ev.gets != want || ev.commits != 0 {
							t.Fatal(ev)
						}
					}
					if tc.mode == 14 && ev.drift != 1 {
						t.Fatal(ev)
					}
				}
				if pass != phase || refusal == nil {
					t.Fatal(pass, refusal)
				}
				if phase == 2 && !sameError(refusal, out.r.err) {
					t.Fatalf("yield %v vs operation %v", refusal, out.r.err)
				}
				if variant != "matching" {
					tiInvalidBatch(t, refusal)
					return
				}
				switch tc.mode {
				case 0:
					if !sameError(refusal, errOperationReservationCapacity) {
						t.Fatal(refusal)
					}
				case 14:
					treeNativeError(t, refusal, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
				case 8, 28:
					treeNativeError(t, refusal, operationUpdate, EngineIO, 5, "error 5", nil)
				}
			})
		}
	}
}

func tiOriginPhaseOutcomeV1(t *testing.T, s *Store, o *OperationReservationOwner, out tiOutcome, phase int, refusal error) {
	t.Helper()
	if phase == 2 {
		entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStagePrewrite)
		return
	}
	entryTerminalV1(t, s, o, out, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed)
	tircAssertCrossingCommitV1(t, s, out.r, CommitTruthUnknown, refusal)
}

// OLD with an extra binding cannot pass OpenTreeV1's exact-empty census. Read
// the durable meta DBI directly in a fresh transaction; never repair it to inspect it.
func tiTargetDiskV1(t *testing.T, path string, auth []byte, targets [2][]byte, extra ...fixtureRawRow) {
	t.Helper()
	raw := &Store{}
	raw.format.Store(3)
	var err error
	raw.writer, err = acquireWriter(path, operationOpen, false)
	mustEnvironment(t, err)
	defer func() { _, err := raw.consume(nil); mustEnvironment(t, err) }()
	mustEnvironment(t, raw.openEnvironment(path, environmentConfig()))
	txn, err := treeBeginV1(raw.env, false)
	mustEnvironment(t, err)
	defer func() { mustEnvironment(t, raw.abortReadLocked(txn, nil, false)) }()
	meta, err := treeOpenFamily(txn, TreeSchemaV1DBIs()[0], false, operationView)
	mustEnvironment(t, err)
	check := func(d DBI, k, want []byte) {
		handle := meta
		if d.Rank != 0 {
			var err error
			handle, err = treeOpenFamily(txn, d, false, operationView)
			mustEnvironment(t, err)
		}
		row, err := treeReadPointV1(txn, handle, k)
		mustEnvironment(t, err)
		if row.present != (want != nil) || !bytes.Equal(row.value, want) {
			t.Fatalf("physical key %x present=%t bytes=%x, want %x", k, row.present, row.value, want)
		}
	}
	check(TreeSchemaV1DBIs()[0], []byte{2}, auth)
	for i, w := range targets {
		check(TreeSchemaV1DBIs()[0], tiMetaKey9(0x11, uint64(i+3)), w)
	}
	for _, row := range extra {
		check(row.dbi, row.key, row.value)
	}
}

type tiInstallV1 struct {
	store  *Store
	path   string
	id     [32]byte
	owner  *OperationReservationOwner
	pub    TreeImagePublicationV1
	passes int
	out    tiOutcome
}

func tiNewInstallV1(t *testing.T, auth []byte, chain, genesis [32]byte) *tiInstallV1 {
	t.Helper()
	s, path, id := treeNativeStore(t)
	f := &tiInstallV1{store: s, path: path, id: id, owner: reservationOwner(t, MinReservationLimit)}
	f.pub = tiFirstInstallPub(auth, tiCgoStream(t, id, chain, genesis), &f.passes)
	return f
}

func tiPrunedInstallV1(t *testing.T) *tiInstallV1 {
	t.Helper()
	return tiNewInstallV1(t, tiQualified(t, StorageProfilePrunedV1), [32]byte{1}, [32]byte{2})
}

func (f *tiInstallV1) run() {
	f.out = tircCallPublicationV1(f.store, f.owner, 0, f.pub)
}

// Seed ordered rows in separate writer transactions after the original census.
func (f *tiInstallV1) seedOnFirstReplay(rows ...fixtureRawRow) {
	replay := f.pub.Replay
	f.pub.Replay = func(r *Reader, yield func(TreeImageRecordV1) error) error {
		if f.passes == 0 {
			arm := &Store{env: f.store.env, dbis: f.store.dbis}
			for _, row := range rows {
				if err := fixtureSeedPrefixRawRow(arm, row.dbi, row.key, row.value); err != nil {
					return err
				}
			}
		}
		return replay(r, yield)
	}
}

// Redirect the tip fixture's local slot without changing the Store's handles.
func tiOldTargetDriftV1(t *testing.T, s *Store, rank uint8, key []byte, run func()) {
	t.Helper()
	arm := &Store{env: s.env, dbis: s.dbis}
	arm.dbis[2] = s.dbis[rank]
	_, err := fixtureTipCursor(arm, 1, 999, 0, 0, func() {
		mustEnvironment(t, fixtureTipDrift(key, []byte{0x7f}, true))
		run()
	})
	mustEnvironment(t, err)
}

func tiCensusDriftV1(t *testing.T, f *tiInstallV1, arm *Store, mode uint32, rank uint8, key []byte) ([]byte, uint32) {
	t.Helper()
	var ev fixtureLargeEvidence
	var calls uint32
	run := func() {
		var err error
		ev, err = fixtureLargeFault(arm, mode, rank, key, func() {
			f.run()
			calls = fixtureLargeNativeCalls()
		})
		mustEnvironment(t, err)
	}
	if mode == 7 {
		tiOldTargetDriftV1(t, arm, rank, key, run)
	} else {
		run()
	}
	tiCensusPhaseV1(t, f, mode)
	var commits uint32
	if mode == 6 || mode == 7 {
		commits = 1
	}
	if ev.drift != 1 || ev.commits != commits {
		t.Fatal(ev)
	}
	if mode == 6 {
		return f.pub.Authority, calls
	}
	return nil, calls
}

func TestTreeImageEntryTargetAbsenceV1(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode uint32
	}{{"P2", 14}, {"P4", 13}, {"P5-old", 7}, {"P5-new", 6}} {
		for i := range 2 {
			t.Run(fmt.Sprintf("%s/gen%d", tc.name, i+3), func(t *testing.T) {
				tiTargetDriftV1(t, tc.mode, i)
			})
		}
	}
}

func tiTargetDriftV1(t *testing.T, mode uint32, slot int) uint32 {
	t.Helper()
	f := tiPrunedInstallV1(t)
	auth, calls := tiCensusDriftV1(t, f, f.store, mode, 0, tiMetaKey9(0x11, uint64(slot+3)))
	var targets [2][]byte
	if mode != 13 { // Writer drift rolls back.
		targets[slot] = []byte{0x7f}
	}
	tiTargetDiskV1(t, f.path, auth, targets)
	return calls
}

// A mismatch in the second target must stop at its lookup, one get later
// than a mismatch in the first, before any of the final range probes.
func TestTreeImageEntryFinalTargetLookupV1(t *testing.T) {
	var calls [2]uint32
	for i := range calls {
		calls[i] = tiTargetDriftV1(t, 13, i)
	}
	if calls[1] != calls[0]+1 {
		t.Fatalf("final target 3/4 native gets = %v, want one extra get for target 4", calls)
	}
}

func TestTreeImageEntryTargetReadbackCauseV1(t *testing.T) {
	// With target 3 present both predicates are false. Count all 38 point gets,
	// including the independent observation of 4. In the matched no-drift
	// crossing, a real EIO on 4 is retained (commit ENOSPC stays primary).
	for _, mode := range []uint32{6, 8, 29} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			f := tiPrunedInstallV1(t)
			var targets [2][]byte
			key := tiMetaKey9(0x11, 4)
			if mode != 8 {
				key = tiMetaKey9(0x11, 3)
				targets[0] = []byte{0x7f}
			}
			gets := 0
			var ev fixtureLargeEvidence
			_, err := FixturePairReadObservation(f.store, func(site uint32) {
				if site == 1 && f.passes == 5 {
					gets++
				}
			}, func() {
				var err error
				ev, err = fixtureLargeFault(f.store, mode, 0, key, f.run)
				mustEnvironment(t, err)
			})
			mustEnvironment(t, err)
			tiCrossedCauseV1(t, f, mode != 6)
			if mode == 29 && (ev.gets != 1 || ev.drift != 1) {
				t.Fatalf("crossed target drift/range IO: %+v", ev)
			}
			if ev.commits != 1 {
				t.Fatal(ev)
			}
			want := 29
			if mode == 6 {
				want += 9
			}
			if gets != want {
				t.Fatalf("crossed point reads=%d, want %d", gets, want)
			}
			tiTargetDiskV1(t, f.path, f.pub.Authority, targets)
		})
	}
}

func tiCrossedCauseV1(t *testing.T, f *tiInstallV1, wantIO bool) {
	t.Helper()
	entryTerminalV1(t, f.store, f.owner, f.out, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed)
	ce := thcAssertCommitUnknown(t, f.out.r, wantIO)
	if wantIO {
		treeNativeError(t, ce.ReadbackCause, operationUpdate, EngineIO, 5, "error 5", nil)
	}
	tircAssertCrossingCommitV1(t, f.store, f.out.r, CommitTruthUnknown, ce.ReadbackCause)
	if f.passes != 5 {
		t.Fatal(f.passes)
	}
}

// A point read can fail on a different DBI from the preceding drift.
func tiCrossedGetV1(t *testing.T, f *tiInstallV1, arm *Store, key []byte, drift *Store, driftKey []byte, targets [2][]byte) {
	t.Helper()
	var ev fixtureLargeEvidence
	run := func() {
		var err error
		ev, err = fixtureLargeFault(arm, 8, 0, key, f.run)
		mustEnvironment(t, err)
	}
	var wantDrift uint32
	if drift != nil {
		wantDrift = 1
		tiOldTargetDriftV1(t, drift, 0, driftKey, run)
	} else {
		run()
	}
	tiCrossedCauseV1(t, f, true)
	if ev.gets != 1 || ev.commits != 1 || ev.drift != wantDrift {
		t.Fatal(ev)
	}
	tiTargetDiskV1(t, f.path, f.pub.Authority, targets)
}

// A successful lookup on generation 4 must not erase the first target's EIO.
func TestTreeImageEntryFirstTargetReadbackIOV1(t *testing.T) {
	tiTargetReadbackIOV1(t, 0)
}

func TestTreeImageEntryCrossedSecondTargetAfterMismatchV1(t *testing.T) {
	tiTargetReadbackIOV1(t, 1)
}

func tiTargetReadbackIOV1(t *testing.T, slot uint32) {
	t.Helper()
	f := tiPrunedInstallV1(t)
	key := tiMetaKey9(0x11, uint64(3+slot))
	if slot == 1 {
		tiCrossedGetV1(t, f, f.store, key, f.store, tiMetaKey9(0x11, 3), [2][]byte{{0x7f}, nil})
		return
	}
	tiCrossedGetV1(t, f, f.store, key, nil, nil, [2][]byte{})
}

// A real external native writer can add a row after the ORIGINAL census.
// Seed through its own fixture transaction, without arming a commit failure.
func TestTreeImageEntryTargetWriterV1(t *testing.T) {
	for _, tc := range []string{"clean", "foreign-binding", "empty-value", "later-EIO", "reached-EIO"} {
		t.Run(tc, func(t *testing.T) {
			f := tiPrunedInstallV1(t)
			targets := tiWriterTargetsV1(t, f, tc)
			if tc == "later-EIO" || tc == "reached-EIO" {
				ev, err := fixtureLargeFault(f.store, 34, 0, tiMetaKey9(0x11, 4), f.run)
				mustEnvironment(t, err)
				var want uint32
				if tc == "reached-EIO" {
					want = 1
				}
				if ev.gets != want || ev.commits != 0 {
					t.Fatal(ev)
				}
			} else {
				f.run()
			}
			if tc == "clean" {
				tiNextPlannerV1(t, f.store, f.owner)
				tircAssertCommittedV1(t, f.out.r)
				if f.passes != 4 {
					t.Fatal(f.passes)
				}
				mustEnvironment(t, f.store.Close())
				tiTargetDiskV1(t, f.path, f.pub.Authority, targets)
				return
			}
			entryTerminalV1(t, f.store, f.owner, f.out, CommitTruthOld, UpdateStagePrewrite)
			if tc == "reached-EIO" {
				treeNativeError(t, f.out.r.err, operationUpdate, EngineIO, 5, "error 5", nil)
			} else {
				treeNativeError(t, f.out.r.err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
			}
			if f.passes != 2 {
				t.Fatal(f.passes)
			}
			tiTargetDiskV1(t, f.path, nil, targets)
		})
	}
}

func tiWriterTargetsV1(t *testing.T, f *tiInstallV1, tc string) [2][]byte {
	t.Helper()
	var targets [2][]byte
	if tc == "foreign-binding" || tc == "later-EIO" {
		targets[0] = tiPreGenesisBinding(t, f.id, [32]byte{1}, [32]byte{99})
	}
	if tc == "empty-value" {
		targets[0] = []byte{}
	}
	if tc == "later-EIO" || tc == "reached-EIO" {
		targets[1] = []byte{1}
	}
	var rows []fixtureRawRow
	for i, value := range targets {
		if value != nil {
			rows = append(rows, fixtureRawRow{TreeSchemaV1DBIs()[0], tiMetaKey9(0x11, uint64(i+3)), value})
		}
	}
	f.seedOnFirstReplay(rows...)
	return targets
}

func TestTreeImageEntryFirstSubstitutedKeyV1(t *testing.T) {
	s, _, id := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	mustEnvironment(t, FixtureStartupDeleteRow(s, 0, []byte{3}))
	treeNativeSeed(t, s, 0, tiMetaKey9(0x10, 9), make([]byte, 16))
	mustEnvironment(t, s.View(func(r *Reader) error {
		if tiCountRankRows(t, r, 0) != 3 {
			t.Fatal("not a count-preserving substitution")
		}
		return nil
	}))
	pub := tiFirstInstallPub(tiQualified(t, StorageProfilePrunedV1), tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), nil)
	var out tiOutcome
	ev, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() { out = tircCallPublicationV1(s, o, 0, pub) })
	called := false
	next := tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) { called = true; return pub, nil })
	if called || !sameError(tiReturned(t, next), out.r.err) {
		t.Fatal("terminal error changed")
	}
	mustEnvironment(t, err)
	tiCensusFailure(t, tiReturned(t, out))
	if ev.BeginWrite != 0 || ev.Commits != 0 {
		t.Fatal(ev)
	}
}

func TestTreeImageEntryWriteCatalogHandlesV1(t *testing.T) {
	err := tiWriterHandleChangeV1(t, func(s *Store) {
		s.dbis[3], s.dbis[4] = s.dbis[4], s.dbis[3]
	})
	treeNativeError(t, err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
}

func TestTreeImageEntryWriterStatCauseV1(t *testing.T) {
	err := tiWriterHandleChangeV1(t, func(s *Store) { s.dbis[3] = 4242 })
	treeNativeError(t, err, operationUpdate, EngineLocalInvariant, codeBadDBI, expectedNativeDiagnostic(codeBadDBI), nil)
}

// Change only the handles captured by the writer, after the first Replay.
func tiWriterHandleChangeV1(t *testing.T, change func(*Store)) error {
	t.Helper()
	f := tiPrunedInstallV1(t)
	replay := f.pub.Replay
	f.pub.Replay = func(r *Reader, yield func(TreeImageRecordV1) error) error {
		err := replay(r, yield)
		if f.passes == 1 {
			change(f.store)
		}
		return err
	}
	ev, err := FixtureSelectedDamage(f.store, f.owner, SelectedDamageProbeOnly, 0, nil, f.run)
	entryTerminalV1(t, f.store, f.owner, f.out, CommitTruthOld, UpdateStagePrewrite)
	mustEnvironment(t, err)
	if ev.BeginWrite != 1 || ev.Commits != 0 || f.passes != 2 {
		t.Fatal(ev, f.passes)
	}
	return f.out.r.err
}

func TestTreeImageEntryCloneAbortCauseV1(t *testing.T) {
	s, path, id := treeNativeStore(t)
	k0, k1, k3 := tiReadBaseMeta(t, s)
	o := reservationOwner(t, MinReservationLimit)
	a, changed, target := tiOriginDescriptorV1(t, "genesis")
	passes := 0
	pub := tiFirstInstallPub(a, tiCgoStream(t, id, target.ChainID, target.GenesisHash), &passes)
	var out tiOutcome
	var post, swapped bool
	ev, err := FixtureSelectedDamage(s, o, SelectedDamageAbortEIO, 0, nil, func() {
		_, err := FixturePairReadObservation(s, func(site uint32) {
			if site == 1 && post && !swapped {
				swapped = true
				copy(a, changed)
			}
		}, func() {
			out = tiCall(s, o, LaneOperation, 0, func(*Reader) (TreeImagePublicationV1, error) { post = true; return pub, nil })
		})
		mustEnvironment(t, err)
	})
	mustEnvironment(t, err)
	entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStagePrewrite)
	parts := tiFlattenJoin(out.r.err, nil)
	if len(parts) != 2 || !swapped || ev.OldAborts != 1 || ev.Faults != 1 || ev.BeginWrite != 0 || ev.Commits != 0 || passes != 0 {
		t.Fatal(swapped, passes, ev, parts)
	}
	tiInvalidBatch(t, parts[0])
	treeNativeError(t, parts[1], operationAbort, EngineIO, 5, "error 5", nil)
	reopened, err := OpenTreeV1(path, environmentConfig(), id)
	if err != nil {
		t.Fatalf("public reopen after refused clone and abort failure: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	tiInstallAndReopenV1(t, reopened, path, k0, k1, k3)
}

// A fresh gen5 binding has no emitted key or owned prefix. On other ranks
// none of these rows are in the declared image, regardless of their width.
func TestTreeImageEntryEntireFamilyV1(t *testing.T) {
	for _, mode := range []uint32{0, 14, 13, 7, 6} {
		for rank := range uint8(9) {
			if rank != 0 && mode == 0 {
				continue
			}
			t.Run(fmt.Sprintf("mode%d/rank%d", mode, rank), func(t *testing.T) { tiEntireFamilyV1(t, mode, rank) })
		}
	}
}

func tiEntireFamilyV1(t *testing.T, mode uint32, rank uint8) {
	t.Helper()
	a, _, target := tiOriginDescriptorV1(t, "unchanged")
	f := tiNewInstallV1(t, a, target.ChainID, target.GenesisHash)
	key := tiMetaKey9(0x11, 5)
	if rank != 0 {
		key = tiMetaKey9(0, 5)[1:]
	}
	row := fixtureRawRow{TreeSchemaV1DBIs()[rank], key, []byte{0x7f}}
	var auth []byte
	if mode == 0 {
		row.value = tiPreGenesisBinding(t, f.id, target.ChainID, target.GenesisHash)
		f.seedOnFirstReplay(row)
		f.run()
		tiCensusPhaseV1(t, f, mode)
	} else {
		auth, _ = tiCensusDriftV1(t, f, f.store, mode, rank, key)
	}
	if mode == 13 {
		row.value = nil
	}
	tiTargetDiskV1(t, f.path, auth, [2][]byte{}, row)
}

func tiCensusPhaseV1(t *testing.T, f *tiInstallV1, mode uint32) {
	t.Helper()
	if mode == 6 || mode == 7 {
		tiCrossedCauseV1(t, f, false)
		return
	}
	stage, diag, want := UpdateStagePrewrite, "OLD/write snapshot mismatch", 2
	if mode == 13 {
		stage, diag, want = UpdateStageWriteStartedDefinitelyPrecommit, "final update image mismatch", 4
	}
	entryTerminalV1(t, f.store, f.owner, f.out, CommitTruthOld, stage)
	treeNativeError(t, f.out.r.err, operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
	if f.passes != want {
		t.Fatal(f.passes)
	}
}

// Capture the real default DBI for the existing point-fault/drift adapters;
// do not substitute a guessed numeric MDBX handle or alter the Store's DBIs.
func tiCatalogArmV1(t *testing.T, s *Store) *Store {
	t.Helper()
	arm := &Store{env: s.env, dbis: s.dbis}
	arm.format.Store(3)
	mustEnvironment(t, fixtureTreeOldV1(s, func(old treeOldV1) error {
		amended, ok := old.(*treeAmendedV1)
		if !ok {
			return fmt.Errorf("unexpected OLD accessor %T", old)
		}
		var err error
		arm.dbis[0], err = imageCatalogMainV1(amended.old, operationUpdate)
		return err
	}))
	return arm
}

func TestTreeImageEntryCatalogV1(t *testing.T) {
	for _, mode := range []uint32{14, 13, 6, 7, 8} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			f := tiPrunedInstallV1(t)
			arm := tiCatalogArmV1(t, f.store)
			if mode == 8 {
				tiCrossedGetV1(t, f, arm, []byte(TreeSchemaV1DBIs()[8].Name), nil, nil, [2][]byte{})
				return
			}
			auth, _ := tiCensusDriftV1(t, f, arm, mode, 0, []byte("unowned-catalog-row"))
			tiTargetDiskV1(t, f.path, auth, [2][]byte{})
		})
	}
}

// A wrong first count rules both shapes out, but only the writer may stop
// there. The readback snapshot must still report a later bad handle or get.
func TestTreeImageEntryCensusLateCauseV1(t *testing.T) {
	for _, site := range []string{"family", "catalog", "catalog-identity"} {
		t.Run(site, func(t *testing.T) {
			s, _, _ := treeNativeStore(t)
			if site != "catalog-identity" {
				mustEnvironment(t, FixtureSeedRawRow(s, 0, tiMetaKey9(0x11, 5), []byte{0x7f}))
			}
			arm := tiCatalogArmV1(t, s)
			handles := s.dbis
			if site == "catalog-identity" {
				handles[3], handles[4] = handles[4], handles[3]
			}
			if site == "family" {
				handles[8] = 4242
			}
			ev, err := fixtureLargeFault(arm, 28, 0, []byte(TreeSchemaV1DBIs()[8].Name), func() {
				mustEnvironment(t, fixtureTreeOldV1(s, func(old treeOldV1) error {
					amended, ok := old.(*treeAmendedV1)
					if !ok {
						return fmt.Errorf("unexpected OLD accessor %T", old)
					}
					txn := amended.old
					before, after, err := imageFamilyCountsV1(txn, handles, 3)
					if err != nil || before || after {
						t.Fatalf("writer %t/%t/%v", before, after, err)
					}
					before, after, err = imageFamilyCountsV1(txn, handles, 0)
					if before || after {
						t.Fatal(before, after)
					}
					if site == "family" {
						treeNativeError(t, err, operationUpdate, EngineLocalInvariant, codeBadDBI, expectedNativeDiagnostic(codeBadDBI), nil)
					} else {
						treeNativeError(t, err, operationUpdate, EngineIO, 5, "error 5", nil)
					}
					return nil
				}))
			})
			mustEnvironment(t, err)
			if (ev.gets == 1) != (site != "family") {
				t.Fatal(ev)
			}
		})
	}
}

// A surplus row in main does not alter any named-family count. Keep the
// original error order: a wrong catalog is not an ordinary planner refusal.
func TestTreeImageEntryOriginalCatalogV1(t *testing.T) {
	for _, site := range []string{"extra-name", "bad-handle", "last-get"} {
		t.Run(site, func(t *testing.T) {
			s, path, id := treeNativeStore(t)
			arm := tiCatalogArmV1(t, s)
			key := []byte(TreeSchemaV1DBIs()[8].Name)
			switch site {
			case "extra-name":
				mustEnvironment(t, fixtureSeedPrefixRawRow(arm, TreeSchemaV1DBIs()[0], []byte(site), []byte{1}))
			case "bad-handle":
				s.dbis[3], s.dbis[4] = s.dbis[4], s.dbis[3]
			}
			o := reservationOwner(t, MinReservationLimit)
			passes := 0
			pub := tiFirstInstallPub(tiQualified(t, StorageProfilePrunedV1), tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &passes)
			var out tiOutcome
			ev, err := fixtureLargeFault(arm, 28, 0, key, func() { out = tircCallPublicationV1(s, o, 1, pub) })
			mustEnvironment(t, err)
			entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStagePrewrite)
			if site == "last-get" {
				treeNativeError(t, out.r.err, operationUpdate, EngineIO, 5, "error 5", nil)
				if ev.gets != 1 {
					t.Fatal(ev)
				}
			} else {
				treeNativeIntegrity(t, out.r.err, operationUpdate, nil)
				if ev.gets != 0 {
					t.Fatal(ev)
				}
			}
			if passes != 0 || ev.commits != 0 {
				t.Fatal(passes, ev)
			}
			tiTargetDiskV1(t, path, nil, [2][]byte{})
		})
	}
}

func TestTreeImageEntryDestinationV1(t *testing.T) {
	for _, name := range []string{"A-to-A", "A-to-B", "B-to-A", "B-to-B", "A-to-B-before-funding", "checkpoint-destination", "retained-intent", "original-intent", "absent-intent", "short-intent", "overlong-intent", "matching-malformed-intents", "noninitial-count", "nonempty-right-edge", "short-checkpoint", "padded-checkpoint", "malformed-header", "synthetic-512", "synthetic-maximum"} {
		t.Run(name, func(t *testing.T) {
			id := [32]byte{7}
			if name == "A-to-B" || name == "A-to-B-before-funding" || name == "B-to-B" {
				id[31] = 1
			}
			raw := tiDestinationProposal(t, name)
			o := reservationOwner(t, MinReservationLimit)
			var base uint64
			if name == "A-to-B-before-funding" {
				o = reservationFilled(t, 2)
				base = specRMin - 2
			}
			commit := name == "A-to-A" || name == "B-to-B"
			tiCheckQualificationV1(t, raw, id, [32]byte{1}, [32]byte{2}, o, reservationOwner(t, MinReservationLimit), base, commit)
		})
	}
}

func TestTreeImageEntryReplacementV1(t *testing.T) {
	for _, tc := range []struct {
		name       string
		profile    StorageProfileV1
		flag, mode byte
		commit     bool
	}{
		{"pruned-economy", 1, 1, 1, true},
		{"pruned-retained", 1, 1, 2, true},
		{"archive-economy", 2, 1, 1, true},
		{"archive-retained", 2, 1, 2, true},
		{"supplied", 1, 1, 1, false},
		{"unknown-flag", 1, 2, 1, false},
		{"missing-mode", 1, 1, 0, false},
		{"unknown-mode", 1, 1, 3, false},
		{"destination", 1, 1, 1, false},
		{"foreign", 1, 1, 1, false},
		{"profile", 1, 1, 1, false},
		{"context", 1, 1, 1, false},
		{"target", 1, 1, 1, false},
		{"nonzero-q", 2, 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := DecodeTreeAuthorityV1(tiQualified(t, tc.profile))
			mustEnvironment(t, err)
			a.Authority.ActiveProfile = tc.profile
			i := (*imageorigin.Prefix)(a.Progress.Payload).Intent()
			i[1], i[2] = tc.flag, tc.mode
			if tc.name == "supplied" {
				copy(a.SourceIntent.Payload, i)
			} else {
				a.SourceIntent = nil
			}
			tiChangeReplacementV1(&a, tc.name)
			raw, err := a.Encode()
			mustEnvironment(t, err)
			o := reservationOwner(t, MinReservationLimit)
			tiCheckQualificationV1(t, raw, [32]byte{7}, [32]byte{1}, [32]byte{2}, o, o, 0, tc.commit)
		})
	}
}

func tiChangeReplacementV1(a *TreeAuthorityV1, field string) {
	p := (*imageorigin.Prefix)(a.Progress.Payload)
	i := (*imageorigin.Intent)(p.Intent())
	switch field {
	case "foreign":
		i[imageorigin.IntentDatabaseOffset+31] ^= 1
		fallthrough
	case "destination":
		p.Destination()[31] ^= 1
	case "profile":
		i[3] = 2
	case "context":
		i.ContextChainID()[31] ^= 1
	case "target":
		a.Authority.Replay.Target.CumulativeChainwork[39] ^= 1
	case "nonzero-q":
		a.Progress.Payload[len(a.Progress.Payload)-1] = 1
	}
}

func tiCheckQualificationV1(t *testing.T, raw []byte, id, chain, genesis [32]byte, o, next *OperationReservationOwner, base uint64, commit bool) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db")
	s, err := CreateTreeV1(path, environmentConfig(), id)
	mustEnvironment(t, err)
	t.Cleanup(func() { _ = s.Close() })
	k0, k1, k3 := tiReadBaseMeta(t, s)
	want := bytes.Clone(raw)
	passes := 0
	pub := tiFirstInstallPub(raw, tiCgoStream(t, id, chain, genesis), &passes)
	var out tiOutcome
	ev, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() { out = tircCallPublicationV1(s, o, 0, pub) })
	out.baseLive = base
	if commit {
		tiAssertFirstInstallCommitted(t, s, o, path, out, passes, want, id, chain, genesis, k0, k1, k3, true)
	} else {
		tiNextPlannerV1(t, s, next)
	}
	mustEnvironment(t, err)
	if !bytes.Equal(raw, want) {
		t.Fatal("caller authority changed")
	}
	if commit {
		if ev.BeginWrite != 1 || ev.Commits != 1 {
			t.Fatal(ev)
		}
		return
	}
	tiInvalidBatch(t, tiReturned(t, out))
	if passes != 0 || [3]uint64{ev.BeginWrite, ev.Commits, ev.OldAborts} != [3]uint64{0, 0, 1} {
		t.Fatal(ev, passes)
	}
	mustEnvironment(t, s.Close())
	tiVerifyReopenEmpty(t, path, id, k0, k1, k3)
}

func tiDestinationProposal(t *testing.T, name string) []byte {
	t.Helper()
	raw := tiQualified(t, StorageProfilePrunedV1)
	a, err := DecodeTreeAuthorityV1(raw)
	mustEnvironment(t, err)
	prefix := (*imageorigin.Prefix)(a.Progress.Payload)
	switch name {
	case "B-to-A", "B-to-B":
		prefix.Destination()[31] ^= 1
		a.SourceIntent.Payload[imageorigin.IntentDatabaseOffset+31] ^= 1
		copy(prefix.Intent(), a.SourceIntent.Payload)
	case "checkpoint-destination":
		prefix.Destination()[31] ^= 1
	case "original-intent":
		prefix.Intent()[imageorigin.IntentDatabaseOffset+31] ^= 1
	case "retained-intent":
		a.SourceIntent.Payload[imageorigin.IntentDatabaseOffset+31] ^= 1
	case "absent-intent":
		a.SourceIntent = nil
	case "short-intent":
		a.SourceIntent.Payload = a.SourceIntent.Payload[:imageorigin.IntentBytes-1]
	case "overlong-intent":
		a.SourceIntent.Payload = append(a.SourceIntent.Payload, 0)
	case "matching-malformed-intents":
		// The copies and all destination IDs agree, but this is a replacement intent.
		a.SourceIntent.Payload[1] = 1
		copy(prefix.Intent(), a.SourceIntent.Payload)
	case "noninitial-count":
		prefix.SetWord(4, 1)
	case "nonempty-right-edge":
		a.Progress.Payload[len(a.Progress.Payload)-1] = 1
	case "short-checkpoint":
		a.Progress.Payload = a.Progress.Payload[:len(a.Progress.Payload)-1]
	case "padded-checkpoint":
		a.Progress.Payload = append(a.Progress.Payload, 0)
	case "malformed-header":
		prefix[0] = 0
	case "synthetic-512":
		return tiAuthoritySized(t, 512, nil)
	case "synthetic-maximum":
		return tiMaxSizedFirstInstallAuthority(t)
	}
	b, err := a.Encode()
	mustEnvironment(t, err)
	return b
}

func TestTreeImageEntryRetainedTargetV1(t *testing.T) {
	for _, field := range []string{"chain", "genesis", "tip", "height", "work", "zero-chain", "zero-genesis", "outer-sequence", "intent-version", "intent-replacement-mode", "intent-profile", "invalid-lag-disposition", "context-chain", "context-genesis", "embedded-chain", "embedded-genesis", "unchanged"} {
		t.Run(field, func(t *testing.T) {
			o := reservationOwner(t, MinReservationLimit)
			a, err := DecodeTreeAuthorityV1(tiQualified(t, StorageProfilePrunedV1))
			mustEnvironment(t, err)
			target := &a.Authority.Replay.Target
			switch field {
			case "chain":
				target.ChainID[31] ^= 1
			case "genesis":
				target.GenesisHash[31] ^= 1
			case "tip":
				target.TipHash[31] ^= 1
			case "height":
				target.TipHeight++
			case "work":
				target.CumulativeChainwork[39] ^= 1
			case "zero-chain":
				target.ChainID = [32]byte{}
			case "zero-genesis":
				target.GenesisHash = [32]byte{}
			case "outer-sequence":
				a.Authority.NextGenerationID++
			case "unchanged":
			default:
				tiChangeRetainedIntentV1(t, &a, field)
			}
			raw, err := a.Encode()
			mustEnvironment(t, err)
			tiCheckQualificationV1(t, raw, [32]byte{7}, target.ChainID, target.GenesisHash, o, o, 0, field == "unchanged")
		})
	}
}

// Keep the retained and embedded copies identical when changing the intent.
func tiChangeRetainedIntentV1(t *testing.T, a *TreeAuthorityV1, field string) {
	t.Helper()
	intent := (*imageorigin.Intent)(a.SourceIntent.Payload)
	switch field {
	case "intent-version":
		intent[0] = 2
	case "intent-replacement-mode":
		intent[2] = 1
	case "intent-profile":
		intent[3] = byte(StorageProfileArchiveV1)
	case "invalid-lag-disposition":
		intent[4] = 0
	case "embedded-chain", "embedded-genesis":
		embedded := intent.Target()
		if field == "embedded-chain" {
			embedded.ChainID[31] ^= 1
		} else {
			embedded.GenesisHash[31] ^= 1
		}
		intent.SetTarget(embedded)
	case "context-chain":
		intent.ContextChainID()[31] ^= 1
	case "context-genesis":
		intent.ContextGenesisHash()[31] ^= 1
	default:
		t.Fatal("unknown intent change", field)
	}
	copy((*imageorigin.Prefix)(a.Progress.Payload).Intent(), intent[:])
}

func TestTreeImageEntryFreshOriginV1(t *testing.T) {
	s, path, id := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	k0, k1, k3 := tiReadBaseMeta(t, s)
	a := tiQualified(t, StorageProfilePrunedV1)
	b, _, other := tiOriginDescriptorV1(t, "unchanged")
	if other.ChainID == ([32]byte{1}) || other.GenesisHash == ([32]byte{2}) {
		t.Fatal("origins not independent")
	}
	rows := tiCgoStream(t, id, other.ChainID, other.GenesisHash)
	n := 0
	pub := tiFirstInstallPub(a, rows, &n)
	out := tircCallPublicationV1(s, o, 0, pub)
	tiInvalidBatch(t, tiReturnedCharged(t, out))
	if n != 1 {
		t.Fatal(n)
	}
	n = 0
	out = tircCallPublicationV1(s, o, 0, tiFirstInstallPub(b, rows, &n))
	tiAssertFirstInstallCommitted(t, s, o, path, out, n, b, id, other.ChainID, other.GenesisHash, k0, k1, k3, true)
}

func TestTreeImageEntryCommonAbsenceV1(t *testing.T) {
	for tag := uint8(1); tag <= 4; tag++ {
		for _, site := range []string{"exact", "extra", "last-get"} {
			for _, reader := range []bool{false, true} {
				t.Run(fmt.Sprintf("tag%d/%s/reader=%t", tag, site, reader), func(t *testing.T) { tiCommonAbsenceV1(t, tag, site, reader) })
			}
		}
	}
}

func tiCommonAbsenceV1(t *testing.T, tag uint8, site string, reader bool) {
	t.Helper()
	s, _, id := treeNativeStore(t)
	arm := tiCatalogArmV1(t, s)
	key := []byte(TreeSchemaV1DBIs()[8].Name)
	if site == "extra" {
		mustEnvironment(t, fixtureSeedPrefixRawRow(arm, TreeSchemaV1DBIs()[0], []byte("extra"), []byte{1}))
	}
	if site == "exact" {
		key = []byte("not-in-catalog")
	}
	o := reservationOwner(t, MinReservationLimit)
	passes := 0
	pub := tiFirstInstallPub(tiQualified(t, StorageProfilePrunedV1), tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &passes)
	pub.Tag = tag
	var out tiOutcome
	var kept *Reader
	var readErr error
	run := func() {
		out = tiCall(s, o, LaneOperation, 1, func(r *Reader) (TreeImagePublicationV1, error) {
			kept = r
			if reader {
				_, present, e := r.ReadTreeAuthorityV1()
				if present {
					t.Error("unexpected authority")
				}
				readErr = e
			}
			return pub, nil
		})
	}
	var ev fixtureLargeEvidence
	var commits uint64
	if site == "exact" {
		probe, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, run)
		mustEnvironment(t, err)
		commits = probe.Commits
	} else {
		var err error
		ev, err = fixtureLargeFault(arm, 28, 0, key, run)
		commits = uint64(ev.commits)
		mustEnvironment(t, err)
	}
	tsExpiredReader(t, kept)
	if site == "exact" {
		mustEnvironment(t, readErr)
		if tag == 1 {
			tircAssertCommittedV1(t, out.r)
			if passes != 4 || commits != 1 {
				t.Fatal(passes, ev)
			}
		} else {
			tiInvalidBatch(t, tiReturned(t, out))
			if passes != 0 || commits != 0 {
				t.Fatal(passes, ev)
			}
		}
		tiNextPlannerV1(t, s, o)
		return
	}
	entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStagePrewrite)
	op := operationUpdate
	if reader {
		op = operationGet
		if !sameError(readErr, out.r.err) {
			t.Fatalf("reader %v vs operation %v", readErr, out.r.err)
		}
	}
	if site == "last-get" {
		treeNativeError(t, out.r.err, op, EngineIO, 5, "error 5", nil)
		if ev.gets != 1 {
			t.Fatal(ev)
		}
	} else {
		treeNativeIntegrity(t, out.r.err, op, nil)
		if ev.gets != 0 {
			t.Fatal(ev)
		}
	}
	if passes != 0 || commits != 0 {
		t.Fatal(ev, passes)
	}
}

func TestTreeImageEntryCensusSnapshotV1(t *testing.T) {
	s, _, id := treeNativeStore(t)
	arm := tiCatalogArmV1(t, s)
	o := reservationOwner(t, MinReservationLimit)
	n := 0
	pub := tiFirstInstallPub(tiQualified(t, StorageProfilePrunedV1), tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &n)
	var kept *Reader
	out := tiCall(s, o, LaneOperation, 1, func(r *Reader) (TreeImagePublicationV1, error) {
		kept = r
		check := func() error {
			_, present, err := r.ReadTreeAuthorityV1()
			if err != nil {
				return fmt.Errorf("read ORIGINAL snapshot: %w", err)
			}
			if present {
				return errors.New("authority appeared in ORIGINAL snapshot")
			}
			return nil
		}
		if err := check(); err != nil {
			return TreeImagePublicationV1{}, err
		}
		if err := fixtureSeedPrefixRawRow(arm, TreeSchemaV1DBIs()[0], []byte("new-main-row"), []byte{1}); err != nil {
			return TreeImagePublicationV1{}, err
		}
		if err := check(); err != nil {
			return TreeImagePublicationV1{}, err
		}
		return pub, nil
	})
	tsExpiredReader(t, kept)
	entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStagePrewrite)
	treeNativeError(t, out.r.err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
	if n != 2 {
		t.Fatal(n)
	}
}

func TestTreeImageEntryWriterRangeOrderV1(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(fmt.Sprint(early), func(t *testing.T) {
			f := tiPrunedInstallV1(t)
			wide := fixtureRawRow{TreeSchemaV1DBIs()[2], tiMetaKey9(0, 5)[1:], make([]byte, 65600)}
			if early {
				small := fixtureRawRow{TreeSchemaV1DBIs()[1], tdUTXOKey(1, [32]byte{7}, 0), []byte{1}}
				f.seedOnFirstReplay(small, wide)
			} else {
				f.seedOnFirstReplay(wide)
			}
			f.run()
			entryTerminalV1(t, f.store, f.owner, f.out, CommitTruthOld, UpdateStagePrewrite)
			if early {
				treeNativeError(t, f.out.r.err, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
			} else if !sameError(f.out.r.err, errOperationReservationCapacity) {
				t.Fatal(f.out.r.err)
			}
			if f.passes != 2 {
				t.Fatal(f.passes)
			}
			tiTargetDiskV1(t, f.path, nil, [2][]byte{}, wide)
		})
	}
}

// A post-commit surplus in main invalidates both shapes. A later name read
// still owns its EIO on that same public readback transaction.
func TestTreeImageCrossedCatalogCountIOV1(t *testing.T) {
	f := tiPrunedInstallV1(t)
	arm := tiCatalogArmV1(t, f.store)
	tiCrossedGetV1(t, f, arm, []byte(TreeSchemaV1DBIs()[8].Name), arm, []byte("surplus"), [2][]byte{})
}

// Split Go compiler settings into quoted or unquoted fields without shell expansion.
func tiCompilerArgvV1(cc string) ([]string, error) {
	const sep = " \t\n\r"
	var argv []string
	for cc = strings.TrimLeft(cc, sep); cc != ""; cc = strings.TrimLeft(cc, sep) {
		var arg string
		if q := cc[0]; q == '\'' || q == '"' {
			var found bool
			arg, cc, found = strings.Cut(cc[1:], string(q))
			if !found {
				return nil, errors.New("unterminated quoted CC argument")
			}
		} else if end := strings.IndexAny(cc, sep); end >= 0 {
			arg, cc = cc[:end], cc[end:]
		} else {
			arg, cc = cc, ""
		}
		argv = append(argv, arg)
	}
	return argv, nil
}

func tiCatalogCommandV1(t *testing.T, lib, src, bin string) [][]string {
	t.Helper()
	const cpp, c, ld = "CGO_CPPFLAGS", "CGO_CFLAGS", "CGO_LDFLAGS"
	env := tiBoundedCommandV1(t, "go", "env", "-json", "CC", cpp, c, ld)
	env.Stderr = os.Stderr
	raw, err := env.Output()
	mustEnvironment(t, err)
	var settings map[string]string
	mustEnvironment(t, json.Unmarshal(raw, &settings))
	fields := func(key string) []string {
		argv, err := tiCompilerArgvV1(settings[key])
		mustEnvironment(t, err)
		return argv
	}
	cc := fields("CC")
	if len(cc) == 0 || cc[0] == "" {
		t.Fatal("empty CC command")
	}
	// CGO_LDFLAGS supplies instrumentation runtime flags not already in CC.
	compile := slices.Concat(cc, fields(cpp), fields(c), []string{"-std=gnu11", "-pthread", "-I", lib, "-c"})
	editor, db := bin+".o", bin+"-mdbx.o"
	return [][]string{
		slices.Concat(compile, []string{src, "-o", editor}),
		slices.Concat(compile, []string{filepath.Join(lib, "mdbx.c"), "-o", db}),
		slices.Concat(cc, []string{editor, db, "-pthread"}, fields(ld), []string{"-o", bin}),
	}
}

func TestTreeImageCatalogCommandV1(t *testing.T) {
	t.Setenv("CC", `"/test/compiler wrapper" clang`)
	t.Setenv("CGO_CPPFLAGS", `-I "/test/include dir"`)
	t.Setenv("CGO_CFLAGS", "-c -DREQUIRED=1")
	t.Setenv("CGO_LDFLAGS", `-L '/test/lib dir' -lm`)
	got := tiCatalogCommandV1(t, "mdbx", "catalog.c", "catalog")
	want := [][]string{
		{"/test/compiler wrapper", "clang", "-I", "/test/include dir", "-c", "-DREQUIRED=1", "-std=gnu11", "-pthread", "-I", "mdbx", "-c", "catalog.c", "-o", "catalog.o"},
		{"/test/compiler wrapper", "clang", "-I", "/test/include dir", "-c", "-DREQUIRED=1", "-std=gnu11", "-pthread", "-I", "mdbx", "-c", filepath.Join("mdbx", "mdbx.c"), "-o", "catalog-mdbx.o"},
		{"/test/compiler wrapper", "clang", "catalog.o", "catalog-mdbx.o", "-pthread", "-L", "/test/lib dir", "-lm", "-o", "catalog"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("catalog compiler argv = %q, want %q", got, want)
	}
}

// A separate MDBX writer edits the disposable database without changing Store handles.
func tiCatalogEditorV1(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "catalog.c"), filepath.Join(dir, "catalog")
	lib := filepath.Join("..", "..", "..", "..", "third_party", "libmdbx")
	const program = `#include "mdbx.h"
#include <string.h>
#include <stdio.h>
#define CHECK(x) do {int rc=(x);if(rc!=MDBX_SUCCESS){fprintf(stderr,"%s: %d\n",#x,rc);return 1;}}while(0)
int main(int argc,char **argv){if(argc!=3)return 1;MDBX_env *env;MDBX_txn *txn;MDBX_dbi db,main_db;MDBX_stat stat;unsigned flags,state;
 const int rename=!strcmp(argv[2],"rename");const char *old="utxo-v1",*name=rename?"renamed-utxo-v1":old;
 CHECK(mdbx_env_create(&env));CHECK(mdbx_env_set_maxdbs(env,9));CHECK(mdbx_env_open(env,argv[1],MDBX_NOSTICKYTHREADS,0));
 CHECK(mdbx_txn_begin(env,NULL,MDBX_TXN_READWRITE,&txn));CHECK(mdbx_dbi_open(txn,old,MDBX_DB_DEFAULTS,&db));
 if(rename){CHECK(mdbx_dbi_rename(txn,db,name));}else{CHECK(mdbx_drop(txn,db,true));CHECK(mdbx_dbi_open(txn,name,MDBX_REVERSEKEY|MDBX_CREATE,&db));}
 CHECK(mdbx_txn_commit(txn));CHECK(mdbx_txn_begin(env,NULL,MDBX_TXN_RDONLY,&txn));CHECK(mdbx_dbi_open(txn,NULL,MDBX_DB_DEFAULTS,&main_db));CHECK(mdbx_dbi_stat(txn,main_db,&stat,sizeof(stat)));if(stat.ms_entries!=9)return 2;
 CHECK(mdbx_dbi_open(txn,name,MDBX_DB_ACCEDE,&db));CHECK(mdbx_dbi_flags_ex(txn,db,&flags,&state));if(flags!=(rename?0:MDBX_REVERSEKEY))return 3;
 if(rename){MDBX_val k={(void*)old,strlen(old)},v;if(mdbx_get(txn,main_db,&k,&v)!=MDBX_NOTFOUND)return 4;}
 CHECK(mdbx_txn_abort(txn));CHECK(mdbx_env_close(env));return 0;}`
	mustEnvironment(t, os.WriteFile(src, []byte(program), 0o600))
	for _, argv := range tiCatalogCommandV1(t, lib, src, bin) {
		if out, err := tiBoundedCommandV1(t, argv[0], argv[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("build catalog editor %q: %v\n%s", argv, err, out)
		}
	}
	return bin
}

// Reopen handles so a stale stat cannot mask the name or flag mismatch.
func TestTreeImageEntryPhysicalCatalogV1(t *testing.T) {
	bin := tiCatalogEditorV1(t)
	for _, mode := range []string{"rename", "flags"} {
		t.Run(mode, func(t *testing.T) {
			s, path, id := treeNativeStore(t)
			mustEnvironment(t, s.Close())
			if out, err := tiBoundedCommandV1(t, bin, path, mode).CombinedOutput(); err != nil {
				t.Fatalf("catalog setup %v: %s", err, out)
			}
			raw := &Store{databaseID: id, config: environmentConfig()}
			raw.format.Store(3)
			defer func() { _, err := raw.consume(nil); mustEnvironment(t, err) }()
			mustEnvironment(t, raw.openEnvironment(path, environmentConfig()))
			mustEnvironment(t, fixtureTreeOldV1(raw, func(old treeOldV1) error {
				a, ok := old.(*treeAmendedV1)
				if !ok {
					return fmt.Errorf("unexpected OLD %T", old)
				}
				for i, d := range TreeSchemaV1DBIs() {
					if i == 1 && mode == "rename" {
						d.Name = "renamed-utxo-v1"
					}
					handle, err := treeFamilyHandleV1(a.old, d, false, operationUpdate)
					if err != nil {
						return err
					}
					raw.dbis[i] = handle
				}
				return nil
			}))
			auth := tiQualified(t, StorageProfilePrunedV1)
			n := 0
			pub := tiFirstInstallPub(auth, tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &n)
			var budget treeBudgetV1
			mustEnvironment(t, fixtureTreeSectionV1(raw, budget.ledgerV1(), func(section *treeSectionV1) error {
				section.pairReadLimit = imageRangeWindowBytesV1
				st := treeImageStateV1{store: raw, section: section, origin: treeImageOriginV1{[32]byte{1}, [32]byte{2}}, publication: &pub, authorityBytes: auth}
				if st.runP2V1(func() *Reader { return raw.newUpdateReaderV1(section.old) }) {
					return errors.New("wrong catalog passed writer")
				}
				if n != 1 || st.outcome.truth != CommitTruthOld || st.outcome.stage != UpdateStagePrewrite {
					t.Fatal(n, st.outcome)
				}
				treeNativeError(t, st.outcome.primary, operationUpdate, EngineStateMismatch, codeProblem, "OLD/write snapshot mismatch", nil)
				return nil
			}))
		})
	}
}

// Commit a real surplus row only after P5 acquired its readback transaction.
// A second census snapshot would see the row and lose crossed NEW.
func TestTreeImageEntryReadbackSnapshotV1(t *testing.T) {
	f := tiPrunedInstallV1(t)
	row := fixtureRawRow{TreeSchemaV1DBIs()[3], tiMetaKey9(0, 5)[1:], []byte{0x7f}}
	arm := &Store{env: f.store.env, dbis: f.store.dbis}
	var seedErr error
	seeded := false
	tiObserveNewReadbackV1(t, f, func(site uint32) {
		if site == 1 && f.passes == 5 && !seeded {
			seeded = true
			seedErr = fixtureSeedPrefixRawRow(arm, row.dbi, row.key, row.value)
		}
	})
	mustEnvironment(t, seedErr)
	if !seeded || f.passes != 5 {
		t.Fatal(seeded, f.passes)
	}
	tiTargetDiskV1(t, f.path, f.pub.Authority, [2][]byte{}, row)
}

func tiObserveNewReadbackV1(t *testing.T, f *tiInstallV1, observe func(uint32)) {
	t.Helper()
	_, err := FixturePairReadObservation(f.store, observe, func() {
		ev, err := FixtureSelectedDamage(f.store, f.owner, SelectedDamageCommitNew, 0, nil, f.run)
		mustEnvironment(t, err)
		if ev.BeginOld != 1 || ev.BeginRead != 1 || ev.BeginWrite != 1 || ev.Commits != 1 {
			t.Fatalf("crossed transaction counts: %+v", ev)
		}
	})
	mustEnvironment(t, err)
	entryTerminalV1(t, f.store, f.owner, f.out, CommitTruthNew, UpdateStageCommitMayHaveCrossed)
	tircAssertCrossingCommitV1(t, f.store, f.out.r, CommitTruthNew, nil)
}

// The target-3 surplus rules out both images before the catalog walk, but it
// cannot replace the last-name IO with a measured inequality.
func TestTreeImageEntryReadbackCatalogCauseV1(t *testing.T) {
	f := tiPrunedInstallV1(t)
	arm := tiCatalogArmV1(t, f.store)
	tiCrossedGetV1(t, f, arm, []byte(TreeSchemaV1DBIs()[8].Name), f.store, tiMetaKey9(0x11, 3), [2][]byte{{0x7f}, nil})
}

// A surplus target is also caught by the family count. Observe the actual
// tail lookups on a crossed success so that redundancy cannot hide a skipped
// target-slot read at any of the three reached phases.
func TestTreeImageEntryTargetTailReadsV1(t *testing.T) {
	f := tiPrunedInstallV1(t)
	replay, tail := f.pub.Replay, false
	f.pub.Replay = func(r *Reader, yield func(TreeImageRecordV1) error) error {
		tail = false
		err := replay(r, yield)
		tail = true
		return err
	}
	var gets [6]int
	tiObserveNewReadbackV1(t, f, func(site uint32) {
		if site == 1 && tail {
			gets[f.passes]++
		}
	})
	const targets, names = 2, 9
	// Apart from the two target slots and nine names, authority is read
	// twice at P2 (OLD and writer), once at P4, and three times at P5.
	if want := [3]int{2 + targets + names, 1 + targets + names, 3 + targets + names}; [3]int{gets[2], gets[4], gets[5]} != want || f.passes != 5 {
		t.Fatalf("tail gets by pass: %v, want P2/P4/P5 %v (passes=%d)", gets, want, f.passes)
	}
	tiTargetDiskV1(t, f.path, f.pub.Authority, [2][]byte{})
}

// The native operation runs normally; replace only its successful return code
// in the selected readback transaction (or after drift in the final writer).
func tiCatalogFaultOverlayV1(t *testing.T, child string) {
	t.Helper()
	const file = "mdbx_cgo.go"
	raw, err := os.ReadFile(file)
	mustEnvironment(t, err)
	s := string(raw)
	const anchor = "unsigned rubin_li_calls(void)"
	const helper = `static int rubin_test_catalog_rc(const MDBX_txn *txn, unsigned site, int rc) {
 if (rc == MDBX_SUCCESS && rubin_li.gets == 0 &&
     ((rubin_li.mode == 8 && txn == rubin_li.read_txn && rubin_li.key_len == 1 && rubin_li.key[0] == 240 + site) ||
      (rubin_li.mode == 13 && txn == rubin_li.write_txn && rubin_li.drift && site == 1))) {
  rubin_li.gets++; return MDBX_EIO;
 }
 return rc;
}
`
	if strings.Count(s, anchor) != 1 {
		t.Fatal("missing fixture state")
	}
	s = strings.Replace(s, anchor, helper+anchor, 1)
	for i, site := range []struct{ fn, call string }{
		{"treeMainCount", "C.mdbx_dbi_stat(txn, main, &stat, C.size_t(unsafe.Sizeof(stat)))"},
		{"imageCatalogMainV1", "C.mdbx_dbi_open(txn, nil, C.MDBX_DB_DEFAULTS, &main)"},
		{"treeFamilyHandleV1", "C.mdbx_dbi_open(txn, (*C.char)(unsafe.Pointer(&name[0])), flags, &dbi)"},
		{"treeOpenFamily", "C.mdbx_dbi_flags_ex(txn, dbi, &persistent, &state)"},
	} {
		a := strings.Index(s, "func "+site.fn+"(")
		if a < 0 {
			t.Fatal(site.fn)
		}
		end := a + strings.Index(s[a:], "\n}")
		body := s[a:end]
		if strings.Count(body, site.call) != 1 {
			t.Fatal(site.fn, site.call)
		}
		s = s[:a] + strings.Replace(body, site.call, fmt.Sprintf("C.rubin_test_catalog_rc(txn, %d, %s)", i+1, site.call), 1) + s[end:]
	}
	tiRunOverlayChildV1(t, child, file, []byte(s), "-tags=rubin_mdbx_fixture")
}

func tiNativeOverlayV1(t *testing.T, child, anchor, site, probe string) {
	t.Helper()
	const file = "mdbx_cgo.go"
	raw, err := os.ReadFile(file)
	mustEnvironment(t, err)
	before, body, found := strings.Cut(string(raw), anchor)
	if !found || strings.Count(body, site) != 1 {
		t.Fatal("missing or ambiguous native site", anchor, site)
	}
	src := before + anchor + strings.Replace(body, site, probe, 1)
	out := tiOverlayOutputV1(t, child, file, []byte(src), "-tags=rubin_mdbx_fixture")
	if anchor != "" && bytes.Count(out, []byte("native-result-injected")) != 1 {
		t.Fatalf("expected one native observation at %s\n%s", site, out)
	}
}

func tiCrossedFaultV1(t *testing.T, child, name string) {
	t.Helper()
	const counts = "func imageFamilyCountsV1("
	switch name {
	case "authority-second":
		const old = "if (li_old_fault && rubin_li.mode != 28 && rubin_li.gets == 1)"
		const next = "if ((li_read_fault || (li_old_fault && rubin_li.mode != 28)) && rubin_li.gets == 1)"
		tiNativeOverlayV1(t, child, "", old, next)
	case "late-family-stat":
		// Supply EIO only if the earlier count already ruled out both images.
		const stat = "int(C.mdbx_dbi_stat(txn, dbi, &stat, C.size_t(unsafe.Sizeof(stat))))"
		tiNativeOverlayV1(t, child, counts, stat, `func() int {
			rc := `+stat+`
			if expectedMeta == 0 && rc == codeSuccess {
				if rank == 0 && stat.ms_entries == 10 { stat.ms_entries++ }
				if rank == 8 && !old && !next {
					println("native-result-injected")
					return codeEIO
				}
			}
			return rc
		}()`)
	case "catalog-identity":
		const site = "catalog, err := imageCatalogMatchesV1("
		tiNativeOverlayV1(t, child, counts, site, `if expectedMeta == 0 {
			println("native-result-injected")
			dbis[3], dbis[4] = dbis[4], dbis[3]
		}
		`+site)
	default:
		tiCatalogFaultOverlayV1(t, child)
	}
}

func TestTreeImageEntryCrossedNativeErrorV1(t *testing.T) {
	const child = "RUBIN_TEST_IMAGE_CATALOG_IO"
	for _, row := range []struct {
		name string
		key  byte
		gets uint32
	}{
		{"main-stat", 241, 1},
		{"main-open", 242, 1},
		{"name-open", 243, 1},
		{"name-flags", 244, 1},
		{"authority", 2, 1},
		{"authority-second", 2, 2},
		{"late-family-stat", 245, 0},
		{"catalog-identity", 246, 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			if row.name != "authority" && os.Getenv(child) != "1" {
				tiCrossedFaultV1(t, child, row.name)
				return
			}
			f := tiPrunedInstallV1(t)
			ev, err := fixtureLargeFault(f.store, 8, 0, []byte{row.key}, f.run)
			mustEnvironment(t, err)
			tiCrossedCauseV1(t, f, row.name != "catalog-identity")
			if ev.commits != 1 || ev.drift != 0 || ev.gets != row.gets {
				t.Fatal(ev)
			}
			tiTargetDiskV1(t, f.path, f.pub.Authority, [2][]byte{})
		})
	}
}

func TestTreeImageEntryWriterCensusOrderV1(t *testing.T) {
	const child = "RUBIN_TEST_IMAGE_FINAL_CENSUS"
	t.Run("new-count-before-write", func(t *testing.T) {
		f := tiPrunedInstallV1(t)
		arm := tiCatalogArmV1(t, f.store)
		var rows [7]fixtureRawRow
		for i := range rows {
			gen := uint64(9 + i)
			rows[i] = fixtureRawRow{TreeSchemaV1DBIs()[0], tircCounterKey(gen), make([]byte, 16)}
		}
		f.seedOnFirstReplay(rows[:]...)
		var ev fixtureLargeEvidence
		var obs SelectedDamageEvidence
		var faultErr, probeErr error
		reads, err := FixturePairReadObservation(f.store, nil, func() {
			obs, probeErr = FixtureSelectedDamage(f.store, f.owner, SelectedDamageProbeOnly, 0, nil, func() {
				ev, faultErr = fixtureLargeFault(arm, 34, 0, []byte(TreeSchemaV1DBIs()[8].Name), f.run)
			})
		})
		tiCensusPhaseV1(t, f, 14)
		mustEnvironment(t, errors.Join(err, probeErr, faultErr))
		if ev.gets != 0 || reads.Writes != 0 || obs.BeginWrite != 1 || obs.Commits != 0 || ev.aborts != 1 {
			t.Fatalf("ten rows before write: catalog=%+v writes=%d transactions=%+v", ev, reads.Writes, obs)
		}
		tiTargetDiskV1(t, f.path, nil, [2][]byte{}, rows[:]...)
	})
	for _, final := range []bool{false, true} {
		for _, surplus := range []bool{false, true} {
			t.Run(fmt.Sprintf("final=%t/surplus=%t", final, surplus), func(t *testing.T) {
				if final && os.Getenv(child) != "1" {
					tiCatalogFaultOverlayV1(t, child)
					return
				}
				tiWriterCensusOrderV1(t, final, surplus)
			})
		}
	}
}

func tiWriterCensusOrderV1(t *testing.T, final, surplus bool) {
	t.Helper()
	f := tiPrunedInstallV1(t)
	key := tiMetaKey9(0x11, 5)
	row := fixtureRawRow{TreeSchemaV1DBIs()[0], key, nil}
	var ev fixtureLargeEvidence
	want, stage, diag := 2, UpdateStagePrewrite, "OLD/write snapshot mismatch"
	if final {
		want, stage, diag = 4, UpdateStageWriteStartedDefinitelyPrecommit, "final update image mismatch"
		ev = tiFinalCensusFaultV1(t, f.store, key, surplus, f.run)
	} else {
		ev = tiPrewriteCensusFaultV1(t, f, &row, surplus)
	}
	entryTerminalV1(t, f.store, f.owner, f.out, CommitTruthOld, stage)
	wantGets := uint32(0)
	if surplus {
		treeNativeError(t, f.out.r.err, operationUpdate, EngineStateMismatch, codeProblem, diag, nil)
	} else {
		wantGets = 1
		treeNativeError(t, f.out.r.err, operationUpdate, EngineIO, 5, "error 5", nil)
	}
	if f.passes != want || ev.gets != wantGets || ev.commits != 0 {
		t.Fatalf("passes %d, census evidence %+v", f.passes, ev)
	}
	tiTargetDiskV1(t, f.path, nil, [2][]byte{}, row)
}

func tiPrewriteCensusFaultV1(t *testing.T, f *tiInstallV1, row *fixtureRawRow, surplus bool) fixtureLargeEvidence {
	t.Helper()
	arm := tiCatalogArmV1(t, f.store)
	if surplus {
		row.value = []byte{0x7f}
		f.seedOnFirstReplay(*row)
	}
	ev, err := fixtureLargeFault(arm, 34, 0, []byte(TreeSchemaV1DBIs()[8].Name), f.run)
	mustEnvironment(t, err)
	return ev
}

func tiFinalCensusFaultV1(t *testing.T, s *Store, key []byte, surplus bool, run func()) fixtureLargeEvidence {
	t.Helper()
	arm := &Store{env: s.env, dbis: s.dbis}
	arm.dbis[2] = s.dbis[0]
	value := []byte{0x7f}
	if !surplus {
		key = []byte{0}
		value, _, _ = tiReadBaseMeta(t, s)
	}
	var ev fixtureLargeEvidence
	_, err := fixtureTipCursor(arm, 1, 999, 0, 0, func() {
		mustEnvironment(t, fixtureTipDrift(key, value, true))
		var err error
		ev, err = fixtureLargeFault(s, 13, 0, key, run)
		mustEnvironment(t, err)
	})
	mustEnvironment(t, err)
	if ev.drift != 1 {
		t.Fatal(ev)
	}
	return ev
}

// A clean exhaustive census must remember an earlier handle mismatch even
// when all counts are correct and every later read succeeds.
func TestTreeImageCrossedCatalogIdentityV1(t *testing.T) {
	for _, installed := range []bool{false, true} {
		t.Run(fmt.Sprintf("installed=%t", installed), func(t *testing.T) {
			s, _, id := treeNativeStore(t)
			if installed {
				o := reservationOwner(t, MinReservationLimit)
				n := 0
				pub := tiFirstInstallPub(tiQualified(t, StorageProfilePrunedV1), tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &n)
				out := tircCallPublicationV1(s, o, 0, pub)
				out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
				mustEnvironment(t, out.r.err)
			}
			err := fixtureTreeOldV1(s, func(old treeOldV1) error {
				amended, ok := old.(*treeAmendedV1)
				if !ok {
					return fmt.Errorf("unexpected OLD accessor %T", old)
				}
				txn := amended.old
				handles := s.dbis
				before, after, err := imageFamilyCountsV1(txn, handles, 0)
				if err != nil {
					return err
				}
				if before == installed || after != installed {
					return fmt.Errorf("exact catalog: OLD=%t NEW=%t", before, after)
				}
				handles[3], handles[4] = handles[4], handles[3]
				before, after, err = imageFamilyCountsV1(txn, handles, 0)
				if err != nil {
					return err
				}
				if before || after {
					return fmt.Errorf("swapped catalog: OLD=%t NEW=%t", before, after)
				}
				return nil
			})
			mustEnvironment(t, err)
		})
	}
}

func TestTreeOrdinaryReaderEmptyCatalogV1(t *testing.T) {
	for _, candidate := range []bool{false, true} {
		for _, want := range []EngineClass{"", EngineIntegrity} {
			t.Run(fmt.Sprintf("candidate=%t/extra=%t", candidate, want == EngineIntegrity), func(t *testing.T) { tiReaderCatalogV1(t, candidate, want) })
		}
	}
	const child = "RUBIN_TEST_READER_GET_SHAPE"
	const get = "value := C.rubin_mdbx_get(txn, dbi, keyImage.bytes, keyImage.length)"
	for _, row := range []struct{ name, result string }{
		{"success-nil-pointer", "value.bytes, value.length = nil, 1"},
		{"notfound-pointer", "value.rc, value.length = C.MDBX_NOTFOUND, 0"},
		{"notfound-length", "value.rc, value.bytes, value.length = C.MDBX_NOTFOUND, nil, 1"},
	} {
		t.Run(row.name, func(t *testing.T) {
			if os.Getenv(child) != "1" {
				probe := get + `
				if op == operationGet && string(key) == TreeSchemaV1DBIs()[8].Name && int(value.rc) == codeSuccess && value.bytes != nil {
					println("native-result-injected")
					` + row.result + `
				}`
				tiNativeOverlayV1(t, child, "func nativeImageForV1(", get, probe)
				return
			}
			tiReaderCatalogV1(t, false, EngineLocalInvariant)
		})
	}
}

func tiReaderCatalogV1(t *testing.T, candidate bool, want EngineClass) {
	t.Helper()
	s, _, id := treeNativeStore(t)
	if want == EngineIntegrity {
		mustEnvironment(t, fixtureSeedPrefixRawRow(tiCatalogArmV1(t, s), TreeSchemaV1DBIs()[0], []byte("extra"), []byte{1}))
	}
	owner := reservationOwner(t, specRMin)
	var observed error
	var present bool
	first := s.View(func(r *Reader) error {
		if candidate {
			selection := CandidateRootParentV1{DatabaseID: id, Generation: 1, Height: 6, Parent: TreeEndpointV1{Kind: TreeEndpointAppliedV1, Height: 5, BlockHash: tdTxid(5), CumulativeChainwork: [40]byte{39: 37}}}
			observed = owner.WithCandidateRootV1(r, selection, make([]byte, 149), func(scope *CandidateRootScopeV1) error {
				return scope.WithCandidateValidationV1(4245, func(func() error) error { return scope.QualifyCurrentV1() })
			})
		} else {
			_, present, observed = r.ReadTreeAuthorityV1()
		}
		return nil // Ignore the Reader result to check View's retained failure.
	})
	called := false
	next := s.View(func(*Reader) error {
		called = true
		return nil
	})
	if present {
		t.Fatal("unexpected authority")
	}
	if want != "" {
		tiReaderTerminalV1(t, s, want, observed, first, next, called)
		return
	}
	if candidate {
		if !treeSameErrorV1(observed, ErrCandidateSourceUnavailable) {
			t.Fatalf("candidate: %v", observed)
		}
	} else {
		mustEnvironment(t, observed)
	}
	mustEnvironment(t, first)
	mustEnvironment(t, next)
	if !called {
		t.Fatal("empty Store refused next View")
	}
	tiRequireOpen(t, s)
}

func tiReaderTerminalV1(t *testing.T, s *Store, want EngineClass, observed, first, next error, called bool) {
	t.Helper()
	if want == EngineLocalInvariant {
		treeNativeError(t, observed, operationGet, EngineLocalInvariant, codeProblem, "mdbx_get returned invalid result shape", nil)
	} else {
		treeNativeIntegrity(t, observed, operationGet, nil)
	}
	if called || !sameError(first, observed) || !sameError(next, first) || s.state != storeCLOSED {
		t.Fatalf("read=%v view=%v next=%v callback=%t state=%v", observed, first, next, called, s.state)
	}
}

func TestTreeImageCrossedRangeOrderV1(t *testing.T) {
	fault := errors.New("last crossed range")
	var got []string
	ops := treeImageReadOpsV1{
		newAbsentEqual: func(_ DBI, key []byte) (bool, error) {
			got = append(got, fmt.Sprintf("target:%x", key))
			return false, nil
		},
		rangeEmpty: func(rank uint8, prefix []byte) (bool, error) {
			got = append(got, fmt.Sprintf("%d:%x", rank, prefix))
			if rank == 8 && bytes.Equal(prefix, []byte{0, 0, 0, 0, 0, 0, 0, 4}) {
				return false, fault
			}
			return true, nil
		},
	}
	empty, err := firstInstallEmptyP5V1(TreeSchemaV1DBIs()[0], ops)
	want := []string{"target:110000000000000003", "target:110000000000000004"}
	for _, rank := range []int{1, 2, 7, 8} {
		for gen := 1; gen <= 4; gen++ {
			want = append(want, fmt.Sprintf("%d:%016x", rank, gen))
		}
	}
	if empty || !sameError(err, fault) || !reflect.DeepEqual(got, want) {
		t.Fatalf("crossed empty=%t error=%v walk=%v, want %v", empty, err, got, want)
	}
}

func TestTreeImageTailInequalityV1(t *testing.T) {
	for _, installed := range []bool{false, true} {
		for miss := -1; miss < 19; miss++ {
			n := 0
			observe := func() (bool, error) { same := n != miss; n++; return same, nil }
			ops := treeImageReadOpsV1{
				oldEqual:       func(DBI, []byte) (bool, error) { return !installed && miss != 18, nil },
				newEqual:       func(DBI, []byte, []byte) (bool, error) { return installed && miss != 18, nil },
				familyCounts:   func() (bool, bool, error) { return !installed, installed, nil },
				newAbsentEqual: func(DBI, []byte) (bool, error) { return observe() },
				rangeEmpty:     func(uint8, []byte) (bool, error) { return observe() },
			}
			old, next, err := evalImageTailP5V1(nil, ops, true, true)
			mustEnvironment(t, err)
			if n != 18 || old != (miss < 0 && !installed) || next != (miss < 0 && installed) {
				t.Fatalf("installed=%t miss=%d reads=%d OLD=%t NEW=%t", installed, miss, n, old, next)
			}
		}
	}
}

func TestTreeImageFinalBindingOrderV1(t *testing.T) {
	for _, variant := range []string{"matching", "lag-only", "equal-foreign"} {
		t.Run(variant, func(t *testing.T) { tiFinalBindingOrderV1(t, variant) })
	}
}

func tiFinalBindingPairV1(t *testing.T, id [32]byte, good []TreeImageRecordV1, variant string) TreeImageRecordV1 {
	t.Helper()
	pair := good[5]
	if variant != "matching" {
		pair.Rows[1].Literal = tiPreGenesisBinding(t, id, [32]byte{1}, [32]byte{})
		if variant == "equal-foreign" {
			pair.Rows[0].Literal = bytes.Clone(pair.Rows[1].Literal)
		}
	}
	return pair
}

func tiFinalBindingOrderV1(t *testing.T, variant string) {
	s, path, id := treeNativeStore(t)
	o := reservationOwner(t, MinReservationLimit)
	k0, k1, k3 := tiReadBaseMeta(t, s)
	auth := tiQualified(t, StorageProfilePrunedV1)
	good := tiCgoStream(t, id, [32]byte{1}, [32]byte{2})
	pair := tiFinalBindingPairV1(t, id, good, variant)
	pub := tiFirstInstallPub(auth, good, nil)
	pass, gets, delta := 0, 0, -1
	var refusal error
	pub.Replay = func(_ *Reader, yield func(TreeImageRecordV1) error) error {
		pass++
		if pass != 4 {
			return tiYieldStream(good, yield)
		}
		if err := tiYieldStream(good[:5], yield); err != nil {
			return err
		}
		before := gets
		refusal = yield(pair)
		delta = gets - before
		return refusal
	}
	var out tiOutcome
	var ev SelectedDamageEvidence
	var probeErr error
	_, err := FixturePairReadObservation(s, func(site uint32) {
		if site == 1 {
			gets++
		}
	}, func() {
		ev, probeErr = FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() { out = tircCallPublicationV1(s, o, 0, pub) })
	})
	mustEnvironment(t, err)
	mustEnvironment(t, probeErr)
	if variant == "matching" {
		if delta != 2 || ev.Commits != 1 {
			t.Fatal(delta, ev)
		}
		tiAssertFirstInstallCommitted(t, s, o, path, out, pass, auth, id, [32]byte{1}, [32]byte{2}, k0, k1, k3, true)
		return
	}
	entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStageWriteStartedDefinitelyPrecommit)
	tiInvalidBatch(t, refusal)
	if pass != 4 || delta != 0 || ev.Commits != 0 || !sameError(refusal, out.r.err) {
		t.Fatal(pass, delta, ev, refusal, out.r.err)
	}
	tiVerifyReopenEmpty(t, path, id, k0, k1, k3)
}

func TestTreeImageEntryFirstCensusV1(t *testing.T) {
	for _, mode := range []uint32{0, 14, 13, 7, 3} {
		for _, site := range []string{"extra-counter", "target-binding", "outside-ranges", "changed-identity", "headers"} {
			t.Run(fmt.Sprintf("phase%d/%s", mode, site), func(t *testing.T) {
				f := tiPrunedInstallV1(t)
				rank := uint8(0)
				var key, value []byte
				switch site {
				case "extra-counter":
					key, value = tiMetaKey9(0x10, 9), make([]byte, 16)
				case "target-binding":
					key, value = tiMetaKey9(0x11, 3), tiPreGenesisBinding(t, f.id, [32]byte{1}, [32]byte{2})
				case "changed-identity":
					key, value = []byte{3}, bytes.Repeat([]byte{9}, 32)
				case "headers":
					h := [32]byte{0x93}
					rank, key, value = 3, h[:], []byte{0x7f}
				case "outside-ranges":
					rank, key, value = 2, tiMetaKey9(0, 9)[1:], []byte{0x7f}
				}
				var auth []byte
				switch {
				case mode == 0:
					treeNativeSeed(t, f.store, rank, key, value)
					ev, err := FixtureSelectedDamage(f.store, f.owner, SelectedDamageProbeOnly, 0, nil, func() {
						f.out = tircCallPublicationV1(f.store, f.owner, 1, f.pub)
					})
					entryTerminalV1(t, f.store, f.owner, f.out, CommitTruthOld, UpdateStagePrewrite)
					mustEnvironment(t, err)
					treeNativeIntegrity(t, f.out.r.err, operationUpdate, nil)
					if f.passes != 0 || ev.BeginWrite != 0 || ev.Commits != 0 || ev.OldAborts != 1 {
						t.Fatal(f.passes, ev)
					}
				case rank != 0:
					phase := mode
					if mode == 3 {
						phase = 6
					}
					auth, _ = tiCensusDriftV1(t, f, f.store, phase, rank, key)
				default:
					ev, err := fixtureImageMetaFaultV1(f.store, mode, key, value, f.run)
					entryDriftOutcomeV1(t, f.store, f.owner, f.out, mode, ev, err)
					if mode == 3 {
						auth = f.pub.Authority
					}
				}
				if mode == 13 {
					value = nil
					if site == "changed-identity" {
						value = f.id[:]
					}
				}
				var targets [2][]byte
				if site == "target-binding" {
					targets[0] = value
				}
				rows := []fixtureRawRow{{TreeSchemaV1DBIs()[rank], key, value}}
				if rank == 3 {
					rows = append(rows, fixtureRawRow{TreeSchemaV1DBIs()[2], key, nil})
				}
				tiTargetDiskV1(t, f.path, auth, targets, rows...)
			})
		}
	}
}

func entryRefuseOpenV1(t *testing.T, path string, id [32]byte) {
	t.Helper()
	r, err := OpenTreeV1(path, environmentConfig(), id)
	if r != nil {
		t.Fatal("factory accepted damaged catalog")
	}
	treeNativeIntegrity(t, err, operationOpen, nil)
}

func TestTreeImageEntryMainOriginalV1(t *testing.T) {
	for _, site := range []string{"replay", "funding", "rename"} {
		t.Run(site, func(t *testing.T) {
			s, path, id := treeNativeStore(t)
			o := reservationOwner(t, MinReservationLimit)
			if site == "rename" {
				mustEnvironment(t, fixtureImageRenameNodeV1(s))
			} else {
				mustEnvironment(t, fixtureSeedPrefixRawRow(tiCatalogArmV1(t, s), TreeSchemaV1DBIs()[0], []byte("unowned-catalog-row"), []byte{0x7f}))
			}
			hold := uint64(1)
			if site == "funding" {
				hold = LaneMaxBytes - 1
			}
			pub := tiFirstInstallPub(tiQualified(t, StorageProfilePrunedV1), tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), nil)
			replays := 0
			pub.Replay = func(*Reader, func(TreeImageRecordV1) error) error {
				replays++
				return errors.New("unexpected replay on invalid catalog")
			}
			var out tiOutcome
			var obs PairReadObservation
			var obsErr error
			ev, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() {
				obs, obsErr = FixturePairReadObservation(s, nil, func() { out = tircCallPublicationV1(s, o, hold, pub) })
			})
			entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStagePrewrite)
			treeNativeIntegrity(t, out.r.err, operationUpdate, nil)
			mustEnvironment(t, errors.Join(err, obsErr))
			// A measured wrong count on the initial read wins immediately: no name read
			// (in particular the last-name lookup) can replace that first result.
			want := uint64(4)
			if site == "rename" {
				want += 9
			}
			if obs.Gets != want {
				t.Fatalf("original gets=%d want %d", obs.Gets, want)
			}
			if replays != 0 || ev.BeginWrite != 0 || ev.Commits != 0 || ev.OldAborts != 1 {
				t.Fatal(ev)
			}
			entryRefuseOpenV1(t, path, id)
		})
	}
}

func TestTreeImageEntryAbsentDispatchV1(t *testing.T) {
	for _, site := range []string{"intact", "surplus", "bad-descriptor"} {
		damage := site != "intact"
		t.Run(site, func(t *testing.T) {
			s, _, id := treeNativeStore(t)
			o := reservationOwner(t, MinReservationLimit)
			if damage {
				mustEnvironment(t, fixtureSeedPrefixRawRow(tiCatalogArmV1(t, s), TreeSchemaV1DBIs()[0], []byte("unowned-catalog-row"), []byte{0x7f}))
			}
			replays := 0
			pub := tiFirstInstallPub(tircEncode(t, tircChunkOld()), tiCgoStream(t, id, [32]byte{1}, [32]byte{2}), &replays)
			if site == "bad-descriptor" {
				pub.RecordLimit = 0
			}
			var out tiOutcome
			ev, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() { out = tircCallPublicationV1(s, o, 1, pub) })
			if site == "surplus" {
				entryTerminalV1(t, s, o, out, CommitTruthOld, UpdateStagePrewrite)
				treeNativeIntegrity(t, out.r.err, operationUpdate, nil)
			} else {
				tiNextPlannerV1(t, s, o)
				out.r.tuple(t, CommitTruthOld, UpdateStagePrewrite, -1)
				tiInvalidBatch(t, out.r.err)
			}
			mustEnvironment(t, err)
			if replays != 0 || ev.BeginWrite != 0 || ev.Commits != 0 || ev.OldAborts != 1 {
				t.Fatal(replays, ev)
			}
		})
	}
}
