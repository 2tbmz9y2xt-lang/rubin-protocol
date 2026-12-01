//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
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
		{name: "an Authority of 1048577 bytes", edit: func(p *TreeImagePublicationV1) { p.Tag, p.RecordLimit, p.Authority = 4, 1, oversized }},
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
	check := func(out tiOutcome) { tiInvalidBatch(t, tiDisposition(t, s, 0, false, tiReturned(t, out), true)) }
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
	s, _, _ := treeNativeStore(t)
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
		if out.returned || (mode == "panic") != (out.recovered == any(value)) || (mode == "goexit") != (out.recovered == nil) {
			t.Fatalf("unwind %v returned %v", out.recovered, out.returned)
		}
		tiAccountKept(t, out)
	case "ignored", "returned":
		if any(tiReturned(t, out)) != any(f) {
			t.Fatalf("recorded failure identity %v", out.r.err)
		}
	default:
		terminal = tiReturned(t, out)
		joined, ok := terminal.(interface{ Unwrap() []error })
		if !ok || len(joined.Unwrap()) != 2 || any(joined.Unwrap()[0]) != any(application) || any(joined.Unwrap()[1]) != any(f) {
			t.Fatalf("planner error and recorded failure order %v", terminal)
		}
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
	pub := TreeImagePublicationV1{Tag: 1, Authority: tiFirstInstallAuthority(t, nil), RecordLimit: limit, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
		replays++
		keptReader, keptYield = r, yield
		return replay(r, yield)
	}}
	var out tiOutcome
	tiReleaseRetained(t, s)
	native := tiNative(t, s, o, mode, 0, key, gets, func() {
		out = tiCall(s, o, LaneOperation, hold, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
	})
	if replays != 1 || reservationLive(o) != 0 {
		t.Fatalf("replays %d live %d", replays, reservationLive(o))
	}
	native()
	return out, keptReader, keptYield
}

func tiFirstInstallProbe(t *testing.T) {
	s, path, dbID := treeNativeStore(t)
	orig00, orig01, orig03 := tiReadBaseMeta(t, s)
	chainID, genesisHash := [32]byte{1}, [32]byte{2}
	auth := tiFirstInstallAuthority(t, nil)
	o, stream, replays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0
	var keptReader *Reader
	var keptYield func(TreeImageRecordV1) error
	pub := TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: 6, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
		replays++
		keptReader, keptYield = r, yield
		return tiYieldStream(stream, yield)
	}}
	var out tiOutcome
	evidence, err := FixtureSelectedDamage(s, o, SelectedDamageProbeOnly, 0, nil, func() {
		out = tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
	})
	mustEnvironment(t, err)
	out.wantCharged = true
	if !out.returned || out.recovered != nil {
		t.Fatalf("returned=%v recovered=%v", out.returned, out.recovered)
	}
	out.r.tuple(t, CommitTruthNew, UpdateStageCommitMayHaveCrossed, -1)
	mustEnvironment(t, out.r.err)
	tiAccountKept(t, out)
	if evidence.BeginOld != 1 || evidence.BeginWrite != 1 || evidence.BeginRead != 0 || evidence.Deletes != 0 || evidence.Commits != 1 || evidence.Faults != 0 || evidence.OldAborts != 1 || evidence.OldGets[0] != 20 {
		t.Fatalf("probe evidence %+v", evidence)
	}
	if replays != 4 || reservationLive(o) != 0 {
		t.Fatalf("probe replays %d live %d", replays, reservationLive(o))
	}
	tsExpiredReader(t, keptReader)
	tiCheckYieldExpired(t, s, o, keptYield, stream[0])
	tiCheckViewAndTree(t, s, o, auth, true)
	mustEnvironment(t, s.Close())
	tiVerifyReopenFirstInstall(t, path, auth, dbID, chainID, genesisHash, orig00, orig01, orig03)
}

func tiReplayLifecyclePass(t *testing.T, mode uint32, hold uint64) {
	s, path, dbID := treeNativeStore(t)
	orig00, orig01, orig03 := tiReadBaseMeta(t, s)
	chainID, genesisHash := [32]byte{1}, [32]byte{2}
	auth := tiFirstInstallAuthority(t, nil)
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
		if evidence.Commits != 1 || evidence.OldAborts != 1 || evidence.OldGets[0] != 20 {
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

func tiReplayLifecycleCase(t *testing.T, outcome string, mode uint32, hold uint64) {
	if outcome == "pass" {
		tiReplayLifecyclePass(t, mode, hold)
		return
	}
	s, _, dbID := treeNativeStore(t)
	o, stream := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, [32]byte{1}, [32]byte{2})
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
		panicked := outcome == "panic" || outcome == "record-panic"
		exited := outcome == "goexit" || outcome == "record-goexit"
		if out.returned || (panicked && out.recovered != value) || (exited && out.recovered != nil) {
			t.Fatalf("unwind returned=%v recovered=%v", out.returned, out.recovered)
		}
		if panicNil, ok := out.recovered.(*runtime.PanicNilError); outcome == "panic-nil" && (!ok || panicNil == nil) {
			t.Fatalf("nil panic resumed as %T %v", out.recovered, out.recovered)
		}
		tiAccountKept(t, out)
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
		if out.returned || (mode == "panic") != (out.recovered == any(value)) || (mode == "goexit") != (out.recovered == nil) {
			t.Fatalf("unwind %v returned %v", out.recovered, out.returned)
		}
		tiAccountKept(t, out)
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
	parts := tiFlattenJoin(got, nil)
	if len(parts) != len(want) {
		t.Fatalf("composed failure %v (%d parts), want %v", got, len(parts), want)
	}
	for i := range want {
		if any(parts[i]) != any(want[i]) {
			t.Fatalf("composed part %d = %v, want %v", i, parts[i], want[i])
		}
	}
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
	auth512 := tiAuthoritySized(t, 512, nil)
	chainID, genesisHash := [32]byte{11}, [32]byte{12}

	t.Run("crossing evaluation", func(t *testing.T) {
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
			{"mode 8 binding gen 2 read IO preserves unknown", 8, 0, tiMetaKey9(0x11, 2), CommitTruthUnknown, 5, true},
			{"mode 29 range walk IO preserves unknown", 29, 0, tiMetaKey9(0x10, 4), CommitTruthUnknown, 5, true},
			{"mode 23 crossed read begin IO returns unknown", 23, 0, []byte{0}, CommitTruthUnknown, 4, true},
		} {
			t.Run(row.name, func(t *testing.T) {
				s, path, dbID := treeNativeStore(t)
				orig00, orig01, orig03 := tiReadBaseMeta(t, s)
				o, recs, replays, p4Gets, p5Gets := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0, 0, 0
				pub := TreeImagePublicationV1{Tag: 1, Authority: auth512, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					replays++
					return tiYieldStream(recs, yield)
				}}
				var out tiOutcome
				var evidence fixtureLargeEvidence
				var faultErr error
				_, obsErr := FixturePairReadObservation(s, func(site uint32) {
					if site == 1 && replays == 4 {
						p4Gets++
					} else if site == 1 && replays == 5 {
						p5Gets++
					}
				}, func() {
					evidence, faultErr = fixtureLargeFault(s, row.mode, row.rank, row.key, func() {
						out = tiCall(s, o, LaneOperation, 1, func(*Reader) (TreeImagePublicationV1, error) { return pub, nil })
					})
				})
				mustEnvironment(t, obsErr)
				mustEnvironment(t, faultErr)
				out.wantCharged = true
				if !out.returned || out.recovered != nil || replays != row.wantReplays || evidence.commits != 1 {
					t.Fatalf("returned=%v recovered=%v replays=%d evidence=%+v", out.returned, out.recovered, replays, evidence)
				}
				if (row.mode == 7 || row.mode == 12) && (p4Gets != 13 || p5Gets != 27) {
					t.Fatalf("mode %d gets verify=%d readback=%d, want 13/27", row.mode, p4Gets, p5Gets)
				}
				if (row.mode == 6 || row.mode == 29) && p5Gets != 27 {
					t.Fatalf("mode %d readback gets=%d, want 27", row.mode, p5Gets)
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
					tiVerifyReopenFirstInstall(t, path, auth512, dbID, chainID, genesisHash, orig00, orig01, orig03)
				case 6:
					if evidence.drift != 1 {
						t.Fatalf("mode 6 drift=%d, want 1", evidence.drift)
					}
					reopened, openErr := OpenTreeV1(path, environmentConfig(), dbID)
					if len(row.key) == 1 {
						if reopened != nil {
							t.Fatal("mode 6 corrupted control key published a Store")
						}
						treeNativeIntegrity(t, openErr, operationOpen, errSchema)
						return
					}
					mustEnvironment(t, openErr)
					t.Cleanup(func() { _ = reopened.Close() })
					equalDrift, rawErr := FixtureRawRowEqual(reopened, 0, row.key, []byte{0x7f})
					if rawErr != nil || !equalDrift {
						t.Fatalf("reopened raw key %x = (%v, %v), want 7f", row.key, equalDrift, rawErr)
					}
				}
			})
		}
	})

	t.Run("section drift", func(t *testing.T) {
		gen4Canonical := append(tiMetaKey9(0, 4)[1:], bytes.Repeat([]byte{0x44}, 32)...)
		for _, row := range []struct {
			name      string
			mode      uint32
			rank      uint8
			key       []byte
			wantStage UpdateStage
			wantDiag  string
		}{
			{"mode 14 counter gen 1", 14, 0, tiMetaKey9(0x10, 1), UpdateStagePrewrite, "OLD/write snapshot mismatch"},
			{"mode 14 rank 1 gen 3", 14, 1, tdUTXOKey(3, [32]byte{0xaa}, 7), UpdateStagePrewrite, "OLD/write snapshot mismatch"},
			{"mode 14 rank 7 gen 1", 14, 7, tiMetaKey9(0, 1)[1:], UpdateStagePrewrite, "OLD/write snapshot mismatch"},
			{"mode 13 meta 0x01", 13, 0, []byte{1}, UpdateStageWriteStartedDefinitelyPrecommit, "final update image mismatch"},
			{"mode 13 rank 2 gen 4", 13, 2, gen4Canonical, UpdateStageWriteStartedDefinitelyPrecommit, "final update image mismatch"},
			{"mode 13 rank 8 gen 2", 13, 8, append(tiMetaKey9(0, 2)[1:], 1), UpdateStageWriteStartedDefinitelyPrecommit, "final update image mismatch"},
		} {
			t.Run(row.name, func(t *testing.T) {
				s, path, dbID := treeNativeStore(t)
				orig00, orig01, orig03 := tiReadBaseMeta(t, s)
				o, recs := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash)
				pub := TreeImagePublicationV1{Tag: 1, Authority: auth512, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
					return tiYieldStream(recs, yield)
				}}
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
					treeNativeIntegrity(t, openErr, operationOpen, nil)
					return
				}
				tiVerifyReopenEmpty(t, path, dbID, orig00, orig01, orig03)
			})
		}
	})

	t.Run("mode 28 confirms zero preflight target read", func(t *testing.T) {
		s, path, dbID := treeNativeStore(t)
		orig00, orig01, orig03 := tiReadBaseMeta(t, s)
		o := reservationFilled(t, 136999)
		baseLive := specRMin - 136999
		recs, replays := tiCgoStream(t, dbID, chainID, genesisHash), 0
		pub := TreeImagePublicationV1{Tag: 1, Authority: auth512, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			replays++
			return tiYieldStream(recs, yield)
		}}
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
		mustEnvironment(t, s.Close())
		tiVerifyReopenEmpty(t, path, dbID, orig00, orig01, orig03)
	})

	t.Run("mode 1 preflight kind4 read IO consumes Store", func(t *testing.T) {
		s, path, dbID := treeNativeStore(t)
		orig00, orig01, orig03 := tiReadBaseMeta(t, s)
		o, recs, replays := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash), 0
		pub := TreeImagePublicationV1{Tag: 1, Authority: auth512, RecordLimit: 6, Replay: func(_ *Reader, yield func(TreeImageRecordV1) error) error {
			replays++
			return tiYieldStream(recs, yield)
		}}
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
}

func tiSectionLifecycle(t *testing.T) {
	var cells []tiLifecycleCell
	appModes := []string{"error", "typed-nil", "wrapped", "panic", "panic-nil", "goexit"}
	cleanModes := append(append([]string(nil), appModes...), "recorded-panic", "recorded-goexit", "record", "bound", "incomplete")
	abortModes := append(append([]string(nil), appModes...), "recorded-goexit")
	for _, pass := range []int{2, 3, 4} {
		for _, out := range cleanModes {
			cells = append(cells, tiLifecycleCell{pass, out, 0, 1})
		}
		for _, mode := range []uint32{9, 10} {
			for _, out := range abortModes {
				cells = append(cells, tiLifecycleCell{pass, out, mode, 1})
			}
		}
		for _, out := range []string{"panic", "goexit"} {
			cells = append(cells, tiLifecycleCell{pass, out, 2, 1})
		}
	}
	readbackApps := append(append([]string(nil), appModes...), "recorded-goexit", "record", "bound", "incomplete")
	for _, mode := range []uint32{12, 16, 15, 19} {
		for _, out := range readbackApps {
			cells = append(cells, tiLifecycleCell{5, out, mode, 1})
		}
	}
	cells = append(cells,
		tiLifecycleCell{3, "panic", 0, 0},
		tiLifecycleCell{3, "error", 9, 0},
		tiLifecycleCell{4, "goexit", 10, 0},
		tiLifecycleCell{5, "goexit", 12, 0},
		tiLifecycleCell{5, "panic", 16, 0},
		tiLifecycleCell{5, "error", 15, 0},
	)
	for _, c := range cells {
		t.Run(fmt.Sprintf("pass%d/%s/mode%d/hold%d", c.pass, c.outcome, c.mode, c.hold), func(t *testing.T) {
			tiRunSectionLifecycleCell(t, c)
		})
	}
}

func tiRecordBadDerivation(t *testing.T, r *Reader, dbID [32]byte) error {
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
	var reqErr error
	mustEnvironment(t, oTree.WithOperation(TreeOperation, func(treeAcc *OperationAccount) error {
		_, reqErr = r.DeriveTreeRootV1(treeAcc, req)
		return nil
	}))
	treeNativeIntegrity(t, reqErr, operationUpdate, nil)
	if reservationLive(oTree) != 0 {
		t.Fatalf("derive tree reservation leaked %d", reservationLive(oTree))
	}
	return reqErr
}

func tiRunSectionLifecycleCell(t *testing.T, c tiLifecycleCell) {
	s, path, dbID := treeNativeStore(t)
	orig00, orig01, orig03 := tiReadBaseMeta(t, s)
	chainID, genesisHash := [32]byte{1}, [32]byte{2}
	auth := tiFirstInstallAuthority(t, nil)
	o, stream := reservationOwner(t, MinReservationLimit), tiCgoStream(t, dbID, chainID, genesisHash)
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
	replays, preExitCalls, postCalls := 0, uint32(0), uint32(0)
	var keptReader *Reader
	var keptYield func(TreeImageRecordV1) error
	var yieldErr, recordedErr error
	pub := TreeImagePublicationV1{Tag: 1, Authority: auth, RecordLimit: 6, Replay: func(r *Reader, yield func(TreeImageRecordV1) error) error {
		replays++
		keptReader, keptYield = r, yield
		if replays < c.pass {
			return tiYieldStream(stream, yield)
		}
		if c.pass == 3 || c.outcome == "bound" || c.outcome == "incomplete" {
			n := len(stream)
			if c.pass == 3 && c.outcome != "bound" {
				n = 4
			} else if c.outcome == "incomplete" {
				n = 5
			}
			for i := 0; i < n; i++ {
				if err := yield(stream[i]); err != nil {
					yieldErr = err
					return err
				}
			}
			switch c.outcome {
			case "bound":
				yieldErr = yield(stream[0])
				return yieldErr
			case "incomplete":
				return nil
			case "record":
				bad := stream[0]
				bad.Kind = 0
				yieldErr = yield(bad)
				return yieldErr
			}
		}
		switch c.outcome {
		case "record":
			bad := stream[0]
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
			recordedErr = tiRecordBadDerivation(t, r, dbID)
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

func tiVerifyLifecycleUnwindAndState(t *testing.T, c tiLifecycleCell, s *Store, o *OperationReservationOwner, out tiOutcome, value *int, appErr, recordedErr, yieldErr error, evidence fixtureLargeEvidence, preExitCalls, postCalls uint32) {
	t.Helper()
	unwound := c.outcome == "panic" || c.outcome == "panic-nil" || c.outcome == "goexit" || c.outcome == "recorded-panic" || c.outcome == "recorded-goexit"
	if unwound {
		if out.returned {
			t.Fatal("unwind call returned normally")
		}
		if (c.outcome == "panic" || c.outcome == "recorded-panic") && out.recovered != value {
			t.Fatalf("panic recovered=%v, want %v", out.recovered, value)
		}
		if (c.outcome == "goexit" || c.outcome == "recorded-goexit") && out.recovered != nil {
			t.Fatalf("goexit recovered=%v", out.recovered)
		}
		if panicNil, ok := out.recovered.(*runtime.PanicNilError); c.outcome == "panic-nil" && (!ok || panicNil == nil) {
			t.Fatalf("nil panic resumed as %T", out.recovered)
		}
		tiAccountKept(t, out)
	}
	primary, hasPrimary := tiExpectedPrimary(c, appErr, recordedErr, yieldErr)
	if c.pass < 5 {
		wantStage := UpdateStagePrewrite
		if c.pass >= 3 {
			wantStage = UpdateStageWriteStartedDefinitelyPrecommit
		}
		if evidence.commits != 0 {
			t.Fatalf("unexpected commit count %d", evidence.commits)
		}
		if !unwound {
			got := out.r.err
			if !out.returned || out.recovered != nil {
				t.Fatalf("returned=%v recovered=%v", out.returned, out.recovered)
			}
			out.r.tuple(t, CommitTruthOld, wantStage, -1)
			tiAccountKept(t, out)
			if c.mode == 0 && c.outcome == "bound" {
				treeNativeError(t, got, operationUpdate, EngineCapacity, -30417, "Update Batch exceeds bound", nil)
			} else if c.mode == 0 && (c.outcome == "incomplete" || c.outcome == "record") {
				tiInvalidBatch(t, got)
			}
		}
		tiVerifyPrecommitDisposition(t, c, s, o, out.r.err, unwound, primary, hasPrimary)
		return
	}
	if evidence.commits != 1 {
		t.Fatalf("crossing commits=%d, want 1", evidence.commits)
	}
	if c.mode == 12 && c.outcome == "goexit" {
		if postCalls-preExitCalls != 3 || evidence.aborts != 1 {
			t.Fatalf("crossing goexit calls delta=%d (want 3) aborts=%d", postCalls-preExitCalls, evidence.aborts)
		}
	}
	var errToCheck error
	if !unwound {
		if !out.returned || out.recovered != nil {
			t.Fatalf("returned=%v recovered=%v", out.returned, out.recovered)
		}
		out.r.tuple(t, CommitTruthUnknown, UpdateStageCommitMayHaveCrossed, -1)
		tiAccountKept(t, out)
		errToCheck = out.r.err
	} else {
		errToCheck = s.terminal
	}
	tiVerifyCrossingLifecycleError(t, c, s, o, errToCheck, primary, hasPrimary)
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

func tiCheckRetainedAbortPart(t *testing.T, s *Store, err error) {
	t.Helper()
	if s.txn == nil {
		t.Fatal("retained handle nil")
	}
	engine := requireEnvironmentError(t, err, EngineLocalInvariant, operationAbort, -30416, expectedNativeDiagnostic(-30416))
	if !engine.ReopenRequired || engine.Cause != nil {
		t.Fatalf("retained abort identity %+v", engine)
	}
}

func tiVerifyPrecommitDisposition(t *testing.T, c tiLifecycleCell, s *Store, o *OperationReservationOwner, returnedErr error, unwound bool, primary error, hasPrimary bool) {
	t.Helper()
	err := returnedErr
	if unwound {
		err = s.terminal
	}
	if c.mode == 0 && !hasPrimary {
		if s.state != storeOPEN || s.terminal != nil {
			t.Fatalf("clean unwind state=%s terminal=%v", s.state, s.terminal)
		}
		tiCheckViewAndTree(t, s, o, nil, false)
		mustEnvironment(t, s.Close())
		return
	}
	wantState := storeCLOSED
	if c.mode == 10 || c.mode == 2 {
		wantState = storePOISONEDTHREAD
	}
	if s.state != wantState || any(s.terminal) != any(err) || s.terminalTruth != CommitTruthOld {
		t.Fatalf("state=%s (want %s) terminal=%v err=%v truth=%d", s.state, wantState, s.terminal, err, s.terminalTruth)
	}
	parts := tiFlattenJoin(err, nil)
	wantParts := 1
	if c.mode != 0 && hasPrimary {
		wantParts = 2
	}
	if len(parts) != wantParts {
		t.Fatalf("mode %d parts=%d want %d (%v)", c.mode, len(parts), wantParts, err)
	}
	if hasPrimary {
		tiCheckOutcomePart(t, c.outcome, parts[0], primary)
	}
	switch c.mode {
	case 9:
		treeNativeError(t, parts[wantParts-1], operationAbort, EngineIO, 5, "error 5", nil)
	case 10, 2:
		tiCheckRetainedAbortPart(t, s, parts[wantParts-1])
	}
	retained := s.state == storePOISONEDTHREAD
	tiTerminal(t, s, o, c.hold, CommitTruthOld, err)
	if retained {
		mustEnvironment(t, fixtureLargeRelease(s))
	}
}

func tiVerifyCrossingLifecycleError(t *testing.T, c tiLifecycleCell, s *Store, o *OperationReservationOwner, err, primary error, hasPrimary bool) {
	t.Helper()
	wantState := storeCLOSED
	if c.mode == 15 || c.mode == 19 {
		wantState = storePOISONEDTHREAD
	}
	if s.state != wantState || any(s.terminal) != any(err) || s.terminalTruth != CommitTruthUnknown {
		t.Fatalf("state=%s (want %s) terminal=%v err=%v truth=%d", s.state, wantState, s.terminal, err, s.terminalTruth)
	}
	ce, ok := any(err).(*CommitError)
	if !ok || ce.Truth != CommitTruthUnknown {
		t.Fatalf("crossing terminal=%T %v", err, err)
	}
	treeNativeError(t, ce.Cause, operationUpdate, EngineCapacity, 28, expectedNativeDiagnostic(28), nil)
	if c.mode == 12 {
		if !hasPrimary && ce.ReadbackCause != nil {
			t.Fatalf("mode 12 unwind ReadbackCause=%v", ce.ReadbackCause)
		} else if hasPrimary {
			tiCheckOutcomePart(t, c.outcome, ce.ReadbackCause, primary)
		}
	} else {
		parts := tiFlattenJoin(ce.ReadbackCause, nil)
		wantParts := 1
		if hasPrimary {
			wantParts = 2
			tiCheckOutcomePart(t, c.outcome, parts[0], primary)
		}
		if len(parts) != wantParts {
			t.Fatalf("mode %d ReadbackCause parts=%d want %d (%v)", c.mode, len(parts), wantParts, ce.ReadbackCause)
		}
		if c.mode == 16 {
			treeNativeError(t, parts[wantParts-1], operationAbort, EngineIO, 5, "error 5", nil)
		} else {
			tiCheckRetainedAbortPart(t, s, parts[wantParts-1])
		}
	}
	retained := s.state == storePOISONEDTHREAD
	tiTerminal(t, s, o, c.hold, CommitTruthUnknown, err)
	if retained {
		mustEnvironment(t, fixtureLargeRelease(s))
	}
}
