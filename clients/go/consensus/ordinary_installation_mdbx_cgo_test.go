//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"crypto/sha3"
	"errors"
	"slices"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	oipInvariant = "TERMINAL_LOCAL_INVARIANT(evidence)"
	oipIntegrity = "TERMINAL_STORE_INTEGRITY(canonical)"
	oipPrecommit = "LOCAL_PERSISTENCE_ERROR(precommit)"
	oipRecovery  = "LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact)"
	oipCapacity  = "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"
	oipIO        = "LOCAL_RESOURCE_UNAVAILABLE(storage_io)"
	oipStale     = "STALE_LOCAL_PLAN"
)

// oipView hands out one fixed inventory and records its use. With absent set the protection has no release.
type oipView struct {
	inv                                   HeaderCandidateInventory148V1
	stale, absent                         bool
	inventories, protects, held, releases int
	version                               uint64
	limits                                []uint64
}

func (v *oipView) Inventory148V1(limit uint64) HeaderCandidateInventory148V1 {
	v.inventories, v.limits = v.inventories+1, append(v.limits, limit)
	return v.inv
}

func (v *oipView) ProtectV1(version uint64) (bool, func()) {
	v.protects, v.version = v.protects+1, version
	if v.absent {
		return !v.stale, nil
	}
	v.held++
	return !v.stale, func() { v.held--; v.releases++ }
}

// oipWorld is one request over a real tree Store. The counters observe its functions.
type oipWorld struct {
	*btWorld
	pair                          *OrdinaryPairV1
	view                          *oipView
	genesis                       PublishedGenesisContextV1
	established, matched, settled int
	unmatched                     bool
	heldAtSettle                  int
}

func oipNew(t *testing.T, store *btWorld, inv HeaderCandidateInventory148V1) *oipWorld {
	t.Helper()
	w := &oipWorld{btWorld: store, view: &oipView{inv: inv}, genesis: fgContext(t, initial148Hex(t, initial148GenesisBlockHex))}
	w.pair = &OrdinaryPairV1{
		Genesis: &w.genesis, Kind: OrdinaryPairOrdinaryV1, Profile: mdbx.StorageProfilePrunedV1, Headers: w.view, Reservations: store.owner,
		Establish:             func(uint64) bool { w.established++; return true },
		Matches:               func(*HeaderCandidateInventory148V1) (int, bool) { w.matched++; return 0, !w.unmatched },
		OrdinaryPairOutcomeV1: &OrdinaryPairOutcomeV1{},
	}
	return w
}

// oipComplete is a complete inventory at version 2.
func oipComplete(tips [][32]byte, headers ...[148]byte) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateCompleteV1, Version: 2, Tips: tips, Headers: headers, Bytes: 32*uint64(len(tips)) + 148*uint64(len(headers))}
}

// oipChild makes a header on parent that meets the highest target, after seconds later than the published genesis.
func oipChild(t *testing.T, parent [32]byte, after uint64) [148]byte {
	t.Helper()
	return q148Header(t, parent, POW_LIMIT, 1_772_020_800+after, func(raw []byte) bool { return q148Meets(raw, POW_LIMIT) })
}

// initialize runs an admitted request under one operation and requires that no reservation is left.
func (w *oipWorld) initialize(t *testing.T) OrdinaryPairOutcomeV1 {
	t.Helper()
	logicalMDBXAssert(t, w.pair.AdmitV1(), "admission refused: %+v", w.pair.OrdinaryPairOutcomeV1)
	settle := func() bool {
		w.settled, w.heldAtSettle = w.settled+1, w.view.held
		return true
	}
	err := w.owner.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		w.pair.InitializeV1(w.s, account, []func() bool{settle})
		return nil
	})
	logicalMDBXAssert(t, err == nil, "operation: %v", err)
	return *w.pair.OrdinaryPairOutcomeV1
}

// holdsPair requires at the next use of the Store whether it holds a pair and whether that pair is verified.
func (w *oipWorld) holdsPair(t *testing.T, label string, present, verified bool) {
	t.Helper()
	err := w.s.View(func(r *mdbx.Reader) error {
		gotVerified := r.RequireCanonicalOwnerVerificationV1() == nil
		_, got, err := r.ReadTreeAuthorityV1()
		logicalMDBXAssert(t, got == present && gotVerified == verified, "%s: Store with present %t verified %t", label, got, gotVerified)
		return err
	})
	logicalMDBXAssert(t, err == nil, "%s: next View: %v", label, err)
}

func TestOrdinaryInstallationMDBXDispatch(t *testing.T) {
	t.Run("static order", oipStaticOrder)
	t.Run("genesis context", oipGenesisContext)
	t.Run("native projection", oipProjection)
	t.Run("accepted sets", oipAccepted)
	t.Run("refused sets", oipRefused)
}

// oipFault breaks one static input. Its index in oipFaults is its place in the order.
type oipFault struct {
	name, message string
	apply         func(*oipWorld)
}

func oipFaults() []oipFault {
	return []oipFault{
		{"context", "published genesis context commitment mismatch", func(w *oipWorld) { w.genesis.Published[297] ^= 1 }},
		{"kind", "unsupported ordinary installation request kind", func(w *oipWorld) { w.pair.Kind = 3 }},
		{"profile", "invalid ordinary installation storage profile", func(w *oipWorld) { w.pair.Profile = 0 }},
		{"owner", "missing ordinary installation reservation owner", func(w *oipWorld) { w.pair.Reservations = nil }},
	}
}

// refusedStatic requires the diagnostic with unchanged source counters.
func (w *oipWorld) refusedStatic(t *testing.T, label, message string) {
	t.Helper()
	proceed, out := w.pair.AdmitV1(), *w.pair.OrdinaryPairOutcomeV1
	logicalMDBXAssert(t, !proceed && out.Err != nil && out.Err.Error() == message, "%s: proceed %t error %v, want %q", label, proceed, out.Err, message)
	out.Err = nil
	logicalMDBXAssert(t, out == OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthOld, Index: -1, Result: oipInvariant}, "%s: outcome %+v", label, out)
	logicalMDBXAssert(t, w.established+w.matched+w.view.inventories+w.view.protects == 0, "%s: source used: %+v", label, w.view)
}

// oipUnbound is a request before its Store and its header view exist. Its owner has no capacity.
func oipUnbound(t *testing.T) *oipWorld {
	t.Helper()
	owner, err := mdbx.NewOperationReservationOwner(0)
	logicalMDBXAssert(t, err == nil, "owner without capacity: %v", err)
	w := oipNew(t, &btWorld{owner: owner}, HeaderCandidateInventory148V1{})
	w.pair.Headers = nil
	return w
}

// oipStaticOrder applies each listed fault alone, beside its successor and beside the later ones.
func oipStaticOrder(t *testing.T) {
	faults := oipFaults()
	for i, first := range faults {
		for _, end := range []int{i + 1, min(i+2, len(faults)), len(faults)} {
			w := oipUnbound(t)
			for _, fault := range faults[i:end] {
				fault.apply(w)
			}
			w.refusedStatic(t, first.name, first.message)
		}
	}
	for _, c := range []oipFault{
		{"zero kind", faults[1].message, func(w *oipWorld) { w.pair.Kind = 0 }},
		{"unknown kind", faults[1].message, func(w *oipWorld) { w.pair.Kind = 4 }},
		{"unknown profile", faults[2].message, func(w *oipWorld) { w.pair.Profile = 3 }},
		{"zero reservation owner", faults[3].message, func(w *oipWorld) { w.pair.Reservations = new(mdbx.OperationReservationOwner) }},
		{"identity alone with a wrong profile", faults[2].message, func(w *oipWorld) { w.genesis.Published, w.pair.Profile = nil, 0 }},
		{"replay intent with a wrong profile", faults[2].message, func(w *oipWorld) { w.pair.Kind, w.pair.Profile = OrdinaryPairReplayIntentV1, 0 }},
		{"replay intent without an owner", faults[3].message, func(w *oipWorld) { w.pair.Kind, w.pair.Reservations = OrdinaryPairReplayIntentV1, nil }},
	} {
		w := oipUnbound(t)
		c.apply(w)
		w.refusedStatic(t, c.name, c.message)
	}
}

func oipGenesisContext(t *testing.T) {
	const shape, commitment = "invalid published genesis context", "published genesis context commitment mismatch"
	for _, c := range []oipFault{
		{"zero chain", shape, func(w *oipWorld) { w.genesis.ChainID = [32]byte{} }},
		{"zero hash", shape, func(w *oipWorld) { w.genesis.GenesisHash = [32]byte{} }},
		{"zero identity without a publication", shape, func(w *oipWorld) { w.genesis = PublishedGenesisContextV1{} }},
		{"266 bytes", shape, func(w *oipWorld) { w.genesis.Published = w.genesis.Published[:266] }},
		{"another hash", commitment, func(w *oipWorld) {
			w.genesis.Published[147] ^= 1
			w.genesis.ChainID = sha3.Sum256(append([]byte("RUBIN-GENESIS-v1"), w.genesis.Published...))
		}},
	} {
		w := oipUnbound(t)
		c.apply(w)
		w.refusedStatic(t, c.name, c.message)
	}
	w := oipUnbound(t)
	w.genesis.Published = nil
	logicalMDBXAssert(t, w.pair.AdmitV1() && *w.pair.OrdinaryPairOutcomeV1 == OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthOld, Index: -1}, "identity alone: %+v", w.pair.OrdinaryPairOutcomeV1)
}

// oipTuple is one native tuple with the result of its projection. lone marks the tuple whose error the projection removes.
type oipTuple struct {
	name    string
	truth   mdbx.CommitTruth
	stage   mdbx.UpdateStage
	index   int
	handed  bool
	err     error
	stopped string // the recorded result of the stop
	step    string // the read class in flight
	want    string
	lone    bool
}

func oipEngine(class mdbx.EngineClass, cause error) error {
	return &mdbx.EngineError{Class: class, Operation: "update", Code: 5, Cause: cause}
}

func oipProjection(t *testing.T) {
	const old, crossed, unknown = mdbx.CommitTruthOld, mdbx.CommitTruthNew, mdbx.CommitTruthUnknown
	stop, abort := errors.New("this stop"), oipEngine(mdbx.EngineIO, nil)
	none, err := mdbx.NewOperationReservationOwner(0)
	logicalMDBXAssert(t, err == nil, "owner without capacity: %v", err)
	account := none.WithReservation(1, func() error { return nil })
	logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(account), "account refusal %v", account)
	present := mdbx.ErrTreePairAlreadyPresentV1
	for _, c := range []oipTuple{
		{name: "lone stop", truth: old, stage: 1, index: -1, err: stop, stopped: oipStale, want: oipStale, lone: true},
		{name: "lone route", truth: old, stage: 1, index: -1, err: stop, lone: true},
		{name: "stop and abort", truth: old, stage: 1, index: -1, err: errors.Join(stop, abort), stopped: oipCapacity, want: oipCapacity},
		{name: "route and abort", truth: old, stage: 1, index: -1, err: errors.Join(stop, abort), want: oipIO},
		{name: "abort around a stop", truth: old, stage: 1, index: -1, err: oipEngine(mdbx.EngineLocalInvariant, stop), stopped: oipCapacity, want: oipInvariant},
		{name: "stop of another call", truth: old, stage: 1, index: -1, err: errors.New("this stop"), stopped: oipStale, want: oipInvariant},
		{name: "account", truth: old, stage: 1, index: -1, err: account, want: oipCapacity},
		{name: "account and abort", truth: old, stage: 1, index: -1, err: errors.Join(account, abort), want: oipCapacity},
		{name: "present", truth: old, stage: 1, index: -1, err: present},
		{name: "present and abort", truth: old, stage: 1, index: -1, err: errors.Join(present, abort), want: oipIO},
		{name: "abort around present", truth: old, stage: 1, index: -1, err: oipEngine(mdbx.EngineLocalInvariant, present), want: oipInvariant},
		{name: "stop and integrity", truth: old, stage: 1, index: -1, err: errors.Join(stop, oipEngine(mdbx.EngineIntegrity, nil)), stopped: oipCapacity, want: oipIntegrity},
		{name: "capacity", truth: old, stage: 1, index: -1, handed: true, err: oipEngine(mdbx.EngineCapacity, nil), want: oipCapacity},
		{name: "integrity", truth: old, stage: 1, index: -1, err: oipEngine(mdbx.EngineIntegrity, nil), want: oipIntegrity},
		{name: "concurrency", truth: old, stage: 1, index: -1, err: oipEngine(mdbx.EngineConcurrency, nil), want: "LOCAL_RESOURCE_UNAVAILABLE(storage_concurrency)"},
		{name: "transaction", truth: old, stage: 1, index: -1, err: oipEngine(mdbx.EngineTransaction, nil), want: "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)"},
		{name: "read", truth: old, stage: 1, index: -1, err: abort, want: oipIO},
		{name: "walk read", truth: old, stage: 1, index: -1, err: abort, step: oipRecovery, want: oipRecovery},
		{name: "drift after the plan", truth: old, stage: 1, index: -1, handed: true, err: oipEngine(mdbx.EngineStateMismatch, nil), want: oipStale},
		{name: "mismatch before the plan", truth: old, stage: 1, index: -1, err: oipEngine(mdbx.EngineStateMismatch, nil), want: oipInvariant},
		{name: "foreign error", truth: old, stage: 1, index: -1, err: errors.New("foreign"), want: oipInvariant},
		{name: "OLD without an error", truth: old, stage: 1, index: -1, want: oipInvariant},
		{name: "NEW before a write", truth: crossed, stage: 1, index: -1, err: abort, want: oipInvariant},
		{name: "write failure", truth: old, stage: 2, index: -1, handed: true, err: abort, want: oipPrecommit},
		{name: "write failure with a read step", truth: old, stage: 2, index: -1, handed: true, err: abort, step: oipRecovery, want: oipPrecommit},
		{name: "write integrity", truth: old, stage: 2, index: -1, handed: true, err: errors.Join(abort, oipEngine(mdbx.EngineIntegrity, nil)), want: oipIntegrity},
		{name: "write invariant", truth: old, stage: 2, index: -1, handed: true, err: oipEngine(mdbx.EngineLocalInvariant, nil), want: oipInvariant},
		{name: "NEW at a write", truth: crossed, stage: 2, index: -1, handed: true, err: abort, want: oipInvariant},
		{name: "clean NEW", truth: crossed, stage: 3, index: -1, handed: true, want: "ACCEPTED"},
		{name: "NEW with an error", truth: crossed, stage: 3, index: -1, handed: true, err: abort, want: "TERMINAL_PERSISTENCE(new)"},
		{name: "OLD after the crossing", truth: old, stage: 3, index: -1, handed: true, err: abort, want: "TERMINAL_PERSISTENCE(old)"},
		{name: "UNKNOWN", truth: unknown, stage: 3, index: -1, handed: true, err: abort, want: "TERMINAL_PERSISTENCE(neither_or_unreadable)"},
		{name: "clean OLD after the crossing", truth: old, stage: 3, index: -1, handed: true, want: oipInvariant},
		{name: "clean UNKNOWN", truth: unknown, stage: 3, index: -1, handed: true, want: oipInvariant},
		{name: "NEW without a plan", truth: crossed, stage: 3, index: -1, want: oipInvariant},
		{name: "NEW at an index", truth: crossed, stage: 3, index: 0, handed: true, want: oipInvariant},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &OrdinaryPairV1{OrdinaryPairOutcomeV1: &OrdinaryPairOutcomeV1{Truth: c.truth, Stage: c.stage, Index: c.index, Handed: c.handed, Err: c.err}}
			p.entry.sentinel, p.entry.result, p.entry.step = stop, c.stopped, c.step
			p.projectV1()
			want := OrdinaryPairOutcomeV1{Truth: c.truth, Stage: c.stage, Index: c.index, Handed: c.handed, Err: c.err, Result: c.want}
			if c.lone {
				want.Err = nil
			}
			logicalMDBXAssert(t, *p.OrdinaryPairOutcomeV1 == want, "projection %+v, want %+v", *p.OrdinaryPairOutcomeV1, want)
		})
	}
}

// oipAccepted commits the empty set and the published genesis alone, on both profiles and with the guard held in settle.
func oipAccepted(t *testing.T) {
	for _, profile := range []mdbx.StorageProfileV1{mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1} {
		for name, singleton := range map[string]bool{"empty": false, "genesis": true} {
			t.Run(name+string('0'+rune(profile)), func(t *testing.T) {
				w := oipNew(t, rtNew(t, mdbx.TreeAuthorityV1{}), oipComplete(nil))
				if singleton {
					w.view.inv = oipComplete([][32]byte{w.genesis.GenesisHash}, [148]byte(w.genesis.Published))
				}
				w.pair.Profile = profile
				out := w.initialize(t)
				logicalMDBXAssert(t, out == OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthNew, Stage: 3, Index: -1, Handed: true, Result: "ACCEPTED"}, "accepted %+v", out)
				got := []int{w.established, w.matched, w.settled, w.heldAtSettle, w.view.inventories, w.view.protects, w.view.held, w.view.releases}
				logicalMDBXAssert(t, slices.Equal(got, []int{1, 1, 1, 1, 1, 1, 0, 1}), "uses %v", got)
				logicalMDBXAssert(t, w.view.version == 2 && slices.Equal(w.view.limits, []uint64{80_438_871}), "version %d within %v", w.view.version, w.view.limits)
				w.holdsPair(t, "committed pair", true, true)
				logicalMDBXAssert(t, rtEnvelope(t, w.btWorld).Authority.ActiveProfile == profile, "stored profile differs from %d", profile)
			})
		}
	}
}

// oipRefusal is one set or source state with its exact stop. uses are inventories, protections and releases.
type oipRefusal struct {
	name   string
	change func(*oipWorld)
	want   OrdinaryPairOutcomeV1
	uses   [3]int
}

func oipRefused(t *testing.T) {
	context := fgContext(t, initial148Hex(t, initial148GenesisBlockHex))
	genesis, root := context.GenesisHash, [148]byte(context.Published)
	h1 := oipChild(t, genesis, 1)
	h2 := oipChild(t, q148Hash(h1[:]), 2)
	foreign := oipChild(t, [32]byte{}, 3)
	hash1, hash2, hash3 := q148Hash(h1[:]), q148Hash(h2[:]), q148Hash(foreign[:])
	set := func(inv HeaderCandidateInventory148V1) func(*oipWorld) { return func(w *oipWorld) { w.view.inv = inv } }
	stop := func(result string) OrdinaryPairOutcomeV1 {
		return OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: 1, Index: -1, Result: result}
	}
	routed := stop("")
	routed.Route = OrdinaryPairFullSelectionV1
	reached := stop("")
	reached.Route = OrdinaryPairPositiveTargetV1
	reached.Target = mdbx.RecoveryTargetV1{ChainID: context.ChainID, GenesisHash: genesis, TipHash: hash1, TipHeight: 1, CumulativeChainwork: [40]byte{39: 2}}
	for _, c := range []oipRefusal{
		{"refused establishment", func(w *oipWorld) { w.pair.Establish = func(uint64) bool { w.pair.Result = oipStale; return false } }, stop(oipStale), [3]int{}},
		{"routed establishment", func(w *oipWorld) {
			w.pair.Establish = func(uint64) bool { w.pair.Route = OrdinaryPairFullSelectionV1; return false }
		}, routed, [3]int{}},
		{"incomplete", set(HeaderCandidateInventory148V1{Status: HeaderCandidateIncompleteV1, Version: 1}), stop(oipRecovery), [3]int{1, 0, 0}},
		{"above the allowance", set(HeaderCandidateInventory148V1{Status: HeaderCandidateCapacityRefusedV1, Version: 2}), stop(oipCapacity), [3]int{1, 0, 0}},
		{"wrong byte count", func(w *oipWorld) { w.view.inv.Bytes = 1 }, stop(oipInvariant), [3]int{1, 0, 0}},
		{"another set", func(w *oipWorld) { w.unmatched = true }, stop(oipInvariant), [3]int{1, 0, 0}},
		{"no release", func(w *oipWorld) { w.view.absent = true }, stop(oipInvariant), [3]int{1, 1, 0}},
		{"no release on a superseded version", func(w *oipWorld) { w.view.absent, w.view.stale = true, true }, stop(oipInvariant), [3]int{1, 1, 0}},
		{"superseded version", func(w *oipWorld) { w.view.stale = true }, stop(oipStale), [3]int{1, 1, 1}},
		{"unreachable header", set(oipComplete([][32]byte{hash2}, h2)), stop(oipRecovery), [3]int{1, 1, 1}},
		{"unknown tip", set(oipComplete([][32]byte{{0xee}})), stop(oipRecovery), [3]int{1, 1, 1}},
		{"foreign root", set(oipComplete([][32]byte{hash3}, foreign)), stop(oipInvariant), [3]int{1, 1, 1}},
		{"genesis without its tip", set(oipComplete(nil, root)), stop(oipInvariant), [3]int{1, 1, 1}},
		{"genesis tip without its header", set(oipComplete([][32]byte{genesis})), stop(oipInvariant), [3]int{1, 1, 1}},
		{"publication without its proof of work", oipUnproved, stop(oipInvariant), [3]int{1, 1, 1}},
		{"child", set(oipComplete([][32]byte{hash1}, h1)), reached, [3]int{1, 1, 1}},
		{"genesis and child", set(oipComplete([][32]byte{hash1}, root, h1)), reached, [3]int{1, 1, 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oipNew(t, rtNew(t, mdbx.TreeAuthorityV1{}), oipComplete(nil))
			c.change(w)
			out := w.initialize(t)
			logicalMDBXAssert(t, out == c.want, "outcome %+v, want %+v", out, c.want)
			got := [3]int{w.view.inventories, w.view.protects, w.view.releases}
			logicalMDBXAssert(t, got == c.uses && w.view.held == 0 && w.settled == 0, "uses %v held %d settled %d, want %v", got, w.view.held, w.settled, c.uses)
			w.holdsPair(t, "refusal", false, false)
		})
	}
}

// oipUnproved gives the publication the target 1, which its header misses, and the identity of the changed bytes.
func oipUnproved(w *oipWorld) {
	copy(w.genesis.Published[76:108], append(make([]byte, 31), 1))
	w.genesis.GenesisHash = q148Hash(w.genesis.Published[:148])
	w.genesis.ChainID = sha3.Sum256(append([]byte("RUBIN-GENESIS-v1"), w.genesis.Published...))
}
