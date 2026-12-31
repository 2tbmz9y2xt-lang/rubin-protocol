//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"context"
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/paircontrol"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

// oiFunded is the live charge inside the native callback, before the plan is copied.
const oiFunded = oiOwn + obInstallHold

func TestOrdinaryInstallationMDBXFixture(t *testing.T) {
	t.Run("installed", oiInstalled)
	t.Run("held positions", oiHeldPositions)
	t.Run("charges", oiCharges)
	t.Run("ended peers", oiEndedPeers)
	t.Run("store states", oiStoreStates)
	t.Run("native faults", oiNativeFaults)
	t.Run("combined failures", oiCombinedFailures)
	t.Run("unwound currency", oiUnwoundCurrency)
	t.Run("failed inspection", oiFailedInspection)
	t.Run("obstructed inspection", oiObstructedInspection)
	t.Run("other stamp", oiOtherStamp)
	t.Run("database beside an error", oiDatabaseBesideError)
	t.Run("failed original close", oiFailedOriginalClose)
	t.Run("interrupted steps", oiInterruptedSteps)
	t.Run("root mode before the reopening", oiReopenRootMode)
	t.Run("idle owner", oiIdleOwner)
}

func oiProfiles() map[string]mdbx.StorageProfileV1 {
	return map[string]mdbx.StorageProfileV1{"pruned": mdbx.StorageProfilePrunedV1, "archive": mdbx.StorageProfileArchiveV1}
}

func oiSets() map[string]initRecords {
	return map[string]initRecords{"empty": nil, "genesis": {initSet().root}}
}

func (w *oiWorld) live() uint64 { return mdbx.FixtureReservationLive(w.in.Reservations) }

// oiInstalled runs the installation itself. The first dependent use precedes every other look at the installed owners.
func oiInstalled(t *testing.T) {
	for name, profile := range oiProfiles() {
		for set, received := range oiSets() {
			t.Run(name+" "+set, func(t *testing.T) {
				w := oiNew(t, profile, received...)
				var atCurrency, atRelease uint64
				w.source.atCurrency = func() { atCurrency = w.live() }
				w.source.atRelease = func() { atRelease = w.live() }
				w.install(t.Context())
				if w.installed == nil {
					t.Fatalf("not installed: %+v", w.out)
				}
				stamp := oiFirstUse(t, w, profile)
				cxEqual(t, "outcome", w.out, OrdinaryInstallationOutcomeV1{
					Publication: HeaderCandidatePublication148V1{Changed: true, Version: 2, Added: hcHashes(received...), Retired: [][32]byte{}},
					Pair:        oiAccepted, Selection: &paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1},
				})
				s := w.source
				cxEqual(t, "live bytes at the currency call, at the release and on return", []uint64{atCurrency, atRelease, w.live()}, []uint64{oiFunded, oiOwn, 0})
				cxEqual(t, "producer", []any{s.protects, s.calls, s.released, s.held, s.handed == w.in.Headers, s.protected == w.in.Headers}, []any{1, 1, 1, 0, true, true})
				sample, err := w.installed.host.selected.Inspect()
				journalHeaderMust(t, err)
				cxEqual(t, "stamp", stamp, sample.RecentTxnID)
				w.again()
				host := w.installed.host
				d, err := host.close(host.headers)
				obResult(t, "last close", d, err, ordinaryBasisEntered, nil)
				obRootFree(t, "after the last close", w.in.Root, host.identity)
				w.again()
			})
		}
	}
}

// oiFirstUse reads the pair, both roles, the policy and the reopened selector in one admission and returns the stamp.
func oiFirstUse(t *testing.T, w *oiWorld, profile mdbx.StorageProfileV1) (stamp uint64) {
	t.Helper()
	host, entered := w.installed.host, 0
	root := mdbx.RootBindingV1{DatabaseID: obDatabase, CommitmentVersion: 1, ChainID: w.in.Genesis.ChainID, GenesisHash: w.in.Genesis.GenesisHash, RootDigest: sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")), Assurance: mdbx.TreeAssuranceV1{Kind: 1}}
	authority := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: profile, ActiveGenerationID: 1, NextGenerationID: 3, Phase: 1, Lifecycle: 1}, LagGenerationID: 2}
	d, err := host.admit(host.headers, func() (ordinaryBasisDisposition, error) {
		entered++
		readErr := host.selected.View(func(r *mdbx.Reader) error {
			got, present, err := r.ReadTreeAuthorityV1()
			journalHeaderMust(t, errors.Join(r.RequireCanonicalOwnerVerificationV1(), err))
			oiSameRow(t, "authority", present, got.Encode, authority.Encode)
			for generation := byte(1); generation <= 2; generation++ {
				binding, present, err := r.ReadTreeRootBindingV1(uint64(generation))
				journalHeaderMust(t, err)
				oiSameRow(t, "role", present, binding.Encode, root.Encode)
				counters, present, err := r.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{0x10, 0, 0, 0, 0, 0, 0, 0, generation})
				cxEqual(t, "counters", []any{counters, present, err}, []any{make([]byte, 16), true, nil})
			}
			return nil
		})
		record, err := w.installed.selector.store.ObserveV1()
		if err != nil || record.Selected == nil {
			t.Fatalf("selected record %+v: %v", record, err)
		}
		stamp = record.Selected.AuthoritySequence
		cxEqual(t, "selected record", record, paircontrol.RecordV1{
			Identity: paircontrol.IdentityV1{Identity: policycontrol.Identity{InstallationID: [32]byte{0x11}, ChainID: w.in.Genesis.ChainID, GenesisHash: w.in.Genesis.GenesisHash, Profile: 1}, DatabaseRoot: w.in.Root},
			Sequence: 1, Selector: 2,
			Selected: &paircontrol.PairBindingV1{Database: paircontrol.DatabaseLocationV1{Form: 2, Location: "data", DatabaseID: obDatabase}, CurrentGeneration: 1, LagGeneration: 2, AuthoritySequence: stamp},
		})
		return ordinaryBasisEntered, readErr
	})
	obResult(t, "first use", d, err, ordinaryBasisEntered, nil)
	view, err := host.policy.View()
	journalHeaderMust(t, err)
	cxEqual(t, "uses, initial policy, header version and guards", []any{entered, ordinaryBasisInitialView(&view), host.headers.VersionV1(), hcInnerOf(host.headers).guards}, []any{1, true, uint64(2), uint64(0)})
	return stamp
}

// oiSameRow compares the canonical bytes of a stored value with those of the literal.
func oiSameRow(t *testing.T, what string, present bool, got, want func() ([]byte, error)) {
	t.Helper()
	stored, err := got()
	literal, wantErr := want()
	journalHeaderMust(t, errors.Join(err, wantErr))
	cxEqual(t, what, []any{present, stored}, []any{true, literal})
}

// holds requires at one position the live charge, the held producer, the number of header guards, the held root and the
// immediate refusal of each independent host call, also with another header owner.
func (w *oiWorld) holds(at string, live, guards uint64, other *HeaderCandidateOwner148V1) {
	w.t.Helper()
	cxEqual(w.t, at+" live bytes, producer advance and guards", []any{w.live(), w.source.advance(nil), hcInnerOf(w.r.host.headers).guards}, []any{live, false, guards})
	obRootHeld(w.t, at, w.in.Root)
	obDenied(w.t, at, w.r.host, w.r.host.headers, ordinaryBasisBusy)
	obDenied(w.t, at+" with another owner", w.r.host, other, ordinaryBasisBusy)
}

func oiOther(t *testing.T, w *oiWorld) *HeaderCandidateOwner148V1 {
	t.Helper()
	other, err := NewHeaderCandidateContext148V1(obLimits(), cxLimits(), 7, w.in.Genesis.ChainID, w.in.Genesis.GenesisHash)
	journalHeaderMust(t, err)
	return other
}

// oiHeldPositions stops at each position of a successful installation. The context ends before the selection result is consumed.
func oiHeldPositions(t *testing.T) {
	for set, received := range oiSets() {
		t.Run(set, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1, received...)
			other := oiOther(t, w)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var reached []string
			w.source.atCurrency = func() { reached = append(reached, "currency"); w.holds("currency", oiFunded, 0, other) }
			w.source.atInventory = func() { reached = append(reached, "inventory"); w.holds("inventory", oiFunded, 0, other) }
			w.source.atProtect = func() { reached = append(reached, "protection"); w.holds("protection", oiFunded, 0, other) }
			w.source.atRelease = func() {
				reached = append(reached, "release")
				cxEqual(t, "guards and live bytes at the release", []any{hcInnerOf(w.r.host.headers).guards, w.live()}, []any{uint64(0), oiOwn})
				obDenied(t, "release", w.r.host, w.r.host.headers, ordinaryBasisBusy)
			}
			var evidence mdbx.SelectedDamageEvidence
			var fixtureErr error
			w.around = func(r *ordinaryInstaller, run func()) {
				evidence, fixtureErr = mdbx.FixtureSelectedDamage(r.host.selected, w.in.Reservations, mdbx.SelectedDamageProbeOnly, 0, []byte{2}, run)
			}
			w.settles(func(r *ordinaryInstaller) {
				oiSteps(oiEnding{ctx, cancel}, r, func(step string) bool {
					reached = append(reached, step)
					w.holds(step, oiOwn, 1, other)
					return true
				})
				cxEqual(t, "context after the selection", ctx.Err(), context.Canceled)
				w.holds("transfer", oiOwn, 1, other)
			})
			journalHeaderMust(t, fixtureErr)
			if w.installed == nil || w.r.selector == w.r.original {
				t.Fatalf("not installed: %+v", w.out)
			}
			oiFirstUse(t, w, mdbx.StorageProfilePrunedV1)
			cxEqual(t, "positions", reached, []string{"currency", "inventory", "protection", "inspect", "select", "close", "reopen", "transfer", "release"})
			cxEqual(t, "index pages, writers and commits", []uint64{evidence.OldPulls[2], evidence.BeginOld, evidence.BeginWrite, evidence.Commits}, []uint64{1, 1, 1, 1})
			cxEqual(t, "uses and live bytes", []any{w.source.inventories, w.source.guards, w.source.released, w.live()}, []any{1, 1, 1, uint64(0)})
			oiClosed(t, w.r.original.store)
		})
	}
}

// oiPeers holds two other operations of the same owner that leave exactly left bytes to run.
func oiPeers(t *testing.T, owner *mdbx.OperationReservationOwner, left uint64, run func()) {
	t.Helper()
	hold := func(bytes uint64, next func() error) error {
		return owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error { return a.WithReservation(bytes, next) })
	}
	journalHeaderMust(t, hold(obTree, func() error {
		return hold(obAggregate-left-obTree, func() error { run(); return nil })
	}))
	cxEqual(t, "live bytes after the peers", mdbx.FixtureReservationLive(owner), uint64(0))
}

// oiCensus runs native and returns the live bytes at its first native read.
func (w *oiWorld) oiCensus(r *ordinaryInstaller, native func()) (first uint64) {
	w.t.Helper()
	_, err := mdbx.FixturePairReadObservation(r.host.selected, func(site uint32) {
		if site == 1 && first == 0 {
			first = w.live()
		}
	}, native)
	journalHeaderMust(w.t, err)
	return first
}

// oiCharges leaves the own charge, the native grant and the plan copy one byte short and then exactly covered.
func oiCharges(t *testing.T) {
	const own, grant, all = oiOwn, oiFunded, oiFunded + 1_189
	for name, profile := range oiProfiles() {
		for _, c := range []struct {
			left, census    uint64
			handed, settled bool
			calls           int
		}{
			{own - 1, 0, false, false, 0},
			{own, own, false, false, 0},
			{grant - 1, own, false, false, 0},
			{grant, grant, true, false, 1},
			{all - 1, grant, true, false, 1},
			{all, grant, true, true, 1},
		} {
			t.Run(fmt.Sprintf("%s %d", name, c.left), func(t *testing.T) {
				w := oiNew(t, profile)
				var census uint64
				w.first = oiUntouched(t)
				w.around = func(r *ordinaryInstaller, run func()) {
					oiPeers(t, w.in.Reservations, c.left, func() { census = w.oiCensus(r, run) })
				}
				w.runs()
				cxEqual(t, "live bytes at the census", census, obAggregate-c.left+c.census)
				cxEqual(t, "currency calls and protections", []int{w.source.calls, w.source.protects, w.source.released}, []int{c.calls, c.calls, c.calls})
				if c.settled {
					if w.installed == nil {
						t.Fatalf("not installed: %+v", w.out)
					}
					oiFirstUse(t, w, profile)
					return
				}
				if !mdbx.IsOperationReservationCapacity(w.out.Err) {
					t.Fatalf("refusal %v, want the exact capacity error", w.out.Err)
				}
				w.refused("pair", oiCapacity, w.out.Err, oiOld(c.handed, oiCapacity, ""))
				w.disposed()
			})
		}
	}
}

// oiEndedPeers ends the peers between the refused own charge and the native call, which then takes its whole grant.
func oiEndedPeers(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	w.first = oiUntouched(t)
	var refused error
	var census uint64
	w.drive(func(r *ordinaryInstaller) {
		w.prepared(r)
		r.pair.Err = w.in.Reservations.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
			journalHeaderMust(t, w.in.Reservations.WithOperation(mdbx.TreeOperation, func(peer *mdbx.OperationAccount) error {
				return peer.WithReservation(obTree, func() error {
					return w.in.Reservations.WithOperation(mdbx.TreeOperation, func(second *mdbx.OperationAccount) error {
						return second.WithReservation(obAggregate-obTree-oiOwn+1, func() error {
							refused = account.WithReservation(ordinaryInstallationBytes, obNothing)
							return nil
						})
					})
				})
			}))
			census = w.oiCensus(r, func() { r.pair.InitializeV1(account, refused, func() { t.Error("settled without a charge") }) })
			return r.pair.Err
		})
	})
	cxEqual(t, "refusal and live bytes at the census", []any{mdbx.IsOperationReservationCapacity(refused), census}, []any{true, obInstallHold})
	w.refused("pair", oiCapacity, refused, oiOld(false, oiCapacity, ""))
	w.unused()
	w.disposed()
}

// oiPresent commits a pair on the prepared Store before the installation reaches it.
func oiPresent(t *testing.T, r *ordinaryInstaller) {
	t.Helper()
	journalHeaderMust(t, r.in.Reservations.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		_, _, _, _, err := r.host.selected.InitializeTreePairV1(a, r.in.Profile, r.in.Genesis.ChainID, r.in.Genesis.GenesisHash, func(*mdbx.Reader, uint64) error { return nil })
		return err
	}))
}

// oiTerminal requires that the first View returns the identical native error without a Reader, and the unselected control.
func oiTerminal(t *testing.T) func(*ordinaryInstaller) {
	return func(r *ordinaryInstaller) {
		readers := 0
		err := r.host.selected.View(func(*mdbx.Reader) error { readers++; return nil })
		obSame(t, "first View", err, r.out.Pair.Err)
		record, err := r.original.store.ObserveV1()
		cxEqual(t, "Readers, binding, selection and record", []any{readers, r.binding, r.out.Selection == nil, record, err}, []any{0, paircontrol.PairBindingV1{}, true, paircontrol.RecordV1{Identity: r.id, Selector: 1}, nil})
	}
}

// oiEngine requires one direct engine error.
func oiEngine(t *testing.T, err error, class mdbx.EngineClass, code int, cause error) {
	t.Helper()
	engine, ok := any(err).(*mdbx.EngineError)
	if !ok || engine.Class != class || engine.Code != code {
		t.Fatalf("error %v, want %s %d", err, class, code)
	}
	obSame(t, "engine cause", engine.Cause, cause)
}

// oiStoreStates meets a pair, a damaged and an unreadable authority with the own charge or the native grant refused and
// with both available. The state decides before the refusal and before any use of the source.
func oiStoreStates(t *testing.T) {
	for denied, left := range map[string]uint64{"no own charge": oiOwn - 1, "no native grant": oiOwn, "funded": oiFunded + 1_189} {
		t.Run("present "+denied, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.first = func(r *ordinaryInstaller) {
				present, verified := r.present(t)
				cxEqual(t, "pair and its earlier verification", []bool{present, verified}, []bool{true, true})
			}
			w.around = func(r *ordinaryInstaller, run func()) {
				oiPresent(t, r)
				oiPeers(t, w.in.Reservations, left, run)
			}
			w.runs()
			w.refused("pair", "", mdbx.ErrTreePairAlreadyPresentV1, oiOld(false, "", ""))
			w.unused()
			w.disposed()
		})
		t.Run("damaged "+denied, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.first = oiTerminal(t)
			w.around = func(r *ordinaryInstaller, run func()) {
				journalHeaderMust(t, mdbx.FixtureSeedRawRow(r.host.selected, 0, []byte{2}, []byte{0x7f}))
				oiPeers(t, w.in.Reservations, left, run)
			}
			w.runs()
			var engine *mdbx.EngineError
			if !errors.As(w.out.Err, &engine) || engine.Class != mdbx.EngineIntegrity {
				t.Fatalf("damage %v", w.out.Err)
			}
			w.refused("pair", "TERMINAL_STORE_INTEGRITY(canonical)", w.out.Err, oiOld(false, "TERMINAL_STORE_INTEGRITY(canonical)", ""))
			w.unused()
			w.retained(w.out.Err)
		})
		t.Run("unreadable "+denied, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.first = oiTerminal(t)
			w.around = func(r *ordinaryInstaller, run func()) {
				oiPeers(t, w.in.Reservations, left, func() {
					_, err := mdbx.FixtureSelectedDamage(r.host.selected, w.in.Reservations, mdbx.SelectedDamageGetEIO, 0, []byte{2}, run)
					journalHeaderMust(t, err)
				})
			}
			w.runs()
			oiEngine(t, w.out.Err, mdbx.EngineIO, 5, nil)
			w.refused("pair", oiIO, w.out.Err, oiOld(false, oiIO, ""))
			w.unused()
			w.retained(w.out.Err)
		})
	}
}

// oiFault is one native fault after the source was qualified, or during its walk, with its tuple.
type oiFault struct {
	name     string
	scenario mdbx.SelectedDamageScenario // zero for a drift of the row before the write
	rank     uint8
	key      []byte
	truth    mdbx.CommitTruth
	stage    mdbx.UpdateStage
	handed   bool
	class    mdbx.EngineClass
	code     int
	result   string
	readback bool
}

func oiNativeFaults(t *testing.T) {
	const old, crossed, unknown = mdbx.CommitTruthOld, mdbx.CommitTruthNew, mdbx.CommitTruthUnknown
	authority, generation := []byte{2}, []byte{0, 0, 0, 0, 0, 0, 0, 1}
	for _, c := range []oiFault{
		{"terminal page", mdbx.SelectedDamageStartupPullEIO, 2, generation, old, 1, false, mdbx.EngineIO, 5, oiRecovery, false},
		{"drift before the write", 0, 0, []byte{3}, old, 1, true, mdbx.EngineStateMismatch, -30779, oiStale, false},
		{"writer begin", mdbx.SelectedDamageWriteBeginTxnFull, 0, authority, old, 1, true, mdbx.EngineTransaction, -30788, "LOCAL_RESOURCE_UNAVAILABLE(storage_transaction)", false},
		{"first put", mdbx.SelectedDamagePutEIO, 0, authority, old, 2, true, mdbx.EngineIO, 5, "LOCAL_PERSISTENCE_ERROR(precommit)", false},
		{"commit OLD", mdbx.SelectedDamageCommitOld, 0, authority, old, 3, true, mdbx.EngineCapacity, 28, "TERMINAL_PERSISTENCE(old)", false},
		{"commit NEW", mdbx.SelectedDamageCommitNew, 0, authority, crossed, 3, true, mdbx.EngineCapacity, 28, "TERMINAL_PERSISTENCE(new)", false},
		{"commit UNKNOWN", mdbx.SelectedDamageCommitUnreadable, 0, authority, unknown, 3, true, mdbx.EngineCapacity, 28, "TERMINAL_PERSISTENCE(neither_or_unreadable)", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.first = oiTerminal(t)
			w.around = func(r *ordinaryInstaller, run func()) {
				if c.scenario == 0 {
					drift, err := mdbx.FixtureWriteSnapshotDrift(r.host.selected, c.rank, c.key, run)
					cxEqual(t, "drifted rows", []any{drift, err}, []any{uint32(1), nil})
					return
				}
				_, err := mdbx.FixtureSelectedDamage(r.host.selected, w.in.Reservations, c.scenario, c.rank, c.key, run)
				journalHeaderMust(t, err)
			}
			w.runs()
			primary := w.out.Err
			if c.stage == 3 {
				commit, ok := any(primary).(*mdbx.CommitError)
				if !ok || commit.Truth != c.truth || (commit.ReadbackCause != nil) != c.readback {
					t.Fatalf("crossed error %v", primary)
				}
				if c.readback {
					oiEngine(t, commit.ReadbackCause, mdbx.EngineIO, 5, nil)
				}
				primary = commit.Cause
			}
			oiEngine(t, primary, c.class, c.code, nil)
			w.refused("pair", c.result, w.out.Err, consensus.OrdinaryPairOutcomeV1{Truth: c.truth, Stage: c.stage, Index: -1, Handed: c.handed, Result: c.result})
			obSame(t, "native error", w.out.Pair.Err, w.out.Err)
			cxEqual(t, "producer", []int{w.source.calls, w.source.released, w.source.held}, []int{1, 1, 0})
			w.retained(w.out.Err)
			oiPolicyClosed(t, w)
		})
	}
}

// oiPolicyClosed requires that the policy Store was closed although the root is still held.
func oiPolicyClosed(t *testing.T, w *oiWorld) {
	t.Helper()
	_, err := w.r.host.policy.Begin()
	obSame(t, "policy after the cleanup", err, policycontrol.ErrClosed)
	oiClosed(t, w.r.original.store)
}

// oiCombination is one refusal that is repeated with a failed end of the native read. primary is nil for a stop of the call.
type oiCombination struct {
	name          string
	received      initRecords
	left          uint64
	present       bool
	change        func(*oiWorld)
	decision      HeaderContextDecision148V1
	handed        bool
	result, route string
	consumed      string // the result beside a consumed failure of the end
	primary       func(error) bool
}

func oiCombinedFailures(t *testing.T) {
	h, e := initSet(), errors.New("source failure")
	const plenty = oiFunded + 1_189
	present := func(err error) bool { return any(err) == any(mdbx.ErrTreePairAlreadyPresentV1) }
	for _, c := range []oiCombination{
		{name: "own charge", left: oiOwn - 1, result: oiCapacity, consumed: oiCapacity, primary: mdbx.IsOperationReservationCapacity},
		{name: "native grant", left: oiOwn, result: oiCapacity, consumed: oiCapacity, primary: mdbx.IsOperationReservationCapacity},
		{name: "plan copy", left: oiFunded, handed: true, result: oiCapacity, consumed: oiCapacity, primary: mdbx.IsOperationReservationCapacity},
		{name: "inventory allowance", received: initRecords{h.root}, left: plenty, change: func(w *oiWorld) { w.in.Candidates.MaxSnapshotBytes = 179 }, result: oiCapacity, consumed: oiCapacity},
		{name: "present without a grant", left: oiOwn, present: true, consumed: oiIO, primary: present},
		{name: "reached target", received: initRecords{h.child}, left: plenty, route: consensus.OrdinaryPairPositiveTargetV1, consumed: oiIO},
		{name: "full selection", received: initRecords{h.child, h.grand}, left: plenty, decision: HeaderContextDecision148V1{Outcome: HeaderContextNoneligible148V1}, route: consensus.OrdinaryPairFullSelectionV1, consumed: oiIO},
		{name: "stale source", left: plenty, change: func(w *oiWorld) { w.source.answer = func() (bool, error) { return false, e } }, decision: HeaderContextDecision148V1{Outcome: HeaderContextStale148V1, Cause: e}, result: oiStale, consumed: oiStale},
	} {
		for _, mode := range []uint32{0, 9, 10} {
			t.Run(fmt.Sprintf("%s mode %d", c.name, mode), func(t *testing.T) { oiCombined(t, c, mode, e) })
		}
	}
}

func oiCombined(t *testing.T, c oiCombination, mode uint32, foreign error) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1, c.received...)
	if c.change != nil {
		c.change(w)
	}
	w.first = oiTerminal(t)
	if mode == 0 {
		w.first = func(r *ordinaryInstaller) {
			present, verified := r.present(t)
			cxEqual(t, "pair and verification", []bool{present, verified}, []bool{c.present, c.present})
		}
	}
	w.around = func(r *ordinaryInstaller, run func()) {
		if c.present {
			oiPresent(t, r)
		}
		oiPeers(t, w.in.Reservations, c.left, func() {
			_, _, err := mdbx.FixtureStartupCleanup(r.host.selected, mode, false, run)
			journalHeaderMust(t, err)
		})
		if mode == 10 {
			t.Cleanup(func() { journalHeaderMust(t, mdbx.FixtureStartupRelease(r.host.selected)) })
		}
	}
	w.runs()
	want := map[uint32]string{0: c.result, 9: c.consumed, 10: oiInvariant}[mode]
	cxEqual(t, "decision", w.out.Decision, c.decision)
	native, primary := w.out.Pair.Err, w.out.Pair.Err
	switch mode {
	case 9:
		joined, ok := any(native).(interface{ Unwrap() []error })
		if !ok || len(joined.Unwrap()) != 2 {
			t.Fatalf("refusal and abort %v, want two ordered causes", native)
		}
		oiEngine(t, joined.Unwrap()[1], mdbx.EngineIO, 5, nil)
		primary = joined.Unwrap()[0]
	case 10:
		engine, ok := any(native).(*mdbx.EngineError)
		if !ok || engine.Class != mdbx.EngineLocalInvariant || engine.Code != -30416 || engine.Cause == nil {
			t.Fatalf("retained abort %v", native)
		}
		primary = engine.Cause
	}
	switch {
	case c.primary != nil:
		cxEqual(t, "primary cause", c.primary(primary), true)
	case mode == 0:
		obSame(t, "lone stop", primary, nil)
	default: // The stop of the call is neither the source failure nor a wrapper of anything.
		cxEqual(t, "stop", []any{errors.Is(primary, foreign), errors.Unwrap(primary)}, []any{false, nil})
	}
	w.refused("pair", want, native, oiOld(c.handed, want, c.route))
	if mode == 0 {
		w.disposed()
	} else {
		w.retained(native)
	}
}

// oiUnwoundCurrency leaves the currency call by a panic or Goexit. The native read has ended before the source is released.
func oiUnwoundCurrency(t *testing.T) {
	sentinel := errors.New("unwound currency")
	for _, exit := range []string{"panic", "Goexit"} {
		t.Run(exit, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.source.answer = func() (bool, error) { return true, obLeave(exit, sentinel) }
			ended, suffix := errors.New("source not released"), false
			w.source.atRelease = func() {
				ended = w.r.host.selected.View(func(*mdbx.Reader) error { return nil })
			}
			recovered, returned := obJoined(t, exit, func() {
				w.drive(func(r *ordinaryInstaller) {
					w.prepared(r)
					r.run(t.Context())
					suffix = true
				})
			})
			obExitResult(t, exit, returned, recovered, 0, nil, sentinel)
			obSame(t, "native read at the release", ended, nil)
			s, inner := w.source, hcInnerOf(w.r.host.headers)
			cxEqual(t, "suffix, protections, releases, inventories and guards", []any{suffix, s.protects, s.released, s.held, s.inventories, s.guards, inner.guards}, []any{false, 1, 1, 0, 0, 0, uint64(0)})
			cxEqual(t, "publication and first admission", []any{inner.version, inner.established, w.denied, w.entries}, []any{uint64(1), false, ordinaryBasisUnavailable, 0})
			if w.installed != nil {
				t.Fatal("installation after an unwind")
			}
			w.disposed()
		})
	}
}

// oiFailedInspection ends the inspection after a clean commit by a consumed or a retained abort, the consumed one also
// beside a failed close of the selector.
func oiFailedInspection(t *testing.T) {
	for _, c := range []struct {
		name  string
		mode  uint32
		class mdbx.EngineClass
		code  int
		close error
	}{
		{"consumed", 9, mdbx.EngineIO, 5, nil},
		{"retained", 10, mdbx.EngineLocalInvariant, -30416, nil},
		{"consumed with a failed selector close", 9, mdbx.EngineIO, 5, oiLeaves("close", "unresolved", "release")},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			var inspected error
			selected := false
			w.settles(func(r *ordinaryInstaller) {
				var sample mdbx.Inspection
				_, _, err := mdbx.FixtureStartupCleanup(r.host.selected, c.mode, false, func() { sample, inspected = r.host.selected.Inspect() })
				journalHeaderMust(t, err)
				selected = r.inspectionKept(sample, inspected)
				if c.mode == 10 {
					t.Cleanup(func() { journalHeaderMust(t, mdbx.FixtureStartupRelease(r.host.selected)) })
				}
				if c.close != nil {
					oiFailClose(r, r.original, c.close)
				}
			})
			oiEngine(t, inspected, c.class, c.code, nil)
			cxEqual(t, "continued", selected, false)
			w.refused("inspect", "", inspected, oiAccepted)
			cxEqual(t, "selection", w.out.Selection == nil, true)
			if c.close == nil {
				w.retained(inspected)
			} else {
				obCauses(t, "cleanup", ordinaryBasisEntered, w.out.Cleanup, inspected, c.close)
				obRootHeld(t, "after two failed closes", w.in.Root)
			}
			oiPolicyClosed(t, w)
		})
	}
	for _, mode := range []uint32{9, 10} {
		t.Run(fmt.Sprintf("first View mode %d", mode), func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.settles(func(r *ordinaryInstaller) {
				var sample mdbx.Inspection
				var inspected error
				_, _, err := mdbx.FixtureStartupCleanup(r.host.selected, mode, false, func() { sample, inspected = r.host.selected.Inspect() })
				readers := 0
				obSame(t, "first View", r.host.selected.View(func(*mdbx.Reader) error { readers++; return nil }), inspected)
				journalHeaderMust(t, err)
				cxEqual(t, "Readers and continuation", []any{readers, r.inspectionKept(sample, inspected)}, []any{0, false})
				if mode == 10 {
					t.Cleanup(func() { journalHeaderMust(t, mdbx.FixtureStartupRelease(r.host.selected)) })
				}
			})
		})
	}
}

// oiFailClose puts a closer in the place of one selector that closes it and then reports err.
func oiFailClose(r *ordinaryInstaller, control *ordinaryInstallationControl, err error) *obCloser {
	closer := &obCloser{first: err, during: func() { _ = control.Close() }}
	r.host.stores[slices.Index(r.host.stores, io.Closer(control))] = closer
	return closer
}

// strict opens the closed Stores separately and requires the committed pair beside the given selector state.
func (w *oiWorld) strict(selector uint8) {
	w.t.Helper()
	data, err := mdbx.OpenTreeV1(filepath.Join(w.in.Root, "data"), w.in.Database, w.in.DatabaseID)
	journalHeaderMust(w.t, err)
	present := false
	journalHeaderMust(w.t, data.View(func(r *mdbx.Reader) (err error) { _, present, err = r.ReadTreeAuthorityV1(); return err }))
	control, err := paircontrol.OpenV1(filepath.Join(w.in.Root, "selector"), w.r.id)
	journalHeaderMust(w.t, err)
	record, err := control.ObserveV1()
	journalHeaderMust(w.t, errors.Join(err, control.CloseV1(), data.Close()))
	cxEqual(w.t, "committed pair and selector", []any{present, record.Selector}, []any{true, selector})
}

// oiObstructedInspection holds a View of the unpublished Store during the inspection.
func oiObstructedInspection(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	var inspected error
	w.settles(func(r *ordinaryInstaller) {
		var sample mdbx.Inspection
		journalHeaderMust(t, r.host.selected.View(func(*mdbx.Reader) error {
			sample, inspected = r.host.selected.Inspect()
			return nil
		}))
		cxEqual(t, "continued", r.inspectionKept(sample, inspected), false)
	})
	oiEngine(t, inspected, mdbx.EngineConcurrency, -30778, nil)
	w.refused("inspect", "", inspected, oiAccepted)
	cxEqual(t, "selection", w.out.Selection == nil, true)
	w.unreopened()
	w.disposed()
	w.strict(1)
}

// oiDatabaseBesideError returns a database with a retained native read beside its error. The host keeps that same Store.
func oiDatabaseBesideError(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	var failure error
	w.drive(func(r *ordinaryInstaller) {
		oiPolicy(t, r)
		store, err := mdbx.CreateTreeV1(filepath.Join(w.in.Root, "data"), w.in.Database, w.in.DatabaseID)
		journalHeaderMust(t, err)
		_, _, err = mdbx.FixtureStartupCleanup(store, 10, false, func() { failure = store.View(func(*mdbx.Reader) error { return nil }) })
		journalHeaderMust(t, err)
		t.Cleanup(func() { journalHeaderMust(t, mdbx.FixtureStartupRelease(store)) })
		kept := r.kept("database", openOrdinaryBasisStore(r.host, &r.host.selected, func() (*mdbx.Store, error) { return store, failure }), true)
		cxEqual(t, "custody of the database", []any{kept, r.host.selected == store, len(r.host.stores), failure != nil}, []any{false, true, 2, true})
	})
	w.refused("database", "", failure, consensus.OrdinaryPairOutcomeV1{})
	w.unused()
	w.retained(failure)
	_, err := w.r.host.policy.Begin()
	obSame(t, "policy after the cleanup", err, policycontrol.ErrClosed)
}

// oiOtherStamp binds another observed stamp, then selects a pair with another stamp than the bound one.
func oiOtherStamp(t *testing.T) {
	r := &ordinaryInstaller{in: &OrdinaryInstallationRequestV1{DatabaseID: obDatabase}}
	for _, stamp := range []uint64{5, 6, 1 << 40} {
		cxEqual(t, "inspected", r.inspectionKept(mdbx.Inspection{RecentTxnID: stamp, LatterReaderTxnID: 1}, nil), true)
		cxEqual(t, "binding", r.binding, paircontrol.PairBindingV1{Database: paircontrol.DatabaseLocationV1{Form: 2, Location: "data", DatabaseID: obDatabase}, CurrentGeneration: 1, LagGeneration: 2, AuthoritySequence: stamp})
	}
	for name, failure := range map[string]error{"clean close": nil, "failed close": oiLeaves("close", "unresolved", "release")} {
		t.Run(name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			var closer *obCloser
			w.settles(func(r *ordinaryInstaller) {
				oiSteps(t.Context(), r, func(step string) bool { return step != "select" })
				other := r.binding
				if other.AuthoritySequence = 5; r.binding.AuthoritySequence == 5 {
					other.AuthoritySequence = 6
				}
				if !r.selectionKept(r.original.store.SelectFirstV1(t.Context(), r.id, other)) || !r.kept("close", r.host.closeStore(r.original), true) {
					t.Fatalf("selection of another stamp: %+v", r.out)
				}
				cxEqual(t, "agreement", r.reopenSelector(), false)
				if r.selector == nil || r.selector == r.original {
					t.Fatal("no fresh selector")
				}
				cxEqual(t, "last registered Store", r.host.stores[len(r.host.stores)-1] == io.Closer(r.selector) && len(r.host.stores) == 3, true)
				record, err := r.selector.store.ObserveV1()
				journalHeaderMust(t, err)
				cxEqual(t, "observed and required stamp", []uint64{record.Selected.AuthoritySequence, r.binding.AuthoritySequence}, []uint64{other.AuthoritySequence, r.binding.AuthoritySequence})
				if failure != nil {
					closer = oiFailClose(r, r.selector, failure)
				}
				w.holds("mismatch", oiOwn, 1, oiOther(t, w))
			})
			w.contradicted("reopen record", oiAccepted)
			cxEqual(t, "selection", *w.out.Selection, paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1})
			oiClosed(t, w.r.selector.store)
			oiPolicyClosed(t, w)
			if failure == nil {
				w.disposed()
				w.strict(2)
				return
			}
			cxEqual(t, "closes of the fresh selector", closer.closes, 1)
			w.retained(failure)
		})
	}
}

// oiFailedOriginalClose reports a failed close of the original selector. The next open is refused before its opener.
func oiFailedOriginalClose(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	failure := oiLeaves("close", "unresolved", "release")
	var closer *obCloser
	w.settles(func(r *ordinaryInstaller) {
		oiSteps(t.Context(), r, func(step string) bool { return step != "close" })
		closer = oiFailClose(r, r.original, failure)
		if r.kept("close", r.host.closeStore(closer), true) {
			r.reopenSelector()
		}
		opened := 0
		role := (*obCloser)(nil)
		err := openOrdinaryBasisStore(r.host, &role, func() (*obCloser, error) { opened++; return new(obCloser), nil })
		obSame(t, "next open", err, errOrdinaryBasisBound)
		cxEqual(t, "openers and fresh selector", []any{opened, r.selector == nil}, []any{0, true})
	})
	w.refused("close", "", failure, oiAccepted)
	cxEqual(t, "selection and closes", []any{*w.out.Selection, closer.closes, w.r.host.selected.IsOpenV1()}, []any{paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1}, 1, false})
	oiPolicyClosed(t, w)
	w.retained(failure)
}

// oiInterruptedSteps ends an installation before each later step. Both committed images alone permit no use.
func oiInterruptedSteps(t *testing.T) {
	interrupted := errors.New("interrupted")
	for step, selector := range map[string]uint8{"inspect": 1, "select": 1, "close": 2, "reopen": 2, "transfer": 2} {
		t.Run(step, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.settles(func(r *ordinaryInstaller) {
				oiSteps(t.Context(), r, func(next string) bool { return next != step })
				r.kept("interrupted", interrupted, true)
			})
			w.refused("interrupted", "", interrupted, oiAccepted)
			w.disposed()
			w.strict(selector)
		})
	}
}

// oiReopenRootMode changes only the mode of the held root after the clean close of the original selector.
func oiReopenRootMode(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	w.settles(func(r *ordinaryInstaller) {
		oiSteps(t.Context(), r, func(step string) bool {
			if step == "reopen" {
				journalHeaderMust(t, os.Chmod(w.in.Root, 0o750))
			}
			return true
		})
		identity, err := r.host.lock.DirectoryIdentityV1(w.in.Root)
		cxEqual(t, "identity of the changed root", []any{identity, err}, []any{r.host.identity, nil})
	})
	if !errors.Is(w.out.Err, errOrdinaryBasisRoot) {
		t.Fatalf("root error %v", w.out.Err)
	}
	w.refused("reopen", "", w.out.Err, oiAccepted)
	cxEqual(t, "selection", *w.out.Selection, paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1})
	w.unreopened()
	obSame(t, "cleanup", w.out.Cleanup, nil)
}

// oiIdleOwner offers another equal header owner to an installed host, then retires and closes the original one.
func oiIdleOwner(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	w.install(t.Context())
	if w.installed == nil {
		t.Fatalf("not installed: %+v", w.out)
	}
	host := w.installed.host
	obDenied(t, "another header owner", host, oiOther(t, w), ordinaryBasisWrongOrigin)
	oiFirstUse(t, w, mdbx.StorageProfilePrunedV1)
	obResult(t, "retirement", host.retire(host.headers), nil, ordinaryBasisEntered, nil)
	entered := 0
	d, err := host.admit(host.headers, obCount(&entered))
	obResult(t, "use after the retirement", d, err, ordinaryBasisUnavailable, nil)
	obResult(t, "second retirement", host.retire(host.headers), nil, ordinaryBasisUnavailable, nil)
	cxEqual(t, "entered uses", entered, 0)
	obRootHeld(t, "after the retirement", w.in.Root)
	w.again()
	d, err = host.close(host.headers)
	obResult(t, "last close", d, err, ordinaryBasisEntered, nil)
	obRootFree(t, "after the last close", w.in.Root, host.identity)
	w.again()
}
