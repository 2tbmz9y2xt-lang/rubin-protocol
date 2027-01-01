//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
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
	t.Run("refused charge", oiRefusedCharge)
	t.Run("changed root beside an abort", oiRootBesideAbort)
	t.Run("store states", oiStoreStates)
	t.Run("native faults", oiNativeFaults)
	t.Run("combined failures", oiCombinedFailures)
	t.Run("unwound installation", oiUnwoundInstallation)
	t.Run("failed inspection", oiFailedInspection)
	t.Run("obstructed inspection", oiObstructedInspection)
	t.Run("other stamp", oiOtherStamp)
	t.Run("database beside an error", oiDatabaseBesideError)
	t.Run("failed original close", oiFailedOriginalClose)
	t.Run("interrupted steps", oiInterruptedSteps)
	t.Run("idle owner", oiIdleOwner)
}

func oiProfiles() map[string]mdbx.StorageProfileV1 {
	return map[string]mdbx.StorageProfileV1{"pruned": mdbx.StorageProfilePrunedV1, "archive": mdbx.StorageProfileArchiveV1}
}

func oiSets() map[string]initRecords {
	return map[string]initRecords{"empty": nil, "genesis": {initSet().root}}
}

func (w *oiWorld) live() uint64 { return mdbx.FixtureReservationLive(w.in.Reservations) }

// charged returns the live bytes at the moments of the next run, which it fills.
func (w *oiWorld) charged() map[string]uint64 {
	seen := map[string]uint64{}
	w.moment = func(at string) { seen[at] = w.live() }
	return seen
}

// oiCharged is the own charge at these moments: held from the creations to the end of the work and gone before the final close.
func oiCharged() map[string]uint64 {
	return map[string]uint64{"created": oiOwn, "worked": oiOwn, "left": 0}
}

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
				w.succeeded()
				stamp := oiFirstUse(t, w, profile)
				cxEqual(t, "outcome", w.out, OrdinaryInstallationOutcomeV1{
					Publication: oiPublished(received...),
					Pair:        oiAccepted, Selection: &paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1},
				})
				cxEqual(t, "live bytes at the currency call, at the release and on return", []uint64{atCurrency, atRelease, w.live()}, []uint64{oiFunded, oiOwn, 0})
				s := w.source
				cxEqual(t, "producer", []any{s.protects, s.calls, s.released, s.held, s.handed == w.in.Headers, s.protected == w.in.Headers}, []any{1, 1, 1, 0, true, true})
				sample, err := w.installed.host.selected.Inspect()
				journalHeaderMust(t, err)
				cxEqual(t, "stamp", stamp, sample.RecentTxnID)
				journalHeaderMust(t, w.in.Reservations.WithReservation(obLane, obNothing)) // The next operation gets a whole lane.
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
			cxEqual(t, "authority", []any{present, got}, []any{true, authority})
			for generation := byte(1); generation <= 2; generation++ {
				binding, present, err := r.ReadTreeRootBindingV1(uint64(generation))
				journalHeaderMust(t, err)
				cxEqual(t, "role", []any{present, binding}, []any{true, root})
				counters, present, err := r.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{0x10, 0, 0, 0, 0, 0, 0, 0, generation})
				cxEqual(t, "counters", []any{counters, present, err}, []any{make([]byte, 16), true, nil})
			}
			return nil
		})
		record, err := (*paircontrol.Store)(w.installed.selector).ObserveV1()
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

// holds requires at one position the live charge, the held producer, the header guards, the held root and a busy host.
func (w *oiWorld) holds(at string, live, guards uint64, other *HeaderCandidateOwner148V1) {
	w.t.Helper()
	cxEqual(w.t, at+" live bytes, producer advance and guards", []any{w.live(), w.source.advance(nil), hcInnerOf(w.r.host.headers).guards}, []any{live, false, guards})
	obRootHeld(w.t, at, w.in.Root)
	obDenied(w.t, at, w.r.host, w.r.host.headers, ordinaryBasisBusy)
	obDenied(w.t, at+" with another owner", w.r.host, other, ordinaryBasisBusy)
}

// watched holds the listed positions of a run and returns them as they were reached: the currency call, the inventory, the header
// guard, right before and right after the real later steps, and the release of the producer. The writes of the pair are held too.
func (w *oiWorld) watched() *[]string {
	w.t.Helper()
	other, reached := oiOther(w.t, w), new([]string)
	hold := func(at string, live, guards uint64) {
		*reached = append(*reached, at)
		w.holds(at, live, guards, other)
	}
	w.source.atCurrency = func() { hold("currency", oiFunded, 0) }
	w.source.atInventory = func() { hold("inventory", oiFunded, 0) }
	w.source.atProtect = func() { hold("protection", oiFunded, 0) }
	var released []any // compared after the run, so that a use without the producer fails first
	w.source.atRelease = func() {
		*reached = append(*reached, "release")
		released = []any{hcInnerOf(w.r.host.headers).guards, w.source.unguarded, w.live()}
		obRootHeld(w.t, "release", w.in.Root)
		obDenied(w.t, "release", w.r.host, w.r.host.headers, ordinaryBasisBusy)
		obDenied(w.t, "release with another owner", w.r.host, other, ordinaryBasisBusy)
	}
	w.around = func(r *ordinaryInstaller, run func()) {
		writes := 0
		_, err := mdbx.FixturePairReadObservation(r.host.selected, func(site uint32) {
			if site == 3 {
				writes++
				w.holds("native write", oiFunded+1_189, 1, other)
			}
		}, run)
		journalHeaderMust(w.t, err)
		cxEqual(w.t, "native writes", writes, 5)
		cxEqual(w.t, "guards, released guards and live bytes at the release", released, []any{uint64(0), 1, oiOwn})
	}
	for _, name := range oiLater {
		hook := w.at[name]
		if hook == nil {
			hook = func(_ *ordinaryInstaller, step func() bool) bool { return step() }
		}
		w.at[name] = func(r *ordinaryInstaller, step func() bool) bool {
			hold(name, oiOwn, 1)
			kept := hook(r, step)
			w.holds("after "+name, oiOwn, 1, other)
			return kept
		}
	}
	return reached
}

func oiOther(t *testing.T, w *oiWorld) *HeaderCandidateOwner148V1 {
	t.Helper()
	other, err := NewHeaderCandidateContext148V1(obLimits(), cxLimits(), 7, w.in.Genesis.ChainID, w.in.Genesis.GenesisHash)
	journalHeaderMust(t, err)
	return other
}

// oiHeldPositions observes the listed positions of a successful run and its first inventory on both profiles.
func oiHeldPositions(t *testing.T) {
	for name, profile := range oiProfiles() {
		for set, received := range oiSets() {
			t.Run(name+" "+set, func(t *testing.T) {
				w := oiNew(t, profile, received...)
				reached := w.watched()
				var evidence mdbx.SelectedDamageEvidence
				var fixtureErr error
				native := w.around
				w.around = func(r *ordinaryInstaller, run func()) {
					evidence, fixtureErr = mdbx.FixtureSelectedDamage(r.host.selected, w.in.Reservations, mdbx.SelectedDamageProbeOnly, 0, []byte{2}, func() { native(r, run) })
				}
				seen := w.charged()
				w.runs()
				journalHeaderMust(t, fixtureErr)
				w.succeeded()
				cxEqual(t, "live bytes at the moments of the run", seen, oiCharged())
				cxEqual(t, "fresh selector", w.r.selector != w.r.original, true)
				oiFirstUse(t, w, profile)
				cxEqual(t, "positions", *reached, []string{"currency", "inventory", "protection", "inspect", "select", "close", "reopen", "release"})
				// The one read after the writer is that of the inspection.
				cxEqual(t, "index pages, reads before, writers, commits and reads after", []uint64{evidence.OldPulls[2], evidence.BeginOld, evidence.BeginWrite, evidence.Commits, evidence.BeginRead}, []uint64{1, 1, 1, 1, 1})
				cxEqual(t, "uses and releases", []int{w.source.inventories, w.source.guards, w.source.unguarded, w.source.released}, []int{1, 1, 1, 1})
				cxEqual(t, "allowance and live bytes", []any{w.source.limits, w.live()}, []any{[]uint64{80_438_871}, uint64(0)})
				hcInvExact(t, "first inventory", w.source.first, received, received, uint64(180*len(received)))
				cxEqual(t, "version of the first inventory", w.source.first.Version, uint64(2))
				oiClosed(t, (*paircontrol.Store)(w.r.original))
			})
		}
	}
}

// oiPeers holds two other operations of the same owner that leave exactly left further bytes to run.
func oiPeers(t *testing.T, owner *mdbx.OperationReservationOwner, left uint64, run func()) {
	t.Helper()
	live := mdbx.FixtureReservationLive(owner)
	hold := func(bytes uint64, next func() error) error {
		return owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error { return a.WithReservation(bytes, next) })
	}
	journalHeaderMust(t, hold(obTree, func() error {
		return hold(obAggregate-live-left-obTree, func() error { run(); return nil })
	}))
	cxEqual(t, "live bytes after the peers", mdbx.FixtureReservationLive(owner), live)
}

// oiCensus runs native and returns the live bytes at its first native read with the counts of its native transactions.
func (w *oiWorld) oiCensus(r *ordinaryInstaller, native func()) (first uint64, evidence mdbx.SelectedDamageEvidence) {
	w.t.Helper()
	var evidenceErr error
	_, err := mdbx.FixturePairReadObservation(r.host.selected, func(site uint32) {
		if site == 1 && first == 0 {
			first = w.live()
		}
	}, func() {
		evidence, evidenceErr = mdbx.FixtureSelectedDamage(r.host.selected, w.in.Reservations, mdbx.SelectedDamageProbeOnly, 0, []byte{2}, native)
	})
	journalHeaderMust(w.t, errors.Join(err, evidenceErr))
	return first, evidence
}

// oiOneCall requires the one read transaction of a single native call without a writer: the census reads the four control rows.
func oiOneCall(t *testing.T, evidence mdbx.SelectedDamageEvidence) {
	t.Helper()
	cxEqual(t, "reads before, writers, commits, reads after and control rows", []uint64{evidence.BeginOld, evidence.BeginWrite, evidence.Commits, evidence.BeginRead, evidence.OldGets[0]}, []uint64{1, 0, 0, 0, 4})
}

// oiCharges covers the own charge exactly and leaves the native grant and the plan copy one byte short and then exactly covered.
func oiCharges(t *testing.T) {
	const own, grant, all = oiOwn, oiFunded, oiFunded + 1_189
	for name, profile := range oiProfiles() {
		for _, c := range []struct {
			left, census    uint64
			handed, settled bool
			calls           int
		}{
			{own, own, false, false, 0},
			{grant - 1, own, false, false, 0},
			{grant, grant, true, false, 1},
			{all - 1, grant, true, false, 1},
			{all, grant, true, true, 1},
		} {
			t.Run(fmt.Sprintf("%s %d", name, c.left), func(t *testing.T) {
				w := oiNew(t, profile)
				var census uint64
				var evidence mdbx.SelectedDamageEvidence
				w.first = oiUntouched(t, false)
				w.around = func(r *ordinaryInstaller, run func()) { census, evidence = w.oiCensus(r, run) }
				oiPeers(t, w.in.Reservations, c.left, w.runs)
				cxEqual(t, "live bytes at the census", census, obAggregate-c.left+c.census)
				cxEqual(t, "currency calls and protections", []int{w.source.calls, w.source.protects, w.source.released}, []int{c.calls, c.calls, c.calls})
				if c.settled {
					w.succeeded()
					oiFirstUse(t, w, profile)
					cxEqual(t, "writers and commits", []uint64{evidence.BeginOld, evidence.BeginWrite, evidence.Commits}, []uint64{1, 1, 1})
					return
				}
				oiOneCall(t, evidence)
				if !mdbx.IsOperationReservationCapacity(w.out.Err) {
					t.Fatalf("refusal %v, want the exact capacity error", w.out.Err)
				}
				w.refused("pair", oiCapacity, w.out.Err, oiOld(c.handed, oiCapacity, ""))
				w.disposed()
			})
		}
	}
}

// oiRefusedCharge installs below the least limit and then with one byte too little for the own charge. The same request succeeds
// once there is room.
func oiRefusedCharge(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	refused := func() {
		w.install(t.Context())
		if err := w.uncreated(oiCapacity, ""); !mdbx.IsOperationReservationCapacity(err) {
			t.Fatalf("refusal %v, want the exact capacity error", err)
		}
	}
	owner := w.in.Reservations
	below, err := mdbx.NewOperationReservationOwner(obAggregate - 1)
	journalHeaderMust(t, err)
	w.in.Reservations = below
	refused()
	w.in.Reservations = owner
	oiPeers(t, owner, oiOwn-1, refused)
	w.install(t.Context())
	w.succeeded()
}

// oiRootBesideAbort changes the root during the currency call and fails the end of the native read too.
func oiRootBesideAbort(t *testing.T) {
	for name, c := range oiRootChanges(t) {
		t.Run(name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.first = oiTerminal(t)
			var want error
			w.source.atCurrency = func() {
				c.change(w.in.Root)
				want = w.r.host.checkRoot()
			}
			w.around = func(r *ordinaryInstaller, run func()) { oiEnding(t, r.host.selected, 9, run) }
			w.runs()
			oiRootError(t, w.out.Err, want, c.is)
			joined, ok := any(w.out.Pair.Err).(interface{ Unwrap() []error })
			if !ok || len(joined.Unwrap()) != 2 || errors.Is(w.out.Pair.Err, c.is) {
				t.Fatalf("root error %v beside native error %v", w.out.Err, w.out.Pair.Err)
			}
			oiEngine(t, joined.Unwrap()[1], mdbx.EngineIO, 5, nil)
			w.refused("pair", c.result, w.out.Err, oiOld(false, c.result, ""))
			obSame(t, "cleanup", w.out.Cleanup, w.out.Pair.Err)
		})
	}
}

// oiEnding runs run with a failure of the given mode at the end of its native read. A retained read is released after the test.
func oiEnding(t *testing.T, store *mdbx.Store, mode uint32, run func()) {
	t.Helper()
	_, _, err := mdbx.FixtureStartupCleanup(store, mode, false, run)
	journalHeaderMust(t, err)
	if mode == 10 {
		t.Cleanup(func() { journalHeaderMust(t, mdbx.FixtureStartupRelease(store)) })
	}
}

// aborted requires that the taken header guard and the producer are still held when the native read ends.
func (w *oiWorld) aborted(r *ordinaryInstaller, run func()) {
	ends := 0
	_, err := mdbx.FixturePairReadObservation(r.host.selected, func(site uint32) {
		if site == 4 {
			ends++
			cxEqual(w.t, "guards and producer at the end of the native read", []any{hcInnerOf(r.host.headers).guards, w.source.held}, []any{uint64(w.source.guards), w.source.protects})
		}
	}, run)
	journalHeaderMust(w.t, err)
	cxEqual(w.t, "ends of the native read", ends, 1)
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
		record, err := (*paircontrol.Store)(r.original).ObserveV1()
		cxEqual(t, "Readers", readers, 0)
		cxEqual(t, "binding and selection", []any{r.binding, r.out.Selection == nil}, []any{paircontrol.PairBindingV1{}, true})
		cxEqual(t, "selector record", []any{record, err}, []any{paircontrol.RecordV1{Identity: r.id, Selector: 1}, nil})
	}
}

func oiEngine(t *testing.T, err error, class mdbx.EngineClass, code int, cause error) {
	t.Helper()
	engine, ok := any(err).(*mdbx.EngineError)
	if !ok || engine.Class != class || engine.Code != code {
		t.Fatalf("error %v, want %s %d", err, class, code)
	}
	obSame(t, "engine cause", engine.Cause, cause)
}

// oiStoreStates meets a pair and an unusable authority at two charges. The state decides before the refusal and any source use.
func oiStoreStates(t *testing.T) {
	for denied, left := range map[string]uint64{"no native grant": 0, "funded": obInstallHold + 1_189} {
		t.Run("present "+denied, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.first = oiUntouched(t, true)
			w.around = func(r *ordinaryInstaller, run func()) {
				oiPresent(t, r)
				oiPeers(t, w.in.Reservations, left, run)
			}
			w.runs()
			w.refused("pair", "", mdbx.ErrTreePairAlreadyPresentV1, oiOld(false, "", ""))
			w.unused()
			w.strict(1)
		})
		t.Run("damaged "+denied, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.first = oiTerminal(t)
			w.around = func(r *ordinaryInstaller, run func()) {
				journalHeaderMust(t, mdbx.FixtureSeedRawRow(r.host.selected, 0, []byte{2}, []byte{0x7f}))
				oiPeers(t, w.in.Reservations, left, run)
			}
			w.runs()
			engine, ok := any(w.out.Err).(*mdbx.EngineError)
			if !ok || engine.Class != mdbx.EngineIntegrity {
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
	h, authority, generation := initSet(), []byte{2}, []byte{0, 0, 0, 0, 0, 0, 0, 1}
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
			received := initRecords{h.root}
			if !c.handed { // An ignored page error would then reach the child as the target.
				received = append(received, h.child)
			}
			w := oiNew(t, mdbx.StorageProfilePrunedV1, received...)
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
	oiClosed(t, (*paircontrol.Store)(w.r.original))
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
	const plenty = obInstallHold + 1_189
	present := func(err error) bool { return any(err) == any(mdbx.ErrTreePairAlreadyPresentV1) }
	for _, c := range []oiCombination{
		{name: "native grant", result: oiCapacity, consumed: oiCapacity, primary: mdbx.IsOperationReservationCapacity},
		{name: "native grant before a superseded source", change: func(w *oiWorld) {
			cxEqual(w.t, "advance", w.source.advance(initRecords{h.child}), true)
		}, result: oiCapacity, consumed: oiCapacity, primary: mdbx.IsOperationReservationCapacity},
		{name: "plan copy", left: obInstallHold, handed: true, result: oiCapacity, consumed: oiCapacity, primary: mdbx.IsOperationReservationCapacity},
		{name: "inventory allowance", received: initRecords{h.root}, left: plenty, change: func(w *oiWorld) { w.in.Candidates.MaxSnapshotBytes = 179 }, result: oiCapacity, consumed: oiCapacity},
		{name: "list above its share", received: initRecords{h.root}, left: plenty, change: func(w *oiWorld) { oiRoom(w, 295_732) }, result: oiCapacity, consumed: oiCapacity},
		{name: "present without a grant", present: true, consumed: oiIO, primary: present},
		{name: "reached target", received: initRecords{h.child}, left: plenty, route: consensus.OrdinaryPairPositiveTargetV1, consumed: oiIO},
		{name: "full selection", received: initRecords{h.child, h.grand}, left: plenty, decision: HeaderContextDecision148V1{Outcome: HeaderContextNoneligible148V1}, route: consensus.OrdinaryPairFullSelectionV1, consumed: oiIO},
		{name: "stale source", left: plenty, change: func(w *oiWorld) { w.source.answer = func() (bool, error) { return false, e } }, decision: HeaderContextDecision148V1{Outcome: HeaderContextStale148V1, Cause: e}, result: oiStale, consumed: oiStale},
		{name: "superseded version", left: plenty, change: oiLaterVersion, result: oiStale, consumed: oiStale},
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
		w.first = oiUntouched(t, c.present)
	}
	w.source.atRelease = func() {
		cxEqual(t, "guards at the release of the producer", hcInnerOf(w.r.host.headers).guards, uint64(0))
	}
	w.around = func(r *ordinaryInstaller, run func()) {
		if c.present {
			oiPresent(t, r)
		}
		oiPeers(t, w.in.Reservations, c.left, func() { oiEnding(t, r.host.selected, mode, func() { w.aborted(r, run) }) })
	}
	seen := w.charged()
	w.runs()
	cxEqual(t, "live bytes at the moments of the run", seen, oiCharged())
	cxEqual(t, "decision", w.out.Decision, c.decision)
	want, native, primary := c.result, w.out.Pair.Err, w.out.Pair.Err
	switch mode {
	case 9:
		want = c.consumed
		joined, ok := any(native).(interface{ Unwrap() []error })
		if !ok || len(joined.Unwrap()) != 2 {
			t.Fatalf("refusal and abort %v, want two ordered causes", native)
		}
		oiEngine(t, joined.Unwrap()[1], mdbx.EngineIO, 5, nil)
		primary = joined.Unwrap()[0]
	case 10:
		want = oiInvariant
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
	if c.left < obInstallHold {
		w.unused()
	}
	if mode == 0 {
		w.disposed()
	} else {
		w.retained(native)
	}
}

// oiUnwoundInstallation leaves an installation by a panic or Goexit at the currency call, at the selection and from the release. After
// the currency call and the selection the third word of a name is how the release then ends, which does not replace the earlier exit.
func oiUnwoundInstallation(t *testing.T) {
	ends := []string{"success", "panic", "Goexit"}
	for at, laters := range map[string][]string{"currency": ends, "selection": ends, "release": ends[:1]} {
		for _, later := range laters {
			for _, exit := range []string{"panic", "Goexit"} {
				name := at + " " + exit + " " + later
				t.Run(name, func(t *testing.T) { oiUnwound(t, at, exit, later, false) })
				t.Run(name+" with its owners", func(t *testing.T) { oiUnwound(t, at, exit, later, true) })
			}
		}
	}
}

// oiUnwound runs the installation itself or, with owners set, its real steps on owners that the test can read afterwards.
func oiUnwound(t *testing.T, at, exit, later string, owners bool) {
	sentinel := errors.New("unwound installation")
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	var guards []uint64
	leave := func(name string) error {
		if name != at {
			return nil
		}
		if owners {
			guards = append(guards, hcInnerOf(w.r.host.headers).guards)
		}
		return obLeave(exit, sentinel)
	}
	w.source.answer = func() (bool, error) { return true, leave("currency") }
	w.ctx = oiAsked{t.Context(), func() error { return leave("selection") }}
	ended := errors.New("producer not released")
	w.source.atRelease = func() {
		if owners { // The native call has ended.
			ended = w.r.host.selected.View(func(*mdbx.Reader) error { return nil })
		}
		_ = leave("release")
		_ = obLeave(later, errors.New("exit of the release"))
	}
	seen := w.charged()
	recovered, returned := obJoined(t, exit, func() {
		if owners {
			w.runs()
		} else {
			w.install(w.ctx)
		}
	})
	obExitResult(t, exit, returned, recovered, 0, nil, sentinel)
	cxEqual(t, "producer", []int{w.source.protects, w.source.calls, w.source.released, w.source.held}, []int{1, 1, 1, 0})
	cxEqual(t, "live bytes and installation", []any{w.live(), w.installed == nil}, []any{uint64(0), true})
	w.free("after the unwind")
	w.again()
	if !owners {
		return
	}
	cxEqual(t, "live bytes at the moments of the run", seen, oiCharged())
	obSame(t, "native read at the release", ended, nil)
	inner := hcInnerOf(w.r.host.headers)
	want := map[string][]any{
		"currency":  {[]uint64{0}, 0, 0, false, uint64(1)},
		"selection": {[]uint64{1}, 1, 1, true, uint64(2)},
		"release":   {[]uint64{0}, 1, 1, true, uint64(2)},
	}
	cxEqual(t, "guards at the exit, released guards, inventories and publication", []any{guards, w.source.unguarded, w.source.inventories, inner.established, inner.version}, want[at])
	cxEqual(t, "guards after the exit and first admission", []any{inner.guards, w.denied, w.entries}, []any{uint64(0), ordinaryBasisUnavailable, 0})
	obSame(t, "cleanup", w.out.Cleanup, nil)
	oiPolicyClosed(t, w)
	cxEqual(t, "open database", w.r.host.selected.IsOpenV1(), false)
}

// oiFailedInspection fails the end of the inspection, also beside a failed close of the selector and before a first View.
func oiFailedInspection(t *testing.T) {
	for _, c := range []struct {
		name  string
		mode  uint32
		class mdbx.EngineClass
		code  int
		close error
		view  bool
	}{
		{"consumed", 9, mdbx.EngineIO, 5, nil, false},
		{"retained", 10, mdbx.EngineLocalInvariant, -30416, nil, false},
		{"consumed with a failed selector close", 9, mdbx.EngineIO, 5, oiLeaves("close", "unresolved", "release"), false},
		{"first View mode 9", 9, mdbx.EngineIO, 5, nil, true},
		{"first View mode 10", 10, mdbx.EngineLocalInvariant, -30416, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			readers, view := 0, error(nil)
			w.at = map[string]oiHook{"inspect": func(r *ordinaryInstaller, step func() bool) (kept bool) {
				oiEnding(t, r.host.selected, c.mode, func() { kept = step() })
				if c.view {
					view = r.host.selected.View(func(*mdbx.Reader) error { readers++; return nil })
				}
				if c.close != nil {
					w.failClose(r, r.original, c.close)
				}
				return kept
			}}
			w.runs()
			inspected := w.out.Err
			oiEngine(t, inspected, c.class, c.code, nil)
			if c.view {
				obSame(t, "first View", view, inspected)
			}
			cxEqual(t, "Readers", readers, 0)
			w.entered("inspect")
			w.refused("inspect", "", inspected, oiAccepted)
			if c.close == nil {
				w.retained(inspected)
			} else {
				obCauses(t, "cleanup", ordinaryBasisEntered, w.out.Cleanup, inspected, c.close)
				obRootHeld(t, "after two failed closes", w.in.Root)
			}
			oiPolicyClosed(t, w)
		})
	}
}

// failClose puts a closer in the place of one selector that closes it and then reports err. Its close is a moment of the run.
func (w *oiWorld) failClose(r *ordinaryInstaller, control *ordinaryInstallationControl, err error) *obCloser {
	closer := &obCloser{first: err, during: func() {
		w.moment("closing")
		_ = control.Close()
	}}
	r.host.stores[slices.Index(r.host.stores, io.Closer(control))] = closer
	return closer
}

// oiObstructedInspection holds a View of the unpublished Store during the inspection.
func oiObstructedInspection(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	w.at = map[string]oiHook{"inspect": func(r *ordinaryInstaller, step func() bool) (kept bool) {
		journalHeaderMust(t, r.host.selected.View(func(*mdbx.Reader) error { kept = step(); return nil }))
		return kept
	}}
	w.runs()
	inspected := w.out.Err
	oiEngine(t, inspected, mdbx.EngineConcurrency, -30778, nil)
	w.entered("inspect")
	w.refused("inspect", "", inspected, oiAccepted)
	w.unreopened()
	w.strict(1)
}

// oiDatabaseBesideError returns a database with a retained native read beside its error. The host keeps that same Store.
func oiDatabaseBesideError(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	var failure error
	w.drive(func(r *ordinaryInstaller) bool {
		oiPolicy(t, r)
		store, err := mdbx.CreateTreeV1(filepath.Join(w.in.Root, "data"), w.in.Database, w.in.DatabaseID)
		journalHeaderMust(t, err)
		oiEnding(t, store, 10, func() { failure = store.View(func(*mdbx.Reader) error { return nil }) })
		kept := r.kept("database", openOrdinaryBasisStore(r.host, &r.host.selected, func() (*mdbx.Store, error) { return store, failure }), true)
		cxEqual(t, "custody of the database", []any{kept, r.host.selected == store, len(r.host.stores), failure != nil}, []any{false, true, 2, true})
		return kept
	})
	w.refused("database", "", failure, oiUncalled)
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
			var observed, chosen uint64
			w.at = map[string]oiHook{
				"select": func(r *ordinaryInstaller, _ func() bool) bool {
					sample, err := r.host.selected.Inspect()
					journalHeaderMust(t, err)
					observed = sample.RecentTxnID
					other := r.binding
					other.AuthoritySequence = 5
					if observed == 5 {
						other.AuthoritySequence = 6
					}
					chosen = other.AuthoritySequence
					return r.selectionKept((*paircontrol.Store)(r.original).SelectFirstV1(t.Context(), r.id, other))
				},
				"reopen": func(r *ordinaryInstaller, step func() bool) bool {
					agreed := step()
					if r.selector == nil || r.selector == r.original {
						t.Fatal("no fresh selector")
					}
					cxEqual(t, "last registered Store", r.host.stores[len(r.host.stores)-1] == io.Closer(r.selector) && len(r.host.stores) == 3, true)
					record, err := (*paircontrol.Store)(r.selector).ObserveV1()
					journalHeaderMust(t, err)
					cxEqual(t, "observed and required stamp", []uint64{record.Selected.AuthoritySequence, r.binding.AuthoritySequence}, []uint64{chosen, observed})
					if failure != nil {
						closer = w.failClose(r, r.selector, failure)
					}
					return agreed
				},
			}
			reached, seen, charged := w.watched(), w.charged(), oiCharged()
			if failure != nil {
				charged["closing"] = 0
			}
			w.runs()
			cxEqual(t, "positions", *reached, []string{"currency", "inventory", "protection", "inspect", "select", "close", "reopen", "release"})
			cxEqual(t, "live bytes at the moments of the run", seen, charged)
			cxEqual(t, "released guard and producer", []int{w.source.unguarded, w.source.released, w.source.held}, []int{1, 1, 0})
			w.contradicted("reopen record", oiAccepted)
			oiClosed(t, (*paircontrol.Store)(w.r.selector))
			oiPolicyClosed(t, w)
			if failure == nil {
				w.strict(2)
				return
			}
			cxEqual(t, "closes of the fresh selector", closer.closes, 1)
			w.retained(failure)
		})
	}
}

func oiFailedOriginalClose(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	failure := oiLeaves("close", "unresolved", "release")
	var closer *obCloser
	w.at = map[string]oiHook{"close": func(r *ordinaryInstaller, _ func() bool) bool {
		closer = w.failClose(r, r.original, failure)
		return r.kept("close", r.host.closeStore(closer), true)
	}}
	w.runs()
	w.entered("inspect", "select", "close")
	w.unreopened()
	w.refused("close", "", failure, oiAccepted)
	cxEqual(t, "selection and closes", []any{*w.out.Selection, closer.closes, w.r.host.selected.IsOpenV1()}, []any{paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1}, 1, false})
	oiPolicyClosed(t, w)
	w.retained(failure)
}

// oiInterruptedSteps ends an installation right before one of its later steps. Both committed images alone transfer nothing.
func oiInterruptedSteps(t *testing.T) {
	interrupted := errors.New("interrupted")
	for step, selector := range map[string]uint8{"inspect": 1, "select": 1, "close": 2, "reopen": 2} {
		t.Run(step, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.at = map[string]oiHook{step: func(r *ordinaryInstaller, _ func() bool) bool { return r.kept("interrupted", interrupted, true) }}
			w.runs()
			w.refused("interrupted", "", interrupted, oiAccepted)
			w.entered(oiLater[:slices.Index(oiLater, step)+1]...)
			w.strict(selector)
		})
	}
}

// oiIdleOwner offers another equal header owner to an installed host, then retires and closes the original one.
func oiIdleOwner(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	w.install(t.Context())
	w.succeeded()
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
