//go:build cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/filelock"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/paircontrol"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

const (
	oiInvariant = "TERMINAL_LOCAL_INVARIANT(evidence)"
	oiRecovery  = "LOCAL_RESOURCE_UNAVAILABLE(recovery_artifact)"
	oiCapacity  = "LOCAL_RESOURCE_UNAVAILABLE(storage_capacity)"
	oiIO        = "LOCAL_RESOURCE_UNAVAILABLE(storage_io)"
	oiStale     = "STALE_LOCAL_PLAN"
	oiOwn       = uint64(211_848)
)

// oiSource is one producer with its own state. It refuses to advance while it is held. The hook of the release runs after the hold.
type oiSource struct {
	id                     [32]byte
	complete               bool
	received               initRecords
	revision               uint64
	bare                   bool                  // a protection without a release
	other                  *OrdinaryHeaders148V1 // the read that is protected instead of the handed one
	held, released         int
	protects, calls        int
	protected, handed      *OrdinaryHeaders148V1
	answer                 func() (bool, error)
	atCurrency, atRelease  func()
	inventories, guards    int
	unguarded              int                                     // released header guards
	unreleased             bool                                    // a header guard without a release, which ends at once
	first                  consensus.HeaderCandidateInventory148V1 // the last inventory as the header owner returned it
	alter                  func(*consensus.HeaderCandidateInventory148V1)
	atInventory, atProtect func()
}

func (s *oiSource) ProtectV1(o *OrdinaryHeaders148V1) (*OrdinaryHeaders148V1, func()) {
	s.protects, s.protected = s.protects+1, o
	if s.bare {
		return o, nil
	}
	s.held++
	release := func() {
		s.held, s.released = s.held-1, s.released+1
		s.atRelease()
	}
	if s.other != nil {
		return s.other, release
	}
	return o, release
}

func (s *oiSource) CurrentV1(o *OrdinaryHeaders148V1) (bool, error) {
	s.calls, s.handed = s.calls+1, o
	s.atCurrency()
	if s.answer != nil {
		return s.answer()
	}
	return o.Revision == s.revision && o.Source == s.id && o.Complete == s.complete && slices.EqualFunc(o.Received, s.received, initSameRecord), nil
}

func (s *oiSource) advance(received initRecords) bool {
	if s.held != 0 {
		return false
	}
	s.received, s.revision = received, s.revision+1
	return true
}

func (s *oiSource) observe() *OrdinaryHeaders148V1 {
	return &OrdinaryHeaders148V1{Source: s.id, Revision: s.revision, Complete: s.complete, Received: s.received, Producer: s}
}

// oiView passes the header owner of a host through and records its uses in the source.
type oiView struct {
	*HeaderCandidateOwner148V1
	source *oiSource
}

func (v *oiView) Inventory148V1(limit uint64) consensus.HeaderCandidateInventory148V1 {
	v.source.inventories++
	v.source.atInventory()
	inv := v.HeaderCandidateOwner148V1.Inventory148V1(limit)
	v.source.first = inv
	v.source.first.Tips, v.source.first.Headers = slices.Clone(inv.Tips), slices.Clone(inv.Headers)
	if v.source.alter != nil {
		v.source.alter(&inv)
	}
	return inv
}

func (v *oiView) ProtectV1(version uint64) (bool, func()) {
	v.source.guards++
	v.source.atProtect()
	current, release := v.HeaderCandidateOwner148V1.ProtectV1(version)
	if v.source.unreleased {
		release()
		return current, nil
	}
	return current, func() { v.source.unguarded++; release() }
}

// oiHook runs in place of one later step and may call it.
type oiHook func(r *ordinaryInstaller, step func() bool) bool

// oiLater names the later steps in the order in which an installation lists them.
var oiLater = []string{"inspect", "select", "close", "reopen", "decision"}

// oiWorld is one request with its source. denied and entries are the first admission after an unsettled one.
type oiWorld struct {
	t         *testing.T
	in        OrdinaryInstallationRequestV1
	source    *oiSource
	r         *ordinaryInstaller
	account   *mdbx.OperationAccount           // of the run
	first     func(*ordinaryInstaller)         // runs after that admission and before the final close
	moment    func(string)                     // runs when the Stores are created, when the work has ended and before the final close
	around    func(*ordinaryInstaller, func()) // runs the native step
	at        map[string]oiHook                // replaces a later step by a hook that is handed the real one
	reached   []string                         // the later steps that were entered
	ctx       context.Context                  // of the run
	denied    ordinaryBasisDisposition
	entries   int
	installed *OrdinaryInstallationV1
	out       OrdinaryInstallationOutcomeV1
}

func oiNew(t *testing.T, profile mdbx.StorageProfileV1, received ...HeaderCandidateRecord148V1) *oiWorld {
	t.Helper()
	parent := filepath.Join(t.TempDir(), "parent")
	journalHeaderMust(t, os.Mkdir(parent, 0o700))
	nothing := func() {}
	source := &oiSource{
		id: [32]byte{8}, complete: true, received: received, revision: 1,
		atCurrency: nothing, atRelease: nothing, atInventory: nothing, atProtect: nothing,
	}
	w := &oiWorld{
		t: t, ctx: t.Context(), source: source, at: map[string]oiHook{},
		first:  func(*ordinaryInstaller) {},
		moment: func(string) {},
		around: func(_ *ordinaryInstaller, run func()) { run() },
	}
	owner, err := mdbx.NewOperationReservationOwner(obAggregate)
	journalHeaderMust(t, err)
	w.in = OrdinaryInstallationRequestV1{
		Root: filepath.Join(parent, "installation"), InstallationID: [32]byte{0x11}, DatabaseID: obDatabase, Provenance: [32]byte{9},
		Genesis: consensus.PublishedGenesisContextV1{ChainID: decodeHexToBytes32(initChain), GenesisHash: decodeHexToBytes32(initHash), Published: initPublished()},
		Kind:    consensus.OrdinaryPairOrdinaryV1, Profile: profile, Database: obConfig(), Candidates: obLimits(), Contexts: cxLimits(), Incarnation: 7,
		Headers: w.source.observe(), Reservations: owner,
	}
	t.Cleanup(func() {
		if w.installed != nil {
			_, _ = w.installed.host.close(w.installed.host.headers)
		} else if w.r != nil && w.r.host != nil {
			_ = w.r.host.lock.Release()
		}
	})
	return w
}

func (w *oiWorld) install(ctx context.Context) {
	w.t.Helper()
	w.installed, w.out = InstallOrdinaryMDBX(ctx, w.in)
}

// drive runs work under the real admission and disposal, so that a test can reach the owners between them. It proves nothing
// about the order of the installation itself, which the tests of InstallOrdinaryMDBX observe.
func (w *oiWorld) drive(work func(*ordinaryInstaller) bool) {
	w.t.Helper()
	r := &ordinaryInstaller{in: &w.in, release: func() {}}
	w.r = r
	defer func() {
		if r.host == nil {
			w.t.Errorf("root: %+v", r.out) // A test may run this on another goroutine.
			return
		}
		w.moment("left")
		defer func() { w.installed, w.out = r.finish() }() // also after a failure of the next lines
		if !r.settled {
			w.denied, _ = r.host.admit(r.host.headers, obCount(&w.entries))
			w.first(r)
		}
	}()
	if r.valid() {
		r.install(func(account *mdbx.OperationAccount) bool {
			w.account = account
			defer w.moment("worked") // inside the admission, on an unwind too
			return work(r)
		})
	}
}

// prepared creates the owners, records the uses of the header view, hooks the listed later steps and reports whether it did.
func (w *oiWorld) prepared(r *ordinaryInstaller) bool {
	w.t.Helper()
	created := r.prepare(w.ctx)
	w.moment("created")
	if !created || len(r.later) != len(oiLater) {
		w.t.Errorf("preparation with %d later steps: %+v", len(r.later), r.out)
		return false
	}
	r.pair.Headers = &oiView{r.host.headers, w.source}
	for i, name := range oiLater {
		step := r.later[i]
		r.later[i] = func() bool {
			w.reached = append(w.reached, name)
			if hook := w.at[name]; hook != nil {
				return hook(r, step)
			}
			return step()
		}
	}
	return true
}

// runs drives the owners through the real native step and the listed later steps with their hooks.
func (w *oiWorld) runs() {
	w.t.Helper()
	w.drive(func(r *ordinaryInstaller) (settled bool) {
		if w.prepared(r) {
			w.around(r, func() { settled = r.run(w.account) })
		}
		return settled
	})
}

var oiAccepted = consensus.OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthNew, Stage: 3, Index: -1, Handed: true, Result: "ACCEPTED"}

// oiUncalled is the outcome of an admitted request before the native call.
var oiUncalled = consensus.OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthOld, Index: -1}

// oiPublished is the first publication of the given records.
func oiPublished(received ...HeaderCandidateRecord148V1) HeaderCandidatePublication148V1 {
	return HeaderCandidatePublication148V1{Changed: true, Version: 2, Added: hcHashes(received...), Retired: [][32]byte{}}
}

// oiOld is a refusal of the native owner before a write. The positive route names the child of the genesis as its target.
func oiOld(handed bool, result, route string) consensus.OrdinaryPairOutcomeV1 {
	pair := consensus.OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: 1, Index: -1, Handed: handed, Result: result, Route: route}
	if route == consensus.OrdinaryPairPositiveTargetV1 {
		h := initSet()
		pair.Target = mdbx.RecoveryTargetV1{ChainID: decodeHexToBytes32(initChain), GenesisHash: h.genesis, TipHash: h.child.Hash, TipHeight: 1, CumulativeChainwork: [40]byte{39: 2}}
	}
	return pair
}

// succeeded requires an installation.
func (w *oiWorld) succeeded() {
	w.t.Helper()
	if w.installed == nil {
		w.t.Fatalf("not installed: %+v", w.out)
	}
}

// refused requires the failed step with its token and exact error, the native tuple without its error, no installation, the refused
// first admission before the final close and the results that were reached. A failed selection leaves its own result to the test.
func (w *oiWorld) refused(step, result string, err error, pair consensus.OrdinaryPairOutcomeV1) {
	w.t.Helper()
	got := w.out.Pair
	got.Err = nil
	if w.installed != nil || w.out.Step != step || w.out.Result != result || got != pair {
		w.t.Fatalf("installed %t, step %q result %q pair %+v (%v), want step %q result %q pair %+v", w.installed != nil, w.out.Step, w.out.Result, got, w.out.Err, step, result, pair)
	}
	obSame(w.t, step+" primary", w.out.Err, err)
	cxEqual(w.t, "first admission after the failure", []any{w.denied, w.entries}, []any{ordinaryBasisUnavailable, 0})
	if w.out.Step != "select" {
		var selection *paircontrol.ResultV1
		if len(w.reached) > 2 {
			selection = &paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1}
		}
		cxEqual(w.t, "selection", w.out.Selection, selection)
	}
	if pair.Stage == 0 {
		cxEqual(w.t, "decision and publication", []any{w.out.Decision, w.out.Publication}, []any{HeaderContextDecision148V1{}, HeaderCandidatePublication148V1{}})
		w.unused()
	}
	if pair == oiAccepted {
		cxEqual(w.t, "decision and publication", []any{w.out.Decision, w.out.Publication}, []any{HeaderContextDecision148V1{}, oiPublished(w.in.Headers.Received...)})
		obSame(w.t, "native error beside the clean commit", w.out.Pair.Err, nil)
		cxEqual(w.t, "producer after the clean commit", []int{w.source.released, w.source.held}, []int{1, 0})
	}
}

// contradicted is refused with an error that the installation found itself.
func (w *oiWorld) contradicted(step string, pair consensus.OrdinaryPairOutcomeV1) {
	w.t.Helper()
	if w.out.Err == nil {
		w.t.Fatalf("%s: no cause", step)
	}
	w.refused(step, oiInvariant, w.out.Err, pair)
}

// disposed requires a clean cleanup, the next acquisition of the root and a refused creation at the same path.
func (w *oiWorld) disposed() {
	w.t.Helper()
	obSame(w.t, "cleanup", w.out.Cleanup, nil)
	w.free("after the cleanup")
	w.again()
}

// free requires that a competing acquisition obtains the root and the directories of the present owners below it.
func (w *oiWorld) free(what string) {
	w.t.Helper()
	for _, name := range []string{"", "policy", "selector", "data"} {
		path := filepath.Join(w.in.Root, name)
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) && name != "" {
			continue
		}
		journalHeaderMust(w.t, err)
		obRootFree(w.t, what+" "+name, path, filelock.FileIdentityV1(info))
	}
}

// again requires that another installation at the same path is refused with the cause of the name.
func (w *oiWorld) again() {
	w.t.Helper()
	installed, out := InstallOrdinaryMDBX(w.t.Context(), w.in)
	cxEqual(w.t, "second installation", []any{installed == nil, out}, []any{true, OrdinaryInstallationOutcomeV1{Step: "root", Err: oiTaken(w.in.Root), Pair: oiUncalled}})
}

// oiTaken is the refusal of a new directory at a present name.
func oiTaken(path string) error {
	return &fs.PathError{Op: "mkdir", Path: path, Err: syscall.EEXIST}
}

// rejected requires the outcome of a refused installation and its disposal and returns the primary error.
func (w *oiWorld) rejected(want OrdinaryInstallationOutcomeV1) error {
	w.t.Helper()
	err := w.out.Err
	w.out.Err = nil
	cxEqual(w.t, "refused installation", []any{w.installed == nil, w.out}, []any{true, want})
	w.disposed()
	return err
}

// retained requires the exact cleanup error and a root that stays held.
func (w *oiWorld) retained(want error) {
	w.t.Helper()
	obSame(w.t, "cleanup", w.out.Cleanup, want)
	obRootHeld(w.t, "after an unproved close", w.in.Root)
}

// unused requires that neither the producer nor the recorded header view was called.
func (w *oiWorld) unused() {
	w.t.Helper()
	s := w.source
	cxEqual(w.t, "source uses", []int{s.protects, s.calls, s.inventories, s.guards}, []int{0, 0, 0, 0})
}

// uncreated requires a refused or routed request without a created name or a use of the source and returns its error.
func (w *oiWorld) uncreated(result, route string) error {
	w.t.Helper()
	pair := oiUncalled
	pair.Result, pair.Route, pair.Err = result, route, w.out.Err
	cxEqual(w.t, "refusal", []any{w.installed == nil, w.out}, []any{true, OrdinaryInstallationOutcomeV1{Step: "pair", Result: result, Err: w.out.Err, Pair: pair}})
	obSame(w.t, "error of the pair", w.out.Pair.Err, w.out.Err)
	left, err := os.ReadDir(filepath.Dir(w.in.Root))
	cxEqual(w.t, "created names", []any{len(left), err}, []any{0, nil})
	w.unused()
	return w.out.Err
}

func (r *ordinaryInstaller) present() (present, verified bool, err error) {
	err = r.host.selected.View(func(reader *mdbx.Reader) (err error) {
		verified = reader.RequireCanonicalOwnerVerificationV1() == nil
		_, present, err = reader.ReadTreeAuthorityV1()
		return err
	})
	return present, verified, err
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

// oiUntouched requires at the first Store use a verified pair only if it was there before, then the unselected control.
func oiUntouched(t *testing.T, pair bool) func(*ordinaryInstaller) {
	return func(r *ordinaryInstaller) {
		present, verified, viewErr := r.present()
		record, err := (*paircontrol.Store)(r.original).ObserveV1()
		cxEqual(t, "native and selector state", []any{present, verified, viewErr, record, err}, []any{pair, pair, nil, paircontrol.RecordV1{Identity: r.id, Selector: 1}, nil})
		cxEqual(t, "header guards", hcInnerOf(r.host.headers).guards, uint64(0))
	}
}

func TestOrdinaryInstallationMDBX(t *testing.T) {
	t.Run("own charge", oiOwnCharge)
	t.Run("invalid requests", oiInvalidRequests)
	t.Run("directory modes", oiDirectoryModes)
	t.Run("refused root", oiRefusedRoot)
	t.Run("unopened root", oiUnopenedRoot)
	t.Run("refused owners", oiRefusedOwners)
	t.Run("existing names", oiExistingNames)
	t.Run("occupied names", oiOccupiedNames)
	t.Run("first states", oiFirstStates)
	t.Run("constructor failures", oiConstructorFailures)
	t.Run("reopen failures", oiReopenFailures)
	t.Run("static refusals", oiStaticRefusals)
	t.Run("establishment input", oiEstablishmentInput)
	t.Run("refused headers", oiRefusedHeaders)
	t.Run("other sets", oiOtherSets)
	t.Run("other inventories", oiOtherInventories)
	t.Run("later steps", oiLaterSteps)
	t.Run("ending context", oiEndingContext)
	t.Run("changed variable of the caller", oiChangedVariable)
	t.Run("changed root", oiChangedRoot)
	t.Run("changed names", oiChangedNames)
	t.Run("selection results", oiSelectionResults)
	t.Run("canceled selection", oiCanceledSelection)
	t.Run("record comparison", oiRecordComparison)
}

// oiOwnCharge adds the real sizes of the journal part and of the installation's own values during the charge. The request is its by-value
// parameter, not the variable of the caller. A root has at most 768 bytes, and the longest name below it is the selector. The
// config ends before the inspection exists, so the larger of the two counts once. A function value is one word and its captured
// words. Three are captured by the finish, the work, the reservation, the admitted work, the selection and the selector opener, two
// by the operation, the step of the admission, the release of the header guard and that of both protections, one by the bar of the
// host, both functions of the pair, four later steps, the release of the producer and the qualifier. The openers of the policy and the
// database end before the larger establishment input exists, and the record search and what an unwind adds follow larger ones.
func oiOwnCharge(t *testing.T) {
	const selectorPart, livePart = 196_608, 8_192
	journal := 2*unsafe.Sizeof(policycontrol.View{}) + unsafe.Sizeof(policycontrol.Receipt{}) + unsafe.Sizeof(policycontrol.Cursors{}) + unsafe.Sizeof(policycontrol.Incident{}) + unsafe.Sizeof(policycontrol.Admission{}) + unsafe.Sizeof([]policycontrol.Row{}) + policycontrol.MaxIntentBytes + 6*policycontrol.MaxFieldBytes
	cxEqual(t, "charge and its journal part", []uint64{ordinaryInstallationBytes, ordinaryBasisJournalBytes}, []uint64{oiOwn, uint64(journal)})
	if grant := obInstallHold + ordinaryInstallationBytes + 1_189; grant > obLane {
		t.Fatalf("native grant, own charge and plan copy take %d of %d bytes", grant, obLane)
	}
	longest := "/" + strings.Repeat("r", 767)
	for root, valid := range map[string]bool{longest: true, longest + "r": false} {
		_, err := paircontrol.EncodeDatabaseLocationV1(paircontrol.DatabaseLocationV1{Form: 1, Location: root, DatabaseID: obDatabase})
		cxEqual(t, "root length admitted", err == nil, valid)
	}
	live := uint64(0)
	for _, c := range []struct {
		name        string
		count, size uint64
	}{
		{"path", 4, uint64(len(longest) + len("/selector"))},
		{"publication", 1, 298},
		{"received record", 2, uint64(unsafe.Sizeof(HeaderCandidateRecord148V1{}))},
		{"Work", 2, 32 + 80},
		{"request", 1, uint64(unsafe.Sizeof(OrdinaryInstallationRequestV1{}))},
		{"received headers", 1, uint64(unsafe.Sizeof(OrdinaryHeaders148V1{}))},
		{"installer", 1, uint64(unsafe.Sizeof(ordinaryInstaller{}))},
		{"returned outcome", 1, uint64(unsafe.Sizeof(OrdinaryInstallationOutcomeV1{}))},
		{"host", 1, uint64(unsafe.Sizeof(ordinaryBasisHost{}))},
		{"observation", 1, uint64(unsafe.Sizeof(initialHeaderObservation148{}))},
		{"protection", 1, uint64(unsafe.Sizeof(initialHeaderProtection148{}))},
		{"establishment input", 1, uint64(unsafe.Sizeof(initialHeaders148{}))},
		{"published hash", 2, 32},
		{"record", 2, uint64(unsafe.Sizeof(paircontrol.RecordV1{}))},
		{"selection result", 1, uint64(unsafe.Sizeof(paircontrol.ResultV1{}))},
		{"inspection or config", 1, uint64(max(unsafe.Sizeof(mdbx.Inspection{}), unsafe.Sizeof(ordinaryBasisConfig{})))},
		{"later step", 5, uint64(unsafe.Sizeof(func() bool { return true }))},
		{"function value of three captured words", 6, 32},
		{"function value of two captured words", 4, 24},
		{"function value of one captured word", 9, 16},
	} {
		live += c.count * c.size
	}
	if live > livePart {
		t.Fatalf("live values take %d of %d bytes", live, livePart)
	}
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	w.install(t.Context())
	files, err := os.ReadDir(filepath.Join(w.in.Root, "selector"))
	journalHeaderMust(t, err)
	info, err := files[0].Info()
	journalHeaderMust(t, err)
	// An open that repairs one of the files, which have one size, holds at most six images of it.
	if images := 6 * info.Size(); images <= 0 || images > selectorPart {
		t.Fatalf("selector images take %d of %d bytes", images, selectorPart)
	}
}

// oiInvalidRequests refuses a field with the error of its owner, before an invalid field of a later owner, a profile that the static
// check refuses and a charge without capacity. It creates nothing. The corrected request then succeeds.
func oiInvalidRequests(t *testing.T) {
	location := func(in *OrdinaryInstallationRequestV1) error {
		_, err := paircontrol.EncodeDatabaseLocationV1(paircontrol.DatabaseLocationV1{Form: 1, Location: in.Root, DatabaseID: in.DatabaseID})
		return err
	}
	headers := func(in *OrdinaryInstallationRequestV1) error {
		_, err := NewHeaderCandidateContext148V1(in.Candidates, in.Contexts, in.Incarnation, in.Genesis.ChainID, in.Genesis.GenesisHash)
		return err
	}
	database := func(in *OrdinaryInstallationRequestV1) error { _, err := in.Database.Encode(); return err }
	policy := func(*OrdinaryInstallationRequestV1) error { return policycontrol.ErrRefused }
	for _, c := range []struct {
		name   string
		change func(*OrdinaryInstallationRequestV1)
		owner  func(*OrdinaryInstallationRequestV1) error
	}{
		{"relative root", func(in *OrdinaryInstallationRequestV1) { in.Root = "installation" }, location},
		{"unclean root", func(in *OrdinaryInstallationRequestV1) { in.Root += "/" }, location},
		{"long root", func(in *OrdinaryInstallationRequestV1) {
			in.Root += strings.Repeat("r", 769-len(in.Root))
		}, location},
		{"zero database", func(in *OrdinaryInstallationRequestV1) { in.DatabaseID = [32]byte{} }, location},
		{"zero installation", func(in *OrdinaryInstallationRequestV1) { in.InstallationID = [32]byte{} }, policy},
		{"zero installation and database", func(in *OrdinaryInstallationRequestV1) { in.InstallationID, in.DatabaseID = [32]byte{}, [32]byte{} }, location},
		{"zero database and header limits", func(in *OrdinaryInstallationRequestV1) { in.DatabaseID, in.Candidates.MaxTips = [32]byte{}, 0 }, location},
		{"header limits and database geometry", func(in *OrdinaryInstallationRequestV1) {
			in.Candidates.MaxTips = 0
			in.Database.Now = in.Database.Upper + in.Database.Lower
		}, headers},
		{"database geometry and zero installation", func(in *OrdinaryInstallationRequestV1) {
			in.Database.Now = in.Database.Upper + in.Database.Lower
			in.InstallationID = [32]byte{}
		}, database},
		{"zero chain", func(in *OrdinaryInstallationRequestV1) { in.Genesis.ChainID = [32]byte{} }, headers},
		{"zero genesis hash", func(in *OrdinaryInstallationRequestV1) { in.Genesis.GenesisHash = [32]byte{} }, headers},
		{"header limits", func(in *OrdinaryInstallationRequestV1) { in.Candidates.MaxTips = 0 }, headers},
		{"context limits", func(in *OrdinaryInstallationRequestV1) { in.Contexts.MaxReads = 0 }, headers},
		{"incarnation", func(in *OrdinaryInstallationRequestV1) { in.Incarnation = 0 }, headers},
		{"database geometry", func(in *OrdinaryInstallationRequestV1) { in.Database.Now = in.Database.Upper + in.Database.Lower }, database},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			valid := w.in
			c.change(&w.in)
			w.in.Profile = 0
			w.in.Reservations = oiRefusing(t)
			want := c.owner(&w.in)
			w.install(t.Context())
			if want == nil || w.installed != nil || any(w.out.Err) != any(want) {
				t.Fatalf("installed %t, error %v, want %v", w.installed != nil, w.out.Err, want)
			}
			cxEqual(t, "outcome", w.out, OrdinaryInstallationOutcomeV1{Step: "root", Err: want})
			w.unused()
			left, err := os.ReadDir(filepath.Dir(valid.Root))
			cxEqual(t, "created names", []any{len(left), err}, []any{0, nil})
			w.in = valid
			w.install(t.Context())
			w.succeeded()
		})
	}
}

const oiAloneRoot = "RUBIN_ORDINARY_INSTALLATION_ROOT"

// oiAlone runs work on a world in a process of its own, where it returns no name, and returns the installation root of that world. The
// other process takes the root only from its own parent and test.
func oiAlone(t *testing.T, name string, work func(*oiWorld)) string {
	t.Helper()
	if root, ok := strings.CutPrefix(os.Getenv(oiAloneRoot), fmt.Sprintf("%d:%s:", os.Getppid(), t.Name())); ok && root != "" {
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		w.in.Root = root
		work(w)
		return ""
	}
	root := filepath.Join(t.TempDir(), "installation")
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestOrdinaryInstallationMDBX$/^"+name+"$", "-test.count=1")
	child.Env = append(os.Environ(), fmt.Sprintf("%s=%d:%s:%s", oiAloneRoot, os.Getpid(), t.Name(), root))
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("process of its own: %v\n%s", err, output)
	}
	return root
}

// oiDirectoryModes installs under a umask that clears the search bit of the owner.
func oiDirectoryModes(t *testing.T) {
	root := oiAlone(t, "directory_modes", func(w *oiWorld) {
		old := syscall.Umask(0o100)
		w.install(t.Context())
		syscall.Umask(old)
		w.succeeded()
	})
	if root == "" {
		return
	}
	for _, name := range []string{"", "policy", "selector", "data"} {
		info, err := os.Lstat(filepath.Join(root, name))
		journalHeaderMust(t, err)
		cxEqual(t, "mode of "+name, info.Mode(), fs.ModeDir|0o700)
	}
}

// oiRefusedRoot changes the locked root before its admission.
func oiRefusedRoot(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	r := &ordinaryInstaller{in: &w.in, release: func() {}}
	w.r = r
	cxEqual(t, "created and locked root", r.valid() && makeDirectory(w.in.Root) == nil && r.lockRoot(), true)
	journalHeaderMust(t, os.Chmod(w.in.Root, 0o750))
	want, entered := r.host.checkRoot(), 0
	r.admitted(func() { entered++ })
	w.installed, w.out = r.finish()
	journalHeaderMust(t, os.Chmod(w.in.Root, 0o700))
	oiRootError(t, w.rejected(OrdinaryInstallationOutcomeV1{Step: "root", Pair: oiUncalled}), want, errOrdinaryBasisRoot)
	cxEqual(t, "entered work", entered, 0)
}

// oiRootError requires an error equal to that of the same root check, without another wrapper, and its cause.
func oiRootError(t *testing.T, got, want, is error) {
	t.Helper()
	if !reflect.DeepEqual(any(got), any(want)) || !errors.Is(got, is) {
		t.Fatalf("root error %v, want exactly %v with the cause %v", got, want, is)
	}
}

// oiUnopenedRoot fails the open of the created root: on Linux no descriptor is free, on Darwin an ordinary user may not list it.
func oiUnopenedRoot(t *testing.T) {
	root := oiAlone(t, "unopened_root", func(w *oiWorld) {
		want := syscall.EACCES
		if runtime.GOOS == "linux" {
			r := &ordinaryInstaller{in: &w.in, release: func() {}}
			cxEqual(t, "created root", r.valid() && makeDirectory(w.in.Root) == nil, true)
			var limit syscall.Rlimit
			journalHeaderMust(t, syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit))
			journalHeaderMust(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Max: limit.Max}))
			locked := r.lockRoot()
			journalHeaderMust(t, syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit))
			cxEqual(t, "locked root and host", []any{locked, r.host == nil}, []any{false, true})
			w.out, want = r.out, syscall.EMFILE
		} else {
			journalHeaderMust(t, exec.CommandContext(t.Context(), "/bin/chmod", "+a", "everyone deny list,directory_inherit,only_inherit", filepath.Dir(w.in.Root)).Run())
			w.install(t.Context())
			journalHeaderMust(t, exec.CommandContext(t.Context(), "/bin/chmod", "-N", w.in.Root).Run())
		}
		obSame(t, "primary", w.rejected(OrdinaryInstallationOutcomeV1{Step: "root", Pair: oiUncalled}), want)
	})
	if root != "" {
		left, err := os.ReadDir(root)
		cxEqual(t, "created names", []any{len(left), err}, []any{0, nil})
	}
}

// oiRefusedOwners ends the installation itself at the creation of the database, in the native step, at the selection and at the handoff.
func oiRefusedOwners(t *testing.T) {
	t.Run("database below its native limit", func(t *testing.T) {
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		w.in.Database.Lower = 4_096
		w.install(t.Context())
		w.refusedData(t, w.rejected(OrdinaryInstallationOutcomeV1{Step: "database", Pair: oiUncalled}), -30_417)
		w.unused()
	})
	t.Run("superseded source", func(t *testing.T) {
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		cxEqual(t, "advance", w.source.advance(initRecords{initSet().child}), true)
		w.install(t.Context())
		stale := HeaderContextDecision148V1{Outcome: HeaderContextStale148V1}
		obSame(t, "primary", w.rejected(OrdinaryInstallationOutcomeV1{Step: "pair", Result: oiStale, Pair: oiOld(false, oiStale, ""), Decision: stale}), nil)
	})
	t.Run("canceled context", func(t *testing.T) {
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		w.source.atCurrency = cancel
		w.install(ctx)
		oiCanceled(t, w.rejected(OrdinaryInstallationOutcomeV1{Step: "select", Pair: oiAccepted, Publication: oiPublished(), Selection: &paircontrol.ResultV1{}}))
	})
	t.Run("root changed by the release", func(t *testing.T) {
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		w.source.atRelease = func() { _ = os.Chmod(w.in.Root, 0o750) }
		w.install(t.Context())
		journalHeaderMust(t, os.Chmod(w.in.Root, 0o700))
		cxEqual(t, "cause", errors.Is(w.rejected(OrdinaryInstallationOutcomeV1{Step: "handoff", Pair: oiAccepted, Publication: oiPublished(), Selection: &paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1}}), errOrdinaryBasisRoot), true)
	})
}

// refusedData requires an error equal to that of the database constructor on the same input, which refuses it without an effect.
func (w *oiWorld) refusedData(t *testing.T, err error, code int) {
	t.Helper()
	_, want := mdbx.CreateTreeV1(filepath.Join(w.in.Root, "data"), w.in.Database, w.in.DatabaseID)
	cxEqual(t, "database refusal", err, want)
	engine, ok := any(err).(*mdbx.EngineError)
	if !ok || engine.Operation != "create" || engine.Class != mdbx.EngineInvalidInput || engine.Code != code {
		t.Fatalf("error %v, want the direct refusal %d", err, code)
	}
}

// oiCanceled requires the direct refusal of the selection with the cause of its context.
func oiCanceled(t *testing.T, err error) {
	t.Helper()
	control, ok := any(err).(*paircontrol.ErrorV1)
	if !ok || control.Operation != "select_first" || control.Code != "precommit" {
		t.Fatalf("canceled selection: %v", err)
	}
	obSame(t, "cause", control.Cause, context.Canceled)
}

// oiExistingNames refuses a present root of each listed kind before any owner is created and leaves it as it was.
func oiExistingNames(t *testing.T) {
	for name, occupy := range map[string]func(root string) error{
		"empty directory":       func(root string) error { return errors.Join(os.Mkdir(root, 0o700), os.Chmod(root, 0o750)) },
		"interrupted directory": func(root string) error { return os.MkdirAll(filepath.Join(root, "policy"), 0o700) },
		"symbolic link":         func(root string) error { return os.Symlink(filepath.Dir(root), root) },
	} {
		t.Run(name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			journalHeaderMust(t, occupy(w.in.Root))
			before, err := os.Lstat(w.in.Root)
			journalHeaderMust(t, err)
			names, _ := os.ReadDir(w.in.Root)
			for range 2 {
				w.install(t.Context())
				cxEqual(t, "refusal", []any{w.installed == nil, w.out}, []any{true, OrdinaryInstallationOutcomeV1{Step: "root", Err: oiTaken(w.in.Root), Pair: oiUncalled}})
			}
			w.unused()
			after, err := os.Lstat(w.in.Root)
			journalHeaderMust(t, err)
			left, _ := os.ReadDir(w.in.Root)
			if !os.SameFile(before, after) || after.Mode() != before.Mode() || len(left) != len(names) {
				t.Fatalf("root changed: %v %v, %d and %d names", before.Mode(), after.Mode(), len(names), len(left))
			}
		})
	}
}

// oiOccupiedNames occupies one name below the root before the owners are created. The listed directories then hold nothing, so no owner
// was created in them, and a later name is absent.
func oiOccupiedNames(t *testing.T) {
	for _, c := range []struct {
		name, step     string
		present, empty []string
	}{
		{"policy", "policy", []string{"policy"}, []string{"policy"}},
		{"selector", "selector", []string{"policy", "selector"}, []string{"policy", "selector"}},
		{"data", "database", []string{"data", "policy", "selector"}, []string{"data"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.drive(func(r *ordinaryInstaller) bool {
				journalHeaderMust(t, os.Mkdir(filepath.Join(w.in.Root, c.name), 0o700))
				return r.prepare(w.ctx)
			})
			if c.name == "data" {
				w.refusedData(t, w.out.Err, 17)
			} else {
				cxEqual(t, "cause", w.out.Err, oiTaken(filepath.Join(w.in.Root, c.name)))
			}
			w.refused(c.step, "", w.out.Err, oiUncalled)
			w.disposed()
			names, err := fs.Glob(os.DirFS(w.in.Root), "*")
			cxEqual(t, "created names", []any{names, err}, []any{c.present, nil})
			for _, name := range c.empty {
				files, err := os.ReadDir(filepath.Join(w.in.Root, name))
				cxEqual(t, "files in "+name, []any{len(files), err}, []any{0, nil})
			}
		})
	}
}

// oiPolicy opens the policy like the preparation and returns its first View.
func oiPolicy(t *testing.T, r *ordinaryInstaller) policycontrol.View {
	t.Helper()
	dir := filepath.Join(r.in.Root, "policy")
	journalHeaderMust(t, r.host.openPolicy(func() (*policycontrol.Store, error) {
		journalHeaderMust(t, os.Mkdir(dir, 0o700))
		return obCreatePolicy(t, dir, r.id.Identity), nil
	}))
	view, err := r.host.policy.View()
	journalHeaderMust(t, err)
	return view
}

// oiFirstStates requires another field than the created one in the first policy View or in the first selector record.
func oiFirstStates(t *testing.T) {
	for name, change := range map[string]func(*paircontrol.RecordV1){
		"installation": func(r *paircontrol.RecordV1) { r.Identity.InstallationID[0]++ },
		"root":         func(r *paircontrol.RecordV1) { r.Identity.DatabaseRoot = "/other" },
		"sequence":     func(r *paircontrol.RecordV1) { r.Sequence++ },
		"selector":     func(r *paircontrol.RecordV1) { r.Selector++ },
		"pair":         func(r *paircontrol.RecordV1) { r.Selected = new(paircontrol.PairBindingV1) },
		"intent":       func(r *paircontrol.RecordV1) { r.Intent = new(paircontrol.IntentV1) },
		"retired":      func(r *paircontrol.RecordV1) { r.Retired = new(paircontrol.RetirementV1) },
	} {
		t.Run("selector "+name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.drive(func(r *ordinaryInstaller) bool {
				oiPolicy(t, r)
				want := paircontrol.RecordV1{Identity: r.id, Selector: 1}
				change(&want)
				return r.openSelector("selector", &r.original, want, func(dir string, _ paircontrol.IdentityV1) (*paircontrol.Store, error) {
					journalHeaderMust(t, os.Mkdir(dir, 0o700))
					return paircontrol.CreateV1(dir, r.id, paircontrol.NewInstallationProofV1{Identity: r.id})
				})
			})
			w.contradicted("selector record", oiUncalled)
			w.disposed()
		})
	}
	for name, change := range map[string]func(*policycontrol.View){
		"identity":         func(v *policycontrol.View) { v.Identity.InstallationID[0]++ },
		"sequence":         func(v *policycontrol.View) { v.Sequence++ },
		"control sequence": func(v *policycontrol.View) { v.ControlSequence++ },
		"receipt":          func(v *policycontrol.View) { v.Receipt = new(policycontrol.Receipt) },
		"incident":         func(v *policycontrol.View) { v.Incident = new(policycontrol.Incident) },
		"initial sync":     func(v *policycontrol.View) { v.InitialSyncCompleted = true },
		"attempt":          func(v *policycontrol.View) { v.HasAttempt = true },
	} {
		t.Run("policy "+name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.drive(func(r *ordinaryInstaller) bool {
				view := oiPolicy(t, r)
				cxEqual(t, "unchanged View", r.initialPolicy(view, nil), true)
				change(&view)
				return r.initialPolicy(view, nil)
			})
			w.contradicted("policy view", oiUncalled)
			w.disposed()
		})
	}
}

// oiLeaves is one selector failure with its ordered causes, whose content is more than their text.
func oiLeaves(operation, code string, causes ...string) error {
	leaves := make([]error, 0, len(causes))
	for _, cause := range causes {
		leaves = append(leaves, os.NewSyscallError(cause, syscall.EIO))
	}
	return &paircontrol.ErrorV1{Operation: operation, Code: code, Cause: errors.Join(leaves...)}
}

// oiSameLeaves requires the operation and the code that a selector error had before the call, and its whole content if causes are listed.
func oiSameLeaves(t *testing.T, got error, operation, code string, causes ...string) {
	t.Helper()
	control, direct := any(got).(*paircontrol.ErrorV1)
	if !direct || control.Operation != operation || control.Code != code || any(control.Unwrap()) != any(control.Cause) {
		t.Fatalf("error %v, want %s/%s", got, operation, code)
	}
	if len(causes) != 0 {
		cxEqual(t, "content of the error", got, oiLeaves(operation, code, causes...))
	}
}

// oiOrdered requires a joined error with exactly the listed causes in this order.
func oiOrdered(t *testing.T, got error, causes ...string) {
	t.Helper()
	joined, ok := any(got).(interface{ Unwrap() []error })
	if !ok || fmt.Sprintf("%q", joined.Unwrap()) != fmt.Sprintf("%q", causes) {
		t.Fatalf("causes %v, want %q", got, causes)
	}
}

// oiConstructorFailures hands errors without a Store to the real results of the three constructors.
func oiConstructorFailures(t *testing.T) {
	t.Run("policy", func(t *testing.T) {
		failure := errors.Join(policycontrol.ErrRefused, errors.New("failed release"))
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		w.drive(func(r *ordinaryInstaller) bool {
			kept := r.kept("policy", r.host.openPolicy(func() (*policycontrol.Store, error) { return nil, failure }), true)
			cxEqual(t, "registered Stores", len(r.host.stores), 0)
			return kept
		})
		w.refused("policy", "", failure, oiUncalled)
		oiOrdered(t, w.out.Err, policycontrol.ErrRefused.Error(), "failed release")
		w.disposed()
	})
	for _, c := range []struct {
		code   string
		leaves []string
	}{
		{"unresolved", []string{"write", "close", "release"}},
		{"postcommit_new", []string{"close", "release"}},
		{"busy", nil},
	} {
		t.Run("selector "+c.code, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			failure, calls := oiLeaves("create", c.code, c.leaves...), 0
			w.drive(func(r *ordinaryInstaller) bool {
				oiPolicy(t, r)
				first := paircontrol.RecordV1{Identity: r.id, Selector: 1}
				opened := r.openSelector("selector", &r.original, first, func(dir string, id paircontrol.IdentityV1) (*paircontrol.Store, error) {
					calls++
					if c.leaves == nil { // The real constructor meets a held directory.
						journalHeaderMust(t, os.Mkdir(dir, 0o700))
						lock, _, err := filelock.AcquireDirectory(dir)
						journalHeaderMust(t, err)
						defer func() { journalHeaderMust(t, lock.Release()) }()
						var store *paircontrol.Store
						store, failure = paircontrol.CreateV1(dir, id, paircontrol.NewInstallationProofV1{Identity: id})
						return store, failure
					}
					return nil, failure
				})
				cxEqual(t, "opened, calls, holder and registered Stores", []any{opened, calls, r.original == nil, len(r.host.stores)}, []any{false, 1, true, 1})
				return opened
			})
			w.refused("selector", "", failure, oiUncalled)
			oiSameLeaves(t, w.out.Err, "create", c.code, c.leaves...)
			w.disposed()
			if _, err := os.Lstat(filepath.Join(w.in.Root, "data")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("data after a failed selector: %v", err)
			}
		})
	}
	t.Run("database", func(t *testing.T) {
		create, closed := errors.New("create"), &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "close", Code: 5}
		failure := errors.Join(create, closed)
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		w.drive(func(r *ordinaryInstaller) bool {
			oiPolicy(t, r)
			return r.kept("database", openOrdinaryBasisStore(r.host, &r.host.selected, func() (*mdbx.Store, error) { return nil, failure }), true)
		})
		w.refused("database", "", failure, oiUncalled)
		oiOrdered(t, w.out.Err, create.Error(), closed.Error())
		w.disposed()
	})
}

// oiReopenFailures hands errors without a Store to the real result of the reopening, after both clean commits.
func oiReopenFailures(t *testing.T) {
	for _, code := range []string{"unreadable", "missing"} {
		t.Run(code, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			causes, calls := []string{"read", "close", "release"}, 0
			failure := oiLeaves("open", code, causes...)
			empty := t.TempDir()
			journalHeaderMust(t, os.Chmod(empty, 0o700))
			w.at = map[string]oiHook{"reopen": func(r *ordinaryInstaller, _ func() bool) bool {
				opened := r.openSelector("reopen", &r.selector, paircontrol.RecordV1{Identity: r.id}, func(_ string, id paircontrol.IdentityV1) (*paircontrol.Store, error) {
					calls++
					if code == "missing" { // Its causes are those of the file system.
						causes = nil
						var store *paircontrol.Store
						store, failure = paircontrol.OpenV1(empty, id)
						return store, failure
					}
					return nil, failure
				})
				cxEqual(t, "opened, calls, holder and registered Stores", []any{opened, calls, r.selector == nil, len(r.host.stores)}, []any{false, 1, true, 2})
				return opened
			}}
			w.runs()
			w.refused("reopen", "", failure, oiAccepted)
			oiSameLeaves(t, w.out.Err, "open", code, causes...)
			cxEqual(t, "missing file", errors.Is(w.out.Err, fs.ErrNotExist), code == "missing")
			w.entered("inspect", "select", "close", "reopen")
			w.disposed()
		})
	}
	t.Run("closed fresh Store", func(t *testing.T) { // Its observation fails after both clean commits.
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		w.at = map[string]oiHook{"reopen": func(r *ordinaryInstaller, _ func() bool) bool {
			return r.openSelector("reopen", &r.selector, paircontrol.RecordV1{Identity: r.id}, func(dir string, id paircontrol.IdentityV1) (*paircontrol.Store, error) {
				store, err := paircontrol.OpenV1(dir, id)
				journalHeaderMust(t, errors.Join(err, store.CloseV1()))
				return store, nil
			})
		}}
		w.runs()
		oiSameLeaves(t, w.out.Err, "observe", "closed")
		w.refused("reopen record", "", w.out.Err, oiAccepted)
		w.entered("inspect", "select", "close", "reopen")
		w.disposed()
	})
}

func (w *oiWorld) entered(steps ...string) {
	w.t.Helper()
	cxEqual(w.t, "entered later steps", w.reached, steps)
}

// oiStaticRefusals refuses a static fault, or routes, before the own charge, for which the owner has no capacity.
func oiStaticRefusals(t *testing.T) {
	for _, c := range []struct {
		name, message string
		change        func(*testing.T, *OrdinaryInstallationRequestV1)
	}{
		{"image", "unsupported ordinary installation request kind", func(_ *testing.T, in *OrdinaryInstallationRequestV1) { in.Kind = 3 }},
		{"last publication byte", "published genesis context commitment mismatch", func(_ *testing.T, in *OrdinaryInstallationRequestV1) { in.Genesis.Published[297] ^= 1 }},
		{"last publication byte before a superseded set", "published genesis context commitment mismatch", func(t *testing.T, in *OrdinaryInstallationRequestV1) {
			in.Genesis.Published[297] ^= 1
			source, ok := in.Headers.Producer.(*oiSource)
			cxEqual(t, "advance", ok && source.advance(initRecords{initSet().child}), true)
		}},
		{"last header byte", "published genesis context commitment mismatch", func(_ *testing.T, in *OrdinaryInstallationRequestV1) {
			in.Genesis.Published[147] ^= 1
			in.Genesis.ChainID = sha3.Sum256(append([]byte("RUBIN-GENESIS-v1"), in.Genesis.Published...))
		}},
		{"zero profile", "invalid ordinary installation storage profile", func(_ *testing.T, in *OrdinaryInstallationRequestV1) { in.Profile = 0 }},
		{"no reservations", "missing ordinary installation reservation owner", func(_ *testing.T, in *OrdinaryInstallationRequestV1) { in.Reservations = nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.in.Reservations = oiRefusing(t)
			c.change(t, &w.in)
			w.install(t.Context())
			if err := w.uncreated(oiInvariant, ""); err == nil || err.Error() != c.message {
				t.Fatalf("static refusal %v, want %q", err, c.message)
			}
		})
	}
	t.Run("replay intent", func(t *testing.T) {
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		w.in.Reservations = oiRefusing(t)
		w.in.Kind = consensus.OrdinaryPairReplayIntentV1
		w.install(t.Context())
		obSame(t, "primary", w.uncreated("", consensus.OrdinaryPairReplayRouteV1), nil)
	})
}

// oiRefusing is a reservation owner that refuses each charge for its capacity.
func oiRefusing(t *testing.T) *mdbx.OperationReservationOwner {
	t.Helper()
	owner, err := mdbx.NewOperationReservationOwner(0)
	journalHeaderMust(t, err)
	if refused := owner.WithReservation(1, obNothing); !mdbx.IsOperationReservationCapacity(refused) {
		t.Fatalf("charge without capacity: %v", refused)
	}
	return owner
}

// oiEstablishmentInput compares the input of the establishment with the original observation, also a superseded one, and its producer.
func oiEstablishmentInput(t *testing.T) {
	h := initSet()
	for name, received := range map[string]initRecords{"received": {h.root, h.child}, "superseded empty": nil} {
		t.Run(name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1, received...)
			cxEqual(t, "advance to another set", received != nil || w.source.advance(initRecords{h.child}), true)
			w.drive(func(r *ordinaryInstaller) bool {
				if !w.prepared(r) {
					return false
				}
				in := r.initialHeaders()
				if in.observation == nil || in.protection == nil {
					t.Fatalf("missing observation or protection: %+v", in)
				}
				cxEqual(t, "producer binding", in.observation.producer == initialHeaderCurrency148(r), true)
				cxEqual(t, "protection", []any{in.protection.owner == r.host.headers, in.protection.observation == in.observation}, []any{true, true})
				cxEqual(t, "observation", []any{in.observation.source, in.observation.complete}, []any{[32]byte{8}, true})
				cxEqual(t, "received list", []any{len(in.observation.received), unsafe.SliceData(in.observation.received) == unsafe.SliceData(received)}, []any{len(received), true})
				cxEqual(t, "publication", []any{&in.genesis.Published[0] == &w.in.Genesis.Published[0], in.provenance, in.readErr}, []any{true, [32]byte{9}, nil})
				current, err := in.observation.producer.CurrentV1(in.observation)
				cxEqual(t, "answer", []any{current, err, w.source.handed == w.in.Headers, w.source.protected == w.in.Headers}, []any{received != nil, nil, true, true})
				cxEqual(t, "advance while protected", w.source.advance(nil), false)
				r.release()
				cxEqual(t, "advance after the release", w.source.advance(nil), true)
				return false
			})
		})
	}
}

// oiHeaders is one source state with its establishment decision. uses are protections, currency calls, inventories and guards.
type oiHeaders struct {
	name          string
	set           func(*initHeaders) initRecords
	change        func(*oiWorld)
	decision      HeaderContextDecision148V1
	message       string // of a transaction error in the decision
	result, route string
	uses          [4]int
}

func oiRefusedHeaders(t *testing.T) {
	e := errors.New("source failure")
	wrapped := fmt.Errorf("outer: %w", e)
	none := func(*initHeaders) initRecords { return nil }
	root := func(h *initHeaders) initRecords { return initRecords{h.root} }
	decision := func(outcome, candidate uint8, cause error) HeaderContextDecision148V1 {
		return HeaderContextDecision148V1{Outcome: HeaderContextOutcome148V1(outcome), CandidateOutcome: HeaderCandidateOutcome148V1(candidate), Cause: cause}
	}
	answer := func(current bool, err error) func(*oiWorld) {
		return func(w *oiWorld) { w.source.answer = func() (bool, error) { return current, err } }
	}
	for _, c := range []oiHeaders{
		{"missing parent", func(h *initHeaders) initRecords { return initRecords{h.grand} }, func(*oiWorld) {}, decision(4, 8, nil), "", oiRecovery, "", [4]int{1, 1}},
		{"count limit", func(h *initHeaders) initRecords { return initRecords{h.root, h.child, h.grand} }, func(w *oiWorld) { w.in.Candidates.MaxTransitionHeaders = 2 }, decision(5, 0, nil), "", oiCapacity, "", [4]int{1, 1}},
		{"byte limit", root, func(w *oiWorld) { w.in.Candidates.MaxTransitionHeaders, w.in.Candidates.MaxRetainedBytes = 2, 252 }, decision(5, 12, nil), "", oiCapacity, "", [4]int{1, 1}},
		{"incomplete evidence", none, func(w *oiWorld) { w.in.Headers.Complete = false }, decision(2, 0, nil), "", oiRecovery, "", [4]int{1}},
		{"failed read", none, func(w *oiWorld) { w.in.HeadersErr = e }, decision(2, 0, e), "", oiRecovery, "", [4]int{}},
		{"no observation", none, func(w *oiWorld) { w.in.Headers = nil }, decision(2, 0, nil), "", oiRecovery, "", [4]int{}},
		{"no producer", none, func(w *oiWorld) { w.in.Headers.Producer = nil }, decision(2, 0, nil), "", oiRecovery, "", [4]int{}},
		{"no publication", none, func(w *oiWorld) { w.in.Genesis.Published = nil }, decision(2, 0, nil), "", oiRecovery, "", [4]int{1, 1}},
		{"substitute publication", none, oiSubstitute, decision(4, 0, nil), "genesis chain_id mismatch", oiInvariant, "", [4]int{1, 1}},
		{"no protection", none, func(w *oiWorld) { w.source.bare = true }, decision(2, 0, nil), "", oiRecovery, "", [4]int{1}},
		{"protected later read", none, func(w *oiWorld) { w.source.other = w.source.observe(); w.source.other.Revision++ }, decision(4, 0, nil), "", oiInvariant, "", [4]int{1}},
		{"protected equal copy", none, func(w *oiWorld) { w.source.other = w.source.observe() }, decision(4, 0, nil), "", oiInvariant, "", [4]int{1}},
		{"list above its share", root, func(w *oiWorld) { oiRoom(w, 295_732) }, decision(0, 0, nil), "", oiCapacity, "", [4]int{1}},
		{"list above its share of a detached read", root, func(w *oiWorld) { oiRoom(w, 295_732); w.source.other = w.source.observe() }, decision(0, 0, nil), "", oiCapacity, "", [4]int{1}},
		{"failed read of a list above its share", root, func(w *oiWorld) { oiRoom(w, 295_732); w.in.HeadersErr = e }, decision(2, 0, e), "", oiRecovery, "", [4]int{}},
		{"incomplete list above its share", root, func(w *oiWorld) { oiRoom(w, 295_732); w.in.Headers.Complete = false }, decision(2, 0, nil), "", oiRecovery, "", [4]int{1}},
		{"list above its share without a producer", root, func(w *oiWorld) { oiRoom(w, 295_732); w.in.Headers.Producer = nil }, decision(2, 0, nil), "", oiRecovery, "", [4]int{}},
		{"list above its share without a protection", root, func(w *oiWorld) { oiRoom(w, 295_732); w.source.bare = true }, decision(2, 0, nil), "", oiRecovery, "", [4]int{1}},
		{"list above the own charge", root, func(w *oiWorld) { oiRoom(w, 3) }, decision(0, 0, nil), "", oiCapacity, "", [4]int{1, 1, 1, 1}},
		{"empty list above the own charge", none, func(w *oiWorld) { oiRoom(w, 3) }, decision(0, 0, nil), "", oiCapacity, "", [4]int{1, 1, 1, 1}},
		{"unestablished header owner", none, func(w *oiWorld) {
			w.around = func(r *ordinaryInstaller, run func()) {
				r.pair.Establish = func(uint64) bool { return true }
				run()
			}
		}, decision(0, 0, nil), "", oiRecovery, "", [4]int{0, 0, 1}},
		{"later version", none, oiLaterVersion, decision(0, 0, nil), "", oiStale, "", [4]int{1, 1, 1, 1}},
		{"no header release", none, func(w *oiWorld) { w.source.unreleased = true }, decision(0, 0, nil), "", oiInvariant, "", [4]int{1, 1, 1, 1}},
		{"no header release of a later version", none, func(w *oiWorld) { oiLaterVersion(w); w.source.unreleased = true }, decision(0, 0, nil), "", oiInvariant, "", [4]int{1, 1, 1, 1}},
		{"superseded empty set", none, func(w *oiWorld) { cxEqual(w.t, "advance", w.source.advance(initRecords{initSet().child}), true) }, decision(3, 0, nil), "", oiStale, "", [4]int{1, 1}},
		{"stale with an error", none, answer(false, wrapped), decision(3, 0, wrapped), "", oiStale, "", [4]int{1, 1}},
		{"current with an error", none, answer(true, wrapped), decision(2, 0, wrapped), "", oiRecovery, "", [4]int{1, 1}},
		{"inventory allowance", root, func(w *oiWorld) { w.in.Candidates.MaxSnapshotBytes = 179 }, decision(0, 0, nil), "", oiCapacity, "", [4]int{1, 1, 1}},
	} {
		t.Run(c.name, func(t *testing.T) { oiRefusedSet(t, mdbx.StorageProfilePrunedV1, c) })
	}
	w := oiNew(t, mdbx.StorageProfilePrunedV1, initSet().root)
	w.in.Candidates.MaxSnapshotBytes = 180
	oiRoom(w, 2)
	w.runs()
	w.succeeded()
	cxEqual(t, "inventory at its allowance", []any{w.source.first.Status, w.source.first.Version, w.source.first.Bytes}, []any{consensus.HeaderCandidateCompleteV1, uint64(2), uint64(180)})
}

// oiRoom gives the received list the capacity for that many records.
func oiRoom(w *oiWorld, records int) {
	w.in.Headers.Received = append(make(initRecords, 0, records), w.in.Headers.Received...)
}

// oiSubstitute replaces the publication by another one that commits to its own identity.
func oiSubstitute(w *oiWorld) {
	block := w.in.Genesis.Published
	binary.LittleEndian.PutUint64(block[140:], binary.LittleEndian.Uint64(block[140:])+1)
	w.in.Genesis.GenesisHash = sha3.Sum256(block[:148])
	w.in.Genesis.ChainID = sha3.Sum256(append([]byte("RUBIN-GENESIS-v1"), block...))
}

// oiRefusedSet requires the complete decision beside its result, then no effect on the Store, the selector or the root. A set with a
// reached target is published with its complete inventory.
func oiRefusedSet(t *testing.T, profile mdbx.StorageProfileV1, c oiHeaders) {
	w := oiNew(t, profile, c.set(initSet())...)
	c.change(w)
	saved := w.in.Headers
	released := []any{false, false, nil, uint64(0)}
	w.source.atRelease = func() { // The native read has ended, and no header guard is left. An unwind runs this on another goroutine.
		present, verified, err := w.r.present()
		copy(released, []any{present, verified, err, hcInnerOf(w.r.host.headers).guards})
	}
	around := w.around
	w.around = func(r *ordinaryInstaller, run func()) {
		defer cxEqual(t, "pair, verification and guards at the release", released, []any{false, false, nil, uint64(0)})
		around(r, run)
	}
	established := c.uses[1] != 0 && c.uses[2] != 0
	w.first = func(r *ordinaryInstaller) {
		oiUntouched(t, false)(r)
		inv := r.host.headers.Inventory148V1(4096)
		if !established && (inv.Status != consensus.HeaderCandidateIncompleteV1 || inv.Version != 1 || inv.Tips != nil || inv.Headers != nil) {
			t.Fatalf("header owner after a refusal: %+v", inv)
		}
		if c.result == oiCapacity && established && c.uses[3] == 0 && (inv.Status != consensus.HeaderCandidateCapacityRefusedV1 || inv.Version != 2 || inv.Tips != nil || inv.Headers != nil) {
			t.Fatalf("header owner above its allowance: %+v", inv)
		}
		if c.route == consensus.OrdinaryPairPositiveTargetV1 { // One tip hash of 32 bytes and headers of 148 bytes.
			received := c.set(initSet())
			cxEqual(t, "inventory version", inv.Version, uint64(2))
			hcInvExact(t, "inventory", inv, received[len(received)-1:], received, uint64(32+148*len(received)))
		}
	}
	w.runs()
	got := w.out.Decision
	if c.message != "" {
		cxEqual(t, "identity error", got.Cause, error(&consensus.TxError{Code: consensus.BLOCK_ERR_LINKAGE_INVALID, Msg: c.message}))
		got.Cause = nil
	}
	if got != c.decision || !established && w.out.Publication.Changed {
		t.Fatalf("decision %+v with publication %+v, want %+v", got, w.out.Publication, c.decision)
	}
	var published HeaderCandidatePublication148V1
	if established {
		published = oiPublished(c.set(initSet())...)
	}
	cxEqual(t, "publication", w.out.Publication, published)
	w.refused("pair", c.result, nil, oiOld(false, c.result, c.route))
	s := w.source
	cxEqual(t, "uses", [4]int{s.protects, s.calls, s.inventories, s.guards}, c.uses)
	cxEqual(t, "selection, held protection and last release", []any{w.out.Selection == nil, s.held, released}, []any{true, 0, []any{false, false, nil, uint64(0)}})
	if s.calls != 0 {
		cxEqual(t, "observation of the producer", s.handed == saved, true)
	}
	w.disposed()
}

// oiOtherSets routes a set of another shape before its publication and a child of the genesis after it.
func oiOtherSets(t *testing.T) {
	routed := HeaderContextDecision148V1{Outcome: HeaderContextNoneligible148V1}
	const full, positive = consensus.OrdinaryPairFullSelectionV1, consensus.OrdinaryPairPositiveTargetV1
	for _, profile := range []mdbx.StorageProfileV1{mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1} {
		for _, c := range []oiHeaders{
			{name: "chain", set: func(h *initHeaders) initRecords { return append(make(initRecords, 0, 8), h.root, h.child, h.grand) }, decision: routed, route: full, uses: [4]int{1, 1}},
			{name: "chain above the genesis", set: func(h *initHeaders) initRecords { return initRecords{h.child, h.grand} }, decision: routed, route: full, uses: [4]int{1, 1}},
			{name: "siblings", set: func(h *initHeaders) initRecords { return initRecords{h.child, h.sib} }, decision: routed, route: full, uses: [4]int{1, 1}},
			{name: "child", set: func(h *initHeaders) initRecords { return append(make(initRecords, 0, 295_731), h.child) }, route: positive, uses: [4]int{1, 1, 1, 1}},
			{name: "genesis and child", set: func(h *initHeaders) initRecords { return initRecords{h.root, h.child} }, route: positive, uses: [4]int{1, 1, 1, 1}},
		} {
			c.change = func(*oiWorld) {}
			t.Run(fmt.Sprintf("%s %d", c.name, profile), func(t *testing.T) { oiRefusedSet(t, profile, c) })
		}
	}
}

// oiLaterVersion publishes another source right before the header guard is taken.
func oiLaterVersion(w *oiWorld) {
	w.source.atProtect = func() {
		tr := hcTr(w.r.host.headers, nil)
		tr.NewSource = obNext
		_, out := hcPublish(w.t, w.r.host.headers, tr)
		cxEqual(w.t, "later publication", out, HeaderCandidateOK148V1)
	}
}

// oiOtherInventories changes one part of the binding between the publication and its inventory. The real comparison refuses it
// before the header guard.
func oiOtherInventories(t *testing.T) {
	owner := func(change func(*HeaderCandidateOwner148V1)) func(*oiWorld) {
		return func(w *oiWorld) {
			w.source.atInventory = func() {
				headers := w.r.host.headers
				headers.mu.Lock()
				defer headers.mu.Unlock()
				change(headers)
			}
		}
	}
	inventory := func(change func(*consensus.HeaderCandidateInventory148V1)) func(*oiWorld) {
		return func(w *oiWorld) { w.source.alter = change }
	}
	for name, change := range map[string]func(*oiWorld){
		"version": inventory(func(inv *consensus.HeaderCandidateInventory148V1) { inv.Version++ }),
		"tip":     inventory(func(inv *consensus.HeaderCandidateInventory148V1) { inv.Tips[0][31]++ }),
		"header":  inventory(func(inv *consensus.HeaderCandidateInventory148V1) { inv.Headers[0][147]++ }),
		"no tip":  inventory(func(inv *consensus.HeaderCandidateInventory148V1) { inv.Tips, inv.Bytes = nil, 148 }),
		"two headers": inventory(func(inv *consensus.HeaderCandidateInventory148V1) {
			inv.Headers, inv.Bytes = append(inv.Headers, inv.Headers[0]), 328
		}),
		"source":        owner(func(o *HeaderCandidateOwner148V1) { o.source[0]++ }),
		"incarnation":   owner(func(o *HeaderCandidateOwner148V1) { o.incarnation++ }),
		"later version": owner(func(o *HeaderCandidateOwner148V1) { o.version.Add(1) }),
	} {
		c := oiHeaders{set: func(h *initHeaders) initRecords { return initRecords{h.root} }, change: change, result: oiInvariant, uses: [4]int{1, 1, 1}}
		t.Run(name, func(t *testing.T) { oiRefusedSet(t, mdbx.StorageProfilePrunedV1, c) })
	}
}

// oiAsked is a context that runs asked when the selection reads its state.
type oiAsked struct {
	context.Context
	asked func() error
}

func (c oiAsked) Err() error { return c.asked() }

// oiLaterSteps fails one listed later step of an installation by a change right before it, and the handoff by one after the last step.
func oiLaterSteps(t *testing.T) {
	selected := &paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1}
	mode := func(r *ordinaryInstaller) error { // It fails by its result, because an unwind runs the release on another goroutine.
		changed := os.Chmod(r.in.Root, 0o750)
		identity, err := r.host.lock.DirectoryIdentityV1(r.in.Root)
		if err = errors.Join(changed, err); err != nil || identity != r.host.identity {
			return fmt.Errorf("identity of the changed root %v, want %v: %w", identity, r.host.identity, err)
		}
		return r.host.checkRoot()
	}
	for _, c := range []struct {
		name, step string
		change     func(*ordinaryInstaller) error // returns the error that the step then meets
		is         error
		selection  *paircontrol.ResultV1
	}{
		{"root before the inspection", "inspect", mode, errOrdinaryBasisRoot, nil},
		{"root before the selection", "select", mode, errOrdinaryBasisRoot, nil},
		{"unregistered selector", "close", func(r *ordinaryInstaller) error {
			r.host.stores = slices.DeleteFunc(r.host.stores, func(store io.Closer) bool { return store == io.Closer(r.original) })
			return errOrdinaryBasisBound
		}, errOrdinaryBasisBound, selected},
		{"root before the reopening", "reopen", mode, errOrdinaryBasisRoot, selected},
		{"root before the end of the decision", "decision", mode, errOrdinaryBasisRoot, selected},
		{"root at the release of the producer", "handoff", mode, errOrdinaryBasisRoot, selected},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			var want error
			w.at = map[string]oiHook{c.step: func(r *ordinaryInstaller, step func() bool) bool {
				want = c.change(r)
				return step()
			}}
			if c.step == "handoff" {
				w.source.atRelease = func() { want = c.change(w.r) }
			}
			w.runs()
			oiRootError(t, w.out.Err, want, c.is)
			w.refused(c.step, "", w.out.Err, oiAccepted)
			reached := slices.Index(append(slices.Clone(oiLater), "handoff"), c.step)
			cxEqual(t, "selection and fresh selector", []any{w.out.Selection, w.r.selector == nil}, []any{c.selection, reached < 4})
			w.entered(oiLater[:min(reached+1, len(oiLater))]...)
			if c.step == "close" {
				journalHeaderMust(t, w.r.original.Close())
			}
			journalHeaderMust(t, os.Chmod(w.in.Root, 0o700))
			w.disposed()
		})
	}
}

// oiEndingContext cancels the context of the steps when the selection has returned. The first use precedes the other looks.
func oiEndingContext(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	after, end := context.WithCancel(t.Context())
	w.at = map[string]oiHook{"select": func(r *ordinaryInstaller, _ func() bool) bool {
		result, err := (*paircontrol.Store)(r.original).SelectFirstV1(after, r.id, r.binding)
		end()
		return r.selectionKept(result, err)
	}}
	w.ctx = after
	w.runs()
	w.succeeded()
	oiFirstUse(t, w, mdbx.StorageProfilePrunedV1)
	w.entered(oiLater...)
	cxEqual(t, "errors after the end", []any{w.out.Err, after.Err()}, []any{nil, context.Canceled})
}

// oiChangedVariable changes the request variable of the caller during the currency call and cancels the context once the selection
// has read it. The installation keeps its own request and reads the context that once.
func oiChangedVariable(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1, initSet().root)
	valid := w.in
	w.source.atCurrency = func() {
		w.in.Genesis.GenesisHash[0]++
		w.in.Genesis.ChainID[0]++
		w.in.DatabaseID[0]++
	}
	reads := 0
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ending := oiAsked{ctx, func() error {
		reads++
		defer cancel()
		return ctx.Err()
	}}
	w.install(ending)
	w.in = valid
	w.succeeded()
	cxEqual(t, "context reads and end", []any{reads, ctx.Err()}, []any{1, context.Canceled})
	record, err := (*paircontrol.Store)(w.installed.selector).ObserveV1()
	journalHeaderMust(t, err)
	cxEqual(t, "selected database", record.Selected.Database.DatabaseID, valid.DatabaseID)
	cxEqual(t, "selected identity", []any{record.Identity.ChainID, record.Identity.GenesisHash}, []any{valid.Genesis.ChainID, valid.Genesis.GenesisHash})
	journalHeaderMust(t, w.installed.host.selected.View(func(r *mdbx.Reader) error {
		root, present, err := r.ReadTreeRootBindingV1(1)
		cxEqual(t, "stored identity", []any{present, root.DatabaseID, root.ChainID, root.GenesisHash}, []any{true, valid.DatabaseID, valid.Genesis.ChainID, valid.Genesis.GenesisHash})
		return err
	}))
}

// oiRootChange alters the name of an installation root. is is the cause that its check then finds and result its token.
type oiRootChange struct {
	change func(t *testing.T, root string)
	is     error
	result string
}

func oiRootChanges() map[string]oiRootChange {
	return map[string]oiRootChange{
		"mode": {func(t *testing.T, root string) { journalHeaderMust(t, os.Chmod(root, 0o750)) }, errOrdinaryBasisRoot, oiInvariant},
		"another directory": {func(t *testing.T, root string) {
			journalHeaderMust(t, os.Rename(root, root+".moved"))
			journalHeaderMust(t, os.Mkdir(root, 0o700))
		}, syscall.EXDEV, oiInvariant},
		"absent name": {func(t *testing.T, root string) { journalHeaderMust(t, os.Rename(root, root+".moved")) }, fs.ErrNotExist, oiInvariant},
		"looping parent": {func(t *testing.T, root string) {
			parent := filepath.Dir(root)
			journalHeaderMust(t, os.Rename(parent, parent+".moved"))
			journalHeaderMust(t, os.Symlink(parent, parent))
		}, syscall.ELOOP, oiIO},
	}
}

// oiChangedRoot changes the root during the currency call of an establishment that then succeeds.
func oiChangedRoot(t *testing.T) {
	for name, c := range oiRootChanges() {
		t.Run(name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			var want error
			w.source.atCurrency = func() {
				c.change(t, w.in.Root)
				want = w.r.host.checkRoot()
			}
			w.first = oiUntouched(t, false)
			w.runs()
			oiRootError(t, w.out.Err, want, c.is)
			w.refused("pair", c.result, w.out.Err, oiOld(false, c.result, ""))
			obSame(t, "native error", w.out.Pair.Err, nil)
			cxEqual(t, "decision and established version", []any{w.out.Decision, w.out.Publication.Version}, []any{HeaderContextDecision148V1{}, uint64(2)})
			cxEqual(t, "inventories and guards", []int{w.source.inventories, w.source.guards}, []int{0, 0})
			obSame(t, "cleanup", w.out.Cleanup, nil)
			_, err := w.r.host.lock.DirectoryIdentityV1(w.in.Root)
			obSame(t, "ended lock of the root", err, syscall.EBADF)
		})
	}
}

// oiChangedNames changes a name right after the creation of the three owners. The synchronization of its directory or the root
// check after it refuses, before the native call.
func oiChangedNames(t *testing.T) {
	changes := oiRootChanges()
	for name, c := range map[string]struct {
		step, result string
		entry        string // the directory that cannot be opened, below the root
		change       func(t *testing.T, root string)
		is           error
	}{
		"parent": {"names", "", "..", changes["looping parent"].change, syscall.ELOOP},
		"root":   {"names", "", "", changes["absent name"].change, syscall.ENOENT},
		"database": {"names", "", "data", func(t *testing.T, root string) {
			journalHeaderMust(t, os.Rename(filepath.Join(root, "data"), filepath.Join(root, "moved")))
		}, syscall.ENOENT},
		"mode": {"pair", oiInvariant, "", changes["mode"].change, errOrdinaryBasisRoot},
	} {
		t.Run(name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			var want error = &fs.PathError{Op: "open", Path: filepath.Join(w.in.Root, c.entry), Err: c.is}
			w.drive(func(r *ordinaryInstaller) bool {
				cxEqual(t, "preparation", r.prepare(w.ctx), true)
				c.change(t, w.in.Root)
				if c.step == "pair" {
					want = r.host.checkRoot()
				}
				return r.run(w.account)
			})
			oiRootError(t, w.out.Err, want, c.is)
			pair := oiUncalled
			pair.Result = c.result
			w.refused(c.step, c.result, w.out.Err, pair)
			obSame(t, "cleanup", w.out.Cleanup, nil)
			_, err := w.r.host.lock.DirectoryIdentityV1(w.in.Root)
			obSame(t, "ended lock of the root", err, syscall.EBADF)
		})
	}
}

// oiSelectionResults hands one selection result to its real consumer after the clean native commit.
func oiSelectionResults(t *testing.T) {
	for _, c := range []struct {
		name   string
		result paircontrol.ResultV1
		err    error
	}{
		{"precommit", paircontrol.ResultV1{Truth: paircontrol.OLDV1}, oiLeaves("select_first", "precommit", "write")},
		{"unresolved", paircontrol.ResultV1{Truth: paircontrol.UNKNOWNV1, Latched: true}, oiLeaves("select_first", "unresolved", "sync")},
		{"postcommit new", paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1, Latched: true}, oiLeaves("select_first", "postcommit_new", "close")},
		{"error alone", paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1}, errors.New("late error")},
		{"latch alone", paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1, Latched: true}, nil},
		{"truth alone", paircontrol.ResultV1{Truth: paircontrol.OLDV1, Sequence: 1}, nil},
		{"sequence alone", paircontrol.ResultV1{Truth: paircontrol.NEWV1}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.at = map[string]oiHook{"select": func(r *ordinaryInstaller, _ func() bool) bool { return r.selectionKept(c.result, c.err) }}
			content := fmt.Sprintf("%#v", c.err)
			w.runs()
			if c.err == nil {
				w.contradicted("select", oiAccepted)
			} else {
				w.refused("select", "", c.err, oiAccepted)
			}
			cxEqual(t, "selection and content of its error", []any{*w.out.Selection, fmt.Sprintf("%#v", c.err)}, []any{c.result, content})
			w.entered("inspect", "select")
			w.unreopened()
			w.strict(1)
		})
	}
}

// unreopened requires that no fresh selector was opened and that the host closed the original one.
func (w *oiWorld) unreopened() {
	w.t.Helper()
	cxEqual(w.t, "no fresh selector", w.r.selector == nil, true)
	oiClosed(w.t, (*paircontrol.Store)(w.r.original))
}

// strict requires the disposal, then the three created names, the committed pair without a history and the given selector state.
func (w *oiWorld) strict(selector uint8) {
	w.t.Helper()
	w.disposed()
	data, err := mdbx.OpenTreeV1(filepath.Join(w.in.Root, "data"), w.in.Database, w.in.DatabaseID)
	journalHeaderMust(w.t, err)
	present, root := false, mdbx.RootBindingV1{}
	journalHeaderMust(w.t, data.View(func(r *mdbx.Reader) (err error) { _, present, err = r.ReadTreeAuthorityV1(); return err }))
	journalHeaderMust(w.t, data.View(func(r *mdbx.Reader) (err error) { root, _, err = r.ReadTreeRootBindingV1(1); return err }))
	control, err := paircontrol.OpenV1(filepath.Join(w.in.Root, "selector"), w.r.id)
	journalHeaderMust(w.t, err)
	record, err := control.ObserveV1()
	journalHeaderMust(w.t, errors.Join(err, control.CloseV1(), data.Close()))
	names, err := filepath.Glob(filepath.Join(w.in.Root, "*"))
	cxEqual(w.t, "created names", []any{names, err}, []any{[]string{filepath.Join(w.in.Root, "data"), filepath.Join(w.in.Root, "policy"), filepath.Join(w.in.Root, "selector")}, nil})
	cxEqual(w.t, "committed pair, its root and selector", []any{present, root.RootDigest, record.Selector}, []any{true, sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")), selector})
}

// oiClosed requires the closed refusal of the next observation.
func oiClosed(t *testing.T, store *paircontrol.Store) {
	t.Helper()
	_, err := store.ObserveV1()
	oiSameLeaves(t, err, "observe", "closed")
}

func oiCanceledSelection(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reads := 0
	w.ctx = oiAsked{ctx, func() error {
		reads++
		return ctx.Err()
	}}
	w.at = map[string]oiHook{"select": func(_ *ordinaryInstaller, step func() bool) bool { cancel(); return step() }}
	w.runs()
	oiCanceled(t, w.out.Err)
	w.refused("select", "", w.out.Err, oiAccepted)
	w.entered("inspect", "select")
	cxEqual(t, "context reads and selection", []any{reads, w.out.Selection}, []any{1, &paircontrol.ResultV1{}})
	w.unreopened()
	w.strict(1)
}

// oiRecordComparison requires one other field than the selected record holds. The equal record, another value in memory, passes last.
func oiRecordComparison(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	w.at = map[string]oiHook{"reopen": func(r *ordinaryInstaller, _ func() bool) bool {
		store, err := paircontrol.OpenV1(filepath.Join(w.in.Root, "selector"), r.id)
		journalHeaderMust(t, err)
		compare := func(role **ordinaryInstallationControl, change func(*paircontrol.RecordV1)) bool {
			pair := r.binding
			want := paircontrol.RecordV1{Identity: r.id, Sequence: 1, Selector: 2, Selected: &pair}
			change(&want)
			return r.openSelector("reopen", role, want, func(string, paircontrol.IdentityV1) (*paircontrol.Store, error) { return store, nil })
		}
		for name, change := range map[string]func(*paircontrol.RecordV1){
			"installation": func(r *paircontrol.RecordV1) { r.Identity.InstallationID[0]++ },
			"root":         func(r *paircontrol.RecordV1) { r.Identity.DatabaseRoot = "/other" },
			"sequence":     func(r *paircontrol.RecordV1) { r.Sequence++ },
			"selector":     func(r *paircontrol.RecordV1) { r.Selector = 3 },
			"no pair":      func(r *paircontrol.RecordV1) { r.Selected = nil },
			"form":         func(r *paircontrol.RecordV1) { r.Selected.Database.Form = 1 },
			"location":     func(r *paircontrol.RecordV1) { r.Selected.Database.Location = "date" },
			"database":     func(r *paircontrol.RecordV1) { r.Selected.Database.DatabaseID[31]++ },
			"current":      func(r *paircontrol.RecordV1) { r.Selected.CurrentGeneration++ },
			"lag":          func(r *paircontrol.RecordV1) { r.Selected.LagGeneration++ },
			"stamp":        func(r *paircontrol.RecordV1) { r.Selected.AuthoritySequence++ },
			"intent":       func(r *paircontrol.RecordV1) { r.Intent = new(paircontrol.IntentV1) },
			"retired":      func(r *paircontrol.RecordV1) { r.Retired = new(paircontrol.RetirementV1) },
		} {
			var role *ordinaryInstallationControl
			if compare(&role, change) || r.out.Step != "reopen record" || r.out.Result != oiInvariant || r.out.Err == nil {
				t.Errorf("record with another %s: %+v", name, r.out)
			}
			r.out.Step, r.out.Result, r.out.Err = "", "", nil
		}
		return compare(&r.selector, func(*paircontrol.RecordV1) {})
	}}
	w.runs()
	w.succeeded()
}
