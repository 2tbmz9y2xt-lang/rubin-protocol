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
	"path/filepath"
	"slices"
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

// oiSource is one producer with its own state. It refuses to advance while it is held and reports its uses to at.
type oiSource struct {
	id                     [32]byte
	complete               bool
	received               initRecords
	revision               uint64
	bare, detached         bool // a protection without a release, or of another observation
	held, released         int
	protects, calls        int
	protected, handed      *OrdinaryHeaders148V1
	answer                 func() (bool, error)
	atCurrency, atRelease  func()
	inventories, guards    int
	atInventory, atProtect func()
}

func (s *oiSource) ProtectV1(o *OrdinaryHeaders148V1) (*OrdinaryHeaders148V1, func()) {
	s.protects, s.protected = s.protects+1, o
	if s.bare {
		return o, nil
	}
	s.held++
	release := func() {
		if s.atRelease != nil {
			s.atRelease()
		}
		s.held, s.released = s.held-1, s.released+1
	}
	if s.detached {
		return new(OrdinaryHeaders148V1), release
	}
	return o, release
}

func (s *oiSource) CurrentV1(o *OrdinaryHeaders148V1) (bool, error) {
	s.calls, s.handed = s.calls+1, o
	if s.atCurrency != nil {
		s.atCurrency()
	}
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
	if v.source.atInventory != nil {
		v.source.atInventory()
	}
	return v.HeaderCandidateOwner148V1.Inventory148V1(limit)
}

func (v *oiView) ProtectV1(version uint64) (bool, func()) {
	v.source.guards++
	if v.source.atProtect != nil {
		v.source.atProtect()
	}
	return v.HeaderCandidateOwner148V1.ProtectV1(version)
}

// oiWorld is one request with its source. denied and entries are the first admission after an unsettled one.
type oiWorld struct {
	t         *testing.T
	in        OrdinaryInstallationRequestV1
	source    *oiSource
	r         *ordinaryInstaller
	first     func(*ordinaryInstaller)         // runs after that admission and before the final close
	around    func(*ordinaryInstaller, func()) // runs the native step, with nil directly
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
	w := &oiWorld{t: t, ctx: t.Context(), source: &oiSource{id: [32]byte{8}, complete: true, received: received, revision: 1}}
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

// install calls the installation itself.
func (w *oiWorld) install(ctx context.Context) {
	w.t.Helper()
	w.installed, w.out = InstallOrdinaryMDBX(ctx, w.in)
}

// drive repeats the frame of the installation around work, so that a test can reach its owners between the steps.
func (w *oiWorld) drive(work func(*ordinaryInstaller)) {
	w.t.Helper()
	r := &ordinaryInstaller{in: &w.in, release: func() {}}
	w.r = r
	if !r.createRoot() {
		w.t.Fatalf("root: %+v", r.out)
	}
	defer func() {
		if !r.settled {
			w.denied, _ = r.host.admit(r.host.headers, obCount(&w.entries))
			if w.first != nil {
				w.first(r)
			}
		}
		w.installed, w.out = r.finish()
	}()
	r.admitted(func() { work(r) })
}

// prepared creates the owners and replaces the header view by its recorder. It stops the test on a failure.
func (w *oiWorld) prepared(r *ordinaryInstaller) {
	w.t.Helper()
	if !r.prepare() || !r.dispatch() {
		w.t.Fatalf("preparation: %+v", r.out)
	}
	r.pair.Headers = &oiView{r.host.headers, w.source}
}

// runs drives the owners through the real native step and the real later steps.
func (w *oiWorld) runs() {
	w.t.Helper()
	w.drive(func(r *ordinaryInstaller) {
		w.prepared(r)
		w.native(r, func() { r.run(w.ctx) })
	})
}

func (w *oiWorld) native(r *ordinaryInstaller, run func()) {
	if w.around != nil {
		w.around(r, run)
	} else {
		run()
	}
}

// settles is run with settle in place of the later steps.
func (w *oiWorld) settles(settle func(*ordinaryInstaller)) {
	w.t.Helper()
	w.drive(func(r *ordinaryInstaller) {
		w.prepared(r)
		w.native(r, func() {
			r.pair.Err = r.in.Reservations.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
				return account.WithReservation(ordinaryInstallationBytes, func() error {
					defer func() { r.release() }()
					r.pair.InitializeV1(account, nil, func() { settle(r) })
					return r.pair.Err
				})
			})
		})
		r.settled = r.pair.Result == consensus.OrdinaryPairAcceptedV1 && r.out.Step == ""
	})
}

// oiEnding is a context that oiSteps cancels between the return of the selection and the use of its result.
type oiEnding struct {
	context.Context
	cancel context.CancelFunc
}

// oiSteps runs the later steps in their order. at runs before each of them and ends them with false.
func oiSteps(ctx context.Context, r *ordinaryInstaller, at func(step string) bool) {
	for _, step := range []struct {
		name string
		run  func() bool
	}{
		{"inspect", func() bool {
			return r.kept("inspect", r.host.checkRoot(), true) && r.inspectionKept(r.host.selected.Inspect())
		}},
		{"select", func() bool {
			if !r.kept("select", r.host.checkRoot(), true) {
				return false
			}
			result, err := r.original.store.SelectFirstV1(ctx, r.id, r.binding)
			if ending, ok := ctx.(oiEnding); ok {
				ending.cancel()
			}
			return r.selectionKept(result, err)
		}},
		{"close", func() bool { return r.kept("close", r.host.closeStore(r.original), true) }},
		{"reopen", r.reopenSelector},
		{"transfer", func() bool { return r.kept("transfer", r.host.checkRoot(), true) }},
	} {
		if !at(step.name) || !step.run() {
			return
		}
	}
}

var oiAccepted = consensus.OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthNew, Stage: 3, Index: -1, Handed: true, Result: "ACCEPTED"}

// oiOld is a refusal of the native owner before a write.
func oiOld(handed bool, result, route string) consensus.OrdinaryPairOutcomeV1 {
	return consensus.OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: 1, Index: -1, Handed: handed, Result: result, Route: route}
}

// refused requires the failed step with its token and exact error, the native tuple without its error, no installation and
// the refused first admission before the final close.
func (w *oiWorld) refused(step, result string, err error, pair consensus.OrdinaryPairOutcomeV1) {
	w.t.Helper()
	got := w.out.Pair
	got.Err, got.Target = nil, mdbx.RecoveryTargetV1{}
	if w.installed != nil || w.out.Step != step || w.out.Result != result || got != pair {
		w.t.Fatalf("installed %t, step %q result %q pair %+v (%v), want step %q result %q pair %+v", w.installed != nil, w.out.Step, w.out.Result, got, w.out.Err, step, result, pair)
	}
	obSame(w.t, step+" primary", w.out.Err, err)
	cxEqual(w.t, "first admission after the failure", []any{w.denied, w.entries}, []any{ordinaryBasisUnavailable, 0})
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
	obRootFree(w.t, "after the cleanup", w.in.Root, w.r.host.identity)
	w.again()
}

// again requires that another installation at the same path is refused with the cause of the name.
func (w *oiWorld) again() {
	w.t.Helper()
	installed, out := InstallOrdinaryMDBX(w.t.Context(), w.in)
	if installed != nil || out.Step != "root" || !errors.Is(out.Err, fs.ErrExist) {
		w.t.Fatalf("second installation: %t %+v", installed != nil, out)
	}
}

// retained requires the exact cleanup error and a root that stays held.
func (w *oiWorld) retained(want error) {
	w.t.Helper()
	obSame(w.t, "cleanup", w.out.Cleanup, want)
	obRootHeld(w.t, "after an unproved close", w.in.Root)
}

// unused requires that the source, the header owner and the reservations were not used.
func (w *oiWorld) unused() {
	w.t.Helper()
	s := w.source
	cxEqual(w.t, "source uses", []int{s.protects, s.calls, s.inventories, s.guards}, []int{0, 0, 0, 0})
}

func (r *ordinaryInstaller) present(t *testing.T) (present, verified bool) {
	t.Helper()
	journalHeaderMust(t, r.host.selected.View(func(reader *mdbx.Reader) (err error) {
		verified = reader.RequireCanonicalOwnerVerificationV1() == nil
		_, present, err = reader.ReadTreeAuthorityV1()
		return err
	}))
	return present, verified
}

// oiUntouched requires the first Store use without a pair or a verification, then the unselected control.
func oiUntouched(t *testing.T) func(*ordinaryInstaller) {
	return func(r *ordinaryInstaller) {
		present, verified := r.present(t)
		record, err := r.original.store.ObserveV1()
		cxEqual(t, "native and selector state", []any{present, verified, record, err}, []any{false, false, paircontrol.RecordV1{Identity: r.id, Selector: 1}, nil})
		cxEqual(t, "header guards", hcInnerOf(r.host.headers).guards, uint64(0))
	}
}

func TestOrdinaryInstallationMDBX(t *testing.T) {
	t.Run("own charge", oiOwnCharge)
	t.Run("existing names", oiExistingNames)
	t.Run("occupied names", oiOccupiedNames)
	t.Run("first states", oiFirstStates)
	t.Run("constructor failures", oiConstructorFailures)
	t.Run("reopen failures", oiReopenFailures)
	t.Run("static refusals", oiStaticRefusals)
	t.Run("establishment input", oiEstablishmentInput)
	t.Run("refused headers", oiRefusedHeaders)
	t.Run("other sets", oiOtherSets)
	t.Run("header owner states", oiHeaderOwnerStates)
	t.Run("later steps", oiLaterSteps)
	t.Run("selector beside an error", oiSelectorBesideError)
	t.Run("changed root", oiChangedRoot)
	t.Run("selection results", oiSelectionResults)
	t.Run("canceled selection", oiCanceledSelection)
	t.Run("record comparison", oiRecordComparison)
}

// oiOwnCharge adds the real sizes of the values that live during the charge. A path is at most 768 bytes and one name.
func oiOwnCharge(t *testing.T) {
	const selectorPart, livePart = 196_608, 8_192
	cxEqual(t, "charge", []uint64{ordinaryInstallationBytes, ordinaryBasisJournalBytes}, []uint64{oiOwn, 7_048})
	if grant := obInstallHold + ordinaryInstallationBytes + 1_189; grant > obLane {
		t.Fatalf("native grant, own charge and plan copy take %d of %d bytes", grant, obLane)
	}
	live := uint64(0)
	for _, c := range []struct {
		name        string
		count, size uint64
	}{
		{"path", 4, 1024},
		{"publication", 1, 298},
		{"received record", 2, uint64(unsafe.Sizeof(HeaderCandidateRecord148V1{}))},
		{"Work", 2, 32 + 80},
		{"request", 1, uint64(unsafe.Sizeof(OrdinaryInstallationRequestV1{}))},
		{"received headers", 1, uint64(unsafe.Sizeof(OrdinaryHeaders148V1{}))},
		{"installer", 1, uint64(unsafe.Sizeof(ordinaryInstaller{}))},
		{"host", 1, uint64(unsafe.Sizeof(ordinaryBasisHost{}))},
		{"observation", 1, uint64(unsafe.Sizeof(initialHeaderObservation148{}))},
		{"protection", 1, uint64(unsafe.Sizeof(initialHeaderProtection148{}))},
		{"establishment input", 1, uint64(unsafe.Sizeof(initialHeaders148{}))},
		{"record", 2, uint64(unsafe.Sizeof(paircontrol.RecordV1{}))},
		{"selection result", 1, uint64(unsafe.Sizeof(paircontrol.ResultV1{}))},
		{"inspection", 1, uint64(unsafe.Sizeof(mdbx.Inspection{}))},
		{"selector holder", 2, uint64(unsafe.Sizeof(ordinaryInstallationControl{}))},
		{"function value", 3, 32},
	} {
		live += c.count * c.size
	}
	if live > livePart {
		t.Fatalf("live values take %d of %d bytes", live, livePart)
	}
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	w.install(t.Context())
	info, err := os.Stat(filepath.Join(w.in.Root, "selector", "outer-control.a"))
	journalHeaderMust(t, err)
	// An open that repairs the working file holds at most six images of it.
	if images := 6 * info.Size(); images <= 0 || images > selectorPart {
		t.Fatalf("selector images take %d of %d bytes", images, selectorPart)
	}
}

// oiExistingNames refuses a present root of each listed kind before any owner is created and leaves it as it was.
func oiExistingNames(t *testing.T) {
	for name, occupy := range map[string]func(root string) error{
		"empty directory":       func(root string) error { return os.Mkdir(root, 0o700) },
		"interrupted directory": func(root string) error { return os.MkdirAll(filepath.Join(root, "policy"), 0o700) },
		"symbolic link":         func(root string) error { return os.Symlink(filepath.Dir(root), root) },
		"dangling link":         func(root string) error { return os.Symlink("absent", root) },
	} {
		t.Run(name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			journalHeaderMust(t, occupy(w.in.Root))
			before, err := os.Lstat(w.in.Root)
			journalHeaderMust(t, err)
			names, _ := os.ReadDir(w.in.Root)
			for range 2 {
				w.install(t.Context())
				cause := w.out.Err
				w.out.Err = nil
				if w.installed != nil || !errors.Is(cause, syscall.EEXIST) {
					t.Fatalf("installed %t, error %v", w.installed != nil, cause)
				}
				cxEqual(t, "outcome", w.out, OrdinaryInstallationOutcomeV1{Step: "root"})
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

// oiOccupiedNames occupies one name below the root before the owners are created. Later owners are not created.
func oiOccupiedNames(t *testing.T) {
	for _, c := range []struct {
		name, step string
		present    []string
	}{
		{"policy", "policy", []string{"policy"}},
		{"selector", "selector", []string{"policy", "selector"}},
		{"data", "database", []string{"data", "policy", "selector"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.drive(func(r *ordinaryInstaller) {
				journalHeaderMust(t, os.Mkdir(filepath.Join(w.in.Root, c.name), 0o700))
				cxEqual(t, "preparation", r.prepare(), false)
			})
			var engine *mdbx.EngineError
			if c.name != "data" && !errors.Is(w.out.Err, syscall.EEXIST) || c.name == "data" && (!errors.As(w.out.Err, &engine) || engine.Operation != "create" || engine.Class != mdbx.EngineInvalidInput || engine.Code != 17) {
				t.Fatalf("cause %v", w.out.Err)
			}
			w.refused(c.step, "", w.out.Err, consensus.OrdinaryPairOutcomeV1{})
			cxEqual(t, "selection and decision", []any{w.out.Selection, w.out.Decision, w.out.Publication}, []any{(*paircontrol.ResultV1)(nil), HeaderContextDecision148V1{}, HeaderCandidatePublication148V1{}})
			w.unused()
			w.disposed()
			var names []string
			entries, err := os.ReadDir(w.in.Root)
			journalHeaderMust(t, err)
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			cxEqual(t, "created names", names, c.present)
			occupied, err := os.ReadDir(filepath.Join(w.in.Root, c.name))
			cxEqual(t, "occupied directory", []any{len(occupied), err}, []any{0, nil})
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

// oiFirstStates changes one field of the first policy View or of the first selector record at their comparison.
func oiFirstStates(t *testing.T) {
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
			w.drive(func(r *ordinaryInstaller) {
				view := oiPolicy(t, r)
				cxEqual(t, "unchanged View", r.initialPolicy(view, nil), true)
				change(&view)
				cxEqual(t, "changed View", r.initialPolicy(view, nil), false)
			})
			w.contradicted("policy view", consensus.OrdinaryPairOutcomeV1{})
			w.unused()
			w.disposed()
		})
	}
	unread := errors.New("unread View")
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	w.drive(func(r *ordinaryInstaller) {
		oiPolicy(t, r)
		cxEqual(t, "unread View", r.initialPolicy(policycontrol.View{}, unread), false)
	})
	w.refused("policy view", "", unread, consensus.OrdinaryPairOutcomeV1{})
}

// oiLeaves is one constructor failure with its ordered causes.
func oiLeaves(operation, code string, causes ...string) error {
	leaves := make([]error, 0, len(causes))
	for _, cause := range causes {
		leaves = append(leaves, errors.New(cause))
	}
	if operation == "" {
		return errors.Join(append([]error{policycontrol.ErrRefused}, leaves...)...)
	}
	return &paircontrol.ErrorV1{Operation: operation, Code: code, Cause: errors.Join(leaves...)}
}

// oiSameLeaves requires the operation, the code and the ordered causes that a selector error had before the call.
func oiSameLeaves(t *testing.T, got error, operation, code string, count int) {
	t.Helper()
	var control *paircontrol.ErrorV1
	if !errors.As(got, &control) || control.Operation != operation || control.Code != code || any(control.Unwrap()) != any(control.Cause) {
		t.Fatalf("error %v, want %s/%s", got, operation, code)
	}
	joined, ok := any(control.Cause).(interface{ Unwrap() []error })
	if count != 0 && (!ok || len(joined.Unwrap()) != count) {
		t.Fatalf("causes %v, want %d", control.Cause, count)
	}
}

// oiConstructorFailures hands errors without a Store to the real results of the three constructors.
func oiConstructorFailures(t *testing.T) {
	first := func(r *ordinaryInstaller) paircontrol.RecordV1 {
		return paircontrol.RecordV1{Identity: r.id, Selector: 1}
	}
	t.Run("policy", func(t *testing.T) {
		failure := oiLeaves("", "", "failed release")
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		w.drive(func(r *ordinaryInstaller) {
			cxEqual(t, "policy", r.kept("policy", r.host.openPolicy(func() (*policycontrol.Store, error) { return nil, failure }), true), false)
			cxEqual(t, "registered Stores", len(r.host.stores), 0)
		})
		w.refused("policy", "", failure, consensus.OrdinaryPairOutcomeV1{})
		w.disposed()
	})
	for _, c := range []struct {
		code   string
		leaves []string
	}{{"unresolved", []string{"write", "close", "release"}}, {"postcommit_new", []string{"close", "release"}}, {"busy", nil}} {
		t.Run("selector "+c.code, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			failure, calls := oiLeaves("create", c.code, c.leaves...), 0
			w.drive(func(r *ordinaryInstaller) {
				oiPolicy(t, r)
				opened := r.openSelector("selector", &r.original, first(r), func(dir string, id paircontrol.IdentityV1) (*paircontrol.Store, error) {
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
			})
			w.refused("selector", "", failure, consensus.OrdinaryPairOutcomeV1{})
			oiSameLeaves(t, w.out.Err, "create", c.code, len(c.leaves))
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
		w.drive(func(r *ordinaryInstaller) {
			oiPolicy(t, r)
			cxEqual(t, "database", r.kept("database", openOrdinaryBasisStore(r.host, &r.host.selected, func() (*mdbx.Store, error) { return nil, failure }), true), false)
		})
		w.refused("database", "", failure, consensus.OrdinaryPairOutcomeV1{})
		w.disposed()
	})
}

// oiReopenFailures hands errors without a Store to the real result of the reopening, after both clean commits.
func oiReopenFailures(t *testing.T) {
	for _, code := range []string{"unreadable", "missing"} {
		t.Run(code, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			failure, calls := oiLeaves("open", code, "read", "close", "release"), 0
			empty := t.TempDir()
			journalHeaderMust(t, os.Chmod(empty, 0o700))
			w.settles(func(r *ordinaryInstaller) {
				oiSteps(t.Context(), r, func(step string) bool { return step != "reopen" })
				opened := r.openSelector("reopen", &r.selector, paircontrol.RecordV1{Identity: r.id}, func(_ string, id paircontrol.IdentityV1) (*paircontrol.Store, error) {
					calls++
					if code == "missing" {
						var store *paircontrol.Store
						store, failure = paircontrol.OpenV1(empty, id)
						return store, failure
					}
					return nil, failure
				})
				cxEqual(t, "opened, calls, holder and registered Stores", []any{opened, calls, r.selector == nil, len(r.host.stores)}, []any{false, 1, true, 2})
			})
			w.refused("reopen", "", failure, oiAccepted)
			oiSameLeaves(t, w.out.Err, "open", code, map[string]int{"unreadable": 3}[code])
			cxEqual(t, "missing file", errors.Is(w.out.Err, fs.ErrNotExist), code == "missing")
			cxEqual(t, "selection", *w.out.Selection, paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1})
			w.disposed()
		})
	}
}

// oiStaticRefusals reaches the static order through the prepared owners. No operation is opened.
func oiStaticRefusals(t *testing.T) {
	static := consensus.OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthOld, Index: -1, Result: oiInvariant}
	for _, c := range []struct {
		name, message string
		change        func(*OrdinaryInstallationRequestV1)
	}{
		{"image", "unsupported ordinary installation request kind", func(in *OrdinaryInstallationRequestV1) { in.Kind = 3 }},
		{"last publication byte", "published genesis context commitment mismatch", func(in *OrdinaryInstallationRequestV1) { in.Genesis.Published[297] ^= 1 }},
		{"last header byte", "published genesis context commitment mismatch", func(in *OrdinaryInstallationRequestV1) {
			in.Genesis.Published[147] ^= 1
			in.Genesis.ChainID = sha3.Sum256(append([]byte("RUBIN-GENESIS-v1"), in.Genesis.Published...))
		}},
		{"zero profile", "invalid ordinary installation storage profile", func(in *OrdinaryInstallationRequestV1) { in.Profile = 0 }},
		{"no reservations", "missing ordinary installation header view or reservation owner", func(in *OrdinaryInstallationRequestV1) { in.Reservations = nil }},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			c.change(&w.in)
			w.install(t.Context())
			if w.installed != nil || w.out.Step != "pair" || w.out.Result != oiInvariant || w.out.Err == nil || w.out.Err.Error() != c.message {
				t.Fatalf("outcome %+v, want %q", w.out, c.message)
			}
			obSame(t, "native error", w.out.Pair.Err, w.out.Err)
			w.out.Pair.Err = nil
			cxEqual(t, "native result", w.out.Pair, static)
			w.unused()
			obSame(t, "cleanup", w.out.Cleanup, nil)
			w.again()
		})
	}
	t.Run("absent header owner", func(t *testing.T) {
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		w.drive(func(r *ordinaryInstaller) {
			headers := r.host.headers
			if !r.prepare() {
				t.Fatalf("preparation: %+v", r.out)
			}
			r.host.headers = nil
			defer func() { r.host.headers = headers }()
			cxEqual(t, "dispatch", r.dispatch(), false)
		})
		w.contradicted("pair", static)
	})
	t.Run("replay intent", func(t *testing.T) {
		w := oiNew(t, mdbx.StorageProfilePrunedV1)
		w.in.Kind = consensus.OrdinaryPairReplayIntentV1
		w.install(t.Context())
		want := consensus.OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthOld, Index: -1, Route: consensus.OrdinaryPairReplayRouteV1}
		cxEqual(t, "outcome", w.out, OrdinaryInstallationOutcomeV1{Step: "pair", Pair: want})
		w.unused()
	})
}

// oiEstablishmentInput compares the input of the establishment with the original observation and its producer.
func oiEstablishmentInput(t *testing.T) {
	h := initSet()
	w := oiNew(t, mdbx.StorageProfilePrunedV1, h.root, h.child)
	w.drive(func(r *ordinaryInstaller) {
		w.prepared(r)
		in := r.initialHeaders()
		if in.observation == nil || in.protection == nil {
			t.Fatalf("missing observation or protection: %+v", in)
		}
		cxEqual(t, "producer binding", in.observation.producer == initialHeaderCurrency148(r), true)
		cxEqual(t, "protection", []any{in.protection.owner == r.host.headers, in.protection.observation == in.observation}, []any{true, true})
		cxEqual(t, "observation", []any{in.observation.source, in.observation.complete, len(in.observation.received), &in.observation.received[0] == &w.in.Headers.Received[0]}, []any{[32]byte{8}, true, 2, true})
		cxEqual(t, "publication", []any{&in.genesis.Published[0] == &w.in.Genesis.Published[0], in.provenance, in.readErr}, []any{true, [32]byte{9}, nil})
		current, err := in.observation.producer.CurrentV1(in.observation)
		cxEqual(t, "answer", []any{current, err, w.source.handed == w.in.Headers, w.source.protected == w.in.Headers}, []any{true, nil, true, true})
		cxEqual(t, "advance while protected", w.source.advance(nil), false)
		r.release()
		cxEqual(t, "advance after the release", w.source.advance(nil), true)
		r.kept("interrupted", errors.New("interrupted"), true)
	})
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
		{"detached protection", none, func(w *oiWorld) { w.source.detached = true }, decision(4, 0, nil), "", oiInvariant, "", [4]int{1}},
		{"superseded empty set", none, func(w *oiWorld) { cxEqual(w.t, "advance", w.source.advance(initRecords{initSet().child}), true) }, decision(3, 0, nil), "", oiStale, "", [4]int{1, 1}},
		{"stale with an error", none, answer(false, wrapped), decision(3, 0, wrapped), "", oiStale, "", [4]int{1, 1}},
		{"current with an error", none, answer(true, wrapped), decision(2, 0, wrapped), "", oiRecovery, "", [4]int{1, 1}},
		{"inventory allowance", root, func(w *oiWorld) { w.in.Candidates.MaxSnapshotBytes = 179 }, decision(0, 0, nil), "", oiCapacity, "", [4]int{1, 1, 1}},
	} {
		t.Run(c.name, func(t *testing.T) { oiRefusedSet(t, mdbx.StorageProfilePrunedV1, c) })
	}
}

// oiSubstitute replaces the publication by another one that commits to its own identity.
func oiSubstitute(w *oiWorld) {
	block := w.in.Genesis.Published
	binary.LittleEndian.PutUint64(block[140:], binary.LittleEndian.Uint64(block[140:])+1)
	w.in.Genesis.GenesisHash = sha3.Sum256(block[:148])
	w.in.Genesis.ChainID = sha3.Sum256(append([]byte("RUBIN-GENESIS-v1"), block...))
}

// oiRefusedSet requires the complete decision beside its result, then no effect on the Store, the selector or the root.
func oiRefusedSet(t *testing.T, profile mdbx.StorageProfileV1, c oiHeaders) {
	w := oiNew(t, profile, c.set(initSet())...)
	c.change(w)
	saved := w.in.Headers
	w.source.atRelease = func() { // The native read has ended, and no header guard is left.
		present, verified := w.r.present(t)
		cxEqual(t, "pair, verification and guards at the release", []any{present, verified, hcInnerOf(w.r.host.headers).guards}, []any{false, false, uint64(0)})
	}
	established := c.decision == HeaderContextDecision148V1{} && c.message == ""
	w.first = func(r *ordinaryInstaller) {
		oiUntouched(t)(r)
		inv := r.host.headers.Inventory148V1(4096)
		if !established && (inv.Status != consensus.HeaderCandidateIncompleteV1 || inv.Version != 1 || inv.Tips != nil || inv.Headers != nil) {
			t.Fatalf("header owner after a refusal: %+v", inv)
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
	if !established {
		cxEqual(t, "publication", w.out.Publication, HeaderCandidatePublication148V1{})
	}
	w.refused("pair", c.result, nil, oiOld(false, c.result, c.route))
	s := w.source
	cxEqual(t, "uses", [4]int{s.protects, s.calls, s.inventories, s.guards}, c.uses)
	cxEqual(t, "selection and held protection", []any{w.out.Selection == nil, s.held}, []any{true, 0})
	if s.calls != 0 {
		cxEqual(t, "observation of the producer", s.handed == saved, true)
	}
	w.disposed()
}

// oiOtherSets routes a set of another shape before its publication and a child of the genesis after it.
func oiOtherSets(t *testing.T) {
	routed := HeaderContextDecision148V1{Outcome: HeaderContextNoneligible148V1}
	for _, profile := range []mdbx.StorageProfileV1{mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1} {
		for _, c := range []oiHeaders{
			{name: "chain", set: func(h *initHeaders) initRecords { return initRecords{h.root, h.child, h.grand} }},
			{name: "chain above the genesis", set: func(h *initHeaders) initRecords { return initRecords{h.child, h.grand} }},
			{name: "siblings", set: func(h *initHeaders) initRecords { return initRecords{h.child, h.sib} }},
		} {
			c.change, c.decision, c.route, c.uses = func(*oiWorld) {}, routed, consensus.OrdinaryPairFullSelectionV1, [4]int{1, 1}
			t.Run(fmt.Sprintf("%s %d", c.name, profile), func(t *testing.T) { oiRefusedSet(t, profile, c) })
		}
		for name, genesis := range map[string]bool{"child": false, "genesis and child": true} {
			t.Run(fmt.Sprintf("%s %d", name, profile), func(t *testing.T) { oiPositive(t, profile, genesis) })
		}
	}
}

// oiPositive requires the publication and the complete inventory of the received records, then the reached target alone.
func oiPositive(t *testing.T, profile mdbx.StorageProfileV1, genesis bool) {
	h := initSet()
	received, payload := initRecords{h.child}, uint64(180)
	if genesis {
		received, payload = initRecords{h.root, h.child}, 328
	}
	w := oiNew(t, profile, received...)
	w.first = func(r *ordinaryInstaller) {
		oiUntouched(t)(r)
		inv := r.host.headers.Inventory148V1(4096)
		cxEqual(t, "inventory version", inv.Version, uint64(2))
		hcInvExact(t, "inventory", inv, received[len(received)-1:], received, payload)
	}
	w.runs()
	w.refused("pair", "", nil, oiOld(false, "", consensus.OrdinaryPairPositiveTargetV1))
	cxEqual(t, "decision and publication", []any{w.out.Decision, w.out.Publication}, []any{HeaderContextDecision148V1{}, HeaderCandidatePublication148V1{Changed: true, Version: 2, Added: hcHashes(received...), Retired: [][32]byte{}}})
	cxEqual(t, "target", w.out.Pair.Target, mdbx.RecoveryTargetV1{ChainID: w.in.Genesis.ChainID, GenesisHash: h.genesis, TipHash: h.child.Hash, TipHeight: 1, CumulativeChainwork: [40]byte{39: 2}})
	cxEqual(t, "uses", [4]int{w.source.protects, w.source.calls, w.source.inventories, w.source.guards}, [4]int{1, 1, 1, 1})
	w.disposed()
}

// oiHeaderOwnerStates meets the real header owner unestablished and at a version after the published one.
func oiHeaderOwnerStates(t *testing.T) {
	for _, c := range []struct {
		name, result string
		change       func(*oiWorld, *ordinaryInstaller)
		uses         [4]int
	}{
		{"unestablished", oiRecovery, func(_ *oiWorld, r *ordinaryInstaller) { r.pair.Establish = func() bool { return true } }, [4]int{0, 0, 1, 0}},
		{"later version", oiStale, func(w *oiWorld, r *ordinaryInstaller) {
			w.source.atProtect = func() {
				tr := hcTr(r.host.headers, nil)
				tr.NewSource = obNext
				_, out := hcPublish(t, r.host.headers, tr)
				cxEqual(t, "later publication", out, HeaderCandidateOK148V1)
			}
		}, [4]int{1, 1, 1, 1}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.first = oiUntouched(t)
			w.around = func(r *ordinaryInstaller, run func()) { c.change(w, r); run() }
			w.runs()
			w.refused("pair", c.result, nil, oiOld(false, c.result, ""))
			cxEqual(t, "uses", [4]int{w.source.protects, w.source.calls, w.source.inventories, w.source.guards}, c.uses)
			w.disposed()
		})
	}
}

// oiAsked is a context that runs asked when the selection reads its state.
type oiAsked struct {
	context.Context
	asked func() error
}

func (c oiAsked) Err() error { return c.asked() }

// oiLaterSteps fails the later steps of the installation itself by a change of their owners before or during them.
func oiLaterSteps(t *testing.T) {
	selected := &paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1}
	for _, c := range []struct {
		name, step string
		protect    func(root string)
		ask        func(*ordinaryInstaller) error
		is         error
		selection  *paircontrol.ResultV1
	}{
		{"root before the inspection", "inspect", func(root string) { journalHeaderMust(t, os.Chmod(root, 0o750)) }, nil, errOrdinaryBasisRoot, nil},
		{"canceled selection", "select", nil, func(*ordinaryInstaller) error { return context.Canceled }, context.Canceled, &paircontrol.ResultV1{}},
		{"unregistered selector", "close", nil, func(r *ordinaryInstaller) error {
			r.host.stores = slices.DeleteFunc(r.host.stores, func(store io.Closer) bool { return store == io.Closer(r.original) })
			return nil
		}, errOrdinaryBasisBound, selected},
		{"root before the reopening", "reopen", nil, func(r *ordinaryInstaller) error { return os.Chmod(r.in.Root, 0o750) }, errOrdinaryBasisRoot, selected},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			if c.protect != nil {
				w.source.atProtect = func() { c.protect(w.in.Root) }
			}
			w.ctx = oiAsked{t.Context(), func() error {
				if c.ask == nil {
					return nil
				}
				return c.ask(w.r)
			}}
			w.runs()
			if !errors.Is(w.out.Err, c.is) {
				t.Fatalf("error %v, want %v", w.out.Err, c.is)
			}
			w.refused(c.step, "", w.out.Err, oiAccepted)
			cxEqual(t, "selection and fresh selector", []any{w.out.Selection, w.r.selector == nil}, []any{c.selection, true})
			if c.step == "close" {
				journalHeaderMust(t, w.r.original.Close())
			}
		})
	}
}

// oiSelectorBesideError returns a usable selector Store beside an error. The host keeps and closes exactly that Store.
func oiSelectorBesideError(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	failure := errors.New("late constructor error")
	var store *paircontrol.Store
	w.drive(func(r *ordinaryInstaller) {
		oiPolicy(t, r)
		opened := r.openSelector("selector", &r.original, paircontrol.RecordV1{Identity: r.id, Selector: 1}, func(dir string, id paircontrol.IdentityV1) (*paircontrol.Store, error) {
			journalHeaderMust(t, os.Mkdir(dir, 0o700))
			var err error
			store, err = paircontrol.CreateV1(dir, id, paircontrol.NewInstallationProofV1{Identity: id})
			journalHeaderMust(t, err)
			return store, failure
		})
		if opened || r.original == nil || r.original.store != store || len(r.host.stores) != 2 {
			t.Fatalf("custody of the selector: opened %t, holder %v, %d Stores", opened, r.original, len(r.host.stores))
		}
	})
	w.refused("selector", "", failure, consensus.OrdinaryPairOutcomeV1{})
	oiClosed(t, store)
	w.disposed()
}

// oiRootChanges alters the name of an installation root in the listed ways.
func oiRootChanges(t *testing.T) map[string]struct {
	change func(root string)
	is     error
	result string
} {
	must := func(err error) { journalHeaderMust(t, err) }
	return map[string]struct {
		change func(root string)
		is     error
		result string
	}{
		"mode":              {func(root string) { must(os.Chmod(root, 0o750)) }, errOrdinaryBasisRoot, oiInvariant},
		"another directory": {func(root string) { must(os.Rename(root, root+".moved")); must(os.Mkdir(root, 0o700)) }, syscall.EXDEV, oiInvariant},
		"absent name":       {func(root string) { must(os.Rename(root, root+".moved")) }, fs.ErrNotExist, oiInvariant},
		"looping parent": {func(root string) {
			parent := filepath.Dir(root)
			must(os.Rename(parent, parent+".moved"))
			must(os.Symlink(parent, parent))
		}, syscall.ELOOP, oiIO},
	}
}

// oiChangedRoot changes the root while the source is asked, so that the check after the publication meets the change, and
// separately before the operation.
func oiChangedRoot(t *testing.T) {
	for name, c := range oiRootChanges(t) {
		t.Run(name, func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.source.atCurrency = func() { c.change(w.in.Root) }
			w.first = oiUntouched(t)
			w.runs()
			if !errors.Is(w.out.Err, c.is) {
				t.Fatalf("root error %v, want %v", w.out.Err, c.is)
			}
			w.refused("pair", c.result, w.out.Err, oiOld(false, c.result, ""))
			obSame(t, "native error", w.out.Pair.Err, nil)
			cxEqual(t, "established version, inventories and guards", []any{w.out.Decision, w.out.Publication.Version, w.source.inventories, w.source.guards}, []any{HeaderContextDecision148V1{}, uint64(2), 0, 0})
			obSame(t, "cleanup", w.out.Cleanup, nil)
		})
		t.Run(name+" before the operation", func(t *testing.T) {
			w := oiNew(t, mdbx.StorageProfilePrunedV1)
			w.drive(func(r *ordinaryInstaller) {
				cxEqual(t, "preparation", r.prepare(), true)
				c.change(w.in.Root)
				cxEqual(t, "dispatch", r.dispatch(), false)
			})
			if !errors.Is(w.out.Err, c.is) {
				t.Fatalf("root error %v, want %v", w.out.Err, c.is)
			}
			w.refused("pair", c.result, w.out.Err, consensus.OrdinaryPairOutcomeV1{Truth: mdbx.CommitTruthOld, Index: -1, Result: c.result})
			w.unused()
			obSame(t, "cleanup", w.out.Cleanup, nil)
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
			w.settles(func(r *ordinaryInstaller) {
				oiSteps(t.Context(), r, func(step string) bool { return step != "select" })
				if r.selectionKept(c.result, c.err) {
					r.closeAndReopen()
				}
			})
			if c.err == nil {
				w.contradicted("select", oiAccepted)
			} else {
				w.refused("select", "", c.err, oiAccepted)
			}
			cxEqual(t, "selection", *w.out.Selection, c.result)
			w.unreopened()
			w.disposed()
		})
	}
}

func (r *ordinaryInstaller) closeAndReopen() {
	_ = r.kept("close", r.host.closeStore(r.original), true) && r.reopenSelector()
}

// unreopened requires that no fresh selector was opened and that the host closed the original one.
func (w *oiWorld) unreopened() {
	w.t.Helper()
	if w.r.selector != nil {
		w.t.Fatal("selector was reopened")
	}
	oiClosed(w.t, w.r.original.store)
}

// oiClosed requires the closed refusal of the next observation.
func oiClosed(t *testing.T, store *paircontrol.Store) {
	t.Helper()
	_, err := store.ObserveV1()
	oiSameLeaves(t, err, "observe", "closed", 0)
}

func oiCanceledSelection(t *testing.T) {
	w := oiNew(t, mdbx.StorageProfilePrunedV1)
	ctx, cancel := context.WithCancel(t.Context())
	w.settles(func(r *ordinaryInstaller) {
		oiSteps(ctx, r, func(step string) bool {
			if step == "select" {
				cancel()
			}
			return true
		})
	})
	var control *paircontrol.ErrorV1
	if !errors.As(w.out.Err, &control) || control.Operation != "select_first" || control.Code != "precommit" {
		t.Fatalf("canceled selection: %v", w.out.Err)
	}
	obSame(t, "cause", control.Cause, ctx.Err())
	w.refused("select", "", w.out.Err, oiAccepted)
	cxEqual(t, "selection", w.out.Selection, &paircontrol.ResultV1{})
	w.unreopened()
	w.disposed()
}

// oiRecordComparison changes one field of an equal record that has pointers of its own.
func oiRecordComparison(t *testing.T) {
	id := paircontrol.IdentityV1{Identity: policycontrol.Identity{InstallationID: [32]byte{0x11}, ChainID: [32]byte{1}, GenesisHash: [32]byte{2}, Profile: policycontrol.ProfileV1}, DatabaseRoot: "/root"}
	record := func() paircontrol.RecordV1 {
		return paircontrol.RecordV1{Identity: id, Sequence: 1, Selector: 2, Selected: &paircontrol.PairBindingV1{Database: paircontrol.DatabaseLocationV1{Form: 2, Location: "data", DatabaseID: obDatabase}, CurrentGeneration: 1, LagGeneration: 2, AuthoritySequence: 5}}
	}
	equal := &ordinaryInstaller{}
	cxEqual(t, "equal record", []any{equal.recordKept("record", record(), record(), nil), equal.out.Step}, []any{true, ""})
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
		t.Run(name, func(t *testing.T) {
			r, got := &ordinaryInstaller{}, record()
			change(&got)
			if r.recordKept("record", record(), got, nil) || r.out.Step != "record" || r.out.Result != oiInvariant || r.out.Err == nil {
				t.Fatalf("changed record: %+v", r.out)
			}
		})
	}
	first := paircontrol.RecordV1{Identity: id, Selector: 1}
	r, got := &ordinaryInstaller{}, record()
	cxEqual(t, "pair in a first record", []any{r.recordKept("record", first, got, nil), r.out.Result}, []any{false, oiInvariant})
	failure := errors.New("failed observation")
	r = &ordinaryInstaller{}
	cxEqual(t, "failed observation", r.recordKept("record", first, paircontrol.RecordV1{}, failure), false)
	cxEqual(t, "failed observation outcome", r.out, OrdinaryInstallationOutcomeV1{Step: "record", Err: failure})
}
