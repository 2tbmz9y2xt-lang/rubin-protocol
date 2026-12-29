//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"bytes"
	"crypto/sha3"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"math/big"
	"os"
	"reflect"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/filelock"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

// Fixed parts of the use charges: one inventory value, and one policy View 144, Receipt 112, Cursors 16, Incident 128,
// Admission 80, intent 256, six fields of 1024, a second View and one slice header.
const (
	obInventoryValue uint64 = 72
	// obCopies is one source, one hash, one target, eight integers of ten words and three funding values.
	obCopies  uint64 = 48 + 2*32 + 8*(32+80) + 3*16
	obJournal uint64 = 144 + 112 + 16 + 128 + 80 + 256 + 6*1024 + 144 + 24
)

type obJournalSetup func(dir string, id policycontrol.Identity) *policycontrol.Store

// obInstalled opens the policy Store before MDBX, connects the published genesis natively and establishes records on
// the durable genesis parent, which makes External true for its children.
func obInstalled(t *testing.T, profile mdbx.StorageProfileV1, limits HeaderCandidateLimits148V1, journal obJournalSetup, records func(*obWorld) []HeaderCandidateRecord148V1) *obWorld {
	t.Helper()
	w := obNew(t, profile, limits)
	w.openPolicy(journal)
	w.openSelected()
	w.connect()
	w.establish(records(w)...)
	return w
}

func obDefault(t *testing.T) *obWorld {
	t.Helper()
	return obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, obSingleton)
}

func obSingleton(w *obWorld) []HeaderCandidateRecord148V1 {
	return []HeaderCandidateRecord148V1{hctxPublication(w.h1, true)}
}

func obLinked(w *obWorld) []HeaderCandidateRecord148V1 {
	return []HeaderCandidateRecord148V1{hctxPublication(w.h1, true), hctxPublication(w.h2, false)}
}

func obSiblings(w *obWorld) []HeaderCandidateRecord148V1 {
	return []HeaderCandidateRecord148V1{hctxPublication(w.h1, true), hctxPublication(w.sibling, true)}
}

func obDescendant(w *obWorld) []HeaderCandidateRecord148V1 {
	return []HeaderCandidateRecord148V1{hctxPublication(w.h2, true)}
}

func (w *obWorld) seed(key, value []byte, err error) error {
	return errors.Join(err, mdbx.FixtureSeedRawRow(w.selected, 0, key, value))
}

// seedRoles writes the empty CURRENT 1 and LAG 2 roles that the native genesis connect requires.
func (w *obWorld) seedRoles() error {
	authority, err := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: w.profile, ActiveGenerationID: 1, NextGenerationID: 3, Phase: 1, Lifecycle: 1}, LagGenerationID: 2}.Encode()
	err = w.seed([]byte{2}, authority, err)
	for generation := byte(1); generation <= 2; generation++ {
		binding, bindingErr := mdbx.RootBindingV1{DatabaseID: obDatabase, CommitmentVersion: 1, ChainID: w.config.installation.ChainID, GenesisHash: w.config.installation.GenesisHash, RootDigest: sha3.Sum256([]byte("RUBIN_UTXO_TREE_V1\x00")), Assurance: mdbx.TreeAssuranceV1{Kind: 1}}.Encode()
		err = errors.Join(err, w.seed([]byte{0x10, 0, 0, 0, 0, 0, 0, 0, generation}, mdbx.LogicalCounterValue(0, 0), nil), w.seed([]byte{0x11, 0, 0, 0, 0, 0, 0, 0, generation}, binding, bindingErr))
	}
	return err
}

// connect applies the published genesis through the native writer and reads the OLD roles and endpoint back.
func (w *obWorld) connect() {
	w.t.Helper()
	w.admitted("genesis connect", func() error {
		if err := w.seedRoles(); err != nil {
			return err
		}
		id := w.config.installation
		out := consensus.ConnectPublishedInitial148GenesisMDBX(w.selected, w.owner, w.block, w.block, id.ChainID, id.GenesisHash, obDatabase, 1)
		if out.Result != "ACCEPTED" || out.Truth != mdbx.CommitTruthNew || out.Stage != 3 {
			w.t.Fatalf("genesis connect: %+v", out)
		}
		return w.readOld()
	})
}

// obReadOld reads the OLD roles and endpoint on r.
func obReadOld(r *mdbx.Reader) (ordinaryBasisOld, error) {
	authority, _, err := r.ReadTreeAuthorityV1()
	if err != nil {
		return ordinaryBasisOld{}, err
	}
	active := authority.Authority
	root, _, err := r.ReadTreeRootBindingV1(active.ActiveGenerationID)
	return ordinaryBasisOld{profile: active.ActiveProfile, current: active.ActiveGenerationID, lag: authority.LagGenerationID, endpoint: root.Endpoint}, err
}

// readOld reads OLD in a View of its own and requires that of the published genesis.
func (w *obWorld) readOld() error {
	w.t.Helper()
	err := w.selected.View(func(r *mdbx.Reader) (err error) { w.old, err = obReadOld(r); return err })
	if want := w.genesisOld(); err == nil && w.old != want {
		w.t.Fatalf("installed OLD %+v, want %+v", w.old, want)
	}
	return err
}

// genesisOld is the OLD state after the published genesis in CURRENT 1 beside an empty LAG 2.
func (w *obWorld) genesisOld() ordinaryBasisOld {
	return ordinaryBasisOld{profile: w.profile, current: 1, lag: 2, endpoint: mdbx.TreeEndpointV1{Kind: 1, BlockHash: w.config.installation.GenesisHash, CumulativeChainwork: [40]byte{39: 1}}}
}

func obCountInventory(runs *int) func(*consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error) {
	return func(*consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error) {
		return obCount(runs)()
	}
}

// request binds the current target afresh. The caller sets the account.
func (w *obWorld) request() (r *ordinaryBasisRequest) {
	w.t.Helper()
	w.admitted("bind", func() error { r = w.bound(nil); return nil })
	return r
}

// bound binds the current target under a held admission.
func (w *obWorld) bound(account *mdbx.OperationAccount) *ordinaryBasisRequest {
	r := &ordinaryBasisRequest{installation: w.config.installation, policy: w.policy, path: w.host.bind(w.old, w.target), old: w.old, limit: w.limit}
	r.funding.account = account
	return r
}

// under runs work under one admission and one account.
func (w *obWorld) under(work func(*mdbx.OperationAccount)) {
	w.t.Helper()
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		w.admitted("held admission", func() error { work(a); return nil })
	})
}

// use runs one use in an admission of its own.
func (w *obWorld) use(r *ordinaryBasisRequest, action func() error) (ordinaryBasisDisposition, error) {
	return w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) { return w.host.use(r, action) })
}

func (w *obWorld) run(r *ordinaryBasisRequest, action func() error) (d ordinaryBasisDisposition, err error) {
	w.t.Helper()
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		d, err = w.use(r, action)
	})
	return d, err
}

// enters requires one fresh use to run its action exactly once.
func (w *obWorld) enters(what string) {
	w.t.Helper()
	entered := 0
	d, err := w.run(w.request(), func() error { entered++; return nil })
	obResult(w.t, what, d, err, ordinaryBasisEntered, nil)
	cxEqual(w.t, what+" actions", entered, 1)
}

// refuses requires the exact refusal, no action and no guard left.
func (w *obWorld) refuses(what string, r *ordinaryBasisRequest, want ordinaryBasisDisposition, wantErr error) {
	w.t.Helper()
	entered := 0
	d, err := w.run(r, func() error { entered++; return nil })
	obResult(w.t, what, d, err, want, wantErr)
	w.unentered(what, entered)
}

// refusesBeforePolicy holds a policy transaction. It refuses the protected policy View, so a refusal that first asked for
// that View would differ. View and Membership stay readable and are not observed here.
func (w *obWorld) refusesBeforePolicy(what string, r *ordinaryBasisRequest, want ordinaryBasisDisposition) {
	w.t.Helper()
	tx := obBegin(w.t, w.policy)
	w.refuses(what, r, want, nil)
	_, err := tx.Abort()
	obSame(w.t, what+" held transaction", err, nil)
}

// staged repeats the observation and decision of use without its origin and availability checks. between runs after the
// Complete inventory and before its protection.
func (w *obWorld) staged(between func(*consensus.HeaderCandidateInventory148V1)) (entered int, d ordinaryBasisDisposition, err error) {
	w.t.Helper()
	return w.phased(between, func() {})
}

// phased is staged with within run under the current guard before the decision.
func (w *obWorld) phased(between func(*consensus.HeaderCandidateInventory148V1), within func()) (entered int, d ordinaryBasisDisposition, err error) {
	w.t.Helper()
	h, r := w.host, w.request()
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		d, err = h.admit(h.headers, func() (ordinaryBasisDisposition, error) {
			return h.observe(r.funding, ordinaryBasisRequestBytes, r.limit, func(inv *consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error) {
				between(inv)
				return h.protect(inv.Version, func() (ordinaryBasisDisposition, error) {
					within()
					return h.qualify(r, inv, func() error { entered++; return nil })
				})
			})
		})
	})
	return entered, d, err
}

// held reports the first protection missing at a point inside the action.
func (w *obWorld) held() error {
	if tx, err := w.policy.Begin(); tx != nil || any(err) != any(policycontrol.ErrBusy) {
		return errors.Join(errors.New("policy Begin was not busy"), err)
	}
	if w.guards() != 1 || w.host.headers.VersionV1() != 2 {
		return errors.New("header guard is not held at version 2")
	}
	retired := make(chan ordinaryBasisDisposition, 1)
	go func() { retired <- w.host.retire(w.host.headers) }()
	select {
	case d := <-retired:
		if d != ordinaryBasisBusy {
			return errors.New("host retirement was not busy")
		}
	case <-time.After(5 * time.Second):
		return errors.New("host retirement waited")
	}
	return nil
}

// policyIdle begins and ends one policy transaction.
func (w *obWorld) policyIdle() error {
	tx, err := w.policy.Begin()
	if err != nil {
		return err
	}
	_, err = tx.Abort()
	return err
}

// policyFree requires the next policy transaction to begin and end.
func (w *obWorld) policyFree(what string) {
	w.t.Helper()
	obSame(w.t, what, w.policyIdle(), nil)
}

func TestOrdinaryBasisMDBXFixture(t *testing.T) {
	t.Run("installed singleton", obInstalledSingleton)
	t.Run("charge sizes", obChargeSizes)
	t.Run("paid phases", obPaidPhases)
	t.Run("wide journal View", obWideView)
	t.Run("inventory limits", obInventoryLimits)
	t.Run("journal states", obJournalStates)
	t.Run("request origins", obRequestOrigins)
	t.Run("stale bindings", obStaleBindings)
	t.Run("fields outside the comparison", obUncomparedFields)
	t.Run("endpoint domain", obEndpointDomain)
	t.Run("parent endpoint", obParentEndpoint)
	t.Run("retired parent", obRetiredParent)
	t.Run("native profile change", obNativeProfile)
	t.Run("live Reader", obLiveReader)
	t.Run("endpoint before the genesis", obPreGenesisEndpoint)
	t.Run("root mode", obRootMode)
	t.Run("root before use", obRootBeforeUse)
	t.Run("lost source", obLostSource)
	t.Run("retired record", obRetiredRecord)
	t.Run("unusable owners", obUnusableOwners)
	t.Run("ended data Store", obEndedStore)
	t.Run("unproved Stores", obUnprovedStores)
	t.Run("proved Stores", obProvedStores)
	t.Run("nested Store changes", obNestedStoreChanges)
	t.Run("early closed roles", obEarlyRoles)
	t.Run("unwound host close", obUnwoundHostClose)
	t.Run("held admission", obHeldAdmission)
	t.Run("held root mode", obHeldRootMode)
	t.Run("loss under an admission", obHeldLoss)
	t.Run("closed under protection", obClosedBeforeTarget)
	t.Run("contention", obContention)
	t.Run("idle lifetime", obIdleLifetime)
	t.Run("host calls", obHostCalls)
	t.Run("exits", obExits)
	t.Run("release order", obReleaseOrder)
	t.Run("waiting publication", obWaitingPublication)
	t.Run("cleanup", obCleanup)
	t.Run("cleanup order", obCleanupOrder)
	t.Run("two cleanup failures", func(t *testing.T) { obBusyPolicyClose(t, 9) })
	t.Run("busy policy close", func(t *testing.T) { obBusyPolicyClose(t, 0) })
}

func obInstalledSingleton(t *testing.T) {
	for name, profile := range map[string]mdbx.StorageProfileV1{"pruned": mdbx.StorageProfilePrunedV1, "archive": mdbx.StorageProfileArchiveV1} {
		for request, latch := range map[string]bool{"": false, " with a pending latch request": true} {
			t.Run(name+request, func(t *testing.T) { obInstalledUse(t, profile, latch) })
		}
	}
}

func obInstalledUse(t *testing.T, profile mdbx.StorageProfileV1, latch bool) {
	w := obInstalled(t, profile, obLimits(), nil, obSingleton)
	if latch {
		w.policy.RequestLatch()
	}
	entered, atAction, atDefer := 0, error(nil), errors.New("deferred work did not run")
	d, err := w.run(w.request(), func() error {
		defer func() { atDefer = w.held() }()
		entered, atAction = entered+1, w.held()
		return nil
	})
	obResult(t, "use", d, err, ordinaryBasisEntered, nil)
	obSame(t, "protection at the action", atAction, nil)
	obSame(t, "protection at the last deferred work", atDefer, nil)
	cxEqual(t, "actions run", entered, 1)
	w.policyFree("after use")
	entered, d, err = w.staged(func(inv *consensus.HeaderCandidateInventory148V1) {
		cxEqual(t, "fresh inventory", *inv, consensus.HeaderCandidateInventory148V1{Status: consensus.HeaderCandidateCompleteV1, Version: 2, Tips: [][32]byte{w.h1.Hash}, Headers: [][148]byte{w.h1.Raw}, Bytes: 180})
	})
	obResult(t, "fresh use", d, err, ordinaryBasisEntered, nil)
	record, found := w.host.headers.LookupV1(w.h1.Hash)
	if entered != 1 || !found || record.Parent != w.config.installation.GenesisHash || record.Work.Cmp(big.NewInt(2)) != 0 {
		t.Fatalf("fresh use ran %d times, record %+v", entered, record)
	}
	cxEqual(t, "latch", w.policy.Latch(), policycontrol.LatchStatus{Requested: latch})
}

// pressured leaves spare bytes of one TreeOperation beside an independent full peer of the same aggregate.
func (w *obWorld) pressured(spare uint64, run func(*mdbx.OperationAccount)) {
	w.t.Helper()
	w.operation(mdbx.TreeOperation, func(peer *mdbx.OperationAccount) {
		journalHeaderMust(w.t, peer.WithReservation(obTree, func() error {
			w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
				journalHeaderMust(w.t, a.WithReservation(obTree-spare, func() error {
					run(a)
					cxEqual(w.t, "live bytes after the use", mdbx.FixtureReservationLive(w.owner), obAggregate-spare)
					return a.WithReservation(spare, obNothing)
				}))
			})
			return nil
		}))
	})
	cxEqual(w.t, "live bytes after the operations", mdbx.FixtureReservationLive(w.owner), uint64(0))
}

// obRequestSize is the size of the request with obCopies added.
func obRequestSize() uint64 {
	return uint64(reflect.TypeFor[ordinaryBasisRequest]().Size()) + obCopies
}

// obPaid is one use with spare bytes left in its operation.
type obPaid struct {
	name                  string
	limit, covered, spare uint64
	want                  ordinaryBasisDisposition
}

// paid runs the use of one row and requires its disposition, with the account's capacity error only on that refusal.
// It returns the action count and, from inside the action, the live bytes and the result of one further byte.
func (w *obWorld) paid(c obPaid) (entered int, live uint64, full error) {
	w.t.Helper()
	w.limit = c.limit
	r := w.request()
	r.funding.covered = c.covered
	w.pressured(c.spare, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		d, err := w.use(r, func() error {
			entered, live, full = entered+1, mdbx.FixtureReservationLive(w.owner), a.WithReservation(1, obNothing)
			return nil
		})
		obFunded(w.t, c.name, d, err, c.want)
	})
	return entered, live, full
}

// paidRefusal repeats a refused row with an idle policy Store and with a held transaction. The first run can reach a
// View read, the second refuses an earlier protected View.
func (w *obWorld) paidRefusal(c obPaid) {
	w.t.Helper()
	for _, hold := range []bool{false, true} {
		var tx *policycontrol.Tx
		if hold {
			tx = obBegin(w.t, w.policy)
		}
		entered, _, _ := w.paid(c)
		w.unentered(c.name, entered)
		if hold {
			_, err := tx.Abort()
			obSame(w.t, c.name+" held transaction", err, nil)
		}
	}
}

// obPart is a number of values of one real type with their listed size.
type obPart struct {
	name        string
	count, size uint64
	typ         reflect.Type
}

// obPartsSize compares the listed sizes with their real types and returns the sum of the real sizes.
func obPartsSize(t *testing.T, parts []obPart) (sum uint64) {
	t.Helper()
	for _, c := range parts {
		size := uint64(c.typ.Size())
		cxEqual(t, c.name+" size", size, c.size)
		sum += c.count * size
	}
	return sum
}

// obChargeSizes compares the listed parts, the test's own charges and the production charges with the real types.
func obChargeSizes(t *testing.T) {
	copies := obPartsSize(t, []obPart{
		{"live source", 1, 48, reflect.TypeFor[ordinaryBasisSource]()},
		{"hash looked up", 1, 32, reflect.TypeFor[[32]byte]()},
		{"target of the header", 1, 32, reflect.TypeOf(consensus.Initial148Header{}.Target)},
		{"integers of the work", 8, 32, reflect.TypeFor[big.Int]()},
		{"words of the work", 8, 80, reflect.TypeFor[[10]big.Word]()},
		{"funding", 3, 16, reflect.TypeFor[ordinaryBasisFunding]()},
	})
	journal := policycontrol.MaxIntentBytes + 6*policycontrol.MaxFieldBytes + obPartsSize(t, []obPart{
		{"View and its callback copy", 2, 144, reflect.TypeFor[policycontrol.View]()},
		{"Receipt", 1, 112, reflect.TypeFor[policycontrol.Receipt]()},
		{"Cursors", 1, 16, reflect.TypeFor[policycontrol.Cursors]()},
		{"Incident", 1, 128, reflect.TypeFor[policycontrol.Incident]()},
		{"Admission", 1, 80, reflect.TypeFor[policycontrol.Admission]()},
		{"Membership slice header", 1, 24, reflect.TypeFor[[]policycontrol.Row]()},
	})
	sorted := obPartsSize(t, []obPart{{"sorted headers", 2, 148, reflect.TypeFor[[148]byte]()}})
	inventory := uint64(reflect.TypeFor[consensus.HeaderCandidateInventory148V1]().Size())
	if copies != obCopies || sorted != obSorted || inventory != obInventoryValue || journal != obJournal {
		t.Fatalf("real copies %d sorted %d inventory %d journal %d, want %d, %d, %d and %d", copies, sorted, inventory, journal, obCopies, obSorted, obInventoryValue, obJournal)
	}
	for name, c := range map[string][2]uint64{
		"request":   {ordinaryBasisRequestBytes, obRequestSize()},
		"inventory": {ordinaryBasisInventoryBytes, inventory},
		"sorted":    {ordinaryBasisSortedBytes, sorted},
		"journal":   {ordinaryBasisJournalBytes, journal},
	} {
		if c[0] != c[1] {
			t.Fatalf("%s charge %d, want %d", name, c[0], c[1])
		}
	}
	obWorkBytes(t)
}

// obWorkBytes measures the heap bytes that one comparison of the work allocates with empty pools, the least of ten runs,
// for targets of one, three and four words, which divide differently. The charge has to cover them. Values that stay on the
// stack are not measured.
func obWorkBytes(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	old := mdbx.TreeEndpointV1{Kind: 1, CumulativeChainwork: [40]byte{39: 1}}
	for _, words := range []uint{1, 3, 4} {
		one, header := big.NewInt(1), consensus.Initial148Header{Version: 1}
		target := new(big.Int).Sub(new(big.Int).Lsh(one, 64*words), one)
		target.FillBytes(header.Target[:])
		work := new(big.Int).Div(new(big.Int).Lsh(one, 256), target)
		child := HeaderCandidateRecord148V1{Raw: consensus.EncodeInitial148Header(header), Height: 1, Work: work.Add(work, one)}
		least, extends := uint64(math.MaxUint64), false
		for range 10 {
			var before, after runtime.MemStats
			runtime.GC()
			runtime.GC()
			runtime.ReadMemStats(&before)
			extends = ordinaryBasisExtends(&child, &old)
			runtime.ReadMemStats(&after)
			least = min(least, after.TotalAlloc-before.TotalAlloc)
		}
		if !extends || least == 0 || least > 8*(32+80) {
			t.Fatalf("target of %d words: direct child %v, %d bytes allocated, want at most %d", words, extends, least, 8*(32+80))
		}
	}
}

func obPaidPhases(t *testing.T) {
	observation := obRequestSize() + obInventoryValue + obSorted + 180
	w := obDefault(t)
	atInventory := uint64(0) // before the journal grant
	entered, d, err := w.staged(func(*consensus.HeaderCandidateInventory148V1) { atInventory = mdbx.FixtureReservationLive(w.owner) })
	obResult(t, "observation charge", d, err, ordinaryBasisEntered, nil)
	cxEqual(t, "live bytes at the inventory and actions", []any{atInventory, entered}, []any{observation, 1})
	clipped := obRequestSize() + obInventoryValue + obSorted + 4096
	for _, c := range []obPaid{
		{"observation one byte short", 180, 0, observation - 1, ordinaryBasisCapacityRefused},
		{"observation at equality without a journal byte", 180, 0, observation, ordinaryBasisCapacityRefused},
		{"journal one byte short", 180, 0, observation + obJournal - 1, ordinaryBasisCapacityRefused},
		{"journal at equality", 180, 0, observation + obJournal, ordinaryBasisEntered},
		{"covered observation, journal one byte short", 180, observation, obJournal - 1, ordinaryBasisCapacityRefused},
		{"covered observation, journal at equality", 180, observation, obJournal, ordinaryBasisEntered},
		{"limit above the producer ceiling, one byte short", math.MaxUint64, 0, clipped + obJournal - 1, ordinaryBasisCapacityRefused},
		{"limit above the producer ceiling at equality", math.MaxUint64, 0, clipped + obJournal, ordinaryBasisEntered},
	} {
		if c.want != ordinaryBasisEntered {
			w.paidRefusal(c)
			continue
		}
		entered, live, full := w.paid(c)
		if entered != 1 || live != obAggregate || !mdbx.IsOperationReservationCapacity(full) {
			t.Fatalf("%s: action ran %d times, live %d, further byte %v", c.name, entered, live, full)
		}
	}
	w.limit = 180
	obRefusedBeforeRead(t, w, observation)
	obActionCapacity(t, w)
	obStaleWithoutJournal(t, w, observation)
	obClosedJournal(t, w, observation)
}

// obStaleWithoutJournal leaves no byte for the journal. A stale target is reported before that charge.
func obStaleWithoutJournal(t *testing.T, w *obWorld, observation uint64) {
	t.Helper()
	target := w.target
	w.target = hctxPublication(w.sibling, true)
	entered, _, _ := w.paid(obPaid{"stale target without a journal byte", 180, 0, observation, ordinaryBasisStale})
	w.target = target
	w.unentered("stale target without a journal byte", entered)
}

// obClosedJournal closes the policy Store. A charge one byte short is refused before that Store is read.
func obClosedJournal(t *testing.T, w *obWorld, observation uint64) {
	t.Helper()
	journalHeaderMust(t, w.policy.Close())
	short := obPaid{"closed journal one byte short", 180, 0, observation + obJournal - 1, ordinaryBasisCapacityRefused}
	entered, _, _ := w.paid(short)
	w.unentered(short.name, entered)
	w.refuses("closed journal", w.request(), ordinaryBasisJournalRefused, policycontrol.ErrClosed)
}

// obRefusedBeforeRead holds the header owner's mutex, so a read before the refused charge could not return.
func obRefusedBeforeRead(t *testing.T, w *obWorld, observation uint64) {
	t.Helper()
	r, entered := w.request(), 0
	w.pressured(observation-1, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		o := w.host.headers
		d, err := w.host.admit(o, func() (d ordinaryBasisDisposition, err error) {
			o.mu.Lock()
			defer o.mu.Unlock()
			hcWithin(t, "refused charge before a header read", func() { d, err = w.host.use(r, func() error { entered++; return nil }) })
			return d, err
		})
		obFunded(t, "refused charge", d, err, ordinaryBasisCapacityRefused)
		cxEqual(t, "actions after a refused charge", entered, 0)
	})
}

// obActionCapacity returns the account's own capacity refusal from an entered action.
func obActionCapacity(t *testing.T, w *obWorld) {
	t.Helper()
	r, own := w.request(), error(nil)
	d, err := w.run(r, func() error {
		own = r.funding.account.WithReservation(obTree, obNothing)
		return own
	})
	if !mdbx.IsOperationReservationCapacity(own) {
		t.Fatalf("action reservation: %v", own)
	}
	obResult(t, "capacity error of the action", d, err, ordinaryBasisEntered, own)
}

func obCommit(t *testing.T, tx *policycontrol.Tx, sequence uint64) {
	t.Helper()
	result, err := tx.Commit()
	got, known := result.Sequence()
	if err != nil || result.Truth != policycontrol.NEW || !known || got != sequence {
		t.Fatalf("journal commit %d: %+v %v", sequence, result, err)
	}
}

func obBegin(t *testing.T, s *policycontrol.Store) *policycontrol.Tx {
	t.Helper()
	tx, err := s.Begin()
	journalHeaderMust(t, err)
	return tx
}

func obReopenPolicy(t *testing.T, s *policycontrol.Store, dir string, id policycontrol.Identity) *policycontrol.Store {
	t.Helper()
	journalHeaderMust(t, s.Close())
	next, err := policycontrol.Open(dir, id)
	journalHeaderMust(t, err)
	return next
}

// obWideJournal commits an incident with an admission whose six fields and intent are at their ceilings.
func obWideJournal(t *testing.T) obJournalSetup {
	return func(dir string, id policycontrol.Identity) *policycontrol.Store {
		field := func(b byte) []byte { return bytes.Repeat([]byte{b}, policycontrol.MaxFieldBytes) }
		s := obCreatePolicy(t, dir, id)
		tx := obBegin(t, s)
		tx.AdmitOwner(policycontrol.OwnerH1, []byte{1})
		tx.Operation(policycontrol.ClassControl, 1)
		_, err := tx.ObserveIncident(policycontrol.Diagnosis{Height: 100, Hash: [32]byte{1}, Error: field(1), Source: field(2), Trigger: field(3)})
		journalHeaderMust(t, err)
		obCommit(t, tx, 1)
		tx = obBegin(t, s)
		tx.AdmitOwner(policycontrol.OwnerH1, bytes.Repeat([]byte{7}, policycontrol.MaxIntentBytes))
		tx.Operation(policycontrol.ClassCompoundControl, 0)
		tx.Batch(1, 2)
		journalHeaderMust(t, tx.ConsumeIntent(policycontrol.Admission{Old: field(4), Destination: field(5), Source: policycontrol.SourceGenesisReplay, Profile: policycontrol.ProfileV1, Ownership: field(6)}))
		obCommit(t, tx, 2)
		return obReopenPolicy(t, s, dir, id)
	}
}

func obWideView(t *testing.T) {
	w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), obWideJournal(t), obSingleton)
	view, err := w.policy.View()
	journalHeaderMust(t, err)
	used := cap(view.Receipt.Owner.Intent)
	for _, field := range [][]byte{view.Incident.Diagnosis.Error, view.Incident.Diagnosis.Source, view.Incident.Diagnosis.Trigger, view.Incident.Admission.Old, view.Incident.Admission.Destination, view.Incident.Admission.Ownership} {
		used += cap(field)
	}
	cxEqual(t, "wide View backing", used, 6400)
	total := obRequestSize() + obInventoryValue + obSorted + 180 + obJournal
	w.paidRefusal(obPaid{"wide View one byte short", 180, 0, total - 1, ordinaryBasisCapacityRefused})
	entered, _, _ := w.paid(obPaid{"wide View at equality", 180, 0, total, ordinaryBasisFullQualification})
	w.unentered("wide View at equality", entered)
	w.policyFree("after the wide View")
}

func obInventoryLimits(t *testing.T) {
	refused, full := ordinaryBasisCapacityRefused, ordinaryBasisFullQualification
	type step struct {
		limit uint64
		want  ordinaryBasisDisposition
	}
	for _, c := range []struct {
		name     string
		records  func(*obWorld) []HeaderCandidateRecord148V1
		producer uint64
		steps    []step
	}{
		{"singleton", obSingleton, 4096, []step{{179, refused}, {180, ordinaryBasisEntered}}},
		{"linked", obLinked, 4096, []step{{327, refused}, {328, full}}},
		{"siblings", obSiblings, 4096, []step{{180, refused}, {328, refused}, {359, refused}, {360, full}}},
		{"singleton above the producer ceiling", obSingleton, 179, []step{{180, refused}, {4096, refused}}},
		{"linked above the producer ceiling", obLinked, 327, []step{{328, refused}, {4096, refused}}},
		{"siblings above the producer ceiling", obSiblings, 359, []step{{360, refused}, {4096, refused}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			limits := obLimits()
			limits.MaxSnapshotBytes = c.producer
			w := obInstalled(t, mdbx.StorageProfilePrunedV1, limits, nil, c.records)
			for _, s := range c.steps {
				w.limit = s.limit
				if s.want == ordinaryBasisEntered {
					w.enters(c.name)
				} else {
					w.refusesBeforePolicy(c.name, w.request(), s.want)
				}
				inv := w.host.headers.Inventory148V1(s.limit)
				if s.want == refused {
					hcRefused(t, c.name, inv, consensus.HeaderCandidateCapacityRefusedV1, 2)
					continue
				}
				obShape(t, w, c.name, inv, 2)
			}
		})
	}
}

var obShapes = []struct {
	name    string
	records func(*obWorld) []HeaderCandidateRecord148V1
	limit   uint64
}{{"singleton", obSingleton, 180}, {"linked", obLinked, 328}, {"siblings", obSiblings, 360}}

// obShape requires the exact Complete inventory of one of the named record shapes.
func obShape(t *testing.T, w *obWorld, shape string, inv consensus.HeaderCandidateInventory148V1, version uint64) {
	t.Helper()
	h1, h2, sibling := hctxPublication(w.h1, true), hctxPublication(w.h2, false), hctxPublication(w.sibling, true)
	cxEqual(t, shape+" inventory version", inv.Version, version)
	switch shape {
	case "singleton":
		hcInvExact(t, shape, inv, []HeaderCandidateRecord148V1{h1}, []HeaderCandidateRecord148V1{h1}, 180)
	case "linked":
		hcInvExact(t, shape, inv, []HeaderCandidateRecord148V1{h2}, []HeaderCandidateRecord148V1{h1, h2}, 328)
	case "siblings":
		hcInvExact(t, shape, inv, []HeaderCandidateRecord148V1{h1, sibling}, []HeaderCandidateRecord148V1{h1, sibling}, 360)
	default:
		t.Fatalf("unknown shape %q", shape)
	}
}

func obJournalStates(t *testing.T) {
	t.Run("held transaction", func(t *testing.T) {
		w := obDefault(t)
		tx := obBegin(t, w.policy)
		w.refuses("held transaction", w.request(), ordinaryBasisJournalRefused, policycontrol.ErrBusy)
		if rows, err := w.policy.Membership(); err != nil || len(rows) != 0 {
			t.Fatalf("separate Membership: %d rows (%v)", len(rows), err)
		}
		_, err := tx.Abort()
		journalHeaderMust(t, err)
		w.enters("after abort")
	})
	t.Run("unresolved commit", obUnresolvedJournal)
	for _, c := range []struct {
		name   string
		change func(*testing.T, *policycontrol.Store)
	}{{"durable latch", obLatch}, {"removed row", obRemovedRow}} {
		t.Run(c.name, func(t *testing.T) {
			w := obDefault(t)
			c.change(t, w.policy)
			w.refuses(c.name, w.request(), ordinaryBasisFullQualification, nil)
			w.policyFree(c.name)
		})
	}
	t.Run("removed row after reopen", obReopenedRemovedRow)
}

func obReopenedRemovedRow(t *testing.T) {
	w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), func(dir string, id policycontrol.Identity) *policycontrol.Store {
		s := obCreatePolicy(t, dir, id)
		obRemovedRow(t, s)
		return obReopenPolicy(t, s, dir, id)
	}, obSingleton)
	w.refuses("removed row after reopen", w.request(), ordinaryBasisFullQualification, nil)
	w.policyFree("removed row after reopen")
	if rows, err := w.policy.Membership(); err != nil || len(rows) != 0 {
		t.Fatalf("noninitial Membership: %d rows (%v)", len(rows), err)
	}
}

// obLatch commits the durable latch as the only change of an initial journal.
func obLatch(t *testing.T, s *policycontrol.Store) {
	t.Helper()
	s.RequestLatch()
	result, err := s.PersistLatch(policycontrol.LatchProof{PredicateTrue: true, Basis: new(policycontrol.Guard).Qualify()})
	if err != nil || result.Truth != policycontrol.NEW {
		t.Fatalf("latch: %+v %v", result, err)
	}
}

func obPutRow(t *testing.T, s *policycontrol.Store) *policycontrol.Tx {
	t.Helper()
	tx := obBegin(t, s)
	tx.AdmitOwner(policycontrol.OwnerOrdinaryRecovery, []byte("producer"))
	tx.Operation(policycontrol.ClassCapture, 1)
	journalHeaderMust(t, tx.PutRow(policycontrol.KindReservation, []byte("r"), []byte("payload")))
	return tx
}

// obRemovedRow leaves sequence 2 with no row and an initial control record.
func obRemovedRow(t *testing.T, s *policycontrol.Store) {
	t.Helper()
	obCommit(t, obPutRow(t, s), 1)
	tx := obBegin(t, s)
	tx.AdmitOwner(policycontrol.OwnerOrdinaryRecovery, []byte("producer"))
	tx.Operation(policycontrol.ClassCapture, 2)
	journalHeaderMust(t, tx.DeleteRow(policycontrol.KindReservation, []byte("r")))
	obCommit(t, tx, 2)
	if v, err := s.View(); err != nil || v.Sequence != 2 || v.ControlSequence != 0 {
		t.Fatalf("removed row state %+v (%v)", v, err)
	}
}

func obUnresolvedJournal(t *testing.T) {
	w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), func(dir string, id policycontrol.Identity) *policycontrol.Store {
		journalHeaderMust(t, obCreatePolicy(t, dir, id).Close())
		s, err := policycontrol.FixtureOpenLoseNextCommitAckV1(dir, id, errors.New("lost acknowledgement"))
		journalHeaderMust(t, err)
		return s
	}, obSingleton)
	if result, err := obPutRow(t, w.policy).Commit(); result.Truth != policycontrol.UNKNOWN || !errors.Is(err, policycontrol.ErrUnresolved) {
		t.Fatalf("lost acknowledgement: %+v %v", result, err)
	}
	entered := 0
	d, err := w.run(w.request(), func() error { entered++; return nil })
	if d != ordinaryBasisJournalRefused || !errors.Is(err, policycontrol.ErrBusy) || !errors.Is(err, policycontrol.ErrUnresolved) || entered != 0 {
		t.Fatalf("unresolved journal: disposition %d (%v), action ran %d times", d, err, entered)
	}
	cxEqual(t, "refusal of the policy Store itself", fmt.Sprint(err), fmt.Sprint(w.policy.WithDependentViewV1(func(policycontrol.View) error { return nil })))
	result, err := w.policy.Recover()
	if sequence, _ := result.Sequence(); err != nil || result.Truth != policycontrol.NEW || sequence != 1 {
		t.Fatalf("recover: %+v %v", result, err)
	}
	w.refuses("recovered journal", w.request(), ordinaryBasisFullQualification, nil)
}

func obRequestOrigins(t *testing.T) {
	w, other := obDefault(t), obDefault(t)
	if w.host.headers.VersionV1() != other.host.headers.VersionV1() || w.host.headers.IncarnationV1() != other.host.headers.IncarnationV1() {
		t.Fatal("independent owners differ in version or incarnation")
	}
	foreign := other.request().path
	w.limit = 179 // One byte below the received singleton.
	for _, c := range []struct {
		name   string
		change func(*ordinaryBasisRequest)
	}{
		{"installation identity", func(r *ordinaryBasisRequest) { r.installation.InstallationID = [32]byte{8} }},
		{"network", func(r *ordinaryBasisRequest) { r.installation.ChainID[0] ^= 1 }},
		{"genesis", func(r *ordinaryBasisRequest) { r.installation.GenesisHash[0] ^= 1 }},
		{"policy Store", func(r *ordinaryBasisRequest) { r.policy = other.policy }},
		{"path host", func(r *ordinaryBasisRequest) { r.path.host = foreign.host }},
		{"path selected Store", func(r *ordinaryBasisRequest) { r.path.selected = foreign.selected }},
		{"borrowed path", func(r *ordinaryBasisRequest) { r.path = foreign }},
	} {
		r := w.request()
		c.change(r)
		w.refuses(c.name, r, ordinaryBasisWrongOrigin, nil)
		r.funding.account = nil
		entered := 0
		d, err := w.use(r, func() error { entered++; return nil })
		obResult(t, c.name+" without an account", d, err, ordinaryBasisWrongOrigin, nil)
		w.unentered(c.name+" without an account", entered)
	}
	w.limit = 180
	w.enters("original after foreign requests")
	other.enters("other installation after foreign requests")
}

// obStaleBindings changes one bound fact and keeps the received singleton, host and Stores. The first eight changes leave
// a difference between the binding and the current values, which a linked pair must not hide.
func obStaleBindings(t *testing.T) {
	w := obDefault(t)
	cases := []struct {
		name   string
		change func(*ordinaryBasisRequest)
	}{
		{"source version", func(r *ordinaryBasisRequest) { r.path.source.version = 1 }},
		{"source identity", func(r *ordinaryBasisRequest) { r.path.source.source = obNext }},
		{"source incarnation", func(r *ordinaryBasisRequest) { r.path.source.incarnation = 8 }},
		{"passed profile", func(r *ordinaryBasisRequest) { r.old.profile = mdbx.StorageProfileArchiveV1 }},
		{"current generation", func(r *ordinaryBasisRequest) { r.old.current = 2 }},
		{"lag generation", func(r *ordinaryBasisRequest) { r.old.lag = 3 }},
		{"passed endpoint hash", func(r *ordinaryBasisRequest) { r.old.endpoint.BlockHash = w.sibling.Hash }},
		{"passed endpoint work", func(r *ordinaryBasisRequest) { r.old.endpoint.CumulativeChainwork[39]++ }},
		{"sibling target", func(r *ordinaryBasisRequest) { r.path.target = hctxPublication(w.sibling, true) }},
		{"target hash", func(r *ordinaryBasisRequest) { r.path.target.Hash = w.sibling.Hash }},
		{"target bytes", func(r *ordinaryBasisRequest) { r.path.target.Raw = w.sibling.Raw }},
		{"absent target work", func(r *ordinaryBasisRequest) { r.path.target.Work = nil }},
		{"target work", func(r *ordinaryBasisRequest) {
			r.path.target.Work, r.path.old.endpoint.CumulativeChainwork[39], r.old.endpoint.CumulativeChainwork[39] = big.NewInt(3), 2, 2
		}},
		{"target parent", func(r *ordinaryBasisRequest) {
			r.path.target.Parent, r.path.old.endpoint.BlockHash, r.old.endpoint.BlockHash = w.sibling.Hash, w.sibling.Hash, w.sibling.Hash
		}},
		{"target height", func(r *ordinaryBasisRequest) {
			r.path.target.Height, r.path.old.endpoint.Height, r.old.endpoint.Height = 2, 1, 1
		}},
		{"endpoint parent", func(r *ordinaryBasisRequest) {
			r.path.old.endpoint.BlockHash, r.old.endpoint.BlockHash = w.sibling.Hash, w.sibling.Hash
		}},
		{"endpoint height", func(r *ordinaryBasisRequest) { r.path.old.endpoint.Height, r.old.endpoint.Height = 1, 1 }},
		{"endpoint work", func(r *ordinaryBasisRequest) {
			r.path.old.endpoint.CumulativeChainwork, r.old.endpoint.CumulativeChainwork = [40]byte{39: 2}, [40]byte{39: 2}
		}},
	}
	for _, c := range cases {
		r := w.request()
		c.change(r)
		w.refusesBeforePolicy(c.name, r, ordinaryBasisStale)
	}
	w.enters("original target")
	w = obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, obLinked)
	w.limit = 328
	for _, c := range cases[:8] {
		r := w.request()
		c.change(r)
		w.refusesBeforePolicy(c.name+" beside a linked pair", r, ordinaryBasisStale)
	}
}

// obUncomparedFields changes the External or the Provenance of the target. The received record keeps its own values.
func obUncomparedFields(t *testing.T) {
	w := obDefault(t)
	for _, c := range []struct {
		name   string
		change func(*HeaderCandidateRecord148V1)
	}{
		{"External", func(target *HeaderCandidateRecord148V1) { target.External = !target.External }},
		{"Provenance", func(target *HeaderCandidateRecord148V1) { target.Provenance[0] ^= 1 }},
	} {
		w.target = hctxPublication(w.h1, true)
		c.change(&w.target)
		w.enters(c.name)
	}
}

// obEndpointDomain receives one header at the named height and work. The OLD endpoint is one height below with the named
// less work. A child whose difference is the work of its header enters, with a header of work 1 above both domains too.
func obEndpointDomain(t *testing.T) {
	power := func(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }
	parent := decodeHexToBytes32(initial148GenesisBlockHashHex)
	one, two := cxMine(parent, 1_772_020_801, cxTarget(255)), cxMine(parent, 1_772_020_801, cxTarget(127))
	none := consensus.EncodeInitial148Header(consensus.Initial148Header{Version: 1, PrevBlockHash: parent})
	for _, c := range []struct {
		name   string
		raw    [148]byte
		height uint64
		work   *big.Int
		less   int64
		stale  bool
	}{
		{"both at their maximum", one, 0xffffffff, power(288), 1, false},
		{"height above its maximum", one, 0x100000000, power(288), 1, false},
		{"work above its maximum", one, 0xffffffff, new(big.Int).Add(power(288), big.NewInt(1)), 1, false},
		{"work above the endpoint width", one, 1, power(320), 1, false},
		{"height without a predecessor", one, 0, power(288), 1, true},
		{"work equal to the endpoint", one, 1, power(288), 0, true},
		{"work above that of the header", one, 1, power(288), 2, true},
		{"header of work two", two, 1, power(288), 2, false},
		{"work below that of a header of work two", two, 1, power(288), 1, true},
		{"header without a target", none, 1, big.NewInt(2), 1, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, func(w *obWorld) []HeaderCandidateRecord148V1 {
				w.target = hcExt(HeaderCandidateRecord148V1{Raw: c.raw, Hash: cxHash(c.raw), Parent: parent, Height: c.height, Work: c.work, Provenance: hcProvA})
				return []HeaderCandidateRecord148V1{w.target}
			})
			w.old.endpoint.Height = c.height - 1
			new(big.Int).Sub(c.work, big.NewInt(c.less)).FillBytes(w.old.endpoint.CumulativeChainwork[:])
			if c.stale {
				w.refuses(c.name, w.request(), ordinaryBasisStale, nil)
			} else {
				w.enters(c.name)
			}
		})
	}
}

// obParentEndpoint keeps the sole received child and changes only the OLD endpoint between two equal-height siblings.
func obParentEndpoint(t *testing.T) {
	w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, obDescendant)
	w.target = hctxPublication(w.h2, true)
	w.old.endpoint = mdbx.TreeEndpointV1{Kind: 1, Height: 1, BlockHash: w.sibling.Hash, CumulativeChainwork: [40]byte{39: 2}}
	w.refuses("sibling endpoint", w.request(), ordinaryBasisStale, nil)
	w.old.endpoint.BlockHash = w.h1.Hash
	w.enters("actual parent endpoint")
}

// obRetiredParent retires the first record of the linked pair. The second one keeps External false and extends the retired
// block, which is the OLD endpoint. The target claims a durable parent or does not.
func obRetiredParent(t *testing.T) {
	w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, obLinked)
	w.retireRecord()
	if record, found := w.host.headers.LookupV1(w.h2.Hash); !found || record.External {
		t.Fatalf("second record found %v, External %v", found, record.External)
	}
	w.old.endpoint = mdbx.TreeEndpointV1{Kind: 1, Height: 1, BlockHash: w.h1.Hash, CumulativeChainwork: [40]byte{39: 2}}
	for _, external := range []bool{false, true} {
		w.target = hctxPublication(w.h2, external)
		w.enters(map[bool]string{false: "target without the claim", true: "target with the claim"}[external])
	}
}

// obNativeProfile changes the profile of the open Store and reads OLD again.
func obNativeProfile(t *testing.T) {
	w := obInstalled(t, mdbx.StorageProfileArchiveV1, obLimits(), nil, obSingleton)
	earlier := w.request()
	out := w.selected.SelectPrunedTreeProfileV1(true, &mdbx.AuthorityPointV1{BlockHash: w.config.installation.GenesisHash}, w.owner)
	if out.Truth != mdbx.CommitTruthNew || out.Stage != 3 || out.Err != nil {
		t.Fatalf("profile change: %+v", out)
	}
	w.profile = mdbx.StorageProfilePrunedV1
	journalHeaderMust(t, w.readOld())
	earlier.old = w.old
	w.refusesBeforePolicy("binding from before the profile change", earlier, ordinaryBasisStale)
	w.enters("fresh binding after the profile change")
}

// obLiveReader reads OLD, binds and uses inside one live View of the selected Store. A binding of another OLD is stale.
func obLiveReader(t *testing.T) {
	w, entered := obDefault(t), 0
	w.under(func(a *mdbx.OperationAccount) {
		journalHeaderMust(t, w.selected.View(func(reader *mdbx.Reader) (err error) {
			w.old, err = obReadOld(reader)
			journalHeaderMust(t, err)
			action := func() error { entered++; return nil }
			r := w.bound(a)
			d, err := w.host.use(r, action)
			obResult(t, "use under the live Reader", d, err, ordinaryBasisEntered, nil)
			r.path.old.lag++
			d, err = w.host.use(r, action)
			obResult(t, "binding of another OLD under the live Reader", d, err, ordinaryBasisStale, nil)
			return nil
		}))
	})
	cxEqual(t, "actions under the live Reader", entered, 1)
}

// obPreGenesisEndpoint receives a record without a parent at height 1 with the work 1 of its header. Only the endpoint's
// kind separates it from a child.
func obPreGenesisEndpoint(t *testing.T) {
	w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, func(w *obWorld) []HeaderCandidateRecord148V1 {
		raw := cxMine([32]byte{}, 1, cxTarget(255))
		w.target = hcExt(HeaderCandidateRecord148V1{Raw: raw, Hash: cxHash(raw), Height: 1, Work: big.NewInt(1), Provenance: hcProvA})
		return []HeaderCandidateRecord148V1{w.target}
	})
	w.old.endpoint = mdbx.TreeEndpointV1{Kind: mdbx.TreeEndpointPreGenesisV1}
	w.refusesBeforePolicy("endpoint before the genesis", w.request(), ordinaryBasisStale)
}

func obRootMode(t *testing.T) {
	w := obDefault(t)
	root := w.config.root
	for _, mode := range []fs.FileMode{0o750, fs.ModeSticky | 0o700} {
		r, entered := w.request(), 0
		journalHeaderMust(t, os.Chmod(root, mode))
		if identity, err := w.host.lock.DirectoryIdentityV1(root); err != nil || identity != w.host.identity {
			t.Fatalf("identity after mode %v: %v (%v)", mode, identity, err)
		}
		d, err := w.run(r, func() error { entered++; return nil })
		obInvalidRoot(t, "use under root mode "+mode.String(), d, err, errOrdinaryBasisRoot, entered)
		own, selected := w.host.headers, w.host.selected
		w.host.headers, w.host.selected = nil, new(mdbx.Store) // Before the root check a read of these panics or refuses.
		d, err = w.host.admit(nil, obCount(&entered))
		w.host.headers, w.host.selected = own, selected
		obInvalidRoot(t, "step under root mode "+mode.String(), d, err, errOrdinaryBasisRoot, entered)
		if info, err := os.Lstat(root); err != nil || info.Mode() != fs.ModeDir|mode {
			t.Fatalf("root mode %v was changed: %v (%v)", mode, info, err)
		}
		journalHeaderMust(t, os.Chmod(root, 0o700))
		obRootHeld(t, "after the mode refusal", root)
		w.enters("restored mode")
	}
}

// obRootBeforeUse removes the root name. A use reports it before a missing policy Store and before a foreign request.
func obRootBeforeUse(t *testing.T) {
	missing := obStores(t, false, true)
	missing.establish(obSingleton(missing)...)
	missing.old = missing.genesisOld()
	for _, c := range []struct {
		name         string
		w            *obWorld
		installation byte
		next         ordinaryBasisDisposition
	}{
		{"no policy Store", missing, 7, ordinaryBasisUnavailable},
		{"foreign request", obDefault(t), 8, ordinaryBasisWrongOrigin},
	} {
		r, entered, moved := c.w.request(), 0, c.w.config.root+"-moved"
		r.installation.InstallationID = [32]byte{c.installation}
		journalHeaderMust(t, os.Rename(c.w.config.root, moved))
		d, err := c.w.run(r, func() error { entered++; return nil })
		journalHeaderMust(t, os.Rename(moved, c.w.config.root))
		obInvalidRoot(t, c.name+" under an absent name", d, err, fs.ErrNotExist, entered)
		c.w.refuses(c.name+" under the restored name", r, c.next, nil)
	}
}

type obLoss struct {
	name         string
	lose         func(*testing.T, *HeaderCandidateOwner148V1)
	want         ordinaryBasisDisposition
	next         uint64 // version after the loss
	reestablish  HeaderCandidateOutcome148V1
	live, lookup bool
}

func obSourceChange(o *HeaderCandidateOwner148V1) HeaderCandidateTransition148V1 {
	tr := hcTr(o, nil)
	tr.NewSource = obNext
	return tr
}

func obLosses() []obLoss {
	return []obLoss{
		{"publication", func(t *testing.T, o *HeaderCandidateOwner148V1) {
			if _, out := hcPublish(t, o, obSourceChange(o)); out != HeaderCandidateOK148V1 {
				t.Fatalf("publish: %d", out)
			}
		}, ordinaryBasisStale, 3, HeaderCandidateAlreadyEstablished148V1, true, true},
		{"close", func(_ *testing.T, o *HeaderCandidateOwner148V1) { o.CloseV1() }, ordinaryBasisUnavailable, 2, HeaderCandidateClosed148V1, false, false},
		{"unknown outcome", func(t *testing.T, o *HeaderCandidateOwner148V1) {
			h := hcPrepOK(t, o, obSourceChange(o))
			hcWithin(t, "UnknownV1", func() {
				if out := h.UnknownV1(); out != HeaderCandidateOK148V1 {
					t.Errorf("unknown: %d", out)
				}
			})
		}, ordinaryBasisUnavailable, 3, HeaderCandidateUnknownSource148V1, false, true},
	}
}

// obLostSource changes the source after a Complete inventory and before its protection.
func obLostSource(t *testing.T) {
	for _, shape := range obShapes {
		for _, loss := range obLosses() {
			t.Run(shape.name+" "+loss.name, func(t *testing.T) {
				w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, shape.records)
				w.limit = shape.limit
				o, earlier := w.host.headers, w.request()
				entered, d, err := w.staged(func(inv *consensus.HeaderCandidateInventory148V1) {
					obShape(t, w, shape.name, *inv, 2)
					loss.lose(t, o)
				})
				obResult(t, "lost source", d, err, loss.want, nil)
				w.unentered("lost source", entered)
				switch {
				case !loss.live:
					w.refuses("next use", earlier, ordinaryBasisUnavailable, nil)
					hcRefused(t, "next inventory", o.Inventory148V1(shape.limit), consensus.HeaderCandidateIncompleteV1, loss.next)
				case shape.name == "singleton":
					w.enters("fresh use")
				default:
					w.refuses("fresh use", w.request(), ordinaryBasisFullQualification, nil)
				}
				if loss.live {
					w.refusesBeforePolicy("binding from before the loss", earlier, ordinaryBasisStale)
					obShape(t, w, shape.name, o.Inventory148V1(shape.limit), loss.next)
				}
				_, found := o.LookupV1(w.h1.Hash)
				cxEqual(t, "record present", found, loss.lookup)
				obOwnerState(t, "second establishment", o, loss.reestablish)
			})
		}
	}
}

// obOwnerState requires the outcome of another establishment. It separates a closed, a latched and a live header owner.
func obOwnerState(t *testing.T, what string, o *HeaderCandidateOwner148V1, want HeaderCandidateOutcome148V1) {
	t.Helper()
	if _, out := o.EstablishV1(obSource, nil); out != want {
		t.Fatalf("%s: header owner state %d, want %d", what, out, want)
	}
}

// owns requires that the host still holds the root and both open Stores.
func (w *obWorld) owns(what string) {
	w.t.Helper()
	w.policyFree(what)
	cxEqual(w.t, what+" open data Store", w.selected.IsOpenV1(), true)
	obRootHeld(w.t, what+" root", w.config.root)
	obRootHeld(w.t, what+" policy directory", w.policyDir())
	obRootHeld(w.t, what+" data writer", w.dataDir())
}

func (w *obWorld) retireRecord() {
	w.t.Helper()
	pub, out := hcPublish(w.t, w.host.headers, hcTr(w.host.headers, nil, w.h1.Hash))
	if out != HeaderCandidateOK148V1 || pub.Version != 3 {
		w.t.Fatalf("record retirement: %d %+v", out, pub)
	}
}

// obRetiredRecord retires only the received record, as its promotion does.
func obRetiredRecord(t *testing.T) {
	empty := consensus.HeaderCandidateInventory148V1{Status: consensus.HeaderCandidateCompleteV1, Version: 3, Tips: [][32]byte{}, Headers: [][148]byte{}}
	w := obDefault(t)
	w.enters("before retirement")
	earlier := w.request()
	w.retireRecord()
	cxEqual(t, "inventory after retirement", w.host.headers.Inventory148V1(180), empty)
	w.refusesBeforePolicy("fresh empty view", w.request(), ordinaryBasisFullQualification)
	w.refusesBeforePolicy("binding from before the retirement", earlier, ordinaryBasisStale)
	w = obDefault(t)
	entered, d, err := w.staged(func(*consensus.HeaderCandidateInventory148V1) { w.retireRecord() })
	obResult(t, "retired after inventory", d, err, ordinaryBasisStale, nil)
	w.unentered("retired after inventory", entered)
	cxEqual(t, "fresh snapshot", w.host.headers.Inventory148V1(180), empty)
}

// openThird registers closer as a further subordinate and returns it beside the given error.
func (w *obWorld) openThird(closer *obCloser, beside error) error {
	return openOrdinaryBasisStore(w.host, new(*obCloser), func() (*obCloser, error) { return closer, beside })
}

type obStoreChange func(*testing.T, *obWorld, *obCloser) error

// obUnproved leaves the host of one world only its final close.
type obUnproved struct {
	name     string
	stores   int                                         // opened before: none, policy, or policy and data
	records  func(*obWorld) []HeaderCandidateRecord148V1 // received set under a limit of 180
	first    error                                       // result of the first close of the further subordinate
	act      obStoreChange
	want     error   // exact result of act
	kept     []error // causes of the host close in order
	attempts int     // closes of the further subordinate
}

// obPolicyOpen opens a policy Store, whose identity differs by foreign, after change and beside err.
func obPolicyOpen(foreign func(*policycontrol.Identity), err error, change func(*testing.T, *obWorld)) obStoreChange {
	return func(t *testing.T, w *obWorld, _ *obCloser) error {
		identity := w.config.installation
		foreign(&identity)
		return w.host.openPolicy(func() (*policycontrol.Store, error) {
			journalHeaderMust(t, os.Mkdir(w.policyDir(), 0o700))
			w.policy = obCreatePolicy(t, w.policyDir(), identity)
			change(t, w)
			return w.policy, err
		})
	}
}

// obUnwound leaves an opener, or with early an early close, by exit. The call is made once and passes the exit on.
func obUnwound(exit string, early bool) obStoreChange {
	return func(t *testing.T, w *obWorld, closer *obCloser) error {
		sentinel, calls := errors.New("exact unwind"), 0
		leave := func() error { calls++; return obLeave(exit, sentinel) }
		change := func() {
			_ = openOrdinaryBasisStore(w.host, new(*obCloser), func() (*obCloser, error) { return closer, leave() })
		}
		if early {
			closer.during = func() { _ = leave() }
			journalHeaderMust(t, w.openThird(closer, nil))
			change = func() { _ = w.host.closeStore(closer) }
		}
		recovered, returned := obJoined(t, exit, change)
		obExitResult(t, exit, returned, recovered, 0, nil, sentinel)
		cxEqual(t, exit+" calls of the opener or the close", calls, 1)
		return nil
	}
}

// obJoined runs call on a goroutine of its own, joins it and reports its recovered value and its normal return.
func obJoined(t *testing.T, what string, call func()) (recovered any, returned bool) {
	t.Helper()
	var left sync.WaitGroup
	left.Go(func() {
		defer func() { recovered = recover() }()
		call()
		returned = true
	})
	hcWithin(t, what, left.Wait)
	return recovered, returned
}

// obReplacing runs open, whose replace renames the root and leaves another directory under its name, and restores the name.
func obReplacing(t *testing.T, w *obWorld, open func(replace func()) error) error {
	root, moved := w.config.root, w.config.root+"-moved"
	err := open(func() { journalHeaderMust(t, errors.Join(os.Rename(root, moved), os.Mkdir(root, 0o700))) })
	journalHeaderMust(t, errors.Join(os.Remove(root), os.Rename(moved, root)))
	return err
}

// obUnwoundHostClose leaves the host close by exit at the third of four Stores. The close of the second one ends by later.
func obUnwoundHostClose(t *testing.T) {
	for _, exit := range []string{"panic", "Goexit"} {
		for _, later := range []string{"success", "error", "panic", "Goexit"} {
			t.Run(exit+" then "+later, func(t *testing.T) {
				w, order := obNew(t, mdbx.StorageProfilePrunedV1, obLimits()), []int(nil)
				first, second := errors.New("exit of the first unwind"), errors.New("end of the next close")
				for i, how := range []string{"success", later, exit, "success"} {
					cause := map[bool]error{true: first, false: second}[i == 2]
					closer := &obCloser{first: map[string]error{"error": cause}[how]}
					closer.during = func() { order = append(order, i); _ = obLeave(how, cause) }
					w.admitted("open", func() error { return w.openThird(closer, nil) })
				}
				recovered, returned := obJoined(t, exit, func() { _, _ = w.host.close(w.host.headers) })
				obExitResult(t, exit, returned, recovered, 0, nil, first)
				cxEqual(t, "attempted Stores", order, []int{3, 2, 1, 0})
				obRootHeld(t, "after an unwound close", w.config.root)
				obDenied(t, "after an unwound close", w.host, w.host.headers, ordinaryBasisUnavailable)
			})
		}
	}
}

func obUnprovedCases() []obUnproved {
	beside, first, later := errors.New("result beside an open Store"), errors.New("first close"), errors.New("later close")
	third := func(err error) obStoreChange {
		return func(_ *testing.T, w *obWorld, closer *obCloser) error { return w.openThird(closer, err) }
	}
	early := func(t *testing.T, w *obWorld, closer *obCloser) error {
		journalHeaderMust(t, w.openThird(closer, nil))
		return w.host.closeStore(closer)
	}
	keep, own := func(*testing.T, *obWorld) {}, func(*policycontrol.Identity) {}
	return []obUnproved{
		{"policy beside an error", 0, obSingleton, nil, obPolicyOpen(own, beside, keep), beside, nil, 0},
		{"policy of another installation", 0, obLinked, nil, obPolicyOpen(func(id *policycontrol.Identity) { id.InstallationID = [32]byte{8} }, nil, keep), errOrdinaryBasisOrigin, nil, 0},
		{"policy of another network", 0, obLinked, nil, obPolicyOpen(func(id *policycontrol.Identity) { id.ChainID[0] ^= 1 }, nil, keep), errOrdinaryBasisOrigin, nil, 0},
		{"policy of another genesis", 0, obLinked, nil, obPolicyOpen(func(id *policycontrol.Identity) { id.GenesisHash[0] ^= 1 }, nil, keep), errOrdinaryBasisOrigin, nil, 0},
		{"closed policy Store", 0, obSingleton, nil, obPolicyOpen(own, nil, func(t *testing.T, w *obWorld) { journalHeaderMust(t, w.policy.Close()) }), policycontrol.ErrClosed, nil, 0},
		{"busy policy Store", 0, obSingleton, nil, obPolicyOpen(own, nil, func(t *testing.T, w *obWorld) { obBegin(t, w.policy) }), policycontrol.ErrBusy, nil, 0},
		{"renamed policy directory", 0, obSingleton, nil, obPolicyOpen(own, nil, func(t *testing.T, w *obWorld) { journalHeaderMust(t, os.Rename(w.policyDir(), w.policyDir()+"-moved")) }), policycontrol.ErrRefused, nil, 0},
		{"opener left by panic", 2, obSingleton, nil, obUnwound("panic", false), nil, []error{errOrdinaryBasisUnwound}, 0},
		{"opener left by Goexit", 2, obSingleton, nil, obUnwound("Goexit", false), nil, []error{errOrdinaryBasisUnwound}, 0},
		{"early close left by panic", 2, obSingleton, nil, obUnwound("panic", true), nil, []error{errOrdinaryBasisUnwound}, 1},
		{"early close left by Goexit", 2, obSingleton, nil, obUnwound("Goexit", true), nil, []error{errOrdinaryBasisUnwound}, 1},
		{"data beside an error", 1, obSingleton, nil, func(_ *testing.T, w *obWorld, _ *obCloser) error {
			return openOrdinaryBasisStore(w.host, &w.host.selected, func() (*mdbx.Store, error) { store, _ := w.createData(); return store, beside })
		}, beside, nil, 0},
		{"further Store beside an error", 2, obSingleton, nil, third(beside), beside, nil, 1},
		{"further Store beside an error with a failed close", 2, obSingleton, first, third(beside), beside, []error{first}, 1},
		{"changed root name", 2, obSingleton, nil, func(t *testing.T, w *obWorld, closer *obCloser) error {
			return obReplacing(t, w, func(replace func()) error {
				return openOrdinaryBasisStore(w.host, new(*obCloser), func() (*obCloser, error) { replace(); return closer, nil })
			})
		}, syscall.EXDEV, nil, 1},
		{"changed root name of a policy Store", 0, obSingleton, nil, func(t *testing.T, w *obWorld, closer *obCloser) error {
			return obReplacing(t, w, func(replace func()) error {
				return obPolicyOpen(own, nil, func(*testing.T, *obWorld) { replace() })(t, w, closer)
			})
		}, syscall.EXDEV, nil, 0},
		{"failed early close", 2, obSingleton, first, early, first, []error{first}, 1},
		{"failed early close before a later failure", 2, obSingleton, first, func(t *testing.T, w *obWorld, closer *obCloser) error {
			journalHeaderMust(t, w.openThird(&obCloser{first: later}, nil))
			return early(t, w, closer)
		}, first, []error{first, later}, 1},
	}
}

func obUnprovedStores(t *testing.T) {
	for _, c := range obUnprovedCases() {
		t.Run(c.name, func(t *testing.T) { obUnprovedStore(t, c) })
	}
}

// obUnprovedStore requires that the running admission opens, closes, observes and uses nothing more, that later calls
// are refused and that the host close attempts the retained Stores once.
func obUnprovedStore(t *testing.T, c obUnproved) {
	w, closer, calls := obStores(t, c.stores > 0, c.stores > 1), &obCloser{first: c.first}, 0
	w.establish(c.records(w)...)
	h, own := w.host, w.host.headers
	w.admitted("held admission", func() error {
		obSame(t, "failure", c.act(t, w, closer), c.want)
		obSame(t, "further open", openOrdinaryBasisStore(h, new(*obCloser), func() (*obCloser, error) { calls++; return new(obCloser), nil }), errOrdinaryBasisBound)
		obSame(t, "further early close", h.closeStore(closer), errOrdinaryBasisBound)
		d, err := h.observe(ordinaryBasisFunding{}, 0, 180, nil)
		obResult(t, "running observation", d, err, ordinaryBasisUnavailable, nil)
		d, err = h.use(new(ordinaryBasisRequest), nil)
		obResult(t, "running use", d, err, ordinaryBasisUnavailable, nil)
		return nil
	})
	d, err := h.admit(own, obCount(&calls))
	obResult(t, "next admission", d, err, ordinaryBasisUnavailable, nil)
	if d = h.retire(own); d != ordinaryBasisUnavailable || calls != 0 {
		t.Fatalf("retirement %d, refused openers and steps ran %d times", d, calls)
	}
	d, err = h.close(hcNew(t, obLimits()))
	obResult(t, "close by another owner", d, err, ordinaryBasisWrongOrigin, nil)
	d, err = h.close(own)
	obCauses(t, "host close", d, err, c.kept...)
	obDenied(t, "after close", h, own, ordinaryBasisUnavailable)
	_, err = w.policy.Begin()
	obSame(t, "policy after close", err, policycontrol.ErrClosed)
	if closer.closes != c.attempts || w.selected.IsOpenV1() {
		t.Fatalf("further Store closed %d times, data Store open %v", closer.closes, w.selected.IsOpenV1())
	}
	if len(c.kept) == 0 {
		obRootFree(t, "after close", w.config.root, h.identity)
		return
	}
	obRootHeld(t, "after an unproved close", w.config.root)
}

// obProvedStores closes the Store before the last one early and opens another role without a Store. The host continues, and
// its close does not attempt the closed Store again.
func obProvedStores(t *testing.T) {
	w, closer, last, calls, steps := obDefault(t), new(obCloser), new(obCloser), 0, 0
	w.under(func(a *mdbx.OperationAccount) {
		journalHeaderMust(t, errors.Join(w.openThird(closer, nil), w.openThird(last, nil)))
		obSame(t, "early close", w.host.closeStore(closer), nil)
		obSame(t, "second early close", w.host.closeStore(closer), errOrdinaryBasisBound)
		beside := errors.New("result without a Store")
		obSame(t, "further open", openOrdinaryBasisStore(w.host, new(*obCloser), func() (*obCloser, error) { calls++; return nil, beside }), beside)
		for own, want := range map[error]error{nil: syscall.EXDEV, beside: beside} {
			obSame(t, "open without a Store under a changed root name", obReplacing(t, w, func(replace func()) error {
				return openOrdinaryBasisStore(w.host, new(*obCloser), func() (*obCloser, error) { replace(); return nil, own })
			}), want)
		}
		d, err := w.host.observe(ordinaryBasisFunding{account: a}, 0, 180, obCountInventory(&steps))
		obResult(t, "running observation", d, err, ordinaryBasisEntered, nil)
	})
	w.enters("next admission")
	w.closes("host close", nil)
	cxEqual(t, "closes of both, opener and observation runs", []int{closer.closes, last.closes, calls, steps}, []int{1, 1, 1, 1})
	w.released("after the host close")
}

// obNestedStoreChanges opens and closes through the host inside an opener, an early close and the host close. The host
// refuses these calls without an attempt and closes the retained Stores once.
func obNestedStoreChanges(t *testing.T) {
	w, calls, first := obNew(t, mdbx.StorageProfilePrunedV1, obLimits()), 0, errors.New("first close")
	h, kept, role := w.host, new(obCloser), (*obCloser)(nil)
	count := func() (*obCloser, error) { calls++; return new(obCloser), first }
	nested := func() {
		obSame(t, "nested open of another role", openOrdinaryBasisStore(h, new(*obCloser), count), errOrdinaryBasisBound)
		obSame(t, "nested open of the same role", openOrdinaryBasisStore(h, &role, count), errOrdinaryBasisBound)
		obSame(t, "nested early close", h.closeStore(kept), errOrdinaryBasisBound)
	}
	failing, outer := &obCloser{first: first, during: nested}, &obCloser{during: nested}
	w.admitted("Store changes", func() error {
		journalHeaderMust(t, errors.Join(w.openThird(kept, nil), w.openThird(failing, nil)))
		return openOrdinaryBasisStore(h, &role, func() (*obCloser, error) { nested(); return outer, nil })
	})
	w.admitted("early close", func() error { return h.closeStore(outer) })
	w.admitted("next admission", func() error { return nil })
	w.closes("host close", first)
	cxEqual(t, "nested opener runs and closes", []int{calls, kept.closes, failing.closes, outer.closes}, []int{0, 1, 1, 1})
	obRootHeld(t, "after an unproved close", w.config.root)
}

// obEarlyRoles closes the policy Store and then the data Store early. Their roles stay bound.
func obEarlyRoles(t *testing.T) {
	w := obDefault(t)
	h := w.host
	w.admitted("early policy close", func() error {
		journalHeaderMust(t, h.closeStore(w.policy))
		obSame(t, "second policy open", h.openPolicy(func() (*policycontrol.Store, error) { return w.policy, nil }), errOrdinaryBasisBound)
		return nil
	})
	w.refuses("use after the early policy close", w.request(), ordinaryBasisJournalRefused, policycontrol.ErrClosed)
	w.admitted("early data close", func() error {
		journalHeaderMust(t, h.closeStore(w.selected))
		obSame(t, "second data open", openOrdinaryBasisStore(h, &h.selected, w.createData), errOrdinaryBasisBound)
		return nil
	})
	d, err := h.admit(h.headers, func() (ordinaryBasisDisposition, error) { return ordinaryBasisEntered, nil })
	obResult(t, "admission after the early data close", d, err, ordinaryBasisUnavailable, nil)
	w.closes("host close", nil)
	w.released("after the host close")
}

// obHeldAdmission opens, binds, observes and uses under one admission. Independent calls stay busy between the steps.
func obHeldAdmission(t *testing.T) {
	w, other, steps, entered, runs := obDefault(t), hcNew(t, obLimits()), 0, 0, 0
	w.under(func(a *mdbx.OperationAccount) {
		journalHeaderMust(t, w.openThird(new(obCloser), nil))
		obSame(t, "contender after the open", w.contend(other, &runs), nil)
		r := w.bound(a)
		d, err := w.host.observe(r.funding, 0, 180, obCountInventory(&steps))
		obResult(t, "observation", d, err, ordinaryBasisEntered, nil)
		obSame(t, "contender after the observation", w.contend(other, &runs), nil)
		d, err = w.host.use(r, func() error { entered++; return nil })
		obResult(t, "use", d, err, ordinaryBasisEntered, nil)
		obSame(t, "contender after the use", w.contend(other, &runs), nil)
	})
	cxEqual(t, "observations, actions and contending steps", []int{steps, entered, runs}, []int{1, 1, 0})
	w.enters("next admission")
}

// obHeldRootMode changes the root mode under a held admission. The request without an account, for which an earlier charge
// would differ, also names a foreign installation.
func obHeldRootMode(t *testing.T) {
	w := obDefault(t)
	for _, call := range []string{"open", "observation", "use"} {
		w.under(func(a *mdbx.OperationAccount) {
			for _, account := range []*mdbx.OperationAccount{a, nil} {
				r, ran, d, err := w.bound(account), 0, ordinaryBasisInvalidRoot, error(nil)
				if account == nil {
					r.installation.InstallationID = [32]byte{8}
				}
				journalHeaderMust(t, os.Chmod(w.config.root, 0o750))
				switch call {
				case "open":
					err = openOrdinaryBasisStore(w.host, new(*obCloser), func() (*obCloser, error) { ran++; return new(obCloser), nil })
				case "observation":
					d, err = w.host.observe(r.funding, 0, 180, obCountInventory(&ran))
				default:
					d, err = w.host.use(r, func() error { ran++; return nil })
				}
				journalHeaderMust(t, os.Chmod(w.config.root, 0o700))
				obInvalidRoot(t, call, d, err, errOrdinaryBasisRoot, ran)
			}
		})
		w.enters("restored mode after the " + call)
	}
}

// obHeldLoss loses the header source or the data Store after the admission and before the use.
func obHeldLoss(t *testing.T) {
	w := obDefault(t)
	w.under(func(a *mdbx.OperationAccount) {
		r := w.bound(a)
		obLosses()[2].lose(t, w.host.headers)
		d, err := w.host.use(r, func() error { return errors.New("entered") })
		obResult(t, "use of a latched header owner", d, err, ordinaryBasisIncomplete, nil)
	})
	w = obDefault(t)
	w.admitted("held admission", func() error {
		r := w.bound(nil)
		_, _ = w.endView(9)
		d, err := w.host.use(r, nil)
		obResult(t, "use of an ended data Store", d, err, ordinaryBasisUnavailable, nil)
		return nil
	})
}

func obUnusableOwners(t *testing.T) {
	for _, role := range []string{"policy", "data"} {
		w := obStores(t, role == "data", role == "policy")
		w.establish(obSingleton(w)...)
		w.old = w.genesisOld()
		for _, id := range []byte{7, 8} {
			r := w.request()
			r.installation.InstallationID = [32]byte{id}
			w.refuses("absent "+role+" Store", r, ordinaryBasisUnavailable, nil)
			r.funding.account = nil
			d, err := w.use(r, nil)
			obResult(t, "absent "+role+" Store without an account", d, err, ordinaryBasisUnavailable, nil)
		}
	}
	w, entered := obDefault(t), 0
	var absent *mdbx.OperationAccount
	d, err := w.use(w.request(), func() error { entered++; return nil })
	obResult(t, "absent account", d, err, ordinaryBasisUnfunded, absent.WithReservation(1, obNothing))
	if err == nil || entered != 0 {
		t.Fatalf("absent account: error %v, action ran %d times", err, entered)
	}
	w.enters("after an absent account")
	obClosedAfterProtection(t, w, "header owner closed under protection", w.host.headers.CloseV1)
}

// obEndedStore ends the open state of the data Store by a failed native abort of a View.
func obEndedStore(t *testing.T) {
	for _, mode := range []uint32{9, 10} {
		w := obDefault(t)
		entered, d, err := w.staged(func(*consensus.HeaderCandidateInventory148V1) { _, _ = w.endView(mode) })
		obResult(t, "data Store ended after the inventory", d, err, ordinaryBasisUnavailable, nil)
		steps := 0
		d, err = w.host.admit(w.host.headers, obCount(&steps))
		obResult(t, "admission after the data Store ended", d, err, ordinaryBasisUnavailable, nil)
		w.unentered("use and step with an ended data Store", entered+steps)
		w.policyFree("data Store ended after the inventory")
		obRootHeld(t, "ended data Store", w.config.root)
	}
	w := obDefault(t)
	obClosedAfterProtection(t, w, "data Store ended under protection", func() { _, _ = w.endView(9) })
}

// obClosedAfterProtection ends a source under a positive guard and before the journal step. That step must refuse it. The
// order of the confirmation and the journal read is not observed.
func obClosedAfterProtection(t *testing.T, w *obWorld, what string, end func()) {
	h, r, entered := w.host, w.request(), 0
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		d, err := h.admit(h.headers, func() (ordinaryBasisDisposition, error) {
			return h.protect(2, func() (ordinaryBasisDisposition, error) {
				end()
				return h.withJournal(r, 2, func() error { entered++; return nil })
			})
		})
		obResult(t, what, d, err, ordinaryBasisUnavailable, nil)
	})
	w.policyFree(what)
	w.unentered(what, entered)
}

// obClosedBeforeTarget closes the source after its guard is current and before the target comparison.
func obClosedBeforeTarget(t *testing.T) {
	for _, c := range obShapes {
		t.Run(c.name, func(t *testing.T) {
			w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, c.records)
			w.limit = c.limit
			entered, d, err := w.phased(func(*consensus.HeaderCandidateInventory148V1) {}, w.host.headers.CloseV1)
			obResult(t, "closed before the target", d, err, ordinaryBasisUnavailable, nil)
			w.unentered("closed before the target", entered)
		})
	}
}

// contend requires the listed joined host calls to refuse as busy and counts their steps in runs, also later ones. The
// other owner comes last, so the next call of the original owner would meet an adopted one.
func (w *obWorld) contend(other *HeaderCandidateOwner148V1, runs *int) error {
	alias, own := w.host, w.host.headers
	var got [4]ordinaryBasisDisposition
	hcWithin(w.t, "contending host calls", func() {
		got[0], _ = alias.admit(own, obCount(runs))
		got[1] = alias.retire(own)
		got[2], _ = alias.close(own)
		got[3], _ = alias.admit(other, obCount(runs))
	})
	if busy := ordinaryBasisBusy; got != [4]ordinaryBasisDisposition{busy, busy, busy, busy} {
		return fmt.Errorf("step, retirement, close and replacement were not busy: %v", got)
	}
	return nil
}

// journalBusy requires the listed policy calls to refuse as busy.
func (w *obWorld) journalBusy() error {
	_, begin := w.policy.Begin()
	_, recovered := w.policy.Recover()
	nested := w.policy.WithDependentViewV1(func(policycontrol.View) error { return nil })
	_, latch := w.policy.PersistLatch(policycontrol.LatchProof{})
	for _, err := range []error{begin, recovered, w.policy.Close(), nested, latch} {
		if any(err) != any(policycontrol.ErrBusy) {
			return errors.Join(errors.New("policy call was not busy"), err)
		}
	}
	return nil
}

func obContention(t *testing.T) {
	w, other := obDefault(t), hcNew(t, obLimits())
	h, r, entered, runs := w.host, w.request(), 0, 0
	guarded := errors.New("the contender after the header guard did not run")
	var planned, last, plannedJournal, lastJournal error
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		d, err := h.admit(h.headers, func() (ordinaryBasisDisposition, error) {
			return h.protect(2, func() (ordinaryBasisDisposition, error) {
				guarded = w.contend(other, &runs)
				return ordinaryBasisEntered, nil
			})
		})
		obResult(t, "guarded step", d, err, ordinaryBasisEntered, nil)
	})
	obSame(t, "contender after the header guard", guarded, nil)
	d, err := w.run(r, func() error {
		defer func() { last, lastJournal = w.contend(other, &runs), w.journalBusy() }()
		entered++
		planned, plannedJournal = w.contend(other, &runs), w.journalBusy()
		return nil
	})
	obResult(t, "contended use", d, err, ordinaryBasisEntered, nil)
	obSame(t, "contender at the action", planned, nil)
	obSame(t, "contender at the last deferred work", last, nil)
	obSame(t, "journal at the action", plannedJournal, nil)
	obSame(t, "journal at the last deferred work", lastJournal, nil)
	w.enters("first use after contention")
	cxEqual(t, "actions and contending steps", []int{entered, runs}, []int{1, 0})
	w.policyFree("after contention")
	obShape(t, w, "singleton", h.headers.Inventory148V1(180), 2)
	w.closes("idle close", nil)
	obHeadersClosed(t, w)
	obRootFree(t, "after the idle close", w.config.root, h.identity)
}

func obIdleLifetime(t *testing.T) {
	w := obDefault(t)
	h, id := w.host, w.config.installation
	other, err := NewHeaderCandidateContext148V1(obLimits(), cxLimits(), 7, id.ChainID, id.GenesisHash)
	journalHeaderMust(t, err)
	journalHeaderMust(t, obEstablishing(obSingleton(w)...)(other))
	equal := &ordinaryBasisHost{headers: other}
	cxEqual(t, "equal distinct source", equal.liveSource(), h.liveSource())
	cxEqual(t, "equal distinct inventory", other.Inventory148V1(180), h.headers.Inventory148V1(180))
	obDenied(t, "equal distinct header owner", h, other, ordinaryBasisWrongOrigin)
	w.enters("original after a substitution")
	obBusyRetirement(t, w, other)
	obHeadersClosed(t, w)
}

// obBusyRetirement holds the header owner's mutex, for which only CloseV1 can wait in a retirement. Once the mutex has a
// waiter, an admission that does not last through CloseV1 is already over, and one that does stays until the release.
func obBusyRetirement(t *testing.T, w *obWorld, other *HeaderCandidateOwner148V1) {
	h, o, d, runs := w.host, w.host.headers, ordinaryBasisBusy, 0
	var retirement sync.WaitGroup
	o.mu.Lock()
	release := sync.OnceFunc(o.mu.Unlock)
	defer func() {
		release()
		hcWithin(t, "retirement at the end of the test", retirement.Wait)
	}()
	retirement.Go(func() { d = h.retire(o) })
	state := (*int32)(unsafe.Pointer(&o.mu)) // the number of waiters above three flag bits
	obEventually(t, "retirement inside CloseV1", func() bool { return atomic.LoadInt32(state)>>3 != 0 })
	obSame(t, "contender during the retirement", w.contend(other, &runs), nil)
	w.owns("during the retirement")
	release()
	hcWithin(t, "retirement", retirement.Wait)
	obResult(t, "idle retirement", d, nil, ordinaryBasisEntered, nil)
	d, err := h.admit(o, obCount(&runs))
	obResult(t, "step after the retirement", d, err, ordinaryBasisUnavailable, nil)
	cxEqual(t, "steps during and after the retirement", runs, 0)
	w.owns("after the retirement")
}

// The calls of one row in the order of its results.
const (
	obStep = iota
	obRetire
	obClose
)

var obCallNames = [...]string{obStep: "step", obRetire: "retire", obClose: "close"}

type obResults [len(obCallNames)]ordinaryBasisDisposition

func obAll(d ordinaryBasisDisposition) obResults { return obResults{d, d, d} }

func (w *obWorld) hostCall(call int, headers *HeaderCandidateOwner148V1, step ordinaryBasisStep) (ordinaryBasisDisposition, error) {
	switch call {
	case obStep:
		return w.host.admit(headers, step)
	case obRetire:
		return w.host.retire(headers), nil
	}
	return w.host.close(headers)
}

// obHostState reaches one state of the host, runs a call there and lists the results by owner. owner is the state of
// the header owner before the call.
type obHostState struct {
	name       string
	reach      func(*testing.T, *obWorld, func())
	own, other obResults
	owner      HeaderCandidateOutcome148V1
}

func obIdleState() obHostState {
	return obHostState{"idle", func(_ *testing.T, _ *obWorld, call func()) { call() }, obAll(ordinaryBasisEntered), obAll(ordinaryBasisWrongOrigin), HeaderCandidateAlreadyEstablished148V1}
}

func obRetiredState() obHostState {
	entered, unavailable := ordinaryBasisEntered, ordinaryBasisUnavailable
	return obHostState{"retired", func(t *testing.T, w *obWorld, call func()) {
		obResult(t, "retirement before the call", w.host.retire(w.host.headers), nil, entered, nil)
		call()
	}, obResults{unavailable, unavailable, entered}, obResults{unavailable, unavailable, ordinaryBasisWrongOrigin}, HeaderCandidateClosed148V1}
}

func obClosedState() obHostState {
	return obHostState{"closed", func(t *testing.T, w *obWorld, call func()) {
		w.closes("close before the call", nil)
		call()
	}, obAll(ordinaryBasisUnavailable), obAll(ordinaryBasisUnavailable), HeaderCandidateClosed148V1}
}

func obHostStates() []obHostState {
	states := []obHostState{obIdleState(), obRetiredState(), obClosedState(), {"in use", func(t *testing.T, w *obWorld, call func()) {
		d, err := w.run(w.request(), func() error { call(); return nil })
		obResult(t, "use around the call", d, err, ordinaryBasisEntered, nil)
	}, obAll(ordinaryBasisBusy), obAll(ordinaryBasisBusy), HeaderCandidateAlreadyEstablished148V1}}
	for _, loss := range obLosses() {
		own := obAll(ordinaryBasisEntered)
		if !loss.live {
			own[obStep] = ordinaryBasisUnavailable
		}
		states = append(states, obHostState{"lost by " + loss.name, func(t *testing.T, w *obWorld, call func()) {
			loss.lose(t, w.host.headers)
			call()
		}, own, obAll(ordinaryBasisWrongOrigin), loss.reestablish})
	}
	return states
}

func obHostCalls(t *testing.T) {
	for _, c := range obHostStates() {
		for call, name := range obCallNames {
			for next, then := range map[int]string{obStep: "", obClose: " then close"} {
				t.Run(c.name+" own "+name+then, func(t *testing.T) { obHostCall(t, c, call, next, false, c.own[call]) })
				t.Run(c.name+" other "+name+then, func(t *testing.T) { obHostCall(t, c, call, next, true, c.other[call]) })
			}
		}
	}
}

// obHostCall runs one call in the state c. The next host call is next by the original owner, on a host in use after the end
// of that use. Before a next close it compares that a refused call left the header owner, the Stores and the root lock.
// Then it compares the results, both header owners, the Stores and the locks. The last own close shows what is kept.
func obHostCall(t *testing.T, c obHostState, call, next int, foreign bool, want ordinaryBasisDisposition) {
	w, other, closer, entered := obDefault(t), hcNew(t, obLimits()), new(obCloser), 0
	hcEstablish(t, other)
	w.admitted("further Store", func() error { return w.openThird(closer, nil) })
	own, headers := w.host.headers, w.host.headers
	if foreign {
		headers = other
	}
	step := obCount(&entered)
	var d, nextD ordinaryBasisDisposition
	var err, nextErr error
	var before, left []any
	c.reach(t, w, func() {
		hcWithin(t, "host call", func() {
			before = w.effects(closer, next == obClose)
			d, err = w.hostCall(call, headers, step)
			left = w.effects(closer, next == obClose)
		})
	})
	ran := entered
	hcWithin(t, "next own call", func() { nextD, nextErr = w.hostCall(next, own, step) })
	obResult(t, "call", d, err, want, nil)
	if want != ordinaryBasisEntered {
		cxEqual(t, "effects of a refused call", left, before)
	}
	after := c.after(call, want)
	obResult(t, "next own call", nextD, nextErr, after.own[next], nil)
	runs := map[bool]int{true: 1}
	if ran != runs[call == obStep && want == ordinaryBasisEntered] || entered-ran != runs[next == obStep && nextD == ordinaryBasisEntered] {
		t.Fatalf("the call ran its step %d times, the next own call ran it %d times", ran, entered-ran)
	}
	hcWithin(t, "inspection of the header owners", func() { _, _ = own.VersionV1(), w.guards() })
	after = after.after(next, nextD)
	obOwnerState(t, "original owner", own, after.owner)
	obOwnerState(t, "other owner", other, HeaderCandidateAlreadyEstablished148V1)
	if after.name == "closed" {
		w.released("after the calls")
	} else {
		w.owns("after the calls")
	}
	hcWithin(t, "last own close", func() { d, err = w.hostCall(obClose, own, step) })
	obResult(t, "last own close", d, err, after.own[obClose], nil)
	w.released("after the last own close")
}

// effects lists, if compared, closes of a further Store, both role Stores, a competing root lock and the header owner.
func (w *obWorld) effects(closer *obCloser, compared bool) []any {
	if !compared {
		return nil
	}
	lock, root, _ := filelock.AcquireDirectory(w.config.root)
	_ = lock.Release()
	return []any{closer.closes, w.selected.IsOpenV1(), w.policyIdle(), root, hcInnerOf(w.host.headers)}
}

// after is the state that an accepted retirement or close leaves. Other calls leave c, and a use has ended by then.
func (c obHostState) after(call int, d ordinaryBasisDisposition) obHostState {
	switch {
	case d == ordinaryBasisEntered && call == obRetire:
		return obRetiredState()
	case d == ordinaryBasisEntered && call == obClose:
		return obClosedState()
	case c.name == "in use":
		return obIdleState()
	}
	return c
}

func obExits(t *testing.T) {
	sentinel := errors.New("exact action result")
	for _, exit := range []string{"success", "error", "panic", "Goexit"} {
		for _, onHost := range []bool{true, false} {
			t.Run(exit+map[bool]string{true: " then host use", false: " then component use"}[onHost], func(t *testing.T) {
				w := obDefault(t)
				r, entered := w.request(), 0
				var d ordinaryBasisDisposition
				var err, atDefer error
				recovered, returned := obJoined(t, "exit "+exit, func() {
					_ = w.owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error {
						r.funding.account = a
						d, err = w.use(r, func() error {
							defer func() { atDefer = errors.Join(w.held(), sentinel) }()
							entered++
							return obLeave(exit, sentinel)
						})
						return nil
					})
				})
				if onHost {
					w.enters("first use after " + exit)
				} else {
					w.policyFree("after " + exit)
					if pub, out := hcPublish(t, w.host.headers, obSourceChange(w.host.headers)); out != HeaderCandidateOK148V1 || pub.Version != 3 {
						t.Fatalf("publication after %s: %d %+v", exit, out, pub)
					}
					w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) { journalHeaderMust(t, a.WithReservation(obTree, obNothing)) })
				}
				if live := mdbx.FixtureReservationLive(w.owner); live != 0 {
					t.Fatalf("%s: %d bytes stay charged", exit, live)
				}
				if entered != 1 || atDefer == nil || atDefer.Error() != sentinel.Error() || w.guards() != 0 {
					t.Fatalf("%s: action ran %d times, deferred %v, guards left %d", exit, entered, atDefer, w.guards())
				}
				obExitResult(t, exit, returned, recovered, d, err, sentinel)
			})
		}
	}
}

func obLeave(exit string, sentinel error) error {
	switch exit {
	case "error":
		return sentinel
	case "panic":
		panic(sentinel)
	case "Goexit":
		runtime.Goexit()
	}
	return nil
}

// obExitResult separates a normal return from an unwind without a suffix.
func obExitResult(t *testing.T, exit string, returned bool, recovered any, d ordinaryBasisDisposition, err, sentinel error) {
	t.Helper()
	want := map[string]ordinaryBasisDisposition{"success": ordinaryBasisEntered, "error": ordinaryBasisEntered}[exit]
	obResult(t, exit, d, err, want, map[string]error{"error": sentinel}[exit])
	wantPanic := map[string]any{"panic": sentinel}[exit]
	if recovered != wantPanic || returned != (want == ordinaryBasisEntered) {
		t.Fatalf("%s: recovered %v, returned %v", exit, recovered, returned)
	}
}

// obEventually polls a state that another goroutine reaches without a signal.
func obEventually(t *testing.T, what string, reached func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !reached(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not reached", what)
		}
	}
}

// obStop is one use that stops at the release of its header guard, because the test holds the header owner's mutex.
type obStop struct {
	stopped, done chan struct{}
	held          atomic.Bool
	returned      bool
	recovered     any
	d             ordinaryBasisDisposition
	err           error
}

// stopUse takes the mutex in the action's last deferred work. The "refusal" exit takes it before the journal step, which
// needs no header owner when the journal is noninitial, and signals after that step returned.
func (w *obWorld) stopUse(r *ordinaryBasisRequest, exit string, sentinel error) *obStop {
	s, h := &obStop{stopped: make(chan struct{}), done: make(chan struct{})}, w.host
	hold := func() { h.headers.mu.Lock(); s.held.Store(true) }
	action := func() error {
		defer func() { hold(); close(s.stopped) }()
		return obLeave(exit, sentinel)
	}
	use := func() (ordinaryBasisDisposition, error) { return w.use(r, action) }
	if exit == "refusal" {
		journal := func(inv *consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error) {
			return h.protect(inv.Version, func() (ordinaryBasisDisposition, error) {
				hold()
				defer close(s.stopped)
				return h.withJournal(r, inv.Version, action)
			})
		}
		use = func() (ordinaryBasisDisposition, error) {
			return h.admit(h.headers, func() (ordinaryBasisDisposition, error) {
				return h.observe(r.funding, ordinaryBasisRequestBytes, r.limit, journal)
			})
		}
	}
	go func() {
		defer close(s.done)
		defer func() { s.recovered = recover() }()
		_ = w.owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error {
			r.funding.account = a
			s.d, s.err = use()
			return nil
		})
		s.returned = true
	}()
	return s
}

// obReached requires the stop before the call around it ends.
func obReached(t *testing.T, what string, stopped, done <-chan struct{}) {
	t.Helper()
	select {
	case <-stopped:
	case <-done:
		t.Fatalf("%s: the call ended before the stop", what)
	case <-time.After(30 * time.Second):
		t.Fatalf("%s: the call did not reach the stop", what)
	}
}

// resume releases the mutex once if the use took it.
func (s *obStop) resume(o *HeaderCandidateOwner148V1) {
	if s.held.CompareAndSwap(true, false) {
		o.mu.Unlock()
	}
}

func obReleaseOrder(t *testing.T) {
	for _, exit := range []string{"success", "refusal", "panic", "Goexit"} {
		t.Run(exit, func(t *testing.T) { obStoppedRelease(t, exit) })
	}
}

// obStoppedRelease stops one use at the release of its header guard. The policy protection and the journal grant have
// ended there. The observation grant and the host admission have not.
func obStoppedRelease(t *testing.T, exit string) {
	w, sentinel := obDefault(t), errors.New("exact action result")
	if exit == "refusal" {
		obLatch(t, w.policy)
	}
	o, r := w.host.headers, w.request()
	s := w.stopUse(r, exit, sentinel)
	defer func() {
		s.resume(o)
		hcWithin(t, "stopped use at the end of the test", func() { <-s.done })
	}()
	obReached(t, "use at the release of its guard", s.stopped, s.done)
	obEventually(t, "policy Store free before the header guard ends", func() bool { return w.policyIdle() == nil })
	observation := obRequestSize() + obInventoryValue + obSorted + 180
	obEventually(t, "only the observation charge before the header guard ends", func() bool {
		return mdbx.FixtureReservationLive(w.owner) == observation
	})
	retired := ordinaryBasisEntered
	hcWithin(t, "retirement at the stopped release", func() { retired = w.host.retire(o) })
	stopped := []any{retired, mdbx.FixtureReservationLive(w.owner), o.guards}
	cxEqual(t, "retirement, live bytes and guards at the stopped release", stopped, []any{ordinaryBasisBusy, observation, uint64(1)})
	s.resume(o)
	hcWithin(t, "use after the release", func() { <-s.done })
	cxEqual(t, "bytes charged and guards after the stopped use", []uint64{mdbx.FixtureReservationLive(w.owner), w.guards()}, []uint64{0, 0})
	if exit == "refusal" {
		obResult(t, exit, s.d, s.err, ordinaryBasisFullQualification, nil)
		w.refuses("next use after the refusal", w.request(), ordinaryBasisFullQualification, nil)
		return
	}
	obExitResult(t, exit, s.returned, s.recovered, s.d, s.err, sentinel)
	w.enters("first use after the stopped release")
}

func obWaitingPublication(t *testing.T) {
	w := obDefault(t)
	o := w.host.headers
	r, h := w.request(), hcPrepOK(t, o, obSourceChange(o))
	var pub HeaderCandidatePublication148V1
	var out HeaderCandidateOutcome148V1
	var published sync.WaitGroup
	t.Cleanup(o.CloseV1) // ends a publication that still waits for a guard
	waiting := func(what string) {
		t.Helper()
		o.mu.Lock()
		defer o.mu.Unlock()
		if !h.consumed || o.prepared != h || o.closed || o.version.Load() != 2 || o.source != obSource || o.guards != 1 {
			t.Fatalf("%s: consumed %v prepared %v version %d guards %d", what, h.consumed, o.prepared == h, o.version.Load(), o.guards)
		}
	}
	d, err := w.run(r, func() error {
		defer waiting("last deferred work")
		published.Go(func() { pub, out = h.PublishV1() })
		cxWaitConsumed(t, h)
		waiting("action")
		return nil
	})
	obResult(t, "use under a waiting publication", d, err, ordinaryBasisEntered, nil)
	hcWithin(t, "publication after release", published.Wait)
	if out != HeaderCandidateOK148V1 || !pub.Changed || pub.Version != 3 || w.host.liveSource() != (ordinaryBasisSource{7, 3, obNext}) {
		t.Fatalf("publication after release: %d %+v", out, pub)
	}
	obShape(t, w, "singleton", o.Inventory148V1(180), 3)
	w.refuses("old binding after publication", r, ordinaryBasisStale, nil)
	w.enters("fresh binding after publication")
}

// endView runs one View whose native abort follows the cleanup mode and returns the Store state and the View error.
func (w *obWorld) endView(mode uint32) (state string, view error) {
	w.t.Helper()
	state, _, err := mdbx.FixtureStartupCleanup(w.selected, mode, false, func() { view = w.selected.View(func(*mdbx.Reader) error { return nil }) })
	journalHeaderMust(w.t, err)
	if mode == 10 {
		w.t.Cleanup(func() { journalHeaderMust(w.t, mdbx.FixtureStartupRelease(w.selected)) })
	}
	cxEqual(w.t, "View without an error", view == nil, mode == 0)
	return state, view
}

// obAbort is one native abort mode of the last View with its Store state and engine error.
type obAbort struct {
	name, state string
	mode        uint32
	class       mdbx.EngineClass
	code        int
}

// obCleanup closes a host after a clean, consumed or retained data Store.
func obCleanup(t *testing.T) {
	for _, c := range []obAbort{
		{"clean", "OPEN", 0, "", 0},
		{"consumed", "CLOSED", 9, mdbx.EngineIO, 5},
		{"retained", "POISONED_THREAD", 10, mdbx.EngineLocalInvariant, -30416},
	} {
		for _, stores := range []string{"data", "policy and data"} {
			t.Run(c.name+" "+stores, func(t *testing.T) { obCleanupResult(t, c, stores) })
			t.Run(c.name+" "+stores+" first use", func(t *testing.T) { obCleanupFirstUse(t, c, stores) })
		}
	}
}

func obCleanupResult(t *testing.T, c obAbort, stores string) {
	w := obStores(t, stores != "data", true)
	w.establish(obSingleton(w)...)
	state, view := w.endView(c.mode)
	w.closes("close", view)
	if w.policy != nil {
		obPolicyReleased(t, w)
	}
	if c.mode == 0 {
		obRootFree(t, "after clean close", w.config.root, w.host.identity)
	} else {
		obRootHeld(t, "after unproved close", w.config.root)
	}
	obDenied(t, "after close", w.host, w.host.headers, ordinaryBasisUnavailable)
	obHeadersClosed(t, w)
	var engine *mdbx.EngineError
	if errors.As(view, &engine) != (c.mode != 0) || engine != nil && (engine.Class != c.class || engine.Code != c.code) {
		t.Fatalf("View error %v, want %s %d", view, c.class, c.code)
	}
	if state != c.state || w.selected.IsOpenV1() {
		t.Fatalf("data Store state %s, want %s", state, c.state)
	}
}

func obCleanupFirstUse(t *testing.T, c obAbort, stores string) {
	w := obStores(t, stores != "data", true)
	_, view := w.endView(c.mode)
	w.closes("close", view)
	obDenied(t, "first use after close", w.host, w.host.headers, ordinaryBasisUnavailable)
}

// obHeadersClosed requires that the header owner established at version 2 is closed.
func obHeadersClosed(t *testing.T, w *obWorld) {
	t.Helper()
	current, release := hcGuard(t, w.host.headers, 2)
	release()
	cxEqual(t, "guard and version of the closed header owner", []any{current, w.host.headers.VersionV1()}, []any{false, uint64(2)})
}

// obStopper is a subordinate whose close stops until release, which may repeat.
func obStopper() (closer *obCloser, reached chan struct{}, release func()) {
	reached, resume := make(chan struct{}), make(chan struct{})
	return &obCloser{during: func() { close(reached); <-resume }}, reached, sync.OnceFunc(func() { close(resume) })
}

// obCleanupOrder stops the close between the data and policy Stores and again before the root release.
func obCleanupOrder(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	between, dataClosed, releaseBetween := obStopper()
	last, policyClosed, releaseLast := obStopper()
	w.admitted("last closed Store", func() error { return w.openThird(last, nil) })
	w.openPolicy(nil)
	w.admitted("Store between", func() error { return w.openThird(between, nil) })
	w.openSelected()
	w.establish(obSingleton(w)...)
	_, _ = w.endView(0) // requires a clean View
	w.owns("before the close")
	var d ordinaryBasisDisposition
	var err error
	done := make(chan struct{})
	t.Cleanup(func() {
		releaseBetween()
		releaseLast()
		hcWithin(t, "host close at cleanup", func() { <-done })
	})
	go func() {
		defer close(done)
		d, err = w.host.close(w.host.headers)
	}()
	obReached(t, "after the data Store", dataClosed, done)
	obRootHeld(t, "after the data Store", w.config.root)
	obRootHeld(t, "policy directory after the data Store", w.policyDir())
	cxEqual(t, "open data Store after its close", w.selected.IsOpenV1(), false)
	obHeadersClosed(t, w)
	obDenied(t, "during close", w.host, w.host.headers, ordinaryBasisBusy)
	releaseBetween()
	obReached(t, "after the policy Store", policyClosed, done)
	obRootHeld(t, "after the policy Store", w.config.root)
	obPolicyReleased(t, w)
	releaseLast()
	hcWithin(t, "host close", func() { <-done })
	obResult(t, "close", d, err, ordinaryBasisEntered, nil)
	obRootFree(t, "after close", w.config.root, w.host.identity)
}

// obCauses requires an entered close with nil, the one given error or what errors.Join returns for the given errors.
func obCauses(t *testing.T, what string, d ordinaryBasisDisposition, err error, want ...error) {
	t.Helper()
	joined, isJoined := any(err).(interface{ Unwrap() []error })
	switch {
	case len(want) == 0:
		obResult(t, what, d, err, ordinaryBasisEntered, nil)
	case len(want) == 1:
		obResult(t, what, d, err, ordinaryBasisEntered, want[0])
	case d != ordinaryBasisEntered || !isJoined || reflect.TypeOf(err) != reflect.TypeOf(errors.Join(want...)) || !slices.Equal(joined.Unwrap(), want):
		t.Fatalf("%s: disposition %d (%v), want %v", what, d, err, want)
	}
}

// obBusyPolicyClose closes the host while a separate policy callback obstructs the policy close, after a View with the
// abort mode of the data Store. The host attempts neither close again.
func obBusyPolicyClose(t *testing.T, mode uint32) {
	w := obStores(t, true, true)
	_, view := w.endView(mode)
	want := slices.DeleteFunc([]error{view, policycontrol.ErrBusy}, func(err error) bool { return err == nil })
	primary := errors.New("primary result")
	var d ordinaryBasisDisposition
	var cleanup error
	got := w.policy.WithDependentViewV1(func(policycontrol.View) error {
		d, cleanup = w.host.close(w.host.headers)
		return primary
	})
	obCauses(t, "obstructed close", d, cleanup, want...)
	obSame(t, "primary", got, primary)
	w.policyFree("obstructed policy after its callback")
	if _, err := policycontrol.Open(w.policyDir(), w.config.installation); !errors.Is(err, policycontrol.ErrBusy) {
		t.Fatalf("sibling policy open: %v", err)
	}
	obRootHeld(t, "after the obstructed close", w.config.root)
	obDenied(t, "after the obstructed close", w.host, w.host.headers, ordinaryBasisUnavailable)
	obRootHeld(t, "after the calls refused by a failed host", w.config.root)
	w.policyFree("policy after the calls refused by a failed host")
}
