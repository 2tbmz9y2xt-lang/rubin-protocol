//go:build rubin_mdbx_fixture && cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"bytes"
	"crypto/sha3"
	"errors"
	"io/fs"
	"math"
	"math/big"
	"os"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

// Fixed parts of the use charges, from the Go types and the codec ceilings: one inventory value, and one policy View
// 144, Receipt 112, Cursors 16, Incident 128, Admission 80, intent 256, six fields of 1024, a second View and one
// slice header.
const (
	obInventoryValue uint64 = 72
	// obCopies is one source, one hash, three work values and four funding values.
	obCopies  uint64 = 48 + 32 + 3*40 + 4*16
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
	authority, err := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: w.config.profile, ActiveGenerationID: 1, NextGenerationID: 3, Phase: 1, Lifecycle: 1}, LagGenerationID: 2}.Encode()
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
		return w.selected.View(func(r *mdbx.Reader) error {
			authority, _, err := r.ReadTreeAuthorityV1()
			if err != nil {
				return err
			}
			active := authority.Authority
			root, _, err := r.ReadTreeRootBindingV1(active.ActiveGenerationID)
			w.old = ordinaryBasisOld{profile: active.ActiveProfile, current: active.ActiveGenerationID, lag: authority.LagGenerationID, endpoint: root.Endpoint}
			return err
		})
	})
	if want := w.genesisOld(); w.old != want {
		w.t.Fatalf("installed OLD %+v, want %+v", w.old, want)
	}
}

// genesisOld is the OLD state after the published genesis in CURRENT 1 beside an empty LAG 2.
func (w *obWorld) genesisOld() ordinaryBasisOld {
	return ordinaryBasisOld{profile: w.config.profile, current: 1, lag: 2, endpoint: mdbx.TreeEndpointV1{Kind: 1, BlockHash: w.config.installation.GenesisHash, CumulativeChainwork: [40]byte{39: 1}}}
}

// request binds the current target afresh. The caller sets the account.
func (w *obWorld) request() *ordinaryBasisRequest {
	w.t.Helper()
	path, d, err := w.host.bind(w.host.headers, w.old, w.target)
	obResult(w.t, "bind", d, err, ordinaryBasisEntered, nil)
	return &ordinaryBasisRequest{installation: w.config.installation, headers: w.host.headers, policy: w.policy, path: path, old: w.old, limit: w.limit}
}

func (w *obWorld) run(r *ordinaryBasisRequest, action func() error) (d ordinaryBasisDisposition, err error) {
	w.t.Helper()
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		d, err = w.host.use(r, action)
	})
	return d, err
}

// enters requires one fresh use to run its action exactly once.
func (w *obWorld) enters(what string) {
	w.t.Helper()
	entered := 0
	d, err := w.run(w.request(), func() error { entered++; return nil })
	obResult(w.t, what, d, err, ordinaryBasisEntered, nil)
	if entered != 1 {
		w.t.Fatalf("%s: action ran %d times", what, entered)
	}
}

// refuses requires the exact refusal, no action and no guard left.
func (w *obWorld) refuses(what string, r *ordinaryBasisRequest, want ordinaryBasisDisposition, wantErr error) {
	w.t.Helper()
	entered := 0
	d, err := w.run(r, func() error { entered++; return nil })
	obResult(w.t, what, d, err, want, wantErr)
	if entered != 0 || w.guards() != 0 {
		w.t.Fatalf("%s: action ran %d times, guards left %d", what, entered, w.guards())
	}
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
	h, r := w.host, w.request()
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		d, err = h.admit(r.headers, func() (ordinaryBasisDisposition, error) {
			return h.observe(r.funding, ordinaryBasisRequestBytes, r.limit, func(inv *consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error) {
				between(inv)
				return h.decide(r, inv, func() error { entered++; return nil })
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

// policyFree requires the next policy transaction to begin and end.
func (w *obWorld) policyFree(what string) {
	w.t.Helper()
	tx, err := w.policy.Begin()
	if err != nil {
		w.t.Fatalf("%s: policy Begin: %v", what, err)
	}
	_, err = tx.Abort()
	obSame(w.t, what, err, nil)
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
	t.Run("promoted parent", obPromotedParent)
	t.Run("endpoint before the genesis", obPreGenesisEndpoint)
	t.Run("root mode", obRootMode)
	t.Run("root before use", obRootBeforeUse)
	t.Run("lost source", obLostSource)
	t.Run("retired record", obRetiredRecord)
	t.Run("unusable owners", obUnusableOwners)
	t.Run("failed roles", obFailedRoles)
	t.Run("closed under protection", obClosedBeforeTarget)
	t.Run("contention", obContention)
	t.Run("idle lifetime", obIdleLifetime)
	t.Run("host calls", obHostCalls)
	t.Run("exits", obExits)
	t.Run("release order", obReleaseOrder)
	t.Run("waiting publication", obWaitingPublication)
	t.Run("cleanup", obCleanup)
	t.Run("cleanup order", obCleanupOrder)
	t.Run("two cleanup failures", obTwoFailures)
}

func obInstalledSingleton(t *testing.T) {
	for _, c := range []struct {
		name    string
		profile mdbx.StorageProfileV1
		latch   bool
	}{
		{"pruned", mdbx.StorageProfilePrunedV1, false},
		{"archive", mdbx.StorageProfileArchiveV1, false},
		{"pruned with a pending latch request", mdbx.StorageProfilePrunedV1, true},
		{"archive with a pending latch request", mdbx.StorageProfileArchiveV1, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := obInstalled(t, c.profile, obLimits(), nil, obSingleton)
			if c.latch {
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
			if entered != 1 {
				t.Fatalf("action ran %d times", entered)
			}
			w.policyFree("after use")
			entered, d, err = w.staged(func(inv *consensus.HeaderCandidateInventory148V1) {
				cxEqual(t, "fresh inventory", *inv, consensus.HeaderCandidateInventory148V1{Status: consensus.HeaderCandidateCompleteV1, Version: 2, Tips: [][32]byte{w.h1.Hash}, Headers: [][148]byte{w.h1.Raw}, Bytes: 180})
			})
			obResult(t, "fresh use", d, err, ordinaryBasisEntered, nil)
			record, found := w.host.headers.LookupV1(w.h1.Hash)
			if entered != 1 || !found || record.Parent != w.config.installation.GenesisHash || record.Work.Cmp(big.NewInt(2)) != 0 {
				t.Fatalf("fresh use ran %d times, record %+v", entered, record)
			}
			if got, want := w.policy.Latch(), (policycontrol.LatchStatus{Requested: c.latch}); got != want {
				t.Fatalf("latch %+v, want %+v", got, want)
			}
		})
	}
}

// pressured leaves spare bytes of one TreeOperation beside an independent full peer of the same aggregate.
func (w *obWorld) pressured(spare uint64, run func(*mdbx.OperationAccount)) {
	w.t.Helper()
	w.operation(mdbx.TreeOperation, func(peer *mdbx.OperationAccount) {
		journalHeaderMust(w.t, peer.WithReservation(obTree, func() error {
			w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
				journalHeaderMust(w.t, a.WithReservation(obTree-spare, func() error {
					run(a)
					if live := mdbx.FixtureReservationLive(w.owner); live != obAggregate-spare {
						w.t.Fatalf("live after use %d, want %d", live, obAggregate-spare)
					}
					return a.WithReservation(spare, obNothing)
				}))
			})
			return nil
		}))
	})
	if live := mdbx.FixtureReservationLive(w.owner); live != 0 {
		w.t.Fatalf("live after the operations %d", live)
	}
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
		d, err := w.host.use(r, func() error {
			entered, live, full = entered+1, mdbx.FixtureReservationLive(w.owner), a.WithReservation(1, obNothing)
			return nil
		})
		if d != c.want || mdbx.IsOperationReservationCapacity(err) != (c.want == ordinaryBasisCapacityRefused) {
			w.t.Fatalf("%s: disposition %d (%v), want %d", c.name, d, err, c.want)
		}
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
		if entered, _, _ := w.paid(c); entered != 0 || w.guards() != 0 {
			w.t.Fatalf("%s: action ran %d times, guards left %d", c.name, entered, w.guards())
		}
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
		if size != c.size {
			t.Fatalf("%s: size %d, want %d", c.name, size, c.size)
		}
		sum += c.count * size
	}
	return sum
}

// obChargeSizes compares the listed parts, the test's own charges and the production charges with the real types.
func obChargeSizes(t *testing.T) {
	copies := obPartsSize(t, []obPart{
		{"live source", 1, 48, reflect.TypeFor[ordinaryBasisSource]()},
		{"hash looked up", 1, 32, reflect.TypeOf(HeaderCandidateRecord148V1{}.Hash)},
		{"work buffer, argument and domain limit", 3, 40, reflect.TypeOf(mdbx.TreeEndpointV1{}.CumulativeChainwork)},
		{"funding", 4, 16, reflect.TypeFor[ordinaryBasisFunding]()},
	})
	journal := policycontrol.MaxIntentBytes + 6*policycontrol.MaxFieldBytes + obPartsSize(t, []obPart{
		{"View and its callback copy", 2, 144, reflect.TypeFor[policycontrol.View]()},
		{"Receipt", 1, 112, reflect.TypeFor[policycontrol.Receipt]()},
		{"Cursors", 1, 16, reflect.TypeFor[policycontrol.Cursors]()},
		{"Incident", 1, 128, reflect.TypeFor[policycontrol.Incident]()},
		{"Admission", 1, 80, reflect.TypeFor[policycontrol.Admission]()},
		{"Membership slice header", 1, 24, reflect.TypeFor[[]policycontrol.Row]()},
	})
	inventory := uint64(reflect.TypeFor[consensus.HeaderCandidateInventory148V1]().Size())
	if copies != obCopies || inventory != obInventoryValue || journal != obJournal {
		t.Fatalf("real copies %d inventory %d journal %d, want %d, %d and %d", copies, inventory, journal, obCopies, obInventoryValue, obJournal)
	}
	if ordinaryBasisRequestBytes != obRequestSize() {
		t.Fatalf("request charge %d, want %d", ordinaryBasisRequestBytes, obRequestSize())
	}
	if ordinaryBasisInventoryBytes != inventory {
		t.Fatalf("inventory charge %d, want %d", ordinaryBasisInventoryBytes, inventory)
	}
	if ordinaryBasisJournalBytes != journal {
		t.Fatalf("journal charge %d, want %d", ordinaryBasisJournalBytes, journal)
	}
}

func obPaidPhases(t *testing.T) {
	observation := obRequestSize() + obInventoryValue + 180
	w := obDefault(t)
	obObservationLive(t, w, observation)
	clipped := obRequestSize() + obInventoryValue + 4096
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
	if entered != 0 {
		t.Fatalf("stale target ran the action %d times", entered)
	}
}

// obClosedJournal closes the policy Store. A charge one byte short is refused before that Store is read.
func obClosedJournal(t *testing.T, w *obWorld, observation uint64) {
	t.Helper()
	journalHeaderMust(t, w.policy.Close())
	short := obPaid{"closed journal one byte short", 180, 0, observation + obJournal - 1, ordinaryBasisCapacityRefused}
	if entered, _, _ := w.paid(short); entered != 0 || w.guards() != 0 {
		t.Fatalf("%s: action ran %d times, guards left %d", short.name, entered, w.guards())
	}
	w.refuses("closed journal", w.request(), ordinaryBasisJournalRefused, policycontrol.ErrClosed)
}

// obRefusedBeforeRead holds the header owner's mutex, so a read before the refused charge could not return.
func obRefusedBeforeRead(t *testing.T, w *obWorld, observation uint64) {
	t.Helper()
	r, entered := w.request(), 0
	w.pressured(observation-1, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		o := w.host.headers
		o.mu.Lock()
		defer o.mu.Unlock()
		var d ordinaryBasisDisposition
		var err error
		hcWithin(t, "refused charge before a header read", func() {
			d, err = w.host.use(r, func() error { entered++; return nil })
		})
		if d != ordinaryBasisCapacityRefused || !mdbx.IsOperationReservationCapacity(err) || entered != 0 {
			t.Fatalf("refused charge: disposition %d (%v), action ran %d times", d, err, entered)
		}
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

// obObservationLive requires the whole observation charge while the inventory is in use before the journal grant.
func obObservationLive(t *testing.T, w *obWorld, observation uint64) {
	t.Helper()
	live := uint64(0)
	entered, d, err := w.staged(func(*consensus.HeaderCandidateInventory148V1) { live = mdbx.FixtureReservationLive(w.owner) })
	obResult(t, "observation charge", d, err, ordinaryBasisEntered, nil)
	if live != observation || entered != 1 {
		t.Fatalf("live at the inventory %d, want %d, action ran %d times", live, observation, entered)
	}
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

func obCreatePolicy(t *testing.T, dir string, id policycontrol.Identity) *policycontrol.Store {
	t.Helper()
	s, err := policycontrol.Create(dir, id, policycontrol.NewInstallationProof{Identity: id})
	journalHeaderMust(t, err)
	return s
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
	if used != 6400 {
		t.Fatalf("wide View backing %d, want 6400", used)
	}
	total := obRequestSize() + obInventoryValue + 180 + obJournal
	w.paidRefusal(obPaid{"wide View one byte short", 180, 0, total - 1, ordinaryBasisCapacityRefused})
	entered, _, _ := w.paid(obPaid{"wide View at equality", 180, 0, total, ordinaryBasisFullQualification})
	if entered != 0 {
		t.Fatal("wide View ran the action")
	}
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

// obShape requires the exact Complete inventory of one of the named record shapes.
func obShape(t *testing.T, w *obWorld, shape string, inv consensus.HeaderCandidateInventory148V1, version uint64) {
	t.Helper()
	h1, h2, sibling := hctxPublication(w.h1, true), hctxPublication(w.h2, false), hctxPublication(w.sibling, true)
	if inv.Version != version {
		t.Fatalf("%s: inventory version %d, want %d", shape, inv.Version, version)
	}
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
	t.Run("closed", func(t *testing.T) {
		w := obDefault(t)
		journalHeaderMust(t, w.policy.Close())
		w.refuses("closed policy", w.request(), ordinaryBasisJournalRefused, policycontrol.ErrClosed)
	})
	t.Run("unresolved commit", obUnresolvedJournal)
	t.Run("durable latch", func(t *testing.T) {
		w := obDefault(t)
		obLatch(t, w.policy)
		w.refuses("durable latch", w.request(), ordinaryBasisFullQualification, nil)
		w.policyFree("durable latch")
	})
	t.Run("removed row", func(t *testing.T) {
		w := obDefault(t)
		obRemovedRow(t, w.policy)
		w.refuses("removed row", w.request(), ordinaryBasisFullQualification, nil)
		w.policyFree("removed row")
	})
	t.Run("removed row after reopen", obReopenedRemovedRow)
	t.Run("another installation", func(t *testing.T) {
		w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), func(dir string, id policycontrol.Identity) *policycontrol.Store {
			id.InstallationID = [32]byte{8}
			return obCreatePolicy(t, dir, id)
		}, obSingleton)
		w.refuses("journal of another installation", w.request(), ordinaryBasisWrongOrigin, nil)
		w.policyFree("journal of another installation")
	})
	t.Run("changed journal of another installation", func(t *testing.T) {
		w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), func(dir string, id policycontrol.Identity) *policycontrol.Store {
			id.InstallationID = [32]byte{8}
			s := obCreatePolicy(t, dir, id)
			obCommit(t, obPutRow(t, s), 1)
			return s
		}, obSingleton)
		w.refuses("changed journal of another installation", w.request(), ordinaryBasisWrongOrigin, nil)
	})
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
		{"header owner", func(r *ordinaryBasisRequest) { r.headers = other.host.headers }},
		{"policy Store", func(r *ordinaryBasisRequest) { r.policy = other.policy }},
		{"path host", func(r *ordinaryBasisRequest) { r.path.host = foreign.host }},
		{"path selected Store", func(r *ordinaryBasisRequest) { r.path.selected = foreign.selected }},
		{"borrowed path", func(r *ordinaryBasisRequest) { r.path = foreign }},
		{"storage profile", func(r *ordinaryBasisRequest) {
			r.old.profile = mdbx.StorageProfileArchiveV1
			r.path.old.profile = mdbx.StorageProfileArchiveV1
		}},
	} {
		r := w.request()
		c.change(r)
		w.refuses(c.name, r, ordinaryBasisWrongOrigin, nil)
		r.funding.account = nil
		entered := 0
		d, err := w.host.use(r, func() error { entered++; return nil })
		obResult(t, c.name+" without an account", d, err, ordinaryBasisWrongOrigin, nil)
		if entered != 0 {
			t.Fatalf("%s without an account ran the action %d times", c.name, entered)
		}
	}
	w.limit = 180
	w.enters("original after foreign requests")
	other.enters("other installation after foreign requests")
}

// obStaleBindings changes one bound fact and keeps the received singleton, host and Stores.
func obStaleBindings(t *testing.T) {
	w := obDefault(t)
	for _, c := range []struct {
		name   string
		change func(*ordinaryBasisRequest)
	}{
		{"source version", func(r *ordinaryBasisRequest) { r.path.source.version = 1 }},
		{"source identity", func(r *ordinaryBasisRequest) { r.path.source.source = obNext }},
		{"source incarnation", func(r *ordinaryBasisRequest) { r.path.source.incarnation = 8 }},
		{"current generation", func(r *ordinaryBasisRequest) { r.old.current = 2 }},
		{"lag generation", func(r *ordinaryBasisRequest) { r.old.lag = 3 }},
		{"retained endpoint", func(r *ordinaryBasisRequest) { r.path.old.endpoint.BlockHash = w.sibling.Hash }},
		{"sibling target", func(r *ordinaryBasisRequest) { r.path.target = hctxPublication(w.sibling, true) }},
		{"target hash", func(r *ordinaryBasisRequest) { r.path.target.Hash = w.sibling.Hash }},
		{"target bytes", func(r *ordinaryBasisRequest) { r.path.target.Raw = w.sibling.Raw }},
		{"absent target work", func(r *ordinaryBasisRequest) { r.path.target.Work = nil }},
		{"target work", func(r *ordinaryBasisRequest) { r.path.target.Work = big.NewInt(3) }},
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
	} {
		r := w.request()
		c.change(r)
		w.refusesBeforePolicy(c.name, r, ordinaryBasisStale)
	}
	w.enters("original target")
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
		r, entered := w.request(), 0
		c.change(&r.path.target)
		d, err := w.run(r, func() error { entered++; return nil })
		obResult(t, c.name, d, err, ordinaryBasisEntered, nil)
		if entered != 1 {
			t.Fatalf("%s: action ran %d times", c.name, entered)
		}
	}
}

// obEndpointDomain receives one record at the named height and work and extends an OLD endpoint one height below.
func obEndpointDomain(t *testing.T) {
	power := func(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }
	for _, c := range []struct {
		name   string
		height uint64
		work   *big.Int
		stale  bool
	}{
		{"both at their maximum", 0xffffffff, power(288), false},
		{"height above its maximum", 0x100000000, power(288), true},
		{"work above its maximum", 0xffffffff, new(big.Int).Add(power(288), big.NewInt(1)), true},
		{"work above the endpoint width", 1, power(320), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, func(w *obWorld) []HeaderCandidateRecord148V1 {
				w.target.Height, w.target.Work = c.height, c.work
				return []HeaderCandidateRecord148V1{w.target}
			})
			w.old.endpoint.Height = c.height - 1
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

// obPromotedParent retires the first record of the linked pair, as its promotion does. The second one stays without a
// claim of a durable parent and extends the promoted block.
func obPromotedParent(t *testing.T) {
	w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, obLinked)
	o := w.host.headers
	if pub, out := hcPublish(t, o, hcTr(o, nil, w.h1.Hash)); out != HeaderCandidateOK148V1 || pub.Version != 3 {
		t.Fatalf("promotion: %d %+v", out, pub)
	}
	if record, found := o.LookupV1(w.h2.Hash); !found || record.External {
		t.Fatalf("second record found %v, External %v", found, record.External)
	}
	w.target = hctxPublication(w.h2, false)
	w.old.endpoint = mdbx.TreeEndpointV1{Kind: 1, Height: 1, BlockHash: w.h1.Hash, CumulativeChainwork: [40]byte{39: 2}}
	w.enters("child of the promoted block")
}

// obPreGenesisEndpoint receives a record without a parent at height 1. Only the endpoint's kind separates it from a child.
func obPreGenesisEndpoint(t *testing.T) {
	w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, func(w *obWorld) []HeaderCandidateRecord148V1 {
		w.target = hcExt(hcMk(t, [32]byte{}, 1, 2, 1))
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
		if d != ordinaryBasisInvalidRoot || !errors.Is(err, errOrdinaryBasisRoot) || entered != 0 {
			t.Fatalf("root mode %v: disposition %d (%v), action ran %d times", mode, d, err, entered)
		}
		d, err = w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
			entered++
			return ordinaryBasisEntered, nil
		})
		if d != ordinaryBasisInvalidRoot || !errors.Is(err, errOrdinaryBasisRoot) || entered != 0 {
			t.Fatalf("step under root mode %v: disposition %d (%v), ran %d times", mode, d, err, entered)
		}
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
	missing := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	missing.establish(obSingleton(missing)...)
	missing.old = missing.genesisOld()
	missing.openSelected()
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
		if d != ordinaryBasisInvalidRoot || !errors.Is(err, fs.ErrNotExist) || entered != 0 {
			t.Fatalf("%s under an absent name: disposition %d (%v), action ran %d times", c.name, d, err, entered)
		}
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
	for _, shape := range []struct {
		name    string
		records func(*obWorld) []HeaderCandidateRecord148V1
		limit   uint64
	}{{"singleton", obSingleton, 180}, {"linked", obLinked, 328}, {"siblings", obSiblings, 360}} {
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
				if entered != 0 || w.guards() != 0 {
					t.Fatalf("lost source: action ran %d times, guards left %d", entered, w.guards())
				}
				switch {
				case !loss.live:
					w.refuses("next use", w.request(), ordinaryBasisIncomplete, nil)
					w.refuses("binding from before the loss", earlier, ordinaryBasisIncomplete, nil)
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
				if _, found := o.LookupV1(w.h1.Hash); found != loss.lookup {
					t.Fatalf("record present %v, want %v", found, loss.lookup)
				}
				if _, out := o.EstablishV1(obSource, nil); out != loss.reestablish {
					t.Fatalf("second establishment: %d, want %d", out, loss.reestablish)
				}
				obChangedHost(t, w, loss.reestablish, shape.name == "singleton")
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
	if !w.selected.IsOpenV1() {
		w.t.Fatalf("%s: the data Store is not open", what)
	}
	obRootHeld(w.t, what+" root", w.config.root)
	obRootHeld(w.t, what+" policy directory", w.policyDir())
	obRootHeld(w.t, what+" data writer", w.dataDir())
}

// released requires that both Stores are closed and that the root is free.
func (w *obWorld) released(what string) {
	w.t.Helper()
	obPolicyReleased(w.t, w)
	if w.selected.IsOpenV1() {
		w.t.Fatalf("%s: the data Store is open", what)
	}
	obRootFree(w.t, what, w.host.root, w.host.identity)
}

// obChangedHost offers another owner to a host whose header owner was lost or published anew. The refused calls change
// nothing. The original owner still takes a step, a retirement if retire is set, and the close. state is the header
// owner's state before these calls.
func obChangedHost(t *testing.T, w *obWorld, state HeaderCandidateOutcome148V1, retire bool) {
	h, own, other, entered := w.host, w.host.headers, hcNew(t, obLimits()), 0
	step := func() (ordinaryBasisDisposition, error) { entered++; return ordinaryBasisEntered, nil }
	d, err := h.admit(other, step)
	obResult(t, "replacement after the loss", d, err, ordinaryBasisWrongOrigin, nil)
	if entered != 0 {
		t.Fatalf("refused replacement after the loss ran its step %d times", entered)
	}
	if d = h.retire(other); d != ordinaryBasisWrongOrigin {
		t.Fatalf("retirement by another owner after the loss: %d", d)
	}
	d, err = h.close(other)
	obResult(t, "close by another owner after the loss", d, err, ordinaryBasisWrongOrigin, nil)
	d, err = h.admit(own, step)
	obResult(t, "own step after the loss", d, err, ordinaryBasisEntered, nil)
	if entered != 1 {
		t.Fatalf("own step after the loss ran %d times", entered)
	}
	obOwnerState(t, "after the refused calls", own, state)
	w.owns("after the refused calls")
	if retire {
		if d = h.retire(own); d != ordinaryBasisEntered {
			t.Fatalf("retirement after the loss: %d", d)
		}
		obOwnerState(t, "after the retirement", own, HeaderCandidateClosed148V1)
		w.owns("after the retirement")
	}
	d, err = h.close(own)
	obResult(t, "close after the loss", d, err, ordinaryBasisEntered, nil)
	obOwnerState(t, "after the close", own, HeaderCandidateClosed148V1)
	w.released("after the close")
}

// obRetiredRecord retires only the received record, as its promotion does.
func obRetiredRecord(t *testing.T) {
	retire := func(w *obWorld) {
		t.Helper()
		pub, out := hcPublish(t, w.host.headers, hcTr(w.host.headers, nil, w.h1.Hash))
		if out != HeaderCandidateOK148V1 || pub.Version != 3 {
			t.Fatalf("record retirement: %d %+v", out, pub)
		}
	}
	empty := consensus.HeaderCandidateInventory148V1{Status: consensus.HeaderCandidateCompleteV1, Version: 3, Tips: [][32]byte{}, Headers: [][148]byte{}}
	w := obDefault(t)
	w.enters("before retirement")
	earlier := w.request()
	retire(w)
	cxEqual(t, "inventory after retirement", w.host.headers.Inventory148V1(180), empty)
	w.refusesBeforePolicy("fresh empty view", w.request(), ordinaryBasisFullQualification)
	w.refusesBeforePolicy("binding from before the retirement", earlier, ordinaryBasisStale)
	w = obDefault(t)
	entered, d, err := w.staged(func(*consensus.HeaderCandidateInventory148V1) { retire(w) })
	obResult(t, "retired after inventory", d, err, ordinaryBasisStale, nil)
	if entered != 0 || w.guards() != 0 {
		t.Fatalf("retired after inventory: action ran %d times, guards left %d", entered, w.guards())
	}
	cxEqual(t, "fresh snapshot", w.host.headers.Inventory148V1(180), empty)
}

// openPolicyRole creates and binds the policy Store in one admission. Its opener returns the open Store with beside.
func (w *obWorld) openPolicyRole(what string, beside, want error) {
	w.t.Helper()
	d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
		return ordinaryBasisEntered, w.host.openPolicy(func() (*policycontrol.Store, error) {
			store, openErr := w.createPolicy()
			journalHeaderMust(w.t, openErr)
			return store, beside
		})
	})
	obResult(w.t, what+" policy", d, err, ordinaryBasisEntered, want)
}

// openDataRole creates and binds the data Store in one admission. Its opener returns the open Store with beside.
func (w *obWorld) openDataRole(what string, beside, want error) {
	w.t.Helper()
	d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
		return ordinaryBasisEntered, w.host.openSelected(func() (*mdbx.Store, error) {
			store, openErr := w.createData()
			journalHeaderMust(w.t, openErr)
			return store, beside
		})
	})
	obResult(w.t, what+" data", d, err, ordinaryBasisEntered, want)
}

// obFailedRole names the errors that the openers of one host return beside their open Stores.
type obFailedRole struct {
	name                string
	dataFirst           bool
	policy, data, third error
}

// obFailedRoles binds an open Store that its opener returned beside an error.
func obFailedRoles(t *testing.T) {
	beside := errors.New("result beside an open Store")
	for _, c := range []obFailedRole{
		{"policy", false, beside, nil, nil},
		{"data", false, nil, beside, nil},
		{"data before a clean policy", true, nil, beside, nil},
		{"third Store after clean roles", false, nil, nil, beside},
	} {
		t.Run(c.name, func(t *testing.T) { obFailedRoleUse(t, c) })
	}
	t.Run("retry without a handle", func(t *testing.T) {
		w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
		d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
			first := w.host.openPolicy(func() (*policycontrol.Store, error) { return nil, beside })
			second := w.host.openSelected(func() (*mdbx.Store, error) { return nil, beside })
			obSame(t, "data open without a handle", second, beside)
			return ordinaryBasisEntered, first
		})
		obResult(t, "policy open without a handle", d, err, ordinaryBasisEntered, beside)
		journalHeaderMust(t, os.Mkdir(w.policyDir(), 0o700))
		w.openPolicyRole("retry", nil, nil)
		w.openDataRole("retry", nil, nil)
		w.establish(obSingleton(w)...)
		w.old = w.genesisOld()
		w.enters("use after the retry")
	})
}

// open opens the Stores of one row in its order. The third Store is opened only beside an error.
func (c *obFailedRole) open(w *obWorld, third *obCloser) {
	w.t.Helper()
	if c.dataFirst {
		w.openDataRole("first open", c.data, c.data)
	}
	w.openPolicyRole("first open", c.policy, c.policy)
	if !c.dataFirst {
		w.openDataRole("first open", c.data, c.data)
	}
	if c.third == nil {
		return
	}
	d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
		_, openErr := openOrdinaryBasisStore(w.host, func() (*obCloser, error) { return third, c.third })
		return ordinaryBasisEntered, openErr
	})
	obResult(w.t, "third Store", d, err, ordinaryBasisEntered, c.third)
}

// obFailedRoleUse requires that the use stays refused before a charge, also after refused second opens, and that the
// host still closes its Stores.
func obFailedRoleUse(t *testing.T, c obFailedRole) {
	w, third := obNew(t, mdbx.StorageProfilePrunedV1, obLimits()), new(obCloser)
	journalHeaderMust(t, os.Mkdir(w.policyDir(), 0o700))
	c.open(w, third)
	w.establish(obSingleton(w)...)
	w.old = w.genesisOld()
	w.refuses("failed role", w.request(), ordinaryBasisUnavailable, nil)
	w.withoutAccount("failed role", w.request())
	w.foreignUnavailable("failed role")
	r := w.request()
	r.headers = hcNew(t, obLimits())
	w.refuses("failed role with another header owner", r, ordinaryBasisWrongOrigin, nil)
	w.openPolicyRole("second open", nil, errOrdinaryBasisBound)
	w.openDataRole("second open", nil, errOrdinaryBasisBound)
	w.withoutAccount("failed role after refused opens", w.request())
	d, err := w.host.close(w.host.headers)
	obResult(t, "close", d, err, ordinaryBasisEntered, nil)
	w.released("after close")
	if c.third != nil && third.closes != 1 {
		t.Fatalf("third Store closed %d times", third.closes)
	}
}

// withoutAccount requires that the use is unavailable before it reads the absent account.
func (w *obWorld) withoutAccount(what string, r *ordinaryBasisRequest) {
	w.t.Helper()
	r.funding.account = nil
	entered := 0
	d, err := w.host.use(r, func() error { entered++; return nil })
	obResult(w.t, what+" without an account", d, err, ordinaryBasisUnavailable, nil)
	if entered != 0 {
		w.t.Fatalf("%s ran the action %d times", what, entered)
	}
}

// foreignUnavailable requires that a request of another installation is unavailable, with and without an account.
func (w *obWorld) foreignUnavailable(what string) {
	w.t.Helper()
	r := w.request()
	r.installation.InstallationID = [32]byte{8}
	w.refuses(what+" with a foreign request", r, ordinaryBasisUnavailable, nil)
	w.withoutAccount(what+" with a foreign request", r)
}

func obUnusableOwners(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	w.establish(obSingleton(w)...)
	w.old = w.genesisOld()
	w.openSelected()
	w.refuses("no policy Store", w.request(), ordinaryBasisUnavailable, nil)
	w.foreignUnavailable("no policy Store")
	w = obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	w.openPolicy(nil)
	w.establish(obSingleton(w)...)
	w.old.profile = w.config.profile
	w.refuses("no selected Store", w.request(), ordinaryBasisUnavailable, nil)
	w.foreignUnavailable("no selected Store")

	w = obDefault(t)
	entered := 0
	var absent *mdbx.OperationAccount
	d, err := w.host.use(w.request(), func() error { entered++; return nil })
	obResult(t, "absent account", d, err, ordinaryBasisUnfunded, absent.WithReservation(1, obNothing))
	if err == nil || entered != 0 {
		t.Fatalf("absent account: error %v, action ran %d times", err, entered)
	}
	w.enters("after an absent account")
	obClosedAfterProtection(t, w, "header owner closed under protection", w.host.headers.CloseV1)

	w = obDefault(t)
	earlier := w.request()
	entered, d, err = w.staged(func(*consensus.HeaderCandidateInventory148V1) { _, _ = w.endView(9) })
	obResult(t, "data Store ended after the inventory", d, err, ordinaryBasisUnavailable, nil)
	if entered != 0 || w.guards() != 0 {
		t.Fatalf("data Store ended after the inventory: action ran %d times, guards left %d", entered, w.guards())
	}
	w.policyFree("data Store ended after the inventory")
	w.refuses("terminal data Store", earlier, ordinaryBasisUnavailable, nil)
	w.withoutAccount("terminal data Store", earlier)
	w.foreignUnavailable("terminal data Store")
	obRootHeld(t, "terminal data Store", w.config.root)
	w = obDefault(t)
	obClosedAfterProtection(t, w, "data Store ended under protection", func() { _, _ = w.endView(9) })
}

// obClosedAfterProtection ends a source under a positive guard and before the journal step. That step must refuse it. The
// order of the confirmation and the journal read is not observed.
func obClosedAfterProtection(t *testing.T, w *obWorld, what string, end func()) {
	h, r, entered := w.host, w.request(), 0
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		d, err := h.admit(r.headers, func() (ordinaryBasisDisposition, error) {
			return h.protect(2, func() (ordinaryBasisDisposition, error) {
				end()
				return h.withJournal(r, 2, func() error { entered++; return nil })
			})
		})
		obResult(t, what, d, err, ordinaryBasisUnavailable, nil)
	})
	if entered != 0 {
		t.Fatalf("%s: action ran %d times", what, entered)
	}
	w.policyFree(what)
	if w.guards() != 0 {
		t.Fatalf("%s: guards left %d", what, w.guards())
	}
}

// obClosedBeforeTarget closes the source after its guard is current and before the target comparison.
func obClosedBeforeTarget(t *testing.T) {
	for _, c := range []struct {
		name    string
		records func(*obWorld) []HeaderCandidateRecord148V1
		limit   uint64
	}{{"singleton", obSingleton, 180}, {"linked", obLinked, 328}, {"siblings", obSiblings, 360}} {
		t.Run(c.name, func(t *testing.T) {
			w := obInstalled(t, mdbx.StorageProfilePrunedV1, obLimits(), nil, c.records)
			w.limit = c.limit
			h, r, entered := w.host, w.request(), 0
			w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
				r.funding.account = a
				d, err := h.admit(r.headers, func() (ordinaryBasisDisposition, error) {
					return h.observe(r.funding, ordinaryBasisRequestBytes, r.limit, func(inv *consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error) {
						return h.protect(inv.Version, func() (ordinaryBasisDisposition, error) {
							h.headers.CloseV1()
							return h.qualify(r, inv, func() error { entered++; return nil })
						})
					})
				})
				obResult(t, "closed before the target", d, err, ordinaryBasisUnavailable, nil)
			})
			if entered != 0 || w.guards() != 0 {
				t.Fatalf("closed before the target: action ran %d times, guards left %d", entered, w.guards())
			}
		})
	}
}

// obContender holds the results of one joined attempt of the listed second host calls.
type obContender struct {
	retire, replace, closed, use, bind ordinaryBasisDisposition
	entered                            int
}

// contend offers the other owner last, so the next call of the original owner would meet an adopted one.
func (w *obWorld) contend(other *HeaderCandidateOwner148V1, r *ordinaryBasisRequest) (c obContender) {
	alias, action := w.host, func() error { c.entered++; return nil }
	hcWithin(w.t, "contending host calls", func() {
		c.retire = alias.retire(r.headers)
		c.closed, _ = alias.close(r.headers)
		c.use, _ = alias.use(r, action)
		_, c.bind, _ = alias.bind(r.headers, r.old, r.path.target)
		c.replace, _ = alias.admit(other, func() (ordinaryBasisDisposition, error) { return ordinaryBasisEntered, action() })
	})
	return c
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
	busy := obContender{ordinaryBasisBusy, ordinaryBasisBusy, ordinaryBasisBusy, ordinaryBasisBusy, ordinaryBasisBusy, 0}
	h, r, entered := w.host, w.request(), 0
	var guarded, planned, last obContender
	var plannedJournal, lastJournal error
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		r.funding.account = a
		d, err := h.admit(r.headers, func() (ordinaryBasisDisposition, error) {
			return h.protect(2, func() (ordinaryBasisDisposition, error) {
				guarded = w.contend(other, r)
				return ordinaryBasisEntered, nil
			})
		})
		obResult(t, "guarded step", d, err, ordinaryBasisEntered, nil)
	})
	cxEqual(t, "contender after the header guard", guarded, busy)
	d, err := w.run(r, func() error {
		defer func() { last, lastJournal = w.contend(other, r), w.journalBusy() }()
		entered++
		planned, plannedJournal = w.contend(other, r), w.journalBusy()
		return nil
	})
	obResult(t, "contended use", d, err, ordinaryBasisEntered, nil)
	cxEqual(t, "contender at the action", planned, busy)
	cxEqual(t, "contender at the last deferred work", last, busy)
	obSame(t, "journal at the action", plannedJournal, nil)
	obSame(t, "journal at the last deferred work", lastJournal, nil)
	w.enters("first use after contention")
	if entered != 1 || last.entered+planned.entered+guarded.entered != 0 {
		t.Fatalf("action ran %d times or a contender ran later", entered)
	}
	w.policyFree("after contention")
	obShape(t, w, "singleton", h.headers.Inventory148V1(180), 2)
	d, err = h.close(h.headers)
	obResult(t, "idle close", d, err, ordinaryBasisEntered, nil)
	current, release := hcGuard(t, h.headers, 2)
	release()
	if current {
		t.Fatal("idle close left the header owner open")
	}
	obRootFree(t, "after the idle close", w.config.root, h.identity)
}

func obIdleLifetime(t *testing.T) {
	w := obDefault(t)
	h, r := w.host, w.request()
	id := w.config.installation
	other, err := NewHeaderCandidateContext148V1(obLimits(), cxLimits(), 7, id.ChainID, id.GenesisHash)
	journalHeaderMust(t, err)
	if _, out := other.EstablishV1(obSource, obSingleton(w)); out != HeaderCandidateOK148V1 {
		t.Fatalf("equal establishment: %d", out)
	}
	equal := &ordinaryBasisHost{headers: other}
	cxEqual(t, "equal distinct source", equal.liveSource(), h.liveSource())
	cxEqual(t, "equal distinct inventory", other.Inventory148V1(180), h.headers.Inventory148V1(180))
	obDenied(t, "equal distinct header owner", h, other, ordinaryBasisWrongOrigin)
	w.enters("original after a substitution")
	obRetiredHost(t, w, other, r)
}

// obRetiredHost retires an idle host and then closes it. The retired host refuses the other owner and changes nothing.
func obRetiredHost(t *testing.T, w *obWorld, other *HeaderCandidateOwner148V1, r *ordinaryBasisRequest) {
	h, own, entered := w.host, r.headers, 0
	step := func() (ordinaryBasisDisposition, error) { entered++; return ordinaryBasisEntered, nil }
	if d := h.retire(own); d != ordinaryBasisEntered {
		t.Fatalf("idle retirement: %d", d)
	}
	current, release := hcGuard(t, h.headers, 2)
	release()
	if current || h.headers.VersionV1() != 2 {
		t.Fatalf("guard after retirement: current %v version %d", current, h.headers.VersionV1())
	}
	w.owns("after retirement")
	w.refuses("use after retirement", r, ordinaryBasisUnavailable, nil)
	if d := h.retire(own); d != ordinaryBasisUnavailable {
		t.Fatalf("repeated retirement: %d", d)
	}
	_, d, err := h.bind(own, w.old, w.target)
	obResult(t, "binding after retirement", d, err, ordinaryBasisUnavailable, nil)
	d, err = h.admit(other, step)
	obResult(t, "replacement after retirement", d, err, ordinaryBasisUnavailable, nil)
	if entered != 0 {
		t.Fatalf("refused replacement after retirement ran its step %d times", entered)
	}
	if d = h.retire(other); d != ordinaryBasisUnavailable {
		t.Fatalf("retirement of a retired host by another owner: %d", d)
	}
	d, err = h.close(other)
	obResult(t, "close of a retired host by another owner", d, err, ordinaryBasisWrongOrigin, nil)
	w.owns("after the calls refused by a retired host")
	d, err = h.close(own)
	obResult(t, "final close", d, err, ordinaryBasisEntered, nil)
	w.released("after the final close")
	obClosedHost(t, w, other, own)
}

// obClosedHost repeats the calls on a closed host. The other owner stays established after the calls that offered it.
func obClosedHost(t *testing.T, w *obWorld, other, own *HeaderCandidateOwner148V1) {
	h, entered := w.host, 0
	obDenied(t, "closed host", h, own, ordinaryBasisUnavailable)
	d, err := h.admit(other, func() (ordinaryBasisDisposition, error) { entered++; return ordinaryBasisEntered, nil })
	obResult(t, "replacement after the final close", d, err, ordinaryBasisUnavailable, nil)
	if entered != 0 {
		t.Fatalf("refused replacement after the final close ran its step %d times", entered)
	}
	_, d, err = h.bind(own, w.old, w.target)
	obResult(t, "binding after the final close", d, err, ordinaryBasisUnavailable, nil)
	current, release := hcGuard(t, other, 2)
	release()
	if !current {
		t.Fatal("a refused call changed the other owner")
	}
}

// obResults lists the results of the calls step, bind, use, retire and close.
type obResults [5]ordinaryBasisDisposition

// hostCall runs the call i of obResults for headers. r was bound before the state under test.
func (w *obWorld) hostCall(i int, headers *HeaderCandidateOwner148V1, r *ordinaryBasisRequest, step ordinaryBasisStep) (path ordinaryBasisPath, d ordinaryBasisDisposition, err error) {
	switch i {
	case 0:
		d, err = w.host.admit(headers, step)
	case 1:
		return w.host.bind(headers, w.old, w.target)
	case 2:
		r.headers = headers
		err = w.owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) (useErr error) {
			r.funding.account = a
			d, useErr = w.host.use(r, func() error { _, stepErr := step(); return stepErr })
			return useErr
		})
	case 3:
		d = w.host.retire(headers)
	default:
		d, err = w.host.close(headers)
	}
	return path, d, err
}

// obHostState reaches one state of the host, runs a call there and lists the results by owner. owner is the state of
// the header owner before the call.
type obHostState struct {
	name       string
	reach      func(*testing.T, *obWorld, func())
	own, other obResults
	owner      HeaderCandidateOutcome148V1
}

func obHostStates() []obHostState {
	entered, busy, unavailable, foreign := ordinaryBasisEntered, ordinaryBasisBusy, ordinaryBasisUnavailable, ordinaryBasisWrongOrigin
	allForeign, allBusy := obResults{foreign, foreign, foreign, foreign, foreign}, obResults{busy, busy, busy, busy, busy}
	allUnavailable := obResults{unavailable, unavailable, unavailable, unavailable, unavailable}
	states := []obHostState{
		{"idle", func(_ *testing.T, _ *obWorld, call func()) { call() }, obResults{entered, entered, entered, entered, entered}, allForeign, HeaderCandidateAlreadyEstablished148V1},
		{"in use", func(t *testing.T, w *obWorld, call func()) {
			d, err := w.run(w.request(), func() error { call(); return nil })
			obResult(t, "use around the call", d, err, entered, nil)
		}, allBusy, allBusy, HeaderCandidateAlreadyEstablished148V1},
		{"retired", func(t *testing.T, w *obWorld, call func()) {
			obResult(t, "retirement before the call", w.host.retire(w.host.headers), nil, entered, nil)
			call()
		}, obResults{unavailable, unavailable, unavailable, unavailable, entered}, obResults{unavailable, unavailable, unavailable, unavailable, foreign}, HeaderCandidateClosed148V1},
		{"closed", func(t *testing.T, w *obWorld, call func()) {
			d, err := w.host.close(w.host.headers)
			obResult(t, "close before the call", d, err, entered, nil)
			call()
		}, allUnavailable, allUnavailable, HeaderCandidateClosed148V1},
	}
	for _, loss := range obLosses() {
		use := ordinaryBasisIncomplete
		if loss.live {
			use = ordinaryBasisStale
		}
		states = append(states, obHostState{"lost by " + loss.name, func(t *testing.T, w *obWorld, call func()) {
			loss.lose(t, w.host.headers)
			call()
		}, obResults{entered, entered, use, entered, entered}, allForeign, loss.reestablish})
	}
	return states
}

func obHostCalls(t *testing.T) {
	for _, c := range obHostStates() {
		for i, call := range []string{"step", "bind", "use", "retire", "close"} {
			t.Run(c.name+" own "+call, func(t *testing.T) { obHostCall(t, c, i, false, c.own[i]) })
			t.Run(c.name+" other "+call, func(t *testing.T) { obHostCall(t, c, i, true, c.other[i]) })
		}
	}
}

// obHostCall runs one call in the state c and directly after it the next step of the original owner. Then it compares
// the results, the path, both header owners, the Stores and the locks. The next own close shows what the host kept.
func obHostCall(t *testing.T, c obHostState, call int, foreign bool, want ordinaryBasisDisposition) {
	w, other, entered := obDefault(t), hcNew(t, obLimits()), 0
	hcEstablish(t, other)
	h, own, headers, r := w.host, w.host.headers, w.host.headers, w.request()
	if foreign {
		headers = other
	}
	step := func() (ordinaryBasisDisposition, error) { entered++; return ordinaryBasisEntered, nil }
	var path ordinaryBasisPath
	var d ordinaryBasisDisposition
	var err error
	c.reach(t, w, func() {
		hcWithin(t, "host call", func() { path, d, err = w.hostCall(call, headers, r, step) })
	})
	ran := entered
	next, nextErr := h.admit(own, step)
	obResult(t, "call", d, err, want, nil)
	after := c.after(call, want)
	obResult(t, "next own step", next, nextErr, after.own[0], nil)
	if ran != obRuns(call, want) {
		t.Fatalf("the call ran its step %d times", ran)
	}
	bound := ordinaryBasisPath{}
	if call == 1 && want == ordinaryBasisEntered {
		bound = ordinaryBasisPath{host: h, selected: w.selected, source: h.liveSource(), old: w.old, target: w.target}
	}
	if path != bound {
		t.Fatalf("path %+v, want %+v", path, bound)
	}
	obOwnerState(t, "original owner", own, after.owner)
	obOwnerState(t, "other owner", other, HeaderCandidateAlreadyEstablished148V1)
	after.holds(t, w)
	d, err = h.close(own)
	obResult(t, "next own close", d, err, after.own[4], nil)
	w.released("after the next own close")
}

// obRuns is 1 for an entered step or use.
func obRuns(call int, d ordinaryBasisDisposition) int {
	if d == ordinaryBasisEntered && (call == 0 || call == 2) {
		return 1
	}
	return 0
}

// after is the state that an accepted retirement or close leaves. Other calls leave c, and a use has ended by then.
func (c obHostState) after(call int, d ordinaryBasisDisposition) obHostState {
	states := obHostStates()
	switch {
	case d == ordinaryBasisEntered && call == 3:
		return states[2]
	case d == ordinaryBasisEntered && call == 4:
		return states[3]
	case c.name == "in use":
		return states[0]
	}
	return c
}

// holds requires open Stores and held locks, or closed Stores and a free root on a closed host.
func (c obHostState) holds(t *testing.T, w *obWorld) {
	t.Helper()
	if c.name == "closed" {
		w.released("after the call")
		return
	}
	w.owns("after the call")
}

func obExits(t *testing.T) {
	sentinel := errors.New("exact action result")
	for _, exit := range []string{"success", "error", "panic", "Goexit"} {
		for _, onHost := range []bool{true, false} {
			t.Run(exit+map[bool]string{true: " then host use", false: " then component use"}[onHost], func(t *testing.T) {
				w := obDefault(t)
				r, entered, returned := w.request(), 0, false
				var d ordinaryBasisDisposition
				var err, atDefer error
				var recovered any
				done := make(chan struct{})
				go func() {
					defer close(done)
					defer func() { recovered = recover() }()
					_ = w.owner.WithOperation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) error {
						r.funding.account = a
						d, err = w.host.use(r, func() error {
							defer func() { atDefer = errors.Join(w.held(), sentinel) }()
							entered++
							return obLeave(exit, sentinel)
						})
						return nil
					})
					returned = true
				}()
				hcWithin(t, "exit "+exit, func() { <-done })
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
	switch exit {
	case "success":
		obResult(t, exit, d, err, ordinaryBasisEntered, nil)
	case "error":
		obResult(t, exit, d, err, ordinaryBasisEntered, sentinel)
	default:
		obResult(t, exit, d, err, 0, nil)
	}
	wantPanic := any(nil)
	if exit == "panic" {
		wantPanic = sentinel
	}
	if recovered != wantPanic || returned != (exit == "success" || exit == "error") {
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
	use := func() (ordinaryBasisDisposition, error) { return h.use(r, action) }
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

// wait requires the stop and reports a use that ended without it.
func (s *obStop) wait(t *testing.T) {
	t.Helper()
	select {
	case <-s.stopped:
	case <-s.done:
		t.Fatalf("use ended before the stop: disposition %d (%v), recovered %v", s.d, s.err, s.recovered)
	case <-time.After(5 * time.Second):
		t.Fatal("use did not reach the stop")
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
	defer s.resume(o)
	s.wait(t)
	obEventually(t, "policy Store free before the header guard ends", func() bool {
		tx, beginErr := w.policy.Begin()
		if beginErr != nil {
			return false
		}
		_, abortErr := tx.Abort()
		return abortErr == nil
	})
	observation := obRequestSize() + obInventoryValue + 180
	obEventually(t, "only the observation charge before the header guard ends", func() bool {
		return mdbx.FixtureReservationLive(w.owner) == observation
	})
	retired := ordinaryBasisEntered
	hcWithin(t, "retirement at the stopped release", func() { retired = w.host.retire(o) })
	live := mdbx.FixtureReservationLive(w.owner)
	if retired != ordinaryBasisBusy || live != observation || o.guards != 1 {
		t.Fatalf("stopped release: retirement %d, %d bytes charged, %d guards", retired, live, o.guards)
	}
	s.resume(o)
	hcWithin(t, "use after the release", func() { <-s.done })
	if live := mdbx.FixtureReservationLive(w.owner); live != 0 || w.guards() != 0 {
		t.Fatalf("after the stopped use: %d bytes charged, guards left %d", live, w.guards())
	}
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
	done := make(chan struct{})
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
		go func() {
			defer close(done)
			pub, out = h.PublishV1()
		}()
		cxWaitConsumed(t, h)
		waiting("action")
		return nil
	})
	obResult(t, "use under a waiting publication", d, err, ordinaryBasisEntered, nil)
	hcWithin(t, "publication after release", func() { <-done })
	inv := o.Inventory148V1(180)
	if out != HeaderCandidateOK148V1 || !pub.Changed || pub.Version != 3 || w.host.liveSource() != (ordinaryBasisSource{7, 3, obNext}) {
		t.Fatalf("publication after release: %d %+v", out, pub)
	}
	obShape(t, w, "singleton", inv, 3)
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
	if (view == nil) != (mode == 0) {
		w.t.Fatalf("mode %d: View error %v", mode, view)
	}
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
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	if stores != "data" {
		w.openPolicy(nil)
	}
	w.openSelected()
	w.establish(obSingleton(w)...)
	state, view := w.endView(c.mode)
	d, err := w.host.close(w.host.headers)
	obResult(t, "close", d, err, ordinaryBasisEntered, view)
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
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	if stores != "data" {
		w.openPolicy(nil)
	}
	w.openSelected()
	_, view := w.endView(c.mode)
	d, err := w.host.close(w.host.headers)
	obResult(t, "close", d, err, ordinaryBasisEntered, view)
	obDenied(t, "first use after close", w.host, w.host.headers, ordinaryBasisUnavailable)
}

// obHeadersClosed requires that the header owner established at version 2 is closed.
func obHeadersClosed(t *testing.T, w *obWorld) {
	t.Helper()
	current, release := hcGuard(t, w.host.headers, 2)
	release()
	if current || w.host.headers.VersionV1() != 2 {
		t.Fatalf("established header owner: current %v version %d, want closed at version 2", current, w.host.headers.VersionV1())
	}
}

// obPolicyReleased requires a closed policy Store whose directory a direct open can own.
func obPolicyReleased(t *testing.T, w *obWorld) {
	t.Helper()
	_, err := w.policy.Begin()
	obSame(t, "policy after close", err, policycontrol.ErrClosed)
	direct, err := policycontrol.Open(w.policyDir(), w.config.installation)
	if err != nil {
		t.Fatalf("direct policy open: %v", err)
	}
	journalHeaderMust(t, direct.Close())
}

// obBarrier is a subordinate whose close stops until it is resumed.
type obBarrier struct {
	reached, resume chan struct{}
	once            sync.Once
}

func newObBarrier() *obBarrier {
	return &obBarrier{reached: make(chan struct{}), resume: make(chan struct{})}
}

func (b *obBarrier) Close() error {
	close(b.reached)
	<-b.resume
	return nil
}

// release resumes the close. Later calls do nothing.
func (b *obBarrier) release() { b.once.Do(func() { close(b.resume) }) }

func (b *obBarrier) wait(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-b.reached:
	case <-done:
		t.Fatalf("%s: close returned before this subordinate", what)
	case <-time.After(30 * time.Second):
		t.Fatalf("%s: close did not reach this subordinate", what)
	}
}

// obCleanupOrder stops the close between the data and policy Stores and again before the root release.
func obCleanupOrder(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	between, last := newObBarrier(), newObBarrier()
	add := func(b *obBarrier) {
		w.admitted("barrier", func() error {
			_, err := openOrdinaryBasisStore(w.host, func() (*obBarrier, error) { return b, nil })
			return err
		})
	}
	add(last)
	w.openPolicy(nil)
	add(between)
	w.openSelected()
	w.establish(obSingleton(w)...)
	_, view := w.endView(0)
	obSame(t, "clean View", view, nil)
	obRootHeld(t, "before the close", w.config.root)
	obRootHeld(t, "policy directory before the close", w.policyDir())
	obRootHeld(t, "data writer before the close", w.dataDir())
	var d ordinaryBasisDisposition
	var err error
	done := make(chan struct{})
	t.Cleanup(func() {
		between.release()
		last.release()
		hcWithin(t, "host close at cleanup", func() { <-done })
	})
	go func() {
		defer close(done)
		d, err = w.host.close(w.host.headers)
	}()
	between.wait(t, "after the data Store", done)
	obRootHeld(t, "after the data Store", w.config.root)
	obRootHeld(t, "policy directory after the data Store", w.policyDir())
	if w.selected.IsOpenV1() {
		t.Fatal("data Store is open after its close")
	}
	obHeadersClosed(t, w)
	obDenied(t, "during close", w.host, w.host.headers, ordinaryBasisBusy)
	between.release()
	last.wait(t, "after the policy Store", done)
	obRootHeld(t, "after the policy Store", w.config.root)
	obPolicyReleased(t, w)
	last.release()
	hcWithin(t, "host close", func() { <-done })
	obResult(t, "close", d, err, ordinaryBasisEntered, nil)
	obRootFree(t, "after close", w.config.root, w.host.identity)
}

// obTwoFailures closes the host while a separate policy callback obstructs the policy close.
func obTwoFailures(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	w.openPolicy(nil)
	w.openSelected()
	_, view := w.endView(9)
	primary := errors.New("primary result")
	var d ordinaryBasisDisposition
	var cleanup error
	got := w.policy.WithDependentViewV1(func(policycontrol.View) error {
		d, cleanup = w.host.close(w.host.headers)
		return primary
	})
	var joined interface{ Unwrap() []error }
	if d != ordinaryBasisEntered || !errors.As(cleanup, &joined) || len(joined.Unwrap()) != 2 {
		t.Fatalf("two failures: disposition %d (%v)", d, cleanup)
	}
	obSame(t, "first cleanup cause", joined.Unwrap()[0], view)
	obSame(t, "second cleanup cause", joined.Unwrap()[1], policycontrol.ErrBusy)
	obSame(t, "primary", got, primary)
	w.policyFree("obstructed policy after its callback")
	if _, err := policycontrol.Open(w.policyDir(), w.config.installation); !errors.Is(err, policycontrol.ErrBusy) {
		t.Fatalf("sibling policy open: %v", err)
	}
	obRootHeld(t, "after two failures", w.config.root)
	obDenied(t, "after two failures", w.host, w.host.headers, ordinaryBasisUnavailable)
	obRootHeld(t, "after the calls refused by a failed host", w.config.root)
}
