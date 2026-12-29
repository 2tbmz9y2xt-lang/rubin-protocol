//go:build cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"math/big"
	"os"
	"path/filepath"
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

const (
	obLane      uint64 = 154_611_183
	obTree      uint64 = 402_653_184
	obAggregate uint64 = 805_306_368
	// obInstallHold is the enclosing installation grant; obInstallRest fills its LaneOperation.
	obInstallHold uint64 = 153_558_511
	obInstallRest uint64 = 1_052_672
	// obSorted is the size of the two headers that the sort of an inventory holds by value.
	obSorted uint64 = 2 * 148
)

var (
	obSource   = [32]byte{9}
	obNext     = [32]byte{0x0a}
	obDatabase = [32]byte{7}
)

// obOutcome carries one refused establishment as an error value.
type obOutcome HeaderCandidateOutcome148V1

func (o obOutcome) Error() string { return fmt.Sprintf("establishment outcome %d", uint8(o)) }

// obSame compares the exact error value; a wrapper of the expected error differs.
func obSame(t *testing.T, what string, got, want error) {
	t.Helper()
	if any(got) != any(want) {
		t.Fatalf("%s: error %v, want exactly %v", what, got, want)
	}
}

func obResult(t *testing.T, what string, d ordinaryBasisDisposition, err error, want ordinaryBasisDisposition, wantErr error) {
	t.Helper()
	if d != want {
		t.Fatalf("%s: disposition %d (%v), want %d", what, d, err, want)
	}
	obSame(t, what, err, wantErr)
}

// obFunded requires want without an error, or a capacity refusal with the account's capacity error.
func obFunded(t *testing.T, what string, d ordinaryBasisDisposition, err error, want ordinaryBasisDisposition) {
	t.Helper()
	if want != ordinaryBasisCapacityRefused {
		obResult(t, what, d, err, want, nil)
	} else if d != want || !mdbx.IsOperationReservationCapacity(err) {
		t.Fatalf("%s: disposition %d (%v), want a capacity refusal", what, d, err)
	}
}

// obWorld is one installation root with its host, optional Stores and an independent reservation owner.
type obWorld struct {
	t        *testing.T
	config   ordinaryBasisConfig
	profile  mdbx.StorageProfileV1
	host     *ordinaryBasisHost
	policy   *policycontrol.Store
	selected *mdbx.Store
	owner    *mdbx.OperationReservationOwner
	block    []byte
	// h1 and sibling are children of the published genesis, h2 is a child of h1.
	h1, sibling, h2 HeaderContextRecord148V1
	old             ordinaryBasisOld
	target          HeaderCandidateRecord148V1
	limit           uint64
}

func obExtend(t *testing.T, parent HeaderContextRecord148V1, timestamp uint64) HeaderContextRecord148V1 {
	t.Helper()
	r, d := hctxExtend(parent, cxMine(parent.Hash, timestamp, cxTarget(255)), obSource, 40)
	cxDecision(t, "extend", d, 0, 0, 0, nil)
	return r
}

func obLimits() HeaderCandidateLimits148V1 {
	return HeaderCandidateLimits148V1{MaxTips: 4, MaxHeaders: 4, MaxRetainedBytes: 4096, MaxTransitionHeaders: 4, MaxSnapshotBytes: 4096, MaxLeases: 4}
}

// obNew creates a fresh 0700 root and its host over the approved published genesis.
func obNew(t *testing.T, profile mdbx.StorageProfileV1, limits HeaderCandidateLimits148V1) *obWorld {
	t.Helper()
	w := &obWorld{t: t, profile: profile, block: decodeHexToBytesExact(initial148GenesisBlockHex, 298), limit: 180}
	identity := policycontrol.Identity{InstallationID: [32]byte{7}, ChainID: decodeHexToBytes32(initial148GenesisChainIDHex), GenesisHash: decodeHexToBytes32(initial148GenesisBlockHashHex), Profile: policycontrol.ProfileV1}
	w.config = ordinaryBasisConfig{root: filepath.Join(t.TempDir(), "installation"), installation: identity, candidates: limits, contexts: cxLimits(), incarnation: 7}
	journalHeaderMust(t, os.Mkdir(w.config.root, 0o700))
	var err error
	w.host, _, err = newOrdinaryBasisHost(w.config)
	journalHeaderMust(t, err)
	t.Cleanup(func() {
		if w.policy != nil {
			_ = w.policy.Close()
		}
		if w.selected != nil {
			_ = w.selected.Close()
		}
		_ = w.host.lock.Release()
	})
	w.owner, err = mdbx.NewOperationReservationOwner(obAggregate)
	journalHeaderMust(t, err)
	view := HeaderContextView148V1{Incarnation: 7, Version: 2, Source: obSource, Authority: [32]byte{8}, Network: identity.ChainID, Genesis: identity.GenesisHash}
	raw := [148]byte(w.block)
	_, d := hctxSeedShape(view, raw, obSource)
	cxDecision(t, "published genesis", d, 0, 0, 0, nil)
	genesis := hctxGenesis(view, raw, obSource)
	w.h1, w.sibling = obExtend(t, genesis, 1_772_020_801), obExtend(t, genesis, 1_772_020_802)
	w.h2 = obExtend(t, w.h1, 1_772_020_802)
	w.target = hctxPublication(w.h1, true)
	return w
}

// admitted runs one step under the host's own admission and requires its success.
func (w *obWorld) admitted(what string, run func() error) {
	w.t.Helper()
	d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) { return ordinaryBasisEntered, run() })
	obResult(w.t, what, d, err, ordinaryBasisEntered, nil)
}

func (w *obWorld) policyDir() string { return filepath.Join(w.config.root, "policy") }

// dataDir is the directory that the open data Store holds under an exclusive lock as its writer lock.
func (w *obWorld) dataDir() string { return filepath.Join(w.config.root, "data") }

// openPolicy creates the policy Store, or lets prepare return the Store of an already created journal.
func (w *obWorld) openPolicy(prepare func(dir string, id policycontrol.Identity) *policycontrol.Store) {
	w.t.Helper()
	if prepare == nil {
		prepare = func(dir string, id policycontrol.Identity) *policycontrol.Store { return obCreatePolicy(w.t, dir, id) }
	}
	w.admitted("policy open", func() error {
		return w.host.openPolicy(func() (*policycontrol.Store, error) {
			journalHeaderMust(w.t, os.Mkdir(w.policyDir(), 0o700))
			w.policy = prepare(w.policyDir(), w.config.installation)
			return w.policy, nil
		})
	})
}

func obCreatePolicy(t *testing.T, dir string, id policycontrol.Identity) *policycontrol.Store {
	t.Helper()
	s, err := policycontrol.Create(dir, id, policycontrol.NewInstallationProof{Identity: id})
	journalHeaderMust(t, err)
	return s
}

func obConfig() mdbx.ConfigV1 {
	return mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}
}

func (w *obWorld) createData() (*mdbx.Store, error) {
	store, err := mdbx.CreateTreeV1(w.dataDir(), obConfig(), obDatabase)
	w.selected = store
	return store, err
}

func (w *obWorld) openSelected() {
	w.t.Helper()
	w.admitted("data open", func() error { return openOrdinaryBasisStore(w.host, &w.host.selected, w.createData) })
}

// obStores creates a world with the named Stores open.
func obStores(t *testing.T, policy, data bool) *obWorld {
	t.Helper()
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	if policy {
		w.openPolicy(nil)
	}
	if data {
		w.openSelected()
	}
	return w
}

// establish publishes the records and then changes the caller's Work, which the owner must have copied.
func (w *obWorld) establish(records ...HeaderCandidateRecord148V1) {
	w.t.Helper()
	w.admitted("establish", func() error {
		for i := range records {
			records[i].Work = new(big.Int).Set(records[i].Work)
		}
		pub, out := w.host.headers.EstablishV1(obSource, records)
		if out != HeaderCandidateOK148V1 || !pub.Changed || pub.Version != 2 {
			return obOutcome(out)
		}
		for i := range records {
			records[i].Work.SetInt64(8)
		}
		return nil
	})
}

func (w *obWorld) operation(kind mdbx.OperationKind, run func(*mdbx.OperationAccount)) {
	w.t.Helper()
	journalHeaderMust(w.t, w.owner.WithOperation(kind, func(a *mdbx.OperationAccount) error {
		run(a)
		return nil
	}))
}

func (w *obWorld) guards() uint64 { return hcInnerOf(w.host.headers).guards }

// obRootHeld requires contention for a joined competing acquirer.
func obRootHeld(t *testing.T, what, root string) {
	t.Helper()
	var handle *filelock.Handle
	var result filelock.Result
	var joined sync.WaitGroup
	joined.Go(func() { handle, result, _ = filelock.AcquireDirectory(root) })
	joined.Wait()
	if handle != nil || result != filelock.ResultContended {
		_ = handle.Release()
		t.Fatalf("%s: competing root acquisition result %q, want contended", what, result)
	}
}

// obRootFree requires the next competing acquisition to obtain the same inode.
func obRootFree(t *testing.T, what, root string, want filelock.IdentityV1) {
	t.Helper()
	handle, result, err := filelock.AcquireDirectory(root)
	if err != nil {
		t.Fatalf("%s: root acquisition %q %v", what, result, err)
	}
	identity, err := handle.DirectoryIdentityV1(root)
	journalHeaderMust(t, errors.Join(err, handle.Release()))
	if identity != want {
		t.Fatalf("%s: root identity %v, want %v", what, identity, want)
	}
}

// install runs establish and the protected observation in one admission.
func (w *obWorld) install(f ordinaryBasisFunding, limit uint64, establish func(*HeaderCandidateOwner148V1) error, inside func(*consensus.HeaderCandidateInventory148V1)) (ordinaryBasisDisposition, error) {
	h := w.host
	return h.admit(h.headers, func() (ordinaryBasisDisposition, error) {
		if err := establish(h.headers); err != nil {
			return ordinaryBasisEntered, err
		}
		return h.observe(f, 0, limit, func(inv *consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error) {
			return h.protect(inv.Version, func() (ordinaryBasisDisposition, error) {
				inside(inv)
				return ordinaryBasisEntered, nil
			})
		})
	})
}

func obEstablishing(records ...HeaderCandidateRecord148V1) func(*HeaderCandidateOwner148V1) error {
	return func(o *HeaderCandidateOwner148V1) error {
		if _, out := o.EstablishV1(obSource, records); out != HeaderCandidateOK148V1 {
			return obOutcome(out)
		}
		return nil
	}
}

func obEstablished(*HeaderCandidateOwner148V1) error { return nil }

func TestOrdinaryBasisMDBX(t *testing.T) {
	t.Run("empty installation view", obEmptyInstallation)
	t.Run("unestablished source", obUnestablished)
	t.Run("lost and refused establishment", obRefusedEstablishment)
	t.Run("covered installation funding", obCoveredFunding)
	t.Run("inventory limit overflow", obLimitOverflow)
	t.Run("root acquisition refusals", obRootRefusals)
	t.Run("replaced root name", obReplacedRoot)
	t.Run("identity of another directory", obOtherIdentity)
	t.Run("copied and stale hosts", obCopiedHost)
	t.Run("Store roles", obStoreRoles)
	t.Run("refused real openers", obRefusedOpeners)
	t.Run("failed root release", obFailedRootRelease)
	t.Run("unordered admissions", obUnorderedAdmissions)
	t.Run("repeated admission", obRepeatedAdmission)
	t.Run("unhosted close under a guard", obUnhostedClose)
}

func obEmptyInstallation(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	c1, identity, inside := w.host.headers, w.host.identity, 0
	establish := func(o *HeaderCandidateOwner148V1) error {
		before := o.VersionV1()
		pub, out := o.EstablishV1(obSource, nil)
		if before != 1 || out != HeaderCandidateOK148V1 || !pub.Changed || pub.Version != 2 || len(pub.Added)+len(pub.Retired) != 0 {
			t.Fatalf("empty establishment from v%d: %d %+v", before, out, pub)
		}
		return nil
	}
	w.operation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) {
		d, err := w.install(ordinaryBasisFunding{account: a}, 4096, establish, func(inv *consensus.HeaderCandidateInventory148V1) {
			inside++
			cxEqual(t, "empty view", *inv, consensus.HeaderCandidateInventory148V1{Status: consensus.HeaderCandidateCompleteV1, Version: 2, Tips: [][32]byte{}, Headers: [][148]byte{}})
			if w.host.headers != c1 || c1.VersionV1() != 2 || w.guards() != 1 {
				t.Fatalf("protected use: version %d guards %d", c1.VersionV1(), w.guards())
			}
			obRootHeld(t, "protected use", w.config.root)
			retired := ordinaryBasisEntered
			hcWithin(t, "retirement during use", func() { retired = w.host.retire(c1) })
			obResult(t, "retirement during use", retired, nil, ordinaryBasisBusy, nil)
		})
		obResult(t, "empty installation", d, err, ordinaryBasisEntered, nil)
	})
	cxEqual(t, "protected uses and guards left", []any{inside, w.guards()}, []any{1, uint64(0)})
	obRootHeld(t, "after the operation", w.config.root)
	id := w.config.installation
	_, got := c1.LookupContextV1(HeaderContextView148V1{Incarnation: 7, Version: 2, Source: obSource, Authority: [32]byte{8}, Network: id.ChainID, Genesis: id.GenesisHash}, id.GenesisHash)
	cxDecision(t, "absent record under the bound network and genesis", got, uint8(HeaderContextUnavailable148V1), 0, 0, nil)
	d, err := w.host.close(c1)
	obResult(t, "close", d, err, ordinaryBasisEntered, nil)
	obRootFree(t, "after close", w.config.root, identity)
	if err := os.Mkdir(w.config.root, 0o700); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("creation over the existing root: %v", err)
	}
}

func obUnestablished(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	w.operation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) {
		inside, version := 0, uint64(0)
		count := func(inv *consensus.HeaderCandidateInventory148V1) { inside, version = inside+1, inv.Version }
		d, err := w.install(ordinaryBasisFunding{account: a}, 4096, obEstablished, count)
		obResult(t, "unestablished", d, err, ordinaryBasisIncomplete, nil)
		w.unentered("unestablished source", inside)
		d, err = w.install(ordinaryBasisFunding{account: a}, 4096, func(o *HeaderCandidateOwner148V1) error {
			hcRefused(t, "before establishment", o.Inventory148V1(4096), consensus.HeaderCandidateIncompleteV1, 1)
			return obEstablishing()(o)
		}, count)
		obResult(t, "first valid establishment", d, err, ordinaryBasisEntered, nil)
		cxEqual(t, "uses and version of the first valid establishment", []any{inside, version}, []any{1, uint64(2)})
		d, err = w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
			return w.host.protect(1, obCount(&inside))
		})
		obResult(t, "guard of a superseded version", d, err, ordinaryBasisStale, nil)
		cxEqual(t, "uses and guards of a superseded version", []any{inside, w.guards()}, []any{1, uint64(0)})
	})
}

func obRefusedEstablishment(t *testing.T) {
	for _, c := range []struct {
		name string
		lose bool
		want HeaderCandidateOutcome148V1
		next ordinaryBasisDisposition
	}{
		{"closed source", true, HeaderCandidateClosed148V1, ordinaryBasisUnavailable},
		{"unanchored record", false, HeaderCandidateMissingParent148V1, ordinaryBasisIncomplete},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
			establish := func(o *HeaderCandidateOwner148V1) error {
				if c.lose {
					o.CloseV1()
				}
				return obEstablishing(hctxPublication(w.h1, false))(o)
			}
			w.operation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) {
				inside := 0
				count := func(*consensus.HeaderCandidateInventory148V1) { inside++ }
				d, err := w.install(ordinaryBasisFunding{account: a}, 4096, establish, count)
				obResult(t, c.name, d, err, ordinaryBasisEntered, obOutcome(c.want))
				d, err = w.install(ordinaryBasisFunding{account: a}, 4096, obEstablished, count)
				obResult(t, "observation after "+c.name, d, err, c.next, nil)
				w.unentered("refused establishment", inside)
			})
			hcRefused(t, c.name, w.host.headers.Inventory148V1(4096), consensus.HeaderCandidateIncompleteV1, 1)
		})
	}
}

// obCovered is one installation observation with covered bytes inside the enclosing grant and spare bytes beside it.
type obCovered struct {
	name                         string
	linked                       bool
	limit, covered, spare, bytes uint64
	want                         ordinaryBasisDisposition
}

// obCoveredFunding fills a LaneOperation so that a second charge for covered bytes cannot enter.
func obCoveredFunding(t *testing.T) {
	if obInstallHold+obInstallRest != obLane {
		t.Fatal("installation pressure does not fill the operation")
	}
	for _, c := range []obCovered{
		{"empty inside the enclosing grant", false, 4096, obSorted + 72 + 4096, 0, 0, ordinaryBasisEntered},
		{"linked inside the enclosing grant", true, 328, obSorted + 72 + 328, 0, 328, ordinaryBasisEntered},
		{"value covered and arrays at equality", true, 328, obSorted + 72, 328, 328, ordinaryBasisEntered},
		{"value covered and arrays one byte short", true, 328, obSorted + 72, 327, 0, ordinaryBasisCapacityRefused},
		{"uncovered observation", true, 328, 0, 0, 0, ordinaryBasisCapacityRefused},
		{"coverage above the producer ceiling", true, 8192, obSorted + 72 + 8192, 0, 328, ordinaryBasisEntered},
	} {
		t.Run(c.name, func(t *testing.T) { obCoveredUse(t, c) })
	}
}

func obCoveredUse(t *testing.T, c obCovered) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	establish := obEstablishing()
	if c.linked {
		establish = obEstablishing(hctxPublication(w.h1, true), hctxPublication(w.h2, false))
	}
	inside := 0
	w.operation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) {
		var d ordinaryBasisDisposition
		var err error
		journalHeaderMust(t, a.WithReservation(obInstallHold, func() error {
			return a.WithReservation(obInstallRest-c.spare, func() error {
				d, err = w.install(ordinaryBasisFunding{account: a, covered: c.covered}, c.limit, establish, func(inv *consensus.HeaderCandidateInventory148V1) {
					inside++
					if inv.Version != 2 || inv.Bytes != c.bytes || w.guards() != 1 {
						t.Fatalf("version %d bytes %d guards %d", inv.Version, inv.Bytes, w.guards())
					}
					if full := a.WithReservation(1, obNothing); !mdbx.IsOperationReservationCapacity(full) {
						t.Fatalf("operation not full during use: %v", full)
					}
				})
				return nil
			})
		}))
		obFunded(t, c.name, d, err, c.want)
		journalHeaderMust(t, a.WithReservation(obLane, obNothing))
	})
	if want := map[ordinaryBasisDisposition]int{ordinaryBasisEntered: 1}[c.want]; inside != want {
		t.Fatalf("protected uses %d, want %d", inside, want)
	}
}

func obNothing() error { return nil }

// unentered requires that a use ran no action and left no guard.
func (w *obWorld) unentered(what string, entered int) {
	w.t.Helper()
	if entered != 0 || w.guards() != 0 {
		w.t.Fatalf("%s: action ran %d times, guards left %d", what, entered, w.guards())
	}
}

// obCount is a step that counts its runs.
func obCount(runs *int) ordinaryBasisStep {
	return func() (ordinaryBasisDisposition, error) { *runs++; return ordinaryBasisEntered, nil }
}

func obLimitOverflow(t *testing.T) {
	limits := obLimits()
	limits.MaxSnapshotBytes = math.MaxUint64 - 1
	w := obNew(t, mdbx.StorageProfilePrunedV1, limits)
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		inside := 0
		d, err := w.install(ordinaryBasisFunding{account: a}, math.MaxUint64, obEstablishing(), func(*consensus.HeaderCandidateInventory148V1) { inside++ })
		obFunded(t, "overflowing limit", d, err, ordinaryBasisCapacityRefused)
		cxEqual(t, "uses of an overflowing limit", inside, 0)
	})
}

// obRefusedRoot is one root that the constructor refuses.
type obRefusedRoot struct {
	name, root string
	result     filelock.Result
	is         error
	lookup     bool // refused by the lookup of the name
}

func (c *obRefusedRoot) require(t *testing.T, config ordinaryBasisConfig) {
	config.root = c.root
	host, result, err := newOrdinaryBasisHost(config)
	if host != nil || result != c.result || err == nil || c.is != nil && !errors.Is(err, c.is) {
		t.Fatalf("%s: host %v result %q error %v", c.name, host != nil, result, err)
	}
	if obLookup(err) != c.lookup {
		t.Fatalf("%s: refused by %T, by the lookup %v", c.name, err, c.lookup)
	}
}

// obAbsentNetwork requires that an absent network identity is reported before the lookup and the lock of a refused root.
func obAbsentNetwork(t *testing.T, config ordinaryBasisConfig, roots ...string) {
	config.installation.ChainID = [32]byte{}
	for _, root := range roots {
		config.root = root
		host, result, err := newOrdinaryBasisHost(config)
		if host != nil || result != "" {
			t.Fatalf("absent network identity: host %v result %q", host != nil, result)
		}
		obSame(t, "absent network identity", err, ErrHeaderContextConfig148V1)
	}
}

func obRootRefusals(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	parent := filepath.Dir(w.config.root)
	link, open := filepath.Join(parent, "link"), filepath.Join(parent, "open")
	journalHeaderMust(t, os.Symlink(w.config.root, link))
	journalHeaderMust(t, os.Mkdir(open, 0o700))
	journalHeaderMust(t, os.Chmod(open, 0o750))
	for _, c := range []obRefusedRoot{
		{"competing host", w.config.root, filelock.ResultContended, syscall.EWOULDBLOCK, false},
		{"symbolic link", link, filelock.ResultInvalidOrUnopenable, nil, false},
		{"symbolic link with separator", link + "/", filelock.ResultInvalidOrUnopenable, errOrdinaryBasisRoot, false},
		{"relative name", "installation", filelock.ResultInvalidOrUnopenable, errOrdinaryBasisRoot, false},
		{"absent directory", filepath.Join(parent, "absent"), filelock.ResultInvalidOrUnopenable, fs.ErrNotExist, true},
		{"group access", open, filelock.ResultInvalidOrUnopenable, nil, false},
	} {
		c.require(t, w.config)
	}
	obAbsentNetwork(t, w.config, open, filepath.Join(parent, "absent"))
	if _, err := os.Lstat(filepath.Join(parent, "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("refused acquisition created a directory: %v", err)
	}
	w.admitted("original after refusals", func() error { return nil })
	entries, err := os.ReadDir(w.config.root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("original root holds %d entries (%v)", len(entries), err)
	}
}

// obLookup reports the error type of os.Lstat. The filelock calls return other types.
func obLookup(err error) bool {
	var lookup *fs.PathError
	return errors.As(err, &lookup)
}

// obReplacedRoot removes the root name, which ends at the lookup, and then replaces it, which ends at the locked inode.
// Another header owner is refused before both. The restored name admits again.
func obReplacedRoot(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	root, moved := w.config.root, w.config.root+"-moved"
	own, other, entered := w.host.headers, hcNew(t, obLimits()), 0
	attempt := func(headers *HeaderCandidateOwner148V1) (ordinaryBasisDisposition, error) {
		return w.host.admit(headers, obCount(&entered))
	}
	journalHeaderMust(t, os.Rename(root, moved))
	d, err := attempt(other)
	obResult(t, "other header owner under an absent name", d, err, ordinaryBasisWrongOrigin, nil)
	if d, err = attempt(own); d != ordinaryBasisInvalidRoot || !errors.Is(err, fs.ErrNotExist) || !obLookup(err) {
		t.Fatalf("absent name: disposition %d (%v)", d, err)
	}
	journalHeaderMust(t, os.Mkdir(root, 0o700))
	d, err = attempt(other)
	obResult(t, "other header owner under a replaced name", d, err, ordinaryBasisWrongOrigin, nil)
	d, err = attempt(own)
	obResult(t, "replaced name", d, err, ordinaryBasisInvalidRoot, syscall.EXDEV)
	cxEqual(t, "steps under a replaced name", entered, 0)
	journalHeaderMust(t, errors.Join(os.Remove(root), os.Rename(moved, root)))
	d, err = attempt(own)
	obResult(t, "restored name", d, err, ordinaryBasisEntered, nil)
	cxEqual(t, "steps under the restored name", entered, 1)
	journalHeaderMust(t, errors.Join(os.Rename(root, moved), os.Mkdir(root, 0o700)))
	identity, err := w.host.lock.DirectoryIdentityV1(moved)
	if err != nil || identity != w.host.identity {
		t.Fatalf("held inode at the moved path: %v (%v)", identity, err)
	}
	replacement, _, err := filelock.AcquireDirectory(root)
	journalHeaderMust(t, err)
	t.Cleanup(func() { _ = replacement.Release() })
	w.closes("close with a replaced name", nil)
	obRootHeld(t, "replacement after the old close", root)
	obRootFree(t, "moved root after close", moved, identity)
}

// obOtherIdentity binds the identity of another directory, as a name that changed before the acquisition leaves it. The
// locked root keeps its name and mode 0700.
func obOtherIdentity(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	identity, entered := w.host.identity, 0
	info, err := os.Lstat(filepath.Dir(w.config.root))
	journalHeaderMust(t, err)
	w.host.identity = filelock.FileIdentityV1(info)
	d, err := w.host.admit(w.host.headers, obCount(&entered))
	obInvalidRoot(t, "identity of another directory", d, err, errOrdinaryBasisRoot, entered)
	w.closes("close", nil)
	obRootFree(t, "after close", w.config.root, identity)
}

// obInvalidRoot requires the refusal of the root by cause before the listed run.
func obInvalidRoot(t *testing.T, what string, d ordinaryBasisDisposition, err, cause error, ran int) {
	t.Helper()
	if d != ordinaryBasisInvalidRoot || !errors.Is(err, cause) || ran != 0 {
		t.Fatalf("%s: disposition %d (%v), ran %d times", what, d, err, ran)
	}
}

// obDenied requires the same refusal from a use, a retirement and a close.
func obDenied(t *testing.T, what string, h *ordinaryBasisHost, headers *HeaderCandidateOwner148V1, want ordinaryBasisDisposition) {
	t.Helper()
	var used, retired, closed ordinaryBasisDisposition
	var useErr, closeErr error
	entered := 0
	hcWithin(t, what, func() {
		used, useErr = h.admit(headers, obCount(&entered))
		retired = h.retire(headers)
		closed, closeErr = h.close(headers)
	})
	obResult(t, what+" use", used, useErr, want, nil)
	obResult(t, what+" retirement", retired, nil, want, nil)
	obResult(t, what+" close", closed, closeErr, want, nil)
	cxEqual(t, what+" steps", entered, 0)
}

func obCopiedHost(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	h := w.host
	copied := &ordinaryBasisHost{self: h.self, root: h.root, lock: h.lock, identity: h.identity, installation: h.installation, headers: h.headers}
	obDenied(t, "copied host", copied, h.headers, ordinaryBasisWrongOrigin)
	copied.busy, copied.closed = true, true
	obDenied(t, "busy and closed copy", copied, h.headers, ordinaryBasisWrongOrigin)
	w.admitted("original beside a copy", func() error { return nil })
	w.closes("original close", nil)
	next, _, err := newOrdinaryBasisHost(w.config)
	journalHeaderMust(t, err)
	t.Cleanup(func() { _ = next.lock.Release() })
	obDenied(t, "stale host", h, h.headers, ordinaryBasisUnavailable)
	obRootHeld(t, "new host beside a stale one", w.config.root)
	d, err := next.close(next.headers)
	obResult(t, "new host close", d, err, ordinaryBasisEntered, nil)
}

// obStoreRoles binds both roles once. An open without a Store changes nothing.
func obStoreRoles(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	opened, beside, result := 0, errors.New("result without a handle"), error(nil)
	policy := func() error {
		return w.host.openPolicy(func() (*policycontrol.Store, error) { opened++; return nil, result })
	}
	data := func() error {
		return openOrdinaryBasisStore(w.host, &w.host.selected, func() (*mdbx.Store, error) { opened++; return nil, result })
	}
	step := func(what string, want error, open func() error) {
		t.Helper()
		d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) { return ordinaryBasisEntered, open() })
		obResult(t, what, d, err, ordinaryBasisEntered, want)
	}
	step("policy open without a result", nil, policy)
	result = beside
	step("failed policy open", beside, policy)
	step("failed data open", beside, data)
	w.openPolicy(nil)
	step("second policy open", errOrdinaryBasisBound, policy)
	w.openSelected()
	step("second data open", errOrdinaryBasisBound, data)
	cxEqual(t, "openers run before the roles were bound", opened, 3)
	w.closes("close", nil)
	w.released("after close")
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

// closes requires the host close to run with exactly the error want.
func (w *obWorld) closes(what string, want error) {
	w.t.Helper()
	d, err := w.host.close(w.host.headers)
	obResult(w.t, what, d, err, ordinaryBasisEntered, want)
}

// obUnhostedClose shows that a header guard alone does not hold back CloseV1.
func obUnhostedClose(t *testing.T) {
	o := hcNew(t, obLimits())
	hcEstablish(t, o)
	current, release := hcGuard(t, o, 2)
	defer release()
	if !current {
		t.Fatal("first guard is not current")
	}
	hcWithin(t, "CloseV1 under a guard", o.CloseV1)
	next, releaseNext := hcGuard(t, o, 2)
	defer releaseNext()
	cxEqual(t, "guard and version after close", []any{next, o.VersionV1()}, []any{false, uint64(2)})
}

// obFailedRootRelease releases the root through a copy of the handle and gives the host's own handle a descriptor number
// that no open returns, so its release fails.
func obFailedRootRelease(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	alias := *w.host.lock
	journalHeaderMust(t, alias.Release())
	*(*int)(unsafe.Pointer(w.host.lock)) = math.MaxInt32
	w.closes("close with a consumed lock descriptor", syscall.EBADF)
	obDenied(t, "after a failed root release", w.host, w.host.headers, ordinaryBasisUnavailable)
}

// obCloser counts its closes and then runs during, if set. Only the first close returns the first error.
type obCloser struct {
	during func()
	first  error
	closes int
}

func (c *obCloser) Close() error {
	c.closes++
	if c.during != nil {
		c.during()
	}
	if c.closes == 1 {
		return c.first
	}
	return nil
}

// obRefusedOpeners passes the direct results of real openers that refuse an absent directory.
func obRefusedOpeners(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	absent := filepath.Join(w.config.root, "absent")
	openPolicy := func() (*policycontrol.Store, error) { return policycontrol.Open(absent, w.config.installation) }
	openData := func() (*mdbx.Store, error) { return mdbx.OpenTreeV1(absent, obConfig(), obDatabase) }
	for _, c := range []struct {
		name string
		open func() error
		is   func(error) bool
	}{
		{"policy role", func() error { return w.host.openPolicy(openPolicy) }, func(err error) bool { return errors.Is(err, policycontrol.ErrMissingControl) }},
		{"data role", func() error { return openOrdinaryBasisStore(w.host, &w.host.selected, openData) }, func(err error) bool {
			var engine *mdbx.EngineError
			return errors.As(err, &engine) && engine.Class == mdbx.EngineInvalidInput && engine.Code == int(syscall.ENOENT)
		}},
	} {
		d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) { return ordinaryBasisEntered, c.open() })
		if d != ordinaryBasisEntered || !c.is(err) {
			t.Fatalf("%s: disposition %d (%v)", c.name, d, err)
		}
	}
	w.closes("close without an opened Store", nil)
	obRootFree(t, "after refused opens", w.config.root, w.host.identity)
}

// obUnorderedAdmissions starts two uses of one idle host without an order between them. The admitted step stays inside
// until the other call has returned or the test ends it.
func obUnorderedAdmissions(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	for range 50 {
		var inside atomic.Int32
		var got [2]ordinaryBasisDisposition
		var calls sync.WaitGroup
		start, end := make(chan struct{}), make(chan struct{})
		returned := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
		for i := range got {
			calls.Go(func() {
				defer close(returned[i])
				<-start
				got[i], _ = w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
					inside.Add(1)
					select {
					case <-returned[1-i]:
					case <-end:
					}
					return ordinaryBasisEntered, nil
				})
			})
		}
		close(start)
		select {
		case <-returned[0]:
		case <-returned[1]:
		case <-time.After(5 * time.Second):
		}
		close(end)
		hcWithin(t, "two admissions", calls.Wait)
		accepted := [][2]ordinaryBasisDisposition{{ordinaryBasisEntered, ordinaryBasisBusy}, {ordinaryBasisBusy, ordinaryBasisEntered}}
		if inside.Load() != 1 || !slices.Contains(accepted, got) {
			t.Fatalf("two admissions: %d steps inside, dispositions %v", inside.Load(), got)
		}
	}
}

// obRepeatedAdmission lets a second goroutine repeat its call until it enters. Both steps write one plain value.
func obRepeatedAdmission(t *testing.T) {
	w, plain := obNew(t, mdbx.StorageProfilePrunedV1, obLimits()), 0
	var repeated sync.WaitGroup
	call := func(step func()) ordinaryBasisDisposition {
		d, _ := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) { step(); plain++; return ordinaryBasisEntered, nil })
		return d
	}
	first := call(func() {
		repeated.Go(func() {
			for t.Context().Err() == nil && call(func() {}) == ordinaryBasisBusy {
				runtime.Gosched()
			}
		})
	})
	hcWithin(t, "repeated admission", repeated.Wait)
	cxEqual(t, "first disposition and steps", []any{first, plain}, []any{ordinaryBasisEntered, 2})
}
