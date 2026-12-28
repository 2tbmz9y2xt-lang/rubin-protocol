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
	"sync/atomic"
	"syscall"
	"testing"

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

// obWorld is one installation root with its host, optional Stores and an independent reservation owner.
type obWorld struct {
	t        *testing.T
	config   ordinaryBasisConfig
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
	w := &obWorld{t: t, block: decodeHexToBytesExact(initial148GenesisBlockHex, 298), limit: 180}
	identity := policycontrol.Identity{InstallationID: [32]byte{7}, ChainID: decodeHexToBytes32(initial148GenesisChainIDHex), GenesisHash: decodeHexToBytes32(initial148GenesisBlockHashHex), Profile: policycontrol.ProfileV1}
	w.config = ordinaryBasisConfig{root: filepath.Join(t.TempDir(), "installation"), installation: identity, profile: profile, candidates: limits, contexts: cxLimits(), incarnation: 7}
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
	w.admitted("policy open", func() error {
		return w.host.openPolicy(func() (store *policycontrol.Store, err error) {
			if err = os.Mkdir(w.policyDir(), 0o700); err != nil {
				return nil, err
			}
			if prepare != nil {
				w.policy = prepare(w.policyDir(), w.config.installation)
				return w.policy, nil
			}
			return w.createPolicy()
		})
	})
}

// createPolicy creates the journal in the existing policy directory.
func (w *obWorld) createPolicy() (store *policycontrol.Store, err error) {
	w.policy, err = policycontrol.Create(w.policyDir(), w.config.installation, policycontrol.NewInstallationProof{Identity: w.config.installation})
	return w.policy, err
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
	w.admitted("data open", func() error { return w.host.openSelected(w.createData) })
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
	done := make(chan struct{})
	go func() {
		defer close(done)
		handle, result, _ = filelock.AcquireDirectory(root)
	}()
	<-done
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
	t.Run("policy handle beside an error", obPolicyBesideError)
	t.Run("retained handles", obRetainedHandles)
	t.Run("refused real openers", obRefusedOpeners)
	t.Run("failed root release", obFailedRootRelease)
	t.Run("unordered admissions", obUnorderedAdmissions)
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
			if retired != ordinaryBasisBusy {
				t.Fatalf("retirement during use: %d", retired)
			}
		})
		obResult(t, "empty installation", d, err, ordinaryBasisEntered, nil)
	})
	if inside != 1 || w.guards() != 0 {
		t.Fatalf("protected uses %d, guards left %d", inside, w.guards())
	}
	obRootHeld(t, "after the operation", w.config.root)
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
		if inside != 0 || w.guards() != 0 {
			t.Fatalf("unestablished source: uses %d guards %d", inside, w.guards())
		}
		d, err = w.install(ordinaryBasisFunding{account: a}, 4096, func(o *HeaderCandidateOwner148V1) error {
			hcRefused(t, "before establishment", o.Inventory148V1(4096), consensus.HeaderCandidateIncompleteV1, 1)
			return obEstablishing()(o)
		}, count)
		obResult(t, "first valid establishment", d, err, ordinaryBasisEntered, nil)
		if inside != 1 || version != 2 {
			t.Fatalf("first valid establishment: uses %d version %d", inside, version)
		}
		d, err = w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
			return w.host.protect(1, func() (ordinaryBasisDisposition, error) {
				inside++
				return ordinaryBasisEntered, nil
			})
		})
		obResult(t, "guard of a superseded version", d, err, ordinaryBasisStale, nil)
		if inside != 1 || w.guards() != 0 {
			t.Fatalf("superseded version: uses %d guards %d", inside, w.guards())
		}
	})
}

func obRefusedEstablishment(t *testing.T) {
	for _, c := range []struct {
		name string
		lose bool
		want HeaderCandidateOutcome148V1
	}{
		{"closed source", true, HeaderCandidateClosed148V1},
		{"unanchored record", false, HeaderCandidateMissingParent148V1},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
			if c.lose {
				w.host.headers.CloseV1()
			}
			w.operation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) {
				inside := 0
				count := func(*consensus.HeaderCandidateInventory148V1) { inside++ }
				d, err := w.install(ordinaryBasisFunding{account: a}, 4096, obEstablishing(hctxPublication(w.h1, false)), count)
				obResult(t, c.name, d, err, ordinaryBasisEntered, obOutcome(c.want))
				d, err = w.install(ordinaryBasisFunding{account: a}, 4096, obEstablished, count)
				obResult(t, "observation after "+c.name, d, err, ordinaryBasisIncomplete, nil)
				if inside != 0 || w.guards() != 0 {
					t.Fatalf("uses %d guards %d", inside, w.guards())
				}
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
		{"empty inside the enclosing grant", false, 4096, 72 + 4096, 0, 0, ordinaryBasisEntered},
		{"linked inside the enclosing grant", true, 328, 72 + 328, 0, 328, ordinaryBasisEntered},
		{"value covered and arrays at equality", true, 328, 72, 328, 328, ordinaryBasisEntered},
		{"value covered and arrays one byte short", true, 328, 72, 327, 0, ordinaryBasisCapacityRefused},
		{"uncovered observation", true, 328, 0, 0, 0, ordinaryBasisCapacityRefused},
		{"coverage above the producer ceiling", true, 8192, 72 + 8192, 0, 328, ordinaryBasisEntered},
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
		if d != c.want || mdbx.IsOperationReservationCapacity(err) != (c.want == ordinaryBasisCapacityRefused) {
			t.Fatalf("disposition %d (%v), want %d", d, err, c.want)
		}
		journalHeaderMust(t, a.WithReservation(obLane, obNothing))
	})
	if want := map[ordinaryBasisDisposition]int{ordinaryBasisEntered: 1}[c.want]; inside != want {
		t.Fatalf("protected uses %d, want %d", inside, want)
	}
}

func obNothing() error { return nil }

func obLimitOverflow(t *testing.T) {
	limits := obLimits()
	limits.MaxSnapshotBytes = math.MaxUint64 - 1
	w := obNew(t, mdbx.StorageProfilePrunedV1, limits)
	w.operation(mdbx.TreeOperation, func(a *mdbx.OperationAccount) {
		inside := 0
		d, err := w.install(ordinaryBasisFunding{account: a}, math.MaxUint64, obEstablishing(), func(*consensus.HeaderCandidateInventory148V1) { inside++ })
		if d != ordinaryBasisCapacityRefused || !mdbx.IsOperationReservationCapacity(err) || inside != 0 {
			t.Fatalf("overflowing limit: disposition %d (%v), uses %d", d, err, inside)
		}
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
		return w.host.admit(headers, func() (ordinaryBasisDisposition, error) {
			entered++
			return ordinaryBasisEntered, nil
		})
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
	if entered != 0 {
		t.Fatalf("work entered %d times under a replaced name", entered)
	}
	journalHeaderMust(t, errors.Join(os.Remove(root), os.Rename(moved, root)))
	d, err = attempt(own)
	obResult(t, "restored name", d, err, ordinaryBasisEntered, nil)
	if entered != 1 {
		t.Fatalf("work entered %d times under the restored name", entered)
	}
	journalHeaderMust(t, errors.Join(os.Rename(root, moved), os.Mkdir(root, 0o700)))
	identity, err := w.host.lock.DirectoryIdentityV1(moved)
	if err != nil || identity != w.host.identity {
		t.Fatalf("held inode at the moved path: %v (%v)", identity, err)
	}
	replacement, _, err := filelock.AcquireDirectory(root)
	journalHeaderMust(t, err)
	t.Cleanup(func() { _ = replacement.Release() })
	d, err = w.host.close(w.host.headers)
	obResult(t, "close with a replaced name", d, err, ordinaryBasisEntered, nil)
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
	d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
		entered++
		return ordinaryBasisEntered, nil
	})
	if d != ordinaryBasisInvalidRoot || !errors.Is(err, errOrdinaryBasisRoot) || entered != 0 {
		t.Fatalf("identity of another directory: disposition %d (%v), entered %d times", d, err, entered)
	}
	d, err = w.host.close(w.host.headers)
	obResult(t, "close", d, err, ordinaryBasisEntered, nil)
	obRootFree(t, "after close", w.config.root, identity)
}

// obDenied requires the same refusal from a use, a retirement and a close.
func obDenied(t *testing.T, what string, h *ordinaryBasisHost, headers *HeaderCandidateOwner148V1, want ordinaryBasisDisposition) {
	t.Helper()
	var used, retired, closed ordinaryBasisDisposition
	var useErr, closeErr error
	entered := 0
	hcWithin(t, what, func() {
		used, useErr = h.admit(headers, func() (ordinaryBasisDisposition, error) {
			entered++
			return ordinaryBasisEntered, nil
		})
		retired = h.retire(headers)
		closed, closeErr = h.close(headers)
	})
	obResult(t, what+" use", used, useErr, want, nil)
	if retired != want {
		t.Fatalf("%s retirement: %d, want %d", what, retired, want)
	}
	obResult(t, what+" close", closed, closeErr, want, nil)
	if entered != 0 {
		t.Fatalf("%s: denied use entered", what)
	}
}

func obCopiedHost(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	h := w.host
	copied := &ordinaryBasisHost{self: h.self, root: h.root, lock: h.lock, identity: h.identity, installation: h.installation, profile: h.profile, headers: h.headers}
	obDenied(t, "copied host", copied, h.headers, ordinaryBasisWrongOrigin)
	copied.busy, copied.closed = true, true
	obDenied(t, "busy and closed copy", copied, h.headers, ordinaryBasisWrongOrigin)
	w.admitted("original beside a copy", func() error { return nil })
	d, err := h.close(h.headers)
	obResult(t, "original close", d, err, ordinaryBasisEntered, nil)
	next, _, err := newOrdinaryBasisHost(w.config)
	journalHeaderMust(t, err)
	t.Cleanup(func() { _ = next.lock.Release() })
	obDenied(t, "stale host", h, h.headers, ordinaryBasisUnavailable)
	obRootHeld(t, "new host beside a stale one", w.config.root)
	d, err = next.close(next.headers)
	obResult(t, "new host close", d, err, ordinaryBasisEntered, nil)
}

func obStoreRoles(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	identity, opened, beside := w.host.identity, 0, errors.New("result beside a handle")
	step := func(what string, want error, open func() error) {
		t.Helper()
		d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) { return ordinaryBasisEntered, open() })
		obResult(t, what, d, err, ordinaryBasisEntered, want)
	}
	step("failed policy open", beside, func() error {
		return w.host.openPolicy(func() (*policycontrol.Store, error) { return nil, beside })
	})
	w.openPolicy(nil)
	step("second policy open", errOrdinaryBasisBound, func() error {
		return w.host.openPolicy(func() (*policycontrol.Store, error) { opened++; return nil, beside })
	})
	step("failed subordinate open", beside, func() error {
		_, err := openOrdinaryBasisStore(w.host, func() (*obCloser, error) { return nil, beside })
		return err
	})
	step("failed data open", beside, func() error {
		return w.host.openSelected(func() (*mdbx.Store, error) { return nil, beside })
	})
	step("data handle beside an error", beside, func() error {
		return w.host.openSelected(func() (*mdbx.Store, error) {
			store, err := w.createData()
			if err != nil {
				return store, err
			}
			return store, beside
		})
	})
	step("second data open", errOrdinaryBasisBound, func() error {
		return w.host.openSelected(func() (*mdbx.Store, error) { opened++; return nil, beside })
	})
	if opened != 0 {
		t.Fatalf("a bound role opened %d further Stores", opened)
	}
	d, err := w.host.close(w.host.headers)
	obResult(t, "close", d, err, ordinaryBasisEntered, nil)
	_, err = w.policy.Begin()
	obSame(t, "policy after close", err, policycontrol.ErrClosed)
	if w.selected.IsOpenV1() {
		t.Fatal("data handle returned beside an error stayed open")
	}
	obRootFree(t, "after close", w.config.root, identity)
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
	if next || o.VersionV1() != 2 {
		t.Fatalf("guard after close: current %v version %d", next, o.VersionV1())
	}
}

// obPolicyBesideError binds a real policy Store that its opener returned beside an error.
func obPolicyBesideError(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	opened, beside := 0, errors.New("result beside a handle")
	d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
		return ordinaryBasisEntered, w.host.openPolicy(func() (*policycontrol.Store, error) {
			err := os.Mkdir(w.policyDir(), 0o700)
			if err == nil {
				_, err = w.createPolicy()
			}
			if err != nil {
				return w.policy, err
			}
			return w.policy, beside
		})
	})
	obResult(t, "policy open beside an error", d, err, ordinaryBasisEntered, beside)
	d, err = w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
		return ordinaryBasisEntered, w.host.openPolicy(func() (*policycontrol.Store, error) { opened++; return nil, beside })
	})
	obResult(t, "second policy open", d, err, ordinaryBasisEntered, errOrdinaryBasisBound)
	if opened != 0 {
		t.Fatalf("a bound policy role opened %d further Stores", opened)
	}
	d, err = w.host.close(w.host.headers)
	obResult(t, "close", d, err, ordinaryBasisEntered, nil)
	_, err = w.policy.Begin()
	obSame(t, "policy after close", err, policycontrol.ErrClosed)
	obRootFree(t, "after close", w.config.root, w.host.identity)
}

// obFailedRootRelease consumes the lock descriptor through a copy of the handle, so the host's own release fails.
func obFailedRootRelease(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	alias := *w.host.lock
	journalHeaderMust(t, alias.Release())
	d, err := w.host.close(w.host.headers)
	obResult(t, "close with a consumed lock descriptor", d, err, ordinaryBasisEntered, syscall.EBADF)
	obDenied(t, "after a failed root release", w.host, w.host.headers, ordinaryBasisUnavailable)
}

// obCloser counts its closes. Only the first one returns the first error.
type obCloser struct {
	first  error
	closes int
}

func (c *obCloser) Close() error {
	c.closes++
	if c.closes == 1 {
		return c.first
	}
	return nil
}

// obRetainedHandles closes a handle that its opener returned beside an error.
func obRetainedHandles(t *testing.T) {
	for _, c := range []struct {
		name  string
		first error
	}{
		{"clean close", nil},
		{"failed first close", errors.New("first close")},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
			handle, beside := &obCloser{first: c.first}, errors.New("result beside a handle")
			d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
				_, openErr := openOrdinaryBasisStore(w.host, func() (*obCloser, error) { return handle, beside })
				return ordinaryBasisEntered, openErr
			})
			obResult(t, "open", d, err, ordinaryBasisEntered, beside)
			d, err = w.host.close(w.host.headers)
			obResult(t, "close", d, err, ordinaryBasisEntered, c.first)
			if handle.closes != 1 {
				t.Fatalf("handle closed %d times", handle.closes)
			}
			if c.first == nil {
				obRootFree(t, "after a proved close", w.config.root, w.host.identity)
			} else {
				obRootHeld(t, "after a failed close", w.config.root)
			}
			obDenied(t, "after close", w.host, w.host.headers, ordinaryBasisUnavailable)
			if handle.closes != 1 {
				t.Fatalf("handle closed %d times after a repeated host close", handle.closes)
			}
		})
	}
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
	}{
		{"policy role", func() error { return w.host.openPolicy(openPolicy) }},
		{"data role", func() error { return w.host.openSelected(openData) }},
		{"policy handle", func() error { _, err := openOrdinaryBasisStore(w.host, openPolicy); return err }},
		{"data handle", func() error { _, err := openOrdinaryBasisStore(w.host, openData); return err }},
	} {
		d, err := w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) { return ordinaryBasisEntered, c.open() })
		if d != ordinaryBasisEntered || err == nil {
			t.Fatalf("%s: disposition %d (%v)", c.name, d, err)
		}
	}
	d, err := w.host.close(w.host.headers)
	obResult(t, "close without an opened Store", d, err, ordinaryBasisEntered, nil)
	obRootFree(t, "after refused opens", w.config.root, w.host.identity)
}

// obUnorderedAdmissions starts two uses of one idle host without an order between them. The admitted step stays inside
// until the other call has returned or has entered as well.
func obUnorderedAdmissions(t *testing.T) {
	w := obNew(t, mdbx.StorageProfilePrunedV1, obLimits())
	for range 50 {
		var inside atomic.Int32
		var got [2]ordinaryBasisDisposition
		start, both := make(chan struct{}), make(chan struct{})
		returned := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
		call := func(i int) {
			defer close(returned[i])
			<-start
			got[i], _ = w.host.admit(w.host.headers, func() (ordinaryBasisDisposition, error) {
				if inside.Add(1) == 2 {
					close(both)
				}
				select {
				case <-returned[1-i]:
				case <-both:
				}
				return ordinaryBasisEntered, nil
			})
		}
		go call(0)
		go call(1)
		close(start)
		hcWithin(t, "two admissions", func() { <-returned[0]; <-returned[1] })
		one := [2]ordinaryBasisDisposition{ordinaryBasisEntered, ordinaryBasisBusy}
		other := [2]ordinaryBasisDisposition{ordinaryBasisBusy, ordinaryBasisEntered}
		if inside.Load() != 1 || got != one && got != other {
			t.Fatalf("two admissions: %d steps inside, dispositions %v", inside.Load(), got)
		}
	}
}
