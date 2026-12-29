//go:build cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/filelock"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

// Sizes on the 64-bit platforms of the build constraint (RUBIN_MEMPOOL_POLICY.md Sections 6.4.1.8, 6.4.1.9).
const (
	// ordinaryBasisRequestBytes covers the live request (identity, policy Store, path, OLD, funding, limit), the source, the
	// hash looked up, the header's target, eight integers of ten words for the work and three funding values.
	ordinaryBasisRequestBytes   uint64 = 97 + 7 + 8 + 448 + 112 + 16 + 8 + 48 + 32 + 32 + 8*(32+80) + 3*16
	ordinaryBasisInventoryBytes uint64 = 8 + 8 + 2*24 + 8 // one inventory value without its two arrays
	ordinaryBasisSortedBytes    uint64 = 2 * 148          // two headers that the sort of an inventory holds by value
	// ordinaryBasisJournalBytes covers the largest detached policy View with its by-value callback copy, a Receipt, its
	// Cursors, an Incident, its Admission, the Membership slice header and the fields at their ceilings.
	ordinaryBasisJournalBytes uint64 = 2*144 + 112 + 16 + 128 + 80 + 24 + policycontrol.MaxIntentBytes + 6*policycontrol.MaxFieldBytes
)

var (
	errOrdinaryBasisRoot    = errors.New("ordinary basis: invalid installation root")
	errOrdinaryBasisBound   = errors.New("ordinary basis: role is bound, Store is not retained or the host only closes")
	errOrdinaryBasisOrigin  = errors.New("ordinary basis: policy Store of another installation")
	errOrdinaryBasisUnwound = errors.New("ordinary basis: Store open or early close did not return")
)

// ordinaryBasisDisposition is the private result of a host call beside its unchanged cause or the entered work's error.
type ordinaryBasisDisposition uint8

const (
	ordinaryBasisEntered ordinaryBasisDisposition = iota + 1
	ordinaryBasisBusy
	ordinaryBasisUnavailable
	ordinaryBasisWrongOrigin
	ordinaryBasisInvalidRoot
	ordinaryBasisUnfunded
	ordinaryBasisIncomplete
	ordinaryBasisCapacityRefused
	ordinaryBasisStale
	ordinaryBasisFullQualification
	ordinaryBasisJournalRefused
)

type ordinaryBasisStep func() (ordinaryBasisDisposition, error)

type ordinaryBasisConfig struct {
	root         string // absolute, clean, an existing directory of mode 0700
	installation policycontrol.Identity
	candidates   HeaderCandidateLimits148V1
	contexts     HeaderContextLimits148V1
	incarnation  uint64
}

// ordinaryBasisHost holds the installation directory exclusively from before the first open until every close is proved.
type ordinaryBasisHost struct {
	self                  *ordinaryBasisHost
	root                  string
	lock                  *filelock.Handle
	identity              filelock.IdentityV1
	installation          policycontrol.Identity
	headers               *HeaderCandidateOwner148V1
	mu                    sync.Mutex
	busy, retired, closed bool // busy admits one call at a time
	policy                *policycontrol.Store
	selected              *mdbx.Store
	stores                []io.Closer // acquisition order
	failed                bool        // set during an open or early close, after an unproved one and for good by the host close
	unproved              []error     // the cause of an unwound open or an unproved early close
}

type ordinaryBasisSource struct {
	incarnation, version uint64
	source               [32]byte
}

// ordinaryBasisOld is the native state that the caller read on a live Reader. This owner proves no such reading.
type ordinaryBasisOld struct {
	profile      mdbx.StorageProfileV1
	current, lag uint64
	endpoint     mdbx.TreeEndpointV1
}

// ordinaryBasisPath binds a direct target to the host, selected Store and header source of its bind and to the OLD state
// that the caller passed there. The caller must leave the target's Work unchanged while the path is in use.
type ordinaryBasisPath struct {
	host     *ordinaryBasisHost
	selected *mdbx.Store
	source   ordinaryBasisSource
	old      ordinaryBasisOld
	target   HeaderCandidateRecord148V1
}

// ordinaryBasisFunding charges account for the bytes above covered. An enclosing grant of the caller holds covered for
// the whole observation, so it is not charged again. The journal grant is always charged in full.
type ordinaryBasisFunding struct {
	account *mdbx.OperationAccount
	covered uint64
}

// ordinaryBasisRequest names the exact owners and binding of one use. The caller must read old in the running operation
// and not copy it from path; the host only compares the two. limit bounds the inventory arrays.
type ordinaryBasisRequest struct {
	installation policycontrol.Identity
	policy       *policycontrol.Store
	path         ordinaryBasisPath
	old          ordinaryBasisOld
	funding      ordinaryBasisFunding
	limit        uint64
}

// newOrdinaryBasisHost constructs the header owner, binds the inode that the root name shows and locks the root. It
// creates no directory. A lock refusal keeps the filelock result and error. A failure returns no host.
func newOrdinaryBasisHost(c ordinaryBasisConfig) (*ordinaryBasisHost, filelock.Result, error) {
	// A trailing separator would follow a symbolic link.
	if !filepath.IsAbs(c.root) || filepath.Clean(c.root) != c.root {
		return nil, filelock.ResultInvalidOrUnopenable, errOrdinaryBasisRoot
	}
	headers, err := NewHeaderCandidateContext148V1(c.candidates, c.contexts, c.incarnation, c.installation.ChainID, c.installation.GenesisHash)
	if err != nil {
		return nil, "", err
	}
	info, err := os.Lstat(c.root)
	if err != nil {
		return nil, filelock.ResultInvalidOrUnopenable, err
	}
	// A name that changes before the lock leaves a host that admits no step and whose close releases that lock.
	lock, result, err := filelock.AcquireDirectory(c.root)
	if err != nil {
		return nil, result, err
	}
	h := &ordinaryBasisHost{root: c.root, lock: lock, identity: filelock.FileIdentityV1(info), installation: c.installation, headers: headers}
	h.self = h
	return h, "", nil
}

// enter admits one call without waiting. Its refusals change nothing. In order they are a copied host, a busy one, a host
// that is closed, or for a call before the final close retired or unproved, and another header owner.
func (h *ordinaryBasisHost) enter(headers *HeaderCandidateOwner148V1, final bool) ordinaryBasisDisposition {
	if h.self != h {
		return ordinaryBasisWrongOrigin
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.busy:
		return ordinaryBasisBusy
	case h.closed || (h.retired || h.failed) && !final:
		return ordinaryBasisUnavailable
	case headers != h.headers:
		return ordinaryBasisWrongOrigin
	}
	h.busy = true
	return ordinaryBasisEntered
}

func (h *ordinaryBasisHost) leave() {
	h.mu.Lock()
	h.busy = false
	h.mu.Unlock()
}

// admit runs one step under the sole host admission. A lost header owner or selected Store refuses it first, then recheck.
// Opens, early closes, bind, observe and use run under it. It ends on return, panic and Goexit.
func (h *ordinaryBasisHost) admit(headers *HeaderCandidateOwner148V1, run ordinaryBasisStep) (ordinaryBasisDisposition, error) {
	if d := h.enter(headers, false); d != ordinaryBasisEntered {
		return d, nil
	}
	defer h.leave()
	if h.lost() {
		return ordinaryBasisUnavailable, nil
	}
	return h.recheck(run)
}

// recheck runs one step only on a host outside an open or early close, without an unproved one and under the bound root.
func (h *ordinaryBasisHost) recheck(run ordinaryBasisStep) (ordinaryBasisDisposition, error) {
	if h.failed {
		return ordinaryBasisUnavailable, nil
	}
	if err := h.checkRoot(); err != nil {
		return ordinaryBasisInvalidRoot, err
	}
	return run()
}

// lost reports a closed or latched header owner, or a bound selected Store that is no longer open.
func (h *ordinaryBasisHost) lost() bool {
	o := h.headers
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.closed || o.latched || h.selected != nil && !h.selected.IsOpenV1()
}

// checkRoot requires the root name to show the locked and bound inode with mode 0700. It repairs nothing.
func (h *ordinaryBasisHost) checkRoot() error {
	info, err := os.Lstat(h.root)
	if err != nil {
		return err
	}
	identity, err := h.lock.DirectoryIdentityV1(h.root)
	if err != nil {
		return err
	}
	if identity != h.identity || filelock.FileIdentityV1(info) != h.identity || info.Mode() != fs.ModeDir|0o700 {
		return fmt.Errorf("%w: identity %v, bound %v, mode %v", errOrdinaryBasisRoot, identity, h.identity, info.Mode())
	}
	return nil
}

// openOrdinaryBasisStore checks the root before one open and after a clean one and binds a returned Store to role once. An
// error beside that Store or an unwound opener leaves the host only its close. An open without a Store changes nothing.
func openOrdinaryBasisStore[T any, P interface {
	*T
	io.Closer
}](h *ordinaryBasisHost, role *P, open func() (P, error)) error {
	if h.failed || *role != nil {
		return errOrdinaryBasisBound
	}
	if err := h.checkRoot(); err != nil {
		return err
	}
	h.failed, h.unproved = true, []error{errOrdinaryBasisUnwound}
	store, err := open()
	if store != nil {
		*role, h.stores = store, append(h.stores, store)
		if err == nil {
			err = h.checkRoot()
		}
	}
	h.failed, h.unproved = store != nil && err != nil, nil
	return err
}

// openPolicy requires the identity of this installation from the opened policy Store, whose refusal keeps its exact error.
func (h *ordinaryBasisHost) openPolicy(open func() (*policycontrol.Store, error)) error {
	return openOrdinaryBasisStore(h, &h.policy, func() (*policycontrol.Store, error) {
		store, err := open()
		if store == nil || err != nil {
			return store, err
		}
		borrow, err := store.BorrowSourceAuthorityV1()
		if err != nil {
			return store, err
		}
		defer borrow.ReleaseV1()
		_, identity, _, err := borrow.BindingV1()
		if err == nil && identity != h.installation {
			err = errOrdinaryBasisOrigin
		}
		return store, err
	})
}

// closeStore closes one retained Store before the host close, which does not attempt it again. Its role stays bound. A
// failure or an unwound close leaves the host only its final close and is the first cause there.
func (h *ordinaryBasisHost) closeStore(store io.Closer) error {
	i := slices.Index(h.stores, store)
	if h.failed || i < 0 {
		return errOrdinaryBasisBound
	}
	h.stores, h.failed, h.unproved = slices.Delete(h.stores, i, i+1), true, []error{errOrdinaryBasisUnwound}
	err := store.Close()
	if h.unproved[0] = err; err == nil {
		h.failed, h.unproved = false, nil
	}
	return err
}

// bind captures the live source for a target and the OLD state it was qualified on.
func (h *ordinaryBasisHost) bind(old ordinaryBasisOld, target HeaderCandidateRecord148V1) ordinaryBasisPath {
	return ordinaryBasisPath{host: h, selected: h.selected, source: h.liveSource(), old: old, target: target}
}

func (h *ordinaryBasisHost) liveSource() ordinaryBasisSource {
	o := h.headers
	o.mu.Lock()
	defer o.mu.Unlock()
	return ordinaryBasisSource{incarnation: o.incarnation, version: o.version.Load(), source: o.source}
}

// use runs action at most once, after its checks. After action's deferred work the policy protection and the journal grant
// end before the header guard, and the guard before the inventory grant. action must not publish a state change on the
// header owner, latch it or wait for such a call. The root and then the host's own roles precede the request's origin.
func (h *ordinaryBasisHost) use(r *ordinaryBasisRequest, action func() error) (ordinaryBasisDisposition, error) {
	return h.recheck(func() (ordinaryBasisDisposition, error) {
		switch {
		case h.policy == nil || !h.selected.IsOpenV1():
			return ordinaryBasisUnavailable, nil
		case r.installation != h.installation || r.policy != h.policy || r.path.host != h || r.path.selected != h.selected:
			return ordinaryBasisWrongOrigin, nil
		}
		return h.inventory(r.funding, ordinaryBasisRequestBytes, r.limit, func(inv *consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error) {
			return h.protect(inv.Version, func() (ordinaryBasisDisposition, error) { return h.qualify(r, inv, action) })
		})
	})
}

// observe refuses an unproved host and then a changed root before it funds and takes one inventory.
func (h *ordinaryBasisHost) observe(f ordinaryBasisFunding, other, limit uint64, next func(*consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error)) (ordinaryBasisDisposition, error) {
	return h.recheck(func() (ordinaryBasisDisposition, error) { return h.inventory(f, other, limit, next) })
}

// inventory pays the caller's live bytes other and one inventory within limit and the producer ceiling. It must be Complete.
func (h *ordinaryBasisHost) inventory(f ordinaryBasisFunding, other, limit uint64, next func(*consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error)) (ordinaryBasisDisposition, error) {
	limit = min(limit, h.headers.limits.MaxSnapshotBytes)
	return f.fund(hctxSum(other, ordinaryBasisInventoryBytes, ordinaryBasisSortedBytes, limit), func() (ordinaryBasisDisposition, error) {
		inv := h.headers.Inventory148V1(limit)
		if inv.Status == consensus.HeaderCandidateCompleteV1 {
			return next(&inv)
		}
		if inv.Status == consensus.HeaderCandidateCapacityRefusedV1 {
			return ordinaryBasisCapacityRefused, nil
		}
		return ordinaryBasisIncomplete, nil
	})
}

// fund holds the uncovered bytes through next and its deferred work. A refused charge never enters next.
func (f ordinaryBasisFunding) fund(need uint64, next ordinaryBasisStep) (ordinaryBasisDisposition, error) {
	if need <= f.covered {
		return next()
	}
	d := ordinaryBasisUnfunded
	err := f.account.WithReservation(need-f.covered, func() (cause error) {
		d, cause = next()
		return cause
	})
	if d == ordinaryBasisUnfunded && mdbx.IsOperationReservationCapacity(err) {
		d = ordinaryBasisCapacityRefused
	}
	return d, err
}

// protect holds the header guard of version through next and releases it once. A guard not current is classified under it.
func (h *ordinaryBasisHost) protect(version uint64, next ordinaryBasisStep) (ordinaryBasisDisposition, error) {
	current, release := h.headers.ProtectV1(version)
	defer release()
	if !current {
		return h.sourceState(version), nil
	}
	return next()
}

// sourceState reports a closed or latched owner as unavailable at any version, then a superseded version as stale.
func (h *ordinaryBasisHost) sourceState(version uint64) ordinaryBasisDisposition {
	o := h.headers
	o.mu.Lock()
	defer o.mu.Unlock()
	switch {
	case o.gate(true) != HeaderCandidateOK148V1:
		return ordinaryBasisUnavailable
	case o.version.Load() != version:
		return ordinaryBasisStale
	}
	return ordinaryBasisEntered
}

// qualify runs under the current guard. An owner closed under that guard is unavailable before any other stop.
func (h *ordinaryBasisHost) qualify(r *ordinaryBasisRequest, inv *consensus.HeaderCandidateInventory148V1, action func() error) (ordinaryBasisDisposition, error) {
	d := h.directTarget(r, inv)
	if live := h.sourceState(inv.Version); live != ordinaryBasisEntered {
		d = live
	}
	if d != ordinaryBasisEntered {
		return d, nil
	}
	return h.withJournal(r, inv.Version, action)
}

// directTarget decides the binding first, then a set other than one tip with one header, then target against record and OLD.
func (h *ordinaryBasisHost) directTarget(r *ordinaryBasisRequest, inv *consensus.HeaderCandidateInventory148V1) ordinaryBasisDisposition {
	switch {
	case r.path.source != h.liveSource() || r.path.old != r.old:
		return ordinaryBasisStale
	case len(inv.Tips) != 1 || len(inv.Headers) != 1:
		return ordinaryBasisFullQualification
	case !h.tipIsTarget(inv, &r.path.target) || !ordinaryBasisExtends(&r.path.target, &r.old.endpoint):
		return ordinaryBasisStale
	}
	return ordinaryBasisEntered
}

// tipIsTarget compares the sole received tip and its record with target, but neither Provenance nor External.
func (h *ordinaryBasisHost) tipIsTarget(inv *consensus.HeaderCandidateInventory148V1, target *HeaderCandidateRecord148V1) bool {
	if inv.Tips[0] != target.Hash || inv.Headers[0] != target.Raw || target.Work == nil {
		return false
	}
	o := h.headers
	o.mu.Lock()
	defer o.mu.Unlock()
	e := o.lookup(target.Hash)
	return e != nil && e.rec.Parent == target.Parent && e.rec.Height == target.Height && e.rec.Work.Cmp(target.Work) == 0
}

// ordinaryBasisExtends reports an exact direct child of the applied block old, at any height and work: its work is that of
// old plus that of its header, whose target is bytes 76 to 107 (RUBIN_L1_CANONICAL.md Sections 10.1, 23).
func ordinaryBasisExtends(target *HeaderCandidateRecord148V1, old *mdbx.TreeEndpointV1) bool {
	if old.Kind != mdbx.TreeEndpointAppliedV1 || target.Parent != old.BlockHash || target.Height == 0 || target.Height-1 != old.Height {
		return false
	}
	work, err := consensus.WorkFromTarget([32]byte(target.Raw[76:108]))
	return err == nil && work.Add(work, new(big.Int).SetBytes(old.CumulativeChainwork[:])).Cmp(target.Work) == 0
}

// withJournal pays for the policy View before it exists and runs action only on the initially empty journal, inside
// the policy protection. A refusal of the policy Store keeps its exact error.
func (h *ordinaryBasisHost) withJournal(r *ordinaryBasisRequest, version uint64, action func() error) (ordinaryBasisDisposition, error) {
	return ordinaryBasisFunding{account: r.funding.account}.fund(ordinaryBasisJournalBytes, func() (ordinaryBasisDisposition, error) {
		d := ordinaryBasisJournalRefused
		err := h.policy.WithDependentViewV1(func(view policycontrol.View) (cause error) {
			if d, cause = h.initialJournal(&view, version); d != ordinaryBasisEntered {
				return cause
			}
			return action()
		})
		return d, err
	})
}

// initialJournal reads the Membership once, only on the initial state, then confirms the selected Store and header source.
func (h *ordinaryBasisHost) initialJournal(view *policycontrol.View, version uint64) (ordinaryBasisDisposition, error) {
	if view.Identity != h.installation {
		return ordinaryBasisWrongOrigin, nil
	}
	if !ordinaryBasisInitialView(view) {
		return ordinaryBasisFullQualification, nil
	}
	rows, err := h.policy.Membership()
	if err != nil {
		return ordinaryBasisJournalRefused, err
	}
	if len(rows) != 0 {
		return ordinaryBasisFullQualification, nil
	}
	if !h.selected.IsOpenV1() {
		return ordinaryBasisUnavailable, nil
	}
	return h.sourceState(version), nil
}

func ordinaryBasisInitialView(v *policycontrol.View) bool {
	return v.Sequence == 0 && v.ControlSequence == 0 && v.Receipt == nil && v.Incident == nil && !v.InitialSyncCompleted && !v.HasAttempt
}

// retire bars later use and closes the header owner once. The Stores and the root lock stay held.
func (h *ordinaryBasisHost) retire(headers *HeaderCandidateOwner148V1) ordinaryBasisDisposition {
	if d := h.enter(headers, false); d != ordinaryBasisEntered {
		return d
	}
	defer h.leave()
	h.retired = true
	h.headers.CloseV1()
	return ordinaryBasisEntered
}

// close retires the header owner if needed, closes the retained Stores and releases the root lock last. An unwound open or
// an unproved Store close keeps the root held. Native readers and policy borrowers outside a step must have ended.
func (h *ordinaryBasisHost) close(headers *HeaderCandidateOwner148V1) (ordinaryBasisDisposition, error) {
	if d := h.enter(headers, true); d != ordinaryBasisEntered {
		return d, nil
	}
	defer h.leave()
	h.closed, h.failed = true, true
	if !h.retired {
		h.headers.CloseV1()
	}
	if err := h.closeStores(); err != nil {
		return ordinaryBasisEntered, err
	}
	return ordinaryBasisEntered, h.lock.Release()
}

// closeStores closes each retained Store once in reverse acquisition order, continuing after a failure. It returns nil,
// the sole error unchanged, or the errors joined in attempt order, the cause of an unwound open or an early close first.
func (h *ordinaryBasisHost) closeStores() error {
	failures := h.unproved
	for i := len(h.stores) - 1; i >= 0; i-- {
		if err := h.stores[i].Close(); err != nil {
			failures = append(failures, err)
		}
	}
	if len(failures) == 1 {
		return failures[0]
	}
	return errors.Join(failures...)
}
