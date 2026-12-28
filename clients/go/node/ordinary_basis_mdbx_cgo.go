//go:build cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/filelock"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

// Dormant private owner of one installation root, its received-header owner and its Stores. It holds the initially
// empty policy journal and the complete header view through one dependent action (RUBIN_MEMPOOL_POLICY.md Sections
// 6.4.1.8 and 6.4.1.9). No production caller.

// Sizes on the 64-bit platforms of the build constraint.
const (
	// ordinaryBasisRequestBytes covers the live request: the padded identity, two owners, path, OLD state, funding, limit.
	// It also covers what the host itself copies or passes by value in one use: the live source, the hash looked up, three
	// work values (the buffer, its argument and the domain limit) and four funding values.
	ordinaryBasisRequestBytes uint64 = 97 + 7 + 2*8 + 448 + 112 + 16 + 8 + 48 + 32 + 3*40 + 4*16
	// ordinaryBasisInventoryBytes covers one inventory value apart from its two arrays: padded status, version, two slice
	// headers, bytes.
	ordinaryBasisInventoryBytes uint64 = 8 + 8 + 2*24 + 8
	// ordinaryBasisJournalBytes covers the largest detached policy View with its by-value callback copy, a Receipt, its
	// Cursors, an Incident, its Admission, the Membership slice header and the fields. A clone within the field ceilings
	// has no capacity above them.
	ordinaryBasisJournalBytes uint64 = 2*144 + 112 + 16 + 128 + 80 + 24 + policycontrol.MaxIntentBytes + 6*policycontrol.MaxFieldBytes
)

var (
	errOrdinaryBasisRoot  = errors.New("ordinary basis: invalid installation root")
	errOrdinaryBasisBound = errors.New("ordinary basis: Store role is already bound")
)

// ordinaryBasisDisposition is the first private result of a host call. The error beside it is the unchanged cause or,
// once entered, the result of the entered work. It is never a candidate verdict.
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

// ordinaryBasisStep is one synchronous continuation inside the protections of its caller.
type ordinaryBasisStep func() (ordinaryBasisDisposition, error)

type ordinaryBasisConfig struct {
	root         string // absolute and clean, naming an existing directory of mode 0700
	installation policycontrol.Identity
	profile      mdbx.StorageProfileV1
	candidates   HeaderCandidateLimits148V1
	contexts     HeaderContextLimits148V1
	incarnation  uint64
}

// ordinaryBasisHost exclusively holds the installation directory from before the first subordinate open until every
// subordinate close is proved. busy admits one synchronous call; the fields after the flags belong to that call.
type ordinaryBasisHost struct {
	self         *ordinaryBasisHost
	root         string
	lock         *filelock.Handle
	identity     filelock.IdentityV1
	installation policycontrol.Identity
	profile      mdbx.StorageProfileV1
	headers      *HeaderCandidateOwner148V1

	mu                    sync.Mutex
	busy, retired, closed bool

	policy   *policycontrol.Store
	selected *mdbx.Store
	stores   []io.Closer // acquisition order
	failed   bool        // a retained handle came beside an error: bars use, never cleared
}

// ordinaryBasisSource identifies one state of the host's received-header owner.
type ordinaryBasisSource struct {
	incarnation, version uint64
	source               [32]byte
}

// ordinaryBasisOld is the native state that the caller observed for its target. The host compares it with the
// binding and its own profile and never reads the Store.
type ordinaryBasisOld struct {
	profile      mdbx.StorageProfileV1
	current, lag uint64
	endpoint     mdbx.TreeEndpointV1
}

// ordinaryBasisPath binds a qualified direct target to the host, selected Store, header source and OLD state it was
// taken on. The target's Work is borrowed and immutable while the path is in use.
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

// ordinaryBasisRequest names the exact owners, binding and observed OLD state of one use. limit bounds the inventory
// arrays.
type ordinaryBasisRequest struct {
	installation policycontrol.Identity
	headers      *HeaderCandidateOwner148V1
	policy       *policycontrol.Store
	path         ordinaryBasisPath
	old          ordinaryBasisOld
	funding      ordinaryBasisFunding
	limit        uint64
}

// newOrdinaryBasisHost constructs the header owner, binds the inode that the root name shows and locks the root. It
// creates no directory. A lock refusal keeps the filelock result and error; every failure retains nothing.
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
	// A name that changes before the lock leaves a host that refuses every use and whose close releases that lock.
	lock, result, err := filelock.AcquireDirectory(c.root)
	if err != nil {
		return nil, result, err
	}
	h := &ordinaryBasisHost{root: c.root, lock: lock, identity: filelock.FileIdentityV1(info), installation: c.installation, profile: c.profile, headers: headers}
	h.self = h
	return h, "", nil
}

// enter admits one call without waiting: a copied host is a wrong origin first, then busy, then unavailable after
// retirement (after close for a final call), then another header owner is a wrong origin. A refusal changes nothing.
func (h *ordinaryBasisHost) enter(headers *HeaderCandidateOwner148V1, final bool) ordinaryBasisDisposition {
	if h.self != h {
		return ordinaryBasisWrongOrigin
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case h.busy:
		return ordinaryBasisBusy
	case h.closed || h.retired && !final:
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

// admit runs one step under the sole host admission after rechecking the root. Nested steps reuse this admission. It
// ends on return, panic and Goexit.
func (h *ordinaryBasisHost) admit(headers *HeaderCandidateOwner148V1, run ordinaryBasisStep) (ordinaryBasisDisposition, error) {
	if d := h.enter(headers, false); d != ordinaryBasisEntered {
		return d, nil
	}
	defer h.leave()
	if err := h.checkRoot(); err != nil {
		return ordinaryBasisInvalidRoot, err
	}
	return run()
}

// checkRoot looks the root name up, requires the name to hold the locked inode and then both results to show the bound
// inode, the first one with mode 0700. It repairs nothing.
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

// openOrdinaryBasisStore runs one subordinate open under the caller's admission and retains a handle that is not nil,
// also beside an error, in acquisition order. A handle beside an error bars use, and nothing clears that mark.
// Admission, bind and further opens still run. A nil handle is judged before it becomes an interface.
func openOrdinaryBasisStore[T any, P interface {
	*T
	io.Closer
}](h *ordinaryBasisHost, open func() (P, error)) (P, error) {
	store, err := open()
	if store != nil {
		h.stores = append(h.stores, store)
		h.failed = h.failed || err != nil
	}
	return store, err
}

// openPolicy opens and binds the policy Store once under the caller's admission. A retained handle stays bound.
func (h *ordinaryBasisHost) openPolicy(open func() (*policycontrol.Store, error)) (err error) {
	if h.policy != nil {
		return errOrdinaryBasisBound
	}
	h.policy, err = openOrdinaryBasisStore(h, open)
	return err
}

// openSelected opens and binds the selected Store once under the caller's admission, with the rules of openPolicy.
func (h *ordinaryBasisHost) openSelected(open func() (*mdbx.Store, error)) (err error) {
	if h.selected != nil {
		return errOrdinaryBasisBound
	}
	h.selected, err = openOrdinaryBasisStore(h, open)
	return err
}

// bind captures the live source for a target and OLD state in its own short admission.
func (h *ordinaryBasisHost) bind(headers *HeaderCandidateOwner148V1, old ordinaryBasisOld, target HeaderCandidateRecord148V1) (path ordinaryBasisPath, d ordinaryBasisDisposition, err error) {
	d, err = h.admit(headers, func() (ordinaryBasisDisposition, error) {
		path = ordinaryBasisPath{host: h, selected: h.selected, source: h.liveSource(), old: old, target: target}
		return ordinaryBasisEntered, nil
	})
	return path, d, err
}

func (h *ordinaryBasisHost) liveSource() ordinaryBasisSource {
	o := h.headers
	o.mu.Lock()
	defer o.mu.Unlock()
	return ordinaryBasisSource{incarnation: o.incarnation, version: o.version.Load(), source: o.source}
}

// use runs action at most once, after every check, inside the host admission, the inventory grant, the header guard,
// the journal grant and the policy protection. They end in reverse order after action's deferred work. action must not
// publish a state change on the header owner or latch it on its own goroutine: that call would wait for this guard.
// The host's own roles are decided after the admission and before the installation, Stores and profile of the request.
func (h *ordinaryBasisHost) use(r *ordinaryBasisRequest, action func() error) (ordinaryBasisDisposition, error) {
	return h.admit(r.headers, func() (ordinaryBasisDisposition, error) {
		if h.failed || h.policy == nil || !h.selected.IsOpenV1() {
			return ordinaryBasisUnavailable, nil
		}
		if !h.sameOrigin(r) {
			return ordinaryBasisWrongOrigin, nil
		}
		return h.observe(r.funding, ordinaryBasisRequestBytes, r.limit, func(inv *consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error) {
			return h.decide(r, inv, action)
		})
	})
}

// sameOrigin compares the request with the host's own installation, policy Store, selected Store and profile.
func (h *ordinaryBasisHost) sameOrigin(r *ordinaryBasisRequest) bool {
	return r.installation == h.installation && r.policy == h.policy && r.path.host == h && r.path.selected == h.selected && r.old.profile == h.profile
}

// observe funds and takes one inventory bounded by limit and the producer ceiling, and continues only on a Complete
// one. other is the caller's live overhead of the same grant. The grant outlives next and its deferred work.
func (h *ordinaryBasisHost) observe(f ordinaryBasisFunding, other, limit uint64, next func(*consensus.HeaderCandidateInventory148V1) (ordinaryBasisDisposition, error)) (ordinaryBasisDisposition, error) {
	limit = min(limit, h.headers.limits.MaxSnapshotBytes)
	return f.fund(hctxSum(other, ordinaryBasisInventoryBytes, limit), func() (ordinaryBasisDisposition, error) {
		inv := h.headers.Inventory148V1(limit)
		switch inv.Status {
		case consensus.HeaderCandidateCompleteV1:
			return next(&inv)
		case consensus.HeaderCandidateCapacityRefusedV1:
			return ordinaryBasisCapacityRefused, nil
		default:
			return ordinaryBasisIncomplete, nil
		}
	})
}

// fund holds the uncovered bytes through next and its deferred work. A refused charge never enters next.
func (f ordinaryBasisFunding) fund(need uint64, next ordinaryBasisStep) (ordinaryBasisDisposition, error) {
	if need <= f.covered {
		return next()
	}
	var d ordinaryBasisDisposition
	err := f.account.WithReservation(need-f.covered, func() (cause error) {
		d, cause = next()
		return cause
	})
	switch {
	case d != 0:
		return d, err
	case mdbx.IsOperationReservationCapacity(err):
		return ordinaryBasisCapacityRefused, err
	}
	return ordinaryBasisUnfunded, err
}

// protect holds the header guard of version through next and releases it once on every exit. A guard that is not
// current is classified from the owner state while it is still held.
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

// decide protects the Complete inventory before anything reads its shape.
func (h *ordinaryBasisHost) decide(r *ordinaryBasisRequest, inv *consensus.HeaderCandidateInventory148V1, action func() error) (ordinaryBasisDisposition, error) {
	return h.protect(inv.Version, func() (ordinaryBasisDisposition, error) {
		return h.qualify(r, inv, action)
	})
}

// qualify admits only the bound direct target. An owner closed under the guard is unavailable before any other stop.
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

// directTarget runs under the current guard: the binding first, then a set other than one tip with one header, then
// the target against the received record and the observed OLD endpoint.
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

// tipIsTarget compares the sole received tip hash, its header bytes and the received parent, height and work with
// target. It does not compare Provenance or External.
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

// ordinaryBasisExtends reports a direct child of the applied block old with greater cumulative work, inside the
// endpoint domains (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.2).
func ordinaryBasisExtends(target *HeaderCandidateRecord148V1, old *mdbx.TreeEndpointV1) bool {
	var work [40]byte
	if target.Work.BitLen() > 8*len(work) {
		return false
	}
	target.Work.FillBytes(work[:])
	return old.Kind == mdbx.TreeEndpointAppliedV1 && selectedQualDomain(target.Height, work) && target.Parent == old.BlockHash && target.Height == old.Height+1 && bytes.Compare(work[:], old.CumulativeChainwork[:]) > 0
}

// withJournal pays for the policy View before it exists and runs action only on the initially empty journal, inside
// the policy protection. A refusal of the policy Store keeps its exact error.
func (h *ordinaryBasisHost) withJournal(r *ordinaryBasisRequest, version uint64, action func() error) (ordinaryBasisDisposition, error) {
	funding := ordinaryBasisFunding{account: r.funding.account}
	return funding.fund(ordinaryBasisJournalBytes, func() (ordinaryBasisDisposition, error) {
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

// initialJournal reads the committed Membership once, only on this installation's initial state, and then confirms the
// selected Store and the header source. A failed native abort of a View ends the open state without a call of Close.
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

// retire bars every later use, then closes the header owner once. The Stores and the root lock stay held.
func (h *ordinaryBasisHost) retire(headers *HeaderCandidateOwner148V1) ordinaryBasisDisposition {
	if d := h.enter(headers, false); d != ordinaryBasisEntered {
		return d
	}
	defer h.leave()
	h.end(false)
	return ordinaryBasisEntered
}

// end bars later calls first and closes the header owner on its first retirement.
func (h *ordinaryBasisHost) end(final bool) {
	h.mu.Lock()
	first := !h.retired
	h.retired, h.closed = true, final
	h.mu.Unlock()
	if first {
		h.headers.CloseV1()
	}
}

// close ends the host once. It retires the header owner if needed, closes the retained Stores and releases the root
// lock last. An unproved Store close returns its cause and keeps the root held for good.
func (h *ordinaryBasisHost) close(headers *HeaderCandidateOwner148V1) (ordinaryBasisDisposition, error) {
	if d := h.enter(headers, true); d != ordinaryBasisEntered {
		return d, nil
	}
	defer h.leave()
	h.end(true)
	if err := h.closeStores(); err != nil {
		return ordinaryBasisEntered, err
	}
	return ordinaryBasisEntered, h.lock.Release()
}

// closeStores closes each retained Store once in reverse acquisition order, continuing after a failure. It returns nil,
// the sole error unchanged, or the errors joined in attempt order.
func (h *ordinaryBasisHost) closeStores() error {
	var failures []error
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
