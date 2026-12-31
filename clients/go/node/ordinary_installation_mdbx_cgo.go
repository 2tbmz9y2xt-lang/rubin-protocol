//go:build cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"cmp"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"syscall"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/paircontrol"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

// ordinaryInstallationBytes covers the selector owner, the policy state with its View and the live installation values.
const ordinaryInstallationBytes uint64 = 196_608 + ordinaryBasisJournalBytes + 8_192

// OrdinaryHeaderProducer148V1 owns the received-header source. ProtectV1 holds it unchanged until release, which runs once, also
// on an unwind. It returns the handed pointer itself for the protected observation. Any other pointer is a detached read, and a
// nil release holds nothing. CurrentV1 runs under that protection: false is a stale source, true with an error an unavailable one.
type OrdinaryHeaderProducer148V1 interface {
	ProtectV1(observation *OrdinaryHeaders148V1) (protected *OrdinaryHeaders148V1, release func())
	CurrentV1(observation *OrdinaryHeaders148V1) (bool, error)
}

// OrdinaryHeaders148V1 is one read of the source at one revision. Complete separates an empty set from missing evidence.
type OrdinaryHeaders148V1 struct {
	Source   [32]byte
	Revision uint64
	Complete bool
	Received []HeaderCandidateRecord148V1 // parents first
	Producer OrdinaryHeaderProducer148V1
}

// OrdinaryInstallationRequestV1 asks for a new installation at Root. The caller protects the parent directory of Root and
// keeps all values unchanged during the call. HeadersErr is a failed read of the source, a nil Headers an absent one.
type OrdinaryInstallationRequestV1 struct {
	Root                       string // absolute, clean, absent and at most 768 bytes
	InstallationID, DatabaseID [32]byte
	Genesis                    consensus.PublishedGenesisContextV1
	Provenance                 [32]byte // the tag of the approved publication in Genesis
	Kind                       consensus.OrdinaryPairKindV1
	Profile                    mdbx.StorageProfileV1
	Database                   mdbx.ConfigV1
	Candidates                 HeaderCandidateLimits148V1
	Contexts                   HeaderContextLimits148V1
	Incarnation                uint64
	Headers                    *OrdinaryHeaders148V1
	HeadersErr                 error
	Reservations               *mdbx.OperationReservationOwner
}

// OrdinaryInstallationOutcomeV1 reports the reached results, none of which permits use. Step names the failed step, Err its
// unchanged error and Result its token, which is empty when another owner or a system call failed outside the native step.
type OrdinaryInstallationOutcomeV1 struct {
	Step, Result string
	Err, Cleanup error
	Publication  HeaderCandidatePublication148V1
	Decision     HeaderContextDecision148V1
	Pair         consensus.OrdinaryPairOutcomeV1
	Selection    *paircontrol.ResultV1 // nil while the selection was not called
}

// OrdinaryInstallationV1 owns one selected and verified pair before the genesis. It proves neither an unused chain nor service.
type OrdinaryInstallationV1 struct {
	host     *ordinaryBasisHost
	selector *ordinaryInstallationControl
}

// ordinaryInstallationControl is one selector Store as a comparable closer.
type ordinaryInstallationControl struct{ store *paircontrol.Store }

func (c *ordinaryInstallationControl) Close() error { return c.store.CloseV1() }

// ordinaryInstaller is one running installation. original stays bound after its close and selector is the reopened one.
type ordinaryInstaller struct {
	in                 *OrdinaryInstallationRequestV1
	id                 paircontrol.IdentityV1
	host               *ordinaryBasisHost
	original, selector *ordinaryInstallationControl
	pair               consensus.OrdinaryPairV1
	binding            paircontrol.PairBindingV1
	later              []func() bool // the steps after a clean native commit
	release            func()        // ends the protection of the header producer
	settled            bool
	out                OrdinaryInstallationOutcomeV1
}

// InstallOrdinaryMDBX creates one installation, commits its empty native pair, selects that pair once and returns it only after
// a fresh open shows exactly the selected record. A known commit with an error transfers nothing. A failure, panic or Goexit
// closes the owned Stores and releases the root unless one of their closes failed. A constructor without a Store leaves none.
func InstallOrdinaryMDBX(ctx context.Context, in *OrdinaryInstallationRequestV1) (installed *OrdinaryInstallationV1, out OrdinaryInstallationOutcomeV1) {
	r := &ordinaryInstaller{in: in, release: func() {}}
	if r.createRoot() {
		defer func() { installed, out = r.finish() }()
		r.admitted(func() { r.settled = r.prepare() && r.dispatch(ctx) && r.run() })
	}
	return nil, r.out
}

// kept records the first failure of a step: another owner's error unchanged, or a contradiction found here with its result.
func (r *ordinaryInstaller) kept(step string, err error, same bool) bool {
	if err == nil && !same {
		err, r.out.Result = errors.New("ordinary installation: an observed state differs from the required one"), consensus.OrdinaryPairInvariantV1
	}
	if err != nil {
		r.out.Step, r.out.Err = step, err
	}
	return err == nil
}

// createRoot runs the checks of the later owners that need no effect, then creates and locks the root before anything below it.
func (r *ordinaryInstaller) createRoot() bool {
	r.id = paircontrol.IdentityV1{DatabaseRoot: r.in.Root, Identity: policycontrol.Identity{InstallationID: r.in.InstallationID, ChainID: r.in.Genesis.ChainID, GenesisHash: r.in.Genesis.GenesisHash, Profile: policycontrol.ProfileV1}}
	_, location := paircontrol.EncodeDatabaseLocationV1(paircontrol.DatabaseLocationV1{Form: 1, Location: r.in.Root, DatabaseID: r.in.DatabaseID})
	_, headers := NewHeaderCandidateContext148V1(r.in.Candidates, r.in.Contexts, r.in.Incarnation, r.id.ChainID, r.id.GenesisHash)
	_, database := r.in.Database.Encode()
	err := cmp.Or(location, headers, database)
	if _, absent := policycontrol.Open("", r.id.Identity); err == nil && !errors.Is(absent, policycontrol.ErrMissingControl) {
		err = absent // Without a path a valid identity finds no policy.
	}
	if !r.kept("root", err, true) || !r.kept("root", makeDirectory(r.in.Root), true) {
		return false
	}
	r.host, _, err = newOrdinaryBasisHost(ordinaryBasisConfig{root: r.in.Root, installation: r.id.Identity, candidates: r.in.Candidates, contexts: r.in.Contexts, incarnation: r.in.Incarnation})
	return r.kept("root", err, true)
}

// makeDirectory creates one new directory and only then sets its mode, which the umask or the parent may have changed.
func makeDirectory(path string) error {
	err := os.Mkdir(path, 0o700)
	if err == nil {
		err = os.Chmod(path, 0o700)
	}
	return err
}

// admitted runs work under the one admission of the host, which only closes after an unsettled exit.
func (r *ordinaryInstaller) admitted(work func()) {
	d, err := r.host.admit(r.host.headers, func() (ordinaryBasisDisposition, error) {
		defer func() { r.host.failed = r.host.failed || !r.settled }()
		work()
		return ordinaryBasisEntered, nil
	})
	r.kept("root", err, d == ordinaryBasisEntered)
}

// finish hands a settled host over. Any other host is closed once, outside its admission.
func (r *ordinaryInstaller) finish() (*OrdinaryInstallationV1, OrdinaryInstallationOutcomeV1) {
	if r.settled {
		return &OrdinaryInstallationV1{host: r.host, selector: r.selector}, r.out
	}
	if r.out.Step == "" {
		r.out.Step, r.out.Result, r.out.Err = "pair", r.out.Pair.Result, cmp.Or(r.out.Err, r.out.Pair.Err)
	}
	_, r.out.Cleanup = r.host.close(r.host.headers)
	return nil, r.out
}

// prepare creates the policy, the selector and the database in this order and requires the first committed state of each control.
func (r *ordinaryInstaller) prepare() bool {
	policy, id := filepath.Join(r.in.Root, "policy"), r.id.Identity
	return r.kept("policy", r.host.openPolicy(func() (*policycontrol.Store, error) {
		if err := makeDirectory(policy); err != nil {
			return nil, err
		}
		return policycontrol.Create(policy, id, policycontrol.NewInstallationProof{Identity: id})
	}), true) && r.initialPolicy(r.host.policy.View()) &&
		r.openSelector("selector", &r.original, paircontrol.RecordV1{Identity: r.id, Selector: 1}, func(dir string, id paircontrol.IdentityV1) (*paircontrol.Store, error) {
			if err := makeDirectory(dir); err != nil {
				return nil, err
			}
			return paircontrol.CreateV1(dir, id, paircontrol.NewInstallationProofV1{Identity: id})
		}) &&
		r.kept("database", openOrdinaryBasisStore(r.host, &r.host.selected, func() (*mdbx.Store, error) {
			return mdbx.CreateTreeV1(filepath.Join(r.in.Root, "data"), r.in.Database, r.in.DatabaseID)
		}), true)
}

func (r *ordinaryInstaller) initialPolicy(view policycontrol.View, err error) bool {
	return r.kept("policy view", err, view.Identity == r.id.Identity && ordinaryBasisInitialView(&view))
}

// openSelector gives a returned Store to the host before it judges an error, then compares the complete record of that Store.
func (r *ordinaryInstaller) openSelector(step string, role **ordinaryInstallationControl, want paircontrol.RecordV1, open func(string, paircontrol.IdentityV1) (*paircontrol.Store, error)) bool {
	if !r.kept(step, openOrdinaryBasisStore(r.host, role, func() (*ordinaryInstallationControl, error) {
		store, err := open(filepath.Join(r.in.Root, "selector"), want.Identity)
		if store == nil {
			return nil, err
		}
		return &ordinaryInstallationControl{store: store}, err
	}), true) {
		return false
	}
	got, err := (*role).store.ObserveV1()
	return r.kept(step+" record", err, reflect.DeepEqual(got, want))
}

// dispatch lists the later steps, decides the static order on the created owners and then checks the root.
func (r *ordinaryInstaller) dispatch(ctx context.Context) bool {
	r.later = []func() bool{
		func() bool {
			return r.kept("inspect", r.host.checkRoot(), true) && r.inspectionKept(r.host.selected.Inspect())
		},
		func() bool {
			return r.kept("select", r.host.checkRoot(), true) && r.selectionKept(r.original.store.SelectFirstV1(ctx, r.id, r.binding))
		},
		func() bool { return r.kept("close", r.host.closeStore(r.original), true) },
		func() bool { // A fresh Store opens only after the clean close.
			want := paircontrol.RecordV1{Identity: r.id, Sequence: 1, Selector: 2, Selected: &r.binding}
			return r.openSelector("reopen", &r.selector, want, paircontrol.OpenV1)
		},
		func() bool { return r.kept("transfer", r.host.checkRoot(), true) },
	}
	r.pair = consensus.OrdinaryPairV1{
		Store: r.host.selected, Genesis: &r.in.Genesis, Kind: r.in.Kind, Profile: r.in.Profile, Reservations: r.in.Reservations,
		Establish: r.establishHeaders, Matches: r.matchesHeaders, OrdinaryPairOutcomeV1: &r.out.Pair,
	}
	if h := r.host.headers; h != nil { // An absent owner stays absent as an interface value.
		r.pair.Headers = h
	}
	return r.pair.AdmitV1() && r.rooted()
}

// rooted keeps the unchanged error of a failed root check as the primary one and sets the result of the refusal.
func (r *ordinaryInstaller) rooted() bool {
	r.out.Err, r.pair.Result = r.host.checkRoot(), ""
	if err := r.out.Err; errors.Is(err, errOrdinaryBasisRoot) || errors.Is(err, syscall.EXDEV) || errors.Is(err, os.ErrNotExist) {
		r.pair.Result = consensus.OrdinaryPairInvariantV1
	} else if err != nil {
		r.pair.Result = consensus.OrdinaryPairIOV1
	}
	return r.out.Err == nil
}

// run holds one own charge until the header guard and then the protection of the producer have ended, on an unwind too.
func (r *ordinaryInstaller) run() bool {
	r.pair.Err = r.in.Reservations.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		return account.WithGrowingReservationV1(func(charge func(uint64) error) error {
			defer func() { r.release() }()
			r.pair.InitializeV1(account, charge(ordinaryInstallationBytes), func() { // The first failure ends the later steps.
				_ = slices.ContainsFunc(r.later, func(step func() bool) bool { return !step() })
			})
			return r.pair.Err
		})
	})
	return r.pair.Result == consensus.OrdinaryPairAcceptedV1 && r.out.Step == ""
}

// establishHeaders publishes the received set on the header owner of the host and then checks the root again.
func (r *ordinaryInstaller) establishHeaders() bool {
	results := [HeaderContextConsumed148V1 + 1]string{
		HeaderContextUnavailable148V1: consensus.OrdinaryPairRecoveryV1, HeaderContextStale148V1: consensus.OrdinaryPairStaleV1, HeaderContextCapacity148V1: consensus.OrdinaryPairCapacityV1,
	}
	r.out.Publication, r.out.Decision = r.host.headers.establishInitialHeaders148(r.initialHeaders())
	switch d := r.out.Decision; {
	case d == HeaderContextDecision148V1{} && r.out.Publication.Changed:
		return r.rooted()
	case d == HeaderContextDecision148V1{Outcome: HeaderContextNoneligible148V1}:
		r.pair.Route = consensus.OrdinaryPairFullSelectionV1
	case d == hctxCandidate(HeaderCandidateMissingParent148V1):
		r.pair.Result = consensus.OrdinaryPairRecoveryV1
	default:
		r.pair.Result = cmp.Or(results[d.Outcome], consensus.OrdinaryPairInvariantV1)
	}
	return false
}

// initialHeaders protects the producer of a present observation and binds the protection to that same observation.
func (r *ordinaryInstaller) initialHeaders() initialHeaders148 {
	in, h := initialHeaders148{readErr: r.in.HeadersErr, genesis: r.in.Genesis, provenance: r.in.Provenance}, r.in.Headers
	if in.readErr != nil || h == nil || h.Producer == nil {
		return in
	}
	in.observation = &initialHeaderObservation148{source: h.Source, complete: h.Complete, received: h.Received, producer: r}
	protected, release := h.Producer.ProtectV1(h)
	if release != nil { // Another pointer than h protects no observation of this call.
		r.release, in.protection = release, &initialHeaderProtection148{owner: r.host.headers, observation: map[*OrdinaryHeaders148V1]*initialHeaderObservation148{h: in.observation}[protected]}
	}
	return in
}

// CurrentV1 asks the original producer about its own observation, from which the handed one was taken.
func (r *ordinaryInstaller) CurrentV1(*initialHeaderObservation148) (bool, error) {
	return r.in.Headers.Producer.CurrentV1(r.in.Headers)
}

// matchesHeaders binds an inventory to the publication and the received records, by now one chain with the last one as its tip.
func (r *ordinaryInstaller) matchesHeaders(inv *consensus.HeaderCandidateInventory148V1) bool {
	h := r.in.Headers
	return inv.Version == r.out.Publication.Version && len(inv.Headers) == len(h.Received) &&
		r.host.liveSource() == ordinaryBasisSource{incarnation: r.in.Incarnation, version: inv.Version, source: h.Source} &&
		slices.EqualFunc(inv.Tips, h.Received[max(len(h.Received)-1, 0):], func(tip [32]byte, last HeaderCandidateRecord148V1) bool { return tip == last.Hash }) &&
		!slices.ContainsFunc(h.Received, func(record HeaderCandidateRecord148V1) bool { return !slices.Contains(inv.Headers, record.Raw) })
}

// inspectionKept names the pair with the full observed native transaction as its historical stamp.
func (r *ordinaryInstaller) inspectionKept(sample mdbx.Inspection, err error) bool {
	r.binding = paircontrol.PairBindingV1{CurrentGeneration: 1, LagGeneration: 2, AuthoritySequence: sample.RecentTxnID}
	r.binding.Database = paircontrol.DatabaseLocationV1{Form: 2, Location: "data", DatabaseID: r.in.DatabaseID}
	return r.kept("inspect", err, true)
}

// selectionKept keeps the result of the selection and accepts only its clean NEW at sequence one.
func (r *ordinaryInstaller) selectionKept(result paircontrol.ResultV1, err error) bool {
	r.out.Selection = &result
	return r.kept("select", err, result == paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1})
}
