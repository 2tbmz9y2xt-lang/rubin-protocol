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
	"sync"
	"syscall"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/paircontrol"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/policycontrol"
)

// ordinaryInstallationBytes covers the selector owner, the policy state with its View and the live installation values.
const ordinaryInstallationBytes uint64 = 196_608 + ordinaryBasisJournalBytes + 8_192

// OrdinaryHeaderProducer148V1 owns the received-header source. ProtectV1 holds it unchanged until release, which runs once, and on
// an unwind on another goroutine. It returns the handed pointer for the protected observation, another for a detached read, or no release.
type OrdinaryHeaderProducer148V1 interface {
	ProtectV1(observation *OrdinaryHeaders148V1) (protected *OrdinaryHeaders148V1, release func())
	CurrentV1(observation *OrdinaryHeaders148V1) (bool, error) // while protected: false is stale, true with an error unavailable
}

// OrdinaryHeaders148V1 is one read of the source at one revision. Complete separates an empty set from missing evidence.
type OrdinaryHeaders148V1 struct {
	Source   [32]byte
	Revision uint64
	Complete bool
	// Any list above its share of the native grant is refused. A set that would be installed is refused for room above two records.
	Received []HeaderCandidateRecord148V1 // parents first
	Producer OrdinaryHeaderProducer148V1
}

// OrdinaryInstallationRequestV1 asks for one new root. Its parent stays protected and readable, what the values point to unchanged.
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
	Headers                    *OrdinaryHeaders148V1 // nil for an absent read
	HeadersErr                 error                 // of a failed read
	Reservations               *mdbx.OperationReservationOwner
}

// OrdinaryInstallationOutcomeV1 reports the reached results, none of which permits use.
type OrdinaryInstallationOutcomeV1 struct {
	Step, Result string // the failed step and its token, which is empty for an error of another owner outside the step pair
	Err, Cleanup error  // the unchanged primary error and that of the later closes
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

// ordinaryInstallationControl is one selector Store as a comparable closer. An absent Store stays nil.
type ordinaryInstallationControl paircontrol.Store

func (c *ordinaryInstallationControl) Close() error { return (*paircontrol.Store)(c).CloseV1() }

// ordinaryInstaller is one running installation. original stays bound after its close and selector is the reopened one.
type ordinaryInstaller struct {
	in                 *OrdinaryInstallationRequestV1
	id                 paircontrol.IdentityV1
	host               *ordinaryBasisHost
	original, selector *ordinaryInstallationControl
	pair               consensus.OrdinaryPairV1
	binding            paircontrol.PairBindingV1
	later              []func() bool // the steps after a clean native commit, of which the last ends the decision
	release            func()        // ends the taken header guard and then the protection of the header producer
	settled            bool
	out                OrdinaryInstallationOutcomeV1
}

// InstallOrdinaryMDBX returns an installation only after a fresh open shows exactly the pair that it committed and selected once.
// Otherwise, also on a panic or Goexit, it closes each Store that a constructor returned and releases the root if all closed.
// A request refused before the own charge, and a refused own charge, create nothing. A later one may leave the new root behind.
func InstallOrdinaryMDBX(ctx context.Context, in OrdinaryInstallationRequestV1) (installed *OrdinaryInstallationV1, out OrdinaryInstallationOutcomeV1) {
	r := &ordinaryInstaller{in: &in, release: func() {}}
	defer func() { installed, out = r.finish() }()
	if r.valid() {
		r.install(func(account *mdbx.OperationAccount) bool { return r.prepare(ctx) && r.run(account) })
	}
	return nil, r.out
}

// install holds one own charge from before the creation of the root until the end of its admission, on an unwind too.
func (r *ordinaryInstaller) install(work func(*mdbx.OperationAccount) bool) {
	refused := r.in.Reservations.WithOperation(mdbx.LaneOperation, func(account *mdbx.OperationAccount) error {
		return account.WithReservation(ordinaryInstallationBytes, func() error {
			if r.kept("root", makeDirectory(r.in.Root), true) && r.lockRoot() {
				r.admitted(func() { r.settled = work(account) && r.kept("handoff", r.host.checkRoot(), true) }) // the release may have changed the root
			}
			return nil
		})
	})
	if refused != nil { // An admitted owner refuses only for its capacity.
		r.pair.Result, r.pair.Err = consensus.ImageCompleteResultStorageCapacityV1, refused
	}
}

// kept records the first failure of a step: another owner's error unchanged, or a contradiction found here with its result.
func (r *ordinaryInstaller) kept(step string, err error, same bool) bool {
	if err == nil && !same {
		err, r.out.Result = errors.New("ordinary installation: an observed state differs from the required one"), consensus.ImageCompleteResultLocalInvariantV1
	}
	if err != nil {
		r.out.Step, r.out.Err = step, err
	}
	return err == nil
}

// valid judges the request before the own charge and routes a replay intent. The native step judges the received headers, the provenance and whether the publication is the approved one.
func (r *ordinaryInstaller) valid() bool {
	id := policycontrol.Identity{InstallationID: r.in.InstallationID, ChainID: r.in.Genesis.ChainID, GenesisHash: r.in.Genesis.GenesisHash, Profile: policycontrol.ProfileV1}
	r.id = paircontrol.IdentityV1{DatabaseRoot: r.in.Root, Identity: id}
	_, location := paircontrol.EncodeDatabaseLocationV1(paircontrol.DatabaseLocationV1{Form: 1, Location: r.in.Root, DatabaseID: r.in.DatabaseID})
	_, headers := NewHeaderCandidateContext148V1(r.in.Candidates, r.in.Contexts, r.in.Incarnation, r.id.ChainID, r.id.GenesisHash)
	_, database := r.in.Database.Encode()
	err := cmp.Or(location, headers, database)
	if err == nil && r.in.InstallationID == ([32]byte{}) {
		err = policycontrol.ErrRefused
	}
	r.pair = consensus.OrdinaryPairV1{
		Genesis: &r.in.Genesis, Kind: r.in.Kind, Profile: r.in.Profile, Reservations: r.in.Reservations,
		Establish: func(allowance uint64) bool { return r.establishHeaders(allowance) && r.rooted() }, Bind: r.bindHeaders, OrdinaryPairOutcomeV1: &r.out.Pair,
	}
	return r.kept("root", err, true) && r.pair.AdmitV1()
}

func (r *ordinaryInstaller) lockRoot() bool {
	host, _, err := newOrdinaryBasisHost(ordinaryBasisConfig{root: r.in.Root, installation: r.id.Identity, candidates: r.in.Candidates, contexts: r.in.Contexts, incarnation: r.in.Incarnation})
	r.host = host
	return r.kept("root", err, true)
}

// makeDirectory creates one new directory and only then sets its mode, which the umask or the parent may have changed.
func makeDirectory(path string) error {
	mode := os.FileMode(0o700)
	if err := os.Mkdir(path, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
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

func (r *ordinaryInstaller) finish() (*OrdinaryInstallationV1, OrdinaryInstallationOutcomeV1) {
	if r.settled {
		return &OrdinaryInstallationV1{host: r.host, selector: r.selector}, r.out
	}
	if r.out.Step == "" {
		r.out.Step, r.out.Result, r.out.Err = "pair", r.out.Pair.Result, cmp.Or(r.out.Err, r.out.Pair.Err)
	}
	if r.host != nil {
		_, r.out.Cleanup = r.host.close(r.host.headers)
	}
	return nil, r.out
}

func (r *ordinaryInstaller) prepare(ctx context.Context) bool {
	r.later = []func() bool{
		func() bool {
			return r.kept("inspect", r.host.checkRoot(), true) && r.inspectionKept(r.host.selected.Inspect())
		},
		func() bool {
			return r.kept("select", r.host.checkRoot(), true) && r.selectionKept((*paircontrol.Store)(r.original).SelectFirstV1(ctx, r.id, r.binding))
		},
		func() bool { return r.kept("close", r.host.closeStore(r.original), true) },
		func() bool { // A fresh Store opens only after the clean close.
			want := paircontrol.RecordV1{Identity: r.id, Sequence: 1, Selector: 2, Selected: &r.binding}
			return r.openSelector("reopen", &r.selector, want, paircontrol.OpenV1)
		},
		func() bool { return r.kept("decision", r.host.checkRoot(), true) },
	}
	r.pair.Headers = r.host.headers
	return r.kept("policy", makeDirectory(filepath.Join(r.in.Root, "policy")), true) &&
		r.kept("selector", makeDirectory(filepath.Join(r.in.Root, "selector")), true) &&
		r.kept("policy", r.host.openPolicy(func() (*policycontrol.Store, error) {
			return policycontrol.Create(filepath.Join(r.in.Root, "policy"), r.id.Identity, policycontrol.NewInstallationProof{Identity: r.id.Identity})
		}), true) && r.initialPolicy(r.host.policy.View()) &&
		r.openSelector("selector", &r.original, paircontrol.RecordV1{Identity: r.id, Selector: 1}, func(dir string, id paircontrol.IdentityV1) (*paircontrol.Store, error) {
			return paircontrol.CreateV1(dir, id, paircontrol.NewInstallationProofV1{Identity: id})
		}) &&
		r.kept("database", openOrdinaryBasisStore(r.host, &r.host.selected, func() (*mdbx.Store, error) {
			return mdbx.CreateTreeV1(filepath.Join(r.in.Root, "data"), r.in.Database, r.in.DatabaseID)
		}), true)
}

func (r *ordinaryInstaller) initialPolicy(view policycontrol.View, err error) bool {
	return r.kept("policy view", err, view.Identity == r.id.Identity && ordinaryBasisInitialView(&view))
}

func (r *ordinaryInstaller) openSelector(step string, role **ordinaryInstallationControl, want paircontrol.RecordV1, open func(string, paircontrol.IdentityV1) (*paircontrol.Store, error)) bool {
	if !r.kept(step, openOrdinaryBasisStore(r.host, role, func() (*ordinaryInstallationControl, error) {
		store, err := open(filepath.Join(r.in.Root, "selector"), want.Identity)
		return (*ordinaryInstallationControl)(store), err
	}), true) {
		return false
	}
	got, err := (*paircontrol.Store)(*role).ObserveV1()
	return r.kept(step+" record", err, reflect.DeepEqual(got, want))
}

func (r *ordinaryInstaller) rooted() bool {
	r.out.Err, r.pair.Result = r.host.checkRoot(), ""
	if err := r.out.Err; errors.Is(err, errOrdinaryBasisRoot) || errors.Is(err, syscall.EXDEV) || errors.Is(err, os.ErrNotExist) {
		r.pair.Result = consensus.ImageCompleteResultLocalInvariantV1
	} else if err != nil {
		r.pair.Result = consensus.ImageCompleteResultStorageIOV1
	}
	return r.out.Err == nil
}

// run makes the names of the root, its directories and the database file durable, then runs the native call and, after its clean
// commit, the later steps in order until one fails. Then it ends the header guard and the protection of the producer in this order.
// On an unwind both end on a goroutine of their own, so that no second exit replaces the first.
func (r *ordinaryInstaller) run(account *mdbx.OperationAccount) bool {
	defer func() {
		var left sync.WaitGroup
		left.Go(func() {
			defer func() { _ = recover() }()
			r.release()
		})
		left.Wait()
	}()
	if r.kept("names", syncDir(filepath.Dir(r.in.Root)), true) &&
		r.kept("names", syncDir(r.in.Root), true) &&
		r.kept("names", syncDir(filepath.Join(r.in.Root, "data")), true) && r.rooted() {
		r.pair.InitializeV1(r.host.selected, account)
	}
	settled := r.pair.Result == consensus.OrdinaryPairAcceptedV1
	for i := 0; settled && i < len(r.later); i++ {
		settled = r.later[i]()
	}
	release := r.release
	r.release = func() {}
	release()
	return settled
}

func (r *ordinaryInstaller) establishHeaders(allowance uint64) bool {
	results := [HeaderContextConsumed148V1 + 1]string{
		HeaderContextUnavailable148V1: consensus.ImageCompleteResultRecoveryArtifactV1, HeaderContextStale148V1: consensus.ImageCompleteResultStaleLocalPlanV1, HeaderContextCapacity148V1: consensus.ImageCompleteResultStorageCapacityV1,
	}
	in := r.initialHeaders()
	if in.checkInitialEvidence148() == (HeaderContextDecision148V1{}) && uint64(cap(in.observation.received))*uint64(reflect.TypeFor[HeaderCandidateRecord148V1]().Size()) > allowance {
		r.pair.Result = consensus.ImageCompleteResultStorageCapacityV1
		return false
	}
	r.out.Publication, r.out.Decision = r.host.headers.establishInitialHeaders148(in)
	switch d := r.out.Decision; {
	case d == HeaderContextDecision148V1{} && r.out.Publication.Changed:
		return true
	case d == HeaderContextDecision148V1{Outcome: HeaderContextNoneligible148V1}:
		r.pair.Route = consensus.OrdinaryPairFullSelectionV1
	case d == hctxCandidate(HeaderCandidateMissingParent148V1):
		r.pair.Result = consensus.ImageCompleteResultRecoveryArtifactV1
	default:
		r.pair.Result = cmp.Or(results[d.Outcome], consensus.ImageCompleteResultLocalInvariantV1)
	}
	return false
}

func (r *ordinaryInstaller) initialHeaders() initialHeaders148 {
	in, h := initialHeaders148{readErr: r.in.HeadersErr, genesis: r.in.Genesis, provenance: r.in.Provenance}, r.in.Headers
	if in.readErr != nil || h == nil || h.Producer == nil {
		return in
	}
	in.observation = &initialHeaderObservation148{source: h.Source, complete: h.Complete, received: h.Received, producer: r}
	protected, release := h.Producer.ProtectV1(h)
	if release != nil {
		r.release, in.protection = release, &initialHeaderProtection148{owner: r.host.headers}
	}
	if release != nil && protected == h {
		in.protection.observation = in.observation
	}
	return in
}

func (r *ordinaryInstaller) CurrentV1(*initialHeaderObservation148) (bool, error) {
	return r.in.Headers.Producer.CurrentV1(r.in.Headers)
}

// bindHeaders binds an inventory to the publication and the received records, by now one chain with the last one as its tip. It then
// takes the header guard of that version. Current or not, the release ends it before the protection of the producer.
func (r *ordinaryInstaller) bindHeaders(inv *consensus.HeaderCandidateInventory148V1) (held int, result string) {
	h := r.in.Headers
	if inv.Version != r.out.Publication.Version || len(inv.Headers) != len(h.Received) ||
		r.host.liveSource() != (ordinaryBasisSource{incarnation: r.in.Incarnation, version: inv.Version, source: h.Source}) ||
		!slices.EqualFunc(inv.Tips, h.Received[max(len(h.Received)-1, 0):], func(tip [32]byte, last HeaderCandidateRecord148V1) bool { return tip == last.Hash }) ||
		slices.ContainsFunc(h.Received, func(record HeaderCandidateRecord148V1) bool { return !slices.Contains(inv.Headers, record.Raw) }) {
		return 0, consensus.ImageCompleteResultLocalInvariantV1
	}
	current, guard := r.pair.Headers.ProtectV1(inv.Version)
	if guard == nil {
		return 0, consensus.ImageCompleteResultLocalInvariantV1
	}
	producer := r.release
	r.release = func() {
		defer producer()
		guard()
	}
	if !current {
		return 0, consensus.ImageCompleteResultStaleLocalPlanV1
	}
	return cap(h.Received), ""
}

func (r *ordinaryInstaller) inspectionKept(sample mdbx.Inspection, err error) bool {
	r.binding = paircontrol.PairBindingV1{CurrentGeneration: 1, LagGeneration: 2, AuthoritySequence: sample.RecentTxnID} // a historical stamp
	r.binding.Database = paircontrol.DatabaseLocationV1{Form: 2, Location: "data", DatabaseID: r.in.DatabaseID}
	return r.kept("inspect", err, true)
}

func (r *ordinaryInstaller) selectionKept(result paircontrol.ResultV1, err error) bool {
	r.out.Selection = &result
	return r.kept("select", err, result == paircontrol.ResultV1{Truth: paircontrol.NEWV1, Sequence: 1})
}
