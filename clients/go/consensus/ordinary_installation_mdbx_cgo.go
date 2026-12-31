//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"cmp"
	"errors"
	"slices"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

// OrdinaryPairKindV1 is the closed request kind of a first pair. An image request is refused like an unknown kind.
type OrdinaryPairKindV1 uint8

const (
	OrdinaryPairOrdinaryV1 OrdinaryPairKindV1 = iota + 1
	OrdinaryPairReplayIntentV1
	OrdinaryPairReplayRouteV1    = "replay intent"  // a route names a decision of the full selection owner, no failure
	OrdinaryPairFullSelectionV1  = "full selection" // of a complete received set, which is not published
	OrdinaryPairPositiveTargetV1 = "positive target"
	OrdinaryPairAcceptedV1       = "ACCEPTED" // the native step only
	OrdinaryPairInvariantV1      = selectedSideInvariant
	OrdinaryPairRecoveryV1       = replayEntryRecovery
	OrdinaryPairCapacityV1       = selectedSideCapacity
	OrdinaryPairStaleV1          = replayEntryStale
	OrdinaryPairIOV1             = "LOCAL_RESOURCE_UNAVAILABLE(storage_io)"
)

// OrdinaryPairOutcomeV1 is the native tuple with its projection.
type OrdinaryPairOutcomeV1 struct {
	Truth         mdbx.CommitTruth
	Stage         mdbx.UpdateStage // zero while the native owner was not called
	Index         int
	Handed        bool
	Result, Route string
	Target        mdbx.RecoveryTargetV1 // set with OrdinaryPairPositiveTargetV1
	Err           error                 // unchanged, but nil for a lone stop. ErrTreePairAlreadyPresentV1 has no Result or Route
}

// OrdinaryPairV1 is one first pair on Store. Genesis, both functions and the outcome are set, and the functions run in the callback.
type OrdinaryPairV1 struct {
	Store        *mdbx.Store
	Genesis      *PublishedGenesisContextV1
	Kind         OrdinaryPairKindV1
	Profile      mdbx.StorageProfileV1
	Headers      HeaderCandidateView148V1
	Reservations *mdbx.OperationReservationOwner
	Establish    func(allowance uint64) bool                                // publishes a source within the inventory allowance on Headers, or sets Result or Route and returns false
	Matches      func(*HeaderCandidateInventory148V1) (held int, same bool) // the capacity of the received list and whether an inventory is exactly that publication
	*OrdinaryPairOutcomeV1
	entry replayEntryCall
}

// AdmitV1 refuses the first static fault before any use of an owner, then routes a replay intent.
func (p *OrdinaryPairV1) AdmitV1() bool {
	p.Truth, p.Index, p.Err = mdbx.CommitTruthOld, -1, p.staticV1()
	if p.Err != nil {
		p.Result = selectedSideInvariant
	} else if p.Kind == OrdinaryPairReplayIntentV1 {
		p.Route = OrdinaryPairReplayRouteV1
	}
	return p.Err == nil && p.Route == ""
}

// staticV1 checks the Store, the genesis context, the kind, the profile and the two remaining owners in this order.
func (p *OrdinaryPairV1) staticV1() error {
	return cmp.Or(
		ordinaryPairFaultV1(p.Store == nil, "nil ordinary installation Store"),
		replayEntryContext148(*p.Genesis),
		ordinaryPairFaultV1(p.Kind != OrdinaryPairOrdinaryV1 && p.Kind != OrdinaryPairReplayIntentV1, "unsupported ordinary installation request kind"),
		ordinaryPairFaultV1(p.Profile != mdbx.StorageProfilePrunedV1 && p.Profile != mdbx.StorageProfileArchiveV1, "invalid ordinary installation storage profile"),
		ordinaryPairFaultV1(p.Headers == nil || !initial148FirstGenesisOwnerV1(p.Reservations), "missing ordinary installation header view or reservation owner"),
	)
}

func ordinaryPairFaultV1(fault bool, message string) error {
	if fault {
		return errors.New(message)
	}
	return nil
}

// InitializeV1 creates the pair once (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.6). A proved absence returns a set refused unchanged.
func (p *OrdinaryPairV1) InitializeV1(account *mdbx.OperationAccount, refused error, settle func()) {
	p.entry.sentinel = errors.New("ordinary pair decision")
	defer p.entry.runRelease()
	qualify := p.qualifyV1
	if refused != nil {
		qualify = func(*mdbx.Reader, uint64) error { return refused }
	}
	p.Truth, p.Stage, p.Index, p.Handed, p.Err = p.Store.InitializeTreePairV1(account, p.Profile, p.Genesis.ChainID, p.Genesis.GenesisHash, qualify)
	p.projectV1()
	if p.Result == OrdinaryPairAcceptedV1 {
		settle() // under the header guard
	}
}

func (p *OrdinaryPairV1) stopV1(result string) error {
	p.entry.result = result
	return p.entry.sentinel
}

// qualifyV1 passes a published, complete and guarded set. Its inventory and walk end before the native plan is built.
func (p *OrdinaryPairV1) qualifyV1(reader *mdbx.Reader, funded uint64) error {
	if !p.Establish(replayInvLimit148(funded)) {
		return p.stopV1(p.Result)
	}
	inv, result := replayEntryInventory148(p.Headers, replayInvLimit148(funded))
	if result != "" {
		return p.stopV1(result)
	}
	held, same := p.Matches(&inv)
	if !same {
		return p.stopV1(selectedSideInvariant)
	}
	current, release := p.Headers.ProtectV1(inv.Version)
	if release == nil {
		return p.stopV1(selectedSideInvariant)
	}
	p.entry.release = release
	if !current {
		return p.stopV1(replayEntryStale)
	}
	return p.chooseV1(reader, inv, held)
}

// chooseV1 walks the empty index of generation 1 to its end and passes only the empty set or the valid published genesis alone, held in a list that the own charge covers.
func (p *OrdinaryPairV1) chooseV1(reader *mdbx.Reader, inv HeaderCandidateInventory148V1, held int) error {
	q := newReplayQualifier148(*p.Genesis, inv, nil)
	if _, err := q.walk(reader, 1, &p.entry.step); err != nil {
		return err
	}
	target, positive, result := q.selectTarget()
	switch {
	case result != "":
		return p.stopV1(result)
	case positive:
		p.Target, p.Route = target, OrdinaryPairPositiveTargetV1
		return p.stopV1("")
	case q.badFrom == 0 || len(q.nodes) != len(q.tips) || slices.ContainsFunc(q.nodes, func(n replayNode) bool { return n.hash != q.genesis.GenesisHash }):
		return p.stopV1(selectedSideInvariant)
	case held > 2: // The own charge covers two received records after the native call.
		return p.stopV1(selectedSideCapacity)
	}
	return nil
}

// projectV1 decides the native result by stage. Only a lone stop of this call leaves Err.
func (p *OrdinaryPairV1) projectV1() {
	p.entry.planned = p.Handed
	switch {
	case p.crossedV1():
		p.Result = cmp.Or(archiveSelectedSideCrossed(selectedSideOutcome{Truth: p.Truth, Stage: p.Stage, Err: p.Err}).Result, OrdinaryPairAcceptedV1)
	case p.Truth != mdbx.CommitTruthOld || p.Stage == mdbx.UpdateStageCommitMayHaveCrossed:
		p.Result = selectedSideInvariant
	case p.Stage == mdbx.UpdateStageWriteStartedDefinitelyPrecommit:
		p.Result = replayEntryPrecommit(replayEntryCauses(p.Err, &replayEntryCall{}))
	case any(p.Err) == any(p.entry.sentinel):
		p.Result, p.Err = p.entry.result, nil
	default:
		p.Result = p.causesV1()
	}
}

// crossedV1 reports a crossing of the handed plan that is a clean NEW or names its error.
func (p *OrdinaryPairV1) crossedV1() bool {
	return p.Stage == mdbx.UpdateStageCommitMayHaveCrossed && p.Handed && p.Index == -1 && (p.Err != nil || p.Truth == mdbx.CommitTruthNew)
}

// causesV1 gives the exact capacity refusal of the account and a present pair their own results before the cause priority.
func (p *OrdinaryPairV1) causesV1() string {
	parts := genesisMDBXCauses(p.Err)
	for i, part := range parts {
		if mdbx.IsOperationReservationCapacity(part) {
			parts[i] = &selectedSideFailure{result: selectedSideCapacity}
		} else if any(part) == any(mdbx.ErrTreePairAlreadyPresentV1) {
			parts[i] = &selectedSideFailure{}
		}
	}
	return replayEntryCauses(errors.Join(parts...), &p.entry)
}
