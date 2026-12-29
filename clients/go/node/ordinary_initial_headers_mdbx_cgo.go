//go:build cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"bytes"
	"math"
	"math/big"
	"slices"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

// initialWorkBytes148 is the width of a cumulative chainwork value, 320 bits (RUBIN_COMPACT_BLOCKS.md Section 1.2).
const initialWorkBytes148 = 40

// initialHeaderCurrency148 is the source of a read. CurrentV1 answers true only while no later revision of the source
// exists and the source ID, the completeness and the ordered records of the handed observation are the source's complete
// state. It compares the count first and then at most its own records, Work by value.
type initialHeaderCurrency148 interface {
	CurrentV1(observation *initialHeaderObservation148) (bool, error)
}

// initialHeaderObservation148 is one read of one received-header source. complete distinguishes a positively empty
// set from missing evidence, and producer is the source that answers for this observation. received lists parents first.
type initialHeaderObservation148 struct {
	source   [32]byte
	complete bool
	received []HeaderCandidateRecord148V1
	producer initialHeaderCurrency148
}

// initialHeaderProtection148 names the owner and the one observation whose source the caller holds against change,
// from before the call through its own last use of the result.
type initialHeaderProtection148 struct {
	owner       *HeaderCandidateOwner148V1
	observation *initialHeaderObservation148
}

// initialHeaders148 is the input of one establishment. readErr is the failure of the source read, genesis the
// qualified publication with its identity, and provenance the protected tag of that publication. The caller keeps the
// observation, its records, their Work values and the published bytes unchanged until the call returns. The entry reads
// records, Work values and published bytes only after the currency call. An accepted record is kept as a value with its
// own copy of Work.
type initialHeaders148 struct {
	readErr     error
	observation *initialHeaderObservation148
	protection  *initialHeaderProtection148
	genesis     consensus.PublishedGenesisContextV1
	provenance  [32]byte
}

// establishInitialHeaders148 establishes a fresh owner from the complete received set: empty, the published genesis
// header, one direct child of it, or both (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8). It refuses in the order owner,
// evidence, binding, currency, identity, publication, source ID, record count, record rules, attachment, parents, shape,
// Work width, context, facts and ceilings, with the zero publication and no change of the owner. Noneligible means that
// the complete set needs full selection. A header rule that a received record fails returns Inconsistent without a
// mismatch number, because the record comes from this node's own source. The call waits for the guards of this owner, so
// its own goroutine holds none. The currency call runs at most once, without the owner mutex or a guard.
func (o *HeaderCandidateOwner148V1) establishInitialHeaders148(in initialHeaders148) (HeaderCandidatePublication148V1, HeaderContextDecision148V1) {
	if d := o.checkInitialOwner148(); d.Outcome != HeaderContextOK148V1 {
		return HeaderCandidatePublication148V1{}, d
	}
	if d := in.checkInitialEvidence148(); d.Outcome != HeaderContextOK148V1 {
		return HeaderCandidatePublication148V1{}, d
	}
	if in.protection.owner != o || in.protection.observation != in.observation {
		return HeaderCandidatePublication148V1{}, hctxDecision(HeaderContextInconsistent148V1)
	}
	observed := *in.observation
	current, cause := observed.producer.CurrentV1(in.observation)
	if len(observed.received) == 0 {
		return o.establishInitialEmpty148(in, observed.source, current, cause)
	}
	return o.establishInitialReceived148(in, observed, current, cause)
}

// checkInitialOwner148 is the owner gate before any input is interpreted.
func (o *HeaderCandidateOwner148V1) checkInitialOwner148() HeaderContextDecision148V1 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return hctxCandidate(o.gate(false))
}

// checkInitialEvidence148 returns the read failure unchanged, then refuses an absent part of the evidence.
func (in *initialHeaders148) checkInitialEvidence148() HeaderContextDecision148V1 {
	if in.readErr != nil {
		return HeaderContextDecision148V1{Outcome: HeaderContextUnavailable148V1, Cause: in.readErr}
	}
	if in.observation == nil || in.protection == nil {
		return hctxDecision(HeaderContextUnavailable148V1)
	}
	if in.observation.producer == nil || !in.observation.complete {
		return hctxDecision(HeaderContextUnavailable148V1)
	}
	return HeaderContextDecision148V1{}
}

// initialCurrency148 rechecks the owner before it reads the producer's answer; a refusal keeps the producer's error.
// mu is held.
func (o *HeaderCandidateOwner148V1) initialCurrency148(current bool, cause error) HeaderContextDecision148V1 {
	d := hctxCandidate(o.gate(false))
	d.Cause = cause
	switch {
	case d.Outcome != HeaderContextOK148V1:
	case !current:
		d.Outcome = HeaderContextStale148V1
	case cause != nil:
		d.Outcome = HeaderContextUnavailable148V1
	}
	return d
}

// checkInitialBasis148 decides the owner gate, the currency, the identity and the publication in that order; mu is held.
func (o *HeaderCandidateOwner148V1) checkInitialBasis148(in *initialHeaders148, current bool, cause error) HeaderContextDecision148V1 {
	if d := o.initialCurrency148(current, cause); d.Outcome != HeaderContextOK148V1 {
		return d
	}
	if d := o.checkInitialIdentity148(in.genesis.ChainID, in.genesis.GenesisHash); d.Outcome != HeaderContextOK148V1 {
		return d
	}
	return in.checkInitialPublication148()
}

// checkInitialIdentity148 compares the supplied pair, chain first, and then the pair bound by an attached context with
// the approved pair. An owner without a context binds no pair; mu is held.
func (o *HeaderCandidateOwner148V1) checkInitialIdentity148(chainID, genesisHash [32]byte) HeaderContextDecision148V1 {
	chain, hash := decodeHexToBytes32(initial148GenesisChainIDHex), decodeHexToBytes32(initial148GenesisBlockHashHex)
	if err := validateGenesisIdentityPair(chainID, genesisHash, chain, hash); err != nil {
		return HeaderContextDecision148V1{Outcome: HeaderContextInconsistent148V1, Cause: err}
	}
	if s := o.context; s != nil && (s.network != chain || s.genesis != hash) {
		return hctxDecision(HeaderContextInconsistent148V1)
	}
	return HeaderContextDecision148V1{}
}

// checkInitialPublication148 compares the complete publication with the approved bytes and requires its provenance.
func (in *initialHeaders148) checkInitialPublication148() HeaderContextDecision148V1 {
	if in.genesis.Published == nil {
		return hctxDecision(HeaderContextUnavailable148V1)
	}
	if !bytes.Equal(in.genesis.Published, decodeHexToBytesExact(initial148GenesisBlockHex, 298)) {
		return hctxDecision(HeaderContextInconsistent148V1)
	}
	if in.provenance == ([32]byte{}) {
		return hctxDecision(HeaderContextInconsistent148V1)
	}
	return HeaderContextDecision148V1{}
}

// establishInitialEmpty148 publishes the positively empty set through EstablishV1, which takes the mutex itself.
func (o *HeaderCandidateOwner148V1) establishInitialEmpty148(in initialHeaders148, source [32]byte, current bool, cause error) (HeaderCandidatePublication148V1, HeaderContextDecision148V1) {
	o.mu.Lock()
	d := o.checkInitialBasis148(&in, current, cause)
	o.mu.Unlock()
	if d.Outcome != HeaderContextOK148V1 {
		return HeaderCandidatePublication148V1{}, d
	}
	pub, out := o.EstablishV1(source, nil)
	return pub, hctxCandidate(out)
}

// establishInitialReceived148 qualifies and publishes a nonempty set under one mutex hold, released only while it
// waits for guards.
func (o *HeaderCandidateOwner148V1) establishInitialReceived148(in initialHeaders148, observed initialHeaderObservation148, current bool, cause error) (HeaderCandidatePublication148V1, HeaderContextDecision148V1) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if d := o.checkInitialBasis148(&in, current, cause); d.Outcome != HeaderContextOK148V1 {
		return HeaderCandidatePublication148V1{}, d
	}
	plan, d := o.planInitialReceived148(in, observed)
	if d.Outcome != HeaderContextOK148V1 {
		return HeaderCandidatePublication148V1{}, d
	}
	// CloseV1 also ends the wait, so the owner gate decides again after it.
	o.waitGuards()
	if out := o.gate(false); out != HeaderCandidateOK148V1 {
		return HeaderCandidatePublication148V1{}, hctxCandidate(out)
	}
	o.established = true
	return o.apply(&plan), HeaderContextDecision148V1{}
}

// planInitialReceived148 refuses a zero source ID and then a set above the record limit, which is a local ceiling. It
// applies the owner's record and conflict rules, qualifies the set against the published genesis in place of the
// received-parent rule, and reserves the publication; mu is held.
func (o *HeaderCandidateOwner148V1) planInitialReceived148(in initialHeaders148, observed initialHeaderObservation148) (hcPlan, HeaderContextDecision148V1) {
	if observed.source == ([32]byte{}) {
		return hcPlan{}, hctxCandidate(HeaderCandidateInvalid148V1)
	}
	if hcTooLong(o.limits.MaxTransitionHeaders, uint64(len(observed.received)), 0) {
		return hcPlan{}, hctxDecision(HeaderContextCapacity148V1)
	}
	x := &hcTx{o: o, t: HeaderCandidateTransition148V1{NewSource: observed.source, Additions: observed.received}, est: true}
	if out := initialSteps148(x.shape, x.stale, x.conflicts); out != HeaderCandidateOK148V1 {
		return hcPlan{}, hctxCandidate(out)
	}
	if d := in.qualifyInitialSet148(x); d.Outcome != HeaderContextOK148V1 {
		return hcPlan{}, d
	}
	plan, out := x.reserveInitial148()
	return plan, hctxCandidate(out)
}

// initialSteps148 returns the first refusal of the ordered steps.
func initialSteps148(steps ...func() HeaderCandidateOutcome148V1) HeaderCandidateOutcome148V1 {
	for _, step := range steps {
		if out := step(); out != HeaderCandidateOK148V1 {
			return out
		}
	}
	return HeaderCandidateOK148V1
}

// qualifyInitialSet148 decides attachment, parents, shape, Work width, header context and facts in that order, each
// over the complete set.
func (in *initialHeaders148) qualifyInitialSet148(x *hcTx) HeaderContextDecision148V1 {
	adds := x.t.Additions
	if slices.ContainsFunc(adds, in.assertsForeignParent148) {
		return hctxDecision(HeaderContextInconsistent148V1)
	}
	above, d := in.checkInitialParents148(x)
	if d.Outcome != HeaderContextOK148V1 {
		return d
	}
	if above > 1 {
		return hctxDecision(HeaderContextNoneligible148V1)
	}
	if slices.ContainsFunc(adds, func(r HeaderCandidateRecord148V1) bool { return hctxWidth(r.Work) > initialWorkBytes148 }) {
		return hctxDecision(HeaderContextCapacity148V1)
	}
	return in.checkInitialFacts148(adds)
}

// assertsForeignParent148 reports a record that claims a durable parent or carries another provenance than the
// publication's.
func (in *initialHeaders148) assertsForeignParent148(r HeaderCandidateRecord148V1) bool {
	return r.External || r.Provenance != in.provenance
}

// checkInitialParents148 matches a record without a parent to the published header and attaches every other record to
// the published genesis or to an earlier record. It returns the number of records above the genesis.
func (in *initialHeaders148) checkInitialParents148(x *hcTx) (int, HeaderContextDecision148V1) {
	above := 0
	for i := range x.t.Additions {
		a := &x.t.Additions[i]
		if a.Parent == ([32]byte{}) {
			if a.Raw != in.genesisHeader148() {
				return 0, hctxDecision(HeaderContextInconsistent148V1)
			}
			continue
		}
		if a.Parent != in.genesis.GenesisHash && !x.inWorking(a.Parent) {
			return 0, hctxCandidate(HeaderCandidateMissingParent148V1)
		}
		above++
	}
	return above, HeaderContextDecision148V1{}
}

// genesisHeader148 is the header of the already matched publication.
func (in *initialHeaders148) genesisHeader148() [148]byte {
	return [148]byte(in.genesis.Published[:148])
}

// checkInitialFacts148 derives each record from the published genesis and compares the received facts only after every
// derivation succeeded. A record above the genesis is its direct child here. A header rule that it fails is a fault of
// the stored record and not of an incoming one.
func (in *initialHeaders148) checkInitialFacts148(adds []HeaderCandidateRecord148V1) HeaderContextDecision148V1 {
	view := HeaderContextView148V1{Network: in.genesis.ChainID, Genesis: in.genesis.GenesisHash}
	if _, d := hctxSeedShape(view, in.genesisHeader148(), in.provenance); d.Outcome != HeaderContextOK148V1 {
		return d
	}
	genesis := hctxGenesis(view, in.genesisHeader148(), in.provenance)
	facts := make([]HeaderCandidateRecord148V1, 0, len(adds))
	for i := range adds {
		derived := genesis
		if adds[i].Parent != ([32]byte{}) {
			child, d := hctxExtend(genesis, adds[i].Raw, in.provenance, initialWorkBytes148)
			if d.Outcome == HeaderContextIncomingMismatch148V1 {
				d = hctxDecision(HeaderContextInconsistent148V1)
			}
			if d.Outcome != HeaderContextOK148V1 {
				return d
			}
			derived = child
		}
		facts = append(facts, hctxPublication(derived, false))
	}
	if !slices.EqualFunc(facts, adds, sameInitialFacts148) {
		return hctxDecision(HeaderContextInconsistent148V1)
	}
	return HeaderContextDecision148V1{}
}

// sameInitialFacts148 compares every field, Work by value.
func sameInitialFacts148(derived, received HeaderCandidateRecord148V1) bool {
	equalWork := derived.Work.Cmp(received.Work) == 0
	derived.Work, received.Work = nil, nil
	return equalWork && derived == received
}

// reserveInitial148 applies the owner's coverage, protection, version and capacity rules without replacement. The
// supplied Work is copied only for an accepted plan, so the caller's value cannot reach owner state; mu is held.
func (x *hcTx) reserveInitial148() (hcPlan, HeaderCandidateOutcome148V1) {
	if out := initialSteps148(x.coverage, x.protected); out != HeaderCandidateOK148V1 {
		return hcPlan{}, out
	}
	plan := x.build()
	if x.o.version.Load() == math.MaxUint64 {
		return hcPlan{}, HeaderCandidateVersionExhausted148V1
	}
	if _, ok := x.capacity(); !ok {
		return hcPlan{}, HeaderCandidateCapacity148V1
	}
	for i := range plan.adds {
		plan.adds[i].Work = new(big.Int).Set(plan.adds[i].Work)
	}
	return plan, HeaderCandidateOK148V1
}
