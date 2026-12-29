//go:build cgo && (darwin || linux) && (amd64 || arm64)

package node

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

const (
	initTime  = 1772020800
	initChain = "a0843219272b9068c0318fd1ba86c17ce1a119c69dbeb5d9f7d1a88dfeb4c039"
	initHash  = "f063746adc88e7f7b63edc754fc76ccc9db96f9e08f3a09697e125b453421f30"
)

type initRecords = []HeaderCandidateRecord148V1

// initSource is one received-header source with its own state. It refuses to advance while its protection names an
// observation. A set answer replaces the comparison with that state. handed is the observation of the last currency call.
type initSource struct {
	id       [32]byte
	complete bool
	received initRecords
	revision uint64
	held     *initialHeaderProtection148
	answer   func() (bool, error)
	calls    int
	handed   *initialHeaderObservation148
}

// initRead answers for observations of one captured revision.
type initRead struct {
	source   *initSource
	revision uint64
}

func (r *initRead) CurrentV1(observation *initialHeaderObservation148) (bool, error) {
	r.source.calls++
	r.source.handed = observation
	if r.source.answer != nil {
		return r.source.answer()
	}
	return r.source.revision == r.revision && r.source.holds(observation), nil
}

// holds compares the source ID, the completeness and the records of the observation with the source's own state, the
// count before the records.
func (s *initSource) holds(observation *initialHeaderObservation148) bool {
	return observation.source == s.id && observation.complete == s.complete &&
		slices.EqualFunc(observation.received, s.received, initSameRecord)
}

// initSameRecord compares Work by value and treats two absent values as equal.
func initSameRecord(a, b HeaderCandidateRecord148V1) bool {
	same := a.Work == b.Work
	if a.Work != nil && b.Work != nil {
		same = a.Work.Cmp(b.Work) == 0
	}
	a.Work, b.Work = nil, nil
	return same && a == b
}

// observe reads the state of the source.
func (s *initSource) observe() *initialHeaderObservation148 {
	return &initialHeaderObservation148{source: s.id, complete: s.complete, received: s.received, producer: &initRead{source: s, revision: s.revision}}
}

func (s *initSource) protect(o *HeaderCandidateOwner148V1, observation *initialHeaderObservation148) *initialHeaderProtection148 {
	s.held = &initialHeaderProtection148{owner: o, observation: observation}
	return s.held
}

func (s *initSource) advance(received initRecords) bool {
	if s.held != nil && s.held.observation != nil {
		return false
	}
	s.received = received
	s.revision++
	return true
}

func initRecord(raw [148]byte, height uint64, work int64) HeaderCandidateRecord148V1 {
	r := HeaderCandidateRecord148V1{Raw: raw, Hash: cxHash(raw), Height: height, Work: big.NewInt(work), Provenance: [32]byte{9}}
	copy(r.Parent[:], raw[4:36])
	return r
}

// initChild mines a record at height 1 with Work 2 on parent, after seconds later than the genesis.
func initChild(parent [32]byte, after uint64, target byte) HeaderCandidateRecord148V1 {
	return initRecord(cxMine(parent, initTime+after, cxTarget(target)), 1, 2)
}

// initHeaders holds the published genesis header, two children in one chain and a second direct child.
type initHeaders struct {
	genesis                 [32]byte
	root, child, grand, sib HeaderCandidateRecord148V1
}

func initSet() *initHeaders {
	h := &initHeaders{genesis: decodeHexToBytes32(initHash)}
	h.root = initRecord([148]byte(initPublished()[:148]), 0, 1)
	h.child = initChild(h.genesis, 1, 255)
	h.grand = initRecord(cxMine(h.child.Hash, initTime+2, cxTarget(255)), 2, 3)
	h.sib = initChild(h.genesis, 2, 255)
	return h
}

// wrongRoot is the genesis header with one changed nonce byte and its own hash.
func (h *initHeaders) wrongRoot() HeaderCandidateRecord148V1 {
	raw := h.root.Raw
	raw[140] ^= 1
	return initRecord(raw, 0, 1)
}

// orphan is a direct child whose parent hash differs from the genesis in one byte.
func (h *initHeaders) orphan() HeaderCandidateRecord148V1 {
	parent := h.genesis
	parent[0] ^= 1
	return initChild(parent, 1, 255)
}

// otherVersion is a direct child with a version that the genesis header does not have.
func (h *initHeaders) otherVersion() HeaderCandidateRecord148V1 {
	raw := h.child.Raw
	binary.LittleEndian.PutUint32(raw[:], binary.LittleEndian.Uint32(h.root.Raw[:])+1)
	return initMined(raw)
}

// otherState is a direct child whose state root has no zero byte.
func (h *initHeaders) otherState() HeaderCandidateRecord148V1 {
	raw := h.child.Raw
	for i := range raw[108:140] {
		raw[108+i] = byte(i + 1)
	}
	return initMined(raw)
}

// initMined gives the header of a direct child its own proof of work and its hash.
func initMined(raw [148]byte) HeaderCandidateRecord148V1 {
	for nonce := uint64(0); ; nonce++ {
		binary.LittleEndian.PutUint64(raw[140:], nonce)
		if consensus.Initial148PowCheck(raw[:], cxTarget(255)) == nil {
			return initRecord(raw, 1, 2)
		}
	}
}

func initPublished() []byte { return decodeHexToBytesExact(initial148GenesisBlockHex, 298) }

func initLimits() HeaderCandidateLimits148V1 {
	return HeaderCandidateLimits148V1{MaxTips: 4, MaxHeaders: 4, MaxRetainedBytes: 4096, MaxTransitionHeaders: 4, MaxSnapshotBytes: 4096, MaxLeases: 4}
}

// initUse is one owner with a protected current observation and the approved publication. kept is the input as the
// test supplied it at the last read of the source.
type initUse struct {
	owner  *HeaderCandidateOwner148V1
	source *initSource
	in     initialHeaders148
	kept   initHold
}

func initNew(t testing.TB, limits HeaderCandidateLimits148V1, received ...HeaderCandidateRecord148V1) *initUse {
	t.Helper()
	return initFor(hcNew(t, limits), received...)
}

// initFor gives an existing owner its own source with the received records.
func initFor(o *HeaderCandidateOwner148V1, received ...HeaderCandidateRecord148V1) *initUse {
	u := &initUse{owner: o, source: &initSource{id: [32]byte{8}, complete: true, received: received}}
	u.in.genesis = consensus.PublishedGenesisContextV1{ChainID: decodeHexToBytes32(initChain), GenesisHash: decodeHexToBytes32(initHash), Published: initPublished()}
	u.in.provenance = [32]byte{9}
	u.observe()
	return u
}

// observe takes a new read of the source and protects it for the owner.
func (u *initUse) observe() {
	u.in.observation = u.source.observe()
	u.in.protection = u.source.protect(u.owner, u.in.observation)
	u.kept = u.hold()
}

// initUnnamed gives the source itself the zero ID and reads it again.
func initUnnamed(u *initUse) {
	u.source.id = [32]byte{}
	u.observe()
}

// blind lets the source answer true without a look at the observation.
func (u *initUse) blind() {
	u.source.answer = func() (bool, error) { return true, nil }
}

// initIdentity names the caller's protection and observation, what they point to and the slices of the records and of the
// published bytes.
type initIdentity struct {
	protection       *initialHeaderProtection148
	owner            *HeaderCandidateOwner148V1
	protected        *initialHeaderObservation148
	observation      *initialHeaderObservation148
	source           [32]byte
	complete         bool
	producer         initialHeaderCurrency148
	first            *HeaderCandidateRecord148V1
	length, capacity int
	block            *byte
	size, room       int
}

// identity reads no record.
func (u *initUse) identity() initIdentity {
	id := initIdentity{protection: u.in.protection, observation: u.in.observation}
	id.block, id.size, id.room = unsafe.SliceData(u.in.genesis.Published), len(u.in.genesis.Published), cap(u.in.genesis.Published)
	if p := u.in.protection; p != nil {
		id.owner, id.protected = p.owner, p.observation
	}
	if o := u.in.observation; o != nil {
		id.source, id.complete, id.producer = o.source, o.complete, o.producer
		id.first, id.length, id.capacity = unsafe.SliceData(o.received), len(o.received), cap(o.received)
	}
	return id
}

// initHold is the identity with a copy of the published bytes and of the records, their Work pointers included, and with
// the Work values.
type initHold struct {
	identity  initIdentity
	published []byte
	records   initRecords
	works     []string
}

func (u *initUse) hold() initHold {
	h := initHold{identity: u.identity(), published: slices.Clone(u.in.genesis.Published)}
	if u.in.observation != nil {
		h.records = slices.Clone(u.in.observation.received)
		h.works = initWorks(u.in.observation.received)
	}
	return h
}

// same requires that the protection, the observation and the published bytes still hold what they held before, pointers
// by identity.
func (u *initUse) same(t *testing.T, label string, before initHold) {
	t.Helper()
	cxEqual(t, label+", identity", u.identity() == before.identity, true)
	now := u.hold()
	cxEqual(t, label+", published bytes", slices.Equal(now.published, before.published), true)
	cxEqual(t, label+", records and Work pointers", slices.Equal(now.records, before.records), true)
	cxEqual(t, label+", Work values", slices.Equal(now.works, before.works), true)
}

// held requires that the source still holds this protection and refuses an advance.
func (u *initUse) held(t *testing.T, label string) {
	t.Helper()
	cxEqual(t, label, u.source.held == u.in.protection && !u.source.advance(nil), true)
}

// used requires that the source is still held after the last use of the result and advances once the protection has ended.
func (u *initUse) used(t *testing.T) {
	t.Helper()
	u.held(t, "source held at the last use of the result")
	u.source.held = nil
	cxEqual(t, "source advanced after the protection", u.source.advance(nil), true)
}

// free requires that the call left the owner mutex free. The test uses it only while no goroutine works on the owner,
// so a held mutex fails here instead of blocking the next access.
func (u *initUse) free(t *testing.T) {
	t.Helper()
	if !u.owner.mu.TryLock() {
		t.Fatal("owner mutex still held")
	}
	u.owner.mu.Unlock()
}

// asked requires the number of currency calls and that the last one was handed the observation of this use itself.
func (u *initUse) asked(t *testing.T, calls int) {
	t.Helper()
	cxEqual(t, "currency calls", u.source.calls, calls)
	if calls != 0 {
		cxEqual(t, "observation handed to the source", u.source.handed == u.in.observation, true)
	}
}

// settled requires the currency calls and the unchanged input after a call.
func (u *initUse) settled(t *testing.T, calls int, before initHold) {
	t.Helper()
	u.asked(t, calls)
	u.same(t, "input after the call", before)
}

// inventory is the next inventory of the owner after a check that the mutex is free.
func (u *initUse) inventory(t *testing.T) consensus.HeaderCandidateInventory148V1 {
	t.Helper()
	u.free(t)
	return u.owner.Inventory148V1(4096)
}

type initResult struct {
	pub      HeaderCandidatePublication148V1
	decision HeaderContextDecision148V1
}

func (u *initUse) call() initResult {
	pub, d := u.owner.establishInitialHeaders148(u.in)
	return initResult{pub, d}
}

// initWant is a refusal without a mismatch number. message replaces cause for the genesis identity error; uncalled
// expects no currency call; closed expects the owner closed when the call returns. A nonzero rule is the number of the
// header rule that the last record fails.
type initWant struct {
	outcome, candidate, rule uint8
	cause                    error
	message                  string
	uncalled, closed         bool
}

func (w initWant) check(t *testing.T, got initResult) {
	t.Helper()
	if w.message != "" {
		cxEqual(t, "identity error", got.decision.Cause, error(&consensus.TxError{Code: consensus.BLOCK_ERR_LINKAGE_INVALID, Msg: w.message}))
		got.decision.Cause = nil
	}
	cxDecision(t, "refusal", got.decision, w.outcome, 0, w.candidate, w.cause)
	cxEqual(t, "refusal receipt", got.pub, HeaderCandidatePublication148V1{})
}

// refuse calls once and observes the decision, the receipt, the next inventory, the input and the owner.
func (u *initUse) refuse(t *testing.T, want initWant) {
	t.Helper()
	before := hcInnerOf(u.owner)
	before.closed = want.closed
	hold := u.hold()
	if want.rule != 0 {
		initFailedRule(t, hold.records[len(hold.records)-1], want.rule)
	}
	want.check(t, u.call())
	hcRefused(t, "next inventory", u.inventory(t), consensus.HeaderCandidateIncompleteV1, before.version)
	calls := 1
	if want.uncalled {
		calls = 0
	}
	u.settled(t, calls, hold)
	cxEqual(t, "owner unchanged", hcInnerOf(u.owner), before)
}

// initFailedRule derives the record from the published genesis and requires the number of the first rule that it fails.
func initFailedRule(t *testing.T, r HeaderCandidateRecord148V1, rule uint8) {
	t.Helper()
	view := HeaderContextView148V1{Network: decodeHexToBytes32(initChain), Genesis: decodeHexToBytes32(initHash)}
	genesis := hctxGenesis(view, [148]byte(initPublished()[:148]), [32]byte{9})
	_, d := hctxExtend(genesis, r.Raw, [32]byte{9}, 40)
	cxDecision(t, "derivation of the record", d, 6, rule, 0, nil)
}

// next requires that a new complete use of the owner is admitted after a refusal or an unwind. It supplies one child, or
// the empty set where the owner retains less than one record.
func (u *initUse) next(t *testing.T) {
	t.Helper()
	var received initRecords
	if u.owner.limits.MaxRetainedBytes >= 253 {
		received = initRecords{initSet().child}
	}
	use := initFor(u.owner, received...)
	var got initResult
	hcWithin(t, "next call", func() { got = use.call() })
	use.admitted(t, got, uint64(180*len(received)), received...)
}

func initWorks(received initRecords) []string {
	works := make([]string, 0, len(received))
	for _, r := range received {
		works = append(works, fmt.Sprint(r.Work))
	}
	return works
}

// initEstablished is the state of an owner that was established once with the set.
func initEstablished(set initRecords) hcInner {
	children := map[[32]byte]uint64{}
	for i := range set {
		children[set[i].Parent]++
	}
	return hcInner{
		version: 2, tips: uint64(min(len(set), 1)), headers: len(set), members: initMembers(set), kids: hcCounts(children),
		established: true, source: [32]byte{8},
	}
}

// admitted checks the receipt, then the immediate inventory, then the retained source and records, the hold of the source
// and the counters.
func (u *initUse) admitted(t *testing.T, got initResult, payload uint64, want ...HeaderCandidateRecord148V1) consensus.HeaderCandidateInventory148V1 {
	t.Helper()
	cxDecision(t, "admitted", got.decision, 0, 0, 0, nil)
	cxEqual(t, "receipt", got.pub, HeaderCandidatePublication148V1{Changed: true, Version: 2, Added: hcHashes(want...), Retired: [][32]byte{}})
	inv := u.inventory(t)
	cxEqual(t, "inventory version", inv.Version, uint64(2))
	hcInvExact(t, "inventory", inv, want[max(len(want)-1, 0):], want, payload)
	u.owner.mu.Lock()
	source := u.owner.source
	u.owner.mu.Unlock()
	cxEqual(t, "owner source", source, [32]byte{8})
	for i := range want {
		r, ok := u.owner.LookupV1(want[i].Hash)
		cxEqual(t, "record admitted", ok, true)
		cxEqual(t, "retained record", r, want[i])
	}
	u.used(t)
	u.settled(t, 1, u.kept)
	cxEqual(t, "owner members, charges, counters, guards, leases and prepared slot", hcInnerOf(u.owner), initEstablished(want))
	return inv
}

// initMembers renders records as hcInnerOf does, each with the charge of 252 fixed bytes and its Work width.
func initMembers(records initRecords) string {
	members := make([]string, 0, len(records))
	for _, r := range records {
		charge := 252 + (r.Work.BitLen()+7)/8
		members = append(members, fmt.Sprintf("%x|%x|%x|%d|%s|%x|%v|%d", r.Hash, r.Raw, r.Parent, r.Height, r.Work, r.Provenance, r.External, charge))
	}
	slices.Sort(members)
	return strings.Join(members, ",")
}

// TestOrdinaryInitialHeadersMDBX stops after a failed admission, whose blocked call would block the later groups too.
func TestOrdinaryInitialHeadersMDBX(t *testing.T) {
	for _, group := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"admitted", initAdmitted},
		{"owner", initOwnerFirst},
		{"evidence", initEvidence},
		{"currency", initCurrency},
		{"superseded", initSuperseded},
		{"altered", initAltered},
		{"genesis", initGenesisRefusals},
		{"bound", initBound},
		{"order", initOrder},
		{"records", initRecordRefusals},
		{"work", initWorkBounds},
		{"guard", initGuard},
		{"latched", initParkedLatch},
		{"rival", initRival},
		{"closing", initClosing},
		{"unwind", initUnwind},
		{"retention", initRetention},
		{"room", initRoom},
		{"aliasing", initAliasing},
	} {
		passed := t.Run(group.name, func(t *testing.T) {
			// The timer runs on the real clock, also while a bubble of the group blocks.
			watchdog := time.AfterFunc(2*time.Minute, func() {
				debug.SetTraceback("all")
				panic("group " + group.name + " is blocked")
			})
			defer watchdog.Stop()
			group.run(t)
		})
		if !passed && group.name == "admitted" {
			return
		}
	}
}

// initShape is one of the sets that the entry admits, with the payload of its inventory.
type initShape struct {
	name    string
	payload uint64
	set     func(*initHeaders) initRecords
}

func initShapes() []initShape {
	return []initShape{
		{"empty", 0, func(*initHeaders) initRecords { return nil }},
		{"genesis", 180, func(h *initHeaders) initRecords { return initRecords{h.root} }},
		{"child", 180, func(h *initHeaders) initRecords { return initRecords{h.child} }},
		{"genesis-child", 328, func(h *initHeaders) initRecords { return initRecords{h.root, h.child} }},
	}
}

func initAdmitted(t *testing.T) {
	for _, tc := range append(
		initShapes(),
		initShape{"child-latest-time", 180, func(h *initHeaders) initRecords { return initRecords{initChild(h.genesis, 7200, 255)} }},
		initShape{"child-other-version", 180, func(h *initHeaders) initRecords { return initRecords{h.otherVersion()} }},
		initShape{"child-other-state", 180, func(h *initHeaders) initRecords { return initRecords{h.otherState()} }},
		initShape{"child-spare-capacity", 180, func(h *initHeaders) initRecords { return append(make(initRecords, 0, 5), h.child) }},
	) {
		t.Run(tc.name, func(t *testing.T) {
			u, want := initNew(t, initLimits(), tc.set(initSet())...), tc.set(initSet())
			var got initResult
			hcWithin(t, "first call", func() { got = u.call() })
			u.admitted(t, got, tc.payload, want...)
			if len(want) != 0 {
				cxEqual(t, "ordinary establishment", hcEst(t, hcNew(t, initLimits()), [32]byte{8}, want), HeaderCandidateOutcome148V1(8))
			}
		})
	}
}

// initLatch prepares a source change on an owner at version two and reports its outcome as unknown.
func initLatch(t *testing.T, o *HeaderCandidateOwner148V1) {
	t.Helper()
	tr := hcTr(o, nil)
	tr.NewSource = [32]byte{10}
	cxEqual(t, "latch", hcPrepOK(t, o, tr).UnknownV1(), HeaderCandidateOutcome148V1(0))
	cxEqual(t, "latched version", o.VersionV1(), uint64(3))
}

// initOwnerFirst gives a nonfresh owner a later failure at the same time.
func initOwnerFirst(t *testing.T) {
	empty := func(t *testing.T, u *initUse) {
		pub, out := u.owner.EstablishV1([32]byte{8}, nil)
		cxEqual(t, "setup", out != 0 || pub.Version != 2, false)
	}
	t.Run("closed-read-failed", func(t *testing.T) {
		u := initNew(t, initLimits(), initSet().child)
		u.owner.CloseV1()
		u.in.readErr = errors.New("source read")
		u.refuse(t, initWant{outcome: 2, candidate: 1, uncalled: true, closed: true})
	})
	t.Run("latched-missing-observation", func(t *testing.T) {
		u := initNew(t, initLimits())
		empty(t, u)
		initLatch(t, u.owner)
		u.in.observation = nil
		u.refuse(t, initWant{outcome: 2, candidate: 2, uncalled: true})
	})
	t.Run("established-wrong-chain", func(t *testing.T) {
		u := initNew(t, initLimits())
		empty(t, u)
		u.in.genesis.ChainID[0] ^= 1
		before := hcInnerOf(u.owner)
		initWant{outcome: 2, candidate: 14}.check(t, u.call())
		inv := u.inventory(t)
		cxEqual(t, "inventory version", inv.Version, uint64(2))
		hcInvExact(t, "inventory", inv, nil, nil, 0)
		u.settled(t, 0, u.kept)
		cxEqual(t, "owner unchanged", hcInnerOf(u.owner), before)
	})
}

type initChange struct {
	name   string
	change func(*initUse)
	want   initWant
}

// initRunBoth applies each change to a complete empty set and to a set with one direct child.
func initRunBoth(t *testing.T, cases []initChange) {
	for _, tc := range cases {
		t.Run(tc.name+"-empty", func(t *testing.T) {
			u := initNew(t, initLimits())
			tc.change(u)
			u.refuse(t, tc.want)
			u.next(t)
		})
		t.Run(tc.name+"-child", func(t *testing.T) {
			u := initNew(t, initLimits(), initSet().child)
			tc.change(u)
			u.refuse(t, tc.want)
			u.next(t)
		})
	}
}

func initEvidence(t *testing.T) {
	failed := fmt.Errorf("source wrapped: %w", errors.New("source read"))
	var typed *cxNilError
	other, err := NewHeaderCandidateOwner148V1(initLimits(), 7)
	cxEqual(t, "foreign owner", err, nil)
	foreign := func(u *initUse) { u.in.protection = u.source.protect(other, u.in.observation) }
	anotherRead := func(u *initUse) { u.in.protection = u.source.protect(u.owner, u.source.observe()) }
	unavailable := initWant{outcome: 2, uncalled: true}
	inconsistent := initWant{outcome: 4, uncalled: true}
	initRunBoth(t, []initChange{
		{"read-failed", func(u *initUse) { u.in.readErr = failed }, initWant{outcome: 2, cause: failed, uncalled: true}},
		{"read-failed-typed-nil", func(u *initUse) { u.in.readErr = typed }, initWant{outcome: 2, cause: typed, uncalled: true}},
		{"read-failed-before-absence", func(u *initUse) { u.in.readErr, u.in.observation = failed, nil }, initWant{outcome: 2, cause: failed, uncalled: true}},
		{"read-failed-before-protection", func(u *initUse) { u.in.readErr, u.in.protection = failed, nil }, initWant{outcome: 2, cause: failed, uncalled: true}},
		{"read-failed-before-producer", func(u *initUse) { u.in.readErr, u.in.observation.producer = failed, nil }, initWant{outcome: 2, cause: failed, uncalled: true}},
		{"read-failed-before-completeness", func(u *initUse) { u.in.readErr, u.in.observation.complete = failed, false }, initWant{outcome: 2, cause: failed, uncalled: true}},
		{"read-failed-before-binding", func(u *initUse) { u.in.readErr = failed; foreign(u) }, initWant{outcome: 2, cause: failed, uncalled: true}},
		{"no-observation", func(u *initUse) { u.in.observation = nil }, unavailable},
		{"no-protection", func(u *initUse) { u.in.protection = nil }, unavailable},
		{"no-producer", func(u *initUse) { u.in.observation.producer = nil }, unavailable},
		{"incomplete", func(u *initUse) { u.in.observation.complete = false }, unavailable},
		{"incomplete-before-binding", func(u *initUse) { u.in.observation.complete = false; foreign(u) }, unavailable},
		{"no-producer-before-binding", func(u *initUse) { u.in.observation.producer = nil; foreign(u) }, unavailable},
		{"no-producer-before-another-read", func(u *initUse) { u.in.observation.producer = nil; anotherRead(u) }, unavailable},
		{"incomplete-before-another-read", func(u *initUse) { u.in.observation.complete = false; anotherRead(u) }, unavailable},
		{"foreign-owner", foreign, inconsistent},
		{"another-source", func(u *initUse) {
			s := &initSource{id: [32]byte{11}, complete: true}
			u.in.protection = s.protect(u.owner, s.observe())
		}, inconsistent},
		{"another-read", anotherRead, inconsistent},
		{"binding-before-currency", func(u *initUse) {
			foreign(u)
			u.source.answer = func() (bool, error) { return false, failed }
		}, inconsistent},
	})
}

func initCurrency(t *testing.T) {
	wrapped := fmt.Errorf("currency wrapped: %w", errors.New("currency"))
	var typed *cxNilError
	for _, tc := range []struct {
		name  string
		cause error
	}{{"nil", nil}, {"wrapped", wrapped}, {"typed-nil", typed}} {
		for _, current := range []bool{false, true} {
			for _, during := range []string{"unchanged", "closed", "latched", "established", "other-chain"} {
				name := fmt.Sprintf("current-%v-%s-%s", current, tc.name, during)
				t.Run(name+"-empty", func(t *testing.T) { initCurrencyCase(t, current, tc.cause, during, nil) })
				t.Run(name+"-child", func(t *testing.T) {
					initCurrencyCase(t, current, tc.cause, during, initRecords{initSet().child})
				})
			}
		}
	}
}

// initCurrencyCase observes the protection, the free mutex and the absent guard from inside the currency call. The
// owner stays fresh there, or is closed, or is established by a second complete call, or loses its source after that.
// Each case except the unchanged one also supplies another chain.
func initCurrencyCase(t *testing.T, current bool, cause error, during string, received initRecords) {
	u := initNew(t, initLimits(), received...)
	hold, rival := u.hold(), initFor(u.owner, received...)
	var won initResult
	var established hcInner
	if during != "unchanged" {
		u.in.genesis.ChainID[0] ^= 1
	}
	u.source.answer = func() (bool, error) {
		if !u.owner.mu.TryLock() {
			t.Fatal("currency call under the owner mutex")
		}
		guards := u.owner.guards
		u.owner.mu.Unlock()
		cxEqual(t, "guards at the currency call", guards, uint64(0))
		u.held(t, "source held at the currency call")
		u.same(t, "protection at the currency call", hold)
		switch during {
		case "closed":
			u.owner.CloseV1()
		case "established", "latched":
			won = rival.call()
			rival.free(t)
			if during == "latched" {
				rival.admitted(t, won, uint64(180*len(received)), received...)
				initLatch(t, u.owner)
			}
			established = hcInnerOf(u.owner)
		}
		return current, cause
	}
	switch {
	case during == "closed":
		u.refuse(t, initWant{outcome: 2, candidate: 1, cause: cause, closed: true})
	case during == "latched":
		initWant{outcome: 2, candidate: 2, cause: cause}.check(t, u.call())
		hcRefused(t, "next inventory", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 3)
		u.settled(t, 1, hold)
		cxEqual(t, "latched owner unchanged", hcInnerOf(u.owner), established)
	case during == "established":
		initWant{outcome: 2, candidate: 14, cause: cause}.check(t, u.call())
		rival.admitted(t, won, uint64(180*len(received)), received...)
		u.settled(t, 1, hold)
		cxEqual(t, "established owner unchanged", hcInnerOf(u.owner), established)
	case !current:
		u.refuse(t, initWant{outcome: 3, cause: cause})
		u.next(t)
	case cause != nil:
		u.refuse(t, initWant{outcome: 2, cause: cause})
		u.next(t)
	case during == "other-chain":
		u.refuse(t, initWant{outcome: 4, message: "genesis chain_id mismatch"})
		u.next(t)
	default:
		u.admitted(t, u.call(), uint64(180*len(received)), received...)
	}
}

// initSuperseded advances the producer between the read and its protection while the owner stays at version one.
func initSuperseded(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wrongChain bool
		captured   initRecords
	}{
		{"empty", false, nil},
		{"empty-wrong-chain", true, nil},
		{"child", false, initRecords{initSet().child}},
		{"child-wrong-chain", true, initRecords{initSet().child}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, h := initNew(t, initLimits(), tc.captured...), initSet()
			u.source.held = nil
			cxEqual(t, "source advanced", u.source.advance(initRecords{h.child}), true)
			u.in.protection = u.source.protect(u.owner, u.in.observation)
			if tc.wrongChain {
				u.in.genesis.ChainID[0] ^= 1
			}
			u.refuse(t, initWant{outcome: 3})
			if tc.name != "empty" {
				u.next(t)
				return
			}
			u.source.calls = 0
			u.observe()
			u.admitted(t, u.call(), 180, initSet().child)
		})
	}
}

// initAltered hands in an observation that differs from the state of its current source.
func initAltered(t *testing.T) {
	child := func(h *initHeaders) initRecords { return initRecords{h.child} }
	both := func(h *initHeaders) initRecords { return initRecords{h.root, h.child} }
	renamed := func(u *initUse, _ *initHeaders) { u.in.observation.source = [32]byte{12} }
	unfinished := func(u *initUse, _ *initHeaders) { u.source.complete = false }
	for _, tc := range []struct {
		name  string
		holds func(*initHeaders) initRecords
		alter func(*initUse, *initHeaders)
	}{
		{"shortened-to-empty", child, func(u *initUse, _ *initHeaders) { u.in.observation.received = nil }},
		{"shortened-to-genesis", both, func(u *initUse, h *initHeaders) { u.in.observation.received = initRecords{h.root} }},
		{"sibling", child, func(u *initUse, h *initHeaders) { u.in.observation.received = initRecords{h.sib} }},
		{"source-empty", func(*initHeaders) initRecords { return nil }, renamed},
		{"source-child", child, renamed},
		{"unfinished-empty", func(*initHeaders) initRecords { return nil }, unfinished},
		{"unfinished-child", child, unfinished},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := initNew(t, initLimits(), tc.holds(initSet())...)
			tc.alter(u, initSet())
			u.refuse(t, initWant{outcome: 3})
			u.next(t)
		})
	}
}

func initGenesisRefusals(t *testing.T) {
	chain := func(u *initUse) { u.in.genesis.ChainID[0] ^= 1 }
	hash := func(u *initUse) { u.in.genesis.GenesisHash[0] ^= 1 }
	tail := func(u *initUse) { u.in.genesis.Published[297] ^= 1 }
	absent := func(u *initUse) { u.in.genesis.Published = nil }
	untagged := func(u *initUse) { u.in.provenance = [32]byte{} }
	all := func(changes ...func(*initUse)) func(*initUse) {
		return func(u *initUse) {
			for _, change := range changes {
				change(u)
			}
		}
	}
	published := func(block []byte) func(*initUse) {
		return func(u *initUse) { u.in.genesis.Published = block }
	}
	wrongChain, wrongHash := initWant{outcome: 4, message: "genesis chain_id mismatch"}, initWant{outcome: 4, message: "genesis_hash mismatch"}
	unavailable, inconsistent := initWant{outcome: 2}, initWant{outcome: 4}
	initRunBoth(t, []initChange{
		{"chain", chain, wrongChain},
		{"hash", hash, wrongHash},
		{"chain-and-hash", all(chain, hash), wrongChain},
		{"consistent-substitute", initSubstitute, wrongChain},
		{"chain-before-publication", all(chain, absent), wrongChain},
		{"hash-before-publication", all(hash, absent), wrongHash},
		{"no-publication", absent, unavailable},
		{"empty-publication", published([]byte{}), inconsistent},
		{"short-publication", published(initPublished()[:297]), inconsistent},
		{"long-publication", published(append(initPublished(), 0)), inconsistent},
		{"active-publication", published(DevnetGenesisBlockBytes()), inconsistent},
		{"publication-last-byte", tail, inconsistent},
		{"publication-header-byte", func(u *initUse) { u.in.genesis.Published[140] ^= 1 }, inconsistent},
		{"publication-transaction-count", func(u *initUse) { u.in.genesis.Published[148] ^= 1 }, inconsistent},
		{"no-provenance", untagged, inconsistent},
		{"publication-before-provenance", all(absent, untagged), unavailable},
		{"no-publication-before-source", all(absent, initUnnamed), unavailable},
		{"publication-last-byte-before-source", all(tail, initUnnamed), inconsistent},
		{"provenance-before-source", all(untagged, initUnnamed), inconsistent},
		{"zero-source", initUnnamed, initWant{outcome: 4, candidate: 5}},
	})
}

// initSubstitute supplies another publication whose own hash and chain ID commit to its bytes.
func initSubstitute(u *initUse) {
	block := u.in.genesis.Published
	binary.LittleEndian.PutUint64(block[140:], binary.LittleEndian.Uint64(block[140:])+1)
	u.in.genesis.GenesisHash = sha3.Sum256(block[:148])
	u.in.genesis.ChainID = sha3.Sum256(append([]byte("RUBIN-GENESIS-v1"), block...))
}

// initContext holds the pair, the charges and the active mark of the attached context, but only the counts of its records
// and pinned hashes. cxState compares their content.
type initContext struct {
	network, genesis     [32]byte
	records, pinned      int
	pins, bytes, scratch uint64
	active               bool
}

func initContextOf(o *HeaderCandidateOwner148V1) initContext {
	o.mu.Lock()
	defer o.mu.Unlock()
	s := o.context
	return initContext{s.network, s.genesis, len(s.records), len(s.pinned), s.pins, s.bytes, s.scratch, s.active != nil}
}

// initBind makes a fresh owner whose attached context binds the approved pair with the given bits flipped in the
// last byte of the network and of the genesis.
func initBind(t *testing.T, network, genesis byte, received initRecords) *initUse {
	t.Helper()
	chain, hash := decodeHexToBytes32(initChain), decodeHexToBytes32(initHash)
	chain[31] ^= network
	hash[31] ^= genesis
	o, err := NewHeaderCandidateContext148V1(initLimits(), cxLimits(), 7, chain, hash)
	cxEqual(t, "context owner", err, nil)
	return initFor(o, received...)
}

// initBound attaches a context that binds its own pair to the fresh owner. A refused call is repeated and leaves the
// context as it was. An admission adds no context record.
func initBound(t *testing.T) {
	for _, tc := range initShapes() {
		t.Run("approved-"+tc.name, func(t *testing.T) {
			u := initBind(t, 0, 0, tc.set(initSet()))
			before := initContextOf(u.owner)
			u.admitted(t, u.call(), tc.payload, tc.set(initSet())...)
			cxEqual(t, "context after the admission", initContextOf(u.owner), before)
		})
	}
	inconsistent := initWant{outcome: 4}
	for _, tc := range []struct {
		name             string
		network, genesis byte
		change           func(*initUse)
		want             initWant
	}{
		{"network", 1, 0, func(*initUse) {}, inconsistent},
		{"genesis", 0, 1, func(*initUse) {}, inconsistent},
		{"supplied-chain-before-network", 1, 0, func(u *initUse) { u.in.genesis.ChainID[0] ^= 1 }, initWant{outcome: 4, message: "genesis chain_id mismatch"}},
		{"supplied-hash-before-network", 1, 0, func(u *initUse) { u.in.genesis.GenesisHash[0] ^= 1 }, initWant{outcome: 4, message: "genesis_hash mismatch"}},
		{"supplied-hash-before-genesis", 0, 1, func(u *initUse) { u.in.genesis.GenesisHash[0] ^= 1 }, initWant{outcome: 4, message: "genesis_hash mismatch"}},
		{"network-before-publication", 1, 0, func(u *initUse) { u.in.genesis.Published = nil }, inconsistent},
		{"genesis-before-publication", 0, 1, func(u *initUse) { u.in.genesis.Published = nil }, inconsistent},
	} {
		for name, received := range map[string]initRecords{"empty": nil, "child": {initSet().child}} {
			t.Run(tc.name+"-"+name, func(t *testing.T) {
				u := initBind(t, tc.network, tc.genesis, received)
				tc.change(u)
				before, state := initContextOf(u.owner), cxState(u.owner)
				u.refuse(t, tc.want)
				cxEqual(t, "context after the refusal", initContextOf(u.owner), before)
				cxEqual(t, "context records and owner after the refusal", cxState(u.owner), state)
				u.source.calls = 0
				u.refuse(t, tc.want)
			})
		}
	}
}

type initRow struct {
	name   string
	set    func(*initHeaders) initRecords
	want   initWant
	limits func(*HeaderCandidateLimits148V1)
}

func initRecordRefusals(t *testing.T) {
	for _, group := range []struct {
		name string
		rows []initRow
	}{
		{"invalid", initInvalidRows()},
		{"conflict", initConflictRows()},
		{"attachment", initAttachmentRows()},
		{"parent", initParentRows()},
		{"shape", initShapeRows()},
		{"context", initContextRows()},
		{"facts", initFactRows()},
		{"ceiling", initCeilingRows()},
	} {
		for _, tc := range group.rows {
			t.Run(group.name+"-"+tc.name, func(t *testing.T) {
				limits := initLimits()
				if tc.limits != nil {
					tc.limits(&limits)
				}
				u := initNew(t, limits, tc.set(initSet())...)
				u.refuse(t, tc.want)
				u.next(t)
			})
		}
	}
}

// initOrder combines a refusal of the publication or of the source with a later refusal of the records or their count.
func initOrder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		set    func(*initHeaders) initRecords
		change func(*initUse)
		want   initWant
		limits func(*HeaderCandidateLimits148V1)
	}{
		{"no-publication-before-records", func(h *initHeaders) initRecords {
			h.child.Work = nil
			return initRecords{h.child}
		}, func(u *initUse) { u.in.genesis.Published = nil }, initWant{outcome: 2}, nil},
		{"provenance-before-records", func(h *initHeaders) initRecords {
			h.child.Work = nil
			return initRecords{h.child}
		}, func(u *initUse) { u.in.provenance = [32]byte{} }, initWant{outcome: 4}, nil},
		{"source-before-conflict", func(h *initHeaders) initRecords {
			h.child.Height = 2
			return initRecords{h.root, h.child}
		}, initUnnamed, initWant{outcome: 4, candidate: 5}, nil},
		{"source-before-count", func(h *initHeaders) initRecords { return initRecords{h.root, h.child} }, initUnnamed, initWant{outcome: 4, candidate: 5}, initOneHeader},
	} {
		t.Run(tc.name, func(t *testing.T) {
			limits := initLimits()
			if tc.limits != nil {
				tc.limits(&limits)
			}
			u := initNew(t, limits, tc.set(initSet())...)
			tc.change(u)
			u.refuse(t, tc.want)
			u.next(t)
		})
	}
}

func initOneHeader(l *HeaderCandidateLimits148V1) { l.MaxTransitionHeaders = 1 }

func initRetained(limit uint64) func(*HeaderCandidateLimits148V1) {
	return func(l *HeaderCandidateLimits148V1) { l.MaxRetainedBytes = limit }
}

// initWide is one bit above the 320-bit chainwork range.
func initWide() *big.Int { return new(big.Int).Lsh(big.NewInt(1), 320) }

func initInvalidRows() []initRow {
	invalid := initWant{outcome: 4, candidate: 5}
	child := func(change func(*HeaderCandidateRecord148V1)) func(*initHeaders) initRecords {
		return func(h *initHeaders) initRecords { change(&h.child); return initRecords{h.root, h.child} }
	}
	return []initRow{
		{"zero-provenance", child(func(r *HeaderCandidateRecord148V1) { r.Provenance = [32]byte{} }), invalid, nil},
		{"nil-work", child(func(r *HeaderCandidateRecord148V1) { r.Work = nil }), invalid, nil},
		{"zero-work", child(func(r *HeaderCandidateRecord148V1) { r.Work = new(big.Int) }), invalid, nil},
		{"negative-work", child(func(r *HeaderCandidateRecord148V1) { r.Work = big.NewInt(-2) }), invalid, nil},
		{"wrong-hash", child(func(r *HeaderCandidateRecord148V1) { r.Hash[0] ^= 1 }), invalid, nil},
		{"wrong-parent-field", child(func(r *HeaderCandidateRecord148V1) { r.Parent[0] ^= 1 }), invalid, nil},
		{"wrong-bytes", child(func(r *HeaderCandidateRecord148V1) { r.Raw[147] ^= 1 }), invalid, nil},
		{"duplicate", func(h *initHeaders) initRecords { return initRecords{h.root, h.root} }, invalid, nil},
		{"reversed", func(h *initHeaders) initRecords { return initRecords{h.child, h.root} }, invalid, nil},
		{"before-conflict", child(func(r *HeaderCandidateRecord148V1) { r.Height, r.Work = 2, nil }), invalid, nil},
		{"before-attachment", child(func(r *HeaderCandidateRecord148V1) { r.External, r.Work = true, nil }), invalid, nil},
	}
}

func initConflictRows() []initRow {
	conflict := initWant{outcome: 4, candidate: 7}
	height := func(height uint64, external bool) func(*initHeaders) initRecords {
		return func(h *initHeaders) initRecords {
			h.child.Height, h.child.External = height, external
			return initRecords{h.root, h.child}
		}
	}
	return []initRow{
		{"height-zero", height(0, false), conflict, nil},
		{"height-two", height(2, false), conflict, nil},
		{"height-zero-before-attachment", height(0, true), conflict, nil},
		{"height-two-before-attachment", height(2, true), conflict, nil},
		{"after-external-genesis", func(h *initHeaders) initRecords {
			h.root.External, h.child.Height = true, 2
			return initRecords{h.root, h.child}
		}, conflict, nil},
		{"before-provenance", func(h *initHeaders) initRecords {
			h.child.Height, h.child.Provenance = 2, [32]byte{10}
			return initRecords{h.root, h.child}
		}, conflict, nil},
		{"before-wrong-genesis", func(h *initHeaders) initRecords {
			root := h.wrongRoot()
			child := initChild(root.Hash, 1, 255)
			child.Height = 2
			return initRecords{root, child}
		}, conflict, nil},
	}
}

func initAttachmentRows() []initRow {
	refused := initWant{outcome: 4}
	other := [32]byte{10}
	return []initRow{
		{"external-genesis", func(h *initHeaders) initRecords { h.root.External = true; return initRecords{h.root} }, refused, nil},
		{"external-child", func(h *initHeaders) initRecords { h.child.External = true; return initRecords{h.child} }, refused, nil},
		{"external-child-after-genesis", func(h *initHeaders) initRecords { h.child.External = true; return initRecords{h.root, h.child} }, refused, nil},
		{"provenance-genesis", func(h *initHeaders) initRecords { h.root.Provenance = other; return initRecords{h.root} }, refused, nil},
		{"provenance-child", func(h *initHeaders) initRecords { h.child.Provenance = other; return initRecords{h.child} }, refused, nil},
		{"provenance-child-after-genesis", func(h *initHeaders) initRecords { h.child.Provenance = other; return initRecords{h.root, h.child} }, refused, nil},
		{"external-before-parent", func(h *initHeaders) initRecords { h.grand.External = true; return initRecords{h.grand} }, refused, nil},
		{"provenance-before-parent", func(h *initHeaders) initRecords { h.grand.Provenance = other; return initRecords{h.grand} }, refused, nil},
		{"external-genesis-before-shape", func(h *initHeaders) initRecords {
			h.root.External = true
			return initRecords{h.root, h.child, h.grand}
		}, refused, nil},
		{"provenance-genesis-before-shape", func(h *initHeaders) initRecords {
			h.root.Provenance = other
			return initRecords{h.root, h.child, h.grand}
		}, refused, nil},
		{"external-before-width", func(h *initHeaders) initRecords {
			h.child.External, h.child.Work = true, initWide()
			return initRecords{h.child}
		}, refused, nil},
		{"provenance-before-width", func(h *initHeaders) initRecords {
			h.child.Provenance, h.child.Work = other, initWide()
			return initRecords{h.child}
		}, refused, nil},
		{"external-after-orphan", func(h *initHeaders) initRecords {
			h.child.External = true
			return initRecords{h.orphan(), h.child}
		}, refused, nil},
		{"provenance-after-orphan", func(h *initHeaders) initRecords {
			h.child.Provenance = other
			return initRecords{h.orphan(), h.child}
		}, refused, nil},
		{"external-last-before-shape", func(h *initHeaders) initRecords {
			h.grand.External = true
			return initRecords{h.root, h.child, h.grand}
		}, refused, nil},
		{"provenance-last-before-shape", func(h *initHeaders) initRecords {
			h.grand.Provenance = other
			return initRecords{h.root, h.child, h.grand}
		}, refused, nil},
	}
}

func initParentRows() []initRow {
	wrongRoot, missing := initWant{outcome: 4}, initWant{outcome: 4, candidate: 8}
	return []initRow{
		{"wrong-genesis", func(h *initHeaders) initRecords { return initRecords{h.wrongRoot()} }, wrongRoot, nil},
		{"wrong-genesis-before-shape", func(h *initHeaders) initRecords { return initRecords{h.wrongRoot(), h.child, h.grand} }, wrongRoot, nil},
		{"wrong-genesis-before-width", func(h *initHeaders) initRecords {
			h.child.Work = initWide()
			return initRecords{h.wrongRoot(), h.child}
		}, wrongRoot, nil},
		{"wrong-genesis-before-orphan", func(h *initHeaders) initRecords { return initRecords{h.wrongRoot(), h.orphan()} }, wrongRoot, nil},
		{"orphan-before-wrong-genesis", func(h *initHeaders) initRecords { return initRecords{h.orphan(), h.wrongRoot()} }, missing, nil},
		{"wrong-genesis-last-before-width", func(h *initHeaders) initRecords {
			h.child.Work = initWide()
			return initRecords{h.child, h.wrongRoot()}
		}, wrongRoot, nil},
		{"grandchild-alone", func(h *initHeaders) initRecords { return initRecords{h.grand} }, missing, nil},
		{"grandchild-after-genesis", func(h *initHeaders) initRecords { return initRecords{h.root, h.grand} }, missing, nil},
		{"orphan", func(h *initHeaders) initRecords { return initRecords{h.orphan()} }, missing, nil},
		{"orphan-before-shape", func(h *initHeaders) initRecords { return initRecords{h.child, h.grand, h.orphan()} }, missing, nil},
		{"orphan-before-width", func(h *initHeaders) initRecords {
			r := h.orphan()
			r.Work = initWide()
			return initRecords{r}
		}, missing, nil},
	}
}

func initShapeRows() []initRow {
	full := initWant{outcome: 7}
	return []initRow{
		{"genesis-child-grandchild", func(h *initHeaders) initRecords { return initRecords{h.root, h.child, h.grand} }, full, nil},
		{"child-grandchild", func(h *initHeaders) initRecords { return initRecords{h.child, h.grand} }, full, nil},
		{"three-above-genesis", func(h *initHeaders) initRecords {
			return initRecords{h.root, h.child, h.grand, initRecord(cxMine(h.grand.Hash, initTime+3, cxTarget(255)), 3, 4)}
		}, full, nil},
		{"siblings", func(h *initHeaders) initRecords { return initRecords{h.child, h.sib} }, full, nil},
		{"grandchild-after-sibling", func(h *initHeaders) initRecords { return initRecords{h.child, h.sib, h.grand} }, full, nil},
		{"siblings-after-genesis", func(h *initHeaders) initRecords { return initRecords{h.root, h.child, h.sib} }, full, nil},
		{"before-width", func(h *initHeaders) initRecords { h.sib.Work = initWide(); return initRecords{h.child, h.sib} }, full, nil},
		{"before-context", func(h *initHeaders) initRecords { return initRecords{initChild(h.genesis, 0, 255), h.sib} }, full, nil},
	}
}

// initWrongWork gives the first record of the set a positive Work that its header does not have.
func initWrongWork(set func(*initHeaders) initRecords) func(*initHeaders) initRecords {
	return func(h *initHeaders) initRecords {
		received := set(h)
		received[0].Work = big.NewInt(3)
		return received
	}
}

func initContextRows() []initRow {
	wide := initWant{outcome: 5}
	failed := func(rule uint8) initWant { return initWant{outcome: 4, rule: rule} }
	at := func(after uint64, target byte) func(*initHeaders) initRecords {
		return func(h *initHeaders) initRecords { return initRecords{initChild(h.genesis, after, target)} }
	}
	after := func(seconds uint64, target byte) func(*initHeaders) initRecords {
		return func(h *initHeaders) initRecords { return initRecords{h.root, initChild(h.genesis, seconds, target)} }
	}
	noTarget := func(h *initHeaders) initRecords {
		raw := h.child.Raw
		clear(raw[76:108])
		return initRecords{initRecord(raw, 1, 2)}
	}
	noProof := func(h *initHeaders) initRecords {
		return initRecords{initRecord(cxBadPoW(h.child.Raw, [32]byte{1}), 1, 2)}
	}
	return []initRow{
		{"width-child", func(h *initHeaders) initRecords { h.child.Work = initWide(); return initRecords{h.child} }, wide, nil},
		{"width-genesis", func(h *initHeaders) initRecords { h.root.Work = initWide(); return initRecords{h.root} }, wide, nil},
		{"width-before-time", func(h *initHeaders) initRecords {
			r := initChild(h.genesis, 0, 255)
			r.Work = initWide()
			return initRecords{r}
		}, wide, nil},
		{"width-genesis-before-child", func(h *initHeaders) initRecords {
			h.root.Work = initWide()
			return initRecords{h.root, h.child}
		}, wide, nil},
		{"width-before-genesis-facts", func(h *initHeaders) initRecords {
			h.root.Work, h.child.Work = big.NewInt(3), initWide()
			return initRecords{h.root, h.child}
		}, wide, nil},
		{"target-range", noTarget, failed(1), nil},
		{"proof", noProof, failed(2), nil},
		{"target", at(1, 254), failed(4), nil},
		{"genesis-time", at(0, 255), failed(5), nil},
		{"future-time", at(7201, 255), failed(6), nil},
		{"target-range-and-work", initWrongWork(noTarget), failed(1), nil},
		{"proof-and-work", initWrongWork(noProof), failed(2), nil},
		{"target-and-work", initWrongWork(at(1, 254)), failed(4), nil},
		{"genesis-time-and-work", initWrongWork(at(0, 255)), failed(5), nil},
		{"future-time-and-work", initWrongWork(at(7201, 255)), failed(6), nil},
		{"target-after-genesis", after(1, 254), failed(4), nil},
		{"genesis-time-after-genesis", after(0, 255), failed(5), nil},
		{"future-time-after-genesis", after(7201, 255), failed(6), nil},
	}
}

func initFactRows() []initRow {
	refused := initWant{outcome: 4}
	child := func(height uint64, work *big.Int) func(*initHeaders) initRecords {
		return func(h *initHeaders) initRecords {
			h.child.Height, h.child.Work = height, work
			return initRecords{h.child}
		}
	}
	return []initRow{
		{"child-height-zero", child(0, big.NewInt(2)), refused, nil},
		{"child-height-two", child(2, big.NewInt(2)), refused, nil},
		{"child-more-work", child(1, big.NewInt(3)), refused, nil},
		{"child-less-work", child(1, big.NewInt(1)), refused, nil},
		{"child-widest-work", child(1, new(big.Int).Sub(initWide(), big.NewInt(1))), refused, nil},
		{"genesis-height", func(h *initHeaders) initRecords { h.root.Height = 1; return initRecords{h.root} }, refused, nil},
		{"genesis-work", func(h *initHeaders) initRecords { h.root.Work = big.NewInt(2); return initRecords{h.root} }, refused, nil},
		{"genesis-work-before-child", func(h *initHeaders) initRecords {
			h.root.Work = big.NewInt(2)
			return initRecords{h.root, h.child}
		}, refused, nil},
		{"child-work-after-genesis", func(h *initHeaders) initRecords {
			h.child.Work = big.NewInt(3)
			return initRecords{h.root, h.child}
		}, refused, nil},
		{"work-before-retention", child(1, big.NewInt(3)), refused, initRetained(252)},
	}
}

func initCeilingRows() []initRow {
	capacity := initWant{outcome: 5, candidate: 12}
	root := func(h *initHeaders) initRecords { return initRecords{h.root} }
	both := func(h *initHeaders) initRecords { return initRecords{h.root, h.child} }
	return []initRow{
		{"retained-genesis", root, capacity, initRetained(252)},
		{"retained-pair", both, capacity, initRetained(505)},
		{"headers", both, capacity, func(l *HeaderCandidateLimits148V1) { l.MaxHeaders = 1 }},
		{"count", both, initWant{outcome: 5}, initOneHeader},
		{"count-before-conflict", func(h *initHeaders) initRecords {
			h.child.Height = 2
			return initRecords{h.root, h.child}
		}, initWant{outcome: 5}, initOneHeader},
	}
}

// initWorkBounds supplies memory that faults on a read. The count refusal passes only without a read of the first record.
// The refusals for the width and for wrong facts read the record and pass only without a copy of its whole Work before
// they are decided, on the genesis record and on the child, alone and in the pair. The same holds for the reservation
// alone, up to its capacity refusal, for Works of 33 and of 41 bytes. Readable inputs give the same refusals.
func initWorkBounds(t *testing.T) {
	t.Run("count", initCountBound)
	t.Run("width", func(t *testing.T) {
		initUncopied(t, 320, initWant{outcome: 5})
		r := initSet().child
		r.Work = initShifted(1 << 20)
		initNew(t, initLimits(), r).refuse(t, initWant{outcome: 5})
	})
	t.Run("facts", func(t *testing.T) {
		initUncopied(t, 256, initWant{outcome: 4})
		initUncopied(t, 64, initWant{outcome: 4})
	})
	t.Run("reservation", func(t *testing.T) {
		initReservedWork(t, func(h *initHeaders) initRecords { return initRecords{h.root} })
		initReservedWork(t, func(h *initHeaders) initRecords { return initRecords{h.child} })
		initReservedWork(t, func(h *initHeaders) initRecords { return initRecords{h.root, h.child} })
	})
	t.Run("entry", initEntryAllocations)
}

// initReservedWork refuses the reservation of the set for readable and for unreadable Works. It allocates as often for a
// Work of one word as for one of 41 bytes, which passes unreadable too, so it copies neither.
func initReservedWork(t *testing.T, set func(*initHeaders) initRecords) {
	t.Helper()
	with := func(work func(bits int) *big.Int, bits int) initRecords {
		h := initSet()
		h.root.Work, h.child.Work = work(bits), work(bits)
		return set(h)
	}
	unreadable := func(bits int) *big.Int { return initUncopiedWork(t, bits) }
	initRefusedReservation(t, with(initShifted, 1))
	initRefusedReservation(t, with(initShifted, 1<<20))
	initRefusedReservation(t, with(unreadable, 256))
	initRefusedReservation(t, with(unreadable, 320))
	cxEqual(t, "allocations of the reservation for a narrow and for a wide Work", initReserved(t, with(initShifted, 1)), initReserved(t, with(initShifted, 320)))
}

// initReserved counts the allocations of the refused reservation.
func initReserved(t *testing.T, received initRecords) float64 {
	t.Helper()
	x := initReservation(t, received)
	return minAllocsPerRun(100, 5, func() { initReserve(x) })
}

// initShifted is 1 shifted left by bits.
func initShifted(bits int) *big.Int { return new(big.Int).Lsh(big.NewInt(1), uint(bits)) }

// initUncopied refuses the same Work of 1 shifted left by bits, first unreadable and then readable, on each of the
// listed records. The other record of a pair is valid.
func initUncopied(t *testing.T, bits int, want initWant) {
	t.Helper()
	for _, tc := range []struct {
		name string
		set  func(*initHeaders, *big.Int) initRecords
	}{
		{"genesis", func(h *initHeaders, w *big.Int) initRecords { h.root.Work = w; return initRecords{h.root} }},
		{"child", func(h *initHeaders, w *big.Int) initRecords { h.child.Work = w; return initRecords{h.child} }},
		{"genesis of the pair", func(h *initHeaders, w *big.Int) initRecords { h.root.Work = w; return initRecords{h.root, h.child} }},
		{"child of the pair", func(h *initHeaders, w *big.Int) initRecords { h.child.Work = w; return initRecords{h.root, h.child} }},
	} {
		u := initNew(t, initLimits())
		u.in.observation.received = tc.set(initSet(), initUncopiedWork(t, bits))
		u.refuseUnread(t, "Work of the "+tc.name, want)
		initNew(t, initLimits(), tc.set(initSet(), initShifted(bits))...).refuse(t, want)
	}
}

// initCountBound also compares allocations. Two comparisons of their number show a map made for 64 records before the
// publication refusal or the count refusal, and any allocation between these two. A third one shows a map made for a
// capacity of 4096 before the publication refusal. The comparisons of their bytes show one bit for each of 4096 records,
// or for a capacity of 4096, before the count refusal, also where the number of allocations is the same.
func initCountBound(t *testing.T) {
	genesis, most := initSet().genesis, make(initRecords, 0, 4096)
	for i := range uint64(4096) {
		most = append(most, initChild(genesis, 1+i, 255))
	}
	many, few, tight := most[:64], most[:2], most[:2:2]
	limits := initLimits()
	limits.MaxTransitionHeaders = 1
	allocations := func(received initRecords, provenance [32]byte, want initWant) float64 {
		u := initNew(t, limits, received...)
		u.in.provenance = provenance
		return u.allocations(t, want)
	}
	initNew(t, limits, few...).refuse(t, initWant{outcome: 5})
	short := allocations(few, [32]byte{}, initWant{outcome: 4})
	untagged := allocations(many, [32]byte{}, initWant{outcome: 4})
	counted := allocations(many, [32]byte{9}, initWant{outcome: 5})
	cxEqual(t, "allocations before the publication refusal for 64 records and for 2", untagged, short)
	cxEqual(t, "allocations of the count refusal and of the publication refusal", counted, untagged)
	cxEqual(t, "allocations before the publication refusal for a capacity of 4096 and of 2", short, allocations(tight, [32]byte{}, initWant{outcome: 4}))
	u := initNew(t, limits)
	u.in.observation.received = initUnreadableRecords(t)
	u.refuseUnread(t, "records", initWant{outcome: 5})
	least := initRefusedBytes(t, limits, few)
	if got := initRefusedBytes(t, limits, most); got >= least+100*4094/16 {
		t.Fatalf("100 count refusals allocate %d bytes for 4096 records and %d for 2", got, least)
	}
	if got := initRefusedBytes(t, limits, tight); least >= got+100*4094/16 {
		t.Fatalf("100 count refusals allocate %d bytes for a capacity of 4096 and %d for 2", least, got)
	}
}

// initRefusedBytes counts the bytes of the count refusal after it checked its decision.
func initRefusedBytes(t *testing.T, limits HeaderCandidateLimits148V1, received initRecords) uint64 {
	t.Helper()
	u := initNew(t, limits, received...)
	u.blind()
	initWant{outcome: 5}.check(t, u.call())
	return initAllocatedBytes(u)
}

// initAllocatedBytes is the least number of bytes that 100 calls allocate in ten windows after a first call. Allocations
// of other goroutines only add to a window.
func initAllocatedBytes(u *initUse) uint64 {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	u.call()
	least := uint64(math.MaxUint64)
	for range 10 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range 100 {
			u.call()
		}
		runtime.ReadMemStats(&after)
		least = min(least, after.TotalAlloc-before.TotalAlloc)
	}
	return least
}

// allocations refuses once and then counts the allocations of the same call under a source that only answers true. It
// takes the least of 50 single calls, because a division of math/big allocates again when its pool lost the last item.
func (u *initUse) allocations(t *testing.T, want initWant) float64 {
	t.Helper()
	u.refuse(t, want)
	u.blind()
	return minAllocsPerRun(1, 50, func() { u.call() })
}

// initEntryAllocations refuses each nonempty shape for its retained bytes. That call allocates as often as the refusal of
// a wrong last Work, the last check before the reservation, and the refused reservation together. An allocation after
// that check and before the reservation shows. An allocation inside one of the two parts does not. The refusal of a wrong
// Work of one word allocates as often as that of 1 shifted left by 64, which passes unreadable too, so it copies neither.
func initEntryAllocations(t *testing.T) {
	limits := initLimits()
	limits.MaxRetainedBytes = 252
	for _, tc := range initShapes()[1:] {
		wrong, wide := tc.set(initSet()), tc.set(initSet())
		wrong[len(wrong)-1].Work, wide[len(wide)-1].Work = big.NewInt(3), initShifted(64)
		entry := initNew(t, limits, tc.set(initSet())...).allocations(t, initWant{outcome: 5, candidate: 12})
		qualified := initNew(t, limits, wrong...).allocations(t, initWant{outcome: 4})
		cxEqual(t, "allocations for a narrow and for a wide wrong Work, "+tc.name, qualified, initNew(t, limits, wide...).allocations(t, initWant{outcome: 4}))
		cxEqual(t, "allocations of the capacity refusal and of its two parts, "+tc.name, entry, qualified+initReserved(t, tc.set(initSet())))
	}
}

// initReservation prepares the set on an owner that retains less than the fixed bytes and one Work byte of one record.
func initReservation(t *testing.T, received initRecords) *hcTx {
	t.Helper()
	limits := initLimits()
	limits.MaxRetainedBytes = 252
	x := &hcTx{o: hcNew(t, limits), t: HeaderCandidateTransition148V1{NewSource: [32]byte{8}, Additions: received}, est: true}
	cxEqual(t, "record shape", x.shape(), HeaderCandidateOutcome148V1(0))
	return x
}

func initReserve(x *hcTx) (hcPlan, HeaderCandidateOutcome148V1) {
	x.o.mu.Lock()
	defer x.o.mu.Unlock()
	return x.reserveInitial148()
}

// initRefusedReservation reports a fault or a panic of the refused reservation as a failure.
func initRefusedReservation(t *testing.T, received initRecords) {
	t.Helper()
	x := initReservation(t, received)
	var plan hcPlan
	out, fault := initFaults(func() (out HeaderCandidateOutcome148V1) {
		plan, out = initReserve(x)
		return out
	})
	if fault != nil {
		t.Fatalf("refused reservation reads the supplied Work: %v", fault)
	}
	cxEqual(t, "refused reservation", out, HeaderCandidateOutcome148V1(12))
	cxEqual(t, "refused plan", plan, hcPlan{})
}

// refuseUnread calls once with unreadable input and reports a fault or a panic of the call as a failure. Neither it nor
// the source reads the supplied records.
func (u *initUse) refuseUnread(t *testing.T, label string, want initWant) {
	t.Helper()
	u.blind()
	before, id, published := hcInnerOf(u.owner), u.identity(), slices.Clone(u.in.genesis.Published)
	got, fault := initFaults(u.call)
	if fault != nil {
		t.Fatalf("refusal reads the unreadable %s: %v", label, fault)
	}
	want.check(t, got)
	hcRefused(t, "next inventory", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 1)
	u.asked(t, 1)
	cxEqual(t, "input after the call, identity", u.identity() == id, true)
	cxEqual(t, "input after the call, published bytes", slices.Equal(u.in.genesis.Published, published), true)
	cxEqual(t, "owner unchanged", hcInnerOf(u.owner), before)
}

// initFaults runs f with a memory fault turned into a panic and returns the recovered value.
func initFaults[T any](f func() T) (got T, fault any) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() { fault = recover() }()
	return f(), nil
}

// initPages maps two private pages, makes the lower one unreadable and unmaps both at the end of the test.
func initPages(t *testing.T) []byte {
	t.Helper()
	page := os.Getpagesize()
	pages, err := syscall.Mmap(-1, 0, 2*page, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	cxEqual(t, "map pages", err, nil)
	t.Cleanup(func() { cxEqual(t, "unmap pages", syscall.Munmap(pages), nil) })
	cxEqual(t, "protect the lower page", syscall.Mprotect(pages[:page], syscall.PROT_NONE), nil)
	return pages
}

// initUnreadableRecords is a slice of at least two records inside the unreadable page, so a read of any of them faults.
func initUnreadableRecords(t *testing.T) initRecords {
	t.Helper()
	pages := initPages(t)
	return unsafe.Slice((*HeaderCandidateRecord148V1)(unsafe.Pointer(&pages[0])), len(pages)/2/int(unsafe.Sizeof(HeaderCandidateRecord148V1{})))
}

// initUncopiedWork is 1 shifted left by bits, a multiple of the word size. Only its top word is readable, so its sign,
// its width and a comparison with a shorter integer can be decided, and a copy faults.
func initUncopiedWork(t *testing.T, bits int) *big.Int {
	t.Helper()
	pages, size := initPages(t), int(unsafe.Sizeof(big.Word(0)))
	low := bits / (8 * size)
	words := unsafe.Slice((*big.Word)(unsafe.Pointer(&pages[len(pages)/2-low*size])), low+1)
	words[low] = 1
	return new(big.Int).SetBits(words)
}

// initGuard holds a guard on the unestablished owner, so a call that passed its other checks parks before publication.
// A refusal decided before that wait returns while the guard is held.
func initGuard(t *testing.T) {
	for _, tc := range []struct {
		name   string
		closes bool
		set    func() initRecords
	}{
		{"empty", false, func() initRecords { return nil }},
		{"child", false, func() initRecords { return initRecords{initSet().child} }},
		{"empty-closed", true, func() initRecords { return nil }},
		{"child-closed", true, func() initRecords { return initRecords{initSet().child} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u, want := initNew(t, initLimits(), tc.set()...), tc.set()
				release := initHeld(t, u.owner)
				defer u.leave(release)
				before, hold := hcInnerOf(u.owner), u.hold()
				result := u.start()
				synctest.Wait()
				cxEqual(t, "returned while a guard was held", len(result), 0)
				hcRefused(t, "inventory while waiting", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 1)
				cxEqual(t, "owner unchanged while waiting", hcInnerOf(u.owner), before)
				u.held(t, "source held while waiting")
				u.same(t, "protection while waiting", hold)
				if tc.closes {
					u.owner.CloseV1()
				} else {
					release()
				}
				synctest.Wait()
				cxEqual(t, "returned after the wait", len(result), 1)
				cxEqual(t, "currency calls after the wait", u.source.calls, 1)
				u.same(t, "protection after the wait", hold)
				if !tc.closes {
					u.admitted(t, <-result, uint64(180*len(want)), want...)
					return
				}
				initWant{outcome: 2, candidate: 1}.check(t, <-result)
				hcRefused(t, "inventory after close", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 1)
				before.closed = true
				cxEqual(t, "owner unchanged after close", hcInnerOf(u.owner), before)
				u.released(t, release, before)
			})
		})
	}
	initTwoGuards(t)
	initRefusedBeforeWait(t)
}

// initTwoGuards releases two independent guards one after the other. The call waits until the last release.
func initTwoGuards(t *testing.T) {
	for name, received := range map[string]initRecords{"empty": nil, "child": {initSet().child}} {
		t.Run("two-guards-"+name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := initNew(t, initLimits(), received...)
				first, last := initHeld(t, u.owner), initHeld(t, u.owner)
				defer u.leave(last)
				defer u.leave(first)
				before, result := hcInnerOf(u.owner), u.start()
				synctest.Wait()
				cxEqual(t, "returned while two guards were held", len(result), 0)
				hcRefused(t, "inventory under two guards", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 1)
				cxEqual(t, "owner unchanged under two guards", hcInnerOf(u.owner), before)
				first()
				synctest.Wait()
				cxEqual(t, "returned while the last guard was held", len(result), 0)
				hcRefused(t, "inventory under the last guard", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 1)
				before.guards = 1
				cxEqual(t, "owner unchanged under the last guard", hcInnerOf(u.owner), before)
				last()
				synctest.Wait()
				cxEqual(t, "returned after the last release", len(result), 1)
				u.admitted(t, <-result, uint64(180*len(received)), received...)
			})
		})
	}
}

// initRefusedBeforeWait holds a guard that the refusals do not wait for.
func initRefusedBeforeWait(t *testing.T) {
	for _, tc := range []struct {
		name     string
		retained uint64
		set      func() initRecords
		change   func(*initUse)
		want     initWant
	}{
		{"superseded-empty-before-wait", 4096, func() initRecords { return nil }, func(u *initUse) { u.source.revision++ }, initWant{outcome: 3}},
		{"zero-source-empty-before-wait", 4096, func() initRecords { return nil }, initUnnamed, initWant{outcome: 4, candidate: 5}},
		{"other-chain-child-before-wait", 4096, func() initRecords { return initRecords{initSet().child} }, func(u *initUse) { u.in.genesis.ChainID[0] ^= 1 }, initWant{outcome: 4, message: "genesis chain_id mismatch"}},
		{"capacity-before-wait", 252, func() initRecords { return initRecords{initSet().root} }, func(*initUse) {}, initWant{outcome: 5, candidate: 12}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				limits := initLimits()
				limits.MaxRetainedBytes = tc.retained
				u := initNew(t, limits, tc.set()...)
				tc.change(u)
				release := initHeld(t, u.owner)
				defer u.leave(release)
				before, hold := hcInnerOf(u.owner), u.hold()
				result := u.start()
				synctest.Wait()
				cxEqual(t, "refused without waiting", len(result), 1)
				tc.want.check(t, <-result)
				hcRefused(t, "next inventory", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 1)
				u.settled(t, 1, hold)
				cxEqual(t, "owner unchanged", hcInnerOf(u.owner), before)
				u.released(t, release, before)
			})
		})
	}
}

// initParkedLatch lets a second call establish the owner, whose source then becomes unknown, while the first call stays
// parked. It ends that wait only afterwards.
func initParkedLatch(t *testing.T) {
	for name, received := range map[string]initRecords{"empty": nil, "child": {initSet().child}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := initNew(t, initLimits(), received...)
				hold, rival := u.hold(), initFor(u.owner, received...)
				release := initHeld(t, u.owner)
				defer u.leave(release)
				result := u.start()
				synctest.Wait()
				cxEqual(t, "returned while a guard was held", len(result), 0)
				u.free(t)
				u.same(t, "protection while waiting", hold)
				var latched hcInner
				initUnguarded(u.owner, func() {
					rival.admitted(t, rival.call(), uint64(180*len(received)), received...)
					initLatch(t, u.owner)
					latched = hcInnerOf(u.owner)
				})
				synctest.Wait()
				cxEqual(t, "returned before the guard release", len(result), 0)
				release()
				synctest.Wait()
				cxEqual(t, "returned after the wait", len(result), 1)
				initWant{outcome: 2, candidate: 2}.check(t, <-result)
				hcRefused(t, "next inventory", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 3)
				u.settled(t, 1, hold)
				rival.settled(t, 1, rival.kept)
				cxEqual(t, "latched owner unchanged", hcInnerOf(u.owner), latched)
			})
		})
	}
}

// initUnguarded runs f with the guard count set to zero and restores the count, but not under a held mutex, which
// would hide the failure. It wakes no waiting call, so that call sees the changes of f only when its guard is released.
func initUnguarded(o *HeaderCandidateOwner148V1, f func()) {
	o.mu.Lock()
	held := o.guards
	o.guards = 0
	o.mu.Unlock()
	defer func() {
		if o.mu.TryLock() {
			o.guards = held
			o.mu.Unlock()
		}
	}()
	f()
}

// initHeld takes a guard on an unestablished owner; a second release is a no-op.
func initHeld(t *testing.T, o *HeaderCandidateOwner148V1) func() {
	t.Helper()
	current, release := hcGuard(t, o, 1)
	if current {
		release()
		t.Fatal("guard of an unestablished owner is current")
	}
	return release
}

// released ends the guard after a refusal and requires that nothing is applied then. It runs inside a bubble.
func (u *initUse) released(t *testing.T, release func(), before hcInner) {
	t.Helper()
	release()
	synctest.Wait()
	hcRefused(t, "inventory after the guard release", u.inventory(t), consensus.HeaderCandidateIncompleteV1, before.version)
	before.guards = 0
	cxEqual(t, "owner unchanged after the guard release", hcInnerOf(u.owner), before)
}

// leave releases the guard at the end of a case, but not under a held mutex, which would hide the failure.
func (u *initUse) leave(release func()) {
	if u.owner.mu.TryLock() {
		u.owner.mu.Unlock()
		release()
	}
}

// start runs the call in a second goroutine and delivers its result once.
func (u *initUse) start() chan initResult {
	result := make(chan initResult, 1)
	go func() { result <- u.call() }()
	return result
}

// initRival repeats the case, because a publication outside the mutex hold of its gate shows only on some schedules.
func initRival(t *testing.T) {
	for name, set := range map[string]func() initRecords{
		"empty": func() initRecords { return nil },
		"child": func() initRecords { return initRecords{initSet().child} },
	} {
		t.Run(name, func(t *testing.T) {
			for range 100 {
				synctest.Test(t, func(t *testing.T) { initRivalOnce(t, set) })
			}
		})
	}
}

// initRivalOnce parks two calls with the same received set under one guard; one establishes and the other is refused.
func initRivalOnce(t *testing.T, set func() initRecords) {
	first := initNew(t, initLimits(), set()...)
	uses := [2]*initUse{first, initFor(first.owner, first.source.received...)}
	release := initHeld(t, first.owner)
	defer first.leave(release)
	before := hcInnerOf(first.owner)
	results := [2]chan initResult{uses[0].start(), uses[1].start()}
	synctest.Wait()
	for i, u := range uses {
		cxEqual(t, "currency calls before the wait", u.source.calls, 1)
		cxEqual(t, "returned while a guard was held", len(results[i]), 0)
	}
	first.free(t)
	for _, u := range uses {
		u.same(t, "protection while both wait", u.kept)
	}
	cxEqual(t, "owner unchanged while both wait", hcInnerOf(first.owner), before)
	release()
	synctest.Wait()
	cxEqual(t, "both returned after the wait", len(results[0])+len(results[1]), 2)
	cxEqual(t, "currency calls after the wait", [2]int{uses[0].source.calls, uses[1].source.calls}, [2]int{1, 1})
	won, lost := <-results[0], <-results[1]
	winner := uses[0]
	if won.decision.Outcome != HeaderContextOK148V1 {
		winner, won, lost = uses[1], lost, won
	}
	initWant{outcome: 2, candidate: 14}.check(t, lost)
	want := set()
	winner.admitted(t, won, uint64(180*len(want)), want...)
	for _, u := range uses {
		u.settled(t, 1, u.kept)
	}
}

// initClosing closes the owner on another goroutine without an order to the call, from before the first owner check or
// from inside the currency call. Repetition and a varying number of yields give both orders a chance. In half of the
// runs the close has returned before the call goes on.
func initClosing(t *testing.T) {
	for _, point := range []string{"before-call", "in-currency-call"} {
		for name, received := range map[string]initRecords{"empty": nil, "child": {initSet().child}} {
			t.Run(point+"-"+name, func(t *testing.T) {
				for i := range 400 {
					initClosingOnce(t, point, i%8, i%16 >= 8, received)
				}
			})
		}
	}
}

// initClosedCalls is the number of currency calls before the refusal of a closed owner. A close that races the first owner
// check leaves none or one.
func initClosedCalls(point string, finished bool, calls int) int {
	switch {
	case point == "in-currency-call":
		return 1
	case finished:
		return 0
	}
	return min(calls, 1)
}

// initClosingOnce admits the complete result or the closed owner, and then the inventory of that outcome. After a
// finished close it admits only the closed owner. In both outcomes the version was final when the close returned.
func initClosingOnce(t *testing.T, point string, yields int, finished bool, received initRecords) {
	t.Helper()
	u := initNew(t, initLimits(), received...)
	before := hcInnerOf(u.owner)
	before.closed = true
	closed := make(chan struct{})
	var atClose uint64
	start := func() {
		go func() { defer close(closed); u.owner.CloseV1(); atClose = u.owner.VersionV1() }()
		for range yields {
			runtime.Gosched()
		}
		if finished {
			hcWithin(t, "close before the call", func() { <-closed })
		}
	}
	u.source.answer = func() (bool, error) {
		if point == "in-currency-call" {
			start()
		}
		return true, nil
	}
	if point == "before-call" {
		start()
	}
	got := u.call()
	if point == "in-currency-call" {
		cxEqual(t, "currency calls that start the close", u.source.calls, 1)
	}
	hcWithin(t, "close", func() { <-closed })
	if finished || got.decision.Outcome != HeaderContextOK148V1 {
		initWant{outcome: 2, candidate: 1}.check(t, got)
		hcRefused(t, "inventory of the refused owner", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 1)
		cxEqual(t, "version at the close of the refused owner", atClose, uint64(1))
		u.settled(t, initClosedCalls(point, finished, u.source.calls), u.kept)
		cxEqual(t, "refused owner", hcInnerOf(u.owner), before)
		return
	}
	cxDecision(t, "admitted", got.decision, 0, 0, 0, nil)
	cxEqual(t, "receipt", got.pub, HeaderCandidatePublication148V1{Changed: true, Version: 2, Added: hcHashes(received...), Retired: [][32]byte{}})
	hcRefused(t, "inventory of the closed owner", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 2)
	cxEqual(t, "version at the close of the admitted owner", atClose, uint64(2))
	u.used(t)
	u.settled(t, 1, u.kept)
	admitted := initEstablished(received)
	admitted.closed = true
	cxEqual(t, "admitted owner after the close", hcInnerOf(u.owner), admitted)
}

// initUnwind leaves the call by panic or Goexit inside the currency call, on a joined goroutine.
func initUnwind(t *testing.T) {
	marker := &struct{ name string }{"currency"}
	for _, tc := range []struct {
		name string
		exit func()
		want any
	}{
		{"panic", func() { panic(marker) }, marker},
		{"goexit", runtime.Goexit, nil},
	} {
		for name, received := range map[string]initRecords{"empty": nil, "child": {initSet().child}} {
			t.Run(tc.name+"-"+name, func(t *testing.T) {
				u := initNew(t, initLimits(), received...)
				before, hold := hcInnerOf(u.owner), u.hold()
				u.source.answer = func() (bool, error) { tc.exit(); return true, nil }
				var recovered any
				var unwound initIdentity
				returned := false
				done := make(chan struct{})
				go func() {
					defer close(done)
					defer func() {
						recovered = recover()
						unwound = u.identity()
					}()
					u.call()
					returned = true
				}()
				hcWithin(t, "unwound call", func() { <-done })
				cxEqual(t, "normal suffix ran", returned, false)
				cxEqual(t, "original unwind", recovered == tc.want, true)
				hcRefused(t, "inventory after unwind", u.inventory(t), consensus.HeaderCandidateIncompleteV1, 1)
				cxEqual(t, "protection during the unwind", unwound == hold.identity, true)
				u.settled(t, 1, hold)
				cxEqual(t, "owner unchanged", hcInnerOf(u.owner), before)
				u.next(t)
			})
		}
	}
}

// initRetention funds exactly one record of unit work: 252 fixed bytes and one Work byte, under a snapshot ceiling
// of 4096, under one that is the inventory of the record and below the retained bytes, and under one below that inventory.
func initRetention(t *testing.T) {
	for _, ceiling := range []uint64{4096, 180} {
		t.Run(fmt.Sprintf("snapshot-ceiling-%d", ceiling), func(t *testing.T) {
			limits := initLimits()
			limits.MaxRetainedBytes, limits.MaxSnapshotBytes = 253, ceiling
			u := initNew(t, limits, initSet().root)
			u.admitted(t, u.call(), 180, initSet().root)
		})
	}
	t.Run("snapshot-ceiling-179", initBelowInventory)
	for name, received := range map[string]initRecords{"empty": nil, "child": {initSet().child}} {
		t.Run("version-before-capacity-"+name, func(t *testing.T) {
			low := initLimits()
			low.MaxRetainedBytes = 252
			last := initNew(t, low, received...)
			last.owner.version.Store(math.MaxUint64)
			last.refuse(t, initWant{outcome: 5, candidate: 11})
		})
	}
}

// initBelowInventory admits one record on an owner whose snapshot ceiling refuses its inventory. The record is retained.
func initBelowInventory(t *testing.T) {
	limits, want := initLimits(), initSet().root
	limits.MaxRetainedBytes, limits.MaxSnapshotBytes = 253, 179
	u := initNew(t, limits, initSet().root)
	got := u.call()
	cxDecision(t, "admitted", got.decision, 0, 0, 0, nil)
	cxEqual(t, "receipt", got.pub, HeaderCandidatePublication148V1{Changed: true, Version: 2, Added: hcHashes(want), Retired: [][32]byte{}})
	hcRefused(t, "inventory above the snapshot ceiling", u.inventory(t), consensus.HeaderCandidateCapacityRefusedV1, 2)
	r, ok := u.owner.LookupV1(want.Hash)
	cxEqual(t, "record admitted", ok, true)
	cxEqual(t, "retained record", r, want)
	var raw [148]byte
	cxEqual(t, "header admitted", u.owner.Header148V1(want.Hash, &raw), true)
	cxEqual(t, "retained header", raw, want.Raw)
	u.used(t)
	u.settled(t, 1, u.kept)
	cxEqual(t, "owner after the admission", hcInnerOf(u.owner), initEstablished(initRecords{want}))
}

// initRoom varies only the caller's inventory room after an admitted set.
func initRoom(t *testing.T) {
	h := initSet()
	for _, tc := range []struct {
		name     string
		room     uint64
		received initRecords
	}{
		{"genesis", 180, initRecords{h.root}},
		{"child", 180, initRecords{h.child}},
		{"genesis-child", 328, initRecords{h.root, h.child}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := initNew(t, initLimits(), tc.received...)
			cxDecision(t, "admitted", u.call().decision, 0, 0, 0, nil)
			u.free(t)
			hcRefused(t, "one byte short", u.owner.Inventory148V1(tc.room-1), consensus.HeaderCandidateCapacityRefusedV1, 2)
			inv := u.owner.Inventory148V1(tc.room)
			cxEqual(t, "inventory version", inv.Version, uint64(2))
			hcInvExact(t, "exact room", inv, tc.received[len(tc.received)-1:], tc.received, tc.room)
			u.used(t)
			u.settled(t, 1, u.kept)
		})
	}
}

// initAliasing changes the integers and the records that the caller supplied, the publication, the returned receipt and
// the returned inventory. The first lookup of each record comes after that.
func initAliasing(t *testing.T) {
	for _, tc := range initShapes()[1:] {
		t.Run(tc.name, func(t *testing.T) {
			supplied, want := tc.set(initSet()), tc.set(initSet())
			u := initNew(t, initLimits(), supplied...)
			got := u.call()
			inv := u.inventory(t)
			cxDecision(t, "admitted", got.decision, 0, 0, 0, nil)
			cxEqual(t, "receipt", got.pub, HeaderCandidatePublication148V1{Changed: true, Version: 2, Added: hcHashes(want...), Retired: [][32]byte{}})
			hcInvExact(t, "inventory", inv, want[len(want)-1:], want, tc.payload)
			u.settled(t, 1, u.kept)
			for i := range supplied {
				supplied[i].Work.SetInt64(77)
				supplied[i] = HeaderCandidateRecord148V1{}
				got.pub.Added[i][0] ^= 1
				inv.Headers[i][0] ^= 1
			}
			inv.Tips[0][0] ^= 1
			clear(u.in.genesis.Published)
			for i := range want {
				r, ok := u.owner.LookupV1(want[i].Hash)
				cxEqual(t, "record retained", ok, true)
				cxEqual(t, "retained Work", r.Work.Cmp(want[i].Work), 0)
				cxEqual(t, "retained record", r, want[i])
			}
			next := u.owner.Inventory148V1(4096)
			cxEqual(t, "next inventory version", next.Version, uint64(2))
			hcInvExact(t, "next inventory", next, want[len(want)-1:], want, tc.payload)
			u.used(t)
		})
	}
}
