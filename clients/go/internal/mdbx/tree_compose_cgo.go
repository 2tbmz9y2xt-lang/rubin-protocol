//go:build cgo && (darwin || linux) && (amd64 || arm64)

package mdbx

/*
#include "../../../../third_party/libmdbx/mdbx.h"
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"sort"
)

// ---- tree_compose_cgo.go (owner L5a) ----

const treeReaderBytesV1 uint64 = 1184 // R: Reader216 + body visit728 + two amended objects160 + seek copy80.

// treeStepBytesV1 is the per-primitive charge W + F_fixed + C + R (D12-E, D14-2, D33), made before the body read.
const treeStepBytesV1 = treeWindowBytesV1 + treeFixedBytesV1 + treeControlBytesV1 + treeReaderBytesV1

type treeSourceV1 func(position treePositionV1, old *Reader, rec *treeRecorderV1) error

func (source treeSourceV1) TreeDeltaV1(position TreePositionV1, old *Reader, sink *TreeDeltaSinkV1) error {
	return source(treePositionV1(position), old, sink.recorder)
}

// treeAdmittedPrimitiveV1 converts only the reached record after its step charge.
func treeAdmittedPrimitiveV1(p *TreePrimitiveV1) treePrimitiveV1 {
	return treePrimitiveV1{
		direction: uint8(p.Direction), kind: uint8(p.Kind), undo: uint8(p.Undo),
		generation: p.Generation, height: p.Height, block: p.Block, endpoint: p.Endpoint,
	}
}

type treePlanV1 struct {
	primitives       []TreePrimitiveV1 // immutable caller backing borrowed through completion
	pair             []ownedMutation
	consulted        []ownedConsulted
	proof            func(*TreeDeltaReportV1) error // TreeOperationV1.Proof
	report           *TreeDeltaReportV1             // step-5 charged backing, filled at the writer; nil without proof
	slot             []byte                         // step-5 owned TreeOperationV1.HeaderSlot as Hash||Header; nil without a slot
	inventory        *entryInventoryStateV1
	context          CanonicalContextWindowV1 // owned Pair.ContextConsulted; Count 0 encodes no window
	prepaidReadBytes uint64
	scope            *largeImageScope // owned pair-only physical scope; nil otherwise, exclusive with context
	tip              *canonicalTipCell
	preserveReplay   bool
	exactEmpty       bool // owned Pair.exactEmpty
}

// The meta rows of an exact-empty store and of the same store after its first empty pair.
const (
	treeEmptyMetaRowsV1 uint64 = 3
	treePairMetaRowsV1  uint64 = 8
)

// residualPresentV1 reports whether the plan has one residual scope: the physical scope or the context window.
func (p *treePlanV1) residualPresentV1() bool {
	return p.scope != nil || p.context.Count != 0
}

// residualScopeV1 is the plan's residual scope value, built where a comparison copies it.
func (p *treePlanV1) residualScopeV1() largeImageScope {
	if p.scope != nil {
		return *p.scope
	}
	return contextTreeScopeV1(p.context)
}

// treeScopeV1 is one position's slots (op or the truth evaluator, D30, D35): the Reader slot, the recorder slot and
// the unwind capture recorded. call is the Source call wrapper, created once per scope before primitive 0 (D34).
type treeScopeV1 struct {
	s              *Store
	old            *C.MDBX_txn
	plan           *treePlanV1
	position       treePositionV1
	ledger         treeLedgerV1
	t              *treeSectionV1
	rb             *treeReadbackStateV1
	j              int
	reader         *Reader
	rec            *treeRecorderV1
	recorded       error
	unwind         treeUnwindV1
	call           func() error
	held           bool   // W + F_fixed + C + R of j is charged
	events         uint32 // max_j EventCount_j at the writer
	observation    TreeObservationV1
	delta          *treeDeltaV1 // selected frozen writer descriptors through reserve/write
	bounded        bool
	enclosing      bool            // selected checker and regeneration own index -1
	frozen         [2]*treeDeltaV1 // separately charged per-role owners; never a projection
	lagObservation TreeObservationV1
	storedBody     treeBodyV1
	bodyHeld       uint64 // one protected stored backing; numeric grant survives crossing
}

// treeComposeV1 is the frame-held state of one updateTreeLockedV1 call: the captured outcome and index (D17 item 3)
// and every engine charge op still holds.
type treeComposeV1 struct {
	writer    *treeScopeV1
	outcome   updateNativeOutcome
	index     int
	unwind    treeUnwindV1
	done      bool   // op assigned outcome on a normal path
	committed bool   // commitV1 was entered
	proving   bool   // the Proof frame was entered: a writer unwind reports index -1
	heldR     uint64 // S_r + B_r
}

func newTreeScopeV1(s *Store, old *C.MDBX_txn, plan *treePlanV1, position treePositionV1, ledger treeLedgerV1) *treeScopeV1 {
	e := &treeScopeV1{s: s, old: old, plan: plan, position: position, ledger: ledger, bounded: treeBoundedPlanV1(plan)}
	if len(plan.primitives) != 0 {
		e.call = e.sourceV1
	}
	return e
}

func (e *treeScopeV1) sourceV1() error {
	return e.plan.primitives[e.j].Source.TreeDeltaV1(TreePositionV1(e.position), e.reader, &TreeDeltaSinkV1{recorder: e.rec})
}

// slotV1 is the scope's one deferred slot function: a Reader still in its slot means the call did not return (a
// provider Goexit), so it is expired and its cell retired before the recorder expires and R_j is captured (D35).
func (e *treeScopeV1) slotV1() {
	if e.reader != nil {
		e.reader.expire().retire()
		e.rec.expireV1()
		e.recorded = joinErrors(e.reader.failure, e.rec.failureV1())
		e.reader = nil
	}
	if e.rec != nil {
		e.rec.expireV1()
		e.rec.releaseV1()
		e.rec.window, e.rec.body, e.rec.coverage.CurrentBody = nil, treeBodyV1{}, nil
		e.rec = nil
	}
	for j := range e.frozen {
		e.retireFrozenV1(j)
	}
	e.storedBody = treeBodyV1{}
	if e.bodyHeld != 0 {
		e.ledger.releaseV1(e.bodyHeld)
		e.bodyHeld = 0
	}
}

// retireFrozenV1 releases one frozen descriptor/window/control owner once.
func (e *treeScopeV1) retireFrozenV1(j int) {
	if d := e.frozen[j]; d != nil {
		d.rec.releaseV1()
		d.rec.window, d.rec.body, d.rec.coverage.CurrentBody = nil, treeBodyV1{}, nil
		d.original = nil
		e.frozen[j] = nil
		e.ledger.releaseV1(treeStepBytesV1)
	}
}

// treeExactV1 reports whether provider is exactly f: interface identity for every dynamic type of f (D39). Every f is
// a pointer-typed engine value, so the comparison cannot panic.
func treeExactV1(provider, f error) bool {
	return any(provider) == any(f)
}

// treePrimaryV1 is the D12-G1 provider primary: providerErr, then the Reader's and the recorder's failure in that order.
func treePrimaryV1(provider, reader, sink error) error {
	primary := provider
	for _, f := range [2]error{reader, sink} {
		if f != nil && !treeExactV1(provider, f) {
			primary = joinErrors(primary, f)
		}
	}
	return primary
}

// invokeV1 runs Source j over a fresh provider Reader. When the call returns, the Reader is expired and its cell
// retired, then the recorder expires, then the primary is read (D13-9, D35); on a recovered panic it is R_j.
func (e *treeScopeV1) invokeV1() error {
	e.reader = e.s.newUpdateReaderV1(e.old)
	unwind, providerErr := treeCallV1(e.call)
	e.reader.expire().retire()
	e.rec.expireV1()
	primary := treePrimaryV1(providerErr, e.reader.failure, e.rec.failureV1())
	e.reader = nil
	e.unwind = unwind
	return primary
}

// treePairBodyV1 is the Pair mutation of blocks-v1[block], if any (D13-5, D14-4).
func treePairBodyV1(pair []ownedMutation, block [32]byte) *ownedMutation {
	for i := range pair {
		if pair[i].dbi.Rank == 4 && bytes.Equal(pair[i].key, block[:]) {
			return &pair[i]
		}
	}
	return nil
}

// bodyV1 binds j's held body, Pair literal, or protected ORIGINAL OLD row.
func (e *treeScopeV1) bodyV1(p *TreePrimitiveV1) (treeBodyV1, error) {
	block := p.Block
	if c := p.Coverage; c != nil && c.BodyKind == 3 {
		return treeHeldBodyV1(e.checkedV1(), block, c.CurrentBody)
	}
	mutation := treePairBodyV1(e.plan.pair, block)
	if mutation != nil && mutation.after == AfterLiteral {
		return treeBodyV1{bytes: mutation.literal, pair: true}, nil
	}
	body, err := treeStoredBodyV1(e.checkedV1(), block)
	body.pair = mutation != nil
	if err == nil && e.bounded && p.Coverage.BodyKind == 2 {
		return e.retainBodyV1(body)
	}
	return body, err
}

// retainBodyV1 funds the protected body before it outlives the initial read.
func (e *treeScopeV1) retainBodyV1(body treeBodyV1) (treeBodyV1, error) {
	if e.bodyHeld != 0 {
		body.bytes = e.storedBody.bytes
		return body, nil
	}
	n := uint64(len(body.bytes))
	err := e.ledger.chargeV1(n)
	if err != nil {
		return treeBodyV1{}, err
	}
	e.storedBody, e.bodyHeld = body, n
	return body, nil
}

func (e *treeScopeV1) checkedV1() treeOldV1 {
	if e.rb != nil {
		return e.rb.oldV1()
	}
	return e.t.oldV1(true)
}

func (e *treeScopeV1) uncheckedV1() treeOldV1 {
	if e.rb != nil {
		return e.rb.oldV1()
	}
	return e.t.oldV1(false)
}

func (e *treeScopeV1) emitterV1() treeEmitterV1 {
	if e.rb != nil {
		return e.rb.emitterV1()
	}
	return e.t.writerV1()
}

// stepV1 runs primitive j (I-SEQ steps 1-8). A nil error with e.unwind.kind != 0 is a recovered provider panic.
func (e *treeScopeV1) stepV1(j int) error {
	e.j = j
	e.enclosing = false
	err := e.ledger.chargeV1(treeStepBytesV1)
	if err != nil {
		return err
	}
	e.held = true
	prim := treeAdmittedPrimitiveV1(&e.plan.primitives[j])
	body, err := e.bodyV1(&e.plan.primitives[j])
	if err != nil {
		return err
	}
	e.rec = newTreeRecorderV1(e.position, prim, body, make([]byte, treeWindowBytesV1), e.ledger)
	e.bindCoverageV1(j, &prim)
	err = e.invokeV1()
	if err != nil || e.unwind.kind != 0 {
		return err
	}
	err = e.deltaV1(&prim)
	if err != nil {
		return err
	}
	if e.delta != nil {
		return nil // the selected writer retains its recorder through reserve/write
	}
	e.retireStepV1()
	return nil
}

// bindCoverageV1 keeps each frozen role's diagnostic and mode independently.
func (e *treeScopeV1) bindCoverageV1(j int, prim *treePrimitiveV1) {
	e.rec.referenceOnly = e.bounded && prim.kind != treeKindDirectApplyV1
	coverage := e.plan.primitives[j].Coverage
	if coverage == nil {
		return
	}
	e.rec.coverage = *coverage
	if e.bounded && j != 0 {
		e.lagObservation = TreeObservationV1{DatabaseID: coverage.DatabaseID, Generation: prim.generation, Block: prim.block, Height: prim.height, Primitive: j, Position: TreePositionV1(e.position)}
		e.rec.observation = &e.lagObservation
		return
	}
	e.observation = TreeObservationV1{DatabaseID: coverage.DatabaseID, Generation: prim.generation, Block: prim.block, Height: prim.height, Primitive: j, Position: TreePositionV1(e.position)}
	e.rec.observation = &e.observation
}

// retireStepV1 retires writer work before strict readback allocates its own.
func (e *treeScopeV1) retireStepV1() {
	e.rec.releaseV1()
	e.rec, e.delta = nil, nil
	e.held = false
	e.ledger.releaseV1(treeStepBytesV1)
}

// deltaV1 is steps 3-7: finish, resolve, the writer-only fold, apply and node emission.
func (e *treeScopeV1) deltaV1(prim *treePrimitiveV1) error {
	d, err := e.rec.finishV1()
	if err != nil {
		return err
	}
	e.events = max(e.events, e.rec.eventCount)
	err = d.resolveV1(e.checkedV1())
	if err != nil {
		return err
	}
	if e.rb == nil {
		err = treeFoldV1(e.checkedV1(), prim.generation, prim.endpoint, e.s.databaseID, d.leavesV1(), e.ledger, e.rec.observation)
		if err != nil {
			return err
		}
	}
	if e.bounded {
		d.original = e.uncheckedV1()
		return e.boundedDeltaV1(d, prim)
	}
	err = d.applyV1(e.emitterV1())
	if err != nil {
		return err
	}
	e.reportV1(d)
	return treeEmitNodesV1(e.uncheckedV1(), prim.generation, prim.endpoint, e.s.databaseID, d.leavesV1(), e.emitterV1(), e.ledger, e.rec.observation)
}

// boundedDeltaV1 freezes the writer prefix for later complete checking, or
// immediately folds both complete strict predicates at the readback position.
func (e *treeScopeV1) boundedDeltaV1(d *treeDeltaV1, prim *treePrimitiveV1) error {
	if e.rb == nil {
		e.delta = d
		return nil
	}
	e.enclosing = true
	return e.regenerateV1(d, prim, treeBoundedReadbackEmitterV1{e.rb})
}

// regenerateV1 consumes the frozen original-event delta and one paired walker.
func (e *treeScopeV1) regenerateV1(d *treeDeltaV1, prim *treePrimitiveV1, emit treeEmitterV1) error {
	err := d.applyV1(emit)
	if err != nil {
		return err
	}
	return treeEmitNodesV1(e.uncheckedV1(), prim.generation, prim.endpoint, e.s.databaseID, d.leavesV1(), emit, e.ledger, d.rec.observation)
}

// reportV1 captures primitive j's report values at the writer from its applied derivation: the role's first
// primitive supplies the ORIGINAL counter it read, every primitive the counter it emitted into P, and j its undo record.
func (e *treeScopeV1) reportV1(d *treeDeltaV1) {
	report := e.plan.report
	if report == nil || e.rb != nil {
		return
	}
	role := &report.Current
	if e.j != 0 {
		role = &report.Lag
	}
	if !role.Present {
		role.Present, role.Generation = true, d.rec.prim.generation
		role.BytesBefore, role.CountBefore = d.parentBytes, d.parentCount
	}
	role.BytesAfter, role.CountAfter = binary.BigEndian.Uint64(d.keys.counter[:8]), binary.BigEndian.Uint64(d.keys.counter[8:])
	report.Undo[e.j] = treeUndoRecordV1(d)
}

// treeUndoEffectsV1 maps familyEffectV1 to the physical undo-family effect.
var treeUndoEffectsV1 = [4]TreeUndoFamilyEffectV1{
	treeEffectNoneV1: TreeUndoFamilyNoneV1, treeEffectReferV1: TreeUndoFamilyKeptV1,
	treeEffectAbsentV1: TreeUndoFamilyDeletedV1, treeEffectPresentV1: TreeUndoFamilyWrittenV1,
}

// treeUndoRecordV1 is one primitive's undo record: the family entries are the checked before subset of a forward
// primitive and the checked after subset of an inverse one.
func treeUndoRecordV1(d *treeDeltaV1) TreeUndoChargeV1 {
	effect := treeUndoEffectsV1[d.familyEffectV1()]
	switch {
	case effect == TreeUndoFamilyNoneV1:
		return TreeUndoChargeV1{}
	case d.forwardV1():
		return TreeUndoChargeV1{Effect: effect, Entries: d.beforeCount, Bytes: d.beforeBytes}
	}
	return TreeUndoChargeV1{Effect: effect, Entries: d.afterCount, Bytes: d.afterBytes}
}

// treeIndexV1 counts the role's owned canonical-v1 (rank 2) Pair targets that become present or absent; a
// replacement and canonical-owner-v1 (rank 7) rows are not counted.
func treeIndexV1(role *TreeRoleDeltaV1, pair []ownedMutation) {
	for i := range pair {
		if role.Present && treeIndexRowV1(&pair[i], role.Generation) {
			treeIndexCountV1(role, &pair[i])
		}
	}
}

func treeIndexRowV1(m *ownedMutation, generation uint64) bool {
	return m.dbi == schemaDBIs[2] && len(m.key) >= 8 && binary.BigEndian.Uint64(m.key) == generation
}

func treeIndexCountV1(role *TreeRoleDeltaV1, m *ownedMutation) {
	switch {
	case !m.beforePresent && m.after == AfterLiteral:
		role.IndexAdded++
	case m.beforePresent && m.after == AfterAbsent:
		role.IndexRemoved++
	}
}

// loopV1 runs every primitive in index order and stops at the first result or unwind; it reports the stop.
func (e *treeScopeV1) loopV1() (bool, error) {
	for j := range e.plan.primitives {
		err := e.stepV1(j)
		if err != nil || e.unwind.kind != 0 {
			return true, err
		}
		if e.delta != nil {
			e.frozen[j] = e.delta
			e.rec, e.delta, e.held = nil, nil, false
		}
	}
	return false, nil
}

// updateTreeLockedV1 runs F1 steps 6-9 for an admitted borrowed-primitive / owned-Pair plan under s.operations held by the caller.
// Its op closure assigns a frame-held updateNativeOutcome and index on every exit, deferred cleanup included;
// *out receives err and poisoned field by field from it. On Goexit, truth, stage, index and the primary-vs-cleanup
// split are read from that captured value, never from *out. Precondition: every primitive Generation != 0, and no Block is in both a forward and an inverse primitive (L5b phase P, D27).
func (s *Store) updateTreeLockedV1(old *C.MDBX_txn, ledger treeLedgerV1, plan *treePlanV1) (CommitTruth, UpdateStage, int, treeUnwindV1, error) {
	c := &treeComposeV1{writer: newTreeScopeV1(s, old, plan, treeWriterV1, ledger), index: -1}
	_, unwind := runTreeLockedV1(c.opV1)
	if plan.inventory != nil {
		plan.inventory.entry.retireEntryV1()
	}
	cleanup, oldRetained := updateAbortOld(old)
	if unwind.kind != 0 && c.outcome.primary == nil {
		return c.outcome.truth, c.outcome.stage, c.index, unwind, s.treeUnwoundV1(c.outcome, old, cleanup, oldRetained)
	}
	truth, stage, err := s.applyUpdateOutcome(c.outcome, old, cleanup, oldRetained)
	return truth, stage, c.index, unwind, err
}

// treeUnwoundV1 is the nil-primary law of D3 P(b)/D4 WG(b): both aborts clean -> OPEN; a retained write or OLD ->
// POISONED_THREAD; any other abort or cleanup error -> CLOSED. No cleanup error becomes a primary (D17 item 3).
func (s *Store) treeUnwoundV1(outcome updateNativeOutcome, old *C.MDBX_txn, cleanup error, oldRetained bool) error {
	failure := joinErrors(outcome.secondary, cleanup)
	retained := updateRetained(outcome)
	if retained == nil && oldRetained {
		retained = old
	}
	if retained != nil {
		return s.poison(retained, failure).err
	}
	if failure == nil {
		return nil
	}
	_, failure = s.consume(failure)
	return failure
}

func (c *treeComposeV1) opV1(out *transactionOutcome) treeUnwindV1 {
	defer c.cleanupV1(out)
	defer c.writer.slotV1()
	c.runV1()
	return c.unwind
}

// cleanupV1 is op's deferred cleanup (D4 T3), run after the slot function expired and released the recorder: it
// releases P and full heldR exactly once, then on a writer-position panic or Goexit aborts the write
// txn with R_j, and writes *out field by field from the captured outcome.
func (c *treeComposeV1) cleanupV1(out *transactionOutcome) {
	unwound := !c.done && !c.committed && c.writer.t != nil
	c.writer.plan.tip.retire()
	c.writer.plan.tip = nil
	c.releaseV1()
	if unwound {
		c.outcome, c.index = c.writer.t.abortV1(c.writer.recorded), c.unwoundIndexV1()
	}
	out.err = c.outcome.primary
	out.poisoned = c.outcome.retainedWrite != nil || c.outcome.retainedRead != nil
}

// unwoundIndexV1 assigns -1 to Proof and selected enclosing work; original
// Source/finish/resolve/pure-fold work retains its primitive index.
func (c *treeComposeV1) unwoundIndexV1() int {
	if c.proving || c.writer.enclosing {
		return -1
	}
	return c.writer.j
}

func (c *treeComposeV1) releaseV1() {
	w := c.writer
	if w.held {
		w.held = false
		w.ledger.releaseV1(treeStepBytesV1)
	}
	if w.t != nil && w.t.pBudgetV1() != 0 {
		w.ledger.releaseV1(w.t.pBudgetV1())
	}
	if c.heldR != 0 {
		w.ledger.releaseV1(c.heldR)
	}
	// Full heldR includes the shared S_r floor. The enclosing operation hold
	// releases H_final-S_r after reserve success, or all H before/refused reserve.
}

func treeCoveredV1(p []TreePrimitiveV1) bool { return len(p) != 0 && p[0].Coverage != nil }

// runV1 checks preflight, applies the plan and preserves the first failure or unwind.
func (c *treeComposeV1) runV1() {
	w := c.writer
	t, outcome := beginTreeSectionV1(w.s.env, w.s.dbis, w.old, w.ledger)
	if t == nil {
		c.outcome, c.done = outcome, true
		return
	}
	w.t = t
	t.covered = treeCoveredV1(w.plan.primitives)
	t.pairOnly, t.pairReadLimit = len(w.plan.primitives) == 0, w.plan.prepaidReadBytes
	var err error
	if w.plan.residualPresentV1() {
		err = t.pairPreflightScopedV1(w.plan.pair, w.plan.consulted, w.plan)
	} else {
		err = t.pairPreflightV1(w.plan.pair, w.plan.consulted)
	}
	if err == nil {
		err = c.snapshotMatchV1(treeEmptyMetaRowsV1, "OLD/write snapshot mismatch")
	}
	if err != nil {
		c.abortV1(err, -1)
		return
	}
	stopped, err := w.loopV1()
	if all(stopped, w.unwind.kind != 0) {
		c.unwind, w.recorded = w.unwind, err // P: R_j is the step-2 primary; cleanupV1 aborts after the release (T3)
		return
	}
	if stopped {
		c.abortV1(err, c.unwoundIndexV1())
		return
	}
	err = c.holdV1()
	if err != nil {
		c.abortV1(err, -1)
		return
	}
	c.commitV1()
}

func (c *treeComposeV1) abortV1(err error, index int) {
	c.outcome, c.index, c.done = c.writer.t.abortV1(err), index, true
}

// holdV1 emits the Pair, checks final Pair and ENTRY equality and, with at least one primitive, charges
// H_r = S_r + B_r with B_r = W + F_fixed + C + R + V + L2 + descSize x max_j EventCount_j (D13-14).
func (c *treeComposeV1) holdV1() error {
	w := c.writer
	if w.bounded {
		return c.boundedHoldV1()
	}
	if w.t.covered {
		return c.coveredHoldV1()
	}
	err := w.t.pairEmitV1(w.plan.pair)
	if err != nil {
		return err
	}
	if w.plan.residualPresentV1() {
		err = w.t.finalScopedV1(w.plan.pair, w.plan.consulted, w.plan)
	} else {
		err = w.t.finalV1(w.plan.pair, w.plan.consulted)
	}
	if err != nil {
		return err
	}
	err = c.snapshotMatchV1(treePairMetaRowsV1, "final update image mismatch")
	if err != nil {
		return err
	}
	return c.reserveV1()
}

// snapshotMatchV1 checks ENTRY equality of the write transaction. A plan bound to the exact-empty store then requires meta
// rows in meta-v1, no row in the eight other families and the exact catalog there; a failed read keeps its own error.
func (c *treeComposeV1) snapshotMatchV1(meta uint64, diag string) error {
	err := c.entryMatchV1(diag)
	if err != nil || !c.writer.plan.exactEmpty {
		return err
	}
	t := c.writer.t
	old, next, err := treeFamilyCountsV1(t.write, t.handles, meta, treePairMetaRowsV1)
	return imageMergeErrV1(old || next, err, diag)
}

// boundedHoldV1 reserves the complete future readback before the first write.
// Pair is emitted by the root callback, so the final root is never rewritten.
func (c *treeComposeV1) boundedHoldV1() error {
	w := c.writer
	w.enclosing = true
	err := w.boundedPreflightV1()
	if err != nil {
		return err
	}
	err = c.reserveV1()
	if err != nil {
		return err
	}
	for j := range w.plan.primitives {
		prim := treeAdmittedPrimitiveV1(&w.plan.primitives[j])
		emit := treeBoundedEmitterV1{section: w.t, writing: true}
		if j == len(w.plan.primitives)-1 {
			emit.pair = w.plan.pair
		}
		err = w.regenerateV1(w.frozen[j], &prim, emit)
		if err != nil {
			return err
		}
		w.retireFrozenV1(j)
	}
	return w.boundedFinalV1()
}

// boundedPreflightV1 preserves primitive-checker priority before replay observations.
func (w *treeScopeV1) boundedPreflightV1() error {
	if w.dirtyConsultedV1() {
		return updateInvalidBatch()
	}
	err := w.boundedCheckV1()
	if err != nil {
		return err
	}
	err = w.plan.replayOriginalV1(w.old, w.s.dbis)
	if err != nil {
		return err
	}
	return w.plan.replayMatchV1(w.t.write, w.s.dbis, "OLD/write snapshot mismatch")
}

// boundedFinalV1 completes existing auxiliary equality before replay observations.
func (w *treeScopeV1) boundedFinalV1() error {
	w.storedBody = treeBodyV1{}
	var err error
	if w.plan.residualPresentV1() {
		err = w.t.pairReadFinalV1(w.plan.pair, w.plan.consulted, w.plan.residualScopeV1())
	} else {
		err = w.t.pairReadFinalV1(w.plan.pair, w.plan.consulted)
	}
	if err != nil {
		return err
	}
	return w.plan.replayMatchV1(w.t.write, w.s.dbis, "final update image mismatch")
}

// dirtyConsultedV1 consumes no payload and builds no target list.
func (e *treeScopeV1) dirtyConsultedV1() bool {
	for _, d := range e.frozen {
		if d == nil {
			continue
		}
		for i := 0; i < len(d.rec.descs); {
			g := &d.rec.descs[i]
			i = int(g.last) + 1
			if g.flags&treeDescDirtyV1 != 0 && e.consultedUTXOV1(d.utxoKeyV1(g)) {
				return true
			}
		}
	}
	return false
}

// consultedUTXOV1 binary-searches the already admitted ordered observations.
func (e *treeScopeV1) consultedUTXOV1(key []byte) bool {
	rows := e.plan.consulted
	i := sort.Search(len(rows), func(i int) bool {
		return rows[i].dbi.Rank > 1 || rows[i].dbi.Rank == 1 && bytes.Compare(rows[i].key, key) >= 0
	})
	return i < len(rows) && rows[i].dbi.Rank == 1 && bytes.Equal(rows[i].key, key)
}

// boundedCheckV1 checks both complete frozen contributions before any write.
func (e *treeScopeV1) boundedCheckV1() error {
	for j := range e.plan.primitives {
		prim := treeAdmittedPrimitiveV1(&e.plan.primitives[j])
		err := e.regenerateV1(e.frozen[j], &prim, treeBoundedEmitterV1{section: e.t})
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *treeComposeV1) coveredHoldV1() error {
	w := c.writer
	err := w.t.freezeV1(w.plan.pair, w.plan.consulted)
	if err != nil {
		return err
	}
	err = c.reserveV1()
	if err != nil {
		return err
	}
	err = c.proofV1()
	if err != nil || c.unwind.kind != 0 {
		return err
	}
	err = w.t.headerSlotV1(w.plan)
	if err != nil {
		return err
	}
	err = w.t.flushV1(w.plan.pair)
	if err != nil {
		return err
	}
	if w.plan.residualPresentV1() {
		return w.t.finalScopedV1(w.plan.pair, w.plan.consulted, w.plan)
	}
	return w.t.finalV1(w.plan.pair, w.plan.consulted)
}

// proofV1 is the one Proof call (RUB-1748): after freezeV1 and reserveV1, before flushV1, through the writer-position
// wrapper. Its error is returned unchanged; a panic is captured in c.unwind and a Goexit unwinds through cleanupV1.
func (c *treeComposeV1) proofV1() error {
	plan := c.writer.plan
	if plan.proof == nil {
		return nil
	}
	treeIndexV1(&plan.report.Current, plan.pair)
	treeIndexV1(&plan.report.Lag, plan.pair)
	c.proving = true
	unwind, err := treeCallV1(c.proveV1)
	c.unwind = unwind
	return err
}

func (c *treeComposeV1) proveV1() error {
	return c.writer.plan.proof(c.writer.plan.report)
}

func (c *treeComposeV1) reserveV1() error {
	w := c.writer
	if len(w.plan.primitives) == 0 {
		return nil
	}
	// E is uint32, so this fixed base, 104E and nominal B_r+S_r fit uint64.
	br := treeStepBytesV1 + treeValueBytesV1 + treeNodeWorkBytesV1 + treeDescSizeV1*uint64(w.events)
	shortfall := uint64(0)
	if w.t.pairReadLimit < treeScratchBytesV1 {
		shortfall = treeScratchBytesV1 - w.t.pairReadLimit
	}
	n, err := treePairReadSizeV1(br, shortfall, false)
	if err != nil {
		return err
	}
	err = w.ledger.chargeV1(n)
	if err != nil {
		return err
	}
	c.heldR = br + treeScratchBytesV1
	w.t.pairReadLimit = max(w.t.pairReadLimit, treeScratchBytesV1)
	return nil
}

// commitV1 selects truthV1 or entryTruthV1; cleanupV1 owns an unwinding proof.
func (c *treeComposeV1) commitV1() {
	if c.unwind.kind != 0 {
		return // a Proof panic or Goexit: cleanupV1 aborts after the release (T3)
	}
	w := c.writer
	var truth treeTruthV1
	if len(w.plan.primitives) != 0 {
		truth = c.truthV1
	} else if w.plan.inventory != nil {
		truth = c.entryTruthV1
	} else {
		truth = c.pairTruthV1
	}
	c.committed = true
	if w.plan.residualPresentV1() {
		c.outcome = w.t.commitScopedV1(w.plan.pair, w.plan.consulted, truth, w.plan)
	} else {
		c.outcome = w.t.commitV1(w.plan.pair, w.plan.consulted, truth)
	}
	c.index, c.done = -1, true
}

// truthV1 is the truth evaluator: one strict snapshot, its own slots and capture (D30, D35). Its first deferred
// function aborts the snapshot only when a provider Goexit unwinds it (D32).
func (c *treeComposeV1) truthV1(read *C.MDBX_txn, primary error) (CommitTruth, error) {
	completed := false
	e := newTreeScopeV1(c.writer.s, c.writer.old, c.writer.plan, treeReadbackV1, nil)
	defer c.unwoundV1(&completed, e, read, primary)
	defer e.slotV1()
	truth, err := c.readbackV1(e, read)
	completed = true
	return truth, err
}

// pairTruthV1 keeps the ordinary seal through complete strict readback, with no grow.
func (c *treeComposeV1) pairTruthV1(read *C.MDBX_txn, _ error) (CommitTruth, error) {
	w := c.writer
	_, err := updateNativeImages(w.old, w.s.dbis, w.plan.pair)
	if err != nil {
		return CommitTruthUnknown, err
	}
	old, next, err := updateNativePairReadbackTargets(w.old, read, w.s.dbis, w.plan.pair, w.t.pairReadLimit)
	if err != nil {
		return CommitTruthUnknown, err
	}
	old, next, err = updateNativePairReadbackConsulted(w.old, read, w.s.dbis, w.plan.consulted, old, next, w.t.pairReadLimit)
	if err != nil {
		return CommitTruthUnknown, err
	}
	if w.plan.residualPresentV1() {
		sealed := [1]largeImageScope{w.plan.residualScopeV1()}
		sealed[0].pairLimit = w.t.pairReadLimit
		old, next, err = updateNativeReadbackScoped(w.old, read, w.s.dbis, w.plan.pair, nil, old, next, sealed[:]...)
		if err != nil {
			return CommitTruthUnknown, err
		}
	}
	return c.pairVerdictV1(read, old, next)
}

// pairVerdictV1 selects the truth, OLD first. For a plan bound to the exact-empty store both hypotheses also need their own
// meta count, eight empty families and the exact catalog, read in full even when neither hypothesis holds any more.
func (c *treeComposeV1) pairVerdictV1(read *C.MDBX_txn, old, next bool) (CommitTruth, error) {
	if c.writer.plan.exactEmpty {
		empty, paired, err := treeFamilyCountsV1(read, c.writer.t.handles, 0, treePairMetaRowsV1)
		if err != nil {
			return CommitTruthUnknown, err
		}
		old, next = old && empty, next && paired
	}
	if old {
		return CommitTruthOld, nil
	}
	if next {
		return CommitTruthNew, nil
	}
	return CommitTruthUnknown, nil
}

// unwoundV1 records the readback Goexit outcome (RG): X = R_j from the capture, the snapshot abort, index -1.
func (c *treeComposeV1) unwoundV1(completed *bool, e *treeScopeV1, read *C.MDBX_txn, primary error) {
	if *completed {
		return
	}
	abortErr, retained := updateAbortOld(read)
	secondary := joinErrors(e.recorded, abortErr)
	c.outcome = updateNativeConsumed(CommitTruthUnknown, true, primary, secondary, UpdateStageCommitMayHaveCrossed)
	if retained {
		c.outcome = updateNativeRetainedRead(primary, secondary, read)
	}
	c.index = -1
}

// readbackV1 replays every primitive with budget P + S_r + B_r + B (D13-15),
// then verdictV1. B is writer.bodyHeld's stored-body grant, retained through
// crossing for sequential strict passes; P remains accounted on fallback.
func (c *treeComposeV1) readbackV1(e *treeScopeV1, read *C.MDBX_txn) (CommitTruth, error) {
	budget := treeBudgetV1{held: c.writer.t.pBudgetV1() + c.heldR + c.writer.bodyHeld}
	rb, err := newTreeReadbackV1(e.old, read, e.s.dbis, &budget, c.writer.t.pairReadLimit)
	if err != nil {
		return CommitTruthUnknown, err
	}
	e.rb, e.ledger = rb, budget.ledgerV1()
	rb.replay = e.plan
	rb.bounded, rb.oldImage, rb.newImage = e.bounded, true, true
	if stopped, err := e.loopV1(); stopped {
		c.unwind = e.unwind
		return CommitTruthUnknown, err
	}
	if e.plan.residualPresentV1() {
		return rb.verdictV1(e.plan.pair, e.plan.consulted, e.plan.residualScopeV1())
	}
	return rb.verdictV1(e.plan.pair, e.plan.consulted)
}
