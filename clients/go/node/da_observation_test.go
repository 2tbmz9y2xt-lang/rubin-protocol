package node

import (
	"crypto/sha3"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/consensus"
)

// daObservationCounts reads {reserveCalls, reservationsAcquired, finalizations, candidateReleases}.
func daObservationCounts(o *PendingOutpointOwner) [4]uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	return [4]uint64{o.reserveCalls, o.reservationsAcquired, o.finalizations, o.candidateReleases}
}

// requireDAObservationDelta checks the counter delta since before and returns the new counts.
func requireDAObservationDelta(t *testing.T, o *PendingOutpointOwner, before, want [4]uint64, label string) [4]uint64 {
	t.Helper()
	got := daObservationCounts(o)
	if delta := [4]uint64{got[0] - before[0], got[1] - before[1], got[2] - before[2], got[3] - before[3]}; delta != want {
		t.Fatalf("%s: counter delta {reserve,acquired,finalize,release}=%v, want %v", label, delta, want)
	}
	return got
}

func TestDAObservationOwnerCounts(t *testing.T) {
	t.Run("owner sites", func(t *testing.T) {
		o := newPendingOutpointOwner(PendingOutpointTip{})
		context, _ := o.AdmissionContext()
		op := consensus.Outpoint{Txid: [32]byte{7}}
		c := daObservationCounts(o)
		token := mustReserve(t, o, [32]byte{1}, op)
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 1, 0, 0}, "Reserve success")
		if _, err := o.Reserve(context, PendingOutpointStandardMempool, [32]byte{2}, []consensus.Outpoint{op}); err == nil {
			t.Fatal("conflicting Reserve succeeded")
		}
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 0, 0, 0}, "Reserve conflict")
		if _, err := o.Reserve(context, PendingOutpointStandardMempool, [32]byte{}, []consensus.Outpoint{op}); err == nil {
			t.Fatal("malformed Reserve succeeded")
		}
		if _, err := (*PendingOutpointOwner)(nil).Reserve(context, PendingOutpointStandardMempool, [32]byte{3}, []consensus.Outpoint{op}); err == nil {
			t.Fatal("nil owner Reserve succeeded")
		}
		c = requireDAObservationDelta(t, o, c, [4]uint64{}, "request rejected before o.mu")
		for i, want := range [][4]uint64{{0, 0, 1, 0}, {}} {
			if err := o.Finalize(token); err != nil {
				t.Fatal(err)
			}
			c = requireDAObservationDelta(t, o, c, want, fmt.Sprintf("Finalize attempt %d", i))
		}
		snapshot := o.snapshot()
		if _, err := o.beginTransition(); err != nil {
			t.Fatal(err)
		}
		o.mu.Lock()
		candidate, err := o.buildRestoreLocked(snapshot)
		if err == nil {
			o.publishRestoreLocked(snapshot, candidate)
		}
		o.mu.Unlock()
		o.endTransitionAborted()
		if err != nil {
			t.Fatal(err)
		}
		c = requireDAObservationDelta(t, o, c, [4]uint64{}, "transition and restore")
		for i, want := range [][4]uint64{{0, 0, 0, 1}, {}} {
			if err := o.Release(token); err != nil {
				t.Fatal(err)
			}
			c = requireDAObservationDelta(t, o, c, want, fmt.Sprintf("Release attempt %d", i))
		}
		cleanup := mustReserve(t, o, [32]byte{4}, op)
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 1, 0, 0}, "standard candidate reserve")
		(&Mempool{pendingOutpoints: o}).releaseCandidateLocked(&mempoolEntry{token: cleanup}, nil, nil)
		requireDAObservationDelta(t, o, c, [4]uint64{0, 0, 0, 1}, "standard candidate cleanup")
	})
	t.Run("admission sites", func(t *testing.T) {
		f := newDANonReplayFixture(t, 10)
		o := f.mp.pendingOutpoints
		chunk := func(id byte) daNonReplayTx {
			return f.signed(daNonReplayTxSpec{kind: 2, daID: [32]byte{0x60, id}, payload: []byte{id}})
		}
		c := daObservationCounts(o)
		conflicted := chunk(3)
		admission := f.begin(conflicted)
		mustReserve(t, o, [32]byte{0x77}, conflicted.inputs[0])
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 1, 0, 0}, "standard reserve")
		if _, err := admission.BeginCommit(nil); relayDispositionOf(err) != RelayAdmissionConflict {
			t.Fatalf("DA reserve conflict err=%v", err)
		}
		admission.Close()
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 0, 0, 0}, "DA reserve conflict")
		first := chunk(1)
		_, firstToken := mustFinalizeDAAdmission(t, f.mp, first.raw)
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 1, 1, 0}, "DA admit that finalizes")
		admission = f.begin(chunk(2))
		commit, err := admission.BeginCommit([]DAAdmissionVictim{{TxID: first.txid, Inputs: first.inputs, Token: firstToken}})
		if err != nil {
			t.Fatal(err)
		}
		commit.Commit()
		admission.Close()
		if o.byToken[firstToken] != nil {
			t.Fatal("finalized victim claim survived")
		}
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 1, 1, 0}, "DA admit that finalizes and drops a victim")
		admission = f.begin(chunk(4))
		if _, err := admission.BeginCommit([]DAAdmissionVictim{{TxID: [32]byte{0x88}, Inputs: []consensus.Outpoint{{Txid: [32]byte{0x88}}}, Token: PendingOutpointToken{owner: o, seq: 1}}}); err == nil {
			t.Fatal("mismatched victim validated")
		}
		admission.Close()
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 1, 0, 1}, "DA post-reservation victim failure")
		admission = f.begin(chunk(5))
		if commit, err = admission.BeginCommit(nil); err != nil {
			t.Fatal(err)
		}
		commit.Abort()
		admission.Close()
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 1, 0, 1}, "DACommit.Abort")
		f.admit(chunk(6), daNonReplayPeer("gone"))
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 1, 1, 0}, "peer DA admit")
		if err := f.relay.ReleasePeerQuotaKey("gone"); err != nil {
			t.Fatal(err)
		}
		c = requireDAObservationDelta(t, o, c, [4]uint64{}, "peer-cleanup drop")
		input := f.outpoints[f.next]
		f.next++
		raw := mustBuildSignedTransferTx(t, f.state.Utxos, []consensus.Outpoint{input}, 100_000, 300_000, 1, f.signer, f.address, f.address)
		if err := f.mp.AddTx(raw); err != nil {
			t.Fatal(err)
		}
		c = requireDAObservationDelta(t, o, c, [4]uint64{1, 1, 1, 0}, "standard admission")
		_, txid, _, _, err := consensus.ParseTx(raw)
		if err != nil {
			t.Fatal(err)
		}
		f.mp.mu.Lock()
		err = f.mp.removeTxLocked(txid)
		f.mp.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		requireDAObservationDelta(t, o, c, [4]uint64{}, "standard removal")
	})
}

// daObservationHeld reports whether mu is held, without keeping it.
func daObservationHeld(mu *sync.Mutex) bool {
	if mu.TryLock() {
		mu.Unlock()
		return false
	}
	return true
}

// daObservationTwin returns a fresh mempool and relay over f's exact UTXO set,
// chain and signer, so transactions signed on f admit identically on both.
func daObservationTwin(t *testing.T, f *daNonReplayFixture) *daNonReplayFixture {
	state, outpoints := testSpendableChainState(f.address, slices.Repeat([]uint64{2_000_000}, len(f.outpoints)))
	cfg := DefaultMempoolConfig()
	cfg.PolicyMaxDaBytesPerBlock = consensus.MAX_DA_BYTES_PER_BLOCK
	mp, err := NewMempoolWithConfig(state, nil, devnetGenesisChainID, cfg)
	if err != nil {
		t.Fatal(err)
	}
	caps := defaultDARelayCaps()
	caps.orphanTTLBlocks = 7
	relay, err := newDARelayState(mp, caps)
	if err != nil {
		t.Fatal(err)
	}
	return &daNonReplayFixture{t: t, signer: f.signer, address: f.address, state: state, mp: mp, relay: relay, outpoints: outpoints}
}

// daObservationImage is every retained-state and owner-state observable of f,
// with the owner identity cleared so twin fixtures compare equal.
func daObservationImage(f *daNonReplayFixture) []any {
	view := daRelayStateSnapshot(f.relay)
	view.mempool = nil
	clearOwner := func(m *daRelayMemberIdentity) {
		if m != nil {
			m.token.owner = nil
		}
	}
	for _, r := range view.sets {
		clearOwner(r.commit.member)
		for _, chunk := range r.chunks {
			clearOwner(chunk.member)
		}
	}
	owner := cloneDAAdmissionOwner(f.mp.pendingOutpoints)
	claims, rows := map[uint64]pendingOutpointClaim{}, map[consensus.Outpoint]pendingOutpointRow{}
	for token, claim := range owner.byToken {
		claim.token.owner = nil
		claims[token.seq] = *claim
	}
	for op, row := range owner.byOutpoint {
		row.token.owner = nil
		rows[op] = row
	}
	owner.byToken, owner.byOutpoint = nil, nil
	return []any{view, claims, rows, owner, daObservationCounts(f.mp.pendingOutpoints), snapshotDARejectCache(&f.relay.rejectCache)}
}

// runDAObservationScript drives AdmitDA over txs and returns one signature per
// step. With observe it installs an observer that checks each call and a no-op
// plan hook, and returns the number of hook calls.
func runDAObservationScript(t *testing.T, f *daNonReplayFixture, txs []daNonReplayTx, observe bool) ([]string, int) {
	o := f.mp.pendingOutpoints
	var calls []daAdmitCall
	hooked := 0
	if observe {
		observer := func(call daAdmitCall) {
			if daObservationHeld(&f.relay.mu) || daObservationHeld(&o.mu) {
				t.Error("observer ran under the DA relay or owner mutex")
			}
			calls = append(calls, call)
		}
		f.relay.admitObserver.Store(&observer)
		f.relay.completeHook = func(daCompleteStage, *daCompleteCommitPlan) { hooked++ }
	}
	var signatures []string
	// want is the success disposition, or zero with the refusal's relay disposition.
	admit := func(label string, raw []byte, provenance DAProvenance, want DAAdmissionDisposition, refusal RelayAdmissionDisposition) {
		calls = nil
		got, err := f.relay.AdmitDA(raw, provenance)
		if want != 0 && (err != nil || got.Disposition != want) || want == 0 && relayDispositionOf(err) != refusal {
			t.Fatalf("%s: AdmitDA=(%+v,%v), want disposition %d or refusal %d", label, got, err, want, refusal)
		}
		if observe && (len(calls) != 1 || calls[0] != (daAdmitCall{provenance, got, err})) {
			t.Fatalf("%s: observed %+v, want exactly one {%+v %+v %v}", label, calls, provenance, got, err)
		}
		signatures = append(signatures, fmt.Sprintf("%s: %+v %v", label, got, err))
	}
	admit("retained", txs[0].raw, publicPeer(t, "observed"), DAAdmissionRetained, 0)
	admit("exact replay", txs[0].raw, LocalDAProvenance(), DAAdmissionDuplicate, 0)
	admit("parse rejection", append(slices.Clip(txs[0].raw), 0), LocalDAProvenance(), 0, RelayAdmissionStableTerminalReject)
	admit("policy rejection", txs[7].raw, LocalDAProvenance(), 0, RelayAdmissionStableTerminalReject)
	mustReserve(t, o, [32]byte{0x99}, txs[1].inputs[0])
	admit("owner conflict", txs[1].raw, LocalDAProvenance(), 0, RelayAdmissionConflict)
	if _, err := o.beginTransition(); err != nil {
		t.Fatal(err)
	}
	admit("hold unavailable", txs[2].raw, LocalDAProvenance(), 0, RelayAdmissionUnavailable)
	o.endTransitionAborted()
	admit("invalid provenance", txs[2].raw, DAProvenance{}, 0, RelayAdmissionStableTerminalReject)
	admit("local", txs[2].raw, LocalDAProvenance(), DAAdmissionRetained, 0)
	admit("detached reorg", txs[3].raw, DetachedReorgDAProvenance(), DAAdmissionRetained, 0)
	admit("staged commit", txs[4].raw, LocalDAProvenance(), DAAdmissionRetained, 0)
	admit("completing chunk", txs[5].raw, LocalDAProvenance(), DAAdmissionRetained, 0)
	f.relay.admitObserver.Store(nil)
	installed := observe
	observe = false
	admit("uninstalled", txs[6].raw, LocalDAProvenance(), DAAdmissionRetained, 0)
	if installed && len(calls) != 0 {
		t.Fatalf("uninstalled observer was called: %+v", calls)
	}
	return signatures, hooked
}

func TestDAObservationAdmitObserver(t *testing.T) {
	f := newDANonReplayFixture(t, 8)
	chunk := func(id byte, payload []byte) daNonReplayTx {
		return f.signed(daNonReplayTxSpec{kind: 2, daID: [32]byte{0x70, id}, payload: payload})
	}
	complete := []byte("observed complete")
	txs := []daNonReplayTx{
		chunk(1, []byte{1}), chunk(2, []byte{2}), chunk(3, []byte{3}), chunk(4, []byte{4}),
		f.signed(daNonReplayTxSpec{kind: 1, daID: [32]byte{0x70, 9}, chunkCount: 1, commitment: sha3.Sum256(complete), commitmentOutputs: 1}), chunk(9, complete), chunk(5, []byte{5}),
		f.signed(daNonReplayTxSpec{kind: 2, daID: [32]byte{0x70, 6}, payload: make([]byte, 4096), fee: consensus.Uint128{Lo: 100}}),
	}
	twin := daObservationTwin(t, f)
	observed, hooked := runDAObservationScript(t, f, txs, true)
	unobserved, _ := runDAObservationScript(t, twin, txs, false)
	if !strings.HasPrefix(observed[3], "policy rejection: {DAID:[0") || !strings.Contains(observed[3], "DA fee below Stage C floor") {
		t.Fatalf("policy step=%q, want the DA fee-floor policy rejection", observed[3])
	}
	if !slices.Equal(observed, unobserved) || !reflect.DeepEqual(daObservationImage(f), daObservationImage(twin)) || hooked != 2 {
		t.Fatalf("observer and no-op hook (hook calls=%d) changed outcomes or state:\nobserved=%q\nunobserved=%q", hooked, observed, unobserved)
	}
	got, err := (*DARelayState)(nil).AdmitDA(nil, LocalDAProvenance())
	requirePublicDAFailure(t, got, err, TxAdmitUnavailable, "nil DA relay", RelayAdmissionUnavailable)
	observer := func(daAdmitCall) {}
	f.relay.admitObserver.Store(&observer)
	f.relay.mu.Lock()
	image := f.relay.cloneForAtomicBatchLocked()
	f.relay.mu.Unlock()
	if image.admitObserver.Load() != nil || image.completeHook != nil || f.relay.completeHook == nil {
		t.Fatal("retained-state image copied the observer or hook")
	}
}

type daObservationStage struct {
	stage                daCompleteStage
	relayHeld, ownerHeld bool
}

// daObservationCompleting stages a commit so the returned chunk completes it.
func daObservationCompleting(t *testing.T) (*daNonReplayFixture, daNonReplayTx) {
	f := newDANonReplayFixture(t, 4)
	id, payload := [32]byte{0x51}, []byte("observed payload")
	chunk := f.signed(daNonReplayTxSpec{kind: 2, daID: id, payload: payload})
	f.admit(f.signed(daNonReplayTxSpec{kind: 1, daID: id, chunkCount: 1, commitment: sha3.Sum256(payload), commitmentOutputs: 1}), DetachedReorgDAProvenance())
	return f, chunk
}

// hookDAObservation records each stage with the lock state it ran under and
// applies act (if any) at that stage.
func hookDAObservation(f *daNonReplayFixture, act func(daCompleteStage, *daCompleteCommitPlan)) *[]daObservationStage {
	stages := &[]daObservationStage{}
	f.relay.completeHook = func(stage daCompleteStage, plan *daCompleteCommitPlan) {
		*stages = append(*stages, daObservationStage{stage, daObservationHeld(&f.relay.mu), daObservationHeld(&f.mp.pendingOutpoints.mu)})
		if act != nil {
			act(stage, plan)
		}
	}
	return stages
}

func TestDAObservationPlanHook(t *testing.T) {
	planned, effects := daObservationStage{stage: daCompletePlanned}, daObservationStage{stage: daCompleteEffects, relayHeld: true}
	for _, row := range []struct {
		name    string
		act     func(*daNonReplayFixture, daNonReplayTx, daCompleteStage)
		wantErr string
		want    []daObservationStage
	}{
		{"completing admission", nil, "", []daObservationStage{planned, effects}},
		{"target mutated at PLANNED is stale", func(f *daNonReplayFixture, _ daNonReplayTx, stage daCompleteStage) {
			if stage == daCompletePlanned {
				f.mutateRelay(func(s *DARelayState) {
					mutateOwnerReadyRecord(s, [32]byte{0x51}, func(r *daRelaySetRecord) { r.ttlBlocksRemaining++ })
				})
			}
		}, "retained DA record moved while this admission was planned", []daObservationStage{planned}},
		{"duplicate exit after PLANNED", func(f *daNonReplayFixture, chunk daNonReplayTx, stage daCompleteStage) {
			if stage == daCompletePlanned {
				f.mutateRelay(func(s *DARelayState) {
					s.relations.putLocator(chunk.txid, daRelayLocator{daID: [32]byte{0x51}, kind: daRelayLocatorChunk})
				})
			}
		}, "", []daObservationStage{planned}},
		{"failed prepareEffects", func(f *daNonReplayFixture, _ daNonReplayTx, stage daCompleteStage) {
			if stage == daCompletePlanned {
				f.mutateRelay(func(s *DARelayState) { s.completeCount++ })
			}
		}, errDARelayImageIncompatible.Error(), []daObservationStage{planned}},
		{"nil map at EFFECTS", func(f *daNonReplayFixture, _ daNonReplayTx, stage daCompleteStage) {
			if stage == daCompleteEffects {
				f.relay.orphanBytesByDAID = nil
			}
		}, errDARelayImageIncompatible.Error(), []daObservationStage{planned, effects}},
		{"extra locator at EFFECTS", func(f *daNonReplayFixture, chunk daNonReplayTx, stage daCompleteStage) {
			if stage == daCompleteEffects {
				f.relay.relations.putLocator(chunk.txid, daRelayLocator{daID: [32]byte{0x51}, kind: daRelayLocatorChunk})
			}
		}, errDARelayImageIncompatible.Error(), []daObservationStage{planned, effects}},
	} {
		t.Run(row.name, func(t *testing.T) {
			f, chunk := daObservationCompleting(t)
			stages := hookDAObservation(f, func(stage daCompleteStage, _ *daCompleteCommitPlan) {
				if row.act != nil {
					row.act(f, chunk, stage)
				}
			})
			got, err := f.relay.AdmitDA(chunk.raw, LocalDAProvenance())
			if row.wantErr == "" && err != nil || row.wantErr != "" && (err == nil || !strings.Contains(err.Error(), row.wantErr)) {
				t.Fatalf("AdmitDA=(%+v,%v), want error %q", got, err, row.wantErr)
			}
			if !slices.Equal(*stages, row.want) {
				t.Fatalf("hook stages=%+v, want %+v", *stages, row.want)
			}
		})
	}
	t.Run("victim claim dropped at EFFECTS", func(t *testing.T) {
		f, chunk := daObservationCompleting(t)
		o := f.mp.pendingOutpoints
		hookDAObservation(f, func(stage daCompleteStage, _ *daCompleteCommitPlan) {
			if stage == daCompleteEffects {
				o.mu.Lock()
				o.dropClaimLocked(f.relay.relations.recordValue([32]byte{0x51}).commit.member.token)
				o.mu.Unlock()
			}
		})
		before := daObservationCounts(o)
		if _, err := f.relay.AdmitDA(chunk.raw, LocalDAProvenance()); relayDispositionOf(err) != RelayAdmissionInternal {
			t.Fatalf("victim failure err=%v", err)
		}
		requireDAObservationDelta(t, o, before, [4]uint64{1, 1, 0, 1}, "post-reservation victim failure")
	})
	for _, row := range []struct {
		stage daCompleteStage
		value any
	}{
		{daCompletePlanned, "hook panic"},
		{daCompleteEffects, "hook panic"},
		{daCompletePlanned, nil},
		{daCompleteEffects, nil},
	} {
		t.Run(fmt.Sprintf("panic %v at stage %d is not observed", row.value, row.stage), func(t *testing.T) {
			f, chunk := daObservationCompleting(t)
			calls := 0
			observer := func(daAdmitCall) { calls++ }
			f.relay.admitObserver.Store(&observer)
			hookDAObservation(f, func(at daCompleteStage, _ *daCompleteCommitPlan) {
				if at == row.stage {
					panic(row.value) //nolint:forbidigo // The row drives AdmitDA through a panic.
				}
			})
			returned := false
			recovered := func() (r any) {
				defer func() { r = recover() }()
				f.relay.AdmitDA(chunk.raw, LocalDAProvenance())
				returned = true
				return nil
			}()
			if returned || calls != 0 || row.value != nil && recovered != row.value {
				t.Fatalf("returned=%v panic=%v observer calls=%d, want panic %v and no call", returned, recovered, calls, row.value)
			}
			if !f.relay.mu.TryLock() {
				t.Fatal("relay mutex stayed locked after hook panic")
			}
			f.relay.mu.Unlock()
			if !f.mp.chainState.admissionMu.TryLock() {
				t.Fatal("admission fence stayed locked after hook panic")
			}
			f.mp.chainState.admissionMu.Unlock()
			f.relay.completeHook = nil
			got, err := f.relay.AdmitDA(chunk.raw, LocalDAProvenance())
			requirePublicDAResult(t, got, err, DAAdmissionResult{DAID: [32]byte{0x51}, Disposition: DAAdmissionRetained})
		})
	}
	t.Run("failed preparation", func(t *testing.T) {
		f, a, _ := daCompleteCommitMismatchFixture(t, false)
		stages := hookDAObservation(f, nil)
		if _, err := f.relay.AdmitDA(append([]byte(nil), a.snapshot.TxBytes...), LocalDAProvenance()); err != ErrDARelayPayloadCommitmentMismatch { //nolint:errorlint // The direct sentinel is the existing refusal.
			t.Fatalf("failed preparation err=%v", err)
		}
		if len(*stages) != 0 {
			t.Fatalf("hook ran after failed preparation: %+v", *stages)
		}
	})
	t.Run("EFFECTS carries the planner's ordered victims", func(t *testing.T) {
		f, chunk := daObservationCompleting(t)
		daCompleteCommitFillCountLimit(f, daCompleteSetMaxCount, 2_000_000)
		victimID := [32]byte{2}
		mutateOwnerReadyRecord(f.relay, victimID, func(r *daRelaySetRecord) {
			r.commit.member.fee, r.chunks[0].member.fee = consensus.Uint128{Lo: 1}, consensus.Uint128{Lo: 1}
			r.completeIntrinsic.fee = consensus.Uint128{Lo: 2}
		})
		var victims [][32]byte
		hookDAObservation(f, func(stage daCompleteStage, plan *daCompleteCommitPlan) {
			if stage == daCompleteEffects {
				victims = slices.Clone(plan.capacity.victims)
			}
		})
		got, err := f.relay.AdmitDA(chunk.raw, LocalDAProvenance())
		requirePublicDAResult(t, got, err, DAAdmissionResult{DAID: [32]byte{0x51}, Disposition: DAAdmissionRetained})
		if !slices.Equal(victims, [][32]byte{victimID}) {
			t.Fatalf("EFFECTS victims=%x, want [%x]", victims, victimID)
		}
	})
}

// daProductionNames lists visible Go sources directly in the package directory.
func daProductionNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			names = append(names, name)
		}
	}
	return names
}

// requireDAProductionSelection compares build membership with independent filename roles.
func requireDAProductionSelection(t *testing.T, ctx build.Context, dir, pkgName string, pkg *build.Package) {
	t.Helper()
	var ordinary, cgo, ignored []string
	switch pkgName {
	case "node":
		ignored = []string{"atomic_unlink_unsupported.go", "canonical_reclamation_open_unsupported.go"}
		if !slices.Contains(ctx.BuildTags, "rubin_da_observer") {
			ignored = append(ignored, "da_observer_conformance.go")
		}
	case "consensus":
		cgo = []string{"openssl_signer.go", "openssl_signer_conformance_fixture.go", "verify_sig_openssl.go"}
	default:
		t.Fatalf("unknown DA package %s", pkgName)
	}
	for _, name := range daProductionNames(t, dir) {
		if slices.Contains(ignored, name) || slices.Contains(cgo, name) {
			continue
		}
		if !ctx.CgoEnabled && strings.HasSuffix(name, "_mdbx_cgo.go") {
			ignored = append(ignored, name)
			continue
		}
		ordinary = append(ordinary, name)
	}
	label := fmt.Sprintf("%s %s/%s cgo=%v tags=%v", pkgName, ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled, ctx.BuildTags)
	requireDAFileSet(t, label, "GoFiles", pkg.GoFiles, ordinary)
	requireDAFileSet(t, label, "CgoFiles", pkg.CgoFiles, cgo)
	ignoredProduction := slices.DeleteFunc(slices.Clone(pkg.IgnoredGoFiles), func(name string) bool {
		return strings.HasSuffix(name, "_test.go")
	})
	requireDAFileSet(t, label, "IgnoredGoFiles", ignoredProduction, ignored)
}

// requireDAFileSet identifies missing and unexpected members of a build class.
func requireDAFileSet(t *testing.T, label, class string, got, want []string) {
	t.Helper()
	for _, name := range want {
		if !slices.Contains(got, name) {
			t.Fatalf("%s %s missing %s", label, class, name)
		}
	}
	for _, name := range got {
		if !slices.Contains(want, name) {
			t.Fatalf("%s %s unexpected %s", label, class, name)
		}
	}
}

func TestDAObservationBuildSeparation(t *testing.T) {
	if daCompleteSetMaxCount != 65536 {
		t.Fatalf("COMPLETE_SET count bound=%d, want 65536", daCompleteSetMaxCount)
	}
	const tagged = "da_observer_conformance.go"
	source, err := os.ReadFile(tagged)
	if err != nil || !strings.HasPrefix(string(source), "//go:build rubin_da_observer\n") {
		t.Fatalf("%s first line changed (err=%v)", tagged, err)
	}
	defaultPkg, err := build.Default.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	requireDAProductionSelection(t, build.Default, ".", "node", defaultPkg)
	if slices.Contains(defaultPkg.GoFiles, tagged) || !slices.Contains(defaultPkg.IgnoredGoFiles, tagged) {
		t.Fatalf("default build does not ignore %s", tagged)
	}
	if !slices.Contains(defaultPkg.GoFiles, "journal_source_export148.go") || !slices.Contains(defaultPkg.TestGoFiles, "journal_source_export148_test.go") {
		t.Fatal("default node build omits journal path source or its test")
	}
	if build.Default.CgoEnabled {
		replay, err := build.Default.ImportDir("../consensus", 0)
		if err != nil || !slices.Contains(replay.GoFiles, "journal_source_export_mdbx_cgo.go") || !slices.Contains(replay.TestGoFiles, "journal_source_export_mdbx_cgo_test.go") {
			t.Fatalf("cgo consensus build omits journal replay source or its test: %v", err)
		}
	}
	context := build.Default
	context.BuildTags = []string{"rubin_da_observer"}
	taggedPkg, err := context.ImportDir(".", 0)
	if err != nil || !slices.Contains(taggedPkg.GoFiles, tagged) {
		t.Fatalf("tagged build omits %s (err=%v)", tagged, err)
	}
	requireDAProductionSelection(t, context, ".", "node", taggedPkg)
	// No-cgo selection is read from a clone of build.Default; the global context is never changed. With and without the
	// fixture tag, the cgo-only selected-side owners and their ordinary and fixture tests stay unselected and ignored,
	// and no selected no-cgo source declares an owned package-level API name (a finite name-absence observation only).
	cgoEnabled := build.Default.CgoEnabled
	owned := map[string][]string{
		".":                {"selected_side_qualification_mdbx_cgo.go", "selected_side_retention_mdbx_cgo.go", "selected_side_retention_mdbx_cgo_test.go", "selected_side_retention_mdbx_fixture_cgo_test.go", "selected_side_rolling_mdbx_cgo.go", "selected_side_rolling_mdbx_cgo_test.go", "selected_side_rolling_mdbx_fixture_cgo_test.go"},
		"../consensus":     {"journal_source_export_mdbx_cgo.go", "journal_source_export_mdbx_cgo_test.go", "selected_side_damage_mdbx_cgo.go", "selected_side_damage_mdbx_cgo_test.go", "selected_side_damage_mdbx_fixture_cgo_test.go", "logical_state_mdbx_cgo_test.go", "archive_profile_mdbx_cgo.go", "archive_profile_mdbx_cgo_test.go", "archive_profile_mdbx_fixture_cgo_test.go"},
		"../internal/mdbx": {"mdbx_cgo.go", "mdbx_fixture_cgo.go", "mdbx_cgo_test.go", "mdbx_fixture_cgo_test.go"},
	}
	ownedAPI := map[string]bool{"RetainSelectedSideMDBX": true, "SelectedSideMutationOutcome": true, "RecheckSelectedSideMDBX": true, "SelectedSideDamageOutcome": true, "ClassifySelectedSideFailureMDBX": true, "ReplaceSelectedSideMDBX": true, "SelectedSidePlanV1": true, "PlanSelectedSideClearMDBX": true, "PrepareSelectedSideRollingMDBX": true, "PlanSelectedSideRollingMDBX": true, "RefillSelectedSideMDBX": true, "SelectArchiveSelectedSideMDBX": true}
	for _, tags := range [][]string{nil, {"rubin_mdbx_fixture"}} {
		noCgo := build.Default
		noCgo.CgoEnabled, noCgo.BuildTags = false, tags
		for dir, names := range owned {
			pkg, err := noCgo.ImportDir(dir, 0)
			if err != nil {
				t.Fatalf("no-cgo %s tags=%v: %v", dir, tags, err)
			}
			if dir == "." {
				requireDAProductionSelection(t, noCgo, dir, "node", pkg)
			}
			if dir == "." && (!slices.Contains(pkg.GoFiles, "journal_source_export148.go") || !slices.Contains(pkg.TestGoFiles, "journal_source_export148_test.go")) {
				t.Fatalf("no-cgo node tags=%v omits journal path source or its test", tags)
			}
			selected := slices.Concat(pkg.GoFiles, pkg.CgoFiles, pkg.TestGoFiles, pkg.XTestGoFiles)
			for _, name := range names {
				if slices.Contains(selected, name) || !slices.Contains(pkg.IgnoredGoFiles, name) {
					t.Fatalf("no-cgo %s tags=%v selects cgo-only %s", dir, tags, name)
				}
			}
			for _, name := range slices.Concat(pkg.GoFiles, pkg.CgoFiles) {
				file, err := parser.ParseFile(token.NewFileSet(), dir+"/"+name, nil, parser.SkipObjectResolution)
				if err != nil {
					t.Fatal(err)
				}
				var declared []string
				for _, decl := range file.Decls {
					switch decl := decl.(type) {
					case *ast.FuncDecl:
						if decl.Recv == nil {
							declared = append(declared, decl.Name.Name)
						}
					case *ast.GenDecl:
						for _, spec := range decl.Specs {
							switch spec := spec.(type) {
							case *ast.TypeSpec:
								declared = append(declared, spec.Name.Name)
							case *ast.ValueSpec:
								for _, id := range spec.Names {
									declared = append(declared, id.Name)
								}
							}
						}
					}
				}
				for _, id := range declared {
					if ownedAPI[id] {
						t.Fatalf("no-cgo %s tags=%v %s declares cgo-only API %s", dir, tags, name, id)
					}
				}
			}
			if dir == "." && (len(pkg.CgoFiles) != 0 || slices.Contains(pkg.GoFiles, tagged) || !slices.Contains(pkg.IgnoredGoFiles, tagged)) {
				t.Fatalf("no-cgo node tags=%v selects Cgo=%v, observer selected=%v", tags, pkg.CgoFiles, slices.Contains(pkg.GoFiles, tagged))
			}
		}
	}
	if build.Default.CgoEnabled != cgoEnabled || len(build.Default.BuildTags) != 0 {
		t.Fatalf("no-cgo observation changed build.Default (cgo=%v tags=%v)", build.Default.CgoEnabled, build.Default.BuildTags)
	}
	for _, name := range defaultPkg.GoFiles {
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if id, ok := node.(*ast.Ident); ok && strings.HasPrefix(id.Name, "DAObserver") {
				t.Fatalf("default-build %s names %s", name, id.Name)
			}
			return true
		})
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[DARelayState](), reflect.TypeFor[PendingOutpointOwner]()} {
		for i := range typ.NumField() {
			if typ.Field(i).IsExported() {
				t.Fatalf("%s exports field %s", typ.Name(), typ.Field(i).Name)
			}
		}
	}
}
