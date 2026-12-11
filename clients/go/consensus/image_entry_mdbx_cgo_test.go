//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type imageEntryView struct {
	mu            sync.Mutex
	version       uint64
	nilRel        bool
	versions      []uint64
	releases      int
	held          atomic.Bool
	viewReadCalls atomic.Int32
	onProt        func()
}

func (v *imageEntryView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	v.viewReadCalls.Add(1)
	return HeaderCandidateInventory148V1{Status: HeaderCandidateCompleteV1, Version: v.VersionV1()}
}

func (v *imageEntryView) VersionV1() uint64 {
	v.viewReadCalls.Add(1)
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.version
}

func (v *imageEntryView) Header148V1([32]byte, *[148]byte) bool { v.viewReadCalls.Add(1); return false }

func (v *imageEntryView) counts() (int, int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.versions), v.releases
}

func (v *imageEntryView) ProtectV1(version uint64) (bool, func()) {
	v.mu.Lock()
	v.versions = append(v.versions, version)
	cur, nilRel, hook := version == v.version, v.nilRel, v.onProt
	v.mu.Unlock()
	if hook != nil {
		hook()
	}
	if nilRel {
		return cur, nil
	}
	v.held.Store(true)
	return cur, func() { v.held.Store(false); v.mu.Lock(); v.releases++; v.mu.Unlock() }
}

type imageEntryValueView struct{ *imageEntryView }

type imageEntryGuardCtx struct {
	context.Context
	held         *atomic.Bool
	errUnderHold atomic.Bool
	onErr        func()
}

func (g *imageEntryGuardCtx) Err() error {
	if g.held != nil && g.held.Load() {
		g.errUnderHold.Store(true)
	}
	if g.onErr != nil {
		g.onErr()
	}
	return g.Context.Err()
}

// imageEntryCancelAfterPreflightCtx cancels the wrapped context on the first Err check while returning nil.
type imageEntryCancelAfterPreflightCtx struct {
	context.Context
	cancel   context.CancelFunc
	once     sync.Once
	errCalls atomic.Int32
}

func (c *imageEntryCancelAfterPreflightCtx) Err() error {
	n := c.errCalls.Add(1)
	c.once.Do(c.cancel)
	if n == 1 {
		return nil
	}
	return c.Context.Err()
}

type imageEntryTriggerCtx struct {
	context.Context
	done   chan struct{}
	once   sync.Once
	errVal error
	fired  atomic.Bool
}

func newImageEntryTriggerCtx(parent context.Context, errVal error) (*imageEntryTriggerCtx, func()) {
	c := &imageEntryTriggerCtx{Context: parent, done: make(chan struct{}), errVal: errVal}
	return c, func() { c.once.Do(func() { c.fired.Store(true); close(c.done) }) }
}

func (c *imageEntryTriggerCtx) Done() <-chan struct{} { return c.done }
func (c *imageEntryTriggerCtx) Err() error {
	if c.fired.Load() {
		return c.errVal
	}
	return c.Context.Err()
}

type imageEntryWorld struct {
	path  string
	cfg   mdbx.ConfigV1
	dbID  [32]byte
	store *mdbx.Store
	owner *mdbx.OperationReservationOwner
}

func newImageEntryWorld(t *testing.T, dbTag byte) *imageEntryWorld {
	t.Helper()
	w := &imageEntryWorld{path: filepath.Join(t.TempDir(), "image-tree"), cfg: mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}, dbID: testHashByte(dbTag)}
	var err error
	w.store, err = mdbx.CreateTreeV1(w.path, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "CreateTreeV1 failed: %v", err)
	t.Cleanup(func() { _ = w.store.Close() })
	w.owner, err = mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "NewOperationReservationOwner failed: %v", err)
	return w
}

func newImageEntryDetachedWorld(t *testing.T, dbTag byte) (*imageEntryWorld, func() func()) {
	t.Helper()
	dir, err := os.MkdirTemp("", "rubin-image-entry-*")
	logicalMDBXAssert(t, err == nil, "MkdirTemp failed: %v", err)
	w := &imageEntryWorld{path: filepath.Join(dir, "image-tree"), cfg: mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}, dbID: testHashByte(dbTag)}
	w.store, err = mdbx.CreateTreeV1(w.path, w.cfg, w.dbID)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("CreateTreeV1 failed: %v", err)
	}
	var cleanOnce sync.Once
	var workerOwned atomic.Bool
	cleanup := func() { cleanOnce.Do(func() { _ = w.store.Close(); _ = os.RemoveAll(dir) }) }
	t.Cleanup(func() {
		if !workerOwned.Load() {
			cleanup()
		}
	})
	w.owner, err = mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "NewOperationReservationOwner failed: %v", err)
	return w, func() func() { workerOwned.Store(true); return cleanup }
}

func (w *imageEntryWorld) reopen(t *testing.T) {
	t.Helper()
	_ = w.store.Close()
	reopened, err := mdbx.OpenTreeV1(w.path, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "OpenTreeV1 failed: %v", err)
	w.store = reopened
}

func (w *imageEntryWorld) seedPair(t *testing.T, rows ...mdbx.Mutation) {
	t.Helper()
	err := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		truth, stage, _, uErr := w.store.UpdateTreeV1(acc, func(*mdbx.Reader) (mdbx.TreeOperationV1, error) {
			return mdbx.TreeOperationV1{Pair: mdbx.TreePairV1{Mutations: rows}}, nil
		})
		logicalMDBXAssert(t, uErr == nil && truth == mdbx.CommitTruthNew && stage == mdbx.UpdateStageCommitMayHaveCrossed, "seed pair commit: %v %v %v", truth, stage, uErr)
		return nil
	})
	logicalMDBXAssert(t, err == nil, "seed pair op: %v", err)
}

func (w *imageEntryWorld) seedEnvelope(t *testing.T, env mdbx.TreeAuthorityV1) {
	t.Helper()
	lit, err := env.Encode()
	logicalMDBXAssert(t, err == nil, "encode envelope: %v", err)
	w.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: lit})
}

func (w *imageEntryWorld) seedCheckpoint(t *testing.T, cp ImageCheckpointV1, includeCarrier bool) {
	t.Helper()
	auth, err := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, includeCarrier)
	logicalMDBXAssert(t, err == nil, "encode checkpoint envelope: %v", err)
	w.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: auth})
}

func (w *imageEntryWorld) snapshot(t *testing.T) [][]byte {
	t.Helper()
	insp, err := w.store.Inspect()
	logicalMDBXAssert(t, err == nil, "inspect: %v", err)
	counts := []byte{}
	for _, d := range insp.DBIs {
		counts = binary.BigEndian.AppendUint64(counts, d.Entries)
	}
	out := [][]byte{counts}
	err = w.store.View(func(r *mdbx.Reader) error {
		keys := [][]byte{{0}, {1}, {2}, {3}}
		for g := uint64(1); g <= 9; g++ {
			keys = append(keys, btMeta(0x10, g), btMeta(0x11, g))
		}
		for _, k := range keys {
			val, ok, gErr := r.Get(mdbx.TreeSchemaV1DBIs()[0], k)
			logicalMDBXAssert(t, gErr == nil, "snapshot get %x: %v", k, gErr)
			out = append(out, append([]byte{boolByte(ok)}, val...))
		}
		return nil
	})
	logicalMDBXAssert(t, err == nil, "snapshot view: %v", err)
	return out
}

func (w *imageEntryWorld) readAuthority(t *testing.T) (mdbx.TreeAuthorityV1, bool) {
	t.Helper()
	var env mdbx.TreeAuthorityV1
	var present bool
	err := w.store.View(func(r *mdbx.Reader) error {
		var rErr error
		env, present, rErr = r.ReadTreeAuthorityV1()
		return rErr
	})
	logicalMDBXAssert(t, err == nil, "read authority: %v", err)
	return env, present
}

func (w *imageEntryWorld) run(t *testing.T, ctx context.Context, view *imageEntryView, cfg *ImageEntryConfigV1, hold uint64) ImageEntryOutcomeV1 {
	t.Helper()
	var out ImageEntryOutcomeV1
	err := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		if hold == 0 {
			out = EnterImageMDBX(ctx, w.store, acc, view, cfg)
			return nil
		}
		return acc.WithReservation(hold, func() error {
			out = EnterImageMDBX(ctx, w.store, acc, view, cfg)
			return nil
		})
	})
	logicalMDBXAssert(t, err == nil, "WithOperation failed: %v", err)
	return out
}

func (w *imageEntryWorld) runView(t *testing.T, ver uint64, cfg *ImageEntryConfigV1, hold uint64) (ImageEntryOutcomeV1, int, int, bool) {
	t.Helper()
	view := &imageEntryView{version: ver}
	out := w.run(t, context.Background(), view, cfg, hold)
	prot, rel := view.counts()
	return out, prot, rel, view.held.Load()
}

// runDrainOnProtect runs EnterImageMDBX and drains remaining free bytes on acc inside ProtectV1 so native reservation fails regardless of caller hold size.
func (w *imageEntryWorld) runDrainOnProtect(t *testing.T, ctx context.Context, ver uint64, cfg *ImageEntryConfigV1) (ImageEntryOutcomeV1, int, int, bool) {
	t.Helper()
	var out ImageEntryOutcomeV1
	view := &imageEntryView{version: ver}
	err := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		var stop func()
		defer func() {
			if stop != nil {
				stop()
			}
		}()
		view.onProt = func() { stop = drainAccountCapacity(t, acc) }
		out = EnterImageMDBX(ctx, w.store, acc, view, cfg)
		return nil
	})
	logicalMDBXAssert(t, err == nil, "WithOperation drain failed: %v", err)
	prot, rel := view.counts()
	return out, prot, rel, view.held.Load()
}

func waitImageEntryDone(t *testing.T, ch <-chan struct{}, label string) bool {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		t.Errorf("%s timed out", label)
		return false
	}
}

func drainAccountCapacity(t *testing.T, acc *mdbx.OperationAccount) func() {
	t.Helper()
	ready, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() { close(release) })
		waitImageEntryDone(t, done, "account drain exit")
	}
	t.Cleanup(stop)
	go func() {
		defer close(done)
		var fill func(step uint64)
		fill = func(step uint64) {
			if step == 0 {
				close(ready)
				<-release
				return
			}
			if rErr := acc.WithReservation(step, func() error { fill(step >> 1); return nil }); rErr != nil && mdbx.IsOperationReservationCapacity(rErr) {
				fill(step >> 1)
			}
		}
		fill(1 << 27)
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-ready:
	case <-done:
		t.Error("account drain helper exited early")
	case <-timer.C:
		t.Error("account drain helper timed out")
	}
	return stop
}

func imageEntryGenReplayEnv(target mdbx.RecoveryTargetV1) mdbx.TreeAuthorityV1 {
	pend := mdbx.StorageProfilePrunedV1
	return mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pend, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &mdbx.ReplayV1{TargetProfile: pend, TargetGenerationID: 3, Target: target, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorPreGenesisV1}}}, LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceGenesisReplayV1}
}

func imageEntryOrdinaryEnv() mdbx.TreeAuthorityV1 {
	p1, p2 := mdbx.AuthorityPointV1{Height: 1, BlockHash: testHashByte(0xd1)}, mdbx.AuthorityPointV1{Height: 2, BlockHash: testHashByte(0xd2)}
	return mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: mdbx.StorageProfileArchiveV1, ActiveGenerationID: 1, NextGenerationID: 4, Phase: mdbx.StoragePhaseOrdinaryApplyV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Ordinary: &mdbx.OrdinaryApplyV1{Stage: mdbx.OrdinaryStageConnectV1, Target: p2, NewSuffix: []mdbx.AuthorityPointV1{p1, p2}, CapturedSelectedSide: &mdbx.SelectedSideV1{GenerationID: 3, TipHeight: 2, TipHash: p2.BlockHash, CumulativeChainwork: testWork40(1), RowCount: 2, LogicalBytes: 2}}}, LagGenerationID: 2}
}

func imageEntryPruneRecoveryEnv(carrier []byte) mdbx.TreeAuthorityV1 {
	pend := mdbx.StorageProfilePrunedV1
	env := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pend, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, PendingTargetProfile: &pend, Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 3}}}}, LagGenerationID: 2}
	if carrier != nil {
		env.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}
	}
	return env
}

func imageEntryCorruptCPEnv(profile mdbx.StorageProfileV1, target mdbx.RecoveryTargetV1, carrier []byte) mdbx.TreeAuthorityV1 {
	return mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: profile, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &mdbx.ReplayV1{TargetProfile: profile, TargetGenerationID: 3, Target: target}}, LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceImageV1, Progress: mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: []byte{0xff, 0x01}}, SourceIntent: &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}}
}

func imageEntryConfigFor(intent *ImageSourceIntentV1, version uint64) *ImageEntryConfigV1 {
	return &ImageEntryConfigV1{OuterIntent: intent, ExpectedViewVersion: version, Limits: ImageEntryLimitsV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes}}
}

func imageEntryIntentFor(dbID [32]byte, profile mdbx.StorageProfileV1, replacement bool, mode ImageReplacementModeV1) ImageSourceIntentV1 {
	intent := testValidImageSourceIntent(profile, replacement, mode)
	intent.DatabaseID = dbID
	return intent
}

func imageEntryMode(rep bool) ImageReplacementModeV1 {
	if rep {
		return ImageReplacementEconomyV1
	}
	return ImageReplacementNoneV1
}

func imageEntryLaterIntent(t *testing.T, base ImageSourceIntentV1, tipDelta uint64, tipTag, baseTag byte) ImageSourceIntentV1 {
	t.Helper()
	later := base
	later.Target.TipHeight = base.Target.TipHeight + tipDelta
	later.Target.TipHash = testHashByte(tipTag)
	bH, err := ImageBaseHeightV1(later.Target.TipHeight)
	logicalMDBXAssert(t, err == nil, "later base height: %v", err)
	later.Base.Height = bH
	later.Base.BlockHash = testHashByte(baseTag)
	logicalMDBXAssert(t, later.Validate() == nil, "later intent invalid: %+v", later)
	return later
}

func assertImageEntryOldRefusal(t *testing.T, w *imageEntryWorld, pre [][]byte, out ImageEntryOutcomeV1, prot, rel int, held bool, wantProt, wantRel int, wantRes string, wantErr error, label string) {
	t.Helper()
	errOK := out.Err != nil
	if wantErr != nil {
		errOK = errors.Is(out.Err, wantErr)
	}
	logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == wantRes && errOK && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil && out.Checkpoint == nil && prot == wantProt && rel == wantRel && !held && reflect.DeepEqual(pre, w.snapshot(t)), "%s: out=%+v (%d/%d held=%v) wantRes=%q wantErr=%v", label, out, prot, rel, held, wantRes, wantErr)
}

func imageEntrySeedPending(t *testing.T, w *imageEntryWorld, active mdbx.StorageProfileV1, pending mdbx.StorageProfileV1, nextGen uint64, carrier []byte, excl *mdbx.InvalidBranchV1) {
	imageEntrySeedPendingState(t, w, active, pending, 1, 2, 0, 0, nextGen, carrier, excl)
}

func imageEntrySeedPendingState(t *testing.T, w *imageEntryWorld, active, pending mdbx.StorageProfileV1, activeGen, lagGen, bFloor, uFloor, nextGen uint64, carrier []byte, excl *mdbx.InvalidBranchV1) {
	t.Helper()
	p := pending
	env := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: active, B: bFloor, U: uFloor, ActiveGenerationID: activeGen, NextGenerationID: nextGen, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, PendingTargetProfile: &p, ExcludedInvalidBranch: excl}, LagGenerationID: lagGen}
	if carrier != nil {
		env.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}
	}
	lit, err := env.Encode()
	logicalMDBXAssert(t, err == nil, "pending encode: %v", err)
	binding := mdbx.RootBindingV1{DatabaseID: w.dbID, CommitmentVersion: 1, RootDigest: sha3.Sum256([]byte(canonicalUTXOEmptyDomain)), Assurance: mdbx.TreeAssuranceV1{Kind: mdbx.TreeAssuranceFullHistoryV1}}
	if intent, dErr := DecodeImageSourceIntentV1(carrier); dErr == nil {
		binding.ChainID, binding.GenesisHash = intent.Context.ChainID, intent.Context.GenesisHash
	}
	root, rErr := binding.Encode()
	logicalMDBXAssert(t, rErr == nil, "binding encode: %v", rErr)
	meta := mdbx.TreeSchemaV1DBIs()[0]
	c1 := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, 7), 4096)
	c2 := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, 5), 2048)
	w.seedPair(t,
		mdbx.Mutation{DBI: meta, Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: lit},
		mdbx.Mutation{DBI: meta, Key: btMeta(0x10, activeGen), AfterKind: mdbx.AfterLiteral, Literal: c1},
		mdbx.Mutation{DBI: meta, Key: btMeta(0x10, lagGen), AfterKind: mdbx.AfterLiteral, Literal: c2},
		mdbx.Mutation{DBI: meta, Key: btMeta(0x11, activeGen), AfterKind: mdbx.AfterLiteral, Literal: root},
		mdbx.Mutation{DBI: meta, Key: btMeta(0x11, lagGen), AfterKind: mdbx.AfterLiteral, Literal: root},
	)
}

func imageEntrySeedPruneGC(t *testing.T, dbTag byte) (*imageEntryWorld, ImageSourceIntentV1) {
	t.Helper()
	w := newImageEntryWorld(t, dbTag)
	intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
	first := w.run(t, context.Background(), &imageEntryView{version: 3}, imageEntryConfigFor(&intent, 3), 0)
	logicalMDBXAssert(t, first.Decision == ImageEntryDecisionFirstInstallV1, "seed prune_gc first install: %+v", first)
	convEnv, _ := w.readAuthority(t)
	err := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		tr, st, _, uErr := w.store.UpdateTreeV1(acc, func(r *mdbx.Reader) (mdbx.TreeOperationV1, error) {
			b, pErr := PlanReplayWholeTargetConversionMDBX(r, ReplayTargetConversionInputV1{Reader: r, Envelope: convEnv, ActiveTip: 0, Cause: ReplayTargetConversionTargetLocalV1})
			if pErr != nil {
				return mdbx.TreeOperationV1{}, pErr
			}
			return replayTreeOperation(b)
		})
		logicalMDBXAssert(t, uErr == nil && tr == mdbx.CommitTruthNew && st == mdbx.UpdateStageCommitMayHaveCrossed, "conversion commit: %v %v %v", tr, st, uErr)
		return nil
	})
	logicalMDBXAssert(t, err == nil, "conversion op: %v", err)
	return w, intent
}

func assertImageEntryCleanCommit(t *testing.T, w *imageEntryWorld, out ImageEntryOutcomeV1, wantDec ImageEntryDecisionV1, wantDest ImageDestinationV1, wantCarrier bool) {
	t.Helper()
	logicalMDBXAssert(t, out.Decision == wantDec && out.Result == "" && out.CanonicalTruth == "NEW" && out.Truth == mdbx.CommitTruthNew && out.Stage == mdbx.UpdateStageCommitMayHaveCrossed && out.Err == nil, "clean commit outcome: %+v", out)
	logicalMDBXAssert(t, out.Checkpoint != nil && out.Checkpoint.Destination == wantDest && out.Checkpoint.EntryCount == 0 && out.Checkpoint.LogicalBytes == 0 && out.Checkpoint.LastKey == nil, "checkpoint destination/counters: %+v", out.Checkpoint)
	logicalMDBXAssert(t, out.Session != nil && out.Session.IsValid() && out.Session.MatchesLineage(w.store, *out.Checkpoint) == nil, "session lineage binding failed")
	otherStore := newImageEntryWorld(t, 0xee).store
	logicalMDBXAssert(t, errors.Is(out.Session.MatchesLineage(otherStore, *out.Checkpoint), errImageSessionInvalid), "session accepted foreign store token")
	env, present := w.readAuthority(t)
	logicalMDBXAssert(t, present && env.Authority.Phase == mdbx.StoragePhaseReplayV1 && env.Authority.Lifecycle == mdbx.StorageLifecycleRecoveryRequiredV1 && env.SourceKind == mdbx.TreeSourceImageV1 && env.Progress.Kind == mdbx.TreeProgressPartialV1, "persisted envelope: %+v", env)
	logicalMDBXAssert(t, (env.SourceIntent != nil) == wantCarrier, "carrier presence=%v want=%v", env.SourceIntent != nil, wantCarrier)
	if wantCarrier {
		logicalMDBXAssert(t, ImageSourceIntentsEqualV1(env.SourceIntent.Payload, *out.Checkpoint), "retained carrier differs from checkpoint")
	}
}

func readImageEntryActiveBindings(t *testing.T, w *imageEntryWorld, activeGen, lagGen uint64) [2]mdbx.RootBindingV1 {
	t.Helper()
	var out [2]mdbx.RootBindingV1
	err := w.store.View(func(r *mdbx.Reader) error {
		for i, g := range []uint64{activeGen, lagGen} {
			rb, ok, rErr := r.ReadTreeRootBindingV1(g)
			logicalMDBXAssert(t, rErr == nil && ok, "active binding %d: ok=%v err=%v", g, ok, rErr)
			out[i] = rb
		}
		return nil
	})
	logicalMDBXAssert(t, err == nil, "active binding view: %v", err)
	return out
}

func readImageEntryActiveRaw(t *testing.T, w *imageEntryWorld, activeGen, lagGen uint64) [4][]byte {
	t.Helper()
	meta := mdbx.TreeSchemaV1DBIs()[0]
	keys := [4][]byte{btMeta(0x10, activeGen), btMeta(0x10, lagGen), btMeta(0x11, activeGen), btMeta(0x11, lagGen)}
	var out [4][]byte
	err := w.store.View(func(r *mdbx.Reader) error {
		for i, k := range keys {
			val, ok, gErr := r.Get(meta, k)
			logicalMDBXAssert(t, gErr == nil && ok, "active row %x: ok=%v err=%v", k, ok, gErr)
			out[i] = bytes.Clone(val)
		}
		return nil
	})
	logicalMDBXAssert(t, err == nil, "read active raw rows: %v", err)
	return out
}

func assertImageEntryRetryRows(t *testing.T, w *imageEntryWorld, activeGen, lagGen uint64, wantActive [4][]byte, nextGen uint64) {
	t.Helper()
	gotActive := readImageEntryActiveRaw(t, w, activeGen, lagGen)
	for i := range wantActive {
		logicalMDBXAssert(t, bytes.Equal(gotActive[i], wantActive[i]), "retry altered active row %d: got %x want %x", i, gotActive[i], wantActive[i])
	}
	meta := mdbx.TreeSchemaV1DBIs()[0]
	zero16 := make([]byte, 16)
	vErr := w.store.View(func(r *mdbx.Reader) error {
		for _, g := range []uint64{nextGen, nextGen + 1} {
			val, ok, gErr := r.Get(meta, btMeta(0x10, g))
			logicalMDBXAssert(t, gErr == nil && ok && bytes.Equal(val, zero16), "retry counter %d: %v %v", g, ok, gErr)
			_, rbOK, rbErr := r.ReadTreeRootBindingV1(g)
			logicalMDBXAssert(t, rbErr == nil && !rbOK, "retry target binding %d unexpectedly present: %v", g, rbErr)
		}
		return nil
	})
	logicalMDBXAssert(t, vErr == nil, "retry counter view: %v", vErr)
}

func cloneTreeImageRecord(rec mdbx.TreeImageRecordV1) mdbx.TreeImageRecordV1 {
	for i := range rec.Rows {
		rec.Rows[i].Key = bytes.Clone(rec.Rows[i].Key)
		rec.Rows[i].Literal = bytes.Clone(rec.Rows[i].Literal)
		rec.Rows[i].RefKey = bytes.Clone(rec.Rows[i].RefKey)
	}
	rec.Consulted.Key = bytes.Clone(rec.Consulted.Key)
	return rec
}

func assertImageFirstInstallRows(t *testing.T, w *imageEntryWorld, intent ImageSourceIntentV1) {
	t.Helper()
	env, _ := w.readAuthority(t)
	logicalMDBXAssert(t, env.Authority.ActiveProfile == intent.Profile && env.Authority.ActiveGenerationID == 1 && env.LagGenerationID == 2 && env.Authority.Replay.TargetGenerationID == 3 && env.TargetLagGenerationID == 4 && env.Authority.NextGenerationID == 5, "first-install roles: %+v", env)
	meta := mdbx.TreeSchemaV1DBIs()[0]
	zero16 := make([]byte, 16)
	wantEmptyRoot := sha3.Sum256([]byte(canonicalUTXOEmptyDomain))
	err := w.store.View(func(r *mdbx.Reader) error {
		for _, g := range []uint64{1, 2, 3, 4} {
			val, ok, gErr := r.Get(meta, btMeta(0x10, g))
			logicalMDBXAssert(t, gErr == nil && ok && bytes.Equal(val, zero16), "counter %d: ok=%v err=%v", g, ok, gErr)
		}
		for _, g := range []uint64{1, 2} {
			rb, ok, rErr := r.ReadTreeRootBindingV1(g)
			logicalMDBXAssert(t, rErr == nil && ok && rb.DatabaseID == w.dbID && rb.CommitmentVersion == 1 && rb.ChainID == intent.Context.ChainID && rb.GenesisHash == intent.Context.GenesisHash && rb.Endpoint.Kind == mdbx.TreeEndpointPreGenesisV1 && rb.RootDigest == wantEmptyRoot && rb.Top.Kind == mdbx.TreeTopEmptyV1 && rb.Assurance.Kind == mdbx.TreeAssuranceFullHistoryV1, "active binding %d: %+v %v", g, rb, rErr)
		}
		for _, g := range []uint64{3, 4} {
			_, ok, rErr := r.ReadTreeRootBindingV1(g)
			logicalMDBXAssert(t, rErr == nil && !ok, "target binding %d unexpectedly present: %v", g, rErr)
		}
		return nil
	})
	logicalMDBXAssert(t, err == nil, "first-install row view: %v", err)
}

func TestImageEntryFirstInstallAndProfiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile mdbx.StorageProfileV1
		wantQ   bool
		hold    uint64
	}{{"pruned_profile", mdbx.StorageProfilePrunedV1, false, mdbx.LaneMaxBytes - 6*mdbx.MaxMetadataBytes}, {"archive_profile", mdbx.StorageProfileArchiveV1, true, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newImageEntryWorld(t, 0x31)
			intent := imageEntryIntentFor(w.dbID, tc.profile, false, ImageReplacementNoneV1)
			view := &imageEntryView{version: 7}
			gctx := &imageEntryGuardCtx{Context: context.Background(), held: &view.held}
			out := w.run(t, gctx, view, imageEntryConfigFor(&intent, 7), tc.hold)
			dest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}
			assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionFirstInstallV1, dest, true)
			assertImageFirstInstallRows(t, w, intent)
			logicalMDBXAssert(t, (out.Checkpoint.ArchiveBodyCount != nil) == tc.wantQ, "ArchiveBodyCount presence mismatch")
			if tc.wantQ {
				logicalMDBXAssert(t, *out.Checkpoint.ArchiveBodyCount == 0, "ARCHIVE initial q=%d want 0", *out.Checkpoint.ArchiveBodyCount)
			}
			prot, rel := view.counts()
			logicalMDBXAssert(t, prot == 1 && rel == 1 && view.viewReadCalls.Load() == 0 && !gctx.errUnderHold.Load(), "ProtectV1 counts=(%d,%d) reads=%d errUnderHold=%v", prot, rel, view.viewReadCalls.Load(), gctx.errUnderHold.Load())
		})
	}
}

func TestImageEntryProtectMutatingConfig(t *testing.T) {
	for _, tc := range []struct {
		name      string
		duringErr bool
	}{{"during_ctx_err", true}, {"during_protect", false}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newImageEntryWorld(t, 0x31)
			wantIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
			mutIntent := wantIntent
			cfg := imageEntryConfigFor(&mutIntent, 7)
			mutated := 0
			mutate := func() {
				mutated++
				mutIntent.Target.TipHeight = 15119
				cfg.OuterIntent, cfg.HasOuterOwner, cfg.ExpectedViewVersion, cfg.Limits.MaxAuthorityBytes = nil, true, 999, 0
			}
			ctx, view := context.Background(), &imageEntryView{version: 7}
			if tc.duringErr {
				ctx = &imageEntryGuardCtx{Context: ctx, onErr: mutate}
			} else {
				view.onProt = mutate
			}
			out := w.run(t, ctx, view, cfg, 0)
			dest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}
			assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionFirstInstallV1, dest, true)
			assertImageFirstInstallRows(t, w, wantIntent)
			logicalMDBXAssert(t, out.Checkpoint.OriginalSourceIntent == wantIntent, "committed intent mismatch: got %+v want %+v", out.Checkpoint.OriginalSourceIntent, wantIntent)
			prot, rel := view.counts()
			logicalMDBXAssert(t, mutated == 1 && prot == 1 && rel == 1 && !view.held.Load(), "mutated=%d ProtectV1 counts=(%d,%d) held=%v", mutated, prot, rel, view.held.Load())
		})
	}
}

func TestImageEntryRestartReuseAndPostDrainRetry(t *testing.T) {
	t.Run("restart_reuse_preserves_ids_and_withholds_session", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x32)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		view := &imageEntryView{version: 11}
		first := w.run(t, context.Background(), view, imageEntryConfigFor(&intent, 11), 0)
		logicalMDBXAssert(t, first.Session != nil, "initial session nil")
		pre := w.snapshot(t)
		w.reopen(t)
		logicalMDBXAssert(t, errors.Is(first.Session.MatchesLineage(w.store, *first.Checkpoint), errImageSessionInvalid), "old session matched reopened store")
		for _, outer := range []*ImageSourceIntentV1{&intent, nil} {
			ownerCfg := imageEntryConfigFor(outer, 99)
			ownerCfg.HasOuterOwner = true
			ownerOut, oProt, oRel, oHeld := w.runView(t, 99, ownerCfg, 0)
			assertImageEntryOldRefusal(t, w, pre, ownerOut, oProt, oRel, oHeld, 0, 0, replayEntryRecovery, errImageEntryOuterOwner, "first-install restart outer owner")
			rView := &imageEntryView{version: 100}
			resumed := w.run(t, context.Background(), rView, imageEntryConfigFor(outer, 99), 0)
			prot, rel := rView.counts()
			logicalMDBXAssert(t, resumed.Decision == ImageEntryDecisionRestartReuseV1 && resumed.Result == "" && resumed.CanonicalTruth == "OLD" && resumed.Truth == mdbx.CommitTruthOld && resumed.Stage == mdbx.UpdateStagePrewrite && resumed.Err == nil, "restart outcome: %+v", resumed)
			logicalMDBXAssert(t, resumed.Session == nil && resumed.Checkpoint != nil && reflect.DeepEqual(*resumed.Checkpoint, *first.Checkpoint), "restart session/checkpoint: %+v", resumed)
			logicalMDBXAssert(t, prot == 0 && rel == 0 && rView.viewReadCalls.Load() == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "restart modified view or store: prot=%d rel=%d reads=%d", prot, rel, rView.viewReadCalls.Load())
		}
		// Unequal outer intents on first-install checkpoint return recovery_artifact and preserve restart reuse on follow-up.
		laterIntent := imageEntryLaterIntent(t, intent, 720, 0xe2, 0xe3)
		repOuter := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, true, ImageReplacementEconomyV1)
		diffTip := intent
		diffTip.Target.TipHash = testHashByte(0xe4)
		for _, tc := range []struct {
			name    string
			outer   ImageSourceIntentV1
			owner   bool
			wantErr error
		}{
			{"first_install_decl_false_later_tip", laterIntent, false, errImageEnvelopeInvalid},
			{"first_install_decl_false_diff_tip", diffTip, false, errImageEnvelopeInvalid},
			{"first_install_decl_true_replacement_intent", repOuter, true, errImageEntryOuterOwner},
		} {
			cfg := imageEntryConfigFor(&tc.outer, 99)
			cfg.HasOuterOwner = tc.owner
			out, prot, rel, held := w.runView(t, 99, cfg, 0)
			assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 0, 0, replayEntryRecovery, tc.wantErr, tc.name)
			follow, fProt, fRel, _ := w.runView(t, 100, imageEntryConfigFor(nil, 99), 0)
			logicalMDBXAssert(t, follow.Decision == ImageEntryDecisionRestartReuseV1 && follow.Result == "" && follow.CanonicalTruth == "OLD" && follow.Truth == mdbx.CommitTruthOld && follow.Stage == mdbx.UpdateStagePrewrite && follow.Err == nil && follow.Session == nil && follow.Checkpoint != nil && reflect.DeepEqual(*follow.Checkpoint, *first.Checkpoint) && fProt == 0 && fRel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "%s follow-up: %+v (%d/%d)", tc.name, follow, fProt, fRel)
		}
	})

	t.Run("restart_reuse_preserves_progressed_partial_checkpoint", func(t *testing.T) {
		e0, e1, e2 := testImageEntryAt(0x00, 0, 0), testImageEntryAt(0x40, 0, 0), testImageEntryAt(0x80, 0, 0)
		root := canonicalUTXORoot(map[Outpoint]UtxoEntry{e0.Outpoint: e0.Entry, e1.Outpoint: e1.Entry, e2.Outpoint: e2.Entry})
		for _, tc := range []struct {
			entries  []UTXOImageEntry
			edges    []UTXOImageEdge
			terminal bool
			q        uint64
		}{
			{[]UTXOImageEntry{e0, e1}, []UTXOImageEdge{{Depth: 0, Hash: canonicalUTXOLeafHash(e2.Outpoint, e2.Entry)}}, false, 0},
			{[]UTXOImageEntry{e0, e1, e2}, nil, true, 3},
		} {
			w := newImageEntryWorld(t, 0x36)
			baseIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
			qVal := tc.q
			progressedCP := testBuildStreamCP(t, baseIntent, tc.entries, tc.edges, root, mdbx.TreeProgressPartialV1, tc.terminal, &qVal)
			logicalMDBXAssert(t, progressedCP.Validate() == nil, "progressed cp invalid: %v", progressedCP.Validate())
			intent := progressedCP.OriginalSourceIntent
			w.seedCheckpoint(t, progressedCP, true)
			pre := w.snapshot(t)
			w.reopen(t)
			for _, outer := range []*ImageSourceIntentV1{&intent, nil} {
				rView := &imageEntryView{version: 100}
				resumed := w.run(t, context.Background(), rView, imageEntryConfigFor(outer, 99), 0)
				prot, rel := rView.counts()
				logicalMDBXAssert(t, resumed.Decision == ImageEntryDecisionRestartReuseV1 && resumed.Result == "" && resumed.CanonicalTruth == "OLD" && resumed.Truth == mdbx.CommitTruthOld && resumed.Stage == mdbx.UpdateStagePrewrite && resumed.Err == nil && resumed.Session == nil, "progressed restart outcome: %+v", resumed)
				logicalMDBXAssert(t, resumed.Checkpoint != nil && reflect.DeepEqual(*resumed.Checkpoint, progressedCP) && resumed.Checkpoint.EntryCount == uint64(len(tc.entries)) && resumed.Checkpoint.LogicalBytes > 0 && resumed.Checkpoint.LastKey != nil && resumed.Checkpoint.Terminal == tc.terminal && resumed.Checkpoint.ArchiveBodyCount != nil && *resumed.Checkpoint.ArchiveBodyCount == tc.q && len(resumed.Checkpoint.Frontier.Levels) > 0 && (len(resumed.Checkpoint.RightEdge) > 0) == !tc.terminal, "progressed restart checkpoint: %+v", resumed.Checkpoint)
				logicalMDBXAssert(t, prot == 0 && rel == 0 && rView.viewReadCalls.Load() == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "progressed restart modified view or store: prot=%d rel=%d reads=%d", prot, rel, rView.viewReadCalls.Load())
			}
		}
	})

	t.Run("undrained_conversion_refused", func(t *testing.T) {
		w, intent := imageEntrySeedPruneGC(t, 0x33)
		preUndrained := w.snapshot(t)
		undrained, uProt, uRel, uHeld := w.runView(t, 3, imageEntryConfigFor(&intent, 3), 0)
		assertImageEntryOldRefusal(t, w, preUndrained, undrained, uProt, uRel, uHeld, 0, 0, replayEntryRecovery, errImageEntryPhaseIllegal, "undrained PRUNE_GC")
	})

	t.Run("post_drain_retry_empty_active_pair", func(t *testing.T) {
		w, intent := imageEntrySeedPruneGC(t, 0x35)
		env, present := w.readAuthority(t)
		logicalMDBXAssert(t, present && env.Authority.Phase == mdbx.StoragePhasePruneGCV1, "expected PRUNE_GC authority: %+v", env)
		p := intent.Profile
		env.Authority.Phase = mdbx.StoragePhaseNoneV1
		env.Authority.Lifecycle = mdbx.StorageLifecycleRecoveryRequiredV1
		env.Authority.PendingTargetProfile = &p
		env.Authority.Cleanup = nil
		lit, err := env.Encode()
		logicalMDBXAssert(t, err == nil, "encode drained authority: %v", err)
		meta := mdbx.TreeSchemaV1DBIs()[0]
		w.seedPair(t,
			mdbx.Mutation{DBI: meta, Key: []byte{2}, BeforePresent: true, AfterKind: mdbx.AfterLiteral, Literal: lit},
			mdbx.Mutation{DBI: meta, Key: btMeta(0x10, 3), BeforePresent: true, AfterKind: mdbx.AfterAbsent},
			mdbx.Mutation{DBI: meta, Key: btMeta(0x10, 4), BeforePresent: true, AfterKind: mdbx.AfterAbsent},
		)
		wantActiveRaw := readImageEntryActiveRaw(t, w, 1, 2)
		zero16 := make([]byte, 16)
		logicalMDBXAssert(t, bytes.Equal(wantActiveRaw[0], zero16) && bytes.Equal(wantActiveRaw[1], zero16), "drained active counters must stay zero: %x %x", wantActiveRaw[0], wantActiveRaw[1])
		rView := &imageEntryView{version: 5}
		out := w.run(t, context.Background(), rView, imageEntryConfigFor(&intent, 5), 0)
		prot, rel := rView.counts()
		logicalMDBXAssert(t, prot == 1 && rel == 1 && rView.viewReadCalls.Load() == 0, "empty-active retry view counts (%d/%d) reads=%d", prot, rel, rView.viewReadCalls.Load())
		wantDest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 5, TargetLagID: 6}
		assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionRetryV1, wantDest, true)
		gotEnv, _ := w.readAuthority(t)
		logicalMDBXAssert(t, gotEnv.Authority.ActiveProfile == intent.Profile && gotEnv.Authority.NextGenerationID == 7, "empty-active retry authority: %+v", gotEnv)
		assertImageEntryRetryRows(t, w, 1, 2, wantActiveRaw, 5)
	})

	t.Run("post_drain_retry_allocates_next_pair", func(t *testing.T) {
		// Synthetic post-drain NONE/RECOVERY_REQUIRED stores at NextGenerationID 5, 7 (rotated active pair 3/4, B=1, U=13681), and MaxUint64-2.
		intent := imageEntryIntentFor(testHashByte(0x33), mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		carrier, cErr := intent.Encode()
		logicalMDBXAssert(t, cErr == nil, "encode carrier: %v", cErr)
		excl := &mdbx.InvalidBranchV1{FirstInvalidHeight: 9, FirstInvalidBlockHash: testHashByte(0xab), ExactConsensusError: []byte("BLOCK_ERR_POW_INVALID")}
		for _, tc := range []struct {
			activeGen, lagGen, bFloor, uFloor, nextGen, hold uint64
			outer                                            *ImageSourceIntentV1
		}{{1, 2, 0, 0, 5, mdbx.LaneMaxBytes - 6*mdbx.MaxMetadataBytes, &intent}, {3, 4, 1, 13681, 7, 0, nil}, {1, 2, 0, 0, math.MaxUint64 - 2, 0, nil}} {
			rw := newImageEntryWorld(t, 0x33)
			imageEntrySeedPendingState(t, rw, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, tc.activeGen, tc.lagGen, tc.bFloor, tc.uFloor, tc.nextGen, carrier, excl)
			wantActiveBindings := readImageEntryActiveBindings(t, rw, tc.activeGen, tc.lagGen)
			wantActiveRaw := readImageEntryActiveRaw(t, rw, tc.activeGen, tc.lagGen)
			zero16 := make([]byte, 16)
			logicalMDBXAssert(t, !bytes.Equal(wantActiveRaw[0], zero16) && !bytes.Equal(wantActiveRaw[1], zero16) && !bytes.Equal(wantActiveRaw[0], wantActiveRaw[1]), "seeded active counters must be distinct non-zero: %x %x", wantActiveRaw[0], wantActiveRaw[1])
			for i, rb := range wantActiveBindings {
				logicalMDBXAssert(t, rb.ChainID == intent.Context.ChainID && rb.GenesisHash == intent.Context.GenesisHash && rb.ChainID != ([32]byte{}) && rb.GenesisHash != ([32]byte{}), "seeded active binding %d missing context pins: %+v", i+1, rb)
			}
			rView := &imageEntryView{version: 5}
			out := rw.run(t, context.Background(), rView, imageEntryConfigFor(tc.outer, 5), tc.hold)
			prot, rel := rView.counts()
			logicalMDBXAssert(t, prot == 1 && rel == 1 && rView.viewReadCalls.Load() == 0, "retry view counts (%d/%d) reads=%d", prot, rel, rView.viewReadCalls.Load())
			wantDest := ImageDestinationV1{DatabaseID: rw.dbID, ActiveCurrentID: tc.activeGen, ActiveLagID: tc.lagGen, TargetCurrentID: tc.nextGen, TargetLagID: tc.nextGen + 1}
			assertImageEntryCleanCommit(t, rw, out, ImageEntryDecisionRetryV1, wantDest, true)
			gotEnv, _ := rw.readAuthority(t)
			logicalMDBXAssert(t, gotEnv.Authority.ActiveProfile == mdbx.StorageProfilePrunedV1 && gotEnv.Authority.ActiveGenerationID == tc.activeGen && gotEnv.LagGenerationID == tc.lagGen && gotEnv.Authority.B == tc.bFloor && gotEnv.Authority.U == tc.uFloor && gotEnv.Authority.NextGenerationID == tc.nextGen+2 && gotEnv.Authority.ExcludedInvalidBranch != nil && gotEnv.Authority.ExcludedInvalidBranch.FirstInvalidHeight == 9, "retry preserved authority: %+v", gotEnv)
			gotActiveBindings := readImageEntryActiveBindings(t, rw, tc.activeGen, tc.lagGen)
			logicalMDBXAssert(t, reflect.DeepEqual(gotActiveBindings, wantActiveBindings), "retry altered active bindings: got %+v want %+v", gotActiveBindings, wantActiveBindings)
			assertImageEntryRetryRows(t, rw, tc.activeGen, tc.lagGen, wantActiveRaw, tc.nextGen)
			if tc.nextGen == 7 {
				preRestart := rw.snapshot(t)
				rw.reopen(t)
				logicalMDBXAssert(t, errors.Is(out.Session.MatchesLineage(rw.store, *out.Checkpoint), errImageSessionInvalid), "retry session matched reopened store")
				for _, restartOuter := range []*ImageSourceIntentV1{&intent, nil} {
					resView := &imageEntryView{version: 99}
					resumed := rw.run(t, context.Background(), resView, imageEntryConfigFor(restartOuter, 5), 0)
					rp, rr := resView.counts()
					logicalMDBXAssert(t, resumed.Decision == ImageEntryDecisionRestartReuseV1 && resumed.Result == "" && resumed.CanonicalTruth == "OLD" && resumed.Truth == mdbx.CommitTruthOld && resumed.Stage == mdbx.UpdateStagePrewrite && resumed.Err == nil && resumed.Session == nil && resumed.Checkpoint != nil && resumed.Checkpoint.Destination == wantDest && reflect.DeepEqual(*resumed.Checkpoint, *out.Checkpoint) && rp == 0 && rr == 0 && resView.viewReadCalls.Load() == 0 && reflect.DeepEqual(preRestart, rw.snapshot(t)), "retry-produced restart: %+v (%d/%d)", resumed, rp, rr)
				}
			}
		}
	})
}

func TestImageEntryReplacementWithoutCarrier(t *testing.T) {
	for _, mode := range []ImageReplacementModeV1{ImageReplacementEconomyV1, ImageReplacementRetainedOldV1} {
		w := newImageEntryWorld(t, 0x34)
		preEmpty := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, true, mode)
		noOwnerOut, noOwnerProt, noOwnerRel, noOwnerHeld := w.runView(t, 2, imageEntryConfigFor(&intent, 2), 0)
		assertImageEntryOldRefusal(t, w, preEmpty, noOwnerOut, noOwnerProt, noOwnerRel, noOwnerHeld, 0, 0, replayEntryRecovery, errImageEntryMissingOuterOwner, "replacement first-install without outer owner")
		cfg := imageEntryConfigFor(&intent, 2)
		cfg.HasOuterOwner = true
		out := w.run(t, context.Background(), &imageEntryView{version: 2}, cfg, 0)
		dest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}
		assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionFirstInstallV1, dest, false)
		assertImageFirstInstallRows(t, w, intent)
		logicalMDBXAssert(t, out.Checkpoint.OriginalSourceIntent.Replacement && out.Checkpoint.OriginalSourceIntent.ReplacementMode == mode, "replacement mode lost: %+v", out.Checkpoint.OriginalSourceIntent)
		pre := w.snapshot(t)
		w.reopen(t)
		noOwnerRestart, noOwnerRProt, noOwnerRRel, noOwnerRHeld := w.runView(t, 2, imageEntryConfigFor(&intent, 2), 0)
		assertImageEntryOldRefusal(t, w, pre, noOwnerRestart, noOwnerRProt, noOwnerRRel, noOwnerRHeld, 0, 0, replayEntryRecovery, errImageEntryMissingOuterOwner, "replacement restart without outer owner")

		// Replacement checkpoint with unequal outer intent: canonical integrity when HasOuterOwner is true, recovery_artifact when false.
		diffTip, lowTip := intent, intent
		diffTip.Target.TipHash, lowTip.Target.TipHeight = testHashByte(0xe9), 15119
		for _, tc := range []struct {
			name, wantRes string
			outer         ImageSourceIntentV1
			owner         bool
			wantErr       error
		}{
			{"decl_true_diff_tip", selectedSideIntegrity, diffTip, true, errImageEnvelopeInvalid},
			{"decl_true_tip_15119", selectedSideIntegrity, lowTip, true, errImageEnvelopeInvalid},
			{"decl_false_diff_tip", replayEntryRecovery, diffTip, false, errImageEntryMissingOuterOwner},
			{"decl_false_tip_15119", replayEntryRecovery, lowTip, false, errImageEntryMissingOuterOwner},
		} {
			uCfg := imageEntryConfigFor(&tc.outer, 2)
			uCfg.HasOuterOwner = tc.owner
			uOut, uProt, uRel, uHeld := w.runView(t, 99, uCfg, 0)
			assertImageEntryOldRefusal(t, w, pre, uOut, uProt, uRel, uHeld, 0, 0, tc.wantRes, tc.wantErr, tc.name)
			_, open := w.readAuthority(t)
			logicalMDBXAssert(t, open, "%s closed store", tc.name)
		}

		rView := &imageEntryView{version: 99}
		resumed := w.run(t, context.Background(), rView, cfg, 0)
		prot, rel := rView.counts()
		logicalMDBXAssert(t, resumed.Decision == ImageEntryDecisionRestartReuseV1 && resumed.Result == "" && resumed.CanonicalTruth == "OLD" && resumed.Truth == mdbx.CommitTruthOld && resumed.Stage == mdbx.UpdateStagePrewrite && resumed.Session == nil && resumed.Err == nil && resumed.Checkpoint != nil && reflect.DeepEqual(*resumed.Checkpoint, *out.Checkpoint) && prot == 0 && rel == 0 && rView.viewReadCalls.Load() == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "replacement restart: %+v (%d/%d reads=%d)", resumed, prot, rel, rView.viewReadCalls.Load())
		for _, owner := range []bool{false, true} {
			missCfg := imageEntryConfigFor(nil, 2)
			missCfg.HasOuterOwner = owner
			missingOuter, mProt, mRel, mHeld := w.runView(t, 2, missCfg, 0)
			assertImageEntryOldRefusal(t, w, pre, missingOuter, mProt, mRel, mHeld, 0, 0, replayEntryRecovery, errImageIntentInvalid, "replacement missing outer")
		}
	}
}

func TestImageEntryTipBelowMinimumBase(t *testing.T) {
	t.Run("first_install_below_15120", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x35)
		pre := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		intent.Target.TipHeight, intent.Base.Height = 15119, 0
		out, prot, rel, held := w.runView(t, 1, imageEntryConfigFor(&intent, 1), 0)
		assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 0, 0, replayEntryRecovery, errImageBaseHeightDomain, "tip 15119 first-install")
		// Store remains open and accepts H=15120 and H=MaxUint32 boundaries.
		validIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		validIntent.Target.TipHeight, validIntent.Base.Height, validIntent.Base.BlockHash, validIntent.Context.PinHeight, validIntent.Context.PinBlockHash = 15120, 0, validIntent.Context.GenesisHash, 0, validIntent.Context.GenesisHash
		okOut := w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&validIntent, 1), 0)
		assertImageEntryCleanCommit(t, w, okOut, ImageEntryDecisionFirstInstallV1, ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}, true)
		wOver := newImageEntryWorld(t, 0x35)
		preOver := wOver.snapshot(t)
		overIntent := imageEntryIntentFor(wOver.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		overIntent.Target.TipHeight = uint64(math.MaxUint32) + 1
		overOut, oProt, oRel, oHeld := wOver.runView(t, 1, imageEntryConfigFor(&overIntent, 1), 0)
		assertImageEntryOldRefusal(t, wOver, preOver, overOut, oProt, oRel, oHeld, 0, 0, replayEntryRecovery, errImageBaseHeightDomain, "tip above u32max")
		maxIntent := imageEntryIntentFor(wOver.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		maxIntent.Target.TipHeight, maxIntent.Base.Height = math.MaxUint32, 4294951920
		maxOut := wOver.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&maxIntent, 1), 0)
		assertImageEntryCleanCommit(t, wOver, maxOut, ImageEntryDecisionFirstInstallV1, ImageDestinationV1{DatabaseID: wOver.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}, true)
	})

	t.Run("retry_below_15120", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x36)
		carrierIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		carrier, err := carrierIntent.Encode()
		logicalMDBXAssert(t, err == nil, "encode retry_below_15120 carrier: %v", err)
		imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, 5, carrier, nil)
		pre := w.snapshot(t)
		lowOuter := carrierIntent
		lowOuter.Target.TipHeight = 15119
		out, prot, rel, held := w.runView(t, 4, imageEntryConfigFor(&lowOuter, 4), 0)
		assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 0, 0, replayEntryRecovery, errImageEnvelopeInvalid, "tip 15119 retry")
	})

	t.Run("replay_outer_domain_and_persisted_integrity_precedence", func(t *testing.T) {
		seedReplay := func(dbTag byte, rep bool, status mdbx.TreeProgressKindV1, term bool) (*imageEntryWorld, ImageSourceIntentV1) {
			w := newImageEntryWorld(t, dbTag)
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, rep, imageEntryMode(rep))
			w.seedCheckpoint(t, testValidCheckpoint(intent, status, term, nil), !rep)
			return w, intent
		}
		for _, tc := range []struct {
			name, wantRes  string
			rep, term, own bool
			status         mdbx.TreeProgressKindV1
			wantErr        error
			followDec      ImageEntryDecisionV1
			followErr      error
		}{
			{"first_install_partial_decl_false", replayEntryRecovery, false, false, false, mdbx.TreeProgressPartialV1, errImageEnvelopeInvalid, ImageEntryDecisionRestartReuseV1, nil},
			{"first_install_partial_decl_true", replayEntryRecovery, false, false, true, mdbx.TreeProgressPartialV1, errImageEntryOuterOwner, ImageEntryDecisionRestartReuseV1, nil},
			{"replacement_partial_decl_false", replayEntryRecovery, true, false, false, mdbx.TreeProgressPartialV1, errImageEntryMissingOuterOwner, ImageEntryDecisionRestartReuseV1, nil},
			{"replacement_partial_decl_true", selectedSideIntegrity, true, false, true, mdbx.TreeProgressPartialV1, errImageEnvelopeInvalid, ImageEntryDecisionRestartReuseV1, nil},
			{"first_install_complete_decl_false", replayEntryRecovery, false, true, false, mdbx.TreeProgressCompleteV1, errImageEntryPhaseIllegal, ImageEntryDecisionNoneV1, errImageEntryPhaseIllegal},
			{"replacement_complete_decl_false", replayEntryRecovery, true, true, false, mdbx.TreeProgressCompleteV1, errImageEntryPhaseIllegal, ImageEntryDecisionNoneV1, errImageEntryPhaseIllegal},
			{"replacement_complete_decl_true", selectedSideIntegrity, true, true, true, mdbx.TreeProgressCompleteV1, errImageEnvelopeInvalid, ImageEntryDecisionNoneV1, errImageEntryPhaseIllegal},
		} {
			w, intent := seedReplay(0x36, tc.rep, tc.status, tc.term)
			pre := w.snapshot(t)
			for _, tip := range []uint64{15119, uint64(math.MaxUint32) + 1} {
				badOuter := intent
				badOuter.Target.TipHeight = tip
				cfg := imageEntryConfigFor(&badOuter, 4)
				cfg.HasOuterOwner = tc.own
				out, prot, rel, held := w.runView(t, 4, cfg, 0)
				assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 0, 0, tc.wantRes, tc.wantErr, fmt.Sprintf("%s tip=%d", tc.name, tip))
			}
			_, present := w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s closed store", tc.name)
			followCfg := imageEntryConfigFor(&intent, 4)
			followCfg.HasOuterOwner = tc.rep
			follow := w.run(t, context.Background(), &imageEntryView{version: 4}, followCfg, 0)
			wantFollowRes := replayEntryRecovery
			wantFollowCP := false
			if tc.followDec == ImageEntryDecisionRestartReuseV1 {
				wantFollowRes = ""
				wantFollowCP = true
			}
			logicalMDBXAssert(t, follow.Decision == tc.followDec && follow.Result == wantFollowRes && follow.CanonicalTruth == "OLD" && follow.Truth == mdbx.CommitTruthOld && follow.Stage == mdbx.UpdateStagePrewrite && follow.Session == nil && (follow.Checkpoint != nil) == wantFollowCP && errors.Is(follow.Err, tc.followErr), "%s follow-up: %+v", tc.name, follow)
		}
		// Corrupt persisted replay envelope takes canonical integrity ahead of low-tip outer intent.
		for _, tc := range []struct {
			name string
			rep  bool
			mut  func(*mdbx.TreeAuthorityV1)
		}{
			{"missing_first_install_carrier", false, func(env *mdbx.TreeAuthorityV1) { env.SourceIntent = nil }},
			{"replacement_role_mismatch", true, func(env *mdbx.TreeAuthorityV1) { env.TargetLagGenerationID, env.Authority.NextGenerationID = 9, 10 }},
		} {
			w := newImageEntryWorld(t, 0x36)
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, tc.rep, imageEntryMode(tc.rep))
			cp := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil)
			auth, err := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, !tc.rep)
			logicalMDBXAssert(t, err == nil, "encode base %s: %v", tc.name, err)
			env, decErr := mdbx.DecodeTreeAuthorityV1(auth)
			logicalMDBXAssert(t, decErr == nil, "decode base %s: %v", tc.name, decErr)
			tc.mut(&env)
			w.seedEnvelope(t, env)
			pre := w.snapshot(t)
			lowOuter := intent
			lowOuter.Target.TipHeight = 15119
			out, prot, rel, held := w.runView(t, 99, imageEntryConfigFor(&lowOuter, 4), 0)
			assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 0, 0, selectedSideIntegrity, errImageEnvelopeInvalid, tc.name)
			_, present := w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s closed store", tc.name)
		}
	})
}

func TestImageEntryLocalRefusalsAndLimits(t *testing.T) {
	t.Run("nil_arguments_typed_nil_view_and_precanceled_context", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x37)
		pre := w.snapshot(t)
		view := &imageEntryView{version: 1}
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		cfg := imageEntryConfigFor(&intent, 1)
		zeroCfg, overCfg := imageEntryConfigFor(&intent, 1), imageEntryConfigFor(&intent, 1)
		zeroCfg.Limits.MaxAuthorityBytes, overCfg.Limits.MaxAuthorityBytes = 0, mdbx.MaxMetadataBytes+1

		err := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			var nilCtx context.Context
			// Nil arguments precede MaxAuthorityBytes refusal and pre-canceled context.
			for _, out := range []ImageEntryOutcomeV1{
				EnterImageMDBX(nilCtx, w.store, acc, view, cfg), EnterImageMDBX(nilCtx, w.store, acc, view, zeroCfg),
				EnterImageMDBX(t.Context(), nil, acc, view, cfg), EnterImageMDBX(t.Context(), nil, acc, view, zeroCfg),
				EnterImageMDBX(t.Context(), w.store, nil, view, cfg), EnterImageMDBX(t.Context(), w.store, nil, view, zeroCfg),
				EnterImageMDBX(t.Context(), w.store, acc, nil, cfg), EnterImageMDBX(t.Context(), w.store, acc, nil, zeroCfg),
				EnterImageMDBX(t.Context(), w.store, acc, view, nil),
			} {
				logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideInvariant && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil && errors.Is(out.Err, errImageEntryInvalidArg), "nil arg: %+v", out)
			}
			// Typed-nil view pointer is not refused in argument preflight: MaxAuthorityBytes=0 hits limit refusal, first-install runs ProtectV1, and restart succeeds.
			typedNilLim := EnterImageMDBX(t.Context(), w.store, acc, (*imageEntryView)(nil), zeroCfg)
			logicalMDBXAssert(t, typedNilLim.Decision == ImageEntryDecisionNoneV1 && typedNilLim.Result == selectedSideCapacity && typedNilLim.CanonicalTruth == "OLD" && typedNilLim.Truth == mdbx.CommitTruthOld && typedNilLim.Stage == mdbx.UpdateStagePrewrite && typedNilLim.Checkpoint == nil && typedNilLim.Session == nil && errors.Is(typedNilLim.Err, errImageEntryInvalidLimits), "typed-nil view limit check: %+v", typedNilLim)
			var panVal any
			func() {
				defer func() { panVal = recover() }()
				_ = EnterImageMDBX(t.Context(), w.store, acc, (*imageEntryView)(nil), cfg)
			}()
			logicalMDBXAssert(t, panVal != nil && reflect.DeepEqual(pre, w.snapshot(t)), "typed-nil view did not reach ProtectV1 or mutated store: %v", panVal)

			cctx, cancel := context.WithCancel(t.Context())
			cancel()
			for _, out := range []ImageEntryOutcomeV1{
				EnterImageMDBX(cctx, nil, acc, view, cfg), EnterImageMDBX(cctx, w.store, nil, view, cfg),
				EnterImageMDBX(cctx, w.store, acc, nil, cfg), EnterImageMDBX(cctx, w.store, acc, view, nil),
			} {
				logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideInvariant && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil && errors.Is(out.Err, errImageEntryInvalidArg), "nil arg canceled: %+v", out)
			}
			// MaxAuthorityBytes bounds precede pre-canceled context.
			for _, badCfg := range []*ImageEntryConfigV1{zeroCfg, overCfg} {
				limOut := EnterImageMDBX(cctx, w.store, acc, view, badCfg)
				logicalMDBXAssert(t, limOut.Decision == ImageEntryDecisionNoneV1 && limOut.Result == selectedSideCapacity && limOut.CanonicalTruth == "OLD" && limOut.Truth == mdbx.CommitTruthOld && limOut.Stage == mdbx.UpdateStagePrewrite && limOut.Checkpoint == nil && limOut.Session == nil && errors.Is(limOut.Err, errImageEntryInvalidLimits), "limit before cancel: %+v", limOut)
			}
			// Pre-canceled and pre-expired contexts with valid MaxAuthorityBytes precede insufficient caller reservation.
			dctx, dcancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer dcancel()
			logicalMDBXAssert(t, acc.WithReservation(mdbx.LaneMaxBytes-mdbx.MaxMetadataBytes+1, func() error {
				cOut, dOut := EnterImageMDBX(cctx, w.store, acc, view, cfg), EnterImageMDBX(dctx, w.store, acc, view, cfg)
				logicalMDBXAssert(t, cOut.Decision == ImageEntryDecisionNoneV1 && cOut.Result == imageEntryCanceledResult && cOut.CanonicalTruth == "OLD" && cOut.Truth == mdbx.CommitTruthOld && cOut.Stage == mdbx.UpdateStagePrewrite && cOut.Checkpoint == nil && cOut.Session == nil && errors.Is(cOut.Err, context.Canceled), "precanceled before capacity: %+v", cOut)
				logicalMDBXAssert(t, dOut.Decision == ImageEntryDecisionNoneV1 && dOut.Result == imageEntryCanceledResult && dOut.CanonicalTruth == "OLD" && dOut.Truth == mdbx.CommitTruthOld && dOut.Stage == mdbx.UpdateStagePrewrite && dOut.Checkpoint == nil && dOut.Session == nil && errors.Is(dOut.Err, context.DeadlineExceeded), "preexpired before capacity: %+v", dOut)
				return nil
			}) == nil, "precanceled hold")
			prot, rel := view.counts()
			logicalMDBXAssert(t, prot == 0 && rel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "preflight refusals touched view (%d/%d) or store", prot, rel)
			return nil
		})
		logicalMDBXAssert(t, err == nil, "nil/cancel op: %v", err)
		// Non-pointer value view commits cleanly, then typed-nil view passes restart reuse without calling ProtectV1.
		logicalMDBXAssert(t, w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			valInner := &imageEntryView{version: 1}
			valOut := EnterImageMDBX(t.Context(), w.store, acc, imageEntryValueView{valInner}, cfg)
			vProt, vRel := valInner.counts()
			logicalMDBXAssert(t, valOut.Decision == ImageEntryDecisionFirstInstallV1 && valOut.CanonicalTruth == "NEW" && valOut.Err == nil && valOut.Checkpoint != nil && valOut.Session != nil && valOut.Session.IsValid() && vProt == 1 && vRel == 1 && !valInner.held.Load(), "value view first-install: %+v (%d/%d)", valOut, vProt, vRel)
			resTypedNil := EnterImageMDBX(t.Context(), w.store, acc, (*imageEntryView)(nil), cfg)
			logicalMDBXAssert(t, resTypedNil.Decision == ImageEntryDecisionRestartReuseV1 && resTypedNil.Result == "" && resTypedNil.CanonicalTruth == "OLD" && resTypedNil.Truth == mdbx.CommitTruthOld && resTypedNil.Stage == mdbx.UpdateStagePrewrite && resTypedNil.Err == nil && resTypedNil.Session == nil && resTypedNil.Checkpoint != nil && reflect.DeepEqual(*resTypedNil.Checkpoint, *valOut.Checkpoint), "typed-nil view restart: %+v", resTypedNil)
			return nil
		}) == nil, "value/typed-nil view op")
	})

	t.Run("authority_limit_bounds_and_preflight_precedence", func(t *testing.T) {
		wEmpty, wStable, wClosed := newImageEntryWorld(t, 0x38), newImageEntryWorld(t, 0x38), newImageEntryWorld(t, 0x38)
		wStable.seedEnvelope(t, rtStable())
		logicalMDBXAssert(t, wClosed.store.Close() == nil, "close store")
		preEmpty, preStable := wEmpty.snapshot(t), wStable.snapshot(t)
		for _, badMax := range []uint64{0, mdbx.MaxMetadataBytes + 1} {
			for _, sc := range []struct {
				name string
				w    *imageEntryWorld
				hold uint64
				pre  [][]byte
			}{{"exhausted_reservation", wEmpty, mdbx.LaneMaxBytes, preEmpty}, {"illegal_stable_phase", wStable, 0, preStable}, {"closed_store", wClosed, 0, nil}} {
				intent := imageEntryIntentFor(sc.w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
				cfg := imageEntryConfigFor(&intent, 1)
				cfg.Limits.MaxAuthorityBytes = badMax
				out, prot, rel, held := sc.w.runView(t, 1, cfg, sc.hold)
				logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideCapacity && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil && errors.Is(out.Err, errImageEntryInvalidLimits) && !mdbx.IsOperationReservationCapacity(out.Err) && prot == 0 && rel == 0 && !held, "limit=%d %s: %+v (%d/%d held=%v)", badMax, sc.name, out, prot, rel, held)
				if sc.pre != nil {
					logicalMDBXAssert(t, reflect.DeepEqual(sc.pre, sc.w.snapshot(t)), "limit=%d %s mutated store", badMax, sc.name)
				}
			}
		}
		_, present := wStable.readAuthority(t)
		logicalMDBXAssert(t, present, "stable store closed after limit refusal")

		// MaxAuthorityBytes 1 and exactAuth-1 fail after ProtectV1; exactAuth and MaxMetadataBytes commit.
		authIntent := imageEntryIntentFor(wEmpty.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		cp := initialImageCheckpoint(authIntent, ImageDestinationV1{DatabaseID: wEmpty.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4})
		authBytes, err := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, true)
		logicalMDBXAssert(t, err == nil, "encode exact authority: %v", err)
		exactAuth := uint64(len(authBytes))
		for _, lim := range []uint64{1, exactAuth - 1} {
			cfg := imageEntryConfigFor(&authIntent, 1)
			cfg.Limits.MaxAuthorityBytes = lim
			out, prot, rel, held := wEmpty.runView(t, 1, cfg, 0)
			assertImageEntryOldRefusal(t, wEmpty, preEmpty, out, prot, rel, held, 1, 1, selectedSideCapacity, errImageEntryAuthorityLimit, fmt.Sprintf("authority limit %d", lim))
		}
		exactCfg := imageEntryConfigFor(&authIntent, 1)
		exactCfg.Limits.MaxAuthorityBytes = exactAuth
		exactOut := wEmpty.run(t, context.Background(), &imageEntryView{version: 1}, exactCfg, 0)
		logicalMDBXAssert(t, exactOut.Decision == ImageEntryDecisionFirstInstallV1 && exactOut.Result == "" && exactOut.CanonicalTruth == "NEW" && exactOut.Err == nil && exactOut.Session != nil && exactOut.Session.IsValid(), "exact authority limit %d: %+v", exactAuth, exactOut)
		vErr := wEmpty.store.View(func(r *mdbx.Reader) error {
			raw, ok, gErr := r.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{2})
			logicalMDBXAssert(t, gErr == nil && ok && uint64(len(raw)) == exactAuth, "persisted 0x02 len=%d want %d (ok=%v err=%v)", len(raw), exactAuth, ok, gErr)
			return nil
		})
		logicalMDBXAssert(t, vErr == nil, "exact authority view: %v", vErr)

		wMax := newImageEntryWorld(t, 0x38)
		maxInt := imageEntryIntentFor(wMax.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		maxOut := wMax.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&maxInt, 1), 0)
		logicalMDBXAssert(t, maxOut.Decision == ImageEntryDecisionFirstInstallV1 && maxOut.CanonicalTruth == "NEW" && maxOut.Err == nil && maxOut.Session != nil && maxOut.Session.IsValid(), "MaxMetadataBytes commit: %+v", maxOut)
	})

	t.Run("first_install_input_view_authority_and_capacity_refusals", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x39)
		pre := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		badBaseIntent, badVerIntent, badCtxIntent, badDBIntent := intent, intent, intent, intent
		badBaseIntent.Base.Height, badVerIntent.Version, badCtxIntent.Context.CommitmentVersion, badDBIntent.DatabaseID = intent.Base.Height+720, 2, 2, testHashByte(0x99)
		smallCfg := imageEntryConfigFor(&intent, 1)
		smallCfg.Limits.MaxAuthorityBytes = 256
		for _, tc := range []struct {
			name, want        string
			cfg               *ImageEntryConfigV1
			view              *imageEntryView
			hold              uint64
			wantProt, wantRel int
			wantErr           error
		}{
			{"missing_outer_intent", replayEntryRecovery, imageEntryConfigFor(nil, 1), &imageEntryView{version: 1}, 0, 0, 0, errImageEntryMissingIntent},
			{"existing_outer_owner", replayEntryRecovery, &ImageEntryConfigV1{OuterIntent: &intent, HasOuterOwner: true, ExpectedViewVersion: 1, Limits: ImageEntryLimitsV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes}}, &imageEntryView{version: 1}, 0, 0, 0, errImageEntryOuterOwner},
			{"bad_base_height", replayEntryRecovery, imageEntryConfigFor(&badBaseIntent, 1), &imageEntryView{version: 1}, 0, 0, 0, errImageIntentInvalid},
			{"bad_version_2", replayEntryRecovery, imageEntryConfigFor(&badVerIntent, 1), &imageEntryView{version: 1}, 0, 0, 0, errImageIntentInvalid},
			{"bad_context_intent", replayEntryRecovery, imageEntryConfigFor(&badCtxIntent, 1), &imageEntryView{version: 1}, 0, 0, 0, errImageIntentInvalid},
			{"database_mismatch", replayEntryRecovery, imageEntryConfigFor(&badDBIntent, 1), &imageEntryView{version: 1}, 0, 0, 0, errImageEntryDatabaseMismatch},
			{"stale_view", replayEntryStale, imageEntryConfigFor(&intent, 1), &imageEntryView{version: 2}, 0, 1, 1, errImageEntryStaleView},
			{"nil_release", selectedSideInvariant, imageEntryConfigFor(&intent, 1), &imageEntryView{version: 1, nilRel: true}, 0, 1, 0, errImageEntryNilRelease},
			{"small_authority_limit", selectedSideCapacity, smallCfg, &imageEntryView{version: 1}, 0, 1, 1, errImageEntryAuthorityLimit},
			{"caller_capacity_below_max_metadata", selectedSideCapacity, imageEntryConfigFor(&intent, 1), &imageEntryView{version: 1}, mdbx.LaneMaxBytes - mdbx.MaxMetadataBytes + 1, 0, 0, nil},
			{"caller_capacity_below_two_max_metadata", selectedSideCapacity, imageEntryConfigFor(&intent, 1), &imageEntryView{version: 1}, mdbx.LaneMaxBytes - (2*mdbx.MaxMetadataBytes - 1), 0, 0, nil},
		} {
			out := w.run(t, context.Background(), tc.view, tc.cfg, tc.hold)
			prot, rel := tc.view.counts()
			assertImageEntryOldRefusal(t, w, pre, out, prot, rel, tc.view.held.Load(), tc.wantProt, tc.wantRel, tc.want, tc.wantErr, tc.name)
			if tc.wantErr == nil {
				logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(out.Err), "%s non-capacity err: %v", tc.name, out.Err)
			}
		}
		// Native first-install reservation refusal fails regardless of caller hold by draining remaining account capacity inside ProtectV1.
		natOut, natProt, natRel, natHeld := w.runDrainOnProtect(t, context.Background(), 1, imageEntryConfigFor(&intent, 1))
		assertImageEntryOldRefusal(t, w, pre, natOut, natProt, natRel, natHeld, 1, 1, selectedSideCapacity, nil, "native_first_install_capacity")
		logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(natOut.Err), "native first-install non-capacity err: %v", natOut.Err)

		// Closed Store returns invariant refusal while empty Store stays open.
		wClosed := newImageEntryWorld(t, 0x39)
		logicalMDBXAssert(t, wClosed.store.Close() == nil, "close store")
		closedStoreOut, csProt, csRel, csHeld := wClosed.runView(t, 1, imageEntryConfigFor(&intent, 1), 0)
		logicalMDBXAssert(t, closedStoreOut.Decision == ImageEntryDecisionNoneV1 && closedStoreOut.Result == selectedSideInvariant && closedStoreOut.CanonicalTruth == "OLD" && closedStoreOut.Truth == mdbx.CommitTruthOld && closedStoreOut.Stage == mdbx.UpdateStagePrewrite && closedStoreOut.Checkpoint == nil && closedStoreOut.Session == nil && csProt == 0 && csRel == 0 && !csHeld, "closed store: %+v (%d/%d held=%v)", closedStoreOut, csProt, csRel, csHeld)
		var closedEE *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(closedStoreOut.Err, &closedEE) && closedEE.Class == mdbx.EngineInvalidInput, "closed store class: %v", closedStoreOut.Err)
		logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&intent, 1), 0).Decision == ImageEntryDecisionFirstInstallV1, "store stayed open")
	})

	t.Run("non_lane_and_closed_accounts", func(t *testing.T) {
		wEmpty, wRestart := newImageEntryWorld(t, 0x39), newImageEntryWorld(t, 0x39)
		intent := imageEntryIntentFor(wEmpty.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		seedOut := wRestart.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&intent, 1), 0)
		logicalMDBXAssert(t, seedOut.Decision == ImageEntryDecisionFirstInstallV1, "seed restart: %+v", seedOut)
		preEmpty, preRestart := wEmpty.snapshot(t), wRestart.snapshot(t)
		bg := t.Context()
		cctx, cancel := context.WithCancel(bg)
		cancel()
		checkBad := func(label string, acc *mdbx.OperationAccount) {
			for _, sc := range []struct {
				name string
				w    *imageEntryWorld
				ver  uint64
				pre  [][]byte
			}{{"first_install_current", wEmpty, 1, preEmpty}, {"first_install_stale", wEmpty, 9, preEmpty}, {"restart_reuse", wRestart, 1, preRestart}} {
				view := &imageEntryView{version: sc.ver}
				out := EnterImageMDBX(bg, sc.w.store, acc, view, imageEntryConfigFor(&intent, 1))
				prot, rel := view.counts()
				assertImageEntryOldRefusal(t, sc.w, sc.pre, out, prot, rel, view.held.Load(), 0, 0, selectedSideInvariant, errImageEntryInvalidArg, label+"/"+sc.name)
			}
			// Non-lane account precedes MaxAuthorityBytes=0 and pre-canceled context.
			badLim := imageEntryConfigFor(&intent, 1)
			badLim.Limits.MaxAuthorityBytes = 0
			limView, canView := &imageEntryView{version: 1}, &imageEntryView{version: 1}
			limOut := EnterImageMDBX(bg, wEmpty.store, acc, limView, badLim)
			lProt, lRel := limView.counts()
			assertImageEntryOldRefusal(t, wEmpty, preEmpty, limOut, lProt, lRel, limView.held.Load(), 0, 0, selectedSideInvariant, errImageEntryInvalidArg, label+"/bad_limit_order")
			canOut := EnterImageMDBX(cctx, wEmpty.store, acc, canView, imageEntryConfigFor(&intent, 1))
			cProt, cRel := canView.counts()
			assertImageEntryOldRefusal(t, wEmpty, preEmpty, canOut, cProt, cRel, canView.held.Load(), 0, 0, selectedSideInvariant, errImageEntryInvalidArg, label+"/canceled_order")
		}
		checkBad("zero_account", &mdbx.OperationAccount{})
		logicalMDBXAssert(t, wEmpty.owner.WithOperation(mdbx.TreeOperation, func(acc *mdbx.OperationAccount) error {
			checkBad("tree_op", acc)
			return acc.WithReservation(200_000_000, func() error { checkBad("tree_op_200m", acc); return nil })
		}) == nil, "tree op account run")

		var closedAcc *mdbx.OperationAccount
		logicalMDBXAssert(t, wEmpty.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error { closedAcc = acc; return nil }) == nil, "closed lane setup")
		wantClosedErr := closedAcc.WithReservation(1, func() error { return nil })
		logicalMDBXAssert(t, wantClosedErr != nil && !mdbx.IsOperationReservationCapacity(wantClosedErr), "closed lane probe err: %v", wantClosedErr)
		closedView := &imageEntryView{version: 1}
		closedOut := EnterImageMDBX(bg, wEmpty.store, closedAcc, closedView, imageEntryConfigFor(&intent, 1))
		cProt, cRel := closedView.counts()
		assertImageEntryOldRefusal(t, wEmpty, preEmpty, closedOut, cProt, cRel, closedView.held.Load(), 0, 0, selectedSideInvariant, wantClosedErr, "closed lane account")
		logicalMDBXAssert(t, !mdbx.IsOperationReservationCapacity(closedOut.Err), "closed lane returned capacity: %v", closedOut.Err)
		zeroLim := imageEntryConfigFor(&intent, 1)
		zeroLim.Limits.MaxAuthorityBytes = 0
		closedLimView := &imageEntryView{version: 1}
		closedLimOut := EnterImageMDBX(bg, wEmpty.store, closedAcc, closedLimView, zeroLim)
		clProt, clRel := closedLimView.counts()
		assertImageEntryOldRefusal(t, wEmpty, preEmpty, closedLimOut, clProt, clRel, closedLimView.held.Load(), 0, 0, selectedSideCapacity, errImageEntryInvalidLimits, "closed lane bad limit")
	})
}

func TestImageEntryIllegalPhasesRetryRefusalsAndIntegrity(t *testing.T) {
	t.Run("retry_exhausted_capacity_authority_and_outer_refusals", func(t *testing.T) {
		for _, nextGen := range []uint64{math.MaxUint64 - 1, math.MaxUint64} {
			w := newImageEntryWorld(t, 0x3a)
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
			carrier, err := intent.Encode()
			logicalMDBXAssert(t, err == nil, "encode exhausted carrier: %v", err)
			imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, nextGen, carrier, nil)
			pre := w.snapshot(t)
			out, prot, rel, held := w.runView(t, 1, imageEntryConfigFor(nil, 1), 0)
			assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 1, 1, selectedSideInvariant, errImageEntrySeqExhausted, fmt.Sprintf("exhausted %d", nextGen))
		}
		// ProtectV1 stale/nil/cancel precede sequence exhaustion; sequence exhaustion precedes MaxAuthorityBytes and native retry capacity.
		wSeq := newImageEntryWorld(t, 0x3a)
		seqIntent := imageEntryIntentFor(wSeq.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		seqCarrier, seqErr := seqIntent.Encode()
		logicalMDBXAssert(t, seqErr == nil, "encode seq carrier: %v", seqErr)
		imageEntrySeedPending(t, wSeq, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, math.MaxUint64-1, seqCarrier, nil)
		preSeq := wSeq.snapshot(t)
		for _, tc := range []struct {
			name, wantRes         string
			ver, maxAuth          uint64
			nilRel, cancel, drain bool
			wantErr               error
			wantRel               int
		}{
			{"stale_before_exhausted", replayEntryStale, 9, mdbx.MaxMetadataBytes, false, false, false, errImageEntryStaleView, 1},
			{"nil_release_before_exhausted", selectedSideInvariant, 1, mdbx.MaxMetadataBytes, true, false, false, errImageEntryNilRelease, 0},
			{"cancel_before_exhausted", imageEntryCanceledResult, 1, mdbx.MaxMetadataBytes, false, true, false, context.Canceled, 1},
			{"exhausted_before_authority_limit", selectedSideInvariant, 1, 256, false, false, false, errImageEntrySeqExhausted, 1},
			{"exhausted_before_native_capacity", selectedSideInvariant, 1, mdbx.MaxMetadataBytes, false, false, true, errImageEntrySeqExhausted, 1},
		} {
			cfg := imageEntryConfigFor(nil, 1)
			cfg.Limits.MaxAuthorityBytes = tc.maxAuth
			if tc.drain {
				out, prot, rel, held := wSeq.runDrainOnProtect(t, context.Background(), tc.ver, cfg)
				assertImageEntryOldRefusal(t, wSeq, preSeq, out, prot, rel, held, 1, tc.wantRel, tc.wantRes, tc.wantErr, tc.name)
				continue
			}
			view := &imageEntryView{version: tc.ver, nilRel: tc.nilRel}
			baseCtx := context.Background()
			if tc.cancel {
				cctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)
				view.onProt, baseCtx = cancel, cctx
			}
			gctx := &imageEntryGuardCtx{Context: baseCtx, held: &view.held}
			out := wSeq.run(t, gctx, view, cfg, 0)
			prot, rel := view.counts()
			assertImageEntryOldRefusal(t, wSeq, preSeq, out, prot, rel, view.held.Load(), 1, tc.wantRel, tc.wantRes, tc.wantErr, tc.name)
			logicalMDBXAssert(t, !gctx.errUnderHold.Load(), "%s called ctx.Err under ProtectV1", tc.name)
		}
		_, seqPresent := wSeq.readAuthority(t)
		logicalMDBXAssert(t, seqPresent, "seq store closed after refusals")

		// Retry store at g=7: outer-owner true, unequal outer intents (later target and diff tip), small authority, native capacity, stale view, then follow-up commit with g=7, g+1=8.
		w := newImageEntryWorld(t, 0x3b)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		carrier, carErr := intent.Encode()
		logicalMDBXAssert(t, carErr == nil, "encode retry g=7 carrier: %v", carErr)
		imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, 7, carrier, nil)
		pre := w.snapshot(t)
		for _, outer := range []*ImageSourceIntentV1{nil, &intent} {
			ownerCfg := imageEntryConfigFor(outer, 1)
			ownerCfg.HasOuterOwner = true
			out, prot, rel, held := w.runView(t, 1, ownerCfg, 0)
			assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 0, 0, replayEntryRecovery, errImageEntryOuterOwner, "retry outer owner true")
		}
		laterTarget := imageEntryLaterIntent(t, intent, 720, 0xf1, 0xf2)
		diffTip := intent
		diffTip.Target.TipHash = testHashByte(0xf3)
		for _, tc := range []struct {
			name  string
			outer ImageSourceIntentV1
		}{{"retry_later_target_outer", laterTarget}, {"retry_diff_tip_outer", diffTip}} {
			out, prot, rel, held := w.runView(t, 1, imageEntryConfigFor(&tc.outer, 1), 0)
			assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 0, 0, replayEntryRecovery, errImageEnvelopeInvalid, tc.name)
		}
		smallAuth := imageEntryConfigFor(&intent, 1)
		smallAuth.Limits.MaxAuthorityBytes = 256
		smallOut, sProt, sRel, sHeld := w.runView(t, 1, smallAuth, 0)
		assertImageEntryOldRefusal(t, w, pre, smallOut, sProt, sRel, sHeld, 1, 1, selectedSideCapacity, errImageEntryAuthorityLimit, "retry small authority")
		// Native retry capacity refusal (-30417) via ProtectV1 drain classifies as storage_capacity and leaves Store open.
		natCap, ncProt, ncRel, ncHeld := w.runDrainOnProtect(t, context.Background(), 1, imageEntryConfigFor(nil, 1))
		assertImageEntryOldRefusal(t, w, pre, natCap, ncProt, ncRel, ncHeld, 1, 1, selectedSideCapacity, nil, "native retry capacity")
		var ee *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(natCap.Err, &ee) && ee.Class == mdbx.EngineCapacity && ee.Code == -30417, "native retry capacity code: %v", natCap.Err)
		staleOut, stProt, stRel, stHeld := w.runView(t, 9, imageEntryConfigFor(nil, 1), 0)
		assertImageEntryOldRefusal(t, w, pre, staleOut, stProt, stRel, stHeld, 1, 1, replayEntryStale, errImageEntryStaleView, "retry stale view")
		// Unexpected presence on target counter key (-30799) stays invariant, not storage_capacity.
		wExist := newImageEntryWorld(t, 0x3b)
		imageEntrySeedPending(t, wExist, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, 5, carrier, nil)
		wExist.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: btMeta(0x10, 5), AfterKind: mdbx.AfterLiteral, Literal: make([]byte, 16)})
		preExist := wExist.snapshot(t)
		existOut, eProt, eRel, eHeld := wExist.runView(t, 1, imageEntryConfigFor(nil, 1), 0)
		assertImageEntryOldRefusal(t, wExist, preExist, existOut, eProt, eRel, eHeld, 1, 1, selectedSideInvariant, nil, "retry key exist")
		var existEE *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(existOut.Err, &existEE) && existEE.Class == mdbx.EngineStateMismatch && existEE.Code == -30799, "retry key exist code: %v", existOut.Err)
		// Follow-up retry with absent outer intent commits with exact target IDs g=7, g+1=8 and NextGenerationID=9.
		wantFollowActiveRaw := readImageEntryActiveRaw(t, w, 1, 2)
		follow := w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(nil, 1), 0)
		wantDest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 7, TargetLagID: 8}
		assertImageEntryCleanCommit(t, w, follow, ImageEntryDecisionRetryV1, wantDest, true)
		gotEnv, _ := w.readAuthority(t)
		logicalMDBXAssert(t, gotEnv.Authority.NextGenerationID == 9, "follow-up retry next gen=%d want 9", gotEnv.Authority.NextGenerationID)
		assertImageEntryRetryRows(t, w, 1, 2, wantFollowActiveRaw, 7)
	})

	t.Run("illegal_phases_complete_and_corrupt_persisted_payloads", func(t *testing.T) {
		seedWorld := func(env mdbx.TreeAuthorityV1) *imageEntryWorld {
			w := newImageEntryWorld(t, 0x3d)
			w.seedEnvelope(t, env)
			return w
		}
		pend := mdbx.StorageProfilePrunedV1
		wNilCar := newImageEntryWorld(t, 0x3d)
		imageEntrySeedPending(t, wNilCar, pend, pend, 5, nil, nil)
		wGen := newImageEntryWorld(t, 0x3d)
		validFirst := imageEntryIntentFor(wGen.dbID, pend, false, ImageReplacementNoneV1)
		invalidVer := validFirst
		invalidVer.Version = 2
		repIntent := imageEntryIntentFor(wGen.dbID, pend, true, ImageReplacementEconomyV1)
		wGen.seedEnvelope(t, imageEntryGenReplayEnv(validFirst.Target))
		wOrd := seedWorld(imageEntryOrdinaryEnv())
		wPruneNoCar := seedWorld(imageEntryPruneRecoveryEnv(nil))

		// Non-IMAGE / carrier-less phases refuse with recovery_artifact across absent, valid, invalid, and replacement outer intents under both outer-owner declarations.
		for _, sc := range []struct {
			name    string
			w       *imageEntryWorld
			wantErr error
		}{{"none_recovery_no_carrier", wNilCar, errImageEntryMissingCarrier}, {"none_stable", seedWorld(rtStable()), errImageEntryPhaseIllegal}, {"prune_gc_stable", seedWorld(rtPrune()), errImageEntryPhaseIllegal}, {"prune_gc_recovery_no_carrier", wPruneNoCar, errImageEntryPhaseIllegal}, {"ordinary_apply", wOrd, errImageEntryPhaseIllegal}, {"replay_genesis", wGen, errImageEntryPhaseIllegal}} {
			pre := sc.w.snapshot(t)
			for _, outer := range []*ImageSourceIntentV1{nil, &validFirst, &invalidVer, &repIntent} {
				for _, owner := range []bool{false, true} {
					cfg := imageEntryConfigFor(outer, 1)
					cfg.HasOuterOwner = owner
					out, prot, rel, held := sc.w.runView(t, 1, cfg, 0)
					assertImageEntryOldRefusal(t, sc.w, pre, out, prot, rel, held, 0, 0, replayEntryRecovery, sc.wantErr, fmt.Sprintf("%s owner=%v", sc.name, owner))
				}
			}
			_, open := sc.w.readAuthority(t)
			logicalMDBXAssert(t, open, "%s closed store", sc.name)
		}

		// REPLAY/IMAGE/COMPLETE refuses with recovery_artifact on matching, absent, and unequal non-replacement outer intents.
		wComp := newImageEntryWorld(t, 0x3d)
		compIntent := imageEntryIntentFor(wComp.dbID, pend, false, ImageReplacementNoneV1)
		wComp.seedCheckpoint(t, testValidCheckpoint(compIntent, mdbx.TreeProgressCompleteV1, true, nil), true)
		preComp := wComp.snapshot(t)
		compDiffTip := compIntent
		compDiffTip.Target.TipHash = testHashByte(0xe6)
		compDiffProf := imageEntryIntentFor(wComp.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		for _, outer := range []*ImageSourceIntentV1{&compIntent, nil, &compDiffTip, &compDiffProf} {
			out, prot, rel, held := wComp.runView(t, 1, imageEntryConfigFor(outer, 1), 0)
			assertImageEntryOldRefusal(t, wComp, preComp, out, prot, rel, held, 0, 0, replayEntryRecovery, errImageEntryPhaseIllegal, "replay_complete")
		}

		// Persisted damage on REPLAY/IMAGE, NONE/RECOVERY_REQUIRED, and PRUNE_GC returns canonical integrity ahead of wrong declarations, outer intents, and stale views while keeping Store open.
		wBadCP := newImageEntryWorld(t, 0x3e)
		badCPIntent := imageEntryIntentFor(wBadCP.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		badCar, badCarErr := badCPIntent.Encode()
		logicalMDBXAssert(t, badCarErr == nil, "encode badCP carrier: %v", badCarErr)
		wBadCP.seedEnvelope(t, imageEntryCorruptCPEnv(mdbx.StorageProfileArchiveV1, badCPIntent.Target, badCar))

		wNoCarReplay := newImageEntryWorld(t, 0x3e)
		qZero := uint64(0)
		noCarCP := testValidCheckpoint(badCPIntent, mdbx.TreeProgressPartialV1, false, &qZero)
		noCarEnv, noCarEnvErr := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(noCarCP), noCarCP, true)
		logicalMDBXAssert(t, noCarEnvErr == nil, "encode noCarEnv: %v", noCarEnvErr)
		decNoCar, decNoCarErr := mdbx.DecodeTreeAuthorityV1(noCarEnv)
		logicalMDBXAssert(t, decNoCarErr == nil, "decode noCarEnv: %v", decNoCarErr)
		decNoCar.SourceIntent = nil
		wNoCarReplay.seedEnvelope(t, decNoCar)

		wMismatchCarReplay := newImageEntryWorld(t, 0x3e)
		otherCarIntent := badCPIntent
		otherCarIntent.Target.TipHash = testHashByte(0xc9)
		otherCarBytes, otherCarErr := otherCarIntent.Encode()
		logicalMDBXAssert(t, otherCarErr == nil, "encode otherCar: %v", otherCarErr)
		decMismatchCar, decMismatchErr := mdbx.DecodeTreeAuthorityV1(noCarEnv)
		logicalMDBXAssert(t, decMismatchErr == nil, "decode mismatchCarEnv: %v", decMismatchErr)
		decMismatchCar.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: otherCarBytes}
		wMismatchCarReplay.seedEnvelope(t, decMismatchCar)

		wForeignCP := newImageEntryWorld(t, 0x3f)
		forIntent := imageEntryIntentFor(testHashByte(0xaa), pend, false, ImageReplacementNoneV1)
		wForeignCP.seedCheckpoint(t, testValidCheckpoint(forIntent, mdbx.TreeProgressPartialV1, false, nil), true)

		wForeignRepCP := newImageEntryWorld(t, 0x3f)
		forRepIntent := imageEntryIntentFor(testHashByte(0xac), pend, true, ImageReplacementEconomyV1)
		wForeignRepCP.seedCheckpoint(t, testValidCheckpoint(forRepIntent, mdbx.TreeProgressPartialV1, false, nil), false)

		wBadPruneCar := newImageEntryWorld(t, 0x3e)
		wBadPruneCar.seedEnvelope(t, imageEntryPruneRecoveryEnv([]byte{0xde, 0xad}))

		wBadPendingCar := newImageEntryWorld(t, 0x3e)
		imageEntrySeedPending(t, wBadPendingCar, pend, pend, 5, []byte{0xba, 0xad}, nil)

		lowOuter := imageEntryIntentFor(wBadPruneCar.dbID, pend, false, ImageReplacementNoneV1)
		lowOuter.Target.TipHeight = 15119

		for _, tc := range []struct {
			name    string
			w       *imageEntryWorld
			outer   *ImageSourceIntentV1
			owner   bool
			wantErr error
		}{
			{"bad_cp_default", wBadCP, nil, false, errImageCodecTruncated},
			{"bad_cp_wrong_owner_stale", wBadCP, &badCPIntent, true, errImageCodecTruncated},
			{"missing_first_install_carrier_nil_outer", wNoCarReplay, nil, false, errImageEnvelopeInvalid},
			{"missing_first_install_carrier_valid_outer", wNoCarReplay, &badCPIntent, false, errImageEnvelopeInvalid},
			{"mismatched_decoded_carrier_nil_outer", wMismatchCarReplay, nil, false, errImageEnvelopeInvalid},
			{"foreign_db_first_install_cp", wForeignCP, nil, false, errImageEntryDatabaseMismatch},
			{"foreign_db_replacement_cp_nil_outer", wForeignRepCP, nil, false, errImageEntryDatabaseMismatch},
			{"bad_prune_carrier_nil_outer", wBadPruneCar, nil, false, errImageEnvelopeInvalid},
			{"bad_prune_carrier_present_outer", wBadPruneCar, &lowOuter, true, errImageEnvelopeInvalid},
			{"bad_pending_carrier_nil_outer", wBadPendingCar, nil, false, errImageEnvelopeInvalid},
			{"bad_pending_carrier_present_outer", wBadPendingCar, &lowOuter, true, errImageEnvelopeInvalid},
		} {
			pre := tc.w.snapshot(t)
			cfg := imageEntryConfigFor(tc.outer, 1)
			cfg.HasOuterOwner = tc.owner
			out, prot, rel, held := tc.w.runView(t, 99, cfg, 0)
			assertImageEntryOldRefusal(t, tc.w, pre, out, prot, rel, held, 0, 0, selectedSideIntegrity, tc.wantErr, tc.name)
			_, present := tc.w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s closed store", tc.name)
		}
	})

	t.Run("persisted_carrier_field_mismatches", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			db      byte
			prof    mdbx.StorageProfileV1
			rep     bool
			mode    ImageReplacementModeV1
			wantErr error
		}{
			{"replacement_carrier", 0x42, mdbx.StorageProfilePrunedV1, true, ImageReplacementEconomyV1, errImageEnvelopeInvalid},
			{"foreign_db_carrier", 0xaa, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1, errImageEntryDatabaseMismatch},
			{"profile_mismatch_carrier", 0x42, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1, errImageEnvelopeInvalid},
		} {
			for _, pruneGC := range []bool{false, true} {
				w := newImageEntryWorld(t, 0x42)
				rawCar, err := imageEntryIntentFor(testHashByte(tc.db), tc.prof, tc.rep, tc.mode).Encode()
				logicalMDBXAssert(t, err == nil && len(rawCar) == imageSourceIntentEncodedLen, "encode %s: %v len=%d", tc.name, err, len(rawCar))
				if pruneGC {
					w.seedEnvelope(t, imageEntryPruneRecoveryEnv(rawCar))
				} else {
					imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, 5, rawCar, nil)
				}
				pre := w.snapshot(t)
				out, prot, rel, held := w.runView(t, 99, imageEntryConfigFor(nil, 1), 0)
				assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 0, 0, selectedSideIntegrity, tc.wantErr, fmt.Sprintf("%s pruneGC=%v", tc.name, pruneGC))
				_, present := w.readAuthority(t)
				logicalMDBXAssert(t, present, "%s pruneGC=%v closed store", tc.name, pruneGC)
			}
		}
	})

	t.Run("prune_gc_valid_carrier_refusals_under_both_declarations", func(t *testing.T) {
		w, intent := imageEntrySeedPruneGC(t, 0x47)
		pre := w.snapshot(t)
		diffTip, diffBase, lowOuter := intent, intent, intent
		diffTip.Target.TipHash, diffBase.Base.BlockHash, lowOuter.Target.TipHeight = testHashByte(0xe4), testHashByte(0xe5), 15119
		diffProfile := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		repOuter := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
		for _, tc := range []struct {
			name  string
			outer *ImageSourceIntentV1
		}{{"nil_outer", nil}, {"matching_outer", &intent}, {"conflict_tip_hash", &diffTip}, {"conflict_base_hash", &diffBase}, {"conflict_profile", &diffProfile}, {"conflict_replacement", &repOuter}, {"tip_below_15120", &lowOuter}} {
			for _, owner := range []bool{false, true} {
				cfg := imageEntryConfigFor(tc.outer, 3)
				cfg.HasOuterOwner = owner
				out, prot, rel, held := w.runView(t, 3, cfg, 0)
				assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 0, 0, replayEntryRecovery, errImageEntryPhaseIllegal, fmt.Sprintf("prune_gc %s owner=%v", tc.name, owner))
			}
		}
		_, present := w.readAuthority(t)
		logicalMDBXAssert(t, present, "prune_gc store closed after refusals")
	})
}

func TestImageEntryConcurrentIsolationCancelAndContention(t *testing.T) {
	t.Run("concurrent_independent_stores_isolated", func(t *testing.T) {
		const workers = 4
		worlds := make([]*imageEntryWorld, workers)
		claimCleanups := make([]func() func(), workers)
		for i := range worlds {
			worlds[i], claimCleanups[i] = newImageEntryDetachedWorld(t, byte(0x50+i))
		}
		entered, release, errs := make(chan struct{}, workers), make(chan struct{}), make(chan error, workers)
		var releaseOnce sync.Once
		unlock := func() { releaseOnce.Do(func() { close(release) }) }
		defer unlock()
		var wg sync.WaitGroup
		for i, w := range worlds {
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
			var once sync.Once
			view := &imageEntryView{
				version: uint64(i + 1),
				onProt: func() {
					once.Do(func() { entered <- struct{}{} })
					<-release
				},
			}
			workerCleanup := claimCleanups[i]()
			wg.Add(1)
			go func(idx int, world *imageEntryWorld, cleanup func()) {
				defer wg.Done()
				defer cleanup()
				gctx := &imageEntryGuardCtx{Context: context.Background(), held: &view.held}
				var out ImageEntryOutcomeV1
				opErr := world.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
					out = EnterImageMDBX(gctx, world.store, acc, view, imageEntryConfigFor(&intent, uint64(idx+1)))
					return nil
				})
				prot, rel := view.counts()
				if opErr != nil || out.Decision != ImageEntryDecisionFirstInstallV1 || out.Checkpoint == nil || out.Session == nil || !out.Session.IsValid() || out.Session.MatchesLineage(world.store, *out.Checkpoint) != nil || gctx.errUnderHold.Load() || prot != 1 || rel != 1 || view.held.Load() {
					errs <- errors.New("concurrent first-install mismatch")
					return
				}
				errs <- nil
			}(i, w, workerCleanup)
		}
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		barrierTimer := time.NewTimer(5 * time.Second)
		defer barrierTimer.Stop()
		var barrierErr error
		for arrived := 0; arrived < workers && barrierErr == nil; {
			select {
			case <-entered:
				arrived++
			case err := <-errs:
				if err == nil {
					err = errors.New("worker exited before ProtectV1 barrier")
				}
				barrierErr = err
			case <-barrierTimer.C:
				barrierErr = errors.New("concurrent stores did not overlap in ProtectV1")
			}
		}
		unlock()
		completeTimer := time.NewTimer(5 * time.Second)
		defer completeTimer.Stop()
		var completeErr error
		select {
		case <-done:
		case <-completeTimer.C:
			completeErr = errors.New("concurrent workers did not finish after barrier release")
		}
		logicalMDBXAssert(t, barrierErr == nil, "concurrent barrier phase: %v", barrierErr)
		logicalMDBXAssert(t, completeErr == nil, "concurrent completion phase: %v", completeErr)
		close(errs)
		for err := range errs {
			logicalMDBXAssert(t, err == nil, "concurrent store failure: %v", err)
		}
	})

	t.Run("midflight_cancel_during_protect", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x61)
		pre := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		for _, tc := range []struct {
			name, wantRes string
			ver           uint64
			nilRel        bool
			wantErr       error
			wantRel       int
		}{
			{"current_release", imageEntryCanceledResult, 1, false, context.Canceled, 1},
			{"stale_beats_cancel", replayEntryStale, 9, false, errImageEntryStaleView, 1},
			{"nil_release_beats_cancel", selectedSideInvariant, 1, true, errImageEntryNilRelease, 0},
			{"nil_release_beats_stale_and_cancel", selectedSideInvariant, 9, true, errImageEntryNilRelease, 0},
		} {
			cctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			view := &imageEntryView{version: tc.ver, nilRel: tc.nilRel, onProt: cancel}
			gctx := &imageEntryGuardCtx{Context: cctx, held: &view.held}
			out := w.run(t, gctx, view, imageEntryConfigFor(&intent, 1), 0)
			prot, rel := view.counts()
			assertImageEntryOldRefusal(t, w, pre, out, prot, rel, view.held.Load(), 1, tc.wantRel, tc.wantRes, tc.wantErr, tc.name)
			logicalMDBXAssert(t, errors.Is(cctx.Err(), context.Canceled) && !gctx.errUnderHold.Load(), "%s cancel/hold state", tc.name)
			_, present := w.readAuthority(t)
			logicalMDBXAssert(t, !present, "%s closed or mutated store", tc.name)
		}
	})

	t.Run("planner_prologue_cancel_precedes_branch_refusals", func(t *testing.T) {
		// Post-preflight cancellation returns local cancellation ahead of the listed branch outcomes without calling ProtectV1.
		pend := mdbx.StorageProfilePrunedV1
		genTarget := testValidImageSourceIntent(pend, false, ImageReplacementNoneV1).Target
		cases := []struct {
			name        string
			setup       func(*testing.T, *imageEntryWorld) (*ImageEntryConfigV1, bool)
			wantBaseDec ImageEntryDecisionV1
			wantBaseRes string
			wantBaseErr error
		}{
			{"empty_missing_intent", func(_ *testing.T, _ *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				return imageEntryConfigFor(nil, 1), false
			}, ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryMissingIntent},
			{"none_stable", func(t *testing.T, w *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				w.seedEnvelope(t, rtStable())
				return imageEntryConfigFor(nil, 1), true
			}, ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal},
			{"prune_gc_without_carrier", func(t *testing.T, w *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				w.seedEnvelope(t, rtPrune())
				return imageEntryConfigFor(nil, 1), true
			}, ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal},
			{"replay_genesis_source", func(t *testing.T, w *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				w.seedEnvelope(t, imageEntryGenReplayEnv(genTarget))
				return imageEntryConfigFor(nil, 1), true
			}, ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal},
			{"ordinary_apply", func(t *testing.T, w *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				w.seedEnvelope(t, imageEntryOrdinaryEnv())
				return imageEntryConfigFor(nil, 1), true
			}, ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryPhaseIllegal},
			{"empty_valid_first_install", func(_ *testing.T, w *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				intent := imageEntryIntentFor(w.dbID, pend, false, ImageReplacementNoneV1)
				return imageEntryConfigFor(&intent, 1), false
			}, ImageEntryDecisionFirstInstallV1, "", nil},
			{"replay_image_corrupt_checkpoint", func(t *testing.T, w *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				intent := imageEntryIntentFor(w.dbID, pend, false, ImageReplacementNoneV1)
				car, err := intent.Encode()
				logicalMDBXAssert(t, err == nil, "encode corrupt_cp carrier: %v", err)
				w.seedEnvelope(t, imageEntryCorruptCPEnv(pend, intent.Target, car))
				return imageEntryConfigFor(nil, 1), true
			}, ImageEntryDecisionNoneV1, selectedSideIntegrity, errImageCodecTruncated},
			{"replay_image_matching_restart", func(t *testing.T, w *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				intent := imageEntryIntentFor(w.dbID, pend, false, ImageReplacementNoneV1)
				cfg := imageEntryConfigFor(&intent, 1)
				logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 1}, cfg, 0).Decision == ImageEntryDecisionFirstInstallV1, "seed restart cancel")
				return cfg, true
			}, ImageEntryDecisionRestartReuseV1, "", nil},
			{"none_recovery_corrupt_carrier", func(t *testing.T, w *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				imageEntrySeedPending(t, w, pend, pend, 5, []byte{0xba, 0xad}, nil)
				return imageEntryConfigFor(nil, 1), true
			}, ImageEntryDecisionNoneV1, selectedSideIntegrity, errImageEnvelopeInvalid},
			{"prune_gc_corrupt_carrier", func(t *testing.T, w *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				w.seedEnvelope(t, imageEntryPruneRecoveryEnv([]byte{0xde, 0xad}))
				return imageEntryConfigFor(nil, 1), true
			}, ImageEntryDecisionNoneV1, selectedSideIntegrity, errImageEnvelopeInvalid},
			{"none_recovery_no_carrier", func(t *testing.T, w *imageEntryWorld) (*ImageEntryConfigV1, bool) {
				imageEntrySeedPending(t, w, pend, pend, 5, nil, nil)
				return imageEntryConfigFor(nil, 1), true
			}, ImageEntryDecisionNoneV1, replayEntryRecovery, errImageEntryMissingCarrier},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				w := newImageEntryWorld(t, 0x63)
				cfg, seeded := tc.setup(t, w)
				pre := w.snapshot(t)
				for _, wantErr := range []error{context.Canceled, context.DeadlineExceeded} {
					tctx, trigger := newImageEntryTriggerCtx(t.Context(), wantErr)
					canCtx := &imageEntryCancelAfterPreflightCtx{Context: tctx, cancel: trigger}
					canView := &imageEntryView{version: 1}
					canOut := w.run(t, canCtx, canView, cfg, 0)
					cProt, cRel := canView.counts()
					assertImageEntryOldRefusal(t, w, pre, canOut, cProt, cRel, canView.held.Load(), 0, 0, imageEntryCanceledResult, wantErr, tc.name+" canceled")
					logicalMDBXAssert(t, canCtx.errCalls.Load() == 2, "%s errCalls=%d want 2", tc.name, canCtx.errCalls.Load())
					_, present := w.readAuthority(t)
					logicalMDBXAssert(t, present == seeded, "%s store presence=%v want %v", tc.name, present, seeded)
				}
				baseOut, bProt, bRel, bHeld := w.runView(t, 1, cfg, 0)
				switch tc.wantBaseDec {
				case ImageEntryDecisionFirstInstallV1:
					logicalMDBXAssert(t, baseOut.Decision == ImageEntryDecisionFirstInstallV1 && baseOut.Err == nil && baseOut.Session != nil && bProt == 1 && bRel == 1 && !bHeld, "%s baseline commit: %+v (%d/%d)", tc.name, baseOut, bProt, bRel)
				case ImageEntryDecisionRestartReuseV1:
					logicalMDBXAssert(t, baseOut.Decision == ImageEntryDecisionRestartReuseV1 && baseOut.Result == "" && baseOut.Err == nil && baseOut.Session == nil && bProt == 0 && bRel == 0 && !bHeld && reflect.DeepEqual(pre, w.snapshot(t)), "%s baseline restart: %+v (%d/%d)", tc.name, baseOut, bProt, bRel)
				default:
					assertImageEntryOldRefusal(t, w, pre, baseOut, bProt, bRel, bHeld, 0, 0, tc.wantBaseRes, tc.wantBaseErr, tc.name+" baseline")
				}
			})
		}
	})

	t.Run("first_install_cancel_during_protect_precedes_authority_limit", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x64)
		pre := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		cfg := imageEntryConfigFor(&intent, 1)
		cfg.Limits.MaxAuthorityBytes = 256
		limOut, lProt, lRel, lHeld := w.runView(t, 1, cfg, 0)
		assertImageEntryOldRefusal(t, w, pre, limOut, lProt, lRel, lHeld, 1, 1, selectedSideCapacity, errImageEntryAuthorityLimit, "authority limit baseline")
		for _, wantErr := range []error{context.Canceled, context.DeadlineExceeded} {
			tctx, trigger := newImageEntryTriggerCtx(t.Context(), wantErr)
			canView := &imageEntryView{version: 1, onProt: trigger}
			gctx := &imageEntryGuardCtx{Context: tctx, held: &canView.held}
			canOut := w.run(t, gctx, canView, cfg, 0)
			cProt, cRel := canView.counts()
			assertImageEntryOldRefusal(t, w, pre, canOut, cProt, cRel, canView.held.Load(), 1, 1, imageEntryCanceledResult, wantErr, "cancel before authority limit")
			logicalMDBXAssert(t, !gctx.errUnderHold.Load(), "cancel before authority limit called ctx.Err under ProtectV1")
			_, present := w.readAuthority(t)
			logicalMDBXAssert(t, !present, "store closed or mutated after cancel before authority limit")
		}
		logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&intent, 1), 0).Decision == ImageEntryDecisionFirstInstallV1, "follow-up first-install failed")
	})

	t.Run("store_contention_returns_storage_concurrency", func(t *testing.T) {
		w, claimCleanup := newImageEntryDetachedWorld(t, 0x62)
		pre := w.snapshot(t)
		entered, release := make(chan struct{}), make(chan struct{})
		holderDone, contenderDone, mainDone, cleaned := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
		var releaseOnce, mainOnce sync.Once
		unlock := func() { releaseOnce.Do(func() { close(release) }) }
		finishMain := func() { mainOnce.Do(func() { close(mainDone) }) }
		cleanup := claimCleanup()
		go func() {
			defer close(cleaned)
			<-holderDone
			<-contenderDone
			<-mainDone
			cleanup()
		}()
		contenderSpawned := false
		var holderWaited, holderOK, contenderWaited, contenderOK, cleanedWaited bool
		defer func() {
			finishMain()
			unlock()
			if !contenderSpawned {
				close(contenderDone)
				contenderWaited, contenderOK = true, true
			} else if !contenderWaited {
				contenderWaited = true
				contenderOK = waitImageEntryDone(t, contenderDone, "contender exit")
			}
			if !holderWaited {
				holderWaited = true
				holderOK = waitImageEntryDone(t, holderDone, "parked holder exit")
			}
			if holderOK && contenderOK && !cleanedWaited {
				cleanedWaited = true
				waitImageEntryDone(t, cleaned, "contention store cleanup")
			}
		}()
		go func() {
			defer close(holderDone)
			_ = w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
				_, _, _, _ = w.store.UpdateImageV1(acc, func(*mdbx.Reader) (mdbx.TreeImagePublicationV1, error) {
					close(entered)
					<-release
					return mdbx.TreeImagePublicationV1{}, errors.New("parked")
				})
				return nil
			})
		}()
		waitEnter := time.NewTimer(5 * time.Second)
		defer waitEnter.Stop()
		select {
		case <-entered:
		case <-holderDone:
			holderWaited, holderOK = true, true
			t.Fatal("holder exited before entering UpdateImageV1")
		case <-waitEnter.C:
			t.Fatal("holder did not enter UpdateImageV1")
		}
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		ctx := t.Context()
		type contenderResult struct {
			out ImageEntryOutcomeV1
			err error
		}
		view := &imageEntryView{version: 1}
		contenderCh := make(chan contenderResult, 1)
		contenderSpawned = true
		go func() {
			defer close(contenderDone)
			var res contenderResult
			res.err = w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
				res.out = EnterImageMDBX(ctx, w.store, acc, view, imageEntryConfigFor(&intent, 1))
				return nil
			})
			contenderCh <- res
		}()
		var res contenderResult
		waitContender := time.NewTimer(5 * time.Second)
		defer waitContender.Stop()
		select {
		case res = <-contenderCh:
		case <-waitContender.C:
			unlock()
			contenderWaited = true
			contenderOK = waitImageEntryDone(t, contenderDone, "contender exit after releasing holder")
			t.Fatal("contender did not fail fast with storage_concurrency")
		}
		contenderWaited = true
		contenderOK = waitImageEntryDone(t, contenderDone, "contender exit")
		if !contenderOK {
			t.FailNow()
		}
		unlock()
		holderWaited = true
		holderOK = waitImageEntryDone(t, holderDone, "parked holder exit")
		if !holderOK {
			t.FailNow()
		}
		prot, rel := view.counts()
		snap := w.snapshot(t)
		finishMain()
		cleanedWaited = true
		waitImageEntryDone(t, cleaned, "contention store cleanup")
		var ee *mdbx.EngineError
		logicalMDBXAssert(t, res.err == nil && res.out.Decision == ImageEntryDecisionNoneV1 && res.out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_concurrency)" && res.out.CanonicalTruth == "OLD" && res.out.Truth == mdbx.CommitTruthOld && res.out.Stage == mdbx.UpdateStagePrewrite && res.out.Session == nil && res.out.Checkpoint == nil && errors.As(res.out.Err, &ee) && ee.Class == mdbx.EngineConcurrency && prot == 0 && rel == 0 && !view.held.Load() && reflect.DeepEqual(pre, snap), "contention: err=%v out=%+v (%d/%d held=%v)", res.err, res.out, prot, rel, view.held.Load())
	})

	t.Run("projection_parity_joined_abort_and_format2_refusal", func(t *testing.T) {
		ioErr := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "abort", Code: -5}
		intErr := &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "abort", Code: -30796}
		invErr := &mdbx.EngineError{Class: mdbx.EngineLocalInvariant, Operation: "abort", Code: -30416}
		invInputErr := &mdbx.EngineError{Class: mdbx.EngineInvalidInput, Operation: "abort", Code: -30789}
		snapErr := &mdbx.EngineError{Class: mdbx.EngineStateMismatch, Operation: "update", Code: -30799, Diagnostic: replayTreeSnapshotMismatch}
		otherMisErr := &mdbx.EngineError{Class: mdbx.EngineStateMismatch, Operation: "update", Code: -30799, Diagnostic: "other mismatch"}
		capOwner, capOwnerErr := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
		logicalMDBXAssert(t, capOwnerErr == nil, "create cap owner: %v", capOwnerErr)
		var capErr error
		capOpErr := capOwner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			return acc.WithReservation(mdbx.LaneMaxBytes, func() error {
				capErr = acc.WithReservation(1, func() error { return nil })
				return nil
			})
		})
		logicalMDBXAssert(t, capOpErr == nil && mdbx.IsOperationReservationCapacity(capErr), "obtain reservation capacity err: op=%v err=%v", capOpErr, capErr)

		// Joined abort boundary: planner decisions and direct reservation-capacity causes joined with native abort causes, plus wrapped-capacity non-match.
		recCall := &imageEntryCall{sentinel: errors.New("planner recovery probe"), decidedResult: replayEntryRecovery}
		resCall := &imageEntryCall{sentinel: errors.New("planner restart probe"), decidedDecision: ImageEntryDecisionRestartReuseV1}
		for _, tc := range []struct {
			name, want string
			call       *imageEntryCall
			err        error
		}{
			{"joined_recovery_and_integrity", selectedSideIntegrity, recCall, errors.Join(recCall.sentinel, intErr)},
			{"joined_recovery_and_invariant", selectedSideInvariant, recCall, errors.Join(recCall.sentinel, invErr)},
			{"joined_recovery_and_io", replayEntryRecovery, recCall, errors.Join(recCall.sentinel, ioErr)},
			{"joined_restart_and_io", "LOCAL_RESOURCE_UNAVAILABLE(storage_io)", resCall, errors.Join(resCall.sentinel, ioErr)},
			{"joined_restart_and_snapshot_mismatch", replayEntryStale, resCall, errors.Join(resCall.sentinel, snapErr)},
			{"joined_restart_and_mixed_mismatch", selectedSideInvariant, resCall, errors.Join(resCall.sentinel, snapErr, otherMisErr)},
			{"foreign_sentinel_and_io", selectedSideInvariant, &imageEntryCall{sentinel: errors.New("other invocation")}, errors.Join(recCall.sentinel, ioErr)},
			{"joined_capacity_and_io", selectedSideCapacity, &imageEntryCall{}, errors.Join(capErr, ioErr)},
			{"joined_capacity_and_integrity", selectedSideIntegrity, &imageEntryCall{}, errors.Join(capErr, intErr)},
			{"joined_capacity_and_invariant", selectedSideInvariant, &imageEntryCall{}, errors.Join(capErr, invErr)},
			{"joined_capacity_and_invalid_input", selectedSideInvariant, &imageEntryCall{}, errors.Join(capErr, invInputErr)},
			{"wrapped_capacity_non_match", selectedSideInvariant, &imageEntryCall{}, fmt.Errorf("wrapped: %w", capErr)},
		} {
			proj := projectImageEntryOutcome(ImageEntryOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite, Err: tc.err}, tc.call, nil, context.Background())
			logicalMDBXAssert(t, proj.Result == tc.want && proj.CanonicalTruth == "OLD" && proj.Decision == ImageEntryDecisionNoneV1 && proj.Session == nil && proj.Checkpoint == nil && replaySameErr(proj.Err, tc.err), "%s: got %+v want %q", tc.name, proj, tc.want)
		}

		// Non-planner outcomes match ProjectReplayWholeTargetConversionMDBX across the listed error shapes and stages.
		for _, tc := range []struct {
			name  string
			stage mdbx.UpdateStage
			err   error
		}{
			{"plain", mdbx.UpdateStagePrewrite, errors.New("plain")},
			{"nil", mdbx.UpdateStagePrewrite, nil},
			{"typed_nil_engine_error", mdbx.UpdateStagePrewrite, (*mdbx.EngineError)(nil)},
			{"wrapped_integrity", mdbx.UpdateStagePrewrite, fmt.Errorf("wrap: %w", intErr)},
			{"wrapped_capacity", mdbx.UpdateStagePrewrite, fmt.Errorf("wrap: %w", &mdbx.EngineError{Class: mdbx.EngineCapacity, Operation: "put", Code: -30417})},
			{"wrapped_io", mdbx.UpdateStagePrewrite, fmt.Errorf("wrap: %w", ioErr)},
			{"io_then_integrity", mdbx.UpdateStagePrewrite, errors.Join(ioErr, intErr)},
			{"io_then_invariant", mdbx.UpdateStagePrewrite, errors.Join(ioErr, invErr)},
			{"snapshot_only_mismatch", mdbx.UpdateStagePrewrite, snapErr},
			{"mixed_state_mismatch", mdbx.UpdateStagePrewrite, errors.Join(snapErr, otherMisErr)},
			{"precommit_snapshot_mismatch", mdbx.UpdateStageWriteStartedDefinitelyPrecommit, snapErr},
			{"precommit_io", mdbx.UpdateStageWriteStartedDefinitelyPrecommit, ioErr},
			{"precommit_joined_capacity_and_io", mdbx.UpdateStageWriteStartedDefinitelyPrecommit, errors.Join(capErr, ioErr)},
		} {
			want := ProjectReplayWholeTargetConversionMDBX(mdbx.CommitTruthOld, tc.stage, tc.err).Result
			got := projectImageEntryOutcome(ImageEntryOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: tc.stage, Err: tc.err}, &imageEntryCall{}, nil, context.Background())
			logicalMDBXAssert(t, got.Result == want && got.CanonicalTruth == "OLD" && got.Decision == ImageEntryDecisionNoneV1 && got.Truth == mdbx.CommitTruthOld && got.Stage == tc.stage && got.Session == nil && got.Checkpoint == nil && replaySameErr(got.Err, tc.err), "%s: got %+v want %q", tc.name, got, want)
		}
		for _, truth := range []mdbx.CommitTruth{mdbx.CommitTruthNew, mdbx.CommitTruthUnknown} {
			for _, err := range []error{recCall.sentinel, capErr, errors.Join(capErr, ioErr), &mdbx.CommitError{Cause: ioErr, ReadbackCause: capErr}} {
				got := projectImageEntryOutcome(ImageEntryOutcomeV1{Truth: truth, Stage: mdbx.UpdateStagePrewrite, Err: err}, recCall, nil, context.Background())
				logicalMDBXAssert(t, got.Decision == ImageEntryDecisionNoneV1 && got.Result == selectedSideInvariant && got.Result == ProjectReplayWholeTargetConversionMDBX(truth, mdbx.UpdateStagePrewrite, err).Result && got.CanonicalTruth == "OLD" && got.Truth == truth && got.Stage == mdbx.UpdateStagePrewrite && got.Checkpoint == nil && got.Session == nil && replaySameErr(got.Err, err), "prewrite non-old truth %v err %v: %+v", truth, err, got)
			}
		}

		path := filepath.Join(t.TempDir(), "format2")
		f2, err := mdbx.Create(path, mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492})
		logicalMDBXAssert(t, err == nil, "create format2: %v", err)
		t.Cleanup(func() { _ = f2.Close() })
		owner, ownerErr := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
		logicalMDBXAssert(t, ownerErr == nil, "create format2 owner: %v", ownerErr)
		intent := imageEntryIntentFor(testHashByte(0x70), mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		view := &imageEntryView{version: 1}
		opErr := owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			out := EnterImageMDBX(context.Background(), f2, acc, view, imageEntryConfigFor(&intent, 1))
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideInvariant && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil && prot == 0 && rel == 0, "format2 refusal: %+v (%d/%d)", out, prot, rel)
			var f2EE *mdbx.EngineError
			logicalMDBXAssert(t, errors.As(out.Err, &f2EE) && f2EE.Class == mdbx.EngineStateMismatch, "format2 refusal class: %v", out.Err)
			return nil
		})
		logicalMDBXAssert(t, opErr == nil, "format2 WithOperation: %v", opErr)
	})
}

func TestImageEntryInternalInvariantBranches(t *testing.T) {
	t.Run("finish_planned_pub_encode_error_and_authority_limit", func(t *testing.T) {
		dbID := testHashByte(0x75)
		intent := imageEntryIntentFor(dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		validCP := initialImageCheckpoint(intent, ImageDestinationV1{DatabaseID: dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4})
		validTree := testReplayTreeForCheckpoint(validCP)
		badCP := validCP
		badCP.Version = 0
		for _, tc := range []struct {
			name, wantResult string
			tree             mdbx.TreeAuthorityV1
			cp               ImageCheckpointV1
			includeCarrier   bool
			maxAuthority     uint64
			wantErr          error
		}{
			{"invalid_checkpoint", selectedSideInvariant, validTree, badCP, true, mdbx.MaxMetadataBytes, errImageCheckpointInvalid},
			{"carrier_flag_mismatch", selectedSideInvariant, validTree, validCP, false, mdbx.MaxMetadataBytes, errImageEnvelopeInvalid},
			{"authority_exceeds_limit", selectedSideCapacity, validTree, validCP, true, 256, errImageEntryAuthorityLimit},
		} {
			cfg := imageEntryConfigFor(&intent, 1)
			cfg.Limits.MaxAuthorityBytes = tc.maxAuthority
			call := &imageEntryCall{cfg: *cfg, sentinel: errors.New("finish probe")}
			pub, err := call.finishPlannedPub(tc.tree, tc.cp, tc.includeCarrier, ImageEntryDecisionFirstInstallV1, imageEntryFirstInstallRecords, nil)
			logicalMDBXAssert(t, pub.Tag == 0 && call.isExactSentinel(err) && call.decidedDecision == ImageEntryDecisionNoneV1 && call.decidedResult == tc.wantResult && errors.Is(call.decidedErr, tc.wantErr) && call.planned == ImageEntryDecisionNoneV1 && call.plannedCP == nil, "%s raw: pub=%+v err=%v dec=%v res=%q derr=%v", tc.name, pub, err, call.decidedDecision, call.decidedResult, call.decidedErr)
			proj := projectImageEntryOutcome(ImageEntryOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite, Err: err}, call, nil, context.Background())
			logicalMDBXAssert(t, proj.Decision == ImageEntryDecisionNoneV1 && proj.Result == tc.wantResult && proj.CanonicalTruth == "OLD" && proj.Session == nil && errors.Is(proj.Err, tc.wantErr), "%s projected: %+v", tc.name, proj)
		}
	})

	t.Run("build_first_install_pub_zero_db_id", func(t *testing.T) {
		_, wantBindingErr := (mdbx.RootBindingV1{}).Encode()
		logicalMDBXAssert(t, wantBindingErr != nil, "expected RootBindingV1 encode error")
		intent := imageEntryIntentFor(testHashByte(0x76), mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		call := &imageEntryCall{cfg: *imageEntryConfigFor(&intent, 1), sentinel: errors.New("binding probe")}
		pub, err := call.buildFirstInstallPub(intent, [32]byte{})
		logicalMDBXAssert(t, pub.Tag == 0 && call.isExactSentinel(err) && call.decidedDecision == ImageEntryDecisionNoneV1 && call.decidedResult == selectedSideInvariant && errors.Is(call.decidedErr, wantBindingErr) && call.planned == ImageEntryDecisionNoneV1 && call.plannedCP == nil, "zero dbID raw: pub=%+v err=%v res=%q derr=%v", pub, err, call.decidedResult, call.decidedErr)
		proj := projectImageEntryOutcome(ImageEntryOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite, Err: err}, call, nil, context.Background())
		logicalMDBXAssert(t, proj.Decision == ImageEntryDecisionNoneV1 && proj.Result == selectedSideInvariant && proj.CanonicalTruth == "OLD" && proj.Session == nil && errors.Is(proj.Err, wantBindingErr), "zero dbID projected: %+v", proj)
	})

	t.Run("project_crossed_session_mint_failure", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x77)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		validCP := initialImageCheckpoint(intent, ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4})
		ineligibleCP := validCP
		ineligibleCP.Terminal = true
		for _, tc := range []struct {
			name     string
			store    *mdbx.Store
			decision ImageEntryDecisionV1
			cp       ImageCheckpointV1
			wantErr  error
		}{{"nil_store", nil, ImageEntryDecisionFirstInstallV1, validCP, errImageSessionMintRefused}, {"ineligible_checkpoint", w.store, ImageEntryDecisionRetryV1, ineligibleCP, errImageSessionInvalid}} {
			cpCopy := tc.cp
			call := &imageEntryCall{planned: tc.decision, plannedCP: &cpCopy}
			got := projectImageEntryCrossed(ImageEntryOutcomeV1{Truth: mdbx.CommitTruthNew, Stage: mdbx.UpdateStageCommitMayHaveCrossed, Session: &ImagePrefixSessionV1{}}, call, tc.store)
			logicalMDBXAssert(t, got.CanonicalTruth == "NEW" && got.Truth == mdbx.CommitTruthNew && got.Stage == mdbx.UpdateStageCommitMayHaveCrossed && got.Decision == tc.decision && got.Checkpoint == &cpCopy && got.Session == nil && got.Result == selectedSideInvariant && errors.Is(got.Err, tc.wantErr), "%s: %+v", tc.name, got)
		}
	})

	t.Run("replay_callbacks_deterministic_across_passes", func(t *testing.T) {
		collect := func(replay func(*mdbx.Reader, func(mdbx.TreeImageRecordV1) error) error) []mdbx.TreeImageRecordV1 {
			var out []mdbx.TreeImageRecordV1
			rErr := replay(nil, func(rec mdbx.TreeImageRecordV1) error {
				out = append(out, cloneTreeImageRecord(rec))
				return nil
			})
			logicalMDBXAssert(t, rErr == nil, "replay pass error: %v", rErr)
			return out
		}
		for _, tc := range []struct {
			name      string
			retry     bool
			wantLimit uint64
		}{{"first_install", false, imageEntryFirstInstallRecords}, {"retry", true, imageEntryRetryRecords}} {
			w := newImageEntryWorld(t, 0x78)
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
			cfg := imageEntryConfigFor(&intent, 7)
			if tc.retry {
				carrier, cErr := intent.Encode()
				logicalMDBXAssert(t, cErr == nil, "encode replay carrier: %v", cErr)
				imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, 7, carrier, nil)
				cfg = imageEntryConfigFor(nil, 7)
			}
			view := &imageEntryView{version: 7}
			call := &imageEntryCall{ctxDone: context.Background().Done(), view: view, cfg: *cfg, sentinel: errors.New("plan probe")}
			var pub mdbx.TreeImagePublicationV1
			vErr := w.store.View(func(r *mdbx.Reader) error {
				defer call.runRelease()
				var pErr error
				pub, pErr = call.plan(r)
				return pErr
			})
			prot, rel := view.counts()
			logicalMDBXAssert(t, vErr == nil && pub.Tag == 1 && pub.RecordLimit == tc.wantLimit && len(pub.Authority) > 0 && pub.Replay != nil && prot == 1 && rel == 1 && !view.held.Load(), "%s plan pub: err=%v tag=%d limit=%d want=%d (%d/%d)", tc.name, vErr, pub.Tag, pub.RecordLimit, tc.wantLimit, prot, rel)
			base := collect(pub.Replay)
			logicalMDBXAssert(t, uint64(len(base)) == tc.wantLimit, "%s record count=%d want %d", tc.name, len(base), tc.wantLimit)
			stopErr := errors.New("yield stop")
			logicalMDBXAssert(t, errors.Is(pub.Replay(nil, func(mdbx.TreeImageRecordV1) error { return stopErr }), stopErr), "%s yield error not propagated", tc.name)
			for pass := 1; pass < 5; pass++ {
				got := collect(pub.Replay)
				logicalMDBXAssert(t, reflect.DeepEqual(base, got), "%s pass %d diverged", tc.name, pass)
			}
		}
	})
}

func imageEntryASTFuncName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	switch r := fn.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if id, ok := r.X.(*ast.Ident); ok {
			return "(*" + id.Name + ")." + fn.Name.Name
		}
	case *ast.Ident:
		return r.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

func imageEntryASTIdent(expr ast.Expr) string {
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func imageEntryASTCallName(expr ast.Expr) string {
	if call, ok := expr.(*ast.CallExpr); ok {
		if sel, sOK := call.Fun.(*ast.SelectorExpr); sOK {
			return sel.Sel.Name
		}
		return imageEntryASTIdent(call.Fun)
	}
	return ""
}

func imageEntryASTAssignIdent(stmt ast.Stmt, lhsLen, idx int, call string) string {
	if as, ok := stmt.(*ast.AssignStmt); ok && len(as.Lhs) == lhsLen && len(as.Rhs) == 1 && imageEntryASTCallName(as.Rhs[0]) == call {
		if name := imageEntryASTIdent(as.Lhs[idx]); name != "_" {
			return name
		}
	}
	return ""
}

func TestImageEntryPlannerCancellationPollStructure(t *testing.T) {
	// Verify that planner cancellation polls route through one non-blocking ctxDone helper at the prologue and post-ProtectV1 sites.
	file, err := parser.ParseFile(token.NewFileSet(), "image_entry_mdbx_cgo.go", nil, 0)
	logicalMDBXAssert(t, err == nil, "parse image_entry_mdbx_cgo.go: %v", err)

	type pollHits struct{ arrow, cancel, done, err int }
	decls, byFn, total, cancelIdents, hasDefault := map[string]*ast.FuncDecl{}, map[string]pollHits{}, pollHits{}, 0, false
	var arrowSels []string
	for _, decl := range file.Decls {
		name := "<decl>"
		if fn, ok := decl.(*ast.FuncDecl); ok {
			name = imageEntryASTFuncName(fn)
			decls[name] = fn
		}
		h := byFn[name]
		ast.Inspect(decl, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.UnaryExpr:
				if node.Op == token.ARROW {
					total.arrow, h.arrow = total.arrow+1, h.arrow+1
					if sel, ok := node.X.(*ast.SelectorExpr); ok {
						arrowSels = append(arrowSels, sel.Sel.Name)
					}
				}
			case *ast.CommClause:
				if name == "(*imageEntryCall).canceled" && node.Comm == nil {
					hasDefault = true
				}
			case *ast.Ident:
				if node.Name == "canceled" {
					cancelIdents++
				}
			case *ast.CallExpr:
				switch imageEntryASTCallName(node) {
				case "canceled":
					total.cancel, h.cancel = total.cancel+1, h.cancel+1
				case "Done":
					total.done, h.done = total.done+1, h.done+1
				case "Err":
					total.err, h.err = total.err+1, h.err+1
				}
			}
			return true
		})
		byFn[name] = h
	}
	logicalMDBXAssert(t, total.arrow == 1 && len(arrowSels) == 1 && arrowSels[0] == "ctxDone" && byFn["(*imageEntryCall).canceled"].arrow == 1 && hasDefault, "channel receives: total=%d sels=%v byFn=%+v default=%v", total.arrow, arrowSels, byFn["(*imageEntryCall).canceled"], hasDefault)
	logicalMDBXAssert(t, total.done == 1 && byFn["EnterImageMDBX"].done == 1, "Done calls: total=%d enter=%d", total.done, byFn["EnterImageMDBX"].done)
	logicalMDBXAssert(t, total.cancel == 2 && cancelIdents == 3 && byFn["(*imageEntryCall).plan"].cancel == 1 && byFn["(*imageEntryCall).acquireProtect"].cancel == 1, "canceled calls: total=%d idents=%d plan=%d acq=%d", total.cancel, cancelIdents, byFn["(*imageEntryCall).plan"].cancel, byFn["(*imageEntryCall).acquireProtect"].cancel)
	logicalMDBXAssert(t, total.err == 2 && byFn["imageEntryPreflight"].err == 1 && byFn["projectImageEntrySentinel"].err == 1, "Err calls: total=%d pre=%d sent=%d", total.err, byFn["imageEntryPreflight"].err, byFn["projectImageEntrySentinel"].err)

	stmtCallIdx := func(stmts []ast.Stmt, target string) int {
		for i, s := range stmts {
			hit := false
			ast.Inspect(s, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && imageEntryASTCallName(call) == target {
					hit = true
				}
				return !hit
			})
			if hit {
				return i
			}
		}
		return -1
	}
	guardIf := func(s ast.Stmt, min int) (*ast.IfStmt, bool) {
		g, ok := s.(*ast.IfStmt)
		return g, ok && g.Init == nil && g.Else == nil && len(g.Body.List) >= min && stmtCallIdx(g.Body.List, "canceled") == -1
	}
	findIf := func(stmts []ast.Stmt, min int, cond func(ast.Expr) bool) (int, *ast.IfStmt) {
		for i, s := range stmts {
			if g, ok := guardIf(s, min); ok && cond(g.Cond) {
				return i, g
			}
		}
		return -1, nil
	}
	isCancelCond := func(e ast.Expr) bool { return imageEntryASTCallName(e) == "canceled" }
	nilCmp := func(expr ast.Expr, op token.Token, name string) bool {
		b, ok := expr.(*ast.BinaryExpr)
		return ok && b.Op == op && ((imageEntryASTIdent(b.X) == name && imageEntryASTIdent(b.Y) == "nil") || (imageEntryASTIdent(b.X) == "nil" && imageEntryASTIdent(b.Y) == name))
	}
	decideErrRet := func(s ast.Stmt, wantRes, wantErr string) bool {
		if ret, ok := s.(*ast.ReturnStmt); ok && len(ret.Results) == 1 {
			call, cOK := ret.Results[0].(*ast.CallExpr)
			return cOK && imageEntryASTCallName(call) == "decideErr" && len(call.Args) == 2 && imageEntryASTIdent(call.Args[0]) == wantRes && imageEntryASTIdent(call.Args[1]) == wantErr
		}
		return false
	}
	planFn, acqFn := decls["(*imageEntryCall).plan"], decls["(*imageEntryCall).acquireProtect"]
	logicalMDBXAssert(t, planFn != nil && acqFn != nil, "missing plan or acquireProtect")
	planStmts, acqStmts := planFn.Body.List, acqFn.Body.List
	readIdx := stmtCallIdx(planStmts, "ReadTreeAuthorityV1")
	cancelIdx, _ := findIf(planStmts, 1, isCancelCond)
	getIdx, firstIdx, presentIdx := stmtCallIdx(planStmts, "Get"), stmtCallIdx(planStmts, "planFirstInstall"), stmtCallIdx(planStmts, "planPresent")
	logicalMDBXAssert(t, readIdx >= 0 && cancelIdx == readIdx+2 && getIdx > cancelIdx && firstIdx > cancelIdx && presentIdx > cancelIdx, "plan prologue poll order: read=%d cancel=%d get=%d first=%d present=%d", readIdx, cancelIdx, getIdx, firstIdx, presentIdx)
	errName := imageEntryASTAssignIdent(planStmts[readIdx], 3, 2, "ReadTreeAuthorityV1")
	readErrIf, ok := guardIf(planStmts[readIdx+1], 1)
	logicalMDBXAssert(t, errName != "" && ok && nilCmp(readErrIf.Cond, token.NEQ, errName), "plan ReadTreeAuthorityV1 error guard mismatch: err=%q", errName)
	readRet, ok := readErrIf.Body.List[len(readErrIf.Body.List)-1].(*ast.ReturnStmt)
	logicalMDBXAssert(t, ok && len(readRet.Results) > 0 && imageEntryASTIdent(readRet.Results[len(readRet.Results)-1]) == errName, "plan ReadTreeAuthorityV1 error return mismatch: err=%q", errName)
	protIdx, staleIdx := stmtCallIdx(acqStmts, "ProtectV1"), stmtCallIdx(acqStmts, "runRelease")
	acqCancelIdx, _ := findIf(acqStmts, 1, isCancelCond)
	logicalMDBXAssert(t, protIdx >= 0 && staleIdx > protIdx && acqCancelIdx > staleIdx, "acquireProtect poll order: protect=%d stale=%d cancel=%d", protIdx, staleIdx, acqCancelIdx)
	curName, relName := imageEntryASTAssignIdent(acqStmts[protIdx], 2, 0, "ProtectV1"), imageEntryASTAssignIdent(acqStmts[protIdx], 2, 1, "ProtectV1")
	nilRelIdx, nilRelIf := findIf(acqStmts, 1, func(e ast.Expr) bool { return nilCmp(e, token.EQL, relName) })
	logicalMDBXAssert(t, curName != "" && relName != "" && nilRelIdx > protIdx && nilRelIdx < staleIdx && nilRelIdx < acqCancelIdx && len(nilRelIf.Body.List) == 1 && decideErrRet(nilRelIf.Body.List[0], "selectedSideInvariant", "errImageEntryNilRelease"), "acquireProtect nil-release guard: cur=%q rel=%q prot=%d nilRel=%d stale=%d cancel=%d", curName, relName, protIdx, nilRelIdx, staleIdx, acqCancelIdx)
	staleIf, ok := guardIf(acqStmts[staleIdx], 2)
	logicalMDBXAssert(t, ok, "acquireProtect stale-view guard missing: cur=%q", curName)
	staleNot, ok := staleIf.Cond.(*ast.UnaryExpr)
	logicalMDBXAssert(t, ok && staleNot.Op == token.NOT && imageEntryASTIdent(staleNot.X) == curName, "acquireProtect stale-view condition mismatch: cur=%q", curName)
	staleBody := staleIf.Body.List
	relIdx := stmtCallIdx(staleBody[:len(staleBody)-1], "runRelease")
	logicalMDBXAssert(t, relIdx >= 0, "acquireProtect stale-view guard missing runRelease")
	relStmt, ok := staleBody[relIdx].(*ast.ExprStmt)
	logicalMDBXAssert(t, ok && imageEntryASTCallName(relStmt.X) == "runRelease" && decideErrRet(staleBody[len(staleBody)-1], "replayEntryStale", "errImageEntryStaleView"), "acquireProtect stale-view body mismatch")
	for _, helper := range []string{"(*imageEntryCall).planFirstInstall", "(*imageEntryCall).planPresent", "(*imageEntryCall).planPruneGC", "(*imageEntryCall).planReplayRestart", "(*imageEntryCall).planRetry", "(*imageEntryCall).buildFirstInstallPub", "(*imageEntryCall).buildRetryPub", "(*imageEntryCall).finishPlannedPub", "(*imageEntryCall).validateReplayIntegrity", "(*imageEntryCall).validateReplayAdmission", "persistedImageCarrier", "validateFirstInstallIntent", "validateImageOuterOwner", "imageOuterIntentMismatch"} {
		logicalMDBXAssert(t, decls[helper] != nil && byFn[helper] == (pollHits{}), "helper %s: decl=%v hits=%+v", helper, decls[helper] != nil, byFn[helper])
	}
}
