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
	"go/types"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/imageorigin"
	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

const (
	wantImageEntryCancellation = "LOCAL_CANCEL" + "LED"
	imageEntryNativeHeadroom   = 3*mdbx.MaxMetadataBytes + 5280
	imageEntryCompetingHold    = mdbx.LaneMaxBytes - imageEntryCallerHoldBytes - imageEntryNativeHeadroom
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

type imageReleaseView struct {
	*imageEntryView
	after  func()
	refuse bool
}

func (v imageReleaseView) ProtectV1(version uint64) (bool, func()) {
	current, release := v.imageEntryView.ProtectV1(version)
	if release == nil {
		return current && !v.refuse, nil
	}
	return current && !v.refuse, func() {
		release()
		if v.after != nil {
			v.after()
		}
	}
}

func TestImageEntryReleaseClosesBeforeIssuance(t *testing.T) {
	w := newImageEntryWorld(t, 0x71)
	intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, 0)
	view := imageReleaseView{imageEntryView: &imageEntryView{version: 1}}
	var closeErr error
	view.after = func() { closeErr = w.store.Close() }
	var got ImageEntryOutcomeV1
	err := w.owner.WithOperation(mdbx.LaneOperation, func(a *mdbx.OperationAccount) error {
		got = EnterImageMDBX(t.Context(), w.store, a, view, imageEntryConfigFor(&intent, 1))
		return nil
	})
	next := w.store.View(func(*mdbx.Reader) error { t.Error("closed reader ran"); return nil })
	_ = chunkEngine(t, next, mdbx.EngineInvalidInput, "view", 0)
	p, r := view.counts()
	want := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil)
	logicalMDBXAssert(t, err == nil && closeErr == nil && p == 1 && r == 1 && !view.held.Load() && got.Truth == mdbx.CommitTruthNew && got.Stage == mdbx.UpdateStageCommitMayHaveCrossed && got.CanonicalTruth == "NEW" && got.Decision == ImageEntryDecisionFirstInstallV1 && got.Result == "" && got.Err == nil && got.Session == nil && reflect.DeepEqual(got.Checkpoint, &want), "release commit %+v %v %v", got, err, closeErr)
	w.reopenClosed(t)
	wantRaw := logicalMDBXMust(want.Encode())
	tree, present := w.readAuthority(t)
	logicalMDBXAssert(t, present && bytes.Equal(tree.Progress.Payload, wantRaw), "missing released checkpoint")
}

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
	w, _ := newImageEntryDetachedWorld(t, dbTag)
	return w
}

func newImageEntryDetachedWorld(t *testing.T, dbTag byte) (*imageEntryWorld, func() func()) {
	t.Helper()
	dir, err := os.MkdirTemp("", "rubin-image-entry-*")
	logicalMDBXAssert(t, err == nil, "MkdirTemp failed: %v", err)
	w := &imageEntryWorld{path: filepath.Join(dir, "image-tree"), cfg: mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492}, dbID: testHashByte(dbTag)}
	var workerOwned atomic.Bool
	cleanup := sync.OnceFunc(func() { _ = w.store.Close(); _ = os.RemoveAll(dir) })
	t.Cleanup(func() {
		if !workerOwned.Load() {
			cleanup()
		}
	})
	w.store, err = mdbx.CreateTreeV1(w.path, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "CreateTreeV1 failed: %v", err)
	w.owner, err = mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "NewOperationReservationOwner failed: %v", err)
	return w, func() func() { workerOwned.Store(true); return cleanup }
}

func (w *imageEntryWorld) reopen(t *testing.T) {
	t.Helper()
	logicalMDBXAssert(t, w.store.Close() == nil, "close before reopen")
	w.reopenClosed(t)
}

func (w *imageEntryWorld) reopenClosed(t *testing.T) {
	t.Helper()
	reopened, err := mdbx.OpenTreeV1(w.path, w.cfg, w.dbID)
	if err != nil {
		_ = reopened.Close()
		t.Fatalf("OpenTreeV1 failed: %v", err)
	}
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
	w.seedPair(t, btMutation(0, []byte{2}, logicalMDBXMust(env.Encode())))
}

func imageEntryWithEnvelope(t *testing.T, tag byte, env mdbx.TreeAuthorityV1) *imageEntryWorld {
	t.Helper()
	w := newImageEntryWorld(t, tag)
	w.seedEnvelope(t, env)
	return w
}

func (w *imageEntryWorld) seedCheckpoint(t *testing.T, cp ImageCheckpointV1, includeCarrier bool) {
	t.Helper()
	w.seedPair(t, btMutation(0, []byte{2}, logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, includeCarrier))))
}

func (w *imageEntryWorld) snapshot(t *testing.T, omit ...[]byte) [][]byte {
	t.Helper()
	out, calls := [][]byte{{}}, 0
	err := w.store.View(func(r *mdbx.Reader) error {
		calls++
		keys := [][]byte{{0}, {1}, {2}, {3}}
		for _, g := range []uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, math.MaxUint64 - 2, math.MaxUint64 - 1, math.MaxUint64} {
			keys = append(keys, btMeta(0x10, g), btMeta(0x11, g))
		}
		for _, k := range keys {
			if len(omit) > 0 && bytes.Equal(omit[0], k) {
				continue
			}
			val, ok, gErr := r.Get(mdbx.TreeSchemaV1DBIs()[0], k)
			logicalMDBXAssert(t, gErr == nil, "snapshot get %x: %v", k, gErr)
			out = append(out, append([]byte{boolByte(ok)}, val...))
		}
		return nil
	})
	logicalMDBXAssert(t, err == nil && calls == 1, "snapshot view: %v calls=%d", err, calls)
	insp, err := w.store.Inspect()
	logicalMDBXAssert(t, err == nil, "inspect: %v", err)
	for _, d := range insp.DBIs {
		out[0] = binary.BigEndian.AppendUint64(out[0], d.Entries)
	}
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
	wantVersion := cfg.ExpectedViewVersion
	var out ImageEntryOutcomeV1
	err := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
		run := func() error {
			out = EnterImageMDBX(ctx, w.store, acc, view, cfg)
			return nil
		}
		if hold == 0 {
			return run()
		}
		return acc.WithReservation(hold, run)
	})
	logicalMDBXAssert(t, err == nil && view.viewReadCalls.Load() == 0, "entry account=%v header reads=%d", err, view.viewReadCalls.Load())
	for _, version := range view.versions {
		logicalMDBXAssert(t, version == wantVersion, "protected version %d want %d", version, wantVersion)
	}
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
		return acc.WithGrowingReservationV1(func(grow func(uint64) error) error {
			var full error
			view.onProt = func() {
				for step := uint64(1 << 27); step > 0; step >>= 1 {
					if err := grow(step); err != nil && !mdbx.IsOperationReservationCapacity(err) {
						full = err
						return
					}
				}
				full = grow(1)
			}
			out = EnterImageMDBX(ctx, w.store, acc, view, cfg)
			logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(full), "account not full at ProtectV1: %v", full)
			return nil
		})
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
	return imageEntryOwnerConfig(intent, version, false)
}

func imageEntryOwnerConfig(intent *ImageSourceIntentV1, version uint64, owner bool) *ImageEntryConfigV1 {
	return &ImageEntryConfigV1{OuterIntent: intent, HasOuterOwner: owner, ExpectedViewVersion: version, Limits: ImageEntryLimitsV1{MaxAuthorityBytes: mdbx.MaxMetadataBytes}}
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
	later.Target.CumulativeChainwork = imageCompleteWork40FromUint64(later.Target.TipHeight + 1)
	bH, err := ImageBaseHeightV1(later.Target.TipHeight)
	logicalMDBXAssert(t, err == nil, "later base height: %v", err)
	later.Base.Height = bH
	later.Base.BlockHash = testHashByte(baseTag)
	logicalMDBXAssert(t, later.Validate() == nil, "later intent invalid: %+v", later)
	return later
}

func (w *imageEntryWorld) refuse(t *testing.T, pre [][]byte, ver uint64, cfg *ImageEntryConfigV1, guards int, result string, cause error, label string) ImageEntryOutcomeV1 {
	t.Helper()
	out, p, r, h := w.runView(t, ver, cfg, 0)
	assertImageEntryOldRefusal(t, w, pre, out, p, r, h, guards, guards, result, cause, label)
	return out
}

func assertImageEntryOldRefusal(t *testing.T, w *imageEntryWorld, pre [][]byte, out ImageEntryOutcomeV1, prot, rel int, held bool, wantProt, wantRel int, wantRes string, wantErr error, label string) {
	t.Helper()
	assertImageEntryRefusal(t, out, prot, rel, held, wantProt, wantRel, wantRes, wantErr, label)
	logicalMDBXAssert(t, reflect.DeepEqual(pre, w.snapshot(t)), "%s: preimage changed", label)
}

func assertImageEntryRefusal(t *testing.T, out ImageEntryOutcomeV1, prot, rel int, held bool, wantProt, wantRel int, wantRes string, wantErr error, label string) {
	t.Helper()
	errOK := out.Err != nil && (wantErr == nil || errors.Is(out.Err, wantErr)) && (wantRes != wantImageEntryCancellation || replaySameErr(out.Err, wantErr))
	logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == wantRes && errOK && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil && out.Checkpoint == nil && prot == wantProt && rel == wantRel && !held, "%s: out=%+v (%d/%d held=%v) wantRes=%q wantErr=%v", label, out, prot, rel, held, wantRes, wantErr)
}

func imageEntrySeedPending(t *testing.T, w *imageEntryWorld, active mdbx.StorageProfileV1, pending mdbx.StorageProfileV1, nextGen uint64, carrier []byte, excl *mdbx.InvalidBranchV1) {
	imageEntrySeedPendingState(t, w, active, pending, 1, 2, 0, 0, nextGen, carrier, excl)
}

func imageEntrySeedPendingState(t *testing.T, w *imageEntryWorld, active, pending mdbx.StorageProfileV1, activeGen, lagGen, bFloor, uFloor, nextGen uint64, carrier []byte, excl *mdbx.InvalidBranchV1) {
	t.Helper()
	env := mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: active, B: bFloor, U: uFloor, ActiveGenerationID: activeGen, NextGenerationID: nextGen, Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, PendingTargetProfile: &pending, ExcludedInvalidBranch: excl}, LagGenerationID: lagGen}
	if carrier != nil {
		env.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}
	}
	intent := testValidImageSourceIntent(pending, false, ImageReplacementNoneV1)
	root := mdbx.RootBindingV1{DatabaseID: w.dbID, CommitmentVersion: 1, ChainID: intent.Context.ChainID, GenesisHash: intent.Context.GenesisHash, Assurance: mdbx.TreeAssuranceV1{Kind: mdbx.TreeAssuranceFullHistoryV1}}
	a, b := testImageEntryAt(0, 0, 0), testImageEntryAt(0x80, 0, 0)
	binding := func(height uint64, hash byte, top mdbx.TreeTopV1, digest [32]byte) []byte {
		root.Endpoint = mdbx.TreeEndpointV1{Kind: mdbx.TreeEndpointAppliedV1, Height: height, BlockHash: testHashByte(hash)}
		binary.BigEndian.PutUint64(root.Endpoint.CumulativeChainwork[32:], height+1)
		root.Top, root.RootDigest = top, digest
		return logicalMDBXMust(root.Encode())
	}
	cur := binding(15840, 0x92, mdbx.TreeTopV1{Kind: mdbx.TreeTopBranchV1, Node: &mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeBranchV1}}, canonicalUTXORoot(map[Outpoint]UtxoEntry{a.Outpoint: a.Entry, b.Outpoint: b.Entry}))
	lag := binding(5, 0x93, mdbx.TreeTopV1{Kind: mdbx.TreeTopLeafV1, Node: &mdbx.TreeNodeIDV1{Kind: mdbx.TreeNodeLeafV1, Depth: 288, RoutingKey: canonicalUTXORoutingKey(a.Outpoint)}}, canonicalUTXOLeafHash(a.Outpoint, a.Entry))
	w.seedPair(t, btMutation(0, []byte{2}, logicalMDBXMust(env.Encode())),
		btMutation(0, btMeta(0x10, activeGen), mdbx.LogicalCounterValue(112, 2)), btMutation(0, btMeta(0x10, lagGen), mdbx.LogicalCounterValue(56, 1)),
		btMutation(0, btMeta(0x11, activeGen), cur), btMutation(0, btMeta(0x11, lagGen), lag))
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

func readImageEntryActive(t *testing.T, w *imageEntryWorld, activeGen, lagGen uint64) ([2]mdbx.RootBindingV1, [4][]byte) {
	t.Helper()
	var roots [2]mdbx.RootBindingV1
	var raw [4][]byte
	candidateView(t, &btWorld{s: w.store}, func(r *mdbx.Reader) {
		for i, g := range []uint64{activeGen, lagGen} {
			rb, ok, rErr := r.ReadTreeRootBindingV1(g)
			logicalMDBXAssert(t, rErr == nil && ok, "active binding %d: ok=%v err=%v", g, ok, rErr)
			roots[i] = rb
			for j, key := range [][]byte{btMeta(0x10, g), btMeta(0x11, g)} {
				val, found, err := r.Get(mdbx.TreeSchemaV1DBIs()[0], key)
				logicalMDBXAssert(t, err == nil && found, "active row %x: ok=%v err=%v", key, found, err)
				raw[i+2*j] = bytes.Clone(val)
			}
		}
	})
	return roots, raw
}

func assertImageEntryRetryRows(t *testing.T, w *imageEntryWorld, activeGen, lagGen uint64, wantActive [4][]byte, nextGen uint64) [2]mdbx.RootBindingV1 {
	t.Helper()
	roots, gotActive := readImageEntryActive(t, w, activeGen, lagGen)
	logicalMDBXAssert(t, reflect.DeepEqual(gotActive, wantActive), "retry changed active rows: got %x want %x", gotActive, wantActive)
	candidateView(t, &btWorld{s: w.store}, func(r *mdbx.Reader) {
		for _, g := range []uint64{nextGen, nextGen + 1} {
			candidateReadExact(t, r, 0, btMeta(0x10, g), make([]byte, 16))
			_, rbOK, rbErr := r.ReadTreeRootBindingV1(g)
			logicalMDBXAssert(t, rbErr == nil && !rbOK, "retry target binding %d unexpectedly present: %v", g, rbErr)
		}
	})
	return roots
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
	empty := mdbx.RootBindingV1{DatabaseID: w.dbID, CommitmentVersion: 1, ChainID: intent.Context.ChainID, GenesisHash: intent.Context.GenesisHash, RootDigest: sha3.Sum256([]byte(canonicalUTXOEmptyDomain)), Assurance: mdbx.TreeAssuranceV1{Kind: mdbx.TreeAssuranceFullHistoryV1}}
	binding, zero := logicalMDBXMust(empty.Encode()), make([]byte, 16)
	roles := assertImageEntryRetryRows(t, w, 1, 2, [4][]byte{zero, zero, binding, binding}, 3)
	logicalMDBXAssert(t, reflect.DeepEqual(roles, [2]mdbx.RootBindingV1{empty, empty}), "first-install active bindings: %+v", roles)
}

func TestImageEntryFirstInstallAndProfiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile mdbx.StorageProfileV1
		wantQ   bool
		hold    uint64
	}{{"pruned_profile", mdbx.StorageProfilePrunedV1, false, imageEntryCompetingHold}, {"archive_profile", mdbx.StorageProfileArchiveV1, true, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newImageEntryWorld(t, 0x31)
			intent, view := imageEntryIntentFor(w.dbID, tc.profile, false, ImageReplacementNoneV1), &imageEntryView{version: 7}
			gctx := &imageEntryGuardCtx{Context: context.Background(), held: &view.held}
			out := w.run(t, gctx, view, imageEntryConfigFor(&intent, 7), tc.hold)
			prot, rel := view.counts()
			logicalMDBXAssert(t, prot == 1 && rel == 1 && !view.held.Load() && !gctx.errUnderHold.Load(), "ProtectV1 counts=(%d,%d) held=%v errUnderHold=%v", prot, rel, view.held.Load(), gctx.errUnderHold.Load())
			dest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}
			assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionFirstInstallV1, dest, true)
			assertImageFirstInstallRows(t, w, intent)
			logicalMDBXAssert(t, (out.Checkpoint.ArchiveBodyCount != nil) == tc.wantQ, "ArchiveBodyCount presence mismatch")
			if tc.wantQ {
				logicalMDBXAssert(t, *out.Checkpoint.ArchiveBodyCount == 0, "ARCHIVE initial q=%d want 0", *out.Checkpoint.ArchiveBodyCount)
			}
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

func (w *imageEntryWorld) checkRestart(t *testing.T, cfg *ImageEntryConfigV1, version uint64, pre [][]byte, cp *ImageCheckpointV1) *ImageCheckpointV1 {
	t.Helper()
	out, p, r, held := w.runView(t, version, cfg, 0)
	logicalMDBXAssert(t, out.Decision == ImageEntryDecisionRestartReuseV1 && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Result == "" && out.Err == nil && out.Session == nil && out.Checkpoint != nil && reflect.DeepEqual(out.Checkpoint, cp), "restart outcome: %+v", out)
	logicalMDBXAssert(t, p == 0 && r == 0 && !held && reflect.DeepEqual(pre, w.snapshot(t)), "restart guard=%d/%d held=%v or changed snapshot", p, r, held)
	return out.Checkpoint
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
		later := imageEntryLaterIntent(t, intent, 720, 0xe2, 0xe3)
		rep := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, true, ImageReplacementEconomyV1)
		diff := intent
		diff.Target.TipHash = testHashByte(0xe4)
		for _, tc := range []struct {
			name    string
			outer   *ImageSourceIntentV1
			owner   bool
			wantErr error
		}{
			{"owner_equal", &intent, true, errImageEntryOuterOwner},
			{"owner_absent", nil, true, errImageEntryOuterOwner},
			{"first_install_decl_false_later_tip", &later, false, errImageEnvelopeInvalid},
			{"first_install_decl_false_diff_tip", &diff, false, errImageEnvelopeInvalid},
			{"first_install_decl_true_replacement_intent", &rep, true, errImageEntryOuterOwner},
		} {
			cfg := imageEntryOwnerConfig(tc.outer, 99, tc.owner)
			out, p, r, held := w.runView(t, 99, cfg, 0)
			w.checkRestart(t, imageEntryConfigFor(nil, 99), 100, pre, first.Checkpoint)
			assertImageEntryOldRefusal(t, w, pre, out, p, r, held, 0, 0, replayEntryRecovery, tc.wantErr, tc.name)
		}
		w.checkRestart(t, imageEntryConfigFor(&intent, 99), 100, pre, first.Checkpoint)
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
				cp := w.checkRestart(t, imageEntryConfigFor(outer, 99), 100, pre, &progressedCP)
				logicalMDBXAssert(t, cp.EntryCount == uint64(len(tc.entries)) && cp.LogicalBytes > 0 && cp.LastKey != nil && cp.Terminal == tc.terminal && cp.ArchiveBodyCount != nil && *cp.ArchiveBodyCount == tc.q && len(cp.Frontier.Levels) > 0 && (len(cp.RightEdge) > 0) == !tc.terminal, "progressed restart checkpoint: %+v", cp)
			}
		}
	})
	t.Run("undrained_conversion_refused", func(t *testing.T) {
		w, intent := imageEntrySeedPruneGC(t, 0x33)
		preUndrained := w.snapshot(t)
		w.refuse(t, preUndrained, 3, imageEntryConfigFor(&intent, 3), 0, replayEntryRecovery, errImageEntryPhaseIllegal, "undrained PRUNE_GC")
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
		lit := logicalMDBXMust(env.Encode())
		meta := mdbx.TreeSchemaV1DBIs()[0]
		w.seedPair(t,
			mdbx.Mutation{DBI: meta, Key: []byte{2}, BeforePresent: true, AfterKind: mdbx.AfterLiteral, Literal: lit},
			mdbx.Mutation{DBI: meta, Key: btMeta(0x10, 3), BeforePresent: true, AfterKind: mdbx.AfterAbsent},
			mdbx.Mutation{DBI: meta, Key: btMeta(0x10, 4), BeforePresent: true, AfterKind: mdbx.AfterAbsent},
		)
		_, wantActiveRaw := readImageEntryActive(t, w, 1, 2)
		zero16 := make([]byte, 16)
		logicalMDBXAssert(t, bytes.Equal(wantActiveRaw[0], zero16) && bytes.Equal(wantActiveRaw[1], zero16), "drained active counters must stay zero: %x %x", wantActiveRaw[0], wantActiveRaw[1])
		out, prot, rel, held := w.runView(t, 5, imageEntryConfigFor(&intent, 5), 0)
		logicalMDBXAssert(t, prot == 1 && rel == 1 && !held, "empty-active retry view counts (%d/%d) held=%v", prot, rel, held)
		wantDest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 5, TargetLagID: 6}
		assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionRetryV1, wantDest, true)
		gotEnv, _ := w.readAuthority(t)
		logicalMDBXAssert(t, gotEnv.Authority.ActiveProfile == intent.Profile && gotEnv.Authority.NextGenerationID == 7, "empty-active retry authority: %+v", gotEnv)
		assertImageEntryRetryRows(t, w, 1, 2, wantActiveRaw, 5)
	})
	t.Run("post_drain_retry_allocates_next_pair", func(t *testing.T) {
		intent := imageEntryIntentFor(testHashByte(0x33), mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		carrier := logicalMDBXMust(intent.Encode())
		excl := &mdbx.InvalidBranchV1{FirstInvalidHeight: 9, FirstInvalidBlockHash: testHashByte(0xab), ExactConsensusError: []byte("BLOCK_ERR_POW_INVALID")}
		for _, tc := range []struct {
			activeGen, lagGen, bFloor, uFloor, nextGen, hold uint64
			outer                                            *ImageSourceIntentV1
		}{{1, 2, 0, 0, 5, imageEntryCompetingHold, &intent}, {3, 4, 1, 13681, 7, 0, nil}, {1, 2, 0, 0, math.MaxUint64 - 2, 0, nil}} {
			rw := newImageEntryWorld(t, 0x33)
			imageEntrySeedPendingState(t, rw, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, tc.activeGen, tc.lagGen, tc.bFloor, tc.uFloor, tc.nextGen, carrier, excl)
			wantActiveBindings, wantActiveRaw := readImageEntryActive(t, rw, tc.activeGen, tc.lagGen)
			zero16 := make([]byte, 16)
			logicalMDBXAssert(t, !bytes.Equal(wantActiveRaw[0], zero16) && !bytes.Equal(wantActiveRaw[1], zero16) && !bytes.Equal(wantActiveRaw[0], wantActiveRaw[1]), "seeded active counters must be distinct non-zero: %x %x", wantActiveRaw[0], wantActiveRaw[1])
			for i, rb := range wantActiveBindings {
				logicalMDBXAssert(t, rb.ChainID == intent.Context.ChainID && rb.GenesisHash == intent.Context.GenesisHash && rb.ChainID != ([32]byte{}) && rb.GenesisHash != ([32]byte{}), "seeded active binding %d missing context pins: %+v", i+1, rb)
			}
			out, prot, rel, held := rw.runView(t, 5, imageEntryConfigFor(tc.outer, 5), tc.hold)
			logicalMDBXAssert(t, prot == 1 && rel == 1 && !held, "retry view counts (%d/%d) held=%v", prot, rel, held)
			wantDest := ImageDestinationV1{DatabaseID: rw.dbID, ActiveCurrentID: tc.activeGen, ActiveLagID: tc.lagGen, TargetCurrentID: tc.nextGen, TargetLagID: tc.nextGen + 1}
			assertImageEntryCleanCommit(t, rw, out, ImageEntryDecisionRetryV1, wantDest, true)
			gotEnv, _ := rw.readAuthority(t)
			logicalMDBXAssert(t, gotEnv.Authority.ActiveProfile == mdbx.StorageProfilePrunedV1 && gotEnv.Authority.ActiveGenerationID == tc.activeGen && gotEnv.LagGenerationID == tc.lagGen && gotEnv.Authority.B == tc.bFloor && gotEnv.Authority.U == tc.uFloor && gotEnv.Authority.NextGenerationID == tc.nextGen+2 && gotEnv.Authority.ExcludedInvalidBranch != nil && gotEnv.Authority.ExcludedInvalidBranch.FirstInvalidHeight == 9, "retry preserved authority: %+v", gotEnv)
			gotActiveBindings := assertImageEntryRetryRows(t, rw, tc.activeGen, tc.lagGen, wantActiveRaw, tc.nextGen)
			logicalMDBXAssert(t, reflect.DeepEqual(gotActiveBindings, wantActiveBindings), "retry altered active bindings: got %+v want %+v", gotActiveBindings, wantActiveBindings)
			if tc.nextGen == 7 {
				preRestart := rw.snapshot(t)
				rw.reopen(t)
				logicalMDBXAssert(t, errors.Is(out.Session.MatchesLineage(rw.store, *out.Checkpoint), errImageSessionInvalid), "retry session matched reopened store")
				for _, restartOuter := range []*ImageSourceIntentV1{&intent, nil} {
					cp := rw.checkRestart(t, imageEntryConfigFor(restartOuter, 5), 99, preRestart, out.Checkpoint)
					logicalMDBXAssert(t, cp.Destination == wantDest, "retry restart destination %+v", cp.Destination)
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
		w.refuse(t, preEmpty, 2, imageEntryConfigFor(&intent, 2), 0, replayEntryRecovery, errImageEntryMissingOuterOwner, "replacement first-install without outer owner")
		cfg := imageEntryOwnerConfig(&intent, 2, true)
		out, prot, rel, held := w.runView(t, 2, cfg, 0)
		logicalMDBXAssert(t, prot == 1 && rel == 1 && !held, "replacement mode %d ProtectV1 counts=(%d,%d) held=%v", mode, prot, rel, held)
		dest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}
		assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionFirstInstallV1, dest, false)
		assertImageFirstInstallRows(t, w, intent)
		logicalMDBXAssert(t, out.Checkpoint.OriginalSourceIntent.Replacement && out.Checkpoint.OriginalSourceIntent.ReplacementMode == mode, "replacement mode lost: %+v", out.Checkpoint.OriginalSourceIntent)
		pre := w.snapshot(t)
		w.reopen(t)
		w.refuse(t, pre, 2, imageEntryConfigFor(&intent, 2), 0, replayEntryRecovery, errImageEntryMissingOuterOwner, "replacement restart without outer owner")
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
			w.refuse(t, pre, 99, imageEntryOwnerConfig(&tc.outer, 2, tc.owner), 0, tc.wantRes, tc.wantErr, tc.name)
			_, open := w.readAuthority(t)
			logicalMDBXAssert(t, open, "%s closed store", tc.name)
		}
		w.checkRestart(t, cfg, 99, pre, out.Checkpoint)
		for _, owner := range []bool{false, true} {
			w.refuse(t, pre, 2, imageEntryOwnerConfig(nil, 2, owner), 0, replayEntryRecovery, errImageIntentInvalid, "replacement missing outer")
		}
	}
}

// TestImageEntryRecordOfNoChain checks that three choices which no chain can have are refused as invalid choices, from the caller, from the retained carrier and from the stored checkpoint.
func TestImageEntryRecordOfNoChain(t *testing.T) {
	for name, spoil := range map[string]func(*ImageSourceIntentV1){
		"work_below_height":       func(in *ImageSourceIntentV1) { in.Target.CumulativeChainwork = [40]byte{38: 0x4e, 39: 0xc0} },
		"work_above_height":       func(in *ImageSourceIntentV1) { in.Target.CumulativeChainwork = [40]byte{6: 0x4e, 7: 0xc1, 39: 1} },
		"one_hash_at_two_heights": func(in *ImageSourceIntentV1) { in.Target.TipHash = in.Base.BlockHash },
	} {
		t.Run(name, func(t *testing.T) {
			w := newImageEntryWorld(t, 0x35)
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
			payload := logicalMDBXMust(testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil).Encode())
			spoil(&intent)
			carrier := appendImageSourceIntent(nil, intent)
			w.refuse(t, w.snapshot(t), 1, imageEntryConfigFor(&intent, 1), 0, replayEntryRecovery, errImageIntentInvalid, "caller")
			imageEntrySeedPending(t, w, intent.Profile, intent.Profile, 5, carrier, nil)
			w.refuse(t, w.snapshot(t), 1, imageEntryConfigFor(nil, 1), 0, selectedSideIntegrity, errImageEnvelopeInvalid, "retained carrier")

			env := testReplayTreeForCheckpoint(testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil))
			copy((*imageorigin.Prefix)(payload).Intent(), carrier)
			env.Progress = mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: payload}
			env.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}
			r := imageEntryWithEnvelope(t, 0x35, env)
			r.refuse(t, r.snapshot(t), 1, imageEntryConfigFor(nil, 1), 0, selectedSideIntegrity, errImageCheckpointInvalid, "stored checkpoint")
		})
	}
}

func TestImageEntryTipBelowMinimumBase(t *testing.T) {
	t.Run("first_install_below_15120", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x35)
		pre := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		intent.Target.TipHeight, intent.Base.Height = 15119, 0
		w.refuse(t, pre, 1, imageEntryConfigFor(&intent, 1), 0, replayEntryRecovery, errImageBaseHeightDomain, "tip 15119 first-install")
		validIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		validIntent.Target.TipHeight, validIntent.Base.Height, validIntent.Base.BlockHash, validIntent.Context.PinHeight, validIntent.Context.PinBlockHash = 15120, 0, validIntent.Context.GenesisHash, 0, validIntent.Context.GenesisHash
		okOut := w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&validIntent, 1), 0)
		assertImageEntryCleanCommit(t, w, okOut, ImageEntryDecisionFirstInstallV1, ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}, true)
		wOver := newImageEntryWorld(t, 0x35)
		preOver := wOver.snapshot(t)
		overIntent := imageEntryIntentFor(wOver.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		overIntent.Target.TipHeight = uint64(math.MaxUint32) + 1
		wOver.refuse(t, preOver, 1, imageEntryConfigFor(&overIntent, 1), 0, replayEntryRecovery, errImageBaseHeightDomain, "tip above u32max")
		maxIntent := imageEntryIntentFor(wOver.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		maxIntent.Target.TipHeight, maxIntent.Base.Height, maxIntent.Target.CumulativeChainwork = math.MaxUint32, 4294951920, [40]byte{35: 1}
		maxOut := wOver.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&maxIntent, 1), 0)
		assertImageEntryCleanCommit(t, wOver, maxOut, ImageEntryDecisionFirstInstallV1, ImageDestinationV1{DatabaseID: wOver.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}, true)
	})
	t.Run("retry_below_15120", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x36)
		carrierIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		imageEntrySeedPending(t, w, carrierIntent.Profile, carrierIntent.Profile, 5, logicalMDBXMust(carrierIntent.Encode()), nil)
		pre := w.snapshot(t)
		lowOuter := carrierIntent
		lowOuter.Target.TipHeight = 15119
		w.refuse(t, pre, 4, imageEntryConfigFor(&lowOuter, 4), 0, replayEntryRecovery, errImageEnvelopeInvalid, "tip 15119 retry")
		out, prot, rel, held := w.runView(t, 4, imageEntryConfigFor(&lowOuter, 4), 0)
		follow := w.run(t, t.Context(), &imageEntryView{version: 4}, imageEntryConfigFor(nil, 4), 0)
		assertImageEntryRefusal(t, out, prot, rel, held, 0, 0, replayEntryRecovery, errImageEnvelopeInvalid, "tip 15119 retry")
		assertImageEntryCleanCommit(t, w, follow, ImageEntryDecisionRetryV1, ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 5, TargetLagID: 6}, true)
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
				cfg := imageEntryOwnerConfig(&badOuter, 4, tc.own)
				out, prot, rel, held := w.runView(t, 4, cfg, 0)
				if !tc.rep && !tc.term {
					cp := testValidCheckpoint(intent, tc.status, tc.term, nil)
					w.checkRestart(t, imageEntryConfigFor(nil, 4), 4, pre, &cp)
				}
				assertImageEntryOldRefusal(t, w, pre, out, prot, rel, held, 0, 0, tc.wantRes, tc.wantErr, fmt.Sprintf("%s tip=%d", tc.name, tip))
			}
			followCfg := imageEntryOwnerConfig(&intent, 4, tc.rep)
			follow := w.run(t, context.Background(), &imageEntryView{version: 4}, followCfg, 0)
			_, present := w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s closed store", tc.name)
			wantFollowRes, wantFollowCP := replayEntryRecovery, tc.followDec == ImageEntryDecisionRestartReuseV1
			if wantFollowCP {
				wantFollowRes = ""
			}
			logicalMDBXAssert(t, follow.Decision == tc.followDec && follow.Result == wantFollowRes && follow.CanonicalTruth == "OLD" && follow.Truth == mdbx.CommitTruthOld && follow.Stage == mdbx.UpdateStagePrewrite && follow.Session == nil && (follow.Checkpoint != nil) == wantFollowCP && errors.Is(follow.Err, tc.followErr), "%s follow-up: %+v", tc.name, follow)
		}
		for _, tc := range []struct {
			name string
			rep  bool
			mut  func(*mdbx.TreeAuthorityV1)
		}{
			{"missing_first_install_carrier", false, func(env *mdbx.TreeAuthorityV1) { env.SourceIntent = nil }},
			{"replacement_role_mismatch", true, func(env *mdbx.TreeAuthorityV1) { (*imageorigin.Prefix)(env.Progress.Payload).SetWord(3, 9) }}, // the target LAG of the checkpoint
		} {
			w := newImageEntryWorld(t, 0x36)
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, tc.rep, imageEntryMode(tc.rep))
			cp := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil)
			env, decErr := mdbx.DecodeTreeAuthorityV1(logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, !tc.rep)))
			logicalMDBXAssert(t, decErr == nil, "decode base %s: %v", tc.name, decErr)
			tc.mut(&env)
			w.seedEnvelope(t, env)
			pre := w.snapshot(t)
			lowOuter := intent
			lowOuter.Target.TipHeight = 15119
			w.refuse(t, pre, 99, imageEntryConfigFor(&lowOuter, 4), 0, selectedSideIntegrity, errImageEnvelopeInvalid, tc.name)
			_, present := w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s closed store", tc.name)
		}
	})
}

func TestImageEntryLocalRefusalsAndLimits(t *testing.T) {
	t.Run("nil_arguments_typed_nil_view_and_precanceled_context", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x37)
		pre, view := w.snapshot(t), &imageEntryView{version: 1}
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		cfg := imageEntryConfigFor(&intent, 1)
		zeroCfg, overCfg := imageEntryConfigFor(&intent, 1), imageEntryConfigFor(&intent, 1)
		zeroCfg.Limits.MaxAuthorityBytes, overCfg.Limits.MaxAuthorityBytes = 0, mdbx.MaxMetadataBytes+1
		err := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			var nilCtx context.Context
			for _, out := range []ImageEntryOutcomeV1{
				EnterImageMDBX(nilCtx, w.store, acc, view, cfg), EnterImageMDBX(nilCtx, w.store, acc, view, zeroCfg),
				EnterImageMDBX(t.Context(), nil, acc, view, cfg), EnterImageMDBX(t.Context(), nil, acc, view, zeroCfg),
				EnterImageMDBX(t.Context(), w.store, nil, view, cfg), EnterImageMDBX(t.Context(), w.store, nil, view, zeroCfg),
				EnterImageMDBX(t.Context(), w.store, acc, nil, cfg), EnterImageMDBX(t.Context(), w.store, acc, nil, zeroCfg),
				EnterImageMDBX(t.Context(), w.store, acc, view, nil),
			} {
				logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideInvariant && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Checkpoint == nil && out.Session == nil && errors.Is(out.Err, errImageEntryInvalidArg), "nil arg: %+v", out)
			}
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
			for _, badCfg := range []*ImageEntryConfigV1{zeroCfg, overCfg} {
				limOut := EnterImageMDBX(cctx, w.store, acc, view, badCfg)
				logicalMDBXAssert(t, limOut.Decision == ImageEntryDecisionNoneV1 && limOut.Result == selectedSideCapacity && limOut.CanonicalTruth == "OLD" && limOut.Truth == mdbx.CommitTruthOld && limOut.Stage == mdbx.UpdateStagePrewrite && limOut.Checkpoint == nil && limOut.Session == nil && errors.Is(limOut.Err, errImageEntryInvalidLimits), "limit before cancel: %+v", limOut)
			}
			dctx, dcancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer dcancel()
			logicalMDBXAssert(t, acc.WithReservation(mdbx.LaneMaxBytes-mdbx.MaxMetadataBytes+1, func() error {
				cOut, dOut := EnterImageMDBX(cctx, w.store, acc, view, cfg), EnterImageMDBX(dctx, w.store, acc, view, cfg)
				logicalMDBXAssert(t, cOut.Decision == ImageEntryDecisionNoneV1 && cOut.Result == wantImageEntryCancellation && cOut.CanonicalTruth == "OLD" && cOut.Truth == mdbx.CommitTruthOld && cOut.Stage == mdbx.UpdateStagePrewrite && cOut.Checkpoint == nil && cOut.Session == nil && replaySameErr(cOut.Err, context.Canceled), "precanceled before capacity: %+v", cOut)
				logicalMDBXAssert(t, dOut.Decision == ImageEntryDecisionNoneV1 && dOut.Result == wantImageEntryCancellation && dOut.CanonicalTruth == "OLD" && dOut.Truth == mdbx.CommitTruthOld && dOut.Stage == mdbx.UpdateStagePrewrite && dOut.Checkpoint == nil && dOut.Session == nil && replaySameErr(dOut.Err, context.DeadlineExceeded), "preexpired before capacity: %+v", dOut)
				return nil
			}) == nil, "precanceled hold")
			prot, rel := view.counts()
			logicalMDBXAssert(t, prot == 0 && rel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "preflight refusals touched view (%d/%d) or store", prot, rel)
			return nil
		})
		logicalMDBXAssert(t, err == nil, "nil/cancel op: %v", err)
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
		wEmpty, wStable, wClosed := newImageEntryWorld(t, 0x38), imageEntryWithEnvelope(t, 0x38, rtStable()), newImageEntryWorld(t, 0x38)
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
		authIntent := imageEntryIntentFor(wEmpty.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		cp := initialImageCheckpoint(authIntent, ImageDestinationV1{DatabaseID: wEmpty.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4})
		exactAuth := uint64(len(logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, true))))
		for _, lim := range []uint64{1, exactAuth - 1} {
			cfg := imageEntryConfigFor(&authIntent, 1)
			cfg.Limits.MaxAuthorityBytes = lim
			wEmpty.refuse(t, preEmpty, 1, cfg, 1, selectedSideCapacity, errImageEntryAuthorityLimit, fmt.Sprintf("authority limit %d", lim))
		}
		exactCfg := imageEntryConfigFor(&authIntent, 1)
		exactCfg.Limits.MaxAuthorityBytes = exactAuth
		exactOut := wEmpty.run(t, context.Background(), &imageEntryView{version: 1}, exactCfg, 0)
		logicalMDBXAssert(t, exactOut.Decision == ImageEntryDecisionFirstInstallV1 && exactOut.Result == "" && exactOut.CanonicalTruth == "NEW" && exactOut.Err == nil && exactOut.Session != nil && exactOut.Session.IsValid(), "exact authority limit %d: %+v", exactAuth, exactOut)
		persisted := rtImageRow(t, &btWorld{s: wEmpty.store}, []byte{2})
		logicalMDBXAssert(t, uint64(len(persisted)) == exactAuth, "persisted 0x02 len=%d want %d", len(persisted), exactAuth)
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
		natOut, natProt, natRel, natHeld := w.runDrainOnProtect(t, context.Background(), 1, imageEntryConfigFor(&intent, 1))
		assertImageEntryOldRefusal(t, w, pre, natOut, natProt, natRel, natHeld, 1, 1, selectedSideCapacity, nil, "native_first_install_capacity")
		logicalMDBXAssert(t, mdbx.IsOperationReservationCapacity(natOut.Err), "native first-install non-capacity err: %v", natOut.Err)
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
		cfg, badLimit := imageEntryConfigFor(&intent, 1), imageEntryConfigFor(&intent, 1)
		badLimit.Limits.MaxAuthorityBytes = 0
		check := func(w *imageEntryWorld, pre [][]byte, acc *mdbx.OperationAccount, ctx context.Context, cfg *ImageEntryConfigV1, version uint64, result string, cause error, label string) {
			view := &imageEntryView{version: version}
			out := EnterImageMDBX(ctx, w.store, acc, view, cfg)
			p, r := view.counts()
			assertImageEntryOldRefusal(t, w, pre, out, p, r, view.held.Load(), 0, 0, result, cause, label)
			logicalMDBXAssert(t, !mdbx.IsOperationReservationCapacity(out.Err), "%s returned reservation capacity: %v", label, out.Err)
		}
		checkBad := func(label string, acc *mdbx.OperationAccount) {
			check(wEmpty, preEmpty, acc, bg, cfg, 1, selectedSideInvariant, errImageEntryInvalidArg, label+"/first_install_current")
			check(wEmpty, preEmpty, acc, bg, cfg, 9, selectedSideInvariant, errImageEntryInvalidArg, label+"/first_install_stale")
			check(wRestart, preRestart, acc, bg, cfg, 1, selectedSideInvariant, errImageEntryInvalidArg, label+"/restart_reuse")
			check(wEmpty, preEmpty, acc, bg, badLimit, 1, selectedSideInvariant, errImageEntryInvalidArg, label+"/bad_limit_order")
			check(wEmpty, preEmpty, acc, cctx, cfg, 1, selectedSideInvariant, errImageEntryInvalidArg, label+"/canceled_order")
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
		check(wEmpty, preEmpty, closedAcc, bg, cfg, 1, selectedSideInvariant, wantClosedErr, "closed lane account")
		check(wEmpty, preEmpty, closedAcc, bg, badLimit, 1, selectedSideCapacity, errImageEntryInvalidLimits, "closed lane bad limit")
	})
}

func seedImageRetry(t *testing.T, next uint64) *imageEntryWorld {
	w := newImageEntryWorld(t, 0x71)
	intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, 0)
	imageEntrySeedPendingState(t, w, intent.Profile, intent.Profile, 3, 4, 1, 13681, next, logicalMDBXMust(intent.Encode()), nil)
	return w
}

type imageLagDamage struct {
	name             string
	key, next, value []byte
}

func imageLagCases(t *testing.T) []imageLagDamage {
	pair, _ := readImageEntryActive(t, seedImageRetry(t, 7), 3, 4)
	work, duplicate := pair[1], pair[1]
	work.Endpoint.CumulativeChainwork, duplicate.Endpoint = testWork40(7), pair[0].Endpoint
	return []imageLagDamage{
		{"lag_size_309", btMeta(0x10, 4), btMeta(0x11, 4), mdbx.LogicalCounterValue(309, 1)},
		{"lag_work_7", btMeta(0x11, 4), btMeta(0x11, 7), logicalMDBXMust(work.Encode())},
		{"duplicate_endpoint", btMeta(0x11, 4), btMeta(0x11, 7), logicalMDBXMust(duplicate.Encode())},
	}
}

type imageCarrierCase struct {
	name    string
	carrier []byte
	result  string
	cause   error
}

func imageCarrierMismatches(db, foreign [32]byte) []imageCarrierCase {
	return []imageCarrierCase{
		{"replacement", logicalMDBXMust(imageEntryIntentFor(db, mdbx.StorageProfilePrunedV1, true, ImageReplacementEconomyV1).Encode()), selectedSideIntegrity, errImageEnvelopeInvalid},
		{"profile", logicalMDBXMust(imageEntryIntentFor(db, mdbx.StorageProfileArchiveV1, false, 0).Encode()), selectedSideIntegrity, errImageEnvelopeInvalid},
		{"foreign", logicalMDBXMust(imageEntryIntentFor(foreign, mdbx.StorageProfilePrunedV1, false, 0).Encode()), selectedSideIntegrity, errImageEntryDatabaseMismatch},
	}
}

func TestImageEntryIllegalPhasesRetryRefusalsAndIntegrity(t *testing.T) {
	for _, damage := range imageLagCases(t) {
		for _, tc := range []struct {
			name    string
			version uint64
			owner   bool
		}{{"stale", 9, false}, {"owner", 1, true}} {
			t.Run(damage.name+"/"+tc.name, func(t *testing.T) {
				w, cfg := seedImageRetry(t, 7), imageEntryOwnerConfig(nil, 1, tc.owner)
				row := btMutation(0, damage.key, damage.value)
				row.BeforePresent = true
				w.seedPair(t, row)
				pre := w.snapshot(t)
				out := w.refuse(t, pre, tc.version, cfg, 0, selectedSideIntegrity, errImageEnvelopeInvalid, damage.name)
				logicalMDBXAssert(t, replaySameErr(out.Err, errImageEnvelopeInvalid), "unexpected cause %v", out.Err)
			})
		}
	}
	t.Run("retry_exhausted_capacity_authority_and_outer_refusals", func(t *testing.T) {
		intent := imageEntryIntentFor(testHashByte(0x3a), mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		seed := func(tag byte, next uint64) *imageEntryWorld {
			w := newImageEntryWorld(t, tag)
			imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, intent.Profile, next, logicalMDBXMust(intent.Encode()), nil)
			return w
		}
		for _, next := range []uint64{math.MaxUint64 - 1, math.MaxUint64} {
			w := seed(0x3a, next)
			pre := w.snapshot(t)
			w.refuse(t, pre, 1, imageEntryConfigFor(nil, 1), 1, selectedSideInvariant, errImageEntrySeqExhausted, fmt.Sprintf("exhausted %d", next))
		}
		wSeq := seed(0x3a, math.MaxUint64-1)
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
			{"cancel_before_exhausted", wantImageEntryCancellation, 1, mdbx.MaxMetadataBytes, false, true, false, context.Canceled, 1},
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
		intent.DatabaseID = testHashByte(0x3b)
		later, diff := imageEntryLaterIntent(t, intent, 720, 0xf1, 0xf2), intent
		diff.Target.TipHash = testHashByte(0xf3)
		for _, tc := range []struct {
			name  string
			outer *ImageSourceIntentV1
			owner bool
			err   error
		}{
			{"retry_owner_absent", nil, true, errImageEntryOuterOwner},
			{"retry_owner_matching", &intent, true, errImageEntryOuterOwner},
			{"retry_later_target_outer", &later, false, errImageEnvelopeInvalid},
			{"retry_diff_tip_outer", &diff, false, errImageEnvelopeInvalid},
		} {
			w := seed(0x3b, 7)
			pre := w.snapshot(t)
			_, raw := readImageEntryActive(t, w, 1, 2)
			cfg := imageEntryOwnerConfig(tc.outer, 1, tc.owner)
			w.refuse(t, pre, 1, cfg, 0, replayEntryRecovery, tc.err, tc.name)
			out, p, r, h := w.runView(t, 1, cfg, 0)
			follow := w.run(t, t.Context(), &imageEntryView{version: 1}, imageEntryConfigFor(nil, 1), 0)
			assertImageEntryRefusal(t, out, p, r, h, 0, 0, replayEntryRecovery, tc.err, tc.name)
			assertImageEntryCleanCommit(t, w, follow, ImageEntryDecisionRetryV1, ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 7, TargetLagID: 8}, true)
			assertImageEntryRetryRows(t, w, 1, 2, raw, 7)
		}
		w := seed(0x3b, 7)
		pre := w.snapshot(t)
		smallAuth := imageEntryConfigFor(&intent, 1)
		smallAuth.Limits.MaxAuthorityBytes = 256
		w.refuse(t, pre, 1, smallAuth, 1, selectedSideCapacity, errImageEntryAuthorityLimit, "retry small authority")
		natCap, ncProt, ncRel, ncHeld := w.runDrainOnProtect(t, context.Background(), 1, imageEntryConfigFor(nil, 1))
		assertImageEntryOldRefusal(t, w, pre, natCap, ncProt, ncRel, ncHeld, 1, 1, selectedSideCapacity, nil, "native retry capacity")
		var ee *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(natCap.Err, &ee) && ee.Class == mdbx.EngineCapacity && ee.Code == -30417, "native retry capacity code: %v", natCap.Err)
		w.refuse(t, pre, 9, imageEntryConfigFor(nil, 1), 1, replayEntryStale, errImageEntryStaleView, "retry stale view")
		wExist := seed(0x3b, 5)
		wExist.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: btMeta(0x10, 5), AfterKind: mdbx.AfterLiteral, Literal: make([]byte, 16)})
		preExist := wExist.snapshot(t)
		existOut := wExist.refuse(t, preExist, 1, imageEntryConfigFor(nil, 1), 1, selectedSideInvariant, nil, "retry key exist")
		var existEE *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(existOut.Err, &existEE) && existEE.Class == mdbx.EngineStateMismatch && existEE.Operation == "update" && existEE.Code == -30799, "retry key exist code: %v", existOut.Err)
		_, wantFollowActiveRaw := readImageEntryActive(t, w, 1, 2)
		follow := w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(nil, 1), 0)
		wantDest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 7, TargetLagID: 8}
		assertImageEntryCleanCommit(t, w, follow, ImageEntryDecisionRetryV1, wantDest, true)
		gotEnv, _ := w.readAuthority(t)
		logicalMDBXAssert(t, gotEnv.Authority.NextGenerationID == 9, "follow-up retry next gen=%d want 9", gotEnv.Authority.NextGenerationID)
		assertImageEntryRetryRows(t, w, 1, 2, wantFollowActiveRaw, 7)
	})
	t.Run("illegal_phases_complete_and_corrupt_persisted_payloads", func(t *testing.T) {
		pend := mdbx.StorageProfilePrunedV1
		wNilCar := newImageEntryWorld(t, 0x3d)
		imageEntrySeedPending(t, wNilCar, pend, pend, 5, nil, nil)
		wGen := newImageEntryWorld(t, 0x3d)
		validFirst := imageEntryIntentFor(wGen.dbID, pend, false, ImageReplacementNoneV1)
		invalidVer := validFirst
		invalidVer.Version = 2
		repIntent := imageEntryIntentFor(wGen.dbID, pend, true, ImageReplacementEconomyV1)
		wGen.seedEnvelope(t, imageEntryGenReplayEnv(validFirst.Target))
		wOrd := imageEntryWithEnvelope(t, 0x3d, imageEntryOrdinaryEnv())
		wPruneNoCar := imageEntryWithEnvelope(t, 0x3d, imageEntryPruneRecoveryEnv(nil))
		for _, sc := range []struct {
			name    string
			w       *imageEntryWorld
			wantErr error
		}{{"none_recovery_no_carrier", wNilCar, errImageEntryMissingCarrier}, {"none_stable", imageEntryWithEnvelope(t, 0x3d, rtStable()), errImageEntryPhaseIllegal}, {"prune_gc_stable", imageEntryWithEnvelope(t, 0x3d, rtPrune()), errImageEntryPhaseIllegal}, {"prune_gc_recovery_no_carrier", wPruneNoCar, errImageEntryPhaseIllegal}, {"ordinary_apply", wOrd, errImageEntryPhaseIllegal}, {"replay_genesis", wGen, errImageEntryPhaseIllegal}} {
			pre := sc.w.snapshot(t)
			for _, outer := range []*ImageSourceIntentV1{nil, &validFirst, &invalidVer, &repIntent} {
				for _, owner := range []bool{false, true} {
					sc.w.refuse(t, pre, 1, imageEntryOwnerConfig(outer, 1, owner), 0, replayEntryRecovery, sc.wantErr, fmt.Sprintf("%s owner=%v", sc.name, owner))
				}
			}
			_, open := sc.w.readAuthority(t)
			logicalMDBXAssert(t, open, "%s closed store", sc.name)
		}
		wComp := newImageEntryWorld(t, 0x3d)
		compIntent := imageEntryIntentFor(wComp.dbID, pend, false, ImageReplacementNoneV1)
		wComp.seedCheckpoint(t, testValidCheckpoint(compIntent, mdbx.TreeProgressCompleteV1, true, nil), true)
		preComp := wComp.snapshot(t)
		compDiffTip := compIntent
		compDiffTip.Target.TipHash = testHashByte(0xe6)
		compDiffProf := imageEntryIntentFor(wComp.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		for _, outer := range []*ImageSourceIntentV1{&compIntent, nil, &compDiffTip, &compDiffProf} {
			wComp.refuse(t, preComp, 1, imageEntryConfigFor(outer, 1), 0, replayEntryRecovery, errImageEntryPhaseIllegal, "replay_complete")
		}
		badCPIntent := imageEntryIntentFor(testHashByte(0x3e), mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		wBadCP := imageEntryWithEnvelope(t, 0x3e, imageEntryCorruptCPEnv(badCPIntent.Profile, badCPIntent.Target, logicalMDBXMust(badCPIntent.Encode())))
		qZero := uint64(0)
		cp := testValidCheckpoint(badCPIntent, mdbx.TreeProgressPartialV1, false, &qZero)
		env, err := mdbx.DecodeTreeAuthorityV1(logicalMDBXMust(EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, true)))
		logicalMDBXAssert(t, err == nil, "decode checkpoint envelope: %v", err)
		env.SourceIntent = nil
		wNoCarReplay := imageEntryWithEnvelope(t, 0x3e, env)
		other := badCPIntent
		other.Target.TipHash = testHashByte(0x79)
		env.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: logicalMDBXMust(other.Encode())}
		wMismatchCarReplay := imageEntryWithEnvelope(t, 0x3e, env)
		foreign := func(db byte, rep bool) *imageEntryWorld {
			w := newImageEntryWorld(t, 0x3f)
			intent := imageEntryIntentFor(testHashByte(db), pend, rep, imageEntryMode(rep))
			w.seedCheckpoint(t, testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil), !rep)
			return w
		}
		wBadPruneCar := imageEntryWithEnvelope(t, 0x3e, imageEntryPruneRecoveryEnv([]byte{0xde, 0xad}))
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
			{"mismatched_carrier_wrong_owner", wMismatchCarReplay, &badCPIntent, true, errImageEnvelopeInvalid},
			{"foreign_db_first_install_cp", foreign(0xaa, false), nil, false, errImageEntryDatabaseMismatch},
			{"foreign_db_replacement_cp_nil_outer", foreign(0xac, true), nil, false, errImageEntryDatabaseMismatch},
			{"bad_prune_carrier_nil_outer", wBadPruneCar, nil, false, errImageEnvelopeInvalid},
			{"bad_prune_carrier_present_outer", wBadPruneCar, &lowOuter, true, errImageEnvelopeInvalid},
			{"bad_pending_carrier_nil_outer", wBadPendingCar, nil, false, errImageEnvelopeInvalid},
			{"bad_pending_carrier_present_outer", wBadPendingCar, &lowOuter, true, errImageEnvelopeInvalid},
		} {
			pre := tc.w.snapshot(t)
			tc.w.refuse(t, pre, 99, imageEntryOwnerConfig(tc.outer, 1, tc.owner), 0, selectedSideIntegrity, tc.wantErr, tc.name)
			_, present := tc.w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s closed store", tc.name)
		}
	})
	t.Run("persisted_carrier_field_mismatches", func(t *testing.T) {
		for _, tc := range imageCarrierMismatches(testHashByte(0x42), testHashByte(0xaa)) {
			logicalMDBXAssert(t, len(tc.carrier) == imageSourceIntentEncodedLen, "encode %s: len=%d", tc.name, len(tc.carrier))
			for _, pruneGC := range []bool{false, true} {
				w := newImageEntryWorld(t, 0x42)
				if pruneGC {
					w.seedEnvelope(t, imageEntryPruneRecoveryEnv(tc.carrier))
				} else {
					imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, 5, tc.carrier, nil)
				}
				pre := w.snapshot(t)
				w.refuse(t, pre, 99, imageEntryConfigFor(nil, 1), 0, tc.result, tc.cause, fmt.Sprintf("%s pruneGC=%v", tc.name, pruneGC))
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
				w.refuse(t, pre, 3, imageEntryOwnerConfig(tc.outer, 3, owner), 0, replayEntryRecovery, errImageEntryPhaseIllegal, fmt.Sprintf("prune_gc %s owner=%v", tc.name, owner))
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
		unlock := sync.OnceFunc(func() { close(release) })
		defer unlock()
		var wg sync.WaitGroup
		for i, w := range worlds {
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
			view := &imageEntryView{
				version: uint64(i + 1),
				onProt:  sync.OnceFunc(func() { entered <- struct{}{}; <-release }),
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
		go func() { wg.Wait(); close(done) }()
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
		finished := waitImageEntryDone(t, done, "concurrent workers after barrier release")
		logicalMDBXAssert(t, barrierErr == nil, "concurrent barrier phase: %v", barrierErr)
		logicalMDBXAssert(t, finished, "concurrent workers did not finish")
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
			{"current_release", wantImageEntryCancellation, 1, false, context.Canceled, 1},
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
		pend := mdbx.StorageProfilePrunedV1
		intent := imageEntryIntentFor(testHashByte(0x63), pend, false, ImageReplacementNoneV1)
		for _, tc := range []struct {
			name        string
			env         mdbx.TreeAuthorityV1
			wantBaseDec ImageEntryDecisionV1
			wantBaseRes string
			wantBaseErr error
		}{
			{"empty_missing_intent", mdbx.TreeAuthorityV1{}, 0, replayEntryRecovery, errImageEntryMissingIntent},
			{"none_stable", rtStable(), 0, replayEntryRecovery, errImageEntryPhaseIllegal},
			{"prune_gc_without_carrier", rtPrune(), 0, replayEntryRecovery, errImageEntryPhaseIllegal},
			{"replay_genesis_source", imageEntryGenReplayEnv(intent.Target), 0, replayEntryRecovery, errImageEntryPhaseIllegal},
			{"ordinary_apply", imageEntryOrdinaryEnv(), 0, replayEntryRecovery, errImageEntryPhaseIllegal},
			{"empty_valid_first_install", mdbx.TreeAuthorityV1{}, ImageEntryDecisionFirstInstallV1, "", nil},
			{"replay_image_corrupt_checkpoint", imageEntryCorruptCPEnv(pend, intent.Target, logicalMDBXMust(intent.Encode())), 0, selectedSideIntegrity, errImageCodecTruncated},
			{"replay_image_matching_restart", mdbx.TreeAuthorityV1{}, ImageEntryDecisionRestartReuseV1, "", nil},
			{"none_recovery_corrupt_carrier", mdbx.TreeAuthorityV1{}, 0, selectedSideIntegrity, errImageEnvelopeInvalid},
			{"prune_gc_corrupt_carrier", imageEntryPruneRecoveryEnv([]byte{0xde, 0xad}), 0, selectedSideIntegrity, errImageEnvelopeInvalid},
			{"none_recovery_no_carrier", mdbx.TreeAuthorityV1{}, 0, replayEntryRecovery, errImageEntryMissingCarrier},
		} {
			t.Run(tc.name, func(t *testing.T) {
				w := newImageEntryWorld(t, 0x63)
				cfg := imageEntryConfigFor(nil, 1)
				seeded := true
				switch tc.name {
				case "empty_missing_intent":
					seeded = false
				case "empty_valid_first_install":
					seeded, cfg.OuterIntent = false, &intent
				case "replay_image_matching_restart":
					cfg.OuterIntent = &intent
					logicalMDBXAssert(t, w.run(t, t.Context(), &imageEntryView{version: 1}, cfg, 0).Decision == ImageEntryDecisionFirstInstallV1, "seed restart")
				case "none_recovery_corrupt_carrier":
					imageEntrySeedPending(t, w, pend, pend, 5, []byte{0xba, 0xad}, nil)
				case "none_recovery_no_carrier":
					imageEntrySeedPending(t, w, pend, pend, 5, nil, nil)
				default:
					w.seedEnvelope(t, tc.env)
				}
				pre := w.snapshot(t)
				for _, wantErr := range []error{context.Canceled, context.DeadlineExceeded} {
					tctx, trigger := newImageEntryTriggerCtx(t.Context(), wantErr)
					canCtx, canView := &imageEntryCancelAfterPreflightCtx{Context: tctx, cancel: trigger}, &imageEntryView{version: 1}
					canOut := w.run(t, canCtx, canView, cfg, 0)
					cProt, cRel := canView.counts()
					assertImageEntryOldRefusal(t, w, pre, canOut, cProt, cRel, canView.held.Load(), 0, 0, wantImageEntryCancellation, wantErr, tc.name+" canceled")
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
		w.refuse(t, pre, 1, cfg, 1, selectedSideCapacity, errImageEntryAuthorityLimit, "authority limit baseline")
		for _, wantErr := range []error{context.Canceled, context.DeadlineExceeded} {
			tctx, trigger := newImageEntryTriggerCtx(t.Context(), wantErr)
			canView := &imageEntryView{version: 1, onProt: trigger}
			gctx := &imageEntryGuardCtx{Context: tctx, held: &canView.held}
			canOut := w.run(t, gctx, canView, cfg, 0)
			cProt, cRel := canView.counts()
			assertImageEntryOldRefusal(t, w, pre, canOut, cProt, cRel, canView.held.Load(), 1, 1, wantImageEntryCancellation, wantErr, "cancel before authority limit")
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
		unlock := sync.OnceFunc(func() { close(release) })
		cleanup := claimCleanup()
		go func() {
			defer close(cleaned)
			<-holderDone
			<-contenderDone
			<-mainDone
			cleanup()
		}()
		spawned := false
		defer func() {
			unlock()
			if !spawned {
				close(contenderDone)
			}
			close(mainDone)
			waitImageEntryDone(t, cleaned, "contention store cleanup")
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
		spawned = true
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
			t.Fatal("contender did not fail fast with storage_concurrency")
		}
		logicalMDBXAssert(t, waitImageEntryDone(t, contenderDone, "contender exit"), "contender did not exit")
		unlock()
		logicalMDBXAssert(t, waitImageEntryDone(t, holderDone, "parked holder exit"), "holder did not exit")
		prot, rel := view.counts()
		snap := w.snapshot(t)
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
			{"joined_capacity_and_io", selectedSideCapacity, recCall, errors.Join(capErr, ioErr)},
			{"joined_capacity_and_integrity", selectedSideIntegrity, recCall, errors.Join(capErr, intErr)},
			{"joined_capacity_and_invariant", selectedSideInvariant, recCall, errors.Join(capErr, invErr)},
			{"joined_capacity_and_invalid_input", selectedSideInvariant, recCall, errors.Join(capErr, invInputErr)},
			{"wrapped_capacity_non_match", selectedSideInvariant, recCall, fmt.Errorf("wrapped: %w", capErr)},
		} {
			proj := projectImageEntryOutcome(ImageEntryOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite, Err: tc.err}, tc.call, nil, context.Background())
			logicalMDBXAssert(t, proj.Result == tc.want && proj.CanonicalTruth == "OLD" && proj.Decision == ImageEntryDecisionNoneV1 && proj.Session == nil && proj.Checkpoint == nil && replaySameErr(proj.Err, tc.err), "%s: got %+v want %q", tc.name, proj, tc.want)
		}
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
			got := projectImageEntryOutcome(ImageEntryOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: tc.stage, Err: tc.err}, recCall, nil, context.Background())
			logicalMDBXAssert(t, got.Result == want && got.CanonicalTruth == "OLD" && got.Decision == ImageEntryDecisionNoneV1 && got.Truth == mdbx.CommitTruthOld && got.Stage == tc.stage && got.Session == nil && got.Checkpoint == nil && replaySameErr(got.Err, tc.err), "%s: got %+v want %q", tc.name, got, want)
		}
		for _, truth := range []mdbx.CommitTruth{mdbx.CommitTruthNew, mdbx.CommitTruthUnknown} {
			for _, err := range []error{recCall.sentinel, capErr, errors.Join(capErr, ioErr), &mdbx.CommitError{Cause: ioErr, ReadbackCause: capErr}} {
				got := projectImageEntryOutcome(ImageEntryOutcomeV1{Truth: truth, Stage: mdbx.UpdateStagePrewrite, Err: err}, recCall, nil, context.Background())
				logicalMDBXAssert(t, got.Decision == ImageEntryDecisionNoneV1 && got.Result == selectedSideInvariant && got.Result == ProjectReplayWholeTargetConversionMDBX(truth, mdbx.UpdateStagePrewrite, err).Result && got.CanonicalTruth == "OLD" && got.Truth == truth && got.Stage == mdbx.UpdateStagePrewrite && got.Checkpoint == nil && got.Session == nil && replaySameErr(got.Err, err), "prewrite non-old truth %v err %v: %+v", truth, err, got)
			}
		}
		f2, err := mdbx.Create(filepath.Join(t.TempDir(), "format2"), mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492})
		t.Cleanup(func() { _ = f2.Close() })
		logicalMDBXAssert(t, err == nil, "create format2: %v", err)
		intent := imageEntryIntentFor(testHashByte(0x70), mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		w := &imageEntryWorld{store: f2, owner: capOwner}
		out, p, r, h := w.runView(t, 1, imageEntryConfigFor(&intent, 1), 0)
		assertImageEntryRefusal(t, out, p, r, h, 0, 0, selectedSideInvariant, nil, "format2")
		var ee *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(out.Err, &ee) && ee.Class == mdbx.EngineStateMismatch, "format2 refusal class: %v", out.Err)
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
		}{{"first_install", false, 6}, {"retry", true, 1}} {
			w := newImageEntryWorld(t, 0x78)
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
			cfg := imageEntryConfigFor(&intent, 7)
			if tc.retry {
				imageEntrySeedPending(t, w, intent.Profile, intent.Profile, 7, logicalMDBXMust(intent.Encode()), nil)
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
	return "(" + types.ExprString(fn.Recv.List[0].Type) + ")." + fn.Name.Name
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
		for n := range ast.Preorder(decl) {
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
		}
		byFn[name] = h
	}
	logicalMDBXAssert(t, total.arrow == 1 && len(arrowSels) == 1 && arrowSels[0] == "ctxDone" && byFn["(*imageEntryCall).canceled"].arrow == 1 && hasDefault, "channel receives: total=%d sels=%v byFn=%+v default=%v", total.arrow, arrowSels, byFn["(*imageEntryCall).canceled"], hasDefault)
	logicalMDBXAssert(t, total.done == 1 && byFn["EnterImageMDBX"].done == 1, "Done calls: total=%d enter=%d", total.done, byFn["EnterImageMDBX"].done)
	logicalMDBXAssert(t, total.cancel == 2 && cancelIdents == 3 && byFn["(*imageEntryCall).plan"].cancel == 1 && byFn["(*imageEntryCall).acquireProtect"].cancel == 1, "canceled calls: total=%d idents=%d plan=%d acq=%d", total.cancel, cancelIdents, byFn["(*imageEntryCall).plan"].cancel, byFn["(*imageEntryCall).acquireProtect"].cancel)
	logicalMDBXAssert(t, total.err == 2 && byFn["imageEntryPreflight"].err == 1 && byFn["projectImageEntrySentinel"].err == 1, "Err calls: total=%d pre=%d sent=%d", total.err, byFn["imageEntryPreflight"].err, byFn["projectImageEntrySentinel"].err)
	stmtCallIdx := func(stmts []ast.Stmt, target string) int {
		for i, s := range stmts {
			for n := range ast.Preorder(s) {
				if call, ok := n.(*ast.CallExpr); ok && imageEntryASTCallName(call) == target {
					return i
				}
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
	for name, hits := range byFn {
		switch name {
		case "EnterImageMDBX", "imageEntryPreflight", "(*imageEntryCall).canceled", "(*imageEntryCall).plan", "(*imageEntryCall).acquireProtect", "projectImageEntrySentinel":
			continue
		}
		logicalMDBXAssert(t, hits == (pollHits{}), "unexpected cancellation access in %s: %+v", name, hits)
	}
}
