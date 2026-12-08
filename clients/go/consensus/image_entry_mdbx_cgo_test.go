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
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/2tbmz9y2xt-lang/rubin-protocol/clients/go/internal/mdbx"
)

type imageEntryView struct {
	mu       sync.Mutex
	version  uint64
	nilRel   bool
	versions []uint64
	releases int
	held     atomic.Bool
	onProt   func()
}

func (v *imageEntryView) Inventory148V1(uint64) HeaderCandidateInventory148V1 {
	return HeaderCandidateInventory148V1{Status: HeaderCandidateCompleteV1, Version: v.VersionV1()}
}

func (v *imageEntryView) VersionV1() uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.version
}

func (v *imageEntryView) Header148V1([32]byte, *[148]byte) bool { return false }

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
	var once sync.Once
	return cur, func() {
		once.Do(func() {
			v.held.Store(false)
			v.mu.Lock()
			v.releases++
			v.mu.Unlock()
		})
	}
}

func (v *imageEntryView) counts() (int, int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.versions), v.releases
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

type imageEntryWorld struct {
	path  string
	cfg   mdbx.ConfigV1
	dbID  [32]byte
	store *mdbx.Store
	owner *mdbx.OperationReservationOwner
}

func newImageEntryWorld(t *testing.T, dbTag byte) *imageEntryWorld {
	t.Helper()
	w := &imageEntryWorld{
		path: filepath.Join(t.TempDir(), "image-tree"),
		cfg:  mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492},
		dbID: testHashByte(dbTag),
	}
	var err error
	w.store, err = mdbx.CreateTreeV1(w.path, w.cfg, w.dbID)
	logicalMDBXAssert(t, err == nil, "CreateTreeV1 failed: %v", err)
	t.Cleanup(func() { _ = w.store.Close() })
	w.owner, err = mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
	logicalMDBXAssert(t, err == nil, "NewOperationReservationOwner failed: %v", err)
	return w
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

func imageEntryLimitsDefault() ImageEntryLimitsV1 {
	return ImageEntryLimitsV1{
		MaxEntries:             1_000_000,
		MaxLogicalBytes:        1 << 30,
		MaxChunkPayloadBytes:   8 << 20,
		MaxScratchBytes:        mdbx.LaneMaxBytes,
		MaxAuthorityBytes:      mdbx.MaxMetadataBytes,
		MaxAggregateBytes:      mdbx.MinReservationLimit,
		MaxArchiveHistoryBytes: 1 << 30,
	}
}

func imageEntryIntentFor(dbID [32]byte, profile mdbx.StorageProfileV1, replacement bool, mode ImageReplacementModeV1) ImageSourceIntentV1 {
	intent := testValidImageSourceIntent(profile, replacement, mode)
	intent.DatabaseID = dbID
	return intent
}

func imageEntryConfigFor(intent *ImageSourceIntentV1, active mdbx.StorageProfileV1, version uint64) *ImageEntryConfigV1 {
	return &ImageEntryConfigV1{
		OuterIntent:         intent,
		ActiveProfile:       active,
		ExpectedViewVersion: version,
		Limits:              imageEntryLimitsDefault(),
	}
}

func imageEntrySeedPending(t *testing.T, w *imageEntryWorld, active mdbx.StorageProfileV1, pending mdbx.StorageProfileV1, nextGen uint64, carrier []byte, excl *mdbx.InvalidBranchV1) {
	t.Helper()
	p := pending
	env := mdbx.TreeAuthorityV1{
		Authority: mdbx.StorageAuthorityV1{
			Version: 1, ActiveProfile: active, ActiveGenerationID: 1, NextGenerationID: nextGen,
			Phase: mdbx.StoragePhaseNoneV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1,
			PendingTargetProfile: &p, ExcludedInvalidBranch: excl,
		},
		LagGenerationID: 2,
	}
	if carrier != nil {
		env.SourceIntent = &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: carrier}
	}
	lit, err := env.Encode()
	logicalMDBXAssert(t, err == nil, "pending encode: %v", err)
	root, rErr := (mdbx.RootBindingV1{
		DatabaseID: w.dbID, CommitmentVersion: 1, RootDigest: sha3.Sum256([]byte(canonicalUTXOEmptyDomain)),
		Assurance: mdbx.TreeAssuranceV1{Kind: mdbx.TreeAssuranceFullHistoryV1},
	}).Encode()
	logicalMDBXAssert(t, rErr == nil, "binding encode: %v", rErr)
	meta := mdbx.TreeSchemaV1DBIs()[0]
	w.seedPair(t,
		mdbx.Mutation{DBI: meta, Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: lit},
		mdbx.Mutation{DBI: meta, Key: btMeta(0x10, 1), AfterKind: mdbx.AfterLiteral, Literal: make([]byte, 16)},
		mdbx.Mutation{DBI: meta, Key: btMeta(0x10, 2), AfterKind: mdbx.AfterLiteral, Literal: make([]byte, 16)},
		mdbx.Mutation{DBI: meta, Key: btMeta(0x11, 1), AfterKind: mdbx.AfterLiteral, Literal: root},
		mdbx.Mutation{DBI: meta, Key: btMeta(0x11, 2), AfterKind: mdbx.AfterLiteral, Literal: root},
	)
}

func imageEntrySeedPruneGC(t *testing.T, dbTag byte) (*imageEntryWorld, ImageSourceIntentV1) {
	t.Helper()
	w := newImageEntryWorld(t, dbTag)
	intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
	first := w.run(t, context.Background(), &imageEntryView{version: 3}, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 3), 0)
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

func assertImageFirstInstallRows(t *testing.T, w *imageEntryWorld, intent ImageSourceIntentV1, active mdbx.StorageProfileV1) {
	t.Helper()
	env, _ := w.readAuthority(t)
	logicalMDBXAssert(t, env.Authority.ActiveProfile == active && env.Authority.ActiveGenerationID == 1 && env.LagGenerationID == 2 && env.Authority.Replay.TargetGenerationID == 3 && env.TargetLagGenerationID == 4 && env.Authority.NextGenerationID == 5, "first-install roles: %+v", env)
	meta := mdbx.TreeSchemaV1DBIs()[0]
	zero16 := make([]byte, 16)
	err := w.store.View(func(r *mdbx.Reader) error {
		for _, g := range []uint64{1, 2, 3, 4} {
			val, ok, gErr := r.Get(meta, btMeta(0x10, g))
			logicalMDBXAssert(t, gErr == nil && ok && bytes.Equal(val, zero16), "counter %d: ok=%v err=%v", g, ok, gErr)
		}
		for _, g := range []uint64{1, 2} {
			rb, ok, rErr := r.ReadTreeRootBindingV1(g)
			logicalMDBXAssert(t, rErr == nil && ok && rb.DatabaseID == w.dbID && rb.ChainID == intent.Context.ChainID && rb.GenesisHash == intent.Context.GenesisHash && rb.Endpoint.Kind == mdbx.TreeEndpointPreGenesisV1 && rb.Assurance.Kind == mdbx.TreeAssuranceFullHistoryV1, "active binding %d: %+v %v", g, rb, rErr)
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
		active  mdbx.StorageProfileV1
		wantQ   bool
	}{
		{"pruned_profile", mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, false},
		{"archive_profile", mdbx.StorageProfileArchiveV1, mdbx.StorageProfileArchiveV1, true},
		{"pruned_active_archive_target", mdbx.StorageProfileArchiveV1, mdbx.StorageProfilePrunedV1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newImageEntryWorld(t, 0x31)
			intent := imageEntryIntentFor(w.dbID, tc.profile, false, ImageReplacementNoneV1)
			view := &imageEntryView{version: 7}
			gctx := &imageEntryGuardCtx{Context: context.Background(), held: &view.held}
			out := w.run(t, gctx, view, imageEntryConfigFor(&intent, tc.active, 7), 0)
			dest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}
			assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionFirstInstallV1, dest, true)
			assertImageFirstInstallRows(t, w, intent, tc.active)
			logicalMDBXAssert(t, (out.Checkpoint.ArchiveBodyCount != nil) == tc.wantQ, "ArchiveBodyCount presence mismatch")
			if tc.wantQ {
				logicalMDBXAssert(t, *out.Checkpoint.ArchiveBodyCount == 0, "ARCHIVE initial q=%d want 0", *out.Checkpoint.ArchiveBodyCount)
			}
			prot, rel := view.counts()
			logicalMDBXAssert(t, prot == 1 && rel == 1 && !gctx.errUnderHold.Load(), "ProtectV1 counts=(%d,%d) errUnderHold=%v", prot, rel, gctx.errUnderHold.Load())
		})
	}
}

func TestImageEntryRestartReuseAndPostDrainRetry(t *testing.T) {
	t.Run("restart_reuse_preserves_ids_and_withholds_session", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x32)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		view := &imageEntryView{version: 11}
		first := w.run(t, context.Background(), view, imageEntryConfigFor(&intent, mdbx.StorageProfileArchiveV1, 11), 0)
		logicalMDBXAssert(t, first.Session != nil, "initial session nil")
		pre := w.snapshot(t)
		w.reopen(t)
		logicalMDBXAssert(t, errors.Is(first.Session.MatchesLineage(w.store, *first.Checkpoint), errImageSessionInvalid), "old session matched reopened store")
		for _, outer := range []*ImageSourceIntentV1{&intent, nil} {
			ownerCfg := imageEntryConfigFor(outer, mdbx.StorageProfilePrunedV1, 99)
			ownerCfg.HasOuterOwner = true
			ownerView := &imageEntryView{version: 99}
			ownerOut := w.run(t, context.Background(), ownerView, ownerCfg, 0)
			oProt, oRel := ownerView.counts()
			logicalMDBXAssert(t, ownerOut.Decision == ImageEntryDecisionNoneV1 && ownerOut.Result == replayEntryRecovery && errors.Is(ownerOut.Err, errImageEntryOuterOwner) && ownerOut.CanonicalTruth == "OLD" && ownerOut.Session == nil && oProt == 0 && oRel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "first-install restart outer owner: %+v (%d/%d)", ownerOut, oProt, oRel)
			rView := &imageEntryView{version: 99}
			resumed := w.run(t, context.Background(), rView, imageEntryConfigFor(outer, mdbx.StorageProfilePrunedV1, 99), 0)
			logicalMDBXAssert(t, resumed.Decision == ImageEntryDecisionRestartReuseV1 && resumed.Result == "" && resumed.CanonicalTruth == "OLD" && resumed.Truth == mdbx.CommitTruthOld && resumed.Stage == mdbx.UpdateStagePrewrite && resumed.Err == nil, "restart outcome: %+v", resumed)
			logicalMDBXAssert(t, resumed.Session == nil && resumed.Checkpoint != nil && reflect.DeepEqual(*resumed.Checkpoint, *first.Checkpoint), "restart session/checkpoint: %+v", resumed)
			prot, rel := rView.counts()
			logicalMDBXAssert(t, prot == 0 && rel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "restart modified view or store: prot=%d rel=%d", prot, rel)
		}
		// Restart with conflicting outer intent returns canonical integrity while leaving Store open.
		badOuter := intent
		badOuter.Target.TipHash = testHashByte(0xe2)
		confOut := w.run(t, context.Background(), &imageEntryView{version: 99}, imageEntryConfigFor(&badOuter, mdbx.StorageProfilePrunedV1, 99), 0)
		logicalMDBXAssert(t, confOut.Decision == ImageEntryDecisionNoneV1 && confOut.Result == selectedSideIntegrity && errors.Is(confOut.Err, errImageEnvelopeInvalid) && confOut.CanonicalTruth == "OLD" && confOut.Session == nil && reflect.DeepEqual(pre, w.snapshot(t)), "restart conflict: %+v", confOut)
	})

	t.Run("undrained_conversion_refused_then_post_drain_retry_allocates_next_pair", func(t *testing.T) {
		w, intent := imageEntrySeedPruneGC(t, 0x33)
		view := &imageEntryView{version: 3}
		preUndrained := w.snapshot(t)
		undrained := w.run(t, context.Background(), view, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 3), 0)
		logicalMDBXAssert(t, undrained.Decision == ImageEntryDecisionNoneV1 && undrained.Result == replayEntryRecovery && errors.Is(undrained.Err, errImageEntryPhaseIllegal) && undrained.CanonicalTruth == "OLD" && undrained.Session == nil && reflect.DeepEqual(preUndrained, w.snapshot(t)), "undrained PRUNE_GC refused: %+v", undrained)

		// Legal post-drain NONE/RECOVERY_REQUIRED stores at NextGenerationID 5, 7, and MaxUint64-2.
		carrier, cErr := intent.Encode()
		logicalMDBXAssert(t, cErr == nil, "encode carrier: %v", cErr)
		excl := &mdbx.InvalidBranchV1{FirstInvalidHeight: 9, FirstInvalidBlockHash: testHashByte(0xab), ExactConsensusError: []byte("BLOCK_ERR_POW_INVALID")}
		for _, tc := range []struct {
			nextGen uint64
			outer   *ImageSourceIntentV1
		}{
			{5, &intent},
			{7, nil},
			{math.MaxUint64 - 2, nil},
		} {
			rw := newImageEntryWorld(t, 0x33)
			imageEntrySeedPending(t, rw, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, tc.nextGen, carrier, excl)
			rView := &imageEntryView{version: 5}
			out := rw.run(t, context.Background(), rView, imageEntryConfigFor(tc.outer, mdbx.StorageProfileArchiveV1, 5), 0)
			wantDest := ImageDestinationV1{DatabaseID: rw.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: tc.nextGen, TargetLagID: tc.nextGen + 1}
			assertImageEntryCleanCommit(t, rw, out, ImageEntryDecisionRetryV1, wantDest, true)
			gotEnv, _ := rw.readAuthority(t)
			logicalMDBXAssert(t, gotEnv.Authority.ActiveProfile == mdbx.StorageProfilePrunedV1 && gotEnv.Authority.NextGenerationID == tc.nextGen+2 && gotEnv.Authority.ExcludedInvalidBranch != nil && gotEnv.Authority.ExcludedInvalidBranch.FirstInvalidHeight == 9, "retry preserved authority: %+v", gotEnv)
			meta := mdbx.TreeSchemaV1DBIs()[0]
			zero16 := make([]byte, 16)
			vErr := rw.store.View(func(r *mdbx.Reader) error {
				for _, g := range []uint64{tc.nextGen, tc.nextGen + 1} {
					val, ok, gErr := r.Get(meta, btMeta(0x10, g))
					logicalMDBXAssert(t, gErr == nil && ok && bytes.Equal(val, zero16), "retry counter %d: %v %v", g, ok, gErr)
				}
				return nil
			})
			logicalMDBXAssert(t, vErr == nil, "retry counter view: %v", vErr)
		}
	})
}

func TestImageEntryReplacementWithoutCarrier(t *testing.T) {
	for _, mode := range []ImageReplacementModeV1{ImageReplacementEconomyV1, ImageReplacementRetainedOldV1} {
		w := newImageEntryWorld(t, 0x34)
		preEmpty := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, true, mode)
		noOwnerView := &imageEntryView{version: 2}
		noOwnerOut := w.run(t, context.Background(), noOwnerView, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 2), 0)
		noOwnerProt, noOwnerRel := noOwnerView.counts()
		logicalMDBXAssert(t, noOwnerOut.Decision == ImageEntryDecisionNoneV1 && noOwnerOut.Result == replayEntryRecovery && errors.Is(noOwnerOut.Err, errImageEntryMissingOuterOwner) && noOwnerOut.CanonicalTruth == "OLD" && noOwnerOut.Truth == mdbx.CommitTruthOld && noOwnerOut.Stage == mdbx.UpdateStagePrewrite && noOwnerOut.Session == nil && noOwnerProt == 0 && noOwnerRel == 0 && reflect.DeepEqual(preEmpty, w.snapshot(t)), "replacement first-install without outer owner mode=%d: %+v (%d/%d)", mode, noOwnerOut, noOwnerProt, noOwnerRel)
		cfg := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 2)
		cfg.HasOuterOwner = true
		view := &imageEntryView{version: 2}
		out := w.run(t, context.Background(), view, cfg, 0)
		dest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}
		assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionFirstInstallV1, dest, false)
		logicalMDBXAssert(t, out.Checkpoint.OriginalSourceIntent.Replacement && out.Checkpoint.OriginalSourceIntent.ReplacementMode == mode, "replacement mode lost: %+v", out.Checkpoint.OriginalSourceIntent)
		pre := w.snapshot(t)
		w.reopen(t)
		noOwnerRestartView := &imageEntryView{version: 2}
		noOwnerRestart := w.run(t, context.Background(), noOwnerRestartView, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 2), 0)
		noOwnerRProt, noOwnerRRel := noOwnerRestartView.counts()
		logicalMDBXAssert(t, noOwnerRestart.Decision == ImageEntryDecisionNoneV1 && noOwnerRestart.Result == replayEntryRecovery && errors.Is(noOwnerRestart.Err, errImageEntryMissingOuterOwner) && noOwnerRestart.CanonicalTruth == "OLD" && noOwnerRestart.Truth == mdbx.CommitTruthOld && noOwnerRestart.Stage == mdbx.UpdateStagePrewrite && noOwnerRestart.Session == nil && noOwnerRProt == 0 && noOwnerRRel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "replacement restart without outer owner mode=%d: %+v (%d/%d)", mode, noOwnerRestart, noOwnerRProt, noOwnerRRel)
		resumed := w.run(t, context.Background(), &imageEntryView{version: 2}, cfg, 0)
		logicalMDBXAssert(t, resumed.Decision == ImageEntryDecisionRestartReuseV1 && resumed.Session == nil && resumed.Err == nil && reflect.DeepEqual(pre, w.snapshot(t)), "replacement restart: %+v", resumed)
		missingOuter := w.run(t, context.Background(), &imageEntryView{version: 2}, imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 2), 0)
		logicalMDBXAssert(t, missingOuter.Decision == ImageEntryDecisionNoneV1 && missingOuter.Result == replayEntryRecovery && errors.Is(missingOuter.Err, errImageIntentInvalid) && missingOuter.CanonicalTruth == "OLD" && missingOuter.Session == nil && reflect.DeepEqual(pre, w.snapshot(t)), "replacement missing outer: %+v", missingOuter)
	}
}

func TestImageEntryTipBelowMinimumBase(t *testing.T) {
	t.Run("first_install_below_15120", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x35)
		pre := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		intent.Target.TipHeight, intent.Base.Height = 15119, 0
		view := &imageEntryView{version: 1}
		out := w.run(t, context.Background(), view, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), 0)
		prot, _ := view.counts()
		logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == replayEntryRecovery && errors.Is(out.Err, errImageBaseHeightDomain) && out.CanonicalTruth == "OLD" && out.Session == nil && prot == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "tip 15119 first-install: %+v prot=%d", out, prot)
		// Store remains open and accepts H=15120 and H=MaxUint32 boundaries.
		validIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		validIntent.Target.TipHeight, validIntent.Base.Height, validIntent.Base.BlockHash, validIntent.Context.PinHeight, validIntent.Context.PinBlockHash = 15120, 0, validIntent.Context.GenesisHash, 0, validIntent.Context.GenesisHash
		okOut := w.run(t, context.Background(), view, imageEntryConfigFor(&validIntent, mdbx.StorageProfilePrunedV1, 1), 0)
		logicalMDBXAssert(t, okOut.Decision == ImageEntryDecisionFirstInstallV1 && okOut.Session != nil, "followup 15120 failed: %+v", okOut)
		wOver := newImageEntryWorld(t, 0x35)
		overIntent := imageEntryIntentFor(wOver.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		overIntent.Target.TipHeight = uint64(math.MaxUint32) + 1
		overOut := wOver.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&overIntent, mdbx.StorageProfilePrunedV1, 1), 0)
		logicalMDBXAssert(t, overOut.Result == replayEntryRecovery && errors.Is(overOut.Err, errImageBaseHeightDomain) && overOut.CanonicalTruth == "OLD" && overOut.Session == nil, "tip above u32max: %+v", overOut)
		maxIntent := imageEntryIntentFor(wOver.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		maxIntent.Target.TipHeight, maxIntent.Base.Height = math.MaxUint32, 4294951920
		maxOut := wOver.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&maxIntent, mdbx.StorageProfilePrunedV1, 1), 0)
		logicalMDBXAssert(t, maxOut.Decision == ImageEntryDecisionFirstInstallV1 && maxOut.Session != nil, "tip u32max failed: %+v", maxOut)
	})

	t.Run("retry_below_15120", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x36)
		carrierIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		carrier, _ := carrierIntent.Encode()
		imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, 5, carrier, nil)
		pre := w.snapshot(t)
		lowOuter := carrierIntent
		lowOuter.Target.TipHeight = 15119
		view := &imageEntryView{version: 4}
		out := w.run(t, context.Background(), view, imageEntryConfigFor(&lowOuter, mdbx.StorageProfilePrunedV1, 4), 0)
		prot, _ := view.counts()
		logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == replayEntryRecovery && errors.Is(out.Err, errImageBaseHeightDomain) && out.CanonicalTruth == "OLD" && out.Session == nil && prot == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "tip 15119 retry: %+v", out)
	})

	t.Run("replay_outer_domain_and_persisted_integrity_precedence", func(t *testing.T) {
		seedReplay := func(dbTag byte, rep bool, status mdbx.TreeProgressKindV1, term bool) (*imageEntryWorld, ImageSourceIntentV1) {
			w := newImageEntryWorld(t, dbTag)
			mode := ImageReplacementNoneV1
			if rep {
				mode = ImageReplacementEconomyV1
			}
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, rep, mode)
			cp := testValidCheckpoint(intent, status, term, nil)
			auth, err := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, !rep)
			logicalMDBXAssert(t, err == nil, "encode replay fixture: %v", err)
			w.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: auth})
			return w, intent
		}
		for _, tc := range []struct {
			name      string
			rep       bool
			status    mdbx.TreeProgressKindV1
			term      bool
			followDec ImageEntryDecisionV1
			followErr error
		}{
			{"first_install_partial", false, mdbx.TreeProgressPartialV1, false, ImageEntryDecisionRestartReuseV1, nil},
			{"replacement_partial", true, mdbx.TreeProgressPartialV1, false, ImageEntryDecisionRestartReuseV1, nil},
			{"first_install_complete", false, mdbx.TreeProgressCompleteV1, true, ImageEntryDecisionNoneV1, errImageEntryPhaseIllegal},
			{"replacement_complete", true, mdbx.TreeProgressCompleteV1, true, ImageEntryDecisionNoneV1, errImageEntryPhaseIllegal},
		} {
			w, intent := seedReplay(0x36, tc.rep, tc.status, tc.term)
			pre := w.snapshot(t)
			for _, tip := range []uint64{15119, uint64(math.MaxUint32) + 1} {
				badOuter := intent
				badOuter.Target.TipHeight = tip
				view := &imageEntryView{version: 4}
				out := w.run(t, context.Background(), view, imageEntryConfigFor(&badOuter, mdbx.StorageProfilePrunedV1, 4), 0)
				prot, rel := view.counts()
				logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == replayEntryRecovery && errors.Is(out.Err, errImageBaseHeightDomain) && out.CanonicalTruth == "OLD" && out.Session == nil && prot == 0 && rel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "%s tip=%d: %+v (%d/%d)", tc.name, tip, out, prot, rel)
			}
			_, present := w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s closed store", tc.name)
			followCfg := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 4)
			followCfg.HasOuterOwner = tc.rep
			follow := w.run(t, context.Background(), &imageEntryView{version: 4}, followCfg, 0)
			logicalMDBXAssert(t, follow.Decision == tc.followDec && errors.Is(follow.Err, tc.followErr), "%s follow-up: %+v", tc.name, follow)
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
			mode := ImageReplacementNoneV1
			if tc.rep {
				mode = ImageReplacementEconomyV1
			}
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, tc.rep, mode)
			cp := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil)
			auth, err := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, !tc.rep)
			logicalMDBXAssert(t, err == nil, "encode base %s: %v", tc.name, err)
			env, decErr := mdbx.DecodeTreeAuthorityV1(auth)
			logicalMDBXAssert(t, decErr == nil, "decode base %s: %v", tc.name, decErr)
			tc.mut(&env)
			lit, err := env.Encode()
			logicalMDBXAssert(t, err == nil, "encode %s: %v", tc.name, err)
			w.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: lit})
			pre := w.snapshot(t)
			lowOuter := intent
			lowOuter.Target.TipHeight = 15119
			view := &imageEntryView{version: 4}
			out := w.run(t, context.Background(), view, imageEntryConfigFor(&lowOuter, mdbx.StorageProfilePrunedV1, 4), 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideIntegrity && errors.Is(out.Err, errImageEnvelopeInvalid) && out.CanonicalTruth == "OLD" && out.Session == nil && prot == 0 && rel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "%s: %+v (%d/%d)", tc.name, out, prot, rel)
			_, present := w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s closed store", tc.name)
		}
	})
}

func TestImageEntryLocalRefusalsAndLimits(t *testing.T) {
	t.Run("nil_arguments_and_precanceled_context", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x37)
		view := &imageEntryView{version: 1}
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		cfg := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1)
		err := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			var nilCtx context.Context
			for _, out := range []ImageEntryOutcomeV1{
				EnterImageMDBX(nilCtx, w.store, acc, view, cfg),
				EnterImageMDBX(t.Context(), nil, acc, view, cfg),
				EnterImageMDBX(t.Context(), w.store, nil, view, cfg),
				EnterImageMDBX(t.Context(), w.store, acc, nil, cfg),
				EnterImageMDBX(t.Context(), w.store, acc, view, nil),
			} {
				logicalMDBXAssert(t, out.Result == selectedSideInvariant && out.CanonicalTruth == "OLD" && out.Session == nil && errors.Is(out.Err, errImageEntryInvalidArg), "nil arg: %+v", out)
			}
			// Pre-canceled context precedes local limits and reservation capacity refusal.
			cctx, cancel := context.WithCancel(t.Context())
			cancel()
			zeroCfg := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1)
			zeroCfg.Limits = ImageEntryLimitsV1{}
			cOut := EnterImageMDBX(cctx, w.store, acc, view, zeroCfg)
			logicalMDBXAssert(t, cOut.Result == imageEntryCanceledResult && cOut.CanonicalTruth == "OLD" && errors.Is(cOut.Err, context.Canceled), "precanceled: %+v", cOut)
			return nil
		})
		logicalMDBXAssert(t, err == nil, "nil/cancel op: %v", err)
	})

	t.Run("local_limits_individual_bounds", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x38)
		overInt := uint64(math.MaxInt) + 1
		for _, tc := range []struct {
			name    string
			profile mdbx.StorageProfileV1
			mut     func(*ImageEntryLimitsV1)
		}{
			{"zero_entries", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxEntries = 0 }},
			{"over_entries", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxEntries = overInt }},
			{"zero_logical", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxLogicalBytes = 0 }},
			{"over_logical", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxLogicalBytes = overInt }},
			{"zero_chunk", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxChunkPayloadBytes = 0 }},
			{"over_chunk", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxChunkPayloadBytes = overInt }},
			{"low_scratch", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxScratchBytes = ImageEntryMinScratchBytesV1 - 1 }},
			{"over_scratch", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxScratchBytes = mdbx.LaneMaxBytes + 1 }},
			{"zero_authority", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxAuthorityBytes = 0 }},
			{"over_authority", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxAuthorityBytes = mdbx.MaxMetadataBytes + 1 }},
			{"low_aggregate", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxAggregateBytes = mdbx.MinReservationLimit - 1 }},
			{"over_aggregate", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxAggregateBytes = overInt }},
			{"over_archive_history", mdbx.StorageProfilePrunedV1, func(l *ImageEntryLimitsV1) { l.MaxArchiveHistoryBytes = overInt }},
			{"zero_archive_history_for_archive", mdbx.StorageProfileArchiveV1, func(l *ImageEntryLimitsV1) { l.MaxArchiveHistoryBytes = 0 }},
		} {
			intent := imageEntryIntentFor(w.dbID, tc.profile, false, ImageReplacementNoneV1)
			cfg := imageEntryConfigFor(&intent, tc.profile, 1)
			tc.mut(&cfg.Limits)
			view := &imageEntryView{version: 1}
			out := w.run(t, context.Background(), view, cfg, 0)
			prot, _ := view.counts()
			logicalMDBXAssert(t, out.Result == selectedSideCapacity && out.CanonicalTruth == "OLD" && out.Session == nil && errors.Is(out.Err, errImageEntryInvalidLimits) && prot == 0, "limit %s: %+v", tc.name, out)
		}
		// Zero MaxArchiveHistoryBytes is legal for PRUNED and rejected for ARCHIVE retry/restart with nil outer intent.
		prunedIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		prunedCfg := imageEntryConfigFor(&prunedIntent, mdbx.StorageProfilePrunedV1, 1)
		prunedCfg.Limits.MaxArchiveHistoryBytes = 0
		logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 1}, prunedCfg, 0).Decision == ImageEntryDecisionFirstInstallV1, "pruned zero archive limit")
	})

	t.Run("local_limits_inclusive_bounds_and_exact_authority_limit", func(t *testing.T) {
		// Exact inclusive limit boundaries and MaxAuthorityBytes equality proceed (RUBIN_MEMPOOL_POLICY.md Section 6.4.1.8).
		wAuth := newImageEntryWorld(t, 0x38)
		authIntent := imageEntryIntentFor(wAuth.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		cp := initialImageCheckpoint(authIntent, ImageDestinationV1{DatabaseID: wAuth.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4})
		authBytes, err := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, true)
		logicalMDBXAssert(t, err == nil, "encode exact authority: %v", err)
		exactAuth := uint64(len(authBytes))
		preAuth := wAuth.snapshot(t)
		for _, lim := range []uint64{1, exactAuth - 1} {
			cfg := imageEntryConfigFor(&authIntent, mdbx.StorageProfilePrunedV1, 1)
			cfg.Limits.MaxAuthorityBytes = lim
			view := &imageEntryView{version: 1}
			out := wAuth.run(t, context.Background(), view, cfg, 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideCapacity && errors.Is(out.Err, errImageEntryAuthorityLimit) && out.CanonicalTruth == "OLD" && out.Session == nil && prot == 1 && rel == 1 && !view.held.Load() && reflect.DeepEqual(preAuth, wAuth.snapshot(t)), "authority limit %d: %+v (%d/%d)", lim, out, prot, rel)
		}
		exactCfg := imageEntryConfigFor(&authIntent, mdbx.StorageProfilePrunedV1, 1)
		exactCfg.Limits.MaxAuthorityBytes = exactAuth
		exactOut := wAuth.run(t, context.Background(), &imageEntryView{version: 1}, exactCfg, 0)
		logicalMDBXAssert(t, exactOut.Decision == ImageEntryDecisionFirstInstallV1 && exactOut.Result == "" && exactOut.CanonicalTruth == "NEW" && exactOut.Err == nil && exactOut.Session != nil && exactOut.Session.IsValid(), "exact authority limit %d: %+v", exactAuth, exactOut)
		vErr := wAuth.store.View(func(r *mdbx.Reader) error {
			raw, ok, gErr := r.Get(mdbx.TreeSchemaV1DBIs()[0], []byte{2})
			logicalMDBXAssert(t, gErr == nil && ok && uint64(len(raw)) == exactAuth, "persisted 0x02 len=%d want %d (ok=%v err=%v)", len(raw), exactAuth, ok, gErr)
			return nil
		})
		logicalMDBXAssert(t, vErr == nil, "exact authority view: %v", vErr)

		maxI := uint64(math.MaxInt)
		for _, tc := range []struct {
			name    string
			profile mdbx.StorageProfileV1
			limits  ImageEntryLimitsV1
		}{
			{"pruned_min_bounds", mdbx.StorageProfilePrunedV1, ImageEntryLimitsV1{MaxEntries: 1, MaxLogicalBytes: 1, MaxChunkPayloadBytes: 1, MaxScratchBytes: ImageEntryMinScratchBytesV1, MaxAuthorityBytes: exactAuth, MaxAggregateBytes: mdbx.MinReservationLimit, MaxArchiveHistoryBytes: 0}},
			{"archive_min_bounds", mdbx.StorageProfileArchiveV1, ImageEntryLimitsV1{MaxEntries: 1, MaxLogicalBytes: 1, MaxChunkPayloadBytes: 1, MaxScratchBytes: ImageEntryMinScratchBytesV1, MaxAuthorityBytes: mdbx.MaxMetadataBytes, MaxAggregateBytes: mdbx.MinReservationLimit, MaxArchiveHistoryBytes: 1}},
			{"archive_max_bounds", mdbx.StorageProfileArchiveV1, ImageEntryLimitsV1{MaxEntries: maxI, MaxLogicalBytes: maxI, MaxChunkPayloadBytes: maxI, MaxScratchBytes: mdbx.LaneMaxBytes, MaxAuthorityBytes: mdbx.MaxMetadataBytes, MaxAggregateBytes: maxI, MaxArchiveHistoryBytes: maxI}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wb := newImageEntryWorld(t, 0x38)
				bIntent := imageEntryIntentFor(wb.dbID, tc.profile, false, ImageReplacementNoneV1)
				bCfg := imageEntryConfigFor(&bIntent, tc.profile, 1)
				bCfg.Limits = tc.limits
				bOut := wb.run(t, context.Background(), &imageEntryView{version: 1}, bCfg, 0)
				logicalMDBXAssert(t, bOut.Decision == ImageEntryDecisionFirstInstallV1 && bOut.Result == "" && bOut.CanonicalTruth == "NEW" && bOut.Err == nil && bOut.Session != nil && bOut.Session.IsValid(), "%s: %+v", tc.name, bOut)
			})
		}
	})

	t.Run("preflight_limits_precede_reservation_phase_and_closed_store", func(t *testing.T) {
		wEmpty, wStable, wClosed := newImageEntryWorld(t, 0x38), newImageEntryWorld(t, 0x38), newImageEntryWorld(t, 0x38)
		stableLit, err := rtStable().Encode()
		logicalMDBXAssert(t, err == nil, "encode stable: %v", err)
		wStable.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: stableLit})
		logicalMDBXAssert(t, wClosed.store.Close() == nil, "close store")
		preEmpty, preStable := wEmpty.snapshot(t), wStable.snapshot(t)
		for _, lim := range []struct {
			name string
			mut  func(*ImageEntryLimitsV1)
		}{
			{"zero_entries", func(l *ImageEntryLimitsV1) { l.MaxEntries = 0 }},
			{"over_archive_history", func(l *ImageEntryLimitsV1) { l.MaxArchiveHistoryBytes = uint64(math.MaxInt) + 1 }},
		} {
			for _, sc := range []struct {
				name string
				w    *imageEntryWorld
				hold uint64
				pre  [][]byte
			}{
				{"exhausted_reservation", wEmpty, mdbx.LaneMaxBytes, preEmpty},
				{"illegal_stable_phase", wStable, 0, preStable},
				{"closed_store", wClosed, 0, nil},
			} {
				intent := imageEntryIntentFor(sc.w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
				cfg := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1)
				lim.mut(&cfg.Limits)
				view := &imageEntryView{version: 1}
				out := sc.w.run(t, context.Background(), view, cfg, sc.hold)
				prot, rel := view.counts()
				logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideCapacity && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil && errors.Is(out.Err, errImageEntryInvalidLimits) && !mdbx.IsOperationReservationCapacity(out.Err) && prot == 0 && rel == 0, "%s/%s: %+v (%d/%d)", lim.name, sc.name, out, prot, rel)
				if sc.pre != nil {
					logicalMDBXAssert(t, reflect.DeepEqual(sc.pre, sc.w.snapshot(t)), "%s/%s mutated store", lim.name, sc.name)
				}
			}
		}
		_, present := wStable.readAuthority(t)
		logicalMDBXAssert(t, present, "stable store closed after limit refusal")
		okIntent := imageEntryIntentFor(wEmpty.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		logicalMDBXAssert(t, wEmpty.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&okIntent, mdbx.StorageProfilePrunedV1, 1), 0).Decision == ImageEntryDecisionFirstInstallV1, "empty store follow-up failed")
	})

	t.Run("first_install_input_view_authority_and_capacity_refusals", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x39)
		pre := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		badCtxIntent := intent
		badCtxIntent.Context.CommitmentVersion = 2
		badDBIntent := intent
		badDBIntent.DatabaseID = testHashByte(0x99)
		for _, tc := range []struct {
			name    string
			cfg     *ImageEntryConfigV1
			view    *imageEntryView
			hold    uint64
			want    string
			wantErr error
		}{
			{"missing_outer_intent", imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1}, 0, replayEntryRecovery, errImageEntryMissingIntent},
			{"existing_outer_owner", &ImageEntryConfigV1{OuterIntent: &intent, ActiveProfile: mdbx.StorageProfilePrunedV1, HasOuterOwner: true, ExpectedViewVersion: 1, Limits: imageEntryLimitsDefault()}, &imageEntryView{version: 1}, 0, replayEntryRecovery, errImageEntryOuterOwner},
			{"bad_active_profile", imageEntryConfigFor(&intent, 9, 1), &imageEntryView{version: 1}, 0, replayEntryRecovery, errImageEntryProfile},
			{"bad_context_intent", imageEntryConfigFor(&badCtxIntent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1}, 0, replayEntryRecovery, errImageIntentInvalid},
			{"database_mismatch", imageEntryConfigFor(&badDBIntent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1}, 0, replayEntryRecovery, errImageEntryDatabaseMismatch},
			{"stale_view", imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 2}, 0, replayEntryStale, errImageEntryStaleView},
			{"nil_release", imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1, nilRel: true}, 0, selectedSideInvariant, errImageEntryNilRelease},
			{"small_authority_limit", func() *ImageEntryConfigV1 {
				c := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1)
				c.Limits.MaxAuthorityBytes = 256
				return c
			}(), &imageEntryView{version: 1}, 0, selectedSideCapacity, errImageEntryAuthorityLimit},
			{"caller_capacity", imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1}, mdbx.LaneMaxBytes - ImageEntryMinScratchBytesV1 + 1, selectedSideCapacity, nil},
			{"native_first_install_capacity", imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1}, mdbx.LaneMaxBytes - ImageEntryMinScratchBytesV1, selectedSideCapacity, nil},
		} {
			out := w.run(t, context.Background(), tc.view, tc.cfg, tc.hold)
			errOK := mdbx.IsOperationReservationCapacity(out.Err)
			if tc.wantErr != nil {
				errOK = errors.Is(out.Err, tc.wantErr)
			}
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == tc.want && errOK && out.CanonicalTruth == "OLD" && out.Session == nil, "case %s: %+v want %s (%v)", tc.name, out, tc.want, tc.wantErr)
			logicalMDBXAssert(t, !tc.view.held.Load() && reflect.DeepEqual(pre, w.snapshot(t)), "case %s leaked guard or mutated store", tc.name)
		}
		// Closed account, TreeOperation account, and closed Store return invariant refusal.
		var closedAcc *mdbx.OperationAccount
		_ = w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error { closedAcc = acc; return nil })
		closedOut := EnterImageMDBX(context.Background(), w.store, closedAcc, &imageEntryView{version: 1}, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1))
		logicalMDBXAssert(t, closedOut.Result == selectedSideInvariant && closedOut.CanonicalTruth == "OLD", "closed account: %+v", closedOut)
		_ = w.owner.WithOperation(mdbx.TreeOperation, func(acc *mdbx.OperationAccount) error {
			tOut := EnterImageMDBX(context.Background(), w.store, acc, &imageEntryView{version: 1}, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1))
			logicalMDBXAssert(t, tOut.Result == selectedSideInvariant && tOut.CanonicalTruth == "OLD", "tree op account: %+v", tOut)
			return nil
		})
		wClosed := newImageEntryWorld(t, 0x39)
		logicalMDBXAssert(t, wClosed.store.Close() == nil, "close store")
		closedStoreOut := wClosed.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), 0)
		logicalMDBXAssert(t, closedStoreOut.Result == selectedSideInvariant && closedStoreOut.CanonicalTruth == "OLD" && closedStoreOut.Session == nil, "closed store: %+v", closedStoreOut)
		// Store remains open and commits cleanly after earlier refusals.
		logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), 0).Decision == ImageEntryDecisionFirstInstallV1, "store stayed open")
	})
}

func TestImageEntryIllegalPhasesRetryRefusalsAndIntegrity(t *testing.T) {
	t.Run("retry_exhausted_capacity_authority_and_nil_carrier", func(t *testing.T) {
		for _, nextGen := range []uint64{math.MaxUint64 - 1, math.MaxUint64} {
			w := newImageEntryWorld(t, 0x3a)
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
			carrier, _ := intent.Encode()
			imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, nextGen, carrier, nil)
			pre := w.snapshot(t)
			view := &imageEntryView{version: 1}
			out := w.run(t, context.Background(), view, imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1), 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Result == selectedSideInvariant && out.CanonicalTruth == "OLD" && errors.Is(out.Err, errImageEntrySeqExhausted) && prot == 1 && rel == 1 && !view.held.Load() && reflect.DeepEqual(pre, w.snapshot(t)), "exhausted %d: %+v (%d/%d)", nextGen, out, prot, rel)
		}
		// ProtectV1 stale/nil/cancel precede sequence exhaustion; sequence exhaustion precedes MaxAuthorityBytes and native retry capacity.
		wSeq := newImageEntryWorld(t, 0x3a)
		seqIntent := imageEntryIntentFor(wSeq.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		seqCarrier, _ := seqIntent.Encode()
		imageEntrySeedPending(t, wSeq, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, math.MaxUint64-1, seqCarrier, nil)
		preSeq := wSeq.snapshot(t)
		for _, tc := range []struct {
			name    string
			view    *imageEntryView
			maxAuth uint64
			hold    uint64
			wantRes string
			wantErr error
			wantRel int
		}{
			{"stale_before_exhausted", &imageEntryView{version: 9}, mdbx.MaxMetadataBytes, 0, replayEntryStale, errImageEntryStaleView, 1},
			{"nil_release_before_exhausted", &imageEntryView{version: 1, nilRel: true}, mdbx.MaxMetadataBytes, 0, selectedSideInvariant, errImageEntryNilRelease, 0},
			{"exhausted_before_authority_limit", &imageEntryView{version: 1}, 256, 0, selectedSideInvariant, errImageEntrySeqExhausted, 1},
			{"exhausted_before_native_capacity", &imageEntryView{version: 1}, mdbx.MaxMetadataBytes, mdbx.LaneMaxBytes - ImageEntryMinScratchBytesV1, selectedSideInvariant, errImageEntrySeqExhausted, 1},
		} {
			cfg := imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1)
			cfg.Limits.MaxAuthorityBytes = tc.maxAuth
			out := wSeq.run(t, context.Background(), tc.view, cfg, tc.hold)
			prot, rel := tc.view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == tc.wantRes && errors.Is(out.Err, tc.wantErr) && out.CanonicalTruth == "OLD" && out.Session == nil && prot == 1 && rel == tc.wantRel && !tc.view.held.Load() && reflect.DeepEqual(preSeq, wSeq.snapshot(t)), "%s: %+v (%d/%d)", tc.name, out, prot, rel)
		}
		seqCtx, seqCancel := context.WithCancel(t.Context())
		defer seqCancel()
		seqCanView := &imageEntryView{version: 1, onProt: seqCancel}
		seqGuardCtx := &imageEntryGuardCtx{Context: seqCtx, held: &seqCanView.held}
		seqCanOut := wSeq.run(t, seqGuardCtx, seqCanView, imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1), 0)
		seqCanProt, seqCanRel := seqCanView.counts()
		logicalMDBXAssert(t, seqCanOut.Decision == ImageEntryDecisionNoneV1 && seqCanOut.Result == imageEntryCanceledResult && errors.Is(seqCanOut.Err, context.Canceled) && seqCanOut.CanonicalTruth == "OLD" && seqCanOut.Session == nil && seqCanProt == 1 && seqCanRel == 1 && !seqCanView.held.Load() && !seqGuardCtx.errUnderHold.Load() && reflect.DeepEqual(preSeq, wSeq.snapshot(t)), "cancel_before_exhausted: %+v (%d/%d)", seqCanOut, seqCanProt, seqCanRel)
		_, seqPresent := wSeq.readAuthority(t)
		logicalMDBXAssert(t, seqPresent, "seq store closed after refusals")
		w := newImageEntryWorld(t, 0x3b)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		carrier, _ := intent.Encode()
		imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, 5, carrier, nil)
		pre := w.snapshot(t)
		// ARCHIVE carrier with zero MaxArchiveHistoryBytes when outer intent is nil.
		zeroArch := imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1)
		zeroArch.Limits.MaxArchiveHistoryBytes = 0
		zeroArchView := &imageEntryView{version: 1}
		zeroArchOut := w.run(t, context.Background(), zeroArchView, zeroArch, 0)
		zeroArchProt, _ := zeroArchView.counts()
		logicalMDBXAssert(t, zeroArchOut.Result == selectedSideCapacity && zeroArchOut.CanonicalTruth == "OLD" && errors.Is(zeroArchOut.Err, errImageEntryInvalidLimits) && zeroArchProt == 0, "retry zero archive limit: %+v prot=%d", zeroArchOut, zeroArchProt)
		// Outer intent conflicting with retained carrier yields canonical integrity with Store OPEN.
		conflict := intent
		conflict.Target.TipHash = testHashByte(0xf1)
		confOut := w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&conflict, mdbx.StorageProfileArchiveV1, 1), 0)
		logicalMDBXAssert(t, confOut.Result == selectedSideIntegrity && errors.Is(confOut.Err, errImageEnvelopeInvalid) && confOut.CanonicalTruth == "OLD", "retry carrier conflict: %+v", confOut)
		// Small MaxAuthorityBytes on retry releases ProtectV1 and refuses storage_capacity.
		smallAuth := imageEntryConfigFor(&intent, mdbx.StorageProfileArchiveV1, 1)
		smallAuth.Limits.MaxAuthorityBytes = 256
		smallView := &imageEntryView{version: 1}
		smallOut := w.run(t, context.Background(), smallView, smallAuth, 0)
		logicalMDBXAssert(t, smallOut.Result == selectedSideCapacity && errors.Is(smallOut.Err, errImageEntryAuthorityLimit) && !smallView.held.Load(), "retry small authority limit: %+v", smallOut)
		// Native retry capacity refusal (-30417) classifies as storage_capacity and leaves Store OPEN.
		natCap := w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1), mdbx.LaneMaxBytes-ImageEntryMinScratchBytesV1)
		logicalMDBXAssert(t, natCap.Result == selectedSideCapacity && natCap.CanonicalTruth == "OLD" && reflect.DeepEqual(pre, w.snapshot(t)), "native retry capacity: %+v", natCap)
		var ee *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(natCap.Err, &ee) && ee.Class == mdbx.EngineCapacity && ee.Code == -30417, "native retry capacity code: %v", natCap.Err)
		// Retry with stale view fails cleanly, then retries cleanly on same Store.
		staleOut := w.run(t, context.Background(), &imageEntryView{version: 9}, imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1), 0)
		logicalMDBXAssert(t, staleOut.Result == replayEntryStale && errors.Is(staleOut.Err, errImageEntryStaleView), "retry stale view: %+v", staleOut)
		// Unexpected presence on target counter key (-30799) stays invariant, not storage_capacity.
		wExist := newImageEntryWorld(t, 0x3b)
		imageEntrySeedPending(t, wExist, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, 5, carrier, nil)
		wExist.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: btMeta(0x10, 5), AfterKind: mdbx.AfterLiteral, Literal: make([]byte, 16)})
		existOut := wExist.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1), 0)
		logicalMDBXAssert(t, existOut.Result == selectedSideInvariant && existOut.CanonicalTruth == "OLD", "retry key exist: %+v", existOut)
		logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1), 0).Decision == ImageEntryDecisionRetryV1, "store still open after retry refusals")
	})

	t.Run("illegal_phases_and_corrupt_persisted_payloads", func(t *testing.T) {
		// NONE/RECOVERY_REQUIRED with nil SourceIntent carrier refused (with nil, first-install, and replacement outer intents).
		wNilCar := newImageEntryWorld(t, 0x3c)
		imageEntrySeedPending(t, wNilCar, mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, 5, nil, nil)
		preNil := wNilCar.snapshot(t)
		firstIntentNil := imageEntryIntentFor(wNilCar.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		repIntent := imageEntryIntentFor(wNilCar.dbID, mdbx.StorageProfilePrunedV1, true, ImageReplacementEconomyV1)
		for _, outer := range []*ImageSourceIntentV1{nil, &firstIntentNil, &repIntent} {
			out := wNilCar.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(outer, mdbx.StorageProfilePrunedV1, 1), 0)
			logicalMDBXAssert(t, out.Result == replayEntryRecovery && errors.Is(out.Err, errImageEntryMissingCarrier) && out.CanonicalTruth == "OLD" && reflect.DeepEqual(preNil, wNilCar.snapshot(t)), "nil carrier pending: %+v", out)
		}
		// Illegal phases: NONE/STABLE, PRUNE_GC/STABLE, ORDINARY_APPLY, REPLAY/GENESIS_REPLAY, REPLAY/IMAGE/COMPLETE.
		wStable := newImageEntryWorld(t, 0x3d)
		seedEnvelope := func(w *imageEntryWorld, env mdbx.TreeAuthorityV1) {
			lit, err := env.Encode()
			logicalMDBXAssert(t, err == nil, "encode illegal phase: %v", err)
			w.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: lit})
		}
		seedEnvelope(wStable, rtStable())
		wPruneStable := newImageEntryWorld(t, 0x3d)
		seedEnvelope(wPruneStable, rtPrune())
		wOrd := newImageEntryWorld(t, 0x3d)
		p1, p2 := mdbx.AuthorityPointV1{Height: 1, BlockHash: testHashByte(0xd1)}, mdbx.AuthorityPointV1{Height: 2, BlockHash: testHashByte(0xd2)}
		seedEnvelope(wOrd, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: mdbx.StorageProfileArchiveV1, ActiveGenerationID: 1, NextGenerationID: 4, Phase: mdbx.StoragePhaseOrdinaryApplyV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Ordinary: &mdbx.OrdinaryApplyV1{Stage: mdbx.OrdinaryStageConnectV1, Target: p2, NewSuffix: []mdbx.AuthorityPointV1{p1, p2}, CapturedSelectedSide: &mdbx.SelectedSideV1{GenerationID: 3, TipHeight: 2, TipHash: p2.BlockHash, CumulativeChainwork: testWork40(1), RowCount: 2, LogicalBytes: 2}}}, LagGenerationID: 2})
		wGen := newImageEntryWorld(t, 0x3d)
		genIntent := imageEntryIntentFor(wGen.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		seedEnvelope(wGen, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: mdbx.StorageProfilePrunedV1, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &mdbx.ReplayV1{TargetProfile: mdbx.StorageProfilePrunedV1, TargetGenerationID: 3, Target: genIntent.Target, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorPreGenesisV1}}}, LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceGenesisReplayV1})
		wComp := newImageEntryWorld(t, 0x3d)
		compIntent := imageEntryIntentFor(wComp.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		compCP := testValidCheckpoint(compIntent, mdbx.TreeProgressCompleteV1, true, nil)
		compAuth, cErr := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(compCP), compCP, true)
		logicalMDBXAssert(t, cErr == nil, "encode complete: %v", cErr)
		wComp.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: compAuth})
		for _, w := range []*imageEntryWorld{wStable, wPruneStable, wOrd, wGen, wComp} {
			pre := w.snapshot(t)
			out := w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&genIntent, mdbx.StorageProfilePrunedV1, 1), 0)
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == replayEntryRecovery && errors.Is(out.Err, errImageEntryPhaseIllegal) && out.CanonicalTruth == "OLD" && out.Session == nil && reflect.DeepEqual(pre, w.snapshot(t)), "illegal phase: %+v", out)
		}
		// Corrupt checkpoint, missing first-install carrier, foreign DB in checkpoint, corrupt carrier in PRUNE_GC/NONE, and zero ARCHIVE limit on restart.
		wBadCP := newImageEntryWorld(t, 0x3e)
		badCPIntent := imageEntryIntentFor(wBadCP.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		badCar, _ := badCPIntent.Encode()
		seedEnvelope(wBadCP, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: mdbx.StorageProfileArchiveV1, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &mdbx.ReplayV1{TargetProfile: mdbx.StorageProfileArchiveV1, TargetGenerationID: 3, Target: badCPIntent.Target}}, LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceImageV1, Progress: mdbx.TreeProgressV1{Kind: mdbx.TreeProgressPartialV1, Payload: []byte{0xff, 0x01}}, SourceIntent: &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: badCar}})
		wNoCarReplay := newImageEntryWorld(t, 0x3e)
		qZero := uint64(0)
		noCarCP := testValidCheckpoint(badCPIntent, mdbx.TreeProgressPartialV1, false, &qZero)
		noCarEnv, _ := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(noCarCP), noCarCP, true)
		decNoCar, _ := mdbx.DecodeTreeAuthorityV1(noCarEnv)
		decNoCar.SourceIntent = nil
		seedEnvelope(wNoCarReplay, decNoCar)
		wForeignCP := newImageEntryWorld(t, 0x3f)
		forIntent := imageEntryIntentFor(testHashByte(0xaa), mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		forCP := testValidCheckpoint(forIntent, mdbx.TreeProgressPartialV1, false, nil)
		forEnv, _ := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(forCP), forCP, true)
		wForeignCP.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: forEnv})
		wBadPruneCar := newImageEntryWorld(t, 0x3e)
		pendP := mdbx.StorageProfilePrunedV1
		seedEnvelope(wBadPruneCar, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pendP, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, PendingTargetProfile: &pendP, Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 3}}}}, LagGenerationID: 2, SourceIntent: &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: []byte{0xde, 0xad}}})
		wBadPendingCar := newImageEntryWorld(t, 0x3e)
		imageEntrySeedPending(t, wBadPendingCar, mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, 5, []byte{0xba, 0xad}, nil)
		for _, tc := range []struct {
			w       *imageEntryWorld
			wantErr error
		}{
			{wBadCP, errImageCodecTruncated},
			{wNoCarReplay, errImageEnvelopeInvalid},
			{wForeignCP, errImageEntryDatabaseMismatch},
			{wBadPruneCar, errImageEnvelopeInvalid},
			{wBadPendingCar, errImageEnvelopeInvalid},
		} {
			pre := tc.w.snapshot(t)
			out := tc.w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 1), 0)
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideIntegrity && out.CanonicalTruth == "OLD" && out.Session == nil && errors.Is(out.Err, tc.wantErr) && reflect.DeepEqual(pre, tc.w.snapshot(t)), "corrupt persisted: %+v want %v", out, tc.wantErr)
			// Pure planner refusal leaves Store OPEN.
			_, present := tc.w.readAuthority(t)
			logicalMDBXAssert(t, present, "store closed after pure planner integrity refusal")
		}
		// Persisted carrier and intent integrity precede low-tip outer refusal on PRUNE_GC or NONE and COMPLETE status refusal on REPLAY.
		lowOuter := imageEntryIntentFor(wBadPruneCar.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		lowOuter.Target.TipHeight = 15119
		compConflictTip := compIntent
		compConflictTip.Target.TipHash = testHashByte(0xe6)
		compConflictProf := imageEntryIntentFor(wComp.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		for _, tc := range []struct {
			name  string
			w     *imageEntryWorld
			outer *ImageSourceIntentV1
		}{
			{"prune_gc_corrupt_carrier_before_low_tip_outer", wBadPruneCar, &lowOuter},
			{"retry_corrupt_carrier_before_low_tip_outer", wBadPendingCar, &lowOuter},
			{"replay_complete_conflict_tip_before_status", wComp, &compConflictTip},
			{"replay_complete_conflict_profile_before_status", wComp, &compConflictProf},
		} {
			pre := tc.w.snapshot(t)
			view := &imageEntryView{version: 1}
			out := tc.w.run(t, context.Background(), view, imageEntryConfigFor(tc.outer, mdbx.StorageProfilePrunedV1, 1), 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideIntegrity && out.CanonicalTruth == "OLD" && out.Truth == mdbx.CommitTruthOld && out.Stage == mdbx.UpdateStagePrewrite && out.Session == nil && errors.Is(out.Err, errImageEnvelopeInvalid) && prot == 0 && rel == 0 && reflect.DeepEqual(pre, tc.w.snapshot(t)), "%s: %+v (%d/%d)", tc.name, out, prot, rel)
			_, present := tc.w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s closed store", tc.name)
		}
		// Restart over ARCHIVE REPLAY/PARTIAL with zero MaxArchiveHistoryBytes refuses storage_capacity.
		wArchRestart := newImageEntryWorld(t, 0x41)
		archInt := imageEntryIntentFor(wArchRestart.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		logicalMDBXAssert(t, wArchRestart.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&archInt, mdbx.StorageProfileArchiveV1, 1), 0).Decision == ImageEntryDecisionFirstInstallV1, "seed arch")
		zeroArchCfg := imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1)
		zeroArchCfg.Limits.MaxArchiveHistoryBytes = 0
		zeroArchRestartOut := wArchRestart.run(t, context.Background(), &imageEntryView{version: 1}, zeroArchCfg, 0)
		logicalMDBXAssert(t, zeroArchRestartOut.Result == selectedSideCapacity && errors.Is(zeroArchRestartOut.Err, errImageEntryInvalidLimits), "restart zero archive limit: %+v", zeroArchRestartOut)
	})

	t.Run("persisted_carrier_field_mismatches", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			db   byte
			prof mdbx.StorageProfileV1
			rep  bool
			mode ImageReplacementModeV1
		}{
			{"replacement_carrier", 0x42, mdbx.StorageProfilePrunedV1, true, ImageReplacementEconomyV1},
			{"foreign_db_carrier", 0xaa, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1},
			{"profile_mismatch_carrier", 0x42, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1},
		} {
			for _, pruneGC := range []bool{false, true} {
				w := newImageEntryWorld(t, 0x42)
				rawCar, err := imageEntryIntentFor(testHashByte(tc.db), tc.prof, tc.rep, tc.mode).Encode()
				logicalMDBXAssert(t, err == nil && len(rawCar) == imageSourceIntentEncodedLen, "encode %s: %v len=%d", tc.name, err, len(rawCar))
				if pruneGC {
					pend := mdbx.StorageProfilePrunedV1
					lit, eErr := (mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: pend, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhasePruneGCV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, PendingTargetProfile: &pend, Cleanup: &mdbx.CleanupV1{Spans: []mdbx.CleanupSpanV1{{Kind: mdbx.CleanupSpanGenerationV1, GenerationID: 3}}}}, LagGenerationID: 2, SourceIntent: &mdbx.TreeSourceIntentV1{Kind: mdbx.TreeSourceIntentImageV1, Payload: rawCar}}).Encode()
					logicalMDBXAssert(t, eErr == nil, "encode prune %s: %v", tc.name, eErr)
					w.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: lit})
				} else {
					imageEntrySeedPending(t, w, mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, 5, rawCar, nil)
				}
				pre := w.snapshot(t)
				view := &imageEntryView{version: 1}
				out := w.run(t, context.Background(), view, imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 1), 0)
				prot, rel := view.counts()
				logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideIntegrity && out.CanonicalTruth == "OLD" && out.Session == nil && errors.Is(out.Err, errImageEnvelopeInvalid) && prot == 0 && rel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "%s pruneGC=%v: %+v prot=%d", tc.name, pruneGC, out, prot)
				_, present := w.readAuthority(t)
				logicalMDBXAssert(t, present, "%s pruneGC=%v closed store", tc.name, pruneGC)
			}
		}
	})

	t.Run("conflicting_archive_outer_with_zero_history_limit", func(t *testing.T) {
		wRestart := newImageEntryWorld(t, 0x43)
		prunedInt := imageEntryIntentFor(wRestart.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		logicalMDBXAssert(t, wRestart.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&prunedInt, mdbx.StorageProfilePrunedV1, 1), 0).Decision == ImageEntryDecisionFirstInstallV1, "seed pruned restart")

		wRetry := newImageEntryWorld(t, 0x43)
		prunedCar, err := prunedInt.Encode()
		logicalMDBXAssert(t, err == nil, "encode pruned carrier: %v", err)
		imageEntrySeedPending(t, wRetry, mdbx.StorageProfilePrunedV1, mdbx.StorageProfilePrunedV1, 5, prunedCar, nil)

		for _, tc := range []struct {
			name    string
			w       *imageEntryWorld
			wantDec ImageEntryDecisionV1
		}{
			{"pruned_restart", wRestart, ImageEntryDecisionRestartReuseV1},
			{"pruned_retry", wRetry, ImageEntryDecisionRetryV1},
		} {
			pre := tc.w.snapshot(t)
			archOuter := imageEntryIntentFor(tc.w.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
			cfg := imageEntryConfigFor(&archOuter, mdbx.StorageProfileArchiveV1, 1)
			cfg.Limits.MaxArchiveHistoryBytes = 0
			view := &imageEntryView{version: 1}
			out := tc.w.run(t, context.Background(), view, cfg, 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideIntegrity && errors.Is(out.Err, errImageEnvelopeInvalid) && out.CanonicalTruth == "OLD" && out.Session == nil && prot == 0 && rel == 0 && reflect.DeepEqual(pre, tc.w.snapshot(t)), "%s conflicting archive outer: %+v prot=%d", tc.name, out, prot)
			_, present := tc.w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s closed store after conflict", tc.name)
			okCfg := imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 1)
			okCfg.Limits.MaxArchiveHistoryBytes = 0
			follow := tc.w.run(t, context.Background(), &imageEntryView{version: 1}, okCfg, 0)
			logicalMDBXAssert(t, follow.Decision == tc.wantDec, "%s follow-up failed: %+v", tc.name, follow)
		}
	})

	t.Run("archive_zero_history_limit_after_intent_checks", func(t *testing.T) {
		wFirst := newImageEntryWorld(t, 0x44)
		preFirst := wFirst.snapshot(t)
		archFirst := imageEntryIntentFor(wFirst.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		archRepEcon := imageEntryIntentFor(wFirst.dbID, mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
		archRepRet := imageEntryIntentFor(wFirst.dbID, mdbx.StorageProfileArchiveV1, true, ImageReplacementRetainedOldV1)
		lowFirst := archFirst
		lowFirst.Target.TipHeight = 15119
		for _, tc := range []struct {
			name    string
			intent  ImageSourceIntentV1
			owner   bool
			wantErr error
		}{
			{"first_install_outer_owner", archFirst, true, errImageEntryOuterOwner},
			{"first_install_replacement_economy_missing_owner", archRepEcon, false, errImageEntryMissingOuterOwner},
			{"first_install_replacement_retained_old_missing_owner", archRepRet, false, errImageEntryMissingOuterOwner},
			{"first_install_tip_below_15120", lowFirst, false, errImageBaseHeightDomain},
		} {
			cfg := imageEntryConfigFor(&tc.intent, mdbx.StorageProfileArchiveV1, 1)
			cfg.HasOuterOwner, cfg.Limits.MaxArchiveHistoryBytes = tc.owner, 0
			view := &imageEntryView{version: 1}
			out := wFirst.run(t, context.Background(), view, cfg, 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == replayEntryRecovery && out.CanonicalTruth == "OLD" && out.Session == nil && !errors.Is(out.Err, errImageEntryInvalidLimits) && errors.Is(out.Err, tc.wantErr) && prot == 0 && rel == 0 && reflect.DeepEqual(preFirst, wFirst.snapshot(t)), "%s: %+v (%d/%d)", tc.name, out, prot, rel)
		}
		logicalMDBXAssert(t, wFirst.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&archFirst, mdbx.StorageProfileArchiveV1, 1), 0).Decision == ImageEntryDecisionFirstInstallV1, "first-install follow-up failed")

		wRetry := newImageEntryWorld(t, 0x45)
		archRetry := imageEntryIntentFor(wRetry.dbID, mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
		archCar, err := archRetry.Encode()
		logicalMDBXAssert(t, err == nil, "encode archive carrier: %v", err)
		imageEntrySeedPending(t, wRetry, mdbx.StorageProfilePrunedV1, mdbx.StorageProfileArchiveV1, 5, archCar, nil)
		preRetry := wRetry.snapshot(t)
		confOuter, lowOuter := archRetry, archRetry
		confOuter.DatabaseID, lowOuter.Target.TipHeight = testHashByte(0x9a), 15119
		for _, tc := range []struct {
			name    string
			outer   *ImageSourceIntentV1
			owner   bool
			result  string
			wantErr error
		}{
			{"retry_conflicting_outer", &confOuter, true, selectedSideIntegrity, errImageEnvelopeInvalid},
			{"retry_tip_below_15120", &lowOuter, true, replayEntryRecovery, errImageBaseHeightDomain},
			{"retry_outer_owner_matching", &archRetry, true, replayEntryRecovery, errImageEntryOuterOwner},
			{"retry_outer_owner_nil", nil, true, replayEntryRecovery, errImageEntryOuterOwner},
		} {
			cfg := imageEntryConfigFor(tc.outer, mdbx.StorageProfileArchiveV1, 1)
			cfg.HasOuterOwner, cfg.Limits.MaxArchiveHistoryBytes = tc.owner, 0
			view := &imageEntryView{version: 1}
			out := wRetry.run(t, context.Background(), view, cfg, 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == tc.result && errors.Is(out.Err, tc.wantErr) && out.CanonicalTruth == "OLD" && out.Session == nil && !errors.Is(out.Err, errImageEntryInvalidLimits) && prot == 0 && rel == 0 && reflect.DeepEqual(preRetry, wRetry.snapshot(t)), "%s: %+v (%d/%d)", tc.name, out, prot, rel)
		}
		_, present := wRetry.readAuthority(t)
		logicalMDBXAssert(t, present, "retry store closed after intent refusal")
		logicalMDBXAssert(t, wRetry.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&archRetry, mdbx.StorageProfileArchiveV1, 1), 0).Decision == ImageEntryDecisionRetryV1, "retry follow-up failed")

		// Restart over ARCHIVE REPLAY/IMAGE preserves database, COMPLETE, and outer-owner refusals ahead of zero archive history limit.
		for _, tc := range []struct {
			name    string
			dbByte  byte
			rep     bool
			status  mdbx.TreeProgressKindV1
			term    bool
			owner   bool
			wantRes string
			wantErr error
		}{
			{"restart_archive_foreign_db", 0xab, false, mdbx.TreeProgressPartialV1, false, false, selectedSideIntegrity, errImageEntryDatabaseMismatch},
			{"restart_archive_complete", 0x46, false, mdbx.TreeProgressCompleteV1, true, false, replayEntryRecovery, errImageEntryPhaseIllegal},
			{"restart_archive_first_install_outer_owner", 0x46, false, mdbx.TreeProgressPartialV1, false, true, replayEntryRecovery, errImageEntryOuterOwner},
			{"restart_archive_replacement_missing_owner", 0x46, true, mdbx.TreeProgressPartialV1, false, false, replayEntryRecovery, errImageEntryMissingOuterOwner},
		} {
			wR := newImageEntryWorld(t, 0x46)
			mode := ImageReplacementNoneV1
			if tc.rep {
				mode = ImageReplacementEconomyV1
			}
			rInt := imageEntryIntentFor(testHashByte(tc.dbByte), mdbx.StorageProfileArchiveV1, tc.rep, mode)
			q := uint64(0)
			if tc.term {
				q = rInt.Base.Height + 1
			}
			rCP := testValidCheckpoint(rInt, tc.status, tc.term, &q)
			rAuth, rErr := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(rCP), rCP, !tc.rep)
			logicalMDBXAssert(t, rErr == nil, "encode %s: %v", tc.name, rErr)
			wR.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: rAuth})
			preR := wR.snapshot(t)
			var outerR *ImageSourceIntentV1
			if tc.rep {
				outerR = &rInt
			}
			cfgR := imageEntryConfigFor(outerR, mdbx.StorageProfileArchiveV1, 1)
			cfgR.HasOuterOwner, cfgR.Limits.MaxArchiveHistoryBytes = tc.owner, 0
			viewR := &imageEntryView{version: 1}
			outR := wR.run(t, context.Background(), viewR, cfgR, 0)
			protR, relR := viewR.counts()
			logicalMDBXAssert(t, outR.Decision == ImageEntryDecisionNoneV1 && outR.Result == tc.wantRes && outR.CanonicalTruth == "OLD" && outR.Session == nil && errors.Is(outR.Err, tc.wantErr) && protR == 0 && relR == 0 && reflect.DeepEqual(preR, wR.snapshot(t)), "%s: %+v (%d/%d)", tc.name, outR, protR, relR)
			_, presentR := wR.readAuthority(t)
			logicalMDBXAssert(t, presentR, "%s closed store", tc.name)
		}
	})

	t.Run("prune_gc_outer_intent_conflicts_and_matches", func(t *testing.T) {
		w, intent := imageEntrySeedPruneGC(t, 0x47)
		pre := w.snapshot(t)
		diffTip, diffBase, lowOuter := intent, intent, intent
		diffTip.Target.TipHash, diffBase.Base.BlockHash, lowOuter.Target.TipHeight = testHashByte(0xe4), testHashByte(0xe5), 15119
		diffProfile := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		repOuter := imageEntryIntentFor(w.dbID, mdbx.StorageProfileArchiveV1, true, ImageReplacementEconomyV1)
		for _, tc := range []struct {
			name, wantRes string
			outer         *ImageSourceIntentV1
			wantErr       error
		}{
			{"conflict_tip_hash", selectedSideIntegrity, &diffTip, errImageEnvelopeInvalid},
			{"conflict_base_hash", selectedSideIntegrity, &diffBase, errImageEnvelopeInvalid},
			{"conflict_profile", selectedSideIntegrity, &diffProfile, errImageEnvelopeInvalid},
			{"conflict_replacement", selectedSideIntegrity, &repOuter, errImageEnvelopeInvalid},
			{"nil_outer", replayEntryRecovery, nil, errImageEntryPhaseIllegal},
			{"matching_outer", replayEntryRecovery, &intent, errImageEntryPhaseIllegal},
			{"tip_below_15120", replayEntryRecovery, &lowOuter, errImageBaseHeightDomain},
		} {
			view := &imageEntryView{version: 3}
			out := w.run(t, context.Background(), view, imageEntryConfigFor(tc.outer, mdbx.StorageProfilePrunedV1, 3), 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == tc.wantRes && out.CanonicalTruth == "OLD" && out.Session == nil && errors.Is(out.Err, tc.wantErr) && prot == 0 && rel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "prune_gc %s: %+v (%d/%d)", tc.name, out, prot, rel)
		}
		_, present := w.readAuthority(t)
		logicalMDBXAssert(t, present, "prune_gc store closed after refusals")
	})

	t.Run("replacement_replay_foreign_db_and_matching_nil_outer", func(t *testing.T) {
		for _, tc := range []struct {
			name, wantRes string
			storeDB, cpDB byte
			wantErr       error
		}{
			{"foreign_db", selectedSideIntegrity, 0x48, 0xac, errImageEntryDatabaseMismatch},
			{"matching_db", replayEntryRecovery, 0x49, 0x49, errImageIntentInvalid},
		} {
			w := newImageEntryWorld(t, tc.storeDB)
			intent := imageEntryIntentFor(testHashByte(tc.cpDB), mdbx.StorageProfilePrunedV1, true, ImageReplacementEconomyV1)
			cp := testValidCheckpoint(intent, mdbx.TreeProgressPartialV1, false, nil)
			auth, err := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(cp), cp, false)
			logicalMDBXAssert(t, err == nil, "encode %s replacement: %v", tc.name, err)
			w.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: auth})
			pre := w.snapshot(t)
			view := &imageEntryView{version: 1}
			out := w.run(t, context.Background(), view, imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 1), 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == tc.wantRes && out.CanonicalTruth == "OLD" && out.Session == nil && errors.Is(out.Err, tc.wantErr) && prot == 0 && rel == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "%s replacement nil outer: %+v (%d/%d)", tc.name, out, prot, rel)
			_, present := w.readAuthority(t)
			logicalMDBXAssert(t, present, "%s replacement closed store", tc.name)
			if tc.storeDB == tc.cpDB {
				okCfg := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1)
				okCfg.HasOuterOwner = true
				resumed := w.run(t, context.Background(), &imageEntryView{version: 1}, okCfg, 0)
				logicalMDBXAssert(t, resumed.Decision == ImageEntryDecisionRestartReuseV1 && resumed.Session == nil && resumed.Err == nil && reflect.DeepEqual(pre, w.snapshot(t)), "matching replacement follow-up: %+v", resumed)
			}
		}
	})
}

func TestImageEntryConcurrentIsolationCancelAndContention(t *testing.T) {
	t.Run("concurrent_independent_stores_isolated", func(t *testing.T) {
		const workers = 4
		worlds := make([]*imageEntryWorld, workers)
		for i := range worlds {
			worlds[i] = newImageEntryWorld(t, byte(0x50+i))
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
			wg.Add(1)
			go func(idx int, world *imageEntryWorld) {
				defer wg.Done()
				gctx := &imageEntryGuardCtx{Context: context.Background(), held: &view.held}
				var out ImageEntryOutcomeV1
				opErr := world.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
					out = EnterImageMDBX(gctx, world.store, acc, view, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, uint64(idx+1)))
					return nil
				})
				prot, rel := view.counts()
				if opErr != nil || out.Decision != ImageEntryDecisionFirstInstallV1 || out.Checkpoint == nil || out.Session == nil || !out.Session.IsValid() || out.Session.MatchesLineage(world.store, *out.Checkpoint) != nil || gctx.errUnderHold.Load() || prot != 1 || rel != 1 || view.held.Load() {
					errs <- errors.New("concurrent first-install mismatch")
					return
				}
				errs <- nil
			}(i, w)
		}
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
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
			case <-timer.C:
				barrierErr = errors.New("concurrent stores did not overlap in ProtectV1")
			}
		}
		unlock()
		wg.Wait()
		close(errs)
		logicalMDBXAssert(t, barrierErr == nil, "concurrent barrier: %v", barrierErr)
		for err := range errs {
			logicalMDBXAssert(t, err == nil, "concurrent store failure: %v", err)
		}
	})

	t.Run("midflight_cancel_during_protect_and_before_planner", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x61)
		pre := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		cctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		view := &imageEntryView{version: 1, onProt: cancel}
		gctx := &imageEntryGuardCtx{Context: cctx, held: &view.held}
		out := w.run(t, gctx, view, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), 0)
		prot, rel := view.counts()
		logicalMDBXAssert(t, out.Result == imageEntryCanceledResult && out.CanonicalTruth == "OLD" && errors.Is(out.Err, context.Canceled) && out.Session == nil && prot == 1 && rel == 1 && !view.held.Load() && !gctx.errUnderHold.Load() && reflect.DeepEqual(pre, w.snapshot(t)), "midflight cancel in protect: %+v", out)
		sctx, sCancel := context.WithCancel(t.Context())
		defer sCancel()
		staleView := &imageEntryView{version: 9, onProt: sCancel}
		sgctx := &imageEntryGuardCtx{Context: sctx, held: &staleView.held}
		staleOut := w.run(t, sgctx, staleView, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), 0)
		sProt, sRel := staleView.counts()
		logicalMDBXAssert(t, staleOut.Decision == ImageEntryDecisionNoneV1 && staleOut.Result == replayEntryStale && errors.Is(staleOut.Err, errImageEntryStaleView) && staleOut.CanonicalTruth == "OLD" && staleOut.Truth == mdbx.CommitTruthOld && staleOut.Stage == mdbx.UpdateStagePrewrite && staleOut.Session == nil && staleOut.Checkpoint == nil && errors.Is(sctx.Err(), context.Canceled) && sProt == 1 && sRel == 1 && !staleView.held.Load() && !sgctx.errUnderHold.Load() && reflect.DeepEqual(pre, w.snapshot(t)), "stale view beats cancel in protect: %+v (%d/%d)", staleOut, sProt, sRel)

		// Mid-flight cancel observed inside planner right after ReadTreeAuthorityV1 on empty and restart stores.
		probeAfterRead := func(label string, wantPre [][]byte) {
			t.Run(label, func(t *testing.T) {
				cctx2, cancel2 := context.WithCancel(t.Context())
				cancel2()
				pView := &imageEntryView{version: 1}
				call := &imageEntryCall{ctxDone: cctx2.Done(), view: pView, cfg: imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), sentinel: errors.New("cancel probe")}
				var pOut ImageEntryOutcomeV1
				err := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
					defer call.runRelease()
					pOut.Truth, pOut.Stage, _, pOut.Err = w.store.UpdateImageV1(acc, call.plan)
					return nil
				})
				logicalMDBXAssert(t, err == nil, "cancel probe %s op: %v", label, err)
				proj := projectImageEntryOutcome(pOut, call, w.store, cctx2)
				pProt, pRel := pView.counts()
				logicalMDBXAssert(t, proj.Decision == ImageEntryDecisionNoneV1 && proj.Result == imageEntryCanceledResult && errors.Is(proj.Err, context.Canceled) && proj.CanonicalTruth == "OLD" && proj.Session == nil && proj.Checkpoint == nil && pProt == 0 && pRel == 0 && !pView.held.Load() && reflect.DeepEqual(wantPre, w.snapshot(t)), "midflight cancel %s: %+v (%d/%d)", label, proj, pProt, pRel)
			})
		}
		probeAfterRead("first_install_after_read", pre)
		logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), 0).Decision == ImageEntryDecisionFirstInstallV1, "seed restart for cancel probe")
		probeAfterRead("restart_after_read", w.snapshot(t))
	})

	t.Run("planner_prologue_cancel_precedes_branch_refusals", func(t *testing.T) {
		// Post-preflight cancellation returns local cancellation ahead of the listed branch refusals without calling ProtectV1.
		p1, p2 := mdbx.AuthorityPointV1{Height: 1, BlockHash: testHashByte(0xd1)}, mdbx.AuthorityPointV1{Height: 2, BlockHash: testHashByte(0xd2)}
		genTarget := testValidImageSourceIntent(mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1).Target
		cases := []struct {
			name        string
			seed        bool
			env         mdbx.TreeAuthorityV1
			wantBaseErr error
		}{
			{"empty_first_install_missing_intent", false, mdbx.TreeAuthorityV1{}, errImageEntryMissingIntent},
			{"none_stable", true, rtStable(), errImageEntryPhaseIllegal},
			{"prune_gc_without_carrier", true, rtPrune(), errImageEntryPhaseIllegal},
			{"replay_genesis_source", true, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: mdbx.StorageProfilePrunedV1, ActiveGenerationID: 1, NextGenerationID: 5, Phase: mdbx.StoragePhaseReplayV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Replay: &mdbx.ReplayV1{TargetProfile: mdbx.StorageProfilePrunedV1, TargetGenerationID: 3, Target: genTarget, Cursor: mdbx.ReplayCursorV1{Kind: mdbx.ReplayCursorPreGenesisV1}}}, LagGenerationID: 2, TargetLagGenerationID: 4, SourceKind: mdbx.TreeSourceGenesisReplayV1}, errImageEntryPhaseIllegal},
			{"ordinary_apply", true, mdbx.TreeAuthorityV1{Authority: mdbx.StorageAuthorityV1{Version: 1, ActiveProfile: mdbx.StorageProfileArchiveV1, ActiveGenerationID: 1, NextGenerationID: 4, Phase: mdbx.StoragePhaseOrdinaryApplyV1, Lifecycle: mdbx.StorageLifecycleRecoveryRequiredV1, Ordinary: &mdbx.OrdinaryApplyV1{Stage: mdbx.OrdinaryStageConnectV1, Target: p2, NewSuffix: []mdbx.AuthorityPointV1{p1, p2}, CapturedSelectedSide: &mdbx.SelectedSideV1{GenerationID: 3, TipHeight: 2, TipHash: p2.BlockHash, CumulativeChainwork: testWork40(1), RowCount: 2, LogicalBytes: 2}}}, LagGenerationID: 2}, errImageEntryPhaseIllegal},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				w := newImageEntryWorld(t, 0x63)
				if tc.seed {
					lit, err := tc.env.Encode()
					logicalMDBXAssert(t, err == nil, "encode %s: %v", tc.name, err)
					w.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: lit})
				}
				pre := w.snapshot(t)
				cfg := imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 1)
				cctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				canCtx := &imageEntryCancelAfterPreflightCtx{Context: cctx, cancel: cancel}
				canView := &imageEntryView{version: 1}
				canOut := w.run(t, canCtx, canView, cfg, 0)
				cProt, cRel := canView.counts()
				logicalMDBXAssert(t, canCtx.errCalls.Load() == 2 && canOut.Decision == ImageEntryDecisionNoneV1 && canOut.Result == imageEntryCanceledResult && errors.Is(canOut.Err, context.Canceled) && canOut.CanonicalTruth == "OLD" && canOut.Truth == mdbx.CommitTruthOld && canOut.Stage == mdbx.UpdateStagePrewrite && canOut.Session == nil && canOut.Checkpoint == nil && cProt == 0 && cRel == 0 && !canView.held.Load() && reflect.DeepEqual(pre, w.snapshot(t)), "%s canceled: errCalls=%d out=%+v (%d/%d)", tc.name, canCtx.errCalls.Load(), canOut, cProt, cRel)
				_, present := w.readAuthority(t)
				logicalMDBXAssert(t, present == tc.seed, "%s store presence=%v want %v", tc.name, present, tc.seed)
				baseView := &imageEntryView{version: 1}
				baseOut := w.run(t, context.Background(), baseView, cfg, 0)
				bProt, bRel := baseView.counts()
				logicalMDBXAssert(t, baseOut.Decision == ImageEntryDecisionNoneV1 && baseOut.Result == replayEntryRecovery && errors.Is(baseOut.Err, tc.wantBaseErr) && baseOut.CanonicalTruth == "OLD" && baseOut.Session == nil && baseOut.Checkpoint == nil && bProt == 0 && bRel == 0 && !baseView.held.Load() && reflect.DeepEqual(pre, w.snapshot(t)), "%s baseline: %+v (%d/%d)", tc.name, baseOut, bProt, bRel)
			})
		}
	})

	t.Run("first_install_cancel_during_protect_precedes_authority_limit", func(t *testing.T) {
		// First-install cancellation raised inside ProtectV1 precedes MaxAuthorityBytes refusal.
		w := newImageEntryWorld(t, 0x64)
		pre := w.snapshot(t)
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		cfg := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1)
		cfg.Limits.MaxAuthorityBytes = 256
		limView := &imageEntryView{version: 1}
		limOut := w.run(t, context.Background(), limView, cfg, 0)
		lProt, lRel := limView.counts()
		logicalMDBXAssert(t, limOut.Decision == ImageEntryDecisionNoneV1 && limOut.Result == selectedSideCapacity && errors.Is(limOut.Err, errImageEntryAuthorityLimit) && limOut.CanonicalTruth == "OLD" && limOut.Session == nil && lProt == 1 && lRel == 1 && !limView.held.Load() && reflect.DeepEqual(pre, w.snapshot(t)), "authority limit baseline: %+v (%d/%d)", limOut, lProt, lRel)
		cctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		canView := &imageEntryView{version: 1, onProt: cancel}
		gctx := &imageEntryGuardCtx{Context: cctx, held: &canView.held}
		canOut := w.run(t, gctx, canView, cfg, 0)
		cProt, cRel := canView.counts()
		logicalMDBXAssert(t, canOut.Decision == ImageEntryDecisionNoneV1 && canOut.Result == imageEntryCanceledResult && errors.Is(canOut.Err, context.Canceled) && canOut.CanonicalTruth == "OLD" && canOut.Truth == mdbx.CommitTruthOld && canOut.Stage == mdbx.UpdateStagePrewrite && canOut.Session == nil && canOut.Checkpoint == nil && cProt == 1 && cRel == 1 && !canView.held.Load() && !gctx.errUnderHold.Load() && reflect.DeepEqual(pre, w.snapshot(t)), "cancel before authority limit: %+v (%d/%d)", canOut, cProt, cRel)
		_, present := w.readAuthority(t)
		logicalMDBXAssert(t, !present, "store closed or mutated after cancel before authority limit")
		logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), 0).Decision == ImageEntryDecisionFirstInstallV1, "follow-up first-install failed")
	})

	t.Run("store_contention_returns_storage_concurrency", func(t *testing.T) {
		w := newImageEntryWorld(t, 0x62)
		entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var releaseOnce sync.Once
		unlock := func() { releaseOnce.Do(func() { close(release) }) }
		defer func() {
			unlock()
			timer := time.NewTimer(5 * time.Second)
			defer timer.Stop()
			select {
			case <-done:
			case <-timer.C:
				t.Errorf("parked holder did not exit")
			}
		}()
		go func() {
			defer close(done)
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
		case <-done:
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
		contenderCh := make(chan contenderResult, 1)
		go func() {
			var res contenderResult
			res.err = w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
				res.out = EnterImageMDBX(ctx, w.store, acc, &imageEntryView{version: 1}, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1))
				return nil
			})
			contenderCh <- res
		}()
		waitContender := time.NewTimer(5 * time.Second)
		defer waitContender.Stop()
		var res contenderResult
		select {
		case res = <-contenderCh:
		case <-waitContender.C:
			unlock()
			drainContender := time.NewTimer(5 * time.Second)
			defer drainContender.Stop()
			select {
			case <-contenderCh:
			case <-drainContender.C:
				t.Errorf("contender did not exit after releasing holder")
			}
			t.Fatal("contender did not fail fast with storage_concurrency")
		}
		unlock()
		logicalMDBXAssert(t, res.err == nil && res.out.Result == "LOCAL_RESOURCE_UNAVAILABLE(storage_concurrency)" && res.out.CanonicalTruth == "OLD" && res.out.Session == nil, "contention: err=%v out=%+v", res.err, res.out)
	})

	t.Run("unknown_error_fallback_and_format2_store_refusal", func(t *testing.T) {
		ioErr := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "get", Code: -5}
		// Plain, nil, typed-nil EngineError, and wrapped EngineError values fall back to invariant.
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"plain", errors.New("plain")},
			{"nil", nil},
			{"typed_nil_engine_error", (*mdbx.EngineError)(nil)},
			{"wrapped_integrity", fmt.Errorf("wrap: %w", &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "get", Code: -30796})},
			{"wrapped_capacity", fmt.Errorf("wrap: %w", &mdbx.EngineError{Class: mdbx.EngineCapacity, Operation: "put", Code: -30417})},
			{"wrapped_io", fmt.Errorf("wrap: %w", ioErr)},
		} {
			gotPart := imageEntryErrorPart(tc.err, &imageEntryCall{})
			gotCauses := imageEntryErrorCauses(tc.err, &imageEntryCall{})
			logicalMDBXAssert(t, gotPart == selectedSideInvariant && gotCauses == selectedSideInvariant, "%s: part=%q causes=%q want %q", tc.name, gotPart, gotCauses, selectedSideInvariant)
		}
		for _, tc := range []struct {
			name string
			err  error
			want string
		}{
			{"io_then_integrity", errors.Join(ioErr, &mdbx.EngineError{Class: mdbx.EngineIntegrity, Operation: "abort", Code: -30796}), selectedSideIntegrity},
			{"io_then_invariant", errors.Join(ioErr, &mdbx.EngineError{Class: mdbx.EngineLocalInvariant, Operation: "abort", Code: -30416}), selectedSideInvariant},
		} {
			got := imageEntryErrorCauses(tc.err, &imageEntryCall{})
			logicalMDBXAssert(t, got == tc.want, "%s causes: got %q want %q", tc.name, got, tc.want)
			proj := projectImageEntryOutcome(ImageEntryOutcomeV1{Truth: mdbx.CommitTruthOld, Stage: mdbx.UpdateStagePrewrite, Err: tc.err}, &imageEntryCall{}, nil, context.Background())
			logicalMDBXAssert(t, proj.Result == tc.want && proj.CanonicalTruth == "OLD" && proj.Session == nil, "%s projected: %+v want %q", tc.name, proj, tc.want)
		}
		path := filepath.Join(t.TempDir(), "format2")
		f2, err := mdbx.Create(path, mdbx.ConfigV1{Lower: 1 << 20, Now: 2 << 20, Upper: 256 << 20, Growth: 1 << 20, Shrink: 2 << 20, PageSize: 4096, MaxReaders: 492})
		logicalMDBXAssert(t, err == nil, "create format2: %v", err)
		t.Cleanup(func() { _ = f2.Close() })
		owner, _ := mdbx.NewOperationReservationOwner(mdbx.MinReservationLimit)
		intent := imageEntryIntentFor(testHashByte(0x70), mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		_ = owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
			out := EnterImageMDBX(context.Background(), f2, acc, &imageEntryView{version: 1}, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1))
			logicalMDBXAssert(t, out.Result == selectedSideInvariant && out.CanonicalTruth == "OLD" && out.Session == nil, "format2 refusal: %+v", out)
			return nil
		})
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
			name           string
			tree           mdbx.TreeAuthorityV1
			cp             ImageCheckpointV1
			includeCarrier bool
			maxAuthority   uint64
			wantResult     string
			wantErr        error
		}{
			{"invalid_checkpoint", validTree, badCP, true, mdbx.MaxMetadataBytes, selectedSideInvariant, errImageCheckpointInvalid},
			{"carrier_flag_mismatch", validTree, validCP, false, mdbx.MaxMetadataBytes, selectedSideInvariant, errImageEnvelopeInvalid},
			{"authority_exceeds_limit", validTree, validCP, true, 256, selectedSideCapacity, errImageEntryAuthorityLimit},
		} {
			cfg := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1)
			cfg.Limits.MaxAuthorityBytes = tc.maxAuthority
			call := &imageEntryCall{cfg: cfg, sentinel: errors.New("finish probe")}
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
		call := &imageEntryCall{cfg: imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), sentinel: errors.New("binding probe")}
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
		}{
			{"nil_store", nil, ImageEntryDecisionFirstInstallV1, validCP, errImageSessionMintRefused},
			{"ineligible_checkpoint", w.store, ImageEntryDecisionRetryV1, ineligibleCP, errImageSessionInvalid},
		} {
			cpCopy := tc.cp
			call := &imageEntryCall{planned: tc.decision, plannedCP: &cpCopy}
			got := projectImageEntryCrossed(ImageEntryOutcomeV1{Truth: mdbx.CommitTruthNew, Stage: mdbx.UpdateStageCommitMayHaveCrossed, Session: &ImagePrefixSessionV1{}}, call, tc.store)
			logicalMDBXAssert(t, got.CanonicalTruth == "NEW" && got.Truth == mdbx.CommitTruthNew && got.Stage == mdbx.UpdateStageCommitMayHaveCrossed && got.Decision == tc.decision && got.Checkpoint == &cpCopy && got.Session == nil && got.Result == selectedSideInvariant && errors.Is(got.Err, tc.wantErr), "%s: %+v", tc.name, got)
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
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return ""
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		return sel.Sel.Name
	}
	return imageEntryASTIdent(call.Fun)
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
	decls, byFn := map[string]*ast.FuncDecl{}, map[string]pollHits{}
	var total pollHits
	var cancelIdents int
	var arrowSels []string
	hasDefault := false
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
	cancelIfIdx := func(stmts []ast.Stmt) int {
		for i, s := range stmts {
			if ifStmt, ok := s.(*ast.IfStmt); ok && ifStmt.Init == nil && ifStmt.Else == nil && imageEntryASTCallName(ifStmt.Cond) == "canceled" {
				return i
			}
		}
		return -1
	}
	planFn, acqFn := decls["(*imageEntryCall).plan"], decls["(*imageEntryCall).acquireProtect"]
	logicalMDBXAssert(t, planFn != nil && acqFn != nil, "missing plan or acquireProtect")
	readIdx, cancelIdx := stmtCallIdx(planFn.Body.List, "ReadTreeAuthorityV1"), cancelIfIdx(planFn.Body.List)
	getIdx, firstIdx, presentIdx := stmtCallIdx(planFn.Body.List, "Get"), stmtCallIdx(planFn.Body.List, "planFirstInstall"), stmtCallIdx(planFn.Body.List, "planPresent")
	logicalMDBXAssert(t, readIdx >= 0 && cancelIdx == readIdx+2 && getIdx > cancelIdx && firstIdx > cancelIdx && presentIdx > cancelIdx, "plan prologue poll order: read=%d cancel=%d get=%d first=%d present=%d", readIdx, cancelIdx, getIdx, firstIdx, presentIdx)
	errName := imageEntryASTAssignIdent(planFn.Body.List[readIdx], 3, 2, "ReadTreeAuthorityV1")
	readErrIf, ok := planFn.Body.List[readIdx+1].(*ast.IfStmt)
	logicalMDBXAssert(t, errName != "" && ok && readErrIf.Init == nil && readErrIf.Else == nil && len(readErrIf.Body.List) > 0 && stmtCallIdx(readErrIf.Body.List, "canceled") == -1, "plan missing ReadTreeAuthorityV1 error check before prologue cancel poll: err=%q", errName)
	readBin, ok := readErrIf.Cond.(*ast.BinaryExpr)
	logicalMDBXAssert(t, ok && readBin.Op == token.NEQ && ((imageEntryASTIdent(readBin.X) == errName && imageEntryASTIdent(readBin.Y) == "nil") || (imageEntryASTIdent(readBin.X) == "nil" && imageEntryASTIdent(readBin.Y) == errName)), "plan ReadTreeAuthorityV1 error condition mismatch: err=%q", errName)
	readRet, ok := readErrIf.Body.List[len(readErrIf.Body.List)-1].(*ast.ReturnStmt)
	logicalMDBXAssert(t, ok && len(readRet.Results) > 0 && imageEntryASTIdent(readRet.Results[len(readRet.Results)-1]) == errName, "plan ReadTreeAuthorityV1 error return mismatch: err=%q", errName)
	protIdx, staleIdx, acqCancelIdx := stmtCallIdx(acqFn.Body.List, "ProtectV1"), stmtCallIdx(acqFn.Body.List, "runRelease"), cancelIfIdx(acqFn.Body.List)
	logicalMDBXAssert(t, protIdx >= 0 && staleIdx > protIdx && acqCancelIdx > staleIdx, "acquireProtect poll order: protect=%d stale=%d cancel=%d", protIdx, staleIdx, acqCancelIdx)
	curName := imageEntryASTAssignIdent(acqFn.Body.List[protIdx], 2, 0, "ProtectV1")
	staleIf, ok := acqFn.Body.List[staleIdx].(*ast.IfStmt)
	logicalMDBXAssert(t, curName != "" && ok && staleIf.Init == nil && staleIf.Else == nil && len(staleIf.Body.List) >= 2 && stmtCallIdx(staleIf.Body.List, "canceled") == -1, "acquireProtect missing stale-view guard before cancel poll: cur=%q", curName)
	staleNot, ok := staleIf.Cond.(*ast.UnaryExpr)
	logicalMDBXAssert(t, ok && staleNot.Op == token.NOT && imageEntryASTIdent(staleNot.X) == curName, "acquireProtect stale-view condition mismatch: cur=%q", curName)
	staleBody := staleIf.Body.List
	relIdx := stmtCallIdx(staleBody[:len(staleBody)-1], "runRelease")
	logicalMDBXAssert(t, relIdx >= 0, "acquireProtect stale-view guard missing runRelease before return")
	relStmt, ok := staleBody[relIdx].(*ast.ExprStmt)
	logicalMDBXAssert(t, ok && imageEntryASTCallName(relStmt.X) == "runRelease", "acquireProtect stale-view runRelease statement mismatch")
	staleRet, ok := staleBody[len(staleBody)-1].(*ast.ReturnStmt)
	logicalMDBXAssert(t, ok && len(staleRet.Results) == 1, "acquireProtect stale-view return mismatch")
	staleDec, ok := staleRet.Results[0].(*ast.CallExpr)
	logicalMDBXAssert(t, ok && imageEntryASTCallName(staleDec) == "decideErr" && len(staleDec.Args) >= 1 && imageEntryASTIdent(staleDec.Args[0]) == "replayEntryStale", "acquireProtect stale-view return target mismatch")
	for _, helper := range []string{
		"(*imageEntryCall).planFirstInstall", "(*imageEntryCall).planPresent", "(*imageEntryCall).planPruneGC",
		"(*imageEntryCall).planReplayRestart", "(*imageEntryCall).planRetry", "(*imageEntryCall).buildFirstInstallPub",
		"(*imageEntryCall).buildRetryPub", "(*imageEntryCall).finishPlannedPub", "(*imageEntryCall).checkOuterIntent", "(*imageEntryCall).checkReplayOuterIntent",
	} {
		logicalMDBXAssert(t, decls[helper] != nil && byFn[helper] == (pollHits{}), "helper %s: decl=%v hits=%+v", helper, decls[helper] != nil, byFn[helper])
	}
}
