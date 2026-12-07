//go:build cgo && (darwin || linux) && (amd64 || arm64)

package consensus

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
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
		logicalMDBXAssert(t, confOut.Decision == ImageEntryDecisionNoneV1 && confOut.Result == selectedSideIntegrity && confOut.CanonicalTruth == "OLD" && confOut.Session == nil && reflect.DeepEqual(pre, w.snapshot(t)), "restart conflict: %+v", confOut)
	})

	t.Run("undrained_conversion_refused_then_post_drain_retry_allocates_next_pair", func(t *testing.T) {
		w, intent := imageEntrySeedPruneGC(t, 0x33)
		view := &imageEntryView{version: 3}
		preUndrained := w.snapshot(t)
		undrained := w.run(t, context.Background(), view, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 3), 0)
		logicalMDBXAssert(t, undrained.Decision == ImageEntryDecisionNoneV1 && undrained.Result == replayEntryRecovery && undrained.CanonicalTruth == "OLD" && undrained.Session == nil && reflect.DeepEqual(preUndrained, w.snapshot(t)), "undrained PRUNE_GC refused: %+v", undrained)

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
		intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, true, mode)
		cfg := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 2)
		cfg.HasOuterOwner = true
		view := &imageEntryView{version: 2}
		out := w.run(t, context.Background(), view, cfg, 0)
		dest := ImageDestinationV1{DatabaseID: w.dbID, ActiveCurrentID: 1, ActiveLagID: 2, TargetCurrentID: 3, TargetLagID: 4}
		assertImageEntryCleanCommit(t, w, out, ImageEntryDecisionFirstInstallV1, dest, false)
		logicalMDBXAssert(t, out.Checkpoint.OriginalSourceIntent.Replacement && out.Checkpoint.OriginalSourceIntent.ReplacementMode == mode, "replacement mode lost: %+v", out.Checkpoint.OriginalSourceIntent)
		pre := w.snapshot(t)
		w.reopen(t)
		resumed := w.run(t, context.Background(), &imageEntryView{version: 2}, cfg, 0)
		logicalMDBXAssert(t, resumed.Decision == ImageEntryDecisionRestartReuseV1 && resumed.Session == nil && resumed.Err == nil && reflect.DeepEqual(pre, w.snapshot(t)), "replacement restart: %+v", resumed)
		missingOuter := w.run(t, context.Background(), &imageEntryView{version: 2}, imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 2), 0)
		logicalMDBXAssert(t, missingOuter.Decision == ImageEntryDecisionNoneV1 && missingOuter.Result == replayEntryRecovery && missingOuter.CanonicalTruth == "OLD" && missingOuter.Session == nil && reflect.DeepEqual(pre, w.snapshot(t)), "replacement missing outer: %+v", missingOuter)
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
		logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == replayEntryRecovery && out.CanonicalTruth == "OLD" && out.Session == nil && prot == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "tip 15119 first-install: %+v prot=%d", out, prot)
		// Store remains open and accepts H=15120 and H=MaxUint32 boundaries.
		validIntent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		validIntent.Target.TipHeight, validIntent.Base.Height, validIntent.Base.BlockHash, validIntent.Context.PinHeight, validIntent.Context.PinBlockHash = 15120, 0, validIntent.Context.GenesisHash, 0, validIntent.Context.GenesisHash
		okOut := w.run(t, context.Background(), view, imageEntryConfigFor(&validIntent, mdbx.StorageProfilePrunedV1, 1), 0)
		logicalMDBXAssert(t, okOut.Decision == ImageEntryDecisionFirstInstallV1 && okOut.Session != nil, "followup 15120 failed: %+v", okOut)
		wOver := newImageEntryWorld(t, 0x35)
		overIntent := imageEntryIntentFor(wOver.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
		overIntent.Target.TipHeight = uint64(math.MaxUint32) + 1
		overOut := wOver.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&overIntent, mdbx.StorageProfilePrunedV1, 1), 0)
		logicalMDBXAssert(t, overOut.Result == replayEntryRecovery && overOut.CanonicalTruth == "OLD" && overOut.Session == nil, "tip above u32max: %+v", overOut)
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
		logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == replayEntryRecovery && out.CanonicalTruth == "OLD" && out.Session == nil && prot == 0 && reflect.DeepEqual(pre, w.snapshot(t)), "tip 15119 retry: %+v", out)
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
			name string
			cfg  *ImageEntryConfigV1
			view *imageEntryView
			hold uint64
			want string
		}{
			{"missing_outer_intent", imageEntryConfigFor(nil, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1}, 0, replayEntryRecovery},
			{"existing_outer_owner", &ImageEntryConfigV1{OuterIntent: &intent, ActiveProfile: mdbx.StorageProfilePrunedV1, HasOuterOwner: true, ExpectedViewVersion: 1, Limits: imageEntryLimitsDefault()}, &imageEntryView{version: 1}, 0, replayEntryRecovery},
			{"bad_active_profile", imageEntryConfigFor(&intent, 9, 1), &imageEntryView{version: 1}, 0, replayEntryRecovery},
			{"bad_context_intent", imageEntryConfigFor(&badCtxIntent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1}, 0, replayEntryRecovery},
			{"database_mismatch", imageEntryConfigFor(&badDBIntent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1}, 0, replayEntryRecovery},
			{"stale_view", imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 2}, 0, replayEntryStale},
			{"nil_release", imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1, nilRel: true}, 0, selectedSideInvariant},
			{"small_authority_limit", func() *ImageEntryConfigV1 {
				c := imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1)
				c.Limits.MaxAuthorityBytes = 256
				return c
			}(), &imageEntryView{version: 1}, 0, selectedSideCapacity},
			{"caller_capacity", imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1}, mdbx.LaneMaxBytes - ImageEntryMinScratchBytesV1 + 1, selectedSideCapacity},
			{"native_first_install_capacity", imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), &imageEntryView{version: 1}, mdbx.LaneMaxBytes - ImageEntryMinScratchBytesV1, selectedSideCapacity},
		} {
			out := w.run(t, context.Background(), tc.view, tc.cfg, tc.hold)
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == tc.want && out.CanonicalTruth == "OLD" && out.Session == nil, "case %s: %+v want %s", tc.name, out, tc.want)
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
			out := w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1), 0)
			logicalMDBXAssert(t, out.Result == selectedSideInvariant && out.CanonicalTruth == "OLD" && errors.Is(out.Err, errImageEntrySeqExhausted) && reflect.DeepEqual(pre, w.snapshot(t)), "exhausted %d: %+v", nextGen, out)
		}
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
		logicalMDBXAssert(t, confOut.Result == selectedSideIntegrity && confOut.CanonicalTruth == "OLD", "retry carrier conflict: %+v", confOut)
		// Small MaxAuthorityBytes on retry releases ProtectV1 and refuses storage_capacity.
		smallAuth := imageEntryConfigFor(&intent, mdbx.StorageProfileArchiveV1, 1)
		smallAuth.Limits.MaxAuthorityBytes = 256
		smallView := &imageEntryView{version: 1}
		smallOut := w.run(t, context.Background(), smallView, smallAuth, 0)
		logicalMDBXAssert(t, smallOut.Result == selectedSideCapacity && !smallView.held.Load(), "retry small authority limit: %+v", smallOut)
		// Native retry capacity refusal (-30417) classifies as storage_capacity and leaves Store OPEN.
		natCap := w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1), mdbx.LaneMaxBytes-ImageEntryMinScratchBytesV1)
		logicalMDBXAssert(t, natCap.Result == selectedSideCapacity && natCap.CanonicalTruth == "OLD" && reflect.DeepEqual(pre, w.snapshot(t)), "native retry capacity: %+v", natCap)
		var ee *mdbx.EngineError
		logicalMDBXAssert(t, errors.As(natCap.Err, &ee) && ee.Class == mdbx.EngineCapacity && ee.Code == -30417, "native retry capacity code: %v", natCap.Err)
		// Retry with stale view fails cleanly, then retries cleanly on same Store.
		logicalMDBXAssert(t, w.run(t, context.Background(), &imageEntryView{version: 9}, imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1), 0).Result == replayEntryStale, "retry stale view")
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
			logicalMDBXAssert(t, out.Result == replayEntryRecovery && out.CanonicalTruth == "OLD" && reflect.DeepEqual(preNil, wNilCar.snapshot(t)), "nil carrier pending: %+v", out)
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
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == replayEntryRecovery && out.CanonicalTruth == "OLD" && out.Session == nil && reflect.DeepEqual(pre, w.snapshot(t)), "illegal phase: %+v", out)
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
		logicalMDBXAssert(t, wArchRestart.run(t, context.Background(), &imageEntryView{version: 1}, zeroArchCfg, 0).Result == selectedSideCapacity, "restart zero archive limit")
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
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == selectedSideIntegrity && out.CanonicalTruth == "OLD" && out.Session == nil && prot == 0 && rel == 0 && reflect.DeepEqual(pre, tc.w.snapshot(t)), "%s conflicting archive outer: %+v prot=%d", tc.name, out, prot)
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
		lowFirst := archFirst
		lowFirst.Target.TipHeight = 15119
		for _, tc := range []struct {
			name    string
			intent  ImageSourceIntentV1
			owner   bool
			wantErr error
		}{
			{"first_install_outer_owner", archFirst, true, errImageEntryOuterOwner},
			{"first_install_tip_below_15120", lowFirst, false, nil},
		} {
			cfg := imageEntryConfigFor(&tc.intent, mdbx.StorageProfileArchiveV1, 1)
			cfg.HasOuterOwner, cfg.Limits.MaxArchiveHistoryBytes = tc.owner, 0
			view := &imageEntryView{version: 1}
			out := wFirst.run(t, context.Background(), view, cfg, 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == replayEntryRecovery && out.CanonicalTruth == "OLD" && out.Session == nil && !errors.Is(out.Err, errImageEntryInvalidLimits) && (tc.wantErr == nil || errors.Is(out.Err, tc.wantErr)) && prot == 0 && rel == 0 && reflect.DeepEqual(preFirst, wFirst.snapshot(t)), "%s: %+v (%d/%d)", tc.name, out, prot, rel)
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
			name   string
			outer  ImageSourceIntentV1
			result string
		}{
			{"retry_conflicting_outer", confOuter, selectedSideIntegrity},
			{"retry_tip_below_15120", lowOuter, replayEntryRecovery},
		} {
			cfg := imageEntryConfigFor(&tc.outer, mdbx.StorageProfileArchiveV1, 1)
			cfg.Limits.MaxArchiveHistoryBytes = 0
			view := &imageEntryView{version: 1}
			out := wRetry.run(t, context.Background(), view, cfg, 0)
			prot, rel := view.counts()
			logicalMDBXAssert(t, out.Decision == ImageEntryDecisionNoneV1 && out.Result == tc.result && out.CanonicalTruth == "OLD" && out.Session == nil && !errors.Is(out.Err, errImageEntryInvalidLimits) && prot == 0 && rel == 0 && reflect.DeepEqual(preRetry, wRetry.snapshot(t)), "%s: %+v (%d/%d)", tc.name, out, prot, rel)
		}
		_, present := wRetry.readAuthority(t)
		logicalMDBXAssert(t, present, "retry store closed after intent refusal")
		logicalMDBXAssert(t, wRetry.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&archRetry, mdbx.StorageProfileArchiveV1, 1), 0).Decision == ImageEntryDecisionRetryV1, "retry follow-up failed")

		// Restart over ARCHIVE REPLAY/IMAGE preserves database and COMPLETE refusals ahead of zero archive history limit.
		for _, tc := range []struct {
			name    string
			dbByte  byte
			status  mdbx.TreeProgressKindV1
			term    bool
			wantRes string
			wantErr error
		}{
			{"restart_archive_foreign_db", 0xab, mdbx.TreeProgressPartialV1, false, selectedSideIntegrity, errImageEntryDatabaseMismatch},
			{"restart_archive_complete", 0x46, mdbx.TreeProgressCompleteV1, true, replayEntryRecovery, errImageEntryPhaseIllegal},
		} {
			wR := newImageEntryWorld(t, 0x46)
			rInt := imageEntryIntentFor(testHashByte(tc.dbByte), mdbx.StorageProfileArchiveV1, false, ImageReplacementNoneV1)
			q := uint64(0)
			if tc.term {
				q = rInt.Base.Height + 1
			}
			rCP := testValidCheckpoint(rInt, tc.status, tc.term, &q)
			rAuth, rErr := EncodeImageAuthorityEnvelopeV1(testReplayTreeForCheckpoint(rCP), rCP, true)
			logicalMDBXAssert(t, rErr == nil, "encode %s: %v", tc.name, rErr)
			wR.seedPair(t, mdbx.Mutation{DBI: mdbx.TreeSchemaV1DBIs()[0], Key: []byte{2}, AfterKind: mdbx.AfterLiteral, Literal: rAuth})
			preR := wR.snapshot(t)
			cfgR := imageEntryConfigFor(nil, mdbx.StorageProfileArchiveV1, 1)
			cfgR.Limits.MaxArchiveHistoryBytes = 0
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
				resumed := w.run(t, context.Background(), &imageEntryView{version: 1}, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, 1), 0)
				logicalMDBXAssert(t, resumed.Decision == ImageEntryDecisionRestartReuseV1 && resumed.Session == nil && resumed.Err == nil && reflect.DeepEqual(pre, w.snapshot(t)), "matching replacement follow-up: %+v", resumed)
			}
		}
	})
}

func TestImageEntryConcurrentIsolationCancelAndContention(t *testing.T) {
	t.Run("concurrent_independent_stores_isolated", func(t *testing.T) {
		const workers = 4
		start := make(chan struct{})
		errs := make(chan error, workers)
		var wg sync.WaitGroup
		for i := range workers {
			w := newImageEntryWorld(t, byte(0x50+i))
			intent := imageEntryIntentFor(w.dbID, mdbx.StorageProfilePrunedV1, false, ImageReplacementNoneV1)
			view := &imageEntryView{version: uint64(i + 1)}
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				gctx := &imageEntryGuardCtx{Context: context.Background(), held: &view.held}
				var out ImageEntryOutcomeV1
				opErr := w.owner.WithOperation(mdbx.LaneOperation, func(acc *mdbx.OperationAccount) error {
					out = EnterImageMDBX(gctx, w.store, acc, view, imageEntryConfigFor(&intent, mdbx.StorageProfilePrunedV1, uint64(idx+1)))
					return nil
				})
				if opErr != nil || out.Decision != ImageEntryDecisionFirstInstallV1 || out.Session == nil || !out.Session.IsValid() || out.Session.MatchesLineage(w.store, *out.Checkpoint) != nil || gctx.errUnderHold.Load() {
					errs <- errors.New("concurrent first-install mismatch")
					return
				}
				errs <- nil
			}(i)
		}
		close(start)
		wg.Wait()
		close(errs)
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
		logicalMDBXAssert(t, imageEntryErrorCauses(errors.New("plain"), &imageEntryCall{}) == selectedSideInvariant, "plain error fallback")
		ioErr := &mdbx.EngineError{Class: mdbx.EngineIO, Operation: "get", Code: -5}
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
